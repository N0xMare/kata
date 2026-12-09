//! In-capsule turn runner for `bin/kata-harness` (ADR 0003 Stage S4).
//!
//! Speaks `LocalToToolhost` / `LocalFromToolhost` over the socketpair to
//! `kata-toolhost`:
//! * `LocalToToolhost::Tool` / `LocalFromToolhost::Tool` drive the capsule's
//!   local [`ToolhostClient`] and [`Seam`] so zero tool calls leave the capsule.
//! * `LocalToToolhost::Relay` / `LocalFromToolhost::Relay` carry chunked
//!   [`HarnessToWorker`] / [`WorkerToHarness`] frames to and from `kata-worker`
//!   (hello, turn dispatch, cooperative cancel, live observations, relayed
//!   model HTTP/WebSocket streams, and lossless `TurnFinished`).
//!
//! Holds ZERO credentials, ZERO host URLs, ZERO network sockets, and ZERO host
//! filesystem paths (`crates/agent/tests/adapter_contract.rs` scans this file).

use std::sync::Arc;
use std::time::{Duration, Instant};

use kata_agent::adapter::scope::{ObservationClass, SessionObservation, SessionProgressSink};
use kata_agent::adapter::session::{CancelToken, FailedTurnCharge, MayHaveIssued, TurnOutcome};
use kata_harness_protocol::{
    HarnessFrameDecoder, HarnessHello, HarnessToWorker, ModelTransportMode, RelayedProtocol,
    WireFailedTurnCharge, WireMayHaveIssued, WireObservationClass, WireObservationKind,
    WireProviderProfile, WireTurnOutcome, WorkerToHarness, encode_harness_frame_chunks,
};
use kata_toolhost_protocol::{
    FRAME_HEADER_BYTES, LocalFromToolhost, LocalToToolhost, ToolhostFrame, body_len, decode_frame,
    encode_frame,
};
use kata_types::agent::AdapterKind;
use kata_types::redaction::LiftedSecrets;
use nanocode_backend_codex::{NanocodeError, TurnResult};
use nanocode_process_contracts::ShellExecutor;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::sync::{Notify, mpsc, oneshot};

use crate::adapter::events::Observed;
use crate::adapter::platform;
use crate::adapter::relay::{RelayClient, RelayHostTransport, RelayHttpSender};
use crate::adapter::seam::{Seam, WORKSPACE};
use crate::adapter::session::{
    CAPSULE_SHELL, CAPSULE_STATEMENT, MODEL_UNDECLARED, MessagesMark, OUTPUT_SCHEMA_NAME, PLATFORM,
    PlaceholderClaudeGatewayAuth, Stop, TIMEZONE, TURN_CANCEL_GRACE, TURN_END_GRACE,
    acknowledges_cancel, check_tool_set, classify_error, kill_capsule_processes, provider_failed,
    refused, split_prefixed_gateway_model, stopped_by_the_gate, turn_date, watermark_at,
};
use crate::adapter::toolhost_client::{ProtocolLatch, ToolhostClient, TurnGate};
use crate::adapter::wire::{
    ATTEMPTS, AntigravityWireSender, ResponsesWireLayer, Wire, classified, ended_by_the_wire,
};

/// Outbound queue depth for `HarnessToWorker` frames ahead of the socketpair
/// writer task.
const RELAY_OUTBOUND_FRAMES: usize = 256;

/// Outbound queue depth for capsule-local `LocalToToolhost::Tool` frames.
const TOOL_OUTBOUND_FRAMES: usize = 16;

/// Inbound queue depth for `ToolhostFrame` replies demultiplexed off the
/// socketpair.
const TOOL_INBOUND_FRAMES: usize = 64;

/// Bounded FIFO queue depth for live `WorkerToHarness::SteerTurn` instructions
/// waiting for the next turn boundary.
const MAX_QUEUED_STEERS: usize = 64;

/// One validated operator steering instruction received over Harness Protocol v2.
struct QueuedSteer {
    seq: u64,
    guidance: String,
}

/// Format an operator steering instruction for nanocode's turn-boundary steer
/// queue, encoding `<seq>:<raw_bytes>` into `message_id` so `Observed::fold`
/// records exact `SessionEvidenceEvent::SteeringApplied { seq, bytes }`.
fn format_operator_steering(seq: u64, guidance: &str) -> (String, String) {
    let id = format!("{seq}:{}", guidance.len());
    let prompt = format!("[Operator Steering #{seq}]\n{guidance}");
    (id, prompt)
}

/// Decoded arguments of a single [`WorkerToHarness::RunTurn`].
struct TurnSpec {
    kind: AdapterKind,
    session_id: String,
    prompt: String,
    model: Option<String>,
    effort: Option<String>,
    output_schema: Option<serde_json::Value>,
    provider: Option<WireProviderProfile>,
    wall_time_ms: u64,
    output_bytes: u64,
    transport_mode: ModelTransportMode,
}

/// Run one `kata-harness` process lifecycle over the socketpair halves
/// connected to `kata-toolhost`:
/// 1. Emit unsolicited `HarnessToWorker::Hello(HarnessHello::current())`.
/// 2. Wait for one `WorkerToHarness::RunTurn`.
/// 3. Drive the nanocode turn with local tool execution and relayed model I/O,
///    streaming `Observation` frames live and handling `Cancel` cooperatively.
/// 4. Run bounded turn-end cleanup (local `KillAll` so every tool descendant
///    and orphan dies while `kata-harness` survives, seam end, agent/Code-Mode
///    shutdown).
/// 5. Emit `HarnessToWorker::TurnFinished` and flush the socketpair cleanly.
pub async fn run<R, W>(reader: R, writer: W) -> Result<(), String>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let (relay_out_tx, relay_out_rx) = mpsc::channel::<HarnessToWorker>(RELAY_OUTBOUND_FRAMES);
    let (tool_out_tx, tool_out_rx) = mpsc::channel::<LocalToToolhost>(TOOL_OUTBOUND_FRAMES);
    let (tool_in_tx, tool_in_rx) = mpsc::channel::<ToolhostFrame>(TOOL_INBOUND_FRAMES);
    let (steer_tx, steer_rx) = mpsc::channel::<QueuedSteer>(MAX_QUEUED_STEERS);
    let (run_turn_tx, run_turn_rx) = oneshot::channel::<TurnSpec>();

    let writer_handle = tokio::spawn(write_socketpair(writer, relay_out_rx, tool_out_rx));

    // Unsolicited opening identity frame, sent before reading any worker frame.
    relay_out_tx
        .send(HarnessToWorker::Hello(HarnessHello::current()))
        .await
        .map_err(|_| "socketpair writer closed before emitting Hello".to_owned())?;

    let relay = RelayClient::new(relay_out_tx.clone());
    let cancel = CancelToken::new();
    let cancel_notify = Arc::new(Notify::new());
    let latch = Arc::new(ProtocolLatch::default());
    let gate = Arc::new(TurnGate::new());

    let reader_handle = tokio::spawn(read_socketpair(
        reader,
        Arc::clone(&relay),
        tool_in_tx,
        steer_tx,
        run_turn_tx,
        cancel.clone(),
        Arc::clone(&cancel_notify),
    ));

    let Ok(spec) = run_turn_rx.await else {
        // Worker closed the link before dispatching a turn; exit cleanly after
        // flushing Hello.
        drop(relay);
        drop(relay_out_tx);
        drop(tool_out_tx);
        reader_handle.abort();
        return await_writer(writer_handle).await;
    };

    let progress: Arc<dyn SessionProgressSink> = Arc::new(RelayProgressSink {
        outbound: relay_out_tx.clone(),
    });
    let client = ToolhostClient::start_local(
        tool_out_tx.clone(),
        tool_in_rx,
        Arc::clone(&latch),
        Arc::clone(&gate),
    );
    let mut runner = TurnRunner {
        client,
        latch,
        gate,
        wire: Arc::default(),
        relay: Arc::clone(&relay),
        progress,
        observed: Observed::default(),
        seam: None,
        agent: None,
        acknowledged: false,
        started: Instant::now(),
        output_bytes: spec.output_bytes,
        cancel,
        cancel_notify,
        steer_rx,
    };

    let outcome = runner.execute(spec).await;
    runner.end_turn().await;

    let acknowledged_cancel = runner.acknowledged;
    let evidence = runner.observed.take_evidence();
    let finished = HarnessToWorker::TurnFinished {
        outcome: wire_turn_outcome(outcome),
        acknowledged_cancel,
        evidence_events: evidence.events,
        evidence_dropped: evidence.events_dropped,
    };

    // Drop runner & relay handles after sending TurnFinished so all outbound
    // channels close and the writer task flushes and shuts down the socketpair.
    drop(runner);
    drop(relay);
    let send_res = relay_out_tx.send(finished).await;
    drop(relay_out_tx);
    drop(tool_out_tx);

    let write_res = await_writer(writer_handle).await;
    reader_handle.abort();

    if send_res.is_err() {
        return Err("socketpair writer closed before queuing TurnFinished".to_owned());
    }
    write_res
}

async fn await_writer(handle: tokio::task::JoinHandle<Result<(), String>>) -> Result<(), String> {
    match handle.await {
        Ok(res) => res,
        Err(error) => Err(format!("socketpair writer task panicked: {error}")),
    }
}

/// Streams `LocalToToolhost::Relay` (chunked `HarnessToWorker` frames) and
/// `LocalToToolhost::Tool` frames onto the single socketpair to `kata-toolhost`.
async fn write_socketpair<W>(
    mut writer: W,
    mut relay_rx: mpsc::Receiver<HarnessToWorker>,
    mut tool_rx: mpsc::Receiver<LocalToToolhost>,
) -> Result<(), String>
where
    W: AsyncWrite + Unpin,
{
    let mut relay_open = true;
    let mut tool_open = true;
    while relay_open || tool_open {
        enum NextOut {
            Relay(HarnessToWorker),
            Tool(LocalToToolhost),
        }
        let next = tokio::select! {
            msg = relay_rx.recv(), if relay_open => {
                if let Some(frame) = msg {
                    NextOut::Relay(frame)
                } else {
                    relay_open = false;
                    continue;
                }
            }
            msg = tool_rx.recv(), if tool_open => {
                if let Some(frame) = msg {
                    NextOut::Tool(frame)
                } else {
                    tool_open = false;
                    continue;
                }
            }
        };
        match next {
            NextOut::Relay(frame) => {
                let chunks = encode_harness_frame_chunks(&frame)
                    .map_err(|error| format!("encoding outbound harness frame failed: {error}"))?;
                for chunk in chunks {
                    let bytes = encode_frame(&LocalToToolhost::Relay { data_b64: chunk }).map_err(
                        |error| format!("encoding local relay envelope failed: {error}"),
                    )?;
                    writer
                        .write_all(&bytes)
                        .await
                        .map_err(|error| format!("writing local relay frame failed: {error}"))?;
                }
            }
            NextOut::Tool(local) => {
                let bytes = encode_frame(&local)
                    .map_err(|error| format!("encoding local tool frame failed: {error}"))?;
                writer
                    .write_all(&bytes)
                    .await
                    .map_err(|error| format!("writing local tool frame failed: {error}"))?;
            }
        }
        writer
            .flush()
            .await
            .map_err(|error| format!("flushing harness socketpair failed: {error}"))?;
    }
    let _ = writer.flush().await;
    let _ = writer.shutdown().await;
    Ok(())
}

/// Reads length-prefixed `LocalFromToolhost` frames off the socketpair and
/// demultiplexes `Tool` replies vs chunked `WorkerToHarness` relay frames.
async fn read_socketpair<R>(
    mut reader: R,
    relay: Arc<RelayClient>,
    tool_in_tx: mpsc::Sender<ToolhostFrame>,
    steer_tx: mpsc::Sender<QueuedSteer>,
    run_turn_tx: oneshot::Sender<TurnSpec>,
    cancel: CancelToken,
    cancel_notify: Arc<Notify>,
) where
    R: AsyncRead + Unpin,
{
    let mut decoder = HarnessFrameDecoder::new();
    let mut run_turn_tx = Some(run_turn_tx);
    let reason = loop {
        let mut header = [0_u8; FRAME_HEADER_BYTES];
        match read_exact_or_eof(&mut reader, &mut header).await {
            Ok(true) => {}
            Ok(false) => break "the toolhost closed the harness socketpair".to_owned(),
            Err(error) => break format!("reading harness socketpair failed: {error}"),
        }
        let len = match body_len(header) {
            Ok(len) => len,
            Err(error) => break format!("malformed local toolhost frame header: {error}"),
        };
        let mut body = vec![0_u8; len];
        if let Err(error) = reader.read_exact(&mut body).await {
            break format!("harness socketpair ended inside a frame body: {error}");
        }
        let local = match decode_frame::<LocalFromToolhost>(&body) {
            Ok(local) => local,
            Err(error) => break format!("malformed local toolhost frame: {error}"),
        };
        match local {
            LocalFromToolhost::Tool { frame } => {
                if tool_in_tx.send(frame).await.is_err() {
                    // Turn has already ended and dropped ToolhostClient; keep
                    // reading Relay frames until EOF.
                }
            }
            LocalFromToolhost::Relay { data_b64 } => {
                let frames = match decoder.push_chunk::<WorkerToHarness>(&data_b64) {
                    Ok(frames) => frames,
                    Err(error) => break format!("malformed worker->harness relay frame: {error}"),
                };
                for frame in frames {
                    match frame {
                        WorkerToHarness::RunTurn {
                            kind,
                            session_id,
                            prompt,
                            model,
                            effort,
                            output_schema,
                            provider,
                            wall_time_ms,
                            output_bytes,
                            transport_mode,
                        } => {
                            if let Some(tx) = run_turn_tx.take() {
                                let _ = tx.send(TurnSpec {
                                    kind,
                                    session_id,
                                    prompt,
                                    model,
                                    effort,
                                    output_schema,
                                    provider,
                                    wall_time_ms,
                                    output_bytes,
                                    transport_mode,
                                });
                            } else {
                                relay.disconnect("worker sent duplicate RunTurn frame");
                                return;
                            }
                        }
                        WorkerToHarness::Cancel => {
                            cancel.cancel();
                            cancel_notify.notify_waiters();
                        }
                        WorkerToHarness::SteerTurn { seq, guidance } => {
                            if kata_types::steering::validate_steering_guidance(&guidance).is_ok() {
                                let _ = steer_tx.try_send(QueuedSteer { seq, guidance });
                            }
                        }
                        other => relay.handle_inbound(other),
                    }
                }
            }
        }
    };
    relay.disconnect(reason);
}

/// Read `buf.len()` bytes; returns `Ok(true)` when filled, `Ok(false)` on clean
/// EOF at offset 0, or `Err` on partial EOF / I/O error.
async fn read_exact_or_eof<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut [u8],
) -> std::io::Result<bool> {
    let mut filled = 0;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]).await {
            Ok(0) if filled == 0 => return Ok(false),
            Ok(0) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "EOF inside frame header",
                ));
            }
            Ok(n) => filled += n,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(true)
}

/// Forwards `Observed::fold` progress observations live onto the relay channel
/// using closed [`WireObservationKind`] tags (zero `Box::leak`).
#[derive(Debug)]
struct RelayProgressSink {
    outbound: mpsc::Sender<HarnessToWorker>,
}

impl SessionProgressSink for RelayProgressSink {
    fn observe(&self, observation: SessionObservation) {
        let Some(kind) = WireObservationKind::from_static_str(observation.kind) else {
            return;
        };
        let class = match observation.class {
            ObservationClass::Stream => WireObservationClass::Stream,
            ObservationClass::Milestone => WireObservationClass::Milestone,
        };
        let frame = HarnessToWorker::Observation {
            kind,
            text: observation.text,
            class,
        };
        match self.outbound.try_send(frame) {
            Ok(()) | Err(mpsc::error::TrySendError::Closed(_)) => {}
            Err(mpsc::error::TrySendError::Full(frame)) => {
                if class == WireObservationClass::Milestone
                    && let Ok(runtime) = tokio::runtime::Handle::try_current()
                {
                    let outbound = self.outbound.clone();
                    drop(runtime.spawn(async move {
                        let _ = outbound.send(frame).await;
                    }));
                }
            }
        }
    }
}

struct TurnRunner {
    client: Arc<ToolhostClient>,
    latch: Arc<ProtocolLatch>,
    gate: Arc<TurnGate>,
    wire: Arc<Wire>,
    relay: Arc<RelayClient>,
    progress: Arc<dyn SessionProgressSink>,
    observed: Observed,
    seam: Option<Arc<Seam>>,
    agent: Option<Arc<nanocode_backend_codex::Agent>>,
    acknowledged: bool,
    started: Instant,
    output_bytes: u64,
    cancel: CancelToken,
    cancel_notify: Arc<Notify>,
    steer_rx: mpsc::Receiver<QueuedSteer>,
}

impl TurnRunner {
    async fn execute(&mut self, spec: TurnSpec) -> TurnOutcome {
        if let Err(reason) = validate_provider_profile(spec.kind, spec.provider.as_ref()) {
            return refused(&reason);
        }
        if let Err(reason) = validate_transport_mode(spec.kind, spec.transport_mode) {
            return refused(&reason);
        }
        let carries_schema = spec.kind.carries_strict_output_schema()
            && !spec
                .provider
                .as_ref()
                .is_some_and(WireProviderProfile::uses_chat_completions)
            && spec.transport_mode != ModelTransportMode::OpenAiChatCompletions;
        if spec.output_schema.is_some() && !carries_schema {
            return refused(
                &kata_types::strict_output_schema::output_schema_unsupported(&format!(
                    "`{}`",
                    spec.kind.as_label()
                )),
            );
        }

        let turn_deadline = self.started + Duration::from_millis(spec.wall_time_ms);
        let seam = Arc::new(Seam::new(
            Arc::clone(&self.client),
            Arc::clone(&self.gate),
            LiftedSecrets::none(),
            turn_deadline,
        ));
        self.seam = Some(Arc::clone(&seam));

        // Project instructions read inside the capsule over the local toolhost.
        let instructions = match seam.project_instructions().await {
            Ok(text) => text,
            Err(reason) => {
                if self.latch.reason().is_some() {
                    return self.latched_outcome();
                }
                return refused(&format!(
                    "project_instructions_unreadable: `{WORKSPACE}/AGENTS.md` exists in the \
                     capsule and is not readable as text ({reason}); the harness states it to the \
                     model, so a turn does not run without it"
                ));
            }
        };

        if let Err(error) = platform::install() {
            return refused(&format!("harness_build_failed: {error}"));
        }

        match spec.kind {
            AdapterKind::NanocodeOpenai => self.run_openai(spec, instructions, seam).await,
            AdapterKind::NanocodeAnthropic => self.run_anthropic(spec, instructions, seam).await,
            AdapterKind::NanocodeAntigravity => {
                self.run_antigravity(spec, instructions, seam).await
            }
        }
    }

    async fn run_openai(
        &mut self,
        spec: TurnSpec,
        instructions: Option<String>,
        seam: Arc<Seam>,
    ) -> TurnOutcome {
        use nanocode_backend_codex::{Agent, ExecutionEnvironment, Thinking};

        let tools = match seam.codex_tools() {
            Ok(tools) => tools,
            Err(error) => return refused(&format!("harness_build_failed: {error}")),
        };
        if let Err(reason) = check_tool_set(&tools, &crate::HOST_SET_CODEX) {
            return refused(&reason);
        }
        let thinking = match spec.effort.as_deref().map(str::parse::<Thinking>) {
            None => None,
            Some(Ok(thinking)) => Some(thinking),
            Some(Err(error)) => return refused(&format!("agent_effort_unsupported: {error}")),
        };
        let Some(model_str) = spec.model.as_deref() else {
            return refused(MODEL_UNDECLARED);
        };

        let use_websocket = matches!(
            spec.transport_mode,
            ModelTransportMode::OpenAiResponsesWebSocket
                | ModelTransportMode::ChatGptSubscriptionWebSocket
        );
        let transport = RelayHostTransport::new(
            Arc::clone(&self.relay),
            Arc::clone(&self.wire),
            use_websocket,
        );

        let (mut client, model) = match build_relay_openai_client(
            spec.transport_mode,
            spec.provider.as_ref(),
            model_str,
            transport,
        ) {
            Ok(built) => built,
            Err(reason) => return refused(&reason),
        };

        if let Some(schema) = spec.output_schema.as_ref() {
            client = client.strict_json_schema(
                nanocode_backend_codex::client::responses::StrictJsonSchema::new(
                    OUTPUT_SCHEMA_NAME,
                    schema.clone(),
                ),
            );
        }
        let client = match client
            .layer(ResponsesWireLayer {
                gate: Arc::clone(&self.gate),
                wire: Arc::clone(&self.wire),
            })
            .build()
        {
            Ok(client) => client,
            Err(error) => return refused(&format!("harness_build_failed: {error}")),
        };

        let mut environment = ExecutionEnvironment::dated(TIMEZONE, turn_date)
            .working_directory(WORKSPACE)
            .shell(CAPSULE_SHELL);
        if let Some(instructions) = instructions {
            environment = environment.project_instructions(instructions);
        }
        let mut builder = Agent::builder(client)
            .tools(tools)
            .workspace(WORKSPACE)
            .execution_environment(environment)
            .model(model);
        if let Some(thinking) = thinking {
            builder = builder.thinking(thinking);
        }
        builder = builder.additional_instructions(CAPSULE_STATEMENT);
        match spec.session_id.parse() {
            Ok(session_id) => builder = builder.session_id(session_id),
            Err(error) => {
                return refused(&format!(
                    "harness_build_failed: the session id `{}` is not the UUID nanocode takes: \
                     {error}",
                    spec.session_id
                ));
            }
        }
        let (agent, events) = match builder.build() {
            Ok(built) => built,
            Err(error) => return refused(&format!("harness_build_failed: {error}")),
        };
        let agent = Arc::new(agent);
        self.agent = Some(Arc::clone(&agent));
        self.drive(&agent, events, &spec.prompt, &seam).await
    }

    async fn run_anthropic(
        &mut self,
        spec: TurnSpec,
        instructions: Option<String>,
        seam: Arc<Seam>,
    ) -> TurnOutcome {
        use nanocode_backend_claude::transport::SenderTransport;
        use nanocode_backend_claude::{
            ANTHROPIC_MESSAGES_URL, ANTHROPIC_SUBSCRIPTION_MESSAGES_URL, Claude, ClaudeClient,
            ClaudeEnvironment,
        };

        match seam.claude_tools() {
            Ok(tools) => {
                if let Err(reason) = check_tool_set(&tools, &crate::HOST_SET_CLAUDE) {
                    return refused(&reason);
                }
            }
            Err(error) => return refused(&format!("harness_build_failed: {error}")),
        }
        let Some(model) = spec.model.as_deref() else {
            return refused(MODEL_UNDECLARED);
        };
        let git_repository = match seam.workspace_is_a_git_repository().await {
            Ok(answer) => answer,
            Err(reason) => {
                if self.latch.reason().is_some() {
                    return self.latched_outcome();
                }
                return refused(&format!(
                    "workspace_unreadable: whether `{WORKSPACE}` is a git repository could not \
                     be read in the capsule ({reason}); the harness states it to the model, so \
                     a turn does not run on a guess"
                ));
            }
        };

        let relay_sender =
            RelayHttpSender::new(Arc::clone(&self.relay), RelayedProtocol::AnthropicMessages);
        let client = match spec.transport_mode {
            ModelTransportMode::AnthropicMessagesSubscription => ClaudeClient::with_auth_provider(
                ClaudeClient::http_client(),
                ANTHROPIC_SUBSCRIPTION_MESSAGES_URL,
                Arc::new(PlaceholderClaudeGatewayAuth),
            )
            .subscription_compatibility(),
            _ => ClaudeClient::with_auth_headers(
                ClaudeClient::http_client(),
                ANTHROPIC_MESSAGES_URL,
                nanocode_http::types::HeaderMap::new(),
            ),
        }
        .with_transport(SenderTransport(relay_sender))
        .with_http_layer(MessagesMark {
            gate: Arc::clone(&self.gate),
            wire: Arc::clone(&self.wire),
            gateway: None,
        });

        let mut environment = ClaudeEnvironment::new()
            .working_directory(WORKSPACE)
            .git_repository(git_repository)
            .platform(PLATFORM)
            .shell(CAPSULE_SHELL)
            .date(turn_date());
        if let Some(instructions) = instructions {
            environment = environment.project_instructions(instructions);
        }
        let factory_seam = Arc::clone(&seam);
        let mut builder = Claude::builder(client, model)
            .tools_factory(move |handle| factory_seam.install_claude_tools(&handle))
            .code_only(true)
            .workspace(WORKSPACE)
            .environment(environment)
            .session_id(&spec.session_id);
        if let Some(effort) = spec.effort.as_deref() {
            let thinking = match effort.parse::<nanocode_backend_codex::Thinking>() {
                Ok(thinking) => thinking,
                Err(error) => return refused(&format!("agent_effort_unsupported: {error}")),
            };
            builder = match builder.thinking(thinking) {
                Ok(builder) => builder,
                Err(error) => return refused(&format!("agent_effort_unsupported: {error}")),
            };
        }
        let (agent, events) = match builder.build() {
            Ok(built) => built,
            Err(error) => return refused(&format!("harness_build_failed: {error}")),
        };
        let agent = Arc::new(agent);
        self.agent = Some(Arc::clone(&agent));
        self.drive(&agent, events, &spec.prompt, &seam).await
    }

    async fn run_antigravity(
        &mut self,
        spec: TurnSpec,
        instructions: Option<String>,
        seam: Arc<Seam>,
    ) -> TurnOutcome {
        use nanocode_backend_antigravity::{
            Auth as AgyAuth, Endpoint as AgyEndpoint, PLAN_USER_AGENT, RetryPolicy,
            Route as AgyRoute, USER_AGENT_SUBSCRIPTION,
        };
        use nanocode_backend_codex::Thinking;

        const USER_AGENT_GATEWAY: &str = "antigravity/cli/1.5.13 (aidev_client; os_type=linux; arch=amd64; cl=1025641825; auth_method=gateway)";
        const USER_AGENT_API_KEY: &str = "antigravity/cli/1.5.13 (aidev_client; os_type=linux; arch=amd64; cl=1025641825; auth_method=api_key)";
        const USER_AGENT_VERTEX: &str = "antigravity/cli/1.5.13 (aidev_client; os_type=linux; arch=amd64; cl=1025641825; auth_method=vertex_ai)";
        const USER_AGENT_VERTEX_EXPRESS: &str = "antigravity/cli/1.5.13 (aidev_client; os_type=linux; arch=amd64; cl=1025641825; auth_method=vertex_express)";

        let tools = match seam.antigravity_tools() {
            Ok(tools) => tools,
            Err(error) => return refused(&format!("harness_build_failed: {error}")),
        };
        if let Err(reason) = check_tool_set(&tools, &crate::HOST_SET_ANTIGRAVITY) {
            return refused(&reason);
        }
        let Some(model) = spec.model.as_deref() else {
            return refused(MODEL_UNDECLARED);
        };
        let thinking = match spec.effort.as_deref().map(str::parse::<Thinking>) {
            None => Thinking::High,
            Some(Ok(thinking)) => thinking,
            Some(Err(error)) => return refused(&format!("agent_effort_unsupported: {error}")),
        };

        let (route, user_agent, protocol) = match (spec.transport_mode, spec.provider.as_ref()) {
            (ModelTransportMode::GoogleAiPlan, _) => (
                AgyRoute::GoogleAiPlan,
                PLAN_USER_AGENT,
                RelayedProtocol::GoogleAiPlan,
            ),
            (
                ModelTransportMode::GoogleAntigravity,
                Some(WireProviderProfile::AntigravityGateway),
            ) => (
                AgyRoute::Gateway,
                USER_AGENT_GATEWAY,
                RelayedProtocol::GoogleAntigravity,
            ),
            (ModelTransportMode::GoogleAntigravity, _) => (
                AgyRoute::Antigravity {
                    project: String::new(),
                },
                USER_AGENT_SUBSCRIPTION,
                RelayedProtocol::GoogleAntigravity,
            ),
            (_, Some(WireProviderProfile::Vertex)) => (
                AgyRoute::Vertex {
                    project: "relay".to_owned(),
                    location: "global".to_owned(),
                },
                USER_AGENT_VERTEX,
                RelayedProtocol::GoogleGemini,
            ),
            (_, Some(WireProviderProfile::VertexExpress)) => (
                AgyRoute::VertexExpress,
                USER_AGENT_VERTEX_EXPRESS,
                RelayedProtocol::GoogleGemini,
            ),
            (_, Some(WireProviderProfile::AntigravityGateway)) => (
                AgyRoute::Gateway,
                USER_AGENT_GATEWAY,
                RelayedProtocol::GoogleGemini,
            ),
            _ => (
                AgyRoute::GeminiApi,
                USER_AGENT_API_KEY,
                RelayedProtocol::GoogleGemini,
            ),
        };

        let endpoint = AgyEndpoint {
            base_url: "https://relay.invalid".to_owned(),
            auth: AgyAuth::None,
            user_agent: user_agent.to_owned(),
            route,
            notice: None,
        };
        let relay_sender = Arc::new(RelayHttpSender::new(Arc::clone(&self.relay), protocol));
        let sender = Arc::new(AntigravityWireSender {
            inner: relay_sender,
            gate: Arc::clone(&self.gate),
            wire: Arc::clone(&self.wire),
            gateway: None,
        });
        let retry = RetryPolicy {
            max_retries: ATTEMPTS.saturating_sub(1),
            initial: Duration::from_secs(1),
            multiplier: 2,
            service_disabled: &[],
        };
        let (agent, events) = match seam
            .build_antigravity_agent(
                endpoint,
                sender,
                retry,
                model,
                thinking,
                spec.session_id,
                instructions,
                tools,
            )
            .await
        {
            Ok(built) => built,
            Err(error) => return refused(&format!("harness_build_failed: {error}")),
        };
        let agent = Arc::new(agent);
        self.agent = Some(Arc::clone(&agent));
        self.drive(&agent, events, &spec.prompt, &seam).await
    }

    async fn drive(
        &mut self,
        agent: &nanocode_backend_codex::Agent,
        mut events: nanocode_backend_codex::events::AgentEvents,
        text: &str,
        seam: &Arc<Seam>,
    ) -> TurnOutcome {
        if self.cancel.is_cancelled() {
            self.gate.close();
            return TurnOutcome::Cancelled { usage: None };
        }
        let mut req = nanocode_backend_codex::PromptRequest::new(text);
        while let Ok(steer) = self.steer_rx.try_recv() {
            let (id, prompt) = format_operator_steering(steer.seq, &steer.guidance);
            req = req.carry_steer(id, prompt);
        }
        let turn = match agent.prompt(req).await {
            Ok(turn) => turn,
            Err(error) => return self.outcome(None, Err(error)),
        };
        let control = turn.control();
        let mut result = std::pin::pin!(turn.result());
        let mut asked: Option<Stop> = None;
        let mut steer_open = true;
        let grace = tokio::time::sleep(Duration::from_hours(365 * 24));
        let mut grace = std::pin::pin!(grace);
        let progress = Some(Arc::clone(&self.progress));
        let secrets = LiftedSecrets::none();

        let finished: Option<Result<TurnResult, NanocodeError>> = loop {
            let cancel_notified = self.cancel_notify.notified();
            tokio::pin!(cancel_notified);
            cancel_notified.as_mut().enable();
            if asked.is_none() && self.cancel.is_cancelled() {
                asked = Some(Stop::Token);
                self.stop_turn(&control, seam);
                grace
                    .as_mut()
                    .reset(tokio::time::Instant::now() + TURN_CANCEL_GRACE);
            }
            tokio::select! {
                biased;
                finished = &mut result => break Some(finished),
                Some(event) = events.recv() => {
                    self.observed.fold(&event, &secrets, progress.as_ref());
                }
                steer = self.steer_rx.recv(), if steer_open && asked.is_none() => {
                    match steer {
                        Some(steer) => {
                            let (id, prompt) = format_operator_steering(steer.seq, &steer.guidance);
                            let _ = control.steer_with_id(id, prompt).await;
                        }
                        None => steer_open = false,
                    }
                }
                () = self.latch.wait(), if asked.is_none() => {
                    asked = Some(Stop::Latch);
                    self.stop_turn(&control, seam);
                    grace
                        .as_mut()
                        .reset(tokio::time::Instant::now() + TURN_CANCEL_GRACE);
                }
                () = &mut cancel_notified, if asked.is_none() => {
                    if self.cancel.is_cancelled() {
                        asked = Some(Stop::Token);
                        self.stop_turn(&control, seam);
                        grace
                            .as_mut()
                            .reset(tokio::time::Instant::now() + TURN_CANCEL_GRACE);
                    }
                }
                () = &mut grace, if asked.is_some() => break None,
            }
        };
        while let Some(event) = events.try_recv() {
            self.observed.fold(&event, &secrets, progress.as_ref());
        }
        match finished {
            Some(finished) => {
                self.acknowledged = acknowledges_cancel(asked, &finished);
                self.outcome(asked, finished)
            }
            None => self.unconfirmed_stop(asked),
        }
    }

    fn stop_turn(&self, control: &nanocode_backend_codex::TurnControl, seam: &Arc<Seam>) {
        self.gate.close();
        let control = control.clone();
        tokio::spawn(async move { drop(control.cancel().await) });
        let seam = Arc::clone(seam);
        tokio::spawn(async move { ShellExecutor::terminate_all(seam.as_ref()).await });
    }

    fn latched_outcome(&self) -> TurnOutcome {
        let reason = self.latch.reason().unwrap_or("toolhost_lost").to_owned();
        match self.gate.crossed() {
            Some(issued) => TurnOutcome::Ambiguous {
                issued,
                evidence: reason,
            },
            None => refused(&reason),
        }
    }

    fn unconfirmed_stop(&self, asked: Option<Stop>) -> TurnOutcome {
        if self.latch.reason().is_some() {
            return self.latched_outcome();
        }
        let evidence = match asked {
            Some(Stop::Token) => format!(
                "kata asked the turn to stop (the operator's cancel or the wall deadline) and \
                 nanocode did not confirm within {} s",
                TURN_CANCEL_GRACE.as_secs()
            ),
            Some(Stop::Latch) | None => "the turn stopped unconfirmed".to_owned(),
        };
        watermark_at(self.gate.crossed()).eof_outcome(evidence)
    }

    fn provider_failed_outcome(
        &self,
        class: kata_types::effect::ProviderFailureClass,
        reason: &str,
    ) -> TurnOutcome {
        self.gate.close();
        TurnOutcome::ProviderFailed {
            class,
            reason: LiftedSecrets::none().bound(reason),
            charge: self.wire.failed_turn_charge(),
            tool_called: self.gate.tool_called(),
        }
    }

    fn outcome(
        &self,
        asked: Option<Stop>,
        finished: Result<TurnResult, NanocodeError>,
    ) -> TurnOutcome {
        if self.latch.reason().is_some() {
            return self.latched_outcome();
        }
        let secrets = LiftedSecrets::none();
        match finished {
            Ok(result) => {
                let (response, response_exceeded) = secrets.cut(
                    result.final_message(),
                    usize::try_from(self.output_bytes).unwrap_or(usize::MAX),
                );
                TurnOutcome::Completed {
                    response,
                    usage: self.wire.usage(),
                    model: self.observed.model(),
                    response_exceeded,
                    stop_reason: None,
                }
            }
            Err(error) => {
                let crossed = self.gate.crossed();
                let gate_stopped = stopped_by_the_gate(&error)
                    || (matches!(error, NanocodeError::TurnStopped)
                        && self.wire.was_gate_refused());
                let wire_ended = ended_by_the_wire(&error)
                    || (matches!(error, NanocodeError::TurnStopped) && self.wire.has_ended());
                if let (None, Some(issued)) = (asked, crossed)
                    && wire_ended
                    && let Some(ended) = self.wire.ended()
                {
                    return match classified(ended, error) {
                        (Some((class, reason)), _) => self.provider_failed_outcome(class, &reason),
                        (None, account) => TurnOutcome::Ambiguous {
                            issued,
                            evidence: secrets.bound(&account),
                        },
                    };
                }
                if !gate_stopped {
                    if let Some((class, reason)) = provider_failed(asked, crossed, &error) {
                        return self.provider_failed_outcome(class, &reason);
                    }
                    if asked.is_none()
                        && crossed.is_some()
                        && matches!(error, NanocodeError::Response(_))
                        && let Some((class, reason)) = self.wire.last_classified()
                    {
                        return self.provider_failed_outcome(class, &reason);
                    }
                }
                if gate_stopped {
                    return match crossed {
                        Some(issued) => TurnOutcome::Ambiguous {
                            issued,
                            evidence: secrets.bound(&error.to_string()),
                        },
                        None if asked == Some(Stop::Token) => TurnOutcome::Cancelled {
                            usage: self.wire.usage(),
                        },
                        None => watermark_at(None).eof_outcome(error.to_string()),
                    };
                }
                classify_error(asked, crossed, &error, self.wire.usage(), &secrets)
            }
        }
    }

    async fn end_turn(&mut self) {
        self.gate.close();
        if let Some(outcome) = kill_capsule_processes(&self.client).await {
            self.observed.turn_end("kill_all", outcome);
        }
        if let Some(seam) = self.seam.take() {
            seam.end();
        }
        if let Some(agent) = self.agent.take() {
            drop(tokio::time::timeout(TURN_END_GRACE, agent.shutdown()).await);
            drop(agent);
            self.observed
                .code_mode_workers_live(kata_code_mode_host::live_workers());
        }
    }
}

fn validate_provider_profile(
    kind: AdapterKind,
    provider: Option<&WireProviderProfile>,
) -> Result<(), String> {
    let Some(provider) = provider else {
        return Ok(());
    };
    let valid = match kind {
        AdapterKind::NanocodeOpenai => matches!(
            provider,
            WireProviderProfile::Openrouter { .. }
                | WireProviderProfile::Vercel
                | WireProviderProfile::Cloudflare { .. }
                | WireProviderProfile::CloudflareGateway
                | WireProviderProfile::OpencodeGo { .. }
                | WireProviderProfile::CustomEndpoint
        ),
        AdapterKind::NanocodeAnthropic => matches!(provider, WireProviderProfile::CustomEndpoint),
        AdapterKind::NanocodeAntigravity => matches!(
            provider,
            WireProviderProfile::AntigravityGateway
                | WireProviderProfile::Vertex
                | WireProviderProfile::VertexExpress
                | WireProviderProfile::GoogleAiPlan
                | WireProviderProfile::CustomEndpoint
        ),
    };
    if valid {
        Ok(())
    } else {
        Err(format!(
            "provider_config_invalid: provider profile `{provider:?}` is not valid for `{}`",
            kind.as_label()
        ))
    }
}

fn validate_transport_mode(kind: AdapterKind, mode: ModelTransportMode) -> Result<(), String> {
    let valid = match kind {
        AdapterKind::NanocodeOpenai => matches!(
            mode,
            ModelTransportMode::OpenAiResponsesHttp
                | ModelTransportMode::OpenAiResponsesWebSocket
                | ModelTransportMode::ChatGptSubscriptionHttp
                | ModelTransportMode::ChatGptSubscriptionWebSocket
                | ModelTransportMode::OpenAiChatCompletions
        ),
        AdapterKind::NanocodeAnthropic => matches!(
            mode,
            ModelTransportMode::AnthropicMessagesApiKey
                | ModelTransportMode::AnthropicMessagesSubscription
        ),
        AdapterKind::NanocodeAntigravity => matches!(
            mode,
            ModelTransportMode::GoogleAntigravity
                | ModelTransportMode::GoogleGeminiApiKey
                | ModelTransportMode::GoogleAiPlan
        ),
    };
    if valid {
        Ok(())
    } else {
        Err(format!(
            "transport_mode_mismatch: transport mode `{mode:?}` is not valid for `{}`",
            kind.as_label()
        ))
    }
}

fn build_relay_openai_client(
    transport_mode: ModelTransportMode,
    provider: Option<&WireProviderProfile>,
    model_str: &str,
    transport: RelayHostTransport,
) -> Result<
    (
        nanocode_backend_codex::client::OpenAiBuilder,
        nanocode_backend_codex::Model,
    ),
    String,
> {
    use kata_types::agent::OpenAiGatewayApi;
    use nanocode_backend_codex::Model;
    use nanocode_backend_codex::client::transport::{ChatGateway, ResponsesGateway};
    use nanocode_backend_codex::client::{OpenAi, OpenAiAuth};
    use nanocode_backend_codex::transport::{ResponsesHistory, ResponsesTransport};

    let auth = match transport_mode {
        ModelTransportMode::ChatGptSubscriptionHttp
        | ModelTransportMode::ChatGptSubscriptionWebSocket => OpenAiAuth::host_managed_chatgpt(),
        _ => OpenAiAuth::gateway_managed(),
    };

    if transport_mode == ModelTransportMode::OpenAiChatCompletions
        || provider.is_some_and(WireProviderProfile::uses_chat_completions)
    {
        let model = model_str
            .parse::<Model>()
            .map_err(|error| format!("harness_build_failed: {error}"))?;
        let mut gw = match provider {
            Some(WireProviderProfile::Cloudflare { .. }) => ChatGateway::workers_ai("relay"),
            Some(WireProviderProfile::OpencodeGo { .. }) => ChatGateway::opencode_go(),
            _ => ChatGateway::openrouter(),
        };
        if matches!(model, Model::Custom(_)) {
            gw = gw.wire_model(model_str);
        }
        let client = OpenAi::builder(auth)
            .chat_gateway(gw)
            .model(model)
            .host_transport(transport);
        return Ok((client, model));
    }

    match provider {
        Some(WireProviderProfile::Openrouter {
            api: OpenAiGatewayApi::Responses,
            app_title,
        }) => {
            let (model, prefix) = split_prefixed_gateway_model(model_str)?;
            let mut gw = ResponsesGateway::openrouter();
            if let Some(title) = app_title {
                gw = gw.app_title(title);
            }
            let mut client = OpenAi::builder(auth)
                .responses_gateway(gw)
                .model(model)
                .host_transport(transport);
            if let Some(prefix) = prefix {
                client = client.model_id_prefix(prefix);
            }
            Ok((client, model))
        }
        Some(WireProviderProfile::Vercel) => {
            let (model, prefix) = split_prefixed_gateway_model(model_str)?;
            let mut client = OpenAi::builder(auth)
                .responses_gateway(ResponsesGateway::vercel())
                .model(model)
                .host_transport(transport);
            if let Some(prefix) = prefix {
                client = client.model_id_prefix(prefix);
            }
            Ok((client, model))
        }
        Some(WireProviderProfile::Cloudflare {
            api: OpenAiGatewayApi::Responses,
        }) => {
            let (model, prefix) = split_prefixed_gateway_model(model_str)?;
            let mut client = OpenAi::builder(auth)
                .responses_gateway(ResponsesGateway::cloudflare("relay"))
                .model(model)
                .host_transport(transport);
            if let Some(prefix) = prefix {
                client = client.model_id_prefix(prefix);
            }
            Ok((client, model))
        }
        Some(WireProviderProfile::CloudflareGateway) => {
            let model = model_str
                .parse::<Model>()
                .map_err(|error| format!("harness_build_failed: {error}"))?;
            let client = OpenAi::builder(auth)
                .responses_gateway(ResponsesGateway::cloudflare_gateway("relay", "relay"))
                .model(model)
                .host_transport(transport);
            Ok((client, model))
        }
        Some(WireProviderProfile::OpencodeGo {
            api: OpenAiGatewayApi::Responses,
        }) => {
            let model = model_str
                .parse::<Model>()
                .map_err(|error| format!("harness_build_failed: {error}"))?;
            let client = OpenAi::builder(auth)
                .responses_gateway(ResponsesGateway::opencode_go())
                .model(model)
                .host_transport(transport);
            Ok((client, model))
        }
        _ => {
            let model = model_str
                .parse::<Model>()
                .map_err(|error| format!("harness_build_failed: {error}"))?;
            let client = OpenAi::builder(auth)
                .transport(ResponsesTransport::Https)
                .store(false)
                .history(ResponsesHistory::FullReplay)
                .websocket_warmup(false)
                .host_transport(transport);
            Ok((client, model))
        }
    }
}

fn wire_turn_outcome(outcome: TurnOutcome) -> WireTurnOutcome {
    match outcome {
        TurnOutcome::Completed {
            response,
            usage,
            model,
            response_exceeded,
            stop_reason,
        } => WireTurnOutcome::Completed {
            response,
            usage,
            model,
            response_exceeded,
            stop_reason,
        },
        TurnOutcome::Cancelled { usage } => WireTurnOutcome::Cancelled { usage },
        TurnOutcome::Refused { reason } => WireTurnOutcome::Refused { reason },
        TurnOutcome::ProviderFailed {
            class,
            reason,
            charge,
            tool_called,
        } => WireTurnOutcome::ProviderFailed {
            class,
            reason,
            charge: match charge {
                FailedTurnCharge::Nothing => WireFailedTurnCharge::Nothing,
                FailedTurnCharge::Metered(usage) => WireFailedTurnCharge::Metered { usage },
                FailedTurnCharge::Unknown => WireFailedTurnCharge::Unknown,
            },
            tool_called,
        },
        TurnOutcome::Ambiguous { issued, evidence } => WireTurnOutcome::Ambiguous {
            issued: match issued {
                MayHaveIssued::ModelTokens => WireMayHaveIssued::ModelTokens,
                MayHaveIssued::ToolCall => WireMayHaveIssued::ToolCall,
                MayHaveIssued::PermissionGrant => WireMayHaveIssued::PermissionGrant,
            },
            evidence,
        },
    }
}
