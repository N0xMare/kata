//! In-capsule model relay client and nanocode transports (ADR 0003 Stage S4).
//!
//! `kata-harness` runs inside the attempt's capsule with ZERO network sockets
//! and ZERO credentials. Every model HTTP request and WebSocket session leaves
//! the capsule as [`HarnessToWorker`] frames multiplexed by `stream_id: u64`
//! through [`RelayClient`], and answers arrive back as [`WorkerToHarness`]
//! frames demultiplexed by `stream_id`.
//!
//! Two transport adapters bridge nanocode's three backends onto [`RelayClient`]:
//! * [`RelayHostTransport`] (`nanocode_backend_codex::client::transport::host::HostTransport`):
//!   serves `OpenAiResponsesHttp`, `ChatGptSubscriptionHttp`, `OpenAiChatCompletions`
//!   over relayed HTTP, and `OpenAiResponsesWebSocket` / `ChatGptSubscriptionWebSocket`
//!   over relayed WebSocket (`WsConnect` / `WsSendText` / `WsRecvText` / `WsClose`).
//!   Because `OpenAiBuilder::host_transport` bypasses `ResponsesHttpLayer`,
//!   [`RelayHostTransport`] directly inspects `x-should-retry: false` on response
//!   heads and wraps every streaming body with [`SseCutWatcher`] so ADR 0003 §5
//!   M0 F3, attempt budgeting, and metering hold identically to host-side turns.
//! * [`RelayHttpSender`] (`nanocode_http::layer::Sender`): serves both
//!   `nanocode-backend-claude` (via `SenderTransport`, below `MessagesMark`) and
//!   `nanocode-backend-antigravity` (below `AntigravityWireSender`).

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use kata_harness_protocol::{
    Chunk, HarnessToWorker, MAX_CHUNK_BYTES, RelayedProtocol, WorkerToHarness, WsConnectErrorKind,
};
use nanocode_backend_codex::client::transport::host::{
    ConnectedHost, HostConnectRequest, HostConnection, HostConnectionMetadata, HostError,
    HostFuture, HostHttpBody, HostHttpResponse, HostMessage, HostTransport,
};
use nanocode_http::layer::{self, retry};
use nanocode_http::types::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use tokio::sync::{mpsc, oneshot};

use super::wire::{SseCutWatcher, Wire, sse_error_forbids_retry};

/// Headers stripped before leaving `kata-harness` so the capsule never sends
/// credentials, identity headers, hop-by-hop framing, or compressed-SSE
/// requests across the model relay.
const STRIPPED_OUTBOUND_HEADERS: &[&str] = &[
    "authorization",
    "x-api-key",
    "x-goog-api-key",
    "chatgpt-account-id",
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "upgrade",
    "accept-encoding",
];

/// Header prefixes stripped before leaving `kata-harness`.
const STRIPPED_OUTBOUND_PREFIXES: &[&str] = &["x-kata-", "cf-access-", "sec-websocket-"];

/// Header carrying Responses turn affinity across WebSocket metadata events.
const TURN_STATE_HEADER: &str = "x-codex-turn-state";

/// Structured HTTP error carried across [`RelayClient`] from `kata-worker`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub(crate) struct RelayHttpError {
    pub(crate) detail: String,
    pub(crate) retryable: bool,
    pub(crate) timeout: bool,
    pub(crate) unsent: bool,
    pub(crate) interrupted: bool,
}

impl RelayHttpError {
    fn into_layer_error(self) -> layer::Error {
        layer::Error::new(self.detail)
            .retryable(self.retryable)
            .timeout(self.timeout)
            .unsent(self.unsent)
            .interrupted(self.interrupted)
    }

    fn into_host_error(self) -> HostError {
        if self.interrupted {
            return HostError::Interrupted {
                detail: self.detail,
            };
        }
        HostError::Transport {
            detail: self.detail,
            reconnectable: self.retryable || self.timeout,
        }
    }
}

struct HttpHead {
    status_code: u16,
    headers: Vec<(String, String)>,
}

enum HttpBodyEvent {
    Chunk { bytes: Vec<u8>, end: bool },
    Error(RelayHttpError),
}

struct WsHead {
    status_code: u16,
    headers: Vec<(String, String)>,
}

enum WsEvent {
    Text(String),
    Closed(String),
}

struct HttpStreamSlot {
    head: Option<oneshot::Sender<Result<HttpHead, RelayHttpError>>>,
    body: mpsc::UnboundedSender<HttpBodyEvent>,
}

struct WsStreamSlot {
    connect: Option<oneshot::Sender<Result<WsHead, WsConnectErrorKind>>>,
    events: mpsc::UnboundedSender<WsEvent>,
    closed: Arc<AtomicBool>,
}

#[derive(Default)]
struct StreamTable {
    http: HashMap<u64, HttpStreamSlot>,
    ws: HashMap<u64, WsStreamSlot>,
}

/// Multiplexes concurrent relayed HTTP requests and WebSocket sessions over
/// the single `HarnessToWorker` / `WorkerToHarness` frame stream.
pub(crate) struct RelayClient {
    outbound: mpsc::Sender<HarnessToWorker>,
    streams: Arc<Mutex<StreamTable>>,
    disconnected: OnceLock<String>,
    next_stream_id: AtomicU64,
}

impl RelayClient {
    /// Create a relay client feeding outbound frames into `outbound`.
    pub(crate) fn new(outbound: mpsc::Sender<HarnessToWorker>) -> Arc<Self> {
        Arc::new(Self {
            outbound,
            streams: Arc::new(Mutex::new(StreamTable::default())),
            disconnected: OnceLock::new(),
            next_stream_id: AtomicU64::new(1),
        })
    }

    /// Demultiplex one inbound model-relay frame from `kata-worker`.
    pub(crate) fn handle_inbound(&self, frame: WorkerToHarness) {
        let mut table = lock(&self.streams);
        match frame {
            WorkerToHarness::HttpResponseHead {
                stream_id,
                status,
                headers,
            } => {
                if let Some(slot) = table.http.get_mut(&stream_id)
                    && let Some(tx) = slot.head.take()
                {
                    let _ = tx.send(Ok(HttpHead {
                        status_code: status,
                        headers,
                    }));
                }
            }
            WorkerToHarness::HttpResponseChunk {
                stream_id,
                data_b64,
                end,
            } => {
                let bytes = data_b64.into_bytes();
                if end {
                    if let Some(slot) = table.http.remove(&stream_id) {
                        let _ = slot.body.send(HttpBodyEvent::Chunk { bytes, end: true });
                    }
                } else if let Some(slot) = table.http.get(&stream_id) {
                    let _ = slot.body.send(HttpBodyEvent::Chunk { bytes, end: false });
                }
            }
            WorkerToHarness::HttpError {
                stream_id,
                detail,
                retryable,
                timeout,
                unsent,
                interrupted,
            } => {
                if let Some(mut slot) = table.http.remove(&stream_id) {
                    let err = RelayHttpError {
                        detail,
                        retryable,
                        timeout,
                        unsent,
                        interrupted,
                    };
                    if let Some(tx) = slot.head.take() {
                        let _ = tx.send(Err(err));
                    } else {
                        let _ = slot.body.send(HttpBodyEvent::Error(err));
                    }
                }
            }
            WorkerToHarness::WsConnected {
                stream_id,
                status,
                headers,
            } => {
                if let Some(slot) = table.ws.get_mut(&stream_id)
                    && let Some(tx) = slot.connect.take()
                {
                    let _ = tx.send(Ok(WsHead {
                        status_code: status,
                        headers,
                    }));
                }
            }
            WorkerToHarness::WsConnectError { stream_id, kind } => {
                if let Some(mut slot) = table.ws.remove(&stream_id) {
                    slot.closed.store(true, Ordering::Release);
                    if let Some(tx) = slot.connect.take() {
                        let _ = tx.send(Err(kind));
                    }
                }
            }
            WorkerToHarness::WsRecvText { stream_id, text } => {
                if let Some(slot) = table.ws.get(&stream_id) {
                    let _ = slot.events.send(WsEvent::Text(text));
                }
            }
            WorkerToHarness::WsClosed { stream_id, detail } => {
                if let Some(mut slot) = table.ws.remove(&stream_id) {
                    slot.closed.store(true, Ordering::Release);
                    if let Some(tx) = slot.connect.take() {
                        let _ = tx.send(Err(WsConnectErrorKind::Transport {
                            detail,
                            reconnectable: true,
                        }));
                    } else {
                        let _ = slot.events.send(WsEvent::Closed(detail));
                    }
                }
            }
            WorkerToHarness::RunTurn { .. }
            | WorkerToHarness::Cancel
            | WorkerToHarness::SteerTurn { .. } => {}
        }
    }

    /// Fail every active HTTP and WebSocket stream when the local relay link
    /// drops or breaks.
    pub(crate) fn disconnect(&self, reason: impl Into<String>) {
        let reason = reason.into();
        let _ = self.disconnected.set(reason.clone());
        let mut table = lock(&self.streams);
        for (_, mut slot) in table.http.drain() {
            let err = RelayHttpError {
                detail: reason.clone(),
                retryable: false,
                timeout: false,
                unsent: false,
                interrupted: false,
            };
            if let Some(tx) = slot.head.take() {
                let _ = tx.send(Err(err));
            } else {
                let _ = slot.body.send(HttpBodyEvent::Error(err));
            }
        }
        for (_, mut slot) in table.ws.drain() {
            slot.closed.store(true, Ordering::Release);
            if let Some(tx) = slot.connect.take() {
                let _ = tx.send(Err(WsConnectErrorKind::Transport {
                    detail: reason.clone(),
                    reconnectable: false,
                }));
            } else {
                let _ = slot.events.send(WsEvent::Closed(reason.clone()));
            }
        }
    }

    fn alloc_stream_id(&self) -> u64 {
        self.next_stream_id.fetch_add(1, Ordering::Relaxed)
    }

    async fn send_outbound(
        &self,
        frame: HarnessToWorker,
        unsent: bool,
    ) -> Result<(), RelayHttpError> {
        self.outbound.send(frame).await.map_err(|_| RelayHttpError {
            detail: self
                .disconnected
                .get()
                .cloned()
                .unwrap_or_else(|| "harness model relay channel closed".to_owned()),
            retryable: false,
            timeout: false,
            unsent,
            interrupted: false,
        })
    }

    /// Send one relayed HTTP request, streaming its body in `<= MAX_CHUNK_BYTES`
    /// chunks (`end: true` on the final chunk, even for empty bodies) and
    /// returning the response head plus a drop-cancelling body stream.
    async fn send_http(
        &self,
        protocol: RelayedProtocol,
        method: String,
        path_and_query: String,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    ) -> Result<(StatusCode, HeaderMap, RelayHttpBodyStream), RelayHttpError> {
        if let Some(reason) = self.disconnected.get() {
            return Err(RelayHttpError {
                detail: reason.clone(),
                retryable: false,
                timeout: false,
                unsent: true,
                interrupted: false,
            });
        }
        let stream_id = self.alloc_stream_id();
        let (head_tx, head_rx) = oneshot::channel();
        let (body_tx, body_rx) = mpsc::unbounded_channel();
        lock(&self.streams).http.insert(
            stream_id,
            HttpStreamSlot {
                head: Some(head_tx),
                body: body_tx,
            },
        );

        let mut guard =
            HttpCancelGuard::new(Arc::clone(&self.streams), self.outbound.clone(), stream_id);

        if let Err(err) = self
            .send_outbound(
                HarnessToWorker::HttpRequestHead {
                    stream_id,
                    protocol,
                    method,
                    path_and_query,
                    headers,
                },
                true,
            )
            .await
        {
            guard.disarm_and_remove();
            return Err(err);
        }

        if body.is_empty() {
            let chunk = Chunk::new(Vec::new()).expect("empty chunk fits MAX_CHUNK_BYTES");
            if let Err(err) = self
                .send_outbound(
                    HarnessToWorker::HttpRequestChunk {
                        stream_id,
                        data_b64: chunk,
                        end: true,
                    },
                    false,
                )
                .await
            {
                guard.disarm_and_remove();
                return Err(err);
            }
        } else {
            let total = body.len().div_ceil(MAX_CHUNK_BYTES);
            for (idx, slice) in body.chunks(MAX_CHUNK_BYTES).enumerate() {
                let end = idx + 1 == total;
                let chunk = Chunk::new(slice.to_vec()).expect("slice bounded by MAX_CHUNK_BYTES");
                if let Err(err) = self
                    .send_outbound(
                        HarnessToWorker::HttpRequestChunk {
                            stream_id,
                            data_b64: chunk,
                            end,
                        },
                        false,
                    )
                    .await
                {
                    guard.disarm_and_remove();
                    return Err(err);
                }
            }
        }

        let head = match head_rx.await {
            Ok(Ok(head)) => head,
            Ok(Err(err)) => {
                // Worker already closed this stream via `HttpError`.
                guard.disarm_only();
                return Err(err);
            }
            Err(_) => {
                guard.disarm_and_remove();
                return Err(RelayHttpError {
                    detail: self.disconnected.get().cloned().unwrap_or_else(|| {
                        "harness model relay closed before response head".to_owned()
                    }),
                    retryable: false,
                    timeout: false,
                    unsent: false,
                    interrupted: false,
                });
            }
        };

        let status = StatusCode::from_u16(head.status_code).map_err(|_| RelayHttpError {
            detail: format!("invalid relayed HTTP status code {}", head.status_code),
            retryable: false,
            timeout: false,
            unsent: false,
            interrupted: false,
        })?;
        let header_map = parse_response_headers(&head.headers);
        let stream = RelayHttpBodyStream {
            rx: body_rx,
            guard,
            finished: false,
        };
        Ok((status, header_map, stream))
    }

    /// Open a relayed Responses WebSocket connection.
    async fn ws_connect(
        &self,
        headers: Vec<(String, String)>,
    ) -> Result<(RelayWsConnection, u16, HeaderMap), WsConnectErrorKind> {
        if let Some(reason) = self.disconnected.get() {
            return Err(WsConnectErrorKind::Transport {
                detail: reason.clone(),
                reconnectable: false,
            });
        }
        let stream_id = self.alloc_stream_id();
        let (connect_tx, connect_rx) = oneshot::channel();
        let (events_tx, events_rx) = mpsc::unbounded_channel();
        let closed = Arc::new(AtomicBool::new(false));
        lock(&self.streams).ws.insert(
            stream_id,
            WsStreamSlot {
                connect: Some(connect_tx),
                events: events_tx,
                closed: Arc::clone(&closed),
            },
        );

        let conn = RelayWsConnection {
            stream_id,
            outbound: self.outbound.clone(),
            streams: Arc::clone(&self.streams),
            events: events_rx,
            closed,
        };

        if self
            .outbound
            .send(HarnessToWorker::WsConnect { stream_id, headers })
            .await
            .is_err()
        {
            // Never sent: remove without emitting WsClose.
            conn.mark_closed_locally();
            return Err(WsConnectErrorKind::Transport {
                detail: self
                    .disconnected
                    .get()
                    .cloned()
                    .unwrap_or_else(|| "harness model relay channel closed".to_owned()),
                reconnectable: false,
            });
        }

        let head = match connect_rx.await {
            Ok(Ok(head)) => head,
            Ok(Err(kind)) => {
                conn.mark_closed_locally();
                return Err(kind);
            }
            Err(_) => {
                conn.mark_closed_locally();
                return Err(WsConnectErrorKind::Transport {
                    detail: self.disconnected.get().cloned().unwrap_or_else(|| {
                        "harness model relay closed during WS handshake".to_owned()
                    }),
                    reconnectable: false,
                });
            }
        };
        let header_map = parse_response_headers(&head.headers);
        Ok((conn, head.status_code, header_map))
    }
}

/// Sends `HarnessToWorker::HttpCancel { stream_id }` when dropped before the
/// response body reaches `end: true` or terminal `HttpError`.
struct HttpCancelGuard {
    streams: Arc<Mutex<StreamTable>>,
    outbound: mpsc::Sender<HarnessToWorker>,
    stream_id: u64,
    armed: bool,
}

impl HttpCancelGuard {
    const fn new(
        streams: Arc<Mutex<StreamTable>>,
        outbound: mpsc::Sender<HarnessToWorker>,
        stream_id: u64,
    ) -> Self {
        Self {
            streams,
            outbound,
            stream_id,
            armed: true,
        }
    }

    const fn disarm_only(&mut self) {
        self.armed = false;
    }

    fn disarm_and_remove(&mut self) {
        self.armed = false;
        lock(&self.streams).http.remove(&self.stream_id);
    }
}

impl Drop for HttpCancelGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        lock(&self.streams).http.remove(&self.stream_id);
        send_best_effort(
            &self.outbound,
            HarnessToWorker::HttpCancel {
                stream_id: self.stream_id,
            },
        );
    }
}

/// Streaming HTTP response body backed by `WorkerToHarness::HttpResponseChunk`.
/// Dropping it before `end: true` sends `HarnessToWorker::HttpCancel`.
struct RelayHttpBodyStream {
    rx: mpsc::UnboundedReceiver<HttpBodyEvent>,
    guard: HttpCancelGuard,
    finished: bool,
}

impl RelayHttpBodyStream {
    async fn next_chunk(&mut self) -> Result<Option<Vec<u8>>, RelayHttpError> {
        loop {
            if self.finished {
                return Ok(None);
            }
            match self.rx.recv().await {
                Some(HttpBodyEvent::Chunk { bytes, end }) => {
                    if end {
                        self.finished = true;
                        self.guard.disarm_only();
                    }
                    if !bytes.is_empty() {
                        return Ok(Some(bytes));
                    }
                    if end {
                        return Ok(None);
                    }
                }
                Some(HttpBodyEvent::Error(err)) => {
                    self.finished = true;
                    self.guard.disarm_only();
                    return Err(err);
                }
                None => {
                    self.finished = true;
                    self.guard.disarm_only();
                    return Ok(None);
                }
            }
        }
    }
}

impl nanocode_sync::Stream for RelayHttpBodyStream {
    type Item = Result<Vec<u8>, layer::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = &mut *self;
        loop {
            if this.finished {
                return Poll::Ready(None);
            }
            match this.rx.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(HttpBodyEvent::Chunk { bytes, end })) => {
                    if end {
                        this.finished = true;
                        this.guard.disarm_only();
                    }
                    if !bytes.is_empty() {
                        return Poll::Ready(Some(Ok(bytes)));
                    }
                    if end {
                        return Poll::Ready(None);
                    }
                }
                Poll::Ready(Some(HttpBodyEvent::Error(err))) => {
                    this.finished = true;
                    this.guard.disarm_only();
                    return Poll::Ready(Some(Err(err.into_layer_error())));
                }
                Poll::Ready(None) => {
                    this.finished = true;
                    this.guard.disarm_only();
                    return Poll::Ready(None);
                }
            }
        }
    }
}

/// Active relayed WebSocket stream; emits `WsClose` on drop unless already closed.
struct RelayWsConnection {
    stream_id: u64,
    outbound: mpsc::Sender<HarnessToWorker>,
    streams: Arc<Mutex<StreamTable>>,
    events: mpsc::UnboundedReceiver<WsEvent>,
    closed: Arc<AtomicBool>,
}

impl RelayWsConnection {
    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    fn mark_closed_locally(&self) {
        self.closed.store(true, Ordering::Release);
        lock(&self.streams).ws.remove(&self.stream_id);
    }

    fn close_now(&self) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        lock(&self.streams).ws.remove(&self.stream_id);
        send_best_effort(
            &self.outbound,
            HarnessToWorker::WsClose {
                stream_id: self.stream_id,
            },
        );
    }

    async fn send_text(&self, text: String) -> Result<(), HostError> {
        if self.is_closed() {
            return Err(HostError::Transport {
                detail: "relayed WebSocket is closed".to_owned(),
                reconnectable: true,
            });
        }
        self.outbound
            .send(HarnessToWorker::WsSendText {
                stream_id: self.stream_id,
                text,
            })
            .await
            .map_err(|_| HostError::Transport {
                detail: "harness model relay closed while sending WebSocket frame".to_owned(),
                reconnectable: false,
            })
    }

    async fn recv(&mut self) -> Option<WsEvent> {
        self.events.recv().await
    }
}

impl Drop for RelayWsConnection {
    fn drop(&mut self) {
        self.close_now();
    }
}

// ── RelayHttpSender (Claude Messages & Google Antigravity/Gemini) ────────────

/// Credential-free `nanocode_http::layer::Sender` over [`RelayClient`], used
/// by both `ClaudeClient::with_transport(SenderTransport(...))` and
/// `AntigravityWireSender`.
pub(crate) struct RelayHttpSender {
    relay: Arc<RelayClient>,
    protocol: RelayedProtocol,
}

impl RelayHttpSender {
    pub(crate) const fn new(relay: Arc<RelayClient>, protocol: RelayedProtocol) -> Self {
        Self { relay, protocol }
    }
}

impl layer::Sender for RelayHttpSender {
    fn send(
        &self,
        request: layer::Request,
    ) -> layer::BoxFuture<'_, Result<layer::Response, layer::Error>> {
        let relay = Arc::clone(&self.relay);
        let protocol = self.protocol;
        Box::pin(async move {
            let path_and_query = extract_path_and_query(&request.url)
                .map_err(|detail| layer::Error::new(detail).unsent(true))?;
            let body = if let Some(bytes) = request.body.as_bytes() {
                bytes.as_ref().to_vec()
            } else {
                request
                    .body
                    .collect()
                    .await
                    .map_err(|err| err.unsent(true))?
                    .to_vec()
            };
            let method = request.method.as_str().to_owned();
            let headers = collect_relay_headers(&request.headers);
            let (status, resp_headers, stream) = relay
                .send_http(protocol, method, path_and_query, headers, body)
                .await
                .map_err(RelayHttpError::into_layer_error)?;
            Ok(layer::Response::new(status, resp_headers, Box::pin(stream)))
        })
    }
}

// ── RelayHostTransport (OpenAI Responses HTTP/WS & Chat Completions) ─────────

struct PooledWs {
    conn: RelayWsConnection,
    metadata: HostConnectionMetadata,
    turn_state: Option<String>,
    no_retry_on_cut: bool,
}

/// Credential-free `HostTransport` for `nanocode-backend-codex` over
/// [`RelayClient`].
///
/// Directly enforces M0 F3 (`x-should-retry: false` on response heads and
/// in-band SSE `"should_retry": false` sentinels) via [`Wire`] because
/// `OpenAiBuilder::host_transport` bypasses `ResponsesHttpLayer`.
///
/// When `use_websocket` is true (`OpenAiResponsesWebSocket` /
/// `ChatGptSubscriptionWebSocket`), bridges `http_body` over a persistent
/// relayed WebSocket (`WsConnect` / `WsSendText` / `WsRecvText` / `WsClose`)
/// because `nanocode-backend-codex` on native Linux rejects `host_transport`
/// combined with `ResponsesTransport::WebSocket`.
pub(crate) struct RelayHostTransport {
    relay: Arc<RelayClient>,
    wire: Arc<Wire>,
    use_websocket: bool,
    ws_pool: Arc<tokio::sync::Mutex<Option<PooledWs>>>,
}

impl RelayHostTransport {
    pub(crate) fn new(relay: Arc<RelayClient>, wire: Arc<Wire>, use_websocket: bool) -> Self {
        Self {
            relay,
            wire,
            use_websocket,
            ws_pool: Arc::new(tokio::sync::Mutex::new(None)),
        }
    }

    async fn send_http_common(
        &self,
        protocol: RelayedProtocol,
        request: HostConnectRequest<'_>,
        body: Vec<u8>,
    ) -> Result<HostHttpResponse, HostError> {
        let path_and_query = extract_path_and_query(request.endpoint())
            .map_err(|detail| HostError::new(detail).with_reconnectable(false))?;
        let http_headers = request.http_headers()?;
        let headers = collect_relay_headers(&http_headers);

        let (status, resp_headers, mut stream) = self
            .relay
            .send_http(protocol, "POST".to_owned(), path_and_query, headers, body)
            .await
            .map_err(RelayHttpError::into_host_error)?;

        let should_retry_false = retry::should_retry(&resp_headers) == Some(false);
        if should_retry_false {
            self.wire.set_inflight_no_retry_on_cut();
        }

        if !status.is_success() {
            let mut rejected = Vec::new();
            while let Some(chunk) = stream
                .next_chunk()
                .await
                .map_err(RelayHttpError::into_host_error)?
            {
                rejected.extend_from_slice(&chunk);
            }
            return Err(HostError::rejected(
                status.as_u16(),
                &resp_headers,
                String::from_utf8_lossy(&rejected),
            ));
        }

        let metadata = HostConnectionMetadata::from_response(status.as_u16(), &resp_headers);
        let body = CutWatchHostBody {
            inner: stream,
            watcher: SseCutWatcher::new(Arc::clone(&self.wire)),
        };
        Ok(HostHttpResponse {
            body: Box::new(body),
            metadata,
        })
    }

    async fn send_over_ws_bridge(
        &self,
        request: HostConnectRequest<'_>,
        body_bytes: Vec<u8>,
    ) -> Result<HostHttpResponse, HostError> {
        let socket_headers = collect_relay_headers(&request.socket_headers()?);

        // Reuse an already-open WebSocket if healthy, otherwise connect afresh.
        let mut pooled = {
            let mut guard = self.ws_pool.lock().await;
            guard.take().filter(|ws| !ws.conn.is_closed())
        };
        if pooled.is_none() {
            let (conn, status_code, resp_headers) = self
                .relay
                .ws_connect(socket_headers)
                .await
                .map_err(|kind| map_ws_connect_error(&self.wire, kind))?;
            let no_retry_on_cut = retry::should_retry(&resp_headers) == Some(false);
            let metadata = HostConnectionMetadata::from_response(status_code, &resp_headers);
            let turn_state = metadata.turn_state().map(str::to_owned);
            pooled = Some(PooledWs {
                conn,
                metadata,
                turn_state,
                no_retry_on_cut,
            });
        }
        let ws = pooled.expect("ws established above");
        if ws.no_retry_on_cut {
            self.wire.set_inflight_no_retry_on_cut();
        }

        let ws_text = encode_ws_response_create(&body_bytes, ws.turn_state.as_deref())?;
        ws.conn.send_text(ws_text).await?;

        let metadata = ws.metadata.clone();
        Ok(HostHttpResponse {
            body: Box::new(WsSseBridgeBody {
                ws: Some(ws),
                pool: Arc::clone(&self.ws_pool),
                wire: Arc::clone(&self.wire),
                done: false,
            }),
            metadata,
        })
    }
}

impl HostTransport for RelayHostTransport {
    fn connect<'a>(
        &'a self,
        request: HostConnectRequest<'a>,
    ) -> HostFuture<'a, Result<ConnectedHost, HostError>> {
        Box::pin(async move {
            let headers = collect_relay_headers(&request.socket_headers()?);
            let (conn, status_code, resp_headers) = self
                .relay
                .ws_connect(headers)
                .await
                .map_err(|kind| map_ws_connect_error(&self.wire, kind))?;
            if retry::should_retry(&resp_headers) == Some(false) {
                self.wire.set_inflight_no_retry_on_cut();
            }
            let metadata = HostConnectionMetadata::from_response(status_code, &resp_headers);
            Ok(ConnectedHost::new(
                RelayHostConnection {
                    conn,
                    wire: Arc::clone(&self.wire),
                },
                metadata,
            ))
        })
    }

    fn http<'a>(
        &'a self,
        request: HostConnectRequest<'a>,
        body: &'a str,
    ) -> HostFuture<'a, Result<HostHttpResponse, HostError>> {
        let protocol = if request
            .endpoint()
            .split('?')
            .next()
            .is_some_and(|path| path.ends_with("/chat/completions"))
        {
            RelayedProtocol::OpenAiChatCompletions
        } else {
            RelayedProtocol::OpenAiResponses
        };
        let bytes = body.as_bytes().to_vec();
        Box::pin(async move { self.send_http_common(protocol, request, bytes).await })
    }

    fn http_body<'a>(
        &'a self,
        request: HostConnectRequest<'a>,
        body: layer::RequestBody,
    ) -> HostFuture<'a, Result<HostHttpResponse, HostError>> {
        Box::pin(async move {
            let bytes = if let Some(raw) = body.as_bytes() {
                raw.as_ref().to_vec()
            } else {
                body.collect().await?.to_vec()
            };
            if self.use_websocket {
                self.send_over_ws_bridge(request, bytes).await
            } else {
                self.send_http_common(RelayedProtocol::OpenAiResponses, request, bytes)
                    .await
            }
        })
    }

    fn sleep<'a>(&'a self, _session_id: &'a str, duration: Duration) -> HostFuture<'a, ()> {
        Box::pin(tokio::time::sleep(duration))
    }
}

/// `HostConnection` wrapper for direct `HostTransport::connect` callers.
struct RelayHostConnection {
    conn: RelayWsConnection,
    wire: Arc<Wire>,
}

impl HostConnection for RelayHostConnection {
    fn send<'a>(&'a self, message: &'a str) -> HostFuture<'a, Result<(), HostError>> {
        let text = message.to_owned();
        Box::pin(async move { self.conn.send_text(text).await })
    }

    fn next(&mut self) -> HostFuture<'_, Result<HostMessage, HostError>> {
        Box::pin(async move {
            match self.conn.recv().await {
                Some(WsEvent::Text(text)) => {
                    if text.contains("should_retry")
                        && let Ok(val) = serde_json::from_str::<serde_json::Value>(&text)
                        && sse_error_forbids_retry(&val)
                    {
                        self.wire.set_inflight_no_retry_on_cut();
                    }
                    Ok(HostMessage::Text(text))
                }
                Some(WsEvent::Closed(detail)) => Ok(HostMessage::Closed { detail }),
                None => Ok(HostMessage::Closed {
                    detail: "relayed WebSocket stream ended".to_owned(),
                }),
            }
        })
    }

    fn is_closed(&self) -> bool {
        self.conn.is_closed()
    }

    fn close(&mut self) {
        self.conn.close_now();
    }
}

/// `HostHttpBody` wrapping [`RelayHttpBodyStream`] with [`SseCutWatcher`] so
/// in-band SSE `"should_retry": false` cut sentinels latch M0 F3 even without
/// `ResponsesHttpLayer`.
struct CutWatchHostBody {
    inner: RelayHttpBodyStream,
    watcher: SseCutWatcher,
}

impl HostHttpBody for CutWatchHostBody {
    fn next(&mut self) -> HostFuture<'_, Result<Option<Vec<u8>>, HostError>> {
        Box::pin(async move {
            if let Some(chunk) = self
                .inner
                .next_chunk()
                .await
                .map_err(RelayHttpError::into_host_error)?
            {
                self.watcher.inspect_chunk(&chunk);
                Ok(Some(chunk))
            } else {
                self.watcher.finish();
                Ok(None)
            }
        })
    }
}

/// Bridges WebSocket JSON text frames (`WsRecvText`) into SSE `data:` chunks
/// consumed by `ResponsesHttp`'s `SseDecoder`, returning the live WebSocket to
/// `pool` after `response.completed` so multi-step turns reuse one connection.
struct WsSseBridgeBody {
    ws: Option<PooledWs>,
    pool: Arc<tokio::sync::Mutex<Option<PooledWs>>>,
    wire: Arc<Wire>,
    done: bool,
}

impl HostHttpBody for WsSseBridgeBody {
    fn next(&mut self) -> HostFuture<'_, Result<Option<Vec<u8>>, HostError>> {
        Box::pin(async move {
            if self.done {
                return Ok(None);
            }
            let Some(ws) = self.ws.as_mut() else {
                self.done = true;
                return Ok(None);
            };
            match ws.conn.recv().await {
                Some(WsEvent::Text(text)) => {
                    let mut completed = false;
                    let mut failed = false;
                    if let Ok(val) = serde_json::from_str::<serde_json::Value>(&text) {
                        if sse_error_forbids_retry(&val) {
                            self.wire.set_inflight_no_retry_on_cut();
                        }
                        match val.get("type").and_then(serde_json::Value::as_str) {
                            Some("response.metadata") => {
                                if let Some(headers) =
                                    val.get("headers").and_then(serde_json::Value::as_object)
                                    && let Some(ts) = headers.iter().find_map(|(k, v)| {
                                        k.eq_ignore_ascii_case(TURN_STATE_HEADER)
                                            .then(|| v.as_str())
                                            .flatten()
                                    })
                                {
                                    ws.turn_state = Some(ts.to_owned());
                                }
                            }
                            Some("response.completed") => completed = true,
                            Some("response.failed" | "response.incomplete" | "error") => {
                                failed = true;
                            }
                            _ => {}
                        }
                    }
                    if completed {
                        self.done = true;
                        if let Some(ws) = self.ws.take() {
                            *self.pool.lock().await = Some(ws);
                        }
                    } else if failed {
                        self.done = true;
                        // Close failed WebSocket so any allowed retry connects fresh.
                        drop(self.ws.take());
                    }
                    Ok(Some(format_sse_data_frame(&text)))
                }
                Some(WsEvent::Closed(detail)) => {
                    self.done = true;
                    drop(self.ws.take());
                    Err(HostError::Transport {
                        detail,
                        reconnectable: true,
                    })
                }
                None => {
                    self.done = true;
                    drop(self.ws.take());
                    Err(HostError::Transport {
                        detail: "relayed WebSocket ended before terminal event".to_owned(),
                        reconnectable: true,
                    })
                }
            }
        })
    }
}

fn format_sse_data_frame(text: &str) -> Vec<u8> {
    let mut sse = Vec::with_capacity(text.len().saturating_add(16));
    for line in text.split('\n') {
        sse.extend_from_slice(b"data: ");
        sse.extend_from_slice(line.trim_end_matches('\r').as_bytes());
        sse.push(b'\n');
    }
    sse.push(b'\n');
    sse
}

fn encode_ws_response_create(
    body_bytes: &[u8],
    turn_state: Option<&str>,
) -> Result<String, HostError> {
    let mut value: serde_json::Value = serde_json::from_slice(body_bytes)
        .map_err(|error| HostError::new(format!("Responses request body is not JSON: {error}")))?;
    let obj = value
        .as_object_mut()
        .ok_or_else(|| HostError::new("Responses request body is not a JSON object"))?;
    obj.insert(
        "type".to_owned(),
        serde_json::Value::String("response.create".to_owned()),
    );
    if let Some(meta) = obj
        .get_mut("client_metadata")
        .and_then(serde_json::Value::as_object_mut)
    {
        meta.insert(
            "responses_lite".to_owned(),
            serde_json::Value::String("true".to_owned()),
        );
        if let Some(ts) = turn_state {
            meta.insert(
                "turn_state".to_owned(),
                serde_json::Value::String(ts.to_owned()),
            );
        }
    }
    serde_json::to_string(&value)
        .map_err(|error| HostError::new(format!("encoding response.create: {error}")))
}

fn map_ws_connect_error(wire: &Wire, kind: WsConnectErrorKind) -> HostError {
    match kind {
        WsConnectErrorKind::HandshakeRejected {
            status,
            headers,
            body,
        } => {
            let header_map = parse_response_headers(&headers);
            if retry::should_retry(&header_map) == Some(false) {
                wire.set_inflight_no_retry_on_cut();
            }
            HostError::rejected(status, &header_map, body)
        }
        WsConnectErrorKind::Transport {
            detail,
            reconnectable,
        } => HostError::Transport {
            detail,
            reconnectable,
        },
        WsConnectErrorKind::Interrupted { detail } => HostError::Interrupted { detail },
    }
}

/// Extract a canonical leading-`/` `path_and_query` from a URL without ever
/// carrying scheme, authority, credentials, or dot-traversal segments.
pub(crate) fn extract_path_and_query(url: &str) -> Result<String, String> {
    let without_fragment = url.split('#').next().unwrap_or(url);
    let path_and_query = if let Some((_, after_scheme)) = without_fragment.split_once("://") {
        match after_scheme.find(['/', '?']) {
            Some(idx) => {
                let tail = &after_scheme[idx..];
                if tail.starts_with('?') {
                    format!("/{tail}")
                } else {
                    tail.to_owned()
                }
            }
            None => "/".to_owned(),
        }
    } else if without_fragment.starts_with('/') {
        without_fragment.to_owned()
    } else {
        return Err(format!(
            "relayed request URL `{url}` has neither a scheme nor a leading `/`"
        ));
    };

    if !path_and_query.starts_with('/')
        || path_and_query.contains("..")
        || path_and_query.contains('@')
        || path_and_query.contains("://")
        || path_and_query
            .bytes()
            .any(|b| b == 0 || b == b'\r' || b == b'\n')
    {
        return Err(format!(
            "refusing unsafe relayed path_and_query `{path_and_query}`"
        ));
    }
    Ok(path_and_query)
}

fn collect_relay_headers(headers: &HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .filter_map(|(name, value)| {
            let lower = name.as_str().to_ascii_lowercase();
            if STRIPPED_OUTBOUND_HEADERS.contains(&lower.as_str())
                || STRIPPED_OUTBOUND_PREFIXES
                    .iter()
                    .any(|prefix| lower.starts_with(prefix))
            {
                return None;
            }
            let text = value.to_str().ok()?;
            Some((lower, text.to_owned()))
        })
        .collect()
}

fn parse_response_headers(headers: &[(String, String)]) -> HeaderMap {
    let mut map = HeaderMap::new();
    for (name, value) in headers {
        if let (Ok(hname), Ok(hval)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_str(value),
        ) {
            map.append(hname, hval);
        }
    }
    map
}

fn send_best_effort(outbound: &mpsc::Sender<HarnessToWorker>, frame: HarnessToWorker) {
    match outbound.try_send(frame) {
        Ok(()) | Err(mpsc::error::TrySendError::Closed(_)) => {}
        Err(mpsc::error::TrySendError::Full(frame)) => {
            if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                let outbound = outbound.clone();
                drop(runtime.spawn(async move {
                    let _ = outbound.send(frame).await;
                }));
            }
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nanocode_http::layer::Sender as _;
    use nanocode_sync::StreamExt as _;

    #[test]
    fn extract_path_and_query_strips_authority_and_refuses_traversal() {
        assert_eq!(
            extract_path_and_query("https://api.openai.com/v1/responses").unwrap(),
            "/v1/responses"
        );
        assert_eq!(
            extract_path_and_query("https://api.anthropic.com/v1/messages?beta=true").unwrap(),
            "/v1/messages?beta=true"
        );
        assert_eq!(
            extract_path_and_query(
                "https://relay.invalid/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse"
            )
            .unwrap(),
            "/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse"
        );
        assert!(extract_path_and_query("https://evil.test/../secret").is_err());
        assert!(extract_path_and_query("https://evil.test/v1@attacker").is_err());
        assert!(extract_path_and_query("relative/path").is_err());
    }

    #[test]
    fn collect_relay_headers_drops_credentials_and_hop_by_hop_headers() {
        let mut headers = HeaderMap::new();
        headers.insert("authorization", HeaderValue::from_static("Bearer secret"));
        headers.insert("x-api-key", HeaderValue::from_static("sk-ant-secret"));
        headers.insert("x-goog-api-key", HeaderValue::from_static("AIza-secret"));
        headers.insert("chatgpt-account-id", HeaderValue::from_static("acct-1"));
        headers.insert("x-kata-node-sig", HeaderValue::from_static("deadbeef"));
        headers.insert("cf-access-client-secret", HeaderValue::from_static("cfsec"));
        headers.insert("accept-encoding", HeaderValue::from_static("gzip"));
        headers.insert("anthropic-version", HeaderValue::from_static("2023-06-01"));
        headers.insert("content-type", HeaderValue::from_static("application/json"));

        let relayed = collect_relay_headers(&headers);
        assert_eq!(
            relayed,
            vec![
                ("anthropic-version".to_owned(), "2023-06-01".to_owned()),
                ("content-type".to_owned(), "application/json".to_owned()),
            ]
        );
    }

    #[tokio::test]
    async fn relay_http_streams_large_request_in_64kib_chunks_and_cancels_on_body_drop() {
        let (tx, mut rx) = mpsc::channel(32);
        let relay = RelayClient::new(tx);
        let sender = RelayHttpSender::new(Arc::clone(&relay), RelayedProtocol::AnthropicMessages);

        // 130 KiB body -> 3 chunks (64 KiB, 64 KiB, 2 KiB with end=true).
        let big_body = vec![b'a'; (MAX_CHUNK_BYTES * 2) + 2048];
        let send_task = tokio::spawn(async move {
            sender
                .send(layer::Request {
                    method: nanocode_http::Method::POST,
                    url: "https://api.anthropic.com/v1/messages".to_owned(),
                    headers: HeaderMap::new(),
                    body: big_body.into(),
                })
                .await
        });

        let head = rx.recv().await.expect("HttpRequestHead");
        let stream_id = match head {
            HarnessToWorker::HttpRequestHead {
                stream_id,
                protocol,
                method,
                path_and_query,
                ..
            } => {
                assert_eq!(protocol, RelayedProtocol::AnthropicMessages);
                assert_eq!(method, "POST");
                assert_eq!(path_and_query, "/v1/messages");
                stream_id
            }
            other => panic!("expected HttpRequestHead, got {other:?}"),
        };

        let mut received = Vec::new();
        let mut chunk_count = 0;
        loop {
            match rx.recv().await.expect("HttpRequestChunk") {
                HarnessToWorker::HttpRequestChunk {
                    stream_id: id,
                    data_b64,
                    end,
                } => {
                    assert_eq!(id, stream_id);
                    assert!(data_b64.as_bytes().len() <= MAX_CHUNK_BYTES);
                    received.extend_from_slice(data_b64.as_bytes());
                    chunk_count += 1;
                    if end {
                        break;
                    }
                }
                other => panic!("expected HttpRequestChunk, got {other:?}"),
            }
        }
        assert_eq!(chunk_count, 3);
        assert_eq!(received.len(), (MAX_CHUNK_BYTES * 2) + 2048);

        // Answer head + first non-terminal chunk, then drop body -> must emit HttpCancel.
        relay.handle_inbound(WorkerToHarness::HttpResponseHead {
            stream_id,
            status: 200,
            headers: vec![("content-type".to_owned(), "text/event-stream".to_owned())],
        });
        relay.handle_inbound(WorkerToHarness::HttpResponseChunk {
            stream_id,
            data_b64: Chunk::new(b"data: part1\n\n".to_vec()).unwrap(),
            end: false,
        });

        let mut response = send_task.await.unwrap().expect("HTTP 200 response");
        let first = response.body.next().await.unwrap().unwrap();
        assert_eq!(first, b"data: part1\n\n");
        drop(response);

        let cancel = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("HttpCancel within 2s")
            .expect("frame");
        assert_eq!(cancel, HarnessToWorker::HttpCancel { stream_id });
    }

    #[tokio::test]
    async fn relay_host_transport_latches_m0_f3_on_header_and_inband_sentinel() {
        let (tx, mut rx) = mpsc::channel(32);
        let relay = RelayClient::new(tx);
        let wire = Arc::new(Wire::default());
        let transport = RelayHostTransport::new(Arc::clone(&relay), Arc::clone(&wire), false);

        let task = tokio::spawn({
            let transport = Arc::new(transport);
            async move {
                let req = HostConnectRequest::new(
                    "https://api.openai.com/v1/responses",
                    "",
                    None,
                    false,
                    "sess-1",
                    None,
                );
                let mut resp = transport.http(req, r#"{"model":"gpt-5.4"}"#).await.unwrap();
                let mut out = Vec::new();
                while let Some(chunk) = resp.body.next().await.unwrap() {
                    out.extend_from_slice(&chunk);
                }
                out
            }
        });

        let stream_id = match rx.recv().await.unwrap() {
            HarnessToWorker::HttpRequestHead { stream_id, .. } => stream_id,
            other => panic!("unexpected {other:?}"),
        };
        let _ = rx.recv().await.unwrap(); // chunk end=true

        // Deliver 200 without header, then an in-band SSE cut sentinel with should_retry: false.
        relay.handle_inbound(WorkerToHarness::HttpResponseHead {
            stream_id,
            status: 200,
            headers: vec![("content-type".to_owned(), "text/event-stream".to_owned())],
        });
        relay.handle_inbound(WorkerToHarness::HttpResponseChunk {
            stream_id,
            data_b64: Chunk::new(
                b"data: {\"type\":\"error\",\"error\":{\"code\":\"slice_revoked\",\"should_retry\":false}}\n\n".to_vec(),
            )
            .unwrap(),
            end: true,
        });

        let _ = task.await.unwrap();
        assert!(
            wire.take_inflight_no_retry_on_cut(),
            "in-band SSE should_retry:false sentinel must latch inflight_no_retry_on_cut"
        );
    }
}
