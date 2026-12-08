//! Protocol-faithful in-process mock `kata-toolhost` v3 + `kata-harness` v1
//! peer over `tokio::io::duplex` implementing [`InteractiveProcess`].
//!
//! Used by host-free worker tests (`agent_turn_capsule`, `harness_relay_and_adapter`)
//! to drive the real [`kata_worker::harness_adapter::CapsuleHarnessAdapter`] and
//! [`kata_worker::harness_relay::HarnessModelRelay`] without pulling `kata-agent-nanocode`
//! or QuickJS into `kata-worker`.

#![allow(dead_code)]

use std::collections::VecDeque;
use std::future::Future;
use std::os::unix::process::ExitStatusExt as _;
use std::pin::Pin;
use std::process::ExitStatus;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use kata_agent::adapter::{InteractiveProcess, Signal};
use kata_harness_protocol::{
    Chunk, HarnessFrameDecoder, HarnessHello, HarnessToWorker, RelayedProtocol, WorkerToHarness,
    encode_harness_frame_chunks,
};
use kata_toolhost_protocol::{
    FRAME_HEADER_BYTES, Hello, RequestId, ToolhostFrame, WorkerFrame, body_len, decode_frame,
    encode_frame,
};
use kata_types::error::{KataError, KataResult};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, DuplexStream};
use tokio::sync::oneshot;

const DUPLEX_CAPACITY: usize = 256 * 1024;

/// Witness recorded by the mock capsule peer for external assertions.
#[derive(Clone, Debug)]
pub struct MockWitness {
    inner: Arc<WitnessInner>,
}

#[derive(Debug)]
struct WitnessInner {
    worker_frames: Mutex<Vec<WorkerFrame>>,
    harness_frames: Mutex<Vec<WorkerToHarness>>,
    raw_to_capsule: Mutex<Vec<u8>>,
    stdin_closed: AtomicBool,
    shutdown_received: AtomicBool,
    kill_received: AtomicBool,
    cancel_received: AtomicBool,
}

impl MockWitness {
    fn new() -> Self {
        Self {
            inner: Arc::new(WitnessInner {
                worker_frames: Mutex::new(Vec::new()),
                harness_frames: Mutex::new(Vec::new()),
                raw_to_capsule: Mutex::new(Vec::new()),
                stdin_closed: AtomicBool::new(false),
                shutdown_received: AtomicBool::new(false),
                kill_received: AtomicBool::new(false),
                cancel_received: AtomicBool::new(false),
            }),
        }
    }

    pub fn worker_frames(&self) -> Vec<WorkerFrame> {
        self.inner.worker_frames.lock().unwrap().clone()
    }

    pub fn harness_frames(&self) -> Vec<WorkerToHarness> {
        self.inner.harness_frames.lock().unwrap().clone()
    }

    pub fn raw_bytes_to_capsule(&self) -> Vec<u8> {
        self.inner.raw_to_capsule.lock().unwrap().clone()
    }

    pub fn stdin_closed(&self) -> bool {
        self.inner.stdin_closed.load(Ordering::Acquire)
    }

    pub fn shutdown_received(&self) -> bool {
        self.inner.shutdown_received.load(Ordering::Acquire)
    }

    pub fn kill_received(&self) -> bool {
        self.inner.kill_received.load(Ordering::Acquire)
    }

    pub fn cancel_received(&self) -> bool {
        self.inner.cancel_received.load(Ordering::Acquire)
    }
}

/// Decoded HTTP response observed by the mock harness from `HarnessModelRelay`.
#[derive(Clone, Debug)]
pub struct RelayedHttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// Decoded HTTP error frame observed by the mock harness from `HarnessModelRelay`.
#[derive(Clone, Debug)]
#[allow(clippy::struct_excessive_bools)]
pub struct RelayedHttpError {
    pub detail: String,
    pub retryable: bool,
    pub timeout: bool,
    pub unsent: bool,
    pub interrupted: bool,
}

/// Interactive handle given to each test's mock capsule task.
pub struct MockCapsulePeer {
    rx: DuplexStream,
    tx: DuplexStream,
    decoder: HarnessFrameDecoder,
    queued_harness: VecDeque<WorkerToHarness>,
    witness: MockWitness,
    exit_tx: Option<oneshot::Sender<ExitStatus>>,
    swallow_shutdown: bool,
}

impl MockCapsulePeer {
    /// Complete the standard Toolhost v3 + Harness v1 handshake and return the
    /// opening `WorkerToHarness::RunTurn` frame.
    pub async fn handshake_and_recv_run_turn(&mut self) -> Option<WorkerToHarness> {
        self.send_toolhost(&ToolhostFrame::Hello(Hello::current()))
            .await
            .ok()?;
        let start_id = match self.recv_toolhost().await? {
            WorkerFrame::StartHarness { id } => id,
            other => panic!("expected WorkerFrame::StartHarness, got {other:?}"),
        };
        self.send_toolhost(&ToolhostFrame::HarnessStarted {
            id: start_id,
            pid: 42,
        })
        .await
        .ok()?;
        self.send_harness(&HarnessToWorker::Hello(HarnessHello::current()))
            .await
            .ok()?;
        self.recv_harness().await
    }

    /// Configure whether `WorkerFrame::Shutdown` is swallowed (for timeout tests).
    pub fn set_swallow_shutdown(&mut self, swallow: bool) {
        self.swallow_shutdown = swallow;
    }

    pub async fn send_toolhost(&mut self, frame: &ToolhostFrame) -> std::io::Result<()> {
        let bytes = encode_frame(frame).expect("encode ToolhostFrame");
        self.tx.write_all(&bytes).await?;
        self.tx.flush().await
    }

    pub async fn send_harness(&mut self, frame: &HarnessToWorker) -> std::io::Result<()> {
        let chunks = encode_harness_frame_chunks(frame).expect("encode HarnessToWorker");
        for chunk in chunks {
            self.send_toolhost(&ToolhostFrame::Harness { data_b64: chunk })
                .await?;
        }
        Ok(())
    }

    pub async fn recv_toolhost(&mut self) -> Option<WorkerFrame> {
        let mut header = [0_u8; FRAME_HEADER_BYTES];
        let mut filled = 0;
        while filled < FRAME_HEADER_BYTES {
            match self.rx.read(&mut header[filled..]).await {
                Ok(0) | Err(_) => {
                    self.witness
                        .inner
                        .stdin_closed
                        .store(true, Ordering::Release);
                    return None;
                }
                Ok(n) => {
                    self.witness
                        .inner
                        .raw_to_capsule
                        .lock()
                        .unwrap()
                        .extend_from_slice(&header[filled..filled + n]);
                    filled += n;
                }
            }
        }
        let len = body_len(header).expect("valid worker frame header");
        let mut body = vec![0_u8; len];
        if self.rx.read_exact(&mut body).await.is_err() {
            self.witness
                .inner
                .stdin_closed
                .store(true, Ordering::Release);
            return None;
        }
        self.witness
            .inner
            .raw_to_capsule
            .lock()
            .unwrap()
            .extend_from_slice(&body);
        let frame: WorkerFrame = decode_frame(&body).expect("decode WorkerFrame");
        self.witness
            .inner
            .worker_frames
            .lock()
            .unwrap()
            .push(frame.clone());
        Some(frame)
    }

    /// Receive the next `WorkerToHarness` frame, automatically answering
    /// `WorkerFrame::Shutdown` with `ToolhostFrame::Bye` (unless `swallow_shutdown`).
    pub async fn recv_harness(&mut self) -> Option<WorkerToHarness> {
        loop {
            if let Some(frame) = self.queued_harness.pop_front() {
                return Some(frame);
            }
            let frame = self.recv_toolhost().await?;
            match frame {
                WorkerFrame::Harness { data_b64 } => {
                    let decoded: Vec<WorkerToHarness> = self
                        .decoder
                        .push_chunk(&data_b64)
                        .expect("decode WorkerToHarness chunk");
                    for msg in decoded {
                        if matches!(msg, WorkerToHarness::Cancel) {
                            self.witness
                                .inner
                                .cancel_received
                                .store(true, Ordering::Release);
                        }
                        self.witness
                            .inner
                            .harness_frames
                            .lock()
                            .unwrap()
                            .push(msg.clone());
                        self.queued_harness.push_back(msg);
                    }
                }
                WorkerFrame::Shutdown { id } => {
                    self.witness
                        .inner
                        .shutdown_received
                        .store(true, Ordering::Release);
                    if !self.swallow_shutdown {
                        let _ = self
                            .send_toolhost(&ToolhostFrame::Bye { id, reaped: 0 })
                            .await;
                        return None;
                    }
                }
                _ => {}
            }
        }
    }

    /// Finish the mock peer cleanly, waiting for `WorkerFrame::Shutdown` (and
    /// replying `Bye`) or stdin EOF.
    pub async fn drain_until_shutdown(mut self) {
        while let Some(frame) = self.recv_toolhost().await {
            if let WorkerFrame::Shutdown { id } = frame {
                self.witness
                    .inner
                    .shutdown_received
                    .store(true, Ordering::Release);
                if !self.swallow_shutdown {
                    let _ = self
                        .send_toolhost(&ToolhostFrame::Bye { id, reaped: 0 })
                        .await;
                    break;
                }
            }
        }
        self.finish_with_code(0);
    }

    /// Wait strictly until stdin EOF (or timeout) and exit with `code`.
    pub fn finish_with_code(mut self, code: i32) {
        if let Some(tx) = self.exit_tx.take() {
            let _ = tx.send(ExitStatus::from_raw((code & 0xff) << 8));
        }
    }

    /// Issue one HTTP request over the host relay and collect the full response
    /// (or `RelayedHttpError`), returning `Err(frame)` if `Cancel` or another
    /// unexpected frame arrived first.
    pub async fn http_request(
        &mut self,
        stream_id: u64,
        protocol: RelayedProtocol,
        method: &str,
        path_and_query: &str,
        headers: Vec<(String, String)>,
        body: &[u8],
    ) -> Result<Result<RelayedHttpResponse, RelayedHttpError>, Box<WorkerToHarness>> {
        self.send_harness(&HarnessToWorker::HttpRequestHead {
            stream_id,
            protocol,
            method: method.to_owned(),
            path_and_query: path_and_query.to_owned(),
            headers,
        })
        .await
        .expect("send HttpRequestHead");
        self.send_harness(&HarnessToWorker::HttpRequestChunk {
            stream_id,
            data_b64: Chunk::new(body.to_vec()).expect("valid Chunk"),
            end: true,
        })
        .await
        .expect("send HttpRequestChunk");

        let mut status: Option<u16> = None;
        let mut resp_headers = Vec::new();
        let mut resp_body = Vec::new();
        loop {
            match self.recv_harness().await {
                Some(WorkerToHarness::HttpResponseHead {
                    stream_id: sid,
                    status: st,
                    headers: hdrs,
                }) if sid == stream_id => {
                    status = Some(st);
                    resp_headers = hdrs;
                }
                Some(WorkerToHarness::HttpResponseChunk {
                    stream_id: sid,
                    data_b64,
                    end,
                }) if sid == stream_id => {
                    resp_body.extend_from_slice(data_b64.as_bytes());
                    if end {
                        return Ok(Ok(RelayedHttpResponse {
                            status: status.unwrap_or(200),
                            headers: resp_headers,
                            body: resp_body,
                        }));
                    }
                }
                Some(WorkerToHarness::HttpError {
                    stream_id: sid,
                    detail,
                    retryable,
                    timeout,
                    unsent,
                    interrupted,
                }) if sid == stream_id => {
                    return Ok(Err(RelayedHttpError {
                        detail,
                        retryable,
                        timeout,
                        unsent,
                        interrupted,
                    }));
                }
                Some(WorkerToHarness::Cancel) => {
                    return Err(Box::new(WorkerToHarness::Cancel));
                }
                Some(other) => {
                    return Err(Box::new(other));
                }
                None => {
                    return Ok(Err(RelayedHttpError {
                        detail: "peer stream closed".to_owned(),
                        retryable: false,
                        timeout: false,
                        unsent: false,
                        interrupted: true,
                    }));
                }
            }
        }
    }

    pub fn witness(&self) -> &MockWitness {
        &self.witness
    }
}

/// In-memory `InteractiveProcess` backed by `tokio::io::duplex`.
struct MockInteractiveProcess {
    stdin: Option<DuplexStream>,
    stdout: Option<DuplexStream>,
    exit_rx: Option<oneshot::Receiver<ExitStatus>>,
    exit_status: Option<ExitStatus>,
    kill_tx: Option<oneshot::Sender<()>>,
    witness: MockWitness,
    task: Option<tokio::task::JoinHandle<()>>,
}

#[async_trait]
impl InteractiveProcess for MockInteractiveProcess {
    fn take_stdin(&mut self) -> Option<Box<dyn AsyncWrite + Send + Unpin>> {
        self.stdin
            .take()
            .map(|s| Box::new(s) as Box<dyn AsyncWrite + Send + Unpin>)
    }

    fn take_stdout(&mut self) -> Option<Box<dyn AsyncRead + Send + Unpin>> {
        self.stdout
            .take()
            .map(|s| Box::new(s) as Box<dyn AsyncRead + Send + Unpin>)
    }

    fn take_stderr(&mut self) -> Option<Box<dyn AsyncRead + Send + Unpin>> {
        None
    }

    async fn signal(&mut self, signal: Signal) -> KataResult<()> {
        if matches!(signal, Signal::Kill | Signal::Terminate) {
            self.witness
                .inner
                .kill_received
                .store(true, Ordering::Release);
            if let Some(tx) = self.kill_tx.take() {
                let _ = tx.send(());
            }
            if let Some(task) = self.task.take() {
                task.abort();
            }
            self.exit_status = Some(ExitStatus::from_raw(9));
        }
        Ok(())
    }

    async fn wait(&mut self) -> KataResult<ExitStatus> {
        if let Some(status) = self.exit_status {
            return Ok(status);
        }
        if let Some(rx) = self.exit_rx.take() {
            let status = if let Ok(status) = rx.await {
                status
            } else {
                ExitStatus::from_raw(0)
            };
            self.exit_status = Some(status);
            Ok(status)
        } else {
            Err(KataError::Internal(
                "mock process already waited".to_owned(),
            ))
        }
    }
}

/// Start one in-process mock toolhost + harness capsule driving `handler`.
pub fn start<F, Fut>(handler: F) -> (Box<dyn InteractiveProcess>, MockWitness)
where
    F: FnOnce(MockCapsulePeer) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let (worker_stdin, peer_rx) = tokio::io::duplex(DUPLEX_CAPACITY);
    let (peer_tx, worker_stdout) = tokio::io::duplex(DUPLEX_CAPACITY);
    let (exit_tx, exit_rx) = oneshot::channel();
    let (kill_tx, mut kill_rx) = oneshot::channel();
    let witness = MockWitness::new();

    let peer = MockCapsulePeer {
        rx: peer_rx,
        tx: peer_tx,
        decoder: HarnessFrameDecoder::new(),
        queued_harness: VecDeque::new(),
        witness: witness.clone(),
        exit_tx: Some(exit_tx),
        swallow_shutdown: false,
    };

    let task = tokio::spawn(async move {
        let mut fut: Pin<Box<dyn Future<Output = ()> + Send>> = Box::pin(handler(peer));
        tokio::select! {
            () = &mut fut => {}
            _ = &mut kill_rx => {}
        }
    });

    let process = MockInteractiveProcess {
        stdin: Some(worker_stdin),
        stdout: Some(worker_stdout),
        exit_rx: Some(exit_rx),
        exit_status: None,
        kill_tx: Some(kill_tx),
        witness: witness.clone(),
        task: Some(task),
    };
    (Box::new(process), witness)
}

/// Wait briefly for a condition to hold on a witness (helper for async assertions).
pub async fn wait_until(timeout: Duration, mut pred: impl FnMut() -> bool) -> bool {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if pred() {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Helper request ID for tests building custom toolhost frames.
pub const fn req_id(n: u64) -> RequestId {
    RequestId(n)
}
