//! The toolhost's loop: one task that owns every session and the optional
//! in-capsule `kata-harness`, answering every frame in the order received.
//!
//! # Tasks and order
//!
//! A reader task decodes stdin into ordinary frames (`frames`) and control
//! signals (`Shutdown`, worker `KillAll`, and stdin EOF on `control`); a writer
//! task encodes the outbound queue onto stdout; each session has two output
//! pumps and a stdin writer; when `StartHarness` spawns `kata-harness` over a
//! `CLOEXEC` socketpair, a reader/writer task pair serves `LocalToToolhost` /
//! `LocalFromToolhost` (with separate `relay_out` and `tool_out` queues so a
//! flooding tool child cannot starve relayed frames). The loop owns the session
//! table and harness state, and it alone writes `Started`, `Exited`,
//! `HarnessStarted`, `HarnessExited`, `Done` and `Bye`, so the order the
//! protocol promises holds by construction:
//!
//! * a session's `Started` is queued before its pumps can queue an `Output` (the
//!   queue slot is reserved before the process spawns);
//! * a pump queues its last `Output` before it reports its pipe closed, and the
//!   loop queues `Exited` only after both pipes closed AND the reaper collected
//!   the exit status, so `Exited` follows every `Output` of its session;
//! * `HarnessStarted` is queued before any `ToolhostFrame::Harness` or
//!   `HarnessExited`;
//! * `HarnessExited` is queued only after BOTH the harness socketpair reader
//!   reaches EOF (every outbound `Relay` chunk already queued to worker stdout)
//!   AND the reaper collects `harness_pid`'s exit status;
//! * a harness-originated `KillAll` excludes `(harness_pid, starttime)` and its
//!   entire transitive subtree (only while the harness is still unreaped) so
//!   `kata-harness` survives to receive `Done` and emit `TurnFinished`, while a
//!   worker-originated `KillAll`, `Shutdown`, stdin EOF, or broken stdout kills
//!   EVERY descendant including `kata-harness` and its children (and immediately
//!   preempts any in-flight harness `KillAll`);
//! * `KillAll`'s `Done` and `Shutdown`'s `Bye` are queued only once `/proc`
//!   shows no non-excluded descendant of this process, every pending outbound
//!   frame has drained, and every session that was live has queued its `Exited`
//!   (plus `HarnessExited` for full kills);
//! * a kill that gave up writes its `Error` (if any) as the last frame: the
//!   writer takes it ahead of the queue and writes nothing after it.
//!
//! # A kill that cannot finish
//!
//! A descendant can stay listed whatever is sent to it: a zombie its tracer
//! has not waited on cannot be reaped by its parent, and a process in an
//! uninterruptible sleep dies only when the sleep ends. So a `KillAll` (and the
//! kill `Shutdown`, the end of stdin and a broken stdout begin with) walks
//! `/proc` on a backoff, [`FIRST_KILL_PASS`] doubling to [`LAST_KILL_PASS`], and
//! gives up at [`KILL_ALL_DEADLINE`]. Between walks it only reaps, pumps, and
//! drains outbound slots, so a SIGCHLD flood costs `waitpid` calls, never walks.
//! A worker that stopped reading stdout cannot hold the kill past its deadline
//! either: any pending outbound frame or `Exited`/`HarnessExited` the full queue
//! cannot take by then is not queued, and the kill gives up rather than
//! claiming `Done` or `Bye`.
//!
//! Given up, it claims nothing: no `Done` and no `Bye`. A worker `KillAll` or
//! `Shutdown` is answered `Error` with its id, naming the pids still listed and
//! the sessions whose `Exited` was never queued; the end of stdin and a broken
//! stdout are answered nothing. That `Error` goes to the writer ahead of the
//! queue, as the last frame: no frame is read or answered after it, and no
//! `Output` still queued, or still to be read from a session's pipe, is written.
//! The toolhost then waits at most [`LAST_FRAME_GRACE`] for the `Error` to reach
//! stdout (written whole, or not at all if the writer is stuck on a frame a
//! stalled worker never reads) and exits [`crate::EXIT_UNKILLED`].
//!
//! # Backpressure and deadlock freedom
//!
//! No non-kill handler in `Host::serve` awaits any outbound channel. Every
//! outbound stall (`self.out`, `live.relay_out`, `live.tool_out`) is parked in
//! bounded per-direction queues and drained through `tokio::select!` alongside
//! `control_rx` (`Shutdown`, worker `KillAll`, stdin EOF), `events_rx`
//! (`StdoutBroken`, `StreamClosed`, `HarnessBroken`), and `sigchld`:
//!
//! * when the worker stops reading stdout, `pending_worker` caps harness
//!   `Relay` intake to one frame while `control_rx` stays active, so `Shutdown`,
//!   worker `KillAll`, and stdin EOF always preempt and finish within
//!   [`KILL_ALL_DEADLINE`] + [`LAST_FRAME_GRACE`];
//! * when `kata-harness` stops reading fd 0 while worker floods `Harness`
//!   chunks, `pending_relay` grants a short [`HARNESS_STALL_GRACE`] for healthy
//!   bursts; if the harness makes zero progress, the toolhost aborts the wedged
//!   socketpair writer, reports one `harness_stalled` `Error`, and drains
//!   subsequent flooded chunks without blocking stdin so `Shutdown`/`KillAll`/EOF
//!   behind them always arrive;
//! * when `kata-harness` stops reading fd 0 while its own tool child floods
//!   stdout, `pending_tool` absorbs local `Exited`/tool answers without blocking
//!   `Host::serve`, so `Shutdown`/worker `KillAll`/EOF abort the socketpair
//!   writer (waking every blocked tool pump), kill every descendant, and exit
//!   cleanly;
//! * a tool process that stops reading its stdin holds at most
//!   `session::STDIN_QUEUE` chunks beyond the one being written, and a `Stdin`
//!   its full queue cannot take is answered `Error` naming the session, its
//!   bytes dropped.

use std::collections::{HashMap, VecDeque};
use std::os::fd::AsFd as _;
use std::time::Duration;

use kata_toolhost_protocol::{
    Chunk, FRAME_HEADER_BYTES, FrameError, Hello, LocalFromToolhost, LocalToToolhost, RequestId,
    SessionId, SignalKind, ToolhostFrame, WorkerFrame, body_len, decode_frame, encode_frame,
};
use rustix::process::{Pid, Signal, WaitStatus};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::unix::pipe;
use tokio::sync::{mpsc, oneshot};

use crate::files;
use crate::harness::{self, HarnessInbound};
use crate::procs;
use crate::session::{self, Event, ReservedToolSlot, ToolSink};

/// The most sessions live at once: nanocode's own cap on unified-exec
/// processes. Beyond it an `Exec` answers `SpawnFailed` with EAGAIN; the
/// capsule's `pids.max` is the kernel's bound regardless.
const MAX_SESSIONS: usize = 64;

/// The outbound queue's depth, in frames.
const OUTBOUND_FRAMES: usize = 8;

/// Maximum queued worker outbound frames before ordinary worker frame intake
/// pauses (control frames on `control_rx` NEVER pause).
const MAX_PENDING_WORKER: usize = 8;

/// How long a single backpressured `WorkerFrame::Harness` waits for a free slot
/// in the already-full 64-frame harness outbound queue (+ kernel socketpair
/// buffer) before declaring the harness stalled so stdin floods cannot wedge
/// a sequential worker ahead of `Shutdown`/`KillAll`/EOF.
const HARNESS_STALL_GRACE: Duration = Duration::from_millis(250);

/// The wait between a kill's first two `/proc` walks; each later wait doubles,
/// up to [`LAST_KILL_PASS`].
const FIRST_KILL_PASS: Duration = Duration::from_millis(10);

/// The longest wait between two `/proc` walks of one kill.
const LAST_KILL_PASS: Duration = Duration::from_millis(250);

/// How long a kill walks `/proc` before it gives up (see "A kill that cannot
/// finish"). Under the worker's 5 s wait for a `KillAll`'s answer, so the worker
/// reads the `Error` naming what stayed rather than its own timeout.
const KILL_ALL_DEADLINE: Duration = Duration::from_secs(3);

/// How long a kill that gave up waits for its last frame to reach stdout
/// before the toolhost exits. With [`KILL_ALL_DEADLINE`], under the worker's 5 s
/// wait for a `KillAll`'s answer.
const LAST_FRAME_GRACE: Duration = Duration::from_secs(1);

/// The most pids an [`Unkilled`] message names.
const NAMED_PIDS: usize = 16;

/// How long a clean exit waits for the outbound queue to drain to stdout.
const FLUSH_GRACE: Duration = Duration::from_secs(5);

/// `SpawnFailed` / `HarnessSpawnFailed` errnos the toolhost itself decides.
const EAGAIN: i32 = 11;
const EEXIST: i32 = 17;

/// How the loop ended.
pub(crate) enum End {
    /// Stdin ended or a `Shutdown` arrived; every process was killed and reaped.
    Clean,
    /// Stdout broke; every process was killed and reaped.
    StdoutBroken,
    /// A kill gave up at [`KILL_ALL_DEADLINE`]: some process this toolhost
    /// started may still be listed, or a session's `Exited` was never queued.
    Unkilled,
}

/// Who issued a tool request (`Worker` over stdio, or `Harness` over the
/// in-capsule socketpair).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Origin {
    Worker,
    Harness,
}

/// What a kill that gave up left: the descendants its last `/proc` walk
/// listed, the sessions whose `Exited` was never queued, and whether outbound
/// frames (`HarnessExited`, queued frames, or `Done`/`Bye`) could not flush.
struct Unkilled {
    listed: Vec<i32>,
    sessions: Vec<SessionId>,
    pending_frames: bool,
}

impl std::fmt::Display for Unkilled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let named = &self.listed[..self.listed.len().min(NAMED_PIDS)];
        let sessions: Vec<u32> = self.sessions.iter().map(|session| session.0).collect();
        write!(
            f,
            "the kill gave up after {KILL_ALL_DEADLINE:?}: /proc still lists {} descendant(s) \
             of this toolhost (pids {named:?}{}), session(s) {sessions:?} never \
             queued their Exited{}, and this toolhost exits so the capsule's pid namespace ends \
             them, writing nothing after this",
            self.listed.len(),
            if named.len() < self.listed.len() {
                ", …"
            } else {
                ""
            },
            if self.pending_frames {
                ", and pending outbound frame(s) did not flush"
            } else {
                ""
            },
        )
    }
}

/// High-priority worker lifecycle controls that never sit behind a stalled
/// harness or full outbound pipe.
enum Control {
    KillAll { id: RequestId },
    Shutdown { id: RequestId },
    End,
}

/// Ordinary frames handed from the stdin reader to the loop.
enum Inbound {
    Frame(WorkerFrame),
    /// A frame the codec refused, answered `Error`.
    Refused(String),
}

/// A worker-originated spawn deferred until `self.out` has a free slot so its
/// `Started`/`HarnessStarted` strictly precedes any output or relay frame.
enum DeferredWorker {
    StartHarness { id: RequestId },
    Exec(OwnedExec),
}

/// Owned copy of a `WorkerFrame::Exec` request when deferred for a queue slot.
struct OwnedExec {
    id: RequestId,
    session: SessionId,
    shell: Option<String>,
    login: bool,
    script: String,
    workdir: Option<String>,
}

impl OwnedExec {
    fn as_request(&self) -> session::Request<'_> {
        session::Request {
            session: self.session,
            shell: self.shell.as_deref(),
            login: self.login,
            script: &self.script,
            workdir: self.workdir.as_deref(),
        }
    }
}

/// Outcome of [`Host::kill_all_until`].
enum KillOutcome {
    Ok(u32),
    Err(Unkilled),
    /// A scoped harness `KillAll` was preempted by a worker control frame.
    Preempted(Option<Control>),
    /// A scoped harness `KillAll` was preempted by `StdoutBroken`.
    StdoutBroken,
}

/// A session that has not yet written its `Exited`.
struct Live {
    pid: i32,
    origin: Origin,
    /// Output pipes not yet at EOF: 2 at spawn.
    open: u8,
    status: Option<WaitStatus>,
    /// `None` once a `Stdin` closed it.
    stdin: Option<mpsc::Sender<Vec<u8>>>,
}

/// The one optional `kata-harness` child in this toolhost lifetime.
struct LiveHarness {
    pid: i32,
    /// `/proc/<pid>/stat` start time captured at spawn so a recycled PID can
    /// never be excluded by a scoped `KillAll`.
    start_time: Option<u64>,
    /// Worker->harness `Relay` outbound queue; `None` once closed, stalled, or torn down.
    relay_out: Option<mpsc::Sender<LocalFromToolhost>>,
    /// At most one backpressured `Relay` frame waiting for `relay_out` room,
    /// bounded by its [`HARNESS_STALL_GRACE`] deadline.
    pending_relay: Option<(LocalFromToolhost, tokio::time::Instant)>,
    /// Local tool reply outbound queue; `None` once closed, stalled, or torn down.
    tool_out: Option<mpsc::Sender<LocalFromToolhost>>,
    /// Bounded local tool replies waiting for `tool_out` room (`harness.inbound`
    /// pauses whenever non-empty, so at most `MAX_SESSIONS` `Exited` frames + 1
    /// reply can wait here).
    pending_tool: VecDeque<LocalFromToolhost>,
    /// At most one harness `Exec` waiting for a `tool_out` slot so `Started`
    /// precedes any `Output`.
    deferred_tool: Option<OwnedExec>,
    /// Writer task handle, aborted on stall or full teardown to unblock any
    /// wedged socketpair `write_all` and wake blocked tool pumps immediately.
    writer: Option<tokio::task::JoinHandle<()>>,
    /// True once `HARNESS_STALL_GRACE` elapsed with zero socketpair progress;
    /// subsequent flooded `WorkerFrame::Harness` chunks drop without blocking.
    stalled: bool,
    /// Inbound frames from the harness socketpair reader; `None` once EOF arrived.
    inbound: Option<mpsc::Receiver<HarnessInbound>>,
    stream_closed: bool,
    status: Option<WaitStatus>,
}

impl LiveHarness {
    fn close_outbound(&mut self) {
        self.relay_out = None;
        self.tool_out = None;
        self.pending_relay = None;
        self.pending_tool.clear();
        self.deferred_tool = None;
        if let Some(writer) = self.writer.take() {
            writer.abort();
        }
    }
}

enum HarnessState {
    NeverStarted,
    Running(Box<LiveHarness>),
    Exited,
}

struct Host {
    out: mpsc::Sender<ToolhostFrame>,
    /// Bounded FIFO queue of frames waiting for `self.out` room so no non-kill
    /// handler ever blocks `Host::serve` on worker stdout backpressure.
    pending_worker: VecDeque<ToolhostFrame>,
    /// At most one worker `Exec` or `StartHarness` waiting for a `self.out` slot.
    deferred_worker: Option<DeferredWorker>,
    /// The writer's last frame: `Some(frame)` is written ahead of the queue and
    /// ends the writer, `None` ends it at once. Taken by a kill that gave up;
    /// dropped unsent on any other end, which lets the writer drain the queue.
    last: Option<oneshot::Sender<Option<ToolhostFrame>>>,
    /// The deadline of the kill in progress, which bounds every frame it queues.
    kill_by: Option<tokio::time::Instant>,
    events: mpsc::UnboundedSender<Event>,
    events_rx: mpsc::UnboundedReceiver<Event>,
    sigchld: tokio::signal::unix::Signal,
    sessions: HashMap<SessionId, Live>,
    pids: HashMap<i32, SessionId>,
    harness: HarnessState,
    stdout_broken: bool,
}

/// Serve the protocol until stdin ends, a `Shutdown` arrives, stdout breaks or
/// a kill gives up (see "A kill that cannot finish").
///
/// # Errors
/// A start that cannot be made safe, before the `Hello`: stdin or stdout is not
/// a pipe, or the SIGCHLD stream cannot be installed.
pub(crate) async fn run() -> Result<End, String> {
    let stdin = std::io::stdin()
        .as_fd()
        .try_clone_to_owned()
        .and_then(pipe::Receiver::from_owned_fd)
        .map_err(|error| format!("stdin is not a pipe this toolhost can read ({error})"))?;
    let stdout = std::io::stdout()
        .as_fd()
        .try_clone_to_owned()
        .and_then(pipe::Sender::from_owned_fd)
        .map_err(|error| format!("stdout is not a pipe this toolhost can write ({error})"))?;
    // Installed before any child exists, so no exit is missed.
    let sigchld = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::child())
        .map_err(|error| format!("the SIGCHLD stream could not be installed ({error})"))?;
    let (out, out_rx) = mpsc::channel(OUTBOUND_FRAMES);
    let (last, last_rx) = oneshot::channel();
    let (events, events_rx) = mpsc::unbounded_channel();
    let writer = tokio::spawn(write_frames(stdout, out_rx, last_rx, events.clone()));
    let (frames_tx, frames) = mpsc::channel(1);
    let (control_tx, control_rx) = mpsc::unbounded_channel();
    tokio::spawn(read_frames(stdin, frames_tx, control_tx));
    let mut host = Host {
        out,
        pending_worker: VecDeque::new(),
        deferred_worker: None,
        last: Some(last),
        kill_by: None,
        events,
        events_rx,
        sigchld,
        sessions: HashMap::new(),
        pids: HashMap::new(),
        harness: HarnessState::NeverStarted,
        stdout_broken: false,
    };
    host.queue_worker(ToolhostFrame::Hello(Hello::current()));
    let end = host.serve(frames, control_rx).await;
    // On a clean end every session and harness ended, so every pump has dropped
    // its sender and dropping the loop's closes the queue: the writer drains it
    // and returns. On a broken stdout it already returned. On a kill that gave
    // up, pumps may still hold the queue open; the writer ends on its last frame.
    let grace = match end {
        End::Clean | End::StdoutBroken => FLUSH_GRACE,
        End::Unkilled => LAST_FRAME_GRACE,
    };
    drop(host);
    let _ = tokio::time::timeout(grace, writer).await;
    Ok(end)
}

impl Host {
    async fn serve(
        &mut self,
        mut frames: mpsc::Receiver<Inbound>,
        mut control_rx: mpsc::UnboundedReceiver<Control>,
    ) -> End {
        let mut frames_open = true;
        loop {
            let (pending_relay_tx, stall_deadline) = match &self.harness {
                HarnessState::Running(live) => match (&live.relay_out, &live.pending_relay) {
                    (Some(tx), Some((_, deadline))) => (Some(tx.clone()), Some(*deadline)),
                    _ => (None, None),
                },
                HarnessState::NeverStarted | HarnessState::Exited => (None, None),
            };
            let pending_tool_tx = match &self.harness {
                HarnessState::Running(live)
                    if !live.pending_tool.is_empty() || live.deferred_tool.is_some() =>
                {
                    live.tool_out.clone()
                }
                _ => None,
            };
            let worker_slot_tx =
                if !self.pending_worker.is_empty() || self.deferred_worker.is_some() {
                    Some(self.out.clone())
                } else {
                    None
                };
            let accept_worker_frames = frames_open
                && self.deferred_worker.is_none()
                && self.pending_worker.len() < MAX_PENDING_WORKER
                && pending_relay_tx.is_none();
            let accept_harness_inbound = self.pending_worker.is_empty()
                && matches!(
                    &self.harness,
                    HarnessState::Running(live)
                        if live.inbound.is_some()
                            && live.pending_tool.is_empty()
                            && live.deferred_tool.is_none()
                );

            tokio::select! {
                biased;
                Some(event) = self.events_rx.recv() => self.on_event(event, None),
                _ = self.sigchld.recv() => {
                    self.reap(None);
                }
                reserved = async {
                    worker_slot_tx
                        .expect("guarded by worker_slot_tx.is_some()")
                        .reserve_owned()
                        .await
                }, if worker_slot_tx.is_some() => {
                    if let Ok(permit) = reserved {
                        if let Some(frame) = self.pending_worker.pop_front() {
                            let _ = permit.send(frame);
                        } else if let Some(deferred) = self.deferred_worker.take() {
                            self.complete_deferred_worker(permit, deferred);
                        }
                    } else {
                        self.pending_worker.clear();
                        self.deferred_worker = None;
                    }
                }
                inbound = frames.recv(), if accept_worker_frames => match inbound {
                    Some(inbound) => self.handle_worker_inbound(inbound),
                    None => frames_open = false,
                },
                control = control_rx.recv() => {
                    if let Some(end) = self.handle_control(control).await {
                        return end;
                    }
                }
                reserved = async {
                    pending_relay_tx
                        .expect("guarded by pending_relay_tx.is_some()")
                        .reserve_owned()
                        .await
                }, if pending_relay_tx.is_some() => {
                    self.on_harness_relay_slot(reserved);
                }
                () = async {
                    tokio::time::sleep_until(
                        stall_deadline.expect("guarded by stall_deadline.is_some()"),
                    )
                    .await;
                }, if stall_deadline.is_some() => {
                    self.mark_harness_stalled();
                }
                reserved = async {
                    pending_tool_tx
                        .expect("guarded by pending_tool_tx.is_some()")
                        .reserve_owned()
                        .await
                }, if pending_tool_tx.is_some() => {
                    self.on_harness_tool_slot(reserved);
                }
                harness_msg = async {
                    match &mut self.harness {
                        HarnessState::Running(live) => match live.inbound.as_mut() {
                            Some(rx) => rx.recv().await,
                            None => std::future::pending().await,
                        },
                        HarnessState::NeverStarted | HarnessState::Exited => {
                            std::future::pending().await
                        }
                    }
                }, if accept_harness_inbound => {
                    if let Some(end) = self
                        .handle_harness_inbound(harness_msg, &mut control_rx)
                        .await
                    {
                        return end;
                    }
                }
            }
            if self.stdout_broken {
                let deadline = tokio::time::Instant::now() + KILL_ALL_DEADLINE;
                return match self.kill_all_until(deadline, None, None).await {
                    KillOutcome::Ok(_) => End::StdoutBroken,
                    KillOutcome::Err(unkilled) => self.give_up("a broken stdout", &unkilled, None),
                    KillOutcome::Preempted(_) | KillOutcome::StdoutBroken => unreachable!(),
                };
            }
        }
    }

    async fn handle_control(&mut self, control: Option<Control>) -> Option<End> {
        let deadline = tokio::time::Instant::now() + KILL_ALL_DEADLINE;
        match control {
            Some(Control::KillAll { id }) => {
                match self.kill_all_until(deadline, None, None).await {
                    KillOutcome::Ok(_) => {
                        if tokio::time::timeout_at(
                            deadline,
                            self.out.send(ToolhostFrame::Done { id }),
                        )
                        .await
                        .is_ok()
                        {
                            None
                        } else {
                            let unkilled = Unkilled {
                                listed: Vec::new(),
                                sessions: Vec::new(),
                                pending_frames: true,
                            };
                            Some(self.refuse_kill(id, "KillAll", &unkilled))
                        }
                    }
                    KillOutcome::Err(unkilled) => Some(self.refuse_kill(id, "KillAll", &unkilled)),
                    KillOutcome::Preempted(_) | KillOutcome::StdoutBroken => unreachable!(),
                }
            }
            Some(Control::Shutdown { id }) => {
                Some(match self.kill_all_until(deadline, None, None).await {
                    KillOutcome::Ok(reaped) => {
                        if tokio::time::timeout_at(
                            deadline,
                            self.out.send(ToolhostFrame::Bye { id, reaped }),
                        )
                        .await
                        .is_ok()
                        {
                            End::Clean
                        } else {
                            let unkilled = Unkilled {
                                listed: Vec::new(),
                                sessions: Vec::new(),
                                pending_frames: true,
                            };
                            self.refuse_kill(id, "Shutdown", &unkilled)
                        }
                    }
                    KillOutcome::Err(unkilled) => self.refuse_kill(id, "Shutdown", &unkilled),
                    KillOutcome::Preempted(_) | KillOutcome::StdoutBroken => unreachable!(),
                })
            }
            Some(Control::End) | None => {
                Some(match self.kill_all_until(deadline, None, None).await {
                    KillOutcome::Ok(_) => End::Clean,
                    KillOutcome::Err(unkilled) => self.give_up("the end of stdin", &unkilled, None),
                    KillOutcome::Preempted(_) | KillOutcome::StdoutBroken => unreachable!(),
                })
            }
        }
    }

    /// Answer one non-control inbound message from worker stdin synchronously
    /// (zero outbound awaits).
    fn handle_worker_inbound(&mut self, inbound: Inbound) {
        match inbound {
            Inbound::Frame(frame) => self.handle_worker_frame(frame),
            Inbound::Refused(message) => {
                self.queue_worker(ToolhostFrame::Error { id: None, message });
            }
        }
    }

    /// Answer one non-control frame from worker stdin synchronously.
    fn handle_worker_frame(&mut self, frame: WorkerFrame) {
        match frame {
            WorkerFrame::Exec {
                id,
                session,
                shell,
                login,
                script,
                workdir,
            } => {
                self.exec(
                    Origin::Worker,
                    OwnedExec {
                        id,
                        session,
                        shell,
                        login,
                        script,
                        workdir,
                    },
                );
            }
            WorkerFrame::Stdin {
                session,
                data_b64,
                close,
            } => {
                self.stdin(Origin::Worker, session, data_b64.into_bytes(), close);
            }
            WorkerFrame::Signal { session, signal } => {
                self.signal(Origin::Worker, session, signal);
            }
            WorkerFrame::ReadFile { id, path } => {
                self.queue_worker(files::read(id, &path));
            }
            WorkerFrame::WriteFile { id, path, data_b64 } => {
                self.queue_worker(files::write(id, &path, &data_b64));
            }
            WorkerFrame::RemoveFile { id, path } => {
                self.queue_worker(files::remove(id, &path));
            }
            WorkerFrame::StartHarness { id } => {
                self.start_harness(id);
            }
            WorkerFrame::Harness { data_b64 } => {
                self.forward_to_harness(data_b64);
            }
            WorkerFrame::KillAll { .. } | WorkerFrame::Shutdown { .. } => {
                unreachable!("control frames route via control_rx")
            }
        }
    }

    fn start_harness(&mut self, id: RequestId) {
        if !matches!(self.harness, HarnessState::NeverStarted) {
            self.queue_worker(ToolhostFrame::HarnessSpawnFailed {
                id,
                errno: EEXIST,
                message: "a harness has already been started in this toolhost lifetime".to_owned(),
            });
            return;
        }
        // Reserve the `HarnessStarted` slot BEFORE spawning so no relayed
        // `Harness` frame or `HarnessExited` can precede `HarnessStarted`,
        // without blocking `Host::serve` when `self.out` is full.
        if !self.pending_worker.is_empty() {
            self.deferred_worker = Some(DeferredWorker::StartHarness { id });
            return;
        }
        match self.out.clone().try_reserve_owned() {
            Ok(slot) => self.spawn_harness_into(slot, id),
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.deferred_worker = Some(DeferredWorker::StartHarness { id });
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {}
        }
    }

    fn spawn_harness_into(&mut self, slot: mpsc::OwnedPermit<ToolhostFrame>, id: RequestId) {
        if !matches!(self.harness, HarnessState::NeverStarted) {
            let _ = slot.send(ToolhostFrame::HarnessSpawnFailed {
                id,
                errno: EEXIST,
                message: "a harness has already been started in this toolhost lifetime".to_owned(),
            });
            return;
        }
        match harness::spawn(&self.events) {
            Ok(spawned) => {
                let pid = spawned.pid.unsigned_abs();
                self.harness = HarnessState::Running(Box::new(LiveHarness {
                    pid: spawned.pid,
                    start_time: spawned.start_time,
                    relay_out: Some(spawned.relay_out),
                    pending_relay: None,
                    tool_out: Some(spawned.tool_out),
                    pending_tool: VecDeque::new(),
                    deferred_tool: None,
                    writer: Some(spawned.writer),
                    stalled: false,
                    inbound: Some(spawned.inbound),
                    stream_closed: false,
                    status: None,
                }));
                let _ = slot.send(ToolhostFrame::HarnessStarted { id, pid });
            }
            Err((errno, message)) => {
                let _ = slot.send(ToolhostFrame::HarnessSpawnFailed { id, errno, message });
            }
        }
    }

    fn complete_deferred_worker(
        &mut self,
        slot: mpsc::OwnedPermit<ToolhostFrame>,
        deferred: DeferredWorker,
    ) {
        match deferred {
            DeferredWorker::StartHarness { id } => self.spawn_harness_into(slot, id),
            DeferredWorker::Exec(exec) => {
                let sink = ToolSink::Worker(self.out.clone());
                self.spawn_session_into(Origin::Worker, sink, ReservedToolSlot::Worker(slot), exec);
            }
        }
    }

    fn forward_to_harness(&mut self, data_b64: Chunk) {
        let error_msg = match &mut self.harness {
            HarnessState::NeverStarted => {
                Some("harness_not_running: no harness has been started".to_owned())
            }
            HarnessState::Exited => {
                Some("harness_not_running: the harness has already exited".to_owned())
            }
            HarnessState::Running(live) => {
                if live.stalled {
                    // Already reported one `harness_stalled` Error and closed
                    // the wedged socketpair writer; drop flooded chunks in O(1)
                    // so stdin reaches `Shutdown`/`KillAll`/EOF without blocking.
                    None
                } else {
                    match &live.relay_out {
                        None => {
                            Some("harness_not_running: the harness socketpair is closed".to_owned())
                        }
                        Some(tx) => match tx.try_send(LocalFromToolhost::Relay { data_b64 }) {
                            Ok(()) => None,
                            Err(mpsc::error::TrySendError::Full(msg)) => {
                                live.pending_relay =
                                    Some((msg, tokio::time::Instant::now() + HARNESS_STALL_GRACE));
                                None
                            }
                            Err(mpsc::error::TrySendError::Closed(_)) => {
                                live.relay_out = None;
                                Some(
                                    "harness_not_running: the harness socketpair closed".to_owned(),
                                )
                            }
                        },
                    }
                }
            }
        };
        if let Some(message) = error_msg {
            self.queue_worker(ToolhostFrame::Error { id: None, message });
        }
    }

    fn on_harness_relay_slot(
        &mut self,
        reserved: Result<mpsc::OwnedPermit<LocalFromToolhost>, mpsc::error::SendError<()>>,
    ) {
        let mut closed = false;
        if let HarnessState::Running(live) = &mut self.harness {
            let msg = live.pending_relay.take().map(|(frame, _)| frame);
            match (reserved, msg) {
                (Ok(permit), Some(frame)) => {
                    let _ = permit.send(frame);
                }
                (Err(_), _) => {
                    live.relay_out = None;
                    closed = true;
                }
                (Ok(_), None) => {}
            }
        }
        if closed {
            self.queue_worker(ToolhostFrame::Error {
                id: None,
                message: "harness_not_running: the harness socketpair closed".to_owned(),
            });
        }
    }

    fn mark_harness_stalled(&mut self) {
        let already = match &mut self.harness {
            HarnessState::Running(live) => {
                let was = live.stalled;
                live.stalled = true;
                live.close_outbound();
                was
            }
            HarnessState::NeverStarted | HarnessState::Exited => return,
        };
        if !already {
            self.queue_worker(ToolhostFrame::Error {
                id: None,
                message: "harness_stalled: the harness stopped reading its socketpair".to_owned(),
            });
        }
    }

    fn on_harness_tool_slot(
        &mut self,
        reserved: Result<mpsc::OwnedPermit<LocalFromToolhost>, mpsc::error::SendError<()>>,
    ) {
        let deferred = match &mut self.harness {
            HarnessState::Running(live) => {
                if let Ok(permit) = reserved {
                    if let Some(frame) = live.pending_tool.pop_front() {
                        let _ = permit.send(frame);
                        return;
                    }
                    let Some(exec) = live.deferred_tool.take() else {
                        return;
                    };
                    let Some(tool_out) = live.tool_out.clone() else {
                        return;
                    };
                    Some((permit, tool_out, exec))
                } else {
                    live.tool_out = None;
                    live.pending_tool.clear();
                    live.deferred_tool = None;
                    None
                }
            }
            HarnessState::NeverStarted | HarnessState::Exited => None,
        };
        if let Some((permit, tool_out, exec)) = deferred {
            self.spawn_session_into(
                Origin::Harness,
                ToolSink::Harness(tool_out),
                ReservedToolSlot::Harness(permit),
                exec,
            );
        }
    }

    async fn handle_harness_inbound(
        &mut self,
        message: Option<HarnessInbound>,
        control_rx: &mut mpsc::UnboundedReceiver<Control>,
    ) -> Option<End> {
        match message {
            Some(HarnessInbound::Frame(LocalToToolhost::Relay { data_b64 })) => {
                self.queue_worker(ToolhostFrame::Harness { data_b64 });
                None
            }
            Some(HarnessInbound::Frame(LocalToToolhost::Tool { frame })) => {
                self.handle_harness_tool_frame(frame, control_rx).await
            }
            Some(HarnessInbound::Refused(message)) => {
                self.queue_harness_tool(ToolhostFrame::Error { id: None, message });
                None
            }
            Some(HarnessInbound::End) | None => {
                let _ = self.on_harness_stream_closed(None);
                None
            }
        }
    }

    async fn handle_harness_tool_frame(
        &mut self,
        frame: WorkerFrame,
        control_rx: &mut mpsc::UnboundedReceiver<Control>,
    ) -> Option<End> {
        match frame {
            WorkerFrame::Shutdown { id } => {
                self.queue_harness_tool(ToolhostFrame::Error {
                    id: Some(id),
                    message: "harness_frame_forbidden: Shutdown is only accepted from the \
                              worker"
                        .to_owned(),
                });
                None
            }
            WorkerFrame::StartHarness { id } => {
                self.queue_harness_tool(ToolhostFrame::Error {
                    id: Some(id),
                    message: "harness_frame_forbidden: StartHarness is only accepted from the \
                              worker"
                        .to_owned(),
                });
                None
            }
            WorkerFrame::Harness { .. } => {
                self.queue_harness_tool(ToolhostFrame::Error {
                    id: None,
                    message: "harness_frame_forbidden: Harness frames must travel as \
                              LocalToToolhost::Relay"
                        .to_owned(),
                });
                None
            }
            WorkerFrame::Exec {
                id,
                session,
                shell,
                login,
                script,
                workdir,
            } => {
                self.exec(
                    Origin::Harness,
                    OwnedExec {
                        id,
                        session,
                        shell,
                        login,
                        script,
                        workdir,
                    },
                );
                None
            }
            WorkerFrame::Stdin {
                session,
                data_b64,
                close,
            } => {
                self.stdin(Origin::Harness, session, data_b64.into_bytes(), close);
                None
            }
            WorkerFrame::Signal { session, signal } => {
                self.signal(Origin::Harness, session, signal);
                None
            }
            WorkerFrame::KillAll { id } => {
                // Only exclude the harness subtree when the harness is still
                // live and unreaped, matching `(pid, starttime)` so a reaped
                // harness PID can never exclude a recycled process.
                let exclude = match &self.harness {
                    HarnessState::Running(live) if live.status.is_none() => {
                        live.start_time.map(|start| (live.pid, start))
                    }
                    HarnessState::Running(_)
                    | HarnessState::NeverStarted
                    | HarnessState::Exited => None,
                };
                let exclude = exclude?;
                let deadline = tokio::time::Instant::now() + KILL_ALL_DEADLINE;
                match self
                    .kill_all_until(deadline, Some(exclude), Some(control_rx))
                    .await
                {
                    KillOutcome::Ok(_) => {
                        self.queue_harness_tool(ToolhostFrame::Done { id });
                        None
                    }
                    KillOutcome::Err(unkilled) => {
                        self.queue_harness_tool(ToolhostFrame::Error {
                            id: Some(id),
                            message: format!("KillAll: {unkilled}"),
                        });
                        None
                    }
                    KillOutcome::Preempted(control) => self.handle_control(control).await,
                    KillOutcome::StdoutBroken => None,
                }
            }
            WorkerFrame::ReadFile { id, path } => {
                self.queue_harness_tool(files::read(id, &path));
                None
            }
            WorkerFrame::WriteFile { id, path, data_b64 } => {
                self.queue_harness_tool(files::write(id, &path, &data_b64));
                None
            }
            WorkerFrame::RemoveFile { id, path } => {
                self.queue_harness_tool(files::remove(id, &path));
                None
            }
        }
    }

    fn on_harness_stream_closed(&mut self, exclude_root: Option<(i32, u64)>) -> u32 {
        if let HarnessState::Running(live) = &mut self.harness {
            live.stream_closed = true;
            live.inbound = None;
            live.close_outbound();
        }
        // Reap opportunistically in case the harness exited right before EOF.
        let reaped = self.reap(exclude_root);
        self.finish_harness_if_done();
        reaped
    }

    fn finish_harness_if_done(&mut self) {
        let HarnessState::Running(live) = &self.harness else {
            return;
        };
        let (true, Some(status)) = (live.stream_closed, live.status) else {
            return;
        };
        let frame = ToolhostFrame::HarnessExited {
            code: status.exit_status(),
            signal: status.terminating_signal(),
        };
        if self.kill_by.is_none() {
            self.queue_worker(frame);
            self.harness = HarnessState::Exited;
        } else if self.pending_worker.is_empty()
            && matches!(
                self.out.try_send(frame),
                Ok(()) | Err(mpsc::error::TrySendError::Closed(_))
            )
        {
            self.harness = HarnessState::Exited;
        }
    }

    fn harness_running(&self) -> bool {
        matches!(self.harness, HarnessState::Running(_))
    }

    fn harness_ready_to_finish(&self) -> bool {
        matches!(
            &self.harness,
            HarnessState::Running(live) if live.stream_closed && live.status.is_some()
        )
    }

    fn harness_pending_tool_empty(&self) -> bool {
        match &self.harness {
            HarnessState::Running(live) => live.pending_tool.is_empty(),
            HarnessState::NeverStarted | HarnessState::Exited => true,
        }
    }

    fn has_ready_session_for(&self, origin: Origin) -> bool {
        self.sessions
            .values()
            .any(|live| live.origin == origin && live.open == 0 && live.status.is_some())
    }

    /// Answer the `KillAll` or `Shutdown` `id` whose kill gave up: `Error` with
    /// its id as the last frame, never `Done` or `Bye`, and end the loop.
    fn refuse_kill(&mut self, id: RequestId, verb: &str, unkilled: &Unkilled) -> End {
        let error = ToolhostFrame::Error {
            id: Some(id),
            message: format!("{verb}: {unkilled}"),
        };
        self.give_up(verb, unkilled, Some(error))
    }

    /// Say on stderr why a kill begun by `cause` gave up, hand the writer its
    /// last frame (`answer`, or none), and end the loop.
    fn give_up(&mut self, cause: &str, unkilled: &Unkilled, answer: Option<ToolhostFrame>) -> End {
        eprintln!("kata-toolhost: {cause}: {unkilled}");
        if let Some(last) = self.last.take() {
            // A writer already gone (stdout broke) takes nothing more.
            let _ = last.send(answer);
        }
        End::Unkilled
    }

    fn exec_refusal(&self, session: SessionId) -> Option<(i32, String)> {
        if self.sessions.contains_key(&session) {
            Some((EEXIST, format!("session {} is live", session.0)))
        } else if self.sessions.len() >= MAX_SESSIONS {
            Some((
                EAGAIN,
                format!("{MAX_SESSIONS} sessions are live, the most this toolhost runs at once"),
            ))
        } else {
            None
        }
    }

    fn exec(&mut self, origin: Origin, exec: OwnedExec) {
        if let Some((errno, message)) = self.exec_refusal(exec.session) {
            self.queue_tool(
                origin,
                ToolhostFrame::SpawnFailed {
                    id: exec.id,
                    session: exec.session,
                    errno,
                    message,
                },
            );
            return;
        }
        match origin {
            Origin::Worker => {
                if !self.pending_worker.is_empty() {
                    self.deferred_worker = Some(DeferredWorker::Exec(exec));
                    return;
                }
                let sink = ToolSink::Worker(self.out.clone());
                match sink.try_reserve_owned() {
                    Ok(slot) => self.spawn_session_into(Origin::Worker, sink, slot, exec),
                    Err(mpsc::error::TrySendError::Full(())) => {
                        self.deferred_worker = Some(DeferredWorker::Exec(exec));
                    }
                    Err(mpsc::error::TrySendError::Closed(())) => {}
                }
            }
            Origin::Harness => {
                let Some(tool_out) = (match &mut self.harness {
                    HarnessState::Running(live) => {
                        if !live.pending_tool.is_empty() {
                            live.deferred_tool = Some(exec);
                            return;
                        }
                        live.tool_out.clone()
                    }
                    HarnessState::NeverStarted | HarnessState::Exited => None,
                }) else {
                    return;
                };
                let sink = ToolSink::Harness(tool_out);
                match sink.try_reserve_owned() {
                    Ok(slot) => self.spawn_session_into(Origin::Harness, sink, slot, exec),
                    Err(mpsc::error::TrySendError::Full(())) => {
                        if let HarnessState::Running(live) = &mut self.harness {
                            live.deferred_tool = Some(exec);
                        }
                    }
                    Err(mpsc::error::TrySendError::Closed(())) => {
                        if let HarnessState::Running(live) = &mut self.harness {
                            live.tool_out = None;
                        }
                    }
                }
            }
        }
    }

    fn spawn_session_into(
        &mut self,
        origin: Origin,
        sink: ToolSink,
        slot: ReservedToolSlot,
        exec: OwnedExec,
    ) {
        if let Some((errno, message)) = self.exec_refusal(exec.session) {
            slot.send(ToolhostFrame::SpawnFailed {
                id: exec.id,
                session: exec.session,
                errno,
                message,
            });
            return;
        }
        let request = exec.as_request();
        match session::spawn(&request, &sink, &self.events) {
            Ok(spawned) => {
                self.pids.insert(spawned.pid, exec.session);
                self.sessions.insert(
                    exec.session,
                    Live {
                        pid: spawned.pid,
                        origin,
                        open: 2,
                        status: None,
                        stdin: Some(spawned.stdin),
                    },
                );
                slot.send(ToolhostFrame::Started {
                    id: exec.id,
                    session: exec.session,
                    pid: spawned.pid.unsigned_abs(),
                    note: spawned.note,
                });
            }
            Err(error) => slot.send(ToolhostFrame::SpawnFailed {
                id: exec.id,
                session: exec.session,
                errno: error.errno,
                message: error.message,
            }),
        }
    }

    fn stdin(&mut self, origin: Origin, session: SessionId, bytes: Vec<u8>, close: bool) {
        let Some(live) = self
            .sessions
            .get_mut(&session)
            .filter(|live| live.origin == origin)
        else {
            self.queue_tool(origin, ToolhostFrame::SessionGone { session });
            return;
        };
        let Some(stdin) = &live.stdin else {
            eprintln!(
                "kata-toolhost: session {}: stdin was already closed; {} byte(s) dropped",
                session.0,
                bytes.len()
            );
            return;
        };
        // A closed queue means the writer gave up on a pipe that no longer
        // takes writes, which it reported; only a full one is answered.
        let refused = if bytes.is_empty() {
            0
        } else {
            match stdin.try_send(bytes) {
                Err(mpsc::error::TrySendError::Full(bytes)) => bytes.len(),
                Ok(()) | Err(mpsc::error::TrySendError::Closed(_)) => 0,
            }
        };
        if close {
            // Dropping the sender closes the pipe after the queued chunks.
            live.stdin = None;
        }
        if refused > 0 {
            self.queue_tool(
                origin,
                ToolhostFrame::Error {
                    id: None,
                    message: format!(
                        "session {}: {refused} byte(s) of stdin refused: its process is not \
                         reading its stdin and {} chunks already wait",
                        session.0,
                        session::STDIN_QUEUE
                    ),
                },
            );
        }
    }

    fn signal(&mut self, origin: Origin, session: SessionId, signal: SignalKind) {
        let Some(live) = self
            .sessions
            .get(&session)
            .filter(|live| live.origin == origin)
        else {
            self.queue_tool(origin, ToolhostFrame::SessionGone { session });
            return;
        };
        let signal = match signal {
            SignalKind::Interrupt => Signal::INT,
            SignalKind::Terminate => Signal::TERM,
            SignalKind::Kill => Signal::KILL,
        };
        // The whole group: the session's process is its group's leader. ESRCH
        // (the group already empty while a pipe is still draining) is the
        // outcome a signal wants anyway.
        if let Some(group) = Pid::from_raw(live.pid) {
            let _ = rustix::process::kill_process_group(group, signal);
        }
    }

    fn on_event(&mut self, event: Event, exclude_root: Option<(i32, u64)>) {
        match event {
            Event::StreamClosed(session) => {
                if let Some(live) = self.sessions.get_mut(&session) {
                    live.open = live.open.saturating_sub(1);
                }
                self.finish_if_done(session, exclude_root);
            }
            Event::StdoutBroken(error) => {
                eprintln!("kata-toolhost: stdout broke ({error}); killing every process");
                self.stdout_broken = true;
            }
            Event::HarnessBroken(error) => {
                eprintln!("kata-toolhost: harness socketpair write failed ({error})");
                if let HarnessState::Running(live) = &mut self.harness {
                    live.close_outbound();
                }
            }
        }
    }

    /// Reap every child that ended, and finish the sessions or harness that
    /// leaves done. Answers how many processes were reaped.
    fn reap(&mut self, exclude_root: Option<(i32, u64)>) -> u32 {
        let reaped = procs::reap_children();
        let count = u32::try_from(reaped.len()).unwrap_or(u32::MAX);
        for (pid, status) in reaped {
            if let Some(session) = self.pids.remove(&pid) {
                if let Some(live) = self.sessions.get_mut(&session) {
                    live.status = Some(status);
                }
                self.finish_if_done(session, exclude_root);
            } else if let HarnessState::Running(live) = &mut self.harness
                && live.pid == pid
            {
                live.status = Some(status);
                self.finish_harness_if_done();
            }
        }
        count
    }

    fn finish_if_done(&mut self, session: SessionId, exclude_root: Option<(i32, u64)>) {
        let Some(Live {
            open: 0,
            status: Some(status),
            origin,
            ..
        }) = self.sessions.get(&session)
        else {
            return;
        };
        let origin = *origin;
        let frame = ToolhostFrame::Exited {
            session,
            code: status.exit_status(),
            signal: status.terminating_signal(),
        };
        if self.kill_by.is_none() {
            self.queue_tool(origin, frame);
            self.sessions.remove(&session);
            return;
        }
        let queued = match origin {
            Origin::Worker => {
                self.pending_worker.is_empty()
                    && matches!(
                        self.out.try_send(frame),
                        Ok(()) | Err(mpsc::error::TrySendError::Closed(_))
                    )
            }
            Origin::Harness => {
                if exclude_root.is_none() {
                    // Full teardown kills the harness too; its local tool
                    // replies are discarded once outbound closes.
                    true
                } else {
                    match &mut self.harness {
                        HarnessState::Running(live) => match &live.tool_out {
                            None => true,
                            Some(tx) if live.pending_tool.is_empty() => {
                                match tx.try_send(LocalFromToolhost::Tool { frame }) {
                                    Ok(()) => true,
                                    Err(mpsc::error::TrySendError::Closed(_)) => {
                                        live.tool_out = None;
                                        true
                                    }
                                    Err(mpsc::error::TrySendError::Full(_)) => false,
                                }
                            }
                            Some(_) => false,
                        },
                        HarnessState::NeverStarted | HarnessState::Exited => true,
                    }
                }
            }
        };
        // An `Exited` a kill could not queue leaves the session live, so the
        // kill retries on `reserve()` or names it in `Unkilled` at `deadline`.
        if queued {
            self.sessions.remove(&session);
        }
    }

    /// Flush one pending worker frame, ready `Origin::Worker` `Exited`, or
    /// `HarnessExited` into a reserved `self.out` permit during a kill.
    fn flush_one_worker_during_kill(
        &mut self,
        permit: mpsc::OwnedPermit<ToolhostFrame>,
        exclude_root: Option<(i32, u64)>,
    ) {
        if let Some(frame) = self.pending_worker.pop_front() {
            let _ = permit.send(frame);
            return;
        }
        if let Some(session) = self.sessions.iter().find_map(|(&id, live)| {
            (live.origin == Origin::Worker && live.open == 0 && live.status.is_some()).then_some(id)
        }) && let Some(live) = self.sessions.remove(&session)
            && let Some(status) = live.status
        {
            let _ = permit.send(ToolhostFrame::Exited {
                session,
                code: status.exit_status(),
                signal: status.terminating_signal(),
            });
            return;
        }
        if exclude_root.is_none()
            && let HarnessState::Running(live) = &self.harness
            && live.stream_closed
            && let Some(status) = live.status
        {
            let frame = ToolhostFrame::HarnessExited {
                code: status.exit_status(),
                signal: status.terminating_signal(),
            };
            self.harness = HarnessState::Exited;
            let _ = permit.send(frame);
        }
    }

    /// When `self.out` closes (`StdoutBroken`) during a kill, drop queued
    /// worker frames and complete ready worker sessions / harness immediately.
    fn discard_worker_outbound_on_closed(&mut self, exclude_root: Option<(i32, u64)>) {
        self.pending_worker.clear();
        self.sessions.retain(|_, live| {
            !(live.origin == Origin::Worker && live.open == 0 && live.status.is_some())
        });
        if exclude_root.is_none() && self.harness_ready_to_finish() {
            self.harness = HarnessState::Exited;
        }
    }

    /// Flush one pending harness tool frame or ready `Origin::Harness` `Exited`
    /// into a reserved `tool_out` permit during a scoped harness `KillAll`.
    fn flush_one_harness_tool_during_kill(
        &mut self,
        reserved: Result<mpsc::OwnedPermit<LocalFromToolhost>, mpsc::error::SendError<()>>,
    ) {
        if let Ok(permit) = reserved {
            if let HarnessState::Running(live) = &mut self.harness
                && let Some(frame) = live.pending_tool.pop_front()
            {
                let _ = permit.send(frame);
                return;
            }
            if let Some(session) = self.sessions.iter().find_map(|(&id, live)| {
                (live.origin == Origin::Harness && live.open == 0 && live.status.is_some())
                    .then_some(id)
            }) && let Some(live) = self.sessions.remove(&session)
                && let Some(status) = live.status
            {
                let _ = permit.send(LocalFromToolhost::Tool {
                    frame: ToolhostFrame::Exited {
                        session,
                        code: status.exit_status(),
                        signal: status.terminating_signal(),
                    },
                });
            }
        } else {
            if let HarnessState::Running(live) = &mut self.harness {
                live.tool_out = None;
                live.pending_tool.clear();
            }
            self.sessions.retain(|_, live| {
                !(live.origin == Origin::Harness && live.open == 0 && live.status.is_some())
            });
        }
    }

    fn kill_satisfied(&self, listed: &[i32], exclude_root: Option<(i32, u64)>) -> bool {
        if !listed.is_empty() || !self.sessions.is_empty() {
            return false;
        }
        if exclude_root.is_none() {
            !self.harness_running() && self.pending_worker.is_empty()
        } else {
            self.harness_pending_tool_empty()
        }
    }

    /// Kill every non-excluded descendant and reap until `/proc` lists none,
    /// pending outbound frames flush, and every session has queued its `Exited`
    /// (and for `exclude_root == None`, the harness has finished and queued
    /// `HarnessExited`), giving up at `deadline`.
    async fn kill_all_until(
        &mut self,
        deadline: tokio::time::Instant,
        exclude_root: Option<(i32, u64)>,
        control_rx: Option<&mut mpsc::UnboundedReceiver<Control>>,
    ) -> KillOutcome {
        self.kill_by = Some(deadline);
        let outcome = self.kill_loop(deadline, exclude_root, control_rx).await;
        self.kill_by = None;
        outcome
    }

    async fn kill_loop(
        &mut self,
        deadline: tokio::time::Instant,
        exclude_root: Option<(i32, u64)>,
        mut control_rx: Option<&mut mpsc::UnboundedReceiver<Control>>,
    ) -> KillOutcome {
        if exclude_root.is_none() {
            self.deferred_worker = None;
            if let HarnessState::Running(live) = &mut self.harness {
                // Close our write side and abort the writer task so any blocked
                // socketpair write cancels and every harness tool pump wakes up
                // immediately during full teardown.
                live.close_outbound();
            }
        }

        let mut pass = FIRST_KILL_PASS;
        let mut reaped = 0_u32;
        loop {
            let listed = procs::kill_descendants(exclude_root);
            reaped = reaped.saturating_add(self.reap(exclude_root));
            if self.kill_satisfied(&listed, exclude_root) {
                return KillOutcome::Ok(reaped);
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                let mut sessions: Vec<SessionId> = self.sessions.keys().copied().collect();
                sessions.sort_by_key(|session| session.0);
                let pending_frames = if exclude_root.is_none() {
                    !self.pending_worker.is_empty() || self.harness_running()
                } else {
                    !self.harness_pending_tool_empty()
                };
                return KillOutcome::Err(Unkilled {
                    listed,
                    sessions,
                    pending_frames,
                });
            }
            let walk = (now + pass).min(deadline);
            pass = (pass * 2).min(LAST_KILL_PASS);
            loop {
                if self.kill_satisfied(&listed, exclude_root) {
                    return KillOutcome::Ok(reaped);
                }
                let drain_harness = exclude_root.is_none()
                    && self.pending_worker.is_empty()
                    && matches!(
                        &self.harness,
                        HarnessState::Running(live) if live.inbound.is_some()
                    );
                let worker_flush_tx = if !self.pending_worker.is_empty()
                    || self.has_ready_session_for(Origin::Worker)
                    || (exclude_root.is_none() && self.harness_ready_to_finish())
                {
                    Some(self.out.clone())
                } else {
                    None
                };
                let harness_tool_tx = if exclude_root.is_some()
                    && (!self.harness_pending_tool_empty()
                        || self.has_ready_session_for(Origin::Harness))
                {
                    match &self.harness {
                        HarnessState::Running(live) => live.tool_out.clone(),
                        HarnessState::NeverStarted | HarnessState::Exited => None,
                    }
                } else {
                    None
                };

                tokio::select! {
                    biased;
                    control = async {
                        match control_rx.as_deref_mut() {
                            Some(rx) => rx.recv().await,
                            None => std::future::pending().await,
                        }
                    }, if exclude_root.is_some() && control_rx.is_some() => {
                        return KillOutcome::Preempted(control);
                    }
                    Some(event) = self.events_rx.recv() => {
                        self.on_event(event, exclude_root);
                        if exclude_root.is_some() && self.stdout_broken {
                            return KillOutcome::StdoutBroken;
                        }
                    }
                    _ = self.sigchld.recv() => {
                        reaped = reaped.saturating_add(self.reap(exclude_root));
                    }
                    reserved = async {
                        worker_flush_tx
                            .expect("guarded by worker_flush_tx.is_some()")
                            .reserve_owned()
                            .await
                    }, if worker_flush_tx.is_some() => {
                        match reserved {
                            Ok(permit) => self.flush_one_worker_during_kill(permit, exclude_root),
                            Err(_) => self.discard_worker_outbound_on_closed(exclude_root),
                        }
                    }
                    reserved = async {
                        harness_tool_tx
                            .expect("guarded by harness_tool_tx.is_some()")
                            .reserve_owned()
                            .await
                    }, if harness_tool_tx.is_some() => {
                        self.flush_one_harness_tool_during_kill(reserved);
                    }
                    harness_msg = async {
                        match &mut self.harness {
                            HarnessState::Running(live) => match live.inbound.as_mut() {
                                Some(rx) => rx.recv().await,
                                None => std::future::pending().await,
                            },
                            HarnessState::NeverStarted | HarnessState::Exited => {
                                std::future::pending().await
                            }
                        }
                    }, if drain_harness => {
                        match harness_msg {
                            Some(HarnessInbound::Frame(LocalToToolhost::Relay { data_b64 })) => {
                                self.queue_worker(ToolhostFrame::Harness { data_b64 });
                            }
                            Some(HarnessInbound::End) | None => {
                                reaped = reaped
                                    .saturating_add(self.on_harness_stream_closed(exclude_root));
                            }
                            Some(
                                HarnessInbound::Frame(LocalToToolhost::Tool { .. })
                                | HarnessInbound::Refused(_),
                            ) => {}
                        }
                    }
                    () = tokio::time::sleep_until(walk) => break,
                }
            }
        }
    }

    fn queue_tool(&mut self, origin: Origin, frame: ToolhostFrame) {
        match origin {
            Origin::Worker => self.queue_worker(frame),
            Origin::Harness => self.queue_harness_tool(frame),
        }
    }

    fn queue_worker(&mut self, frame: ToolhostFrame) {
        if self.pending_worker.is_empty() {
            match self.out.try_send(frame) {
                Ok(()) | Err(mpsc::error::TrySendError::Closed(_)) => return,
                Err(mpsc::error::TrySendError::Full(frame)) => {
                    self.pending_worker.push_back(frame);
                    return;
                }
            }
        }
        self.pending_worker.push_back(frame);
    }

    fn queue_harness_tool(&mut self, frame: ToolhostFrame) {
        let HarnessState::Running(live) = &mut self.harness else {
            return;
        };
        let Some(tx) = &live.tool_out else {
            return;
        };
        let wrapped = LocalFromToolhost::Tool { frame };
        if live.pending_tool.is_empty() {
            match tx.try_send(wrapped) {
                Ok(()) => return,
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    live.tool_out = None;
                    return;
                }
                Err(mpsc::error::TrySendError::Full(msg)) => {
                    live.pending_tool.push_back(msg);
                    return;
                }
            }
        }
        live.pending_tool.push_back(wrapped);
    }
}

/// How much of a buffer one [`read_full`] filled.
enum Filled {
    Whole,
    /// Stdin ended before the first byte.
    Nothing,
    /// Stdin ended part way.
    Partial,
}

async fn read_full(stdin: &mut pipe::Receiver, buffer: &mut [u8]) -> std::io::Result<Filled> {
    let mut filled = 0;
    while filled < buffer.len() {
        match stdin.read(&mut buffer[filled..]).await {
            Ok(0) if filled == 0 => return Ok(Filled::Nothing),
            Ok(0) => return Ok(Filled::Partial),
            Ok(read) => filled += read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(Filled::Whole)
}

/// Decode stdin into frames until it ends.
///
/// Control frames (`Shutdown`, worker `KillAll`, and stdin EOF) travel over the
/// dedicated `control` channel so they are never blocked behind a backpressured
/// harness or full outbound queue.
///
/// A body the codec refuses (not JSON, an unknown kind or field, a missing
/// field, an over-cap chunk or file body) and a zero-length header leave the
/// stream aligned, so each is answered `Error` and reading goes on. A header
/// declaring more than `MAX_FRAME_BYTES` leaves no next frame to find: it is
/// answered `Error` and the rest of stdin is read and discarded until it ends,
/// so even a broken worker's stream ends the toolhost only by ending.
async fn read_frames(
    mut stdin: pipe::Receiver,
    frames: mpsc::Sender<Inbound>,
    control: mpsc::UnboundedSender<Control>,
) {
    loop {
        let mut header = [0_u8; FRAME_HEADER_BYTES];
        match read_full(&mut stdin, &mut header).await {
            Ok(Filled::Whole) => {}
            Ok(Filled::Nothing) => break,
            Ok(Filled::Partial) => {
                eprintln!("kata-toolhost: stdin ended inside a frame header");
                break;
            }
            Err(error) => {
                eprintln!("kata-toolhost: reading stdin failed: {error}");
                break;
            }
        }
        let len = match body_len(header) {
            Ok(len) => len,
            Err(error @ FrameError::EmptyBody) => {
                if frames
                    .send(Inbound::Refused(error.to_string()))
                    .await
                    .is_err()
                {
                    return;
                }
                continue;
            }
            Err(error) => {
                if frames
                    .send(Inbound::Refused(error.to_string()))
                    .await
                    .is_err()
                {
                    return;
                }
                let mut sink = vec![0_u8; 64 * 1024];
                while matches!(stdin.read(&mut sink).await, Ok(read) if read > 0) {}
                break;
            }
        };
        let mut body = vec![0_u8; len];
        match read_full(&mut stdin, &mut body).await {
            Ok(Filled::Whole) => {}
            Ok(Filled::Nothing | Filled::Partial) => {
                eprintln!("kata-toolhost: stdin ended inside a frame body");
                break;
            }
            Err(error) => {
                eprintln!("kata-toolhost: reading stdin failed: {error}");
                break;
            }
        }
        match decode_frame::<WorkerFrame>(&body) {
            Ok(WorkerFrame::KillAll { id }) => {
                if control.send(Control::KillAll { id }).is_err() {
                    return;
                }
            }
            Ok(WorkerFrame::Shutdown { id }) => {
                if control.send(Control::Shutdown { id }).is_err() {
                    return;
                }
            }
            Ok(frame) => {
                if frames.send(Inbound::Frame(frame)).await.is_err() {
                    return;
                }
            }
            Err(error) => {
                if frames
                    .send(Inbound::Refused(error.to_string()))
                    .await
                    .is_err()
                {
                    return;
                }
            }
        }
    }
    let _ = control.send(Control::End);
}

/// Encode the outbound queue onto stdout until the queue closes, stdout
/// breaks, or the loop hands over its last frame: that one is written ahead of
/// anything still queued, and nothing after it. The frame being written when it
/// arrives is finished first, so no frame is cut by another.
async fn write_frames(
    mut stdout: pipe::Sender,
    mut frames: mpsc::Receiver<ToolhostFrame>,
    last: oneshot::Receiver<Option<ToolhostFrame>>,
    events: mpsc::UnboundedSender<Event>,
) {
    let mut last = Some(last);
    loop {
        let frame = tokio::select! {
            biased;
            ending = async { last.as_mut().expect("polled only while held").await },
                if last.is_some() => {
                // A dropped sender: the loop ended without a last frame, so
                // the queue is drained.
                let Ok(answer) = ending else {
                    last = None;
                    continue;
                };
                if let Some(answer) = answer {
                    write_frame(&mut stdout, &answer, &events).await;
                }
                return;
            },
            frame = frames.recv() => match frame {
                Some(frame) => frame,
                None => return,
            },
        };
        if !write_frame(&mut stdout, &frame, &events).await {
            return;
        }
    }
}

/// Write one frame to stdout; whether stdout still takes writes.
async fn write_frame(
    stdout: &mut pipe::Sender,
    frame: &ToolhostFrame,
    events: &mpsc::UnboundedSender<Event>,
) -> bool {
    let bytes = match encode_frame(frame) {
        Ok(bytes) => bytes,
        // Every frame this toolhost builds is under the cap (a file body is at
        // most 4 MiB raw); a failure here is a defect, reported.
        Err(error) => {
            eprintln!("kata-toolhost: a frame did not encode and was dropped: {error}");
            return true;
        }
    };
    if let Err(error) = stdout.write_all(&bytes).await {
        let _ = events.send(Event::StdoutBroken(error.to_string()));
        return false;
    }
    true
}
