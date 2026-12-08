//! In-capsule `kata-harness` binary resolution, safe socketpair spawning, and
//! socketpair frame I/O (protocol v3).

use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixStream as StdUnixStream;
use std::os::unix::process::CommandExt as _;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use kata_toolhost_protocol::{
    FRAME_HEADER_BYTES, FrameError, LocalFromToolhost, LocalToToolhost, body_len, decode_frame,
    encode_frame,
};
use rustix::net::{AddressFamily, SocketFlags, SocketType, socketpair};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::UnixStream;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::mpsc;

use crate::session::Event;

/// Outbound queue depth from `kata-toolhost` to `kata-harness` over the local
/// socketpair. Bounded so a wedged harness cannot grow toolhost memory without
/// limit, while deep enough to absorb a burst of relay chunks without stalling.
pub(crate) const HARNESS_OUTBOUND_FRAMES: usize = 64;

/// What the harness socketpair reader hands the host loop.
pub(crate) enum HarnessInbound {
    Frame(LocalToToolhost),
    /// A frame the codec refused, answered `Error` back over the socketpair.
    Refused(String),
    /// The socketpair reached EOF (after every preceding `Frame` was queued).
    End,
}

/// A live spawned `kata-harness` process and its socketpair channels.
pub(crate) struct SpawnedHarness {
    pub(crate) pid: i32,
    /// `/proc/<pid>/stat` start time captured at spawn, paired with `pid` so a
    /// recycled PID can never be excluded by a scoped `KillAll`.
    pub(crate) start_time: Option<u64>,
    /// Worker->harness `Relay` outbound queue (separate from `tool_out` so
    /// flooding tool output cannot starve relayed frames).
    pub(crate) relay_out: mpsc::Sender<LocalFromToolhost>,
    /// Local tool replies (`Started`, `Output`, `Exited`, `Done`, `Error`).
    pub(crate) tool_out: mpsc::Sender<LocalFromToolhost>,
    pub(crate) inbound: mpsc::Receiver<HarnessInbound>,
    /// Writer task handle so stall detection and teardown can cancel a blocked
    /// `write_all` immediately and drop both receivers.
    pub(crate) writer: tokio::task::JoinHandle<()>,
}

/// Resolve the sibling `kata-harness` binary next to `/proc/self/exe`
/// (`/.kata/kata-harness` inside a capsule, or `<dir>/kata-harness` in host-free
/// tests) and verify via `symlink_metadata` that it is an owner-executable
/// regular file (never a symlink or directory).
pub(crate) fn resolve_harness_binary() -> Result<PathBuf, (i32, String)> {
    let self_exe = std::fs::canonicalize("/proc/self/exe").map_err(|error| {
        (
            error.raw_os_error().unwrap_or(libc::ENOENT),
            format!("resolving /proc/self/exe: {error}"),
        )
    })?;
    let parent = self_exe.parent().ok_or_else(|| {
        (
            libc::ENOENT,
            format!(
                "/proc/self/exe ({}) has no parent directory",
                self_exe.display()
            ),
        )
    })?;
    let harness_path = parent.join("kata-harness");
    let meta = std::fs::symlink_metadata(&harness_path).map_err(|error| {
        (
            error.raw_os_error().unwrap_or(libc::ENOENT),
            format!("stat {}: {error}", harness_path.display()),
        )
    })?;
    if meta.file_type().is_symlink() {
        return Err((
            libc::ELOOP,
            format!("refusing symlink harness binary {}", harness_path.display()),
        ));
    }
    if !meta.file_type().is_file() {
        return Err((
            libc::EACCES,
            format!(
                "refusing non-regular harness binary {}",
                harness_path.display()
            ),
        ));
    }
    if meta.permissions().mode() & 0o100 == 0 {
        return Err((
            libc::EACCES,
            format!(
                "refusing non-executable harness binary {} (mode {:04o})",
                harness_path.display(),
                meta.permissions().mode() & 0o7777
            ),
        ));
    }
    Ok(harness_path)
}

/// Spawn `kata-harness` with an empty environment over a `SOCK_STREAM |
/// SOCK_CLOEXEC` socketpair (fd 0 in the child; parent half remains `CLOEXEC`
/// so no tool session can inherit it).
pub(crate) fn spawn(
    events: &mpsc::UnboundedSender<Event>,
) -> Result<SpawnedHarness, (i32, String)> {
    let harness_path = resolve_harness_binary()?;
    let (parent_sock, child_sock) = socketpair(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC,
        None,
    )
    .map_err(|errno| (errno.raw_os_error(), format!("socketpair failed: {errno}")))?;

    let parent_std = StdUnixStream::from(parent_sock);
    parent_std.set_nonblocking(true).map_err(|error| {
        (
            error.raw_os_error().unwrap_or(libc::EIO),
            format!("setting harness socketpair non-blocking: {error}"),
        )
    })?;
    let parent_tokio = UnixStream::from_std(parent_std).map_err(|error| {
        (
            error.raw_os_error().unwrap_or(libc::EIO),
            format!("registering harness socketpair with tokio: {error}"),
        )
    })?;

    let child = Command::new(&harness_path)
        .env_clear()
        .process_group(0)
        .stdin(Stdio::from(child_sock))
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|error| {
            (
                error.raw_os_error().unwrap_or(libc::EIO),
                format!("spawning {}: {error}", harness_path.display()),
            )
        })?;

    let pid = i32::try_from(child.id()).map_err(|_| {
        (
            libc::EIO,
            format!("harness pid {} does not fit a pid_t", child.id()),
        )
    })?;
    let start_time = crate::procs::start_time(pid);
    // Drop `Child` unwaited: `host.rs`'s single SIGCHLD reaper owns every exit
    // status, and `std::process::Child` neither waits nor kills on drop.
    drop(child);

    let (read_half, write_half) = parent_tokio.into_split();
    let (relay_tx, relay_rx) = mpsc::channel(HARNESS_OUTBOUND_FRAMES);
    let (tool_tx, tool_rx) = mpsc::channel(HARNESS_OUTBOUND_FRAMES);
    let (inbound_tx, inbound_rx) = mpsc::channel(8);
    tokio::spawn(read_harness_frames(read_half, inbound_tx));
    let writer = tokio::spawn(write_harness_frames(
        write_half,
        relay_rx,
        tool_rx,
        events.clone(),
    ));

    Ok(SpawnedHarness {
        pid,
        start_time,
        relay_out: relay_tx,
        tool_out: tool_tx,
        inbound: inbound_rx,
        writer,
    })
}

enum Filled {
    Whole,
    Nothing,
    Partial,
}

async fn read_full(stream: &mut OwnedReadHalf, buffer: &mut [u8]) -> std::io::Result<Filled> {
    let mut filled = 0;
    while filled < buffer.len() {
        match stream.read(&mut buffer[filled..]).await {
            Ok(0) if filled == 0 => return Ok(Filled::Nothing),
            Ok(0) => return Ok(Filled::Partial),
            Ok(read) => filled += read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(Filled::Whole)
}

async fn read_harness_frames(mut stream: OwnedReadHalf, inbound: mpsc::Sender<HarnessInbound>) {
    loop {
        let mut header = [0_u8; FRAME_HEADER_BYTES];
        match read_full(&mut stream, &mut header).await {
            Ok(Filled::Whole) => {}
            Ok(Filled::Nothing) => break,
            Ok(Filled::Partial) => {
                eprintln!("kata-toolhost: harness socketpair ended inside a frame header");
                break;
            }
            Err(error) => {
                eprintln!("kata-toolhost: reading harness socketpair failed: {error}");
                break;
            }
        }
        let len = match body_len(header) {
            Ok(len) => len,
            Err(error @ FrameError::EmptyBody) => {
                if inbound
                    .send(HarnessInbound::Refused(error.to_string()))
                    .await
                    .is_err()
                {
                    return;
                }
                continue;
            }
            Err(error) => {
                if inbound
                    .send(HarnessInbound::Refused(error.to_string()))
                    .await
                    .is_err()
                {
                    return;
                }
                break;
            }
        };
        let mut body = vec![0_u8; len];
        match read_full(&mut stream, &mut body).await {
            Ok(Filled::Whole) => {}
            Ok(Filled::Nothing | Filled::Partial) => {
                eprintln!("kata-toolhost: harness socketpair ended inside a frame body");
                break;
            }
            Err(error) => {
                eprintln!("kata-toolhost: reading harness socketpair failed: {error}");
                break;
            }
        }
        let msg = match decode_frame::<LocalToToolhost>(&body) {
            Ok(frame) => HarnessInbound::Frame(frame),
            Err(error) => HarnessInbound::Refused(error.to_string()),
        };
        if inbound.send(msg).await.is_err() {
            return;
        }
    }
    let _ = inbound.send(HarnessInbound::End).await;
}

async fn write_harness_frames(
    mut stream: OwnedWriteHalf,
    mut relay: mpsc::Receiver<LocalFromToolhost>,
    mut tool: mpsc::Receiver<LocalFromToolhost>,
    events: mpsc::UnboundedSender<Event>,
) {
    let mut relay_open = true;
    let mut tool_open = true;
    while relay_open || tool_open {
        let frame = tokio::select! {
            msg = relay.recv(), if relay_open => if let Some(frame) = msg {
                frame
            } else {
                relay_open = false;
                continue;
            },
            msg = tool.recv(), if tool_open => if let Some(frame) = msg {
                frame
            } else {
                tool_open = false;
                continue;
            },
        };
        let bytes = match encode_frame(&frame) {
            Ok(bytes) => bytes,
            Err(error) => {
                eprintln!("kata-toolhost: harness frame did not encode and was dropped: {error}");
                continue;
            }
        };
        if let Err(error) = stream.write_all(&bytes).await {
            let _ = events.send(Event::HarnessBroken(error.to_string()));
            return;
        }
    }
}
