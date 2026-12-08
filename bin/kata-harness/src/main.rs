//! `kata-harness`: the in-capsule nanocode agent harness (ADR 0003 §6).
//!
//! Spawned as a sibling binary by `kata-toolhost` inside the attempt's rootless
//! capsule with an empty environment, zero credentials, and a Unix `SOCK_STREAM`
//! socketpair on fd 0. Every model HTTP request and WebSocket frame leaves the
//! capsule through `kata-harness-protocol` frames wrapped in `LocalToToolhost::Relay`
//! chunks; every tool call (`exec_command`, `Bash`, `run_command`, file verbs)
//! stays inside the capsule over `LocalToToolhost::Tool` on the same socketpair.
//!
//! # Startup sequence
//!
//! 1. [`kata_code_mode_host::run_if_interpreter`] runs first so Code Mode
//!    CM1/CM2 re-execs of `/.kata/kata-harness` enter the confined JS
//!    interpreter before touching the socketpair or starting Tokio.
//! 2. Restore `SIGSEGV` and `SIGBUS` to `SIG_DFL` (matching `kata-toolhost`).
//! 3. Clear dumpability (`PR_SET_DUMPABLE = 0`) before reading any frame or
//!    starting Tokio so same-uid capsule tool processes cannot inspect
//!    `/proc/<pid>/mem` or `/proc/<pid>/fd/*`.
//! 4. Mark any inherited descriptor above 2 `FD_CLOEXEC`.
//! 5. Safely adopt the socketpair from fd 0 via `fcntl(F_DUPFD_CLOEXEC, 3)` and
//!    repoint fd 0 to `/dev/null` so nothing inside nanocode or djs can ever
//!    read or corrupt the framing stream.
//! 6. Build a single-threaded Tokio runtime (`max_blocking_threads = 2`) to
//!    stay well inside the capsule `pids.max = 64` ceiling.
//! 7. Install kata's Code Mode interpreter limits pointing at `/proc/self/exe`.
//! 8. Run [`kata_agent_nanocode::harness_runner::run`] for one turn: emit
//!    unsolicited `Hello`, execute the turn, flush `TurnFinished`, and exit 0.

use std::os::unix::net::UnixStream as StdUnixStream;
use std::process::ExitCode;

/// Blocking pool ceiling on the current-thread Tokio runtime, matching
/// `kata-toolhost` so the harness holds 1 OS thread at steady state against
/// capsule `pids.max = 64`.
const MAX_BLOCKING_THREADS: usize = 2;

const EXIT_ABNORMAL: u8 = 1;

fn main() -> ExitCode {
    kata_code_mode_host::run_if_interpreter();

    if let Err(why) = restore_fault_signals() {
        return refuse(&why);
    }
    if let Err(error) =
        rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
    {
        return refuse(&format!(
            "PR_SET_DUMPABLE 0 failed ({error}), so a capsule process could open this harness's \
             descriptors"
        ));
    }
    if let Err(why) = close_inherited_descriptors_on_exec() {
        return refuse(&why);
    }
    let std_stream = match adopt_socketpair_stdin() {
        Ok(stream) => stream,
        Err(why) => return refuse(&why),
    };
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .max_blocking_threads(MAX_BLOCKING_THREADS)
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => return refuse(&format!("the runtime could not be built ({error})")),
    };
    kata_agent_nanocode::install_code_mode_limits();

    let result = runtime.block_on(async move {
        let stream = tokio::net::UnixStream::from_std(std_stream)
            .map_err(|error| format!("registering harness socketpair with tokio ({error})"))?;
        let (read_half, write_half) = stream.into_split();
        kata_agent_nanocode::harness_runner::run(read_half, write_half).await
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => refuse(&why),
    }
}

/// Adopt the Unix socketpair passed on fd 0 by `kata-toolhost` into an owned,
/// `FD_CLOEXEC`, non-blocking `UnixStream`, and repoint fd 0 to `/dev/null` so
/// nothing in nanocode or djs can ever read from the protocol socketpair.
fn adopt_socketpair_stdin() -> Result<StdUnixStream, String> {
    let sock_fd = rustix::io::fcntl_dupfd_cloexec(rustix::stdio::stdin(), 3)
        .map_err(|error| format!("duplicating socketpair off stdin failed ({error})"))?;
    let devnull = rustix::fs::open(
        "/dev/null",
        rustix::fs::OFlags::RDWR | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map_err(|error| format!("opening /dev/null failed ({error})"))?;
    rustix::stdio::dup2_stdin(&devnull)
        .map_err(|error| format!("replacing stdin with /dev/null failed ({error})"))?;
    drop(devnull);

    let stream = StdUnixStream::from(sock_fd);
    // Confirm fd 0 was actually a Unix socketpair (getsockname returns ENOTSOCK
    // on pipes/ttys/regular files).
    stream
        .local_addr()
        .map_err(|error| format!("stdin is not a Unix socketpair ({error})"))?;
    stream
        .set_nonblocking(true)
        .map_err(|error| format!("setting harness socketpair non-blocking failed ({error})"))?;
    Ok(stream)
}

/// Mark every descriptor this process inherited above 2 close-on-exec, so no
/// Code Mode interpreter child can inherit it.
fn close_inherited_descriptors_on_exec() -> Result<(), String> {
    let listed = std::fs::read_dir("/proc/self/fd").map_err(|error| {
        format!(
            "/proc/self/fd cannot be listed ({error}), so an inherited descriptor could reach \
             a child process"
        )
    })?;
    let inherited: Vec<i32> = listed
        .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse().ok())
        .filter(|fd| *fd > 2)
        .collect();
    for fd in inherited {
        // SAFETY: `fcntl(F_SETFD)` touches no memory and closes nothing, and no
        // other thread exists yet (the runtime is built later), so `fd` is the
        // descriptor the listing saw or, for the listing's own, none at all.
        #[allow(unsafe_code)]
        let set = unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
        if set == -1 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::EBADF) {
                continue;
            }
            return Err(format!(
                "inherited descriptor {fd} could not be marked close-on-exec ({error}), so a \
                 child process could inherit it"
            ));
        }
    }
    Ok(())
}

/// Restore SIGSEGV and SIGBUS to the default disposition, undoing the
/// stack-overflow handlers std installs before `main` (matching `kata-toolhost`).
fn restore_fault_signals() -> Result<(), String> {
    for (signal, name) in [(libc::SIGSEGV, "SIGSEGV"), (libc::SIGBUS, "SIGBUS")] {
        // SAFETY: no other thread exists yet (the runtime is built later), and
        // `SIG_DFL` is a disposition, not a handler that could run.
        #[allow(unsafe_code)]
        let previous = unsafe { libc::signal(signal, libc::SIG_DFL) };
        if previous == libc::SIG_ERR {
            return Err(format!(
                "{name} could not be restored to its default ({})",
                std::io::Error::last_os_error()
            ));
        }
    }
    Ok(())
}

fn refuse(why: &str) -> ExitCode {
    eprintln!("kata-harness: {why}");
    ExitCode::from(EXIT_ABNORMAL)
}
