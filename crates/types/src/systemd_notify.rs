//! Minimal pure-Rust systemd `sd_notify(3)` client for headless daemon units
//! (`Type=notify`, `WatchdogSec=...`).
//!
//! Talks directly to `$NOTIFY_SOCKET` over a connectionless Unix datagram socket
//! using only `std::os::unix::net::UnixDatagram` (zero external dependencies,
//! `#![forbid(unsafe_code)]`). Supports both filesystem paths (`/run/systemd/notify`)
//! and Linux abstract namespace sockets (`@name`). When `$NOTIFY_SOCKET` is unset
//! (e.g. local development or non-systemd supervision), every notification is a
//! clean no-op returning `Ok(false)`.

#![forbid(unsafe_code)]

use std::io;
use std::time::Duration;

/// Minimum watchdog ping interval so a tiny configured `WATCHDOG_USEC` cannot
/// spin a tight timer loop.
const MIN_WATCHDOG_INTERVAL: Duration = Duration::from_millis(500);

/// Send `READY=1` to systemd indicating the daemon has finished startup
/// initialization and is serving requests / connected to its control plane.
pub fn notify_ready() -> io::Result<bool> {
    notify_state("READY=1")
}

/// Send `WATCHDOG=1` to systemd to refresh the `WatchdogSec=` liveness timer.
pub fn notify_watchdog() -> io::Result<bool> {
    notify_state("WATCHDOG=1")
}

/// Send `STOPPING=1` to systemd indicating graceful shutdown has begun.
pub fn notify_stopping() -> io::Result<bool> {
    notify_state("STOPPING=1")
}

/// Compute the recommended watchdog heartbeat period from systemd's
/// `WATCHDOG_USEC` (and optional `WATCHDOG_PID`) environment variables.
///
/// Follows the `sd_watchdog_enabled(3)` contract: returns `None` when
/// `WATCHDOG_USEC` is unset/zero or `WATCHDOG_PID` names a different PID, and
/// `Some(max(usec / 2, 500ms))` otherwise.
#[must_use]
pub fn watchdog_interval() -> Option<Duration> {
    watchdog_interval_from(
        std::env::var("WATCHDOG_USEC").ok().as_deref(),
        std::env::var("WATCHDOG_PID").ok().as_deref(),
        std::process::id(),
    )
}

fn watchdog_interval_from(
    usec_raw: Option<&str>,
    pid_raw: Option<&str>,
    current_pid: u32,
) -> Option<Duration> {
    if let Some(pid_str) = pid_raw.map(str::trim).filter(|s| !s.is_empty()) {
        let target_pid: u32 = pid_str.parse().ok()?;
        if target_pid != current_pid {
            return None;
        }
    }
    let usec: u64 = usec_raw?.trim().parse().ok()?;
    if usec == 0 {
        return None;
    }
    let half = Duration::from_micros(usec / 2);
    Some(half.max(MIN_WATCHDOG_INTERVAL))
}

/// Send an arbitrary `sd_notify(3)` state payload to `$NOTIFY_SOCKET`.
///
/// Returns `Ok(true)` when a datagram was transmitted, `Ok(false)` when
/// `NOTIFY_SOCKET` is unset/empty, or `Err` on socket I/O error.
pub fn notify_state(state: &str) -> io::Result<bool> {
    let Some(socket_spec) = std::env::var("NOTIFY_SOCKET")
        .ok()
        .filter(|s| !s.trim().is_empty())
    else {
        return Ok(false);
    };
    send_to_socket(&socket_spec, state).map(|()| true)
}

#[cfg(unix)]
fn send_to_socket(socket_spec: &str, state: &str) -> io::Result<()> {
    use std::os::unix::net::UnixDatagram;

    let sock = UnixDatagram::unbound()?;
    if let Some(abstract_name) = socket_spec.strip_prefix('@') {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            use std::os::linux::net::SocketAddrExt as _;
            use std::os::unix::net::SocketAddr;
            let addr = SocketAddr::from_abstract_name(abstract_name.as_bytes())?;
            sock.send_to_addr(state.as_bytes(), &addr)?;
            return Ok(());
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let _ = abstract_name;
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "abstract Unix sockets are only supported on Linux",
            ));
        }
    }
    sock.send_to(state.as_bytes(), socket_spec)?;
    Ok(())
}

#[cfg(not(unix))]
fn send_to_socket(_socket_spec: &str, _state: &str) -> io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn watchdog_interval_honors_half_period_floor_and_pid_filter() {
        assert_eq!(watchdog_interval_from(None, None, 1234), None);
        assert_eq!(watchdog_interval_from(Some("0"), None, 1234), None);
        assert_eq!(
            watchdog_interval_from(Some("10000000"), None, 1234),
            Some(Duration::from_secs(5))
        );
        // Floor clamp prevents spin loops on tiny intervals.
        assert_eq!(
            watchdog_interval_from(Some("200000"), None, 1234),
            Some(MIN_WATCHDOG_INTERVAL)
        );
        // Matching PID passes; foreign PID is ignored per sd_watchdog_enabled(3).
        assert_eq!(
            watchdog_interval_from(Some("10000000"), Some("1234"), 1234),
            Some(Duration::from_secs(5))
        );
        assert_eq!(
            watchdog_interval_from(Some("10000000"), Some("9999"), 1234),
            None
        );
    }

    #[cfg(unix)]
    #[test]
    fn send_to_socket_delivers_exact_sd_notify_datagrams() {
        use std::os::unix::net::UnixDatagram;

        let dir = tempfile::tempdir().expect("tempdir");
        let sock_path = dir.path().join("notify.sock");
        let server = UnixDatagram::bind(&sock_path).expect("bind notify socket");
        server
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("set read timeout");

        let spec = sock_path.to_str().expect("utf-8 path");
        for expected in ["READY=1", "WATCHDOG=1", "STOPPING=1"] {
            send_to_socket(spec, expected).expect("send sd_notify datagram");
            let mut buf = [0u8; 64];
            let n = server.recv(&mut buf).expect("recv sd_notify datagram");
            assert_eq!(&buf[..n], expected.as_bytes());
        }
    }
}
