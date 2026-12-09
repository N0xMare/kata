//! Firecracker warm snapshot capture & fast clone restore over the local HTTP
//! API socket (ADR 0006 §7).
//!
//! Responsibilities:
//! - Drive Firecracker's local HTTP/1.1-over-Unix-socket API (`PATCH /vm`,
//!   `PUT /snapshot/create`, `PUT /snapshot/load`) without adding third-party
//!   HTTP crates.
//! - Enforce fail-closed pre-restore checks: non-symlink regular files,
//!   strictly read-only permissions (`(mode & 0o222) == 0`) on `mem.bin` and
//!   `vmstate.bin` so concurrent clones map `mem.bin` `MAP_PRIVATE` CoW with
//!   zero cross-clone RAM visibility, and exact SHA-256 verification before
//!   spawning the VMM.
//! - Connect host→guest over the per-clone overridden Firecracker vsock UDS
//!   (`CONNECT <port>\n` -> `OK <host_port>\n`) without buffered over-reads.
//! - Generate a fresh per-attempt 32-byte host CSPRNG entropy seed from
//!   `/dev/urandom` for post-restore guest kernel CRNG reseeding.

use std::fs::{self, File};
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::{MetadataExt as _, symlink};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

/// Host-path-independent CWD-relative drive names embedded inside Firecracker
/// `vmstate.bin` on capture and resolved via `<state_root>/drives/` on restore
/// (ADR 0006 §7).
pub const PORTABLE_ROOTFS_DRIVE_NAME: &str = "rootfs.erofs";
pub const PORTABLE_ENV_DRIVE_NAME: &str = "env.erofs";

/// Stage CWD-relative drive entries (`rootfs.erofs`, `env.erofs`) inside
/// `<state_root>/drives/` via hard-link (falling back to read-only symlink
/// across mount or hardlink boundaries) so Firecracker launched with
/// `.current_dir(&drives_dir)` opens host-path-independent drives on both
/// snapshot capture and cross-node snapshot restore with zero root or mount-ns.
pub fn prepare_portable_drives_dir(
    state_root: &Path,
    rootfs_erofs: &Path,
    env_erofs: &Path,
) -> Result<PathBuf, (String, String)> {
    let drives_dir = state_root.join("drives");
    fs::create_dir_all(&drives_dir).map_err(|e| {
        (
            "snapshot_drives_io".to_owned(),
            format!("create portable drives dir `{}`: {e}", drives_dir.display()),
        )
    })?;
    for (name, src) in [
        (PORTABLE_ROOTFS_DRIVE_NAME, rootfs_erofs),
        (PORTABLE_ENV_DRIVE_NAME, env_erofs),
    ] {
        let dst = drives_dir.join(name);
        let _ = fs::remove_file(&dst);
        let link_res = match fs::symlink_metadata(src) {
            Ok(meta) if meta.file_type().is_file() => {
                fs::hard_link(src, &dst).or_else(|_| symlink(src, &dst))
            }
            _ => symlink(src, &dst),
        };
        link_res.map_err(|e| {
            (
                "snapshot_drives_io".to_owned(),
                format!(
                    "stage portable drive `{name}` (`{}` -> `{}`): {e}",
                    dst.display(),
                    src.display()
                ),
            )
        })?;
    }
    Ok(drives_dir)
}

/// Metadata emitted by `kata-provider-firecracker` into the capture staging
/// directory beside `vmstate.bin` and `mem.bin` so `kata-worker`'s
/// `WarmSnapshotStore` records exact measured backing drive paths & digests.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaptureSidecarMeta {
    pub rootfs_erofs_path: String,
    pub rootfs_erofs_sha256: String,
    pub env_erofs_path: String,
    pub env_erofs_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sh_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub busybox_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssl_cert_file: Option<String>,
}

/// Fail-closed pre-restore verification of `vmstate.bin` and `mem.bin`.
///
/// Refuses:
/// - symlinks or non-regular files,
/// - empty files,
/// - any write permission bit (`(mode & 0o222) != 0`) so `mem.bin` stays
///   strictly read-only under concurrent `MAP_PRIVATE` CoW clones,
/// - SHA-256 digest mismatch on either `vmstate.bin` or `mem.bin`.
pub fn verify_restore_backing(
    vmstate_path: &Path,
    expected_vmstate_sha256: &str,
    mem_path: &Path,
    expected_mem_sha256: &str,
) -> Result<(), (String, String)> {
    verify_readonly_snapshot_file("vmstate.bin", vmstate_path, expected_vmstate_sha256)?;
    verify_readonly_snapshot_file("mem.bin", mem_path, expected_mem_sha256)?;
    Ok(())
}

fn verify_readonly_snapshot_file(
    label: &str,
    path: &Path,
    expected_sha256: &str,
) -> Result<(), (String, String)> {
    let meta = fs::symlink_metadata(path).map_err(|e| {
        (
            "snapshot_artifact_missing".to_owned(),
            format!("lstat snapshot {label} `{}`: {e}", path.display()),
        )
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err((
            "snapshot_symlink_refused".to_owned(),
            format!(
                "snapshot {label} `{}` must be a regular non-symlink file",
                path.display()
            ),
        ));
    }
    if meta.len() == 0 {
        return Err((
            "snapshot_artifact_empty".to_owned(),
            format!("snapshot {label} `{}` is empty", path.display()),
        ));
    }
    let mode = meta.mode() & 0o777;
    if (mode & 0o222) != 0 {
        return Err((
            "snapshot_backing_writable".to_owned(),
            format!(
                "snapshot {label} `{}` has writable mode {mode:#05o}; must be strictly read-only \
                 ((mode & 0o222) == 0) before MAP_PRIVATE restore",
                path.display()
            ),
        ));
    }
    let actual = sha256_file(path).map_err(|e| {
        (
            "snapshot_artifact_unreadable".to_owned(),
            format!("hash snapshot {label} `{}`: {e}", path.display()),
        )
    })?;
    if actual != expected_sha256 {
        return Err((
            "snapshot_digest_mismatch".to_owned(),
            format!(
                "snapshot {label} `{}` sha256 `{actual}` != expected `{expected_sha256}`",
                path.display()
            ),
        ));
    }
    Ok(())
}

fn sha256_file(path: &Path) -> io::Result<String> {
    let mut f = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Generate a fresh per-attempt 32-byte host CSPRNG entropy seed encoded as
/// 64 lowercase hex characters for post-restore guest kernel CRNG reseeding.
pub fn generate_entropy_seed_hex() -> Result<String, (String, String)> {
    let mut f = File::open("/dev/urandom").map_err(|e| {
        (
            "host_entropy_unavailable".to_owned(),
            format!("open host /dev/urandom for clone entropy seed: {e}"),
        )
    })?;
    let mut seed = [0u8; 32];
    f.read_exact(&mut seed).map_err(|e| {
        (
            "host_entropy_unavailable".to_owned(),
            format!("read 32 bytes from host /dev/urandom: {e}"),
        )
    })?;
    if seed.iter().all(|&b| b == 0) {
        return Err((
            "host_entropy_unavailable".to_owned(),
            "host /dev/urandom produced an all-zero 32-byte seed".to_owned(),
        ));
    }
    Ok(hex::encode(seed))
}

/// Build the per-attempt Firecracker API socket path paired with `vsock_base`
/// (kept short under Linux `SUN_LEN = 108` by placing `api.sock` beside
/// `vsock_base`, which `prepare_vsock_base` already guarantees is `< 96` bytes).
#[must_use]
pub fn api_socket_path_beside(vsock_base: &Path) -> PathBuf {
    vsock_base
        .parent()
        .unwrap_or_else(|| Path::new("/tmp"))
        .join("api.sock")
}

/// Poll until Firecracker binds its local `--api-sock` Unix domain socket,
/// using fast sub-millisecond polling initially so warm restores avoid
/// artificial sleep latency.
pub fn wait_for_api_socket(
    api_sock: &Path,
    timeout: Duration,
    cancel: &AtomicBool,
    mut check_exited: impl FnMut() -> Option<String>,
) -> Result<(), String> {
    let deadline = Instant::now() + timeout;
    let mut polls = 0u32;
    loop {
        if cancel.load(Ordering::SeqCst) {
            return Err("cancelled while waiting for Firecracker API socket".to_owned());
        }
        if let Some(exit_diag) = check_exited() {
            return Err(format!(
                "Firecracker exited before API socket `{}` became ready ({exit_diag})",
                api_sock.display()
            ));
        }
        match UnixStream::connect(api_sock) {
            Ok(_stream) => return Ok(()),
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                ) =>
            {
                if Instant::now() >= deadline {
                    return Err(format!(
                        "timed out waiting for Firecracker API socket `{}`: {err}",
                        api_sock.display()
                    ));
                }
                polls = polls.saturating_add(1);
                let delay = if polls <= 40 {
                    Duration::from_micros(250)
                } else if polls <= 140 {
                    Duration::from_millis(1)
                } else {
                    Duration::from_millis(5)
                };
                thread::sleep(delay);
            }
            Err(err) => {
                return Err(format!(
                    "connect Firecracker API socket `{}`: {err}",
                    api_sock.display()
                ));
            }
        }
    }
}

/// Pause a running Firecracker VM via `PATCH /vm {"state": "Paused"}`.
pub fn pause_vm(api_sock: &Path) -> Result<(), String> {
    let body = serde_json::json!({ "state": "Paused" });
    expect_api_2xx(api_sock, "PATCH", "/vm", &body)
}

/// Capture a full snapshot of a paused Firecracker VM via `PUT /snapshot/create`.
pub fn create_full_snapshot(
    api_sock: &Path,
    vmstate_path: &Path,
    mem_path: &Path,
) -> Result<(), String> {
    let body = serde_json::json!({
        "snapshot_type": "Full",
        "snapshot_path": vmstate_path.to_string_lossy(),
        "mem_file_path": mem_path.to_string_lossy(),
    });
    expect_api_2xx(api_sock, "PUT", "/snapshot/create", &body)
}

/// Build the `PUT /snapshot/load` JSON payload for Firecracker 1.16.1:
/// - `mem_backend` uses `File` (maps `mem.bin` `O_RDONLY` + `MAP_PRIVATE` CoW).
/// - `vsock_override` binds this clone to its own fresh per-attempt vsock UDS
///   path so concurrent clones never share a vsock path.
/// - `resume_vm: true` resumes vCPUs immediately in one HTTP round-trip.
#[must_use]
pub fn build_snapshot_load_body(
    vmstate_path: &Path,
    mem_path: &Path,
    vsock_uds_path: &Path,
) -> serde_json::Value {
    serde_json::json!({
        "snapshot_path": vmstate_path.to_string_lossy(),
        "mem_backend": {
            "backend_type": "File",
            "backend_path": mem_path.to_string_lossy(),
        },
        "vsock_override": {
            "uds_path": vsock_uds_path.to_string_lossy(),
        },
        "resume_vm": true,
    })
}

/// Load and immediately resume a warm snapshot via `PUT /snapshot/load`.
pub fn load_and_resume_snapshot(
    api_sock: &Path,
    vmstate_path: &Path,
    mem_path: &Path,
    vsock_uds_path: &Path,
) -> Result<(), String> {
    let body = build_snapshot_load_body(vmstate_path, mem_path, vsock_uds_path);
    expect_api_2xx(api_sock, "PUT", "/snapshot/load", &body)
}

fn expect_api_2xx(
    api_sock: &Path,
    method: &str,
    path: &str,
    body: &serde_json::Value,
) -> Result<(), String> {
    let (status, resp_body) = send_api_json(api_sock, method, path, body)?;
    if (200..300).contains(&status) {
        return Ok(());
    }
    Err(format!(
        "Firecracker API {method} {path} returned HTTP {status}: {}",
        resp_body.trim()
    ))
}

/// Execute one synchronous HTTP/1.1 JSON request over Firecracker's local
/// Unix domain API socket.
///
/// Firecracker's `micro_http` server responds with `Connection: keep-alive`
/// even when the client sends `Connection: close`, so we read headers up to
/// `\r\n\r\n` and then read exact `Content-Length` bytes (0 for `204 No Content`)
/// instead of calling `read_to_end`, avoiding a keep-alive hang.
pub fn send_api_json(
    api_sock: &Path,
    method: &str,
    path: &str,
    body: &serde_json::Value,
) -> Result<(u16, String), String> {
    let payload =
        serde_json::to_vec(body).map_err(|e| format!("serialize Firecracker API JSON: {e}"))?;
    let mut stream = UnixStream::connect(api_sock).map_err(|e| {
        format!(
            "connect Firecracker API socket `{}` for {method} {path}: {e}",
            api_sock.display()
        )
    })?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

    let header = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        payload.len()
    );
    stream
        .write_all(header.as_bytes())
        .and_then(|()| stream.write_all(&payload))
        .and_then(|()| stream.flush())
        .map_err(|e| format!("write Firecracker API {method} {path}: {e}"))?;

    read_http_response(&mut stream)
        .map_err(|e| format!("read Firecracker API {method} {path} response: {e}"))
}

fn read_http_response(stream: &mut impl io::Read) -> Result<(u16, String), String> {
    let mut buf = Vec::with_capacity(256);
    let mut chunk = [0u8; 512];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > 64 * 1024 {
            return Err("Firecracker HTTP response headers exceeded 64 KiB".to_owned());
        }
        let n = stream.read(&mut chunk).map_err(|e| e.to_string())?;
        if n == 0 {
            return Err(format!(
                "Firecracker closed API socket before header terminator: {:?}",
                String::from_utf8_lossy(&buf)
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
    };

    let header_str = std::str::from_utf8(&buf[..header_end])
        .map_err(|e| format!("non-UTF-8 Firecracker HTTP headers: {e}"))?;
    let mut lines = header_str.lines();
    let status_line = lines
        .next()
        .ok_or_else(|| "empty Firecracker HTTP status line".to_owned())?;
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| format!("malformed Firecracker HTTP status line: `{status_line}`"))?;

    let mut content_length: usize = 0;
    for line in lines {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
        {
            content_length = v
                .trim()
                .parse::<usize>()
                .map_err(|e| format!("invalid Content-Length `{}`: {e}", v.trim()))?;
        }
    }
    if content_length > 4 * 1024 * 1024 {
        return Err(format!(
            "Firecracker HTTP response Content-Length {content_length} exceeds 4 MiB"
        ));
    }

    let body_start = header_end + 4;
    let mut body = buf[body_start..].to_vec();
    if status_code == 204 || content_length == 0 {
        body.truncate(content_length);
        return Ok((status_code, String::from_utf8_lossy(&body).into_owned()));
    }
    while body.len() < content_length {
        let remaining = content_length - body.len();
        let to_read = remaining.min(chunk.len());
        let n = stream
            .read(&mut chunk[..to_read])
            .map_err(|e| e.to_string())?;
        if n == 0 {
            return Err(format!(
                "Firecracker closed API socket mid-body ({} / {content_length} bytes)",
                body.len()
            ));
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_length);
    Ok((status_code, String::from_utf8_lossy(&body).into_owned()))
}

/// Dial a guest listening `AF_VSOCK` port through Firecracker's host UDS mux
/// (`CONNECT <port>\n` -> `OK <host_port>\n`).
///
/// Reads the `OK <host_port>\n` response strictly byte-by-byte without a
/// `BufReader` so zero bytes of the subsequent binary control frame are ever
/// consumed into a userspace buffer.
pub fn connect_host_to_guest_vsock(
    vsock_uds_path: &Path,
    guest_port: u32,
    timeout: Duration,
    cancel: &AtomicBool,
    mut check_exited: impl FnMut() -> Option<String>,
) -> Result<UnixStream, String> {
    let deadline = Instant::now() + timeout;
    let connect_cmd = format!("CONNECT {guest_port}\n");
    let mut attempts = 0u32;

    loop {
        if cancel.load(Ordering::SeqCst) {
            return Err("cancelled while connecting to restored guest vsock".to_owned());
        }
        if let Some(exit_diag) = check_exited() {
            return Err(format!(
                "restored Firecracker exited before guest vsock port {guest_port} connected ({exit_diag})"
            ));
        }

        match try_vsock_connect_once(vsock_uds_path, &connect_cmd) {
            Ok(stream) => return Ok(stream),
            Err(err) => {
                if Instant::now() >= deadline {
                    return Err(format!(
                        "timed out connecting host->guest vsock `{}` port {guest_port}: {err}",
                        vsock_uds_path.display()
                    ));
                }
                attempts = attempts.saturating_add(1);
                let delay = if attempts <= 40 {
                    Duration::from_micros(250)
                } else if attempts <= 140 {
                    Duration::from_millis(1)
                } else {
                    Duration::from_millis(5)
                };
                thread::sleep(delay);
            }
        }
    }
}

fn try_vsock_connect_once(vsock_uds_path: &Path, connect_cmd: &str) -> Result<UnixStream, String> {
    let mut stream = UnixStream::connect(vsock_uds_path)
        .map_err(|e| format!("connect `{}`: {e}", vsock_uds_path.display()))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    stream
        .write_all(connect_cmd.as_bytes())
        .and_then(|()| stream.flush())
        .map_err(|e| format!("write CONNECT: {e}"))?;

    let mut line = Vec::with_capacity(32);
    let mut byte = [0u8; 1];
    loop {
        match stream.read(&mut byte) {
            Ok(0) => {
                return Err(format!(
                    "vsock mux closed before OK line (got {:?})",
                    String::from_utf8_lossy(&line)
                ));
            }
            Ok(_) => {
                if byte[0] == b'\n' {
                    break;
                }
                line.push(byte[0]);
                if line.len() > 128 {
                    return Err("vsock mux handshake line exceeded 128 bytes".to_owned());
                }
            }
            Err(e) => return Err(format!("read vsock mux OK line: {e}")),
        }
    }
    let resp = String::from_utf8_lossy(&line);
    if !resp.starts_with("OK ") {
        return Err(format!("vsock mux refused CONNECT: `{resp}`"));
    }
    let _ = stream.set_read_timeout(None);
    let _ = stream.set_write_timeout(None);
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt as _, symlink};
    use std::os::unix::net::UnixListener;

    #[test]
    fn verify_restore_backing_refuses_writable_symlink_and_digest_mismatch() {
        let dir = tempfile::tempdir().unwrap();
        let vmstate = dir.path().join("vmstate.bin");
        let mem = dir.path().join("mem.bin");
        fs::write(&vmstate, b"vmstate-bytes").unwrap();
        fs::write(&mem, b"mem-bytes-private-cow").unwrap();
        let vm_sha = sha256_file(&vmstate).unwrap();
        let mem_sha = sha256_file(&mem).unwrap();

        // Writable files MUST be refused before MAP_PRIVATE restore.
        fs::set_permissions(&vmstate, fs::Permissions::from_mode(0o444)).unwrap();
        fs::set_permissions(&mem, fs::Permissions::from_mode(0o644)).unwrap();
        let (code, _) =
            verify_restore_backing(&vmstate, &vm_sha, &mem, &mem_sha).expect_err("writable mem");
        assert_eq!(code, "snapshot_backing_writable");

        // Strictly read-only (0444) passes.
        fs::set_permissions(&mem, fs::Permissions::from_mode(0o444)).unwrap();
        verify_restore_backing(&vmstate, &vm_sha, &mem, &mem_sha).expect("read-only passes");

        // 1-byte digest mismatch refused fail-closed.
        let (code, _) = verify_restore_backing(&vmstate, &"0".repeat(64), &mem, &mem_sha)
            .expect_err("bad vmstate sha");
        assert_eq!(code, "snapshot_digest_mismatch");

        let (code, _) = verify_restore_backing(&vmstate, &vm_sha, &mem, &"f".repeat(64))
            .expect_err("bad mem sha");
        assert_eq!(code, "snapshot_digest_mismatch");

        // Symlink refused fail-closed.
        let link = dir.path().join("vmstate.link");
        symlink(&vmstate, &link).unwrap();
        let (code, _) =
            verify_restore_backing(&link, &vm_sha, &mem, &mem_sha).expect_err("symlink");
        assert_eq!(code, "snapshot_symlink_refused");
    }

    #[test]
    fn snapshot_load_payload_uses_file_mem_backend_and_vsock_override() {
        let body = build_snapshot_load_body(
            Path::new("/var/lib/kata/fc-snapshots/abc/vmstate.bin"),
            Path::new("/var/lib/kata/fc-snapshots/abc/mem.bin"),
            Path::new("/tmp/kfc-123/v.sock"),
        );
        assert_eq!(
            body["snapshot_path"],
            "/var/lib/kata/fc-snapshots/abc/vmstate.bin"
        );
        assert_eq!(body["mem_backend"]["backend_type"], "File");
        assert_eq!(
            body["mem_backend"]["backend_path"],
            "/var/lib/kata/fc-snapshots/abc/mem.bin"
        );
        assert_eq!(body["vsock_override"]["uds_path"], "/tmp/kfc-123/v.sock");
        assert_eq!(body["resume_vm"], true);
    }

    #[test]
    fn host_to_guest_vsock_handshake_preserves_subsequent_bytes_without_overread() {
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("v.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();

        let srv = thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut req = [0u8; 13];
            conn.read_exact(&mut req).unwrap();
            assert_eq!(&req, b"CONNECT 5000\n");
            // Send OK line + immediate binary payload in a SINGLE write to prove zero over-read.
            conn.write_all(b"OK 1073741824\nPAYLOAD").unwrap();
            conn.flush().unwrap();
        });

        let cancel = AtomicBool::new(false);
        let mut client =
            connect_host_to_guest_vsock(&sock_path, 5000, Duration::from_secs(2), &cancel, || None)
                .expect("connect");
        let mut tail = [0u8; 7];
        client.read_exact(&mut tail).unwrap();
        assert_eq!(&tail, b"PAYLOAD");
        srv.join().unwrap();
    }

    #[test]
    fn generate_entropy_seed_hex_produces_distinct_32_byte_hex_seeds() {
        let a = generate_entropy_seed_hex().expect("seed a");
        let b = generate_entropy_seed_hex().expect("seed b");
        assert_eq!(a.len(), 64);
        assert_eq!(b.len(), 64);
        assert!(a.bytes().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);
    }

    #[test]
    fn read_http_response_handles_keepalive_204_and_content_length_without_eof() {
        // Keep-alive 204 over a real Unix socket that stays open (regression test:
        // Firecracker micro_http keeps the socket open even after 204 No Content).
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("api.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        let srv = thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut req_buf = [0u8; 512];
            let _ = conn.read(&mut req_buf);
            conn.write_all(b"HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\n\r\n")
                .unwrap();
            conn.flush().unwrap();
            // Intentionally hold connection open until client finishes reading!
            let _ = done_rx.recv();
        });

        let (status, body) = send_api_json(
            &sock_path,
            "PATCH",
            "/vm",
            &serde_json::json!({"state": "Paused"}),
        )
        .expect("keep-alive 204 must return immediately without EOF");
        assert_eq!(status, 204);
        assert!(body.is_empty());
        let _ = done_tx.send(());
        srv.join().unwrap();

        let err_resp = b"HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: 23\r\nConnection: keep-alive\r\n\r\n{\"fault_message\":\"bad\"}";
        let (status, body) = read_http_response(&mut std::io::Cursor::new(err_resp)).unwrap();
        assert_eq!(status, 400);
        assert_eq!(body, "{\"fault_message\":\"bad\"}");
    }

    #[test]
    fn prepare_portable_drives_dir_stages_cwd_relative_rootfs_and_env() {
        let dir = tempfile::tempdir().unwrap();
        let src_dir = dir.path().join("cache-node-b");
        let state_root = dir.path().join("attempt-state");
        fs::create_dir_all(&src_dir).unwrap();
        let rootfs = src_dir.join("runtime-abc.erofs");
        let env = src_dir.join("env-def.erofs");
        fs::write(&rootfs, b"rootfs-bytes").unwrap();
        fs::write(&env, b"env-bytes").unwrap();

        let drives_dir =
            prepare_portable_drives_dir(&state_root, &rootfs, &env).expect("stage portable drives");
        assert_eq!(
            fs::read(drives_dir.join(PORTABLE_ROOTFS_DRIVE_NAME)).unwrap(),
            b"rootfs-bytes"
        );
        assert_eq!(
            fs::read(drives_dir.join(PORTABLE_ENV_DRIVE_NAME)).unwrap(),
            b"env-bytes"
        );
    }
}
