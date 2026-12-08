//! Native structured shell-stage output capture on the worker.
//!
//! When a `Command` capsule carries a [`ShellCaptureSpec`], the container runtime
//! exposes `$KATA_OUTPUT_JSON` (`/out/.kata-output.json`) inside the attempt's
//! writable `/out` bind. After confirmed container teardown, this module turns
//! the attempt's `/out/.kata-output.json` (when present and non-empty) OR its
//! raw `stdout` / `stderr` spools and exit code into strictly Rust-encoded JSON
//! bytes — eliminating brittle shell `tr` / `sed` / `printf` JSON-escaping hacks.
//!
//! # Precedence & fail-closed guarantees
//!
//! 1. **Explicit `$KATA_OUTPUT_JSON` file (`/out/.kata-output.json`)**:
//!    - Inspected via `symlink_metadata` (symlinks and non-regular files are
//!      refused rather than followed out of `/out`).
//!    - If present and non-empty: size-checked against `max_json_bytes` BEFORE
//!      reading, parsed strictly with `serde_json::from_slice`, and re-encoded
//!      canonically. Malformed JSON is refused fail-closed — it never falls back
//!      silently to stdout.
//!    - If absent or 0 bytes: falls through to step 2.
//! 2. **Synthesized execution metadata**:
//!    - Always encodes `exit_code` (`i32`), `passed` (`bool`), and bounded
//!      UTF-8-lossy `stdout_tail`, `stderr_tail`, and `output_tail` via
//!      `serde_json` (losslessly escaping quotes, backslashes, newlines, ANSI
//!      escapes, control bytes, and invalid UTF-8 sequences).
//!    - When `spec.mode == ShellCaptureMode::StructuredVerdict`, also emits
//!      `verdict` (`"passed"` | `"failed"`) and `feedback` (equal to
//!      `output_tail`, or a concise exit-code message when a failing command
//!      produced no output).
//!    - Automatically bounds tail lengths so the serialized JSON fits within
//!      `max_json_bytes` (the capsule's remaining `output_bytes` headroom beside
//!      `stderr`).

use std::path::Path;

use kata_types::error::KataError;
use kata_types::execution_contract::{
    SHELL_OUTPUT_JSON_GUEST_PATH, SHELL_OUTPUT_JSON_REL_PATH, ShellCaptureMode, ShellCaptureSpec,
};
use serde_json::{Map, Value};

use crate::result_publication::ResultPublicationRefusal;

/// Produce the canonical structured JSON payload for one completed shell capsule
/// carrying `spec`.
///
/// `max_json_bytes` is the remaining `output_bytes` budget available for the
/// published stdout blob (`capsule.budgets().output_bytes.saturating_sub(stderr_bytes)`).
///
/// # Errors
///
/// * [`ResultPublicationRefusal::UnrepresentableEntry`] if `/out/.kata-output.json`
///   is a symlink, directory, or special file.
/// * [`ResultPublicationRefusal::TooManyBytes`] if `/out/.kata-output.json` exceeds
///   `max_json_bytes`.
/// * [`ResultPublicationRefusal::PublicationFailed`] if `/out/.kata-output.json`
///   cannot be read, contains malformed JSON, or even a zero-tail metadata object
///   cannot fit in `max_json_bytes`.
pub fn capture_structured_shell_output(
    out_dir: &Path,
    raw_stdout: &[u8],
    raw_stderr: &[u8],
    exit_code: Option<i32>,
    spec: &ShellCaptureSpec,
    max_json_bytes: u64,
) -> Result<Vec<u8>, ResultPublicationRefusal> {
    spec.validate()
        .map_err(ResultPublicationRefusal::PublicationFailed)?;

    if let Some(explicit_json) = read_explicit_output_json(out_dir, max_json_bytes)? {
        return Ok(explicit_json);
    }

    synthesize_structured_metadata(raw_stdout, raw_stderr, exit_code, *spec, max_json_bytes)
}

/// Inspect `<out_dir>/.kata-output.json` without following symlinks.
///
/// On Unix, opens the file with `O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK`
/// via `rustix::fs::open` and reads directly from the verified file descriptor
/// (so neither a symlink race nor a guest-planted FIFO can redirect or block
/// the worker).
///
/// Returns `Ok(None)` if the file does not exist or is empty (0 bytes),
/// `Ok(Some(canonical_json_bytes))` if it contains valid JSON within
/// `max_json_bytes`, and refuses malformed JSON, symlinks, non-regular files,
/// or over-budget files.
fn read_explicit_output_json(
    out_dir: &Path,
    max_json_bytes: u64,
) -> Result<Option<Vec<u8>>, ResultPublicationRefusal> {
    use std::io::Read as _;

    let path = out_dir.join(SHELL_OUTPUT_JSON_REL_PATH);
    let Some(file) = open_explicit_output_nofollow(&path)? else {
        return Ok(None);
    };
    let metadata = file
        .metadata()
        .map_err(|err| ResultPublicationRefusal::Unreadable {
            path: path.clone(),
            error: err.to_string(),
        })?;

    let file_type = metadata.file_type();
    if file_type.is_symlink() {
        return Err(ResultPublicationRefusal::UnrepresentableEntry {
            path,
            kind: "symlink",
        });
    }
    if !file_type.is_file() {
        return Err(ResultPublicationRefusal::UnrepresentableEntry {
            path,
            kind: if file_type.is_dir() {
                "directory"
            } else {
                "socket, fifo or device node"
            },
        });
    }

    let len = metadata.len();
    if len == 0 {
        return Ok(None);
    }
    if len > max_json_bytes {
        return Err(ResultPublicationRefusal::TooManyBytes {
            bytes: len,
            budget: max_json_bytes,
        });
    }

    let mut raw = Vec::with_capacity(usize::try_from(len.min(64 * 1024)).unwrap_or(64 * 1024));
    file.take(max_json_bytes.saturating_add(1))
        .read_to_end(&mut raw)
        .map_err(|err| {
            ResultPublicationRefusal::PublicationFailed(KataError::Storage(format!(
                "read {SHELL_OUTPUT_JSON_GUEST_PATH} ({}): {err}",
                path.display()
            )))
        })?;
    if raw.len() as u64 != len {
        return Err(ResultPublicationRefusal::MemberChanged {
            path,
            scanned: len,
            read: raw.len() as u64,
        });
    }

    let value: Value = serde_json::from_slice(&raw).map_err(|err| {
        ResultPublicationRefusal::PublicationFailed(KataError::Validation(format!(
            "structured shell output {SHELL_OUTPUT_JSON_GUEST_PATH} ($KATA_OUTPUT_JSON) is not \
             valid JSON: {err}"
        )))
    })?;

    let encoded = serde_json::to_vec(&value).map_err(|err| {
        ResultPublicationRefusal::PublicationFailed(KataError::Internal(format!(
            "re-encode {SHELL_OUTPUT_JSON_GUEST_PATH}: {err}"
        )))
    })?;
    if encoded.len() as u64 > max_json_bytes {
        return Err(ResultPublicationRefusal::TooManyBytes {
            bytes: encoded.len() as u64,
            budget: max_json_bytes,
        });
    }
    Ok(Some(encoded))
}

#[cfg(unix)]
fn open_explicit_output_nofollow(
    path: &Path,
) -> Result<Option<std::fs::File>, ResultPublicationRefusal> {
    use rustix::fs::{Mode, OFlags};
    use rustix::io::Errno;

    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
    match rustix::fs::open(path, flags, Mode::empty()) {
        Ok(fd) => Ok(Some(std::fs::File::from(fd))),
        Err(Errno::NOENT) => Ok(None),
        Err(Errno::LOOP) => Err(ResultPublicationRefusal::UnrepresentableEntry {
            path: path.to_path_buf(),
            kind: "symlink",
        }),
        Err(Errno::NXIO | Errno::OPNOTSUPP) => {
            Err(ResultPublicationRefusal::UnrepresentableEntry {
                path: path.to_path_buf(),
                kind: "socket, fifo or device node",
            })
        }
        Err(err) => Err(ResultPublicationRefusal::Unreadable {
            path: path.to_path_buf(),
            error: err.to_string(),
        }),
    }
}

#[cfg(not(unix))]
fn open_explicit_output_nofollow(
    path: &Path,
) -> Result<Option<std::fs::File>, ResultPublicationRefusal> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(ResultPublicationRefusal::Unreadable {
                path: path.to_path_buf(),
                error: err.to_string(),
            });
        }
    };
    if meta.file_type().is_symlink() {
        return Err(ResultPublicationRefusal::UnrepresentableEntry {
            path: path.to_path_buf(),
            kind: "symlink",
        });
    }
    std::fs::File::open(path)
        .map(Some)
        .map_err(|err| ResultPublicationRefusal::Unreadable {
            path: path.to_path_buf(),
            error: err.to_string(),
        })
}

fn synthesize_structured_metadata(
    raw_stdout: &[u8],
    raw_stderr: &[u8],
    exit_code: Option<i32>,
    spec: ShellCaptureSpec,
    max_json_bytes: u64,
) -> Result<Vec<u8>, ResultPublicationRefusal> {
    let mut tail_limit = spec.tail_bytes as usize;
    loop {
        let encoded =
            encode_metadata_object(raw_stdout, raw_stderr, exit_code, spec.mode, tail_limit)?;
        if encoded.len() as u64 <= max_json_bytes {
            return Ok(encoded);
        }
        if tail_limit == 0 {
            return Err(ResultPublicationRefusal::TooManyBytes {
                bytes: encoded.len() as u64,
                budget: max_json_bytes,
            });
        }
        tail_limit /= 2;
    }
}

fn encode_metadata_object(
    raw_stdout: &[u8],
    raw_stderr: &[u8],
    exit_code: Option<i32>,
    mode: ShellCaptureMode,
    tail_limit: usize,
) -> Result<Vec<u8>, ResultPublicationRefusal> {
    let code = exit_code.unwrap_or(-1);
    let passed = exit_code == Some(0);
    let stdout_tail = bounded_utf8_lossy_tail(raw_stdout, tail_limit);
    let stderr_tail = bounded_utf8_lossy_tail(raw_stderr, tail_limit);
    let output_tail = combined_output_tail(raw_stdout, raw_stderr, tail_limit);

    let mut map = Map::new();
    if mode.includes_verdict() {
        let verdict = if passed { "passed" } else { "failed" };
        let feedback = if !output_tail.is_empty() {
            output_tail.clone()
        } else if passed {
            String::new()
        } else {
            format!("command exited with status {code}")
        };
        map.insert("verdict".to_owned(), Value::String(verdict.to_owned()));
        map.insert("feedback".to_owned(), Value::String(feedback));
    }
    map.insert("passed".to_owned(), Value::Bool(passed));
    map.insert("exit_code".to_owned(), Value::Number(code.into()));
    map.insert("stdout_tail".to_owned(), Value::String(stdout_tail));
    map.insert("stderr_tail".to_owned(), Value::String(stderr_tail));
    map.insert("output_tail".to_owned(), Value::String(output_tail));

    serde_json::to_vec(&Value::Object(map)).map_err(|err| {
        ResultPublicationRefusal::PublicationFailed(KataError::Internal(format!(
            "encode structured shell capture metadata: {err}"
        )))
    })
}

/// Extract at most the last `max_bytes` of `bytes` and decode lossily as UTF-8.
///
/// When `bytes` is truncated from the front, any orphaned leading UTF-8
/// continuation bytes (`0b10xx_xxxx`) at the slice boundary are skipped so a
/// clean multibyte character cut does not inject spurious replacement characters.
#[must_use]
pub fn bounded_utf8_lossy_tail(bytes: &[u8], max_bytes: usize) -> String {
    if max_bytes == 0 || bytes.is_empty() {
        return String::new();
    }
    let slice = if bytes.len() <= max_bytes {
        bytes
    } else {
        let mut start = bytes.len() - max_bytes;
        // Skip leading UTF-8 continuation bytes (10xxxxxx) created by slicing
        // mid-codepoint (at most 3 bytes for a 4-byte UTF-8 sequence).
        let mut skipped = 0usize;
        while start < bytes.len() && skipped < 3 && (bytes[start] & 0b1100_0000) == 0b1000_0000 {
            start += 1;
            skipped += 1;
        }
        &bytes[start..]
    };
    String::from_utf8_lossy(slice).into_owned()
}

fn combined_output_tail(raw_stdout: &[u8], raw_stderr: &[u8], max_bytes: usize) -> String {
    if max_bytes == 0 {
        return String::new();
    }
    match (raw_stdout.is_empty(), raw_stderr.is_empty()) {
        (true, true) => String::new(),
        (false, true) => bounded_utf8_lossy_tail(raw_stdout, max_bytes),
        (true, false) => bounded_utf8_lossy_tail(raw_stderr, max_bytes),
        (false, false) => {
            // Preserve the tail across stdout + stderr without copying huge streams.
            if raw_stderr.len() >= max_bytes {
                return bounded_utf8_lossy_tail(raw_stderr, max_bytes);
            }
            let needs_sep = !raw_stdout.ends_with(b"\n");
            let sep_len = usize::from(needs_sep);
            let stdout_budget = max_bytes.saturating_sub(raw_stderr.len() + sep_len);
            let mut combined = Vec::with_capacity(max_bytes);
            if stdout_budget > 0 {
                let start = raw_stdout.len().saturating_sub(stdout_budget);
                combined.extend_from_slice(&raw_stdout[start..]);
                if needs_sep {
                    combined.push(b'\n');
                }
            }
            combined.extend_from_slice(raw_stderr);
            bounded_utf8_lossy_tail(&combined, max_bytes)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lossless_json_encoding_for_quotes_backslashes_newlines_ansi_control_and_utf8() {
        let dir = tempfile::tempdir().expect("tempdir");
        let spec = ShellCaptureSpec::structured_verdict(4096).expect("valid spec");
        let nasty_stdout = b"line 1: \"quoted\" and \\backslash\\ and 'single'\nline 2: \x1b[31mRED\x1b[0m \x00\x07\t\r\nutf8: \xe2\x9c\x93 \xf0\x9f\x94\xa5 invalid: \xff\xfe";
        let nasty_stderr = b"err: \"boom\\path\"\nsecond err line";

        let bytes = capture_structured_shell_output(
            dir.path(),
            nasty_stdout,
            nasty_stderr,
            Some(1),
            &spec,
            1 << 20,
        )
        .expect("capture succeeds");
        let parsed: Value = serde_json::from_slice(&bytes).expect("valid JSON");

        assert_eq!(parsed["verdict"], "failed");
        assert_eq!(parsed["passed"], false);
        assert_eq!(parsed["exit_code"], 1);
        let stdout_tail = parsed["stdout_tail"].as_str().expect("stdout_tail string");
        assert!(stdout_tail.contains("\"quoted\""));
        assert!(stdout_tail.contains("\\backslash\\"));
        assert!(stdout_tail.contains('\n'));
        assert!(stdout_tail.contains("\x1b[31mRED\x1b[0m"));
        assert!(stdout_tail.contains('\u{0000}'));
        assert!(stdout_tail.contains('✓'));
        assert!(stdout_tail.contains('🔥'));
        assert!(stdout_tail.contains('\u{FFFD}'));

        let stderr_tail = parsed["stderr_tail"].as_str().expect("stderr_tail string");
        assert_eq!(stderr_tail, "err: \"boom\\path\"\nsecond err line");

        let feedback = parsed["feedback"].as_str().expect("feedback string");
        assert!(feedback.contains("\"quoted\""));
        assert!(feedback.contains("err: \"boom\\path\""));
        assert_eq!(feedback, parsed["output_tail"].as_str().unwrap());
    }

    #[test]
    fn explicit_kata_output_json_bypasses_noisy_stdout_and_validates_strictly() {
        let dir = tempfile::tempdir().expect("tempdir");
        let spec = ShellCaptureSpec::structured(4096).expect("valid spec");
        std::fs::write(
            dir.path().join(SHELL_OUTPUT_JSON_REL_PATH),
            r#"{"status":"ok","items":["a\"b","c\\d"],"count":3}"#,
        )
        .expect("write output json");

        let noisy_stdout = b"Compiling 42 crates...\nwarning: noisy log line\nnot json at all!\n";
        let bytes = capture_structured_shell_output(
            dir.path(),
            noisy_stdout,
            b"some stderr warning",
            Some(0),
            &spec,
            1 << 20,
        )
        .expect("explicit JSON captured");
        let parsed: Value = serde_json::from_slice(&bytes).expect("valid JSON");
        assert_eq!(parsed["status"], "ok");
        assert_eq!(parsed["count"], 3);
        assert_eq!(parsed["items"], serde_json::json!(["a\"b", "c\\d"]));
        assert!(parsed.get("stdout_tail").is_none());
    }

    #[test]
    fn malformed_kata_output_json_is_refused_fail_closed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let spec = ShellCaptureSpec::structured(4096).expect("valid spec");
        std::fs::write(
            dir.path().join(SHELL_OUTPUT_JSON_REL_PATH),
            b"{not valid json",
        )
        .expect("write broken json");

        let err =
            capture_structured_shell_output(dir.path(), b"ok stdout", b"", Some(0), &spec, 1 << 20)
                .expect_err("malformed $KATA_OUTPUT_JSON must be refused");
        assert!(
            err.to_string().contains("$KATA_OUTPUT_JSON")
                && err.to_string().contains("not valid JSON"),
            "unexpected error: {err}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn symlink_kata_output_json_is_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        let outside = tempfile::NamedTempFile::new().expect("outside file");
        std::fs::write(outside.path(), b"{\"stolen\":true}").expect("write outside");
        std::os::unix::fs::symlink(outside.path(), dir.path().join(SHELL_OUTPUT_JSON_REL_PATH))
            .expect("symlink");

        let spec = ShellCaptureSpec::structured(4096).expect("valid spec");
        let err = capture_structured_shell_output(dir.path(), b"", b"", Some(0), &spec, 1 << 20)
            .expect_err("symlink at $KATA_OUTPUT_JSON must be refused");
        assert_eq!(err.label(), "unrepresentable_entry");
    }

    #[cfg(unix)]
    #[test]
    fn directory_and_fifo_kata_output_json_are_refused_without_blocking() {
        let spec = ShellCaptureSpec::structured(4096).expect("valid spec");

        let dir_case = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir(dir_case.path().join(SHELL_OUTPUT_JSON_REL_PATH)).expect("mkdir");
        let err =
            capture_structured_shell_output(dir_case.path(), b"", b"", Some(0), &spec, 1 << 20)
                .expect_err("directory at $KATA_OUTPUT_JSON must be refused");
        assert_eq!(err.label(), "unrepresentable_entry");

        let fifo_case = tempfile::tempdir().expect("tempdir");
        let fifo_path = fifo_case.path().join(SHELL_OUTPUT_JSON_REL_PATH);
        nix::unistd::mkfifo(&fifo_path, nix::sys::stat::Mode::S_IRWXU).expect("mkfifo");
        let err =
            capture_structured_shell_output(fifo_case.path(), b"", b"", Some(0), &spec, 1 << 20)
                .expect_err("fifo at $KATA_OUTPUT_JSON must be refused without blocking");
        assert_eq!(err.label(), "unrepresentable_entry");
    }

    #[test]
    fn tail_bounds_respect_utf8_boundaries_and_output_bytes_ceiling() {
        let dir = tempfile::tempdir().expect("tempdir");
        // Repeat a 4-byte emoji so slicing from the end lands mid-character.
        let mut huge = Vec::new();
        for _ in 0..500 {
            huge.extend_from_slice("🔥".as_bytes());
        }
        let tail = bounded_utf8_lossy_tail(&huge, 10);
        assert!(
            !tail.contains('\u{FFFD}'),
            "slicing mid-codepoint must skip continuation bytes cleanly: {tail:?}"
        );
        assert!(tail.len() <= 10);
        assert!(tail.chars().all(|c| c == '🔥'));

        // Tight output_bytes budget forces progressive tail shrink while keeping valid JSON.
        let spec = ShellCaptureSpec::structured_verdict(4096).expect("valid spec");
        let tight_budget = 220u64;
        let bytes = capture_structured_shell_output(
            dir.path(),
            &huge,
            b"stderr data here",
            Some(0),
            &spec,
            tight_budget,
        )
        .expect("shrinks to fit tight budget");
        assert!(bytes.len() as u64 <= tight_budget);
        let parsed: Value = serde_json::from_slice(&bytes).expect("still valid JSON");
        assert_eq!(parsed["verdict"], "passed");
        assert_eq!(parsed["exit_code"], 0);
    }

    #[test]
    fn silent_nonzero_exit_verdict_emits_clear_feedback() {
        let dir = tempfile::tempdir().expect("tempdir");
        let spec = ShellCaptureSpec::structured_verdict(4096).expect("valid spec");
        let bytes = capture_structured_shell_output(dir.path(), b"", b"", Some(42), &spec, 1 << 20)
            .expect("capture succeeds");
        let parsed: Value = serde_json::from_slice(&bytes).expect("valid JSON");
        assert_eq!(parsed["verdict"], "failed");
        assert_eq!(parsed["passed"], false);
        assert_eq!(parsed["exit_code"], 42);
        assert_eq!(parsed["feedback"], "command exited with status 42");
    }
}
