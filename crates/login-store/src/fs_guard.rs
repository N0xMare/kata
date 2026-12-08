//! Owner-only filesystem checks, atomic `0600` writes, `flock` serialization,
//! and shared HTTP/encoding utilities for `kata-login-store`.

use std::fs::{File, Metadata, OpenOptions};
use std::io::{ErrorKind, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand::RngCore as _;
use sha2::{Digest as _, Sha256};

use crate::{KataLoginError, LoginFile, auth::is_sendable_api_key};

/// Monotonic sequence mixed with Unix milliseconds for unique atomic temp filenames
/// while keeping the `.<file>.<digits>.<digits>.tmp` naming contract.
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Install the process-global `ring` rustls crypto provider if none is installed yet.
pub(crate) fn ensure_rustls_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// Current Unix timestamp in signed milliseconds.
#[must_use]
pub(crate) fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i64::try_from(elapsed.as_millis()).ok())
        .unwrap_or(i64::MAX)
}

/// Current Unix timestamp in unsigned milliseconds.
#[must_use]
pub(crate) fn now_u64_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| u64::try_from(elapsed.as_millis()).ok())
        .unwrap_or(0)
}

/// Current Unix timestamp in unsigned seconds.
#[must_use]
pub(crate) fn now_u64_secs() -> u64 {
    now_u64_ms() / 1_000
}

/// Companion lockfile path (`<path>.lock`).
#[must_use]
pub(crate) fn lock_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".lock");
    PathBuf::from(os)
}

/// Check the logins directory: a real directory (not a symlink), owned by the
/// effective uid, with no group or world bits.
///
/// # Errors
/// [`KataLoginError::Absent`] (naming `file`, whose login creates the
/// directory) when it does not exist; [`KataLoginError::Insecure`] otherwise.
pub fn check_logins_dir(dir: &Path, file: LoginFile) -> Result<(), KataLoginError> {
    let metadata = match std::fs::symlink_metadata(dir) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == ErrorKind::NotFound => {
            return Err(KataLoginError::Absent {
                file,
                path: dir.to_path_buf(),
            });
        }
        Err(source) => {
            return Err(KataLoginError::Io {
                path: dir.to_path_buf(),
                source,
            });
        }
    };
    let insecure = |reason: String| KataLoginError::Insecure {
        path: dir.to_path_buf(),
        reason,
    };
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(insecure(
            "it must be a real directory, not a symlink".into(),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;

        let euid = rustix::process::geteuid().as_raw();
        if metadata.uid() != euid {
            return Err(insecure(foreign_owner_refusal(metadata.uid(), euid)));
        }
        let mode = metadata.mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(insecure(format!(
                "its mode is {mode:o}; it must have no group or world bits; {}",
                chmod_fix("700", dir)
            )));
        }
    }
    Ok(())
}

/// Validate `metadata` (from `symlink_metadata` or `fstat`) for one login or
/// lock file: regular non-symlink, single hard link, owned by effective uid,
/// with no group or world permission bits.
fn validate_login_file_metadata(metadata: &Metadata, path: &Path) -> Result<(), KataLoginError> {
    let insecure = |reason: String| KataLoginError::Insecure {
        path: path.to_path_buf(),
        reason,
    };
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(insecure("it must be a regular file, not a symlink".into()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;

        if metadata.nlink() != 1 {
            return Err(insecure(format!(
                "it has {} links; it must have exactly one",
                metadata.nlink()
            )));
        }
        let euid = rustix::process::geteuid().as_raw();
        if metadata.uid() != euid {
            return Err(insecure(foreign_owner_refusal(metadata.uid(), euid)));
        }
        let mode = metadata.mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(insecure(format!(
                "its mode is {mode:o}; it must have no group or world bits; {}",
                chmod_fix("600", path)
            )));
        }
    }
    Ok(())
}

/// Check one login file: a regular file (not a symlink) with one link, owned
/// by the effective uid, with no group or world bits.
///
/// # Errors
/// [`KataLoginError::Absent`] when it does not exist;
/// [`KataLoginError::Insecure`] otherwise.
pub fn check_login_file(path: &Path, file: LoginFile) -> Result<(), KataLoginError> {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == ErrorKind::NotFound => {
            return Err(KataLoginError::Absent {
                file,
                path: path.to_path_buf(),
            });
        }
        Err(source) => {
            return Err(KataLoginError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
    };
    validate_login_file_metadata(&metadata, path)
}

/// Why a login path another account owns is refused. kata never proposes
/// taking it over, so the refusal names no command.
#[cfg(unix)]
fn foreign_owner_refusal(owner: u32, euid: u32) -> String {
    format!(
        "refused: uid {owner} owns it, not you (uid {euid}); kata keeps a login only where no \
         other account can read or replace it"
    )
}

/// `fix: chmod <mode> <path>`, the path one POSIX shell word, so the printed
/// command is the one to run (the checks read only the permission bits, so
/// a plain numeric mode is exact). A path that is not UTF-8 cannot be printed
/// exactly, so it gets the instruction without a command.
#[cfg(unix)]
fn chmod_fix(mode: &str, path: &Path) -> String {
    match path.to_str().map(shlex::try_quote) {
        Some(Ok(word)) => format!("fix: chmod {mode} {word}"),
        _ => format!(
            "fix by hand: chmod {mode} on this path (it is not UTF-8, so no command is printed)"
        ),
    }
}

/// Check the directory, then the file.
pub(crate) fn check_file(dir: &Path, file: LoginFile) -> Result<PathBuf, KataLoginError> {
    check_logins_dir(dir, file)?;
    let path = file.path(dir);
    check_login_file(&path, file)?;
    Ok(path)
}

/// Create the logins directory (and its parents) owner-only, or check the one
/// that exists.
///
/// # Errors
/// [`KataLoginError::Io`] when it cannot be created; the
/// [`check_logins_dir`] refusals otherwise.
pub fn ensure_logins_dir(dir: &Path, file: LoginFile) -> Result<(), KataLoginError> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o700);
    }
    if let Err(source) = builder.create(dir) {
        return Err(KataLoginError::Io {
            path: dir.to_path_buf(),
            source,
        });
    }
    check_logins_dir(dir, file)
}

/// Open `path` with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, verify
/// the parent logins directory and `fstat` the opened descriptor for owner-only
/// regular single-link metadata, and read its full contents without TOCTOU.
pub(crate) fn read_owner_only(path: &Path, file: LoginFile) -> Result<Vec<u8>, KataLoginError> {
    if let Some(dir) = path.parent() {
        check_logins_dir(dir, file)?;
    }
    #[cfg(unix)]
    let mut handle = {
        use rustix::fs::{Mode, OFlags};

        let fd = rustix::fs::open(
            path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|errno| match errno {
            rustix::io::Errno::NOENT => KataLoginError::Absent {
                file,
                path: path.to_path_buf(),
            },
            rustix::io::Errno::LOOP => KataLoginError::Insecure {
                path: path.to_path_buf(),
                reason: "it must be a regular file, not a symlink".into(),
            },
            other => KataLoginError::Io {
                path: path.to_path_buf(),
                source: std::io::Error::from(other),
            },
        })?;
        File::from(fd)
    };
    #[cfg(not(unix))]
    let mut handle = {
        check_login_file(path, file)?;
        File::open(path).map_err(|source| {
            if source.kind() == ErrorKind::NotFound {
                KataLoginError::Absent {
                    file,
                    path: path.to_path_buf(),
                }
            } else {
                KataLoginError::Io {
                    path: path.to_path_buf(),
                    source,
                }
            }
        })?
    };

    let metadata = handle.metadata().map_err(|source| KataLoginError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    validate_login_file_metadata(&metadata, path)?;

    let mut bytes = Vec::new();
    handle
        .read_to_end(&mut bytes)
        .map_err(|source| KataLoginError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    Ok(bytes)
}

/// Like [`read_owner_only`], returning `Ok(None)` when `path` does not exist
/// while still refusing insecure files fail-closed.
pub(crate) fn read_owner_only_optional(
    path: &Path,
    file: LoginFile,
) -> Result<Option<Vec<u8>>, KataLoginError> {
    match read_owner_only(path, file) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(KataLoginError::Absent { .. }) => Ok(None),
        Err(other) => Err(other),
    }
}

/// Read an API key file: one line, the trailing newline dropped.
pub(crate) fn read_api_key(path: &Path, file: LoginFile) -> Result<String, KataLoginError> {
    let bytes = read_owner_only(path, file)?;
    let text = String::from_utf8(bytes).map_err(|_| KataLoginError::Malformed {
        path: path.to_path_buf(),
        detail: "not UTF-8".into(),
    })?;
    let key = text.strip_suffix('\n').unwrap_or(&text);
    validate_api_key(key).map_err(|detail| KataLoginError::Malformed {
        path: path.to_path_buf(),
        detail,
    })?;
    Ok(key.to_owned())
}

/// An API key kata stores: non-empty, header-safe, with no whitespace or control character.
pub(crate) fn validate_api_key(key: &str) -> Result<(), String> {
    if key.is_empty() {
        return Err("the key is empty".into());
    }
    if key.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("the key holds whitespace or a control character".into());
    }
    if !is_sendable_api_key(key) {
        return Err("the key cannot be sent as an HTTP header value".into());
    }
    Ok(())
}

/// Whether `name` is the temporary copy [`write_owner_only`] creates for
/// `file`: exactly `.<file name>.<digits>.<digits>.tmp`.
pub(crate) fn is_crashed_copy(name: &str, file: LoginFile) -> bool {
    let Some(middle) = name
        .strip_prefix('.')
        .and_then(|rest| rest.strip_prefix(file.file_name()))
        .and_then(|rest| rest.strip_prefix('.'))
        .and_then(|rest| rest.strip_suffix(".tmp"))
    else {
        return false;
    };
    let digits = |part: &str| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit());
    middle
        .split_once('.')
        .is_some_and(|(pid, stamp)| digits(pid) && digits(stamp))
}

/// Remove every temporary copy of `file` in `logins_dir`: a write that died
/// between creating its `.<file>.<pid>.<stamp>.tmp` and renaming it left a full
/// owner-only copy of the credential that no [`LoginFile`] names.
pub(crate) fn sweep_crashed_copies(
    logins_dir: &Path,
    file: LoginFile,
) -> Result<Vec<PathBuf>, KataLoginError> {
    let io = |source| KataLoginError::Io {
        path: logins_dir.to_path_buf(),
        source,
    };
    let entries = match std::fs::read_dir(logins_dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(io(error)),
    };
    let mut removed = Vec::new();
    for entry in entries {
        let entry = entry.map_err(io)?;
        if !entry
            .file_name()
            .to_str()
            .is_some_and(|name| is_crashed_copy(name, file))
        {
            continue;
        }
        let path = entry.path();
        match std::fs::remove_file(&path) {
            Ok(()) => removed.push(path),
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(source) => return Err(KataLoginError::Io { path, source }),
        }
    }
    Ok(removed)
}

/// Write `bytes` to `path` atomically: a new `0600` temporary file in the same
/// directory, synced, renamed over `path`, then the parent directory synced.
pub(crate) fn write_owner_only(path: &Path, bytes: &[u8]) -> Result<(), KataLoginError> {
    let io = |source| KataLoginError::Io {
        path: path.to_path_buf(),
        source,
    };
    let dir = path.parent().ok_or_else(|| KataLoginError::Malformed {
        path: path.to_path_buf(),
        detail: "the path has no directory".into(),
    })?;
    let name = path
        .file_name()
        .map_or_else(String::new, |name| name.to_string_lossy().into_owned());

    let mut attempt = 0_u64;
    let (temporary, mut out) = loop {
        let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let stamp = now_u64_ms()
            .saturating_mul(1_000)
            .saturating_add(seq % 1_000);
        let candidate = dir.join(format!(".{name}.{}.{stamp}.tmp", std::process::id()));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        match opts.open(&candidate) {
            Ok(file) => break (candidate, file),
            Err(error) if error.kind() == ErrorKind::AlreadyExists && attempt < 16 => {
                attempt += 1;
            }
            Err(error) => return Err(io(error)),
        }
    };

    if let Err(error) = out.write_all(bytes).and_then(|()| out.sync_all()) {
        drop(out);
        let _ = std::fs::remove_file(&temporary);
        return Err(io(error));
    }
    drop(out);
    if let Err(error) = std::fs::rename(&temporary, path) {
        let _ = std::fs::remove_file(&temporary);
        return Err(io(error));
    }
    File::open(dir).and_then(|d| d.sync_all()).map_err(io)
}

/// Acquire an exclusive OS `flock` on `lock_path`, creating it (`0600`) if
/// absent and waiting at most `wait`.
///
/// The wait uses the kernel's blocking `flock` on a blocking thread so waiters
/// wake immediately upon release. A timed-out wait returns at `wait` and leaves
/// the detached blocking thread to release the lock as soon as it acquires it.
pub(crate) async fn acquire_flock(
    lock_path: PathBuf,
    target_path: &Path,
    wait: Duration,
) -> Result<File, KataLoginError> {
    acquire_flock_inner(lock_path, target_path, wait, true)
        .await?
        .ok_or_else(|| KataLoginError::Refresh {
            path: target_path.to_path_buf(),
            detail: "lockfile unexpectedly absent when opened with O_CREAT".into(),
        })
}

/// Acquire an exclusive OS `flock` on `lock_path` only if it already exists
/// (opened without `O_CREAT`, avoiding any `exists()` TOCTOU race or creating
/// a stray `.lock` file during logout).
pub(crate) async fn acquire_flock_if_exists(
    lock_path: PathBuf,
    target_path: &Path,
    wait: Duration,
) -> Result<Option<File>, KataLoginError> {
    acquire_flock_inner(lock_path, target_path, wait, false).await
}

async fn acquire_flock_inner(
    lock_path: PathBuf,
    target_path: &Path,
    wait: Duration,
    create: bool,
) -> Result<Option<File>, KataLoginError> {
    let lp = lock_path.clone();
    let waiting = tokio::task::spawn_blocking(move || -> Result<Option<File>, KataLoginError> {
        let Some(file) = open_lock_file_nofollow(&lp, create)? else {
            return Ok(None);
        };
        file.lock()
            .map_err(|source| KataLoginError::Io { path: lp, source })?;
        Ok(Some(file))
    });
    match tokio::time::timeout(wait, waiting).await {
        Ok(Ok(Ok(file))) => Ok(file),
        Ok(Ok(Err(error))) => Err(error),
        Ok(Err(join_err)) => Err(KataLoginError::Refresh {
            path: target_path.to_path_buf(),
            detail: format!("locking task failed: {join_err}"),
        }),
        Err(_) => Err(KataLoginError::LockTimeout {
            path: target_path.to_path_buf(),
            wait,
        }),
    }
}

/// Open (and optionally create) a `0600` companion lockfile without following
/// symlinks, then `fstat`-verify its owner, mode, regularity, and link count.
fn open_lock_file_nofollow(path: &Path, create: bool) -> Result<Option<File>, KataLoginError> {
    #[cfg(unix)]
    let file = {
        use rustix::fs::{Mode, OFlags};

        let mut flags = OFlags::RDWR | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        if create {
            flags |= OFlags::CREATE;
        }
        match rustix::fs::open(path, flags, Mode::RUSR | Mode::WUSR) {
            Ok(fd) => File::from(fd),
            Err(rustix::io::Errno::NOENT) if !create => return Ok(None),
            Err(rustix::io::Errno::LOOP) => {
                return Err(KataLoginError::Insecure {
                    path: path.to_path_buf(),
                    reason: "it must be a regular file, not a symlink".into(),
                });
            }
            Err(other) => {
                return Err(KataLoginError::Io {
                    path: path.to_path_buf(),
                    source: std::io::Error::from(other),
                });
            }
        }
    };
    #[cfg(not(unix))]
    let file = {
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(create).truncate(false);
        match opts.open(path) {
            Ok(file) => file,
            Err(err) if !create && err.kind() == ErrorKind::NotFound => return Ok(None),
            Err(source) => {
                return Err(KataLoginError::Io {
                    path: path.to_path_buf(),
                    source,
                });
            }
        }
    };
    let metadata = file.metadata().map_err(|source| KataLoginError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    validate_login_file_metadata(&metadata, path)?;
    Ok(Some(file))
}

/// Run `future` to completion on a dedicated current-thread Tokio runtime on
/// its own thread, shutting down in the background on return so a timed-out
/// `flock` thread never delays teardown past the configured lock wait.
pub(crate) fn on_own_runtime<T: Send>(
    future: impl std::future::Future<Output = Result<T, KataLoginError>> + Send,
) -> Result<T, KataLoginError> {
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|source| KataLoginError::Io {
                        path: PathBuf::new(),
                        source,
                    })?;
                let answer = runtime.block_on(future);
                runtime.shutdown_background();
                answer
            })
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    })
}

/// Build an HTTP client with rustls-ring initialized and redirects disabled.
pub(crate) fn issuer_http_client(timeout: Duration) -> Result<reqwest::Client, String> {
    ensure_rustls_provider();
    reqwest::Client::builder()
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|err| format!("building HTTP client: {err}"))
}

/// Read an HTTP response body bounded by `max_bytes`.
pub(crate) async fn read_bounded_response(
    mut response: reqwest::Response,
    max_bytes: usize,
) -> Result<(u16, reqwest::header::HeaderMap, String), String> {
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|err| format!("reading HTTP response: {err}"))?
    {
        body.extend_from_slice(&chunk);
        if body.len() > max_bytes {
            return Err(format!("HTTP response exceeds {max_bytes} bytes"));
        }
    }
    let text = String::from_utf8(body).map_err(|err| format!("response is not UTF-8: {err}"))?;
    Ok((status, headers, text))
}

/// Generate `n` cryptographically random bytes encoded as URL-safe base64 without padding.
pub(crate) fn random_urlsafe(byte_len: usize) -> String {
    let mut bytes = vec![0_u8; byte_len];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Compute the RFC 7636 S256 PKCE code challenge from `verifier`.
pub(crate) fn pkce_s256_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

/// Percent-encode a single component per RFC 3986 unreserved characters.
pub(crate) fn pct_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            use std::fmt::Write as _;
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

/// Encode `application/x-www-form-urlencoded` key-value pairs.
pub(crate) fn encode_form(pairs: &[(&str, &str)]) -> String {
    let mut out = String::new();
    for (idx, (key, val)) in pairs.iter().enumerate() {
        if idx > 0 {
            out.push('&');
        }
        out.push_str(&pct_encode(key));
        out.push('=');
        out.push_str(&pct_encode(val));
    }
    out
}

/// Truncate an error response snippet cleanly on UTF-8 char boundaries.
pub(crate) fn truncate_err(s: &str) -> String {
    let trimmed = s.trim();
    if trimmed.chars().count() <= 200 {
        trimmed.to_owned()
    } else {
        let prefix: String = trimmed.chars().take(200).collect();
        format!("{prefix}...")
    }
}
