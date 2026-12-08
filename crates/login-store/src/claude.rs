//! Pure-Rust Claude subscription OAuth store (`anthropic-claude.json` + `.lock`),
//! browser PKCE + manual code-paste flows, profile validation, and single-flight
//! `flock`-serialized token refresh.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use crate::fs_guard::{
    acquire_flock, ensure_logins_dir, issuer_http_client, lock_path_for, now_u64_ms, pct_encode,
    pkce_s256_challenge, random_urlsafe, read_bounded_response, read_owner_only,
    read_owner_only_optional, sweep_crashed_copies, truncate_err, write_owner_only,
};
use crate::{
    ClaudeAccount, DEFAULT_CLAUDE_AUTHORIZE_URL, DEFAULT_CLAUDE_CLIENT_ID,
    DEFAULT_CLAUDE_MANUAL_REDIRECT_URI, DEFAULT_CLAUDE_PROFILE_URL, DEFAULT_CLAUDE_SCOPES,
    DEFAULT_CLAUDE_TOKEN_URL, ISSUER_TIMEOUT, KataLoginError, LOCK_WAIT, LoginFile, LoginState,
};

/// Early-refresh window before Claude access token expiry (5 minutes).
pub(crate) const CLAUDE_REFRESH_MARGIN_MS: u64 = 5 * 60 * 1_000;

/// Browser callback timeout (5 minutes).
const BROWSER_LOGIN_TIMEOUT: Duration = Duration::from_secs(300);

/// Maximum response size from Claude OAuth endpoints (64 KiB).
const MAX_RESPONSE_BYTES: usize = 64 * 1024;

/// Configurable Claude OAuth endpoints (production defaults; overridable in tests).
#[derive(Clone, Debug)]
pub(crate) struct ClaudeEndpoints {
    pub(crate) authorize_url: String,
    pub(crate) token_url: String,
    pub(crate) profile_url: String,
    pub(crate) manual_redirect_uri: String,
    pub(crate) client_id: String,
    pub(crate) refresh_margin_ms: u64,
}

impl Default for ClaudeEndpoints {
    fn default() -> Self {
        Self {
            authorize_url: DEFAULT_CLAUDE_AUTHORIZE_URL.to_owned(),
            token_url: DEFAULT_CLAUDE_TOKEN_URL.to_owned(),
            profile_url: DEFAULT_CLAUDE_PROFILE_URL.to_owned(),
            manual_redirect_uri: DEFAULT_CLAUDE_MANUAL_REDIRECT_URI.to_owned(),
            client_id: DEFAULT_CLAUDE_CLIENT_ID.to_owned(),
            refresh_margin_ms: CLAUDE_REFRESH_MARGIN_MS,
        }
    }
}

/// Canonical field-ordered config struct matching
/// `nanocode_backend_claude::subscription::ClaudeSubscriptionConfig` so
/// `serde_json::to_vec` produces the exact byte sequence hashed into `binding`.
#[derive(Serialize)]
struct ClaudeBindingConfig<'a> {
    authorize_url: &'a str,
    token_url: &'a str,
    profile_url: &'a str,
    manual_redirect_uri: &'a str,
    client_id: &'a str,
    scopes: &'static [&'static str],
    refresh_margin_millis: u64,
    login_ttl_millis: u64,
    allow_loopback_http: bool,
}

impl ClaudeEndpoints {
    /// Compute the canonical config binding digest matching legacy `ClaudeSubscriptionConfig`.
    pub(crate) fn default_binding(&self) -> String {
        let canonical = ClaudeBindingConfig {
            authorize_url: &self.authorize_url,
            token_url: &self.token_url,
            profile_url: &self.profile_url,
            manual_redirect_uri: &self.manual_redirect_uri,
            client_id: &self.client_id,
            scopes: DEFAULT_CLAUDE_SCOPES,
            refresh_margin_millis: self.refresh_margin_ms,
            login_ttl_millis: 15 * 60 * 1_000_u64,
            allow_loopback_http: false,
        };
        URL_SAFE_NO_PAD.encode(Sha256::digest(
            serde_json::to_vec(&canonical).unwrap_or_default(),
        ))
    }
}

/// Outer on-disk JSON envelope written to `anthropic-claude.json`.
#[derive(Serialize)]
struct WriteEnvelope {
    revision: u64,
    state: String,
}

/// Outer on-disk JSON envelope read from `anthropic-claude.json`: accepts both
/// stringified JSON and inline object `state`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadEnvelope {
    revision: u64,
    state: serde_json::Value,
}

/// Parsed Ready record from `anthropic-claude.json`.
#[derive(Clone)]
pub(crate) struct ClaudeStoredRecord {
    pub(crate) revision: u64,
    pub(crate) binding: String,
    pub(crate) access_token: String,
    pub(crate) refresh_token: String,
    pub(crate) expires_at_ms: u64,
    pub(crate) refresh_expires_at_ms: Option<u64>,
    pub(crate) scopes: Vec<String>,
    pub(crate) account_id: String,
    pub(crate) organization_id: String,
}

/// Resolved live Claude subscription token snapshot.
#[derive(Clone)]
pub struct ClaudeTokenSnapshot {
    /// Current OAuth bearer token (redacted in `Debug`).
    pub access_token: String,
    /// Anthropic account UUID.
    pub account_id: String,
    /// Anthropic organization UUID.
    pub organization_id: String,
    /// Access token expiry in Unix milliseconds.
    pub expires_at_ms: u64,
    /// Store revision on disk.
    pub revision: u64,
}

impl std::fmt::Debug for ClaudeTokenSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClaudeTokenSnapshot")
            .field("access_token", &"<redacted>")
            .field("account_id", &self.account_id)
            .field("organization_id", &self.organization_id)
            .field("expires_at_ms", &self.expires_at_ms)
            .field("revision", &self.revision)
            .finish()
    }
}

enum ParsedClaudeFile {
    SignedOut { revision: u64 },
    Ready(ClaudeStoredRecord),
}

fn parse_claude_bytes(path: &Path, bytes: &[u8]) -> Result<ParsedClaudeFile, KataLoginError> {
    let malformed = |detail: String| KataLoginError::Malformed {
        path: path.to_path_buf(),
        detail,
    };
    let outer: ReadEnvelope =
        serde_json::from_slice(bytes).map_err(|err| malformed(err.to_string()))?;
    let inner: serde_json::Value = match outer.state {
        serde_json::Value::String(ref s) => {
            serde_json::from_str(s).map_err(|err| malformed(err.to_string()))?
        }
        obj @ serde_json::Value::Object(_) => obj,
        _ => {
            return Err(malformed(
                "Claude store `state` must be a JSON string or object".into(),
            ));
        }
    };
    let binding = inner
        .get("binding")
        .and_then(serde_json::Value::as_str)
        .map_or_else(
            || ClaudeEndpoints::default().default_binding(),
            ToOwned::to_owned,
        );
    let state = inner
        .get("state")
        .ok_or_else(|| malformed("Claude store missing `state`".into()))?;
    let kind = state
        .get("kind")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    if kind != "Ready" {
        return Ok(ParsedClaudeFile::SignedOut {
            revision: outer.revision,
        });
    }
    let token = state
        .get("token")
        .ok_or_else(|| malformed("Claude Ready state missing `token`".into()))?;
    let access_token = token
        .get("access")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| malformed("Claude token missing non-empty `access`".into()))?
        .to_owned();
    let refresh_token = token
        .get("refresh")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let expires_at_ms = token
        .get("expires_at")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    let refresh_expires_at_ms = token
        .get("refresh_expires_at")
        .and_then(serde_json::Value::as_u64);
    let scopes = token
        .get("scopes")
        .and_then(serde_json::Value::as_array)
        .map_or_else(
            || {
                DEFAULT_CLAUDE_SCOPES
                    .iter()
                    .map(|s| (*s).to_owned())
                    .collect()
            },
            |arr| {
                arr.iter()
                    .filter_map(serde_json::Value::as_str)
                    .map(ToOwned::to_owned)
                    .collect()
            },
        );
    let identity = state.get("identity");
    let account_id = identity
        .and_then(|i| i.get("account"))
        .and_then(serde_json::Value::as_str)
        .or_else(|| {
            token
                .get("expected_account")
                .and_then(serde_json::Value::as_str)
        })
        .unwrap_or_default()
        .to_owned();
    let organization_id = identity
        .and_then(|i| i.get("organization"))
        .and_then(serde_json::Value::as_str)
        .or_else(|| {
            token
                .get("expected_organization")
                .and_then(serde_json::Value::as_str)
        })
        .unwrap_or_default()
        .to_owned();
    Ok(ParsedClaudeFile::Ready(ClaudeStoredRecord {
        revision: outer.revision,
        binding,
        access_token,
        refresh_token,
        expires_at_ms,
        refresh_expires_at_ms,
        scopes,
        account_id,
        organization_id,
    }))
}

pub(crate) fn encode_claude_record(
    path: &Path,
    rec: &ClaudeStoredRecord,
) -> Result<Vec<u8>, KataLoginError> {
    let scopes = if rec.scopes.is_empty() {
        DEFAULT_CLAUDE_SCOPES
            .iter()
            .map(|s| (*s).to_owned())
            .collect()
    } else {
        rec.scopes.clone()
    };
    let inner = serde_json::json!({
        "version": 1,
        "binding": rec.binding,
        "state": {
            "kind": "Ready",
            "token": {
                "access": rec.access_token,
                "refresh": rec.refresh_token,
                "expires_at": rec.expires_at_ms,
                "scopes": scopes,
                "refresh_expires_at": rec.refresh_expires_at_ms,
                "expected_account": (!rec.account_id.is_empty()).then_some(&rec.account_id),
                "expected_organization": (!rec.organization_id.is_empty()).then_some(&rec.organization_id),
            },
            "identity": {
                "account": rec.account_id,
                "organization": rec.organization_id,
            }
        }
    });
    let inner_str = serde_json::to_string(&inner).map_err(|err| KataLoginError::Malformed {
        path: path.to_path_buf(),
        detail: format!("encoding Claude inner envelope: {err}"),
    })?;
    serde_json::to_vec(&WriteEnvelope {
        revision: rec.revision,
        state: inner_str,
    })
    .map_err(|err| KataLoginError::Malformed {
        path: path.to_path_buf(),
        detail: format!("encoding Claude outer envelope: {err}"),
    })
}

fn read_claude_file(path: &Path) -> Result<ParsedClaudeFile, KataLoginError> {
    let bytes = read_owner_only(path, LoginFile::AnthropicClaude)?;
    parse_claude_bytes(path, &bytes)
}

/// Offline inspection of `anthropic-claude.json`.
pub(crate) fn inspect_claude_state(path: &Path) -> LoginState {
    match read_claude_file(path) {
        Err(KataLoginError::Absent { .. }) => LoginState::Absent,
        Err(KataLoginError::Insecure { path, reason }) => {
            LoginState::Insecure(format!("{}: {reason}", path.display()))
        }
        Err(error) => LoginState::Malformed(error.to_string()),
        Ok(ParsedClaudeFile::SignedOut { revision }) => LoginState::Claude {
            account_id: None,
            organization_id: None,
            access_expires_at_ms: None,
            refresh_token: false,
            revision,
        },
        Ok(ParsedClaudeFile::Ready(rec)) => LoginState::Claude {
            account_id: (!rec.account_id.is_empty()).then_some(rec.account_id),
            organization_id: (!rec.organization_id.is_empty()).then_some(rec.organization_id),
            access_expires_at_ms: i64::try_from(rec.expires_at_ms).ok(),
            refresh_token: !rec.refresh_token.trim().is_empty(),
            revision: rec.revision,
        },
    }
}

/// Resolve a live Claude subscription token from `path`, refreshing serially
/// under both `in_proc_lock` and the exclusive `flock` on `anthropic-claude.json.lock`.
pub(crate) async fn resolve_claude_token(
    path: &Path,
    endpoints: &ClaudeEndpoints,
    in_proc_lock: &Arc<tokio::sync::Mutex<()>>,
    lock_wait: Duration,
    rejected_access_token: Option<&str>,
) -> Result<ClaudeTokenSnapshot, KataLoginError> {
    let initial = match read_claude_file(path)? {
        ParsedClaudeFile::Ready(rec) => rec,
        ParsedClaudeFile::SignedOut { .. } => {
            return Err(KataLoginError::NotSignedIn {
                path: path.to_path_buf(),
            });
        }
    };
    let now = now_u64_ms();
    if rejected_access_token.is_none()
        && initial.expires_at_ms > now.saturating_add(endpoints.refresh_margin_ms)
    {
        return Ok(to_claude_snapshot(&initial));
    }

    let _in_proc = in_proc_lock.lock().await;
    let _flock = acquire_flock(lock_path_for(path), path, lock_wait).await?;

    // Re-read from disk via O_NOFOLLOW + fstat under lock so concurrent waiters
    // adopt any committed rotation and refuse a file whose mode drifted.
    let current = match read_claude_file(path)? {
        ParsedClaudeFile::Ready(rec) => rec,
        ParsedClaudeFile::SignedOut { .. } => {
            return Err(KataLoginError::NotSignedIn {
                path: path.to_path_buf(),
            });
        }
    };
    let now = now_u64_ms();
    if let Some(rejected) = rejected_access_token {
        if current.access_token != rejected && current.expires_at_ms > now {
            return Ok(to_claude_snapshot(&current));
        }
    } else if current.expires_at_ms > now.saturating_add(endpoints.refresh_margin_ms)
        || (current.revision != initial.revision && current.expires_at_ms > now)
    {
        return Ok(to_claude_snapshot(&current));
    }

    if current.refresh_token.trim().is_empty() {
        return Err(KataLoginError::Expired {
            path: path.to_path_buf(),
        });
    }
    if let Some(ref_exp) = current.refresh_expires_at_ms
        && now >= ref_exp
    {
        return Err(KataLoginError::Expired {
            path: path.to_path_buf(),
        });
    }

    let rotated = perform_claude_refresh(path, endpoints, &current).await?;
    let bytes = encode_claude_record(path, &rotated)?;
    if let Some(dir) = path.parent() {
        sweep_crashed_copies(dir, LoginFile::AnthropicClaude)?;
    }
    write_owner_only(path, &bytes)?;
    Ok(to_claude_snapshot(&rotated))
}

fn to_claude_snapshot(rec: &ClaudeStoredRecord) -> ClaudeTokenSnapshot {
    ClaudeTokenSnapshot {
        access_token: rec.access_token.clone(),
        account_id: rec.account_id.clone(),
        organization_id: rec.organization_id.clone(),
        expires_at_ms: rec.expires_at_ms,
        revision: rec.revision,
    }
}

async fn perform_claude_refresh(
    path: &Path,
    endpoints: &ClaudeEndpoints,
    current: &ClaudeStoredRecord,
) -> Result<ClaudeStoredRecord, KataLoginError> {
    let client = issuer_http_client(ISSUER_TIMEOUT).map_err(|detail| KataLoginError::Refresh {
        path: path.to_path_buf(),
        detail,
    })?;
    let mut scopes: Vec<String> = if current.scopes.is_empty() {
        DEFAULT_CLAUDE_SCOPES
            .iter()
            .filter(|s| **s != "org:create_api_key")
            .map(|s| (*s).to_owned())
            .collect()
    } else {
        current
            .scopes
            .iter()
            .filter(|s| s.as_str() != "org:create_api_key")
            .cloned()
            .collect()
    };
    if scopes.is_empty() {
        scopes = vec!["user:profile".to_owned(), "user:inference".to_owned()];
    }

    let mut body = serde_json::json!({
        "grant_type": "refresh_token",
        "refresh_token": current.refresh_token,
        "client_id": endpoints.client_id,
        "scope": scopes.join(" "),
    });

    let (mut status, mut text) =
        post_claude_token(path, &client, &endpoints.token_url, &body).await?;
    if status == 400
        && extract_claude_error(&text).as_deref() == Some("invalid_scope")
        && !current.scopes.is_empty()
    {
        body["scope"] = serde_json::Value::String(current.scopes.join(" "));
        (status, text) = post_claude_token(path, &client, &endpoints.token_url, &body).await?;
    }
    if status != 200 {
        if matches!(status, 400 | 401)
            && extract_claude_error(&text).as_deref() == Some("invalid_grant")
        {
            return Err(KataLoginError::Expired {
                path: path.to_path_buf(),
            });
        }
        return Err(KataLoginError::Refresh {
            path: path.to_path_buf(),
            detail: format!(
                "Claude OAuth refresh failed (HTTP {status}): {}",
                truncate_err(&text)
            ),
        });
    }

    let parsed: serde_json::Value =
        serde_json::from_str(&text).map_err(|err| KataLoginError::Refresh {
            path: path.to_path_buf(),
            detail: format!("decode Claude refresh JSON: {err}"),
        })?;
    let access_token = parsed
        .get("access_token")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| KataLoginError::Refresh {
            path: path.to_path_buf(),
            detail: "Claude refresh response missing `access_token`".into(),
        })?
        .to_owned();
    let refresh_token = parsed
        .get("refresh_token")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map_or_else(|| current.refresh_token.clone(), ToOwned::to_owned);
    let now = now_u64_ms();
    let expires_in = parsed
        .get("expires_in")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(3_600);
    let expires_at_ms = now.saturating_add(expires_in.saturating_mul(1_000));
    let refresh_expires_at_ms = parsed
        .get("refresh_token_expires_in")
        .and_then(serde_json::Value::as_u64)
        .map(|s| now.saturating_add(s.saturating_mul(1_000)))
        .or(current.refresh_expires_at_ms);
    let new_scopes = parsed
        .get("scope")
        .and_then(serde_json::Value::as_str)
        .map_or_else(
            || current.scopes.clone(),
            |s| s.split_whitespace().map(ToOwned::to_owned).collect(),
        );
    let resp_account = parsed
        .pointer("/account/uuid")
        .and_then(serde_json::Value::as_str);
    if let Some(new_acct) = resp_account
        && !current.account_id.is_empty()
        && new_acct != current.account_id
    {
        return Err(KataLoginError::Refresh {
            path: path.to_path_buf(),
            detail: "Claude OAuth refresh returned a different account UUID; refusing".into(),
        });
    }
    let resp_org = parsed
        .pointer("/organization/uuid")
        .and_then(serde_json::Value::as_str);
    if let Some(new_org) = resp_org
        && !current.organization_id.is_empty()
        && new_org != current.organization_id
    {
        return Err(KataLoginError::Refresh {
            path: path.to_path_buf(),
            detail: "Claude OAuth refresh returned a different organization UUID; refusing".into(),
        });
    }

    Ok(ClaudeStoredRecord {
        revision: current.revision.wrapping_add(1),
        binding: current.binding.clone(),
        access_token,
        refresh_token,
        expires_at_ms,
        refresh_expires_at_ms,
        scopes: new_scopes,
        account_id: resp_account.map_or_else(|| current.account_id.clone(), ToOwned::to_owned),
        organization_id: resp_org
            .map_or_else(|| current.organization_id.clone(), ToOwned::to_owned),
    })
}

async fn post_claude_token(
    path: &Path,
    client: &reqwest::Client,
    token_url: &str,
    body: &serde_json::Value,
) -> Result<(u16, String), KataLoginError> {
    let resp = client
        .post(token_url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(body.to_string())
        .send()
        .await
        .map_err(|err| KataLoginError::Refresh {
            path: path.to_path_buf(),
            detail: format!("Claude token request failed: {}", err.without_url()),
        })?;
    let (status, _, text) = read_bounded_response(resp, MAX_RESPONSE_BYTES)
        .await
        .map_err(|detail| KataLoginError::Refresh {
            path: path.to_path_buf(),
            detail,
        })?;
    Ok((status, text))
}

fn extract_claude_error(body: &str) -> Option<String> {
    serde_json::from_str::<serde_json::Value>(body)
        .ok()?
        .get("error")
        .and_then(serde_json::Value::as_str)
        .map(ToOwned::to_owned)
}

/// Run the Claude subscription OAuth login using the manual code-paste flow
/// (`https://platform.claude.com/oauth/code/callback`), storing its result
/// atomically in `anthropic-claude.json`.
pub async fn login_anthropic_claude_manual<F>(
    logins_dir: &Path,
    on_authorization_url: impl FnOnce(&str),
    read_callback: F,
) -> Result<ClaudeAccount, KataLoginError>
where
    F: std::future::Future<Output = Result<String, String>>,
{
    login_claude_manual_on(
        logins_dir,
        &ClaudeEndpoints::default(),
        on_authorization_url,
        read_callback,
    )
    .await
}

pub(crate) async fn login_claude_manual_on<F>(
    logins_dir: &Path,
    endpoints: &ClaudeEndpoints,
    on_authorization_url: impl FnOnce(&str),
    read_callback: F,
) -> Result<ClaudeAccount, KataLoginError>
where
    F: std::future::Future<Output = Result<String, String>>,
{
    ensure_logins_dir(logins_dir, LoginFile::AnthropicClaude)?;
    let verifier = random_urlsafe(32);
    let state = random_urlsafe(32);
    let auth_url =
        build_claude_authorize_url(endpoints, &endpoints.manual_redirect_uri, &verifier, &state);
    on_authorization_url(&auth_url);

    let pasted = read_callback.await.map_err(KataLoginError::ClaudeLogin)?;
    let code = parse_claude_callback(pasted.trim(), &state)?;
    exchange_and_commit_claude(
        logins_dir,
        endpoints,
        &code,
        &endpoints.manual_redirect_uri,
        &verifier,
        &state,
    )
    .await
}

/// Run the Claude subscription OAuth login with a local loopback HTTP callback
/// (`http://localhost:<ephemeral-port>/callback`), storing its result atomically
/// in `anthropic-claude.json`.
pub async fn login_anthropic_claude_browser(
    logins_dir: &Path,
    on_authorization_url: impl FnOnce(&str),
) -> Result<ClaudeAccount, KataLoginError> {
    login_claude_browser_on(
        logins_dir,
        &ClaudeEndpoints::default(),
        on_authorization_url,
    )
    .await
}

pub(crate) async fn login_claude_browser_on(
    logins_dir: &Path,
    endpoints: &ClaudeEndpoints,
    on_authorization_url: impl FnOnce(&str),
) -> Result<ClaudeAccount, KataLoginError> {
    ensure_logins_dir(logins_dir, LoginFile::AnthropicClaude)?;
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .map_err(|err| KataLoginError::ClaudeLogin(format!("binding loopback callback: {err}")))?;
    let port = listener
        .local_addr()
        .map_err(|err| KataLoginError::ClaudeLogin(format!("reading loopback port: {err}")))?
        .port();
    let origin = format!("http://localhost:{port}");
    let redirect_uri = format!("{origin}/callback");

    let verifier = random_urlsafe(32);
    let state = random_urlsafe(32);
    let auth_url = build_claude_authorize_url(endpoints, &redirect_uri, &verifier, &state);
    on_authorization_url(&auth_url);

    let (mut stream, _) = tokio::time::timeout(BROWSER_LOGIN_TIMEOUT, listener.accept())
        .await
        .map_err(|_| {
            KataLoginError::ClaudeLogin("timed out waiting 5 minutes for browser callback".into())
        })?
        .map_err(|err| KataLoginError::ClaudeLogin(format!("accepting callback: {err}")))?;

    let mut buf = vec![0_u8; 8192];
    let n = stream
        .read(&mut buf)
        .await
        .map_err(|err| KataLoginError::ClaudeLogin(format!("reading callback request: {err}")))?;
    let req_head = String::from_utf8_lossy(&buf[..n]);
    let target = req_head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .ok_or_else(|| KataLoginError::ClaudeLogin("malformed HTTP callback request".into()))?;
    let full_url = format!("{origin}{target}");

    let completed = match parse_claude_callback(&full_url, &state) {
        Ok(code) => {
            exchange_and_commit_claude(
                logins_dir,
                endpoints,
                &code,
                &redirect_uri,
                &verifier,
                &state,
            )
            .await
        }
        Err(err) => Err(err),
    };
    let body = if completed.is_ok() {
        "<!doctype html><html><body><h2>kata is signed in to Claude.</h2><p>You can close this tab.</p></body></html>"
    } else {
        "<!doctype html><html><body><h2>kata Claude sign-in failed.</h2><p>Check your terminal for details.</p></body></html>"
    };
    let reply = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(reply.as_bytes()).await;
    let _ = stream.shutdown().await;
    completed
}

fn build_claude_authorize_url(
    endpoints: &ClaudeEndpoints,
    redirect_uri: &str,
    verifier: &str,
    state: &str,
) -> String {
    let challenge = pkce_s256_challenge(verifier);
    let scopes_joined = DEFAULT_CLAUDE_SCOPES.join(" ");
    format!(
        "{}?code=true&client_id={}&response_type=code&redirect_uri={}&scope={}&code_challenge={}&code_challenge_method=S256&state={}",
        endpoints.authorize_url,
        pct_encode(&endpoints.client_id),
        pct_encode(redirect_uri),
        pct_encode(&scopes_joined),
        pct_encode(&challenge),
        pct_encode(state),
    )
}

fn parse_claude_callback(raw: &str, expected_state: &str) -> Result<String, KataLoginError> {
    let trimmed = raw.trim();
    if let Some((code, state)) = trimmed.split_once('#') {
        if state != expected_state {
            return Err(KataLoginError::ClaudeLogin(
                "Claude OAuth state mismatch".into(),
            ));
        }
        if code.trim().is_empty() {
            return Err(KataLoginError::ClaudeLogin(
                "Claude OAuth callback has an empty code".into(),
            ));
        }
        return Ok(code.trim().to_owned());
    }
    if let Ok(url) = reqwest::Url::parse(trimmed) {
        let mut found_code = None;
        let mut found_state = None;
        let mut found_error = None;
        for (k, v) in url.query_pairs() {
            match k.as_ref() {
                "code" => found_code = Some(v.into_owned()),
                "state" => found_state = Some(v.into_owned()),
                "error" => found_error = Some(v.into_owned()),
                _ => {}
            }
        }
        if let Some(err) = found_error {
            return Err(KataLoginError::ClaudeLogin(format!(
                "Claude OAuth was declined: {err}"
            )));
        }
        if found_state.as_deref() != Some(expected_state) {
            return Err(KataLoginError::ClaudeLogin(
                "Claude OAuth callback state mismatch".into(),
            ));
        }
        return found_code.filter(|c| !c.trim().is_empty()).ok_or_else(|| {
            KataLoginError::ClaudeLogin("Claude OAuth callback missing `code` parameter".into())
        });
    }
    Err(KataLoginError::ClaudeLogin(
        "expected `code#state` or full Claude OAuth callback URL".into(),
    ))
}

async fn exchange_and_commit_claude(
    logins_dir: &Path,
    endpoints: &ClaudeEndpoints,
    code: &str,
    redirect_uri: &str,
    verifier: &str,
    state: &str,
) -> Result<ClaudeAccount, KataLoginError> {
    let client = issuer_http_client(ISSUER_TIMEOUT).map_err(KataLoginError::ClaudeLogin)?;
    let body = serde_json::json!({
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": redirect_uri,
        "client_id": endpoints.client_id,
        "code_verifier": verifier,
        "state": state,
    });
    let resp = client
        .post(&endpoints.token_url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(body.to_string())
        .send()
        .await
        .map_err(|err| {
            KataLoginError::ClaudeLogin(format!("token exchange failed: {}", err.without_url()))
        })?;
    let (status, _, text) = read_bounded_response(resp, MAX_RESPONSE_BYTES)
        .await
        .map_err(KataLoginError::ClaudeLogin)?;
    if status != 200 {
        return Err(KataLoginError::ClaudeLogin(format!(
            "Claude OAuth exchange failed (HTTP {status}): {}",
            truncate_err(&text)
        )));
    }
    let parsed: serde_json::Value = serde_json::from_str(&text)
        .map_err(|err| KataLoginError::ClaudeLogin(format!("decode token response JSON: {err}")))?;
    let access_token = parsed
        .get("access_token")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| KataLoginError::ClaudeLogin("token exchange missing `access_token`".into()))?
        .to_owned();
    let refresh_token = parsed
        .get("refresh_token")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            KataLoginError::ClaudeLogin("token exchange missing `refresh_token`".into())
        })?
        .to_owned();
    let expires_in = parsed
        .get("expires_in")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(3_600);
    let now = now_u64_ms();
    let expires_at_ms = now.saturating_add(expires_in.saturating_mul(1_000));
    let refresh_expires_at_ms = parsed
        .get("refresh_token_expires_in")
        .and_then(serde_json::Value::as_u64)
        .map(|s| now.saturating_add(s.saturating_mul(1_000)))
        .or_else(|| Some(now.saturating_add(30 * 24 * 60 * 60 * 1_000)));
    let scopes = parsed
        .get("scope")
        .and_then(serde_json::Value::as_str)
        .map_or_else(
            || {
                DEFAULT_CLAUDE_SCOPES
                    .iter()
                    .map(|s| (*s).to_owned())
                    .collect()
            },
            |s| s.split_whitespace().map(ToOwned::to_owned).collect(),
        );
    let mut account_id = parsed
        .pointer("/account/uuid")
        .and_then(serde_json::Value::as_str)
        .map(ToOwned::to_owned);
    let mut organization_id = parsed
        .pointer("/organization/uuid")
        .and_then(serde_json::Value::as_str)
        .map(ToOwned::to_owned);

    // Validate profile (without `anthropic-beta` header) to confirm identity.
    let prof_resp = client
        .get(&endpoints.profile_url)
        .header(
            reqwest::header::AUTHORIZATION,
            format!("Bearer {access_token}"),
        )
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header(reqwest::header::CACHE_CONTROL, "no-cache")
        .send()
        .await
        .map_err(|err| {
            KataLoginError::ClaudeLogin(format!("profile validation failed: {}", err.without_url()))
        })?;
    let (prof_status, _, prof_text) = read_bounded_response(prof_resp, MAX_RESPONSE_BYTES)
        .await
        .map_err(KataLoginError::ClaudeLogin)?;
    if prof_status != 200 {
        return Err(KataLoginError::ClaudeLogin(format!(
            "Claude profile validation failed (HTTP {prof_status}): {}",
            truncate_err(&prof_text)
        )));
    }
    if let Ok(prof_json) = serde_json::from_str::<serde_json::Value>(&prof_text) {
        if let Some(prof_acct) = prof_json
            .pointer("/account/uuid")
            .and_then(serde_json::Value::as_str)
        {
            if account_id.as_deref().is_some_and(|a| a != prof_acct) {
                return Err(KataLoginError::ClaudeLogin(
                    "Claude profile account UUID mismatched token response".into(),
                ));
            }
            account_id = Some(prof_acct.to_owned());
        }
        if let Some(prof_org) = prof_json
            .pointer("/organization/uuid")
            .and_then(serde_json::Value::as_str)
        {
            if organization_id.as_deref().is_some_and(|o| o != prof_org) {
                return Err(KataLoginError::ClaudeLogin(
                    "Claude profile organization UUID mismatched token response".into(),
                ));
            }
            organization_id = Some(prof_org.to_owned());
        }
    }

    let account_id = account_id.ok_or_else(|| {
        KataLoginError::ClaudeLogin("Claude profile response missing `account.uuid`".into())
    })?;
    let organization_id = organization_id.ok_or_else(|| {
        KataLoginError::ClaudeLogin("Claude profile response missing `organization.uuid`".into())
    })?;

    let path = LoginFile::AnthropicClaude.path(logins_dir);
    let _flock = acquire_flock(lock_path_for(&path), &path, LOCK_WAIT).await?;
    let prev_rev = match read_owner_only_optional(&path, LoginFile::AnthropicClaude)? {
        Some(bytes) => match parse_claude_bytes(&path, &bytes) {
            Ok(ParsedClaudeFile::Ready(r)) => r.revision,
            Ok(ParsedClaudeFile::SignedOut { revision }) => revision,
            Err(_) => 0,
        },
        None => 0,
    };
    let rec = ClaudeStoredRecord {
        revision: prev_rev.wrapping_add(1),
        binding: endpoints.default_binding(),
        access_token,
        refresh_token,
        expires_at_ms,
        refresh_expires_at_ms,
        scopes,
        account_id: account_id.clone(),
        organization_id: organization_id.clone(),
    };
    let bytes = encode_claude_record(&path, &rec)?;
    sweep_crashed_copies(logins_dir, LoginFile::AnthropicClaude)?;
    write_owner_only(&path, &bytes)?;

    Ok(ClaudeAccount {
        account_id,
        organization_id,
    })
}
