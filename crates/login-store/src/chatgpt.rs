//! Pure-Rust ChatGPT subscription OAuth store (`openai-chatgpt.json` + `.lock`),
//! browser PKCE flow, device-code flow, and single-flight `flock`-serialized
//! rotating-token refresher.

use std::io::ErrorKind;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use crate::fs_guard::{
    acquire_flock, check_path_owner_only, encode_form, ensure_logins_dir, issuer_http_client,
    lock_path_for, now_ms, pkce_s256_challenge, random_urlsafe, read_bounded_response,
    sweep_crashed_copies, truncate_err, write_owner_only,
};
use crate::{
    ChatGptAccount, DEFAULT_CHATGPT_CLIENT_ID, DeviceCode, DeviceLoginFailure, DeviceStep,
    ISSUER_TIMEOUT, Issuer, KataLoginError, LOCK_WAIT, LoginFile, LoginState,
};

/// OAuth scopes requested by the ChatGPT browser PKCE flow.
const CHATGPT_BROWSER_SCOPE: &str =
    "openid profile email offline_access api.connectors.read api.connectors.invoke";

/// Loopback callback path for the ChatGPT browser flow.
const CALLBACK_PATH: &str = "/auth/callback";

/// Preferred loopback ports for the ChatGPT browser callback.
const CALLBACK_PORTS: [u16; 2] = [1455, 1457];

/// Early-refresh window before access-token expiry (5 minutes).
pub(crate) const CHATGPT_REFRESH_EARLY_MS: i64 = 5 * 60 * 1_000;

/// Device-code authorization lifetime (15 minutes).
const DEVICE_LOGIN_TTL_MS: i64 = 15 * 60 * 1_000;

/// Browser callback timeout (5 minutes).
const BROWSER_LOGIN_TIMEOUT: Duration = Duration::from_secs(300);

/// Maximum response body read from the OAuth issuer (64 KiB).
const MAX_ISSUER_RESPONSE_BYTES: usize = 64 * 1024;

/// Outer on-disk JSON envelope written to `openai-chatgpt.json`.
#[derive(Serialize)]
struct WriteEnvelope {
    revision: u64,
    state: String,
}

/// Outer on-disk JSON envelope accepted when reading `openai-chatgpt.json`:
/// accepts BOTH stringified-JSON `"state": "{...}"` and inline JSON object `"state": {...}`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadEnvelope {
    revision: u64,
    state: serde_json::Value,
}

/// Inner ChatGPT subscription state stored inside `openai-chatgpt.json`.
#[derive(Clone, Default, Deserialize, Serialize)]
pub(crate) struct PersistedChatGptState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) credential: Option<ChatGptCredentialRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) pending: Option<serde_json::Value>,
}

/// Stored ChatGPT OAuth credential fields (compatible with `kata-gateway` and legacy stores).
#[derive(Clone, Deserialize, Serialize)]
pub(crate) struct ChatGptCredentialRecord {
    pub(crate) access_token: String,
    pub(crate) refresh_token: String,
    pub(crate) account_id: String,
    #[serde(default)]
    pub(crate) fedramp: bool,
    #[serde(default)]
    pub(crate) generation: u64,
    #[serde(default)]
    pub(crate) expires_at: Option<i64>,
}

/// Decoded store snapshot read from disk.
#[derive(Clone)]
pub(crate) struct ChatGptStoreSnapshot {
    pub(crate) revision: u64,
    pub(crate) state: PersistedChatGptState,
}

/// Resolved live ChatGPT credential ready for HTTP header injection.
#[derive(Clone)]
pub struct ChatGptTokenSnapshot {
    /// Current bearer access token (redacted in `Debug`).
    pub access_token: String,
    /// ChatGPT account identifier (`ChatGPT-Account-Id`).
    pub account_id: String,
    /// Whether the account is FedRAMP (`X-OpenAI-FedRAMP: true`).
    pub fedramp: bool,
    /// Access token expiry in Unix milliseconds, if known.
    pub expires_at_ms: Option<i64>,
    /// Store revision on disk.
    pub revision: u64,
    /// Credential rotation generation counter.
    pub generation: u64,
}

impl std::fmt::Debug for ChatGptTokenSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChatGptTokenSnapshot")
            .field("access_token", &"<redacted>")
            .field("account_id", &self.account_id)
            .field("fedramp", &self.fedramp)
            .field("expires_at_ms", &self.expires_at_ms)
            .field("revision", &self.revision)
            .field("generation", &self.generation)
            .finish()
    }
}

/// Extract JWT `exp` claim in Unix milliseconds without signature verification.
pub(crate) fn jwt_exp_ms(jwt: &str) -> Option<i64> {
    let payload_b64 = jwt.split('.').nth(1)?;
    let decoded = URL_SAFE_NO_PAD.decode(payload_b64).ok()?;
    let val: serde_json::Value = serde_json::from_slice(&decoded).ok()?;
    val.get("exp")
        .and_then(serde_json::Value::as_i64)
        .and_then(|secs| secs.checked_mul(1_000))
}

/// Extract `chatgpt_account_id` from a JWT `https://api.openai.com/auth` claim.
pub(crate) fn jwt_chatgpt_account_id(jwt: &str) -> Option<String> {
    let payload_b64 = jwt.split('.').nth(1)?;
    let decoded = URL_SAFE_NO_PAD.decode(payload_b64).ok()?;
    let val: serde_json::Value = serde_json::from_slice(&decoded).ok()?;
    val.get("https://api.openai.com/auth")
        .and_then(|auth| auth.get("chatgpt_account_id"))
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(ToOwned::to_owned)
}

/// Extract `chatgpt_account_is_fedramp` from a JWT `https://api.openai.com/auth` claim.
pub(crate) fn jwt_chatgpt_fedramp(jwt: &str) -> Option<bool> {
    let payload_b64 = jwt.split('.').nth(1)?;
    let decoded = URL_SAFE_NO_PAD.decode(payload_b64).ok()?;
    let val: serde_json::Value = serde_json::from_slice(&decoded).ok()?;
    val.get("https://api.openai.com/auth")
        .and_then(|auth| auth.get("chatgpt_account_is_fedramp"))
        .and_then(serde_json::Value::as_bool)
}

/// Parse an on-disk `openai-chatgpt.json` payload (stringified or inline object `state`).
pub(crate) fn parse_chatgpt_store(
    path: &Path,
    bytes: &[u8],
) -> Result<ChatGptStoreSnapshot, KataLoginError> {
    let malformed = |detail: String| KataLoginError::Malformed {
        path: path.to_path_buf(),
        detail,
    };
    let env: ReadEnvelope =
        serde_json::from_slice(bytes).map_err(|err| malformed(err.to_string()))?;
    let state: PersistedChatGptState = match env.state {
        serde_json::Value::String(ref raw) => {
            serde_json::from_str(raw).map_err(|err| malformed(err.to_string()))?
        }
        obj @ serde_json::Value::Object(_) => {
            serde_json::from_value(obj).map_err(|err| malformed(err.to_string()))?
        }
        _ => {
            return Err(malformed(
                "ChatGPT store `state` must be a JSON string or JSON object".into(),
            ));
        }
    };
    Ok(ChatGptStoreSnapshot {
        revision: env.revision,
        state,
    })
}

/// Read `openai-chatgpt.json`; returns revision 0 / empty state when absent.
pub(crate) fn read_chatgpt_store(path: &Path) -> Result<ChatGptStoreSnapshot, KataLoginError> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == ErrorKind::NotFound => {
            return Ok(ChatGptStoreSnapshot {
                revision: 0,
                state: PersistedChatGptState::default(),
            });
        }
        Err(source) => {
            return Err(KataLoginError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
    };
    parse_chatgpt_store(path, &bytes)
}

/// Encode `state` at `revision` using the canonical stringified-JSON outer envelope.
pub(crate) fn encode_chatgpt_store(
    path: &Path,
    revision: u64,
    state: &PersistedChatGptState,
) -> Result<Vec<u8>, KataLoginError> {
    let inner = serde_json::to_string(state).map_err(|err| KataLoginError::Malformed {
        path: path.to_path_buf(),
        detail: format!("encoding ChatGPT state: {err}"),
    })?;
    serde_json::to_vec(&WriteEnvelope {
        revision,
        state: inner,
    })
    .map_err(|err| KataLoginError::Malformed {
        path: path.to_path_buf(),
        detail: format!("encoding ChatGPT store envelope: {err}"),
    })
}

/// Offline inspection of `openai-chatgpt.json`.
pub(crate) fn inspect_chatgpt_state(path: &Path) -> LoginState {
    let snapshot = match read_chatgpt_store(path) {
        Ok(snapshot) => snapshot,
        Err(error) => return LoginState::Malformed(error.to_string()),
    };
    let Some(cred) = snapshot.state.credential else {
        return LoginState::ChatGpt {
            account_id: None,
            access_expires_at_ms: None,
            refresh_token: false,
            revision: snapshot.revision,
        };
    };
    if cred.access_token.trim().is_empty() {
        return LoginState::Malformed("ChatGPT credential has an empty `access_token`".into());
    }
    let expires_at = cred.expires_at.or_else(|| jwt_exp_ms(&cred.access_token));
    let account_id = (!cred.account_id.trim().is_empty())
        .then_some(cred.account_id)
        .or_else(|| jwt_chatgpt_account_id(&cred.access_token));
    LoginState::ChatGpt {
        account_id,
        access_expires_at_ms: expires_at,
        refresh_token: !cred.refresh_token.trim().is_empty(),
        revision: snapshot.revision,
    }
}

/// Commit a freshly acquired ChatGPT credential atomically under `flock`,
/// incrementing the store revision and sweeping any crashed temp copies.
pub(crate) async fn commit_chatgpt_seed(
    logins_dir: &Path,
    access_token: String,
    refresh_token: String,
    account_id: String,
    fedramp: bool,
) -> Result<ChatGptAccount, KataLoginError> {
    if access_token.trim().is_empty() {
        return Err(KataLoginError::Malformed {
            path: LoginFile::OpenAiChatGpt.path(logins_dir),
            detail: "ChatGPT access_token is empty".into(),
        });
    }
    if account_id.trim().is_empty() {
        return Err(KataLoginError::Malformed {
            path: LoginFile::OpenAiChatGpt.path(logins_dir),
            detail: "ChatGPT account_id is empty".into(),
        });
    }
    ensure_logins_dir(logins_dir, LoginFile::OpenAiChatGpt)?;
    let path = LoginFile::OpenAiChatGpt.path(logins_dir);
    let _lock = acquire_flock(lock_path_for(&path), &path, LOCK_WAIT).await?;

    let prev_rev = match std::fs::read(&path) {
        Ok(bytes) => parse_chatgpt_store(&path, &bytes).map_or(0, |s| s.revision),
        Err(err) if err.kind() == ErrorKind::NotFound => 0,
        Err(source) => return Err(KataLoginError::Io { path, source }),
    };
    let next_rev = prev_rev.wrapping_add(1);
    let expires_at = jwt_exp_ms(&access_token);
    let state = PersistedChatGptState {
        credential: Some(ChatGptCredentialRecord {
            access_token,
            refresh_token,
            account_id: account_id.clone(),
            fedramp,
            generation: 0,
            expires_at,
        }),
        pending: None,
    };
    let bytes = encode_chatgpt_store(&path, next_rev, &state)?;
    sweep_crashed_copies(logins_dir, LoginFile::OpenAiChatGpt)?;
    write_owner_only(&path, &bytes)?;
    Ok(ChatGptAccount { account_id })
}

/// Resolve a live ChatGPT access token from `path`, refreshing serially under
/// both `in_proc_lock` and the exclusive OS `flock` on `openai-chatgpt.json.lock`.
///
/// Guarantees:
/// - **Single-flight serialized refresh (no refresh-token double-spend):**
///   Re-reads `path` under the lock before contacting the issuer; if another
///   caller already rotated the token (different refresh token / higher
///   generation / fresh token), adopts the newly committed state without
///   contacting the issuer.
/// - **Commit-before-use:** Writes `revision + 1` and `generation + 1`
///   atomically (`0600`, fsynced) BEFORE releasing the lock or returning.
/// - **Transient refresh failure inside early window:** When proactive
///   (`rejected_access_token` is `None`), a transient issuer error refuses
///   ONLY if the stored token is already past `expires_at`; a still-live token
///   inside the early-refresh window is returned so the caller can retry later.
pub(crate) async fn resolve_chatgpt_token(
    path: &Path,
    issuer: &Issuer,
    in_proc_lock: &Arc<tokio::sync::Mutex<()>>,
    lock_wait: Duration,
    rejected_access_token: Option<&str>,
) -> Result<ChatGptTokenSnapshot, KataLoginError> {
    check_path_owner_only(path, LoginFile::OpenAiChatGpt)?;
    let initial = read_chatgpt_store(path)?;
    let initial_cred = initial
        .state
        .credential
        .ok_or_else(|| KataLoginError::NotSignedIn {
            path: path.to_path_buf(),
        })?;
    if initial_cred.access_token.trim().is_empty() {
        return Err(KataLoginError::Malformed {
            path: path.to_path_buf(),
            detail: "ChatGPT store holds an empty `access_token`".into(),
        });
    }
    let initial_exp = initial_cred
        .expires_at
        .or_else(|| jwt_exp_ms(&initial_cred.access_token));
    let now = now_ms();

    // Fast path: proactive load of a token outside the 5-minute early-refresh window.
    if rejected_access_token.is_none()
        && initial_exp.is_none_or(|exp| exp > now.saturating_add(CHATGPT_REFRESH_EARLY_MS))
    {
        return Ok(to_token_snapshot(
            &initial_cred,
            initial_exp,
            initial.revision,
        ));
    }

    // Slow path: serialize under both in-process mutex and cross-process OS `flock`.
    let _in_proc = in_proc_lock.lock().await;
    let _flock = acquire_flock(lock_path_for(path), path, lock_wait).await?;

    // Re-verify permissions and re-read disk under lock so waiters adopt any
    // rotation already committed and never read a file whose mode drifted.
    check_path_owner_only(path, LoginFile::OpenAiChatGpt)?;
    let current = read_chatgpt_store(path)?;
    let current_cred = current
        .state
        .credential
        .ok_or_else(|| KataLoginError::NotSignedIn {
            path: path.to_path_buf(),
        })?;
    let current_exp = current_cred
        .expires_at
        .or_else(|| jwt_exp_ms(&current_cred.access_token));
    let now = now_ms();

    // Supersede check: adopt if another holder already rotated the refresh token
    // or generation, or if the token is now fresh / distinct from the rejected one.
    let superseded_by_peer = current_cred.refresh_token != initial_cred.refresh_token
        || current_cred.generation != initial_cred.generation
        || current.revision != initial.revision;
    if let Some(rejected) = rejected_access_token {
        if current_cred.access_token != rejected && current_exp.is_none_or(|exp| exp > now) {
            return Ok(to_token_snapshot(
                &current_cred,
                current_exp,
                current.revision,
            ));
        }
    } else if (superseded_by_peer && current_exp.is_none_or(|exp| exp > now))
        || current_exp.is_none_or(|exp| exp > now.saturating_add(CHATGPT_REFRESH_EARLY_MS))
    {
        return Ok(to_token_snapshot(
            &current_cred,
            current_exp,
            current.revision,
        ));
    }

    if current_cred.refresh_token.trim().is_empty() {
        return handle_refresh_failure(
            path,
            &current_cred,
            current_exp,
            current.revision,
            rejected_access_token.is_some(),
            "the stored ChatGPT login holds no refresh token".to_owned(),
            false,
        );
    }

    match perform_chatgpt_refresh(issuer.base_url(), &current_cred).await {
        Ok(rotated) => {
            let next_rev = current.revision.wrapping_add(1);
            let next_exp = rotated
                .expires_at
                .or_else(|| jwt_exp_ms(&rotated.access_token));
            let next_state = PersistedChatGptState {
                credential: Some(rotated.clone()),
                pending: None,
            };
            let bytes = encode_chatgpt_store(path, next_rev, &next_state)?;
            if let Some(dir) = path.parent() {
                sweep_crashed_copies(dir, LoginFile::OpenAiChatGpt)?;
            }
            write_owner_only(path, &bytes)?;
            Ok(to_token_snapshot(&rotated, next_exp, next_rev))
        }
        Err(RefreshFailure {
            detail,
            terminal_auth_error,
            superseded_hint,
        }) => {
            if superseded_hint
                && let Ok(()) = check_path_owner_only(path, LoginFile::OpenAiChatGpt)
                && let Ok(reread) = read_chatgpt_store(path)
                && let Some(reread_cred) = reread.state.credential
                && !reread_cred.access_token.trim().is_empty()
                && (reread.revision != current.revision
                    || reread_cred.refresh_token != current_cred.refresh_token
                    || reread_cred.generation != current_cred.generation)
            {
                let reread_exp = reread_cred
                    .expires_at
                    .or_else(|| jwt_exp_ms(&reread_cred.access_token));
                if reread_exp.is_none_or(|exp| exp > now_ms())
                    && rejected_access_token != Some(reread_cred.access_token.as_str())
                {
                    return Ok(to_token_snapshot(&reread_cred, reread_exp, reread.revision));
                }
            }
            handle_refresh_failure(
                path,
                &current_cred,
                current_exp,
                current.revision,
                rejected_access_token.is_some(),
                detail,
                terminal_auth_error,
            )
        }
    }
}

fn handle_refresh_failure(
    path: &Path,
    current_cred: &ChatGptCredentialRecord,
    current_exp: Option<i64>,
    revision: u64,
    was_reactive_401: bool,
    detail: String,
    terminal_auth_error: bool,
) -> Result<ChatGptTokenSnapshot, KataLoginError> {
    let now = now_ms();
    if !was_reactive_401 && current_exp.is_some_and(|exp| exp > now) {
        // Token is still live inside the early-refresh window: hand it out rather
        // than refusing on a transient refresh failure.
        return Ok(to_token_snapshot(current_cred, current_exp, revision));
    }
    if current_exp.is_some_and(|exp| exp <= now) || terminal_auth_error {
        return Err(KataLoginError::Expired {
            path: path.to_path_buf(),
        });
    }
    Err(KataLoginError::Refresh {
        path: path.to_path_buf(),
        detail,
    })
}

fn to_token_snapshot(
    cred: &ChatGptCredentialRecord,
    expires_at_ms: Option<i64>,
    revision: u64,
) -> ChatGptTokenSnapshot {
    let account_id = if cred.account_id.trim().is_empty() {
        jwt_chatgpt_account_id(&cred.access_token).unwrap_or_default()
    } else {
        cred.account_id.clone()
    };
    ChatGptTokenSnapshot {
        access_token: cred.access_token.clone(),
        account_id,
        fedramp: cred.fedramp,
        expires_at_ms,
        revision,
        generation: cred.generation,
    }
}

struct RefreshFailure {
    detail: String,
    terminal_auth_error: bool,
    superseded_hint: bool,
}

async fn perform_chatgpt_refresh(
    issuer_base: &str,
    current: &ChatGptCredentialRecord,
) -> Result<ChatGptCredentialRecord, RefreshFailure> {
    let client = issuer_http_client(ISSUER_TIMEOUT).map_err(|detail| RefreshFailure {
        detail,
        terminal_auth_error: false,
        superseded_hint: false,
    })?;
    let url = format!("{}/oauth/token", issuer_base.trim_end_matches('/'));
    let body = serde_json::json!({
        "client_id": DEFAULT_CHATGPT_CLIENT_ID,
        "grant_type": "refresh_token",
        "refresh_token": current.refresh_token,
    });
    let resp = client
        .post(&url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(body.to_string())
        .send()
        .await
        .map_err(|err| RefreshFailure {
            detail: format!("ChatGPT issuer request failed: {}", err.without_url()),
            terminal_auth_error: false,
            superseded_hint: false,
        })?;
    let (status, _, text) = read_bounded_response(resp, MAX_ISSUER_RESPONSE_BYTES)
        .await
        .map_err(|detail| RefreshFailure {
            detail,
            terminal_auth_error: false,
            superseded_hint: false,
        })?;
    if !(200..300).contains(&status) {
        let code = extract_error_code(&text);
        let superseded_hint = status == 409
            || matches!(
                code.as_deref(),
                Some("kata_refresh_superseded" | "refresh_token_reused")
            );
        let terminal = status == 401
            || matches!(
                code.as_deref(),
                Some(
                    "refresh_token_expired"
                        | "refresh_token_reused"
                        | "refresh_token_invalidated"
                        | "invalid_grant"
                )
            );
        return Err(RefreshFailure {
            detail: format!(
                "ChatGPT token refresh failed (HTTP {status}): {}",
                code.unwrap_or_else(|| truncate_err(&text))
            ),
            terminal_auth_error: terminal,
            superseded_hint,
        });
    }
    let parsed: serde_json::Value = serde_json::from_str(&text).map_err(|err| RefreshFailure {
        detail: format!("decoding ChatGPT refresh JSON: {err}"),
        terminal_auth_error: false,
        superseded_hint: false,
    })?;
    let access_token = parsed
        .get("access_token")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| RefreshFailure {
            detail: "ChatGPT refresh response missing `access_token`".into(),
            terminal_auth_error: false,
            superseded_hint: false,
        })?
        .to_owned();
    let refresh_token = parsed
        .get("refresh_token")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map_or_else(|| current.refresh_token.clone(), ToOwned::to_owned);
    let id_token = parsed.get("id_token").and_then(serde_json::Value::as_str);
    let new_account = id_token
        .and_then(jwt_chatgpt_account_id)
        .or_else(|| jwt_chatgpt_account_id(&access_token));
    if let Some(new_acct) = &new_account
        && !current.account_id.is_empty()
        && new_acct != &current.account_id
    {
        return Err(RefreshFailure {
            detail: "ChatGPT OAuth refresh returned a different account_id; refusing".into(),
            terminal_auth_error: true,
            superseded_hint: false,
        });
    }
    let fedramp = id_token
        .and_then(jwt_chatgpt_fedramp)
        .or_else(|| jwt_chatgpt_fedramp(&access_token))
        .unwrap_or(current.fedramp);
    let expires_at = parsed
        .get("expires_in")
        .and_then(serde_json::Value::as_i64)
        .and_then(|secs| secs.checked_mul(1_000))
        .map(|ms| now_ms().saturating_add(ms))
        .or_else(|| jwt_exp_ms(&access_token));

    Ok(ChatGptCredentialRecord {
        access_token,
        refresh_token,
        account_id: new_account.unwrap_or_else(|| current.account_id.clone()),
        fedramp,
        generation: current.generation.wrapping_add(1),
        expires_at,
    })
}

fn extract_error_code(body: &str) -> Option<String> {
    let val: serde_json::Value = serde_json::from_str(body).ok()?;
    val.get("error")
        .and_then(|err| {
            err.as_str()
                .or_else(|| err.get("code").and_then(serde_json::Value::as_str))
        })
        .map(ToOwned::to_owned)
}

/// Run the ChatGPT browser PKCE OAuth login (loopback callback on localhost
/// port 1455 or 1457) and store the resulting login atomically in
/// `openai-chatgpt.json`.
pub async fn login_openai_chatgpt(
    logins_dir: &Path,
    on_authorization_url: impl FnOnce(&str),
) -> Result<ChatGptAccount, KataLoginError> {
    login_openai_chatgpt_with_issuer(
        logins_dir,
        &Issuer::default(),
        &CALLBACK_PORTS,
        on_authorization_url,
    )
    .await
}

pub(crate) async fn login_openai_chatgpt_with_issuer(
    logins_dir: &Path,
    issuer: &Issuer,
    ports: &[u16],
    on_authorization_url: impl FnOnce(&str),
) -> Result<ChatGptAccount, KataLoginError> {
    ensure_logins_dir(logins_dir, LoginFile::OpenAiChatGpt)?;

    let mut bound = None;
    for &port in ports {
        if let Ok(listener) =
            tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port)).await
        {
            bound = Some(listener);
            break;
        }
    }
    let listener = bound.ok_or_else(|| {
        KataLoginError::Login(
            "could not listen for the OAuth callback on localhost ports 1455 or 1457".into(),
        )
    })?;
    let port = listener
        .local_addr()
        .map_err(|err| KataLoginError::Login(format!("reading callback port: {err}")))?
        .port();
    let redirect_uri = format!("http://localhost:{port}{CALLBACK_PATH}");
    let state = random_urlsafe(32);
    let code_verifier = random_urlsafe(32);
    let code_challenge = pkce_s256_challenge(&code_verifier);
    let base = issuer.base_url().trim_end_matches('/');

    let mut auth_url = reqwest::Url::parse(&format!("{base}/oauth/authorize"))
        .map_err(|err| KataLoginError::Login(format!("invalid authorize URL: {err}")))?;
    auth_url
        .query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", DEFAULT_CHATGPT_CLIENT_ID)
        .append_pair("redirect_uri", &redirect_uri)
        .append_pair("scope", CHATGPT_BROWSER_SCOPE)
        .append_pair("code_challenge", &code_challenge)
        .append_pair("code_challenge_method", "S256")
        .append_pair("id_token_add_organizations", "true")
        .append_pair("codex_cli_simplified_flow", "true")
        .append_pair("state", &state)
        .append_pair("originator", "kata");
    on_authorization_url(auth_url.as_str());

    let (mut stream, _) = tokio::time::timeout(BROWSER_LOGIN_TIMEOUT, listener.accept())
        .await
        .map_err(|_| {
            KataLoginError::Login("timed out waiting for the ChatGPT OAuth callback".into())
        })?
        .map_err(|err| KataLoginError::Login(format!("accepting OAuth callback: {err}")))?;

    let mut buf = Vec::with_capacity(2048);
    loop {
        let mut chunk = [0_u8; 1024];
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|err| KataLoginError::Login(format!("reading callback request: {err}")))?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
        if buf.len() > 16 * 1024 {
            return Err(KataLoginError::Login(
                "OAuth callback request was too large".into(),
            ));
        }
    }
    let req_head = std::str::from_utf8(&buf)
        .map_err(|err| KataLoginError::Login(format!("callback request is not UTF-8: {err}")))?;
    let target = req_head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .filter(|target| target.starts_with(CALLBACK_PATH))
        .ok_or_else(|| KataLoginError::Login("invalid OAuth callback request".into()))?;

    let callback_url = reqwest::Url::parse(&format!("http://localhost{target}"))
        .map_err(|err| KataLoginError::Login(format!("parsing callback URL: {err}")))?;
    let result = exchange_chatgpt_callback(
        base,
        &callback_url,
        &state,
        &redirect_uri,
        &code_verifier,
        logins_dir,
    )
    .await;

    let (status_line, body) = if result.is_ok() {
        (
            "200 OK",
            "ChatGPT login completed. You can close this window.",
        )
    } else {
        (
            "400 Bad Request",
            "ChatGPT login failed. Return to the terminal for details.",
        )
    };
    let reply = format!(
        "HTTP/1.1 {status_line}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(reply.as_bytes()).await;
    let _ = stream.shutdown().await;
    result
}

async fn exchange_chatgpt_callback(
    issuer_base: &str,
    callback: &reqwest::Url,
    expected_state: &str,
    redirect_uri: &str,
    code_verifier: &str,
    logins_dir: &Path,
) -> Result<ChatGptAccount, KataLoginError> {
    let mut got_state = None;
    let mut got_code = None;
    let mut got_error = None;
    let mut got_error_desc = None;
    for (k, v) in callback.query_pairs() {
        match k.as_ref() {
            "state" => got_state = Some(v.into_owned()),
            "code" => got_code = Some(v.into_owned()),
            "error" => got_error = Some(v.into_owned()),
            "error_description" => got_error_desc = Some(v.into_owned()),
            _ => {}
        }
    }
    if got_state.as_deref() != Some(expected_state) {
        return Err(KataLoginError::Login(
            "the OAuth callback did not match this login attempt".into(),
        ));
    }
    if let Some(error) = got_error {
        let detail = got_error_desc.unwrap_or(error);
        return Err(KataLoginError::Login(format!(
            "ChatGPT login was rejected: {detail}"
        )));
    }
    let code = got_code
        .filter(|c| !c.trim().is_empty())
        .ok_or_else(|| KataLoginError::Login("missing authorization code".into()))?;

    let client = issuer_http_client(ISSUER_TIMEOUT).map_err(KataLoginError::Login)?;
    let form = encode_form(&[
        ("grant_type", "authorization_code"),
        ("code", &code),
        ("redirect_uri", redirect_uri),
        ("client_id", DEFAULT_CHATGPT_CLIENT_ID),
        ("code_verifier", code_verifier),
    ]);
    let resp = client
        .post(format!("{issuer_base}/oauth/token"))
        .header(
            reqwest::header::CONTENT_TYPE,
            "application/x-www-form-urlencoded",
        )
        .body(form)
        .send()
        .await
        .map_err(|err| {
            KataLoginError::Login(format!("token exchange failed: {}", err.without_url()))
        })?;
    let (status, _, text) = read_bounded_response(resp, MAX_ISSUER_RESPONSE_BYTES)
        .await
        .map_err(KataLoginError::Login)?;
    if !(200..300).contains(&status) {
        let code = extract_error_code(&text)
            .unwrap_or_else(|| format!("token endpoint returned HTTP {status}"));
        return Err(KataLoginError::Login(format!(
            "ChatGPT token exchange failed: {code}"
        )));
    }
    let tokens: serde_json::Value = serde_json::from_str(&text)
        .map_err(|err| KataLoginError::Login(format!("invalid token response JSON: {err}")))?;
    let access_token = tokens
        .get("access_token")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| KataLoginError::Login("token exchange missing `access_token`".into()))?
        .to_owned();
    let refresh_token = tokens
        .get("refresh_token")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| KataLoginError::Login("token exchange missing `refresh_token`".into()))?
        .to_owned();
    let id_token = tokens.get("id_token").and_then(serde_json::Value::as_str);
    let account_id = id_token
        .and_then(jwt_chatgpt_account_id)
        .or_else(|| jwt_chatgpt_account_id(&access_token))
        .ok_or_else(|| KataLoginError::Login("ID token has no ChatGPT account ID".into()))?;
    let fedramp = id_token
        .and_then(jwt_chatgpt_fedramp)
        .or_else(|| jwt_chatgpt_fedramp(&access_token))
        .unwrap_or(false);

    commit_chatgpt_seed(logins_dir, access_token, refresh_token, account_id, fedramp).await
}

/// Run the ChatGPT device-code login flow (OpenAI Codex deviceauth protocol)
/// and commit the resulting login atomically into `openai-chatgpt.json`.
///
/// Nothing on disk is written or modified until the approval and token exchange
/// complete; a refused, expired, or interrupted login leaves any earlier login
/// byte-for-byte untouched.
pub async fn login_openai_device_code(
    logins_dir: &Path,
    issuer: &Issuer,
    on_code: impl FnOnce(&DeviceCode),
    interrupted: impl std::future::Future<Output = ()>,
) -> Result<ChatGptAccount, KataLoginError> {
    login_openai_device_code_with_ttl(
        logins_dir,
        issuer,
        DEVICE_LOGIN_TTL_MS,
        on_code,
        interrupted,
    )
    .await
}

pub(crate) async fn login_openai_device_code_with_ttl(
    logins_dir: &Path,
    issuer: &Issuer,
    ttl_ms: i64,
    on_code: impl FnOnce(&DeviceCode),
    interrupted: impl std::future::Future<Output = ()>,
) -> Result<ChatGptAccount, KataLoginError> {
    ensure_logins_dir(logins_dir, LoginFile::OpenAiChatGpt)?;
    let (access_token, refresh_token, account_id, fedramp) = tokio::select! {
        res = drive_device_code(issuer.base_url(), ttl_ms, on_code) => res,
        () = interrupted => Err(DeviceLoginFailure::Interrupted),
    }
    .map_err(KataLoginError::DeviceLogin)?;

    commit_chatgpt_seed(logins_dir, access_token, refresh_token, account_id, fedramp).await
}

async fn drive_device_code(
    issuer_base: &str,
    ttl_ms: i64,
    on_code: impl FnOnce(&DeviceCode),
) -> Result<(String, String, String, bool), DeviceLoginFailure> {
    let client = issuer_http_client(ISSUER_TIMEOUT).map_err(DeviceLoginFailure::Protocol)?;
    let base = issuer_base.trim_end_matches('/');

    // Step 1: Request one-time device user code.
    let code_resp = client
        .post(format!("{base}/api/accounts/deviceauth/usercode"))
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(serde_json::json!({ "client_id": DEFAULT_CHATGPT_CLIENT_ID }).to_string())
        .send()
        .await
        .map_err(|err| {
            DeviceLoginFailure::Protocol(format!("device-code request: {}", err.without_url()))
        })?;
    let (code_status, _, code_body) = read_bounded_response(code_resp, MAX_ISSUER_RESPONSE_BYTES)
        .await
        .map_err(DeviceLoginFailure::Protocol)?;
    if let Some(refusal) = DeviceStep::UserCode.refusal(code_status) {
        return Err(refusal);
    }
    let code_json: serde_json::Value = serde_json::from_str(&code_body)
        .map_err(|err| DeviceLoginFailure::Protocol(format!("decode device-code JSON: {err}")))?;
    let device_auth_id = code_json
        .get("device_auth_id")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            DeviceLoginFailure::Protocol("device-code response missing `device_auth_id`".into())
        })?
        .to_owned();
    let user_code = code_json
        .get("user_code")
        .or_else(|| code_json.get("usercode"))
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            DeviceLoginFailure::Protocol("device-code response missing `user_code`".into())
        })?
        .to_owned();
    let interval_secs = code_json
        .get("interval")
        .and_then(|v| {
            v.as_u64()
                .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
        })
        .unwrap_or(5)
        .max(1);
    let expires_at_ms = now_ms().saturating_add(ttl_ms);
    let verification_url = format!("{base}/codex/device");

    on_code(&DeviceCode {
        verification_url,
        user_code: user_code.clone(),
        expires_at_ms,
    });

    // Step 2: Poll at the issuer's interval until approved, refused, or expired.
    let (authorization_code, code_verifier) = loop {
        if now_ms() >= expires_at_ms {
            return Err(DeviceLoginFailure::Expired);
        }
        let poll_resp = client
            .post(format!("{base}/api/accounts/deviceauth/token"))
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(
                serde_json::json!({
                    "device_auth_id": device_auth_id,
                    "user_code": user_code,
                })
                .to_string(),
            )
            .send()
            .await
            .map_err(|err| {
                DeviceLoginFailure::Protocol(format!("device-code poll: {}", err.without_url()))
            })?;
        let (poll_status, _, poll_body) =
            read_bounded_response(poll_resp, MAX_ISSUER_RESPONSE_BYTES)
                .await
                .map_err(DeviceLoginFailure::Protocol)?;
        if matches!(poll_status, 403 | 404) {
            if now_ms() >= expires_at_ms {
                return Err(DeviceLoginFailure::Expired);
            }
            tokio::time::sleep(Duration::from_secs(interval_secs)).await;
            continue;
        }
        if let Some(refusal) = DeviceStep::TokenPoll.refusal(poll_status) {
            return Err(refusal);
        }
        let poll_json: serde_json::Value = serde_json::from_str(&poll_body).map_err(|err| {
            DeviceLoginFailure::Protocol(format!("decode device approval JSON: {err}"))
        })?;
        let auth_code = poll_json
            .get("authorization_code")
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                DeviceLoginFailure::Protocol("device approval missing `authorization_code`".into())
            })?
            .to_owned();
        let verifier = poll_json
            .get("code_verifier")
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                DeviceLoginFailure::Protocol("device approval missing `code_verifier`".into())
            })?
            .to_owned();
        break (auth_code, verifier);
    };

    // Step 3: Exchange authorization code for access + refresh tokens.
    let redirect_uri = format!("{base}/deviceauth/callback");
    let form = encode_form(&[
        ("grant_type", "authorization_code"),
        ("code", &authorization_code),
        ("redirect_uri", &redirect_uri),
        ("client_id", DEFAULT_CHATGPT_CLIENT_ID),
        ("code_verifier", &code_verifier),
    ]);
    let ex_resp = client
        .post(format!("{base}/oauth/token"))
        .header(
            reqwest::header::CONTENT_TYPE,
            "application/x-www-form-urlencoded",
        )
        .body(form)
        .send()
        .await
        .map_err(|err| {
            DeviceLoginFailure::Protocol(format!("device token exchange: {}", err.without_url()))
        })?;
    let (ex_status, _, ex_body) = read_bounded_response(ex_resp, MAX_ISSUER_RESPONSE_BYTES)
        .await
        .map_err(DeviceLoginFailure::Protocol)?;
    if let Some(refusal) = DeviceStep::CodeExchange.refusal(ex_status) {
        return Err(refusal);
    }
    let tokens: serde_json::Value = serde_json::from_str(&ex_body)
        .map_err(|err| DeviceLoginFailure::Protocol(format!("decode device tokens JSON: {err}")))?;
    let access_token = tokens
        .get("access_token")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            DeviceLoginFailure::Protocol("token exchange missing `access_token`".into())
        })?
        .to_owned();
    let refresh_token = tokens
        .get("refresh_token")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            DeviceLoginFailure::Protocol("token exchange missing `refresh_token`".into())
        })?
        .to_owned();
    let id_token = tokens.get("id_token").and_then(serde_json::Value::as_str);
    let account_id = id_token
        .and_then(jwt_chatgpt_account_id)
        .or_else(|| jwt_chatgpt_account_id(&access_token))
        .ok_or_else(|| {
            DeviceLoginFailure::Protocol("token exchange response has no ChatGPT account ID".into())
        })?;
    let fedramp = id_token
        .and_then(jwt_chatgpt_fedramp)
        .or_else(|| jwt_chatgpt_fedramp(&access_token))
        .unwrap_or(false);

    Ok((access_token, refresh_token, account_id, fedramp))
}
