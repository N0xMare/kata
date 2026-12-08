//! Pure-Rust Google Antigravity (`google-antigravity.json`) and Google AI Plan
//! (`google-ai-plan.json`, with ES256 DPoP via `ring`) OAuth login stores,
//! interactive login flows, and single-flight `flock`-serialized refreshers.

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use crate::dpop::DpopKey;
use crate::fs_guard::{
    acquire_flock, encode_form, ensure_logins_dir, issuer_http_client, lock_path_for, now_u64_secs,
    pkce_s256_challenge, random_urlsafe, read_bounded_response, read_owner_only,
    sweep_crashed_copies, truncate_err, write_owner_only,
};
use crate::{
    DEFAULT_GOOGLE_TOKEN_URL, GOOGLE_AI_PLAN_CALLBACK_PATH, GOOGLE_ANTIGRAVITY_REDIRECT_URI,
    GoogleAiPlanAccount, GoogleAntigravityAccount, ISSUER_TIMEOUT, KataLoginError, LOCK_WAIT,
    LoginFile, LoginState,
};

/// Environment variable naming the Google OAuth client ID for Antigravity OAuth login/refresh.
pub const ENV_GOOGLE_OAUTH_CLIENT_ID: &str = "KATA_GOOGLE_OAUTH_CLIENT_ID";
/// Environment variable naming the optional Google OAuth client secret for Antigravity OAuth.
pub const ENV_GOOGLE_OAUTH_CLIENT_SECRET: &str = "KATA_GOOGLE_OAUTH_CLIENT_SECRET";

/// Environment variable naming the Google OAuth Desktop client ID approved for Google AI Plan.
pub const ENV_GOOGLE_AI_PLAN_CLIENT_ID: &str = "KATA_GOOGLE_AI_PLAN_CLIENT_ID";
/// Environment variable naming the Google OAuth Desktop client secret approved for Google AI Plan.
pub const ENV_GOOGLE_AI_PLAN_CLIENT_SECRET: &str = "KATA_GOOGLE_AI_PLAN_CLIENT_SECRET";

const ANTIGRAVITY_AUTHORIZE_URL: &str = "https://accounts.google.com/o/oauth2/auth";
const ANTIGRAVITY_SCOPES: &str = "https://www.googleapis.com/auth/cloud-platform https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/userinfo.profile https://www.googleapis.com/auth/cclog https://www.googleapis.com/auth/experimentsandconfigs https://www.googleapis.com/auth/aicode openid";
const ANTIGRAVITY_API_BASE_URL: &str = "https://daily-cloudcode-pa.googleapis.com";
const ANTIGRAVITY_USER_AGENT: &str = "antigravity/cli/1.5.13 (aidev_client; os_type=linux; arch=amd64; cl=1025641825; auth_method=consumer)";
const ANTIGRAVITY_REFRESH_MARGIN_SECS: u64 = 60;

const PLAN_AUTHORIZE_URL: &str = "https://accounts.google.com/o/oauth2/v2/auth";
const PLAN_QUOTA_SCOPE: &str = "https://www.googleapis.com/auth/generative-language.peruserquota";
const PLAN_SCOPES: &str =
    "openid email profile https://www.googleapis.com/auth/generative-language.peruserquota";
const PLAN_ISSUERS: [&str; 2] = ["https://accounts.google.com", "accounts.google.com"];
const PLAN_REFRESH_MARGIN_SECS: u64 = 300;
const PLAN_USER_AGENT: &str = concat!("kata-login-store/", env!("CARGO_PKG_VERSION"));
const PLAN_PROOF_RETRIES: usize = 2;

const BROWSER_LOGIN_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_RESPONSE_BYTES: usize = 64 * 1024;

// ── Google Antigravity (`google-antigravity.json`) ──────────────────────────

/// On-disk JSON format for `google-antigravity.json` (100% compatible with
/// `SubscriptionCredentials` and `kata-gateway/src/oauth.rs`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct AntigravityCredentials {
    pub(crate) access_token: String,
    pub(crate) refresh_token: String,
    pub(crate) expires_at: u64,
    #[serde(default)]
    pub(crate) project: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) revision: Option<u64>,
}

impl AntigravityCredentials {
    /// Expiry normalized to Unix seconds (accepts seconds or legacy ms >= 10^12).
    pub(crate) const fn expires_at_secs(&self) -> u64 {
        if self.expires_at >= 1_000_000_000_000 {
            self.expires_at / 1_000
        } else {
            self.expires_at
        }
    }

    fn is_fresh(&self, now_secs: u64) -> bool {
        !self.access_token.trim().is_empty()
            && self.expires_at_secs().saturating_sub(now_secs) > ANTIGRAVITY_REFRESH_MARGIN_SECS
    }
}

/// Configurable Google Antigravity OAuth endpoints (production defaults; overridable in tests).
#[derive(Clone)]
pub(crate) struct GoogleAntigravityConfig {
    pub(crate) authorize_url: String,
    pub(crate) token_url: String,
    pub(crate) api_base_url: String,
    pub(crate) client_id: Option<String>,
    pub(crate) client_secret: Option<String>,
}

impl Default for GoogleAntigravityConfig {
    fn default() -> Self {
        Self {
            authorize_url: ANTIGRAVITY_AUTHORIZE_URL.to_owned(),
            token_url: DEFAULT_GOOGLE_TOKEN_URL.to_owned(),
            api_base_url: ANTIGRAVITY_API_BASE_URL.to_owned(),
            client_id: std::env::var(ENV_GOOGLE_OAUTH_CLIENT_ID)
                .ok()
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty()),
            client_secret: std::env::var(ENV_GOOGLE_OAUTH_CLIENT_SECRET)
                .ok()
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty()),
        }
    }
}

impl std::fmt::Debug for GoogleAntigravityConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GoogleAntigravityConfig")
            .field("authorize_url", &self.authorize_url)
            .field("token_url", &self.token_url)
            .field("api_base_url", &self.api_base_url)
            .field("has_client_id", &self.client_id.is_some())
            .field("has_client_secret", &self.client_secret.is_some())
            .finish()
    }
}

/// Resolved live Google Antigravity token snapshot.
#[derive(Clone)]
pub struct GoogleAntigravityTokenSnapshot {
    /// Current OAuth bearer token (redacted in `Debug`).
    pub access_token: String,
    /// Managed Antigravity project ID (if any).
    pub project_id: Option<String>,
    /// Expiry in Unix seconds.
    pub expires_at_secs: u64,
}

impl std::fmt::Debug for GoogleAntigravityTokenSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GoogleAntigravityTokenSnapshot")
            .field("access_token", &"<redacted>")
            .field("project_id", &self.project_id)
            .field("expires_at_secs", &self.expires_at_secs)
            .finish()
    }
}

pub(crate) fn read_antigravity_creds(
    path: &Path,
) -> Result<AntigravityCredentials, KataLoginError> {
    let bytes = read_owner_only(path, LoginFile::GoogleAntigravity)?;
    let creds: AntigravityCredentials =
        serde_json::from_slice(&bytes).map_err(|err| KataLoginError::Malformed {
            path: path.to_path_buf(),
            detail: err.to_string(),
        })?;
    if creds.access_token.trim().is_empty() || creds.expires_at_secs() == 0 {
        return Err(KataLoginError::Malformed {
            path: path.to_path_buf(),
            detail: "incomplete Google Antigravity credentials".into(),
        });
    }
    Ok(creds)
}

/// Offline inspection of `google-antigravity.json`.
pub(crate) fn inspect_google_antigravity_state(path: &Path) -> LoginState {
    match read_antigravity_creds(path) {
        Ok(creds) => LoginState::GoogleAntigravity {
            project: creds.project.clone(),
            access_expires_at_s: creds.expires_at_secs(),
            refresh_token: !creds.refresh_token.trim().is_empty(),
        },
        Err(KataLoginError::Absent { .. }) => LoginState::Absent,
        Err(KataLoginError::Insecure { path, reason }) => {
            LoginState::Insecure(format!("{}: {reason}", path.display()))
        }
        Err(error) => LoginState::Malformed(error.to_string()),
    }
}

/// Resolve a live Google Antigravity access token, refreshing serially under
/// `in_proc_lock` + OS `flock` when expired or inside the 60s refresh margin.
pub(crate) async fn resolve_google_antigravity_token(
    path: &Path,
    cfg: &GoogleAntigravityConfig,
    in_proc_lock: &Arc<tokio::sync::Mutex<()>>,
    lock_wait: Duration,
    rejected_access_token: Option<&str>,
) -> Result<GoogleAntigravityTokenSnapshot, KataLoginError> {
    let initial = read_antigravity_creds(path)?;
    let now = now_u64_secs();
    if rejected_access_token.is_none() && initial.is_fresh(now) {
        return Ok(to_antigravity_snapshot(&initial));
    }

    let _in_proc = in_proc_lock.lock().await;
    let _flock = acquire_flock(lock_path_for(path), path, lock_wait).await?;

    let current = read_antigravity_creds(path)?;
    let now = now_u64_secs();
    if let Some(rejected) = rejected_access_token {
        if current.access_token != rejected && current.expires_at_secs() > now {
            return Ok(to_antigravity_snapshot(&current));
        }
    } else if current.is_fresh(now) {
        return Ok(to_antigravity_snapshot(&current));
    }

    if current.refresh_token.trim().is_empty() {
        return Err(KataLoginError::GoogleLogin {
            path: path.to_path_buf(),
            file: LoginFile::GoogleAntigravity,
            detail: "Google Antigravity login holds no refresh token".into(),
        });
    }

    let rotated = perform_antigravity_refresh(path, cfg, &current).await?;
    let bytes = serde_json::to_vec(&rotated).map_err(|err| KataLoginError::Malformed {
        path: path.to_path_buf(),
        detail: format!("encoding Google Antigravity credentials: {err}"),
    })?;
    if let Some(dir) = path.parent() {
        sweep_crashed_copies(dir, LoginFile::GoogleAntigravity)?;
    }
    write_owner_only(path, &bytes)?;
    Ok(to_antigravity_snapshot(&rotated))
}

fn to_antigravity_snapshot(creds: &AntigravityCredentials) -> GoogleAntigravityTokenSnapshot {
    GoogleAntigravityTokenSnapshot {
        access_token: creds.access_token.clone(),
        project_id: (!creds.project.trim().is_empty()).then(|| creds.project.clone()),
        expires_at_secs: creds.expires_at_secs(),
    }
}

async fn perform_antigravity_refresh(
    path: &Path,
    cfg: &GoogleAntigravityConfig,
    current: &AntigravityCredentials,
) -> Result<AntigravityCredentials, KataLoginError> {
    let fail = |detail: String| KataLoginError::GoogleLogin {
        path: path.to_path_buf(),
        file: LoginFile::GoogleAntigravity,
        detail,
    };
    let client = issuer_http_client(ISSUER_TIMEOUT).map_err(fail)?;
    let mut pairs: Vec<(&str, &str)> = vec![
        ("grant_type", "refresh_token"),
        ("refresh_token", &current.refresh_token),
    ];
    if let Some(cid) = &cfg.client_id {
        pairs.push(("client_id", cid));
    }
    if let Some(csec) = &cfg.client_secret {
        pairs.push(("client_secret", csec));
    }
    let started = now_u64_secs();
    let resp = client
        .post(&cfg.token_url)
        .header(
            reqwest::header::CONTENT_TYPE,
            "application/x-www-form-urlencoded",
        )
        .body(encode_form(&pairs))
        .send()
        .await
        .map_err(|err| {
            fail(format!(
                "Antigravity refresh request failed: {}",
                err.without_url()
            ))
        })?;
    let (status, _, text) = read_bounded_response(resp, MAX_RESPONSE_BYTES)
        .await
        .map_err(fail)?;
    if !(200..300).contains(&status) {
        let revoked = serde_json::from_str::<serde_json::Value>(&text)
            .ok()
            .and_then(|v| {
                v.get("error")
                    .and_then(serde_json::Value::as_str)
                    .map(ToOwned::to_owned)
            })
            .as_deref()
            == Some("invalid_grant");
        if revoked {
            return Err(fail(
                "Google revoked the Antigravity refresh token (invalid_grant)".into(),
            ));
        }
        return Err(fail(format!(
            "Google Antigravity refresh failed (HTTP {status}): {}",
            truncate_err(&text)
        )));
    }
    let parsed: serde_json::Value = serde_json::from_str(&text)
        .map_err(|err| fail(format!("decode Antigravity refresh JSON: {err}")))?;
    let access_token = parsed
        .get("access_token")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| fail("Google refresh response missing `access_token`".into()))?
        .to_owned();
    let refresh_token = parsed
        .get("refresh_token")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map_or_else(|| current.refresh_token.clone(), ToOwned::to_owned);
    let expires_in = parsed
        .get("expires_in")
        .and_then(serde_json::Value::as_u64)
        .filter(|s| *s > 0)
        .unwrap_or(3_600);
    Ok(AntigravityCredentials {
        access_token,
        refresh_token,
        expires_at: started.saturating_add(expires_in),
        project: current.project.clone(),
        revision: current.revision.map(|r| r.wrapping_add(1)),
    })
}

/// Run the Google Antigravity subscription OAuth login (code/callback-URL paste
/// flow using [`GOOGLE_ANTIGRAVITY_REDIRECT_URI`]), storing credentials
/// owner-only in `google-antigravity.json`.
///
/// Requires `KATA_GOOGLE_OAUTH_CLIENT_ID` (and optionally
/// `KATA_GOOGLE_OAUTH_CLIENT_SECRET`) in the environment.
pub async fn login_google_antigravity<F>(
    logins_dir: &Path,
    on_authorization_url: impl FnOnce(&str),
    read_callback: F,
) -> Result<GoogleAntigravityAccount, KataLoginError>
where
    F: std::future::Future<Output = Result<String, String>>,
{
    login_google_antigravity_on(
        logins_dir,
        &GoogleAntigravityConfig::default(),
        on_authorization_url,
        read_callback,
    )
    .await
}

pub(crate) async fn login_google_antigravity_on<F>(
    logins_dir: &Path,
    cfg: &GoogleAntigravityConfig,
    on_authorization_url: impl FnOnce(&str),
    read_callback: F,
) -> Result<GoogleAntigravityAccount, KataLoginError>
where
    F: std::future::Future<Output = Result<String, String>>,
{
    ensure_logins_dir(logins_dir, LoginFile::GoogleAntigravity)?;
    let path = LoginFile::GoogleAntigravity.path(logins_dir);
    let fail = |detail: String| KataLoginError::GoogleLogin {
        path: path.clone(),
        file: LoginFile::GoogleAntigravity,
        detail,
    };
    let client_id = cfg.client_id.as_deref().ok_or_else(|| {
        fail(format!(
            "set {ENV_GOOGLE_OAUTH_CLIENT_ID} (and {ENV_GOOGLE_OAUTH_CLIENT_SECRET} if required \
             by your OAuth client) to run Google Antigravity login"
        ))
    })?;
    let state = random_urlsafe(16);
    let verifier = random_urlsafe(32);
    let challenge = pkce_s256_challenge(&verifier);
    let mut url = reqwest::Url::parse(&cfg.authorize_url)
        .map_err(|err| fail(format!("invalid authorize URL: {err}")))?;
    url.query_pairs_mut().extend_pairs([
        ("access_type", "offline"),
        ("client_id", client_id),
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
        ("prompt", "consent"),
        ("redirect_uri", GOOGLE_ANTIGRAVITY_REDIRECT_URI),
        ("response_type", "code"),
        ("scope", ANTIGRAVITY_SCOPES),
        ("state", state.as_str()),
    ]);
    on_authorization_url(url.as_str());

    let pasted = read_callback.await.map_err(fail)?;
    let code = parse_antigravity_callback(&pasted, GOOGLE_ANTIGRAVITY_REDIRECT_URI, &state)
        .map_err(fail)?;

    let http = issuer_http_client(ISSUER_TIMEOUT).map_err(fail)?;
    let mut pairs = vec![
        ("client_id", client_id),
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("redirect_uri", GOOGLE_ANTIGRAVITY_REDIRECT_URI),
        ("code_verifier", verifier.as_str()),
    ];
    if let Some(secret) = cfg.client_secret.as_deref() {
        pairs.push(("client_secret", secret));
    }
    let started = now_u64_secs();
    let resp = http
        .post(&cfg.token_url)
        .header(
            reqwest::header::CONTENT_TYPE,
            "application/x-www-form-urlencoded",
        )
        .body(encode_form(&pairs))
        .send()
        .await
        .map_err(|err| {
            fail(format!(
                "token exchange request failed: {}",
                err.without_url()
            ))
        })?;
    let (status, _, text) = read_bounded_response(resp, MAX_RESPONSE_BYTES)
        .await
        .map_err(fail)?;
    if !(200..300).contains(&status) {
        return Err(fail(format!(
            "Antigravity token exchange failed (HTTP {status}): {}",
            truncate_err(&text)
        )));
    }
    let parsed: serde_json::Value = serde_json::from_str(&text)
        .map_err(|err| fail(format!("decode Antigravity token JSON: {err}")))?;
    let access_token = parsed
        .get("access_token")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| fail("Google returned no `access_token`".into()))?
        .to_owned();
    let refresh_token = parsed
        .get("refresh_token")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            fail("Google returned no `refresh_token`; start a new login with consent".into())
        })?
        .to_owned();
    let expires_in = parsed
        .get("expires_in")
        .and_then(serde_json::Value::as_u64)
        .filter(|s| *s > 0)
        .ok_or_else(|| fail("Google returned an invalid token expiry".into()))?;
    let expires_at = started.saturating_add(expires_in);
    let project = discover_antigravity_project(&http, &cfg.api_base_url, &access_token)
        .await
        .map_err(fail)?;

    let creds = AntigravityCredentials {
        access_token,
        refresh_token,
        expires_at,
        project: project.clone(),
        revision: None,
    };
    let _flock = acquire_flock(lock_path_for(&path), &path, LOCK_WAIT).await?;
    let bytes = serde_json::to_vec(&creds).map_err(|err| fail(err.to_string()))?;
    sweep_crashed_copies(logins_dir, LoginFile::GoogleAntigravity)?;
    write_owner_only(&path, &bytes)?;
    Ok(GoogleAntigravityAccount { project })
}

fn parse_antigravity_callback(
    callback: &str,
    redirect_uri: &str,
    expected_state: &str,
) -> Result<String, String> {
    let callback = callback.trim();
    if callback.is_empty()
        || callback
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return Err("paste the Antigravity authorization code or full callback URL".into());
    }
    if !callback.contains([':', '?', '#', '&', '=']) {
        return Ok(callback.to_owned());
    }
    let parsed = reqwest::Url::parse(callback)
        .map_err(|_| "paste the Antigravity authorization code or full callback URL".to_owned())?;
    let redirect =
        reqwest::Url::parse(redirect_uri).map_err(|_| "invalid redirect URI".to_owned())?;
    if parsed.scheme() != redirect.scheme()
        || parsed.host_str() != redirect.host_str()
        || parsed.port_or_known_default() != redirect.port_or_known_default()
        || parsed.path() != redirect.path()
    {
        return Err("the Antigravity callback URL does not match this login".into());
    }
    let mut state = None;
    let mut code = None;
    let mut error = None;
    for (k, v) in parsed.query_pairs() {
        let slot = match k.as_ref() {
            "state" => &mut state,
            "code" => &mut code,
            "error" => &mut error,
            _ => continue,
        };
        if slot.replace(v.into_owned()).is_some() {
            return Err("the Antigravity callback contains duplicate OAuth parameters".into());
        }
    }
    if state.as_deref() != Some(expected_state) {
        return Err("Antigravity OAuth state mismatch; start a new login".into());
    }
    if error.is_some() {
        return Err("Google declined or cancelled the Antigravity OAuth login".into());
    }
    code.filter(|c| !c.trim().is_empty())
        .ok_or_else(|| "the Antigravity callback has no authorization code".into())
}

async fn discover_antigravity_project(
    http: &reqwest::Client,
    api_base_url: &str,
    access_token: &str,
) -> Result<String, String> {
    let base = api_base_url.trim_end_matches('/');
    let resp = http
        .post(format!("{base}/v1internal:loadCodeAssist"))
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header(
            reqwest::header::AUTHORIZATION,
            format!("Bearer {access_token}"),
        )
        .header(reqwest::header::USER_AGENT, ANTIGRAVITY_USER_AGENT)
        .body(serde_json::json!({ "metadata": { "ideType": "ANTIGRAVITY" } }).to_string())
        .send()
        .await
        .map_err(|err| format!("Antigravity loadCodeAssist failed: {}", err.without_url()))?;
    let (status, _, text) = read_bounded_response(resp, MAX_RESPONSE_BYTES).await?;
    if !(200..300).contains(&status) {
        return Err(format!(
            "Antigravity loadCodeAssist returned HTTP {status}: {}",
            truncate_err(&text)
        ));
    }
    let val: serde_json::Value = serde_json::from_str(&text)
        .map_err(|err| format!("invalid Antigravity loadCodeAssist JSON: {err}"))?;
    match val.get("cloudaicompanionProject") {
        None | Some(serde_json::Value::Null) => Ok(String::new()),
        Some(serde_json::Value::String(project)) => Ok(project.clone()),
        _ => Err("Antigravity returned an invalid managed project".into()),
    }
}

// ── Google AI Plan (`google-ai-plan.json` + ES256 DPoP via `ring`) ───────────

/// Desktop OAuth client identity stored inside `google-ai-plan.json`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoogleAiPlanClient {
    /// Approved OAuth Desktop client ID.
    pub client_id: String,
    /// Approved OAuth Desktop client secret (redacted in `Debug`).
    pub client_secret: String,
}

impl std::fmt::Debug for GoogleAiPlanClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GoogleAiPlanClient")
            .field("client_id", &self.client_id)
            .field("client_secret", &"<redacted>")
            .finish()
    }
}

impl GoogleAiPlanClient {
    /// Resolve the approved Desktop OAuth client from environment variables.
    pub fn from_env() -> Result<Self, String> {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    pub(crate) fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, String> {
        let get = |name: &str| {
            lookup(name)
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
        };
        match (
            get(ENV_GOOGLE_AI_PLAN_CLIENT_ID),
            get(ENV_GOOGLE_AI_PLAN_CLIENT_SECRET),
        ) {
            (Some(client_id), Some(client_secret)) => Ok(Self {
                client_id,
                client_secret,
            }),
            _ => Err(format!(
                "the Google AI Plan sign-in needs a Google OAuth Desktop app client approved for \
                 the plan: set {ENV_GOOGLE_AI_PLAN_CLIENT_ID} and \
                 {ENV_GOOGLE_AI_PLAN_CLIENT_SECRET}"
            )),
        }
    }
}

/// On-disk JSON format for `google-ai-plan.json` (100% compatible with
/// `PlanCredentials`, accepting both PKCS#8 DER and legacy 32-byte raw P-256
/// scalar `dpop_key`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct GoogleAiPlanCredentials {
    pub(crate) client: GoogleAiPlanClient,
    pub(crate) access_token: String,
    pub(crate) refresh_token: String,
    pub(crate) expires_at: u64,
    pub(crate) dpop_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) dpop_nonce: Option<String>,
}

impl GoogleAiPlanCredentials {
    fn is_fresh(&self, now_secs: u64) -> bool {
        !self.access_token.trim().is_empty()
            && self.expires_at.saturating_sub(now_secs) > PLAN_REFRESH_MARGIN_SECS
    }
}

/// Configurable endpoints for Google AI Plan OAuth + DPoP (production defaults; overridable in tests).
#[derive(Clone, Debug)]
pub(crate) struct GoogleAiPlanEndpoints {
    pub(crate) authorize_url: String,
    pub(crate) token_url: String,
}

impl Default for GoogleAiPlanEndpoints {
    fn default() -> Self {
        Self {
            authorize_url: PLAN_AUTHORIZE_URL.to_owned(),
            token_url: DEFAULT_GOOGLE_TOKEN_URL.to_owned(),
        }
    }
}

/// Resolved live Google AI Plan token + canonical `ring` PKCS#8 DPoP key.
#[derive(Clone)]
pub struct GoogleAiPlanTokenSnapshot {
    /// Current OAuth bearer token (redacted in `Debug`).
    pub access_token: String,
    /// Canonical PKCS#8 v1 DER P-256 private key bytes for `ring` ES256 DPoP (redacted in `Debug`).
    pub dpop_key_pkcs8: Vec<u8>,
    /// Optional server-supplied DPoP nonce.
    pub dpop_nonce: Option<String>,
    /// Expiry in Unix seconds.
    pub expires_at_secs: u64,
}

impl std::fmt::Debug for GoogleAiPlanTokenSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GoogleAiPlanTokenSnapshot")
            .field("access_token", &"<redacted>")
            .field("dpop_key_pkcs8", &"<redacted>")
            .field("has_dpop_nonce", &self.dpop_nonce.is_some())
            .field("expires_at_secs", &self.expires_at_secs)
            .finish()
    }
}

pub(crate) fn read_ai_plan_creds(
    path: &Path,
) -> Result<(GoogleAiPlanCredentials, DpopKey), KataLoginError> {
    let bytes = read_owner_only(path, LoginFile::GoogleAiPlan)?;
    let creds: GoogleAiPlanCredentials =
        serde_json::from_slice(&bytes).map_err(|err| KataLoginError::Malformed {
            path: path.to_path_buf(),
            detail: err.to_string(),
        })?;
    if creds.client.client_id.trim().is_empty()
        || creds.access_token.trim().is_empty()
        || creds.expires_at == 0
    {
        return Err(KataLoginError::Malformed {
            path: path.to_path_buf(),
            detail: "incomplete Google AI Plan credentials".into(),
        });
    }
    let key =
        DpopKey::from_encoded(&creds.dpop_key).map_err(|detail| KataLoginError::Malformed {
            path: path.to_path_buf(),
            detail,
        })?;
    Ok((creds, key))
}

/// Offline inspection of `google-ai-plan.json`.
pub(crate) fn inspect_google_ai_plan_state(path: &Path) -> LoginState {
    match read_ai_plan_creds(path) {
        Ok((creds, _)) => LoginState::GoogleAiPlan {
            client_id: creds.client.client_id,
            access_expires_at_s: creds.expires_at,
            refresh_token: !creds.refresh_token.trim().is_empty(),
        },
        Err(KataLoginError::Absent { .. }) => LoginState::Absent,
        Err(KataLoginError::Insecure { path, reason }) => {
            LoginState::Insecure(format!("{}: {reason}", path.display()))
        }
        Err(error) => LoginState::Malformed(error.to_string()),
    }
}

/// Resolve a live Google AI Plan access token + PKCS#8 DPoP key, refreshing
/// serially under `in_proc_lock` + OS `flock` with ES256 DPoP proofs signed by `ring`.
pub(crate) async fn resolve_google_ai_plan_token(
    path: &Path,
    endpoints: &GoogleAiPlanEndpoints,
    in_proc_lock: &Arc<tokio::sync::Mutex<()>>,
    lock_wait: Duration,
    rejected_access_token: Option<&str>,
) -> Result<GoogleAiPlanTokenSnapshot, KataLoginError> {
    let (initial, initial_key) = read_ai_plan_creds(path)?;
    let now = now_u64_secs();
    if rejected_access_token.is_none() && initial.is_fresh(now) {
        return Ok(to_ai_plan_snapshot(&initial, &initial_key));
    }

    let _in_proc = in_proc_lock.lock().await;
    let _flock = acquire_flock(lock_path_for(path), path, lock_wait).await?;

    let (current, key) = read_ai_plan_creds(path)?;
    let now = now_u64_secs();
    if let Some(rejected) = rejected_access_token {
        if current.access_token != rejected && current.expires_at > now {
            return Ok(to_ai_plan_snapshot(&current, &key));
        }
    } else if current.is_fresh(now) {
        return Ok(to_ai_plan_snapshot(&current, &key));
    }

    if current.refresh_token.trim().is_empty() {
        return Err(KataLoginError::GoogleLogin {
            path: path.to_path_buf(),
            file: LoginFile::GoogleAiPlan,
            detail: "Google AI Plan login holds no refresh token".into(),
        });
    }

    let rotated = perform_ai_plan_refresh(path, endpoints, &current, &key).await?;
    let bytes = serde_json::to_vec(&rotated).map_err(|err| KataLoginError::Malformed {
        path: path.to_path_buf(),
        detail: format!("encoding Google AI Plan credentials: {err}"),
    })?;
    if let Some(dir) = path.parent() {
        sweep_crashed_copies(dir, LoginFile::GoogleAiPlan)?;
    }
    write_owner_only(path, &bytes)?;
    Ok(to_ai_plan_snapshot(&rotated, &key))
}

fn to_ai_plan_snapshot(
    creds: &GoogleAiPlanCredentials,
    key: &DpopKey,
) -> GoogleAiPlanTokenSnapshot {
    GoogleAiPlanTokenSnapshot {
        access_token: creds.access_token.clone(),
        dpop_key_pkcs8: key.pkcs8_bytes().to_vec(),
        dpop_nonce: creds.dpop_nonce.clone(),
        expires_at_secs: creds.expires_at,
    }
}

#[derive(Default, Deserialize)]
struct PlanTokenBody {
    access_token: Option<String>,
    refresh_token: Option<String>,
    expires_in: Option<u64>,
    scope: Option<String>,
    id_token: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

impl PlanTokenBody {
    fn describe(&self, status: u16) -> String {
        [
            Some(status.to_string()),
            self.error.clone(),
            self.error_description.clone(),
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(" ")
    }
}

struct PlanTokenReply {
    status: u16,
    body: PlanTokenBody,
    nonce: Option<String>,
    server_time: Option<u64>,
}

async fn post_plan_token(
    http: &reqwest::Client,
    token_url: &str,
    client: &GoogleAiPlanClient,
    pairs: &[(&str, &str)],
    dpop_proof: &str,
) -> Result<PlanTokenReply, String> {
    let mut all_pairs = pairs.to_vec();
    all_pairs.push(("client_id", client.client_id.as_str()));
    all_pairs.push(("client_secret", client.client_secret.as_str()));
    let resp = http
        .post(token_url)
        .header(
            reqwest::header::CONTENT_TYPE,
            "application/x-www-form-urlencoded",
        )
        .header(reqwest::header::ACCEPT, "application/json")
        .header(reqwest::header::USER_AGENT, PLAN_USER_AGENT)
        .header("DPoP", dpop_proof)
        .body(encode_form(&all_pairs))
        .send()
        .await
        .map_err(|err| format!("Google AI Plan token request failed: {}", err.without_url()))?;
    let (status, headers, text) = read_bounded_response(resp, MAX_RESPONSE_BYTES).await?;
    let nonce = headers
        .get("dpop-nonce")
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);
    let server_time = headers
        .get("date")
        .and_then(|v| v.to_str().ok())
        .and_then(|date| httpdate::parse_http_date(date).ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs());
    let body = serde_json::from_str(&text).unwrap_or_else(|_| PlanTokenBody {
        error_description: Some(truncate_err(&text)),
        ..PlanTokenBody::default()
    });
    Ok(PlanTokenReply {
        status,
        body,
        nonce,
        server_time,
    })
}

async fn post_plan_refresh_once(
    http: &reqwest::Client,
    token_url: &str,
    current: &GoogleAiPlanCredentials,
    dpop: &DpopKey,
    nonce: Option<&str>,
    iat: Option<u64>,
) -> Result<PlanTokenReply, String> {
    let jti = random_urlsafe(24);
    let proof = dpop.sign_proof(
        "POST",
        token_url,
        &jti,
        nonce,
        iat.unwrap_or_else(now_u64_secs),
    )?;
    post_plan_token(
        http,
        token_url,
        &current.client,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", current.refresh_token.as_str()),
        ],
        &proof,
    )
    .await
}

async fn perform_ai_plan_refresh(
    path: &Path,
    endpoints: &GoogleAiPlanEndpoints,
    current: &GoogleAiPlanCredentials,
    dpop: &DpopKey,
) -> Result<GoogleAiPlanCredentials, KataLoginError> {
    let fail = |detail: String| KataLoginError::GoogleLogin {
        path: path.to_path_buf(),
        file: LoginFile::GoogleAiPlan,
        detail,
    };
    let http = issuer_http_client(ISSUER_TIMEOUT).map_err(fail)?;
    let mut nonce = current.dpop_nonce.clone();
    let mut iat = None;
    let mut started = now_u64_secs();

    let mut reply = post_plan_refresh_once(
        &http,
        &endpoints.token_url,
        current,
        dpop,
        nonce.as_deref(),
        iat,
    )
    .await
    .map_err(fail)?;
    for _ in 0..PLAN_PROOF_RETRIES {
        match (reply.body.error.as_deref(), &reply.nonce, reply.server_time) {
            (Some("use_dpop_nonce"), Some(fresh), _) if nonce.as_ref() != Some(fresh) => {
                nonce = Some(fresh.clone());
            }
            (Some("invalid_dpop_proof"), _, Some(server)) if iat.is_none() => {
                iat = Some(server);
            }
            _ => break,
        }
        started = now_u64_secs();
        reply = post_plan_refresh_once(
            &http,
            &endpoints.token_url,
            current,
            dpop,
            nonce.as_deref(),
            iat,
        )
        .await
        .map_err(fail)?;
    }

    let body = &reply.body;
    let Some(access_token) = body
        .access_token
        .clone()
        .filter(|t| reply.status == 200 && !t.is_empty())
    else {
        return Err(fail(format!(
            "Google AI Plan token refresh failed: {}",
            body.describe(reply.status)
        )));
    };
    let expires_in = body
        .expires_in
        .filter(|s| *s > 0)
        .ok_or_else(|| fail("Google returned an invalid Google AI Plan token expiry".into()))?;

    Ok(GoogleAiPlanCredentials {
        client: current.client.clone(),
        access_token,
        refresh_token: body
            .refresh_token
            .clone()
            .filter(|t| !t.is_empty())
            .unwrap_or_else(|| current.refresh_token.clone()),
        expires_at: started.saturating_add(expires_in),
        dpop_key: current.dpop_key.clone(),
        dpop_nonce: reply.nonce.or(nonce),
    })
}

/// Run the Google AI Plan OAuth + DPoP login with a local loopback HTTP
/// callback (`http://127.0.0.1:<ephemeral-port>/oauth2callback`), storing its
/// credentials owner-only in `google-ai-plan.json`.
pub async fn login_google_ai_plan_browser(
    logins_dir: &Path,
    on_authorization_url: impl FnOnce(&str),
) -> Result<GoogleAiPlanAccount, KataLoginError> {
    let client = GoogleAiPlanClient::from_env().map_err(|detail| KataLoginError::GoogleLogin {
        path: LoginFile::GoogleAiPlan.path(logins_dir),
        file: LoginFile::GoogleAiPlan,
        detail,
    })?;
    login_google_ai_plan_browser_on(
        logins_dir,
        &GoogleAiPlanEndpoints::default(),
        client,
        on_authorization_url,
    )
    .await
}

pub(crate) async fn login_google_ai_plan_browser_on(
    logins_dir: &Path,
    endpoints: &GoogleAiPlanEndpoints,
    client: GoogleAiPlanClient,
    on_authorization_url: impl FnOnce(&str),
) -> Result<GoogleAiPlanAccount, KataLoginError> {
    ensure_logins_dir(logins_dir, LoginFile::GoogleAiPlan)?;
    let path = LoginFile::GoogleAiPlan.path(logins_dir);
    let fail = |detail: String| KataLoginError::GoogleLogin {
        path: path.clone(),
        file: LoginFile::GoogleAiPlan,
        detail,
    };
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .map_err(|err| fail(format!("binding loopback callback: {err}")))?;
    let port = listener
        .local_addr()
        .map_err(|err| fail(format!("reading loopback port: {err}")))?
        .port();
    let origin = format!("http://127.0.0.1:{port}");
    let redirect_uri = format!("{origin}{GOOGLE_AI_PLAN_CALLBACK_PATH}");

    let state = random_urlsafe(32);
    let nonce = random_urlsafe(32);
    let verifier = random_urlsafe(32);
    let dpop = DpopKey::generate().map_err(fail)?;
    let auth_url = build_ai_plan_authorize_url(
        endpoints,
        &client.client_id,
        &redirect_uri,
        &verifier,
        &state,
        &nonce,
    )
    .map_err(fail)?;
    on_authorization_url(&auth_url);

    let (mut stream, _) = tokio::time::timeout(BROWSER_LOGIN_TIMEOUT, listener.accept())
        .await
        .map_err(|_| fail("timed out waiting 5 minutes for browser callback".into()))?
        .map_err(|err| fail(format!("accepting callback: {err}")))?;

    let mut buf = vec![0_u8; 8192];
    let n = stream
        .read(&mut buf)
        .await
        .map_err(|err| fail(format!("reading callback request: {err}")))?;
    let req_head = String::from_utf8_lossy(&buf[..n]);
    let target = req_head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .ok_or_else(|| fail("malformed HTTP callback request".into()))?;
    let full_url = format!("{origin}{target}");

    let completed = exchange_and_commit_ai_plan(
        logins_dir,
        endpoints,
        client,
        &full_url,
        &redirect_uri,
        &state,
        &nonce,
        &verifier,
        &dpop,
    )
    .await;

    let body = if completed.is_ok() {
        "<!doctype html><html><body><h2>kata is signed in to Google AI Plan.</h2><p>You can close this tab.</p></body></html>"
    } else {
        "<!doctype html><html><body><h2>kata Google AI Plan sign-in failed.</h2><p>Check your terminal for details.</p></body></html>"
    };
    let reply = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(reply.as_bytes()).await;
    let _ = stream.shutdown().await;
    completed
}

/// Run the Google AI Plan OAuth + DPoP login using manual callback-URL paste
/// (works over SSH and headless hosts without port forwarding), storing its
/// credentials owner-only in `google-ai-plan.json`.
pub async fn login_google_ai_plan_manual<F>(
    logins_dir: &Path,
    on_authorization_url: impl FnOnce(&str),
    read_callback: F,
) -> Result<GoogleAiPlanAccount, KataLoginError>
where
    F: std::future::Future<Output = Result<String, String>>,
{
    let client = GoogleAiPlanClient::from_env().map_err(|detail| KataLoginError::GoogleLogin {
        path: LoginFile::GoogleAiPlan.path(logins_dir),
        file: LoginFile::GoogleAiPlan,
        detail,
    })?;
    login_google_ai_plan_manual_on(
        logins_dir,
        &GoogleAiPlanEndpoints::default(),
        client,
        on_authorization_url,
        read_callback,
    )
    .await
}

pub(crate) async fn login_google_ai_plan_manual_on<F>(
    logins_dir: &Path,
    endpoints: &GoogleAiPlanEndpoints,
    client: GoogleAiPlanClient,
    on_authorization_url: impl FnOnce(&str),
    read_callback: F,
) -> Result<GoogleAiPlanAccount, KataLoginError>
where
    F: std::future::Future<Output = Result<String, String>>,
{
    ensure_logins_dir(logins_dir, LoginFile::GoogleAiPlan)?;
    let path = LoginFile::GoogleAiPlan.path(logins_dir);
    let fail = |detail: String| KataLoginError::GoogleLogin {
        path: path.clone(),
        file: LoginFile::GoogleAiPlan,
        detail,
    };
    let redirect_uri = format!("http://127.0.0.1:8765{GOOGLE_AI_PLAN_CALLBACK_PATH}");
    let state = random_urlsafe(32);
    let nonce = random_urlsafe(32);
    let verifier = random_urlsafe(32);
    let dpop = DpopKey::generate().map_err(fail)?;
    let auth_url = build_ai_plan_authorize_url(
        endpoints,
        &client.client_id,
        &redirect_uri,
        &verifier,
        &state,
        &nonce,
    )
    .map_err(fail)?;
    on_authorization_url(&auth_url);

    let pasted = read_callback.await.map_err(fail)?;
    exchange_and_commit_ai_plan(
        logins_dir,
        endpoints,
        client,
        pasted.trim(),
        &redirect_uri,
        &state,
        &nonce,
        &verifier,
        &dpop,
    )
    .await
}

fn build_ai_plan_authorize_url(
    endpoints: &GoogleAiPlanEndpoints,
    client_id: &str,
    redirect_uri: &str,
    verifier: &str,
    state: &str,
    nonce: &str,
) -> Result<String, String> {
    let mut url = reqwest::Url::parse(&endpoints.authorize_url)
        .map_err(|_| "invalid OAuth authorization URL".to_owned())?;
    let challenge = pkce_s256_challenge(verifier);
    url.query_pairs_mut().extend_pairs([
        ("client_id", client_id),
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
        ("nonce", nonce),
        ("redirect_uri", redirect_uri),
        ("response_type", "code"),
        ("scope", PLAN_SCOPES),
        ("state", state),
    ]);
    Ok(url.into())
}

#[allow(clippy::too_many_arguments)]
async fn exchange_and_commit_ai_plan(
    logins_dir: &Path,
    endpoints: &GoogleAiPlanEndpoints,
    client: GoogleAiPlanClient,
    callback_url: &str,
    redirect_uri: &str,
    expected_state: &str,
    expected_nonce: &str,
    verifier: &str,
    dpop: &DpopKey,
) -> Result<GoogleAiPlanAccount, KataLoginError> {
    let path = LoginFile::GoogleAiPlan.path(logins_dir);
    let fail = |detail: String| KataLoginError::GoogleLogin {
        path: path.clone(),
        file: LoginFile::GoogleAiPlan,
        detail,
    };
    let code = parse_ai_plan_callback(callback_url, redirect_uri, expected_state).map_err(fail)?;
    let http = issuer_http_client(ISSUER_TIMEOUT).map_err(fail)?;
    let started = now_u64_secs();
    let jti = URL_SAFE_NO_PAD.encode(Sha256::digest(code.as_bytes()));
    let proof = dpop
        .sign_proof("POST", &endpoints.token_url, &jti, None, started)
        .map_err(fail)?;
    let reply = post_plan_token(
        &http,
        &endpoints.token_url,
        &client,
        &[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("code_verifier", verifier),
            ("redirect_uri", redirect_uri),
        ],
        &proof,
    )
    .await
    .map_err(fail)?;
    let body = &reply.body;
    let (Some(access_token), Some(refresh_token), 200) = (
        body.access_token.clone().filter(|t| !t.is_empty()),
        body.refresh_token.clone().filter(|t| !t.is_empty()),
        reply.status,
    ) else {
        return Err(fail(format!(
            "the Google AI Plan sign-in failed: {}",
            body.describe(reply.status)
        )));
    };
    if !body
        .scope
        .as_deref()
        .unwrap_or_default()
        .split(' ')
        .any(|s| s == PLAN_QUOTA_SCOPE)
    {
        return Err(fail(
            "Google did not grant access to the Google AI Plan; sign in again and allow it".into(),
        ));
    }
    check_plan_id_token(body.id_token.as_deref(), expected_nonce, &client.client_id)
        .map_err(fail)?;
    let expires_in = body
        .expires_in
        .filter(|s| *s > 0)
        .ok_or_else(|| fail("Google returned an invalid Google AI Plan token expiry".into()))?;

    let client_id = client.client_id.clone();
    let creds = GoogleAiPlanCredentials {
        client,
        access_token,
        refresh_token,
        expires_at: started.saturating_add(expires_in),
        dpop_key: dpop.to_encoded_raw_scalar(),
        dpop_nonce: reply.nonce,
    };
    let _flock = acquire_flock(lock_path_for(&path), &path, LOCK_WAIT).await?;
    let bytes = serde_json::to_vec(&creds).map_err(|err| fail(err.to_string()))?;
    sweep_crashed_copies(logins_dir, LoginFile::GoogleAiPlan)?;
    write_owner_only(&path, &bytes)?;
    Ok(GoogleAiPlanAccount { client_id })
}

fn parse_ai_plan_callback(
    callback: &str,
    redirect_uri: &str,
    expected_state: &str,
) -> Result<String, String> {
    let parsed = reqwest::Url::parse(callback.trim())
        .map_err(|_| "paste the full URL the browser ended on after signing in".to_owned())?;
    let redirect =
        reqwest::Url::parse(redirect_uri).map_err(|_| "invalid redirect URI".to_owned())?;
    if parsed.scheme() != redirect.scheme()
        || parsed.host_str() != redirect.host_str()
        || parsed.port_or_known_default() != redirect.port_or_known_default()
        || parsed.path() != redirect.path()
    {
        return Err("the Google AI Plan callback URL does not match this sign-in".into());
    }
    let mut state = None;
    let mut code = None;
    let mut error = None;
    for (k, v) in parsed.query_pairs() {
        let slot = match k.as_ref() {
            "state" => &mut state,
            "code" => &mut code,
            "error" => &mut error,
            _ => continue,
        };
        if slot.replace(v.into_owned()).is_some() {
            return Err("the Google AI Plan callback repeats an OAuth parameter".into());
        }
    }
    if state.as_deref() != Some(expected_state) {
        return Err("Google AI Plan sign-in state mismatch; start a new sign-in".into());
    }
    match error.as_deref() {
        Some("access_denied") => return Err("the Google AI Plan sign-in was cancelled".into()),
        Some(err) => return Err(format!("the Google AI Plan sign-in failed: {err}")),
        None => {}
    }
    code.filter(|c| !c.trim().is_empty())
        .ok_or_else(|| "the Google AI Plan callback has no authorization code".into())
}

fn check_plan_id_token(token: Option<&str>, nonce: &str, client_id: &str) -> Result<(), String> {
    let invalid = || "Google returned an ID token that failed validation".to_owned();
    let payload = token
        .and_then(|t| t.split('.').nth(1))
        .ok_or_else(|| "Google returned no ID token".to_owned())?;
    let claims: serde_json::Value = URL_SAFE_NO_PAD
        .decode(payload)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .ok_or_else(invalid)?;
    let issuer = claims.get("iss").and_then(serde_json::Value::as_str);
    let audience = claims.get("aud").and_then(serde_json::Value::as_str);
    let expires = claims
        .get("exp")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or_default();
    let matches = issuer.is_some_and(|iss| PLAN_ISSUERS.contains(&iss))
        && audience == Some(client_id)
        && claims.get("nonce").and_then(serde_json::Value::as_str) == Some(nonce)
        && expires > now_u64_secs();
    matches.then_some(()).ok_or_else(invalid)
}
