//! Gateway-hosted owner-only (`0700`/`0600`) OAuth login store and single-flight
//! serialized token refresher (ADR 0003 §5 S3, ADR 0005 Layer 4).
//!
//! # Key invariants
//!
//! * **Owner-only storage, never repaired silently:** the login directory must be
//!   a real non-symlink directory (`0700`, owned by effective UID) and each login
//!   file must be a regular non-symlink file with one hard link (`0600`, owned by
//!   effective UID). Violations are refused fail-closed.
//! * **Single-flight serialized refresh (no refresh-token double-spend):** each
//!   OAuth provider (`ClaudeOAuth`, `ChatGptOAuth`, `GoogleOAuth`) has one
//!   dedicated async `tokio::sync::Mutex` PLUS an exclusive OS `flock` on
//!   `<file>.lock`. Before calling the OAuth token issuer, the elected refresher
//!   re-reads the file from disk under both locks; if another caller already
//!   rotated the token (revision/access-token advanced), the waiter adopts the
//!   fresh token WITHOUT contacting the issuer.
//! * **Commit-before-use:** rotated tokens are written atomically (`0600` temp
//!   file -> `sync_all` -> `rename` -> parent dir `sync_all`) with `revision + 1`
//!   BEFORE returning the access token or releasing the refresh lock.
//! * **Full format compatibility:** reads and writes the exact on-disk JSON
//!   envelopes used by `kata-worker login` (`openai-chatgpt.json`,
//!   `anthropic-claude.json`, `google-antigravity.json`) as well as flat OAuth
//!   payloads, so `kata-gateway login import` is safe, non-destructive, and
//!   lossless.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::future::Future;
use std::io::{ErrorKind, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use kata_gateway_contract::{
    GatewayContractError, GatewayRefusalCode, LoginMode, OAuthCredentialStatus,
    OAuthCredentialUpsertRequest,
};
use parking_lot::RwLock;
use rand::RngCore as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::{ensure_rustls_provider, unix_now_ms};

/// Default Claude OAuth token endpoint (matches `nanocode-backend-claude`).
pub const DEFAULT_CLAUDE_TOKEN_URL: &str = "https://platform.claude.com/v1/oauth/token";
/// Default Claude OAuth authorization endpoint.
pub const DEFAULT_CLAUDE_AUTHORIZE_URL: &str = "https://claude.com/cai/oauth/authorize";
/// Default Claude OAuth profile validation endpoint.
pub const DEFAULT_CLAUDE_PROFILE_URL: &str = "https://api.anthropic.com/api/oauth/profile";
/// Default Claude manual redirect URI.
pub const DEFAULT_CLAUDE_MANUAL_REDIRECT_URI: &str =
    "https://platform.claude.com/oauth/code/callback";
/// Default Claude OAuth client ID (public PKCE client).
pub const DEFAULT_CLAUDE_CLIENT_ID: &str = "9d1c250a-e61b-44d9-88ed-5944d1962f5e";
/// Required `anthropic-beta` token for Claude subscription OAuth requests.
pub const CLAUDE_OAUTH_BETA: &str = "oauth-2025-04-20";
/// Default Claude OAuth scopes.
pub const DEFAULT_CLAUDE_SCOPES: &[&str] = &[
    "org:create_api_key",
    "user:profile",
    "user:inference",
    "user:sessions:claude_code",
    "user:mcp_servers",
    "user:file_upload",
    "user:plugins",
];

/// Default ChatGPT / OpenAI OAuth issuer base URL (matches `nanocode-backend-codex`).
pub const DEFAULT_CHATGPT_ISSUER_URL: &str = "https://auth.openai.com";
/// Default ChatGPT / Codex public OAuth client ID.
pub const DEFAULT_CHATGPT_CLIENT_ID: &str = "app_EMoamEEZ73f0CkXaXp7hrann";
/// Default ChatGPT subscription Responses backend base URL.
pub const DEFAULT_CHATGPT_BACKEND_BASE_URL: &str = "https://chatgpt.com/backend-api/codex";

/// Default Google OAuth token endpoint.
pub const DEFAULT_GOOGLE_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
/// Default Google Antigravity subscription upstream base URL.
pub const DEFAULT_ANTIGRAVITY_BASE_URL: &str = "https://daily-cloudcode-pa.googleapis.com";
/// Default Google Gemini API base URL.
pub const DEFAULT_GOOGLE_GEMINI_BASE_URL: &str = "https://generativelanguage.googleapis.com";

/// Default early-refresh window before access token expiration (5 minutes).
pub const DEFAULT_REFRESH_MARGIN_MS: u64 = 5 * 60 * 1_000;

/// Timeout for one OAuth issuer HTTP round-trip.
const ISSUER_HTTP_TIMEOUT: Duration = Duration::from_secs(30);

/// Maximum OAuth issuer response size (64 KiB).
const MAX_ISSUER_RESPONSE_BYTES: usize = 64 * 1024;

/// Maximum time to wait for a cross-process file lock before refusing.
const FILE_LOCK_TIMEOUT: Duration = Duration::from_secs(60);

/// OAuth provider managed by [`GatewayOAuthStore`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OAuthProvider {
    /// Claude subscription OAuth (`anthropic-claude.json`).
    Claude,
    /// ChatGPT subscription OAuth (`openai-chatgpt.json`).
    ChatGpt,
    /// Google Antigravity subscription OAuth (`google-antigravity.json`).
    Google,
}

impl OAuthProvider {
    /// Every supported OAuth provider.
    pub const ALL: [Self; 3] = [Self::Claude, Self::ChatGpt, Self::Google];

    /// Corresponding [`LoginMode`] wire variant.
    #[must_use]
    pub const fn login_mode(self) -> LoginMode {
        match self {
            Self::Claude => LoginMode::ClaudeOAuth,
            Self::ChatGpt => LoginMode::ChatGptOAuth,
            Self::Google => LoginMode::GoogleOAuth,
        }
    }

    /// Resolve from a [`LoginMode`] (`None` for `ApiKey`).
    #[must_use]
    pub const fn from_login_mode(mode: LoginMode) -> Option<Self> {
        match mode {
            LoginMode::ApiKey => None,
            LoginMode::ClaudeOAuth => Some(Self::Claude),
            LoginMode::ChatGptOAuth => Some(Self::ChatGpt),
            LoginMode::GoogleOAuth => Some(Self::Google),
        }
    }

    /// Canonical wire string matching [`LoginMode::as_str`].
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        self.login_mode().as_str()
    }

    /// Parse from canonical provider string (`"claude_oauth"`, `"chat_gpt_oauth"`, `"google_oauth"`
    /// or short CLI aliases `"anthropic"`, `"claude"`, `"openai"`, `"chatgpt"`, `"google"`).
    #[must_use]
    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "claude_oauth" | "claude" | "anthropic" | "anthropic_claude" => Some(Self::Claude),
            "chat_gpt_oauth" | "chatgpt" | "openai" | "openai_chatgpt" => Some(Self::ChatGpt),
            "google_oauth" | "google" | "antigravity" | "google_antigravity" => Some(Self::Google),
            _ => None,
        }
    }

    /// Backing login file inside the gateway's login directory.
    #[must_use]
    pub const fn login_file(self) -> GatewayLoginFile {
        match self {
            Self::Claude => GatewayLoginFile::AnthropicClaude,
            Self::ChatGpt => GatewayLoginFile::OpenAiChatGpt,
            Self::Google => GatewayLoginFile::GoogleAntigravity,
        }
    }
}

/// Login files held inside the gateway's owner-only `--login-dir`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum GatewayLoginFile {
    /// ChatGPT subscription OAuth store (`openai-chatgpt.json`).
    OpenAiChatGpt,
    /// OpenAI API key file (`openai-api-key`).
    OpenAiApiKey,
    /// Claude subscription OAuth store (`anthropic-claude.json`).
    AnthropicClaude,
    /// Anthropic API key file (`anthropic-api-key`).
    AnthropicApiKey,
    /// Google Antigravity subscription OAuth store (`google-antigravity.json`).
    GoogleAntigravity,
    /// Google Gemini API key file (`google-api-key`).
    GoogleApiKey,
}

impl GatewayLoginFile {
    /// Every login file recognized by `kata-gateway`.
    pub const ALL: [Self; 6] = [
        Self::OpenAiChatGpt,
        Self::OpenAiApiKey,
        Self::AnthropicClaude,
        Self::AnthropicApiKey,
        Self::GoogleAntigravity,
        Self::GoogleApiKey,
    ];

    /// Canonical filename inside `login_dir`.
    #[must_use]
    pub const fn file_name(self) -> &'static str {
        match self {
            Self::OpenAiChatGpt => "openai-chatgpt.json",
            Self::OpenAiApiKey => "openai-api-key",
            Self::AnthropicClaude => "anthropic-claude.json",
            Self::AnthropicApiKey => "anthropic-api-key",
            Self::GoogleAntigravity => "google-antigravity.json",
            Self::GoogleApiKey => "google-api-key",
        }
    }

    /// Infer login file kind from its basename.
    #[must_use]
    pub fn from_file_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|f| f.file_name() == name)
    }

    /// Full path inside `login_dir`.
    #[must_use]
    pub fn path(self, login_dir: &Path) -> PathBuf {
        login_dir.join(self.file_name())
    }

    /// Whether this file holds a plain single-line API key.
    #[must_use]
    pub const fn is_api_key(self) -> bool {
        matches!(
            self,
            Self::OpenAiApiKey | Self::AnthropicApiKey | Self::GoogleApiKey
        )
    }

    /// Associated OAuth provider when this file is an OAuth store.
    #[must_use]
    pub const fn oauth_provider(self) -> Option<OAuthProvider> {
        match self {
            Self::OpenAiChatGpt => Some(OAuthProvider::ChatGpt),
            Self::AnthropicClaude => Some(OAuthProvider::Claude),
            Self::GoogleAntigravity => Some(OAuthProvider::Google),
            Self::OpenAiApiKey | Self::AnthropicApiKey | Self::GoogleApiKey => None,
        }
    }
}

/// Configurable OAuth issuer endpoints (production defaults; overridable for mock tests).
#[derive(Clone)]
pub struct OAuthIssuerConfig {
    /// Claude OAuth token refresh/exchange URL.
    pub claude_token_url: String,
    /// Claude OAuth authorization URL.
    pub claude_authorize_url: String,
    /// Claude OAuth profile validation URL.
    pub claude_profile_url: String,
    /// Claude manual redirect URI.
    pub claude_manual_redirect_uri: String,
    /// Claude OAuth client ID.
    pub claude_client_id: String,
    /// ChatGPT OAuth issuer base URL (`{url}/oauth/token`, `{url}/api/accounts/deviceauth/*`).
    pub chatgpt_issuer_url: String,
    /// ChatGPT OAuth client ID.
    pub chatgpt_client_id: String,
    /// Google OAuth token refresh URL.
    pub google_token_url: String,
    /// Optional Google OAuth client ID (for Google subscription token refresh).
    pub google_client_id: Option<String>,
    /// Optional Google OAuth client secret (redacted in `Debug`).
    pub google_client_secret: Option<String>,
    /// Refresh early margin in milliseconds before access token expiry.
    pub refresh_margin_ms: u64,
}

impl std::fmt::Debug for OAuthIssuerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OAuthIssuerConfig")
            .field("claude_token_url", &self.claude_token_url)
            .field("claude_authorize_url", &self.claude_authorize_url)
            .field("claude_profile_url", &self.claude_profile_url)
            .field(
                "claude_manual_redirect_uri",
                &self.claude_manual_redirect_uri,
            )
            .field("claude_client_id", &self.claude_client_id)
            .field("chatgpt_issuer_url", &self.chatgpt_issuer_url)
            .field("chatgpt_client_id", &self.chatgpt_client_id)
            .field("google_token_url", &self.google_token_url)
            .field("has_google_client_id", &self.google_client_id.is_some())
            .field(
                "has_google_client_secret",
                &self.google_client_secret.is_some(),
            )
            .field("refresh_margin_ms", &self.refresh_margin_ms)
            .finish()
    }
}

impl Default for OAuthIssuerConfig {
    fn default() -> Self {
        Self {
            claude_token_url: DEFAULT_CLAUDE_TOKEN_URL.to_owned(),
            claude_authorize_url: DEFAULT_CLAUDE_AUTHORIZE_URL.to_owned(),
            claude_profile_url: DEFAULT_CLAUDE_PROFILE_URL.to_owned(),
            claude_manual_redirect_uri: DEFAULT_CLAUDE_MANUAL_REDIRECT_URI.to_owned(),
            claude_client_id: DEFAULT_CLAUDE_CLIENT_ID.to_owned(),
            chatgpt_issuer_url: DEFAULT_CHATGPT_ISSUER_URL.to_owned(),
            chatgpt_client_id: DEFAULT_CHATGPT_CLIENT_ID.to_owned(),
            google_token_url: DEFAULT_GOOGLE_TOKEN_URL.to_owned(),
            google_client_id: std::env::var("KATA_GOOGLE_OAUTH_CLIENT_ID")
                .ok()
                .filter(|v| !v.trim().is_empty()),
            google_client_secret: std::env::var("KATA_GOOGLE_OAUTH_CLIENT_SECRET")
                .ok()
                .filter(|v| !v.trim().is_empty()),
            refresh_margin_ms: DEFAULT_REFRESH_MARGIN_MS,
        }
    }
}

/// Resolved live OAuth access token + provider metadata injected strictly inside the gateway.
#[derive(Clone)]
pub struct ResolvedOAuthToken {
    /// Owning OAuth provider.
    pub provider: OAuthProvider,
    /// Current bearer access token (redacted in `Debug`).
    pub access_token: String,
    /// Access token expiry (Unix ms) if known.
    pub expires_at_unix_ms: Option<u64>,
    /// Store revision when resolved.
    pub revision: u64,
    /// ChatGPT account ID or Claude account UUID.
    pub account_id: Option<String>,
    /// Claude organization UUID.
    pub organization_id: Option<String>,
    /// ChatGPT FedRAMP flag.
    pub fedramp: bool,
    /// Google Cloud / Antigravity project ID.
    pub project: Option<String>,
}

impl std::fmt::Debug for ResolvedOAuthToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolvedOAuthToken")
            .field("provider", &self.provider)
            .field("access_token", &"<redacted>")
            .field("expires_at_unix_ms", &self.expires_at_unix_ms)
            .field("revision", &self.revision)
            .field("account_id", &self.account_id)
            .field("organization_id", &self.organization_id)
            .field("fedramp", &self.fedramp)
            .field("project", &self.project)
            .finish()
    }
}

/// Offline inspection entry for `kata-gateway login status`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GatewayLoginStatusEntry {
    /// Login file kind.
    pub file: GatewayLoginFile,
    /// File path checked.
    pub path: PathBuf,
    /// Human-readable status (never contains secret values).
    pub state: GatewayLoginFileState,
}

/// Offline state of one login file inside `--login-dir`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GatewayLoginFileState {
    /// File not present.
    Absent,
    /// Failed owner-only permission/ownership/symlink check.
    Insecure(String),
    /// File exists but could not be parsed.
    Malformed(String),
    /// Valid single-line API key stored.
    ApiKey,
    /// Valid OAuth credential stored.
    OAuth {
        revision: u64,
        account_id: Option<String>,
        organization_id: Option<String>,
        project: Option<String>,
        expires_at_unix_ms: Option<u64>,
        has_refresh_token: bool,
    },
}

/// Device-code prompt shown to the operator during `kata-gateway login openai`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceCodePrompt {
    /// Verification page URL.
    pub verification_url: String,
    /// One-time user code.
    pub user_code: String,
    /// Expiration timestamp in Unix ms.
    pub expires_at_unix_ms: u64,
}

// ── Normalized internal credential representation ────────────────────────────

#[derive(Clone)]
struct StoredOAuthRecord {
    revision: u64,
    access_token: String,
    refresh_token: String,
    expires_at_unix_ms: Option<u64>,
    refresh_expires_at_unix_ms: Option<u64>,
    account_id: Option<String>,
    organization_id: Option<String>,
    scopes: Vec<String>,
    fedramp: bool,
    generation: u64,
    project: Option<String>,
    /// Preserved Claude envelope `binding` hash so round-trip files stay 100% compatible.
    claude_binding: Option<String>,
    updated_at_unix_ms: u64,
}

impl StoredOAuthRecord {
    fn to_resolved(&self, provider: OAuthProvider) -> ResolvedOAuthToken {
        ResolvedOAuthToken {
            provider,
            access_token: self.access_token.clone(),
            expires_at_unix_ms: self.expires_at_unix_ms,
            revision: self.revision,
            account_id: self.account_id.clone(),
            organization_id: self.organization_id.clone(),
            fedramp: self.fedramp,
            project: self.project.clone(),
        }
    }

    fn to_status(&self, provider: OAuthProvider) -> OAuthCredentialStatus {
        OAuthCredentialStatus {
            provider: provider.as_str().to_owned(),
            revision: self.revision,
            expires_at_unix_ms: self.expires_at_unix_ms,
            has_refresh_token: !self.refresh_token.trim().is_empty(),
            account_id: self.account_id.clone(),
            organization_id: self.organization_id.clone(),
            updated_at_unix_ms: self.updated_at_unix_ms,
        }
    }

    fn is_fresh(&self, now_ms: u64, margin_ms: u64) -> bool {
        if self.access_token.trim().is_empty() {
            return false;
        }
        match self.expires_at_unix_ms {
            Some(exp) => exp > now_ms.saturating_add(margin_ms),
            None => true,
        }
    }
}

#[derive(Serialize, Deserialize)]
struct OuterRevisionEnvelope {
    revision: u64,
    state: String,
}

// ── Owner-only filesystem primitives ─────────────────────────────────────────

fn invalid_err(msg: impl Into<String>) -> GatewayContractError {
    GatewayContractError::Refused {
        code: GatewayRefusalCode::InvalidRequest,
        message: msg.into(),
        should_retry: false,
    }
}

fn unavail_err(msg: impl Into<String>) -> GatewayContractError {
    GatewayContractError::Unavailable(msg.into())
}

/// Verify an existing login directory is a real non-symlink directory owned by
/// the effective UID with no group or world bits (`0700` or stricter).
pub fn verify_owner_only_dir(dir: &Path) -> Result<(), GatewayContractError> {
    let meta = std::fs::symlink_metadata(dir).map_err(|err| {
        if err.kind() == ErrorKind::NotFound {
            invalid_err(format!(
                "gateway login dir {} does not exist",
                dir.display()
            ))
        } else {
            unavail_err(format!("stat gateway login dir {}: {err}", dir.display()))
        }
    })?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(invalid_err(format!(
            "gateway login dir {} must be a real directory, not a symlink",
            dir.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let euid = rustix::process::geteuid().as_raw();
        if meta.uid() != euid {
            return Err(invalid_err(format!(
                "gateway login dir {} is owned by uid {}, expected uid {euid}",
                dir.display(),
                meta.uid()
            )));
        }
        let mode = meta.mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(invalid_err(format!(
                "gateway login dir {} has mode {mode:04o}; must be owner-only (0700)",
                dir.display()
            )));
        }
    }
    Ok(())
}

/// Create `dir` (and parents) with `0700` if absent, then verify owner-only constraints.
pub fn ensure_owner_only_dir(dir: &Path) -> Result<(), GatewayContractError> {
    if !dir.exists() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .map_err(|err| {
                    unavail_err(format!("create gateway login dir {}: {err}", dir.display()))
                })?;
        }
        #[cfg(not(unix))]
        {
            std::fs::create_dir_all(dir).map_err(|err| {
                unavail_err(format!("create gateway login dir {}: {err}", dir.display()))
            })?;
        }
    }
    verify_owner_only_dir(dir)
}

/// Verify an existing login file is a regular non-symlink file with 1 hard link,
/// owned by the effective UID, with no group or world permission bits (`0600`).
pub fn verify_owner_only_file(path: &Path) -> Result<(), GatewayContractError> {
    let meta = std::fs::symlink_metadata(path).map_err(|err| {
        if err.kind() == ErrorKind::NotFound {
            invalid_err(format!(
                "gateway login file {} does not exist",
                path.display()
            ))
        } else {
            unavail_err(format!("stat gateway login file {}: {err}", path.display()))
        }
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(invalid_err(format!(
            "gateway login file {} must be a regular non-symlink file",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if meta.nlink() != 1 {
            return Err(invalid_err(format!(
                "gateway login file {} has {} hard links; must have exactly 1",
                path.display(),
                meta.nlink()
            )));
        }
        let euid = rustix::process::geteuid().as_raw();
        if meta.uid() != euid {
            return Err(invalid_err(format!(
                "gateway login file {} is owned by uid {}, expected uid {euid}",
                path.display(),
                meta.uid()
            )));
        }
        let mode = meta.mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(invalid_err(format!(
                "gateway login file {} has mode {mode:04o}; must be owner-only (0600)",
                path.display()
            )));
        }
    }
    Ok(())
}

/// Atomically write `bytes` to `path` with mode `0600`, fsyncing both file and parent dir.
fn write_owner_only_atomic(path: &Path, bytes: &[u8]) -> Result<(), GatewayContractError> {
    let dir = path
        .parent()
        .ok_or_else(|| invalid_err(format!("path {} has no parent dir", path.display())))?;
    let name = path
        .file_name()
        .map_or_else(|| "login".to_owned(), |n| n.to_string_lossy().into_owned());
    let nonce: u64 = rand::random();
    let tmp = dir.join(format!(".{name}.{}.{nonce:016x}.tmp", std::process::id()));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(&tmp)
        .map_err(|err| unavail_err(format!("create temp login file {}: {err}", tmp.display())))?;
    if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = std::fs::remove_file(&tmp);
        return Err(unavail_err(format!(
            "write temp login file {}: {err}",
            tmp.display()
        )));
    }
    drop(file);
    if let Err(err) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(unavail_err(format!(
            "rename temp login file {} -> {}: {err}",
            tmp.display(),
            path.display()
        )));
    }
    File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|err| unavail_err(format!("fsync login dir {}: {err}", dir.display())))?;
    Ok(())
}

fn acquire_flock_blocking(lock_path: &Path) -> Result<File, GatewayContractError> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let file = opts.open(lock_path).map_err(|err| {
        unavail_err(format!(
            "open OAuth lock file {}: {err}",
            lock_path.display()
        ))
    })?;
    file.lock().map_err(|err| {
        unavail_err(format!(
            "lock OAuth lock file {}: {err}",
            lock_path.display()
        ))
    })?;
    Ok(file)
}

async fn acquire_flock_async(lock_path: PathBuf) -> Result<File, GatewayContractError> {
    let join = tokio::task::spawn_blocking(move || acquire_flock_blocking(&lock_path));
    match tokio::time::timeout(FILE_LOCK_TIMEOUT, join).await {
        Ok(Ok(res)) => res,
        Ok(Err(err)) => Err(unavail_err(format!("OAuth lock task failed: {err}"))),
        Err(_) => Err(unavail_err(format!(
            "timed out waiting {:?} for OAuth refresh lock",
            FILE_LOCK_TIMEOUT
        ))),
    }
}

// ── File parsing & serialization ─────────────────────────────────────────────

fn default_claude_binding(cfg: &OAuthIssuerConfig) -> String {
    let canonical = serde_json::json!({
        "authorize_url": cfg.claude_authorize_url,
        "token_url": cfg.claude_token_url,
        "profile_url": cfg.claude_profile_url,
        "manual_redirect_uri": cfg.claude_manual_redirect_uri,
        "client_id": cfg.claude_client_id,
        "scopes": DEFAULT_CLAUDE_SCOPES,
        "refresh_margin_millis": cfg.refresh_margin_ms,
        "login_ttl_millis": 15 * 60 * 1000u64,
        "allow_loopback_http": false,
    });
    URL_SAFE_NO_PAD.encode(Sha256::digest(
        serde_json::to_vec(&canonical).unwrap_or_default(),
    ))
}

/// Extract JWT `exp` (ms) from an unsigned or signed JWT payload without verification.
fn jwt_exp_ms(jwt: &str) -> Option<u64> {
    let payload_b64 = jwt.split('.').nth(1)?;
    let decoded = URL_SAFE_NO_PAD.decode(payload_b64).ok()?;
    let val: serde_json::Value = serde_json::from_slice(&decoded).ok()?;
    val.get("exp")
        .and_then(serde_json::Value::as_u64)
        .and_then(|s| s.checked_mul(1_000))
}

/// Extract ChatGPT `chatgpt_account_id` from a JWT `https://api.openai.com/auth` claim.
fn jwt_chatgpt_account_id(jwt: &str) -> Option<String> {
    let payload_b64 = jwt.split('.').nth(1)?;
    let decoded = URL_SAFE_NO_PAD.decode(payload_b64).ok()?;
    let val: serde_json::Value = serde_json::from_slice(&decoded).ok()?;
    val.get("https://api.openai.com/auth")
        .and_then(|a| a.get("chatgpt_account_id"))
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(ToOwned::to_owned)
}

fn parse_oauth_file(
    provider: OAuthProvider,
    bytes: &[u8],
) -> Result<StoredOAuthRecord, GatewayContractError> {
    let root: serde_json::Value = serde_json::from_slice(bytes)
        .map_err(|err| invalid_err(format!("parse {} JSON: {err}", provider.as_str())))?;

    match provider {
        OAuthProvider::Claude => parse_claude_record(&root),
        OAuthProvider::ChatGpt => parse_chatgpt_record(&root),
        OAuthProvider::Google => parse_google_record(&root),
    }
}

fn parse_claude_record(
    root: &serde_json::Value,
) -> Result<StoredOAuthRecord, GatewayContractError> {
    // Format 1: kata-worker / nanocode envelope `{"revision": n, "state": "<envelope json>"}`
    if let (Some(revision), Some(state_str)) = (
        root.get("revision").and_then(serde_json::Value::as_u64),
        root.get("state").and_then(serde_json::Value::as_str),
    ) {
        let env: serde_json::Value = serde_json::from_str(state_str)
            .map_err(|err| invalid_err(format!("parse Claude inner state JSON: {err}")))?;
        let binding = env
            .get("binding")
            .and_then(serde_json::Value::as_str)
            .map(ToOwned::to_owned);
        let state = env
            .get("state")
            .ok_or_else(|| invalid_err("Claude envelope missing `state`"))?;
        let kind = state
            .get("kind")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        if kind != "Ready" {
            return Err(invalid_err(format!(
                "Claude subscription is not Ready (state kind = {kind:?})"
            )));
        }
        let token = state
            .get("token")
            .ok_or_else(|| invalid_err("Claude Ready state missing `token`"))?;
        let access = token
            .get("access")
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| invalid_err("Claude token missing non-empty `access`"))?
            .to_owned();
        let refresh = token
            .get("refresh")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let expires_at = token.get("expires_at").and_then(serde_json::Value::as_u64);
        let refresh_expires_at = token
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
            .map(ToOwned::to_owned);
        let organization_id = identity
            .and_then(|i| i.get("organization"))
            .and_then(serde_json::Value::as_str)
            .or_else(|| {
                token
                    .get("expected_organization")
                    .and_then(serde_json::Value::as_str)
            })
            .map(ToOwned::to_owned);
        return Ok(StoredOAuthRecord {
            revision,
            access_token: access,
            refresh_token: refresh,
            expires_at_unix_ms: expires_at,
            refresh_expires_at_unix_ms: refresh_expires_at,
            account_id,
            organization_id,
            scopes,
            fedramp: false,
            generation: revision,
            project: None,
            claude_binding: binding,
            updated_at_unix_ms: unix_now_ms(),
        });
    }

    // Format 2: flat gateway JSON (`{"access_token": "...", "refresh_token": "...", ...}`)
    parse_flat_oauth_record(root, OAuthProvider::Claude)
}

fn parse_chatgpt_record(
    root: &serde_json::Value,
) -> Result<StoredOAuthRecord, GatewayContractError> {
    // Format 1: kata-worker / nanocode envelope `{"revision": n, "state": "<persisted json>"}`
    if let (Some(revision), Some(state_str)) = (
        root.get("revision").and_then(serde_json::Value::as_u64),
        root.get("state").and_then(serde_json::Value::as_str),
    ) {
        let persisted: serde_json::Value = serde_json::from_str(state_str)
            .map_err(|err| invalid_err(format!("parse ChatGPT inner state JSON: {err}")))?;
        let cred = persisted
            .get("credential")
            .and_then(serde_json::Value::as_object)
            .ok_or_else(|| invalid_err("ChatGPT login holds no completed `credential`"))?;
        let access = cred
            .get("access_token")
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| invalid_err("ChatGPT credential missing `access_token`"))?
            .to_owned();
        let refresh = cred
            .get("refresh_token")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let account_id = cred
            .get("account_id")
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(ToOwned::to_owned)
            .or_else(|| jwt_chatgpt_account_id(&access));
        let fedramp = cred
            .get("fedramp")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        let generation = cred
            .get("generation")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(revision);
        let expires_at = cred
            .get("expires_at")
            .and_then(serde_json::Value::as_i64)
            .and_then(|v| u64::try_from(v).ok())
            .or_else(|| jwt_exp_ms(&access));
        return Ok(StoredOAuthRecord {
            revision,
            access_token: access,
            refresh_token: refresh,
            expires_at_unix_ms: expires_at,
            refresh_expires_at_unix_ms: None,
            account_id,
            organization_id: None,
            scopes: Vec::new(),
            fedramp,
            generation,
            project: None,
            claude_binding: None,
            updated_at_unix_ms: unix_now_ms(),
        });
    }

    parse_flat_oauth_record(root, OAuthProvider::ChatGpt)
}

fn parse_google_record(
    root: &serde_json::Value,
) -> Result<StoredOAuthRecord, GatewayContractError> {
    let access = root
        .get("access_token")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| invalid_err("Google Antigravity credential missing `access_token`"))?
        .to_owned();
    let refresh = root
        .get("refresh_token")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_owned();
    // `google-antigravity.json` stores `expires_at` in Unix SECONDS; flat format uses `expires_at_unix_ms`.
    let expires_at_unix_ms = root
        .get("expires_at_unix_ms")
        .and_then(serde_json::Value::as_u64)
        .or_else(|| {
            root.get("expires_at")
                .and_then(serde_json::Value::as_u64)
                .map(|v| {
                    // Values below 10^12 are Unix seconds; above are already ms.
                    if v < 1_000_000_000_000 {
                        v.saturating_mul(1_000)
                    } else {
                        v
                    }
                })
        });
    let project = root
        .get("project")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(ToOwned::to_owned);
    let revision = root
        .get("revision")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(1);
    Ok(StoredOAuthRecord {
        revision,
        access_token: access,
        refresh_token: refresh,
        expires_at_unix_ms,
        refresh_expires_at_unix_ms: None,
        account_id: None,
        organization_id: None,
        scopes: Vec::new(),
        fedramp: false,
        generation: revision,
        project,
        claude_binding: None,
        updated_at_unix_ms: unix_now_ms(),
    })
}

fn parse_flat_oauth_record(
    root: &serde_json::Value,
    provider: OAuthProvider,
) -> Result<StoredOAuthRecord, GatewayContractError> {
    let access = root
        .get("access_token")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            invalid_err(format!(
                "{} login missing `access_token`",
                provider.as_str()
            ))
        })?
        .to_owned();
    let refresh = root
        .get("refresh_token")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let revision = root
        .get("revision")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(1);
    let expires_at_unix_ms = root
        .get("expires_at_unix_ms")
        .or_else(|| root.get("expires_at"))
        .and_then(serde_json::Value::as_u64)
        .or_else(|| jwt_exp_ms(&access));
    let account_id = root
        .get("account_id")
        .and_then(serde_json::Value::as_str)
        .map(ToOwned::to_owned)
        .or_else(|| {
            if provider == OAuthProvider::ChatGpt {
                jwt_chatgpt_account_id(&access)
            } else {
                None
            }
        });
    let organization_id = root
        .get("organization_id")
        .and_then(serde_json::Value::as_str)
        .map(ToOwned::to_owned);
    let scopes = root
        .get("scopes")
        .and_then(serde_json::Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(serde_json::Value::as_str)
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let fedramp = root
        .get("fedramp")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let project = root
        .get("project")
        .and_then(serde_json::Value::as_str)
        .map(ToOwned::to_owned);
    Ok(StoredOAuthRecord {
        revision,
        access_token: access,
        refresh_token: refresh,
        expires_at_unix_ms,
        refresh_expires_at_unix_ms: None,
        account_id,
        organization_id,
        scopes,
        fedramp,
        generation: revision,
        project,
        claude_binding: None,
        updated_at_unix_ms: unix_now_ms(),
    })
}

fn serialize_oauth_file(
    provider: OAuthProvider,
    rec: &StoredOAuthRecord,
    cfg: &OAuthIssuerConfig,
) -> Result<Vec<u8>, GatewayContractError> {
    match provider {
        OAuthProvider::Claude => {
            let binding = rec
                .claude_binding
                .clone()
                .unwrap_or_else(|| default_claude_binding(cfg));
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
                "binding": binding,
                "state": {
                    "kind": "Ready",
                    "token": {
                        "access": rec.access_token,
                        "refresh": rec.refresh_token,
                        "expires_at": rec.expires_at_unix_ms.unwrap_or(0),
                        "scopes": scopes,
                        "refresh_expires_at": rec.refresh_expires_at_unix_ms,
                        "expected_account": rec.account_id,
                        "expected_organization": rec.organization_id,
                    },
                    "identity": {
                        "account": rec.account_id.as_deref().unwrap_or("unknown"),
                        "organization": rec.organization_id.as_deref().unwrap_or("unknown"),
                    }
                }
            });
            let inner_str = serde_json::to_string(&inner)
                .map_err(|err| unavail_err(format!("encode Claude inner envelope: {err}")))?;
            serde_json::to_vec(&OuterRevisionEnvelope {
                revision: rec.revision,
                state: inner_str,
            })
            .map_err(|err| unavail_err(format!("encode Claude outer envelope: {err}")))
        }
        OAuthProvider::ChatGpt => {
            let inner = serde_json::json!({
                "credential": {
                    "access_token": rec.access_token,
                    "refresh_token": rec.refresh_token,
                    "account_id": rec.account_id.as_deref().unwrap_or(""),
                    "fedramp": rec.fedramp,
                    "generation": rec.generation,
                    "expires_at": rec.expires_at_unix_ms.and_then(|ms| i64::try_from(ms).ok()),
                }
            });
            let inner_str = serde_json::to_string(&inner)
                .map_err(|err| unavail_err(format!("encode ChatGPT inner state: {err}")))?;
            serde_json::to_vec(&OuterRevisionEnvelope {
                revision: rec.revision,
                state: inner_str,
            })
            .map_err(|err| unavail_err(format!("encode ChatGPT outer envelope: {err}")))
        }
        OAuthProvider::Google => {
            let expires_at_secs = rec.expires_at_unix_ms.unwrap_or(0) / 1_000;
            serde_json::to_vec(&serde_json::json!({
                "access_token": rec.access_token,
                "refresh_token": rec.refresh_token,
                "expires_at": expires_at_secs,
                "project": rec.project.as_deref().unwrap_or(""),
                "revision": rec.revision,
            }))
            .map_err(|err| unavail_err(format!("encode Google Antigravity credentials: {err}")))
        }
    }
}

/// Validate a single-line API key stored inside the gateway login directory.
pub fn validate_api_key(key: &str) -> Result<(), GatewayContractError> {
    if key.is_empty() {
        return Err(invalid_err("API key must not be empty"));
    }
    if key.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(invalid_err(
            "API key must not contain whitespace or control characters",
        ));
    }
    Ok(())
}

/// Read an owner-only (`0600`) API key file from `login_dir`.
pub fn read_api_key_file(
    login_dir: &Path,
    file: GatewayLoginFile,
) -> Result<Option<String>, GatewayContractError> {
    if !file.is_api_key() {
        return Err(invalid_err(format!(
            "{} is not an API key file",
            file.file_name()
        )));
    }
    if !login_dir.exists() {
        return Ok(None);
    }
    verify_owner_only_dir(login_dir)?;
    let path = file.path(login_dir);
    if !path.exists() {
        return Ok(None);
    }
    verify_owner_only_file(&path)?;
    let raw = std::fs::read_to_string(&path)
        .map_err(|err| unavail_err(format!("read API key file {}: {err}", path.display())))?;
    let trimmed = raw
        .strip_suffix("\r\n")
        .or_else(|| raw.strip_suffix('\n'))
        .unwrap_or(&raw);
    validate_api_key(trimmed)?;
    Ok(Some(trimmed.to_owned()))
}

/// Store an API key owner-only (`0600`) inside `login_dir`.
pub fn store_api_key(
    login_dir: &Path,
    file: GatewayLoginFile,
    key: &str,
) -> Result<(), GatewayContractError> {
    if !file.is_api_key() {
        return Err(invalid_err(format!(
            "{} does not store an API key",
            file.file_name()
        )));
    }
    validate_api_key(key)?;
    ensure_owner_only_dir(login_dir)?;
    write_owner_only_atomic(&file.path(login_dir), format!("{key}\n").as_bytes())
}

// ── GatewayOAuthStore (Single-Flight Serialized Refresher) ───────────────────

/// Gateway-hosted owner-only OAuth credential store + single-flight serialized
/// token refresher.
///
/// Guarantees that concurrent upstream turns sharing one rotating OAuth refresh
/// token NEVER double-spend it: every refresh acquires both an in-process
/// per-provider async `tokio::sync::Mutex` and an exclusive OS `flock`, re-reads
/// disk before contacting the issuer, and atomically writes the rotated token
/// with `revision + 1` BEFORE returning.
pub struct GatewayOAuthStore {
    login_dir: PathBuf,
    issuer: OAuthIssuerConfig,
    client: reqwest::Client,
    refresh_locks: HashMap<OAuthProvider, Arc<tokio::sync::Mutex<()>>>,
    cache: RwLock<HashMap<OAuthProvider, StoredOAuthRecord>>,
}

impl std::fmt::Debug for GatewayOAuthStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GatewayOAuthStore")
            .field("login_dir", &self.login_dir)
            .field("issuer", &self.issuer)
            .finish_non_exhaustive()
    }
}

impl GatewayOAuthStore {
    /// Construct a new store rooted at owner-only `login_dir`.
    pub fn new(
        login_dir: impl Into<PathBuf>,
        issuer: OAuthIssuerConfig,
    ) -> Result<Self, GatewayContractError> {
        ensure_rustls_provider();
        let client = reqwest::Client::builder()
            .timeout(ISSUER_HTTP_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|err| unavail_err(format!("OAuth HTTP client init: {err}")))?;
        let mut refresh_locks = HashMap::new();
        for p in OAuthProvider::ALL {
            refresh_locks.insert(p, Arc::new(tokio::sync::Mutex::new(())));
        }
        Ok(Self {
            login_dir: login_dir.into(),
            issuer,
            client,
            refresh_locks,
            cache: RwLock::new(HashMap::new()),
        })
    }

    /// Login directory path owned by this store.
    #[must_use]
    pub fn login_dir(&self) -> &Path {
        &self.login_dir
    }

    /// Whether an OAuth credential file currently exists for `provider`.
    #[must_use]
    pub fn has_provider(&self, provider: OAuthProvider) -> bool {
        if self.cache.read().contains_key(&provider) {
            return true;
        }
        provider.login_file().path(&self.login_dir).exists()
    }

    /// Resolve a fresh OAuth access token for `provider`, refreshing serially
    /// under single-flight lock if expired or within `refresh_margin_ms`.
    pub async fn resolve_token(
        &self,
        provider: OAuthProvider,
    ) -> Result<ResolvedOAuthToken, GatewayContractError> {
        let now_ms = unix_now_ms();
        if let Some(cached) = self.cache.read().get(&provider).cloned()
            && cached.is_fresh(now_ms, self.issuer.refresh_margin_ms)
        {
            return Ok(cached.to_resolved(provider));
        }
        self.ensure_fresh_serialized(provider, None).await
    }

    /// Reactively refresh `provider` after upstream rejected `rejected_access_token`
    /// with HTTP `401 Unauthorized`. Concurrent callers seeing the same 401
    /// coalesce onto ONE refresh round-trip and adopt the newly committed token.
    pub async fn refresh_after_unauthorized(
        &self,
        provider: OAuthProvider,
        rejected_access_token: &str,
    ) -> Result<ResolvedOAuthToken, GatewayContractError> {
        self.ensure_fresh_serialized(provider, Some(rejected_access_token))
            .await
    }

    /// Upsert an OAuth credential via control-plane RPC or admin CLI (serialized
    /// under the provider's file lock + atomic `0600` write with revision bump).
    pub async fn upsert_credential(
        &self,
        req: &OAuthCredentialUpsertRequest,
    ) -> Result<OAuthCredentialStatus, GatewayContractError> {
        let provider = OAuthProvider::parse_str(&req.provider)
            .ok_or_else(|| invalid_err(format!("unsupported OAuth provider {:?}", req.provider)))?;
        if req.access_token.trim().is_empty() {
            return Err(invalid_err("OAuth access_token must not be empty"));
        }
        let mutex = self.provider_mutex(provider);
        let _async_guard = mutex.lock().await;
        ensure_owner_only_dir(&self.login_dir)?;
        let path = provider.login_file().path(&self.login_dir);
        let lock_path = lock_path_for(&path);
        let _flock = acquire_flock_async(lock_path).await?;

        let prev = if path.exists() {
            verify_owner_only_file(&path)?;
            std::fs::read(&path)
                .ok()
                .and_then(|b| parse_oauth_file(provider, &b).ok())
        } else {
            None
        };
        let next_rev = prev.as_ref().map_or(1, |p| p.revision.saturating_add(1));
        let now_ms = unix_now_ms();
        let rec = StoredOAuthRecord {
            revision: next_rev,
            access_token: req.access_token.clone(),
            refresh_token: req.refresh_token.clone(),
            expires_at_unix_ms: req
                .expires_at_unix_ms
                .or_else(|| jwt_exp_ms(&req.access_token)),
            refresh_expires_at_unix_ms: prev.as_ref().and_then(|p| p.refresh_expires_at_unix_ms),
            account_id: req
                .account_id
                .clone()
                .or_else(|| {
                    if provider == OAuthProvider::ChatGpt {
                        jwt_chatgpt_account_id(&req.access_token)
                    } else {
                        None
                    }
                })
                .or_else(|| prev.as_ref().and_then(|p| p.account_id.clone())),
            organization_id: req
                .organization_id
                .clone()
                .or_else(|| prev.as_ref().and_then(|p| p.organization_id.clone())),
            scopes: if req.scopes.is_empty() {
                prev.as_ref().map(|p| p.scopes.clone()).unwrap_or_default()
            } else {
                req.scopes.clone()
            },
            fedramp: req.fedramp,
            generation: prev.as_ref().map_or(1, |p| p.generation.saturating_add(1)),
            project: req
                .project
                .clone()
                .or_else(|| prev.as_ref().and_then(|p| p.project.clone())),
            claude_binding: prev.as_ref().and_then(|p| p.claude_binding.clone()),
            updated_at_unix_ms: now_ms,
        };
        let bytes = serialize_oauth_file(provider, &rec, &self.issuer)?;
        write_owner_only_atomic(&path, &bytes)?;
        let status = rec.to_status(provider);
        self.cache.write().insert(provider, rec);
        Ok(status)
    }

    /// Return safe metadata-only status for every stored OAuth provider (never
    /// exposes `access_token` or `refresh_token`).
    #[must_use]
    pub fn list_statuses(&self) -> Vec<OAuthCredentialStatus> {
        let mut out = Vec::new();
        for provider in OAuthProvider::ALL {
            let path = provider.login_file().path(&self.login_dir);
            if !path.exists() {
                continue;
            }
            if verify_owner_only_dir(&self.login_dir).is_err()
                || verify_owner_only_file(&path).is_err()
            {
                continue;
            }
            if let Ok(bytes) = std::fs::read(&path)
                && let Ok(rec) = parse_oauth_file(provider, &bytes)
            {
                out.push(rec.to_status(provider));
            }
        }
        out
    }

    fn provider_mutex(&self, provider: OAuthProvider) -> Arc<tokio::sync::Mutex<()>> {
        Arc::clone(
            self.refresh_locks
                .get(&provider)
                .expect("every OAuthProvider registered in refresh_locks"),
        )
    }

    async fn ensure_fresh_serialized(
        &self,
        provider: OAuthProvider,
        rejected_access_token: Option<&str>,
    ) -> Result<ResolvedOAuthToken, GatewayContractError> {
        let mutex = self.provider_mutex(provider);
        let _async_guard = mutex.lock().await;

        verify_owner_only_dir(&self.login_dir)?;
        let path = provider.login_file().path(&self.login_dir);
        verify_owner_only_file(&path)?;

        let lock_path = lock_path_for(&path);
        let _flock = acquire_flock_async(lock_path).await?;

        // Re-read from disk under BOTH locks so waiters adopt any rotation
        // already committed by the winner without double-spending the refresh token.
        let disk_bytes = std::fs::read(&path).map_err(|err| {
            unavail_err(format!("read OAuth login file {}: {err}", path.display()))
        })?;
        let current = parse_oauth_file(provider, &disk_bytes)?;
        let now_ms = unix_now_ms();

        if let Some(rejected) = rejected_access_token {
            if current.access_token != rejected && current.is_fresh(now_ms, 5_000) {
                let resolved = current.to_resolved(provider);
                self.cache.write().insert(provider, current);
                return Ok(resolved);
            }
        } else if current.is_fresh(now_ms, self.issuer.refresh_margin_ms) {
            let resolved = current.to_resolved(provider);
            self.cache.write().insert(provider, current);
            return Ok(resolved);
        }

        if current.refresh_token.trim().is_empty() {
            return Err(invalid_err(format!(
                "gateway OAuth login {} is expired and holds no refresh token; run `kata-gateway login`",
                provider.as_str()
            )));
        }
        if let Some(ref_exp) = current.refresh_expires_at_unix_ms
            && now_ms >= ref_exp
        {
            return Err(invalid_err(format!(
                "gateway OAuth refresh token for {} expired; run `kata-gateway login`",
                provider.as_str()
            )));
        }

        let rotated = self.perform_refresh_http(provider, &current).await?;
        let encoded = serialize_oauth_file(provider, &rotated, &self.issuer)?;
        write_owner_only_atomic(&path, &encoded)?;
        let resolved = rotated.to_resolved(provider);
        self.cache.write().insert(provider, rotated);
        Ok(resolved)
    }

    async fn perform_refresh_http(
        &self,
        provider: OAuthProvider,
        current: &StoredOAuthRecord,
    ) -> Result<StoredOAuthRecord, GatewayContractError> {
        let now_ms = unix_now_ms();
        match provider {
            OAuthProvider::Claude => {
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
                let body = serde_json::json!({
                    "grant_type": "refresh_token",
                    "refresh_token": current.refresh_token,
                    "client_id": self.issuer.claude_client_id,
                    "scope": scopes.join(" "),
                });
                let (status, text) = self
                    .post_bounded(
                        &self.issuer.claude_token_url,
                        "application/json",
                        body.to_string(),
                    )
                    .await?;
                if status != 200 {
                    return Err(unavail_err(format!(
                        "Claude OAuth refresh failed (HTTP {status}): {}",
                        truncate_err(&text)
                    )));
                }
                let parsed: serde_json::Value = serde_json::from_str(&text)
                    .map_err(|err| unavail_err(format!("decode Claude refresh JSON: {err}")))?;
                let access_token = parsed
                    .get("access_token")
                    .and_then(serde_json::Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| unavail_err("Claude refresh response missing access_token"))?
                    .to_owned();
                let refresh_token = parsed
                    .get("refresh_token")
                    .and_then(serde_json::Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .map_or_else(|| current.refresh_token.clone(), ToOwned::to_owned);
                let expires_in = parsed
                    .get("expires_in")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(3_600);
                let expires_at_unix_ms =
                    Some(now_ms.saturating_add(expires_in.saturating_mul(1_000)));
                let refresh_expires_at_unix_ms = parsed
                    .get("refresh_token_expires_in")
                    .and_then(serde_json::Value::as_u64)
                    .map(|s| now_ms.saturating_add(s.saturating_mul(1_000)))
                    .or(current.refresh_expires_at_unix_ms);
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
                if let (Some(new_acct), Some(old_acct)) =
                    (resp_account, current.account_id.as_deref())
                    && new_acct != old_acct
                {
                    return Err(unavail_err(
                        "Claude OAuth refresh returned a different account UUID; refusing",
                    ));
                }
                let resp_org = parsed
                    .pointer("/organization/uuid")
                    .and_then(serde_json::Value::as_str);
                if let (Some(new_org), Some(old_org)) =
                    (resp_org, current.organization_id.as_deref())
                    && new_org != old_org
                {
                    return Err(unavail_err(
                        "Claude OAuth refresh returned a different organization UUID; refusing",
                    ));
                }
                Ok(StoredOAuthRecord {
                    revision: current.revision.saturating_add(1),
                    access_token,
                    refresh_token,
                    expires_at_unix_ms,
                    refresh_expires_at_unix_ms,
                    account_id: resp_account
                        .map(ToOwned::to_owned)
                        .or_else(|| current.account_id.clone()),
                    organization_id: resp_org
                        .map(ToOwned::to_owned)
                        .or_else(|| current.organization_id.clone()),
                    scopes: new_scopes,
                    fedramp: false,
                    generation: current.generation.saturating_add(1),
                    project: None,
                    claude_binding: current.claude_binding.clone(),
                    updated_at_unix_ms: now_ms,
                })
            }
            OAuthProvider::ChatGpt => {
                let url = format!(
                    "{}/oauth/token",
                    self.issuer.chatgpt_issuer_url.trim_end_matches('/')
                );
                let body = serde_json::json!({
                    "client_id": self.issuer.chatgpt_client_id,
                    "grant_type": "refresh_token",
                    "refresh_token": current.refresh_token,
                });
                let (status, text) = self
                    .post_bounded(&url, "application/json", body.to_string())
                    .await?;
                if !(200..300).contains(&status) {
                    return Err(unavail_err(format!(
                        "ChatGPT OAuth refresh failed (HTTP {status}): {}",
                        truncate_err(&text)
                    )));
                }
                let parsed: serde_json::Value = serde_json::from_str(&text)
                    .map_err(|err| unavail_err(format!("decode ChatGPT refresh JSON: {err}")))?;
                let access_token = parsed
                    .get("access_token")
                    .and_then(serde_json::Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| unavail_err("ChatGPT refresh response missing access_token"))?
                    .to_owned();
                let refresh_token = parsed
                    .get("refresh_token")
                    .and_then(serde_json::Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .map_or_else(|| current.refresh_token.clone(), ToOwned::to_owned);
                let id_token = parsed.get("id_token").and_then(serde_json::Value::as_str);
                let new_account_id = id_token
                    .and_then(jwt_chatgpt_account_id)
                    .or_else(|| jwt_chatgpt_account_id(&access_token));
                if let (Some(new_acct), Some(old_acct)) =
                    (new_account_id.as_deref(), current.account_id.as_deref())
                    && !old_acct.is_empty()
                    && new_acct != old_acct
                {
                    return Err(unavail_err(
                        "ChatGPT OAuth refresh returned a different account_id; refusing",
                    ));
                }
                let expires_at_unix_ms = parsed
                    .get("expires_in")
                    .and_then(serde_json::Value::as_u64)
                    .map(|s| now_ms.saturating_add(s.saturating_mul(1_000)))
                    .or_else(|| jwt_exp_ms(&access_token));
                Ok(StoredOAuthRecord {
                    revision: current.revision.saturating_add(1),
                    access_token,
                    refresh_token,
                    expires_at_unix_ms,
                    refresh_expires_at_unix_ms: None,
                    account_id: new_account_id.or_else(|| current.account_id.clone()),
                    organization_id: None,
                    scopes: current.scopes.clone(),
                    fedramp: current.fedramp,
                    generation: current.generation.saturating_add(1),
                    project: None,
                    claude_binding: None,
                    updated_at_unix_ms: now_ms,
                })
            }
            OAuthProvider::Google => {
                let mut pairs = vec![
                    ("grant_type", "refresh_token".to_owned()),
                    ("refresh_token", current.refresh_token.clone()),
                ];
                if let Some(cid) = &self.issuer.google_client_id {
                    pairs.push(("client_id", cid.clone()));
                }
                if let Some(csec) = &self.issuer.google_client_secret {
                    pairs.push(("client_secret", csec.clone()));
                }
                let form_body = encode_form(&pairs);
                let (status, text) = self
                    .post_bounded(
                        &self.issuer.google_token_url,
                        "application/x-www-form-urlencoded",
                        form_body,
                    )
                    .await?;
                if !(200..300).contains(&status) {
                    return Err(unavail_err(format!(
                        "Google OAuth refresh failed (HTTP {status}): {}",
                        truncate_err(&text)
                    )));
                }
                let parsed: serde_json::Value = serde_json::from_str(&text)
                    .map_err(|err| unavail_err(format!("decode Google refresh JSON: {err}")))?;
                let access_token = parsed
                    .get("access_token")
                    .and_then(serde_json::Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| unavail_err("Google refresh response missing access_token"))?
                    .to_owned();
                let refresh_token = parsed
                    .get("refresh_token")
                    .and_then(serde_json::Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .map_or_else(|| current.refresh_token.clone(), ToOwned::to_owned);
                let expires_in = parsed
                    .get("expires_in")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(3_600);
                Ok(StoredOAuthRecord {
                    revision: current.revision.saturating_add(1),
                    access_token,
                    refresh_token,
                    expires_at_unix_ms: Some(
                        now_ms.saturating_add(expires_in.saturating_mul(1_000)),
                    ),
                    refresh_expires_at_unix_ms: None,
                    account_id: None,
                    organization_id: None,
                    scopes: current.scopes.clone(),
                    fedramp: false,
                    generation: current.generation.saturating_add(1),
                    project: current.project.clone(),
                    claude_binding: None,
                    updated_at_unix_ms: now_ms,
                })
            }
        }
    }

    async fn post_bounded(
        &self,
        url: &str,
        content_type: &str,
        body: String,
    ) -> Result<(u16, String), GatewayContractError> {
        let mut resp = self
            .client
            .post(url)
            .header(reqwest::header::CONTENT_TYPE, content_type)
            .body(body)
            .send()
            .await
            .map_err(|err| unavail_err(format!("OAuth issuer request to {url}: {err}")))?;
        let status = resp.status().as_u16();
        let mut buf = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|err| unavail_err(format!("read OAuth issuer response: {err}")))?
        {
            buf.extend_from_slice(&chunk);
            if buf.len() > MAX_ISSUER_RESPONSE_BYTES {
                return Err(unavail_err(format!(
                    "OAuth issuer response exceeded {MAX_ISSUER_RESPONSE_BYTES} bytes"
                )));
            }
        }
        let text = String::from_utf8(buf)
            .map_err(|err| unavail_err(format!("OAuth issuer response not UTF-8: {err}")))?;
        Ok((status, text))
    }
}

fn lock_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".lock");
    PathBuf::from(os)
}

fn truncate_err(s: &str) -> String {
    let trimmed = s.trim();
    if trimmed.chars().count() <= 200 {
        trimmed.to_owned()
    } else {
        let prefix: String = trimmed.chars().take(200).collect();
        format!("{prefix}...")
    }
}

fn encode_form(pairs: &[(&str, String)]) -> String {
    let mut out = String::new();
    for (idx, (k, v)) in pairs.iter().enumerate() {
        if idx > 0 {
            out.push('&');
        }
        out.push_str(&pct_encode(k));
        out.push('=');
        out.push_str(&pct_encode(v));
    }
    out
}

fn pct_encode(input: &str) -> String {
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

// ── Offline status, safe non-destructive import, logout, and interactive logins ──

/// Inspect every recognized login file in `login_dir` offline (zero network calls,
/// never mutates files, never returns secret tokens).
#[must_use]
pub fn inspect_login_dir(login_dir: &Path) -> Vec<GatewayLoginStatusEntry> {
    let dir_err = if login_dir.exists() {
        verify_owner_only_dir(login_dir)
            .err()
            .map(|e| e.to_string())
    } else {
        None
    };

    GatewayLoginFile::ALL
        .into_iter()
        .map(|file| {
            let path = file.path(login_dir);
            if !login_dir.exists() || !path.exists() {
                return GatewayLoginStatusEntry {
                    file,
                    path,
                    state: GatewayLoginFileState::Absent,
                };
            }
            if let Some(reason) = &dir_err {
                return GatewayLoginStatusEntry {
                    file,
                    path,
                    state: GatewayLoginFileState::Insecure(reason.clone()),
                };
            }
            if let Err(err) = verify_owner_only_file(&path) {
                return GatewayLoginStatusEntry {
                    file,
                    path,
                    state: GatewayLoginFileState::Insecure(err.to_string()),
                };
            }
            let bytes = match std::fs::read(&path) {
                Ok(b) => b,
                Err(err) => {
                    return GatewayLoginStatusEntry {
                        file,
                        path,
                        state: GatewayLoginFileState::Malformed(err.to_string()),
                    };
                }
            };
            let state = if let Some(provider) = file.oauth_provider() {
                match parse_oauth_file(provider, &bytes) {
                    Ok(rec) => GatewayLoginFileState::OAuth {
                        revision: rec.revision,
                        account_id: rec.account_id,
                        organization_id: rec.organization_id,
                        project: rec.project,
                        expires_at_unix_ms: rec.expires_at_unix_ms,
                        has_refresh_token: !rec.refresh_token.trim().is_empty(),
                    },
                    Err(err) => GatewayLoginFileState::Malformed(err.to_string()),
                }
            } else {
                match String::from_utf8(bytes) {
                    Ok(text) => {
                        let key = text
                            .strip_suffix("\r\n")
                            .or_else(|| text.strip_suffix('\n'))
                            .unwrap_or(&text);
                        match validate_api_key(key) {
                            Ok(()) => GatewayLoginFileState::ApiKey,
                            Err(err) => GatewayLoginFileState::Malformed(err.to_string()),
                        }
                    }
                    Err(_) => GatewayLoginFileState::Malformed("not UTF-8".to_owned()),
                }
            };
            GatewayLoginStatusEntry { file, path, state }
        })
        .collect()
}

/// Safely and NON-DESTRUCTIVELY copy a single login file into `dest_dir` with
/// `0700`/`0600` owner-only permissions. Validates file content BEFORE writing;
/// NEVER modifies, truncates, or deletes `src_file`.
pub fn import_login_file(
    dest_dir: &Path,
    src_file: &Path,
    explicit_kind: Option<GatewayLoginFile>,
) -> Result<GatewayLoginFile, GatewayContractError> {
    let kind = if let Some(k) = explicit_kind {
        k
    } else {
        let name = src_file
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| {
                invalid_err(format!(
                    "cannot infer login kind from {}; pass --provider",
                    src_file.display()
                ))
            })?;
        GatewayLoginFile::from_file_name(name).ok_or_else(|| {
            invalid_err(format!(
                "unrecognized login filename {name:?}; expected one of: {} (or pass --provider)",
                GatewayLoginFile::ALL
                    .iter()
                    .map(|f| f.file_name())
                    .collect::<Vec<_>>()
                    .join(", ")
            ))
        })?
    };

    let meta = std::fs::symlink_metadata(src_file).map_err(|err| {
        invalid_err(format!(
            "stat source login file {}: {err}",
            src_file.display()
        ))
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(invalid_err(format!(
            "source login file {} must be a regular non-symlink file",
            src_file.display()
        )));
    }
    let bytes = std::fs::read(src_file).map_err(|err| {
        unavail_err(format!(
            "read source login file {}: {err}",
            src_file.display()
        ))
    })?;

    // Validate before touching `dest_dir`.
    if let Some(provider) = kind.oauth_provider() {
        let _ = parse_oauth_file(provider, &bytes)?;
    } else {
        let text = String::from_utf8(bytes.clone()).map_err(|_| {
            invalid_err(format!(
                "source API key file {} is not UTF-8",
                src_file.display()
            ))
        })?;
        let trimmed = text
            .strip_suffix("\r\n")
            .or_else(|| text.strip_suffix('\n'))
            .unwrap_or(&text);
        validate_api_key(trimmed)?;
    }

    ensure_owner_only_dir(dest_dir)?;
    let dest_path = kind.path(dest_dir);
    let _lock = acquire_flock_blocking(&lock_path_for(&dest_path))?;
    write_owner_only_atomic(&dest_path, &bytes)?;
    Ok(kind)
}

/// Safely and NON-DESTRUCTIVELY copy every recognized valid login file present
/// in `src_dir` into `dest_dir` with `0700`/`0600` permissions.
pub fn import_login_dir(
    dest_dir: &Path,
    src_dir: &Path,
) -> Result<Vec<GatewayLoginFile>, GatewayContractError> {
    if !src_dir.is_dir() {
        return Err(invalid_err(format!(
            "source login directory {} does not exist or is not a directory",
            src_dir.display()
        )));
    }
    let mut imported = Vec::new();
    for file in GatewayLoginFile::ALL {
        let candidate = file.path(src_dir);
        if candidate.exists() {
            import_login_file(dest_dir, &candidate, Some(file))?;
            imported.push(file);
        }
    }
    if imported.is_empty() {
        return Err(invalid_err(format!(
            "no recognized kata login files found in {}",
            src_dir.display()
        )));
    }
    Ok(imported)
}

/// Remove stored login files for `provider` (`"openai"`, `"anthropic"`, `"google"`)
/// from `login_dir`.
pub fn logout_provider(
    login_dir: &Path,
    provider: &str,
) -> Result<Vec<PathBuf>, GatewayContractError> {
    let files: &[GatewayLoginFile] = match provider.trim().to_ascii_lowercase().as_str() {
        "openai" | "chatgpt" => &[
            GatewayLoginFile::OpenAiChatGpt,
            GatewayLoginFile::OpenAiApiKey,
        ],
        "anthropic" | "claude" => &[
            GatewayLoginFile::AnthropicClaude,
            GatewayLoginFile::AnthropicApiKey,
        ],
        "google" | "antigravity" | "gemini" => &[
            GatewayLoginFile::GoogleAntigravity,
            GatewayLoginFile::GoogleApiKey,
        ],
        other => {
            return Err(invalid_err(format!(
                "unknown provider {other:?}; expected openai, anthropic, or google"
            )));
        }
    };
    let mut removed = Vec::new();
    for file in files {
        let path = file.path(login_dir);
        for candidate in [path.clone(), lock_path_for(&path)] {
            match std::fs::remove_file(&candidate) {
                Ok(()) => removed.push(candidate),
                Err(err) if err.kind() == ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(unavail_err(format!(
                        "remove {}: {err}",
                        candidate.display()
                    )));
                }
            }
        }
    }
    Ok(removed)
}

/// Run the ChatGPT device-code login flow directly on the gateway host (ADR 0003 §5
/// decision 8) and commit the resulting login atomically (`0600`) into `login_dir`.
pub async fn login_chatgpt_device_code<F>(
    login_dir: &Path,
    issuer: &OAuthIssuerConfig,
    on_code: impl FnOnce(&DeviceCodePrompt),
    interrupted: F,
) -> Result<String, GatewayContractError>
where
    F: Future<Output = ()>,
{
    ensure_rustls_provider();
    ensure_owner_only_dir(login_dir)?;
    let client = reqwest::Client::builder()
        .timeout(ISSUER_HTTP_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|err| unavail_err(format!("device-code HTTP client: {err}")))?;
    let base = issuer.chatgpt_issuer_url.trim_end_matches('/');

    // 1. Request device user code.
    let code_resp = client
        .post(format!("{base}/api/accounts/deviceauth/usercode"))
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(serde_json::json!({ "client_id": issuer.chatgpt_client_id }).to_string())
        .send()
        .await
        .map_err(|err| unavail_err(format!("device-code request: {err}")))?;
    let code_status = code_resp.status().as_u16();
    let code_body = code_resp
        .text()
        .await
        .map_err(|err| unavail_err(format!("read device-code response: {err}")))?;
    if code_status == 404 {
        return Err(invalid_err(
            "device_code_not_enabled: issuer returned HTTP 404 for deviceauth/usercode",
        ));
    }
    if !(200..300).contains(&code_status) {
        return Err(unavail_err(format!(
            "device-code request failed (HTTP {code_status}): {}",
            truncate_err(&code_body)
        )));
    }
    let code_json: serde_json::Value = serde_json::from_str(&code_body)
        .map_err(|err| unavail_err(format!("decode device-code JSON: {err}")))?;
    let device_auth_id = code_json
        .get("device_auth_id")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| unavail_err("device-code response missing device_auth_id"))?
        .to_owned();
    let user_code = code_json
        .get("user_code")
        .or_else(|| code_json.get("usercode"))
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| unavail_err("device-code response missing user_code"))?
        .to_owned();
    let interval_secs = code_json
        .get("interval")
        .and_then(|v| {
            v.as_u64()
                .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
        })
        .unwrap_or(5)
        .max(1);
    let expires_at_unix_ms = unix_now_ms().saturating_add(15 * 60 * 1_000);
    let verification_url = format!("{base}/codex/device");

    on_code(&DeviceCodePrompt {
        verification_url,
        user_code: user_code.clone(),
        expires_at_unix_ms,
    });

    // 2. Poll until approved, expired, or interrupted.
    let poll_fut = async {
        loop {
            if unix_now_ms() >= expires_at_unix_ms {
                return Err(invalid_err(
                    "device_code_expired: code was not approved before expiry",
                ));
            }
            tokio::time::sleep(Duration::from_secs(interval_secs)).await;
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
                .map_err(|err| unavail_err(format!("device-code poll: {err}")))?;
            let status = poll_resp.status().as_u16();
            if status == 403 || status == 404 {
                continue;
            }
            let text = poll_resp
                .text()
                .await
                .map_err(|err| unavail_err(format!("read device-code poll body: {err}")))?;
            if !(200..300).contains(&status) {
                return Err(unavail_err(format!(
                    "device-code poll failed (HTTP {status}): {}",
                    truncate_err(&text)
                )));
            }
            let val: serde_json::Value = serde_json::from_str(&text)
                .map_err(|err| unavail_err(format!("decode device-code approval: {err}")))?;
            let authorization_code = val
                .get("authorization_code")
                .and_then(serde_json::Value::as_str)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| unavail_err("device-code approval missing authorization_code"))?
                .to_owned();
            let code_verifier = val
                .get("code_verifier")
                .and_then(serde_json::Value::as_str)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| unavail_err("device-code approval missing code_verifier"))?
                .to_owned();
            return Ok((authorization_code, code_verifier));
        }
    };

    let (authorization_code, code_verifier) = tokio::select! {
        res = poll_fut => res?,
        () = interrupted => {
            return Err(invalid_err("device_code_interrupted: cancelled before approval"));
        }
    };

    // 3. Exchange authorization_code for access + refresh tokens.
    let form_body = encode_form(&[
        ("grant_type", "authorization_code".to_owned()),
        ("code", authorization_code),
        ("redirect_uri", format!("{base}/deviceauth/callback")),
        ("client_id", issuer.chatgpt_client_id.clone()),
        ("code_verifier", code_verifier),
    ]);
    let ex_resp = client
        .post(format!("{base}/oauth/token"))
        .header(
            reqwest::header::CONTENT_TYPE,
            "application/x-www-form-urlencoded",
        )
        .body(form_body)
        .send()
        .await
        .map_err(|err| unavail_err(format!("device-code token exchange: {err}")))?;
    let ex_status = ex_resp.status().as_u16();
    let ex_text = ex_resp
        .text()
        .await
        .map_err(|err| unavail_err(format!("read device-code token exchange body: {err}")))?;
    if !(200..300).contains(&ex_status) {
        return Err(unavail_err(format!(
            "device-code token exchange failed (HTTP {ex_status}): {}",
            truncate_err(&ex_text)
        )));
    }
    let tokens: serde_json::Value = serde_json::from_str(&ex_text)
        .map_err(|err| unavail_err(format!("decode device-code tokens: {err}")))?;
    let access_token = tokens
        .get("access_token")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| unavail_err("token exchange missing access_token"))?
        .to_owned();
    let refresh_token = tokens
        .get("refresh_token")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| unavail_err("token exchange missing refresh_token"))?
        .to_owned();
    let account_id = tokens
        .get("id_token")
        .and_then(serde_json::Value::as_str)
        .and_then(jwt_chatgpt_account_id)
        .or_else(|| jwt_chatgpt_account_id(&access_token))
        .unwrap_or_else(|| "chatgpt-account".to_owned());
    let now_ms = unix_now_ms();
    let expires_at_unix_ms = tokens
        .get("expires_in")
        .and_then(serde_json::Value::as_u64)
        .map(|s| now_ms.saturating_add(s.saturating_mul(1_000)))
        .or_else(|| jwt_exp_ms(&access_token));

    let store = GatewayOAuthStore::new(login_dir, issuer.clone())?;
    store
        .upsert_credential(&OAuthCredentialUpsertRequest {
            provider: OAuthProvider::ChatGpt.as_str().to_owned(),
            access_token,
            refresh_token,
            expires_at_unix_ms,
            account_id: Some(account_id.clone()),
            organization_id: None,
            scopes: Vec::new(),
            fedramp: false,
            project: None,
        })
        .await?;
    Ok(account_id)
}

/// Run the Claude subscription PKCE manual code-paste OAuth login directly on
/// the gateway host (works over SSH/headless without browser callbacks) and
/// store atomically (`0600`) in `login_dir/anthropic-claude.json`.
pub async fn login_claude_manual<F>(
    login_dir: &Path,
    issuer: &OAuthIssuerConfig,
    on_authorization_url: impl FnOnce(&str),
    read_callback: F,
) -> Result<(String, String), GatewayContractError>
where
    F: Future<Output = Result<String, String>>,
{
    ensure_rustls_provider();
    ensure_owner_only_dir(login_dir)?;
    let mut verifier_bytes = [0u8; 32];
    let mut state_bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut verifier_bytes);
    rand::rngs::OsRng.fill_bytes(&mut state_bytes);
    let verifier = URL_SAFE_NO_PAD.encode(verifier_bytes);
    let state = URL_SAFE_NO_PAD.encode(state_bytes);
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let scopes_joined = DEFAULT_CLAUDE_SCOPES.join(" ");

    let auth_url = format!(
        "{}?code=true&client_id={}&response_type=code&redirect_uri={}&scope={}&code_challenge={}&code_challenge_method=S256&state={}",
        issuer.claude_authorize_url,
        pct_encode(&issuer.claude_client_id),
        pct_encode(&issuer.claude_manual_redirect_uri),
        pct_encode(&scopes_joined),
        pct_encode(&challenge),
        pct_encode(&state),
    );
    on_authorization_url(&auth_url);

    let pasted = read_callback
        .await
        .map_err(|err| invalid_err(format!("read Claude OAuth callback: {err}")))?;
    let trimmed = pasted.trim();
    let code = if let Some((c, s)) = trimmed.split_once('#') {
        if s != state {
            return Err(invalid_err("Claude OAuth state mismatch"));
        }
        c.to_owned()
    } else if let Ok(url) = reqwest::Url::parse(trimmed) {
        let mut found_code = None;
        let mut found_state = None;
        for (k, v) in url.query_pairs() {
            if k == "code" {
                found_code = Some(v.into_owned());
            } else if k == "state" {
                found_state = Some(v.into_owned());
            }
        }
        if found_state.as_deref() != Some(state.as_str()) {
            return Err(invalid_err("Claude OAuth callback state mismatch"));
        }
        found_code.ok_or_else(|| invalid_err("Claude OAuth callback missing code parameter"))?
    } else {
        return Err(invalid_err(
            "expected `code#state` or full Claude OAuth callback URL",
        ));
    };

    let client = reqwest::Client::builder()
        .timeout(ISSUER_HTTP_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|err| unavail_err(format!("Claude OAuth HTTP client: {err}")))?;
    let body = serde_json::json!({
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": issuer.claude_manual_redirect_uri,
        "client_id": issuer.claude_client_id,
        "code_verifier": verifier,
        "state": state,
    });
    let resp = client
        .post(&issuer.claude_token_url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(body.to_string())
        .send()
        .await
        .map_err(|err| unavail_err(format!("Claude OAuth token exchange: {err}")))?;
    let status = resp.status().as_u16();
    let text = resp
        .text()
        .await
        .map_err(|err| unavail_err(format!("read Claude token exchange body: {err}")))?;
    if status != 200 {
        return Err(unavail_err(format!(
            "Claude OAuth exchange failed (HTTP {status}): {}",
            truncate_err(&text)
        )));
    }
    let parsed: serde_json::Value = serde_json::from_str(&text)
        .map_err(|err| unavail_err(format!("decode Claude token exchange JSON: {err}")))?;
    let access_token = parsed
        .get("access_token")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| unavail_err("Claude token exchange missing access_token"))?
        .to_owned();
    let refresh_token = parsed
        .get("refresh_token")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| unavail_err("Claude token exchange missing refresh_token"))?
        .to_owned();
    let expires_in = parsed
        .get("expires_in")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(3_600);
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

    // Fetch profile identity if omitted from token response.
    if account_id.is_none() || organization_id.is_none() {
        let prof = client
            .get(&issuer.claude_profile_url)
            .header(
                reqwest::header::AUTHORIZATION,
                format!("Bearer {access_token}"),
            )
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .send()
            .await
            .map_err(|err| unavail_err(format!("Claude OAuth profile fetch: {err}")))?;
        if prof.status().is_success()
            && let Ok(prof_text) = prof.text().await
            && let Ok(prof_json) = serde_json::from_str::<serde_json::Value>(&prof_text)
        {
            if account_id.is_none() {
                account_id = prof_json
                    .pointer("/account/uuid")
                    .and_then(serde_json::Value::as_str)
                    .map(ToOwned::to_owned);
            }
            if organization_id.is_none() {
                organization_id = prof_json
                    .pointer("/organization/uuid")
                    .and_then(serde_json::Value::as_str)
                    .map(ToOwned::to_owned);
            }
        }
    }

    let acct = account_id.unwrap_or_else(|| "claude-account".to_owned());
    let org = organization_id.unwrap_or_else(|| "claude-org".to_owned());
    let now_ms = unix_now_ms();
    let store = GatewayOAuthStore::new(login_dir, issuer.clone())?;
    store
        .upsert_credential(&OAuthCredentialUpsertRequest {
            provider: OAuthProvider::Claude.as_str().to_owned(),
            access_token,
            refresh_token,
            expires_at_unix_ms: Some(now_ms.saturating_add(expires_in.saturating_mul(1_000))),
            account_id: Some(acct.clone()),
            organization_id: Some(org.clone()),
            scopes,
            fedramp: false,
            project: None,
        })
        .await?;
    Ok((acct, org))
}

/// Merge `CLAUDE_OAUTH_BETA` (`oauth-2025-04-20`) into an optional existing
/// `anthropic-beta` header value without duplicating tokens.
#[must_use]
pub fn merge_claude_oauth_beta_header(existing: Option<&str>) -> String {
    match existing.map(str::trim).filter(|s| !s.is_empty()) {
        None => CLAUDE_OAUTH_BETA.to_owned(),
        Some(raw) => {
            let has_oauth = raw
                .split(',')
                .any(|part| part.trim().eq_ignore_ascii_case(CLAUDE_OAUTH_BETA));
            if has_oauth {
                raw.to_owned()
            } else {
                format!("{raw},{CLAUDE_OAUTH_BETA}")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncate_err_handles_multibyte_utf8_boundaries() {
        let accented = "é".repeat(150); // 300 bytes, 150 chars
        assert_eq!(truncate_err(&accented), accented);

        let emojis = "🚀".repeat(250); // 1000 bytes, 250 chars
        let truncated = truncate_err(&emojis);
        assert!(truncated.ends_with("..."));
        assert_eq!(truncated.chars().count(), 203);
    }
}
