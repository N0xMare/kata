//! Pure-Rust owner-only OAuth & API-key login store plus worker auth/relay
//! types for kata (ADR 0003 Stage S4).
//!
//! This crate intentionally links ZERO `nanocode-*`, `djs-*`,
//! `kata-agent-nanocode`, or `kata-code-mode-host` dependencies.
//!
//! # The files
//!
//! Every file lives in ONE directory, [`logins_dir`] under the effective
//! owner's home (`~/.config/kata/logins/`). The directory must be a real
//! non-symlink directory (`0700`, owned by the effective uid); each file must
//! be a regular non-symlink file with a single hard link (`0600`, owned by the
//! effective uid). A path failing either check is refused fail-closed, never
//! silently repaired.
//!
//! | [`LoginFile`] | written by | content |
//! |---|---|---|
//! | `openai-chatgpt.json` (+ `.lock`) | `kata-worker login openai` | `{"revision": n, "state": "<json>"}` |
//! | `openai-api-key` | `kata-worker login openai --api-key` | one line |
//! | `anthropic-claude.json` (+ `.lock`) | `kata-worker login anthropic` | `{"revision": n, "state": "<json>"}` |
//! | `anthropic-api-key` | `kata-worker login anthropic --api-key` | one line |
//! | `google-antigravity.json` (+ `.lock`) | `kata-worker login google` | flat OAuth JSON |
//! | `google-ai-plan.json` (+ `.lock`) | `kata-worker login google --ai-plan` | flat OAuth + ES256 DPoP JSON |
//! | `google-api-key` | `kata-worker login google --api-key` | one line |

#![forbid(unsafe_code)]

pub mod auth;
mod chatgpt;
mod check;
mod claude;
pub mod dpop;
mod fs_guard;
mod google;

use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use kata_types::agent::{AdapterKind, AgentProviderConfig};
use kata_types::metering::CredentialMode;

pub use auth::{
    ChatGptRefreshHandle, ClaudeRefreshHandle, GatewayAuthConfig, GatewayRefillOutcome,
    GoogleAiPlanRefreshHandle, GoogleAntigravityRefreshHandle, ResolvedHttpAuth,
    SliceRefillRequester, WorkerAuth, is_sendable_api_key, merge_claude_oauth_beta_header,
};
pub use chatgpt::{ChatGptTokenSnapshot, login_openai_chatgpt, login_openai_device_code};
pub use check::{CheckHosts, LoginCheck, check_all, check_login};
pub use claude::{
    ClaudeTokenSnapshot, login_anthropic_claude_browser, login_anthropic_claude_manual,
};
pub use fs_guard::{check_login_file, check_logins_dir, ensure_logins_dir};
pub use google::{
    ENV_GOOGLE_AI_PLAN_CLIENT_ID, ENV_GOOGLE_AI_PLAN_CLIENT_SECRET, ENV_GOOGLE_OAUTH_CLIENT_ID,
    ENV_GOOGLE_OAUTH_CLIENT_SECRET, GoogleAiPlanClient, GoogleAiPlanTokenSnapshot,
    GoogleAntigravityTokenSnapshot, login_google_ai_plan_browser, login_google_ai_plan_manual,
    login_google_antigravity,
};

use chatgpt::{inspect_chatgpt_state, resolve_chatgpt_token};
use claude::{ClaudeEndpoints, inspect_claude_state, resolve_claude_token};
use fs_guard::{
    acquire_flock_if_exists, check_file, lock_path_for, on_own_runtime, read_api_key,
    sweep_crashed_copies, validate_api_key, write_owner_only,
};
use google::{
    GoogleAiPlanEndpoints, GoogleAntigravityConfig, inspect_google_ai_plan_state,
    inspect_google_antigravity_state, resolve_google_ai_plan_token,
    resolve_google_antigravity_token,
};

/// The logins directory, relative to the effective owner's home.
pub const LOGINS_DIR: &str = ".config/kata/logins";

/// Maximum duration a refresh or commit waits for another holder's `flock`
/// before refusing.
pub const LOCK_WAIT: Duration = Duration::from_secs(60);

/// Timeout for one HTTP round trip to an OAuth issuer or verification endpoint.
pub const ISSUER_TIMEOUT: Duration = Duration::from_secs(30);

/// Default ChatGPT / OpenAI OAuth issuer base URL.
pub const DEFAULT_CHATGPT_ISSUER_URL: &str = "https://auth.openai.com";

/// Default ChatGPT / Codex public OAuth client ID.
pub const DEFAULT_CHATGPT_CLIENT_ID: &str = "app_EMoamEEZ73f0CkXaXp7hrann";

/// Default Claude OAuth authorization URL.
pub const DEFAULT_CLAUDE_AUTHORIZE_URL: &str = "https://claude.com/cai/oauth/authorize";

/// Default Claude OAuth token URL.
pub const DEFAULT_CLAUDE_TOKEN_URL: &str = "https://platform.claude.com/v1/oauth/token";

/// Default Claude OAuth profile URL.
pub const DEFAULT_CLAUDE_PROFILE_URL: &str = "https://api.anthropic.com/api/oauth/profile";

/// Default Claude manual redirect URI.
pub const DEFAULT_CLAUDE_MANUAL_REDIRECT_URI: &str =
    "https://platform.claude.com/oauth/code/callback";

/// Default Claude public PKCE client ID.
pub const DEFAULT_CLAUDE_CLIENT_ID: &str = "9d1c250a-e61b-44d9-88ed-5944d1962f5e";

/// Required `anthropic-beta` token for Claude subscription OAuth requests.
pub const CLAUDE_OAUTH_BETA: &str = "oauth-2025-04-20";

/// Required `anthropic-version` header for direct Anthropic API requests.
pub const ANTHROPIC_VERSION: &str = "2023-06-01";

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

/// Default Google OAuth token endpoint.
pub const DEFAULT_GOOGLE_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";

/// Redirect URI for Google Antigravity OAuth login.
pub const GOOGLE_ANTIGRAVITY_REDIRECT_URI: &str = "https://antigravity.google/oauth-callback";

/// Loopback callback path for Google AI Plan OAuth login.
pub const GOOGLE_AI_PLAN_CALLBACK_PATH: &str = "/oauth2callback";

/// The logins directory under `owner_home`.
#[must_use]
pub fn logins_dir(owner_home: &Path) -> PathBuf {
    owner_home.join(LOGINS_DIR)
}

/// A provider kata holds a login for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LoginProvider {
    /// OpenAI: a ChatGPT login or an API key.
    Openai,
    /// Anthropic: a Claude subscription login or an API key.
    Anthropic,
    /// Google: an Antigravity subscription, Google AI Plan, or Gemini/Vertex API key.
    Google,
}

impl LoginProvider {
    /// The provider's spelling on the `kata-worker login` / `logout` command line.
    #[must_use]
    pub const fn as_label(self) -> &'static str {
        match self {
            Self::Openai => "openai",
            Self::Anthropic => "anthropic",
            Self::Google => "google",
        }
    }

    /// The provider a harness kind's model calls go to.
    #[must_use]
    pub const fn of_kind(kind: AdapterKind) -> Self {
        match kind {
            AdapterKind::NanocodeOpenai => Self::Openai,
            AdapterKind::NanocodeAnthropic => Self::Anthropic,
            AdapterKind::NanocodeAntigravity => Self::Google,
        }
    }

    /// The default file a credential of `mode` for this provider is stored in.
    #[must_use]
    pub const fn file(self, mode: CredentialMode) -> Option<LoginFile> {
        match (self, mode) {
            (Self::Openai, CredentialMode::Subscription) => Some(LoginFile::OpenAiChatGpt),
            (Self::Openai, CredentialMode::ApiKey) => Some(LoginFile::OpenAiApiKey),
            (Self::Anthropic, CredentialMode::Subscription) => Some(LoginFile::AnthropicClaude),
            (Self::Anthropic, CredentialMode::ApiKey) => Some(LoginFile::AnthropicApiKey),
            (Self::Google, CredentialMode::Subscription) => Some(LoginFile::GoogleAntigravity),
            (Self::Google, CredentialMode::ApiKey) => Some(LoginFile::GoogleApiKey),
        }
    }

    /// The file a credential of `mode` for this provider and optional upstream
    /// `provider` routing config is stored in (selects `GoogleAiPlan` when
    /// `provider` is `AgentProviderConfig::GoogleAiPlan`).
    #[must_use]
    pub const fn file_for_provider(
        self,
        mode: CredentialMode,
        provider: Option<&AgentProviderConfig>,
    ) -> Option<LoginFile> {
        match (self, mode, provider) {
            (
                Self::Google,
                CredentialMode::Subscription,
                Some(AgentProviderConfig::GoogleAiPlan { .. }),
            ) => Some(LoginFile::GoogleAiPlan),
            _ => self.file(mode),
        }
    }

    /// Every file this provider can have.
    #[must_use]
    pub fn files(self) -> Vec<LoginFile> {
        LoginFile::ALL
            .into_iter()
            .filter(|file| file.provider() == self)
            .collect()
    }
}

/// One of kata's login files.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LoginFile {
    /// The ChatGPT login's store.
    OpenAiChatGpt,
    /// An OpenAI API key.
    OpenAiApiKey,
    /// The Claude subscription login's store.
    AnthropicClaude,
    /// An Anthropic API key.
    AnthropicApiKey,
    /// The Google Antigravity subscription login's store.
    GoogleAntigravity,
    /// The Google AI Plan login's store.
    GoogleAiPlan,
    /// A Google Gemini / Vertex Express API key.
    GoogleApiKey,
}

impl LoginFile {
    /// Every login file kata knows.
    pub const ALL: [Self; 7] = [
        Self::OpenAiChatGpt,
        Self::OpenAiApiKey,
        Self::AnthropicClaude,
        Self::AnthropicApiKey,
        Self::GoogleAntigravity,
        Self::GoogleAiPlan,
        Self::GoogleApiKey,
    ];

    /// The file's name inside the logins directory.
    #[must_use]
    pub const fn file_name(self) -> &'static str {
        match self {
            Self::OpenAiChatGpt => "openai-chatgpt.json",
            Self::OpenAiApiKey => "openai-api-key",
            Self::AnthropicClaude => "anthropic-claude.json",
            Self::AnthropicApiKey => "anthropic-api-key",
            Self::GoogleAntigravity => "google-antigravity.json",
            Self::GoogleAiPlan => "google-ai-plan.json",
            Self::GoogleApiKey => "google-api-key",
        }
    }

    /// The command that writes this file.
    #[must_use]
    pub const fn login_command(self) -> &'static str {
        match self {
            Self::OpenAiChatGpt => "kata-worker login openai",
            Self::OpenAiApiKey => "kata-worker login openai --api-key",
            Self::AnthropicClaude => "kata-worker login anthropic",
            Self::AnthropicApiKey => "kata-worker login anthropic --api-key",
            Self::GoogleAntigravity => "kata-worker login google",
            Self::GoogleAiPlan => "kata-worker login google --ai-plan",
            Self::GoogleApiKey => "kata-worker login google --api-key",
        }
    }

    /// The credential mode this file holds.
    #[must_use]
    pub const fn mode(self) -> CredentialMode {
        match self {
            Self::OpenAiChatGpt
            | Self::AnthropicClaude
            | Self::GoogleAntigravity
            | Self::GoogleAiPlan => CredentialMode::Subscription,
            Self::OpenAiApiKey | Self::AnthropicApiKey | Self::GoogleApiKey => {
                CredentialMode::ApiKey
            }
        }
    }

    /// The provider this file is a login for.
    #[must_use]
    pub const fn provider(self) -> LoginProvider {
        match self {
            Self::OpenAiChatGpt | Self::OpenAiApiKey => LoginProvider::Openai,
            Self::AnthropicClaude | Self::AnthropicApiKey => LoginProvider::Anthropic,
            Self::GoogleAntigravity | Self::GoogleAiPlan | Self::GoogleApiKey => {
                LoginProvider::Google
            }
        }
    }

    /// The file's path in `logins_dir`.
    #[must_use]
    pub fn path(self, logins_dir: &Path) -> PathBuf {
        logins_dir.join(self.file_name())
    }
}

/// Why kata's own login could not be used. Every arm refuses: there is no
/// fallback credential, and no other tool's login is read in its place.
#[derive(Debug)]
pub enum KataLoginError {
    /// The kind's provider has no kata login of this mode in this build.
    ModeUnavailable {
        /// The provider.
        provider: LoginProvider,
        /// The declared mode.
        mode: CredentialMode,
    },
    /// The logins directory or the login file does not exist.
    Absent {
        /// The file that was looked for.
        file: LoginFile,
        /// The missing path.
        path: PathBuf,
    },
    /// The directory or the file fails the owner-only check.
    Insecure {
        /// The path that failed.
        path: PathBuf,
        /// What failed.
        reason: String,
    },
    /// The file could not be read or written.
    Io {
        /// The path.
        path: PathBuf,
        /// The I/O error.
        source: std::io::Error,
    },
    /// The file's content is not what kata wrote.
    Malformed {
        /// The path.
        path: PathBuf,
        /// What is wrong with it.
        detail: String,
    },
    /// An API key `kata-worker login --api-key` will not store.
    KeyRefused {
        /// The file it was for.
        file: LoginFile,
        /// Why it is refused.
        detail: String,
    },
    /// The OAuth store holds no completed login.
    NotSignedIn {
        /// The store's path.
        path: PathBuf,
    },
    /// The access token is expired and kata's refresh did not renew it.
    Expired {
        /// The store's path.
        path: PathBuf,
    },
    /// Another holder kept the store's `flock` past `wait`.
    LockTimeout {
        /// The store's path.
        path: PathBuf,
        /// The elapsed wait budget.
        wait: Duration,
    },
    /// Token refresh failed (transport or issuer error).
    Refresh {
        /// The store's path.
        path: PathBuf,
        /// Detail of the failure.
        detail: String,
    },
    /// The ChatGPT browser login did not complete.
    Login(String),
    /// The Claude subscription login did not complete.
    ClaudeLogin(String),
    /// The Google subscription or AI Plan login / refresh did not complete.
    GoogleLogin {
        /// The store's path (or empty when before any file write).
        path: PathBuf,
        /// The login file kind.
        file: LoginFile,
        /// Detail of the failure.
        detail: String,
    },
    /// The device-code login did not complete; nothing was stored.
    DeviceLogin(DeviceLoginFailure),
}

impl KataLoginError {
    /// The refusal name the worker's credential lift answers this error under.
    #[must_use]
    pub const fn refusal(&self) -> &'static str {
        match self {
            Self::Expired { .. } => "credential_expired",
            Self::ModeUnavailable { .. }
            | Self::Absent { .. }
            | Self::Insecure { .. }
            | Self::Io { .. }
            | Self::Malformed { .. }
            | Self::KeyRefused { .. }
            | Self::NotSignedIn { .. }
            | Self::LockTimeout { .. }
            | Self::Refresh { .. }
            | Self::Login(_)
            | Self::ClaudeLogin(_)
            | Self::GoogleLogin { .. }
            | Self::DeviceLogin(_) => "credential_unavailable",
        }
    }
}

impl std::fmt::Display for KataLoginError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ModeUnavailable { provider, mode } => write!(
                formatter,
                "kata holds no `{}` login for {}; this build logs {} in with `kata-worker login {} \
                 --api-key` only",
                mode.as_label(),
                provider.as_label(),
                provider.as_label(),
                provider.as_label()
            ),
            Self::Absent { file, path } => write!(
                formatter,
                "kata's login file {} does not exist; run `{}`",
                path.display(),
                file.login_command()
            ),
            Self::Insecure { path, reason } => write!(
                formatter,
                "kata's login path {} is refused: {reason}",
                path.display()
            ),
            Self::Io { path, source } => {
                write!(formatter, "kata's login file {}: {source}", path.display())
            }
            Self::Malformed { path, detail } => write!(
                formatter,
                "kata's login file {} is not a login kata wrote ({detail}); run the login again",
                path.display()
            ),
            Self::KeyRefused { file, detail } => write!(
                formatter,
                "`{}` stores no such key ({detail}); nothing was written",
                file.login_command()
            ),
            Self::NotSignedIn { path } => write!(
                formatter,
                "kata's OAuth login at {} holds no completed login; run the login command again",
                path.display()
            ),
            Self::Expired { path } => write!(
                formatter,
                "kata's OAuth login at {} is expired and its refresh did not renew it; run the \
                 login command again",
                path.display()
            ),
            Self::LockTimeout { path, wait } => write!(
                formatter,
                "locking {}: another holder kept the login's lock past {wait:?}",
                path.display()
            ),
            Self::Refresh { path, detail } => write!(
                formatter,
                "kata's login at {} could not be refreshed ({detail})",
                path.display()
            ),
            Self::Login(detail) => {
                write!(formatter, "the ChatGPT login did not complete: {detail}")
            }
            Self::ClaudeLogin(detail) => write!(
                formatter,
                "the Claude subscription login did not complete: {detail}"
            ),
            Self::GoogleLogin { path, file, detail } => {
                if path.as_os_str().is_empty() {
                    write!(
                        formatter,
                        "the Google login failed ({detail}); run `{}`",
                        file.login_command()
                    )
                } else {
                    write!(
                        formatter,
                        "kata's Google login at {} cannot be used ({detail}); run `{}`",
                        path.display(),
                        file.login_command()
                    )
                }
            }
            Self::DeviceLogin(failure) => write!(
                formatter,
                "the ChatGPT device-code login did not complete, and nothing was stored: \
                 {failure}"
            ),
        }
    }
}

impl std::error::Error for KataLoginError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// The account a ChatGPT login is for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChatGptAccount {
    /// The ChatGPT account id.
    pub account_id: String,
}

/// The account a Claude subscription login is for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaudeAccount {
    /// The Anthropic account UUID.
    pub account_id: String,
    /// The Anthropic organization UUID.
    pub organization_id: String,
}

/// The Antigravity project discovered during `kata-worker login google`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GoogleAntigravityAccount {
    /// The Antigravity project identifier (may be empty if not required).
    pub project: String,
}

/// The Google AI Plan client recorded during `kata-worker login google --ai-plan`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GoogleAiPlanAccount {
    /// The OAuth Desktop app client ID approved for Google AI Plan.
    pub client_id: String,
}

/// What the operator enters where to complete a ChatGPT device-code login.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceCode {
    /// The page the operator opens, on any device.
    pub verification_url: String,
    /// The one-time code the operator types there.
    pub user_code: String,
    /// When the issuer stops accepting the code, Unix milliseconds.
    pub expires_at_ms: i64,
}

/// One of the device login's issuer requests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceStep {
    /// `POST /api/accounts/deviceauth/usercode`: the code is issued.
    UserCode,
    /// `POST /api/accounts/deviceauth/token`: the poll for the operator's approval.
    TokenPoll,
    /// `POST /oauth/token`: the approval's authorization code is exchanged for tokens.
    CodeExchange,
}

impl DeviceStep {
    /// The step's name in a refusal.
    #[must_use]
    pub const fn as_label(self) -> &'static str {
        match self {
            Self::UserCode => "the device-code request",
            Self::TokenPoll => "the approval poll",
            Self::CodeExchange => "the token exchange",
        }
    }

    pub(crate) const fn refusal(self, status: u16) -> Option<DeviceLoginFailure> {
        match (self, status) {
            (_, 200..=299) | (Self::TokenPoll, 403 | 404) => None,
            (Self::UserCode, 404) => Some(DeviceLoginFailure::NotEnabled),
            (step, status) => Some(DeviceLoginFailure::Refused { step, status }),
        }
    }
}

/// Why a device-code login stored nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeviceLoginFailure {
    /// The issuer answered the code request `404`: it offers no device-code login.
    NotEnabled,
    /// The issuer answered a step with an error status.
    Refused {
        /// The step.
        step: DeviceStep,
        /// The HTTP status.
        status: u16,
    },
    /// The code expired before the operator approved it.
    Expired,
    /// The operator interrupted the wait.
    Interrupted,
    /// Transport or protocol decode failure.
    Protocol(String),
}

impl std::fmt::Display for DeviceLoginFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotEnabled => write!(
                formatter,
                "device_code_not_enabled: the issuer answered HTTP 404 to {}, which codex \
                 reports as \"device code login is not enabled for this Codex server. Use the \
                 browser login or verify the server URL.\"; log in with `kata-worker login openai \
                 --browser` instead",
                DeviceStep::UserCode.as_label()
            ),
            Self::Refused { step, status } => write!(
                formatter,
                "device_code_refused: the issuer answered HTTP {status} to {}",
                step.as_label()
            ),
            Self::Expired => write!(
                formatter,
                "device_code_expired: the code was not approved before it expired"
            ),
            Self::Interrupted => write!(
                formatter,
                "device_code_interrupted: the wait was interrupted"
            ),
            Self::Protocol(detail) => write!(formatter, "device_code_failed: {detail}"),
        }
    }
}

/// The token issuer a ChatGPT login refreshes against: `https://auth.openai.com`
/// in production, or, under `test-support` only, a mock on loopback.
#[derive(Clone, Debug, Default)]
pub struct Issuer {
    #[cfg(feature = "test-support")]
    local: Option<Arc<str>>,
}

impl Issuer {
    /// A mock issuer at `http://127.0.0.1:<port>`.
    #[cfg(feature = "test-support")]
    #[must_use]
    pub fn local_for_test(url: &str) -> Self {
        Self {
            local: Some(Arc::from(url.trim_end_matches('/'))),
        }
    }

    /// Base URL of this issuer.
    #[must_use]
    pub fn base_url(&self) -> &str {
        #[cfg(feature = "test-support")]
        if let Some(url) = &self.local {
            return url;
        }
        DEFAULT_CHATGPT_ISSUER_URL
    }
}

/// A loaded worker credential and the secret values every adapter-influenced
/// string is scrubbed of.
pub struct LoadedLogin {
    /// Pure-Rust worker auth carrier.
    pub auth: WorkerAuth,
    /// Secret values handed out at load time (API key or current access token).
    pub scrub: Vec<String>,
}

impl std::fmt::Debug for LoadedLogin {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("LoadedLogin")
            .field("auth", &self.auth)
            .field("scrub", &format_args!("<{} redacted>", self.scrub.len()))
            .finish()
    }
}

/// Store an API key for `file`'s provider, replacing any earlier one.
pub fn store_api_key(logins_dir: &Path, file: LoginFile, key: &str) -> Result<(), KataLoginError> {
    if file.mode() != CredentialMode::ApiKey {
        return Err(KataLoginError::KeyRefused {
            file,
            detail: "this login file holds no API key".into(),
        });
    }
    validate_api_key(key).map_err(|detail| KataLoginError::KeyRefused { file, detail })?;
    let path = file.path(logins_dir);
    ensure_logins_dir(logins_dir, file)?;
    sweep_crashed_copies(logins_dir, file)?;
    write_owner_only(&path, format!("{key}\n").as_bytes())
}

/// Seed kata's ChatGPT store directly — the test cells' door to a stored login
/// without a browser.
#[cfg(feature = "test-support")]
pub fn store_chatgpt_seed_for_test(
    logins_dir: &Path,
    access_token: &str,
    refresh_token: &str,
    account_id: &str,
    _issuer: &Issuer,
) -> Result<ChatGptAccount, KataLoginError> {
    on_own_runtime(chatgpt::commit_chatgpt_seed(
        logins_dir,
        access_token.to_owned(),
        refresh_token.to_owned(),
        account_id.to_owned(),
        false,
    ))
}

/// Load kata's own login for a turn of `kind` declared under `mode`, from
/// `logins_dir` and nothing else.
pub fn load(
    logins_dir: &Path,
    kind: AdapterKind,
    mode: CredentialMode,
    issuer: &Issuer,
) -> Result<LoadedLogin, KataLoginError> {
    load_for_provider(logins_dir, kind, mode, None, issuer)
}

/// Load kata's own login for a turn of `kind` declared under `mode` and
/// optional upstream `provider_cfg` routing config, from `logins_dir` and
/// nothing else.
pub fn load_for_provider(
    logins_dir: &Path,
    kind: AdapterKind,
    mode: CredentialMode,
    provider_cfg: Option<&AgentProviderConfig>,
    issuer: &Issuer,
) -> Result<LoadedLogin, KataLoginError> {
    let provider = LoginProvider::of_kind(kind);
    let file = provider
        .file_for_provider(mode, provider_cfg)
        .ok_or(KataLoginError::ModeUnavailable { provider, mode })?;
    let path = check_file(logins_dir, file)?;
    match file {
        LoginFile::OpenAiApiKey | LoginFile::AnthropicApiKey | LoginFile::GoogleApiKey => {
            let key = read_api_key(&path, file)?;
            let auth = WorkerAuth::api_key(kind, key.clone());
            Ok(LoadedLogin {
                auth,
                scrub: vec![key],
            })
        }
        LoginFile::OpenAiChatGpt => {
            let issuer = issuer.clone();
            on_own_runtime(load_chatgpt(path, issuer))
        }
        LoginFile::AnthropicClaude => on_own_runtime(load_claude(path, ClaudeEndpoints::default())),
        LoginFile::GoogleAntigravity => on_own_runtime(load_google_antigravity(
            path,
            GoogleAntigravityConfig::default(),
        )),
        LoginFile::GoogleAiPlan => {
            on_own_runtime(load_google_ai_plan(path, GoogleAiPlanEndpoints::default()))
        }
    }
}

async fn load_chatgpt(path: PathBuf, issuer: Issuer) -> Result<LoadedLogin, KataLoginError> {
    let lock = Arc::new(tokio::sync::Mutex::new(()));
    let snap = resolve_chatgpt_token(&path, &issuer, &lock, LOCK_WAIT, None).await?;
    let handle = ChatGptRefreshHandle::new(path, issuer, &snap.access_token);
    let scrub = vec![snap.access_token.clone()];
    let account_id = (!snap.account_id.is_empty()).then_some(snap.account_id);
    Ok(LoadedLogin {
        auth: WorkerAuth::ChatGptOAuth {
            access_token: snap.access_token,
            account_id,
            fedramp: snap.fedramp,
            refresh_handle: handle,
        },
        scrub,
    })
}

async fn load_claude(
    path: PathBuf,
    endpoints: ClaudeEndpoints,
) -> Result<LoadedLogin, KataLoginError> {
    let lock = Arc::new(tokio::sync::Mutex::new(()));
    let snap = resolve_claude_token(&path, &endpoints, &lock, LOCK_WAIT, None).await?;
    let handle = ClaudeRefreshHandle::new(path, endpoints, &snap.access_token);
    let scrub = vec![snap.access_token.clone()];
    Ok(LoadedLogin {
        auth: WorkerAuth::ClaudeOAuth {
            access_token: snap.access_token,
            refresh_handle: handle,
        },
        scrub,
    })
}

async fn load_google_antigravity(
    path: PathBuf,
    config: GoogleAntigravityConfig,
) -> Result<LoadedLogin, KataLoginError> {
    let lock = Arc::new(tokio::sync::Mutex::new(()));
    let snap = resolve_google_antigravity_token(&path, &config, &lock, LOCK_WAIT, None).await?;
    let handle = GoogleAntigravityRefreshHandle::new(path, config, &snap.access_token);
    let scrub = vec![snap.access_token.clone()];
    Ok(LoadedLogin {
        auth: WorkerAuth::GoogleAntigravityOAuth {
            access_token: snap.access_token,
            project_id: snap.project_id,
            refresh_handle: handle,
        },
        scrub,
    })
}

async fn load_google_ai_plan(
    path: PathBuf,
    endpoints: GoogleAiPlanEndpoints,
) -> Result<LoadedLogin, KataLoginError> {
    let lock = Arc::new(tokio::sync::Mutex::new(()));
    let snap = resolve_google_ai_plan_token(&path, &endpoints, &lock, LOCK_WAIT, None).await?;
    let handle = GoogleAiPlanRefreshHandle::new(path, endpoints, &snap.access_token);
    let scrub = vec![snap.access_token.clone()];
    Ok(LoadedLogin {
        auth: WorkerAuth::GoogleAiPlanOAuth {
            access_token: snap.access_token,
            dpop_key_pkcs8: snap.dpop_key_pkcs8,
            refresh_handle: handle,
        },
        scrub,
    })
}

/// Offline inspection verdict for one login file: no issuer is contacted and
/// nothing is refreshed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LoginState {
    /// The file does not exist.
    Absent,
    /// The directory or the file fails the owner-only check.
    Insecure(String),
    /// The file is not what kata wrote.
    Malformed(String),
    /// An API key is stored.
    ApiKey,
    /// The ChatGPT store.
    ChatGpt {
        /// The account a completed login is for; `None` when no login completed.
        account_id: Option<String>,
        /// The access token's expiry, in Unix milliseconds, when it states one.
        access_expires_at_ms: Option<i64>,
        /// Whether a non-empty refresh token is stored.
        refresh_token: bool,
        /// The store's revision (one per committed change).
        revision: u64,
    },
    /// The Claude subscription store.
    Claude {
        /// The Anthropic account UUID when signed in.
        account_id: Option<String>,
        /// The Anthropic organization UUID when signed in.
        organization_id: Option<String>,
        /// The access token's expiry, in Unix milliseconds, when it states one.
        access_expires_at_ms: Option<i64>,
        /// Whether a non-empty refresh token is stored.
        refresh_token: bool,
        /// The store's revision (one per committed change).
        revision: u64,
    },
    /// The Google Antigravity subscription store.
    GoogleAntigravity {
        /// The Antigravity project ID (empty when none is pinned).
        project: String,
        /// Access token expiry in Unix seconds.
        access_expires_at_s: u64,
        /// Whether a non-empty refresh token is stored.
        refresh_token: bool,
    },
    /// The Google AI Plan store.
    GoogleAiPlan {
        /// The OAuth client ID approved for the Google AI Plan.
        client_id: String,
        /// Access token expiry in Unix seconds.
        access_expires_at_s: u64,
        /// Whether a non-empty refresh token is stored.
        refresh_token: bool,
    },
}

/// Offline inspection of every recognized login file in `logins_dir`.
#[must_use]
pub fn status(logins_dir: &Path) -> Vec<(LoginFile, LoginState)> {
    LoginFile::ALL
        .into_iter()
        .map(|file| (file, login_state(logins_dir, file)))
        .collect()
}

/// The offline state of `file` in `logins_dir`.
#[must_use]
pub fn login_state(logins_dir: &Path, file: LoginFile) -> LoginState {
    let path = match check_file(logins_dir, file) {
        Ok(path) => path,
        Err(KataLoginError::Absent { .. }) => return LoginState::Absent,
        Err(KataLoginError::Insecure { path, reason }) => {
            return LoginState::Insecure(format!("{}: {reason}", path.display()));
        }
        Err(error) => return LoginState::Malformed(error.to_string()),
    };
    match file {
        LoginFile::OpenAiApiKey | LoginFile::AnthropicApiKey | LoginFile::GoogleApiKey => {
            match read_api_key(&path, file) {
                Ok(_) => LoginState::ApiKey,
                Err(KataLoginError::Absent { .. }) => LoginState::Absent,
                Err(KataLoginError::Insecure { path, reason }) => {
                    LoginState::Insecure(format!("{}: {reason}", path.display()))
                }
                Err(error) => LoginState::Malformed(error.to_string()),
            }
        }
        LoginFile::OpenAiChatGpt => inspect_chatgpt_state(&path),
        LoginFile::AnthropicClaude => inspect_claude_state(&path),
        LoginFile::GoogleAntigravity => inspect_google_antigravity_state(&path),
        LoginFile::GoogleAiPlan => inspect_google_ai_plan_state(&path),
    }
}

/// What [`logout`] / [`remove_provider`] removed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Removed {
    /// The login files that existed.
    pub files: Vec<LoginFile>,
    /// Temporary copies a crashed write of one of them left behind, and any
    /// legacy staging file left by an earlier browser login.
    pub crashed_copies: Vec<PathBuf>,
}

impl Removed {
    /// Whether nothing was removed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.files.is_empty() && self.crashed_copies.is_empty()
    }
}

/// Legacy browser-login staging file path cleaned up on OpenAI logout.
fn legacy_chatgpt_staging(logins_dir: &Path) -> PathBuf {
    logins_dir.join("openai-chatgpt.login.json")
}

/// Remove every login file of `provider` from `logins_dir`, and every
/// temporary copy a crashed write of one left behind (taking the store's
/// `flock` when present).
pub fn remove_provider(
    logins_dir: &Path,
    provider: LoginProvider,
) -> Result<Removed, KataLoginError> {
    logout(logins_dir, provider)
}

/// Remove every login file of `provider` from `logins_dir`, and every
/// temporary copy a crashed write of one left behind.
pub fn logout(logins_dir: &Path, provider: LoginProvider) -> Result<Removed, KataLoginError> {
    let first_file = provider.files()[0];
    match check_logins_dir(logins_dir, first_file) {
        Ok(()) => {}
        Err(KataLoginError::Absent { .. }) => return Ok(Removed::default()),
        Err(other) => return Err(other),
    }
    let mut removed = Removed::default();
    for file in provider.files() {
        let path = file.path(logins_dir);
        let lock_path = lock_path_for(&path);
        let takes_lock = matches!(
            file,
            LoginFile::OpenAiChatGpt
                | LoginFile::AnthropicClaude
                | LoginFile::GoogleAntigravity
                | LoginFile::GoogleAiPlan
        );
        let lock = if takes_lock {
            on_own_runtime(acquire_flock_if_exists(lock_path, &path, LOCK_WAIT))?
        } else {
            None
        };
        match std::fs::remove_file(&path) {
            Ok(()) => removed.files.push(file),
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(source) => return Err(KataLoginError::Io { path, source }),
        }
        removed
            .crashed_copies
            .extend(sweep_crashed_copies(logins_dir, file)?);
        drop(lock);
    }
    if provider == LoginProvider::Openai {
        let staging = legacy_chatgpt_staging(logins_dir);
        match std::fs::remove_file(&staging) {
            Ok(()) => removed.crashed_copies.push(staging.clone()),
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(source) => {
                return Err(KataLoginError::Io {
                    path: staging,
                    source,
                });
            }
        }
        let _ = std::fs::remove_file(lock_path_for(&staging));
    }
    Ok(removed)
}

#[cfg(test)]
mod tests;
