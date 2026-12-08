//! Live no-spend authenticated credential verification (`kata-worker login status --check`).

use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::chatgpt::{read_chatgpt_store, resolve_chatgpt_token};
use crate::claude::{ClaudeEndpoints, resolve_claude_token};
use crate::fs_guard::{check_file, ensure_rustls_provider, on_own_runtime, read_api_key};
use crate::google::{
    GoogleAiPlanEndpoints, GoogleAntigravityConfig, resolve_google_ai_plan_token,
    resolve_google_antigravity_token,
};
use crate::{
    ANTHROPIC_VERSION, ISSUER_TIMEOUT, Issuer, KataLoginError, LOCK_WAIT, LoginFile, LoginState,
    login_state,
};

const OPENAI_MODELS_URL: &str = "https://api.openai.com/v1/models";
const ANTHROPIC_MODELS_URL: &str = "https://api.anthropic.com/v1/models";
const ANTHROPIC_OAUTH_PROFILE_URL: &str = "https://api.anthropic.com/api/oauth/profile";
const CHATGPT_USAGE_URL: &str = "https://chatgpt.com/backend-api/wham/usage";
const GOOGLE_MODELS_URL: &str = "https://generativelanguage.googleapis.com/v1beta/models";
const GOOGLE_OAUTH_USERINFO_URL: &str = "https://www.googleapis.com/oauth2/v3/userinfo";

/// Where `kata-worker login status --check` reads: the providers' own hosts and
/// default issuers in production, or, under `test-support` only, ONE mock on
/// loopback serving all of them.
#[derive(Clone, Debug, Default)]
pub struct CheckHosts {
    issuer: Issuer,
    local: Option<Arc<str>>,
}

impl CheckHosts {
    /// A mock at `http://127.0.0.1:<port>`: the reads at `/v1/models`,
    /// `/backend-api/wham/usage`, `/api/oauth/profile`, `/oauth2/v3/userinfo`,
    /// `/v1beta/models`, and the issuer at its root.
    #[cfg(feature = "test-support")]
    #[must_use]
    pub fn local_for_test(url: &str) -> Self {
        Self {
            issuer: Issuer::local_for_test(url),
            local: Some(Arc::from(url.trim_end_matches('/'))),
        }
    }

    fn read_url(&self, file: LoginFile) -> String {
        let production = match file {
            LoginFile::OpenAiChatGpt => CHATGPT_USAGE_URL,
            LoginFile::OpenAiApiKey => OPENAI_MODELS_URL,
            LoginFile::AnthropicClaude => ANTHROPIC_OAUTH_PROFILE_URL,
            LoginFile::AnthropicApiKey => ANTHROPIC_MODELS_URL,
            LoginFile::GoogleAntigravity | LoginFile::GoogleAiPlan => GOOGLE_OAUTH_USERINFO_URL,
            LoginFile::GoogleApiKey => GOOGLE_MODELS_URL,
        };
        if let Some(local) = &self.local {
            let path = production
                .split_once("://")
                .and_then(|(_, rest)| rest.find('/').map(|slash| &rest[slash..]))
                .unwrap_or_default();
            return format!("{local}{path}");
        }
        production.to_owned()
    }

    fn claude_endpoints(&self) -> ClaudeEndpoints {
        if let Some(local) = &self.local {
            ClaudeEndpoints {
                authorize_url: format!("{local}/oauth/authorize"),
                token_url: format!("{local}/v1/oauth/token"),
                profile_url: format!("{local}/api/oauth/profile"),
                ..ClaudeEndpoints::default()
            }
        } else {
            ClaudeEndpoints::default()
        }
    }

    fn google_antigravity_config(&self) -> GoogleAntigravityConfig {
        if let Some(local) = &self.local {
            GoogleAntigravityConfig {
                token_url: format!("{local}/token"),
                ..GoogleAntigravityConfig::default()
            }
        } else {
            GoogleAntigravityConfig::default()
        }
    }

    fn google_ai_plan_endpoints(&self) -> GoogleAiPlanEndpoints {
        if let Some(local) = &self.local {
            GoogleAiPlanEndpoints {
                authorize_url: format!("{local}/o/oauth2/v2/auth"),
                token_url: format!("{local}/token"),
            }
        } else {
            GoogleAiPlanEndpoints::default()
        }
    }
}

/// What `kata-worker login status --check` found for one login file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LoginCheck {
    /// The file does not exist; nothing was contacted.
    Absent,
    /// The provider accepted the credential.
    Ok(String),
    /// The credential is refused: offline (not owner-only, malformed, no
    /// completed login) or by the provider (`401`/`403`).
    Refused(String),
    /// The access token is past its expiry and its refresh did not renew it.
    Expired(String),
    /// No answer judged the credential: the provider was unreachable, timed
    /// out, or answered another status.
    Unchecked(String),
}

impl LoginCheck {
    /// The verdict's short label.
    #[must_use]
    pub const fn label(&self) -> &'static str {
        match self {
            Self::Absent => "absent",
            Self::Ok(_) => "ok",
            Self::Refused(_) => "refused",
            Self::Expired(_) => "expired",
            Self::Unchecked(_) => "unchecked",
        }
    }
}

/// Check every login file in `logins_dir` against `hosts` with one no-spend
/// authenticated read each.
#[must_use]
pub fn check_all(logins_dir: &Path, hosts: &CheckHosts) -> Vec<(LoginFile, LoginCheck)> {
    LoginFile::ALL
        .into_iter()
        .map(|file| (file, check_login(logins_dir, file, hosts)))
        .collect()
}

/// Check `file` in `logins_dir` with ONE authenticated read that spends
/// nothing, against `hosts`.
#[must_use]
pub fn check_login(logins_dir: &Path, file: LoginFile, hosts: &CheckHosts) -> LoginCheck {
    match login_state(logins_dir, file) {
        LoginState::Absent => return LoginCheck::Absent,
        LoginState::Insecure(detail) | LoginState::Malformed(detail) => {
            return LoginCheck::Refused(detail);
        }
        LoginState::ApiKey
        | LoginState::ChatGpt { .. }
        | LoginState::Claude { .. }
        | LoginState::GoogleAntigravity { .. }
        | LoginState::GoogleAiPlan { .. } => {}
    }
    let path = match check_file(logins_dir, file) {
        Ok(path) => path,
        Err(KataLoginError::Absent { .. }) => return LoginCheck::Absent,
        Err(error) => return LoginCheck::Refused(error.to_string()),
    };
    let url = hosts.read_url(file);
    let checked = match file {
        LoginFile::OpenAiApiKey | LoginFile::AnthropicApiKey | LoginFile::GoogleApiKey => {
            let key = match read_api_key(&path, file) {
                Ok(key) => key,
                Err(error) => return LoginCheck::Refused(error.to_string()),
            };
            let headers = match file {
                LoginFile::OpenAiApiKey => vec![("authorization", format!("Bearer {key}"))],
                LoginFile::AnthropicApiKey => vec![
                    ("x-api-key", key),
                    ("anthropic-version", ANTHROPIC_VERSION.to_owned()),
                ],
                LoginFile::GoogleApiKey => vec![("x-goog-api-key", key)],
                _ => unreachable!(),
            };
            on_own_runtime(async { Ok(authenticated_read(&url, &headers, file).await) })
        }
        LoginFile::OpenAiChatGpt => on_own_runtime(check_chatgpt(path, hosts.issuer.clone(), url)),
        LoginFile::AnthropicClaude => {
            on_own_runtime(check_claude(path, hosts.claude_endpoints(), url))
        }
        LoginFile::GoogleAntigravity => on_own_runtime(check_google_antigravity(
            path,
            hosts.google_antigravity_config(),
            url,
        )),
        LoginFile::GoogleAiPlan => on_own_runtime(check_google_ai_plan(
            path,
            hosts.google_ai_plan_endpoints(),
            url,
        )),
    };
    checked.unwrap_or_else(|error| LoginCheck::Unchecked(error.to_string()))
}

async fn check_chatgpt(
    path: PathBuf,
    issuer: Issuer,
    url: String,
) -> Result<LoginCheck, KataLoginError> {
    let before = read_chatgpt_store(&path).ok().map(|s| s.revision);
    let lock = Arc::new(tokio::sync::Mutex::new(()));
    let snap = match resolve_chatgpt_token(&path, &issuer, &lock, LOCK_WAIT, None).await {
        Ok(snap) => snap,
        Err(KataLoginError::Expired { path }) => {
            return Ok(LoginCheck::Expired(
                KataLoginError::Expired { path }.to_string(),
            ));
        }
        Err(err @ (KataLoginError::LockTimeout { .. } | KataLoginError::Refresh { .. })) => {
            return Ok(LoginCheck::Unchecked(err.to_string()));
        }
        Err(err) => return Ok(LoginCheck::Refused(err.to_string())),
    };
    let mut headers = vec![
        ("authorization", format!("Bearer {}", snap.access_token)),
        ("chatgpt-account-id", snap.account_id),
    ];
    if snap.fedramp {
        headers.push(("x-openai-fedramp", "true".to_owned()));
    }
    let checked = authenticated_read(&url, &headers, LoginFile::OpenAiChatGpt).await;
    let after = read_chatgpt_store(&path).ok().map(|s| s.revision);
    Ok(match checked {
        LoginCheck::Ok(detail) if after != before => LoginCheck::Ok(format!(
            "{detail}; its access token was refreshed first (store revision {} -> {})",
            before.unwrap_or_default(),
            after.unwrap_or_default()
        )),
        other => other,
    })
}

async fn check_claude(
    path: PathBuf,
    endpoints: ClaudeEndpoints,
    url: String,
) -> Result<LoginCheck, KataLoginError> {
    let lock = Arc::new(tokio::sync::Mutex::new(()));
    let snap = match resolve_claude_token(&path, &endpoints, &lock, LOCK_WAIT, None).await {
        Ok(snap) => snap,
        Err(KataLoginError::Expired { path }) => {
            return Ok(LoginCheck::Expired(
                KataLoginError::Expired { path }.to_string(),
            ));
        }
        Err(err) => return Ok(LoginCheck::Refused(err.to_string())),
    };
    // `/api/oauth/profile` uses the OAuth bearer without the Messages-only
    // `anthropic-beta` header.
    let headers = vec![("authorization", format!("Bearer {}", snap.access_token))];
    Ok(authenticated_read(&url, &headers, LoginFile::AnthropicClaude).await)
}

async fn check_google_antigravity(
    path: PathBuf,
    config: GoogleAntigravityConfig,
    url: String,
) -> Result<LoginCheck, KataLoginError> {
    let lock = Arc::new(tokio::sync::Mutex::new(()));
    let snap = match resolve_google_antigravity_token(&path, &config, &lock, LOCK_WAIT, None).await
    {
        Ok(snap) => snap,
        Err(err) => return Ok(LoginCheck::Refused(err.to_string())),
    };
    let headers = vec![("authorization", format!("Bearer {}", snap.access_token))];
    Ok(authenticated_read(&url, &headers, LoginFile::GoogleAntigravity).await)
}

async fn check_google_ai_plan(
    path: PathBuf,
    endpoints: GoogleAiPlanEndpoints,
    url: String,
) -> Result<LoginCheck, KataLoginError> {
    let lock = Arc::new(tokio::sync::Mutex::new(()));
    let snap = match resolve_google_ai_plan_token(&path, &endpoints, &lock, LOCK_WAIT, None).await {
        Ok(snap) => snap,
        Err(err) => return Ok(LoginCheck::Refused(err.to_string())),
    };
    let headers = vec![("authorization", format!("Bearer {}", snap.access_token))];
    Ok(authenticated_read(&url, &headers, LoginFile::GoogleAiPlan).await)
}

/// One GET of `url` presenting `headers`, judged by its status alone; the body
/// is never read.
async fn authenticated_read(url: &str, headers: &[(&str, String)], file: LoginFile) -> LoginCheck {
    ensure_rustls_provider();
    let client = match reqwest::Client::builder().timeout(ISSUER_TIMEOUT).build() {
        Ok(client) => client,
        Err(error) => return LoginCheck::Unchecked(format!("building the client: {error}")),
    };
    let mut request = client.get(url);
    for (name, value) in headers {
        request = request.header(*name, value);
    }
    match request
        .send()
        .await
        .map(|response| response.status().as_u16())
    {
        Ok(status) if (200..300).contains(&status) => {
            LoginCheck::Ok(format!("{url} accepted it (HTTP {status})"))
        }
        Ok(status @ (401 | 403)) => LoginCheck::Refused(format!(
            "{url} refused it (HTTP {status}); run `{}`",
            file.login_command()
        )),
        Ok(status) => LoginCheck::Unchecked(format!(
            "{url} answered HTTP {status}, which judges no credential"
        )),
        Err(error) => LoginCheck::Unchecked(format!(
            "{url} could not be reached: {}",
            error.without_url()
        )),
    }
}
