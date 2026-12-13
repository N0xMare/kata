//! Named deployment contexts for the thin `kata-cli` client.
//!
//! Stored at `$XDG_CONFIG_HOME/kata/config.toml` (default
//! `~/.config/kata/config.toml`, overridable with `KATA_CLIENT_CONFIG`).
//! Keeps daily operator commands concise (`kata-cli run flow.star --watch`)
//! without repeating `--api-url` or copying bearer tokens into shell history.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail};
use kata_client::{CfAccessServiceToken, KataClient};
use serde::{Deserialize, Serialize};

const KATA_API_TOKEN_ENV: &str = "KATA_API_TOKEN";
const KATA_CF_ACCESS_CLIENT_ID_FILE_ENV: &str = "KATA_CF_ACCESS_CLIENT_ID_FILE";
const KATA_CF_ACCESS_CLIENT_SECRET_FILE_ENV: &str = "KATA_CF_ACCESS_CLIENT_SECRET_FILE";

/// Override path for the client context config file (handy in tests and CI).
pub const KATA_CLIENT_CONFIG_ENV: &str = "KATA_CLIENT_CONFIG";
/// Default fallback API URL when no flag, env var, or saved context is set.
pub const DEFAULT_API_URL: &str = "http://127.0.0.1:8400";

/// One named remote `kata-control` deployment context.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextEntry {
    /// Base URL of the `kata-control` HTTP API (e.g. `http://100.114.225.41:8080`).
    pub api_url: String,
    /// Optional path to a file containing the API bearer token (trimmed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_file: Option<PathBuf>,
    /// Optional path to a file containing `CF-Access-Client-Id` (trimmed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cf_access_client_id_file: Option<PathBuf>,
    /// Optional path to a file containing `CF-Access-Client-Secret` (trimmed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cf_access_client_secret_file: Option<PathBuf>,
}

/// On-disk client configuration (`~/.config/kata/config.toml`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientConfig {
    /// Active default context name when neither `--api-url` nor `--context` is given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_context: Option<String>,
    /// Named contexts keyed by operator-chosen label.
    #[serde(default)]
    pub contexts: BTreeMap<String, ContextEntry>,
}

/// Resolved target endpoint ready to construct a [`KataClient`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedEndpoint {
    pub api_url: String,
    pub bearer_token: Option<String>,
    pub cf_access: Option<CfAccessServiceToken>,
    pub context_name: Option<String>,
}

impl ResolvedEndpoint {
    /// Construct an authenticated (or anonymous) [`KataClient`] for this target.
    pub fn to_client(&self) -> Result<KataClient> {
        let client = KataClient::with_auth(
            &self.api_url,
            self.bearer_token.as_deref(),
            self.cf_access.as_ref(),
        )?;
        Ok(client)
    }
}

/// Locate the client config file path.
pub fn config_path() -> Result<PathBuf> {
    if let Ok(explicit) = std::env::var(KATA_CLIENT_CONFIG_ENV) {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed));
        }
    }
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
        let trimmed = xdg.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed).join("kata").join("config.toml"));
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let trimmed = home.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed)
                .join(".config")
                .join("kata")
                .join("config.toml"));
        }
    }
    bail!(
        "cannot locate kata client config directory (set HOME, XDG_CONFIG_HOME, or KATA_CLIENT_CONFIG)"
    )
}

impl ClientConfig {
    /// Load config from `path`, returning an empty default if the file does not exist.
    pub fn load_from(path: &Path) -> Result<Self> {
        match std::fs::read_to_string(path) {
            Ok(raw) => {
                let parsed: Self = toml::from_str(&raw)
                    .with_context(|| format!("parse client config {}", path.display()))?;
                Ok(parsed)
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(err) => Err(err).with_context(|| format!("read client config {}", path.display())),
        }
    }

    /// Persist config atomically to `path` with owner-only file permissions on Unix.
    pub fn save_to(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("create config directory {}", parent.display()))?;
        }
        let body = toml::to_string_pretty(self).context("serialize client config")?;
        let tmp = path.with_extension("toml.tmp");
        std::fs::write(&tmp, body).with_context(|| format!("write {}", tmp.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))
                .with_context(|| format!("chmod 0600 {}", tmp.display()))?;
        }
        std::fs::rename(&tmp, path)
            .with_context(|| format!("rename {} -> {}", tmp.display(), path.display()))?;
        Ok(())
    }

    /// Resolve API URL + bearer token according to documented precedence:
    /// 1. Explicit `--api-url` CLI flag
    /// 2. Explicit `--context` / `KATA_CONTEXT`
    /// 3. `KATA_API_URL` environment variable
    /// 4. `default_context` in `~/.config/kata/config.toml`
    /// 5. Fallback `http://127.0.0.1:8080`
    pub fn resolve(
        &self,
        cli_api_url: Option<&str>,
        cli_context: Option<&str>,
        env_api_url: Option<&str>,
        env_token: Option<&str>,
        env_cf_id_file: Option<&Path>,
        env_cf_secret_file: Option<&Path>,
    ) -> Result<ResolvedEndpoint> {
        let env_token = env_token
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(str::to_owned);
        let env_cf_access = read_optional_cf_access(env_cf_id_file, env_cf_secret_file)?;

        if let Some(url) = cli_api_url.map(str::trim).filter(|u| !u.is_empty()) {
            return Ok(ResolvedEndpoint {
                api_url: url.trim_end_matches('/').to_owned(),
                bearer_token: env_token,
                cf_access: env_cf_access,
                context_name: None,
            });
        }

        if let Some(name) = cli_context.map(str::trim).filter(|c| !c.is_empty()) {
            let entry = self.contexts.get(name).ok_or_else(|| {
                anyhow::anyhow!(
                    "unknown context {name:?}; configure it with `kata context set {name} --api-url <url>`"
                )
            })?;
            let token = match env_token {
                Some(t) => Some(t),
                None => read_optional_token(entry.token_file.as_deref())?,
            };
            let cf_access = match env_cf_access {
                Some(cf) => Some(cf),
                None => read_optional_cf_access(
                    entry.cf_access_client_id_file.as_deref(),
                    entry.cf_access_client_secret_file.as_deref(),
                )?,
            };
            return Ok(ResolvedEndpoint {
                api_url: entry.api_url.trim_end_matches('/').to_owned(),
                bearer_token: token,
                cf_access,
                context_name: Some(name.to_owned()),
            });
        }

        if let Some(url) = env_api_url.map(str::trim).filter(|u| !u.is_empty()) {
            return Ok(ResolvedEndpoint {
                api_url: url.trim_end_matches('/').to_owned(),
                bearer_token: env_token,
                cf_access: env_cf_access,
                context_name: None,
            });
        }

        if let Some(default_name) = self.default_context.as_deref()
            && let Some(entry) = self.contexts.get(default_name)
        {
            let token = match env_token {
                Some(t) => Some(t),
                None => read_optional_token(entry.token_file.as_deref())?,
            };
            let cf_access = match env_cf_access {
                Some(cf) => Some(cf),
                None => read_optional_cf_access(
                    entry.cf_access_client_id_file.as_deref(),
                    entry.cf_access_client_secret_file.as_deref(),
                )?,
            };
            return Ok(ResolvedEndpoint {
                api_url: entry.api_url.trim_end_matches('/').to_owned(),
                bearer_token: token,
                cf_access,
                context_name: Some(default_name.to_owned()),
            });
        }

        Ok(ResolvedEndpoint {
            api_url: DEFAULT_API_URL.to_owned(),
            bearer_token: env_token,
            cf_access: env_cf_access,
            context_name: None,
        })
    }

    /// Resolve credentials for an already-selected API URL: if any saved
    /// context matches `api_url` (preferring `default_context`), inherit its
    /// `token_file` and Cloudflare Access service-token files unless overridden
    /// by explicit environment variables.
    pub fn resolve_for_url(
        &self,
        api_url: &str,
        env_token: Option<&str>,
        env_cf_id_file: Option<&Path>,
        env_cf_secret_file: Option<&Path>,
    ) -> Result<ResolvedEndpoint> {
        let normalized = api_url.trim().trim_end_matches('/').to_owned();
        let env_token = env_token
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(str::to_owned);
        let env_cf_access = read_optional_cf_access(env_cf_id_file, env_cf_secret_file)?;

        let matched = self
            .default_context
            .as_deref()
            .and_then(|name| {
                self.contexts
                    .get(name)
                    .filter(|e| e.api_url.trim().trim_end_matches('/') == normalized)
                    .map(|e| (name, e))
            })
            .or_else(|| {
                self.contexts
                    .iter()
                    .find(|(_, e)| e.api_url.trim().trim_end_matches('/') == normalized)
                    .map(|(name, e)| (name.as_str(), e))
            });

        if let Some((name, entry)) = matched {
            let token = match env_token {
                Some(t) => Some(t),
                None => read_optional_token(entry.token_file.as_deref())?,
            };
            let cf_access = match env_cf_access {
                Some(cf) => Some(cf),
                None => read_optional_cf_access(
                    entry.cf_access_client_id_file.as_deref(),
                    entry.cf_access_client_secret_file.as_deref(),
                )?,
            };
            return Ok(ResolvedEndpoint {
                api_url: normalized,
                bearer_token: token,
                cf_access,
                context_name: Some(name.to_owned()),
            });
        }

        Ok(ResolvedEndpoint {
            api_url: normalized,
            bearer_token: env_token,
            cf_access: env_cf_access,
            context_name: None,
        })
    }
}

fn read_optional_token(path: Option<&Path>) -> Result<Option<String>> {
    let Some(path) = path else {
        return Ok(None);
    };
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("read context token_file {}", path.display()))?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("context token_file {} is empty", path.display());
    }
    Ok(Some(trimmed.to_owned()))
}

fn read_optional_cf_access(
    id_file: Option<&Path>,
    secret_file: Option<&Path>,
) -> Result<Option<CfAccessServiceToken>> {
    match (id_file, secret_file) {
        (None, None) => Ok(None),
        (Some(_), None) | (None, Some(_)) => bail!(
            "Cloudflare Access service auth requires BOTH cf_access_client_id_file and cf_access_client_secret_file"
        ),
        (Some(id_path), Some(secret_path)) => {
            let client_id = std::fs::read_to_string(id_path)
                .with_context(|| format!("read cf_access_client_id_file {}", id_path.display()))?
                .trim()
                .to_owned();
            let client_secret = std::fs::read_to_string(secret_path)
                .with_context(|| {
                    format!(
                        "read cf_access_client_secret_file {}",
                        secret_path.display()
                    )
                })?
                .trim()
                .to_owned();
            if client_id.is_empty() {
                bail!("cf_access_client_id_file {} is empty", id_path.display());
            }
            if client_secret.is_empty() {
                bail!(
                    "cf_access_client_secret_file {} is empty",
                    secret_path.display()
                );
            }
            Ok(Some(CfAccessServiceToken {
                client_id,
                client_secret,
            }))
        }
    }
}

fn optional_env_path(key: &str) -> Option<PathBuf> {
    std::env::var(key)
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

/// Convenience helper reading config + environment to build a ready [`ResolvedEndpoint`].
pub fn resolve_current_endpoint(
    cli_api_url: Option<&str>,
    cli_context: Option<&str>,
) -> Result<ResolvedEndpoint> {
    let path = config_path()?;
    let cfg = ClientConfig::load_from(&path)?;
    let env_url = std::env::var("KATA_API_URL").ok();
    let env_token = std::env::var(KATA_API_TOKEN_ENV).ok();
    let env_cf_id = optional_env_path(KATA_CF_ACCESS_CLIENT_ID_FILE_ENV);
    let env_cf_secret = optional_env_path(KATA_CF_ACCESS_CLIENT_SECRET_FILE_ENV);
    cfg.resolve(
        cli_api_url,
        cli_context,
        env_url.as_deref(),
        env_token.as_deref(),
        env_cf_id.as_deref(),
        env_cf_secret.as_deref(),
    )
}

/// Build an authenticated [`KataClient`] for `api_url`, automatically
/// inheriting saved bearer-token and Cloudflare Access files when `api_url`
/// matches a configured context in `~/.config/kata/config.toml`.
pub fn client_for_url(api_url: &str) -> Result<KataClient> {
    let cfg = config_path()
        .ok()
        .and_then(|p| ClientConfig::load_from(&p).ok())
        .unwrap_or_default();
    let env_token = std::env::var(KATA_API_TOKEN_ENV).ok();
    let env_cf_id = optional_env_path(KATA_CF_ACCESS_CLIENT_ID_FILE_ENV);
    let env_cf_secret = optional_env_path(KATA_CF_ACCESS_CLIENT_SECRET_FILE_ENV);
    cfg.resolve_for_url(
        api_url,
        env_token.as_deref(),
        env_cf_id.as_deref(),
        env_cf_secret.as_deref(),
    )?
    .to_client()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn context_save_load_and_precedence_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        let token_path = dir.path().join("prod.token");
        std::fs::write(&token_path, "secret-token-123\n").unwrap();

        let cf_id_path = dir.path().join("cf.id");
        let cf_secret_path = dir.path().join("cf.secret");
        std::fs::write(&cf_id_path, "cf-client-id-abc\n").unwrap();
        std::fs::write(&cf_secret_path, "cf-client-secret-xyz\n").unwrap();

        let mut cfg = ClientConfig::default();
        cfg.contexts.insert(
            "prod".to_owned(),
            ContextEntry {
                api_url: "http://100.114.225.41:8080/".to_owned(),
                token_file: Some(token_path),
                cf_access_client_id_file: Some(cf_id_path.clone()),
                cf_access_client_secret_file: Some(cf_secret_path),
            },
        );
        cfg.default_context = Some("prod".to_owned());
        cfg.save_to(&cfg_path).unwrap();

        let loaded = ClientConfig::load_from(&cfg_path).unwrap();
        assert_eq!(loaded, cfg);

        // Default context resolves URL + token_file + CF Access pair cleanly.
        let r_default = loaded.resolve(None, None, None, None, None, None).unwrap();
        assert_eq!(r_default.api_url, "http://100.114.225.41:8080");
        assert_eq!(r_default.bearer_token.as_deref(), Some("secret-token-123"));
        assert_eq!(
            r_default.cf_access,
            Some(CfAccessServiceToken {
                client_id: "cf-client-id-abc".to_owned(),
                client_secret: "cf-client-secret-xyz".to_owned(),
            })
        );
        assert_eq!(r_default.context_name.as_deref(), Some("prod"));

        // Half-configured CF Access (ID without secret) fails closed.
        let mut half_cfg = ClientConfig::default();
        half_cfg.contexts.insert(
            "broken".to_owned(),
            ContextEntry {
                api_url: "https://ctrl.example.test".to_owned(),
                token_file: None,
                cf_access_client_id_file: Some(cf_id_path),
                cf_access_client_secret_file: None,
            },
        );
        assert!(
            half_cfg
                .resolve(None, Some("broken"), None, None, None, None)
                .is_err()
        );

        // Explicit --api-url beats default context and KATA_API_URL.
        let r_flag = loaded
            .resolve(
                Some("http://127.0.0.1:9000"),
                None,
                Some("http://env:1111"),
                Some("env-tok"),
                None,
                None,
            )
            .unwrap();
        assert_eq!(r_flag.api_url, "http://127.0.0.1:9000");
        assert_eq!(r_flag.bearer_token.as_deref(), Some("env-tok"));
        assert_eq!(r_flag.context_name, None);

        // Unknown explicit context fails clearly.
        assert!(
            loaded
                .resolve(None, Some("missing"), None, None, None, None)
                .is_err()
        );

        // resolve_for_url matches saved context by normalized URL and inherits bearer + CF Access.
        let r_by_url = loaded
            .resolve_for_url("http://100.114.225.41:8080/", None, None, None)
            .unwrap();
        assert_eq!(r_by_url.context_name.as_deref(), Some("prod"));
        assert_eq!(r_by_url.bearer_token.as_deref(), Some("secret-token-123"));
        assert!(r_by_url.cf_access.is_some());

        // Unmatched URL does not leak another context's token or CF Access credentials.
        let r_other = loaded
            .resolve_for_url("http://127.0.0.1:8400", None, None, None)
            .unwrap();
        assert_eq!(r_other.context_name, None);
        assert_eq!(r_other.bearer_token, None);
        assert_eq!(r_other.cf_access, None);
    }
}
