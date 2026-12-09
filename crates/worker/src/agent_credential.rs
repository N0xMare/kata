//! The worker-side credential load for an [`AgentTurnSpec`].
//!
//! The capsule carries a REFERENCE — `[agents.<label>] credential = { mode,
//! source }` folded into [`kata_types::execution_contract::TurnCredentialRef`]
//! — and this module is the one place that reference becomes a credential: an
//! `env:<VAR>` API key from this worker's environment, or kata's own login
//! from the logins directory the binary names. Either is loaded into the
//! worker and carried to the embedded harness in-process
//! ([`kata_types::agent::HarnessCredential`] on the
//! [`kata_types::agent::Prompt`]); the harness's model calls leave from the
//! worker, so nothing of the credential reaches the capsule.
//!
//! # Refused set, stated
//!
//! * `credential_undeclared` — a turn that names no credential, or a declared
//!   `mode`/`source` the contract cannot read (refused at CHECK and assembly;
//!   the worker repeats it for a capsule deserialized off the wire).
//! * `credential_unavailable` — the named env var unset, holding a value that
//!   is not UTF-8 (the refusal names the variable, never the value), or one the
//!   harness's model clients cannot send: a byte below 0x20 other than a
//!   horizontal tab, or 0x7F, which no HTTP header value carries (a key
//!   exported with its trailing newline). For `kata_login`: no logins directory
//!   named ([`AgentCredentialSource::with_logins_dir`]), one the binary could
//!   not resolve (no usable effective owner home), its file absent, a directory
//!   or file that is not owner-only, a store kata did not write, no completed
//!   login, or an Anthropic subscription (no kata Claude login in this build).
//! * `credential_expired` — a ChatGPT login still expired after kata's own
//!   refresh.
//!
//! `kata_login` is the one credential kata holds itself — created only by an
//! explicit `kata-worker login`, stored owner-only under the effective owner's
//! home (`kata_login_store`), refreshed by kata, and never shared with or read
//! from another tool. Without it the turn refuses and names the login command.
//!
//! Hygiene: kata's own login files are written only by `kata login` and by its
//! refresh, never by this load; no key substring ever lands in a durable row, a
//! CAS object, or a capture — the composition's cells scan for it. For
//! `kata_login` the scrub set is what the load handed out (the API key, or the
//! ChatGPT access token current at load): an access token nanocode mints by a
//! mid-turn refresh is not in it, so that token's absence from captures is not
//! covered by the scrub.

use std::collections::{BTreeMap, HashMap};
use std::ffi::{OsStr, OsString};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use kata_crypto::SigningKey;
use kata_node_session::GatewaySliceGrant;
use kata_types::error::KataError;
use kata_types::execution_contract::{AgentTurnSpec, CredentialSource};
use kata_types::metering::CredentialMode;
use parking_lot::Mutex;

/// Remote-node identity and control-granted spend-slice map used by
/// `kata-worker connect` to authenticate model calls against `kata-gateway` /
/// `cloudflare/gateway/` using ONLY the node's own Ed25519 key (zero vendor
/// API keys or OAuth tokens on the worker host).
#[derive(Clone)]
pub struct RemoteGatewayContext {
    /// Node's own Ed25519 signing key.
    pub node_signing_key: SigningKey,
    /// Committed session incarnation from `ControlWelcome` (updated atomically
    /// if the node falls back from `LeaseLapsed` to a fresh `Hello`).
    pub node_incarnation: Arc<AtomicU64>,
    /// Per-attempt slice grants delivered by `kata-control` ahead of `Dispatch`.
    pub slices: Arc<Mutex<HashMap<String, GatewaySliceGrant>>>,
    /// Automatic `SliceRefill` requester backed by the active `kata-control` WS.
    pub refill_requester: Option<Arc<dyn kata_login_store::SliceRefillRequester>>,
    /// Optional Cloudflare Access Service Token headers when the gateway runs
    /// behind a Cloudflare Access Service Auth policy.
    pub cf_access: Option<kata_gateway_contract::CfAccessAuth>,
}

impl std::fmt::Debug for RemoteGatewayContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteGatewayContext")
            .field("node_incarnation", &self.node_incarnation)
            .finish_non_exhaustive()
    }
}

/// The worker environment the load reads: the process environment for
/// `env:<VAR>`, and kata's own logins directory. A struct so the composition's
/// cells point both at a fixture — the production caller constructs
/// [`Self::ambient`].
#[derive(Clone, Debug)]
pub struct AgentCredentialSource {
    /// Raw bytes, as the kernel hands them: a variable need not be UTF-8.
    env: BTreeMap<OsString, OsString>,
    /// kata's OWN logins directory (`kata_login_store::logins_dir`
    /// under the effective owner's home), which the BINARY names
    /// ([`Self::with_logins_dir`]): this crate never resolves a home itself.
    /// `None`, or a resolution that failed, refuses every `kata_login` source
    /// `credential_unavailable`.
    logins_dir: Option<crate::owner_home::KataLoginsDir>,
    /// The token issuer a ChatGPT login refreshes against: production issuer by
    /// default; a loopback mock only through the `test-support` seam.
    login_issuer: kata_login_store::Issuer,
    /// Optional credential-free Model Gateway binding populated by
    /// `kata-worker connect` after mutual Ed25519 handshake with `kata-control`.
    remote_gateway: Arc<OnceLock<RemoteGatewayContext>>,
    /// Configured Model Gateway URL (`--gateway-url` / `KATA_GATEWAY_URL`).
    /// When set, this execution node operates in strict zero-credential mode:
    /// it REFUSES to read or load ANY local provider API key or login file from
    /// disk or environment (even if `~/.config/kata/logins/` exists).
    strict_gateway_url: Arc<OnceLock<String>>,
    /// Latched once a remote Model Gateway slice grant is delivered on this
    /// worker so no subsequent attempt can silently fall back to local files.
    gateway_mode_latched: Arc<AtomicBool>,
}

/// Environment variable that pins a worker to strict zero-credential Model Gateway mode.
pub const ENV_GATEWAY_URL: &str = "KATA_GATEWAY_URL";

/// Optional environment toggle enabling authenticated WebSocket Responses
/// (`GET /v1/responses`) for gateway-routed OpenAI turns.
pub const ENV_GATEWAY_USE_WEBSOCKET: &str = "KATA_GATEWAY_USE_WEBSOCKET";

fn parse_strict_gateway_urls(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(|part| part.trim().trim_end_matches('/'))
        .filter(|part| !part.is_empty())
        .map(str::to_owned)
        .collect()
}

fn extract_gateway_url_from_env(env: &BTreeMap<OsString, OsString>) -> Option<String> {
    let raw = env
        .get(OsStr::new(ENV_GATEWAY_URL))
        .and_then(|v| v.to_str())?;
    let urls = parse_strict_gateway_urls(raw);
    if urls.is_empty() {
        None
    } else {
        Some(urls.join(","))
    }
}

impl AgentCredentialSource {
    /// The production source: the process environment for `env:<VAR>`
    /// lookups.
    ///
    /// The env map is captured at construction rather than read lazily so a
    /// test asserting "the loaded key came from exactly this value" does not
    /// race a sibling test's `set_var`. It is read as raw bytes (`vars_os`):
    /// a variable that is not UTF-8 — an `env:` key's or any other — neither
    /// panics the worker nor reaches a message;
    /// [`resolve_agent_credential`] refuses such a key by the variable's name.
    ///
    /// When `KATA_GATEWAY_URL` is set in the environment, strict zero-credential
    /// gateway mode is automatically latched at construction so local login
    /// files and vendor API keys are never read.
    #[must_use]
    pub fn ambient() -> Self {
        let env: BTreeMap<OsString, OsString> = std::env::vars_os().collect();
        let strict_gateway_url = Arc::new(OnceLock::new());
        if let Some(url) = extract_gateway_url_from_env(&env) {
            let _ = strict_gateway_url.set(url);
        }
        Self {
            env,
            logins_dir: None,
            login_issuer: kata_login_store::Issuer::default(),
            remote_gateway: Arc::new(OnceLock::new()),
            strict_gateway_url,
            gateway_mode_latched: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Name kata's own logins directory — the one place a `kata_login` source
    /// is read from. Each binary passes
    /// [`crate::owner_home::KataLoginsDir::resolve`], so the installed service,
    /// the CLI and a `kata-worker` daemon of one uid read the same files
    /// whatever their `HOME` says; an unresolved one refuses each `kata_login`
    /// naming why.
    #[must_use]
    pub fn with_logins_dir(mut self, logins_dir: crate::owner_home::KataLoginsDir) -> Self {
        self.logins_dir = Some(logins_dir);
        self
    }

    /// Configure a Model Gateway URL on this execution node, enforcing strict
    /// zero-credential posture (ADR 0003 §5 S3): this node will REFUSE to read
    /// or load any local provider API key or login file from disk or env, even
    /// if `~/.config/kata/logins/` exists.
    ///
    /// Replaces any ambient `KATA_GATEWAY_URL` captured at construction so an
    /// explicit CLI `--gateway-url` flag cleanly overrides the environment.
    #[must_use]
    pub fn with_gateway_url(mut self, gateway_url: impl Into<String>) -> Self {
        let urls = parse_strict_gateway_urls(&gateway_url.into());
        if !urls.is_empty() {
            let lock = OnceLock::new();
            let _ = lock.set(urls.join(","));
            self.strict_gateway_url = Arc::new(lock);
            self.gateway_mode_latched.store(true, Ordering::Release);
        }
        self
    }

    /// Enforce strict zero-credential Model Gateway mode at runtime (e.g. from
    /// `--gateway-url`). Supports one URL or a comma-separated allowlist for
    /// hybrid multi-gateway topologies (ADR 0009).
    pub fn enforce_gateway_url(&self, gateway_url: impl Into<String>) {
        let urls = parse_strict_gateway_urls(&gateway_url.into());
        if !urls.is_empty() {
            let _ = self.strict_gateway_url.set(urls.join(","));
            self.gateway_mode_latched.store(true, Ordering::Release);
        }
    }

    /// Whether this execution node is locked to zero-credential Model Gateway
    /// posture and MUST refuse every local provider credential or login file.
    #[must_use]
    pub fn is_zero_credential_gateway_enforced(&self) -> bool {
        self.strict_gateway_url.get().is_some()
            || self.gateway_mode_latched.load(Ordering::Acquire)
            || self
                .remote_gateway
                .get()
                .is_some_and(|ctx| ctx.cf_access.is_some())
    }

    /// Configured strict Model Gateway URL, if set.
    #[must_use]
    pub fn strict_gateway_url(&self) -> Option<&str> {
        self.strict_gateway_url.get().map(String::as_str)
    }

    /// Bind a remote Model Gateway context after `RemoteNodeClient::connect`
    /// succeeds. Calling once attaches the node's Ed25519 signing identity and
    /// live slice map without requiring any vendor credentials on the worker.
    pub fn bind_remote_gateway(&self, ctx: RemoteGatewayContext) {
        if ctx.cf_access.is_some() {
            self.gateway_mode_latched.store(true, Ordering::Release);
        }
        let _ = self.remote_gateway.set(ctx);
    }

    /// Resolve a credential-free Model Gateway slice grant for `attempt_id`.
    ///
    /// * Returns `Ok(Some(_))` when a control-granted slice exists for
    ///   `attempt_id` (zero local credential files or env keys touched).
    /// * Returns `Err(KataError::Validation("credential_unavailable: zero_credential_gateway_node: ..."))`
    ///   when strict zero-credential gateway mode is enforced (`--gateway-url` /
    ///   `KATA_GATEWAY_URL` / prior gateway slice) and no valid slice grant
    ///   exists or the grant's URL does not match the configured gateway.
    /// * Returns `Ok(None)` ONLY on standalone local workers with no gateway
    ///   configured.
    pub fn resolve_remote_gateway(
        &self,
        attempt_id: &str,
    ) -> Result<Option<ResolvedAgentCredential>, KataError> {
        let grant_opt = self
            .remote_gateway
            .get()
            .and_then(|ctx| ctx.slices.lock().remove(attempt_id).map(|g| (ctx, g)));
        let Some((ctx, grant)) = grant_opt else {
            if self.is_zero_credential_gateway_enforced() {
                return Err(KataError::Validation(format!(
                    "credential_unavailable: zero_credential_gateway_node: this execution node \
                     is configured with a Model Gateway URL ({}) and refuses to read any local \
                     provider API key or login file from disk or environment; attempt \
                     {attempt_id:?} arrived without a control-granted Model Gateway slice",
                    self.strict_gateway_url().unwrap_or("<gateway-mode>"),
                )));
            }
            return Ok(None);
        };

        self.gateway_mode_latched.store(true, Ordering::Release);
        let grant_url = grant.gateway_url.trim().trim_end_matches('/').to_owned();
        if grant_url.is_empty() {
            return Err(KataError::Validation(format!(
                "credential_unavailable: zero_credential_gateway_node: slice {:?} carries an \
                 empty gateway_url",
                grant.slice_id
            )));
        }
        if let Some(expected_raw) = self.strict_gateway_url() {
            let allowed = parse_strict_gateway_urls(expected_raw);
            if !allowed
                .iter()
                .any(|expected| gateway_urls_equivalent(&grant_url, expected))
            {
                return Err(KataError::Validation(format!(
                    "credential_unavailable: zero_credential_gateway_node: slice {:?} targets \
                     gateway {grant_url:?}, which does not match this node's configured gateway \
                     {expected_raw:?}",
                    grant.slice_id
                )));
            }
        }

        let login_mode = kata_gateway_contract::LoginMode::parse_str(&grant.login_mode)
            .ok_or_else(|| {
                KataError::Validation(format!(
                    "credential_unavailable: zero_credential_gateway_node: slice {:?} declared \
                     unknown gateway login_mode {:?}",
                    grant.slice_id, grant.login_mode
                ))
            })?;
        let use_websocket = grant_url.starts_with("ws://")
            || grant_url.starts_with("wss://")
            || self
                .env_value(ENV_GATEWAY_USE_WEBSOCKET)
                .and_then(OsStr::to_str)
                .is_some_and(|v| {
                    matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes")
                });
        // Never transmit Cloudflare Access Service Token secrets over plaintext
        // `http://` / `ws://` LAN or Tailscale residential gateways in hybrid
        // multi-gateway deployments.
        let cf_access = if grant_url.starts_with("https://") || grant_url.starts_with("wss://") {
            ctx.cf_access.clone()
        } else {
            None
        };
        let auth = kata_login_store::WorkerAuth::gateway(kata_login_store::GatewayAuthConfig {
            base_url: grant_url,
            slice_id: grant.slice_id,
            attempt_id: grant.attempt_id,
            node_incarnation: ctx.node_incarnation.load(Ordering::Acquire),
            login_mode,
            node_signing_key: ctx.node_signing_key.clone(),
            refill_requester: ctx.refill_requester.clone(),
            cf_access,
            use_websocket,
        });
        Ok(Some(ResolvedAgentCredential {
            turn_credential: Some(kata_types::agent::HarnessCredential::new(auth)),
            lifted: Vec::new(),
        }))
    }

    /// A source with `env` as its whole lookup table — the cell constructor; an
    /// ambient fallback would leak the host's real variables into a
    /// refusal-set proof.
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn for_test(env: BTreeMap<String, String>) -> Self {
        let raw_env: BTreeMap<OsString, OsString> = env
            .into_iter()
            .map(|(key, value)| (key.into(), value.into()))
            .collect();
        let strict_gateway_url = Arc::new(OnceLock::new());
        if let Some(url) = extract_gateway_url_from_env(&raw_env) {
            let _ = strict_gateway_url.set(url);
        }
        Self {
            env: raw_env,
            logins_dir: None,
            login_issuer: kata_login_store::Issuer::default(),
            remote_gateway: Arc::new(OnceLock::new()),
            strict_gateway_url,
            gateway_mode_latched: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Point a ChatGPT login's refresh at a loopback mock issuer — the
    /// rotation cells' seam; no production path names an issuer.
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn with_login_issuer(mut self, issuer: kata_login_store::Issuer) -> Self {
        self.login_issuer = issuer;
        self
    }

    /// One env lookup — the test source's map, or ambient's.
    fn env_value(&self, var: &str) -> Option<&OsStr> {
        self.env.get(OsStr::new(var)).map(OsString::as_os_str)
    }
}

/// The whole of one dispatch's resolution.
///
/// `Debug` is NOT derived: nothing debug-prints a credential.
pub struct ResolvedAgentCredential {
    /// The harness's credential, carried to the adapter in-process.
    pub turn_credential: Option<kata_types::agent::HarnessCredential>,
    /// The credential VALUES the load handed out — the API key, or the access
    /// token current at load — for the scrub.
    lifted: Vec<String>,
}

impl ResolvedAgentCredential {
    /// Every loaded secret this resolution hands the attempt, for
    /// [`kata_types::redaction::scrub_secret_values`]. A provider can echo any
    /// of these into an error, and a refusal reason or evidence line quoting it
    /// verbatim would land the credential in a durable `worker_reason` and the
    /// warn log — so every adapter-influenced string is scrubbed through this
    /// list first.
    ///
    /// The list holds VALUES, not names: the caller must never log or persist
    /// it.
    #[must_use]
    pub fn lifted_values(&self) -> Vec<String> {
        self.lifted.clone()
    }
}

/// Resolve the turn's declared credential into the harness's in-process
/// credential.
///
/// Runs BEFORE the container launch — a refusal here is `before_the_container`,
/// and is deliberately not folded into the adapter's own refusals because the
/// load is the WORKER's act.
///
/// kata's own ChatGPT login is refreshed here when it is inside the
/// refresh window (`kata_login_store`).
///
/// # Errors
/// [`KataError::Validation`] — `credential_undeclared`,
/// `credential_unavailable`, `credential_expired`.
pub fn resolve_agent_credential(
    turn: &AgentTurnSpec,
    source: &AgentCredentialSource,
) -> Result<ResolvedAgentCredential, KataError> {
    // ADR 0003 §5 S3: when a gateway URL is configured on this execution node,
    // strictly refuse to read ANY local provider API key or login file from disk
    // or environment — even if `~/.config/kata/logins/` or `env:<VAR>` exists!
    if source.is_zero_credential_gateway_enforced() {
        return Err(KataError::Validation(format!(
            "credential_unavailable: zero_credential_gateway_node: this execution node is \
             configured with a Model Gateway URL ({}) and refuses to load any local provider \
             credential or login file from disk or environment",
            source.strict_gateway_url().unwrap_or("<gateway-mode>"),
        )));
    }
    // The harness is served by the credential its turn names and nothing
    // else: a turn deserialized off the wire skipped the CHECK and the
    // assembly that refuse one naming none, so it is refused here, before the
    // container, by their name.
    let Some(reference) = turn.credential.as_ref() else {
        return Err(KataError::Validation(
            kata_types::execution_contract::harness_credential_undeclared(
                "the capsule's turn",
                turn.adapter,
            ),
        ));
    };
    match &reference.source {
        CredentialSource::EnvVar { var } => {
            let value = env_api_key(var, reference.mode, source)?;
            if !kata_login_store::WorkerAuth::is_sendable_api_key(value) {
                return Err(KataError::Validation(format!(
                    "credential_unavailable: `credential.source = \"env:{var}\"` holds a value \
                     the embedded harness cannot send: it sends the key as an HTTP header value, \
                     which admits no control character but a tab (a trailing newline, say) — \
                     the operator re-exports the key without it; kata never edits one"
                )));
            }
            Ok(ResolvedAgentCredential {
                turn_credential: Some(kata_types::agent::HarnessCredential::new(
                    kata_login_store::WorkerAuth::api_key(turn.adapter, value.to_owned()),
                )),
                lifted: vec![value.to_owned()],
            })
        }
        CredentialSource::KataLogin => resolve_kata_login(
            turn.adapter,
            reference.mode,
            turn.provider.as_deref(),
            source,
        ),
    }
}

/// Compare two gateway base URLs allowing `http://`<->`ws://` and
/// `https://`<->`wss://` scheme equivalence for the same host/path.
fn gateway_urls_equivalent(a: &str, b: &str) -> bool {
    fn normalize(url: &str) -> String {
        let trimmed = url.trim().trim_end_matches('/');
        if let Some(rest) = trimmed.strip_prefix("wss://") {
            format!("https://{rest}")
        } else if let Some(rest) = trimmed.strip_prefix("ws://") {
            format!("http://{rest}")
        } else {
            trimmed.to_owned()
        }
    }
    normalize(a) == normalize(b)
}

/// An `env:<VAR>` API key's value, with the name and the mode judged first.
///
/// The name is judged here and not only at CHECK
/// (`CredentialSource::from_declared`): this reference arrives on a
/// deserialized capsule, which skips that parse.
///
/// A value that is not UTF-8 refuses `credential_unavailable` naming the
/// variable and never the value: the harness's model clients take the key as
/// text.
fn env_api_key<'a>(
    var: &str,
    mode: CredentialMode,
    source: &'a AgentCredentialSource,
) -> Result<&'a str, KataError> {
    if let Some(why) = kata_types::execution_contract::credential_env_refusal(var) {
        return Err(KataError::Validation(format!(
            "credential_undeclared: {why}"
        )));
    }
    if mode != CredentialMode::ApiKey {
        return Err(KataError::Validation(format!(
            "credential_undeclared: `credential.source = \"env:{var}\"` admits only \
             `mode = \"api_key\"` — an environment variable carries an API key, never a \
             subscription; declared mode `{}`",
            mode.as_label(),
        )));
    }
    let value = source.env_value(var).ok_or_else(|| {
        KataError::Validation(format!(
            "credential_unavailable: `credential.source = \"env:{var}\"` names a variable \
             this worker's environment does not define — the operator exports the key to the \
             worker; kata never invents one"
        ))
    })?;
    value.to_str().ok_or_else(|| {
        KataError::Validation(format!(
            "credential_unavailable: `credential.source = \"env:{var}\"` holds a value that is \
             not UTF-8, and kata carries a key only as text — the operator re-exports the key \
             as UTF-8; kata never edits one"
        ))
    })
}

/// kata's OWN login for a harness turn: the file for the kind's provider and the
/// declared mode, read from the logins directory the binary named
/// ([`AgentCredentialSource::with_logins_dir`]) and from nowhere else — never
/// another tool's login file. A ChatGPT login inside
/// nanocode's refresh window is refreshed here, before the container, under the
/// store's `flock` (`kata_login_store`); one still expired after
/// that refresh refuses `credential_expired`. Every other failure — no logins
/// directory named, one the binary could not resolve, the file absent, a
/// directory or file that is not
/// owner-only, a store kata did not write, no completed login, an Anthropic
/// subscription (no kata Claude login in this build) — refuses
/// `credential_unavailable` naming the `kata login` command that writes it.
fn resolve_kata_login(
    adapter: kata_types::agent::AdapterKind,
    mode: CredentialMode,
    provider: Option<&kata_types::agent::AgentProviderConfig>,
    source: &AgentCredentialSource,
) -> Result<ResolvedAgentCredential, KataError> {
    let logins_dir = match &source.logins_dir {
        Some(crate::owner_home::KataLoginsDir::Resolved(dir)) => dir,
        Some(crate::owner_home::KataLoginsDir::Unresolved(error)) => {
            return Err(KataError::Validation(format!(
                "credential_unavailable: `credential.source = \"kata_login\"` loads kata's own \
                 login for adapter `{adapter}` from the effective owner's home, and this worker \
                 could not resolve it: {error} — kata never reads another tool's login in its \
                 place",
                adapter = adapter.as_label(),
                error = error_chain(error.as_ref()),
            )));
        }
        None => {
            return Err(KataError::Validation(format!(
                "credential_unavailable: `credential.source = \"kata_login\"` loads kata's own \
                 login for adapter `{adapter}`, and this worker names no kata logins directory \
                 to load it from — kata never reads another tool's login in its place",
                adapter = adapter.as_label(),
            )));
        }
    };
    let loaded = kata_login_store::load_for_provider(
        logins_dir,
        adapter,
        mode,
        provider,
        &source.login_issuer,
    )
    .map_err(|error| {
        KataError::Validation(format!(
            "{refusal}: `credential.source = \"kata_login\"` for adapter `{adapter}`: \
             {error}",
            refusal = error.refusal(),
            adapter = adapter.as_label(),
        ))
    })?;
    Ok(ResolvedAgentCredential {
        turn_credential: Some(kata_types::agent::HarnessCredential::new(loaded.auth)),
        lifted: loaded.scrub,
    })
}

/// `error` and each of its sources, `: `-joined.
fn error_chain(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        text.push_str(": ");
        text.push_str(&cause.to_string());
        source = cause.source();
    }
    text
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use smol_str::SmolStr;

    use super::*;
    use kata_types::agent::AdapterKind;
    use kata_types::execution_contract::{
        AgentTurnSpec, ArtifactId, CredentialSource, TurnCredentialRef,
    };
    use kata_types::primitives::ContentHash;

    fn artifact(byte: u8) -> ArtifactId {
        ArtifactId(ContentHash::new([byte; 32]))
    }

    fn turn(adapter: AdapterKind, mode: CredentialMode, source: CredentialSource) -> AgentTurnSpec {
        AgentTurnSpec {
            adapter,
            provider: None,
            model: None,
            reasoning_effort: None,
            output_schema: None,
            prompt: artifact(0x11),
            credential: Some(TurnCredentialRef { mode, source }),
            env: std::collections::BTreeMap::new(),
        }
    }

    #[test]
    fn a_missing_env_var_refuses_credential_unavailable() {
        let source = AgentCredentialSource::for_test(BTreeMap::new());
        let error = resolve_agent_credential(
            &turn(
                AdapterKind::NanocodeOpenai,
                CredentialMode::ApiKey,
                CredentialSource::EnvVar {
                    var: SmolStr::new("ABSENT_KEY"),
                },
            ),
            &source,
        )
        .map(|_| ())
        .expect_err("a missing env var refuses");
        assert!(
            error.to_string().contains("credential_unavailable"),
            "the refusal is named: {error}"
        );
        assert!(
            error.to_string().contains("env:ABSENT_KEY"),
            "the refusal names the declared source: {error}"
        );
    }

    #[test]
    fn a_subscription_mode_pairing_wrong_for_env_is_undeclared() {
        let source = AgentCredentialSource::for_test(BTreeMap::new());
        let error = resolve_agent_credential(
            &turn(
                AdapterKind::NanocodeOpenai,
                CredentialMode::Subscription,
                CredentialSource::EnvVar {
                    var: SmolStr::new("K"),
                },
            ),
            &source,
        )
        .map(|_| ())
        .expect_err("subscription + env: refuses");
        assert!(
            error.to_string().contains("credential_undeclared"),
            "the refusal is named: {error}"
        );
    }

    /// An `env:<VAR>` name that arrives through a DESERIALIZED capsule
    /// (no `from_declared` parse in front of it) is judged here, before the
    /// lift, by the same rule the declared channel applies. The source map
    /// carries the name so the cell proves the refusal is the name check, not
    /// a missing value.
    #[test]
    fn a_deserialized_env_source_refuses_malformed_and_plumbing_owned_names() {
        for var in [
            "BAD-NAME",
            "TWO=ONE",
            "9LEADING",
            "HAS\0NUL",
            "",
            "PATH",
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "http_proxy",
            "https_proxy",
            "ALL_PROXY",
            "all_proxy",
            "NO_PROXY",
            "no_proxy",
            "HOME",
            "XDG_RUNTIME_DIR",
        ] {
            let mut env = BTreeMap::new();
            env.insert(
                var.to_owned(),
                "the-value-is-present-so-only-the-name-can-refuse".to_owned(),
            );
            let source = AgentCredentialSource::for_test(env);
            let error = resolve_agent_credential(
                &turn(
                    AdapterKind::NanocodeOpenai,
                    CredentialMode::ApiKey,
                    CredentialSource::EnvVar {
                        var: SmolStr::new(var),
                    },
                ),
                &source,
            )
            .map(|_| ())
            .expect_err("a deserialized `env:` name that CHECK would refuse refuses at the lift");
            assert!(
                error.to_string().contains("credential_undeclared"),
                "{var}: the refusal is named `credential_undeclared`: {error}"
            );
        }
    }

    /// **A nanocode turn that carries no credential is refused before the
    /// container, `credential_undeclared`, naming its login.** A capsule
    /// deserialized off the wire skips the CHECK and the assembly that refuse a
    /// nanocode block declaring none; the embedded harness runs in the worker
    /// on the credential the turn names and nothing else, so the resolver
    /// refuses the turn before anything launches, by the CHECK's name.
    ///
    /// **Would red if:** the resolver let a nanocode turn with no credential
    /// through (watched: the turn launched and the adapter refused it inside
    /// the turn, naming no login).
    #[test]
    fn a_nanocode_turn_with_no_credential_is_refused_before_the_container() {
        let source = AgentCredentialSource::for_test(BTreeMap::new());
        for adapter in AdapterKind::ALL {
            let mut spec = turn(
                adapter,
                CredentialMode::ApiKey,
                CredentialSource::EnvVar {
                    var: SmolStr::new("UNUSED"),
                },
            );
            spec.credential = None;
            let login = match adapter {
                AdapterKind::NanocodeOpenai => "`kata-worker login openai`",
                AdapterKind::NanocodeAnthropic => "`kata-worker login anthropic --api-key`",
                AdapterKind::NanocodeAntigravity => "`kata-worker login google`",
            };
            let refusal = resolve_agent_credential(&spec, &source)
                .err()
                .unwrap_or_else(|| panic!("{}: resolved", adapter.as_label()))
                .to_string();
            assert!(
                refusal.contains("credential_undeclared:")
                    && refusal.contains(&format!("adapter `{}`", adapter.as_label()))
                    && refusal.contains(login),
                "{}: refused by name, naming its login: {refusal}",
                adapter.as_label()
            );
        }
    }

    /// **`env:` on a nanocode kind is carried in-process.** Both nanocode kinds
    /// load an `env:<VAR>` key into a `HarnessCredential` holding the
    /// provider's `HarnessAuth` arm; the value is in `lifted`, so every
    /// adapter-influenced string is scrubbed of it.
    ///
    /// **Would red if:** a kind's key landed in the other provider's arm, or
    /// left the scrub set.
    #[test]
    fn an_env_credential_on_a_nanocode_kind_is_carried_in_process() {
        const KEY: &str = "sk-capsule-must-not-see";
        let mut env = BTreeMap::new();
        env.insert("NANOCODE_TEST_KEY".to_owned(), KEY.to_owned());
        let source = AgentCredentialSource::for_test(env);
        let declared = CredentialSource::EnvVar {
            var: SmolStr::new("NANOCODE_TEST_KEY"),
        };
        for adapter in AdapterKind::ALL {
            let spec = turn(adapter, CredentialMode::ApiKey, declared.clone());
            let resolved = resolve_agent_credential(&spec, &source)
                .unwrap_or_else(|error| panic!("{}: env: loads: {error}", adapter.as_label()));
            assert_eq!(resolved.lifted, vec![KEY.to_owned()], "scrubbed of the key");
            let Some(harness) = resolved.turn_credential.as_ref() else {
                panic!("{}: the in-process carrier", adapter.as_label());
            };
            let auth = harness
                .downcast_ref::<kata_login_store::WorkerAuth>()
                .expect("the carrier holds the adapter's WorkerAuth");
            match (adapter, auth) {
                (AdapterKind::NanocodeOpenai, kata_login_store::WorkerAuth::OpenAiApiKey(key))
                | (
                    AdapterKind::NanocodeAnthropic,
                    kata_login_store::WorkerAuth::AnthropicApiKey(key),
                )
                | (
                    AdapterKind::NanocodeAntigravity,
                    kata_login_store::WorkerAuth::GoogleApiKey(key),
                ) => assert_eq!(key, KEY),
                (adapter, auth) => {
                    panic!("{}: the other provider's arm: {auth:?}", adapter.as_label())
                }
            }
        }
    }

    /// **A nanocode kind lifts exactly `kata_login` and `env:<VAR>`, and a
    /// worker that names no logins directory loads no `kata_login`.**
    /// `kata_login` refuses `credential_unavailable` (this source names no kata
    /// logins directory), on both modes the source pairs with; and `env:` under
    /// `subscription` is `credential_undeclared`.
    ///
    /// **Would red if:** `kata_login` resolved to anything on a worker with no
    /// logins directory.
    #[test]
    fn a_nanocode_kind_lifts_only_kata_login_and_env() {
        for adapter in [AdapterKind::NanocodeOpenai, AdapterKind::NanocodeAnthropic] {
            for mode in [CredentialMode::ApiKey, CredentialMode::Subscription] {
                let spec = turn(adapter, mode, CredentialSource::KataLogin);
                let error = resolve_agent_credential(
                    &spec,
                    &AgentCredentialSource::for_test(BTreeMap::new()),
                )
                .err()
                .unwrap_or_else(|| panic!("{}: kata_login loads nothing", adapter.as_label()))
                .to_string();
                assert!(error.contains("credential_unavailable"), "{error}");
                assert!(error.contains("kata_login"), "{error}");
            }
            let mut env = BTreeMap::new();
            env.insert("NANOCODE_TEST_KEY".to_owned(), "sk-x".to_owned());
            let spec = turn(
                adapter,
                CredentialMode::Subscription,
                CredentialSource::EnvVar {
                    var: SmolStr::new("NANOCODE_TEST_KEY"),
                },
            );
            let error = resolve_agent_credential(&spec, &AgentCredentialSource::for_test(env))
                .err()
                .expect("env: under subscription")
                .to_string();
            assert!(error.contains("credential_undeclared"), "{error}");
        }
    }

    /// **A nanocode kind's `env:` key is refused exactly when no HTTP header
    /// value carries it.** For both kinds, a value with each ASCII byte inside
    /// it, and three values a header carries though they look wrong (empty,
    /// spaced, non-ASCII): the lift refuses `credential_unavailable` exactly for
    /// a byte below 0x20 other than a horizontal tab, and for 0x7F, the rule
    /// spelled here byte by byte rather than by the header type the lift asks;
    /// every other value lifts into the in-process carrier. No refusal names
    /// the value.
    ///
    /// **Would red if:** the lift refused a value a header carries (a tab, a
    /// space, an empty or non-ASCII key) or handed on one it cannot (a newline,
    /// a NUL, DEL).
    #[test]
    fn a_nanocode_env_key_is_refused_exactly_when_no_header_carries_it() {
        let mut values: Vec<(String, bool)> = (0u8..=0x7f)
            .map(|byte| {
                let refused = (byte < 0x20 && byte != b'\t') || byte == 0x7f;
                (format!("key{}end", char::from(byte)), refused)
            })
            .collect();
        values.extend(
            ["", " spaced key ", "kéy"]
                .into_iter()
                .map(|value| (value.to_owned(), false)),
        );
        for adapter in [AdapterKind::NanocodeOpenai, AdapterKind::NanocodeAnthropic] {
            let spec = turn(
                adapter,
                CredentialMode::ApiKey,
                CredentialSource::EnvVar {
                    var: SmolStr::new("NANOCODE_TEST_KEY"),
                },
            );
            for (value, refused) in &values {
                let env = BTreeMap::from([("NANOCODE_TEST_KEY".to_owned(), value.clone())]);
                let lifted = resolve_agent_credential(&spec, &AgentCredentialSource::for_test(env));
                match (lifted, refused) {
                    (Err(error), true) => {
                        let error = error.to_string();
                        assert!(
                            error.starts_with("validation error: credential_unavailable:")
                                && error.contains("env:NANOCODE_TEST_KEY"),
                            "{}: {value:?}: {error}",
                            adapter.as_label()
                        );
                        assert!(!error.contains(value.as_str()), "{error}");
                    }
                    (Ok(resolved), false) => assert!(
                        resolved.turn_credential.is_some(),
                        "{}: {value:?} lifts into the in-process carrier",
                        adapter.as_label()
                    ),
                    (lifted, _) => panic!(
                        "{}: {value:?} (a header carries it: {}): {:?}",
                        adapter.as_label(),
                        !refused,
                        lifted.map(|_| "lifted").map_err(|error| error.to_string())
                    ),
                }
            }
        }
    }

    /// Write one of kata's login files as `kata login` leaves it — a 0700
    /// directory, a 0600 file — with std alone, so a cell's witness does not
    /// share the code that reads it back.
    fn write_kata_login(logins: &std::path::Path, name: &str, bytes: &str) {
        use std::io::Write as _;
        use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(logins)
            .expect("the logins dir");
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(logins.join(name))
            .and_then(|mut file| file.write_all(bytes.as_bytes()))
            .expect("the login file");
    }

    /// The bearer an OpenAI harness credential presents to the model provider.
    fn openai_bearer(resolved: &ResolvedAgentCredential) -> String {
        let Some(harness) = resolved.turn_credential.as_ref() else {
            panic!("the in-process carrier");
        };
        let auth = harness
            .downcast_ref::<kata_login_store::WorkerAuth>()
            .expect("the WorkerAuth carrier");
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(auth.resolve_http_auth())
            .expect("resolved OpenAI HTTP auth")
            .bearer_token()
            .expect("OpenAI bearer token")
            .to_owned()
    }

    /// **kata's own login is read from the logins directory the binary named,
    /// never from the environment.** The environment holds `OPENAI_API_KEY`.
    /// With the owner's logins directory named, the turn's bearer is the
    /// owner's key; with none named, the turn refuses `credential_unavailable`;
    /// and a subscription, whose file the owner never wrote, refuses naming
    /// `kata login openai`. A decoy kata API key lies under another home's
    /// `.config/kata/logins`, but nothing names that home (not the source's
    /// environment map, not `HOME`, not `with_logins_dir`), so the cell does
    /// not show another home's login unread.
    ///
    /// **Would red if:** the load fell back to the environment, or loaded with
    /// no directory named.
    #[test]
    fn a_kata_login_is_resolved_from_the_owner_home_only() {
        let home_dir = tempfile::tempdir().unwrap();
        let home = home_dir.path().to_path_buf();
        write_kata_login(
            &kata_login_store::logins_dir(&home),
            "openai-api-key",
            "sk-home-decoy\n",
        );
        let owner = tempfile::tempdir().unwrap();
        let logins = kata_login_store::logins_dir(owner.path());
        write_kata_login(&logins, "openai-api-key", "sk-owner\n");
        let env = BTreeMap::from([("OPENAI_API_KEY".to_owned(), "sk-env-decoy".to_owned())]);
        let api_key = turn(
            AdapterKind::NanocodeOpenai,
            CredentialMode::ApiKey,
            CredentialSource::KataLogin,
        );

        let named = AgentCredentialSource::for_test(env.clone())
            .with_logins_dir(crate::owner_home::KataLoginsDir::Resolved(logins.clone()));
        let resolved = resolve_agent_credential(&api_key, &named).expect("the owner's key loads");
        assert_eq!(openai_bearer(&resolved), "sk-owner");
        assert_eq!(resolved.lifted, ["sk-owner"], "scrubbed of exactly the key");

        let unnamed = AgentCredentialSource::for_test(env);
        let error = resolve_agent_credential(&api_key, &unnamed)
            .err()
            .expect("no logins directory, no login")
            .to_string();
        assert!(error.contains("credential_unavailable"), "{error}");
        assert!(error.contains("names no kata logins directory"), "{error}");
        assert!(!error.contains("sk-"), "{error}");

        let subscription = turn(
            AdapterKind::NanocodeOpenai,
            CredentialMode::Subscription,
            CredentialSource::KataLogin,
        );
        let error = resolve_agent_credential(&subscription, &named)
            .err()
            .expect("the owner never logged in to ChatGPT")
            .to_string();
        assert!(error.contains("credential_unavailable"), "{error}");
        assert!(error.contains("run `kata-worker login openai`"), "{error}");
        assert!(error.contains(&logins.display().to_string()), "{error}");
    }

    /// **An unresolved owner home refuses only `kata_login`, naming why.** A
    /// source whose binary could not resolve the effective owner's home (here
    /// an account lookup that failed with `EIO`) refuses a `kata_login` turn
    /// `credential_unavailable` naming the resolution's error and its source,
    /// under both modes; the same source still lifts an `env:` key for the same
    /// kind, so a worker without an owner home keeps serving every other
    /// source.
    ///
    /// **Would red if:** an unresolved directory refused as if none were named
    /// (the operator would not learn why), or refused a non-`kata_login`
    /// source.
    #[test]
    fn an_unresolved_owner_home_refuses_only_kata_login_naming_why() {
        let unresolved = crate::owner_home::KataLoginsDir::Unresolved(std::sync::Arc::new(
            crate::owner_home::OwnerHomeError::AccountLookup {
                uid: 4242,
                source: nix::Error::EIO,
            },
        ));
        let env = BTreeMap::from([("KATA_TEST_OPENAI_KEY".to_owned(), "sk-env".to_owned())]);
        let source = AgentCredentialSource::for_test(env).with_logins_dir(unresolved);
        for mode in [CredentialMode::ApiKey, CredentialMode::Subscription] {
            let spec = turn(
                AdapterKind::NanocodeOpenai,
                mode,
                CredentialSource::KataLogin,
            );
            let error = resolve_agent_credential(&spec, &source)
                .err()
                .expect("no owner home, no kata login")
                .to_string();
            assert!(error.contains("credential_unavailable"), "{error}");
            assert!(
                error.contains("could not resolve it: resolving the effective Kata owner account (uid 4242): EIO"),
                "{error}"
            );
        }
        let spec = turn(
            AdapterKind::NanocodeOpenai,
            CredentialMode::ApiKey,
            CredentialSource::EnvVar {
                var: "KATA_TEST_OPENAI_KEY".into(),
            },
        );
        let resolved =
            resolve_agent_credential(&spec, &source).expect("an env: key needs no owner home");
        assert_eq!(openai_bearer(&resolved), "sk-env");
    }

    /// The variable whose value the non-UTF-8 cell plants as an `env:` key.
    const NON_UTF8_KEY_VAR: &str = "KATA_NON_UTF8_TEST_KEY";
    /// The variable whose value the non-UTF-8 cell plants as no credential at all.
    const NON_UTF8_OTHER_VAR: &str = "KATA_NON_UTF8_TEST_OTHER";
    /// Marks the re-exec'd child run, holding its data directory.
    const NON_UTF8_CHILD: &str = "KATA_NON_UTF8_TEST_CHILD";

    /// **A worker whose environment holds a variable that is not UTF-8 admits
    /// its capsule route, refuses an `env:` key holding one by the VARIABLE's
    /// name, and never prints the value.** The cell re-execs this test binary
    /// with two planted non-UTF-8 values — an `env:` key and a variable no
    /// source names — because the workspace denies the `unsafe` `set_var`. The
    /// child admits the capsule route on a fresh data directory (no provider is
    /// declared, so it refuses `oci_provider_undeclared` before it opens
    /// anything there) and lifts the key for every adapter kind from the
    /// ambient source. The parent then reads the outcome out of the process:
    /// the child exited zero with no panic, each refusal it printed is
    /// `credential_unavailable` naming `env:KATA_NON_UTF8_TEST_KEY`, and the
    /// planted marker appears in neither its stdout nor its stderr — so no
    /// refusal text a caller records holds it.
    ///
    /// **Would red if:** the source read the environment through
    /// `std::env::vars()` (it panics on the first such variable at admission,
    /// printing the value), or refused the key under another name or printed
    /// its value.
    #[test]
    fn a_non_utf8_environment_admits_and_refuses_the_key_by_name_without_its_value() {
        use std::os::unix::ffi::OsStrExt;

        const KEY_VALUE: &[u8] = b"sk-u22-PLANTED\xff";
        const OTHER_VALUE: &[u8] = b"u22-other-PLANTED\xfe";
        const MARKER: &[u8] = b"PLANTED";

        if let Some(data_dir) = std::env::var_os(NON_UTF8_CHILD) {
            return non_utf8_child(&PathBuf::from(data_dir));
        }
        let root = tempfile::tempdir().expect("a scratch root");
        let data_dir = root.path().join("data");
        std::fs::create_dir(&data_dir).expect("the data directory");
        let test = format!(
            "{}::a_non_utf8_environment_admits_and_refuses_the_key_by_name_without_its_value",
            module_path!()
                .split_once("::")
                .map_or(module_path!(), |(_, path)| path)
        );
        let mut child = std::process::Command::new(
            std::env::current_exe().expect("the test binary's own path"),
        );
        child
            .args(["--exact", &test, "--nocapture", "--test-threads", "1"])
            .env(NON_UTF8_CHILD, &data_dir)
            .env(NON_UTF8_KEY_VAR, std::ffi::OsStr::from_bytes(KEY_VALUE))
            .env(NON_UTF8_OTHER_VAR, std::ffi::OsStr::from_bytes(OTHER_VALUE));
        for key in crate::provider_store::NODE_PROVIDER_ENV_KEYS {
            child.env_remove(key);
        }
        let output = child.output().expect("the child test run spawns");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success() && !stderr.contains("panicked"),
            "the child run must exit zero without a panic (exit {:?})\n--- stdout ---\n{stdout}\n\
             --- stderr ---\n{stderr}",
            output.status.code(),
        );
        for (stream, bytes) in [("stdout", &output.stdout), ("stderr", &output.stderr)] {
            assert!(
                !bytes.windows(MARKER.len()).any(|window| window == MARKER),
                "the child's {stream} holds a planted value:\n{}",
                String::from_utf8_lossy(bytes)
            );
        }
        let refusals = stdout
            .lines()
            .filter(|line| line.starts_with("refusal: "))
            .collect::<Vec<_>>();
        assert_eq!(
            refusals.len(),
            AdapterKind::ALL.len(),
            "one printed refusal per adapter kind:\n{stdout}"
        );
        for line in refusals {
            assert!(
                line.starts_with(
                    "refusal: validation error: credential_unavailable: `credential.source = \
                     \"env:KATA_NON_UTF8_TEST_KEY\"` holds a value that is not UTF-8"
                ),
                "{line}"
            );
        }
    }

    /// The re-exec'd half of the non-UTF-8 cell: every step the worker takes
    /// with this environment, each refusal printed for the parent to scan.
    fn non_utf8_child(data_dir: &std::path::Path) {
        let refused = crate::capsule_route::CapsuleRoute::admit_for(
            data_dir,
            crate::owner_home::KataLoginsDir::Resolved(PathBuf::from("/nonexistent/logins")),
        )
        .map(|_| ())
        .expect_err("no provider is declared, so the admission refuses");
        println!("admission: {refused}");
        assert!(
            refused
                .to_string()
                .contains(crate::capsule_route::OCI_PROVIDER_UNDECLARED),
            "{refused}"
        );
        let source = AgentCredentialSource::ambient();
        for adapter in AdapterKind::ALL {
            let error = resolve_agent_credential(
                &turn(
                    adapter,
                    CredentialMode::ApiKey,
                    CredentialSource::EnvVar {
                        var: SmolStr::new(NON_UTF8_KEY_VAR),
                    },
                ),
                &source,
            )
            .map(|_| ())
            .expect_err("a key that is not UTF-8 refuses");
            println!("refusal: {error}");
        }
    }

    /// **Strict zero-credential execution node posture (ADR 0003 §5 S3):**
    /// plants decoy login files under a temp `XDG_CONFIG_HOME/kata/logins` AND
    /// decoy env API keys, configures `AgentCredentialSource` with a gateway URL
    /// (`with_gateway_url` and `KATA_GATEWAY_URL`), and proves:
    /// 1. Without a slice grant, both `resolve_remote_gateway` and
    ///    `resolve_agent_credential` refuse `zero_credential_gateway_node`
    ///    WITHOUT ever reading or leaking any decoy login file or env key.
    /// 2. With a mismatched slice `gateway_url`, `resolve_remote_gateway`
    ///    refuses `zero_credential_gateway_node`.
    /// 3. With a valid slice grant, runs a gateway-routed model call through a
    ///    real local Ed25519-verifying gateway proxy + mock upstream + SQLite
    ///    mark DB, asserting the decoy login file was NEVER used/modified AND
    ///    the gateway injected the real upstream credential + recorded the mark!
    #[tokio::test]
    async fn strict_zero_credential_gateway_node_refuses_decoy_logins_and_routes_via_gateway() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let _ = rustls::crypto::ring::default_provider().install_default();
        let tmp = tempfile::tempdir().expect("tempdir");
        let xdg_dir = tmp.path().join("xdg");
        let decoy_logins_dir = xdg_dir.join("kata").join("logins");
        let decoy_anth_content = "sk-ant-DECOY-LOCAL-LOGIN-NEVER-USE\n";
        let decoy_oai_content = "sk-oai-DECOY-LOCAL-LOGIN-NEVER-USE\n";
        write_kata_login(&decoy_logins_dir, "anthropic-api-key", decoy_anth_content);
        write_kata_login(&decoy_logins_dir, "openai-api-key", decoy_oai_content);
        let decoy_anth_path = decoy_logins_dir.join("anthropic-api-key");
        let decoy_mtime_before = std::fs::metadata(&decoy_anth_path)
            .unwrap()
            .modified()
            .unwrap();

        // Start mock upstream server capturing injected headers.
        let upstream_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        let upstream_seen_key = Arc::new(Mutex::new(String::new()));
        let up_key_cap = Arc::clone(&upstream_seen_key);
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = upstream_listener.accept().await {
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let text = String::from_utf8_lossy(&buf[..n]);
                for line in text.lines() {
                    if let Some((k, v)) = line.split_once(':')
                        && k.eq_ignore_ascii_case("x-api-key")
                    {
                        *up_key_cap.lock() = v.trim().to_owned();
                    }
                }
                let body = r#"{"id":"msg_real","type":"message","usage":{"input_tokens":14,"output_tokens":6}}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        // Start local Ed25519-verifying gateway server writing durable marks to SQLite.
        let gw_db_path = tmp.path().join("gateway-marks.db");
        {
            let conn = rusqlite::Connection::open(&gw_db_path).unwrap();
            conn.execute(
                "CREATE TABLE marks (slice_id TEXT NOT NULL, attempt_id TEXT NOT NULL, status TEXT NOT NULL, tokens INTEGER NOT NULL)",
                [],
            )
            .unwrap();
        }
        let gw_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gw_addr = gw_listener.local_addr().unwrap();
        let gw_url = format!("http://{gw_addr}");
        let node_sk = SigningKey::from_seed([91u8; 32]);
        let expected_vk = node_sk.verifying_key();
        let gw_db_for_srv = gw_db_path.clone();
        let gw_saw_client_auth = Arc::new(AtomicBool::new(false));
        let gw_auth_flag = Arc::clone(&gw_saw_client_auth);
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = gw_listener.accept().await {
                let mut raw = Vec::new();
                let mut chunk = [0u8; 4096];
                let split = loop {
                    let n = sock.read(&mut chunk).await.unwrap_or(0);
                    assert!(n > 0, "eof before http headers");
                    raw.extend_from_slice(&chunk[..n]);
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos;
                    }
                };
                let head = String::from_utf8_lossy(&raw[..split]).into_owned();
                let mut hdrs = HashMap::<String, String>::new();
                for line in head.lines().skip(1) {
                    if let Some((k, v)) = line.split_once(':') {
                        hdrs.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
                    }
                }
                let content_len: usize = hdrs
                    .get("content-length")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0);
                while raw.len() < split + 4 + content_len {
                    let n = sock.read(&mut chunk).await.unwrap_or(0);
                    assert!(n > 0, "eof before full http body");
                    raw.extend_from_slice(&chunk[..n]);
                }
                let body = &raw[split + 4..split + 4 + content_len];
                if hdrs.contains_key("x-api-key") || hdrs.contains_key("authorization") {
                    gw_auth_flag.store(true, Ordering::SeqCst);
                }
                // Verify Ed25519 node signature over canonical preimage.
                let slice_id = hdrs.get(kata_gateway_contract::HEADER_SLICE_ID).unwrap();
                let attempt_id = hdrs.get(kata_gateway_contract::HEADER_ATTEMPT_ID).unwrap();
                let inc: u64 = hdrs
                    .get(kata_gateway_contract::HEADER_NODE_INCARNATION)
                    .unwrap()
                    .parse()
                    .unwrap();
                let ts: u64 = hdrs
                    .get(kata_gateway_contract::HEADER_NODE_TIMESTAMP)
                    .unwrap()
                    .parse()
                    .unwrap();
                let sig_hex = hdrs.get(kata_gateway_contract::HEADER_NODE_SIG).unwrap();
                let sig_arr: [u8; 64] = hex::decode(sig_hex).unwrap().try_into().unwrap();
                let body_sha = {
                    use sha2::Digest as _;
                    hex::encode(sha2::Sha256::digest(body))
                };
                let preimage = kata_gateway_contract::node_request_signing_bytes(
                    "POST",
                    "/v1/messages",
                    slice_id,
                    attempt_id,
                    inc,
                    ts,
                    &body_sha,
                );
                expected_vk
                    .verify(&preimage, &kata_crypto::Signature::from_bytes(sig_arr))
                    .expect("gateway verifies node Ed25519 signature");

                // Forward to mock upstream injecting the REAL gateway-held API key!
                let mut up = tokio::net::TcpStream::connect(upstream_addr).await.unwrap();
                let up_req = format!(
                    "POST /v1/messages HTTP/1.1\r\nHost: {upstream_addr}\r\nContent-Type: application/json\r\nx-api-key: sk-ant-REAL-GATEWAY-INJECTED-KEY\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                up.write_all(up_req.as_bytes()).await.unwrap();
                up.write_all(body).await.unwrap();
                let mut up_resp = Vec::new();
                let _ = up.read_to_end(&mut up_resp).await;

                // Record durable mark in SQLite.
                let conn = rusqlite::Connection::open(&gw_db_for_srv).unwrap();
                conn.execute(
                    "INSERT INTO marks (slice_id, attempt_id, status, tokens) VALUES (?1, ?2, 'completed', 20)",
                    rusqlite::params![slice_id, attempt_id],
                )
                .unwrap();

                let _ = sock.write_all(&up_resp).await;
            }
        });

        // Build AgentCredentialSource with BOTH decoy env keys, decoy XDG_CONFIG_HOME,
        // decoy logins_dir, AND `KATA_GATEWAY_URL` enforcing strict zero-credential posture!
        let env = BTreeMap::from([
            ("XDG_CONFIG_HOME".to_owned(), xdg_dir.display().to_string()),
            (
                "ANTHROPIC_API_KEY".to_owned(),
                "sk-ant-DECOY-ENV-NEVER-USE".to_owned(),
            ),
            (
                "OPENAI_API_KEY".to_owned(),
                "sk-oai-DECOY-ENV-NEVER-USE".to_owned(),
            ),
            (ENV_GATEWAY_URL.to_owned(), gw_url.clone()),
        ]);
        let source = AgentCredentialSource::for_test(env).with_logins_dir(
            crate::owner_home::KataLoginsDir::Resolved(decoy_logins_dir.clone()),
        );
        assert!(source.is_zero_credential_gateway_enforced());

        // 1. Direct `resolve_agent_credential` MUST refuse BOTH `kata_login` and `env:`!
        for src in [
            CredentialSource::KataLogin,
            CredentialSource::EnvVar {
                var: SmolStr::new("ANTHROPIC_API_KEY"),
            },
        ] {
            let err = resolve_agent_credential(
                &turn(AdapterKind::NanocodeAnthropic, CredentialMode::ApiKey, src),
                &source,
            )
            .err()
            .expect("strict gateway node must refuse local credential resolution")
            .to_string();
            assert!(err.contains("zero_credential_gateway_node"), "{err}");
            assert!(
                !err.contains("DECOY"),
                "error must never leak decoy secret: {err}"
            );
        }

        // 2. `resolve_remote_gateway` with NO slice grant MUST refuse fail-closed!
        let missing_err = source
            .resolve_remote_gateway("att-missing")
            .err()
            .expect("missing slice on strict gateway node must refuse")
            .to_string();
        assert!(
            missing_err.contains("zero_credential_gateway_node"),
            "{missing_err}"
        );

        // 3. Bind remote gateway context with a mismatched-URL slice -> refused!
        let slices = Arc::new(Mutex::new(HashMap::new()));
        slices.lock().insert(
            "att-wrong-url".to_owned(),
            GatewaySliceGrant {
                slice_id: "sl-wrong".to_owned(),
                attempt_id: "att-wrong-url".to_owned(),
                gateway_url: "http://127.0.0.1:9".to_owned(),
                login_mode: "api_key".to_owned(),
            },
        );
        slices.lock().insert(
            "att-real".to_owned(),
            GatewaySliceGrant {
                slice_id: "sl-real".to_owned(),
                attempt_id: "att-real".to_owned(),
                gateway_url: gw_url.clone(),
                login_mode: "api_key".to_owned(),
            },
        );
        source.bind_remote_gateway(RemoteGatewayContext {
            node_signing_key: node_sk,
            node_incarnation: Arc::new(AtomicU64::new(4)),
            slices,
            refill_requester: None,
            cf_access: None,
        });

        let mismatch_err = source
            .resolve_remote_gateway("att-wrong-url")
            .err()
            .expect("mismatched gateway_url must refuse")
            .to_string();
        assert!(
            mismatch_err.contains("zero_credential_gateway_node"),
            "{mismatch_err}"
        );

        // 4. Valid slice grant resolves credential-free `HarnessAuth::Gateway`, signs & sends
        //    through the local gateway -> upstream sees ONLY real gateway key, mark recorded,
        //    and decoy login file was NEVER used or touched!
        let resolved = source
            .resolve_remote_gateway("att-real")
            .expect("valid slice resolves")
            .expect("returns gateway credential");
        assert!(
            resolved.lifted_values().is_empty(),
            "credential-free node must lift ZERO vendor secrets"
        );
        let harness = resolved
            .turn_credential
            .as_ref()
            .expect("harness credential");
        let Some(kata_login_store::WorkerAuth::Gateway(gw_cfg)) =
            harness.downcast_ref::<kata_login_store::WorkerAuth>()
        else {
            panic!("expected WorkerAuth::Gateway");
        };
        let req_body = br#"{"model":"claude-sonnet-4-6","max_tokens":32,"messages":[]}"#;
        let now_ms = u64::try_from(chrono::Utc::now().timestamp_millis().max(0)).unwrap_or(0);
        let signed_hdrs = gw_cfg.sign_request_headers("/v1/messages", req_body, now_ms);
        let client = reqwest::Client::new();
        let mut req = client
            .post(format!("{}/v1/messages", gw_cfg.base_url))
            .header("content-type", "application/json");
        for (k, v) in signed_hdrs {
            req = req.header(k, v);
        }
        let resp = req.body(req_body.to_vec()).send().await.expect("send");
        assert_eq!(resp.status().as_u16(), 200);

        // Assert against independent witnesses: upstream header, gateway auth check,
        // read-only SQLite mark DB, and untouched decoy login file!
        assert!(
            !gw_saw_client_auth.load(Ordering::SeqCst),
            "node must send ZERO client credential headers"
        );
        assert_eq!(
            *upstream_seen_key.lock(),
            "sk-ant-REAL-GATEWAY-INJECTED-KEY",
            "gateway must inject the real credential, never the decoy"
        );
        let ro = rusqlite::Connection::open_with_flags(
            &gw_db_path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        let (status, tokens): (String, i64) = ro
            .query_row(
                "SELECT status, tokens FROM marks WHERE slice_id = 'sl-real' AND attempt_id = 'att-real'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .expect("gateway recorded durable mark");
        assert_eq!(status, "completed");
        assert_eq!(tokens, 20);
        assert_eq!(
            std::fs::read_to_string(&decoy_anth_path).unwrap(),
            decoy_anth_content
        );
        assert_eq!(
            std::fs::metadata(&decoy_anth_path)
                .unwrap()
                .modified()
                .unwrap(),
            decoy_mtime_before
        );
    }

    #[test]
    fn with_gateway_url_overrides_ambient_env_in_strict_zero_credential_mode() {
        let mut env = BTreeMap::new();
        env.insert(
            ENV_GATEWAY_URL.to_owned(),
            "https://env-gateway.example/".to_owned(),
        );
        env.insert(
            "ANTHROPIC_API_KEY".to_owned(),
            "sk-ant-must-not-use".to_owned(),
        );
        let source =
            AgentCredentialSource::for_test(env).with_gateway_url("https://cli-gateway.example/");
        assert!(source.is_zero_credential_gateway_enforced());
        assert_eq!(
            source.strict_gateway_url(),
            Some("https://cli-gateway.example")
        );

        let err = resolve_agent_credential(
            &turn(
                AdapterKind::NanocodeAnthropic,
                CredentialMode::ApiKey,
                CredentialSource::EnvVar {
                    var: SmolStr::new("ANTHROPIC_API_KEY"),
                },
            ),
            &source,
        )
        .err()
        .expect("strict zero-credential gateway mode must refuse local env API keys")
        .to_string();
        assert!(err.contains("zero_credential_gateway_node"), "{err}");
        assert!(err.contains("https://cli-gateway.example"), "{err}");
    }

    #[test]
    fn multi_gateway_allowlist_accepts_both_gateways_refuses_unlisted_and_scopes_cf_access_to_tls()
    {
        let node_sk = kata_crypto::SigningKey::from_seed([0x42; 32]);
        let slices = Arc::new(Mutex::new(HashMap::from([
            (
                "att-cf".to_owned(),
                GatewaySliceGrant {
                    slice_id: "sl-cf".to_owned(),
                    attempt_id: "att-cf".to_owned(),
                    gateway_url: "https://gw-edge.example.test/".to_owned(),
                    login_mode: "api_key".to_owned(),
                },
            ),
            (
                "att-home".to_owned(),
                GatewaySliceGrant {
                    slice_id: "sl-home".to_owned(),
                    attempt_id: "att-home".to_owned(),
                    gateway_url: "http://100.95.154.4:47166".to_owned(),
                    login_mode: "chat_gpt_oauth".to_owned(),
                },
            ),
            (
                "att-rogue".to_owned(),
                GatewaySliceGrant {
                    slice_id: "sl-rogue".to_owned(),
                    attempt_id: "att-rogue".to_owned(),
                    gateway_url: "https://evil.example.invalid".to_owned(),
                    login_mode: "api_key".to_owned(),
                },
            ),
        ])));
        let source = AgentCredentialSource::for_test(BTreeMap::new())
            .with_gateway_url("https://gw-edge.example.test/, http://100.95.154.4:47166/");
        source.bind_remote_gateway(RemoteGatewayContext {
            node_signing_key: node_sk,
            node_incarnation: Arc::new(AtomicU64::new(1)),
            slices,
            refill_requester: None,
            cf_access: Some(kata_gateway_contract::CfAccessAuth {
                client_id: "cf-id".to_owned(),
                client_secret: "cf-secret".to_owned(),
            }),
        });

        let cf_resolved = source
            .resolve_remote_gateway("att-cf")
            .expect("TLS edge gateway allowed")
            .expect("returns gateway auth");
        match cf_resolved
            .turn_credential
            .as_ref()
            .expect("turn cred")
            .downcast_ref::<kata_login_store::WorkerAuth>()
            .expect("WorkerAuth")
        {
            kata_login_store::WorkerAuth::Gateway(cfg) => {
                assert_eq!(cfg.base_url, "https://gw-edge.example.test");
                assert!(
                    cfg.cf_access.is_some(),
                    "TLS edge gateway must keep CF Access"
                );
            }
            other => panic!("expected Gateway auth, got {other:?}"),
        }

        let home_resolved = source
            .resolve_remote_gateway("att-home")
            .expect("plaintext Tailscale home gateway allowed")
            .expect("returns gateway auth");
        match home_resolved
            .turn_credential
            .as_ref()
            .expect("turn cred")
            .downcast_ref::<kata_login_store::WorkerAuth>()
            .expect("WorkerAuth")
        {
            kata_login_store::WorkerAuth::Gateway(cfg) => {
                assert_eq!(cfg.base_url, "http://100.95.154.4:47166");
                assert!(
                    cfg.cf_access.is_none(),
                    "plaintext http:// residential gateway MUST NOT receive CF Access secret"
                );
            }
            other => panic!("expected Gateway auth, got {other:?}"),
        }

        let rogue_err = source
            .resolve_remote_gateway("att-rogue")
            .err()
            .expect("unlisted gateway must fail closed")
            .to_string();
        assert!(
            rogue_err.contains("zero_credential_gateway_node"),
            "{rogue_err}"
        );
    }
}
