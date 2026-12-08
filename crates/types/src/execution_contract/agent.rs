//! The process a capsule runs — a shell vector or an agent turn — and the
//! turn's credential and environment rules.

use serde::{Deserialize, Serialize};
use smol_str::SmolStr;

use std::collections::BTreeMap;

use crate::agent::AdapterKind;
use crate::{KataError, KataResult};

use super::ArtifactId;

#[cfg(doc)]
use super::{Capsule, action::refuse_unrunnable_argv};

/// WHAT a capsule's container runs — the v8 replacement for the bare `argv`
/// field.
///
/// The variants are the two process classes the contract can state: a
/// deterministic shell vector and an AGENT turn, whose process (the capsule's
/// init, `kata-toolhost`, fixed by the turn's kind) a worker-owned adapter
/// holds a conversation with. `process.args` reads only the `Command` arm; the
/// worker runs `Agent` through its worker-owned adapter
/// (`kata_worker::agent_turn`). The two arms fold under DIFFERENT tags, so a
/// `Command` and an `Agent` never share an id.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CapsuleProcess {
    /// The deterministic shell class — `["sh", "-c", <rendered command>]` for a
    /// `shell` stage. `argv[0]` is a PROGRAM NAME resolved on the bound
    /// environment's PATH (the `SHELL_PROGRAM` rule — never a store path).
    Command {
        /// The argument vector the container's init execs. Non-empty, no NUL —
        /// [`Capsule::new`] runs [`refuse_unrunnable_argv`] over it.
        argv: Vec<SmolStr>,
    },
    /// An agent turn: the container's init is `kata-toolhost`, which the
    /// harness in the worker drives over live stdio for one turn.
    Agent(AgentTurnSpec),
}

/// One agent turn inside a capsule — the `Agent` arm of [`CapsuleProcess`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentTurnSpec {
    /// The harness and model provider the turn runs under.
    pub adapter: AdapterKind,
    /// The vendor's model selection, when the stage declared one. `Some("")`
    /// is refused at [`Capsule::new`] (`capsule_agent_model_empty`): the
    /// vendor's default is spelled `None`, so an empty string is a declared
    /// selection that names nothing — and `None` and `Some("")` hashing alike
    /// would let two capsules disagree about a declared field while sharing an
    /// id.
    pub model: Option<SmolStr>,
    /// The model's reasoning-effort selection, when the node's
    /// `[agents.<label>] reasoning_effort` declared one — an opaque
    /// pass-through spelling the embedded harness delivers as its reasoning
    /// setting.
    /// `None` sends nothing — the harness's own default applies. Folded into
    /// the capsule id ONLY when `Some` (unlike `model`, `None` writes no
    /// field at all), so a pre-effort capsule's id never rotates against a
    /// new spec that declares none. `Some("")` folds `reasoning_effort:""`
    /// — distinct from `None` by construction, so it needs no emptiness
    /// door of its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_effort: Option<SmolStr>,
    /// The strict structured-output schema the vendor is sent for the turn's
    /// answer — [`crate::strict_output_schema::strict_output_schema`] of the
    /// stage's `produces=` contract, the same contract kata validates the
    /// answer against. `Some` only for a kind that
    /// [carries one](AdapterKind::carries_strict_output_schema) and a contract
    /// that renders strictly; `None` sends no schema and the turn keeps the
    /// prompt path. A schema on any other kind is refused at [`Capsule::new`]
    /// (`capsule_agent_output_schema_uncarried`): the capsule would claim a
    /// constraint the vendor never sees. Folded into the capsule id ONLY when
    /// `Some`, as its canonical JSON bytes, so a turn sent no schema hashes as
    /// though the field did not exist.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_schema: Option<serde_json::Value>,
    /// The rendered prompt, a durable CAS blob artifact (`Private`).
    pub prompt: ArtifactId,
    /// The credential the WORKER resolves at dispatch for this turn —
    /// the node config's `[agents.<label>] credential = { mode, source }` as a
    /// REFERENCE (mode + source kind), never a value. `None` declares no
    /// credential, which every nanocode door refuses `credential_undeclared`.
    /// Folded into the capsule id — two turns differing only in WHICH source
    /// they resolve are different stages.
    #[serde(default)]
    pub credential: Option<TurnCredentialRef>,
    /// Optional non-secret upstream provider/gateway routing declared under
    /// `[agents.<label>] provider` (OpenRouter, Vercel AI Gateway, Cloudflare,
    /// OpenCode Go, Vertex AI, Vertex Express, Google AI Plan, or custom
    /// endpoint). Folded into the capsule id ONLY when `Some`, so turns
    /// targeting a direct default provider keep byte-identical capsule ids.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<Box<crate::agent::AgentProviderConfig>>,
    /// The NON-SECRET environment the tool host and the tools it starts run
    /// under — `[agents.<label>] env = { … }`, identity-hashed and validated
    /// at [`Capsule::new`] (`capsule_agent_env_*`, the shared
    /// [`refuse_declared_agent_env`] door CHECK also runs): no name kata
    /// itself renders or reserves ([`kata_rendered_env`] — `PATH`, `HOME`, the
    /// egress plumbing's eight, `XDG_RUNTIME_DIR`; a name kata renders would
    /// shadow or be shadowed), no
    /// empty key, no `=` or NUL anywhere, and no credential-shaped names
    /// (`*_KEY`, `*_TOKEN`, `*_SECRET`, `*_PASSWORD`, `AUTH_*`) — a secret
    /// declared here would bake into the capsule id, which is why the turn's
    /// credential travels in-process to the harness and never in identity.
    /// An empty map is the honest `no env` answer.
    #[serde(default)]
    pub env: std::collections::BTreeMap<SmolStr, SmolStr>,
}

impl AgentTurnSpec {
    /// Whether this turn's adapter and provider route carries a strict
    /// structured-output schema (`text.format` on the OpenAI Responses API).
    /// Chat Completions gateways do not carry Responses `text.format`.
    #[must_use]
    pub fn carries_strict_output_schema(&self) -> bool {
        self.adapter.carries_strict_output_schema()
            && !self
                .provider
                .as_deref()
                .is_some_and(crate::agent::AgentProviderConfig::uses_chat_completions)
    }
}

/// The credential the worker lifts for an agent turn — WHERE it reads, never
/// WHAT. The value is loaded into the worker and carried to the harness
/// in-process; it never reaches the capsule or a durable record: the reference
/// is durable, the token is not. An `env:<VAR>` value is also in the worker's
/// own process environment, and the provider spawn does not clear that
/// environment, so `kata-provider-youki` and the pinned youki it runs hold it
/// too; the container init does not inherit it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TurnCredentialRef {
    /// `api_key` | `subscription` — which metering rule the turn's usage
    /// reports under (a subscription credential has no per-token price an
    /// estimate can bound — `MeteredCost::Unavailable`, never Estimated).
    pub mode: crate::metering::CredentialMode,
    /// Where the worker reads it: `kata_login` for kata's own login, or
    /// `env:<VAR>` for an API key the operator's environment supplies.
    pub source: CredentialSource,
}

/// The credential sources [`TurnCredentialRef::source`] admits — a closed
/// set. kata reads no other tool's login: its own login is the one credential
/// it holds itself, and an API key comes from the operator's environment.
/// Either is loaded into the worker and carried to the harness in-process,
/// never into the capsule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CredentialSource {
    /// kata's OWN login for a kind's provider — a file kata writes on an
    /// explicit operator login, never another tool's. No path: the worker's
    /// credential source names the directory, and the kind names the provider.
    KataLogin,
    /// An API key the operator's environment supplies, named by variable —
    /// loaded into the worker, never mounted and never durable.
    EnvVar {
        /// The variable name — a machine fact the node declares, so it is
        /// identity (a different variable is a different credential source).
        var: SmolStr,
    },
}

/// The POSIX environment-variable name shape — `[A-Za-z_][A-Za-z0-9_]*`, the
/// charset a `KEY=value` env entry can carry unambiguously. `=` and NUL
/// cannot occur inside the charset, so a name passing this reaches the
/// container's `process.env` vector as exactly one entry for exactly the
/// variable declared.
#[must_use]
pub fn is_env_var_name(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(first) if first.is_ascii_alphabetic() || first == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// The env names kata's egress plumbing renders into `process.env` —
/// `EgressPlumbing::guest_env` in `kata_worker`, in this order — stated here
/// once so the declared-env refusal, the `env:<VAR>` reserved set and the
/// plumbing itself cannot drift apart on eight spellings.
///
/// Every proxy variable a common client reads, in both casings: curl reads
/// ONLY the lowercase `http_proxy` for an `http://` URL, either casing of
/// `https_proxy`, and `ALL_PROXY`/`all_proxy` for any scheme without its own
/// variable; undici and reqwest read the uppercase pair. A spelling kata left
/// unset would send that client direct, where the empty namespace fails it as
/// `ENETUNREACH` instead of the proxy's named refusal — and a spelling left
/// unreserved would let an authored `env` shadow kata's value.
pub const EGRESS_PLUMBING_ENV: [&str; 8] = [
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "http_proxy",
    "https_proxy",
    "ALL_PROXY",
    "all_proxy",
    "NO_PROXY",
    "no_proxy",
];

/// The names an `env:<VAR>` credential source may NOT carry — every name
/// kata's own boundary plumbing renders into a capsule's `process.env`, and
/// the one more the worker keeps for its own clients:
///
/// * `PATH` — the bound environment's `path_prepend` owns it;
/// * the eight proxy names, `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` /
///   `NO_PROXY` in both casings — the egress plumbing's
///   ([`EGRESS_PLUMBING_ENV`], `EgressPlumbing::guest_env`);
/// * `HOME` — the toolhost init renders it;
/// * [`USER_MANAGER_ENV`] (`XDG_RUNTIME_DIR`) — the worker passes it, with
///   `PATH`, to the user-manager clients it starts (`systemd-run`, `systemctl`),
///   so a key under it would reach them.
///
/// Built from the egress constant, never spelled out again. The worker reads
/// an `env:<VAR>` source from its own process environment, where each of these
/// names holds a host plumbing value (the worker's own `PATH`, `HOME`, proxy
/// setting or runtime directory), never an API key: a source naming one would
/// hand that value to the harness as the key.
pub const CREDENTIAL_ENV_RESERVED: &[&str] = &[
    "PATH",
    EGRESS_PLUMBING_ENV[0],
    EGRESS_PLUMBING_ENV[1],
    EGRESS_PLUMBING_ENV[2],
    EGRESS_PLUMBING_ENV[3],
    EGRESS_PLUMBING_ENV[4],
    EGRESS_PLUMBING_ENV[5],
    EGRESS_PLUMBING_ENV[6],
    EGRESS_PLUMBING_ENV[7],
    "HOME",
    USER_MANAGER_ENV,
];

/// The variable the worker keeps, beside `PATH`, for the user-manager clients it
/// starts (`systemd-run`, `systemctl`; `kata_worker`'s `SYSTEMD_RUN_ENV`), which
/// cannot reach the user manager without it. Reserved in both env channels, so no
/// `env:` key and no declared env value is ever spelled under it.
pub const USER_MANAGER_ENV: &str = "XDG_RUNTIME_DIR";

/// Which of kata's own channels renders a name into a turn's `process.env` —
/// the owner [`refuse_declared_agent_env`] names when a declared `env` key
/// collides with it. Each arm is the channel that WRITES the name for the turn
/// under judgement, so the refusal points the operator at what actually owns
/// it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KataEnvChannel {
    /// `PATH` — the bound environment's `path_prepend`.
    EnvironmentPath,
    /// `HOME`: the capsule bundle renders it for the tool host, whatever the
    /// credential.
    ToolhostInit(AdapterKind),
    /// The egress plumbing's eight ([`EGRESS_PLUMBING_ENV`]).
    EgressPlumbing,
    /// [`USER_MANAGER_ENV`]: not rendered into the capsule, but the worker's
    /// own, kept for its user-manager clients.
    UserManagerClients,
}

impl KataEnvChannel {
    /// The refusal's clause naming this channel as the name's owner.
    fn renders(self) -> String {
        match self {
            Self::EnvironmentPath => {
                "the bound environment's `path_prepend` renders `PATH`".to_owned()
            }
            Self::ToolhostInit(kind) => format!(
                "a `{}` turn's capsule init, `kata-toolhost`, renders `HOME` for the tool host",
                kind.as_label()
            ),
            Self::EgressPlumbing => "the egress plumbing renders the proxy names".to_owned(),
            Self::UserManagerClients => format!(
                "the worker keeps `{USER_MANAGER_ENV}` for its user-manager clients \
                 (`systemd-run`, `systemctl`)"
            ),
        }
    }
}

/// Every env name kata itself renders into this turn's `process.env`, each
/// with the [`KataEnvChannel`] that renders it: `PATH` (the bound
/// environment's `path_prepend`), `HOME` (the toolhost init), and the egress
/// plumbing's eight ([`EGRESS_PLUMBING_ENV`] — rendered only on an `Egress`
/// capsule but refused regardless: the names are kata's channel on every
/// network posture, and a declared `NO_PROXY` on an `Offline` capsule would
/// still be a claim sitting in identity) — and [`USER_MANAGER_ENV`], which kata
/// does not render but reserves in both env channels.
///
/// The declared `env` may name none of these: a name kata renders would either
/// shadow or be shadowed. `adapter` rather than the whole turn, so the
/// assembly door (`Capsule::new`) and CHECK judge the same set from the same
/// input — CHECK holds a node declaration, not a minted turn.
#[must_use]
pub fn kata_rendered_env(adapter: AdapterKind) -> BTreeMap<SmolStr, KataEnvChannel> {
    let mut names = BTreeMap::new();
    names.insert(SmolStr::new_static("PATH"), KataEnvChannel::EnvironmentPath);
    names.insert(
        SmolStr::new_static("HOME"),
        KataEnvChannel::ToolhostInit(adapter),
    );
    for name in EGRESS_PLUMBING_ENV {
        names.insert(SmolStr::new_static(name), KataEnvChannel::EgressPlumbing);
    }
    names.insert(
        SmolStr::new_static(USER_MANAGER_ENV),
        KataEnvChannel::UserManagerClients,
    );
    names
}

/// A [`Capsule::new`]-equal judgement on the declared env alone, run from
/// the turn's own `env` map at capsule assembly AND from CHECK against the
/// node's `[agents.<label>] env` — so a bad declaration is refused at
/// admission under the same names instead of at dispatch.
///
/// `rendered` is [`kata_rendered_env`] for the turn under judgement (or the
/// same set built from the node's adapter and credential declaration at
/// CHECK).
///
/// The refused set, in order: an empty / `=`- / NUL-key
/// (`capsule_agent_env_key_invalid`), a name kata renders — `PATH`, the
/// egress plumbing's, the toolhost init's `HOME` — or reserves
/// (`XDG_RUNTIME_DIR`) (`capsule_agent_env_channel_owned`, naming the
/// [`KataEnvChannel`] that renders it), a credential-shaped name
/// (`capsule_agent_env_secret_named`: `*_KEY`, `*_TOKEN`, `*_SECRET`,
/// `*_PASSWORD`, `AUTH_*`), and a NUL inside a value
/// (`capsule_agent_env_value_invalid`).
pub fn refuse_declared_agent_env(
    env: &std::collections::BTreeMap<SmolStr, SmolStr>,
    rendered: &BTreeMap<SmolStr, KataEnvChannel>,
) -> KataResult<()> {
    for (key, value) in env {
        if key.is_empty() || key.contains('=') || key.contains('\0') {
            return Err(KataError::Validation(format!(
                "capsule_agent_env_key_invalid: `env` key `{key}` is not a valid variable name — a `KEY=VALUE` spelled through the key would smuggle a second pair into identity"
            )));
        }
        if let Some(channel) = rendered.get(key) {
            let channel = channel.renders();
            return Err(KataError::Validation(format!(
                "capsule_agent_env_channel_owned: `env.{key}` names a channel kata owns — \
                 {channel}; the declared env is the node's channel and cannot name what kata \
                 renders for itself"
            )));
        }
        let upper = key.to_uppercase();
        if upper.ends_with("_KEY")
            || upper.ends_with("_TOKEN")
            || upper.ends_with("_SECRET")
            || upper.ends_with("_PASSWORD")
            || upper.starts_with("AUTH_")
        {
            return Err(KataError::Validation(format!(
                "capsule_agent_env_secret_named: `env.{key}` looks like a credential name — a secret declared on the turn would bake into the capsule id. Credentials ride `credential = {{ mode, source }}` and the worker's derived channel, never the declared env"
            )));
        }
        if value.contains('\0') {
            return Err(KataError::Validation(format!(
                "capsule_agent_env_value_invalid: `env.{key}` carries a NUL byte — the OCI spec's env list is NUL-terminated strings"
            )));
        }
    }
    Ok(())
}

/// Why `var` cannot name an `env:<VAR>` credential source — `None` means
/// admissible. One phrase for the refusal text; the caller prefixes the
/// refusal's name (`credential_undeclared`) because the refused set is the
/// caller's contract, not this function's.
#[must_use]
pub fn credential_env_refusal(var: &str) -> Option<String> {
    if !is_env_var_name(var) {
        return Some(format!(
            "`env:{var:.160}` is not a POSIX environment-variable name — the declared channel \
             accepts `[A-Za-z_][A-Za-z0-9_]*`, and anything else renders as a `process.env` entry \
             that is malformed, splits into two entries, or carries NUL"
        ));
    }
    if var == USER_MANAGER_ENV {
        return Some(format!(
            "`env:{var}` names the variable the worker keeps for its user-manager clients \
             (`systemd-run`, `systemctl`), which reach the user manager through it — a key \
             under it would reach those processes, and their value is no key"
        ));
    }
    if CREDENTIAL_ENV_RESERVED.contains(&var) {
        return Some(format!(
            "`env:{var}` names a channel kata's own boundary plumbing owns ({CREDENTIAL_ENV_RESERVED:?} \
             is the whole set) — the credential would either shadow the plumbing's value or be \
             shadowed by it, and both are misdelivery, not delivery"
        ));
    }
    None
}

/// The refusal of a credential mode the adapter kind cannot be served under in
/// this build ([`AdapterKind::serves_credential_mode`]). Refused at CHECK
/// (`refuse_agent_stage_under_capsule_profile`, the first credential door after
/// `credential_undeclared`) and at capsule assembly; `kata doctor` names it.
///
/// [`AdapterKind::serves_credential_mode`]: crate::agent::AdapterKind::serves_credential_mode
pub const CREDENTIAL_MODE_UNSUPPORTED: &str = "credential_mode_unsupported";

/// The one rendering of [`CREDENTIAL_MODE_UNSUPPORTED`]. `subject` names what
/// declared the credential (`stage "x" selects agent `y`, whose`).
#[must_use]
pub fn credential_mode_unsupported(
    subject: &str,
    kind: crate::agent::AdapterKind,
    mode: crate::metering::CredentialMode,
) -> String {
    format!(
        "{CREDENTIAL_MODE_UNSUPPORTED}: {subject} `credential.mode = \"{mode}\"` cannot serve \
         adapter `{adapter}` in this build",
        mode = mode.as_label(),
        adapter = kind.as_label(),
    )
}

/// The `credential_undeclared` refusal of an agent that declares NO
/// credential. A turn's model
/// calls are served by the credential its block declares and by nothing else
/// (its capsule holds no vendor login to fall back on), so the absence is
/// refused before any turn is issued: at CHECK
/// (`refuse_agent_stage_under_capsule_profile`), at capsule assembly and by the
/// worker's resolver before the container, and `kata doctor`'s
/// `agent_backends` row names it. The recourse names the kind's `kata login`.
/// `subject` names what declared the agent (`stage "x" selects agent `y`,
/// whose `[agents.y]``, or the capsule's turn on a worker).
#[must_use]
pub fn harness_credential_undeclared(subject: &str, kind: crate::agent::AdapterKind) -> String {
    use crate::agent::AdapterKind;
    let recourse = match kind {
        AdapterKind::NanocodeOpenai => {
            "Run `kata-worker login openai` and declare `credential = { mode = \"subscription\", \
             source = \"kata_login\" }` (or `kata-worker login openai --api-key` with `mode = \
             \"api_key\"`, or `mode = \"api_key\", source = \"env:OPENAI_API_KEY\"`)"
        }
        AdapterKind::NanocodeAnthropic => {
            "Run `kata-worker login anthropic` and declare `credential = { mode = \
             \"subscription\", source = \"kata_login\" }` (or `kata-worker login anthropic \
             --api-key` with `mode = \"api_key\"`, or `mode = \"api_key\", source = \
             \"env:ANTHROPIC_API_KEY\"`)"
        }
        AdapterKind::NanocodeAntigravity => {
            "Run `kata-worker login google` and declare `credential = { mode = \"subscription\", \
             source = \"kata_login\" }` (or `kata-worker login google --api-key` with `mode = \
             \"api_key\"`, or `mode = \"api_key\", source = \"env:GEMINI_API_KEY\"`)"
        }
    };
    format!(
        "credential_undeclared: {subject} declares no `credential`, and adapter `{adapter}`'s \
         harness runs in the worker on the credential the node declares and nothing else — \
         its capsule holds no vendor login. {recourse}",
        adapter = kind.as_label(),
    )
}

impl CredentialSource {
    /// The `source` spelling [`KataConfig`]'s `[agents.<label>] credential`
    /// declares: `kata_login` | `env:<VAR>`. `None` for anything else — the caller
    /// names the refusal;
    /// [`credential_env_refusal`] states why an `env:` name failed.
    #[must_use]
    pub fn from_declared(declared: &str) -> Option<Self> {
        match declared {
            "kata_login" => Some(Self::KataLogin),
            _ => declared
                .strip_prefix("env:")
                .filter(|var| credential_env_refusal(var).is_none())
                .map(|var| Self::EnvVar {
                    var: SmolStr::new(var),
                }),
        }
    }

    /// This source's spelling — the inverse of [`Self::from_declared`], so a
    /// refusal can echo exactly what the node declared.
    #[must_use]
    pub fn as_declared(&self) -> String {
        match self {
            Self::KataLogin => "kata_login".to_owned(),
            Self::EnvVar { var } => format!("env:{var}"),
        }
    }
}
