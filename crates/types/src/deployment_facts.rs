//! Explicit, non-`Default` **deployment facts** — the value-passing replacement
//! for reading process-global [`crate::node_profile`] and
//! [`crate::containment_policy`] statics directly inside `kata-program`.
//!
//! A [`DeploymentFacts`] snapshot captures every node-dependent admission fact
//! that `kata check` and admission judge a workflow against:
//!
//! - `[containment]` policy ([`ContainmentConfig`]);
//! - `[node]` capsule budget ceilings ([`NodeBudgetCeilings`]);
//! - `[agents]` declarations (`BTreeMap<String, AgentBackendConfig>`);
//! - parsed `[node] egress_allow` authorities (`BTreeSet<EgressAuthority>`); and
//! - optionally the bound Nix environment's guest `PATH` program names
//!   (`Option<BTreeSet<String>>`, `Some` on a booted node that bound an
//!   environment, `None` when constructed from a `kata.toml` file alone).
//!
//! It deliberately carries **no `Default` impl**: a caller either has a real
//! deployment's facts (`Some(&DeploymentFacts)`) or passes `None` (a node-less
//! check that records every skipped class in [`crate::node_profile::DeferredNodeFact`]).
//!
//! Served by `GET /api/v1/deployment/facts` as a self-verifying
//! [`DeploymentFactsDocument`] carrying a field-wise blake3 digest; any wire
//! or file document whose digest disagrees with its fields is refused by name
//! (`deployment_facts_digest_mismatch`).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::cache::hash_field;
use crate::config::{AgentBackendConfig, ContainmentConfig, KataConfig, deserialize_agents};
use crate::error::{KataError, KataResult};
use crate::execution_contract::EgressAuthority;
use crate::node_profile::{NodeBudgetCeilings, ProfileResourceCeiling};
use crate::primitives::ContentHash;

/// Schema version of [`DeploymentFactsDocument`] on the wire and in files.
pub const DEPLOYMENT_FACTS_SCHEMA_VERSION: u32 = 1;

/// Refusal token when a decoded [`DeploymentFactsDocument`]'s carried digest
/// disagrees with the digest derived from its fields.
pub const DEPLOYMENT_FACTS_DIGEST_MISMATCH: &str = "deployment_facts_digest_mismatch";

/// Refusal token when a decoded [`DeploymentFactsDocument`] carries a
/// `schema_version` other than [`DEPLOYMENT_FACTS_SCHEMA_VERSION`].
pub const DEPLOYMENT_FACTS_SCHEMA_UNSUPPORTED: &str = "deployment_facts_schema_unsupported";

const DEPLOYMENT_FACTS_DIGEST_DOMAIN: &str = "kata.deployment_facts.v1";

/// The explicit set of deployment facts governing workflow admission and
/// `kata check --against`.
///
/// Deliberately non-`Default`: absence of a deployment is represented as
/// `Option<&DeploymentFacts>::None`, never as a synthesized default struct.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeploymentFacts {
    containment: ContainmentConfig,
    budget_ceilings: NodeBudgetCeilings,
    profile_ceilings: BTreeMap<String, ProfileResourceCeiling>,
    agents: BTreeMap<String, AgentBackendConfig>,
    egress_allow: BTreeSet<EgressAuthority>,
    environment_programs: Option<BTreeSet<String>>,
}

impl DeploymentFacts {
    /// Construct an explicit deployment-facts snapshot.
    #[must_use]
    pub fn new(
        containment: ContainmentConfig,
        budget_ceilings: NodeBudgetCeilings,
        agents: BTreeMap<String, AgentBackendConfig>,
        egress_allow: BTreeSet<EgressAuthority>,
        environment_programs: Option<BTreeSet<String>>,
    ) -> Self {
        Self {
            containment,
            budget_ceilings,
            profile_ceilings: BTreeMap::new(),
            agents,
            egress_allow,
            environment_programs,
        }
    }

    /// Attach per-sandbox-profile resource ceiling overrides (`[node.profile_ceilings.*]`).
    #[must_use]
    pub fn with_profile_ceilings(
        mut self,
        profile_ceilings: BTreeMap<String, ProfileResourceCeiling>,
    ) -> Self {
        self.profile_ceilings = profile_ceilings;
        self
    }

    /// Derive deployment facts from a loaded [`KataConfig`] plus an optional
    /// bound environment's `PATH` program set (`Some` at boot after binding
    /// `[node] environment`; `None` for a `--config` check without a booted
    /// store).
    ///
    /// # Errors
    ///
    /// Returns [`KataError::Config`] if any `[node] egress_allow` entry fails
    /// [`EgressAuthority::from_authority_str`].
    pub fn from_config(
        cfg: &KataConfig,
        environment_programs: Option<BTreeSet<String>>,
    ) -> KataResult<Self> {
        let egress_allow = cfg
            .node
            .egress_allow
            .iter()
            .map(|spelling| {
                EgressAuthority::from_authority_str(spelling).map_err(|err| {
                    KataError::Config(format!(
                        "node.egress_allow entry `{spelling}` failed to parse: {err}"
                    ))
                })
            })
            .collect::<KataResult<BTreeSet<_>>>()?;
        Ok(Self {
            containment: cfg.containment,
            budget_ceilings: NodeBudgetCeilings {
                output_bytes: cfg.node.output_bytes_ceiling,
                work_delta_bytes: cfg.node.work_delta_bytes_ceiling,
                work_delta_entries: cfg.node.work_delta_entries_ceiling,
                capsule_memory_bytes: cfg.node.capsule_memory_bytes_ceiling,
                capsule_process_count: cfg.node.capsule_process_count_ceiling,
            },
            profile_ceilings: cfg.node.profile_ceilings.clone(),
            agents: cfg.agents.clone(),
            egress_allow,
            environment_programs,
        })
    }

    /// Snapshot the process-installed node facts if a node has been installed
    /// in this process (`node_profile::node_is_installed()`), or `None` in a
    /// node-less process.
    #[must_use]
    pub fn from_installed_process() -> Option<Self> {
        if !crate::node_profile::node_is_installed() {
            return None;
        }
        Some(Self {
            containment: crate::containment_policy::installed_node_containment_policy(),
            budget_ceilings: crate::node_profile::installed_node_budget_ceilings(),
            profile_ceilings: crate::node_profile::installed_node_profile_ceilings(),
            agents: crate::node_profile::installed_node_agents(),
            egress_allow: crate::node_profile::installed_node_egress_allow(),
            environment_programs: crate::node_profile::installed_node_environment_programs(),
        })
    }

    /// Containment admission policy (`[containment]`).
    #[must_use]
    pub const fn containment(&self) -> ContainmentConfig {
        self.containment
    }

    /// Capsule budget ceilings (`[node] *_ceiling`).
    #[must_use]
    pub const fn budget_ceilings(&self) -> NodeBudgetCeilings {
        self.budget_ceilings
    }

    /// Optional per-sandbox-profile resource ceiling overrides (`[node.profile_ceilings.*]`).
    #[must_use]
    pub fn profile_ceilings(&self) -> &BTreeMap<String, ProfileResourceCeiling> {
        &self.profile_ceilings
    }

    /// Effective capsule budget ceilings for a stage referencing `profile_name`
    /// (`Some("build")`, etc.), merging any `[node.profile_ceilings.<name>]`
    /// override onto the node-wide ceilings.
    #[must_use]
    pub fn effective_budget_ceilings(&self, profile_name: Option<&str>) -> NodeBudgetCeilings {
        let override_cfg = profile_name.and_then(|name| self.profile_ceilings.get(name));
        self.budget_ceilings.with_profile_override(override_cfg)
    }

    /// All declared `[agents.<label>]` blocks.
    #[must_use]
    pub fn agents(&self) -> &BTreeMap<String, AgentBackendConfig> {
        &self.agents
    }

    /// One declared `[agents.<label>]` block, if present.
    #[must_use]
    pub fn agent(&self, label: &str) -> Option<&AgentBackendConfig> {
        self.agents.get(label)
    }

    /// Parsed `[node] egress_allow` authorities.
    #[must_use]
    pub fn egress_allow(&self) -> &BTreeSet<EgressAuthority> {
        &self.egress_allow
    }

    /// Bound environment's `PATH` program names, or `None` when no environment
    /// was bound (e.g. from a `kata.toml` file alone).
    #[must_use]
    pub fn environment_programs(&self) -> Option<&BTreeSet<String>> {
        self.environment_programs.as_ref()
    }

    /// Deterministic field-wise blake3 digest of this snapshot.
    ///
    /// Computed field-by-field under a versioned domain tag (never over a
    /// serialized encoding), so formatting or field-order changes cannot rotate
    /// the digest while any semantic change to any fact does.
    #[must_use]
    pub fn digest(&self) -> ContentHash {
        let mut h = blake3::Hasher::new();
        hash_field(&mut h, "domain", DEPLOYMENT_FACTS_DIGEST_DOMAIN.as_bytes());
        hash_field(
            &mut h,
            "containment.require_contained_model_stages",
            &[u8::from(self.containment.require_contained_model_stages)],
        );
        hash_field(
            &mut h,
            "ceilings.output_bytes",
            &self.budget_ceilings.output_bytes.to_le_bytes(),
        );
        hash_field(
            &mut h,
            "ceilings.work_delta_bytes",
            &self.budget_ceilings.work_delta_bytes.to_le_bytes(),
        );
        hash_field(
            &mut h,
            "ceilings.work_delta_entries",
            &self.budget_ceilings.work_delta_entries.to_le_bytes(),
        );
        hash_opt_u64(
            &mut h,
            "ceilings.capsule_memory_bytes",
            self.budget_ceilings.capsule_memory_bytes,
        );
        hash_opt_u32(
            &mut h,
            "ceilings.capsule_process_count",
            self.budget_ceilings.capsule_process_count,
        );
        if !self.profile_ceilings.is_empty() {
            hash_field(
                &mut h,
                "profile_ceilings.len",
                &(self.profile_ceilings.len() as u64).to_le_bytes(),
            );
            for (name, override_cfg) in &self.profile_ceilings {
                hash_field(&mut h, "profile_ceilings.name", name.as_bytes());
                hash_opt_u64(
                    &mut h,
                    "profile_ceilings.output_bytes",
                    override_cfg.output_bytes,
                );
                hash_opt_u64(
                    &mut h,
                    "profile_ceilings.work_delta_bytes",
                    override_cfg.work_delta_bytes,
                );
                hash_opt_u32(
                    &mut h,
                    "profile_ceilings.work_delta_entries",
                    override_cfg.work_delta_entries,
                );
                hash_opt_u64(
                    &mut h,
                    "profile_ceilings.capsule_memory_bytes",
                    override_cfg.capsule_memory_bytes,
                );
                hash_opt_u32(
                    &mut h,
                    "profile_ceilings.capsule_process_count",
                    override_cfg.capsule_process_count,
                );
            }
        }
        hash_field(
            &mut h,
            "agents.len",
            &(self.agents.len() as u64).to_le_bytes(),
        );
        for (label, cfg) in &self.agents {
            hash_field(&mut h, "agent.label", label.as_bytes());
            match cfg {
                AgentBackendConfig::Shell {} => {
                    hash_field(&mut h, "agent.kind", b"shell");
                }
                AgentBackendConfig::Harness {
                    model,
                    reasoning_effort,
                    adapter,
                    provider,
                    credential,
                    env,
                } => {
                    hash_field(&mut h, "agent.kind", b"harness");
                    hash_opt_str(&mut h, "agent.model", model.as_deref());
                    hash_opt_str(
                        &mut h,
                        "agent.reasoning_effort",
                        reasoning_effort.as_deref(),
                    );
                    hash_opt_str(&mut h, "agent.adapter", adapter.as_deref());
                    if let Some(provider) = provider {
                        let encoded = serde_json::to_vec(provider).unwrap_or_default();
                        hash_field(&mut h, "agent.provider", &encoded);
                    }
                    match credential {
                        Some(cred) => {
                            hash_field(&mut h, "agent.credential.present", &[1]);
                            hash_field(&mut h, "agent.credential.mode", cred.mode.as_bytes());
                            hash_field(&mut h, "agent.credential.source", cred.source.as_bytes());
                        }
                        None => {
                            hash_field(&mut h, "agent.credential.present", &[0]);
                        }
                    }
                    hash_field(&mut h, "agent.env.len", &(env.len() as u64).to_le_bytes());
                    for (k, v) in env {
                        hash_field(&mut h, "agent.env.key", k.as_bytes());
                        hash_field(&mut h, "agent.env.val", v.as_bytes());
                    }
                }
            }
        }
        hash_field(
            &mut h,
            "egress_allow.len",
            &(self.egress_allow.len() as u64).to_le_bytes(),
        );
        for authority in &self.egress_allow {
            hash_field(&mut h, "egress_allow.host", authority.host().as_bytes());
            hash_field(&mut h, "egress_allow.port", &authority.port().to_le_bytes());
        }
        match &self.environment_programs {
            Some(programs) => {
                hash_field(&mut h, "environment_programs.present", &[1]);
                hash_field(
                    &mut h,
                    "environment_programs.len",
                    &(programs.len() as u64).to_le_bytes(),
                );
                for program in programs {
                    hash_field(&mut h, "environment_programs.entry", program.as_bytes());
                }
            }
            None => {
                hash_field(&mut h, "environment_programs.present", &[0]);
            }
        }
        ContentHash::new(*h.finalize().as_bytes())
    }

    /// Convert into the self-verifying wire/file JSON document.
    #[must_use]
    pub fn to_document(&self) -> DeploymentFactsDocument {
        DeploymentFactsDocument {
            schema_version: DEPLOYMENT_FACTS_SCHEMA_VERSION,
            digest: self.digest(),
            containment: self.containment,
            budget_ceilings: self.budget_ceilings,
            profile_ceilings: self.profile_ceilings.clone(),
            agents: self.agents.clone(),
            egress_allow: self.egress_allow.clone(),
            environment_programs: self.environment_programs.clone(),
        }
    }

    /// Verify a wire/file [`DeploymentFactsDocument`] and convert it into
    /// [`DeploymentFacts`].
    ///
    /// # Errors
    ///
    /// - [`DEPLOYMENT_FACTS_SCHEMA_UNSUPPORTED`] when `schema_version` differs
    ///   from [`DEPLOYMENT_FACTS_SCHEMA_VERSION`].
    /// - [`DEPLOYMENT_FACTS_DIGEST_MISMATCH`] when the document's carried
    ///   `digest` disagrees with the digest derived from its fields.
    pub fn from_document(doc: DeploymentFactsDocument) -> KataResult<Self> {
        if doc.schema_version != DEPLOYMENT_FACTS_SCHEMA_VERSION {
            return Err(KataError::Validation(format!(
                "{DEPLOYMENT_FACTS_SCHEMA_UNSUPPORTED}: deployment facts schema_version {} is \
                 not supported; this build accepts only {DEPLOYMENT_FACTS_SCHEMA_VERSION}",
                doc.schema_version
            )));
        }
        let facts = Self {
            containment: doc.containment,
            budget_ceilings: doc.budget_ceilings,
            profile_ceilings: doc.profile_ceilings,
            agents: doc.agents,
            egress_allow: doc.egress_allow,
            environment_programs: doc.environment_programs,
        };
        let actual = facts.digest();
        if actual != doc.digest {
            return Err(KataError::Validation(format!(
                "{DEPLOYMENT_FACTS_DIGEST_MISMATCH}: deployment facts carried digest {} but its \
                 fields hash to {actual}",
                doc.digest
            )));
        }
        Ok(facts)
    }

    /// Decode and verify a JSON-encoded [`DeploymentFactsDocument`].
    pub fn from_json_bytes(bytes: &[u8]) -> KataResult<Self> {
        let doc: DeploymentFactsDocument = serde_json::from_slice(bytes).map_err(|err| {
            KataError::Validation(format!("failed to parse deployment facts JSON: {err}"))
        })?;
        Self::from_document(doc)
    }

    /// Serialize as a pretty-printed self-verifying JSON document.
    pub fn to_json_pretty(&self) -> KataResult<String> {
        serde_json::to_string_pretty(&self.to_document()).map_err(|err| {
            KataError::Internal(format!("failed to serialize deployment facts JSON: {err}"))
        })
    }
}

/// Self-verifying wire and file representation of [`DeploymentFacts`], served
/// at `GET /api/v1/deployment/facts` and consumed by `kata check --against`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeploymentFactsDocument {
    pub schema_version: u32,
    pub digest: ContentHash,
    pub containment: ContainmentConfig,
    pub budget_ceilings: NodeBudgetCeilings,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub profile_ceilings: BTreeMap<String, ProfileResourceCeiling>,
    #[serde(deserialize_with = "deserialize_agents")]
    pub agents: BTreeMap<String, AgentBackendConfig>,
    pub egress_allow: BTreeSet<EgressAuthority>,
    #[serde(default)]
    pub environment_programs: Option<BTreeSet<String>>,
}

fn hash_opt_u64(h: &mut blake3::Hasher, label: &str, value: Option<u64>) {
    match value {
        Some(v) => {
            hash_field(h, label, &[1]);
            hash_field(h, label, &v.to_le_bytes());
        }
        None => {
            hash_field(h, label, &[0]);
        }
    }
}

fn hash_opt_u32(h: &mut blake3::Hasher, label: &str, value: Option<u32>) {
    match value {
        Some(v) => {
            hash_field(h, label, &[1]);
            hash_field(h, label, &v.to_le_bytes());
        }
        None => {
            hash_field(h, label, &[0]);
        }
    }
}

fn hash_opt_str(h: &mut blake3::Hasher, label: &str, value: Option<&str>) {
    match value {
        Some(v) => {
            hash_field(h, label, &[1]);
            hash_field(h, label, v.as_bytes());
        }
        None => {
            hash_field(h, label, &[0]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AgentCredentialDecl;
    use crate::node_profile::DEFAULT_NODE_BUDGET_CEILINGS;

    fn sample_facts() -> DeploymentFacts {
        DeploymentFacts::new(
            ContainmentConfig {
                require_contained_model_stages: true,
            },
            NodeBudgetCeilings {
                capsule_memory_bytes: Some(512 * 1024 * 1024),
                capsule_process_count: Some(64),
                ..DEFAULT_NODE_BUDGET_CEILINGS
            },
            BTreeMap::from([(
                "default".to_string(),
                AgentBackendConfig::Harness {
                    model: Some("claude-sonnet-4-6".to_string()),
                    reasoning_effort: Some("medium".to_string()),
                    adapter: Some("nanocode_anthropic".to_string()),
                    provider: None,
                    credential: Some(AgentCredentialDecl {
                        mode: "api_key".to_string(),
                        source: "env:ANTHROPIC_API_KEY".to_string(),
                    }),
                    env: BTreeMap::from([("TERM".to_string(), "dumb".to_string())]),
                },
            )]),
            BTreeSet::from([EgressAuthority::from_authority_str("api.example.com:443").unwrap()]),
            Some(BTreeSet::from(["sh".to_string(), "git".to_string()])),
        )
    }

    #[test]
    fn json_round_trip_preserves_fields_and_digest() {
        let facts = sample_facts();
        let json = facts.to_json_pretty().unwrap();
        let decoded = DeploymentFacts::from_json_bytes(json.as_bytes()).unwrap();
        assert_eq!(decoded, facts);
        assert_eq!(decoded.digest(), facts.digest());
    }

    #[test]
    fn tampered_field_with_original_digest_is_refused_by_name() {
        let facts = sample_facts();
        let mut doc = facts.to_document();
        doc.containment.require_contained_model_stages = false;
        let err = DeploymentFacts::from_document(doc).unwrap_err();
        assert!(
            err.to_string().contains(DEPLOYMENT_FACTS_DIGEST_MISMATCH),
            "expected {DEPLOYMENT_FACTS_DIGEST_MISMATCH}, got {err}"
        );
    }

    #[test]
    fn unsupported_schema_version_is_refused_by_name() {
        let facts = sample_facts();
        let mut doc = facts.to_document();
        doc.schema_version = DEPLOYMENT_FACTS_SCHEMA_VERSION + 1;
        let err = DeploymentFacts::from_document(doc).unwrap_err();
        assert!(
            err.to_string()
                .contains(DEPLOYMENT_FACTS_SCHEMA_UNSUPPORTED),
            "expected {DEPLOYMENT_FACTS_SCHEMA_UNSUPPORTED}, got {err}"
        );
    }

    #[test]
    fn unknown_json_field_is_refused() {
        let facts = sample_facts();
        let mut value = serde_json::to_value(facts.to_document()).unwrap();
        value
            .as_object_mut()
            .unwrap()
            .insert("extra_field".to_string(), serde_json::json!(true));
        let bytes = serde_json::to_vec(&value).unwrap();
        assert!(DeploymentFacts::from_json_bytes(&bytes).is_err());
    }

    #[test]
    fn digest_moves_when_any_fact_changes() {
        let base = sample_facts();
        let base_digest = base.digest();

        let mut changed_env = base.to_document();
        changed_env.environment_programs = Some(BTreeSet::from(["sh".to_string()]));
        let changed_env_facts = DeploymentFacts::new(
            changed_env.containment,
            changed_env.budget_ceilings,
            changed_env.agents,
            changed_env.egress_allow,
            changed_env.environment_programs,
        );
        assert_ne!(changed_env_facts.digest(), base_digest);

        let mut no_env = base.to_document();
        no_env.environment_programs = None;
        let no_env_facts = DeploymentFacts::new(
            no_env.containment,
            no_env.budget_ceilings,
            no_env.agents,
            no_env.egress_allow,
            no_env.environment_programs,
        );
        assert_ne!(no_env_facts.digest(), base_digest);
    }

    #[test]
    fn per_profile_ceilings_override_node_defaults_and_rotate_digest() {
        let base = sample_facts();
        let base_digest = base.digest();

        let mut profile_ceilings = BTreeMap::new();
        profile_ceilings.insert(
            "build".to_owned(),
            ProfileResourceCeiling {
                capsule_memory_bytes: Some(4 * 1024 * 1024 * 1024),
                capsule_process_count: Some(256),
                ..ProfileResourceCeiling::default()
            },
        );
        let with_profiles = base.clone().with_profile_ceilings(profile_ceilings);
        assert_ne!(
            with_profiles.digest(),
            base_digest,
            "adding per-profile ceilings must rotate the DeploymentFacts digest"
        );

        let build_ceilings = with_profiles.effective_budget_ceilings(Some("build"));
        assert_eq!(
            build_ceilings.capsule_memory_bytes,
            Some(4 * 1024 * 1024 * 1024)
        );
        assert_eq!(build_ceilings.capsule_process_count, Some(256));
        assert_eq!(
            build_ceilings.output_bytes,
            base.budget_ceilings().output_bytes,
            "unset override fields inherit the node-wide ceiling"
        );

        let other_ceilings = with_profiles.effective_budget_ceilings(Some("review"));
        assert_eq!(other_ceilings, base.budget_ceilings());

        let json = with_profiles.to_json_pretty().unwrap();
        let decoded = DeploymentFacts::from_json_bytes(json.as_bytes()).unwrap();
        assert_eq!(decoded, with_profiles);
    }
}
