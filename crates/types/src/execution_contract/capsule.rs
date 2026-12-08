//! The capsule: the immutable, identity-folded unit of worker input.

use serde::{Deserialize, Deserializer, Serialize};
use smol_str::SmolStr;

use crate::cache::hash_field;
use crate::execution_platform::ExecutorTerm;
use crate::primitives::FixedBytes;
use crate::{KataError, KataResult};

use super::action::{ShellCaptureSpec, hash_shell_capture, refuse_unrunnable_argv};
use super::{
    BuildCachePolicy, CapsuleBudgets, CapsuleGitView, CapsuleId, CapsuleNetwork, CapsuleProcess,
    CapsuleReuseKey, CapsuleWorkView, EXECUTION_CONTRACT_SCHEMA_VERSION, EnvironmentId,
    GuestMapping, OccurrenceId, PlatformId, PreparedActionId, current_schema_version, domain,
    kata_rendered_env, refuse_declared_agent_env,
};

#[cfg(doc)]
use super::{ArtifactRef, GuestPath, action::ArtifactRefRaw};
#[cfg(doc)]
use crate::agent::AdapterKind;

/// The [`CapsuleProcess`] fold, shared by `Capsule::new` and
/// [`Capsule::reuse_key`] so the id and the cache key can never disagree about
/// the shape. The VARIANT TAG is folded first, domain-separating the arms: a
/// `Command`'s argument vector and an `Agent`'s turn fields never fold under
/// one tag.
fn hash_capsule_process(hasher: &mut blake3::Hasher, process: &CapsuleProcess) {
    match process {
        CapsuleProcess::Command { argv } => {
            hash_field(hasher, "process", b"command");
            hash_field(hasher, "argv", &(argv.len() as u64).to_le_bytes());
            for argument in argv {
                hash_field(hasher, "argument", argument.as_bytes());
            }
        }
        CapsuleProcess::Agent(turn) => {
            hash_field(hasher, "process", b"agent");
            hash_field(hasher, "adapter", turn.adapter.as_label().as_bytes());
            match &turn.model {
                Some(model) => hash_field(hasher, "model", model.as_bytes()),
                None => hash_field(hasher, "model", &[]),
            }
            // `reasoning_effort` folds ONLY when declared — no `None` field
            // at all, so a turn that declares no effort hashes as though the
            // field did not exist. It is part of the reuse key
            // by construction: two turns differing only in effort are
            // different capsules and never adopt each other's answer.
            if let Some(effort) = &turn.reasoning_effort {
                hash_field(hasher, "reasoning_effort", effort.as_bytes());
            }
            // The schema folds ONLY when sent, as `serde_json`'s canonical
            // bytes (object keys in sorted order): the same contract yields the
            // same bytes, and two turns differing only in the schema the vendor
            // holds the answer to are different capsules.
            if let Some(schema) = &turn.output_schema {
                hash_field(hasher, "output_schema", schema.to_string().as_bytes());
            }
            if let Some(provider) = &turn.provider {
                let canonical = serde_json::to_string(provider)
                    .expect("AgentProviderConfig serializes deterministically");
                hash_field(hasher, "provider", canonical.as_bytes());
            }
            hash_field(hasher, "prompt", turn.prompt.0.as_bytes());
            // The credential REFERENCE folds — two turns differing only in
            // WHICH login or env var they resolve are different stages.
            // The value never does: it is the worker's secret, not the
            // contract's.
            match &turn.credential {
                Some(reference) => {
                    hash_field(hasher, "credential", b"declared");
                    hash_field(hasher, "mode", reference.mode.as_label().as_bytes());
                    hash_field(hasher, "source", reference.source.as_declared().as_bytes());
                }
                None => hash_field(hasher, "credential", b"none"),
            }
            // The declared env folds in BTreeMap order — two turns differing
            // only in a variable are different stages.
            hash_field(hasher, "env", &(turn.env.len() as u64).to_le_bytes());
            for (key, value) in &turn.env {
                hash_field(hasher, "var", key.as_bytes());
                hash_field(hasher, "value", value.as_bytes());
            }
        }
    }
}

/// The [`CapsuleNetwork`] fold — see [`hash_capsule_process`]. The `Egress`
/// arm's entries fold in the `BTreeSet`'s sorted order.
fn hash_capsule_network(hasher: &mut blake3::Hasher, network: &CapsuleNetwork) {
    match network {
        CapsuleNetwork::Offline => hash_field(hasher, "network", b"offline"),
        CapsuleNetwork::Egress { allowlist } => {
            hash_field(hasher, "network", b"egress");
            hash_field(hasher, "allowlist", &(allowlist.len() as u64).to_le_bytes());
            for authority in allowlist {
                hash_field(hasher, "host", authority.host().as_bytes());
                hash_field(hasher, "port", &authority.port().to_le_bytes());
            }
        }
    }
}

/// The [`CapsuleGitView`] fold — see [`hash_capsule_process`]. `None` and
/// `Some` fold under different bytes so an absent view never aliases a
/// declared one; the history folds by its [`ArtifactRef`]'s ID, which already
/// commits to object, size and privacy.
fn hash_capsule_git_view(hasher: &mut blake3::Hasher, git_view: Option<&CapsuleGitView>) {
    match git_view {
        None => hash_field(hasher, "git_view", b"none"),
        Some(view) => {
            hash_field(hasher, "git_view", b"declared");
            hash_field(hasher, "history", view.history.id().0.as_bytes());
            hash_field(hasher, "base_commit", view.base_commit.as_bytes());
            match &view.branch {
                None => hash_field(hasher, "branch", b"none"),
                Some(branch) => {
                    hash_field(hasher, "branch", b"declared");
                    hash_field(hasher, "branch_name", branch.name.as_bytes());
                    hash_field(hasher, "branch_commit", branch.commit.as_bytes());
                }
            }
            hash_field(hasher, "identity_name", view.identity.name.as_bytes());
            hash_field(hasher, "identity_email", view.identity.email.as_bytes());
        }
    }
}

/// The [`CapsuleWorkView`] fold — see [`hash_capsule_git_view`], whose
/// `none`/`declared` split this mirrors: an absent view never aliases a
/// declared one, and each include pattern folds in the sorted order
/// [`Capsule::new`] established.
fn hash_capsule_work_view(hasher: &mut blake3::Hasher, work_view: Option<&CapsuleWorkView>) {
    match work_view {
        None => hash_field(hasher, "work_view", b"none"),
        Some(view) => {
            hash_field(hasher, "work_view", b"declared");
            hash_field(
                hasher,
                "include",
                &(view.include.len() as u64).to_le_bytes(),
            );
            for pattern in &view.include {
                hash_field(hasher, "pattern", pattern.as_bytes());
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Capsule {
    schema_version: u32,
    id: CapsuleId,
    occurrence: OccurrenceId,
    action: PreparedActionId,
    environment: EnvironmentId,
    platform: PlatformId,
    inputs: Vec<GuestMapping>,
    process: CapsuleProcess,
    network: CapsuleNetwork,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    build_cache: Option<BuildCachePolicy>,
    git_view: Option<CapsuleGitView>,
    work_view: Option<CapsuleWorkView>,
    budgets: CapsuleBudgets,
    /// Optional native structured shell-stage capture specification.
    ///
    /// `None` for legacy raw stdout capture and for every `Agent` capsule;
    /// skipped from serialization and identity hashing when `None` so existing
    /// contracts and goldens remain 100% byte-identical.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    shell_capture: Option<ShellCaptureSpec>,
}

impl Capsule {
    /// The hard ceiling on a capsule object's encoded length, for every reader of one.
    ///
    /// A capsule cannot state its own size bound: the bound has to hold BEFORE the
    /// capsule is read, and a frame's `size_bytes` is a value the sender chose. So this
    /// is a reader's own refusal, and it is generous rather than tuned — a capsule is
    /// identities, guest paths and budgets, and the largest thing in it is its mapping
    /// list. A megabyte is thousands of mappings.
    ///
    /// ONE constant because a capsule has more than one reader: the worker's
    /// `capsule_frame::resolve` and the main's `capsule_result` both read the same object,
    /// and two readers that disagreed about whether it is readable would split one
    /// capsule into a runnable half and an unsettleable half.
    pub const MAXIMUM_ENCODED_BYTES: u64 = 1024 * 1024;

    /// Inputs are sorted by guest path so identity does not depend on the order
    /// a caller happened to collect them in. Two mappings for one guest path are
    /// refused rather than ordered: which one wins would be an invented answer.
    ///
    /// # Refused set
    ///
    /// Whatever [`refuse_unrunnable_argv`] refuses over `Command`'s `argv` —
    /// plus a `CapsuleNetwork::Egress` whose
    /// allowlist is EMPTY (`capsule_egress_allowlist_empty`: `Offline` is the
    /// spelling for "no egress", so an egress that names nothing is a declared
    /// posture that says nothing), and an `Agent` turn with `model =
    /// Some("")` (`capsule_agent_model_empty`: `None` is the spelling for the
    /// vendor's default), and an `Agent` turn carrying an `output_schema` whose
    /// kind does not [carry one](AdapterKind::carries_strict_output_schema)
    /// (`capsule_agent_output_schema_uncarried`), plus whatever
    /// [`refuse_declared_agent_env`] refuses
    /// on an `Agent` turn's declared `env` — the `capsule_agent_env_*` names,
    /// including any key kata itself renders (`capsule_agent_env_channel_owned`:
    /// `PATH`, the egress plumbing's eight, the toolhost's `HOME`, or the
    /// reserved `XDG_RUNTIME_DIR`) —
    /// plus the git-view rule: a `Some` `git_view` is refused unless `/work` is
    /// among the mappings (`git_view_requires_work` — the view is a look at the
    /// working tree's history, so a capsule with no `/work` for it to describe
    /// would be carrying a claim the bundle cannot render) — and its v11
    /// sibling: a `Some` `work_view` on the same ground
    /// (`work_view_requires_work` — the view confines the tree `/work` maps,
    /// and a capsule without one claims a confinement nothing enforces).
    pub fn new(
        occurrence: OccurrenceId,
        action: PreparedActionId,
        environment: EnvironmentId,
        platform: PlatformId,
        inputs: Vec<GuestMapping>,
        process: CapsuleProcess,
        network: CapsuleNetwork,
        git_view: Option<CapsuleGitView>,
        budgets: CapsuleBudgets,
        work_view: Option<CapsuleWorkView>,
    ) -> KataResult<Self> {
        Self::new_inner(
            occurrence,
            action,
            environment,
            platform,
            inputs,
            process,
            network,
            None,
            git_view,
            budgets,
            work_view,
            None,
        )
    }

    /// Attach a validated native structured shell capture specification to a
    /// `Command` capsule, recomputing its content-addressed [`CapsuleId`].
    ///
    /// # Errors
    ///
    /// Refuses `shell_capture_requires_command` if this capsule runs an `Agent`
    /// turn, and whatever [`ShellCaptureSpec::validate`] refuses.
    pub fn with_shell_capture(mut self, spec: ShellCaptureSpec) -> KataResult<Self> {
        spec.validate()?;
        if !matches!(self.process, CapsuleProcess::Command { .. }) {
            return Err(KataError::Validation(
                "shell_capture_requires_command: structured shell capture is admitted only on \
                 a `Command` capsule, never on an `Agent` turn"
                    .to_owned(),
            ));
        }
        self.shell_capture = Some(spec);
        self.id = self.compute_id();
        Ok(self)
    }

    #[allow(clippy::too_many_arguments)]
    fn new_inner(
        occurrence: OccurrenceId,
        action: PreparedActionId,
        environment: EnvironmentId,
        platform: PlatformId,
        mut inputs: Vec<GuestMapping>,
        process: CapsuleProcess,
        network: CapsuleNetwork,
        build_cache: Option<BuildCachePolicy>,
        git_view: Option<CapsuleGitView>,
        budgets: CapsuleBudgets,
        mut work_view: Option<CapsuleWorkView>,
        shell_capture: Option<ShellCaptureSpec>,
    ) -> KataResult<Self> {
        if let Some(spec) = &shell_capture {
            spec.validate()?;
            if !matches!(process, CapsuleProcess::Command { .. }) {
                return Err(KataError::Validation(
                    "shell_capture_requires_command: structured shell capture is admitted only on \
                     a `Command` capsule, never on an `Agent` turn"
                        .to_owned(),
                ));
            }
        }
        if let CapsuleProcess::Command { argv } = &process {
            refuse_unrunnable_argv(argv)?;
        }
        if let CapsuleProcess::Agent(turn) = &process
            && turn.model.as_ref().is_some_and(SmolStr::is_empty)
        {
            return Err(KataError::Validation(
                "capsule_agent_model_empty: a `Some(\"\")` model is not a name — the vendor's default selection is spelled `None`, so an empty model is a declared selection that names nothing".to_owned(),
            ));
        }
        if let CapsuleProcess::Agent(turn) = &process
            && let Some(provider) = turn.provider.as_deref()
            && let Err(detail) =
                provider.validate_for(turn.adapter, turn.credential.as_ref().map(|c| c.mode))
        {
            return Err(KataError::Validation(format!(
                "provider_config_invalid: {detail}"
            )));
        }
        if let CapsuleProcess::Agent(turn) = &process
            && turn.output_schema.is_some()
            && !turn.carries_strict_output_schema()
        {
            return Err(KataError::Validation(format!(
                "capsule_agent_output_schema_uncarried: a `{}` turn carries an output schema, \
                 and that adapter's protocol has no channel for one — the capsule would claim a \
                 constraint the vendor never sees",
                turn.adapter.as_label()
            )));
        }
        if let CapsuleProcess::Agent(turn) = &process {
            // The declared-env refused set, stated on the field and shared
            // with CHECK: kata's own rendered names (`PATH`, the egress
            // plumbing's, the toolhost's `HOME`) are not the node's to set; a
            // credential-shaped name would bake a secret into identity.
            refuse_declared_agent_env(&turn.env, &kata_rendered_env(turn.adapter))?;
        }
        if let CapsuleNetwork::Egress { allowlist } = &network
            && allowlist.is_empty()
        {
            return Err(KataError::Validation(
                    "capsule_egress_allowlist_empty: a capsule declaring `Egress` must name at least one authority — `Offline` is the spelling for no egress, so an empty allowlist is a posture that claims a mechanism and grants nothing"
                        .to_owned(),
                ));
        }
        inputs.sort_by(|left, right| left.guest_path.cmp(&right.guest_path));
        if let Some(duplicate) = inputs
            .windows(2)
            .find(|pair| pair[0].guest_path == pair[1].guest_path)
        {
            return Err(KataError::Validation(format!(
                "capsule maps guest path {:?} more than once",
                duplicate[0].guest_path.as_str()
            )));
        }
        if git_view.is_some()
            && !inputs
                .iter()
                .any(|input| input.guest_path.as_str() == "/work")
        {
            return Err(KataError::Validation(
                "git_view_requires_work: a capsule's git view is a look at its own /work \
                 history — admitted only on a capsule that maps /work, and this one does not"
                    .to_owned(),
            ));
        }
        if work_view.is_some()
            && !inputs
                .iter()
                .any(|input| input.guest_path.as_str() == "/work")
        {
            return Err(KataError::Validation(
                "work_view_requires_work: a capsule's work view confines the tree its /work \
                 maps — admitted only on a capsule that maps /work, and this one does not"
                    .to_owned(),
            ));
        }
        // The include list is the capsule's byte shape AND its hash input, so
        // the canonical order is established here once — a caller that
        // gathered `reads` then `produces_files` and one that gathered them
        // the other way round mint the same capsule.
        if let Some(view) = work_view.as_mut() {
            view.include.sort();
            view.include.dedup();
        }
        let mut capsule = Self {
            schema_version: EXECUTION_CONTRACT_SCHEMA_VERSION,
            id: CapsuleId(FixedBytes([0u8; 32])),
            occurrence,
            action,
            environment,
            platform,
            inputs,
            process,
            network,
            build_cache,
            git_view,
            work_view,
            budgets,
            shell_capture,
        };
        capsule.id = capsule.compute_id();
        Ok(capsule)
    }

    /// Attach a validated scoped [`BuildCachePolicy`] permit to this capsule,
    /// recomputing its canonical [`CapsuleId`] (ADR 0005 Layer 6B / ADR 0007).
    ///
    /// When `build_cache` is `None`, neither serialized bytes nor the canonical
    /// hash include any build-cache field; attaching `Some(policy)` folds every
    /// permit field deterministically into both [`Self::id`] and
    /// [`Self::reuse_key`].
    #[must_use]
    pub fn with_build_cache(mut self, policy: BuildCachePolicy) -> Self {
        self.build_cache = Some(policy);
        self.id = self.compute_id();
        self
    }

    /// Recompute the capsule's canonical [`CapsuleId`] over every semantic field.
    fn compute_id(&self) -> CapsuleId {
        let mut hasher = blake3::Hasher::new();
        hash_field(&mut hasher, &domain("capsule"), &[]);
        hash_field(&mut hasher, "occurrence", self.occurrence.0.as_bytes());
        hash_field(&mut hasher, "action", self.action.0.as_bytes());
        hash_field(&mut hasher, "environment", self.environment.0.as_bytes());
        hash_field(&mut hasher, "platform", self.platform.0.as_bytes());
        hash_field(
            &mut hasher,
            "inputs",
            &(self.inputs.len() as u64).to_le_bytes(),
        );
        for input in &self.inputs {
            hash_field(&mut hasher, "artifact", input.artifact.0.as_bytes());
            hash_field(
                &mut hasher,
                "guest_path",
                input.guest_path.as_str().as_bytes(),
            );
            hash_field(&mut hasher, "access", input.access.as_tag().as_bytes());
        }
        hash_capsule_process(&mut hasher, &self.process);
        hash_capsule_network(&mut hasher, &self.network);
        if let Some(policy) = &self.build_cache {
            policy.fold_into_hash(&mut hasher);
        }
        hash_capsule_git_view(&mut hasher, self.git_view.as_ref());
        hash_capsule_work_view(&mut hasher, self.work_view.as_ref());
        hash_field(
            &mut hasher,
            "wall_time_ms",
            &self.budgets.wall_time_ms.to_le_bytes(),
        );
        hash_field(
            &mut hasher,
            "output_bytes",
            &self.budgets.output_bytes.to_le_bytes(),
        );
        hash_field(
            &mut hasher,
            "memory_bytes",
            &self.budgets.memory_bytes.to_le_bytes(),
        );
        hash_field(
            &mut hasher,
            "process_count",
            &self.budgets.process_count.to_le_bytes(),
        );
        hash_field(
            &mut hasher,
            "result_bytes",
            &self.budgets.result_bytes.to_le_bytes(),
        );
        hash_field(
            &mut hasher,
            "result_entries",
            &self.budgets.result_entries.to_le_bytes(),
        );
        hash_field(
            &mut hasher,
            "work_delta_bytes",
            &self.budgets.work_delta_bytes.to_le_bytes(),
        );
        hash_field(
            &mut hasher,
            "work_delta_entries",
            &self.budgets.work_delta_entries.to_le_bytes(),
        );
        hash_shell_capture(&mut hasher, self.shell_capture.as_ref());
        CapsuleId(FixedBytes(*hasher.finalize().as_bytes()))
    }

    #[must_use]
    pub const fn id(&self) -> CapsuleId {
        self.id
    }

    #[must_use]
    pub const fn occurrence(&self) -> OccurrenceId {
        self.occurrence
    }

    #[must_use]
    pub const fn action(&self) -> PreparedActionId {
        self.action
    }

    #[must_use]
    pub const fn environment(&self) -> EnvironmentId {
        self.environment
    }

    #[must_use]
    pub const fn platform(&self) -> PlatformId {
        self.platform
    }

    /// Sorted by guest path, one mapping per path.
    #[must_use]
    pub fn inputs(&self) -> &[GuestMapping] {
        &self.inputs
    }

    /// WHAT the capsule's container runs — the v8 [`CapsuleProcess`].
    ///
    /// # Why the process is in the capsule and therefore in its id
    ///
    /// A capsule names its action by [`PreparedActionId`], whose
    /// [`ActionManifest`](crate::cache::ActionManifest) `command` is a CONTENT HASH of
    /// the checked stage contract. A hash proves that two actions are the same; it
    /// cannot be `execve`d. So before v5 the bytes a container actually ran were a
    /// separate parameter of `kata_worker::oci_bundle::spec_for`, chosen by whoever
    /// called the driver — which means two capsules sharing one id could run two
    /// different programs, and a capsule id could not answer *"what did this attempt
    /// run"*. Folding the vector into the id is what makes the answer the
    /// authorization's rather than the caller's; the same argument binds an agent
    /// turn's kind, model and prompt.
    ///
    /// A `Command`'s `argv[0]` is resolved by the runtime against the `PATH`
    /// the bound Nix environment's `path_prepend` renders, so a capsule carries a
    /// PROGRAM NAME and not a host path — the same reason a mapping carries a
    /// [`GuestPath`].
    #[must_use]
    pub const fn process(&self) -> &CapsuleProcess {
        &self.process
    }

    /// The capsule's DECLARED network posture — [`CapsuleNetwork`]. Folded into
    /// the id like every field: a capsule that may reach an authority is a
    /// different capsule from one that may not.
    #[must_use]
    pub const fn network(&self) -> &CapsuleNetwork {
        &self.network
    }

    /// Optional scoped build-cache permit granted to this capsule (ADR 0005 Layer 6B).
    ///
    /// When `None`, the worker spawns no build-cache proxy and passes no
    /// `KATA_BUILD_CACHE_URL` or `SCCACHE_WEBDAV_ENDPOINT` environment variables.
    #[must_use]
    pub const fn build_cache(&self) -> Option<&BuildCachePolicy> {
        self.build_cache.as_ref()
    }

    /// The capsule's git view, when it declares one — contract v10's
    /// [`CapsuleGitView`]. `Some` only on a capsule that maps `/work` (the
    /// `git_view_requires_work` refusal in [`Capsule::new`]); the
    /// worker renders it as the attempt's `/git-history` mount, its `/git`
    /// scratch repository and the `/work/.git` gitfile.
    #[must_use]
    pub const fn git_view(&self) -> Option<&CapsuleGitView> {
        self.git_view.as_ref()
    }

    /// The capsule's confined `/work` view, when it declares one — contract
    /// v11's [`CapsuleWorkView`]. `Some` only on a capsule that maps `/work`
    /// (the `work_view_requires_work` refusal in [`Capsule::new`]); the worker
    /// materializes only the members it covers and the delta treats every
    /// member it does not as unchanged.
    #[must_use]
    pub const fn work_view(&self) -> Option<&CapsuleWorkView> {
        self.work_view.as_ref()
    }

    #[must_use]
    pub const fn budgets(&self) -> CapsuleBudgets {
        self.budgets
    }

    /// Optional native structured shell-stage capture specification.
    #[must_use]
    pub const fn shell_capture(&self) -> Option<&ShellCaptureSpec> {
        self.shell_capture.as_ref()
    }

    /// EVERY field of this capsule, handed out by ONE exhaustive destructure.
    ///
    /// The accessors above are projections each caller chooses; this is the whole
    /// value. It exists for the consumer that must react to every field rather
    /// than to a chosen few — `kata_worker::oci_bundle::spec_for`, whose
    /// `config.json` IS the capsule rendered for a container runtime. Without it
    /// a field added here would leave that renderer compiling and quietly
    /// producing a bundle that ignores what the capsule says, which is the
    /// boundary-drop the provider protocol's exhaustive destructures exist to make
    /// impossible on the wire.
    #[must_use]
    pub fn fields(&self) -> CapsuleFields<'_> {
        let Self {
            schema_version,
            id,
            occurrence,
            action,
            environment,
            platform,
            inputs,
            process,
            network,
            build_cache,
            git_view,
            work_view,
            budgets,
            shell_capture,
        } = self;
        CapsuleFields {
            schema_version: *schema_version,
            id: *id,
            occurrence: *occurrence,
            action: *action,
            environment: *environment,
            platform: *platform,
            inputs,
            process,
            network,
            build_cache: build_cache.as_ref(),
            git_view: git_view.as_ref(),
            work_view: work_view.as_ref(),
            budgets: *budgets,
            shell_capture: shell_capture.as_ref(),
        }
    }

    /// This capsule's CONTENT-CACHE key — see [`CapsuleReuseKey`].
    ///
    /// # Every field but the occurrence, and decided per field
    ///
    /// Derived from [`Self::fields`]' EXHAUSTIVE destructure, so a field added to a
    /// capsule fails to compile here until someone decides whether it belongs in the
    /// key. Two fields are bound to `_`, each for a stated reason:
    ///
    /// * `id` folds the occurrence, so it differs across executions by construction —
    ///   keying on it would make every lookup a miss;
    /// * `occurrence` is the one thing two reusable capsules must NOT share: it names
    ///   one execution's logical invocation, and the key exists to recognise equal work
    ///   across occurrences (the `PreparedAction` doc states the same intent for the
    ///   action: "excludes occurrence and placement").
    ///
    /// `schema_version` is not hashed as a field because the DOMAIN TAG carries it
    /// (`kata.execution.capsule_reuse.v<N>`): a contract bump rotates every key by
    /// construction, and a capsule of another version does not decode at all.
    ///
    /// Each remaining field is folded under its own name in the order [`Capsule::new`]
    /// folds it, the mappings in their stored (guest-path-sorted) order.
    ///
    /// # And one term that is not a capsule field
    ///
    /// `executor` — the node's [`ExecutorTerm`] (the rendered seccomp rules, the pinned
    /// youki's content hash and the OCI bundle template, `kata_worker::executor_term`)
    /// — is folded right after the domain tag. Every field above is something a
    /// workflow declared; the term is what kata's own machinery does to it, so a kata
    /// whose term moved misses every result keyed under the old one. What the term
    /// does and does not cover is `kata_worker::executor_term`'s module doc. It is a
    /// PARAMETER and never a field: the capsule id, the occurrence and the platform do
    /// not move when it does (it moves the content-cache key, and nothing else).
    #[must_use]
    pub fn reuse_key(&self, executor: &ExecutorTerm) -> CapsuleReuseKey {
        let mut hasher = blake3::Hasher::new();
        hash_field(&mut hasher, &domain("capsule_reuse"), &[]);
        hash_field(&mut hasher, "executor", executor.digest().as_ref());
        self.fold_reuse_inputs(&mut hasher);
        CapsuleReuseKey(FixedBytes(*hasher.finalize().as_bytes()))
    }

    /// Whether `self` and `other` carry equal REUSE INPUTS — every field
    /// [`Self::reuse_key`] folds, under no executor term: equal exactly when the two
    /// capsules answer one reuse key under every term. The operational reuse door's
    /// re-check of a hint's source, which proves the CAPSULES equal; which executor
    /// the source ran under is the hint key's fact, not the capsules'.
    #[must_use]
    pub fn has_reuse_inputs_of(&self, other: &Self) -> bool {
        let digest = |capsule: &Self| {
            let mut hasher = blake3::Hasher::new();
            capsule.fold_reuse_inputs(&mut hasher);
            hasher.finalize()
        };
        digest(self) == digest(other)
    }

    /// The capsule half of [`Self::reuse_key`]: every field but the id and the
    /// occurrence, in [`Capsule::new`]'s order.
    fn fold_reuse_inputs(&self, hasher: &mut blake3::Hasher) {
        let CapsuleFields {
            schema_version: _,
            id: _,
            occurrence: _,
            action,
            environment,
            platform,
            inputs,
            process,
            network,
            build_cache,
            git_view,
            work_view,
            budgets,
            shell_capture,
        } = self.fields();
        let CapsuleBudgets {
            wall_time_ms,
            output_bytes,
            memory_bytes,
            process_count,
            result_bytes,
            result_entries,
            work_delta_bytes,
            work_delta_entries,
        } = budgets;
        hash_field(hasher, "action", action.0.as_bytes());
        hash_field(hasher, "environment", environment.0.as_bytes());
        hash_field(hasher, "platform", platform.0.as_bytes());
        hash_field(hasher, "inputs", &(inputs.len() as u64).to_le_bytes());
        for GuestMapping {
            artifact,
            guest_path,
            access,
        } in inputs
        {
            hash_field(hasher, "artifact", artifact.0.as_bytes());
            hash_field(hasher, "guest_path", guest_path.as_str().as_bytes());
            hash_field(hasher, "access", access.as_tag().as_bytes());
        }
        hash_capsule_process(hasher, process);
        hash_capsule_network(hasher, network);
        if let Some(policy) = build_cache {
            policy.fold_into_hash(hasher);
        }
        hash_capsule_git_view(hasher, git_view);
        hash_capsule_work_view(hasher, work_view);
        hash_field(hasher, "wall_time_ms", &wall_time_ms.to_le_bytes());
        hash_field(hasher, "output_bytes", &output_bytes.to_le_bytes());
        hash_field(hasher, "memory_bytes", &memory_bytes.to_le_bytes());
        hash_field(hasher, "process_count", &process_count.to_le_bytes());
        hash_field(hasher, "result_bytes", &result_bytes.to_le_bytes());
        hash_field(hasher, "result_entries", &result_entries.to_le_bytes());
        hash_field(hasher, "work_delta_bytes", &work_delta_bytes.to_le_bytes());
        hash_field(
            hasher,
            "work_delta_entries",
            &work_delta_entries.to_le_bytes(),
        );
        hash_shell_capture(hasher, shell_capture);
    }
}

/// [`Capsule`]'s complete field set — see [`Capsule::fields`].
#[derive(Clone, Copy, Debug)]
pub struct CapsuleFields<'a> {
    /// The contract schema version this capsule was minted at.
    pub schema_version: u32,
    /// Its content-addressed identity.
    pub id: CapsuleId,
    /// The occurrence it executes.
    pub occurrence: OccurrenceId,
    /// The prepared action it executes.
    pub action: PreparedActionId,
    /// The Nix environment it binds.
    pub environment: EnvironmentId,
    /// The execution platform it was prepared for.
    pub platform: PlatformId,
    /// Its guest mappings, sorted by guest path, one per path.
    pub inputs: &'a [GuestMapping],
    /// What its container runs; see [`Capsule::process`].
    pub process: &'a CapsuleProcess,
    /// Its declared network posture; see [`Capsule::network`].
    pub network: &'a CapsuleNetwork,
    /// Its scoped build-cache permit, when declared; see [`Capsule::build_cache`].
    pub build_cache: Option<&'a BuildCachePolicy>,
    /// Its git view, when it declares one; see [`Capsule::git_view`].
    pub git_view: Option<&'a CapsuleGitView>,
    /// Its `/work` confinement view, when it declares one; see
    /// [`Capsule::work_view`].
    pub work_view: Option<&'a CapsuleWorkView>,
    /// Its bounds.
    pub budgets: CapsuleBudgets,
    /// Optional native structured shell capture specification.
    pub shell_capture: Option<&'a ShellCaptureSpec>,
}

/// Raw mirror of [`Capsule`]; see [`ArtifactRefRaw`].
#[derive(Deserialize)]
struct CapsuleRaw {
    /// Read only to refuse a foreign version: `current_schema_version` rejects
    /// anything but this build's, so the value itself is never needed.
    #[serde(rename = "schema_version", deserialize_with = "current_schema_version")]
    _schema_version: u32,
    id: CapsuleId,
    occurrence: OccurrenceId,
    action: PreparedActionId,
    environment: EnvironmentId,
    platform: PlatformId,
    inputs: Vec<GuestMapping>,
    process: CapsuleProcess,
    network: CapsuleNetwork,
    #[serde(default)]
    build_cache: Option<BuildCachePolicy>,
    git_view: Option<CapsuleGitView>,
    work_view: Option<CapsuleWorkView>,
    budgets: CapsuleBudgets,
    #[serde(default)]
    shell_capture: Option<ShellCaptureSpec>,
}

impl<'de> Deserialize<'de> for Capsule {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = CapsuleRaw::deserialize(deserializer)?;
        let recomputed = Self::new_inner(
            raw.occurrence,
            raw.action,
            raw.environment,
            raw.platform,
            raw.inputs,
            raw.process,
            raw.network,
            raw.build_cache,
            raw.git_view,
            raw.budgets,
            raw.work_view,
            raw.shell_capture,
        )
        .map_err(serde::de::Error::custom)?;
        if recomputed.id != raw.id {
            return Err(serde::de::Error::custom(format!(
                "capsule id {} does not match its body (recomputed {})",
                raw.id.0, recomputed.id.0
            )));
        }
        Ok(recomputed)
    }
}
