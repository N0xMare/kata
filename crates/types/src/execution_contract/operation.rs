//! Logical operations: their stable paths, stage-id spellings, executors,
//! wait/selector identities, and the occurrence that names one invocation.

use serde::{Deserialize, Serialize};
use smol_str::SmolStr;

use crate::cache::hash_field;
use crate::effect::EffectKind;
use crate::primitives::{ContentHash, FixedBytes};
use crate::review_loop::ReviewLoop;
use crate::workflow::{BranchRoute, ExecutionId, MemorySnapshotSpec, StageId, WorkspaceEffectOp};

use super::{
    EXECUTION_CONTRACT_SCHEMA_VERSION, OccurrenceId, OperationContractId, current_schema_version,
    domain,
};

/// Stable position of one logical operation, including bounded expansion and
/// invocation coordinates. Attempt ordinals and worker placement never appear.
/// By convention only the checked lowerer mints one; see the module docs for why
/// that is a convention rather than a guarantee.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct OperationPath(pub Vec<u32>);

impl OperationPath {
    /// Extend this path by one coordinate.
    ///
    /// # The expansion iteration rule
    ///
    /// The occurrence of template member `m` in iteration `N` of a
    /// [`RuntimeOperation::ExpandBounded`] at `expand_path` is
    /// `expand_path.child(N).child(m)` — for EVERY `N`, **including 0**.
    /// Iteration 0 is a child coordinate like any other and is deliberately not
    /// the bare expansion path, because a first iteration wearing the expansion's
    /// own coordinate would alias the occurrence of the thing expanded onto the
    /// occurrence of the expansion that owns it.
    ///
    /// Nothing in this module mints those coordinates; the rule is stated here
    /// because this is the operation that would have to be used to break it.
    #[must_use]
    pub fn child(&self, coordinate: u32) -> Self {
        let mut path = self.0.clone();
        path.push(coordinate);
        Self(path)
    }

    /// The path's canonical byte encoding: the `u64` little-endian coordinate
    /// COUNT followed by each coordinate as `u32` little-endian, in order.
    ///
    /// # Invariant
    ///
    /// ONE ENCODING, TWO CONSUMERS. These are byte-for-byte the VALUES
    /// [`hash_path`] folds into every identity in this module — the count field and
    /// then one field per coordinate — and they are also what
    /// `operational.db`'s `occurrences.operation_path` column stores and takes its
    /// `UNIQUE(execution_id, operation_contract_id, operation_path)` over. So SQL
    /// occurrence uniqueness and [`OccurrenceRef::id`] are derived from the SAME
    /// encoding rather than from two that agree today.
    ///
    /// A SECOND encoding for the column is what this method exists to prevent. Two
    /// paths that differ would hash to two `OccurrenceId`s while colliding on one
    /// row (or the reverse), and the durable uniqueness constraint would then be
    /// enforcing a different question from the one the content id answers.
    ///
    /// The count prefix is NOT redundant with the length of the returned vector: it
    /// is what makes the encoding injective under the field framing `hash_path`
    /// uses, and dropping it here would silently move the identity. Its presence is
    /// also why the byte length is always `8 + 4 * n` — divisible by four, which is
    /// the column's stored CHECK.
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(8 + 4 * self.0.len());
        bytes.extend_from_slice(&(self.0.len() as u64).to_le_bytes());
        for coordinate in &self.0 {
            bytes.extend_from_slice(&coordinate.to_le_bytes());
        }
        bytes
    }

    /// The ONE inverse of [`Self::canonical_bytes`]: `Some(path)` for exactly the
    /// byte strings `canonical_bytes` produces — the count-prefixed `u32` LE
    /// sequence, each coordinate consumed whole, trailing bytes refused.
    #[must_use]
    pub fn from_canonical_bytes(bytes: &[u8]) -> Option<Self> {
        let (count, mut rest) = bytes.split_at_checked(8)?;
        let count = usize::try_from(u64::from_le_bytes(count.try_into().ok()?)).ok()?;
        if rest.len() != count.checked_mul(4)? {
            return None;
        }
        let mut coordinates = Vec::with_capacity(count);
        while let Some((coordinate, tail)) = rest.split_at_checked(4) {
            coordinates.push(u32::from_le_bytes(coordinate.try_into().ok()?));
            rest = tail;
        }
        Some(Self(coordinates))
    }

    /// The `attempts.stage_id` coordinate of an attempt at a PROGRAM-LEVEL operation
    /// (a branch route's `Select`), which has no stage of its own: `#op/<c0>.<c1>…`,
    /// each coordinate in canonical decimal.
    ///
    /// # Why not the condition stage's id
    ///
    /// A `Select`'s `source_stage` is its condition stage, but an attempt keyed on that
    /// id would share the condition's `(stage_id, attempt_ordinal)` key space and
    /// interleave its attempt ordinals. The program-operation coordinate is derived from the occurrence's OWN
    /// path, so the attempt's name cannot disagree with the occurrence it resolves;
    /// joinability to program identity is `occurrences.operation_path`.
    ///
    /// # Why it cannot collide with a stage
    ///
    /// `#` is reserved in an authored stage id: the Starlark frontend refuses one at
    /// registration (`stage_id_reserved_character`). [`Self::from_program_operation_stage_id`]
    /// is the ONE inverse; a reader recognizes a program operation through it and never
    /// by sniffing the prefix.
    #[must_use]
    pub fn program_operation_stage_id(&self) -> String {
        let coordinates: Vec<String> = self.0.iter().map(u32::to_string).collect();
        format!(
            "{PROGRAM_OPERATION_STAGE_ID_PREFIX}{}",
            coordinates.join(".")
        )
    }

    /// The ONE inverse of [`Self::program_operation_stage_id`]: `Some(path)` exactly when
    /// `stage_id` is the rendering of a non-empty path.
    ///
    /// Refused (`None`): no `#op/` prefix; an empty coordinate list; an empty coordinate
    /// (`#op/1..2`); a coordinate that is not a `u32`; and any NON-CANONICAL spelling
    /// (`#op/01`, `#op/+1`) — so the parse is injective and a name that renders
    /// differently from its path is never read as one.
    #[must_use]
    pub fn from_program_operation_stage_id(stage_id: &str) -> Option<Self> {
        let rendered = stage_id.strip_prefix(PROGRAM_OPERATION_STAGE_ID_PREFIX)?;
        if rendered.is_empty() {
            return None;
        }
        let path = Self(
            rendered
                .split('.')
                .map(str::parse::<u32>)
                .collect::<Result<Vec<_>, _>>()
                .ok()?,
        );
        (path.program_operation_stage_id() == stage_id).then_some(path)
    }
}

/// The prefix of [`OperationPath::program_operation_stage_id`]. Private: the prefix is
/// not a recognizer, [`OperationPath::from_program_operation_stage_id`] is.
const PROGRAM_OPERATION_STAGE_ID_PREFIX: &str = "#op/";

/// The `attempts.stage_id` coordinate prefix of a `/work` apply effect's
/// main-resolved attempt: `#apply/<stage>` for the stage whose accepted delta
/// it applies.
///
/// Deliberately NOT a [`OperationPath::program_operation_stage_id`]: the apply
/// is a derived occurrence over the STAGE's operation path (under
/// [`work_apply_operation_contract`]'s contract), not a program-level
/// operation — `#apply/` renders the stage's authored id so a reader names the
/// stage whose delta it applied, and the reserved `#` keeps it out of every
/// authored stage id.
pub const WORK_APPLY_STAGE_ID_PREFIX: &str = "#apply/";

/// The `#apply/<stage>` coordinate of `<stage>`'s `/work` apply attempt.
#[must_use]
pub fn work_apply_stage_id(stage: &str) -> String {
    format!("{WORK_APPLY_STAGE_ID_PREFIX}{stage}")
}

/// The ONE inverse of [`work_apply_stage_id`]: the stage an `#apply/`
/// coordinate applies, `None` for anything not spelled `#apply/<stage>`.
#[must_use]
pub fn work_apply_stage(stage_id: &str) -> Option<&str> {
    stage_id
        .strip_prefix(WORK_APPLY_STAGE_ID_PREFIX)
        .filter(|stage| !stage.is_empty() && !stage.contains('/'))
}

/// The separator inside a child-invocation stage id: `<base>#child-<role>` for
/// a static `topology` child, `<base>#child-<role>-<label>` for a dynamic
/// fanout one. Like `#apply/`, the `#` keeps the spelling out of every
/// authored stage id — it is the durable name a child's member contract
/// carries (`OperationContract::new` hashes `source_stage`), the name its
/// attempt's `stage_id` stamps, and the name the fan-in and the fold decode.
pub const CHILD_INVOCATION_MARKER: &str = "#child-";

/// The `<base>#child-<role>` coordinate of a static `topology` child.
#[must_use]
pub fn child_invocation_stage_name(base_stage: &str, role: &str) -> String {
    format!("{base_stage}{CHILD_INVOCATION_MARKER}{role}")
}

/// The ONE inverse of [`child_invocation_stage_name`]: `(base, role)` for a
/// name spelled `<base>#child-<role>` — a DYNAMIC child's
/// `<base>#child-<role>-<label>` decodes to `(base, "<role>-<label>")`.
/// `None` for a name with no marker, an
/// empty base, or an empty role.
#[must_use]
pub fn parse_child_invocation_stage_name(raw: &str) -> Option<(SmolStr, SmolStr)> {
    let (base, role) = raw.split_once(CHILD_INVOCATION_MARKER)?;
    if base.is_empty() || role.is_empty() {
        return None;
    }
    Some((SmolStr::new(base), SmolStr::new(role)))
}

/// The operation contract of a stage's `/work` apply occurrence: the stage's
/// own contract re-addressed under the apply's domain, so the apply mints an
/// occurrence of its OWN at the stage's operation path — distinct from the
/// worker-bound stage occurrence (`occurrences` is unique on
/// `(execution, operation_contract, path)`, and the stage's row is its
/// capsule's).
#[must_use]
pub fn work_apply_operation_contract(stage_contract: OperationContractId) -> OperationContractId {
    let mut hasher = blake3::Hasher::new();
    hash_field(&mut hasher, &domain("work_apply_contract"), &[]);
    hash_field(&mut hasher, "stage_contract", stage_contract.0.as_bytes());
    OperationContractId(FixedBytes(*hasher.finalize().as_bytes()))
}

pub(super) fn hash_path(hasher: &mut blake3::Hasher, name: &str, path: &OperationPath) {
    hash_field(hasher, name, &(path.0.len() as u64).to_le_bytes());
    for coordinate in &path.0 {
        hash_field(hasher, "coordinate", &coordinate.to_le_bytes());
    }
}

fn hash_paths(hasher: &mut blake3::Hasher, name: &str, paths: &[OperationPath]) {
    hash_field(hasher, name, &(paths.len() as u64).to_le_bytes());
    for path in paths {
        hash_path(hasher, "path", path);
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ActionExecutor {
    Command,
    /// Ordered fallback list: `drivers[0]` is preferred, later entries are tried
    /// in order. Order is semantic, so it is part of the identity.
    ///
    /// NON-EMPTY by contract of every producer: an operation that names no driver
    /// would be claiming that the authored program decided its own executor when
    /// it did not. WHICH member runs at attempt `i` is an ATTEMPT fact (the count
    /// of failed seats in the stage's durable retry chain picks it), so it never enters
    /// this operation's identity and never enters an [`OperationPath`].
    Agent {
        drivers: Vec<SmolStr>,
    },
    /// A recorded, replay-safe VCS/workspace mutation. `effect_kind` names the
    /// EFFECT FAMILY (its idempotency belt); `op` names WHICH mutation, because
    /// the family alone does not distinguish a park from a promote and the stage
    /// contract hash does not either.
    Effect {
        effect_kind: EffectKind,
        op: WorkspaceEffectOp,
    },
}

impl ActionExecutor {
    #[must_use]
    pub const fn as_tag(&self) -> &'static str {
        match self {
            Self::Command => "command",
            Self::Agent { .. } => "agent",
            Self::Effect { .. } => "effect",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecuteOperation {
    pub executor: ActionExecutor,
    pub contract_hash: ContentHash,
}

/// A relative delay and an absolute deadline are different semantics, so they
/// are different variants rather than one field with a mode flag.
///
/// Internally tagged `mode`, not `kind`: [`RuntimeOperation`] flattens its
/// newtype payload under its own `kind` tag, and two `kind` tags in one object
/// is a duplicate field serde refuses on the way back in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum WaitOperation {
    For {
        delay_ms: u64,
    },
    Until {
        epoch_ms: u64,
    },
    /// A wait on one blocking human request's answer. `request` is
    /// [`input_request_selector`] over the request's authored fields.
    Input {
        request: ContentHash,
    },
}

impl WaitOperation {
    #[must_use]
    pub const fn as_tag(&self) -> &'static str {
        match self {
            Self::For { .. } => "for",
            Self::Until { .. } => "until",
            Self::Input { .. } => "input",
        }
    }
}

/// The authored fields of one blocking human request, borrowed field by field.
///
/// Primitive rather than the checked request type because that type
/// (`kata_program::execution_program::ExecutionHumanRequest`) lives above this
/// crate. Every field here is one [`input_request_selector`] hashes.
#[derive(Clone, Copy, Debug)]
pub struct InputRequestFields<'a> {
    pub id: &'a str,
    pub stage: Option<&'a str>,
    pub question: &'a str,
    pub default_assumption: &'a str,
    pub timeout_ms: Option<u64>,
    pub priority: &'a str,
    pub context: Option<&'a str>,
}

/// Domain-separated identity of one blocking human request — the `request` a
/// [`WaitOperation::Input`] carries.
///
/// Field-wise under this module's own domain tag, never over a serde encoding,
/// over every field of [`InputRequestFields`]: the request id, its target stage,
/// the question, the default assumption, the self-heal timeout, the priority
/// label, and the context. Each optional field enters as a PRESENCE tag plus its
/// value, so an absent field and an empty one cannot collide.
///
/// Two fields of the checked request are deliberately NOT here: its `index` (its
/// position in the authored queue — the id, which CHECK refuses to repeat, is
/// what names it, so re-ordering the queue must not rotate a wait) and its
/// `blocking` flag (only a blocking request is a wait at all, so the flag is
/// constant for every request this identity can describe).
#[must_use]
pub fn input_request_selector(fields: InputRequestFields<'_>) -> ContentHash {
    fn optional(hasher: &mut blake3::Hasher, absent: &str, name: &str, value: Option<&[u8]>) {
        match value {
            None => hash_field(hasher, absent, &[]),
            Some(bytes) => hash_field(hasher, name, bytes),
        }
    }

    let mut hasher = blake3::Hasher::new();
    hash_field(&mut hasher, &domain("input_request"), &[]);
    hash_field(&mut hasher, "id", fields.id.as_bytes());
    optional(
        &mut hasher,
        "stage_absent",
        "stage",
        fields.stage.map(str::as_bytes),
    );
    hash_field(&mut hasher, "question", fields.question.as_bytes());
    hash_field(
        &mut hasher,
        "default_assumption",
        fields.default_assumption.as_bytes(),
    );
    let timeout = fields.timeout_ms.map(u64::to_le_bytes);
    optional(
        &mut hasher,
        "timeout_ms_absent",
        "timeout_ms",
        timeout.as_ref().map(<[u8; 8]>::as_slice),
    );
    hash_field(&mut hasher, "priority", fields.priority.as_bytes());
    optional(
        &mut hasher,
        "context_absent",
        "context",
        fields.context.map(str::as_bytes),
    );
    ContentHash::new(*hasher.finalize().as_bytes())
}

/// Domain-separated identity of one authored branch ROUTE's canonical content —
/// the `selector` a [`RuntimeOperation::Select`] carries.
///
/// Hashed field-wise under this module's own domain tag, never over a serde
/// encoding, over exactly what decides where the route sends control: the
/// condition stage, the verdict field read from its validated output, and the
/// arms in stored order with their tags and target stage ids. `branch_routes` is
/// held in canonical (condition-stage, then arm-tag) order by
/// [`canonical_order_branch_routes`](crate::workflow::canonical_order_branch_routes),
/// so authored order cannot rotate a selector while a re-targeted, re-tagged, or
/// added arm must.
///
/// It deliberately hashes the ROUTE and nothing else: the arm targets' own
/// contracts have their own identities, and folding them in here would make a
/// selector move when a target stage's body changed, which is not a routing fact.
#[must_use]
pub fn branch_route_selector(route: &BranchRoute) -> ContentHash {
    let mut hasher = blake3::Hasher::new();
    hash_field(&mut hasher, &domain("branch_selector"), &[]);
    hash_field(
        &mut hasher,
        "condition_stage",
        route.condition_stage.0.as_bytes(),
    );
    hash_field(&mut hasher, "verdict_field", route.verdict_field.as_bytes());
    hash_field(
        &mut hasher,
        "arms",
        &(route.arms.len() as u64).to_le_bytes(),
    );
    for arm in &route.arms {
        hash_field(&mut hasher, "tag", arm.tag.as_bytes());
        hash_field(
            &mut hasher,
            "targets",
            &(arm.targets.len() as u64).to_le_bytes(),
        );
        for target in &arm.targets {
            hash_field(&mut hasher, "target", target.0.as_bytes());
        }
    }
    ContentHash::new(*hasher.finalize().as_bytes())
}

/// Domain-separated identity of one authored [`ReviewLoop`]'s POLICY — the
/// `policy_hash` a [`RuntimeOperation::ExpandBounded`] carries.
///
/// # Why the expansion needs it
///
/// An expansion's `template` says WHAT iterates and its `maximum` says HOW MANY
/// TIMES. Everything else about a loop — how it resolves when the budget
/// exhausts, which walk-away bounds cut it short, which verdict tags mean
/// approve / refine / block, how often the carried context is distilled — decides
/// WHETHER a given iteration runs at all and what its outcome means. Without this
/// field two loops over the same body with the same ceiling and opposite
/// exhaustion actions wore one identity, which is a claim wider than the
/// mechanism.
///
/// # What is hashed
///
/// Field-wise under this module's own domain tag, never over a serde encoding,
/// over every semantic field of [`ReviewLoop`]:
///
/// * `worker_stage` and `reviewer_stage` — the pair the loop is between;
/// * `max_iterations` — also the expansion's `maximum`, hashed here too so the
///   policy hash is a complete statement about the policy on its own;
/// * `on_max` — as [`OnMaxAction::as_tag`](crate::review_loop::OnMaxAction::as_tag),
///   a `&'static str`, so reordering the enum cannot alias `accept` onto `fail`;
/// * `bounds` — the loop-scope walk-aways, in the CANONICAL order `ReviewLoop`
///   stores them in (`Time` before `Cost`, at most one per kind), so author order
///   cannot rotate the hash while an added or retuned bound must. Each entry
///   enters as its kind label plus its integer ceiling;
/// * the gate verdict vocabulary — the verdict FIELD plus the three tag-sets,
///   each SORTED AND DEDUPED, because a tag-set is a classification in which
///   neither order nor multiplicity decides anything (see the hash site);
/// * the effective body — the ordered body sub-DAG the runner re-dispatches;
/// * `rollover_after_iterations` — as a PRESENCE flag plus the set value.
///
/// # What is excluded, and why nothing else is
///
/// Nothing is excluded: every field of [`ReviewLoop`] is above. Two fields are
/// hashed through their NORMALIZING accessor rather than literally, and the
/// asymmetry between them is deliberate:
///
/// * [`ReviewLoop::effective_body_stages`] and
///   [`ReviewLoop::effective_gate_verdict`] resolve their empty / absent spelling
///   against a value that is itself an AUTHORED fact of the same loop (an empty
///   `body_stages` means "the body is `worker_stage`"; an absent `gate_verdict`
///   means the fixed default vocabulary this crate defines and the runtime reads
///   through the same accessor). Both spellings are the same policy, so they hash
///   the same.
/// * `rollover_after_iterations` is NOT resolved through
///   [`ReviewLoop::effective_rollover_after_iterations`], because that resolves
///   `None` against
///   [`DEFAULT_ROLLOVER_AFTER_ITERATIONS`](crate::review_loop::DEFAULT_ROLLOVER_AFTER_ITERATIONS)
///   — a BUILD constant, not an authored fact. Folding it in would make every
///   loop that declares no window rotate its policy hash the day that constant
///   moved, which is not a change to any author's loop. So `None` and
///   `Some(200)` are deliberately DISTINCT here: one is "whatever this build
///   defaults to", the other is "200, pinned by the author".
///
/// Runtime state — the live iteration counter, accumulated usage, the rollover
/// generation — is absent by construction: this is a function of the authored
/// loop and nothing else.
#[must_use]
pub fn loop_policy_selector(review_loop: &ReviewLoop) -> ContentHash {
    let mut hasher = blake3::Hasher::new();
    hash_field(&mut hasher, &domain("loop_policy"), &[]);
    hash_field(
        &mut hasher,
        "worker_stage",
        review_loop.worker_stage.as_bytes(),
    );
    hash_field(
        &mut hasher,
        "reviewer_stage",
        review_loop.reviewer_stage.as_bytes(),
    );
    hash_field(
        &mut hasher,
        "max_iterations",
        &review_loop.max_iterations.to_le_bytes(),
    );
    hash_field(
        &mut hasher,
        "on_max",
        review_loop.on_max.as_tag().as_bytes(),
    );

    hash_field(
        &mut hasher,
        "bounds",
        &(review_loop.bounds.len() as u64).to_le_bytes(),
    );
    for bound in &review_loop.bounds {
        hash_field(&mut hasher, "bound_kind", bound.kind().label().as_bytes());
        hash_field(&mut hasher, "bound_ceiling", &bound.limit().to_le_bytes());
    }

    let verdict = review_loop.effective_gate_verdict();
    hash_field(
        &mut hasher,
        "verdict_field",
        verdict.verdict_field.as_bytes(),
    );
    for (name, tags) in [
        ("approve", &verdict.approve),
        ("refine", &verdict.refine),
        ("block", &verdict.block),
    ] {
        // CANONICALIZED TO A SET, unlike a branch route's arms: a tag-set is a
        // CLASSIFICATION — `classify` asks only whether a tag is a MEMBER — so
        // neither its order nor its multiplicity decides anything. Two spellings
        // of one set must hash equal, or re-listing `["ship", "land"]` as
        // `["land", "ship"]`, or writing `["ship", "ship"]`, would rotate every
        // expansion identity in the pack for no change in behaviour. Hence sort
        // AND dedup. (A branch route's arms are hashed in STORED order instead,
        // and correctly: routes arrive already canonically ordered, and an arm
        // carries targets, which makes its position observable.)
        let mut tags = tags.clone();
        tags.sort_unstable();
        tags.dedup();
        hash_field(&mut hasher, name, &(tags.len() as u64).to_le_bytes());
        for tag in &tags {
            hash_field(&mut hasher, "tag", tag.as_bytes());
        }
    }

    let body = review_loop.effective_body_stages();
    hash_field(&mut hasher, "body", &(body.len() as u64).to_le_bytes());
    for stage in &body {
        hash_field(&mut hasher, "body_stage", stage.0.as_bytes());
    }

    match review_loop.rollover_after_iterations {
        None => hash_field(&mut hasher, "rollover_absent", &[]),
        Some(window) => hash_field(&mut hasher, "rollover_after", &window.to_le_bytes()),
    }

    ContentHash::new(*hasher.finalize().as_bytes())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RuntimeOperation {
    Execute(ExecuteOperation),
    Wait(WaitOperation),
    /// Invoke one child program. `program` is the CHECKED child program's
    /// content hash, bound at the parent's CHECK, never a pack name; `params_hash`
    /// is the hash of the canonical parameters the parent passes it.
    Invoke {
        program: ContentHash,
        params_hash: ContentHash,
    },
    Select {
        selector: ContentHash,
    },
    Join {
        inputs: Vec<OperationPath>,
    },
    /// Bounded control flow over a `template` of already-lowered operations,
    /// repeated at most `maximum` times.
    ///
    /// `policy_hash` is [`loop_policy_selector`] over the authored loop: what
    /// decides whether an iteration runs and what its verdict means, none of which
    /// the template or the maximum can express. See
    /// [`OperationPath::child`] for the coordinate an iteration's member occupies.
    ExpandBounded {
        template: Vec<OperationPath>,
        maximum: u32,
        policy_hash: ContentHash,
    },
    /// A typed memory snapshot — the `memory_snapshot(kind=.., status=..)`
    /// builtin's operation. The runner resolves it MAIN-SIDE on every profile:
    /// kata reads the node's own memory store under `query` and accepts the
    /// stage with the snapshot as its output, so it has no executor, no capsule
    /// and no dispatch. `query` rides in full rather than a selector hash
    /// because it IS the authored operation — two fields, not a program to
    /// bind or a routing to commit.
    MemorySnapshot {
        /// The authored filter — `kind`/`status` narrow the read; `None` is
        /// unfiltered.
        query: MemorySnapshotSpec,
    },
}

impl RuntimeOperation {
    #[must_use]
    pub const fn as_tag(&self) -> &'static str {
        match self {
            Self::Execute(_) => "execute",
            Self::Wait(_) => "wait",
            Self::Invoke { .. } => "invoke",
            Self::Select { .. } => "select",
            Self::Join { .. } => "join",
            Self::ExpandBounded { .. } => "expand_bounded",
            Self::MemorySnapshot { .. } => "memory_snapshot",
        }
    }

    fn hash_into(&self, hasher: &mut blake3::Hasher) {
        hash_field(hasher, "operation_tag", self.as_tag().as_bytes());
        match self {
            Self::Execute(execute) => {
                hash_field(hasher, "executor_tag", execute.executor.as_tag().as_bytes());
                match &execute.executor {
                    ActionExecutor::Command => {}
                    ActionExecutor::Agent { drivers } => {
                        hash_field(hasher, "drivers", &(drivers.len() as u64).to_le_bytes());
                        for driver in drivers {
                            hash_field(hasher, "driver", driver.as_bytes());
                        }
                    }
                    ActionExecutor::Effect { effect_kind, op } => {
                        hash_field(hasher, "effect_kind", effect_kind.as_str().as_bytes());
                        hash_field(hasher, "effect_op", op.as_str().as_bytes());
                    }
                }
                hash_field(hasher, "contract_hash", execute.contract_hash.as_bytes());
            }
            Self::Wait(wait) => {
                hash_field(hasher, "wait_tag", wait.as_tag().as_bytes());
                match wait {
                    WaitOperation::For { delay_ms } => {
                        hash_field(hasher, "delay_ms", &delay_ms.to_le_bytes());
                    }
                    WaitOperation::Until { epoch_ms } => {
                        hash_field(hasher, "epoch_ms", &epoch_ms.to_le_bytes());
                    }
                    WaitOperation::Input { request } => {
                        hash_field(hasher, "request", request.as_bytes());
                    }
                }
            }
            Self::Invoke {
                program,
                params_hash,
            } => {
                hash_field(hasher, "program", program.as_bytes());
                hash_field(hasher, "params_hash", params_hash.as_bytes());
            }
            Self::Select { selector } => hash_field(hasher, "selector", selector.as_bytes()),
            Self::Join { inputs } => hash_paths(hasher, "inputs", inputs),
            Self::ExpandBounded {
                template,
                maximum,
                policy_hash,
            } => {
                hash_paths(hasher, "template", template);
                hash_field(hasher, "maximum", &maximum.to_le_bytes());
                hash_field(hasher, "policy_hash", policy_hash.as_bytes());
            }
            Self::MemorySnapshot { query } => {
                // Each optional filter enters as a PRESENCE tag plus its
                // label, so an absent filter and an empty one cannot collide
                // and a widened filter is a different operation — the same
                // rule `input_request_selector` states.
                match query.kind {
                    None => hash_field(hasher, "filter_kind_absent", &[]),
                    Some(kind) => hash_field(hasher, "filter_kind", kind.label().as_bytes()),
                }
                match query.status {
                    None => hash_field(hasher, "filter_status_absent", &[]),
                    Some(status) => {
                        hash_field(hasher, "filter_status", status.label().as_bytes());
                    }
                }
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationContract {
    /// Private: only [`Self::new`] may stamp it, and only
    /// [`EXECUTION_CONTRACT_SCHEMA_VERSION`] is stampable, so no caller can
    /// construct a value claiming a version this build does not implement.
    #[serde(deserialize_with = "current_schema_version")]
    schema_version: u32,
    pub source_stage: StageId,
    pub operation: RuntimeOperation,
}

impl OperationContract {
    #[must_use]
    pub fn new(source_stage: StageId, operation: RuntimeOperation) -> Self {
        Self {
            schema_version: EXECUTION_CONTRACT_SCHEMA_VERSION,
            source_stage,
            operation,
        }
    }

    #[must_use]
    pub const fn schema_version(&self) -> u32 {
        self.schema_version
    }

    #[must_use]
    pub fn id(&self) -> OperationContractId {
        let mut hasher = blake3::Hasher::new();
        hash_field(&mut hasher, &domain("operation"), &[]);
        hash_field(&mut hasher, "source_stage", self.source_stage.0.as_bytes());
        self.operation.hash_into(&mut hasher);
        OperationContractId(FixedBytes(*hasher.finalize().as_bytes()))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationSourceMap {
    pub operation: OperationContractId,
    pub stage: StageId,
    pub source_hash: ContentHash,
    pub authored_label: SmolStr,
    /// The `pack.star:LINE:COL` call site that declared the authored construct
    /// this operation came from, so a reader can point at the line rather than at
    /// a minted stage id. `None` for a program whose stages carry no span.
    ///
    /// A source map is PROVENANCE and never contract material: nothing in this
    /// struct is hashed into [`OperationContractId`] — that identity is taken over
    /// the contract's own fields — so re-indenting a pack moves a span and rotates
    /// no operation id. The same discipline that keeps `authored_span` out of
    /// `contract_hash` in the checked IR.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub span: Option<crate::source::SourceSpan>,
}

/// Logical invocation of a checked operation. Retry, lease, worker, and attempt
/// facts are deliberately absent so they cannot rotate logical identity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OccurrenceRef {
    /// Private; see [`OperationContract::schema_version`].
    #[serde(deserialize_with = "current_schema_version")]
    pub(super) schema_version: u32,
    pub execution: ExecutionId,
    pub program: ContentHash,
    pub operation: OperationContractId,
    pub path: OperationPath,
}

impl OccurrenceRef {
    #[must_use]
    pub fn new(
        execution: ExecutionId,
        program: ContentHash,
        operation: OperationContractId,
        path: OperationPath,
    ) -> Self {
        Self {
            schema_version: EXECUTION_CONTRACT_SCHEMA_VERSION,
            execution,
            program,
            operation,
            path,
        }
    }

    #[must_use]
    pub const fn schema_version(&self) -> u32 {
        self.schema_version
    }

    #[must_use]
    pub fn id(&self) -> OccurrenceId {
        let mut hasher = blake3::Hasher::new();
        hash_field(&mut hasher, &domain("occurrence"), &[]);
        hash_field(&mut hasher, "execution", &self.execution.0.to_bytes());
        hash_field(&mut hasher, "program", self.program.as_bytes());
        hash_field(&mut hasher, "operation", self.operation.0.as_bytes());
        hash_path(&mut hasher, "path", &self.path);
        OccurrenceId(FixedBytes(*hasher.finalize().as_bytes()))
    }
}
