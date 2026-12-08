//! Portable, non-issuing execution contracts for the replacement runtime.
//!
//! These types describe checked semantics and immutable worker input. They do
//! not schedule work, authorize effects, or accept outcomes; the existing
//! operational authority remains the only component allowed to do that.
//!
//! # Identity discipline
//!
//! Every identity here is computed field-wise through [`hash_field`] under a
//! domain tag from [`domain`], never over a serialized encoding: a serde
//! representation is a presentation detail (field order, renames, number
//! formatting) and would silently rotate every id the moment it changed. Enum
//! discriminants enter the hash as `&'static str` tags, never as `as u8`, so
//! reordering a variant cannot alias one operation onto another's id.
//!
//! [`OperationPath`] carries no attempt ordinal and no worker placement
//! coordinate: retry and placement facts are runtime, not semantics, and must
//! never be able to rotate a logical identity. That the CHECKED LOWERER is the
//! only thing that mints one is a convention this module cannot enforce — the
//! constructor is public, and [`OperationPath::child`] is how a bounded expansion
//! addresses what it expands — so it is stated where it is kept
//! (`kata_program::execution_program::operation_lowering`), not claimed here.

use serde::{Deserialize, Deserializer, Serialize};

use crate::primitives::ContentHash;

#[cfg(doc)]
use crate::{cache::hash_field, workflow::WorkspaceEffectOp};

mod action;
mod agent;
mod budget;
mod capsule;
mod guest;
mod network;
mod operation;
#[cfg(test)]
mod tests;
mod view;

pub use action::{
    ArtifactPrivacy, ArtifactRef, DEFAULT_SHELL_CAPTURE_TAIL_BYTES, EnvironmentRef,
    KATA_OUTPUT_JSON_ENV, MAX_SHELL_CAPTURE_TAIL_BYTES, PlatformRef, PreparedAction,
    SHELL_OUTPUT_JSON_GUEST_PATH, SHELL_OUTPUT_JSON_REL_PATH, ShellCaptureMode, ShellCaptureSpec,
};
pub use agent::{
    AgentTurnSpec, CREDENTIAL_ENV_RESERVED, CREDENTIAL_MODE_UNSUPPORTED, CapsuleProcess,
    CredentialSource, EGRESS_PLUMBING_ENV, KataEnvChannel, TurnCredentialRef, USER_MANAGER_ENV,
    credential_env_refusal, credential_mode_unsupported, harness_credential_undeclared,
    is_env_var_name, kata_rendered_env, refuse_declared_agent_env,
};
pub use budget::{
    CAPSULE_OUTPUT_BYTES, CAPSULE_RESULT_BYTES, CAPSULE_RESULT_ENTRIES, CAPSULE_WORK_DELTA_BYTES,
    CAPSULE_WORK_DELTA_ENTRIES, CapsuleBudgets, NODE_OUTPUT_BYTES_CEILING,
    NODE_WORK_DELTA_BYTES_CEILING, NODE_WORK_DELTA_ENTRIES_CEILING,
};
pub use capsule::{Capsule, CapsuleFields};
pub use guest::{GuestAccess, GuestMapping, GuestPath};
pub use network::{
    BuildCacheMode, BuildCachePolicy, CapsuleNetwork, CapsuleNetworkPosture,
    DEFAULT_BUILD_CACHE_MAX_OBJECT_BYTES, DEFAULT_BUILD_CACHE_MAX_WRITE_BYTES, EgressAuthority,
    HARD_MAX_BUILD_CACHE_OBJECT_BYTES, HARD_MAX_BUILD_CACHE_WRITE_BYTES,
    validate_build_cache_scope,
};
pub use operation::{
    ActionExecutor, CHILD_INVOCATION_MARKER, ExecuteOperation, InputRequestFields, OccurrenceRef,
    OperationContract, OperationPath, OperationSourceMap, RuntimeOperation,
    WORK_APPLY_STAGE_ID_PREFIX, WaitOperation, branch_route_selector, child_invocation_stage_name,
    input_request_selector, loop_policy_selector, parse_child_invocation_stage_name,
    work_apply_operation_contract, work_apply_stage, work_apply_stage_id,
};
pub use view::{
    CapsuleGitView, CapsuleWorkView, GitIdentity, GitViewRef, WORK_VIEW_GLOB_METACHARS,
    work_view_pattern_components,
};

/// Shape version of every contract in this module. It is part of every domain
/// tag, so a bump rotates every identity here by construction.
///
/// * v1 — the initial operation/occurrence/action/artifact/environment/platform/
///   capsule shapes.
/// * v2 — [`ActionExecutor::Effect`] gained its typed
///   [`WorkspaceEffectOp`]: `effect_kind` alone collapsed park / promote /
///   commit / forge-export onto one operation identity, which is a wider claim
///   than the mechanism (two effect stages with identical policies carry the
///   same `contract_hash`, so the executor is the only place the mutation is
///   named).
/// * v3 — [`RuntimeOperation::ExpandBounded`] gained its `policy_hash`
///   ([`loop_policy_selector`]): `template` and `maximum` alone collapsed every
///   loop POLICY onto one expansion identity, so two loops over the same body
///   and the same iteration ceiling that differ in their exhaustion action,
///   their walk-away bounds, their gate vocabulary, or their context-rollover
///   window wore the same id.
/// * v4 — [`CapsuleBudgets`] gained [`CapsuleBudgets::result_bytes`] and
///   [`CapsuleBudgets::result_entries`]: a capsule bounded what its process could
///   WRITE TO A STREAM (`output_bytes`) and said nothing about the RESULT TREE the
///   worker publishes out of `/out`, so the bound on the one artifact main adopts
///   lived in whatever main-side reader happened to check it rather than in the
///   promise the capsule id folds.
/// * v5 — [`Capsule`] gained [`Capsule::argv`]. A capsule named the action it
///   discharges by IDENTITY ([`PreparedActionId`], whose manifest `command` is the
///   checked stage contract HASH) and therefore committed to no argument vector at
///   all: the one consumer that needs one, `kata_worker::oci_bundle::spec_for`, took
///   it as a separate parameter, so the bytes a container actually `execve`s were a
///   value the worker's caller chose rather than one the authorization bound. Two
///   capsules with one id could run two different programs. The vector is now IN the
///   identity.
/// * v6 — two operation shapes changed for non-process waits and child
///   invocation. [`WaitOperation::Input`] is new: a blocking human request is a
///   wait, identified by [`input_request_selector`] over the request's authored
///   fields. [`RuntimeOperation::Invoke`] names its child by `program` — the
///   CHECKED child program's content hash, bound at the parent's CHECK — instead of
///   by `pack`, a NAME a library root resolves on whatever machine reads it: a name
///   is a machine fact and not a frozen program, so two invocations of one name
///   could run two different children under one operation identity.
/// * v7 — [`CapsuleBudgets`] gained [`CapsuleBudgets::work_delta_bytes`] and
///   [`CapsuleBudgets::work_delta_entries`] (the `/work` delta bound, CARRIED and
///   hashed; enforced at publish and at adoption) and
///   `output_bytes` is documented as the
///   COMBINED capture bound the provider enforces through `CaptureSpec` (provider
///   protocol v6): a capsule that bounded streams per-stream could not state the
///   bound the provider actually kills on.
/// * v8 — `Capsule.argv` becomes `Capsule.process`, a [`CapsuleProcess`] —
///   `Command` carries the shell argument vector unchanged and `Agent` names an
///   [`AgentTurnSpec`], a vendor process a worker-owned adapter speaks to — and
///   `Capsule.network` joins as a [`CapsuleNetwork`], `Offline` or a declared
///   `Egress` allowlist of [`EgressAuthority`] pairs. v8 is a contract SHAPE
///   only: no pack can author either non-default arm yet, so every capsule a
///   reader meets is `Command` + `Offline` and the worker refuses the two new
///   arms by name before a container starts.
/// * v9 — [`AgentTurnSpec`] gained `credential` (a [`TurnCredentialRef`]: WHERE
///   the worker reads the login, never the value) and `env` (the node's
///   declared non-secret environment, validated at [`Capsule::new`]).
/// * v10 — [`Capsule`] gained [`Capsule::git_view`], an
///   `Option<`[`CapsuleGitView`]`>` carrying the disposable-repository view an
///   agent capsule's `/work` presents: the history artifact, the base commit
///   and branch, and the inherited committer identity. Folded into the capsule
///   id like every field, because two capsules that show the agent different
///   repositories are different stages.
/// * v11 — [`Capsule`] gained [`Capsule::work_view`], an
///   `Option<`[`CapsuleWorkView`]`>` carrying the confined `/work` subset a
///   `reads=`-declaring stage runs against under `oci`: the worker
///   materializes only the members the view covers and the delta treats every
///   uncovered base member as unchanged. Folded into the capsule id like every
///   field, because two capsules that show the action different trees are
///   different stages. A v10 data directory is refused at open — the bump is
///   the fresh-data-dir kind, like every one before it.
/// * v12 — [`CapsuleGitView::branch`] becomes an `Option<`[`GitViewRef`]`>`: a
///   branch NAME with the commit it points at, both read off the execution's
///   frozen target, instead of a name the base commit was assumed to carry. A
///   pull-request target's view names the PR's base branch at the compare
///   base, a trunk target's names trunk at the head, and a view with no branch
///   is representable. Folded into the capsule id like every field. A v11 data
///   directory is refused at open — the bump is the fresh-data-dir kind, like
///   every one before it.
/// * v13 — [`AgentTurnSpec::adapter`] names one of the two nanocode kinds and
///   [`TurnCredentialRef::source`] is `kata_login` or `env:<VAR>`: the vendor
///   adapters (`codex_app_server`, `generic_acp`, `grok_acp`, `pi_rpc`) and the
///   host-login sources they lifted are gone, and so is the turn's `argv`, which
///   every remaining kind left empty (its capsule's init is `kata-toolhost`,
///   fixed by the kind): an agent turn no longer encodes a launch vector or
///   folds one into its capsule id. A v12 body naming a removed adapter or
///   login does not decode, and every v12 agent capsule's id moves, so a v12
///   data directory is refused at open (operational stamp 46) rather than
///   failing every read of such a capsule — the fresh-data-dir kind, like every
///   bump before it.
/// * v14 — an agent turn's declared `env` and its `env:<VAR>` credential source
///   may not name `http_proxy`, `https_proxy`, `ALL_PROXY`, `all_proxy`
///   ([`EGRESS_PLUMBING_ENV`] grew from four spellings to eight) or
///   `XDG_RUNTIME_DIR` ([`USER_MANAGER_ENV`]). [`Capsule`]'s `Deserialize`
///   re-runs [`Capsule::new`], so a v13 body declaring one of them would fail
///   every read of it; a v13 data directory is refused at open (operational
///   stamp 49) instead — the fresh-data-dir kind, like every bump before it.
pub const EXECUTION_CONTRACT_SCHEMA_VERSION: u32 = 14;

/// What an operator can do about a durable record at an earlier schema — a
/// checked program, an invocation envelope or an execution contract — in a data
/// directory this binary opens. No binary that opens the directory wrote it:
/// every bump of those three schemas moves the operational schema too (kata-
/// workflow's `every_*_schema_bump_moves_the_operational_stamp` guards pin the
/// pairing), and a directory at an earlier operational schema is refused at
/// open, so no earlier binary can finish the record here. One sentence for every
/// such refusal and the upgrade preview, so they say the same thing.
///
/// Appended where the main reads a record back from its own data directory, never
/// by a type's own decode: a worker decodes the same [`Capsule`] off its main's
/// frame, where a body at another schema says the two were built apart and a fresh
/// data directory is no answer.
pub const EARLIER_SCHEMA_RECOURSE: &str = "No Kata binary that opens this data directory \
     writes that schema (every checked-program, invocation-envelope and execution-contract \
     schema bump also moves the operational schema, and a directory at an earlier one is \
     refused at open), so nothing can dispatch it here: inspect it as read-only evidence and \
     run this binary against a fresh `[node] data_dir`";

/// Domain-separation tag for one identity family. The schema version is part of
/// the tag, so a version bump rotates every id in this module by construction
/// instead of by remembering to.
fn domain(name: &str) -> String {
    format!("kata.execution.{name}.v{EXECUTION_CONTRACT_SCHEMA_VERSION}")
}

/// Refuse any `schema_version` other than [`EXECUTION_CONTRACT_SCHEMA_VERSION`].
/// A tolerated foreign version would be a silent compatibility layer: the body
/// would be read under this build's field meanings.
fn current_schema_version<'de, D>(deserializer: D) -> Result<u32, D::Error>
where
    D: Deserializer<'de>,
{
    let version = u32::deserialize(deserializer)?;
    if version != EXECUTION_CONTRACT_SCHEMA_VERSION {
        return Err(serde::de::Error::custom(format!(
            "execution contract schema_version {version} is not supported; \
             this build accepts only {EXECUTION_CONTRACT_SCHEMA_VERSION}"
        )));
    }
    Ok(version)
}

macro_rules! hash_id {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(pub ContentHash);
    };
}

hash_id!(OperationContractId);
hash_id!(OccurrenceId);
hash_id!(PreparedActionId);
hash_id!(
    /// An ARTIFACT-PLANE identity: [`ArtifactRef::new`] folds `(object, size, privacy)`.
    ///
    /// # Why this folds more than the object, and why an environment's does not
    ///
    /// The artifact plane CLASSIFIES bytes: one object may be declared `Public` (the
    /// canonical empty tree every capsule maps) or `Private` (a stage's `/out`), and the
    /// classification is a fact about the declaration rather than about the bytes, so it
    /// has to be inside the id or two declarations with different retention and
    /// redaction treatment would share one name. The length is folded beside it so an
    /// id names a byte count a reader can bound BEFORE it fetches anything.
    ///
    /// ONE field of this type is NOT such an id, and the exception is deliberate rather
    /// than accidental: [`EnvironmentRef`]'s `manifest` is the manifest bytes' RAW CAS ADDRESS
    /// ([`crate::nix_environment::environment_manifest_id`]). An environment manifest is
    /// `Public` by construction (`NixEnvironmentManifest::new` refuses anything else) and
    /// its length is already inside the CAS address's preimage, so folding either would
    /// add no information, and the manifest has no `artifacts` row to be the id OF — it
    /// is retained by a node-owned `cas_roots` row. Every reader resolving an
    /// environment must derive that field through the one function, never through
    /// `ArtifactRef::new`, which would compute a different id for it.
    ArtifactId
);
hash_id!(
    /// A Nix environment's identity: [`EnvironmentRef::new`] folds the manifest's RAW
    /// CAS address and the closure digest.
    ///
    /// # Why the manifest is folded by its raw address and not by an [`ArtifactId`]
    ///
    /// See [`ArtifactId`]: an environment manifest is always `Public` and its length is
    /// inside its address, so the artifact plane's `(object, size, privacy)` fold would
    /// carry nothing the address does not, and there is no artifact row for it to name.
    /// The address is minted by `kata_core::environment::declare_environment` and
    /// re-derived by the worker's plane index through the SAME function
    /// ([`crate::nix_environment::environment_manifest_id`]); the two agreeing is pinned
    /// by a cell, because two spellings of this derivation can disagree and refuse a
    /// correct row.
    EnvironmentId
);
hash_id!(PlatformId);
hash_id!(CapsuleId);
hash_id!(
    /// The CONTENT-CACHE identity of a capsule's work: [`Capsule::reuse_key`] folds every
    /// field a container can observe — the prepared action, the environment, the
    /// platform, the sorted mappings (so the walked `/work` tree), the argument vector
    /// and all six budgets — and NOT the occurrence, which [`CapsuleId`] folds and which
    /// names one execution's logical invocation — plus the node's executor term
    /// (a parameter rather than a field). Two capsules with equal reuse keys
    /// run the same program over the same bytes under the same bounds and the same
    /// kata fence, in different occurrences; that is the whole premise of adopting
    /// one's accepted result as the other's.
    CapsuleReuseKey
);
