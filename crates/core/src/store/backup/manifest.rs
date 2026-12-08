//! The backup manifest: its record types, the producer identity it carries, its
//! completeness verdict, and the bounded, versioned read that validates it.

use std::collections::{BTreeSet, HashSet};
use std::fmt;
use std::io::Read;
use std::path::Path;

use kata_types::{KataError, KataResult};
use serde::{Deserialize, Serialize};
use ulid::Ulid;

use crate::durable_assets::{
    AssetRoot, CompletenessVerdict, ConsistencyToken, assess_backup_class,
};

use super::databases::validate_database_names;
use super::files::{digest_reader, hex_digest, read_regular_file_bounded};
use super::limits::MAX_MANIFEST_BYTES;
use super::recovery_assets::{RECOVERY_MANIFEST_VERSION, RecoveryAsset};
use super::tier::{DurabilityTier, asset_record, refuse_weakened_tier};
use super::tree_restore::validate_tree_records;
use super::{CONFIG_COPY_NAME, MANIFEST_NAME};

#[cfg(doc)]
use super::{
    STORES_SUBDIR,
    databases::discover_databases,
    files::activate_staged_file,
    limits::{MAX_DATABASE_COUNT, MAX_TOTAL_DATABASE_BYTES},
    proven_dir::ProvenDir,
    recovery_assets::VerifiedRecoveryArtifact,
    restore::restore_data_dir,
    restore_journal::RestoreJournal,
    tier::restore_tier,
    tree_capture::{capture_tree, discover_captured_trees},
    tree_restore::activate_captured_tree,
};

/// One captured asset's durability record inside a [`BackupManifest`].
///
/// Present only from [`MANIFEST_VERSION`] 2. A v1 artifact carries an empty
/// [`BackupManifest::assets`], which is not a defaulted claim of anything — it
/// is the accurate statement that no integrity evidence was recorded, and
/// [`restore_data_dir`] treats it as such.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapturedAsset {
    /// The copy's filename: a database name relative to [`STORES_SUBDIR`], or
    /// [`CONFIG_COPY_NAME`] for the bundled node config.
    pub name: String,
    /// The tier this copy was captured under.
    pub tier: DurabilityTier,
    /// Lowercase-hex blake3 digest of the captured copy's bytes, or `None` when
    /// the tier did not buy one.
    ///
    /// `Option` rather than an empty string: a manifest must never be able to
    /// suggest a check that nothing performed. `Some` means
    /// "these exact bytes were digested at capture and will be re-digested at
    /// restore"; `None` means "no integrity evidence exists for this asset",
    /// and a restore says so rather than inventing one.
    pub digest: Option<String>,
    /// The copy's length in bytes at capture.
    pub byte_len: u64,
}

/// One file inside a captured [`CapturedTree`].
///
/// A tree has no single byte length and no single digest, which is the whole
/// reason [`CapturedAsset`] cannot describe one: its `digest` and `byte_len` are
/// FILE fields. Integrity for a tree is per-file or it is nothing — a single
/// digest over concatenated bytes says *something moved* and cannot say WHICH
/// object is missing, which is exactly the question a restore of the CAS tree has
/// to answer (`verify_authoritative_roots_resolve` refuses a data directory whose
/// roots reference absent objects, and it names them).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapturedTreeEntry {
    /// Slash-separated path RELATIVE to the tree root, never absolute and never
    /// containing `..`: a durable identity never names a host path.
    pub path: String,
    /// Lowercase-hex blake3 digest of this file's bytes, or `None` when the
    /// tier did not buy one. `Option` for the reason [`CapturedAsset::digest`]
    /// is: a manifest must never suggest a check nothing performed.
    pub digest: Option<String>,
    /// This file's length in bytes at capture.
    pub byte_len: u64,
}

/// One captured DIRECTORY TREE's durability record inside a [`BackupManifest`].
///
/// # What a tree needs that [`CapturedAsset`] cannot express
///
/// Read off the two [`crate::durable_assets::CaptureRule::Tree`] rows the
/// map carries — `cas` (`AssetLocation::DataDirTree("cas")`) and `vcs.jj_repo`
/// (`AssetLocation::ConfigDeclared("vcs.jj_repo")`), both
/// [`crate::durable_assets::AssetAuthority::Authoritative`], both at
/// [`crate::durable_assets::SnapshotRank::ReferencedContent`]:
///
/// * a ROOT, and the root it is relative TO. `cas` hangs off `<data_dir>`;
///   `vcs.jj_repo` hangs off a path the operator names, and
///   [`crate::durable_assets::AssetRoot`] already distinguishes them. Without
///   [`Self::root`] a restore cannot know where to put the bytes back, and a
///   record that assumed `<data_dir>` would silently misplace the jj repo.
/// * the FILE SET. Without it, "the artifact holds three of the four objects"
///   and "the source had three" are the same manifest. `cas`'s layout is
///   `<hex[0..2]>/<hex>` (`CasStore::blob_path`), so the set is not derivable
///   from any rule a reader could apply.
/// * PER-FILE integrity and length — see [`CapturedTreeEntry`].
/// * a digest over the ENTRY LIST ([`Self::entry_digest`]). This is the lesson of
///   the tier downgrade [`refuse_weakened_tier`] closes: per-item evidence whose
///   INDEX is unauthenticated is bypassed by editing the index. Deleting an entry
///   would otherwise make its file un-restored and un-noticed.
/// * bounds — [`Self::entry_count`] and [`Self::total_byte_len`], the tree
///   analogues of [`MAX_DATABASE_COUNT`] and [`MAX_TOTAL_DATABASE_BYTES`], so a
///   hostile manifest cannot turn validation into unbounded I/O.
///
/// # Which mechanism fills it, and the one half not built
///
/// * [`discover_databases`] cannot reach a tree BY TYPE — `!file_type.is_file()`
///   runs before the extension test — so the sibling pass
///   [`discover_captured_trees`], which enumerates `DataDirTree` rows whose
///   [`crate::durable_assets::CaptureRule`] is `Tree`. `discover_databases` was
///   deliberately NOT widened: a function whose name says databases must not
///   start returning trees.
/// * [`restore_data_dir`] does per-entry activation ([`activate_captured_tree`])
///   rather than the single [`activate_staged_file`] call a file asset takes.
///   For `cas` that is sound because objects are immutable and
///   content-addressed, so a partially restored tree is a strict SUBSET and boot
///   already refuses a root whose object is absent. It is NOT sound for
///   `vcs.jj_repo`, whose op-log and index have cross-file invariants a per-file
///   restore can break — which is why [`validate_tree_records`] refuses that
///   name rather than trusting a successor to remember.
///
/// Not built: a resolver for the SECOND root
/// ([`crate::durable_assets::AssetRoot::OperatorDeclared`], where `vcs.jj_repo`
/// lives). It is deferred, and the cost makes deferring right: the repository
/// carries location metadata a restore would have to rewrite, and measured
/// ~36.7 MB against ~10.5 MB for every database combined.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapturedTree {
    /// The tree's durable-asset LOCATION name (`"cas"`, `"vcs.jj_repo"`), never
    /// a host path.
    pub name: String,
    /// The durable root this tree hangs off. A capture that resolves one root
    /// does not reach the others, and a restore that assumed one would misplace
    /// the rest.
    pub root: AssetRoot,
    /// The tier this tree was captured under.
    pub tier: DurabilityTier,
    /// Every captured file, sorted by [`CapturedTreeEntry::path`] so
    /// [`Self::entry_digest`] is reproducible.
    pub entries: Vec<CapturedTreeEntry>,
    /// Number of entries, as an independently checkable bound.
    pub entry_count: u64,
    /// Sum of every entry's `byte_len`.
    pub total_byte_len: u64,
    /// Lowercase-hex blake3 digest over the canonical serialization of
    /// [`Self::entries`], or `None` when the tier did not buy one. It is what
    /// makes the entry LIST tamper-evident rather than merely the files it names.
    pub entry_digest: Option<String>,
}

/// Manifest describing the contents of an incomplete database-snapshot artifact. Serialized to
/// [`MANIFEST_NAME`] so [`restore_data_dir`] knows exactly which files to
/// restore (and so operators can inspect the snapshot offline).
///
/// # Every field is required
///
/// No field below the `-- v2 --` line carries a serde default: a manifest
/// missing any of them is a hand-edited one, and a default would answer it with
/// silence. The version is read first, by [`ManifestVersionProbe`], so an out-of-window
/// artifact is refused by [`ManifestVersionRefusal`] and never by serde.
///
/// # The version check is the compatibility boundary
///
/// The compatibility break is the version CHECK, not the field set, and it is
/// taken in [`read_manifest`]'s version probe, before any field is decoded.
///
/// The dangerous direction is a manifest written by a tree-capable binary and
/// read by one that cannot place a tree: same version number, no unknown field
/// to trip on, and a restore that reports success while omitting the tree
/// entirely. [`validate_tree_records`] makes that a named refusal: it refuses
/// the tree names this binary cannot place — see that function for why it
/// refuses those names and not every tree name.
///
/// A file record could not carry a tree: `digest` and `byte_len` are FILE
/// fields, and a tree has a root, a file set, and per-file integrity. So the
/// tree vocabulary — [`tree_roots`](Self::tree_roots), [`trees`](Self::trees),
/// [`CapturedTree`] and [`CapturedTreeEntry`] — is part of this version's fixed
/// field set.
///
/// One rule binds every field: a field may not be added without [`ManifestVersionProbe`]
/// being able to read the version WITHOUT it, which is what keeps the refusal for a foreign
/// manifest a named one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupManifest {
    /// Artifact schema version. Bumped if the on-disk layout changes.
    ///
    /// The version records WHICH INTEGRITY CONTRACT the artifact carries, so a
    /// reader accepts exactly the contracts it implements — [`MANIFEST_VERSION`]
    /// and [`RECOVERY_MANIFEST_VERSION`] — and refuses every other version before
    /// decoding, rather than reading an artifact as a contract it does not carry.
    pub version: u32,
    /// Wall-clock creation time, milliseconds since the Unix epoch.
    pub created_at_ms: u64,
    /// Captured database filenames (relative to [`STORES_SUBDIR`]), sorted.
    pub databases: Vec<String>,
    /// Whether a copy of the node config is bundled at
    /// [`CONFIG_COPY_NAME`].
    pub config_included: bool,
    // -- v2 -----------------------------------------------------------------
    /// A fresh ULID per capture, and the only thing that scopes a
    /// [`RestoreJournal`] to one artifact.
    ///
    /// Always `Some` in a captured artifact: no producer omits it, and the
    /// `None` arm in [`restore_data_dir`] is reachable only by hand-editing
    /// `"artifact_id": null`.
    pub artifact_id: Option<Ulid>,
    /// Non-secret source authority identity, required by the
    /// [`RECOVERY_MANIFEST_VERSION`] clone contract.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_directory_id: Option<String>,
    /// Per-asset durability record, in capture order.
    pub assets: Vec<CapturedAsset>,
    /// The capture's own [`ConsistencyToken`].
    ///
    /// [`restore_data_dir`] is the check that reads it. It is carried IN the
    /// artifact because the operator running the RESTORE — a different person,
    /// on a different day, holding only the artifact — must be able to see the
    /// order its parts were taken in and how far apart the first and last were.
    ///
    /// `Option` for [`Self::artifact_id`]'s reason, not for a version's: a
    /// capture always writes `Some`.
    pub capture_order: Option<ConsistencyToken>,
    /// Captured tree-asset LOCATION names, sorted — the CLAIM half, exactly as
    /// [`Self::databases`] is for file assets.
    ///
    /// Separate from [`Self::trees`] for the reason the tier downgrade taught:
    /// evidence whose absence is indistinguishable from "there was none" is
    /// evidence that can be deleted. A claim and a record that DISAGREE are
    /// refused in either direction by [`validate_tree_records`] — a claim with no
    /// record tells an operator an asset is covered when nothing will restore it,
    /// and a record with no claim restores an asset the completeness report calls
    /// missing. Both empty means the artifact captured no tree.
    ///
    /// This is the field [`manifest_completeness`] adds to the captured set, and
    /// therefore the field that makes `cas` stop being reported missing.
    pub tree_roots: Vec<String>,
    /// Per-tree durability record — the EVIDENCE half, as [`Self::assets`] is
    /// for file assets. Populated by [`capture_tree`]; see
    /// [`CapturedTree`] for what a tree needs that a [`CapturedAsset`] cannot
    /// express.
    pub trees: Vec<CapturedTree>,
    /// WHICH BINARY produced this artifact. See [`ProducerIdentity`] — it is
    /// provenance, never evidence.
    pub producer: ProducerIdentity,
    /// Required for [`RECOVERY_MANIFEST_VERSION`]. A [`MANIFEST_VERSION`] data
    /// snapshot has no recovery treatment contract.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_assets: Option<Vec<RecoveryAsset>>,
}

/// Current [`BackupManifest::version`].
///
/// v2 carries [`BackupManifest::assets`] (per-asset tier + digest),
/// [`BackupManifest::artifact_id`] (journal scoping),
/// [`BackupManifest::capture_order`], and the tree vocabulary
/// ([`BackupManifest::tree_roots`] / [`BackupManifest::trees`]) that the
/// [`crate::durable_assets::CaptureRule::Tree`] capture fills in — see
/// [`BackupManifest`]'s "The version check is the compatibility boundary".
pub const MANIFEST_VERSION: u32 = 2;

/// WHICH BINARY wrote this artifact.
///
/// # The question the artifact must answer
///
/// An operator holding an artifact and a failing restore needs to tell whether
/// the artifact came from the binary in front of them or from an older build,
/// and [`MANIFEST_VERSION`] does not help: it moves once per contract change,
/// not once per build. With a version string that does not move per build, the
/// only way to know what wrote an artifact is if the artifact says so.
///
/// # Why these fields and not a git SHA
///
/// The git SHA, dirty flag and build timestamp exist — in
/// `bin/kata/src/build_info.rs`, baked in by that crate's `build.rs`. It
/// is the LEAF BINARY crate, and `kata-core` is below it: `env!`/`cargo:rustc-env`
/// reach only the crate whose build script emitted them, so this module cannot
/// read them and a dependency edge the other way is a cycle. So this records
/// what `kata-core` can prove about the process it is running in; supplying the
/// git identity as a parameter from the binary would change
/// `backup_data_dir`'s signature.
///
/// What that proves is not nothing, and on one host it is strictly more
/// discriminating than the version string would be: the running executable's
/// PATH separates an installed main from a development build, and its
/// length and mtime separate two builds of the same path. A rebuild that changed
/// no bytes at all is indistinguishable, which is the correct answer.
///
/// # What it REFUSES against what it CLAIMS
///
/// It refuses nothing. This is PROVENANCE, recorded in unauthenticated JSON that
/// anyone holding the artifact can rewrite; nothing in restore reads it, and
/// nothing may be cited as verified because of it. It answers "which build
/// probably wrote this", which is a diagnostic question, and it must never be
/// used to answer "may this artifact be trusted", which is
/// [`CapturedAsset::digest`]'s question.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProducerIdentity {
    /// `kata-core`'s own package version — a pre-release number that does not move
    /// per build. Recorded anyway because it is the field that stops being
    /// degenerate the day kata is released, and a reader who finds it absent
    /// cannot tell "unversioned" from "nobody wrote it down".
    pub crate_version: String,
    /// The absolute path of the executable that ran the capture.
    pub executable: String,
    /// That executable's length in bytes.
    pub executable_len: u64,
    /// That executable's mtime, in milliseconds since the Unix epoch — when the
    /// binary was LINKED, which on a machine that rebuilds constantly is the
    /// build identity the version string cannot supply.
    pub executable_mtime_ms: i64,
}

/// The [`ProducerIdentity`] of the process running this capture.
///
/// # Errors
///
/// [`KataError::Storage`] when the process cannot name its own executable or
/// stat it. That is a hard failure and deliberately not a `None`: an artifact
/// whose producer field is absent is indistinguishable from one written by a
/// build that did not record it, which is the state this field exists to end.
/// On Linux this reads `/proc/self/exe`; a host where that fails is a host where
/// a backup should stop and say so.
pub(super) fn producer_identity() -> KataResult<ProducerIdentity> {
    let exe = std::env::current_exe().map_err(|error| {
        KataError::Storage(format!(
            "backup: the capturing process cannot name its own executable ({error}); the \
             manifest would carry no producer identity"
        ))
    })?;
    let metadata = std::fs::metadata(&exe).map_err(|error| {
        KataError::Storage(format!(
            "backup: stat the capturing executable {} failed: {error}",
            exe.display()
        ))
    })?;
    let mtime_ms = metadata
        .modified()
        .map_err(|error| {
            KataError::Storage(format!(
                "backup: read the capturing executable's mtime ({}): {error}",
                exe.display()
            ))
        })?
        .duration_since(std::time::UNIX_EPOCH);
    // A binary dated before 1970 is a clock statement, not a failure: record the
    // negative offset rather than refusing a capture over it.
    let mtime_ms = match mtime_ms {
        Ok(since) => i64::try_from(since.as_millis()).unwrap_or(i64::MAX),
        Err(before) => -i64::try_from(before.duration().as_millis()).unwrap_or(i64::MAX),
    };
    Ok(ProducerIdentity {
        crate_version: env!("CARGO_PKG_VERSION").to_string(),
        executable: exe.display().to_string(),
        executable_len: metadata.len(),
        executable_mtime_ms: mtime_ms,
    })
}

/// The [`crate::durable_assets`] location name of the node config an artifact
/// bundles at [`CONFIG_COPY_NAME`].
///
/// The map keys that asset on the CONFIG FLAG that names it
/// (`AssetLocation::ConfigDeclared("--config")`), not on the filename it is
/// copied to, because an [`crate::durable_assets::AssetLocation`] never names
/// an absolute host path. So the manifest's `config_included` boolean cannot
/// be compared to `CONFIG_COPY_NAME` — it has to be translated, and
/// `the_bundled_config_name_resolves_to_an_authoritative_map_row` proves the
/// translation still lands on a row.
pub(super) const BUNDLED_CONFIG_ASSET_NAME: &str = "--config";

/// The durable-asset map's completeness verdict over the artifact `manifest`
/// describes.
///
/// This structural report never grants v4 recoverability from public manifest
/// fields. Only [`VerifiedRecoveryArtifact::completeness`] does so, after
/// digest, external-generation, and runtime reference/remote-closure checks.
///
/// # Why this exists rather than `assess_backup_class` at each call site
///
/// [`crate::durable_assets::assess_backup_class`] takes the set of asset
/// LOCATION NAMES an artifact contains, and a [`BackupManifest`] does not carry
/// one: it carries `databases` (location names, by luck of the `*.db` glob) plus
/// `config_included`, a BOOLEAN standing in for the location name `--config`.
/// Passing `manifest.databases` straight through therefore reports the node
/// config missing from every artifact that bundles it — an artifact telling an
/// operator to go find a file it is holding. Translating the boolean is the
/// whole of the adaptation, and doing it in ONE place is what stops the backup
/// and restore reports from disagreeing about the same artifact.
///
/// # The verdict is not stored in the manifest
///
/// [`CompletenessVerdict`] **cannot implement `Deserialize`**. Its `missing_authoritative` and
/// `requires_external_rebind` fields are `Vec<&'static str>`, and there is no
/// way to deserialize owned JSON into `&'static str`. Carrying the map's own
/// type would mean changing those fields to `String` in
/// [`crate::durable_assets`] — which ripples into every call site that compares
/// a verdict against a `&'static` map name, including
/// `a_bundled_config_is_not_reported_missing`'s
/// `.contains(&"--config")` — for a field that would then be a SECOND source of
/// truth for a verdict [`assess_backup_class`] already derives correctly from
/// the manifest, offline.
///
/// So the artifact carries the verdict's INPUTS ([`BackupManifest::databases`],
/// [`BackupManifest::config_included`]) and not the verdict. The obligation to
/// surface the incompleteness in the artifact is met by the reports both verbs
/// print from those inputs; what is NOT met is offline inspection by `cat`
/// alone.
/// # `tree_roots` is part of the captured set, and this is where `cas` stops
/// # being reported missing
///
/// [`BackupManifest::tree_roots`] carries durable-asset LOCATION NAMES directly
/// — that is what it is for, and it is why the claim half exists separately
/// from the evidence half. Feeding it in is the whole of what makes a
/// tree-carrying artifact stop telling its operator to go find bytes it is
/// holding. `the_shipped_backup_artifact_is_assessed_as_an_incomplete_data_snapshot`
/// (`crates/core/tests/durable_asset_map.rs`) measures it against a real capture
/// rather than a constructed manifest: it asserts `cas` ABSENT from
/// [`CompletenessVerdict::missing_authoritative`] and re-derives the verdict
/// from the same manifest with only the tree claim dropped, so the absence is
/// measured against the presence.
///
/// # Structural inventory is not verified recovery
///
/// This adapter reads only database names, tree roots and the bundled-config
/// flag. It does not inspect v4 recovery treatments, worker receipts, target
/// rebinding or the verified remote closure. A verified v4 artifact earns its
/// recovery verdict through `VerifiedRecoveryArtifact::completeness`, not by
/// widening these structural inputs.
///
/// The admission rules constrain database names to single-component `*.db`
/// names without `:`, tree roots to `restorable_tree_asset` locations, and the
/// config boolean to `BUNDLED_CONFIG_ASSET_NAME`. These inputs cannot name the
/// five identity, credential, subordinate-worker and repository asset groups.
/// `structural_inventory_alone_cannot_earn_recoverable` maximizes the admitted
/// structural set and pins the exact missing names. Omitting CAS changes that
/// missing set but not this adapter's snapshot class; an omission regression
/// must assert the missing asset rather than a class already forced by other
/// omissions.
///
/// The bound is over admitted structural inputs, not arbitrary public
/// `BackupManifest` values. The same test constructs an inadmissible raw value
/// that reaches every asset. `assess_backup_class` also accepts raw asset sets,
/// and `the_complete_authoritative_set_earns_recoverable_and_one_omission_costs_it`
/// exercises its reachable recovery branch. Neither result substitutes for the
/// v4 artifact's runtime verification.
#[must_use]
pub fn manifest_completeness(manifest: &BackupManifest) -> CompletenessVerdict {
    let mut captured: BTreeSet<String> = manifest.databases.iter().cloned().collect();
    captured.extend(manifest.tree_roots.iter().cloned());
    if manifest.config_included {
        captured.insert(BUNDLED_CONFIG_ASSET_NAME.to_string());
    }
    assess_backup_class(&captured)
}

/// Why an artifact's manifest version is outside the window this binary reads.
///
/// # Two directions, because they name OPPOSITE recourse
///
/// One merged "unsupported manifest version" refusal would send half the operators who read
/// it to the wrong side of the problem: a TOO-OLD artifact needs a NEW artifact (there is
/// no upgrade path for the bytes), while a TOO-NEW artifact needs a NEWER BINARY (the bytes
/// are fine and this build cannot interpret them). The in-tree precedent is
/// `kata_transport::control_fence::ControlRefusal::ProtocolTooNew`, which was split from
/// `UnfencedCommander` for exactly this reason and says so.
///
/// # What it REFUSES against what its name CLAIMS
///
/// It refuses on the version FIELD alone. It claims nothing about whether the
/// artifact is otherwise well formed — [`validate_database_names`],
/// [`validate_asset_records`] and [`validate_tree_records`] are separate and run
/// after — and nothing about AUTHENTICITY: the manifest is unauthenticated JSON,
/// so an attacker holding an artifact can write any version number they like.
/// The window is a compatibility fence, not an integrity one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ManifestVersionRefusal {
    /// Not a supported contract, and below the newest one — an artifact written
    /// by an older kata, whose contract this binary does not implement.
    TooOld {
        /// The version the artifact claims.
        found: u32,
    },
    /// Above [`RECOVERY_MANIFEST_VERSION`] — an artifact written by a newer kata.
    TooNew {
        /// The version the artifact claims.
        found: u32,
    },
}

impl ManifestVersionRefusal {
    /// The refusal for `found`, or `None` for a supported contract.
    ///
    /// A total function over `u32` whose only parameters are the two supported
    /// versions: exactly [`MANIFEST_VERSION`] and [`RECOVERY_MANIFEST_VERSION`]
    /// pass, anything above the newer is `TooNew`, and everything else is
    /// `TooOld`. `0` is `TooOld`, which is the honest answer: it is a version no
    /// kata ever wrote, and "take a new backup" is what the operator can act on.
    const fn of(found: u32) -> Option<Self> {
        if found == MANIFEST_VERSION || found == RECOVERY_MANIFEST_VERSION {
            None
        } else if found > RECOVERY_MANIFEST_VERSION {
            Some(Self::TooNew { found })
        } else {
            Some(Self::TooOld { found })
        }
    }

    /// A stable, lowercase label — the sibling fences' `as_str` idiom, so a log
    /// or metric can separate the two populations an operator must treat
    /// differently.
    const fn as_str(self) -> &'static str {
        match self {
            Self::TooOld { .. } => "manifest_too_old",
            Self::TooNew { .. } => "manifest_too_new",
        }
    }
}

impl fmt::Display for ManifestVersionRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooOld { found } => write!(
                f,
                "restore: backup manifest version {found} is not one of the supported versions \
                 {MANIFEST_VERSION} and {RECOVERY_MANIFEST_VERSION} this binary reads, and is BELOW \
                 the newest of them ({} label); the artifact was written by an older kata whose integrity \
                 contract this build no longer implements, and there is no migration — take a \
                 NEW backup with this binary. This is the OPPOSITE recourse from a too-new \
                 artifact, which needs a NEWER BINARY and not a new artifact",
                self.as_str()
            ),
            Self::TooNew { found } => write!(
                f,
                "restore: backup manifest version {found} is ABOVE the \
                 supported versions {MANIFEST_VERSION} and {RECOVERY_MANIFEST_VERSION} this binary reads \
                 ({} label); the artifact is fine and THIS BINARY is too old to interpret it — \
                 it may carry required structure this build cannot see, and guessing is how a \
                 restore silently drops an asset. Upgrade the BINARY to one that reads \
                 {found}. This is the OPPOSITE recourse from a too-old artifact, which needs a \
                 new artifact and not a new binary",
                self.as_str()
            ),
        }
    }
}

/// The one field [`read_manifest`] decodes BEFORE it decodes the manifest.
///
/// # Why the version is read twice
///
/// [`BackupManifest`] is `deny_unknown_fields` and its fields are REQUIRED, so a
/// manifest from another version fails decode with a serde error — `missing
/// field `producer`` — which is the wrong thing to show an operator holding an
/// artifact from an older kata. Reading the version first makes
/// [`ManifestVersionRefusal`] the refusal for every out-of-window artifact,
/// whatever its field set, and that is a MECHANISM rather than a rule: no future
/// field can accidentally move the diagnosis back into serde, because serde
/// never sees an out-of-window manifest.
#[derive(Deserialize)]
struct ManifestVersionProbe {
    /// The claimed schema version, and nothing else. Unknown fields are ignored
    /// here BY DESIGN — this struct's whole job is to read one field out of a
    /// document whose shape this binary may not know.
    version: u32,
}

/// Read + decode the [`BackupManifest`] at `backup_dir/`[`MANIFEST_NAME`].
///
/// # Exactly two versions are readable
///
/// [`MANIFEST_VERSION`] (an ordinary data snapshot) and
/// [`RECOVERY_MANIFEST_VERSION`] (a recovery artifact) are distinct contracts with
/// distinct restore doors. Every other version is refused by
/// [`ManifestVersionRefusal`] before decoding, in one of two directions, because
/// the two directions are the part an operator acts on: above the newer contract
/// needs a newer BINARY, anything else needs a new ARTIFACT.
///
/// # Errors
///
/// Returns `KataError::Storage` if the manifest is missing/unreadable or its
/// version is outside the readable window, and `KataError::Serialization` if it
/// cannot be decoded.
pub fn read_manifest(backup_dir: &Path) -> KataResult<BackupManifest> {
    let manifest_path = backup_dir.join(MANIFEST_NAME);
    let bytes = read_regular_file_bounded(&manifest_path, MAX_MANIFEST_BYTES, "manifest")?;
    // The VERSION decides which decoder is even applicable, so it is read before
    // the decode rather than out of its result.
    let probe: ManifestVersionProbe = serde_json::from_slice(&bytes)
        .map_err(|e| KataError::Serialization(format!("restore: decode manifest version: {e}")))?;
    if let Some(refusal) = ManifestVersionRefusal::of(probe.version) {
        return Err(KataError::Storage(refusal.to_string()));
    }
    let manifest: BackupManifest = serde_json::from_slice(&bytes)
        .map_err(|e| KataError::Serialization(format!("restore: decode manifest: {e}")))?;
    validate_database_names(&manifest.databases)?;
    validate_asset_records(&manifest)?;
    Ok(manifest)
}

/// Check that [`BackupManifest::assets`] describes exactly what the artifact
/// claims to hold, and that no record claims a tier it did not pay for.
///
/// Every refusal here is about a HAND-EDITED manifest, which is the only way any
/// of these states arises: a capture cannot produce them.
///
/// # The coverage rule is the one that matters
///
/// The obvious checks are "no record for an asset the artifact does not hold"
/// and "no `Durable` record without a digest". Both are real, and both are
/// defeated by DELETING the `assets` array: [`verify_captured_digest`] is a
/// no-op when there is no record to compare against, so a v2 artifact stripped
/// of its records would restore with the weak checks while still saying
/// `"version": 2`. So a v2 manifest must carry a record for EVERY database it
/// lists, and for the bundled config when it claims one.
///
/// # And the coverage rule alone is bypassed by a ONE-FIELD edit
///
/// Coverage says a record must EXIST; it says nothing about what the record may
/// claim. Editing one authoritative asset's record to
/// `"tier": "best_effort", "digest": null` leaves coverage satisfied, satisfies
/// *"a `Durable` record carries a digest"* vacuously, and gives
/// [`verify_captured_digest`] nothing to compare — restoring tampered bytes in
/// silence. [`refuse_weakened_tier`] closes it: the tier is DERIVED from the
/// durable-asset map and the manifest may only match it or exceed it. See
/// [`restore_tier`] for why derivation rather than clamping.
///
/// # The rules are UNCONDITIONAL
///
/// Every readable manifest carries integrity evidence, so no version gate scopes
/// the coverage and tier rules: a condition with no version left to discriminate
/// is a switch waiting to be flipped the wrong way.
///
/// # What this does NOT defend against, stated so nobody reads more into it
///
/// The manifest is unauthenticated JSON. The digests detect **bit-rot and
/// tampering of the captured COPIES**, which is the failure a backup actually
/// meets; they are not a signature over the artifact, and nothing here should be
/// cited as one. A signed manifest is a different asset class (a sealed backup)
/// with a key-management contract this module does not own.
///
/// A downgrade by rewriting `"version"` is closed by [`read_manifest`]'s version
/// probe, not by anything in this function: every unsupported version is
/// refused before decoding.
pub(super) fn validate_asset_records(manifest: &BackupManifest) -> KataResult<()> {
    if manifest.version != RECOVERY_MANIFEST_VERSION && manifest.source_directory_id.is_some() {
        return Err(KataError::Storage(
            "v2 cannot carry a recovery source directory identity".into(),
        ));
    }
    let recovery_members = match (manifest.version, &manifest.recovery_assets) {
        (RECOVERY_MANIFEST_VERSION, _) => super::recovery_assets::validate_treatments(manifest)?,
        (_, Some(_)) => {
            return Err(KataError::Storage(
                "v2 cannot carry recovery treatments".into(),
            ));
        }
        (_, None) => BTreeSet::new(),
    };
    for name in &manifest.databases {
        let Some(record) = asset_record(manifest, name) else {
            return Err(KataError::Storage(format!(
                "restore: manifest version {} lists database {name:?} and records no \
                 durability entry for it; a readable artifact carries one per asset, and an \
                 absent entry would silently downgrade the integrity checks",
                manifest.version
            )));
        };
        refuse_weakened_tier(record)?;
    }
    match (
        manifest.config_included,
        asset_record(manifest, CONFIG_COPY_NAME),
    ) {
        (true, None) => {
            return Err(KataError::Storage(format!(
                "restore: manifest version {} bundles a config and records no durability \
                 entry for it",
                manifest.version
            )));
        }
        (true, Some(record)) => refuse_weakened_tier(record)?,
        (false, _) => {}
    }
    // NOT scoped by version. This is a CAPABILITY-and-coherence check, not a
    // schema one: letting the version number decide would make rewriting
    // `"version"` a way around every rule in it.
    validate_tree_records(manifest)?;
    let mut seen = HashSet::with_capacity(manifest.assets.len());
    for asset in &manifest.assets {
        let is_config = asset.name == CONFIG_COPY_NAME && manifest.config_included;
        if !is_config
            && !manifest.databases.contains(&asset.name)
            && !recovery_members.contains(&asset.name)
        {
            return Err(KataError::Storage(format!(
                "restore: manifest records asset {:?}, which the artifact does not claim to \
                 contain",
                asset.name
            )));
        }
        if !seen.insert(asset.name.as_str()) {
            return Err(KataError::Storage(format!(
                "restore: manifest records asset {:?} twice",
                asset.name
            )));
        }
        match asset.tier {
            DurabilityTier::Durable if asset.digest.is_none() => {
                return Err(KataError::Storage(format!(
                    "restore: manifest claims asset {:?} was captured durably and records no \
                     digest for it; a durable record with no integrity evidence is a claim \
                     nothing measured",
                    asset.name
                )));
            }
            DurabilityTier::Excluded => {
                return Err(KataError::Storage(format!(
                    "restore: manifest records asset {:?} as excluded, and an excluded asset is \
                     not captured at all",
                    asset.name
                )));
            }
            _ => {}
        }
        if let Some(digest) = &asset.digest
            && (digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err(KataError::Storage(format!(
                "restore: manifest digest for asset {:?} is not 64 lowercase hex characters",
                asset.name
            )));
        }
    }
    // The capture's own order proof, re-checked here because the manifest is
    // operator-readable JSON and this is the restore-side reader
    // `backup_data_dir_with_consistency_token`'s doc promised.
    if let Some(order) = &manifest.capture_order {
        order.verify()?;
    }
    Ok(())
}

/// Re-digest a PROVEN handle and refuse a mismatch against the manifest record.
///
/// `quick_check` alone cannot perform this check AT ALL: it proves a database is structurally a
/// database, and says nothing about whether
/// its rows are the ones that were captured. A byte flipped inside a page
/// payload leaves a perfectly valid SQLite file.
///
/// # It takes no `&Path`
///
/// A path form — a bare `File::open` — would let the artifact's own integrity
/// gate read outside the artifact: for the two ARTIFACT call sites that path is
/// inside a directory an attacker may have prepared. See [`digest_reader`].
/// Every caller opens through the [`ProvenDir`] for the position's parent,
/// so the bytes hashed are the bytes of a descriptor obtained one component at a
/// time and `display` is rendered, never resolved.
pub(super) fn verify_captured_digest(
    file: impl Read,
    display: &Path,
    asset: &CapturedAsset,
) -> KataResult<()> {
    let Some(expected) = &asset.digest else {
        return Ok(());
    };
    let actual = hex_digest(&digest_reader(file, display)?);
    if &actual != expected {
        return Err(KataError::Storage(format!(
            "restore: captured {} digest {actual} does not match the manifest digest {expected} \
             (corrupt or tampered artifact)",
            asset.name
        )));
    }
    Ok(())
}
