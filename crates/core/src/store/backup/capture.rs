//! Capture: snapshotting a data directory's databases, config and trees into a
//! backup artifact.

use std::ffi::OsStr;
use std::path::Path;

use kata_types::time::now_ms;
use kata_types::{KataError, KataResult};
use ulid::Ulid;

use crate::durable_assets::{
    ConsistencyEntry, ConsistencyToken, SnapshotRank, classify_data_dir_entry,
};

use super::databases::{discover_databases, validate_database_names};
use super::directories::create_real_directory;
use super::files::{
    digest_reader, durable_publish, fsync_dir, hex_digest, suffixed_path, validated_config_snapshot,
};
use super::limits::{MAX_DATABASE_BYTES, TreeBounds};
use super::manifest::{BackupManifest, CapturedAsset, MANIFEST_VERSION, producer_identity};
use super::proven_dir::{ProvenDir, suffixed_name};
use super::recovery_assets::{RecoveryCapture, RecoveryVerifier, VerifiedRecoveryArtifact};
use super::tier::{DurabilityTier, bundled_config_tier, durability_tier, tier_of_database};
use super::tree_capture::{TreeCapture, capture_tree, discover_captured_trees};
use super::{
    CAPTURE_TMP_SUFFIX, CONFIG_COPY_NAME, MANIFEST_NAME, STORES_SUBDIR, TREES_SUBDIR, vacuum_into,
    validate_sqlite,
};

#[cfg(doc)]
use super::{
    databases::artifact_carries_database, manifest::manifest_completeness,
    restore::restore_data_dir, tree_capture::walk_tree_entries,
};
#[cfg(doc)]
use crate::durable_assets::AssetAuthority;

/// Databases that are the AUTHORITATIVE plane for some other, DERIVED
/// database also captured by a backup. Copied strictly LAST (after every
/// other discovered database) so every derived mirror's snapshot instant is
/// earlier-than-or-equal-to its authoritative source's — see the
/// module-level "Consistency" section for why that direction is the only
/// safe one.
///
/// `ledger_events.db` is the single-plane ledger event log / status projection.
/// `operational.db` is the authoritative control-plane nucleus: its execution
/// projections and watermark are folded in the SAME commit as the transitions they derive
/// from, so a backup that copied it before a database that mirrors it could capture a
/// mirror whose snapshot instant LEADS the authority, which is the unsafe direction.
/// Extend this list (never the alphabetical sort) if a future plane gains a derived mirror
/// of its own.
///
/// # It does not drive the copy order
///
/// [`backup_copy_order`] sorts by the durable-asset map's
/// [`SnapshotRank`], which subsumes this list. The constant survives as the
/// CROSS-CHECK: it records what the hand-maintained rule asserted, and
/// `the_map_ranks_subsume_the_hand_maintained_authoritative_last_rule` requires
/// the map to still agree with it. Deleting it would leave the derived order
/// with nothing outside itself to be wrong against.
#[allow(dead_code)] // read by the cross-check test above; see the section above.
pub(super) const AUTHORITATIVE_LAST: &[&str] = &["ledger_events.db", "operational.db"];

/// The snapshot rank the durable-asset map gives a discovered database, or
/// `None` when the map does not classify it.
///
/// An unclassified name is not given a synthetic rank. The map's governing
/// distinction is between what it KNOWS and what it does not, and inventing a
/// position for a database nobody registered would hide exactly the staleness
/// [`crate::durable_assets::assess_backup_class`] reports as `unclassified`.
pub(super) fn snapshot_rank_of(name: &str) -> Option<SnapshotRank> {
    classify_data_dir_entry(name).map(|asset| asset.snapshot_rank)
}

/// Decide the order in which `databases` are `VACUUM INTO`-copied during a
/// backup: **by the durable-asset map's [`SnapshotRank`]**, then alphabetically
/// within a rank.
///
/// # Not a hand-maintained list
///
/// The rule is one sentence — *an asset is copied before anything that can
/// reference it*. A hand-maintained partition such as [`AUTHORITATIVE_LAST`]
/// plus a comment naming what must NOT join it is two mechanisms, one of them
/// a deliberate omission, both maintained by hand, and neither readable by the
/// registry that states the rule.
///
/// Deriving the order from [`crate::durable_assets::DURABLE_ASSETS`] subsumes
/// both, and the subsumption is checked rather than asserted:
///
/// * there is NO mirror half to order: the authoritative assignment blob is
///   `attempts.assignment_json`, and the execution-evidence tables live in
///   `operational.db`, so the evidence is captured by the nucleus row that already
///   outranks everything. A hand-maintained list is exactly where a wrong belief about
///   which file mirrors which survives; the derivation reads the map instead.
///
/// [`AUTHORITATIVE_LAST`] survives only as the cross-check that the ranks did
/// not drift out from under those claims; see
/// `the_map_ranks_subsume_the_hand_maintained_authoritative_last_rule`.
///
/// An unranked (map-unknown) database sorts FIRST. The map cannot say what
/// references it, so the only safe position is one where nothing the map DOES
/// know can be displaced.
pub(super) fn backup_copy_order(databases: &[String]) -> Vec<&str> {
    let mut ordered: Vec<&str> = databases.iter().map(String::as_str).collect();
    ordered.sort_by(|left, right| {
        let key = |name: &str| {
            snapshot_rank_of(name).map_or(
                // Sorts before every rank, `NotCaptured` included.
                (0_u8, 0_u8),
                |rank| (1, rank as u8),
            )
        };
        key(left).cmp(&key(right)).then_with(|| left.cmp(right))
    });
    ordered
}

/// Back up every durable SQLite store under `data_dir` into `out_dir`.
///
/// Discovers the top-level `*.db` files in `data_dir` (ignoring `-journal` /
/// `-wal` / `-shm` sidecars) that [`artifact_carries_database`] admits — the
/// map's [`AssetAuthority::Rebuildable`] rows are excluded there rather than
/// carried unverified — copies each into `out_dir/`[`STORES_SUBDIR`] via
/// `VACUUM INTO`, optionally writes the exact validated initial bytes retained
/// by `config` to
/// `out_dir/`[`CONFIG_COPY_NAME`], and writes a [`BackupManifest`] at
/// `out_dir/`[`MANIFEST_NAME`].
///
/// A supplied config must select the same physical `data_dir`. Managers built
/// with [`crate::ConfigManager::from_config`] are rejected because they retain
/// no exact source-byte snapshot.
///
/// `out_dir` is created if absent. Existing store copies inside it are
/// overwritten so re-running a backup to the same path is idempotent.
///
/// # Errors
///
/// Returns `KataError::Config` for a config/data mismatch or missing exact
/// config bytes, `KataError::Storage` on any filesystem or SQLite failure,
/// and `KataError::Serialization` if the manifest cannot be encoded.
pub fn backup_data_dir(
    data_dir: &Path,
    out_dir: &Path,
    config: Option<&crate::ConfigManager>,
) -> KataResult<BackupManifest> {
    backup_data_dir_with_hooks(
        data_dir,
        out_dir,
        config,
        TreeBounds::PRODUCTION,
        || {},
        |_name| {},
    )
    .map(|outcome| outcome.manifest)
}

/// Everything one capture produced.
///
/// # Why the omissions are a RETURN VALUE and not only a manifest field
///
/// A [`TreeCapture::Omitted`] carries a `reason` — which bound, measured against
/// what. A `tracing::warn!` alone would not reach the operator: `run_backup_cmd`
/// installs no subscriber, so on the only path that can produce an omission the
/// reason would be dropped into the no-op global dispatcher, and the operator
/// would be told `cas` was missing and never told why. *"The discriminator is
/// whether the operator is TOLD"* is this degradation's entire justification.
///
/// It rides here rather than in [`BackupManifest`] because it is a fact about
/// this capture RUN, not about the artifact: the artifact's own evidence is that
/// it makes no claim to the asset, which is what a restore reports and all a
/// restore can honestly say. Putting an unauthenticated free-text reason in a
/// hand-editable manifest would also put attacker-chosen text into an operator
/// report, for a fact the report already derives.
///
/// The reason reaches the operator through [`manifest_completeness`]'s verdict
/// via [`crate::durable_assets::CompletenessVerdict::explaining`] — the
/// completeness machinery, annotated — rather than through a second report section beside it.
#[derive(Clone, Debug)]
pub struct CaptureOutcome {
    /// The manifest the artifact carries.
    pub manifest: BackupManifest,
    /// The order and instants the parts were taken in.
    pub consistency: ConsistencyToken,
    /// Assets this capture DEGRADED rather than captured, in capture order.
    /// Empty for every capture that hit no bound.
    pub omitted: Vec<OmittedAsset>,
}

/// One asset a capture left out of the artifact, and why, in the operator's
/// terms.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OmittedAsset {
    /// The durable-asset map location name, e.g. `cas`.
    pub name: String,
    /// A phrase completing "the asset was omitted because …".
    pub reason: String,
}

/// [`backup_data_dir`], additionally returning the [`ConsistencyToken`] the
/// capture produced.
///
/// # Why the token is also a return value
///
/// The manifest carries the token as [`BackupManifest::capture_order`], and
/// [`restore_data_dir`] checks it. The capture also returns it so `kata backup`
/// can print it at capture time.
///
/// The token is produced HERE, on the shipped path, because a consistency type
/// with no producer is forward vocabulary: a type that claims a property
/// nothing establishes.
///
/// # Errors
///
/// As [`backup_data_dir`].
pub fn backup_data_dir_with_consistency_token(
    data_dir: &Path,
    out_dir: &Path,
    config: Option<&crate::ConfigManager>,
) -> KataResult<CaptureOutcome> {
    backup_data_dir_with_hooks(
        data_dir,
        out_dir,
        config,
        TreeBounds::PRODUCTION,
        || {},
        |_name| {},
    )
}

/// [`backup_data_dir`]'s real body, parameterized over deterministic test
/// hooks around source discovery and each completed `VACUUM INTO` copy, and over
/// the tree BOUNDS.
///
/// [`TreeBounds`] is a parameter for the reason [`walk_tree_entries`]'s
/// `max_entries` is, carried one level further: the behaviour it selects is
/// a DEGRADATION of the whole product path rather than a refusal inside one
/// helper, and the claims worth testing — that the databases still land, that
/// the completeness report names the omission AND the reason, that no partial
/// member survives in `trees/`, that a restore of the artifact does not pretend
/// to hold the bytes — are claims about `backup_data_dir`'s output. Every
/// production caller passes [`TreeBounds::PRODUCTION`].
pub(super) fn backup_data_dir_with_hooks(
    data_dir: &Path,
    out_dir: &Path,
    config: Option<&crate::ConfigManager>,
    tree_bounds: TreeBounds,
    after_discovery: impl FnOnce(),
    after_copy: impl FnMut(&str),
) -> KataResult<CaptureOutcome> {
    backup_data_dir_with_recovery(
        data_dir,
        out_dir,
        config,
        tree_bounds,
        true,
        after_discovery,
        after_copy,
        None,
    )
}

/// Capture only durable SQLite databases (and optional config), omitting
/// directory trees such as `cas/`. Used by `SnapshotSpoolTier::OperationalOnly`.
pub(super) fn backup_data_dir_databases_only(
    data_dir: &Path,
    out_dir: &Path,
    config: Option<&crate::ConfigManager>,
) -> KataResult<CaptureOutcome> {
    backup_data_dir_with_recovery(
        data_dir,
        out_dir,
        config,
        TreeBounds::PRODUCTION,
        false,
        || {},
        |_name| {},
        None,
    )
}

/// Capture a complete v4 artifact under the caller's source backup fence.
/// The verifier must enumerate references from these actual captured files and
/// verify their remote closure; authenticated worker export precedes this call.
pub fn backup_recovery_data_dir(
    data_dir: &Path,
    out_dir: &Path,
    config: Option<&crate::ConfigManager>,
    recovery: &RecoveryCapture,
    verifier: &dyn RecoveryVerifier,
) -> KataResult<VerifiedRecoveryArtifact> {
    if out_dir.join(MANIFEST_NAME).symlink_metadata().is_ok() {
        return Err(KataError::Storage(
            "recovery capture requires an unpublished artifact directory".into(),
        ));
    }
    let captured = backup_data_dir_with_recovery(
        data_dir,
        out_dir,
        config,
        TreeBounds::PRODUCTION,
        true,
        || {},
        |_| {},
        Some((recovery, verifier)),
    )?;
    Ok(VerifiedRecoveryArtifact::from_verified(captured.manifest))
}

#[allow(clippy::too_many_arguments)]
fn backup_data_dir_with_recovery(
    data_dir: &Path,
    out_dir: &Path,
    config: Option<&crate::ConfigManager>,
    tree_bounds: TreeBounds,
    include_trees: bool,
    after_discovery: impl FnOnce(),
    mut after_copy: impl FnMut(&str),
    recovery: Option<(&RecoveryCapture, &dyn RecoveryVerifier)>,
) -> KataResult<CaptureOutcome> {
    // Capture one physical source before discovery. Without this binding, a
    // symlink in an ancestor component can be retargeted between discovery and
    // the per-database opens, producing a manifest from A with bytes from B.
    let data_dir = data_dir.canonicalize().map_err(|error| {
        KataError::Storage(format!(
            "backup: resolve source data directory {} failed: {error}",
            data_dir.display()
        ))
    })?;
    let mut databases = discover_databases(&data_dir)?;
    databases.sort();
    validate_database_names(&databases)?;
    // The SECOND discovery pass, driven by the durable-asset map rather than by
    // a filename rule. See the "tree capture and restore" section for why
    // widening `discover_databases` was the wrong fix.
    let tree_sources = if include_trees {
        discover_captured_trees(&data_dir)?
    } else {
        Vec::new()
    };
    let config_snapshot = config
        .map(|config| validated_config_snapshot(config, &data_dir))
        .transpose()?;
    after_discovery();

    let stores_dir = out_dir.join(STORES_SUBDIR);
    create_real_directory(
        &stores_dir,
        "backup",
        "an artifact's own store directory may not be a link to somewhere else, or the databases \
         it claims live outside the directory an operator archives and restores from",
    )?;

    // The token's instants are `capture_base_ms + monotonic elapsed`, NOT
    // repeated wall-clock reads. A wall clock can step backwards mid-capture
    // (NTP, an operator setting the date), and a backwards step would make the
    // token report an instant inversion that the capture did not commit — a
    // refusal caused by the clock rather than by the copy. The base is read once
    // so the recorded instants are still comparable to `created_at_ms`.
    let capture_base_ms = i64::try_from(now_ms()).unwrap_or(i64::MAX);
    let capture_started = std::time::Instant::now();
    let mut consistency_entries = Vec::with_capacity(databases.len() + tree_sources.len());
    let mut assets = Vec::with_capacity(databases.len() + 1);
    let mut any_durable = false;

    // TREES FIRST, and that is the ordering rule rather than a convenience.
    // Every tree row ranks `SnapshotRank::ReferencedContent` (1) and every
    // captured database ranks `Derived` (2) or higher, so `ConsistencyToken`
    // requires it: an asset must be captured before anything that can reference
    // it. Concretely, `cas.db`'s `cas_objects` rows and `operational.db`'s
    // `cas_roots` both point AT these bytes, and an artifact holding a root
    // whose object is absent is the state `verify_authoritative_roots_resolve`
    // refuses at boot.
    let mut trees = Vec::with_capacity(tree_sources.len());
    let mut tree_roots = Vec::with_capacity(tree_sources.len());
    let mut omitted: Vec<OmittedAsset> = Vec::new();
    if !tree_sources.is_empty() {
        let trees_dir = out_dir.join(TREES_SUBDIR);
        create_real_directory(
            &trees_dir,
            "backup",
            "an artifact's own tree directory may not be a link to somewhere else; see \
             `DirectoryState` for the artifact this produced",
        )?;
        for (asset, source_root) in &tree_sources {
            let name = asset.location.name();
            let tier = durability_tier(asset.authority);
            if tier == DurabilityTier::Excluded {
                // Unreachable at HEAD — both `CaptureRule::Tree` rows are
                // `Authoritative`. Refusing beats skipping for the reason the
                // database arm below states: a skip drops the asset with nothing
                // anywhere saying one was dropped.
                return Err(KataError::Storage(format!(
                    "backup: tree {name} is classified Transient by the durable-asset map and \
                     has no capture disposition"
                )));
            }
            match capture_tree(source_root, &trees_dir, asset, tier, tree_bounds)? {
                TreeCapture::Captured(tree) => {
                    any_durable |= tier == DurabilityTier::Durable;
                    trees.push(tree);
                    tree_roots.push(name.to_string());
                    consistency_entries.push(ConsistencyEntry {
                        asset: name.to_string(),
                        rank: asset.snapshot_rank,
                        instant_ms: capture_base_ms.saturating_add(
                            i64::try_from(capture_started.elapsed().as_millis())
                                .unwrap_or(i64::MAX),
                        ),
                    });
                }
                // DEGRADED, not failed. No claim, no record, and no consistency
                // entry — the token orders assets the artifact HOLDS, and an
                // entry for one it does not would make the capture order a
                // fiction. `manifest_completeness` reports the asset missing
                // from the absence of the claim, so both operator reports name
                // it without this path writing a second channel. See
                // `TreeCapture` for the rule and the counter-case.
                //
                // The REASON is returned to the caller. The `tracing::warn!`
                // below is not the operator channel: on `kata backup` — the
                // only path that can produce an omission — it goes to the no-op
                // global dispatcher because the verb installs no subscriber. It
                // stays because it is correct wherever a subscriber exists. See
                // `CaptureOutcome`.
                TreeCapture::Omitted { reason } => {
                    tracing::warn!(
                        asset = name,
                        reason = %reason,
                        "backup: omitting an authoritative tree from this artifact; the \
                         completeness report names it as missing and a restore of this artifact \
                         will not resolve its references"
                    );
                    omitted.push(OmittedAsset {
                        name: name.to_string(),
                        reason,
                    });
                }
            }
        }
        // `any_durable` is false when every tree was OMITTED, so a degraded
        // capture fsyncs each member's bytes, unlinks them again in
        // `TreeCapture::omitted_after_writing`, and never fsyncs the directory
        // whose entries it unlinked — while the manifest that claims no tree IS
        // published durably. That asymmetry is deliberate. The reasoning, because a durability
        // decision with no failing case has to carry one:
        //
        // * The claim is the manifest, and it is published durably, last, and
        //   names no tree. No post-crash state of `trees/` can turn into a
        //   claim, so the property this whole path exists for — an artifact
        //   never claims a tree it does not carry — does not depend on this
        //   fsync in either direction.
        // * The only state the missing fsync can produce is a surviving
        //   `trees/<name>/` residue beside a manifest claiming no tree. That is
        //   the SAME state a failed `remove_dir_all` produces with no crash at
        //   all, which the module admits on purpose (the result is discarded)
        //   and which `a_removal_the_filesystem_refuses_still_leaves_an_artifact_claiming_no_tree`
        //   measures end to end: the artifact stays honest and a restore of it
        //   does not place the residue.
        // * Nothing reads it. On the restore side `TREES_SUBDIR` is only ever
        //   joined with a tree name the MANIFEST supplies, and only
        //   `validate_stores_directory` enumerates a directory — `stores/`. An
        //   unclaimed `trees/` entry is unreachable, not merely unclaimed.
        //
        // So the fsync would buy "an artifact readable at all carries no
        // residue" — except when the removal failed, which is admitted. A
        // conditional property no reader may rely on is not a property, and
        // adding a durability operation that establishes none, in a module where
        // every one of them establishes one, invites the next reader to conclude
        // the removal is ordered against the manifest publish. It is not.
        //
        // What would flip this: an artifact-level invariant that `trees/` holds
        // ONLY what the manifest claims (say, a restore that enumerates it and
        // refuses a stranger). Then the fsync goes in AND the `remove_dir_all`
        // failure becomes fatal — they buy the property together or not at all,
        // because the failed removal reaches the identical state without a
        // crash.
        //
        // A verifier ran 60 SIGKILLs across this window and produced no
        // violation, which is consistent with the above and proves nothing on
        // its own; the argument is what decides it.
        if any_durable {
            fsync_dir(&trees_dir)?;
        }
    }
    tree_roots.sort();

    for name in backup_copy_order(&databases) {
        let tier = tier_of_database(name);
        if tier == DurabilityTier::Excluded {
            // Unreachable, and measured to be so by
            // `no_rebuildable_or_transient_asset_is_reachable_by_database_discovery`
            // in `crates/core/tests/backup_durability_tests.rs`. Refusing
            // beats skipping: a skip would drop the name out of `databases`
            // with nothing anywhere saying an asset was dropped, and this arm
            // can only be reached by a future map edit that gives a Transient
            // row a `*.db` name.
            //
            // TRANSIENT-only: `artifact_carries_database` removes `Rebuildable` names at discovery
            // and leaves `Transient` ones to arrive here, deliberately. The two are not one case. A
            // rebuildable database not being carried is a disposition the map licenses and states a
            // rebuild for; a Transient database reaching a capture at all means the map grew a
            // `*.db` row for something *"a restore that carries one is carrying a lie about"*, and
            // that is a programming error whose right answer is a loud stop rather than a quiet
            // omission.
            return Err(KataError::Storage(format!(
                "backup: discovered database {name} is classified Transient by the durable-asset \
                 map, and a restore that carries one is carrying a lie about a process that is \
                 not running; it has no capture disposition"
            )));
        }
        any_durable |= tier == DurabilityTier::Durable;
        let src = data_dir.join(name);
        assets.push(capture_database(&src, &stores_dir, name, tier)?);
        // Recorded AFTER the copy completes: the snapshot instant a restore has
        // to reason about is the point the bytes stopped changing, not the point
        // the copy was requested.
        if let Some(rank) = snapshot_rank_of(name) {
            consistency_entries.push(ConsistencyEntry {
                asset: name.to_string(),
                rank,
                instant_ms: capture_base_ms.saturating_add(
                    i64::try_from(capture_started.elapsed().as_millis()).unwrap_or(i64::MAX),
                ),
            });
        }
        after_copy(name);
    }
    // ONE directory fsync for the whole `stores/` tree rather than one per
    // asset.
    //
    // Safe because nothing outside this function may observe `stores/` until the
    // manifest is published, and the manifest is published strictly after this
    // point. The renames are ordered against each other by the loop; they need
    // only be durable before the CLAIM that they happened. Skipped entirely when
    // no asset earned the durable tier, so a best-effort-only artifact still
    // pays no fsync at all.
    if any_durable {
        fsync_dir(&stores_dir)?;
    }
    let consistency = ConsistencyToken::new(consistency_entries);
    // The capture checks its OWN order before it publishes a manifest an
    // operator will trust. This can only fire if `backup_copy_order` and the
    // ranks it sorts by disagree — i.e. if a future edit reintroduces a
    // hand-maintained order — and refusing beats writing an artifact whose parts
    // were taken in an order a restore cannot reconstruct.
    consistency.verify()?;

    let config_included = if let Some(config_snapshot) = config_snapshot {
        // ASKED of the map, never asserted about it; see `bundled_config_tier`
        // for why a literal with a comment saying the map agrees is a defect.
        let tier = bundled_config_tier();
        let bytes = config_snapshot.as_bytes();
        durable_publish(
            out_dir,
            CONFIG_COPY_NAME,
            bytes,
            "validated config snapshot",
        )?;
        assets.push(CapturedAsset {
            name: CONFIG_COPY_NAME.to_string(),
            tier,
            digest: (tier == DurabilityTier::Durable)
                .then(|| hex_digest(blake3::hash(bytes).as_bytes())),
            byte_len: bytes.len() as u64,
        });
        true
    } else {
        false
    };

    let mut manifest = BackupManifest {
        version: MANIFEST_VERSION,
        created_at_ms: now_ms(),
        databases,
        config_included,
        artifact_id: Some(Ulid::new()),
        assets,
        capture_order: Some(consistency.clone()),
        // Written explicitly rather than by `..Default::default()` so adding a
        // field to the manifest cannot pick up a silent default at the one site
        // that constructs a real artifact.
        tree_roots,
        trees,
        producer: producer_identity()?,
        recovery_assets: None,
        source_directory_id: None,
    };
    if let Some((recovery, verifier)) = recovery {
        super::recovery_assets::finish_capture(out_dir, &mut manifest, recovery, verifier)?;
    }
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)
        .map_err(|e| KataError::Serialization(format!("backup: encode manifest: {e}")))?;
    // LAST, and durably: every copy above is durable and digested before the
    // manifest exists, so an interrupted capture leaves an artifact that is UNCLAIMABLE
    // rather than one that advertises copies it does not have. The reverse order
    // — or a bare `std::fs::write` with no ordering and no fsync — could publish
    // a manifest whose copies a power loss had not reached.
    durable_publish(out_dir, MANIFEST_NAME, &manifest_bytes, "manifest")?;

    Ok(CaptureOutcome {
        manifest,
        consistency,
        omitted,
    })
}

/// Capture ONE database into the artifact at its tier.
///
/// Both tiers `VACUUM INTO` a `.capture-tmp` beside the destination and publish
/// by rename. The rename is retained for `BestEffort` because it costs nothing
/// measurable next to the copy itself and removes a whole failure mode (an
/// interrupted capture overwriting a good previous copy of the same artifact
/// with a half-written one — `backup_data_dir` is documented idempotent to the
/// same `out_dir`, so that is a reachable state, not a hypothetical).
///
/// What the DURABLE tier adds, and what `BestEffort` therefore does not pay:
/// `PRAGMA quick_check` on the copy, a blake3 digest of its bytes, and
/// `sync_all` on the copy before it is renamed.
pub(super) fn capture_database(
    src: &Path,
    stores_dir: &Path,
    name: &str,
    tier: DurabilityTier,
) -> KataResult<CapturedAsset> {
    let dst = stores_dir.join(name);
    let tmp = suffixed_path(&dst, CAPTURE_TMP_SUFFIX);
    // `VACUUM INTO` refuses an existing destination, and a `.capture-tmp` here is
    // residue of an interrupted earlier capture to this same artifact. Clearing
    // it is `vacuum_into`'s job — through `claim_owned_path`, which refuses an
    // obstruction instead of writing through it. An `if tmp.exists()` guard here
    // would RESOLVE the path and answer `false` for a dangling symlink, skipping
    // the removal at exactly the input that needs it. See `create_owned_file`
    // for the enumeration.
    vacuum_into(src, &tmp).inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })?;

    let record = (|| -> KataResult<CapturedAsset> {
        // `stores` is this module's OWN component and `<out_dir>` above it is
        // the operator's, which is the split `ProvenDir::open` binds. The
        // `std::fs::metadata(&tmp)` this replaces resolved the whole path and
        // followed a link at the final component, and the `digest_file` below
        // it opened that path a SECOND time — see `ProvenDir::open_source_file`
        // for the window a proven descriptor does not have.
        let stores_root = ProvenDir::open(
            stores_dir,
            "backup",
            "an artifact's own stores directory may not be a link to somewhere else",
        )?;
        let tmp_name = suffixed_name(OsStr::new(name), CAPTURE_TMP_SUFFIX);
        let (tmp_file, byte_len) = stores_root.open_source_file(
            &tmp_name,
            MAX_DATABASE_BYTES,
            "backup",
            "capture temporary",
        )?;
        let digest = match tier {
            DurabilityTier::Durable => {
                // Refuse at CAPTURE. An artifact that records a digest of bytes that were
                // already corrupt is an artifact whose verify will pass forever.
                validate_sqlite(&tmp).map_err(|e| {
                    KataError::Storage(format!(
                        "backup: captured copy {name} failed its integrity check at capture: {e}"
                    ))
                })?;
                // The HANDLE this function already holds, digested and then
                // `fsync`ed — so the bytes recorded, the bytes made durable and
                // the bytes whose length was measured are one inode, reached
                // once.
                let digest = hex_digest(&digest_reader(&tmp_file, &tmp)?);
                tmp_file.sync_all().map_err(|e| {
                    KataError::Storage(format!("backup: fsync {} failed: {e}", tmp.display()))
                })?;
                Some(digest)
            }
            // No digest is taken, so none is recorded. See `CapturedAsset::digest`.
            DurabilityTier::BestEffort => None,
            DurabilityTier::Excluded => unreachable!("excluded assets are refused before capture"),
        };
        Ok(CapturedAsset {
            name: name.to_string(),
            tier,
            digest,
            byte_len,
        })
    })()
    .inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })?;

    std::fs::rename(&tmp, &dst).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        KataError::Storage(format!(
            "backup: publish captured copy {} -> {} failed: {e}",
            tmp.display(),
            dst.display()
        ))
    })?;
    Ok(record)
}

/// Integration-test seam for the tree BOUNDS.
///
/// # It takes all three because the byte bounds are the ones that matter
///
/// [`MAX_TREE_ENTRIES`] = 65,536 is decided BEFORE the destination root exists,
/// so an entry-bound omission writes nothing and removes nothing.
/// [`MAX_TREE_FILE_BYTES`] (1 TiB) and [`MAX_TREE_TOTAL_BYTES`] (4 TiB) are
/// discovered mid-copy and are the only way to reach
/// [`TreeCapture::omitted_after_writing`] — the removal path — whose artifact-
/// level consequences (`trees/` left with no partial member, no tree claim, the
/// databases still captured) are claims about `backup_data_dir`'s OUTPUT and
/// belong in `crates/core/tests/backup_durability_tests.rs`, which calls this.
///
/// The alternative for the byte bounds is a fixture holding a terabyte, which is
/// how a claim about a degradation path stays a claim.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn backup_data_dir_with_tree_bounds(
    data_dir: &Path,
    out_dir: &Path,
    max_entries: usize,
    max_file_bytes: u64,
    max_total_bytes: u64,
) -> KataResult<CaptureOutcome> {
    backup_data_dir_with_hooks(
        data_dir,
        out_dir,
        None,
        TreeBounds {
            entries: max_entries,
            file_bytes: max_file_bytes,
            total_bytes: max_total_bytes,
        },
        || {},
        |_name| {},
    )
}
