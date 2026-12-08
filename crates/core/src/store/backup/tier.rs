//! Durability tiers: what each captured asset is promised, and the tier a restore
//! enforces from the durable-asset map rather than from the manifest.

use kata_types::{KataError, KataResult};
use serde::{Deserialize, Serialize};

use crate::durable_assets::{AssetAuthority, classify_data_dir_entry};

use super::CONFIG_COPY_NAME;
use super::manifest::{BUNDLED_CONFIG_ASSET_NAME, BackupManifest, CapturedAsset, CapturedTree};
use super::tree_capture::restorable_tree_asset;

#[cfg(doc)]
use super::{
    capture::backup_copy_order,
    databases::{artifact_carries_database, discover_databases, validate_database_names},
    manifest::{read_manifest, validate_asset_records, verify_captured_digest},
    restore_journal::RestoreJournal,
    tree_restore::validate_tree_records,
};

/// The durability treatment a capture and a restore give ONE asset.
///
/// # Authority determines the SHAPE of the guarantee
///
/// The tier is derived from the durable-asset map's
/// [`AssetAuthority`] and from nothing else — not from the filename, not from
/// the file's size, and not from whether it happens to be SQLite. See
/// [`durability_tier`] for the per-variant argument.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DurabilityTier {
    /// The full treatment: `PRAGMA quick_check` and a blake3 content digest at
    /// capture, `sync_all` on the copy, publication by atomic rename with a
    /// directory `fsync`, digest re-verification at restore, atomic activation
    /// at the target, and a [`RestoreJournal`] entry.
    Durable,
    /// Best-effort capture: the bytes are copied and published by rename, and
    /// NOTHING else. No digest is taken, so none is recorded and none is
    /// checked; the copy is not `fsync`ed; activation is a plain overwrite and
    /// earns no journal entry.
    BestEffort,
    /// Not captured at all. Distinct from [`Self::BestEffort`], which still puts
    /// the bytes in the artifact and still writes them to a restored target.
    Excluded,
}

impl DurabilityTier {
    /// How much this tier buys, as a total order — `Excluded` < `BestEffort` <
    /// `Durable`.
    ///
    /// Written out rather than `#[derive(Ord)]`. A derived ordering would follow
    /// DECLARATION order, which is `Durable` < `BestEffort` < `Excluded` — the
    /// exact reverse — so a derive would make [`Self::at_least`] silently accept
    /// every downgrade it exists to refuse, with no diff to look at.
    pub(super) const fn strength(self) -> u8 {
        match self {
            Self::Excluded => 0,
            Self::BestEffort => 1,
            Self::Durable => 2,
        }
    }

    /// This tier, or `floor` when this tier is weaker.
    #[must_use]
    pub(super) fn at_least(self, floor: Self) -> Self {
        if self.strength() >= floor.strength() {
            self
        } else {
            floor
        }
    }
}

/// The [`DurabilityTier`] an asset's authority class earns.
///
/// Each arm is argued from the map's own semantics for that variant, quoted
/// from [`AssetAuthority`], rather than by analogy with a neighbouring arm.
///
/// * [`AssetAuthority::Authoritative`] — *"Losing it loses the only copy of
///   something committed."* There is no cheaper correct answer: the artifact is
///   the only remaining copy by hypothesis, so an unverifiable one is not a
///   backup. **`Durable`.**
/// * [`AssetAuthority::Rebuildable`] — *"Reconstructible from an authoritative
///   asset named in `from`. Losing it costs work, never correctness."* The
///   `from` field means the repair procedure for a failed capture is already
///   written down IN THE MAP. Buying a durability proof for something whose
///   recovery instructions are a constant in the source is a uniform cost with
///   no correctness return. **`BestEffort`.**
///
///   That argument is about what a capture should PAY for a rebuildable asset;
///   it does not license CARRYING a rebuildable database. `BestEffort` models
///   LOSS — which rebuildability answers — and not ALTERATION, which it does
///   not: nothing rebuilds a database that is present and wrong. So a
///   rebuildable `*.db` is not carried at all; [`artifact_carries_database`] holds the
///   full argument and [`discover_databases`] is the enforcement point. This arm
///   is still what the TREE pass would read for a rebuildable tree row, and
///   still what `every_authority_class_has_a_stated_and_distinct_tier` measures
///   over the whole enum.
///
///   **NO DATABASE REACHES THE CHEAP TIER.** [`artifact_carries_database`] refuses every
///   `Rebuildable` name at discovery, and [`AssetAuthority`] has no other class that earns
///   it. So [`DurabilityTier::BestEffort`] is unreachable for every database in every
///   artifact this binary writes or reads, and `no_database_can_earn_the_cheap_tier`
///   measures that rather than asserts it. A reader must not take this arm's existence as
///   evidence that any shipped artifact contains a cheap-tier asset.
/// * [`AssetAuthority::Transient`] — *"Never recovery authority; a restore that
///   carries one is carrying a lie about a process that is not running."*
///   `BestEffort` would still put it in the artifact and still write it to the
///   target, which MATERIALIZES that lie for a fraction of the cost rather than
///   avoiding it. Transient is not a cheaper tier of capture; it is the absence
///   of capture. **`Excluded`.**
///
/// An asset the map does not classify at all gets **`Durable`**, and that is
/// decided in [`tier_of_database`] rather than here — see it for why ignorance
/// argues for the expensive tier.
#[must_use]
pub fn durability_tier(authority: AssetAuthority) -> DurabilityTier {
    match authority {
        AssetAuthority::Authoritative => DurabilityTier::Durable,
        AssetAuthority::Rebuildable { .. } => DurabilityTier::BestEffort,
        AssetAuthority::Transient => DurabilityTier::Excluded,
    }
}

/// The [`DurabilityTier`] for a discovered top-level database name.
///
/// # An unclassified database is `Durable`
///
/// [`backup_copy_order`] already sorts a map-unknown database FIRST, on the
/// stated ground that *"the map cannot say what references it"*. The same
/// ignorance argues for the expensive tier here, and in the same direction: the
/// cheap tier is licensed by a KNOWN property (rebuildable from a named source,
/// or read by nothing), and an unregistered name has neither. Defaulting to
/// `BestEffort` would make "nobody registered this" the cheapest class in the
/// system, which is exactly backwards.
pub(super) fn tier_of_database(name: &str) -> DurabilityTier {
    classify_data_dir_entry(name).map_or(DurabilityTier::Durable, |asset| {
        durability_tier(asset.authority)
    })
}

/// The [`DurabilityTier`] the node config an artifact bundles at
/// [`CONFIG_COPY_NAME`] earns.
///
/// # The map is asked, not restated
///
/// A hand-written `tier: DurabilityTier::Durable` here would be a SECOND
/// classification beside the map: two places to change, and only one of them
/// would fail a test. The row is keyed on the config FLAG rather than on a filename
/// ([`BUNDLED_CONFIG_ASSET_NAME`]), which is why this cannot go through
/// [`classify_data_dir_entry`] — that resolves `<data_dir>` entries and the node
/// config is not one.
///
/// The `None` arm takes `Durable` for exactly the reason
/// [`tier_of_database`] does: the cheap tier is licensed by a KNOWN property,
/// and a name the map does not carry has none.
pub(super) fn bundled_config_tier() -> DurabilityTier {
    crate::durable_assets::DURABLE_ASSETS
        .iter()
        .find(|asset| asset.location.name() == BUNDLED_CONFIG_ASSET_NAME)
        .map_or(DurabilityTier::Durable, |asset| {
            durability_tier(asset.authority)
        })
}

/// The tier the durable-asset map DERIVES for one asset an artifact carries,
/// which is the tier a restore enforces regardless of what the manifest claims.
///
/// [`validate_database_names`] refuses any database name without a `.db`
/// extension, so the [`CONFIG_COPY_NAME`] arm can never be shadowed by one.
pub(super) fn derived_tier(name: &str) -> DurabilityTier {
    if name == CONFIG_COPY_NAME {
        bundled_config_tier()
    } else {
        tier_of_database(name)
    }
}

/// The [`DurabilityTier`] the durable-asset map derives for a captured TREE.
///
/// Separate from [`derived_tier`] and deliberately NOT routed through
/// [`classify_data_dir_entry`]: that classifier resolves whatever `<data_dir>`
/// entry a name looks like, so it would happily answer for a tree row and also
/// for a row that is not a tree at all. A tree's tier may only be derived from a
/// row this binary is willing to RESTORE as a tree, which is what
/// [`restorable_tree_asset`] decides.
///
/// The unresolvable arm takes `Durable` for the reason [`tier_of_database`]'s
/// does — the cheap tier is licensed by a KNOWN property — though it is
/// unreachable in practice, because [`validate_tree_records`] refuses an
/// unresolvable tree name before any tier is asked for.
fn derived_tree_tier(name: &str) -> DurabilityTier {
    restorable_tree_asset(name).map_or(DurabilityTier::Durable, |asset| {
        durability_tier(asset.authority)
    })
}

/// Refuse a record whose claimed tier is WEAKER than the one the durable-asset
/// map derives for that asset.
///
/// Equal is fine and STRONGER is fine — see [`restore_tier`] for why the map is
/// a floor rather than an equality. Only the downgrade direction is an attack,
/// because only the downgrade direction removes a check.
pub(super) fn refuse_weakened_tier(record: &CapturedAsset) -> KataResult<()> {
    let derived = derived_tier(&record.name);
    if record.tier.strength() < derived.strength() {
        return Err(KataError::Storage(format!(
            "restore: manifest claims asset {:?} was captured at tier {:?}, and the durable-asset \
             map derives {derived:?} for it from its `AssetAuthority`; a manifest-supplied tier is \
             not authority for the tier a restore enforces, and accepting the weaker claim would \
             drop the integrity check the stronger one requires",
            record.name, record.tier
        )));
    }
    Ok(())
}

/// The manifest's durability record for `name`, if it has one.
pub(super) fn asset_record<'a>(
    manifest: &'a BackupManifest,
    name: &str,
) -> Option<&'a CapturedAsset> {
    manifest.assets.iter().find(|asset| asset.name == name)
}

/// The tier `name` will be RESTORED at.
///
/// # A manifest-supplied tier is an ATTACKER-supplied tier
///
/// Returning `asset.tier` — the manifest's own claim — would make the tier the
/// artifact's rather than the map's at restore time. The manifest is
/// unauthenticated JSON, so hand-editing one authoritative record to
/// `"tier": "best_effort", "digest": null` would satisfy the per-asset coverage
/// rule, satisfy the *"a `Durable` record must carry a digest"* rule vacuously,
/// leave [`verify_captured_digest`] with nothing to compare against, and restore
/// tampered bytes in silence — a one-field edit around the whole integrity
/// contract.
///
/// The tier is derivable from the durable-asset map at restore time
/// ([`derived_tier`]), so it is DERIVED and never read as authority. A weaker
/// claim than the derivation is refused outright, by name, in
/// [`validate_asset_records`] — inside [`read_manifest`], so it fails before any
/// lease, any staging, and any target mutation. A STRONGER claim is honoured
/// rather than clamped down: the map is a FLOOR, and an artifact that paid for
/// more integrity than its row requires must not have that evidence discarded.
///
/// # An asset with no record falls to `BestEffort`
///
/// With no record there is nothing to compare and the floor cannot be applied
/// without inventing a claim. `BestEffort` is the honest reading: without a
/// digest there is nothing to verify, and the atomic activation a `Durable`
/// restore performs would advertise a crash-safety property over bytes whose
/// integrity is unknown. [`validate_asset_records`] refuses a manifest that
/// lists a database or bundles a config without a record, so a manifest that
/// passed [`read_manifest`] does not reach this arm for either.
pub(super) fn restore_tier(manifest: &BackupManifest, name: &str) -> DurabilityTier {
    asset_record(manifest, name).map_or(DurabilityTier::BestEffort, |asset| {
        asset.tier.at_least(derived_tier(name))
    })
}

/// The tier `tree` will be RESTORED at — derived from the map, floored, never
/// read as authority. See [`restore_tier`] for the full argument.
pub(super) fn restore_tree_tier(tree: &CapturedTree) -> DurabilityTier {
    tree.tier.at_least(derived_tree_tier(&tree.name))
}
