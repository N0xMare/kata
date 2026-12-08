//! Restoring captured trees: validating the manifest's tree records, verifying the
//! artifact's members, and activating them member by member.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use kata_types::{KataError, KataResult};

use crate::durable_assets::{AssetRoot, DURABLE_ASSETS};

use super::files::{digest_reader, hex_digest};
use super::limits::{MAX_TREE_COUNT, MAX_TREE_ENTRIES, MAX_TREE_FILE_BYTES, MAX_TREE_TOTAL_BYTES};
use super::manifest::{BackupManifest, CapturedTree};
use super::proven_dir::{
    DirectoryBudget, ParentWalk, ProvenDir, member_parent, open_member_parents, suffixed_name,
};
use super::tier::{DurabilityTier, durability_tier};
use super::tree_capture::{
    copy_hashing, restorable_tree_asset, tree_entry_digest, tree_entry_relative_path,
    tree_member_addressing, verify_member_address, verify_member_path_shape,
};
use super::{RESTORE_TMP_SUFFIX, TREES_SUBDIR};

#[cfg(doc)]
use super::{
    files::activate_staged_file,
    manifest::manifest_completeness,
    restore::{preflight_restore_artifact, restore_data_dir},
    restore_journal::RestoreJournal,
    tier::refuse_weakened_tier,
};

/// Check every [`CapturedTree`] record for internal coherence and for a claim
/// this binary can honour.
///
/// It refuses a tree claim this binary cannot place — not every tree claim: a
/// `vcs.jj_repo` record is unrestorable here, a `cas` record is not, and
/// [`restorable_tree_asset`] is where that judgement lives.
///
/// Every other rule here is about a HAND-EDITED manifest; a capture cannot
/// produce any of these states:
///
/// * **claim and evidence must agree.** [`BackupManifest::tree_roots`] is what
///   [`manifest_completeness`] reports as captured and
///   [`BackupManifest::trees`] is what a restore acts on. A name in one and not
///   the other either tells an operator an asset is covered when nothing will
///   restore it, or restores an asset the completeness report says is missing.
/// * **the root is DERIVED, never read.** `cas` under `<data_dir>` and
///   `vcs.jj_repo` under an operator-named path are the case
///   [`CapturedTree::root`] exists for, and a manifest-supplied root would let
///   an edit redirect a restore's writes by one field.
/// * **the tier may not be weakened**, exactly as [`refuse_weakened_tier`] says
///   for a file asset, and for the same reason: the weaker claim is the one that
///   removes a check.
/// * **the index must match [`CapturedTree::entry_digest`]**. This is the
///   property that makes the per-member digests worth having.
///
/// # Errors
///
/// [`KataError::Storage`] naming the tree and the rule it broke.
pub(super) fn validate_tree_records(manifest: &BackupManifest) -> KataResult<()> {
    if manifest.trees.len() > MAX_TREE_COUNT || manifest.tree_roots.len() > MAX_TREE_COUNT {
        return Err(KataError::Storage(format!(
            "restore: manifest claims more than {MAX_TREE_COUNT} trees; the durable-asset map \
             carries {MAX_TREE_COUNT} `CaptureRule::Tree` rows in total"
        )));
    }
    let claimed: BTreeSet<&str> = manifest.tree_roots.iter().map(String::as_str).collect();
    if claimed.len() != manifest.tree_roots.len() {
        return Err(KataError::Storage(
            "restore: manifest lists a tree root twice".to_string(),
        ));
    }
    let recorded: BTreeSet<&str> = manifest
        .trees
        .iter()
        .map(|tree| tree.name.as_str())
        .collect();
    if recorded.len() != manifest.trees.len() {
        return Err(KataError::Storage(
            "restore: manifest records a tree twice".to_string(),
        ));
    }
    // The FIRST disagreement, named. Reporting one is enough to refuse and is
    // what an operator can act on; the set is bounded by `MAX_TREE_COUNT`
    // anyway, so there is no case where a list would say more.
    if let Some(name) = claimed.symmetric_difference(&recorded).next() {
        return Err(KataError::Storage(format!(
            "restore: manifest tree claim and tree evidence disagree about {name:?}; \
             `tree_roots` is what the completeness report counts as captured and `trees` is what \
             a restore acts on, so a name in one and not the other is either a covered asset \
             nothing restores or a restored asset the report calls missing"
        )));
    }

    for tree in &manifest.trees {
        let Some(asset) = restorable_tree_asset(&tree.name) else {
            let known = DURABLE_ASSETS
                .iter()
                .any(|asset| asset.location.name() == tree.name);
            return Err(KataError::Storage(format!(
                "restore: manifest claims tree asset {:?}, which this binary cannot restore ({}). \
                 Restoring the rest would report success while omitting the asset entirely",
                tree.name,
                if known {
                    "the durable-asset map rows it under a durable root no capture or restore \
                     mechanism in this binary resolves"
                } else {
                    "the durable-asset map carries no `CaptureRule::Tree` row for that name"
                }
            )));
        };
        if tree.root != asset.location.root() {
            return Err(KataError::Storage(format!(
                "restore: manifest records tree {:?} under root {:?}, and the durable-asset map \
                 derives {:?} for it; a manifest-supplied root is not authority for where a \
                 restore writes",
                tree.name,
                tree.root,
                asset.location.root()
            )));
        }
        let derived = durability_tier(asset.authority);
        if tree.tier.strength() < derived.strength() {
            return Err(KataError::Storage(format!(
                "restore: manifest claims tree {:?} was captured at tier {:?}, and the \
                 durable-asset map derives {derived:?} for it from its `AssetAuthority`; \
                 accepting the weaker claim would drop the per-member integrity check the \
                 stronger one requires",
                tree.name, tree.tier
            )));
        }
        if tree.tier == DurabilityTier::Excluded {
            return Err(KataError::Storage(format!(
                "restore: manifest records tree {:?} as excluded, and an excluded asset is not \
                 captured at all",
                tree.name
            )));
        }
        if tree.entries.len() > MAX_TREE_ENTRIES {
            return Err(KataError::Storage(format!(
                "restore: manifest tree {:?} lists {} entries, over the bounded maximum \
                 {MAX_TREE_ENTRIES}",
                tree.name,
                tree.entries.len()
            )));
        }
        if tree.entry_count != tree.entries.len() as u64 {
            return Err(KataError::Storage(format!(
                "restore: manifest tree {:?} claims {} entries and lists {}",
                tree.name,
                tree.entry_count,
                tree.entries.len()
            )));
        }
        let durable = tree.tier == DurabilityTier::Durable;
        let mut total_byte_len = 0_u64;
        let mut previous: Option<&str> = None;
        for entry in &tree.entries {
            tree_entry_relative_path(&tree.name, &entry.path)?;
            if let Some(previous) = previous
                && previous >= entry.path.as_str()
            {
                return Err(KataError::Storage(format!(
                    "restore: manifest tree {:?} lists {:?} after {previous:?}; entries must be \
                     strictly ascending by path, which is what makes the entry digest \
                     reproducible and what stops a duplicate path being activated twice",
                    tree.name, entry.path
                )));
            }
            previous = Some(entry.path.as_str());
            if entry.byte_len > MAX_TREE_FILE_BYTES {
                return Err(KataError::Storage(format!(
                    "restore: manifest tree {:?} entry {:?} claims {} bytes, over the bounded \
                     maximum {MAX_TREE_FILE_BYTES}",
                    tree.name, entry.path, entry.byte_len
                )));
            }
            total_byte_len = total_byte_len.checked_add(entry.byte_len).ok_or_else(|| {
                KataError::Storage(format!(
                    "restore: manifest tree {:?} total size overflowed",
                    tree.name
                ))
            })?;
            if total_byte_len > MAX_TREE_TOTAL_BYTES {
                return Err(KataError::Storage(format!(
                    "restore: manifest tree {:?} totals more than the bounded maximum \
                     {MAX_TREE_TOTAL_BYTES}",
                    tree.name
                )));
            }
            match &entry.digest {
                Some(digest)
                    if digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit()) => {}
                Some(_) => {
                    return Err(KataError::Storage(format!(
                        "restore: manifest tree {:?} digest for entry {:?} is not 64 lowercase \
                         hex characters",
                        tree.name, entry.path
                    )));
                }
                None if durable => {
                    return Err(KataError::Storage(format!(
                        "restore: manifest claims tree {:?} was captured durably and records no \
                         digest for entry {:?}; integrity for a tree is per-member or it is \
                         nothing",
                        tree.name, entry.path
                    )));
                }
                None => {}
            }
        }
        if total_byte_len != tree.total_byte_len {
            return Err(KataError::Storage(format!(
                "restore: manifest tree {:?} claims {} total bytes and its entries sum to \
                 {total_byte_len}",
                tree.name, tree.total_byte_len
            )));
        }
        match &tree.entry_digest {
            Some(expected) => {
                let actual = tree_entry_digest(&tree.entries);
                if &actual != expected {
                    return Err(KataError::Storage(format!(
                        "restore: manifest tree {:?} entry list digests to {actual} and the \
                         manifest records {expected}; the entry list has been edited since \
                         capture, and per-member digests over an unauthenticated index prove \
                         nothing about the members that index no longer names",
                        tree.name
                    )));
                }
            }
            None if durable => {
                return Err(KataError::Storage(format!(
                    "restore: manifest claims tree {:?} was captured durably and records no \
                     entry-list digest; the index would then be editable without evidence",
                    tree.name
                )));
            }
            None => {}
        }
    }
    Ok(())
}

/// Verify every captured tree member IN THE ARTIFACT, without writing anything.
///
/// Runs before any target mutation, on both restore paths, so a tampered or
/// bit-rotted tree object is a refusal that NAMES the object rather than a
/// partially restored tree. That ordering is what preserves the module's
/// standing property — every source/artifact failure occurs before any target
/// mutation — now that an asset with many members is in the artifact.
///
/// It costs one extra read of the tree. The alternative, verifying only at
/// activation, would leave the ordinary failure (a corrupt artifact) discovered
/// halfway through writing the target.
///
/// # This is a READ side, and it resolves no full path
///
/// A position list derived from *"every WRITE position"* has no row below
/// `<artifact>/trees/<tree>`, because this function writes nothing. Measured
/// against a full-path form, with `<artifact>/trees/cas/<shard>` replaced by a
/// symlink to a directory outside the artifact holding the real object: this
/// function, [`preflight_restore_artifact`] — the gate `kata restore` runs
/// FIRST — and [`restore_data_dir`] all succeeded, placing every authoritative
/// CAS byte, read from OUTSIDE the artifact, into the operator's target. Nothing
/// was forged; the artifact was simply not the thing whose bytes were verified,
/// and an operator restoring from an archived copy of it gets a target missing
/// every object.
///
/// So every level is [`ProvenDir`]: the artifact root is opened as the
/// operator-typed path it is, `trees` and `<tree>` with
/// [`ProvenDir::open_child`], each member's parent through
/// [`open_member_parents`] under [`ParentWalk::Existing`], and the member itself
/// with [`ProvenDir::open_source_file`]. The bytes digested are the bytes of a
/// descriptor obtained one component at a time from a proven parent, so there is
/// no path left for a link at any level to redirect.
///
/// # Errors
///
/// [`KataError::Storage`] naming the tree, the member, and what disagreed.
pub(super) fn verify_captured_tree_sources(
    backup_dir: &Path,
    manifest: &BackupManifest,
) -> KataResult<()> {
    if manifest.trees.is_empty() {
        return Ok(());
    }
    // The operator typed `<backup_dir>`, so every component of it is RESOLVED —
    // the same carve-out `activate_captured_tree` takes for `<data_dir>`, and
    // for the same reason (`/tmp` and `/home` are links on real hosts). The
    // carve-out stops at `trees`, which is this module's own component.
    let artifact_root = ProvenDir::open_operator_root(
        backup_dir,
        "restore",
        "a restore's artifact directory must be a directory",
    )?;
    let trees_root = artifact_root.open_child(
        OsStr::new(TREES_SUBDIR),
        "restore",
        &format!(
            "the manifest claims {} captured tree(s), and a restore may not read them through a \
             link out of the artifact",
            manifest.trees.len()
        ),
    )?;
    for tree in &manifest.trees {
        // The per-TREE root, not just `trees/`. This guarded the parent only,
        // and the gap was the mirror image of the capture-side one: a symlinked
        // `<artifact>/trees/cas` made `restore_data_dir` SUCCEED while reading
        // authoritative CAS bytes from outside the artifact — exactly what this
        // function's own requirement string says it prevents. `<shard>` below it
        // was the same hole one level further down; see the doc above.
        let member_requirement = format!(
            "the manifest claims tree {:?} and a restore may not read its members through a link \
             out of the artifact",
            tree.name
        );
        // `validate_tree_records` refuses every name without a map row, so this
        // is a single plain component by the time it is used as one.
        let root = trees_root.open_child(OsStr::new(&tree.name), "restore", &member_requirement)?;
        // `validate_tree_records` has already refused every name this binary
        // cannot place, so the row resolves; the addressing rule comes from it
        // rather than from the tree's name.
        let addressing = restorable_tree_asset(&tree.name)
            .ok_or_else(|| {
                KataError::Storage(format!(
                    "restore: tree {:?} reached source verification without a durable-asset row",
                    tree.name
                ))
            })
            .and_then(tree_member_addressing)?;
        let mut shards: BTreeMap<PathBuf, ProvenDir> = BTreeMap::new();
        // PER TREE, because the cache is per tree: the previous tree's
        // descriptors are dropped with its map before this one opens any.
        let mut budget = DirectoryBudget::new();
        for entry in &tree.entries {
            let relative = tree_entry_relative_path(&tree.name, &entry.path)?;
            let parent_relative = relative.parent().unwrap_or(Path::new(""));
            open_member_parents(
                &root,
                &mut shards,
                parent_relative,
                ParentWalk::Existing,
                &mut budget,
                "restore",
                &member_requirement,
            )?;
            let parent = member_parent(&root, &shards, parent_relative, "restore")?;
            let Some(file_name) = relative.file_name() else {
                return Err(KataError::Storage(format!(
                    "restore: tree {} member {:?} names no file",
                    tree.name, entry.path
                )));
            };
            let path = parent.child_path(file_name);
            let (file, byte_len) = parent
                .open_source_file(file_name, MAX_TREE_FILE_BYTES, "restore", "tree member")
                .map_err(|error| {
                    KataError::Storage(format!(
                        "restore: tree {} member {:?} is missing or unreadable in the artifact: \
                         {error}",
                        tree.name, entry.path
                    ))
                })?;
            if byte_len != entry.byte_len {
                return Err(KataError::Storage(format!(
                    "restore: tree {} member {:?} is {} bytes in the artifact and {} in the \
                     manifest",
                    tree.name, entry.path, byte_len, entry.byte_len
                )));
            }
            if let Some(expected) = &entry.digest {
                // The HANDLE, not the path: `digest_file` would open
                // `root.join(relative)` a second time and hand a link at any
                // level the chance the walk above just took away.
                let actual = hex_digest(&digest_reader(file, &path)?);
                if &actual != expected {
                    return Err(KataError::Storage(format!(
                        "restore: tree {} member {:?} digests to {actual} and the manifest \
                         records {expected} (corrupt or tampered artifact)",
                        tree.name, entry.path
                    )));
                }
            }
            // The bytes agree with what the MANIFEST says about them. That is
            // every per-member check, and it is satisfiable by a manifest
            // that was edited to agree with forged bytes. This is the one that
            // is not: it derives the path the bytes REQUIRE and compares it to
            // the path they are recorded at, with the manifest as neither input.
            //
            verify_member_address(
                addressing,
                &tree.name,
                &entry.path,
                parent,
                file_name,
                MAX_TREE_FILE_BYTES,
                "restore",
            )?;
        }
    }
    Ok(())
}

/// Put one captured tree's members at their targets, one member at a time.
///
/// # PER-ENTRY activation, and why that is sound HERE and not in general
///
/// A file asset is activated by one [`activate_staged_file`] call, so the target
/// is wholly the old file or wholly the new one. A tree has no such single
/// rename available: `rename(2)` cannot atomically swap a populated directory
/// for another without leaving the old one somewhere, and a restore that
/// replaced the whole directory would destroy objects the target already holds
/// and the artifact does not.
///
/// So members land one at a time, and a failure part-way leaves a PARTIAL tree.
/// For `cas` that is sound, and the argument is specific to this asset rather
/// than to trees:
///
/// 1. **Objects are immutable and content-addressed.** A member is named by the
///    blake3 of its own bytes (`CasStore::blob_path`), so a member that is
///    present is necessarily correct — there is no version of an object to be
///    behind, and no half of one to be inconsistent with another half.
/// 2. **A partial tree is therefore a strict SUBSET**, never a mixture. Every
///    object present is exactly the object the artifact captured.
/// 3. **A missing object is the SAFE side of the asymmetry** — orphan bytes are
///    safe, dangling references are not — and it is not silent:
///    `crate::operational::cas_liveness::verify_authoritative_roots_resolve`
///    refuses a data directory whose
///    unreleased authoritative roots do not resolve, at boot, naming them.
/// 4. **Trees are restored BEFORE the databases** that reference them, so a
///    failure here leaves objects with no roots (safe) rather than roots with no
///    objects (not).
///
/// **None of that transfers to `vcs.jj_repo`, and a successor extending this
/// must meet the argument rather than reuse it.** A jj repository's op-log,
/// index, and store are mutable files with cross-file invariants: a partial
/// restore is a MIXTURE, not a subset, and nothing at boot refuses one.
/// [`validate_tree_records`] refuses that name for exactly this reason, so the
/// restriction is enforced and not merely documented.
///
/// # A member the target already holds is SKIPPED, and the skip is a PROOF
///
/// The per-member digest is re-computed against the target. Equal means the
/// bytes already there are the bytes the artifact captured — again because the
/// object is content-addressed — so the copy is redundant. That is what makes a
/// resumed restore cost one read per already-present object instead of a read
/// and a write, and it is a stronger resume condition than the
/// [`RestoreJournal`] can offer a tree: a journal entry names an ASSET, and a
/// tree needs the answer per MEMBER.
///
/// # Errors
///
/// [`KataError::Storage`] on any filesystem failure or digest mismatch.
pub(super) fn activate_captured_tree(
    backup_dir: &Path,
    data_dir: &Path,
    tree: &CapturedTree,
    tier: DurabilityTier,
    before_activate: &mut impl FnMut(&str, &Path) -> KataResult<()>,
) -> KataResult<()> {
    debug_assert_eq!(
        tree.root,
        AssetRoot::MainDataDir,
        "validate_tree_records refuses every other root before this point"
    );
    // The SOURCE side, through the same walk as the target. Reading every member at
    // `backup_dir.join(TREES_SUBDIR).join(&tree.name).join(relative)` would let a symlink
    // at `<shard>` inside the artifact put the bytes a restore places under the operator's
    // CAS addresses somewhere outside the artifact those addresses came from. The artifact
    // root is the path the operator typed and is resolved; `trees` and everything below it
    // are this module's own layout and are not.
    let artifact_root = ProvenDir::open_operator_root(
        backup_dir,
        "restore",
        "a restore's artifact directory must be a directory",
    )?;
    let source_requirement = format!(
        "a restore may not read tree {:?} members through a link out of the artifact",
        tree.name
    );
    let source_root = artifact_root
        .open_child(OsStr::new(TREES_SUBDIR), "restore", &source_requirement)?
        .open_child(OsStr::new(&tree.name), "restore", &source_requirement)?;
    let addressing = restorable_tree_asset(&tree.name)
        .ok_or_else(|| {
            KataError::Storage(format!(
                "restore: tree {:?} reached activation without a durable-asset row",
                tree.name
            ))
        })
        .and_then(tree_member_addressing)?;
    // The operator typed `<data_dir>`, so every component of it is RESOLVED —
    // `/tmp` and `/home` are symlinks on real hosts. The carve-out stops here:
    // every component below is `openat`ed with `O_NOFOLLOW` relative to this
    // descriptor.
    let data_root = ProvenDir::open_operator_root(
        data_dir,
        "restore",
        "a restore's target data directory must be a directory",
    )?;
    // MANIFEST-DERIVED, so `DirectoryState`'s carve-out for "paths the operator
    // typed" does not reach it: the operator typed `<data_dir>` and the artifact
    // supplied the component below it. A bare `create_dir_all` would let a
    // symlink at `<data_dir>/cas` place every authoritative object outside the
    // target data directory — the shape `capture_tree` refuses at the mirror
    // position.
    let target = data_root.child(
        OsStr::new(&tree.name),
        "restore",
        &format!(
            "a restore may not place tree {:?} through a symlink out of the target data \
             directory; the objects would live where the node that boots against this data \
             directory cannot reach them",
            tree.name
        ),
    )?;
    let member_requirement = format!(
        "a restore may not place tree {:?} members through a symlink out of the target data \
         directory",
        tree.name
    );
    let durable = tier == DurabilityTier::Durable;
    // Same shape as `capture_tree`: the proven descriptor per DISTINCT shard,
    // which is also the set the fsync loop needs. TWO caches, because there are
    // two trees being walked — the artifact's (read) and the target's (write) —
    // and ONE budget shared between them, because the process holds both sets at
    // once. Bounding them independently is what let a 256-shard `cas` hold 512
    // directory descriptors under a 512 limit; see `DirectoryBudget`.
    let mut shards: BTreeMap<PathBuf, ProvenDir> = BTreeMap::new();
    let mut source_shards: BTreeMap<PathBuf, ProvenDir> = BTreeMap::new();
    let mut budget = DirectoryBudget::new();

    for entry in &tree.entries {
        // The manifest is unauthenticated JSON, so a member path out of one is a
        // path an attacker chose. `verify_captured_tree_sources` already ran the
        // full address check before this function was reached; this is the SHAPE
        // half, restated on the side that mutates the target so the property does
        // not depend on that call ordering. See `verify_member_path_shape`.
        verify_member_path_shape(addressing, &tree.name, &entry.path, "restore")?;
        let relative = tree_entry_relative_path(&tree.name, &entry.path)?;
        let parent_relative = relative.parent().unwrap_or(Path::new(""));
        open_member_parents(
            &target,
            &mut shards,
            parent_relative,
            ParentWalk::Create,
            &mut budget,
            "restore",
            &member_requirement,
        )?;
        let parent = member_parent(&target, &shards, parent_relative, "restore")?;
        let Some(file_name) = relative.file_name() else {
            return Err(KataError::Storage(format!(
                "restore: tree {} member {:?} names no file",
                tree.name, entry.path
            )));
        };
        if let Some(expected) = &entry.digest
            && let Some(present) = parent.open_regular(file_name, "restore")?
            && &hex_digest(&digest_reader(present, &parent.child_path(file_name))?) == expected
        {
            continue;
        }
        // The artifact side of the same walk, opened only once the resume proof
        // above has decided this member actually has to be copied.
        open_member_parents(
            &source_root,
            &mut source_shards,
            parent_relative,
            ParentWalk::Existing,
            &mut budget,
            "restore",
            &source_requirement,
        )?;
        let source_parent =
            member_parent(&source_root, &source_shards, parent_relative, "restore")?;
        let src = source_parent.child_path(file_name);
        let (source_file, _) = source_parent.open_source_file(
            file_name,
            MAX_TREE_FILE_BYTES,
            "restore",
            "tree member",
        )?;
        let tmp_name = suffixed_name(file_name, RESTORE_TMP_SUFFIX);
        let tmp = parent.child_path(&tmp_name);
        let (digest, byte_len) = copy_hashing(
            source_file,
            &src,
            parent,
            &tmp_name,
            MAX_TREE_FILE_BYTES,
            durable,
            "restore",
        )
        .inspect_err(|_| parent.remove_file(&tmp_name))?;
        let landed = hex_digest(&digest);
        let mismatch = match &entry.digest {
            Some(expected) if &landed != expected => Some(expected.clone()),
            _ => None,
        };
        if let Some(expected) = mismatch {
            parent.remove_file(&tmp_name);
            return Err(KataError::Storage(format!(
                "restore: tree {} member {:?} landed as {landed} and the manifest records \
                 {expected}; the bytes that reached the target are not the bytes that were \
                 captured",
                tree.name, entry.path
            )));
        }
        if byte_len != entry.byte_len {
            parent.remove_file(&tmp_name);
            return Err(KataError::Storage(format!(
                "restore: tree {} member {:?} copied {byte_len} bytes and the manifest records {}",
                tree.name, entry.path, entry.byte_len
            )));
        }
        before_activate(&format!("{}/{}", tree.name, entry.path), &tmp)
            .inspect_err(|_| parent.remove_file(&tmp_name))?;
        parent
            .rename_within(&tmp_name, file_name, "restore", "activate tree member")
            .inspect_err(|_| parent.remove_file(&tmp_name))?;
    }
    if durable {
        // The tree ROOT's own directory entry lives in `data_dir`, so that is
        // what has to be `fsync`ed for the root to survive a power loss — not
        // the root itself.
        data_root.sync("restore")?;
        target.sync("restore")?;
        for shard in shards.values() {
            shard.sync("restore")?;
        }
    }
    Ok(())
}
