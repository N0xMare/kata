//! Captured trees: discovering a durable tree asset, addressing its members, and
//! copying each member with its digest into the artifact.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};

use kata_types::{KataError, KataResult};

use crate::durable_assets::{
    AssetLocation, CaptureRule, DURABLE_ASSETS, DurableAsset, TreeMemberAddressing,
};

use super::directories::{DirectoryState, directory_state};
use super::files::hex_digest;
use super::limits::{MAX_TREE_PATH_BYTES, MAX_TREE_PATH_COMPONENTS, TreeBounds};
use super::manifest::{CapturedTree, CapturedTreeEntry};
use super::proven_dir::{
    DirectoryBudget, ParentWalk, ProvenDir, member_parent, open_member_parents, suffixed_name,
};
use super::tier::DurabilityTier;
use super::{CAPTURE_TMP_SUFFIX, RESTORE_TMP_SUFFIX};

#[cfg(doc)]
use super::{
    capture::{CaptureOutcome, backup_data_dir, capture_database},
    directories::create_owned_file,
    limits::MAX_TREE_ENTRIES,
    manifest::{BackupManifest, manifest_completeness},
    tier::{durability_tier, refuse_weakened_tier},
    tree_restore::verify_captured_tree_sources,
};

/// Domain separator for [`tree_entry_digest`].
///
/// Without it the digest of an EMPTY entry list is the digest of a fixed short
/// string that anything else could also produce; with it, a value computed here
/// can only have come from this function over this schema.
const TREE_ENTRY_DIGEST_DOMAIN: &[u8] = b"kata.backup.captured-tree.entries.v1";

/// Top-level subdirectories of a captured tree that hold IN-FLIGHT SCRATCH and
/// are never captured, keyed by the tree's location name.
///
/// # Why `cas/tmp` is not a tree member
///
/// [`crate::store::cas::CasStore::put`] writes a blob to
/// `cas/tmp/<hex>.<pid>.<seq>.part`, `fsync`s it, renames it into its shard and
/// `fsync`s the shard — so anything left in `tmp/` is the residue of a write
/// that did NOT complete. Three separate reasons it must not be captured, and
/// only the first is obvious:
///
/// * It is not an object. It has no content address, no `cas_objects` row, and
///   nothing can ever reference it, so capturing it would put bytes into an
///   artifact that nothing in a restored directory could ever name.
/// * It is what [`crate::durable_assets::AssetAuthority::Transient`] describes —
///   *"a restore that carries one is carrying a lie about a process that is not
///   running"* — and [`durability_tier`] gives that class
///   [`DurabilityTier::Excluded`] precisely so the lie is not materialized.
/// * It is the one part of the tree that is NOT immutable. The per-entry
///   soundness argument the tree capture rests on — content-addressed and
///   immutable, so a partial capture is a strict subset — is false of a `.part`
///   file being appended to by a concurrent writer, which a capture would
///   record a digest of a torn prefix of.
///
/// Keyed by NAME and not by a general rule, because the rule is CAS's. A second
/// tree row that needs an exclusion must state its own reason here rather than
/// inherit this one.
const TREE_SCRATCH_SUBDIRS: &[(&str, &[&str])] = &[("cas", &["tmp"])];

// -- tree capture and restore ------------------------------------------------
//
// # Why this is a SECOND pass and not a widened `discover_databases`
//
// [`discover_databases`] cannot reach a directory by TYPE, and the fix is not to
// teach it to: a function whose name says databases must not start returning
// trees, and every consumer of its output (`backup_copy_order`,
// `validate_database_names`, `capture_database`, the `stores/` layout) is
// written against a `*.db` FILE. So the tree set comes from a sibling pass with
// its own bounds, its own artifact root, and its own manifest vocabulary.
//
// # The set is DERIVED from the durable-asset map, never from a filename
//
// [`discover_captured_trees`] enumerates map rows — `AssetLocation::DataDirTree`
// carrying `CaptureRule::Tree` — so what gets captured is decided in
// `crate::durable_assets` and nowhere else. Today that is exactly `cas`. A
// hard-coded `"cas"` here would be shorter and would put a second authority
// beside the map: two places to change, and only one of them would fail a test.
//
// # `vcs.jj_repo` is the row this pass deliberately does NOT reach
//
// It is the map's other `CaptureRule::Tree` row and it is
// `AssetLocation::ConfigDeclared`, so it hangs off
// [`AssetRoot::OperatorDeclared`] — a root nothing in the tree resolves. The
// filter above excludes it by SHAPE rather than by name, and
// [`restorable_tree_asset`] refuses a manifest that claims it, by name. Its
// capture stays deferred until a resolver for the operator-declared root
// exists, and the per-entry activation below is unsound for it anyway: see
// [`activate_captured_tree`].

/// The map rows this binary captures as trees.
///
/// The filter is two conditions and both are load-bearing:
/// [`CaptureRule::Tree`] says the asset IS a tree, and
/// [`AssetLocation::DataDirTree`] says it hangs off the one root
/// [`backup_data_dir`] resolves. Dropping the second would sweep `vcs.jj_repo`
/// into a capture that has no path to resolve it.
pub(super) fn capturable_tree_assets() -> impl Iterator<Item = &'static DurableAsset> {
    DURABLE_ASSETS.iter().filter(|asset| {
        matches!(asset.capture, CaptureRule::Tree { .. })
            && matches!(asset.location, AssetLocation::DataDirTree(_))
    })
}

/// What the MAP says a tree row's member paths claim about their own bytes.
///
/// ASKED of the row, never decided here. The alternative — `if tree.name ==
/// "cas"` at the two sites that need it — would be a second classification of
/// `cas` living beside [`DURABLE_ASSETS`], and a third content-addressed tree
/// would then have to be found in both places.
///
/// The non-`Tree` arm REFUSES instead of assuming
/// [`TreeMemberAddressing::PathOpaque`]. It is unreachable — every caller
/// resolves its asset through [`capturable_tree_assets`], which filters on the
/// variant — and a default here would be a silent downgrade of exactly the check
/// this function exists to supply.
///
/// # Errors
///
/// [`KataError::Storage`] if the row is not a [`CaptureRule::Tree`] row.
pub(super) fn tree_member_addressing(asset: &DurableAsset) -> KataResult<TreeMemberAddressing> {
    match asset.capture {
        CaptureRule::Tree { members } => Ok(members),
        other => Err(KataError::Storage(format!(
            "backup: durable-asset row {:?} is being handled as a tree and its capture rule is \
             {other:?}; refusing rather than assuming the weaker addressing rule, which would \
             drop the content-to-path binding a content-addressed store needs",
            asset.location.name()
        ))),
    }
}

/// Bind one tree member's CONTENT to the PATH it is recorded at.
///
/// # The check this makes, and why the per-member digest does not
///
/// The per-member digest checks a member's bytes against the digest the
/// manifest records FOR THAT MEMBER, never against the member's PATH. For an
/// opaque tree that is all integrity can mean. For `cas` the path is a content
/// ADDRESS, and a manifest is unauthenticated JSON — so an artifact could carry
/// object X's bytes at object Y's address with Y's entry rewritten to X's
/// digest and length and [`CapturedTree::entry_digest`] recomputed over the
/// edited list, and every per-member check in the artifact would agree.
///
/// The manifest is not authenticated as a whole and this does not make it so —
/// the same forgery still works on the DATABASE records, whose names carry no
/// derivable relation to their contents. This closes the case where the relation
/// IS derivable, which is the case a check can be built for.
///
/// The scheme itself is [`crate::store::cas`]'s
/// ([`crate::store::cas::blob_relative_path_of_handle`]); this function knows
/// only that a rule applies and what to do when it is broken.
///
/// # The handle form is a TOCTOU NARROWING, not a closed hole — say it plainly
///
/// The address is derived through [`ProvenDir::open_source_file`] +
/// `blob_relative_path_of_handle`, from a descriptor obtained one component at
/// a time, so no level of the path can be redirected between the walk and the
/// hash. What it is NOT is the closure of a reachable exploit. Both call sites —
/// here in [`verify_captured_tree_sources`] and in [`capture_tree`] — already
/// hold a proven parent, so a path form's only window would be between the
/// caller's own `open_source_file` and a re-open of the SAME single component
/// under the SAME proven descriptor. Measured: a path form here leaves every
/// test in the module green, which is the honest report of a narrowing.
///
/// It is kept because it costs one `openat` and removes the second resolution
/// outright, and it is DESCRIBED as a narrowing because a reader who takes it
/// for a fix will not look for the residue — which is the class of mistake the
/// enumeration above this exists to stop.
///
/// # Errors
///
/// [`KataError::Storage`] naming the tree, the recorded path, and the address
/// the bytes actually require.
pub(super) fn verify_member_address(
    addressing: TreeMemberAddressing,
    tree_name: &str,
    entry_path: &str,
    parent: &ProvenDir,
    file_name: &OsStr,
    maximum: u64,
    stage: &str,
) -> KataResult<()> {
    match addressing {
        TreeMemberAddressing::PathOpaque => Ok(()),
        TreeMemberAddressing::CasObject => {
            // The bytes are reached by `openat` relative to the descriptor the
            // caller proved, never by re-resolving a path. A `&Path` here would
            // derive the RESTORE-side address from whatever
            // `<artifact>/trees/<tree>/<shard>/<member>` resolved to on a second
            // open. See `verify_captured_tree_sources`.
            let bytes_at = parent.child_path(file_name);
            let (file, _) = parent.open_source_file(file_name, maximum, stage, "tree member")?;
            let required = crate::store::cas::blob_relative_path_of_handle(file, &bytes_at)?;
            if required == entry_path {
                return Ok(());
            }
            Err(KataError::Storage(format!(
                "{stage}: tree {tree_name} member {entry_path:?} holds bytes whose content \
                 address is {required:?}; the durable-asset map rows this tree's members as \
                 content-addressed, so the path IS the address and a store fed this member would \
                 serve bytes under an address they do not hash to"
            )))
        }
    }
}

/// Refuse a member path the addressing rule CANNOT PRODUCE, before anything is
/// created and before a single byte is written.
///
/// # The independent second kill, and why the ordering is the whole point
///
/// [`verify_member_address`] runs AFTER [`copy_hashing`] on capture and BEFORE
/// any target mutation on restore. That asymmetry — not any difference in the
/// path handling, which is identical on the two sides — is exactly why the
/// capture side was exploitable by a symlink at an intermediate component and
/// the restore side was not: on capture the refusal arrives once the parent has
/// been created and the bytes are already on somebody else's inode.
///
/// The full address check cannot be moved earlier, because it needs the STAGED
/// bytes — the copy is what could have diverged, so hashing the source instead
/// would be checking the wrong thing. The SHAPE can. For
/// [`TreeMemberAddressing::CasObject`] a member path is
/// [`crate::store::cas::blob_relative_path`]'s `<2 hex>/<64 hex>`, so any
/// component count other than 2 is a path the rule could not have emitted, and
/// that is decidable from the string alone.
///
/// So a deep member is refused at the point the list is read, and
/// [`ProvenDir`]'s `openat(2)` walk refuses the link independently. Two
/// mechanisms, either of which alone closes the escape;
/// `a_cas_member_path_shape_the_addressing_rule_cannot_produce_is_refused`
/// pins this one on its own.
///
/// [`TreeMemberAddressing::PathOpaque`] admits any shape, and must: an opaque
/// tree's member paths are whatever the source directory holds. Its depth is
/// bounded by [`MAX_TREE_PATH_COMPONENTS`] and its intermediate components are
/// bound by the `openat(2)` walk, which is the other half of why there are two.
///
/// # Errors
///
/// [`KataError::Storage`] naming the tree, the path, and the shape the rule
/// requires.
pub(super) fn verify_member_path_shape(
    addressing: TreeMemberAddressing,
    tree_name: &str,
    entry_path: &str,
    stage: &str,
) -> KataResult<()> {
    match addressing {
        TreeMemberAddressing::PathOpaque => Ok(()),
        TreeMemberAddressing::CasObject => {
            let components = entry_path.split('/').count();
            if components == 2 {
                return Ok(());
            }
            Err(KataError::Storage(format!(
                "{stage}: tree {tree_name} member {entry_path:?} has {components} path components; \
                 the durable-asset map rows this tree's members as content-addressed, so a member \
                 path is exactly `<2 hex>/<64 hex>` and no addressing rule in this binary can \
                 produce this one"
            )))
        }
    }
}

/// The map row a manifest's tree NAME refers to, if this binary can restore it.
///
/// `None` covers two distinct artifacts and the caller renders both: a name the
/// map does not carry at all, and a name it carries as a tree under a root this
/// binary cannot resolve (`vcs.jj_repo`). Neither may be restored, and neither
/// may be silently skipped — a restore that reports success while omitting an
/// authoritative tree is exactly what this refusal exists to prevent.
pub(super) fn restorable_tree_asset(name: &str) -> Option<&'static DurableAsset> {
    capturable_tree_assets().find(|asset| asset.location.name() == name)
}

/// The trees present under `data_dir`, as `(map row, source root)`.
///
/// A row whose directory is ABSENT is not returned, and that is the honest
/// answer rather than a zero-entry capture: a data directory with no `cas/` has
/// no CAS byte tree, and claiming to have captured one would put a name in
/// [`BackupManifest::tree_roots`] that [`manifest_completeness`] then reports as
/// covered. A directory that EXISTS and is empty IS returned and captured with
/// zero entries — that is a different fact ("the tree was captured; it held no
/// file-backed object") and an operator is entitled to it.
///
/// A symlink at the row's name is refused rather than followed, through
/// [`DirectoryState`] — the same predicate the artifact's own `stores/`,
/// `trees/` and `trees/<name>` are held to. A capture that followed one would
/// read bytes from outside the data directory and record them under a
/// `<data_dir>`-relative name.
///
/// # Errors
///
/// [`KataError::Storage`] if a row's name resolves to something that is neither
/// absent nor a real directory.
pub(super) fn discover_captured_trees(
    data_dir: &Path,
) -> KataResult<Vec<(&'static DurableAsset, PathBuf)>> {
    let mut discovered = Vec::new();
    for asset in capturable_tree_assets() {
        let name = asset.location.name();
        let root = data_dir.join(name);
        if directory_state(
            &root,
            "backup",
            &format!(
                "the durable-asset map rows {name:?} as a directory tree and a capture may not \
                 follow a symlink out of the data directory to satisfy it"
            ),
        )? == DirectoryState::Absent
        {
            continue;
        }
        discovered.push((asset, root));
    }
    Ok(discovered)
}

/// Top-level names under a tree root that hold in-flight scratch.
fn tree_scratch_subdirs(name: &str) -> &'static [&'static str] {
    TREE_SCRATCH_SUBDIRS
        .iter()
        .find(|(tree, _)| *tree == name)
        .map_or(&[], |(_, skipped)| *skipped)
}

/// Enumerate every capturable regular file under a tree root, as sorted
/// tree-relative slash-separated paths.
///
/// Sorted so [`tree_entry_digest`] is reproducible; `read_dir` order is a
/// filesystem detail and two captures of the same tree must produce the same
/// index.
///
/// Skips, each for a stated reason:
///
/// * the scratch subdirectories [`TREE_SCRATCH_SUBDIRS`] names;
/// * this module's own in-flight `.capture-tmp` / `.restore-tmp` residue;
/// * a socket or device node — not an object, and a copy cannot reproduce one;
/// * a name that is not valid UTF-8, which no CAS object has (they are hex).
///
/// **A SYMLINK is refused rather than skipped.** "Not an object" is true of
/// what a symlink IS and wrong about what to do with one: a link at a SHARD
/// hides the whole subtree beneath it, and a skipping capture would publish a
/// manifest claiming the tree with `entry_count: 0`. The measurement and the
/// discriminator are at the refusal itself.
///
/// Exceeding `max_entries` is NOT an error here: it returns
/// [`WalkOutcome::OverEntryBound`] and stops walking, and [`capture_tree`] turns
/// that into an omission. See [`TreeCapture`] for the rule and the counter-case.
///
/// # Errors
///
/// [`KataError::Storage`] on any read failure, or on a path that exceeds
/// [`MAX_TREE_PATH_BYTES`] / [`MAX_TREE_PATH_COMPONENTS`].
///
/// `max_entries` is a PARAMETER rather than a read of [`MAX_TREE_ENTRIES`], and
/// the only production caller passes that constant. It is injectable because the
/// behaviour it guards is a claim this module makes in prose — *a capture over an
/// oversized tree omits it and names the omission* — and a claim whose only test
/// would have to materialize 65,537 files is a claim that does not get tested.
/// `an_oversized_tree_is_omitted_and_the_databases_are_still_captured` drives it
/// at a small bound; `the_manifest_bound_admits_a_maximal_tree_manifest` is what
/// pins the real constant to the manifest bound it has to fit inside. Both names
/// are BACKTICKED and not intra-doc links because both live in
/// `#[cfg(test)] mod tests`, which no rustdoc build sees, so nothing checks
/// them: a rename must update them by hand.
pub(super) fn walk_tree_entries(
    root: &Path,
    tree_name: &str,
    prefix: &str,
    depth: usize,
    max_entries: usize,
    out: &mut Vec<String>,
) -> KataResult<WalkOutcome> {
    if depth > MAX_TREE_PATH_COMPONENTS {
        return Err(KataError::Storage(format!(
            "backup: tree {tree_name} nests deeper than {MAX_TREE_PATH_COMPONENTS} components at \
             {prefix:?}"
        )));
    }
    let read_dir = std::fs::read_dir(root).map_err(|e| {
        KataError::Storage(format!("backup: read_dir({}) failed: {e}", root.display()))
    })?;
    let mut children: Vec<(String, bool)> = Vec::new();
    for entry in read_dir {
        let entry = entry
            .map_err(|e| KataError::Storage(format!("backup: read tree entry failed: {e}")))?;
        let file_type = entry
            .file_type()
            .map_err(|e| KataError::Storage(format!("backup: stat tree entry failed: {e}")))?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if depth == 0 && tree_scratch_subdirs(tree_name).contains(&name) {
            continue;
        }
        // THIS MODULE'S OWN in-flight scratch, at any depth. An interrupted
        // restore leaves `<member>.restore-tmp` inside a shard directory —
        // `activate_captured_tree` unlinks it on every error path it can see,
        // and a power loss is not one of them. The same three reasons
        // `TREE_SCRATCH_SUBDIRS` gives for `cas/tmp` apply: it is not an object,
        // nothing references it, and it is the one thing in the tree that is not
        // immutable.
        //
        // It is skipped rather than captured because capturing it is what turns
        // crash residue into a REFUSAL: for a content-addressed tree these bytes
        // do not hash to the path they sit at, so `verify_member_address` would
        // fail the whole backup over a partial file the store already ignores.
        if name.ends_with(RESTORE_TMP_SUFFIX) || name.ends_with(CAPTURE_TMP_SUFFIX) {
            continue;
        }
        // REFUSED, not skipped. A skip is how a capture publishes a claim to a
        // tree it does not hold: measured with `<data_dir>/cas/<shard>` replaced
        // by a symlink to the real shard directory, a skipping `backup_data_dir`
        // returned `Ok` with `tree_roots: ["cas"]` and a `CapturedTree` carrying
        // `entry_count: 0, total_byte_len: 0`. That is the "claims what it does
        // not hold" shape the tree capture exists to eliminate, arriving through
        // UNDER-capture instead of through a redirected write, and the operator
        // is told nothing: the completeness report reads the CLAIM, and the
        // claim is there.
        //
        // A symlink is not an object and not reproducible by a copy, and that
        // is no reason to skip it. `discover_captured_trees` already refuses the identical
        // input at the tree ROOT; refusing at every level below it is the same
        // rule, not a new one, and `TreeCapture`'s discriminator puts it here:
        // a bound overrun is capacity and DEGRADES, and a tree that is not the
        // shape the map says it is, is correctness and REFUSES. Nothing kata
        // writes under a tree root is ever a link — `CasStore::put` renames a
        // regular file into place — so no legitimate capture reaches this arm.
        if file_type.is_symlink() {
            return Err(KataError::Storage(format!(
                "backup: tree {tree_name} holds a symlink at {:?}; the durable-asset map rows this \
                 tree as a directory of objects, a copy cannot reproduce a link, and skipping it \
                 would publish an artifact claiming the tree while silently omitting everything \
                 under it",
                if prefix.is_empty() {
                    name.to_string()
                } else {
                    format!("{prefix}/{name}")
                }
            )));
        }
        if file_type.is_dir() {
            children.push((name.to_string(), true));
        } else if file_type.is_file() {
            children.push((name.to_string(), false));
        }
    }
    children.sort();
    for (name, is_dir) in children {
        let relative = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        if relative.len() > MAX_TREE_PATH_BYTES {
            return Err(KataError::Storage(format!(
                "backup: tree {tree_name} entry path {relative:?} exceeds {MAX_TREE_PATH_BYTES} \
                 bytes"
            )));
        }
        if is_dir {
            if walk_tree_entries(
                &root.join(&name),
                tree_name,
                &relative,
                depth + 1,
                max_entries,
                out,
            )? == WalkOutcome::OverEntryBound
            {
                // Propagated immediately rather than continued: past the bound
                // the walk is only making a list the caller will throw away.
                return Ok(WalkOutcome::OverEntryBound);
            }
        } else {
            if out.len() >= max_entries {
                return Ok(WalkOutcome::OverEntryBound);
            }
            out.push(relative);
        }
    }
    Ok(WalkOutcome::Complete)
}

/// Whether [`walk_tree_entries`] enumerated the whole tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum WalkOutcome {
    /// Every capturable member is in `out`.
    Complete,
    /// The tree holds more than `max_entries` capturable members, so `out` holds
    /// a PREFIX and must not be captured from. Not an error — see
    /// [`TreeCapture`].
    OverEntryBound,
}

/// Validate one tree-relative entry path and return it as a relative
/// [`PathBuf`].
///
/// The manifest is unauthenticated JSON, so this is the only thing standing
/// between `"../../etc/shadow"` in an `entries` array and a write outside the
/// target. Refuses: an absolute path, any `.`/`..`/root/prefix component, a
/// backslash (which is a separator on the platforms this may one day run on and
/// is a legal filename byte on this one), an empty component, and anything over
/// the length/depth bounds.
///
/// # Errors
///
/// [`KataError::Storage`] naming the offending path.
pub(super) fn tree_entry_relative_path(tree_name: &str, path: &str) -> KataResult<PathBuf> {
    let refuse = |why: &str| {
        Err(KataError::Storage(format!(
            "restore: tree {tree_name} entry path {path:?} is unsafe ({why}); a manifest is \
             unauthenticated JSON and a tree entry may only name a bounded relative path inside \
             its own root"
        )))
    };
    if path.is_empty() || path.len() > MAX_TREE_PATH_BYTES {
        return refuse("empty or over the length bound");
    }
    if path.contains('\\') || path.contains('\0') {
        return refuse("contains a backslash or NUL");
    }
    let components: Vec<&str> = path.split('/').collect();
    if components.len() > MAX_TREE_PATH_COMPONENTS {
        return refuse("deeper than the component bound");
    }
    let mut relative = PathBuf::new();
    for component in components {
        if component.is_empty() || component == "." || component == ".." {
            return refuse("has an empty, current-directory, or parent-directory component");
        }
        relative.push(component);
    }
    // Belt AND braces: the string checks above are what produce the readable
    // refusal, and this is what proves the RESULT is what they claimed — a
    // sequence of plain components and nothing else.
    if relative
        .components()
        .any(|component| !matches!(component, Component::Normal(_)))
    {
        return refuse("does not resolve to a sequence of plain path components");
    }
    Ok(relative)
}

/// The digest over a tree's entry LIST.
///
/// This is what makes per-member evidence trustworthy. Per-item digests whose
/// INDEX is unauthenticated are bypassed by editing the index: delete an entry
/// and its file is neither restored nor missed, because nothing else in the
/// artifact records that it existed. [`refuse_weakened_tier`] closes the same
/// shape one level up.
///
/// The encoding is explicit and length-prefixed rather than
/// `serde_json::to_vec`, so the value cannot change because a serializer changed
/// its formatting. Every field of every entry is covered, in order, with a
/// domain separator in front.
pub(super) fn tree_entry_digest(entries: &[CapturedTreeEntry]) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(TREE_ENTRY_DIGEST_DOMAIN);
    hasher.update(&(entries.len() as u64).to_le_bytes());
    for entry in entries {
        hasher.update(&(entry.path.len() as u64).to_le_bytes());
        hasher.update(entry.path.as_bytes());
        match &entry.digest {
            Some(digest) => {
                hasher.update(&[1_u8]);
                hasher.update(&(digest.len() as u64).to_le_bytes());
                hasher.update(digest.as_bytes());
            }
            None => {
                hasher.update(&[0_u8]);
            }
        }
        hasher.update(&entry.byte_len.to_le_bytes());
    }
    hex_digest(hasher.finalize().as_bytes())
}

/// Stream an already-opened source into a newly created `dst_name` INSIDE a
/// proven directory, hashing the bytes as they pass.
///
/// ONE pass, deliberately. Copying and then digesting the copy leaves a window
/// in which the two disagree; digesting the SOURCE and then copying leaves a
/// window in which the source changed. Hashing the stream means the returned
/// digest is over exactly the bytes that were written, with no window at all.
///
/// `sync` is the [`DurabilityTier::Durable`] half: the bytes are `fsync`ed
/// before the caller renames.
///
/// The destination is a `.capture-tmp` inside the artifact or a `.restore-tmp`
/// inside the restore target, so it is opened through
/// [`ProvenDir::create_owned_file`]: a bare `File::create` follows a symlink at
/// the leaf, and a path-based [`create_owned_file`] binds the final component
/// and resolves `<shard>` above it on every open. See [`create_owned_file`] and
/// [`ProvenDir`].
///
/// **The SOURCE is a handle rather than a path.** Opening `src` here would make
/// the restore side re-resolve `<artifact>/trees/<tree>/<shard>/<member>` on
/// every member — the READ mirror of the write this function never does.
/// `src_display` is rendered in errors and resolved by nothing.
///
/// # Errors
///
/// [`KataError::Storage`] on any I/O failure, if the source exceeds `maximum`,
/// or if the destination is not a plain file this process owns outright.
pub(super) fn copy_hashing(
    mut input: impl Read,
    src_display: &Path,
    dst_parent: &ProvenDir,
    dst_name: &OsStr,
    maximum: u64,
    sync: bool,
    label: &str,
) -> KataResult<([u8; 32], u64)> {
    let mut output = dst_parent.create_owned_file(
        dst_name,
        label,
        "a staged copy may not be written through a link, a hard link or a pipe: the bytes would \
         land outside the directory this stage publishes into while the rename moved the \
         obstruction in",
    )?;
    let dst = dst_parent.child_path(dst_name);
    let dst = dst.as_path();
    let src = src_display;
    let mut hasher = blake3::Hasher::new();
    let mut buffer = vec![0_u8; 128 * 1024];
    let mut total = 0_u64;
    loop {
        let read = input.read(&mut buffer).map_err(|e| {
            KataError::Storage(format!("{label}: read {} failed: {e}", src.display()))
        })?;
        if read == 0 {
            break;
        }
        total = total.saturating_add(read as u64);
        if total > maximum {
            return Err(KataError::Storage(format!(
                "{label}: {} exceeds bounded maximum {maximum}",
                src.display()
            )));
        }
        hasher.update(&buffer[..read]);
        output.write_all(&buffer[..read]).map_err(|e| {
            KataError::Storage(format!("{label}: write {} failed: {e}", dst.display()))
        })?;
    }
    output
        .flush()
        .map_err(|e| KataError::Storage(format!("{label}: flush {} failed: {e}", dst.display())))?;
    if sync {
        output.sync_all().map_err(|e| {
            KataError::Storage(format!("{label}: fsync {} failed: {e}", dst.display()))
        })?;
    }
    Ok((*hasher.finalize().as_bytes(), total))
}

/// Capture ONE tree into the artifact at its tier, returning its manifest
/// record.
///
/// Publishes every member through the same tmp -> `fsync` -> rename that
/// [`capture_database`] uses, for the same reason: [`backup_data_dir`] is
/// documented idempotent to one `out_dir`, so an interrupted capture must not
/// overwrite a good previous copy with a half-written one.
///
/// The directory `fsync`s are batched to one per directory the capture wrote
/// into, as the `stores/` fsync is, and safe for the same reason: nothing outside this function may
/// observe the artifact until the manifest is published, and the manifest is
/// published strictly last.
///
/// # A member that vanishes mid-capture is DROPPED, not fatal
///
/// No kata path deletes a CAS object, but the blob tree is a directory an
/// operator can touch. An entry that vanishes while this runs is omitted from the
/// record, which is sound for exactly the reason per-entry activation is: the
/// objects are immutable and content-addressed, so what the artifact holds is a
/// strict SUBSET of what the source held, and a missing ORPHAN is safe while a
/// dangling reference is not — boot's dangling-root verification refuses
/// the latter.
///
/// # A member whose bytes do not hash to its own path is FATAL
///
/// The map rows this tree's member addressing, and for `cas` it is
/// [`TreeMemberAddressing::CasObject`] — the path is the address. A source
/// member that fails [`verify_member_address`] is not an object at all; the live
/// store cannot serve it, and capturing it would put bytes into an artifact
/// under an address they do not hash to, which is precisely the state the
/// restore-side check refuses. Refusing HERE turns "your disaster-recovery
/// artifact is unrestorable, discovered on the day you need it" into "your live
/// CAS holds a corrupt object, named, today". That is a correctness fault, not a
/// capacity one, and the rule below is what keeps the two apart.
///
/// # A DESTINATION that is not a real directory is FATAL
///
/// [`discover_captured_trees`] refuses a symlink at the source root and this
/// refuses one at `<artifact>/trees/<name>` and at each `<shard>` beneath it. A
/// bare `create_dir_all` reports success for a symlink that resolves to a
/// directory, so a capture into such an artifact would publish a manifest
/// claiming the tree while every member sat outside the directory an operator
/// archives and restores from. See [`DirectoryState`].
///
/// **A directory check alone does not close it**: with every directory guarded,
/// an obstruction at the MEMBER'S STAGING FILE — `<shard>/<hex>.capture-tmp` —
/// escapes through a path-based `File::create`, and `rename(2)` then moves the
/// link into the artifact under an `entry_digest` byte-identical to the honest
/// run. [`create_owned_file`] carries the full enumeration of write positions
/// this module owns and the mechanism that closes them.
///
/// **Nor does guarding every leaf.** A symlink at an INTERMEDIATE component of a
/// member's parent — `aa` in a member at `aa/bb/member`, which
/// [`walk_tree_entries`] admits — is resolved by `mkdir(2)` and by `O_NOFOLLOW`
/// alike, because both bind their LAST component only. So the destination root
/// and every level below it are created and opened through [`ProvenDir`], relative to a
/// descriptor, and
/// [`verify_member_path_shape`] independently refuses a member path the
/// addressing rule cannot produce before any of it runs.
///
/// # Errors
///
/// [`KataError::Storage`] on any filesystem failure, when a member's bytes do
/// not satisfy the addressing rule the map states for this tree, or when the
/// destination root is not a real directory. Exceeding a BOUND is not an error —
/// see [`TreeCapture`].
pub(super) fn capture_tree(
    source_root: &Path,
    trees_dir: &Path,
    asset: &'static DurableAsset,
    tier: DurabilityTier,
    bounds: TreeBounds,
) -> KataResult<TreeCapture> {
    let name = asset.location.name();
    let addressing = tree_member_addressing(asset)?;
    let mut relative_paths = Vec::new();
    if walk_tree_entries(
        source_root,
        name,
        "",
        0,
        bounds.entries,
        &mut relative_paths,
    )? == WalkOutcome::OverEntryBound
    {
        // Nothing has been written into the artifact yet — the walk runs before
        // the destination root is created — so the omission costs no cleanup.
        return Ok(TreeCapture::Omitted {
            reason: format!(
                "it holds more than the bounded maximum of {} capturable members",
                bounds.entries
            ),
        });
    }

    // `trees` is this module's own component and `<out_dir>` above it is the
    // operator's, which is exactly the split `ProvenDir::open` binds: the last
    // component with `O_NOFOLLOW`, everything above it resolved.
    let trees_root = ProvenDir::open(
        trees_dir,
        "backup",
        "an artifact's own tree directory may not be a link to somewhere else",
    )?;
    let member_requirement = format!(
        "a capture may not write tree {name:?} members through a symlink out of the artifact"
    );
    // The DESTINATION side of the same rule `discover_captured_trees` applies to
    // the source. It is not a bound, so it refuses rather than degrading: a
    // destination that is a link out of the artifact is a correctness fault, and
    // there is no smaller true artifact to fall back to.
    let destination = trees_root.child(
        OsStr::new(name),
        "backup",
        &format!(
            "a capture may not write tree {name:?} through a symlink out of the artifact; the \
             manifest would claim the asset while the bytes lived where a copy of the artifact \
             cannot reach them"
        ),
    )?;
    let destination_root = destination.path().to_path_buf();

    let durable = tier == DurabilityTier::Durable;
    // Keyed by the member-relative directory path and holding the PROVEN
    // descriptor for it, so a shard is created and proven once and the fsync
    // loop below has the set it needs without re-resolving any path.
    let mut shards: BTreeMap<PathBuf, ProvenDir> = BTreeMap::new();
    // ONE cache, so the joint budget reads exactly as the per-cache one did.
    let mut budget = DirectoryBudget::new();
    let mut entries: Vec<CapturedTreeEntry> = Vec::with_capacity(relative_paths.len());
    let mut total_byte_len = 0_u64;
    for relative in relative_paths {
        // BEFORE the parent is created and before a byte is written — see
        // `verify_member_path_shape` for why the shape check can move here and
        // the full address check cannot.
        verify_member_path_shape(addressing, name, &relative, "backup")?;
        let relative_path = tree_entry_relative_path(name, &relative)?;
        let src = source_root.join(&relative_path);
        let source_metadata = match std::fs::symlink_metadata(&src) {
            Ok(metadata) => metadata,
            // Reclaimed between the walk and the copy; see the doc above.
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(KataError::Storage(format!(
                    "backup: stat tree member {} failed: {e}",
                    src.display()
                )));
            }
        };
        if !source_metadata.is_file() {
            continue;
        }
        if source_metadata.len() > bounds.file_bytes {
            // A BOUND, so the tree degrades rather than failing the backup —
            // and the whole tree goes, not just this member: a tree record
            // missing one member is a claim to hold an asset while holding part
            // of it, which is the dangling reference the artifact must never
            // carry.
            return Ok(TreeCapture::omitted_after_writing(
                &destination_root,
                format!(
                    "member {relative:?} is {} bytes, over the bounded per-member maximum of {}",
                    source_metadata.len(),
                    bounds.file_bytes
                ),
            ));
        }
        // Every level of the member's parent, created and opened relative to the
        // level above it — so the shard whose descriptor the write uses is the
        // shard that was proven, with no path left for anything to redirect.
        // Still one `mkdirat` per DISTINCT shard rather than one per member: the
        // map already had to hold the set for the fsync loop below.
        let parent_relative = relative_path.parent().unwrap_or(Path::new(""));
        open_member_parents(
            &destination,
            &mut shards,
            parent_relative,
            ParentWalk::Create,
            &mut budget,
            "backup",
            &member_requirement,
        )?;
        let parent = member_parent(&destination, &shards, parent_relative, "backup")?;
        let Some(file_name) = relative_path.file_name() else {
            return Err(KataError::Storage(format!(
                "backup: tree {name} member {relative:?} names no file"
            )));
        };
        // The SOURCE handle, opened once here rather than in `copy_hashing`, so
        // the `symlink_metadata` above describes the path this handle came
        // from; the same `NotFound` race arm covers both.
        let source_file = match File::open(&src) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(KataError::Storage(format!(
                    "backup: open tree member {} failed: {e}",
                    src.display()
                )));
            }
        };
        let tmp_name = suffixed_name(file_name, CAPTURE_TMP_SUFFIX);
        let copied = copy_hashing(
            source_file,
            &src,
            parent,
            &tmp_name,
            bounds.file_bytes,
            durable,
            "backup",
        );
        let (digest, byte_len) = match copied {
            Ok(copied) => copied,
            Err(error) => {
                parent.remove_file(&tmp_name);
                if !src.exists() {
                    // Same race, observed one layer later.
                    continue;
                }
                return Err(error);
            }
        };
        total_byte_len = total_byte_len.checked_add(byte_len).ok_or_else(|| {
            KataError::Storage(format!("backup: tree {name} total size overflowed"))
        })?;
        if total_byte_len > bounds.total_bytes {
            parent.remove_file(&tmp_name);
            // The third BOUND, and the third omission. See the per-member arm
            // above for why the whole tree goes.
            return Ok(TreeCapture::omitted_after_writing(
                &destination_root,
                format!(
                    "its members total more than the bounded maximum of {} bytes",
                    bounds.total_bytes
                ),
            ));
        }
        // The bytes that ACTUALLY went into the artifact, checked against the
        // address they are recorded at — the staged copy rather than the source,
        // because the artifact is what a restore will read and the copy is what
        // could have diverged.
        verify_member_address(
            addressing,
            name,
            &relative,
            parent,
            &tmp_name,
            bounds.file_bytes,
            "backup",
        )
        .inspect_err(|_| {
            parent.remove_file(&tmp_name);
        })?;
        parent
            .rename_within(
                &tmp_name,
                file_name,
                "backup",
                "publish captured tree member",
            )
            .inspect_err(|_| parent.remove_file(&tmp_name))?;
        entries.push(CapturedTreeEntry {
            path: relative,
            // No digest is taken on the cheap tier, so none is recorded. See
            // `CapturedAsset::digest` for why that is an `Option` and not an
            // empty string.
            digest: durable.then(|| hex_digest(&digest)),
            byte_len,
        });
    }
    if durable {
        destination.sync("backup")?;
        for shard in shards.values() {
            shard.sync("backup")?;
        }
    }
    // Sorted by `walk_tree_entries` already; re-sorted here so the invariant
    // `entry_digest` depends on is enforced at the point it is depended on
    // rather than three functions away.
    entries.sort_by(|left, right| left.path.cmp(&right.path));
    Ok(TreeCapture::Captured(CapturedTree {
        name: name.to_string(),
        root: asset.location.root(),
        tier,
        entry_count: entries.len() as u64,
        total_byte_len,
        entry_digest: durable.then(|| tree_entry_digest(&entries)),
        entries,
    }))
}

/// What one [`capture_tree`] call did.
///
/// # The rule: a BOUND overrun degrades, an INTEGRITY failure refuses
///
/// [`capture_tree`] runs BEFORE any database copy, so a tree bound treated as a
/// hard error would fail the entire `kata backup`, databases included, for a
/// node with 65,537 file-backed objects — about 6.4 GiB of blobs, a large but
/// ordinary installation. That turns a partial success into a total failure,
/// which is exactly backwards: **degrade capacity, refuse correctness.** An
/// oversized tree is a capacity problem; the databases are still capturable and
/// the operator still needs them.
///
/// # The counter-case, which is real, and what decides it
///
/// There is an honest reading where refusing is right. The tree capture exists
/// to eliminate a SILENT loss: an artifact that carries `cas.db`'s object rows
/// and none of the bytes, restores clean, and fails later at the `cas` reader.
/// An artifact missing its CAS bytes is that artifact.
///
/// It is not, and the discriminator is whether the operator is TOLD. A silent
/// loss is one where nothing in the artifact, the manifest, or either report
/// says the bytes are absent, so there is no moment at which an operator could
/// act. An omission taken HERE is announced in three
/// places that all derive from one fact ([`BackupManifest::tree_roots`] does not
/// name the tree):
///
/// * [`manifest_completeness`] resolves the captured set against the map, so
///   `cas` appears in `missing_authoritative` — the completeness machinery,
///   reused rather than a second channel invented beside it;
/// * both `kata backup` and `kata restore` print that list, so the operator who
///   TAKES the backup and the operator who RESTORES it are told independently;
/// * the artifact makes no tree claim and carries no tree record, so a restore
///   of it cannot silently succeed as though the bytes were there — the
///   `cas_roots` rows it restores do not resolve, and
///   `verify_authoritative_roots_resolve` refuses that data directory at boot,
///   by name.
///
/// The CLASS is not part of that. An omission-free capture of the same source is
/// assessed `DataSnapshot` too, because
/// the structural [`manifest_completeness`] adapter cannot reach another class
/// from admitted structural inventory alone —
/// see `structural_inventory_alone_cannot_earn_recoverable`. The three
/// bullets above are the whole of what an operator gets, and they are enough;
/// this snapshot class is unchanged across the degradation and carries none of
/// it. The separate verified v4 recovery path is not subject to this claim.
///
/// The `reason` above is not written into the artifact; it is returned in
/// [`CaptureOutcome::omitted`] and rendered onto the completeness block's own
/// line for the asset. See [`CaptureOutcome`] for why it is a fact about the
/// RUN rather than a manifest field, and why a `tracing::warn!` on a verb with
/// no subscriber is not a channel.
///
/// An INTEGRITY failure gets none of this, and must not: a member whose bytes do
/// not hash to its own address is a corrupt store, not a large one, and there is
/// no smaller true artifact to fall back to.
pub(super) enum TreeCapture {
    /// The tree is in the artifact and this is its manifest record.
    Captured(CapturedTree),
    /// The tree is NOT in the artifact, the artifact makes no claim to it, and
    /// `reason` says why in the operator's terms.
    Omitted {
        /// A phrase completing "the tree was omitted because …".
        reason: String,
    },
}

impl TreeCapture {
    /// [`Self::Omitted`], after removing whatever the abandoned capture had
    /// already written into the artifact.
    ///
    /// The partial copy is removed rather than left: it is bytes an operator
    /// pays to store and transfer that no manifest names, and a later reader
    /// finding a populated `trees/cas/` beside a manifest that claims no tree
    /// would have to guess which one is lying. A failure to remove it is
    /// deliberately NOT fatal — the artifact is already honest without the
    /// removal, and turning tidy-up into an error would re-create the total
    /// failure this whole path exists to avoid.
    fn omitted_after_writing(destination_root: &Path, reason: String) -> Self {
        // `remove_dir_all` and not a per-member unlink: the shard directories
        // this capture created are residue too, and `trees/` must come out of a
        // degraded capture exactly as empty as it went in.
        //
        // Deleting this line is what
        // `an_oversized_member_omits_the_tree_and_removes_the_members_already_published`
        // and `a_tree_over_the_total_byte_bound_is_removed_whole_including_its_shard_directories`
        // measure. With it commented out they report two and one surviving
        // members respectively, published into an artifact whose manifest claims
        // no tree.
        let _ = std::fs::remove_dir_all(destination_root);
        Self::Omitted { reason }
    }
}

/// Integration-test seam that RE-SEALS a hand-edited entry list.
///
/// Named for what it is FOR. A test that edits `entries` and leaves
/// [`CapturedTree::entry_digest`] alone is refused by
/// [`validate_tree_records`]'s index check, which is the right refusal and the
/// wrong one to be measuring when the property under test is something else
/// entirely. An attacker holding an artifact can recompute this digest — it is
/// unkeyed, and [`CapturedTree`]'s own doc says the manifest is unauthenticated
/// JSON — so a test that could not would be modelling a weaker adversary than
/// the real one.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
#[must_use]
pub fn reseal_tree_entry_digest(entries: &[CapturedTreeEntry]) -> String {
    tree_entry_digest(entries)
}
