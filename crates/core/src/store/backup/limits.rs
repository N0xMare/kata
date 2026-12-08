//! The bounds an artifact is held to: manifest size, database count and size, and
//! the captured-tree limits.

#[cfg(doc)]
use super::{
    manifest::{CapturedTree, CapturedTreeEntry, read_manifest},
    tree_capture::{TreeCapture, capture_tree, restorable_tree_asset, walk_tree_entries},
};

/// Restore preflight bounds. These are deliberately generous relative to the
/// current store set while still preventing a hostile manifest from turning
/// validation into unbounded allocation, directory traversal, or I/O.
///
/// # [`MAX_MANIFEST_BYTES`] is DERIVED from the tree bounds
///
/// A v2 manifest carries an entry per captured tree member — path, digest,
/// length — so its size is a function of [`MAX_TREE_ENTRIES`] and
/// [`MAX_TREE_COUNT`], not of the ~10 databases. A flat bound would ship the
/// worst available failure: a capture that writes an artifact its own
/// [`read_manifest`] refuses, at somewhere around 3,000 file-backed CAS
/// objects, with the refusal blaming the manifest rather than the bound.
///
/// So the bound is COMPUTED from the tree bounds rather than chosen beside them,
/// and the only free number is
/// [`MAX_TREE_ENTRY_MANIFEST_BYTES`] — a per-entry headroom that
/// `the_manifest_bound_admits_a_maximal_tree_manifest` MEASURES against real
/// serialized output. Raising [`MAX_TREE_ENTRIES`] carries this along
/// automatically; changing the entry SHAPE reds that test.
pub(super) const MAX_MANIFEST_BYTES: u64 = FLAT_MANIFEST_BYTES
    + (MAX_TREE_COUNT as u64) * (MAX_TREE_ENTRIES as u64) * MAX_TREE_ENTRY_MANIFEST_BYTES
    + super::workspace_checkpoints::MAX_CHECKPOINT_MANIFEST_BYTES;

/// Everything in a manifest that is not a tree entry: the databases, the asset
/// records, the consistency token, and the JSON scaffolding. The pre-tree bound,
/// kept as the constant term.
pub(super) const FLAT_MANIFEST_BYTES: u64 = 1024 * 1024;

/// Bytes of pretty-printed JSON one [`CapturedTreeEntry`] may occupy.
///
/// Measured at ~250 for a `cas` entry (a 67-character path, a 64-character
/// digest, a byte length, and the surrounding punctuation and indentation); the
/// headroom is for a longer path. `the_manifest_bound_admits_a_maximal_tree_manifest`
/// is what keeps this a measurement.
pub(super) const MAX_TREE_ENTRY_MANIFEST_BYTES: u64 = 384;

pub(super) const MAX_DATABASE_COUNT: usize = 128;

pub(super) const MAX_STORES_ENTRIES: usize = MAX_DATABASE_COUNT * 4;

pub(super) const MAX_DATABASE_BYTES: u64 = 1024 * 1024 * 1024 * 1024;

pub(super) const MAX_TOTAL_DATABASE_BYTES: u64 = 4 * MAX_DATABASE_BYTES;

pub(super) const MAX_DATABASE_NAME_BYTES: usize = 255;

/// The most [`CapturedTree`] records one artifact may carry.
///
/// Bounded by the tree rows in [`crate::durable_assets::DURABLE_ASSETS`].
/// `the_tree_count_bound_matches_the_map` independently checks that inventory;
/// individual tree names still pass through [`restorable_tree_asset`].
pub(super) const MAX_TREE_COUNT: usize = 3;

/// The most entries one [`CapturedTree`] may carry.
///
/// This is the bound an operator can actually hit: it is the count of
/// file-backed CAS objects (canonical bytes above
/// [`crate::store::cas::INLINE_THRESHOLD`]) in `<data_dir>/cas`. A capture over
/// a larger tree REFUSES and names the count — see [`capture_tree`] — because
/// the alternative is an artifact that silently holds a prefix of an
/// authoritative asset.
///
/// It is paired with [`MAX_MANIFEST_BYTES`] and cannot be raised alone; see
/// that constant.
pub(super) const MAX_TREE_ENTRIES: usize = 65_536;

/// Longest tree-relative entry path, in bytes. `cas`'s longest is
/// `<2 hex>/<64 hex>` = 67.
pub(super) const MAX_TREE_PATH_BYTES: usize = 255;

/// Deepest tree-relative entry path, in `/`-separated components. `cas` uses 2
/// (`<shard>/<object>`); the headroom is for a tree with a deeper layout, and
/// the bound exists so a hostile manifest cannot make path joining unbounded.
pub(super) const MAX_TREE_PATH_COMPONENTS: usize = 8;

/// Largest single captured tree member.
///
/// `pub` for exactly one reason, and it is the only one of the three bounds that
/// has it: `kata_backup_names_the_omitted_tree_and_the_bound_that_omitted_it`
/// overruns this bound through the SHIPPED BINARY, at production bounds, with a
/// sparse file one byte past it — and that fixture has to be built FROM the
/// number. A copied literal would be a hang waiting to happen: raise the bound
/// above the literal and the capture stops tripping it and starts actually
/// copying and hashing a terabyte of zeros.
///
/// [`MAX_TREE_ENTRIES`] and [`MAX_TREE_TOTAL_BYTES`] stay private because no
/// test outside this crate needs either — a bound made `pub` for symmetry is a
/// surface nobody crosses.
pub const MAX_TREE_FILE_BYTES: u64 = MAX_DATABASE_BYTES;

/// Largest total for one captured tree.
pub(super) const MAX_TREE_TOTAL_BYTES: u64 = MAX_TOTAL_DATABASE_BYTES;

/// The three capacity bounds one [`capture_tree`] call degrades on, carried
/// together.
///
/// # Why all three are parameters and not reads of the constants
///
/// *A claim whose only test would have to materialize 65,537 files is a claim
/// that does not get tested*, and that holds for all three bounds. The entry
/// bound is decided by
/// [`walk_tree_entries`] BEFORE [`capture_tree`] creates the destination root,
/// so an entry-bound omission has nothing to clean up and cannot leave a prefix
/// anywhere. The BYTE bounds are discovered mid-copy, so they are the only way
/// to reach [`TreeCapture::omitted_after_writing`] — the one path in this module
/// that writes members into the artifact and then removes them again.
///
/// Untested, that path is where a `trees/cas/` holding a PREFIX of an
/// authoritative tree survives beside a manifest that claims no tree — the exact
/// state the whole degradation rule exists to prevent, reachable only through
/// the two bounds nothing could drive.
///
/// Every production caller passes [`Self::PRODUCTION`];
/// [`backup_data_dir_with_tree_bounds`] is the only other constructor and it is
/// `test-support`-gated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct TreeBounds {
    /// Most capturable members in one tree — [`MAX_TREE_ENTRIES`].
    pub(super) entries: usize,
    /// Largest single member — [`MAX_TREE_FILE_BYTES`].
    pub(super) file_bytes: u64,
    /// Largest total across one tree's members — [`MAX_TREE_TOTAL_BYTES`].
    pub(super) total_bytes: u64,
}

impl TreeBounds {
    /// What every shipped `kata backup` runs at.
    pub(super) const PRODUCTION: Self = Self {
        entries: MAX_TREE_ENTRIES,
        file_bytes: MAX_TREE_FILE_BYTES,
        total_bytes: MAX_TREE_TOTAL_BYTES,
    };
}
