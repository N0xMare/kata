//! Path predicates for the positions this module creates or claims: real
//! directories and owned files, refusing a pre-placed obstruction.

use std::fs::{File, OpenOptions};
use std::io;
use std::path::Path;

#[cfg(unix)]
use std::os::unix::fs::MetadataExt;

use kata_types::{KataError, KataResult};

#[cfg(doc)]
use super::{
    CONFIG_COPY_NAME, MANIFEST_NAME, RESTORE_JOURNAL_NAME, RESTORE_JOURNAL_SUBDIR,
    capture::{backup_data_dir_with_hooks, capture_database},
    databases::{discover_databases, reject_ambient_sidecars, validate_stores_directory},
    files::{
        activate_staged_file, copy_staged_file, digest_reader, durable_publish, fsync_dir,
        read_regular_file_bounded, regular_source_metadata, revalidate_source_after_read,
        same_file_snapshot, stage_regular_file, validate_bundled_config, validate_opened_source,
    },
    limits::MAX_TREE_PATH_COMPONENTS,
    manifest::{CapturedTree, read_manifest, verify_captured_digest},
    proven_dir::{ParentWalk, ProvenDir, TREE_MEMBER_DIRECTORY_RESERVE, open_member_parents},
    restore::{
        RestoreStage, preflight_and_stage_restore, preflight_restore_artifact,
        restore_data_dir_with_hooks,
    },
    restore_journal::{
        clear_restore_journal, journal_records_activation, load_or_reset_restore_journal,
        read_bounded_handle, record_activation,
    },
    tree_capture::{
        TreeCapture, capture_tree, copy_hashing, discover_captured_trees, verify_member_address,
        verify_member_path_shape, walk_tree_entries,
    },
    tree_restore::{activate_captured_tree, verify_captured_tree_sources},
    vacuum_into, validate_sqlite_header,
};

/// What is at a path that this module is about to read a directory from or write
/// a directory into.
///
/// # ONE predicate, because the rule was spelled three times and the fourth site forgot it
///
/// Three call sites carried their own hand-written `symlink_metadata` +
/// `is_symlink() || !is_dir()` block with its own message:
/// [`discover_captured_trees`] for `<data_dir>/<tree>`,
/// [`validate_stores_directory`] for `<artifact>/stores`, and
/// [`verify_captured_tree_sources`] for `<artifact>/trees`. The capture's
/// DESTINATION root, `<artifact>/trees/<tree>`, had a bare `create_dir_all` —
/// which returns `Ok` for a symlink that resolves to a directory. A capture into
/// an artifact whose `trees/cas` was a symlink therefore copied, fsynced and
/// renamed every member THROUGH it and published a manifest claiming `cas` with
/// a full entry list and the right byte total, while the bytes sat outside the
/// directory an operator archives, ships to the recovery host, and restores
/// from. Nothing was forged and no manifest was edited; the artifact simply was
/// not self-contained, and said nothing about it.
///
/// A rule written out n times is a rule the (n+1)th site forgets, and this is
/// the (n+1)th site. The predicate is IDENTICAL at every one of them — *a
/// symlink at the final component is refused, never followed* — and only two
/// things vary: whether ABSENT is an admissible answer, and the sentence saying
/// why this caller needs a real directory. Those are the two arities and the
/// `requirement` parameter below, so a fifth site is a call rather than a
/// remembered rule.
///
/// The operator-named endpoints are deliberately NOT routed through this:
/// `restore_data_dir`'s target and `backup_data_dir`'s source are paths the
/// operator typed, and the source is instead CANONICALIZED once so that every
/// later open resolves the same physical directory. What this guards is the
/// artifact's own internal layout, which is this module's to lay out.
///
/// # This predicate lstats the FINAL COMPONENT ONLY
///
/// The sentence here read *"where no component may be a link to somewhere
/// else"*, and [`directory_state`] has never checked more than the last one. The
/// two agree only because of a fact about the current layout rather than about
/// this function: `cas` is the sole [`crate::durable_assets::CaptureRule::Tree`]
/// row this binary restores, its members are depth-2 (`<shard>/<hex>`), and this
/// module creates every intermediate level top-down through
/// [`create_real_directory`] — `<artifact>`, `stores/`, `trees/`, `trees/<name>`,
/// `trees/<name>/<shard>` — so each component IS checked, one call at a time, by
/// the caller that creates it. The sentence is narrowed to what the predicate
/// does, and the layout property is stated as the caller obligation it is.
///
/// # Nested tree members go through [`ProvenDir`], not this predicate
///
/// [`walk_tree_entries`] admits [`MAX_TREE_PATH_COMPONENTS`] levels, so a
/// SOURCE `cas/` holding `aa/bb/member` is an input the capture accepts. A
/// predicate that guards only `dst.parent()` leaves `aa` to be resolved by every
/// syscall and checked by none, and only [`verify_member_address`] has anything
/// to say about the shape — AFTER the bytes are written. Measured against that
/// form: a capture created a directory outside the artifact, wrote 300,000
/// bytes of an authoritative member onto an inode outside it, and truncated then
/// unlinked the file that was already there. See [`ProvenDir`].
///
/// Two mechanisms close it. [`ProvenDir`] is the `openat(2)` walk
/// from an `O_NOFOLLOW|O_DIRECTORY` handle — which is what also closes the TOCTOU
/// window noted on [`create_real_directory`] — and
/// [`verify_member_path_shape`] refuses a member path the addressing rule cannot
/// produce before the parent is created. Either alone closes the escape; they are independent on
/// purpose, because a
/// [`crate::durable_assets::TreeMemberAddressing::PathOpaque`] row has no shape
/// to check (its member paths are whatever the source directory holds) and is
/// therefore carried entirely by the walk.
///
/// **What still routes through this predicate**, and why it is still here: the
/// non-tree DIRECTORY positions — `<artifact>/stores`, `<artifact>/trees` on the
/// CAPTURE side, the restore journal's directory, and the source-side roots
/// [`discover_captured_trees`] validates. Each is a single component under a
/// prefix this module or the operator already owns, with no member path beneath
/// it, so the final-component predicate says everything there is to say. The
/// tree positions do not use it.
///
/// Intermediate components are unresolvable rather than checked on the READ
/// sides too: the restore-side `trees` / `trees/<tree>` positions are
/// [`ProvenDir::open_child`], not [`require_real_directory`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DirectoryState {
    /// Nothing exists at the path.
    Absent,
    /// A real directory whose final component is not a symlink.
    Real,
}

/// [`DirectoryState`] at `path`, refusing anything that is neither.
///
/// `stage` is `"backup"` or `"restore"`; `requirement` completes "… is not a
/// real directory; `<requirement>`".
///
/// # Errors
///
/// [`KataError::Storage`] if the path cannot be inspected, or resolves to a
/// symlink or a non-directory.
pub(super) fn directory_state(
    path: &Path,
    stage: &str,
    requirement: &str,
) -> KataResult<DirectoryState> {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(DirectoryState::Absent),
        Err(e) => {
            return Err(KataError::Storage(format!(
                "{stage}: inspect {} failed: {e}",
                path.display()
            )));
        }
    };
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(KataError::Storage(format!(
            "{stage}: {} is not a real directory; {requirement}",
            path.display()
        )));
    }
    Ok(DirectoryState::Real)
}

/// [`directory_state`] for a caller that also requires the directory to EXIST.
///
/// # Errors
///
/// As [`directory_state`], plus [`KataError::Storage`] when nothing is there.
pub(super) fn require_real_directory(
    path: &Path,
    stage: &str,
    requirement: &str,
) -> KataResult<()> {
    match directory_state(path, stage, requirement)? {
        DirectoryState::Real => Ok(()),
        DirectoryState::Absent => Err(KataError::Storage(format!(
            "{stage}: {} does not exist; {requirement}",
            path.display()
        ))),
    }
}

/// Create the directory at `path`, refusing whatever non-directory is already
/// there.
///
/// # `mkdir(2)` first, and only then the predicate
///
/// `create_dir_all` reports success for a symlink that resolves to a directory,
/// so a check afterwards inspects the link's TARGET, and a check before it is a
/// rule with a window in it. `mkdir(2)` never resolves the final
/// component: it returns `EEXIST` for a symlink rather than creating anything
/// through it. So the `Ok` arm below is a directory THIS call made, at the FINAL
/// COMPONENT it named, and the lstat predicate is demoted to deciding what an
/// EXISTING entry is.
///
/// **It binds the final component only.** `mkdir(2)` does not resolve its last
/// component and DOES resolve every one above it, so the parent is a PATH this
/// call walks, not a directory it holds. Whatever that path resolves to at the
/// instant of the `mkdir` is where the directory lands — which is how a symlink
/// at an intermediate component of a member's parent would put an authoritative
/// member's bytes outside the artifact. See [`ProvenDir`] for the form that has
/// no path to resolve.
///
/// **TOCTOU, stated rather than implied.** The `AlreadyExists` arm still lstats
/// and then hands the PATH to callers who open things underneath it, so a
/// same-instant swap between the two is not refused. That window is unreachable
/// for the threat this exists to stop — an obstruction PRE-PLACED in an artifact
/// directory before the run starts. Closing it needs the `openat(2)` walk
/// carrying directory file descriptors instead of paths, and that walk
/// ([`ProvenDir`]) carries every tree position; the callers left here
/// are single components under a prefix with nothing beneath them. The FILE
/// writes have no such window; see [`create_owned_file`].
///
/// A missing ANCESTOR is the one case that still falls back to `create_dir_all`,
/// and it is reachable at exactly one call site: `<out_dir>/stores`, whose parent
/// is the artifact path the OPERATOR typed and which `backup_data_dir` is
/// documented to create. That prefix is the operator-named carve-out
/// [`DirectoryState`] describes, and following a symlink inside it is required
/// rather than refused (`/tmp` and `/home` are links on real hosts). Every level
/// BELOW it is created top-down by this function.
///
/// # Errors
///
/// As [`directory_state`], plus [`KataError::Storage`] if the directory cannot
/// be created.
pub(super) fn create_real_directory(path: &Path, stage: &str, requirement: &str) -> KataResult<()> {
    match std::fs::create_dir(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            require_real_directory(path, stage, requirement)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let parent = path.parent().ok_or_else(|| {
                KataError::Storage(format!(
                    "{stage}: {} has no parent directory to create",
                    path.display()
                ))
            })?;
            std::fs::create_dir_all(parent).map_err(|e| {
                KataError::Storage(format!(
                    "{stage}: create_dir_all({}) failed: {e}",
                    parent.display()
                ))
            })?;
            match std::fs::create_dir(path) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    require_real_directory(path, stage, requirement)
                }
                Err(e) => Err(KataError::Storage(format!(
                    "{stage}: create_dir({}) failed: {e}",
                    path.display()
                ))),
            }
        }
        Err(e) => Err(KataError::Storage(format!(
            "{stage}: create_dir({}) failed: {e}",
            path.display()
        ))),
    }
}

/// Every position this module TOUCHES inside the artifact, the restore stage or
/// the restore target, and what a pre-placed obstruction at each one can do.
///
/// # THE QUESTION THAT GENERATED THIS LIST, so a reader can tell what it is not
///
/// > *Every position where this module OPENS, READS, WRITES, CREATES, RENAMES,
/// > REMOVES or STATS a path inside the ARTIFACT, the restore STAGE, or the
/// > restore TARGET.*
///
/// # IT IS INDEXED BY CALL SITE, not by POSITION
///
/// A table of POSITIONS misses a SECOND COMMAND at a position it already
/// carries: `<artifact>/`[`CONFIG_COPY_NAME`] is both read
/// ([`read_regular_file_bounded`]) and digested ([`preflight_restore_artifact`]),
/// and `<data_dir>/<database>` is written, activated, and read by the resume
/// probe. A reader checking a position table finds the position listed and
/// guarded while the second call site is not.
///
/// So the index is the CALL SITE. Every path-naming call in the module maps
/// to exactly one row, and a position reached by two commands gets two rows.
/// Mechanically:
///
/// ```text
/// # pass 1 — the raw calls (62 outside `mod tests`)
/// $ rg -n 'File::(open|create)|OpenOptions|std::fs::(read|write|copy|rename|remove_file|remove_dir_all|create_dir|create_dir_all|symlink_metadata|metadata|read_dir)|DirBuilder|rustix::fs::(openat|open|mkdirat|renameat|unlinkat)|\.exists\(\)|Connection::open' \
///      crates/core/src/store/backup.rs crates/core/src/store/backup/{capture,databases,directories,files,limits,manifest,proven_dir,restore,restore_journal,tier,tree_capture,tree_restore}.rs
///
/// # pass 2 — calls to this module's OWN path-naming helpers (115), because a
/// # helper is a call site's command too, and pass 1 alone attributes every
/// # position reached through `ProvenDir` to `ProvenDir` instead of the caller
/// $ rg -n '\b(create_real_directory|create_owned_file|claim_owned_path|remove_file_if_present|read_regular_file_bounded|read_bounded_handle|stage_regular_file|regular_source_metadata|validate_sqlite|validate_sqlite_header|durable_publish|fsync_dir|digest_reader|activate_staged_file|copy_staged_file|open_child_if_present|open_source_file|open_regular|rename_within|open_member_parents|require_real_directory|directory_state|reject_ambient_sidecars|validate_stores_directory|discover_databases|walk_tree_entries|vacuum_into|verify_captured_digest|ProvenDir::open)' \
///      crates/core/src/store/backup.rs crates/core/src/store/backup/{capture,databases,directories,files,limits,manifest,proven_dir,restore,restore_journal,tier,tree_capture,tree_restore}.rs
/// ```
///
/// **Pass 2 is the one that matters and is the one an eyeball derivation skips.**
/// Pass 1 sees `rustix::fs::openat` eight times, all of them inside `ProvenDir`,
/// and says nothing about WHICH positions reach them. The 115 hits of pass 2 are
/// what map a function to a position; the tables below are grouped by the
/// FUNCTION that makes the call, in source order, so a reader can walk the two
/// greps against the tables and find a row for every hit.
///
/// The `Command` column is what the position is actually reached by, verified
/// against the code rather than remembered: a row that names the wrong command
/// describes a guard the call site does not run.
///
/// # DIRECTORIES
///
/// | Call site | Position | Command | Guarded by |
/// |---|---|---|---|
/// | [`backup_data_dir_with_hooks`] | `<artifact>/stores` | `mkdir` | [`create_real_directory`] |
/// | [`backup_data_dir_with_hooks`] | `<artifact>/trees` | `mkdir` | [`create_real_directory`] |
/// | [`backup_data_dir_with_hooks`] | `<artifact>/stores`, `<artifact>/trees` (durability) | `open` + `fsync` | [`fsync_dir`]; read-only |
/// | [`capture_database`] | `<artifact>/stores` (digest + fsync of the tmp) | `open` (`O_NOFOLLOW`) | [`ProvenDir::open`] |
/// | [`discover_captured_trees`] | `<data_dir>/<tree>` (capture source) | `lstat` | [`directory_state`] |
/// | [`walk_tree_entries`] | `<data_dir>/<tree>/…` (capture source, below the root) | `read_dir` + `lstat` | itself; REFUSES a symlink at any level |
/// | [`capture_tree`] | `<artifact>/trees` | `open` (`O_NOFOLLOW`) | [`ProvenDir::open`] — final component ours, prefix the operator's |
/// | [`capture_tree`] | `<artifact>/trees/<tree>` | `mkdirat`+`openat` | [`ProvenDir::child`] |
/// | [`capture_tree`] | `<artifact>/trees/<tree>/<shard>` | `mkdirat`+`openat` | [`open_member_parents`] under [`ParentWalk::Create`] |
/// | [`TreeCapture::omitted_after_writing`] | `<artifact>/trees/<tree>` (removal of an omitted tree) | `remove_dir_all` | resolves no final component; best-effort by design |
/// | [`preflight_restore_artifact`] | `<artifact>` (read) | `open` (`O_DIRECTORY`, operator-typed) | [`ProvenDir::open_operator_root`] |
/// | [`preflight_restore_artifact`] | `<artifact>/stores` (digest walk) | `openat` | [`ProvenDir::open_child`] |
/// | [`validate_stores_directory`] | `<artifact>/stores` (inventory) | `lstat` + `read_dir` | itself; two call sites in [`preflight_and_stage_restore`], one in [`preflight_restore_artifact`] |
/// | [`RestoreStage::create`] | `<stage>` (private restore stage root) | `mkdir` with a fresh nonce | refuses an existing entry of ANY type by construction, and retries |
/// | [`RestoreStage::create`] | `<stage>/stores` | `mkdir` | a fresh `0700` directory this process just made, so `mkdir(2)` on a single component under it is the whole check |
/// | [`RestoreStage`]`::drop` | `<stage>` (drop) | `remove_dir_all` | resolves no final component; best-effort cleanup |
/// | [`preflight_and_stage_restore`] | `<stage>` (digest walk) | `open` (`O_NOFOLLOW`) | [`ProvenDir::open`] |
/// | [`preflight_and_stage_restore`] | `<stage>/stores` (digest walk) | `openat` | [`ProvenDir::open_child`] |
/// | [`verify_captured_tree_sources`] | `<artifact>` (read) | `open` (`O_DIRECTORY`, operator-typed) | [`ProvenDir::open_operator_root`] |
/// | [`verify_captured_tree_sources`] | `<artifact>/trees`, `<artifact>/trees/<tree>` (read) | `openat` | [`ProvenDir::open_child`] |
/// | [`verify_captured_tree_sources`] | `<artifact>/trees/<tree>/<shard>` (read) | `openat` | [`open_member_parents`] under [`ParentWalk::Existing`] |
/// | [`activate_captured_tree`] | `<artifact>` (read) | `open` (`O_DIRECTORY`, operator-typed) | [`ProvenDir::open_operator_root`] |
/// | [`activate_captured_tree`] | `<artifact>/trees`, `<artifact>/trees/<tree>` (read) | `openat` | [`ProvenDir::open_child`] |
/// | [`activate_captured_tree`] | `<artifact>/trees/<tree>/<shard>` (read) | `openat` | [`open_member_parents`] under [`ParentWalk::Existing`] |
/// | [`activate_captured_tree`] | `<data_dir>` (restore target) | `open` (`O_DIRECTORY`, operator-typed) | [`ProvenDir::open_operator_root`] |
/// | [`activate_captured_tree`] | `<data_dir>/<tree>` (restore target) | `mkdirat`+`openat` | [`ProvenDir::child`] |
/// | [`activate_captured_tree`] | `<data_dir>/<tree>/<shard>` (restore target) | `mkdirat`+`openat` | [`open_member_parents`] under [`ParentWalk::Create`] |
/// | [`activate_captured_tree`] | `<data_dir>`, `<data_dir>/<tree>`, each `<shard>` (durability) | `fsync` on the PROVEN descriptor | [`ProvenDir::sync`] |
/// | [`restore_data_dir_with_hooks`] | `<data_dir>` (create) | `create_dir_all` | resolves every component; operator-typed target ([`DirectoryState`]'s carve-out) |
/// | [`restore_data_dir_with_hooks`] | `<data_dir>` (resume probe root) | `open` (`O_DIRECTORY`, operator-typed) | [`ProvenDir::open_operator_root`] |
/// | [`restore_data_dir_with_hooks`] | `<config parent>` (create) | `create_dir_all` | operator-typed destination |
/// | [`load_or_reset_restore_journal`] | `<data_dir>` (journal read root) | `open` (`O_DIRECTORY`, operator-typed) | [`ProvenDir::open_operator_root`] |
/// | [`load_or_reset_restore_journal`] | `<data_dir>/`[`RESTORE_JOURNAL_SUBDIR`] (read) | `openat` (`O_NOFOLLOW`) | [`ProvenDir::open_child_if_present`] — absence is "no journal", a link is a refusal |
/// | [`record_activation`] | `<data_dir>/`[`RESTORE_JOURNAL_SUBDIR`] (create) | `mkdir` | [`create_real_directory`] |
/// | [`record_activation`] | `<data_dir>/`[`RESTORE_JOURNAL_SUBDIR`] (durability) | `open` + `fsync` | [`fsync_dir`] via [`durable_publish`] |
/// | [`clear_restore_journal`] | `<data_dir>/`[`RESTORE_JOURNAL_SUBDIR`] (durability) | `open` + `fsync` | [`fsync_dir`] |
/// | [`activate_staged_file`] | `<data_dir>` (durability) | `open` + `fsync` | [`fsync_dir`] |
/// | [`durable_publish`] | `<artifact>`, `<data_dir>/`[`RESTORE_JOURNAL_SUBDIR`] (durability) | `open` + `fsync` | [`fsync_dir`] |
///
/// The `mkdirat`+`openat` and `openat` rows are the tree positions. A
/// path-based `mkdir` or `open` binds its FINAL component and RESOLVES
/// everything above it, which is why a symlink at an intermediate component of a
/// member's parent reached outside the artifact on the write sides and read from
/// outside it on the read sides. See [`ProvenDir`].
///
/// `<stage>/stores` is a bare `std::fs::create_dir` in [`RestoreStage::create`]:
/// exactly the kind of position a hand-maintained table loses, so it has a row.
///
/// # FILES
///
/// | Call site | Position | Command | Guarded by |
/// |---|---|---|---|
/// | [`capture_tree`] | `<data_dir>/<tree>/…/<member>` (capture source, read) | `lstat` then `open` | the walk above; the same-path race is the `NotFound`-continue arm |
/// | [`capture_tree`] | `<data_dir>/<tree>/…/<member>` (capture source, race re-probe) | `exists` | resolves; it only decides `continue` vs. report, never what is written. DECLARED below |
/// | [`copy_hashing`] | `<artifact>/trees/<tree>/<shard>/<member>.capture-tmp` | `openat` (`O_NOFOLLOW`) | [`ProvenDir::create_owned_file`] |
/// | [`capture_tree`] | `<artifact>/trees/<tree>/<shard>/<member>` (publish) | `renameat` | [`ProvenDir::rename_within`] — neither operand's final component is resolved |
/// | [`capture_tree`] | `<artifact>/trees/<tree>/<shard>/<member>.capture-tmp` (cleanup, 5 sites) | `unlinkat` | [`ProvenDir::remove_file`] |
/// | [`verify_member_address`] | `<artifact>/trees/<tree>/<shard>/<member>` (address derivation) | `openat` (`O_NOFOLLOW`) | [`ProvenDir::open_source_file`]; a NARROWING, not a closed hole — see its doc |
/// | [`vacuum_into`] | `<artifact>/stores/<database>.capture-tmp` (claim) | `open` (`O_NOFOLLOW`) then `unlink` | [`claim_owned_path`] |
/// | [`vacuum_into`] | `<artifact>/stores/<database>.capture-tmp` (SQLite's write) | SQLite's own `open` | [`claim_owned_path`] — see below |
/// | [`vacuum_into`] | `<artifact>/stores/<database>.capture-tmp-journal` | SQLite's own `open` | **not kata's** — see below |
/// | [`capture_database`] | `<artifact>/stores/<database>.capture-tmp` (size + digest + fsync) | `openat` (`O_NOFOLLOW`), then `fstat`/`read`/`fsync` on THAT descriptor | [`ProvenDir::open_source_file`] + [`digest_reader`] |
/// | [`validate_sqlite_header`] | `<artifact>/stores/<database>.capture-tmp` (SQLite header probe) | `lstat` then `open` | [`regular_source_metadata`]. DECLARED below |
/// | [`capture_database`] | `<artifact>/stores/<database>.capture-tmp` -> `<artifact>/stores/<database>` (publish) | `rename` | destination's final component is not resolved, so an obstruction there is DESTROYED rather than followed |
/// | [`capture_database`] | `<artifact>/stores/<database>.capture-tmp` (cleanup, 3 sites) | `remove_file` | resolves no final component |
/// | [`durable_publish`] | `<artifact>/`[`MANIFEST_NAME`]`.restore-tmp` / [`CONFIG_COPY_NAME`]`.restore-tmp` | `open` (`O_NOFOLLOW`) | [`create_owned_file`] |
/// | [`durable_publish`] | `<artifact>/`[`MANIFEST_NAME`] / [`CONFIG_COPY_NAME`] (publish) | `rename` | as the `stores` publish row |
/// | [`durable_publish`] | the same `.restore-tmp` names (cleanup, 2 sites) | `remove_file` | resolves no final component |
/// | [`read_manifest`] | `<artifact>/`[`MANIFEST_NAME`] (content) | `lstat` then `open` | [`read_regular_file_bounded`] via [`regular_source_metadata`]. DECLARED below |
/// | [`validate_bundled_config`] | `<artifact>/`[`CONFIG_COPY_NAME`] or `<stage>/`[`CONFIG_COPY_NAME`] (content) | `lstat` then `open` | same. DECLARED below |
/// | [`preflight_restore_artifact`] | `<artifact>/stores/<database>` (size, twice: before and after) | `lstat` | [`regular_source_metadata`] + [`same_file_snapshot`] |
/// | [`preflight_restore_artifact`] | `<artifact>/stores/<database>` (SQLite probe) | `lstat` then `open` | [`validate_sqlite_header`]. DECLARED below |
/// | [`preflight_restore_artifact`] | `<artifact>/stores/<database>` (DIGEST) | `openat` (`O_NOFOLLOW`) | [`ProvenDir::open_source_file`] + [`verify_captured_digest`] |
/// | [`preflight_restore_artifact`] | `<artifact>/`[`CONFIG_COPY_NAME`] (DIGEST) | `openat` (`O_NOFOLLOW`) | same; never a bare `File::open` — see [`digest_reader`] |
/// | [`reject_ambient_sidecars`] | `<artifact>/stores/<database><sidecar>` (stat) | `lstat` | itself; refuses `-wal`/`-shm`/`-journal` beside a captured database |
/// | [`stage_regular_file`] | `<artifact>/stores/<database>` / `<artifact>/`[`CONFIG_COPY_NAME`] (read) | `lstat` then `open` | [`regular_source_metadata`] + [`validate_opened_source`]. DECLARED below |
/// | [`stage_regular_file`] | `<stage>/stores/<database>` / `<stage>/`[`CONFIG_COPY_NAME`] (write) | `open` (`create_new`) | into a private `0700` directory |
/// | [`preflight_and_stage_restore`] | `<stage>/stores/<database>` / `<stage>/`[`CONFIG_COPY_NAME`] (DIGEST) | `openat` (`O_NOFOLLOW`) | [`ProvenDir::open_source_file`] + [`verify_captured_digest`] |
/// | [`verify_captured_tree_sources`] | `<artifact>/trees/<tree>/<shard>/<member>` (read + digest) | `openat` (`O_NOFOLLOW`) | [`ProvenDir::open_source_file`] + [`digest_reader`] |
/// | [`activate_captured_tree`] | `<data_dir>/<tree>/<shard>/<member>` (resume probe, read) | `openat` (`O_NOFOLLOW`) | [`ProvenDir::open_regular`] + [`digest_reader`] |
/// | [`activate_captured_tree`] | `<artifact>/trees/<tree>/<shard>/<member>` (copy source) | `openat` (`O_NOFOLLOW`) | [`ProvenDir::open_source_file`] |
/// | [`copy_hashing`] | `<data_dir>/<tree>/<shard>/<member>.restore-tmp` | `openat` (`O_NOFOLLOW`) | [`ProvenDir::create_owned_file`] |
/// | [`activate_captured_tree`] | `<data_dir>/<tree>/<shard>/<member>.restore-tmp` -> `<member>` (activate) | `renameat` | [`ProvenDir::rename_within`] |
/// | [`activate_captured_tree`] | the same `.restore-tmp` (cleanup, 5 sites) | `unlinkat` | [`ProvenDir::remove_file`] |
/// | [`journal_records_activation`] | `<data_dir>/<database>` (resume probe, read + DIGEST) | `openat` (`O_NOFOLLOW`) | [`ProvenDir::open_regular`] + [`digest_reader`]; never `exists` + a bare `File::open` |
/// | [`restore_data_dir_with_hooks`] | `<data_dir>/<database><sidecar>` (removal) | `remove_file` | clearing `-wal`/`-shm` beside a replaced database; resolves no final component |
/// | [`activate_staged_file`] | `<stage>/…` (read) | `open` | inside a private `0700` directory this process created |
/// | [`activate_staged_file`] | `<data_dir>/<database>.restore-tmp` | `open` (`O_NOFOLLOW`) | [`create_owned_file`] |
/// | [`activate_staged_file`] | `<data_dir>/<database>.restore-tmp` -> `<data_dir>/<database>` (activate) | `rename` | as the publish rows |
/// | [`activate_staged_file`] | the same `.restore-tmp` (cleanup, 3 sites) | `remove_file` | resolves no final component |
/// | [`copy_staged_file`] | `<data_dir>/<database>` (cheap tier) | `remove_file` then `open` (`create_new`) | `O_CREAT\|O_EXCL` refuses symlink, hardlink and FIFO alike |
/// | [`load_or_reset_restore_journal`] | `<data_dir>/`[`RESTORE_JOURNAL_SUBDIR`]`/`[`RESTORE_JOURNAL_NAME`] (read) | `openat` (`O_NOFOLLOW`) | [`ProvenDir::open_regular`] + [`read_bounded_handle`]; bounded, never a bare `std::fs::read` |
/// | [`durable_publish`] | `<data_dir>/`[`RESTORE_JOURNAL_SUBDIR`]`/`[`RESTORE_JOURNAL_NAME`]`.restore-tmp` | `open` (`O_NOFOLLOW`) | [`create_owned_file`] |
/// | [`clear_restore_journal`] | `<data_dir>/`[`RESTORE_JOURNAL_SUBDIR`]`/`[`RESTORE_JOURNAL_NAME`] (removal) | `remove_file` | resolves no final component |
/// | [`discover_databases`] | `<data_dir>` (capture inventory) | `read_dir` | the operator's own data directory; the walk classifies, it does not open |
///
/// The obstruction each write position admits without its guard is the same
/// three every time — symlink, hardlink, FIFO — which is why the mechanism is
/// one function ([`create_owned_file`]) rather than a flag at each site, and why
/// `every_file_the_artifact_writes_refuses_a_pre_placed_obstruction` drives the
/// seven reachable staging positions against all three — including the CONFIG
/// row, which needs a bundled config to be reached at all and so is easy to
/// leave enumerated and undriven while the loop stays green.
///
/// The `rename` / `remove_file` rows are here because the QUESTION asks for
/// them, not because they need a guard: neither call resolves its final
/// component, so both are answered by the "already safe by their own command"
/// section below. Listing them is what stops the next reader concluding a
/// position is absent from the table because it is unreachable.
///
/// # DECLARED LIMITS
///
/// What the call-site derivation surfaced and the module does NOT close, each
/// with its command, what it does not protect against, and the measurement.
/// Every item below is reachable, is described rather than fixed, and says what
/// evidence would change that.
///
/// 1. **`lstat`-then-`open` survives at five call sites**, all of them on
///    `<artifact>` metadata and databases: [`read_manifest`] and
///    [`validate_bundled_config`] (via [`read_regular_file_bounded`]),
///    [`stage_regular_file`] on both source kinds, [`validate_sqlite_header`],
///    and [`preflight_restore_artifact`]'s size probes. The window is between
///    the `lstat` and the `open`, and it is NARROWED, not closed:
///    [`validate_opened_source`] re-checks `dev`/`ino`/`nlink`/type on the
///    OPENED descriptor and [`revalidate_source_after_read`] `lstat`s again
///    afterwards, so a swap is detected — but a swap to a **reader-less FIFO**
///    between the two calls still BLOCKS in `open(2)` before any of that runs,
///    because none of these carries `O_NONBLOCK`. [`ProvenDir::open_source_file`]
///    does, which is why the digest positions moved to it and these have not:
///    they need the `<artifact>/stores` parent proven at four more call sites,
///    which is a bigger change than should land unmeasured.
/// 2. **[`capture_tree`]'s SOURCE members are read by path**, under
///    [`walk_tree_entries`]'s `read_dir`+`lstat` walk rather than under a
///    descriptor. This is the operator's live data directory, not an artifact,
///    and the walk that produced the list refuses a symlink at every level — but
///    the `lstat` and the `File::open` are two resolutions of the same path, and
///    the `if !src.exists()` race re-probe after a failed copy is a third.
///    Nothing an attacker places there is more authoritative than the data
///    directory they already own, which is why this ranks below (1).
/// 3. **The descriptor reserve does not model the CALLER.**
///    [`TREE_MEMBER_DIRECTORY_RESERVE`] is 32, derived from a measured walk
///    overhead of 8 (capture) / 9 (preflight) / 10 (restore) descriptors in a
///    test process holding four. An in-process `kata serve` holds a SQLite pool,
///    a tokio reactor and every worker's pipes, and this constant sees none of
///    them: a caller holding more than `soft_limit - budget - 32` descriptors
///    can still reach `EMFILE` inside the walk. Raising the reserve is what
///    REFUSED a legitimate 222-shard capture at `ulimit -n 282` whose real peak
///    is 230, so the number is not moved without a measurement of a real
///    in-process caller.
/// 4. **[`RestoreStage`]'s own layout is `mkdir`/`create_new` by path**, not
///    `mkdirat`. The stage root is a fresh `0700` directory with a per-process
///    nonce and the parent is the operator's `TMPDIR`, so the exposure is a
///    same-uid race inside a directory this process just created; the digests
///    over the staged bytes DO go through [`ProvenDir`] now.
///
/// # Why this list is in the code
///
/// Guarding every DIRECTORY position is not enough: an artifact escapes through
/// a FILE too. A dangling symlink at
/// `<artifact>/trees/cas/<shard>/<hex>.capture-tmp` followed by a path-based
/// `File::create` writes the member somewhere else, and `rename(2)` — which does
/// not follow symlinks — then moves THE LINK into the artifact. Measured against
/// that form, the capture returned `Ok` with an [`CapturedTree::entry_digest`]
/// identical to the honest capture of the same fixture. No check over the
/// artifact can distinguish them, because as far as the manifest is concerned
/// nothing is wrong; the bytes are simply somewhere else.
///
/// A list of positions that lives only in someone's head grows a hole the
/// moment a new kind of position (a staging file, not a directory) appears. The
/// enumeration is written down here, derived from `grep`ing the module for every
/// command that creates or replaces something, so the next position is added to
/// a list that exists.
///
/// The enumeration is necessary and not sufficient. Every row here is a leaf,
/// and every guard binds a leaf; the components BETWEEN the artifact root and
/// the leaf are resolved by the syscalls. The answer to those is not another
/// row — it is [`ProvenDir`], which makes the intermediate components
/// unresolvable rather than checked, on the write sides and the READ sides
/// alike.
///
/// # FILES already safe by their own command, and why each is
///
/// * `<artifact>/stores/<database>.capture-tmp` — SQLite's `VACUUM INTO`, whose `open(2)`
///   this module cannot pass flags to. [`vacuum_into`] runs [`claim_owned_path`], which is
///   this same open followed by an `unlink(2)`, so the refusal is identical and only the
///   TOCTOU differs (one `unlink`-to-`open` gap, stated there). An `if path.exists()` guard
///   would not do: it is FALSE for a dangling symlink and skips the removal at precisely
///   the input that needs it.
/// * `<artifact>/stores/<database>.capture-tmp-journal` — SQLite's rollback
///   journal for that same `VACUUM INTO`, and **the one position in the artifact
///   whose guarantee is not kata's**. Nothing in this module names the file, so
///   [`claim_owned_path`] never sees it and no flag of ours reaches it. It is
///   safe because `libsqlite3-sys` 0.39.1 vendors SQLite 3.54.1, whose
///   `unixOpen` ORs `O_NOFOLLOW` into `openFlags` for every file it opens
///   (`sqlite3.c:47326`). Measured: a dangling symlink there fails the capture
///   and writes nothing through the link
///   (`the_sqlite_journal_beside_a_staged_database_is_guarded_by_sqlite_and_not_by_kata`,
///   which also asserts the capture REACHES the position so the arm cannot pass
///   vacuously). A SQLite upgrade that dropped the flag reopens this position,
///   and that test is the only thing in this repository that would notice.
/// * `<data_dir>/<database>` and `<data_dir>/`[`CONFIG_COPY_NAME`] on the cheap
///   tier — [`copy_staged_file`] unlinks and then opens `create_new`, i.e.
///   `O_CREAT|O_EXCL`, which refuses a symlink, a hardlink and a FIFO alike.
/// * `<stage>/stores/<database>` — [`stage_regular_file`] opens `create_new` into
///   a private `0700` directory this process just made under a unique nonce.
/// * Every `rename(2)` — the destination is replaced atomically and neither
///   operand's final component is resolved, so a symlink at the target is
///   DESTROYED rather than followed. This is exactly why the staging-file escape
///   was invisible: the link moved INTO the artifact.
/// * Every `remove_file`/`remove_dir_all` — neither resolves the final component.
///
/// # Positions this module writes that are NOT part of its own layout
///
/// Listed rather than omitted, so a reader can tell "considered and out of
/// scope" from "not enumerated":
///
/// * `<data_dir>` and `<out_dir>` THEMSELVES — the roots, which the operator
///   typed. Following a link inside an operator-named prefix is REQUIRED rather
///   than refused (`/tmp` and `/home` are links on real hosts); see
///   [`DirectoryState`].
/// * `restore_config_to`'s parent directory, created by
///   [`restore_data_dir_with_hooks`]. Also operator-typed; the config file at the
///   end of it lands through [`activate_staged_file`] and is therefore covered.
///
/// # The mechanism, and why `O_NOFOLLOW` and not `create_new`
///
/// `create_new` (`O_CREAT|O_EXCL`) refuses a symlink by construction too, and it
/// would ALSO refuse every legitimate resume: `backup_data_dir` is documented
/// idempotent to one `out_dir` and [`activate_staged_file`] says in its own body
/// that refusing because a crash left a `.restore-tmp` is a restore that cannot
/// resume. `O_NOFOLLOW` constrains the final component's TYPE without
/// constraining its EXISTENCE, so residue is replaced and a link is refused.
///
/// `O_NOFOLLOW` alone is not enough, and the two extra checks are the reason this
/// is one function rather than a flag at six call sites:
///
/// * a **hardlink** is a directory entry, not a link object, so `O_NOFOLLOW`
///   admits it and the write reaches an inode named somewhere else; `st_nlink`
///   on the OPENED descriptor is what refuses it;
/// * a **FIFO** is not a symlink either, and `open(2)` for writing on one with no
///   reader BLOCKS FOREVER — an availability fault, and the worst kind, since a
///   hung `kata backup` reports nothing at all. Measured: an
///   `O_WRONLY|O_CREAT|O_TRUNC` open on a reader-less FIFO did not return inside
///   a 5s budget, while adding `O_NOFOLLOW|O_NONBLOCK` returned `ENXIO` (errno 6)
///   at once — and on a dangling symlink, `ELOOP` (errno 40). The `is_file()`
///   check turns a device node or socket into a refusal. `O_NONBLOCK` is then
///   CLEARED before the descriptor is returned: its job was the open, every
///   caller writes with `write_all` or `io::copy`, and neither retries an
///   `EAGAIN`.
///
/// All three checks are made on the FILE DESCRIPTOR the write will use, not on
/// the path, so unlike [`create_real_directory`] there is no window between the
/// check and the write.
///
/// **`O_NOFOLLOW` binds the final component and nothing above it**, which is the
/// half this section did not say. For a leaf directly under a directory this
/// module owns that is the whole story; for a member at
/// `<shard>/<hex>.capture-tmp` it is not, because `<shard>` sits between the
/// proven root and the leaf and `open(2)` resolves it. That is why the tree
/// positions go through [`ProvenDir::create_owned_file`], whose `openat(2)` takes
/// a SINGLE COMPONENT relative to a descriptor — leaving no intermediate
/// component to resolve — and re-uses [`own_opened_file`] so the three checks
/// and the post-check truncation are the same code, not a second copy of the
/// rule.
///
/// **`O_TRUNC` is deliberately NOT among the flags**: `open(2)` applies `O_TRUNC`
/// before returning, so truncating at open would refuse the hardlink arm with
/// the right message and ALREADY have emptied the inode on the other end of it.
/// The refusal would destroy a file outside the artifact. The truncation
/// is a `set_len(0)` on the descriptor after the checks pass.
///
/// # Errors
///
/// [`KataError::Storage`] if the path resolves to anything but a regular file
/// this process owns outright, or if it cannot be created.
pub(super) fn create_owned_file(path: &Path, stage: &str, requirement: &str) -> KataResult<File> {
    // NOT `.truncate(true)`. `O_TRUNC` is applied by `open(2)` itself, BEFORE any
    // check this function can make, so it would refuse a hardlink correctly and
    // have already emptied the inode on the other end of it — turning a refused
    // write into a destroyed file outside the artifact. The
    // truncation happens below, on the descriptor, once the checks have passed;
    // `ftruncate(2)` resolves no path.
    let mut options = OpenOptions::new();
    options.write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    // Off unix there is no `O_NOFOLLOW` to hand `open`, so the refusal degrades
    // from a mechanism to a PREDICATE with a check-to-open window — stated here
    // rather than left as a silent difference in guarantee between targets. The
    // `nlink`/`is_file` checks below still run on the descriptor.
    #[cfg(not(unix))]
    if let Ok(existing) = std::fs::symlink_metadata(path)
        && (existing.file_type().is_symlink() || !existing.is_file())
    {
        return Err(KataError::Storage(format!(
            "{stage}: {} is not a real regular file; {requirement}",
            path.display()
        )));
    }
    let file = options.open(path).map_err(|e| {
        KataError::Storage(format!(
            "{stage}: create {} failed: {e}; {requirement}",
            path.display()
        ))
    })?;
    own_opened_file(file, path, stage, requirement)
}

/// The three descriptor checks and the truncation, on a descriptor a caller has
/// already opened with the flags [`create_owned_file`] documents.
///
/// Split out so the `openat(2)` form ([`ProvenDir::create_owned_file`]) runs the
/// SAME checks as the path form rather than a copy of them: `path` is used for
/// rendering only — every check below is `fstat`/`fcntl`/`ftruncate` on the
/// descriptor, which resolves nothing.
///
/// # Errors
///
/// As [`create_owned_file`].
pub(super) fn own_opened_file(
    file: File,
    path: &Path,
    stage: &str,
    requirement: &str,
) -> KataResult<File> {
    let opened = file.metadata().map_err(|e| {
        KataError::Storage(format!(
            "{stage}: inspect created {} failed: {e}",
            path.display()
        ))
    })?;
    if !opened.is_file() {
        return Err(KataError::Storage(format!(
            "{stage}: {} is not a real regular file; {requirement}",
            path.display()
        )));
    }
    #[cfg(unix)]
    if opened.nlink() != 1 {
        return Err(KataError::Storage(format!(
            "{stage}: {} is a hard link to an inode with {} names; {requirement}",
            path.display(),
            opened.nlink()
        )));
    }
    // `O_NONBLOCK` did its ENTIRE job at `open`: it is what turns a reader-less
    // FIFO from a permanent hang into `ENXIO`. The descriptor that reaches this
    // line has been proven a singly-linked regular file, so the flag now has no
    // job at all and is pure liability — `io::copy` specializes `File -> File`
    // onto `copy_file_range`/`sendfile`, and `write_all` retries only on
    // `Interrupted`, so an `EAGAIN` from either would surface as a capture or
    // restore failure with no cause an operator could act on. On Linux an 8 MiB
    // `write` and a `copy_file_range` to a non-blocking regular file both
    // complete normally (measured), so clearing the flag puts the descriptor
    // back the way the rest of the module expects to find it rather than
    // relying on leaving it on happening to be harmless.
    #[cfg(unix)]
    {
        let flags = rustix::fs::fcntl_getfl(&file).map_err(|e| {
            KataError::Storage(format!(
                "{stage}: read open flags of {} failed: {e}",
                path.display()
            ))
        })?;
        rustix::fs::fcntl_setfl(&file, flags - rustix::fs::OFlags::NONBLOCK).map_err(|e| {
            KataError::Storage(format!(
                "{stage}: clear O_NONBLOCK on {} failed: {e}",
                path.display()
            ))
        })?;
    }
    file.set_len(0).map_err(|e| {
        KataError::Storage(format!("{stage}: truncate {} failed: {e}", path.display()))
    })?;
    Ok(file)
}

/// `remove_file` that treats an absent path as success.
///
/// `unlink(2)` never resolves the final component, so this removes a symlink, a
/// FIFO or a device node rather than writing through one.
fn remove_file_if_present(path: &Path, stage: &str, label: &str) -> KataResult<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(KataError::Storage(format!(
            "{stage}: remove {label} {} failed: {e}",
            path.display()
        ))),
    }
}

/// Prove `path` is a name THIS process may write a plain file at, and then leave
/// it free for a writer that takes no `open(2)` flags from us.
///
/// [`vacuum_into`] is that writer: SQLite opens the `VACUUM INTO` destination
/// itself, so `O_NOFOLLOW` cannot be handed to it. Rather than settle for an
/// `lstat` predicate at the one position the mechanism cannot reach, this runs
/// the SAME [`create_owned_file`] open — whose flags refuse a symlink (`ELOOP`)
/// and a reader-less FIFO (`ENXIO`) outright, and whose descriptor checks refuse
/// a hard link, a device node and a socket — and then `unlink(2)`s the empty file
/// it just created, so SQLite's open lands on a free name.
///
/// **The residual window is one `unlink`-to-`open` gap** and is stated rather
/// than papered over: a concurrent writer could re-plant an obstruction inside
/// it. It is unreachable for the threat this exists to stop, which is something
/// left in an artifact directory BEFORE the capture starts, and it is strictly
/// smaller than the `if path.exists()` guard this replaces — that one RESOLVED
/// the path, answered `false` for a dangling symlink, and skipped the removal at
/// exactly the input that needed it, so SQLite created the database through the
/// link and `rename(2)` moved the link into the artifact.
pub(super) fn claim_owned_path(path: &Path, stage: &str, requirement: &str) -> KataResult<()> {
    drop(create_owned_file(path, stage, requirement)?);
    remove_file_if_present(path, stage, "claimed staging path")
}
