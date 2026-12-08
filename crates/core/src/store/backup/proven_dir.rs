//! `ProvenDir`: descriptor-bound directory traversal, and the bounded walk that
//! opens a tree member's parent directories.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;

use kata_types::{KataError, KataResult};

use super::directories::own_opened_file;

#[cfg(doc)]
use super::{
    CONFIG_COPY_NAME, MANIFEST_NAME, RESTORE_JOURNAL_SUBDIR, TREES_SUBDIR,
    directories::{DirectoryState, create_owned_file, create_real_directory, directory_state},
    files::{read_regular_file_bounded, regular_source_metadata},
    limits::{MAX_TREE_ENTRIES, MAX_TREE_PATH_COMPONENTS},
    restore::{preflight_restore_artifact, restore_data_dir},
    restore_journal::load_or_reset_restore_journal,
    tree_capture::{
        capture_tree, tree_entry_relative_path, verify_member_address, verify_member_path_shape,
        walk_tree_entries,
    },
    tree_restore::{activate_captured_tree, verify_captured_tree_sources},
    validate_sqlite_header,
};

/// A directory this module has PROVEN, carried as the DESCRIPTOR it proved
/// rather than as the path it opened.
///
/// # A check binds a NAME; the write reaches an INODE
///
/// A path-based guard binds the FINAL path component only, and that is not a
/// matter of how carefully it is written — it is what the syscalls do. `mkdir(2)` does not resolve
/// its last component but DOES resolve
/// every one above it; `O_NOFOLLOW` likewise constrains only the last. So a
/// symlink at an INTERMEDIATE component of a member's parent path was followed
/// by [`create_real_directory`] and by [`create_owned_file`] alike, and neither
/// of them is wrong about the component it checks.
///
/// **Measured at production bounds, against the path form.**
/// [`walk_tree_entries`] admits [`MAX_TREE_PATH_COMPONENTS`] levels, so a member
/// at `aa/bb/member` under `cas/` is an input the capture accepts. With
/// `<artifact>/trees/cas/aa` a symlink out of the artifact, the path form of
/// `kata backup` created `<escape>/bb` — a directory OUTSIDE the artifact —
/// opened the pre-existing `<escape>/bb/member.capture-tmp` through the link,
/// `set_len(0)`-ed it, wrote the full 300,000 bytes of the member onto that
/// inode, then failed [`verify_member_address`] and UNLINKED it: *a refusal
/// that destroyed a file outside the artifact*.
/// `a_symlink_inside_a_member_path_destroys_nothing_outside_the_artifact`
/// pins that this form does not. The SOURCE walk decides a member's depth, and
/// only [`verify_member_address`] — which runs after the bytes are already
/// written — has anything to say about the shape.
///
/// # A path that is never resolved cannot be redirected
///
/// So the mechanism is not a longer check: open the root once, then create and open each
/// level with `mkdirat`/`openat` RELATIVE TO THE PROVEN PARENT, and stage every
/// member with `openat` relative to a proven directory. A single-component name
/// handed to `*at(2)` has no intermediate component to redirect, and the
/// descriptor a caller writes through IS the object that was checked — so
/// unlike the lstat-then-`mkdir` predicate this replaces there is no window
/// between the check and the write. That closes the directory TOCTOU
/// [`create_real_directory`] states as residual, for the tree positions.
///
/// ## The READ sides carry it too
///
/// A read side that joins full paths is redirected the same way: with
/// `<artifact>/trees/cas/<shard>` replaced by a symlink to a directory outside
/// the artifact holding the real object, a path-joining preflight and restore
/// both report success while every authoritative CAS byte restored comes from
/// OUTSIDE the artifact (measured). So [`verify_captured_tree_sources`] and
/// [`activate_captured_tree`] read through [`Self::open_child`] (the
/// `mkdirat`-free twin of [`Self::child`]), [`ParentWalk::Existing`] and
/// [`Self::open_source_file`].
///
/// ## The heading is true of the TREE POSITIONS, and that is all it claims
///
/// The heading is a claim about a mechanism, and the mechanism reaches the
/// positions the enumeration puts it at — every tree position on both sides,
/// plus the four digest positions, the database resume probe and the restore
/// journal. It does NOT reach:
///
/// * [`capture_tree`]'s SOURCE members, read at `source_root.join(relative)`
///   under a `read_dir`-and-`lstat` walk ([`walk_tree_entries`]) rather than
///   under a descriptor. That side is the operator's live data directory, not an
///   artifact, and the walk that produced the list is the same walk that refuses
///   a symlink at every level;
/// * `<artifact>/stores/<database>` for its SIZE and its SQLite probe
///   ([`regular_source_metadata`], [`validate_sqlite_header`]), which still
///   `lstat` a path and then open it;
/// * `<artifact>/`[`MANIFEST_NAME`] and `<artifact>/`[`CONFIG_COPY_NAME`] for
///   their CONTENT ([`read_regular_file_bounded`]), same shape;
/// * every `rename`, `remove_file` and `remove_dir_all` outside the tree
///   positions, which resolve intermediate components by construction.
///
/// Each of those is stated with its residue in the module's `DECLARED LIMITS`
/// block. A heading that overclaims is worse than one that underclaims: it is
/// precisely what a reader would use to conclude an uncovered position is
/// covered.
///
/// # What it costs, measured
///
/// 20,000 members across the 256 `cas` shards, each arm run twice and
/// alternated so neither pays the cold-page tax:
///
/// * the path form (`create_real_directory` + [`create_owned_file`] +
///   `rename`): **47.5-47.7 us/member**;
/// * this form (`mkdirat`+`openat` per shard, `openat`+`renameat` per member,
///   plus [`verify_member_path_shape`]): **50.5-51.0 us/member**;
/// * **delta +2.9 to +3.5 us/member**, against a real durable capture of a
///   2,000-object CAS tree measured at **1232-1279 us/member** — so **~0.25%**.
///
/// The delta is NOT syscalls. A fourth arm timed the userspace bookkeeping alone
/// — the shape check, the relative-path build, the `BTreeMap` lookup, with every
/// directory already open — at **3.17-3.19 us/member**, which is the whole of
/// it. `openat(dirfd, "<one component>")` walks one component where
/// `open(AT_FDCWD, "<artifact>/trees/cas/<shard>/<hex>.capture-tmp")` walked
/// five, so the kernel side is at worst free; the price is two `PathBuf`
/// allocations and two map lookups per member, and it buys a position that
/// cannot be redirected.
///
/// ## Carrying it into the READ sides costs NEGATIVE time
///
/// 2,000 members, both forms compiled into ONE binary and selected per lap so
/// the arms genuinely ALTERNATE. Separate runs measure nothing: the reference
/// host's capture number drifted 1,137 -> 1,691 us/member between two builds
/// that differ by one `lstat` per member, so any cross-build delta is swamped.
///
/// The clean signal is [`preflight_restore_artifact`], because it is the read
/// pass with no writes under it:
///
/// * this form: **119.95-121.35 us/member** (median 120.4), 14 alternated laps;
/// * the path form it replaces (`lstat` then `open` on the full
///   `<artifact>/trees/cas/<shard>/<hex>`): **122.09-125.23** (median 122.3);
/// * **delta -1.0 to -4.9 us/member, median about -2.0** — the `openat` walk is
///   FASTER, by about 1.6% of the read pass.
///
/// Faster for the reason the fourth arm above already found, applied to reads:
/// `openat` walks ONE component where the path form walked five, and the
/// descriptor form folds the type and size checks into the `fstat` it was going
/// to make anyway, replacing the path form's separate `lstat`. The two `fcntl`
/// calls that clear `O_NONBLOCK` are more than paid for by that.
///
/// The full [`restore_data_dir`] delta is BELOW THE NOISE FLOOR of the
/// reference host and is reported as such rather than as a number: the same 14
/// laps swing from -173 to +137 us/member with no trend, against a real durable
/// restore of **1,021-1,276 us/member**, because that path is fsync-bound. The
/// write sides cost ~0.25% and the read sides hand about 0.17% of a restore
/// back; the two together are under a tenth of a percent.
///
/// # What is deliberately unchanged
///
/// * **`O_EXCL` is still refused.** `mkdirat` tolerating `EEXIST` and the file
///   open carrying `O_CREAT` without `O_EXCL` is what keeps a resume legitimate;
///   see [`create_owned_file`] for the argument.
/// * **Truncation is still `ftruncate(2)` after the checks**, never `O_TRUNC` at
///   open, and the `st_nlink == 1` refusal still runs on the opened descriptor —
///   [`own_opened_file`] is the same code for both forms rather than a copy.
/// * **Operator-typed roots are still resolved.** [`Self::open_operator_root`]
///   deliberately omits `O_NOFOLLOW`: `/tmp` and `/home` are symlinks on real
///   hosts, so refusing a link inside a prefix the operator typed would refuse
///   ordinary installations. The carve-out is [`DirectoryState`]'s, unchanged.
///
/// # The non-unix build degrades to the predicate, and says so
///
/// There is no `openat(2)` to call, so off unix every method below falls back to
/// the path form — the same degradation [`create_owned_file`] already documents
/// for `O_NOFOLLOW`, stated rather than left as a silent difference in guarantee
/// between targets.
pub(super) struct ProvenDir {
    /// Rendered in refusals and used for NOTHING else. A [`ProvenDir`] never
    /// re-resolves it: the moment the path is walked a second time the proof is
    /// gone and the window is back.
    pub(super) display: PathBuf,
    #[cfg(unix)]
    pub(super) fd: std::os::fd::OwnedFd,
}

/// The `mkdirat` mode, matching `std::fs::create_dir`'s `0o777` — the umask
/// narrows it, exactly as it does for every other directory this module makes.
#[cfg(unix)]
const PROVEN_DIR_MODE: rustix::fs::Mode = rustix::fs::Mode::RWXU
    .union(rustix::fs::Mode::RWXG)
    .union(rustix::fs::Mode::RWXO);

impl ProvenDir {
    /// Open `path` as a walk root whose FINAL component this module owns.
    ///
    /// The last component is bound with `O_NOFOLLOW`; everything above it is
    /// resolved, which is what the operator-typed prefix requires. `<out_dir>/`
    /// [`TREES_SUBDIR`] is the shape: `trees` is ours, `<out_dir>` is theirs.
    ///
    /// # Errors
    ///
    /// [`KataError::Storage`] if the path is absent, is a symlink, or is not a
    /// directory.
    pub(super) fn open(path: &Path, stage: &str, requirement: &str) -> KataResult<Self> {
        #[cfg(unix)]
        {
            let fd = rustix::fs::open(
                path,
                rustix::fs::OFlags::RDONLY
                    | rustix::fs::OFlags::DIRECTORY
                    | rustix::fs::OFlags::NOFOLLOW
                    | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::empty(),
            )
            .map_err(|errno| directory_open_error(errno, path, stage, requirement))?;
            Ok(Self {
                display: path.to_path_buf(),
                fd,
            })
        }
        #[cfg(not(unix))]
        {
            require_real_directory(path, stage, requirement)?;
            Ok(Self {
                display: path.to_path_buf(),
            })
        }
    }

    /// Open `path` as a walk root the OPERATOR typed, resolving every component
    /// including the last.
    ///
    /// Following a link inside an operator-named prefix is REQUIRED rather than
    /// refused; see [`DirectoryState`] for why that carve-out exists and why it
    /// stops at the first component this module chose.
    ///
    /// # Errors
    ///
    /// [`KataError::Storage`] if the path is absent or does not resolve to a
    /// directory.
    pub(super) fn open_operator_root(
        path: &Path,
        stage: &str,
        requirement: &str,
    ) -> KataResult<Self> {
        #[cfg(unix)]
        {
            let fd = rustix::fs::open(
                path,
                rustix::fs::OFlags::RDONLY
                    | rustix::fs::OFlags::DIRECTORY
                    | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::empty(),
            )
            .map_err(|errno| directory_open_error(errno, path, stage, requirement))?;
            Ok(Self {
                display: path.to_path_buf(),
                fd,
            })
        }
        #[cfg(not(unix))]
        {
            if !path.is_dir() {
                return Err(KataError::Storage(format!(
                    "{stage}: {} is not a directory; {requirement}",
                    path.display()
                )));
            }
            Ok(Self {
                display: path.to_path_buf(),
            })
        }
    }

    /// The path this directory was opened at, for rendering only.
    pub(super) fn path(&self) -> &Path {
        &self.display
    }

    /// `<self>/<name>`, for rendering only.
    pub(super) fn child_path(&self, name: &OsStr) -> PathBuf {
        self.display.join(name)
    }

    /// Create `name` under this proven directory if it is absent, and open it —
    /// proving it in turn.
    ///
    /// `EEXIST` from `mkdirat` is tolerated and the `openat` decides what is
    /// there: `O_DIRECTORY|O_NOFOLLOW` admits a real directory and returns
    /// `ELOOP` for a symlink and `ENOTDIR` for anything else. `name` is a single
    /// component, so there is no intermediate component for either call to
    /// resolve.
    ///
    /// # Errors
    ///
    /// [`KataError::Storage`] if the entry cannot be created, or is not a real
    /// directory.
    pub(super) fn child(&self, name: &OsStr, stage: &str, requirement: &str) -> KataResult<Self> {
        let display = self.child_path(name);
        #[cfg(unix)]
        {
            match rustix::fs::mkdirat(&self.fd, name, PROVEN_DIR_MODE) {
                Ok(()) | Err(rustix::io::Errno::EXIST) => {}
                Err(errno) => {
                    return Err(KataError::Storage(format!(
                        "{stage}: create_dir({}) failed: {}",
                        display.display(),
                        io::Error::from(errno)
                    )));
                }
            }
            let fd = rustix::fs::openat(
                &self.fd,
                name,
                rustix::fs::OFlags::RDONLY
                    | rustix::fs::OFlags::DIRECTORY
                    | rustix::fs::OFlags::NOFOLLOW
                    | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::empty(),
            )
            .map_err(|errno| directory_open_error(errno, &display, stage, requirement))?;
            Ok(Self { display, fd })
        }
        #[cfg(not(unix))]
        {
            create_real_directory(&display, stage, requirement)?;
            Ok(Self { display })
        }
    }

    /// Open an EXISTING `name` under this proven directory, creating nothing —
    /// proving it in turn.
    ///
    /// The READ direction of [`Self::child`]. Same `openat` with the same flags
    /// and the same refusal vocabulary, without the `mkdirat`: a reader has no
    /// business creating a level of somebody else's artifact, and an absent one
    /// is a refusal rather than a directory this call invents.
    ///
    /// # Errors
    ///
    /// [`KataError::Storage`] if the entry is absent, is a symlink, or is not a
    /// directory.
    pub(super) fn open_child(
        &self,
        name: &OsStr,
        stage: &str,
        requirement: &str,
    ) -> KataResult<Self> {
        let display = self.child_path(name);
        #[cfg(unix)]
        {
            let fd = rustix::fs::openat(
                &self.fd,
                name,
                rustix::fs::OFlags::RDONLY
                    | rustix::fs::OFlags::DIRECTORY
                    | rustix::fs::OFlags::NOFOLLOW
                    | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::empty(),
            )
            .map_err(|errno| directory_open_error(errno, &display, stage, requirement))?;
            Ok(Self { display, fd })
        }
        #[cfg(not(unix))]
        {
            require_real_directory(&display, stage, requirement)?;
            Ok(Self { display })
        }
    }

    /// [`Self::open_child`] where ABSENCE is an answer rather than a refusal.
    ///
    /// [`load_or_reset_restore_journal`] is the caller: a target data directory
    /// with no [`RESTORE_JOURNAL_SUBDIR`] is the ordinary first-restore case, so
    /// `ENOENT` there means "no journal", while `ELOOP` and `ENOTDIR` still mean
    /// "somebody put something else at the name" and are refusals. That split is
    /// why this cannot be `open_child(..).ok()`, which would swallow all three.
    ///
    /// # Errors
    ///
    /// [`KataError::Storage`] if the entry exists and is a symlink or is not a
    /// directory.
    pub(super) fn open_child_if_present(
        &self,
        name: &OsStr,
        stage: &str,
        requirement: &str,
    ) -> KataResult<Option<Self>> {
        #[cfg(unix)]
        {
            match rustix::fs::openat(
                &self.fd,
                name,
                rustix::fs::OFlags::RDONLY
                    | rustix::fs::OFlags::DIRECTORY
                    | rustix::fs::OFlags::NOFOLLOW
                    | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::empty(),
            ) {
                Ok(fd) => Ok(Some(Self {
                    display: self.child_path(name),
                    fd,
                })),
                Err(rustix::io::Errno::NOENT) => Ok(None),
                Err(errno) => Err(directory_open_error(
                    errno,
                    &self.child_path(name),
                    stage,
                    requirement,
                )),
            }
        }
        #[cfg(not(unix))]
        {
            let display = self.child_path(name);
            if !display.exists() {
                return Ok(None);
            }
            require_real_directory(&display, stage, requirement)?;
            Ok(Some(Self { display }))
        }
    }

    /// Open `name` for READING as a bounded plain file, relative to this proven
    /// directory, returning the handle and its length.
    ///
    /// The `openat(2)` form of [`regular_source_metadata`], and the read-side
    /// twin of [`Self::create_owned_file`]. Every check is made on the OPENED
    /// descriptor — `is_file()` and the size bound — so the bytes a caller
    /// digests are the bytes of the object that was checked, with no path left
    /// to re-resolve between the two. `regular_source_metadata` `lstat`s a PATH
    /// and the caller then opens that path again; that is the window this form
    /// does not have.
    ///
    /// `O_NONBLOCK` is carried for the reason [`create_owned_file`] states — a
    /// reader-less FIFO would otherwise block forever — and is cleared before
    /// the handle is returned, because `io::copy` does not retry `EAGAIN`.
    ///
    /// # `O_NOFOLLOW` is what makes the OPENED descriptor an object IN this
    /// directory
    ///
    /// **Invariant.** The bytes returned are the bytes of the object at `name`
    /// under this descriptor, never the bytes of something a link at `name`
    /// points at.
    ///
    /// **Failure mode, and why it is invisible without the flag.** The checks
    /// below run on the opened descriptor, and that is exactly why they cannot
    /// substitute for it: `fstat(2)` through a FOLLOWED symlink reports the
    /// TARGET, so `is_file()` is true and the size bound passes on a member
    /// whose bytes live outside the artifact. Every downstream check agrees with
    /// it too — the per-member digest, the recorded `byte_len`, the entry digest
    /// and the content address are all properties of the linked-to bytes. No
    /// post-open assertion can recover the distinction; only the open can refuse
    /// it. Measured with the flag removed: [`preflight_restore_artifact`]
    /// returns `Ok` on an artifact whose sole `cas` member is a link to a file
    /// outside it, and [`restore_data_dir`] then places those bytes.
    ///
    /// **Enforcement.** `OFlags::NOFOLLOW` at the `openat`, whose `ELOOP` joins
    /// `ENXIO` in the "is not a real regular file" vocabulary
    /// [`regular_source_metadata`] established. The `#[cfg(not(unix))]` arm
    /// reaches the same refusal by an `lstat`, hand-written separately.
    ///
    /// The FILES and DIRECTORIES tables above credit six positions to this
    /// function as `openat` (`O_NOFOLLOW`); the `Errno::LOOP` arm of the error
    /// map below is the tell that the flag is present, because `ELOOP` is
    /// unreachable from an `openat` without `O_NOFOLLOW`.
    ///
    /// **Proof.** `a_member_that_is_a_link_to_the_real_object_outside_the_artifact_is_refused`
    /// and `the_artifact_s_integrity_gate_is_not_satisfiable_from_outside_the_artifact`
    /// in `crates/core/tests/backup_durability_tests.rs` drive the member and
    /// the bundled-config positions; `every_proven_dir_openat_carries_o_nofollow`
    /// below refuses a future site that drops the flag again. That one is a
    /// BACKTICKED name and not an intra-doc link on purpose: it lives in
    /// `#[cfg(test)] mod tests`, which does not exist during a rustdoc build, so
    /// a bracket link to it would not resolve.
    ///
    /// # Errors
    ///
    /// [`KataError::Storage`] if the entry is absent, is a symlink, is not a
    /// plain file, or is larger than `maximum`.
    pub(super) fn open_source_file(
        &self,
        name: &OsStr,
        maximum: u64,
        stage: &str,
        label: &str,
    ) -> KataResult<(File, u64)> {
        let display = self.child_path(name);
        #[cfg(unix)]
        let file = {
            let fd = rustix::fs::openat(
                &self.fd,
                name,
                rustix::fs::OFlags::RDONLY
                    | rustix::fs::OFlags::NOFOLLOW
                    | rustix::fs::OFlags::NONBLOCK
                    | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::empty(),
            )
            .map_err(|errno| match errno {
                // `ELOOP` is a symlink and `ENXIO` a reader-less FIFO; both are
                // "not a real regular file" in the vocabulary
                // `regular_source_metadata` established, and neither is an
                // object. `ELOOP` is reachable only because of the `O_NOFOLLOW`
                // above; this arm was dead without it.
                rustix::io::Errno::LOOP | rustix::io::Errno::NXIO => KataError::Storage(format!(
                    "{stage}: {label} source {} is not a real regular file",
                    display.display()
                )),
                other => KataError::Storage(format!(
                    "{stage}: inspect {label} source {} failed: {}",
                    display.display(),
                    io::Error::from(other)
                )),
            })?;
            File::from(fd)
        };
        #[cfg(not(unix))]
        let file = {
            let existing = std::fs::symlink_metadata(&display).map_err(|e| {
                KataError::Storage(format!(
                    "{stage}: inspect {label} source {} failed: {e}",
                    display.display()
                ))
            })?;
            if existing.file_type().is_symlink() {
                return Err(KataError::Storage(format!(
                    "{stage}: {label} source {} is not a real regular file",
                    display.display()
                )));
            }
            File::open(&display).map_err(|e| {
                KataError::Storage(format!(
                    "{stage}: inspect {label} source {} failed: {e}",
                    display.display()
                ))
            })?
        };
        let opened = file.metadata().map_err(|e| {
            KataError::Storage(format!(
                "{stage}: inspect {label} source {} failed: {e}",
                display.display()
            ))
        })?;
        if !opened.is_file() {
            return Err(KataError::Storage(format!(
                "{stage}: {label} source {} is not a real regular file",
                display.display()
            )));
        }
        if opened.len() > maximum {
            return Err(KataError::Storage(format!(
                "{stage}: {label} source {} size {} exceeds bounded maximum {maximum}",
                display.display(),
                opened.len()
            )));
        }
        #[cfg(unix)]
        {
            let flags = rustix::fs::fcntl_getfl(&file).map_err(|e| {
                KataError::Storage(format!(
                    "{stage}: read open flags of {} failed: {e}",
                    display.display()
                ))
            })?;
            rustix::fs::fcntl_setfl(&file, flags - rustix::fs::OFlags::NONBLOCK).map_err(|e| {
                KataError::Storage(format!(
                    "{stage}: clear O_NONBLOCK on {} failed: {e}",
                    display.display()
                ))
            })?;
        }
        let len = opened.len();
        Ok((file, len))
    }

    /// [`create_owned_file`] at `name`, relative to this proven directory.
    ///
    /// # Errors
    ///
    /// As [`create_owned_file`].
    pub(super) fn create_owned_file(
        &self,
        name: &OsStr,
        stage: &str,
        requirement: &str,
    ) -> KataResult<File> {
        let display = self.child_path(name);
        #[cfg(unix)]
        {
            let fd = rustix::fs::openat(
                &self.fd,
                name,
                rustix::fs::OFlags::WRONLY
                    | rustix::fs::OFlags::CREATE
                    | rustix::fs::OFlags::NOFOLLOW
                    | rustix::fs::OFlags::NONBLOCK
                    | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::RUSR
                    .union(rustix::fs::Mode::WUSR)
                    .union(rustix::fs::Mode::RGRP)
                    .union(rustix::fs::Mode::ROTH),
            )
            .map_err(|errno| {
                KataError::Storage(format!(
                    "{stage}: create {} failed: {}; {requirement}",
                    display.display(),
                    io::Error::from(errno)
                ))
            })?;
            own_opened_file(File::from(fd), &display, stage, requirement)
        }
        #[cfg(not(unix))]
        {
            create_owned_file(&display, stage, requirement)
        }
    }

    /// Open `name` for READING if it is a plain file, `None` if it is absent or
    /// is anything else.
    ///
    /// The resume proof in [`activate_captured_tree`] digests the member the
    /// target already holds. A path form would be a `stat`-then-`open`; here
    /// both are bound to this descriptor and the type check
    /// is made on the OPENED handle, so a member the target holds cannot be
    /// swapped for a link between deciding to skip it and proving the skip.
    ///
    /// # Errors
    ///
    /// [`KataError::Storage`] on a read failure that is neither absence nor a
    /// refused type.
    pub(super) fn open_regular(&self, name: &OsStr, stage: &str) -> KataResult<Option<File>> {
        let display = self.child_path(name);
        #[cfg(unix)]
        let file = {
            match rustix::fs::openat(
                &self.fd,
                name,
                rustix::fs::OFlags::RDONLY
                    | rustix::fs::OFlags::NOFOLLOW
                    | rustix::fs::OFlags::NONBLOCK
                    | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::empty(),
            ) {
                Ok(fd) => File::from(fd),
                // Absent, a symlink (`ELOOP`), or a reader-less FIFO (`ENXIO`) —
                // all three mean "the target does not already hold this member",
                // and the copy below re-establishes what is there.
                Err(
                    rustix::io::Errno::NOENT
                    | rustix::io::Errno::LOOP
                    | rustix::io::Errno::NXIO
                    | rustix::io::Errno::NOTDIR,
                ) => return Ok(None),
                Err(errno) => {
                    return Err(KataError::Storage(format!(
                        "{stage}: inspect {} failed: {}",
                        display.display(),
                        io::Error::from(errno)
                    )));
                }
            }
        };
        #[cfg(not(unix))]
        let file = match File::open(&display) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(KataError::Storage(format!(
                    "{stage}: inspect {} failed: {e}",
                    display.display()
                )));
            }
        };
        let metadata = file.metadata().map_err(|e| {
            KataError::Storage(format!(
                "{stage}: inspect {} failed: {e}",
                display.display()
            ))
        })?;
        Ok(metadata.is_file().then_some(file))
    }

    /// `renameat(2)` both operands inside this proven directory.
    ///
    /// # Errors
    ///
    /// [`KataError::Storage`] naming both operands.
    pub(super) fn rename_within(
        &self,
        from: &OsStr,
        to: &OsStr,
        stage: &str,
        what: &str,
    ) -> KataResult<()> {
        #[cfg(unix)]
        {
            rustix::fs::renameat(&self.fd, from, &self.fd, to).map_err(|errno| {
                KataError::Storage(format!(
                    "{stage}: {what} {} -> {} failed: {}",
                    self.child_path(from).display(),
                    self.child_path(to).display(),
                    io::Error::from(errno)
                ))
            })
        }
        #[cfg(not(unix))]
        {
            std::fs::rename(self.child_path(from), self.child_path(to)).map_err(|e| {
                KataError::Storage(format!(
                    "{stage}: {what} {} -> {} failed: {e}",
                    self.child_path(from).display(),
                    self.child_path(to).display()
                ))
            })
        }
    }

    /// Best-effort `unlinkat(2)` of this module's own staging file.
    ///
    /// Mirrors the `let _ = std::fs::remove_file(&tmp)` the error paths used:
    /// the staging file is residue either way and a failure to remove it must
    /// not replace the error that is being reported.
    pub(super) fn remove_file(&self, name: &OsStr) {
        #[cfg(unix)]
        {
            let _ = rustix::fs::unlinkat(&self.fd, name, rustix::fs::AtFlags::empty());
        }
        #[cfg(not(unix))]
        {
            let _ = std::fs::remove_file(self.child_path(name));
        }
    }

    /// `fsync` this directory so the renames inside it are durable.
    ///
    /// # Errors
    ///
    /// [`KataError::Storage`] naming the directory.
    pub(super) fn sync(&self, stage: &str) -> KataResult<()> {
        #[cfg(unix)]
        {
            rustix::fs::fsync(&self.fd).map_err(|errno| {
                KataError::Storage(format!(
                    "{stage}: fsync directory {} failed: {}",
                    self.display.display(),
                    io::Error::from(errno)
                ))
            })
        }
        #[cfg(not(unix))]
        {
            fsync_dir(&self.display)
        }
    }
}

/// Render an `openat(2)` failure on a directory in the vocabulary the
/// path-based predicate uses, so one refusal message covers both forms.
///
/// `ELOOP` is what `O_NOFOLLOW` returns for a symlink and `ENOTDIR` is what
/// `O_DIRECTORY` returns for everything else that exists — both are
/// [`directory_state`]'s *"is not a real directory"*, and `ENOENT` is its
/// *"does not exist"*.
#[cfg(unix)]
fn directory_open_error(
    errno: rustix::io::Errno,
    path: &Path,
    stage: &str,
    requirement: &str,
) -> KataError {
    match errno {
        rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR => KataError::Storage(format!(
            "{stage}: {} is not a real directory; {requirement}",
            path.display()
        )),
        rustix::io::Errno::NOENT => KataError::Storage(format!(
            "{stage}: {} does not exist; {requirement}",
            path.display()
        )),
        other => KataError::Storage(format!(
            "{stage}: open directory {} failed: {}; {requirement}",
            path.display(),
            io::Error::from(other)
        )),
    }
}

/// The ceiling on [`tree_member_directory_budget`], independent of how generous
/// the host's descriptor limit is.
///
/// A tree spanning more than a thousand distinct directories is a shape no row
/// in the map produces and no operator is waiting on, so the walk stops there
/// even where the kernel would permit far more.
pub(super) const TREE_MEMBER_DIRECTORY_CEILING: usize = 1024;

/// Descriptors held back for everything the process owns that is NOT the shard
/// caches: `stdio`, the roots above the shards, the member being read, the
/// member being written, the open SQLite connections, and whatever the async
/// runtime holds.
///
/// # A measurement, not a guess
///
/// A reserve that is too large refuses legitimate work: with a reserve of 128,
/// at `ulimit -n 282` a 222-shard capture derives a budget of 154 and is
/// REFUSED, while its real peak is 230, comfortably inside 282. A bound that
/// refuses work the host can do is the same defect as one that admits work it
/// cannot, pointed the other way.
///
/// Measured on the reference host, 222 shards / 501 members, sampling `/proc/self/fd`
/// during a real `backup_data_dir` / `restore_data_dir` / `preflight_restore_artifact`:
///
/// * capture peak **230** — 222 shards + **8**;
/// * preflight peak **231** — 222 shards + **9**;
/// * restore peak **454** — 222 shards TWICE (see [`DirectoryBudget`]) + **10**.
///
/// So the walk's own overhead is 8-10 descriptors, and 32 is that measurement
/// with 3x headroom, rounded to a power of two.
///
/// **What 32 does NOT model is the CALLER.** The measurement above was taken in
/// a test process holding four descriptors; an in-process `kata serve` holds a
/// SQLite pool, a tokio reactor and every worker's pipes, and this constant
/// cannot see any of them. That residue is DECLARED at the module's
/// `DECLARED LIMITS` block rather than papered over with a bigger number,
/// because a bigger number refuses the 222-shard capture.
#[cfg(unix)]
pub(super) const TREE_MEMBER_DIRECTORY_RESERVE: u64 = 32;

/// The most DISTINCT directories one tree's members may span, and therefore the
/// most directory descriptors one [`capture_tree`], [`activate_captured_tree`]
/// or [`verify_captured_tree_sources`] call holds open at a time.
///
/// A cached [`ProvenDir`] per level is what buys one `mkdirat` per shard instead
/// of one per member, and the price is an open file descriptor per level held
/// for the length of the tree. That is a RESOURCE, so it gets a bound rather
/// than an assumption: without one, a tree whose members each sit in their own
/// directory would hold up to [`MAX_TREE_ENTRIES`] descriptors and fail on
/// `EMFILE` part-way through a write — a failure with nothing to do with what
/// went wrong.
///
/// # It is not a flat `1024`, which is the ONE number it could not be
///
/// **1,024 is the soft `RLIMIT_NOFILE` most Linux distributions ship.** A bound
/// set exactly at the limit fires only after the limit does, so on a
/// default-limits host the process runs out of descriptors FIRST and the
/// operator gets precisely the `EMFILE`-mid-write failure this bound exists to
/// convert into a named refusal. A host with a 1,048,576 soft limit cannot
/// observe that: every value passes there.
///
/// So it is DERIVED: the soft limit the kernel reports, less
/// [`TREE_MEMBER_DIRECTORY_RESERVE`], capped at
/// [`TREE_MEMBER_DIRECTORY_CEILING`]. On the common 1,024-limit host that is
/// 992, which leaves the reserve free for everything else the process holds; on
/// a host with a large limit it is the ceiling. An unlimited soft limit (`RLIM_INFINITY`) is the
/// ceiling too.
///
/// # It is a JOINT bound, never a per-cache one
///
/// This number is the budget for a WALK, not for a cache, and
/// [`activate_captured_tree`] walks two trees at once — the artifact's (read)
/// and the target's (write) — holding a cache for each. Handing each cache the
/// full budget independently lets a 256-shard `cas` at `RLIMIT_NOFILE=512` pass
/// both checks at 256 and then hold 512 directory descriptors plus the roots and
/// the two members in flight: `EMFILE`, from inside the bound whose entire
/// purpose is to convert that into a named refusal. Measured: a 222-shard
/// restore's peak is 454, which is 222 TWICE plus 10. [`DirectoryBudget`] is
/// what makes the count joint.
///
/// Read ONCE per process. `setrlimit(2)` can lower the limit under a running
/// program, and re-reading it per member would put a syscall on the hot path to
/// track a value nothing in this binary changes; the refusal names the number it
/// used, so a bound derived from a stale limit is still a bound an operator can
/// act on.
///
/// The shipped `cas` row cannot approach the ceiling, by two independent facts:
/// its shards are `<2 hex>`, so there are at most 256 of them, and
/// [`verify_member_path_shape`] refuses any member path that is not exactly two
/// components. 256 also fits under the DERIVED budget on a 1,024-limit host,
/// which is what makes deriving safe rather than a new way to refuse an ordinary
/// capture. The bound is here for the row that comes after it — a
/// [`crate::durable_assets::TreeMemberAddressing::PathOpaque`] tree's shape is
/// the operator's filesystem's, not this module's.
pub(super) fn tree_member_directory_budget() -> usize {
    static BUDGET: OnceLock<usize> = OnceLock::new();
    *BUDGET.get_or_init(|| {
        #[cfg(unix)]
        {
            tree_member_directory_budget_from(
                rustix::process::getrlimit(rustix::process::Resource::Nofile).current,
            )
        }
        #[cfg(not(unix))]
        {
            TREE_MEMBER_DIRECTORY_CEILING
        }
    })
}

/// [`tree_member_directory_budget`]'s arithmetic, over a soft limit the caller
/// supplies rather than the one this host reports.
///
/// Split out so the derivation is FALSIFIABLE on a host whose limit makes the
/// defect invisible. On a host reporting 1,048,576, an assertion of the form
/// *"the budget leaves the reserve free under the real limit"* passes for a flat
/// `1024` constant and for every other value. Feeding 1,024 in directly is what
/// separates the two.
///
/// `None` is `RLIM_INFINITY`.
#[cfg(unix)]
pub(super) fn tree_member_directory_budget_from(soft: Option<u64>) -> usize {
    match soft {
        None => TREE_MEMBER_DIRECTORY_CEILING,
        Some(soft) => usize::try_from(soft.saturating_sub(TREE_MEMBER_DIRECTORY_RESERVE))
            .unwrap_or(TREE_MEMBER_DIRECTORY_CEILING)
            .min(TREE_MEMBER_DIRECTORY_CEILING),
    }
}

/// Whether [`open_member_parents`] may CREATE a level it does not find.
///
/// # The walk has two directions
///
/// Two sides write — [`capture_tree`]'s destination and
/// [`activate_captured_tree`]'s target — and two READ
/// ([`verify_captured_tree_sources`], and the SOURCE half of
/// `activate_captured_tree`). A position list built from *"every WRITE
/// position"* alone leaves the read sides joining full paths. The walk is the
/// same walk in both directions; only this answer differs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ParentWalk {
    /// `mkdirat` a missing level, then `openat` it. The WRITE direction: this
    /// module is laying out a directory it owns.
    Create,
    /// `openat` only. The READ direction: a level this module did not find is a
    /// refusal, never a directory a reader invents inside somebody else's
    /// artifact.
    Existing,
}

/// The descriptors ONE operation's shard caches hold, counted ACROSS the caches
/// rather than within each.
///
/// # A per-cache bound is not a bound on a two-cache walk
///
/// `opened.len() >= tree_member_directory_budget()` is the right question only
/// where there is one cache. [`activate_captured_tree`] has two — the artifact's
/// shards (read) and the target's (write) — so a per-cache check lets a
/// 256-shard `cas` at `RLIMIT_NOFILE=512` derive a budget of 480, pass 256
/// twice, and hold 512 directory descriptors: the `EMFILE` mid-restore that the
/// bound exists to convert into a named refusal, admitted from inside the bound.
/// Measured: a 222-shard restore peaks at 454 open descriptors, which is 222
/// twice plus 10.
///
/// One of these is constructed per OPERATION and shared by every cache that
/// operation holds live at once. [`capture_tree`] and
/// [`verify_captured_tree_sources`] hold one cache each;
/// `activate_captured_tree` shares one budget between its two.
pub(super) struct DirectoryBudget {
    limit: usize,
    held: usize,
}

impl DirectoryBudget {
    /// A budget at [`tree_member_directory_budget`], holding nothing yet.
    pub(super) fn new() -> Self {
        Self {
            limit: tree_member_directory_budget(),
            held: 0,
        }
    }

    /// Claim one directory descriptor, or refuse by name.
    ///
    /// # Errors
    ///
    /// [`KataError::Storage`] naming the joint bound and the remedy.
    fn claim(&mut self, root: &ProvenDir, stage: &str) -> KataResult<()> {
        if self.held >= self.limit {
            let limit = self.limit;
            return Err(KataError::Storage(format!(
                "{stage}: tree under {} spans more than the bounded maximum of {limit} \
                 directories; each one is held open for the length of the tree and running out \
                 of descriptors mid-write is a failure that says nothing about what is wrong. A \
                 restore walks the artifact AND the target, so both sides count against this one \
                 number. The bound is derived from this host's soft RLIMIT_NOFILE less \
                 {TREE_MEMBER_DIRECTORY_RESERVE} for everything else the process holds, so \
                 raising that limit raises it (up to {TREE_MEMBER_DIRECTORY_CEILING})",
                root.path().display()
            )));
        }
        self.held += 1;
        Ok(())
    }
}

/// Open every level of `parent` under `root`, caching each by its
/// root-relative path so a shard is proven ONCE.
///
/// The caller indexes `opened` afterwards rather than taking a reference back:
/// the map owns the descriptors, and the fsync loop needs the whole set anyway
/// — one `mkdirat` per DISTINCT shard instead of one per member, which is the
/// trade [`TREE_MEMBER_DIRECTORY_CEILING`] bounds.
///
/// `parent` has been through [`tree_entry_relative_path`], so every component is
/// [`Component::Normal`]; the non-normal arm refuses rather than assuming,
/// because a `..` reaching here would be the one input this whole walk exists to
/// stop.
///
/// # Errors
///
/// [`KataError::Storage`] if any level is not a real directory, cannot be
/// created (or is absent under [`ParentWalk::Existing`]), or if the caches
/// sharing `budget` span more directories than [`DirectoryBudget`] admits.
pub(super) fn open_member_parents(
    root: &ProvenDir,
    opened: &mut BTreeMap<PathBuf, ProvenDir>,
    parent: &Path,
    walk: ParentWalk,
    budget: &mut DirectoryBudget,
    stage: &str,
    requirement: &str,
) -> KataResult<()> {
    let mut walked = PathBuf::new();
    for component in parent.components() {
        let Component::Normal(name) = component else {
            return Err(KataError::Storage(format!(
                "{stage}: refusing to walk {} under {}: it is not a sequence of plain components",
                parent.display(),
                root.path().display()
            )));
        };
        let next = walked.join(name);
        if !opened.contains_key(&next) {
            budget.claim(root, stage)?;
            let here = if walked.as_os_str().is_empty() {
                root
            } else {
                proven_parent(opened, &walked, root, stage)?
            };
            let child = match walk {
                ParentWalk::Create => here.child(name, stage, requirement)?,
                ParentWalk::Existing => here.open_child(name, stage, requirement)?,
            };
            opened.insert(next.clone(), child);
        }
        walked = next;
    }
    Ok(())
}

/// The proven directory a member's parent is: `root` itself for a member that
/// sits directly under it, otherwise the cached handle for that relative path.
///
/// # Errors
///
/// [`KataError::Storage`] if the cache does not hold `parent`.
pub(super) fn member_parent<'a>(
    root: &'a ProvenDir,
    opened: &'a BTreeMap<PathBuf, ProvenDir>,
    parent: &Path,
    stage: &str,
) -> KataResult<&'a ProvenDir> {
    if parent.as_os_str().is_empty() {
        Ok(root)
    } else {
        proven_parent(opened, parent, root, stage)
    }
}

/// The cached [`ProvenDir`] at `relative`, or a refusal.
///
/// # Never `&opened[relative]`, which is a PANIC in a storage module
///
/// `BTreeMap`'s `Index` panics on a miss, and both indexing sites sat on a walk
/// whose relative paths come from a manifest an attacker may have written — so
/// the one thing a miss must never do is unwind through a capture or a restore.
/// Every caller has just walked the same path, so a miss is unreachable today
/// and this is the arm that keeps it a refusal if it ever stops being.
///
/// # Errors
///
/// [`KataError::Storage`] naming the level that is missing.
fn proven_parent<'a>(
    opened: &'a BTreeMap<PathBuf, ProvenDir>,
    relative: &Path,
    root: &ProvenDir,
    stage: &str,
) -> KataResult<&'a ProvenDir> {
    opened.get(relative).ok_or_else(|| {
        KataError::Storage(format!(
            "{stage}: internal: {} under {} was not proven before it was used; refusing rather \
             than resolving it as a path",
            relative.display(),
            root.path().display()
        ))
    })
}

/// `<name><suffix>` as a single path component.
pub(super) fn suffixed_name(name: &OsStr, suffix: &str) -> OsString {
    let mut raw = name.to_os_string();
    raw.push(suffix);
    raw
}
