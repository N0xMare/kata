//! The disposable git view and the confined `/work` view a capsule presents.

use serde::{Deserialize, Serialize};
use smol_str::SmolStr;

use super::ArtifactRef;

#[cfg(doc)]
use super::Capsule;

/// The `user.name`/`user.email` pair a git view's scratch repository is
/// configured with — contract v10.
///
/// The IDENTITY kata INHERITS from the jj backend's git settings, carried so
/// the worker never resolves a host fact inside the capsule and the capsule id
/// folds which identity the agent's commits would record. Not the
/// [`crate::commit_identity`] sandbox-agent pair: that identity exists so an
/// agent-authored commit can be REFUSED at a publish point, while this one
/// exists because the view's commits are disposable evidence that never reach
/// the host repository — the operator's own answer, stated on the capsule, is
/// the honest config.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GitIdentity {
    /// `user.name`.
    pub name: SmolStr,
    /// `user.email`.
    pub email: SmolStr,
}

/// A branch ref a git view writes: the SHORT name (`main`, never
/// `refs/heads/main`) and the commit it points at, in the backend's own hex.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GitViewRef {
    /// The short branch name.
    pub name: SmolStr,
    /// The commit the branch points at.
    pub commit: SmolStr,
}

/// The disposable git repository view an agent capsule's `/work` presents —
/// contract v10's `Capsule::git_view` payload.
///
/// Everything the worker needs to build `/git` and `/work/.git` and nothing it
/// does not: the history artifact (reachable objects of the base commit, as
/// packs), the base commit the scratch branch and the base branch's short name
/// both point at, that branch's name, and the identity `git` in the guest
/// commits under. There is deliberately no path, no remote and no object id of
/// the host's — the view is CAS bytes and names, and the worker materializes
/// it without ever opening the host repository.
///
/// `Some` only on a capsule that maps `/work` — an agent's, or a shell stage's whose profile
/// `requires` `git`; [`Capsule::new`] refuses a view on a capsule with no `/work`
/// (`git_view_requires_work`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapsuleGitView {
    /// The published history tree artifact (`objects/pack/pack-*.{pack,idx}`,
    /// `index`, `shallow` when depth-limited), materialized read-only at
    /// `/git-history` and reachable through `/git/objects/info/alternates`.
    /// The full ref — not the bare id — because the worker fetches it by
    /// object address and size, with no metadata lookup.
    pub history: ArtifactRef,
    /// The base commit the view is rooted at, in the backend's own hex
    /// spelling — the git object id `refs/heads/kata/<execution-id>` points to.
    pub base_commit: SmolStr,
    /// The view's second scratch ref, off the execution's frozen target — so
    /// `git diff main` and `git log main..` answer the way the operator's
    /// repository would: trunk's name at the base for a trunk target, a pull
    /// request's base branch at its compare base. `None` writes no second ref.
    pub branch: Option<GitViewRef>,
    /// The committer identity the scratch repository's config carries.
    pub identity: GitIdentity,
}

/// The confined `/work` subset a capsule's container is materialized with. `Some`
/// means the stage declared `reads=` and was
/// derived confinable (`should_confine_to_declared_inputs`): the worker writes
/// only the `/work` members [`Self::covers`] answers true for, and the
/// post-run delta treats every base member the view does not cover as
/// UNCHANGED — never a deletion — so confinement cannot read as the stage
/// erasing the rest of the tree.
///
/// `include` holds the closure's OWN spellings — the declared `reads=`
/// patterns, unioned with `produces_files=` when the workspace is writable —
/// sorted and deduplicated by [`Capsule::new`]. They are PATTERNS, not resolved
/// paths: the capsule is minted before any tree is read, so the member set a
/// pattern names is decided at materialization against the head's manifest —
/// which is also the moment the two semantics agree, because
/// `resolve_read_closure`'s `glob::glob` over the worktree and `covers`'s
/// `glob::Pattern` over the manifest both answer "the entries the pattern
/// names".
///
/// `Some` only on a capsule that maps `/work` — [`Capsule::new`] refuses the
/// pair `work_view_requires_work`, the same shape `git_view_requires_work`
/// takes and for the same reason: a view with no tree to view is a claim the
/// bundle cannot render.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapsuleWorkView {
    /// The declared read/write closure, worktree-relative globs, sorted and
    /// deduplicated at mint. `capsule_assembly` writes the stage's `reads`
    /// (plus `produces_files` under a writable workspace); it is never edited
    /// after.
    pub include: Vec<SmolStr>,
}

/// The glob match options the view's pattern arm uses — `*` and `?` respect
/// `/` while `**` spans directories, the same semantics `resolve_read_closure`
/// gets for free by globbing the filesystem component-wise and the same
/// constant `output_closure`'s declared matcher compiled with.
const WORK_VIEW_GLOB_OPTIONS: glob::MatchOptions = glob::MatchOptions {
    case_sensitive: true,
    require_literal_separator: true,
    require_literal_leading_dot: false,
};

impl CapsuleWorkView {
    /// Does the view cover the `/work` member at worktree-relative `path`?
    ///
    /// The rule is the shim's, restated against manifest paths rather than
    /// filesystem entries:
    ///
    /// * an entry naming no metacharacter is a SCOPE — it covers `path` when
    ///   `path` is it or lies beneath it, the parity of a Landlock rule landed
    ///   on the path itself (a matched directory grants its whole subtree);
    /// * an entry with `*`, `?` or `[` is a GLOB — it covers `path` when it
    ///   matches `path` or any ANCESTOR directory of `path` (the same dir-grant
    ///   parity: `*` covers `src/a.rs` because it matches `src`), or when its
    ///   trailing `/**` prefix scopes over `path`;
    /// * a pattern that is absolute, carries a `..` component, or normalizes to
    ///   nothing is dropped at match — `resolve_read_closure` drops the same
    ///   patterns from the Landlock grant — while a pattern that is only `.`
    ///   components names the tree root and covers everything.
    #[must_use]
    pub fn covers(&self, path: &str) -> bool {
        self.include
            .iter()
            .any(|pattern| view_pattern_covers(pattern.as_str(), path))
    }
}

/// The glob metacharacters that distinguish a glob `include` entry from a
/// scope — `pub` because the materializer splits a glob's literal prefix off
/// the same set the matcher compiles on.
pub const WORK_VIEW_GLOB_METACHARS: &[char] = &['*', '?', '['];

/// One `include` entry's normalized worktree-relative components — the ONE
/// normalization every consumer of the view reads: [`CapsuleWorkView::covers`]
/// matching members and the materializer's enclosing-directory pass alike.
///
/// `None` for a pattern that can never name a member — empty, absolute, or
/// escaping with `..`; the same set `normalize_stage_path_closure` refuses at
/// pack load and `resolve_read_closure` drops at resolve. An entry reduced to
/// no components (a `.` or `./` spelling) returns `Some(vec![])` — the tree
/// root, which covers everything and creates nothing.
#[must_use]
pub fn work_view_pattern_components(pattern: &str) -> Option<Vec<&str>> {
    let trimmed = pattern.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('/')
        || trimmed
            .split(['/', '\\'])
            .any(|component| component == "..")
    {
        return None;
    }
    Some(
        trimmed
            .split('/')
            .filter(|component| !component.is_empty() && *component != ".")
            .collect(),
    )
}

/// One `include` entry against one manifest path — the per-pattern half of
/// [`CapsuleWorkView::covers`], which documents the rule.
fn view_pattern_covers(pattern: &str, path: &str) -> bool {
    let Some(components) = work_view_pattern_components(pattern) else {
        return false;
    };
    if components.is_empty() {
        // `.`/`./` names the tree root — the closure resolves to everything.
        return true;
    }
    let normalized = components.join("/");
    if !normalized.contains(WORK_VIEW_GLOB_METACHARS) {
        return path == normalized
            || path
                .strip_prefix(normalized.as_str())
                .is_some_and(|rest| rest.starts_with('/'));
    }
    let Ok(compiled) = glob::Pattern::new(&normalized) else {
        // An uncompilable pattern covers nothing — the shim's glob-walk would
        // have skipped it the same way.
        return false;
    };
    // `dir/**` carries its literal prefix — the subtree is covered even where
    // the compiled pattern's own `**` edge cases would not reach it.
    let dir_prefix = normalized
        .strip_suffix("/**")
        .filter(|prefix| !prefix.contains(WORK_VIEW_GLOB_METACHARS));
    let mut candidate = path;
    loop {
        if compiled.matches_with(candidate, WORK_VIEW_GLOB_OPTIONS)
            || dir_prefix.is_some_and(|prefix| {
                candidate == prefix
                    || candidate
                        .strip_prefix(prefix)
                        .is_some_and(|rest| rest.starts_with('/'))
            })
        {
            return true;
        }
        let Some((ancestor, _)) = candidate.rsplit_once('/') else {
            return false;
        };
        candidate = ancestor;
    }
}
