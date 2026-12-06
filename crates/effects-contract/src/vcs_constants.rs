//! Pure VCS/effects boundary constants, bounded revset query types, and
//! `.gitattributes` checkout-conversion scanning shared between the control
//! plane (`kata-workflow`, `kata-api`) and the effects worker (`kata-vcs`,
//! `kata-effects`).
//!
//! Keeping these pure types and constants in `kata-effects-contract` lets
//! `kata-control`, `kata-api`, and `kata-workflow` speak the full effects
//! boundary without linking `kata-vcs`, `jj-lib`, `gix`, or `gix-pack`.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::UnsupportedRepositoryFeature;

// ─── Repository layout & ref-naming constants ───────────────────────────────

/// Subdirectory holding per-execution jj workspaces (`<repo>/agents`).
pub const AGENTS_DIR_NAME: &str = "agents";

/// jj workspace metadata directory (`.jj`).
pub const JJ_METADATA_DIR_NAME: &str = ".jj";

/// Prefix of every ref kata parks a candidate under (`parked/<label>`).
pub const PARKED_REF_PREFIX: &str = "parked/";

/// Prefix of every per-execution candidate ref (`exec-<ulid>`).
pub const EXECUTION_REF_PREFIX: &str = "exec-";

/// Prefix of every branch `forge_export` pushes (`kata/<ulid>`).
pub const FORGE_BRANCH_PREFIX: &str = "kata/";

// ─── Refusal token constants ────────────────────────────────────────────────

/// The execution workspace's `@` is not the commit the head row recorded.
pub const OCI_CANDIDATE_DIVERGED: &str = "oci_candidate_diverged";

/// The execution workspace's on-disk working copy carries edits outside a recorded delta.
pub const OCI_CANDIDATE_DISK_DIVERGED: &str = "oci_candidate_disk_diverged";

/// A park found its `parked/<...>` ref already naming a commit other than the candidate.
pub const PARKED_REF_OCCUPIED: &str = "parked_ref_occupied";

/// The commit `promote` would land does not carry the recorded candidate's tree.
pub const OCI_DELIVERED_TREE_DIVERGED: &str = "oci_delivered_tree_diverged";

/// A `forge_export` would push a commit that is neither the latest `commit` nor `promote`.
pub const FORGE_EXPORT_UNCOMMITTED_CANDIDATE: &str = "forge_export_uncommitted_candidate";

/// The repository names no single git remote to push a `forge_export` to.
pub const FORGE_REMOTE_UNRESOLVED: &str = "forge_remote_unresolved";

/// The export's push remote names no forge repository (`HOST/OWNER/REPO`).
pub const FORGE_REPOSITORY_UNRESOLVED: &str = "forge_export_repository_unresolved";

/// A view or record outlived a write the disk lost; the repository store cannot read it.
pub const REPOSITORY_TORN: &str = "repository_torn";

// ─── Bounded revset query types ─────────────────────────────────────────────

/// Maximum result count used when callers do not provide a tighter bound.
pub const DEFAULT_REVSET_LIMIT: usize = 64;

/// Hard upper bound on revset query results so confined prompt templates cannot
/// request unbounded commit scans in the parent or `kata-effects` process.
pub const MAX_REVSET_LIMIT: usize = 1024;

/// A commit returned from a bounded revset query.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct RevsetCommit {
    /// Commit ID in full hexadecimal form.
    pub commit_id: String,
    /// Change ID in full hexadecimal form.
    pub change_id: String,
}

/// Structured diagnostics for revset evaluation.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum RevsetDiagnostic {
    /// The caller provided an empty query.
    EmptyQuery,
    /// The query could not be parsed or lowered.
    Invalid { message: String },
    /// A symbol or prefix was ambiguous.
    Ambiguous { message: String },
    /// The query resolved successfully but matched no commits.
    EmptyResult,
    /// The query matched more commits than the requested bound.
    Truncated { limit: usize },
    /// Evaluation failed after successful resolution.
    Evaluation { message: String },
}

/// Bounded structured result for a revset query.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct RevsetQueryResult {
    /// Original query text.
    pub query: String,
    /// Maximum number of commits included in `commits`.
    pub limit: usize,
    /// Matching commits, bounded by `limit`.
    pub commits: Vec<RevsetCommit>,
    /// Diagnostics collected while parsing, resolving, or evaluating.
    pub diagnostics: Vec<RevsetDiagnostic>,
}

impl RevsetQueryResult {
    /// True when the query produced at least one commit and no hard diagnostic.
    #[must_use]
    pub fn is_success(&self) -> bool {
        !self.commits.is_empty()
            && !self.diagnostics.iter().any(|diagnostic| {
                matches!(
                    diagnostic,
                    RevsetDiagnostic::EmptyQuery
                        | RevsetDiagnostic::Invalid { .. }
                        | RevsetDiagnostic::Ambiguous { .. }
                        | RevsetDiagnostic::Evaluation { .. }
                )
            })
    }
}

// ─── Pure `.gitattributes` checkout-conversion scanner ──────────────────────

/// Scan one `.gitattributes` file's bytes for the checkout-conversion
/// declarations the `oci` admission census refuses (`filter`, `ident`,
/// `working-tree-encoding`, `eol=crlf`, expanded through `[attr]` macros).
#[must_use]
pub fn checkout_conversion_findings(
    source: &str,
    bytes: &[u8],
) -> Vec<UnsupportedRepositoryFeature> {
    let mut findings = Vec::new();
    emit_checkout_conversion_findings(&[(source.to_string(), bytes.to_vec())], &mut findings);
    findings
}

/// Scan a stack of attribute sources (`.gitattributes` files and
/// `$GIT_DIR/info/attributes`) and emit refused checkout-conversion findings
/// expanded through stack-wide `[attr]` macros.
pub fn emit_checkout_conversion_findings(
    sources: &[(String, Vec<u8>)],
    findings: &mut Vec<UnsupportedRepositoryFeature>,
) {
    let mut macros = BTreeMap::new();
    let mut rules = Vec::new();
    for (source, bytes) in sources {
        for line in String::from_utf8_lossy(bytes).lines() {
            let Some((pattern, attrs)) = parse_attribute_line(line) else {
                continue;
            };
            if let Some(name) = pattern.strip_prefix("[attr]") {
                if is_attribute_name(name) {
                    macros.insert(name.to_string(), attrs);
                }
            } else {
                rules.push((source.clone(), pattern, attrs));
            }
        }
    }
    for (source, pattern, attrs) in rules {
        for (name, state) in attrs {
            eval_attribute(
                &name,
                &state,
                &pattern,
                &source,
                &macros,
                &mut BTreeSet::new(),
                findings,
            );
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum AttributeState {
    Set,
    Unset,
    Unspecified,
    Value(String),
}

fn parse_attribute_line(line: &str) -> Option<(String, Vec<(String, AttributeState)>)> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let (pattern, rest) = if let Some(quoted) = line.strip_prefix('"') {
        let mut pattern = String::new();
        let mut chars = quoted.chars();
        let mut closed = false;
        while let Some(c) = chars.next() {
            match c {
                '"' => {
                    closed = true;
                    break;
                }
                '\\' => match chars.next() {
                    Some('n') => pattern.push('\n'),
                    Some('t') => pattern.push('\t'),
                    Some('r') => pattern.push('\r'),
                    Some(other) => pattern.push(other),
                    None => pattern.push('\\'),
                },
                _ => pattern.push(c),
            }
        }
        if !closed {
            return None;
        }
        (pattern, chars.as_str())
    } else {
        match line.find(char::is_whitespace) {
            Some(split) => (line[..split].to_string(), &line[split..]),
            None => (line.to_string(), ""),
        }
    };
    let attrs = rest
        .split_whitespace()
        .filter_map(|token| {
            let (name, state) = if let Some(unset) = token.strip_prefix('-') {
                (unset, AttributeState::Unset)
            } else if let Some(unspecified) = token.strip_prefix('!') {
                (unspecified, AttributeState::Unspecified)
            } else if let Some((name, value)) = token.split_once('=') {
                (name, AttributeState::Value(value.to_string()))
            } else {
                (token, AttributeState::Set)
            };
            is_attribute_name(name).then(|| (name.to_string(), state))
        })
        .collect();
    Some((pattern, attrs))
}

fn is_attribute_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

fn push_unique<T: PartialEq>(items: &mut Vec<T>, item: T) {
    if !items.contains(&item) {
        items.push(item);
    }
}

fn eval_attribute(
    name: &str,
    state: &AttributeState,
    pattern: &str,
    source: &str,
    macros: &BTreeMap<String, Vec<(String, AttributeState)>>,
    visited: &mut BTreeSet<String>,
    findings: &mut Vec<UnsupportedRepositoryFeature>,
) {
    if matches!(state, AttributeState::Set)
        && let Some(expansion) = macros.get(name)
        && visited.insert(name.to_string())
    {
        for (name, state) in expansion {
            eval_attribute(name, state, pattern, source, macros, visited, findings);
        }
        return;
    }
    let conversion = match (name, state) {
        ("filter", AttributeState::Value(value)) => {
            push_unique(
                findings,
                UnsupportedRepositoryFeature::GitFilter {
                    source: source.to_string(),
                    pattern: pattern.to_string(),
                    value: Some(value.clone()),
                },
            );
            return;
        }
        ("filter", AttributeState::Set) => {
            push_unique(
                findings,
                UnsupportedRepositoryFeature::GitFilter {
                    source: source.to_string(),
                    pattern: pattern.to_string(),
                    value: None,
                },
            );
            return;
        }
        ("ident", AttributeState::Set) => Some("ident".to_string()),
        ("ident", AttributeState::Value(value)) => Some(format!("ident={value}")),
        ("working-tree-encoding", AttributeState::Set) => Some("working-tree-encoding".to_string()),
        ("working-tree-encoding", AttributeState::Value(value)) => {
            Some(format!("working-tree-encoding={value}"))
        }
        ("eol", AttributeState::Value(value)) => value
            .eq_ignore_ascii_case("crlf")
            .then(|| format!("eol={value}")),
        _ => None,
    };
    if let Some(attribute) = conversion {
        push_unique(
            findings,
            UnsupportedRepositoryFeature::GitCheckoutConversion {
                source: source.to_string(),
                pattern: pattern.to_string(),
                attribute,
            },
        );
    }
}
