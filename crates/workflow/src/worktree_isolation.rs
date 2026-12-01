//! The execution workspace's validation-candidate binding.
//!
//! Mints the validation-candidate binding from a provider's RECORDED status
//! without touching VCS crates or scanning a worktree's files.

use kata_types::error::KataResult;
use kata_types::execution::{
    ExecutionValidationCandidateEvidence, VALIDATION_CRITERION_CANDIDATE_EVIDENCE_SCHEMA_VERSION,
};
use kata_types::primitives::ContentHash;
use ulid::Ulid;

mod hashing;

use hashing::{
    CandidatePathHash, validation_candidate_content_hash, validation_candidate_fingerprint,
};

/// The validation-candidate binding: minted from the
/// workspace's RECORDED status (the provider's repo-view read), never a disk scan
/// of the worktree. The fingerprint folds `head_commit = None`,
/// `changed_paths = []` and a single tree-address `path_hashes` entry, so a
/// criterion's fingerprint stays comparable to itself across commits that leave
/// the tree unchanged.
pub fn validation_candidate_binding_for_recorded(
    execution_id: Ulid,
    workspace_backend: Option<&str>,
    recorded: &kata_effects_contract::RecordedWorkspaceStatus,
) -> KataResult<ExecutionValidationCandidateEvidence> {
    // The recorded candidate's content basis is its tree address — a jj
    // `MergedTree` id is not guaranteed to parse as a `ContentHash`, so fold
    // its hex bytes directly: a stable, deterministic content identity.
    let path_hashes = vec![CandidatePathHash {
        path: String::new(),
        kind: "tree",
        digest: Some(ContentHash::new(
            *blake3::hash(recorded.tree_id.as_bytes()).as_bytes(),
        )),
    }];
    let content_hash = validation_candidate_content_hash(None, &path_hashes);
    let changed_paths: Vec<String> = Vec::new();
    let fingerprint = validation_candidate_fingerprint(
        execution_id,
        workspace_backend,
        None,
        &content_hash,
        &changed_paths,
    );
    Ok(ExecutionValidationCandidateEvidence {
        schema_version: VALIDATION_CRITERION_CANDIDATE_EVIDENCE_SCHEMA_VERSION,
        execution_id: execution_id.to_string(),
        fingerprint,
        content_hash,
        workspace_backend: workspace_backend.map(ToOwned::to_owned),
        head_commit: Some(recorded.head.clone()),
        dirty: Some(false),
        changed_paths,
        // The promote pin's currency — the recorded `@`'s MergedTree id.
        tree_id: Some(recorded.tree_id.clone()),
    })
}

#[cfg(test)]
#[path = "worktree_isolation_tests.rs"]
mod tests;
