//! Canonical self-verifying workflow [`SourceBundle`] (ADR 0003 §8, ADR 0005).
//!
//! A `SourceBundle` is the portable authoring payload that crosses from a
//! client (`kata` CLI or SDK) to `kata-control`: the root `.star` entry file,
//! every transitively `load()`ed Starlark module, and every transitively bound
//! `subworkflow(pack = ..)` target, keyed by canonical relative paths with zero
//! host paths.
//!
//! The control plane NEVER accepts a client's compiled IR: it verifies the
//! bundle's schema, bounds, paths, per-file hashes, and self-digest, then
//! recompiles the bundle inside a confined evaluation child through an
//! in-memory loader. When the bundle carries `expected_program_hash`, any
//! disagreement between the client's expectation and the control plane's
//! recompiled `ExecutionProgram::program_hash` is refused by name
//! (`bundle_program_hash_mismatch`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::error::{KataError, KataResult};
use crate::primitives::ContentHash;
use crate::workflow::workflow_source_hash;

/// Schema version of the serialized [`SourceBundle`] wire format.
pub const SOURCE_BUNDLE_SCHEMA_VERSION: u32 = 1;

/// Maximum number of source files permitted in one [`SourceBundle`].
pub const SOURCE_BUNDLE_MAX_FILES: usize = 256;

/// Maximum UTF-8 byte length of any single file in a [`SourceBundle`] (1 MiB).
pub const SOURCE_BUNDLE_MAX_FILE_BYTES: usize = 1 << 20;

/// Maximum aggregate UTF-8 byte length of all files in a [`SourceBundle`] (8 MiB).
pub const SOURCE_BUNDLE_MAX_TOTAL_BYTES: usize = 8 << 20;

const SOURCE_BUNDLE_DIGEST_DOMAIN: &[u8] = b"kata.source_bundle.v1\0";

/// Validate and normalize a bundle-internal relative path.
///
/// # Refused set
///
/// Refuses (`bundle_invalid_path`) any path that is empty, absolute, contains
/// NUL or backslash, begins or ends with `/`, contains empty segments (`//`),
/// or contains `.` or `..` segments.
pub fn validate_bundle_path(raw: &str) -> KataResult<&str> {
    if raw.is_empty()
        || raw.starts_with('/')
        || raw.ends_with('/')
        || raw.contains('\\')
        || raw.contains('\0')
    {
        return Err(KataError::Validation(format!(
            "bundle_invalid_path: {raw:?} must be a non-empty normalized relative POSIX path"
        )));
    }
    for segment in raw.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(KataError::Validation(format!(
                "bundle_invalid_path: {raw:?} contains disallowed path segment {segment:?}"
            )));
        }
    }
    Ok(raw)
}

fn validate_subworkflow_pack_name(name: &str) -> KataResult<()> {
    let valid = !name.is_empty()
        && name != "."
        && name != ".."
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.');
    if !valid {
        return Err(KataError::Validation(format!(
            "bundle_subworkflow_invalid_name: {name:?} is not a valid subworkflow pack name"
        )));
    }
    Ok(())
}

/// Self-verifying canonical workflow source bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceBundle {
    pub schema_version: u32,
    /// Canonical relative path of the root `.star` workflow inside `files`.
    pub entry: String,
    /// Every file needed to compile `entry`, keyed by canonical relative path.
    pub files: BTreeMap<String, String>,
    /// Mapping from `subworkflow(pack = "<name>")` pack name to its canonical
    /// relative path inside `files`.
    #[serde(default)]
    pub subworkflows: BTreeMap<String, String>,
    /// Per-file content hashes (`workflow_source_hash`) matching `files`.
    pub file_hashes: BTreeMap<String, ContentHash>,
    /// Optional `ExecutionProgram::program_hash` the author expects this bundle
    /// to compile to. When set, the server refuses any disagreement by name
    /// (`bundle_program_hash_mismatch`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_program_hash: Option<ContentHash>,
    /// Canonical self-verifying digest over every other field in this bundle.
    pub digest: ContentHash,
}

impl SourceBundle {
    /// Construct and self-hash a canonical [`SourceBundle`].
    ///
    /// Validates every path, bound, entry reference, and subworkflow target
    /// before computing per-file hashes and the canonical bundle digest.
    pub fn new(
        entry: String,
        files: BTreeMap<String, String>,
        subworkflows: BTreeMap<String, String>,
        expected_program_hash: Option<ContentHash>,
    ) -> KataResult<Self> {
        let mut file_hashes = BTreeMap::new();
        for (path, content) in &files {
            file_hashes.insert(path.clone(), workflow_source_hash(content.as_bytes()));
        }
        let digest = compute_bundle_digest(
            SOURCE_BUNDLE_SCHEMA_VERSION,
            &entry,
            &files,
            &subworkflows,
            &file_hashes,
            expected_program_hash,
        );
        let bundle = Self {
            schema_version: SOURCE_BUNDLE_SCHEMA_VERSION,
            entry,
            files,
            subworkflows,
            file_hashes,
            expected_program_hash,
            digest,
        };
        bundle.verify()?;
        Ok(bundle)
    }

    /// Verify every structural invariant, size cap, per-file hash, and the
    /// canonical self-digest of this bundle.
    pub fn verify(&self) -> KataResult<()> {
        if self.schema_version != SOURCE_BUNDLE_SCHEMA_VERSION {
            return Err(KataError::Validation(format!(
                "bundle_schema_unsupported: schema_version {} is unsupported (expected {SOURCE_BUNDLE_SCHEMA_VERSION})",
                self.schema_version
            )));
        }

        validate_bundle_path(&self.entry)?;

        if self.files.is_empty() {
            return Err(KataError::Validation(
                "bundle_entry_missing: bundle carries zero files".to_owned(),
            ));
        }
        if self.files.len() > SOURCE_BUNDLE_MAX_FILES {
            return Err(KataError::Validation(format!(
                "bundle_too_many_files: bundle carries {} files, exceeding cap {SOURCE_BUNDLE_MAX_FILES}",
                self.files.len()
            )));
        }

        let mut total_bytes: usize = 0;
        for (path, content) in &self.files {
            validate_bundle_path(path)?;
            let len = content.len();
            if len > SOURCE_BUNDLE_MAX_FILE_BYTES {
                return Err(KataError::Validation(format!(
                    "bundle_file_too_large: {path:?} is {len} bytes, exceeding per-file cap {SOURCE_BUNDLE_MAX_FILE_BYTES}"
                )));
            }
            total_bytes = total_bytes.saturating_add(len);
            if total_bytes > SOURCE_BUNDLE_MAX_TOTAL_BYTES {
                return Err(KataError::Validation(format!(
                    "bundle_total_bytes_exceeded: aggregate bundle source size exceeds cap {SOURCE_BUNDLE_MAX_TOTAL_BYTES}"
                )));
            }
        }

        if !self.files.contains_key(&self.entry) {
            return Err(KataError::Validation(format!(
                "bundle_entry_missing: entry {:?} is not present in bundle files",
                self.entry
            )));
        }

        for (pack_name, target_path) in &self.subworkflows {
            validate_subworkflow_pack_name(pack_name)?;
            validate_bundle_path(target_path)?;
            if !self.files.contains_key(target_path) {
                return Err(KataError::Validation(format!(
                    "bundle_subworkflow_target_missing: subworkflow {pack_name:?} points to {target_path:?}, which is not in bundle files"
                )));
            }
        }

        if self.file_hashes.len() != self.files.len() {
            return Err(KataError::Validation(format!(
                "bundle_file_hash_mismatch: file_hashes count ({}) does not match files count ({})",
                self.file_hashes.len(),
                self.files.len()
            )));
        }
        for (path, content) in &self.files {
            let expected = workflow_source_hash(content.as_bytes());
            match self.file_hashes.get(path) {
                Some(actual) if *actual == expected => {}
                Some(actual) => {
                    return Err(KataError::Validation(format!(
                        "bundle_file_hash_mismatch: {path:?} carries hash {actual}, computed {expected}"
                    )));
                }
                None => {
                    return Err(KataError::Validation(format!(
                        "bundle_file_hash_mismatch: {path:?} is missing from file_hashes"
                    )));
                }
            }
        }

        let recomputed = compute_bundle_digest(
            self.schema_version,
            &self.entry,
            &self.files,
            &self.subworkflows,
            &self.file_hashes,
            self.expected_program_hash,
        );
        if recomputed != self.digest {
            return Err(KataError::Validation(format!(
                "bundle_digest_mismatch: bundle carries digest {}, computed {recomputed}",
                self.digest
            )));
        }

        Ok(())
    }

    /// Return the root entry file's source text after ensuring it is present.
    pub fn entry_source(&self) -> KataResult<&str> {
        self.files
            .get(&self.entry)
            .map(String::as_str)
            .ok_or_else(|| {
                KataError::Validation(format!(
                    "bundle_entry_missing: entry {:?} is not present in bundle files",
                    self.entry
                ))
            })
    }

    /// Decode a JSON-encoded [`SourceBundle`] and verify its invariants and digest.
    pub fn from_json_bytes(bytes: &[u8]) -> KataResult<Self> {
        let bundle: Self = serde_json::from_slice(bytes)
            .map_err(|error| KataError::Validation(format!("bundle_decode_failed: {error}")))?;
        bundle.verify()?;
        Ok(bundle)
    }

    /// Serialize this verified [`SourceBundle`] to canonical compact JSON bytes.
    pub fn to_json_bytes(&self) -> KataResult<Vec<u8>> {
        self.verify()?;
        serde_json::to_vec(self)
            .map_err(|error| KataError::Internal(format!("serialize SourceBundle: {error}")))
    }
}

fn write_len_prefixed(hasher: &mut blake3::Hasher, bytes: &[u8]) {
    let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    hasher.update(&len.to_le_bytes());
    hasher.update(bytes);
}

fn compute_bundle_digest(
    schema_version: u32,
    entry: &str,
    files: &BTreeMap<String, String>,
    subworkflows: &BTreeMap<String, String>,
    file_hashes: &BTreeMap<String, ContentHash>,
    expected_program_hash: Option<ContentHash>,
) -> ContentHash {
    let mut hasher = blake3::Hasher::new();
    hasher.update(SOURCE_BUNDLE_DIGEST_DOMAIN);
    hasher.update(&schema_version.to_le_bytes());
    write_len_prefixed(&mut hasher, entry.as_bytes());

    let file_count = u64::try_from(files.len()).unwrap_or(u64::MAX);
    hasher.update(&file_count.to_le_bytes());
    for (path, content) in files {
        write_len_prefixed(&mut hasher, path.as_bytes());
        write_len_prefixed(&mut hasher, content.as_bytes());
    }

    let sub_count = u64::try_from(subworkflows.len()).unwrap_or(u64::MAX);
    hasher.update(&sub_count.to_le_bytes());
    for (pack, path) in subworkflows {
        write_len_prefixed(&mut hasher, pack.as_bytes());
        write_len_prefixed(&mut hasher, path.as_bytes());
    }

    let hash_count = u64::try_from(file_hashes.len()).unwrap_or(u64::MAX);
    hasher.update(&hash_count.to_le_bytes());
    for (path, hash) in file_hashes {
        write_len_prefixed(&mut hasher, path.as_bytes());
        hasher.update(hash.as_bytes());
    }

    match expected_program_hash {
        Some(hash) => {
            hasher.update(&[1]);
            hasher.update(hash.as_bytes());
        }
        None => {
            hasher.update(&[0]);
        }
    }

    ContentHash::new(*hasher.finalize().as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal_bundle() -> SourceBundle {
        let mut files = BTreeMap::new();
        files.insert(
            "demo.star".to_owned(),
            "s = stage(id = \"s\", prompt = \"hi\")\nworkflow(\"demo\", root = [s])\n".to_owned(),
        );
        SourceBundle::new("demo.star".to_owned(), files, BTreeMap::new(), None)
            .expect("valid minimal bundle")
    }

    #[test]
    fn json_round_trip_preserves_digest_and_verifies() {
        let bundle = minimal_bundle();
        let bytes = bundle.to_json_bytes().expect("serialize");
        let decoded = SourceBundle::from_json_bytes(&bytes).expect("decode + verify");
        assert_eq!(decoded, bundle);
    }

    #[test]
    fn tampered_file_bytes_are_refused_by_name() {
        let mut bundle = minimal_bundle();
        bundle
            .files
            .insert("demo.star".to_owned(), "tampered".to_owned());
        let err = bundle.verify().expect_err("tampered bytes must fail");
        assert!(
            err.to_string().contains("bundle_file_hash_mismatch"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn tampered_digest_with_recomputed_file_hash_is_refused_by_name() {
        let mut bundle = minimal_bundle();
        let new_body = "changed".to_owned();
        bundle.file_hashes.insert(
            "demo.star".to_owned(),
            workflow_source_hash(new_body.as_bytes()),
        );
        bundle.files.insert("demo.star".to_owned(), new_body);
        let err = bundle.verify().expect_err("stale digest must fail");
        assert!(
            err.to_string().contains("bundle_digest_mismatch"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn unsupported_schema_version_is_refused_by_name() {
        let mut bundle = minimal_bundle();
        bundle.schema_version = SOURCE_BUNDLE_SCHEMA_VERSION + 1;
        let err = bundle.verify().expect_err("future schema must fail");
        assert!(
            err.to_string().contains("bundle_schema_unsupported"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn traversal_and_absolute_paths_are_refused_by_name() {
        for bad in [
            "",
            "/etc/passwd",
            "../escape.star",
            "a/../b.star",
            "./demo.star",
            "a\\b.star",
            "a//b.star",
            "demo.star/",
        ] {
            let err = validate_bundle_path(bad).expect_err("bad path must fail");
            assert!(
                err.to_string().contains("bundle_invalid_path"),
                "path {bad:?} gave unexpected error: {err}"
            );
        }
    }

    #[test]
    fn oversized_file_and_file_count_caps_are_refused_by_name() {
        let mut files = BTreeMap::new();
        files.insert(
            "big.star".to_owned(),
            "x".repeat(SOURCE_BUNDLE_MAX_FILE_BYTES + 1),
        );
        let err = SourceBundle::new("big.star".to_owned(), files, BTreeMap::new(), None)
            .expect_err("oversized file must fail");
        assert!(
            err.to_string().contains("bundle_file_too_large"),
            "unexpected error: {err}"
        );

        let mut many = BTreeMap::new();
        for i in 0..=SOURCE_BUNDLE_MAX_FILES {
            many.insert(format!("f{i}.star"), "x = 1\n".to_owned());
        }
        let err = SourceBundle::new("f0.star".to_owned(), many, BTreeMap::new(), None)
            .expect_err("too many files must fail");
        assert!(
            err.to_string().contains("bundle_too_many_files"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn unknown_json_field_is_refused() {
        let bundle = minimal_bundle();
        let mut value = serde_json::to_value(&bundle).expect("to_value");
        value
            .as_object_mut()
            .expect("object")
            .insert("sneaky".to_owned(), serde_json::json!(true));
        let bytes = serde_json::to_vec(&value).expect("to_vec");
        let err = SourceBundle::from_json_bytes(&bytes).expect_err("unknown field must fail");
        assert!(
            err.to_string().contains("bundle_decode_failed"),
            "unexpected error: {err}"
        );
    }
}
