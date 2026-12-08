//! Off-host Cloudflare R2 backup spool shipper, verifier, and restore fetcher
//! (ADR 0003 §10).
//!
//! Uses pure-Rust AWS SigV4 (`crate::r2_sigv4`) over `reqwest` — zero S3 SDK,
//! zero TypeScript. Designed to run in a separate host-owned operator/shipper
//! unit so `kata-control serve` never holds off-host backup credentials.
//!
//! # Crash-window & integrity invariants
//!
//! * **Commit-point manifest LAST on upload:** every member file of a committed
//!   spool snapshot is uploaded with exact signed `Content-Length` and
//!   `x-amz-content-sha256` BEFORE `<prefix>/backups/<snapshot_id>/backup-manifest.json`
//!   is written. An interrupted upload leaves no visible committed snapshot.
//! * **Uncommit-point manifest FIRST on prune:** deleting a superseded remote
//!   snapshot removes `backup-manifest.json` FIRST, then deletes member blobs.
//! * **Fail-closed download verification:** every member's exact byte length
//!   and SHA-256 digest (plus `R2BackupManifest::files_sha256`) are verified
//!   before handing the reconstructed artifact to
//!   [`kata_core::store::backup::restore_data_dir`].
//! * **Zero private keys or credentials shipped:** refuses `.key`, `.pem`,
//!   `main-identity.json`, `.env`, `logins/`, and symlinks fail-closed.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::path::{Component, Path, PathBuf};

use chrono::Utc;
use kata_content_contract::{ContentError, HEADER_AMZ_CONTENT_SHA256};
use kata_core::store::backup::{
    BackupManifest, MANIFEST_NAME, TREES_SUBDIR, list_committed_snapshots, lock_spool_shared,
    mark_snapshot_shipped, preflight_restore_artifact, read_manifest, restore_data_dir,
    validate_snapshot_id,
};
use reqwest::header;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::ensure_rustls_provider;
use crate::r2_sigv4::{
    PresignParams, PutIntegrity, aws_uri_encode, derive_signing_key, hmac_sha256, parse_endpoint,
    presign_s3_request, sha256_hex,
};

/// Schema version for [`R2BackupManifest`].
pub const BACKUP_SHIP_MANIFEST_SCHEMA_VERSION: u32 = 1;

/// Commit-point object name written LAST for each shipped snapshot in R2.
pub const R2_BACKUP_MANIFEST_NAME: &str = "backup-manifest.json";

/// Remote object name storing the inner `kata-core` `backup-manifest.json`
/// so `R2_BACKUP_MANIFEST_NAME` serves cleanly as the signed R2 commit point.
pub const R2_ARTIFACT_MANIFEST_NAME: &str = "kata-backup-manifest.json";

/// Advisory remote index listing committed snapshots under `<prefix>/backups/`.
pub const R2_BACKUP_INDEX_NAME: &str = "index.json";

/// Default presigned URL TTL for backup shipping requests (seconds).
pub const DEFAULT_BACKUP_PRESIGN_TTL_SECS: u64 = 300;

const FILES_DIGEST_DOMAIN: &[u8] = b"kata.backup.r2-manifest.files.v1\0";
const SIGV4_ALGORITHM: &str = "AWS4-HMAC-SHA256";
const S3_SERVICE: &str = "s3";
const UNSIGNED_PAYLOAD: &str = "UNSIGNED-PAYLOAD";

/// Configuration for [`R2BackupShipper`].
#[derive(Clone)]
pub struct R2BackupConfig {
    /// S3-compatible R2 endpoint (e.g., `https://<account_id>.r2.cloudflarestorage.com`).
    pub endpoint: String,
    /// R2 bucket name.
    pub bucket: String,
    /// Optional key prefix isolating backups (e.g., `"prod-control"` ->
    /// `prod-control/backups/<snapshot_id>/...`). Empty uses `backups/<snapshot_id>/...`.
    pub prefix: String,
    /// Signing region (`"auto"` for Cloudflare R2).
    pub region: String,
    /// R2 S3 API access key ID.
    pub access_key_id: String,
    /// R2 S3 API secret access key (redacted in `Debug`).
    pub secret_access_key: String,
    /// Presigned URL lifetime in seconds (1..=604800).
    pub presign_ttl_secs: u64,
}

impl std::fmt::Debug for R2BackupConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("R2BackupConfig")
            .field("endpoint", &self.endpoint)
            .field("bucket", &self.bucket)
            .field("prefix", &self.prefix)
            .field("region", &self.region)
            .field("access_key_id", &"<redacted>")
            .field("secret_access_key", &"<redacted>")
            .field("presign_ttl_secs", &self.presign_ttl_secs)
            .finish()
    }
}

impl R2BackupConfig {
    /// Validate configuration fail-closed and return normalized prefix (no leading/trailing `/`).
    pub fn validate(&self) -> Result<String, ContentError> {
        let _ = parse_endpoint(&self.endpoint)?;
        if self.bucket.trim().is_empty() {
            return Err(ContentError::InvalidRequest(
                "R2 backup bucket must be non-empty".to_owned(),
            ));
        }
        if self.region.trim().is_empty() {
            return Err(ContentError::InvalidRequest(
                "R2 backup region must be non-empty".to_owned(),
            ));
        }
        if self.access_key_id.trim().is_empty() || self.secret_access_key.trim().is_empty() {
            return Err(ContentError::InvalidRequest(
                "R2 backup access_key_id and secret_access_key must be non-empty".to_owned(),
            ));
        }
        if self.presign_ttl_secs == 0 || self.presign_ttl_secs > 604_800 {
            return Err(ContentError::InvalidRequest(format!(
                "R2 backup presign_ttl_secs must be in 1..=604800, got {}",
                self.presign_ttl_secs
            )));
        }
        let normalized = self.prefix.trim().trim_matches('/').to_owned();
        if normalized.contains("..") || normalized.contains('\\') || normalized.contains('\0') {
            return Err(ContentError::InvalidRequest(format!(
                "R2 backup prefix `{}` contains forbidden path characters",
                self.prefix
            )));
        }
        Ok(normalized)
    }
}

/// One file member recorded in [`R2BackupManifest`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct R2BackupFileEntry {
    /// Path relative to the local snapshot artifact root (e.g. `stores/operational.db`,
    /// `backup-manifest.json`, `identity/admission.db`, `trees/cas/...`).
    pub rel_path: String,
    /// Relative key under `<prefix>/backups/<snapshot_id>/`.
    pub remote_rel_path: String,
    /// Exact file size in bytes.
    pub size_bytes: u64,
    /// Lowercase 64-hex SHA-256 digest of the file bytes.
    pub sha256: String,
}

/// Commit-point manifest written LAST to `<prefix>/backups/<snapshot_id>/backup-manifest.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct R2BackupManifest {
    /// Schema version (must equal [`BACKUP_SHIP_MANIFEST_SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// Snapshot identifier (`spool-<YYYYMMDDTHHMMSSZ>-<ulid>`).
    pub snapshot_id: String,
    /// Inner backup manifest creation timestamp (Unix milliseconds).
    pub created_at_ms: u64,
    /// Shipping timestamp when uploaded to R2 (Unix milliseconds).
    pub shipped_at_ms: u64,
    /// Number of member files in [`Self::files`].
    pub file_count: usize,
    /// Sum of `size_bytes` across all [`Self::files`].
    pub total_bytes: u64,
    /// Every member file of this snapshot, sorted lexicographically by `rel_path`.
    pub files: Vec<R2BackupFileEntry>,
    /// Domain-separated SHA-256 hex digest over canonical [`Self::files`] JSON.
    pub files_sha256: String,
}

/// Summary of one committed snapshot discovered in R2.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteSnapshotSummary {
    pub snapshot_id: String,
    pub created_at_ms: u64,
    pub shipped_at_ms: u64,
    pub file_count: usize,
    pub total_bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RemoteBackupIndex {
    schema_version: u32,
    latest: Option<String>,
    updated_at_ms: u64,
    snapshots: Vec<RemoteSnapshotSummary>,
}

/// Outcome of shipping a single committed local snapshot to R2.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShipSnapshotReport {
    pub snapshot_id: String,
    pub manifest_key: String,
    pub uploaded_files: usize,
    pub total_bytes: u64,
    pub already_shipped: bool,
}

/// Outcome of shipping all unshipped snapshots from a local spool directory.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShipSpoolReport {
    pub shipped: Vec<ShipSnapshotReport>,
    pub skipped_already_shipped: Vec<String>,
    pub pruned_remote: Vec<String>,
}

/// Outcome of downloading and verifying a snapshot from R2 into a local directory.
#[derive(Clone, Debug)]
pub struct DownloadVerifyReport {
    pub snapshot_id: String,
    pub manifest: R2BackupManifest,
    pub verified_files: usize,
    pub verified_bytes: u64,
    pub artifact_dir: PathBuf,
}

/// Pure-Rust SigV4 off-host R2 backup shipper and fail-closed restore downloader.
pub struct R2BackupShipper {
    config: R2BackupConfig,
    normalized_prefix: String,
    client: reqwest::Client,
}

impl std::fmt::Debug for R2BackupShipper {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("R2BackupShipper")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl R2BackupShipper {
    /// Construct a validated [`R2BackupShipper`].
    pub fn new(config: R2BackupConfig) -> Result<Self, ContentError> {
        ensure_rustls_provider();
        let normalized_prefix = config.validate()?;
        // Use HTTP/1.1 for S3/R2 object transfers: matches `R2ContentPlane` and
        // avoids HTTP/2 edge resets on large single-shot PUT uploads.
        let client = reqwest::Client::builder()
            .http1_only()
            .build()
            .map_err(|err| {
                ContentError::BackendUnavailable(format!("r2 backup http client init: {err}"))
            })?;
        Ok(Self {
            config,
            normalized_prefix,
            client,
        })
    }

    /// Key prefix containing all shipped snapshots (`<prefix>/backups` or `backups`).
    #[must_use]
    pub fn backups_prefix(&self) -> String {
        if self.normalized_prefix.is_empty() {
            "backups".to_owned()
        } else {
            format!("{}/backups", self.normalized_prefix)
        }
    }

    /// Object key prefix for one snapshot (`<prefix>/backups/<snapshot_id>`).
    #[must_use]
    pub fn snapshot_prefix(&self, snapshot_id: &str) -> String {
        format!("{}/{snapshot_id}", self.backups_prefix())
    }

    /// Object key for a snapshot's commit-point `backup-manifest.json`.
    #[must_use]
    pub fn snapshot_manifest_key(&self, snapshot_id: &str) -> String {
        format!(
            "{}/{R2_BACKUP_MANIFEST_NAME}",
            self.snapshot_prefix(snapshot_id)
        )
    }

    /// Upload a single committed local snapshot directory to R2 idempotently.
    ///
    /// Every member file is uploaded with exact `Content-Length` and
    /// `x-amz-content-sha256` BEFORE writing the commit-point
    /// `backup-manifest.json` LAST.
    pub async fn ship_snapshot(
        &self,
        snapshot_dir: &Path,
        snapshot_id: &str,
    ) -> Result<ShipSnapshotReport, ContentError> {
        validate_snapshot_id(snapshot_id)
            .map_err(|err| ContentError::InvalidRequest(err.to_string()))?;

        // Validate the local snapshot carries a valid kata-core backup manifest.
        let inner_manifest = read_manifest(snapshot_dir).map_err(|err| {
            ContentError::InvalidRequest(format!(
                "local snapshot {} failed manifest validation: {err}",
                snapshot_dir.display()
            ))
        })?;

        let manifest_key = self.snapshot_manifest_key(snapshot_id);
        if self.head_object(&manifest_key).await?.is_some() {
            let existing = self.fetch_and_validate_manifest(snapshot_id).await?;
            return Ok(ShipSnapshotReport {
                snapshot_id: snapshot_id.to_owned(),
                manifest_key,
                uploaded_files: 0,
                total_bytes: existing.total_bytes,
                already_shipped: true,
            });
        }

        // Collect every regular file deterministically, refusing symlinks & secrets.
        let local_files = collect_snapshot_files(snapshot_dir)?;
        let mut entries = Vec::with_capacity(local_files.len());
        let mut total_bytes = 0u64;

        for (rel_path, abs_path) in &local_files {
            let remote_rel_path = if rel_path == MANIFEST_NAME {
                R2_ARTIFACT_MANIFEST_NAME.to_owned()
            } else {
                rel_path.clone()
            };
            let bytes = fs::read(abs_path).map_err(|err| {
                ContentError::InvalidRequest(format!(
                    "read snapshot file {} failed: {err}",
                    abs_path.display()
                ))
            })?;
            let size_bytes = bytes.len() as u64;
            let sha256 = sha256_hex(&bytes);
            let object_key = format!("{}/{remote_rel_path}", self.snapshot_prefix(snapshot_id));
            self.put_verified_object(&object_key, bytes, &sha256)
                .await?;
            total_bytes = total_bytes.saturating_add(size_bytes);
            entries.push(R2BackupFileEntry {
                rel_path: rel_path.clone(),
                remote_rel_path,
                size_bytes,
                sha256,
            });
        }

        entries.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
        let files_sha256 = compute_files_sha256(&entries)?;
        let shipped_at_ms = crate::unix_now_secs().saturating_mul(1_000);
        let r2_manifest = R2BackupManifest {
            schema_version: BACKUP_SHIP_MANIFEST_SCHEMA_VERSION,
            snapshot_id: snapshot_id.to_owned(),
            created_at_ms: inner_manifest.created_at_ms,
            shipped_at_ms,
            file_count: entries.len(),
            total_bytes,
            files: entries,
            files_sha256,
        };
        let manifest_bytes = serde_json::to_vec_pretty(&r2_manifest).map_err(|err| {
            ContentError::InvalidRequest(format!("encode R2 backup manifest: {err}"))
        })?;
        let manifest_sha256 = sha256_hex(&manifest_bytes);

        // COMMIT POINT: upload `backup-manifest.json` strictly LAST.
        self.put_verified_object(&manifest_key, manifest_bytes, &manifest_sha256)
            .await?;

        // Best-effort refresh of advisory remote index.json; list_remote_snapshots
        // discovers committed snapshots authoritatively via ListObjectsV2.
        let _ = self.refresh_remote_index().await;

        Ok(ShipSnapshotReport {
            snapshot_id: snapshot_id.to_owned(),
            manifest_key,
            uploaded_files: r2_manifest.file_count,
            total_bytes,
            already_shipped: false,
        })
    }

    /// Ship all unshipped committed snapshots from `spool_dir` idempotently,
    /// marking each shipped in `<spool_dir>/spool-index.json`, and optionally
    /// pruning superseded remote snapshots beyond `retain_remote`.
    ///
    /// Holds the shared advisory `.spool.lock` while reading `spool-index.json`
    /// and uploading each snapshot directory (preventing concurrent retention
    /// pruning from deleting a snapshot mid-upload), then releases the shared
    /// lock before calling `mark_snapshot_shipped` (which acquires the exclusive
    /// lock briefly to update `spool-index.json`).
    pub async fn ship_spool(
        &self,
        spool_dir: &Path,
        retain_remote: Option<usize>,
    ) -> Result<ShipSpoolReport, ContentError> {
        if let Some(retain) = retain_remote
            && retain == 0
        {
            return Err(ContentError::InvalidRequest(
                "retain_remote must be >= 1".to_owned(),
            ));
        }
        if !spool_dir.is_dir() {
            let pruned_remote = match retain_remote {
                Some(keep) => self.prune_remote_snapshots(keep).await?,
                None => Vec::new(),
            };
            return Ok(ShipSpoolReport {
                shipped: Vec::new(),
                skipped_already_shipped: Vec::new(),
                pruned_remote,
            });
        }

        // Acquire shared lock on blocking pool to read committed snapshot roster.
        let initial_dir = spool_dir.to_path_buf();
        let (initial_shared_lock, committed) = tokio::task::spawn_blocking(move || {
            let lock = lock_spool_shared(&initial_dir)?;
            let committed = list_committed_snapshots(&initial_dir)?;
            Ok::<_, kata_types::KataError>((lock, committed))
        })
        .await
        .map_err(|err| ContentError::BackendUnavailable(format!("spool lock join failed: {err}")))?
        .map_err(|err| ContentError::InvalidRequest(format!("read spool index: {err}")))?;

        let mut shipped = Vec::new();
        let mut skipped_already_shipped = Vec::new();
        let mut pending_ids = Vec::new();
        for entry in committed {
            if entry.shipped_at_ms.is_some() {
                skipped_already_shipped.push(entry.snapshot_id);
            } else {
                pending_ids.push(entry.snapshot_id);
            }
        }

        let mut active_shared_lock = Some(initial_shared_lock);
        for snapshot_id in pending_ids {
            let shared_lock = if let Some(lock) = active_shared_lock.take() {
                lock
            } else {
                let dir = spool_dir.to_path_buf();
                tokio::task::spawn_blocking(move || lock_spool_shared(&dir))
                    .await
                    .map_err(|err| {
                        ContentError::BackendUnavailable(format!(
                            "spool shared lock join failed: {err}"
                        ))
                    })?
                    .map_err(|err| {
                        ContentError::BackendUnavailable(format!(
                            "acquire shared spool lock on {}: {err}",
                            spool_dir.display()
                        ))
                    })?
            };

            let snap_dir = spool_dir.join(&snapshot_id);
            if !snap_dir.is_dir() {
                // Concurrently pruned between iterations before upload started.
                drop(shared_lock);
                continue;
            }
            let report = self.ship_snapshot(&snap_dir, &snapshot_id).await?;
            // Release shared lock BEFORE `mark_snapshot_shipped` acquires exclusive lock.
            drop(shared_lock);

            let now_ms = crate::unix_now_secs().saturating_mul(1_000);
            let dir_for_mark = spool_dir.to_path_buf();
            let id_for_mark = snapshot_id.clone();
            let mark_res = tokio::task::spawn_blocking(move || {
                mark_snapshot_shipped(&dir_for_mark, &id_for_mark, now_ms)
            })
            .await
            .map_err(|err| {
                ContentError::BackendUnavailable(format!(
                    "mark_snapshot_shipped join failed: {err}"
                ))
            })?;
            if let Err(err) = mark_res {
                // If retention pruned the already-uploaded snapshot right after
                // we dropped the shared lock, the snapshot is already durable in R2.
                if snap_dir.exists() {
                    return Err(ContentError::BackendUnavailable(format!(
                        "mark snapshot {snapshot_id} shipped in {}: {err}",
                        spool_dir.display()
                    )));
                }
            }
            shipped.push(report);
        }
        drop(active_shared_lock);

        let pruned_remote = match retain_remote {
            Some(keep) => self.prune_remote_snapshots(keep).await?,
            None => Vec::new(),
        };

        Ok(ShipSpoolReport {
            shipped,
            skipped_already_shipped,
            pruned_remote,
        })
    }

    /// List all committed snapshots present in R2 under `<prefix>/backups/`,
    /// ordered oldest -> newest by `(created_at_ms, snapshot_id)`.
    ///
    /// Ignores any incomplete/torn snapshot upload that lacks its commit-point
    /// `backup-manifest.json`.
    pub async fn list_remote_snapshots(&self) -> Result<Vec<RemoteSnapshotSummary>, ContentError> {
        let prefix = format!("{}/", self.backups_prefix());
        let keys = self.list_objects_with_prefix(&prefix).await?;
        let manifest_suffix = format!("/{R2_BACKUP_MANIFEST_NAME}");
        let mut snapshot_ids = BTreeSet::new();
        for key in keys {
            let Some(rest) = key.strip_prefix(&prefix) else {
                continue;
            };
            let Some(snap_id) = rest.strip_suffix(&manifest_suffix) else {
                continue;
            };
            if !snap_id.contains('/') && validate_snapshot_id(snap_id).is_ok() {
                snapshot_ids.insert(snap_id.to_owned());
            }
        }

        let mut summaries = Vec::with_capacity(snapshot_ids.len());
        for snap_id in snapshot_ids {
            let manifest = self.fetch_and_validate_manifest(&snap_id).await?;
            summaries.push(RemoteSnapshotSummary {
                snapshot_id: manifest.snapshot_id,
                created_at_ms: manifest.created_at_ms,
                shipped_at_ms: manifest.shipped_at_ms,
                file_count: manifest.file_count,
                total_bytes: manifest.total_bytes,
            });
        }
        summaries.sort_by(|a, b| {
            a.created_at_ms
                .cmp(&b.created_at_ms)
                .then_with(|| a.snapshot_id.cmp(&b.snapshot_id))
        });
        Ok(summaries)
    }

    /// Prune superseded remote snapshots beyond `retain_count` (keeping the
    /// newest `retain_count` committed snapshots).
    ///
    /// Deletes each pruned snapshot's `backup-manifest.json` FIRST before
    /// deleting its member objects.
    pub async fn prune_remote_snapshots(
        &self,
        retain_count: usize,
    ) -> Result<Vec<String>, ContentError> {
        if retain_count == 0 {
            return Err(ContentError::InvalidRequest(
                "remote retention count must be >= 1".to_owned(),
            ));
        }
        let snapshots = self.list_remote_snapshots().await?;
        if snapshots.len() <= retain_count {
            return Ok(Vec::new());
        }
        let excess = snapshots.len() - retain_count;
        let mut pruned = Vec::with_capacity(excess);
        for snap in snapshots.into_iter().take(excess) {
            let _ = self.delete_remote_snapshot(&snap.snapshot_id).await?;
            pruned.push(snap.snapshot_id);
        }
        let _ = self.refresh_remote_index().await;
        Ok(pruned)
    }

    /// Delete one remote snapshot, removing its commit-point `backup-manifest.json`
    /// FIRST so an interrupted deletion never leaves a torn visible snapshot.
    pub async fn delete_remote_snapshot(&self, snapshot_id: &str) -> Result<usize, ContentError> {
        validate_snapshot_id(snapshot_id)
            .map_err(|err| ContentError::InvalidRequest(err.to_string()))?;
        let manifest_key = self.snapshot_manifest_key(snapshot_id);
        let mut deleted = 0usize;
        if self.delete_object(&manifest_key).await? {
            deleted += 1;
        }
        let snap_prefix = format!("{}/", self.snapshot_prefix(snapshot_id));
        let remaining = self.list_objects_with_prefix(&snap_prefix).await?;
        for key in remaining {
            if key == manifest_key {
                continue;
            }
            if self.delete_object(&key).await? {
                deleted += 1;
            }
        }
        Ok(deleted)
    }

    /// Delete every object under `<prefix>/backups/` (refuses if `prefix` is empty
    /// to prevent accidental unprefixed bucket wipes). Useful for isolated live proofs.
    pub async fn delete_all_under_prefix(&self) -> Result<usize, ContentError> {
        if self.normalized_prefix.is_empty() {
            return Err(ContentError::InvalidRequest(
                "delete_all_under_prefix refuses an empty prefix".to_owned(),
            ));
        }
        let prefix = format!("{}/", self.backups_prefix());
        let keys = self.list_objects_with_prefix(&prefix).await?;
        let mut deleted = 0usize;
        // Delete backup-manifest.json objects first, then remaining objects.
        let mut manifest_keys = Vec::new();
        let mut other_keys = Vec::new();
        for key in keys {
            if key.ends_with(&format!("/{R2_BACKUP_MANIFEST_NAME}")) {
                manifest_keys.push(key);
            } else {
                other_keys.push(key);
            }
        }
        for key in manifest_keys.into_iter().chain(other_keys) {
            if self.delete_object(&key).await? {
                deleted += 1;
            }
        }
        Ok(deleted)
    }

    /// Resolve `"latest"` or an explicit `snapshot_id`, download every member
    /// from R2 into `dest_dir`, and verify EVERY file's exact size and SHA-256
    /// against `backup-manifest.json` before returning.
    ///
    /// Fails closed on missing, truncated, or tampered files.
    pub async fn download_and_verify_to_dir(
        &self,
        snapshot_id: &str,
        dest_dir: &Path,
    ) -> Result<DownloadVerifyReport, ContentError> {
        let resolved_id = if snapshot_id == "latest" {
            let snapshots = self.list_remote_snapshots().await?;
            snapshots
                .last()
                .map(|s| s.snapshot_id.clone())
                .ok_or_else(|| {
                    ContentError::InvalidRequest(format!(
                        "no committed backup snapshots found in R2 under `{}`",
                        self.backups_prefix()
                    ))
                })?
        } else {
            validate_snapshot_id(snapshot_id)
                .map_err(|err| ContentError::InvalidRequest(err.to_string()))?;
            snapshot_id.to_owned()
        };

        let manifest = self.fetch_and_validate_manifest(&resolved_id).await?;
        fs::create_dir_all(dest_dir).map_err(|err| {
            ContentError::BackendUnavailable(format!(
                "create restore staging dir {}: {err}",
                dest_dir.display()
            ))
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let _ = fs::set_permissions(dest_dir, fs::Permissions::from_mode(0o700));
        }

        let mut verified_files = 0usize;
        let mut verified_bytes = 0u64;
        for entry in &manifest.files {
            validate_safe_member_rel_path(&entry.rel_path)?;
            validate_safe_member_rel_path(&entry.remote_rel_path)?;
            let key = format!(
                "{}/{}",
                self.snapshot_prefix(&resolved_id),
                entry.remote_rel_path
            );
            let bytes = self.get_object_bytes(&key).await?;
            let actual_len = bytes.len() as u64;
            if actual_len != entry.size_bytes {
                return Err(ContentError::SizeMismatch {
                    expected: entry.size_bytes,
                    actual: actual_len,
                });
            }
            let actual_sha = sha256_hex(&bytes);
            if actual_sha != entry.sha256 {
                return Err(ContentError::InvalidRequest(format!(
                    "R2 backup member `{}` SHA-256 mismatch: expected {}, got {actual_sha}",
                    entry.rel_path, entry.sha256
                )));
            }

            let target = dest_dir.join(&entry.rel_path);
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent).map_err(|err| {
                    ContentError::BackendUnavailable(format!(
                        "create parent {}: {err}",
                        parent.display()
                    ))
                })?;
            }
            write_verified_staging_file(&target, &bytes)?;
            verified_files += 1;
            verified_bytes = verified_bytes.saturating_add(actual_len);
        }

        // Cross-check the reconstructed kata-core manifest before handing off.
        let inner_manifest = read_manifest(dest_dir).map_err(|err| {
            ContentError::InvalidRequest(format!(
                "downloaded R2 snapshot `{resolved_id}` failed kata-core manifest validation: {err}"
            ))
        })?;
        // S3/R2 object stores do not materialize empty directories; recreate empty
        // `trees/<tree_root>` directories claimed by the verified inner manifest so
        // `preflight_restore_artifact` finds real directories even when a tree had 0 files.
        if !inner_manifest.tree_roots.is_empty() {
            let trees_root = dest_dir.join(TREES_SUBDIR);
            fs::create_dir_all(&trees_root).map_err(|err| {
                ContentError::BackendUnavailable(format!(
                    "create restored trees root {}: {err}",
                    trees_root.display()
                ))
            })?;
            for tree_name in &inner_manifest.tree_roots {
                validate_safe_member_rel_path(tree_name)?;
                if tree_name.contains('/') {
                    return Err(ContentError::InvalidRequest(format!(
                        "invalid tree root name `{tree_name}` in inner backup manifest"
                    )));
                }
                let tree_dir = trees_root.join(tree_name);
                fs::create_dir_all(&tree_dir).map_err(|err| {
                    ContentError::BackendUnavailable(format!(
                        "create restored tree dir {}: {err}",
                        tree_dir.display()
                    ))
                })?;
            }
        }

        Ok(DownloadVerifyReport {
            snapshot_id: resolved_id,
            manifest,
            verified_files,
            verified_bytes,
            artifact_dir: dest_dir.to_path_buf(),
        })
    }

    /// Download, verify every member's SHA-256 against R2's `backup-manifest.json`,
    /// preflight the reconstructed artifact, and restore it into `target_data_dir`
    /// via [`kata_core::store::backup::restore_data_dir`].
    pub async fn download_and_verify_from_r2(
        &self,
        snapshot_id: &str,
        target_data_dir: &Path,
        restore_config_to: Option<&Path>,
    ) -> Result<(DownloadVerifyReport, BackupManifest), ContentError> {
        let staging_root = create_private_staging_dir("kata-r2-restore")?;
        let result = async {
            let dl_report = self
                .download_and_verify_to_dir(snapshot_id, &staging_root)
                .await?;
            preflight_restore_artifact(&staging_root, target_data_dir, restore_config_to).map_err(
                |err| {
                    ContentError::InvalidRequest(format!(
                        "restore preflight failed for R2 snapshot `{}`: {err}",
                        dl_report.snapshot_id
                    ))
                },
            )?;
            let restored_manifest =
                restore_data_dir(&staging_root, target_data_dir, restore_config_to).map_err(
                    |err| {
                        ContentError::BackendUnavailable(format!(
                            "restore_data_dir failed for R2 snapshot `{}`: {err}",
                            dl_report.snapshot_id
                        ))
                    },
                )?;
            Ok((dl_report, restored_manifest))
        }
        .await;
        let _ = fs::remove_dir_all(&staging_root);
        result
    }

    /// List object keys matching `key_prefix` via SigV4 `ListObjectsV2`.
    pub async fn list_objects_with_prefix(
        &self,
        key_prefix: &str,
    ) -> Result<Vec<String>, ContentError> {
        let mut keys = Vec::new();
        let mut continuation_token: Option<String> = None;

        loop {
            let url = self.presign_list_objects_v2(key_prefix, continuation_token.as_deref())?;
            let resp = self.client.get(&url).send().await.map_err(|err| {
                ContentError::BackendUnavailable(format!("R2 ListObjectsV2 failed: {err}"))
            })?;
            let status = resp.status();
            let body = resp.text().await.map_err(|err| {
                ContentError::BackendUnavailable(format!("R2 ListObjectsV2 body read: {err}"))
            })?;
            if !status.is_success() {
                return Err(ContentError::BackendUnavailable(format!(
                    "R2 ListObjectsV2 returned HTTP {status}: {body}"
                )));
            }
            let page = parse_list_objects_v2_xml(&body);
            keys.extend(page.keys);
            if page.is_truncated {
                let Some(next) = page.next_continuation_token else {
                    return Err(ContentError::BackendUnavailable(
                        "R2 ListObjectsV2 reported IsTruncated=true without NextContinuationToken"
                            .to_owned(),
                    ));
                };
                continuation_token = Some(next);
            } else {
                break;
            }
        }

        keys.sort();
        Ok(keys)
    }

    async fn fetch_and_validate_manifest(
        &self,
        snapshot_id: &str,
    ) -> Result<R2BackupManifest, ContentError> {
        let key = self.snapshot_manifest_key(snapshot_id);
        let bytes = self.get_object_bytes(&key).await?;
        let manifest: R2BackupManifest = serde_json::from_slice(&bytes).map_err(|err| {
            ContentError::InvalidRequest(format!(
                "malformed R2 backup manifest for `{snapshot_id}`: {err}"
            ))
        })?;
        validate_r2_manifest(&manifest, snapshot_id)?;
        Ok(manifest)
    }

    async fn refresh_remote_index(&self) -> Result<(), ContentError> {
        let snapshots = self.list_remote_snapshots().await?;
        let index = RemoteBackupIndex {
            schema_version: BACKUP_SHIP_MANIFEST_SCHEMA_VERSION,
            latest: snapshots.last().map(|s| s.snapshot_id.clone()),
            updated_at_ms: crate::unix_now_secs().saturating_mul(1_000),
            snapshots,
        };
        let bytes = serde_json::to_vec_pretty(&index).map_err(|err| {
            ContentError::InvalidRequest(format!("encode remote backup index: {err}"))
        })?;
        let sha = sha256_hex(&bytes);
        let key = format!("{}/{R2_BACKUP_INDEX_NAME}", self.backups_prefix());
        self.put_verified_object(&key, bytes, &sha).await
    }

    async fn put_verified_object(
        &self,
        object_key: &str,
        bytes: Vec<u8>,
        sha256_hex_str: &str,
    ) -> Result<(), ContentError> {
        let size_bytes = bytes.len() as u64;
        let signed = presign_s3_request(&PresignParams {
            method: "PUT",
            endpoint: &self.config.endpoint,
            bucket: &self.config.bucket,
            object_key,
            region: &self.config.region,
            access_key_id: &self.config.access_key_id,
            secret_access_key: &self.config.secret_access_key,
            now: Utc::now(),
            expires_secs: self.config.presign_ttl_secs,
            put_integrity: Some(PutIntegrity {
                content_length: size_bytes,
                content_sha256_hex: sha256_hex_str,
            }),
        })?;

        let resp = self
            .client
            .put(&signed.url)
            .header(header::CONTENT_LENGTH, size_bytes)
            .header(HEADER_AMZ_CONTENT_SHA256, sha256_hex_str)
            .body(bytes)
            .send()
            .await
            .map_err(|err| {
                ContentError::BackendUnavailable(format!("R2 PUT `{object_key}` transport: {err}"))
            })?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            if status.is_client_error() {
                return Err(ContentError::InvalidRequest(format!(
                    "R2 rejected PUT `{object_key}` with HTTP {status}: {body}"
                )));
            }
            return Err(ContentError::BackendUnavailable(format!(
                "R2 PUT `{object_key}` failed with HTTP {status}: {body}"
            )));
        }
        Ok(())
    }

    async fn get_object_bytes(&self, object_key: &str) -> Result<Vec<u8>, ContentError> {
        let signed = presign_s3_request(&PresignParams {
            method: "GET",
            endpoint: &self.config.endpoint,
            bucket: &self.config.bucket,
            object_key,
            region: &self.config.region,
            access_key_id: &self.config.access_key_id,
            secret_access_key: &self.config.secret_access_key,
            now: Utc::now(),
            expires_secs: self.config.presign_ttl_secs,
            put_integrity: None,
        })?;
        let resp = self.client.get(&signed.url).send().await.map_err(|err| {
            ContentError::BackendUnavailable(format!("R2 GET `{object_key}` transport: {err}"))
        })?;
        let status = resp.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            return Err(ContentError::InvalidRequest(format!(
                "R2 backup object `{object_key}` not found (HTTP 404)"
            )));
        }
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(ContentError::BackendUnavailable(format!(
                "R2 GET `{object_key}` failed with HTTP {status}: {body}"
            )));
        }
        let body = resp.bytes().await.map_err(|err| {
            ContentError::BackendUnavailable(format!("R2 GET `{object_key}` body read: {err}"))
        })?;
        Ok(body.to_vec())
    }

    async fn head_object(&self, object_key: &str) -> Result<Option<u64>, ContentError> {
        let signed = presign_s3_request(&PresignParams {
            method: "HEAD",
            endpoint: &self.config.endpoint,
            bucket: &self.config.bucket,
            object_key,
            region: &self.config.region,
            access_key_id: &self.config.access_key_id,
            secret_access_key: &self.config.secret_access_key,
            now: Utc::now(),
            expires_secs: self.config.presign_ttl_secs,
            put_integrity: None,
        })?;
        let resp = self.client.head(&signed.url).send().await.map_err(|err| {
            ContentError::BackendUnavailable(format!("R2 HEAD `{object_key}` transport: {err}"))
        })?;
        let status = resp.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !status.is_success() {
            return Err(ContentError::BackendUnavailable(format!(
                "R2 HEAD `{object_key}` failed with HTTP {status}"
            )));
        }
        let len = resp
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        Ok(Some(len))
    }

    async fn delete_object(&self, object_key: &str) -> Result<bool, ContentError> {
        let signed = presign_s3_request(&PresignParams {
            method: "DELETE",
            endpoint: &self.config.endpoint,
            bucket: &self.config.bucket,
            object_key,
            region: &self.config.region,
            access_key_id: &self.config.access_key_id,
            secret_access_key: &self.config.secret_access_key,
            now: Utc::now(),
            expires_secs: self.config.presign_ttl_secs,
            put_integrity: None,
        })?;
        let resp = self
            .client
            .delete(&signed.url)
            .send()
            .await
            .map_err(|err| {
                ContentError::BackendUnavailable(format!(
                    "R2 DELETE `{object_key}` transport: {err}"
                ))
            })?;
        let status = resp.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            return Ok(false);
        }
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(ContentError::BackendUnavailable(format!(
                "R2 DELETE `{object_key}` failed with HTTP {status}: {body}"
            )));
        }
        Ok(true)
    }

    fn presign_list_objects_v2(
        &self,
        prefix: &str,
        continuation_token: Option<&str>,
    ) -> Result<String, ContentError> {
        let endpoint = parse_endpoint(&self.config.endpoint)?;
        let mut raw_uri = String::new();
        if !endpoint.base_path.is_empty() {
            raw_uri.push_str(&endpoint.base_path);
        }
        raw_uri.push('/');
        raw_uri.push_str(self.config.bucket.trim_matches('/'));
        let canonical_uri = aws_uri_encode(&raw_uri, false);

        let now = Utc::now();
        let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
        let date_stamp = now.format("%Y%m%d").to_string();
        let credential_scope = format!(
            "{date_stamp}/{}/{S3_SERVICE}/aws4_request",
            self.config.region
        );
        let credential = format!("{}/{credential_scope}", self.config.access_key_id);

        let mut query_params = BTreeMap::new();
        query_params.insert("X-Amz-Algorithm".to_owned(), SIGV4_ALGORITHM.to_owned());
        query_params.insert("X-Amz-Credential".to_owned(), credential);
        query_params.insert("X-Amz-Date".to_owned(), amz_date.clone());
        query_params.insert(
            "X-Amz-Expires".to_owned(),
            self.config.presign_ttl_secs.to_string(),
        );
        query_params.insert("X-Amz-SignedHeaders".to_owned(), "host".to_owned());
        query_params.insert("list-type".to_owned(), "2".to_owned());
        if !prefix.is_empty() {
            query_params.insert("prefix".to_owned(), prefix.to_owned());
        }
        if let Some(tok) = continuation_token {
            query_params.insert("continuation-token".to_owned(), tok.to_owned());
        }

        // SigV4 canonical query string sorts by URI-encoded parameter name.
        let mut encoded_pairs: Vec<(String, String)> = query_params
            .iter()
            .map(|(k, v)| (aws_uri_encode(k, true), aws_uri_encode(v, true)))
            .collect();
        encoded_pairs.sort();
        let canonical_query = encoded_pairs
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("&");

        let canonical_headers = format!("host:{}\n", endpoint.host_header.trim());
        let canonical_request = format!(
            "GET\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\nhost\n{UNSIGNED_PAYLOAD}"
        );
        let canonical_request_hash = sha256_hex(canonical_request.as_bytes());
        let string_to_sign =
            format!("{SIGV4_ALGORITHM}\n{amz_date}\n{credential_scope}\n{canonical_request_hash}");
        let signing_key = derive_signing_key(
            &self.config.secret_access_key,
            &date_stamp,
            &self.config.region,
            S3_SERVICE,
        );
        let signature = hex::encode(hmac_sha256(&signing_key, string_to_sign.as_bytes()));

        Ok(format!(
            "{}://{}{canonical_uri}?{canonical_query}&X-Amz-Signature={signature}",
            endpoint.scheme, endpoint.host_header
        ))
    }
}

/// Public helper forwarding to [`R2BackupShipper::download_and_verify_from_r2`].
pub async fn download_and_verify_from_r2(
    config: R2BackupConfig,
    snapshot_id: &str,
    target_data_dir: &Path,
    restore_config_to: Option<&Path>,
) -> Result<(DownloadVerifyReport, BackupManifest), ContentError> {
    let shipper = R2BackupShipper::new(config)?;
    shipper
        .download_and_verify_from_r2(snapshot_id, target_data_dir, restore_config_to)
        .await
}

fn compute_files_sha256(files: &[R2BackupFileEntry]) -> Result<String, ContentError> {
    let json = serde_json::to_vec(files).map_err(|err| {
        ContentError::InvalidRequest(format!("serialize manifest files for digest: {err}"))
    })?;
    let mut hasher = Sha256::new();
    hasher.update(FILES_DIGEST_DOMAIN);
    hasher.update(&json);
    Ok(hex::encode(hasher.finalize()))
}

fn validate_r2_manifest(
    manifest: &R2BackupManifest,
    expected_snapshot_id: &str,
) -> Result<(), ContentError> {
    if manifest.schema_version != BACKUP_SHIP_MANIFEST_SCHEMA_VERSION {
        return Err(ContentError::InvalidRequest(format!(
            "unsupported R2 backup manifest schema_version {} (expected {BACKUP_SHIP_MANIFEST_SCHEMA_VERSION})",
            manifest.schema_version
        )));
    }
    if manifest.snapshot_id != expected_snapshot_id {
        return Err(ContentError::InvalidRequest(format!(
            "R2 backup manifest snapshot_id `{}` != requested `{expected_snapshot_id}`",
            manifest.snapshot_id
        )));
    }
    if manifest.file_count != manifest.files.len() {
        return Err(ContentError::InvalidRequest(format!(
            "R2 backup manifest file_count {} != files.len() {}",
            manifest.file_count,
            manifest.files.len()
        )));
    }
    let expected_files_sha = compute_files_sha256(&manifest.files)?;
    if manifest.files_sha256 != expected_files_sha {
        return Err(ContentError::InvalidRequest(format!(
            "R2 backup manifest files_sha256 mismatch: manifest has {}, computed {expected_files_sha}",
            manifest.files_sha256
        )));
    }
    let mut seen_rel = BTreeSet::new();
    let mut total_bytes = 0u64;
    let mut has_inner_manifest = false;
    for entry in &manifest.files {
        validate_safe_member_rel_path(&entry.rel_path)?;
        validate_safe_member_rel_path(&entry.remote_rel_path)?;
        if entry.sha256.len() != 64 || !entry.sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(ContentError::InvalidRequest(format!(
                "invalid SHA-256 `{}` for member `{}`",
                entry.sha256, entry.rel_path
            )));
        }
        if !seen_rel.insert(entry.rel_path.as_str()) {
            return Err(ContentError::InvalidRequest(format!(
                "duplicate member `{}` in R2 backup manifest",
                entry.rel_path
            )));
        }
        if entry.rel_path == MANIFEST_NAME {
            has_inner_manifest = true;
        }
        total_bytes = total_bytes.saturating_add(entry.size_bytes);
    }
    if total_bytes != manifest.total_bytes {
        return Err(ContentError::InvalidRequest(format!(
            "R2 backup manifest total_bytes {} != sum of members {total_bytes}",
            manifest.total_bytes
        )));
    }
    if !has_inner_manifest {
        return Err(ContentError::InvalidRequest(format!(
            "R2 backup manifest for `{expected_snapshot_id}` is missing required `{MANIFEST_NAME}` member"
        )));
    }
    Ok(())
}

/// Strictly validate a relative snapshot member path (refusing traversal,
/// absolute paths, and any private-key/credential filename per ADR 0003 §10).
pub fn validate_safe_member_rel_path(rel_path: &str) -> Result<(), ContentError> {
    if rel_path.is_empty() || rel_path.contains('\0') || rel_path.contains('\\') {
        return Err(ContentError::InvalidRequest(format!(
            "forbidden backup member path `{rel_path}`"
        )));
    }
    let p = Path::new(rel_path);
    let mut comps = Vec::new();
    for comp in p.components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_str().ok_or_else(|| {
                    ContentError::InvalidRequest(format!(
                        "non-UTF-8 segment in backup member path `{rel_path}`"
                    ))
                })?;
                if s.eq_ignore_ascii_case("logins") {
                    return Err(ContentError::InvalidRequest(format!(
                        "refusing to ship/restore credential directory member `{rel_path}`"
                    )));
                }
                comps.push(s);
            }
            _ => {
                return Err(ContentError::InvalidRequest(format!(
                    "backup member path `{rel_path}` contains forbidden path component"
                )));
            }
        }
    }
    let Some(&file_name) = comps.last() else {
        return Err(ContentError::InvalidRequest(format!(
            "empty backup member path `{rel_path}`"
        )));
    };
    let forbidden_ext = Path::new(file_name).extension().is_some_and(|ext| {
        ext.eq_ignore_ascii_case("key")
            || ext.eq_ignore_ascii_case("pem")
            || ext.eq_ignore_ascii_case("p12")
            || ext.eq_ignore_ascii_case("pfx")
    });
    if forbidden_ext
        || file_name.eq_ignore_ascii_case("main-identity.json")
        || file_name.eq_ignore_ascii_case(".env")
    {
        return Err(ContentError::InvalidRequest(format!(
            "refusing private key or credential file `{rel_path}` in backup artifact (ADR 0003 §10)"
        )));
    }
    Ok(())
}

fn collect_snapshot_files(root: &Path) -> Result<Vec<(String, PathBuf)>, ContentError> {
    let mut out = Vec::new();
    walk_snapshot_files(root, root, &mut out)?;
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

fn walk_snapshot_files(
    root: &Path,
    dir: &Path,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<(), ContentError> {
    let entries = fs::read_dir(dir).map_err(|err| {
        ContentError::InvalidRequest(format!("read_dir {} failed: {err}", dir.display()))
    })?;
    for entry in entries {
        let entry = entry.map_err(|err| {
            ContentError::InvalidRequest(format!(
                "read_dir entry in {} failed: {err}",
                dir.display()
            ))
        })?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).map_err(|err| {
            ContentError::InvalidRequest(format!("lstat {} failed: {err}", path.display()))
        })?;
        if meta.file_type().is_symlink() {
            return Err(ContentError::InvalidRequest(format!(
                "refusing symlink `{}` inside backup snapshot",
                path.display()
            )));
        }
        if meta.is_dir() {
            walk_snapshot_files(root, &path, out)?;
        } else if meta.is_file() {
            let rel = path
                .strip_prefix(root)
                .map_err(|err| ContentError::InvalidRequest(format!("strip_prefix: {err}")))?;
            let rel_str = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy())
                .collect::<Vec<_>>()
                .join("/");
            validate_safe_member_rel_path(&rel_str)?;
            out.push((rel_str, path));
        } else {
            return Err(ContentError::InvalidRequest(format!(
                "refusing non-regular file `{}` inside backup snapshot",
                path.display()
            )));
        }
    }
    Ok(())
}

fn write_verified_staging_file(path: &Path, bytes: &[u8]) -> Result<(), ContentError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600).custom_flags(libc_o_nofollow());
    }
    let mut f = opts.open(path).map_err(|err| {
        ContentError::BackendUnavailable(format!(
            "create verified restore file {}: {err}",
            path.display()
        ))
    })?;
    f.write_all(bytes).map_err(|err| {
        ContentError::BackendUnavailable(format!(
            "write verified restore file {}: {err}",
            path.display()
        ))
    })?;
    f.sync_all().map_err(|err| {
        ContentError::BackendUnavailable(format!(
            "fsync verified restore file {}: {err}",
            path.display()
        ))
    })?;
    Ok(())
}

#[cfg(unix)]
const fn libc_o_nofollow() -> i32 {
    0x20000
}

fn create_private_staging_dir(prefix: &str) -> Result<PathBuf, ContentError> {
    let base = std::env::temp_dir();
    let pid = std::process::id();
    for attempt in 0..64u32 {
        let nonce = format!("{prefix}-{pid}-{}-{attempt}", crate::unix_now_secs());
        let candidate = base.join(nonce);
        match fs::create_dir(&candidate) {
            Ok(()) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt as _;
                    let _ = fs::set_permissions(&candidate, fs::Permissions::from_mode(0o700));
                }
                return Ok(candidate);
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => {
                return Err(ContentError::BackendUnavailable(format!(
                    "create staging dir {}: {err}",
                    candidate.display()
                )));
            }
        }
    }
    Err(ContentError::BackendUnavailable(
        "failed to allocate unique private restore staging directory".to_owned(),
    ))
}

struct ListObjectsPage {
    keys: Vec<String>,
    is_truncated: bool,
    next_continuation_token: Option<String>,
}

fn parse_list_objects_v2_xml(xml: &str) -> ListObjectsPage {
    let keys = extract_xml_tag_values(xml, "Key");
    let is_truncated = extract_xml_tag_values(xml, "IsTruncated")
        .first()
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));
    let next_continuation_token = extract_xml_tag_values(xml, "NextContinuationToken")
        .into_iter()
        .next()
        .filter(|s| !s.is_empty());
    ListObjectsPage {
        keys,
        is_truncated,
        next_continuation_token,
    }
}

fn extract_xml_tag_values(xml: &str, tag: &str) -> Vec<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let mut values = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find(&open) {
        let after_open = &rest[start + open.len()..];
        let Some(end) = after_open.find(&close) else {
            break;
        };
        values.push(unescape_xml(&after_open[..end]));
        rest = &after_open[end + close.len()..];
    }
    values
}

fn unescape_xml(raw: &str) -> String {
    raw.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

/// Compute streaming SHA-256 hex digest of a file on disk.
pub fn sha256_file_hex(path: &Path) -> io::Result<String> {
    let mut f = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::Router;
    use axum::body::Bytes;
    use axum::extract::{Path as AxumPath, Query, State};
    use axum::http::{HeaderMap, Method, StatusCode};
    use axum::response::IntoResponse;
    use axum::routing::any;
    use kata_core::store::backup::{SnapshotSpoolConfig, SnapshotSpoolTier, capture_to_spool};
    use parking_lot::Mutex;
    use rusqlite::{Connection, OpenFlags};

    use super::*;
    use crate::r2_sigv4::verify_presigned_sigv4;

    const TEST_AK: &str = "kata-backup-test-ak";
    const TEST_SK: &str = "kata-backup-test-sk-secret";
    const TEST_BUCKET: &str = "kata-backup-bucket";

    #[derive(Default)]
    struct MockR2State {
        objects: Mutex<BTreeMap<String, Vec<u8>>>,
        upload_order: Mutex<Vec<String>>,
        delete_order: Mutex<Vec<String>>,
        tamper_key_on_get: Mutex<Option<String>>,
        put_delay_ms: std::sync::atomic::AtomicU64,
        first_put_started: tokio::sync::Notify,
    }

    async fn spawn_mock_r2() -> (String, Arc<MockR2State>, tokio::task::JoinHandle<()>) {
        let state = Arc::new(MockR2State::default());
        let app = Router::new()
            .route("/{bucket}", any(handle_bucket_list))
            .route("/{bucket}/{*key}", any(handle_object_op))
            .with_state(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (format!("http://{addr}"), state, handle)
    }

    fn header_map_to_btree(headers: &HeaderMap) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        for (k, v) in headers {
            if let Ok(s) = v.to_str() {
                out.insert(k.as_str().to_ascii_lowercase(), s.to_owned());
            }
        }
        out
    }

    async fn handle_bucket_list(
        State(state): State<Arc<MockR2State>>,
        AxumPath(bucket): AxumPath<String>,
        Query(params): Query<BTreeMap<String, String>>,
        req_uri: axum::http::Uri,
        headers: HeaderMap,
    ) -> impl IntoResponse {
        if bucket != TEST_BUCKET {
            return (StatusCode::NOT_FOUND, "bucket not found").into_response();
        }
        let hmap = header_map_to_btree(&headers);
        let raw_query = req_uri.query().unwrap_or("");
        if let Err(err) = verify_presigned_sigv4(
            "GET",
            &format!("/{bucket}"),
            raw_query,
            &hmap,
            TEST_AK,
            TEST_SK,
            "auto",
            Utc::now(),
        ) {
            return (StatusCode::FORBIDDEN, format!("SigV4 failed: {err}")).into_response();
        }
        let prefix = params.get("prefix").cloned().unwrap_or_default();
        let keys: Vec<String> = state
            .objects
            .lock()
            .keys()
            .filter(|k| k.starts_with(&prefix))
            .cloned()
            .collect();
        let mut xml = String::from(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult><IsTruncated>false</IsTruncated>",
        );
        for k in keys {
            xml.push_str("<Contents><Key>");
            xml.push_str(&k);
            xml.push_str("</Key></Contents>");
        }
        xml.push_str("</ListBucketResult>");
        (StatusCode::OK, xml).into_response()
    }

    async fn handle_object_op(
        State(state): State<Arc<MockR2State>>,
        method: Method,
        AxumPath((bucket, key)): AxumPath<(String, String)>,
        req_uri: axum::http::Uri,
        headers: HeaderMap,
        body: Bytes,
    ) -> impl IntoResponse {
        if bucket != TEST_BUCKET {
            return (StatusCode::NOT_FOUND, "bucket not found").into_response();
        }
        let hmap = header_map_to_btree(&headers);
        let raw_query = req_uri.query().unwrap_or("");
        let verified = match verify_presigned_sigv4(
            method.as_str(),
            &format!("/{bucket}/{key}"),
            raw_query,
            &hmap,
            TEST_AK,
            TEST_SK,
            "auto",
            Utc::now(),
        ) {
            Ok(v) => v,
            Err(err) => {
                return (StatusCode::FORBIDDEN, format!("SigV4 failed: {err}")).into_response();
            }
        };

        match method {
            Method::PUT => {
                state.first_put_started.notify_waiters();
                let delay = state.put_delay_ms.load(std::sync::atomic::Ordering::SeqCst);
                if delay > 0 {
                    tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
                }
                let actual_sha = sha256_hex(&body);
                if verified.signed_payload_sha256.as_deref() != Some(actual_sha.as_str()) {
                    return (StatusCode::BAD_REQUEST, "XAmzContentSHA256Mismatch").into_response();
                }
                state.objects.lock().insert(key.clone(), body.to_vec());
                state.upload_order.lock().push(key);
                StatusCode::OK.into_response()
            }
            Method::HEAD => {
                let guard = state.objects.lock();
                if let Some(obj) = guard.get(&key) {
                    (
                        StatusCode::OK,
                        [(header::CONTENT_LENGTH, obj.len().to_string())],
                    )
                        .into_response()
                } else {
                    StatusCode::NOT_FOUND.into_response()
                }
            }
            Method::GET => {
                let guard = state.objects.lock();
                if let Some(obj) = guard.get(&key) {
                    let mut out = obj.clone();
                    if state.tamper_key_on_get.lock().as_deref() == Some(key.as_str())
                        && !out.is_empty()
                    {
                        out[0] ^= 0xff;
                    }
                    (StatusCode::OK, out).into_response()
                } else {
                    StatusCode::NOT_FOUND.into_response()
                }
            }
            Method::DELETE => {
                let existed = state.objects.lock().remove(&key).is_some();
                state.delete_order.lock().push(key);
                if existed {
                    StatusCode::NO_CONTENT.into_response()
                } else {
                    StatusCode::NOT_FOUND.into_response()
                }
            }
            _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
        }
    }

    fn seed_test_data_dir(data_dir: &Path, marker: &str) {
        fs::create_dir_all(data_dir).unwrap();
        let op = kata_core::OperationalDb::open(data_dir.join("operational.db")).unwrap();
        let exec_id = "01ARZ3NDEKTSV4RRFFQ69G5FAV".parse().unwrap();
        op.submit_execution(
            exec_id,
            &kata_core::ProgramRecord {
                program_hash: kata_types::primitives::ContentHash::new([0x33; 32]),
                schema_version: 4,
                program_json: format!("{{\"marker\":\"{marker}\"}}").into_bytes(),
            },
            &kata_core::InvocationRecord {
                schema_version: 1,
                kind: kata_core::InvocationKind::Workflow,
                admission_digest: kata_types::identity_algebra::AdmissionDigest(
                    kata_types::primitives::ContentHash::new([0x33; 32]),
                ),
                invocation_json: b"{}".to_vec(),
            },
        )
        .unwrap();
        let cas =
            kata_core::store::cas::CasStore::open(data_dir.join("cas.db"), data_dir.join("cas"))
                .unwrap();
        let _ = cas.put(&vec![0x77_u8; kata_core::store::cas::INLINE_THRESHOLD + 64]);
    }

    #[tokio::test]
    async fn r2_backup_ship_commit_order_tamper_refusal_prune_and_independent_restore() {
        let (endpoint, state, server) = spawn_mock_r2().await;
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path().join("data");
        let spool_dir = tmp.path().join("spool");
        seed_test_data_dir(&data_dir, "ship-roundtrip-1");

        let spool_cfg = SnapshotSpoolConfig {
            spool_dir: spool_dir.clone(),
            interval_secs: 300,
            retention_count: 4,
            tier: SnapshotSpoolTier::Full,
        };
        let cap1 = capture_to_spool(&data_dir, None, &spool_cfg).unwrap();
        let cap2 = capture_to_spool(&data_dir, None, &spool_cfg).unwrap();

        let r2_cfg = R2BackupConfig {
            endpoint,
            bucket: TEST_BUCKET.to_owned(),
            prefix: "cluster-a".to_owned(),
            region: "auto".to_owned(),
            access_key_id: TEST_AK.to_owned(),
            secret_access_key: TEST_SK.to_owned(),
            presign_ttl_secs: 300,
        };
        let shipper = R2BackupShipper::new(r2_cfg.clone()).unwrap();

        // 1. Ship both snapshots from spool; assert backup-manifest.json is uploaded LAST per snapshot.
        let ship_report = shipper.ship_spool(&spool_dir, None).await.unwrap();
        assert_eq!(ship_report.shipped.len(), 2);
        assert!(ship_report.skipped_already_shipped.is_empty());

        {
            let order = state.upload_order.lock();
            let cap1_manifest_idx = order
                .iter()
                .position(|k| k == &shipper.snapshot_manifest_key(&cap1.snapshot_id))
                .expect("cap1 manifest uploaded");
            for (idx, key) in order.iter().enumerate() {
                if key.starts_with(&format!("{}/", shipper.snapshot_prefix(&cap1.snapshot_id)))
                    && key != &shipper.snapshot_manifest_key(&cap1.snapshot_id)
                {
                    assert!(
                        idx < cap1_manifest_idx,
                        "member `{key}` must upload BEFORE commit-point backup-manifest.json"
                    );
                }
            }
        }

        // 2. Second ship_spool is idempotent (both skipped).
        let ship_again = shipper.ship_spool(&spool_dir, None).await.unwrap();
        assert!(ship_again.shipped.is_empty());
        assert_eq!(ship_again.skipped_already_shipped.len(), 2);

        // 3. Torn/uncommitted remote upload (no backup-manifest.json) is invisible to list_remote_snapshots.
        state.objects.lock().insert(
            "cluster-a/backups/spool-20261208T000000Z-01ARZ3NDEKTSV4RRFFQ69G5FAV/stores/operational.db".to_owned(),
            b"torn-upload".to_vec(),
        );
        let listed = shipper.list_remote_snapshots().await.unwrap();
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0].snapshot_id, cap1.snapshot_id);
        assert_eq!(listed[1].snapshot_id, cap2.snapshot_id);

        // 4. Tampered remote blob is refused fail-closed before restore mutates target!
        let tampered_target = tmp.path().join("restored-tampered");
        *state.tamper_key_on_get.lock() = Some(format!(
            "{}/stores/operational.db",
            shipper.snapshot_prefix(&cap2.snapshot_id)
        ));
        let err = shipper
            .download_and_verify_from_r2("latest", &tampered_target, None)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("SHA-256 mismatch"),
            "expected SHA-256 tamper refusal, got: {err}"
        );
        assert!(
            !tampered_target.join("operational.db").exists(),
            "tampered restore must not write operational.db"
        );
        *state.tamper_key_on_get.lock() = None;

        // 5. Clean download + verify + restore from "latest" -> verify through a SECOND read-only SQLite handle!
        let restored_dir = tmp.path().join("restored-clean");
        let (dl_report, _manifest) = shipper
            .download_and_verify_from_r2("latest", &restored_dir, None)
            .await
            .unwrap();
        assert_eq!(dl_report.snapshot_id, cap2.snapshot_id);
        let ro = Connection::open_with_flags(
            restored_dir.join("operational.db"),
            OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        let prog_json: Vec<u8> = ro
            .query_row("SELECT program_json FROM programs LIMIT 1", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(
            String::from_utf8(prog_json).unwrap(),
            "{\"marker\":\"ship-roundtrip-1\"}"
        );

        // 6. Prune remote snapshots to retain 1 -> deletes cap1 manifest FIRST, leaving only cap2.
        let pruned = shipper.prune_remote_snapshots(1).await.unwrap();
        assert_eq!(pruned, vec![cap1.snapshot_id.clone()]);
        let after_prune = shipper.list_remote_snapshots().await.unwrap();
        assert_eq!(after_prune.len(), 1);
        assert_eq!(after_prune[0].snapshot_id, cap2.snapshot_id);
        assert_eq!(
            state.delete_order.lock().first().map(String::as_str),
            Some(shipper.snapshot_manifest_key(&cap1.snapshot_id).as_str()),
            "prune must delete backup-manifest.json FIRST"
        );

        server.abort();
    }

    #[test]
    fn refuses_private_key_and_traversal_member_paths() {
        for bad in [
            "../escape.db",
            "/etc/passwd",
            "identity/control.ed25519.key",
            "main-identity.json",
            "logins/anthropic-claude.json",
            "secret.pem",
            ".env",
        ] {
            assert!(
                validate_safe_member_rel_path(bad).is_err(),
                "must refuse forbidden path `{bad}`"
            );
        }
        for good in [
            "backup-manifest.json",
            "stores/operational.db",
            "identity/admission.db",
            "trees/cas/ab/abcdef",
            "kata.toml",
        ] {
            assert!(
                validate_safe_member_rel_path(good).is_ok(),
                "must accept valid path `{good}`"
            );
        }
    }

    #[test]
    fn debug_redacts_r2_credentials() {
        let cfg = R2BackupConfig {
            endpoint: "https://example.r2.cloudflarestorage.com".into(),
            bucket: "b".into(),
            prefix: "p".into(),
            region: "auto".into(),
            access_key_id: "SUPER_SECRET_AK".into(),
            secret_access_key: "SUPER_SECRET_SK".into(),
            presign_ttl_secs: 300,
        };
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("SUPER_SECRET_AK"));
        assert!(!dbg.contains("SUPER_SECRET_SK"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn r2_ship_spool_holds_shared_lock_blocking_concurrent_retention_prune_during_upload() {
        let (endpoint, state, server) = spawn_mock_r2().await;
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path().join("data");
        let spool_dir = tmp.path().join("spool");
        seed_test_data_dir(&data_dir, "concurrent-prune-lock");

        let spool_cfg = SnapshotSpoolConfig {
            spool_dir: spool_dir.clone(),
            interval_secs: 60,
            retention_count: 1,
            tier: SnapshotSpoolTier::Full,
        };
        let cap1 = capture_to_spool(&data_dir, None, &spool_cfg).unwrap();

        // Slow each mock PUT slightly so a concurrent `capture_to_spool` with
        // `retention_count = 1` collides mid-upload and must wait on `.spool.lock`.
        state
            .put_delay_ms
            .store(40, std::sync::atomic::Ordering::SeqCst);

        let shipper = R2BackupShipper::new(R2BackupConfig {
            endpoint,
            bucket: TEST_BUCKET.to_owned(),
            prefix: "lock-proof".to_owned(),
            region: "auto".to_owned(),
            access_key_id: TEST_AK.to_owned(),
            secret_access_key: TEST_SK.to_owned(),
            presign_ttl_secs: 300,
        })
        .unwrap();

        let notify_state = Arc::clone(&state);
        let d_capture = data_dir.clone();
        let cfg_capture = spool_cfg.clone();
        let cap1_dir = cap1.snapshot_dir.clone();
        let prune_task = tokio::spawn(async move {
            notify_state.first_put_started.notified().await;
            let cap2 = tokio::task::spawn_blocking(move || {
                capture_to_spool(&d_capture, None, &cfg_capture).unwrap()
            })
            .await
            .unwrap();
            assert!(
                !cap1_dir.exists(),
                "cap1 should be pruned after upload lock drops"
            );
            cap2
        });

        let ship_report = shipper.ship_spool(&spool_dir, None).await.unwrap();
        assert_eq!(ship_report.shipped.len(), 1);
        assert_eq!(ship_report.shipped[0].snapshot_id, cap1.snapshot_id);

        let cap2 = prune_task.await.unwrap();
        assert_ne!(cap2.snapshot_id, cap1.snapshot_id);
        assert!(cap2.snapshot_dir.is_dir());

        // Verify cap1 uploaded cleanly to R2 and restores intact!
        let restored = tmp.path().join("restored-from-r2");
        let (dl, _) = shipper
            .download_and_verify_from_r2(&cap1.snapshot_id, &restored, None)
            .await
            .unwrap();
        assert_eq!(dl.snapshot_id, cap1.snapshot_id);
        assert!(restored.join("operational.db").is_file());

        server.abort();
    }
}
