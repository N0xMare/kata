//! Cross-node Cloudflare R2 sync for Firecracker warm snapshots and read-only
//! `/nix/store` EROFS environment closures (ADR 0006 §7 + ADR 0005 Layer 2).
//!
//! Pure-Rust AWS SigV4 (`crate::r2_sigv4`) over HTTP/1.1 `reqwest` — zero
//! third-party S3 SDK, zero TypeScript, zero `unsafe` code.
//!
//! # Layout & crash-window invariants
//!
//! * **Warm snapshots (`R2WarmSnapshotSync`):**
//!   - `<prefix/>fc-snapshots/v1/<key_hex>/vmstate.bin` (streamed upload/download)
//!   - `<prefix/>fc-snapshots/v1/<key_hex>/mem.bin` (streamed upload/download;
//!     never buffered into RAM so worker RSS stays bounded on large guest RAM)
//!   - `<prefix/>fc-snapshots/v1/<key_hex>/manifest.json` (**written LAST** as
//!     the atomic commit point; an interrupted upload leaves no visible snapshot)
//! * **EROFS environments (`R2ErofsEnvIndex`):**
//!   - `<prefix/>cas/<aa>/<sha256>.sha256` (immutable content-addressed EROFS blob)
//!   - `<prefix/>fc-envs/v1/<environment_id>.json` (`ErofsEnvManifest`, written
//!     **LAST** after the CAS blob is committed)

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::future::Future;
use std::io::Read as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use chrono::Utc;
use kata_content_contract::{ContentError, HEADER_AMZ_CONTENT_SHA256};
use kata_firecracker_protocol::ErofsEnvManifest;
use reqwest::header;
use sha2::{Digest as _, Sha256};
use tokio::io::AsyncWriteExt as _;

use crate::ensure_rustls_provider;
use crate::r2::R2Config;
use crate::r2_sigv4::{
    PresignParams, PutIntegrity, aws_uri_encode, derive_signing_key, hmac_sha256, parse_endpoint,
    presign_s3_request, sha256_hex,
};

/// Default key prefix segment for Firecracker warm snapshots in R2.
pub const FC_SNAPSHOTS_PREFIX: &str = "fc-snapshots/v1";

/// Default key prefix segment for Firecracker EROFS environment manifests in R2.
pub const FC_ENVS_PREFIX: &str = "fc-envs/v1";

/// Commit-point manifest filename written LAST under `<prefix>/<key_hex>/`.
pub const FC_SNAPSHOT_MANIFEST_NAME: &str = "manifest.json";

/// Firecracker serialized VM device/CPU state filename.
pub const FC_SNAPSHOT_VMSTATE_NAME: &str = "vmstate.bin";

/// Firecracker guest memory snapshot filename.
pub const FC_SNAPSHOT_MEM_NAME: &str = "mem.bin";

const SIGV4_ALGORITHM: &str = "AWS4-HMAC-SHA256";
const S3_SERVICE: &str = "s3";
const UNSIGNED_PAYLOAD: &str = "UNSIGNED-PAYLOAD";

/// Maximum manifest JSON response size buffered in RAM (`WarmSnapshotManifest`
/// and `ErofsEnvManifest`), bounding worker RSS against oversized/corrupt R2
/// responses.
const MAX_R2_MANIFEST_BYTES: u64 = 1024 * 1024;

/// Maximum `ListObjectsV2` XML page size buffered in RAM.
const MAX_R2_LIST_XML_BYTES: u64 = 4 * 1024 * 1024;

/// Maximum error-body snippet read from non-2xx R2 responses.
const MAX_R2_ERROR_BODY_BYTES: usize = 8 * 1024;

/// Monotonic intra-process counter disambiguating concurrent EROFS temp files.
static EROFS_FETCH_SEQ: AtomicU64 = AtomicU64::new(1);

/// Outcome returned by [`R2ErofsEnvIndex::fetch_or_publish`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FetchedErofsEnv {
    /// Local verified path to the immutable `env.erofs` image.
    pub erofs_path: PathBuf,
    /// Verified `ErofsEnvManifest` describing shims, `path_prepend`, and digest.
    pub manifest: ErofsEnvManifest,
    /// `true` when hydrated from R2; `false` when published from a local build.
    pub from_r2: bool,
}

/// Shared pure-Rust SigV4 streaming R2 transport used by [`R2WarmSnapshotSync`]
/// and [`R2ErofsEnvIndex`].
#[derive(Clone)]
struct R2StreamTransport {
    config: R2Config,
    normalized_prefix: String,
    client: reqwest::Client,
}

impl std::fmt::Debug for R2StreamTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("R2StreamTransport")
            .field("endpoint", &self.config.endpoint)
            .field("bucket", &self.config.bucket)
            .field("region", &self.config.region)
            .field("prefix", &self.normalized_prefix)
            .finish_non_exhaustive()
    }
}

/// Maximum attempts for transient R2 transport / HTTP 408 / 429 / 5xx errors.
const R2_MAX_ATTEMPTS: usize = 3;
/// Initial exponential backoff before retrying a transient R2 error.
const R2_RETRY_BASE_MS: u64 = 200;

async fn retry_transient<T, F, Fut>(mut op: F) -> Result<T, ContentError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, ContentError>>,
{
    let mut last_err = None;
    for attempt in 0..R2_MAX_ATTEMPTS {
        match op().await {
            Ok(val) => return Ok(val),
            Err(err @ ContentError::BackendUnavailable(_)) if attempt + 1 < R2_MAX_ATTEMPTS => {
                let delay = Duration::from_millis(R2_RETRY_BASE_MS * (1u64 << attempt));
                tokio::time::sleep(delay).await;
                last_err = Some(err);
            }
            Err(err) => return Err(err),
        }
    }
    Err(last_err.unwrap_or_else(|| ContentError::BackendUnavailable("R2 retry exhausted".into())))
}

impl R2StreamTransport {
    fn new(config: R2Config, prefix: &str) -> Result<Self, ContentError> {
        ensure_rustls_provider();
        let _ = parse_endpoint(&config.endpoint)?;
        if config.bucket.trim().is_empty() {
            return Err(ContentError::InvalidRequest(
                "R2 bucket must be non-empty".to_owned(),
            ));
        }
        if config.region.trim().is_empty() {
            return Err(ContentError::InvalidRequest(
                "R2 region must be non-empty".to_owned(),
            ));
        }
        if config.access_key_id.trim().is_empty() || config.secret_access_key.trim().is_empty() {
            return Err(ContentError::InvalidRequest(
                "R2 access_key_id and secret_access_key must be non-empty".to_owned(),
            ));
        }
        if config.presign_ttl_secs == 0 || config.presign_ttl_secs > 604_800 {
            return Err(ContentError::InvalidRequest(format!(
                "R2 presign_ttl_secs must be in 1..=604800, got {}",
                config.presign_ttl_secs
            )));
        }
        let normalized_prefix = normalize_prefix(prefix)?;
        // HTTP/1.1 matches `R2ContentPlane` and `R2BackupShipper` to avoid
        // HTTP/2 resets on large (>50 MiB) single-shot PUT streams to R2.
        let client = reqwest::Client::builder()
            .http1_only()
            .build()
            .map_err(|err| {
                ContentError::BackendUnavailable(format!("r2 firecracker http client init: {err}"))
            })?;
        Ok(Self {
            config,
            normalized_prefix,
            client,
        })
    }

    fn scoped_key(&self, rel_key: &str) -> String {
        let rel = rel_key.trim_start_matches('/');
        if self.normalized_prefix.is_empty() {
            rel.to_owned()
        } else {
            format!("{}/{rel}", self.normalized_prefix)
        }
    }

    async fn head_object(&self, object_key: &str) -> Result<Option<u64>, ContentError> {
        retry_transient(|| async {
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
                ContentError::BackendUnavailable(format!(
                    "R2 HEAD `{object_key}` transport: {}",
                    err.without_url()
                ))
            })?;
            let status = resp.status();
            if status == reqwest::StatusCode::NOT_FOUND {
                return Ok(None);
            }
            if !status.is_success() {
                return Err(classify_http_status_error(
                    "HEAD",
                    object_key,
                    status,
                    String::new(),
                ));
            }
            let len = resp
                .headers()
                .get(header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            Ok(Some(len))
        })
        .await
    }

    async fn put_bytes_verified(
        &self,
        object_key: &str,
        bytes: Vec<u8>,
        sha256: &str,
    ) -> Result<(), ContentError> {
        let size_bytes = bytes.len() as u64;
        retry_transient(|| async {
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
                    content_sha256_hex: sha256,
                }),
            })?;
            let resp = self
                .client
                .put(&signed.url)
                .header(header::CONTENT_LENGTH, size_bytes)
                .header(HEADER_AMZ_CONTENT_SHA256, sha256)
                .body(bytes.clone())
                .send()
                .await
                .map_err(|err| {
                    ContentError::BackendUnavailable(format!(
                        "R2 PUT `{object_key}` transport: {}",
                        err.without_url()
                    ))
                })?;
            check_put_status(object_key, resp).await
        })
        .await
    }

    /// Stream a local file to R2 without loading the file into RAM, signing
    /// exact `Content-Length` and `x-amz-content-sha256`. Retries transient
    /// transport/429/5xx failures with fresh SigV4 signatures and file handles.
    async fn put_file_streamed(
        &self,
        object_key: &str,
        local_path: &Path,
        expected_sha256: Option<&str>,
    ) -> Result<(u64, String), ContentError> {
        let path_owned = local_path.to_path_buf();
        let (size_bytes, actual_sha256) =
            tokio::task::spawn_blocking(move || stat_and_sha256_regular_file(&path_owned))
                .await
                .map_err(|err| {
                    ContentError::BackendUnavailable(format!("hash file task failed: {err}"))
                })??;
        if let Some(expected) = expected_sha256
            && actual_sha256 != expected
        {
            return Err(ContentError::InvalidRequest(format!(
                "local file `{}` sha256 `{actual_sha256}` != expected `{expected}`",
                local_path.display()
            )));
        }

        let sha_ref = actual_sha256.as_str();
        retry_transient(|| async {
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
                    content_sha256_hex: sha_ref,
                }),
            })?;

            let file = tokio::fs::File::open(local_path).await.map_err(|err| {
                ContentError::InvalidRequest(format!(
                    "open local file `{}` for streamed R2 PUT: {err}",
                    local_path.display()
                ))
            })?;

            let resp = self
                .client
                .put(&signed.url)
                .header(header::CONTENT_LENGTH, size_bytes)
                .header(HEADER_AMZ_CONTENT_SHA256, sha_ref)
                .body(reqwest::Body::from(file))
                .send()
                .await
                .map_err(|err| {
                    ContentError::BackendUnavailable(format!(
                        "R2 streamed PUT `{object_key}` transport: {}",
                        err.without_url()
                    ))
                })?;
            check_put_status(object_key, resp).await
        })
        .await?;
        Ok((size_bytes, actual_sha256))
    }

    async fn get_bytes_optional(
        &self,
        object_key: &str,
        max_bytes: u64,
    ) -> Result<Option<Vec<u8>>, ContentError> {
        retry_transient(|| async {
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
                ContentError::BackendUnavailable(format!(
                    "R2 GET `{object_key}` transport: {}",
                    err.without_url()
                ))
            })?;
            let status = resp.status();
            if status == reqwest::StatusCode::NOT_FOUND {
                return Ok(None);
            }
            if !status.is_success() {
                let body = read_error_body_snippet(resp).await;
                return Err(classify_http_status_error("GET", object_key, status, body));
            }
            let bytes = read_bounded_response_bytes(resp, object_key, max_bytes).await?;
            Ok(Some(bytes))
        })
        .await
    }

    /// Stream an R2 object directly to `dest_path` while verifying SHA-256 and
    /// optional exact byte length, keeping worker RSS bounded. Returns `Ok(None)`
    /// on HTTP 404. Removes partial `dest_path` on any verification or I/O error.
    async fn download_file_streamed_verified(
        &self,
        object_key: &str,
        dest_path: &Path,
        expected_sha256: &str,
        expected_size_bytes: Option<u64>,
    ) -> Result<Option<u64>, ContentError> {
        retry_transient(|| async {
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
            let mut resp = self.client.get(&signed.url).send().await.map_err(|err| {
                ContentError::BackendUnavailable(format!(
                    "R2 streamed GET `{object_key}` transport: {}",
                    err.without_url()
                ))
            })?;
            let status = resp.status();
            if status == reqwest::StatusCode::NOT_FOUND {
                return Ok(None);
            }
            if !status.is_success() {
                let body = read_error_body_snippet(resp).await;
                return Err(classify_http_status_error(
                    "streamed GET",
                    object_key,
                    status,
                    body,
                ));
            }

            // Reject mismatched `Content-Length` upfront before opening or writing `dest_path`.
            if let Some(expected_len) = expected_size_bytes
                && let Some(declared_len) = resp
                    .headers()
                    .get(header::CONTENT_LENGTH)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.parse::<u64>().ok())
                && declared_len != expected_len
            {
                return Err(ContentError::InvalidRequest(format!(
                    "R2 object `{object_key}` Content-Length {declared_len} != expected {expected_len}"
                )));
            }

            if let Some(parent) = dest_path.parent() {
                tokio::fs::create_dir_all(parent).await.map_err(|err| {
                    ContentError::BackendUnavailable(format!(
                        "create parent dir `{}`: {err}",
                        parent.display()
                    ))
                })?;
            }
            let mut out = tokio::fs::File::create(dest_path).await.map_err(|err| {
                ContentError::BackendUnavailable(format!(
                    "create download target `{}`: {err}",
                    dest_path.display()
                ))
            })?;

            let mut hasher = Sha256::new();
            let mut written: u64 = 0;
            let stream_res: Result<(), ContentError> = async {
                while let Some(chunk) = resp.chunk().await.map_err(|err| {
                    ContentError::BackendUnavailable(format!(
                        "R2 streamed GET `{object_key}` chunk read: {}",
                        err.without_url()
                    ))
                })? {
                    written = written.saturating_add(chunk.len() as u64);
                    if let Some(expected_len) = expected_size_bytes
                        && written > expected_len
                    {
                        return Err(ContentError::InvalidRequest(format!(
                            "R2 object `{object_key}` exceeded expected length {expected_len} bytes"
                        )));
                    }
                    hasher.update(&chunk);
                    out.write_all(&chunk).await.map_err(|err| {
                        ContentError::BackendUnavailable(format!(
                            "write downloaded chunk to `{}`: {err}",
                            dest_path.display()
                        ))
                    })?;
                }
                out.flush().await.map_err(|err| {
                    ContentError::BackendUnavailable(format!(
                        "flush downloaded file `{}`: {err}",
                        dest_path.display()
                    ))
                })?;
                Ok(())
            }
            .await;

            if let Err(err) = stream_res {
                drop(out);
                let _ = tokio::fs::remove_file(dest_path).await;
                return Err(err);
            }
            drop(out);

            if let Some(expected_len) = expected_size_bytes
                && written != expected_len
            {
                let _ = tokio::fs::remove_file(dest_path).await;
                return Err(ContentError::InvalidRequest(format!(
                    "R2 object `{object_key}` length {written} != expected {expected_len}"
                )));
            }

            let actual_sha = hex::encode(hasher.finalize());
            if actual_sha != expected_sha256 {
                let _ = tokio::fs::remove_file(dest_path).await;
                return Err(ContentError::InvalidRequest(format!(
                    "R2 object `{object_key}` sha256 `{actual_sha}` != expected `{expected_sha256}`"
                )));
            }
            Ok(Some(written))
        })
        .await
    }

    async fn delete_object(&self, object_key: &str) -> Result<bool, ContentError> {
        retry_transient(|| async {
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
                .request(reqwest::Method::DELETE, &signed.url)
                .send()
                .await
                .map_err(|err| {
                    ContentError::BackendUnavailable(format!(
                        "R2 DELETE `{object_key}` transport: {}",
                        err.without_url()
                    ))
                })?;
            let status = resp.status();
            if status == reqwest::StatusCode::NOT_FOUND {
                return Ok(false);
            }
            if !status.is_success() {
                let body = read_error_body_snippet(resp).await;
                return Err(classify_http_status_error(
                    "DELETE", object_key, status, body,
                ));
            }
            Ok(true)
        })
        .await
    }

    async fn list_objects_with_prefix(
        &self,
        key_prefix: &str,
    ) -> Result<Vec<String>, ContentError> {
        let mut keys = Vec::new();
        let mut continuation_token: Option<String> = None;

        loop {
            let tok_snapshot = continuation_token.clone();
            let raw = retry_transient(|| async {
                let url = self.presign_list_objects_v2(key_prefix, tok_snapshot.as_deref())?;
                let resp = self.client.get(&url).send().await.map_err(|err| {
                    ContentError::BackendUnavailable(format!(
                        "R2 ListObjectsV2 failed: {}",
                        err.without_url()
                    ))
                })?;
                let status = resp.status();
                if !status.is_success() {
                    let body = read_error_body_snippet(resp).await;
                    return Err(classify_http_status_error(
                        "ListObjectsV2",
                        key_prefix,
                        status,
                        body,
                    ));
                }
                read_bounded_response_bytes(resp, "ListObjectsV2", MAX_R2_LIST_XML_BYTES).await
            })
            .await?;
            let body = String::from_utf8_lossy(&raw);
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

/// Cross-node Cloudflare R2 synchronization client for portable Firecracker
/// warm snapshots (`fc-snapshots/v1/<key_hex>/{vmstate.bin,mem.bin,manifest.json}`).
#[derive(Clone, Debug)]
pub struct R2WarmSnapshotSync {
    transport: R2StreamTransport,
}

impl R2WarmSnapshotSync {
    /// Construct a validated [`R2WarmSnapshotSync`] using the canonical root
    /// layout `fc-snapshots/v1/<key_hex>/...`.
    pub fn new(config: R2Config) -> Result<Self, ContentError> {
        Self::with_prefix(config, "")
    }

    /// Construct a validated [`R2WarmSnapshotSync`] scoped under an optional
    /// key prefix (`<prefix>/fc-snapshots/v1/<key_hex>/...`).
    pub fn with_prefix(config: R2Config, prefix: &str) -> Result<Self, ContentError> {
        Ok(Self {
            transport: R2StreamTransport::new(config, prefix)?,
        })
    }

    /// Scoped key prefix containing all warm snapshots (`<prefix/>fc-snapshots/v1`).
    #[must_use]
    pub fn snapshots_root_prefix(&self) -> String {
        self.transport.scoped_key(FC_SNAPSHOTS_PREFIX)
    }

    /// Object key for a snapshot's `vmstate.bin`.
    #[must_use]
    pub fn vmstate_key(&self, key_hex: &str) -> String {
        self.transport.scoped_key(&format!(
            "{FC_SNAPSHOTS_PREFIX}/{key_hex}/{FC_SNAPSHOT_VMSTATE_NAME}"
        ))
    }

    /// Object key for a snapshot's `mem.bin`.
    #[must_use]
    pub fn mem_key(&self, key_hex: &str) -> String {
        self.transport.scoped_key(&format!(
            "{FC_SNAPSHOTS_PREFIX}/{key_hex}/{FC_SNAPSHOT_MEM_NAME}"
        ))
    }

    /// Object key for a snapshot's commit-point `manifest.json` (written LAST).
    #[must_use]
    pub fn manifest_key(&self, key_hex: &str) -> String {
        self.transport.scoped_key(&format!(
            "{FC_SNAPSHOTS_PREFIX}/{key_hex}/{FC_SNAPSHOT_MANIFEST_NAME}"
        ))
    }

    /// Check via `HEAD` whether `manifest.json` exists in R2 for `key_hex`.
    pub async fn head_manifest(&self, key_hex: &str) -> Result<Option<u64>, ContentError> {
        validate_hex64("snapshot key_hex", key_hex)?;
        self.transport
            .head_object(&self.manifest_key(key_hex))
            .await
    }

    /// Fetch the raw commit-point `manifest.json` bytes for `key_hex`, or
    /// `Ok(None)` if not yet published in R2.
    pub async fn fetch_manifest_bytes(
        &self,
        key_hex: &str,
    ) -> Result<Option<Vec<u8>>, ContentError> {
        validate_hex64("snapshot key_hex", key_hex)?;
        self.transport
            .get_bytes_optional(&self.manifest_key(key_hex), MAX_R2_MANIFEST_BYTES)
            .await
    }

    /// Stream `vmstate.bin` and `mem.bin` from R2 into `dest_dir`, verifying
    /// exact byte sizes and SHA-256 digests without buffering `mem.bin` in RAM.
    ///
    /// Returns `Ok(true)` if both blobs were downloaded and verified, or
    /// `Ok(false)` if either blob returned HTTP 404.
    pub async fn fetch_snapshot_blobs_to_dir(
        &self,
        key_hex: &str,
        dest_dir: &Path,
        expected_vmstate_sha256: &str,
        expected_vmstate_bytes: u64,
        expected_mem_sha256: &str,
        expected_mem_bytes: u64,
    ) -> Result<bool, ContentError> {
        validate_hex64("snapshot key_hex", key_hex)?;
        validate_hex64("vmstate_sha256", expected_vmstate_sha256)?;
        validate_hex64("mem_sha256", expected_mem_sha256)?;

        let vmstate_dst = dest_dir.join(FC_SNAPSHOT_VMSTATE_NAME);
        let mem_dst = dest_dir.join(FC_SNAPSHOT_MEM_NAME);

        let vm_got = self
            .transport
            .download_file_streamed_verified(
                &self.vmstate_key(key_hex),
                &vmstate_dst,
                expected_vmstate_sha256,
                Some(expected_vmstate_bytes),
            )
            .await?;
        if vm_got.is_none() {
            return Ok(false);
        }

        let mem_got = self
            .transport
            .download_file_streamed_verified(
                &self.mem_key(key_hex),
                &mem_dst,
                expected_mem_sha256,
                Some(expected_mem_bytes),
            )
            .await?;
        if mem_got.is_none() {
            let _ = tokio::fs::remove_file(&vmstate_dst).await;
            return Ok(false);
        }
        Ok(true)
    }

    /// Publish a committed local warm snapshot directory (`vmstate.bin`,
    /// `mem.bin`, `manifest.json`) to R2 idempotently.
    ///
    /// Returns `Ok(false)` if `manifest.json` already exists in R2. Otherwise
    /// streams `vmstate.bin` -> `mem.bin` -> `manifest.json` **LAST** so an
    /// interrupted upload never exposes a partial snapshot.
    pub async fn publish_from_store(
        &self,
        key_hex: &str,
        dir: &Path,
    ) -> Result<bool, ContentError> {
        validate_hex64("snapshot key_hex", key_hex)?;
        if self.head_manifest(key_hex).await?.is_some() {
            return Ok(false);
        }

        let manifest_path = dir.join(FC_SNAPSHOT_MANIFEST_NAME);
        let vmstate_path = dir.join(FC_SNAPSHOT_VMSTATE_NAME);
        let mem_path = dir.join(FC_SNAPSHOT_MEM_NAME);

        let manifest_bytes = tokio::fs::read(&manifest_path).await.map_err(|err| {
            ContentError::InvalidRequest(format!(
                "read local snapshot manifest `{}`: {err}",
                manifest_path.display()
            ))
        })?;
        let manifest_json: serde_json::Value =
            serde_json::from_slice(&manifest_bytes).map_err(|err| {
                ContentError::InvalidRequest(format!(
                    "parse local snapshot manifest `{}`: {err}",
                    manifest_path.display()
                ))
            })?;
        let manifest_key_hex = manifest_json
            .get("key_hex")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                ContentError::InvalidRequest(
                    "local snapshot manifest missing string `key_hex`".to_owned(),
                )
            })?;
        if manifest_key_hex != key_hex {
            return Err(ContentError::InvalidRequest(format!(
                "local snapshot manifest key_hex `{manifest_key_hex}` != expected `{key_hex}`"
            )));
        }
        let expected_vmstate_sha = manifest_json
            .get("vmstate_sha256")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                ContentError::InvalidRequest(
                    "local snapshot manifest missing string `vmstate_sha256`".to_owned(),
                )
            })?;
        let expected_mem_sha = manifest_json
            .get("mem_sha256")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                ContentError::InvalidRequest(
                    "local snapshot manifest missing string `mem_sha256`".to_owned(),
                )
            })?;

        // 1. Stream `vmstate.bin` first.
        let _ = self
            .transport
            .put_file_streamed(
                &self.vmstate_key(key_hex),
                &vmstate_path,
                Some(expected_vmstate_sha),
            )
            .await?;

        // 2. Stream `mem.bin` second (bounded RSS).
        let _ = self
            .transport
            .put_file_streamed(&self.mem_key(key_hex), &mem_path, Some(expected_mem_sha))
            .await?;

        // 3. Commit `manifest.json` LAST as the atomic visibility point.
        let manifest_sha = sha256_hex(&manifest_bytes);
        self.transport
            .put_bytes_verified(&self.manifest_key(key_hex), manifest_bytes, &manifest_sha)
            .await?;

        Ok(true)
    }

    /// List every R2 object key starting with `key_prefix`.
    pub async fn list_objects_with_prefix(
        &self,
        key_prefix: &str,
    ) -> Result<Vec<String>, ContentError> {
        self.transport.list_objects_with_prefix(key_prefix).await
    }

    /// Delete one object key from R2 (`Ok(false)` on 404).
    pub async fn delete_object(&self, object_key: &str) -> Result<bool, ContentError> {
        self.transport.delete_object(object_key).await
    }

    /// Delete every object under `key_prefix` (uncommitting `manifest.json`
    /// objects first, then deleting blobs). Returns count of deleted objects.
    pub async fn delete_all_under_prefix(&self, key_prefix: &str) -> Result<usize, ContentError> {
        if key_prefix.trim().is_empty() {
            return Err(ContentError::InvalidRequest(
                "refusing delete_all_under_prefix with empty prefix".to_owned(),
            ));
        }
        let mut keys = self.list_objects_with_prefix(key_prefix).await?;
        // Uncommit manifests first so concurrent readers never observe torn blobs.
        keys.sort_by_key(|k| !k.ends_with(&format!("/{FC_SNAPSHOT_MANIFEST_NAME}")));
        let mut deleted = 0usize;
        for key in keys {
            if self.delete_object(&key).await? {
                deleted += 1;
            }
        }
        Ok(deleted)
    }
}

/// Cross-node Cloudflare R2 index for read-only Firecracker `/nix/store` EROFS
/// environments (`fc-envs/v1/<environment_id>.json` -> `cas/<aa>/<sha256>.sha256`).
#[derive(Clone, Debug)]
pub struct R2ErofsEnvIndex {
    transport: R2StreamTransport,
}

impl R2ErofsEnvIndex {
    /// Construct a validated [`R2ErofsEnvIndex`] using canonical root keys
    /// (`fc-envs/v1/<environment_id>.json` and `cas/<aa>/<sha256>.sha256`).
    pub fn new(config: R2Config) -> Result<Self, ContentError> {
        Self::with_prefix(config, "")
    }

    /// Construct a validated [`R2ErofsEnvIndex`] scoped under an optional key prefix.
    pub fn with_prefix(config: R2Config, prefix: &str) -> Result<Self, ContentError> {
        Ok(Self {
            transport: R2StreamTransport::new(config, prefix)?,
        })
    }

    /// Object key for an environment's `ErofsEnvManifest` JSON index entry.
    pub fn manifest_key(&self, environment_id: &str) -> Result<String, ContentError> {
        validate_environment_id(environment_id)?;
        Ok(self
            .transport
            .scoped_key(&format!("{FC_ENVS_PREFIX}/{environment_id}.json")))
    }

    /// Object key for the content-addressed EROFS CAS blob (`cas/<aa>/<sha256>.sha256`).
    pub fn cas_blob_key(&self, sha256: &str) -> Result<String, ContentError> {
        validate_hex64("erofs sha256", sha256)?;
        Ok(self
            .transport
            .scoped_key(&format!("cas/{}/{sha256}.sha256", &sha256[..2])))
    }

    /// Fetch and validate `fc-envs/v1/<environment_id>.json`, or `Ok(None)` on 404.
    pub async fn fetch_manifest(
        &self,
        environment_id: &str,
    ) -> Result<Option<ErofsEnvManifest>, ContentError> {
        let key = self.manifest_key(environment_id)?;
        let Some(bytes) = self
            .transport
            .get_bytes_optional(&key, MAX_R2_MANIFEST_BYTES)
            .await?
        else {
            return Ok(None);
        };
        let manifest = ErofsEnvManifest::from_json_bytes(&bytes).map_err(|err| {
            ContentError::InvalidRequest(format!("invalid R2 EROFS manifest `{key}`: {err}"))
        })?;
        Ok(Some(manifest))
    }

    /// Stream an EROFS blob from `cas/<aa>/<sha256>.sha256` into `dest_path`,
    /// verifying exact `size_bytes` and `sha256` before atomic rename & `0444`.
    pub async fn fetch_erofs_to_file(
        &self,
        manifest: &ErofsEnvManifest,
        dest_path: &Path,
    ) -> Result<Option<PathBuf>, ContentError> {
        let blob_key = self.cas_blob_key(&manifest.sha256)?;
        // Reuse already-cached local regular file if it already matches exact sha256;
        // refuse symlinks fail-closed.
        if let Ok(meta) = fs::symlink_metadata(dest_path) {
            if meta.file_type().is_symlink() {
                return Err(ContentError::InvalidRequest(format!(
                    "refusing symlink EROFS cache destination `{}`",
                    dest_path.display()
                )));
            }
            if meta.file_type().is_file() {
                let check_path = dest_path.to_path_buf();
                if let Ok((sz, sha)) =
                    tokio::task::spawn_blocking(move || stat_and_sha256_regular_file(&check_path))
                        .await
                        .unwrap_or_else(|_| {
                            Err(ContentError::BackendUnavailable("join".to_owned()))
                        })
                    && sz == manifest.size_bytes
                    && sha == manifest.sha256
                {
                    return Ok(Some(dest_path.to_path_buf()));
                }
            }
        }

        let parent = dest_path.parent().ok_or_else(|| {
            ContentError::InvalidRequest(format!(
                "dest_path `{}` has no parent directory",
                dest_path.display()
            ))
        })?;
        let seq = EROFS_FETCH_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(
            ".erofs-fetch-{}-{}-{seq}.tmp",
            &manifest.sha256[..16],
            std::process::id()
        );
        let tmp_path = parent.join(tmp_name);
        let got = self
            .transport
            .download_file_streamed_verified(
                &blob_key,
                &tmp_path,
                &manifest.sha256,
                Some(manifest.size_bytes),
            )
            .await?;
        if got.is_none() {
            return Ok(None);
        }
        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o444));
        tokio::fs::rename(&tmp_path, dest_path)
            .await
            .map_err(|err| {
                let _ = fs::remove_file(&tmp_path);
                ContentError::BackendUnavailable(format!(
                    "commit fetched EROFS `{}` -> `{}`: {err}",
                    tmp_path.display(),
                    dest_path.display()
                ))
            })?;
        Ok(Some(dest_path.to_path_buf()))
    }

    /// Publish a local EROFS image to `cas/<aa>/<sha256>.sha256` FIRST and then
    /// commit `fc-envs/v1/<environment_id>.json` LAST (idempotent when the
    /// remote manifest already matches `manifest` and its CAS blob is intact).
    pub async fn publish(
        &self,
        environment_id: &str,
        manifest: &ErofsEnvManifest,
        local_erofs_path: &Path,
    ) -> Result<bool, ContentError> {
        let manifest_key = self.manifest_key(environment_id)?;
        let blob_key = self.cas_blob_key(&manifest.sha256)?;

        let existing_manifest = self.fetch_manifest(environment_id).await.ok().flatten();
        let blob_matches =
            self.transport.head_object(&blob_key).await? == Some(manifest.size_bytes);
        if existing_manifest.as_ref() == Some(manifest) && blob_matches {
            return Ok(false);
        }

        // 1. Stream CAS blob FIRST (skip if already present with matching size).
        if !blob_matches {
            let (sz, _) = self
                .transport
                .put_file_streamed(&blob_key, local_erofs_path, Some(&manifest.sha256))
                .await?;
            if sz != manifest.size_bytes {
                return Err(ContentError::InvalidRequest(format!(
                    "local EROFS `{}` size {sz} != manifest size_bytes {}",
                    local_erofs_path.display(),
                    manifest.size_bytes
                )));
            }
        }

        // 2. Commit `fc-envs/v1/<environment_id>.json` LAST.
        let bytes = serde_json::to_vec_pretty(manifest).map_err(|err| {
            ContentError::InvalidRequest(format!("serialize EROFS manifest: {err}"))
        })?;
        let sha = sha256_hex(&bytes);
        self.transport
            .put_bytes_verified(&manifest_key, bytes, &sha)
            .await?;
        Ok(true)
    }

    /// Fetch `(env.erofs, ErofsEnvManifest)` from R2 into `dest_path`, or if
    /// absent in R2 and `local_fallback` is supplied, publish the local image
    /// and manifest to R2 so subsequent nodes hydrate from R2.
    pub async fn fetch_or_publish(
        &self,
        environment_id: &str,
        dest_path: &Path,
        local_fallback: Option<(&Path, &ErofsEnvManifest)>,
    ) -> Result<Option<FetchedErofsEnv>, ContentError> {
        if let Some(manifest) = self.fetch_manifest(environment_id).await?
            && let Some(path) = self.fetch_erofs_to_file(&manifest, dest_path).await?
        {
            return Ok(Some(FetchedErofsEnv {
                erofs_path: path,
                manifest,
                from_r2: true,
            }));
        }
        if let Some((local_path, local_manifest)) = local_fallback {
            let _ = self
                .publish(environment_id, local_manifest, local_path)
                .await?;
            return Ok(Some(FetchedErofsEnv {
                erofs_path: local_path.to_path_buf(),
                manifest: local_manifest.clone(),
                from_r2: false,
            }));
        }
        Ok(None)
    }

    /// List every R2 object key starting with `key_prefix`.
    pub async fn list_objects_with_prefix(
        &self,
        key_prefix: &str,
    ) -> Result<Vec<String>, ContentError> {
        self.transport.list_objects_with_prefix(key_prefix).await
    }

    /// Delete every object under `key_prefix`.
    pub async fn delete_all_under_prefix(&self, key_prefix: &str) -> Result<usize, ContentError> {
        if key_prefix.trim().is_empty() {
            return Err(ContentError::InvalidRequest(
                "refusing delete_all_under_prefix with empty prefix".to_owned(),
            ));
        }
        let keys = self.list_objects_with_prefix(key_prefix).await?;
        let mut deleted = 0usize;
        for key in keys {
            if self.transport.delete_object(&key).await? {
                deleted += 1;
            }
        }
        Ok(deleted)
    }
}

async fn read_bounded_response_bytes(
    mut resp: reqwest::Response,
    label: &str,
    max_bytes: u64,
) -> Result<Vec<u8>, ContentError> {
    if let Some(declared) = resp
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok())
        && declared > max_bytes
    {
        return Err(ContentError::InvalidRequest(format!(
            "R2 response `{label}` Content-Length {declared} exceeds ceiling {max_bytes} bytes"
        )));
    }
    let mut out = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|err| {
        ContentError::BackendUnavailable(format!(
            "R2 GET `{label}` chunk read: {}",
            err.without_url()
        ))
    })? {
        if (out.len() as u64).saturating_add(chunk.len() as u64) > max_bytes {
            return Err(ContentError::InvalidRequest(format!(
                "R2 response `{label}` body exceeded ceiling {max_bytes} bytes"
            )));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

async fn read_error_body_snippet(mut resp: reqwest::Response) -> String {
    let mut buf = Vec::new();
    while let Ok(Some(chunk)) = resp.chunk().await {
        let remaining = MAX_R2_ERROR_BODY_BYTES.saturating_sub(buf.len());
        if remaining == 0 {
            break;
        }
        let take = chunk.len().min(remaining);
        buf.extend_from_slice(&chunk[..take]);
    }
    String::from_utf8_lossy(&buf).into_owned()
}

fn classify_http_status_error(
    verb: &str,
    object_key: &str,
    status: reqwest::StatusCode,
    body: String,
) -> ContentError {
    // 408 Request Timeout and 429 Too Many Requests are transient and retryable;
    // all other 4xx responses (e.g., 400/403) fail fast without retrying.
    if status.is_client_error()
        && status != reqwest::StatusCode::REQUEST_TIMEOUT
        && status != reqwest::StatusCode::TOO_MANY_REQUESTS
    {
        return ContentError::InvalidRequest(format!(
            "R2 rejected {verb} `{object_key}` with HTTP {status}: {body}"
        ));
    }
    ContentError::BackendUnavailable(format!(
        "R2 {verb} `{object_key}` failed with HTTP {status}: {body}"
    ))
}

async fn check_put_status(object_key: &str, resp: reqwest::Response) -> Result<(), ContentError> {
    let status = resp.status();
    if status.is_success() {
        return Ok(());
    }
    let body = read_error_body_snippet(resp).await;
    Err(classify_http_status_error("PUT", object_key, status, body))
}

fn stat_and_sha256_regular_file(path: &Path) -> Result<(u64, String), ContentError> {
    let meta = fs::symlink_metadata(path).map_err(|err| {
        ContentError::InvalidRequest(format!("lstat `{}`: {err}", path.display()))
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(ContentError::InvalidRequest(format!(
            "refusing non-regular or symlink file `{}` for R2 upload",
            path.display()
        )));
    }
    let mut f = File::open(path).map_err(|err| {
        ContentError::InvalidRequest(format!("open `{}` for sha256: {err}", path.display()))
    })?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = f.read(&mut buf).map_err(|err| {
            ContentError::InvalidRequest(format!("read `{}` for sha256: {err}", path.display()))
        })?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        hasher.update(&buf[..n]);
    }
    Ok((total, hex::encode(hasher.finalize())))
}

fn normalize_prefix(prefix: &str) -> Result<String, ContentError> {
    let normalized = prefix.trim().trim_matches('/').to_owned();
    if normalized.contains("..") || normalized.contains('\\') || normalized.contains('\0') {
        return Err(ContentError::InvalidRequest(format!(
            "R2 key prefix `{prefix}` contains forbidden path characters"
        )));
    }
    Ok(normalized)
}

fn validate_hex64(label: &str, value: &str) -> Result<(), ContentError> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(ContentError::InvalidRequest(format!(
            "{label} must be 64 lowercase hex characters, got `{value}`"
        )));
    }
    Ok(())
}

fn validate_environment_id(env_id: &str) -> Result<(), ContentError> {
    if env_id.is_empty()
        || env_id.len() > 128
        || !env_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        || env_id.contains("..")
    {
        return Err(ContentError::InvalidRequest(format!(
            "invalid environment_id `{env_id}` for R2 EROFS index"
        )));
    }
    Ok(())
}

struct ListObjectsPage {
    keys: Vec<String>,
    is_truncated: bool,
    next_continuation_token: Option<String>,
}

fn parse_list_objects_v2_xml(xml: &str) -> ListObjectsPage {
    let keys = extract_xml_tag_values(xml, "Key")
        .into_iter()
        .map(xml_unescape)
        .collect();
    let is_truncated = extract_xml_tag_values(xml, "IsTruncated")
        .into_iter()
        .next()
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"));
    let next_continuation_token = extract_xml_tag_values(xml, "NextContinuationToken")
        .into_iter()
        .next()
        .map(xml_unescape)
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
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find(&open) {
        let after_open = &rest[start + open.len()..];
        let Some(end) = after_open.find(&close) else {
            break;
        };
        out.push(after_open[..end].to_owned());
        rest = &after_open[end + close.len()..];
    }
    out
}

fn xml_unescape(s: String) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::Router;
    use axum::body::Bytes;
    use axum::extract::{Path as AxumPath, Query, State};
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::get;
    use parking_lot::Mutex;

    use super::*;

    #[derive(Default)]
    struct MockR2State {
        objects: Mutex<BTreeMap<String, Vec<u8>>>,
        put_order: Mutex<Vec<String>>,
    }

    async fn mock_list(
        State(state): State<Arc<MockR2State>>,
        Query(params): Query<BTreeMap<String, String>>,
    ) -> (StatusCode, String) {
        let prefix = params.get("prefix").cloned().unwrap_or_default();
        let keys: Vec<String> = state
            .objects
            .lock()
            .keys()
            .filter(|k| k.starts_with(&prefix))
            .cloned()
            .collect();
        let mut xml = String::from("<ListBucketResult><IsTruncated>false</IsTruncated>");
        for key in keys {
            xml.push_str("<Contents><Key>");
            xml.push_str(&key);
            xml.push_str("</Key></Contents>");
        }
        xml.push_str("</ListBucketResult>");
        (StatusCode::OK, xml)
    }

    async fn mock_put(
        State(state): State<Arc<MockR2State>>,
        AxumPath((_bucket, key)): AxumPath<(String, String)>,
        headers: HeaderMap,
        body: Bytes,
    ) -> StatusCode {
        if let Some(expected_sha) = headers
            .get(HEADER_AMZ_CONTENT_SHA256)
            .and_then(|v| v.to_str().ok())
        {
            let actual = sha256_hex(&body);
            if actual != expected_sha {
                return StatusCode::BAD_REQUEST;
            }
        }
        state.put_order.lock().push(key.clone());
        state.objects.lock().insert(key, body.to_vec());
        StatusCode::OK
    }

    async fn mock_get(
        State(state): State<Arc<MockR2State>>,
        AxumPath((_bucket, key)): AxumPath<(String, String)>,
    ) -> (StatusCode, Vec<u8>) {
        let guard = state.objects.lock();
        match guard.get(&key) {
            Some(bytes) => (StatusCode::OK, bytes.clone()),
            None => (StatusCode::NOT_FOUND, Vec::new()),
        }
    }

    async fn mock_head(
        State(state): State<Arc<MockR2State>>,
        AxumPath((_bucket, key)): AxumPath<(String, String)>,
    ) -> (StatusCode, HeaderMap) {
        let guard = state.objects.lock();
        let mut hdrs = HeaderMap::new();
        match guard.get(&key) {
            Some(bytes) => {
                hdrs.insert(
                    header::CONTENT_LENGTH,
                    bytes.len().to_string().parse().unwrap(),
                );
                (StatusCode::OK, hdrs)
            }
            None => (StatusCode::NOT_FOUND, hdrs),
        }
    }

    async fn mock_delete(
        State(state): State<Arc<MockR2State>>,
        AxumPath((_bucket, key)): AxumPath<(String, String)>,
    ) -> StatusCode {
        if state.objects.lock().remove(&key).is_some() {
            StatusCode::NO_CONTENT
        } else {
            StatusCode::NOT_FOUND
        }
    }

    async fn spawn_mock_r2() -> (String, Arc<MockR2State>) {
        let state = Arc::new(MockR2State::default());
        let app = Router::new()
            .route("/{bucket}", get(mock_list))
            .route(
                "/{bucket}/{*key}",
                get(mock_get)
                    .put(mock_put)
                    .head(mock_head)
                    .delete(mock_delete),
            )
            .with_state(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://{addr}"), state)
    }

    fn test_r2_config(endpoint: String) -> R2Config {
        R2Config {
            endpoint,
            bucket: "kata-test-bucket".to_owned(),
            region: "auto".to_owned(),
            access_key_id: "test-ak".to_owned(),
            secret_access_key: "test-sk".to_owned(),
            presign_ttl_secs: 120,
        }
    }

    #[tokio::test]
    async fn warm_snapshot_sync_publishes_manifest_last_is_idempotent_and_verifies_on_fetch() {
        let (endpoint, state) = spawn_mock_r2().await;
        let sync = R2WarmSnapshotSync::with_prefix(test_r2_config(endpoint), "e2e-run-1").unwrap();

        let dir = tempfile::tempdir().unwrap();
        let snap_dir = dir.path().join("nodeA-snap");
        fs::create_dir_all(&snap_dir).unwrap();
        let vmstate = b"firecracker-vmstate-bytes-v2";
        let mem = vec![0x5a_u8; 256 * 1024];
        let vm_sha = sha256_hex(vmstate);
        let mem_sha = sha256_hex(&mem);
        let key_hex = "a".repeat(64);
        fs::write(snap_dir.join(FC_SNAPSHOT_VMSTATE_NAME), vmstate).unwrap();
        fs::write(snap_dir.join(FC_SNAPSHOT_MEM_NAME), &mem).unwrap();
        let manifest = serde_json::json!({
            "schema": 2,
            "key_hex": key_hex,
            "vmstate_sha256": vm_sha,
            "vmstate_bytes": vmstate.len(),
            "mem_sha256": mem_sha,
            "mem_bytes": mem.len(),
        });
        fs::write(
            snap_dir.join(FC_SNAPSHOT_MANIFEST_NAME),
            serde_json::to_vec_pretty(&manifest).unwrap(),
        )
        .unwrap();

        // First publish uploads vmstate -> mem -> manifest LAST.
        assert!(sync.publish_from_store(&key_hex, &snap_dir).await.unwrap());
        let order = state.put_order.lock().clone();
        assert_eq!(
            order,
            vec![
                format!("e2e-run-1/fc-snapshots/v1/{key_hex}/vmstate.bin"),
                format!("e2e-run-1/fc-snapshots/v1/{key_hex}/mem.bin"),
                format!("e2e-run-1/fc-snapshots/v1/{key_hex}/manifest.json"),
            ]
        );

        // Second publish is a no-op via HEAD manifest.json.
        assert!(!sync.publish_from_store(&key_hex, &snap_dir).await.unwrap());
        assert_eq!(state.put_order.lock().len(), 3);

        // Fetch into a fresh staging directory verifies exact bytes & SHA-256.
        let fetch_dir = dir.path().join("nodeB-stage");
        fs::create_dir_all(&fetch_dir).unwrap();
        let fetched = sync
            .fetch_snapshot_blobs_to_dir(
                &key_hex,
                &fetch_dir,
                &vm_sha,
                vmstate.len() as u64,
                &mem_sha,
                mem.len() as u64,
            )
            .await
            .unwrap();
        assert!(fetched);
        assert_eq!(
            fs::read(fetch_dir.join(FC_SNAPSHOT_VMSTATE_NAME)).unwrap(),
            vmstate
        );
        assert_eq!(fs::read(fetch_dir.join(FC_SNAPSHOT_MEM_NAME)).unwrap(), mem);

        // Tampered remote mem.bin is refused fail-closed and leaves no partial file behind.
        state
            .objects
            .lock()
            .get_mut(&format!("e2e-run-1/fc-snapshots/v1/{key_hex}/mem.bin"))
            .unwrap()[0] ^= 0xff;
        let corrupt_dir = dir.path().join("nodeC-stage");
        fs::create_dir_all(&corrupt_dir).unwrap();
        let err = sync
            .fetch_snapshot_blobs_to_dir(
                &key_hex,
                &corrupt_dir,
                &vm_sha,
                vmstate.len() as u64,
                &mem_sha,
                mem.len() as u64,
            )
            .await
            .expect_err("corrupt remote mem.bin must fail closed");
        assert!(err.to_string().contains("sha256"));
        assert!(!corrupt_dir.join(FC_SNAPSHOT_MEM_NAME).exists());

        // Cleanup deletes all objects under prefix leaving 0 leaked keys.
        let deleted = sync.delete_all_under_prefix("e2e-run-1/").await.unwrap();
        assert_eq!(deleted, 3);
        assert!(
            sync.list_objects_with_prefix("e2e-run-1/")
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn erofs_env_index_fetch_or_publish_round_trips_and_verifies_sha256() {
        let (endpoint, state) = spawn_mock_r2().await;
        let idx = R2ErofsEnvIndex::with_prefix(test_r2_config(endpoint), "env-test").unwrap();

        let dir = tempfile::tempdir().unwrap();
        let local_erofs = dir.path().join("local-env.erofs");
        let payload = b"deterministic-erofs-image-bytes";
        fs::write(&local_erofs, payload).unwrap();
        let sha = sha256_hex(payload);

        let manifest = ErofsEnvManifest {
            schema: 1,
            label: "kata-rust".to_owned(),
            system: "x86_64-linux".to_owned(),
            sha256: sha.clone(),
            size_bytes: payload.len() as u64,
            roots: vec!["/nix/store/aaa-rust".to_owned()],
            path_prepend: vec!["/nix/store/aaa-rust/bin".to_owned()],
            closure_count: 1,
            closure_store_paths: vec!["/nix/store/aaa-rust".to_owned()],
            busybox_path: Some("/nix/store/aaa-rust/bin/busybox".to_owned()),
            sh_path: Some("/nix/store/aaa-rust/bin/sh".to_owned()),
            env_path: Some("/nix/store/aaa-rust/bin/env".to_owned()),
            ssl_cert_file: None,
        };

        // Node A misses in R2 and publishes CAS blob first, then manifest JSON.
        let publisher_dst = dir.path().join("nodeA-cache/env.erofs");
        let published_res = idx
            .fetch_or_publish("rust-dev", &publisher_dst, Some((&local_erofs, &manifest)))
            .await
            .unwrap()
            .unwrap();
        assert!(!published_res.from_r2);
        let order = state.put_order.lock().clone();
        assert_eq!(
            order,
            vec![
                format!("env-test/cas/{}/{sha}.sha256", &sha[..2]),
                "env-test/fc-envs/v1/rust-dev.json".to_owned(),
            ]
        );

        // Node B (empty local cache, no local_fallback) hydrates cleanly from R2.
        let consumer_dst = dir.path().join("nodeB-cache/env.erofs");
        fs::create_dir_all(consumer_dst.parent().unwrap()).unwrap();
        let fetched_res = idx
            .fetch_or_publish("rust-dev", &consumer_dst, None)
            .await
            .unwrap()
            .unwrap();
        assert!(fetched_res.from_r2);
        assert_eq!(fetched_res.erofs_path, consumer_dst);
        assert_eq!(fetched_res.manifest, manifest);
        assert_eq!(fs::read(&consumer_dst).unwrap(), payload);

        let deleted = idx.delete_all_under_prefix("env-test/").await.unwrap();
        assert_eq!(deleted, 2);
        assert!(
            idx.list_objects_with_prefix("env-test/")
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn transport_errors_redact_presigned_sigv4_urls() {
        // Bind and immediately drop a TCP listener to obtain a guaranteed-refused port.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = listener.local_addr().unwrap();
        drop(listener);

        let sentinel_ak = "AKIA_SECRET_SENTINEL_9999";
        let cfg = R2Config {
            endpoint: format!("http://{dead_addr}"),
            bucket: "kata-test-bucket".to_owned(),
            region: "auto".to_owned(),
            access_key_id: sentinel_ak.to_owned(),
            secret_access_key: "super-secret-key-never-leak".to_owned(),
            presign_ttl_secs: 60,
        };
        let sync = R2WarmSnapshotSync::with_prefix(cfg, "redact-test").unwrap();
        let key_hex = "a".repeat(64);

        let err_head = sync.head_manifest(&key_hex).await.unwrap_err().to_string();
        let err_get = sync
            .fetch_manifest_bytes(&key_hex)
            .await
            .unwrap_err()
            .to_string();
        let err_list = sync
            .list_objects_with_prefix("redact-test/")
            .await
            .unwrap_err()
            .to_string();
        let err_del = sync
            .delete_object("redact-test/any")
            .await
            .unwrap_err()
            .to_string();

        for (op, msg) in [
            ("HEAD", err_head),
            ("GET", err_get),
            ("LIST", err_list),
            ("DELETE", err_del),
        ] {
            assert!(
                !msg.contains("X-Amz-") && !msg.contains(sentinel_ak),
                "{op} transport error MUST redact presigned SigV4 URL/credentials: {msg}"
            );
        }
    }

    #[tokio::test]
    async fn bounded_manifest_get_and_upfront_content_length_refuse_oversized_and_mismatched() {
        let (endpoint, state) = spawn_mock_r2().await;
        let sync =
            R2WarmSnapshotSync::with_prefix(test_r2_config(endpoint), "bounds-test").unwrap();
        let key_hex = "b".repeat(64);

        // 1. Oversized manifest (> MAX_R2_MANIFEST_BYTES) MUST be refused before OOM.
        let oversized = vec![b'x'; usize::try_from(MAX_R2_MANIFEST_BYTES).unwrap() + 64];
        state
            .objects
            .lock()
            .insert(sync.manifest_key(&key_hex), oversized);
        let err = sync
            .fetch_manifest_bytes(&key_hex)
            .await
            .expect_err("oversized manifest MUST be refused");
        assert!(
            err.to_string().contains("exceeds ceiling")
                || err.to_string().contains("exceeded ceiling"),
            "unexpected error: {err}"
        );

        // 2. Mismatched Content-Length on streamed blob download MUST fail upfront
        //    BEFORE creating dest_path!
        let dir = tempfile::tempdir().unwrap();
        let vmstate_dst = dir.path().join("vmstate.bin");
        let payload = b"actual-16-bytes!";
        state
            .objects
            .lock()
            .insert(sync.vmstate_key(&key_hex), payload.to_vec());
        let wrong_len_err = sync
            .fetch_snapshot_blobs_to_dir(
                &key_hex,
                dir.path(),
                &sha256_hex(payload),
                (payload.len() as u64) + 100,
                &"0".repeat(64),
                16,
            )
            .await
            .expect_err("mismatched Content-Length must refuse upfront");
        assert!(
            wrong_len_err.to_string().contains("Content-Length"),
            "expected upfront Content-Length refusal, got: {wrong_len_err}"
        );
        assert!(
            !vmstate_dst.exists(),
            "upfront Content-Length refusal must NOT create destination file"
        );
    }

    #[tokio::test]
    async fn erofs_env_index_concurrent_fetches_and_manifest_update_publish() {
        let (endpoint, _state) = spawn_mock_r2().await;
        let idx = R2ErofsEnvIndex::with_prefix(test_r2_config(endpoint), "race-test").unwrap();

        let dir = tempfile::tempdir().unwrap();
        let v1_path = dir.path().join("v1.erofs");
        let v1_bytes = b"erofs-version-1-bytes";
        fs::write(&v1_path, v1_bytes).unwrap();
        let v1_sha = sha256_hex(v1_bytes);
        let m1 = ErofsEnvManifest {
            schema: 1,
            label: "env-race".to_owned(),
            system: "x86_64-linux".to_owned(),
            sha256: v1_sha.clone(),
            size_bytes: v1_bytes.len() as u64,
            roots: vec!["/nix/store/aaa-v1".to_owned()],
            path_prepend: vec!["/nix/store/aaa-v1/bin".to_owned()],
            closure_count: 1,
            closure_store_paths: vec!["/nix/store/aaa-v1".to_owned()],
            busybox_path: None,
            sh_path: Some("/nix/store/aaa-v1/bin/sh".to_owned()),
            env_path: None,
            ssl_cert_file: None,
        };
        assert!(idx.publish("env-race", &m1, &v1_path).await.unwrap());
        // Re-publishing identical manifest + intact blob is a no-op.
        assert!(!idx.publish("env-race", &m1, &v1_path).await.unwrap());

        // Concurrent intra-process fetches targeting the same cache directory MUST NOT collide.
        let dst = dir.path().join("shared-cache/env.erofs");
        fs::create_dir_all(dst.parent().unwrap()).unwrap();
        let (r1, r2, r3) = tokio::join!(
            idx.fetch_erofs_to_file(&m1, &dst),
            idx.fetch_erofs_to_file(&m1, &dst),
            idx.fetch_erofs_to_file(&m1, &dst),
        );
        assert!(r1.unwrap().is_some());
        assert!(r2.unwrap().is_some());
        assert!(r3.unwrap().is_some());
        assert_eq!(fs::read(&dst).unwrap(), v1_bytes);

        // Publishing an updated manifest (new digest/shims) for the same environment_id
        // MUST upload the new blob and update the manifest instead of skipping on HEAD!
        let v2_path = dir.path().join("v2.erofs");
        let v2_bytes = b"erofs-version-2-updated-bytes";
        fs::write(&v2_path, v2_bytes).unwrap();
        let v2_sha = sha256_hex(v2_bytes);
        let m2 = ErofsEnvManifest {
            sha256: v2_sha,
            size_bytes: v2_bytes.len() as u64,
            roots: vec!["/nix/store/bbb-v2".to_owned()],
            closure_store_paths: vec!["/nix/store/bbb-v2".to_owned()],
            sh_path: Some("/nix/store/bbb-v2/bin/sh".to_owned()),
            ..m1
        };
        assert!(
            idx.publish("env-race", &m2, &v2_path).await.unwrap(),
            "publish MUST update manifest when digest/fields changed"
        );
        let fetched_m2 = idx.fetch_manifest("env-race").await.unwrap().unwrap();
        assert_eq!(fetched_m2, m2);

        // Symlink at dest_path MUST be refused fail-closed!
        let sym_dst = dir.path().join("shared-cache/sym.erofs");
        std::os::unix::fs::symlink(&v1_path, &sym_dst).unwrap();
        assert!(idx.fetch_erofs_to_file(&m2, &sym_dst).await.is_err());
    }

    #[tokio::test]
    async fn streamed_put_retries_transient_503_and_fails_fast_on_403() {
        let put_attempts = Arc::new(AtomicU64::new(0));
        let forbidden_attempts = Arc::new(AtomicU64::new(0));
        let put_counter = Arc::clone(&put_attempts);
        let forb_counter = Arc::clone(&forbidden_attempts);

        let app = Router::new().route(
            "/kata-test-bucket/{*key}",
            axum::routing::put(move |AxumPath(key): AxumPath<String>, _body: Bytes| {
                let put_counter = Arc::clone(&put_counter);
                let forb_counter = Arc::clone(&forb_counter);
                async move {
                    if key.contains("forbid") {
                        forb_counter.fetch_add(1, Ordering::Relaxed);
                        return (StatusCode::FORBIDDEN, "AccessDenied");
                    }
                    let n = put_counter.fetch_add(1, Ordering::Relaxed);
                    if n == 0 {
                        (StatusCode::SERVICE_UNAVAILABLE, "transient R2 503")
                    } else {
                        (StatusCode::OK, "")
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let transport =
            R2StreamTransport::new(test_r2_config(format!("http://{addr}")), "retry-test").unwrap();
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("blob.bin");
        fs::write(&file, b"retry-streamed-payload").unwrap();

        // First attempt hits 503, second attempt succeeds cleanly.
        let (len, _) = transport
            .put_file_streamed("retry-test/ok.bin", &file, None)
            .await
            .expect("transient 503 should retry and succeed");
        assert_eq!(len, 22);
        assert_eq!(put_attempts.load(Ordering::Relaxed), 2);

        // 403 Forbidden is a non-retryable client error -> fails fast on attempt 1.
        let err = transport
            .put_file_streamed("retry-test/forbid.bin", &file, None)
            .await
            .unwrap_err();
        assert!(matches!(err, ContentError::InvalidRequest(_)));
        assert_eq!(forbidden_attempts.load(Ordering::Relaxed), 1);
    }
}
