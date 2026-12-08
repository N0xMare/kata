//! Scoped Build-Cache storage backends over kata's Content Plane
//! (ADR 0005 Layer 6B / ADR 0007).
//!
//! Provides the backend-neutral [`BuildCacheStore`] trait with two production
//! implementations:
//!
//! 1. [`LocalBuildCacheStore`] — atomic temp-file + rename storage under
//!    `<cache_root>/build-cache/<scope>/<namespace>/<aa>/<encoded>.blob` with
//!    strict key validation and byte-ceiling enforcement.
//! 2. [`R2BuildCacheStore`] — 100%-Rust Cloudflare R2 storage reusing
//!    [`crate::r2_sigv4`] AWS SigV4 presigned requests under
//!    `build-cache/<scope>/<namespace>/<key>`.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use chrono::Utc;
use kata_content_contract::HEADER_AMZ_CONTENT_SHA256;
use kata_types::execution_contract::{
    HARD_MAX_BUILD_CACHE_OBJECT_BYTES, validate_build_cache_scope,
};
use reqwest::header;
use thiserror::Error;
use tokio::io::AsyncWriteExt as _;

use crate::ensure_rustls_provider;
use crate::r2::R2Config;
use crate::r2_sigv4::{PresignParams, PutIntegrity, presign_s3_request, sha256_hex};

/// Backend identifier for [`LocalBuildCacheStore`].
pub const LOCAL_BUILD_CACHE_BACKEND: &str = "local-build-cache";

/// Backend identifier for [`R2BuildCacheStore`].
pub const R2_BUILD_CACHE_BACKEND: &str = "cloudflare-r2-build-cache";

/// Maximum permitted length of a `webdav` or `kv` build-cache key in bytes.
pub const MAX_BUILD_CACHE_KEY_BYTES: usize = 256;

/// Protocol namespace inside a build-cache scope.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BuildCacheNamespace {
    /// Content-addressed blobs (`/cas/{sha256_hex}`): key MUST equal SHA-256 of value.
    Cas,
    /// Action cache entries (`/ac/{sha256_hex}`): 64-char lowercase hex action key.
    Ac,
    /// WebDAV / `sccache` compiler cache entries (`/webdav/<rel_path>`).
    Webdav,
    /// Generic key-value cache entries (`/kv/<key>`).
    Kv,
}

impl BuildCacheNamespace {
    /// Stable lowercase path segment for this namespace.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cas => "cas",
            Self::Ac => "ac",
            Self::Webdav => "webdav",
            Self::Kv => "kv",
        }
    }
}

/// Errors returned by [`BuildCacheStore`] implementations and key validation.
#[derive(Debug, Error)]
pub enum BuildCacheStoreError {
    /// Scope or key failed strict sanitization rules.
    #[error("invalid build-cache key: {0}")]
    InvalidKey(String),
    /// Object size exceeded the configured or requested byte ceiling.
    #[error("build-cache object size {size_bytes} exceeds limit {max_bytes}")]
    ObjectTooLarge { size_bytes: u64, max_bytes: u64 },
    /// Local filesystem I/O failure.
    #[error("build-cache local storage error: {0}")]
    Io(String),
    /// Remote backend (e.g., R2) error or invalid response.
    #[error("build-cache backend unavailable: {0}")]
    BackendUnavailable(String),
}

/// Validated `(scope, namespace, key)` coordinate in a build cache.
///
/// Construction enforces the full refused set for both `scope` and `key`, so
/// backend storage implementations cannot receive traversal segments, control
/// characters, or malformed digests.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct BuildCacheKey {
    scope: String,
    namespace: BuildCacheNamespace,
    key: String,
}

impl BuildCacheKey {
    /// Construct and strictly validate a [`BuildCacheKey`].
    ///
    /// # Refused set
    ///
    /// * Any `scope` refused by [`validate_build_cache_scope`].
    /// * For [`BuildCacheNamespace::Cas`] and [`BuildCacheNamespace::Ac`]:
    ///   anything other than exact 64-character lowercase ASCII hex.
    /// * For [`BuildCacheNamespace::Webdav`] and [`BuildCacheNamespace::Kv`]:
    ///   empty key; length `> 256`; leading or trailing `/`; `..` anywhere;
    ///   `.` or empty path segments; `\`, `?`, `#`; NUL or any ASCII control byte.
    pub fn new(
        scope: impl Into<String>,
        namespace: BuildCacheNamespace,
        key: impl Into<String>,
    ) -> Result<Self, BuildCacheStoreError> {
        let scope = scope.into();
        validate_build_cache_scope(&scope)
            .map_err(|err| BuildCacheStoreError::InvalidKey(err.to_string()))?;
        let key = key.into();
        validate_namespace_key(namespace, &key)?;
        Ok(Self {
            scope,
            namespace,
            key,
        })
    }

    /// Validated scope namespace.
    #[must_use]
    pub fn scope(&self) -> &str {
        &self.scope
    }

    /// Cache protocol namespace.
    #[must_use]
    pub const fn namespace(&self) -> BuildCacheNamespace {
        self.namespace
    }

    /// Validated object key within `(scope, namespace)`.
    #[must_use]
    pub fn key(&self) -> &str {
        &self.key
    }

    /// Canonical S3 / Cloudflare R2 object key:
    /// `build-cache/<scope>/<namespace>/<key>`.
    #[must_use]
    pub fn r2_object_key(&self) -> String {
        format!(
            "build-cache/{}/{}/{}",
            self.scope,
            self.namespace.as_str(),
            self.key
        )
    }
}

/// Validate `key` against the rules for `namespace`.
pub fn validate_namespace_key(
    namespace: BuildCacheNamespace,
    key: &str,
) -> Result<(), BuildCacheStoreError> {
    match namespace {
        BuildCacheNamespace::Cas | BuildCacheNamespace::Ac => {
            if !is_sha256_lower_hex(key) {
                return Err(BuildCacheStoreError::InvalidKey(format!(
                    "namespace `{}` requires an exact 64-char lowercase hex SHA-256 key, got `{key}`",
                    namespace.as_str()
                )));
            }
            Ok(())
        }
        BuildCacheNamespace::Webdav | BuildCacheNamespace::Kv => validate_relative_key(key),
    }
}

/// Returns `true` iff `s` is exactly 64 lowercase ASCII hex digits.
#[must_use]
pub fn is_sha256_lower_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Strictly validate a relative cache key (`webdav` / `kv`).
pub fn validate_relative_key(key: &str) -> Result<(), BuildCacheStoreError> {
    if key.is_empty() {
        return Err(BuildCacheStoreError::InvalidKey(
            "cache key must be non-empty".to_owned(),
        ));
    }
    if key.len() > MAX_BUILD_CACHE_KEY_BYTES {
        return Err(BuildCacheStoreError::InvalidKey(format!(
            "cache key length {} exceeds {MAX_BUILD_CACHE_KEY_BYTES} bytes",
            key.len()
        )));
    }
    if key.starts_with('/') || key.ends_with('/') {
        return Err(BuildCacheStoreError::InvalidKey(format!(
            "cache key `{key}` must not begin or end with `/`"
        )));
    }
    if key.contains("..") {
        return Err(BuildCacheStoreError::InvalidKey(format!(
            "cache key `{key}` must not contain `..`"
        )));
    }
    if let Some(bad) = key
        .bytes()
        .find(|&b| b < 0x20 || b == 0x7f || matches!(b, b'\\' | b'?' | b'#'))
    {
        return Err(BuildCacheStoreError::InvalidKey(format!(
            "cache key contains forbidden byte 0x{bad:02x}"
        )));
    }
    for segment in key.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(BuildCacheStoreError::InvalidKey(format!(
                "cache key `{key}` contains invalid path segment `{segment}`"
            )));
        }
    }
    Ok(())
}

/// Metadata returned by [`BuildCacheStore::head`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BuildCacheObjectMeta {
    /// Stored object length in bytes.
    pub size_bytes: u64,
}

/// Backend-neutral storage seam for the scoped capsule build-cache proxy.
#[async_trait]
pub trait BuildCacheStore: Send + Sync {
    /// Stable backend name for observability.
    fn backend_name(&self) -> &'static str;

    /// Check object existence and return its stored byte length.
    async fn head(
        &self,
        key: &BuildCacheKey,
    ) -> Result<Option<BuildCacheObjectMeta>, BuildCacheStoreError>;

    /// Fetch object bytes, refusing objects larger than `max_bytes` before
    /// buffering unbounded memory.
    async fn get(
        &self,
        key: &BuildCacheKey,
        max_bytes: u64,
    ) -> Result<Option<Vec<u8>>, BuildCacheStoreError>;

    /// Atomically store `bytes` under `key`.
    async fn put(&self, key: &BuildCacheKey, bytes: Vec<u8>) -> Result<(), BuildCacheStoreError>;
}

/// Local filesystem build-cache store writing atomically via temp-file + rename
/// under `<cache_root>/build-cache/<scope>/<namespace>/...`.
///
/// All filenames are hex-encoded (`<aa>/<64-hex>.blob`), making filesystem path
/// traversal and file-vs-directory collisions structurally impossible.
#[derive(Debug)]
pub struct LocalBuildCacheStore {
    cache_root: PathBuf,
    max_object_bytes: u64,
    tmp_seq: AtomicU64,
}

impl LocalBuildCacheStore {
    /// Open or create a local build-cache rooted at `cache_root`.
    pub fn new(cache_root: impl Into<PathBuf>) -> Result<Self, BuildCacheStoreError> {
        let cache_root = cache_root.into();
        std::fs::create_dir_all(cache_root.join("build-cache")).map_err(|err| {
            BuildCacheStoreError::Io(format!(
                "create build-cache root `{}`: {err}",
                cache_root.display()
            ))
        })?;
        Ok(Self {
            cache_root,
            max_object_bytes: HARD_MAX_BUILD_CACHE_OBJECT_BYTES,
            tmp_seq: AtomicU64::new(0),
        })
    }

    /// Override the backend single-object byte ceiling (must be `1..=HARD_MAX_BUILD_CACHE_OBJECT_BYTES`).
    pub fn with_max_object_bytes(
        mut self,
        max_object_bytes: u64,
    ) -> Result<Self, BuildCacheStoreError> {
        if max_object_bytes == 0 || max_object_bytes > HARD_MAX_BUILD_CACHE_OBJECT_BYTES {
            return Err(BuildCacheStoreError::InvalidKey(format!(
                "max_object_bytes {max_object_bytes} must be within 1..={HARD_MAX_BUILD_CACHE_OBJECT_BYTES}"
            )));
        }
        self.max_object_bytes = max_object_bytes;
        Ok(self)
    }

    /// Root directory passed at construction.
    #[must_use]
    pub fn cache_root(&self) -> &Path {
        &self.cache_root
    }

    /// Deterministic on-disk blob path for `key` beneath `<cache_root>/build-cache/<scope>/`.
    ///
    /// * `cas` and `ac` keys are already validated 64-char lowercase hex digests,
    ///   sharded as `<namespace>/<key[..2]>/<key>.blob`.
    /// * `webdav` and `kv` keys are hashed with SHA-256 and sharded as
    ///   `<namespace>/<digest[..2]>/<digest>.blob`, eliminating any OS path-length
    ///   issues, special characters, or prefix file-vs-directory collisions.
    #[must_use]
    pub fn object_path(&self, key: &BuildCacheKey) -> PathBuf {
        let encoded = match key.namespace() {
            BuildCacheNamespace::Cas | BuildCacheNamespace::Ac => key.key().to_owned(),
            BuildCacheNamespace::Webdav | BuildCacheNamespace::Kv => {
                sha256_hex(key.key().as_bytes())
            }
        };
        let shard = &encoded[..2];
        self.cache_root
            .join("build-cache")
            .join(key.scope())
            .join(key.namespace().as_str())
            .join(shard)
            .join(format!("{encoded}.blob"))
    }
}

#[async_trait]
impl BuildCacheStore for LocalBuildCacheStore {
    fn backend_name(&self) -> &'static str {
        LOCAL_BUILD_CACHE_BACKEND
    }

    async fn head(
        &self,
        key: &BuildCacheKey,
    ) -> Result<Option<BuildCacheObjectMeta>, BuildCacheStoreError> {
        let path = self.object_path(key);
        match tokio::fs::metadata(&path).await {
            Ok(meta) => Ok(Some(BuildCacheObjectMeta {
                size_bytes: meta.len(),
            })),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(BuildCacheStoreError::Io(format!(
                "stat `{}`: {err}",
                path.display()
            ))),
        }
    }

    async fn get(
        &self,
        key: &BuildCacheKey,
        max_bytes: u64,
    ) -> Result<Option<Vec<u8>>, BuildCacheStoreError> {
        let path = self.object_path(key);
        let limit = max_bytes.min(self.max_object_bytes);
        let meta = match tokio::fs::metadata(&path).await {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                return Err(BuildCacheStoreError::Io(format!(
                    "stat `{}`: {err}",
                    path.display()
                )));
            }
        };
        if meta.len() > limit {
            return Err(BuildCacheStoreError::ObjectTooLarge {
                size_bytes: meta.len(),
                max_bytes: limit,
            });
        }
        let bytes = match tokio::fs::read(&path).await {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                return Err(BuildCacheStoreError::Io(format!(
                    "read `{}`: {err}",
                    path.display()
                )));
            }
        };
        if bytes.len() as u64 > limit {
            return Err(BuildCacheStoreError::ObjectTooLarge {
                size_bytes: bytes.len() as u64,
                max_bytes: limit,
            });
        }
        Ok(Some(bytes))
    }

    async fn put(&self, key: &BuildCacheKey, bytes: Vec<u8>) -> Result<(), BuildCacheStoreError> {
        let size_bytes = bytes.len() as u64;
        if size_bytes > self.max_object_bytes {
            return Err(BuildCacheStoreError::ObjectTooLarge {
                size_bytes,
                max_bytes: self.max_object_bytes,
            });
        }
        let target = self.object_path(key);
        let parent = target.parent().ok_or_else(|| {
            BuildCacheStoreError::Io(format!("object path `{}` has no parent", target.display()))
        })?;
        tokio::fs::create_dir_all(parent).await.map_err(|err| {
            BuildCacheStoreError::Io(format!("create dir `{}`: {err}", parent.display()))
        })?;

        let seq = self.tmp_seq.fetch_add(1, Ordering::Relaxed);
        let tmp_path = parent.join(format!(".tmp.{}.{seq}", std::process::id()));
        let write_result = async {
            let mut file = tokio::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)
                .await?;
            file.write_all(&bytes).await?;
            file.sync_data().await?;
            drop(file);
            tokio::fs::rename(&tmp_path, &target).await
        }
        .await;

        if let Err(err) = write_result {
            let _ = tokio::fs::remove_file(&tmp_path).await;
            return Err(BuildCacheStoreError::Io(format!(
                "atomic put `{}`: {err}",
                target.display()
            )));
        }
        Ok(())
    }
}

/// 100%-Rust Cloudflare R2 build-cache store reusing [`crate::r2_sigv4`] SigV4
/// query-string presigning against `build-cache/<scope>/<namespace>/<key>`.
pub struct R2BuildCacheStore {
    config: R2Config,
    client: reqwest::Client,
    max_object_bytes: u64,
}

impl std::fmt::Debug for R2BuildCacheStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("R2BuildCacheStore")
            .field("config", &self.config)
            .field("max_object_bytes", &self.max_object_bytes)
            .finish_non_exhaustive()
    }
}

impl R2BuildCacheStore {
    /// Construct an [`R2BuildCacheStore`] from an [`R2Config`].
    pub fn new(config: R2Config) -> Result<Self, BuildCacheStoreError> {
        ensure_rustls_provider();
        let _ = crate::r2_sigv4::parse_endpoint(&config.endpoint)
            .map_err(|err| BuildCacheStoreError::InvalidKey(err.to_string()))?;
        if config.bucket.is_empty() {
            return Err(BuildCacheStoreError::InvalidKey(
                "R2 bucket must be non-empty".to_owned(),
            ));
        }
        let client = reqwest::Client::builder()
            .http1_only()
            .build()
            .map_err(|err| {
                BuildCacheStoreError::BackendUnavailable(format!("r2 build-cache client: {err}"))
            })?;
        Ok(Self {
            config,
            client,
            max_object_bytes: HARD_MAX_BUILD_CACHE_OBJECT_BYTES,
        })
    }

    /// Override the backend single-object byte ceiling.
    pub fn with_max_object_bytes(
        mut self,
        max_object_bytes: u64,
    ) -> Result<Self, BuildCacheStoreError> {
        if max_object_bytes == 0 || max_object_bytes > HARD_MAX_BUILD_CACHE_OBJECT_BYTES {
            return Err(BuildCacheStoreError::InvalidKey(format!(
                "max_object_bytes {max_object_bytes} must be within 1..={HARD_MAX_BUILD_CACHE_OBJECT_BYTES}"
            )));
        }
        self.max_object_bytes = max_object_bytes;
        Ok(self)
    }

    fn presign(
        &self,
        method: &str,
        key: &BuildCacheKey,
        put_integrity: Option<PutIntegrity<'_>>,
    ) -> Result<crate::r2_sigv4::PresignedS3Url, BuildCacheStoreError> {
        let object_key = key.r2_object_key();
        presign_s3_request(&PresignParams {
            method,
            endpoint: &self.config.endpoint,
            bucket: &self.config.bucket,
            object_key: &object_key,
            region: &self.config.region,
            access_key_id: &self.config.access_key_id,
            secret_access_key: &self.config.secret_access_key,
            now: Utc::now(),
            expires_secs: self.config.presign_ttl_secs,
            put_integrity,
        })
        .map_err(|err| BuildCacheStoreError::BackendUnavailable(err.to_string()))
    }
}

#[async_trait]
impl BuildCacheStore for R2BuildCacheStore {
    fn backend_name(&self) -> &'static str {
        R2_BUILD_CACHE_BACKEND
    }

    async fn head(
        &self,
        key: &BuildCacheKey,
    ) -> Result<Option<BuildCacheObjectMeta>, BuildCacheStoreError> {
        let signed = self.presign("HEAD", key, None)?;
        let resp =
            self.client.head(&signed.url).send().await.map_err(|err| {
                BuildCacheStoreError::BackendUnavailable(format!("R2 HEAD: {err}"))
            })?;
        let status = resp.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !status.is_success() {
            return Err(BuildCacheStoreError::BackendUnavailable(format!(
                "R2 HEAD returned HTTP {status}"
            )));
        }
        let size_bytes = resp
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
            .ok_or_else(|| {
                BuildCacheStoreError::BackendUnavailable(
                    "R2 HEAD response missing valid Content-Length".to_owned(),
                )
            })?;
        Ok(Some(BuildCacheObjectMeta { size_bytes }))
    }

    async fn get(
        &self,
        key: &BuildCacheKey,
        max_bytes: u64,
    ) -> Result<Option<Vec<u8>>, BuildCacheStoreError> {
        let limit = max_bytes.min(self.max_object_bytes);
        let signed = self.presign("GET", key, None)?;
        let mut resp =
            self.client.get(&signed.url).send().await.map_err(|err| {
                BuildCacheStoreError::BackendUnavailable(format!("R2 GET: {err}"))
            })?;
        let status = resp.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(BuildCacheStoreError::BackendUnavailable(format!(
                "R2 GET returned HTTP {status}: {body}"
            )));
        }
        if let Some(content_len) = resp
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
            && content_len > limit
        {
            return Err(BuildCacheStoreError::ObjectTooLarge {
                size_bytes: content_len,
                max_bytes: limit,
            });
        }
        let mut out = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|err| {
            BuildCacheStoreError::BackendUnavailable(format!("R2 GET stream: {err}"))
        })? {
            let next_len = (out.len() as u64).saturating_add(chunk.len() as u64);
            if next_len > limit {
                return Err(BuildCacheStoreError::ObjectTooLarge {
                    size_bytes: next_len,
                    max_bytes: limit,
                });
            }
            out.extend_from_slice(&chunk);
        }
        Ok(Some(out))
    }

    async fn put(&self, key: &BuildCacheKey, bytes: Vec<u8>) -> Result<(), BuildCacheStoreError> {
        let size_bytes = bytes.len() as u64;
        if size_bytes > self.max_object_bytes {
            return Err(BuildCacheStoreError::ObjectTooLarge {
                size_bytes,
                max_bytes: self.max_object_bytes,
            });
        }
        let sha = sha256_hex(&bytes);
        let signed = self.presign(
            "PUT",
            key,
            Some(PutIntegrity {
                content_length: size_bytes,
                content_sha256_hex: &sha,
            }),
        )?;
        let resp = self
            .client
            .put(&signed.url)
            .header(header::CONTENT_LENGTH, size_bytes)
            .header(HEADER_AMZ_CONTENT_SHA256, sha)
            .body(bytes)
            .send()
            .await
            .map_err(|err| BuildCacheStoreError::BackendUnavailable(format!("R2 PUT: {err}")))?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(BuildCacheStoreError::BackendUnavailable(format!(
                "R2 PUT returned HTTP {status}: {body}"
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, HashMap};
    use std::sync::Arc;

    use axum::Router;
    use axum::body::Bytes;
    use axum::extract::{Path as AxumPath, RawQuery, State};
    use axum::http::{HeaderMap, HeaderValue, StatusCode};
    use axum::response::{IntoResponse, Response};
    use axum::routing::put;
    use parking_lot::Mutex;
    use tokio::net::TcpListener;

    use super::*;
    use crate::r2_sigv4::verify_presigned_sigv4;

    const MOCK_BUCKET: &str = "kata-build-cache-test";
    const MOCK_REGION: &str = "auto";
    const MOCK_ACCESS_KEY: &str = "kata-bc-key";
    const MOCK_SECRET_KEY: &str = "kata-bc-secret";

    #[derive(Default)]
    struct MockR2 {
        objects: Mutex<HashMap<String, Vec<u8>>>,
        methods_seen: Mutex<Vec<(String, String)>>,
    }

    fn header_map_to_btree(headers: &HeaderMap) -> BTreeMap<String, String> {
        let mut map = BTreeMap::new();
        for (name, value) in headers {
            if let Ok(v) = value.to_str() {
                map.insert(name.as_str().to_ascii_lowercase(), v.to_owned());
            }
        }
        map
    }

    async fn mock_put(
        State(state): State<Arc<MockR2>>,
        AxumPath((bucket, key)): AxumPath<(String, String)>,
        RawQuery(query): RawQuery,
        headers: HeaderMap,
        body: Bytes,
    ) -> Response {
        let raw_path = format!("/{bucket}/{key}");
        let verified = match verify_presigned_sigv4(
            "PUT",
            &raw_path,
            query.as_deref().unwrap_or(""),
            &header_map_to_btree(&headers),
            MOCK_ACCESS_KEY,
            MOCK_SECRET_KEY,
            MOCK_REGION,
            Utc::now(),
        ) {
            Ok(v) => v,
            Err(err) => return (StatusCode::FORBIDDEN, err.to_string()).into_response(),
        };
        if bucket != MOCK_BUCKET {
            return StatusCode::NOT_FOUND.into_response();
        }
        let expected_sha = verified
            .signed_payload_sha256
            .expect("PUT must sign x-amz-content-sha256");
        if sha256_hex(body.as_ref()) != expected_sha {
            return (StatusCode::BAD_REQUEST, "XAmzContentSHA256Mismatch").into_response();
        }
        state
            .methods_seen
            .lock()
            .push(("PUT".to_owned(), key.clone()));
        state.objects.lock().insert(key, body.to_vec());
        StatusCode::OK.into_response()
    }

    async fn mock_get(
        State(state): State<Arc<MockR2>>,
        AxumPath((bucket, key)): AxumPath<(String, String)>,
        RawQuery(query): RawQuery,
        headers: HeaderMap,
    ) -> Response {
        let raw_path = format!("/{bucket}/{key}");
        if let Err(err) = verify_presigned_sigv4(
            "GET",
            &raw_path,
            query.as_deref().unwrap_or(""),
            &header_map_to_btree(&headers),
            MOCK_ACCESS_KEY,
            MOCK_SECRET_KEY,
            MOCK_REGION,
            Utc::now(),
        ) {
            return (StatusCode::FORBIDDEN, err.to_string()).into_response();
        }
        if bucket != MOCK_BUCKET {
            return StatusCode::NOT_FOUND.into_response();
        }
        state
            .methods_seen
            .lock()
            .push(("GET".to_owned(), key.clone()));
        match state.objects.lock().get(&key).cloned() {
            Some(bytes) => (
                StatusCode::OK,
                [(
                    axum::http::header::CONTENT_LENGTH,
                    HeaderValue::from_str(&bytes.len().to_string()).unwrap(),
                )],
                bytes,
            )
                .into_response(),
            None => StatusCode::NOT_FOUND.into_response(),
        }
    }

    async fn mock_head(
        State(state): State<Arc<MockR2>>,
        AxumPath((bucket, key)): AxumPath<(String, String)>,
        RawQuery(query): RawQuery,
        headers: HeaderMap,
    ) -> Response {
        let raw_path = format!("/{bucket}/{key}");
        if let Err(err) = verify_presigned_sigv4(
            "HEAD",
            &raw_path,
            query.as_deref().unwrap_or(""),
            &header_map_to_btree(&headers),
            MOCK_ACCESS_KEY,
            MOCK_SECRET_KEY,
            MOCK_REGION,
            Utc::now(),
        ) {
            return (StatusCode::FORBIDDEN, err.to_string()).into_response();
        }
        if bucket != MOCK_BUCKET {
            return StatusCode::NOT_FOUND.into_response();
        }
        state
            .methods_seen
            .lock()
            .push(("HEAD".to_owned(), key.clone()));
        match state.objects.lock().get(&key) {
            Some(bytes) => (
                StatusCode::OK,
                [(
                    axum::http::header::CONTENT_LENGTH,
                    HeaderValue::from_str(&bytes.len().to_string()).unwrap(),
                )],
            )
                .into_response(),
            None => StatusCode::NOT_FOUND.into_response(),
        }
    }

    async fn spawn_mock_r2() -> (String, Arc<MockR2>, tokio::task::JoinHandle<()>) {
        let state = Arc::new(MockR2::default());
        let app = Router::new()
            .route(
                "/{bucket}/{*key}",
                put(mock_put).get(mock_get).head(mock_head),
            )
            .with_state(Arc::clone(&state));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://{addr}"), state, handle)
    }

    #[test]
    fn build_cache_key_enforces_strict_namespace_rules() {
        let digest = sha256_hex(b"hello");
        assert!(BuildCacheKey::new("repo-1", BuildCacheNamespace::Cas, &digest).is_ok());
        assert!(BuildCacheKey::new("repo-1", BuildCacheNamespace::Ac, &digest).is_ok());
        assert!(
            BuildCacheKey::new(
                "repo-1",
                BuildCacheNamespace::Webdav,
                "a/b/c/.sccache_check"
            )
            .is_ok()
        );
        assert!(BuildCacheKey::new("repo-1", BuildCacheNamespace::Kv, "rustc/obj-1.rlib").is_ok());

        // Uppercase or short CAS/AC keys rejected.
        assert!(
            BuildCacheKey::new("repo-1", BuildCacheNamespace::Cas, digest.to_uppercase()).is_err()
        );
        assert!(BuildCacheKey::new("repo-1", BuildCacheNamespace::Ac, "deadbeef").is_err());

        // Traversal, leading/trailing slash, control chars, >256 bytes rejected.
        for bad in [
            "",
            "/leading",
            "trailing/",
            "a//b",
            "../etc/passwd",
            "a/../b",
            "a/./b",
            "a\\b",
            "a\0b",
            "a\nb",
            "a?q=1",
            "a#frag",
            &"x".repeat(MAX_BUILD_CACHE_KEY_BYTES + 1),
        ] {
            assert!(
                BuildCacheKey::new("repo-1", BuildCacheNamespace::Webdav, bad).is_err(),
                "expected refusal for {bad:?}"
            );
        }

        // Bad scope rejected.
        assert!(BuildCacheKey::new("../evil", BuildCacheNamespace::Kv, "ok").is_err());
    }

    #[tokio::test]
    async fn local_build_cache_store_roundtrip_atomic_and_isolated() {
        let dir = tempfile::tempdir().unwrap();
        let store = LocalBuildCacheStore::new(dir.path())
            .unwrap()
            .with_max_object_bytes(1024)
            .unwrap();

        let payload = b"compiled-object-bytes".to_vec();
        let digest = sha256_hex(&payload);
        let cas_key = BuildCacheKey::new("proj-a", BuildCacheNamespace::Cas, &digest).unwrap();
        let other_scope_key =
            BuildCacheKey::new("proj-b", BuildCacheNamespace::Cas, &digest).unwrap();
        let webdav_key =
            BuildCacheKey::new("proj-a", BuildCacheNamespace::Webdav, "0/1/2/artifact").unwrap();

        assert!(store.head(&cas_key).await.unwrap().is_none());
        assert!(store.get(&cas_key, 1024).await.unwrap().is_none());

        store.put(&cas_key, payload.clone()).await.unwrap();
        store
            .put(&webdav_key, b"webdav-data".to_vec())
            .await
            .unwrap();

        // Scope isolation: proj-b cannot see proj-a's object.
        assert!(store.head(&other_scope_key).await.unwrap().is_none());

        let meta = store.head(&cas_key).await.unwrap().unwrap();
        assert_eq!(meta.size_bytes, payload.len() as u64);
        assert_eq!(
            store.get(&cas_key, 1024).await.unwrap(),
            Some(payload.clone())
        );
        assert_eq!(
            store.get(&webdav_key, 1024).await.unwrap(),
            Some(b"webdav-data".to_vec())
        );

        // External filesystem observation: exact bytes stored, zero leftover .tmp files.
        let on_disk = store.object_path(&cas_key);
        assert_eq!(std::fs::read(&on_disk).unwrap(), payload);
        for entry in std::fs::read_dir(on_disk.parent().unwrap()).unwrap() {
            let name = entry.unwrap().file_name().to_string_lossy().to_string();
            assert!(!name.starts_with(".tmp."), "stale temp file left: {name}");
        }

        // Size ceiling enforced on put and get.
        assert!(matches!(
            store.put(&webdav_key, vec![0u8; 1025]).await,
            Err(BuildCacheStoreError::ObjectTooLarge { .. })
        ));
        assert!(matches!(
            store.get(&cas_key, 4).await,
            Err(BuildCacheStoreError::ObjectTooLarge { .. })
        ));
    }

    #[tokio::test]
    async fn r2_build_cache_store_sigv4_http_roundtrip_and_isolation() {
        let (endpoint, mock, server) = spawn_mock_r2().await;
        let store = R2BuildCacheStore::new(R2Config {
            endpoint: endpoint.clone(),
            bucket: MOCK_BUCKET.to_owned(),
            region: MOCK_REGION.to_owned(),
            access_key_id: MOCK_ACCESS_KEY.to_owned(),
            secret_access_key: MOCK_SECRET_KEY.to_owned(),
            presign_ttl_secs: 120,
        })
        .unwrap()
        .with_max_object_bytes(4096)
        .unwrap();

        let payload = b"r2-sccache-artifact".to_vec();
        let digest = sha256_hex(&payload);
        let cas_key = BuildCacheKey::new("tenant-x", BuildCacheNamespace::Cas, &digest).unwrap();
        let webdav_key =
            BuildCacheKey::new("tenant-x", BuildCacheNamespace::Webdav, "a/b/c/obj.tar.zst")
                .unwrap();

        assert!(store.head(&cas_key).await.unwrap().is_none());
        assert!(store.get(&cas_key, 4096).await.unwrap().is_none());

        store.put(&cas_key, payload.clone()).await.unwrap();
        store.put(&webdav_key, b"webdav-r2".to_vec()).await.unwrap();

        assert_eq!(
            store.head(&cas_key).await.unwrap(),
            Some(BuildCacheObjectMeta {
                size_bytes: payload.len() as u64
            })
        );
        assert_eq!(
            store.get(&cas_key, 4096).await.unwrap(),
            Some(payload.clone())
        );
        assert_eq!(
            store.get(&webdav_key, 4096).await.unwrap(),
            Some(b"webdav-r2".to_vec())
        );

        // External observer on mock R2 bucket confirms exact key prefix layout.
        let expected_r2_cas = format!("build-cache/tenant-x/cas/{digest}");
        let expected_r2_webdav = "build-cache/tenant-x/webdav/a/b/c/obj.tar.zst";
        assert_eq!(
            mock.objects.lock().get(&expected_r2_cas).cloned(),
            Some(payload)
        );
        assert_eq!(
            mock.objects.lock().get(expected_r2_webdav).cloned(),
            Some(b"webdav-r2".to_vec())
        );

        // Read limit enforced before buffering oversized object.
        assert!(matches!(
            store.get(&cas_key, 5).await,
            Err(BuildCacheStoreError::ObjectTooLarge { .. })
        ));

        // Bad secret key fails SigV4 verification with 403 -> BackendUnavailable.
        let bad_store = R2BuildCacheStore::new(R2Config {
            endpoint,
            bucket: MOCK_BUCKET.to_owned(),
            region: MOCK_REGION.to_owned(),
            access_key_id: MOCK_ACCESS_KEY.to_owned(),
            secret_access_key: "wrong-secret".to_owned(),
            presign_ttl_secs: 120,
        })
        .unwrap();
        assert!(matches!(
            bad_store.get(&cas_key, 4096).await,
            Err(BuildCacheStoreError::BackendUnavailable(_))
        ));

        server.abort();
    }
}
