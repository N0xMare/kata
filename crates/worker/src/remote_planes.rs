//! Zero-shared-filesystem remote Content Plane adapter for `kata-worker connect`
//! (ADR 0005 Layer 2 + Layer 3).
//!
//! Implements [`EnvironmentIndex`], [`TreeResolver`], [`BlobSource`], and
//! [`BlobSink`] over the authenticated HTTP Content Protocol exposed by
//! `kata-control --content-plane-listen` (`GET/PUT /content/v1/blobs/{sha256}`
//! and `GET /content/v1/index/{environments,artifacts}/{id}`), backed by a
//! bounded local [`NodeContentCache`] under the node's own `<state_dir>`.
//!
//! # Trust model
//!
//! Index lookups are UNTRUSTED HINTS — identical to [`crate::plane_index::LocalPlaneIndex`]:
//! - Every downloaded blob is SHA-256 verified against its `ObjectId` and
//!   length-checked before returning bytes or inserting into the local cache.
//! - [`TreeResolver::tree_reference`] recomputes `ArtifactRef::new(object, size, privacy).id()`
//!   and refuses `artifact_identity_mismatch` on any discrepancy.
//! - [`crate::plane_index::resolve_environment`] recomputes `EnvironmentId` from
//!   the manifest bytes themselves.

use std::path::Path;
use std::sync::OnceLock;
use std::time::Duration;

use kata_content_contract::{
    ContentReceipt, PresignedTransfer, TransferMethod, verify_object_bytes,
};
use kata_content_plane::local::{
    PresignSizeRequest, RemoteArtifactClaimDto, RemoteEnvironmentClaimDto,
};
use kata_content_plane::node_cache::NodeContentCache;
use kata_core::store::cas::DurableObject;
use kata_gateway_contract::{
    CfAccessAuth, HEADER_CF_ACCESS_CLIENT_ID, HEADER_CF_ACCESS_CLIENT_SECRET,
};
use kata_types::cache::CasAddress;
use kata_types::error::{KataError, KataResult};
use kata_types::execution_contract::{ArtifactId, ArtifactPrivacy, ArtifactRef, EnvironmentId};
use kata_types::primitives::{FixedBytes, ObjectId};
use kata_types::tree_artifact::TreeManifest;
use sha2::{Digest as _, Sha256};

use crate::materialize::{BlobSource, TreeResolver};
use crate::plane_index::{EnvironmentClaim, EnvironmentIndex, ObjectClaim};
use crate::result_publication::BlobSink;

/// Default local NVMe content-cache budget on a remote node (4 GiB).
const DEFAULT_NODE_CACHE_BYTES: u64 = 4 * 1024 * 1024 * 1024;

fn ensure_rustls_provider() {
    static INIT: OnceLock<()> = OnceLock::new();
    INIT.get_or_init(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

fn refused(reason: &str) -> KataError {
    KataError::Validation(format!("remote capsule plane lookup refused: {reason}"))
}

fn is_https_url(url: &str) -> bool {
    url.trim_start()
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"))
}

fn attach_control_cf_access(
    req: reqwest::RequestBuilder,
    url: &str,
    cf_access: Option<&CfAccessAuth>,
) -> reqwest::RequestBuilder {
    if let Some(cf) = cf_access
        && is_https_url(url)
    {
        req.header(HEADER_CF_ACCESS_CLIENT_ID, &cf.client_id)
            .header(HEADER_CF_ACCESS_CLIENT_SECRET, &cf.client_secret)
    } else {
        req
    }
}

fn parse_object_id_hex(raw: &str, label: &str) -> KataResult<ObjectId> {
    let bytes = hex::decode(raw.trim())
        .map_err(|err| refused(&format!("invalid {label} hex {raw:?}: {err}")))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| refused(&format!("{label} must be 32 bytes (64 hex chars)")))?;
    Ok(FixedBytes(arr))
}

/// Zero-shared-filesystem remote plane backend for a standalone `kata-node`.
pub struct RemotePlaneBackend {
    base_url: String,
    bearer_token: String,
    cf_access: Option<CfAccessAuth>,
    presign_only: bool,
    client: reqwest::Client,
    cache: NodeContentCache,
    /// Dedicated lightweight runtime so sync trait methods (`BlobSource`,
    /// `BlobSink`, `EnvironmentIndex`, `TreeResolver`) can safely drive async
    /// HTTP I/O whether invoked from sync tests or from inside a tokio worker.
    /// Shut down via `shutdown_background()` in `Drop` so dropping inside an
    /// outer tokio runtime never panics.
    http_rt: Option<tokio::runtime::Runtime>,
}

impl Drop for RemotePlaneBackend {
    fn drop(&mut self) {
        if let Some(rt) = self.http_rt.take() {
            rt.shutdown_background();
        }
    }
}

impl std::fmt::Debug for RemotePlaneBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemotePlaneBackend")
            .field("base_url", &self.base_url)
            .field("bearer_token", &"<redacted>")
            .field("has_cf_access", &self.cf_access.is_some())
            .field("presign_only", &self.presign_only)
            .finish_non_exhaustive()
    }
}

impl RemotePlaneBackend {
    /// Open a remote Content Plane backend targeting `base_url` with
    /// `bearer_token` and caching verified objects under `cache_dir`.
    pub fn open(
        base_url: impl Into<String>,
        bearer_token: impl Into<String>,
        cache_dir: &Path,
    ) -> KataResult<Self> {
        ensure_rustls_provider();
        let base_url = base_url.into().trim_end_matches('/').to_owned();
        if base_url.is_empty() {
            return Err(refused("content_plane_url must not be empty"));
        }
        let cache = NodeContentCache::open(cache_dir, DEFAULT_NODE_CACHE_BYTES)
            .map_err(|err| refused(&format!("open node content cache: {err}")))?;
        let client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(120))
            .build()
            .map_err(|err| refused(&format!("build content-plane HTTP client: {err}")))?;
        let http_rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .thread_name("kata-remote-planes")
            .build()
            .map_err(|err| refused(&format!("build remote-planes runtime: {err}")))?;
        Ok(Self {
            base_url,
            bearer_token: bearer_token.into(),
            cf_access: None,
            presign_only: false,
            client,
            cache,
            http_rt: Some(http_rt),
        })
    }

    /// Attach optional Cloudflare Access Service Token headers to HTTPS
    /// control-plane requests (`index`, `presign`, and fallback `blobs`).
    /// Never sent to presigned R2 target URLs or plaintext `http://` URLs.
    #[must_use]
    pub fn with_cf_access(mut self, cf_access: Option<CfAccessAuth>) -> Self {
        self.cf_access = cf_access;
        self
    }

    /// Require Topology B presigned R2 transfers: when `true`, refuse fallback
    /// to `/content/v1/blobs/*` fail-closed with `presigned_r2_required`.
    #[must_use]
    pub const fn with_presign_only(mut self, presign_only: bool) -> Self {
        self.presign_only = presign_only;
        self
    }

    #[cfg(test)]
    fn with_http_client(mut self, client: reqwest::Client) -> Self {
        self.client = client;
        self
    }

    fn block_on_http<F, T>(&self, fut: F) -> T
    where
        F: std::future::Future<Output = T> + Send + 'static,
        T: Send + 'static,
    {
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        self.http_rt
            .as_ref()
            .expect("http_rt lives until Drop")
            .spawn(async move {
                let _ = tx.send(fut.await);
            });
        // A capsule attempt calls this from a worker-loop slot task. On a
        // multi-threaded runtime the blocking wait is announced to Tokio, which hands
        // this thread's other tasks to another worker thread: otherwise `slots`
        // concurrent waits on `slots >= worker_threads` would park every runtime
        // thread and starve the WebSocket, heartbeat and lease tasks. A
        // current-thread runtime (a test) or a caller outside Tokio cannot
        // `block_in_place`, and waits plainly.
        let multi_thread = tokio::runtime::Handle::try_current().is_ok_and(|handle| {
            handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread
        });
        let received = if multi_thread {
            tokio::task::block_in_place(|| rx.recv())
        } else {
            rx.recv()
        };
        received.expect("kata-remote-planes HTTP task panicked")
    }

    fn auth_header(&self) -> String {
        format!("Bearer {}", self.bearer_token)
    }

    fn artifact_claim(
        &self,
        artifact: ArtifactId,
    ) -> KataResult<Option<(ObjectClaim, ArtifactPrivacy)>> {
        let id_hex = hex::encode(artifact.0.as_bytes());
        let url = format!("{}/content/v1/index/artifacts/{id_hex}", self.base_url);
        let auth = self.auth_header();
        let cf_access = self.cf_access.clone();
        let client = self.client.clone();
        let resp = self.block_on_http(async move {
            let req = attach_control_cf_access(
                client
                    .get(&url)
                    .header(reqwest::header::AUTHORIZATION, auth),
                &url,
                cf_access.as_ref(),
            );
            let resp = req
                .send()
                .await
                .map_err(|err| KataError::Network(format!("GET {url}: {err}")))?;
            let status = resp.status();
            if status == reqwest::StatusCode::NOT_FOUND {
                return Ok(None);
            }
            if !status.is_success() {
                let body = resp.text().await.unwrap_or_default();
                return Err(KataError::Network(format!(
                    "GET {url} returned HTTP {status}: {body}"
                )));
            }
            let bytes = resp
                .bytes()
                .await
                .map_err(|err| KataError::Network(format!("read body from {url}: {err}")))?;
            let dto: RemoteArtifactClaimDto = serde_json::from_slice(&bytes)
                .map_err(|err| refused(&format!("decode RemoteArtifactClaimDto: {err}")))?;
            Ok(Some(dto))
        })?;
        let Some(dto) = resp else {
            return Ok(None);
        };
        let object = parse_object_id_hex(&dto.object_id_hex, "artifacts.object_id")?;
        let privacy = match dto.privacy.as_str() {
            "public" => ArtifactPrivacy::Public,
            "private" => ArtifactPrivacy::Private,
            other => {
                return Err(refused(&format!(
                    "artifacts.privacy is `{other}`, which is neither `public` nor `private`"
                )));
            }
        };
        Ok(Some((
            ObjectClaim {
                object,
                size_bytes: dto.size_bytes,
            },
            privacy,
        )))
    }
}

impl EnvironmentIndex for RemotePlaneBackend {
    fn environment_claim(
        &self,
        environment: EnvironmentId,
    ) -> KataResult<Option<EnvironmentClaim>> {
        let id_hex = hex::encode(environment.0.as_bytes());
        let url = format!("{}/content/v1/index/environments/{id_hex}", self.base_url);
        let auth = self.auth_header();
        let cf_access = self.cf_access.clone();
        let client = self.client.clone();
        let dto = self.block_on_http(async move {
            let req = attach_control_cf_access(
                client
                    .get(&url)
                    .header(reqwest::header::AUTHORIZATION, auth),
                &url,
                cf_access.as_ref(),
            );
            let resp = req
                .send()
                .await
                .map_err(|err| KataError::Network(format!("GET {url}: {err}")))?;
            let status = resp.status();
            if status == reqwest::StatusCode::NOT_FOUND {
                return Ok(None);
            }
            if !status.is_success() {
                let body = resp.text().await.unwrap_or_default();
                return Err(KataError::Network(format!(
                    "GET {url} returned HTTP {status}: {body}"
                )));
            }
            let bytes = resp
                .bytes()
                .await
                .map_err(|err| KataError::Network(format!("read body from {url}: {err}")))?;
            let dto: RemoteEnvironmentClaimDto = serde_json::from_slice(&bytes)
                .map_err(|err| refused(&format!("decode RemoteEnvironmentClaimDto: {err}")))?;
            Ok(Some(dto))
        })?;
        let Some(dto) = dto else {
            return Ok(None);
        };
        let object =
            parse_object_id_hex(&dto.object_id_hex, "nix_environments.manifest_object_id")?;
        Ok(Some(EnvironmentClaim {
            manifest: ObjectClaim {
                object,
                size_bytes: dto.size_bytes,
            },
            released: dto.released,
            root_promoted: dto.root_promoted,
        }))
    }
}

impl BlobSource for RemotePlaneBackend {
    fn read_verified(
        &self,
        object: ObjectId,
        expected_size: u64,
        maximum: u64,
    ) -> KataResult<Vec<u8>> {
        if expected_size > maximum {
            return Err(refused(&format!(
                "object {object} claims {expected_size} bytes, exceeding maximum {maximum}"
            )));
        }
        let addr = CasAddress::sha256(object);
        if let Ok(Some(cached)) = self.cache.get(addr)
            && cached.len() as u64 == expected_size
        {
            return Ok(cached);
        }
        let presign_url = format!("{}/content/v1/presign/get/{object}", self.base_url);
        let direct_url = format!("{}/content/v1/blobs/{object}", self.base_url);
        let auth = self.auth_header();
        let cf_access = self.cf_access.clone();
        let presign_only = self.presign_only;
        let client = self.client.clone();
        let bytes = self.block_on_http(async move {
            // Try Topology B direct presigned R2 GET first (zero R2 keys on worker).
            let presign_req = attach_control_cf_access(
                client
                    .post(&presign_url)
                    .header(reqwest::header::AUTHORIZATION, &auth),
                &presign_url,
                cf_access.as_ref(),
            );
            let presign_resp = presign_req
                .send()
                .await
                .map_err(|err| KataError::Network(format!("POST {presign_url}: {err}")))?;
            if presign_resp.status().is_success() {
                let grant_bytes = presign_resp.bytes().await.map_err(|err| {
                    KataError::Network(format!("read presign grant {presign_url}: {err}"))
                })?;
                let grant: PresignedTransfer =
                    serde_json::from_slice(&grant_bytes).map_err(|err| {
                        refused(&format!("decode PresignedTransfer for {object}: {err}"))
                    })?;
                if grant.method != TransferMethod::Get {
                    return Err(refused(&format!(
                        "presign GET grant for {object} returned wrong method {:?}",
                        grant.method
                    )));
                }
                // NEVER attach CF-Access or control bearer headers to presigned R2 URLs.
                let mut req = client.get(&grant.url);
                for (k, v) in &grant.required_headers {
                    req = req.header(k, v);
                }
                let r2_resp = req.send().await.map_err(|err| {
                    KataError::Network(format!("R2 presigned GET {object}: {}", err.without_url()))
                })?;
                let status = r2_resp.status();
                if !status.is_success() {
                    let body = r2_resp.text().await.unwrap_or_default();
                    return Err(KataError::Network(format!(
                        "R2 presigned GET {object} returned HTTP {status}: {body}"
                    )));
                }
                return r2_resp.bytes().await.map(|b| b.to_vec()).map_err(|err| {
                    KataError::Network(format!("read R2 blob {object}: {}", err.without_url()))
                });
            }
            if presign_resp.status() != reqwest::StatusCode::NOT_FOUND {
                let status = presign_resp.status();
                let body = presign_resp.text().await.unwrap_or_default();
                return Err(KataError::Network(format!(
                    "POST {presign_url} returned HTTP {status}: {body}"
                )));
            }
            if presign_only {
                return Err(refused(&format!(
                    "presigned_r2_required: control plane returned HTTP 404 for POST \
                         {presign_url}; fallback to /content/v1/blobs/{object} is disabled"
                )));
            }

            // Topology A fallback: direct authenticated HTTP GET from kata-control CAS.
            let direct_req = attach_control_cf_access(
                client
                    .get(&direct_url)
                    .header(reqwest::header::AUTHORIZATION, &auth),
                &direct_url,
                cf_access.as_ref(),
            );
            let resp = direct_req
                .send()
                .await
                .map_err(|err| KataError::Network(format!("GET {direct_url}: {err}")))?;
            let status = resp.status();
            if !status.is_success() {
                let body = resp.text().await.unwrap_or_default();
                return Err(KataError::Network(format!(
                    "GET {direct_url} returned HTTP {status}: {body}"
                )));
            }
            resp.bytes()
                .await
                .map(|b| b.to_vec())
                .map_err(|err| KataError::Network(format!("read blob {object}: {err}")))
        })?;
        if bytes.len() as u64 > maximum {
            return Err(refused(&format!(
                "object {object} returned {} bytes, exceeding maximum {maximum}",
                bytes.len()
            )));
        }
        verify_object_bytes(addr, Some(expected_size), &bytes)
            .map_err(|err| refused(&format!("blob {object} failed verification: {err}")))?;
        let _ = self.cache.put(addr, &bytes);
        Ok(bytes)
    }
}

impl TreeResolver for RemotePlaneBackend {
    fn tree_reference(&self, artifact: ArtifactId) -> KataResult<ArtifactRef> {
        let (claim, privacy) = self.artifact_claim(artifact)?.ok_or_else(|| {
            refused(&format!(
                "artifact_unknown_to_this_worker: remote content plane holds no artifacts row \
                 for {}, which the capsule maps",
                artifact.0
            ))
        })?;
        let reference = ArtifactRef::new(claim.object, claim.size_bytes, privacy);
        if reference.id() != artifact {
            return Err(refused(&format!(
                "artifact_identity_mismatch: the capsule maps artifact {wanted}, and the remote \
                 index row pointing at object {object} recomputes to {found}",
                wanted = artifact.0,
                object = claim.object,
                found = reference.id().0,
            )));
        }
        Ok(reference)
    }

    fn tree_manifest(&self, artifact: ArtifactId) -> KataResult<TreeManifest> {
        let reference = self.tree_reference(artifact)?;
        let bytes = self.read_verified(
            reference.object_id(),
            reference.size_bytes(),
            TreeManifest::MAXIMUM_ENCODED_BYTES,
        )?;
        serde_json::from_slice::<TreeManifest>(&bytes).map_err(|error| {
            refused(&format!(
                "artifact_manifest_unreadable: artifact {}'s object {} does not decode as a tree \
                 manifest: {error}",
                artifact.0,
                reference.object_id()
            ))
        })
    }
}

impl BlobSink for RemotePlaneBackend {
    fn publish(&self, bytes: &[u8]) -> KataResult<DurableObject> {
        let digest: [u8; 32] = Sha256::digest(bytes).into();
        let oid = ObjectId::new(digest);
        let addr = CasAddress::sha256(oid);
        let presign_put_url = format!("{}/content/v1/presign/put/{oid}", self.base_url);
        let presign_commit_url = format!("{}/content/v1/presign/commit/{oid}", self.base_url);
        let direct_url = format!("{}/content/v1/blobs/{oid}", self.base_url);
        let auth = self.auth_header();
        let cf_access = self.cf_access.clone();
        let presign_only = self.presign_only;
        let payload = bytes.to_vec();
        let size_bytes = payload.len() as u64;
        let client = self.client.clone();
        let receipt: ContentReceipt = self.block_on_http(async move {
            // Try Topology B direct presigned R2 PUT first (exact SHA-256 + length enforced by R2).
            let size_body =
                serde_json::to_vec(&PresignSizeRequest { size_bytes }).unwrap_or_default();
            let presign_req = attach_control_cf_access(
                client
                    .post(&presign_put_url)
                    .header(reqwest::header::AUTHORIZATION, &auth)
                    .header(reqwest::header::CONTENT_TYPE, "application/json")
                    .body(size_body.clone()),
                &presign_put_url,
                cf_access.as_ref(),
            );
            let presign_resp = presign_req
                .send()
                .await
                .map_err(|err| KataError::Network(format!("POST {presign_put_url}: {err}")))?;
            if presign_resp.status() == reqwest::StatusCode::ALREADY_REPORTED {
                let body = presign_resp.bytes().await.map_err(|err| {
                    KataError::Network(format!(
                        "read deduplicated receipt from {presign_put_url}: {err}"
                    ))
                })?;
                return serde_json::from_slice::<ContentReceipt>(&body).map_err(|err| {
                    refused(&format!(
                        "decode deduplicated ContentReceipt for {oid}: {err}"
                    ))
                });
            }
            if presign_resp.status().is_success() {
                let grant_bytes = presign_resp.bytes().await.map_err(|err| {
                    KataError::Network(format!("read presign PUT grant {presign_put_url}: {err}"))
                })?;
                let grant: PresignedTransfer =
                    serde_json::from_slice(&grant_bytes).map_err(|err| {
                        refused(&format!("decode PresignedTransfer for {oid}: {err}"))
                    })?;
                if grant.method != TransferMethod::Put {
                    return Err(refused(&format!(
                        "presign PUT grant for {oid} returned wrong method {:?}",
                        grant.method
                    )));
                }
                // NEVER attach CF-Access or control bearer headers to presigned R2 URLs.
                // Retry boundedly on HTTP 429/503 (e.g. R2 per-key 1-write/sec contention
                // when parallel stages publish the same immutable CAS object concurrently).
                let retry_backoffs_ms: [u64; 4] = [150, 350, 800, 1600];
                let mut attempt = 0usize;
                loop {
                    let mut r2_req = client.put(&grant.url);
                    for (k, v) in &grant.required_headers {
                        r2_req = r2_req.header(k, v);
                    }
                    let r2_resp = r2_req.body(payload.clone()).send().await.map_err(|err| {
                        KataError::Network(format!("R2 presigned PUT {oid}: {}", err.without_url()))
                    })?;
                    let status = r2_resp.status();
                    if status.is_success() {
                        break;
                    }
                    let retryable = status == reqwest::StatusCode::TOO_MANY_REQUESTS
                        || status == reqwest::StatusCode::SERVICE_UNAVAILABLE;
                    if retryable && attempt < retry_backoffs_ms.len() {
                        let wait_ms = retry_backoffs_ms[attempt];
                        attempt += 1;
                        tokio::time::sleep(Duration::from_millis(wait_ms)).await;
                        continue;
                    }
                    let body = r2_resp.text().await.unwrap_or_default();
                    return Err(KataError::Network(format!(
                        "R2 presigned PUT {oid} returned HTTP {status}: {body}"
                    )));
                }
                let mut commit_attempt = 0usize;
                let body = loop {
                    let commit_req = attach_control_cf_access(
                        client
                            .post(&presign_commit_url)
                            .header(reqwest::header::AUTHORIZATION, &auth)
                            .header(reqwest::header::CONTENT_TYPE, "application/json")
                            .body(size_body.clone()),
                        &presign_commit_url,
                        cf_access.as_ref(),
                    );
                    let commit_resp = commit_req.send().await.map_err(|err| {
                        KataError::Network(format!("POST {presign_commit_url}: {err}"))
                    })?;
                    let commit_status = commit_resp.status();
                    if commit_status.is_success() {
                        break commit_resp.bytes().await.map_err(|err| {
                            KataError::Network(format!(
                                "read R2 commit receipt from {presign_commit_url}: {err}"
                            ))
                        })?;
                    }
                    let retryable = commit_status == reqwest::StatusCode::TOO_MANY_REQUESTS
                        || commit_status.is_server_error();
                    if retryable && commit_attempt < retry_backoffs_ms.len() {
                        let wait_ms = retry_backoffs_ms[commit_attempt];
                        commit_attempt += 1;
                        tokio::time::sleep(Duration::from_millis(wait_ms)).await;
                        continue;
                    }
                    let err_body = commit_resp.text().await.unwrap_or_default();
                    return Err(KataError::Network(format!(
                        "POST {presign_commit_url} returned HTTP {commit_status}: {err_body}"
                    )));
                };
                return serde_json::from_slice::<ContentReceipt>(&body)
                    .map_err(|err| refused(&format!("decode ContentReceipt: {err}")));
            }
            if presign_resp.status() != reqwest::StatusCode::NOT_FOUND {
                let status = presign_resp.status();
                let body = presign_resp.text().await.unwrap_or_default();
                return Err(KataError::Network(format!(
                    "POST {presign_put_url} returned HTTP {status}: {body}"
                )));
            }
            if presign_only {
                return Err(refused(&format!(
                    "presigned_r2_required: control plane returned HTTP 404 for POST \
                     {presign_put_url}; fallback to /content/v1/blobs/{oid} is disabled"
                )));
            }

            // Topology A fallback: direct authenticated HTTP PUT to kata-control CAS.
            let direct_req = attach_control_cf_access(
                client
                    .put(&direct_url)
                    .header(reqwest::header::AUTHORIZATION, &auth)
                    .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
                    .body(payload),
                &direct_url,
                cf_access.as_ref(),
            );
            let resp = direct_req
                .send()
                .await
                .map_err(|err| KataError::Network(format!("PUT {direct_url}: {err}")))?;
            let status = resp.status();
            if !status.is_success() {
                let body = resp.text().await.unwrap_or_default();
                return Err(KataError::Network(format!(
                    "PUT {direct_url} returned HTTP {status}: {body}"
                )));
            }
            let body = resp.bytes().await.map_err(|err| {
                KataError::Network(format!("read receipt from {direct_url}: {err}"))
            })?;
            serde_json::from_slice::<ContentReceipt>(&body)
                .map_err(|err| refused(&format!("decode ContentReceipt: {err}")))
        })?;
        if receipt.address() != addr || receipt.size_bytes() != bytes.len() as u64 {
            return Err(refused(&format!(
                "remote content plane receipt mismatch for {oid}: got {} ({} bytes)",
                receipt.address(),
                receipt.size_bytes()
            )));
        }
        let _ = self.cache.put(addr, bytes);
        Ok(DurableObject::from_remote_receipt(
            oid,
            receipt.size_bytes(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, HashMap};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use kata_content_contract::{CONTENT_PROTOCOL_VERSION, HEADER_AMZ_CONTENT_SHA256};
    use kata_crypto::SigningKey;
    use parking_lot::Mutex;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    use super::*;

    fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + body.len());
        out.push(tag);
        if let Ok(short) = u8::try_from(body.len()) {
            if short < 128 {
                out.push(short);
            } else {
                out.push(0x81);
                out.push(short);
            }
        } else {
            let len16 = u16::try_from(body.len()).expect("test DER element <= 65535 bytes");
            out.push(0x82);
            out.extend_from_slice(&len16.to_be_bytes());
        }
        out.extend_from_slice(body);
        out
    }

    fn der_cn_name(cn: &str) -> Vec<u8> {
        let mut attr = Vec::new();
        attr.extend_from_slice(&[0x06, 0x03, 0x55, 0x04, 0x03]); // OID 2.5.4.3 (CN)
        attr.extend_from_slice(&der_tlv(0x0c, cn.as_bytes())); // UTF8String
        let set = der_tlv(0x31, &der_tlv(0x30, &attr));
        der_tlv(0x30, &set)
    }

    fn build_ed25519_cert_der(
        serial: u8,
        issuer_cn: &str,
        subject_cn: &str,
        subject_pubkey: &[u8; 32],
        issuer_sk: &SigningKey,
        is_ca: bool,
    ) -> Vec<u8> {
        let alg_id = der_tlv(0x30, &[0x06, 0x03, 0x2b, 0x65, 0x70]); // Ed25519 (1.3.101.112)
        let version = der_tlv(0xa0, &[0x02, 0x01, 0x02]); // v3
        let serial_der = [0x02, 0x01, serial];
        let issuer = der_cn_name(issuer_cn);
        let subject = der_cn_name(subject_cn);

        let mut validity_inner = Vec::new();
        validity_inner.extend_from_slice(&der_tlv(0x17, b"240101000000Z"));
        validity_inner.extend_from_slice(&der_tlv(0x18, b"20991231235959Z"));
        let validity = der_tlv(0x30, &validity_inner);

        let mut pub_bits = Vec::with_capacity(33);
        pub_bits.push(0x00);
        pub_bits.extend_from_slice(subject_pubkey);
        let mut spki_inner = Vec::new();
        spki_inner.extend_from_slice(&alg_id);
        spki_inner.extend_from_slice(&der_tlv(0x03, &pub_bits));
        let spki = der_tlv(0x30, &spki_inner);

        let mut exts = Vec::new();
        if is_ca {
            // BasicConstraints (2.5.29.19), critical = true, cA = true
            let bc_val = der_tlv(0x30, &[0x01, 0x01, 0xff]);
            let mut bc = vec![0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff];
            bc.extend_from_slice(&der_tlv(0x04, &bc_val));
            exts.extend_from_slice(&der_tlv(0x30, &bc));
        } else {
            // BasicConstraints (2.5.29.19), critical = true, cA = false
            let bc_val = der_tlv(0x30, &[]);
            let mut bc = vec![0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff];
            bc.extend_from_slice(&der_tlv(0x04, &bc_val));
            exts.extend_from_slice(&der_tlv(0x30, &bc));

            // SubjectAltName (2.5.29.17): iPAddress = 127.0.0.1
            let san_seq = der_tlv(0x30, &der_tlv(0x87, &[127, 0, 0, 1]));
            let mut san = vec![0x06, 0x03, 0x55, 0x1d, 0x11];
            san.extend_from_slice(&der_tlv(0x04, &san_seq));
            exts.extend_from_slice(&der_tlv(0x30, &san));
        }
        let ext_tagged = der_tlv(0xa3, &der_tlv(0x30, &exts));

        let mut tbs_inner = Vec::new();
        tbs_inner.extend_from_slice(&version);
        tbs_inner.extend_from_slice(&serial_der);
        tbs_inner.extend_from_slice(&alg_id);
        tbs_inner.extend_from_slice(&issuer);
        tbs_inner.extend_from_slice(&validity);
        tbs_inner.extend_from_slice(&subject);
        tbs_inner.extend_from_slice(&spki);
        tbs_inner.extend_from_slice(&ext_tagged);
        let tbs = der_tlv(0x30, &tbs_inner);

        let sig = issuer_sk.sign(&tbs).to_bytes();
        let mut sig_bits = Vec::with_capacity(65);
        sig_bits.push(0x00);
        sig_bits.extend_from_slice(&sig);

        let mut cert_inner = Vec::new();
        cert_inner.extend_from_slice(&tbs);
        cert_inner.extend_from_slice(&alg_id);
        cert_inner.extend_from_slice(&der_tlv(0x03, &sig_bits));
        der_tlv(0x30, &cert_inner)
    }

    fn build_ed25519_pkcs8_der(seed: &[u8; 32]) -> Vec<u8> {
        let alg_id = der_tlv(0x30, &[0x06, 0x03, 0x2b, 0x65, 0x70]);
        let inner_key = der_tlv(0x04, seed);
        let key_octet = der_tlv(0x04, &inner_key);
        let mut inner = Vec::new();
        inner.extend_from_slice(&[0x02, 0x01, 0x00]);
        inner.extend_from_slice(&alg_id);
        inner.extend_from_slice(&key_octet);
        der_tlv(0x30, &inner)
    }

    struct EphemeralTlsMaterial {
        ca_cert_der: Vec<u8>,
        acceptor: TlsAcceptor,
    }

    fn make_ephemeral_loopback_tls() -> EphemeralTlsMaterial {
        ensure_rustls_provider();
        let ca_seed = [0x11u8; 32];
        let leaf_seed = [0x22u8; 32];
        let ca_sk = SigningKey::from_seed(ca_seed);
        let leaf_sk = SigningKey::from_seed(leaf_seed);
        let ca_pub = ca_sk.verifying_key().to_bytes();
        let leaf_pub = leaf_sk.verifying_key().to_bytes();

        let ca_cert_der =
            build_ed25519_cert_der(1, "kata-test-ca", "kata-test-ca", &ca_pub, &ca_sk, true);
        let leaf_cert_der =
            build_ed25519_cert_der(2, "kata-test-ca", "127.0.0.1", &leaf_pub, &ca_sk, false);
        let leaf_key_der = build_ed25519_pkcs8_der(&leaf_seed);

        let cfg = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![
                    CertificateDer::from(leaf_cert_der),
                    CertificateDer::from(ca_cert_der.clone()),
                ],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key_der)),
            )
            .expect("build test TLS ServerConfig");
        EphemeralTlsMaterial {
            ca_cert_der,
            acceptor: TlsAcceptor::from(Arc::new(cfg)),
        }
    }

    #[derive(Clone, Debug)]
    struct RecordedHttpRequest {
        method: String,
        path: String,
        headers: BTreeMap<String, String>,
        body: Vec<u8>,
    }

    struct RawHttpResponse {
        status: u16,
        content_type: &'static str,
        body: Vec<u8>,
    }

    async fn read_one_http1_request<S: tokio::io::AsyncRead + Unpin>(
        stream: &mut S,
    ) -> Option<RecordedHttpRequest> {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        let header_end = loop {
            let n = stream.read(&mut tmp).await.ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
        };
        let head_str = String::from_utf8_lossy(&buf[..header_end]);
        let mut lines = head_str.split("\r\n");
        let req_line = lines.next()?;
        let mut parts = req_line.split_whitespace();
        let method = parts.next()?.to_owned();
        let raw_target = parts.next()?;
        let path = raw_target
            .split_once('?')
            .map_or(raw_target, |(p, _)| p)
            .to_owned();
        let mut headers = BTreeMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
            }
        }
        let content_len = headers
            .get("content-length")
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(0);
        let mut body = buf[(header_end + 4)..].to_vec();
        while body.len() < content_len {
            let n = stream.read(&mut tmp).await.ok()?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&tmp[..n]);
        }
        body.truncate(content_len);
        Some(RecordedHttpRequest {
            method,
            path,
            headers,
            body,
        })
    }

    async fn write_one_http1_response<S: tokio::io::AsyncWrite + Unpin>(
        stream: &mut S,
        resp: RawHttpResponse,
    ) {
        let reason = match resp.status {
            200 => "OK",
            400 => "Bad Request",
            403 => "Forbidden",
            404 => "Not Found",
            _ => "Error",
        };
        let head = format!(
            "HTTP/1.1 {} {reason}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            resp.status,
            resp.content_type,
            resp.body.len()
        );
        let _ = stream.write_all(head.as_bytes()).await;
        let _ = stream.write_all(&resp.body).await;
        let _ = stream.flush().await;
    }

    async fn spawn_http1_server<F>(
        tls: Option<TlsAcceptor>,
        handler: F,
    ) -> (String, tokio::task::JoinHandle<()>)
    where
        F: Fn(RecordedHttpRequest) -> RawHttpResponse + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let scheme = if tls.is_some() { "https" } else { "http" };
        let handler = Arc::new(handler);
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut tcp, _)) = listener.accept().await else {
                    break;
                };
                let handler = Arc::clone(&handler);
                let tls = tls.clone();
                tokio::spawn(async move {
                    if let Some(acceptor) = tls {
                        let Ok(mut stream) = acceptor.accept(tcp).await else {
                            return;
                        };
                        if let Some(req) = read_one_http1_request(&mut stream).await {
                            let resp = handler(req);
                            write_one_http1_response(&mut stream, resp).await;
                        }
                    } else if let Some(req) = read_one_http1_request(&mut tcp).await {
                        let resp = handler(req);
                        write_one_http1_response(&mut tcp, resp).await;
                    }
                });
            }
        });
        (format!("{scheme}://{addr}"), task)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn remote_planes_cf_access_only_on_https_control_endpoints_never_r2_or_http() {
        let tls = make_ephemeral_loopback_tls();
        let ca_cert = reqwest::Certificate::from_der(&tls.ca_cert_der).expect("parse test CA DER");
        let tls_client = reqwest::Client::builder()
            .add_root_certificate(ca_cert)
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .build()
            .expect("build TLS reqwest client");

        // 1. Mock HTTPS R2 server recording every incoming header.
        let r2_blobs: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::new(Mutex::new(HashMap::new()));
        let r2_requests: Arc<Mutex<Vec<RecordedHttpRequest>>> = Arc::new(Mutex::new(Vec::new()));
        let r2_blobs_srv = Arc::clone(&r2_blobs);
        let r2_reqs_srv = Arc::clone(&r2_requests);
        let (r2_https_base, r2_task) = spawn_http1_server(Some(tls.acceptor.clone()), move |req| {
            r2_reqs_srv.lock().push(req.clone());
            let oid = req.path.trim_start_matches("/r2/").to_owned();
            match req.method.as_str() {
                "PUT" => {
                    r2_blobs_srv.lock().insert(oid, req.body);
                    RawHttpResponse {
                        status: 200,
                        content_type: "text/plain",
                        body: Vec::new(),
                    }
                }
                "GET" => match r2_blobs_srv.lock().get(&oid).cloned() {
                    Some(body) => RawHttpResponse {
                        status: 200,
                        content_type: "application/octet-stream",
                        body,
                    },
                    None => RawHttpResponse {
                        status: 404,
                        content_type: "text/plain",
                        body: b"not found".to_vec(),
                    },
                },
                _ => RawHttpResponse {
                    status: 400,
                    content_type: "text/plain",
                    body: Vec::new(),
                },
            }
        })
        .await;

        // 2. Mock HTTPS control-plane presign + index server recording every incoming header.
        let ctrl_requests: Arc<Mutex<Vec<RecordedHttpRequest>>> = Arc::new(Mutex::new(Vec::new()));
        let ctrl_reqs_srv = Arc::clone(&ctrl_requests);
        let r2_base_for_ctrl = r2_https_base.clone();
        let (ctrl_https_base, ctrl_task) =
            spawn_http1_server(Some(tls.acceptor.clone()), move |req| {
                ctrl_reqs_srv.lock().push(req.clone());
                if let Some(oid_hex) = req.path.strip_prefix("/content/v1/presign/put/") {
                    let size_req: PresignSizeRequest = serde_json::from_slice(&req.body).unwrap();
                    let oid = parse_object_id_hex(oid_hex, "oid").unwrap();
                    let mut required_headers = BTreeMap::new();
                    required_headers
                        .insert("content-length".to_owned(), size_req.size_bytes.to_string());
                    required_headers.insert(HEADER_AMZ_CONTENT_SHA256.to_owned(), oid.to_string());
                    required_headers.insert("x-r2-signed".to_owned(), "put-1".to_owned());
                    let transfer = PresignedTransfer {
                        protocol_version: CONTENT_PROTOCOL_VERSION,
                        method: TransferMethod::Put,
                        url: format!("{r2_base_for_ctrl}/r2/{oid_hex}?X-Amz-Signature=put"),
                        required_headers,
                        expected_address: CasAddress::sha256(oid),
                        expected_size_bytes: size_req.size_bytes,
                        expires_at_unix: 1_900_000_000,
                    };
                    return RawHttpResponse {
                        status: 200,
                        content_type: "application/json",
                        body: serde_json::to_vec(&transfer).unwrap(),
                    };
                }
                if let Some(oid_hex) = req.path.strip_prefix("/content/v1/presign/commit/") {
                    let size_req: PresignSizeRequest = serde_json::from_slice(&req.body).unwrap();
                    let oid = parse_object_id_hex(oid_hex, "oid").unwrap();
                    let receipt = ContentReceipt::mint_verified(
                        CasAddress::sha256(oid),
                        size_req.size_bytes,
                        "cloudflare-r2",
                    );
                    return RawHttpResponse {
                        status: 200,
                        content_type: "application/json",
                        body: serde_json::to_vec(&receipt).unwrap(),
                    };
                }
                if let Some(oid_hex) = req.path.strip_prefix("/content/v1/presign/get/") {
                    let oid = parse_object_id_hex(oid_hex, "oid").unwrap();
                    let mut required_headers = BTreeMap::new();
                    required_headers.insert("x-r2-signed".to_owned(), "get-1".to_owned());
                    let transfer = PresignedTransfer {
                        protocol_version: CONTENT_PROTOCOL_VERSION,
                        method: TransferMethod::Get,
                        url: format!("{r2_base_for_ctrl}/r2/{oid_hex}?X-Amz-Signature=get"),
                        required_headers,
                        expected_address: CasAddress::sha256(oid),
                        expected_size_bytes: 0,
                        expires_at_unix: 1_900_000_000,
                    };
                    return RawHttpResponse {
                        status: 200,
                        content_type: "application/json",
                        body: serde_json::to_vec(&transfer).unwrap(),
                    };
                }
                if req.path.starts_with("/content/v1/index/") {
                    return RawHttpResponse {
                        status: 404,
                        content_type: "text/plain",
                        body: b"not found".to_vec(),
                    };
                }
                RawHttpResponse {
                    status: 404,
                    content_type: "text/plain",
                    body: b"unknown".to_vec(),
                }
            })
            .await;

        let cf_auth = CfAccessAuth::new("cf-plane-id", "cf-plane-secret").unwrap();
        let payload = b"cf-access-isolation-proof-payload".to_vec();
        let expected_oid = ObjectId::new(Sha256::digest(&payload).into());

        // Publish over HTTPS control plane -> presigned HTTPS R2 PUT -> HTTPS commit.
        let tmp1 = tempfile::tempdir().unwrap();
        let backend_put = RemotePlaneBackend::open(&ctrl_https_base, "bearer-tok", tmp1.path())
            .expect("open backend_put")
            .with_cf_access(Some(cf_auth.clone()))
            .with_presign_only(true)
            .with_http_client(tls_client.clone());
        let durable = backend_put.publish(&payload).expect("presigned publish ok");
        assert_eq!(durable.object_id(), expected_oid);

        // Read back through a fresh cache dir so it hits HTTPS presign/get + HTTPS R2 GET.
        let tmp2 = tempfile::tempdir().unwrap();
        let backend_get = RemotePlaneBackend::open(&ctrl_https_base, "bearer-tok", tmp2.path())
            .expect("open backend_get")
            .with_cf_access(Some(cf_auth.clone()))
            .with_presign_only(true)
            .with_http_client(tls_client);
        let fetched = backend_get
            .read_verified(expected_oid, payload.len() as u64, 1024 * 1024)
            .expect("presigned read_verified ok");
        assert_eq!(fetched, payload);

        // Also hit HTTPS index endpoint to confirm CF-Access is attached there too.
        assert!(
            backend_get
                .environment_claim(EnvironmentId(FixedBytes([0xaa; 32])))
                .expect("index 404 -> Ok(None)")
                .is_none()
        );

        // Assert EVERY HTTPS control-plane request received BOTH CF-Access headers!
        let ctrl_seen = ctrl_requests.lock().clone();
        assert_eq!(
            ctrl_seen.len(),
            4,
            "expected presign/put, presign/commit, presign/get, index/environments; got {ctrl_seen:?}"
        );
        for req in &ctrl_seen {
            assert_eq!(
                req.headers
                    .get(HEADER_CF_ACCESS_CLIENT_ID)
                    .map(String::as_str),
                Some("cf-plane-id"),
                "HTTPS control request {} missing CF-Access-Client-Id",
                req.path
            );
            assert_eq!(
                req.headers
                    .get(HEADER_CF_ACCESS_CLIENT_SECRET)
                    .map(String::as_str),
                Some("cf-plane-secret"),
                "HTTPS control request {} missing CF-Access-Client-Secret",
                req.path
            );
        }

        // Assert ZERO presigned R2 requests received CF-Access or Authorization headers!
        let r2_seen = r2_requests.lock().clone();
        assert_eq!(
            r2_seen.len(),
            2,
            "expected R2 PUT + R2 GET; got {r2_seen:?}"
        );
        for req in &r2_seen {
            assert!(
                !req.headers.contains_key(HEADER_CF_ACCESS_CLIENT_ID),
                "presigned R2 request {} MUST NOT carry CF-Access-Client-Id",
                req.path
            );
            assert!(
                !req.headers.contains_key(HEADER_CF_ACCESS_CLIENT_SECRET),
                "presigned R2 request {} MUST NOT carry CF-Access-Client-Secret",
                req.path
            );
            assert!(
                !req.headers.contains_key("authorization"),
                "presigned R2 request {} MUST NOT carry control Authorization bearer",
                req.path
            );
        }

        // 3. Plaintext `http://` control plane MUST NEVER receive CF-Access headers!
        let http_seen: Arc<Mutex<Vec<RecordedHttpRequest>>> = Arc::new(Mutex::new(Vec::new()));
        let http_seen_srv = Arc::clone(&http_seen);
        let (plain_http_base, plain_task) = spawn_http1_server(None, move |req| {
            http_seen_srv.lock().push(req);
            RawHttpResponse {
                status: 404,
                content_type: "text/plain",
                body: b"not found".to_vec(),
            }
        })
        .await;
        let tmp3 = tempfile::tempdir().unwrap();
        let backend_http = RemotePlaneBackend::open(&plain_http_base, "bearer-tok", tmp3.path())
            .expect("open plain http backend")
            .with_cf_access(Some(cf_auth));
        assert!(
            backend_http
                .environment_claim(EnvironmentId(FixedBytes([0xbb; 32])))
                .expect("plain http index 404 -> Ok(None)")
                .is_none()
        );
        let plain_reqs = http_seen.lock().clone();
        assert_eq!(plain_reqs.len(), 1);
        assert!(
            !plain_reqs[0]
                .headers
                .contains_key(HEADER_CF_ACCESS_CLIENT_ID),
            "plaintext http:// MUST NEVER receive CF-Access-Client-Id"
        );
        assert!(
            !plain_reqs[0]
                .headers
                .contains_key(HEADER_CF_ACCESS_CLIENT_SECRET),
            "plaintext http:// MUST NEVER receive CF-Access-Client-Secret"
        );

        ctrl_task.abort();
        r2_task.abort();
        plain_task.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn remote_planes_presign_only_refuses_blob_fallback_fail_closed() {
        let blobs: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::new(Mutex::new(HashMap::new()));
        let blob_fallback_hits = Arc::new(AtomicUsize::new(0));
        let blobs_srv = Arc::clone(&blobs);
        let hits_srv = Arc::clone(&blob_fallback_hits);

        // Mock control plane that returns 404 for /content/v1/presign/* and serves /content/v1/blobs/*.
        let (base_url, srv_task) = spawn_http1_server(None, move |req| {
            if req.path.starts_with("/content/v1/presign/") {
                return RawHttpResponse {
                    status: 404,
                    content_type: "text/plain",
                    body: b"presign disabled".to_vec(),
                };
            }
            if let Some(oid_hex) = req.path.strip_prefix("/content/v1/blobs/") {
                hits_srv.fetch_add(1, Ordering::SeqCst);
                let oid = parse_object_id_hex(oid_hex, "oid").unwrap();
                match req.method.as_str() {
                    "PUT" => {
                        let size = req.body.len() as u64;
                        blobs_srv.lock().insert(oid_hex.to_owned(), req.body);
                        let receipt = ContentReceipt::mint_verified(
                            CasAddress::sha256(oid),
                            size,
                            "local-cas",
                        );
                        return RawHttpResponse {
                            status: 200,
                            content_type: "application/json",
                            body: serde_json::to_vec(&receipt).unwrap(),
                        };
                    }
                    "GET" => {
                        if let Some(data) = blobs_srv.lock().get(oid_hex).cloned() {
                            return RawHttpResponse {
                                status: 200,
                                content_type: "application/octet-stream",
                                body: data,
                            };
                        }
                    }
                    _ => {}
                }
            }
            RawHttpResponse {
                status: 404,
                content_type: "text/plain",
                body: b"not found".to_vec(),
            }
        })
        .await;

        let payload = b"presign-only-refusal-payload".to_vec();
        let oid = ObjectId::new(Sha256::digest(&payload).into());

        // 1. With presign_only = true, BOTH publish and read_verified MUST fail closed with
        //    `presigned_r2_required` and NEVER hit `/content/v1/blobs/*`.
        let tmp_strict = tempfile::tempdir().unwrap();
        let strict = RemotePlaneBackend::open(&base_url, "tok", tmp_strict.path())
            .expect("open strict backend")
            .with_presign_only(true);
        let put_err = strict
            .publish(&payload)
            .expect_err("presign_only publish must refuse /content/v1/blobs fallback");
        assert!(
            matches!(put_err, KataError::Validation(ref msg) if msg.contains("presigned_r2_required")),
            "expected presigned_r2_required Validation error on publish, got {put_err:?}"
        );
        let get_err = strict
            .read_verified(oid, payload.len() as u64, 1024 * 1024)
            .expect_err("presign_only read_verified must refuse /content/v1/blobs fallback");
        assert!(
            matches!(get_err, KataError::Validation(ref msg) if msg.contains("presigned_r2_required")),
            "expected presigned_r2_required Validation error on read_verified, got {get_err:?}"
        );
        assert_eq!(
            blob_fallback_hits.load(Ordering::SeqCst),
            0,
            "presign_only must never send any request to /content/v1/blobs/*"
        );

        // 2. With default presign_only = false (Topology A), fallback to /content/v1/blobs/* still works.
        let tmp_a = tempfile::tempdir().unwrap();
        let topology_a = RemotePlaneBackend::open(&base_url, "tok", tmp_a.path())
            .expect("open topology A backend");
        let durable = topology_a
            .publish(&payload)
            .expect("Topology A fallback publish ok");
        assert_eq!(durable.object_id(), oid);
        let tmp_a_get = tempfile::tempdir().unwrap();
        let topology_a_get = RemotePlaneBackend::open(&base_url, "tok", tmp_a_get.path())
            .expect("open topology A get backend");
        let bytes = topology_a_get
            .read_verified(oid, payload.len() as u64, 1024 * 1024)
            .expect("Topology A fallback read_verified ok");
        assert_eq!(bytes, payload);
        assert_eq!(blob_fallback_hits.load(Ordering::SeqCst), 2);

        srv_task.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn presigned_r2_publish_honors_208_dedup_and_retries_429_contention() {
        let r2_puts = Arc::new(AtomicUsize::new(0));
        let commit_calls = Arc::new(AtomicUsize::new(0));
        let r2_puts_srv = Arc::clone(&r2_puts);
        let commit_calls_srv = Arc::clone(&commit_calls);

        let dedup_payload = b"empty-tree-already-in-r2".to_vec();
        let dedup_oid = ObjectId::new(Sha256::digest(&dedup_payload).into());
        let retry_payload = b"concurrent-brand-new-blob".to_vec();
        let retry_oid = ObjectId::new(Sha256::digest(&retry_payload).into());

        let (r2_url, r2_task) = spawn_http1_server(None, move |req| {
            let n = r2_puts_srv.fetch_add(1, Ordering::SeqCst) + 1;
            if req.method == "PUT" && n <= 2 {
                return RawHttpResponse {
                    status: 429,
                    content_type: "application/xml",
                    body: b"<Error><Code>ServiceUnavailable</Code><Message>Reduce your concurrent request rate for the same object.</Message></Error>".to_vec(),
                };
            }
            RawHttpResponse {
                status: 200,
                content_type: "text/plain",
                body: Vec::new(),
            }
        })
        .await;

        let r2_url_ctrl = r2_url.clone();
        let (ctrl_url, ctrl_task) = spawn_http1_server(None, move |req| {
            if req.method == "POST" {
                if req.path == format!("/content/v1/presign/put/{dedup_oid}") {
                    let receipt = serde_json::json!({
                        "address": format!("{dedup_oid}.sha256"),
                        "size_bytes": dedup_payload.len() as u64,
                        "backend": "r2-presigned",
                    });
                    return RawHttpResponse {
                        status: 208,
                        content_type: "application/json",
                        body: serde_json::to_vec(&receipt).unwrap(),
                    };
                }
                if req.path == format!("/content/v1/presign/put/{retry_oid}") {
                    let grant = serde_json::json!({
                        "protocol_version": 1,
                        "method": "PUT",
                        "url": format!("{r2_url_ctrl}/cas/{retry_oid}"),
                        "required_headers": {},
                        "expected_address": format!("{retry_oid}.sha256"),
                        "expected_size_bytes": retry_payload.len() as u64,
                        "expires_at_unix": 4_000_000_000u64,
                    });
                    return RawHttpResponse {
                        status: 200,
                        content_type: "application/json",
                        body: serde_json::to_vec(&grant).unwrap(),
                    };
                }
                if req.path == format!("/content/v1/presign/commit/{retry_oid}") {
                    let c = commit_calls_srv.fetch_add(1, Ordering::SeqCst) + 1;
                    if c == 1 {
                        return RawHttpResponse {
                            status: 500,
                            content_type: "text/plain",
                            body: b"error code: 1104".to_vec(),
                        };
                    }
                    let receipt = serde_json::json!({
                        "address": format!("{retry_oid}.sha256"),
                        "size_bytes": retry_payload.len() as u64,
                        "backend": "r2-presigned",
                    });
                    return RawHttpResponse {
                        status: 200,
                        content_type: "application/json",
                        body: serde_json::to_vec(&receipt).unwrap(),
                    };
                }
            }
            RawHttpResponse {
                status: 404,
                content_type: "text/plain",
                body: b"not found".to_vec(),
            }
        })
        .await;

        let tmp = tempfile::tempdir().unwrap();
        let backend = RemotePlaneBackend::open(&ctrl_url, "tok", tmp.path())
            .expect("open remote backend")
            .with_presign_only(true);

        // 1. 208 Already Reported skips R2 PUT and /presign/commit completely!
        let dedup_obj = backend
            .publish(b"empty-tree-already-in-r2")
            .expect("208 Already Reported publish must succeed");
        assert_eq!(dedup_obj.object_id(), dedup_oid);
        assert_eq!(
            r2_puts.load(Ordering::SeqCst),
            0,
            "208 dedup must perform zero R2 PUTs"
        );
        assert_eq!(
            commit_calls.load(Ordering::SeqCst),
            0,
            "208 dedup must perform zero commit calls"
        );

        // 2. Transient HTTP 429 on R2 presigned PUT retries and succeeds on 3rd attempt!
        let retried_obj = backend
            .publish(b"concurrent-brand-new-blob")
            .expect("429 contention on R2 presigned PUT must retry and succeed");
        assert_eq!(retried_obj.object_id(), retry_oid);
        assert_eq!(
            r2_puts.load(Ordering::SeqCst),
            3,
            "expected 2x 429 retries + 1x 200 PUT"
        );
        assert_eq!(
            commit_calls.load(Ordering::SeqCst),
            2,
            "expected 1x 500 retry + 1x 200 commit"
        );

        ctrl_task.abort();
        r2_task.abort();
    }
}
