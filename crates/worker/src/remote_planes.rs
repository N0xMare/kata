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

use kata_content_contract::{ContentReceipt, PresignedTransfer, verify_object_bytes};
use kata_content_plane::local::{
    PresignSizeRequest, RemoteArtifactClaimDto, RemoteEnvironmentClaimDto,
};
use kata_content_plane::node_cache::NodeContentCache;
use kata_core::store::cas::DurableObject;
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
            client,
            cache,
            http_rt: Some(http_rt),
        })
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
        let client = self.client.clone();
        let resp = self.block_on_http(async move {
            let resp = client
                .get(&url)
                .header(reqwest::header::AUTHORIZATION, auth)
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
        let client = self.client.clone();
        let dto = self.block_on_http(async move {
            let resp = client
                .get(&url)
                .header(reqwest::header::AUTHORIZATION, auth)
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
        let client = self.client.clone();
        let bytes =
            self.block_on_http(async move {
                // Try Topology B direct presigned R2 GET first (zero R2 keys on worker).
                let presign_resp = client
                    .post(&presign_url)
                    .header(reqwest::header::AUTHORIZATION, &auth)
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
                    let mut req = client.get(&grant.url);
                    for (k, v) in &grant.required_headers {
                        req = req.header(k, v);
                    }
                    let r2_resp = req.send().await.map_err(|err| {
                        KataError::Network(format!("R2 presigned GET {object}: {err}"))
                    })?;
                    let status = r2_resp.status();
                    if !status.is_success() {
                        let body = r2_resp.text().await.unwrap_or_default();
                        return Err(KataError::Network(format!(
                            "R2 presigned GET {object} returned HTTP {status}: {body}"
                        )));
                    }
                    return r2_resp.bytes().await.map(|b| b.to_vec()).map_err(|err| {
                        KataError::Network(format!("read R2 blob {object}: {err}"))
                    });
                }
                if presign_resp.status() != reqwest::StatusCode::NOT_FOUND {
                    let status = presign_resp.status();
                    let body = presign_resp.text().await.unwrap_or_default();
                    return Err(KataError::Network(format!(
                        "POST {presign_url} returned HTTP {status}: {body}"
                    )));
                }

                // Topology A fallback: direct authenticated HTTP GET from kata-control CAS.
                let resp = client
                    .get(&direct_url)
                    .header(reqwest::header::AUTHORIZATION, &auth)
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
        let payload = bytes.to_vec();
        let size_bytes = payload.len() as u64;
        let client = self.client.clone();
        let receipt: ContentReceipt = self.block_on_http(async move {
            // Try Topology B direct presigned R2 PUT first (exact SHA-256 + length enforced by R2).
            let size_body =
                serde_json::to_vec(&PresignSizeRequest { size_bytes }).unwrap_or_default();
            let presign_resp = client
                .post(&presign_put_url)
                .header(reqwest::header::AUTHORIZATION, &auth)
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(size_body.clone())
                .send()
                .await
                .map_err(|err| KataError::Network(format!("POST {presign_put_url}: {err}")))?;
            if presign_resp.status().is_success() {
                let grant_bytes = presign_resp.bytes().await.map_err(|err| {
                    KataError::Network(format!("read presign PUT grant {presign_put_url}: {err}"))
                })?;
                let grant: PresignedTransfer =
                    serde_json::from_slice(&grant_bytes).map_err(|err| {
                        refused(&format!("decode PresignedTransfer for {oid}: {err}"))
                    })?;
                let mut r2_req = client.put(&grant.url);
                for (k, v) in &grant.required_headers {
                    r2_req = r2_req.header(k, v);
                }
                let r2_resp =
                    r2_req.body(payload).send().await.map_err(|err| {
                        KataError::Network(format!("R2 presigned PUT {oid}: {err}"))
                    })?;
                let status = r2_resp.status();
                if !status.is_success() {
                    let body = r2_resp.text().await.unwrap_or_default();
                    return Err(KataError::Network(format!(
                        "R2 presigned PUT {oid} returned HTTP {status}: {body}"
                    )));
                }
                let commit_resp = client
                    .post(&presign_commit_url)
                    .header(reqwest::header::AUTHORIZATION, &auth)
                    .header(reqwest::header::CONTENT_TYPE, "application/json")
                    .body(size_body)
                    .send()
                    .await
                    .map_err(|err| {
                        KataError::Network(format!("POST {presign_commit_url}: {err}"))
                    })?;
                let commit_status = commit_resp.status();
                if !commit_status.is_success() {
                    let body = commit_resp.text().await.unwrap_or_default();
                    return Err(KataError::Network(format!(
                        "POST {presign_commit_url} returned HTTP {commit_status}: {body}"
                    )));
                }
                let body = commit_resp.bytes().await.map_err(|err| {
                    KataError::Network(format!(
                        "read R2 commit receipt from {presign_commit_url}: {err}"
                    ))
                })?;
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

            // Topology A fallback: direct authenticated HTTP PUT to kata-control CAS.
            let resp = client
                .put(&direct_url)
                .header(reqwest::header::AUTHORIZATION, &auth)
                .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
                .body(payload)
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
