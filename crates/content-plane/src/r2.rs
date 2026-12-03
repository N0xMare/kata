//! Topology B — 100%-Rust Cloudflare R2 Content Plane (ADR 0005 Layer 2).
//!
//! Speaks Cloudflare R2's S3-compatible HTTP API directly using pure-Rust AWS
//! SigV4 presigned URLs ([`crate::r2_sigv4`]) and `reqwest` — zero Workers,
//! zero TypeScript, zero third-party S3 SDK.
//!
//! # Invariants enforced
//!
//! * **Exact SHA-256 & length at storage layer:** every presigned `PUT` signs
//!   `content-length` and `x-amz-content-sha256 = address.hash()`, so R2 rejects
//!   corrupted or mismatched payloads before committing.
//! * **Per-attempt budget before mint:** `authorize_put` reserves quota in
//!   [`AttemptPolicyRegistry`] BEFORE minting a presigned PUT URL.
//! * **Bytes-before-reference:** `put_bytes` and `verify_and_receipt` issue a
//!   signed `HEAD` confirming presence and exact `Content-Length` before
//!   minting a [`ContentReceipt`].
//! * **End-to-end download verification:** `get_bytes` recomputes standard
//!   `SHA-256` client-side on every downloaded object, refusing corruption with
//!   [`ContentError::DigestMismatch`].

use std::sync::Arc;

use async_trait::async_trait;
use chrono::Utc;
use kata_content_contract::{
    AttemptPolicyRegistry, CONTENT_PROTOCOL_VERSION, ContentError, ContentObjectMeta, ContentPlane,
    ContentReceipt, HEADER_AMZ_CONTENT_SHA256, PresignedTransfer, TransferMethod, cas_object_key,
    verify_object_bytes,
};
use kata_types::cache::CasAddress;
use reqwest::header;

use crate::ensure_rustls_provider;
use crate::r2_sigv4::{PresignParams, PutIntegrity, presign_s3_request};

/// Backend identifier recorded in [`ContentReceipt::backend`] for Topology B.
pub const CLOUDFLARE_R2_BACKEND: &str = "cloudflare-r2";

/// Default presigned URL TTL (seconds).
pub const DEFAULT_R2_PRESIGN_TTL_SECS: u64 = 300;

/// Configuration for [`R2ContentPlane`].
#[derive(Clone)]
pub struct R2Config {
    /// S3-compatible R2 endpoint (e.g., `https://<account_id>.r2.cloudflarestorage.com`).
    pub endpoint: String,
    /// R2 bucket name holding `cas/<aa>/<64-hex>.sha256` objects.
    pub bucket: String,
    /// Signing region (Cloudflare R2 uses `"auto"`).
    pub region: String,
    /// R2 S3 API token access key ID.
    pub access_key_id: String,
    /// R2 S3 API token secret access key (redacted in `Debug`).
    pub secret_access_key: String,
    /// Presigned URL lifetime in seconds.
    pub presign_ttl_secs: u64,
}

impl std::fmt::Debug for R2Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("R2Config")
            .field("endpoint", &self.endpoint)
            .field("bucket", &self.bucket)
            .field("region", &self.region)
            .field("access_key_id", &self.access_key_id)
            .field("secret_access_key", &"<redacted>")
            .field("presign_ttl_secs", &self.presign_ttl_secs)
            .finish()
    }
}

/// 100%-Rust Cloudflare R2 Content Plane implementing [`ContentPlane`].
pub struct R2ContentPlane {
    config: R2Config,
    policies: Arc<AttemptPolicyRegistry>,
    client: reqwest::Client,
}

impl std::fmt::Debug for R2ContentPlane {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("R2ContentPlane")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl R2ContentPlane {
    /// Construct an [`R2ContentPlane`] with its configuration and attempt policy registry.
    pub fn new(
        config: R2Config,
        policies: Arc<AttemptPolicyRegistry>,
    ) -> Result<Self, ContentError> {
        ensure_rustls_provider();
        // Validate endpoint up front so misconfiguration fails immediately.
        let _ = crate::r2_sigv4::parse_endpoint(&config.endpoint)?;
        if config.bucket.is_empty() {
            return Err(ContentError::InvalidRequest(
                "R2 bucket must be non-empty".to_owned(),
            ));
        }
        // Use HTTP/1.1 for S3/R2 object transfers: Cloudflare's edge resets
        // large (>50 MiB) HTTP/2 single-shot PUT streams mid-upload under hyper/h2.
        let client = reqwest::Client::builder()
            .http1_only()
            .build()
            .map_err(|err| {
                ContentError::BackendUnavailable(format!("r2 http client init: {err}"))
            })?;
        Ok(Self {
            config,
            policies,
            client,
        })
    }

    /// Access the shared attempt policy registry.
    #[must_use]
    pub fn policies(&self) -> &Arc<AttemptPolicyRegistry> {
        &self.policies
    }

    /// Mint a short-lived SigV4 presigned `GET` URL directly targeting R2 for `address`.
    pub fn presign_direct_get(
        &self,
        address: CasAddress,
    ) -> Result<PresignedTransfer, ContentError> {
        let signed = self.presign_object("GET", address, None)?;
        Ok(PresignedTransfer {
            protocol_version: CONTENT_PROTOCOL_VERSION,
            method: TransferMethod::Get,
            url: signed.url,
            required_headers: signed.required_headers,
            expected_address: address,
            expected_size_bytes: 0,
            expires_at_unix: signed.expires_at_unix,
        })
    }

    /// Mint a short-lived exact-length, exact-SHA-256 SigV4 presigned `PUT` URL
    /// directly targeting R2 for `(address, size_bytes)`.
    pub fn presign_direct_put(
        &self,
        address: CasAddress,
        size_bytes: u64,
    ) -> Result<PresignedTransfer, ContentError> {
        let sha_hex = address.hash().to_string();
        let signed = self.presign_object(
            "PUT",
            address,
            Some(PutIntegrity {
                content_length: size_bytes,
                content_sha256_hex: &sha_hex,
            }),
        )?;
        Ok(PresignedTransfer {
            protocol_version: CONTENT_PROTOCOL_VERSION,
            method: TransferMethod::Put,
            url: signed.url,
            required_headers: signed.required_headers,
            expected_address: address,
            expected_size_bytes: size_bytes,
            expires_at_unix: signed.expires_at_unix,
        })
    }

    /// Upload verified bytes directly into R2 (used by the control plane when
    /// seeding a local CAS object into R2 before issuing a presigned GET).
    pub async fn put_verified_bytes_direct(
        &self,
        address: CasAddress,
        bytes: Vec<u8>,
    ) -> Result<ContentReceipt, ContentError> {
        let size_bytes = bytes.len() as u64;
        verify_object_bytes(address, Some(size_bytes), &bytes)?;
        let grant = self.presign_direct_put(address, size_bytes)?;
        let sha_hex = address.hash().to_string();
        let resp = self
            .client
            .put(&grant.url)
            .header(header::CONTENT_LENGTH, size_bytes)
            .header(HEADER_AMZ_CONTENT_SHA256, sha_hex)
            .body(bytes)
            .send()
            .await
            .map_err(|err| {
                ContentError::BackendUnavailable(format!("R2 direct PUT transport failed: {err}"))
            })?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(ContentError::InvalidRequest(format!(
                "R2 rejected direct PUT with HTTP {status}: {body}"
            )));
        }
        self.verify_and_receipt(address, size_bytes).await
    }

    /// Verify presence via `HEAD`, download bytes from R2, and verify SHA-256 + length.
    pub async fn fetch_verified_bytes_direct(
        &self,
        address: CasAddress,
        expected_size_bytes: u64,
    ) -> Result<(Vec<u8>, ContentReceipt), ContentError> {
        let receipt = self
            .verify_and_receipt(address, expected_size_bytes)
            .await?;
        let grant = self.presign_direct_get(address)?;
        let resp = self.client.get(&grant.url).send().await.map_err(|err| {
            ContentError::BackendUnavailable(format!("R2 direct GET failed: {err}"))
        })?;
        let status = resp.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            return Err(ContentError::NotFound { address });
        }
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(ContentError::BackendUnavailable(format!(
                "R2 direct GET failed with HTTP {status}: {body}"
            )));
        }
        let body = resp.bytes().await.map_err(|err| {
            ContentError::BackendUnavailable(format!("R2 direct GET body read failed: {err}"))
        })?;
        verify_object_bytes(address, Some(expected_size_bytes), body.as_ref())?;
        Ok((body.to_vec(), receipt))
    }

    fn presign_object(
        &self,
        method: &str,
        address: CasAddress,
        put_integrity: Option<PutIntegrity<'_>>,
    ) -> Result<crate::r2_sigv4::PresignedS3Url, ContentError> {
        let key = cas_object_key(&address);
        presign_s3_request(&PresignParams {
            method,
            endpoint: &self.config.endpoint,
            bucket: &self.config.bucket,
            object_key: &key,
            region: &self.config.region,
            access_key_id: &self.config.access_key_id,
            secret_access_key: &self.config.secret_access_key,
            now: Utc::now(),
            expires_secs: self.config.presign_ttl_secs,
            put_integrity,
        })
    }
}

#[async_trait]
impl ContentPlane for R2ContentPlane {
    fn backend_name(&self) -> &'static str {
        CLOUDFLARE_R2_BACKEND
    }

    async fn authorize_put(
        &self,
        attempt_id: &str,
        address: CasAddress,
        size_bytes: u64,
    ) -> Result<PresignedTransfer, ContentError> {
        // Reserve budget BEFORE minting any presigned PUT URL.
        self.policies.reserve_put(attempt_id, address, size_bytes)?;

        let sha_hex = address.hash().to_string();
        let signed = match self.presign_object(
            "PUT",
            address,
            Some(PutIntegrity {
                content_length: size_bytes,
                content_sha256_hex: &sha_hex,
            }),
        ) {
            Ok(signed) => signed,
            Err(err) => {
                self.policies.release_put(attempt_id, address);
                return Err(err);
            }
        };

        Ok(PresignedTransfer {
            protocol_version: CONTENT_PROTOCOL_VERSION,
            method: TransferMethod::Put,
            url: signed.url,
            required_headers: signed.required_headers,
            expected_address: address,
            expected_size_bytes: size_bytes,
            expires_at_unix: signed.expires_at_unix,
        })
    }

    async fn authorize_get(
        &self,
        attempt_id: &str,
        address: CasAddress,
    ) -> Result<PresignedTransfer, ContentError> {
        self.policies.check_read(attempt_id, address)?;
        let signed = self.presign_object("GET", address, None)?;
        Ok(PresignedTransfer {
            protocol_version: CONTENT_PROTOCOL_VERSION,
            method: TransferMethod::Get,
            url: signed.url,
            required_headers: signed.required_headers,
            expected_address: address,
            expected_size_bytes: 0,
            expires_at_unix: signed.expires_at_unix,
        })
    }

    async fn put_bytes(
        &self,
        attempt_id: &str,
        expected_address: CasAddress,
        bytes: Vec<u8>,
    ) -> Result<ContentReceipt, ContentError> {
        let size_bytes = bytes.len() as u64;
        verify_object_bytes(expected_address, Some(size_bytes), &bytes)?;

        // Enforce attempt budget and mint an exact-length, exact-SHA-256 PUT grant.
        let grant = self
            .authorize_put(attempt_id, expected_address, size_bytes)
            .await?;

        let sha_hex = expected_address.hash().to_string();
        let resp = match self
            .client
            .put(&grant.url)
            .header(header::CONTENT_LENGTH, size_bytes)
            .header(HEADER_AMZ_CONTENT_SHA256, sha_hex)
            .body(bytes)
            .send()
            .await
        {
            Ok(resp) => resp,
            Err(err) => {
                self.policies.release_put(attempt_id, expected_address);
                return Err(ContentError::BackendUnavailable(format!(
                    "R2 PUT transport failed: {err:?}"
                )));
            }
        };

        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            self.policies.release_put(attempt_id, expected_address);
            if status.is_client_error() {
                return Err(ContentError::InvalidRequest(format!(
                    "R2 rejected PUT with HTTP {status}: {body}"
                )));
            }
            return Err(ContentError::BackendUnavailable(format!(
                "R2 PUT failed with HTTP {status}: {body}"
            )));
        }

        // Bytes-before-reference: confirm object presence + exact length via HEAD
        // before minting the receipt.
        let receipt = match self.verify_and_receipt(expected_address, size_bytes).await {
            Ok(receipt) => receipt,
            Err(err) => {
                self.policies.release_put(attempt_id, expected_address);
                return Err(err);
            }
        };

        self.policies.allow_read(attempt_id, expected_address);
        Ok(receipt)
    }

    async fn get_bytes(
        &self,
        attempt_id: &str,
        address: CasAddress,
    ) -> Result<Vec<u8>, ContentError> {
        let grant = self.authorize_get(attempt_id, address).await?;
        let resp = self
            .client
            .get(&grant.url)
            .send()
            .await
            .map_err(|err| ContentError::BackendUnavailable(format!("R2 GET failed: {err}")))?;

        let status = resp.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            return Err(ContentError::NotFound { address });
        }
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(ContentError::BackendUnavailable(format!(
                "R2 GET failed with HTTP {status}: {body}"
            )));
        }

        let body = resp.bytes().await.map_err(|err| {
            ContentError::BackendUnavailable(format!("R2 GET body read failed: {err}"))
        })?;
        // Always re-verify standard SHA-256 client-side after download.
        verify_object_bytes(address, None, body.as_ref())?;
        Ok(body.to_vec())
    }

    async fn head(&self, address: CasAddress) -> Result<Option<ContentObjectMeta>, ContentError> {
        let signed = self.presign_object("HEAD", address, None)?;
        let resp =
            self.client.head(&signed.url).send().await.map_err(|err| {
                ContentError::BackendUnavailable(format!("R2 HEAD failed: {err}"))
            })?;

        let status = resp.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !status.is_success() {
            return Err(ContentError::BackendUnavailable(format!(
                "R2 HEAD failed with HTTP {status}"
            )));
        }

        let size_bytes = resp
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
            .ok_or_else(|| {
                ContentError::BackendUnavailable(
                    "R2 HEAD response missing valid Content-Length header".to_owned(),
                )
            })?;
        Ok(Some(ContentObjectMeta {
            address,
            size_bytes,
        }))
    }

    async fn verify_and_receipt(
        &self,
        address: CasAddress,
        expected_size_bytes: u64,
    ) -> Result<ContentReceipt, ContentError> {
        let Some(meta) = self.head(address).await? else {
            return Err(ContentError::NotFound { address });
        };
        if meta.size_bytes != expected_size_bytes {
            return Err(ContentError::SizeMismatch {
                expected: expected_size_bytes,
                actual: meta.size_bytes,
            });
        }
        Ok(ContentReceipt::mint_verified(
            address,
            meta.size_bytes,
            CLOUDFLARE_R2_BACKEND,
        ))
    }
}
