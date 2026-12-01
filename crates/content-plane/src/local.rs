//! Topology A — All-Linux Native Content Plane over [`CasStore`] and
//! authenticated HTTP.
//!
//! * [`LocalCasContentPlane`] wraps an `Arc<CasStore>` and an
//!   `Arc<AttemptPolicyRegistry>`, enforcing per-attempt budgets before writing
//!   any byte to disk and enforcing attempt read-sets + verified SHA-256 reads.
//! * [`local_content_router`] exposes the authenticated HTTP Content Protocol
//!   (`PUT / GET / HEAD /content/v1/objects/{address}`) backed by
//!   `LocalCasContentPlane`.
//! * [`HttpLocalContentPlane`] is the remote node/worker client speaking that
//!   authenticated HTTP protocol and implementing [`ContentPlane`].

use std::collections::BTreeMap;
use std::str::FromStr;
use std::sync::Arc;

use async_trait::async_trait;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, put};
use kata_content_contract::{
    AttemptPolicyRegistry, CONTENT_PROTOCOL_VERSION, ContentError, ContentObjectMeta, ContentPlane,
    ContentReceipt, HEADER_CONTENT_SHA256, PresignedTransfer, TransferMethod, verify_object_bytes,
};
use kata_core::operational::OperationalDb;
use kata_core::store::CasStore;
use kata_types::cache::CasAddress;
use kata_types::execution_contract::ArtifactPrivacy;
use kata_types::primitives::ObjectId;
use serde::{Deserialize, Serialize};

use crate::{ensure_rustls_provider, unix_now_secs};

/// Backend identifier recorded in [`ContentReceipt::backend`] for Topology A.
pub const LOCAL_CAS_BACKEND: &str = "local-cas";

/// Request header identifying the live attempt on Topology A HTTP transfers.
pub const HEADER_ATTEMPT_ID: &str = "x-kata-attempt-id";

/// Default upper bound on a single verified CAS read (256 MiB).
pub const DEFAULT_MAX_OBJECT_BYTES: u64 = 256 * 1024 * 1024;

/// Default TTL (seconds) stamped into Topology A transfer grants.
pub const DEFAULT_GRANT_TTL_SECS: u64 = 300;

/// Configuration for issuing Topology A HTTP transfer grants.
#[derive(Clone)]
pub struct LocalEndpointConfig {
    /// Base URL of the native Content Plane server (e.g., `http://127.0.0.1:8450`).
    pub base_url: String,
    /// Bearer token authenticating node-to-control-plane content requests.
    pub bearer_token: String,
    /// Validity window for issued [`PresignedTransfer`] grants.
    pub grant_ttl_secs: u64,
}

impl std::fmt::Debug for LocalEndpointConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalEndpointConfig")
            .field("base_url", &self.base_url)
            .field("bearer_token", &"<redacted>")
            .field("grant_ttl_secs", &self.grant_ttl_secs)
            .finish()
    }
}

/// Topology A Content Plane backed directly by [`CasStore`].
pub struct LocalCasContentPlane {
    cas: Arc<CasStore>,
    policies: Arc<AttemptPolicyRegistry>,
    endpoint: Option<LocalEndpointConfig>,
    max_object_bytes: u64,
}

impl std::fmt::Debug for LocalCasContentPlane {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalCasContentPlane")
            .field("cas", &self.cas)
            .field("endpoint", &self.endpoint)
            .field("max_object_bytes", &self.max_object_bytes)
            .finish_non_exhaustive()
    }
}

impl LocalCasContentPlane {
    /// Wrap an existing [`CasStore`] and [`AttemptPolicyRegistry`].
    #[must_use]
    pub fn new(cas: Arc<CasStore>, policies: Arc<AttemptPolicyRegistry>) -> Self {
        Self {
            cas,
            policies,
            endpoint: None,
            max_object_bytes: DEFAULT_MAX_OBJECT_BYTES,
        }
    }

    /// Attach HTTP endpoint metadata so `authorize_put` and `authorize_get`
    /// mint concrete authenticated HTTP URLs for remote nodes.
    #[must_use]
    pub fn with_endpoint(mut self, endpoint: LocalEndpointConfig) -> Self {
        self.endpoint = Some(endpoint);
        self
    }

    /// Override the maximum single-object byte ceiling on verified reads.
    #[must_use]
    pub const fn with_max_object_bytes(mut self, max_object_bytes: u64) -> Self {
        self.max_object_bytes = max_object_bytes;
        self
    }

    /// Shared handle to the attempt policy registry.
    #[must_use]
    pub fn policies(&self) -> &Arc<AttemptPolicyRegistry> {
        &self.policies
    }

    /// Shared handle to the underlying [`CasStore`].
    #[must_use]
    pub fn cas(&self) -> &Arc<CasStore> {
        &self.cas
    }

    fn object_url(&self, address: CasAddress) -> Result<(String, &str, u64), ContentError> {
        let endpoint = self.endpoint.as_ref().ok_or_else(|| {
            ContentError::InvalidRequest(
                "local content plane has no HTTP endpoint configured for transfer grants"
                    .to_owned(),
            )
        })?;
        let base = endpoint.base_url.trim_end_matches('/');
        let url = format!("{base}/content/v1/objects/{address}");
        Ok((url, endpoint.bearer_token.as_str(), endpoint.grant_ttl_secs))
    }

    /// Put bytes after an attempt's budget has ALREADY been reserved (used by
    /// the HTTP PUT handler when a node executes a previously granted transfer).
    fn put_verified_inner(
        &self,
        attempt_id: &str,
        expected_address: CasAddress,
        bytes: &[u8],
    ) -> Result<ContentReceipt, ContentError> {
        let size_bytes = bytes.len() as u64;
        verify_object_bytes(expected_address, Some(size_bytes), bytes)?;
        self.policies
            .reserve_put(attempt_id, expected_address, size_bytes)?;

        let durable = match self.cas.put_durable(bytes) {
            Ok(durable) => durable,
            Err(err) => {
                self.policies.release_put(attempt_id, expected_address);
                return Err(ContentError::BackendUnavailable(err.to_string()));
            }
        };

        let stored_address = CasAddress::sha256(durable.object_id());
        if stored_address != expected_address {
            self.policies.release_put(attempt_id, expected_address);
            return Err(ContentError::DigestMismatch {
                expected: expected_address,
                actual: stored_address,
            });
        }
        if durable.size() != size_bytes {
            self.policies.release_put(attempt_id, expected_address);
            return Err(ContentError::SizeMismatch {
                expected: size_bytes,
                actual: durable.size(),
            });
        }

        self.policies.allow_read(attempt_id, stored_address);
        Ok(ContentReceipt::mint_verified(
            stored_address,
            durable.size(),
            LOCAL_CAS_BACKEND,
        ))
    }
}

#[async_trait]
impl ContentPlane for LocalCasContentPlane {
    fn backend_name(&self) -> &'static str {
        LOCAL_CAS_BACKEND
    }

    async fn authorize_put(
        &self,
        attempt_id: &str,
        address: CasAddress,
        size_bytes: u64,
    ) -> Result<PresignedTransfer, ContentError> {
        // Reserve budget BEFORE minting any transfer grant.
        self.policies.reserve_put(attempt_id, address, size_bytes)?;
        let (url, token, ttl) = match self.object_url(address) {
            Ok(parts) => parts,
            Err(err) => {
                self.policies.release_put(attempt_id, address);
                return Err(err);
            }
        };
        let mut required_headers = BTreeMap::new();
        required_headers.insert("authorization".to_owned(), format!("Bearer {token}"));
        required_headers.insert("content-length".to_owned(), size_bytes.to_string());
        required_headers.insert(HEADER_CONTENT_SHA256.to_owned(), address.hash().to_string());
        required_headers.insert(HEADER_ATTEMPT_ID.to_owned(), attempt_id.to_owned());

        Ok(PresignedTransfer {
            protocol_version: CONTENT_PROTOCOL_VERSION,
            method: TransferMethod::Put,
            url,
            required_headers,
            expected_address: address,
            expected_size_bytes: size_bytes,
            expires_at_unix: unix_now_secs().saturating_add(ttl),
        })
    }

    async fn authorize_get(
        &self,
        attempt_id: &str,
        address: CasAddress,
    ) -> Result<PresignedTransfer, ContentError> {
        self.policies.check_read(attempt_id, address)?;
        let (url, token, ttl) = self.object_url(address)?;
        let expected_size_bytes = self
            .cas
            .recorded_size(&address.hash())
            .map_err(|err| ContentError::BackendUnavailable(err.to_string()))?
            .unwrap_or(0);

        let mut required_headers = BTreeMap::new();
        required_headers.insert("authorization".to_owned(), format!("Bearer {token}"));
        required_headers.insert(HEADER_ATTEMPT_ID.to_owned(), attempt_id.to_owned());

        Ok(PresignedTransfer {
            protocol_version: CONTENT_PROTOCOL_VERSION,
            method: TransferMethod::Get,
            url,
            required_headers,
            expected_address: address,
            expected_size_bytes,
            expires_at_unix: unix_now_secs().saturating_add(ttl),
        })
    }

    async fn put_bytes(
        &self,
        attempt_id: &str,
        expected_address: CasAddress,
        bytes: Vec<u8>,
    ) -> Result<ContentReceipt, ContentError> {
        self.put_verified_inner(attempt_id, expected_address, &bytes)
    }

    async fn get_bytes(
        &self,
        attempt_id: &str,
        address: CasAddress,
    ) -> Result<Vec<u8>, ContentError> {
        self.policies.check_read(attempt_id, address)?;
        let oid = address.hash();
        let resolves = self
            .cas
            .resolves(&oid)
            .map_err(|err| ContentError::BackendUnavailable(err.to_string()))?;
        if !resolves {
            return Err(ContentError::NotFound { address });
        }
        let bytes = self
            .cas
            .get_verified_bounded(&oid, self.max_object_bytes)
            .map_err(|err| ContentError::BackendUnavailable(err.to_string()))?;
        verify_object_bytes(address, None, &bytes)?;
        Ok(bytes)
    }

    async fn head(&self, address: CasAddress) -> Result<Option<ContentObjectMeta>, ContentError> {
        let oid = address.hash();
        let resolves = self
            .cas
            .resolves(&oid)
            .map_err(|err| ContentError::BackendUnavailable(err.to_string()))?;
        if !resolves {
            return Ok(None);
        }
        let size_bytes = self
            .cas
            .recorded_size(&oid)
            .map_err(|err| ContentError::BackendUnavailable(err.to_string()))?
            .ok_or(ContentError::NotFound { address })?;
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
            LOCAL_CAS_BACKEND,
        ))
    }
}

/// Shared axum state for the Content Protocol server (Topology A local CAS,
/// optionally paired with a Topology B Cloudflare R2 presign broker).
pub struct LocalContentServerState {
    plane: Arc<LocalCasContentPlane>,
    bearer_token: String,
    operational: Option<Arc<OperationalDb>>,
    r2: Option<Arc<crate::r2::R2ContentPlane>>,
}

impl std::fmt::Debug for LocalContentServerState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalContentServerState")
            .field("plane", &self.plane)
            .field("bearer_token", &"<redacted>")
            .field("has_operational", &self.operational.is_some())
            .field("has_r2", &self.r2.is_some())
            .finish()
    }
}

impl LocalContentServerState {
    /// Construct server state wrapping `plane` and enforcing `bearer_token`.
    #[must_use]
    pub fn new(plane: Arc<LocalCasContentPlane>, bearer_token: impl Into<String>) -> Self {
        Self {
            plane,
            bearer_token: bearer_token.into(),
            operational: None,
            r2: None,
        }
    }

    /// Attach the control plane's `OperationalDb` so remote nodes with zero
    /// shared filesystem can query read-only environment and artifact index
    /// hints (which every node cryptographically re-verifies against its
    /// capsule's `EnvironmentId` and `ArtifactId` hashes).
    #[must_use]
    pub fn with_operational(mut self, operational: Arc<OperationalDb>) -> Self {
        self.operational = Some(operational);
        self
    }

    /// Attach a Topology B [`crate::r2::R2ContentPlane`] so remote workers receive
    /// short-lived SigV4 presigned URLs directly to Cloudflare R2 (zero R2
    /// credentials on workers; zero blob transit through `kata-control`).
    #[must_use]
    pub fn with_r2(mut self, r2: Arc<crate::r2::R2ContentPlane>) -> Self {
        self.r2 = Some(r2);
        self
    }

    /// Access the wrapped [`LocalCasContentPlane`].
    #[must_use]
    pub fn plane(&self) -> &Arc<LocalCasContentPlane> {
        &self.plane
    }
}

/// Wire DTO returned by `GET /content/v1/index/environments/{env_id_hex}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteEnvironmentClaimDto {
    /// Hex-encoded 32-byte CAS SHA-256 object ID of the manifest.
    pub object_id_hex: String,
    /// Recorded byte length of the manifest in CAS.
    pub size_bytes: u64,
    /// Whether the environment row has been released.
    pub released: bool,
    /// Whether the environment's Nix gc root has been promoted out of staging.
    pub root_promoted: bool,
}

/// Wire DTO returned by `GET /content/v1/index/artifacts/{artifact_id_hex}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteArtifactClaimDto {
    /// Hex-encoded 32-byte CAS SHA-256 object ID.
    pub object_id_hex: String,
    /// Recorded byte length of the artifact object.
    pub size_bytes: u64,
    /// Artifact privacy classification (`"public"` or `"private"`).
    pub privacy: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct ErrorBody {
    code: String,
    message: String,
}

fn error_response(status: StatusCode, code: &str, message: String) -> Response {
    let body = serde_json::to_vec(&ErrorBody {
        code: code.to_owned(),
        message,
    })
    .unwrap_or_default();
    (
        status,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        )],
        body,
    )
        .into_response()
}

fn content_error_response(err: &ContentError) -> Response {
    let (status, code) = match err {
        ContentError::DigestMismatch { .. } => (StatusCode::BAD_REQUEST, "digest_mismatch"),
        ContentError::SizeMismatch { .. } => (StatusCode::BAD_REQUEST, "size_mismatch"),
        ContentError::InvalidRequest(_) => (StatusCode::BAD_REQUEST, "invalid_request"),
        ContentError::BudgetExceeded { .. } => (StatusCode::PAYLOAD_TOO_LARGE, "budget_exceeded"),
        ContentError::NotAuthorized { .. } => (StatusCode::FORBIDDEN, "not_authorized"),
        ContentError::NotFound { .. } => (StatusCode::NOT_FOUND, "not_found"),
        ContentError::BackendUnavailable(_) => {
            (StatusCode::SERVICE_UNAVAILABLE, "backend_unavailable")
        }
    };
    error_response(status, code, err.to_string())
}

type HttpFailure = (StatusCode, &'static str, String);

fn http_failure_response((status, code, message): HttpFailure) -> Response {
    error_response(status, code, message)
}

fn verify_bearer(headers: &HeaderMap, expected_token: &str) -> Result<(), HttpFailure> {
    let Some(raw) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return Err((
            StatusCode::UNAUTHORIZED,
            "missing_auth",
            "missing Authorization bearer token".to_owned(),
        ));
    };
    let expected = format!("Bearer {expected_token}");
    if raw.len() != expected.len() || !constant_time_eq(raw.as_bytes(), expected.as_bytes()) {
        return Err((
            StatusCode::UNAUTHORIZED,
            "invalid_auth",
            "invalid Authorization bearer token".to_owned(),
        ));
    }
    Ok(())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn parse_address(raw: &str) -> Result<CasAddress, HttpFailure> {
    CasAddress::from_str(raw).map_err(|err| {
        (
            StatusCode::BAD_REQUEST,
            "invalid_address",
            format!("invalid CAS address {raw:?}: {err}"),
        )
    })
}

fn require_attempt_id(headers: &HeaderMap) -> Result<String, HttpFailure> {
    headers
        .get(HEADER_ATTEMPT_ID)
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                "missing_attempt_id",
                format!("missing required {HEADER_ATTEMPT_ID} header"),
            )
        })
}

async fn handle_put_object(
    State(state): State<Arc<LocalContentServerState>>,
    Path(raw_address): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(err) = verify_bearer(&headers, &state.bearer_token) {
        return http_failure_response(err);
    }
    let address = match parse_address(&raw_address) {
        Ok(addr) => addr,
        Err(err) => return http_failure_response(err),
    };
    let attempt_id = match require_attempt_id(&headers) {
        Ok(id) => id,
        Err(err) => return http_failure_response(err),
    };

    // Enforce storage-layer `x-kata-content-sha256` header matches the address.
    let Some(header_sha) = headers
        .get(HEADER_CONTENT_SHA256)
        .and_then(|v| v.to_str().ok())
    else {
        return error_response(
            StatusCode::BAD_REQUEST,
            "missing_sha256_header",
            format!("missing required {HEADER_CONTENT_SHA256} header"),
        );
    };
    if header_sha != address.hash().to_string() {
        return error_response(
            StatusCode::BAD_REQUEST,
            "digest_mismatch",
            format!(
                "{HEADER_CONTENT_SHA256} ({header_sha}) does not match path address ({})",
                address.hash()
            ),
        );
    }

    if let Some(declared_len) = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok())
        && declared_len != body.len() as u64
    {
        return content_error_response(&ContentError::SizeMismatch {
            expected: declared_len,
            actual: body.len() as u64,
        });
    }

    match state
        .plane
        .put_verified_inner(&attempt_id, address, body.as_ref())
    {
        Ok(receipt) => {
            let encoded = serde_json::to_vec(&receipt).unwrap_or_default();
            (
                StatusCode::OK,
                [(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json"),
                )],
                encoded,
            )
                .into_response()
        }
        Err(err) => content_error_response(&err),
    }
}

async fn handle_get_object(
    State(state): State<Arc<LocalContentServerState>>,
    Path(raw_address): Path<String>,
    headers: HeaderMap,
) -> Response {
    if let Err(err) = verify_bearer(&headers, &state.bearer_token) {
        return http_failure_response(err);
    }
    let address = match parse_address(&raw_address) {
        Ok(addr) => addr,
        Err(err) => return http_failure_response(err),
    };
    let attempt_id = match require_attempt_id(&headers) {
        Ok(id) => id,
        Err(err) => return http_failure_response(err),
    };

    match state.plane.get_bytes(&attempt_id, address).await {
        Ok(bytes) => {
            let mut resp_headers = HeaderMap::new();
            resp_headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/octet-stream"),
            );
            if let Ok(len_val) = HeaderValue::from_str(&bytes.len().to_string()) {
                resp_headers.insert(header::CONTENT_LENGTH, len_val);
            }
            if let Ok(sha_val) = HeaderValue::from_str(&address.hash().to_string()) {
                resp_headers.insert(
                    header::HeaderName::from_static(HEADER_CONTENT_SHA256),
                    sha_val,
                );
            }
            (StatusCode::OK, resp_headers, bytes).into_response()
        }
        Err(err) => content_error_response(&err),
    }
}

async fn handle_head_object(
    State(state): State<Arc<LocalContentServerState>>,
    Path(raw_address): Path<String>,
    headers: HeaderMap,
) -> Response {
    if let Err(err) = verify_bearer(&headers, &state.bearer_token) {
        return http_failure_response(err);
    }
    let address = match parse_address(&raw_address) {
        Ok(addr) => addr,
        Err(err) => return http_failure_response(err),
    };

    match state.plane.head(address).await {
        Ok(Some(meta)) => {
            let mut resp_headers = HeaderMap::new();
            if let Ok(len_val) = HeaderValue::from_str(&meta.size_bytes.to_string()) {
                resp_headers.insert(header::CONTENT_LENGTH, len_val);
            }
            if let Ok(sha_val) = HeaderValue::from_str(&meta.address.hash().to_string()) {
                resp_headers.insert(
                    header::HeaderName::from_static(HEADER_CONTENT_SHA256),
                    sha_val,
                );
            }
            (StatusCode::OK, resp_headers).into_response()
        }
        Ok(None) => content_error_response(&ContentError::NotFound { address }),
        Err(err) => content_error_response(&err),
    }
}

fn parse_hex_32(raw: &str, label: &str) -> Result<[u8; 32], HttpFailure> {
    let bytes = hex::decode(raw.trim()).map_err(|err| {
        (
            StatusCode::BAD_REQUEST,
            "invalid_hex",
            format!("invalid {label} hex {raw:?}: {err}"),
        )
    })?;
    bytes.try_into().map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            "invalid_length",
            format!("{label} must be 32 bytes (64 hex chars)"),
        )
    })
}

async fn handle_get_blob(
    State(state): State<Arc<LocalContentServerState>>,
    Path(raw_sha256): Path<String>,
    headers: HeaderMap,
) -> Response {
    if let Err(err) = verify_bearer(&headers, &state.bearer_token) {
        return http_failure_response(err);
    }
    let arr = match parse_hex_32(&raw_sha256, "object_id") {
        Ok(arr) => arr,
        Err(err) => return http_failure_response(err),
    };
    let oid = ObjectId::new(arr);
    let cas = state.plane.cas();
    match cas.resolves(&oid) {
        Ok(true) => {}
        Ok(false) => {
            return error_response(
                StatusCode::NOT_FOUND,
                "not_found",
                format!("blob {oid} not found"),
            );
        }
        Err(err) => {
            return error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "backend_unavailable",
                err.to_string(),
            );
        }
    }
    match cas.get_verified_bounded(&oid, state.plane.max_object_bytes) {
        Ok(bytes) => {
            let mut resp_headers = HeaderMap::new();
            resp_headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/octet-stream"),
            );
            if let Ok(len_val) = HeaderValue::from_str(&bytes.len().to_string()) {
                resp_headers.insert(header::CONTENT_LENGTH, len_val);
            }
            if let Ok(sha_val) = HeaderValue::from_str(&oid.to_string()) {
                resp_headers.insert(
                    header::HeaderName::from_static(HEADER_CONTENT_SHA256),
                    sha_val,
                );
            }
            (StatusCode::OK, resp_headers, bytes).into_response()
        }
        Err(err) => error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "backend_unavailable",
            err.to_string(),
        ),
    }
}

async fn handle_put_blob(
    State(state): State<Arc<LocalContentServerState>>,
    Path(raw_sha256): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(err) = verify_bearer(&headers, &state.bearer_token) {
        return http_failure_response(err);
    }
    let arr = match parse_hex_32(&raw_sha256, "object_id") {
        Ok(arr) => arr,
        Err(err) => return http_failure_response(err),
    };
    let expected = CasAddress::sha256(ObjectId::new(arr));
    if let Err(err) = verify_object_bytes(expected, Some(body.len() as u64), &body) {
        return content_error_response(&err);
    }
    match state.plane.cas().put_durable(&body) {
        Ok(durable) => {
            let receipt = ContentReceipt::mint_verified(
                CasAddress::sha256(durable.object_id()),
                body.len() as u64,
                LOCAL_CAS_BACKEND,
            );
            let encoded = serde_json::to_vec(&receipt).unwrap_or_default();
            (
                StatusCode::OK,
                [(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json"),
                )],
                encoded,
            )
                .into_response()
        }
        Err(err) => error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "backend_unavailable",
            err.to_string(),
        ),
    }
}

async fn handle_get_environment_claim(
    State(state): State<Arc<LocalContentServerState>>,
    Path(raw_env_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    if let Err(err) = verify_bearer(&headers, &state.bearer_token) {
        return http_failure_response(err);
    }
    let Some(operational) = state.operational.as_ref() else {
        return error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "index_unavailable",
            "content plane server has no operational index attached".to_owned(),
        );
    };
    let env_id = match parse_hex_32(&raw_env_id, "environment_id") {
        Ok(arr) => arr,
        Err(err) => return http_failure_response(err),
    };
    let row = match operational.environment(env_id) {
        Ok(Some(row)) => row,
        Ok(None) => {
            return error_response(
                StatusCode::NOT_FOUND,
                "not_found",
                format!("environment {raw_env_id} not found"),
            );
        }
        Err(err) => {
            return error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "backend_unavailable",
                err.to_string(),
            );
        }
    };
    let manifest_oid = ObjectId::new(row.manifest_object_id);
    let size_bytes = match state.plane.cas().recorded_size(&manifest_oid) {
        Ok(Some(sz)) => sz,
        Ok(None) => {
            return error_response(
                StatusCode::NOT_FOUND,
                "manifest_missing",
                format!("manifest blob {manifest_oid} missing in CAS"),
            );
        }
        Err(err) => {
            return error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "backend_unavailable",
                err.to_string(),
            );
        }
    };
    let dto = RemoteEnvironmentClaimDto {
        object_id_hex: hex::encode(row.manifest_object_id),
        size_bytes,
        released: row.released_at_ms.is_some(),
        root_promoted: row.root_promoted_at_ms.is_some(),
    };
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        )],
        serde_json::to_vec(&dto).unwrap_or_default(),
    )
        .into_response()
}

async fn handle_get_artifact_claim(
    State(state): State<Arc<LocalContentServerState>>,
    Path(raw_artifact_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    if let Err(err) = verify_bearer(&headers, &state.bearer_token) {
        return http_failure_response(err);
    }
    let Some(operational) = state.operational.as_ref() else {
        return error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "index_unavailable",
            "content plane server has no operational index attached".to_owned(),
        );
    };
    let artifact_id = match parse_hex_32(&raw_artifact_id, "artifact_id") {
        Ok(arr) => arr,
        Err(err) => return http_failure_response(err),
    };
    let row = match operational.artifact(artifact_id) {
        Ok(Some(row)) => row,
        Ok(None) => {
            return error_response(
                StatusCode::NOT_FOUND,
                "not_found",
                format!("artifact {raw_artifact_id} not found"),
            );
        }
        Err(err) => {
            return error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "backend_unavailable",
                err.to_string(),
            );
        }
    };
    let privacy = match row.privacy {
        ArtifactPrivacy::Public => "public",
        ArtifactPrivacy::Private => "private",
    };
    let dto = RemoteArtifactClaimDto {
        object_id_hex: hex::encode(row.object_id),
        size_bytes: row.size_bytes,
        privacy: privacy.to_owned(),
    };
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        )],
        serde_json::to_vec(&dto).unwrap_or_default(),
    )
        .into_response()
}

/// JSON request body for `POST /content/v1/presign/{put,commit}/{sha256}`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PresignSizeRequest {
    /// Exact byte length of the content-addressed blob.
    pub size_bytes: u64,
}

async fn handle_presign_get(
    State(state): State<Arc<LocalContentServerState>>,
    Path(raw_sha256): Path<String>,
    headers: HeaderMap,
) -> Response {
    if let Err(err) = verify_bearer(&headers, &state.bearer_token) {
        return http_failure_response(err);
    }
    let Some(r2) = state.r2.as_ref() else {
        return error_response(
            StatusCode::NOT_FOUND,
            "r2_not_configured",
            "R2 presign broker is not enabled on this content plane".to_owned(),
        );
    };
    let arr = match parse_hex_32(&raw_sha256, "object_id") {
        Ok(arr) => arr,
        Err(err) => return http_failure_response(err),
    };
    let oid = ObjectId::new(arr);
    let addr = CasAddress::sha256(oid);

    // Ensure the object is present in R2 (seeding from local CAS on first miss).
    match r2.head(addr).await {
        Ok(Some(_)) => {}
        Ok(None) => match state.plane.cas().get(&oid) {
            Ok(Some(bytes)) => {
                if let Err(err) = r2.put_verified_bytes_direct(addr, bytes).await {
                    return content_error_response(&err);
                }
            }
            Ok(None) => {
                return error_response(
                    StatusCode::NOT_FOUND,
                    "not_found",
                    format!("blob {raw_sha256} not found in R2 or local CAS"),
                );
            }
            Err(err) => {
                return error_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "backend_unavailable",
                    err.to_string(),
                );
            }
        },
        Err(err) => return content_error_response(&err),
    }

    match r2.presign_direct_get(addr) {
        Ok(transfer) => (
            StatusCode::OK,
            [(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            )],
            serde_json::to_vec(&transfer).unwrap_or_default(),
        )
            .into_response(),
        Err(err) => content_error_response(&err),
    }
}

async fn handle_presign_put(
    State(state): State<Arc<LocalContentServerState>>,
    Path(raw_sha256): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(err) = verify_bearer(&headers, &state.bearer_token) {
        return http_failure_response(err);
    }
    let Some(r2) = state.r2.as_ref() else {
        return error_response(
            StatusCode::NOT_FOUND,
            "r2_not_configured",
            "R2 presign broker is not enabled on this content plane".to_owned(),
        );
    };
    let arr = match parse_hex_32(&raw_sha256, "object_id") {
        Ok(arr) => arr,
        Err(err) => return http_failure_response(err),
    };
    let req: PresignSizeRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(err) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                format!("decode PresignSizeRequest: {err}"),
            );
        }
    };
    let addr = CasAddress::sha256(ObjectId::new(arr));
    match r2.presign_direct_put(addr, req.size_bytes) {
        Ok(transfer) => (
            StatusCode::OK,
            [(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            )],
            serde_json::to_vec(&transfer).unwrap_or_default(),
        )
            .into_response(),
        Err(err) => content_error_response(&err),
    }
}

async fn handle_presign_commit(
    State(state): State<Arc<LocalContentServerState>>,
    Path(raw_sha256): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(err) = verify_bearer(&headers, &state.bearer_token) {
        return http_failure_response(err);
    }
    let Some(r2) = state.r2.as_ref() else {
        return error_response(
            StatusCode::NOT_FOUND,
            "r2_not_configured",
            "R2 presign broker is not enabled on this content plane".to_owned(),
        );
    };
    let arr = match parse_hex_32(&raw_sha256, "object_id") {
        Ok(arr) => arr,
        Err(err) => return http_failure_response(err),
    };
    let req: PresignSizeRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(err) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                format!("decode PresignSizeRequest: {err}"),
            );
        }
    };
    let addr = CasAddress::sha256(ObjectId::new(arr));
    let (bytes, receipt) = match r2.fetch_verified_bytes_direct(addr, req.size_bytes).await {
        Ok(res) => res,
        Err(err) => return content_error_response(&err),
    };
    if let Err(err) = state.plane.cas().put_durable(&bytes) {
        return error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "backend_unavailable",
            err.to_string(),
        );
    }
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        )],
        serde_json::to_vec(&receipt).unwrap_or_default(),
    )
        .into_response()
}

/// Build the authenticated HTTP Content Protocol router (Topology A local CAS
/// + optional Topology B R2 presigned URL broker):
///
/// * `PUT  /content/v1/objects/{address}`
/// * `GET  /content/v1/objects/{address}`
/// * `HEAD /content/v1/objects/{address}`
/// * `GET  /content/v1/blobs/{sha256}`
/// * `PUT  /content/v1/blobs/{sha256}`
/// * `POST /content/v1/presign/get/{sha256}`
/// * `POST /content/v1/presign/put/{sha256}`
/// * `POST /content/v1/presign/commit/{sha256}`
/// * `GET  /content/v1/index/environments/{env_id_hex}`
/// * `GET  /content/v1/index/artifacts/{artifact_id_hex}`
pub fn local_content_router(state: Arc<LocalContentServerState>) -> Router {
    Router::new()
        .route(
            "/content/v1/objects/{address}",
            put(handle_put_object)
                .get(handle_get_object)
                .head(handle_head_object),
        )
        .route(
            "/content/v1/blobs/{sha256}",
            get(handle_get_blob).put(handle_put_blob),
        )
        .route(
            "/content/v1/presign/get/{sha256}",
            axum::routing::post(handle_presign_get),
        )
        .route(
            "/content/v1/presign/put/{sha256}",
            axum::routing::post(handle_presign_put),
        )
        .route(
            "/content/v1/presign/commit/{sha256}",
            axum::routing::post(handle_presign_commit),
        )
        .route(
            "/content/v1/index/environments/{env_id}",
            get(handle_get_environment_claim),
        )
        .route(
            "/content/v1/index/artifacts/{artifact_id}",
            get(handle_get_artifact_claim),
        )
        .with_state(state)
}

/// Remote HTTP client speaking the Topology A Content Protocol to a
/// [`local_content_router`] server.
pub struct HttpLocalContentPlane {
    base_url: String,
    bearer_token: String,
    client: reqwest::Client,
    /// Optional local reference to the server's policy registry when embedded
    /// in-process; remote callers delegate authorization directly to the server.
    local_plane: Option<Arc<LocalCasContentPlane>>,
}

impl std::fmt::Debug for HttpLocalContentPlane {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpLocalContentPlane")
            .field("base_url", &self.base_url)
            .field("bearer_token", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl HttpLocalContentPlane {
    /// Create a remote HTTP client for a Topology A Content Plane endpoint.
    pub fn new(
        base_url: impl Into<String>,
        bearer_token: impl Into<String>,
    ) -> Result<Self, ContentError> {
        ensure_rustls_provider();
        let client = reqwest::Client::builder()
            .build()
            .map_err(|err| ContentError::BackendUnavailable(format!("http client init: {err}")))?;
        Ok(Self {
            base_url: base_url.into().trim_end_matches('/').to_owned(),
            bearer_token: bearer_token.into(),
            client,
            local_plane: None,
        })
    }

    /// Attach a local policy/authorizer reference so `authorize_put` /
    /// `authorize_get` enforce attempt policy before issuing transfer grants.
    #[must_use]
    pub fn with_authorizer(mut self, plane: Arc<LocalCasContentPlane>) -> Self {
        self.local_plane = Some(plane);
        self
    }

    fn object_url(&self, address: CasAddress) -> String {
        format!("{}/content/v1/objects/{address}", self.base_url)
    }

    fn auth_header(&self) -> String {
        format!("Bearer {}", self.bearer_token)
    }

    async fn map_error_status(
        status: reqwest::StatusCode,
        attempt_id: &str,
        address: CasAddress,
        resp: reqwest::Response,
    ) -> ContentError {
        let body_bytes = resp.bytes().await.unwrap_or_default();
        let parsed = serde_json::from_slice::<ErrorBody>(&body_bytes).ok();
        let message = parsed.as_ref().map_or_else(
            || String::from_utf8_lossy(&body_bytes).into_owned(),
            |e| e.message.clone(),
        );
        let code = parsed.as_ref().map_or("", |e| e.code.as_str());

        match (status.as_u16(), code) {
            (400, "digest_mismatch") => ContentError::InvalidRequest(format!(
                "server rejected digest for {address}: {message}"
            )),
            (400, "size_mismatch") => ContentError::InvalidRequest(format!(
                "server rejected size for {address}: {message}"
            )),
            (403 | 401, _) => ContentError::NotAuthorized {
                attempt_id: attempt_id.to_owned(),
                address,
            },
            (404, _) => ContentError::NotFound { address },
            (413, _) => ContentError::BudgetExceeded {
                attempt_id: attempt_id.to_owned(),
                reason: message,
            },
            (400, _) => ContentError::InvalidRequest(message),
            _ => ContentError::BackendUnavailable(format!("HTTP {status}: {message}")),
        }
    }
}

#[async_trait]
impl ContentPlane for HttpLocalContentPlane {
    fn backend_name(&self) -> &'static str {
        LOCAL_CAS_BACKEND
    }

    async fn authorize_put(
        &self,
        attempt_id: &str,
        address: CasAddress,
        size_bytes: u64,
    ) -> Result<PresignedTransfer, ContentError> {
        if let Some(plane) = &self.local_plane {
            return plane.authorize_put(attempt_id, address, size_bytes).await;
        }
        let mut required_headers = BTreeMap::new();
        required_headers.insert("authorization".to_owned(), self.auth_header());
        required_headers.insert("content-length".to_owned(), size_bytes.to_string());
        required_headers.insert(HEADER_CONTENT_SHA256.to_owned(), address.hash().to_string());
        required_headers.insert(HEADER_ATTEMPT_ID.to_owned(), attempt_id.to_owned());

        Ok(PresignedTransfer {
            protocol_version: CONTENT_PROTOCOL_VERSION,
            method: TransferMethod::Put,
            url: self.object_url(address),
            required_headers,
            expected_address: address,
            expected_size_bytes: size_bytes,
            expires_at_unix: unix_now_secs().saturating_add(DEFAULT_GRANT_TTL_SECS),
        })
    }

    async fn authorize_get(
        &self,
        attempt_id: &str,
        address: CasAddress,
    ) -> Result<PresignedTransfer, ContentError> {
        if let Some(plane) = &self.local_plane {
            return plane.authorize_get(attempt_id, address).await;
        }
        let mut required_headers = BTreeMap::new();
        required_headers.insert("authorization".to_owned(), self.auth_header());
        required_headers.insert(HEADER_ATTEMPT_ID.to_owned(), attempt_id.to_owned());
        Ok(PresignedTransfer {
            protocol_version: CONTENT_PROTOCOL_VERSION,
            method: TransferMethod::Get,
            url: self.object_url(address),
            required_headers,
            expected_address: address,
            expected_size_bytes: 0,
            expires_at_unix: unix_now_secs().saturating_add(DEFAULT_GRANT_TTL_SECS),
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

        let resp = self
            .client
            .put(self.object_url(expected_address))
            .header(header::AUTHORIZATION, self.auth_header())
            .header(header::CONTENT_LENGTH, size_bytes)
            .header(HEADER_CONTENT_SHA256, expected_address.hash().to_string())
            .header(HEADER_ATTEMPT_ID, attempt_id)
            .body(bytes)
            .send()
            .await
            .map_err(|err| ContentError::BackendUnavailable(format!("PUT failed: {err}")))?;

        let status = resp.status();
        if !status.is_success() {
            return Err(Self::map_error_status(status, attempt_id, expected_address, resp).await);
        }
        let receipt_bytes = resp
            .bytes()
            .await
            .map_err(|err| ContentError::BackendUnavailable(format!("read receipt: {err}")))?;
        let receipt: ContentReceipt = serde_json::from_slice(&receipt_bytes).map_err(|err| {
            ContentError::BackendUnavailable(format!("decode content receipt: {err}"))
        })?;
        if receipt.address() != expected_address {
            return Err(ContentError::DigestMismatch {
                expected: expected_address,
                actual: receipt.address(),
            });
        }
        if receipt.size_bytes() != size_bytes {
            return Err(ContentError::SizeMismatch {
                expected: size_bytes,
                actual: receipt.size_bytes(),
            });
        }
        Ok(receipt)
    }

    async fn get_bytes(
        &self,
        attempt_id: &str,
        address: CasAddress,
    ) -> Result<Vec<u8>, ContentError> {
        let resp = self
            .client
            .get(self.object_url(address))
            .header(header::AUTHORIZATION, self.auth_header())
            .header(HEADER_ATTEMPT_ID, attempt_id)
            .send()
            .await
            .map_err(|err| ContentError::BackendUnavailable(format!("GET failed: {err}")))?;

        let status = resp.status();
        if !status.is_success() {
            return Err(Self::map_error_status(status, attempt_id, address, resp).await);
        }
        let body = resp
            .bytes()
            .await
            .map_err(|err| ContentError::BackendUnavailable(format!("read GET body: {err}")))?;
        verify_object_bytes(address, None, body.as_ref())?;
        Ok(body.to_vec())
    }

    async fn head(&self, address: CasAddress) -> Result<Option<ContentObjectMeta>, ContentError> {
        let resp = self
            .client
            .head(self.object_url(address))
            .header(header::AUTHORIZATION, self.auth_header())
            .send()
            .await
            .map_err(|err| ContentError::BackendUnavailable(format!("HEAD failed: {err}")))?;

        let status = resp.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !status.is_success() {
            return Err(Self::map_error_status(status, "", address, resp).await);
        }
        let size_bytes = resp
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
            .ok_or_else(|| {
                ContentError::BackendUnavailable(
                    "HEAD response missing valid Content-Length header".to_owned(),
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
            LOCAL_CAS_BACKEND,
        ))
    }
}
