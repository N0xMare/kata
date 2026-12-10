//! Ed25519-authenticated server for `kata-effects-rpc` serving
//! [`ExecutionWorkspaceProvider`] and [`Forge`] over Unix domain sockets or TCP.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc as std_mpsc;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use kata_content_contract::{PresignedTransfer, TransferMethod};
use kata_effects_contract::{ExecutionWorkspaceProvider, Forge};
use kata_types::error::KataError;
use kata_types::primitives::ObjectId;
use kata_types::target::TARGET_FORGE_UNAVAILABLE;
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, UnixListener};
use tokio::sync::{mpsc, watch};

use crate::protocol::{
    CallbackRequest, CallbackResponse, ClientFrame, DEFAULT_EFFECTS_REPO, DEFAULT_MAX_AUTH_SKEW_MS,
    EFFECTS_RPC_PROTOCOL_VERSION, EffectsRpcRequest, EffectsRpcResponse, ServerFrame,
    SignedRequestEnvelope, WireKataError, WireRpcError, WireTargetRefusal, read_frame_async,
    unix_now_ms, write_frame_async,
};

/// Server configuration for [`EffectsRpcServer`].
#[derive(Clone, Debug)]
pub struct EffectsRpcServerConfig {
    /// Hex-encoded 32-byte Ed25519 verifying keys authorized to issue RPCs.
    /// Empty refuses every request (fail closed).
    pub allowed_control_pubkeys_hex: BTreeSet<String>,
    /// Maximum allowed clock skew between client timestamp and server wall clock.
    pub max_auth_skew_ms: u64,
    /// Optional idle exit window for socket-activated `Accept=no` daemons
    /// (ADR 0003 §7). When `Some(d)` and no connection arrives for `d` while
    /// zero RPCs are in flight, the serve loop returns `Ok(())`.
    pub idle_timeout: Option<Duration>,
}

impl EffectsRpcServerConfig {
    /// Build a fail-closed config authorizing a single `kata-control` Ed25519
    /// public key (hex-encoded, case-insensitive).
    #[must_use]
    pub fn single_control_pubkey(pubkey_hex: impl Into<String>) -> Self {
        let mut allowed = BTreeSet::new();
        allowed.insert(pubkey_hex.into().to_ascii_lowercase());
        Self {
            allowed_control_pubkeys_hex: allowed,
            max_auth_skew_ms: DEFAULT_MAX_AUTH_SKEW_MS,
            idle_timeout: None,
        }
    }
}

/// One mounted repository target served by [`EffectsRpcServer`].
#[derive(Clone)]
pub struct EffectsRepoTarget {
    pub provider: Arc<dyn ExecutionWorkspaceProvider>,
    pub forge: Option<Arc<dyn Forge>>,
}

/// Async bridge delivering closure-bearing RPC callbacks over either a raw
/// socket stream or a multiplexed outbound WSS tunnel stream.
pub(crate) trait CallbackBridge {
    async fn exchange(&mut self, req: CallbackRequest) -> Result<CallbackResponse, KataError>;
}

struct StreamCallbackBridge<'a, S> {
    stream: &'a mut S,
}

impl<S> CallbackBridge for StreamCallbackBridge<'_, S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    async fn exchange(&mut self, req: CallbackRequest) -> Result<CallbackResponse, KataError> {
        write_frame_async(&mut *self.stream, &ServerFrame::Callback(req)).await?;
        let ClientFrame::CallbackReply(reply) = read_frame_async(&mut *self.stream).await?;
        Ok(reply)
    }
}

/// Default hard cap on a single presigned R2 member transfer (512 MiB).
///
/// Presigned R2 PUTs stream directly from `kata-effects` to R2 in 64 KiB chunks
/// with zero `ControlDO` RAM, so they are NOT constrained by `MAX_FRAME_BYTES` (64 MiB).
pub(crate) const DEFAULT_PRESIGNED_MAX_MEMBER_BYTES: u64 = 512 * 1024 * 1024;

/// Maximum raw member size carried in a single base64-encoded inline callback frame
/// (32 MiB raw ≈ 42.7 MiB base64, comfortably beneath `MAX_FRAME_BYTES` = 64 MiB).
/// Larger members stream sequentially via `PutMemberChunk` / `LoadMemberChunk`.
const INLINE_SINGLE_FRAME_MAX_BYTES: usize = 32 * 1024 * 1024;

/// Raw chunk size for chunked inline member callbacks (16 MiB raw ≈ 21.3 MiB base64).
const INLINE_MEMBER_CHUNK_BYTES: usize = 16 * 1024 * 1024;

/// Streaming chunk size for presigned R2 PUT bodies (64 KiB).
const PRESIGNED_UPLOAD_CHUNK_BYTES: usize = 64 * 1024;

/// Maximum error body bytes retained from non-2xx R2 responses.
const MAX_R2_ERROR_BODY_BYTES: usize = 8 * 1024;

fn ensure_rustls_provider() {
    static INIT: OnceLock<()> = OnceLock::new();
    INIT.get_or_init(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

fn validate_transfer_url(url: &str, label: &str) -> Result<(), KataError> {
    let trimmed = url.trim();
    let is_http = trimmed
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("http://"));
    let is_https = trimmed
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"));
    if !is_http && !is_https {
        return Err(KataError::Protocol(format!(
            "{label} presigned transfer URL must use http:// or https://"
        )));
    }
    Ok(())
}

async fn read_bounded_error_snippet(mut resp: reqwest::Response) -> String {
    let mut buf = Vec::new();
    while buf.len() < MAX_R2_ERROR_BODY_BYTES {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                let remaining = MAX_R2_ERROR_BODY_BYTES - buf.len();
                let take = chunk.len().min(remaining);
                buf.extend_from_slice(&chunk[..take]);
            }
            Ok(None) | Err(_) => break,
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

fn chunked_put_body(bytes: Vec<u8>) -> reqwest::Body {
    let stream = futures::stream::unfold((bytes, 0usize), |(buf, offset)| async move {
        if offset >= buf.len() {
            return None;
        }
        let end = offset
            .saturating_add(PRESIGNED_UPLOAD_CHUNK_BYTES)
            .min(buf.len());
        let chunk = buf[offset..end].to_vec();
        Some((Ok::<Vec<u8>, std::io::Error>(chunk), (buf, end)))
    });
    reqwest::Body::wrap_stream(stream)
}

/// Strategy for persisting and loading content-addressed tree members during
/// closure-bearing effects RPCs (`CommittedBaseTree`, `CommittedBaseGitHistory`,
/// and `ApplyWorkDelta`).
pub(crate) trait MemberStore {
    async fn put_member<B: CallbackBridge>(
        &self,
        bridge: &mut B,
        bytes: Vec<u8>,
    ) -> Result<ObjectId, KataError>;

    async fn load_member<B: CallbackBridge>(
        &self,
        bridge: &mut B,
        object_id: ObjectId,
        size_bytes: u64,
    ) -> Result<Vec<u8>, KataError>;
}

/// Legacy inline base64 callback [`MemberStore`] used strictly on local
/// Unix-socket and TCP listeners for native `kata-control` without R2.
pub(crate) struct InlineCallbackMemberStore;

impl MemberStore for InlineCallbackMemberStore {
    async fn put_member<B: CallbackBridge>(
        &self,
        bridge: &mut B,
        bytes: Vec<u8>,
    ) -> Result<ObjectId, KataError> {
        if bytes.len() <= INLINE_SINGLE_FRAME_MAX_BYTES {
            return match bridge
                .exchange(CallbackRequest::PutMember {
                    bytes_b64: BASE64.encode(&bytes),
                })
                .await?
            {
                CallbackResponse::PutMemberOk { object_id } => Ok(object_id),
                CallbackResponse::Err { error } => Err(KataError::from(error)),
                other => Err(KataError::Protocol(format!(
                    "unexpected callback reply for PutMember: {other:?}"
                ))),
            };
        }

        let total_bytes = bytes.len() as u64;
        let mut offset = 0usize;
        while offset < bytes.len() {
            let end = offset
                .saturating_add(INLINE_MEMBER_CHUNK_BYTES)
                .min(bytes.len());
            let is_final = end == bytes.len();
            let reply = bridge
                .exchange(CallbackRequest::PutMemberChunk {
                    total_bytes,
                    offset: offset as u64,
                    bytes_b64: BASE64.encode(&bytes[offset..end]),
                    is_final,
                })
                .await?;
            if is_final {
                return match reply {
                    CallbackResponse::PutMemberOk { object_id } => Ok(object_id),
                    CallbackResponse::Err { error } => Err(KataError::from(error)),
                    other => Err(KataError::Protocol(format!(
                        "unexpected final callback reply for PutMemberChunk: {other:?}"
                    ))),
                };
            }
            match reply {
                CallbackResponse::PutMemberChunkOk => {}
                CallbackResponse::Err { error } => return Err(KataError::from(error)),
                other => {
                    return Err(KataError::Protocol(format!(
                        "unexpected intermediate callback reply for PutMemberChunk: {other:?}"
                    )));
                }
            }
            offset = end;
        }
        Err(KataError::Protocol(
            "chunked PutMember completed without final PutMemberOk".to_owned(),
        ))
    }

    async fn load_member<B: CallbackBridge>(
        &self,
        bridge: &mut B,
        object_id: ObjectId,
        size_bytes: u64,
    ) -> Result<Vec<u8>, KataError> {
        if size_bytes <= INLINE_SINGLE_FRAME_MAX_BYTES as u64 {
            return match bridge
                .exchange(CallbackRequest::LoadMember {
                    object_id,
                    size_bytes,
                })
                .await?
            {
                CallbackResponse::LoadMemberOk { bytes_b64 } => BASE64
                    .decode(bytes_b64)
                    .map_err(|err| KataError::Protocol(format!("decode member b64: {err}"))),
                CallbackResponse::Err { error } => Err(KataError::from(error)),
                other => Err(KataError::Protocol(format!(
                    "unexpected callback reply for LoadMember: {other:?}"
                ))),
            };
        }

        let expected = usize::try_from(size_bytes).map_err(|_| {
            KataError::Validation(format!("member size {size_bytes} overflows usize"))
        })?;
        let mut out = Vec::with_capacity(expected);
        let max_bytes = u32::try_from(INLINE_MEMBER_CHUNK_BYTES).unwrap_or(u32::MAX);
        loop {
            let offset = out.len() as u64;
            match bridge
                .exchange(CallbackRequest::LoadMemberChunk {
                    object_id,
                    size_bytes,
                    offset,
                    max_bytes,
                })
                .await?
            {
                CallbackResponse::LoadMemberChunkOk {
                    bytes_b64,
                    is_final,
                } => {
                    let chunk = BASE64.decode(bytes_b64).map_err(|err| {
                        KataError::Protocol(format!("decode member chunk b64: {err}"))
                    })?;
                    if out.len().saturating_add(chunk.len()) > expected {
                        return Err(KataError::Protocol(format!(
                            "chunked LoadMember for {object_id} exceeded declared size {size_bytes}"
                        )));
                    }
                    out.extend_from_slice(&chunk);
                    if is_final {
                        if out.len() != expected {
                            return Err(KataError::Protocol(format!(
                                "chunked LoadMember for {object_id} ended at {} bytes, expected {size_bytes}",
                                out.len()
                            )));
                        }
                        return Ok(out);
                    }
                    if chunk.is_empty() {
                        return Err(KataError::Protocol(format!(
                            "chunked LoadMember for {object_id} stalled with empty non-final chunk"
                        )));
                    }
                }
                CallbackResponse::Err { error } => return Err(KataError::from(error)),
                other => {
                    return Err(KataError::Protocol(format!(
                        "unexpected callback reply for LoadMemberChunk: {other:?}"
                    )));
                }
            }
        }
    }
}

/// Zero-RAM-proxy presigned-R2 callback [`MemberStore`] used unconditionally in
/// outbound `--control-url` WSS reverse-tunnel mode (`/internal/effects-ws`).
///
/// Zero inline `bytes_b64` blobs ever traverse the WebSocket tunnel:
/// * `put_member`: hashes locally, requests a presigned PUT grant via
///   `RequestPresignedPut`, skips upload on `AlreadyPresent`, otherwise streams
///   the PUT directly to `transfer.url` with all signed `required_headers`,
///   fails closed on non-2xx, and commits via `CommitPresignedPut` so ControlDO
///   verifies R2 durability via zero-body `HEAD`.
/// * `load_member`: requests a presigned GET grant via `RequestPresignedGet`,
///   streams GET directly from `transfer.url`, enforces bounded max size +
///   exact expected length, and verifies streaming SHA-256 == `object_id`.
#[derive(Clone, Debug)]
pub(crate) struct PresignedR2CallbackMemberStore {
    client: reqwest::Client,
    max_member_bytes: u64,
}

impl PresignedR2CallbackMemberStore {
    /// Construct a presigned-R2 callback member store backed by an HTTP/1.1
    /// `reqwest::Client` (matching `R2ContentPlane` to avoid HTTP/2 resets on
    /// large single-shot PUT streams to Cloudflare R2).
    pub(crate) fn new() -> Result<Self, KataError> {
        ensure_rustls_provider();
        let client = reqwest::Client::builder()
            .http1_only()
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(120))
            .build()
            .map_err(|err| KataError::Network(format!("build presigned R2 HTTP client: {err}")))?;
        Ok(Self {
            client,
            max_member_bytes: DEFAULT_PRESIGNED_MAX_MEMBER_BYTES,
        })
    }

    #[cfg(test)]
    pub(crate) const fn with_max_member_bytes(mut self, max_member_bytes: u64) -> Self {
        self.max_member_bytes = max_member_bytes;
        self
    }

    async fn upload_presigned_put(
        &self,
        object_id: ObjectId,
        object_id_hex: &str,
        size_bytes: u64,
        bytes: Vec<u8>,
        transfer: &PresignedTransfer,
    ) -> Result<(), KataError> {
        if transfer.method != TransferMethod::Put {
            return Err(KataError::Protocol(format!(
                "presigned PUT for {object_id_hex} returned wrong HTTP method {:?}",
                transfer.method
            )));
        }
        if transfer.expected_address.hash() != object_id {
            return Err(KataError::Protocol(format!(
                "presigned PUT expected_address {} does not match {object_id_hex}",
                transfer.expected_address
            )));
        }
        if transfer.expected_size_bytes != size_bytes {
            return Err(KataError::Protocol(format!(
                "presigned PUT expected_size_bytes {} does not match {size_bytes} for {object_id_hex}",
                transfer.expected_size_bytes
            )));
        }
        validate_transfer_url(&transfer.url, "presigned PUT")?;

        let mut req = self.client.put(&transfer.url);
        let mut has_content_length = false;
        let expected_len_str = size_bytes.to_string();
        for (k, v) in &transfer.required_headers {
            if k.eq_ignore_ascii_case("content-length") {
                if v.trim() != expected_len_str {
                    return Err(KataError::Protocol(format!(
                        "presigned PUT signed Content-Length {v:?} does not match {size_bytes} for {object_id_hex}"
                    )));
                }
                has_content_length = true;
            }
            req = req.header(k, v);
        }
        if !has_content_length {
            req = req.header(reqwest::header::CONTENT_LENGTH, size_bytes);
        }

        let resp = req
            .body(chunked_put_body(bytes))
            .send()
            .await
            .map_err(|err| {
                KataError::Network(format!(
                    "presigned R2 PUT {object_id_hex} transport failed: {}",
                    err.without_url()
                ))
            })?;
        let status = resp.status();
        if !status.is_success() {
            let snippet = read_bounded_error_snippet(resp).await;
            return Err(KataError::Network(format!(
                "presigned R2 PUT {object_id_hex} returned HTTP {status}: {snippet}"
            )));
        }
        Ok(())
    }

    pub(crate) async fn load_member_optional_size<B: CallbackBridge>(
        &self,
        bridge: &mut B,
        object_id: ObjectId,
        expected_size: Option<u64>,
    ) -> Result<Vec<u8>, KataError> {
        if let Some(expected) = expected_size
            && expected > self.max_member_bytes
        {
            return Err(KataError::Validation(format!(
                "presigned R2 GET {object_id} claims {expected} bytes, exceeding max {}",
                self.max_member_bytes
            )));
        }
        let object_id_hex = object_id.to_string();
        let transfer = match bridge
            .exchange(CallbackRequest::RequestPresignedGet {
                object_id: object_id_hex.clone(),
                size_bytes: expected_size,
            })
            .await?
        {
            CallbackResponse::PresignedGet { transfer } => transfer,
            CallbackResponse::Err { error } => return Err(KataError::from(error)),
            other => {
                return Err(KataError::Protocol(format!(
                    "unexpected callback reply for RequestPresignedGet: {other:?}"
                )));
            }
        };

        if transfer.method != TransferMethod::Get {
            return Err(KataError::Protocol(format!(
                "presigned GET for {object_id_hex} returned wrong HTTP method {:?}",
                transfer.method
            )));
        }
        if transfer.expected_address.hash() != object_id {
            return Err(KataError::Protocol(format!(
                "presigned GET expected_address {} does not match {object_id_hex}",
                transfer.expected_address
            )));
        }
        validate_transfer_url(&transfer.url, "presigned GET")?;

        let effective_expected_size = match expected_size {
            Some(expected) => {
                if transfer.expected_size_bytes != 0 && transfer.expected_size_bytes != expected {
                    return Err(KataError::Validation(format!(
                        "presigned GET {object_id_hex} grant size {} != expected {expected}",
                        transfer.expected_size_bytes
                    )));
                }
                Some(expected)
            }
            None if transfer.expected_size_bytes != 0 => {
                if transfer.expected_size_bytes > self.max_member_bytes {
                    return Err(KataError::Validation(format!(
                        "presigned GET {object_id_hex} grant size {} exceeds max {}",
                        transfer.expected_size_bytes, self.max_member_bytes
                    )));
                }
                Some(transfer.expected_size_bytes)
            }
            None => None,
        };

        let mut req = self.client.get(&transfer.url);
        for (k, v) in &transfer.required_headers {
            req = req.header(k, v);
        }
        let mut resp = req.send().await.map_err(|err| {
            KataError::Network(format!(
                "presigned R2 GET {object_id_hex} transport failed: {}",
                err.without_url()
            ))
        })?;
        let status = resp.status();
        if !status.is_success() {
            let snippet = read_bounded_error_snippet(resp).await;
            return Err(KataError::Network(format!(
                "presigned R2 GET {object_id_hex} returned HTTP {status}: {snippet}"
            )));
        }
        if let Some(declared_len) = resp
            .headers()
            .get(reqwest::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
        {
            if declared_len > self.max_member_bytes {
                return Err(KataError::Validation(format!(
                    "presigned R2 GET {object_id_hex} Content-Length {declared_len} exceeds max {}",
                    self.max_member_bytes
                )));
            }
            if let Some(expected) = effective_expected_size
                && declared_len != expected
            {
                return Err(KataError::Validation(format!(
                    "presigned R2 GET {object_id_hex} Content-Length {declared_len} != expected {expected}"
                )));
            }
        }

        let initial_cap = effective_expected_size
            .and_then(|n| usize::try_from(n.min(1024 * 1024)).ok())
            .unwrap_or(0);
        let mut out = Vec::with_capacity(initial_cap);
        let mut hasher = Sha256::new();
        let mut total: u64 = 0;

        while let Some(chunk) = resp.chunk().await.map_err(|err| {
            KataError::Network(format!(
                "presigned R2 GET {object_id_hex} chunk read failed: {}",
                err.without_url()
            ))
        })? {
            total = total.saturating_add(chunk.len() as u64);
            if total > self.max_member_bytes {
                return Err(KataError::Validation(format!(
                    "presigned R2 GET {object_id_hex} body exceeded max {} bytes",
                    self.max_member_bytes
                )));
            }
            if let Some(expected) = effective_expected_size
                && total > expected
            {
                return Err(KataError::Validation(format!(
                    "presigned R2 GET {object_id_hex} body exceeded expected {expected} bytes"
                )));
            }
            hasher.update(&chunk);
            out.extend_from_slice(&chunk);
        }

        if let Some(expected) = effective_expected_size
            && total != expected
        {
            return Err(KataError::Validation(format!(
                "presigned R2 GET {object_id_hex} truncated: expected {expected} bytes, got {total}"
            )));
        }

        let actual_digest: [u8; 32] = hasher.finalize().into();
        let actual_id = ObjectId::new(actual_digest);
        if actual_id != object_id {
            return Err(KataError::Validation(format!(
                "presigned R2 GET {object_id_hex} SHA-256 mismatch: got {actual_id}"
            )));
        }
        Ok(out)
    }
}

impl MemberStore for PresignedR2CallbackMemberStore {
    async fn put_member<B: CallbackBridge>(
        &self,
        bridge: &mut B,
        bytes: Vec<u8>,
    ) -> Result<ObjectId, KataError> {
        let size_bytes = bytes.len() as u64;
        if size_bytes > self.max_member_bytes {
            return Err(KataError::Validation(format!(
                "presigned R2 PUT size {size_bytes} exceeds max {} bytes",
                self.max_member_bytes
            )));
        }
        let digest: [u8; 32] = Sha256::digest(&bytes).into();
        let object_id = ObjectId::new(digest);
        let object_id_hex = object_id.to_string();

        match bridge
            .exchange(CallbackRequest::RequestPresignedPut {
                object_id: object_id_hex.clone(),
                size_bytes,
            })
            .await?
        {
            CallbackResponse::AlreadyPresent {
                object_id: returned_id,
            } => {
                if !returned_id.eq_ignore_ascii_case(&object_id_hex) {
                    return Err(KataError::Protocol(format!(
                        "AlreadyPresent object_id {returned_id:?} does not match {object_id_hex}"
                    )));
                }
                Ok(object_id)
            }
            CallbackResponse::PresignedPut { transfer } => {
                self.upload_presigned_put(object_id, &object_id_hex, size_bytes, bytes, &transfer)
                    .await?;
                match bridge
                    .exchange(CallbackRequest::CommitPresignedPut {
                        object_id: object_id_hex.clone(),
                        size_bytes,
                    })
                    .await?
                {
                    CallbackResponse::PresignedPutCommitted {
                        object_id: committed_id,
                    } => {
                        if !committed_id.eq_ignore_ascii_case(&object_id_hex) {
                            return Err(KataError::Protocol(format!(
                                "PresignedPutCommitted object_id {committed_id:?} does not match {object_id_hex}"
                            )));
                        }
                        Ok(object_id)
                    }
                    CallbackResponse::Err { error } => Err(KataError::from(error)),
                    other => Err(KataError::Protocol(format!(
                        "unexpected callback reply for CommitPresignedPut: {other:?}"
                    ))),
                }
            }
            CallbackResponse::Err { error } => Err(KataError::from(error)),
            other => Err(KataError::Protocol(format!(
                "unexpected callback reply for RequestPresignedPut: {other:?}"
            ))),
        }
    }

    async fn load_member<B: CallbackBridge>(
        &self,
        bridge: &mut B,
        object_id: ObjectId,
        size_bytes: u64,
    ) -> Result<Vec<u8>, KataError> {
        self.load_member_optional_size(bridge, object_id, Some(size_bytes))
            .await
    }
}

/// RPC server wrapping one or more named [`EffectsRepoTarget`] repositories.
pub struct EffectsRpcServer {
    repos: BTreeMap<String, EffectsRepoTarget>,
    default_repo: Option<String>,
    config: EffectsRpcServerConfig,
}

impl EffectsRpcServer {
    /// Create a single-repository RPC server registered under `"default"`.
    /// Normalizes allowed public keys to lowercase hex.
    #[must_use]
    pub fn new(
        provider: Arc<dyn ExecutionWorkspaceProvider>,
        forge: Option<Arc<dyn Forge>>,
        config: EffectsRpcServerConfig,
    ) -> Self {
        let mut repos = BTreeMap::new();
        repos.insert(
            DEFAULT_EFFECTS_REPO.to_owned(),
            EffectsRepoTarget { provider, forge },
        );
        Self::multi_repo(repos, Some(DEFAULT_EFFECTS_REPO.to_owned()), config)
            .expect("single-repo EffectsRpcServer registration is always valid")
    }

    /// Create a multi-repository RPC server routing signed requests by their
    /// authenticated `repo` name (falling back to `default_repo` when `None`).
    ///
    /// # Errors
    ///
    /// Refuses an empty repository map, blank repository names, or a
    /// `default_repo` that does not name a registered repository.
    pub fn multi_repo(
        repos: BTreeMap<String, EffectsRepoTarget>,
        default_repo: Option<String>,
        mut config: EffectsRpcServerConfig,
    ) -> Result<Self, KataError> {
        if repos.is_empty() {
            return Err(KataError::Config(
                "effects rpc server requires at least one mounted repository".to_owned(),
            ));
        }
        for name in repos.keys() {
            if name.trim().is_empty() || name.contains('\n') {
                return Err(KataError::Config(format!(
                    "invalid effects repository name {name:?}"
                )));
            }
        }
        let resolved_default = match default_repo {
            Some(name) => {
                if !repos.contains_key(&name) {
                    return Err(KataError::Config(format!(
                        "default effects repository {name:?} is not in configured repos: {:?}",
                        repos.keys().collect::<Vec<_>>()
                    )));
                }
                Some(name)
            }
            None if repos.len() == 1 => repos.keys().next().cloned(),
            None => None,
        };
        config.allowed_control_pubkeys_hex = config
            .allowed_control_pubkeys_hex
            .into_iter()
            .map(|k| k.to_ascii_lowercase())
            .collect();
        Ok(Self {
            repos,
            default_repo: resolved_default,
            config,
        })
    }

    fn resolve_target_repo(
        &self,
        requested: Option<&str>,
    ) -> Result<&EffectsRepoTarget, KataError> {
        if let Some(name) = requested {
            self.repos.get(name).ok_or_else(|| {
                KataError::Validation(format!(
                    "unknown effects repository {name:?}; configured repositories: {:?}",
                    self.repos.keys().collect::<Vec<_>>()
                ))
            })
        } else {
            let default_name = self.default_repo.as_deref().ok_or_else(|| {
                KataError::Validation(format!(
                    "multi-repo kata-effects requires an explicit target repository name \
                     (no default configured); configured repositories: {:?}",
                    self.repos.keys().collect::<Vec<_>>()
                ))
            })?;
            self.repos.get(default_name).ok_or_else(|| {
                KataError::Internal(format!(
                    "configured default effects repository {default_name:?} missing"
                ))
            })
        }
    }

    /// Serve connections from a bound [`UnixListener`] until `shutdown` fires or
    /// `idle_timeout` elapses with zero active requests.
    pub async fn serve_unix_listener(
        self: Arc<Self>,
        listener: UnixListener,
        mut shutdown: watch::Receiver<bool>,
    ) -> std::io::Result<()> {
        let inflight = Arc::new(AtomicUsize::new(0));
        loop {
            let idle = self.config.idle_timeout;
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                accept_res = listener.accept() => {
                    let (stream, _addr) = accept_res?;
                    let server = Arc::clone(&self);
                    let inflight_guard = Arc::clone(&inflight);
                    inflight_guard.fetch_add(1, Ordering::SeqCst);
                    tokio::spawn(async move {
                        if let Err(err) = server.handle_stream(stream).await {
                            tracing::debug!(error = %err, "effects rpc unix connection ended");
                        }
                        inflight_guard.fetch_sub(1, Ordering::SeqCst);
                    });
                }
                () = async {
                    match idle {
                        Some(dur) => tokio::time::sleep(dur).await,
                        None => std::future::pending().await,
                    }
                } => {
                    if inflight.load(Ordering::SeqCst) == 0 {
                        tracing::info!("kata-effects idle timeout reached; exiting cleanly");
                        break;
                    }
                }
            }
        }
        Ok(())
    }

    /// Serve connections from a bound [`TcpListener`] until `shutdown` fires or
    /// `idle_timeout` elapses with zero active requests.
    pub async fn serve_tcp_listener(
        self: Arc<Self>,
        listener: TcpListener,
        mut shutdown: watch::Receiver<bool>,
    ) -> std::io::Result<()> {
        let inflight = Arc::new(AtomicUsize::new(0));
        loop {
            let idle = self.config.idle_timeout;
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                accept_res = listener.accept() => {
                    let (stream, _addr) = accept_res?;
                    let server = Arc::clone(&self);
                    let inflight_guard = Arc::clone(&inflight);
                    inflight_guard.fetch_add(1, Ordering::SeqCst);
                    tokio::spawn(async move {
                        if let Err(err) = server.handle_stream(stream).await {
                            tracing::debug!(error = %err, "effects rpc tcp connection ended");
                        }
                        inflight_guard.fetch_sub(1, Ordering::SeqCst);
                    });
                }
                () = async {
                    match idle {
                        Some(dur) => tokio::time::sleep(dur).await,
                        None => std::future::pending().await,
                    }
                } => {
                    if inflight.load(Ordering::SeqCst) == 0 {
                        tracing::info!("kata-effects idle timeout reached; exiting cleanly");
                        break;
                    }
                }
            }
        }
        Ok(())
    }

    /// Verify and execute one signed RPC envelope using the inline base64
    /// member callback store (local Unix/TCP socket mode for native
    /// `kata-control` without R2).
    pub(crate) async fn execute_signed_envelope<B: CallbackBridge>(
        &self,
        envelope: SignedRequestEnvelope,
        callbacks: &mut B,
    ) -> Result<(ServerFrame, Option<&'static str>, Option<String>), KataError> {
        self.execute_signed_envelope_with_member_store(
            envelope,
            callbacks,
            &InlineCallbackMemberStore,
        )
        .await
    }

    /// Verify and execute one signed RPC envelope, routing member blob
    /// callbacks through `member_store` (`InlineCallbackMemberStore` on local
    /// sockets; `PresignedR2CallbackMemberStore` unconditionally on outbound
    /// `--control-url` WSS tunnels) and non-member callbacks through `callbacks`.
    pub(crate) async fn execute_signed_envelope_with_member_store<
        B: CallbackBridge,
        M: MemberStore,
    >(
        &self,
        envelope: SignedRequestEnvelope,
        callbacks: &mut B,
        member_store: &M,
    ) -> Result<(ServerFrame, Option<&'static str>, Option<String>), KataError> {
        let now_ms = unix_now_ms();
        let (repo_name, request) =
            match envelope.verify_and_decode(now_ms, self.config.max_auth_skew_ms) {
                Ok((pubkey_hex, repo_name, req)) => {
                    if !self
                        .config
                        .allowed_control_pubkeys_hex
                        .contains(&pubkey_hex)
                    {
                        let err = KataError::Authentication(format!(
                            "control pubkey {pubkey_hex} is not authorized for kata-effects"
                        ));
                        return Ok((
                            ServerFrame::FinalErr(WireRpcError::Kata(WireKataError::from(&err))),
                            None,
                            None,
                        ));
                    }
                    (repo_name, req)
                }
                Err(err) => {
                    return Ok((
                        ServerFrame::FinalErr(WireRpcError::Kata(WireKataError::from(&err))),
                        None,
                        None,
                    ));
                }
            };

        if matches!(request, EffectsRpcRequest::ListRepos) {
            let repos = self.repos.keys().cloned().collect();
            return Ok((
                ServerFrame::FinalOk(Box::new(EffectsRpcResponse::Repos { repos })),
                Some("list_repos"),
                repo_name,
            ));
        }

        let target = match self.resolve_target_repo(repo_name.as_deref()) {
            Ok(target) => target,
            Err(err) => {
                return Ok((
                    ServerFrame::FinalErr(WireRpcError::Kata(WireKataError::from(&err))),
                    Some(request.method_name()),
                    repo_name,
                ));
            }
        };

        let (cb_req_tx, mut cb_req_rx) = mpsc::unbounded_channel::<DispatchCallback>();
        let provider = Arc::clone(&target.provider);
        let forge = target.forge.clone();

        let method = request.method_name();
        let mut exec_handle = tokio::task::spawn_blocking(move || {
            dispatch_blocking(provider.as_ref(), forge.as_deref(), request, &cb_req_tx)
        });

        let final_result = loop {
            tokio::select! {
                res = &mut exec_handle => {
                    break res.map_err(|err| KataError::Internal(format!("effects rpc worker join: {err}")))?;
                }
                maybe_cb = cb_req_rx.recv() => {
                    let Some(op) = maybe_cb else {
                        // Channel closed — wait for exec_handle to finish.
                        break exec_handle.await.map_err(|err| KataError::Internal(format!("effects rpc worker join: {err}")))?;
                    };
                    match op {
                        DispatchCallback::Raw { req, reply_tx } => {
                            let cb_reply = callbacks.exchange(req).await?;
                            let _ = reply_tx.send(cb_reply);
                        }
                        DispatchCallback::PutMember { bytes, reply_tx } => {
                            let res = member_store.put_member(callbacks, bytes).await;
                            let _ = reply_tx.send(res);
                        }
                        DispatchCallback::LoadMember {
                            object_id,
                            size_bytes,
                            reply_tx,
                        } => {
                            let res = member_store
                                .load_member(callbacks, object_id, size_bytes)
                                .await;
                            let _ = reply_tx.send(res);
                        }
                    }
                }
            }
        };

        let final_frame = match final_result {
            Ok(resp) => ServerFrame::FinalOk(Box::new(resp)),
            Err(err) => ServerFrame::FinalErr(err),
        };
        Ok((final_frame, Some(method), repo_name))
    }

    async fn handle_stream<S>(&self, mut stream: S) -> Result<(), KataError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let envelope: SignedRequestEnvelope = read_frame_async(&mut stream).await?;
        let started = std::time::Instant::now();
        let mut bridge = StreamCallbackBridge {
            stream: &mut stream,
        };
        let (final_frame, method, repo_name) =
            self.execute_signed_envelope(envelope, &mut bridge).await?;

        // The effect has run; a client that timed out (or vanished) never
        // learns its outcome, and must reconcile it (ADR 0002).
        if let Err(err) = write_frame_async(&mut stream, &final_frame).await {
            let outcome = match final_frame {
                ServerFrame::FinalOk(_) => "ok",
                ServerFrame::FinalErr(_) => "err",
                ServerFrame::Callback(_) => "callback",
            };
            if matches!(err, KataError::Io(_)) {
                tracing::warn!(
                    method = method.unwrap_or("auth"),
                    repo = ?repo_name,
                    outcome,
                    elapsed_ms = started.elapsed().as_millis(),
                    error = %err,
                    "kata-effects rpc finished after client disconnected"
                );
            } else {
                tracing::warn!(
                    method = method.unwrap_or("auth"),
                    repo = ?repo_name,
                    outcome,
                    elapsed_ms = started.elapsed().as_millis(),
                    error = %err,
                    "kata-effects rpc finished but response frame could not be written"
                );
            }
            return Err(err);
        }
        Ok(())
    }
}

enum DispatchCallback {
    Raw {
        req: CallbackRequest,
        reply_tx: std_mpsc::SyncSender<CallbackResponse>,
    },
    PutMember {
        bytes: Vec<u8>,
        reply_tx: std_mpsc::SyncSender<Result<ObjectId, KataError>>,
    },
    LoadMember {
        object_id: ObjectId,
        size_bytes: u64,
        reply_tx: std_mpsc::SyncSender<Result<Vec<u8>, KataError>>,
    },
}

type CallbackTx = mpsc::UnboundedSender<DispatchCallback>;

fn invoke_callback(
    cb_tx: &CallbackTx,
    req: CallbackRequest,
) -> Result<CallbackResponse, KataError> {
    let (reply_tx, reply_rx) = std_mpsc::sync_channel(1);
    cb_tx
        .send(DispatchCallback::Raw { req, reply_tx })
        .map_err(|_| KataError::Network("effects rpc callback channel closed".to_owned()))?;
    reply_rx
        .recv()
        .map_err(|_| KataError::Network("effects rpc callback reply dropped".to_owned()))
}

fn invoke_put_member(cb_tx: &CallbackTx, bytes: &[u8]) -> Result<ObjectId, KataError> {
    let (reply_tx, reply_rx) = std_mpsc::sync_channel(1);
    cb_tx
        .send(DispatchCallback::PutMember {
            bytes: bytes.to_vec(),
            reply_tx,
        })
        .map_err(|_| KataError::Network("effects rpc callback channel closed".to_owned()))?;
    reply_rx
        .recv()
        .map_err(|_| KataError::Network("effects rpc put_member reply dropped".to_owned()))?
}

fn invoke_load_member(
    cb_tx: &CallbackTx,
    object_id: ObjectId,
    size_bytes: u64,
) -> Result<Vec<u8>, KataError> {
    let (reply_tx, reply_rx) = std_mpsc::sync_channel(1);
    cb_tx
        .send(DispatchCallback::LoadMember {
            object_id,
            size_bytes,
            reply_tx,
        })
        .map_err(|_| KataError::Network("effects rpc callback channel closed".to_owned()))?;
    reply_rx
        .recv()
        .map_err(|_| KataError::Network("effects rpc load_member reply dropped".to_owned()))?
}

fn map_kata_err(err: &KataError) -> WireRpcError {
    WireRpcError::Kata(WireKataError::from(err))
}

#[allow(clippy::too_many_lines)]
fn dispatch_blocking(
    provider: &dyn ExecutionWorkspaceProvider,
    forge: Option<&dyn Forge>,
    request: EffectsRpcRequest,
    cb_tx: &CallbackTx,
) -> Result<EffectsRpcResponse, WireRpcError> {
    match request {
        EffectsRpcRequest::Ping => Ok(EffectsRpcResponse::Pong {
            protocol_version: EFFECTS_RPC_PROTOCOL_VERSION,
        }),
        EffectsRpcRequest::ListRepos => Err(WireRpcError::Kata(WireKataError::from(
            &KataError::Internal("ListRepos handled before target dispatch".to_owned()),
        ))),
        EffectsRpcRequest::Backend => Ok(EffectsRpcResponse::Backend {
            backend: provider.backend(),
        }),
        EffectsRpcRequest::PromotionSnapshotsDirty => Ok(EffectsRpcResponse::Bool {
            value: provider.promotion_snapshots_dirty(),
        }),
        EffectsRpcRequest::ResolveTarget {
            execution_id,
            spec,
            use_server_forge,
        } => {
            let target = provider
                .resolve_target(
                    execution_id,
                    &spec,
                    if use_server_forge { forge } else { None },
                )
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::ExecutionTarget { target })
        }
        EffectsRpcRequest::ReleaseTargetPins { execution_id } => {
            provider
                .release_target_pins(execution_id)
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::Unit)
        }
        EffectsRpcRequest::SweepTargetPins => {
            let sweep = provider
                .sweep_target_pins(&|execution_id| match invoke_callback(
                    cb_tx,
                    CallbackRequest::ClassifyTargetPin { execution_id },
                ) {
                    Ok(CallbackResponse::TargetPin { claim }) => claim,
                    _ => kata_effects_contract::TargetPinClaim::Owned(None),
                })
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::TargetPinSweep { sweep })
        }
        EffectsRpcRequest::CreateWorkspace { key, target } => {
            let handle = provider
                .create_workspace(&key, &target)
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::WorkspaceHandle { handle })
        }
        EffectsRpcRequest::RefuseUnsupportedRepositoryFeatures { handle } => {
            provider
                .refuse_unsupported_repository_features(&handle)
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::Unit)
        }
        EffectsRpcRequest::CommittedBaseTree { handle, bounds } => {
            let mut put_member =
                |bytes: &[u8]| -> Result<ObjectId, KataError> { invoke_put_member(cb_tx, bytes) };
            let tree = provider
                .committed_base_tree(&handle, bounds, &mut put_member)
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::CommittedBaseTree { tree })
        }
        EffectsRpcRequest::CommittedBaseGitHistory {
            handle,
            target,
            history_depth,
            history_bytes_ceiling,
        } => {
            let mut put_member =
                |bytes: &[u8]| -> Result<ObjectId, KataError> { invoke_put_member(cb_tx, bytes) };
            let view = provider
                .committed_base_git_history(
                    &handle,
                    &target,
                    history_depth,
                    history_bytes_ceiling,
                    &mut put_member,
                )
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::CommittedBaseGitView { view })
        }
        EffectsRpcRequest::LookupWorkspace { key } => {
            let handle = provider
                .lookup_workspace(&key)
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::OptionalWorkspaceHandle { handle })
        }
        EffectsRpcRequest::WorkspaceStatus { key } => {
            let status = provider
                .workspace_status(&key)
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::OptionalWorkspaceStatus { status })
        }
        EffectsRpcRequest::RemoveWorkspace { key } => {
            provider
                .remove_workspace(&key)
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::Unit)
        }
        EffectsRpcRequest::ReapTerminalWorkspaces { policy } => {
            let count = provider
                .reap_terminal_workspaces(policy, &|execution_id| match invoke_callback(
                    cb_tx,
                    CallbackRequest::ClassifyLiveness { execution_id },
                ) {
                    Ok(CallbackResponse::Liveness { liveness }) => liveness,
                    _ => kata_effects_contract::ExecutionLiveness::Live,
                })
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::Usize { value: count })
        }
        EffectsRpcRequest::PromoteWorkspace {
            key,
            pin,
            landing_branch,
        } => {
            let promoted = provider
                .promote_workspace(&key, &pin, landing_branch.as_deref())
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::PromotedWorkspace { promoted })
        }
        EffectsRpcRequest::ParkWorkspace { key, label } => {
            let parked = provider
                .park_workspace(&key, label.as_deref())
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::ParkedWorkspace { parked })
        }
        EffectsRpcRequest::ParkedRefName { key, label } => {
            let value = provider.parked_ref_name(&key, label.as_deref());
            Ok(EffectsRpcResponse::String { value })
        }
        EffectsRpcRequest::LookupParkedWorkspace { key, ref_name } => {
            let parked = provider
                .lookup_parked_workspace(&key, &ref_name)
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::OptionalParkedWorkspace { parked })
        }
        EffectsRpcRequest::LookupPromotedWorkspace {
            key,
            base_ref,
            candidate_commit_sha,
        } => {
            let promoted = provider
                .lookup_promoted_workspace(&key, &base_ref, &candidate_commit_sha)
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::OptionalPromotedWorkspace { promoted })
        }
        EffectsRpcRequest::ApplyWorkDelta {
            handle,
            expected_wc_commit,
            delta,
            effect_tag,
        } => {
            let members = |object_id: ObjectId, size_bytes: u64| -> Result<Vec<u8>, KataError> {
                invoke_load_member(cb_tx, object_id, size_bytes)
            };
            let applied = provider
                .apply_work_delta(&handle, &expected_wc_commit, &delta, &members, &effect_tag)
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::AppliedCandidate { applied })
        }
        EffectsRpcRequest::ClassifyWorkApply {
            handle,
            recorded_head_commit,
            effect_tag,
            delta,
            since_ms,
        } => {
            let state = provider
                .classify_work_apply(
                    &handle,
                    &recorded_head_commit,
                    &effect_tag,
                    &delta,
                    since_ms,
                )
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::WorkApplyState { state })
        }
        EffectsRpcRequest::RepairStaleCheckout { handle } => {
            provider
                .repair_stale_checkout(&handle)
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::Unit)
        }
        EffectsRpcRequest::CommitWorkspaceEffect {
            key,
            expected_wc_commit,
            effect_tag,
        } => {
            let committed = provider
                .commit_workspace_effect(&key, &expected_wc_commit, &effect_tag)
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::CommittedEffect { committed })
        }
        EffectsRpcRequest::ParkWorkspaceEffect {
            key,
            expected_wc_commit,
            delivered_commit,
            effect_tag,
        } => {
            let parked = provider
                .park_workspace_effect(&key, &expected_wc_commit, &delivered_commit, &effect_tag)
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::ParkedWorkspace { parked })
        }
        EffectsRpcRequest::PromoteWorkspaceEffect {
            key,
            pin,
            expected_wc_commit,
            delivered_commit,
            effect_tag,
            landing_branch,
        } => {
            let promoted = provider
                .promote_workspace_effect(
                    &key,
                    &pin,
                    &expected_wc_commit,
                    &delivered_commit,
                    &effect_tag,
                    landing_branch.as_deref(),
                )
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::PromotedWorkspace { promoted })
        }
        EffectsRpcRequest::WorkspaceEffectDeliveredCommit {
            op,
            candidate_commit,
            committed_commit,
        } => {
            let value = provider
                .workspace_effect_delivered_commit(op, &candidate_commit, &committed_commit)
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::String { value })
        }
        EffectsRpcRequest::RequireCleanRecordedCandidate {
            key,
            expected_wc_commit,
        } => {
            let status = provider
                .require_clean_recorded_candidate(&key, &expected_wc_commit)
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::WorkspaceStatus { status })
        }
        EffectsRpcRequest::ClassifyWorkspaceEffect {
            key,
            handle,
            op,
            recorded_candidate,
            delivered_commit,
            landing_branch,
        } => {
            let class = provider
                .classify_workspace_effect(
                    &key,
                    handle.as_ref(),
                    op,
                    &recorded_candidate,
                    &delivered_commit,
                    landing_branch.as_deref(),
                )
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::WorkspaceEffectClass { class })
        }
        EffectsRpcRequest::EnsureWorkspaceRef {
            key,
            ref_name,
            commit_sha,
            effect_tag,
        } => {
            provider
                .ensure_workspace_ref(&key, &ref_name, &commit_sha, &effect_tag)
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::Unit)
        }
        EffectsRpcRequest::TeardownWorkspaceEffect { key, effect_tag } => {
            provider
                .teardown_workspace_effect(&key, &effect_tag)
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::Unit)
        }
        EffectsRpcRequest::WriteWorkspaceEffectForgeRef {
            key,
            branch,
            expected_wc_commit,
            delivered_commit,
            effect_tag,
        } => {
            provider
                .write_workspace_effect_forge_ref(
                    &key,
                    &branch,
                    &expected_wc_commit,
                    &delivered_commit,
                    &effect_tag,
                )
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::Unit)
        }
        EffectsRpcRequest::PushWorkspaceEffectRefExpecting {
            remote,
            branch,
            commit,
            expected_remote,
        } => {
            provider
                .push_workspace_effect_ref_expecting(
                    &remote,
                    &branch,
                    &commit,
                    expected_remote.as_deref(),
                )
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::Unit)
        }
        EffectsRpcRequest::ParkWorkspaceRecorded {
            key,
            label,
            expected_wc_commit,
        } => {
            let parked = provider
                .park_workspace_recorded(&key, label.as_deref(), &expected_wc_commit)
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::ParkedWorkspace { parked })
        }
        EffectsRpcRequest::RecordedWorkspaceStatus { key } => {
            let status = provider
                .recorded_workspace_status(&key)
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::OptionalRecordedWorkspaceStatus { status })
        }
        EffectsRpcRequest::RecordedCommitDiff {
            base_commit,
            head_commit,
        } => {
            let changes = provider
                .recorded_commit_diff(&base_commit, &head_commit)
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::RecordedPathChanges { changes })
        }
        EffectsRpcRequest::RecordedCommitTextDiff {
            base_commit,
            head_commit,
            max_bytes,
            path,
        } => {
            let diff = provider
                .recorded_commit_text_diff(&base_commit, &head_commit, max_bytes, path.as_deref())
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::RecordedTextDiff { diff })
        }
        EffectsRpcRequest::WorkspaceEffectCandidateCommit { key } => {
            let value = provider
                .workspace_effect_candidate_commit(&key)
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::OptionalString { value })
        }
        EffectsRpcRequest::CommitTreeId { commit_sha } => {
            let value = provider
                .commit_tree_id(&commit_sha)
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::String { value })
        }
        EffectsRpcRequest::WorkspaceEffectCandidateTree { key } => {
            let value = provider
                .workspace_effect_candidate_tree(&key)
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::OptionalString { value })
        }
        EffectsRpcRequest::ForgeExportRemote { branch } => {
            let value = provider
                .forge_export_remote(&branch)
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::String { value })
        }
        EffectsRpcRequest::ForgeExportRepository { remote } => {
            let value = provider
                .forge_export_repository(&remote)
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::String { value })
        }
        EffectsRpcRequest::ForgeRemoteHead {
            remote,
            branch,
            timeout_ms,
        } => {
            let value = provider
                .forge_remote_head(&remote, &branch, Duration::from_millis(timeout_ms))
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::OptionalString { value })
        }
        EffectsRpcRequest::QueryRevset {
            worktree,
            revset,
            limit,
        } => {
            let result = provider
                .query_revset(&worktree, &revset, limit)
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::RevsetQueryResult { result })
        }
        EffectsRpcRequest::ForgeCreatePullRequest { spec } => {
            let forge = require_forge_kata(forge)?;
            let receipt = forge
                .create_pull_request(&spec)
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::PullRequestReceipt { receipt })
        }
        EffectsRpcRequest::ForgeConfirmRepository { repository } => {
            let forge = require_forge_kata(forge)?;
            forge
                .confirm_repository(&repository)
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::Unit)
        }
        EffectsRpcRequest::ForgeFindOpenPr {
            repository,
            head,
            base,
        } => {
            let forge = require_forge_kata(forge)?;
            let receipt = forge
                .find_open_pr(&repository, &head, &base)
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::OptionalPullRequestReceipt { receipt })
        }
        EffectsRpcRequest::ForgeFindMarkedPullRequest {
            repository,
            head,
            marker,
        } => {
            let forge = require_forge_kata(forge)?;
            let marked = forge
                .find_marked_pull_request(&repository, &head, &marker)
                .map_err(|e| map_kata_err(&e))?;
            Ok(EffectsRpcResponse::MarkedPullRequest { marked })
        }
        EffectsRpcRequest::ForgeResolvePullRequest { number, bound_ms } => {
            let forge = require_forge_target(forge)?;
            let pr = forge
                .resolve_pull_request(number, Duration::from_millis(bound_ms))
                .map_err(|r| WireRpcError::TargetRefusal(WireTargetRefusal::from(&r)))?;
            Ok(EffectsRpcResponse::ForgePullRequest { pr })
        }
        EffectsRpcRequest::ForgeRepositoryUrl { bound_ms } => {
            let forge = require_forge_target(forge)?;
            let value = forge
                .repository_url(Duration::from_millis(bound_ms))
                .map_err(|r| WireRpcError::TargetRefusal(WireTargetRefusal::from(&r)))?;
            Ok(EffectsRpcResponse::String { value })
        }
    }
}

fn require_forge_kata(forge: Option<&dyn Forge>) -> Result<&dyn Forge, WireRpcError> {
    forge.ok_or_else(|| {
        map_kata_err(&KataError::Validation(
            "kata-effects has no forge configured".to_owned(),
        ))
    })
}

fn require_forge_target(forge: Option<&dyn Forge>) -> Result<&dyn Forge, WireRpcError> {
    forge.ok_or_else(|| {
        WireRpcError::TargetRefusal(WireTargetRefusal {
            code: TARGET_FORGE_UNAVAILABLE.to_owned(),
            message: format!("{TARGET_FORGE_UNAVAILABLE}: kata-effects has no forge configured"),
        })
    })
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, AtomicUsize};

    use axum::Router;
    use axum::body::Bytes;
    use axum::extract::{Path as AxumPath, State};
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::put;
    use kata_content_contract::{CONTENT_PROTOCOL_VERSION, HEADER_AMZ_CONTENT_SHA256};
    use kata_types::cache::CasAddress;
    use parking_lot::Mutex;

    use super::*;

    #[derive(Default)]
    struct MockR2State {
        objects: Mutex<HashMap<String, Vec<u8>>>,
        put_count: AtomicUsize,
        get_count: AtomicUsize,
        reject_puts: AtomicBool,
        tamper_gets: AtomicBool,
        truncate_gets: AtomicBool,
        last_put_headers: Mutex<BTreeMap<String, String>>,
        last_get_headers: Mutex<BTreeMap<String, String>>,
    }

    async fn mock_r2_put(
        State(state): State<Arc<MockR2State>>,
        AxumPath(oid): AxumPath<String>,
        headers: HeaderMap,
        body: Bytes,
    ) -> StatusCode {
        state.put_count.fetch_add(1, Ordering::SeqCst);
        let mut recorded = BTreeMap::new();
        for (k, v) in &headers {
            if let Ok(s) = v.to_str() {
                recorded.insert(k.as_str().to_ascii_lowercase(), s.to_owned());
            }
        }
        *state.last_put_headers.lock() = recorded;
        if state.reject_puts.load(Ordering::SeqCst) {
            return StatusCode::FORBIDDEN;
        }
        // Validate R2-style signed headers when present.
        let Some(cl) = headers
            .get(axum::http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<usize>().ok())
        else {
            return StatusCode::LENGTH_REQUIRED;
        };
        if cl != body.len() {
            return StatusCode::BAD_REQUEST;
        }
        let actual_sha = hex::encode(Sha256::digest(&body));
        let signed_sha = headers
            .get(HEADER_AMZ_CONTENT_SHA256)
            .and_then(|v| v.to_str().ok());
        if signed_sha != Some(actual_sha.as_str()) || actual_sha != oid {
            return StatusCode::BAD_REQUEST;
        }
        state.objects.lock().insert(oid, body.to_vec());
        StatusCode::OK
    }

    async fn mock_r2_get(
        State(state): State<Arc<MockR2State>>,
        AxumPath(oid): AxumPath<String>,
        headers: HeaderMap,
    ) -> Result<Vec<u8>, StatusCode> {
        state.get_count.fetch_add(1, Ordering::SeqCst);
        let mut recorded = BTreeMap::new();
        for (k, v) in &headers {
            if let Ok(s) = v.to_str() {
                recorded.insert(k.as_str().to_ascii_lowercase(), s.to_owned());
            }
        }
        *state.last_get_headers.lock() = recorded;
        let Some(mut data) = state.objects.lock().get(&oid).cloned() else {
            return Err(StatusCode::NOT_FOUND);
        };
        if state.truncate_gets.load(Ordering::SeqCst) && !data.is_empty() {
            data.pop();
        } else if state.tamper_gets.load(Ordering::SeqCst) && !data.is_empty() {
            data[0] ^= 0xff;
        }
        Ok(data)
    }

    async fn spawn_mock_r2() -> (String, Arc<MockR2State>, tokio::task::JoinHandle<()>) {
        let state = Arc::new(MockR2State::default());
        let app = Router::new()
            .route("/r2/cas/{oid}", put(mock_r2_put).get(mock_r2_get))
            .with_state(Arc::clone(&state));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://{addr}"), state, task)
    }

    struct RecordingBridge {
        r2_base: String,
        r2_state: Arc<MockR2State>,
        seen_requests: Vec<CallbackRequest>,
        seen_json: Vec<String>,
    }

    impl CallbackBridge for RecordingBridge {
        async fn exchange(&mut self, req: CallbackRequest) -> Result<CallbackResponse, KataError> {
            self.seen_json.push(serde_json::to_string(&req).unwrap());
            self.seen_requests.push(req.clone());
            match req {
                CallbackRequest::RequestPresignedPut {
                    object_id,
                    size_bytes,
                } => {
                    if self.r2_state.objects.lock().contains_key(&object_id) {
                        return Ok(CallbackResponse::AlreadyPresent { object_id });
                    }
                    let oid_bytes: [u8; 32] = hex::decode(&object_id).unwrap().try_into().unwrap();
                    let mut required_headers = BTreeMap::new();
                    required_headers.insert("content-length".to_owned(), size_bytes.to_string());
                    required_headers
                        .insert(HEADER_AMZ_CONTENT_SHA256.to_owned(), object_id.clone());
                    required_headers.insert("x-kata-signed-test".to_owned(), "put-ok".to_owned());
                    Ok(CallbackResponse::PresignedPut {
                        transfer: PresignedTransfer {
                            protocol_version: CONTENT_PROTOCOL_VERSION,
                            method: TransferMethod::Put,
                            url: format!(
                                "{}/r2/cas/{object_id}?X-Amz-Signature=mock",
                                self.r2_base
                            ),
                            required_headers,
                            expected_address: CasAddress::sha256(ObjectId::new(oid_bytes)),
                            expected_size_bytes: size_bytes,
                            expires_at_unix: 1_900_000_000,
                        },
                    })
                }
                CallbackRequest::CommitPresignedPut {
                    object_id,
                    size_bytes,
                } => {
                    // Simulate ControlDO zero-body HEAD verification against R2.
                    let exists = self
                        .r2_state
                        .objects
                        .lock()
                        .get(&object_id)
                        .is_some_and(|b| b.len() as u64 == size_bytes);
                    if exists {
                        Ok(CallbackResponse::PresignedPutCommitted { object_id })
                    } else {
                        Ok(CallbackResponse::Err {
                            error: WireKataError {
                                kind: "storage".to_owned(),
                                message: format!("HEAD verification failed for {object_id}"),
                            },
                        })
                    }
                }
                CallbackRequest::RequestPresignedGet {
                    object_id,
                    size_bytes,
                } => {
                    let oid_bytes: [u8; 32] = hex::decode(&object_id).unwrap().try_into().unwrap();
                    let mut required_headers = BTreeMap::new();
                    required_headers.insert("x-kata-signed-get".to_owned(), "get-ok".to_owned());
                    Ok(CallbackResponse::PresignedGet {
                        transfer: PresignedTransfer {
                            protocol_version: CONTENT_PROTOCOL_VERSION,
                            method: TransferMethod::Get,
                            url: format!(
                                "{}/r2/cas/{object_id}?X-Amz-Signature=mock",
                                self.r2_base
                            ),
                            required_headers,
                            expected_address: CasAddress::sha256(ObjectId::new(oid_bytes)),
                            expected_size_bytes: size_bytes.unwrap_or(0),
                            expires_at_unix: 1_900_000_000,
                        },
                    })
                }
                other => panic!("unexpected inline callback in presigned mode: {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn presigned_r2_member_store_put_signed_headers_dedup_and_commit_refusal() {
        let (r2_base, r2_state, server_task) = spawn_mock_r2().await;
        let store = PresignedR2CallbackMemberStore::new().expect("init presigned store");
        let mut bridge = RecordingBridge {
            r2_base,
            r2_state: Arc::clone(&r2_state),
            seen_requests: Vec::new(),
            seen_json: Vec::new(),
        };

        // Multi-chunk (>128 KiB) streaming PUT exercises chunked streaming with exact Content-Length.
        let payload: Vec<u8> = (0u32..(150 * 1024))
            .map(|i| u8::try_from(i % 251).unwrap())
            .collect();
        let expected_oid = ObjectId::new(Sha256::digest(&payload).into());
        let put_oid = store
            .put_member(&mut bridge, payload.clone())
            .await
            .expect("presigned PUT + commit succeeds");
        assert_eq!(put_oid, expected_oid);
        assert_eq!(r2_state.put_count.load(Ordering::SeqCst), 1);
        assert_eq!(bridge.seen_requests.len(), 2);
        assert!(matches!(
            bridge.seen_requests[0],
            CallbackRequest::RequestPresignedPut { .. }
        ));
        assert!(matches!(
            bridge.seen_requests[1],
            CallbackRequest::CommitPresignedPut { .. }
        ));
        assert!(
            bridge.seen_json.iter().all(|j| !j.contains("bytes_b64")),
            "zero inline bytes_b64 frames may traverse callback channel"
        );
        let headers = r2_state.last_put_headers.lock().clone();
        assert_eq!(
            headers.get("content-length").map(String::as_str),
            Some(payload.len().to_string().as_str())
        );
        assert_eq!(
            headers.get(HEADER_AMZ_CONTENT_SHA256).map(String::as_str),
            Some(expected_oid.to_string().as_str())
        );
        assert_eq!(
            headers.get("x-kata-signed-test").map(String::as_str),
            Some("put-ok")
        );
        assert!(
            !headers.contains_key("transfer-encoding"),
            "R2 PUT with explicit Content-Length must not use chunked Transfer-Encoding: {headers:?}"
        );
        assert!(!headers.contains_key("cf-access-client-id"));
        assert!(!headers.contains_key("cf-access-client-secret"));

        // Second put of the same bytes gets AlreadyPresent -> zero extra HTTP PUT or CommitPresignedPut.
        let dedup_oid = store
            .put_member(&mut bridge, payload)
            .await
            .expect("AlreadyPresent dedup succeeds");
        assert_eq!(dedup_oid, expected_oid);
        assert_eq!(r2_state.put_count.load(Ordering::SeqCst), 1);
        assert_eq!(bridge.seen_requests.len(), 3);
        assert!(matches!(
            bridge.seen_requests[2],
            CallbackRequest::RequestPresignedPut { .. }
        ));

        // Non-2xx R2 PUT fails closed and NEVER sends CommitPresignedPut.
        r2_state.reject_puts.store(true, Ordering::SeqCst);
        let fresh = b"fresh-object-rejected-by-r2".to_vec();
        let err = store
            .put_member(&mut bridge, fresh)
            .await
            .expect_err("non-2xx R2 PUT must fail closed");
        assert!(
            matches!(err, KataError::Network(ref m) if m.contains("403")),
            "{err:?}"
        );
        assert_eq!(bridge.seen_requests.len(), 4);
        assert!(matches!(
            bridge.seen_requests[3],
            CallbackRequest::RequestPresignedPut { .. }
        ));

        server_task.abort();
    }

    #[tokio::test]
    async fn presigned_r2_member_store_load_verifies_sha256_and_refuses_tamper_truncation_and_oversize()
     {
        let (r2_base, r2_state, server_task) = spawn_mock_r2().await;
        let store = PresignedR2CallbackMemberStore::new()
            .expect("init presigned store")
            .with_max_member_bytes(1024);
        let mut bridge = RecordingBridge {
            r2_base,
            r2_state: Arc::clone(&r2_state),
            seen_requests: Vec::new(),
            seen_json: Vec::new(),
        };

        let payload = b"verified-r2-download-payload".to_vec();
        let oid = store
            .put_member(&mut bridge, payload.clone())
            .await
            .expect("seed blob in mock R2");

        // 1. Clean GET succeeds and forwards signed headers.
        let loaded = store
            .load_member(&mut bridge, oid, payload.len() as u64)
            .await
            .expect("presigned GET succeeds");
        assert_eq!(loaded, payload);
        assert_eq!(
            r2_state
                .last_get_headers
                .lock()
                .get("x-kata-signed-get")
                .map(String::as_str),
            Some("get-ok")
        );

        // 2. Tampered bytes (same length, flipped bit) refused fail-closed on SHA-256 mismatch.
        r2_state.tamper_gets.store(true, Ordering::SeqCst);
        let tamper_err = store
            .load_member(&mut bridge, oid, payload.len() as u64)
            .await
            .expect_err("tampered R2 bytes must be refused fail-closed");
        assert!(
            matches!(tamper_err, KataError::Validation(ref m) if m.contains("SHA-256 mismatch")),
            "expected SHA-256 mismatch Validation error, got {tamper_err:?}"
        );
        r2_state.tamper_gets.store(false, Ordering::SeqCst);

        // 3. Truncated body refused fail-closed.
        r2_state.truncate_gets.store(true, Ordering::SeqCst);
        let trunc_err = store
            .load_member(&mut bridge, oid, payload.len() as u64)
            .await
            .expect_err("truncated R2 body must be refused fail-closed");
        assert!(
            matches!(trunc_err, KataError::Validation(_)),
            "expected Validation refusal on truncation, got {trunc_err:?}"
        );
        r2_state.truncate_gets.store(false, Ordering::SeqCst);

        // 4. Oversized request exceeding max_member_bytes refused before network call.
        let get_count_before = r2_state.get_count.load(Ordering::SeqCst);
        let oversize_err = store
            .load_member(&mut bridge, oid, 2048)
            .await
            .expect_err("oversized member must be refused");
        assert!(
            matches!(oversize_err, KataError::Validation(_)),
            "{oversize_err:?}"
        );
        assert_eq!(r2_state.get_count.load(Ordering::SeqCst), get_count_before);

        assert!(
            bridge.seen_json.iter().all(|j| !j.contains("bytes_b64")),
            "zero bytes_b64 frames may traverse callback channel"
        );
        server_task.abort();
    }

    #[tokio::test]
    async fn inline_member_store_chunks_52mib_member_under_max_frame_bytes() {
        use crate::protocol::MAX_FRAME_BYTES;
        // 52 MiB raw base64-expands to ~69.3 MiB > MAX_FRAME_BYTES (64 MiB).
        // Every serialized callback frame must stay strictly <= MAX_FRAME_BYTES.
        struct FrameCheckingBridge {
            max_seen_frame_bytes: usize,
            chunks_seen: usize,
            assembled: Vec<u8>,
            stored: HashMap<ObjectId, Vec<u8>>,
        }

        impl CallbackBridge for FrameCheckingBridge {
            async fn exchange(
                &mut self,
                req: CallbackRequest,
            ) -> Result<CallbackResponse, KataError> {
                let encoded = serde_json::to_vec(&ServerFrame::Callback(req.clone()))
                    .map_err(|e| KataError::Protocol(e.to_string()))?;
                self.max_seen_frame_bytes = self.max_seen_frame_bytes.max(encoded.len());
                if encoded.len() > MAX_FRAME_BYTES {
                    return Err(KataError::Protocol(format!(
                        "effects rpc frame size {} exceeds max {MAX_FRAME_BYTES}",
                        encoded.len()
                    )));
                }
                match req {
                    CallbackRequest::PutMember { bytes_b64 } => {
                        let bytes = BASE64
                            .decode(bytes_b64)
                            .map_err(|e| KataError::Protocol(e.to_string()))?;
                        let oid = ObjectId::new(Sha256::digest(&bytes).into());
                        self.stored.insert(oid, bytes);
                        Ok(CallbackResponse::PutMemberOk { object_id: oid })
                    }
                    CallbackRequest::PutMemberChunk {
                        total_bytes,
                        offset,
                        bytes_b64,
                        is_final,
                    } => {
                        self.chunks_seen += 1;
                        assert_eq!(offset, self.assembled.len() as u64);
                        let bytes = BASE64
                            .decode(bytes_b64)
                            .map_err(|e| KataError::Protocol(e.to_string()))?;
                        self.assembled.extend_from_slice(&bytes);
                        if is_final {
                            assert_eq!(self.assembled.len() as u64, total_bytes);
                            let full = std::mem::take(&mut self.assembled);
                            let oid = ObjectId::new(Sha256::digest(&full).into());
                            self.stored.insert(oid, full);
                            Ok(CallbackResponse::PutMemberOk { object_id: oid })
                        } else {
                            Ok(CallbackResponse::PutMemberChunkOk)
                        }
                    }
                    CallbackRequest::LoadMember { object_id, .. } => {
                        let bytes = self
                            .stored
                            .get(&object_id)
                            .cloned()
                            .ok_or_else(|| KataError::Storage(object_id.to_string()))?;
                        let reply = CallbackResponse::LoadMemberOk {
                            bytes_b64: BASE64.encode(&bytes),
                        };
                        let reply_bytes =
                            serde_json::to_vec(&ClientFrame::CallbackReply(reply.clone()))
                                .map_err(|e| KataError::Protocol(e.to_string()))?;
                        if reply_bytes.len() > MAX_FRAME_BYTES {
                            return Err(KataError::Protocol(format!(
                                "effects rpc reply frame size {} exceeds max {MAX_FRAME_BYTES}",
                                reply_bytes.len()
                            )));
                        }
                        Ok(reply)
                    }
                    CallbackRequest::LoadMemberChunk {
                        object_id,
                        size_bytes,
                        offset,
                        max_bytes,
                    } => {
                        let bytes = self
                            .stored
                            .get(&object_id)
                            .ok_or_else(|| KataError::Storage(object_id.to_string()))?;
                        assert_eq!(bytes.len() as u64, size_bytes);
                        let start = usize::try_from(offset).unwrap();
                        let end = start.saturating_add(max_bytes as usize).min(bytes.len());
                        let is_final = end == bytes.len();
                        let reply = CallbackResponse::LoadMemberChunkOk {
                            bytes_b64: BASE64.encode(&bytes[start..end]),
                            is_final,
                        };
                        let reply_bytes =
                            serde_json::to_vec(&ClientFrame::CallbackReply(reply.clone()))
                                .map_err(|e| KataError::Protocol(e.to_string()))?;
                        self.max_seen_frame_bytes =
                            self.max_seen_frame_bytes.max(reply_bytes.len());
                        if reply_bytes.len() > MAX_FRAME_BYTES {
                            return Err(KataError::Protocol(format!(
                                "effects rpc reply frame size {} exceeds max {MAX_FRAME_BYTES}",
                                reply_bytes.len()
                            )));
                        }
                        Ok(reply)
                    }
                    _ => Err(KataError::Protocol("unexpected callback".to_owned())),
                }
            }
        }

        let payload = vec![0x5Au8; 52 * 1024 * 1024];
        let store = InlineCallbackMemberStore;
        let mut bridge = FrameCheckingBridge {
            max_seen_frame_bytes: 0,
            chunks_seen: 0,
            assembled: Vec::new(),
            stored: HashMap::new(),
        };
        let oid = store
            .put_member(&mut bridge, payload.clone())
            .await
            .expect("52 MiB inline put_member must succeed via chunking under MAX_FRAME_BYTES");
        let loaded = store
            .load_member(&mut bridge, oid, payload.len() as u64)
            .await
            .expect("52 MiB inline load_member must succeed via chunking under MAX_FRAME_BYTES");
        assert_eq!(loaded.len(), payload.len());
        assert_eq!(loaded[0], 0x5A);
        assert_eq!(loaded[loaded.len() - 1], 0x5A);
        assert!(
            bridge.max_seen_frame_bytes <= MAX_FRAME_BYTES,
            "frame {} exceeded MAX_FRAME_BYTES",
            bridge.max_seen_frame_bytes
        );
        assert!(bridge.chunks_seen >= 3, "expected >=3 chunks for 52 MiB");
    }
}
