//! Zero-inbound-port outbound Ed25519 WSS reverse tunnel for `kata-effects`
//! (ADR 0009).
//!
//! `kata-effects` dials OUTBOUND (`ws://` or `wss://` via `rustls-platform-verifier`
//! and optional Cloudflare Access Service Auth headers) to `/internal/effects-ws`
//! on native `kata-control` or Cloudflare `ControlDO`:
//!
//! * Mutual Ed25519 challenge-response handshake (`TunnelHello` / `TunnelWelcome` /
//!   `TunnelRefuse`) over domain `b"kata.effects.tunnel.v1\0"` with deterministic
//!   sorted-key compact canonical JSON signing preimages and a 5-minute clock-skew
//!   window.
//! * Multiplexed post-welcome frames carrying [`SignedRequestEnvelope`] and
//!   [`SignedResponseEnvelope`] (plus closure-bearing VCS callbacks on the same
//!   `stream_id` and `ping`/`pong` heartbeats).
//! * Bounded frame size (`16 MiB`), bounded concurrent in-flight streams (`64`),
//!   exponential reconnect backoff, clean superseding of stale connections on
//!   reconnect, and graceful `SIGTERM` shutdown.

use std::collections::{BTreeSet, HashMap};
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc as std_mpsc;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::Router;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use futures::{SinkExt as _, StreamExt as _};
use hyper_util::rt::TokioIo;
use kata_crypto::{Signature, SigningKey, VerifyingKey};
use kata_types::error::KataError;
use parking_lot::Mutex;
use rand::RngCore as _;
use rustls::pki_types::ServerName;
use rustls_platform_verifier::BuilderVerifierExt as _;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::{Notify, Semaphore, mpsc, oneshot, watch};
use tokio_rustls::TlsConnector;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::{Role, WebSocketConfig};
use tower::ServiceExt as _;
use ulid::Ulid;

use crate::protocol::{
    CallbackRequest, CallbackResponse, EffectsRpcResponse, ServerFrame, SignedRequestEnvelope,
    SignedResponseEnvelope, WireKataError, WireRpcError, unix_now_ms,
};
use crate::server::{CallbackBridge, EffectsRpcServer, PresignedR2CallbackMemberStore};

/// Canonical domain prefix for `kata-effects` outbound WSS reverse tunnel signatures (ADR 0009).
pub const EFFECTS_TUNNEL_DOMAIN: &[u8] = b"kata.effects.tunnel.v1\0";

/// Current wire version of the `kata-effects` outbound WSS reverse tunnel protocol.
pub const EFFECTS_TUNNEL_PROTOCOL_VERSION: u32 = 1;

/// Role identifier carried inside `TunnelHello` / `TunnelWelcome` for `kata-effects`.
pub const EFFECTS_TUNNEL_ROLE: &str = "effects";

/// Canonical WebSocket endpoint path mounted by `kata-control` and `ControlDO`.
pub const EFFECTS_TUNNEL_PATH: &str = "/internal/effects-ws";

/// Maximum allowed clock skew for mutual tunnel handshake frames (5 minutes).
pub const EFFECTS_TUNNEL_MAX_AUTH_SKEW_MS: u64 = 300_000;

/// Maximum encoded WebSocket message/frame size on `/internal/effects-ws` (16 MiB).
pub const EFFECTS_TUNNEL_MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Maximum concurrent in-flight multiplexed RPC streams on `/internal/effects-ws`.
pub const EFFECTS_TUNNEL_MAX_INFLIGHT: usize = 64;

const HELLO_LABEL: &[u8] = b"hello\0";
const WELCOME_LABEL: &[u8] = b"welcome\0";
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(20);
const INITIAL_RECONNECT_BACKOFF: Duration = Duration::from_millis(200);
const MAX_RECONNECT_BACKOFF: Duration = Duration::from_secs(10);
const OUTBOUND_CHANNEL_CAP: usize = 128;

/// Cloudflare Access Service Token headers attached to outbound HTTP Upgrade requests.
pub const HEADER_CF_ACCESS_CLIENT_ID: &str = "cf-access-client-id";
pub const HEADER_CF_ACCESS_CLIENT_SECRET: &str = "cf-access-client-secret";

fn ensure_rustls_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// Optional Cloudflare Access Service Auth headers attached to outbound WSS dials.
#[derive(Clone, PartialEq, Eq)]
pub struct TunnelCfAccess {
    pub client_id: String,
    pub client_secret: String,
}

impl std::fmt::Debug for TunnelCfAccess {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TunnelCfAccess")
            .field("client_id", &self.client_id)
            .field("client_secret", &"<redacted>")
            .finish()
    }
}

impl TunnelCfAccess {
    /// Validate and construct a Cloudflare Access header pair.
    pub fn new(
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
    ) -> Result<Self, KataError> {
        let client_id = client_id.into().trim().to_owned();
        let client_secret = client_secret.into().trim().to_owned();
        if client_id.is_empty() || client_secret.is_empty() {
            return Err(KataError::Config(
                "Cloudflare Access client_id and client_secret must both be non-empty".to_owned(),
            ));
        }
        if client_id.contains(['\r', '\n']) || client_secret.contains(['\r', '\n']) {
            return Err(KataError::Config(
                "Cloudflare Access credentials must not contain CR/LF".to_owned(),
            ));
        }
        Ok(Self {
            client_id,
            client_secret,
        })
    }

    /// Resolve optional Cloudflare Access credentials from explicit owner-only files
    /// (`--cf-access-client-id-file` / `--cf-access-client-secret-file`) or fallback
    /// env vars (`CF_ACCESS_CLIENT_ID` / `CF_ACCESS_CLIENT_SECRET`). Fails closed if
    /// only half of the pair is provided.
    pub fn resolve_optional(
        id_file: Option<&Path>,
        secret_file: Option<&Path>,
        env_id: Option<&str>,
        env_secret: Option<&str>,
    ) -> Result<Option<Self>, KataError> {
        let id = match id_file {
            Some(path) => Some(read_owner_only_file(path, "CF Access client-id")?),
            None => env_id
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
        };
        let secret = match secret_file {
            Some(path) => Some(read_owner_only_file(path, "CF Access client-secret")?),
            None => env_secret
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
        };
        match (id, secret) {
            (None, None) => Ok(None),
            (Some(cid), Some(csec)) => Ok(Some(Self::new(cid, csec)?)),
            (Some(_), None) => Err(KataError::Config(
                "CF Access client ID configured without matching client secret \
                 (--cf-access-client-secret-file or CF_ACCESS_CLIENT_SECRET)"
                    .to_owned(),
            )),
            (None, Some(_)) => Err(KataError::Config(
                "CF Access client secret configured without matching client ID \
                 (--cf-access-client-id-file or CF_ACCESS_CLIENT_ID)"
                    .to_owned(),
            )),
        }
    }
}

const MAX_SECRET_FILE_BYTES: usize = 64 * 1024;

fn read_owner_only_file(path: &Path, label: &str) -> Result<String, KataError> {
    use std::io::Read as _;

    let meta = std::fs::symlink_metadata(path)
        .map_err(|err| KataError::Config(format!("stat {label} file {}: {err}", path.display())))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(KataError::Config(format!(
            "{label} file {} must be a regular non-symlink file",
            path.display()
        )));
    }
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt as _;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .map_err(|err| {
                KataError::Config(format!("open {label} file {}: {err}", path.display()))
            })?
    };
    #[cfg(not(unix))]
    let file = std::fs::File::open(path)
        .map_err(|err| KataError::Config(format!("open {label} file {}: {err}", path.display())))?;

    let fd_meta = file.metadata().map_err(|err| {
        KataError::Config(format!("fstat {label} file {}: {err}", path.display()))
    })?;
    if !fd_meta.is_file() {
        return Err(KataError::Config(format!(
            "{label} file {} must be a regular file",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let euid = nix::unistd::geteuid().as_raw();
        let mode = fd_meta.mode() & 0o7777;
        if fd_meta.uid() != euid || mode & 0o7177 != 0 {
            return Err(KataError::Config(format!(
                "{label} file {} must be owned by uid {euid} with mode 0600 (or 0400, no \
                 group/other/execute access); got uid {} mode {mode:04o}",
                path.display(),
                fd_meta.uid(),
            )));
        }
        if fd_meta.nlink() != 1 {
            return Err(KataError::Config(format!(
                "{label} file {} must not have multiple hard links (nlink={})",
                path.display(),
                fd_meta.nlink()
            )));
        }
    }
    let mut raw = String::new();
    file.take((MAX_SECRET_FILE_BYTES + 1) as u64)
        .read_to_string(&mut raw)
        .map_err(|err| KataError::Config(format!("read {label} file {}: {err}", path.display())))?;
    if raw.len() > MAX_SECRET_FILE_BYTES {
        return Err(KataError::Config(format!(
            "{label} file {} exceeds {} byte secret limit",
            path.display(),
            MAX_SECRET_FILE_BYTES
        )));
    }
    let trimmed = raw.trim().to_owned();
    if trimmed.is_empty() {
        return Err(KataError::Config(format!(
            "{label} file {} is empty",
            path.display()
        )));
    }
    Ok(trimmed)
}

fn validate_peer_id(raw: &str) -> Result<(), String> {
    if raw.is_empty() || raw.len() > 128 || raw.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err("peer_id must be 1..=128 non-whitespace printable characters".to_owned());
    }
    Ok(())
}

/// Load a 32-byte hex Ed25519 seed from an owner-only (`0600`) regular file, or
/// generate and persist a fresh keypair atomically with `0600` permissions when
/// the file does not yet exist.
pub fn load_or_create_ed25519_key(path: &Path) -> Result<SigningKey, KataError> {
    if path.exists() || std::fs::symlink_metadata(path).is_ok() {
        let hex_seed = read_owner_only_file(path, "Ed25519 key")?;
        let seed: [u8; 32] = hex::decode(&hex_seed)
            .map_err(|err| {
                KataError::Crypto(format!("decode Ed25519 key {}: {err}", path.display()))
            })?
            .try_into()
            .map_err(|_| {
                KataError::Crypto(format!(
                    "Ed25519 key {} must be 32 bytes (64 hex chars)",
                    path.display()
                ))
            })?;
        return Ok(SigningKey::from_seed(seed));
    }

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|err| {
            KataError::Config(format!(
                "create parent directory for Ed25519 key {}: {err}",
                path.display()
            ))
        })?;
    }
    let mut seed = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut seed);
    let key = SigningKey::from_seed(seed);
    let encoded = format!("{}\n", hex::encode(seed));
    #[cfg(unix)]
    {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt as _;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|err| {
                KataError::Config(format!("create Ed25519 key {}: {err}", path.display()))
            })?;
        file.write_all(encoded.as_bytes()).map_err(|err| {
            KataError::Config(format!("write Ed25519 key {}: {err}", path.display()))
        })?;
        file.sync_all().map_err(|err| {
            KataError::Config(format!("fsync Ed25519 key {}: {err}", path.display()))
        })?;
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, encoded).map_err(|err| {
            KataError::Config(format!("write Ed25519 key {}: {err}", path.display()))
        })?;
    }
    Ok(key)
}

/// Serialize `value` into deterministic sorted-key compact JSON bytes (no
/// whitespace, object keys recursively sorted lexicographically regardless of
/// `serde_json` feature unification).
pub fn canonical_json_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, KataError> {
    let val = serde_json::to_value(value)
        .map_err(|err| KataError::Serialization(format!("canonical_json to_value: {err}")))?;
    let mut out = Vec::new();
    write_canonical_json(&val, &mut out)
        .map_err(|err| KataError::Serialization(format!("canonical_json encode: {err}")))?;
    Ok(out)
}

fn write_canonical_json(
    value: &serde_json::Value,
    out: &mut Vec<u8>,
) -> Result<(), serde_json::Error> {
    match value {
        serde_json::Value::Object(map) => {
            out.push(b'{');
            let mut entries: Vec<(&String, &serde_json::Value)> = map.iter().collect();
            entries.sort_by(|a, b| a.0.cmp(b.0));
            for (idx, (k, v)) in entries.into_iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                serde_json::to_writer(&mut *out, k)?;
                out.push(b':');
                write_canonical_json(v, out)?;
            }
            out.push(b'}');
            Ok(())
        }
        serde_json::Value::Array(items) => {
            out.push(b'[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_canonical_json(item, out)?;
            }
            out.push(b']');
            Ok(())
        }
        other => serde_json::to_writer(out, other),
    }
}

/// Payload signed inside `TunnelHello` (Client -> Control).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelHelloPayload {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_id: Option<String>,
    pub nonce_hex: String,
    pub peer_id: String,
    pub protocol_version: u32,
    pub public_key_hex: String,
    pub role: String,
    pub timestamp_unix_ms: u64,
}

/// Signed `TunnelWelcome.payload.member_transfer_mode` value selecting
/// zero-RAM presigned R2 member transfer callbacks on `/internal/effects-ws`.
pub const MEMBER_TRANSFER_MODE_PRESIGNED_R2: &str = "presigned_r2";

/// Payload signed inside `TunnelWelcome` (Control -> Client).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelWelcomePayload {
    pub control_nonce_hex: String,
    pub control_public_key_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member_transfer_mode: Option<String>,
    pub peer_nonce_hex: String,
    pub protocol_version: u32,
    pub role: String,
    pub timestamp_unix_ms: u64,
}

/// Build canonical Ed25519 signing preimage for `TunnelHello` on `/internal/effects-ws`.
pub fn tunnel_hello_signing_bytes(payload: &TunnelHelloPayload) -> Result<Vec<u8>, KataError> {
    let body = canonical_json_bytes(payload)?;
    let mut out = Vec::with_capacity(EFFECTS_TUNNEL_DOMAIN.len() + HELLO_LABEL.len() + body.len());
    out.extend_from_slice(EFFECTS_TUNNEL_DOMAIN);
    out.extend_from_slice(HELLO_LABEL);
    out.extend_from_slice(&body);
    Ok(out)
}

/// Build canonical Ed25519 signing preimage for `TunnelWelcome` on `/internal/effects-ws`.
pub fn tunnel_welcome_signing_bytes(payload: &TunnelWelcomePayload) -> Result<Vec<u8>, KataError> {
    let body = canonical_json_bytes(payload)?;
    let mut out =
        Vec::with_capacity(EFFECTS_TUNNEL_DOMAIN.len() + WELCOME_LABEL.len() + body.len());
    out.extend_from_slice(EFFECTS_TUNNEL_DOMAIN);
    out.extend_from_slice(WELCOME_LABEL);
    out.extend_from_slice(&body);
    Ok(out)
}

/// Every JSON text frame exchanged on `/internal/effects-ws` (ADR 0009).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EffectsTunnelFrame {
    TunnelHello {
        payload: TunnelHelloPayload,
        signature_hex: String,
    },
    TunnelWelcome {
        payload: TunnelWelcomePayload,
        signature_hex: String,
    },
    TunnelRefuse {
        code: String,
        reason: String,
    },
    EffectsRpcRequest {
        stream_id: String,
        envelope: SignedRequestEnvelope,
    },
    EffectsRpcResponse {
        stream_id: String,
        envelope: SignedResponseEnvelope,
    },
    EffectsRpcCallback {
        stream_id: String,
        callback: CallbackRequest,
    },
    EffectsRpcCallbackReply {
        stream_id: String,
        reply: CallbackResponse,
    },
    Ping {
        ts_ms: u64,
    },
    Pong {
        ts_ms: u64,
    },
}

fn random_nonce_hex() -> String {
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

fn decode_hex_32(raw: &str, label: &str) -> Result<[u8; 32], (String, String)> {
    if raw.len() != 64 {
        return Err((
            format!("invalid_{label}"),
            format!("{label} must be 64 hex chars, got {}", raw.len()),
        ));
    }
    let bytes = hex::decode(raw).map_err(|err| {
        (
            format!("invalid_{label}"),
            format!("invalid {label} hex: {err}"),
        )
    })?;
    bytes.try_into().map_err(|_| {
        (
            format!("invalid_{label}"),
            format!("{label} must be 32 bytes"),
        )
    })
}

fn decode_hex_64(raw: &str) -> Result<[u8; 64], (String, String)> {
    if raw.len() != 128 {
        return Err((
            "invalid_signature".to_owned(),
            format!("signature_hex must be 128 hex chars, got {}", raw.len()),
        ));
    }
    let bytes = hex::decode(raw).map_err(|err| {
        (
            "invalid_signature".to_owned(),
            format!("invalid signature_hex: {err}"),
        )
    })?;
    bytes.try_into().map_err(|_| {
        (
            "invalid_signature".to_owned(),
            "signature must be 64 bytes".to_owned(),
        )
    })
}

/// Validate a `TunnelHello` frame on `kata-control`, returning `(peer_id, pubkey_hex_lower, nonce_hex)`
/// or a `(code, reason)` refusal pair.
pub fn verify_effects_tunnel_hello(
    payload: &TunnelHelloPayload,
    signature_hex: &str,
    allowed_peer_pubkeys_hex: &BTreeSet<String>,
    now_ms: u64,
    max_auth_skew_ms: u64,
) -> Result<(String, String, String), (String, String)> {
    if payload.protocol_version != EFFECTS_TUNNEL_PROTOCOL_VERSION {
        return Err((
            "unsupported_protocol".to_owned(),
            format!(
                "unsupported effects tunnel protocol version {}; expected {EFFECTS_TUNNEL_PROTOCOL_VERSION}",
                payload.protocol_version
            ),
        ));
    }
    if payload.role != EFFECTS_TUNNEL_ROLE {
        return Err((
            "invalid_role".to_owned(),
            format!(
                "expected tunnel role {EFFECTS_TUNNEL_ROLE:?}, got {:?}",
                payload.role
            ),
        ));
    }
    if payload.gateway_id.is_some() {
        return Err((
            "invalid_gateway_id".to_owned(),
            "effects tunnel hello must not set gateway_id".to_owned(),
        ));
    }
    validate_peer_id(&payload.peer_id).map_err(|reason| ("invalid_peer_id".to_owned(), reason))?;
    let _ = decode_hex_32(&payload.nonce_hex, "nonce")?;
    let pub_bytes = decode_hex_32(&payload.public_key_hex, "public_key")?;
    let pubkey_lower = payload.public_key_hex.to_ascii_lowercase();
    if !allowed_peer_pubkeys_hex.contains(&pubkey_lower) {
        return Err((
            "unauthorized_peer".to_owned(),
            format!("effects tunnel peer pubkey {pubkey_lower} is not authorized"),
        ));
    }
    let skew = now_ms.abs_diff(payload.timestamp_unix_ms);
    if skew > max_auth_skew_ms {
        return Err((
            "clock_skew".to_owned(),
            format!(
                "effects tunnel hello timestamp skew {skew}ms exceeds max {max_auth_skew_ms}ms"
            ),
        ));
    }
    let verifying_key = VerifyingKey::from_bytes(pub_bytes).map_err(|err| {
        (
            "invalid_public_key".to_owned(),
            format!("invalid Ed25519 key: {err}"),
        )
    })?;
    let sig_bytes = decode_hex_64(signature_hex)?;
    let signature = Signature::from_bytes(sig_bytes);
    let preimage = tunnel_hello_signing_bytes(payload)
        .map_err(|err| ("internal_error".to_owned(), err.to_string()))?;
    verifying_key.verify(&preimage, &signature).map_err(|err| {
        (
            "invalid_signature".to_owned(),
            format!("effects tunnel hello signature verification failed: {err}"),
        )
    })?;
    Ok((
        payload.peer_id.clone(),
        pubkey_lower,
        payload.nonce_hex.clone(),
    ))
}

/// Sign a `TunnelWelcome` frame on `kata-control` (default local-CAS inline member transfer mode).
pub fn sign_effects_tunnel_welcome(
    control_signing_key: &SigningKey,
    peer_nonce_hex: &str,
    now_ms: u64,
) -> Result<EffectsTunnelFrame, KataError> {
    sign_effects_tunnel_welcome_with_mode(control_signing_key, peer_nonce_hex, now_ms, None)
}

/// Sign a `TunnelWelcome` frame advertising an explicit signed `member_transfer_mode`
/// (e.g. `Some("presigned_r2")` for zero-RAM Cloudflare `ControlDO` transfers).
pub fn sign_effects_tunnel_welcome_with_mode(
    control_signing_key: &SigningKey,
    peer_nonce_hex: &str,
    now_ms: u64,
    member_transfer_mode: Option<String>,
) -> Result<EffectsTunnelFrame, KataError> {
    let payload = TunnelWelcomePayload {
        control_nonce_hex: random_nonce_hex(),
        control_public_key_hex: hex::encode(control_signing_key.verifying_key().to_bytes()),
        member_transfer_mode,
        peer_nonce_hex: peer_nonce_hex.to_owned(),
        protocol_version: EFFECTS_TUNNEL_PROTOCOL_VERSION,
        role: EFFECTS_TUNNEL_ROLE.to_owned(),
        timestamp_unix_ms: now_ms,
    };
    let preimage = tunnel_welcome_signing_bytes(&payload)?;
    let sig = control_signing_key.sign(&preimage);
    Ok(EffectsTunnelFrame::TunnelWelcome {
        payload,
        signature_hex: hex::encode(sig.to_bytes()),
    })
}

/// Verify a `TunnelWelcome` frame on `kata-effects` against the pinned control public key
/// and the client's freshly generated `expected_peer_nonce_hex`.
pub fn verify_effects_tunnel_welcome(
    payload: &TunnelWelcomePayload,
    signature_hex: &str,
    pinned_control_pubkey_hex: &str,
    expected_peer_nonce_hex: &str,
    now_ms: u64,
    max_auth_skew_ms: u64,
) -> Result<(), KataError> {
    if payload.protocol_version != EFFECTS_TUNNEL_PROTOCOL_VERSION {
        return Err(KataError::Protocol(format!(
            "unsupported effects tunnel welcome version {}; expected {EFFECTS_TUNNEL_PROTOCOL_VERSION}",
            payload.protocol_version
        )));
    }
    if payload.role != EFFECTS_TUNNEL_ROLE {
        return Err(KataError::Protocol(format!(
            "effects tunnel welcome role mismatch: expected {EFFECTS_TUNNEL_ROLE:?}, got {:?}",
            payload.role
        )));
    }
    if payload.peer_nonce_hex != expected_peer_nonce_hex {
        return Err(KataError::Authentication(
            "effects tunnel welcome peer_nonce_hex mismatch".to_owned(),
        ));
    }
    decode_hex_32(&payload.control_nonce_hex, "control_nonce")
        .map_err(|(_, msg)| KataError::Authentication(msg))?;
    let pub_bytes = decode_hex_32(&payload.control_public_key_hex, "control_public_key")
        .map_err(|(_, msg)| KataError::Authentication(msg))?;
    let pinned_lower = pinned_control_pubkey_hex.trim().to_ascii_lowercase();
    if payload.control_public_key_hex.to_ascii_lowercase() != pinned_lower {
        return Err(KataError::Authentication(format!(
            "effects tunnel control public key mismatch: got {}, expected {pinned_lower}",
            payload.control_public_key_hex
        )));
    }
    let skew = now_ms.abs_diff(payload.timestamp_unix_ms);
    if skew > max_auth_skew_ms {
        return Err(KataError::Authentication(format!(
            "effects tunnel welcome timestamp skew {skew}ms exceeds max {max_auth_skew_ms}ms"
        )));
    }
    let verifying_key = VerifyingKey::from_bytes(pub_bytes)
        .map_err(|err| KataError::Authentication(format!("invalid control Ed25519 key: {err}")))?;
    let sig_bytes =
        decode_hex_64(signature_hex).map_err(|(_, msg)| KataError::Authentication(msg))?;
    let signature = Signature::from_bytes(sig_bytes);
    let preimage = tunnel_welcome_signing_bytes(payload)?;
    verifying_key.verify(&preimage, &signature).map_err(|err| {
        KataError::Authentication(format!(
            "effects tunnel welcome signature verification failed: {err}"
        ))
    })?;
    Ok(())
}

fn tunnel_ws_config(max_frame_bytes: usize) -> WebSocketConfig {
    WebSocketConfig::default()
        .max_message_size(Some(max_frame_bytes))
        .max_frame_size(Some(max_frame_bytes))
}

fn encode_frame(frame: &EffectsTunnelFrame, max_bytes: usize) -> Result<String, KataError> {
    let text = serde_json::to_string(frame)
        .map_err(|err| KataError::Serialization(format!("encode effects tunnel frame: {err}")))?;
    if text.len() > max_bytes {
        return Err(KataError::Protocol(format!(
            "effects tunnel frame size {} exceeds max {max_bytes}",
            text.len()
        )));
    }
    Ok(text)
}

fn decode_ws_text_frame(
    msg: Message,
    max_bytes: usize,
) -> Result<Option<EffectsTunnelFrame>, KataError> {
    match msg {
        Message::Text(text) => {
            if text.len() > max_bytes {
                return Err(KataError::Protocol(format!(
                    "effects tunnel frame size {} exceeds max {max_bytes}",
                    text.len()
                )));
            }
            let frame = serde_json::from_str(&text).map_err(|err| {
                KataError::Protocol(format!("decode effects tunnel frame: {err}"))
            })?;
            Ok(Some(frame))
        }
        Message::Ping(_) | Message::Pong(_) => Ok(None),
        Message::Close(_) => Err(KataError::Network(
            "effects tunnel closed by peer".to_owned(),
        )),
        Message::Binary(_) | Message::Frame(_) => Err(KataError::Protocol(
            "effects tunnel expects JSON text frames only".to_owned(),
        )),
    }
}

/// Outbound TCP or TLS stream carrying `kata-effects`'s WSS connection.
enum DialStream {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl AsyncRead for DialStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for DialStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

async fn dial_ws(
    url: &str,
    cf_access: Option<&TunnelCfAccess>,
    max_frame_bytes: usize,
) -> Result<WebSocketStream<DialStream>, KataError> {
    let uri: Uri = url
        .parse()
        .map_err(|err| KataError::Config(format!("invalid effects tunnel URL {url:?}: {err}")))?;
    let is_tls = match uri.scheme_str() {
        Some("wss") => true,
        Some("ws") => false,
        other => {
            return Err(KataError::Config(format!(
                "effects tunnel URL {url:?} must use ws:// or wss://, got {other:?}"
            )));
        }
    };
    let authority = uri.authority().ok_or_else(|| {
        KataError::Config(format!("effects tunnel URL {url:?} is missing a host"))
    })?;
    let raw_host = authority.host();
    let host_for_sni = raw_host.trim_start_matches('[').trim_end_matches(']');
    let port = authority
        .port_u16()
        .unwrap_or(if is_tls { 443 } else { 80 });
    let dial_addr = format!("{raw_host}:{port}");
    let tcp = TcpStream::connect(&dial_addr)
        .await
        .map_err(|err| KataError::Network(format!("connect effects tunnel {dial_addr}: {err}")))?;

    let stream = if is_tls {
        ensure_rustls_provider();
        let tls_cfg = rustls::ClientConfig::builder()
            .with_platform_verifier()
            .map_err(|err| KataError::Network(format!("init rustls platform verifier: {err}")))?
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(tls_cfg));
        let server_name = ServerName::try_from(host_for_sni.to_owned()).map_err(|err| {
            KataError::Config(format!("invalid TLS SNI host {host_for_sni:?}: {err}"))
        })?;
        let tls = connector.connect(server_name, tcp).await.map_err(|err| {
            KataError::Network(format!(
                "TLS handshake to effects tunnel {dial_addr}: {err}"
            ))
        })?;
        DialStream::Tls(Box::new(tls))
    } else {
        DialStream::Plain(tcp)
    };

    let mut req = url
        .into_client_request()
        .map_err(|err| KataError::Config(format!("build effects tunnel WS request: {err}")))?;
    if let Some(cf) = cf_access {
        let id_val = HeaderValue::from_str(&cf.client_id).map_err(|err| {
            KataError::Config(format!("invalid CF-Access-Client-Id header: {err}"))
        })?;
        let secret_val = HeaderValue::from_str(&cf.client_secret).map_err(|err| {
            KataError::Config(format!("invalid CF-Access-Client-Secret header: {err}"))
        })?;
        req.headers_mut().insert(HEADER_CF_ACCESS_CLIENT_ID, id_val);
        req.headers_mut()
            .insert(HEADER_CF_ACCESS_CLIENT_SECRET, secret_val);
    }

    let (ws, _resp) = tokio_tungstenite::client_async_with_config(
        req,
        stream,
        Some(tunnel_ws_config(max_frame_bytes)),
    )
    .await
    .map_err(|err| KataError::Network(format!("effects tunnel WS upgrade to {url}: {err}")))?;
    Ok(ws)
}

// ── Client side (`kata-effects` dialing OUTBOUND to `kata-control` / `ControlDO`) ──

/// Hook invoked when the client side completes mutual authentication (`peer_id`).
pub type EffectsClientConnectedHook = Arc<dyn Fn(&str) + Send + Sync>;

/// Hook invoked when the acceptor side completes mutual authentication (`peer_id`, `pubkey_hex`).
pub type EffectsPeerConnectedHook = Arc<dyn Fn(&str, &str) + Send + Sync>;

/// Configuration for [`EffectsTunnelClient`].
#[derive(Clone)]
pub struct EffectsTunnelClientConfig {
    /// Outbound WebSocket URL (`ws://...` or `wss://.../internal/effects-ws`).
    pub control_url: String,
    /// Pinned 64-hex Ed25519 verifying key of `kata-control` / `ControlDO`.
    pub control_public_key_hex: String,
    /// Stable non-empty identifier for this `kata-effects` instance.
    pub peer_id: String,
    /// Ed25519 signing key authenticating this `kata-effects` instance.
    pub effects_signing_key: SigningKey,
    /// Optional Cloudflare Access Service Auth headers on the WS HTTP Upgrade.
    pub cf_access: Option<TunnelCfAccess>,
    /// Maximum allowed clock skew in milliseconds (default 300_000).
    pub max_auth_skew_ms: u64,
    /// Maximum encoded WS frame bytes (default 16 MiB).
    pub max_frame_bytes: usize,
    /// Maximum concurrent in-flight RPC streams (default 64).
    pub max_inflight: usize,
    /// Optional callback invoked each time the mutual handshake succeeds.
    pub on_connected: Option<EffectsClientConnectedHook>,
}

impl std::fmt::Debug for EffectsTunnelClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EffectsTunnelClientConfig")
            .field("control_url", &self.control_url)
            .field("control_public_key_hex", &self.control_public_key_hex)
            .field("peer_id", &self.peer_id)
            .field(
                "effects_pubkey_hex",
                &hex::encode(self.effects_signing_key.verifying_key().to_bytes()),
            )
            .field("has_cf_access", &self.cf_access.is_some())
            .field("max_auth_skew_ms", &self.max_auth_skew_ms)
            .field("max_frame_bytes", &self.max_frame_bytes)
            .field("max_inflight", &self.max_inflight)
            .finish_non_exhaustive()
    }
}

struct TunnelCallbackBridge {
    stream_id: String,
    out_tx: mpsc::Sender<String>,
    pending_callbacks: Arc<Mutex<HashMap<String, oneshot::Sender<CallbackResponse>>>>,
    max_frame_bytes: usize,
}

impl CallbackBridge for TunnelCallbackBridge {
    async fn exchange(&mut self, req: CallbackRequest) -> Result<CallbackResponse, KataError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.pending_callbacks
            .lock()
            .insert(self.stream_id.clone(), reply_tx);
        let frame = EffectsTunnelFrame::EffectsRpcCallback {
            stream_id: self.stream_id.clone(),
            callback: req,
        };
        let encoded = match encode_frame(&frame, self.max_frame_bytes) {
            Ok(encoded) => encoded,
            Err(err) => {
                self.pending_callbacks.lock().remove(&self.stream_id);
                return Err(err);
            }
        };
        if self.out_tx.send(encoded).await.is_err() {
            self.pending_callbacks.lock().remove(&self.stream_id);
            return Err(KataError::Network(
                "effects tunnel closed while sending RPC callback".to_owned(),
            ));
        }
        reply_rx.await.map_err(|_| {
            self.pending_callbacks.lock().remove(&self.stream_id);
            KataError::Network("effects tunnel closed before callback reply arrived".to_owned())
        })
    }
}

/// Outbound WSS reverse-tunnel runner for `kata-effects` (zero inbound ports).
///
/// Unconditionally routes all tree-member transfers (`put_member`, `load_member`)
/// through [`PresignedR2CallbackMemberStore`] so zero inline `bytes_b64` blobs
/// ever traverse `/internal/effects-ws`.
pub struct EffectsTunnelClient {
    server: Arc<EffectsRpcServer>,
    config: EffectsTunnelClientConfig,
    member_store: Arc<PresignedR2CallbackMemberStore>,
}

impl EffectsTunnelClient {
    /// Validate configuration and construct an [`EffectsTunnelClient`].
    pub fn new(
        server: Arc<EffectsRpcServer>,
        config: EffectsTunnelClientConfig,
    ) -> Result<Self, KataError> {
        validate_peer_id(&config.peer_id).map_err(KataError::Config)?;
        let pub_bytes = decode_hex_32(&config.control_public_key_hex, "control_public_key")
            .map_err(|(_, msg)| KataError::Config(msg))?;
        VerifyingKey::from_bytes(pub_bytes).map_err(|err| {
            KataError::Config(format!("invalid pinned control_public_key: {err}"))
        })?;
        let uri: Uri = config.control_url.parse().map_err(|err| {
            KataError::Config(format!(
                "invalid --control-url {:?}: {err}",
                config.control_url
            ))
        })?;
        if !matches!(uri.scheme_str(), Some("ws" | "wss")) || uri.authority().is_none() {
            return Err(KataError::Config(format!(
                "--control-url {:?} must be a valid ws:// or wss:// URL",
                config.control_url
            )));
        }
        let member_store = Arc::new(PresignedR2CallbackMemberStore::new()?);
        Ok(Self {
            server,
            config,
            member_store,
        })
    }

    /// Maintain the outbound WSS tunnel with exponential reconnect backoff until
    /// `shutdown` fires.
    pub async fn run(self, mut shutdown: watch::Receiver<bool>) -> Result<(), KataError> {
        let mut backoff = INITIAL_RECONNECT_BACKOFF;
        loop {
            if *shutdown.borrow() {
                return Ok(());
            }
            match self.connect_and_serve(&mut shutdown).await {
                Ok(()) => return Ok(()),
                Err(SessionOutcome::DisconnectedAfterWelcome(err)) => {
                    backoff = INITIAL_RECONNECT_BACKOFF;
                    tracing::warn!(
                        error = %err,
                        control_url = %self.config.control_url,
                        backoff_ms = backoff.as_millis(),
                        "effects outbound tunnel disconnected; reconnecting"
                    );
                }
                Err(SessionOutcome::ConnectOrHandshakeFailed(err)) => {
                    tracing::warn!(
                        error = %err,
                        control_url = %self.config.control_url,
                        backoff_ms = backoff.as_millis(),
                        "effects outbound tunnel connect/handshake failed; retrying"
                    );
                }
            }
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        return Ok(());
                    }
                }
                () = tokio::time::sleep(backoff) => {}
            }
            backoff = (backoff * 2).min(MAX_RECONNECT_BACKOFF);
        }
    }

    /// Connect once, perform the mutual Ed25519 handshake, and serve until either
    /// `shutdown` fires or the tunnel drops.
    async fn connect_and_serve(
        &self,
        shutdown: &mut watch::Receiver<bool>,
    ) -> Result<(), SessionOutcome> {
        let mut ws = tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    return Ok(());
                }
                return Err(SessionOutcome::ConnectOrHandshakeFailed(KataError::Network("shutdown race".to_owned())));
            }
            res = dial_ws(
                &self.config.control_url,
                self.config.cf_access.as_ref(),
                self.config.max_frame_bytes,
            ) => res.map_err(SessionOutcome::ConnectOrHandshakeFailed)?,
        };

        // Frame 1: sign and send TunnelHello.
        let nonce_hex = random_nonce_hex();
        let payload = TunnelHelloPayload {
            gateway_id: None,
            nonce_hex: nonce_hex.clone(),
            peer_id: self.config.peer_id.clone(),
            protocol_version: EFFECTS_TUNNEL_PROTOCOL_VERSION,
            public_key_hex: hex::encode(self.config.effects_signing_key.verifying_key().to_bytes()),
            role: EFFECTS_TUNNEL_ROLE.to_owned(),
            timestamp_unix_ms: unix_now_ms(),
        };
        let preimage = tunnel_hello_signing_bytes(&payload)
            .map_err(SessionOutcome::ConnectOrHandshakeFailed)?;
        let sig = self.config.effects_signing_key.sign(&preimage);
        let hello_text = encode_frame(
            &EffectsTunnelFrame::TunnelHello {
                payload,
                signature_hex: hex::encode(sig.to_bytes()),
            },
            self.config.max_frame_bytes,
        )
        .map_err(SessionOutcome::ConnectOrHandshakeFailed)?;
        ws.send(Message::Text(hello_text.into()))
            .await
            .map_err(|err| {
                SessionOutcome::ConnectOrHandshakeFailed(KataError::Network(format!(
                    "send effects TunnelHello: {err}"
                )))
            })?;

        // Frame 2: await and verify TunnelWelcome (or TunnelRefuse).
        let welcome_frame = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
            while let Some(msg) = ws.next().await {
                let msg = msg.map_err(|err| {
                    KataError::Network(format!("read effects TunnelWelcome: {err}"))
                })?;
                if let Some(frame) = decode_ws_text_frame(msg, self.config.max_frame_bytes)? {
                    return Ok(frame);
                }
            }
            Err(KataError::Network(
                "effects tunnel closed before TunnelWelcome".to_owned(),
            ))
        })
        .await
        .map_err(|_| {
            SessionOutcome::ConnectOrHandshakeFailed(KataError::Timeout(
                "effects tunnel handshake timed out waiting for TunnelWelcome".to_owned(),
            ))
        })?
        .map_err(SessionOutcome::ConnectOrHandshakeFailed)?;

        let use_presigned_r2 = match welcome_frame {
            EffectsTunnelFrame::TunnelWelcome {
                payload,
                signature_hex,
            } => {
                verify_effects_tunnel_welcome(
                    &payload,
                    &signature_hex,
                    &self.config.control_public_key_hex,
                    &nonce_hex,
                    unix_now_ms(),
                    self.config.max_auth_skew_ms,
                )
                .map_err(SessionOutcome::ConnectOrHandshakeFailed)?;
                match payload.member_transfer_mode.as_deref() {
                    Some(MEMBER_TRANSFER_MODE_PRESIGNED_R2) => true,
                    None | Some("inline") => false,
                    Some(other) => {
                        return Err(SessionOutcome::ConnectOrHandshakeFailed(
                            KataError::Protocol(format!(
                                "unsupported TunnelWelcome member_transfer_mode {other:?}"
                            )),
                        ));
                    }
                }
            }
            EffectsTunnelFrame::TunnelRefuse { code, reason } => {
                return Err(SessionOutcome::ConnectOrHandshakeFailed(
                    KataError::Authentication(format!("effects tunnel refused ({code}): {reason}")),
                ));
            }
            other => {
                return Err(SessionOutcome::ConnectOrHandshakeFailed(
                    KataError::Protocol(format!(
                        "expected TunnelWelcome on effects tunnel, got {other:?}"
                    )),
                ));
            }
        };

        if let Some(cb) = &self.config.on_connected {
            cb(&self.config.peer_id);
        }
        tracing::info!(
            peer_id = %self.config.peer_id,
            control_url = %self.config.control_url,
            "kata-effects outbound WSS tunnel authenticated"
        );

        let (mut ws_sink, mut ws_stream) = ws.split();
        let (out_tx, mut out_rx) = mpsc::channel::<String>(OUTBOUND_CHANNEL_CAP);
        let (writer_err_tx, mut writer_err_rx) = oneshot::channel::<KataError>();
        let writer_task = tokio::spawn(async move {
            while let Some(text) = out_rx.recv().await {
                if let Err(err) = ws_sink.send(Message::Text(text.into())).await {
                    let _ = writer_err_tx.send(KataError::Network(format!(
                        "effects tunnel write error: {err}"
                    )));
                    return;
                }
            }
            let _ = ws_sink.send(Message::Close(None)).await;
        });

        let max_inflight = self.config.max_inflight.max(1);
        let inflight = Arc::new(Semaphore::new(max_inflight));
        let pending_callbacks: Arc<Mutex<HashMap<String, oneshot::Sender<CallbackResponse>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let mut heartbeat = tokio::time::interval(HEARTBEAT_INTERVAL);
        heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        heartbeat.tick().await;

        let exit = loop {
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break Ok(());
                    }
                }
                err = &mut writer_err_rx => {
                    let err = err.unwrap_or_else(|_| KataError::Network("effects tunnel writer exited".to_owned()));
                    break Err(SessionOutcome::DisconnectedAfterWelcome(err));
                }
                _ = heartbeat.tick() => {
                    if let Ok(encoded) = encode_frame(&EffectsTunnelFrame::Ping { ts_ms: unix_now_ms() }, self.config.max_frame_bytes)
                        && out_tx.try_send(encoded).is_err()
                    {
                        break Err(SessionOutcome::DisconnectedAfterWelcome(
                            KataError::Network("effects tunnel outbound queue saturated during heartbeat".to_owned())
                        ));
                    }
                }
                maybe_msg = ws_stream.next() => {
                    let Some(msg_res) = maybe_msg else {
                        break Err(SessionOutcome::DisconnectedAfterWelcome(
                            KataError::Network("effects tunnel stream ended".to_owned())
                        ));
                    };
                    let msg = match msg_res {
                        Ok(m) => m,
                        Err(err) => {
                            break Err(SessionOutcome::DisconnectedAfterWelcome(
                                KataError::Network(format!("effects tunnel read error: {err}"))
                            ));
                        }
                    };
                    let frame = match decode_ws_text_frame(msg, self.config.max_frame_bytes) {
                        Ok(Some(f)) => f,
                        Ok(None) => continue,
                        Err(err) => break Err(SessionOutcome::DisconnectedAfterWelcome(err)),
                    };
                    match frame {
                        EffectsTunnelFrame::Ping { ts_ms } => {
                            if let Ok(encoded) = encode_frame(&EffectsTunnelFrame::Pong { ts_ms }, self.config.max_frame_bytes) {
                                let _ = out_tx.try_send(encoded);
                            }
                        }
                        EffectsTunnelFrame::Pong { .. } => {}
                        EffectsTunnelFrame::EffectsRpcCallbackReply { stream_id, reply } => {
                            if let Some(tx) = pending_callbacks.lock().remove(&stream_id) {
                                let _ = tx.send(reply);
                            }
                        }
                        EffectsTunnelFrame::EffectsRpcRequest { stream_id, envelope } => {
                            let Ok(permit) = Arc::clone(&inflight).try_acquire_owned() else {
                                let err = KataError::Network(format!(
                                    "effects tunnel concurrency limit ({max_inflight}) exceeded"
                                ));
                                let frame = ServerFrame::FinalErr(WireRpcError::Kata(WireKataError::from(&err)));
                                if let Ok(signed) = SignedResponseEnvelope::sign(
                                    &frame,
                                    &self.config.effects_signing_key,
                                    unix_now_ms(),
                                ) && let Ok(encoded) = encode_frame(
                                    &EffectsTunnelFrame::EffectsRpcResponse {
                                        stream_id,
                                        envelope: signed,
                                    },
                                    self.config.max_frame_bytes,
                                ) {
                                    let _ = out_tx.try_send(encoded);
                                }
                                continue;
                            };
                            let server = Arc::clone(&self.server);
                            let member_store = Arc::clone(&self.member_store);
                            let signing_key = self.config.effects_signing_key.clone();
                            let task_out = out_tx.clone();
                            let task_cbs = Arc::clone(&pending_callbacks);
                            let max_frame_bytes = self.config.max_frame_bytes;
                            tokio::spawn(async move {
                                let _permit = permit;
                                let mut bridge = TunnelCallbackBridge {
                                    stream_id: stream_id.clone(),
                                    out_tx: task_out.clone(),
                                    pending_callbacks: Arc::clone(&task_cbs),
                                    max_frame_bytes,
                                };
                                let final_frame = match if use_presigned_r2 {
                                    server
                                        .execute_signed_envelope_with_member_store(
                                            envelope,
                                            &mut bridge,
                                            member_store.as_ref(),
                                        )
                                        .await
                                } else {
                                    server
                                        .execute_signed_envelope(envelope, &mut bridge)
                                        .await
                                } {
                                    Ok((frame, _, _)) => frame,
                                    Err(err) => ServerFrame::FinalErr(WireRpcError::Kata(
                                        WireKataError::from(&err),
                                    )),
                                };
                                task_cbs.lock().remove(&stream_id);
                                match SignedResponseEnvelope::sign(
                                    &final_frame,
                                    &signing_key,
                                    unix_now_ms(),
                                ) {
                                    Ok(signed) => {
                                        match encode_frame(
                                            &EffectsTunnelFrame::EffectsRpcResponse {
                                                stream_id: stream_id.clone(),
                                                envelope: signed,
                                            },
                                            max_frame_bytes,
                                        ) {
                                            Ok(encoded) => {
                                                let _ = task_out.send(encoded).await;
                                            }
                                            Err(err) => {
                                                tracing::warn!(%stream_id, error = %err, "failed to encode effects tunnel response");
                                            }
                                        }
                                    }
                                    Err(err) => {
                                        tracing::warn!(%stream_id, error = %err, "failed to sign effects tunnel response");
                                    }
                                }
                            });
                        }
                        other => {
                            tracing::warn!(frame = ?other, "ignoring unexpected frame on effects tunnel client");
                        }
                    }
                }
            }
        };

        pending_callbacks.lock().clear();
        drop(out_tx);
        let _ = tokio::time::timeout(Duration::from_secs(2), writer_task).await;
        exit
    }
}

enum SessionOutcome {
    ConnectOrHandshakeFailed(KataError),
    DisconnectedAfterWelcome(KataError),
}

// ── Server side (`kata-control` accepting `/internal/effects-ws`) ────────────

/// Configuration for [`EffectsTunnelAcceptor`].
#[derive(Clone)]
pub struct EffectsTunnelAcceptorConfig {
    /// Control plane's Ed25519 signing key used to sign `TunnelWelcome`.
    pub control_signing_key: SigningKey,
    /// Hex-encoded Ed25519 public keys of authorized `kata-effects` peers.
    /// Empty refuses every peer (fail closed).
    pub allowed_peer_pubkeys_hex: BTreeSet<String>,
    /// Maximum allowed clock skew in milliseconds (default 300_000).
    pub max_auth_skew_ms: u64,
    /// Maximum encoded WS frame bytes (default 16 MiB).
    pub max_frame_bytes: usize,
    /// Maximum concurrent in-flight RPCs dispatched over the live tunnel (default 64).
    pub max_inflight: usize,
    /// Optional hook notified when a peer completes authentication (`peer_id`, `pubkey_hex`).
    pub on_connected: Option<EffectsPeerConnectedHook>,
}

impl std::fmt::Debug for EffectsTunnelAcceptorConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EffectsTunnelAcceptorConfig")
            .field(
                "control_pubkey_hex",
                &hex::encode(self.control_signing_key.verifying_key().to_bytes()),
            )
            .field("allowed_peers", &self.allowed_peer_pubkeys_hex.len())
            .field("max_auth_skew_ms", &self.max_auth_skew_ms)
            .field("max_frame_bytes", &self.max_frame_bytes)
            .field("max_inflight", &self.max_inflight)
            .finish_non_exhaustive()
    }
}

enum StreamEvent {
    Callback {
        req: CallbackRequest,
        reply_tx: oneshot::Sender<CallbackResponse>,
    },
    Final(Box<Result<Result<EffectsRpcResponse, WireRpcError>, KataError>>),
}

struct ActiveEffectsSessionState {
    closed: bool,
    close_reason: String,
    out_tx: Option<mpsc::Sender<String>>,
    pending: HashMap<String, std_mpsc::Sender<StreamEvent>>,
}

struct ActiveEffectsSession {
    session_id: u64,
    peer_id: String,
    peer_pubkey_hex: String,
    state: Mutex<ActiveEffectsSessionState>,
    inflight: Arc<Semaphore>,
    shutdown_tx: watch::Sender<bool>,
    max_frame_bytes: usize,
}

impl ActiveEffectsSession {
    /// Atomically mark the session closed, drop the outbound sender, signal the
    /// writer/reader loop to exit, and fail all pending callers with `reason`.
    fn close(&self, reason: &str) {
        let drained: Vec<std_mpsc::Sender<StreamEvent>> = {
            let mut state = self.state.lock();
            if state.closed {
                return;
            }
            state.closed = true;
            reason.clone_into(&mut state.close_reason);
            state.out_tx = None;
            state.pending.drain().map(|(_, tx)| tx).collect()
        };
        let _ = self.shutdown_tx.send(true);
        for tx in drained {
            let _ = tx.send(StreamEvent::Final(Box::new(Err(KataError::Network(
                reason.to_owned(),
            )))));
        }
    }
}

struct PendingEffectsGuard {
    session: Arc<ActiveEffectsSession>,
    stream_id: String,
}

impl Drop for PendingEffectsGuard {
    fn drop(&mut self) {
        self.session.state.lock().pending.remove(&self.stream_id);
    }
}

/// Live handle used by `RemoteEffectsClient` (via `EffectsEndpoint::Tunnel`) to
/// invoke `kata-effects` RPCs over the currently connected outbound WSS tunnel.
pub struct EffectsTunnelHandle {
    active: Mutex<Option<Arc<ActiveEffectsSession>>>,
    next_session_id: AtomicU64,
    connected_notify: Notify,
}

impl std::fmt::Debug for EffectsTunnelHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let guard = self.active.lock();
        f.debug_struct("EffectsTunnelHandle")
            .field("connected", &guard.is_some())
            .field("peer_id", &guard.as_ref().map(|s| s.peer_id.as_str()))
            .finish_non_exhaustive()
    }
}

impl EffectsTunnelHandle {
    fn new() -> Self {
        Self {
            active: Mutex::new(None),
            next_session_id: AtomicU64::new(1),
            connected_notify: Notify::new(),
        }
    }

    /// Return `true` when an authenticated `kata-effects` tunnel peer is connected.
    #[must_use]
    pub fn is_connected(&self) -> bool {
        self.active.lock().is_some()
    }

    /// Return the currently connected `kata-effects` `peer_id`, if any.
    #[must_use]
    pub fn connected_peer_id(&self) -> Option<String> {
        self.active.lock().as_ref().map(|s| s.peer_id.clone())
    }

    /// Wait up to `timeout` until a `kata-effects` peer is connected, returning its `peer_id`.
    pub async fn wait_connected(&self, timeout: Duration) -> Result<String, KataError> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let notified = self.connected_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Some(peer_id) = self.connected_peer_id() {
                return Ok(peer_id);
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() || tokio::time::timeout(remaining, notified).await.is_err() {
                return Err(KataError::Timeout(
                    "timed out waiting for kata-effects outbound WSS tunnel connection".to_owned(),
                ));
            }
        }
    }

    /// Cleanly close and disconnect the currently active `kata-effects` tunnel
    /// session, if any (e.g. on control-plane shutdown or forced drop).
    pub fn disconnect_active(&self) {
        if let Some(prev) = self.active.lock().take() {
            prev.close("kata-effects outbound WSS tunnel closed by control plane");
        }
    }

    fn install_session(&self, session: Arc<ActiveEffectsSession>) {
        let old = self.active.lock().replace(session);
        if let Some(prev) = old {
            prev.close("kata-effects outbound WSS tunnel superseded by reconnect");
        }
        self.connected_notify.notify_waiters();
    }

    fn remove_session_if_current(&self, session_id: u64, reason: &str) {
        let removed = {
            let mut guard = self.active.lock();
            if guard.as_ref().is_some_and(|s| s.session_id == session_id) {
                guard.take()
            } else {
                None
            }
        };
        if let Some(session) = removed {
            session.close(reason);
        }
    }

    /// Execute one signed RPC envelope synchronously over the live outbound WSS
    /// tunnel (used by `RemoteEffectsClient`'s synchronous `ExecutionWorkspaceProvider`
    /// and `Forge` trait methods).
    ///
    /// Fails closed immediately if invoked directly on a Tokio `current_thread`
    /// runtime (where blocking would deadlock the single executor thread driving
    /// the WebSocket session). Callers on a `current_thread` runtime must offload
    /// via `tokio::task::spawn_blocking`.
    pub(crate) fn call_envelope_blocking<F>(
        &self,
        envelope: SignedRequestEnvelope,
        timeout: Duration,
        mut on_callback: F,
    ) -> Result<Result<EffectsRpcResponse, WireRpcError>, KataError>
    where
        F: FnMut(CallbackRequest) -> CallbackResponse,
    {
        if timeout.is_zero() {
            return Err(KataError::Config(
                "kata-effects rpc io_timeout must be non-zero".to_owned(),
            ));
        }
        if let Ok(handle) = tokio::runtime::Handle::try_current()
            && handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::CurrentThread
        {
            return Err(KataError::Internal(
                "EffectsTunnelHandle::call_envelope_blocking cannot run directly on a Tokio \
                 current_thread runtime; offload via tokio::task::spawn_blocking"
                    .to_owned(),
            ));
        }
        let session = self.active.lock().clone().ok_or_else(|| {
            KataError::Network("no kata-effects peer connected on outbound WSS tunnel".to_owned())
        })?;
        let _permit = session.inflight.clone().try_acquire_owned().map_err(|_| {
            KataError::Network(
                "kata-effects outbound WSS tunnel concurrency limit reached".to_owned(),
            )
        })?;

        let stream_id = Ulid::new().to_string();
        let req_text = encode_frame(
            &EffectsTunnelFrame::EffectsRpcRequest {
                stream_id: stream_id.clone(),
                envelope,
            },
            session.max_frame_bytes,
        )?;
        let (event_tx, event_rx) = std_mpsc::channel::<StreamEvent>();
        {
            let mut state = session.state.lock();
            if state.closed {
                return Err(KataError::Network(state.close_reason.clone()));
            }
            let Some(out_tx) = state.out_tx.as_ref() else {
                return Err(KataError::Network(state.close_reason.clone()));
            };
            if out_tx.try_send(req_text).is_err() {
                return Err(KataError::Network(
                    "kata-effects outbound WSS tunnel disconnected or backpressured".to_owned(),
                ));
            }
            state.pending.insert(stream_id.clone(), event_tx);
        }
        let _pending_guard = PendingEffectsGuard {
            session: Arc::clone(&session),
            stream_id: stream_id.clone(),
        };

        let deadline = std::time::Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                return Err(KataError::Timeout(format!(
                    "kata-effects outbound WSS tunnel rpc stream {stream_id} timed out after {}ms; \
                     the operation on kata-effects may still be running or have completed",
                    timeout.as_millis()
                )));
            }
            match recv_event_with_timeout(&event_rx, remaining) {
                Ok(StreamEvent::Callback { req, reply_tx }) => {
                    let reply = on_callback(req);
                    let _ = reply_tx.send(reply);
                }
                Ok(StreamEvent::Final(result)) => return *result,
                Err(std_mpsc::RecvTimeoutError::Timeout) => {
                    return Err(KataError::Timeout(format!(
                        "kata-effects outbound WSS tunnel rpc stream {stream_id} timed out after {}ms; \
                         the operation on kata-effects may still be running or have completed",
                        timeout.as_millis()
                    )));
                }
                Err(std_mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(KataError::Network(
                        "kata-effects outbound WSS tunnel disconnected before response arrived"
                            .to_owned(),
                    ));
                }
            }
        }
    }
}

fn recv_event_with_timeout(
    event_rx: &std_mpsc::Receiver<StreamEvent>,
    remaining: Duration,
) -> Result<StreamEvent, std_mpsc::RecvTimeoutError> {
    if let Ok(handle) = tokio::runtime::Handle::try_current()
        && handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread
    {
        return tokio::task::block_in_place(|| event_rx.recv_timeout(remaining));
    }
    event_rx.recv_timeout(remaining)
}

/// Axum WebSocket acceptor for `/internal/effects-ws` on `kata-control`.
pub struct EffectsTunnelAcceptor {
    config: EffectsTunnelAcceptorConfig,
    handle: Arc<EffectsTunnelHandle>,
    presigned_r2_members: bool,
}

impl EffectsTunnelAcceptor {
    /// Create a new fail-closed acceptor normalizing all allowed peer public keys
    /// to lowercase hex (default local-CAS inline member transfer mode).
    #[must_use]
    pub fn new(config: EffectsTunnelAcceptorConfig) -> Arc<Self> {
        Self::new_with_presigned_r2(config, false)
    }

    /// Create a fail-closed acceptor advertising signed
    /// `member_transfer_mode = "presigned_r2"` on `TunnelWelcome` so `kata-effects`
    /// streams members directly against R2 with zero `bytes_b64` tunnel traffic.
    #[must_use]
    pub fn new_with_presigned_r2(
        mut config: EffectsTunnelAcceptorConfig,
        presigned_r2_members: bool,
    ) -> Arc<Self> {
        config.allowed_peer_pubkeys_hex = config
            .allowed_peer_pubkeys_hex
            .into_iter()
            .map(|k| k.trim().to_ascii_lowercase())
            .filter(|k| !k.is_empty())
            .collect();
        Arc::new(Self {
            config,
            handle: Arc::new(EffectsTunnelHandle::new()),
            presigned_r2_members,
        })
    }

    /// Return the live [`EffectsTunnelHandle`] backing `EffectsEndpoint::Tunnel`.
    #[must_use]
    pub fn handle(&self) -> Arc<EffectsTunnelHandle> {
        Arc::clone(&self.handle)
    }

    /// Build an `axum::Router` mounting `GET /internal/effects-ws`.
    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route(EFFECTS_TUNNEL_PATH, get(handle_effects_ws_upgrade))
            .with_state(self)
    }

    async fn run_ws_session(
        self: Arc<Self>,
        mut ws: WebSocketStream<TokioIo<hyper::upgrade::Upgraded>>,
    ) {
        let max_frame_bytes = self.config.max_frame_bytes;
        let first_frame = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
            while let Some(msg) = ws.next().await {
                let msg = msg.map_err(|err| format!("read TunnelHello: {err}"))?;
                if let Some(frame) =
                    decode_ws_text_frame(msg, max_frame_bytes).map_err(|err| err.to_string())?
                {
                    return Ok(frame);
                }
            }
            Err("peer closed before TunnelHello".to_owned())
        })
        .await;

        let (peer_id, peer_pubkey_hex, peer_nonce_hex) = match first_frame {
            Ok(Ok(EffectsTunnelFrame::TunnelHello {
                payload,
                signature_hex,
            })) => match verify_effects_tunnel_hello(
                &payload,
                &signature_hex,
                &self.config.allowed_peer_pubkeys_hex,
                unix_now_ms(),
                self.config.max_auth_skew_ms,
            ) {
                Ok(verified) => verified,
                Err((code, reason)) => {
                    send_refuse_and_close(&mut ws, &code, &reason, max_frame_bytes).await;
                    return;
                }
            },
            Ok(Ok(_)) => {
                send_refuse_and_close(
                    &mut ws,
                    "invalid_handshake",
                    "first frame must be tunnel_hello",
                    max_frame_bytes,
                )
                .await;
                return;
            }
            Ok(Err(reason)) => {
                send_refuse_and_close(&mut ws, "invalid_handshake", &reason, max_frame_bytes).await;
                return;
            }
            Err(_) => {
                send_refuse_and_close(
                    &mut ws,
                    "handshake_timeout",
                    "timed out waiting for tunnel_hello",
                    max_frame_bytes,
                )
                .await;
                return;
            }
        };

        let transfer_mode = self
            .presigned_r2_members
            .then(|| MEMBER_TRANSFER_MODE_PRESIGNED_R2.to_owned());
        let welcome = match sign_effects_tunnel_welcome_with_mode(
            &self.config.control_signing_key,
            &peer_nonce_hex,
            unix_now_ms(),
            transfer_mode,
        ) {
            Ok(frame) => frame,
            Err(err) => {
                send_refuse_and_close(&mut ws, "internal_error", &err.to_string(), max_frame_bytes)
                    .await;
                return;
            }
        };
        let Ok(welcome_text) = encode_frame(&welcome, max_frame_bytes) else {
            return;
        };
        if ws.send(Message::Text(welcome_text.into())).await.is_err() {
            return;
        }

        let session_id = self.handle.next_session_id.fetch_add(1, Ordering::SeqCst);
        let (out_tx, mut out_rx) = mpsc::channel::<String>(OUTBOUND_CHANNEL_CAP);
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let mut writer_shutdown = shutdown_rx.clone();
        let session = Arc::new(ActiveEffectsSession {
            session_id,
            peer_id: peer_id.clone(),
            peer_pubkey_hex: peer_pubkey_hex.clone(),
            state: Mutex::new(ActiveEffectsSessionState {
                closed: false,
                close_reason: "kata-effects outbound WSS tunnel disconnected".to_owned(),
                out_tx: Some(out_tx.clone()),
                pending: HashMap::new(),
            }),
            inflight: Arc::new(Semaphore::new(self.config.max_inflight.max(1))),
            shutdown_tx,
            max_frame_bytes,
        });
        self.handle.install_session(Arc::clone(&session));
        if let Some(cb) = &self.config.on_connected {
            cb(&peer_id, &peer_pubkey_hex);
        }
        tracing::info!(
            %peer_id,
            %peer_pubkey_hex,
            session_id,
            "accepted authenticated kata-effects outbound WSS tunnel"
        );

        let (mut ws_sink, mut ws_stream) = ws.split();
        let writer_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    changed = writer_shutdown.changed() => {
                        if changed.is_err() || *writer_shutdown.borrow() {
                            break;
                        }
                    }
                    maybe_text = out_rx.recv() => {
                        let Some(text) = maybe_text else {
                            break;
                        };
                        if ws_sink.send(Message::Text(text.into())).await.is_err() {
                            break;
                        }
                    }
                }
            }
            let _ = ws_sink.send(Message::Close(None)).await;
        });

        let mut disconnect_reason = "kata-effects outbound WSS tunnel disconnected".to_owned();
        loop {
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        "kata-effects outbound WSS tunnel superseded".clone_into(&mut disconnect_reason);
                        break;
                    }
                }
                maybe_msg = ws_stream.next() => {
                    let Some(msg_res) = maybe_msg else {
                        break;
                    };
                    let msg = match msg_res {
                        Ok(m) => m,
                        Err(err) => {
                            disconnect_reason = format!("kata-effects tunnel read error: {err}");
                            break;
                        }
                    };
                    let frame = match decode_ws_text_frame(msg, max_frame_bytes) {
                        Ok(Some(f)) => f,
                        Ok(None) => continue,
                        Err(err) => {
                            disconnect_reason = err.to_string();
                            break;
                        }
                    };
                    match frame {
                        EffectsTunnelFrame::Ping { ts_ms } => {
                            if let Ok(encoded) = encode_frame(&EffectsTunnelFrame::Pong { ts_ms }, max_frame_bytes) {
                                let _ = out_tx.try_send(encoded);
                            }
                        }
                        EffectsTunnelFrame::Pong { .. } => {}
                        EffectsTunnelFrame::EffectsRpcCallback { stream_id, callback } => {
                            let maybe_tx = session.state.lock().pending.get(&stream_id).cloned();
                            if let Some(event_tx) = maybe_tx {
                                let (reply_tx, reply_rx) = oneshot::channel();
                                if event_tx.send(StreamEvent::Callback { req: callback, reply_tx }).is_ok() {
                                    let task_out = out_tx.clone();
                                    tokio::spawn(async move {
                                        if let Ok(reply) = reply_rx.await
                                            && let Ok(encoded) = encode_frame(
                                                &EffectsTunnelFrame::EffectsRpcCallbackReply {
                                                    stream_id,
                                                    reply,
                                                },
                                                max_frame_bytes,
                                            )
                                        {
                                            let _ = task_out.send(encoded).await;
                                        }
                                    });
                                }
                            }
                        }
                        EffectsTunnelFrame::EffectsRpcResponse { stream_id, envelope } => {
                            let resolved = match envelope.verify_and_decode(
                                unix_now_ms(),
                                self.config.max_auth_skew_ms,
                            ) {
                                Ok((pubkey_hex, frame)) => {
                                    if pubkey_hex == session.peer_pubkey_hex {
                                        match frame {
                                            ServerFrame::FinalOk(resp) => Ok(Ok(*resp)),
                                            ServerFrame::FinalErr(err) => Ok(Err(err)),
                                            ServerFrame::Callback(_) => Err(KataError::Protocol(
                                                "unexpected Callback inside SignedResponseEnvelope".to_owned(),
                                            )),
                                        }
                                    } else {
                                        Err(KataError::Authentication(format!(
                                            "effects tunnel response pubkey {pubkey_hex} does not match authenticated peer {}",
                                            session.peer_pubkey_hex
                                        )))
                                    }
                                }
                                Err(err) => Err(err),
                            };
                            if let Some(event_tx) = session.state.lock().pending.remove(&stream_id) {
                                let _ = event_tx.send(StreamEvent::Final(Box::new(resolved)));
                            }
                        }
                        other => {
                            tracing::warn!(frame = ?other, "ignoring unexpected frame on effects tunnel acceptor");
                        }
                    }
                }
            }
        }

        self.handle
            .remove_session_if_current(session_id, &disconnect_reason);
        session.close(&disconnect_reason);
        drop(out_tx);
        let _ = tokio::time::timeout(Duration::from_secs(2), writer_task).await;
        tracing::info!(%peer_id, session_id, reason = %disconnect_reason, "kata-effects outbound WSS tunnel closed");
    }
}

async fn send_refuse_and_close(
    ws: &mut WebSocketStream<TokioIo<hyper::upgrade::Upgraded>>,
    code: &str,
    reason: &str,
    max_frame_bytes: usize,
) {
    let frame = EffectsTunnelFrame::TunnelRefuse {
        code: code.to_owned(),
        reason: reason.to_owned(),
    };
    if let Ok(text) = encode_frame(&frame, max_frame_bytes) {
        let _ = ws.send(Message::Text(text.into())).await;
    }
    let _ = ws.send(Message::Close(None)).await;
}

async fn handle_effects_ws_upgrade(
    State(acceptor): State<Arc<EffectsTunnelAcceptor>>,
    mut req: Request,
) -> Response {
    let headers = req.headers();
    let is_ws = headers
        .get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
    let Some(ws_key) = headers
        .get(header::SEC_WEBSOCKET_KEY)
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
    else {
        return (
            StatusCode::BAD_REQUEST,
            [(header::CONNECTION, HeaderValue::from_static("close"))],
            "missing Sec-WebSocket-Key header for effects tunnel upgrade",
        )
            .into_response();
    };
    if !is_ws {
        return (
            StatusCode::UPGRADE_REQUIRED,
            [(header::CONNECTION, HeaderValue::from_static("close"))],
            "GET /internal/effects-ws requires WebSocket upgrade",
        )
            .into_response();
    }
    let Some(on_upgrade) = req.extensions_mut().remove::<hyper::upgrade::OnUpgrade>() else {
        return (
            StatusCode::UPGRADE_REQUIRED,
            [(header::CONNECTION, HeaderValue::from_static("close"))],
            "HTTP connection does not support WebSocket upgrade",
        )
            .into_response();
    };
    let accept_key = derive_accept_key(ws_key.as_bytes());
    let max_frame_bytes = acceptor.config.max_frame_bytes;
    tokio::spawn(async move {
        match on_upgrade.await {
            Ok(upgraded) => {
                let io = TokioIo::new(upgraded);
                let ws = WebSocketStream::from_raw_socket(
                    io,
                    Role::Server,
                    Some(tunnel_ws_config(max_frame_bytes)),
                )
                .await;
                acceptor.run_ws_session(ws).await;
            }
            Err(err) => {
                tracing::warn!(error = %err, "effects tunnel WebSocket upgrade failed");
            }
        }
    });

    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
    resp_headers.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
    if let Ok(val) = HeaderValue::from_str(&accept_key) {
        resp_headers.insert(header::SEC_WEBSOCKET_ACCEPT, val);
    }
    (StatusCode::SWITCHING_PROTOCOLS, resp_headers).into_response()
}

/// Serve a single accepted [`TcpStream`] against an `axum::Router` with HTTP/1.1
/// WebSocket upgrades enabled (used by `kata-control` to multiplex `/internal/effects-ws`
/// alongside node sessions on `--node-session-listen`).
pub async fn serve_http1_ws_connection(stream: TcpStream, router: Router) {
    let io = TokioIo::new(stream);
    let service = hyper::service::service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
        let router = router.clone();
        async move {
            let axum_req = req.map(axum::body::Body::new);
            router.oneshot(axum_req).await
        }
    });
    if let Err(err) = hyper::server::conn::http1::Builder::new()
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(HANDSHAKE_TIMEOUT)
        .serve_connection(io, service)
        .with_upgrades()
        .await
    {
        tracing::debug!(error = %err, "effects tunnel HTTP/1 upgrade connection ended");
    }
}

/// Dial `url`, send a single handshake [`EffectsTunnelFrame`], and return the
/// peer's first response frame (`TunnelWelcome` or `TunnelRefuse`). Useful for
/// handshake verification and adversarial refusal tests.
pub async fn probe_effects_tunnel_handshake(
    url: &str,
    first_frame: &EffectsTunnelFrame,
) -> Result<EffectsTunnelFrame, KataError> {
    let mut ws = dial_ws(url, None, EFFECTS_TUNNEL_MAX_FRAME_BYTES).await?;
    let encoded = encode_frame(first_frame, EFFECTS_TUNNEL_MAX_FRAME_BYTES)?;
    ws.send(Message::Text(encoded.into()))
        .await
        .map_err(|err| KataError::Network(format!("send handshake probe: {err}")))?;
    let resp = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        while let Some(msg) = ws.next().await {
            let msg =
                msg.map_err(|err| KataError::Network(format!("read handshake reply: {err}")))?;
            if let Some(frame) = decode_ws_text_frame(msg, EFFECTS_TUNNEL_MAX_FRAME_BYTES)? {
                return Ok(frame);
            }
        }
        Err(KataError::Network(
            "closed before handshake reply".to_owned(),
        ))
    })
    .await
    .map_err(|_| KataError::Timeout("handshake probe timed out".to_owned()))??;
    let _ = ws.send(Message::Close(None)).await;
    Ok(resp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::{EffectsEndpoint, RemoteEffectsClient};
    use crate::protocol::EFFECTS_RPC_PROTOCOL_VERSION;
    use crate::server::EffectsRpcServerConfig;

    #[test]
    fn canonical_json_sorts_keys_deterministically_and_omits_none_gateway_id() {
        let payload = TunnelHelloPayload {
            gateway_id: None,
            nonce_hex: "aa".repeat(32),
            peer_id: "effects-1".to_owned(),
            protocol_version: 1,
            public_key_hex: "bb".repeat(32),
            role: "effects".to_owned(),
            timestamp_unix_ms: 1_733_700_000_000,
        };
        let bytes = canonical_json_bytes(&payload).expect("canonical json");
        let expected = format!(
            r#"{{"nonce_hex":"{}","peer_id":"effects-1","protocol_version":1,"public_key_hex":"{}","role":"effects","timestamp_unix_ms":1733700000000}}"#,
            "aa".repeat(32),
            "bb".repeat(32)
        );
        assert_eq!(String::from_utf8(bytes).unwrap(), expected);

        let preimage = tunnel_hello_signing_bytes(&payload).expect("preimage");
        assert!(preimage.starts_with(b"kata.effects.tunnel.v1\0hello\0{"));
    }

    #[test]
    fn verify_hello_and_welcome_refuse_wrong_key_tamper_skew_and_nonce_mismatch() {
        let peer_sk = SigningKey::from_seed([11u8; 32]);
        let rogue_sk = SigningKey::from_seed([22u8; 32]);
        let control_sk = SigningKey::from_seed([33u8; 32]);
        let now = 1_733_700_000_000;
        let peer_pub = hex::encode(peer_sk.verifying_key().to_bytes());
        let control_pub = hex::encode(control_sk.verifying_key().to_bytes());

        let mut allowed = BTreeSet::new();
        allowed.insert(peer_pub.clone());

        let payload = TunnelHelloPayload {
            gateway_id: None,
            nonce_hex: "11".repeat(32),
            peer_id: "effects-unit".to_owned(),
            protocol_version: 1,
            public_key_hex: peer_pub.clone(),
            role: "effects".to_owned(),
            timestamp_unix_ms: now,
        };
        let sig_hex = hex::encode(
            peer_sk
                .sign(&tunnel_hello_signing_bytes(&payload).unwrap())
                .to_bytes(),
        );

        // Valid hello passes.
        let (pid, pk, nonce) =
            verify_effects_tunnel_hello(&payload, &sig_hex, &allowed, now + 1000, 300_000)
                .expect("valid hello");
        assert_eq!(pid, "effects-unit");
        assert_eq!(pk, peer_pub);
        assert_eq!(nonce, "11".repeat(32));

        // Unauthorized peer key refused.
        let mut rogue_payload = payload.clone();
        rogue_payload.public_key_hex = hex::encode(rogue_sk.verifying_key().to_bytes());
        let rogue_sig = hex::encode(
            rogue_sk
                .sign(&tunnel_hello_signing_bytes(&rogue_payload).unwrap())
                .to_bytes(),
        );
        let (code, _) =
            verify_effects_tunnel_hello(&rogue_payload, &rogue_sig, &allowed, now, 300_000)
                .expect_err("rogue key refused");
        assert_eq!(code, "unauthorized_peer");

        // Tampered payload refused.
        let mut tampered = payload.clone();
        tampered.peer_id = "effects-tampered".to_owned();
        let (code, _) = verify_effects_tunnel_hello(&tampered, &sig_hex, &allowed, now, 300_000)
            .expect_err("tampered payload refused");
        assert_eq!(code, "invalid_signature");

        // Stale timestamp (> 300s) refused.
        let (code, _) =
            verify_effects_tunnel_hello(&payload, &sig_hex, &allowed, now + 300_001, 300_000)
                .expect_err("stale timestamp refused");
        assert_eq!(code, "clock_skew");

        // Welcome verification catches nonce mismatch and wrong control key.
        let EffectsTunnelFrame::TunnelWelcome {
            payload: w_payload,
            signature_hex: w_sig,
        } = sign_effects_tunnel_welcome(&control_sk, &nonce, now + 50).unwrap()
        else {
            panic!("expected TunnelWelcome");
        };
        verify_effects_tunnel_welcome(&w_payload, &w_sig, &control_pub, &nonce, now + 100, 300_000)
            .expect("valid welcome");
        assert!(
            verify_effects_tunnel_welcome(
                &w_payload,
                &w_sig,
                &control_pub,
                &"ff".repeat(32),
                now + 100,
                300_000
            )
            .is_err(),
            "nonce mismatch must be refused"
        );
        assert!(
            verify_effects_tunnel_welcome(
                &w_payload,
                &w_sig,
                &peer_pub,
                &nonce,
                now + 100,
                300_000
            )
            .is_err(),
            "wrong pinned control pubkey must be refused"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn effects_tunnel_handles_rpc_unavailable_reconnect_supersede_and_cf_access_headers() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let repo_dir = tmp.path().join("repo");
        std::fs::create_dir_all(&repo_dir).unwrap();
        for args in [
            &["init", "-b", "main"][..],
            &["config", "user.name", "Tunnel Test"],
            &["config", "user.email", "tunnel@example.invalid"],
        ] {
            let out = std::process::Command::new("git")
                .args(["-C", repo_dir.to_str().unwrap()])
                .args(args)
                .output()
                .expect("git");
            assert!(out.status.success());
        }
        std::fs::write(repo_dir.join("README.md"), "tunnel\n").unwrap();
        for args in [&["add", "README.md"][..], &["commit", "-m", "init"]] {
            let out = std::process::Command::new("git")
                .args(["-C", repo_dir.to_str().unwrap()])
                .args(args)
                .output()
                .expect("git");
            assert!(out.status.success());
        }

        let backend = Arc::new(
            <kata_vcs::JjBackend as kata_vcs::VcsBackend>::open(&repo_dir).expect("open jj"),
        );
        let control_sk = SigningKey::from_seed([41u8; 32]);
        let effects_sk = SigningKey::from_seed([42u8; 32]);
        let control_pub = hex::encode(control_sk.verifying_key().to_bytes());
        let effects_pub = hex::encode(effects_sk.verifying_key().to_bytes());

        let mut allowed_peers = BTreeSet::new();
        allowed_peers.insert(effects_pub);
        let acceptor = EffectsTunnelAcceptor::new(EffectsTunnelAcceptorConfig {
            control_signing_key: control_sk.clone(),
            allowed_peer_pubkeys_hex: allowed_peers,
            max_auth_skew_ms: EFFECTS_TUNNEL_MAX_AUTH_SKEW_MS,
            max_frame_bytes: EFFECTS_TUNNEL_MAX_FRAME_BYTES,
            max_inflight: EFFECTS_TUNNEL_MAX_INFLIGHT,
            on_connected: None,
        });
        let handle = acceptor.handle();

        // Unavailable when no peer connected yet.
        let rpc_client = RemoteEffectsClient::new(
            EffectsEndpoint::Tunnel(Arc::clone(&handle)),
            control_sk.clone(),
        )
        .with_io_timeout(Duration::from_secs(5));
        let client_before = rpc_client.clone();
        let err = tokio::task::spawn_blocking(move || client_before.ping())
            .await
            .unwrap()
            .expect_err("must fail cleanly when disconnected");
        assert!(matches!(err, KataError::Network(_)), "got {err:?}");

        // Observe CF-Access headers on HTTP Upgrade via middleware wrapping acceptor router.
        type ObservedCf = Arc<Mutex<Option<(Option<String>, Option<String>)>>>;
        let observed_cf: ObservedCf = Arc::new(Mutex::new(None));
        let obs_clone = Arc::clone(&observed_cf);
        let inner_acceptor = Arc::clone(&acceptor);
        let app = Router::new().route(
            EFFECTS_TUNNEL_PATH,
            get(move |req: Request| {
                let id = req
                    .headers()
                    .get(HEADER_CF_ACCESS_CLIENT_ID)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                let secret = req
                    .headers()
                    .get(HEADER_CF_ACCESS_CLIENT_SECRET)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                *obs_clone.lock() = Some((id, secret));
                handle_effects_ws_upgrade(State(Arc::clone(&inner_acceptor)), req)
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let effects_server = Arc::new(EffectsRpcServer::new(
            backend,
            None,
            EffectsRpcServerConfig::single_control_pubkey(&control_pub),
        ));
        let client_cfg = EffectsTunnelClientConfig {
            control_url: format!("ws://{addr}{EFFECTS_TUNNEL_PATH}"),
            control_public_key_hex: control_pub.clone(),
            peer_id: "effects-peer-a".to_owned(),
            effects_signing_key: effects_sk.clone(),
            cf_access: Some(TunnelCfAccess::new("cf-id-1", "cf-sec-1").unwrap()),
            max_auth_skew_ms: EFFECTS_TUNNEL_MAX_AUTH_SKEW_MS,
            max_frame_bytes: EFFECTS_TUNNEL_MAX_FRAME_BYTES,
            max_inflight: EFFECTS_TUNNEL_MAX_INFLIGHT,
            on_connected: None,
        };
        let (shutdown1_tx, shutdown1_rx) = watch::channel(false);
        let tunnel1 = EffectsTunnelClient::new(Arc::clone(&effects_server), client_cfg.clone())
            .expect("client1");
        let task1 = tokio::spawn(async move { tunnel1.run(shutdown1_rx).await });

        let peer = handle
            .wait_connected(Duration::from_secs(5))
            .await
            .expect("peer connected");
        assert_eq!(peer, "effects-peer-a");
        assert_eq!(
            *observed_cf.lock(),
            Some((Some("cf-id-1".to_owned()), Some("cf-sec-1".to_owned())))
        );

        let rpc1 = rpc_client.clone();
        let ver = tokio::task::spawn_blocking(move || rpc1.ping())
            .await
            .unwrap()
            .expect("ping over tunnel");
        assert_eq!(ver, EFFECTS_RPC_PROTOCOL_VERSION);

        // Supersede with a second connection using a new peer_id.
        let mut cfg2 = client_cfg;
        cfg2.peer_id = "effects-peer-b".to_owned();
        let (shutdown2_tx, shutdown2_rx) = watch::channel(false);
        let tunnel2 = EffectsTunnelClient::new(effects_server, cfg2).expect("client2");
        let task2 = tokio::spawn(async move { tunnel2.run(shutdown2_rx).await });

        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if handle.connected_peer_id().as_deref() == Some("effects-peer-b") {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("superseded by effects-peer-b");

        let rpc2 = rpc_client.clone();
        let repos = tokio::task::spawn_blocking(move || rpc2.list_repos())
            .await
            .unwrap()
            .expect("list_repos after supersede");
        assert_eq!(repos, vec!["default".to_owned()]);

        let _ = shutdown1_tx.send(true);
        let _ = shutdown2_tx.send(true);
        let _ = task1.await;
        let _ = task2.await;
        server_task.abort();
    }

    #[test]
    fn peer_id_whitespace_and_owner_only_file_hardening_are_refused() {
        let sk = SigningKey::from_seed([77u8; 32]);
        let pub_hex = hex::encode(sk.verifying_key().to_bytes());
        let mut allowed = BTreeSet::new();
        allowed.insert(pub_hex.clone());
        let now = 1_733_700_000_000;

        for bad_peer in [
            "",
            " ",
            "effects peer",
            " effects",
            "effects\t1",
            "effects\n1",
        ] {
            assert!(
                validate_peer_id(bad_peer).is_err(),
                "peer_id {bad_peer:?} must be refused"
            );
            let payload = TunnelHelloPayload {
                gateway_id: None,
                nonce_hex: "11".repeat(32),
                peer_id: bad_peer.to_owned(),
                protocol_version: 1,
                public_key_hex: pub_hex.clone(),
                role: "effects".to_owned(),
                timestamp_unix_ms: now,
            };
            let sig = hex::encode(
                sk.sign(&tunnel_hello_signing_bytes(&payload).unwrap())
                    .to_bytes(),
            );
            let (code, _) = verify_effects_tunnel_hello(&payload, &sig, &allowed, now, 300_000)
                .expect_err("whitespace/control peer_id must be refused");
            assert_eq!(code, "invalid_peer_id");
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let dir = tempfile::tempdir().unwrap();

            // Group-readable file refused.
            let grp = dir.path().join("group.secret");
            std::fs::write(&grp, "secret\n").unwrap();
            std::fs::set_permissions(&grp, std::fs::Permissions::from_mode(0o640)).unwrap();
            assert!(read_owner_only_file(&grp, "test").is_err());

            // Executable owner-only file refused.
            let exe = dir.path().join("exec.secret");
            std::fs::write(&exe, "secret\n").unwrap();
            std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o700)).unwrap();
            assert!(read_owner_only_file(&exe, "test").is_err());

            // Hardlinked file (nlink > 1) refused.
            let orig = dir.path().join("orig.secret");
            let link = dir.path().join("hard.secret");
            std::fs::write(&orig, "secret\n").unwrap();
            std::fs::set_permissions(&orig, std::fs::Permissions::from_mode(0o600)).unwrap();
            assert_eq!(read_owner_only_file(&orig, "test").unwrap(), "secret");
            std::fs::hard_link(&orig, &link).unwrap();
            assert!(read_owner_only_file(&orig, "test").is_err());

            // Symlink refused.
            let sym = dir.path().join("sym.secret");
            std::os::unix::fs::symlink(&orig, &sym).unwrap();
            assert!(read_owner_only_file(&sym, "test").is_err());

            // Oversized (> 64 KiB) refused.
            let big = dir.path().join("big.secret");
            std::fs::write(&big, vec![b'a'; MAX_SECRET_FILE_BYTES + 16]).unwrap();
            std::fs::set_permissions(&big, std::fs::Permissions::from_mode(0o600)).unwrap();
            assert!(read_owner_only_file(&big, "test").is_err());
        }
    }

    #[tokio::test]
    async fn call_envelope_blocking_fails_closed_on_current_thread_runtime() {
        let control_sk = SigningKey::from_seed([51u8; 32]);
        let acceptor = EffectsTunnelAcceptor::new(EffectsTunnelAcceptorConfig {
            control_signing_key: control_sk.clone(),
            allowed_peer_pubkeys_hex: BTreeSet::new(),
            max_auth_skew_ms: EFFECTS_TUNNEL_MAX_AUTH_SKEW_MS,
            max_frame_bytes: EFFECTS_TUNNEL_MAX_FRAME_BYTES,
            max_inflight: EFFECTS_TUNNEL_MAX_INFLIGHT,
            on_connected: None,
        });
        let client =
            RemoteEffectsClient::new(EffectsEndpoint::Tunnel(acceptor.handle()), control_sk)
                .with_io_timeout(Duration::from_secs(30));

        let started = std::time::Instant::now();
        let err = client
            .ping()
            .expect_err("current_thread runtime must fail closed immediately");
        assert!(
            matches!(err, KataError::Internal(ref msg) if msg.contains("current_thread")),
            "expected fail-closed Internal current_thread error, got {err:?}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "must fail immediately without deadlocking, took {:?}",
            started.elapsed()
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_disconnect_fails_in_flight_and_racing_callers_fast() {
        let control_sk = SigningKey::from_seed([61u8; 32]);
        let acceptor = EffectsTunnelAcceptor::new(EffectsTunnelAcceptorConfig {
            control_signing_key: control_sk.clone(),
            allowed_peer_pubkeys_hex: BTreeSet::new(),
            max_auth_skew_ms: EFFECTS_TUNNEL_MAX_AUTH_SKEW_MS,
            max_frame_bytes: EFFECTS_TUNNEL_MAX_FRAME_BYTES,
            max_inflight: EFFECTS_TUNNEL_MAX_INFLIGHT,
            on_connected: None,
        });
        let handle = acceptor.handle();

        // Install a live session whose receiver never replies, then disconnect concurrently.
        let (out_tx, _out_rx) = mpsc::channel::<String>(OUTBOUND_CHANNEL_CAP);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let session = Arc::new(ActiveEffectsSession {
            session_id: 1,
            peer_id: "race-peer".to_owned(),
            peer_pubkey_hex: "aa".repeat(32),
            state: Mutex::new(ActiveEffectsSessionState {
                closed: false,
                close_reason: "disconnected".to_owned(),
                out_tx: Some(out_tx),
                pending: HashMap::new(),
            }),
            inflight: Arc::new(Semaphore::new(64)),
            shutdown_tx,
            max_frame_bytes: EFFECTS_TUNNEL_MAX_FRAME_BYTES,
        });
        handle.install_session(Arc::clone(&session));

        let client =
            RemoteEffectsClient::new(EffectsEndpoint::Tunnel(Arc::clone(&handle)), control_sk)
                .with_io_timeout(Duration::from_secs(30));

        let started = std::time::Instant::now();
        let rpc_task = tokio::task::spawn_blocking(move || client.ping());
        tokio::time::sleep(Duration::from_millis(25)).await;
        handle.disconnect_active();
        assert!(
            *shutdown_rx.borrow(),
            "disconnect_active must signal shutdown_tx"
        );

        let err = rpc_task
            .await
            .unwrap()
            .expect_err("in-flight RPC must fail fast on disconnect");
        assert!(
            matches!(err, KataError::Network(_)),
            "must return Network (not ambiguous Timeout), got {err:?}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "must fail fast without waiting for 30s io_timeout, took {:?}",
            started.elapsed()
        );
        // Any subsequent call against the closed session object also fails immediately.
        assert!(session.state.lock().closed);
        assert!(session.state.lock().out_tx.is_none());
        assert!(session.state.lock().pending.is_empty());
    }

    #[tokio::test]
    async fn failed_upgrade_responses_include_connection_close() {
        let acceptor = EffectsTunnelAcceptor::new(EffectsTunnelAcceptorConfig {
            control_signing_key: SigningKey::from_seed([62u8; 32]),
            allowed_peer_pubkeys_hex: BTreeSet::new(),
            max_auth_skew_ms: EFFECTS_TUNNEL_MAX_AUTH_SKEW_MS,
            max_frame_bytes: EFFECTS_TUNNEL_MAX_FRAME_BYTES,
            max_inflight: EFFECTS_TUNNEL_MAX_INFLIGHT,
            on_connected: None,
        });
        let router = acceptor.router();
        let req = Request::builder()
            .uri(EFFECTS_TUNNEL_PATH)
            .body(axum::body::Body::empty())
            .unwrap();
        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            resp.headers()
                .get(header::CONNECTION)
                .and_then(|v| v.to_str().ok()),
            Some("close")
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn effects_tunnel_presigned_r2_e2e_zero_inline_blobs_dedup_and_tamper_refusal() {
        use std::collections::BTreeMap;
        use std::sync::atomic::{AtomicBool, AtomicUsize};

        use axum::body::Bytes;
        use axum::extract::Path as AxumPath;
        use axum::routing::put;
        use kata_content_contract::{
            CONTENT_PROTOCOL_VERSION, HEADER_AMZ_CONTENT_SHA256, PresignedTransfer, TransferMethod,
        };
        use kata_effects_contract::{ExecutionWorkspaceKey, ExecutionWorkspaceProvider as _};
        use kata_types::cache::CasAddress;
        use kata_types::execution_contract::{ArtifactPrivacy, ArtifactRef};
        use kata_types::primitives::ObjectId;
        use kata_types::target::TargetSpec;
        use kata_types::tree_artifact::{TreeEntryMode, TreeNode, TreePath, WorkTreeInputBounds};
        use kata_types::tree_delta::{TreeChange, TreeChangeKind, TreeDelta};
        use sha2::{Digest as _, Sha256};

        use crate::protocol::EffectsRpcRequest;

        #[derive(Default)]
        struct TunnelMockR2 {
            blobs: Mutex<HashMap<String, Vec<u8>>>,
            put_count: AtomicUsize,
            get_count: AtomicUsize,
            tamper_get: AtomicBool,
            saw_cf_access_header: AtomicBool,
        }

        async fn r2_put(
            State(r2): State<Arc<TunnelMockR2>>,
            AxumPath(oid): AxumPath<String>,
            headers: HeaderMap,
            body: Bytes,
        ) -> StatusCode {
            r2.put_count.fetch_add(1, Ordering::SeqCst);
            if headers.contains_key(HEADER_CF_ACCESS_CLIENT_ID)
                || headers.contains_key(HEADER_CF_ACCESS_CLIENT_SECRET)
            {
                r2.saw_cf_access_header.store(true, Ordering::SeqCst);
            }
            let Some(cl) = headers
                .get(header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<usize>().ok())
            else {
                return StatusCode::LENGTH_REQUIRED;
            };
            if cl != body.len() {
                return StatusCode::BAD_REQUEST;
            }
            let sha = hex::encode(Sha256::digest(&body));
            if headers
                .get(HEADER_AMZ_CONTENT_SHA256)
                .and_then(|v| v.to_str().ok())
                != Some(sha.as_str())
                || sha != oid
            {
                return StatusCode::BAD_REQUEST;
            }
            if headers
                .get("x-r2-signed-token")
                .and_then(|v| v.to_str().ok())
                != Some("sigv4-put")
            {
                return StatusCode::FORBIDDEN;
            }
            r2.blobs.lock().insert(oid, body.to_vec());
            StatusCode::OK
        }

        async fn r2_get(
            State(r2): State<Arc<TunnelMockR2>>,
            AxumPath(oid): AxumPath<String>,
            headers: HeaderMap,
        ) -> Result<Vec<u8>, StatusCode> {
            r2.get_count.fetch_add(1, Ordering::SeqCst);
            if headers.contains_key(HEADER_CF_ACCESS_CLIENT_ID)
                || headers.contains_key(HEADER_CF_ACCESS_CLIENT_SECRET)
            {
                r2.saw_cf_access_header.store(true, Ordering::SeqCst);
            }
            let Some(mut bytes) = r2.blobs.lock().get(&oid).cloned() else {
                return Err(StatusCode::NOT_FOUND);
            };
            if r2.tamper_get.load(Ordering::SeqCst) && !bytes.is_empty() {
                bytes[0] ^= 0xff;
            }
            Ok(bytes)
        }

        // 1. Initialize a real git + jj repo.
        let tmp = tempfile::tempdir().expect("tempdir");
        let repo_dir = tmp.path().join("repo");
        std::fs::create_dir_all(&repo_dir).unwrap();
        for args in [
            &["init", "-b", "main"][..],
            &["config", "user.name", "Presigned Tunnel Test"],
            &["config", "user.email", "presigned@example.invalid"],
        ] {
            let out = std::process::Command::new("git")
                .args(["-C", repo_dir.to_str().unwrap()])
                .args(args)
                .output()
                .expect("git");
            assert!(out.status.success());
        }
        std::fs::write(repo_dir.join(".gitignore"), ".jj/\n").unwrap();
        std::fs::write(repo_dir.join("README.md"), "hello presigned r2 tunnel\n").unwrap();
        for args in [
            &["add", ".gitignore", "README.md"][..],
            &["commit", "-m", "init"],
        ] {
            let out = std::process::Command::new("git")
                .args(["-C", repo_dir.to_str().unwrap()])
                .args(args)
                .output()
                .expect("git");
            assert!(out.status.success());
        }

        // 2. Spin up in-process mock presigned-R2 HTTP server.
        let r2_state = Arc::new(TunnelMockR2::default());
        let r2_app = Router::new()
            .route("/r2/cas/{oid}", put(r2_put).get(r2_get))
            .with_state(Arc::clone(&r2_state));
        let r2_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let r2_addr = r2_listener.local_addr().unwrap();
        let r2_base = format!("http://{r2_addr}");
        let r2_task = tokio::spawn(async move {
            let _ = axum::serve(r2_listener, r2_app).await;
        });

        // 3. Spin up EffectsTunnelAcceptor + EffectsTunnelClient (with CF-Access on WS dial!).
        let backend = Arc::new(
            <kata_vcs::JjBackend as kata_vcs::VcsBackend>::open(&repo_dir).expect("open jj"),
        );
        let control_sk = SigningKey::from_seed([81u8; 32]);
        let effects_sk = SigningKey::from_seed([82u8; 32]);
        let control_pub = hex::encode(control_sk.verifying_key().to_bytes());
        let effects_pub = hex::encode(effects_sk.verifying_key().to_bytes());

        let mut allowed_peers = BTreeSet::new();
        allowed_peers.insert(effects_pub);
        let acceptor = EffectsTunnelAcceptor::new_with_presigned_r2(
            EffectsTunnelAcceptorConfig {
                control_signing_key: control_sk.clone(),
                allowed_peer_pubkeys_hex: allowed_peers,
                max_auth_skew_ms: EFFECTS_TUNNEL_MAX_AUTH_SKEW_MS,
                max_frame_bytes: EFFECTS_TUNNEL_MAX_FRAME_BYTES,
                max_inflight: EFFECTS_TUNNEL_MAX_INFLIGHT,
                on_connected: None,
            },
            true,
        );
        let handle = acceptor.handle();
        let ws_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ws_addr = ws_listener.local_addr().unwrap();
        let ws_task = tokio::spawn(async move {
            let _ = axum::serve(ws_listener, acceptor.router()).await;
        });

        let effects_server = Arc::new(EffectsRpcServer::new(
            backend,
            None,
            EffectsRpcServerConfig::single_control_pubkey(&control_pub),
        ));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let tunnel_client = EffectsTunnelClient::new(
            effects_server,
            EffectsTunnelClientConfig {
                control_url: format!("ws://{ws_addr}{EFFECTS_TUNNEL_PATH}"),
                control_public_key_hex: control_pub,
                peer_id: "effects-presigned-e2e".to_owned(),
                effects_signing_key: effects_sk,
                cf_access: Some(TunnelCfAccess::new("ws-cf-id", "ws-cf-secret").unwrap()),
                max_auth_skew_ms: EFFECTS_TUNNEL_MAX_AUTH_SKEW_MS,
                max_frame_bytes: EFFECTS_TUNNEL_MAX_FRAME_BYTES,
                max_inflight: EFFECTS_TUNNEL_MAX_INFLIGHT,
                on_connected: None,
            },
        )
        .expect("tunnel client");
        let tunnel_task = tokio::spawn(async move { tunnel_client.run(shutdown_rx).await });
        handle
            .wait_connected(Duration::from_secs(5))
            .await
            .expect("tunnel connected");

        // Helper callback responder mimicking ControlDO's zero-RAM presigned R2 callbacks.
        let observed_callback_json = Arc::new(Mutex::new(Vec::<String>::new()));
        let make_callback_handler =
            |r2_state: Arc<TunnelMockR2>, r2_base: String, seen_json: Arc<Mutex<Vec<String>>>| {
                move |cb: CallbackRequest| -> CallbackResponse {
                    let encoded = serde_json::to_string(&cb).unwrap();
                    assert!(
                        !encoded.contains("bytes_b64"),
                        "ZERO inline bytes_b64 frames may traverse /internal/effects-ws: {encoded}"
                    );
                    seen_json.lock().push(encoded);
                    match cb {
                        CallbackRequest::RequestPresignedPut {
                            object_id,
                            size_bytes,
                        } => {
                            if r2_state.blobs.lock().contains_key(&object_id) {
                                return CallbackResponse::AlreadyPresent { object_id };
                            }
                            let oid_bytes: [u8; 32] =
                                hex::decode(&object_id).unwrap().try_into().unwrap();
                            let mut required_headers = BTreeMap::new();
                            required_headers
                                .insert("content-length".to_owned(), size_bytes.to_string());
                            required_headers
                                .insert(HEADER_AMZ_CONTENT_SHA256.to_owned(), object_id.clone());
                            required_headers
                                .insert("x-r2-signed-token".to_owned(), "sigv4-put".to_owned());
                            CallbackResponse::PresignedPut {
                                transfer: PresignedTransfer {
                                    protocol_version: CONTENT_PROTOCOL_VERSION,
                                    method: TransferMethod::Put,
                                    url: format!(
                                        "{r2_base}/r2/cas/{object_id}?X-Amz-Signature=put"
                                    ),
                                    required_headers,
                                    expected_address: CasAddress::sha256(ObjectId::new(oid_bytes)),
                                    expected_size_bytes: size_bytes,
                                    expires_at_unix: 1_900_000_000,
                                },
                            }
                        }
                        CallbackRequest::CommitPresignedPut {
                            object_id,
                            size_bytes,
                        } => {
                            let ok = r2_state
                                .blobs
                                .lock()
                                .get(&object_id)
                                .is_some_and(|b| b.len() as u64 == size_bytes);
                            if ok {
                                CallbackResponse::PresignedPutCommitted { object_id }
                            } else {
                                CallbackResponse::Err {
                                    error: WireKataError {
                                        kind: "storage".to_owned(),
                                        message: format!("R2 HEAD missing {object_id}"),
                                    },
                                }
                            }
                        }
                        CallbackRequest::RequestPresignedGet {
                            object_id,
                            size_bytes,
                        } => {
                            let oid_bytes: [u8; 32] =
                                hex::decode(&object_id).unwrap().try_into().unwrap();
                            CallbackResponse::PresignedGet {
                                transfer: PresignedTransfer {
                                    protocol_version: CONTENT_PROTOCOL_VERSION,
                                    method: TransferMethod::Get,
                                    url: format!(
                                        "{r2_base}/r2/cas/{object_id}?X-Amz-Signature=get"
                                    ),
                                    required_headers: BTreeMap::new(),
                                    expected_address: CasAddress::sha256(ObjectId::new(oid_bytes)),
                                    expected_size_bytes: size_bytes.unwrap_or(0),
                                    expires_at_unix: 1_900_000_000,
                                },
                            }
                        }
                        other => {
                            panic!("unexpected non-presigned callback over WSS tunnel: {other:?}")
                        }
                    }
                }
            };

        // 4. Drive ResolveTarget -> CreateWorkspace -> CommittedBaseTree (x2 for dedup)
        //    -> ApplyWorkDelta (valid + tampered) over the live outbound WSS tunnel!
        let rpc_client = RemoteEffectsClient::new(
            EffectsEndpoint::Tunnel(Arc::clone(&handle)),
            control_sk.clone(),
        )
        .with_io_timeout(Duration::from_secs(10));
        let handle_for_blocking = Arc::clone(&handle);
        let sk_for_blocking = control_sk.clone();
        let r2_for_blocking = Arc::clone(&r2_state);
        let r2_base_for_blocking = r2_base.clone();
        let seen_for_blocking = Arc::clone(&observed_callback_json);

        let parked_sha = tokio::task::spawn_blocking(move || {
            let exec_id = Ulid::new();
            let target = rpc_client
                .resolve_target(exec_id, &TargetSpec::Trunk, None)
                .expect("resolve trunk");
            let key = ExecutionWorkspaceKey::execution(exec_id);
            let ws_handle = rpc_client
                .create_workspace(&key, &target)
                .expect("create workspace");

            // 4a. First CommittedBaseTree uploads members directly to mock R2.
            let tree_req = EffectsRpcRequest::CommittedBaseTree {
                handle: ws_handle.clone(),
                bounds: WorkTreeInputBounds::default(),
            };
            let env1 = SignedRequestEnvelope::sign(&tree_req, &sk_for_blocking, unix_now_ms())
                .expect("sign");
            let resp1 = handle_for_blocking
                .call_envelope_blocking(
                    env1,
                    Duration::from_secs(10),
                    make_callback_handler(
                        Arc::clone(&r2_for_blocking),
                        r2_base_for_blocking.clone(),
                        Arc::clone(&seen_for_blocking),
                    ),
                )
                .expect("transport ok")
                .expect("rpc ok");
            let EffectsRpcResponse::CommittedBaseTree { tree: base_tree } = resp1 else {
                panic!("expected CommittedBaseTree response");
            };
            let puts_after_first = r2_for_blocking.put_count.load(Ordering::SeqCst);
            assert!(
                puts_after_first >= 2,
                "expected at least 2 R2 direct PUTs (.gitignore + README.md), got {puts_after_first}"
            );

            // 4b. Second CommittedBaseTree hits AlreadyPresent -> ZERO additional R2 PUTs!
            let env2 = SignedRequestEnvelope::sign(&tree_req, &sk_for_blocking, unix_now_ms())
                .expect("sign");
            let resp2 = handle_for_blocking
                .call_envelope_blocking(
                    env2,
                    Duration::from_secs(10),
                    make_callback_handler(
                        Arc::clone(&r2_for_blocking),
                        r2_base_for_blocking.clone(),
                        Arc::clone(&seen_for_blocking),
                    ),
                )
                .expect("transport ok")
                .expect("rpc ok");
            assert!(matches!(resp2, EffectsRpcResponse::CommittedBaseTree { .. }));
            assert_eq!(
                r2_for_blocking.put_count.load(Ordering::SeqCst),
                puts_after_first,
                "AlreadyPresent must skip redundant R2 HTTP PUTs"
            );

            // 4c. Seed a new file in mock R2 and apply it via ApplyWorkDelta -> RequestPresignedGet.
            let delta_bytes = b"applied-via-presigned-r2-get\n".to_vec();
            let delta_oid = ObjectId::new(Sha256::digest(&delta_bytes).into());
            r2_for_blocking
                .blobs
                .lock()
                .insert(delta_oid.to_string(), delta_bytes.clone());
            let base_manifest_oid = ObjectId::new(Sha256::digest(&base_tree.manifest_bytes).into());
            let base_ref = ArtifactRef::new(
                base_manifest_oid,
                base_tree.manifest_bytes.len() as u64,
                ArtifactPrivacy::Public,
            );
            let delta = TreeDelta::new(
                base_ref.clone(),
                vec![TreeChange {
                    path: TreePath::new("presigned-delta.txt").unwrap(),
                    change: TreeChangeKind::Write {
                        node: TreeNode::File {
                            mode: TreeEntryMode::Regular,
                            object: delta_oid,
                            size_bytes: delta_bytes.len() as u64,
                        },
                    },
                }],
            )
            .unwrap();
            let apply_req = EffectsRpcRequest::ApplyWorkDelta {
                handle: ws_handle.clone(),
                expected_wc_commit: base_tree.candidate_commit_id.clone(),
                delta,
                effect_tag: "presigned-apply-1".to_owned(),
            };
            let env3 = SignedRequestEnvelope::sign(&apply_req, &sk_for_blocking, unix_now_ms())
                .expect("sign");
            let resp3 = handle_for_blocking
                .call_envelope_blocking(
                    env3,
                    Duration::from_secs(10),
                    make_callback_handler(
                        Arc::clone(&r2_for_blocking),
                        r2_base_for_blocking.clone(),
                        Arc::clone(&seen_for_blocking),
                    ),
                )
                .expect("transport ok")
                .expect("apply_work_delta ok");
            let EffectsRpcResponse::AppliedCandidate { applied } = resp3 else {
                panic!("expected AppliedCandidate");
            };
            assert!(r2_for_blocking.get_count.load(Ordering::SeqCst) >= 1);

            // 4d. Tampered R2 GET body MUST fail closed on SHA-256 verification!
            let tampered_bytes = b"should-never-land-when-corrupt\n".to_vec();
            let tampered_oid = ObjectId::new(Sha256::digest(&tampered_bytes).into());
            r2_for_blocking
                .blobs
                .lock()
                .insert(tampered_oid.to_string(), tampered_bytes.clone());
            r2_for_blocking.tamper_get.store(true, Ordering::SeqCst);
            let bad_delta = TreeDelta::new(
                base_ref,
                vec![TreeChange {
                    path: TreePath::new("tampered.txt").unwrap(),
                    change: TreeChangeKind::Write {
                        node: TreeNode::File {
                            mode: TreeEntryMode::Regular,
                            object: tampered_oid,
                            size_bytes: tampered_bytes.len() as u64,
                        },
                    },
                }],
            )
            .unwrap();
            let bad_req = EffectsRpcRequest::ApplyWorkDelta {
                handle: ws_handle,
                expected_wc_commit: applied.commit_id.clone(),
                delta: bad_delta,
                effect_tag: "presigned-apply-tampered".to_owned(),
            };
            let env4 = SignedRequestEnvelope::sign(&bad_req, &sk_for_blocking, unix_now_ms())
                .expect("sign");
            let resp4 = handle_for_blocking
                .call_envelope_blocking(
                    env4,
                    Duration::from_secs(10),
                    make_callback_handler(
                        Arc::clone(&r2_for_blocking),
                        r2_base_for_blocking,
                        seen_for_blocking,
                    ),
                )
                .expect("transport ok");
            let Err(WireRpcError::Kata(wire_err)) = resp4 else {
                panic!("tampered R2 GET must fail closed with Kata error, got {resp4:?}");
            };
            assert!(
                wire_err.message.contains("SHA-256 mismatch"),
                "expected SHA-256 mismatch refusal, got: {wire_err:?}"
            );
            r2_for_blocking.tamper_get.store(false, Ordering::SeqCst);

            let parked = rpc_client
                .park_workspace_recorded(&key, Some("presigned-ok"), &applied.commit_id)
                .expect("park recorded");
            parked.commit_sha
        })
        .await
        .expect("join blocking");

        // 5. External git observer confirms `presigned-delta.txt` landed and `tampered.txt` did not!
        let git_show = std::process::Command::new("git")
            .args([
                "-C",
                repo_dir.to_str().unwrap(),
                "show",
                &format!("{parked_sha}:presigned-delta.txt"),
            ])
            .output()
            .expect("git show");
        assert!(git_show.status.success());
        assert_eq!(
            String::from_utf8_lossy(&git_show.stdout),
            "applied-via-presigned-r2-get\n"
        );
        let git_tampered = std::process::Command::new("git")
            .args([
                "-C",
                repo_dir.to_str().unwrap(),
                "show",
                &format!("{parked_sha}:tampered.txt"),
            ])
            .output()
            .expect("git show tampered");
        assert!(
            !git_tampered.status.success(),
            "tampered file must never land in git"
        );
        assert!(
            !r2_state.saw_cf_access_header.load(Ordering::SeqCst),
            "CF-Access headers must NEVER be sent to presigned R2 URLs"
        );
        {
            let seen = observed_callback_json.lock();
            assert!(!seen.is_empty());
            assert!(
                seen.iter().all(|j| !j.contains("bytes_b64")),
                "zero bytes_b64 frames traversed /internal/effects-ws"
            );
        }

        let _ = shutdown_tx.send(true);
        let _ = tunnel_task.await;
        ws_task.abort();
        r2_task.abort();
    }
}
