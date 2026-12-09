//! Zero-inbound-control-port outbound Ed25519 WSS reverse tunnel for
//! `kata-gateway` (ADR 0009).
//!
//! `kata-gateway` dials OUTBOUND (`ws://` or `wss://` via `rustls-platform-verifier`
//! and optional Cloudflare Access Service Auth headers) to `/internal/gateway-ws`
//! on native `kata-control` or Cloudflare `ControlDO`:
//!
//! * Mutual Ed25519 challenge-response handshake (`TunnelHello` / `TunnelWelcome` /
//!   `TunnelRefuse`) over domain `b"kata.gateway.tunnel.v1\0"` with deterministic
//!   sorted-key compact canonical JSON signing preimages and a 5-minute clock-skew
//!   window.
//! * Multiplexed `gateway_http_request` / `gateway_http_response` frames plus
//!   `ping`/`pong` heartbeats.
//! * **Fail-closed security boundary on `kata-gateway`:** ONLY `GET`/`POST`/`DELETE`
//!   requests targeting strictly `/control/v1/*` (rejecting `..`, `.`, `//`, `%`-encoded
//!   traversal, backslashes, fragments, control chars, `/healthz`, and `/v1/*` with
//!   `403 Forbidden` BEFORE touching `tower::ServiceExt::oneshot`), bounded request
//!   and response body sizes (`<= 4 MiB`), bounded concurrency (`<= 64`), and stripped
//!   hop-by-hop + edge auth headers.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use futures::{SinkExt as _, StreamExt as _};
use hyper_util::rt::TokioIo;
use kata_crypto::{Signature, SigningKey, VerifyingKey};
use kata_gateway_contract::{
    CfAccessAuth, GatewayContractError, GatewayErrorBody, GatewayRefusalCode,
    HEADER_CF_ACCESS_CLIENT_ID, HEADER_CF_ACCESS_CLIENT_SECRET,
};
use parking_lot::{Mutex, RwLock};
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

use crate::{ensure_rustls_provider, unix_now_ms};

/// Canonical domain prefix for `kata-gateway` outbound control-tunnel signatures (ADR 0009).
pub const GATEWAY_TUNNEL_DOMAIN: &[u8] = b"kata.gateway.tunnel.v1\0";

/// Current wire version of the `kata-gateway` outbound control-tunnel protocol.
pub const GATEWAY_TUNNEL_PROTOCOL_VERSION: u32 = 1;

/// Role identifier carried inside `TunnelHello` / `TunnelWelcome` for `kata-gateway`.
pub const GATEWAY_TUNNEL_ROLE: &str = "gateway";

/// Canonical WebSocket endpoint path mounted by `kata-control` and `ControlDO`.
pub const GATEWAY_TUNNEL_PATH: &str = "/internal/gateway-ws";

/// Maximum allowed clock skew for mutual tunnel handshake frames (5 minutes).
pub const GATEWAY_TUNNEL_MAX_AUTH_SKEW_MS: u64 = 300_000;

/// Maximum decoded HTTP request or response body size over `/internal/gateway-ws` (4 MiB).
pub const GATEWAY_TUNNEL_MAX_BODY_BYTES: usize = 4 * 1024 * 1024;

/// Maximum encoded WebSocket frame size on `/internal/gateway-ws` (8 MiB, fitting a
/// 4 MiB base64-encoded body plus headers and JSON envelope).
pub const GATEWAY_TUNNEL_MAX_FRAME_BYTES: usize = 8 * 1024 * 1024;

/// Maximum concurrent in-flight tunneled control requests per gateway connection.
pub const GATEWAY_TUNNEL_MAX_INFLIGHT: usize = 64;

/// Default timeout for control-plane HTTP-over-WS requests.
pub const DEFAULT_GATEWAY_TUNNEL_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

const HELLO_LABEL: &[u8] = b"hello\0";
const WELCOME_LABEL: &[u8] = b"welcome\0";
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(20);
const INITIAL_RECONNECT_BACKOFF: Duration = Duration::from_millis(200);
const MAX_RECONNECT_BACKOFF: Duration = Duration::from_secs(10);
const OUTBOUND_CHANNEL_CAP: usize = 128;
const MAX_TUNNEL_HEADERS: usize = 64;
const MAX_TUNNEL_HEADER_LEN: usize = 8192;
const MAX_PATH_AND_QUERY_LEN: usize = 4096;

/// Hop-by-hop and edge-only headers stripped on both inbound tunneled requests
/// and outbound tunneled responses.
const STRIPPED_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
    "host",
    HEADER_CF_ACCESS_CLIENT_ID,
    HEADER_CF_ACCESS_CLIENT_SECRET,
];

/// Validate and canonicalize a gateway tunnel identifier (`[a-z0-9._-]`, 1..=128
/// chars, no `..`, cannot start/end with `.` or `-`).
pub fn validate_canonical_gateway_id(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err("gateway_id must be 1..=128 characters".to_owned());
    }
    if trimmed != raw {
        return Err("gateway_id must not have leading or trailing whitespace".to_owned());
    }
    let lower = trimmed.to_ascii_lowercase();
    if !lower
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(format!(
            "gateway_id {raw:?} contains invalid characters; allowed: [a-z0-9._-]"
        ));
    }
    if lower.starts_with(['.', '-']) || lower.ends_with(['.', '-']) || lower.contains("..") {
        return Err(format!(
            "gateway_id {raw:?} must not start/end with '.' or '-' or contain '..'"
        ));
    }
    Ok(lower)
}

/// Parse a `<gateway_id>=<64-hex-ed25519-pubkey>` authorization binding used by
/// `kata-control --gateway-tunnel-public-key` to pin each gateway's Ed25519 key
/// strictly to its own canonical `gateway_id`.
pub fn parse_gateway_tunnel_key_binding(raw: &str) -> Result<(String, String), String> {
    let trimmed = raw.trim();
    let Some((raw_id, raw_key)) = trimmed.split_once('=') else {
        return Err(format!(
            "gateway tunnel public key {trimmed:?} must be formatted as \
             `<gateway_id>=<64-hex-ed25519-pubkey>` to bind each key to a specific gateway_id"
        ));
    };
    let gateway_id = validate_canonical_gateway_id(raw_id)?;
    let key_lower = raw_key.trim().to_ascii_lowercase();
    let key_bytes = decode_hex_32(&key_lower, "public_key").map_err(|(_, msg)| msg)?;
    VerifyingKey::from_bytes(key_bytes)
        .map_err(|err| format!("invalid Ed25519 public key for gateway {gateway_id:?}: {err}"))?;
    Ok((gateway_id, key_lower))
}

fn validate_peer_id(raw: &str) -> Result<(), String> {
    if raw.is_empty() || raw.len() > 128 || raw.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err("peer_id must be 1..=128 non-whitespace printable characters".to_owned());
    }
    Ok(())
}

/// Validate a tunneled HTTP method strictly against `{GET, POST, DELETE}`.
pub fn validate_control_method(raw: &str) -> Result<Method, String> {
    match raw {
        "GET" => Ok(Method::GET),
        "POST" => Ok(Method::POST),
        "DELETE" => Ok(Method::DELETE),
        other => Err(format!(
            "tunneled gateway control method {other:?} refused; only GET, POST, DELETE are permitted"
        )),
    }
}

fn percent_decode_path(raw_path: &str) -> Result<String, String> {
    let bytes = raw_path.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err("malformed percent-encoding in tunneled path".to_owned());
            }
            let hi = (bytes[i + 1] as char)
                .to_digit(16)
                .ok_or_else(|| "invalid hex digit in percent-encoded path".to_owned())?;
            let lo = (bytes[i + 2] as char)
                .to_digit(16)
                .ok_or_else(|| "invalid hex digit in percent-encoded path".to_owned())?;
            let byte = u8::try_from((hi << 4) | lo).expect("two hex digits fit u8");
            if byte == 0 || byte < 0x20 || byte == 0x7f {
                return Err("percent-encoded control character in tunneled path".to_owned());
            }
            decoded.push(byte);
            i += 3;
        } else {
            decoded.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(decoded).map_err(|_| "non-UTF-8 percent-encoded tunneled path".to_owned())
}

fn validate_control_path_only(path: &str) -> Result<(), String> {
    if !path.starts_with("/control/v1/") || path.len() <= "/control/v1/".len() {
        return Err(format!(
            "tunneled gateway path {path:?} is outside strictly allowed /control/v1/* namespace"
        ));
    }
    if path.contains("//") || path.contains('\\') {
        return Err(format!(
            "tunneled gateway path {path:?} contains disallowed '//' or backslash"
        ));
    }
    for segment in path.split('/').skip(1) {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(format!(
                "tunneled gateway path {path:?} contains disallowed path segment {segment:?}"
            ));
        }
    }
    Ok(())
}

/// Strictly validate `path_and_query` before calling `tower::ServiceExt::oneshot`.
///
/// Refused set (all rejected with `403 Forbidden` before touching axum):
/// * Any path not strictly starting with `/control/v1/` (including `/v1/*`, `/healthz`, `/control/v1/`).
/// * Any `..` or `.` segment, raw or percent-encoded (`%2e%2e`, `%2f`, etc.).
/// * Any `//`, backslash `\`, whitespace, `#` fragment, NUL, or ASCII control char.
pub fn validate_control_path_and_query(raw: &str) -> Result<Uri, String> {
    if raw.is_empty() || raw.len() > MAX_PATH_AND_QUERY_LEN {
        return Err("tunneled path_and_query is empty or exceeds max length".to_owned());
    }
    if raw
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || c == '\\' || c == '#')
    {
        return Err("tunneled path_and_query contains forbidden control, whitespace, backslash, or fragment characters".to_owned());
    }
    let (path, _query) = match raw.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (raw, None),
    };
    validate_control_path_only(path)?;
    let decoded = percent_decode_path(path)?;
    validate_control_path_only(&decoded)?;
    let uri: Uri = raw
        .parse()
        .map_err(|err| format!("invalid tunneled URI {raw:?}: {err}"))?;
    if uri.scheme().is_some() || uri.authority().is_some() {
        return Err(
            "tunneled path_and_query must be origin-form only (no scheme/authority)".to_owned(),
        );
    }
    Ok(uri)
}

/// Serialize `value` into deterministic sorted-key compact JSON bytes (no
/// whitespace, object keys recursively sorted lexicographically).
pub fn canonical_json_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, GatewayContractError> {
    let val = serde_json::to_value(value).map_err(|err| {
        GatewayContractError::Unavailable(format!("canonical_json to_value: {err}"))
    })?;
    let mut out = Vec::new();
    write_canonical_json(&val, &mut out).map_err(|err| {
        GatewayContractError::Unavailable(format!("canonical_json encode: {err}"))
    })?;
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

/// Payload signed inside `TunnelHello` on `/internal/gateway-ws`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayTunnelHelloPayload {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_id: Option<String>,
    pub nonce_hex: String,
    pub peer_id: String,
    pub protocol_version: u32,
    pub public_key_hex: String,
    pub role: String,
    pub timestamp_unix_ms: u64,
}

/// Payload signed inside `TunnelWelcome` on `/internal/gateway-ws`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayTunnelWelcomePayload {
    pub control_nonce_hex: String,
    pub control_public_key_hex: String,
    pub peer_nonce_hex: String,
    pub protocol_version: u32,
    pub role: String,
    pub timestamp_unix_ms: u64,
}

/// Build canonical Ed25519 signing preimage for `TunnelHello` on `/internal/gateway-ws`.
pub fn gateway_hello_signing_bytes(
    payload: &GatewayTunnelHelloPayload,
) -> Result<Vec<u8>, GatewayContractError> {
    let body = canonical_json_bytes(payload)?;
    let mut out = Vec::with_capacity(GATEWAY_TUNNEL_DOMAIN.len() + HELLO_LABEL.len() + body.len());
    out.extend_from_slice(GATEWAY_TUNNEL_DOMAIN);
    out.extend_from_slice(HELLO_LABEL);
    out.extend_from_slice(&body);
    Ok(out)
}

/// Build canonical Ed25519 signing preimage for `TunnelWelcome` on `/internal/gateway-ws`.
pub fn gateway_welcome_signing_bytes(
    payload: &GatewayTunnelWelcomePayload,
) -> Result<Vec<u8>, GatewayContractError> {
    let body = canonical_json_bytes(payload)?;
    let mut out =
        Vec::with_capacity(GATEWAY_TUNNEL_DOMAIN.len() + WELCOME_LABEL.len() + body.len());
    out.extend_from_slice(GATEWAY_TUNNEL_DOMAIN);
    out.extend_from_slice(WELCOME_LABEL);
    out.extend_from_slice(&body);
    Ok(out)
}

/// Every JSON text frame exchanged on `/internal/gateway-ws` (ADR 0009).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GatewayTunnelFrame {
    TunnelHello {
        payload: GatewayTunnelHelloPayload,
        signature_hex: String,
    },
    TunnelWelcome {
        payload: GatewayTunnelWelcomePayload,
        signature_hex: String,
    },
    TunnelRefuse {
        code: String,
        reason: String,
    },
    GatewayHttpRequest {
        request_id: String,
        method: String,
        path_and_query: String,
        headers: Vec<(String, String)>,
        body_b64: String,
    },
    GatewayHttpResponse {
        request_id: String,
        status: u16,
        headers: Vec<(String, String)>,
        body_b64: String,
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

/// Verified identity extracted from a valid gateway `TunnelHello`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedGatewayTunnelHello {
    pub gateway_id: String,
    pub peer_id: String,
    pub public_key_hex: String,
    pub nonce_hex: String,
}

/// Validate a `TunnelHello` frame on `kata-control`, enforcing that the peer's
/// public key is explicitly bound to its claimed canonical `gateway_id` inside
/// `allowed_gateways` (`gateway_id -> lowercase 64-hex pubkey`).
pub fn verify_gateway_tunnel_hello(
    payload: &GatewayTunnelHelloPayload,
    signature_hex: &str,
    allowed_gateways: &BTreeMap<String, String>,
    now_ms: u64,
    max_auth_skew_ms: u64,
) -> Result<VerifiedGatewayTunnelHello, (String, String)> {
    if payload.protocol_version != GATEWAY_TUNNEL_PROTOCOL_VERSION {
        return Err((
            "unsupported_protocol".to_owned(),
            format!(
                "unsupported gateway tunnel protocol version {}; expected {GATEWAY_TUNNEL_PROTOCOL_VERSION}",
                payload.protocol_version
            ),
        ));
    }
    if payload.role != GATEWAY_TUNNEL_ROLE {
        return Err((
            "invalid_role".to_owned(),
            format!(
                "expected tunnel role {GATEWAY_TUNNEL_ROLE:?}, got {:?}",
                payload.role
            ),
        ));
    }
    let Some(raw_gw_id) = payload.gateway_id.as_deref() else {
        return Err((
            "invalid_gateway_id".to_owned(),
            "gateway tunnel hello must set non-empty gateway_id".to_owned(),
        ));
    };
    let gateway_id = validate_canonical_gateway_id(raw_gw_id)
        .map_err(|reason| ("invalid_gateway_id".to_owned(), reason))?;
    validate_peer_id(&payload.peer_id).map_err(|reason| ("invalid_peer_id".to_owned(), reason))?;
    let _ = decode_hex_32(&payload.nonce_hex, "nonce")?;
    let pub_bytes = decode_hex_32(&payload.public_key_hex, "public_key")?;
    let pubkey_lower = payload.public_key_hex.to_ascii_lowercase();
    let expected_pubkey = allowed_gateways.get(&gateway_id).ok_or_else(|| {
        (
            "unauthorized_peer".to_owned(),
            format!("gateway tunnel gateway_id {gateway_id:?} is not authorized"),
        )
    })?;
    if expected_pubkey != &pubkey_lower {
        return Err((
            "unauthorized_peer".to_owned(),
            format!(
                "gateway tunnel peer pubkey {pubkey_lower} is not authorized for gateway_id {gateway_id:?}"
            ),
        ));
    }
    let skew = now_ms.abs_diff(payload.timestamp_unix_ms);
    if skew > max_auth_skew_ms {
        return Err((
            "clock_skew".to_owned(),
            format!(
                "gateway tunnel hello timestamp skew {skew}ms exceeds max {max_auth_skew_ms}ms"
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
    let preimage = gateway_hello_signing_bytes(payload)
        .map_err(|err| ("internal_error".to_owned(), err.to_string()))?;
    verifying_key.verify(&preimage, &signature).map_err(|err| {
        (
            "invalid_signature".to_owned(),
            format!("gateway tunnel hello signature verification failed: {err}"),
        )
    })?;
    Ok(VerifiedGatewayTunnelHello {
        gateway_id,
        peer_id: payload.peer_id.clone(),
        public_key_hex: pubkey_lower,
        nonce_hex: payload.nonce_hex.clone(),
    })
}

/// Sign a `TunnelWelcome` frame on `kata-control`.
pub fn sign_gateway_tunnel_welcome(
    control_signing_key: &SigningKey,
    peer_nonce_hex: &str,
    now_ms: u64,
) -> Result<GatewayTunnelFrame, GatewayContractError> {
    let payload = GatewayTunnelWelcomePayload {
        control_nonce_hex: random_nonce_hex(),
        control_public_key_hex: hex::encode(control_signing_key.verifying_key().to_bytes()),
        peer_nonce_hex: peer_nonce_hex.to_owned(),
        protocol_version: GATEWAY_TUNNEL_PROTOCOL_VERSION,
        role: GATEWAY_TUNNEL_ROLE.to_owned(),
        timestamp_unix_ms: now_ms,
    };
    let preimage = gateway_welcome_signing_bytes(&payload)?;
    let sig = control_signing_key.sign(&preimage);
    Ok(GatewayTunnelFrame::TunnelWelcome {
        payload,
        signature_hex: hex::encode(sig.to_bytes()),
    })
}

/// Verify a `TunnelWelcome` frame on `kata-gateway` against the pinned control
/// public key and echoed client nonce.
pub fn verify_gateway_tunnel_welcome(
    payload: &GatewayTunnelWelcomePayload,
    signature_hex: &str,
    pinned_control_pubkey_hex: &str,
    expected_peer_nonce_hex: &str,
    now_ms: u64,
    max_auth_skew_ms: u64,
) -> Result<(), GatewayContractError> {
    let invalid = |msg: String| GatewayContractError::Refused {
        code: GatewayRefusalCode::InvalidSignature,
        message: msg,
        should_retry: false,
    };
    if payload.protocol_version != GATEWAY_TUNNEL_PROTOCOL_VERSION {
        return Err(invalid(format!(
            "unsupported gateway tunnel welcome version {}; expected {GATEWAY_TUNNEL_PROTOCOL_VERSION}",
            payload.protocol_version
        )));
    }
    if payload.role != GATEWAY_TUNNEL_ROLE {
        return Err(invalid(format!(
            "gateway tunnel welcome role mismatch: expected {GATEWAY_TUNNEL_ROLE:?}, got {:?}",
            payload.role
        )));
    }
    if payload.peer_nonce_hex != expected_peer_nonce_hex {
        return Err(invalid(
            "gateway tunnel welcome peer_nonce_hex mismatch".to_owned(),
        ));
    }
    decode_hex_32(&payload.control_nonce_hex, "control_nonce").map_err(|(_, msg)| invalid(msg))?;
    let pub_bytes = decode_hex_32(&payload.control_public_key_hex, "control_public_key")
        .map_err(|(_, msg)| invalid(msg))?;
    let pinned_lower = pinned_control_pubkey_hex.trim().to_ascii_lowercase();
    if payload.control_public_key_hex.to_ascii_lowercase() != pinned_lower {
        return Err(invalid(format!(
            "gateway tunnel control public key mismatch: got {}, expected {pinned_lower}",
            payload.control_public_key_hex
        )));
    }
    let skew = now_ms.abs_diff(payload.timestamp_unix_ms);
    if skew > max_auth_skew_ms {
        return Err(invalid(format!(
            "gateway tunnel welcome timestamp skew {skew}ms exceeds max {max_auth_skew_ms}ms"
        )));
    }
    let verifying_key = VerifyingKey::from_bytes(pub_bytes)
        .map_err(|err| invalid(format!("invalid control Ed25519 key: {err}")))?;
    let sig_bytes = decode_hex_64(signature_hex).map_err(|(_, msg)| invalid(msg))?;
    let signature = Signature::from_bytes(sig_bytes);
    let preimage = gateway_welcome_signing_bytes(payload)?;
    verifying_key
        .verify(&preimage, &signature)
        .map_err(|err| invalid(format!("gateway tunnel welcome signature failed: {err}")))?;
    Ok(())
}

/// Resolve optional Cloudflare Access headers from `--cf-access-client-id-file` /
/// `--cf-access-client-secret-file` (owner-only `0600` regular non-symlink files)
/// or fallback `CF_ACCESS_CLIENT_ID` / `CF_ACCESS_CLIENT_SECRET` env vars.
pub fn resolve_tunnel_cf_access(
    id_file: Option<&Path>,
    secret_file: Option<&Path>,
    env_id: Option<&str>,
    env_secret: Option<&str>,
) -> Result<Option<CfAccessAuth>, GatewayContractError> {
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
        (Some(cid), Some(csec)) => Ok(Some(CfAccessAuth::new(cid, csec)?)),
        (Some(_), None) => Err(GatewayContractError::Refused {
            code: GatewayRefusalCode::InvalidRequest,
            message: "CF Access client ID configured without matching client secret \
                      (--cf-access-client-secret-file or CF_ACCESS_CLIENT_SECRET)"
                .to_owned(),
            should_retry: false,
        }),
        (None, Some(_)) => Err(GatewayContractError::Refused {
            code: GatewayRefusalCode::InvalidRequest,
            message: "CF Access client secret configured without matching client ID \
                      (--cf-access-client-id-file or CF_ACCESS_CLIENT_ID)"
                .to_owned(),
            should_retry: false,
        }),
    }
}

const MAX_SECRET_FILE_BYTES: usize = 64 * 1024;

fn read_owner_only_file(path: &Path, label: &str) -> Result<String, GatewayContractError> {
    use std::io::Read as _;

    let invalid = |msg: String| GatewayContractError::Refused {
        code: GatewayRefusalCode::InvalidRequest,
        message: msg,
        should_retry: false,
    };
    let meta = std::fs::symlink_metadata(path)
        .map_err(|err| invalid(format!("stat {label} file {}: {err}", path.display())))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(invalid(format!(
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
            .map_err(|err| invalid(format!("open {label} file {}: {err}", path.display())))?
    };
    #[cfg(not(unix))]
    let file = std::fs::File::open(path)
        .map_err(|err| invalid(format!("open {label} file {}: {err}", path.display())))?;

    let fd_meta = file
        .metadata()
        .map_err(|err| invalid(format!("fstat {label} file {}: {err}", path.display())))?;
    if !fd_meta.is_file() {
        return Err(invalid(format!(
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
            return Err(invalid(format!(
                "{label} file {} must be owned by uid {euid} with mode 0600 (or 0400, no \
                 group/other/execute access); got uid {} mode {mode:04o}",
                path.display(),
                fd_meta.uid(),
            )));
        }
        if fd_meta.nlink() != 1 {
            return Err(invalid(format!(
                "{label} file {} must not have multiple hard links (nlink={})",
                path.display(),
                fd_meta.nlink()
            )));
        }
    }
    let mut raw = String::new();
    file.take((MAX_SECRET_FILE_BYTES + 1) as u64)
        .read_to_string(&mut raw)
        .map_err(|err| invalid(format!("read {label} file {}: {err}", path.display())))?;
    if raw.len() > MAX_SECRET_FILE_BYTES {
        return Err(invalid(format!(
            "{label} file {} exceeds {} byte secret limit",
            path.display(),
            MAX_SECRET_FILE_BYTES
        )));
    }
    let trimmed = raw.trim().to_owned();
    if trimmed.is_empty() {
        return Err(invalid(format!("{label} file {} is empty", path.display())));
    }
    Ok(trimmed)
}

/// Load a 32-byte hex Ed25519 signing seed from an owner-only (`0600`) regular
/// file, or generate and persist one atomically with `0600` permissions if absent.
pub fn load_or_create_gateway_key(path: &Path) -> Result<SigningKey, GatewayContractError> {
    if path.exists() || std::fs::symlink_metadata(path).is_ok() {
        let hex_seed = read_owner_only_file(path, "gateway Ed25519 key")?;
        let seed: [u8; 32] = hex::decode(&hex_seed)
            .map_err(|err| {
                GatewayContractError::Unavailable(format!(
                    "decode gateway Ed25519 key {}: {err}",
                    path.display()
                ))
            })?
            .try_into()
            .map_err(|_| {
                GatewayContractError::Unavailable(format!(
                    "gateway Ed25519 key {} must be 32 bytes (64 hex chars)",
                    path.display()
                ))
            })?;
        return Ok(SigningKey::from_seed(seed));
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|err| {
            GatewayContractError::Unavailable(format!(
                "create parent dir for gateway key {}: {err}",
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
                GatewayContractError::Unavailable(format!(
                    "create gateway key {}: {err}",
                    path.display()
                ))
            })?;
        file.write_all(encoded.as_bytes()).map_err(|err| {
            GatewayContractError::Unavailable(format!(
                "write gateway key {}: {err}",
                path.display()
            ))
        })?;
        file.sync_all().map_err(|err| {
            GatewayContractError::Unavailable(format!(
                "fsync gateway key {}: {err}",
                path.display()
            ))
        })?;
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, encoded).map_err(|err| {
            GatewayContractError::Unavailable(format!(
                "write gateway key {}: {err}",
                path.display()
            ))
        })?;
    }
    Ok(key)
}

fn tunnel_ws_config(max_frame_bytes: usize) -> WebSocketConfig {
    WebSocketConfig::default()
        .max_message_size(Some(max_frame_bytes))
        .max_frame_size(Some(max_frame_bytes))
}

fn encode_frame(
    frame: &GatewayTunnelFrame,
    max_bytes: usize,
) -> Result<String, GatewayContractError> {
    let text = serde_json::to_string(frame).map_err(|err| {
        GatewayContractError::Unavailable(format!("encode gateway tunnel frame: {err}"))
    })?;
    if text.len() > max_bytes {
        return Err(GatewayContractError::Unavailable(format!(
            "gateway tunnel frame size {} exceeds max {max_bytes}",
            text.len()
        )));
    }
    Ok(text)
}

fn decode_ws_text_frame(
    msg: Message,
    max_bytes: usize,
) -> Result<Option<GatewayTunnelFrame>, GatewayContractError> {
    match msg {
        Message::Text(text) => {
            if text.len() > max_bytes {
                return Err(GatewayContractError::Unavailable(format!(
                    "gateway tunnel frame size {} exceeds max {max_bytes}",
                    text.len()
                )));
            }
            let frame = serde_json::from_str(&text).map_err(|err| {
                GatewayContractError::Unavailable(format!("decode gateway tunnel frame: {err}"))
            })?;
            Ok(Some(frame))
        }
        Message::Ping(_) | Message::Pong(_) => Ok(None),
        Message::Close(_) => Err(GatewayContractError::Unavailable(
            "gateway tunnel closed by peer".to_owned(),
        )),
        Message::Binary(_) | Message::Frame(_) => Err(GatewayContractError::Unavailable(
            "gateway tunnel expects JSON text frames only".to_owned(),
        )),
    }
}

fn collect_connection_nominated_headers(headers: &[(String, String)]) -> BTreeSet<String> {
    let mut extra = BTreeSet::new();
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("connection") {
            for token in v.split(',') {
                let name = token.trim().to_ascii_lowercase();
                if !name.is_empty() {
                    extra.insert(name);
                }
            }
        }
    }
    extra
}

fn is_stripped_header(name_lower: &str, connection_tokens: &BTreeSet<String>) -> bool {
    STRIPPED_HEADERS.contains(&name_lower) || connection_tokens.contains(name_lower)
}

fn json_error_tunnel_response(
    request_id: String,
    status: StatusCode,
    code: GatewayRefusalCode,
    message: String,
) -> GatewayTunnelFrame {
    let body = serde_json::to_vec(&GatewayErrorBody {
        code,
        message,
        should_retry: false,
    })
    .unwrap_or_default();
    GatewayTunnelFrame::GatewayHttpResponse {
        request_id,
        status: status.as_u16(),
        headers: vec![("content-type".to_owned(), "application/json".to_owned())],
        body_b64: BASE64.encode(&body),
    }
}

/// Validate and dispatch one tunneled `GatewayHttpRequest` against `control_router`.
///
/// Enforces EVERY ADR 0009 security boundary (strict `GET`/`POST`/`DELETE`,
/// strict `/control/v1/*` path with zero traversal/control chars/`//`, `<= 4 MiB`
/// decoded body cap, hop-by-hop header stripping) BEFORE invoking
/// `tower::ServiceExt::oneshot`.
pub async fn dispatch_tunneled_control_request(
    control_router: Router,
    request_id: String,
    method: &str,
    path_and_query: &str,
    headers: &[(String, String)],
    body_b64: &str,
) -> GatewayTunnelFrame {
    let parsed_method = match validate_control_method(method) {
        Ok(m) => m,
        Err(msg) => {
            return json_error_tunnel_response(
                request_id,
                StatusCode::FORBIDDEN,
                GatewayRefusalCode::EndpointOutsideProtocol,
                msg,
            );
        }
    };
    let uri = match validate_control_path_and_query(path_and_query) {
        Ok(u) => u,
        Err(msg) => {
            return json_error_tunnel_response(
                request_id,
                StatusCode::FORBIDDEN,
                GatewayRefusalCode::EndpointOutsideProtocol,
                msg,
            );
        }
    };
    let max_b64_len = GATEWAY_TUNNEL_MAX_BODY_BYTES.div_ceil(3) * 4 + 4;
    if body_b64.len() > max_b64_len {
        return json_error_tunnel_response(
            request_id,
            StatusCode::PAYLOAD_TOO_LARGE,
            GatewayRefusalCode::InvalidRequest,
            format!("tunneled request body exceeds max {GATEWAY_TUNNEL_MAX_BODY_BYTES} bytes"),
        );
    }
    let body_bytes = match BASE64.decode(body_b64.as_bytes()) {
        Ok(bytes) => bytes,
        Err(err) => {
            return json_error_tunnel_response(
                request_id,
                StatusCode::BAD_REQUEST,
                GatewayRefusalCode::InvalidRequest,
                format!("invalid base64 request body: {err}"),
            );
        }
    };
    if body_bytes.len() > GATEWAY_TUNNEL_MAX_BODY_BYTES {
        return json_error_tunnel_response(
            request_id,
            StatusCode::PAYLOAD_TOO_LARGE,
            GatewayRefusalCode::InvalidRequest,
            format!("tunneled request body exceeds max {GATEWAY_TUNNEL_MAX_BODY_BYTES} bytes"),
        );
    }
    if headers.len() > MAX_TUNNEL_HEADERS {
        return json_error_tunnel_response(
            request_id,
            StatusCode::BAD_REQUEST,
            GatewayRefusalCode::InvalidRequest,
            format!("tunneled request header count exceeds max {MAX_TUNNEL_HEADERS}"),
        );
    }

    let nominated = collect_connection_nominated_headers(headers);
    let mut builder = axum::http::Request::builder()
        .method(parsed_method)
        .uri(uri);
    for (k, v) in headers {
        if k.len() > MAX_TUNNEL_HEADER_LEN || v.len() > MAX_TUNNEL_HEADER_LEN {
            return json_error_tunnel_response(
                request_id,
                StatusCode::BAD_REQUEST,
                GatewayRefusalCode::InvalidRequest,
                "tunneled header exceeds max length".to_owned(),
            );
        }
        let lower = k.trim().to_ascii_lowercase();
        if lower.is_empty() || is_stripped_header(&lower, &nominated) {
            continue;
        }
        let Ok(name) = HeaderName::from_bytes(lower.as_bytes()) else {
            return json_error_tunnel_response(
                request_id,
                StatusCode::BAD_REQUEST,
                GatewayRefusalCode::InvalidRequest,
                format!("invalid tunneled header name {k:?}"),
            );
        };
        let Ok(value) = HeaderValue::from_str(v) else {
            return json_error_tunnel_response(
                request_id,
                StatusCode::BAD_REQUEST,
                GatewayRefusalCode::InvalidRequest,
                format!("invalid tunneled header value for {k:?}"),
            );
        };
        builder = builder.header(name, value);
    }

    let req = match builder.body(Body::from(body_bytes)) {
        Ok(req) => req,
        Err(err) => {
            return json_error_tunnel_response(
                request_id,
                StatusCode::BAD_REQUEST,
                GatewayRefusalCode::InvalidRequest,
                format!("construct tunneled HTTP request: {err}"),
            );
        }
    };

    let resp = match control_router.oneshot(req).await {
        Ok(resp) => resp,
        Err(never) => match never {},
    };
    let status = resp.status().as_u16();
    let resp_headers_raw: Vec<(String, String)> = resp
        .headers()
        .iter()
        .filter_map(|(k, v)| {
            v.to_str()
                .ok()
                .map(|val| (k.as_str().to_owned(), val.to_owned()))
        })
        .collect();
    let resp_nominated = collect_connection_nominated_headers(&resp_headers_raw);
    let resp_headers: Vec<(String, String)> = resp_headers_raw
        .into_iter()
        .filter(|(k, _)| !is_stripped_header(&k.to_ascii_lowercase(), &resp_nominated))
        .collect();

    let resp_body =
        match axum::body::to_bytes(resp.into_body(), GATEWAY_TUNNEL_MAX_BODY_BYTES).await {
            Ok(bytes) => bytes,
            Err(err) => {
                return json_error_tunnel_response(
                    request_id,
                    StatusCode::BAD_GATEWAY,
                    GatewayRefusalCode::InvalidRequest,
                    format!("tunneled response body exceeded cap or failed: {err}"),
                );
            }
        };
    GatewayTunnelFrame::GatewayHttpResponse {
        request_id,
        status,
        headers: resp_headers,
        body_b64: BASE64.encode(&resp_body),
    }
}

/// Outbound TCP or TLS stream carrying `kata-gateway`'s WSS control tunnel.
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
    cf_access: Option<&CfAccessAuth>,
    max_frame_bytes: usize,
) -> Result<WebSocketStream<DialStream>, GatewayContractError> {
    let uri: Uri = url.parse().map_err(|err| {
        GatewayContractError::Unavailable(format!("invalid gateway tunnel URL {url:?}: {err}"))
    })?;
    let is_tls = match uri.scheme_str() {
        Some("wss") => true,
        Some("ws") => false,
        other => {
            return Err(GatewayContractError::Unavailable(format!(
                "gateway tunnel URL {url:?} must use ws:// or wss://, got {other:?}"
            )));
        }
    };
    let authority = uri.authority().ok_or_else(|| {
        GatewayContractError::Unavailable(format!("gateway tunnel URL {url:?} missing host"))
    })?;
    let raw_host = authority.host();
    let host_for_sni = raw_host.trim_start_matches('[').trim_end_matches(']');
    let port = authority
        .port_u16()
        .unwrap_or(if is_tls { 443 } else { 80 });
    let dial_addr = format!("{raw_host}:{port}");
    let tcp = TcpStream::connect(&dial_addr).await.map_err(|err| {
        GatewayContractError::Unavailable(format!("connect gateway tunnel {dial_addr}: {err}"))
    })?;

    let stream = if is_tls {
        ensure_rustls_provider();
        let tls_cfg = rustls::ClientConfig::builder()
            .with_platform_verifier()
            .map_err(|err| {
                GatewayContractError::Unavailable(format!("init rustls platform verifier: {err}"))
            })?
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(tls_cfg));
        let server_name = ServerName::try_from(host_for_sni.to_owned()).map_err(|err| {
            GatewayContractError::Unavailable(format!(
                "invalid TLS SNI host {host_for_sni:?}: {err}"
            ))
        })?;
        let tls = connector.connect(server_name, tcp).await.map_err(|err| {
            GatewayContractError::Unavailable(format!("TLS handshake {dial_addr}: {err}"))
        })?;
        DialStream::Tls(Box::new(tls))
    } else {
        DialStream::Plain(tcp)
    };

    let mut req = url.into_client_request().map_err(|err| {
        GatewayContractError::Unavailable(format!("build gateway tunnel WS request: {err}"))
    })?;
    if let Some(cf) = cf_access {
        let id_val = HeaderValue::from_str(&cf.client_id).map_err(|err| {
            GatewayContractError::Unavailable(format!("invalid CF-Access-Client-Id: {err}"))
        })?;
        let secret_val = HeaderValue::from_str(&cf.client_secret).map_err(|err| {
            GatewayContractError::Unavailable(format!("invalid CF-Access-Client-Secret: {err}"))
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
    .map_err(|err| {
        GatewayContractError::Unavailable(format!("gateway tunnel WS upgrade {url}: {err}"))
    })?;
    Ok(ws)
}

// ── Client side (`kata-gateway` dialing OUTBOUND to `/internal/gateway-ws`) ──

/// Hook invoked when the gateway client completes mutual authentication (`gateway_id`).
pub type GatewayClientConnectedHook = Arc<dyn Fn(&str) + Send + Sync>;

/// Hook invoked when the registry accepts an authenticated gateway (`gateway_id`, `peer_id`, `pubkey_hex`).
pub type GatewayPeerConnectedHook = Arc<dyn Fn(String, String, String) + Send + Sync>;

/// Configuration for [`GatewayControlTunnelClient`].
#[derive(Clone)]
pub struct GatewayControlTunnelClientConfig {
    /// Outbound WebSocket URL (`ws://...` or `wss://.../internal/gateway-ws`).
    pub control_url: String,
    /// Pinned 64-hex Ed25519 verifying key of `kata-control` / `ControlDO`.
    pub control_public_key_hex: String,
    /// Canonical gateway identifier matched by `tunnel://<gateway_id>`.
    pub gateway_id: String,
    /// Peer identifier announced in `TunnelHello` (defaults to `gateway_id`).
    pub peer_id: String,
    /// Ed25519 signing key authenticating this `kata-gateway` instance.
    pub gateway_signing_key: SigningKey,
    /// Optional Cloudflare Access Service Auth headers on the WS HTTP Upgrade.
    pub cf_access: Option<CfAccessAuth>,
    /// Maximum allowed clock skew in milliseconds (default 300_000).
    pub max_auth_skew_ms: u64,
    /// Maximum encoded WS frame bytes (default 8 MiB).
    pub max_frame_bytes: usize,
    /// Maximum concurrent in-flight control requests (default 64).
    pub max_inflight: usize,
    /// Optional callback invoked each time the mutual handshake succeeds (`gateway_id`).
    pub on_connected: Option<GatewayClientConnectedHook>,
}

impl std::fmt::Debug for GatewayControlTunnelClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GatewayControlTunnelClientConfig")
            .field("control_url", &self.control_url)
            .field("control_public_key_hex", &self.control_public_key_hex)
            .field("gateway_id", &self.gateway_id)
            .field("peer_id", &self.peer_id)
            .field(
                "gateway_pubkey_hex",
                &hex::encode(self.gateway_signing_key.verifying_key().to_bytes()),
            )
            .field("has_cf_access", &self.cf_access.is_some())
            .field("max_auth_skew_ms", &self.max_auth_skew_ms)
            .field("max_frame_bytes", &self.max_frame_bytes)
            .field("max_inflight", &self.max_inflight)
            .finish_non_exhaustive()
    }
}

/// Outbound WSS control-tunnel runner for `kata-gateway`.
pub struct GatewayControlTunnelClient {
    control_router: Router,
    config: GatewayControlTunnelClientConfig,
}

impl GatewayControlTunnelClient {
    /// Validate configuration and construct a [`GatewayControlTunnelClient`].
    ///
    /// Pass [`crate::gateway_control_router`] as `control_router` so only
    /// `/control/v1/*` routes exist inside the dispatched router.
    pub fn new(
        control_router: Router,
        mut config: GatewayControlTunnelClientConfig,
    ) -> Result<Self, GatewayContractError> {
        let invalid = |msg: String| GatewayContractError::Refused {
            code: GatewayRefusalCode::InvalidRequest,
            message: msg,
            should_retry: false,
        };
        config.gateway_id = validate_canonical_gateway_id(&config.gateway_id).map_err(invalid)?;
        if config.peer_id.is_empty() {
            config.peer_id.clone_from(&config.gateway_id);
        }
        validate_peer_id(&config.peer_id).map_err(invalid)?;
        let pub_bytes = decode_hex_32(&config.control_public_key_hex, "control_public_key")
            .map_err(|(_, msg)| invalid(msg))?;
        VerifyingKey::from_bytes(pub_bytes)
            .map_err(|err| invalid(format!("invalid pinned control_public_key: {err}")))?;
        let uri: Uri = config.control_url.parse().map_err(|err| {
            invalid(format!(
                "invalid --control-url {:?}: {err}",
                config.control_url
            ))
        })?;
        if !matches!(uri.scheme_str(), Some("ws" | "wss")) || uri.authority().is_none() {
            return Err(invalid(format!(
                "--control-url {:?} must be a valid ws:// or wss:// URL",
                config.control_url
            )));
        }
        Ok(Self {
            control_router,
            config,
        })
    }

    /// Maintain the outbound WSS control tunnel with exponential reconnect backoff
    /// until `shutdown` fires.
    pub async fn run(
        self,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), GatewayContractError> {
        let mut backoff = INITIAL_RECONNECT_BACKOFF;
        loop {
            if *shutdown.borrow() {
                return Ok(());
            }
            match self.connect_and_serve(&mut shutdown).await {
                Ok(()) => return Ok(()),
                Err(ClientSessionEnd::DisconnectedAfterWelcome(err)) => {
                    backoff = INITIAL_RECONNECT_BACKOFF;
                    tracing::warn!(
                        error = %err,
                        gateway_id = %self.config.gateway_id,
                        control_url = %self.config.control_url,
                        backoff_ms = backoff.as_millis(),
                        "gateway outbound control tunnel disconnected; reconnecting"
                    );
                }
                Err(ClientSessionEnd::ConnectOrHandshakeFailed(err)) => {
                    tracing::warn!(
                        error = %err,
                        gateway_id = %self.config.gateway_id,
                        control_url = %self.config.control_url,
                        backoff_ms = backoff.as_millis(),
                        "gateway outbound control tunnel connect/handshake failed; retrying"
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

    async fn connect_and_serve(
        &self,
        shutdown: &mut watch::Receiver<bool>,
    ) -> Result<(), ClientSessionEnd> {
        let mut ws = tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    return Ok(());
                }
                return Err(ClientSessionEnd::ConnectOrHandshakeFailed(
                    GatewayContractError::Unavailable("shutdown race".to_owned()),
                ));
            }
            res = dial_ws(
                &self.config.control_url,
                self.config.cf_access.as_ref(),
                self.config.max_frame_bytes,
            ) => res.map_err(ClientSessionEnd::ConnectOrHandshakeFailed)?,
        };

        // Frame 1: sign and send TunnelHello.
        let nonce_hex = random_nonce_hex();
        let payload = GatewayTunnelHelloPayload {
            gateway_id: Some(self.config.gateway_id.clone()),
            nonce_hex: nonce_hex.clone(),
            peer_id: self.config.peer_id.clone(),
            protocol_version: GATEWAY_TUNNEL_PROTOCOL_VERSION,
            public_key_hex: hex::encode(self.config.gateway_signing_key.verifying_key().to_bytes()),
            role: GATEWAY_TUNNEL_ROLE.to_owned(),
            timestamp_unix_ms: unix_now_ms(),
        };
        let preimage = gateway_hello_signing_bytes(&payload)
            .map_err(ClientSessionEnd::ConnectOrHandshakeFailed)?;
        let sig = self.config.gateway_signing_key.sign(&preimage);
        let hello_text = encode_frame(
            &GatewayTunnelFrame::TunnelHello {
                payload,
                signature_hex: hex::encode(sig.to_bytes()),
            },
            self.config.max_frame_bytes,
        )
        .map_err(ClientSessionEnd::ConnectOrHandshakeFailed)?;
        ws.send(Message::Text(hello_text.into()))
            .await
            .map_err(|err| {
                ClientSessionEnd::ConnectOrHandshakeFailed(GatewayContractError::Unavailable(
                    format!("send gateway TunnelHello: {err}"),
                ))
            })?;

        // Frame 2: await and verify TunnelWelcome (or TunnelRefuse).
        let welcome_frame = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
            while let Some(msg) = ws.next().await {
                let msg = msg.map_err(|err| {
                    GatewayContractError::Unavailable(format!("read gateway TunnelWelcome: {err}"))
                })?;
                if let Some(frame) = decode_ws_text_frame(msg, self.config.max_frame_bytes)? {
                    return Ok(frame);
                }
            }
            Err(GatewayContractError::Unavailable(
                "gateway tunnel closed before TunnelWelcome".to_owned(),
            ))
        })
        .await
        .map_err(|_| {
            ClientSessionEnd::ConnectOrHandshakeFailed(GatewayContractError::Unavailable(
                "gateway tunnel handshake timed out waiting for TunnelWelcome".to_owned(),
            ))
        })?
        .map_err(ClientSessionEnd::ConnectOrHandshakeFailed)?;

        match welcome_frame {
            GatewayTunnelFrame::TunnelWelcome {
                payload,
                signature_hex,
            } => {
                verify_gateway_tunnel_welcome(
                    &payload,
                    &signature_hex,
                    &self.config.control_public_key_hex,
                    &nonce_hex,
                    unix_now_ms(),
                    self.config.max_auth_skew_ms,
                )
                .map_err(ClientSessionEnd::ConnectOrHandshakeFailed)?;
            }
            GatewayTunnelFrame::TunnelRefuse { code, reason } => {
                return Err(ClientSessionEnd::ConnectOrHandshakeFailed(
                    GatewayContractError::Refused {
                        code: GatewayRefusalCode::InvalidSignature,
                        message: format!("gateway tunnel refused ({code}): {reason}"),
                        should_retry: false,
                    },
                ));
            }
            other => {
                return Err(ClientSessionEnd::ConnectOrHandshakeFailed(
                    GatewayContractError::Unavailable(format!(
                        "expected TunnelWelcome on gateway tunnel, got {other:?}"
                    )),
                ));
            }
        }

        if let Some(cb) = &self.config.on_connected {
            cb(&self.config.gateway_id);
        }
        tracing::info!(
            gateway_id = %self.config.gateway_id,
            control_url = %self.config.control_url,
            "kata-gateway outbound WSS control tunnel authenticated"
        );

        let (mut ws_sink, mut ws_stream) = ws.split();
        let (out_tx, mut out_rx) = mpsc::channel::<String>(OUTBOUND_CHANNEL_CAP);
        let (writer_err_tx, mut writer_err_rx) = oneshot::channel::<GatewayContractError>();
        let writer_task = tokio::spawn(async move {
            while let Some(text) = out_rx.recv().await {
                if let Err(err) = ws_sink.send(Message::Text(text.into())).await {
                    let _ = writer_err_tx.send(GatewayContractError::Unavailable(format!(
                        "gateway tunnel write error: {err}"
                    )));
                    return;
                }
            }
            let _ = ws_sink.send(Message::Close(None)).await;
        });

        let max_inflight = self.config.max_inflight.max(1);
        let inflight = Arc::new(Semaphore::new(max_inflight));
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
                    let err = err.unwrap_or_else(|_| GatewayContractError::Unavailable("gateway tunnel writer exited".to_owned()));
                    break Err(ClientSessionEnd::DisconnectedAfterWelcome(err));
                }
                _ = heartbeat.tick() => {
                    if let Ok(encoded) = encode_frame(&GatewayTunnelFrame::Ping { ts_ms: unix_now_ms() }, self.config.max_frame_bytes)
                        && out_tx.try_send(encoded).is_err()
                    {
                        break Err(ClientSessionEnd::DisconnectedAfterWelcome(
                            GatewayContractError::Unavailable("gateway tunnel outbound queue saturated".to_owned())
                        ));
                    }
                }
                maybe_msg = ws_stream.next() => {
                    let Some(msg_res) = maybe_msg else {
                        break Err(ClientSessionEnd::DisconnectedAfterWelcome(
                            GatewayContractError::Unavailable("gateway tunnel stream ended".to_owned())
                        ));
                    };
                    let msg = match msg_res {
                        Ok(m) => m,
                        Err(err) => {
                            break Err(ClientSessionEnd::DisconnectedAfterWelcome(
                                GatewayContractError::Unavailable(format!("gateway tunnel read error: {err}"))
                            ));
                        }
                    };
                    let frame = match decode_ws_text_frame(msg, self.config.max_frame_bytes) {
                        Ok(Some(f)) => f,
                        Ok(None) => continue,
                        Err(err) => break Err(ClientSessionEnd::DisconnectedAfterWelcome(err)),
                    };
                    match frame {
                        GatewayTunnelFrame::Ping { ts_ms } => {
                            if let Ok(encoded) = encode_frame(&GatewayTunnelFrame::Pong { ts_ms }, self.config.max_frame_bytes) {
                                let _ = out_tx.try_send(encoded);
                            }
                        }
                        GatewayTunnelFrame::Pong { .. } => {}
                        GatewayTunnelFrame::GatewayHttpRequest {
                            request_id,
                            method,
                            path_and_query,
                            headers,
                            body_b64,
                        } => {
                            let Ok(permit) = Arc::clone(&inflight).try_acquire_owned() else {
                                let resp = json_error_tunnel_response(
                                    request_id,
                                    StatusCode::SERVICE_UNAVAILABLE,
                                    GatewayRefusalCode::InvalidRequest,
                                    format!("gateway tunnel concurrency limit ({max_inflight}) exceeded"),
                                );
                                if let Ok(encoded) = encode_frame(&resp, self.config.max_frame_bytes) {
                                    let _ = out_tx.try_send(encoded);
                                }
                                continue;
                            };
                            let router = self.control_router.clone();
                            let task_out = out_tx.clone();
                            let max_frame_bytes = self.config.max_frame_bytes;
                            tokio::spawn(async move {
                                let _permit = permit;
                                let resp = dispatch_tunneled_control_request(
                                    router,
                                    request_id,
                                    &method,
                                    &path_and_query,
                                    &headers,
                                    &body_b64,
                                )
                                .await;
                                if let Ok(encoded) = encode_frame(&resp, max_frame_bytes) {
                                    let _ = task_out.send(encoded).await;
                                }
                            });
                        }
                        other => {
                            tracing::warn!(frame = ?other, "ignoring unexpected frame on gateway tunnel client");
                        }
                    }
                }
            }
        };

        drop(out_tx);
        let _ = tokio::time::timeout(Duration::from_secs(2), writer_task).await;
        exit
    }
}

enum ClientSessionEnd {
    ConnectOrHandshakeFailed(GatewayContractError),
    DisconnectedAfterWelcome(GatewayContractError),
}

// ── Server side (`kata-control` accepting `/internal/gateway-ws`) ────────────

/// Configuration for [`GatewayControlTunnelRegistry`].
#[derive(Clone)]
pub struct GatewayControlTunnelRegistryConfig {
    /// Control plane's Ed25519 signing key used to sign `TunnelWelcome`.
    pub control_signing_key: SigningKey,
    /// Per-`gateway_id` authorized Ed25519 public key map (`canonical gateway_id -> 64-hex pubkey`).
    /// Each gateway key is pinned strictly to its own `gateway_id` so one gateway cannot
    /// spoof or supersede another. Empty refuses every peer (fail closed).
    pub allowed_gateways: BTreeMap<String, String>,
    /// Maximum allowed clock skew in milliseconds (default 300_000).
    pub max_auth_skew_ms: u64,
    /// Maximum encoded WS frame bytes (default 8 MiB).
    pub max_frame_bytes: usize,
    /// Maximum concurrent in-flight HTTP requests per connected gateway (default 64).
    pub max_inflight: usize,
    /// Optional hook invoked when a gateway completes authentication
    /// (`gateway_id`, `peer_id`, `pubkey_hex`).
    pub on_connected: Option<GatewayPeerConnectedHook>,
}

impl std::fmt::Debug for GatewayControlTunnelRegistryConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GatewayControlTunnelRegistryConfig")
            .field(
                "control_pubkey_hex",
                &hex::encode(self.control_signing_key.verifying_key().to_bytes()),
            )
            .field("allowed_gateways", &self.allowed_gateways.len())
            .field("max_auth_skew_ms", &self.max_auth_skew_ms)
            .field("max_frame_bytes", &self.max_frame_bytes)
            .field("max_inflight", &self.max_inflight)
            .finish_non_exhaustive()
    }
}

/// Decoded HTTP response returned across `/internal/gateway-ws`.
#[derive(Clone, Debug)]
pub struct TunneledHttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

type PendingGatewayResponseTx = oneshot::Sender<Result<TunneledHttpResponse, GatewayContractError>>;

struct ActiveGatewaySessionState {
    closed: bool,
    close_reason: String,
    out_tx: Option<mpsc::Sender<String>>,
    pending: HashMap<String, PendingGatewayResponseTx>,
}

struct ActiveGatewaySession {
    session_id: u64,
    state: Mutex<ActiveGatewaySessionState>,
    inflight: Arc<Semaphore>,
    shutdown_tx: watch::Sender<bool>,
    max_frame_bytes: usize,
}

impl ActiveGatewaySession {
    /// Atomically mark the session closed, drop the outbound sender, signal the
    /// writer/reader loop to exit, and fail every pending request with `reason`.
    fn close(&self, reason: &str) {
        let drained: Vec<PendingGatewayResponseTx> = {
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
            let _ = tx.send(Err(GatewayContractError::Unavailable(reason.to_owned())));
        }
    }
}

struct PendingGatewayGuard {
    session: Arc<ActiveGatewaySession>,
    request_id: String,
}

impl Drop for PendingGatewayGuard {
    fn drop(&mut self) {
        self.session.state.lock().pending.remove(&self.request_id);
    }
}

/// Registry of live outbound `kata-gateway` WSS tunnels keyed by canonical `gateway_id`.
pub struct GatewayControlTunnelRegistry {
    config: GatewayControlTunnelRegistryConfig,
    sessions: RwLock<HashMap<String, Arc<ActiveGatewaySession>>>,
    next_session_id: AtomicU64,
    connected_notify: Notify,
}

impl std::fmt::Debug for GatewayControlTunnelRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GatewayControlTunnelRegistry")
            .field("connected_gateways", &self.connected_gateways())
            .finish_non_exhaustive()
    }
}

impl GatewayControlTunnelRegistry {
    /// Construct a fail-closed registry normalizing canonical `gateway_id` keys
    /// and lowercase hex public keys.
    #[must_use]
    pub fn new(mut config: GatewayControlTunnelRegistryConfig) -> Arc<Self> {
        let mut normalized = BTreeMap::new();
        for (raw_id, raw_key) in config.allowed_gateways {
            let key_lower = raw_key.trim().to_ascii_lowercase();
            if let Ok(gw_id) = validate_canonical_gateway_id(&raw_id)
                && !key_lower.is_empty()
            {
                normalized.insert(gw_id, key_lower);
            }
        }
        config.allowed_gateways = normalized;
        Arc::new(Self {
            config,
            sessions: RwLock::new(HashMap::new()),
            next_session_id: AtomicU64::new(1),
            connected_notify: Notify::new(),
        })
    }

    /// Build an `axum::Router` mounting `GET /internal/gateway-ws`.
    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route(GATEWAY_TUNNEL_PATH, get(handle_gateway_ws_upgrade))
            .with_state(self)
    }

    /// Return `true` if `gateway_id` currently has an active authenticated tunnel.
    #[must_use]
    pub fn is_connected(&self, gateway_id: &str) -> bool {
        let key = gateway_id.trim().to_ascii_lowercase();
        self.sessions.read().contains_key(&key)
    }

    /// Return all currently connected canonical gateway IDs (sorted).
    #[must_use]
    pub fn connected_gateways(&self) -> Vec<String> {
        let mut ids: Vec<String> = self.sessions.read().keys().cloned().collect();
        ids.sort();
        ids
    }

    /// Wait up to `timeout` until `gateway_id` connects.
    pub async fn wait_connected(
        &self,
        gateway_id: &str,
        timeout: Duration,
    ) -> Result<(), GatewayContractError> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let notified = self.connected_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.is_connected(gateway_id) {
                return Ok(());
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() || tokio::time::timeout(remaining, notified).await.is_err() {
                return Err(GatewayContractError::Unavailable(format!(
                    "timed out waiting for gateway tunnel {gateway_id:?} to connect"
                )));
            }
        }
    }

    /// Send one HTTP control request to connected gateway `gateway_id` over its live WSS tunnel.
    pub async fn request(
        &self,
        gateway_id: &str,
        method: &str,
        path_and_query: &str,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
        timeout: Duration,
    ) -> Result<TunneledHttpResponse, GatewayContractError> {
        if body.len() > GATEWAY_TUNNEL_MAX_BODY_BYTES {
            return Err(GatewayContractError::Refused {
                code: GatewayRefusalCode::InvalidRequest,
                message: format!(
                    "tunneled gateway request body {} exceeds max {GATEWAY_TUNNEL_MAX_BODY_BYTES}",
                    body.len()
                ),
                should_retry: false,
            });
        }
        let key = gateway_id.trim().to_ascii_lowercase();
        let session = self.sessions.read().get(&key).cloned().ok_or_else(|| {
            GatewayContractError::Unavailable(format!(
                "gateway tunnel {gateway_id:?} is not connected"
            ))
        })?;
        let _permit = session.inflight.clone().try_acquire_owned().map_err(|_| {
            GatewayContractError::Unavailable(format!(
                "gateway tunnel {gateway_id:?} concurrency limit reached"
            ))
        })?;

        let request_id = Ulid::new().to_string();
        let encoded = encode_frame(
            &GatewayTunnelFrame::GatewayHttpRequest {
                request_id: request_id.clone(),
                method: method.to_owned(),
                path_and_query: path_and_query.to_owned(),
                headers,
                body_b64: BASE64.encode(&body),
            },
            session.max_frame_bytes,
        )?;
        let (tx, rx) = oneshot::channel();
        {
            let mut state = session.state.lock();
            if state.closed {
                return Err(GatewayContractError::Unavailable(
                    state.close_reason.clone(),
                ));
            }
            let Some(out_tx) = state.out_tx.as_ref() else {
                return Err(GatewayContractError::Unavailable(
                    state.close_reason.clone(),
                ));
            };
            if out_tx.try_send(encoded).is_err() {
                return Err(GatewayContractError::Unavailable(format!(
                    "gateway tunnel {gateway_id:?} disconnected or backpressured while sending request"
                )));
            }
            state.pending.insert(request_id.clone(), tx);
        }
        let _pending_guard = PendingGatewayGuard {
            session: Arc::clone(&session),
            request_id: request_id.clone(),
        };

        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err(GatewayContractError::Unavailable(format!(
                "gateway tunnel {gateway_id:?} disconnected before response arrived"
            ))),
            Err(_) => Err(GatewayContractError::Unavailable(format!(
                "gateway tunnel {gateway_id:?} request {method} {path_and_query} timed out after {}ms",
                timeout.as_millis()
            ))),
        }
    }

    /// Cleanly close and disconnect every active `kata-gateway` tunnel session
    /// (e.g. on control-plane shutdown or forced drop).
    pub fn disconnect_all(&self) {
        let drained: Vec<(String, Arc<ActiveGatewaySession>)> =
            self.sessions.write().drain().collect();
        for (gateway_id, session) in drained {
            session.close(&format!(
                "gateway tunnel {gateway_id:?} closed by control plane"
            ));
        }
    }

    fn install_session(&self, gateway_id: &str, session: Arc<ActiveGatewaySession>) {
        let prev = self.sessions.write().insert(gateway_id.to_owned(), session);
        if let Some(old) = prev {
            old.close(&format!(
                "gateway tunnel {gateway_id:?} superseded by reconnect"
            ));
        }
        self.connected_notify.notify_waiters();
    }

    fn remove_session_if_current(&self, gateway_id: &str, session_id: u64, reason: &str) {
        let removed = {
            let mut guard = self.sessions.write();
            if guard
                .get(gateway_id)
                .is_some_and(|s| s.session_id == session_id)
            {
                guard.remove(gateway_id)
            } else {
                None
            }
        };
        if let Some(session) = removed {
            session.close(reason);
        }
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

        let verified = match first_frame {
            Ok(Ok(GatewayTunnelFrame::TunnelHello {
                payload,
                signature_hex,
            })) => match verify_gateway_tunnel_hello(
                &payload,
                &signature_hex,
                &self.config.allowed_gateways,
                unix_now_ms(),
                self.config.max_auth_skew_ms,
            ) {
                Ok(v) => v,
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

        let welcome = match sign_gateway_tunnel_welcome(
            &self.config.control_signing_key,
            &verified.nonce_hex,
            unix_now_ms(),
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

        let session_id = self.next_session_id.fetch_add(1, Ordering::SeqCst);
        let (out_tx, mut out_rx) = mpsc::channel::<String>(OUTBOUND_CHANNEL_CAP);
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let mut writer_shutdown = shutdown_rx.clone();
        let session = Arc::new(ActiveGatewaySession {
            session_id,
            state: Mutex::new(ActiveGatewaySessionState {
                closed: false,
                close_reason: format!("gateway tunnel {:?} disconnected", verified.gateway_id),
                out_tx: Some(out_tx.clone()),
                pending: HashMap::new(),
            }),
            inflight: Arc::new(Semaphore::new(self.config.max_inflight.max(1))),
            shutdown_tx,
            max_frame_bytes,
        });
        self.install_session(&verified.gateway_id, Arc::clone(&session));
        if let Some(cb) = &self.config.on_connected {
            cb(
                verified.gateway_id.clone(),
                verified.peer_id.clone(),
                verified.public_key_hex.clone(),
            );
        }
        tracing::info!(
            gateway_id = %verified.gateway_id,
            peer_id = %verified.peer_id,
            pubkey = %verified.public_key_hex,
            session_id,
            "accepted authenticated kata-gateway outbound WSS control tunnel"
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

        let mut disconnect_reason =
            format!("gateway tunnel {:?} disconnected", verified.gateway_id);
        loop {
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        disconnect_reason = format!("gateway tunnel {:?} superseded", verified.gateway_id);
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
                            disconnect_reason = format!("gateway tunnel read error: {err}");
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
                        GatewayTunnelFrame::Ping { ts_ms } => {
                            if let Ok(encoded) = encode_frame(&GatewayTunnelFrame::Pong { ts_ms }, max_frame_bytes) {
                                let _ = out_tx.try_send(encoded);
                            }
                        }
                        GatewayTunnelFrame::Pong { .. } => {}
                        GatewayTunnelFrame::GatewayHttpResponse {
                            request_id,
                            status,
                            headers,
                            body_b64,
                        } => {
                            let max_b64_len = GATEWAY_TUNNEL_MAX_BODY_BYTES.div_ceil(3) * 4 + 4;
                            let resolved = if body_b64.len() > max_b64_len {
                                Err(GatewayContractError::Unavailable(
                                    "tunneled gateway response body exceeds max size".to_owned(),
                                ))
                            } else {
                                match BASE64.decode(body_b64.as_bytes()) {
                                    Ok(body) if body.len() <= GATEWAY_TUNNEL_MAX_BODY_BYTES => {
                                        Ok(TunneledHttpResponse {
                                            status,
                                            headers,
                                            body,
                                        })
                                    }
                                    Ok(_) => Err(GatewayContractError::Unavailable(
                                        "tunneled gateway response body exceeds max size".to_owned(),
                                    )),
                                    Err(err) => Err(GatewayContractError::Unavailable(format!(
                                        "invalid base64 in tunneled gateway response: {err}"
                                    ))),
                                }
                            };
                            if let Some(tx) = session.state.lock().pending.remove(&request_id) {
                                let _ = tx.send(resolved);
                            }
                        }
                        other => {
                            tracing::warn!(frame = ?other, "ignoring unexpected frame on gateway tunnel acceptor");
                        }
                    }
                }
            }
        }

        self.remove_session_if_current(&verified.gateway_id, session_id, &disconnect_reason);
        session.close(&disconnect_reason);
        drop(out_tx);
        let _ = tokio::time::timeout(Duration::from_secs(2), writer_task).await;
        tracing::info!(
            gateway_id = %verified.gateway_id,
            session_id,
            reason = %disconnect_reason,
            "kata-gateway outbound WSS control tunnel closed"
        );
    }
}

async fn send_refuse_and_close(
    ws: &mut WebSocketStream<TokioIo<hyper::upgrade::Upgraded>>,
    code: &str,
    reason: &str,
    max_frame_bytes: usize,
) {
    let frame = GatewayTunnelFrame::TunnelRefuse {
        code: code.to_owned(),
        reason: reason.to_owned(),
    };
    if let Ok(text) = encode_frame(&frame, max_frame_bytes) {
        let _ = ws.send(Message::Text(text.into())).await;
    }
    let _ = ws.send(Message::Close(None)).await;
}

async fn handle_gateway_ws_upgrade(
    State(registry): State<Arc<GatewayControlTunnelRegistry>>,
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
            "missing Sec-WebSocket-Key header for gateway tunnel upgrade",
        )
            .into_response();
    };
    if !is_ws {
        return (
            StatusCode::UPGRADE_REQUIRED,
            [(header::CONNECTION, HeaderValue::from_static("close"))],
            "GET /internal/gateway-ws requires WebSocket upgrade",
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
    let max_frame_bytes = registry.config.max_frame_bytes;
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
                registry.run_ws_session(ws).await;
            }
            Err(err) => {
                tracing::warn!(error = %err, "gateway tunnel WebSocket upgrade failed");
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
/// WebSocket upgrades enabled (used by `kata-control` to multiplex `/internal/gateway-ws`
/// alongside node sessions on `--node-session-listen`).
pub async fn serve_http1_ws_connection(stream: TcpStream, router: Router) {
    let io = TokioIo::new(stream);
    let service = hyper::service::service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
        let router = router.clone();
        async move {
            let axum_req = req.map(Body::new);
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
        tracing::debug!(error = %err, "gateway tunnel HTTP/1 upgrade connection ended");
    }
}

/// Dial `url`, send a single handshake [`GatewayTunnelFrame`], and return the
/// peer's first response frame (`TunnelWelcome` or `TunnelRefuse`). Useful for
/// handshake verification and adversarial refusal tests.
pub async fn probe_gateway_tunnel_handshake(
    url: &str,
    first_frame: &GatewayTunnelFrame,
) -> Result<GatewayTunnelFrame, GatewayContractError> {
    let mut ws = dial_ws(url, None, GATEWAY_TUNNEL_MAX_FRAME_BYTES).await?;
    let encoded = encode_frame(first_frame, GATEWAY_TUNNEL_MAX_FRAME_BYTES)?;
    ws.send(Message::Text(encoded.into()))
        .await
        .map_err(|err| GatewayContractError::Unavailable(format!("send handshake probe: {err}")))?;
    let resp = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        while let Some(msg) = ws.next().await {
            let msg = msg.map_err(|err| {
                GatewayContractError::Unavailable(format!("read handshake reply: {err}"))
            })?;
            if let Some(frame) = decode_ws_text_frame(msg, GATEWAY_TUNNEL_MAX_FRAME_BYTES)? {
                return Ok(frame);
            }
        }
        Err(GatewayContractError::Unavailable(
            "closed before handshake reply".to_owned(),
        ))
    })
    .await
    .map_err(|_| GatewayContractError::Unavailable("handshake probe timed out".to_owned()))??;
    let _ = ws.send(Message::Close(None)).await;
    Ok(resp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::GatewayControlClient;
    use crate::journal::GatewayJournal;
    use crate::mirror::AdmissionMirror;
    use crate::server::{GatewayServerConfig, GatewayServerState, gateway_control_router};
    use kata_gateway_contract::{LoginMode, ModelProtocol, SliceGrantRequest};

    #[test]
    fn canonical_json_and_signing_bytes_match_adr_0009_gateway_contract() {
        let payload = GatewayTunnelHelloPayload {
            gateway_id: Some("home-gw".to_owned()),
            nonce_hex: "11".repeat(32),
            peer_id: "home-gw".to_owned(),
            protocol_version: 1,
            public_key_hex: "22".repeat(32),
            role: "gateway".to_owned(),
            timestamp_unix_ms: 1_733_700_000_000,
        };
        let bytes = canonical_json_bytes(&payload).expect("canonical json");
        let expected = format!(
            r#"{{"gateway_id":"home-gw","nonce_hex":"{}","peer_id":"home-gw","protocol_version":1,"public_key_hex":"{}","role":"gateway","timestamp_unix_ms":1733700000000}}"#,
            "11".repeat(32),
            "22".repeat(32)
        );
        assert_eq!(String::from_utf8(bytes).unwrap(), expected);
        let preimage = gateway_hello_signing_bytes(&payload).unwrap();
        assert!(preimage.starts_with(b"kata.gateway.tunnel.v1\0hello\0{"));
    }

    #[tokio::test]
    async fn gateway_tunnel_dispatcher_refuses_all_non_control_paths_traversals_methods_and_oversize()
     {
        let tmp = tempfile::tempdir().expect("tempdir");
        let mirror = Arc::new(AdmissionMirror::open(tmp.path().join("mirror.db")).unwrap());
        let journal = Arc::new(
            GatewayJournal::open_with_mirror(tmp.path().join("gateway.db"), mirror, unix_now_ms())
                .unwrap(),
        );
        let state = Arc::new(
            GatewayServerState::new(
                journal,
                GatewayServerConfig {
                    control_bearer_token: "test-token".to_owned(),
                    upstreams: HashMap::new(),
                    max_auth_skew_ms: crate::MAX_AUTH_SKEW_MS,
                },
            )
            .unwrap(),
        );
        let control_router = gateway_control_router(state);

        // Forbidden paths & traversal vectors MUST all return 403 Forbidden BEFORE oneshot.
        for bad_path in [
            "/healthz",
            "/v1/responses",
            "/v1/messages",
            "/v1/chat/completions",
            "/control/v1",
            "/control/v1/",
            "/control/v1/../v1/responses",
            "/control/v1/%2e%2e/v1/responses",
            "/control/v1/%2E%2E/healthz",
            "/control/v1/slices/..%2f..%2fv1/responses",
            "/control/v1//slices",
            "/control/v1/slices/%2f../v1/responses",
            "/control/v1/slices\\..\\v1",
            "/control/v1/slices\r\nX-Inject: 1",
            "/control/v1/slices\0evil",
            "/control/v1/slices#frag",
            "http://127.0.0.1/control/v1/slices",
        ] {
            let resp = dispatch_tunneled_control_request(
                control_router.clone(),
                "req-bad-path".to_owned(),
                "GET",
                bad_path,
                &[("authorization".to_owned(), "Bearer test-token".to_owned())],
                "",
            )
            .await;
            let GatewayTunnelFrame::GatewayHttpResponse { status, .. } = resp else {
                panic!("expected GatewayHttpResponse for {bad_path:?}");
            };
            assert_eq!(status, 403, "path {bad_path:?} must be refused 403");
        }

        // Disallowed methods MUST return 403.
        for bad_method in ["PUT", "PATCH", "CONNECT", "TRACE", "OPTIONS", "get"] {
            let resp = dispatch_tunneled_control_request(
                control_router.clone(),
                "req-bad-method".to_owned(),
                bad_method,
                "/control/v1/marks",
                &[("authorization".to_owned(), "Bearer test-token".to_owned())],
                "",
            )
            .await;
            let GatewayTunnelFrame::GatewayHttpResponse { status, .. } = resp else {
                panic!("expected GatewayHttpResponse");
            };
            assert_eq!(status, 403, "method {bad_method:?} must be refused 403");
        }

        // Oversized body (> 4 MiB) MUST return 413 Payload Too Large.
        let huge = BASE64.encode(vec![b'a'; GATEWAY_TUNNEL_MAX_BODY_BYTES + 1]);
        let resp = dispatch_tunneled_control_request(
            control_router.clone(),
            "req-oversize".to_owned(),
            "POST",
            "/control/v1/slices",
            &[("authorization".to_owned(), "Bearer test-token".to_owned())],
            &huge,
        )
        .await;
        let GatewayTunnelFrame::GatewayHttpResponse { status, .. } = resp else {
            panic!("expected GatewayHttpResponse");
        };
        assert_eq!(status, 413, "oversized body must be refused 413");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn gateway_tunnel_round_trips_control_client_and_cf_access_headers() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let mirror = Arc::new(AdmissionMirror::open(tmp.path().join("mirror.db")).unwrap());
        let journal = Arc::new(
            GatewayJournal::open_with_mirror(tmp.path().join("gateway.db"), mirror, unix_now_ms())
                .unwrap(),
        );
        let expected_gen = journal.gateway_generation();
        let state = Arc::new(
            GatewayServerState::new(
                journal,
                GatewayServerConfig {
                    control_bearer_token: "gw-secret".to_owned(),
                    upstreams: HashMap::new(),
                    max_auth_skew_ms: crate::MAX_AUTH_SKEW_MS,
                },
            )
            .unwrap(),
        );
        let control_router = gateway_control_router(state);

        let control_sk = SigningKey::from_seed([51u8; 32]);
        let gw_sk = SigningKey::from_seed([52u8; 32]);
        let control_pub = hex::encode(control_sk.verifying_key().to_bytes());
        let gw_pub = hex::encode(gw_sk.verifying_key().to_bytes());

        let mut allowed = BTreeMap::new();
        allowed.insert("home-gw".to_owned(), gw_pub);
        let registry = GatewayControlTunnelRegistry::new(GatewayControlTunnelRegistryConfig {
            control_signing_key: control_sk,
            allowed_gateways: allowed,
            max_auth_skew_ms: GATEWAY_TUNNEL_MAX_AUTH_SKEW_MS,
            max_frame_bytes: GATEWAY_TUNNEL_MAX_FRAME_BYTES,
            max_inflight: GATEWAY_TUNNEL_MAX_INFLIGHT,
            on_connected: None,
        });

        // Observe CF Access headers on upgrade.
        type ObservedCf = Arc<Mutex<Option<(Option<String>, Option<String>)>>>;
        let observed_cf: ObservedCf = Arc::new(Mutex::new(None));
        let obs_clone = Arc::clone(&observed_cf);
        let reg_clone = Arc::clone(&registry);
        let app = Router::new().route(
            GATEWAY_TUNNEL_PATH,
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
                handle_gateway_ws_upgrade(State(Arc::clone(&reg_clone)), req)
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client =
            GatewayControlClient::via_tunnel("home-gw", "gw-secret", Arc::clone(&registry))
                .expect("tunnel client");
        assert!(
            client.healthz().await.is_err(),
            "healthz must fail cleanly before tunnel connects"
        );

        let tunnel = GatewayControlTunnelClient::new(
            control_router,
            GatewayControlTunnelClientConfig {
                control_url: format!("ws://{addr}{GATEWAY_TUNNEL_PATH}"),
                control_public_key_hex: control_pub,
                gateway_id: "home-gw".to_owned(),
                peer_id: "home-gw".to_owned(),
                gateway_signing_key: gw_sk,
                cf_access: Some(CfAccessAuth::new("gw-cf-id", "gw-cf-secret").unwrap()),
                max_auth_skew_ms: GATEWAY_TUNNEL_MAX_AUTH_SKEW_MS,
                max_frame_bytes: GATEWAY_TUNNEL_MAX_FRAME_BYTES,
                max_inflight: GATEWAY_TUNNEL_MAX_INFLIGHT,
                on_connected: None,
            },
        )
        .expect("tunnel client");
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let tunnel_task = tokio::spawn(async move { tunnel.run(shutdown_rx).await });

        registry
            .wait_connected("home-gw", Duration::from_secs(5))
            .await
            .expect("gateway connected");
        assert_eq!(
            *observed_cf.lock(),
            Some((Some("gw-cf-id".to_owned()), Some("gw-cf-secret".to_owned())))
        );

        let gw_gen = client
            .healthz_generation()
            .await
            .expect("healthz via tunnel");
        assert_eq!(gw_gen, Some(expected_gen));

        let slice_resp = client
            .grant_slice(&SliceGrantRequest {
                slice_id: "slice-tunnel-1".to_owned(),
                attempt_id: "att-1".to_owned(),
                node_id: "node-1".to_owned(),
                node_public_key_hex: "aa".repeat(32),
                node_generation: 1,
                node_incarnation: 1,
                lease_epoch: 1,
                protocol: ModelProtocol::OpenAiResponses,
                login_mode: LoginMode::ApiKey,
                allowed_models: vec!["gpt-5".to_owned()],
                model_rates: std::collections::BTreeMap::new(),
                deadline_unix_ms: unix_now_ms() + 60_000,
                grant_tokens: Some(10_000),
                grant_cost_micros: None,
                scopes: Vec::new(),
            })
            .await
            .expect("grant slice over tunnel");
        assert_eq!(slice_resp.slice_id, "slice-tunnel-1");

        let closed = client
            .revoke_slice("slice-tunnel-1", "test done")
            .await
            .expect("revoke slice over tunnel");
        assert_eq!(closed.slice_id, "slice-tunnel-1");

        let _ = shutdown_tx.send(true);
        let _ = tunnel_task.await;
        server_task.abort();
    }

    #[test]
    fn gateway_id_key_binding_prevents_multi_gateway_spoofing() {
        let sk_a = SigningKey::from_seed([81u8; 32]);
        let sk_b = SigningKey::from_seed([82u8; 32]);
        let pub_a = hex::encode(sk_a.verifying_key().to_bytes());
        let pub_b = hex::encode(sk_b.verifying_key().to_bytes());
        let now = 1_733_700_000_000;

        // Parsing requires explicit `<gateway_id>=<64-hex-pubkey>`.
        assert!(parse_gateway_tunnel_key_binding(&pub_a).is_err());
        assert!(parse_gateway_tunnel_key_binding("gw-a=nothex").is_err());
        assert!(parse_gateway_tunnel_key_binding(&format!("bad/id={pub_a}")).is_err());
        let (id_a, key_a) =
            parse_gateway_tunnel_key_binding(&format!("GW-A={}", pub_a.to_uppercase()))
                .expect("valid binding");
        assert_eq!(id_a, "gw-a");
        assert_eq!(key_a, pub_a);

        let mut allowed = BTreeMap::new();
        allowed.insert("gw-a".to_owned(), pub_a.clone());
        allowed.insert("gw-b".to_owned(), pub_b);

        // Key A claiming gateway_id = "gw-a" succeeds.
        let valid_payload = GatewayTunnelHelloPayload {
            gateway_id: Some("gw-a".to_owned()),
            nonce_hex: "11".repeat(32),
            peer_id: "gw-a".to_owned(),
            protocol_version: 1,
            public_key_hex: pub_a.clone(),
            role: "gateway".to_owned(),
            timestamp_unix_ms: now,
        };
        let valid_sig = hex::encode(
            sk_a.sign(&gateway_hello_signing_bytes(&valid_payload).unwrap())
                .to_bytes(),
        );
        verify_gateway_tunnel_hello(&valid_payload, &valid_sig, &allowed, now, 300_000)
            .expect("key A authorized for gw-a");

        // Key A spoofing gateway_id = "gw-b" MUST be refused fail-closed!
        let spoof_payload = GatewayTunnelHelloPayload {
            gateway_id: Some("gw-b".to_owned()),
            nonce_hex: "22".repeat(32),
            peer_id: "gw-b".to_owned(),
            protocol_version: 1,
            public_key_hex: pub_a.clone(),
            role: "gateway".to_owned(),
            timestamp_unix_ms: now,
        };
        let spoof_sig = hex::encode(
            sk_a.sign(&gateway_hello_signing_bytes(&spoof_payload).unwrap())
                .to_bytes(),
        );
        let (code, reason) =
            verify_gateway_tunnel_hello(&spoof_payload, &spoof_sig, &allowed, now, 300_000)
                .expect_err("key A MUST NOT authenticate as gw-b");
        assert_eq!(code, "unauthorized_peer", "reason={reason}");

        // Whitespace in peer_id is refused consistently with control-core.
        for bad_peer in ["", " ", "gw a", " gw-a", "gw-a\t1", "gw-a\n"] {
            let mut p = valid_payload.clone();
            p.peer_id = bad_peer.to_owned();
            let s = hex::encode(
                sk_a.sign(&gateway_hello_signing_bytes(&p).unwrap())
                    .to_bytes(),
            );
            let (code, _) = verify_gateway_tunnel_hello(&p, &s, &allowed, now, 300_000)
                .expect_err("whitespace peer_id refused");
            assert_eq!(code, "invalid_peer_id");
        }
    }

    #[test]
    fn owner_only_file_hardening_refuses_symlinks_hardlinks_exec_and_oversize() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let dir = tempfile::tempdir().unwrap();

            let ok = dir.path().join("ok.secret");
            std::fs::write(&ok, "tok\n").unwrap();
            std::fs::set_permissions(&ok, std::fs::Permissions::from_mode(0o600)).unwrap();
            assert_eq!(read_owner_only_file(&ok, "test").unwrap(), "tok");

            let exe = dir.path().join("exec.secret");
            std::fs::write(&exe, "tok\n").unwrap();
            std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o700)).unwrap();
            assert!(read_owner_only_file(&exe, "test").is_err());

            let hard = dir.path().join("hard.secret");
            std::fs::hard_link(&ok, &hard).unwrap();
            assert!(read_owner_only_file(&ok, "test").is_err());

            let sym = dir.path().join("sym.secret");
            std::os::unix::fs::symlink(&ok, &sym).unwrap();
            assert!(read_owner_only_file(&sym, "test").is_err());

            let big = dir.path().join("big.secret");
            std::fs::write(&big, vec![b'z'; MAX_SECRET_FILE_BYTES + 16]).unwrap();
            std::fs::set_permissions(&big, std::fs::Permissions::from_mode(0o600)).unwrap();
            assert!(read_owner_only_file(&big, "test").is_err());
        }
    }

    #[tokio::test]
    async fn concurrent_disconnect_and_cancelled_request_fail_fast_and_clean_pending() {
        let control_sk = SigningKey::from_seed([83u8; 32]);
        let registry = GatewayControlTunnelRegistry::new(GatewayControlTunnelRegistryConfig {
            control_signing_key: control_sk,
            allowed_gateways: BTreeMap::new(),
            max_auth_skew_ms: GATEWAY_TUNNEL_MAX_AUTH_SKEW_MS,
            max_frame_bytes: GATEWAY_TUNNEL_MAX_FRAME_BYTES,
            max_inflight: GATEWAY_TUNNEL_MAX_INFLIGHT,
            on_connected: None,
        });

        let (out_tx, _out_rx) = mpsc::channel::<String>(OUTBOUND_CHANNEL_CAP);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let session = Arc::new(ActiveGatewaySession {
            session_id: 1,
            state: Mutex::new(ActiveGatewaySessionState {
                closed: false,
                close_reason: "disconnected".to_owned(),
                out_tx: Some(out_tx),
                pending: HashMap::new(),
            }),
            inflight: Arc::new(Semaphore::new(64)),
            shutdown_tx,
            max_frame_bytes: GATEWAY_TUNNEL_MAX_FRAME_BYTES,
        });
        registry.install_session("gw-race", Arc::clone(&session));

        // 1. Dropping a cancelled request future cleans up `pending` via RAII guard.
        {
            let cancel_fut = registry.request(
                "gw-race",
                "GET",
                "/control/v1/healthz",
                Vec::new(),
                Vec::new(),
                Duration::from_secs(30),
            );
            let _ = tokio::time::timeout(Duration::from_millis(20), cancel_fut).await;
        }
        assert!(
            session.state.lock().pending.is_empty(),
            "RAII guard must remove pending entry when request future is cancelled"
        );

        // 2. Concurrent disconnect fails in-flight request fast without waiting 30s!
        let started = std::time::Instant::now();
        let reg_clone = Arc::clone(&registry);
        let req_task = tokio::spawn(async move {
            reg_clone
                .request(
                    "gw-race",
                    "GET",
                    "/control/v1/healthz",
                    Vec::new(),
                    Vec::new(),
                    Duration::from_secs(30),
                )
                .await
        });
        tokio::time::sleep(Duration::from_millis(25)).await;
        registry.disconnect_all();
        assert!(
            *shutdown_rx.borrow(),
            "disconnect_all must signal shutdown_tx"
        );
        let err = req_task
            .await
            .unwrap()
            .expect_err("disconnect must fail in-flight request immediately");
        assert!(matches!(err, GatewayContractError::Unavailable(_)));
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "must fail fast without waiting for 30s timeout, took {:?}",
            started.elapsed()
        );
        assert!(session.state.lock().closed);
        assert!(session.state.lock().out_tx.is_none());
        assert!(session.state.lock().pending.is_empty());
    }

    #[tokio::test]
    async fn failed_upgrade_responses_include_connection_close() {
        let registry = GatewayControlTunnelRegistry::new(GatewayControlTunnelRegistryConfig {
            control_signing_key: SigningKey::from_seed([84u8; 32]),
            allowed_gateways: BTreeMap::new(),
            max_auth_skew_ms: GATEWAY_TUNNEL_MAX_AUTH_SKEW_MS,
            max_frame_bytes: GATEWAY_TUNNEL_MAX_FRAME_BYTES,
            max_inflight: GATEWAY_TUNNEL_MAX_INFLIGHT,
            on_connected: None,
        });
        let router = registry.router();
        let req = Request::builder()
            .uri(GATEWAY_TUNNEL_PATH)
            .body(Body::empty())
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
}
