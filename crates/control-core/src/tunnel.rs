//! Canonical ADR 0009 outbound WSS tunnel handshake and multiplexed frames.
//!
//! Shared wire contract matched byte-for-byte by `kata-effects`,
//! `kata-gateway`, `kata-control`, and Cloudflare's `ControlDO`:
//!
//! * `/internal/effects-ws`: domain `b"kata.effects.tunnel.v1\0"`, `role = "effects"`
//! * `/internal/gateway-ws`: domain `b"kata.gateway.tunnel.v1\0"`, `role = "gateway"`, non-empty `gateway_id`
//! * Canonical signing bytes:
//!   - `TunnelHello`: `DOMAIN || b"hello\0" || canonical_json(payload)`
//!   - `TunnelWelcome`: `DOMAIN || b"welcome\0" || canonical_json(payload)`

use std::collections::BTreeMap;

use kata_crypto::{Signature, SigningKey, VerifyingKey};
use kata_types::idempotency::canonicalize_args;
use serde::{Deserialize, Serialize};

/// Wire version of the ADR 0009 outbound tunnel protocol.
pub const TUNNEL_PROTOCOL_VERSION: u32 = 1;

/// Domain prefix for `/internal/effects-ws` Ed25519 tunnel handshakes.
pub const EFFECTS_TUNNEL_DOMAIN: &[u8] = b"kata.effects.tunnel.v1\0";

/// Domain prefix for `/internal/gateway-ws` Ed25519 tunnel handshakes.
pub const GATEWAY_TUNNEL_DOMAIN: &[u8] = b"kata.gateway.tunnel.v1\0";

/// Maximum clock skew accepted on `TunnelHello` / `TunnelWelcome` timestamps (5 minutes).
pub const MAX_TUNNEL_TIMESTAMP_SKEW_MS: u64 = 5 * 60 * 1_000;

/// Maximum byte length accepted for `gateway_id` and `peer_id` (ADR 0009 §2.2).
pub const MAX_TUNNEL_ID_LEN: usize = 128;

/// Validate canonical `gateway_id` matching ADR 0009 §2.2 (`[a-z0-9._-]`,
/// `1..=128`, no leading/trailing `.` or `-`, no `..`, lowercase).
pub fn validate_gateway_id(gateway_id: &str) -> Result<(), String> {
    if gateway_id.is_empty() || gateway_id.len() > MAX_TUNNEL_ID_LEN {
        return Err(format!(
            "gateway_id length must be 1..={MAX_TUNNEL_ID_LEN}, got {}",
            gateway_id.len()
        ));
    }
    if gateway_id.starts_with('.')
        || gateway_id.ends_with('.')
        || gateway_id.starts_with('-')
        || gateway_id.ends_with('-')
    {
        return Err("gateway_id must not start or end with '.' or '-'".to_owned());
    }
    if gateway_id.contains("..") {
        return Err("gateway_id must not contain '..'".to_owned());
    }
    if !gateway_id
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err("gateway_id must contain only lowercase [a-z0-9._-]".to_owned());
    }
    Ok(())
}

/// Validate canonical `peer_id` (`1..=128` bytes, no whitespace or control characters).
pub fn validate_peer_id(peer_id: &str) -> Result<(), String> {
    if peer_id.is_empty() || peer_id.len() > MAX_TUNNEL_ID_LEN {
        return Err(format!(
            "peer_id length must be 1..={MAX_TUNNEL_ID_LEN}, got {}",
            peer_id.len()
        ));
    }
    if peer_id.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("peer_id must not contain control characters or whitespace".to_owned());
    }
    Ok(())
}

/// Authenticated tunnel peer role.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TunnelRole {
    Effects,
    Gateway,
}

impl TunnelRole {
    /// Domain separation prefix for this tunnel role.
    #[must_use]
    pub const fn domain(self) -> &'static [u8] {
        match self {
            Self::Effects => EFFECTS_TUNNEL_DOMAIN,
            Self::Gateway => GATEWAY_TUNNEL_DOMAIN,
        }
    }

    /// Canonical snake_case role string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Effects => "effects",
            Self::Gateway => "gateway",
        }
    }
}

/// Unsigned payload signed by the peer in [`TunnelHello`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelHelloPayload {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_id: Option<String>,
    pub nonce_hex: String,
    pub peer_id: String,
    pub protocol_version: u32,
    pub public_key_hex: String,
    pub role: TunnelRole,
    pub timestamp_unix_ms: u64,
}

/// First frame sent by an outbound-dialing `kata-effects` or `kata-gateway` peer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelHello {
    pub kind: String,
    pub payload: TunnelHelloPayload,
    pub signature_hex: String,
}

/// Unsigned payload signed by control plane in [`TunnelWelcome`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelWelcomePayload {
    pub control_nonce_hex: String,
    pub control_public_key_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member_transfer_mode: Option<String>,
    pub peer_nonce_hex: String,
    pub protocol_version: u32,
    pub role: TunnelRole,
    pub timestamp_unix_ms: u64,
}

/// Signed acceptance frame returned by control plane on `/internal/{effects,gateway}-ws`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelWelcome {
    pub kind: String,
    pub payload: TunnelWelcomePayload,
    pub signature_hex: String,
}

/// Machine-readable refusal frame returned on handshake failure.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelRefuse {
    pub kind: String,
    pub code: String,
    pub reason: String,
}

/// Post-welcome multiplexed tunnel frames (ADR 0009).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TunnelFrame {
    EffectsRpcRequest {
        stream_id: String,
        envelope: serde_json::Value,
    },
    EffectsRpcResponse {
        stream_id: String,
        envelope: serde_json::Value,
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

/// Input to [`verify_tunnel_hello`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelHelloRequest {
    pub expected_role: TunnelRole,
    pub hello: TunnelHello,
    /// Pinned allowed effects peer Ed25519 verifying keys (64 hex chars each),
    /// used strictly for [`TunnelRole::Effects`].
    #[serde(default)]
    pub pinned_peer_public_keys_hex: Vec<String>,
    /// Pinned per-`gateway_id` Ed25519 verifying keys (`gateway_id -> 64 hex chars`),
    /// used strictly for [`TunnelRole::Gateway`] to prevent multi-gateway spoofing.
    #[serde(default)]
    pub pinned_gateway_public_keys_hex: BTreeMap<String, String>,
    /// Control plane's Ed25519 signing seed (64 hex chars).
    pub control_signing_key_hex: String,
    /// Explicit 32-byte random nonce (64 hex chars) for `control_nonce_hex`.
    pub rng_hex: String,
    /// Optional signed `member_transfer_mode` capability advertised on
    /// `TunnelWelcome` for [`TunnelRole::Effects`] (e.g. `"presigned_r2"` on
    /// Cloudflare `ControlDO`, `None` on native local-CAS `kata-control`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member_transfer_mode: Option<String>,
    /// Explicit control-plane wall clock in Unix milliseconds.
    pub now_ms: u64,
}

/// Result of [`verify_tunnel_hello`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum TunnelHandshakeOutcome {
    Welcome {
        welcome: TunnelWelcome,
        peer_id: String,
        peer_public_key_hex: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        gateway_id: Option<String>,
    },
    Refuse {
        refuse: TunnelRefuse,
    },
}

/// Compute canonical signing bytes for [`TunnelHelloPayload`]:
/// `DOMAIN || b"hello\0" || canonical_json(payload)`.
pub fn tunnel_hello_signing_bytes(payload: &TunnelHelloPayload) -> Result<Vec<u8>, String> {
    let value =
        serde_json::to_value(payload).map_err(|e| format!("serialize TunnelHelloPayload: {e}"))?;
    let canonical = canonicalize_args(&value);
    let domain = payload.role.domain();
    let mut out = Vec::with_capacity(domain.len() + 6 + canonical.len());
    out.extend_from_slice(domain);
    out.extend_from_slice(b"hello\0");
    out.extend_from_slice(&canonical);
    Ok(out)
}

/// Compute canonical signing bytes for [`TunnelWelcomePayload`]:
/// `DOMAIN || b"welcome\0" || canonical_json(payload)`.
pub fn tunnel_welcome_signing_bytes(payload: &TunnelWelcomePayload) -> Result<Vec<u8>, String> {
    let value = serde_json::to_value(payload)
        .map_err(|e| format!("serialize TunnelWelcomePayload: {e}"))?;
    let canonical = canonicalize_args(&value);
    let domain = payload.role.domain();
    let mut out = Vec::with_capacity(domain.len() + 8 + canonical.len());
    out.extend_from_slice(domain);
    out.extend_from_slice(b"welcome\0");
    out.extend_from_slice(&canonical);
    Ok(out)
}

/// Sign a [`TunnelHelloPayload`] using `peer_key`.
pub fn sign_tunnel_hello(
    payload: TunnelHelloPayload,
    peer_key: &SigningKey,
) -> Result<TunnelHello, String> {
    let msg = tunnel_hello_signing_bytes(&payload)?;
    let sig = peer_key.sign(&msg);
    Ok(TunnelHello {
        kind: "tunnel_hello".to_owned(),
        payload,
        signature_hex: hex::encode(sig.to_bytes()),
    })
}

/// Verify a [`TunnelWelcome`] against a pinned control verifying key, peer nonce,
/// and 5-minute clock skew window around `now_ms`.
pub fn verify_tunnel_welcome(
    welcome: &TunnelWelcome,
    expected_role: TunnelRole,
    expected_control_key: &VerifyingKey,
    expected_peer_nonce_hex: &str,
    now_ms: u64,
) -> Result<(), String> {
    if welcome.kind != "tunnel_welcome" {
        return Err(format!("unexpected welcome kind {:?}", welcome.kind));
    }
    if welcome.payload.protocol_version != TUNNEL_PROTOCOL_VERSION {
        return Err(format!(
            "unsupported tunnel protocol_version {}",
            welcome.payload.protocol_version
        ));
    }
    if welcome.payload.role != expected_role {
        return Err(format!(
            "tunnel welcome role {} != expected {}",
            welcome.payload.role.as_str(),
            expected_role.as_str()
        ));
    }
    if !is_valid_32_byte_hex(&welcome.payload.control_nonce_hex) {
        return Err("tunnel welcome control_nonce_hex must be 64 hex chars (32 bytes)".to_owned());
    }
    if welcome.payload.peer_nonce_hex != expected_peer_nonce_hex {
        return Err("tunnel welcome peer_nonce_hex mismatch".to_owned());
    }
    if now_ms.abs_diff(welcome.payload.timestamp_unix_ms) > MAX_TUNNEL_TIMESTAMP_SKEW_MS {
        return Err(format!(
            "tunnel welcome timestamp {} outside +/-{MAX_TUNNEL_TIMESTAMP_SKEW_MS}ms window around {now_ms}",
            welcome.payload.timestamp_unix_ms
        ));
    }
    let claimed_key = decode_verifying_key(&welcome.payload.control_public_key_hex)?;
    if claimed_key != *expected_control_key {
        return Err("tunnel welcome control_public_key_hex mismatch".to_owned());
    }
    let sig = decode_signature(&welcome.signature_hex)?;
    let msg = tunnel_welcome_signing_bytes(&welcome.payload)?;
    expected_control_key
        .verify(&msg, &sig)
        .map_err(|e| format!("invalid TunnelWelcome signature: {e}"))
}

/// Verify an inbound [`TunnelHello`] fail-closed and return a signed [`TunnelWelcome`]
/// or structured [`TunnelRefuse`].
#[must_use]
pub fn verify_tunnel_hello(req: &TunnelHelloRequest) -> TunnelHandshakeOutcome {
    let refuse = |code: &str, reason: String| TunnelHandshakeOutcome::Refuse {
        refuse: TunnelRefuse {
            kind: "tunnel_refuse".to_owned(),
            code: code.to_owned(),
            reason,
        },
    };

    if req.hello.kind != "tunnel_hello" {
        return refuse(
            "invalid_frame",
            format!("expected kind 'tunnel_hello', got {:?}", req.hello.kind),
        );
    }
    let p = &req.hello.payload;
    if p.protocol_version != TUNNEL_PROTOCOL_VERSION {
        return refuse(
            "unsupported_protocol",
            format!(
                "unsupported tunnel protocol_version {}, expected {TUNNEL_PROTOCOL_VERSION}",
                p.protocol_version
            ),
        );
    }
    if p.role != req.expected_role {
        return refuse(
            "role_mismatch",
            format!(
                "tunnel hello role {} does not match endpoint role {}",
                p.role.as_str(),
                req.expected_role.as_str()
            ),
        );
    }
    if let Err(reason) = validate_peer_id(&p.peer_id) {
        return refuse("invalid_payload", reason);
    }
    if !is_valid_32_byte_hex(&p.nonce_hex) {
        return refuse(
            "invalid_payload",
            "nonce_hex must be 64 hex chars (32 bytes)".to_owned(),
        );
    }
    match req.expected_role {
        TunnelRole::Gateway => match p.gateway_id.as_deref() {
            None | Some("") => {
                return refuse(
                    "missing_gateway_id",
                    "gateway tunnel requires a non-empty gateway_id".to_owned(),
                );
            }
            Some(gw) => {
                if let Err(reason) = validate_gateway_id(gw) {
                    return refuse("invalid_gateway_id", reason);
                }
            }
        },
        TunnelRole::Effects => {
            if p.gateway_id.is_some() {
                return refuse(
                    "invalid_payload",
                    "effects tunnel must omit gateway_id".to_owned(),
                );
            }
        }
    }

    if req.now_ms.abs_diff(p.timestamp_unix_ms) > MAX_TUNNEL_TIMESTAMP_SKEW_MS {
        return refuse(
            "timestamp_skew",
            format!(
                "tunnel hello timestamp {} outside +/-{MAX_TUNNEL_TIMESTAMP_SKEW_MS}ms window around {}",
                p.timestamp_unix_ms, req.now_ms
            ),
        );
    }

    let peer_key = match decode_verifying_key(&p.public_key_hex) {
        Ok(k) => k,
        Err(reason) => return refuse("invalid_public_key", reason),
    };
    let pinned_match = match req.expected_role {
        TunnelRole::Effects => req
            .pinned_peer_public_keys_hex
            .iter()
            .filter_map(|hex_k| decode_verifying_key(hex_k).ok())
            .any(|pinned| pinned == peer_key),
        TunnelRole::Gateway => p
            .gateway_id
            .as_deref()
            .and_then(|gw| req.pinned_gateway_public_keys_hex.get(gw))
            .and_then(|hex_k| decode_verifying_key(hex_k).ok())
            .is_some_and(|pinned| pinned == peer_key),
    };
    if !pinned_match {
        return refuse(
            "unknown_peer",
            match req.expected_role {
                TunnelRole::Effects => {
                    "peer public key is not in pinned effects tunnel allowlist".to_owned()
                }
                TunnelRole::Gateway => format!(
                    "peer public key is not authorized for gateway_id {:?}",
                    p.gateway_id.as_deref().unwrap_or("")
                ),
            },
        );
    }

    let sig = match decode_signature(&req.hello.signature_hex) {
        Ok(s) => s,
        Err(reason) => return refuse("invalid_signature", reason),
    };
    let msg = match tunnel_hello_signing_bytes(p) {
        Ok(m) => m,
        Err(reason) => return refuse("invalid_payload", reason),
    };
    if let Err(err) = peer_key.verify(&msg, &sig) {
        return refuse(
            "invalid_signature",
            format!("TunnelHello signature verification failed: {err}"),
        );
    }

    if !is_valid_32_byte_hex(&req.rng_hex) {
        return refuse(
            "internal_error",
            "control rng_hex must be 64 hex chars (32 bytes)".to_owned(),
        );
    }
    let control_sk = match decode_signing_key(&req.control_signing_key_hex) {
        Ok(k) => k,
        Err(reason) => return refuse("internal_error", reason),
    };
    let control_vk_hex = hex::encode(control_sk.verifying_key().to_bytes());
    let welcome_payload = TunnelWelcomePayload {
        control_nonce_hex: req.rng_hex.to_ascii_lowercase(),
        control_public_key_hex: control_vk_hex,
        member_transfer_mode: if req.expected_role == TunnelRole::Effects {
            req.member_transfer_mode.clone()
        } else {
            None
        },
        peer_nonce_hex: p.nonce_hex.clone(),
        protocol_version: TUNNEL_PROTOCOL_VERSION,
        role: req.expected_role,
        timestamp_unix_ms: req.now_ms,
    };
    let welcome_msg = match tunnel_welcome_signing_bytes(&welcome_payload) {
        Ok(m) => m,
        Err(reason) => return refuse("internal_error", reason),
    };
    let welcome_sig = control_sk.sign(&welcome_msg);

    TunnelHandshakeOutcome::Welcome {
        welcome: TunnelWelcome {
            kind: "tunnel_welcome".to_owned(),
            payload: welcome_payload,
            signature_hex: hex::encode(welcome_sig.to_bytes()),
        },
        peer_id: p.peer_id.clone(),
        peer_public_key_hex: hex::encode(peer_key.to_bytes()),
        gateway_id: p.gateway_id.clone(),
    }
}

pub(crate) fn is_valid_32_byte_hex(hex_str: &str) -> bool {
    hex_str.len() == 64 && hex::decode(hex_str).is_ok_and(|b| b.len() == 32)
}

pub(crate) fn decode_verifying_key(hex_str: &str) -> Result<VerifyingKey, String> {
    let raw = hex::decode(hex_str.trim()).map_err(|_| "invalid verifying key hex".to_owned())?;
    let arr: [u8; 32] = raw
        .try_into()
        .map_err(|_| "verifying key must be 32 bytes".to_owned())?;
    VerifyingKey::from_bytes(arr).map_err(|e| e.to_string())
}

pub(crate) fn decode_signing_key(hex_str: &str) -> Result<SigningKey, String> {
    let raw = hex::decode(hex_str.trim()).map_err(|_| "invalid signing key hex".to_owned())?;
    let arr: [u8; 32] = raw
        .try_into()
        .map_err(|_| "signing key must be 32 bytes".to_owned())?;
    Ok(SigningKey::from_seed(arr))
}

pub(crate) fn decode_signature(hex_str: &str) -> Result<Signature, String> {
    let raw = hex::decode(hex_str.trim()).map_err(|_| "invalid signature hex".to_owned())?;
    let arr: [u8; 64] = raw
        .try_into()
        .map_err(|_| "signature must be 64 bytes".to_owned())?;
    Ok(Signature::from_bytes(arr))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn effects_and_gateway_tunnels_sign_verify_and_refuse_skew_or_unpinned() {
        let control_sk = SigningKey::from_seed([0x11; 32]);
        let peer_sk = SigningKey::from_seed([0x22; 32]);
        let peer_vk_hex = hex::encode(peer_sk.verifying_key().to_bytes());
        let now_ms = 1_700_000_000_000;

        // Valid gateway tunnel.
        let gw_hello = sign_tunnel_hello(
            TunnelHelloPayload {
                gateway_id: Some("gw-home-1".to_owned()),
                nonce_hex: "aa".repeat(32),
                peer_id: "peer-gw-1".to_owned(),
                protocol_version: TUNNEL_PROTOCOL_VERSION,
                public_key_hex: peer_vk_hex.clone(),
                role: TunnelRole::Gateway,
                timestamp_unix_ms: now_ms,
            },
            &peer_sk,
        )
        .unwrap();

        let gw_pins: BTreeMap<String, String> =
            BTreeMap::from([("gw-home-1".to_owned(), peer_vk_hex.clone())]);

        let outcome = verify_tunnel_hello(&TunnelHelloRequest {
            expected_role: TunnelRole::Gateway,
            hello: gw_hello.clone(),
            pinned_peer_public_keys_hex: Vec::new(),
            pinned_gateway_public_keys_hex: gw_pins.clone(),
            control_signing_key_hex: hex::encode(control_sk.to_bytes()),
            rng_hex: "bb".repeat(32),
            member_transfer_mode: None,
            now_ms,
        });
        match outcome {
            TunnelHandshakeOutcome::Welcome {
                welcome,
                gateway_id,
                ..
            } => {
                assert_eq!(gateway_id.as_deref(), Some("gw-home-1"));
                verify_tunnel_welcome(
                    &welcome,
                    TunnelRole::Gateway,
                    &control_sk.verifying_key(),
                    &"aa".repeat(32),
                    now_ms,
                )
                .expect("welcome signature must verify");
                assert!(
                    verify_tunnel_welcome(
                        &welcome,
                        TunnelRole::Gateway,
                        &control_sk.verifying_key(),
                        &"aa".repeat(32),
                        now_ms + MAX_TUNNEL_TIMESTAMP_SKEW_MS + 1,
                    )
                    .is_err(),
                    "skewed welcome timestamp must be refused"
                );
                let mut bad_nonce_welcome = welcome;
                bad_nonce_welcome.payload.control_nonce_hex = "short".to_owned();
                assert!(
                    verify_tunnel_welcome(
                        &bad_nonce_welcome,
                        TunnelRole::Gateway,
                        &control_sk.verifying_key(),
                        &"aa".repeat(32),
                        now_ms,
                    )
                    .is_err(),
                    "short control_nonce_hex must be refused"
                );
            }
            TunnelHandshakeOutcome::Refuse { refuse } => panic!("unexpected refuse: {refuse:?}"),
        }

        // Skew > 5 minutes refused.
        let skewed = verify_tunnel_hello(&TunnelHelloRequest {
            expected_role: TunnelRole::Gateway,
            hello: gw_hello.clone(),
            pinned_peer_public_keys_hex: Vec::new(),
            pinned_gateway_public_keys_hex: gw_pins.clone(),
            control_signing_key_hex: hex::encode(control_sk.to_bytes()),
            rng_hex: "bb".repeat(32),
            member_transfer_mode: None,
            now_ms: now_ms + MAX_TUNNEL_TIMESTAMP_SKEW_MS + 1,
        });
        assert!(matches!(
            skewed,
            TunnelHandshakeOutcome::Refuse { ref refuse } if refuse.code == "timestamp_skew"
        ));

        // Unbound flat list MUST NOT authorize a gateway tunnel (no fallback).
        let unbound_only = verify_tunnel_hello(&TunnelHelloRequest {
            expected_role: TunnelRole::Gateway,
            hello: gw_hello.clone(),
            pinned_peer_public_keys_hex: vec![peer_vk_hex.clone()],
            pinned_gateway_public_keys_hex: BTreeMap::new(),
            control_signing_key_hex: hex::encode(control_sk.to_bytes()),
            rng_hex: "bb".repeat(32),
            member_transfer_mode: None,
            now_ms,
        });
        assert!(matches!(
            unbound_only,
            TunnelHandshakeOutcome::Refuse { ref refuse } if refuse.code == "unknown_peer"
        ));

        // Multi-gateway spoofing: key A authorized for gw-home-1 is refused when claiming gw-home-2.
        let peer_b_sk = SigningKey::from_seed([0x33; 32]);
        let peer_b_vk_hex = hex::encode(peer_b_sk.verifying_key().to_bytes());
        let multi_gw_pins = BTreeMap::from([
            ("gw-home-1".to_owned(), peer_vk_hex),
            ("gw-home-2".to_owned(), peer_b_vk_hex),
        ]);
        let spoof_gw_b = sign_tunnel_hello(
            TunnelHelloPayload {
                gateway_id: Some("gw-home-2".to_owned()),
                nonce_hex: "dd".repeat(32),
                peer_id: "peer-gw-1".to_owned(),
                protocol_version: TUNNEL_PROTOCOL_VERSION,
                public_key_hex: hex::encode(peer_sk.verifying_key().to_bytes()),
                role: TunnelRole::Gateway,
                timestamp_unix_ms: now_ms,
            },
            &peer_sk,
        )
        .unwrap();
        let spoofed = verify_tunnel_hello(&TunnelHelloRequest {
            expected_role: TunnelRole::Gateway,
            hello: spoof_gw_b,
            pinned_peer_public_keys_hex: Vec::new(),
            pinned_gateway_public_keys_hex: multi_gw_pins,
            control_signing_key_hex: hex::encode(control_sk.to_bytes()),
            rng_hex: "bb".repeat(32),
            member_transfer_mode: None,
            now_ms,
        });
        assert!(matches!(
            spoofed,
            TunnelHandshakeOutcome::Refuse { ref refuse } if refuse.code == "unknown_peer"
        ));

        // Wrong key for gw-home-1 refused.
        let unpinned = verify_tunnel_hello(&TunnelHelloRequest {
            expected_role: TunnelRole::Gateway,
            hello: gw_hello,
            pinned_peer_public_keys_hex: Vec::new(),
            pinned_gateway_public_keys_hex: BTreeMap::from([(
                "gw-home-1".to_owned(),
                "cc".repeat(32),
            )]),
            control_signing_key_hex: hex::encode(control_sk.to_bytes()),
            rng_hex: "bb".repeat(32),
            member_transfer_mode: None,
            now_ms,
        });
        assert!(matches!(
            unpinned,
            TunnelHandshakeOutcome::Refuse { ref refuse } if refuse.code == "unknown_peer"
        ));

        // Canonical gateway_id and peer_id rules fail closed.
        for bad_gw in [
            "GW-UPPER",
            ".leading",
            "trailing-",
            "a..b",
            "bad/slash",
            "bad space",
        ] {
            let hello = sign_tunnel_hello(
                TunnelHelloPayload {
                    gateway_id: Some(bad_gw.to_owned()),
                    nonce_hex: "aa".repeat(32),
                    peer_id: "peer-gw-1".to_owned(),
                    protocol_version: TUNNEL_PROTOCOL_VERSION,
                    public_key_hex: hex::encode(peer_sk.verifying_key().to_bytes()),
                    role: TunnelRole::Gateway,
                    timestamp_unix_ms: now_ms,
                },
                &peer_sk,
            )
            .unwrap();
            let res = verify_tunnel_hello(&TunnelHelloRequest {
                expected_role: TunnelRole::Gateway,
                hello,
                pinned_peer_public_keys_hex: Vec::new(),
                pinned_gateway_public_keys_hex: gw_pins.clone(),
                control_signing_key_hex: hex::encode(control_sk.to_bytes()),
                rng_hex: "bb".repeat(32),
                member_transfer_mode: None,
                now_ms,
            });
            assert!(
                matches!(res, TunnelHandshakeOutcome::Refuse { ref refuse } if refuse.code == "invalid_gateway_id"),
                "expected invalid_gateway_id for {bad_gw:?}, got {res:?}"
            );
        }

        for bad_peer in [" padded ", "has\nctrl", &"p".repeat(MAX_TUNNEL_ID_LEN + 1)] {
            let hello = sign_tunnel_hello(
                TunnelHelloPayload {
                    gateway_id: None,
                    nonce_hex: "aa".repeat(32),
                    peer_id: bad_peer.to_owned(),
                    protocol_version: TUNNEL_PROTOCOL_VERSION,
                    public_key_hex: hex::encode(peer_sk.verifying_key().to_bytes()),
                    role: TunnelRole::Effects,
                    timestamp_unix_ms: now_ms,
                },
                &peer_sk,
            )
            .unwrap();
            let res = verify_tunnel_hello(&TunnelHelloRequest {
                expected_role: TunnelRole::Effects,
                hello,
                pinned_peer_public_keys_hex: vec![hex::encode(peer_sk.verifying_key().to_bytes())],
                pinned_gateway_public_keys_hex: BTreeMap::new(),
                control_signing_key_hex: hex::encode(control_sk.to_bytes()),
                rng_hex: "bb".repeat(32),
                member_transfer_mode: None,
                now_ms,
            });
            assert!(
                matches!(res, TunnelHandshakeOutcome::Refuse { ref refuse } if refuse.code == "invalid_payload"),
                "expected invalid_payload for peer_id {bad_peer:?}, got {res:?}"
            );
        }
    }
}
