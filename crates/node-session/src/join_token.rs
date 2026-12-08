//! Signed, time-bounded single-command node join tokens (`kata-join-v1.<b64url>`).
//!
//! Bridges `kata-control node join-token ...` and `kata-worker join <token>`:
//!
//! * **Single-use secret**: backed by [`NodeRegistry::create_join_token`] (256-bit
//!   random secret stored on `kata-control` ONLY as its `blake3` digest).
//! * **Tamper-proof**: signed with `kata-control`'s Ed25519 signing key under
//!   [`SIGNED_JOIN_TOKEN_DOMAIN`] over canonical JSON of [`SignedJoinTokenPayload`].
//!   Modifying `control_url`, `slots`, `expires_at_unix`, `node_name`, `gateway_url`,
//!   `secret_hex`, or any other field breaks verification immediately before any
//!   local keypair, directory, or network request is touched.
//! * **Time-bounded**: `decode_and_verify` enforces `now_unix <= expires_at_unix`
//!   locally, and `kata-control` enforces the same deadline atomically in SQLite
//!   when consuming the token.

use base64::Engine as _;
use kata_crypto::{Signature, SigningKey, VerifyingKey};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::enrollment::{NodeRegistry, SessionError};
use crate::protocol::decode_verifying_key;

/// Copy-pasteable string prefix for signed single-command join tokens.
pub const SIGNED_JOIN_TOKEN_PREFIX: &str = "kata-join-v1.";

/// Wire format version for [`SignedJoinTokenPayload`].
pub const SIGNED_JOIN_TOKEN_VERSION: u32 = 1;

/// Domain-separation prefix for Ed25519 signatures over [`SignedJoinTokenPayload`].
pub const SIGNED_JOIN_TOKEN_DOMAIN: &[u8] = b"kata.node.join_token.v1\0";

/// Maximum encoded token byte length accepted before base64/JSON decoding.
pub const MAX_SIGNED_JOIN_TOKEN_BYTES: usize = 16 * 1024;

/// Unsigned payload embedded in a signed single-command join token.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SignedJoinTokenPayload {
    /// Wire format version (`SIGNED_JOIN_TOKEN_VERSION`).
    pub version: u32,
    /// Single-use token ULID registered in `kata-control`'s `admission.db`.
    pub token_id: String,
    /// Operator-chosen name for the node being enrolled.
    pub node_name: String,
    /// Optional operator-supplied node identifier hint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
    /// Execution slot grant ceiling authorized by `kata-control`.
    pub slots: u32,
    /// Outbound WebSocket URL of `kata-control --node-session-listen` (`ws://` or `wss://`).
    pub control_url: String,
    /// Pinned Ed25519 verifying key of `kata-control` (64 lowercase hex chars).
    pub control_public_key_hex: String,
    /// Optional Content Plane HTTP URL (`http://` or `https://`) for zero-shared-FS execution.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_plane_url: Option<String>,
    /// Optional Model Gateway URL handed to the node on join.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_url: Option<String>,
    /// Optional pinned Ed25519 public key of `kata-gateway` (64 lowercase hex chars).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_public_key_hex: Option<String>,
    /// Optional Cloudflare R2 S3 endpoint hint (`https://<account>.r2.cloudflarestorage.com`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub r2_endpoint: Option<String>,
    /// Optional Cloudflare R2 bucket hint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub r2_bucket: Option<String>,
    /// 256-bit single-use enrollment secret (64 lowercase hex chars).
    pub secret_hex: String,
    /// Unix epoch timestamp (seconds) when the token was minted.
    pub issued_at_unix: u64,
    /// Unix epoch timestamp (seconds) after which the token is refused.
    pub expires_at_unix: u64,
}

/// Parameters for minting a new [`SignedJoinToken`] against a [`NodeRegistry`].
#[derive(Clone, Debug)]
pub struct SignedJoinTokenParams {
    /// Operator-chosen node name.
    pub node_name: String,
    /// Optional node id hint.
    pub node_id: Option<String>,
    /// Concurrent execution slot grant (>= 1).
    pub slots: u32,
    /// Outbound WebSocket URL of `kata-control --node-session-listen` (`ws://` or `wss://`).
    pub control_url: String,
    /// Optional Content Plane base URL.
    pub content_plane_url: Option<String>,
    /// Optional Model Gateway URL.
    pub gateway_url: Option<String>,
    /// Optional pinned Ed25519 verifying key of `kata-gateway`.
    pub gateway_key: Option<VerifyingKey>,
    /// Optional Cloudflare R2 S3 endpoint hint.
    pub r2_endpoint: Option<String>,
    /// Optional Cloudflare R2 bucket hint.
    pub r2_bucket: Option<String>,
    /// Token lifetime in seconds (`0` uses [`crate::enrollment::JOIN_TOKEN_TTL_SECS`]).
    pub ttl_secs: u64,
}

/// Signed, self-contained join token minted by `kata-control node join-token`
/// and consumed by `kata-worker join <token>`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SignedJoinToken {
    /// Verified unsigned join token fields.
    pub payload: SignedJoinTokenPayload,
    /// Ed25519 signature over `SIGNED_JOIN_TOKEN_DOMAIN || canonical_json(payload)` (128 hex chars).
    pub signature_hex: String,
}

impl SignedJoinToken {
    /// Mint a single-use token in `registry` and sign its full onboarding payload
    /// with `control_signing_key`.
    pub fn mint_and_sign(
        registry: &NodeRegistry,
        control_signing_key: &SigningKey,
        params: SignedJoinTokenParams,
        now_unix: u64,
    ) -> Result<Self, SessionError> {
        validate_ws_url(&params.control_url)?;
        if let Some(url) = params.content_plane_url.as_deref() {
            validate_http_url("content_plane_url", url)?;
        }
        if let Some(url) = params.gateway_url.as_deref() {
            validate_http_url("gateway_url", url)?;
        }
        if let Some(url) = params.r2_endpoint.as_deref() {
            validate_http_url("r2_endpoint", url)?;
        }

        let control_vk = control_signing_key.verifying_key();
        let base = registry.create_join_token(
            &params.node_name,
            params.slots,
            &control_vk,
            params.gateway_key.as_ref(),
            params.gateway_url.clone(),
            now_unix,
            params.ttl_secs,
        )?;
        let payload = SignedJoinTokenPayload {
            version: SIGNED_JOIN_TOKEN_VERSION,
            token_id: base.token_id,
            node_name: base.node_name,
            node_id: params.node_id.filter(|s| !s.trim().is_empty()),
            slots: base.slots,
            control_url: params.control_url,
            control_public_key_hex: base.control_public_key_hex,
            content_plane_url: params.content_plane_url.filter(|s| !s.trim().is_empty()),
            gateway_url: base.gateway_endpoint.filter(|s| !s.trim().is_empty()),
            gateway_public_key_hex: base.gateway_public_key_hex,
            r2_endpoint: params.r2_endpoint.filter(|s| !s.trim().is_empty()),
            r2_bucket: params.r2_bucket.filter(|s| !s.trim().is_empty()),
            secret_hex: base.secret_hex,
            issued_at_unix: now_unix,
            expires_at_unix: base.expires_at_unix,
        };
        Self::sign(payload, control_signing_key)
    }

    /// Sign `payload` with `control_signing_key`.
    pub fn sign(
        payload: SignedJoinTokenPayload,
        control_signing_key: &SigningKey,
    ) -> Result<Self, SessionError> {
        validate_payload_fields(&payload)?;
        let expected_vk = hex::encode(control_signing_key.verifying_key().to_bytes());
        if payload.control_public_key_hex != expected_vk {
            return Err(SessionError::InvalidJoinToken(
                "control_public_key_hex does not match signing key".to_owned(),
            ));
        }
        let msg = signing_bytes(&payload)?;
        let sig = control_signing_key.sign(&msg);
        Ok(Self {
            payload,
            signature_hex: hex::encode(sig.to_bytes()),
        })
    }

    /// Encode this signed token as a single copy-pasteable `kata-join-v1.<base64url>` string.
    pub fn encode(&self) -> Result<String, SessionError> {
        let json = serde_json::to_vec(self)
            .map_err(|err| SessionError::InvalidJoinToken(format!("encode join token: {err}")))?;
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&json);
        Ok(format!("{SIGNED_JOIN_TOKEN_PREFIX}{b64}"))
    }

    /// Decode, validate structure, verify the Ed25519 signature against the
    /// embedded pinned `control_public_key_hex`, and enforce expiration against
    /// `now_unix` — all fail-closed.
    pub fn decode_and_verify(
        raw: &str,
        now_unix: u64,
    ) -> Result<(Self, VerifyingKey), SessionError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(SessionError::InvalidJoinToken(
                "join token is empty".to_owned(),
            ));
        }
        if trimmed.len() > MAX_SIGNED_JOIN_TOKEN_BYTES {
            return Err(SessionError::InvalidJoinToken(format!(
                "join token exceeds maximum length ({MAX_SIGNED_JOIN_TOKEN_BYTES} bytes)"
            )));
        }
        let encoded = trimmed
            .strip_prefix(SIGNED_JOIN_TOKEN_PREFIX)
            .ok_or_else(|| {
                SessionError::InvalidJoinToken(format!(
                    "malformed join token: expected `{SIGNED_JOIN_TOKEN_PREFIX}<payload>` prefix"
                ))
            })?;
        if encoded.is_empty() {
            return Err(SessionError::InvalidJoinToken(
                "malformed join token: empty payload after prefix".to_owned(),
            ));
        }
        let json_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|err| {
                SessionError::InvalidJoinToken(format!("malformed join token base64url: {err}"))
            })?;
        let token: Self = serde_json::from_slice(&json_bytes).map_err(|err| {
            SessionError::InvalidJoinToken(format!("malformed join token JSON: {err}"))
        })?;

        let control_key = token.verify(now_unix)?;
        Ok((token, control_key))
    }

    /// Verify all payload invariants, the Ed25519 signature, and `now_unix <= expires_at_unix`.
    pub fn verify(&self, now_unix: u64) -> Result<VerifyingKey, SessionError> {
        let control_key = validate_payload_fields(&self.payload)?;
        let sig_bytes = hex::decode(&self.signature_hex).map_err(|_| {
            SessionError::InvalidJoinToken("malformed join token signature hex".to_owned())
        })?;
        let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| {
            SessionError::InvalidJoinToken("join token signature must be 64 bytes".to_owned())
        })?;
        let sig = Signature::from_bytes(sig_arr);
        let msg = signing_bytes(&self.payload)?;
        control_key.verify(&msg, &sig).map_err(|err| {
            SessionError::InvalidJoinToken(format!(
                "join token signature verification failed (token may be tampered): {err}"
            ))
        })?;

        if self.payload.expires_at_unix < self.payload.issued_at_unix {
            return Err(SessionError::InvalidJoinToken(
                "join token expires_at_unix precedes issued_at_unix".to_owned(),
            ));
        }
        if now_unix > self.payload.expires_at_unix {
            return Err(SessionError::InvalidJoinToken(format!(
                "join token {:?} expired at unix {} (current time {})",
                self.payload.token_id, self.payload.expires_at_unix, now_unix
            )));
        }
        Ok(control_key)
    }
}

fn validate_payload_fields(payload: &SignedJoinTokenPayload) -> Result<VerifyingKey, SessionError> {
    if payload.version != SIGNED_JOIN_TOKEN_VERSION {
        return Err(SessionError::InvalidJoinToken(format!(
            "unsupported join token version {}, expected {SIGNED_JOIN_TOKEN_VERSION}",
            payload.version
        )));
    }
    if payload.token_id.trim().is_empty() {
        return Err(SessionError::InvalidJoinToken(
            "join token token_id is empty".to_owned(),
        ));
    }
    if payload.node_name.trim().is_empty() || payload.node_name.len() > 128 {
        return Err(SessionError::InvalidJoinToken(
            "join token node_name must be 1..=128 non-empty characters".to_owned(),
        ));
    }
    if payload.slots == 0 {
        return Err(SessionError::InvalidJoinToken(
            "join token slots must be >= 1".to_owned(),
        ));
    }
    validate_ws_url(&payload.control_url)?;
    if let Some(url) = payload.content_plane_url.as_deref() {
        validate_http_url("content_plane_url", url)?;
    }
    if let Some(url) = payload.gateway_url.as_deref() {
        validate_http_url("gateway_url", url)?;
    }
    if let Some(url) = payload.r2_endpoint.as_deref() {
        validate_http_url("r2_endpoint", url)?;
    }
    let secret = hex::decode(&payload.secret_hex).map_err(|_| {
        SessionError::InvalidJoinToken("join token secret_hex is not valid hex".to_owned())
    })?;
    if secret.len() != 32 {
        return Err(SessionError::InvalidJoinToken(
            "join token secret_hex must be 32 bytes (64 hex chars)".to_owned(),
        ));
    }
    let control_key = decode_verifying_key(&payload.control_public_key_hex).map_err(|err| {
        SessionError::InvalidJoinToken(format!("invalid control_public_key_hex: {err}"))
    })?;
    if let Some(gw_hex) = payload.gateway_public_key_hex.as_deref() {
        decode_verifying_key(gw_hex).map_err(|err| {
            SessionError::InvalidJoinToken(format!("invalid gateway_public_key_hex: {err}"))
        })?;
    }
    Ok(control_key)
}

fn validate_ws_url(url: &str) -> Result<(), SessionError> {
    let rest = url
        .strip_prefix("ws://")
        .or_else(|| url.strip_prefix("wss://"))
        .ok_or_else(|| {
            SessionError::InvalidJoinToken(format!(
                "control_url {url:?} must start with ws:// or wss://"
            ))
        })?;
    let authority = rest.split('/').next().unwrap_or("");
    if authority.trim().is_empty() || authority.contains(char::is_whitespace) {
        return Err(SessionError::InvalidJoinToken(format!(
            "control_url {url:?} has an empty or invalid authority"
        )));
    }
    Ok(())
}

fn validate_http_url(field: &str, url: &str) -> Result<(), SessionError> {
    let rest = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))
        .ok_or_else(|| {
            SessionError::InvalidJoinToken(format!(
                "{field} {url:?} must start with http:// or https://"
            ))
        })?;
    let authority = rest.split('/').next().unwrap_or("");
    if authority.trim().is_empty() || authority.contains(char::is_whitespace) {
        return Err(SessionError::InvalidJoinToken(format!(
            "{field} {url:?} has an empty or invalid authority"
        )));
    }
    Ok(())
}

fn signing_bytes(payload: &SignedJoinTokenPayload) -> Result<Vec<u8>, SessionError> {
    let value = serde_json::to_value(payload).map_err(|err| {
        SessionError::InvalidJoinToken(format!("canonicalize join token payload: {err}"))
    })?;
    let canonical = kata_types::idempotency::canonicalize_args(&value);
    let mut out = Vec::with_capacity(SIGNED_JOIN_TOKEN_DOMAIN.len() + canonical.len());
    out.extend_from_slice(SIGNED_JOIN_TOKEN_DOMAIN);
    out.extend_from_slice(&canonical);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_registry_and_token(
        now: u64,
        ttl_secs: u64,
    ) -> (NodeRegistry, SigningKey, SignedJoinToken) {
        let registry = NodeRegistry::open_in_memory().expect("in-memory registry");
        let control_sk = SigningKey::from_seed([42u8; 32]);
        let token = SignedJoinToken::mint_and_sign(
            &registry,
            &control_sk,
            SignedJoinTokenParams {
                node_name: "gpu-worker-1".to_owned(),
                node_id: None,
                slots: 4,
                control_url: "wss://control.example.com:9443".to_owned(),
                content_plane_url: Some("https://content.example.com".to_owned()),
                gateway_url: Some("https://gw.example.com".to_owned()),
                gateway_key: None,
                r2_endpoint: Some("https://acct.r2.cloudflarestorage.com".to_owned()),
                r2_bucket: Some("kata-cache".to_owned()),
                ttl_secs,
            },
            now,
        )
        .expect("mint signed token");
        (registry, control_sk, token)
    }

    #[test]
    fn signed_join_token_roundtrips_and_verifies() {
        let now = 1_700_000_000;
        let (_reg, control_sk, token) = sample_registry_and_token(now, 900);
        let encoded = token.encode().expect("encode");
        assert!(encoded.starts_with(SIGNED_JOIN_TOKEN_PREFIX));

        let (decoded, vk) =
            SignedJoinToken::decode_and_verify(&encoded, now + 10).expect("decode and verify");
        assert_eq!(decoded, token);
        assert_eq!(vk, control_sk.verifying_key());
        assert_eq!(decoded.payload.node_name, "gpu-worker-1");
        assert_eq!(decoded.payload.slots, 4);
        assert_eq!(decoded.payload.r2_bucket.as_deref(), Some("kata-cache"));
    }

    #[test]
    fn tampered_payload_or_signature_is_refused() {
        let now = 1_700_000_000;
        let (_reg, _sk, token) = sample_registry_and_token(now, 900);

        // Tamper control_url without re-signing.
        let mut tampered_url = token.clone();
        tampered_url.payload.control_url = "wss://evil.example.com:9443".to_owned();
        let encoded_tampered = tampered_url.encode().expect("encode");
        let err = SignedJoinToken::decode_and_verify(&encoded_tampered, now)
            .expect_err("tampered control_url must fail");
        assert!(
            err.to_string().contains("signature verification failed"),
            "{err}"
        );

        // Tamper slots without re-signing.
        let mut tampered_slots = token.clone();
        tampered_slots.payload.slots = 64;
        let encoded_slots = tampered_slots.encode().expect("encode");
        assert!(SignedJoinToken::decode_and_verify(&encoded_slots, now).is_err());

        // Tamper signature hex directly.
        let mut tampered_sig = token;
        let last = tampered_sig.signature_hex.pop().unwrap();
        tampered_sig
            .signature_hex
            .push(if last == '0' { '1' } else { '0' });
        let encoded_sig = tampered_sig.encode().expect("encode");
        assert!(SignedJoinToken::decode_and_verify(&encoded_sig, now).is_err());
    }

    #[test]
    fn expired_and_malformed_tokens_are_refused() {
        let now = 1_700_000_000;
        let (_reg, _sk, token) = sample_registry_and_token(now, 60);
        let encoded = token.encode().expect("encode");

        let err = SignedJoinToken::decode_and_verify(&encoded, now + 61)
            .expect_err("expired token must fail");
        assert!(err.to_string().contains("expired"), "{err}");

        for bad in [
            "",
            "not-a-token",
            "kata-join-v1.",
            "kata-join-v1.!!!not-base64!!!",
            "kata-join-v1.e30", // `{}` missing required fields
        ] {
            assert!(
                SignedJoinToken::decode_and_verify(bad, now).is_err(),
                "expected refusal for {bad:?}"
            );
        }
    }
}
