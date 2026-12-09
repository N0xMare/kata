//! Mint, verify, and wire-encode scoped [`ApiToken`]s.
//!
//! This is the application-layer authorization for the REST API. In
//! place of a single flat shared bearer secret — which any holder, including the
//! workload itself, could present to authorize *every* route — a caller presents
//! a token that the **main's ed25519 signing key minted**, carrying an
//! authenticated [`kata_types::identity::ApiScope`]. The API verifies that
//! signature against the main's verifying key on every request and
//! authorizes the route by the token's scope, so a holder can neither forge a
//! token nor escalate its own scope.
//!
//! The signature is computed over [`ApiToken::signing_payload`] — the
//! domain-separated, length-prefixed canonical encoding of every field except
//! the signature itself, using a domain distinct from the worker-credential
//! signing context (cross-protocol signature-confusion defense). See
//! [`crate::credential`] for the sibling worker-credential helpers this mirrors.
//!
//! The **wire form** ([`encode_api_token`] / [`decode_api_token`]) is
//! URL-safe-base64-no-pad over the token's JSON encoding: a single
//! whitespace-free string suitable for an `Authorization: Bearer <token>`
//! header.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use kata_types::identity::{ApiScope, ApiToken};
use kata_types::{FixedBytes, KataError, KataResult};
use smol_str::SmolStr;

use crate::sign::{Signature, SigningKey, VerifyingKey};

/// Maximum accepted wire length of a base64url-encoded API bearer token (bytes)
/// checked BEFORE base64 decoding allocates.
pub const MAX_API_TOKEN_ENCODED_BYTES: usize = 64 * 1024;
/// Maximum number of entries in `allowed_repos` or `allowed_workflows`.
pub const MAX_API_TOKEN_ALLOWLIST_ENTRIES: usize = 64;
/// Maximum UTF-8 byte length of `issued_for` or any single allowlist entry.
pub const MAX_API_TOKEN_LABEL_BYTES: usize = 256;

fn validate_token_claims(
    issued_for: &str,
    allowed_repos: Option<&[SmolStr]>,
    allowed_workflows: Option<&[SmolStr]>,
) -> Result<(), String> {
    if issued_for.trim().is_empty() {
        return Err("api token issued_for must not be blank".to_owned());
    }
    if issued_for.trim() != issued_for {
        return Err("api token issued_for must not have leading or trailing whitespace".to_owned());
    }
    if issued_for.len() > MAX_API_TOKEN_LABEL_BYTES {
        return Err(format!(
            "api token issued_for exceeds maximum length of {MAX_API_TOKEN_LABEL_BYTES} bytes"
        ));
    }
    for (field, list) in [
        ("allowed_repos", allowed_repos),
        ("allowed_workflows", allowed_workflows),
    ] {
        let Some(entries) = list else {
            continue;
        };
        if entries.len() > MAX_API_TOKEN_ALLOWLIST_ENTRIES {
            return Err(format!(
                "api token {field} exceeds maximum of {MAX_API_TOKEN_ALLOWLIST_ENTRIES} entries"
            ));
        }
        for entry in entries {
            if entry.len() > MAX_API_TOKEN_LABEL_BYTES {
                return Err(format!(
                    "api token {field} entry exceeds maximum length of \
                     {MAX_API_TOKEN_LABEL_BYTES} bytes"
                ));
            }
        }
    }
    Ok(())
}

/// Sign `token` in place with the main's `signing_key`, populating
/// [`ApiToken::signature`] with an ed25519 signature over
/// [`ApiToken::signing_payload`].
///
/// Any pre-existing signature is overwritten. The payload excludes the signature
/// field, so signing is idempotent (re-signing yields the same signature for the
/// same key).
pub fn sign_api_token(signing_key: &SigningKey, token: &mut ApiToken) {
    let payload = token.signing_payload();
    let signature = signing_key.sign(&payload);
    token.signature = FixedBytes::new(signature.to_bytes());
}

/// Optional policy constraints bound into a v2 [`ApiToken`]'s signature.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ApiTokenConstraints {
    /// Optional allowlist of repository identifiers this token may submit work against.
    pub allowed_repos: Option<Vec<SmolStr>>,
    /// Optional allowlist of compiled workflow names this token may admit.
    pub allowed_workflows: Option<Vec<SmolStr>>,
    /// Optional cumulative principal spend cap in micro-USD.
    pub spend_cap_micros: Option<u64>,
}

impl ApiTokenConstraints {
    /// Build policy constraints from owned [`String`] lists without requiring
    /// callers (such as thin CLI crates) to depend directly on `smol_str`.
    #[must_use]
    pub fn from_strings(
        allowed_repos: Option<Vec<String>>,
        allowed_workflows: Option<Vec<String>>,
        spend_cap_micros: Option<u64>,
    ) -> Self {
        Self {
            allowed_repos: allowed_repos.map(|v| v.into_iter().map(SmolStr::new).collect()),
            allowed_workflows: allowed_workflows.map(|v| v.into_iter().map(SmolStr::new).collect()),
            spend_cap_micros,
        }
    }
}

/// Construct and sign a scoped [`ApiToken`] with no additional policy
/// constraints in one step.
///
/// The main calls this to mint a token for a given `scope` and `issued_for`
/// label. `expires_at == None` mints a non-expiring token.
///
/// # Errors
///
/// Refuses blank, untrimmed, or over-length `issued_for`.
pub fn mint_api_token(
    signing_key: &SigningKey,
    scope: ApiScope,
    issued_for: impl Into<SmolStr>,
    issued_at: DateTime<Utc>,
    expires_at: Option<DateTime<Utc>>,
) -> KataResult<ApiToken> {
    mint_api_token_with_constraints(
        signing_key,
        scope,
        issued_for,
        issued_at,
        expires_at,
        ApiTokenConstraints::default(),
    )
}

/// Construct and sign a scoped [`ApiToken`] carrying optional repository /
/// workflow allowlists and a cumulative per-principal spend cap.
///
/// # Errors
///
/// Refuses blank, untrimmed, or over-length `issued_for`, or allowlists
/// exceeding [`MAX_API_TOKEN_ALLOWLIST_ENTRIES`] / [`MAX_API_TOKEN_LABEL_BYTES`].
pub fn mint_api_token_with_constraints(
    signing_key: &SigningKey,
    scope: ApiScope,
    issued_for: impl Into<SmolStr>,
    issued_at: DateTime<Utc>,
    expires_at: Option<DateTime<Utc>>,
    constraints: ApiTokenConstraints,
) -> KataResult<ApiToken> {
    let issued_for = issued_for.into();
    validate_token_claims(
        &issued_for,
        constraints.allowed_repos.as_deref(),
        constraints.allowed_workflows.as_deref(),
    )
    .map_err(KataError::Validation)?;
    let mut token = ApiToken {
        scope,
        issued_for,
        issued_at,
        expires_at,
        allowed_repos: constraints.allowed_repos,
        allowed_workflows: constraints.allowed_workflows,
        spend_cap_micros: constraints.spend_cap_micros,
        signature: FixedBytes::zero(),
    };
    sign_api_token(signing_key, &mut token);
    Ok(token)
}

/// Verify a presented API token at the API's authentication boundary.
///
/// Returns `Ok(())` only if **all** checks pass, else a
/// [`KataError::Authentication`]. The cryptographic signature is validated
/// *first* — no claimed field (least of all [`ApiToken::scope`]) is trusted until
/// the token is proven authentic.
///
/// 1. **Signature** — ed25519 verify of [`ApiToken::signing_payload`] under
///    `verifying_key`. Rejects forged or tampered tokens (any altered bound
///    field — including the scope — breaks the signature) and tokens signed by a
///    key other than `verifying_key`.
/// 2. **Validity window** — `now` must be `>= issued_at`, and `<= expires_at`
///    when an expiry is set. A `None` expiry never expires.
pub fn verify_api_token(
    verifying_key: &VerifyingKey,
    token: &ApiToken,
    now: DateTime<Utc>,
) -> KataResult<()> {
    // 1. Signature — authenticate before trusting any claimed field.
    let payload = token.signing_payload();
    let signature = Signature::from_bytes(token.signature.0);
    verifying_key.verify(&payload, &signature).map_err(|_| {
        // Collapse the underlying crypto error into a hard, non-retryable
        // authentication failure; never leak which byte failed.
        KataError::Authentication("api token signature is invalid".to_string())
    })?;

    // 2. Principal and claim bounds — reject blank/untrimmed `issued_for`
    //    or over-length allowlists even if signed directly via `sign_api_token`.
    validate_token_claims(
        &token.issued_for,
        token.allowed_repos.as_deref(),
        token.allowed_workflows.as_deref(),
    )
    .map_err(KataError::Authentication)?;

    // 3. Validity window (exact nanosecond precision, matching `signing_payload`).
    if now < token.issued_at {
        return Err(KataError::Authentication(
            "api token is not yet valid (issued_at is in the future)".to_string(),
        ));
    }
    if let Some(expires_at) = token.expires_at
        && now > expires_at
    {
        return Err(KataError::Authentication(
            "api token has expired".to_string(),
        ));
    }

    Ok(())
}

/// Encode a token to its `Authorization: Bearer` wire form: URL-safe base64
/// (no padding) over the token's JSON encoding. The result is a single
/// whitespace-free string.
///
/// # Panics
///
/// Never in practice — [`ApiToken`] is a plain serde struct with an infallible
/// JSON encoding; the `expect` documents that invariant.
#[must_use]
pub fn encode_api_token(token: &ApiToken) -> String {
    let json = serde_json::to_vec(token).expect("ApiToken serializes to JSON");
    URL_SAFE_NO_PAD.encode(json)
}

/// Decode a token from its [`encode_api_token`] wire form. Enforces
/// [`MAX_API_TOKEN_ENCODED_BYTES`] before allocating for base64 decoding, and
/// enforces [`MAX_API_TOKEN_ALLOWLIST_ENTRIES`] / [`MAX_API_TOKEN_LABEL_BYTES`]
/// plus non-blank trimmed `issued_for` on the decoded claims. A malformed or
/// out-of-bounds token is a [`KataError::Authentication`] (fail closed).
pub fn decode_api_token(encoded: &str) -> KataResult<ApiToken> {
    let trimmed = encoded.trim();
    if trimmed.is_empty() {
        return Err(KataError::Authentication("api token is empty".to_string()));
    }
    if trimmed.len() > MAX_API_TOKEN_ENCODED_BYTES {
        return Err(KataError::Authentication(format!(
            "api token exceeds maximum encoded size of {MAX_API_TOKEN_ENCODED_BYTES} bytes"
        )));
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(trimmed.as_bytes())
        .map_err(|_| KataError::Authentication("api token is not valid base64".to_string()))?;
    let token: ApiToken = serde_json::from_slice(&bytes)
        .map_err(|_| KataError::Authentication("api token is not a valid token".to_string()))?;
    validate_token_claims(
        &token.issued_for,
        token.allowed_repos.as_deref(),
        token.allowed_workflows.as_deref(),
    )
    .map_err(KataError::Authentication)?;
    Ok(token)
}

#[cfg(test)]
mod tests {
    use super::*;

    use chrono::{Duration, TimeZone as _};

    fn issued_at() -> DateTime<Utc> {
        Utc.timestamp_opt(1_700_000_000, 0).unwrap()
    }

    fn expires_at() -> DateTime<Utc> {
        Utc.timestamp_opt(1_700_003_600, 0).unwrap()
    }

    fn valid_now() -> DateTime<Utc> {
        Utc.timestamp_opt(1_700_001_800, 0).unwrap()
    }

    fn mint(seed: u8, scope: ApiScope, expiry: Option<DateTime<Utc>>) -> (SigningKey, ApiToken) {
        let sk = SigningKey::from_seed([seed; 32]);
        let token = mint_api_token(&sk, scope, "test", issued_at(), expiry).expect("valid mint");
        (sk, token)
    }

    #[test]
    fn roundtrip_sign_then_verify_succeeds() {
        let (sk, token) = mint(0x01, ApiScope::Submitter, Some(expires_at()));
        verify_api_token(&sk.verifying_key(), &token, valid_now())
            .expect("a freshly-minted token must verify");
    }

    #[test]
    fn signing_is_idempotent() {
        let (sk, mut token) = mint(0x02, ApiScope::Operator, None);
        let first = token.signature;
        sign_api_token(&sk, &mut token);
        assert_eq!(first, token.signature);
    }

    #[test]
    fn scope_escalation_after_signing_is_rejected() {
        // The core attack: a holder rewrites Submitter → Operator on an
        // otherwise-valid token. The scope is bound, so the signature breaks.
        let (sk, mut token) = mint(0x03, ApiScope::Submitter, Some(expires_at()));
        token.scope = ApiScope::Operator;
        let err = verify_api_token(&sk.verifying_key(), &token, valid_now())
            .expect_err("rewriting the scope must break the signature");
        assert!(matches!(err, KataError::Authentication(_)), "got {err:?}");
        assert!(err.to_string().contains("signature is invalid"));
    }

    #[test]
    fn constraint_tampering_after_signing_is_rejected() {
        let sk = SigningKey::from_seed([0x09; 32]);
        let token = mint_api_token_with_constraints(
            &sk,
            ApiScope::Submitter,
            "ci-bot",
            issued_at(),
            Some(expires_at()),
            ApiTokenConstraints {
                allowed_repos: Some(vec![SmolStr::new("org/allowed")]),
                allowed_workflows: Some(vec![SmolStr::new("ci-gate")]),
                spend_cap_micros: Some(5_000_000),
            },
        )
        .expect("valid constrained mint");
        verify_api_token(&sk.verifying_key(), &token, valid_now())
            .expect("unmodified constrained token verifies");

        let mut widen_repo = token.clone();
        widen_repo.allowed_repos = None;
        let err = verify_api_token(&sk.verifying_key(), &widen_repo, valid_now())
            .expect_err("removing allowed_repos must break signature");
        assert!(err.to_string().contains("signature is invalid"));

        let mut widen_workflow = token.clone();
        widen_workflow
            .allowed_workflows
            .as_mut()
            .unwrap()
            .push(SmolStr::new("deploy"));
        let err = verify_api_token(&sk.verifying_key(), &widen_workflow, valid_now())
            .expect_err("widening allowed_workflows must break signature");
        assert!(err.to_string().contains("signature is invalid"));

        let mut raise_cap = token;
        raise_cap.spend_cap_micros = Some(50_000_000);
        let err = verify_api_token(&sk.verifying_key(), &raise_cap, valid_now())
            .expect_err("raising spend_cap_micros must break signature");
        assert!(err.to_string().contains("signature is invalid"));
    }

    #[test]
    fn wrong_signer_key_is_rejected() {
        let (_sk, token) = mint(0x04, ApiScope::Admin, Some(expires_at()));
        let attacker = SigningKey::from_seed([0xAA; 32]);
        let err = verify_api_token(&attacker.verifying_key(), &token, valid_now())
            .expect_err("a token verified against the wrong key must be rejected");
        assert!(matches!(err, KataError::Authentication(_)), "got {err:?}");
    }

    #[test]
    fn forged_token_signed_by_attacker_is_rejected() {
        // Attacker mints their own Admin token and presents it to an API that
        // verifies against the real home key. The signature check fails.
        let attacker = SigningKey::from_seed([0xBB; 32]);
        let forged = mint_api_token(
            &attacker,
            ApiScope::Admin,
            "attacker",
            issued_at(),
            Some(expires_at()),
        )
        .expect("valid mint");
        let real_home = SigningKey::from_seed([0x10; 32]);
        let err = verify_api_token(&real_home.verifying_key(), &forged, valid_now())
            .expect_err("a token not signed by the home key must be rejected");
        assert!(matches!(err, KataError::Authentication(_)), "got {err:?}");
    }

    #[test]
    fn expired_token_is_rejected() {
        let (sk, token) = mint(0x05, ApiScope::Submitter, Some(expires_at()));
        let after = expires_at() + Duration::seconds(1);
        let err = verify_api_token(&sk.verifying_key(), &token, after)
            .expect_err("an expired token must be rejected");
        assert!(matches!(err, KataError::Authentication(_)), "got {err:?}");
        assert!(err.to_string().contains("expired"));
    }

    #[test]
    fn not_yet_valid_token_is_rejected() {
        let (sk, token) = mint(0x06, ApiScope::Viewer, Some(expires_at()));
        let before = issued_at() - Duration::seconds(1);
        let err = verify_api_token(&sk.verifying_key(), &token, before)
            .expect_err("a not-yet-valid token must be rejected");
        assert!(matches!(err, KataError::Authentication(_)), "got {err:?}");
        assert!(err.to_string().contains("not yet valid"));
    }

    #[test]
    fn non_expiring_token_verifies_far_in_the_future() {
        let (sk, token) = mint(0x07, ApiScope::Submitter, None);
        let far_future = Utc.timestamp_opt(4_000_000_000, 0).unwrap();
        verify_api_token(&sk.verifying_key(), &token, far_future)
            .expect("a None-expiry token never expires");
    }

    #[test]
    fn wire_form_roundtrips_and_is_whitespace_free() {
        let (_sk, token) = mint(0x08, ApiScope::Operator, Some(expires_at()));
        let encoded = encode_api_token(&token);
        assert!(
            !encoded.chars().any(char::is_whitespace),
            "bearer token must be whitespace-free: {encoded:?}"
        );
        let decoded = decode_api_token(&encoded).expect("wire form round-trips");
        assert_eq!(decoded, token);
    }

    #[test]
    fn decode_rejects_garbage() {
        let err = decode_api_token("!!!not base64!!!").expect_err("garbage must not decode");
        assert!(matches!(err, KataError::Authentication(_)), "got {err:?}");
        // Valid base64, invalid JSON.
        let not_json = URL_SAFE_NO_PAD.encode(b"not a token");
        let err = decode_api_token(&not_json).expect_err("non-token JSON must not decode");
        assert!(matches!(err, KataError::Authentication(_)), "got {err:?}");
    }

    #[test]
    fn mint_and_verify_reject_blank_or_untrimmed_issued_for() {
        let sk = SigningKey::from_seed([0x11; 32]);
        for bad in ["", "   ", " alice", "alice ", "\talice"] {
            let err = mint_api_token(&sk, ApiScope::Submitter, bad, issued_at(), None)
                .expect_err("mint must reject blank or untrimmed issued_for");
            assert!(matches!(err, KataError::Validation(_)), "got {err:?}");

            // Even if signed directly via `sign_api_token`, `verify_api_token`
            // and `decode_api_token` both refuse it fail-closed.
            let mut raw = ApiToken {
                scope: ApiScope::Submitter,
                issued_for: SmolStr::new(bad),
                issued_at: issued_at(),
                expires_at: None,
                allowed_repos: None,
                allowed_workflows: None,
                spend_cap_micros: Some(1_000),
                signature: FixedBytes::zero(),
            };
            sign_api_token(&sk, &mut raw);
            let verify_err = verify_api_token(&sk.verifying_key(), &raw, valid_now())
                .expect_err("verify must reject blank or untrimmed issued_for");
            assert!(
                matches!(verify_err, KataError::Authentication(_)),
                "got {verify_err:?}"
            );
            let wire = encode_api_token(&raw);
            let decode_err = decode_api_token(&wire)
                .expect_err("decode must reject blank or untrimmed issued_for");
            assert!(
                matches!(decode_err, KataError::Authentication(_)),
                "got {decode_err:?}"
            );
        }
    }

    #[test]
    fn verify_rejects_sub_millisecond_timestamp_tampering() {
        let (sk, mut token) = mint(0x12, ApiScope::Submitter, Some(expires_at()));
        token.expires_at = Some(expires_at() + Duration::nanoseconds(500_000));
        let err = verify_api_token(&sk.verifying_key(), &token, valid_now())
            .expect_err("sub-ms tamper of expires_at must invalidate signature");
        assert!(matches!(err, KataError::Authentication(_)), "got {err:?}");
        assert!(err.to_string().contains("signature is invalid"));
    }

    #[test]
    fn decode_and_mint_enforce_size_and_allowlist_bounds() {
        let sk = SigningKey::from_seed([0x13; 32]);

        // Raw encoded token exceeding MAX_API_TOKEN_ENCODED_BYTES is refused before base64 decode.
        let huge = "A".repeat(MAX_API_TOKEN_ENCODED_BYTES + 1);
        let err = decode_api_token(&huge).expect_err("oversized wire token must fail");
        assert!(matches!(err, KataError::Authentication(_)), "got {err:?}");
        assert!(err.to_string().contains("maximum encoded size"));

        // Over-many allowlist entries refused at mint, decode, and verify.
        let too_many_repos: Vec<SmolStr> = (0..=MAX_API_TOKEN_ALLOWLIST_ENTRIES)
            .map(|i| SmolStr::new(format!("org/repo-{i}")))
            .collect();
        let err = mint_api_token_with_constraints(
            &sk,
            ApiScope::Submitter,
            "alice",
            issued_at(),
            None,
            ApiTokenConstraints {
                allowed_repos: Some(too_many_repos.clone()),
                allowed_workflows: None,
                spend_cap_micros: None,
            },
        )
        .expect_err("over-many allowed_repos must fail mint");
        assert!(matches!(err, KataError::Validation(_)), "got {err:?}");

        let mut raw_many = ApiToken {
            scope: ApiScope::Submitter,
            issued_for: SmolStr::new("alice"),
            issued_at: issued_at(),
            expires_at: None,
            allowed_repos: Some(too_many_repos),
            allowed_workflows: None,
            spend_cap_micros: None,
            signature: FixedBytes::zero(),
        };
        sign_api_token(&sk, &mut raw_many);
        assert!(matches!(
            decode_api_token(&encode_api_token(&raw_many)),
            Err(KataError::Authentication(_))
        ));
        assert!(matches!(
            verify_api_token(&sk.verifying_key(), &raw_many, valid_now()),
            Err(KataError::Authentication(_))
        ));

        // Over-long label entry refused at mint and decode.
        let long_entry = SmolStr::new("x".repeat(MAX_API_TOKEN_LABEL_BYTES + 1));
        let err = mint_api_token_with_constraints(
            &sk,
            ApiScope::Submitter,
            "alice",
            issued_at(),
            None,
            ApiTokenConstraints {
                allowed_repos: None,
                allowed_workflows: Some(vec![long_entry.clone()]),
                spend_cap_micros: None,
            },
        )
        .expect_err("over-long allowlist entry must fail mint");
        assert!(matches!(err, KataError::Validation(_)), "got {err:?}");

        let mut raw_long = ApiToken {
            scope: ApiScope::Submitter,
            issued_for: SmolStr::new("alice"),
            issued_at: issued_at(),
            expires_at: None,
            allowed_repos: None,
            allowed_workflows: Some(vec![long_entry]),
            spend_cap_micros: None,
            signature: FixedBytes::zero(),
        };
        sign_api_token(&sk, &mut raw_long);
        assert!(matches!(
            decode_api_token(&encode_api_token(&raw_long)),
            Err(KataError::Authentication(_))
        ));
    }
}
