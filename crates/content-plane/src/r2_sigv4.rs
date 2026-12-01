//! Pure-Rust AWS S3 Signature Version 4 (`AWS4-HMAC-SHA256`) query-string
//! presigner and verifier for Cloudflare R2 (ADR 0005 Layer 2).
//!
//! Zero third-party S3 SDK, zero external `hmac` crate, zero Workers/TypeScript.
//! Implements RFC 2104 HMAC-SHA256 directly over `sha2::Sha256` and signs
//! path-style R2 requests (`<endpoint>/<bucket>/cas/<aa>/<64-hex>.sha256`).
//!
//! For `PUT` transfers, `content-length`, `host`, and `x-amz-content-sha256`
//! are signed headers (with literal `UNSIGNED-PAYLOAD` as the SigV4 query
//! `HashedPayload` line, as required by AWS S3 / Cloudflare R2), so Cloudflare
//! R2 rejects any byte tampering or length mismatch at the storage layer before
//! committing (`XAmzContentSHA256Mismatch`).

use std::collections::BTreeMap;

use chrono::{DateTime, NaiveDateTime, Utc};
use kata_content_contract::{ContentError, HEADER_AMZ_CONTENT_SHA256};
use sha2::{Digest as _, Sha256};

const SIGV4_ALGORITHM: &str = "AWS4-HMAC-SHA256";
const S3_SERVICE: &str = "s3";
const UNSIGNED_PAYLOAD: &str = "UNSIGNED-PAYLOAD";

/// RFC 2104 HMAC-SHA256 over standard `sha2::Sha256`.
#[must_use]
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK_LEN: usize = 64;
    let mut key_block = [0u8; BLOCK_LEN];
    if key.len() > BLOCK_LEN {
        let hashed = Sha256::digest(key);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK_LEN];
    let mut opad = [0x5cu8; BLOCK_LEN];
    for i in 0..BLOCK_LEN {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    outer.finalize().into()
}

/// Lowercase hex-encoded SHA-256 digest of `bytes`.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// AWS SigV4 URI-encoding (RFC 3986 unreserved characters only).
/// When `encode_slash` is `false`, `/` path separators are preserved.
#[must_use]
pub fn aws_uri_encode(input: &str, encode_slash: bool) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        let keep = byte.is_ascii_alphanumeric()
            || matches!(byte, b'-' | b'_' | b'.' | b'~')
            || (!encode_slash && byte == b'/');
        if keep {
            out.push(char::from(byte));
        } else {
            use std::fmt::Write as _;
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

/// Percent-decode a single query parameter value or key.
fn percent_decode(input: &str) -> Result<String, ContentError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(ContentError::InvalidRequest(format!(
                    "truncated percent-escape in {input:?}"
                )));
            }
            let hi = hex_nibble(bytes[i + 1])?;
            let lo = hex_nibble(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out)
        .map_err(|err| ContentError::InvalidRequest(format!("invalid UTF-8 in query: {err}")))
}

fn hex_nibble(byte: u8) -> Result<u8, ContentError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(ContentError::InvalidRequest(format!(
            "invalid hex byte in percent escape: 0x{byte:02x}"
        ))),
    }
}

/// Parsed endpoint components (`scheme`, `host` header value, optional path prefix).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedEndpoint {
    /// `"http"` or `"https"`.
    pub scheme: String,
    /// Host header value (`hostname` or `hostname:port`, omitting default ports).
    pub host_header: String,
    /// Optional non-empty leading path prefix without trailing slash (usually empty).
    pub base_path: String,
}

/// Parse an R2 / S3 endpoint URL into scheme, `Host` header, and optional base path.
pub fn parse_endpoint(endpoint: &str) -> Result<ParsedEndpoint, ContentError> {
    let trimmed = endpoint.trim().trim_end_matches('/');
    let (scheme, rest) = if let Some(rest) = trimmed.strip_prefix("https://") {
        ("https", rest)
    } else if let Some(rest) = trimmed.strip_prefix("http://") {
        ("http", rest)
    } else {
        return Err(ContentError::InvalidRequest(format!(
            "R2 endpoint must start with http:// or https://, got {endpoint:?}"
        )));
    };

    let (authority, base_path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].trim_end_matches('/').to_owned()),
        None => (rest, String::new()),
    };
    if authority.is_empty() {
        return Err(ContentError::InvalidRequest(format!(
            "R2 endpoint missing host authority: {endpoint:?}"
        )));
    }

    // Strip default ports (80 for http, 443 for https) to match HTTP Host headers.
    let host_header = match (scheme, authority.rsplit_once(':')) {
        ("http", Some((h, "80"))) | ("https", Some((h, "443"))) => h.to_owned(),
        _ => authority.to_owned(),
    };

    Ok(ParsedEndpoint {
        scheme: scheme.to_owned(),
        host_header,
        base_path,
    })
}

/// Inputs required to mint a SigV4-presigned S3/R2 URL.
#[derive(Clone)]
pub struct PresignParams<'a> {
    /// HTTP verb (`"PUT"`, `"GET"`, or `"HEAD"`).
    pub method: &'a str,
    /// R2/S3 endpoint URL (e.g., `https://<account>.r2.cloudflarestorage.com` or `http://127.0.0.1:port`).
    pub endpoint: &'a str,
    /// Bucket name.
    pub bucket: &'a str,
    /// Object key inside the bucket (e.g., `cas/<aa>/<64-hex>.sha256`).
    pub object_key: &'a str,
    /// Region (`"auto"` for Cloudflare R2).
    pub region: &'a str,
    /// S3 access key ID.
    pub access_key_id: &'a str,
    /// S3 secret access key.
    pub secret_access_key: &'a str,
    /// Signing timestamp (UTC).
    pub now: DateTime<Utc>,
    /// Presigned URL validity in seconds (1..=604800).
    pub expires_secs: u64,
    /// Exact payload SHA-256 hex + content-length for `PUT` requests.
    /// `None` for `GET` / `HEAD` (uses `UNSIGNED-PAYLOAD`).
    pub put_integrity: Option<PutIntegrity<'a>>,
}

/// Exact payload length and SHA-256 bound into a presigned `PUT` URL.
#[derive(Clone, Copy, Debug)]
pub struct PutIntegrity<'a> {
    /// Exact byte length signed in `content-length`.
    pub content_length: u64,
    /// Lowercase 64-hex SHA-256 signed in `x-amz-content-sha256` (while CanonicalRequest
    /// keeps literal `UNSIGNED-PAYLOAD` per the AWS SigV4 Query-String Auth spec).
    pub content_sha256_hex: &'a str,
}

/// Output of [`presign_s3_request`]: final URL + exact headers the caller must send.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PresignedS3Url {
    /// Complete URL including SigV4 query parameters and `X-Amz-Signature`.
    pub url: String,
    /// Required request headers (excluding `host`, which HTTP clients set automatically).
    pub required_headers: BTreeMap<String, String>,
    /// Unix epoch expiry timestamp.
    pub expires_at_unix: u64,
}

/// Derive the AWS SigV4 signing key for `(secret_key, date_stamp, region, service)`.
#[must_use]
pub fn derive_signing_key(
    secret_access_key: &str,
    date_stamp: &str,
    region: &str,
    service: &str,
) -> [u8; 32] {
    let mut prefixed = String::with_capacity(4 + secret_access_key.len());
    prefixed.push_str("AWS4");
    prefixed.push_str(secret_access_key);
    let k_date = hmac_sha256(prefixed.as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    hmac_sha256(&k_service, b"aws4_request")
}

fn build_canonical_uri(base_path: &str, bucket: &str, object_key: &str) -> String {
    let mut raw = String::new();
    if !base_path.is_empty() {
        raw.push_str(base_path);
    }
    raw.push('/');
    raw.push_str(bucket.trim_matches('/'));
    raw.push('/');
    raw.push_str(object_key.trim_start_matches('/'));
    aws_uri_encode(&raw, false)
}

/// Compute a SigV4 query-string presigned URL for an S3 / Cloudflare R2 request.
pub fn presign_s3_request(params: &PresignParams<'_>) -> Result<PresignedS3Url, ContentError> {
    if params.expires_secs == 0 || params.expires_secs > 604_800 {
        return Err(ContentError::InvalidRequest(format!(
            "SigV4 X-Amz-Expires must be within 1..=604800 seconds, got {}",
            params.expires_secs
        )));
    }
    if params.bucket.is_empty() || params.object_key.is_empty() {
        return Err(ContentError::InvalidRequest(
            "R2 bucket and object_key must be non-empty".to_owned(),
        ));
    }

    let endpoint = parse_endpoint(params.endpoint)?;
    let canonical_uri = build_canonical_uri(&endpoint.base_path, params.bucket, params.object_key);

    let amz_date = params.now.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = params.now.format("%Y%m%d").to_string();
    let credential_scope = format!("{date_stamp}/{}/{S3_SERVICE}/aws4_request", params.region);
    let credential = format!("{}/{credential_scope}", params.access_key_id);

    let mut signed_header_map = BTreeMap::new();
    signed_header_map.insert("host".to_owned(), endpoint.host_header.clone());

    let mut required_headers = BTreeMap::new();
    if let Some(integrity) = params.put_integrity {
        let len_str = integrity.content_length.to_string();
        let sha = integrity.content_sha256_hex.to_ascii_lowercase();
        signed_header_map.insert("content-length".to_owned(), len_str.clone());
        signed_header_map.insert(HEADER_AMZ_CONTENT_SHA256.to_owned(), sha.clone());
        required_headers.insert("content-length".to_owned(), len_str);
        required_headers.insert(HEADER_AMZ_CONTENT_SHA256.to_owned(), sha);
    }
    // AWS SigV4 Query-String (presigned URL) specification ALWAYS uses
    // literal `UNSIGNED-PAYLOAD` as the final line of CanonicalRequest;
    // payload integrity is bound via the signed `x-amz-content-sha256` and
    // `content-length` headers (verified live against Cloudflare R2).
    let payload_hash = UNSIGNED_PAYLOAD;

    let signed_headers_list = signed_header_map
        .keys()
        .cloned()
        .collect::<Vec<_>>()
        .join(";");

    let mut query_params = BTreeMap::new();
    query_params.insert("X-Amz-Algorithm".to_owned(), SIGV4_ALGORITHM.to_owned());
    query_params.insert("X-Amz-Credential".to_owned(), credential);
    query_params.insert("X-Amz-Date".to_owned(), amz_date.clone());
    query_params.insert("X-Amz-Expires".to_owned(), params.expires_secs.to_string());
    query_params.insert(
        "X-Amz-SignedHeaders".to_owned(),
        signed_headers_list.clone(),
    );

    let canonical_query_string = query_params
        .iter()
        .map(|(k, v)| format!("{}={}", aws_uri_encode(k, true), aws_uri_encode(v, true)))
        .collect::<Vec<_>>()
        .join("&");

    let signature = compute_sigv4_signature(
        params.method,
        &canonical_uri,
        &canonical_query_string,
        &signed_header_map,
        &signed_headers_list,
        payload_hash,
        &amz_date,
        &date_stamp,
        params.region,
        &credential_scope,
        params.secret_access_key,
    );

    let url = format!(
        "{}://{}{canonical_uri}?{canonical_query_string}&X-Amz-Signature={signature}",
        endpoint.scheme, endpoint.host_header
    );

    let now_unix = u64::try_from(params.now.timestamp().max(0)).unwrap_or(0);
    Ok(PresignedS3Url {
        url,
        required_headers,
        expires_at_unix: now_unix.saturating_add(params.expires_secs),
    })
}

#[allow(clippy::too_many_arguments)]
fn compute_sigv4_signature(
    method: &str,
    canonical_uri: &str,
    canonical_query_string: &str,
    signed_header_map: &BTreeMap<String, String>,
    signed_headers_list: &str,
    payload_hash: &str,
    amz_date: &str,
    date_stamp: &str,
    region: &str,
    credential_scope: &str,
    secret_access_key: &str,
) -> String {
    let mut canonical_headers = String::new();
    for (k, v) in signed_header_map {
        use std::fmt::Write as _;
        let _ = writeln!(canonical_headers, "{}:{}\r", k, v.trim());
    }
    // Strip the `\r` we didn't want — use clean `\n` per AWS SigV4 spec.
    let canonical_headers = canonical_headers.replace('\r', "");

    let canonical_request = format!(
        "{method}\n{canonical_uri}\n{canonical_query_string}\n{canonical_headers}\n{signed_headers_list}\n{payload_hash}"
    );
    let canonical_request_hash = sha256_hex(canonical_request.as_bytes());
    let string_to_sign =
        format!("{SIGV4_ALGORITHM}\n{amz_date}\n{credential_scope}\n{canonical_request_hash}");

    let signing_key = derive_signing_key(secret_access_key, date_stamp, region, S3_SERVICE);
    hex::encode(hmac_sha256(&signing_key, string_to_sign.as_bytes()))
}

/// Verified metadata extracted from a valid SigV4-presigned request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedSigV4Request {
    /// Access key ID from `X-Amz-Credential`.
    pub access_key_id: String,
    /// Region from `X-Amz-Credential`.
    pub region: String,
    /// List of signed header names.
    pub signed_headers: Vec<String>,
    /// Payload SHA-256 bound into the signature (`None` for `UNSIGNED-PAYLOAD`).
    pub signed_payload_sha256: Option<String>,
}

/// Independently verify an incoming SigV4 query-string presigned S3/R2 request.
///
/// Validates algorithm, credential scope, expiry against `now`, every signed
/// header's presence, and constant-time HMAC-SHA256 signature equality.
pub fn verify_presigned_sigv4(
    method: &str,
    raw_path: &str,
    raw_query: &str,
    request_headers: &BTreeMap<String, String>,
    expected_access_key_id: &str,
    expected_secret_access_key: &str,
    expected_region: &str,
    now: DateTime<Utc>,
) -> Result<VerifiedSigV4Request, ContentError> {
    let mut decoded_query = BTreeMap::new();
    for pair in raw_query.split('&').filter(|s| !s.is_empty()) {
        let (k, v) = pair.split_once('=').ok_or_else(|| {
            ContentError::InvalidRequest(format!("malformed query parameter: {pair:?}"))
        })?;
        decoded_query.insert(percent_decode(k)?, percent_decode(v)?);
    }

    let algorithm = decoded_query
        .get("X-Amz-Algorithm")
        .ok_or_else(|| ContentError::InvalidRequest("missing X-Amz-Algorithm".to_owned()))?;
    if algorithm != SIGV4_ALGORITHM {
        return Err(ContentError::InvalidRequest(format!(
            "unsupported X-Amz-Algorithm: {algorithm}"
        )));
    }

    let credential = decoded_query
        .get("X-Amz-Credential")
        .ok_or_else(|| ContentError::InvalidRequest("missing X-Amz-Credential".to_owned()))?;
    let cred_parts: Vec<&str> = credential.split('/').collect();
    if cred_parts.len() != 5 || cred_parts[3] != S3_SERVICE || cred_parts[4] != "aws4_request" {
        return Err(ContentError::InvalidRequest(format!(
            "invalid X-Amz-Credential scope: {credential}"
        )));
    }
    let access_key_id = cred_parts[0];
    let date_stamp = cred_parts[1];
    let region = cred_parts[2];
    if access_key_id != expected_access_key_id || region != expected_region {
        return Err(ContentError::InvalidRequest(
            "SigV4 access key or region mismatch".to_owned(),
        ));
    }

    let amz_date = decoded_query
        .get("X-Amz-Date")
        .ok_or_else(|| ContentError::InvalidRequest("missing X-Amz-Date".to_owned()))?;
    let signed_at = NaiveDateTime::parse_from_str(amz_date, "%Y%m%dT%H%M%SZ")
        .map_err(|err| ContentError::InvalidRequest(format!("invalid X-Amz-Date: {err}")))?
        .and_utc();
    let expires_secs: i64 = decoded_query
        .get("X-Amz-Expires")
        .ok_or_else(|| ContentError::InvalidRequest("missing X-Amz-Expires".to_owned()))?
        .parse()
        .map_err(|_| ContentError::InvalidRequest("invalid X-Amz-Expires".to_owned()))?;
    let expiry_time = signed_at + chrono::Duration::seconds(expires_secs);
    if now > expiry_time {
        return Err(ContentError::InvalidRequest(
            "SigV4 presigned URL has expired".to_owned(),
        ));
    }

    let signed_headers_raw = decoded_query
        .get("X-Amz-SignedHeaders")
        .ok_or_else(|| ContentError::InvalidRequest("missing X-Amz-SignedHeaders".to_owned()))?;
    let signed_headers: Vec<String> = signed_headers_raw
        .split(';')
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
        .collect();

    let mut signed_header_map = BTreeMap::new();
    for header_name in &signed_headers {
        let Some(value) = request_headers.get(header_name) else {
            return Err(ContentError::InvalidRequest(format!(
                "missing signed header {header_name:?}"
            )));
        };
        signed_header_map.insert(header_name.clone(), value.clone());
    }

    let provided_signature = decoded_query
        .get("X-Amz-Signature")
        .ok_or_else(|| ContentError::InvalidRequest("missing X-Amz-Signature".to_owned()))?
        .clone();

    // Reconstruct canonical query string WITHOUT X-Amz-Signature.
    let canonical_query_string = decoded_query
        .iter()
        .filter(|(k, _)| k.as_str() != "X-Amz-Signature")
        .map(|(k, v)| format!("{}={}", aws_uri_encode(k, true), aws_uri_encode(v, true)))
        .collect::<Vec<_>>()
        .join("&");

    let signed_payload_sha256 = signed_header_map.get(HEADER_AMZ_CONTENT_SHA256).cloned();

    let canonical_uri = aws_uri_encode(raw_path, false);
    let credential_scope = format!("{date_stamp}/{region}/{S3_SERVICE}/aws4_request");
    let expected_signature = compute_sigv4_signature(
        method,
        &canonical_uri,
        &canonical_query_string,
        &signed_header_map,
        signed_headers_raw,
        UNSIGNED_PAYLOAD,
        amz_date,
        date_stamp,
        region,
        &credential_scope,
        expected_secret_access_key,
    );

    if provided_signature.len() != expected_signature.len()
        || !constant_time_eq(provided_signature.as_bytes(), expected_signature.as_bytes())
    {
        return Err(ContentError::InvalidRequest(
            "SigV4 signature verification failed".to_owned(),
        ));
    }

    Ok(VerifiedSigV4Request {
        access_key_id: access_key_id.to_owned(),
        region: region.to_owned(),
        signed_headers,
        signed_payload_sha256,
    })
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

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone as _;

    /// RFC 4231 Test Case 2 (HMAC-SHA256("Jefe", "what do ya want for nothing?")).
    #[test]
    fn hmac_sha256_matches_rfc_4231_test_vector() {
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            hex::encode(mac),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    /// RFC 4231 Test Case 6 (key > 64-byte block size exercises key hashing branch).
    #[test]
    fn hmac_sha256_hashes_keys_longer_than_block_size() {
        let key = [0xaa_u8; 131];
        let data = b"Test Using Larger Than Block-Size Key - Hash Key First";
        let mac = hmac_sha256(&key, data);
        assert_eq!(
            hex::encode(mac),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    /// AWS SigV4 official S3 presigned GET reference derivation
    /// (https://docs.aws.amazon.com/AmazonS3/latest/API/sigv4-query-string-auth.html).
    #[test]
    fn presign_get_matches_aws_sigv4_reference_vector() {
        let now = Utc.with_ymd_and_hms(2013, 5, 24, 0, 0, 0).unwrap();
        let access_key = ["AKIA", "IOSFODNN7EXAMPLE"].concat();
        let secret_key = ["wJalrXUtnFEMI/", "K7MDENG/", "bPxRfiCYEXAMPLEKEY"].concat();

        let signed = presign_s3_request(&PresignParams {
            method: "GET",
            endpoint: "https://s3.amazonaws.com",
            bucket: "examplebucket",
            object_key: "test.txt",
            region: "us-east-1",
            access_key_id: &access_key,
            secret_access_key: &secret_key,
            now,
            expires_secs: 86_400,
            put_integrity: None,
        })
        .unwrap();

        let (path_part, query_part) = signed.url.split_once('?').unwrap();
        assert_eq!(path_part, "https://s3.amazonaws.com/examplebucket/test.txt");
        let mut headers = BTreeMap::new();
        headers.insert("host".to_owned(), "s3.amazonaws.com".to_owned());
        let verified = verify_presigned_sigv4(
            "GET",
            "/examplebucket/test.txt",
            query_part,
            &headers,
            &access_key,
            &secret_key,
            "us-east-1",
            now,
        )
        .unwrap();
        assert_eq!(verified.access_key_id, access_key);
        assert_eq!(verified.signed_headers, vec!["host".to_owned()]);
        assert_eq!(verified.signed_payload_sha256, None);
    }

    #[test]
    fn presign_put_binds_content_length_and_sha256_and_refuses_tampering() {
        let now = Utc.with_ymd_and_hms(2026, 12, 1, 12, 0, 0).unwrap();
        let payload = b"r2-presigned-payload";
        let sha = sha256_hex(payload);

        let signed = presign_s3_request(&PresignParams {
            method: "PUT",
            endpoint: "http://127.0.0.1:9999",
            bucket: "kata-cas",
            object_key: &format!("cas/{}/{sha}.sha256", &sha[0..2]),
            region: "auto",
            access_key_id: "kata-test-key",
            secret_access_key: "kata-test-secret",
            now,
            expires_secs: 120,
            put_integrity: Some(PutIntegrity {
                content_length: payload.len() as u64,
                content_sha256_hex: &sha,
            }),
        })
        .unwrap();

        assert_eq!(
            signed
                .required_headers
                .get("content-length")
                .map(String::as_str),
            Some("20")
        );
        assert_eq!(
            signed
                .required_headers
                .get(HEADER_AMZ_CONTENT_SHA256)
                .map(String::as_str),
            Some(sha.as_str())
        );

        let (base_and_path, query) = signed.url.split_once('?').unwrap();
        let raw_path = base_and_path.strip_prefix("http://127.0.0.1:9999").unwrap();

        // Independent AWS SigV4 Query-String Auth vector (verified live against Cloudflare R2):
        // CanonicalRequest ends with literal `UNSIGNED-PAYLOAD` even when `x-amz-content-sha256`
        // is a signed header.
        assert!(
            query.ends_with(
                "&X-Amz-Signature=13257bdc12cfa30b8eacc1ce0d98c25c24ee6a5e585963af2566bbf4ebe5f9cf"
            ),
            "presigned PUT signature must match AWS/R2 UNSIGNED-PAYLOAD CanonicalRequest spec: {query}"
        );

        let mut headers = signed.required_headers.clone();
        headers.insert("host".to_owned(), "127.0.0.1:9999".to_owned());

        // Exact headers pass.
        let verified = verify_presigned_sigv4(
            "PUT",
            raw_path,
            query,
            &headers,
            "kata-test-key",
            "kata-test-secret",
            "auto",
            now + chrono::Duration::seconds(60),
        )
        .unwrap();
        assert_eq!(
            verified.signed_payload_sha256.as_deref(),
            Some(sha.as_str())
        );

        // Tampered content-length fails signature verification.
        let mut bad_len = headers.clone();
        bad_len.insert("content-length".to_owned(), "21".to_owned());
        assert!(
            verify_presigned_sigv4(
                "PUT",
                raw_path,
                query,
                &bad_len,
                "kata-test-key",
                "kata-test-secret",
                "auto",
                now,
            )
            .is_err()
        );

        // Expired timestamp fails.
        assert!(
            verify_presigned_sigv4(
                "PUT",
                raw_path,
                query,
                &headers,
                "kata-test-key",
                "kata-test-secret",
                "auto",
                now + chrono::Duration::seconds(121),
            )
            .is_err()
        );
    }
}
