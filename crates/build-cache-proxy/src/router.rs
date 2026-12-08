//! Scoped HTTP/1.1 protocol router enforcing CAS integrity, WebDAV/`sccache`
//! compatibility, strict key sanitization, per-stage `ReadOnly`/`ReadWrite`
//! permits, streaming `max_object_bytes`, and atomic cumulative `max_write_bytes`.

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use futures::StreamExt as _;
use kata_content_plane::build_cache::{
    BuildCacheKey, BuildCacheNamespace, BuildCacheStore, BuildCacheStoreError,
};
use kata_types::execution_contract::BuildCachePolicy;
use sha2::{Digest as _, Sha256};

use crate::metrics::{BuildCacheMetrics, WriteBudget, WriteReservation};

/// Maximum pre-allocation hint for a streaming PUT buffer so a forged huge
/// `Content-Length` header cannot force an eager allocation.
const MAX_INITIAL_BUFFER_CAPACITY: usize = 64 * 1024;

/// Shared immutable + atomic state for one attempt's scoped proxy.
#[derive(Clone)]
pub(crate) struct ProxyState {
    pub(crate) store: Arc<dyn BuildCacheStore>,
    pub(crate) policy: BuildCachePolicy,
    pub(crate) metrics: Arc<BuildCacheMetrics>,
    pub(crate) write_budget: Arc<WriteBudget>,
}

/// Build an Axum [`Router`] handling every scoped build-cache request through a
/// single raw-URI entry point so path normalization can never mask traversal
/// segments (`..`, `%2e%2e`, `//`, NUL).
pub(crate) fn build_router(state: ProxyState) -> Router {
    Router::new().fallback(handle_request).with_state(state)
}

async fn handle_request(State(state): State<ProxyState>, req: Request<Body>) -> Response {
    let method = req.method().clone();
    let uri = req.uri().clone();
    tracing::debug!(method = %method, uri = %uri, scope = state.policy.scope(), "build-cache proxy request");

    // Refuse HTTP CONNECT tunneling and absolute-form proxy URLs outright:
    // this server is a scoped build cache, NEVER an egress proxy.
    if method == Method::CONNECT {
        state.metrics.record_bad_request();
        return (
            StatusCode::METHOD_NOT_ALLOWED,
            "CONNECT tunneling is forbidden on the build-cache proxy",
        )
            .into_response();
    }
    if uri.scheme().is_some() || uri.authority().is_some() {
        state.metrics.record_bad_request();
        return (
            StatusCode::BAD_REQUEST,
            "absolute-form proxy requests are forbidden on the build-cache proxy",
        )
            .into_response();
    }

    let raw_path = uri.path();
    // Reject obvious control bytes or NULs in the raw URI path immediately.
    if raw_path
        .bytes()
        .any(|b| b < 0x20 || b == 0x7f || b == b'\\')
    {
        state.metrics.record_bad_request();
        return (StatusCode::BAD_REQUEST, "forbidden character in cache path").into_response();
    }

    // Handle WebDAV collection root (`/webdav` or `/webdav/`).
    if raw_path == "/webdav" || raw_path == "/webdav/" {
        return handle_webdav_root(&state, &method, raw_path);
    }

    // Dispatch by exact prefix without any path normalization.
    let (namespace, raw_rest) = if let Some(rest) = raw_path.strip_prefix("/cas/") {
        (BuildCacheNamespace::Cas, rest)
    } else if let Some(rest) = raw_path.strip_prefix("/ac/") {
        (BuildCacheNamespace::Ac, rest)
    } else if let Some(rest) = raw_path.strip_prefix("/webdav/") {
        (BuildCacheNamespace::Webdav, rest)
    } else if let Some(rest) = raw_path.strip_prefix("/kv/") {
        (BuildCacheNamespace::Kv, rest)
    } else {
        if raw_path.contains("..") {
            state.metrics.record_bad_request();
            return (StatusCode::BAD_REQUEST, "path traversal refused").into_response();
        }
        return (StatusCode::NOT_FOUND, "unknown build-cache namespace").into_response();
    };

    // WebDAV MKCOL creates logical directories (no-op on our key-addressed store).
    if method.as_str() == "MKCOL" {
        if namespace != BuildCacheNamespace::Webdav {
            state.metrics.record_bad_request();
            return (
                StatusCode::METHOD_NOT_ALLOWED,
                "MKCOL is only supported under /webdav/",
            )
                .into_response();
        }
        return handle_webdav_mkcol(&state, raw_rest);
    }

    if method.as_str() == "PROPFIND" {
        if namespace != BuildCacheNamespace::Webdav {
            state.metrics.record_bad_request();
            return (
                StatusCode::METHOD_NOT_ALLOWED,
                "PROPFIND is only supported under /webdav/",
            )
                .into_response();
        }
        return handle_webdav_propfind(&state, raw_path, raw_rest).await;
    }

    if method == Method::OPTIONS && namespace == BuildCacheNamespace::Webdav {
        return webdav_options_response();
    }

    if !matches!(method, Method::GET | Method::HEAD | Method::PUT) {
        state.metrics.record_bad_request();
        return (
            StatusCode::METHOD_NOT_ALLOWED,
            "supported methods: GET, HEAD, PUT (plus MKCOL under /webdav/)",
        )
            .into_response();
    }

    // Check write permit before spending work on invalid bodies, while still
    // validating the key first so malformed traversal paths always get 400.
    let decoded_key = match decode_and_sanitize_key(raw_rest) {
        Ok(key) => key,
        Err(reason) => {
            state.metrics.record_bad_request();
            return (StatusCode::BAD_REQUEST, reason).into_response();
        }
    };
    let key = match BuildCacheKey::new(state.policy.scope(), namespace, decoded_key) {
        Ok(key) => key,
        Err(err) => {
            state.metrics.record_bad_request();
            return (StatusCode::BAD_REQUEST, err.to_string()).into_response();
        }
    };

    match method {
        Method::GET => handle_get(&state, &key).await,
        Method::HEAD => handle_head(&state, &key).await,
        Method::PUT => handle_put(&state, &key, req).await,
        _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
    }
}

fn handle_webdav_root(state: &ProxyState, method: &Method, raw_path: &str) -> Response {
    match method.as_str() {
        "MKCOL" => {
            if !state.policy.mode().allows_writes() {
                state.metrics.record_refused_write();
                return (
                    StatusCode::FORBIDDEN,
                    "build cache is read-only for this stage",
                )
                    .into_response();
            }
            StatusCode::CREATED.into_response()
        }
        "PROPFIND" => webdav_collection_multistatus(raw_path),
        "OPTIONS" => webdav_options_response(),
        "GET" | "HEAD" => StatusCode::OK.into_response(),
        _ => {
            state.metrics.record_bad_request();
            StatusCode::METHOD_NOT_ALLOWED.into_response()
        }
    }
}

async fn handle_webdav_propfind(state: &ProxyState, raw_path: &str, raw_rest: &str) -> Response {
    if let Some(dir_part) = raw_rest.strip_suffix('/') {
        if !dir_part.is_empty() {
            let decoded = match decode_and_sanitize_key(dir_part) {
                Ok(key) => key,
                Err(reason) => {
                    state.metrics.record_bad_request();
                    return (StatusCode::BAD_REQUEST, reason).into_response();
                }
            };
            if let Err(err) =
                BuildCacheKey::new(state.policy.scope(), BuildCacheNamespace::Webdav, decoded)
            {
                state.metrics.record_bad_request();
                return (StatusCode::BAD_REQUEST, err.to_string()).into_response();
            }
        }
        return webdav_collection_multistatus(raw_path);
    }

    let decoded = match decode_and_sanitize_key(raw_rest) {
        Ok(key) => key,
        Err(reason) => {
            state.metrics.record_bad_request();
            return (StatusCode::BAD_REQUEST, reason).into_response();
        }
    };
    let key = match BuildCacheKey::new(state.policy.scope(), BuildCacheNamespace::Webdav, decoded) {
        Ok(key) => key,
        Err(err) => {
            state.metrics.record_bad_request();
            return (StatusCode::BAD_REQUEST, err.to_string()).into_response();
        }
    };
    match state.store.head(&key).await {
        Ok(Some(meta)) => webdav_file_multistatus(raw_path, meta.size_bytes),
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(_) => (StatusCode::BAD_GATEWAY, "build-cache backend error").into_response(),
    }
}

fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

fn webdav_collection_multistatus(href: &str) -> Response {
    let escaped = xml_escape(href);
    let body = format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
         <D:multistatus xmlns:D=\"DAV:\">\
           <D:response>\
             <D:href>{escaped}</D:href>\
             <D:propstat>\
               <D:prop>\
                 <D:resourcetype><D:collection/></D:resourcetype>\
                 <D:getlastmodified>Thu, 01 Jan 1970 00:00:00 GMT</D:getlastmodified>\
               </D:prop>\
               <D:status>HTTP/1.1 200 OK</D:status>\
             </D:propstat>\
           </D:response>\
         </D:multistatus>"
    );
    (
        StatusCode::MULTI_STATUS,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/xml; charset=utf-8"),
        )],
        body,
    )
        .into_response()
}

fn webdav_file_multistatus(href: &str, size_bytes: u64) -> Response {
    let escaped = xml_escape(href);
    let body = format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
         <D:multistatus xmlns:D=\"DAV:\">\
           <D:response>\
             <D:href>{escaped}</D:href>\
             <D:propstat>\
               <D:prop>\
                 <D:resourcetype/>\
                 <D:getcontentlength>{size_bytes}</D:getcontentlength>\
                 <D:getlastmodified>Thu, 01 Jan 1970 00:00:00 GMT</D:getlastmodified>\
               </D:prop>\
               <D:status>HTTP/1.1 200 OK</D:status>\
             </D:propstat>\
           </D:response>\
         </D:multistatus>"
    );
    (
        StatusCode::MULTI_STATUS,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/xml; charset=utf-8"),
        )],
        body,
    )
        .into_response()
}

fn handle_webdav_mkcol(state: &ProxyState, raw_rest: &str) -> Response {
    let trimmed = raw_rest.strip_suffix('/').unwrap_or(raw_rest);
    if !trimmed.is_empty() {
        let decoded = match decode_and_sanitize_key(trimmed) {
            Ok(key) => key,
            Err(reason) => {
                state.metrics.record_bad_request();
                return (StatusCode::BAD_REQUEST, reason).into_response();
            }
        };
        if let Err(err) =
            BuildCacheKey::new(state.policy.scope(), BuildCacheNamespace::Webdav, decoded)
        {
            state.metrics.record_bad_request();
            return (StatusCode::BAD_REQUEST, err.to_string()).into_response();
        }
    }

    if !state.policy.mode().allows_writes() {
        state.metrics.record_refused_write();
        return (
            StatusCode::FORBIDDEN,
            "build cache is read-only for this stage",
        )
            .into_response();
    }
    StatusCode::CREATED.into_response()
}

fn webdav_options_response() -> Response {
    (
        StatusCode::OK,
        [
            (
                header::ALLOW,
                HeaderValue::from_static("GET, HEAD, PUT, MKCOL, PROPFIND, OPTIONS"),
            ),
            (
                header::HeaderName::from_static("dav"),
                HeaderValue::from_static("1"),
            ),
        ],
    )
        .into_response()
}

async fn handle_head(state: &ProxyState, key: &BuildCacheKey) -> Response {
    match state.store.head(key).await {
        Ok(Some(meta)) => (
            StatusCode::OK,
            [
                (
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/octet-stream"),
                ),
                (
                    header::CONTENT_LENGTH,
                    HeaderValue::from_str(&meta.size_bytes.to_string())
                        .unwrap_or_else(|_| HeaderValue::from_static("0")),
                ),
            ],
        )
            .into_response(),
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(BuildCacheStoreError::InvalidKey(msg)) => {
            state.metrics.record_bad_request();
            (StatusCode::BAD_REQUEST, msg).into_response()
        }
        Err(err) => {
            tracing::warn!(
                scope = state.policy.scope(),
                namespace = key.namespace().as_str(),
                error = %err,
                "build-cache proxy HEAD backend failure"
            );
            (StatusCode::BAD_GATEWAY, "build-cache backend error").into_response()
        }
    }
}

async fn handle_get(state: &ProxyState, key: &BuildCacheKey) -> Response {
    let bytes = match state.store.get(key, state.policy.max_object_bytes()).await {
        Ok(Some(bytes)) => bytes,
        Ok(None) => {
            state.metrics.record_miss();
            return StatusCode::NOT_FOUND.into_response();
        }
        Err(BuildCacheStoreError::InvalidKey(msg)) => {
            state.metrics.record_bad_request();
            return (StatusCode::BAD_REQUEST, msg).into_response();
        }
        Err(err) => {
            tracing::warn!(
                scope = state.policy.scope(),
                namespace = key.namespace().as_str(),
                error = %err,
                "build-cache proxy GET backend failure"
            );
            return (StatusCode::BAD_GATEWAY, "build-cache backend error").into_response();
        }
    };

    // Content-addressed CAS blobs MUST verify SHA-256 on read so backend bitrot
    // or tampering can never poison a hermetic build capsule.
    if key.namespace() == BuildCacheNamespace::Cas {
        let actual_sha = hex::encode(Sha256::digest(&bytes));
        if actual_sha != key.key() {
            state.metrics.record_corrupt_read();
            tracing::error!(
                scope = state.policy.scope(),
                expected = key.key(),
                actual = %actual_sha,
                "build-cache proxy refused corrupt CAS blob from backend"
            );
            return (
                StatusCode::BAD_GATEWAY,
                "corrupt CAS blob: backend SHA-256 digest mismatch",
            )
                .into_response();
        }
    }

    let len = bytes.len() as u64;
    state.metrics.record_hit(len);
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/octet-stream"),
            ),
            (
                header::CONTENT_LENGTH,
                HeaderValue::from_str(&len.to_string())
                    .unwrap_or_else(|_| HeaderValue::from_static("0")),
            ),
        ],
        bytes,
    )
        .into_response()
}

async fn handle_put(state: &ProxyState, key: &BuildCacheKey, req: Request<Body>) -> Response {
    if !state.policy.mode().allows_writes() {
        state.metrics.record_refused_write();
        return (
            StatusCode::FORBIDDEN,
            "build cache is read-only for this stage",
        )
            .into_response();
    }

    let max_obj = state.policy.max_object_bytes();
    let declared_len = match parse_content_length(req.headers()) {
        Ok(len) => len,
        Err(msg) => {
            state.metrics.record_bad_request();
            return (StatusCode::BAD_REQUEST, msg).into_response();
        }
    };

    // Fast-path rejection BEFORE reading any body bytes when Content-Length
    // already exceeds either the single-object ceiling or remaining attempt quota.
    if let Some(len) = declared_len {
        if len > max_obj {
            state.metrics.record_refused_write();
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                format!("object size {len} exceeds max_object_bytes {max_obj}"),
            )
                .into_response();
        }
        if len > state.write_budget.remaining() {
            state.metrics.record_refused_write();
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                "attempt cumulative max_write_bytes budget exceeded",
            )
                .into_response();
        }
    }

    let initial_cap = declared_len
        .and_then(|n| usize::try_from(n).ok())
        .map_or(0, |n| n.min(MAX_INITIAL_BUFFER_CAPACITY));
    let mut buf = Vec::with_capacity(initial_cap);
    let mut hasher = (key.namespace() == BuildCacheNamespace::Cas).then(Sha256::new);
    let mut reservation = WriteReservation::new(&state.write_budget);
    let mut stream = req.into_body().into_data_stream();

    while let Some(next_chunk) = stream.next().await {
        let chunk = match next_chunk {
            Ok(chunk) => chunk,
            Err(err) => {
                state.metrics.record_bad_request();
                return (
                    StatusCode::BAD_REQUEST,
                    format!("failed to read PUT body stream: {err}"),
                )
                    .into_response();
            }
        };
        let chunk_len = chunk.len() as u64;
        let next_total = match (buf.len() as u64).checked_add(chunk_len) {
            Some(total) if total <= max_obj => total,
            _ => {
                state.metrics.record_refused_write();
                return (
                    StatusCode::PAYLOAD_TOO_LARGE,
                    format!("streaming body exceeds max_object_bytes {max_obj}"),
                )
                    .into_response();
            }
        };
        if let Some(expected) = declared_len
            && next_total > expected
        {
            state.metrics.record_bad_request();
            return (
                StatusCode::BAD_REQUEST,
                "body length exceeded declared Content-Length",
            )
                .into_response();
        }
        if !reservation.try_extend(chunk_len) {
            state.metrics.record_refused_write();
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                "attempt cumulative max_write_bytes budget exceeded",
            )
                .into_response();
        }
        if let Some(h) = hasher.as_mut() {
            h.update(&chunk);
        }
        buf.extend_from_slice(&chunk);
    }

    let actual_len = buf.len() as u64;
    if let Some(expected) = declared_len
        && actual_len != expected
    {
        state.metrics.record_bad_request();
        return (
            StatusCode::BAD_REQUEST,
            format!("body length {actual_len} disagreed with Content-Length {expected}"),
        )
            .into_response();
    }

    // Content-addressed CAS PUTs MUST match the URL digest before touching storage.
    if let Some(h) = hasher {
        let actual_sha = hex::encode(h.finalize());
        if actual_sha != key.key() {
            state.metrics.record_bad_request();
            return (
                StatusCode::BAD_REQUEST,
                format!(
                    "CAS SHA-256 mismatch: URL digest `{}` != body digest `{actual_sha}`",
                    key.key()
                ),
            )
                .into_response();
        }
    }

    match state.store.put(key, buf).await {
        Ok(()) => {
            reservation.commit();
            state.metrics.record_put(actual_len);
            match key.namespace() {
                BuildCacheNamespace::Webdav => StatusCode::CREATED.into_response(),
                BuildCacheNamespace::Cas | BuildCacheNamespace::Ac | BuildCacheNamespace::Kv => {
                    StatusCode::OK.into_response()
                }
            }
        }
        Err(BuildCacheStoreError::ObjectTooLarge {
            size_bytes,
            max_bytes,
        }) => {
            state.metrics.record_refused_write();
            (
                StatusCode::PAYLOAD_TOO_LARGE,
                format!("object size {size_bytes} exceeds store ceiling {max_bytes}"),
            )
                .into_response()
        }
        Err(BuildCacheStoreError::InvalidKey(msg)) => {
            state.metrics.record_bad_request();
            (StatusCode::BAD_REQUEST, msg).into_response()
        }
        Err(err) => {
            tracing::warn!(
                scope = state.policy.scope(),
                namespace = key.namespace().as_str(),
                error = %err,
                "build-cache proxy PUT backend failure"
            );
            (StatusCode::BAD_GATEWAY, "build-cache backend error").into_response()
        }
    }
}

fn parse_content_length(headers: &axum::http::HeaderMap) -> Result<Option<u64>, String> {
    let mut values = headers.get_all(header::CONTENT_LENGTH).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err("duplicate Content-Length header refused".to_owned());
    }
    let raw = first
        .to_str()
        .map_err(|_| "non-ASCII Content-Length header".to_owned())?
        .trim();
    let parsed = raw
        .parse::<u64>()
        .map_err(|_| format!("invalid Content-Length `{raw}`"))?;
    Ok(Some(parsed))
}

/// Strictly percent-decode a raw URI key suffix while refusing encoded path
/// separators (`%2f`, `%5c`), encoded dots (`%2e`), NULs (`%00`), and control
/// bytes before the key ever reaches [`BuildCacheKey::new`].
fn decode_and_sanitize_key(raw: &str) -> Result<String, String> {
    if raw.contains("..") {
        return Err("path traversal `..` refused".to_owned());
    }
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err("truncated percent escape in cache key".to_owned());
            }
            let hi = hex_nibble(bytes[i + 1])?;
            let lo = hex_nibble(bytes[i + 2])?;
            let decoded = (hi << 4) | lo;
            if decoded < 0x20
                || decoded == 0x7f
                || matches!(decoded, b'/' | b'\\' | b'.' | b'?' | b'#')
            {
                return Err(format!(
                    "forbidden percent-encoded byte 0x{decoded:02x} in cache key"
                ));
            }
            out.push(decoded);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "cache key is not valid UTF-8".to_owned())
}

fn hex_nibble(byte: u8) -> Result<u8, String> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(format!("invalid hex digit 0x{byte:02x} in percent escape")),
    }
}
