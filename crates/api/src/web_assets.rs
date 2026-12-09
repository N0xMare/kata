//! Embedded Cockpit web UI assets served directly by native `kata-control`.
//!
//! The deterministic bundle under `crates/api/web-dist/` is compiled into the
//! binary via `include_bytes!` so native `kata-control` and hermetic Nix builds
//! ship the Cockpit UI with zero network or npm dependency.

#![forbid(unsafe_code)]

use std::sync::OnceLock;

use axum::Router;
use axum::body::Body;
use axum::http::StatusCode;
use axum::http::header::{
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, ETAG, HeaderMap, HeaderValue,
    IF_NONE_MATCH, REFERRER_POLICY, X_CONTENT_TYPE_OPTIONS,
};
use axum::response::Response;
use axum::routing::get;
use sha2::{Digest, Sha256};

/// Strict Content-Security-Policy applied to the embedded Cockpit HTML entry point.
pub const COCKPIT_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; \
     img-src 'self' data:; connect-src 'self' http: https: ws: wss:; \
     base-uri 'none'; frame-ancestors 'none'";

const INDEX_HTML: &[u8] = include_bytes!("../web-dist/index.html");
const APP_JS: &[u8] = include_bytes!("../web-dist/assets/app.js");
const APP_CSS: &[u8] = include_bytes!("../web-dist/assets/app.css");

const CACHE_NO_CACHE: &str = "no-cache";
const CACHE_IMMUTABLE: &str = "public, max-age=31536000, immutable";

struct EmbeddedAsset {
    bytes: &'static [u8],
    content_type: &'static str,
    cache_control: &'static str,
    is_html: bool,
    etag: OnceLock<HeaderValue>,
}

impl EmbeddedAsset {
    const fn new(
        bytes: &'static [u8],
        content_type: &'static str,
        cache_control: &'static str,
        is_html: bool,
    ) -> Self {
        Self {
            bytes,
            content_type,
            cache_control,
            is_html,
            etag: OnceLock::new(),
        }
    }

    fn etag(&self) -> &HeaderValue {
        self.etag.get_or_init(|| {
            let digest = Sha256::digest(self.bytes);
            let formatted = format!("\"{}\"", hex::encode(digest));
            HeaderValue::from_str(&formatted).expect("quoted lowercase hex SHA-256 is valid header")
        })
    }
}

static INDEX_ASSET: EmbeddedAsset =
    EmbeddedAsset::new(INDEX_HTML, "text/html; charset=utf-8", CACHE_NO_CACHE, true);
static APP_JS_ASSET: EmbeddedAsset = EmbeddedAsset::new(
    APP_JS,
    "application/javascript; charset=utf-8",
    CACHE_IMMUTABLE,
    false,
);
static APP_CSS_ASSET: EmbeddedAsset =
    EmbeddedAsset::new(APP_CSS, "text/css; charset=utf-8", CACHE_IMMUTABLE, false);

fn matches_if_none_match(headers: &HeaderMap, etag: &HeaderValue) -> bool {
    let Ok(expected) = etag.to_str() else {
        return false;
    };
    headers.get_all(IF_NONE_MATCH).iter().any(|val| {
        let Ok(raw) = val.to_str() else {
            return false;
        };
        raw.split(',').any(|candidate| {
            let trimmed = candidate.trim();
            if trimmed == "*" {
                return true;
            }
            let normalized = trimmed.strip_prefix("W/").unwrap_or(trimmed);
            normalized == expected
        })
    })
}

fn serve_asset(asset: &'static EmbeddedAsset, req_headers: &HeaderMap) -> Response {
    let etag = asset.etag();
    let not_modified = matches_if_none_match(req_headers, etag);

    let mut builder = Response::builder()
        .status(if not_modified {
            StatusCode::NOT_MODIFIED
        } else {
            StatusCode::OK
        })
        .header(ETAG, etag.clone())
        .header(CACHE_CONTROL, HeaderValue::from_static(asset.cache_control))
        .header(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));

    if asset.is_html {
        builder = builder
            .header(
                CONTENT_SECURITY_POLICY,
                HeaderValue::from_static(COCKPIT_CSP),
            )
            .header(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    }

    if !not_modified {
        builder = builder.header(CONTENT_TYPE, HeaderValue::from_static(asset.content_type));
    }

    let body = if not_modified {
        Body::empty()
    } else {
        Body::from(asset.bytes)
    };

    builder
        .body(body)
        .expect("static response builder is valid")
}

async fn index_handler(headers: HeaderMap) -> Response {
    serve_asset(&INDEX_ASSET, &headers)
}

async fn app_js_handler(headers: HeaderMap) -> Response {
    serve_asset(&APP_JS_ASSET, &headers)
}

async fn app_css_handler(headers: HeaderMap) -> Response {
    serve_asset(&APP_CSS_ASSET, &headers)
}

/// Public router serving the embedded Cockpit UI bundle.
pub fn router<S>() -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    Router::new()
        .route("/", get(index_handler))
        .route("/index.html", get(index_handler))
        .route("/assets/app.js", get(app_js_handler))
        .route("/assets/app.css", get(app_css_handler))
}
