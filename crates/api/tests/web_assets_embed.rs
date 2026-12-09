//! Integration tests for the embedded Cockpit UI served directly by native
//! `kata-control` (`crates/api/src/web_assets.rs`).
//!
//! Verifies byte-for-byte parity against the committed `crates/api/web-dist/`
//! files on disk, exact MIME types, security headers (`Content-Security-Policy`,
//! `X-Content-Type-Options`, `Referrer-Policy`), caching headers, strong SHA-256
//! `ETag` / `If-None-Match` -> `304 Not Modified` handling, and strict auth
//! isolation on `/api/v1/*`.

use std::path::PathBuf;
use std::sync::Arc;

use axum::body::Body;
use axum::http::header::{
    ACCESS_CONTROL_ALLOW_ORIGIN, AUTHORIZATION, CACHE_CONTROL, CONTENT_SECURITY_POLICY,
    CONTENT_TYPE, ETAG, IF_NONE_MATCH, REFERRER_POLICY, X_CONTENT_TYPE_OPTIONS,
};
use axum::http::{Method, Request, StatusCode};
use kata_api::server::ApiServer;
use kata_api::state::AppState;
use kata_api::web_assets::COCKPIT_CSP;
use kata_core::{SubsystemHealth, SubsystemId, SystemHealth};
use kata_crypto::{SigningKey, encode_api_token, mint_api_token};
use kata_types::config::{ApiAuthConfig, ApiConfig};
use kata_types::identity::ApiScope;
use sha2::{Digest, Sha256};
use tower::ServiceExt;

fn web_dist_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("web-dist")
}

fn expected_etag(bytes: &[u8]) -> String {
    format!("\"{}\"", hex::encode(Sha256::digest(bytes)))
}

fn signed_server() -> (axum::Router, SigningKey, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("tempdir");
    let signing_key = SigningKey::from_seed([0x43u8; 32]);
    let verifying_key_path = dir.path().join("api.pub");
    std::fs::write(
        &verifying_key_path,
        hex::encode(signing_key.verifying_key().to_bytes()),
    )
    .expect("write verifying key");

    let cfg = ApiConfig {
        bind: "127.0.0.1:0".into(),
        auth: ApiAuthConfig::SignedToken {
            verifying_key_env: None,
            verifying_key_file: Some(verifying_key_path),
        },
    };
    let health = Arc::new(SystemHealth::new());
    health.report(SubsystemId::Api, SubsystemHealth::Healthy);
    let state = AppState::new(health).with_runtime_status("web-assets-test");
    let router = ApiServer::build(&cfg, state)
        .expect("build signed ApiServer")
        .into_router();
    (router, signing_key, dir)
}

#[kata_test_utils::kata_timeout]
#[tokio::test]
async fn embedded_cockpit_html_and_assets_serve_exact_bytes_headers_and_304() {
    let (router, _key, _dir) = signed_server();

    let expected_html = std::fs::read(web_dist_dir().join("index.html")).expect("read index.html");
    let expected_js = std::fs::read(web_dist_dir().join("assets/app.js")).expect("read app.js");
    let expected_css = std::fs::read(web_dist_dir().join("assets/app.css")).expect("read app.css");

    let html_str = std::str::from_utf8(&expected_html).expect("index.html is utf-8");
    assert!(
        html_str.contains("/assets/app.js"),
        "built index.html must reference /assets/app.js"
    );
    assert!(
        html_str.contains("/assets/app.css"),
        "built index.html must reference /assets/app.css"
    );
    assert!(
        !html_str.contains("/src/main.ts") && !html_str.contains("/src/styles.css"),
        "built index.html must not reference unbundled /src/* paths"
    );

    let expected_csp = "default-src 'self'; script-src 'self'; style-src 'self'; \
         img-src 'self' data:; connect-src 'self' http: https: ws: wss:; \
         base-uri 'none'; frame-ancestors 'none'";
    assert_eq!(COCKPIT_CSP, expected_csp);

    // 1. HTML entrypoints (`/` and `/index.html`).
    let html_etag = expected_etag(&expected_html);
    for uri in ["/", "/index.html"] {
        let resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(uri)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "GET {uri}");
        assert_eq!(
            resp.headers()
                .get(CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("text/html; charset=utf-8"),
            "GET {uri} Content-Type"
        );
        assert_eq!(
            resp.headers()
                .get(CONTENT_SECURITY_POLICY)
                .and_then(|v| v.to_str().ok()),
            Some(expected_csp),
            "GET {uri} CSP"
        );
        assert_eq!(
            resp.headers()
                .get(X_CONTENT_TYPE_OPTIONS)
                .and_then(|v| v.to_str().ok()),
            Some("nosniff"),
            "GET {uri} X-Content-Type-Options"
        );
        assert_eq!(
            resp.headers()
                .get(REFERRER_POLICY)
                .and_then(|v| v.to_str().ok()),
            Some("no-referrer"),
            "GET {uri} Referrer-Policy"
        );
        assert_eq!(
            resp.headers()
                .get(CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-cache"),
            "GET {uri} Cache-Control"
        );
        assert_eq!(
            resp.headers().get(ETAG).and_then(|v| v.to_str().ok()),
            Some(html_etag.as_str()),
            "GET {uri} strong ETag"
        );
        assert!(
            resp.headers().get(ACCESS_CONTROL_ALLOW_ORIGIN).is_none(),
            "GET {uri} must not emit CORS headers by default"
        );

        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(
            body.as_ref(),
            expected_html.as_slice(),
            "GET {uri} body matches disk"
        );

        // Matching If-None-Match -> 304 Not Modified with empty body.
        for inm in [
            html_etag.clone(),
            format!("W/{html_etag}"),
            format!("\"stale-tag\", {html_etag}"),
        ] {
            let not_mod = router
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::GET)
                        .uri(uri)
                        .header(IF_NONE_MATCH, &inm)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                not_mod.status(),
                StatusCode::NOT_MODIFIED,
                "GET {uri} with If-None-Match={inm} must return 304"
            );
            assert_eq!(
                not_mod.headers().get(ETAG).and_then(|v| v.to_str().ok()),
                Some(html_etag.as_str())
            );
            let empty = axum::body::to_bytes(not_mod.into_body(), usize::MAX)
                .await
                .unwrap();
            assert!(empty.is_empty(), "304 response body must be empty");
        }

        // Non-matching If-None-Match -> 200 OK with full body.
        let mismatch = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(uri)
                    .header(IF_NONE_MATCH, "\"00000000\"")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(mismatch.status(), StatusCode::OK);
    }

    // 2. Immutable bundled JS & CSS assets.
    let asset_cases: [(&str, &str, &[u8]); 2] = [
        (
            "/assets/app.js",
            "application/javascript; charset=utf-8",
            &expected_js,
        ),
        ("/assets/app.css", "text/css; charset=utf-8", &expected_css),
    ];

    for (uri, mime, expected_bytes) in asset_cases {
        let etag = expected_etag(expected_bytes);
        let resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(uri)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "GET {uri}");
        assert_eq!(
            resp.headers()
                .get(CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some(mime),
            "GET {uri} Content-Type"
        );
        assert_eq!(
            resp.headers()
                .get(CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("public, max-age=31536000, immutable"),
            "GET {uri} Cache-Control"
        );
        assert_eq!(
            resp.headers()
                .get(X_CONTENT_TYPE_OPTIONS)
                .and_then(|v| v.to_str().ok()),
            Some("nosniff"),
            "GET {uri} X-Content-Type-Options"
        );
        assert_eq!(
            resp.headers().get(ETAG).and_then(|v| v.to_str().ok()),
            Some(etag.as_str()),
            "GET {uri} strong ETag"
        );

        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(body.as_ref(), expected_bytes, "GET {uri} body matches disk");

        let not_mod = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(uri)
                    .header(IF_NONE_MATCH, &etag)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            not_mod.status(),
            StatusCode::NOT_MODIFIED,
            "GET {uri} matching ETag must return 304"
        );
        let empty = axum::body::to_bytes(not_mod.into_body(), usize::MAX)
            .await
            .unwrap();
        assert!(empty.is_empty(), "GET {uri} 304 body must be empty");
    }
}

#[kata_test_utils::kata_timeout]
#[tokio::test]
async fn embedded_cockpit_preserves_signed_token_auth_on_api_routes_and_404_on_unknown_paths() {
    let (router, signing_key, _dir) = signed_server();

    // Unauthenticated API access must remain strictly 401 Unauthorized.
    let unauth_api = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/executions")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        unauth_api.status(),
        StatusCode::UNAUTHORIZED,
        "GET /api/v1/executions without a bearer token must remain 401 Unauthorized"
    );

    // Valid Viewer bearer token still reaches /api/v1/executions cleanly.
    let token = encode_api_token(
        &mint_api_token(
            &signing_key,
            ApiScope::Viewer,
            "cockpit-viewer",
            chrono::Utc::now() - chrono::Duration::minutes(5),
            None,
        )
        .expect("mint viewer token"),
    );
    let auth_api = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/executions")
                .header(AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        auth_api.status(),
        StatusCode::OK,
        "authenticated GET /api/v1/executions must succeed"
    );

    // Unknown static or root paths stay fail-closed (401 unauthenticated, 404 authenticated Admin;
    // zero wildcard SPA fallback).
    let admin_token = encode_api_token(
        &mint_api_token(
            &signing_key,
            ApiScope::Admin,
            "cockpit-admin",
            chrono::Utc::now() - chrono::Duration::minutes(5),
            None,
        )
        .expect("mint admin token"),
    );
    for unknown in ["/assets/missing.js", "/assets/app.js.map", "/never-exists"] {
        let unauth_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(unknown)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            unauth_resp.status(),
            StatusCode::UNAUTHORIZED,
            "unauthenticated GET {unknown} must fail closed with 401"
        );

        let admin_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(unknown)
                    .header(AUTHORIZATION, format!("Bearer {admin_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            admin_resp.status(),
            StatusCode::NOT_FOUND,
            "authenticated GET {unknown} must return 404 (no wildcard hijack)"
        );
    }
}
