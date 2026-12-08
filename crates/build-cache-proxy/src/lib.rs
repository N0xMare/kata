//! Scoped Hermetic Capsule Build-Cache Proxy over kata's Content Plane
//! (ADR 0005 Layer 6B / ADR 0007).
//!
//! Serves three compiler-cache protocols over one scoped HTTP/1.1 listener
//! without granting the capsule arbitrary internet egress or host credentials:
//!
//! * **Content-addressed CAS (`/cas/{sha256_hex}`):** Bazel/REAPI HTTP cache;
//!   enforces 64-char lowercase SHA-256 keys and verifies body SHA-256 on both
//!   `PUT` (`400 Bad Request` on mismatch) and `GET` (`502 Bad Gateway` on
//!   corrupt backend blob).
//! * **Action cache (`/ac/{sha256_hex}`):** Bazel HTTP action cache.
//! * **WebDAV / `sccache` / generic KV (`/webdav/{rel_path}` and `/kv/{key}`):**
//!   supports `GET`, `HEAD`, `PUT`, and `MKCOL` (no-op `201 Created` on
//!   `/webdav/`) with strict key sanitization refusing traversal, leading `/`,
//!   NUL/control bytes, and keys over 256 bytes.

#![forbid(unsafe_code)]

mod metrics;
mod router;
mod server;

pub use metrics::{BuildCacheMetrics, BuildCacheMetricsSnapshot};
pub use server::{BuildCacheProxy, ProxyError};

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use kata_content_plane::build_cache::{
        BuildCacheKey, BuildCacheNamespace, LocalBuildCacheStore,
    };
    use kata_content_plane::r2_sigv4::sha256_hex;
    use kata_types::execution_contract::{BuildCacheMode, BuildCachePolicy};
    use reqwest::Method;

    use super::*;

    fn http_client() -> reqwest::Client {
        let _ = rustls::crypto::ring::default_provider().install_default();
        reqwest::Client::builder().http1_only().build().unwrap()
    }

    #[tokio::test]
    async fn cas_ac_webdav_kv_roundtrip_and_metrics() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(LocalBuildCacheStore::new(dir.path()).unwrap());
        let policy = BuildCachePolicy::read_write("unit-proj").unwrap();
        let proxy = BuildCacheProxy::bind_loopback(store.clone(), policy)
            .await
            .unwrap();
        let base = proxy.base_url().unwrap();
        let client = http_client();

        // CAS PUT + HEAD + GET
        let cas_body = b"deterministic-object-file".to_vec();
        let cas_sha = sha256_hex(&cas_body);
        assert_eq!(
            client
                .get(format!("{base}/cas/{cas_sha}"))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::NOT_FOUND
        );
        assert_eq!(
            client
                .put(format!("{base}/cas/{cas_sha}"))
                .body(cas_body.clone())
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::OK
        );
        let head = client
            .head(format!("{base}/cas/{cas_sha}"))
            .send()
            .await
            .unwrap();
        assert_eq!(head.status(), reqwest::StatusCode::OK);
        assert_eq!(
            head.headers()
                .get(reqwest::header::CONTENT_LENGTH)
                .unwrap()
                .to_str()
                .unwrap(),
            cas_body.len().to_string()
        );
        let got = client
            .get(format!("{base}/cas/{cas_sha}"))
            .send()
            .await
            .unwrap();
        assert_eq!(got.status(), reqwest::StatusCode::OK);
        assert_eq!(got.bytes().await.unwrap().as_ref(), cas_body.as_slice());

        // AC PUT + GET
        let ac_key = sha256_hex(b"action-descriptor");
        let ac_val = b"action-result-proto".to_vec();
        assert_eq!(
            client
                .put(format!("{base}/ac/{ac_key}"))
                .body(ac_val.clone())
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::OK
        );
        assert_eq!(
            client
                .get(format!("{base}/ac/{ac_key}"))
                .send()
                .await
                .unwrap()
                .bytes()
                .await
                .unwrap()
                .as_ref(),
            ac_val.as_slice()
        );

        // WebDAV MKCOL + PUT + GET
        let mkcol = Method::from_bytes(b"MKCOL").unwrap();
        assert_eq!(
            client
                .request(mkcol, format!("{base}/webdav/a/b/"))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::CREATED
        );
        assert_eq!(
            client
                .put(format!("{base}/webdav/a/b/entry"))
                .body("sccache-entry")
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::CREATED
        );
        assert_eq!(
            client
                .get(format!("{base}/webdav/a/b/entry"))
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap(),
            "sccache-entry"
        );

        // KV PUT + GET
        assert_eq!(
            client
                .put(format!("{base}/kv/rust/meta.json"))
                .body("{}")
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::OK
        );
        assert_eq!(
            client
                .get(format!("{base}/kv/rust/meta.json"))
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap(),
            "{}"
        );

        let stats = proxy.shutdown().await;
        assert_eq!(stats.hits, 4);
        assert_eq!(stats.misses, 1);
        assert_eq!(stats.puts, 4);
        assert_eq!(
            stats.bytes_written,
            (cas_body.len() + ac_val.len() + "sccache-entry".len() + "{}".len()) as u64
        );
        assert_eq!(stats.bytes_read, stats.bytes_written);
        assert_eq!(stats.refused_writes, 0);
        assert_eq!(stats.corrupt_reads, 0);
    }

    #[tokio::test]
    async fn cas_refuses_put_mismatch_and_detects_corrupt_backend_blob() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(LocalBuildCacheStore::new(dir.path()).unwrap());
        let policy = BuildCachePolicy::read_write("integrity").unwrap();
        let proxy = BuildCacheProxy::bind_loopback(store.clone(), policy)
            .await
            .unwrap();
        let base = proxy.base_url().unwrap();
        let client = http_client();

        let good_bytes = b"authentic-object".to_vec();
        let good_sha = sha256_hex(&good_bytes);
        let wrong_sha = sha256_hex(b"different-object");

        // PUT with digest mismatch -> 400 and store untouched.
        assert_eq!(
            client
                .put(format!("{base}/cas/{wrong_sha}"))
                .body(good_bytes.clone())
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::BAD_REQUEST
        );
        let wrong_key =
            BuildCacheKey::new("integrity", BuildCacheNamespace::Cas, &wrong_sha).unwrap();
        assert!(!store.object_path(&wrong_key).exists());

        // Valid PUT succeeds, then external corruption on disk causes GET -> 502.
        assert_eq!(
            client
                .put(format!("{base}/cas/{good_sha}"))
                .body(good_bytes)
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::OK
        );
        let good_key =
            BuildCacheKey::new("integrity", BuildCacheNamespace::Cas, &good_sha).unwrap();
        let disk_path = store.object_path(&good_key);
        let mut tampered = std::fs::read(&disk_path).unwrap();
        tampered[0] ^= 0xff;
        std::fs::write(&disk_path, tampered).unwrap();

        assert_eq!(
            client
                .get(format!("{base}/cas/{good_sha}"))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::BAD_GATEWAY
        );

        let stats = proxy.shutdown().await;
        assert_eq!(stats.corrupt_reads, 1);
        assert_eq!(stats.bad_requests, 1);
    }

    #[tokio::test]
    async fn readonly_size_limit_and_cumulative_write_budget_are_strictly_enforced() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(LocalBuildCacheStore::new(dir.path()).unwrap());

        // ReadOnly refuses PUT and MKCOL with 403.
        let reader_proxy = BuildCacheProxy::bind_loopback(
            store.clone(),
            BuildCachePolicy::read_only("ro-test").unwrap(),
        )
        .await
        .unwrap();
        let reader_url = reader_proxy.base_url().unwrap();
        let client = http_client();

        assert_eq!(
            client
                .put(format!("{reader_url}/kv/a"))
                .body("nope")
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::FORBIDDEN
        );
        let mkcol = Method::from_bytes(b"MKCOL").unwrap();
        assert_eq!(
            client
                .request(mkcol, format!("{reader_url}/webdav/dir/"))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::FORBIDDEN
        );
        let reader_stats = reader_proxy.shutdown().await;
        assert_eq!(reader_stats.refused_writes, 2);
        assert_eq!(reader_stats.puts, 0);

        // Tight single-object (16 B) and cumulative (24 B) write ceilings.
        let writer_policy =
            BuildCachePolicy::new("budget-test", BuildCacheMode::ReadWrite, 16, 24).unwrap();
        let writer_proxy = BuildCacheProxy::bind_loopback(store, writer_policy)
            .await
            .unwrap();
        let writer_url = writer_proxy.base_url().unwrap();

        // 17 bytes > max_object_bytes (16) -> 413.
        assert_eq!(
            client
                .put(format!("{writer_url}/kv/too-big"))
                .body(vec![b'x'; 17])
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::PAYLOAD_TOO_LARGE
        );
        // 14 bytes fits (14/24 used).
        assert_eq!(
            client
                .put(format!("{writer_url}/kv/first"))
                .body(vec![b'a'; 14])
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::OK
        );
        // 11 bytes would total 25 > 24 -> 413.
        assert_eq!(
            client
                .put(format!("{writer_url}/kv/over-budget"))
                .body(vec![b'b'; 11])
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::PAYLOAD_TOO_LARGE
        );
        // 10 bytes fits exact remaining budget (24/24 used).
        assert_eq!(
            client
                .put(format!("{writer_url}/kv/exact-fit"))
                .body(vec![b'c'; 10])
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::OK
        );

        let writer_stats = writer_proxy.shutdown().await;
        assert_eq!(writer_stats.puts, 2);
        assert_eq!(writer_stats.bytes_written, 24);
        assert_eq!(writer_stats.refused_writes, 2);
    }

    #[tokio::test]
    async fn webdav_double_slash_root_is_refused_with_400_on_mkcol_and_propfind() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(LocalBuildCacheStore::new(dir.path()).unwrap());
        let proxy = BuildCacheProxy::bind_loopback(
            store,
            BuildCachePolicy::read_write("slash-check").unwrap(),
        )
        .await
        .unwrap();
        let base = proxy.base_url().unwrap();
        let client = http_client();
        let mkcol = Method::from_bytes(b"MKCOL").unwrap();
        let propfind = Method::from_bytes(b"PROPFIND").unwrap();

        // Single-slash collection root `/webdav/` remains valid (201 / 207).
        assert_eq!(
            client
                .request(mkcol.clone(), format!("{base}/webdav/"))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::CREATED
        );
        assert_eq!(
            client
                .request(propfind.clone(), format!("{base}/webdav/"))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::MULTI_STATUS
        );

        // Empty-segment `/webdav//` MUST be refused with 400 on both MKCOL and PROPFIND.
        assert_eq!(
            client
                .request(mkcol, format!("{base}/webdav//"))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::BAD_REQUEST
        );
        assert_eq!(
            client
                .request(propfind, format!("{base}/webdav//"))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::BAD_REQUEST
        );

        let stats = proxy.shutdown().await;
        assert_eq!(stats.bad_requests, 2);
    }
}
