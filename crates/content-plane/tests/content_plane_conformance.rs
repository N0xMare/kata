//! Shared Content Plane conformance suite (ADR 0005 Layer 2).
//!
//! Runs the EXACT same contract assertions against:
//! 1. **Topology A (Linux native):** [`HttpLocalContentPlane`] -> live
//!    [`local_content_router`] -> [`LocalCasContentPlane`] -> [`CasStore`],
//!    verified independently via a second `SQLITE_OPEN_READ_ONLY` connection
//!    and direct filesystem reads of `<aa>/<64-hex>.sha256`.
//! 2. **Topology B (Cloudflare R2):** [`R2ContentPlane`] -> external mock R2 S3
//!    HTTP server verifying SigV4 signatures, `content-length`, and
//!    storage-layer `x-amz-content-sha256`, verified independently via the mock
//!    server's recorded wire log and bucket store.
//! 3. **Node cache:** [`NodeContentCache`] SHA-256 verification, bounded LRU
//!    eviction, and live-attempt pin protection.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::put;
use chrono::Utc;
use kata_content_contract::{
    AttemptContentBudget, AttemptPolicyRegistry, AttemptReadSet, ContentError, ContentPlane,
    HEADER_AMZ_CONTENT_SHA256, cas_object_key,
};
use kata_content_plane::local::{
    HttpLocalContentPlane, LOCAL_CAS_BACKEND, LocalCasContentPlane, LocalContentServerState,
    LocalEndpointConfig, local_content_router,
};
use kata_content_plane::node_cache::NodeContentCache;
use kata_content_plane::r2::{CLOUDFLARE_R2_BACKEND, R2Config, R2ContentPlane};
use kata_content_plane::r2_sigv4::{sha256_hex, verify_presigned_sigv4};
use kata_core::store::{CasStore, INLINE_THRESHOLD};
use kata_types::cache::{CasAddress, cas_address_for_canonical_bytes};
use parking_lot::Mutex;
use sha2::Digest as _;
use tokio::net::TcpListener;

const TEST_BEARER_TOKEN: &str = "kata-local-content-test-token";
const TEST_R2_BUCKET: &str = "kata-content-test";
const TEST_R2_REGION: &str = "auto";
const TEST_R2_ACCESS_KEY: &str = "kata-test-key";
const TEST_R2_SECRET_KEY: &str = "kata-test-secret";

#[derive(Clone, Debug)]
struct WireRecord {
    method: String,
    key: String,
    signed_headers: Vec<String>,
    signed_payload_sha256: Option<String>,
    status: u16,
}

#[derive(Default)]
struct MockR2State {
    objects: Mutex<HashMap<String, Vec<u8>>>,
    wire_log: Mutex<Vec<WireRecord>>,
}

impl MockR2State {
    fn corrupt_object(&self, key: &str) {
        let mut guard = self.objects.lock();
        if let Some(bytes) = guard.get_mut(key)
            && !bytes.is_empty()
        {
            bytes[0] ^= 0xff;
        }
    }

    fn stored_bytes(&self, key: &str) -> Option<Vec<u8>> {
        self.objects.lock().get(key).cloned()
    }

    fn wire_log(&self) -> Vec<WireRecord> {
        self.wire_log.lock().clone()
    }
}

fn headers_to_btree(headers: &HeaderMap) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for (name, value) in headers {
        if let Ok(v) = value.to_str() {
            map.insert(name.as_str().to_ascii_lowercase(), v.to_owned());
        }
    }
    map
}

async fn mock_r2_put(
    State(state): State<Arc<MockR2State>>,
    Path((bucket, key)): Path<(String, String)>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let raw_path = format!("/{bucket}/{key}");
    let header_map = headers_to_btree(&headers);
    let query = query.unwrap_or_default();

    let verified = match verify_presigned_sigv4(
        "PUT",
        &raw_path,
        &query,
        &header_map,
        TEST_R2_ACCESS_KEY,
        TEST_R2_SECRET_KEY,
        TEST_R2_REGION,
        Utc::now(),
    ) {
        Ok(v) => v,
        Err(err) => {
            state.wire_log.lock().push(WireRecord {
                method: "PUT".to_owned(),
                key,
                signed_headers: Vec::new(),
                signed_payload_sha256: None,
                status: 403,
            });
            return (StatusCode::FORBIDDEN, err.to_string()).into_response();
        }
    };

    if bucket != TEST_R2_BUCKET {
        return (StatusCode::NOT_FOUND, "NoSuchBucket").into_response();
    }

    // Storage-layer x-amz-content-sha256 enforcement (exact Cloudflare R2 behavior).
    let Some(expected_sha) = verified.signed_payload_sha256.clone() else {
        state.wire_log.lock().push(WireRecord {
            method: "PUT".to_owned(),
            key,
            signed_headers: verified.signed_headers,
            signed_payload_sha256: None,
            status: 400,
        });
        return (
            StatusCode::BAD_REQUEST,
            format!("missing signed {HEADER_AMZ_CONTENT_SHA256}"),
        )
            .into_response();
    };
    let actual_sha = sha256_hex(body.as_ref());
    if actual_sha != expected_sha {
        state.wire_log.lock().push(WireRecord {
            method: "PUT".to_owned(),
            key,
            signed_headers: verified.signed_headers,
            signed_payload_sha256: Some(expected_sha),
            status: 400,
        });
        return (
            StatusCode::BAD_REQUEST,
            "XAmzContentSHA256Mismatch: payload digest differs from signed header",
        )
            .into_response();
    }

    if let Some(len_str) = header_map.get("content-length")
        && let Ok(declared_len) = len_str.parse::<usize>()
        && declared_len != body.len()
    {
        return (StatusCode::BAD_REQUEST, "ContentLengthMismatch").into_response();
    }

    state.objects.lock().insert(key.clone(), body.to_vec());
    state.wire_log.lock().push(WireRecord {
        method: "PUT".to_owned(),
        key,
        signed_headers: verified.signed_headers,
        signed_payload_sha256: Some(expected_sha),
        status: 200,
    });
    StatusCode::OK.into_response()
}

async fn mock_r2_get(
    State(state): State<Arc<MockR2State>>,
    Path((bucket, key)): Path<(String, String)>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let raw_path = format!("/{bucket}/{key}");
    let header_map = headers_to_btree(&headers);
    let query = query.unwrap_or_default();

    let verified = match verify_presigned_sigv4(
        "GET",
        &raw_path,
        &query,
        &header_map,
        TEST_R2_ACCESS_KEY,
        TEST_R2_SECRET_KEY,
        TEST_R2_REGION,
        Utc::now(),
    ) {
        Ok(v) => v,
        Err(err) => return (StatusCode::FORBIDDEN, err.to_string()).into_response(),
    };

    if bucket != TEST_R2_BUCKET {
        return (StatusCode::NOT_FOUND, "NoSuchBucket").into_response();
    }

    let maybe_bytes = state.objects.lock().get(&key).cloned();
    if let Some(bytes) = maybe_bytes {
        state.wire_log.lock().push(WireRecord {
            method: "GET".to_owned(),
            key,
            signed_headers: verified.signed_headers,
            signed_payload_sha256: verified.signed_payload_sha256,
            status: 200,
        });
        let mut resp_headers = HeaderMap::new();
        if let Ok(len_val) = HeaderValue::from_str(&bytes.len().to_string()) {
            resp_headers.insert(header::CONTENT_LENGTH, len_val);
        }
        (StatusCode::OK, resp_headers, bytes).into_response()
    } else {
        state.wire_log.lock().push(WireRecord {
            method: "GET".to_owned(),
            key,
            signed_headers: verified.signed_headers,
            signed_payload_sha256: verified.signed_payload_sha256,
            status: 404,
        });
        (StatusCode::NOT_FOUND, "NoSuchKey").into_response()
    }
}

async fn mock_r2_head(
    State(state): State<Arc<MockR2State>>,
    Path((bucket, key)): Path<(String, String)>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let raw_path = format!("/{bucket}/{key}");
    let header_map = headers_to_btree(&headers);
    let query = query.unwrap_or_default();

    let verified = match verify_presigned_sigv4(
        "HEAD",
        &raw_path,
        &query,
        &header_map,
        TEST_R2_ACCESS_KEY,
        TEST_R2_SECRET_KEY,
        TEST_R2_REGION,
        Utc::now(),
    ) {
        Ok(v) => v,
        Err(err) => return (StatusCode::FORBIDDEN, err.to_string()).into_response(),
    };

    if bucket != TEST_R2_BUCKET {
        return (StatusCode::NOT_FOUND, "NoSuchBucket").into_response();
    }

    let maybe_len = state.objects.lock().get(&key).map(Vec::len);
    if let Some(len) = maybe_len {
        state.wire_log.lock().push(WireRecord {
            method: "HEAD".to_owned(),
            key,
            signed_headers: verified.signed_headers,
            signed_payload_sha256: verified.signed_payload_sha256,
            status: 200,
        });
        let mut resp_headers = HeaderMap::new();
        if let Ok(len_val) = HeaderValue::from_str(&len.to_string()) {
            resp_headers.insert(header::CONTENT_LENGTH, len_val);
        }
        (StatusCode::OK, resp_headers).into_response()
    } else {
        state.wire_log.lock().push(WireRecord {
            method: "HEAD".to_owned(),
            key,
            signed_headers: verified.signed_headers,
            signed_payload_sha256: verified.signed_payload_sha256,
            status: 404,
        });
        StatusCode::NOT_FOUND.into_response()
    }
}

async fn spawn_router(router: Router) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (format!("http://{addr}"), handle)
}

async fn spawn_mock_r2() -> (String, Arc<MockR2State>, tokio::task::JoinHandle<()>) {
    let state = Arc::new(MockR2State::default());
    let router = Router::new()
        .route(
            "/{bucket}/{*key}",
            put(mock_r2_put).get(mock_r2_get).head(mock_r2_head),
        )
        .with_state(Arc::clone(&state));
    let (url, handle) = spawn_router(router).await;
    (url, state, handle)
}

/// Shared contract conformance suite executed identically against every
/// [`ContentPlane`] backend.
async fn run_shared_conformance_suite(
    plane: &dyn ContentPlane,
    policies: &AttemptPolicyRegistry,
    expected_backend: &str,
) -> (CasAddress, Vec<u8>, CasAddress, Vec<u8>) {
    assert_eq!(plane.backend_name(), expected_backend);

    let small_payload = b"kata-content-plane-small-payload".to_vec();
    let small_addr = cas_address_for_canonical_bytes(&small_payload);

    // Larger than `INLINE_THRESHOLD` (64 KiB) so Topology A exercises file-backed blobs.
    let large_payload = vec![0x5a_u8; INLINE_THRESHOLD + 8_192];
    let large_addr = cas_address_for_canonical_bytes(&large_payload);

    let missing_addr = cas_address_for_canonical_bytes(b"never-uploaded-object");

    // 1. Missing object semantics.
    assert_eq!(plane.head(missing_addr).await.unwrap(), None);
    assert!(matches!(
        plane.verify_and_receipt(missing_addr, 12).await,
        Err(ContentError::NotFound { address }) if address == missing_addr
    ));

    // 2. Register attempt A with budget for small + large (exact byte cap + 2 objects).
    let exact_bytes = (small_payload.len() + large_payload.len()) as u64;
    policies.register_attempt(
        "attempt-a",
        AttemptContentBudget {
            max_bytes: exact_bytes,
            max_objects: 2,
        },
        AttemptReadSet::default(),
    );

    // 3. Put small + large -> verified receipts (bytes-before-reference).
    let r_small = plane
        .put_bytes("attempt-a", small_addr, small_payload.clone())
        .await
        .unwrap();
    assert_eq!(r_small.address(), small_addr);
    assert_eq!(r_small.size_bytes(), small_payload.len() as u64);
    assert_eq!(r_small.backend(), expected_backend);

    let r_large = plane
        .put_bytes("attempt-a", large_addr, large_payload.clone())
        .await
        .unwrap();
    assert_eq!(r_large.address(), large_addr);
    assert_eq!(r_large.size_bytes(), large_payload.len() as u64);
    assert_eq!(r_large.backend(), expected_backend);

    // Idempotent re-put of the same object does NOT trip budget.
    let r_small_again = plane
        .put_bytes("attempt-a", small_addr, small_payload.clone())
        .await
        .unwrap();
    assert_eq!(r_small_again, r_small);

    // 4. HEAD & verify_and_receipt agree, and wrong expected_size_bytes is refused.
    let meta = plane.head(large_addr).await.unwrap().unwrap();
    assert_eq!(meta.address, large_addr);
    assert_eq!(meta.size_bytes, large_payload.len() as u64);

    let verified_receipt = plane
        .verify_and_receipt(large_addr, large_payload.len() as u64)
        .await
        .unwrap();
    assert_eq!(verified_receipt, r_large);

    assert!(matches!(
        plane
            .verify_and_receipt(large_addr, large_payload.len() as u64 + 1)
            .await,
        Err(ContentError::SizeMismatch { .. })
    ));

    // 5. Per-attempt budget refuses ANY extra object BEFORE a byte lands.
    let over_cap_payload = b"one-byte-too-many".to_vec();
    let over_cap_addr = cas_address_for_canonical_bytes(&over_cap_payload);
    assert!(matches!(
        plane
            .put_bytes("attempt-a", over_cap_addr, over_cap_payload.clone())
            .await,
        Err(ContentError::BudgetExceeded { .. })
    ));
    assert!(matches!(
        plane
            .authorize_put("attempt-a", over_cap_addr, over_cap_payload.len() as u64)
            .await,
        Err(ContentError::BudgetExceeded { .. })
    ));
    assert_eq!(
        plane.head(over_cap_addr).await.unwrap(),
        None,
        "over-budget object must never land in storage"
    );

    // Separate byte-budget test (max_objects plenty, max_bytes tight).
    let tight_payload = vec![0x33_u8; 64];
    let tight_addr = cas_address_for_canonical_bytes(&tight_payload);
    policies.register_attempt(
        "attempt-tight-bytes",
        AttemptContentBudget {
            max_bytes: 32,
            max_objects: 10,
        },
        AttemptReadSet::default(),
    );
    assert!(matches!(
        plane
            .put_bytes("attempt-tight-bytes", tight_addr, tight_payload)
            .await,
        Err(ContentError::BudgetExceeded { .. })
    ));
    assert_eq!(plane.head(tight_addr).await.unwrap(), None);

    // 6. Client-side digest mismatch refused before landing.
    let mut bad_bytes = small_payload.clone();
    bad_bytes[0] ^= 0xff;
    assert!(matches!(
        plane.put_bytes("attempt-a", small_addr, bad_bytes).await,
        Err(ContentError::DigestMismatch { .. })
    ));

    // 7. Read-set authorization: attempt-b authorized ONLY for `small_addr`.
    policies.register_attempt(
        "attempt-b",
        AttemptContentBudget {
            max_bytes: 1024,
            max_objects: 4,
        },
        AttemptReadSet::new([small_addr]),
    );
    let fetched_small = plane.get_bytes("attempt-b", small_addr).await.unwrap();
    assert_eq!(fetched_small, small_payload);

    assert!(matches!(
        plane.get_bytes("attempt-b", large_addr).await,
        Err(ContentError::NotAuthorized { .. })
    ));
    assert!(matches!(
        plane.authorize_get("attempt-b", large_addr).await,
        Err(ContentError::NotAuthorized { .. })
    ));

    // Attempt A can read back its own uploaded large object.
    let fetched_large = plane.get_bytes("attempt-a", large_addr).await.unwrap();
    assert_eq!(fetched_large, large_payload);

    // Revoking attempt-b denies subsequent reads.
    policies.revoke_attempt("attempt-b");
    assert!(matches!(
        plane.get_bytes("attempt-b", small_addr).await,
        Err(ContentError::NotAuthorized { .. })
    ));

    // 8. Storage-layer tamper rejection on a legitimate presigned PUT grant:
    //    sending tampered bytes under a minted grant MUST fail HTTP 4xx and land nothing.
    let tamper_target_bytes = b"authentic-presigned-object".to_vec();
    let tamper_target_addr = cas_address_for_canonical_bytes(&tamper_target_bytes);
    policies.register_attempt(
        "attempt-tamper",
        AttemptContentBudget {
            max_bytes: 1024,
            max_objects: 2,
        },
        AttemptReadSet::default(),
    );
    let grant = plane
        .authorize_put(
            "attempt-tamper",
            tamper_target_addr,
            tamper_target_bytes.len() as u64,
        )
        .await
        .unwrap();

    let mut tampered = tamper_target_bytes.clone();
    tampered[0] ^= 0x01;
    let raw_client = reqwest::Client::new();
    let mut req = raw_client.put(&grant.url).body(tampered);
    for (k, v) in &grant.required_headers {
        req = req.header(k, v);
    }
    let tamper_resp = req.send().await.unwrap();
    assert!(
        tamper_resp.status().is_client_error(),
        "storage layer must reject tampered PUT body with 4xx, got {}",
        tamper_resp.status()
    );
    assert_eq!(
        plane.head(tamper_target_addr).await.unwrap(),
        None,
        "tampered PUT must not persist any object"
    );

    (small_addr, small_payload, large_addr, large_payload)
}

#[tokio::test]
async fn topology_a_local_cas_http_passes_shared_conformance_and_external_disk_check() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("cas.db");
    let blob_dir = dir.path().join("cas");
    let cas = Arc::new(CasStore::open(&db_path, &blob_dir).unwrap());
    let policies = Arc::new(AttemptPolicyRegistry::new());

    // Start live authenticated HTTP Content Protocol server.
    let base_plane = Arc::new(LocalCasContentPlane::new(
        Arc::clone(&cas),
        Arc::clone(&policies),
    ));
    let server_state = Arc::new(LocalContentServerState::new(
        Arc::clone(&base_plane),
        TEST_BEARER_TOKEN,
    ));
    let (base_url, server_handle) = spawn_router(local_content_router(server_state)).await;

    let authorizer_plane = Arc::new(
        LocalCasContentPlane::new(Arc::clone(&cas), Arc::clone(&policies)).with_endpoint(
            LocalEndpointConfig {
                base_url: base_url.clone(),
                bearer_token: TEST_BEARER_TOKEN.to_owned(),
                grant_ttl_secs: 120,
            },
        ),
    );
    let http_client = HttpLocalContentPlane::new(&base_url, TEST_BEARER_TOKEN)
        .unwrap()
        .with_authorizer(authorizer_plane);

    let (_small_addr, _small_bytes, large_addr, large_bytes) =
        run_shared_conformance_suite(&http_client, &policies, LOCAL_CAS_BACKEND).await;

    // External observer 1: read-only SQLite connection proves CAS row exists
    // with exact size and schema version 1.
    let ro =
        rusqlite::Connection::open_with_flags(&db_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap();
    let user_version: i64 = ro
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .unwrap();
    assert_eq!(user_version, kata_core::store::cas::CAS_SCHEMA_VERSION);
    let stored_size: i64 = ro
        .query_row(
            "SELECT size FROM cas_objects WHERE object_id = ?1",
            [large_addr.hash().0.as_slice()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(usize::try_from(stored_size).unwrap(), large_bytes.len());

    // External observer 2: read sharded `<aa>/<64-hex>.sha256` directly off disk
    // and independently compute raw sha2::Sha256.
    let rendered = large_addr.to_string();
    let disk_blob_path = blob_dir.join(&rendered[0..2]).join(&rendered);
    let disk_bytes = std::fs::read(&disk_blob_path).unwrap();
    assert_eq!(disk_bytes, large_bytes);
    let independent_sha: [u8; 32] = sha2::Sha256::digest(&disk_bytes).into();
    assert_eq!(independent_sha, *large_addr.hash().as_bytes());

    // Unauthenticated client is refused with 401/NotAuthorized.
    let bad_client = HttpLocalContentPlane::new(&base_url, "wrong-token").unwrap();
    assert!(matches!(
        bad_client.get_bytes("attempt-a", large_addr).await,
        Err(ContentError::NotAuthorized { .. })
    ));

    // Corrupting the on-disk blob behind CasStore's back is refused on read.
    let mut corrupted = disk_bytes;
    corrupted[0] ^= 0xff;
    std::fs::write(&disk_blob_path, &corrupted).unwrap();
    assert!(
        http_client
            .get_bytes("attempt-a", large_addr)
            .await
            .is_err(),
        "corrupted disk blob must be refused on verified read"
    );

    server_handle.abort();
}

#[tokio::test]
async fn topology_b_r2_sigv4_passes_shared_conformance_and_wire_audit() {
    let (endpoint, mock_r2, server_handle) = spawn_mock_r2().await;
    let policies = Arc::new(AttemptPolicyRegistry::new());

    let r2_plane = R2ContentPlane::new(
        R2Config {
            endpoint,
            bucket: TEST_R2_BUCKET.to_owned(),
            region: TEST_R2_REGION.to_owned(),
            access_key_id: TEST_R2_ACCESS_KEY.to_owned(),
            secret_access_key: TEST_R2_SECRET_KEY.to_owned(),
            presign_ttl_secs: 120,
        },
        Arc::clone(&policies),
    )
    .unwrap();

    let (small_addr, small_bytes, large_addr, large_bytes) =
        run_shared_conformance_suite(&r2_plane, &policies, CLOUDFLARE_R2_BACKEND).await;

    // External observer 1: inspect mock R2 bucket contents directly at `cas/<aa>/<64-hex>.sha256`.
    let large_key = cas_object_key(&large_addr);
    let stored_large = mock_r2.stored_bytes(&large_key).unwrap();
    assert_eq!(stored_large, large_bytes);
    let independent_sha: [u8; 32] = sha2::Sha256::digest(&stored_large).into();
    assert_eq!(independent_sha, *large_addr.hash().as_bytes());

    // External observer 2: inspect wire log proving every successful PUT signed
    // `content-length;host;x-amz-content-sha256` with the exact SHA-256 digest
    // header (binding body integrity at the storage layer) and was verified by
    // a signed `HEAD` receipt probe.
    let wire = mock_r2.wire_log();
    let large_put = wire
        .iter()
        .find(|rec| rec.method == "PUT" && rec.key == large_key && rec.status == 200)
        .expect("wire log must record verified SigV4 PUT for large object");
    assert_eq!(
        large_put.signed_headers,
        vec![
            "content-length".to_owned(),
            "host".to_owned(),
            HEADER_AMZ_CONTENT_SHA256.to_owned()
        ]
    );
    assert_eq!(
        large_put.signed_payload_sha256.as_deref(),
        Some(large_addr.hash().to_string().as_str())
    );
    assert!(
        wire.iter()
            .any(|rec| rec.method == "HEAD" && rec.key == large_key && rec.status == 200),
        "bytes-before-reference must issue signed HEAD after PUT"
    );

    // End-to-end download corruption detection: flip a byte inside the bucket
    // and assert `R2ContentPlane::get_bytes` refuses with `DigestMismatch`.
    let small_key = cas_object_key(&small_addr);
    assert_eq!(mock_r2.stored_bytes(&small_key).unwrap(), small_bytes);
    mock_r2.corrupt_object(&small_key);

    policies.register_attempt(
        "attempt-corrupt-check",
        AttemptContentBudget {
            max_bytes: 1024,
            max_objects: 2,
        },
        AttemptReadSet::new([small_addr]),
    );
    assert!(matches!(
        r2_plane.get_bytes("attempt-corrupt-check", small_addr).await,
        Err(ContentError::DigestMismatch { expected, .. }) if expected == small_addr
    ));

    server_handle.abort();
}

#[test]
fn node_content_cache_enforces_sha256_lru_eviction_and_live_attempt_pins() {
    let dir = tempfile::tempdir().unwrap();
    // Ceiling holds exactly 2 objects of 100 bytes each (200 bytes).
    let cache = NodeContentCache::open(dir.path(), 200).unwrap();

    let a_bytes = vec![b'A'; 100];
    let b_bytes = vec![b'B'; 100];
    let c_bytes = vec![b'C'; 100];
    let a_addr = cas_address_for_canonical_bytes(&a_bytes);
    let b_addr = cas_address_for_canonical_bytes(&b_bytes);
    let c_addr = cas_address_for_canonical_bytes(&c_bytes);

    // Wrong digest refused on put.
    assert!(matches!(
        cache.put(a_addr, &b_bytes),
        Err(ContentError::DigestMismatch { .. })
    ));

    cache.put(a_addr, &a_bytes).unwrap();
    cache.put(b_addr, &b_bytes).unwrap();
    assert_eq!(cache.stats().total_bytes, 200);
    assert!(cache.blob_path(&a_addr).is_file());
    assert!(cache.blob_path(&b_addr).is_file());

    // Touch A so B becomes least-recently-used.
    assert_eq!(cache.get(a_addr).unwrap(), Some(a_bytes.clone()));

    // Inserting C evicts unpinned LRU (B), preserving A and C on disk.
    cache.put(c_addr, &c_bytes).unwrap();
    assert_eq!(cache.stats().total_bytes, 200);
    assert!(cache.blob_path(&a_addr).is_file());
    assert!(
        !cache.blob_path(&b_addr).exists(),
        "LRU unpinned object B must be evicted from disk"
    );
    assert!(cache.blob_path(&c_addr).is_file());

    // Pin the OLDEST object (A) for a live attempt, touch C, then re-insert B:
    // A is oldest but PINNED, so C must be evicted instead!
    cache.pin_attempt("live-att-1", &[a_addr]);
    assert_eq!(cache.get(c_addr).unwrap(), Some(c_bytes.clone()));
    cache.put(b_addr, &b_bytes).unwrap();
    assert!(
        cache.blob_path(&a_addr).is_file(),
        "pinned live-attempt object A must NEVER be evicted"
    );
    assert!(cache.blob_path(&b_addr).is_file());
    assert!(
        !cache.blob_path(&c_addr).exists(),
        "unpinned object C must be evicted instead of pinned A"
    );

    // Pin BOTH A and B (200/200 bytes pinned): inserting C must refuse with
    // BudgetExceeded and leave BOTH A and B untouched on disk.
    cache.pin_attempt("live-att-2", &[b_addr]);
    assert_eq!(cache.stats().pinned_object_count, 2);
    assert_eq!(cache.stats().pinned_bytes, 200);
    assert!(matches!(
        cache.put(c_addr, &c_bytes),
        Err(ContentError::BudgetExceeded { .. })
    ));
    assert!(cache.blob_path(&a_addr).is_file());
    assert!(cache.blob_path(&b_addr).is_file());
    assert!(!cache.blob_path(&c_addr).exists());

    // Unpin live-att-1 -> A becomes evictable again and C succeeds.
    cache.unpin_attempt("live-att-1");
    cache.put(c_addr, &c_bytes).unwrap();
    assert!(!cache.blob_path(&a_addr).exists());
    assert!(cache.blob_path(&b_addr).is_file());
    assert!(cache.blob_path(&c_addr).is_file());

    // Tampering with cached blob on disk is detected via SHA-256 on get().
    let mut tampered_b = b_bytes.clone();
    tampered_b[0] ^= 0xff;
    std::fs::write(cache.blob_path(&b_addr), &tampered_b).unwrap();
    assert!(matches!(
        cache.get(b_addr),
        Err(ContentError::DigestMismatch { expected, .. }) if expected == b_addr
    ));
    assert!(
        !cache.blob_path(&b_addr).exists(),
        "corrupt cached blob should be quarantined/removed on detection"
    );

    // Reopen cache on the same directory: valid C survives across restarts.
    drop(cache);
    let reopened = NodeContentCache::open(dir.path(), 200).unwrap();
    assert_eq!(reopened.stats().object_count, 1);
    assert_eq!(reopened.get(c_addr).unwrap(), Some(c_bytes));
}

#[tokio::test]
async fn topology_b_presign_broker_direct_r2_put_get_and_tamper_refusal() {
    use kata_content_contract::{PresignedTransfer, TransferMethod};

    let (endpoint, mock_r2, r2_handle) = spawn_mock_r2().await;
    let policies = Arc::new(AttemptPolicyRegistry::new());
    let local_dir = tempfile::tempdir().unwrap();
    let cas = Arc::new(
        CasStore::open(
            local_dir.path().join("cas.db"),
            local_dir.path().join("cas"),
        )
        .unwrap(),
    );
    let local_plane = Arc::new(LocalCasContentPlane::new(cas, Arc::clone(&policies)));
    let r2_plane = Arc::new(
        R2ContentPlane::new(
            R2Config {
                endpoint,
                bucket: TEST_R2_BUCKET.to_owned(),
                region: TEST_R2_REGION.to_owned(),
                access_key_id: TEST_R2_ACCESS_KEY.to_owned(),
                secret_access_key: TEST_R2_SECRET_KEY.to_owned(),
                presign_ttl_secs: 120,
            },
            Arc::clone(&policies),
        )
        .unwrap(),
    );

    // 1. Without R2 configured, presign endpoints return 404 (Topology A fallback).
    let token = "broker-secret-token";
    let local_only_state = Arc::new(LocalContentServerState::new(
        Arc::clone(&local_plane),
        token,
    ));
    let (local_only_url, local_only_handle) =
        spawn_router(local_content_router(local_only_state)).await;

    let payload = b"direct-r2-broker-verified-payload".to_vec();
    let addr = cas_address_for_canonical_bytes(&payload);
    let sha = addr.hash().to_string();
    let http = reqwest::Client::new();

    let size_body =
        serde_json::to_vec(&serde_json::json!({ "size_bytes": payload.len() })).unwrap();

    let resp = http
        .post(format!("{local_only_url}/content/v1/presign/put/{sha}"))
        .bearer_auth(token)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(size_body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::NOT_FOUND);
    local_only_handle.abort();

    // 2. With R2 configured, presign broker mints direct R2 PUT/GET URLs.
    let r2_broker_state = Arc::new(
        LocalContentServerState::new(Arc::clone(&local_plane), token)
            .with_r2(Arc::clone(&r2_plane)),
    );
    let (broker_url, broker_handle) = spawn_router(local_content_router(r2_broker_state)).await;

    // Unauthenticated presign is refused with 401.
    let unauth = http
        .post(format!("{broker_url}/content/v1/presign/put/{sha}"))
        .bearer_auth("wrong-token")
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(size_body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), reqwest::StatusCode::UNAUTHORIZED);

    // Authenticated presign PUT returns signed URL + required headers.
    let presign_put_bytes = http
        .post(format!("{broker_url}/content/v1/presign/put/{sha}"))
        .bearer_auth(token)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(size_body.clone())
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let presign_put: PresignedTransfer = serde_json::from_slice(&presign_put_bytes).unwrap();
    assert_eq!(presign_put.method, TransferMethod::Put);
    assert_eq!(
        presign_put
            .required_headers
            .get(HEADER_AMZ_CONTENT_SHA256)
            .map(String::as_str),
        Some(sha.as_str())
    );

    // Tampered payload against the same presigned PUT URL is refused (400) by R2.
    let mut tampered = payload.clone();
    tampered[0] ^= 0xff;
    let mut bad_put = http.put(&presign_put.url);
    for (k, v) in &presign_put.required_headers {
        bad_put = bad_put.header(k, v);
    }
    let bad_resp = bad_put.body(tampered).send().await.unwrap();
    assert_eq!(bad_resp.status(), reqwest::StatusCode::BAD_REQUEST);
    assert!(mock_r2.stored_bytes(&cas_object_key(&addr)).is_none());

    // Exact bytes upload directly to mock_r2 (zero R2 credentials in client!).
    let mut good_put = http.put(&presign_put.url);
    for (k, v) in &presign_put.required_headers {
        good_put = good_put.header(k, v);
    }
    let good_resp = good_put.body(payload.clone()).send().await.unwrap();
    assert!(good_resp.status().is_success());

    // External observer BEFORE commit: bytes landed directly in R2, NOT in control's local CAS.
    assert_eq!(
        mock_r2.stored_bytes(&cas_object_key(&addr)).as_deref(),
        Some(payload.as_slice())
    );
    assert_eq!(local_plane.head(addr).await.unwrap(), None);

    // Commit verifies the object in R2 and mirrors it into control's local CAS
    // (bytes-before-reference for downstream stage/effect consumers).
    let commit_resp = http
        .post(format!("{broker_url}/content/v1/presign/commit/{sha}"))
        .bearer_auth(token)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(size_body)
        .send()
        .await
        .unwrap();
    assert!(commit_resp.status().is_success());
    let local_meta = local_plane.head(addr).await.unwrap().unwrap();
    assert_eq!(local_meta.size_bytes, payload.len() as u64);

    // Presigned GET returns URL fetching exact bytes directly from R2.
    let presign_get_bytes = http
        .post(format!("{broker_url}/content/v1/presign/get/{sha}"))
        .bearer_auth(token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let presign_get: PresignedTransfer = serde_json::from_slice(&presign_get_bytes).unwrap();
    assert_eq!(presign_get.method, TransferMethod::Get);
    let downloaded = http
        .get(&presign_get.url)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .bytes()
        .await
        .unwrap();
    assert_eq!(downloaded.as_ref(), payload.as_slice());

    broker_handle.abort();
    r2_handle.abort();
}
