//! Integration, adversarial security, R2 SigV4, and real offline `sccache`
//! rebuild-speedup proofs for ADR 0005 Layer 6B / ADR 0007 (Scoped Hermetic
//! Capsule Build-Cache Proxy).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap};
use std::io::IoSlice;
use std::mem::MaybeUninit;
use std::net::{Ipv4Addr, SocketAddrV4, TcpListener as StdTcpListener};
use std::os::fd::AsFd as _;
use std::os::unix::net::UnixStream as StdUnixStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path as AxumPath, RawQuery, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::put;
use chrono::Utc;
use kata_content_plane::build_cache::{
    BuildCacheKey, BuildCacheNamespace, BuildCacheStore, LocalBuildCacheStore, R2BuildCacheStore,
};
use kata_content_plane::r2::R2Config;
use kata_content_plane::r2_sigv4::{sha256_hex, verify_presigned_sigv4};
use kata_provider_protocol::{OciHookMode, PinnedRuntime};
use kata_types::execution_contract::{
    ArtifactId, ArtifactPrivacy, BuildCacheMode, BuildCachePolicy, Capsule, CapsuleBudgets,
    CapsuleNetwork, CapsuleProcess, EgressAuthority, EnvironmentId, GuestAccess, GuestMapping,
    GuestPath, OccurrenceId, PlatformRef, PreparedActionId,
};
use kata_types::nix_environment::{
    ClosureEntry, IntegrityPolicy, NarVerification, NixEnvironmentManifest, Provenance,
    RetentionClass, RetentionIntent, StorePath,
};
use kata_types::primitives::ContentHash;
use kata_types::sandbox::NetPolicy;
use kata_worker::build_cache_bridge::{
    BUILD_CACHE_GUEST_PORT, BuildCacheBridge, BuildCachePlumbing, KATA_BUILD_CACHE_URL_ENV,
    SCCACHE_WEBDAV_ENDPOINT_ENV, SCCACHE_WEBDAV_RW_MODE_ENV,
};
use kata_worker::egress_handoff;
use kata_worker::oci_bundle::{BundleMounts, spec_for_as};
use kata_worker::oci_cgroup::AttemptContainment;
use parking_lot::Mutex;
use rustix::cmsg_space;
use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags, sendmsg};
use smol_str::SmolStr;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream, UnixStream};

fn http_client() -> reqwest::Client {
    let _ = rustls::crypto::ring::default_provider().install_default();
    reqwest::Client::builder()
        .http1_only()
        .no_proxy()
        .build()
        .unwrap()
}

fn test_hash(byte: u8) -> ContentHash {
    ContentHash::new([byte; 32])
}

const TEST_BUSYBOX: &str =
    "/nix/store/qddzvnv6b0805nkvbqddbswddcfhx814-busybox-static-x86_64-unknown-linux-musl-1.37.0";
const TEST_BUSYBOX_NAR_HASH: &str = "sha256-d7JNm1d4Wo1oSA2pvoRLt1vqyAhSlIsjE0GckcLiSeA=";
const TEST_BUSYBOX_NAR_SIZE: u64 = 1_495_056;

fn test_budgets() -> CapsuleBudgets {
    CapsuleBudgets {
        wall_time_ms: 30_000,
        output_bytes: 1 << 20,
        memory_bytes: 512 * 1024 * 1024,
        process_count: 64,
        result_bytes: 4 * 1024 * 1024,
        result_entries: 128,
        work_delta_bytes: kata_types::execution_contract::CAPSULE_WORK_DELTA_BYTES,
        work_delta_entries: kata_types::execution_contract::CAPSULE_WORK_DELTA_ENTRIES,
    }
}

fn test_environment() -> NixEnvironmentManifest {
    NixEnvironmentManifest::new(
        "build-cache-test-busybox",
        PlatformRef::new("x86_64-linux", test_hash(11)),
        Provenance::StorePaths {
            nixpkgs_attribute: "nixpkgs#pkgsStatic.busybox".into(),
        },
        vec![StorePath::new(TEST_BUSYBOX).unwrap()],
        vec![ClosureEntry {
            store_path: StorePath::new(TEST_BUSYBOX).unwrap(),
            nar_hash: TEST_BUSYBOX_NAR_HASH.into(),
            nar_size: TEST_BUSYBOX_NAR_SIZE,
            references: vec![],
            ca: None,
        }],
        vec![GuestPath::new(format!("{TEST_BUSYBOX}/bin")).unwrap()],
        IntegrityPolicy {
            verify: NarVerification::NarHashAndSignatures,
            sigs_needed: 1,
            required_signers: vec!["cache.nixos.org-1".into()],
            allow_unsigned_content_addressed: false,
            verify_contents_at_declare: false,
        },
        ArtifactPrivacy::Public,
        RetentionIntent {
            class: RetentionClass::Cache,
        },
        "nix-store --realise",
    )
    .unwrap()
}

fn offline_capsule(build_cache: Option<BuildCachePolicy>) -> Capsule {
    let base = Capsule::new(
        OccurrenceId(test_hash(1)),
        PreparedActionId(test_hash(2)),
        EnvironmentId(test_hash(3)),
        PlatformRef::new("x86_64-linux", test_hash(11)).id(),
        vec![
            GuestMapping {
                artifact: ArtifactId(test_hash(5)),
                guest_path: GuestPath::new("/work").unwrap(),
                access: GuestAccess::ReadWrite,
            },
            GuestMapping {
                artifact: ArtifactId(test_hash(6)),
                guest_path: GuestPath::new("/out").unwrap(),
                access: GuestAccess::ReadWrite,
            },
            GuestMapping {
                artifact: ArtifactId(test_hash(7)),
                guest_path: GuestPath::new("/tmp").unwrap(),
                access: GuestAccess::ReadWrite,
            },
            GuestMapping {
                artifact: ArtifactId(test_hash(8)),
                guest_path: GuestPath::new(TEST_BUSYBOX).unwrap(),
                access: GuestAccess::ReadOnly,
            },
        ],
        CapsuleProcess::Command {
            argv: vec![SmolStr::new("sh"), SmolStr::new("-c"), SmolStr::new("true")],
        },
        CapsuleNetwork::Offline,
        None,
        test_budgets(),
        None,
    )
    .unwrap();
    match build_cache {
        Some(policy) => base.with_build_cache(policy),
        None => base,
    }
}

/// Send a raw HTTP/1.1 request over TCP without client-side URI normalization
/// so path traversal, percent-encoding, and CONNECT probes reach the proxy verbatim.
async fn send_raw_http(addr: std::net::SocketAddr, raw_request: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(raw_request.as_bytes()).await.unwrap();
    stream.shutdown().await.unwrap();
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.unwrap();
    let text = String::from_utf8_lossy(&resp).into_owned();
    let status = text
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or_else(|| panic!("malformed HTTP response: {text:?}"));
    (status, text)
}

/// Count regular files and total bytes beneath `dir` directly from the host filesystem.
fn walk_files(dir: &Path) -> (usize, u64) {
    if !dir.exists() {
        return (0, 0);
    }
    let mut count = 0usize;
    let mut bytes = 0u64;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        for entry in std::fs::read_dir(&cur).unwrap() {
            let entry = entry.unwrap();
            let meta = entry.metadata().unwrap();
            if meta.is_dir() {
                stack.push(entry.path());
            } else if meta.is_file() {
                count += 1;
                bytes += meta.len();
            }
        }
    }
    (count, bytes)
}

// ─── 1. Adversarial: ReadOnly permit enforcement ─────────────────────────────

#[tokio::test]
async fn readonly_stage_refuses_all_mutations_and_leaves_store_untouched() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(LocalBuildCacheStore::new(dir.path()).unwrap());
    let policy = BuildCachePolicy::read_only("adversarial-ro").unwrap();
    let capsule = offline_capsule(Some(policy));
    let bridge = BuildCacheBridge::for_capsule(&capsule, Some(store.clone()))
        .await
        .unwrap();

    assert!(bridge.is_active());
    let base = bridge.endpoint_url().unwrap().to_owned();
    let env_map: HashMap<&str, String> = bridge.guest_env_pairs().into_iter().collect();
    assert_eq!(env_map.get(KATA_BUILD_CACHE_URL_ENV), Some(&base));
    assert_eq!(
        env_map.get(SCCACHE_WEBDAV_ENDPOINT_ENV),
        Some(&format!("{base}/webdav"))
    );
    assert_eq!(
        env_map.get(SCCACHE_WEBDAV_RW_MODE_ENV).map(String::as_str),
        Some("READ_ONLY")
    );

    let client = http_client();
    let body = b"unauthorized-write".to_vec();
    let sha = sha256_hex(&body);
    let mkcol = reqwest::Method::from_bytes(b"MKCOL").unwrap();

    assert_eq!(
        client
            .put(format!("{base}/cas/{sha}"))
            .body(body.clone())
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::FORBIDDEN
    );
    assert_eq!(
        client
            .put(format!("{base}/ac/{sha}"))
            .body(body.clone())
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::FORBIDDEN
    );
    assert_eq!(
        client
            .put(format!("{base}/webdav/a/b/c"))
            .body(body.clone())
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::FORBIDDEN
    );
    assert_eq!(
        client
            .put(format!("{base}/kv/key-1"))
            .body(body)
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::FORBIDDEN
    );
    assert_eq!(
        client
            .request(mkcol, format!("{base}/webdav/dir/"))
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::FORBIDDEN
    );

    let metrics = bridge.shutdown().await.unwrap();
    assert_eq!(metrics.refused_writes, 5);
    assert_eq!(metrics.puts, 0);
    assert_eq!(metrics.bytes_written, 0);

    // Independent filesystem observer: zero files persisted anywhere under cache_root.
    let (file_count, total_bytes) = walk_files(&dir.path().join("build-cache"));
    assert_eq!(file_count, 0);
    assert_eq!(total_bytes, 0);
}

// ─── 2. Adversarial: CAS digest verification on PUT and GET ──────────────────

#[tokio::test]
async fn cas_hash_mismatch_on_put_and_corrupt_backend_blob_on_get_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(LocalBuildCacheStore::new(dir.path()).unwrap());
    let policy = BuildCachePolicy::read_write("cas-integrity").unwrap();
    let capsule = offline_capsule(Some(policy));
    let bridge = BuildCacheBridge::for_capsule(&capsule, Some(store.clone()))
        .await
        .unwrap();
    let base = bridge.endpoint_url().unwrap().to_owned();
    let client = http_client();

    let payload = b"legitimate-compiler-object".to_vec();
    let real_sha = sha256_hex(&payload);
    let spoofed_sha = sha256_hex(b"spoofed-content");

    // Poisoned PUT -> 400 Bad Request, zero store writes.
    assert_eq!(
        client
            .put(format!("{base}/cas/{spoofed_sha}"))
            .body(payload.clone())
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::BAD_REQUEST
    );
    let spoofed_key =
        BuildCacheKey::new("cas-integrity", BuildCacheNamespace::Cas, &spoofed_sha).unwrap();
    assert!(!store.object_path(&spoofed_key).exists());

    // Authentic PUT -> 200 OK, GET -> 200 OK.
    assert_eq!(
        client
            .put(format!("{base}/cas/{real_sha}"))
            .body(payload.clone())
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::OK
    );
    assert_eq!(
        client
            .get(format!("{base}/cas/{real_sha}"))
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap()
            .as_ref(),
        payload.as_slice()
    );

    // Corrupt the backing file directly on disk -> GET MUST fail with 502 Bad Gateway.
    let real_key =
        BuildCacheKey::new("cas-integrity", BuildCacheNamespace::Cas, &real_sha).unwrap();
    let blob_path = store.object_path(&real_key);
    let mut corrupted = std::fs::read(&blob_path).unwrap();
    corrupted[0] ^= 0x55;
    std::fs::write(&blob_path, corrupted).unwrap();

    assert_eq!(
        client
            .get(format!("{base}/cas/{real_sha}"))
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::BAD_GATEWAY
    );

    let metrics = bridge.shutdown().await.unwrap();
    assert_eq!(metrics.puts, 1);
    assert_eq!(metrics.hits, 1);
    assert_eq!(metrics.corrupt_reads, 1);
    assert_eq!(metrics.bad_requests, 1);
}

// ─── 3. Adversarial: Path traversal, bad keys, and CONNECT/egress abuse ──────

#[tokio::test]
async fn path_traversal_bad_keys_and_egress_abuse_are_refused_over_raw_wire() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(LocalBuildCacheStore::new(dir.path()).unwrap());
    let policy = BuildCachePolicy::read_write("sec-paths").unwrap();
    let capsule = offline_capsule(Some(policy));
    let bridge = BuildCacheBridge::for_capsule(&capsule, Some(store))
        .await
        .unwrap();
    let addr: std::net::SocketAddr = bridge
        .endpoint_url()
        .unwrap()
        .strip_prefix("http://")
        .unwrap()
        .parse()
        .unwrap();

    let overlong = format!("/webdav/{}", "a".repeat(257));
    let uppercase_cas = format!("/cas/{}", "A".repeat(64));
    let traversal_cases = [
        "/webdav/../../etc/passwd",
        "/webdav/%2e%2e/%2e%2e/etc/passwd",
        "/webdav/a/b/../../../etc/shadow",
        "/webdav/foo%2f..%2fbar",
        "/webdav/foo%00bar",
        "/webdav/foo%0abar",
        "/webdav//leading-double-slash",
        "/kv/../escape",
        "/kv/a/./b",
        "/cas/not-hex",
        uppercase_cas.as_str(),
        overlong.as_str(),
    ];

    for path in traversal_cases {
        let req = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
        let (status, body) = send_raw_http(addr, &req).await;
        assert_eq!(
            status, 400,
            "path `{path}` must be refused with 400, got {status}: {body}"
        );
    }

    // MKCOL and PROPFIND traversal also refused with 400.
    let mkcol_traversal = format!(
        "MKCOL /webdav/../../tmp/pwn/ HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
    );
    let (mkcol_status, _) = send_raw_http(addr, &mkcol_traversal).await;
    assert_eq!(mkcol_status, 400);

    let propfind_traversal = format!(
        "PROPFIND /webdav/../../etc/ HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
    );
    let (propfind_status, _) = send_raw_http(addr, &propfind_traversal).await;
    assert_eq!(propfind_status, 400);

    // Empty-segment `/webdav//` MUST be refused with 400 on both MKCOL and PROPFIND.
    let mkcol_double =
        format!("MKCOL /webdav// HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    assert_eq!(send_raw_http(addr, &mkcol_double).await.0, 400);
    let propfind_double =
        format!("PROPFIND /webdav// HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    assert_eq!(send_raw_http(addr, &propfind_double).await.0, 400);

    // CONNECT egress tunnel attempt MUST be refused (405 Method Not Allowed).
    let connect_req =
        "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nConnection: close\r\n\r\n";
    let (connect_status, _) = send_raw_http(addr, connect_req).await;
    assert_eq!(connect_status, 405);

    // Absolute-form forward-proxy request MUST be refused (400 Bad Request).
    let abs_req =
        "GET http://example.com/secret HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n";
    let (abs_status, _) = send_raw_http(addr, abs_req).await;
    assert_eq!(abs_status, 400);

    let metrics = bridge.shutdown().await.unwrap();
    assert_eq!(metrics.puts, 0);
    assert_eq!(metrics.hits, 0);
    assert!(metrics.bad_requests >= traversal_cases.len() as u64 + 3);
}

// ─── 4. Adversarial: Oversized PUT (Content-Length + chunked) & atomic budget ─

#[tokio::test]
async fn oversized_put_streaming_chunked_and_concurrent_write_budget_enforced() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(LocalBuildCacheStore::new(dir.path()).unwrap());
    // Max single object: 64 bytes; cumulative attempt write budget: 160 bytes (4 x 40 B).
    let policy = BuildCachePolicy::new("budget-race", BuildCacheMode::ReadWrite, 64, 160).unwrap();
    let capsule = offline_capsule(Some(policy));
    let bridge = BuildCacheBridge::for_capsule(&capsule, Some(store))
        .await
        .unwrap();
    let base = bridge.endpoint_url().unwrap().to_owned();
    let addr: std::net::SocketAddr = base.strip_prefix("http://").unwrap().parse().unwrap();
    let client = http_client();

    // 4a. Oversized Content-Length (65 > 64) rejected with 413 immediately.
    assert_eq!(
        client
            .put(format!("{base}/kv/too-big-cl"))
            .body(vec![b'z'; 65])
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::PAYLOAD_TOO_LARGE
    );

    // 4b. Chunked Transfer-Encoding (no Content-Length) exceeding 64 bytes rejected mid-stream with 413.
    let chunk_32 = "a".repeat(32);
    let chunked_req = format!(
        "PUT /kv/too-big-chunked HTTP/1.1\r\n\
         Host: {addr}\r\n\
         Transfer-Encoding: chunked\r\n\
         Connection: close\r\n\r\n\
         20\r\n{chunk_32}\r\n\
         20\r\n{chunk_32}\r\n\
         20\r\n{chunk_32}\r\n\
         0\r\n\r\n"
    );
    let (chunked_status, _) = send_raw_http(addr, &chunked_req).await;
    assert_eq!(chunked_status, 413);

    // Confirm neither rejected write created any file on disk.
    assert_eq!(walk_files(&dir.path().join("build-cache")), (0, 0));

    // 4c. 8 concurrent 40-byte PUTs racing against a 160-byte cumulative attempt budget.
    let mut handles = Vec::new();
    for i in 0..8u8 {
        let client = client.clone();
        let url = format!("{base}/kv/concurrent-{i}");
        handles.push(tokio::spawn(async move {
            client
                .put(url)
                .body(vec![b'0' + i; 40])
                .send()
                .await
                .unwrap()
                .status()
        }));
    }
    let mut ok_count = 0usize;
    let mut too_large_count = 0usize;
    for h in handles {
        match h.await.unwrap() {
            reqwest::StatusCode::OK => ok_count += 1,
            reqwest::StatusCode::PAYLOAD_TOO_LARGE => too_large_count += 1,
            other => panic!("unexpected status in budget race: {other}"),
        }
    }
    assert_eq!(ok_count, 4, "exactly 4x40=160 bytes may commit");
    assert_eq!(
        too_large_count, 4,
        "excess 4 concurrent writes must get 413"
    );

    let metrics = bridge.shutdown().await.unwrap();
    assert_eq!(metrics.puts, 4);
    assert_eq!(metrics.bytes_written, 160);
    assert_eq!(metrics.refused_writes, 6); // 2 oversized + 4 budget exceeded

    // Independent filesystem check: exact 4 blobs totaling 160 bytes.
    assert_eq!(walk_files(&dir.path().join("build-cache")), (4, 160));
}

// ─── 5. No-permit isolation + OCI bundle two-halves agreement ────────────────

#[tokio::test]
async fn unpermitted_capsule_has_no_proxy_no_env_and_oci_bundle_enforces_agreement() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(LocalBuildCacheStore::new(dir.path()).unwrap());

    // Capsule with build_cache: None -> inert bridge, zero env vars, zero listener.
    let unpermitted = offline_capsule(None);
    let bridge = BuildCacheBridge::for_capsule(&unpermitted, Some(store.clone()))
        .await
        .unwrap();
    assert!(!bridge.is_active());
    assert!(bridge.endpoint_url().is_none());
    assert!(bridge.webdav_endpoint().is_none());
    assert!(bridge.guest_env().is_empty());
    assert!(bridge.guest_env_pairs().is_empty());
    assert!(bridge.shutdown().await.is_none());

    // Capsule with build_cache: Some(_) but no store -> fails closed.
    let permitted = offline_capsule(Some(BuildCachePolicy::read_only("ci-cache").unwrap()));
    let err = BuildCacheBridge::for_capsule(&permitted, None)
        .await
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("build_cache_store_unconfigured"),
        "expected fail-closed refusal, got: {err}"
    );

    // OCI bundle rendering agreement check.
    let attempt_root = dir.path().join("attempt-oci");
    std::fs::create_dir_all(&attempt_root).unwrap();
    let env_manifest = test_environment();
    let containment = AttemptContainment::new(
        PathBuf::from("/sys/fs/cgroup/kata.test/kata.provider.youki.1/kata.oci.kata-bc"),
        attempt_root.join("oci"),
    )
    .unwrap();
    let hook = PinnedRuntime {
        store_path: "/nix/store/00000000000000000000000000000000-kata-oci-hook".to_owned(),
        sha256: "a".repeat(64),
    };

    // Unpermitted capsule + no build_cache plumbing -> succeeds with LoopbackOnly,
    // 1 hook (`loopback-up`), and zero build-cache env vars.
    let base_mounts = BundleMounts::under(&attempt_root, 16 * 1024 * 1024).unwrap();
    let plain_plan = spec_for_as(
        &unpermitted,
        &env_manifest,
        &base_mounts,
        &containment,
        NetPolicy::Offline,
        &hook,
        1000,
        1000,
    )
    .unwrap();
    assert_eq!(plain_plan.hooks.mode, OciHookMode::LoopbackOnly);
    let plain_spec: serde_json::Value = serde_json::from_str(&plain_plan.config_json).unwrap();
    let plain_hooks = plain_spec["hooks"]["createContainer"].as_array().unwrap();
    assert_eq!(
        plain_hooks.len(),
        1,
        "Offline without build_cache has only loopback-up"
    );
    assert!(!plain_plan.config_json.contains(KATA_BUILD_CACHE_URL_ENV));
    assert!(!plain_plan.config_json.contains(SCCACHE_WEBDAV_ENDPOINT_ENV));

    let handoff_sock = attempt_root.join("build-cache").join("handoff.sock");
    let reader_plumbing = BuildCachePlumbing::loopback_handoff(
        handoff_sock.clone(),
        BUILD_CACHE_GUEST_PORT,
        BuildCacheMode::ReadOnly,
    )
    .unwrap();

    // Unpermitted capsule + build_cache plumbing -> REFUSED.
    let bad_mounts = base_mounts
        .clone()
        .with_build_cache(reader_plumbing.clone());
    assert!(
        spec_for_as(
            &unpermitted,
            &env_manifest,
            &bad_mounts,
            &containment,
            NetPolicy::Offline,
            &hook,
            1000,
            1000,
        )
        .is_err()
    );

    // Permitted capsule + loopback plumbing WITHOUT SCM_RIGHTS handoff_socket -> REFUSED
    // (an Offline container without a `hand-listener` hook would have no loopback listener).
    let no_handoff_plumbing =
        BuildCachePlumbing::loopback(BUILD_CACHE_GUEST_PORT, BuildCacheMode::ReadOnly).unwrap();
    let no_handoff_mounts = base_mounts.clone().with_build_cache(no_handoff_plumbing);
    assert!(
        spec_for_as(
            &permitted,
            &env_manifest,
            &no_handoff_mounts,
            &containment,
            NetPolicy::Offline,
            &hook,
            1000,
            1000,
        )
        .is_err()
    );

    // Permitted ReadOnly capsule + ReadWrite plumbing -> REFUSED (mode mismatch).
    let writer_plumbing = BuildCachePlumbing::loopback_handoff(
        handoff_sock.clone(),
        BUILD_CACHE_GUEST_PORT,
        BuildCacheMode::ReadWrite,
    )
    .unwrap();
    let mismatch_mounts = base_mounts.clone().with_build_cache(writer_plumbing);
    assert!(
        spec_for_as(
            &permitted,
            &env_manifest,
            &mismatch_mounts,
            &containment,
            NetPolicy::Offline,
            &hook,
            1000,
            1000,
        )
        .is_err()
    );

    // Combining Egress + build_cache on one OCI container -> REFUSED fail-closed
    // (kata-provider-youki v12 authorizes at most one `hand-listener` hook).
    let egress_capsule = Capsule::new(
        OccurrenceId(test_hash(1)),
        PreparedActionId(test_hash(2)),
        EnvironmentId(test_hash(3)),
        PlatformRef::new("x86_64-linux", test_hash(11)).id(),
        permitted.inputs().to_vec(),
        permitted.process().clone(),
        CapsuleNetwork::Egress {
            allowlist: std::collections::BTreeSet::from([
                EgressAuthority::new("crates.io", 443).unwrap()
            ]),
        },
        None,
        test_budgets(),
        None,
    )
    .unwrap()
    .with_build_cache(BuildCachePolicy::read_only("ci-cache").unwrap());
    let egress_plumbing = kata_worker::egress_proxy::EgressPlumbing::loopback(
        attempt_root.join("egress").join("handoff.sock"),
        19_200,
    )
    .unwrap();
    let both_mounts = base_mounts
        .clone()
        .with_egress(egress_plumbing)
        .with_build_cache(reader_plumbing.clone());
    assert!(
        spec_for_as(
            &egress_capsule,
            &env_manifest,
            &both_mounts,
            &containment,
            NetPolicy::Offline,
            &hook,
            1000,
            1000,
        )
        .is_err()
    );

    // Permitted Offline ReadOnly capsule + matching ReadOnly loopback_handoff plumbing ->
    // SUCCEEDS with Offline netns, `LoopbackAndEgress` hook plan, exact `hand-listener`
    // createContainer entry, build-cache env vars, and ZERO internet egress proxy env!
    let good_mounts = base_mounts.with_build_cache(reader_plumbing);
    let cached_plan = spec_for_as(
        &permitted,
        &env_manifest,
        &good_mounts,
        &containment,
        NetPolicy::Offline,
        &hook,
        1000,
        1000,
    )
    .unwrap();
    assert_eq!(cached_plan.hooks.mode, OciHookMode::LoopbackAndEgress);
    let cached_spec: serde_json::Value = serde_json::from_str(&cached_plan.config_json).unwrap();
    let hooks = cached_spec["hooks"]["createContainer"].as_array().unwrap();
    assert_eq!(hooks.len(), 2, "must emit loopback-up + hand-listener");
    assert_eq!(
        hooks[0]["args"],
        serde_json::json!([hook.store_path, "loopback-up"])
    );
    assert_eq!(
        hooks[1]["args"],
        serde_json::json!([
            hook.store_path,
            "hand-listener",
            "--port",
            BUILD_CACHE_GUEST_PORT.to_string(),
            "--to",
            handoff_sock.to_string_lossy(),
        ])
    );

    let cached_json = cached_plan.config_json;
    assert!(cached_json.contains(&format!(
        "{KATA_BUILD_CACHE_URL_ENV}=http://127.0.0.1:{BUILD_CACHE_GUEST_PORT}"
    )));
    assert!(cached_json.contains(&format!(
        "{SCCACHE_WEBDAV_ENDPOINT_ENV}=http://127.0.0.1:{BUILD_CACHE_GUEST_PORT}/webdav"
    )));
    assert!(cached_json.contains(&format!("{SCCACHE_WEBDAV_RW_MODE_ENV}=READ_ONLY")));
    assert!(
        !cached_json.contains("HTTP_PROXY="),
        "offline build-cache capsule must have ZERO internet egress proxy env"
    );
}

// ─── 6. SCM_RIGHTS handoff, Unix socket bridge, and cross-scope isolation ────

#[tokio::test]
async fn scm_rights_handoff_unix_bridge_and_scope_isolation() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(LocalBuildCacheStore::new(dir.path()).unwrap());

    // 6a. Real SCM_RIGHTS listener handoff (same protocol as kata-oci-hook hand-listener).
    let guest_listener = StdTcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).unwrap();
    let guest_port = guest_listener.local_addr().unwrap().port();
    let attempt_root = dir.path().join("attempt-handoff");
    let receiver = egress_handoff::bind_build_cache_handoff(&attempt_root, guest_port).unwrap();
    let handoff_sock = attempt_root.join("build-cache").join("handoff.sock");

    let sender = std::thread::spawn(move || {
        let addr = kata_transport::unix_socket::UnixSocketAddress::resolve(&handoff_sock).unwrap();
        let mut ch = StdUnixStream::connect(addr.as_path()).unwrap();
        let mut space = [MaybeUninit::uninit(); cmsg_space!(ScmRights(1))];
        let mut ancillary = SendAncillaryBuffer::new(&mut space);
        let fds = [guest_listener.as_fd()];
        assert!(ancillary.push(SendAncillaryMessage::ScmRights(&fds)));
        sendmsg(
            &ch,
            &[IoSlice::new(b"F")],
            &mut ancillary,
            SendFlags::empty(),
        )
        .unwrap();
        let mut ack = [0u8; 1];
        std::io::Read::read_exact(&mut ch, &mut ack).unwrap();
        assert_eq!(ack[0], b'A');
    });

    let handoff = receiver.receive().await.unwrap();
    sender.join().unwrap();

    let capsule_a = offline_capsule(Some(BuildCachePolicy::read_write("scope-alpha").unwrap()));
    let bridge_a =
        BuildCacheBridge::for_capsule_on_handoff(&capsule_a, handoff, store.clone()).unwrap();
    let base_a = bridge_a.endpoint_url().unwrap().to_owned();
    let client = http_client();

    assert_eq!(
        client
            .put(format!("{base_a}/kv/shared-name"))
            .body("alpha-secret")
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::OK
    );

    // Scope isolation: scope-beta over the same store cannot see scope-alpha's entry.
    let capsule_b = offline_capsule(Some(BuildCachePolicy::read_only("scope-beta").unwrap()));
    let bridge_b = BuildCacheBridge::for_capsule(&capsule_b, Some(store.clone()))
        .await
        .unwrap();
    let base_b = bridge_b.endpoint_url().unwrap().to_owned();
    assert_eq!(
        client
            .get(format!("{base_b}/kv/shared-name"))
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::NOT_FOUND
    );

    // 6b. Unix socket bridge serves HTTP/1.1 over AF_UNIX and cleans up socket on shutdown.
    let unix_sock = dir.path().join("cache.sock");
    let unix_bridge =
        BuildCacheBridge::for_capsule_unix(&capsule_a, &unix_sock, Some(store.clone())).unwrap();
    assert!(unix_bridge.is_active());
    assert!(unix_sock.exists());

    let uaddr = kata_transport::unix_socket::UnixSocketAddress::resolve(&unix_sock).unwrap();
    let mut ustream = UnixStream::connect(uaddr.as_path()).await.unwrap();
    ustream
        .write_all(b"GET /kv/shared-name HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut uresp = Vec::new();
    ustream.read_to_end(&mut uresp).await.unwrap();
    let utext = String::from_utf8_lossy(&uresp);
    assert!(utext.starts_with("HTTP/1.1 200 OK"), "got: {utext}");
    assert!(utext.ends_with("alpha-secret"), "got: {utext}");

    let _ = unix_bridge.shutdown().await;
    assert!(
        !unix_sock.exists(),
        "unix socket must be removed on shutdown"
    );
    let _ = bridge_b.shutdown().await;
    let _ = bridge_a.shutdown().await;
}

// ─── 7. Real R2 SigV4 backend through BuildCacheBridge ───────────────────────

const R2_BUCKET: &str = "kata-bc-r2";
const R2_REGION: &str = "auto";
const R2_AK: &str = "kata-r2-access";
const R2_SK: &str = "kata-r2-secret";

#[derive(Default)]
struct MockR2Bucket {
    objects: Mutex<HashMap<String, Vec<u8>>>,
    put_count: Mutex<u64>,
}

fn headers_btree(headers: &HeaderMap) -> BTreeMap<String, String> {
    headers
        .iter()
        .filter_map(|(k, v)| {
            v.to_str()
                .ok()
                .map(|s| (k.as_str().to_ascii_lowercase(), s.to_owned()))
        })
        .collect()
}

async fn r2_mock_put(
    State(state): State<Arc<MockR2Bucket>>,
    AxumPath((bucket, key)): AxumPath<(String, String)>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let raw_path = format!("/{bucket}/{key}");
    let verified = match verify_presigned_sigv4(
        "PUT",
        &raw_path,
        query.as_deref().unwrap_or(""),
        &headers_btree(&headers),
        R2_AK,
        R2_SK,
        R2_REGION,
        Utc::now(),
    ) {
        Ok(v) => v,
        Err(err) => return (StatusCode::FORBIDDEN, err.to_string()).into_response(),
    };
    if bucket != R2_BUCKET {
        return StatusCode::NOT_FOUND.into_response();
    }
    if verified.signed_payload_sha256.as_deref() != Some(sha256_hex(body.as_ref()).as_str()) {
        return (StatusCode::BAD_REQUEST, "XAmzContentSHA256Mismatch").into_response();
    }
    *state.put_count.lock() += 1;
    state.objects.lock().insert(key, body.to_vec());
    StatusCode::OK.into_response()
}

async fn r2_mock_get(
    State(state): State<Arc<MockR2Bucket>>,
    AxumPath((bucket, key)): AxumPath<(String, String)>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let raw_path = format!("/{bucket}/{key}");
    if let Err(err) = verify_presigned_sigv4(
        "GET",
        &raw_path,
        query.as_deref().unwrap_or(""),
        &headers_btree(&headers),
        R2_AK,
        R2_SK,
        R2_REGION,
        Utc::now(),
    ) {
        return (StatusCode::FORBIDDEN, err.to_string()).into_response();
    }
    match state.objects.lock().get(&key).cloned() {
        Some(bytes) => (
            StatusCode::OK,
            [(
                axum::http::header::CONTENT_LENGTH,
                HeaderValue::from_str(&bytes.len().to_string()).unwrap(),
            )],
            bytes,
        )
            .into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn r2_mock_head(
    State(state): State<Arc<MockR2Bucket>>,
    AxumPath((bucket, key)): AxumPath<(String, String)>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let raw_path = format!("/{bucket}/{key}");
    if let Err(err) = verify_presigned_sigv4(
        "HEAD",
        &raw_path,
        query.as_deref().unwrap_or(""),
        &headers_btree(&headers),
        R2_AK,
        R2_SK,
        R2_REGION,
        Utc::now(),
    ) {
        return (StatusCode::FORBIDDEN, err.to_string()).into_response();
    }
    match state.objects.lock().get(&key) {
        Some(bytes) => (
            StatusCode::OK,
            [(
                axum::http::header::CONTENT_LENGTH,
                HeaderValue::from_str(&bytes.len().to_string()).unwrap(),
            )],
        )
            .into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

#[tokio::test]
async fn r2_sigv4_backed_proxy_serves_cas_and_webdav_and_enforces_readonly() {
    let bucket = Arc::new(MockR2Bucket::default());
    let app = Router::new()
        .route(
            "/{bucket}/{*key}",
            put(r2_mock_put).get(r2_mock_get).head(r2_mock_head),
        )
        .with_state(Arc::clone(&bucket));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let r2_addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let r2_store: Arc<dyn BuildCacheStore> = Arc::new(
        R2BuildCacheStore::new(R2Config {
            endpoint: format!("http://{r2_addr}"),
            bucket: R2_BUCKET.to_owned(),
            region: R2_REGION.to_owned(),
            access_key_id: R2_AK.to_owned(),
            secret_access_key: R2_SK.to_owned(),
            presign_ttl_secs: 120,
        })
        .unwrap(),
    );

    // Stage 1: ReadWrite populates CAS + WebDAV into mock R2 via SigV4.
    let writer_capsule = offline_capsule(Some(BuildCachePolicy::read_write("r2-proj").unwrap()));
    let writer_bridge = BuildCacheBridge::for_capsule(&writer_capsule, Some(Arc::clone(&r2_store)))
        .await
        .unwrap();
    let writer_url = writer_bridge.endpoint_url().unwrap().to_owned();
    let client = http_client();

    let cas_payload = b"r2-cas-blob-payload".to_vec();
    let cas_sha = sha256_hex(&cas_payload);
    assert_eq!(
        client
            .put(format!("{writer_url}/cas/{cas_sha}"))
            .body(cas_payload.clone())
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::OK
    );
    let mkcol = reqwest::Method::from_bytes(b"MKCOL").unwrap();
    assert_eq!(
        client
            .request(mkcol, format!("{writer_url}/webdav/0/1/"))
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::CREATED
    );
    assert_eq!(
        client
            .put(format!("{writer_url}/webdav/0/1/obj"))
            .body("r2-sccache-obj")
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::CREATED
    );
    let _ = writer_bridge.shutdown().await;

    // External observer on mock R2 confirms exact SigV4-uploaded keys.
    assert_eq!(*bucket.put_count.lock(), 2);
    assert_eq!(
        bucket
            .objects
            .lock()
            .get(&format!("build-cache/r2-proj/cas/{cas_sha}"))
            .cloned(),
        Some(cas_payload.clone())
    );
    assert_eq!(
        bucket
            .objects
            .lock()
            .get("build-cache/r2-proj/webdav/0/1/obj")
            .cloned(),
        Some(b"r2-sccache-obj".to_vec())
    );

    // Stage 2: ReadOnly gets hits from R2 and refuses PUT without ever touching R2.
    let reader_capsule = offline_capsule(Some(BuildCachePolicy::read_only("r2-proj").unwrap()));
    let reader_bridge = BuildCacheBridge::for_capsule(&reader_capsule, Some(r2_store))
        .await
        .unwrap();
    let reader_url = reader_bridge.endpoint_url().unwrap().to_owned();
    assert_eq!(
        client
            .get(format!("{reader_url}/cas/{cas_sha}"))
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap()
            .as_ref(),
        cas_payload.as_slice()
    );
    assert_eq!(
        client
            .get(format!("{reader_url}/webdav/0/1/obj"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
        "r2-sccache-obj"
    );
    assert_eq!(
        client
            .put(format!("{reader_url}/webdav/0/1/evil"))
            .body("blocked")
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::FORBIDDEN
    );
    assert_eq!(
        *bucket.put_count.lock(),
        2,
        "R2 must receive zero PUTs from ReadOnly stage"
    );
    let reader_metrics = reader_bridge.shutdown().await.unwrap();
    assert_eq!(reader_metrics.hits, 2);
    assert_eq!(reader_metrics.misses, 0);
    assert_eq!(reader_metrics.refused_writes, 1);

    server.abort();
}

// ─── 8. Real end-to-end offline `sccache` WebDAV build-cache speedup proof ───

struct SccacheServerGuard {
    sccache: PathBuf,
    uds: PathBuf,
}

impl Drop for SccacheServerGuard {
    fn drop(&mut self) {
        let _ = Command::new(&self.sccache)
            .arg("--stop-server")
            .env("SCCACHE_SERVER_UDS", &self.uds)
            .output();
    }
}

/// Generate a pure-std Rust crate with non-trivial `-C opt-level=2` generic
/// compute so cold compilation takes measurable CPU time while remaining 100%
/// offline and deterministic.
fn write_compute_crate_source(path: &Path, idx: usize) {
    let mut src = String::new();
    src.push_str("#![forbid(unsafe_code)]\n");
    for f in 0..24usize {
        use std::fmt::Write as _;
        let seed = idx * 100 + f + 1;
        let _ = writeln!(
            src,
            "#[inline(never)]\n\
             pub fn kernel_{f}<const N: usize>(input: &[u64; N]) -> [u64; N] {{\n\
                 let mut out = *input;\n\
                 for round in 0..32usize {{\n\
                     for i in 0..N {{\n\
                         let prev = out[(i + N - 1) % N];\n\
                         let next = out[(i + 1) % N];\n\
                         out[i] = out[i]\n\
                             .wrapping_mul(6364136223846793005u64.wrapping_add({seed}u64))\n\
                             .wrapping_add(prev.rotate_left(((round + i) % 63) as u32))\n\
                             ^ next.rotate_right(((round * 3 + i + {seed}) % 63) as u32);\n\
                     }}\n\
                 }}\n\
                 out\n\
             }}\n"
        );
    }
    src.push_str("pub fn checksum(seed: u64) -> u64 {\n");
    src.push_str("    let mut state = [seed, seed ^ 0x1234, seed ^ 0x5678, seed ^ 0x9abc, seed ^ 0xdef0, seed ^ 0x1357, seed ^ 0x2468, seed ^ 0xace0];\n");
    for f in 0..24usize {
        use std::fmt::Write as _;
        let _ = writeln!(src, "    state = kernel_{f}(&state);");
    }
    src.push_str("    state.into_iter().fold(0u64, u64::wrapping_add)\n");
    src.push_str("}\n");
    std::fs::write(path, src).unwrap();
}

/// Compile `sources` with real `sccache rustc` in a strictly isolated offline
/// environment configured ONLY from `bridge.guest_env_pairs()`.
fn compile_all_with_sccache(
    sccache: &Path,
    rustc: &Path,
    uds: &Path,
    bridge: &BuildCacheBridge,
    sources: &[(String, PathBuf)],
    out_dir: &Path,
) -> Duration {
    std::fs::create_dir_all(out_dir).unwrap();
    let _guard = SccacheServerGuard {
        sccache: sccache.to_path_buf(),
        uds: uds.to_path_buf(),
    };

    // Explicitly start isolated sccache server with ONLY our scoped bridge env
    // (skipping startup cache probe write so ReadOnly mode stays clean).
    let mut start = Command::new(sccache);
    start
        .arg("--start-server")
        .env("SCCACHE_SERVER_UDS", uds)
        .env("SCCACHE_SKIP_CACHE_CHECKS", "1")
        .env("SCCACHE_IDLE_TIMEOUT", "60")
        .env_remove("CARGO_INCREMENTAL")
        .env_remove("SCCACHE_DIR")
        .env_remove("SCCACHE_S3_BUCKET")
        .env_remove("SCCACHE_REDIS")
        .env_remove("SCCACHE_MEMCACHED")
        .env_remove("HTTP_PROXY")
        .env_remove("HTTPS_PROXY")
        .env_remove("ALL_PROXY")
        .env_remove("http_proxy")
        .env_remove("https_proxy")
        .env_remove("all_proxy");
    for (k, v) in bridge.guest_env_pairs() {
        start.env(k, v);
    }
    let start_out = start.output().unwrap();
    assert!(
        start_out.status.success(),
        "sccache --start-server failed: stdout={} stderr={}",
        String::from_utf8_lossy(&start_out.stdout),
        String::from_utf8_lossy(&start_out.stderr),
    );

    let started = Instant::now();
    for (crate_name, src_path) in sources {
        let mut cmd = Command::new(sccache);
        cmd.arg(rustc)
            .arg("--edition=2024")
            .arg("--crate-type=rlib")
            .arg("--crate-name")
            .arg(crate_name)
            .arg("--emit=dep-info,metadata,link")
            .arg("-C")
            .arg("opt-level=2")
            .arg("-C")
            .arg("debuginfo=0")
            .arg("-C")
            .arg("metadata=kata-bc-proof")
            .arg("--out-dir")
            .arg(out_dir)
            .arg(src_path)
            .env("SCCACHE_SERVER_UDS", uds)
            .env("SCCACHE_SKIP_CACHE_CHECKS", "1")
            .env_remove("CARGO_INCREMENTAL")
            .env_remove("HTTP_PROXY")
            .env_remove("HTTPS_PROXY")
            .env_remove("ALL_PROXY")
            .env_remove("http_proxy")
            .env_remove("https_proxy")
            .env_remove("all_proxy");
        for (k, v) in bridge.guest_env_pairs() {
            cmd.env(k, v);
        }
        let output = cmd.output().unwrap();
        assert!(
            output.status.success(),
            "sccache rustc failed for {crate_name}: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
    }
    let elapsed = started.elapsed();

    let stats_out = Command::new(sccache)
        .arg("--show-stats")
        .env("SCCACHE_SERVER_UDS", uds)
        .output()
        .unwrap();
    eprintln!(
        "=== sccache stats ({}) ===\n{}",
        bridge.plumbing().map_or("disabled", |p| p.mode().as_tag()),
        String::from_utf8_lossy(&stats_out.stdout)
    );

    elapsed
}

fn find_in_path(program: &str) -> Option<PathBuf> {
    use std::os::unix::fs::PermissionsExt as _;
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let candidate = dir.join(program);
        let Ok(meta) = std::fs::metadata(&candidate) else {
            continue;
        };
        if meta.is_file() && meta.permissions().mode() & 0o111 != 0 {
            return Some(candidate);
        }
    }
    None
}

#[tokio::test]
async fn real_offline_sccache_webdav_build_cache_speedup_proof() {
    let rustc = kata_worker::resolve_in_path("rustc");
    let sccache = find_in_path("sccache");

    let work = tempfile::tempdir().unwrap();
    let cache_dir = work.path().join("cache-store");
    let src_dir = work.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    // Create 6 real non-trivial pure-std Rust crates.
    let mut sources = Vec::new();
    for i in 0..6usize {
        let name = format!("kata_bc_mod_{i}");
        let path = src_dir.join(format!("{name}.rs"));
        write_compute_crate_source(&path, i);
        sources.push((name, path));
    }

    let store = Arc::new(LocalBuildCacheStore::new(&cache_dir).unwrap());

    if let Some(sccache) = sccache {
        // ── Attempt 1: ReadWrite, cold cache, fresh build dir, zero internet ─
        let writer_capsule =
            offline_capsule(Some(BuildCachePolicy::read_write("rust-offline").unwrap()));
        let writer_bridge = BuildCacheBridge::for_capsule(&writer_capsule, Some(store.clone()))
            .await
            .unwrap();
        let out1 = work.path().join("target-attempt-1");
        let uds1 = work.path().join("sccache-1.sock");
        let sources_1 = sources.clone();
        let sccache_1 = sccache.clone();
        let rustc_1 = rustc.clone();
        let out1_c = out1.clone();
        let (elapsed_1, metrics_1) = {
            let bridge_arc = Arc::new(writer_bridge);
            let bridge_for_thread = Arc::clone(&bridge_arc);
            let elapsed = tokio::task::spawn_blocking(move || {
                compile_all_with_sccache(
                    &sccache_1,
                    &rustc_1,
                    &uds1,
                    &bridge_for_thread,
                    &sources_1,
                    &out1_c,
                )
            })
            .await
            .unwrap();
            let bridge = Arc::try_unwrap(bridge_arc).expect("single owner after spawn_blocking");
            let metrics = bridge.shutdown().await.unwrap();
            (elapsed, metrics)
        };

        assert!(
            metrics_1.puts >= sources.len() as u64,
            "attempt 1 (cold ReadWrite) must populate cache for all {} crates, got metrics={metrics_1:?}",
            sources.len()
        );
        assert!(metrics_1.bytes_written > 0);
        assert_eq!(metrics_1.refused_writes, 0);

        let (disk_files, disk_bytes) = walk_files(
            &cache_dir
                .join("build-cache")
                .join("rust-offline")
                .join("webdav"),
        );
        assert!(
            disk_files >= sources.len(),
            "expected >= {} cached blobs on disk, found {disk_files}",
            sources.len()
        );
        assert_eq!(disk_bytes, metrics_1.bytes_written);

        let mut attempt1_outputs = BTreeMap::new();
        for (name, _) in &sources {
            let bytes = std::fs::read(out1.join(format!("lib{name}.rlib"))).unwrap();
            attempt1_outputs.insert(name.clone(), bytes);
        }
        std::fs::remove_dir_all(&out1).unwrap();

        // ── Attempt 2: ReadOnly, fresh clean build dir, brand-new sccache ───
        let reader_capsule =
            offline_capsule(Some(BuildCachePolicy::read_only("rust-offline").unwrap()));
        let reader_bridge = BuildCacheBridge::for_capsule(&reader_capsule, Some(store))
            .await
            .unwrap();
        let out2 = work.path().join("target-attempt-2");
        let uds2 = work.path().join("sccache-2.sock");
        let sources_2 = sources.clone();
        let out2_c = out2.clone();
        let (elapsed_2, metrics_2) = {
            let bridge_arc = Arc::new(reader_bridge);
            let bridge_for_thread = Arc::clone(&bridge_arc);
            let elapsed = tokio::task::spawn_blocking(move || {
                compile_all_with_sccache(
                    &sccache,
                    &rustc,
                    &uds2,
                    &bridge_for_thread,
                    &sources_2,
                    &out2_c,
                )
            })
            .await
            .unwrap();
            let bridge = Arc::try_unwrap(bridge_arc).expect("single owner after spawn_blocking");
            let metrics = bridge.shutdown().await.unwrap();
            (elapsed, metrics)
        };

        assert!(
            metrics_2.hits >= sources.len() as u64,
            "attempt 2 (warm ReadOnly) must hit cache for all {} crates, got metrics={metrics_2:?}",
            sources.len()
        );
        assert_eq!(
            metrics_2.misses, 0,
            "attempt 2 must have ZERO cache misses, got metrics={metrics_2:?}"
        );
        assert_eq!(metrics_2.puts, 0);
        assert_eq!(metrics_2.bytes_written, 0);
        assert_eq!(metrics_2.refused_writes, 0);
        assert_eq!(metrics_2.bytes_read, metrics_1.bytes_written);

        for (name, expected_bytes) in &attempt1_outputs {
            let actual_bytes = std::fs::read(out2.join(format!("lib{name}.rlib"))).unwrap();
            assert_eq!(
                actual_bytes, *expected_bytes,
                "compiled rlib `{name}` from ReadOnly cache hit must be byte-identical to attempt 1"
            );
        }

        let speedup = elapsed_1.as_secs_f64() / elapsed_2.as_secs_f64().max(1e-6);
        eprintln!(
            "BUILD CACHE SPEEDUP PROOF (sccache WebDAV): cold_rw={:.3}s warm_ro={:.3}s speedup={:.2}x \
             (attempt1: puts={} bytes_written={}, attempt2: hits={} misses={} bytes_read={})",
            elapsed_1.as_secs_f64(),
            elapsed_2.as_secs_f64(),
            speedup,
            metrics_1.puts,
            metrics_1.bytes_written,
            metrics_2.hits,
            metrics_2.misses,
            metrics_2.bytes_read,
        );
        assert!(
            elapsed_2 < elapsed_1,
            "warm ReadOnly build ({elapsed_2:?}) must be faster than cold ReadWrite build ({elapsed_1:?})"
        );
    } else {
        // Fallback when running in a stripped Nix sandbox lacking `sccache`:
        // still compiles all 6 real Rust crates with `rustc` and caches via
        // the WebDAV protocol (`MKCOL` + `PROPFIND` + `PUT` + `GET`).
        run_rustc_cas_ac_speedup_proof(&rustc, &sources, work.path(), store).await;
    }
}

/// Real offline `rustc` + Bazel/REAPI `/cas` + `/ac` build-cache speedup proof
/// (runs on every host with zero external tools beyond `rustc`).
async fn run_rustc_cas_ac_speedup_proof(
    rustc: &Path,
    sources: &[(String, PathBuf)],
    work: &Path,
    store: Arc<LocalBuildCacheStore>,
) {
    let client = http_client();
    let rustc_ver = Command::new(rustc).arg("--version").output().unwrap();
    let ver_bytes = rustc_ver.stdout;

    // Attempt 1 (ReadWrite, cold cache).
    let writer_capsule =
        offline_capsule(Some(BuildCachePolicy::read_write("reapi-offline").unwrap()));
    let writer_bridge = BuildCacheBridge::for_capsule(&writer_capsule, Some(store.clone()))
        .await
        .unwrap();
    let writer_url = writer_bridge.endpoint_url().unwrap().to_owned();
    let out1 = work.join("reapi-target-1");
    std::fs::create_dir_all(&out1).unwrap();

    let mut attempt1_outputs = BTreeMap::new();
    let start_1 = Instant::now();
    for (name, src_path) in sources {
        let src_bytes = std::fs::read(src_path).unwrap();
        let mut action_input = Vec::new();
        action_input.extend_from_slice(&ver_bytes);
        action_input.extend_from_slice(name.as_bytes());
        action_input.extend_from_slice(&src_bytes);
        let action_key = sha256_hex(&action_input);

        let ac_resp = client
            .get(format!("{writer_url}/ac/{action_key}"))
            .send()
            .await
            .unwrap();
        assert_eq!(ac_resp.status(), reqwest::StatusCode::NOT_FOUND);

        let status = Command::new(rustc)
            .arg("--edition=2024")
            .arg("--crate-type=rlib")
            .arg("--crate-name")
            .arg(name)
            .arg("-C")
            .arg("opt-level=2")
            .arg("-C")
            .arg("debuginfo=0")
            .arg("--out-dir")
            .arg(&out1)
            .arg(src_path)
            .status()
            .unwrap();
        assert!(status.success());

        let rlib = std::fs::read(out1.join(format!("lib{name}.rlib"))).unwrap();
        let blob_sha = sha256_hex(&rlib);
        assert_eq!(
            client
                .put(format!("{writer_url}/cas/{blob_sha}"))
                .body(rlib.clone())
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::OK
        );
        assert_eq!(
            client
                .put(format!("{writer_url}/ac/{action_key}"))
                .body(blob_sha)
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::OK
        );
        attempt1_outputs.insert(name.clone(), rlib);
    }
    let elapsed_1 = start_1.elapsed();
    let metrics_1 = writer_bridge.shutdown().await.unwrap();
    assert_eq!(metrics_1.puts, (sources.len() * 2) as u64);
    assert_eq!(metrics_1.misses, sources.len() as u64);
    std::fs::remove_dir_all(&out1).unwrap();

    // Attempt 2 (ReadOnly, fresh clean dir, zero `rustc` invocations).
    let reader_capsule =
        offline_capsule(Some(BuildCachePolicy::read_only("reapi-offline").unwrap()));
    let reader_bridge = BuildCacheBridge::for_capsule(&reader_capsule, Some(store))
        .await
        .unwrap();
    let reader_url = reader_bridge.endpoint_url().unwrap().to_owned();
    let out2 = work.join("reapi-target-2");
    std::fs::create_dir_all(&out2).unwrap();

    let start_2 = Instant::now();
    for (name, src_path) in sources {
        let src_bytes = std::fs::read(src_path).unwrap();
        let mut action_input = Vec::new();
        action_input.extend_from_slice(&ver_bytes);
        action_input.extend_from_slice(name.as_bytes());
        action_input.extend_from_slice(&src_bytes);
        let action_key = sha256_hex(&action_input);

        let ac_resp = client
            .get(format!("{reader_url}/ac/{action_key}"))
            .send()
            .await
            .unwrap();
        assert_eq!(ac_resp.status(), reqwest::StatusCode::OK);
        let blob_sha = ac_resp.text().await.unwrap();

        let cas_resp = client
            .get(format!("{reader_url}/cas/{blob_sha}"))
            .send()
            .await
            .unwrap();
        assert_eq!(cas_resp.status(), reqwest::StatusCode::OK);
        let rlib = cas_resp.bytes().await.unwrap().to_vec();
        std::fs::write(out2.join(format!("lib{name}.rlib")), &rlib).unwrap();
    }
    let elapsed_2 = start_2.elapsed();
    let metrics_2 = reader_bridge.shutdown().await.unwrap();

    assert_eq!(metrics_2.hits, (sources.len() * 2) as u64);
    assert_eq!(metrics_2.misses, 0);
    assert_eq!(metrics_2.puts, 0);
    assert_eq!(metrics_2.refused_writes, 0);
    assert_eq!(metrics_2.bytes_read, metrics_1.bytes_written);

    for (name, expected) in &attempt1_outputs {
        let actual = std::fs::read(out2.join(format!("lib{name}.rlib"))).unwrap();
        assert_eq!(actual, *expected);
    }

    let speedup = elapsed_1.as_secs_f64() / elapsed_2.as_secs_f64().max(1e-6);
    eprintln!(
        "BUILD CACHE SPEEDUP PROOF (REAPI /cas+/ac): cold_rw={:.3}s warm_ro={:.3}s speedup={:.2}x \
         (attempt1: puts={} bytes_written={}, attempt2: hits={} misses={} bytes_read={})",
        elapsed_1.as_secs_f64(),
        elapsed_2.as_secs_f64(),
        speedup,
        metrics_1.puts,
        metrics_1.bytes_written,
        metrics_2.hits,
        metrics_2.misses,
        metrics_2.bytes_read,
    );
    assert!(
        elapsed_2 < elapsed_1,
        "warm ReadOnly REAPI build ({elapsed_2:?}) must be faster than cold ReadWrite build ({elapsed_1:?})"
    );
}

#[tokio::test]
async fn real_offline_rustc_cas_ac_build_cache_speedup_proof() {
    let rustc = kata_worker::resolve_in_path("rustc");
    let work = tempfile::tempdir().unwrap();
    let cache_dir = work.path().join("cache-store");
    let src_dir = work.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    let mut sources = Vec::new();
    for i in 0..4usize {
        let name = format!("kata_reapi_mod_{i}");
        let path = src_dir.join(format!("{name}.rs"));
        write_compute_crate_source(&path, i + 10);
        sources.push((name, path));
    }
    let store = Arc::new(LocalBuildCacheStore::new(&cache_dir).unwrap());
    run_rustc_cas_ac_speedup_proof(&rustc, &sources, work.path(), store).await;
}

// ─── 9. End-to-end CapsuleExecution -> OciStageDriver -> OCI hook -> SCM_RIGHTS handoff ───

struct StaticProbePresent;
impl kata_worker::materialize::StorePathProbe for StaticProbePresent {
    fn inspect(
        &self,
        _path: &StorePath,
    ) -> kata_types::KataResult<Option<kata_worker::materialize::StorePathKind>> {
        Ok(Some(kata_worker::materialize::StorePathKind::Directory))
    }
}

struct EmptyTreeResolver(ArtifactId);
impl kata_worker::materialize::TreeResolver for EmptyTreeResolver {
    fn tree_manifest(
        &self,
        artifact: ArtifactId,
    ) -> kata_types::KataResult<kata_types::tree_artifact::TreeManifest> {
        assert_eq!(artifact, self.0);
        kata_types::tree_artifact::TreeManifest::new(Vec::new())
    }

    fn tree_reference(
        &self,
        artifact: ArtifactId,
    ) -> kata_types::KataResult<kata_types::execution_contract::ArtifactRef> {
        assert_eq!(artifact, self.0);
        let bytes = kata_types::tree_artifact::TreeManifest::new(Vec::new())?.manifest_bytes()?;
        Ok(kata_types::execution_contract::ArtifactRef::new(
            kata_types::cache::object_id_for_canonical_bytes(&bytes),
            bytes.len() as u64,
            ArtifactPrivacy::Public,
        ))
    }
}

struct FixedEnvIndex(kata_worker::plane_index::EnvironmentClaim);
impl kata_worker::plane_index::EnvironmentIndex for FixedEnvIndex {
    fn environment_claim(
        &self,
        _id: EnvironmentId,
    ) -> kata_types::KataResult<Option<kata_worker::plane_index::EnvironmentClaim>> {
        Ok(Some(self.0))
    }
}

struct NoAgentAdapters;
impl kata_agent::adapter::capsule_registry::AgentAdapterRegistry for NoAgentAdapters {
    fn adapter(
        &self,
        _kind: kata_types::agent::AdapterKind,
    ) -> Option<Arc<dyn kata_agent::adapter::AgentAdapter>> {
        None
    }
}

/// Recording `CapsuleDriver` exercising the exact production build-cache path:
/// `oci_driver::build_cache_attempt` -> `BundleMounts::with_build_cache` ->
/// `oci_bundle::spec_for_as` -> `egress_handoff::Receiver` (`SCM_RIGHTS`) ->
/// `BuildCacheBridge::for_capsule_on_handoff_with_socket` -> live HTTP traffic
/// against the exact `KATA_BUILD_CACHE_URL` rendered into `config.json`.
struct HandoffVerifyingDriver {
    worker_state: PathBuf,
    observed_hook_mode: Mutex<Option<OciHookMode>>,
    observed_cache_roundtrip: Mutex<bool>,
}

#[async_trait::async_trait]
impl kata_worker::oci_driver::CapsuleDriver for HandoffVerifyingDriver {
    async fn drive_capsule(
        &self,
        attempt_tag: &str,
        request: &kata_worker::oci_driver::OciStageRequest<'_>,
        assign_by: Instant,
        cancel: tokio::sync::oneshot::Receiver<String>,
    ) -> Result<kata_worker::oci_driver::OciStageOutput, kata_worker::oci_driver::OciDriveRefusal>
    {
        self.drive_capsule_with_build_cache(attempt_tag, request, assign_by, cancel, None)
            .await
    }

    async fn drive_capsule_with_build_cache(
        &self,
        attempt_tag: &str,
        request: &kata_worker::oci_driver::OciStageRequest<'_>,
        _assign_by: Instant,
        _cancel: tokio::sync::oneshot::Receiver<String>,
        build_cache_store: Option<Arc<dyn BuildCacheStore>>,
    ) -> Result<kata_worker::oci_driver::OciStageOutput, kata_worker::oci_driver::OciDriveRefusal>
    {
        let attempt_dir = self.worker_state.join("attempts").join(attempt_tag);
        let owned_root = kata_worker::attempt_root::OwnedAttemptRoot::acquire(&attempt_dir)
            .map_err(kata_worker::oci_driver::OciDriveRefusal::AttemptRootUnavailable)?;
        std::fs::create_dir_all(owned_root.path().join("work")).unwrap();
        std::fs::create_dir_all(owned_root.path().join("out")).unwrap();
        let spool = owned_root.path().join("capture");
        std::fs::create_dir_all(&spool).unwrap();
        std::fs::write(spool.join("stdout"), b"ok").unwrap();
        std::fs::write(spool.join("stderr"), b"").unwrap();

        // Exact production build-cache kit construction from `oci_driver::build_cache_attempt`.
        let bc_attempt = kata_worker::oci_driver::build_cache_attempt(
            request.capsule,
            owned_root.path(),
            build_cache_store,
        )?;
        let base_mounts = BundleMounts::under(owned_root.path(), 16 * 1024 * 1024)
            .map_err(kata_worker::oci_driver::OciDriveRefusal::PlanRefused)?;
        let mounts = match &bc_attempt {
            Some(attempt) => base_mounts.with_build_cache(attempt.plumbing.clone()),
            None => base_mounts,
        };
        let containment = AttemptContainment::new(
            PathBuf::from("/sys/fs/cgroup/kata.test/kata.provider.youki.1/kata.oci.kata-e2e"),
            owned_root.path().join("oci"),
        )
        .map_err(kata_worker::oci_driver::OciDriveRefusal::PlanRefused)?;
        let hook = PinnedRuntime {
            store_path: "/nix/store/00000000000000000000000000000000-kata-oci-hook".to_owned(),
            sha256: "b".repeat(64),
        };
        let plan = spec_for_as(
            request.capsule,
            request.environment,
            &mounts,
            &containment,
            request.network.clone(),
            &hook,
            1000,
            1000,
        )
        .map_err(kata_worker::oci_driver::OciDriveRefusal::PlanRefused)?;
        *self.observed_hook_mode.lock() = Some(plan.hooks.mode);

        let spec: serde_json::Value = serde_json::from_str(&plan.config_json).unwrap();
        let hooks = spec["hooks"]["createContainer"].as_array().unwrap();
        let env_list: Vec<String> = spec["process"]["env"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_owned())
            .collect();

        if let Some(attempt) = bc_attempt {
            assert_eq!(plan.hooks.mode, OciHookMode::LoopbackAndEgress);
            assert_eq!(hooks.len(), 2, "must emit loopback-up + hand-listener");
            let hook_args = hooks[1]["args"].as_array().unwrap();
            assert_eq!(hook_args[1], "hand-listener");
            assert_eq!(hook_args[2], "--port");
            assert_eq!(hook_args[3], BUILD_CACHE_GUEST_PORT.to_string());
            assert_eq!(hook_args[4], "--to");
            let rendered_handoff = PathBuf::from(hook_args[5].as_str().unwrap());
            assert_eq!(
                Some(rendered_handoff.as_path()),
                attempt.plumbing.handoff_socket()
            );
            assert!(env_list.iter().any(|e| e
                == &format!(
                    "{KATA_BUILD_CACHE_URL_ENV}=http://127.0.0.1:{BUILD_CACHE_GUEST_PORT}"
                )));
            assert!(env_list.iter().any(|e| e
                == &format!(
                    "{SCCACHE_WEBDAV_ENDPOINT_ENV}=http://127.0.0.1:{BUILD_CACHE_GUEST_PORT}/webdav"
                )));
            assert!(!env_list.iter().any(|e| e.starts_with("HTTP_PROXY=")));

            // Perform real SCM_RIGHTS listener handoff on the rendered `--to` path
            // using a free loopback port so parallel test runs never collide on 19201.
            let guest_listener =
                StdTcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).unwrap();
            let bound_port = guest_listener.local_addr().unwrap().port();
            let receiver =
                egress_handoff::bind_build_cache_handoff(owned_root.path(), bound_port).unwrap();
            let sock_for_hook = rendered_handoff.clone();
            let hook_thread = std::thread::spawn(move || {
                let addr = kata_transport::unix_socket::UnixSocketAddress::resolve(&sock_for_hook)
                    .unwrap();
                let mut ch = StdUnixStream::connect(addr.as_path()).unwrap();
                let mut space = [MaybeUninit::uninit(); cmsg_space!(ScmRights(1))];
                let mut ancillary = SendAncillaryBuffer::new(&mut space);
                let fds = [guest_listener.as_fd()];
                assert!(ancillary.push(SendAncillaryMessage::ScmRights(&fds)));
                sendmsg(
                    &ch,
                    &[IoSlice::new(b"F")],
                    &mut ancillary,
                    SendFlags::empty(),
                )
                .unwrap();
                let mut ack = [0u8; 1];
                std::io::Read::read_exact(&mut ch, &mut ack).unwrap();
                assert_eq!(ack[0], b'A');
            });
            let handoff = receiver.receive().await.unwrap();
            hook_thread.join().unwrap();

            let bridge = BuildCacheBridge::for_capsule_on_handoff_with_socket(
                request.capsule,
                handoff,
                rendered_handoff.clone(),
                Arc::clone(&attempt.store),
            )
            .unwrap();
            assert_eq!(
                bridge.plumbing().unwrap().handoff_socket(),
                Some(rendered_handoff.as_path())
            );
            let url = bridge.endpoint_url().unwrap().to_owned();
            let client = http_client();
            let payload = b"e2e-handed-off-oci-blob".to_vec();
            let sha = sha256_hex(&payload);
            assert_eq!(
                client
                    .put(format!("{url}/cas/{sha}"))
                    .body(payload.clone())
                    .send()
                    .await
                    .unwrap()
                    .status(),
                reqwest::StatusCode::OK
            );
            let fetched = client.get(format!("{url}/cas/{sha}")).send().await.unwrap();
            assert_eq!(fetched.status(), reqwest::StatusCode::OK);
            assert_eq!(fetched.bytes().await.unwrap().as_ref(), payload.as_slice());
            let metrics = bridge.shutdown().await.unwrap();
            assert_eq!(metrics.puts, 1);
            assert_eq!(metrics.hits, 1);
            assert_eq!(metrics.refused_writes, 0);
            *self.observed_cache_roundtrip.lock() = true;
        } else {
            assert_eq!(plan.hooks.mode, OciHookMode::LoopbackOnly);
            assert_eq!(
                hooks.len(),
                1,
                "unpermitted Offline capsule has only loopback-up"
            );
            assert!(
                !env_list
                    .iter()
                    .any(|e| e.starts_with(KATA_BUILD_CACHE_URL_ENV))
            );
            assert!(!owned_root.path().join("build-cache").exists());
        }

        Ok(kata_worker::oci_driver::OciStageOutput {
            exit_code: Some(0),
            stdout_bytes: 2,
            stderr_bytes: 0,
            capture_exceeded: false,
            teardown: kata_agent::resource_bounds::TeardownOutcome::Confirmed {
                probe: kata_agent::resource_bounds::TeardownProbe::CgroupPopulation,
                elapsed_ms: 0,
            },
            attempt_root: owned_root,
            container_id: format!("kata-{}", request.capsule.id().0),
            work_snapshot: None,
            work_overlay: None,
            egress: None,
        })
    }

    fn attempt_root(&self, attempt_tag: &str) -> PathBuf {
        self.worker_state.join("attempts").join(attempt_tag)
    }

    fn describe_driver(&self) -> String {
        "handoff-verifying build-cache driver".to_owned()
    }
}

fn provision_marker_provider(
    root: &Path,
) -> (kata_worker::oci_driver::OciProviderInstallation, PathBuf) {
    let marker = root.join("provider-was-spawned");
    let source = root.join("provider-src");
    std::fs::create_dir_all(&source).unwrap();
    let binary = source.join(format!(
        "kata-provider-{}",
        kata_worker::oci_driver::OCI_PROVIDER_NAME
    ));
    std::fs::write(
        &binary,
        format!(
            "#!{sh}\n: > {marker}\nexit 0\n",
            sh = kata_worker::resolve_in_path("sh").display(),
            marker = marker.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&binary, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    let hook = source.join("kata-oci-hook");
    std::fs::write(&hook, b"#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&hook, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    let store_root = root.join("provider-store");
    let store = kata_worker::ProviderStore::new(&store_root);
    let provisioned = store
        .provision(kata_worker::oci_driver::OCI_PROVIDER_NAME, &source)
        .unwrap();
    let address = kata_worker::execution_route::ExternalProviderAddress::parse(
        &provisioned.address.to_string(),
    )
    .unwrap();
    (
        kata_worker::oci_driver::OciProviderInstallation::new(store_root, address),
        marker,
    )
}

#[tokio::test]
async fn oci_driver_and_capsule_execution_end_to_end_handoff_wiring() {
    let dir = tempfile::tempdir().unwrap();
    let unseal = kata_worker::UnsealOnDrop::new(dir.path());
    let cas_db = dir.path().join("cas.db");
    let cas_blobs = dir.path().join("cas-blobs");
    let cas = kata_core::store::cas::CasStore::open(&cas_db, &cas_blobs).unwrap();
    let empty_tree_manifest = kata_types::tree_artifact::TreeManifest::new(Vec::new()).unwrap();
    let empty_tree_bytes = empty_tree_manifest.manifest_bytes().unwrap();
    let tree_receipt = cas.put_durable(&empty_tree_bytes).unwrap();
    let tree_ref = kata_types::execution_contract::ArtifactRef::new(
        tree_receipt.object_id(),
        tree_receipt.size(),
        ArtifactPrivacy::Public,
    );

    let env_manifest = test_environment();
    let env_bytes = env_manifest.manifest_bytes().unwrap();
    let env_receipt = cas.put_durable(&env_bytes).unwrap();
    let env_ref = kata_types::execution_contract::EnvironmentRef::new(
        kata_types::nix_environment::environment_manifest_id(&env_bytes),
        env_manifest.closure_digest(),
    );
    let env_claim = kata_worker::plane_index::EnvironmentClaim {
        manifest: kata_worker::plane_index::ObjectClaim {
            object: env_receipt.object_id(),
            size_bytes: env_receipt.size(),
        },
        released: false,
        root_promoted: true,
    };

    let build_capsule = |network: CapsuleNetwork, policy: Option<BuildCachePolicy>| {
        let base = Capsule::new(
            OccurrenceId(test_hash(0x41)),
            PreparedActionId(test_hash(0x42)),
            env_ref.id(),
            PlatformRef::new("x86_64-linux", test_hash(11)).id(),
            vec![
                GuestMapping {
                    artifact: tree_ref.id(),
                    guest_path: GuestPath::new("/work").unwrap(),
                    access: GuestAccess::ReadWrite,
                },
                GuestMapping {
                    artifact: tree_ref.id(),
                    guest_path: GuestPath::new("/out").unwrap(),
                    access: GuestAccess::ReadWrite,
                },
                GuestMapping {
                    artifact: tree_ref.id(),
                    guest_path: GuestPath::new("/tmp").unwrap(),
                    access: GuestAccess::ReadWrite,
                },
            ],
            CapsuleProcess::Command {
                argv: vec![SmolStr::new("sh"), SmolStr::new("-c"), SmolStr::new("true")],
            },
            network,
            None,
            test_budgets(),
            None,
        )
        .unwrap();
        match policy {
            Some(p) => base.with_build_cache(p),
            None => base,
        }
    };

    let cache_store: Arc<dyn BuildCacheStore> =
        Arc::new(LocalBuildCacheStore::new(dir.path().join("bc-store")).unwrap());

    // ── Part A: Real `OciStageDriver::drive_capsule_with_build_cache` fail-closed checks ──
    let (installation, marker) = provision_marker_provider(dir.path());
    let runtime_file = dir.path().join("pinned-youki");
    let runtime_bytes = b"fixture-youki-bytes\n";
    std::fs::write(&runtime_file, runtime_bytes).unwrap();
    let cert = kata_worker::oci_runtime::YoukiCertification {
        store_path: runtime_file,
        sha256: kata_worker::oci_runtime::sha256_hex(runtime_bytes),
        version: (0, 7, 0),
        spec_version: (1, 0, 2),
        libseccomp_version: "2.6.1".to_owned(),
        profile: kata_worker::oci_runtime::ApparmorProfile::Loaded,
        installed_profile_sha256: "e".repeat(64),
        userns_restriction: kata_worker::oci_runtime::UsernsRestriction::Restricted,
        delegation: kata_worker::sandbox_bounds::cgroup_delegation().clone(),
        functional_probe_id: "kata-bc-driver-test".to_owned(),
    };
    let oci_driver = kata_worker::oci_driver::OciStageDriver::new(
        kata_worker::execution_route::OciRoute::new(cert),
        dir.path().join("oci-state"),
        installation,
    );
    let cas_source =
        kata_worker::materialize::LocalCasBlobSource::open(&cas_db, &cas_blobs).unwrap();
    let tree_resolver = EmptyTreeResolver(tree_ref.id());

    // A1: `build_cache: Some(_)` without a store refuses `PlanRefused` before spawning provider.
    let cap_bc = build_capsule(
        CapsuleNetwork::Offline,
        Some(BuildCachePolicy::read_write("oci-e2e").unwrap()),
    );
    let req_bc = kata_worker::oci_driver::OciStageRequest {
        capsule: &cap_bc,
        environment: &env_manifest,
        network: NetPolicy::Offline,
        trees: &tree_resolver,
        source: &cas_source,
        probe: &StaticProbePresent,
        execution_id: ulid::Ulid::new(),
        intake: None,
    };
    let err_no_store = oci_driver
        .drive_cancellable_with_build_cache(
            "attempt-no-store",
            &req_bc,
            Instant::now() + Duration::from_secs(30),
            tokio::sync::oneshot::channel().1,
            None,
        )
        .await
        .err()
        .expect("missing store must refuse fail-closed");
    assert!(
        err_no_store
            .to_string()
            .contains("build_cache_store_unconfigured"),
        "unexpected refusal: {err_no_store}"
    );
    assert!(
        !marker.exists(),
        "provider must NOT be spawned when build_cache_store is unconfigured"
    );

    // A2: `Egress` + `build_cache: Some(_)` refuses `PlanRefused` before spawning provider.
    let cap_both = build_capsule(
        CapsuleNetwork::Egress {
            allowlist: std::collections::BTreeSet::from([
                EgressAuthority::new("crates.io", 443).unwrap()
            ]),
        },
        Some(BuildCachePolicy::read_only("oci-e2e").unwrap()),
    );
    let req_both = kata_worker::oci_driver::OciStageRequest {
        capsule: &cap_both,
        environment: &env_manifest,
        network: NetPolicy::Offline,
        trees: &tree_resolver,
        source: &cas_source,
        probe: &StaticProbePresent,
        execution_id: ulid::Ulid::new(),
        intake: None,
    };
    let err_both = oci_driver
        .drive_cancellable_with_build_cache(
            "attempt-egress-and-bc",
            &req_both,
            Instant::now() + Duration::from_secs(30),
            tokio::sync::oneshot::channel().1,
            Some(Arc::clone(&cache_store)),
        )
        .await
        .err()
        .expect("egress + build_cache must refuse fail-closed");
    assert!(
        err_both
            .to_string()
            .contains("build_cache_egress_unsupported"),
        "unexpected refusal: {err_both}"
    );
    assert!(
        !marker.exists(),
        "provider must NOT be spawned when egress + build_cache are combined"
    );

    // ── Part B: Full `execute_capsule_frame_with_build_cache` end-to-end chain ──
    let make_frame = |cap: &Capsule| {
        let cap_bytes = serde_json::to_vec(cap).unwrap();
        let cap_receipt = cas.put_durable(&cap_bytes).unwrap();
        kata_transport::types::CapsuleAssignment {
            attempt_id: ulid::Ulid::new(),
            execution_id: ulid::Ulid::new(),
            occurrence_id: cap.occurrence(),
            capsule: kata_transport::types::CapsuleRef {
                id: cap.id(),
                object: cap_receipt.object_id(),
                size_bytes: cap_receipt.size(),
            },
            lease_epoch: 0,
            placed_on: SmolStr::new("worker-bc-test"),
            command_id: None,
            effect_domain: None,
            start_deadline_ms: None,
            progress_visibility: kata_types::workflow::ProgressVisibility::Off,
            trace: kata_transport::types::TraceContext::default(),
            isolation: None,
            worker_incarnation: 0,
            control_generation: 0,
            control_incarnation: 0,
        }
    };

    let driver = HandoffVerifyingDriver {
        worker_state: dir.path().join("driver-state"),
        observed_hook_mode: Mutex::new(None),
        observed_cache_roundtrip: Mutex::new(false),
    };
    let sink = kata_worker::result_publication::CasBlobSink(&cas);
    let env_index = FixedEnvIndex(env_claim);
    let credentials = kata_worker::agent_credential::AgentCredentialSource::ambient();
    let execution = kata_worker::capsule_execution::CapsuleExecution {
        driver: &driver,
        environments: &env_index,
        trees: &tree_resolver,
        source: &cas_source,
        probe: &StaticProbePresent,
        sink: &sink,
        credentials: &credentials,
        adapters: &NoAgentAdapters,
        intake: None,
    };

    // B1: Permitted Offline capsule -> `LoopbackAndEgress` + `hand-listener` + live CAS roundtrip.
    let frame_bc = make_frame(&cap_bc);
    let completed = kata_worker::capsule_execution::execute_capsule_frame_with_build_cache(
        &execution,
        &frame_bc,
        Instant::now(),
        tokio::sync::oneshot::channel().1,
        None,
        Some(Arc::clone(&cache_store)),
    )
    .await
    .expect("permitted Offline build_cache capsule must complete cleanly");
    assert!(matches!(
        completed,
        kata_transport::types::WorkerMessage::CompletedCapsule {
            exit_code: Some(0),
            ..
        }
    ));
    assert_eq!(
        *driver.observed_hook_mode.lock(),
        Some(OciHookMode::LoopbackAndEgress)
    );
    assert!(*driver.observed_cache_roundtrip.lock());

    // Independent on-disk check: blob uploaded over handed-off fd lives in `<bc-store>/build-cache/oci-e2e/cas/`.
    let (blob_count, blob_bytes) = walk_files(
        &dir.path()
            .join("bc-store")
            .join("build-cache")
            .join("oci-e2e")
            .join("cas"),
    );
    assert_eq!(blob_count, 1);
    assert_eq!(blob_bytes, b"e2e-handed-off-oci-blob".len() as u64);

    // B2: Unpermitted Offline capsule (`build_cache: None`) -> `LoopbackOnly`, zero hooks/env/dir.
    *driver.observed_hook_mode.lock() = None;
    *driver.observed_cache_roundtrip.lock() = false;
    let cap_none = build_capsule(CapsuleNetwork::Offline, None);
    let frame_none = make_frame(&cap_none);
    let completed_none = kata_worker::capsule_execution::execute_capsule_frame(
        &execution,
        &frame_none,
        Instant::now(),
        tokio::sync::oneshot::channel().1,
        None,
    )
    .await
    .expect("unpermitted Offline capsule must complete cleanly");
    assert!(matches!(
        completed_none,
        kata_transport::types::WorkerMessage::CompletedCapsule {
            exit_code: Some(0),
            ..
        }
    ));
    assert_eq!(
        *driver.observed_hook_mode.lock(),
        Some(OciHookMode::LoopbackOnly)
    );
    assert!(!*driver.observed_cache_roundtrip.lock());

    drop(unseal);
}
