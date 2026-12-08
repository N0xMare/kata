//! End-to-end integration tests for ADR 0003 §10 continuous snapshot spooling
//! in `kata-control serve`, standalone `kata-control backup ship-r2`, and
//! fail-closed `kata-control restore --from-r2`.
//!
//! Asserts outcomes through independent observers: real `kata-control` binary,
//! SigV4-verifying mock S3/R2 server, filesystem state, and a second read-only
//! SQLite handle (`SQLITE_OPEN_READ_ONLY`).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::io::{BufRead as _, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command as StdCommand, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::any;
use chrono::Utc;
use kata_content_plane::r2_sigv4::{sha256_hex, verify_presigned_sigv4};
use kata_core::store::backup::{SPOOL_INDEX_NAME, SPOOL_LATEST_NAME, read_spool_latest};
use kata_node_session::NodeRegistry;
use kata_program::execution_program::compile_starlark_execution_program;
use kata_workflow::execution_lifecycle::ExecutionLifecycleFace;
use rusqlite::{Connection, OpenFlags};
use std::sync::Mutex;
use ulid::Ulid;

const TEST_AK: &str = "kata-e2e-ship-ak";
const TEST_SK: &str = "kata-e2e-ship-sk-secret";
const TEST_BUCKET: &str = "kata-spool-e2e";

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn control_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_kata-control"))
}

fn write_config(path: &Path, data_dir: &Path, identity_dir: &Path, id: &str) {
    std::fs::write(
        path,
        format!(
            "[node]\nid = {id:?}\ndata_dir = {:?}\nidentity_dir = {:?}\n\n\
             [workers]\n\
             dispatch_deadline_ms = 5000\n\
             heartbeat_interval_ms = 2500\n\
             heartbeat_grace_ms = 10000\n\
             max_workers = 4\n\n\
             [api]\nbind = \"127.0.0.1:0\"\n\
             [api.auth]\ntype = \"disabled\"\n",
            data_dir.display().to_string(),
            identity_dir.display().to_string(),
        ),
    )
    .unwrap();
}

#[derive(Default)]
struct MockR2 {
    objects: Mutex<BTreeMap<String, Vec<u8>>>,
    tamper_suffix: Mutex<Option<String>>,
}

fn header_map(headers: &HeaderMap) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (k, v) in headers {
        if let Ok(s) = v.to_str() {
            out.insert(k.as_str().to_ascii_lowercase(), s.to_owned());
        }
    }
    out
}

async fn handle_list(
    State(state): State<Arc<MockR2>>,
    AxumPath(bucket): AxumPath<String>,
    Query(params): Query<BTreeMap<String, String>>,
    uri: axum::http::Uri,
    headers: HeaderMap,
) -> impl IntoResponse {
    if bucket != TEST_BUCKET {
        return (StatusCode::NOT_FOUND, "missing bucket").into_response();
    }
    if let Err(err) = verify_presigned_sigv4(
        "GET",
        &format!("/{bucket}"),
        uri.query().unwrap_or(""),
        &header_map(&headers),
        TEST_AK,
        TEST_SK,
        "auto",
        Utc::now(),
    ) {
        return (StatusCode::FORBIDDEN, format!("SigV4: {err}")).into_response();
    }
    let prefix = params.get("prefix").cloned().unwrap_or_default();
    let keys: Vec<String> = state
        .objects
        .lock()
        .unwrap()
        .keys()
        .filter(|k| k.starts_with(&prefix))
        .cloned()
        .collect();
    let mut xml = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult><IsTruncated>false</IsTruncated>",
    );
    for k in keys {
        xml.push_str("<Contents><Key>");
        xml.push_str(&k);
        xml.push_str("</Key></Contents>");
    }
    xml.push_str("</ListBucketResult>");
    (StatusCode::OK, xml).into_response()
}

async fn handle_obj(
    State(state): State<Arc<MockR2>>,
    method: Method,
    AxumPath((bucket, key)): AxumPath<(String, String)>,
    uri: axum::http::Uri,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    if bucket != TEST_BUCKET {
        return (StatusCode::NOT_FOUND, "missing bucket").into_response();
    }
    let verified = match verify_presigned_sigv4(
        method.as_str(),
        &format!("/{bucket}/{key}"),
        uri.query().unwrap_or(""),
        &header_map(&headers),
        TEST_AK,
        TEST_SK,
        "auto",
        Utc::now(),
    ) {
        Ok(v) => v,
        Err(err) => return (StatusCode::FORBIDDEN, format!("SigV4: {err}")).into_response(),
    };
    match method {
        Method::PUT => {
            if verified.signed_payload_sha256.as_deref() != Some(sha256_hex(&body).as_str()) {
                return (StatusCode::BAD_REQUEST, "sha256 mismatch").into_response();
            }
            state.objects.lock().unwrap().insert(key, body.to_vec());
            StatusCode::OK.into_response()
        }
        Method::HEAD => {
            let guard = state.objects.lock().unwrap();
            if let Some(obj) = guard.get(&key) {
                (
                    StatusCode::OK,
                    [(header::CONTENT_LENGTH, obj.len().to_string())],
                )
                    .into_response()
            } else {
                StatusCode::NOT_FOUND.into_response()
            }
        }
        Method::GET => {
            let guard = state.objects.lock().unwrap();
            if let Some(obj) = guard.get(&key) {
                let mut bytes = obj.clone();
                if let Some(ref suf) = *state.tamper_suffix.lock().unwrap()
                    && key.ends_with(suf)
                    && !bytes.is_empty()
                {
                    bytes[0] ^= 0x55;
                }
                (StatusCode::OK, bytes).into_response()
            } else {
                StatusCode::NOT_FOUND.into_response()
            }
        }
        Method::DELETE => {
            if state.objects.lock().unwrap().remove(&key).is_some() {
                StatusCode::NO_CONTENT.into_response()
            } else {
                StatusCode::NOT_FOUND.into_response()
            }
        }
        _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn serve_continuous_spool_ship_r2_and_restore_from_r2_end_to_end() {
    let _inspection_lock = kata_test_utils::inspection_lock::hold();
    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path().join("data");
    let identity_dir = dir.path().join("identity");
    let spool_dir = dir.path().join("spool");
    let cfg_path = dir.path().join("kata.toml");
    std::fs::create_dir_all(&data_dir).unwrap();
    kata_types::identity_dir::ensure_or_verify_identity_dir(&identity_dir).unwrap();
    std::fs::create_dir_all(&spool_dir).unwrap();
    write_config(&cfg_path, &data_dir, &identity_dir, "spool-e2e");

    // Initialize a complete clean control-plane data_dir via a real `kata-control serve` boot + SIGTERM,
    // then seed a workflow program, file-backed CAS blob, admission.db, and private key (which MUST NEVER ship!).
    {
        let mut init_child = StdCommand::new(control_bin())
            .args(["serve", "--config", cfg_path.to_str().unwrap()])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn initial kata-control serve");
        let stderr = init_child.stderr.take().unwrap();
        let mut reader = BufReader::new(stderr);
        let mut line = String::new();
        let mut captured = String::new();
        loop {
            line.clear();
            let n = reader.read_line(&mut line).unwrap();
            assert!(
                n > 0,
                "initial kata-control exited before listening:\n{captured}"
            );
            captured.push_str(&line);
            if line.trim().starts_with("KATA_CONTROL_LISTENING=") {
                break;
            }
        }
        std::thread::spawn(move || {
            let mut sink = String::new();
            while reader.read_line(&mut sink).unwrap_or(0) > 0 {
                sink.clear();
            }
        });
        let pid = nix::unistd::Pid::from_raw(i32::try_from(init_child.id()).unwrap());
        let _ = nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGTERM);
        assert!(init_child.wait().unwrap().success());
    }

    let exec_id = Ulid::new();
    let program = compile_starlark_execution_program(
        "one = stage(id = \"one\", prompt = \"ok\", agent = \"shell\")\nworkflow(\"spool-e2e\", root = one)\n",
        "spool_e2e.star",
        &[],
    )
    .unwrap();
    {
        let face = ExecutionLifecycleFace::open(data_dir.join("operational.db")).unwrap();
        face.put_current_program(exec_id, &program).unwrap();
        drop(face);
        kata_core::store::sqlite_backed::checkpoint_and_sync_initialized_file(
            &data_dir.join("operational.db"),
            "operational.db",
        )
        .unwrap();
        let reg = NodeRegistry::open(identity_dir.join("admission.db")).unwrap();
        let _ = reg.admission_seq().unwrap();
        std::fs::write(identity_dir.join("control.ed25519.key"), "00".repeat(32)).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(
                identity_dir.join("control.ed25519.key"),
                std::fs::Permissions::from_mode(0o600),
            )
            .unwrap();
        }
    }

    // Plant abandoned `.staging-*` crash residue inside spool_dir before serve starts.
    let stale_staging = spool_dir.join(".staging-spool-crashed-before-boot");
    std::fs::create_dir_all(&stale_staging).unwrap();
    std::fs::write(stale_staging.join("partial"), b"partial").unwrap();

    // 1. Refuse invalid spool interval (< 10s) fail-closed before binding.
    let bad_serve = StdCommand::new(control_bin())
        .args([
            "serve",
            "--config",
            cfg_path.to_str().unwrap(),
            "--backup-spool-dir",
            spool_dir.to_str().unwrap(),
            "--backup-spool-interval-secs",
            "5",
        ])
        .output()
        .expect("run kata-control serve with invalid interval");
    assert!(!bad_serve.status.success());

    // 2. Boot `kata-control serve` with continuous spooling enabled (zero R2 credentials!).
    let mut child = StdCommand::new(control_bin())
        .args([
            "serve",
            "--config",
            cfg_path.to_str().unwrap(),
            "--backup-spool-dir",
            spool_dir.to_str().unwrap(),
            "--backup-spool-interval-secs",
            "10",
            "--backup-spool-retain",
            "3",
        ])
        .env_remove("R2_ACCESS_KEY_ID")
        .env_remove("R2_SECRET_ACCESS_KEY")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn kata-control serve");

    let stderr = child.stderr.take().unwrap();
    let mut reader = BufReader::new(stderr);
    let mut line = String::new();
    let mut captured_stderr = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line).unwrap();
        assert!(
            n > 0,
            "kata-control exited before listening; stderr:\n{captured_stderr}"
        );
        captured_stderr.push_str(&line);
        if line.trim().starts_with("KATA_CONTROL_LISTENING=") {
            break;
        }
    }
    let stderr_tail = Arc::new(Mutex::new(captured_stderr));
    let stderr_tail_bg = Arc::clone(&stderr_tail);
    std::thread::spawn(move || {
        let mut sink = String::new();
        while reader.read_line(&mut sink).unwrap_or(0) > 0 {
            stderr_tail_bg.lock().unwrap().push_str(&sink);
            sink.clear();
        }
    });
    let mut guard = ChildGuard(child);

    // Wait for first continuous snapshot to commit and sweep stale staging dir.
    let deadline = Instant::now() + Duration::from_secs(25);
    let snapshot_id = loop {
        if let Ok(Some(id)) = read_spool_latest(&spool_dir) {
            break id;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for continuous backup spool snapshot in {}; child stderr:\n{}",
            spool_dir.display(),
            stderr_tail.lock().unwrap()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert!(
        !stale_staging.exists(),
        "stale .staging-* dir must be swept"
    );
    assert!(spool_dir.join(SPOOL_INDEX_NAME).is_file());
    assert!(spool_dir.join(SPOOL_LATEST_NAME).is_file());
    assert!(
        spool_dir
            .join(&snapshot_id)
            .join("identity/admission.db")
            .is_file()
    );

    // Gracefully stop `kata-control serve` via SIGTERM.
    let pid = nix::unistd::Pid::from_raw(i32::try_from(guard.0.id()).unwrap());
    let _ = nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGTERM);
    let status = guard.0.wait().expect("wait for graceful SIGTERM exit");
    assert!(status.success(), "graceful SIGTERM exit failed: {status}");
    drop(guard);

    // 3. Spin up SigV4 mock R2 server and ship spool using standalone `kata-control backup ship-r2`.
    let mock = Arc::new(MockR2::default());
    let app = Router::new()
        .route("/{bucket}", any(handle_list))
        .route("/{bucket}/{*key}", any(handle_obj))
        .with_state(Arc::clone(&mock));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let ak_file = dir.path().join("r2.ak");
    let sk_file = dir.path().join("r2.sk");
    std::fs::write(&ak_file, format!("{TEST_AK}\n")).unwrap();
    std::fs::write(&sk_file, format!("{TEST_SK}\n")).unwrap();

    let ship_out = tokio::process::Command::new(control_bin())
        .args([
            "backup",
            "ship-r2",
            "--spool-dir",
            spool_dir.to_str().unwrap(),
            "--r2-endpoint",
            &endpoint,
            "--r2-bucket",
            TEST_BUCKET,
            "--r2-prefix",
            "e2e-cluster",
            "--r2-access-key-id-file",
            ak_file.to_str().unwrap(),
            "--r2-secret-access-key-file",
            sk_file.to_str().unwrap(),
            "--json",
        ])
        .output()
        .await
        .expect("run kata-control backup ship-r2");
    assert!(
        ship_out.status.success(),
        "ship-r2 failed: {}",
        String::from_utf8_lossy(&ship_out.stderr)
    );
    let ship_json: serde_json::Value = serde_json::from_slice(&ship_out.stdout).unwrap();
    assert_eq!(ship_json["shipped"].as_array().unwrap().len(), 1);
    assert_eq!(ship_json["shipped"][0]["snapshot_id"], snapshot_id);

    // Ensure zero `.key` files ever reached mock R2.
    {
        let keys: Vec<String> = mock.objects.lock().unwrap().keys().cloned().collect();
        assert!(
            !keys.iter().any(|k| {
                Path::new(k)
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("key"))
            }),
            "private key leaked into R2 backup objects: {keys:?}"
        );
    }

    // 4. Tampered remote blob is refused fail-closed by `kata-control restore --from-r2`.
    let bad_target = dir.path().join("restored-tampered");
    *mock.tamper_suffix.lock().unwrap() = Some("stores/operational.db".to_owned());
    let bad_restore = tokio::process::Command::new(control_bin())
        .args([
            "restore",
            "--from-r2",
            "--snapshot-id",
            "latest",
            "--r2-endpoint",
            &endpoint,
            "--r2-bucket",
            TEST_BUCKET,
            "--r2-prefix",
            "e2e-cluster",
            "--r2-access-key-id-file",
            ak_file.to_str().unwrap(),
            "--r2-secret-access-key-file",
            sk_file.to_str().unwrap(),
            "--target",
            bad_target.to_str().unwrap(),
            "--no-gateway-mirror",
        ])
        .output()
        .await
        .expect("run tampered restore --from-r2");
    assert!(!bad_restore.status.success(), "tampered restore must fail");
    assert!(!bad_target.join("operational.db").exists());
    *mock.tamper_suffix.lock().unwrap() = None;

    // 5. Clean `kata-control restore --from-r2 --snapshot-id latest --target <fresh_dir>`.
    let restored_target = dir.path().join("restored-clean");
    let restored_id_dir = dir.path().join("restored-identity");
    let ok_restore = tokio::process::Command::new(control_bin())
        .args([
            "restore",
            "--from-r2",
            "--snapshot-id",
            "latest",
            "--r2-endpoint",
            &endpoint,
            "--r2-bucket",
            TEST_BUCKET,
            "--r2-prefix",
            "e2e-cluster",
            "--r2-access-key-id-file",
            ak_file.to_str().unwrap(),
            "--r2-secret-access-key-file",
            sk_file.to_str().unwrap(),
            "--target",
            restored_target.to_str().unwrap(),
            "--identity-dir",
            restored_id_dir.to_str().unwrap(),
            "--no-gateway-mirror",
        ])
        .output()
        .await
        .expect("run clean restore --from-r2");
    assert!(
        ok_restore.status.success(),
        "restore --from-r2 failed: {}",
        String::from_utf8_lossy(&ok_restore.stderr)
    );
    let stdout = String::from_utf8_lossy(&ok_restore.stdout);
    assert!(stdout.contains("SHA-256 verified"), "{stdout}");
    assert!(
        stdout.contains("dispatch hold W armed on next boot"),
        "{stdout}"
    );

    // Independent verification via a SECOND read-only SQLite handle!
    let ro = Connection::open_with_flags(
        restored_target.join("operational.db"),
        OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let count: i64 = ro
        .query_row("SELECT COUNT(*) FROM programs", [], |row| row.get(0))
        .unwrap();
    assert_eq!(
        count, 1,
        "restored operational.db must retain seeded program"
    );
    let control_gen: i64 = ro
        .query_row(
            "SELECT control_generation FROM control_plane_meta LIMIT 1",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(
        control_gen >= 2,
        "restore must mint bumped control_generation (>= 2), got {control_gen}"
    );
    assert!(restored_id_dir.join("admission.db").is_file());
    assert!(!restored_id_dir.join("control.ed25519.key").exists());

    server.abort();
}
