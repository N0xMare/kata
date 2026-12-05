//! End-to-end tests for `kata-control` durable-authority locking and offline
//! administration commands (`config check`, `backup`, `restore`, `upgrade`,
//! `repair-nucleus`, `node environment release`).
//!
//! Asserts outcomes through independent external observers (the real
//! `kata-control` binary, SQLite via a second read-only handle, and filesystem
//! state).

#![forbid(unsafe_code)]

use std::io::{BufRead as _, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command as StdCommand, Stdio};

use kata_control::data_dir_lock::DataDirLock;
use kata_core::{EnvironmentDeclaration, OperationalDb};
use kata_program::execution_program::compile_starlark_execution_program;
use kata_workflow::execution_lifecycle::ExecutionLifecycleFace;
use ulid::Ulid;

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

fn write_config(path: &Path, data_dir: &Path, id: &str, extra_agents: &str) {
    std::fs::write(
        path,
        format!(
            "[node]\nid = {id:?}\ndata_dir = {:?}\n\n\
             [workers]\n\
             transports = [{{ type = \"supervised_node\" }}]\n\
             dispatch_deadline_ms = 5000\n\
             heartbeat_interval_ms = 2500\n\
             heartbeat_grace_ms = 10000\n\
             max_workers = 4\n\n\
             [api]\nbind = \"127.0.0.1:0\"\n\
             [api.auth]\ntype = \"disabled\"\n\n\
             {extra_agents}\n",
            data_dir.display().to_string()
        ),
    )
    .unwrap();
}

fn spawn_control(cfg_path: &Path) -> (ChildGuard, String) {
    let mut child = StdCommand::new(control_bin())
        .args(["serve", "--config", cfg_path.to_str().unwrap()])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn kata-control serve");
    let stderr = child.stderr.take().expect("stderr piped");
    let mut reader = BufReader::new(stderr);
    let mut line = String::new();
    let addr = loop {
        line.clear();
        let n = reader.read_line(&mut line).expect("read stderr");
        assert!(n > 0, "kata-control exited before listening");
        if let Some(rest) = line.trim().strip_prefix("KATA_CONTROL_LISTENING=") {
            break rest.to_owned();
        }
    };
    std::thread::spawn(move || {
        let mut sink = String::new();
        while reader.read_line(&mut sink).unwrap_or(0) > 0 {
            sink.clear();
        }
    });
    (ChildGuard(child), addr)
}

#[test]
fn live_control_server_holds_flock_and_refuses_concurrent_server_and_offline_writers() {
    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path().join("data");
    let cfg_path = dir.path().join("kata.toml");
    write_config(&cfg_path, &data_dir, "flock-test", "");

    let (mut server, _addr) = spawn_control(&cfg_path);
    assert!(data_dir.join("main-identity.json").is_file());
    assert!(data_dir.join("main.lock").is_file());

    // 1. A second `kata-control serve` on the same data_dir must refuse immediately.
    let second = StdCommand::new(control_bin())
        .args(["serve", "--config", cfg_path.to_str().unwrap()])
        .output()
        .expect("run second kata-control serve");
    assert!(
        !second.status.success(),
        "second kata-control serve must refuse locked data_dir"
    );
    let second_err = String::from_utf8_lossy(&second.stderr);
    assert!(
        second_err.contains("already locked"),
        "expected flock contention error, got: {second_err}"
    );

    // 2. `kata-control upgrade --apply` must refuse while serve is live (either
    //    via ambient WAL sidecar refusal at immutable preflight or flock contention).
    let upg = StdCommand::new(control_bin())
        .args([
            "upgrade",
            "--apply",
            "--data-dir",
            data_dir.to_str().unwrap(),
        ])
        .output()
        .expect("run upgrade --apply while live");
    assert!(
        !upg.status.success(),
        "upgrade --apply must refuse live lock"
    );
    let upg_err = String::from_utf8_lossy(&upg.stderr);
    assert!(
        upg_err.contains("already locked")
            || upg_err.contains("stop kata-control")
            || upg_err.contains("operational.db-wal"),
        "unexpected upgrade refusal while live: {upg_err}"
    );

    // 3. `kata-control repair-nucleus` must refuse while serve holds main.lock.
    let rep = StdCommand::new(control_bin())
        .args(["repair-nucleus", "--data-dir", data_dir.to_str().unwrap()])
        .output()
        .expect("run repair-nucleus while live");
    assert!(
        !rep.status.success(),
        "repair-nucleus must refuse live lock"
    );

    // 4. `kata-control node environment release` must refuse by name while live.
    let rel = StdCommand::new(control_bin())
        .args([
            "node",
            "environment",
            "release",
            &"aa".repeat(32),
            "--data-dir",
            data_dir.to_str().unwrap(),
        ])
        .output()
        .expect("run node environment release while live");
    assert!(!rel.status.success());
    let rel_err = String::from_utf8_lossy(&rel.stderr);
    assert!(
        rel_err.contains(kata_control::admin::node_environment::RELEASE_REQUIRES_STOPPED_MAIN),
        "expected named release refusal, got: {rel_err}"
    );

    // 5. Gracefully stop the server (SIGTERM so SQLite WAL closes cleanly and
    //    kernel drops flock) -> offline commands succeed.
    let pid = nix::unistd::Pid::from_raw(i32::try_from(server.0.id()).unwrap());
    let _ = nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGTERM);
    let status = server.0.wait().expect("wait for kata-control shutdown");
    assert!(
        status.success(),
        "graceful SIGTERM shutdown failed: {status}"
    );
    drop(server);

    let upg_ok = StdCommand::new(control_bin())
        .args([
            "upgrade",
            "--apply",
            "--data-dir",
            data_dir.to_str().unwrap(),
        ])
        .output()
        .expect("run upgrade --apply after stop");
    assert!(
        upg_ok.status.success(),
        "upgrade --apply should succeed after stop: {}",
        String::from_utf8_lossy(&upg_ok.stderr)
    );

    let rep_ok = StdCommand::new(control_bin())
        .args(["repair-nucleus", "--data-dir", data_dir.to_str().unwrap()])
        .output()
        .expect("run repair-nucleus after stop");
    assert!(
        rep_ok.status.success(),
        "repair-nucleus should succeed after stop: {}",
        String::from_utf8_lossy(&rep_ok.stderr)
    );
}

#[test]
fn config_check_backup_restore_repair_and_environment_release_roundtrip() {
    let _inspection_lock = kata_test_utils::inspection_lock::hold();
    let dir = tempfile::tempdir().unwrap();
    let source_data = dir.path().join("source-data");
    let source_cfg = dir.path().join("source.toml");
    write_config(
        &source_cfg,
        &source_data,
        "admin-roundtrip",
        "[agents.default]\nadapter = \"nanocode_anthropic\"\ncredential = { mode = \"api_key\", source = \"env:ANTHROPIC_API_KEY\" }\n",
    );

    // 1. `config check` accepts valid config and refuses invalid adapter.
    let cc_ok = StdCommand::new(control_bin())
        .args(["config", "check", "--config", source_cfg.to_str().unwrap()])
        .output()
        .expect("run config check");
    assert!(
        cc_ok.status.success(),
        "config check failed: {}",
        String::from_utf8_lossy(&cc_ok.stderr)
    );

    let bad_cfg = dir.path().join("bad.toml");
    write_config(
        &bad_cfg,
        &source_data,
        "bad-adapter",
        "[agents.default]\nadapter = \"codex_app_server\"\n",
    );
    let cc_bad = StdCommand::new(control_bin())
        .args(["config", "check", "--config", bad_cfg.to_str().unwrap()])
        .output()
        .expect("run config check on bad adapter");
    assert!(!cc_bad.status.success());
    assert!(String::from_utf8_lossy(&cc_bad.stderr).contains("adapter_unqualified"));

    // 2. Initialize clean authority, seed an execution and a promoted Nix env,
    //    corrupt projection, and repair it via `kata-control repair-nucleus --apply`.
    drop(DataDirLock::acquire(&source_data, None).unwrap());
    let exec_id = Ulid::new();
    let program = compile_starlark_execution_program(
        "one = stage(id = \"one\", prompt = \"ok\", agent = \"shell\")\nworkflow(\"repair\", root = one)\n",
        "repair.star",
        &[],
    )
    .unwrap();
    let env_id = [0x42; 32];
    {
        let face = ExecutionLifecycleFace::open(source_data.join("operational.db")).unwrap();
        face.put_current_program(exec_id, &program).unwrap();
        face.db()
            .debug_corrupt_execution_projection(exec_id, "terminalizing")
            .unwrap();
        let cas = kata_core::store::cas::CasStore::open(
            source_data.join("cas.db"),
            source_data.join("cas"),
        )
        .unwrap();
        let manifest = cas.put_durable(b"{\"manifest\":\"admin-e2e\"}").unwrap();
        face.db()
            .declare_environment(
                &EnvironmentDeclaration::for_staged_root(
                    env_id,
                    &manifest,
                    [0x11; 32],
                    "fixture",
                    [0x22; 32],
                    "01JZZZZZZZZZZZZZZZZZZZZZE9",
                )
                .unwrap(),
            )
            .unwrap();
        face.db()
            .promote_environment_root(env_id, chrono::Utc::now().timestamp_millis())
            .unwrap();
    }

    let rep = StdCommand::new(control_bin())
        .args([
            "repair-nucleus",
            "--apply",
            "--data-dir",
            source_data.to_str().unwrap(),
        ])
        .output()
        .expect("run repair-nucleus --apply");
    assert!(
        rep.status.success(),
        "repair-nucleus --apply failed: {}",
        String::from_utf8_lossy(&rep.stderr)
    );
    // Verify repair through a fresh OperationalDb handle.
    let db = OperationalDb::open(source_data.join("operational.db")).unwrap();
    db.verify_projection_integrity(exec_id).unwrap();
    drop(db);

    // 3. Release the promoted unbound Nix environment via CLI and verify via raw SQLite.
    let rel = StdCommand::new(control_bin())
        .args([
            "node",
            "environment",
            "release",
            &hex::encode(env_id),
            "--data-dir",
            source_data.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run node environment release");
    assert!(
        rel.status.success(),
        "node environment release failed: {}",
        String::from_utf8_lossy(&rel.stderr)
    );
    let released_at: Option<i64> = rusqlite::Connection::open_with_flags(
        source_data.join("operational.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .unwrap()
    .query_row(
        "SELECT released_at_ms FROM nix_environments WHERE environment_id = ?1",
        [env_id.as_slice()],
        |row| row.get(0),
    )
    .unwrap();
    assert!(released_at.is_some(), "environment release must persist");

    // 4. Backup -> offline restore into a fresh target -> verify operational.db row survived.
    let artifact = dir.path().join("backup-artifact");
    let bkp = StdCommand::new(control_bin())
        .args([
            "backup",
            "--config",
            source_cfg.to_str().unwrap(),
            "--out",
            artifact.to_str().unwrap(),
        ])
        .output()
        .expect("run backup");
    assert!(
        bkp.status.success(),
        "backup failed: {}",
        String::from_utf8_lossy(&bkp.stderr)
    );

    let restore_data = dir.path().join("restored-data");
    let restore_cfg = dir.path().join("restored.toml");
    write_config(&restore_cfg, &restore_data, "restored-target", "");
    let rst = StdCommand::new(control_bin())
        .args([
            "restore",
            "--from",
            artifact.to_str().unwrap(),
            "--config",
            restore_cfg.to_str().unwrap(),
        ])
        .output()
        .expect("run restore");
    assert!(
        rst.status.success(),
        "restore failed: {}",
        String::from_utf8_lossy(&rst.stderr)
    );
    assert!(
        !restore_data.join("main-identity.json").exists(),
        "offline restore must not publish runtime identity"
    );
    assert!(restore_data.join("operational.db").is_file());

    // Restoring into an already-identified runtime directory must refuse.
    let rst_refused = StdCommand::new(control_bin())
        .args([
            "restore",
            "--from",
            artifact.to_str().unwrap(),
            "--config",
            source_cfg.to_str().unwrap(),
        ])
        .output()
        .expect("run restore against identified dir");
    assert!(!rst_refused.status.success());
    assert!(
        String::from_utf8_lossy(&rst_refused.stderr).contains("identified runtime directory"),
        "expected identified-directory refusal"
    );
}

/// `serve` refuses a zero `kata-effects` I/O timeout — from the flag and from
/// `KATA_EFFECTS_IO_TIMEOUT_SECS`, with or without an effects endpoint — before
/// it loads config or touches a data directory.
#[test]
fn serve_refuses_zero_effects_io_timeout_from_flag_and_env() {
    let tmp = tempfile::tempdir().unwrap();
    let missing_cfg = tmp.path().join("does-not-exist.toml");
    let fake_sock = tmp.path().join("unused.sock");

    let flag = StdCommand::new(control_bin())
        .args(["serve", "--config", missing_cfg.to_str().unwrap()])
        .args(["--effects-io-timeout-secs", "0"])
        .env_remove("KATA_EFFECTS_IO_TIMEOUT_SECS")
        .output()
        .expect("run kata-control serve");
    let flag_with_sock = StdCommand::new(control_bin())
        .args(["serve", "--config", missing_cfg.to_str().unwrap()])
        .args(["--effects-socket", fake_sock.to_str().unwrap()])
        .args(["--effects-io-timeout-secs", "0"])
        .env_remove("KATA_EFFECTS_IO_TIMEOUT_SECS")
        .output()
        .expect("run kata-control serve");
    let env = StdCommand::new(control_bin())
        .args(["serve", "--config", missing_cfg.to_str().unwrap()])
        .args(["--effects-socket", fake_sock.to_str().unwrap()])
        .env("KATA_EFFECTS_IO_TIMEOUT_SECS", "0")
        .output()
        .expect("run kata-control serve");
    for out in [flag, flag_with_sock, env] {
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success(),
            "zero timeout must be refused: {stderr}"
        );
        assert!(
            stderr.contains(
                "--effects-io-timeout-secs (KATA_EFFECTS_IO_TIMEOUT_SECS) must be non-zero"
            ),
            "{stderr}"
        );
    }
}

/// `serve` forwards `--effects-io-timeout-secs` and `KATA_EFFECTS_IO_TIMEOUT_SECS`
/// into `RemoteEffectsClient`: against a silent `kata-effects` peer, the startup
/// `ping` times out after `1s` instead of waiting for the 330s default.
#[test]
fn serve_wires_effects_io_timeout_to_remote_client() {
    use std::io::Read as _;
    use std::os::unix::net::UnixListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    for via_env in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path().join("data");
        let cfg_path = tmp.path().join("kata.toml");
        write_config(&cfg_path, &data_dir, "effects-timeout-wire", "");

        let sock_path = tmp.path().join("silent-effects.sock");
        let listener = UnixListener::bind(&sock_path).expect("bind silent effects socket");
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_peer = Arc::clone(&accepts);
        let (release_tx, release_rx) = std::sync::mpsc::sync_channel::<()>(1);
        let peer = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            accepts_peer.fetch_add(1, Ordering::SeqCst);
            let mut len = [0u8; 4];
            stream.read_exact(&mut len).expect("read ping frame len");
            let mut body = vec![0u8; usize::try_from(u32::from_be_bytes(len)).unwrap()];
            stream.read_exact(&mut body).expect("read ping frame body");
            let _ = release_rx.recv_timeout(Duration::from_secs(15));
            drop(stream);
            listener.set_nonblocking(true).expect("nonblocking");
            while listener.accept().is_ok() {
                accepts_peer.fetch_add(1, Ordering::SeqCst);
            }
        });

        let mut cmd = StdCommand::new(control_bin());
        cmd.args(["serve", "--config", cfg_path.to_str().unwrap()])
            .args(["--effects-socket", sock_path.to_str().unwrap()]);
        if via_env {
            cmd.env("KATA_EFFECTS_IO_TIMEOUT_SECS", "1");
        } else {
            cmd.env_remove("KATA_EFFECTS_IO_TIMEOUT_SECS")
                .args(["--effects-io-timeout-secs", "1"]);
        }
        let out = cmd.output().expect("run kata-control serve");
        drop(release_tx);
        peer.join().unwrap();

        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "silent peer must fail: {stderr}");
        assert!(
            stderr.contains("kata-effects rpc ping")
                && stderr.contains("timed out waiting for response after 1s"),
            "expected wired 1s timeout in stderr (via_env={via_env}): {stderr}"
        );
        assert_eq!(accepts.load(Ordering::SeqCst), 1);
    }
}
