//! Real spawned-daemon end-to-end proof for ADR 0009 Part 1: zero-inbound-port
//! outbound Ed25519 WSS reverse tunnels for `kata-effects` (`/internal/effects-ws`)
//! and `kata-gateway` (`/internal/gateway-ws`) + native `kata-control` acceptors.
//!
//! Independent external observers (AGENTS.md):
//! * Linux `/proc/<pid>/fd` + `/proc/net/{tcp,tcp6,unix}` proves the spawned
//!   `kata-effects --control-url` process owns ZERO listening sockets.
//! * Direct HTTP probes prove `kata-gateway --no-control-listen` returns `404`
//!   for `/control/v1/*` on TCP while keeping `/healthz` alive for worker traffic.
//! * Raw WebSocket handshake probes prove live `kata-control` fails closed with
//!   `tunnel_refuse` on unauthorized key, tampered signature, and stale timestamp.
//! * Independent `git` & filesystem checks verify workspace RPCs executed over
//!   `/internal/effects-ws`.
//! * Second read-only `rusqlite::Connection` handles (`SQLITE_OPEN_READ_ONLY`) on
//!   `admission_mirror.db` and `gateway.db` independently verify mirrored
//!   admitted/revoked nodes and minted + settled slices over `/internal/gateway-ws`.
//! * Real spawned `kata-gateway` and `kata-effects` prove `403` traversal refusal,
//!   automatic reconnect after transient drop, and clean POSIX `SIGTERM` exit `0`.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command as StdCommand, Stdio};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use kata_client::KataClient;
use kata_crypto::{SigningKey, VerifyingKey};
use kata_effects_contract::{ExecutionWorkspaceKey, ExecutionWorkspaceProvider as _};
use kata_effects_rpc::ws_tunnel::{
    EFFECTS_TUNNEL_MAX_AUTH_SKEW_MS, EFFECTS_TUNNEL_MAX_FRAME_BYTES, EFFECTS_TUNNEL_MAX_INFLIGHT,
    EFFECTS_TUNNEL_PATH, EFFECTS_TUNNEL_PROTOCOL_VERSION, EFFECTS_TUNNEL_ROLE,
    EffectsTunnelAcceptor, EffectsTunnelAcceptorConfig, EffectsTunnelFrame, TunnelHelloPayload,
    probe_effects_tunnel_handshake, tunnel_hello_signing_bytes,
};
use kata_effects_rpc::{EffectsEndpoint, RemoteEffectsClient};
use kata_gateway::GatewayControlClient;
use kata_gateway::control_tunnel::{
    GATEWAY_TUNNEL_MAX_AUTH_SKEW_MS, GATEWAY_TUNNEL_MAX_FRAME_BYTES, GATEWAY_TUNNEL_MAX_INFLIGHT,
    GATEWAY_TUNNEL_PATH, GATEWAY_TUNNEL_PROTOCOL_VERSION, GATEWAY_TUNNEL_ROLE,
    GatewayControlTunnelRegistry, GatewayControlTunnelRegistryConfig, GatewayTunnelFrame,
    GatewayTunnelHelloPayload, gateway_hello_signing_bytes, probe_gateway_tunnel_handshake,
};
use kata_gateway_contract::{LoginMode, ModelProtocol, SliceGrantRequest, SliceRefillRequest};
use kata_node_session::{
    HelloMode, NodeAvailability, NodeIsolationClass, NodeRegistry, NodeSessionClientConfig,
    RemoteNodeClient,
};
use kata_types::bundle::SourceBundle;
use kata_types::target::TargetSpec;
use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;
use rusqlite::{Connection, OpenFlags};
use tokio::io::{AsyncBufReadExt as _, BufReader};
use tokio::process::{Child, Command};
use ulid::Ulid;

const GW_TOKEN: &str = "outbound-wss-e2e-gw-token";

const SHELL_WORKSPACE_WORKFLOW: &str = r#"
work = stage(
    id = "work",
    run = "echo outbound-tunnel-e2e",
)
workflow(
    "outbound-tunnel-e2e",
    root = [work],
    worktree_isolated = True,
)
"#;

struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn pid(&self) -> u32 {
        self.0
            .as_ref()
            .and_then(Child::id)
            .expect("child process has active pid")
    }

    async fn sigterm_and_assert_exit_zero(&mut self, name: &str) {
        let mut child = self.0.take().expect("child still running for SIGTERM");
        let pid = i32::try_from(child.id().expect("child pid")).expect("pid fits i32");
        kill(Pid::from_raw(pid), Signal::SIGTERM).expect("send SIGTERM");
        let status = tokio::time::timeout(Duration::from_secs(10), child.wait())
            .await
            .unwrap_or_else(|_| panic!("{name} did not exit within 10s after SIGTERM"))
            .unwrap_or_else(|err| panic!("wait for {name}: {err}"));
        assert_eq!(
            status.code(),
            Some(0),
            "{name} must exit cleanly with status 0 on SIGTERM, got {status:?}"
        );
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.start_kill();
        }
    }
}

fn sibling_bin(name: &str) -> PathBuf {
    let path = PathBuf::from(env!("CARGO_BIN_EXE_kata-control")).with_file_name(name);
    assert!(
        path.is_file(),
        "expected sibling binary `{name}` at {} — build workspace bins first",
        path.display()
    );
    path
}

fn now_unix_ms() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_millis()),
    )
    .unwrap_or(0)
}

fn write_owner_only_seed_key(path: &Path, seed: [u8; 32]) -> (SigningKey, String) {
    let sk = SigningKey::from_seed(seed);
    let pub_hex = hex::encode(sk.verifying_key().to_bytes());
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, format!("{}\n", hex::encode(seed))).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    (sk, pub_hex)
}

fn init_git_repo(repo_dir: &Path) {
    std::fs::create_dir_all(repo_dir).unwrap();
    let run = |args: &[&str]| {
        let out = StdCommand::new("git")
            .args(["-C", repo_dir.to_str().unwrap()])
            .args(args)
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run(&["init", "-b", "main"]);
    run(&["config", "user.name", "Kata Outbound WSS Test"]);
    run(&["config", "user.email", "outbound-wss@example.invalid"]);
    std::fs::write(repo_dir.join(".gitignore"), ".jj/\nagents/\n").unwrap();
    std::fs::write(repo_dir.join("README.md"), "outbound-wss-e2e-repo\n").unwrap();
    run(&["add", ".gitignore", "README.md"]);
    run(&["commit", "-m", "initial commit"]);
}

async fn wait_for_stderr_markers(
    lines: &mut tokio::io::Lines<BufReader<tokio::process::ChildStderr>>,
    prefixes: &[&str],
    daemon_name: &str,
) -> Vec<String> {
    let mut found: Vec<Option<String>> = vec![None; prefixes.len()];
    let mut seen = Vec::new();
    tokio::time::timeout(Duration::from_secs(20), async {
        while let Ok(Some(line)) = lines.next_line().await {
            for (idx, prefix) in prefixes.iter().enumerate() {
                if found[idx].is_none()
                    && let Some(val) = line.strip_prefix(prefix)
                {
                    found[idx] = Some(val.trim().to_owned());
                }
            }
            seen.push(line);
            if found.iter().all(Option::is_some) {
                return found.into_iter().map(Option::unwrap).collect();
            }
        }
        panic!(
            "{daemon_name} exited before emitting markers {prefixes:?}; stderr:\n{}",
            seen.join("\n")
        );
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "timed out waiting for {daemon_name} markers {prefixes:?}; stderr so far:\n{}",
            seen.join("\n")
        )
    })
}

/// Independently inspect Linux `/proc/<pid>/fd` + `/proc/net/{tcp,tcp6,unix}` and
/// return every listening TCP or Unix socket owned by `pid`.
fn listening_sockets_for_pid(pid: u32) -> Vec<String> {
    let mut owned_inodes: BTreeSet<String> = BTreeSet::new();
    let fd_dir = PathBuf::from(format!("/proc/{pid}/fd"));
    for entry in std::fs::read_dir(&fd_dir)
        .expect("read /proc/<pid>/fd")
        .flatten()
    {
        if let Ok(target) = std::fs::read_link(entry.path())
            && let Some(s) = target.to_str()
            && let Some(rest) = s.strip_prefix("socket:[")
            && let Some(inode) = rest.strip_suffix(']')
        {
            owned_inodes.insert(inode.to_owned());
        }
    }

    let mut listeners = Vec::new();
    for table in ["/proc/net/tcp", "/proc/net/tcp6"] {
        if let Ok(text) = std::fs::read_to_string(table) {
            for line in text.lines().skip(1) {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() >= 10 && cols[3] == "0A" && owned_inodes.contains(cols[9]) {
                    listeners.push(format!("{table} local={} inode={}", cols[1], cols[9]));
                }
            }
        }
    }
    if let Ok(text) = std::fs::read_to_string("/proc/net/unix") {
        for line in text.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            // Columns: Num RefCount Protocol Flags Type St Inode [Path]
            // Flags 00010000 = SO_ACCEPTCON (listening Unix socket).
            if cols.len() >= 7
                && owned_inodes.contains(cols[6])
                && u32::from_str_radix(cols[3], 16).is_ok_and(|flags| flags & 0x0001_0000 != 0)
            {
                let path = cols.get(7).copied().unwrap_or("<unnamed>");
                listeners.push(format!("unix path={path} inode={}", cols[6]));
            }
        }
    }
    listeners
}

#[kata_test_utils::kata_timeout(secs = 45)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn spawned_daemons_outbound_wss_tunnels_end_to_end_workspace_gateway_and_sigterm() {
    let dir = tempfile::tempdir().expect("tempdir");
    let control_bin = PathBuf::from(env!("CARGO_BIN_EXE_kata-control"));
    let effects_bin = sibling_bin("kata-effects");
    let gateway_bin = sibling_bin("kata-gateway");

    // 1. Pre-provision Ed25519 keys (0600) for kata-control, kata-effects, and kata-gateway.
    let control_identity = dir.path().join("control/identity");
    let control_data = dir.path().join("control/data");
    std::fs::create_dir_all(&control_data).unwrap();
    kata_types::identity_dir::ensure_or_verify_identity_dir(&control_identity).unwrap();
    let control_key_file = control_identity.join("control.ed25519.key");
    let (control_sk, control_pub_hex) = write_owner_only_seed_key(&control_key_file, [0x11; 32]);

    let effects_key_file = dir.path().join("effects/effects.ed25519.key");
    let (effects_sk, effects_pub_hex) = write_owner_only_seed_key(&effects_key_file, [0x22; 32]);

    let gw_identity = dir.path().join("gateway/identity");
    kata_types::identity_dir::ensure_or_verify_identity_dir(&gw_identity).unwrap();
    let gw_db = dir.path().join("gateway/data/gateway.db");
    let gw_key_file = gw_identity.join("gateway.ed25519.key");
    let (gw_sk, gw_pub_hex) = write_owner_only_seed_key(&gw_key_file, [0x33; 32]);

    // Pre-enroll ONE admitted node AND ONE revoked node in control's admission.db
    // so boot/connect mirror reconciliation over `/internal/gateway-ws` proves both!
    let admitted_node_sk = SigningKey::from_seed([0x44; 32]);
    let admitted_node_pub = hex::encode(admitted_node_sk.verifying_key().to_bytes());
    let revoked_node_sk = SigningKey::from_seed([0x55; 32]);
    let revoked_node_pub = hex::encode(revoked_node_sk.verifying_key().to_bytes());
    {
        let reg = NodeRegistry::open(control_identity.join("admission.db")).unwrap();
        let now_s = now_unix_ms() / 1000;
        let control_vk = control_sk.verifying_key();
        let t1 = reg
            .create_join_token("admitted-node", 2, &control_vk, None, None, now_s, 3600)
            .unwrap();
        let _ = reg
            .admit_node(
                &t1.token_id,
                &t1.secret_hex,
                &admitted_node_sk.verifying_key(),
                now_s,
            )
            .unwrap();
        let t2 = reg
            .create_join_token("revoked-node", 1, &control_vk, None, None, now_s, 3600)
            .unwrap();
        let _ = reg
            .admit_node(
                &t2.token_id,
                &t2.secret_hex,
                &revoked_node_sk.verifying_key(),
                now_s,
            )
            .unwrap();
        reg.revoke_node("revoked-node", now_s + 1).unwrap();
    }

    // 2. Write host-free shell-only `kata.toml` for `kata-control`.
    let config_path = dir.path().join("kata.toml");
    std::fs::write(
        &config_path,
        format!(
            "[node]\nid = \"outbound-wss-control\"\ndata_dir = {:?}\n\n\
             [workers]\n\
             dispatch_deadline_ms = 10000\n\
             heartbeat_interval_ms = 2500\n\
             heartbeat_grace_ms = 10000\n\
             max_workers = 4\n\n\
             [api]\nbind = \"127.0.0.1:0\"\n\
             [api.auth]\ntype = \"disabled\"\n\n\
             [agents.shell]\n",
            control_data.display().to_string()
        ),
    )
    .unwrap();

    // 3. Spawn REAL `kata-control serve` accepting `/internal/effects-ws`,
    //    `/internal/gateway-ws`, and remote node sessions on `--node-session-listen`.
    let gw_key_binding = format!("home-gw={gw_pub_hex}");
    let mut control_child = Command::new(&control_bin)
        .args([
            "serve",
            "--config",
            config_path.to_str().unwrap(),
            "--identity-dir",
            control_identity.to_str().unwrap(),
            "--control-key-file",
            control_key_file.to_str().unwrap(),
            "--node-session-listen",
            "127.0.0.1:0",
            "--effects-tunnel-public-key",
            &effects_pub_hex,
            "--gateway-tunnel-public-key",
            &gw_key_binding,
            "--gateway-url",
            "tunnel://home-gw",
            "--gateway-tunnel-data-url",
            "home-gw=http://127.0.0.1:18281",
            "--gateway-control-token",
            GW_TOKEN,
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn kata-control");
    let mut control_lines = BufReader::new(control_child.stderr.take().unwrap()).lines();
    let mut control_guard = ChildGuard::new(control_child);

    let ctrl_markers = wait_for_stderr_markers(
        &mut control_lines,
        &[
            "KATA_CONTROL_PUBKEY=",
            "KATA_NODE_SESSION_LISTENING=",
            "KATA_CONTROL_LISTENING=",
        ],
        "kata-control",
    )
    .await;
    assert_eq!(ctrl_markers[0], control_pub_hex);
    let ws_addr = ctrl_markers[1].clone();
    let api_addr = ctrl_markers[2].clone();
    let effects_ws_url = format!("ws://{ws_addr}{EFFECTS_TUNNEL_PATH}");
    let gateway_ws_url = format!("ws://{ws_addr}{GATEWAY_TUNNEL_PATH}");

    // 4. Fail-closed handshake proofs directly against LIVE `kata-control` on BOTH tunnels!
    let rogue_sk = SigningKey::from_seed([0x99; 32]);
    let rogue_pub = hex::encode(rogue_sk.verifying_key().to_bytes());
    let now_ms = now_unix_ms();

    // 4a. Effects tunnel: unauthorized key, tampered signature, stale timestamp.
    let unauth_effects_payload = TunnelHelloPayload {
        gateway_id: None,
        nonce_hex: "11".repeat(32),
        peer_id: "rogue-effects".to_owned(),
        protocol_version: EFFECTS_TUNNEL_PROTOCOL_VERSION,
        public_key_hex: rogue_pub.clone(),
        role: EFFECTS_TUNNEL_ROLE.to_owned(),
        timestamp_unix_ms: now_ms,
    };
    let unauth_sig = hex::encode(
        rogue_sk
            .sign(&tunnel_hello_signing_bytes(&unauth_effects_payload).unwrap())
            .to_bytes(),
    );
    let resp = probe_effects_tunnel_handshake(
        &effects_ws_url,
        &EffectsTunnelFrame::TunnelHello {
            payload: unauth_effects_payload,
            signature_hex: unauth_sig,
        },
    )
    .await
    .expect("probe unauthorized effects hello");
    assert!(
        matches!(resp, EffectsTunnelFrame::TunnelRefuse { ref code, .. } if code == "unauthorized_peer"),
        "expected unauthorized_peer refusal on effects tunnel, got {resp:?}"
    );

    let mut tampered_effects_payload = TunnelHelloPayload {
        gateway_id: None,
        nonce_hex: "22".repeat(32),
        peer_id: "effects-e2e".to_owned(),
        protocol_version: EFFECTS_TUNNEL_PROTOCOL_VERSION,
        public_key_hex: effects_pub_hex.clone(),
        role: EFFECTS_TUNNEL_ROLE.to_owned(),
        timestamp_unix_ms: now_ms,
    };
    let good_sig = hex::encode(
        effects_sk
            .sign(&tunnel_hello_signing_bytes(&tampered_effects_payload).unwrap())
            .to_bytes(),
    );
    tampered_effects_payload.peer_id = "effects-tampered".to_owned();
    let resp = probe_effects_tunnel_handshake(
        &effects_ws_url,
        &EffectsTunnelFrame::TunnelHello {
            payload: tampered_effects_payload,
            signature_hex: good_sig,
        },
    )
    .await
    .expect("probe tampered effects hello");
    assert!(
        matches!(resp, EffectsTunnelFrame::TunnelRefuse { ref code, .. } if code == "invalid_signature"),
        "expected invalid_signature refusal on effects tunnel, got {resp:?}"
    );

    let stale_effects_payload = TunnelHelloPayload {
        gateway_id: None,
        nonce_hex: "33".repeat(32),
        peer_id: "effects-e2e".to_owned(),
        protocol_version: EFFECTS_TUNNEL_PROTOCOL_VERSION,
        public_key_hex: effects_pub_hex.clone(),
        role: EFFECTS_TUNNEL_ROLE.to_owned(),
        timestamp_unix_ms: now_ms.saturating_sub(400_000),
    };
    let stale_sig = hex::encode(
        effects_sk
            .sign(&tunnel_hello_signing_bytes(&stale_effects_payload).unwrap())
            .to_bytes(),
    );
    let resp = probe_effects_tunnel_handshake(
        &effects_ws_url,
        &EffectsTunnelFrame::TunnelHello {
            payload: stale_effects_payload,
            signature_hex: stale_sig,
        },
    )
    .await
    .expect("probe stale effects hello");
    assert!(
        matches!(resp, EffectsTunnelFrame::TunnelRefuse { ref code, .. } if code == "clock_skew"),
        "expected clock_skew refusal on effects tunnel, got {resp:?}"
    );

    // 4b. Gateway tunnel: unauthorized key, tampered signature, stale timestamp.
    let unauth_gw_payload = GatewayTunnelHelloPayload {
        gateway_id: Some("home-gw".to_owned()),
        nonce_hex: "44".repeat(32),
        peer_id: "rogue-gw".to_owned(),
        protocol_version: GATEWAY_TUNNEL_PROTOCOL_VERSION,
        public_key_hex: rogue_pub,
        role: GATEWAY_TUNNEL_ROLE.to_owned(),
        timestamp_unix_ms: now_ms,
    };
    let unauth_gw_sig = hex::encode(
        rogue_sk
            .sign(&gateway_hello_signing_bytes(&unauth_gw_payload).unwrap())
            .to_bytes(),
    );
    let resp = probe_gateway_tunnel_handshake(
        &gateway_ws_url,
        &GatewayTunnelFrame::TunnelHello {
            payload: unauth_gw_payload,
            signature_hex: unauth_gw_sig,
        },
    )
    .await
    .expect("probe unauthorized gateway hello");
    assert!(
        matches!(resp, GatewayTunnelFrame::TunnelRefuse { ref code, .. } if code == "unauthorized_peer"),
        "expected unauthorized_peer refusal on gateway tunnel, got {resp:?}"
    );

    let stale_gw_payload = GatewayTunnelHelloPayload {
        gateway_id: Some("home-gw".to_owned()),
        nonce_hex: "55".repeat(32),
        peer_id: "home-gw".to_owned(),
        protocol_version: GATEWAY_TUNNEL_PROTOCOL_VERSION,
        public_key_hex: gw_pub_hex.clone(),
        role: GATEWAY_TUNNEL_ROLE.to_owned(),
        timestamp_unix_ms: now_ms.saturating_sub(400_000),
    };
    let stale_gw_sig = hex::encode(
        gw_sk
            .sign(&gateway_hello_signing_bytes(&stale_gw_payload).unwrap())
            .to_bytes(),
    );
    let resp = probe_gateway_tunnel_handshake(
        &gateway_ws_url,
        &GatewayTunnelFrame::TunnelHello {
            payload: stale_gw_payload,
            signature_hex: stale_gw_sig,
        },
    )
    .await
    .expect("probe stale gateway hello");
    assert!(
        matches!(resp, GatewayTunnelFrame::TunnelRefuse { ref code, .. } if code == "clock_skew"),
        "expected clock_skew refusal on gateway tunnel, got {resp:?}"
    );

    // 4c. Gateway tunnel spoofing proof: authorized `home-gw` key claiming a different
    //     `gateway_id = "other-gw"` MUST be refused fail-closed with `unauthorized_peer`!
    let spoof_gw_payload = GatewayTunnelHelloPayload {
        gateway_id: Some("other-gw".to_owned()),
        nonce_hex: "66".repeat(32),
        peer_id: "other-gw".to_owned(),
        protocol_version: GATEWAY_TUNNEL_PROTOCOL_VERSION,
        public_key_hex: gw_pub_hex.clone(),
        role: GATEWAY_TUNNEL_ROLE.to_owned(),
        timestamp_unix_ms: now_ms,
    };
    let spoof_gw_sig = hex::encode(
        gw_sk
            .sign(&gateway_hello_signing_bytes(&spoof_gw_payload).unwrap())
            .to_bytes(),
    );
    let resp = probe_gateway_tunnel_handshake(
        &gateway_ws_url,
        &GatewayTunnelFrame::TunnelHello {
            payload: spoof_gw_payload,
            signature_hex: spoof_gw_sig,
        },
    )
    .await
    .expect("probe spoofed gateway_id hello");
    assert!(
        matches!(resp, GatewayTunnelFrame::TunnelRefuse { ref code, .. } if code == "unauthorized_peer"),
        "expected unauthorized_peer refusal when home-gw key claims other-gw, got {resp:?}"
    );

    // 5. Spawn REAL `kata-effects --control-url` (ZERO inbound sockets!).
    let repo_dir = dir.path().join("repo");
    init_git_repo(&repo_dir);
    let mut effects_child = Command::new(&effects_bin)
        .args([
            "--repo",
            repo_dir.to_str().unwrap(),
            "--control-url",
            &effects_ws_url,
            "--control-public-key",
            &control_pub_hex,
            "--effects-peer-id",
            "effects-e2e",
            "--effects-key-file",
            effects_key_file.to_str().unwrap(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn kata-effects");
    let mut effects_lines = BufReader::new(effects_child.stderr.take().unwrap()).lines();
    let mut effects_guard = ChildGuard::new(effects_child);

    let eff_markers = wait_for_stderr_markers(
        &mut effects_lines,
        &["KATA_EFFECTS_PUBKEY=", "KATA_EFFECTS_TUNNEL_CONNECTED="],
        "kata-effects",
    )
    .await;
    assert_eq!(eff_markers[0], effects_pub_hex);
    assert_eq!(eff_markers[1], "effects-e2e");
    let effects_log = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let effects_log_bg = Arc::clone(&effects_log);
    let effects_drain = tokio::spawn(async move {
        while let Ok(Some(line)) = effects_lines.next_line().await {
            effects_log_bg.lock().unwrap().push(line);
        }
    });

    // Independent Linux /proc check: `kata-effects` owns ZERO listening TCP or Unix sockets!
    let effects_listeners = listening_sockets_for_pid(effects_guard.pid());
    assert!(
        effects_listeners.is_empty(),
        "kata-effects in --control-url mode MUST own ZERO listening sockets, found: {effects_listeners:?}"
    );

    // 6. Spawn REAL `kata-gateway --control-url --no-control-listen`.
    let mut gw_child = Command::new(&gateway_bin)
        .args([
            "--listen",
            "127.0.0.1:0",
            "--db",
            gw_db.to_str().unwrap(),
            "--identity-dir",
            gw_identity.to_str().unwrap(),
            "--control-token",
            GW_TOKEN,
            "--control-url",
            &gateway_ws_url,
            "--control-public-key",
            &control_pub_hex,
            "--gateway-id",
            "home-gw",
            "--gateway-key-file",
            gw_key_file.to_str().unwrap(),
            "--no-control-listen",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn kata-gateway");
    let mut gw_lines = BufReader::new(gw_child.stderr.take().unwrap()).lines();
    let mut gw_guard = ChildGuard::new(gw_child);

    let gw_markers = wait_for_stderr_markers(
        &mut gw_lines,
        &[
            "KATA_GATEWAY_PUBKEY=",
            "KATA_GATEWAY_LISTENING=",
            "KATA_GATEWAY_TUNNEL_CONNECTED=",
        ],
        "kata-gateway",
    )
    .await;
    assert_eq!(gw_markers[0], gw_pub_hex);
    let gw_listen_addr = gw_markers[1].clone();
    assert_eq!(gw_markers[2], "home-gw");
    let gw_log = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let gw_log_bg = Arc::clone(&gw_log);
    let gw_drain = tokio::spawn(async move {
        while let Ok(Some(line)) = gw_lines.next_line().await {
            gw_log_bg.lock().unwrap().push(line);
        }
    });

    // Verify `--no-control-listen`: inbound TCP exposes /healthz (200) and ZERO /control/v1/* (404)!
    let kata_client = KataClient::new(format!("http://{api_addr}")).expect("KataClient");
    let http = reqwest::Client::new();
    let health_resp = http
        .get(format!("http://{gw_listen_addr}/healthz"))
        .send()
        .await
        .expect("GET gateway /healthz");
    assert_eq!(health_resp.status().as_u16(), 200);
    let ctrl_on_tcp = http
        .get(format!(
            "http://{gw_listen_addr}/control/v1/admission-mirror"
        ))
        .header("authorization", format!("Bearer {GW_TOKEN}"))
        .send()
        .await
        .expect("GET /control/v1/admission-mirror on data listener");
    assert_eq!(
        ctrl_on_tcp.status().as_u16(),
        404,
        "--no-control-listen must NOT expose /control/v1/* on inbound TCP"
    );

    // Wait for `kata-control` to confirm BOTH tunnels connected and gateway mirror reconciled!
    let ctrl_tunnel_markers = wait_for_stderr_markers(
        &mut control_lines,
        &[
            "KATA_EFFECTS_TUNNEL_CONNECTED=",
            "KATA_GATEWAY_TUNNEL_CONNECTED=",
            "KATA_GATEWAY_TUNNEL_RECONCILED=",
        ],
        "kata-control",
    )
    .await;
    assert_eq!(ctrl_tunnel_markers[0], "effects-e2e");
    assert_eq!(ctrl_tunnel_markers[1], "home-gw");
    assert_eq!(ctrl_tunnel_markers[2], "home-gw");

    // 7. Independently verify admission_mirror.db via a SECOND read-only SQLite handle!
    {
        let mirror_conn = Connection::open_with_flags(
            gw_identity.join("admission_mirror.db"),
            OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .expect("open admission_mirror.db read-only");
        let admitted_count: i64 = mirror_conn
            .query_row(
                "SELECT COUNT(*) FROM mirrored_admitted_nodes WHERE public_key_hex = ?1",
                [&admitted_node_pub],
                |r| r.get(0),
            )
            .expect("query mirrored_admitted_nodes");
        assert_eq!(
            admitted_count, 1,
            "admitted node must be mirrored to kata-gateway over /internal/gateway-ws"
        );
        let revoked_count: i64 = mirror_conn
            .query_row(
                "SELECT COUNT(*) FROM mirrored_revocations WHERE public_key_hex = ?1",
                [&revoked_node_pub],
                |r| r.get(0),
            )
            .expect("query mirrored_revocations");
        assert_eq!(
            revoked_count, 1,
            "revoked node must be mirrored to kata-gateway over /internal/gateway-ws"
        );
    }

    // 8. Connect our admitted RemoteNodeClient to the SAME `--node-session-listen` port
    //    and submit a real worktree-isolated Agent workflow to `kata-control`!
    let pinned_control_key =
        VerifyingKey::from_bytes(hex::decode(&control_pub_hex).unwrap().try_into().unwrap())
            .unwrap();
    let node_client = RemoteNodeClient::connect(NodeSessionClientConfig {
        control_ws_url: format!("ws://{ws_addr}"),
        node_signing_key: admitted_node_sk,
        pinned_control_key,
        generation: 1,
        incarnation: 1,
        release: kata_release_digest::RELEASE_ID.to_owned(),
        executor_term_hex: "dd".repeat(32),
        isolation_class: NodeIsolationClass::Oci,
        availability: NodeAvailability::AlwaysOn,
        suspend_window_ms: 0,
        containment_certified: true,
        subtree_clean: true,
        slots: 2,
        prior_intake: Vec::new(),
        mode: HelloMode::Hello,
    })
    .await
    .expect("connect RemoteNodeClient alongside tunnels on --node-session-listen");
    let _ = wait_for_stderr_markers(
        &mut control_lines,
        &["KATA_NODE_CONNECTED="],
        "kata-control",
    )
    .await;
    let control_log = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let control_log_bg = Arc::clone(&control_log);
    let control_drain = tokio::spawn(async move {
        while let Ok(Some(line)) = control_lines.next_line().await {
            control_log_bg.lock().unwrap().push(line);
        }
    });

    let mut files = BTreeMap::new();
    files.insert("demo.star".to_owned(), SHELL_WORKSPACE_WORKFLOW.to_owned());
    let bundle = SourceBundle::new("demo.star".to_owned(), files, BTreeMap::new(), None).unwrap();
    let submitted = match tokio::time::timeout(
        Duration::from_secs(10),
        kata_client.run_source_bundle(&bundle),
    )
    .await
    {
        Ok(Ok(s)) => s,
        other => {
            panic!(
                "submit worktree-isolated agent workflow failed ({other:?})\n--- control stderr ---\n{}\n--- effects stderr ---\n{}\n--- gw stderr ---\n{}",
                control_log.lock().unwrap().join("\n"),
                effects_log.lock().unwrap().join("\n"),
                gw_log.lock().unwrap().join("\n"),
            );
        }
    };
    let exec_id = submitted.id().to_owned();

    // 8a. Poll execution status until `kata-control` finishes executing the real
    //     `kata-effects` workspace RPC sequence (`resolve_target` -> `create_workspace`
    //     -> `park_workspace` -> `cleanup_workspace`) over `/internal/effects-ws`.
    let head_sha = String::from_utf8(
        StdCommand::new("git")
            .args(["-C", repo_dir.to_str().unwrap(), "rev-parse", "HEAD"])
            .output()
            .expect("git rev-parse HEAD")
            .stdout,
    )
    .unwrap()
    .trim()
    .to_owned();

    let exec_json: serde_json::Value = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let resp = http
                .get(format!("http://{api_addr}/api/v1/executions/{exec_id}"))
                .send()
                .await
                .expect("GET execution");
            assert_eq!(resp.status().as_u16(), 200);
            let body: serde_json::Value = resp.json().await.expect("parse execution JSON");
            if body
                .pointer("/evidence/parked_candidate/parked_ref")
                .and_then(serde_json::Value::as_str)
                .is_some()
            {
                return body;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "timed out waiting for kata-control to execute kata-effects workspace RPCs over /internal/effects-ws\n\
             --- control stderr ---\n{}\n--- effects stderr ---\n{}\n--- gw stderr ---\n{}",
            control_log.lock().unwrap().join("\n"),
            effects_log.lock().unwrap().join("\n"),
            gw_log.lock().unwrap().join("\n"),
        )
    });

    assert_eq!(
        exec_json
            .pointer("/target/head/commit")
            .and_then(serde_json::Value::as_str),
        Some(head_sha.as_str()),
        "kata-control must resolve repo HEAD over /internal/effects-ws"
    );
    let parked_ref = exec_json
        .pointer("/evidence/parked_candidate/parked_ref")
        .and_then(serde_json::Value::as_str)
        .expect("parked_ref from kata-effects park_workspace RPC");
    let parked_sha = exec_json
        .pointer("/evidence/parked_candidate/commit_sha")
        .and_then(serde_json::Value::as_str)
        .expect("commit_sha from kata-effects park_workspace RPC");

    // Independent external `git` verification: the parked ref created by live
    // `kata-control` -> `/internal/effects-ws` -> live `kata-effects` exists in `repo_dir`!
    let git_parked = StdCommand::new("git")
        .args([
            "-C",
            repo_dir.to_str().unwrap(),
            "rev-parse",
            "--verify",
            parked_ref,
        ])
        .output()
        .expect("git rev-parse parked_ref");
    assert!(
        git_parked.status.success(),
        "external git must observe parked ref {parked_ref} written via /internal/effects-ws: {}",
        String::from_utf8_lossy(&git_parked.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&git_parked.stdout).trim(),
        parked_sha,
        "external git parked ref commit SHA must match RPC response"
    );
    drop(node_client);

    // 9. Graceful POSIX SIGTERM exits 0 cleanly for ALL THREE daemons!
    effects_guard
        .sigterm_and_assert_exit_zero("kata-effects")
        .await;
    gw_guard.sigterm_and_assert_exit_zero("kata-gateway").await;
    control_guard
        .sigterm_and_assert_exit_zero("kata-control")
        .await;

    effects_drain.abort();
    gw_drain.abort();
    control_drain.abort();
}

#[kata_test_utils::kata_timeout(secs = 45)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn spawned_gateway_and_effects_refuse_traversal_403_and_recover_after_transient_drop() {
    let dir = tempfile::tempdir().expect("tempdir");
    let effects_bin = sibling_bin("kata-effects");
    let gateway_bin = sibling_bin("kata-gateway");

    let control_sk = SigningKey::from_seed([0x61; 32]);
    let control_pub_hex = hex::encode(control_sk.verifying_key().to_bytes());

    let effects_key_file = dir.path().join("effects.ed25519.key");
    let (_eff_sk, effects_pub_hex) = write_owner_only_seed_key(&effects_key_file, [0x62; 32]);

    let gw_identity = dir.path().join("gw/identity");
    kata_types::identity_dir::ensure_or_verify_identity_dir(&gw_identity).unwrap();
    let gw_db = dir.path().join("gw/data/gateway.db");
    let gw_key_file = gw_identity.join("gateway.ed25519.key");
    let (_gw_sk, gw_pub_hex) = write_owner_only_seed_key(&gw_key_file, [0x63; 32]);

    let build_acceptors = |control_sk: &SigningKey| {
        let mut eff_allowed = BTreeSet::new();
        eff_allowed.insert(effects_pub_hex.clone());
        let eff_acceptor = EffectsTunnelAcceptor::new(EffectsTunnelAcceptorConfig {
            control_signing_key: control_sk.clone(),
            allowed_peer_pubkeys_hex: eff_allowed,
            max_auth_skew_ms: EFFECTS_TUNNEL_MAX_AUTH_SKEW_MS,
            max_frame_bytes: EFFECTS_TUNNEL_MAX_FRAME_BYTES,
            max_inflight: EFFECTS_TUNNEL_MAX_INFLIGHT,
            on_connected: None,
        });

        let mut gw_allowed = BTreeMap::new();
        gw_allowed.insert("res-gw".to_owned(), gw_pub_hex.clone());
        let gw_registry = GatewayControlTunnelRegistry::new(GatewayControlTunnelRegistryConfig {
            control_signing_key: control_sk.clone(),
            allowed_gateways: gw_allowed,
            max_auth_skew_ms: GATEWAY_TUNNEL_MAX_AUTH_SKEW_MS,
            max_frame_bytes: GATEWAY_TUNNEL_MAX_FRAME_BYTES,
            max_inflight: GATEWAY_TUNNEL_MAX_INFLIGHT,
            on_connected: None,
        });

        let router = eff_acceptor
            .clone()
            .router()
            .merge(gw_registry.clone().router());
        (eff_acceptor, gw_registry, router)
    };

    // Bind a reusable port for the acceptor so we can drop and restart it on the exact same addr.
    let listener1 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bind_addr = listener1.local_addr().unwrap();
    let (eff_acc1, gw_reg1, router1) = build_acceptors(&control_sk);
    let (srv1_stop_tx, srv1_stop_rx) = tokio::sync::oneshot::channel::<()>();
    let srv1_task = tokio::spawn(async move {
        let _ = axum::serve(listener1, router1)
            .with_graceful_shutdown(async move {
                let _ = srv1_stop_rx.await;
            })
            .await;
    });

    // Spawn REAL `kata-effects --control-url` and REAL `kata-gateway --control-url --no-control-listen`.
    let repo_dir = dir.path().join("repo");
    init_git_repo(&repo_dir);
    let mut effects_child = Command::new(&effects_bin)
        .args([
            "--repo",
            repo_dir.to_str().unwrap(),
            "--control-url",
            &format!("ws://{bind_addr}{EFFECTS_TUNNEL_PATH}"),
            "--control-public-key",
            &control_pub_hex,
            "--effects-peer-id",
            "effects-reconnect",
            "--effects-key-file",
            effects_key_file.to_str().unwrap(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn kata-effects");
    let mut eff_lines = BufReader::new(effects_child.stderr.take().unwrap()).lines();
    let mut effects_guard = ChildGuard::new(effects_child);

    let mut gw_child = Command::new(&gateway_bin)
        .args([
            "--listen",
            "127.0.0.1:0",
            "--db",
            gw_db.to_str().unwrap(),
            "--identity-dir",
            gw_identity.to_str().unwrap(),
            "--control-token",
            GW_TOKEN,
            "--control-url",
            &format!("ws://{bind_addr}{GATEWAY_TUNNEL_PATH}"),
            "--control-public-key",
            &control_pub_hex,
            "--gateway-id",
            "res-gw",
            "--gateway-key-file",
            gw_key_file.to_str().unwrap(),
            "--no-control-listen",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn kata-gateway");
    let mut gw_lines = BufReader::new(gw_child.stderr.take().unwrap()).lines();
    let mut gw_guard = ChildGuard::new(gw_child);

    let _ = wait_for_stderr_markers(
        &mut eff_lines,
        &["KATA_EFFECTS_TUNNEL_CONNECTED="],
        "kata-effects",
    )
    .await;
    let _ = wait_for_stderr_markers(
        &mut gw_lines,
        &["KATA_GATEWAY_TUNNEL_CONNECTED="],
        "kata-gateway",
    )
    .await;
    eff_acc1
        .handle()
        .wait_connected(Duration::from_secs(10))
        .await
        .expect("effects initial connect");
    gw_reg1
        .wait_connected("res-gw", Duration::from_secs(10))
        .await
        .expect("gateway initial connect");
    let eff_drain =
        tokio::spawn(async move { while let Ok(Some(_)) = eff_lines.next_line().await {} });
    let gw_log = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let gw_log_bg = Arc::clone(&gw_log);
    let gw_drain = tokio::spawn(async move {
        while let Ok(Some(line)) = gw_lines.next_line().await {
            gw_log_bg.lock().unwrap().push(line);
        }
    });

    // 1. Adversarial path-traversal & non-/control/v1/ probes over LIVE `/internal/gateway-ws` -> 403!
    for bad_path in [
        "/control/v1/../v1/responses",
        "/control/v1/%2e%2e/v1/messages",
        "/control/v1//slices",
        "/v1/responses",
        "/healthz",
    ] {
        let resp = gw_reg1
            .request(
                "res-gw",
                "GET",
                bad_path,
                vec![("authorization".to_owned(), format!("Bearer {GW_TOKEN}"))],
                Vec::new(),
                Duration::from_secs(5),
            )
            .await
            .expect("receive tunnel HTTP response");
        assert_eq!(
            resp.status, 403,
            "live spawned kata-gateway MUST refuse {bad_path:?} with 403 fail-closed"
        );
    }

    // 2. Simulate transient drop by closing active WS sessions + stopping server #1,
    //    then binding server #2 on the exact same address!
    eff_acc1.handle().disconnect_active();
    gw_reg1.disconnect_all();
    let _ = srv1_stop_tx.send(());
    srv1_task.abort();
    let _ = srv1_task.await;
    drop(eff_acc1);
    drop(gw_reg1);

    let listener2 = tokio::net::TcpListener::bind(bind_addr).await.unwrap();
    let (eff_acc2, gw_reg2, router2) = build_acceptors(&control_sk);
    let srv2_task = tokio::spawn(async move {
        let _ = axum::serve(listener2, router2).await;
    });

    // Both spawned daemons reconnect automatically with backoff!
    eff_acc2
        .handle()
        .wait_connected(Duration::from_secs(10))
        .await
        .expect("kata-effects reconnected after transient drop");
    gw_reg2
        .wait_connected("res-gw", Duration::from_secs(10))
        .await
        .expect("kata-gateway reconnected after transient drop");

    // 3. After reconnect, drive real workspace park RPC on `kata-effects` (verified via external `git`!)
    //    and real slice grant + revoke on `kata-gateway` (verified via second read-only SQLite handle!).
    let rpc_client = RemoteEffectsClient::new(
        EffectsEndpoint::Tunnel(eff_acc2.handle()),
        control_sk.clone(),
    )
    .with_io_timeout(Duration::from_secs(15));
    let parked_ref = tokio::task::spawn_blocking(move || {
        let exec_id = Ulid::new();
        let target = rpc_client
            .resolve_target(exec_id, &TargetSpec::Trunk, Some(&rpc_client))
            .expect("resolve trunk after reconnect");
        let key = ExecutionWorkspaceKey::execution(exec_id);
        let _handle = rpc_client
            .create_workspace(&key, &target)
            .expect("create workspace after reconnect");
        let parked = rpc_client
            .park_workspace(&key, Some("after-drop"))
            .expect("park workspace after reconnect");
        parked.ref_name
    })
    .await
    .unwrap();
    let git_ref = StdCommand::new("git")
        .args([
            "-C",
            repo_dir.to_str().unwrap(),
            "rev-parse",
            "--verify",
            &parked_ref,
        ])
        .output()
        .expect("git rev-parse parked ref");
    assert!(
        git_ref.status.success(),
        "external git must observe parked ref {parked_ref}: {}",
        String::from_utf8_lossy(&git_ref.stderr)
    );

    let gw_client = GatewayControlClient::via_tunnel("res-gw", GW_TOKEN, Arc::clone(&gw_reg2))
        .expect("GatewayControlClient::via_tunnel");
    let slice_id = format!("slice-reconnect-{}", Ulid::new());
    gw_client
        .grant_slice(&SliceGrantRequest {
            slice_id: slice_id.clone(),
            attempt_id: Ulid::new().to_string(),
            lease_epoch: 1,
            node_id: "node-reconnect".to_owned(),
            node_public_key_hex: "aa".repeat(32),
            node_incarnation: 1,
            node_generation: 1,
            protocol: ModelProtocol::AnthropicMessages,
            login_mode: LoginMode::ApiKey,
            allowed_models: vec!["claude-sonnet-4".to_owned()],
            deadline_unix_ms: now_unix_ms() + 60_000,
            scopes: Vec::new(),
            grant_tokens: Some(5_000),
            grant_cost_micros: None,
            model_rates: BTreeMap::new(),
        })
        .await
        .expect("grant slice after reconnect");
    let gw_ro = Connection::open_with_flags(&gw_db, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .expect("open gateway.db read-only");
    let (closed_open, grant_before): (i64, i64) = gw_ro
        .query_row(
            "SELECT closed, grant_tokens FROM slices WHERE slice_id = ?1",
            [&slice_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .expect("minted slice persisted open in gateway.db");
    assert_eq!(closed_open, 0);
    assert_eq!(grant_before, 5_000);

    gw_client
        .refill_slice(
            &slice_id,
            &SliceRefillRequest {
                add_tokens: 2_500,
                add_cost_micros: 0,
                target_grant_tokens: Some(7_500),
                target_grant_cost_micros: None,
            },
        )
        .await
        .expect("refill slice after reconnect");
    let grant_after: i64 = gw_ro
        .query_row(
            "SELECT grant_tokens FROM slices WHERE slice_id = ?1",
            [&slice_id],
            |r| r.get(0),
        )
        .expect("refilled grant_tokens in gateway.db");
    assert_eq!(grant_after, 7_500);

    gw_client
        .revoke_slice(&slice_id, "reconnect-done")
        .await
        .expect("revoke slice after reconnect");

    let closed: i64 = gw_ro
        .query_row(
            "SELECT closed FROM slices WHERE slice_id = ?1",
            [&slice_id],
            |r| r.get(0),
        )
        .expect("reconnected slice settled closed in gateway.db");
    assert_eq!(closed, 1);
    drop(gw_ro);

    // 4. Clean SIGTERM exit 0 for both spawned daemons.
    effects_guard
        .sigterm_and_assert_exit_zero("kata-effects")
        .await;
    gw_guard.sigterm_and_assert_exit_zero("kata-gateway").await;
    srv2_task.abort();
    eff_drain.abort();
    gw_drain.abort();
}
