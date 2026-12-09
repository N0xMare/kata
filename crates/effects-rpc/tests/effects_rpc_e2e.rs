//! End-to-end conformance test for `kata-effects-rpc` over a real Unix domain
//! socket backed by a real `JjBackend` + `RecordingForge`.
//!
//! Asserts outcomes through an independent `git` process outside kata
//! (AGENTS.md external-observer rule).

use std::collections::HashMap;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use kata_crypto::SigningKey;
use kata_effects_contract::{
    AppliedCandidate, CommittedEffect, ExecutionLiveness, ExecutionWorkspaceBackend,
    ExecutionWorkspaceHandle, ExecutionWorkspaceKey, ExecutionWorkspaceProvider,
    ExecutionWorkspaceStatus, Forge, MarkedPullRequest, ParkedWorkspace, PromotedWorkspace,
    PullRequestSpec, RecordedPathChange, RecordedTextDiff, RecordedWorkspaceStatus, RecordingForge,
    RevsetQueryResult, TargetPinClaim, TargetPinSweep, TerminalWorkspaceReapPolicy, WorkApplyState,
    WorkspaceEffectClass,
};
use kata_effects_rpc::{
    EFFECTS_RPC_PROTOCOL_VERSION, EffectsEndpoint, EffectsRpcServer, EffectsRpcServerConfig,
    RemoteEffectsClient,
};
use kata_types::error::KataError;
use kata_types::error::KataResult;
use kata_types::execution::CandidateTreePin;
use kata_types::execution_contract::{ArtifactPrivacy, ArtifactRef};
use kata_types::primitives::ObjectId;
use kata_types::target::{ExecutionTarget, TARGET_FORGE_UNAVAILABLE, TargetSpec};
use kata_types::tree_artifact::{
    CommittedBaseGitView, CommittedBaseTree, TreeEntryMode, TreeNode, TreePath, WorkTreeInputBounds,
};
use kata_types::tree_delta::{TreeChange, TreeChangeKind, TreeDelta};
use kata_types::workflow::WorkspaceEffectOp;
use kata_vcs::{JjBackend, VcsBackend};
use sha2::{Digest, Sha256};
use tokio::net::UnixListener;
use tokio::sync::watch;
use ulid::Ulid;

fn sha256_object_id(bytes: &[u8]) -> ObjectId {
    let digest: [u8; 32] = Sha256::digest(bytes).into();
    ObjectId::new(digest)
}

fn init_git_repo(repo_dir: &std::path::Path) {
    std::fs::create_dir_all(repo_dir).unwrap();
    let run = |args: &[&str]| {
        let out = Command::new("git")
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
    run(&["config", "user.name", "Kata Effects Test"]);
    run(&["config", "user.email", "effects-test@example.invalid"]);
    std::fs::write(repo_dir.join(".gitignore"), ".jj/\nagents/\n").unwrap();
    std::fs::write(repo_dir.join("README.md"), "hello effects rpc\n").unwrap();
    run(&["add", ".gitignore", "README.md"]);
    run(&["commit", "-m", "initial commit"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unix_socket_effects_rpc_round_trips_jj_lifecycle_forge_auth_and_idle_exit() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo_dir = tmp.path().join("repo");
    init_git_repo(&repo_dir);

    let backend = Arc::new(<JjBackend as VcsBackend>::open(&repo_dir).expect("open jj"));
    let forge = Arc::new(RecordingForge::succeeding_with_url(
        "https://github.com/acme/demo/pull/42",
    ));

    let control_sk = SigningKey::from_seed([33u8; 32]);
    let rogue_sk = SigningKey::from_seed([99u8; 32]);
    let control_pub_hex = hex::encode(control_sk.verifying_key().to_bytes());

    let socket_path = tmp.path().join("kata-effects.sock");
    let listener = UnixListener::bind(&socket_path).expect("bind unix socket");
    let mut cfg = EffectsRpcServerConfig::single_control_pubkey(&control_pub_hex);
    cfg.idle_timeout = Some(Duration::from_secs(30));

    let server = Arc::new(EffectsRpcServer::new(backend, Some(forge.clone()), cfg));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server_task = tokio::spawn(async move {
        server
            .serve_unix_listener(listener, shutdown_rx)
            .await
            .expect("serve unix listener");
    });

    let client = RemoteEffectsClient::new(EffectsEndpoint::Unix(socket_path.clone()), control_sk);
    let rogue = RemoteEffectsClient::new(EffectsEndpoint::Unix(socket_path.clone()), rogue_sk);

    // 1. Unauthorized key is refused with KataError::Authentication before touching the repo.
    let rogue_err = tokio::task::spawn_blocking(move || rogue.ping())
        .await
        .unwrap()
        .expect_err("rogue key must fail authentication");
    assert!(
        matches!(rogue_err, KataError::Authentication(_)),
        "expected Authentication refusal, got: {rogue_err:?}"
    );

    // 2. Drive the full VCS + Forge lifecycle over the authenticated Unix socket.
    let client_for_blocking = client.clone();
    let repo_for_git = repo_dir.clone();
    let (exec_id, parked_ref, parked_sha) = tokio::task::spawn_blocking(move || {
        assert_eq!(
            client_for_blocking.ping().unwrap(),
            EFFECTS_RPC_PROTOCOL_VERSION
        );

        let exec_id = Ulid::new();
        let target = client_for_blocking
            .resolve_target(exec_id, &TargetSpec::Trunk, Some(&client_for_blocking))
            .expect("resolve trunk target");
        let key = ExecutionWorkspaceKey::execution(exec_id);
        let handle = client_for_blocking
            .create_workspace(&key, &target)
            .expect("create workspace");
        client_for_blocking
            .refuse_unsupported_repository_features(&handle)
            .expect("census clean");

        // Stream committed base tree over PutMember callbacks.
        let mut cas: HashMap<ObjectId, Vec<u8>> = HashMap::new();
        let base_tree = client_for_blocking
            .committed_base_tree(&handle, WorkTreeInputBounds::default(), &mut |bytes| {
                let oid = sha256_object_id(bytes);
                cas.insert(oid, bytes.to_vec());
                Ok(oid)
            })
            .expect("committed base tree");
        assert!(!base_tree.base_commit.is_empty());
        assert!(
            !cas.is_empty(),
            "base tree streamed members via PutMember callback"
        );

        // Apply a TreeDelta adding `rpc-added.txt` over LoadMember callback.
        let new_bytes = b"written-via-isolated-kata-effects\n".to_vec();
        let new_oid = sha256_object_id(&new_bytes);
        cas.insert(new_oid, new_bytes.clone());
        let base_ref = ArtifactRef::new(
            sha256_object_id(&base_tree.manifest_bytes),
            u64::try_from(base_tree.manifest_bytes.len()).unwrap(),
            ArtifactPrivacy::Public,
        );
        let delta = TreeDelta::new(
            base_ref,
            vec![TreeChange {
                path: TreePath::new("rpc-added.txt").unwrap(),
                change: TreeChangeKind::Write {
                    node: TreeNode::File {
                        mode: TreeEntryMode::Regular,
                        object: new_oid,
                        size_bytes: u64::try_from(new_bytes.len()).unwrap(),
                    },
                },
            }],
        )
        .unwrap();
        let applied = client_for_blocking
            .apply_work_delta(
                &handle,
                &base_tree.candidate_commit_id,
                &delta,
                &|oid, _size| {
                    cas.get(&oid)
                        .cloned()
                        .ok_or_else(|| KataError::Storage(format!("missing blob {oid}")))
                },
                "attempt-1",
            )
            .expect("apply work delta");

        // Commit workspace effect and query via revset + recorded diff.
        let committed = client_for_blocking
            .commit_workspace_effect(&key, &applied.commit_id, "attempt-2")
            .expect("commit workspace effect");
        let revset = client_for_blocking
            .query_revset(&handle.path, "@-", 8)
            .expect("query_revset over rpc");
        assert!(revset.is_success(), "revset query succeeded: {revset:?}");
        assert_eq!(revset.commits[0].commit_id, committed.commit_sha);

        let diff = client_for_blocking
            .recorded_commit_diff(&base_tree.base_commit, &committed.commit_sha)
            .expect("recorded_commit_diff");
        assert!(
            diff.iter().any(|c| c.path == "rpc-added.txt"),
            "diff should contain rpc-added.txt: {diff:?}"
        );

        // The text diff's path filter crosses the socket: `None` and an exact
        // path keep the file, while a path matching nothing answers empty text.
        let unfiltered = client_for_blocking
            .recorded_commit_text_diff(
                &base_tree.base_commit,
                &committed.commit_sha,
                1024 * 1024,
                None,
            )
            .expect("unfiltered recorded_commit_text_diff");
        let filtered = client_for_blocking
            .recorded_commit_text_diff(
                &base_tree.base_commit,
                &committed.commit_sha,
                1024 * 1024,
                Some("./rpc-added.txt"),
            )
            .expect("filtered recorded_commit_text_diff");
        assert_eq!(unfiltered, filtered);
        assert!(!filtered.truncated);
        assert!(
            filtered
                .text
                .starts_with("diff --git a/rpc-added.txt b/rpc-added.txt\n"),
            "the filtered diff is rpc-added.txt's: {filtered:?}"
        );
        assert!(
            filtered
                .text
                .contains("+written-via-isolated-kata-effects\n")
        );
        let unmatched = client_for_blocking
            .recorded_commit_text_diff(
                &base_tree.base_commit,
                &committed.commit_sha,
                1024 * 1024,
                Some("no/such/path"),
            )
            .expect("unmatched recorded_commit_text_diff");
        assert_eq!(unmatched.text, "", "the path filter reached the provider");
        assert!(!unmatched.truncated);

        // Park workspace effect so git exports `refs/heads/parked/<exec_id>`.
        let parked = client_for_blocking
            .park_workspace_effect(
                &key,
                &committed.new_wc_commit_id,
                &committed.commit_sha,
                "attempt-3",
            )
            .expect("park workspace effect");

        // Drive Forge trait over RPC.
        client_for_blocking
            .confirm_repository("github.com/acme/demo")
            .expect("confirm_repository");
        let receipt = client_for_blocking
            .create_pull_request(&PullRequestSpec {
                repository: "github.com/acme/demo".to_owned(),
                title: "RPC PR".to_owned(),
                body: "marker:kata-intent-1".to_owned(),
                base: "main".to_owned(),
                head: format!("kata/{exec_id}"),
            })
            .expect("create_pull_request");
        assert_eq!(receipt.number, Some(42));
        let marked = client_for_blocking
            .find_marked_pull_request(
                "github.com/acme/demo",
                &format!("kata/{exec_id}"),
                "marker:kata-intent-1",
            )
            .expect("find_marked_pull_request");
        assert_eq!(marked, MarkedPullRequest::Found(receipt));

        (exec_id, parked.ref_name, parked.commit_sha)
    })
    .await
    .unwrap();

    // 3. Independent external observer (`git`) confirms the parked ref and file contents!
    let git_rev = Command::new("git")
        .args([
            "-C",
            repo_for_git.to_str().unwrap(),
            "rev-parse",
            &format!("refs/heads/{parked_ref}"),
        ])
        .output()
        .expect("git rev-parse");
    assert!(
        git_rev.status.success(),
        "git rev-parse failed: {}",
        String::from_utf8_lossy(&git_rev.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&git_rev.stdout).trim(),
        parked_sha,
        "git ref must match parked commit sha"
    );

    let git_show = Command::new("git")
        .args([
            "-C",
            repo_for_git.to_str().unwrap(),
            "show",
            &format!("{parked_sha}:rpc-added.txt"),
        ])
        .output()
        .expect("git show");
    assert!(git_show.status.success());
    assert_eq!(
        String::from_utf8_lossy(&git_show.stdout),
        "written-via-isolated-kata-effects\n"
    );
    assert_eq!(forge.calls().len(), 1);
    assert_eq!(forge.calls()[0].head, format!("kata/{exec_id}"));

    let _ = shutdown_tx.send(true);
    server_task.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn effects_rpc_server_exits_cleanly_on_idle_timeout() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo_dir = tmp.path().join("repo");
    std::fs::create_dir_all(&repo_dir).unwrap();
    kata_vcs::test_support::init_simple_backend_repo(&repo_dir, true).expect("init git repo");

    let backend = Arc::new(<JjBackend as VcsBackend>::open(&repo_dir).expect("open jj"));
    let socket_path = tmp.path().join("idle.sock");
    let listener = UnixListener::bind(&socket_path).expect("bind unix socket");
    let mut cfg = EffectsRpcServerConfig::single_control_pubkey("00".repeat(32));
    cfg.idle_timeout = Some(Duration::from_millis(80));

    let server = Arc::new(EffectsRpcServer::new(backend, None, cfg));
    let (_tx, rx) = watch::channel(false);
    tokio::time::timeout(
        Duration::from_secs(3),
        server.serve_unix_listener(listener, rx),
    )
    .await
    .expect("idle server must exit within timeout")
    .expect("serve_unix_listener ok");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn multi_repo_routing_explicit_identity_and_signed_repo_tamper_refusal() {
    use std::collections::BTreeMap;

    use kata_effects_rpc::EffectsRepoTarget;
    use kata_effects_rpc::protocol::{EffectsRpcRequest, SignedRequestEnvelope, unix_now_ms};
    use kata_types::commit_identity::{CommitIdentity, SANDBOX_AGENT_EMAIL, SANDBOX_AGENT_NAME};

    let tmp = tempfile::tempdir().expect("tempdir");
    let repo_alpha = tmp.path().join("repo-alpha");
    let repo_beta = tmp.path().join("repo-beta");
    init_git_repo(&repo_alpha);
    init_git_repo(&repo_beta);

    // Clear repo-local git identity on `repo_alpha` to prove explicit
    // `with_configured_identity` works without ambient `~/.gitconfig` or repo
    // `user.name`/`user.email`.
    for key in ["user.name", "user.email"] {
        let out = Command::new("git")
            .args(["-C", repo_alpha.to_str().unwrap(), "config", key, ""])
            .output()
            .expect("clear git config");
        assert!(out.status.success());
    }

    // Kata-minted / sandbox-agent explicit identity must be refused.
    let bad = <JjBackend as VcsBackend>::open(&repo_alpha)
        .expect("open alpha")
        .with_configured_identity(Some(CommitIdentity::new(
            SANDBOX_AGENT_NAME,
            SANDBOX_AGENT_EMAIL,
        )));
    assert!(
        bad.is_err(),
        "with_configured_identity must refuse sandbox-agent identity"
    );

    let alpha_backend = Arc::new(
        <JjBackend as VcsBackend>::open(&repo_alpha)
            .expect("open alpha")
            .with_configured_identity(Some(CommitIdentity::new(
                "Kata Headless Bot",
                "headless-bot@example.invalid",
            )))
            .expect("explicit identity"),
    );
    let beta_backend = Arc::new(<JjBackend as VcsBackend>::open(&repo_beta).expect("open beta"));

    let control_sk = SigningKey::from_seed([77u8; 32]);
    let control_pub_hex = hex::encode(control_sk.verifying_key().to_bytes());

    // Cryptographic proof: mutating `envelope.repo` after signing invalidates Ed25519 signature.
    let mut tampered = SignedRequestEnvelope::sign_for_repo(
        &EffectsRpcRequest::Ping,
        Some("alpha"),
        &control_sk,
        unix_now_ms(),
    )
    .expect("sign");
    tampered.repo = Some("beta".to_owned());
    let tamper_err = tampered
        .verify_and_decode(unix_now_ms(), 30_000)
        .expect_err("tampering with signed repo name must fail verification");
    assert!(
        matches!(tamper_err, KataError::Authentication(_)),
        "expected Authentication refusal on repo tamper, got: {tamper_err:?}"
    );

    let mut mounted = BTreeMap::new();
    mounted.insert(
        "alpha".to_owned(),
        EffectsRepoTarget {
            provider: alpha_backend,
            forge: None,
        },
    );
    mounted.insert(
        "beta".to_owned(),
        EffectsRepoTarget {
            provider: beta_backend,
            forge: None,
        },
    );

    let socket_path = tmp.path().join("multi-repo.sock");
    let listener = UnixListener::bind(&socket_path).expect("bind unix socket");
    let cfg = EffectsRpcServerConfig::single_control_pubkey(&control_pub_hex);
    let server =
        Arc::new(EffectsRpcServer::multi_repo(mounted, None, cfg).expect("multi_repo server"));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server_task = tokio::spawn(async move {
        server
            .serve_unix_listener(listener, shutdown_rx)
            .await
            .expect("serve multi-repo");
    });

    let unscoped = RemoteEffectsClient::new(
        EffectsEndpoint::Unix(socket_path.clone()),
        control_sk.clone(),
    );
    let alpha_client = unscoped.clone().with_repo("alpha");
    let beta_client = unscoped.clone().with_repo("beta");
    let bogus_client = unscoped.clone().with_repo("nonexistent");

    let (alpha_sha, beta_sha) = tokio::task::spawn_blocking(move || {
        // 1. list_repos works without targeting a specific repo.
        assert_eq!(
            unscoped.list_repos().expect("list_repos"),
            vec!["alpha".to_owned(), "beta".to_owned()]
        );
        // 2. Omitting repo when no default is configured fails closed.
        let missing_err = unscoped
            .ping()
            .expect_err("unscoped ping without default must fail closed");
        assert!(
            matches!(missing_err, KataError::Validation(_)),
            "expected Validation, got: {missing_err:?}"
        );
        // 3. Unknown repo fails closed.
        let bogus_err = bogus_client
            .ping()
            .expect_err("unknown repo must fail closed");
        assert!(
            matches!(bogus_err, KataError::Validation(_)),
            "expected Validation, got: {bogus_err:?}"
        );

        // 4. Route an isolated write+park to `alpha` (with explicit commit identity!).
        let run_one = |client: &RemoteEffectsClient, filename: &str, body: &[u8]| -> String {
            assert_eq!(client.ping().expect("ping"), EFFECTS_RPC_PROTOCOL_VERSION);
            let exec_id = Ulid::new();
            let target = client
                .resolve_target(exec_id, &TargetSpec::Trunk, None)
                .expect("resolve target");
            let key = ExecutionWorkspaceKey::execution(exec_id);
            let handle = client.create_workspace(&key, &target).expect("create ws");
            let mut blobs = HashMap::new();
            let base = client
                .committed_base_tree(&handle, WorkTreeInputBounds::default(), &mut |bytes| {
                    let oid = sha256_object_id(bytes);
                    blobs.insert(oid, bytes.to_vec());
                    Ok(oid)
                })
                .expect("base tree");
            let oid = sha256_object_id(body);
            blobs.insert(oid, body.to_vec());
            let base_manifest_oid = sha256_object_id(&base.manifest_bytes);
            let delta = TreeDelta::new(
                ArtifactRef::new(
                    base_manifest_oid,
                    base.manifest_bytes.len() as u64,
                    ArtifactPrivacy::Private,
                ),
                vec![TreeChange {
                    path: TreePath::new(filename).unwrap(),
                    change: TreeChangeKind::Write {
                        node: TreeNode::File {
                            mode: TreeEntryMode::Regular,
                            object: oid,
                            size_bytes: body.len() as u64,
                        },
                    },
                }],
            )
            .unwrap();
            let applied = client
                .apply_work_delta(
                    &handle,
                    &base.candidate_commit_id,
                    &delta,
                    &|id, _| Ok(blobs.get(&id).unwrap().clone()),
                    "multi-repo-test",
                )
                .expect("apply delta");
            let parked = client
                .park_workspace_recorded(&key, Some("routed"), &applied.commit_id)
                .expect("park");
            parked.commit_sha
        };

        let a = run_one(&alpha_client, "alpha-only.txt", b"in-alpha\n");
        let b = run_one(&beta_client, "beta-only.txt", b"in-beta\n");
        (a, b)
    })
    .await
    .expect("join blocking");

    // Independent git verification: each repo received ONLY its own file, AND
    // `alpha` carries the explicit headless commit identity!
    let alpha_show = Command::new("git")
        .args([
            "-C",
            repo_alpha.to_str().unwrap(),
            "show",
            &format!("{alpha_sha}:alpha-only.txt"),
        ])
        .output()
        .expect("git show alpha");
    assert!(alpha_show.status.success());
    assert_eq!(String::from_utf8_lossy(&alpha_show.stdout), "in-alpha\n");

    let alpha_author = Command::new("git")
        .args([
            "-C",
            repo_alpha.to_str().unwrap(),
            "log",
            "-1",
            "--format=%an <%ae>",
            &alpha_sha,
        ])
        .output()
        .expect("git log alpha author");
    assert!(alpha_author.status.success());
    assert_eq!(
        String::from_utf8_lossy(&alpha_author.stdout).trim(),
        "Kata Headless Bot <headless-bot@example.invalid>"
    );

    let alpha_no_beta = Command::new("git")
        .args([
            "-C",
            repo_alpha.to_str().unwrap(),
            "show",
            &format!("{alpha_sha}:beta-only.txt"),
        ])
        .output()
        .expect("git show alpha no beta");
    assert!(!alpha_no_beta.status.success());

    let beta_show = Command::new("git")
        .args([
            "-C",
            repo_beta.to_str().unwrap(),
            "show",
            &format!("{beta_sha}:beta-only.txt"),
        ])
        .output()
        .expect("git show beta");
    assert!(beta_show.status.success());
    assert_eq!(String::from_utf8_lossy(&beta_show.stdout), "in-beta\n");

    let _ = shutdown_tx.send(true);
    server_task.await.unwrap();
}

// ─── Transport timeouts and disconnects (never retried; ADR 0002) ─────────

/// Read exactly one length-prefixed request frame off a raw stream.
fn read_one_frame(stream: &mut impl std::io::Read) {
    let mut len = [0u8; 4];
    stream.read_exact(&mut len).expect("read frame length");
    let mut body = vec![0u8; usize::try_from(u32::from_be_bytes(len)).unwrap()];
    stream.read_exact(&mut body).expect("read frame body");
}

/// A raw Unix listener that reads one request, then either holds the
/// connection open until the caller releases `gate` or drops it immediately
/// when `gate` is `None`. Returns the peer thread handle and an atomic count
/// of accepted connections (including any queued retry after release).
fn raw_unix_peer(
    socket_path: &std::path::Path,
    hold: bool,
) -> (
    Option<std::sync::mpsc::SyncSender<()>>,
    Arc<std::sync::atomic::AtomicUsize>,
    std::thread::JoinHandle<()>,
) {
    let listener = std::os::unix::net::UnixListener::bind(socket_path).expect("bind raw socket");
    let accepts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let accepts_peer = Arc::clone(&accepts);
    let (release_tx, release_rx) = if hold {
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        (Some(tx), Some(rx))
    } else {
        (None, None)
    };
    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        accepts_peer.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        read_one_frame(&mut stream);
        if let Some(rx) = release_rx {
            let _ = rx.recv_timeout(Duration::from_secs(10));
        }
        drop(stream);
        listener.set_nonblocking(true).expect("nonblocking");
        while listener.accept().is_ok() {
            accepts_peer.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    });
    (release_tx, accepts, handle)
}

fn raw_client(socket_path: &std::path::Path) -> RemoteEffectsClient {
    RemoteEffectsClient::new(
        EffectsEndpoint::Unix(socket_path.to_path_buf()),
        SigningKey::from_seed([33u8; 32]),
    )
    .with_io_timeout(Duration::from_millis(80))
}

#[test]
fn unix_read_timeout_on_park_workspace_effect_maps_to_ambiguous_kata_timeout() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let socket_path = tmp.path().join("stall.sock");
    let (release, accepts, peer) = raw_unix_peer(&socket_path, true);
    let client = raw_client(&socket_path);

    let err = client
        .park_workspace_effect(
            &ExecutionWorkspaceKey::execution(Ulid::new()),
            "wc",
            "delivered",
            "attempt-1",
        )
        .expect_err("a stalled kata-effects must time out");
    drop(release);
    peer.join().unwrap();

    let KataError::Timeout(msg) = err else {
        panic!("expected KataError::Timeout, got {err:?}");
    };
    for needle in [
        "kata-effects rpc park_workspace_effect",
        socket_path.to_str().unwrap(),
        "waiting for response",
        "80ms",
        "may still be running or have completed",
    ] {
        assert!(msg.contains(needle), "{needle:?} missing from {msg:?}");
    }
    assert_eq!(
        accepts.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "client must attempt the RPC exactly once without retrying"
    );
}

#[test]
fn mid_rpc_disconnect_maps_to_kata_network() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let socket_path = tmp.path().join("eof.sock");
    let (_release, accepts, peer) = raw_unix_peer(&socket_path, false);
    let client = raw_client(&socket_path).with_io_timeout(Duration::from_secs(5));

    let err = client
        .park_workspace_effect(
            &ExecutionWorkspaceKey::execution(Ulid::new()),
            "wc",
            "delivered",
            "attempt-1",
        )
        .expect_err("a vanished kata-effects must fail");
    peer.join().unwrap();

    let KataError::Network(msg) = err else {
        panic!("expected KataError::Network, got {err:?}");
    };
    assert!(msg.contains("park_workspace_effect"), "{msg}");
    assert!(msg.contains(socket_path.to_str().unwrap()), "{msg}");
    assert!(msg.contains("waiting for response"), "{msg}");
    assert_eq!(accepts.load(std::sync::atomic::Ordering::SeqCst), 1);
}

#[test]
fn zero_io_timeout_is_refused_as_config() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let client = raw_client(&tmp.path().join("never-bound.sock")).with_io_timeout(Duration::ZERO);
    let err = client.ping().expect_err("zero io_timeout must be refused");
    assert!(matches!(err, KataError::Config(_)), "{err:?}");
}

#[test]
fn forge_resolve_pull_request_timeout_is_a_named_forge_unavailable_refusal() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let socket_path = tmp.path().join("forge-stall.sock");
    let (release, accepts, peer) = raw_unix_peer(&socket_path, true);
    let client = raw_client(&socket_path);

    let refusal = Forge::resolve_pull_request(&client, 7, Duration::from_secs(1))
        .expect_err("a stalled forge resolve must refuse");
    drop(release);
    peer.join().unwrap();

    assert_eq!(refusal.code(), TARGET_FORGE_UNAVAILABLE);
    let rendered = refusal.to_string();
    assert!(rendered.contains("timed out"), "{rendered}");
    assert!(
        rendered.contains("forge_resolve_pull_request"),
        "{rendered}"
    );
    assert!(rendered.contains("80ms"), "{rendered}");
    assert_eq!(accepts.load(std::sync::atomic::Ordering::SeqCst), 1);
}

#[test]
fn tcp_read_timeout_maps_to_kata_timeout() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().unwrap();
    let accepts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let accepts_peer = Arc::clone(&accepts);
    let (release_tx, release_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let peer = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        accepts_peer.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        read_one_frame(&mut stream);
        let _ = release_rx.recv_timeout(Duration::from_secs(10));
        drop(stream);
        listener.set_nonblocking(true).expect("nonblocking");
        while listener.accept().is_ok() {
            accepts_peer.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    });
    let client = RemoteEffectsClient::new(
        EffectsEndpoint::Tcp(addr),
        SigningKey::from_seed([33u8; 32]),
    )
    .with_io_timeout(Duration::from_millis(80));
    let err = client.ping().expect_err("a stalled tcp peer must time out");
    drop(release_tx);
    peer.join().unwrap();

    let KataError::Timeout(msg) = err else {
        panic!("expected KataError::Timeout, got {err:?}");
    };
    assert!(msg.contains(&format!("tcp:{addr}")), "{msg}");
    assert!(msg.contains("kata-effects rpc ping"), "{msg}");
    assert_eq!(accepts.load(std::sync::atomic::Ordering::SeqCst), 1);
}

/// The real provider, with `park_workspace_effect` held at a gate until the
/// test releases it — deterministically standing in for a slow durability
/// barrier without wall-clock races.
struct DelayingProvider {
    inner: Arc<JjBackend>,
    release_park: std::sync::Mutex<Option<std::sync::mpsc::Receiver<()>>>,
    park_calls: Arc<std::sync::atomic::AtomicUsize>,
}

impl ExecutionWorkspaceProvider for DelayingProvider {
    fn backend(&self) -> ExecutionWorkspaceBackend {
        ExecutionWorkspaceProvider::backend(&*self.inner)
    }

    fn promotion_snapshots_dirty(&self) -> bool {
        ExecutionWorkspaceProvider::promotion_snapshots_dirty(&*self.inner)
    }

    fn resolve_target(
        &self,
        execution_id: Ulid,
        spec: &TargetSpec,
        forge: Option<&dyn Forge>,
    ) -> KataResult<ExecutionTarget> {
        ExecutionWorkspaceProvider::resolve_target(&*self.inner, execution_id, spec, forge)
    }

    fn release_target_pins(&self, execution_id: Ulid) -> KataResult<()> {
        ExecutionWorkspaceProvider::release_target_pins(&*self.inner, execution_id)
    }

    fn sweep_target_pins(
        &self,
        claim: &dyn Fn(Ulid) -> TargetPinClaim,
    ) -> KataResult<TargetPinSweep> {
        ExecutionWorkspaceProvider::sweep_target_pins(&*self.inner, claim)
    }

    fn create_workspace(
        &self,
        key: &ExecutionWorkspaceKey,
        target: &ExecutionTarget,
    ) -> KataResult<ExecutionWorkspaceHandle> {
        ExecutionWorkspaceProvider::create_workspace(&*self.inner, key, target)
    }

    fn refuse_unsupported_repository_features(
        &self,
        handle: &ExecutionWorkspaceHandle,
    ) -> KataResult<()> {
        ExecutionWorkspaceProvider::refuse_unsupported_repository_features(&*self.inner, handle)
    }

    fn committed_base_tree(
        &self,
        handle: &ExecutionWorkspaceHandle,
        bounds: WorkTreeInputBounds,
        put_member: &mut dyn FnMut(&[u8]) -> KataResult<ObjectId>,
    ) -> KataResult<CommittedBaseTree> {
        ExecutionWorkspaceProvider::committed_base_tree(&*self.inner, handle, bounds, put_member)
    }

    fn committed_base_git_history(
        &self,
        handle: &ExecutionWorkspaceHandle,
        target: &ExecutionTarget,
        history_depth: Option<u32>,
        history_bytes_ceiling: u64,
        put_member: &mut dyn FnMut(&[u8]) -> KataResult<ObjectId>,
    ) -> KataResult<CommittedBaseGitView> {
        ExecutionWorkspaceProvider::committed_base_git_history(
            &*self.inner,
            handle,
            target,
            history_depth,
            history_bytes_ceiling,
            put_member,
        )
    }

    fn lookup_workspace(
        &self,
        key: &ExecutionWorkspaceKey,
    ) -> KataResult<Option<ExecutionWorkspaceHandle>> {
        ExecutionWorkspaceProvider::lookup_workspace(&*self.inner, key)
    }

    fn workspace_status(
        &self,
        key: &ExecutionWorkspaceKey,
    ) -> KataResult<Option<ExecutionWorkspaceStatus>> {
        ExecutionWorkspaceProvider::workspace_status(&*self.inner, key)
    }

    fn remove_workspace(&self, key: &ExecutionWorkspaceKey) -> KataResult<()> {
        ExecutionWorkspaceProvider::remove_workspace(&*self.inner, key)
    }

    fn reap_terminal_workspaces(
        &self,
        policy: TerminalWorkspaceReapPolicy,
        classify: &dyn Fn(Ulid) -> ExecutionLiveness,
    ) -> KataResult<usize> {
        ExecutionWorkspaceProvider::reap_terminal_workspaces(&*self.inner, policy, classify)
    }

    fn promote_workspace(
        &self,
        key: &ExecutionWorkspaceKey,
        pin: &CandidateTreePin,
        landing_branch: Option<&str>,
    ) -> KataResult<PromotedWorkspace> {
        ExecutionWorkspaceProvider::promote_workspace(&*self.inner, key, pin, landing_branch)
    }

    fn park_workspace(
        &self,
        key: &ExecutionWorkspaceKey,
        label: Option<&str>,
    ) -> KataResult<ParkedWorkspace> {
        ExecutionWorkspaceProvider::park_workspace(&*self.inner, key, label)
    }

    fn parked_ref_name(&self, key: &ExecutionWorkspaceKey, label: Option<&str>) -> String {
        ExecutionWorkspaceProvider::parked_ref_name(&*self.inner, key, label)
    }

    fn lookup_parked_workspace(
        &self,
        key: &ExecutionWorkspaceKey,
        ref_name: &str,
    ) -> KataResult<Option<ParkedWorkspace>> {
        ExecutionWorkspaceProvider::lookup_parked_workspace(&*self.inner, key, ref_name)
    }

    fn lookup_promoted_workspace(
        &self,
        key: &ExecutionWorkspaceKey,
        base_ref: &str,
        candidate_commit_sha: &str,
    ) -> KataResult<Option<PromotedWorkspace>> {
        ExecutionWorkspaceProvider::lookup_promoted_workspace(
            &*self.inner,
            key,
            base_ref,
            candidate_commit_sha,
        )
    }

    fn apply_work_delta(
        &self,
        handle: &ExecutionWorkspaceHandle,
        expected_wc_commit: &str,
        delta: &TreeDelta,
        members: &dyn Fn(ObjectId, u64) -> KataResult<Vec<u8>>,
        effect_tag: &str,
    ) -> KataResult<AppliedCandidate> {
        ExecutionWorkspaceProvider::apply_work_delta(
            &*self.inner,
            handle,
            expected_wc_commit,
            delta,
            members,
            effect_tag,
        )
    }

    fn classify_work_apply(
        &self,
        handle: &ExecutionWorkspaceHandle,
        recorded_head_commit: &str,
        effect_tag: &str,
        delta: &TreeDelta,
        since_ms: i64,
    ) -> KataResult<WorkApplyState> {
        ExecutionWorkspaceProvider::classify_work_apply(
            &*self.inner,
            handle,
            recorded_head_commit,
            effect_tag,
            delta,
            since_ms,
        )
    }

    fn repair_stale_checkout(&self, handle: &ExecutionWorkspaceHandle) -> KataResult<()> {
        ExecutionWorkspaceProvider::repair_stale_checkout(&*self.inner, handle)
    }

    fn commit_workspace_effect(
        &self,
        key: &ExecutionWorkspaceKey,
        expected_wc_commit: &str,
        effect_tag: &str,
    ) -> KataResult<CommittedEffect> {
        ExecutionWorkspaceProvider::commit_workspace_effect(
            &*self.inner,
            key,
            expected_wc_commit,
            effect_tag,
        )
    }

    fn park_workspace_effect(
        &self,
        key: &ExecutionWorkspaceKey,
        expected_wc_commit: &str,
        delivered_commit: &str,
        effect_tag: &str,
    ) -> KataResult<ParkedWorkspace> {
        self.park_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if let Some(rx) = self.release_park.lock().unwrap().take() {
            let _ = rx.recv_timeout(Duration::from_secs(10));
        }
        ExecutionWorkspaceProvider::park_workspace_effect(
            &*self.inner,
            key,
            expected_wc_commit,
            delivered_commit,
            effect_tag,
        )
    }

    fn promote_workspace_effect(
        &self,
        key: &ExecutionWorkspaceKey,
        pin: &CandidateTreePin,
        expected_wc_commit: &str,
        delivered_commit: &str,
        effect_tag: &str,
        landing_branch: Option<&str>,
    ) -> KataResult<PromotedWorkspace> {
        ExecutionWorkspaceProvider::promote_workspace_effect(
            &*self.inner,
            key,
            pin,
            expected_wc_commit,
            delivered_commit,
            effect_tag,
            landing_branch,
        )
    }

    fn workspace_effect_delivered_commit(
        &self,
        op: WorkspaceEffectOp,
        candidate_commit: &str,
        committed_commit: &str,
    ) -> KataResult<String> {
        ExecutionWorkspaceProvider::workspace_effect_delivered_commit(
            &*self.inner,
            op,
            candidate_commit,
            committed_commit,
        )
    }

    fn require_clean_recorded_candidate(
        &self,
        key: &ExecutionWorkspaceKey,
        expected_wc_commit: &str,
    ) -> KataResult<ExecutionWorkspaceStatus> {
        ExecutionWorkspaceProvider::require_clean_recorded_candidate(
            &*self.inner,
            key,
            expected_wc_commit,
        )
    }

    fn classify_workspace_effect(
        &self,
        key: &ExecutionWorkspaceKey,
        handle: Option<&ExecutionWorkspaceHandle>,
        op: WorkspaceEffectOp,
        recorded_candidate: &str,
        delivered_commit: &str,
        landing_branch: Option<&str>,
    ) -> KataResult<WorkspaceEffectClass> {
        ExecutionWorkspaceProvider::classify_workspace_effect(
            &*self.inner,
            key,
            handle,
            op,
            recorded_candidate,
            delivered_commit,
            landing_branch,
        )
    }

    fn ensure_workspace_ref(
        &self,
        key: &ExecutionWorkspaceKey,
        ref_name: &str,
        commit_sha: &str,
        effect_tag: &str,
    ) -> KataResult<()> {
        ExecutionWorkspaceProvider::ensure_workspace_ref(
            &*self.inner,
            key,
            ref_name,
            commit_sha,
            effect_tag,
        )
    }

    fn teardown_workspace_effect(
        &self,
        key: &ExecutionWorkspaceKey,
        effect_tag: &str,
    ) -> KataResult<()> {
        ExecutionWorkspaceProvider::teardown_workspace_effect(&*self.inner, key, effect_tag)
    }

    fn write_workspace_effect_forge_ref(
        &self,
        key: &ExecutionWorkspaceKey,
        branch: &str,
        expected_wc_commit: &str,
        delivered_commit: &str,
        effect_tag: &str,
    ) -> KataResult<()> {
        ExecutionWorkspaceProvider::write_workspace_effect_forge_ref(
            &*self.inner,
            key,
            branch,
            expected_wc_commit,
            delivered_commit,
            effect_tag,
        )
    }

    fn push_workspace_effect_ref_expecting(
        &self,
        remote: &str,
        branch: &str,
        commit: &str,
        expected_remote: Option<&str>,
    ) -> KataResult<()> {
        ExecutionWorkspaceProvider::push_workspace_effect_ref_expecting(
            &*self.inner,
            remote,
            branch,
            commit,
            expected_remote,
        )
    }

    fn park_workspace_recorded(
        &self,
        key: &ExecutionWorkspaceKey,
        label: Option<&str>,
        expected_wc_commit: &str,
    ) -> KataResult<ParkedWorkspace> {
        ExecutionWorkspaceProvider::park_workspace_recorded(
            &*self.inner,
            key,
            label,
            expected_wc_commit,
        )
    }

    fn recorded_workspace_status(
        &self,
        key: &ExecutionWorkspaceKey,
    ) -> KataResult<Option<RecordedWorkspaceStatus>> {
        ExecutionWorkspaceProvider::recorded_workspace_status(&*self.inner, key)
    }

    fn recorded_commit_diff(
        &self,
        base_commit: &str,
        head_commit: &str,
    ) -> KataResult<Vec<RecordedPathChange>> {
        ExecutionWorkspaceProvider::recorded_commit_diff(&*self.inner, base_commit, head_commit)
    }

    fn recorded_commit_text_diff(
        &self,
        base_commit: &str,
        head_commit: &str,
        max_bytes: usize,
        path: Option<&str>,
    ) -> KataResult<RecordedTextDiff> {
        ExecutionWorkspaceProvider::recorded_commit_text_diff(
            &*self.inner,
            base_commit,
            head_commit,
            max_bytes,
            path,
        )
    }

    fn workspace_effect_candidate_commit(
        &self,
        key: &ExecutionWorkspaceKey,
    ) -> KataResult<Option<String>> {
        ExecutionWorkspaceProvider::workspace_effect_candidate_commit(&*self.inner, key)
    }

    fn commit_tree_id(&self, commit_sha: &str) -> KataResult<String> {
        ExecutionWorkspaceProvider::commit_tree_id(&*self.inner, commit_sha)
    }

    fn workspace_effect_candidate_tree(
        &self,
        key: &ExecutionWorkspaceKey,
    ) -> KataResult<Option<String>> {
        ExecutionWorkspaceProvider::workspace_effect_candidate_tree(&*self.inner, key)
    }

    fn forge_export_remote(&self, branch: &str) -> KataResult<String> {
        ExecutionWorkspaceProvider::forge_export_remote(&*self.inner, branch)
    }

    fn forge_export_repository(&self, remote: &str) -> KataResult<String> {
        ExecutionWorkspaceProvider::forge_export_repository(&*self.inner, remote)
    }

    fn forge_remote_head(
        &self,
        remote: &str,
        branch: &str,
        timeout: Duration,
    ) -> KataResult<Option<String>> {
        ExecutionWorkspaceProvider::forge_remote_head(&*self.inner, remote, branch, timeout)
    }

    fn query_revset(
        &self,
        worktree: &Path,
        revset: &str,
        limit: usize,
    ) -> KataResult<RevsetQueryResult> {
        ExecutionWorkspaceProvider::query_revset(&*self.inner, worktree, revset, limit)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn park_completing_after_client_timeout_is_reconciled_by_lookup_and_external_git() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo_dir = tmp.path().join("repo");
    init_git_repo(&repo_dir);

    let backend = Arc::new(<JjBackend as VcsBackend>::open(&repo_dir).expect("open jj"));
    let (release_park_tx, release_park_rx) = std::sync::mpsc::sync_channel(1);
    let park_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let provider = Arc::new(DelayingProvider {
        inner: Arc::clone(&backend),
        release_park: std::sync::Mutex::new(Some(release_park_rx)),
        park_calls: Arc::clone(&park_calls),
    });

    let control_sk = SigningKey::from_seed([33u8; 32]);
    let control_pub_hex = hex::encode(control_sk.verifying_key().to_bytes());
    let socket_path = tmp.path().join("slow-effects.sock");
    let listener = UnixListener::bind(&socket_path).expect("bind unix socket");
    let cfg = EffectsRpcServerConfig::single_control_pubkey(&control_pub_hex);
    let server = Arc::new(EffectsRpcServer::new(provider, None, cfg));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server_task = tokio::spawn(async move {
        server
            .serve_unix_listener(listener, shutdown_rx)
            .await
            .expect("serve unix listener");
    });

    let client = RemoteEffectsClient::new(EffectsEndpoint::Unix(socket_path.clone()), control_sk);
    let repo_for_git = repo_dir.clone();
    tokio::task::spawn_blocking(move || {
        // Prepare a committed candidate over the RPC at the normal timeout.
        let exec_id = Ulid::new();
        let target = client
            .resolve_target(exec_id, &TargetSpec::Trunk, None)
            .expect("resolve trunk target");
        let key = ExecutionWorkspaceKey::execution(exec_id);
        let handle = client.create_workspace(&key, &target).expect("create");
        let mut cas: HashMap<ObjectId, Vec<u8>> = HashMap::new();
        let base_tree = client
            .committed_base_tree(&handle, WorkTreeInputBounds::default(), &mut |bytes| {
                let oid = sha256_object_id(bytes);
                cas.insert(oid, bytes.to_vec());
                Ok(oid)
            })
            .expect("committed base tree");
        let new_bytes = b"parked-after-timeout\n".to_vec();
        let new_oid = sha256_object_id(&new_bytes);
        cas.insert(new_oid, new_bytes.clone());
        let delta = TreeDelta::new(
            ArtifactRef::new(
                sha256_object_id(&base_tree.manifest_bytes),
                u64::try_from(base_tree.manifest_bytes.len()).unwrap(),
                ArtifactPrivacy::Public,
            ),
            vec![TreeChange {
                path: TreePath::new("late.txt").unwrap(),
                change: TreeChangeKind::Write {
                    node: TreeNode::File {
                        mode: TreeEntryMode::Regular,
                        object: new_oid,
                        size_bytes: u64::try_from(new_bytes.len()).unwrap(),
                    },
                },
            }],
        )
        .unwrap();
        let applied = client
            .apply_work_delta(
                &handle,
                &base_tree.candidate_commit_id,
                &delta,
                &|oid, _size| {
                    cas.get(&oid)
                        .cloned()
                        .ok_or_else(|| KataError::Storage(format!("missing blob {oid}")))
                },
                "attempt-1",
            )
            .expect("apply work delta");
        let committed = client
            .commit_workspace_effect(&key, &applied.commit_id, "attempt-2")
            .expect("commit workspace effect");

        // The park is held at the server gate until after the client's 80ms
        // timeout expires: an ambiguous Timeout, attempted once.
        let impatient = client.clone().with_io_timeout(Duration::from_millis(80));
        let err = impatient
            .park_workspace_effect(
                &key,
                &committed.new_wc_commit_id,
                &committed.commit_sha,
                "attempt-3",
            )
            .expect_err("park must outlive the 80ms client timeout");
        let _ = release_park_tx.send(());
        let KataError::Timeout(msg) = err else {
            panic!("expected KataError::Timeout, got {err:?}");
        };
        assert!(msg.contains("park_workspace_effect"), "{msg}");
        assert!(
            msg.contains("may still be running or have completed"),
            "{msg}"
        );

        // The external observer: `git` sees the park land once kata-effects
        // finishes, though the client was told nothing.
        let parked_ref = format!("refs/heads/parked/{exec_id}");
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        let landed = loop {
            let out = Command::new("git")
                .args([
                    "-C",
                    repo_for_git.to_str().unwrap(),
                    "rev-parse",
                    "--verify",
                    "-q",
                ])
                .arg(&parked_ref)
                .output()
                .expect("git rev-parse");
            if out.status.success() {
                break String::from_utf8_lossy(&out.stdout).trim().to_owned();
            }
            assert!(
                std::time::Instant::now() < deadline,
                "{parked_ref} never landed after the client timed out"
            );
            std::thread::sleep(Duration::from_millis(25));
        };
        assert_eq!(
            landed, committed.commit_sha,
            "git ref must hold the delivered commit"
        );
        assert_eq!(
            park_calls.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "client must not re-drive park_workspace_effect after timeout"
        );

        // Reconciliation at the normal timeout observes the same park.
        // `jj`'s `export_refs` writes the colocated git ref before `tx.commit`
        // publishes the new op-head, so poll `lookup_parked_workspace` until the
        // in-flight `park_workspace_effect` transaction finishes committing.
        let ref_name = client.parked_ref_name(&key, None);
        assert_eq!(format!("refs/heads/{ref_name}"), parked_ref);
        let observed = loop {
            if let Some(parked) = client
                .lookup_parked_workspace(&key, &ref_name)
                .expect("lookup parked workspace")
            {
                break parked;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the park that outlived its client is observable"
            );
            std::thread::sleep(Duration::from_millis(25));
        };
        assert_eq!(observed.commit_sha, landed);
    })
    .await
    .unwrap();

    let _ = shutdown_tx.send(true);
    server_task.await.unwrap();
}
