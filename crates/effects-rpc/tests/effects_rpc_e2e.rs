//! End-to-end conformance test for `kata-effects-rpc` over a real Unix domain
//! socket backed by a real `JjBackend` + `RecordingForge`.
//!
//! Asserts outcomes through an independent `git` process outside kata
//! (AGENTS.md external-observer rule).

use std::collections::HashMap;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use kata_crypto::SigningKey;
use kata_effects_contract::{
    ExecutionWorkspaceKey, ExecutionWorkspaceProvider, Forge, MarkedPullRequest, PullRequestSpec,
    RecordingForge,
};
use kata_effects_rpc::{
    EFFECTS_RPC_PROTOCOL_VERSION, EffectsEndpoint, EffectsRpcServer, EffectsRpcServerConfig,
    RemoteEffectsClient,
};
use kata_types::error::KataError;
use kata_types::execution_contract::{ArtifactPrivacy, ArtifactRef};
use kata_types::primitives::ObjectId;
use kata_types::target::TargetSpec;
use kata_types::tree_artifact::{TreeEntryMode, TreeNode, TreePath, WorkTreeInputBounds};
use kata_types::tree_delta::{TreeChange, TreeChangeKind, TreeDelta};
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
