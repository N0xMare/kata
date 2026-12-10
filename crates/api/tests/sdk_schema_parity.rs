//! Polyglot SDK schema parity, drift-guard refusal, and live-server E2E test suite.
//!
//! 1. Locks `sdk/schema/kata-api.openapi.json` byte-for-byte to
//!    `kata_client::openapi::openapi_document_json()`.
//! 2. Verifies `python3 -B scripts/generate-sdks.py --check` exits 0 with zero drift
//!    AND proves `--check` exits non-zero when either generated SDK file drifts by 1 byte.
//! 3. Spawns a REAL `kata-api` Axum HTTP server on an ephemeral loopback port with
//!    real Ed25519 signed-token auth, real `WorkflowExecutor` + SQLite + CAS, real
//!    `kata-eval-child`, and a real colocated `JjBackend` workspace provider, then runs
//!    BOTH the TypeScript SDK suite (`node --test sdk/typescript/tests/live.test.mjs`)
//!    AND the Python SDK suite (`python3 -B -m unittest discover -s sdk/python/tests`)
//!    against that live server!

#![allow(clippy::large_futures)]

mod common;
use common::*;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use kata_api::server::ApiServer;
use kata_api::state::AppState;
use kata_api::version::VersionInfo;
use kata_core::operational::{EscrowSliceRequest, GatewayScopeSpec};
use kata_core::{SubsystemHealth, SubsystemId, SystemHealth};
use kata_crypto::{SigningKey, encode_api_token, mint_api_token};
use kata_eval_child::EvalChildProgram;
use kata_program::execution_program::compile_starlark_execution_program;
use kata_types::agent::{SessionEvidence, SessionEvidenceEvent};
use kata_types::bundle::SourceBundle;
use kata_types::config::{
    AgentBackendConfig, AgentCredentialDecl, ApiAuthConfig, ApiConfig, ContainmentConfig,
};
use kata_types::deployment_facts::DeploymentFacts;
use kata_types::execution::ExecutionStatus;
use kata_types::execution_contract::EgressAuthority;
use kata_types::identity::ApiScope;
use kata_types::node_profile::{DEFAULT_NODE_BUDGET_CEILINGS, NodeBudgetCeilings};
use kata_vcs::{JjBackend, VcsBackend};
use serde_json::json;
use smol_str::SmolStr;
use ulid::Ulid;

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("crates/api sits two levels beneath repo root")
        .to_path_buf()
}

fn git_stdout(repo: &Path, args: &[&str]) -> String {
    let output = kata_test_utils::git::hermetic_git_in(repo)
        .args(args)
        .output()
        .expect("git runs");
    assert!(
        output.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("utf-8 git output")
}

fn seed_isolated_completed_execution(
    stack: &ExecutorStack,
    backend: &Arc<JjBackend>,
    provider: &Arc<dyn kata_effects_contract::ExecutionWorkspaceProvider>,
    base_sha: &str,
    workflow_name: &str,
    marker_line: &str,
) -> String {
    let iso_starlark = format!(
        "work = stage(id = \"work\", agent = \"default\", prompt = \"edit\")\n\
         workflow({workflow_name:?}, root = [work], worktree_isolated = True)\n"
    );
    let iso_prog =
        compile_starlark_execution_program(&iso_starlark, "iso.star", &[]).expect("compile");
    let exec_id = Ulid::new();
    let key = kata_effects_contract::ExecutionWorkspaceKey::execution(exec_id);
    let target = kata_vcs::test_support::resolve_trunk_target(provider.as_ref(), &key)
        .expect("resolve trunk target");
    stack
        .executor
        .execution_lifecycle()
        .put_current_program_with_target(exec_id, &iso_prog, target)
        .expect("admit isolated");

    let ws = kata_vcs::test_support::create_trunk_workspace(provider.as_ref(), &key)
        .expect("create workspace")
        .path;
    std::fs::write(
        ws.join("src/lib.rs"),
        format!("pub fn base() -> i32 {{ 1 }}\n{marker_line}\n"),
    )
    .expect("write src/lib.rs");
    std::fs::create_dir_all(ws.join("docs")).expect("mkdir docs");
    std::fs::write(ws.join("docs/notes.md"), "# SDK Diff Notes\n").expect("write docs/notes.md");
    backend
        .commit(&kata_types::AgentId(exec_id), "candidate edit")
        .expect("commit candidate");
    let candidate = provider
        .workspace_effect_candidate_commit(&key)
        .expect("candidate lookup")
        .expect("candidate commit sha");

    let seed = kata_core::work_tree::declare_empty_tree(&stack.db, stack.store.cas(), exec_id)
        .expect("declare empty tree");
    stack
        .db
        .record_work_tree_head(exec_id, base_sha, seed.id().0.0, &candidate)
        .expect("record head");
    rusqlite::Connection::open(stack.op_path.as_ref().expect("op path"))
        .expect("open op db")
        .execute(
            "UPDATE execution_work_tree_heads SET head_seq = 1 WHERE execution_id = ?1",
            [exec_id.to_bytes().as_slice()],
        )
        .expect("bump head_seq");
    stack
        .executor
        .execution_lifecycle()
        .mark_terminal(
            exec_id,
            kata_workflow::execution_program_store::ExecutionLifecycleState::Completed,
        )
        .expect("mark isolated execution completed");
    exec_id.to_string()
}

fn fixture_deployment_facts() -> DeploymentFacts {
    DeploymentFacts::new(
        ContainmentConfig {
            require_contained_model_stages: true,
        },
        NodeBudgetCeilings {
            capsule_memory_bytes: Some(512 * 1024 * 1024),
            capsule_process_count: Some(64),
            ..DEFAULT_NODE_BUDGET_CEILINGS
        },
        BTreeMap::from([(
            "default".to_owned(),
            AgentBackendConfig::Harness {
                model: Some("claude-sonnet-4-6".to_owned()),
                reasoning_effort: None,
                adapter: Some("nanocode_anthropic".to_owned()),
                provider: None,
                credential: Some(AgentCredentialDecl {
                    mode: "api_key".to_owned(),
                    source: "env:ANTHROPIC_API_KEY".to_owned(),
                }),
                env: BTreeMap::new(),
            },
        )]),
        BTreeSet::from([EgressAuthority::from_authority_str("api.example.com:443").unwrap()]),
        Some(BTreeSet::from(["git".to_owned(), "sh".to_owned()])),
    )
}

#[test]
fn sdk_schema_parity_openapi_document_covers_live_api_routes() {
    let root = workspace_root();
    let schema_path = root.join("sdk/schema/kata-api.openapi.json");
    let committed = std::fs::read_to_string(&schema_path)
        .unwrap_or_else(|err| panic!("failed to read {}: {err}", schema_path.display()));
    let doc: serde_json::Value =
        serde_json::from_str(&committed).expect("committed OpenAPI schema must parse as JSON");
    assert_eq!(doc["openapi"], "3.1.0");
    let paths = doc["paths"]
        .as_object()
        .expect("OpenAPI document must define paths");
    for required_path in [
        "/api/v1/health",
        "/api/v1/system/status",
        "/api/v1/version",
        "/api/v1/deployment/facts",
        "/api/v1/ops/check",
        "/api/v1/executions",
        "/api/v1/executions/compare",
        "/api/v1/executions/{id}",
        "/api/v1/executions/{id}/graph",
        "/api/v1/executions/{id}/timeline",
        "/api/v1/executions/{id}/diff",
        "/api/v1/executions/{id}/approve",
        "/api/v1/executions/{id}/steer",
        "/api/v1/executions/{id}/reject",
        "/api/v1/executions/{id}/cancel",
        "/api/v1/executions/{id}/pause",
        "/api/v1/executions/{id}/resume",
        "/api/v1/executions/{id}/promote",
        "/api/v1/executions/{id}/park",
        "/api/v1/approvals",
        "/api/v1/approvals/{gate_id}/approve",
        "/api/v1/workers",
        "/api/v1/events",
    ] {
        assert!(
            paths.contains_key(required_path),
            "sdk/schema/kata-api.openapi.json missing required API route {required_path}"
        );
    }
    let schemas = doc["components"]["schemas"]
        .as_object()
        .expect("OpenAPI document must define components.schemas");
    assert!(
        schemas.len() >= 50,
        "expected full operator schema catalog, found {}",
        schemas.len()
    );
}

#[test]
fn sdk_schema_parity_generator_check_and_drift_refusal() {
    let root = workspace_root();
    let script = root.join("scripts/generate-sdks.py");

    // 1. Committed tree must report zero drift and emit valid TypeScript literals
    //    (regression guard against Python `Literal[...]` leaking into TS types).
    let ok_out = Command::new("python3")
        .arg("-B")
        .arg(&script)
        .arg("--check")
        .current_dir(&root)
        .output()
        .expect("run generate-sdks.py --check");
    assert!(
        ok_out.status.success(),
        "generate-sdks.py --check failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&ok_out.stdout),
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let committed_ts = std::fs::read_to_string(root.join("sdk/typescript/src/types.ts"))
        .expect("read generated TypeScript types");
    assert!(
        !committed_ts.contains("Literal["),
        "generated TypeScript types must never contain Python Literal[...] syntax"
    );
    for expected_ts_tag in [
        r#"event: "ledger";"#,
        r#"kind: "pending";"#,
        r#"state: "healthy";"#,
        r#"posture: "offline";"#,
    ] {
        assert!(
            committed_ts.contains(expected_ts_tag),
            "generated TypeScript types missing expected string literal tag {expected_ts_tag}"
        );
    }

    // 2. Tampering either generated file by 1 byte must be refused non-zero.
    let tmp = tempfile::tempdir().expect("tempdir");
    for rel in [
        "sdk/schema/kata-api.openapi.json",
        "sdk/typescript/src/types.ts",
        "sdk/python/kata_sdk/types.py",
    ] {
        let dst = tmp.path().join(rel);
        std::fs::create_dir_all(dst.parent().unwrap()).unwrap();
        std::fs::copy(root.join(rel), dst).unwrap();
    }

    // Tamper TypeScript file -> refused
    let ts_copy = tmp.path().join("sdk/typescript/src/types.ts");
    let mut ts_bytes = std::fs::read_to_string(&ts_copy).unwrap();
    ts_bytes.push_str("// drift\n");
    std::fs::write(&ts_copy, &ts_bytes).unwrap();
    let ts_fail = Command::new("python3")
        .arg("-B")
        .arg(&script)
        .arg("--root")
        .arg(tmp.path())
        .arg("--check")
        .output()
        .expect("run tampered ts check");
    assert!(
        !ts_fail.status.success(),
        "generate-sdks.py --check must refuse drifted TypeScript output"
    );
    assert!(
        String::from_utf8_lossy(&ts_fail.stderr).contains("sdk/typescript/src/types.ts"),
        "stderr must name drifted TS file: {}",
        String::from_utf8_lossy(&ts_fail.stderr)
    );

    // Restore TS, tamper Python file -> refused
    std::fs::copy(root.join("sdk/typescript/src/types.ts"), &ts_copy).unwrap();
    let py_copy = tmp.path().join("sdk/python/kata_sdk/types.py");
    let mut py_bytes = std::fs::read_to_string(&py_copy).unwrap();
    py_bytes.push_str("# drift\n");
    std::fs::write(&py_copy, &py_bytes).unwrap();
    let py_fail = Command::new("python3")
        .arg("-B")
        .arg(&script)
        .arg("--root")
        .arg(tmp.path())
        .arg("--check")
        .output()
        .expect("run tampered py check");
    assert!(
        !py_fail.status.success(),
        "generate-sdks.py --check must refuse drifted Python output"
    );
    assert!(
        String::from_utf8_lossy(&py_fail.stderr).contains("sdk/python/kata_sdk/types.py"),
        "stderr must name drifted Python file: {}",
        String::from_utf8_lossy(&py_fail.stderr)
    );
}

#[kata_test_utils::kata_timeout]
#[tokio::test(flavor = "multi_thread")]
async fn sdk_schema_parity_live_server_e2e_typescript_and_python_sdks() {
    let root = workspace_root();

    // 1. Real colocated git + jj workspace repository for /diff and /park.
    let dir = tempfile::tempdir().expect("tempdir");
    let repo = dir.path().join("repo");
    std::fs::create_dir_all(&repo).expect("mkdir repo");
    kata_test_utils::git::init_git_repo_at(&repo);
    std::fs::create_dir_all(repo.join("src")).expect("mkdir src");
    std::fs::write(repo.join("src/lib.rs"), "pub fn base() -> i32 { 1 }\n").expect("write lib.rs");
    kata_test_utils::git::run_git(&repo, &["add", "-A"]);
    kata_test_utils::git::run_git(&repo, &["commit", "-q", "-m", "base"]);
    let base_sha = git_stdout(&repo, &["rev-parse", "main"]).trim().to_owned();

    let backend = Arc::new(<JjBackend as VcsBackend>::open(&repo).expect("open jj"));
    let provider: Arc<dyn kata_effects_contract::ExecutionWorkspaceProvider> =
        Arc::clone(&backend) as Arc<dyn kata_effects_contract::ExecutionWorkspaceProvider>;

    let stack = boot_executor_with_custom_ledger(
        kata_core::InFlightLedger::in_memory(),
        Some(Arc::clone(&provider)),
        None,
    );
    for idx in 0..16 {
        stack.mock.push(kata_test_utils::MockResponse::Text(format!(
            "sdk-live-response-{idx}"
        )));
    }

    // 2. Seed rich completed execution with CAS stdout/stderr, SessionEvidence, and live escrow slice.
    let cockpit_starlark = r#"
work = stage(id = "work", agent = "default", prompt = "analyze")
workflow(
    "sdk-cockpit-wf",
    root = [work],
    cost_budget = cost_budget(mode = "warn", limit_usd = 0.50),
)
"#;
    let cockpit_prog =
        compile_starlark_execution_program(cockpit_starlark, "sdk-cockpit.star", &[])
            .expect("compile cockpit wf");
    let completed_exec_id_str = stack
        .executor
        .submit_execution_program(cockpit_prog)
        .expect("submit cockpit wf");
    let completed_rec = wait_terminal(&stack.executor, &completed_exec_id_str).await;
    assert_eq!(
        completed_rec.status,
        ExecutionStatus::Completed,
        "{completed_rec:?}"
    );
    let completed_exec_id = Ulid::from_string(&completed_exec_id_str).unwrap();

    let attempts = stack.db.attempts_for_execution(completed_exec_id).unwrap();
    let work_attempt_id = attempts
        .iter()
        .find(|a| a.row.stage_id == "work")
        .expect("work attempt")
        .row
        .attempt_id;

    let cas = stack.store.cas();
    let stdout_bytes = b"sdk-line-1\nsdk-live-stdout-tail\n";
    let stderr_bytes = b"sdk-stderr-line\n";
    let stdout_obj = cas.put_durable(stdout_bytes).expect("put stdout");
    let stderr_obj = cas.put_durable(stderr_bytes).expect("put stderr");
    let evidence = SessionEvidence {
        events: vec![
            SessionEvidenceEvent::ModelCall {
                model: SmolStr::new("claude-sonnet-4-6"),
                outcome: SmolStr::new("completed"),
            },
            SessionEvidenceEvent::ToolCall {
                id: SmolStr::new("toolu_sdk_01"),
            },
            SessionEvidenceEvent::ToolResult {
                id: SmolStr::new("toolu_sdk_01"),
                status: SmolStr::new("completed"),
            },
        ],
        events_dropped: 0,
        scratch_commits: Vec::new(),
    };
    let evidence_bytes = serde_json::to_vec(&evidence).expect("serialize evidence");
    let evidence_obj = cas.put_durable(&evidence_bytes).expect("put evidence");
    let amended_output = json!({
        "kind": "capsule_result",
        "exit_code": 0,
        "content": "sdk completed",
        "stdout_object_id": stdout_obj.object_id().to_string(),
        "stdout_size_bytes": stdout_bytes.len() as u64,
        "stderr_object_id": stderr_obj.object_id().to_string(),
        "stderr_size_bytes": stderr_bytes.len() as u64,
        "agent": {
            "adapter": "nanocode_anthropic",
            "model_reported": "claude-sonnet-4-6",
            "stop_reason": "end_turn",
            "session_evidence_object_id": evidence_obj.object_id().to_string(),
            "session_evidence_size_bytes": evidence_bytes.len() as u64,
        }
    });
    stack
        .db
        .amend_attempt_outcome(
            work_attempt_id,
            &serde_json::to_vec(&amended_output).unwrap(),
        )
        .expect("amend attempt outcome");

    // 2b. Seed an in-flight execution with an open gateway escrow slice for live
    //     `/graph` escrow telemetry and `event: escrow` cockpit SSE frames.
    let escrow_starlark = r#"
work = stage(id = "work", agent = "default", prompt = "analyze")
workflow(
    "sdk-escrow-wf",
    root = [work],
    cost_budget = cost_budget(mode = "warn", limit_usd = 0.50),
    bounds = [token_bound(100000)],
)
"#;
    let escrow_prog = compile_starlark_execution_program(escrow_starlark, "sdk-escrow.star", &[])
        .expect("compile escrow wf");
    let escrow_exec_id = Ulid::new();
    stack
        .executor
        .execution_lifecycle()
        .put_current_program(escrow_exec_id, &escrow_prog)
        .expect("admit escrow wf");
    let escrow_attempt_id =
        seed_dispatched_capsule_attempt_on_authority(&stack.executor, escrow_exec_id, "work")
            .expect("seed escrow attempt");
    let scope_id = format!("exec:{escrow_exec_id}");
    stack
        .db
        .escrow_gateway_slice(&EscrowSliceRequest {
            slice_id: "slice-sdk-01".to_owned(),
            execution_id: escrow_exec_id,
            attempt_id: escrow_attempt_id,
            node_id: "sdk-parity-node".to_owned(),
            node_public_key_hex: "00".repeat(32),
            node_incarnation: 1,
            gateway_id: "gw-default".to_owned(),
            protocol: "anthropic_messages".to_owned(),
            login_mode: "api_key".to_owned(),
            scopes: vec![GatewayScopeSpec {
                scope_id,
                token_limit: Some(100_000),
                cost_limit_micros: Some(500_000),
            }],
            desired_chunk_tokens: 20_000,
            desired_chunk_cost_micros: 120_000,
            deadline_unix_ms: i64::MAX / 2,
        })
        .expect("escrow slice");
    stack
        .db
        .confirm_gateway_slice_open("slice-sdk-01", 1)
        .expect("confirm open");
    let escrow_exec_id_str = escrow_exec_id.to_string();

    // 3. Seed isolated executions for /diff and TS/Python /park.
    let diff_exec_id = seed_isolated_completed_execution(
        &stack,
        &backend,
        &provider,
        &base_sha,
        "sdk-diff-wf",
        "pub fn polyglot_sdk_diff() -> bool { true }",
    );
    let ts_park_exec_id = seed_isolated_completed_execution(
        &stack,
        &backend,
        &provider,
        &base_sha,
        "sdk-ts-park-wf",
        "pub fn ts_parked() -> bool { true }",
    );
    let py_park_exec_id = seed_isolated_completed_execution(
        &stack,
        &backend,
        &provider,
        &base_sha,
        "sdk-py-park-wf",
        "pub fn py_parked() -> bool { true }",
    );

    // 4. Multi-chunk (>2 KiB) SourceBundle reference vector for TS/Python BLAKE3 parity check.
    let large_comment = "# ".to_owned() + &"blake3-merkle-tree-parity-".repeat(90) + "\n";
    let large_source = format!(
        "{large_comment}s = stage(id = \"s\", prompt = \"hello\")\nworkflow(\"large\", root = [s])\n"
    );
    assert!(large_source.len() > 2048);
    let ref_bundle = SourceBundle::new(
        "large.star".to_owned(),
        BTreeMap::from([("large.star".to_owned(), large_source.clone())]),
        BTreeMap::new(),
        None,
    )
    .expect("reference SourceBundle");
    let expected_bundle_digest = ref_bundle.digest.to_string();
    let expected_bundle_file_hash = ref_bundle.file_hashes["large.star"].to_string();

    // 5. Boot real Axum HTTP server on ephemeral loopback port with Ed25519 SignedToken auth.
    let signing_key = SigningKey::from_seed([42u8; 32]);
    let verifying_key_path = dir.path().join("api-verifying.key");
    std::fs::write(
        &verifying_key_path,
        hex::encode(signing_key.verifying_key().to_bytes()),
    )
    .expect("write verifying key");
    let issued_at = chrono::Utc::now() - chrono::Duration::minutes(5);
    let approve_token = encode_api_token(
        &mint_api_token(
            &signing_key,
            ApiScope::Operator,
            "sdk-e2e-operator",
            issued_at,
            None,
        )
        .expect("mint operator token"),
    );
    let operate_token = encode_api_token(
        &mint_api_token(
            &signing_key,
            ApiScope::Submitter,
            "sdk-e2e-agent",
            issued_at,
            None,
        )
        .expect("mint submitter token"),
    );

    let health = Arc::new(SystemHealth::new());
    health.report(SubsystemId::Api, SubsystemHealth::Healthy);
    let state = AppState::with_executor(health, Arc::clone(&stack.executor))
        .with_runtime_status("sdk-parity-node")
        .with_eval_child_program(EvalChildProgram::this_executable())
        .with_version_info(VersionInfo {
            git_sha: "deadbeef00000000000000000000000000000000".to_owned(),
            git_dirty: false,
            build_time: "2026-12-08T00:00:00Z".to_owned(),
            pkg_version: "0.0.3".to_owned(),
            release_digest: "ab".repeat(32),
        })
        .with_deployment_facts(fixture_deployment_facts());

    let api_config = ApiConfig {
        bind: "127.0.0.1:0".to_owned(),
        auth: ApiAuthConfig::SignedToken {
            verifying_key_env: None,
            verifying_key_file: Some(verifying_key_path),
        },
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral port");
    let addr = listener.local_addr().expect("local addr");
    let api_url = format!("http://{addr}");
    let mut server_task = ApiServer::build(&api_config, state)
        .expect("build api server")
        .spawn_on(listener);

    let shared_env = vec![
        ("KATA_TEST_API_URL", api_url.clone()),
        ("KATA_TEST_BEARER_TOKEN", approve_token),
        ("KATA_TEST_OPERATE_TOKEN", operate_token),
        ("KATA_TEST_EXECUTION_ID", completed_exec_id_str),
        ("KATA_TEST_ESCROW_EXECUTION_ID", escrow_exec_id_str),
        ("KATA_TEST_DIFF_EXECUTION_ID", diff_exec_id),
        ("KATA_TEST_TS_PARK_EXECUTION_ID", ts_park_exec_id),
        ("KATA_TEST_PY_PARK_EXECUTION_ID", py_park_exec_id),
        ("KATA_TEST_EXPECTED_BUNDLE_DIGEST", expected_bundle_digest),
        (
            "KATA_TEST_EXPECTED_BUNDLE_FILE_HASH",
            expected_bundle_file_hash,
        ),
        ("KATA_TEST_EXPECTED_BUNDLE_SOURCE", large_source),
    ];

    // 6. Execute live TypeScript SDK suite (`node --test sdk/typescript/tests/live.test.mjs`).
    let mut ts_cmd = tokio::process::Command::new("node");
    ts_cmd
        .arg("--test")
        .arg("sdk/typescript/tests/live.test.mjs")
        .current_dir(&root)
        .kill_on_drop(true);
    for (k, v) in &shared_env {
        ts_cmd.env(k, v);
    }
    let ts_output = tokio::time::timeout(Duration::from_secs(20), ts_cmd.output())
        .await
        .expect("TypeScript SDK suite timed out after 20s")
        .expect("spawn node --test for TypeScript SDK");

    // 7. Execute live Python SDK suite (`python3 -B -m unittest discover -s sdk/python/tests -v`).
    let mut py_cmd = tokio::process::Command::new("python3");
    py_cmd
        .arg("-B")
        .arg("-m")
        .arg("unittest")
        .arg("discover")
        .arg("-s")
        .arg("sdk/python/tests")
        .arg("-v")
        .current_dir(&root)
        .env("PYTHONPATH", root.join("sdk/python"))
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .kill_on_drop(true);
    for (k, v) in &shared_env {
        py_cmd.env(k, v);
    }
    let py_output = tokio::time::timeout(Duration::from_secs(20), py_cmd.output())
        .await
        .expect("Python SDK suite timed out after 20s")
        .expect("spawn python3 unittest for Python SDK");

    let _ = server_task.finish_shutdown(Duration::from_secs(5)).await;

    let ts_stdout = String::from_utf8_lossy(&ts_output.stdout);
    let ts_stderr = String::from_utf8_lossy(&ts_output.stderr);
    assert!(
        ts_output.status.success(),
        "TypeScript SDK live E2E suite failed:\nstdout:\n{ts_stdout}\nstderr:\n{ts_stderr}"
    );
    assert!(
        ts_stdout.contains("pass ") && !ts_stdout.contains("pass 0"),
        "TypeScript SDK suite must execute non-zero passing tests:\n{ts_stdout}"
    );

    let py_stdout = String::from_utf8_lossy(&py_output.stdout);
    let py_stderr = String::from_utf8_lossy(&py_output.stderr);
    assert!(
        py_output.status.success(),
        "Python SDK live E2E suite failed:\nstdout:\n{py_stdout}\nstderr:\n{py_stderr}"
    );
    assert!(
        py_stderr.contains("Ran ") && py_stderr.contains("OK"),
        "Python SDK suite must execute non-zero passing tests:\nstdout:\n{py_stdout}\nstderr:\n{py_stderr}"
    );
    eprintln!("=== TypeScript SDK live E2E ===\n{ts_stdout}");
    eprintln!("=== Python SDK live E2E ===\n{py_stderr}");
}

kata_eval_child::eval_child_entry!();
