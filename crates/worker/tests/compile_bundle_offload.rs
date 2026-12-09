//! Integration tests for worker-side digest-verified Starlark `CompileBundle`
//! offload via confined `kata-eval-child` (ADR 0009 Part 2).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use kata_crypto::SigningKey;
use kata_eval_child::EvalChildProgram;
use kata_node_session::{
    CompileBundleRequest, MAX_COMPILE_BUNDLE_TOTAL_BYTES, compute_bundle_digest,
    compute_bundle_digest_full,
};
use kata_types::config::ContainmentConfig;
use kata_types::deployment_facts::DeploymentFacts;
use kata_types::node_profile::DEFAULT_NODE_BUDGET_CEILINGS;
use kata_worker::remote_node::{MAX_WS_COMPILE_BUNDLE_RESULT_BYTES, handle_compile_bundle_request};

kata_eval_child::eval_child_entry!();

fn nonexistent_eval_child() -> EvalChildProgram {
    EvalChildProgram {
        path: PathBuf::from("/nonexistent/kata-eval-child-must-not-be-invoked"),
        args: Vec::new(),
    }
}

fn test_node_signing_key() -> SigningKey {
    SigningKey::from_seed([0x5A; 32])
}

#[test]
fn compile_bundle_valid_compiles_in_confined_eval_child_with_deterministic_digest_and_signature() {
    let signing_key = test_node_signing_key();
    let verifying_key = signing_key.verifying_key();

    let mut files = BTreeMap::new();
    files.insert(
        "helpers/common.star".to_owned(),
        "def greeting(name):\n    return \"hello \" + name\n".to_owned(),
    );
    files.insert(
        "demo.star".to_owned(),
        "load(\"helpers/common.star\", \"greeting\")\n\
         s = stage(id = \"s\", prompt = greeting(\"world\"))\n\
         workflow(\"demo\", root = [s])\n"
            .to_owned(),
    );
    let digest = compute_bundle_digest(&files, "demo.star");

    let req = CompileBundleRequest {
        request_id: "req-ok-1".to_owned(),
        bundle_digest_hex: digest.clone(),
        source_files: files,
        entry_file: "demo.star".to_owned(),
        inputs_json: serde_json::json!({}),
        subworkflows: BTreeMap::new(),
        expected_program_hash: None,
        deployment_facts_json: None,
    };

    let r1 =
        handle_compile_bundle_request(&req, &EvalChildProgram::this_executable(), &signing_key);
    let r2 =
        handle_compile_bundle_request(&req, &EvalChildProgram::this_executable(), &signing_key);

    assert_eq!(r1.error, None, "valid bundle must compile cleanly: {r1:?}");
    assert_eq!(r1.request_id, "req-ok-1");
    assert_eq!(r1.bundle_digest_hex, digest);
    let prog_digest = r1
        .program_digest_hex
        .as_deref()
        .expect("program_digest_hex present");
    assert_eq!(prog_digest.len(), 64);
    assert_eq!(
        r1.program_digest_hex, r2.program_digest_hex,
        "compiled program digest must be deterministic"
    );
    assert_eq!(
        r1.signature_hex, r2.signature_hex,
        "Ed25519 signature over deterministic compile result must be deterministic"
    );
    r1.verify_signature(&verifying_key)
        .expect("valid compile result signature must verify");

    // Tampering with program_digest_hex or error must break signature verification.
    let mut tampered_digest = r1.clone();
    tampered_digest.program_digest_hex = Some("00".repeat(32));
    assert!(
        tampered_digest.verify_signature(&verifying_key).is_err(),
        "tampered program_digest_hex must fail signature verification"
    );
    let mut tampered_err = r1.clone();
    tampered_err.program_digest_hex = None;
    tampered_err.program_json = None;
    tampered_err.error = Some("injected error".to_owned());
    assert!(
        tampered_err.verify_signature(&verifying_key).is_err(),
        "tampered error must fail signature verification"
    );

    let prog_json = r1.program_json.as_deref().expect("program_json present");
    let parsed: serde_json::Value = serde_json::from_str(prog_json).expect("valid program JSON");
    assert_eq!(parsed["workflow_name"], "demo");
}

#[test]
fn compile_bundle_subworkflows_expected_program_hash_and_deployment_facts_are_honored_by_eval_child()
 {
    let signing_key = test_node_signing_key();
    let verifying_key = signing_key.verifying_key();

    let mut files = BTreeMap::new();
    files.insert(
        "helpers/common.star".to_owned(),
        "def msg(x):\n    return \"hello \" + x\n".to_owned(),
    );
    files.insert(
        "subworkflows/child.star".to_owned(),
        "load(\"helpers/common.star\", \"msg\")\n\
         c = stage(\n\
             id = \"c\",\n\
             run = \"echo \" + msg(\"child\"),\n\
             sandbox = sandbox_profile(workspace = \"ro\", net = \"offline\", requires = [\"sh\", \"git\"]),\n\
         )\n\
         workflow(\"child\", root = [c])\n"
            .to_owned(),
    );
    files.insert(
        "parent.star".to_owned(),
        "load(\"helpers/common.star\", \"msg\")\n\
         a = stage(\n\
             id = \"a\",\n\
             run = \"echo \" + msg(\"parent\"),\n\
             sandbox = sandbox_profile(workspace = \"ro\", net = \"offline\", requires = [\"sh\"]),\n\
         )\n\
         b = subworkflow(id = \"b\", pack = \"child\")\n\
         workflow(\"parent\", root = [sequence(a, b)])\n"
            .to_owned(),
    );
    let mut subworkflows = BTreeMap::new();
    subworkflows.insert("child".to_owned(), "subworkflows/child.star".to_owned());

    // 1. DeploymentFacts WITH ["sh", "git"] admits the subworkflow bundle.
    let ok_facts = DeploymentFacts::new(
        ContainmentConfig {
            require_contained_model_stages: false,
        },
        DEFAULT_NODE_BUDGET_CEILINGS,
        BTreeMap::new(),
        BTreeSet::new(),
        Some(BTreeSet::from(["sh".to_owned(), "git".to_owned()])),
    );
    let ok_facts_json = ok_facts.to_json_pretty().expect("serialize ok facts");

    let digest1 = compute_bundle_digest_full(
        &files,
        "parent.star",
        &subworkflows,
        None,
        Some(&ok_facts_json),
    );
    let ok_res = handle_compile_bundle_request(
        &CompileBundleRequest {
            request_id: "req-sub-ok".to_owned(),
            bundle_digest_hex: digest1,
            source_files: files.clone(),
            entry_file: "parent.star".to_owned(),
            inputs_json: serde_json::json!({}),
            subworkflows: subworkflows.clone(),
            expected_program_hash: None,
            deployment_facts_json: Some(ok_facts_json.clone()),
        },
        &EvalChildProgram::this_executable(),
        &signing_key,
    );
    assert_eq!(
        ok_res.error, None,
        "subworkflow + matching facts must compile: {ok_res:?}"
    );
    ok_res
        .verify_signature(&verifying_key)
        .expect("subworkflow compile result must carry valid signature");
    let expected_hash = ok_res
        .program_digest_hex
        .clone()
        .expect("compiled program_digest_hex");

    // 2. Passing the exact matching expected_program_hash succeeds.
    let digest_match = compute_bundle_digest_full(
        &files,
        "parent.star",
        &subworkflows,
        Some(&expected_hash),
        Some(&ok_facts_json),
    );
    let match_res = handle_compile_bundle_request(
        &CompileBundleRequest {
            request_id: "req-hash-match".to_owned(),
            bundle_digest_hex: digest_match,
            source_files: files.clone(),
            entry_file: "parent.star".to_owned(),
            inputs_json: serde_json::json!({}),
            subworkflows: subworkflows.clone(),
            expected_program_hash: Some(expected_hash),
            deployment_facts_json: Some(ok_facts_json.clone()),
        },
        &EvalChildProgram::this_executable(),
        &signing_key,
    );
    assert_eq!(match_res.error, None, "matching expected_program_hash ok");
    match_res
        .verify_signature(&verifying_key)
        .expect("matching expected_program_hash signature ok");

    // 3. Passing a wrong expected_program_hash fails closed with bundle_program_hash_mismatch.
    let wrong_hash = "ee".repeat(32);
    let digest_mismatch = compute_bundle_digest_full(
        &files,
        "parent.star",
        &subworkflows,
        Some(&wrong_hash),
        Some(&ok_facts_json),
    );
    let mismatch_res = handle_compile_bundle_request(
        &CompileBundleRequest {
            request_id: "req-hash-mismatch".to_owned(),
            bundle_digest_hex: digest_mismatch,
            source_files: files.clone(),
            entry_file: "parent.star".to_owned(),
            inputs_json: serde_json::json!({}),
            subworkflows: subworkflows.clone(),
            expected_program_hash: Some(wrong_hash),
            deployment_facts_json: Some(ok_facts_json),
        },
        &EvalChildProgram::this_executable(),
        &signing_key,
    );
    assert!(mismatch_res.program_digest_hex.is_none());
    assert!(mismatch_res.program_json.is_none());
    let err = mismatch_res
        .error
        .as_deref()
        .expect("expected_program_hash mismatch must error");
    assert!(
        err.contains("bundle_program_hash_mismatch"),
        "expected bundle_program_hash_mismatch, got: {err}"
    );
    mismatch_res
        .verify_signature(&verifying_key)
        .expect("error response must still be signed");

    // 4. DeploymentFacts MISSING "git" causes confined kata-eval-child to refuse the bundle.
    let missing_git_facts = DeploymentFacts::new(
        ContainmentConfig {
            require_contained_model_stages: false,
        },
        DEFAULT_NODE_BUDGET_CEILINGS,
        BTreeMap::new(),
        BTreeSet::new(),
        Some(BTreeSet::from(["sh".to_owned()])),
    );
    let missing_git_json = missing_git_facts
        .to_json_pretty()
        .expect("serialize restricted facts");
    let digest_missing_git = compute_bundle_digest_full(
        &files,
        "parent.star",
        &subworkflows,
        None,
        Some(&missing_git_json),
    );
    let missing_git_res = handle_compile_bundle_request(
        &CompileBundleRequest {
            request_id: "req-facts-refuse".to_owned(),
            bundle_digest_hex: digest_missing_git,
            source_files: files.clone(),
            entry_file: "parent.star".to_owned(),
            inputs_json: serde_json::json!({}),
            subworkflows: subworkflows.clone(),
            expected_program_hash: None,
            deployment_facts_json: Some(missing_git_json),
        },
        &EvalChildProgram::this_executable(),
        &signing_key,
    );
    assert!(missing_git_res.program_digest_hex.is_none());
    let err = missing_git_res
        .error
        .as_deref()
        .expect("missing git in deployment_facts must refuse");
    assert!(
        err.contains("git"),
        "expected refusal naming missing tool `git`, got: {err}"
    );
    missing_git_res
        .verify_signature(&verifying_key)
        .expect("facts refusal must still be signed");

    // 5. Tampered DeploymentFactsDocument digest is refused BEFORE spawning eval-child.
    let tampered_facts_json = ok_facts
        .to_json_pretty()
        .expect("serialize facts")
        .replace("\"sh\"", "\"bash\"");
    let digest_tampered_facts = compute_bundle_digest_full(
        &files,
        "parent.star",
        &subworkflows,
        None,
        Some(&tampered_facts_json),
    );
    let tampered_facts_res = handle_compile_bundle_request(
        &CompileBundleRequest {
            request_id: "req-facts-tampered".to_owned(),
            bundle_digest_hex: digest_tampered_facts,
            source_files: files,
            entry_file: "parent.star".to_owned(),
            inputs_json: serde_json::json!({}),
            subworkflows,
            expected_program_hash: None,
            deployment_facts_json: Some(tampered_facts_json),
        },
        &nonexistent_eval_child(),
        &signing_key,
    );
    let err = tampered_facts_res
        .error
        .as_deref()
        .expect("tampered deployment facts digest must refuse");
    assert!(
        err.contains("deployment_facts_digest_mismatch"),
        "expected deployment_facts_digest_mismatch, got: {err}"
    );
    tampered_facts_res
        .verify_signature(&verifying_key)
        .expect("tampered facts refusal must still be signed");
}

#[test]
fn oversized_compiled_program_is_refused_with_compile_bundle_result_too_large_and_signed() {
    let signing_key = test_node_signing_key();
    let verifying_key = signing_key.verifying_key();

    // Small Starlark source (< 200 bytes) that expands into a compiled ExecutionProgram
    // whose serialized BundleCompiled WS frame exceeds MAX_WS_COMPILE_BUNDLE_RESULT_BYTES (900 KiB).
    assert_eq!(MAX_WS_COMPILE_BUNDLE_RESULT_BYTES, 900 * 1024);
    let mut files = BTreeMap::new();
    files.insert(
        "huge_out.star".to_owned(),
        "big = \"x\" * 12000\n\
         stages = [stage(id = \"s\" + str(i), prompt = big) for i in range(90)]\n\
         workflow(\"oversized\", root = stages)\n"
            .to_owned(),
    );
    let digest = compute_bundle_digest(&files, "huge_out.star");

    let res = handle_compile_bundle_request(
        &CompileBundleRequest {
            request_id: "req-oversized-result".to_owned(),
            bundle_digest_hex: digest,
            source_files: files,
            entry_file: "huge_out.star".to_owned(),
            inputs_json: serde_json::json!({}),
            subworkflows: BTreeMap::new(),
            expected_program_hash: None,
            deployment_facts_json: None,
        },
        &EvalChildProgram::this_executable(),
        &signing_key,
    );
    assert!(res.program_digest_hex.is_none());
    assert!(res.program_json.is_none());
    let err = res
        .error
        .as_deref()
        .expect("oversized compile result must fail closed");
    assert!(
        err.contains("compile_bundle_result_too_large"),
        "expected compile_bundle_result_too_large, got: {err}"
    );
    res.verify_signature(&verifying_key)
        .expect("oversized refusal frame must carry valid Ed25519 signature");
}

#[test]
fn compile_bundle_tampered_digest_and_traversal_are_refused_without_touching_eval_child() {
    // Pass a nonexistent eval-child path so ANY attempt to spawn kata-eval-child
    // would return a spawn error rather than the pre-spawn validation refusal.
    let sentinel_child = nonexistent_eval_child();
    let signing_key = test_node_signing_key();
    let verifying_key = signing_key.verifying_key();

    // 1. Tampered digest.
    let mut files = BTreeMap::new();
    files.insert(
        "demo.star".to_owned(),
        "s = stage(id = \"s\", prompt = \"hi\")\nworkflow(\"demo\", root = [s])\n".to_owned(),
    );
    let tampered = handle_compile_bundle_request(
        &CompileBundleRequest {
            request_id: "req-tampered".to_owned(),
            bundle_digest_hex: "ff".repeat(32),
            source_files: files,
            entry_file: "demo.star".to_owned(),
            inputs_json: serde_json::json!({}),
            subworkflows: BTreeMap::new(),
            expected_program_hash: None,
            deployment_facts_json: None,
        },
        &sentinel_child,
        &signing_key,
    );
    assert!(tampered.program_digest_hex.is_none());
    assert!(tampered.program_json.is_none());
    tampered
        .verify_signature(&verifying_key)
        .expect("refusal must be signed");
    let err = tampered.error.expect("tampered digest must error");
    assert!(
        err.contains("bundle_digest_mismatch"),
        "unexpected err: {err}"
    );

    // 2. Path traversal (`..`).
    let mut trav = BTreeMap::new();
    trav.insert("../evil.star".to_owned(), "x = 1\n".to_owned());
    let trav_digest = compute_bundle_digest(&trav, "../evil.star");
    let trav_res = handle_compile_bundle_request(
        &CompileBundleRequest {
            request_id: "req-trav".to_owned(),
            bundle_digest_hex: trav_digest,
            source_files: trav,
            entry_file: "../evil.star".to_owned(),
            inputs_json: serde_json::json!({}),
            subworkflows: BTreeMap::new(),
            expected_program_hash: None,
            deployment_facts_json: None,
        },
        &sentinel_child,
        &signing_key,
    );
    trav_res
        .verify_signature(&verifying_key)
        .expect("traversal refusal must be signed");
    let err = trav_res.error.expect("traversal must error");
    assert!(err.contains("bundle_invalid_path"), "unexpected err: {err}");

    // 3. Absolute path.
    let mut abs = BTreeMap::new();
    abs.insert("/etc/hosts".to_owned(), "x = 1\n".to_owned());
    let abs_digest = compute_bundle_digest(&abs, "/etc/hosts");
    let abs_res = handle_compile_bundle_request(
        &CompileBundleRequest {
            request_id: "req-abs".to_owned(),
            bundle_digest_hex: abs_digest,
            source_files: abs,
            entry_file: "/etc/hosts".to_owned(),
            inputs_json: serde_json::json!({}),
            subworkflows: BTreeMap::new(),
            expected_program_hash: None,
            deployment_facts_json: None,
        },
        &sentinel_child,
        &signing_key,
    );
    abs_res
        .verify_signature(&verifying_key)
        .expect("absolute path refusal must be signed");
    let err = abs_res.error.expect("absolute path must error");
    assert!(err.contains("bundle_invalid_path"), "unexpected err: {err}");

    // 4. Oversized > 4 MiB.
    let mut huge = BTreeMap::new();
    huge.insert(
        "big.star".to_owned(),
        "a".repeat(MAX_COMPILE_BUNDLE_TOTAL_BYTES + 1),
    );
    let huge_digest = compute_bundle_digest(&huge, "big.star");
    let huge_res = handle_compile_bundle_request(
        &CompileBundleRequest {
            request_id: "req-huge".to_owned(),
            bundle_digest_hex: huge_digest,
            source_files: huge,
            entry_file: "big.star".to_owned(),
            inputs_json: serde_json::json!({}),
            subworkflows: BTreeMap::new(),
            expected_program_hash: None,
            deployment_facts_json: None,
        },
        &sentinel_child,
        &signing_key,
    );
    huge_res
        .verify_signature(&verifying_key)
        .expect("oversized bundle refusal must be signed");
    let err = huge_res.error.expect("oversized bundle must error");
    assert!(
        err.contains("bundle_total_bytes_exceeded"),
        "unexpected err: {err}"
    );
}
