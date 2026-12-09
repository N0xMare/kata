//! Integration tests for worker-side digest-verified Starlark `CompileBundle`
//! offload via confined `kata-eval-child` (ADR 0009 Part 2).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::PathBuf;

use kata_eval_child::EvalChildProgram;
use kata_node_session::{
    CompileBundleRequest, MAX_COMPILE_BUNDLE_TOTAL_BYTES, compute_bundle_digest,
};
use kata_worker::remote_node::handle_compile_bundle_request;

kata_eval_child::eval_child_entry!();

fn nonexistent_eval_child() -> EvalChildProgram {
    EvalChildProgram {
        path: PathBuf::from("/nonexistent/kata-eval-child-must-not-be-invoked"),
        args: Vec::new(),
    }
}

#[test]
fn valid_bundle_compiles_in_confined_eval_child_with_deterministic_digest() {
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
    };

    let r1 = handle_compile_bundle_request(&req, &EvalChildProgram::this_executable());
    let r2 = handle_compile_bundle_request(&req, &EvalChildProgram::this_executable());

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
    let prog_json = r1.program_json.as_deref().expect("program_json present");
    let parsed: serde_json::Value = serde_json::from_str(prog_json).expect("valid program JSON");
    assert_eq!(parsed["workflow_name"], "demo");
}

#[test]
fn tampered_digest_and_traversal_are_refused_without_touching_eval_child() {
    // Pass a nonexistent eval-child path so ANY attempt to spawn kata-eval-child
    // would return a spawn error rather than the pre-spawn validation refusal.
    let sentinel_child = nonexistent_eval_child();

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
        },
        &sentinel_child,
    );
    assert!(tampered.program_digest_hex.is_none());
    assert!(tampered.program_json.is_none());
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
        },
        &sentinel_child,
    );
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
        },
        &sentinel_child,
    );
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
        },
        &sentinel_child,
    );
    let err = huge_res.error.expect("oversized bundle must error");
    assert!(
        err.contains("bundle_total_bytes_exceeded"),
        "unexpected err: {err}"
    );
}
