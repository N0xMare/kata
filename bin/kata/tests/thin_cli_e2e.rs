//! End-to-end tests driving the real `kata-cli` binary for `bundle pack`,
//! `bundle verify`, `check --against <file>`, and `workflows schema`.

use std::collections::{BTreeMap, BTreeSet};
use std::process::Command;

use kata_types::config::{AgentBackendConfig, AgentCredentialDecl, ContainmentConfig};
use kata_types::deployment_facts::DeploymentFacts;
use kata_types::execution_contract::EgressAuthority;
use kata_types::node_profile::DEFAULT_NODE_BUDGET_CEILINGS;

fn fixture_facts() -> DeploymentFacts {
    DeploymentFacts::new(
        ContainmentConfig {
            require_contained_model_stages: true,
        },
        DEFAULT_NODE_BUDGET_CEILINGS,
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
        Some(BTreeSet::from(["sh".to_owned(), "git".to_owned()])),
    )
}

#[test]
fn kata_cli_packs_verifies_and_checks_against_deployment_facts_file() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::create_dir_all(dir.path().join("helpers")).expect("helpers");
    std::fs::write(
        dir.path().join("helpers/msg.star"),
        "def make_msg():\n    return \"check ok\"\n",
    )
    .expect("write helper");
    let pack_path = dir.path().join("demo.star");
    std::fs::write(
        &pack_path,
        "load(\"helpers/msg.star\", \"make_msg\")\n\
         s = stage(id = \"s\", run = \"echo ok\", sandbox = sandbox_profile(requires = [\"git\"]))\n\
         workflow(\"demo\", root = [s])\n",
    )
    .expect("write pack");

    let facts_path = dir.path().join("facts.json");
    std::fs::write(
        &facts_path,
        fixture_facts().to_json_pretty().expect("facts json"),
    )
    .expect("write facts");

    let bin = env!("CARGO_BIN_EXE_kata");

    // 1. Check against facts file passes with zero deferred classes.
    let check_out = Command::new(bin)
        .args([
            "check",
            pack_path.to_str().unwrap(),
            "--against",
            facts_path.to_str().unwrap(),
        ])
        .output()
        .expect("run kata-cli check");
    assert!(
        check_out.status.success(),
        "check failed: {}",
        String::from_utf8_lossy(&check_out.stderr)
    );
    let check_stdout = String::from_utf8_lossy(&check_out.stdout);
    assert!(check_stdout.contains("ok: demo"), "stdout: {check_stdout}");
    assert!(
        !check_stdout.contains("not judged without a booted node"),
        "all 4 classes must be judged: {check_stdout}"
    );

    // 2. Pack canonical SourceBundle with --pin-hash, then verify it.
    let bundle_path = dir.path().join("demo.bundle.json");
    let pack_out = Command::new(bin)
        .args([
            "bundle",
            "pack",
            pack_path.to_str().unwrap(),
            "--pin-hash",
            "--against",
            facts_path.to_str().unwrap(),
            "--out",
            bundle_path.to_str().unwrap(),
        ])
        .output()
        .expect("run kata-cli bundle pack");
    assert!(
        pack_out.status.success(),
        "bundle pack failed: {}",
        String::from_utf8_lossy(&pack_out.stderr)
    );

    let verify_out = Command::new(bin)
        .args([
            "--format",
            "json",
            "bundle",
            "verify",
            bundle_path.to_str().unwrap(),
        ])
        .output()
        .expect("run kata-cli bundle verify");
    assert!(
        verify_out.status.success(),
        "bundle verify failed: {}",
        String::from_utf8_lossy(&verify_out.stderr)
    );
    let verified: serde_json::Value =
        serde_json::from_slice(&verify_out.stdout).expect("verify json");
    assert_eq!(verified["ok"], true);
    assert_eq!(verified["entry"], "demo.star");
    assert_eq!(verified["file_count"], 2);
    assert!(verified["expected_program_hash"].is_string());

    // 3. Unmet requirement in facts file is refused.
    let unmet_pack = dir.path().join("unmet.star");
    std::fs::write(
        &unmet_pack,
        "s = stage(id = \"s\", run = \"echo ok\", sandbox = sandbox_profile(requires = [\"nonexistent_tool\"]))\n\
         workflow(\"unmet\", root = [s])\n",
    )
    .expect("write unmet pack");
    let unmet_out = Command::new(bin)
        .args([
            "check",
            unmet_pack.to_str().unwrap(),
            "--against",
            facts_path.to_str().unwrap(),
        ])
        .output()
        .expect("run kata-cli check unmet");
    assert!(
        !unmet_out.status.success(),
        "unmet requirement must be refused"
    );
    let unmet_stderr = String::from_utf8_lossy(&unmet_out.stderr);
    assert!(
        unmet_stderr.contains("nonexistent_tool"),
        "expected refusal naming nonexistent_tool, got: {unmet_stderr}"
    );
}

#[test]
fn check_format_json_emits_op_envelope() {
    let dir = tempfile::tempdir().expect("tempdir");
    let pack = dir.path().join("ok.star");
    std::fs::write(
        &pack,
        "s = stage(id = \"s\", run = \"echo ok\", agent = \"shell\")\n\
         workflow(\"ok-wf\", root = [s])\n",
    )
    .expect("write pack");

    let out = Command::new(env!("CARGO_BIN_EXE_kata"))
        .args(["--format", "json", "check", pack.to_str().unwrap()])
        .output()
        .expect("run kata --format json check");
    assert!(
        out.status.success(),
        "kata --format json check failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let envelope: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("parse OpEnvelope JSON");
    assert_eq!(envelope["op"], "check");
    assert_eq!(envelope["ok"], true);
    assert_eq!(envelope["data"]["name"], "ok-wf");
    assert_eq!(envelope["data"]["passed"], true);
}
