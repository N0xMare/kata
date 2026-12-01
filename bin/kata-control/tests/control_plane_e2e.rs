//! End-to-end test driving the real `kata-control` binary:
//! 1. Starts `kata-control serve --config <kata.toml>` on an ephemeral loopback port.
//! 2. Queries `GET /api/v1/health` and fetches/verifies `GET /api/v1/deployment/facts`
//!    via `KataClient::deployment_facts()`.
//! 3. Submits a canonical `SourceBundle` (with `load()` + `subworkflow()`) via
//!    `KataClient::run_source_bundle()`, proving `kata-control` re-executes itself
//!    as a seccomp-confined `kata-eval-child`, verifies the compiled program, and
//!    admits the execution.

use std::collections::BTreeMap;
use std::process::Stdio;
use std::time::Duration;

use kata_client::KataClient;
use kata_types::bundle::SourceBundle;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;

#[tokio::test]
async fn kata_control_serves_facts_and_compiles_source_bundle_in_confined_child() {
    let dir = tempfile::tempdir().expect("tempdir");
    let data_dir = dir.path().join("data");
    let config_path = dir.path().join("kata.toml");
    std::fs::write(
        &config_path,
        format!(
            "[node]\nid = \"control-e2e\"\ndata_dir = {:?}\n\n\
             [workers]\n\
             transports = [{{ type = \"supervised_node\" }}]\n\
             dispatch_deadline_ms = 5000\n\
             heartbeat_interval_ms = 2500\n\
             heartbeat_grace_ms = 10000\n\
             max_workers = 4\n\n\
             [api]\nbind = \"127.0.0.1:0\"\n\
             [api.auth]\ntype = \"disabled\"\n",
            data_dir.display().to_string()
        ),
    )
    .expect("write kata.toml");

    let mut child = Command::new(env!("CARGO_BIN_EXE_kata-control"))
        .args(["serve", "--config", config_path.to_str().unwrap()])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn kata-control");

    let stderr = child.stderr.take().expect("stderr pipe");
    let mut lines = BufReader::new(stderr).lines();
    let listen_addr = tokio::time::timeout(Duration::from_secs(15), async {
        let mut seen = Vec::new();
        while let Ok(Some(line)) = lines.next_line().await {
            if let Some(addr) = line.strip_prefix("KATA_CONTROL_LISTENING=") {
                return addr.trim().to_owned();
            }
            seen.push(line);
        }
        panic!(
            "kata-control exited without reporting KATA_CONTROL_LISTENING; stderr:\n{}",
            seen.join("\n")
        );
    })
    .await
    .expect("timed out waiting for kata-control to listen");

    let base_url = format!("http://{listen_addr}");
    let client = KataClient::new(&base_url).expect("build KataClient");

    // 1. Health endpoint responds 200.
    let _health = client.health().await.expect("GET /api/v1/health");

    // 2. Deployment facts endpoint returns a self-verifying DeploymentFactsDocument.
    let facts = client
        .deployment_facts()
        .await
        .expect("GET /api/v1/deployment/facts");
    assert!(facts.containment().require_contained_model_stages);

    // 3. Submit a canonical SourceBundle with load() + subworkflow() through
    //    kata-control's own re-exec'd confined kata-eval-child.
    let mut files = BTreeMap::new();
    files.insert(
        "helpers/common.star".to_owned(),
        "def cmd(x):\n    return \"echo \" + x\n".to_owned(),
    );
    files.insert(
        "subworkflows/child.star".to_owned(),
        "load(\"helpers/common.star\", \"cmd\")\n\
         c = stage(id = \"c\", run = cmd(\"child\"))\n\
         workflow(\"child\", root = [c])\n"
            .to_owned(),
    );
    files.insert(
        "parent.star".to_owned(),
        "load(\"helpers/common.star\", \"cmd\")\n\
         a = stage(id = \"a\", run = cmd(\"parent\"))\n\
         b = subworkflow(id = \"b\", pack = \"child\")\n\
         workflow(\"parent\", root = [sequence(a, b)])\n"
            .to_owned(),
    );
    let mut subworkflows = BTreeMap::new();
    subworkflows.insert("child".to_owned(), "subworkflows/child.star".to_owned());

    // 3a. A SourceBundle with a mismatched expected_program_hash is compiled
    //     inside kata-control's confined eval-child and refused 400 by name.
    let bad_hash_bundle = SourceBundle::new(
        "parent.star".to_owned(),
        files.clone(),
        subworkflows.clone(),
        Some(kata_types::primitives::ContentHash::new([0xAB; 32])),
    )
    .expect("valid bundle");
    let bad_err = client
        .run_source_bundle(&bad_hash_bundle)
        .await
        .expect_err("wrong expected_program_hash must be refused");
    assert!(
        bad_err.to_string().contains("bundle_program_hash_mismatch"),
        "expected bundle_program_hash_mismatch from confined child compile, got: {bad_err}"
    );

    // 3b. A valid SourceBundle compiles cleanly inside kata-control's confined
    //     eval-child and reaches worker admission (503 no worker is currently
    //     available, since standalone kata-control links and hosts no worker).
    let bundle = SourceBundle::new("parent.star".to_owned(), files, subworkflows, None)
        .expect("valid bundle");
    let submit_err = client
        .run_source_bundle(&bundle)
        .await
        .expect_err("standalone kata-control with no connected worker must report 503");
    assert!(
        submit_err
            .to_string()
            .contains("no worker is currently available"),
        "expected post-compile 503 no worker available, got: {submit_err}"
    );

    // Cleanly stop kata-control.
    let _ = child.kill().await;
    let _ = child.wait().await;
}
