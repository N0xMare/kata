//! End-to-end integration tests for native structured shell-stage output capture.
//!
//! Runs real `sh -c` commands through `execute_capsule_frame` into a real
//! `CasStore` and verifies outcomes out of a second read-only CAS handle, plus
//! asserts directly on `oci_bundle::spec_for_as`'s rendered `config.json`.

use std::path::PathBuf;
use std::process::Command;

use kata_agent::resource_bounds::TeardownOutcome;
use kata_core::store::cas::CasStore;
use kata_transport::types::{CapsuleAssignment, CapsuleRef, TraceContext, WorkerMessage};
use kata_types::execution_contract::{
    ArtifactId, ArtifactPrivacy, ArtifactRef, Capsule, CapsuleBudgets, CapsuleNetwork,
    CapsuleProcess, EnvironmentId, GuestAccess, GuestMapping, GuestPath, KATA_OUTPUT_JSON_ENV,
    OccurrenceId, PlatformRef, PreparedActionId, SHELL_OUTPUT_JSON_GUEST_PATH,
    SHELL_OUTPUT_JSON_REL_PATH, ShellCaptureSpec,
};
use kata_types::nix_environment::{
    ClosureEntry, IntegrityPolicy, NarVerification, NixEnvironmentManifest, Provenance,
    RetentionClass, RetentionIntent, StorePath,
};
use kata_types::primitives::FixedBytes;
use kata_types::sandbox::NetPolicy;
use kata_types::tree_artifact::TreeManifest;
use kata_worker::capsule_execution::{CapsuleExecution, execute_capsule_frame};
use kata_worker::materialize::{BlobSource, LocalCasBlobSource, StorePathProbe, TreeResolver};
use kata_worker::oci_bundle::{BundleMounts, spec_for_as};
use kata_worker::oci_cgroup::AttemptContainment;
use kata_worker::oci_driver::{CapsuleDriver, OciDriveRefusal, OciStageOutput, OciStageRequest};
use kata_worker::plane_index::{EnvironmentClaim, EnvironmentIndex, ObjectClaim};
use kata_worker::result_publication::CasBlobSink;

kata_code_mode_host::interpreter_entry!();

const PRESENT_STORE: &str = "/nix/store/0000000000000000000000000000000a-bash-5.2";

struct FixedProbe;
impl StorePathProbe for FixedProbe {
    fn inspect(
        &self,
        _path: &StorePath,
    ) -> kata_types::KataResult<Option<kata_worker::materialize::StorePathKind>> {
        Ok(Some(kata_worker::materialize::StorePathKind::Directory))
    }
}

struct FixedIndex(EnvironmentClaim);
impl EnvironmentIndex for FixedIndex {
    fn environment_claim(
        &self,
        _environment: EnvironmentId,
    ) -> kata_types::KataResult<Option<EnvironmentClaim>> {
        Ok(Some(self.0))
    }
}

struct EmptyTreeResolver(ArtifactRef);
impl TreeResolver for EmptyTreeResolver {
    fn tree_manifest(&self, _artifact: ArtifactId) -> kata_types::KataResult<TreeManifest> {
        TreeManifest::new(Vec::new())
    }

    fn tree_reference(&self, _artifact: ArtifactId) -> kata_types::KataResult<ArtifactRef> {
        Ok(self.0.clone())
    }
}

/// Real local shell driver: executes the capsule's `Command` argv with
/// `KATA_OUTPUT_JSON=<attempt_root>/out/.kata-output.json` whenever
/// `capsule.shell_capture().is_some()`, spools stdout/stderr, and returns
/// `OciStageOutput` so `execute_capsule_frame` runs the full production
/// structured capture & CAS publication path.
struct LocalShellDriver {
    attempt_root: PathBuf,
}

#[async_trait::async_trait]
impl CapsuleDriver for LocalShellDriver {
    async fn drive_capsule(
        &self,
        _attempt_tag: &str,
        request: &OciStageRequest<'_>,
        _assign_by: std::time::Instant,
        _cancel: tokio::sync::oneshot::Receiver<String>,
    ) -> Result<OciStageOutput, OciDriveRefusal> {
        let out_dir = self.attempt_root.join("out");
        let work_dir = self.attempt_root.join("work");
        let spool_dir = self.attempt_root.join("capture");
        std::fs::create_dir_all(&out_dir).expect("create out");
        std::fs::create_dir_all(&work_dir).expect("create work");
        std::fs::create_dir_all(&spool_dir).expect("create capture");

        let CapsuleProcess::Command { argv } = request.capsule.process() else {
            panic!("LocalShellDriver only executes Command capsules");
        };
        let mut cmd = Command::new(argv[0].as_str());
        for arg in &argv[1..] {
            cmd.arg(arg.as_str());
        }
        cmd.current_dir(&work_dir);
        cmd.env_remove(KATA_OUTPUT_JSON_ENV);
        if request.capsule.shell_capture().is_some() {
            cmd.env(
                KATA_OUTPUT_JSON_ENV,
                out_dir.join(SHELL_OUTPUT_JSON_REL_PATH),
            );
        }
        let output = cmd.output().expect("spawn sh");
        std::fs::write(spool_dir.join("stdout"), &output.stdout).expect("spool stdout");
        std::fs::write(spool_dir.join("stderr"), &output.stderr).expect("spool stderr");

        Ok(OciStageOutput {
            exit_code: output.status.code(),
            stdout_bytes: output.stdout.len() as u64,
            stderr_bytes: output.stderr.len() as u64,
            capture_exceeded: false,
            teardown: TeardownOutcome::Confirmed {
                probe: kata_agent::resource_bounds::TeardownProbe::CgroupPopulation,
                elapsed_ms: 0,
            },
            attempt_root: kata_worker::attempt_root::OwnedAttemptRoot::acquire(&self.attempt_root)
                .expect("acquire attempt root"),
            container_id: "shell-capture-test".to_owned(),
            work_snapshot: None,
            work_overlay: None,
            egress: None,
        })
    }

    fn attempt_root(&self, _attempt_tag: &str) -> PathBuf {
        self.attempt_root.clone()
    }

    fn describe_driver(&self) -> String {
        "local shell test driver".to_owned()
    }
}

fn fixture_manifest() -> NixEnvironmentManifest {
    let store_path = StorePath::new(PRESENT_STORE).expect("valid store path");
    NixEnvironmentManifest::new(
        "shell-capture-fixture",
        PlatformRef::new(
            "x86_64-linux",
            kata_types::primitives::ContentHash::new([0x33; 32]),
        ),
        Provenance::StorePaths {
            nixpkgs_attribute: smol_str::SmolStr::new("fixture"),
        },
        vec![store_path.clone()],
        vec![ClosureEntry {
            store_path,
            nar_hash: smol_str::SmolStr::new("sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="),
            nar_size: 2048,
            references: Vec::new(),
            ca: None,
        }],
        vec![GuestPath::new(format!("{PRESENT_STORE}/bin")).expect("bin guest path")],
        IntegrityPolicy {
            verify: NarVerification::NarHashOnly,
            sigs_needed: 0,
            required_signers: Vec::new(),
            allow_unsigned_content_addressed: true,
            verify_contents_at_declare: false,
        },
        ArtifactPrivacy::Public,
        RetentionIntent {
            class: RetentionClass::Authoritative,
        },
        "fixture",
    )
    .expect("manifest constructs")
}

fn run_shell_capsule(
    script: &str,
    capture: Option<ShellCaptureSpec>,
) -> (
    tempfile::TempDir,
    Result<WorkerMessage, kata_worker::capsule_execution::CapsuleAttemptRefusal>,
) {
    let dir = tempfile::tempdir().expect("tempdir");
    let cas = CasStore::open(dir.path().join("cas.db"), dir.path().join("cas")).expect("open cas");

    let manifest = fixture_manifest();
    let manifest_bytes = manifest.manifest_bytes().expect("manifest bytes");
    let manifest_durable = cas.put_durable(&manifest_bytes).expect("publish manifest");
    let manifest_art =
        ArtifactId(kata_types::cache::cas_address_for_canonical_bytes(&manifest_bytes).hash());
    let env_id = manifest.environment_ref(manifest_art).id();
    let claim = EnvironmentClaim {
        manifest: ObjectClaim {
            object: manifest_durable.object_id(),
            size_bytes: manifest_durable.size(),
        },
        released: false,
        root_promoted: true,
    };

    let empty_manifest_bytes = TreeManifest::new(Vec::new())
        .expect("empty tree")
        .manifest_bytes()
        .expect("empty tree bytes");
    let empty_durable = cas
        .put_durable(&empty_manifest_bytes)
        .expect("publish empty tree");
    let empty_tree_ref = ArtifactRef::new(
        empty_durable.object_id(),
        empty_durable.size(),
        ArtifactPrivacy::Public,
    );
    let tree_id = empty_tree_ref.id();

    let occurrence = OccurrenceId(FixedBytes([0x44; 32]));
    let mapping = |guest: &str| GuestMapping {
        artifact: tree_id,
        guest_path: GuestPath::new(guest).expect("guest path"),
        access: GuestAccess::ReadWrite,
    };
    let mut capsule = Capsule::new(
        occurrence,
        PreparedActionId(FixedBytes([0x55; 32])),
        env_id,
        PlatformRef::new("x86_64-linux", FixedBytes([0x66; 32])).id(),
        vec![mapping("/work"), mapping("/out"), mapping("/tmp")],
        CapsuleProcess::Command {
            argv: vec!["sh".into(), "-c".into(), script.into()],
        },
        CapsuleNetwork::Offline,
        None,
        CapsuleBudgets {
            wall_time_ms: 30_000,
            output_bytes: 64 * 1024,
            memory_bytes: 512 * 1024 * 1024,
            process_count: 64,
            result_bytes: 64 * 1024 * 1024,
            result_entries: 10_000,
            work_delta_bytes: kata_types::execution_contract::CAPSULE_WORK_DELTA_BYTES,
            work_delta_entries: kata_types::execution_contract::CAPSULE_WORK_DELTA_ENTRIES,
        },
        None,
    )
    .expect("capsule constructs");
    if let Some(spec) = capture {
        capsule = capsule.with_shell_capture(spec).expect("attach capture");
    }

    let capsule_bytes = serde_json::to_vec(&capsule).expect("serialize capsule");
    let capsule_durable = cas.put_durable(&capsule_bytes).expect("publish capsule");
    let frame = CapsuleAssignment {
        attempt_id: ulid::Ulid::new(),
        execution_id: ulid::Ulid::new(),
        occurrence_id: occurrence,
        capsule: CapsuleRef {
            id: capsule.id(),
            object: capsule_durable.object_id(),
            size_bytes: capsule_durable.size(),
        },
        lease_epoch: 1,
        placed_on: smol_str::SmolStr::new("worker-shell-capture-test"),
        command_id: None,
        effect_domain: None,
        start_deadline_ms: None,
        progress_visibility: kata_types::workflow::ProgressVisibility::Off,
        trace: TraceContext::default(),
        isolation: None,
        worker_incarnation: 0,
        control_generation: 0,
        control_incarnation: 0,
    };

    let reader = kata_worker::materialize::LocalCasBlobSource::open(
        &dir.path().join("cas.db"),
        &dir.path().join("cas"),
    )
    .expect("open reader");
    let driver = LocalShellDriver {
        attempt_root: dir.path().join("attempt"),
    };
    let index = FixedIndex(claim);
    let trees = EmptyTreeResolver(empty_tree_ref);
    let probe = FixedProbe;
    let sink = CasBlobSink(&cas);
    let creds = kata_worker::agent_credential::AgentCredentialSource::for_test(
        std::collections::BTreeMap::new(),
    );
    let adapters = kata_worker::adapter_registry::production();
    let execution = CapsuleExecution {
        driver: &driver,
        environments: &index,
        trees: &trees,
        source: &reader,
        probe: &probe,
        sink: &sink,
        credentials: &creds,
        adapters: &adapters,
        intake: None,
    };

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    let (_cancel_tx, cancel_rx) = tokio::sync::oneshot::channel();
    let outcome = rt.block_on(execute_capsule_frame(
        &execution,
        &frame,
        std::time::Instant::now(),
        cancel_rx,
        None,
    ));
    (dir, outcome)
}

#[test]
fn structured_verdict_captures_quotes_backslashes_newlines_ansi_and_nonzero_exit_losslessly() {
    let script = r#"
printf '%s\n' 'line1: "quoted" and \backslash\ and '\''single'\'''
printf 'line2: \033[31mRED\033[0m\tunicode: ✓\n'
printf '%s\n' 'err: "failed\path"' >&2
exit 7
"#;
    let (dir, outcome) = run_shell_capsule(
        script,
        Some(ShellCaptureSpec::structured_verdict(4096).expect("valid spec")),
    );
    let WorkerMessage::CompletedCapsule {
        exit_code,
        stdout,
        stderr,
        ..
    } = outcome.expect("structured verdict stage completes")
    else {
        panic!("expected CompletedCapsule");
    };
    assert_eq!(exit_code, Some(7));

    // Verify from a SECOND read-only CAS handle (never trusting an in-memory copy).
    let ro_cas = LocalCasBlobSource::open(&dir.path().join("cas.db"), &dir.path().join("cas"))
        .expect("open read-only cas");
    let stdout_bytes = ro_cas
        .read_verified(stdout.object_id(), stdout.size_bytes(), 1 << 20)
        .expect("read published stdout blob");
    let parsed: serde_json::Value =
        serde_json::from_slice(&stdout_bytes).expect("published stdout is valid JSON");

    assert_eq!(parsed["verdict"], "failed");
    assert_eq!(parsed["passed"], false);
    assert_eq!(parsed["exit_code"], 7);
    let stdout_tail = parsed["stdout_tail"].as_str().expect("stdout_tail");
    assert!(stdout_tail.contains("\"quoted\""), "got {stdout_tail:?}");
    assert!(stdout_tail.contains("\\backslash\\"), "got {stdout_tail:?}");
    assert!(stdout_tail.contains('\n'), "got {stdout_tail:?}");
    assert!(
        stdout_tail.contains("\x1b[31mRED\x1b[0m"),
        "got {stdout_tail:?}"
    );
    assert!(stdout_tail.contains('✓'), "got {stdout_tail:?}");

    let stderr_tail = parsed["stderr_tail"].as_str().expect("stderr_tail");
    assert_eq!(stderr_tail, "err: \"failed\\path\"\n");
    assert!(
        parsed["feedback"]
            .as_str()
            .unwrap()
            .contains("err: \"failed\\path\"")
    );

    // Raw stderr blob is preserved verbatim alongside structured stdout.
    let raw_stderr = ro_cas
        .read_verified(stderr.object_id(), stderr.size_bytes(), 1 << 20)
        .expect("read stderr");
    assert_eq!(raw_stderr, b"err: \"failed\\path\"\n");
}

#[test]
fn explicit_kata_output_json_bypasses_noisy_stdout_end_to_end() {
    let script = r#"
echo "NOISY LOG: compiling 100 files..."
echo "NOT JSON { broken"
cat <<'EOF' > "$KATA_OUTPUT_JSON"
{"verdict":"blocked","exit_code":0,"feedback":"manual \"quoted\" \\detail\\","passed":true,"stdout_tail":"","stderr_tail":"","output_tail":""}
EOF
"#;
    let (dir, outcome) = run_shell_capsule(
        script,
        Some(ShellCaptureSpec::structured_verdict(4096).expect("valid spec")),
    );
    let WorkerMessage::CompletedCapsule {
        exit_code,
        stdout,
        result,
        ..
    } = outcome.expect("explicit $KATA_OUTPUT_JSON completes")
    else {
        panic!("expected CompletedCapsule");
    };
    assert_eq!(exit_code, Some(0));

    let ro_cas = LocalCasBlobSource::open(&dir.path().join("cas.db"), &dir.path().join("cas"))
        .expect("open read-only cas");
    let stdout_bytes = ro_cas
        .read_verified(stdout.object_id(), stdout.size_bytes(), 1 << 20)
        .expect("read published stdout");
    let parsed: serde_json::Value =
        serde_json::from_slice(&stdout_bytes).expect("published stdout is valid JSON");

    assert_eq!(parsed["verdict"], "blocked");
    assert_eq!(parsed["feedback"], "manual \"quoted\" \\detail\\");
    assert_eq!(parsed["exit_code"], 0);

    // `/out/.kata-output.json` is also preserved in the published result tree manifest.
    let manifest_bytes = ro_cas
        .read_verified(result.object_id(), result.size_bytes(), 1 << 20)
        .expect("read result manifest");
    let manifest: TreeManifest = serde_json::from_slice(&manifest_bytes).expect("parse manifest");
    assert!(
        manifest
            .entries()
            .iter()
            .any(|e| e.path.as_str() == SHELL_OUTPUT_JSON_REL_PATH),
        "result tree should carry {SHELL_OUTPUT_JSON_REL_PATH}"
    );
}

#[test]
fn malformed_kata_output_json_fails_closed_at_publication() {
    let script = r#"
echo "normal stdout"
printf '{broken json\n' > "$KATA_OUTPUT_JSON"
"#;
    let (_dir, outcome) = run_shell_capsule(
        script,
        Some(ShellCaptureSpec::structured(4096).expect("valid spec")),
    );
    let refusal = outcome.expect_err("malformed $KATA_OUTPUT_JSON must be refused");
    assert!(
        refusal.reason.contains("$KATA_OUTPUT_JSON") && refusal.reason.contains("not valid JSON"),
        "unexpected refusal: {}",
        refusal.reason
    );
}

#[test]
fn oci_bundle_renders_kata_output_json_env_only_when_shell_capture_is_declared() {
    let manifest = fixture_manifest();
    let manifest_bytes = manifest.manifest_bytes().expect("manifest bytes");
    let env_id = manifest
        .environment_ref(ArtifactId(
            kata_types::cache::cas_address_for_canonical_bytes(&manifest_bytes).hash(),
        ))
        .id();
    let mapping = |guest: &str| GuestMapping {
        artifact: ArtifactId(FixedBytes([1u8; 32])),
        guest_path: GuestPath::new(guest).expect("guest path"),
        access: GuestAccess::ReadWrite,
    };
    let base = Capsule::new(
        OccurrenceId(FixedBytes([2u8; 32])),
        PreparedActionId(FixedBytes([3u8; 32])),
        env_id,
        PlatformRef::new("x86_64-linux", FixedBytes([4u8; 32])).id(),
        vec![mapping("/work"), mapping("/out"), mapping("/tmp")],
        CapsuleProcess::Command {
            argv: vec!["sh".into(), "-c".into(), "true".into()],
        },
        CapsuleNetwork::Offline,
        None,
        CapsuleBudgets {
            wall_time_ms: 10_000,
            output_bytes: 64 * 1024,
            memory_bytes: 128 * 1024 * 1024,
            process_count: 32,
            result_bytes: 1024 * 1024,
            result_entries: 100,
            work_delta_bytes: 1024 * 1024,
            work_delta_entries: 100,
        },
        None,
    )
    .expect("base capsule");
    let structured = base
        .clone()
        .with_shell_capture(ShellCaptureSpec::structured(4096).expect("spec"))
        .expect("structured capsule");

    let mounts = BundleMounts::under(std::path::Path::new("/tmp/kata-bundle-test"), 64 << 20)
        .expect("mounts");
    let containment = AttemptContainment::new(
        PathBuf::from("/sys/fs/cgroup/kata.slice"),
        PathBuf::from("/tmp/kata-bundle-test/state"),
    )
    .expect("containment");
    let hook = kata_provider_protocol::PinnedRuntime {
        store_path: format!("{PRESENT_STORE}/bin/kata-oci-hook"),
        sha256: "0".repeat(64),
    };
    let expected_entry = format!("{KATA_OUTPUT_JSON_ENV}={SHELL_OUTPUT_JSON_GUEST_PATH}");

    let raw_plan = spec_for_as(
        &base,
        &manifest,
        &mounts,
        &containment,
        NetPolicy::Offline,
        &hook,
        1000,
        1000,
    )
    .expect("raw plan");
    let raw_spec: serde_json::Value = serde_json::from_str(&raw_plan.config_json).expect("json");
    let raw_env: Vec<&str> = raw_spec["process"]["env"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(
        !raw_env.iter().any(|e| e.starts_with("KATA_OUTPUT_JSON=")),
        "raw capsule must not inject KATA_OUTPUT_JSON: {raw_env:?}"
    );

    let structured_plan = spec_for_as(
        &structured,
        &manifest,
        &mounts,
        &containment,
        NetPolicy::Offline,
        &hook,
        1000,
        1000,
    )
    .expect("structured plan");
    let structured_spec: serde_json::Value =
        serde_json::from_str(&structured_plan.config_json).expect("json");
    let structured_env: Vec<&str> = structured_spec["process"]["env"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(
        structured_env.contains(&expected_entry.as_str()),
        "structured capsule must inject {expected_entry}: {structured_env:?}"
    );
}
