//! Placement of `build_cache` capsules when the stage omits `isolation = ...`
//! (`isolation == None`, the default).
//!
//! # Invariant
//!
//! A stage declaring `build_cache(...)` requires rootless OCI containment where
//! the worker's scoped build-cache proxy bridge (`KATA_BUILD_CACHE_URL`) runs.
//! Even when the stage leaves `isolation` unpinned (`None`), placement across
//! direct submit and approval-gate dispatch must:
//!
//! 1. Never dispatch the capsule onto a worker advertising `isolation:microvm`.
//! 2. Skip `isolation:microvm` workers (even higher-slot / lexicographically
//!    earlier ones) and land strictly on an eligible OCI worker when one exists.
//! 3. Fail closed (`build_cache_microvm_unsupported`) when only `isolation:microvm`
//!    workers are registered, leaving zero frames on any microVM worker's
//!    transport and zero dispatched transitions in raw `operational.db`.
//! 4. Leave unpinned stages WITHOUT `build_cache` free to place on `isolation:microvm`
//!    workers as before.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use kata_core::operational::CapsuleApprovalOutcome;
use kata_program::execution_program::{ExecutionProgram, compile_starlark_execution_program};
use kata_transport::InProcessTransport;
use kata_transport::types::DispatchFrame;
use kata_types::approval::ApprovalPrincipal;
use kata_types::identity::WorkerMembraneId;
use kata_workflow::capsule_assembly::RenderedCommand;
use kata_workflow::dispatcher::{ISOLATION_MICROVM_CAPABILITY, ISOLATION_OCI_CAPABILITY};
use kata_workflow::test_harness::{
    OCI_RIG_WORKER, OciNodeRig, oci_rig_executor_term, rig_worker_containment,
};
use smol_str::SmolStr;
use ulid::Ulid;

const BUILD_CACHE_STAGE: &str = "compile";

const UNPINNED_BUILD_CACHE_PACK: &str = r#"
compile = stage(
    id = "compile",
    agent = "shell",
    run = "echo ok",
    build_cache = build_cache("proj-cache", mode = "read_write"),
)
workflow("build-cache-unpinned", root = [compile])
"#;

const GATED_UNPINNED_BUILD_CACHE_PACK: &str = r#"
compile = stage(
    id = "compile",
    agent = "shell",
    approval = True,
    approval_reason = "confirm build cache run",
    run = "echo ok",
    build_cache = build_cache("proj-cache", mode = "read_only"),
)
workflow("build-cache-gated-unpinned", root = [compile])
"#;

const UNPINNED_PLAIN_SHELL_PACK: &str = r#"
compile = stage(
    id = "compile",
    agent = "shell",
    run = "echo ok",
)
workflow("plain-shell-unpinned", root = [compile])
"#;

fn compile_pack(source: &str, name: &str) -> ExecutionProgram {
    kata_types::node_profile::mark_node_installed();
    compile_starlark_execution_program(source, name, &[])
        .expect("pack compiles cleanly under installed oci profile")
}

fn raw(path: &Path) -> rusqlite::Connection {
    rusqlite::Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .expect("read-only sqlite handle opens")
}

fn dispatched_transition_count(rig: &OciNodeRig) -> i64 {
    raw(&rig.op_path)
        .query_row(
            "SELECT count(*) FROM transitions WHERE kind = 'dispatched'",
            [],
            |row| row.get(0),
        )
        .expect("count dispatched transitions")
}

fn attempt_worker_id(rig: &OciNodeRig, attempt: Ulid) -> Option<String> {
    raw(&rig.op_path)
        .query_row(
            "SELECT worker_id FROM attempts WHERE attempt_id = ?1",
            [attempt.to_bytes().as_slice()],
            |row| row.get(0),
        )
        .expect("read worker_id for attempt")
}

fn only_attempt(rig: &OciNodeRig) -> Ulid {
    let bytes: Vec<u8> = raw(&rig.op_path)
        .query_row("SELECT attempt_id FROM attempts", [], |row| row.get(0))
        .expect("exactly one attempt");
    Ulid::from_bytes(bytes.try_into().expect("16 bytes"))
}

async fn assert_no_frame(worker_side: &InProcessTransport, label: &str) {
    let received = tokio::time::timeout(Duration::from_millis(250), worker_side.recv_frame()).await;
    assert!(
        received.is_err(),
        "no frame may reach `{label}`, and one did: {received:?}"
    );
}

async fn recv_capsule_frame(
    worker_side: &InProcessTransport,
    label: &str,
) -> kata_transport::types::CapsuleAssignment {
    match tokio::time::timeout(Duration::from_secs(5), worker_side.recv_frame())
        .await
        .unwrap_or_else(|_| panic!("expected a capsule frame on `{label}`"))
        .expect("transport delivers frame")
    {
        DispatchFrame::Capsule(capsule) => *capsule,
    }
}

fn register_worker(
    rig: &OciNodeRig,
    id: &str,
    capabilities: Vec<String>,
    slots: u32,
) -> Arc<InProcessTransport> {
    let (main_side, worker_side) = InProcessTransport::pair(8);
    let domain = rig
        .dispatcher
        .enroll_worker_membrane(id, WorkerMembraneId(Ulid::new()))
        .expect("enroll worker membrane");
    let _peer = rig.supervisor.register_worker_with_effect_domain(
        SmolStr::new(id),
        Arc::new(main_side) as Arc<dyn kata_transport::WorkerTransport>,
        capabilities,
        rig_worker_containment(),
        slots,
        *oci_rig_executor_term().digest(),
        domain,
    );
    Arc::new(worker_side)
}

async fn submit_stage(
    rig: &OciNodeRig,
    program: &ExecutionProgram,
    execution: Ulid,
) -> kata_types::error::KataResult<()> {
    let runner = rig.runner(program, execution);
    let directive = rig.directive(program, BUILD_CACHE_STAGE, execution).await;
    let prompt = program.stages[&kata_types::workflow::StageId(SmolStr::new(BUILD_CACHE_STAGE))]
        .op
        .prompt_template
        .clone();
    runner
        .submit_stage_as_capsule_for_test(
            &SmolStr::new(BUILD_CACHE_STAGE),
            directive,
            &RenderedCommand::rendered(prompt),
        )
        .await
}

fn operator() -> ApprovalPrincipal {
    ApprovalPrincipal::Token {
        issued_for: "operator-cli".to_owned(),
    }
}

/// A stage declaring `build_cache(...)` without explicit `isolation` MUST fail
/// closed on a microVM-only worker pool, never dispatching a frame to the
/// microVM node.
#[tokio::test]
async fn build_cache_unpinned_stage_refuses_microvm_only_pool_at_submit() {
    let dir = tempfile::tempdir().unwrap();
    let rig = OciNodeRig::open_with_caps(
        dir.path(),
        &["sh"],
        vec![
            "agent:shell".to_owned(),
            ISOLATION_MICROVM_CAPABILITY.to_owned(),
        ],
    );
    rig.declare_bound_environment();

    let program = compile_pack(UNPINNED_BUILD_CACHE_PACK, "build-cache-unpinned.star");
    let execution = Ulid::new();

    let err = submit_stage(&rig, &program, execution)
        .await
        .expect_err("microVM-only pool must refuse unpinned build_cache capsule")
        .to_string();
    assert!(
        err.contains("build_cache_microvm_unsupported") && err.contains("no_oci_worker_available"),
        "expected build_cache_microvm_unsupported + no_oci_worker_available, got: {err}"
    );
    assert_no_frame(&rig.worker_side, OCI_RIG_WORKER).await;
    assert_eq!(
        dispatched_transition_count(&rig),
        0,
        "zero dispatched transitions may commit when placement refuses a microVM-only pool"
    );
}

/// On a mixed pool where a Firecracker microVM worker sorts first and advertises
/// far more slots than the OCI worker, an unpinned `build_cache` capsule MUST
/// skip the microVM worker and land strictly on the OCI worker.
#[tokio::test]
async fn build_cache_unpinned_stage_skips_higher_slot_microvm_worker_for_oci_worker() {
    let dir = tempfile::tempdir().unwrap();
    let rig = OciNodeRig::open(dir.path());
    rig.declare_bound_environment();
    rig.supervisor.unregister_worker(OCI_RIG_WORKER);

    let fc_worker = register_worker(
        &rig,
        "a-fc-node",
        vec![
            "agent:shell".to_owned(),
            ISOLATION_MICROVM_CAPABILITY.to_owned(),
        ],
        8,
    );
    let oci_worker = register_worker(
        &rig,
        "z-oci-node",
        vec![
            "agent:shell".to_owned(),
            ISOLATION_OCI_CAPABILITY.to_owned(),
        ],
        1,
    );

    let program = compile_pack(UNPINNED_BUILD_CACHE_PACK, "build-cache-unpinned.star");
    let execution = Ulid::new();

    submit_stage(&rig, &program, execution)
        .await
        .expect("mixed pool places build_cache capsule on OCI worker");

    let frame = recv_capsule_frame(&oci_worker, "z-oci-node").await;
    assert_eq!(frame.execution_id, execution);
    assert_eq!(frame.isolation, None);
    assert_no_frame(&fc_worker, "a-fc-node").await;

    let attempt = only_attempt(&rig);
    assert_eq!(
        attempt_worker_id(&rig, attempt).as_deref(),
        Some("z-oci-node"),
        "raw operational.db must record placement strictly on z-oci-node"
    );
}

/// Approval-gate placement (`approve_capsule_gate`) must enforce the same
/// rule for an unpinned `build_cache` capsule: refuse while only `isolation:microvm`
/// workers exist (leaving the gate parked and sending zero frames), then place
/// strictly on the OCI worker once one enrolls.
#[tokio::test]
async fn build_cache_unpinned_approval_gate_refuses_microvm_only_pool_then_places_on_oci_worker() {
    let dir = tempfile::tempdir().unwrap();
    let rig = OciNodeRig::open(dir.path());
    rig.declare_bound_environment();
    rig.supervisor.unregister_worker(OCI_RIG_WORKER);

    let fc_worker = register_worker(
        &rig,
        "a-fc-node",
        vec![
            "agent:shell".to_owned(),
            ISOLATION_MICROVM_CAPABILITY.to_owned(),
        ],
        8,
    );

    let program = compile_pack(
        GATED_UNPINNED_BUILD_CACHE_PACK,
        "build-cache-gated-unpinned.star",
    );
    let execution = Ulid::new();

    submit_stage(&rig, &program, execution)
        .await
        .expect("gated build_cache stage parks awaiting approval");
    rig.dispatcher
        .execution_lifecycle()
        .mark_running_after_admission(execution)
        .expect("execution runs");
    let attempt = only_attempt(&rig);

    let err = rig
        .dispatcher
        .approve_capsule_gate(attempt, &operator())
        .await
        .expect_err("approve_capsule_gate must refuse microVM-only pool for build_cache capsule")
        .to_string();
    assert!(
        err.contains("build_cache_microvm_unsupported") && err.contains("no_oci_worker_available"),
        "expected build_cache_microvm_unsupported + no_oci_worker_available, got: {err}"
    );
    assert_no_frame(&fc_worker, "a-fc-node").await;
    assert_eq!(
        dispatched_transition_count(&rig),
        0,
        "failed approval placement must leave zero dispatched transitions"
    );

    let oci_worker = register_worker(
        &rig,
        "z-oci-node",
        vec![
            "agent:shell".to_owned(),
            ISOLATION_OCI_CAPABILITY.to_owned(),
        ],
        1,
    );

    let outcome = rig
        .dispatcher
        .approve_capsule_gate(attempt, &operator())
        .await
        .expect("approval succeeds once an OCI worker enrolls");
    assert!(
        matches!(outcome, CapsuleApprovalOutcome::Approved { .. }),
        "expected Approved outcome, got: {outcome:?}"
    );

    let frame = recv_capsule_frame(&oci_worker, "z-oci-node").await;
    assert_eq!(frame.execution_id, execution);
    assert_eq!(frame.isolation, None);
    assert_no_frame(&fc_worker, "a-fc-node").await;
    assert_eq!(
        attempt_worker_id(&rig, attempt).as_deref(),
        Some("z-oci-node"),
        "raw operational.db must record approval placement strictly on z-oci-node"
    );
}

/// Control check: an unpinned shell stage WITHOUT `build_cache` still places
/// cleanly onto a certified `isolation:microvm` worker.
#[tokio::test]
async fn non_build_cache_unpinned_stage_still_places_on_microvm_worker() {
    let dir = tempfile::tempdir().unwrap();
    let rig = OciNodeRig::open_with_caps(
        dir.path(),
        &["sh"],
        vec![
            "agent:shell".to_owned(),
            ISOLATION_MICROVM_CAPABILITY.to_owned(),
        ],
    );
    rig.declare_bound_environment();

    let program = compile_pack(UNPINNED_PLAIN_SHELL_PACK, "plain-shell-unpinned.star");
    let execution = Ulid::new();

    submit_stage(&rig, &program, execution)
        .await
        .expect("plain shell stage without build_cache places on microVM worker");

    let frame = recv_capsule_frame(&rig.worker_side, OCI_RIG_WORKER).await;
    assert_eq!(frame.execution_id, execution);
    assert_eq!(frame.isolation, None);
    let attempt = only_attempt(&rig);
    assert_eq!(
        attempt_worker_id(&rig, attempt).as_deref(),
        Some(OCI_RIG_WORKER)
    );
}
