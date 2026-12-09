//! Placement of `build_cache` capsules across rootless OCI (`isolation:oci`)
//! and Firecracker microVM (`isolation:microvm`) workers (ADR 0006 + ADR 0007).
//!
//! # Invariant
//!
//! Both rootless OCI (`isolation:oci`) and Firecracker microVM
//! (`isolation:microvm`, over `virtio-vsock`) workers support scoped
//! `build_cache(...)` stages:
//!
//! 1. An explicit `isolation = "microvm"` stage carrying `build_cache(...)`
//!    places strictly on a certified `isolation:microvm` worker (never falling
//!    back to OCI), and enforces `build_cache` capability gating when any
//!    worker advertises `build_cache`.
//! 2. On a mixed pool where some workers advertise `build_cache`, an unpinned
//!    `build_cache(...)` stage skips higher-slot workers without `build_cache`
//!    and lands strictly on a `build_cache`-capable worker (including microVM).
//! 3. Approval-gate dispatch (`approve_capsule_gate`) enforces the exact same
//!    isolation + `build_cache` capability rule: refuses fail-closed when no
//!    eligible worker matches, leaving zero frames and zero dispatched
//!    transitions, then places cleanly once an eligible worker enrolls.
//! 4. Unpinned stages WITHOUT `build_cache` remain free to place on any
//!    certified worker regardless of `build_cache` capability.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use kata_core::operational::CapsuleApprovalOutcome;
use kata_program::execution_program::{ExecutionProgram, compile_starlark_execution_program};
use kata_transport::InProcessTransport;
use kata_transport::types::DispatchFrame;
use kata_types::approval::ApprovalPrincipal;
use kata_types::identity::WorkerMembraneId;
use kata_types::sandbox::IsolationClass;
use kata_workflow::capsule_assembly::RenderedCommand;
use kata_workflow::dispatcher::{
    BUILD_CACHE_CAPABILITY, BUILD_CACHE_WORKER_UNAVAILABLE, ISOLATION_CLASS_UNAVAILABLE,
    ISOLATION_MICROVM_CAPABILITY, ISOLATION_OCI_CAPABILITY,
};
use kata_workflow::test_harness::{
    OCI_RIG_WORKER, OciNodeRig, oci_rig_executor_term, rig_worker_containment,
};
use smol_str::SmolStr;
use ulid::Ulid;

const BUILD_CACHE_STAGE: &str = "compile";

const MICROVM_BUILD_CACHE_PACK: &str = r#"
compile = stage(
    id = "compile",
    agent = "shell",
    run = "echo ok",
    sandbox = sandbox_profile(isolation = "microvm"),
    build_cache = build_cache("proj-cache", mode = "read_write"),
)
workflow("build-cache-microvm", root = [compile])
"#;

const UNPINNED_BUILD_CACHE_PACK: &str = r#"
compile = stage(
    id = "compile",
    agent = "shell",
    run = "echo ok",
    build_cache = build_cache("proj-cache", mode = "read_write"),
)
workflow("build-cache-unpinned", root = [compile])
"#;

const GATED_MICROVM_BUILD_CACHE_PACK: &str = r#"
compile = stage(
    id = "compile",
    agent = "shell",
    approval = True,
    approval_reason = "confirm microvm build cache run",
    run = "echo ok",
    sandbox = sandbox_profile(isolation = "microvm"),
    build_cache = build_cache("proj-cache", mode = "read_only"),
)
workflow("build-cache-gated-microvm", root = [compile])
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

/// A stage declaring `isolation = "microvm"` alongside `build_cache(...)` places
/// strictly on a certified `isolation:microvm` + `build_cache` worker (never
/// falling back to OCI), and verifies raw `operational.db` worker attribution.
#[tokio::test]
async fn build_cache_microvm_stage_places_strictly_on_microvm_build_cache_worker() {
    let dir = tempfile::tempdir().unwrap();
    let rig = OciNodeRig::open(dir.path());
    rig.declare_bound_environment();
    rig.supervisor.unregister_worker(OCI_RIG_WORKER);

    let oci_worker = register_worker(
        &rig,
        "a-oci-cache",
        vec![
            "agent:shell".to_owned(),
            ISOLATION_OCI_CAPABILITY.to_owned(),
            BUILD_CACHE_CAPABILITY.to_owned(),
        ],
        8,
    );
    let fc_worker = register_worker(
        &rig,
        "z-fc-cache",
        vec![
            "agent:shell".to_owned(),
            ISOLATION_MICROVM_CAPABILITY.to_owned(),
            BUILD_CACHE_CAPABILITY.to_owned(),
        ],
        1,
    );

    let program = compile_pack(MICROVM_BUILD_CACHE_PACK, "build-cache-microvm.star");
    let execution = Ulid::new();

    submit_stage(&rig, &program, execution)
        .await
        .expect("microvm build_cache stage places on microVM worker");

    let frame = recv_capsule_frame(&fc_worker, "z-fc-cache").await;
    assert_eq!(frame.execution_id, execution);
    assert_eq!(frame.isolation, Some(IsolationClass::MicroVm));
    assert_no_frame(&oci_worker, "a-oci-cache").await;

    let attempt = only_attempt(&rig);
    assert_eq!(
        attempt_worker_id(&rig, attempt).as_deref(),
        Some("z-fc-cache"),
        "raw operational.db must record placement strictly on z-fc-cache"
    );
}

/// On a mixed pool where a higher-slot OCI worker lacks `build_cache` and a
/// lower-slot Firecracker microVM worker advertises `build_cache`, an unpinned
/// `build_cache(...)` stage MUST honor the `build_cache` capability and land
/// strictly on the `build_cache`-capable microVM worker.
#[tokio::test]
async fn build_cache_unpinned_stage_honors_build_cache_capability_onto_microvm_worker() {
    let dir = tempfile::tempdir().unwrap();
    let rig = OciNodeRig::open(dir.path());
    rig.declare_bound_environment();
    rig.supervisor.unregister_worker(OCI_RIG_WORKER);

    let oci_nocache = register_worker(
        &rig,
        "a-oci-nocache",
        vec![
            "agent:shell".to_owned(),
            ISOLATION_OCI_CAPABILITY.to_owned(),
        ],
        8,
    );
    let fc_cache = register_worker(
        &rig,
        "z-fc-cache",
        vec![
            "agent:shell".to_owned(),
            ISOLATION_MICROVM_CAPABILITY.to_owned(),
            BUILD_CACHE_CAPABILITY.to_owned(),
        ],
        1,
    );

    let program = compile_pack(UNPINNED_BUILD_CACHE_PACK, "build-cache-unpinned.star");
    let execution = Ulid::new();

    submit_stage(&rig, &program, execution).await.expect(
        "mixed pool places unpinned build_cache capsule on build_cache-capable microVM worker",
    );

    let frame = recv_capsule_frame(&fc_cache, "z-fc-cache").await;
    assert_eq!(frame.execution_id, execution);
    assert_eq!(frame.isolation, None);
    assert_no_frame(&oci_nocache, "a-oci-nocache").await;

    let attempt = only_attempt(&rig);
    assert_eq!(
        attempt_worker_id(&rig, attempt).as_deref(),
        Some("z-fc-cache"),
        "raw operational.db must record placement strictly on z-fc-cache"
    );
}

/// Approval-gate placement (`approve_capsule_gate`) must enforce `isolation` +
/// `build_cache` capability gating: refuse fail-closed while only an OCI
/// `build_cache` worker and a non-`build_cache` microVM worker exist, then
/// place strictly on the `isolation:microvm` + `build_cache` worker once one
/// enrolls.
#[tokio::test]
async fn build_cache_microvm_approval_gate_honors_capability_gating_then_places_on_microvm_worker()
{
    let dir = tempfile::tempdir().unwrap();
    let rig = OciNodeRig::open(dir.path());
    rig.declare_bound_environment();
    rig.supervisor.unregister_worker(OCI_RIG_WORKER);

    let oci_cache = register_worker(
        &rig,
        "a-oci-cache",
        vec![
            "agent:shell".to_owned(),
            ISOLATION_OCI_CAPABILITY.to_owned(),
            BUILD_CACHE_CAPABILITY.to_owned(),
        ],
        8,
    );
    let fc_nocache = register_worker(
        &rig,
        "b-fc-nocache",
        vec![
            "agent:shell".to_owned(),
            ISOLATION_MICROVM_CAPABILITY.to_owned(),
        ],
        8,
    );

    let program = compile_pack(
        GATED_MICROVM_BUILD_CACHE_PACK,
        "build-cache-gated-microvm.star",
    );
    let execution = Ulid::new();

    submit_stage(&rig, &program, execution)
        .await
        .expect("gated microvm build_cache stage parks awaiting approval");
    rig.dispatcher
        .execution_lifecycle()
        .mark_running_after_admission(execution)
        .expect("execution runs");
    let attempt = only_attempt(&rig);

    let err = rig
        .dispatcher
        .approve_capsule_gate(attempt, &operator())
        .await
        .expect_err("approve_capsule_gate must refuse pool missing microvm+build_cache worker")
        .to_string();
    assert!(
        err.contains(ISOLATION_CLASS_UNAVAILABLE) && err.contains(BUILD_CACHE_WORKER_UNAVAILABLE),
        "expected isolation_class_unavailable + build_cache_worker_unavailable, got: {err}"
    );
    assert_no_frame(&oci_cache, "a-oci-cache").await;
    assert_no_frame(&fc_nocache, "b-fc-nocache").await;
    assert_eq!(
        dispatched_transition_count(&rig),
        0,
        "failed approval placement must leave zero dispatched transitions"
    );

    let fc_cache = register_worker(
        &rig,
        "z-fc-cache",
        vec![
            "agent:shell".to_owned(),
            ISOLATION_MICROVM_CAPABILITY.to_owned(),
            BUILD_CACHE_CAPABILITY.to_owned(),
        ],
        1,
    );

    let outcome = rig
        .dispatcher
        .approve_capsule_gate(attempt, &operator())
        .await
        .expect("approval succeeds once a microVM+build_cache worker enrolls");
    assert!(
        matches!(outcome, CapsuleApprovalOutcome::Approved { .. }),
        "expected Approved outcome, got: {outcome:?}"
    );

    let frame = recv_capsule_frame(&fc_cache, "z-fc-cache").await;
    assert_eq!(frame.execution_id, execution);
    assert_eq!(frame.isolation, Some(IsolationClass::MicroVm));
    assert_no_frame(&oci_cache, "a-oci-cache").await;
    assert_no_frame(&fc_nocache, "b-fc-nocache").await;
    assert_eq!(
        attempt_worker_id(&rig, attempt).as_deref(),
        Some("z-fc-cache"),
        "raw operational.db must record approval placement strictly on z-fc-cache"
    );
}

/// Fail-closed check: when ZERO connected workers advertise `build_cache`
/// (even though certified `isolation:oci` and `isolation:microvm` workers are
/// live), submitting either an unpinned or `isolation = "microvm"`
/// `build_cache(...)` stage MUST refuse with `build_cache_worker_unavailable`
/// and dispatch zero frames.
#[tokio::test]
async fn build_cache_stage_refuses_fail_closed_when_zero_workers_advertise_build_cache() {
    let dir = tempfile::tempdir().unwrap();
    let rig = OciNodeRig::open(dir.path());
    rig.declare_bound_environment();
    rig.supervisor.unregister_worker(OCI_RIG_WORKER);

    let oci_nocache = register_worker(
        &rig,
        "a-oci-nocache",
        vec![
            "agent:shell".to_owned(),
            ISOLATION_OCI_CAPABILITY.to_owned(),
        ],
        8,
    );
    let fc_nocache = register_worker(
        &rig,
        "b-fc-nocache",
        vec![
            "agent:shell".to_owned(),
            ISOLATION_MICROVM_CAPABILITY.to_owned(),
        ],
        8,
    );

    let unpinned_prog = compile_pack(UNPINNED_BUILD_CACHE_PACK, "build-cache-unpinned.star");
    let err_unpinned = submit_stage(&rig, &unpinned_prog, Ulid::new())
        .await
        .expect_err(
            "unpinned build_cache stage MUST refuse when zero workers advertise build_cache",
        )
        .to_string();
    assert!(
        err_unpinned.contains(BUILD_CACHE_WORKER_UNAVAILABLE),
        "expected build_cache_worker_unavailable, got: {err_unpinned}"
    );

    let microvm_prog = compile_pack(MICROVM_BUILD_CACHE_PACK, "build-cache-microvm.star");
    let err_microvm = submit_stage(&rig, &microvm_prog, Ulid::new())
        .await
        .expect_err("microvm build_cache stage MUST refuse when zero workers advertise build_cache")
        .to_string();
    assert!(
        err_microvm.contains(ISOLATION_CLASS_UNAVAILABLE)
            && err_microvm.contains(BUILD_CACHE_WORKER_UNAVAILABLE),
        "expected isolation_class_unavailable + build_cache_worker_unavailable, got: {err_microvm}"
    );

    assert_no_frame(&oci_nocache, "a-oci-nocache").await;
    assert_no_frame(&fc_nocache, "b-fc-nocache").await;
    assert_eq!(
        dispatched_transition_count(&rig),
        0,
        "refused build_cache placements must leave zero dispatched transitions"
    );
}

/// Control check: an unpinned shell stage WITHOUT `build_cache` still places
/// cleanly onto a certified `isolation:microvm` worker without `build_cache`.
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
