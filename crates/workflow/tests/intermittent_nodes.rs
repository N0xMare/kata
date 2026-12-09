//! End-to-end host-free proofs for ADR 0008 (Intermittent / Sleeping Nodes):
//!
//! 1. Fail-closed offline-only placement:
//!    - `Agent` stages and `NetPolicy::Egress` shell stages MUST exclude workers
//!      advertising `availability:intermittent`, refusing with
//!      `always_on_worker_unavailable` when only intermittent workers are
//!      connected, and landing strictly on `AlwaysOn` workers in a mixed pool.
//!    - `NetPolicy::Offline` non-agent shell stages may land on intermittent
//!      workers.
//! 2. `CLOCK_BOOTTIME` suspend-window settlement & zero-budget-freeze auto-retry:
//!    - An `Offline` shell capsule on an intermittent node survives disconnect
//!      across the node's `CLOCK_BOOTTIME` suspend window (`L + S`): a `Resume`
//!      before expiry keeps the held attempt alive and completes on attempt 0.
//!    - Past `(L + S) * (1 + ρ) + K + slack`, `sweep_expired_remote_leases_once`
//!      settles the `Offline` shell attempt as `LostWithoutExternalEffect`
//!      (`verdict = proven_not_performed`, `terminal_charge = StageUsage::unbilled()`
//!      with zero budget freeze even under a strict `cost_budget("halt", ...)`),
//!      and `WorkflowRunner` automatically re-dispatches seat 1 onto a second
//!      eligible worker to completion.
//! 3. ADR 0003 §4 preservation for external-effect capsules:
//!    - A `NetPolicy::Egress` attempt whose remote node lease expires NEVER
//!      settles as `LostWithoutExternalEffect`; it settles strictly as
//!      `ProvenAmbiguous` and is NOT auto-retried.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use kata_core::store::cas::CasStore;
use kata_core::{InFlightLedger, OperationalDb};
use kata_program::execution_program::{ExecutionProgram, compile_starlark_execution_program};
use kata_transport::heartbeat::HeartbeatMonitor;
use kata_transport::types::{AttemptFence, CapsuleAssignment, DispatchFrame, WorkerMessage};
use kata_transport::{InProcessTransport, WorkerPoolSupervisor, WorkerResultTransport};
use kata_types::execution_contract::{ArtifactPrivacy, ArtifactRef, EgressAuthority};
use kata_types::identity::WorkerMembraneId;
use kata_types::tree_artifact::{TreeEntry, TreeEntryMode, TreeManifest, TreeNode, TreePath};
use kata_workflow::capsule_assembly::RenderedCommand;
use kata_workflow::dispatcher::{
    ALWAYS_ON_WORKER_UNAVAILABLE, AVAILABILITY_INTERMITTENT_CAPABILITY, Dispatcher,
    ISOLATION_OCI_CAPABILITY, RemoteIntakePhase, RemoteLeaseConfig, settlement_window_ns,
};
use kata_workflow::execution_lifecycle::ExecutionLifecycleFace;
use kata_workflow::reactor::ResultReactor;
use kata_workflow::runner::WorkflowRunner;
use kata_workflow::test_harness::{
    FixtureProgramProbe, OCI_RIG_ENVIRONMENT_ID, fixture_environment_manifest_bytes,
    oci_rig_executor_term, rig_worker_containment, stub_work_delta,
};
use smol_str::SmolStr;
use ulid::Ulid;

const OFFLINE_SHELL_PACK: &str = r#"
work = stage(
    id = "work",
    agent = "shell",
    run = "echo offline-ok",
    sandbox = sandbox_profile(net = "offline"),
)
workflow("intermittent-offline-shell", root = [work], cost_budget = cost_budget("halt", 0.5))
"#;

const EGRESS_SHELL_PACK: &str = r#"
work = stage(
    id = "work",
    agent = "shell",
    run = "echo egress-ok",
    sandbox = sandbox_profile(net = "host"),
)
workflow("intermittent-egress-shell", root = [work])
"#;

const AGENT_PACK: &str = r#"
work = stage(
    id = "work",
    agent = "codex",
    prompt = "say hello",
    sandbox = sandbox_profile(workspace = "ro", net = "host"),
)
workflow("intermittent-agent", root = [work])
"#;

const STAGE: &str = "work";
const LEASE_TTL_MS: u64 = 20_000;
const SUSPEND_WINDOW_MS: u64 = 60_000;
const KILL_BOUND_MS: u64 = 2_000;
const SETTLEMENT_SLACK_MS: u64 = 3_000;
const NS_PER_SEC: u64 = 1_000_000_000;

struct RemoteRig {
    op_path: PathBuf,
    db: Arc<OperationalDb>,
    cas: CasStore,
    store: Arc<kata_core::store::SqliteWorkflowStore>,
    supervisor: Arc<WorkerPoolSupervisor>,
    heartbeat: Arc<HeartbeatMonitor>,
    dispatcher: Arc<Dispatcher>,
    boottime_ns: Arc<AtomicU64>,
}

impl RemoteRig {
    fn open(dir: &Path, start_boottime_ns: u64) -> Self {
        let boottime_ns = Arc::new(AtomicU64::new(start_boottime_ns));
        let op_path = dir.join("operational.db");
        let store = Arc::new(
            kata_core::store::SqliteWorkflowStore::open(dir.join("workflow.db"))
                .expect("workflow store opens")
                .with_executor_term(oci_rig_executor_term()),
        );
        let db = Arc::new(
            OperationalDb::open_with_cas(&op_path, store.shared_cas())
                .expect("operational db opens"),
        );
        let cas = CasStore::open(dir.join("cas.db"), dir.join("cas")).expect("cas opens");
        let supervisor = Arc::new(WorkerPoolSupervisor::new());
        let heartbeat = Arc::new(HeartbeatMonitor::new(
            Duration::from_secs(30),
            Duration::from_secs(30),
        ));
        let clock = Arc::clone(&boottime_ns);
        let dispatcher = Dispatcher::new(
            Arc::clone(&supervisor),
            Arc::clone(&heartbeat),
            InFlightLedger::in_memory(),
        )
        .with_node_environment(kata_core::environment::NodeEnvironment {
            environment: kata_types::execution_contract::EnvironmentId(
                kata_types::primitives::ContentHash::new(OCI_RIG_ENVIRONMENT_ID),
            ),
            platform: kata_types::node_profile::node_platform()
                .expect("reference host platform")
                .id(),
        })
        .with_execution_lifecycle(ExecutionLifecycleFace::new(Arc::clone(&db)))
        .with_program_probe(Arc::new(FixtureProgramProbe(vec!["sh", "codex"])))
        .with_remote_lease_hold(RemoteLeaseConfig {
            lease_ttl_ms: LEASE_TTL_MS,
            kill_bound_ms: KILL_BOUND_MS,
            settlement_slack_ms: SETTLEMENT_SLACK_MS,
            is_restored_boot: false,
            boottime_ns: Arc::new(move || clock.load(Ordering::Acquire)),
        });
        dispatcher
            .ledger()
            .bind_operational(&db)
            .expect("ledger binds to operational db");

        let rig = Self {
            op_path,
            db,
            cas,
            store,
            supervisor,
            heartbeat,
            dispatcher: Arc::new(dispatcher),
            boottime_ns,
        };
        rig.declare_bound_environment();
        rig
    }

    fn declare_bound_environment(&self) {
        let manifest = self
            .cas
            .put_durable(&fixture_environment_manifest_bytes())
            .expect("publish environment manifest");
        self.db
            .declare_environment(
                &kata_core::operational::EnvironmentDeclaration::for_staged_root(
                    OCI_RIG_ENVIRONMENT_ID,
                    &manifest,
                    [0x5C; 32],
                    "pkgs-static-busybox",
                    kata_types::node_profile::node_platform()
                        .expect("reference host platform")
                        .id()
                        .0
                        .0,
                    "01JZZZZZZZZZZZZZZZZZZZZZE1",
                )
                .expect("environment declaration"),
            )
            .expect("declare environment");
        self.db
            .promote_environment_root(
                OCI_RIG_ENVIRONMENT_ID,
                chrono::Utc::now().timestamp_millis(),
            )
            .expect("promote environment root");
    }

    fn register_remote_worker(
        &self,
        worker_id: &str,
        node_id: &str,
        incarnation: u64,
        intermittent: bool,
        suspend_window_ms: u64,
        slots: u32,
    ) -> (Arc<InProcessTransport>, Arc<ResultReactor>, Arc<AtomicU64>) {
        let (main_side, worker_side) = InProcessTransport::pair(8);
        let main_side: Arc<dyn kata_transport::WorkerTransport> = Arc::new(main_side);
        let worker_side = Arc::new(worker_side);
        let domain = self
            .dispatcher
            .enroll_worker_membrane(worker_id, WorkerMembraneId(Ulid::new()))
            .expect("enroll worker membrane");
        let mut caps = vec![
            "agent:shell".to_owned(),
            ISOLATION_OCI_CAPABILITY.to_owned(),
        ];
        if intermittent {
            caps.push(AVAILABILITY_INTERMITTENT_CAPABILITY.to_owned());
        }
        let _peer = self
            .supervisor
            .register_worker_with_effect_domain_and_incarnation(
                SmolStr::new(worker_id),
                Arc::clone(&main_side),
                caps,
                rig_worker_containment(),
                slots,
                *oci_rig_executor_term().digest(),
                domain,
                incarnation,
            );
        let effective_ttl = if intermittent {
            LEASE_TTL_MS.saturating_add(suspend_window_ms)
        } else {
            LEASE_TTL_MS
        };
        let settle_after_ns = Arc::new(AtomicU64::new(
            self.boottime_ns
                .load(Ordering::Acquire)
                .saturating_add(settlement_window_ns(
                    effective_ttl,
                    KILL_BOUND_MS,
                    SETTLEMENT_SLACK_MS,
                )),
        ));
        let deadline_check = Arc::clone(&settle_after_ns);
        self.dispatcher.register_remote_node_lease(
            SmolStr::new(worker_id),
            node_id.to_owned(),
            1,
            incarnation,
            Arc::new(move |now_ns| now_ns >= deadline_check.load(Ordering::Acquire)),
            main_side,
        );
        let reactor = Arc::new(
            ResultReactor::new(
                SmolStr::new(worker_id),
                Arc::clone(&worker_side) as Arc<dyn WorkerResultTransport>,
                Arc::clone(&self.dispatcher),
                Arc::clone(&self.heartbeat),
            )
            .with_connection_incarnation(incarnation)
            .with_lease_managed_disconnect(),
        );
        (worker_side, reactor, settle_after_ns)
    }

    fn renew_always_on_lease(&self, settle_after_ns: &AtomicU64) {
        let renewed =
            self.boottime_ns
                .load(Ordering::Acquire)
                .saturating_add(settlement_window_ns(
                    LEASE_TTL_MS,
                    KILL_BOUND_MS,
                    SETTLEMENT_SLACK_MS,
                ));
        settle_after_ns.store(renewed, Ordering::Release);
    }

    fn runner(&self, program: &ExecutionProgram, execution: Ulid) -> WorkflowRunner {
        self.dispatcher
            .execution_lifecycle()
            .put_current_program(execution, program)
            .expect("retain program");
        let scratch = self
            .op_path
            .parent()
            .expect("op_path dir")
            .join("rig-scratch")
            .join(execution.to_string());
        std::fs::create_dir_all(&scratch).expect("create scratch dir");
        kata_core::work_tree::publish_scratch_tree_head(&self.db, &self.cas, execution, &scratch)
            .expect("seed /work head");
        WorkflowRunner::new_from_program(program.clone(), Arc::clone(&self.dispatcher), execution)
            .expect("runner builds")
            .with_cache_store(Arc::clone(&self.store))
    }

    async fn submit_stage(
        &self,
        program: &ExecutionProgram,
        execution: Ulid,
    ) -> kata_types::error::KataResult<()> {
        let runner = self.runner(program, execution);
        let stage = program
            .stages
            .get(&kata_types::workflow::StageId(SmolStr::new(STAGE)))
            .expect("stage exists");
        let directive = self
            .dispatcher
            .resolve_sandbox(
                stage.policies.sandbox.as_ref(),
                &program.sandbox_profiles,
                Ulid::new(),
                execution,
                stage.should_confine_to_declared_inputs(),
                stage.is_content_cacheable(),
            )
            .await
            .expect("sandbox directive resolves");
        runner
            .submit_stage_as_capsule_for_test(
                &SmolStr::new(STAGE),
                directive,
                &RenderedCommand::rendered(stage.op.prompt_template.clone()),
            )
            .await
    }

    fn advance_boottime_secs(&self, secs: u64) {
        self.boottime_ns
            .fetch_add(secs.saturating_mul(NS_PER_SEC), Ordering::AcqRel);
    }

    fn complete_shell_capsule(
        &self,
        reactor: &ResultReactor,
        frame: &CapsuleAssignment,
        stdout: &[u8],
    ) {
        let member = self.cas.put_durable(b"done\n").expect("publish member");
        let manifest = TreeManifest::new(vec![TreeEntry {
            path: TreePath::new("result.txt").expect("path"),
            node: TreeNode::File {
                mode: TreeEntryMode::Regular,
                object: member.object_id(),
                size_bytes: member.size(),
            },
        }])
        .expect("result manifest");
        let tree_receipt = self
            .cas
            .put_durable(&manifest.manifest_bytes().expect("manifest bytes"))
            .expect("publish result tree");
        let stdout_receipt = self.cas.put_durable(stdout).expect("publish stdout");
        let stderr_receipt = self.cas.put_durable(b"").expect("publish stderr");
        let msg = WorkerMessage::CompletedCapsule {
            attempt_id: frame.attempt_id,
            fence: AttemptFence::echoing_capsule(frame),
            result: ArtifactRef::new(
                tree_receipt.object_id(),
                tree_receipt.size(),
                ArtifactPrivacy::Private,
            ),
            work_delta: stub_work_delta(&self.db, &self.cas, frame.occurrence_id),
            exit_code: Some(0),
            stdout: ArtifactRef::new(
                stdout_receipt.object_id(),
                stdout_receipt.size(),
                ArtifactPrivacy::Private,
            ),
            stderr: ArtifactRef::new(
                stderr_receipt.object_id(),
                stderr_receipt.size(),
                ArtifactPrivacy::Private,
            ),
            capture_exceeded: false,
            agent: None,
            provenance: kata_types::execution_provenance::ExecutionProvenance::local_oci_runtime(
                "intermittent nodes test",
            ),
            egress_refusals: Vec::new(),
        };
        reactor
            .handle_message_for_test(msg)
            .expect("completion adjudicated");
    }
}

fn compile_pack(source: &str, name: &str) -> ExecutionProgram {
    kata_types::node_profile::mark_node_installed();
    let mut agents = BTreeMap::new();
    agents.insert(
        "codex".to_owned(),
        kata_program::test_harness::rig_agent_backend_config(),
    );
    kata_types::node_profile::install_node_agents(agents);
    kata_types::node_profile::install_node_egress_allow(BTreeSet::from([
        EgressAuthority::from_authority_str("api.example.com:443").expect("authority parses"),
    ]));
    compile_starlark_execution_program(source, name, &[]).expect("pack compiles cleanly")
}

fn raw_db(path: &Path) -> rusqlite::Connection {
    rusqlite::Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .expect("read-only sqlite handle opens")
}

fn dispatched_transition_count(path: &Path) -> i64 {
    raw_db(path)
        .query_row(
            "SELECT count(*) FROM transitions WHERE kind = 'dispatched'",
            [],
            |row| row.get(0),
        )
        .expect("count dispatched transitions")
}

fn attempt_worker_id(path: &Path, attempt: Ulid) -> Option<String> {
    raw_db(path)
        .query_row(
            "SELECT worker_id FROM attempts WHERE attempt_id = ?1",
            [attempt.to_bytes().as_slice()],
            |row| row.get(0),
        )
        .expect("read worker_id")
}

fn attempt_terminal_payload(path: &Path, attempt: Ulid) -> (String, serde_json::Value) {
    let (state, payload_bytes): (String, Vec<u8>) = raw_db(path)
        .query_row(
            "SELECT resulting_state, payload_json FROM transitions \
             WHERE attempt_id = ?1 AND scope = 'attempt' \
             AND resulting_state IN ('failed', 'cancelled', 'orphaned', 'completed') \
             ORDER BY seq DESC LIMIT 1",
            [attempt.to_bytes().as_slice()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("read terminal transition");
    let payload = serde_json::from_slice(&payload_bytes).expect("decode payload_json");
    (state, payload)
}

fn execution_capsule_attempts(
    path: &Path,
    execution: Ulid,
    stage: &str,
) -> Vec<(Ulid, Option<String>, String)> {
    let conn = raw_db(path);
    let mut stmt = conn
        .prepare(
            "SELECT a.attempt_id, a.worker_id, COALESCE(p.state, 'unknown') \
             FROM attempts a \
             LEFT JOIN attempt_projection p \
               ON p.execution_id = a.execution_id \
              AND p.stage_id = a.stage_id \
              AND p.attempt_ordinal = a.attempt_ordinal \
             WHERE a.execution_id = ?1 \
               AND a.stage_id = ?2 \
             ORDER BY a.attempt_ordinal ASC",
        )
        .expect("prepare attempts query");
    stmt.query_map(
        rusqlite::params![execution.to_bytes().as_slice(), stage],
        |row| {
            let bytes: Vec<u8> = row.get(0)?;
            let id = Ulid::from_bytes(bytes.try_into().expect("16-byte ulid"));
            Ok((id, row.get(1)?, row.get(2)?))
        },
    )
    .expect("query attempts")
    .collect::<Result<Vec<_>, _>>()
    .expect("collect attempts")
}

async fn recv_capsule_frame(worker_side: &InProcessTransport, label: &str) -> CapsuleAssignment {
    match tokio::time::timeout(Duration::from_secs(5), worker_side.recv_frame())
        .await
        .unwrap_or_else(|_| panic!("expected capsule frame on `{label}`"))
        .expect("transport delivers frame")
    {
        DispatchFrame::Capsule(capsule) => *capsule,
    }
}

async fn assert_no_frame(worker_side: &InProcessTransport, label: &str) {
    let received = tokio::time::timeout(Duration::from_millis(200), worker_side.recv_frame()).await;
    assert!(
        received.is_err(),
        "no frame may reach `{label}`, got: {received:?}"
    );
}

/// Offline shell capsule lands on intermittent node -> node disconnects ->
/// stays live inside `CLOCK_BOOTTIME` suspend window -> settles as
/// `LostWithoutExternalEffect` once window expires -> ZERO budget freeze under
/// strict `cost_budget("halt", 0.5)` -> `WorkflowRunner` automatically retries
/// on a second eligible worker and completes cleanly.
#[tokio::test(flavor = "current_thread")]
async fn offline_shell_on_intermittent_node_settles_lost_without_external_effect_and_auto_retries()
{
    let dir = tempfile::tempdir().unwrap();
    let rig = RemoteRig::open(dir.path(), 100 * NS_PER_SEC);

    let (w1_side, _w1_reactor, _w1_lease) = rig.register_remote_worker(
        "remote:laptop-1:node1",
        "node1",
        1,
        true,
        SUSPEND_WINDOW_MS,
        8,
    );
    let (w2_side, w2_reactor, w2_lease) =
        rig.register_remote_worker("remote:server-2:node2", "node2", 1, false, 0, 1);

    let program = compile_pack(OFFLINE_SHELL_PACK, "intermittent-offline-shell.star");
    let execution = Ulid::new();
    let runner = rig.runner(&program, execution);
    let run = runner.run();
    tokio::pin!(run);

    // 1. Wait for attempt 0 to land on higher-slot intermittent node `laptop-1`.
    let frame0 = tokio::select! {
        outcome = &mut run => panic!("runner finished unexpectedly before dispatch: {outcome:?}"),
        frame = recv_capsule_frame(&w1_side, "remote:laptop-1:node1") => frame,
    };
    let attempt0 = frame0.attempt_id;
    assert_no_frame(&w2_side, "remote:server-2:node2").await;
    assert_eq!(
        attempt_worker_id(&rig.op_path, attempt0).as_deref(),
        Some("remote:laptop-1:node1")
    );

    // 2. Intermittent node disconnects without reporting completion.
    rig.dispatcher
        .mark_remote_node_disconnected("remote:laptop-1:node1", 1);
    rig.supervisor.unregister_worker("remote:laptop-1:node1");

    // 3. Advance CLOCK_BOOTTIME by 45s (past normal L=20s, INSIDE L+S=80s):
    //    always-on server-2 keeps renewing its lease; laptop-1 is asleep so
    //    control MUST NOT settle during laptop-1's suspend window.
    rig.advance_boottime_secs(45);
    rig.renew_always_on_lease(&w2_lease);
    let early = rig
        .dispatcher
        .sweep_expired_remote_leases_once()
        .await
        .expect("early sweep succeeds");
    assert!(
        early.is_empty(),
        "intermittent attempt must remain live inside CLOCK_BOOTTIME suspend window: {early:?}"
    );

    // 4. Advance CLOCK_BOOTTIME past (L + S)*(1 + rho) + K + slack (45s + 45s = 90s > 85.08s):
    //    always-on server-2 stays renewed; control settles attempt 0 on laptop-1 as
    //    LostWithoutExternalEffect.
    rig.advance_boottime_secs(45);
    rig.renew_always_on_lease(&w2_lease);
    let settled = rig
        .dispatcher
        .sweep_expired_remote_leases_once()
        .await
        .expect("expired sweep succeeds");
    assert_eq!(settled, vec![attempt0]);

    // 5. Independently inspect raw operational.db: ProvenNotPerformed + unbilled charge
    //    (zero budget freeze) + LOST WITHOUT EXTERNAL EFFECT marker.
    let (state0, payload0) = attempt_terminal_payload(&rig.op_path, attempt0);
    assert_eq!(state0, "failed");
    assert_eq!(
        payload0.get("verdict").and_then(serde_json::Value::as_str),
        Some("proven_not_performed"),
        "LostWithoutExternalEffect must record proven_not_performed, got: {payload0}"
    );
    let reason0 = payload0
        .get("reason")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    assert!(
        reason0.contains("LOST WITHOUT EXTERNAL EFFECT"),
        "expected LOST WITHOUT EXTERNAL EFFECT clause in reason, got: {reason0}"
    );
    let charge_json = payload0
        .get("terminal_charge")
        .expect("terminal_charge must be present")
        .to_string();
    assert!(
        !charge_json.contains("unavailable"),
        "LostWithoutExternalEffect must NEVER record Unavailable charge (would freeze budget): \
         {charge_json}"
    );
    let halt_rows: i64 = raw_db(&rig.op_path)
        .query_row(
            "SELECT count(*) FROM transitions WHERE execution_id = ?1 \
             AND (stage_id LIKE '%#bound-halt-%' OR stage_id LIKE '%#budget-halt' \
                  OR stage_id LIKE '%#metering-halt')",
            [execution.to_bytes().as_slice()],
            |row| row.get(0),
        )
        .expect("query budget halt transitions");
    assert_eq!(
        halt_rows, 0,
        "strict cost_budget(\"halt\", 0.5) must have ZERO budget-freeze halt rows"
    );

    // 6. WorkflowRunner folds the LostWithoutExternalEffect terminal and automatically
    //    re-dispatches seat 1 onto `remote:server-2:node2`.
    let frame1 = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::select! {
            outcome = &mut run => panic!("runner terminated instead of auto-retrying: {outcome:?}"),
            frame = recv_capsule_frame(&w2_side, "remote:server-2:node2") => frame,
        }
    })
    .await
    .expect("auto-retry frame must land on second eligible worker");
    let attempt1 = frame1.attempt_id;
    assert_ne!(attempt1, attempt0);

    // 7. Complete seat 1 on `remote:server-2:node2` -> workflow completes cleanly!
    rig.complete_shell_capsule(&w2_reactor, &frame1, b"retried-ok\n");
    let outputs = tokio::time::timeout(Duration::from_secs(10), run)
        .await
        .expect("workflow finishes after auto-retry")
        .expect("workflow succeeds cleanly without budget freeze");
    assert_eq!(
        outputs[&SmolStr::new(STAGE)]
            .get("content")
            .and_then(serde_json::Value::as_str),
        Some("retried-ok\n")
    );

    // 8. Independent raw SQLite verification of the 2-attempt chain.
    let chain_rows = execution_capsule_attempts(&rig.op_path, execution, STAGE);
    assert_eq!(
        chain_rows.len(),
        2,
        "expected exactly 2 attempts: {chain_rows:?}"
    );
    assert_eq!(chain_rows[0].0, attempt0);
    assert_eq!(chain_rows[0].1.as_deref(), Some("remote:laptop-1:node1"));
    assert_eq!(chain_rows[0].2, "failed");
    assert_eq!(chain_rows[1].0, attempt1);
    assert_eq!(chain_rows[1].1.as_deref(), Some("remote:server-2:node2"));
    assert_eq!(chain_rows[1].2, "completed");
}

/// Fail-closed placement: when ONLY an intermittent worker is connected, BOTH
/// `Agent` stages and `NetPolicy::Egress` shell stages MUST refuse with
/// `always_on_worker_unavailable` (zero frames, zero dispatched transitions),
/// while `NetPolicy::Offline` shell stages place cleanly.
#[tokio::test(flavor = "current_thread")]
async fn agent_and_egress_refuse_always_on_worker_unavailable_when_only_intermittent_connected() {
    let dir = tempfile::tempdir().unwrap();
    let rig = RemoteRig::open(dir.path(), 100 * NS_PER_SEC);

    let (intermittent_side, _reactor, _lease) = rig.register_remote_worker(
        "remote:laptop-only:node1",
        "node1",
        1,
        true,
        SUSPEND_WINDOW_MS,
        8,
    );

    // 1. Agent stage MUST refuse fail-closed with `always_on_worker_unavailable`.
    let agent_prog = compile_pack(AGENT_PACK, "intermittent-agent.star");
    let err = rig
        .submit_stage(&agent_prog, Ulid::new())
        .await
        .expect_err("agent stage must refuse when only intermittent worker exists");
    assert!(
        err.to_string().contains(ALWAYS_ON_WORKER_UNAVAILABLE),
        "expected {ALWAYS_ON_WORKER_UNAVAILABLE}, got: {err}"
    );
    assert_no_frame(&intermittent_side, "remote:laptop-only:node1").await;
    assert_eq!(dispatched_transition_count(&rig.op_path), 0);

    // 2. Egress shell stage MUST refuse fail-closed with `always_on_worker_unavailable`.
    let egress_prog = compile_pack(EGRESS_SHELL_PACK, "intermittent-egress-shell.star");
    let err = rig
        .submit_stage(&egress_prog, Ulid::new())
        .await
        .expect_err("egress shell stage must refuse when only intermittent worker exists");
    assert!(
        err.to_string().contains(ALWAYS_ON_WORKER_UNAVAILABLE),
        "expected {ALWAYS_ON_WORKER_UNAVAILABLE}, got: {err}"
    );
    assert_no_frame(&intermittent_side, "remote:laptop-only:node1").await;
    assert_eq!(dispatched_transition_count(&rig.op_path), 0);

    // 3. Offline shell stage SUCCEEDS on the intermittent worker.
    let offline_prog = compile_pack(OFFLINE_SHELL_PACK, "intermittent-offline-shell.star");
    rig.submit_stage(&offline_prog, Ulid::new())
        .await
        .expect("offline shell stage places cleanly on intermittent worker");
    let frame = recv_capsule_frame(&intermittent_side, "remote:laptop-only:node1").await;
    assert_eq!(
        attempt_worker_id(&rig.op_path, frame.attempt_id).as_deref(),
        Some("remote:laptop-only:node1")
    );
    assert_eq!(dispatched_transition_count(&rig.op_path), 1);
}

/// Mixed pool placement: both `Agent` and `NetPolicy::Egress` stages skip a
/// higher-slot intermittent worker and land strictly on an `AlwaysOn` worker.
#[tokio::test(flavor = "current_thread")]
async fn agent_and_egress_land_strictly_on_always_on_worker_in_mixed_pool() {
    let dir = tempfile::tempdir().unwrap();
    let rig = RemoteRig::open(dir.path(), 100 * NS_PER_SEC);

    let (intermittent_side, _, _) = rig.register_remote_worker(
        "remote:a-intermittent:node1",
        "node1",
        1,
        true,
        SUSPEND_WINDOW_MS,
        16,
    );
    let (always_on_side, _, _) =
        rig.register_remote_worker("remote:z-always-on:node2", "node2", 1, false, 0, 2);

    // 1. Agent stage lands strictly on `z-always-on`.
    let agent_prog = compile_pack(AGENT_PACK, "mixed-agent.star");
    rig.submit_stage(&agent_prog, Ulid::new())
        .await
        .expect("agent stage places on always-on worker");
    let agent_frame = recv_capsule_frame(&always_on_side, "remote:z-always-on:node2").await;
    assert_no_frame(&intermittent_side, "remote:a-intermittent:node1").await;
    assert_eq!(
        attempt_worker_id(&rig.op_path, agent_frame.attempt_id).as_deref(),
        Some("remote:z-always-on:node2")
    );

    // 2. Egress shell stage lands strictly on `z-always-on`.
    let egress_prog = compile_pack(EGRESS_SHELL_PACK, "mixed-egress.star");
    rig.submit_stage(&egress_prog, Ulid::new())
        .await
        .expect("egress stage places on always-on worker");
    let egress_frame = recv_capsule_frame(&always_on_side, "remote:z-always-on:node2").await;
    assert_no_frame(&intermittent_side, "remote:a-intermittent:node1").await;
    assert_eq!(
        attempt_worker_id(&rig.op_path, egress_frame.attempt_id).as_deref(),
        Some("remote:z-always-on:node2")
    );
}

/// `CLOCK_BOOTTIME` suspend-window resume succeeds seamlessly before window
/// expiry (keeping attempt 0 live to completion with ZERO retries), while an
/// `Egress` external-effect attempt whose node expires settles strictly as
/// `ProvenAmbiguous` (ADR 0003 §4 preserved, ZERO auto-retry).
#[tokio::test(flavor = "current_thread")]
async fn suspend_window_resumes_before_expiry_and_egress_expiry_stays_proven_ambiguous() {
    let dir = tempfile::tempdir().unwrap();
    let rig = RemoteRig::open(dir.path(), 500 * NS_PER_SEC);

    // --- Arm A: Intermittent node sleeps 50s inside 60s suspend window, then Resumes ---
    let (laptop_side, _laptop_reactor, _laptop_lease) = rig.register_remote_worker(
        "remote:laptop-resume:node1",
        "node1",
        1,
        true,
        SUSPEND_WINDOW_MS,
        4,
    );
    let offline_prog = compile_pack(OFFLINE_SHELL_PACK, "resume-offline.star");
    let exec_resume = Ulid::new();
    let runner_resume = rig.runner(&offline_prog, exec_resume);
    let run_resume = runner_resume.run();
    tokio::pin!(run_resume);

    let frame0 = tokio::select! {
        outcome = &mut run_resume => panic!("runner ended before dispatch: {outcome:?}"),
        frame = recv_capsule_frame(&laptop_side, "remote:laptop-resume:node1") => frame,
    };
    let attempt0 = frame0.attempt_id;

    // Disconnect (host S3 sleep) and advance CLOCK_BOOTTIME by 50s (past L=20s, inside L+S=80s).
    rig.dispatcher
        .mark_remote_node_disconnected("remote:laptop-resume:node1", 1);
    rig.supervisor
        .unregister_worker("remote:laptop-resume:node1");
    rig.advance_boottime_secs(50);
    let settled = rig
        .dispatcher
        .sweep_expired_remote_leases_once()
        .await
        .expect("sweep inside suspend window");
    assert!(
        settled.is_empty(),
        "attempt must stay live across 50s sleep inside 60s suspend window"
    );

    // Node wakes up and Resumes with incarnation 1 holding attempt0.
    let (_resumed_side, resumed_reactor, _resumed_lease) = rig.register_remote_worker(
        "remote:laptop-resume:node1",
        "node1",
        1,
        true,
        SUSPEND_WINDOW_MS,
        4,
    );
    let held: HashSet<String> = HashSet::from([attempt0.to_string()]);
    let intake: HashMap<String, RemoteIntakePhase> =
        HashMap::from([(attempt0.to_string(), RemoteIntakePhase::Started)]);
    let reconciled = rig
        .dispatcher
        .reconcile_resumed_remote_node("remote:laptop-resume:node1", 1, &held, &intake)
        .await
        .expect("reconcile resumed node");
    assert!(
        reconciled.is_empty(),
        "held attempt0 must remain live after Resume reconciliation"
    );

    // Thawed container finishes and reports completion on attempt 0.
    rig.complete_shell_capsule(&resumed_reactor, &frame0, b"resumed-seamlessly\n");
    let outputs = tokio::time::timeout(Duration::from_secs(10), run_resume)
        .await
        .expect("resumed workflow finishes")
        .expect("resumed workflow succeeds");
    assert_eq!(
        outputs[&SmolStr::new(STAGE)]
            .get("content")
            .and_then(serde_json::Value::as_str),
        Some("resumed-seamlessly\n")
    );
    let attempts_resume = execution_capsule_attempts(&rig.op_path, exec_resume, STAGE);
    assert_eq!(
        attempts_resume.len(),
        1,
        "successful Resume must complete on attempt 0 with ZERO retries: {attempts_resume:?}"
    );
    assert_eq!(attempts_resume[0].2, "completed");

    // --- Arm B: Egress external-effect attempt expires -> ProvenAmbiguous, NOT auto-retried ---
    let (always_on_side, _, _) =
        rig.register_remote_worker("remote:server-egress:node2", "node2", 1, false, 0, 2);
    let egress_prog = compile_pack(EGRESS_SHELL_PACK, "expire-egress.star");
    let exec_egress = Ulid::new();
    let runner_egress = rig.runner(&egress_prog, exec_egress);
    let run_egress = runner_egress.run();
    tokio::pin!(run_egress);

    let egress_frame = tokio::select! {
        outcome = &mut run_egress => panic!("egress runner ended before dispatch: {outcome:?}"),
        frame = recv_capsule_frame(&always_on_side, "remote:server-egress:node2") => frame,
    };
    let egress_attempt = egress_frame.attempt_id;

    rig.dispatcher
        .mark_remote_node_disconnected("remote:server-egress:node2", 1);
    rig.supervisor
        .unregister_worker("remote:server-egress:node2");

    // Advance CLOCK_BOOTTIME past always-on L*(1+rho) + K + slack (25.02s -> +30s).
    rig.advance_boottime_secs(30);
    let settled_egress = rig
        .dispatcher
        .sweep_expired_remote_leases_once()
        .await
        .expect("egress expiry sweep");
    assert_eq!(settled_egress, vec![egress_attempt]);

    let (egress_state, egress_payload) = attempt_terminal_payload(&rig.op_path, egress_attempt);
    assert_eq!(egress_state, "failed");
    assert_eq!(
        egress_payload
            .get("verdict")
            .and_then(serde_json::Value::as_str),
        Some("proven_ambiguous"),
        "Egress attempt expiry MUST settle ProvenAmbiguous (ADR 0003 §4), got: {egress_payload}"
    );
    assert!(
        egress_payload
            .get("reason")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .contains("PROVEN AMBIGUOUS")
    );

    // Workflow MUST fail without auto-retrying the ProvenAmbiguous egress attempt.
    let err = tokio::time::timeout(Duration::from_secs(10), run_egress)
        .await
        .expect("egress workflow terminates")
        .expect_err("ProvenAmbiguous egress attempt must fail workflow (no auto-retry)");
    assert!(
        err.to_string().contains("PROVEN AMBIGUOUS"),
        "expected PROVEN AMBIGUOUS failure, got: {err}"
    );
    assert_eq!(
        execution_capsule_attempts(&rig.op_path, exec_egress, STAGE).len(),
        1,
        "ProvenAmbiguous egress attempt MUST NOT mint a retry attempt"
    );
}

/// Legacy placement doors (`select_capsule_worker`, `select_capsule_worker_for`)
/// MUST fail closed with `always_on_worker_unavailable` when only intermittent
/// workers are registered, preventing any caller from bypassing ADR 0008.
#[tokio::test(flavor = "current_thread")]
async fn legacy_capsule_worker_selectors_fail_closed_when_only_intermittent_connected() {
    let dir = tempfile::tempdir().unwrap();
    let rig = RemoteRig::open(dir.path(), 100 * NS_PER_SEC);

    let _ = rig.register_remote_worker(
        "remote:laptop-only:node1",
        "node1",
        1,
        true,
        SUSPEND_WINDOW_MS,
        8,
    );

    let err_default = rig
        .dispatcher
        .select_capsule_worker()
        .expect_err("select_capsule_worker must refuse intermittent-only pool");
    assert!(
        err_default
            .to_string()
            .contains(ALWAYS_ON_WORKER_UNAVAILABLE),
        "expected {ALWAYS_ON_WORKER_UNAVAILABLE}, got: {err_default}"
    );

    let err_oci = rig
        .dispatcher
        .select_capsule_worker_for(Some(kata_types::sandbox::IsolationClass::Oci))
        .expect_err("select_capsule_worker_for(Oci) must refuse intermittent-only pool");
    assert!(
        err_oci.to_string().contains(ALWAYS_ON_WORKER_UNAVAILABLE),
        "expected {ALWAYS_ON_WORKER_UNAVAILABLE}, got: {err_oci}"
    );
}

/// Bounded retry cap (`OFFLINE_NODE_LOSS_RERUNS = 2`): three consecutive
/// `LostWithoutExternalEffect` node expiries MUST stop retrying after 2
/// automatic re-dispatches (3 total attempts) and fail the workflow cleanly
/// rather than spinning an infinite retry storm.
#[tokio::test(flavor = "current_thread")]
async fn offline_node_loss_auto_retry_halts_cleanly_at_bounded_cap() {
    let dir = tempfile::tempdir().unwrap();
    let rig = RemoteRig::open(dir.path(), 100 * NS_PER_SEC);

    let (w1_side, _, _w1_lease) = rig.register_remote_worker(
        "remote:laptop-1:node1",
        "node1",
        1,
        true,
        SUSPEND_WINDOW_MS,
        16,
    );
    let (w2_side, _, w2_lease) = rig.register_remote_worker(
        "remote:laptop-2:node2",
        "node2",
        1,
        true,
        SUSPEND_WINDOW_MS,
        8,
    );
    let (w3_side, _, w3_lease) = rig.register_remote_worker(
        "remote:laptop-3:node3",
        "node3",
        1,
        true,
        SUSPEND_WINDOW_MS,
        4,
    );
    let (w4_side, _, w4_lease) =
        rig.register_remote_worker("remote:server-4:node4", "node4", 1, false, 0, 1);

    let program = compile_pack(OFFLINE_SHELL_PACK, "intermittent-retry-cap.star");
    let execution = Ulid::new();
    let runner = rig.runner(&program, execution);
    let run = runner.run();
    tokio::pin!(run);

    // Helper: extend remaining healthy workers' leases when jumping boottime.
    let renew_intermittent = |rig: &RemoteRig, lease: &AtomicU64| {
        let renewed = rig
            .boottime_ns
            .load(Ordering::Acquire)
            .saturating_add(settlement_window_ns(
                LEASE_TTL_MS + SUSPEND_WINDOW_MS,
                KILL_BOUND_MS,
                SETTLEMENT_SLACK_MS,
            ));
        lease.store(renewed, Ordering::Release);
    };

    // Loss #1 on laptop-1 -> auto-retry #1 lands on laptop-2.
    let f0 = tokio::select! {
        outcome = &mut run => panic!("ended early before attempt 0: {outcome:?}"),
        frame = recv_capsule_frame(&w1_side, "remote:laptop-1:node1") => frame,
    };
    rig.dispatcher
        .mark_remote_node_disconnected("remote:laptop-1:node1", 1);
    rig.supervisor.unregister_worker("remote:laptop-1:node1");
    rig.advance_boottime_secs(90);
    renew_intermittent(&rig, &w2_lease);
    renew_intermittent(&rig, &w3_lease);
    rig.renew_always_on_lease(&w4_lease);
    assert_eq!(
        rig.dispatcher
            .sweep_expired_remote_leases_once()
            .await
            .unwrap(),
        vec![f0.attempt_id]
    );

    // Loss #2 on laptop-2 -> auto-retry #2 lands on laptop-3.
    let f1 = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::select! {
            outcome = &mut run => panic!("ended early before attempt 1: {outcome:?}"),
            frame = recv_capsule_frame(&w2_side, "remote:laptop-2:node2") => frame,
        }
    })
    .await
    .expect("retry 1 lands on laptop-2");
    rig.dispatcher
        .mark_remote_node_disconnected("remote:laptop-2:node2", 1);
    rig.supervisor.unregister_worker("remote:laptop-2:node2");
    rig.advance_boottime_secs(90);
    renew_intermittent(&rig, &w3_lease);
    rig.renew_always_on_lease(&w4_lease);
    assert_eq!(
        rig.dispatcher
            .sweep_expired_remote_leases_once()
            .await
            .unwrap(),
        vec![f1.attempt_id]
    );

    // Loss #3 on laptop-3 -> cap (OFFLINE_NODE_LOSS_RERUNS = 2) EXHAUSTED;
    // workflow MUST fail cleanly without dispatching attempt 3 to server-4!
    let f2 = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::select! {
            outcome = &mut run => panic!("ended early before attempt 2: {outcome:?}"),
            frame = recv_capsule_frame(&w3_side, "remote:laptop-3:node3") => frame,
        }
    })
    .await
    .expect("retry 2 lands on laptop-3");
    rig.dispatcher
        .mark_remote_node_disconnected("remote:laptop-3:node3", 1);
    rig.supervisor.unregister_worker("remote:laptop-3:node3");
    rig.advance_boottime_secs(90);
    rig.renew_always_on_lease(&w4_lease);
    assert_eq!(
        rig.dispatcher
            .sweep_expired_remote_leases_once()
            .await
            .unwrap(),
        vec![f2.attempt_id]
    );

    let err = tokio::time::timeout(Duration::from_secs(10), run)
        .await
        .expect("workflow terminates after bounded retry cap")
        .expect_err("3rd consecutive offline loss must fail stage at OFFLINE_NODE_LOSS_RERUNS = 2");
    assert!(
        err.to_string().contains("2 automatic re-dispatch(es)"),
        "expected bounded retry cap diagnostic, got: {err}"
    );
    assert_no_frame(&w4_side, "remote:server-4:node4").await;

    let rows = execution_capsule_attempts(&rig.op_path, execution, STAGE);
    assert_eq!(
        rows.len(),
        3,
        "expected exactly 3 attempts (initial + 2 auto-retries): {rows:?}"
    );
    assert!(rows.iter().all(|(_, _, state)| state == "failed"));
}
