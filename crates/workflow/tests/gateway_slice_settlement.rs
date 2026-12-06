//! External-observer proof that `Dispatcher` invokes its wired
//! [`GatewaySliceSettler`] when a capsule attempt settles and durably adopts the
//! closed gateway marks into `operational.db`'s `adopted_gateway_marks` table
//! (ADR 0002, ADR 0003 §5).

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use kata_core::ledger::InFlightLedger;
use kata_core::operational::{
    AdoptedMarkTerminal, AttemptClaimSpec, AttemptLifecycle, CommandSpec, InvocationKind,
    InvocationRecord, NewAdoptedGatewayMark, OccurrenceBinding, OperationalDb, ProgramRecord,
    SubmitOutcome,
};
use kata_transport::WorkerPoolSupervisor;
use kata_transport::heartbeat::HeartbeatMonitor;
use kata_types::execution_contract::{OccurrenceRef, OperationContractId, OperationPath};
use kata_types::identity_algebra::AdmissionDigest;
use kata_types::primitives::ContentHash;
use kata_workflow::dispatcher::{Dispatcher, GatewaySliceSettler};
use kata_workflow::execution_lifecycle::ExecutionLifecycleFace;
use rusqlite::{Connection, OpenFlags};
use ulid::Ulid;

struct RecordingSliceSettler {
    calls: Arc<AtomicUsize>,
    marks: Vec<NewAdoptedGatewayMark>,
}

impl GatewaySliceSettler for RecordingSliceSettler {
    fn close_and_collect_marks<'a>(
        &'a self,
        _attempt_id: Ulid,
        _reason: &'a str,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<Vec<NewAdoptedGatewayMark>, String>>
                + Send
                + 'a,
        >,
    > {
        let calls = Arc::clone(&self.calls);
        let marks = self.marks.clone();
        Box::pin(async move {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok(marks)
        })
    }
}

#[tokio::test]
async fn capsule_settlement_closes_gateway_slice_and_adopts_marks_durably() {
    let dir = tempfile::tempdir().unwrap();
    let op_path = dir.path().join("operational.db");
    let ledger_path = dir.path().join("ledger.db");

    let db = Arc::new(OperationalDb::open(&op_path).unwrap());
    let ledger = InFlightLedger::open_at(&ledger_path).unwrap();
    ledger.bind_operational(&db).unwrap();

    let exec_id = Ulid::new();
    let program = ProgramRecord {
        program_hash: ContentHash::new([0x44; 32]),
        schema_version: 11,
        program_json: br#"{"schema_version":11}"#.to_vec(),
    };
    let invocation = InvocationRecord {
        schema_version: 3,
        kind: InvocationKind::Workflow,
        admission_digest: AdmissionDigest(ContentHash::new([0x55; 32])),
        invocation_json: br#"{"schema_version":3}"#.to_vec(),
    };
    match db.submit_execution(exec_id, &program, &invocation).unwrap() {
        SubmitOutcome::Submitted { .. } | SubmitOutcome::AlreadySubmitted => {}
    }
    db.mark_running(exec_id).unwrap();

    let attempt_id = Ulid::new();
    let spec = AttemptClaimSpec {
        stage_id: "implement".into(),
        run_ordinal: 0,
        worker_id: Some("worker-remote-1".into()),
        initial_state: AttemptLifecycle::Pending.as_str().into(),
        assignment_json: br#"{"capsule":{"stage":"implement"}}"#.to_vec(),
        occurrence: OccurrenceBinding::new(
            OccurrenceRef::new(
                kata_types::workflow::ExecutionId(exec_id),
                ContentHash::new([0x44; 32]),
                OperationContractId(ContentHash::new([0x66; 32])),
                OperationPath(vec![0]),
            ),
            None,
            None,
        ),
    };
    db.dispatch_attempt(
        exec_id,
        attempt_id,
        Ulid::new(),
        &spec,
        &CommandSpec {
            command_json: br#"{"dispatch":"capsule"}"#.to_vec(),
        },
    )
    .unwrap();

    let calls = Arc::new(AtomicUsize::new(0));
    let settler = Arc::new(RecordingSliceSettler {
        calls: Arc::clone(&calls),
        marks: vec![
            NewAdoptedGatewayMark {
                gateway_generation: 9,
                mark_seq: 1,
                slice_id: format!("slice-{attempt_id}"),
                model: "claude-sonnet-4-6".into(),
                protocol: "anthropic_messages".into(),
                opened_at_ms: 1_700_000_010_000,
                closed_at_ms: Some(1_700_000_011_200),
                terminal: AdoptedMarkTerminal::Completed {
                    input_tokens: 4_200,
                    output_tokens: 310,
                    cache_read_tokens: 0,
                    cache_creation_tokens: 0,
                    cost_micros: Some(14_000),
                    delivered: true,
                },
            },
            NewAdoptedGatewayMark {
                gateway_generation: 9,
                mark_seq: 2,
                slice_id: format!("slice-{attempt_id}"),
                model: "claude-sonnet-4-6".into(),
                protocol: "anthropic_messages".into(),
                opened_at_ms: 1_700_000_012_000,
                closed_at_ms: Some(1_700_000_012_100),
                terminal: AdoptedMarkTerminal::Unknown {
                    reason: "slice_revoked_cut".into(),
                    delivered: false,
                },
            },
        ],
    });

    let supervisor = Arc::new(WorkerPoolSupervisor::new());
    let heartbeat = Arc::new(HeartbeatMonitor::new(
        Duration::from_secs(1),
        Duration::from_secs(5),
    ));
    let dispatcher = Dispatcher::new(supervisor, heartbeat, ledger)
        .with_execution_lifecycle(ExecutionLifecycleFace::new(Arc::clone(&db)))
        .with_gateway_slice_settler(settler);

    let settled = dispatcher.settle_capsule_attempts_after_restart().unwrap();
    assert_eq!(settled, vec![attempt_id]);

    // Wait briefly for the spawned slice-close & mark-adoption task to commit.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let ro = Connection::open_with_flags(&op_path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        let count: i64 = ro
            .query_row(
                "SELECT COUNT(*) FROM adopted_gateway_marks WHERE attempt_id = ?1",
                [attempt_id.to_bytes().as_slice()],
                |r| r.get(0),
            )
            .unwrap();
        if count == 2 {
            let (in_sum, out_sum): (i64, i64) = ro
                .query_row(
                    "SELECT SUM(COALESCE(input_tokens, 0)), SUM(COALESCE(output_tokens, 0)) \
                     FROM adopted_gateway_marks WHERE attempt_id = ?1",
                    [attempt_id.to_bytes().as_slice()],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            assert_eq!(in_sum, 4_200);
            assert_eq!(out_sum, 310);
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for adopted_gateway_marks commit (count={count}, calls={})",
            calls.load(Ordering::SeqCst)
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}
