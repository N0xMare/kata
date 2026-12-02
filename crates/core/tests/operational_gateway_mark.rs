//! External-observer tests for durable Model Gateway mark adoption in
//! `operational.db` (schema 50, ADR 0002 + ADR 0003 §5).

use kata_core::operational::{
    AdoptedMarkTerminal, AttemptClaimSpec, AttemptLifecycle, InvocationKind, InvocationRecord,
    NewAdoptedGatewayMark, OccurrenceBinding, OperationalDb, ProgramRecord, SubmitOutcome,
};
use kata_types::error::KataError;
use kata_types::execution_contract::{OccurrenceRef, OperationContractId, OperationPath};
use kata_types::identity_algebra::AdmissionDigest;
use kata_types::primitives::ContentHash;
use rusqlite::{Connection, OpenFlags};
use ulid::Ulid;

fn setup_attempt(db: &OperationalDb) -> (Ulid, Ulid) {
    let exec_id = Ulid::new();
    let program = ProgramRecord {
        program_hash: ContentHash::new([0x11; 32]),
        schema_version: 11,
        program_json: br#"{"schema_version":11}"#.to_vec(),
    };
    let invocation = InvocationRecord {
        schema_version: 3,
        kind: InvocationKind::Workflow,
        admission_digest: AdmissionDigest(ContentHash::new([0x22; 32])),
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
        worker_id: Some("worker-1".into()),
        initial_state: AttemptLifecycle::Pending.as_str().into(),
        assignment_json: br#"{"capsule":{"stage":"implement"}}"#.to_vec(),
        occurrence: OccurrenceBinding::new(
            OccurrenceRef::new(
                kata_types::workflow::ExecutionId(exec_id),
                ContentHash::new([0x11; 32]),
                OperationContractId(ContentHash::new([0x33; 32])),
                OperationPath(vec![0]),
            ),
            None,
            None,
        ),
    };
    db.claim_attempt(exec_id, attempt_id, &spec).unwrap();
    (exec_id, attempt_id)
}

#[test]
fn gateway_marks_adopt_atomically_converge_idempotently_and_refuse_conflicts() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("operational.db");
    let db = OperationalDb::open(&db_path).unwrap();
    let (exec_id, attempt_id) = setup_attempt(&db);

    let batch = vec![
        NewAdoptedGatewayMark {
            gateway_generation: 7,
            mark_seq: 1,
            slice_id: format!("slice-{attempt_id}"),
            model: "claude-sonnet-4-6".into(),
            protocol: "anthropic_messages".into(),
            opened_at_ms: 1_700_000_001_000,
            closed_at_ms: Some(1_700_000_002_500),
            terminal: AdoptedMarkTerminal::Completed {
                input_tokens: 18_500,
                output_tokens: 640,
                cost_micros: Some(55_000),
                delivered: true,
            },
        },
        NewAdoptedGatewayMark {
            gateway_generation: 7,
            mark_seq: 2,
            slice_id: format!("slice-{attempt_id}"),
            model: "claude-sonnet-4-6".into(),
            protocol: "anthropic_messages".into(),
            opened_at_ms: 1_700_000_003_000,
            closed_at_ms: Some(1_700_000_003_500),
            terminal: AdoptedMarkTerminal::Unknown {
                reason: "stream_cut".into(),
                delivered: false,
            },
        },
    ];

    let summary = db.adopt_gateway_marks(attempt_id, &batch).unwrap();
    assert_eq!(summary.inserted, 2);
    assert_eq!(summary.already_present, 0);
    assert_eq!(summary.total_attempt_marks, 2);
    assert!(summary.any_delivered);
    assert!(summary.any_unknown);
    assert_eq!(summary.total_input_tokens, 18_500);
    assert_eq!(summary.total_output_tokens, 640);

    // Read back through a SECOND read-only SQLite connection (independent observer).
    let ro = Connection::open_with_flags(&db_path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let (count, sum_in): (i64, i64) = ro
        .query_row(
            "SELECT COUNT(*), SUM(COALESCE(input_tokens, 0)) FROM adopted_gateway_marks WHERE execution_id = ?1",
            [exec_id.to_bytes().as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(count, 2);
    assert_eq!(sum_in, 18_500);

    // Re-delivering the exact same batch is idempotent (zero new rows).
    let replay = db.adopt_gateway_marks(attempt_id, &batch).unwrap();
    assert_eq!(replay.inserted, 0);
    assert_eq!(replay.already_present, 2);
    assert_eq!(replay.total_attempt_marks, 2);

    // Conflicting terminal for an already-adopted `(gateway_generation, mark_seq)`
    // refuses AND rolls back any new mark in the same batch.
    let conflicting_batch = vec![
        NewAdoptedGatewayMark {
            gateway_generation: 7,
            mark_seq: 3,
            slice_id: format!("slice-{attempt_id}"),
            model: "claude-sonnet-4-6".into(),
            protocol: "anthropic_messages".into(),
            opened_at_ms: 1_700_000_004_000,
            closed_at_ms: Some(1_700_000_004_100),
            terminal: AdoptedMarkTerminal::NotForwarded,
        },
        NewAdoptedGatewayMark {
            gateway_generation: 7,
            mark_seq: 1,
            slice_id: format!("slice-{attempt_id}"),
            model: "claude-sonnet-4-6".into(),
            protocol: "anthropic_messages".into(),
            opened_at_ms: 1_700_000_001_000,
            closed_at_ms: Some(1_700_000_002_500),
            terminal: AdoptedMarkTerminal::Rejected { delivered: false },
        },
    ];
    let err = db
        .adopt_gateway_marks(attempt_id, &conflicting_batch)
        .expect_err("conflicting mark terminal must be refused");
    assert!(matches!(err, KataError::Internal(_)), "{err:?}");
    assert!(err.to_string().contains("gateway_mark_conflict"), "{err}");

    // Rollback verified externally: mark_seq=3 was NOT inserted.
    let after_conflict = db.adopted_gateway_marks(attempt_id).unwrap();
    assert_eq!(after_conflict.len(), 2);
    assert_eq!(after_conflict[0].mark_seq, 1);
    assert_eq!(after_conflict[1].mark_seq, 2);
}

#[test]
fn gateway_mark_adoption_refuses_unknown_attempt() {
    let dir = tempfile::tempdir().unwrap();
    let db = OperationalDb::open(dir.path().join("operational.db")).unwrap();
    let err = db
        .adopt_gateway_marks(Ulid::new(), &[])
        .expect_err("unknown attempt must be refused");
    assert!(matches!(err, KataError::Validation(_)), "{err:?}");
}
