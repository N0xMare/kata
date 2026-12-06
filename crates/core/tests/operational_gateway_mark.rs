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
                cache_read_tokens: 0,
                cache_creation_tokens: 0,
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

#[test]
fn control_plane_meta_and_lapsed_incarnations_persist_across_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("operational.db");

    let (gen1, restored_gen) = {
        let db = OperationalDb::open(&path).unwrap();
        assert_eq!(db.control_plane_meta().unwrap(), None);

        let boot1 = db.advance_control_incarnation_on_boot().unwrap();
        assert!(boot1.control_generation >= 1);
        assert_eq!(boot1.control_incarnation, 1);
        assert_eq!(boot1.restored_at_ms, None);

        let boot2 = db.advance_control_incarnation_on_boot().unwrap();
        assert_eq!(boot2.control_generation, boot1.control_generation);
        assert_eq!(boot2.control_incarnation, 2);

        db.mark_node_incarnation_lapsed("node-a", 1, 5, 1_700_000_000_000)
            .unwrap();
        assert!(db.is_node_incarnation_lapsed("node-a", 1, 5).unwrap());
        assert!(!db.is_node_incarnation_lapsed("node-a", 1, 6).unwrap());

        let restored = db
            .mint_restored_control_generation(1_700_000_009_000)
            .unwrap();
        assert_ne!(restored.control_generation, boot1.control_generation);
        assert_eq!(restored.control_incarnation, 1);
        assert_eq!(restored.restored_at_ms, Some(1_700_000_009_000));
        (boot1.control_generation, restored.control_generation)
    };

    // External observer via a second read-only handle confirms durable commit.
    let ro =
        rusqlite::Connection::open_with_flags(&path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap();
    let (stored_gen, stored_inc, stored_restored): (i64, i64, Option<i64>) = ro
        .query_row(
            "SELECT control_generation, control_incarnation, restored_at_ms FROM control_plane_meta WHERE id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_ne!(u64::try_from(stored_gen).unwrap(), gen1);
    assert_eq!(u64::try_from(stored_gen).unwrap(), restored_gen);
    assert_eq!(stored_inc, 1);
    assert_eq!(stored_restored, Some(1_700_000_009_000));

    let db2 = OperationalDb::open(&path).unwrap();
    assert!(db2.is_node_incarnation_lapsed("node-a", 1, 5).unwrap());
    db2.clear_restored_hold_marker().unwrap();
    assert_eq!(
        db2.control_plane_meta().unwrap().unwrap().restored_at_ms,
        None
    );
}

#[test]
fn gateway_slice_escrow_sibling_wait_return_and_durable_freeze_survive_reopen() {
    use kata_core::{
        EscrowSliceOutcome, EscrowSliceRequest, GatewayScopeSpec, GatewaySliceStatus,
        RefillEscrowOutcome,
    };

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("operational.db");
    let db = OperationalDb::open(&path).unwrap();
    let (execution_id, attempt_a) = setup_attempt(&db);
    let attempt_b = Ulid::new();
    let occ_b = OccurrenceRef::new(
        kata_types::workflow::ExecutionId(execution_id),
        ContentHash::new([0x11; 32]),
        OperationContractId(ContentHash::new([0x44; 32])),
        OperationPath(vec![1]),
    );
    db.claim_attempt(
        execution_id,
        attempt_b,
        &AttemptClaimSpec {
            stage_id: "draft-b".into(),
            assignment_json: br#"{"capsule":{"stage":"draft-b"}}"#.to_vec(),
            initial_state: "pending".into(),
            run_ordinal: 0,
            worker_id: None,
            occurrence: OccurrenceBinding::new(occ_b, None, None),
        },
    )
    .unwrap();

    let scope = GatewayScopeSpec {
        scope_id: format!("exec:{execution_id}"),
        token_limit: Some(200),
        cost_limit_micros: Some(1_000),
    };
    let future_deadline = i64::MAX / 2;

    // Slice A escrows 100 tokens / 500 micro-USD.
    let EscrowSliceOutcome::Escrowed(slice_a) = db
        .escrow_gateway_slice(&EscrowSliceRequest {
            slice_id: "slice-a".into(),
            execution_id,
            attempt_id: attempt_a,
            node_id: "node-1".into(),
            node_public_key_hex: "aa".repeat(32),
            node_incarnation: 2,
            protocol: "anthropic_messages".into(),
            login_mode: "api_key".into(),
            scopes: vec![scope.clone()],
            desired_chunk_tokens: 100,
            desired_chunk_cost_micros: 500,
            deadline_unix_ms: future_deadline,
        })
        .unwrap()
    else {
        panic!("expected slice A escrowed");
    };
    assert_eq!(slice_a.grant_tokens, Some(100));
    assert_eq!(slice_a.grant_cost_micros, Some(500));
    db.confirm_gateway_slice_open("slice-a", 1).unwrap();

    // Slice B escrows the remaining 100 tokens / 500 micro-USD (remainder now 0).
    let EscrowSliceOutcome::Escrowed(slice_b) = db
        .escrow_gateway_slice(&EscrowSliceRequest {
            slice_id: "slice-b".into(),
            execution_id,
            attempt_id: attempt_b,
            node_id: "node-1".into(),
            node_public_key_hex: "aa".repeat(32),
            node_incarnation: 2,
            protocol: "anthropic_messages".into(),
            login_mode: "api_key".into(),
            scopes: vec![scope.clone()],
            desired_chunk_tokens: 100,
            desired_chunk_cost_micros: 500,
            deadline_unix_ms: future_deadline,
        })
        .unwrap()
    else {
        panic!("expected slice B escrowed");
    };
    assert_eq!(slice_b.grant_tokens, Some(100));
    db.confirm_gateway_slice_open("slice-b", 1).unwrap();

    // Slice A asks for a refill while B still holds 100 escrowed -> WaitForSibling!
    let wait = db
        .escrow_gateway_slice_refill("slice-a", "node-1", 2, 50, 250)
        .unwrap();
    assert!(
        matches!(wait, RefillEscrowOutcome::WaitForSibling { .. }),
        "{wait:?}"
    );

    // Slice B closes having spent only 40 tokens / 200 micro-USD -> returns 60 tokens / 300 micro-USD!
    let revoking_b = db.begin_gateway_slice_revoke(attempt_b).unwrap().unwrap();
    assert_eq!(revoking_b.status, GatewaySliceStatus::Revoking);
    assert_eq!(db.owed_gateway_slice_revokes().unwrap().len(), 1);
    let close_b = db
        .complete_gateway_slice_close(attempt_b, "slice-b", 1, &[], 40, 200, false)
        .unwrap();
    assert!(close_b.escrow_returned);
    assert!(db.owed_gateway_slice_revokes().unwrap().is_empty());

    // Now Slice A's refill succeeds from the returned 60 tokens / 300 micro-USD!
    let granted = db
        .escrow_gateway_slice_refill("slice-a", "node-1", 2, 100, 500)
        .unwrap();
    assert_eq!(
        granted,
        RefillEscrowOutcome::Granted {
            added_tokens: 60,
            added_cost_micros: 300,
            new_grant_tokens: Some(160),
            new_grant_cost_micros: Some(800),
        }
    );

    // Next refill has 0 remainder and NO siblings holding escrow -> Exhausted!
    let exhausted = db
        .escrow_gateway_slice_refill("slice-a", "node-1", 2, 50, 250)
        .unwrap();
    assert!(
        matches!(exhausted, RefillEscrowOutcome::Exhausted { .. }),
        "{exhausted:?}"
    );

    // Marking slice A unclosed freezes the scope durably across reopen (`unclosed_in_memory` guard).
    db.mark_gateway_slice_unclosed("slice-a", "gateway_timeout_past_G")
        .unwrap();
    drop(db);

    let db2 = OperationalDb::open(&path).unwrap();
    let scopes = db2
        .gateway_budget_scopes_for_execution(execution_id)
        .unwrap();
    assert_eq!(scopes.len(), 1);
    assert_eq!(
        scopes[0].frozen_reason.as_deref(),
        Some("gateway_timeout_past_G")
    );
    let owed = db2.owed_gateway_slice_revokes().unwrap();
    assert_eq!(owed.len(), 1);
    assert_eq!(owed[0].slice_id, "slice-a");
    assert_eq!(owed[0].status, GatewaySliceStatus::Unclosed);
}

#[test]
fn gateway_slice_unknown_close_retains_escrow_generation_jump_freezes_and_rollback_works() {
    use kata_core::operational::{
        EscrowSliceOutcome, EscrowSliceRequest, GatewayScopeSpec, GatewaySliceStatus,
        RefillEscrowOutcome,
    };
    let dir = tempfile::tempdir().unwrap();
    let db = OperationalDb::open(dir.path().join("operational.db")).unwrap();

    let (execution_id, attempt_a) = setup_attempt(&db);
    let scope = GatewayScopeSpec {
        scope_id: format!("exec:{execution_id}"),
        token_limit: Some(1_000),
        cost_limit_micros: Some(5_000),
    };

    // Escrow slice-a (400 tokens, 2_000 micros) and confirm open on gen=10.
    let esc_a = db
        .escrow_gateway_slice(&EscrowSliceRequest {
            slice_id: "slice-unk".into(),
            execution_id,
            attempt_id: attempt_a,
            node_id: "node-1".into(),
            node_public_key_hex: "aa".repeat(32),
            node_incarnation: 1,
            protocol: "anthropic_messages".into(),
            login_mode: "api_key".into(),
            scopes: vec![scope.clone()],
            desired_chunk_tokens: 400,
            desired_chunk_cost_micros: 2_000,
            deadline_unix_ms: i64::MAX,
        })
        .unwrap();
    assert!(matches!(esc_a, EscrowSliceOutcome::Escrowed(_)));
    assert!(db.confirm_gateway_slice_open("slice-unk", 10).unwrap());

    // Refill +100 tokens / +500 micros, then roll back (simulating gateway InvalidRequest).
    let refill = db
        .escrow_gateway_slice_refill("slice-unk", "node-1", 1, 100, 500)
        .unwrap();
    assert_eq!(
        refill,
        RefillEscrowOutcome::Granted {
            added_tokens: 100,
            added_cost_micros: 500,
            new_grant_tokens: Some(500),
            new_grant_cost_micros: Some(2_500),
        }
    );
    assert!(
        db.rollback_gateway_slice_refill("slice-unk", 100, 500)
            .unwrap()
    );
    let scopes = db
        .gateway_budget_scopes_for_execution(execution_id)
        .unwrap();
    assert_eq!(scopes[0].tokens_escrowed, 400);
    assert_eq!(scopes[0].cost_escrowed_micros, 2_000);

    // Close slice-unk with `has_unknown_usage = true` and spent=100 tokens / 400 micros:
    // unspent escrow (300 tokens / 1_600 micros) MUST remain locked (`SliceBudget.tla` L295)
    // and scope MUST be frozen.
    let close = db
        .complete_gateway_slice_close(attempt_a, "slice-unk", 10, &[], 100, 400, true)
        .unwrap();
    assert!(!close.escrow_returned);
    let scopes = db
        .gateway_budget_scopes_for_execution(execution_id)
        .unwrap();
    assert_eq!(scopes[0].tokens_spent, 100);
    assert_eq!(scopes[0].tokens_escrowed, 300);
    assert_eq!(scopes[0].cost_spent_micros, 400);
    assert_eq!(scopes[0].cost_escrowed_micros, 1_600);
    assert!(scopes[0].frozen_reason.is_some());

    // Separate execution: open slice-gen on gen=10, then observe gateway generation jump to 11.
    let (exec_gen, att_gen) = setup_attempt(&db);
    let attempt_b = Ulid::new();
    let occ_b = OccurrenceRef::new(
        kata_types::workflow::ExecutionId(exec_gen),
        ContentHash::new([0x11; 32]),
        OperationContractId(ContentHash::new([0x45; 32])),
        OperationPath(vec![1]),
    );
    db.claim_attempt(
        exec_gen,
        attempt_b,
        &AttemptClaimSpec {
            stage_id: "draft-gen-b".into(),
            assignment_json: br#"{"capsule":{"stage":"draft-gen-b"}}"#.to_vec(),
            initial_state: "pending".into(),
            run_ordinal: 0,
            worker_id: None,
            occurrence: OccurrenceBinding::new(occ_b, None, None),
        },
    )
    .unwrap();
    let scope_gen = GatewayScopeSpec {
        scope_id: format!("exec:{exec_gen}"),
        token_limit: Some(1_000),
        cost_limit_micros: None,
    };
    let esc_gen = db
        .escrow_gateway_slice(&EscrowSliceRequest {
            slice_id: "slice-gen-1".into(),
            execution_id: exec_gen,
            attempt_id: att_gen,
            node_id: "node-1".into(),
            node_public_key_hex: "aa".repeat(32),
            node_incarnation: 1,
            protocol: "anthropic_messages".into(),
            login_mode: "api_key".into(),
            scopes: vec![scope_gen.clone()],
            desired_chunk_tokens: 200,
            desired_chunk_cost_micros: 0,
            deadline_unix_ms: i64::MAX,
        })
        .unwrap();
    assert!(matches!(esc_gen, EscrowSliceOutcome::Escrowed(_)));
    assert!(db.confirm_gateway_slice_open("slice-gen-1", 10).unwrap());

    // Pending sibling in the SAME scope tries to confirm open on gen=11:
    // `confirm_gateway_slice_open` atomically marks slice-gen-1 `lost`, freezes `exec_gen`,
    // and returns `Ok(false)` so the sibling is NOT opened!
    let esc_sib = db
        .escrow_gateway_slice(&EscrowSliceRequest {
            slice_id: "slice-gen-2".into(),
            execution_id: exec_gen,
            attempt_id: attempt_b,
            node_id: "node-1".into(),
            node_public_key_hex: "aa".repeat(32),
            node_incarnation: 1,
            protocol: "anthropic_messages".into(),
            login_mode: "api_key".into(),
            scopes: vec![scope_gen],
            desired_chunk_tokens: 200,
            desired_chunk_cost_micros: 0,
            deadline_unix_ms: i64::MAX,
        })
        .unwrap();
    assert!(matches!(esc_sib, EscrowSliceOutcome::Escrowed(_)));
    assert!(
        !db.confirm_gateway_slice_open("slice-gen-2", 11).unwrap(),
        "confirm_open must refuse once generation jump freezes enclosing scope"
    );
    assert_eq!(
        db.gateway_slice_by_id("slice-gen-1")
            .unwrap()
            .unwrap()
            .status,
        GatewaySliceStatus::Lost
    );
    let gen_scopes = db.gateway_budget_scopes_for_execution(exec_gen).unwrap();
    assert!(
        gen_scopes[0]
            .frozen_reason
            .as_deref()
            .is_some_and(|r| r.contains("gateway_generation_changed:10->11")),
        "expected generation jump freeze reason, got {:?}",
        gen_scopes[0].frozen_reason
    );
    // Late `complete_gateway_slice_close` on a `Lost` slice must NOT unfreeze or flip status.
    let lost_close = db
        .complete_gateway_slice_close(att_gen, "slice-gen-1", 10, &[], 0, 0, false)
        .unwrap();
    assert!(!lost_close.escrow_returned);
    assert_eq!(
        db.gateway_slice_by_id("slice-gen-1")
            .unwrap()
            .unwrap()
            .status,
        GatewaySliceStatus::Lost
    );
}
