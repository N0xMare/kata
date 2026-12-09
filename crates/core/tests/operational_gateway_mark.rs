//! External-observer tests for durable Model Gateway mark adoption in
//! `operational.db` (schema 50, ADR 0002 + ADR 0003 §5).

use kata_core::operational::{
    AdoptedMarkTerminal, AttemptClaimSpec, AttemptLifecycle, ExecutionSubmissionPrincipal,
    InvocationKind, InvocationRecord, NewAdoptedGatewayMark, OccurrenceBinding, OperationalDb,
    ProgramRecord, SubmitOutcome,
};
use kata_types::error::KataError;
use kata_types::execution_contract::{OccurrenceRef, OperationContractId, OperationPath};
use kata_types::identity_algebra::AdmissionDigest;
use kata_types::primitives::ContentHash;
use rusqlite::{Connection, OpenFlags};
use ulid::Ulid;

fn setup_attempt(db: &OperationalDb) -> (Ulid, Ulid) {
    setup_attempt_with_principal(db, None)
}

fn setup_attempt_with_principal(
    db: &OperationalDb,
    principal: Option<&ExecutionSubmissionPrincipal>,
) -> (Ulid, Ulid) {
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
    match db
        .submit_execution_with_principal(exec_id, &program, &invocation, principal)
        .unwrap()
    {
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
            gateway_id: "gw-primary".into(),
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
            gateway_id: "gw-primary".into(),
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
            gateway_id: "gw-primary".into(),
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
            gateway_id: "gw-primary".into(),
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
            gateway_id: "gw-primary".into(),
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
            gateway_id: "gw-primary".into(),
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
            gateway_id: "gw-primary".into(),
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
            gateway_id: "gw-primary".into(),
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
            gateway_id: "gw-primary".into(),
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

#[test]
fn two_gateways_at_different_generations_isolate_slices_and_marks_without_false_freeze() {
    use kata_core::operational::{
        EscrowSliceOutcome, EscrowSliceRequest, GatewayScopeSpec, GatewaySliceStatus,
    };

    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("operational.db");
    let db = OperationalDb::open(&db_path).unwrap();

    let (exec_a, att_a) = setup_attempt(&db);
    let (exec_b, att_b) = setup_attempt(&db);

    // Open slice on gateway_a at gen=5.
    let esc_a = db
        .escrow_gateway_slice(&EscrowSliceRequest {
            slice_id: "slice-gw-a".into(),
            execution_id: exec_a,
            attempt_id: att_a,
            node_id: "node-1".into(),
            node_public_key_hex: "aa".repeat(32),
            node_incarnation: 1,
            gateway_id: "gateway_a".into(),
            protocol: "anthropic_messages".into(),
            login_mode: "api_key".into(),
            scopes: vec![GatewayScopeSpec {
                scope_id: format!("exec:{exec_a}"),
                token_limit: Some(1_000),
                cost_limit_micros: None,
            }],
            desired_chunk_tokens: 200,
            desired_chunk_cost_micros: 0,
            deadline_unix_ms: i64::MAX,
        })
        .unwrap();
    assert!(matches!(esc_a, EscrowSliceOutcome::Escrowed(_)));
    assert!(db.confirm_gateway_slice_open("slice-gw-a", 5).unwrap());

    // Open slice on gateway_b at gen=1 simultaneously: MUST NOT freeze gateway_a!
    let esc_b = db
        .escrow_gateway_slice(&EscrowSliceRequest {
            slice_id: "slice-gw-b".into(),
            execution_id: exec_b,
            attempt_id: att_b,
            node_id: "node-1".into(),
            node_public_key_hex: "aa".repeat(32),
            node_incarnation: 1,
            gateway_id: "gateway_b".into(),
            protocol: "anthropic_messages".into(),
            login_mode: "claude_oauth".into(),
            scopes: vec![GatewayScopeSpec {
                scope_id: format!("exec:{exec_b}"),
                token_limit: Some(1_000),
                cost_limit_micros: None,
            }],
            desired_chunk_tokens: 200,
            desired_chunk_cost_micros: 0,
            deadline_unix_ms: i64::MAX,
        })
        .unwrap();
    assert!(matches!(esc_b, EscrowSliceOutcome::Escrowed(_)));
    assert!(db.confirm_gateway_slice_open("slice-gw-b", 1).unwrap());

    // Reconciling gateway_b at gen=1 and gateway_a at gen=5 leaves BOTH open and unfrozen.
    assert_eq!(db.reconcile_gateway_generation("gateway_b", 1).unwrap(), 0);
    assert_eq!(db.reconcile_gateway_generation("gateway_a", 5).unwrap(), 0);
    assert_eq!(
        db.gateway_slice_by_id("slice-gw-a")
            .unwrap()
            .unwrap()
            .status,
        GatewaySliceStatus::Open
    );
    assert_eq!(
        db.gateway_slice_by_id("slice-gw-b")
            .unwrap()
            .unwrap()
            .status,
        GatewaySliceStatus::Open
    );
    assert!(
        db.gateway_budget_scopes_for_execution(exec_a).unwrap()[0]
            .frozen_reason
            .is_none()
    );
    assert!(
        db.gateway_budget_scopes_for_execution(exec_b).unwrap()[0]
            .frozen_reason
            .is_none()
    );

    // Adopt marks with the SAME `(gateway_generation = 1, mark_seq = 1)` from BOTH gateways:
    // `(gateway_id, gateway_generation, mark_seq)` prevents any false collision!
    let mark_a = NewAdoptedGatewayMark {
        gateway_id: "gateway_a".into(),
        gateway_generation: 1,
        mark_seq: 1,
        slice_id: "slice-gw-a".into(),
        model: "claude-sonnet-4-6".into(),
        protocol: "anthropic_messages".into(),
        opened_at_ms: 1_700_000_001_000,
        closed_at_ms: Some(1_700_000_001_100),
        terminal: AdoptedMarkTerminal::Completed {
            input_tokens: 100,
            output_tokens: 20,
            cache_read_tokens: 0,
            cache_creation_tokens: 0,
            cost_micros: Some(500),
            delivered: true,
        },
    };
    let mark_b = NewAdoptedGatewayMark {
        gateway_id: "gateway_b".into(),
        gateway_generation: 1,
        mark_seq: 1,
        slice_id: "slice-gw-b".into(),
        model: "claude-sonnet-4-6".into(),
        protocol: "anthropic_messages".into(),
        opened_at_ms: 1_700_000_002_000,
        closed_at_ms: Some(1_700_000_002_100),
        terminal: AdoptedMarkTerminal::Rejected { delivered: false },
    };
    assert_eq!(
        db.adopt_gateway_marks(att_a, &[mark_a]).unwrap().inserted,
        1
    );
    assert_eq!(
        db.adopt_gateway_marks(att_b, &[mark_b]).unwrap().inserted,
        1
    );

    // Generation jump on gateway_a (5 -> 6) marks ONLY slice-gw-a lost; slice-gw-b stays Open!
    assert_eq!(db.reconcile_gateway_generation("gateway_a", 6).unwrap(), 1);
    assert_eq!(
        db.gateway_slice_by_id("slice-gw-a")
            .unwrap()
            .unwrap()
            .status,
        GatewaySliceStatus::Lost
    );
    assert_eq!(
        db.gateway_slice_by_id("slice-gw-b")
            .unwrap()
            .unwrap()
            .status,
        GatewaySliceStatus::Open
    );
    assert!(
        db.gateway_budget_scopes_for_execution(exec_a).unwrap()[0]
            .frozen_reason
            .is_some()
    );
    assert!(
        db.gateway_budget_scopes_for_execution(exec_b).unwrap()[0]
            .frozen_reason
            .is_none()
    );
}

#[test]
fn principal_spend_cap_scope_enforces_atomic_escrow_across_two_executions() {
    use kata_core::operational::{EscrowSliceOutcome, EscrowSliceRequest, GatewayScopeSpec};

    let dir = tempfile::tempdir().unwrap();
    let db = OperationalDb::open(dir.path().join("operational.db")).unwrap();

    let alice = ExecutionSubmissionPrincipal {
        submitted_by: "alice".to_owned(),
        spend_cap_micros: Some(1_000),
    };
    let (exec_1, att_1) = setup_attempt_with_principal(&db, Some(&alice));
    let (exec_2, att_2) = setup_attempt_with_principal(&db, Some(&alice));
    let (exec_3, att_3) = setup_attempt_with_principal(&db, Some(&alice));

    assert_eq!(
        db.execution_submission_principal(exec_1).unwrap(),
        Some(("alice".to_owned(), Some(1_000)))
    );
    assert_eq!(
        db.execution_submission_principal(exec_2).unwrap(),
        Some(("alice".to_owned(), Some(1_000)))
    );

    let principal_scope = GatewayScopeSpec {
        scope_id: "principal:alice".into(),
        token_limit: None,
        cost_limit_micros: Some(1_000),
    };

    // Execution 1 escrows 700 micro-USD under `principal:alice` and spends all 700.
    let EscrowSliceOutcome::Escrowed(s1) = db
        .escrow_gateway_slice(&EscrowSliceRequest {
            slice_id: "slice-p1".into(),
            execution_id: exec_1,
            attempt_id: att_1,
            node_id: "node-1".into(),
            node_public_key_hex: "aa".repeat(32),
            node_incarnation: 1,
            gateway_id: "gw-api".into(),
            protocol: "anthropic_messages".into(),
            login_mode: "api_key".into(),
            scopes: vec![
                GatewayScopeSpec {
                    scope_id: format!("exec:{exec_1}"),
                    token_limit: None,
                    cost_limit_micros: Some(5_000),
                },
                principal_scope.clone(),
            ],
            desired_chunk_tokens: 0,
            desired_chunk_cost_micros: 700,
            deadline_unix_ms: i64::MAX,
        })
        .unwrap()
    else {
        panic!("exec 1 must escrow");
    };
    assert_eq!(s1.grant_cost_micros, Some(700));
    assert!(db.confirm_gateway_slice_open("slice-p1", 1).unwrap());
    db.complete_gateway_slice_close(att_1, "slice-p1", 1, &[], 0, 700, false)
        .unwrap();

    // Execution 2 asks for 700 micro-USD, but `principal:alice` only has 300 left -> clamped to 300!
    let EscrowSliceOutcome::Escrowed(s2) = db
        .escrow_gateway_slice(&EscrowSliceRequest {
            slice_id: "slice-p2".into(),
            execution_id: exec_2,
            attempt_id: att_2,
            node_id: "node-1".into(),
            node_public_key_hex: "aa".repeat(32),
            node_incarnation: 1,
            gateway_id: "gw-api".into(),
            protocol: "anthropic_messages".into(),
            login_mode: "api_key".into(),
            scopes: vec![
                GatewayScopeSpec {
                    scope_id: format!("exec:{exec_2}"),
                    token_limit: None,
                    cost_limit_micros: Some(5_000),
                },
                principal_scope.clone(),
            ],
            desired_chunk_tokens: 0,
            desired_chunk_cost_micros: 700,
            deadline_unix_ms: i64::MAX,
        })
        .unwrap()
    else {
        panic!("exec 2 must escrow remaining 300");
    };
    assert_eq!(s2.grant_cost_micros, Some(300));
    assert!(db.confirm_gateway_slice_open("slice-p2", 1).unwrap());
    db.complete_gateway_slice_close(att_2, "slice-p2", 1, &[], 0, 300, false)
        .unwrap();

    // Execution 3 by `alice` has 0 remainder -> BoundExhausted on `principal:alice`!
    let esc_3 = db
        .escrow_gateway_slice(&EscrowSliceRequest {
            slice_id: "slice-p3".into(),
            execution_id: exec_3,
            attempt_id: att_3,
            node_id: "node-1".into(),
            node_public_key_hex: "aa".repeat(32),
            node_incarnation: 1,
            gateway_id: "gw-api".into(),
            protocol: "anthropic_messages".into(),
            login_mode: "api_key".into(),
            scopes: vec![
                GatewayScopeSpec {
                    scope_id: format!("exec:{exec_3}"),
                    token_limit: None,
                    cost_limit_micros: Some(5_000),
                },
                principal_scope,
            ],
            desired_chunk_tokens: 0,
            desired_chunk_cost_micros: 100,
            deadline_unix_ms: i64::MAX,
        })
        .unwrap();
    assert_eq!(
        esc_3,
        EscrowSliceOutcome::BoundExhausted {
            scope_id: "principal:alice".into(),
            siblings_hold_escrow: false,
        }
    );
}

#[test]
fn api_audit_log_persists_truncates_and_filters_across_reopen() {
    use kata_core::operational::{ApiAuditQuery, MAX_API_AUDIT_DETAIL_BYTES, NewApiAuditEntry};

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("operational.db");
    {
        let db = OperationalDb::open(&path).unwrap();
        let long_detail = "é".repeat(400); // 800 UTF-8 bytes
        let seq1 = db
            .append_api_audit_entry(&NewApiAuditEntry {
                at_ms: 1_700_000_001_000,
                principal: "alice".into(),
                scope: "submitter".into(),
                method: "POST".into(),
                route_template: "/api/v1/executions".into(),
                target_id: Some("01JEXEC".into()),
                status_code: 202,
                decision: "allow".into(),
                detail: long_detail,
            })
            .unwrap();
        let seq2 = db
            .append_api_audit_entry(&NewApiAuditEntry {
                at_ms: 1_700_000_002_000,
                principal: "bob".into(),
                scope: "viewer".into(),
                method: "GET".into(),
                route_template: "/api/v1/audit".into(),
                target_id: None,
                status_code: 403,
                decision: "deny".into(),
                detail: "insufficient scope".into(),
            })
            .unwrap();
        assert!(seq2 > seq1);
    }

    // Reopen and independently read via OperationalDb + raw SQLite handle.
    let db = OperationalDb::open(&path).unwrap();
    let all = db.query_api_audit_log(&ApiAuditQuery::default()).unwrap();
    assert_eq!(all.len(), 2);
    assert_eq!(all[0].principal, "bob");
    assert_eq!(all[0].status_code, 403);
    assert_eq!(all[1].principal, "alice");
    assert!(all[1].detail.len() <= MAX_API_AUDIT_DETAIL_BYTES);

    let filtered = db
        .query_api_audit_log(&ApiAuditQuery {
            principal: Some("alice".into()),
            method: Some("post".into()),
            since_ms: Some(1_700_000_000_500),
            limit: Some(10),
            offset: Some(0),
        })
        .unwrap();
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].target_id.as_deref(), Some("01JEXEC"));

    let ro = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let raw_count: i64 = ro
        .query_row("SELECT COUNT(*) FROM api_audit_log", [], |r| r.get(0))
        .unwrap();
    assert_eq!(raw_count, 2);
}

#[test]
fn submit_execution_with_principal_is_atomic_converges_and_refuses_conflicts() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("operational.db");
    let db = OperationalDb::open(&path).unwrap();

    let program = ProgramRecord {
        program_hash: ContentHash::new([0x31; 32]),
        schema_version: 11,
        program_json: br#"{"schema_version":11}"#.to_vec(),
    };
    let invocation = InvocationRecord {
        schema_version: 3,
        kind: InvocationKind::Workflow,
        admission_digest: AdmissionDigest(ContentHash::new([0x32; 32])),
        invocation_json: br#"{"schema_version":3}"#.to_vec(),
    };

    // Blank / untrimmed principal fails before inserting any row.
    for bad in ["", "  ", " alice", "alice "] {
        let exec = Ulid::new();
        let err = db
            .submit_execution_with_principal(
                exec,
                &program,
                &invocation,
                Some(&ExecutionSubmissionPrincipal {
                    submitted_by: bad.to_owned(),
                    spend_cap_micros: Some(1_000),
                }),
            )
            .expect_err("blank or untrimmed submitted_by must fail");
        assert!(matches!(err, KataError::Validation(_)), "got {err:?}");
        assert!(
            db.execution_lifecycle(exec).unwrap().is_none(),
            "failed submission must leave no lifecycle row"
        );
    }

    // Overflowing spend cap fails before inserting any row.
    let overflow_exec = Ulid::new();
    let err = db
        .submit_execution_with_principal(
            overflow_exec,
            &program,
            &invocation,
            Some(&ExecutionSubmissionPrincipal {
                submitted_by: "alice".to_owned(),
                spend_cap_micros: Some(u64::MAX),
            }),
        )
        .expect_err("spend cap > i64::MAX must fail");
    assert!(matches!(err, KataError::Validation(_)), "got {err:?}");
    assert!(db.execution_lifecycle(overflow_exec).unwrap().is_none());

    // Valid atomic submit persists principal immediately and converges idempotently.
    let exec = Ulid::new();
    let alice = ExecutionSubmissionPrincipal {
        submitted_by: "alice".to_owned(),
        spend_cap_micros: Some(500_000),
    };
    assert!(matches!(
        db.submit_execution_with_principal(exec, &program, &invocation, Some(&alice))
            .unwrap(),
        SubmitOutcome::Submitted { .. }
    ));
    assert!(matches!(
        db.submit_execution_with_principal(exec, &program, &invocation, Some(&alice))
            .unwrap(),
        SubmitOutcome::AlreadySubmitted
    ));

    // Re-presenting the same execution with a divergent principal/cap refuses.
    let err = db
        .submit_execution_with_principal(exec, &program, &invocation, None)
        .expect_err("re-submitting without original principal must refuse");
    assert!(matches!(err, KataError::Validation(_)), "got {err:?}");

    // Independent read-only SQLite verification.
    let ro = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let (state, who, cap): (String, Option<String>, Option<i64>) = ro
        .query_row(
            "SELECT state, submitted_by, principal_spend_cap_micros
               FROM execution_lifecycle WHERE execution_id = ?1",
            [exec.to_bytes().as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(state, "admitting");
    assert_eq!(who.as_deref(), Some("alice"));
    assert_eq!(cap, Some(500_000));
}
