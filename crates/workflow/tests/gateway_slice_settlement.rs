//! External-observer proofs for ADR 0003 §5 (`SliceBudget.tla` & `LeaseOrder.tla`)
//! pre-settlement Model Gateway slice close:
//!
//! 1. Pre-settlement close runs BEFORE the attempt's terminal transition commits
//!    (and marks are durably adopted in `adopted_gateway_marks` before settlement).
//! 2. Unreported attempt + 0 delivered marks -> `ProvenNotPerformed` (`NotPerformedIsSound`).
//! 3. Unreported attempt + `Unknown { delivered: false }` -> `ProvenNotPerformed`
//!    with `Unavailable` charge, NEVER zero (`ChargeNeverZeroForUnknown`).
//! 4. Unreported attempt + delivered mark -> `ProvenAmbiguous` + authoritative
//!    gateway wire usage.
//! 5. Past-`G` (`TimedOutUnclosed`) or `Lost` (`AttemptFenced`):
//!    - Unreported attempt -> `ProvenAmbiguous` + `Unavailable` charge (`PastGAmbiguousOnlyUnreported`).
//!    - Reported worker outcome (`Failed`) -> KEPT as reported outcome + `Unavailable` charge (`PastGKeepsReportedOutcome`).
//! 6. Late clean `SliceClosed` after `unclosed` returns unspent escrow, unfreezes
//!    the enclosing scope, and leaves the already-committed verdict/charge intact.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use kata_core::ledger::InFlightLedger;
use kata_core::operational::{
    AdoptedMarkTerminal, AttemptClaimSpec, AttemptLifecycle, CommandSpec, EscrowSliceOutcome,
    EscrowSliceRequest, GatewayScopeSpec, GatewaySliceStatus, InvocationKind, InvocationRecord,
    NewAdoptedGatewayMark, OccurrenceBinding, OperationalDb, ProgramRecord, SubmitOutcome,
};
use kata_gateway_contract::SliceEffectVerdict;
use kata_transport::heartbeat::HeartbeatMonitor;
use kata_transport::types::{AttemptFence, WorkerMessage};
use kata_transport::{InProcessTransport, WorkerPoolSupervisor};
use kata_types::cache::TokenUsage;
use kata_types::effect::DeliveryFailureProvenance;
use kata_types::execution_contract::{OccurrenceRef, OperationContractId, OperationPath};
use kata_types::identity_algebra::AdmissionDigest;
use kata_types::metering::{MeteredCost, StageUsage};
use kata_types::primitives::ContentHash;
use kata_workflow::dispatcher::{Dispatcher, GatewaySliceCloseOutcome, GatewaySliceSettler};
use kata_workflow::execution_lifecycle::ExecutionLifecycleFace;
use kata_workflow::reactor::ResultReactor;
use rusqlite::{Connection, OpenFlags};
use smol_str::SmolStr;
use ulid::Ulid;

struct ScriptedSliceSettler {
    db: Arc<OperationalDb>,
    calls: Arc<AtomicUsize>,
    outcome: GatewaySliceCloseOutcome,
    marks_to_adopt: Vec<NewAdoptedGatewayMark>,
}

impl GatewaySliceSettler for ScriptedSliceSettler {
    fn close_before_settlement<'a>(
        &'a self,
        attempt_id: Ulid,
        _node_reported_outcome: bool,
        _reason: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = GatewaySliceCloseOutcome> + Send + 'a>>
    {
        let db = Arc::clone(&self.db);
        let calls = Arc::clone(&self.calls);
        let outcome = self.outcome.clone();
        let marks = self.marks_to_adopt.clone();
        Box::pin(async move {
            calls.fetch_add(1, Ordering::SeqCst);
            if !marks.is_empty() {
                db.adopt_gateway_marks(attempt_id, &marks)
                    .expect("adopt marks pre-settlement");
            }
            outcome
        })
    }
}

fn setup_dispatched_attempt(
    op_path: &std::path::Path,
    ledger_path: &std::path::Path,
) -> (Arc<OperationalDb>, Arc<InFlightLedger>, Ulid, Ulid) {
    let db = Arc::new(OperationalDb::open(op_path).unwrap());
    let ledger = InFlightLedger::open_at(ledger_path).unwrap();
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
    (db, ledger, exec_id, attempt_id)
}

fn read_terminal_transition_payload(
    op_path: &std::path::Path,
    attempt_id: Ulid,
) -> serde_json::Value {
    let ro = Connection::open_with_flags(op_path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let raw: Vec<u8> = ro
        .query_row(
            "SELECT payload_json FROM transitions
              WHERE attempt_id = ?1 AND resulting_state IN ('failed', 'cancelled', 'completed')
              ORDER BY seq DESC LIMIT 1",
            [attempt_id.to_bytes().as_slice()],
            |r| r.get(0),
        )
        .unwrap();
    serde_json::from_slice(&raw).unwrap()
}

#[tokio::test]
async fn unreported_zero_delivered_marks_proves_not_performed_and_adopts_before_commit() {
    let dir = tempfile::tempdir().unwrap();
    let op_path = dir.path().join("operational.db");
    let ledger_path = dir.path().join("ledger.db");
    let (db, ledger, _exec_id, attempt_id) = setup_dispatched_attempt(&op_path, &ledger_path);

    let calls = Arc::new(AtomicUsize::new(0));
    let settler = Arc::new(ScriptedSliceSettler {
        db: Arc::clone(&db),
        calls: Arc::clone(&calls),
        outcome: GatewaySliceCloseOutcome::Closed {
            verdict: SliceEffectVerdict::ProvenNotPerformed,
            has_unknown_usage: false,
            gateway_usage: StageUsage::unbilled(),
            total_marks: 1,
        },
        marks_to_adopt: vec![NewAdoptedGatewayMark {
            gateway_id: "gw-test".into(),
            gateway_generation: 7,
            mark_seq: 1,
            slice_id: format!("slice-{attempt_id}"),
            model: "claude-sonnet-4-6".into(),
            protocol: "anthropic_messages".into(),
            opened_at_ms: 1_700_000_010_000,
            closed_at_ms: Some(1_700_000_010_100),
            terminal: AdoptedMarkTerminal::Rejected { delivered: false },
        }],
    });

    let dispatcher = Dispatcher::new(
        Arc::new(WorkerPoolSupervisor::new()),
        Arc::new(HeartbeatMonitor::new(
            Duration::from_secs(1),
            Duration::from_secs(5),
        )),
        ledger,
    )
    .with_execution_lifecycle(ExecutionLifecycleFace::new(Arc::clone(&db)))
    .with_gateway_slice_settler(settler);

    let settled = dispatcher
        .settle_capsule_attempts_after_restart_async()
        .await
        .unwrap();
    assert_eq!(settled, vec![attempt_id]);
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // Immediately observable synchronously after settle returns (no background race).
    let ro = Connection::open_with_flags(&op_path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let mark_count: i64 = ro
        .query_row(
            "SELECT COUNT(*) FROM adopted_gateway_marks WHERE attempt_id = ?1",
            [attempt_id.to_bytes().as_slice()],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(mark_count, 1);

    let payload = read_terminal_transition_payload(&op_path, attempt_id);
    assert_eq!(payload["verdict"], "proven_not_performed");
    assert_eq!(
        payload["terminal_charge"]["token_usage"]["cost"]["quality"],
        "authoritative"
    );
    assert_eq!(
        payload["terminal_charge"]["token_usage"]["cost"]["micro_usd"],
        0
    );
}

#[tokio::test]
async fn undelivered_unknown_mark_proves_not_performed_but_never_charges_zero() {
    let dir = tempfile::tempdir().unwrap();
    let op_path = dir.path().join("operational.db");
    let ledger_path = dir.path().join("ledger.db");
    let (db, ledger, _exec_id, attempt_id) = setup_dispatched_attempt(&op_path, &ledger_path);

    let calls = Arc::new(AtomicUsize::new(0));
    let settler = Arc::new(ScriptedSliceSettler {
        db: Arc::clone(&db),
        calls: Arc::clone(&calls),
        outcome: GatewaySliceCloseOutcome::Closed {
            verdict: SliceEffectVerdict::ProvenNotPerformed,
            has_unknown_usage: true,
            // Even if a buggy caller handed unbilled, resolve_gateway_settlement
            // MUST enforce `ChargeNeverZeroForUnknown`!
            gateway_usage: StageUsage::unbilled(),
            total_marks: 1,
        },
        marks_to_adopt: vec![NewAdoptedGatewayMark {
            gateway_id: "gw-test".into(),
            gateway_generation: 9,
            mark_seq: 1,
            slice_id: format!("slice-{attempt_id}"),
            model: "claude-sonnet-4-6".into(),
            protocol: "anthropic_messages".into(),
            opened_at_ms: 1_700_000_012_000,
            closed_at_ms: Some(1_700_000_012_100),
            terminal: AdoptedMarkTerminal::Unknown {
                reason: "slice_revoked_cut".into(),
                delivered: false,
            },
        }],
    });

    let dispatcher = Dispatcher::new(
        Arc::new(WorkerPoolSupervisor::new()),
        Arc::new(HeartbeatMonitor::new(
            Duration::from_secs(1),
            Duration::from_secs(5),
        )),
        ledger,
    )
    .with_execution_lifecycle(ExecutionLifecycleFace::new(Arc::clone(&db)))
    .with_gateway_slice_settler(settler);

    let settled = dispatcher
        .settle_capsule_attempts_after_restart_async()
        .await
        .unwrap();
    assert_eq!(settled, vec![attempt_id]);

    let payload = read_terminal_transition_payload(&op_path, attempt_id);
    assert_eq!(payload["verdict"], "proven_not_performed");
    assert_eq!(
        payload["terminal_charge"]["token_usage"]["cost"]["quality"], "unavailable",
        "SliceBudget.tla::ChargeNeverZeroForUnknown: unknown mark must NEVER record $0"
    );
    assert!(payload["terminal_charge"]["token_usage"]["cost_micro_usd"].is_null());
}

#[tokio::test]
async fn unreported_delivered_mark_proves_ambiguous_with_authoritative_wire_usage() {
    let dir = tempfile::tempdir().unwrap();
    let op_path = dir.path().join("operational.db");
    let ledger_path = dir.path().join("ledger.db");
    let (db, ledger, _exec_id, attempt_id) = setup_dispatched_attempt(&op_path, &ledger_path);

    let wire_usage = StageUsage::metered(
        &TokenUsage {
            input: 4_200,
            output: 310,
            cache_read: 0,
            cache_write: 0,
        },
        MeteredCost::Authoritative { micro_usd: 14_000 },
        0,
    );
    let calls = Arc::new(AtomicUsize::new(0));
    let settler = Arc::new(ScriptedSliceSettler {
        db: Arc::clone(&db),
        calls: Arc::clone(&calls),
        outcome: GatewaySliceCloseOutcome::Closed {
            verdict: SliceEffectVerdict::ProvenAmbiguous,
            has_unknown_usage: false,
            gateway_usage: wire_usage,
            total_marks: 1,
        },
        marks_to_adopt: vec![NewAdoptedGatewayMark {
            gateway_id: "gw-test".into(),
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
        }],
    });

    let dispatcher = Dispatcher::new(
        Arc::new(WorkerPoolSupervisor::new()),
        Arc::new(HeartbeatMonitor::new(
            Duration::from_secs(1),
            Duration::from_secs(5),
        )),
        ledger,
    )
    .with_execution_lifecycle(ExecutionLifecycleFace::new(Arc::clone(&db)))
    .with_gateway_slice_settler(settler);

    let settled = dispatcher
        .settle_capsule_attempts_after_restart_async()
        .await
        .unwrap();
    assert_eq!(settled, vec![attempt_id]);

    let payload = read_terminal_transition_payload(&op_path, attempt_id);
    assert_eq!(payload["verdict"], "proven_ambiguous");
    assert_eq!(payload["terminal_charge"]["token_usage"]["input"], 4_200);
    assert_eq!(payload["terminal_charge"]["token_usage"]["output"], 310);
    assert_eq!(
        payload["terminal_charge"]["token_usage"]["cost_micro_usd"],
        14_000
    );
}

#[tokio::test]
async fn past_g_keeps_reported_worker_outcome_with_unknown_charge_and_settles_unreported_ambiguous()
{
    // Leg A: unreported attempt past G -> ProvenAmbiguous + Unavailable charge.
    let dir_a = tempfile::tempdir().unwrap();
    let op_a = dir_a.path().join("operational.db");
    let led_a = dir_a.path().join("ledger.db");
    let (db_a, ledger_a, _exec_a, att_a) = setup_dispatched_attempt(&op_a, &led_a);
    let settler_a = Arc::new(ScriptedSliceSettler {
        db: Arc::clone(&db_a),
        calls: Arc::new(AtomicUsize::new(0)),
        outcome: GatewaySliceCloseOutcome::TimedOutUnclosed {
            slice_id: format!("slice-{att_a}"),
            reason: "grace G elapsed".into(),
        },
        marks_to_adopt: Vec::new(),
    });
    let dispatcher_a = Dispatcher::new(
        Arc::new(WorkerPoolSupervisor::new()),
        Arc::new(HeartbeatMonitor::new(
            Duration::from_secs(1),
            Duration::from_secs(5),
        )),
        ledger_a,
    )
    .with_execution_lifecycle(ExecutionLifecycleFace::new(Arc::clone(&db_a)))
    .with_gateway_slice_settler(settler_a);
    let settled_a = dispatcher_a
        .settle_capsule_attempts_after_restart_async()
        .await
        .unwrap();
    assert_eq!(settled_a, vec![att_a]);
    let payload_a = read_terminal_transition_payload(&op_a, att_a);
    assert_eq!(payload_a["verdict"], "proven_ambiguous");
    assert_eq!(
        payload_a["terminal_charge"]["token_usage"]["cost"]["quality"],
        "unavailable"
    );

    // Leg B: worker-reported Failed outcome past G -> KEPT as reported
    // (`performed_but_failed`), NEVER degraded to `proven_ambiguous`, while
    // charge is forced `unavailable` (`LeaseOrder.tla::PastGKeepsReportedOutcome`).
    let dir_b = tempfile::tempdir().unwrap();
    let op_b = dir_b.path().join("operational.db");
    let led_b = dir_b.path().join("ledger.db");
    let (db_b, ledger_b, _exec_b, att_b) = setup_dispatched_attempt(&op_b, &led_b);
    let settler_b = Arc::new(ScriptedSliceSettler {
        db: Arc::clone(&db_b),
        calls: Arc::new(AtomicUsize::new(0)),
        outcome: GatewaySliceCloseOutcome::TimedOutUnclosed {
            slice_id: format!("slice-{att_b}"),
            reason: "grace G elapsed".into(),
        },
        marks_to_adopt: Vec::new(),
    });
    let hb_b = Arc::new(HeartbeatMonitor::new(
        Duration::from_secs(1),
        Duration::from_secs(5),
    ));
    let dispatcher_b = Arc::new(
        Dispatcher::new(
            Arc::new(WorkerPoolSupervisor::new()),
            Arc::clone(&hb_b),
            ledger_b,
        )
        .with_execution_lifecycle(ExecutionLifecycleFace::new(Arc::clone(&db_b)))
        .with_gateway_slice_settler(settler_b),
    );
    let lease_epoch = db_b
        .recovered_attempt(att_b)
        .unwrap()
        .unwrap()
        .row
        .lease_epoch;
    let (main_t, _worker_t) = InProcessTransport::pair(16);
    let reactor = ResultReactor::new(
        SmolStr::new("worker-remote-1"),
        Arc::new(main_t),
        dispatcher_b,
        hb_b,
    );
    reactor
        .handle_message_async_for_test(WorkerMessage::Failed {
            assignment_id: att_b,
            reason: "stage exited non-zero".into(),
            verdict: DeliveryFailureProvenance::PerformedButFailed,
            usage: Some(StageUsage::metered(
                &TokenUsage {
                    input: 500,
                    output: 50,
                    cache_read: 0,
                    cache_write: 0,
                },
                MeteredCost::Authoritative { micro_usd: 1_000 },
                0,
            )),
            provider_failure: None,
            fence: AttemptFence::commanding(lease_epoch, SmolStr::new("worker-remote-1")),
        })
        .await
        .unwrap();

    let payload_b = read_terminal_transition_payload(&op_b, att_b);
    assert_eq!(
        payload_b["verdict"], "performed_but_failed",
        "past G must preserve the worker's reported outcome"
    );
    assert_eq!(
        payload_b["terminal_charge"]["token_usage"]["cost"]["quality"], "unavailable",
        "past G must force an unknown charge even when worker reported usage"
    );
}

#[tokio::test]
async fn lost_slice_attempt_fenced_settles_ambiguous_with_unknown_charge_and_late_clean_close_unfreezes_scope()
 {
    let dir = tempfile::tempdir().unwrap();
    let op_path = dir.path().join("operational.db");
    let ledger_path = dir.path().join("ledger.db");
    let (db, ledger, exec_id, attempt_id) = setup_dispatched_attempt(&op_path, &ledger_path);

    let slice_id = format!("slice-{attempt_id}");
    let scope_id = format!("exec:{exec_id}");
    let escrowed = db
        .escrow_gateway_slice(&EscrowSliceRequest {
            slice_id: slice_id.clone(),
            execution_id: exec_id,
            attempt_id,
            node_id: "node-1".into(),
            node_public_key_hex: "aa".repeat(32),
            node_incarnation: 1,
            gateway_id: "gw-test".into(),
            protocol: "anthropic_messages".into(),
            login_mode: "api_key".into(),
            scopes: vec![GatewayScopeSpec {
                scope_id: scope_id.clone(),
                token_limit: Some(10_000),
                cost_limit_micros: None,
            }],
            desired_chunk_tokens: 4_000,
            desired_chunk_cost_micros: 0,
            deadline_unix_ms: i64::MAX,
        })
        .unwrap();
    assert!(matches!(escrowed, EscrowSliceOutcome::Escrowed(_)));
    db.confirm_gateway_slice_open(&slice_id, 3).unwrap();

    // Mark unclosed past G -> freezes scope and holds escrow.
    db.mark_gateway_slice_unclosed(&slice_id, "grace_g_elapsed")
        .unwrap();
    let scopes = db.gateway_budget_scopes_for_execution(exec_id).unwrap();
    assert_eq!(scopes.len(), 1);
    assert!(scopes[0].frozen_reason.is_some());
    assert_eq!(scopes[0].tokens_escrowed, 4_000);

    // Late clean SliceClosed arrives with 1_000 tokens spent and NO unknown marks:
    // returns 3_000 unspent tokens to scope and unfreezes scope (`SliceBudget.tla::FrozenView`).
    let commit = db
        .complete_gateway_slice_close(
            attempt_id,
            &slice_id,
            3,
            &[NewAdoptedGatewayMark {
                gateway_id: "gw-test".into(),
                gateway_generation: 3,
                mark_seq: 1,
                slice_id: slice_id.clone(),
                model: "claude-sonnet-4-6".into(),
                protocol: "anthropic_messages".into(),
                opened_at_ms: 1_700_000_010_000,
                closed_at_ms: Some(1_700_000_010_500),
                terminal: AdoptedMarkTerminal::Completed {
                    input_tokens: 800,
                    output_tokens: 200,
                    cache_read_tokens: 0,
                    cache_creation_tokens: 0,
                    cost_micros: Some(2_000),
                    delivered: true,
                },
            }],
            1_000,
            2_000,
            false,
        )
        .unwrap();
    assert!(commit.was_late_unclosed_close);
    assert!(commit.escrow_returned);
    let scopes_after = db.gateway_budget_scopes_for_execution(exec_id).unwrap();
    assert_eq!(scopes_after[0].tokens_escrowed, 0);
    assert_eq!(scopes_after[0].tokens_spent, 1_000);
    assert!(
        scopes_after[0].frozen_reason.is_none(),
        "clean late close with zero unknown/unclosed/lost siblings unfreezes scope"
    );
    assert_eq!(
        db.gateway_slice_by_id(&slice_id).unwrap().unwrap().status,
        GatewaySliceStatus::Closed
    );

    // Verify Lost outcome settles unreported attempt as ProvenAmbiguous + Unavailable.
    let settler = Arc::new(ScriptedSliceSettler {
        db: Arc::clone(&db),
        calls: Arc::new(AtomicUsize::new(0)),
        outcome: GatewaySliceCloseOutcome::Lost {
            slice_id,
            reason: "gateway returned AttemptFenced".into(),
        },
        marks_to_adopt: Vec::new(),
    });
    let dispatcher = Dispatcher::new(
        Arc::new(WorkerPoolSupervisor::new()),
        Arc::new(HeartbeatMonitor::new(
            Duration::from_secs(1),
            Duration::from_secs(5),
        )),
        ledger,
    )
    .with_execution_lifecycle(ExecutionLifecycleFace::new(Arc::clone(&db)))
    .with_gateway_slice_settler(settler);
    let settled = dispatcher
        .settle_capsule_attempts_after_restart_async()
        .await
        .unwrap();
    assert_eq!(settled, vec![attempt_id]);
    let payload = read_terminal_transition_payload(&op_path, attempt_id);
    assert_eq!(payload["verdict"], "proven_ambiguous");
    assert_eq!(
        payload["terminal_charge"]["token_usage"]["cost"]["quality"],
        "unavailable"
    );
}

#[tokio::test]
async fn worker_failure_cannot_claim_proven_not_performed_when_gateway_delivered_or_unclosed() {
    // 1. Gateway closed with delivered marks (`OutcomeReported`): untrusted node
    //    claiming `ProvenNotPerformed` MUST be upgraded to `ProvenAmbiguous`, and
    //    `has_unknown_usage = true` MUST force `Unavailable` charge.
    let dir1 = tempfile::tempdir().unwrap();
    let op1 = dir1.path().join("operational.db");
    let ledger1 = dir1.path().join("ledger.db");
    let (db1, ledger1_handle, _exec1, attempt1) = setup_dispatched_attempt(&op1, &ledger1);
    let calls1 = Arc::new(AtomicUsize::new(0));
    let settler1 = Arc::new(ScriptedSliceSettler {
        db: Arc::clone(&db1),
        calls: Arc::clone(&calls1),
        outcome: GatewaySliceCloseOutcome::Closed {
            verdict: SliceEffectVerdict::OutcomeReported,
            has_unknown_usage: true,
            gateway_usage: StageUsage::unbilled(),
            total_marks: 1,
        },
        marks_to_adopt: Vec::new(),
    });
    let dispatcher1 = Arc::new(
        Dispatcher::new(
            Arc::new(WorkerPoolSupervisor::new()),
            Arc::new(HeartbeatMonitor::new(
                Duration::from_secs(1),
                Duration::from_secs(5),
            )),
            ledger1_handle,
        )
        .with_execution_lifecycle(ExecutionLifecycleFace::new(Arc::clone(&db1)))
        .with_gateway_slice_settler(settler1),
    );
    let (transport1, _worker_side1) = InProcessTransport::pair(8);
    let reactor1 = ResultReactor::new(
        SmolStr::new("worker-remote-1"),
        Arc::new(transport1),
        Arc::clone(&dispatcher1),
        Arc::new(HeartbeatMonitor::new(
            Duration::from_secs(1),
            Duration::from_secs(5),
        )),
    );
    let lease_epoch1 = db1
        .recovered_attempt(attempt1)
        .unwrap()
        .unwrap()
        .row
        .lease_epoch;
    reactor1
        .handle_message_async_for_test(WorkerMessage::Failed {
            assignment_id: attempt1,
            reason: "node falsely claims nothing ran".into(),
            verdict: DeliveryFailureProvenance::ProvenNotPerformed,
            usage: None,
            provider_failure: None,
            fence: AttemptFence::commanding(lease_epoch1, SmolStr::new("worker-remote-1")),
        })
        .await
        .unwrap();
    assert_eq!(calls1.load(Ordering::SeqCst), 1);
    let payload1 = read_terminal_transition_payload(&op1, attempt1);
    assert_eq!(
        payload1["verdict"], "proven_ambiguous",
        "delivered gateway marks must override untrusted node ProvenNotPerformed"
    );
    assert_eq!(
        payload1["terminal_charge"]["token_usage"]["cost"]["quality"], "unavailable",
        "has_unknown_usage must override unbilled gateway_usage to Unavailable"
    );

    // 2. Gateway timed out past G (`TimedOutUnclosed`): untrusted node claiming
    //    `ProvenNotPerformed` MUST also be upgraded to `ProvenAmbiguous` + `Unavailable`.
    let dir2 = tempfile::tempdir().unwrap();
    let op2 = dir2.path().join("operational.db");
    let ledger2 = dir2.path().join("ledger.db");
    let (db2, ledger2_handle, _exec2, attempt2) = setup_dispatched_attempt(&op2, &ledger2);
    let calls2 = Arc::new(AtomicUsize::new(0));
    let settler2 = Arc::new(ScriptedSliceSettler {
        db: Arc::clone(&db2),
        calls: Arc::clone(&calls2),
        outcome: GatewaySliceCloseOutcome::TimedOutUnclosed {
            slice_id: format!("slice-{attempt2}"),
            reason: "grace G elapsed".into(),
        },
        marks_to_adopt: Vec::new(),
    });
    let dispatcher2 = Arc::new(
        Dispatcher::new(
            Arc::new(WorkerPoolSupervisor::new()),
            Arc::new(HeartbeatMonitor::new(
                Duration::from_secs(1),
                Duration::from_secs(5),
            )),
            ledger2_handle,
        )
        .with_execution_lifecycle(ExecutionLifecycleFace::new(Arc::clone(&db2)))
        .with_gateway_slice_settler(settler2),
    );
    let (transport2, _worker_side2) = InProcessTransport::pair(8);
    let reactor2 = ResultReactor::new(
        SmolStr::new("worker-remote-1"),
        Arc::new(transport2),
        Arc::clone(&dispatcher2),
        Arc::new(HeartbeatMonitor::new(
            Duration::from_secs(1),
            Duration::from_secs(5),
        )),
    );
    let lease_epoch2 = db2
        .recovered_attempt(attempt2)
        .unwrap()
        .unwrap()
        .row
        .lease_epoch;
    reactor2
        .handle_message_async_for_test(WorkerMessage::Failed {
            assignment_id: attempt2,
            reason: "node falsely claims nothing ran while gateway unreachable".into(),
            verdict: DeliveryFailureProvenance::ProvenNotPerformed,
            usage: None,
            provider_failure: None,
            fence: AttemptFence::commanding(lease_epoch2, SmolStr::new("worker-remote-1")),
        })
        .await
        .unwrap();
    assert_eq!(calls2.load(Ordering::SeqCst), 1);
    let payload2 = read_terminal_transition_payload(&op2, attempt2);
    assert_eq!(
        payload2["verdict"], "proven_ambiguous",
        "unclosed gateway past G must override untrusted node ProvenNotPerformed"
    );
    assert_eq!(
        payload2["terminal_charge"]["token_usage"]["cost"]["quality"],
        "unavailable"
    );
}
