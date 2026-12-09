//! The operator doors on a capsule attempt PARKED awaiting approval.
//!
//! A gated capsule stage is parked by `authorize_attempt` (`Authorization::Parked`):
//! claimed `awaiting_approval`, bound to its occurrence and its capsule, undispatched.
//! These three doors are the only ways out, and each is ONE writer transaction on the
//! operational plane:
//!
//! * [`Dispatcher::approve_capsule_gate`] — `OperationalDb::decide_capsule_approval` with
//!   the placement chosen NOW (`select_capsule_worker`, inside the decision's
//!   transaction), then the frame is delivered exactly as an ungated authorization's is
//!   ([`Dispatcher::deliver_capsule_frame`]). One approval authorizes ONE dispatch:
//!   a repeated approve answers `AlreadyApproved` and delivers nothing, and a crash
//!   between the decision's commit and the send is the existing
//!   `after_capsule_dispatched_before_send` window, which the next main settles PROVEN
//!   AMBIGUOUS without re-sending.
//! * [`Dispatcher::reject_capsule_gate`] — the decision plus a `failed` terminal, PROVEN
//!   NOT PERFORMED.
//! * [`Dispatcher::cancel_parked_capsule_gate`] — an operator cancel reaching a parked
//!   gate: `cancelled`, PROVEN NOT PERFORMED, under the undispatched premise re-read under
//!   the writer lock. A parked gate has no expiry, and it pins its Nix environment
//!   (`environment_bound_to_live_attempt`), so cancel and reject are its recourses.

use kata_core::operational::{
    ApprovalVerdict, ApprovedDispatch, AttemptArm, CapsuleApprovalDecision, CapsuleApprovalOutcome,
};
use kata_transport::types::{DispatchFrame, WorkerControl};
use kata_types::approval::{ApprovalPrincipal, PendingCapsuleGate};
use kata_types::error::{KataError, KataResult};
use kata_types::execution::{ExecutionEvidence, ExecutionExternalInputEvidence};
use kata_types::execution_contract::CapsuleProcess;
use kata_types::ledger::ProgressEvent;
use kata_types::steering::{
    ExecutionSteeringEvidence, STEER_NO_ACTIVE_ATTEMPT, STEERING_EVIDENCE_SCHEMA_VERSION,
    SteerExecutionResponse, SteeringKind, steering_guidance_digest, validate_steering_guidance,
};
use smol_str::SmolStr;
use tracing::{info, warn};
use ulid::Ulid;

use super::Dispatcher;
use super::capsule_settlement::{
    SettledAs, SettlementPremise, SettlementReport, SettlementVerdict,
};

/// A capsule attempt, as the approval doors resolve it.
struct CapsuleGateSubject {
    execution_id: Ulid,
    capsule_id: [u8; 32],
    frame: kata_transport::types::CapsuleAssignment,
}

impl Dispatcher {
    /// Whether `attempt_id` is a CAPSULE attempt this plane holds, and its execution — the
    /// routing question the operator surfaces ask before choosing the capsule doors.
    /// `None` for an unknown attempt or a main-resolved one.
    ///
    /// # Errors
    ///
    /// An unreadable plane, or a frame blob that names neither arm.
    pub fn capsule_attempt_execution(&self, attempt_id: Ulid) -> KataResult<Option<Ulid>> {
        let Some(recovered) = self
            .execution_lifecycle()
            .db()
            .recovered_attempt(attempt_id)?
        else {
            return Ok(None);
        };
        Ok(match recovered.arm()? {
            AttemptArm::Capsule(_) => Some(recovered.row.execution_id),
            AttemptArm::Main(_) => None,
        })
    }

    fn capsule_gate_subject(&self, attempt_id: Ulid) -> KataResult<CapsuleGateSubject> {
        let face = self.execution_lifecycle();
        let recovered = face.db().recovered_attempt(attempt_id)?.ok_or_else(|| {
            KataError::Validation(format!(
                "dispatcher: approval on unknown assignment {attempt_id}"
            ))
        })?;
        let AttemptArm::Capsule(occurrence) = recovered.arm()? else {
            return Err(KataError::Validation(format!(
                "dispatcher: assignment {attempt_id} is not a capsule attempt; a \
                 main-resolved attempt parks for no approval"
            )));
        };
        let capsule_id = face
            .db()
            .occurrence(occurrence.0.0)?
            .and_then(|row| row.capsule_id)
            .ok_or_else(|| {
                KataError::Storage(format!(
                    "capsule attempt {attempt_id}'s occurrence {} binds no capsule",
                    occurrence.0
                ))
            })?;
        let frame = match serde_json::from_slice::<DispatchFrame>(&recovered.assignment_json) {
            Ok(DispatchFrame::Capsule(frame)) => *frame,
            Err(error) => {
                return Err(KataError::Storage(format!(
                    "capsule attempt {attempt_id}'s stored frame does not decode: {error}"
                )));
            }
        };
        Ok(CapsuleGateSubject {
            execution_id: recovered.row.execution_id,
            capsule_id,
            frame,
        })
    }

    /// APPROVE one parked capsule gate: record the decision and its ONE dispatch in one
    /// transaction, then deliver the frame. See the module docs.
    ///
    /// # Errors
    ///
    /// `decide_capsule_approval`'s refused set (`approval_already_decided`,
    /// `approval_gate_not_parked`), no eligible worker (`no_oci_worker_available`, chosen
    /// under the decision's lock, so it records nothing), and the delivery door's own
    /// errors — after which the attempt is settled by that door, never left dispatched.
    pub async fn approve_capsule_gate(
        &self,
        attempt_id: Ulid,
        principal: &ApprovalPrincipal,
    ) -> KataResult<CapsuleApprovalOutcome> {
        self.approve_capsule_gate_with_guidance(attempt_id, principal, None, Vec::new())
            .await
            .map(|(outcome, _)| outcome)
    }

    /// APPROVE one parked capsule gate with optional bounded operator guidance:
    /// commits the approval decision first, persists the durable steering
    /// evidence (plus any checked external-input rows) BEFORE delivering the
    /// capsule frame to the worker, then delivers the one authorized dispatch.
    ///
    /// # Errors
    /// Validation errors for invalid guidance (`> 16 KiB`, NUL, whitespace-only),
    /// plus [`Self::approve_capsule_gate`]'s errors.
    pub async fn approve_capsule_gate_with_guidance(
        &self,
        attempt_id: Ulid,
        principal: &ApprovalPrincipal,
        guidance: Option<&str>,
        extra_external_inputs: Vec<ExecutionExternalInputEvidence>,
    ) -> KataResult<(CapsuleApprovalOutcome, Option<ExecutionSteeringEvidence>)> {
        if let Some(text) = guidance {
            validate_steering_guidance(text).map_err(KataError::Validation)?;
        }
        self.await_restore_dispatch_hold().await;
        let subject = self.capsule_gate_subject(attempt_id)?;
        let has_build_cache = self.capsule_has_build_cache(&subject.frame)?;
        let choose = || {
            let worker =
                self.select_capsule_worker_for_policy(subject.frame.isolation, has_build_cache)?;
            Ok(ApprovedDispatch {
                command: crate::authorization::capsule_dispatch_command(&subject.frame, &worker)?,
                worker_incarnation: self.supervisor.worker_incarnation(&worker),
                worker_id: worker.to_string(),
                command_id: Ulid::new(),
            })
        };
        let outcome = self.execution_lifecycle().db().decide_capsule_approval(
            attempt_id,
            &CapsuleApprovalDecision {
                principal,
                capsule_id: subject.capsule_id,
                verdict: ApprovalVerdict::Approve(&choose),
            },
        )?;
        let steering = match (&outcome, guidance) {
            (CapsuleApprovalOutcome::Approved { .. }, Some(text)) => {
                Some(self.record_steering_evidence(
                    subject.execution_id,
                    SteeringKind::ApprovalGuidance,
                    Some(attempt_id),
                    text,
                    Some(principal),
                    None,
                    extra_external_inputs,
                )?)
            }
            (CapsuleApprovalOutcome::AlreadyApproved, _) => {
                let gate_str = attempt_id.to_string();
                self.ledger()
                    .execution_evidence_records(subject.execution_id)
                    .into_iter()
                    .flat_map(|row| row.evidence.steering)
                    .find(|entry| {
                        entry.kind == SteeringKind::ApprovalGuidance
                            && entry.assignment_id.as_deref() == Some(gate_str.as_str())
                    })
            }
            _ => None,
        };
        if let CapsuleApprovalOutcome::Approved { decision_seq, .. } = outcome {
            self.mark_attempt_known_unsent(attempt_id);
            info!(
                %attempt_id,
                execution_id = %subject.execution_id,
                decision_seq,
                ?principal,
                has_guidance = steering.is_some(),
                "dispatcher: a capsule approval gate was approved; delivering its one dispatch"
            );
            self.deliver_capsule_frame(attempt_id).await?;
        }
        Ok((outcome, steering))
    }

    /// REJECT one parked capsule gate: the decision and a `failed` terminal, PROVEN NOT
    /// PERFORMED, in one transaction.
    ///
    /// # Errors
    ///
    /// `decide_capsule_approval`'s refused set.
    pub fn reject_capsule_gate(
        &self,
        attempt_id: Ulid,
        principal: &ApprovalPrincipal,
        reason: &str,
    ) -> KataResult<CapsuleApprovalOutcome> {
        let subject = self.capsule_gate_subject(attempt_id)?;
        let outcome = self.execution_lifecycle().db().decide_capsule_approval(
            attempt_id,
            &CapsuleApprovalDecision {
                principal,
                capsule_id: subject.capsule_id,
                verdict: ApprovalVerdict::Reject { reason },
            },
        )?;
        if matches!(outcome, CapsuleApprovalOutcome::Rejected { .. }) {
            self.refresh_worker_result_mirror(attempt_id);
        }
        Ok(outcome)
    }

    /// CANCEL one parked capsule gate: `cancelled`, PROVEN NOT PERFORMED, recorded only if
    /// the attempt is still an undispatched claim parked `awaiting_approval` when the
    /// writer lock is held. `Ok(false)` for any other attempt — unknown, not a capsule attempt,
    /// not parked, or approved (and so dispatched) between the read and the lock.
    ///
    /// # Errors
    ///
    /// An unreadable plane and the settlement writer's refusals.
    pub fn cancel_parked_capsule_gate(&self, attempt_id: Ulid, reason: &str) -> KataResult<bool> {
        let face = self.execution_lifecycle();
        let Some(recovered) = face.db().recovered_attempt(attempt_id)? else {
            return Ok(false);
        };
        if recovered.state.as_deref() != Some(kata_core::operational::AWAITING_APPROVAL_STATE)
            || !matches!(recovered.arm()?, AttemptArm::Capsule(_))
        {
            return Ok(false);
        }
        Ok(self
            .settle_capsule_attempt(
                attempt_id,
                &format!(
                    "the operator cancelled the execution while this capsule attempt was parked \
                     awaiting approval ({reason})"
                ),
                None,
                SettlementVerdict::ProvenNotPerformed,
                SettlementReport::Unreported,
                SettlementPremise::Undispatched,
                SettledAs::Cancelled,
            )?
            .is_some())
    }

    /// CANCEL every capsule gate of `execution_id` still parked awaiting approval
    /// ([`Self::cancel_parked_capsule_gate`] each) — the arm `WorkflowExecutor::cancel`
    /// needs because a parked gate holds no worker to stop. Returns how many were settled.
    ///
    /// Read off the execution's own attempts — the parked gates live there.
    ///
    /// # Errors
    ///
    /// An unreadable plane and the settlement writer's refusals.
    pub fn cancel_parked_capsule_gates(
        &self,
        execution_id: Ulid,
        reason: &str,
    ) -> KataResult<usize> {
        let mut settled = 0;
        for recovered in self
            .execution_lifecycle()
            .db()
            .attempts_for_execution(execution_id)?
        {
            if self.cancel_parked_capsule_gate(recovered.row.attempt_id, reason)? {
                settled += 1;
            }
        }
        Ok(settled)
    }

    /// What an operator is shown for one parked capsule gate: the capsule id, its argv,
    /// its `/work` artifact, its environment and its network, decoded from the capsule's
    /// own bytes.
    ///
    /// # Errors
    ///
    /// `OperationalDb::capsule_approval_park`'s.
    pub(crate) fn capsule_gate_view(
        &self,
        attempt_id: Ulid,
    ) -> KataResult<Option<(String, Option<u64>, PendingCapsuleGate)>> {
        let Some(park) = self
            .execution_lifecycle()
            .db()
            .capsule_approval_park(attempt_id)?
        else {
            return Ok(None);
        };
        let work = park
            .capsule
            .inputs()
            .iter()
            .find(|mapping| mapping.guest_path.as_str() == "/work")
            .map(|mapping| mapping.artifact.0.to_string())
            .ok_or_else(|| {
                KataError::Storage(format!(
                    "parked capsule {} maps no /work, which authorization refuses",
                    park.capsule.id().0
                ))
            })?;
        // The stage's declared output scope is surfaced with the gate: the
        // capsule id binds it (through the action manifest's declared
        // outputs) and the approving operator reads exactly what the delta's
        // scope check will enforce. The stage resolves off the durable
        // program, the same read the scope judge performs.
        let attempt = self
            .execution_lifecycle()
            .db()
            .attempt(park.attempt_id)?
            .ok_or_else(|| {
                KataError::Storage(format!(
                    "parked capsule gate {} has no attempt row",
                    park.attempt_id,
                ))
            })?;
        let authorized_under = self
            .execution_lifecycle()
            .db()
            .occurrence(park.occurrence_id.0.0)?
            .ok_or_else(|| {
                KataError::Storage(format!(
                    "parked capsule gate {}'s occurrence {} has no row",
                    park.attempt_id, park.occurrence_id.0,
                ))
            })?
            .program_hash;
        let subject = format!("approval gate {}", park.attempt_id);
        let program = self.checked_program(park.execution_id, authorized_under, &subject)?;
        let stage = Self::program_stage(&program, park.execution_id, &attempt.stage_id, &subject)?;
        let produces_files = stage
            .produces_files
            .iter()
            .map(|entry| entry.as_str().to_owned())
            .collect();
        // What approving it authorizes the CAPSULE to reach: its own network.
        // An agent stage's model requests leave from the process hosting the
        // worker, not the capsule, so no posture names that egress.
        let network =
            kata_types::execution_contract::CapsuleNetworkPosture::of(park.capsule.network());
        Ok(Some((
            park.reason,
            u64::try_from(park.parked_at_ms).ok(),
            PendingCapsuleGate {
                produces_files,
                capsule_id: park.capsule.id().0.to_string(),
                argv: match park.capsule.process() {
                    kata_types::execution_contract::CapsuleProcess::Command { argv } => {
                        argv.iter().map(ToString::to_string).collect()
                    }
                    // An agent capsule's init is kata's own `kata-toolhost`.
                    kata_types::execution_contract::CapsuleProcess::Agent(_) => Vec::new(),
                },
                work_tree_artifact_id: work,
                environment_id: park.capsule.environment().0.to_string(),
                network,
            },
        )))
    }

    /// Durably record one operator steering entry (approval-gate guidance or
    /// live agent turn steering) in `operational.db` `execution_evidence` with
    /// a strictly monotonic execution-local `seq`.
    ///
    /// Persisted atomically via `append_execution_evidence_claimed` BEFORE any
    /// live control frame leaves the main so crashes and replays preserve the
    /// exact steering history.
    ///
    /// # Errors
    /// Returns validation failure if `guidance` violates the 16 KiB / non-empty
    /// / no-NUL contract, or storage errors if `operational.db` refuses the write.
    #[allow(clippy::too_many_arguments)]
    pub fn record_steering_evidence(
        &self,
        execution_id: Ulid,
        kind: SteeringKind,
        assignment_id: Option<Ulid>,
        guidance: &str,
        principal: Option<&ApprovalPrincipal>,
        delivered_to_worker: Option<String>,
        extra_external_inputs: Vec<ExecutionExternalInputEvidence>,
    ) -> KataResult<ExecutionSteeringEvidence> {
        validate_steering_guidance(guidance).map_err(KataError::Validation)?;
        let guidance_bytes = u64::try_from(guidance.len()).unwrap_or(u64::MAX);
        let guidance_digest = steering_guidance_digest(guidance);
        let recorded_at_ms = kata_types::time::now_ms();

        // For approval guidance on a specific gate, keep repeated approvals
        // idempotent: return the already-recorded steering entry for this gate.
        if kind == SteeringKind::ApprovalGuidance
            && let Some(gate_id) = assignment_id
        {
            let gate_str = gate_id.to_string();
            if let Some(existing) = self
                .ledger()
                .execution_evidence_records(execution_id)
                .into_iter()
                .flat_map(|row| row.evidence.steering)
                .find(|entry| {
                    entry.kind == SteeringKind::ApprovalGuidance
                        && entry.assignment_id.as_deref() == Some(gate_str.as_str())
                })
            {
                return Ok(existing);
            }
        }

        let mut next_seq = self
            .ledger()
            .execution_evidence_records(execution_id)
            .into_iter()
            .flat_map(|row| row.evidence.steering)
            .map(|entry| entry.seq)
            .max()
            .unwrap_or(0)
            .saturating_add(1);

        for _ in 0..64 {
            let entry = ExecutionSteeringEvidence {
                schema_version: STEERING_EVIDENCE_SCHEMA_VERSION,
                seq: next_seq,
                kind,
                assignment_id: assignment_id.map(|id| id.to_string()),
                guidance: guidance.to_owned(),
                guidance_bytes,
                guidance_digest: guidance_digest.clone(),
                recorded_at_ms,
                principal: principal.cloned(),
                delivered_to_worker: delivered_to_worker.clone(),
            };
            let claim_key = format!("steering:seq:{next_seq}");
            let persisted = self.ledger().append_execution_evidence_claimed(
                execution_id,
                &claim_key,
                ExecutionEvidence {
                    steering: vec![entry.clone()],
                    external_inputs: extra_external_inputs.clone(),
                    ..ExecutionEvidence::default()
                },
            )?;
            if persisted.is_some() {
                self.ledger().emit_progress(ProgressEvent {
                    execution_id,
                    assignment_id: assignment_id.unwrap_or(execution_id),
                    stage_name: SmolStr::new_static("steering"),
                    byte_offset: guidance_bytes,
                    preview: format!(
                        "steering_recorded: kind={} seq={next_seq} bytes={guidance_bytes}",
                        kind.as_str()
                    ),
                    dropped: 0,
                    at_ms: recorded_at_ms,
                });
                return Ok(entry);
            }
            next_seq = next_seq.saturating_add(1);
        }

        Err(KataError::Storage(format!(
            "execution {execution_id}: exhausted steering sequence claim retries"
        )))
    }

    /// Durably persist live steering guidance for `execution_id` and route
    /// `WorkerControl::Steer` to the worker holding the execution's active
    /// interactive agent attempt.
    ///
    /// Fails closed with [`STEER_NO_ACTIVE_ATTEMPT`] if `execution_id` has no
    /// active interactive agent capsule attempt.
    pub async fn steer_execution(
        &self,
        execution_id: Ulid,
        guidance: &str,
        principal: Option<&ApprovalPrincipal>,
    ) -> KataResult<SteerExecutionResponse> {
        validate_steering_guidance(guidance).map_err(KataError::Validation)?;
        let (attempt_id, worker_id) = self.find_active_interactive_attempt(execution_id)?;

        // 1. Durably persist steering record BEFORE transmitting to the worker.
        let recorded = self.record_steering_evidence(
            execution_id,
            SteeringKind::LiveTurn,
            Some(attempt_id),
            guidance,
            principal,
            Some(worker_id.clone()),
            Vec::new(),
        )?;

        // 2. Transmit `WorkerControl::Steer` to the worker holding the attempt.
        let control = WorkerControl::Steer {
            attempt_id: attempt_id.to_string(),
            seq: recorded.seq,
            guidance: guidance.to_owned(),
        };
        let worker = SmolStr::new(&worker_id);
        let delivered = match self.supervisor.send_control_to(&worker, control).await {
            Ok(()) => {
                info!(
                    %execution_id,
                    %attempt_id,
                    %worker_id,
                    seq = recorded.seq,
                    bytes = recorded.guidance_bytes,
                    "dispatcher: routed live steering control frame to worker"
                );
                true
            }
            Err(error) => {
                warn!(
                    %execution_id,
                    %attempt_id,
                    %worker_id,
                    seq = recorded.seq,
                    %error,
                    "dispatcher: durable steering recorded but worker control send failed"
                );
                false
            }
        };

        Ok(SteerExecutionResponse {
            status: "steered".to_owned(),
            execution_id: execution_id.to_string(),
            attempt_id: attempt_id.to_string(),
            seq: recorded.seq,
            guidance_bytes: recorded.guidance_bytes,
            guidance_digest: recorded.guidance_digest,
            delivered,
        })
    }

    /// Resolve the single active interactive (`CapsuleProcess::Agent`) capsule
    /// attempt currently placed on a worker for `execution_id`.
    fn find_active_interactive_attempt(&self, execution_id: Ulid) -> KataResult<(Ulid, String)> {
        let lifecycle = self.execution_lifecycle();
        let db = lifecycle.db();
        let mut candidates: Vec<(u8, i64, Ulid, String)> = Vec::new();
        for recovered in db.attempts_for_execution(execution_id)? {
            let priority = match recovered.state.as_deref() {
                Some("running") => 2,
                Some("dispatched") => 1,
                _ => continue,
            };
            let Some(worker_id) = recovered.row.worker_id.clone() else {
                continue;
            };
            if !matches!(recovered.arm()?, AttemptArm::Capsule(_)) {
                continue;
            }
            let DispatchFrame::Capsule(frame) = serde_json::from_slice::<DispatchFrame>(
                &recovered.assignment_json,
            )
            .map_err(|error| {
                KataError::Storage(format!(
                    "attempt {} stored frame failed to decode: {error}",
                    recovered.row.attempt_id
                ))
            })?;
            let is_agent = if let Some(cas) = db.output_cas() {
                let bytes = cas.get_verified(
                    &frame.capsule.object,
                    frame.capsule.size_bytes,
                    kata_types::execution_contract::Capsule::MAXIMUM_ENCODED_BYTES,
                )?;
                let capsule: kata_types::execution_contract::Capsule =
                    serde_json::from_slice(&bytes).map_err(|error| {
                        KataError::Storage(format!(
                            "attempt {} capsule failed to decode: {error}",
                            recovered.row.attempt_id
                        ))
                    })?;
                matches!(capsule.process(), CapsuleProcess::Agent(_))
            } else {
                false
            };
            if is_agent {
                candidates.push((
                    priority,
                    recovered.row.source_seq,
                    recovered.row.attempt_id,
                    worker_id,
                ));
            }
        }
        candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
        candidates
            .into_iter()
            .next()
            .map(|(_, _, attempt_id, worker_id)| (attempt_id, worker_id))
            .ok_or_else(|| {
                KataError::Validation(format!(
                    "{STEER_NO_ACTIVE_ATTEMPT}: execution {execution_id} has no active interactive \
                     agent attempt to steer"
                ))
            })
    }
}
