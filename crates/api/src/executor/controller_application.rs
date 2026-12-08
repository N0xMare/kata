//! Controller-decision application state machine.
//!
//! Visibility is `pub(super)` only where a caller in a sibling executor module
//! crosses the module boundary.
//!
//! ## Claim-before-effect / observe-first
//!
//! This module is the CONTROLLER half of kata's unified claim-before-effect
//! discipline: `claim_controller_application` persists an `applied == false`
//! claim BEFORE the workspace side effect (park / promote), the effect flips it
//! `applied == true`, and `reconcile_claimed_controller_application` (plus the
//! boot sweep), both in `controller_reconcile`, OBSERVE-FIRST on resume —
//! re-checking already-visible durable evidence rather than blindly
//! re-applying. The WORKER half of the same
//! discipline is the idempotency membrane the capsule execution path consults:
//! it latches a durable claim
//! before every model / effect call and, on an orphaned claim, either replays a
//! recorded outcome, re-executes a deterministic effect (observe-first), or
//! surfaces a non-deterministic call as issued-but-unconfirmed. Keep the two
//! halves in lockstep — a change to one membrane's orphan policy should be
//! mirrored in the other.

#[allow(clippy::wildcard_imports)]
use super::*;

impl WorkflowExecutor {
    /// Apply one recorded controller decision exactly once on this main.
    ///
    /// This is the server-owned primitive behind `kata factory apply`.
    /// Existing durable `controller_applications` evidence wins over retries,
    /// so a client can repeat the request after interruption without re-running
    /// workspace side effects.
    pub fn apply_controller_decision_once(
        &self,
        execution_id: Ulid,
        request: ExecutionControllerApplyRequest,
    ) -> Result<ExecutionControllerApplyResponse, ExecutorError> {
        let _admission = self.enter_admission()?;
        if request.decision_id.trim().is_empty() {
            return Err(ExecutorError::InvalidDefinition(
                "controller apply requires a non-empty decision_id".to_string(),
            ));
        }
        let decision_id = request.decision_id.trim().to_string();
        let lock = self.controller_application_lock(execution_id, &decision_id);
        let _guard = lock.lock().map_err(|_| {
            ExecutorError::RunnerBuildFailed(format!(
                "controller application lock poisoned for decision `{decision_id}`"
            ))
        })?;
        let decision = self.recorded_controller_decision(execution_id, &decision_id)?;
        let action = match request.action.as_deref().map(str::trim) {
            Some("") => {
                return Err(ExecutorError::InvalidDefinition(
                    "controller apply action cannot be empty".to_string(),
                ));
            }
            Some(action) => action.to_string(),
            None => controller_application_action_for_decision(&decision.decision)?,
        };
        if !controller_application_action_matches_decision(&action, &decision.decision) {
            return Err(ExecutorError::PolicyDenied(format!(
                "controller decision `{decision_id}` requested `{}`, not application action `{action}`",
                decision.decision
            )));
        }
        let application_id = default_controller_application_id(&action, &decision_id);
        if let Some(requested_application_id) = request
            .application_id
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            && requested_application_id != application_id
        {
            return Err(ExecutorError::InvalidDefinition(format!(
                "controller apply application_id is server-derived as `{application_id}`"
            )));
        }
        if let Some(existing) =
            self.applied_controller_application_for_decision(execution_id, &decision_id)?
        {
            if existing.action != action {
                return Err(ExecutorError::PolicyDenied(format!(
                    "controller decision `{decision_id}` was already applied by `{}`, not `{action}`",
                    existing.action
                )));
            }
            return Ok(controller_apply_response_from_application(
                execution_id,
                "already_applied",
                false,
                existing,
                request.external_input_channel.clone(),
                request.external_input_id.clone(),
                Vec::new(),
            ));
        }
        if request.resume_claimed_side_effect
            && self
                .controller_application_for_application_id(execution_id, &application_id)?
                .is_none()
        {
            return Err(ExecutorError::PolicyDenied(format!(
                "resume_claimed_side_effect requires existing durable claim `{application_id}`"
            )));
        }

        let context = ExecutionControllerApplicationContext {
            decision_id: decision_id.clone(),
            decision: decision.decision.clone(),
            application_id: Some(application_id.clone()),
            source: request.source.clone(),
            reason: request.reason.clone(),
        };
        self.validate_controller_application_context(execution_id, &context, &action)?;

        match ControllerApplicationAction::try_from(action.as_str()) {
            Ok(ControllerApplicationAction::Park) => self.apply_park_controller_decision(
                execution_id,
                context,
                action,
                decision_id,
                application_id,
                &request,
            ),
            Ok(ControllerApplicationAction::Promote) => self.apply_promote_controller_decision(
                execution_id,
                context,
                action,
                decision_id,
                application_id,
                &request,
            ),
            Ok(
                ControllerApplicationAction::Advance
                | ControllerApplicationAction::PromoteThenAdvance,
            )
            | Err(_) => Err(ExecutorError::InvalidDefinition(format!(
                "unsupported controller application action `{action}`"
            ))),
        }
    }

    fn apply_park_controller_decision(
        &self,
        execution_id: Ulid,
        context: ExecutionControllerApplicationContext,
        action: String,
        decision_id: String,
        application_id: String,
        request: &ExecutionControllerApplyRequest,
    ) -> Result<ExecutionControllerApplyResponse, ExecutorError> {
        self.require_terminal_lifecycle_for_parking(execution_id)?;
        let label = request
            .park_ref_name
            .as_deref()
            .filter(|value| !value.trim().is_empty());
        if self
            .controller_application_for_application_id(execution_id, &application_id)?
            .is_some()
        {
            if let Some(application) = self.reconcile_claimed_controller_application(
                execution_id,
                &context,
                &action,
                &application_id,
            )? {
                return Ok(controller_apply_response_from_application(
                    execution_id,
                    "already_applied",
                    false,
                    application,
                    None,
                    None,
                    Vec::new(),
                ));
            }
            if request.resume_claimed_side_effect {
                return self.resume_claimed_park_controller_application(
                    execution_id,
                    context,
                    &application_id,
                    label,
                );
            }
            return self.claimed_controller_application_response(
                execution_id,
                &default_controller_application_id("park", &decision_id),
                None,
                None,
                Vec::new(),
            );
        }
        let provider = self.workspace_provider.as_ref().ok_or_else(|| {
            ExecutorError::worktree(
                WorktreeFailure::Unavailable,
                "no workspace provider attached to this executor; \
                         candidate parking is unavailable on stateless nodes"
                    .to_string(),
            )
        })?;
        let claim = self.controller_application_claim_evidence(
            execution_id,
            context.clone(),
            "park",
            None,
            None,
            None,
            None,
            Some(park_controller_application_side_effect(execution_id, label)),
        )?;
        if !self.claim_controller_application(execution_id, claim)? {
            if let Some(application) = self.reconcile_claimed_controller_application(
                execution_id,
                &context,
                &action,
                &application_id,
            )? {
                return Ok(controller_apply_response_from_application(
                    execution_id,
                    "already_applied",
                    false,
                    application,
                    None,
                    None,
                    Vec::new(),
                ));
            }
            if request.resume_claimed_side_effect {
                return self.resume_claimed_park_controller_application(
                    execution_id,
                    context,
                    &application_id,
                    label,
                );
            }
            return self.claimed_controller_application_response(
                execution_id,
                &default_controller_application_id("park", &decision_id),
                None,
                None,
                Vec::new(),
            );
        }
        require_standing_workspace(provider.as_ref(), execution_id)?;
        let candidate = provider
            .park_workspace(&ExecutionWorkspaceKey::execution(execution_id), label)
            .map_err(|e| ExecutorError::worktree(WorktreeFailure::Internal, e.to_string()))?;
        persist_parked_candidate_evidence(
            self.dispatcher.ledger(),
            execution_id,
            &candidate,
            false,
        )
        .map_err(|e| ExecutorError::RunnerBuildFailed(e.to_string()))?;
        let parked = candidate.to_parked_execution();
        let application = self.controller_application_evidence(
            execution_id,
            context,
            "park",
            None,
            Some(parked.clone()),
            None,
            None,
            None,
        )?;
        persist_controller_application_evidence(
            self.dispatcher.ledger(),
            execution_id,
            application.clone(),
        )
        .map_err(|e| ExecutorError::RunnerBuildFailed(e.to_string()))?;
        Ok(controller_apply_response_from_application(
            execution_id,
            "applied",
            true,
            application,
            None,
            None,
            Vec::new(),
        ))
    }

    fn apply_promote_controller_decision(
        &self,
        execution_id: Ulid,
        context: ExecutionControllerApplicationContext,
        action: String,
        decision_id: String,
        application_id: String,
        request: &ExecutionControllerApplyRequest,
    ) -> Result<ExecutionControllerApplyResponse, ExecutorError> {
        self.require_completed_lifecycle_for_promotion(execution_id)?;
        // When a durable promote claim already exists
        // (crash after `claim_controller_application` but before
        // `promote_workspace` flipped it applied, or a concurrent
        // claimant), recover IN-BAND rather than dead-ending. Mirror the
        // `park` branch: first reconcile OBSERVE-ONLY (no side effect); if
        // still unreconciled and the operator asked to resume, re-drive
        // the promote idempotently (observe-first).
        if self
            .controller_application_for_application_id(execution_id, &application_id)?
            .is_some()
        {
            if let Some(application) = self.reconcile_claimed_controller_application(
                execution_id,
                &context,
                &action,
                &application_id,
            )? {
                return Ok(controller_apply_response_from_application(
                    execution_id,
                    "already_applied",
                    false,
                    application,
                    None,
                    None,
                    Vec::new(),
                ));
            }
            if request.resume_claimed_side_effect {
                return self.resume_claimed_promote_controller_application(
                    execution_id,
                    context,
                    &application_id,
                );
            }
            return self.claimed_controller_application_response(
                execution_id,
                &default_controller_application_id("promote", &decision_id),
                None,
                None,
                Vec::new(),
            );
        }
        self.require_validation_criteria_for_promotion(execution_id)?;
        let promotion = Some(self.execution_workspace_snapshot(execution_id)?.promotion);
        let provider = self.workspace_provider.as_ref().ok_or_else(|| {
            ExecutorError::worktree(
                WorktreeFailure::Unavailable,
                "no workspace provider attached to this executor; \
                         promotion is unavailable on stateless nodes"
                    .to_string(),
            )
        })?;
        let candidate_tree =
            self.require_promotable_workspace_for_promotion(execution_id, provider.as_ref())?;
        // Refused BEFORE the durable claim: a target with no landable branch, or
        // an unreadable invocation, claims no side effect it cannot perform.
        let landing_branch = self.frozen_landing_branch(execution_id)?;
        let claim = self.controller_application_claim_evidence(
            execution_id,
            context.clone(),
            "promote",
            None,
            None,
            promotion.clone(),
            None,
            None,
        )?;
        if !self.claim_controller_application(execution_id, claim)? {
            if let Some(application) = self.reconcile_claimed_controller_application(
                execution_id,
                &context,
                &action,
                &application_id,
            )? {
                return Ok(controller_apply_response_from_application(
                    execution_id,
                    "already_applied",
                    false,
                    application,
                    None,
                    None,
                    Vec::new(),
                ));
            }
            if request.resume_claimed_side_effect {
                return self.resume_claimed_promote_controller_application(
                    execution_id,
                    context,
                    &application_id,
                );
            }
            return self.claimed_controller_application_response(
                execution_id,
                &default_controller_application_id("promote", &decision_id),
                None,
                None,
                Vec::new(),
            );
        }
        let promoted = provider
            .promote_workspace(
                &ExecutionWorkspaceKey::execution(execution_id),
                &candidate_tree,
                landing_branch.as_deref(),
            )
            .map_err(Self::operator_promote_error)?;
        let promotion =
            promotion.map(|promotion| promotion_with_promoted_workspace(promotion, &promoted));
        let application = self.controller_application_evidence(
            execution_id,
            context,
            "promote",
            None,
            None,
            promotion.clone(),
            None,
            None,
        )?;
        persist_controller_application_evidence(
            self.dispatcher.ledger(),
            execution_id,
            application.clone(),
        )
        .map_err(|e| ExecutorError::RunnerBuildFailed(e.to_string()))?;
        Ok(controller_apply_response_from_application(
            execution_id,
            "applied",
            true,
            application,
            None,
            None,
            Vec::new(),
        ))
    }

    /// Finalize a previously claimed controller application after an operator
    /// has independently verified the side effect. This never retries the
    /// side effect; it only turns a durable non-applied claim into final applied
    /// evidence.
    pub fn finalize_controller_application_claim(
        &self,
        execution_id: Ulid,
        request: ExecutionControllerApplyFinalizeRequest,
    ) -> Result<ExecutionControllerApplyResponse, ExecutorError> {
        let _admission = self.enter_admission()?;
        if request.decision_id.trim().is_empty() {
            return Err(ExecutorError::InvalidDefinition(
                "controller claim finalization requires a non-empty decision_id".to_string(),
            ));
        }
        if !request.confirm_side_effect {
            return Err(ExecutorError::InvalidDefinition(
                "controller claim finalization requires confirm_side_effect=true".to_string(),
            ));
        }
        let (reason, recovery_evidence) = Self::validate_finalize_reason_and_evidence(&request)?;
        let decision_id = request.decision_id.trim().to_string();
        let lock = self.controller_application_lock(execution_id, &decision_id);
        let _guard = lock.lock().map_err(|_| {
            ExecutorError::RunnerBuildFailed(format!(
                "controller application lock poisoned for decision `{decision_id}`"
            ))
        })?;
        let decision = self.recorded_controller_decision(execution_id, &decision_id)?;
        let action = match request.action.as_deref().map(str::trim) {
            Some("") => {
                return Err(ExecutorError::InvalidDefinition(
                    "controller claim finalization action cannot be empty".to_string(),
                ));
            }
            Some(action) => action.to_string(),
            None => controller_application_action_for_decision(&decision.decision)?,
        };
        if !controller_application_action_matches_decision(&action, &decision.decision) {
            return Err(ExecutorError::PolicyDenied(format!(
                "controller decision `{decision_id}` requested `{}`, not application action `{action}`",
                decision.decision
            )));
        }
        let application_id = default_controller_application_id(&action, &decision_id);
        if let Some(requested_application_id) = request
            .application_id
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            && requested_application_id != application_id
        {
            return Err(ExecutorError::InvalidDefinition(format!(
                "controller claim finalization application_id is server-derived as `{application_id}`"
            )));
        }
        if let Some(existing) =
            self.applied_controller_application_for_decision(execution_id, &decision_id)?
        {
            if existing.action != action {
                return Err(ExecutorError::PolicyDenied(format!(
                    "controller decision `{decision_id}` was already applied by `{}`, not `{action}`",
                    existing.action
                )));
            }
            return Ok(controller_apply_response_from_application(
                execution_id,
                "already_applied",
                false,
                existing,
                None,
                None,
                Vec::new(),
            ));
        }
        let Some(claim) =
            self.controller_application_for_application_id(execution_id, &application_id)?
        else {
            return Err(ExecutorError::PolicyDenied(format!(
                "controller application `{application_id}` has no durable claim to finalize"
            )));
        };
        if claim.applied {
            return Ok(controller_apply_response_from_application(
                execution_id,
                "already_applied",
                false,
                claim,
                None,
                None,
                Vec::new(),
            ));
        }
        if claim.decision_id != decision_id
            || claim.action != action
            || claim.decision != decision.decision
        {
            return Err(ExecutorError::PolicyDenied(format!(
                "controller application `{application_id}` claim does not match decision `{decision_id}`"
            )));
        }
        if let (Some(requested), Some(claimed)) = (
            request.next_execution_id.as_deref(),
            claim.next_execution_id.as_deref(),
        ) && requested.trim() != claimed
        {
            return Err(ExecutorError::PolicyDenied(format!(
                "advance claim recorded next_execution_id `{claimed}`, not `{}`",
                requested.trim()
            )));
        }

        let next_execution_id = request
            .next_execution_id
            .clone()
            .or_else(|| claim.next_execution_id.clone());
        let parked_candidate = request
            .parked_candidate
            .clone()
            .or_else(|| claim.parked_candidate.clone());
        let promotion = request
            .promotion
            .clone()
            .or_else(|| claim.promotion.clone());
        Self::validate_finalize_claim_action_requirements(
            &action,
            parked_candidate.as_ref(),
            promotion.as_ref(),
        )?;
        validate_finalized_controller_claim_matches_side_effect(
            execution_id,
            &application_id,
            &action,
            &claim,
            parked_candidate.as_ref(),
            promotion.as_ref(),
        )?;

        let context = ExecutionControllerApplicationContext {
            decision_id,
            decision: decision.decision,
            application_id: Some(application_id),
            source: request.source.or_else(|| claim.source.clone()),
            reason: Some(reason.clone()),
        };
        self.finalize_controller_application_evidence(
            execution_id,
            context,
            &action,
            next_execution_id,
            parked_candidate,
            promotion,
            claim.memory_policy.clone(),
            claim.side_effect.clone(),
            reason,
            recovery_evidence,
        )
    }

    fn validate_finalize_reason_and_evidence(
        request: &ExecutionControllerApplyFinalizeRequest,
    ) -> Result<(String, Vec<String>), ExecutorError> {
        let reason = request
            .reason
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                ExecutorError::InvalidDefinition(
                    "controller claim finalization requires a non-empty reason".to_string(),
                )
            })?
            .to_string();
        let recovery_evidence = request
            .evidence
            .iter()
            .map(|value| value.trim())
            .filter(|value| !value.is_empty())
            .map(ToOwned::to_owned)
            .collect::<Vec<_>>();
        if recovery_evidence.is_empty() {
            return Err(ExecutorError::InvalidDefinition(
                "controller claim finalization requires at least one evidence string".to_string(),
            ));
        }
        Ok((reason, recovery_evidence))
    }

    fn validate_finalize_claim_action_requirements(
        action: &str,
        parked_candidate: Option<&kata_types::execution::ParkedExecution>,
        promotion: Option<&ExecutionWorkspacePromotion>,
    ) -> Result<(), ExecutorError> {
        match ControllerApplicationAction::try_from(action) {
            Ok(ControllerApplicationAction::Park) => {
                let parked = parked_candidate.ok_or_else(|| {
                    ExecutorError::InvalidDefinition(
                        "park claim finalization requires parked_candidate".to_string(),
                    )
                })?;
                if parked.parked_ref.trim().is_empty() || parked.commit_sha.trim().is_empty() {
                    return Err(ExecutorError::InvalidDefinition(
                        "parked_candidate requires non-empty parked_ref and commit_sha".to_string(),
                    ));
                }
            }
            Ok(ControllerApplicationAction::Promote) => {
                if promotion.is_none() {
                    return Err(ExecutorError::InvalidDefinition(
                        "promote claim finalization requires promotion".to_string(),
                    ));
                }
            }
            Ok(
                ControllerApplicationAction::Advance
                | ControllerApplicationAction::PromoteThenAdvance,
            )
            | Err(_) => {
                return Err(ExecutorError::InvalidDefinition(format!(
                    "unsupported controller application action `{action}`"
                )));
            }
        }
        Ok(())
    }

    fn finalize_controller_application_evidence(
        &self,
        execution_id: Ulid,
        context: ExecutionControllerApplicationContext,
        action: &str,
        next_execution_id: Option<String>,
        parked_candidate: Option<kata_types::execution::ParkedExecution>,
        promotion: Option<ExecutionWorkspacePromotion>,
        memory_policy: Option<ExecutionControllerMemoryPolicyApplicationEvidence>,
        side_effect: Option<ExecutionControllerApplicationSideEffectEvidence>,
        reason: String,
        recovery_evidence: Vec<String>,
    ) -> Result<ExecutionControllerApplyResponse, ExecutorError> {
        let mut application = self.controller_application_evidence(
            execution_id,
            context,
            action,
            next_execution_id,
            parked_candidate,
            promotion,
            memory_policy,
            side_effect,
        )?;
        application.recovery = Some(ExecutionControllerApplicationRecoveryEvidence {
            mode: "finalize_observed".to_string(),
            source: application.source.clone(),
            reason,
            evidence: recovery_evidence,
        });
        persist_controller_application_evidence(
            self.dispatcher.ledger(),
            execution_id,
            application.clone(),
        )
        .map_err(|e| ExecutorError::RunnerBuildFailed(e.to_string()))?;
        Ok(controller_apply_response_from_application(
            execution_id,
            "finalized",
            true,
            application,
            None,
            None,
            Vec::new(),
        ))
    }

    pub(super) fn require_validation_criteria_for_promotion(
        &self,
        execution_id: Ulid,
    ) -> Result<(), ExecutorError> {
        let record = self
            .try_get_execution_by_ulid(execution_id)?
            .ok_or_else(|| ExecutorError::ExecutionNotFound(execution_id.to_string()))?;
        let (gate, _) = self.checked_promotion_evidence_for_record(execution_id, &record, None)?;
        if gate.active && gate.passed {
            return Ok(());
        }
        Err(ExecutorError::PolicyDenied(gate.reason.unwrap_or_else(
            || {
                "promotion requires at least one required validation criterion declared by the checked ExecutionProgram"
                    .to_string()
            },
        )))
    }

    /// Authorize the current candidate and return its identity fence from the
    /// same checked program and evidence. A failed authority read cannot become
    /// an `Unpinned` mutation, and callers need no separate permissive reread.
    pub(super) fn require_promotable_workspace_for_promotion(
        &self,
        execution_id: Ulid,
        provider: &dyn ExecutionWorkspaceProvider,
    ) -> Result<CandidateTreePin, ExecutorError> {
        let key = ExecutionWorkspaceKey::execution(execution_id);
        let status = require_standing_workspace(provider, execution_id)?;
        // The reports bind the RECORDED candidate — mint the expected side from
        // the same producer (see the snapshot site in `observation.rs`: a live-read
        // expected candidate reports `candidate_mismatch` on a promote the gate
        // would authorize).
        let recorded = provider
            .recorded_workspace_status(&key)
            .map_err(|e| ExecutorError::worktree(WorktreeFailure::Internal, e.to_string()))?
            .ok_or_else(|| {
                ExecutorError::worktree(
                    WorktreeFailure::Internal,
                    format!(
                        "execution workspace {execution_id} carries no recorded candidate status"
                    ),
                )
            })?;
        let expected_candidate =
            kata_workflow::worktree_isolation::validation_candidate_binding_for_recorded(
                execution_id,
                Some(provider.backend().as_str()),
                &recorded,
            )
            .map_err(|e| ExecutorError::worktree(WorktreeFailure::Internal, e.to_string()))?;
        let record = self
            .try_get_execution_by_ulid(execution_id)?
            .ok_or_else(|| ExecutorError::ExecutionNotFound(execution_id.to_string()))?;
        let (gate, candidate_tree) = self.checked_promotion_evidence_for_record(
            execution_id,
            &record,
            Some(&expected_candidate),
        )?;
        if !(gate.active && gate.passed) {
            return Err(ExecutorError::PolicyDenied(gate.reason.unwrap_or_else(
                || {
                    "promotion requires validation evidence bound to the current execution workspace candidate"
                        .to_string()
                },
            )));
        }
        match status.dirty {
            Some(false) => Ok(candidate_tree),
            Some(true) if provider.promotion_snapshots_dirty() => Ok(candidate_tree),
            Some(true) => {
                let changed_paths = status
                    .changed_paths
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>();
                let changed = if changed_paths.is_empty() {
                    "unknown changed paths".to_string()
                } else {
                    changed_paths.join(", ")
                };
                Err(ExecutorError::PolicyDenied(format!(
                    "promotion requires a clean execution workspace for provider {}; changed path(s): {changed}",
                    provider.backend().as_str()
                )))
            }
            None => Err(ExecutorError::PolicyDenied(
                "promotion requires readable execution workspace status".to_string(),
            )),
        }
    }

    pub(super) fn validation_criteria_gate_for_record_with_candidate(
        &self,
        execution_id: Ulid,
        record: &ExecutionRecord,
        expected_candidate: Option<&ExecutionValidationCandidateEvidence>,
    ) -> ValidationCriteriaGate {
        let program = match self.execution_program_for_execution(execution_id) {
            Ok(program) => Some(program),
            Err(error) => {
                warn!(
                    %execution_id,
                    error = %error,
                    "validation_criteria: checked execution program unavailable for read-only projection; mutation gates still require durable checked program authority"
                );
                None
            }
        };
        validation_criteria_gate(record, program.as_ref(), expected_candidate)
    }

    fn checked_promotion_evidence_for_record(
        &self,
        execution_id: Ulid,
        record: &ExecutionRecord,
        expected_candidate: Option<&ExecutionValidationCandidateEvidence>,
    ) -> Result<(ValidationCriteriaGate, CandidateTreePin), ExecutorError> {
        let program = self.execution_program_for_execution(execution_id).map_err(|err| {
            ExecutorError::PolicyDenied(format!(
                "promotion requires durable checked execution-program authority for execution {execution_id}; {err}"
            ))
        })?;
        Ok(
            kata_workflow::promotion_gate::candidate_coherent_promotion_gate(
                &program,
                &record.evidence.validation_reports,
                expected_candidate,
            ),
        )
    }

    fn controller_application_claim_evidence(
        &self,
        execution_id: Ulid,
        context: ExecutionControllerApplicationContext,
        action: &str,
        next_execution_id: Option<String>,
        parked_candidate: Option<kata_types::execution::ParkedExecution>,
        promotion: Option<ExecutionWorkspacePromotion>,
        memory_policy: Option<ExecutionControllerMemoryPolicyApplicationEvidence>,
        side_effect: Option<ExecutionControllerApplicationSideEffectEvidence>,
    ) -> Result<ExecutionControllerApplicationEvidence, ExecutorError> {
        let decision =
            self.validate_controller_application_context(execution_id, &context, action)?;
        let application_id = context
            .application_id
            .unwrap_or_else(|| default_controller_application_id(action, &context.decision_id));
        Ok(ExecutionControllerApplicationEvidence {
            schema_version: CONTROLLER_APPLICATION_EVIDENCE_SCHEMA_VERSION,
            application_id,
            decision_id: context.decision_id,
            decision: context.decision,
            action: action.to_string(),
            applied: false,
            applied_at_ms: now_ms(),
            source: context
                .source
                .or_else(|| Some("factory_controller".to_string())),
            reason: context.reason.or(decision.reason),
            error: None,
            next_execution_id,
            parked_candidate,
            promotion,
            memory_policy,
            side_effect,
            recovery: None,
        })
    }

    fn claim_controller_application(
        &self,
        execution_id: Ulid,
        application: ExecutionControllerApplicationEvidence,
    ) -> Result<bool, ExecutorError> {
        let claim_key = controller_application_claim_key(&application.application_id);
        let evidence = ExecutionEvidence {
            controller_applications: vec![application],
            ..ExecutionEvidence::default()
        };
        self.dispatcher
            .ledger()
            .append_execution_evidence_claimed(execution_id, &claim_key, evidence)
            .map(|record| record.is_some())
            .map_err(|e| ExecutorError::RunnerBuildFailed(e.to_string()))
    }

    pub(super) fn controller_application_for_application_id(
        &self,
        execution_id: Ulid,
        application_id: &str,
    ) -> Result<Option<ExecutionControllerApplicationEvidence>, ExecutorError> {
        let record = self
            .try_get_execution_by_ulid(execution_id)?
            .ok_or_else(|| ExecutorError::ExecutionNotFound(execution_id.to_string()))?;
        Ok(record
            .evidence
            .controller_applications
            .into_iter()
            .find(|application| application.application_id == application_id))
    }

    fn claimed_controller_application_response(
        &self,
        execution_id: Ulid,
        application_id: &str,
        initial_external_input_channel: Option<String>,
        initial_external_input_id: Option<String>,
        validation_blockers: Vec<String>,
    ) -> Result<ExecutionControllerApplyResponse, ExecutorError> {
        if let Some(existing) =
            self.controller_application_for_application_id(execution_id, application_id)?
        {
            let status = if existing.applied {
                "already_applied"
            } else {
                "apply_claimed"
            };
            return Ok(controller_apply_response_from_application(
                execution_id,
                status,
                false,
                existing,
                initial_external_input_channel,
                initial_external_input_id,
                validation_blockers,
            ));
        }
        Err(ExecutorError::PolicyDenied(format!(
            "controller application `{application_id}` is already claimed but no evidence row is visible"
        )))
    }

    pub(super) fn controller_application_evidence(
        &self,
        execution_id: Ulid,
        context: ExecutionControllerApplicationContext,
        action: &str,
        next_execution_id: Option<String>,
        parked_candidate: Option<kata_types::execution::ParkedExecution>,
        promotion: Option<ExecutionWorkspacePromotion>,
        memory_policy: Option<ExecutionControllerMemoryPolicyApplicationEvidence>,
        side_effect: Option<ExecutionControllerApplicationSideEffectEvidence>,
    ) -> Result<ExecutionControllerApplicationEvidence, ExecutorError> {
        let decision =
            self.validate_controller_application_context(execution_id, &context, action)?;
        let application_id = context
            .application_id
            .unwrap_or_else(|| default_controller_application_id(action, &context.decision_id));
        Ok(ExecutionControllerApplicationEvidence {
            schema_version: CONTROLLER_APPLICATION_EVIDENCE_SCHEMA_VERSION,
            application_id,
            decision_id: context.decision_id,
            decision: context.decision,
            action: action.to_string(),
            applied: true,
            applied_at_ms: now_ms(),
            source: context
                .source
                .or_else(|| Some("factory_controller".to_string())),
            reason: context.reason.or(decision.reason),
            error: None,
            next_execution_id,
            parked_candidate,
            promotion,
            memory_policy,
            side_effect,
            recovery: None,
        })
    }

    fn validate_controller_application_context(
        &self,
        execution_id: Ulid,
        context: &ExecutionControllerApplicationContext,
        action: &str,
    ) -> Result<ExecutionControllerDecisionEvidence, ExecutorError> {
        if context.decision_id.trim().is_empty() {
            return Err(ExecutorError::InvalidDefinition(
                "controller application requires a non-empty decision_id".to_string(),
            ));
        }
        if context.decision.trim().is_empty() {
            return Err(ExecutorError::InvalidDefinition(
                "controller application requires a non-empty decision".to_string(),
            ));
        }
        let decision = self.recorded_controller_decision(execution_id, &context.decision_id)?;
        if decision.decision != context.decision {
            return Err(ExecutorError::PolicyDenied(format!(
                "controller application decision `{}` does not match recorded decision `{}` for `{}`",
                context.decision, decision.decision, context.decision_id
            )));
        }
        if !controller_application_action_matches_decision(action, &decision.decision) {
            return Err(ExecutorError::PolicyDenied(format!(
                "controller decision `{}` requested `{}`, not application action `{action}`",
                context.decision_id, decision.decision
            )));
        }
        Ok(decision)
    }

    fn recorded_controller_decision(
        &self,
        execution_id: Ulid,
        decision_id: &str,
    ) -> Result<ExecutionControllerDecisionEvidence, ExecutorError> {
        let record = self
            .try_get_execution_by_ulid(execution_id)?
            .ok_or_else(|| ExecutorError::ExecutionNotFound(execution_id.to_string()))?;
        record
            .evidence
            .controller_decisions
            .into_iter()
            .find(|decision| decision.decision_id == decision_id)
            .ok_or_else(|| {
                ExecutorError::PolicyDenied(format!(
                    "controller decision `{decision_id}` was not recorded on execution `{execution_id}`"
                ))
            })
    }

    fn controller_application_lock(&self, execution_id: Ulid, decision_id: &str) -> Arc<Mutex<()>> {
        self.controller_application_locks
            .entry(format!("{execution_id}:{decision_id}"))
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    fn applied_controller_application_for_decision(
        &self,
        execution_id: Ulid,
        decision_id: &str,
    ) -> Result<Option<ExecutionControllerApplicationEvidence>, ExecutorError> {
        let record = self
            .try_get_execution_by_ulid(execution_id)?
            .ok_or_else(|| ExecutorError::ExecutionNotFound(execution_id.to_string()))?;
        Ok(record
            .evidence
            .controller_applications
            .into_iter()
            .rev()
            .find(|application| application.decision_id == decision_id && application.applied))
    }
}

/// The execution's workspace as the provider reports it, refused
/// [`WorktreeFailure::Missing`] when the provider registers none for the
/// execution — the check a promote and every park door that asks the provider to
/// write a park make before acting on the workspace. The jj provider registers
/// no workspace whose `.jj` directory is gone
/// ([`ExecutionWorkspaceProvider::lookup_workspace`]), so a workspace directory
/// removed outside kata is `Missing` here too. A failed read is
/// [`WorktreeFailure::Internal`].
pub(super) fn require_standing_workspace(
    provider: &dyn ExecutionWorkspaceProvider,
    execution_id: Ulid,
) -> Result<kata_effects_contract::ExecutionWorkspaceStatus, ExecutorError> {
    provider
        .workspace_status(&ExecutionWorkspaceKey::execution(execution_id))
        .map_err(|e| ExecutorError::worktree(WorktreeFailure::Internal, e.to_string()))?
        .ok_or_else(|| {
            ExecutorError::worktree(
                WorktreeFailure::Missing,
                format!("execution workspace {execution_id} is not registered"),
            )
        })
}

/// Whether `action` is a valid server-side apply action for `decision`, routed
/// through the canonical [`ControllerDecision`]/[`ControllerApplicationAction`]
/// algebra. Every `decision` has ONE default apply action
/// ([`ControllerDecision::application_action`]); the sole compound is
/// `promote_then_advance`, which additionally accepts a `continue` decision
/// (promote the validated candidate, then advance the follow-on wave). An
/// unknown action or decision — or a decision with no apply action
/// (`stop`/`ask_human`) — never matches.
fn controller_application_action_matches_decision(action: &str, decision: &str) -> bool {
    let (Ok(action), Ok(decision)) = (
        ControllerApplicationAction::try_from(action),
        ControllerDecision::try_from(decision),
    ) else {
        return false;
    };
    match action {
        // The compound apply has no 1:1 decision tag: it is the alternative
        // apply for a `continue` decision (promote-then-advance the next wave).
        ControllerApplicationAction::PromoteThenAdvance => decision == ControllerDecision::Continue,
        other => decision.application_action() == Some(other),
    }
}

fn controller_application_action_for_decision(decision: &str) -> Result<String, ExecutorError> {
    ControllerDecision::try_from(decision)
        .ok()
        .and_then(ControllerDecision::application_action)
        .map(|action| action.as_str().to_string())
        .ok_or_else(|| {
            ExecutorError::PolicyDenied(format!(
                "controller decision `{decision}` does not have a server-side apply action"
            ))
        })
}

fn default_controller_application_id(action: &str, decision_id: &str) -> String {
    format!("{action}:{decision_id}")
}

fn park_controller_application_side_effect(
    execution_id: Ulid,
    label: Option<&str>,
) -> ExecutionControllerApplicationSideEffectEvidence {
    ExecutionControllerApplicationSideEffectEvidence {
        kind: "park".to_string(),
        parked_ref: Some(parked_ref_name_for_label(execution_id, label)),
        next_execution_id: None,
        workflow_label: None,
        workflow_program_hash: None,
        external_input_channel: None,
        external_input_id: None,
        effective_cost_limit_micro_usd: None,
        cost_consumed_micro_usd: None,
        deadline_at_ms: None,
        next_wave_stage_timeout_ms: None,
        runtime_authority_source: None,
    }
}

fn validate_finalized_controller_claim_matches_side_effect(
    execution_id: Ulid,
    application_id: &str,
    action: &str,
    claim: &ExecutionControllerApplicationEvidence,
    parked_candidate: Option<&kata_types::execution::ParkedExecution>,
    promotion: Option<&ExecutionWorkspacePromotion>,
) -> Result<(), ExecutorError> {
    if let Some(candidate) = parked_candidate {
        validate_parked_execution_identity(execution_id, application_id, candidate)?;
    }
    if let Some(promotion) = promotion.or(claim.promotion.as_ref()) {
        validate_promotion_identity(execution_id, application_id, promotion)?;
    }
    let Some(side_effect) = claim.side_effect.as_ref() else {
        return Ok(());
    };
    match action {
        "park" => {
            if side_effect.kind != "park" {
                return Err(ExecutorError::PolicyDenied(format!(
                    "controller application `{application_id}` finalization expected side-effect kind `park`, got `{}`",
                    side_effect.kind
                )));
            }
            if let Some(claimed_ref) = side_effect.parked_ref.as_deref() {
                let observed_ref =
                    parked_candidate.map_or("<missing>", |candidate| candidate.parked_ref.as_str());
                if observed_ref != claimed_ref {
                    return Err(ExecutorError::PolicyDenied(format!(
                        "controller application `{application_id}` finalization parked_ref `{observed_ref}` does not match claimed side-effect parked_ref `{claimed_ref}`"
                    )));
                }
            }
        }
        "promote" => {
            if side_effect.kind != "promote" {
                return Err(ExecutorError::PolicyDenied(format!(
                    "controller application `{application_id}` finalization expected side-effect kind `promote`, got `{}`",
                    side_effect.kind
                )));
            }
        }
        other => {
            return Err(ExecutorError::InvalidDefinition(format!(
                "unsupported controller application action `{other}`"
            )));
        }
    }
    Ok(())
}

pub(super) fn validate_parked_execution_identity(
    execution_id: Ulid,
    application_id: &str,
    candidate: &kata_types::execution::ParkedExecution,
) -> Result<(), ExecutorError> {
    let Some(identity) = candidate.identity.as_ref() else {
        return Ok(());
    };
    validate_workspace_identity_execution_id(
        execution_id,
        application_id,
        "park",
        &identity.execution_id,
    )?;
    if let Some(target_ref) = identity.target_ref.as_deref()
        && target_ref != candidate.parked_ref
    {
        return Err(ExecutorError::PolicyDenied(format!(
            "controller application `{application_id}` parked identity target_ref `{target_ref}` does not match parked_ref `{}`",
            candidate.parked_ref
        )));
    }
    if let Some(target_commit) = identity.target_commit_sha.as_deref()
        && target_commit != candidate.commit_sha
    {
        return Err(ExecutorError::PolicyDenied(format!(
            "controller application `{application_id}` parked identity target_commit_sha `{target_commit}` does not match commit_sha `{}`",
            candidate.commit_sha
        )));
    }
    if let Some(workspace_commit) = identity.workspace_commit_sha.as_deref()
        && identity.target_commit_sha.is_none()
        && workspace_commit != candidate.commit_sha
    {
        return Err(ExecutorError::PolicyDenied(format!(
            "controller application `{application_id}` parked identity workspace_commit_sha `{workspace_commit}` does not match commit_sha `{}`",
            candidate.commit_sha
        )));
    }
    Ok(())
}

pub(super) fn validate_promotion_identity(
    execution_id: Ulid,
    application_id: &str,
    promotion: &ExecutionWorkspacePromotion,
) -> Result<(), ExecutorError> {
    let Some(identity) = promotion.identity.as_ref() else {
        return Ok(());
    };
    validate_workspace_identity_execution_id(
        execution_id,
        application_id,
        "promote",
        &identity.execution_id,
    )?;
    if let (Some(target_ref), Some(promoted_ref)) = (
        identity.target_ref.as_deref(),
        promotion.promoted_ref.as_deref(),
    ) && target_ref != promoted_ref
    {
        return Err(ExecutorError::PolicyDenied(format!(
            "controller application `{application_id}` promotion identity target_ref `{target_ref}` does not match promoted_ref `{promoted_ref}`"
        )));
    }
    if let (Some(target_commit), Some(promoted_commit)) = (
        identity.target_commit_sha.as_deref(),
        promotion.promoted_commit_sha.as_deref(),
    ) && target_commit != promoted_commit
    {
        return Err(ExecutorError::PolicyDenied(format!(
            "controller application `{application_id}` promotion identity target_commit_sha `{target_commit}` does not match promoted_commit_sha `{promoted_commit}`"
        )));
    }
    if let (Some(workspace_commit), Some(promoted_commit)) = (
        identity.workspace_commit_sha.as_deref(),
        promotion.promoted_commit_sha.as_deref(),
    ) && identity.target_commit_sha.is_none()
        && workspace_commit != promoted_commit
    {
        return Err(ExecutorError::PolicyDenied(format!(
            "controller application `{application_id}` promotion identity workspace_commit_sha `{workspace_commit}` does not match promoted_commit_sha `{promoted_commit}`"
        )));
    }
    Ok(())
}

fn validate_workspace_identity_execution_id(
    execution_id: Ulid,
    application_id: &str,
    action: &str,
    observed_execution_id: &str,
) -> Result<(), ExecutorError> {
    let expected = execution_id.to_string();
    if observed_execution_id != expected {
        return Err(ExecutorError::PolicyDenied(format!(
            "controller application `{application_id}` {action} identity execution_id `{observed_execution_id}` does not match execution `{expected}`"
        )));
    }
    Ok(())
}

pub(super) fn controller_apply_response_from_application(
    execution_id: Ulid,
    status: &str,
    applied: bool,
    application: ExecutionControllerApplicationEvidence,
    initial_external_input_channel: Option<String>,
    initial_external_input_id: Option<String>,
    validation_blockers: Vec<String>,
) -> ExecutionControllerApplyResponse {
    ExecutionControllerApplyResponse {
        status: status.to_string(),
        execution_id: execution_id.to_string(),
        decision_id: application.decision_id.clone(),
        decision: application.decision.clone(),
        action: application.action.clone(),
        applied,
        reason: application.reason.clone(),
        parked_candidate: application.parked_candidate.clone(),
        promotion: application.promotion.clone(),
        next_execution_id: application.next_execution_id.clone(),
        initial_external_input_channel,
        initial_external_input_id,
        validation_blockers,
        controller_application: Some(application),
    }
}

fn controller_application_claim_key(application_id: &str) -> String {
    format!("controller_application:{application_id}")
}

#[cfg(test)]
mod controller_decision_evidence_tests {
    use super::super::evidence_merge::{
        controller_completion_evidence, controller_decision_scope_evidence,
    };

    /// An LLM controller can emit
    /// `scope.validation_blockers = ["none", "N/A", ""]` — natural-language
    /// sentinels meaning "no blocker". The parse must coerce these to the
    /// canonical empty list so they never count as real blockers downstream.
    #[test]
    fn controller_decision_scope_evidence_strips_sentinel_validation_blockers() {
        let value = serde_json::json!({
            "decision": "park",
            "scope": {
                "summary": "park: protected-properties doc",
                "owned_paths": ["docs/architecture/protected-properties.md"],
                "validation_blockers": ["none", "N/A", ""],
            },
        });
        let scope = controller_decision_scope_evidence(&value)
            .expect("scope evidence present (owned_paths is non-empty)");
        assert!(
            scope.validation_blockers.is_empty(),
            "sentinel-only blockers must normalize to empty, got {:?}",
            scope.validation_blockers
        );
    }

    /// Companion to the sentinel-stripping test: a genuine blocker survives the
    /// coercion so a real validation failure is still surfaced.
    #[test]
    fn controller_decision_scope_evidence_retains_real_validation_blocker() {
        let value = serde_json::json!({
            "decision": "repair",
            "scope": {
                "owned_paths": ["crates/api"],
                "validation_blockers": ["none", "missing test coverage"],
            },
        });
        let scope = controller_decision_scope_evidence(&value).expect("scope evidence present");
        assert_eq!(
            scope.validation_blockers,
            vec!["missing test coverage".to_string()]
        );
    }

    /// Completion `blockers` is the same LLM artifact as scope's list and must
    /// receive the identical sentinel coercion; `remaining` (free-text next
    /// steps) must be left untouched.
    #[test]
    fn controller_completion_evidence_strips_sentinel_blockers_but_keeps_remaining() {
        let value = serde_json::json!({
            "completion": {
                "status": "complete",
                "validation_passed": true,
                "remaining": ["none"],
                "blockers": ["none"],
            },
        });
        let completion =
            controller_completion_evidence(&value).expect("completion evidence present");
        assert!(
            completion.blockers.is_empty(),
            "sentinel blockers normalize to empty"
        );
        assert_eq!(
            completion.remaining,
            vec!["none".to_string()],
            "remaining is free-text and must not be coerced"
        );
    }
}
