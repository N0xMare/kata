//! Observe-first resumption of claimed controller applications.
//!
//! A claim persisted `applied == false` before its workspace side effect is
//! resumed here, on retry and by the boot sweep: already-visible durable evidence
//! (a parked ref, a promoted workspace) is observed and adopted before anything is
//! re-applied. See `controller_application` for the claim-before-effect half.

use super::controller_application::{
    controller_apply_response_from_application, require_standing_workspace,
    validate_parked_execution_identity, validate_promotion_identity,
};
#[allow(clippy::wildcard_imports)]
use super::*;

impl WorkflowExecutor {
    pub(super) fn resume_claimed_park_controller_application(
        &self,
        execution_id: Ulid,
        context: ExecutionControllerApplicationContext,
        application_id: &str,
        label: Option<&str>,
    ) -> Result<ExecutionControllerApplyResponse, ExecutorError> {
        let Some(claim) =
            self.controller_application_for_application_id(execution_id, application_id)?
        else {
            return Err(ExecutorError::PolicyDenied(format!(
                "controller application `{application_id}` has no durable claim to resume"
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
        if claim.decision_id != context.decision_id
            || claim.decision != context.decision
            || claim.action != "park"
        {
            return Err(ExecutorError::PolicyDenied(format!(
                "controller application `{application_id}` claim does not match decision `{}`",
                context.decision_id
            )));
        }
        let Some(side_effect) = claim.side_effect.as_ref() else {
            return Err(ExecutorError::PolicyDenied(
                "resume_claimed_side_effect for `park` requires side-effect claim metadata; use factory finalize for older claims".to_string(),
            ));
        };
        if side_effect.kind != "park" {
            return Err(ExecutorError::PolicyDenied(
                "resume_claimed_side_effect for `park` requires a park side-effect claim"
                    .to_string(),
            ));
        }
        let Some(claimed_parked_ref) = side_effect
            .parked_ref
            .as_deref()
            .filter(|value| !value.trim().is_empty())
        else {
            return Err(ExecutorError::PolicyDenied(
                "resume_claimed_side_effect for `park` requires side-effect parked_ref metadata; use factory finalize for older claims".to_string(),
            ));
        };
        if let Some(value) = label.filter(|value| !value.trim().is_empty()) {
            let requested_ref = parked_ref_name_for_label(execution_id, Some(value));
            if requested_ref != claimed_parked_ref {
                return Err(ExecutorError::PolicyDenied(format!(
                    "resume_claimed_side_effect for `park` must use claimed parked ref `{claimed_parked_ref}`, not `{requested_ref}`"
                )));
            }
        }

        let provider = self.workspace_provider.as_ref().ok_or_else(|| {
            ExecutorError::worktree(
                WorktreeFailure::Unavailable,
                "no workspace provider attached to this executor; \
                 claimed candidate parking cannot be resumed on stateless nodes"
                    .to_string(),
            )
        })?;
        let claimed_label = claimed_parked_ref.strip_prefix("parked/");
        let candidate = if let Some(parked) =
            self.observed_parked_workspace_for_claim(execution_id, &claim)?
        {
            ParkedWorkspace {
                ref_name: parked.parked_ref,
                commit_sha: parked.commit_sha,
                identity: parked.identity,
            }
        } else {
            require_standing_workspace(provider.as_ref(), execution_id)?;
            provider
                .park_workspace(
                    &ExecutionWorkspaceKey::execution(execution_id),
                    claimed_label,
                )
                .map_err(|e| ExecutorError::worktree(WorktreeFailure::Internal, e.to_string()))?
        };
        persist_parked_candidate_evidence(
            self.dispatcher.ledger(),
            execution_id,
            &candidate,
            false,
        )
        .map_err(|e| ExecutorError::RunnerBuildFailed(e.to_string()))?;
        let parked = candidate.to_parked_execution();
        let resumed_context = ExecutionControllerApplicationContext {
            decision_id: context.decision_id,
            decision: context.decision,
            application_id: Some(claim.application_id.clone()),
            source: context
                .source
                .or_else(|| claim.source.clone())
                .or_else(|| Some("factory_controller_resume".to_string())),
            reason: context.reason.or_else(|| claim.reason.clone()).or_else(|| {
                Some(
                    "operator requested retry of claimed park side effect after no durable parked-candidate evidence was visible"
                        .to_string(),
                )
            }),
        };
        let mut application = self.controller_application_evidence(
            execution_id,
            resumed_context,
            "park",
            None,
            Some(parked.clone()),
            None,
            claim.memory_policy.clone(),
            claim.side_effect.clone(),
        )?;
        application.recovery = Some(ExecutionControllerApplicationRecoveryEvidence {
            mode: "resume_claimed_side_effect".to_string(),
            source: application.source.clone(),
            reason: "operator requested retry of claimed park side effect".to_string(),
            evidence: vec![
                format!("application_id={application_id}"),
                "action=park".to_string(),
                format!("parked_ref={}", parked.parked_ref),
                format!("commit_sha={}", parked.commit_sha),
            ],
        });
        persist_controller_application_evidence(
            self.dispatcher.ledger(),
            execution_id,
            application.clone(),
        )
        .map_err(|e| ExecutorError::RunnerBuildFailed(e.to_string()))?;
        Ok(controller_apply_response_from_application(
            execution_id,
            "resumed",
            true,
            application,
            None,
            None,
            Vec::new(),
        ))
    }

    fn observed_parked_workspace_for_claim(
        &self,
        execution_id: Ulid,
        claim: &ExecutionControllerApplicationEvidence,
    ) -> Result<Option<kata_types::execution::ParkedExecution>, ExecutorError> {
        if let Some(parked) = claim.parked_candidate.as_ref()
            && !parked.parked_ref.trim().is_empty()
            && !parked.commit_sha.trim().is_empty()
        {
            return Ok(Some(parked.clone()));
        }
        let Some(ref_name) = claim
            .side_effect
            .as_ref()
            .filter(|side_effect| side_effect.kind == "park")
            .and_then(|side_effect| side_effect.parked_ref.as_deref())
            .map(str::trim)
            .filter(|value| !value.is_empty())
        else {
            return Ok(None);
        };
        let Some(provider) = self.workspace_provider.as_ref() else {
            return Ok(None);
        };
        let Some(candidate) = provider
            .lookup_parked_workspace(&ExecutionWorkspaceKey::execution(execution_id), ref_name)
            .map_err(|e| ExecutorError::worktree(WorktreeFailure::Internal, e.to_string()))?
        else {
            return Ok(None);
        };
        if candidate.ref_name != ref_name {
            return Err(ExecutorError::worktree(
                WorktreeFailure::Internal,
                format!(
                    "workspace provider returned parked ref `{}`, expected `{ref_name}`",
                    candidate.ref_name
                ),
            ));
        }
        if candidate.commit_sha.trim().is_empty() {
            return Ok(None);
        }
        Ok(Some(candidate.to_parked_execution()))
    }

    /// OBSERVE-ONLY: has this promote claim's side effect DURABLY LANDED?
    /// Mirrors [`Self::observed_parked_workspace_for_claim`] for promote. Two
    /// observation sources, in order:
    ///
    /// 1. Durable promotion evidence already on the claim — `promoted_ref` +
    ///    `promoted_commit_sha` populated means the promotion completed (only
    ///    [`promotion_with_promoted_workspace`] sets them). Surfaced directly,
    ///    no provider probe needed.
    /// 2. Otherwise probe the provider: has the trusted base ref (from the
    ///    claim's promotion identity) advanced to the candidate workspace
    ///    commit? This is the durable, provider-observable landed signal.
    ///
    /// Returns `None` when the promotion is not yet observable — the caller then
    /// leaves the claim `apply_claimed` (reconcile) or re-drives it (resume).
    /// NEVER runs a side effect.
    fn observed_promoted_workspace_for_claim(
        &self,
        execution_id: Ulid,
        claim: &ExecutionControllerApplicationEvidence,
    ) -> Result<Option<PromotedWorkspace>, ExecutorError> {
        let Some(promotion) = claim.promotion.as_ref() else {
            return Ok(None);
        };
        // (1) Durable promotion evidence already recorded on the claim.
        if let (Some(ref_name), Some(commit_sha)) = (
            promotion
                .promoted_ref
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty()),
            promotion
                .promoted_commit_sha
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty()),
        ) {
            return Ok(Some(PromotedWorkspace {
                ref_name: ref_name.to_string(),
                commit_sha: commit_sha.to_string(),
                identity: promotion.identity.clone(),
            }));
        }
        // (2) Provider-observable base-ref advancement to the candidate commit.
        let Some(identity) = promotion.identity.as_ref() else {
            return Ok(None);
        };
        let base_ref = identity
            .base_ref
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty());
        // The candidate the promote fast-forwards the base onto: prefer an
        // explicit target commit, else the workspace HEAD recorded at claim time.
        let candidate = identity
            .target_commit_sha
            .as_deref()
            .or(identity.workspace_commit_sha.as_deref())
            .map(str::trim)
            .filter(|value| !value.is_empty());
        let (Some(base_ref), Some(candidate)) = (base_ref, candidate) else {
            return Ok(None);
        };
        let Some(provider) = self.workspace_provider.as_ref() else {
            return Ok(None);
        };
        provider
            .lookup_promoted_workspace(
                &ExecutionWorkspaceKey::execution(execution_id),
                base_ref,
                candidate,
            )
            .map_err(|e| ExecutorError::worktree(WorktreeFailure::Internal, e.to_string()))
    }

    /// Operator/factory-gated in-band retry of a claimed-but-unapplied PROMOTE
    /// side effect. The counterpart to
    /// [`Self::resume_claimed_park_controller_application`]. OBSERVE-FIRST for
    /// idempotency: [`ExecutionWorkspaceProvider::promote_workspace`] is NOT
    /// idempotent (it ff-merges the base then removes the workspace, so a
    /// re-drive after removal fails), so this only re-drives when the promotion
    /// demonstrably did NOT land; if it already landed it reconciles from the
    /// observed evidence WITHOUT re-driving.
    ///
    /// This re-drive belongs ONLY to this operator-gated resume path — the boot
    /// sweep and the shared reconcile arm stay observe-only.
    pub(super) fn resume_claimed_promote_controller_application(
        &self,
        execution_id: Ulid,
        context: ExecutionControllerApplicationContext,
        application_id: &str,
    ) -> Result<ExecutionControllerApplyResponse, ExecutorError> {
        let Some(claim) =
            self.controller_application_for_application_id(execution_id, application_id)?
        else {
            return Err(ExecutorError::PolicyDenied(format!(
                "controller application `{application_id}` has no durable claim to resume"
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
        if claim.decision_id != context.decision_id
            || claim.decision != context.decision
            || claim.action != "promote"
        {
            return Err(ExecutorError::PolicyDenied(format!(
                "controller application `{application_id}` claim does not match decision `{}`",
                context.decision_id
            )));
        }
        let Some(base_promotion) = claim.promotion.clone() else {
            return Err(ExecutorError::PolicyDenied(
                "resume_claimed_side_effect for `promote` requires promotion claim metadata; use factory finalize for older claims".to_string(),
            ));
        };
        let provider = self.workspace_provider.as_ref().ok_or_else(|| {
            ExecutorError::worktree(
                WorktreeFailure::Unavailable,
                "no workspace provider attached to this executor; \
                 claimed promotion cannot be resumed on stateless nodes"
                    .to_string(),
            )
        })?;

        // OBSERVE-FIRST: only re-drive when the promotion demonstrably did NOT
        // land. If it already landed (base ref advanced / durable evidence),
        // reconcile from the observed promotion instead of re-driving a
        // non-idempotent promote_workspace against an already-removed workspace.
        let (promoted, redriven) = if let Some(promoted) =
            self.observed_promoted_workspace_for_claim(execution_id, &claim)?
        {
            (promoted, false)
        } else {
            // The durable claim records an earlier authorization. A surviving
            // candidate may have changed since that attempt; re-drive only after
            // every required proof authorizes its current contents again.
            let candidate_tree =
                self.require_promotable_workspace_for_promotion(execution_id, provider.as_ref())?;
            let landing_branch = self.frozen_landing_branch(execution_id)?;
            let promoted = provider
                .promote_workspace(
                    &ExecutionWorkspaceKey::execution(execution_id),
                    &candidate_tree,
                    landing_branch.as_deref(),
                )
                .map_err(Self::operator_promote_error)?;
            (promoted, true)
        };
        let promotion = promotion_with_promoted_workspace(base_promotion, &promoted);
        let resumed_context = ExecutionControllerApplicationContext {
            decision_id: context.decision_id,
            decision: context.decision,
            application_id: Some(claim.application_id.clone()),
            source: context
                .source
                .or_else(|| claim.source.clone())
                .or_else(|| Some("factory_controller_resume".to_string())),
            reason: context.reason.or_else(|| claim.reason.clone()).or_else(|| {
                Some("operator requested retry of claimed promote side effect".to_string())
            }),
        };
        let mut application = self.controller_application_evidence(
            execution_id,
            resumed_context,
            "promote",
            None,
            None,
            Some(promotion.clone()),
            claim.memory_policy.clone(),
            claim.side_effect.clone(),
        )?;
        application.recovery = Some(ExecutionControllerApplicationRecoveryEvidence {
            mode: "resume_claimed_side_effect".to_string(),
            source: application.source.clone(),
            reason: if redriven {
                "operator requested retry of claimed promote side effect; \
                 promotion was not observable, so it was re-driven"
                    .to_string()
            } else {
                "operator requested retry of claimed promote side effect; \
                 promotion was already observable, so it was reconciled without re-driving"
                    .to_string()
            },
            evidence: vec![
                format!("application_id={application_id}"),
                "action=promote".to_string(),
                format!("redriven={redriven}"),
                format!(
                    "promoted_ref={}",
                    promotion.promoted_ref.clone().unwrap_or_default()
                ),
                format!(
                    "promoted_commit_sha={}",
                    promotion.promoted_commit_sha.clone().unwrap_or_default()
                ),
            ],
        });
        persist_controller_application_evidence(
            self.dispatcher.ledger(),
            execution_id,
            application.clone(),
        )
        .map_err(|e| ExecutorError::RunnerBuildFailed(e.to_string()))?;
        Ok(controller_apply_response_from_application(
            execution_id,
            "resumed",
            true,
            application,
            None,
            None,
            Vec::new(),
        ))
    }

    pub(super) fn reconcile_claimed_controller_application(
        &self,
        execution_id: Ulid,
        context: &ExecutionControllerApplicationContext,
        action: &str,
        application_id: &str,
    ) -> Result<Option<ExecutionControllerApplicationEvidence>, ExecutorError> {
        let Some(claim) =
            self.controller_application_for_application_id(execution_id, application_id)?
        else {
            return Ok(None);
        };
        if claim.applied {
            return Ok(Some(claim));
        }
        if claim.decision_id != context.decision_id
            || claim.decision != context.decision
            || claim.action != action
        {
            return Err(ExecutorError::PolicyDenied(format!(
                "controller application `{application_id}` claim does not match decision `{}`",
                context.decision_id
            )));
        }

        match action {
            "advance" | "promote_then_advance" => {
                let Some(next_execution_id) = claim.next_execution_id.as_deref() else {
                    return Ok(None);
                };
                let Ok(next_ulid) = Ulid::from_string(next_execution_id) else {
                    return Ok(None);
                };
                if self.try_get_execution_by_ulid(next_ulid)?.is_none() {
                    return Ok(None);
                }
                if action == "promote_then_advance" && claim.promotion.is_none() {
                    return Ok(None);
                }
                let mut evidence = vec![format!("next_execution_id={next_execution_id}")];
                if let Some(promotion) = claim.promotion.as_ref() {
                    evidence.push(format!("promotion_status={}", promotion.status));
                }
                self.reconcile_observed_controller_application(
                    execution_id,
                    context,
                    &claim,
                    Some(next_execution_id.to_string()),
                    None,
                    claim.promotion.clone(),
                    if action == "promote_then_advance" {
                        "claimed promotion and next execution are visible in controller application evidence"
                    } else {
                        "claimed next execution is visible in the executor ledger"
                    },
                    evidence,
                )
                .map(Some)
            }
            "park" => {
                let record = self
                    .try_get_execution_by_ulid(execution_id)?
                    .ok_or_else(|| ExecutorError::ExecutionNotFound(execution_id.to_string()))?;
                let parked_from_evidence = record.evidence.parked_candidate.clone();
                let parked = match parked_from_evidence.clone() {
                    Some(parked) => Some(parked),
                    None => self.observed_parked_workspace_for_claim(execution_id, &claim)?,
                };
                let Some(parked) = parked else {
                    return Ok(None);
                };
                if parked.parked_ref.trim().is_empty() || parked.commit_sha.trim().is_empty() {
                    return Ok(None);
                }
                if parked_from_evidence.is_none() {
                    persist_parked_candidate_evidence(
                        self.dispatcher.ledger(),
                        execution_id,
                        &ParkedWorkspace {
                            ref_name: parked.parked_ref.clone(),
                            commit_sha: parked.commit_sha.clone(),
                            identity: parked.identity.clone(),
                        },
                        false,
                    )
                    .map_err(|e| ExecutorError::RunnerBuildFailed(e.to_string()))?;
                }
                let reason = if parked_from_evidence.is_some() {
                    "durable parked-candidate evidence is visible in the execution record"
                } else {
                    "claimed parked ref is visible in the workspace provider"
                };
                self.reconcile_observed_controller_application(
                    execution_id,
                    context,
                    &claim,
                    None,
                    Some(parked.clone()),
                    None,
                    reason,
                    vec![
                        format!("parked_ref={}", parked.parked_ref),
                        format!("commit_sha={}", parked.commit_sha),
                    ],
                )
                .map(Some)
            }
            "promote" => {
                // The promote reconcile arm. OBSERVE-ONLY (honors the fail-closed / reconcile-only
                // contract shared with the boot sweep — NO re-drive here): if the
                // promotion is already durably visible (durable promotion
                // evidence on the claim, or the trusted base ref observably
                // advanced to the candidate commit), append `reconcile_observed`
                // evidence and flip the claim applied. Otherwise `Ok(None)` — the
                // claim stays `apply_claimed` for an operator-driven resume.
                let Some(promoted) =
                    self.observed_promoted_workspace_for_claim(execution_id, &claim)?
                else {
                    return Ok(None);
                };
                let Some(base_promotion) = claim.promotion.clone() else {
                    return Ok(None);
                };
                let promotion = promotion_with_promoted_workspace(base_promotion, &promoted);
                self.reconcile_observed_controller_application(
                    execution_id,
                    context,
                    &claim,
                    None,
                    None,
                    Some(promotion),
                    "trusted base ref is observably advanced to the promoted candidate commit",
                    vec![
                        format!("promoted_ref={}", promoted.ref_name),
                        format!("promoted_commit_sha={}", promoted.commit_sha),
                    ],
                )
                .map(Some)
            }
            _ => Ok(None),
        }
    }

    /// Boot-time durability sweep: reconcile every interrupted (`apply_claimed`)
    /// controller-application claim from already-visible evidence.
    ///
    /// When the main crashes after a controller decision's side effect was
    /// durably *claimed* (`applied == false`) but before the application
    /// evidence could be flipped to `applied == true`, the claim is left
    /// dangling. [`Self::resume_in_flight_runs`] only re-drives non-terminal
    /// *stage* state; it never inspects controller-application evidence, so
    /// without this sweep such a claim would only reconcile on an explicit
    /// operator `--resume-claimed-side-effect` / finalize retry. This method
    /// runs the same reconcile-only convergence automatically at boot.
    ///
    /// **Reconcile-only and fail-closed.** It delegates entirely to
    /// [`Self::reconcile_claimed_controller_application`], which NEVER submits a
    /// wave, parks a workspace, or runs a promotion — it only appends
    /// `reconcile_observed` evidence when the side effect is *already* visible
    /// (next execution present / parked ref present in the
    /// workspace / durable parked-candidate evidence present). A claim whose
    /// side effect is not yet observable stays `apply_claimed` and is counted in
    /// `left_claimed`; it is never marked applied. Re-running every boot is a
    /// no-op for already-applied claims (the inner reconcile early-returns the
    /// existing claim when `claim.applied` is already true).
    ///
    /// **Boot-non-fatal.** Each per-execution / per-claim step is isolated: an
    /// error is logged and counted in `errored`, then the sweep continues. The
    /// method never panics and never returns `Err`, so a single bad row cannot
    /// abort boot.
    ///
    /// # THE DISCOVERY IS THE NUCLEUS
    ///
    /// A discovery that answered EMPTY while the nucleus still holds every
    /// execution would make this sweep scan zero executions and reconcile nothing.
    /// Its whole product is the reconcile, so the leg would not degrade, it would
    /// go **DARK**, with the tell that the summary reports `scanned: 0` and reads
    /// exactly like a clean boot.
    ///
    /// [`Self::try_known_execution_ids`] is the construction that already exists
    /// for this question — the nucleus's `lifecycle_execution_ids()` — and it is
    /// what `list_executions` already discovers through.
    /// Reusing it rather than spelling a second enumeration here is the point: two
    /// enumerations of "every execution this daemon knows" is how the two come to
    /// disagree. An id with nothing to reconcile costs nothing but a
    /// `get_execution` that answers `None` or a record with no unapplied claim —
    /// both already `continue` arms.
    ///
    /// **An unreadable nucleus is FAIL-CLOSED, and it is the one path that does
    /// not "log and continue".** Candidate discovery IS lifecycle authority: a
    /// sweep that silently scans an empty set is indistinguishable from a boot
    /// with nothing to reconcile, which is the failure this section exists to
    /// remove. So the error is counted in `errored` — and `boot.rs` refuses
    /// readiness on `errors > 0`, exactly as it already does for the recovery
    /// scan one call earlier. The method still never returns `Err`.
    #[tracing::instrument(
        name = "workflow.reconcile_claimed_controller_applications_at_boot",
        skip_all
    )]
    pub fn reconcile_claimed_controller_applications_at_boot(
        &self,
    ) -> BootControllerApplicationReconcileSummary {
        let mut summary = BootControllerApplicationReconcileSummary::default();
        let execution_ids = match self.try_known_execution_ids() {
            Ok(ids) => {
                // Deterministic sweep order. The ids arrive as a `HashSet`, and
                // a boot summary whose per-execution log lines reorder run to run
                // is harder to diff than one that does not; nothing here depends
                // on the order, because every claim is reconciled independently.
                let mut ids: Vec<Ulid> = ids.into_iter().collect();
                ids.sort_unstable();
                ids
            }
            Err(error) => {
                summary.errored += 1;
                error!(
                    %error,
                    "boot reconcile: could not enumerate the executions to reconcile; \
                     refusing to report a clean sweep over a set that could not be read"
                );
                return summary;
            }
        };
        for execution_id in execution_ids {
            let Some(record) = self.get_execution(&execution_id.to_string()) else {
                continue;
            };
            for claim in &record.evidence.controller_applications {
                if claim.applied {
                    continue;
                }
                summary.scanned += 1;
                let application_id = claim.application_id.clone();
                // Reconstruct the application context from the durable claim so
                // the reconcile path can re-validate it against the recorded
                // controller decision. `source`/`reason` fall back to a stable
                // boot marker when the claim carried none.
                let context = ExecutionControllerApplicationContext {
                    decision_id: claim.decision_id.clone(),
                    decision: claim.decision.clone(),
                    application_id: Some(application_id.clone()),
                    source: claim
                        .source
                        .clone()
                        .or_else(|| Some("factory_boot_reconcile".to_string())),
                    reason: claim.reason.clone(),
                };
                match self.reconcile_claimed_controller_application(
                    execution_id,
                    &context,
                    &claim.action,
                    &application_id,
                ) {
                    Ok(Some(_application)) => {
                        summary.reconciled += 1;
                        info!(
                            %execution_id,
                            application_id = %application_id,
                            action = %claim.action,
                            decision_id = %claim.decision_id,
                            "boot reconcile: claimed controller application reconciled from \
                             already-visible side effect"
                        );
                    }
                    Ok(None) => {
                        summary.left_claimed += 1;
                        info!(
                            %execution_id,
                            application_id = %application_id,
                            action = %claim.action,
                            decision_id = %claim.decision_id,
                            "boot reconcile: claimed controller application side effect not yet \
                             visible; leaving apply_claimed for a later operator-driven retry"
                        );
                    }
                    Err(e) => {
                        summary.errored += 1;
                        warn!(
                            %execution_id,
                            application_id = %application_id,
                            action = %claim.action,
                            decision_id = %claim.decision_id,
                            error = %e,
                            "boot reconcile: claimed controller application reconcile errored; \
                             leaving apply_claimed and continuing boot"
                        );
                    }
                }
            }
        }
        if summary.scanned > 0 {
            info!(
                scanned = summary.scanned,
                reconciled = summary.reconciled,
                left_claimed = summary.left_claimed,
                errored = summary.errored,
                "boot reconcile: claimed controller-application sweep complete"
            );
        }
        summary
    }

    fn reconcile_observed_controller_application(
        &self,
        execution_id: Ulid,
        context: &ExecutionControllerApplicationContext,
        claim: &ExecutionControllerApplicationEvidence,
        next_execution_id: Option<String>,
        parked_candidate: Option<kata_types::execution::ParkedExecution>,
        promotion: Option<ExecutionWorkspacePromotion>,
        reason: &str,
        evidence: Vec<String>,
    ) -> Result<ExecutionControllerApplicationEvidence, ExecutorError> {
        if let Some(candidate) = parked_candidate.as_ref() {
            validate_parked_execution_identity(execution_id, &claim.application_id, candidate)?;
        }
        if let Some(promotion) = promotion.as_ref() {
            validate_promotion_identity(execution_id, &claim.application_id, promotion)?;
        }
        let reconciled_context = ExecutionControllerApplicationContext {
            decision_id: context.decision_id.clone(),
            decision: context.decision.clone(),
            application_id: Some(claim.application_id.clone()),
            source: claim
                .source
                .clone()
                .or_else(|| Some("factory_controller_reconcile".to_string())),
            reason: claim.reason.clone().or_else(|| Some(reason.to_string())),
        };
        let mut application = self.controller_application_evidence(
            execution_id,
            reconciled_context,
            &claim.action,
            next_execution_id.or_else(|| claim.next_execution_id.clone()),
            parked_candidate.or_else(|| claim.parked_candidate.clone()),
            promotion.or_else(|| claim.promotion.clone()),
            claim.memory_policy.clone(),
            claim.side_effect.clone(),
        )?;
        application.recovery = Some(ExecutionControllerApplicationRecoveryEvidence {
            mode: "reconcile_observed".to_string(),
            source: application.source.clone(),
            reason: reason.to_string(),
            evidence,
        });
        persist_controller_application_evidence(
            self.dispatcher.ledger(),
            execution_id,
            application.clone(),
        )
        .map_err(|e| ExecutorError::RunnerBuildFailed(e.to_string()))?;
        Ok(application)
    }
}
