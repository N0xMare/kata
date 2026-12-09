//! Approval gates: listing pending approvals and deciding (approve / reject) a
//! gate on the plane that owns it.

#[allow(clippy::wildcard_imports)]
use super::*;

impl WorkflowExecutor {
    /// Every assignment currently parked in `AwaitingApproval`, projected into a
    /// `PendingApproval`: the body of `GET /api/v1/approvals`, and the population
    /// from which `op_dispatch`'s contract request disambiguates a gate.
    ///
    /// # Read from the deciding planes
    ///
    /// The whole discovery is
    /// [`Dispatcher::parked_approval_gates`](kata_workflow::dispatcher::Dispatcher::parked_approval_gates),
    /// the UNION reader — one construction for one question. The park REASON and the park ANCHOR
    /// travel on its value; both are chain-durable. A scan of the in-flight ledger projection would
    /// miss every durably parked gate with a 200 and an empty array — a plausible answer that reads
    /// as a real one ("nothing to approve").
    ///
    /// # No fabricated anchor
    ///
    /// `PendingApproval::awaiting_since_ms` is `Option<u64>`, so an absent anchor
    /// says so. A fabricated epoch `0` would also be the FIFO SORT KEY, sorting every
    /// anchorless gate ahead of genuinely older ones — see that field's doc.
    ///
    /// `None` sorts FIRST, the right polarity for a panel whose job is "oldest gate
    /// first": a gate of unknown age is the one an operator should look at. The
    /// tiebreak on assignment id makes the order TOTAL.
    ///
    /// # Failure
    ///
    /// PROPAGATES. Degrading an unreadable authority plane to an empty list is
    /// exactly the silent-empty-panel defect above, reached by a different road; the REST
    /// handler answers 500 so the operator is told the list could not be built
    /// rather than that it is empty.
    pub fn pending_approvals(&self) -> KataResult<Vec<PendingApproval>> {
        let mut invocations: BTreeMap<
            Ulid,
            (
                Option<ExecutionTarget>,
                Vec<kata_types::params::InvocationParam>,
            ),
        > = BTreeMap::new();
        let mut out = Vec::new();
        for gate in self.dispatcher.parked_approval_gates()? {
            let (target, params) = match invocations.entry(gate.execution_id) {
                std::collections::btree_map::Entry::Occupied(view) => view.get().clone(),
                std::collections::btree_map::Entry::Vacant(slot) => slot
                    .insert(self.approval_invocation_view(gate.execution_id)?)
                    .clone(),
            };
            out.push(PendingApproval {
                execution_id: gate.execution_id.to_string(),
                assignment_id: gate.assignment_id.to_string(),
                stage_name: gate.stage_name.to_string(),
                reason: gate.reason,
                awaiting_since_ms: gate.awaiting_since_ms,
                capsule: gate.capsule,
                workspace_effect: gate.workspace_effect,
                expansion: gate.expansion,
                target,
                params,
            });
        }
        out.sort_by(|a, b| {
            a.awaiting_since_ms
                .cmp(&b.awaiting_since_ms)
                .then_with(|| a.assignment_id.cmp(&b.assignment_id))
        });
        Ok(out)
    }

    /// What an approval gate shows of its execution's invocation: the target the
    /// admission froze, and every param the checked program declares NOT secret,
    /// with its admitted value. Both are read off the stored invocation, so the
    /// approver sees what the run was asked to do, not what a face says now.
    ///
    /// # Fail closed on secrets
    ///
    /// A param is listed only when the checked program DECLARES it and does not
    /// mark it `secret = True`: a param the program does not declare is
    /// withheld, and an execution holding an invocation but no readable program
    /// is an error — with no spec to read, no param can be shown as non-secret.
    ///
    /// # Errors
    ///
    /// A plane read failure, or an invocation whose checked program is absent
    /// or does not decode. `pending_approvals` propagates it.
    fn approval_invocation_view(
        &self,
        execution_id: Ulid,
    ) -> KataResult<(
        Option<ExecutionTarget>,
        Vec<kata_types::params::InvocationParam>,
    )> {
        let Some(stored) = self.execution_lifecycle.invocation(execution_id)? else {
            return Ok((None, Vec::new()));
        };
        let invocation = stored.invocation;
        if invocation.params.is_empty() {
            return Ok((invocation.target, Vec::new()));
        }
        let program = self
            .load_durable_execution_program(execution_id)
            .map_err(|error| {
                KataError::Storage(format!(
                    "read the checked program of execution {execution_id} to tell its secret \
                     params from the ones an approval gate shows: {error}"
                ))
            })?
            .ok_or_else(|| {
                KataError::Storage(format!(
                    "execution {execution_id} holds invocation params and no checked program, \
                     so no param can be shown as non-secret"
                ))
            })?;
        let params = invocation
            .params
            .into_iter()
            .filter(|param| {
                program
                    .params
                    .iter()
                    .any(|spec| spec.name == param.name && !spec.secret)
            })
            .collect();
        Ok((invocation.target, params))
    }

    /// Refuse an approve / reject whose assignment is not this execution's — the
    /// ownership gate ahead of both operator actions.
    ///
    /// # Why it asks the deciding plane
    ///
    /// It asks [`deciding_plane_assignment`], which resolves the row on whichever
    /// plane holds it. Refusing on absence from the in-flight ledger projection
    /// would refuse EVERY approve and EVERY reject of a durably parked gate:
    /// [`ApprovalFailure::UnknownAssignment`] is **404**, so the whole
    /// operator gate surface would answer "this gate does not exist" — on the one
    /// path an operator cannot route around.
    ///
    /// # The three HTTP-visible polarities, each chosen rather than inherited
    ///
    /// * **ABSENT on both planes → 404**. Neither plane holding an assignment is the
    ///   genuine not-found, and it stays the operator's answer.
    /// * **FOREIGN execution → 409**. A gate that exists but belongs elsewhere is a
    ///   conflict, not a miss.
    /// * **UNREADABLE plane → 500**: the chain is a database that can fail, and its
    ///   failure is [`ExecutorError::DurabilityFailed`], neither of the other two. A 404
    ///   here would tell the operator a durably parked gate is gone — the blank-panel
    ///   shape one level down — and a 409 would invite a retry against the same fault.
    ///
    /// # And which plane decides it
    ///
    /// One of the three decidable gate classes — a CAPSULE attempt, a workspace-effect
    /// gate, or an expansion gate. Anything else on the chain (a main-resolved attempt
    /// of another class, a workerless stage admission) resolves as
    /// [`GateRoute::Residual`], which both operator actions refuse by name.
    ///
    /// A capsule attempt is resolved on the capsule plane FIRST, so a durably parked
    /// capsule gate never answers 404.
    fn gate_route(
        &self,
        action: &str,
        execution_id: Ulid,
        assignment_id: Ulid,
    ) -> Result<GateRoute, ExecutorError> {
        let unreadable = |error: kata_types::error::KataError| {
            let error = ExecutorError::DurabilityFailed(format!(
                "read authoritative assignment before {action} assignment {assignment_id}: {error}"
            ));
            self.report_fatal(format!(
                "dispatch assignment authority read failed: {error}"
            ));
            error
        };
        let (held_by, route) = if let Some(owner) = self
            .dispatcher
            .capsule_attempt_execution(assignment_id)
            .map_err(unreadable)?
        {
            (owner, GateRoute::Capsule)
        } else if let Some(owner) = self
            .execution_lifecycle
            .db()
            .workspace_effect_attempt(assignment_id)
            .map_err(unreadable)?
        {
            (owner, GateRoute::WorkspaceEffect)
        } else if let Some(owner) = self
            .execution_lifecycle
            .db()
            .expansion_attempt(assignment_id)
            .map_err(unreadable)?
        {
            (owner, GateRoute::Expansion)
        } else {
            let held =
                deciding_plane_assignment(&self.dispatcher, assignment_id).map_err(unreadable)?;
            let Some(held) = held else {
                return Err(ExecutorError::approval(
                    ApprovalFailure::UnknownAssignment,
                    format!("dispatcher: {action} on unknown assignment {assignment_id}"),
                ));
            };
            (held.execution_id, GateRoute::Residual)
        };
        if held_by != execution_id {
            return Err(ExecutorError::approval(
                ApprovalFailure::Conflict,
                format!(
                    "dispatcher: {action} assignment {assignment_id} belongs to execution {held_by}, not requested execution {execution_id}"
                ),
            ));
        }
        Ok(route)
    }

    /// Operator-driven approval of a parked assignment. Validates the
    /// assignment belongs to the path execution id, then routes it to the
    /// deciding plane: `approve_capsule_gate` for a capsule gate,
    /// `decide_workspace_effect_gate` for a `workspace_effect` gate,
    /// `decide_expansion_gate` for an expansion gate — each records the
    /// decision against the gate's own authority — and an assignment no
    /// deciding plane holds as a gate is refused
    /// `approval_gate_not_parked`.
    ///
    /// Returns `ExecutorError::ApprovalFailed` on any dispatcher
    /// error (wrong status, worker selection failure, transport
    /// send failure), its [`ApprovalFailure`] kind set where the failure is
    /// known and by [`approval_door_error`] for a deciding door's error.
    ///
    /// # A CAPSULE gate (`oci`)
    ///
    /// Routed to `Dispatcher::approve_capsule_gate`: the decision, recorded with
    /// `principal` — what the transport proved, never invented — and the ONE dispatch it
    /// authorizes, in one transaction, then the delivery. While the lifecycle is `Running`, a
    /// repeated approve is `Ok` and dispatches nothing and approving a rejected gate is a 409
    /// (`approval_already_decided`); once it is not, every approve is refused first by
    /// [`Self::require_running_lifecycle_for_dispatch`] (`PolicyDenied`, a 412). A capsule gate with NO proved principal is refused
    /// `approval_principal_unproven`; an assignment no deciding plane holds as a
    /// gate is refused `approval_gate_not_parked`.
    /// Resolve the owning execution id of a gate (`assignment_id`) across every
    /// deciding plane, for `POST /api/v1/approvals/{gate_id}/approve`.
    pub fn gate_execution_id(&self, gate_id: Ulid) -> Result<Ulid, ExecutorError> {
        let unreadable = |error: kata_types::error::KataError| {
            let error = ExecutorError::DurabilityFailed(format!(
                "read authoritative assignment before resolving gate {gate_id}: {error}"
            ));
            self.report_fatal(format!(
                "dispatch assignment authority read failed: {error}"
            ));
            error
        };
        if let Some(owner) = self
            .dispatcher
            .capsule_attempt_execution(gate_id)
            .map_err(unreadable)?
        {
            return Ok(owner);
        }
        if let Some(owner) = self
            .execution_lifecycle
            .db()
            .workspace_effect_attempt(gate_id)
            .map_err(unreadable)?
        {
            return Ok(owner);
        }
        if let Some(owner) = self
            .execution_lifecycle
            .db()
            .expansion_attempt(gate_id)
            .map_err(unreadable)?
        {
            return Ok(owner);
        }
        if let Some(held) =
            deciding_plane_assignment(&self.dispatcher, gate_id).map_err(unreadable)?
        {
            return Ok(held.execution_id);
        }
        Err(ExecutorError::approval(
            ApprovalFailure::UnknownAssignment,
            format!("dispatcher: approve on unknown approval gate {gate_id}"),
        ))
    }

    /// Build checked external-input evidence rows for any approval-guidance
    /// channels declared by the execution's checked program so downstream stages
    /// consume operator approval guidance deterministically on run and replay.
    fn approval_guidance_external_inputs(
        &self,
        execution_id: Ulid,
        assignment_id: Ulid,
        guidance: &str,
    ) -> Vec<ExecutionExternalInputEvidence> {
        let Ok(Some(program)) = self.load_durable_execution_program(execution_id) else {
            return Vec::new();
        };
        let digest = kata_types::steering::steering_guidance_digest(guidance);
        let at_ms = now_ms();
        program
            .external_input_channels
            .channels
            .iter()
            .filter(|channel| {
                kata_types::steering::APPROVAL_GUIDANCE_CHANNELS.contains(&channel.id.as_str())
            })
            .map(|channel| ExecutionExternalInputEvidence {
                schema_version: EXTERNAL_INPUT_EVIDENCE_SCHEMA_VERSION,
                id: format!("approval:{assignment_id}"),
                channel: channel.id.to_string(),
                source: Some("approval_gate".to_owned()),
                target_stage: channel.stage.as_ref().map(|s| s.0.to_string()),
                text: guidance.to_owned(),
                payload: Some(serde_json::json!({
                    "assignment_id": assignment_id.to_string(),
                    "guidance_bytes": guidance.len(),
                    "guidance_digest": digest,
                })),
                projection: external_input_projection(channel.id.as_str(), guidance),
                appended_at_ms: at_ms,
            })
            .collect()
    }

    pub async fn approve(
        &self,
        execution_id: Ulid,
        assignment_id: Ulid,
        principal: Option<&kata_types::approval::ApprovalPrincipal>,
    ) -> Result<(), ExecutorError> {
        self.approve_with_guidance(execution_id, assignment_id, principal, None)
            .await
            .map(|_| ())
    }

    /// Operator-driven approval of a parked assignment with optional bounded
    /// operator guidance (`<= 16 KiB`, non-empty, no NUL).
    pub async fn approve_with_guidance(
        &self,
        execution_id: Ulid,
        assignment_id: Ulid,
        principal: Option<&kata_types::approval::ApprovalPrincipal>,
        guidance: Option<&str>,
    ) -> Result<Option<kata_types::steering::ExecutionSteeringEvidence>, ExecutorError> {
        if let Some(text) = guidance {
            kata_types::steering::validate_steering_guidance(text)
                .map_err(ExecutorError::InvalidDefinition)?;
        }
        let _admission = self.enter_admission()?;
        let route = self.gate_route("approve", execution_id, assignment_id)?;
        self.require_running_lifecycle_for_dispatch(execution_id, "approving assignment")?;
        let extra_external_inputs = guidance
            .map(|text| self.approval_guidance_external_inputs(execution_id, assignment_id, text))
            .unwrap_or_default();
        match route {
            GateRoute::Capsule => match capsule_principal(principal) {
                Ok(principal) => self
                    .dispatcher
                    .approve_capsule_gate_with_guidance(
                        assignment_id,
                        principal,
                        guidance,
                        extra_external_inputs,
                    )
                    .await
                    .map(|(_, steering)| steering),
                Err(refusal) => Err(refusal),
            },
            GateRoute::WorkspaceEffect => {
                self.dispatcher.await_restore_dispatch_hold().await;
                let provider = self.workspace_provider.as_ref().ok_or_else(|| {
                    ExecutorError::approval(
                        ApprovalFailure::Internal,
                        format!(
                            "approve on workspace_effect gate {assignment_id}: no execution-workspace \
                             provider is attached — the effect cannot perform without one"
                        ),
                    )
                })?;
                capsule_principal(principal).and_then(|principal| {
                    self.dispatcher.decide_workspace_effect_gate(
                        assignment_id,
                        principal,
                        kata_core::operational::WorkspaceEffectVerdict::Approve,
                        provider,
                        self.forge.as_ref(),
                    )?;
                    match guidance {
                        Some(text) => self
                            .dispatcher
                            .record_steering_evidence(
                                execution_id,
                                kata_types::steering::SteeringKind::ApprovalGuidance,
                                Some(assignment_id),
                                text,
                                Some(principal),
                                None,
                                extra_external_inputs,
                            )
                            .map(Some),
                        None => Ok(None),
                    }
                })
            }
            GateRoute::Expansion => capsule_principal(principal).and_then(|principal| {
                self.dispatcher.decide_expansion_gate(
                    assignment_id,
                    principal,
                    kata_core::operational::ExpansionVerdict::Approve,
                )?;
                match guidance {
                    Some(text) => self
                        .dispatcher
                        .record_steering_evidence(
                            execution_id,
                            kata_types::steering::SteeringKind::ApprovalGuidance,
                            Some(assignment_id),
                            text,
                            Some(principal),
                            None,
                            extra_external_inputs,
                        )
                        .map(Some),
                    None => Ok(None),
                }
            }),
            GateRoute::Residual => {
                return Err(ExecutorError::approval(
                    ApprovalFailure::Conflict,
                    format!(
                        "dispatcher: approve on assignment {assignment_id}: {} — no deciding \
                         plane holds it as a gate (not a capsule gate, a workspace effect or an \
                         expansion)",
                        kata_core::operational::APPROVAL_GATE_NOT_PARKED
                    ),
                ));
            }
        }
        .map_err(approval_door_error)
    }

    /// Durably persist live steering guidance (`<= 16 KiB`, non-empty, no NUL)
    /// and transmit `WorkerControl::Steer` to the worker holding the active
    /// interactive agent attempt for `execution_id`.
    pub async fn steer_execution(
        &self,
        execution_id: Ulid,
        guidance: &str,
        principal: Option<&kata_types::approval::ApprovalPrincipal>,
    ) -> Result<kata_types::steering::SteerExecutionResponse, ExecutorError> {
        kata_types::steering::validate_steering_guidance(guidance)
            .map_err(ExecutorError::InvalidDefinition)?;
        let _admission = self.enter_admission()?;
        let record = self
            .try_get_execution_by_ulid(execution_id)?
            .ok_or_else(|| ExecutorError::ExecutionNotFound(execution_id.to_string()))?;
        if record.is_terminal() {
            return Err(ExecutorError::approval(
                ApprovalFailure::Conflict,
                format!(
                    "{}: execution {execution_id} is already terminal ({})",
                    kata_types::steering::STEER_NO_ACTIVE_ATTEMPT,
                    record.status.as_tag()
                ),
            ));
        }
        self.dispatcher
            .steer_execution(execution_id, guidance, principal)
            .await
            .map_err(|error| {
                let message = error.to_string();
                if message.contains(kata_types::steering::STEER_NO_ACTIVE_ATTEMPT) {
                    ExecutorError::approval(ApprovalFailure::Conflict, message)
                } else if matches!(error, kata_types::error::KataError::Validation(_)) {
                    ExecutorError::InvalidDefinition(message)
                } else {
                    ExecutorError::DurabilityFailed(message)
                }
            })
    }

    /// Operator-driven rejection of a parked assignment. Validates the
    /// assignment belongs to the path execution id, then routes it to the
    /// deciding plane: a capsule gate to `Dispatcher::reject_capsule_gate` —
    /// the decision, with `principal`, and a `failed` terminal PROVEN NOT
    /// PERFORMED, in one transaction — a `workspace_effect` or expansion gate
    /// to its `decide_*_gate` door, and an assignment no deciding plane holds
    /// as a gate is refused `approval_gate_not_parked`. A gate with NO proved
    /// principal is refused `approval_principal_unproven`.
    pub fn reject(
        &self,
        execution_id: Ulid,
        assignment_id: Ulid,
        reason: String,
        principal: Option<&kata_types::approval::ApprovalPrincipal>,
    ) -> Result<(), ExecutorError> {
        let _admission = self.enter_admission()?;
        let route = self.gate_route("reject", execution_id, assignment_id)?;
        self.require_running_lifecycle_for_dispatch(execution_id, "rejecting assignment")?;
        match route {
            GateRoute::Capsule => capsule_principal(principal).and_then(|principal| {
                self.dispatcher
                    .reject_capsule_gate(assignment_id, principal, &reason)
                    .map(|_| ())
            }),
            GateRoute::WorkspaceEffect => {
                let provider = self.workspace_provider.as_ref().ok_or_else(|| {
                    ExecutorError::approval(
                        ApprovalFailure::Internal,
                        format!(
                            "reject on workspace_effect gate {assignment_id}: no execution-workspace \
                             provider is attached"
                        ),
                    )
                })?;
                capsule_principal(principal).and_then(|principal| {
                    self.dispatcher.decide_workspace_effect_gate(
                        assignment_id,
                        principal,
                        kata_core::operational::WorkspaceEffectVerdict::Reject {
                            reason: reason.as_str(),
                        },
                        provider,
                        self.forge.as_ref(),
                    )
                })
            }
            GateRoute::Expansion => capsule_principal(principal).and_then(|principal| {
                self.dispatcher.decide_expansion_gate(
                    assignment_id,
                    principal,
                    kata_core::operational::ExpansionVerdict::Reject {
                        reason: reason.as_str(),
                    },
                )
            }),
            GateRoute::Residual => {
                return Err(ExecutorError::approval(
                    ApprovalFailure::Conflict,
                    format!(
                        "dispatcher: reject on assignment {assignment_id}: {} — no deciding \
                         plane holds it as a gate (not a capsule gate, a workspace effect or an \
                         expansion)",
                        kata_core::operational::APPROVAL_GATE_NOT_PARKED
                    ),
                ));
            }
        }
        .map_err(approval_door_error)
    }
}

/// The principal a CAPSULE gate's decision is recorded under, or the refusal: a
/// decision is never recorded under an identity the transport did not prove.
fn capsule_principal(
    principal: Option<&kata_types::approval::ApprovalPrincipal>,
) -> kata_types::error::KataResult<&kata_types::approval::ApprovalPrincipal> {
    principal.ok_or_else(|| {
        kata_types::error::KataError::Validation(
            "approval_principal_unproven: this face proves no principal, and a capsule gate's \
             decision is never recorded under an identity nobody proved"
                .to_owned(),
        )
    })
}

/// Which plane decides one operator gate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GateRoute {
    /// A capsule attempt's gate (`oci`): the capsule approval doors.
    Capsule,
    /// An `oci` `workspace_effect` stage's gate: a main attempt parked
    /// `awaiting_approval`, decided through
    /// `OperationalDb::decide_workspace_effect_approval` — the decision binds
    /// op, target ref, and the recorded candidate + tree.
    WorkspaceEffect,
    /// An `oci` bounded-expansion's parked `on_max = "escalate"` gate: a main
    /// attempt decided through
    /// `OperationalDb::decide_expansion_approval` — approve adopts the
    /// record the park carried, reject fails the expansion.
    Expansion,
    /// Everything the capsule, workspace-effect and expansion planes do not hold:
    /// a main-resolved attempt of another class, or a workerless stage admission.
    /// The dispatcher's doors refuse it by name — an `approve`/`reject` here is an
    /// operator error, not a decidable gate.
    Residual,
}
