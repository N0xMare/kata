//! One-shot BYO agent runs behind `POST /api/v1/agents/run`: submission, the
//! advertised capabilities, and projection of the terminal result.

#[allow(clippy::wildcard_imports)]
use super::*;

impl WorkflowExecutor {
    /// Submit one external agent prompt to a labeled backend and wait
    /// until the ledger records a terminal state.
    pub async fn run_agent(
        &self,
        request: AgentRunRequest,
    ) -> Result<AgentRunResult, ExecutorError> {
        self.run_agent_as(request, None).await
    }

    /// Submit one external agent prompt with an optional authenticated API
    /// submission principal (`submitted_by`, `spend_cap_micros`) persisted
    /// atomically on `execution_lifecycle` inside the single admission
    /// transaction.
    pub async fn run_agent_as(
        &self,
        request: AgentRunRequest,
        principal: Option<SubmissionPrincipal>,
    ) -> Result<AgentRunResult, ExecutorError> {
        let _admission = self.enter_admission()?;
        let timeout_ms = request.timeout_ms;
        if timeout_ms.is_some() {
            return Err(ExecutorError::PolicyDenied(
                "agent-run timeout_ms is unavailable: a worker stop is durable and acknowledgeable, but this path asks no worker to stop, so a deadline here would abandon a run that keeps spending; request was not accepted"
                    .to_string(),
            ));
        }
        let agent = request.agent.clone();
        if !Self::is_supported_agent_run_label(agent.as_str()) {
            return Err(ExecutorError::UnsupportedAgent(agent.to_string()));
        }

        // No worker label gates an agent run. The
        // agent exists iff this main declares `[agents.<label>]`: compiling the run
        // asks the `oci` CHECK, which refuses an undeclared label
        // `adapter_undeclared`, naming the block. Capacity is capsule placement's
        // own question, asked by `require_live_workers_for_execution_program`.
        let run_id = Ulid::new();
        let execution_program = agent_run_execution_program(&request)?;
        self.require_live_workers_for_execution_program(&execution_program)?;
        let invocation = ExecutionInvocation::direct_agent();
        let checked = kata_workflow::admission::checked_admission(&execution_program, &invocation)
            .map_err(|error| ExecutorError::RunnerBuildFailed(error.to_string()))?;
        let canonical_bytes = u64::try_from(checked.program_json().len())
            .ok()
            .and_then(|program| {
                u64::try_from(checked.invocation_json().len())
                    .ok()
                    .and_then(|invocation| program.checked_add(invocation))
            })
            .ok_or_else(|| {
                ExecutorError::ActiveExecutionCapacity(
                    "canonical direct-agent admission byte length overflow".to_string(),
                )
            })?;
        let acquired = self.active_residency.reserve(run_id, canonical_bytes)?;
        let mut residency_reservation = PendingResidencyReservation {
            residency: Arc::clone(&self.active_residency),
            execution_id: run_id,
            acquired,
            committed: false,
        };
        let runner = WorkflowRunner::new_from_program(
            execution_program.clone(),
            Arc::clone(&self.dispatcher),
            run_id,
        )
        .map_err(|e| ExecutorError::RunnerBuildFailed(e.to_string()))?;
        // The same store attachment the submit path applies: under `oci` the
        // capsule submit needs the node's CAS authority attached, and a
        // direct-agent run maps no workspace (`worktree_isolated` is never
        // authored on this program).
        let runner =
            self.attach_stores_to_submit_runner(runner, run_id, &execution_program, None, None);
        let store = &self.execution_lifecycle;
        store
            .admit_current_execution_with_principal(
                run_id,
                &execution_program,
                &invocation,
                principal.as_ref(),
            )
            .map_err(|e| {
                ExecutorError::DurabilityFailed(format!(
                    "admit checked direct-agent execution {run_id}: {e}"
                ))
            })?;
        residency_reservation.committed = true;
        let mut drive_guard = AuthoritativeDriveGuard::new(
            run_id,
            "authoritative direct agent run",
            Arc::clone(&self.fatal),
        );
        if let Err(error) = persist_execution_admission_evidence(
            self.dispatcher.ledger(),
            run_id,
            &execution_program,
            &invocation,
            // A direct agent run carries no workflow params.
            &[],
        ) {
            let message = format!(
                "persist checked admission evidence for accepted agent run {run_id}: {error}"
            );
            if self.terminalize_submit_setup_failure(
                run_id,
                &execution_program,
                false,
                ExecutorError::DurabilityFailed(message.clone()),
            ) {
                drive_guard.disarm();
                return Ok(AgentRunResult {
                    run_id: AgentRunId(run_id),
                    status: AgentRunStatus::Failed,
                    agent,
                    result: None,
                    error: Some(message),
                });
            }
            return Err(ExecutorError::DurabilityFailed(format!(
                "{message}; accepted agent run remains recoverable because failure terminalization is incomplete"
            )));
        }
        // The same admission seeding the submit path runs: under `oci` a
        // non-isolated execution owes a canonical-empty /work head before
        // `Running` authorization — a direct-agent program never declares
        // `worktree_isolated`, so this reduces to the scratch seed, and the
        // census/base-head arms stay where they are for real workspaces.
        // A direct-agent invocation carries no target (it forks no isolated
        // workspace).
        if let Err(failure) = self.create_execution_workspace_for_submit(
            run_id,
            &execution_program,
            &run_id.to_string(),
            None,
        ) {
            let message = failure.error.to_string();
            if self.terminalize_submit_setup_failure(
                run_id,
                &execution_program,
                failure.created_execution_workspace,
                failure.error,
            ) {
                drive_guard.disarm();
                return Ok(AgentRunResult {
                    run_id: AgentRunId(run_id),
                    status: AgentRunStatus::Failed,
                    agent,
                    result: None,
                    error: Some(message),
                });
            }
            return Err(ExecutorError::DurabilityFailed(format!(
                "{message}; accepted agent run remains recoverable because failure terminalization is incomplete"
            )));
        }
        if let Err(error) = store.mark_running_after_admission(run_id) {
            let message =
                format!("authorize Running lifecycle for accepted agent run {run_id}: {error}");
            if self.terminalize_submit_setup_failure(
                run_id,
                &execution_program,
                false,
                ExecutorError::DurabilityFailed(message.clone()),
            ) {
                drive_guard.disarm();
                return Ok(AgentRunResult {
                    run_id: AgentRunId(run_id),
                    status: AgentRunStatus::Failed,
                    agent,
                    result: None,
                    error: Some(message),
                });
            }
            return Err(ExecutorError::DurabilityFailed(format!(
                "{message}; accepted agent run remains recoverable because failure terminalization is incomplete"
            )));
        }
        let execution_program_for_failure = execution_program.clone();
        let outcome = match AssertUnwindSafe(runner.run()).catch_unwind().await {
            Ok(outcome) => outcome,
            Err(payload) => {
                let detail = payload
                    .downcast_ref::<&str>()
                    .map(|value| (*value).to_string())
                    .or_else(|| payload.downcast_ref::<String>().cloned())
                    .unwrap_or_else(|| "non-string panic payload".to_string());
                Err(KataError::Internal(format!(
                    "authoritative direct agent run panicked: {detail}"
                )))
            }
        };

        if let Some(result) =
            self.agent_run_terminal_result_for_execution(run_id, &agent, timeout_ms)?
        {
            let lifecycle = match result.status {
                AgentRunStatus::Completed => Some(ExecutionLifecycleState::Completed),
                AgentRunStatus::Failed => Some(ExecutionLifecycleState::Failed),
                // A dispatcher deadline is observation, not worker stop ack.
                // Preserve Running authority for explicit restart recovery.
                AgentRunStatus::TimedOut => None,
            };
            // The latch owns the write. A cancel or sweep that already
            // published terminal intent completes the lifecycle on its own
            // account — a second writer's `completed`/`failed` against a
            // `terminalizing(cancelled)` row is a CONFLICTING terminalization,
            // refused by name, and on this arm it would make a chain that
            // terminalized the attempt report a durability error instead of
            // the verdict it recorded. Only a still-live lifecycle takes the
            // run's own close-out.
            let latch_owns_close_out = self
                .execution_lifecycle
                .lifecycle(run_id)
                .map_err(|error| {
                    ExecutorError::DurabilityFailed(format!(
                        "read the lifecycle intent of agent run {run_id}: {error}"
                    ))
                })?
                .is_some_and(|lifecycle| {
                    !matches!(
                        lifecycle.state,
                        ExecutionLifecycleState::Admitting | ExecutionLifecycleState::Running
                    )
                });
            if let Some(lifecycle) = lifecycle {
                if !latch_owns_close_out {
                    self.mark_terminal_or_fatal(run_id, lifecycle, "agent run finished")?;
                }
                drive_guard.disarm();
            } else {
                self.report_fatal(format!(
                    "agent run {run_id} reached a timeout observation, and this path asked no worker to stop so nothing acknowledged one; lifecycle remains Running"
                ));
            }
            return Ok(result);
        }

        match outcome {
            Ok(outputs) => {
                self.mark_terminal_or_fatal(
                    run_id,
                    ExecutionLifecycleState::Completed,
                    "agent run completed",
                )?;
                drive_guard.disarm();
                Ok(AgentRunResult {
                    run_id: AgentRunId(run_id),
                    status: AgentRunStatus::Completed,
                    agent,
                    result: outputs
                        .get(AGENT_RUN_STAGE_NAME)
                        .map(|value| agent_run_output_from_value(Some(value))),
                    error: None,
                })
            }
            Err(err) => {
                let message = err.to_string();
                self.begin_terminalization_or_fatal(
                    run_id,
                    ExecutionLifecycleState::Failed,
                    ExecutionTerminalReason::new("agent_run_failed", message.clone()),
                )?;
                persist_workflow_level_failure_for_program(
                    &self.dispatcher,
                    run_id,
                    &execution_program_for_failure,
                    &message,
                )
                .map_err(|e| {
                    self.report_fatal(format!(
                        "agent run {run_id} failed but failure evidence could not persist: {e}"
                    ));
                    ExecutorError::DurabilityFailed(format!(
                        "agent run {run_id} failure evidence did not persist: {e}"
                    ))
                })?;
                self.finish_terminalization_or_fatal(run_id, "agent run failed")?;
                drive_guard.disarm();
                Ok(AgentRunResult {
                    run_id: AgentRunId(run_id),
                    status: AgentRunStatus::Failed,
                    agent,
                    result: None,
                    error: Some(message),
                })
            }
        }
    }

    /// Capability/preflight data for the BYO agent-run public surface.
    ///
    /// A label's slots are capsule placement's slot count
    /// (`Dispatcher::capsule_slot_count`: the summed registered `slots` of live
    /// workers with certified containment, no label demanded) when this main
    /// declares `[agents.<label>]`,
    /// and zero when it does not — the two facts `run_agent` admits on. The aggregate is the
    /// largest label's figure: every declared label is placed on the same pool.
    #[must_use]
    pub fn agent_run_capabilities(&self) -> AgentRunCapabilities {
        // ONE read of the pool, so the per-label and aggregate figures agree.
        let capsule_slots = self.dispatcher.capsule_slot_count();
        let agents = SUPPORTED_AGENT_RUN_LABELS
            .iter()
            .map(|label| {
                let live_slots = if Self::declares_agent(label) {
                    capsule_slots
                } else {
                    0
                };
                AgentRunAgentCapability {
                    label: SmolStr::new(*label),
                    accepted_request: AgentRunFeatureFlags::default(),
                    local_capacity: AgentRunLocalCapacity {
                        available: live_slots > 0,
                        live_slots,
                    },
                }
            })
            .collect::<Vec<_>>();
        let live_slots = agents
            .iter()
            .map(|agent| agent.local_capacity.live_slots)
            .max()
            .unwrap_or(0);

        AgentRunCapabilities {
            agents,
            accepted_request: AgentRunFeatureFlags::default(),
            local_capacity: AgentRunLocalCapacity {
                available: live_slots > 0,
                live_slots,
            },
        }
    }

    /// Capability/preflight data when this node cannot execute agent runs.
    #[must_use]
    pub fn unavailable_agent_run_capabilities() -> AgentRunCapabilities {
        AgentRunCapabilities {
            agents: SUPPORTED_AGENT_RUN_LABELS
                .iter()
                .map(|label| AgentRunAgentCapability {
                    label: SmolStr::new(*label),
                    accepted_request: AgentRunFeatureFlags::default(),
                    local_capacity: AgentRunLocalCapacity::default(),
                })
                .collect(),
            accepted_request: AgentRunFeatureFlags::default(),
            local_capacity: AgentRunLocalCapacity::default(),
        }
    }

    /// The DURABLE verdict a finished agent run reached, read from the authority
    /// chain.
    ///
    /// # Invariant
    ///
    /// `Err` IS NOT `None`. `None` means "the chain records no terminal for this
    /// run's stage", and the caller answers it by falling through to the
    /// in-process runner outcome. An unreadable chain answered `None` would take
    /// that same fall-through — reporting the process's own opinion of a run
    /// whose durable record could not be consulted, and terminalizing the
    /// lifecycle on it. The refusal propagates instead.
    ///
    /// The chain is the STAGE-SCOPE one (`execution_stage_states`), the same
    /// authority `try_get_stage_output` reads. The assignment fold mints no row
    /// for a capsule attempt, so under `oci` it would answer `None` forever and
    /// the durable-verdict override could never fire.
    fn agent_run_terminal_result_for_execution(
        &self,
        run_id: Ulid,
        agent: &SmolStr,
        timeout_ms: Option<u64>,
    ) -> Result<Option<AgentRunResult>, ExecutorError> {
        // A latched terminal intent is the run's own verdict — an operator
        // cancel, a sweep, or the run's own close-out already DECIDED the run,
        // and a stage that happened to answer anyway does not overrule it.
        // (Cancel adjudicates the ATTEMPT, not the stage's accepted output, so
        // a stage row can read `completed` while the run's verdict is
        // `cancelled`, regardless of the answer's arrival.)
        if let Some(lifecycle) = self
            .execution_lifecycle
            .lifecycle(run_id)
            .map_err(|error| {
                ExecutorError::DurabilityFailed(format!(
                    "read the lifecycle intent of agent run {run_id}: {error}"
                ))
            })?
            && matches!(
                lifecycle.state,
                ExecutionLifecycleState::Terminalizing
                    | ExecutionLifecycleState::Completed
                    | ExecutionLifecycleState::Failed
                    | ExecutionLifecycleState::Cancelled
                    | ExecutionLifecycleState::TimedOut
            )
            && lifecycle.terminal_outcome.is_some()
            && let Some(latched) =
                agent_run_result_from_latched_intent(run_id, agent, timeout_ms, &lifecycle)
        {
            return Ok(Some(latched));
        }
        let states = self
            .dispatcher
            .execution_stage_states(run_id)
            .map_err(|error| {
                ExecutorError::DurabilityFailed(format!(
                    "read the authority chain's stage states for agent run {run_id}: {error}"
                ))
            })?;
        // The stage's durable verdict is its NEWEST terminal row — a retried
        // attempt's earlier terminal is superseded by the generation that
        // settled the stage, which is exactly the ordering `seq` carries.
        let Some(state) = states
            .iter()
            .filter(|state| state.stage_name == AGENT_RUN_STAGE_NAME && state.is_terminal())
            .max_by_key(|state| state.seq)
        else {
            return Ok(None);
        };
        if state.is("completed") {
            // The record's own envelope — `accepted_stage_output` carries the
            // accepted occurrence's amendments.
            let output = self.accepted_stage_output(run_id, state)?;
            return Ok(Some(AgentRunResult {
                run_id: AgentRunId(run_id),
                status: AgentRunStatus::Completed,
                agent: agent.clone(),
                result: Some(agent_run_output_from_value(Some(&output))),
                error: None,
            }));
        }
        // failed | cancelled | orphaned — the completing transition
        // at `state.seq` carries the reason the settlement wrote. A stage-scope
        // row whose state is corrupt (`None`) cannot claim a verdict: is_terminal
        // already refuses to call it one, so this arm never sees it.
        let reason = self.agent_run_terminal_reason(run_id, state)?;
        Ok(Some(agent_run_result_from_stage_scope(
            run_id, agent, state, reason,
        )))
    }

    /// The reason a terminal stage-scope row's COMPLETING transition recorded —
    /// `payload["reason"]` at `state.seq`. `Ok(None)` when the transition wrote
    /// none, and the verdict then names only the folded state. The page read is
    /// exact: `seq` is the authority sequence of the
    /// transition that established `state.state`, so `from_seq` lands on it.
    fn agent_run_terminal_reason(
        &self,
        run_id: Ulid,
        state: &kata_core::operational::ChainStageState,
    ) -> Result<Option<String>, ExecutorError> {
        let db = self.execution_lifecycle.db();
        let page = db
            .read_transitions_for_execution(run_id, state.seq, 1)
            .map_err(|error| {
                ExecutorError::DurabilityFailed(format!(
                    "read the completing transition at seq {} of stage {} in agent run {run_id}: {error}",
                    state.seq, state.stage_name,
                ))
            })?;
        let Some(frame) = page.frames.first() else {
            return Err(ExecutorError::DurabilityFailed(format!(
                "the stage-scope chain of agent run {run_id} says stage {} is {:?} at seq {} \
                     but the transition page at that seq is empty",
                state.stage_name, state.state, state.seq,
            )));
        };
        let frame = db.resolve_transition_output(frame).map_err(|error| {
            ExecutorError::DurabilityFailed(format!(
                "resolve the completing transition at seq {} of agent run {run_id}: {error}",
                state.seq,
            ))
        })?;
        let payload: serde_json::Value = serde_json::from_slice(&frame.payload_json)
            .map_err(|error| {
                ExecutorError::DurabilityFailed(format!(
                    "the completing transition at seq {} of agent run {run_id} is not a JSON object: {error}",
                    state.seq,
                ))
            })?;
        Ok(payload
            .get("reason")
            .and_then(serde_json::Value::as_str)
            .map(str::to_string))
    }
}

fn agent_run_output_from_value(output: Option<&serde_json::Value>) -> AgentRunOutput {
    let Some(value) = output else {
        return AgentRunOutput {
            content: String::new(),
            parsed: None,
            token_usage: TokenUsage::default(),
            cost_micro_usd: 0,
            stop_reason: None,
        };
    };

    let token_usage = value
        .get("token_usage")
        .cloned()
        .and_then(|value| serde_json::from_value::<TokenUsage>(value).ok())
        .unwrap_or_default();
    let cost_micro_usd = value
        .get("token_usage")
        .and_then(|value| value.get("cost_micro_usd"))
        .and_then(serde_json::Value::as_u64)
        .unwrap_or_default();
    let content = value
        .get("content")
        .and_then(serde_json::Value::as_str)
        .map_or_else(|| value.to_string(), ToString::to_string);
    let stop_reason = value
        .get("stop_reason")
        .and_then(serde_json::Value::as_str)
        .map(SmolStr::new);
    let parsed = value.get("parsed").cloned();

    AgentRunOutput {
        content,
        parsed,
        token_usage,
        cost_micro_usd,
        stop_reason,
    }
}
