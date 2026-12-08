//! The execution read model: execution records, stage outputs and execution
//! listings projected from durable lifecycle, checked-program, assignment and
//! evidence authority.

#[allow(clippy::wildcard_imports)]
use super::*;

impl WorkflowExecutor {
    /// Fallible execution read for product surfaces. Unknown or malformed ids
    /// are `Ok(None)`; lifecycle-store failure is a durability error and must
    /// never be translated into 404.
    pub fn try_get_execution(&self, id: &str) -> Result<Option<ExecutionRecord>, ExecutorError> {
        let Ok(execution_id) = Ulid::from_string(id) else {
            return Ok(None);
        };
        self.try_get_execution_by_ulid(execution_id)
    }

    /// Retrieve the current state of a submitted execution by aggregating its
    /// ledger assignments on demand. This compatibility convenience reports a
    /// monotonic engine fatal on durability failure; HTTP/MCP surfaces use
    /// [`Self::try_get_execution`] so they can return an explicit server error.
    ///
    /// Durable lifecycle establishes identity even before first dispatch.
    /// An absent lifecycle returns `None`; an unreadable lifecycle is an error,
    /// never an unknown execution inferred from a process-local cache.
    #[must_use]
    pub fn get_execution(&self, id: &str) -> Option<ExecutionRecord> {
        match self.try_get_execution(id) {
            Ok(record) => record,
            Err(error) => {
                self.report_fatal(format!("execution observation failed: {error}"));
                None
            }
        }
    }

    /// Build an execution record only for an admitted lifecycle identity.
    /// Assignment status and metadata come from one captured authority prefix;
    /// execution-level evidence is read from its separate durable store.
    pub(super) fn try_get_execution_by_ulid(
        &self,
        execution_id: Ulid,
    ) -> Result<Option<ExecutionRecord>, ExecutorError> {
        let typed_evidence = self
            .dispatcher
            .ledger()
            .execution_evidence_records(execution_id);
        if self.execution_is_byo_agent_run(execution_id) {
            return Ok(None);
        }
        let lifecycle = self
            .execution_lifecycle
            .lifecycle(execution_id)
            .map_err(|error| {
                let error = ExecutorError::DurabilityFailed(format!(
                    "read execution lifecycle for {execution_id}: {error}"
                ));
                self.report_fatal(format!("execution observation authority failed: {error}"));
                error
            })?;
        if lifecycle.is_none() {
            return Ok(None);
        }
        let assignments = self
            .dispatcher
            .deciding_chain_reader(execution_id)
            .and_then(|reader| reader.execution_assignment_states(execution_id))
            .map_err(|error| {
                let error = ExecutorError::DurabilityFailed(format!(
                    "read assignment authority for execution {execution_id}: {error}"
                ));
                self.report_fatal(format!("execution observation authority failed: {error}"));
                error
            })?;
        // The stages the record builder's metering already folded off the
        // population — every capsule attempt and workerless admission. The
        // occurrence overlay below meters only the rest (main-resolved stages),
        // or a capsule stage would be counted twice.
        let population_metered: std::collections::BTreeSet<String> = assignments
            .iter()
            .map(|state| state.stage_name.to_string())
            .collect();
        let workflow_name = self.workflow_name_for_execution(execution_id);
        let execution_program = self.execution_program_identity_for_execution(execution_id);
        let checked_runtime_authority =
            self.execution_program_runtime_authority_for_execution(execution_id);
        // The checked program is what BINDS a validation criterion to its proof
        // stage, so the record projection needs it to decide which completed
        // stage's output is validation evidence. A program this binary cannot
        // read degrades the read rather than failing it — this is a projection,
        // the durable evidence rows are merged separately, and every mutation gate
        // re-reads the program under its own fail-closed authority requirement —
        // but NOT silently: the projections it feeds go missing, and the record
        // says so (`CHECKED_PROGRAM_UNREADABLE_WARNING_PREFIX`).
        let (checked_program, unreadable_program) =
            match self.durable_execution_program(execution_id) {
                Ok(program) => (program, None),
                Err(error) => (None, Some(error)),
            };
        let mut record = execution_record_from_assignments_with_program_and_evidence(
            execution_id,
            workflow_name,
            execution_program,
            checked_program.as_ref(),
            assignments,
            typed_evidence,
        );
        if record.evidence.checked_runtime_authority.is_none() {
            record.evidence.checked_runtime_authority = checked_runtime_authority;
        }
        if let Some(error) = unreadable_program {
            record.warnings.push(format!(
                "{} {error}. This record therefore projects none of what the program \
                 binds: no per-stage validation evidence, routing decisions, input waits or \
                 invocation graph. The durable rows are unchanged; read them with the binary \
                 that wrote them.",
                CHECKED_PROGRAM_UNREADABLE_WARNING_PREFIX
            ));
        }
        // The ACCEPTED OCCURRENCES' outputs: every capsule stage's, and every
        // main-resolved one's (a `parallel()` join's `{"joined": [..]}`). The assignment
        // population above carries capsule attempts but excludes a main-resolved one by
        // name, so without this such a stage would show no output while its accepted result sat on
        // the chain. Read off the same accepting (and amending) transitions, keyed by the same
        // stage names, so operators read them exactly as an assignment's output.
        let occurrence_outputs = self
            .execution_lifecycle
            .db()
            .accepted_occurrence_outputs(execution_id)
            .map_err(|error| {
                ExecutorError::DurabilityFailed(format!(
                    "read accepted occurrence outputs for execution {execution_id}: {error}"
                ))
            })?;
        if !occurrence_outputs.is_empty() {
            // `metering_summary` folded the assignment population's
            // `token_usage`/`terminal_charge` — capsule attempts included. A
            // MAIN-RESOLVED stage (an `Invoke`'s `child_invocation_summary`, a
            // join) is not in that population, so it is metered here, off the
            // same accepted envelope; `terminal_stage_charges` is the
            // failed-stage complement. A stage the population already folded
            // (`population_metered`) is skipped, or it would count twice.
            let outputs = record.outputs.get_or_insert_with(BTreeMap::new);
            for (stage, output) in occurrence_outputs {
                // An ABSENT key is a skip; a PRESENT field this build cannot
                // decode is a refusal — `terminal_stage_charges`'s own rule.
                // A swallowed decode would meter the stage as zero-cost, the
                // same lie an absent `token_usage` tells, while the durable
                // envelope says something we can't read.
                // Decoded for EVERY stage, folded only for one the population
                // did not: the refusal of an undecodable cost must not depend on
                // which plane meters the stage.
                let metered = population_metered.contains(&stage);
                // The record builder's `running_cost_micro_usd` sums the same
                // population, so a stage it did not fold adds its cost here —
                // an `Invoke`'s child spend through `envelope_cost_micro_usd`,
                // the one sum every reader shares.
                if !metered {
                    record.running_cost_micro_usd = record
                        .running_cost_micro_usd
                        .saturating_add(kata_types::metering::envelope_cost_micro_usd(&output));
                    record.child_cost_micro_usd = record.child_cost_micro_usd.saturating_add(
                        kata_types::metering::envelope_child_cost_micro_usd(&output),
                    );
                }
                if let Some(raw_cost) = output.get("token_usage").and_then(|tu| tu.get("cost")) {
                    let cost: kata_types::metering::MeteredCost =
                        serde_json::from_value(raw_cost.clone()).map_err(|error| {
                            ExecutorError::DurabilityFailed(format!(
                                "accepted output of stage {stage} in execution {execution_id} \
                                 carries a token_usage.cost that does not decode: {error}"
                            ))
                        })?;
                    if !metered {
                        record.metering.fold(&stage, &cost);
                    }
                }
                if let Some(raw_metering) = output
                    .get("child_invocation_summary")
                    .and_then(|cs| cs.get("metering"))
                {
                    let nested: kata_types::metering::MeteringSummary =
                        serde_json::from_value(raw_metering.clone()).map_err(|error| {
                            ExecutorError::DurabilityFailed(format!(
                                "accepted output of stage {stage} in execution {execution_id} \
                                 carries a child_invocation_summary.metering that does not \
                                 decode: {error}"
                            ))
                        })?;
                    if !metered {
                        record.metering.absorb(&stage, &nested);
                    }
                }
                // Same blind spot for validation evidence: a main-resolved proof
                // stage is not in the population, so
                // `validation_evidence_from_assignments` never sees its output —
                // promotion then reads every declared criterion as `missing`.
                // The ONE rule over (checked program, stage, output) is shared;
                // the merge is a no-op for a report the population already gave.
                if let Some(report) = evidence_merge::validation_evidence_for_stage(
                    checked_program.as_ref(),
                    &stage,
                    Some(&output),
                ) {
                    evidence_merge::merge_validation_report_evidence(
                        &mut record.evidence.validation_reports,
                        report,
                    );
                }
                // Controller decisions have the same blind spot for a stage the
                // population does not carry: a decision it emitted read as "not
                // recorded". Same one rule over (stage, output).
                if evidence_merge::is_controller_stage_name(&stage)
                    && let Some(decision) = evidence_merge::controller_decision_evidence_for_stage(
                        &stage,
                        Some(&output),
                    )
                {
                    evidence_merge::merge_controller_decision_evidence(
                        &mut record.evidence.controller_decisions,
                        decision,
                    );
                }
                // And the closeout projection — the same blind spot's third
                // surface: `closeout_evidence_from_assignments` never sees a
                // stage the population does not carry, and the report showed
                // `closeout.report_count = 0` for a closeout that ran.
                if evidence_merge::is_closeout_stage_name(&stage)
                    && let Some(closeout) =
                        evidence_merge::closeout_evidence_for_stage(&stage, Some(&output))
                    && !record
                        .evidence
                        .closeout_reports
                        .iter()
                        .any(|held| held.stage_name == closeout.stage_name)
                {
                    record.evidence.closeout_reports.push(closeout);
                }
                outputs.insert(stage, output);
            }
        }
        // The terminal charges of stages the population did not carry — a
        // failed `Invoke`'s child spend among them — whether or not any stage
        // of this execution completed.
        for (stage, charge) in self
            .execution_lifecycle
            .db()
            .terminal_stage_charges(execution_id)
            .map_err(|error| {
                ExecutorError::DurabilityFailed(format!(
                    "read terminal stage charges for execution {execution_id}: {error}"
                ))
            })?
        {
            if population_metered.contains(&stage) {
                continue;
            }
            let envelope = charge.envelope();
            record.running_cost_micro_usd = record
                .running_cost_micro_usd
                .saturating_add(kata_types::metering::envelope_cost_micro_usd(&envelope));
            record.child_cost_micro_usd = record.child_cost_micro_usd.saturating_add(
                kata_types::metering::envelope_child_cost_micro_usd(&envelope),
            );
            if let Some(usage) = charge.token_usage.as_ref() {
                record.metering.fold(&stage, &usage.cost);
            }
            if let Some(nested) = charge
                .child_invocation_summary
                .as_ref()
                .and_then(|summary| summary.metering.as_ref())
            {
                record.metering.absorb(&stage, nested);
            }
        }
        // The warnings metering emits are the operator-visible half of the
        // unmetered fold — rebuilt once, like the assignment arm's were.
        for warning in record.metering.warnings() {
            if !record.warnings.contains(&warning) {
                record.warnings.push(warning);
            }
        }
        // When the population's fold left the worker attribution or the start
        // instant unset, both are read off the attempt rows themselves: the
        // claimed `attempts.worker_id`, and the execution's start instant (the
        // earliest attempt `started_at_ms`, or `dispatched_at_ms` before the
        // worker's start checkpoint lands).
        // `"pending"` is the record builder's own unset marker, not data a
        // reader could have written.
        if record.worker_id == "pending" || record.started_at_ms.is_none() {
            let attempts = self
                .execution_lifecycle
                .db()
                .attempts_for_execution(execution_id)
                .map_err(|error| {
                    ExecutorError::DurabilityFailed(format!(
                        "read attempt rows for execution {execution_id}: {error}"
                    ))
                })?;
            if record.worker_id == "pending" {
                record.worker_id = attempts
                    .iter()
                    .find_map(|attempt| attempt.row.worker_id.clone())
                    .unwrap_or_else(|| record.worker_id.clone());
            }
            if record.started_at_ms.is_none() {
                record.started_at_ms = attempts
                    .iter()
                    .filter_map(|attempt| {
                        attempt.row.started_at_ms.or(attempt.row.dispatched_at_ms)
                    })
                    .map(|ms| u64::try_from(ms).unwrap_or(0))
                    .min();
            }
        }
        // Every route DECIDED under the `oci` profile, read off the
        // accepted outcome of its `Select` occurrence. Not a stage output: a program-level
        // operation has no stage, so it is carried on its own field.
        // The invocation graph is DERIVED from the attempt rows and the
        // checked program: no attempt writes an invocation row, so without a checked
        // program there is no graph rather than a guessed one.
        record.agent_invocation_graph = match checked_program.as_ref() {
            Some(program) => invocation_graph::derived_invocation_graph(
                execution_id,
                program,
                &self.invocation_attempts(execution_id)?,
            ),
            None => None,
        };
        record.routing = self.routing_decisions(execution_id, checked_program.as_ref())?;
        record.capsule_networks =
            self.declared_capsule_networks(execution_id, checked_program.as_ref())?;
        // The frozen target the admission bound, read off the stored invocation
        // — what this run forked, never trunk as it stands now.
        record.target = self
            .execution_lifecycle
            .invocation(execution_id)
            .map_err(|error| {
                ExecutorError::DurabilityFailed(format!(
                    "read the invocation of execution {execution_id}: {error}"
                ))
            })?
            .and_then(|stored| stored.invocation.target);
        // A blocking request's input wait is no wire event; its
        // record rows are where an operator finds it waiting, and its accepted answer.
        if let Some(program) = checked_program.as_ref() {
            self.overlay_input_waits(execution_id, program, &mut record.evidence.human_requests)?;
        }
        if let Some(lifecycle) = lifecycle {
            record.submitted_at_ms =
                u64::try_from(lifecycle.created_at_ms).unwrap_or(record.submitted_at_ms);
            record.finished_at_ms = lifecycle
                .finished_at_ms
                .and_then(|value| u64::try_from(value).ok());
            record.status = match lifecycle.state {
                ExecutionLifecycleState::Admitting => {
                    record.finished_at_ms = None;
                    record.error = None;
                    ExecutionStatus::Pending
                }
                ExecutionLifecycleState::Running => {
                    record.finished_at_ms = None;
                    record.error = None;
                    ExecutionStatus::Running
                }
                ExecutionLifecycleState::Terminalizing => {
                    record.finished_at_ms = None;
                    if record.error.is_none()
                        && lifecycle.terminal_outcome == Some(ExecutionLifecycleState::Failed)
                    {
                        record.error = lifecycle
                            .terminal_reason
                            .as_ref()
                            .map(|reason| reason.message.clone());
                    }
                    ExecutionStatus::Running
                }
                // A `Completed` lifecycle DOES NOT get to erase a
                // failure the durable rows already prove.
                //
                // `record.status` at this point is `aggregate_status`'s answer,
                // which is exactly the predicate *"does this execution hold any
                // Failed/Orphaned assignment row?"*. When the two planes disagree
                // in THIS direction the chain is the one holding evidence and the
                // lifecycle is the one holding an inference, so the lifecycle does
                // not win. Keeping the aggregate also keeps `record.error`, which
                // this arm otherwise clears unconditionally.
                //
                // The runner does not produce this divergence (its terminal
                // decision sees the synthetic `#bound-halt-<kind>` row); this
                // guard keeps it VISIBLE if any other path ever produces it: a
                // `Completed` lifecycle would otherwise erase the `Failed` the
                // aggregate derived from that very row.
                //
                // Narrow on purpose: it only ever REFUSES a downgrade of an
                // already-`Failed` aggregate. It cannot invent a failure, and the
                // `Admitting`/`Running`/`Terminalizing` arms are untouched, so a
                // mid-flight execution whose first stage failed still reads
                // `Running`.
                // The guard above the arm reads `Failed | Cancelled` for the
                // same reason: the aggregate's `Cancelled` is chain evidence too, and a `Completed`
                // lifecycle must not erase it either.
                ExecutionLifecycleState::Completed
                    if matches!(
                        record.status,
                        ExecutionStatus::Failed | ExecutionStatus::Cancelled
                    ) =>
                {
                    record.status.clone()
                }
                ExecutionLifecycleState::Completed => {
                    record.error = None;
                    ExecutionStatus::Completed
                }
                // A cancelled execution serves `cancelled` on the wire, so
                // consumers do not read an operator stop as a failure.
                // `TimedOut` projects `Failed`.
                ExecutionLifecycleState::Cancelled => ExecutionStatus::Cancelled,
                ExecutionLifecycleState::Failed | ExecutionLifecycleState::TimedOut => {
                    ExecutionStatus::Failed
                }
            };
        }
        if !record.status.is_terminal()
            && let Some(pause) = self
                .execution_lifecycle
                .db()
                .execution_pause(execution_id)
                .map_err(|error| {
                    ExecutorError::DurabilityFailed(format!(
                        "read durable pause row for execution {execution_id}: {error}"
                    ))
                })?
        {
            record.status = ExecutionStatus::Paused;
            record.pause_reason = pause.reason;
        }
        // A MAIN-RESOLVED failure lives on the `main_resolved` transition
        // (`work_fanin_conflict`, a `WorkApply`/`WorkspaceEffect` failure, a
        // scope refusal) and never in the attempt fold, so without this fill
        // `error` would stay null while the durable record knows the reason. The fill runs AFTER
        // the lifecycle reconciliation — a join's failed attempt is invisible to the assignment
        // aggregate, so the `Failed` only lands via the lifecycle arm above. Same `stage <id>
        // failed: <reason>` shape a stage failure carries.
        if record.error.is_none()
            && matches!(
                record.status,
                kata_types::execution::ExecutionStatus::Failed
                    | kata_types::execution::ExecutionStatus::Cancelled
            )
            && let Some((stage_id, reason)) = self
                .execution_lifecycle
                .db()
                .main_resolved_failure(execution_id)
                .map_err(|error| {
                    ExecutorError::DurabilityFailed(format!(
                        "read main-resolved failure for {execution_id}: {error}"
                    ))
                })?
        {
            record.error = Some(format!("stage {stage_id} failed: {reason}"));
        }
        // A capsule attempt's terminal carries the same `reason` the
        // main-resolved arm does. When the record still has no error, read it off
        // the terminal capsule attempt, so an operator's rejected gate (or a
        // failed capsule stage) never surfaces a null error on the failed record
        // while the durable transition holds the words.
        if record.error.is_none()
            && matches!(
                record.status,
                kata_types::execution::ExecutionStatus::Failed
                    | kata_types::execution::ExecutionStatus::Cancelled
            )
        {
            for attempt in self
                .execution_lifecycle
                .db()
                .attempts_for_execution(execution_id)
                .map_err(|error| {
                    ExecutorError::DurabilityFailed(format!(
                        "read attempts for {execution_id}: {error}"
                    ))
                })?
            {
                if !matches!(
                    attempt.arm(),
                    Ok(kata_core::operational::AttemptArm::Capsule(_))
                ) || attempt.state.as_deref() == Some("completed")
                    || !attempt.state.as_deref().is_some_and(|state| {
                        kata_core::operational::ATTEMPT_TERMINAL_STATES.contains(&state)
                    })
                {
                    continue;
                }
                if let Some(reason) = self
                    .execution_lifecycle
                    .db()
                    .attempt_terminal_reason(attempt.row.attempt_id)
                    .map_err(|error| {
                        ExecutorError::DurabilityFailed(format!(
                            "read attempt terminal reason for {execution_id}: {error}"
                        ))
                    })?
                {
                    record.error = Some(format!("stage {} failed: {reason}", attempt.row.stage_id));
                    break;
                }
            }
        }
        record.evidence.worker_stops = self.worker_stop_evidence(execution_id)?;
        self.recover_auto_parked_candidate_evidence(execution_id, &mut record);
        Ok(Some(record))
    }

    /// Every attempt row of `execution_id` with the facts
    /// [`invocation_graph::derived_invocation_graph`] reads: the row, its
    /// occurrence's operation path, and its accepted output. Every attempt is
    /// bound to an occurrence (`attempts.occurrence_id` is `NOT NULL` since
    /// operational schema 34).
    fn invocation_attempts(
        &self,
        execution_id: Ulid,
    ) -> Result<Vec<invocation_graph::InvocationAttempt>, ExecutorError> {
        let db = self.execution_lifecycle.db();
        let read = |what: &str, error: kata_types::error::KataError| {
            ExecutorError::DurabilityFailed(format!(
                "read {what} for the invocation graph of execution {execution_id}: {error}"
            ))
        };
        let mut attempts = Vec::new();
        for attempt in db
            .attempts_for_execution(execution_id)
            .map_err(|error| read("attempt rows", error))?
        {
            let occurrence_id = attempt.occurrence_id;
            let occurrence = db
                .occurrence(occurrence_id.0.0)
                .map_err(|error| read("an attempt occurrence", error))?
                .ok_or_else(|| {
                    ExecutorError::DurabilityFailed(format!(
                        "attempt {} of execution {execution_id} binds an occurrence the \
                         operational db does not hold",
                        attempt.row.attempt_id
                    ))
                })?;
            let path = kata_types::execution_contract::OperationPath::from_canonical_bytes(
                &occurrence.operation_path,
            )
            .ok_or_else(|| {
                ExecutorError::DurabilityFailed(format!(
                    "attempt {} of execution {execution_id} binds an occurrence whose \
                         operation path does not decode",
                    attempt.row.attempt_id
                ))
            })?;
            let output = db
                .accepted_attempt_output(execution_id, attempt.row.attempt_id)
                .map_err(|error| read("an accepted attempt output", error))?;
            attempts.push(invocation_graph::InvocationAttempt {
                attempt_id: attempt.row.attempt_id,
                stage_id: attempt.row.stage_id,
                state: attempt.state,
                dispatched_at_ms: attempt.row.dispatched_at_ms,
                started_at_ms: attempt.row.started_at_ms,
                finished_at_ms: attempt.row.finished_at_ms,
                path,
                output,
            });
        }
        Ok(attempts)
    }

    /// The accepted `Select` decision of every route of `execution_id`, in path order.
    /// The network every capsule this execution DECLARED was given, read off
    /// the capsule's own bytes (`OperationalDb::authorized_capsule`) — the
    /// allowlist the worker's proxy enforces — and labelled by the stage's
    /// authored `net` from the checked program. One row per declared capsule,
    /// by stage then attempt; an attempt whose occurrence names no capsule yet is
    /// not one. Empty without a checked program: the authored `net` is the
    /// program's, and an unreadable program already binds no projection.
    fn declared_capsule_networks(
        &self,
        execution_id: Ulid,
        program: Option<&ExecutionProgram>,
    ) -> Result<Vec<kata_types::execution::StageCapsuleNetwork>, ExecutorError> {
        let Some(program) = program else {
            return Ok(Vec::new());
        };
        let durability = |what: &str, error: kata_types::KataError| {
            ExecutorError::DurabilityFailed(format!(
                "read {what} for execution {execution_id}: {error}"
            ))
        };
        let db = self.execution_lifecycle.db();
        let attempts = db
            .attempts_for_execution(execution_id)
            .map_err(|error| durability("attempt rows", error))?;
        let mut seen = std::collections::BTreeSet::new();
        let mut networks = Vec::new();
        for attempt in &attempts {
            let kata_core::operational::AttemptArm::Capsule(occurrence) = attempt
                .arm()
                .map_err(|error| durability("an attempt's arm", error))?
            else {
                continue;
            };
            if !seen.insert(occurrence.0.0) {
                continue;
            }
            let declared = db
                .occurrence(occurrence.0.0)
                .map_err(|error| durability("an occurrence row", error))?
                .and_then(|row| row.capsule_id);
            if declared.is_none() {
                continue;
            }
            let capsule = db
                .authorized_capsule(occurrence)
                .map_err(|error| durability("a declared capsule", error))?;
            let base = kata_types::execution_contract::parse_child_invocation_stage_name(
                &attempt.row.stage_id,
            )
            .map_or_else(
                || smol_str::SmolStr::new(&attempt.row.stage_id),
                |(base, _role)| base,
            );
            program
                .stages
                .get(&kata_types::workflow::StageId(base.clone()))
                .ok_or_else(|| {
                    ExecutorError::DurabilityFailed(format!(
                        "execution {execution_id}'s capsule attempt names stage {base:?}, which \
                         its checked program does not hold"
                    ))
                })?;
            networks.push(kata_types::execution::StageCapsuleNetwork {
                stage: attempt.row.stage_id.clone(),
                capsule_id: capsule.id().0.to_string(),
                network: kata_types::execution_contract::CapsuleNetworkPosture::of(
                    capsule.network(),
                ),
            });
        }
        Ok(networks)
    }

    fn routing_decisions(
        &self,
        execution_id: Ulid,
        program: Option<&ExecutionProgram>,
    ) -> Result<Vec<kata_types::execution::RoutingDecision>, ExecutorError> {
        let accepted = self
            .execution_lifecycle
            .db()
            .accepted_program_operation_outputs(execution_id)
            .map_err(|error| {
                ExecutorError::DurabilityFailed(format!(
                    "read route decisions for execution {execution_id}: {error}"
                ))
            })?;
        if accepted.is_empty() {
            return Ok(Vec::new());
        }
        // Which program-level operation each accepted outcome belongs to is a fact of the
        // PROGRAM's coordinate space (`program_operation_at`), never of the output's shape:
        // a route's `Select` and a blocking request's input wait are
        // both `#op/<path>`.
        let program = program.ok_or_else(|| {
            ExecutorError::DurabilityFailed(format!(
                "execution {execution_id} holds accepted program-level outcomes and its checked \
                 program could not be read to tell a route decision from an input wait"
            ))
        })?;
        accepted
            .into_iter()
            .filter(|(path, _)| {
                matches!(
                    kata_program::execution_program::program_operation_at(program, path),
                    Some(kata_program::execution_program::ProgramOperationAt::Select(
                        _
                    ))
                )
            })
            .map(|(path, output)| {
                kata_program::execution_program::select::SelectRecord::from_output(&output)
                    .map(|record| kata_types::execution::RoutingDecision {
                        condition: record.condition_stage,
                        taken: record.taken,
                        not_taken: record.not_taken_targets,
                    })
                    .map_err(|error| {
                        ExecutorError::DurabilityFailed(format!(
                            "the accepted outcome of program operation {} is not a Select \
                             record: {error}",
                            path.program_operation_stage_id()
                        ))
                    })
            })
            .collect()
    }

    /// Project this execution's `attempt_stop_requests` rows onto the
    /// record an operator reads.
    ///
    /// # Why this is not optional extra polish
    ///
    /// Without it the durable stop-ack would be evidence NOBODY CAN READ. `cancel`
    /// returns how many attempts it ASKED to stop, and that is not the question
    /// an operator has. *Has it stopped?* is answered solely by the worker's own
    /// attempt-terminal frame, and without this projection the only way to
    /// observe that answer is to attempt a `park` and read the refusal text: a
    /// destructive operation used as a query.
    ///
    /// It rides [`ExecutionRecord`] because that is the one execution-scoped view
    /// the raw operator surfaces already project (`kata run show`, `kata run list
    /// --json`, `GET /api/v1/executions/{id}`), so a new surface would be a second
    /// spelling of a fact this one already carries. `kata watch` and the `observe`
    /// operation are narrowing projections that do not carry it.
    ///
    /// # Failure polarity: PROPAGATE
    ///
    /// A read fault is reported, never swallowed into an empty list. An empty
    /// list reads as *"nobody asked this execution to stop"*. Returning that for a
    /// read FAULT
    /// would tell an operator their cancel never happened while a worker keeps
    /// running and keeps spending — and would do it on the surface they opened
    /// precisely to check.
    fn worker_stop_evidence(
        &self,
        execution_id: Ulid,
    ) -> Result<Vec<kata_types::execution::ExecutionWorkerStopEvidence>, ExecutorError> {
        let stops = self
            .dispatcher
            .execution_attempt_stops(execution_id)
            .map_err(|error| {
                let error = ExecutorError::DurabilityFailed(format!(
                    "read worker stops for {execution_id}: {error}"
                ));
                self.report_fatal(format!("worker stop observation failed: {error}"));
                error
            })?;
        Ok(stops
            .into_iter()
            .map(|stop| kata_types::execution::ExecutionWorkerStopEvidence {
                schema_version: kata_types::execution::WORKER_STOP_EVIDENCE_SCHEMA_VERSION,
                attempt_id: stop.attempt_id.to_string(),
                lease_epoch: stop.lease_epoch,
                worker_id: stop.worker_id,
                reason: stop.reason,
                requested_at_ms: u64::try_from(stop.requested_at_ms).unwrap_or_default(),
                delivered_at_ms: stop.delivered_at_ms.and_then(|ms| u64::try_from(ms).ok()),
                acknowledged_at_ms: stop
                    .acknowledged_at_ms
                    .and_then(|ms| u64::try_from(ms).ok()),
                // Carried, not collapsed. A discharged stop and a
                // worker-acknowledged one both clear `awaiting_worker_acknowledgement`,
                // and only this field says which happened. Dropping it here would
                // hand an operator their own assertion back as though the engine
                // had confirmed it.
                discharge: stop.discharge,
                // Derived from the DURABLE column, never from the two above it
                // after their `u64` conversion — a conversion that failed would
                // silently turn an outstanding stop into a settled-looking one.
                awaiting_worker_acknowledgement: stop.acknowledged_at_ms.is_none(),
            })
            .collect())
    }

    fn recover_auto_parked_candidate_evidence(
        &self,
        execution_id: Ulid,
        record: &mut ExecutionRecord,
    ) {
        // A recorded closeout park refusal says the closeout parked nothing: a
        // `parked/<exec>` standing beside it is the ref the closeout refused to
        // overwrite, never this run's park.
        if record.evidence.parked_candidate.is_some()
            || record.evidence.closeout_park_refusal.is_some()
            || matches!(
                record.status,
                ExecutionStatus::Completed | ExecutionStatus::Running
            )
        {
            return;
        }
        let Some(provider) = self.workspace_provider.as_ref() else {
            return;
        };
        let key = ExecutionWorkspaceKey::execution(execution_id);
        let ref_name = parked_ref_name_for_label(execution_id, None);
        let candidate = match provider.lookup_parked_workspace(&key, &ref_name) {
            Ok(Some(candidate)) => candidate,
            Ok(None) => return,
            Err(error) => {
                warn!(
                    %execution_id,
                    parked_ref = %ref_name,
                    error = %error,
                    "workspace_provider: failed to inspect deterministic auto-parked candidate"
                );
                return;
            }
        };
        record.evidence.parked_candidate = Some(candidate.to_parked_execution());
        record.evidence.auto_parked = true;
        match persist_parked_candidate_evidence(
            self.dispatcher.ledger(),
            execution_id,
            &candidate,
            true,
        ) {
            Ok(()) => {}
            Err(error) => {
                warn!(
                    %execution_id,
                    parked_ref = %ref_name,
                    error = %error,
                    "workspace_provider: failed to backfill deterministic auto-parked candidate evidence"
                );
            }
        }
    }

    pub(super) fn execution_program_identity_for_execution(
        &self,
        execution_id: Ulid,
    ) -> Option<ExecutionProgramIdentity> {
        if let Some(identity) =
            execution_program_identity_from_ledger(self.dispatcher.ledger(), execution_id)
        {
            return Some(identity);
        }
        match self.load_durable_execution_program(execution_id) {
            Ok(Some(program)) => {
                let identity = execution_program_identity(&program);
                return Some(identity);
            }
            Ok(None) => {}
            Err(e) => {
                warn!(
                    %execution_id,
                    error = %e,
                    "execution_lifecycle: failed to load durable checked execution-program identity"
                );
            }
        }
        None
    }

    pub(crate) fn execution_program_for_execution(
        &self,
        execution_id: Ulid,
    ) -> Result<ExecutionProgram, ExecutorError> {
        self.durable_execution_program(execution_id)?
            .ok_or_else(|| {
                ExecutorError::InvalidDefinition(format!(
                    "execution {execution_id} has no durable checked execution program"
                ))
            })
    }

    /// The execution's durable checked program, decoded and bound to the ledger's
    /// identity evidence; `Ok(None)` when no program row exists.
    fn durable_execution_program(
        &self,
        execution_id: Ulid,
    ) -> Result<Option<ExecutionProgram>, ExecutorError> {
        let Some(program) = self.load_durable_execution_program(execution_id)? else {
            return Ok(None);
        };
        if let Some(ledger_identity) =
            execution_program_identity_from_ledger(self.dispatcher.ledger(), execution_id)
        {
            let loaded_identity = execution_program_identity(&program);
            if ledger_identity != loaded_identity {
                return Err(ExecutorError::PolicyDenied(format!(
                    "durable checked program identity differs from ledger evidence for execution {execution_id}: ledger program_hash={} durable program_hash={}",
                    ledger_identity.program_hash, loaded_identity.program_hash
                )));
            }
        }
        Ok(Some(program))
    }

    fn execution_program_runtime_authority_for_execution(
        &self,
        execution_id: Ulid,
    ) -> Option<ExecutionCheckedRuntimeAuthorityEvidence> {
        match self.durable_execution_program(execution_id) {
            Ok(Some(program)) => Some(execution_program_runtime_authority(&program)),
            Ok(None) => None,
            Err(e) => {
                warn!(
                    %execution_id,
                    error = %e,
                    "execution_lifecycle: failed to load durable checked execution-program runtime authority"
                );
                None
            }
        }
    }

    pub(super) fn workflow_name_for_execution(&self, execution_id: Ulid) -> String {
        if let Ok(Some(program)) = self.load_durable_execution_program(execution_id) {
            let name = program.workflow_name.to_string();
            return name;
        }
        if let Ok(Some(metadata)) = self.execution_lifecycle.metadata(execution_id)
            && let Some(name) = metadata.workflow_name
        {
            return name;
        }
        "unknown".to_string()
    }

    /// Fetch the output of a single stage within an execution.
    ///
    /// The tri-state is decided on the AUTHORITY CHAIN's stage-scope fold
    /// ([`Dispatcher::execution_stage_states`]) — the one observable that
    /// covers capsule attempts, main-resolved attempts, and workerless stage
    /// admissions — filtered by `stage_name`:
    ///
    /// * `StageNotFound` — the stage has no chain history at all (the name is
    ///   wrong or it was never dispatched);
    /// * `NotYetComplete` — it has history but no completion yet (pending,
    ///   dispatched, running — including an IN-FLIGHT capsule stage, which
    ///   the assignment fold would answer `StageNotFound`);
    /// * `Completed` — the newest completed row's envelope, read by
    ///   [`Self::accepted_stage_output`] — the SAME source `record.outputs`
    ///   serves (accepted occurrence + `outcome_amended` overlays, the
    ///   chain fold's output for a workerless stage), so post-terminal
    ///   `get_stage_output` equals `ExecutionRecord.outputs[stage]` byte-for-
    ///   byte. A completed row with no recorded envelope on either plane is
    ///   `DurabilityFailed`, never `Completed(null)`.
    ///
    /// **Post-terminal fallback:** when the stage has no completed chain row —
    /// e.g. review-loop iterations stored as synthetic `<stage>#iter-N`
    /// spellings — the read falls through to
    /// [`Self::try_stage_output_post_terminal_fallback`], which projects the
    /// aggregated `ExecutionRecord.outputs` map for a terminal execution.
    pub fn try_get_stage_output(
        &self,
        execution_id: &str,
        stage_name: &str,
    ) -> Result<StageOutputResult, ExecutorError> {
        let Ok(exec_ulid) = Ulid::from_string(execution_id) else {
            return Ok(StageOutputResult::ExecutionNotFound);
        };
        if self.try_get_execution_by_ulid(exec_ulid)?.is_none() {
            return Ok(StageOutputResult::ExecutionNotFound);
        }
        // The TRI-STATE is decided on the authority
        // chain, through the STAGE-SCOPE observable. All three answers turn on
        // it — `StageNotFound` on the stage having no history at all,
        // `NotYetComplete` on it having history with no completion, and
        // `Completed` on the newest completion's OUTPUT — so it is an
        // authority consultation. The read is
        // `execution_stage_states`, not the attempt mapper's
        // `execution_assignment_states`: that population leaves main-resolved
        // attempts out by name, so a stage resolved by the main would answer
        // `StageNotFound` where the truth is `NotYetComplete` or `Completed`.
        let stage_states = self
            .dispatcher
            .execution_stage_states(exec_ulid)
            .map_err(|error| {
                ExecutorError::DurabilityFailed(format!(
                    "read the authority chain's stage states for execution {exec_ulid}: {error}"
                ))
            })?;
        let stage_rows: Vec<&kata_core::operational::ChainStageState> = stage_states
            .iter()
            .filter(|s| s.stage_name.as_str() == stage_name)
            .collect();

        if !stage_rows.is_empty() {
            // The newest completion by AUTHORITY ORDER — `seq` is the sequence
            // of the transition that established the state, not a wall-clock
            // instant.
            let best = stage_rows
                .iter()
                .copied()
                .filter(|s| s.is("completed"))
                .max_by_key(|s| s.seq);
            if let Some(state) = best {
                return Ok(StageOutputResult::Completed(
                    self.accepted_stage_output(exec_ulid, state)?,
                ));
            }
            return Ok(self
                .try_stage_output_post_terminal_fallback(exec_ulid, stage_name)?
                .unwrap_or(StageOutputResult::NotYetComplete));
        }

        Ok(self
            .try_stage_output_post_terminal_fallback(exec_ulid, stage_name)?
            .unwrap_or(StageOutputResult::StageNotFound))
    }

    /// The output `ExecutionRecord.outputs[stage]` carries for a completed
    /// stage — the ACCEPTED envelope, not the raw completing-transition
    /// payload.
    ///
    /// The raw `payload["output"]` is NOT what the record answers: the accepted
    /// side carries the adoption overlay and every `outcome_amended` frame in
    /// order, so a reader of the raw payload would answer a different object
    /// than `record.outputs` holds.
    ///
    /// `accepted_attempt_output` is the occurrence-plane read — the same
    /// `accept`-and-`outcome_amended` frames the record's own
    /// `accepted_occurrence_outputs` scans, scoped to this attempt — so a
    /// capsule or main-resolved completion answers the envelope it adopted. No
    /// workerless stage admission completes under the one engine (its only
    /// production settlements are the walk-away and workflow-failure sentinels,
    /// all `failed`), so there is no second plane to consult.
    /// `Err` when the completed row has no accepted output — a completed stage
    /// whose envelope nothing recorded is corruption, never `Null` (a
    /// legitimately null output is still a `Some`, answered faithfully).
    pub(super) fn accepted_stage_output(
        &self,
        execution_id: Ulid,
        state: &kata_core::operational::ChainStageState,
    ) -> Result<serde_json::Value, ExecutorError> {
        self.execution_lifecycle
            .db()
            .accepted_attempt_output(execution_id, state.assignment_id)
            .map_err(|error| {
                ExecutorError::DurabilityFailed(format!(
                    "read the accepted output of attempt {} in execution {execution_id}: {error}",
                    state.assignment_id,
                ))
            })?
            .ok_or_else(|| {
                ExecutorError::DurabilityFailed(format!(
                    "the chain marks stage {} (attempt {}) of execution {execution_id} \
                     completed at seq {} but no accepted output yields its envelope — \
                     a completed stage with no recorded output \
                     is corruption, not a null",
                    state.stage_name, state.assignment_id, state.seq,
                ))
            })
    }

    /// Compatibility convenience. HTTP uses [`Self::try_get_stage_output`] so
    /// lifecycle authority failure is an explicit server error.
    #[must_use]
    pub fn get_stage_output(&self, execution_id: &str, stage_name: &str) -> StageOutputResult {
        self.try_get_stage_output(execution_id, stage_name)
            .unwrap_or_else(|error| {
                self.report_fatal(format!("stage output observation failed: {error}"));
                StageOutputResult::ExecutionNotFound
            })
    }

    /// Fallback used by [`Self::get_stage_output`]: project the
    /// execution into an `ExecutionRecord` and pull
    /// `outputs[stage_name]` if the execution is terminal AND the
    /// stage produced output.
    ///
    /// Returns `Some(Completed)` only when the lookup succeeds; the
    /// caller decides how to translate `None` (either StageNotFound
    /// or NotYetComplete depending on whether an in-flight entry
    /// exists for the stage).
    fn try_stage_output_post_terminal_fallback(
        &self,
        exec_ulid: Ulid,
        stage_name: &str,
    ) -> Result<Option<StageOutputResult>, ExecutorError> {
        let Some(record) = self.try_get_execution_by_ulid(exec_ulid)? else {
            return Ok(None);
        };
        if !record.status.is_terminal() {
            return Ok(None);
        }
        let Some(outputs) = record.outputs.as_ref() else {
            return Ok(None);
        };
        let Some(value) = outputs.get(stage_name) else {
            return Ok(None);
        };
        Ok(Some(StageOutputResult::Completed(value.clone())))
    }

    /// List every known execution, sorted by submission time
    /// (oldest first). Intended for `GET /executions`.
    ///
    /// The id set comes exclusively from durable lifecycle ownership.
    /// Lifecycle discovery covers the crash window
    /// before the first assignment and setup failures after program creation.
    /// Sort by Ulid, which matches the oldest-first contract.
    pub fn try_list_executions(&self) -> Result<Vec<ExecutionRecord>, ExecutorError> {
        let ids = self.try_known_execution_ids()?;
        let mut sorted_ids: Vec<Ulid> = ids.into_iter().collect();
        sorted_ids.sort();
        sorted_ids
            .into_iter()
            .map(|id| self.try_get_execution_by_ulid(id))
            .filter_map(|result| match result {
                Ok(Some(record)) => Some(Ok(record)),
                Ok(None) => None,
                Err(error) => Some(Err(error)),
            })
            .collect()
    }

    /// Compatibility convenience for in-process callers. Product surfaces use
    /// [`Self::try_list_executions`] so a lifecycle-store failure is explicit
    /// rather than an empty or partial list.
    #[must_use]
    pub fn list_executions(&self) -> Vec<ExecutionRecord> {
        match self.try_list_executions() {
            Ok(records) => records,
            Err(error) => {
                self.report_fatal(format!("execution list observation failed: {error}"));
                Vec::new()
            }
        }
    }

    pub(super) fn try_known_execution_ids(&self) -> Result<HashSet<Ulid>, ExecutorError> {
        let durable_ids = self
            .execution_lifecycle
            .lifecycle_execution_ids()
            .map_err(|error| {
                let error = ExecutorError::DurabilityFailed(format!(
                    "scan durable execution lifecycle ids: {error}"
                ));
                self.report_fatal(format!("execution list authority failed: {error}"));
                error
            })?;
        Ok(durable_ids.into_iter().collect())
    }
}
