//! Live observation surfaces: progress subscriptions, the worker inventory, the
//! node environment state and the workspace-awareness snapshots.

#[allow(clippy::wildcard_imports)]
use super::*;

impl WorkflowExecutor {
    /// The node's `[node] environment` state for the system status — see
    /// [`Dispatcher::node_environment_state`].
    #[must_use]
    pub fn node_environment_state(&self) -> kata_workflow::dispatcher::NodeEnvironmentState {
        self.dispatcher.node_environment_state()
    }

    /// Subscribe to the ledger's mid-stage progress
    /// stream. Distinct from [`Self::subscribe_events_reliable`] so SSE
    /// consumers can independently filter the high-rate informational
    /// channel — a slow client lagging on `progress` frames does not
    /// poison ledger-lag detection.
    #[must_use]
    pub fn subscribe_progress(&self) -> tokio::sync::broadcast::Receiver<kata_core::ProgressEvent> {
        self.dispatcher.ledger().subscribe_progress()
    }

    /// The bounded in-memory progress ring of `attempt_id`, when a progress
    /// frame for it arrived since this process started and it is not yet
    /// terminal. Observational only — see [`kata_core::LiveProgressSnapshot`].
    #[must_use]
    pub fn live_progress_for_attempt(
        &self,
        attempt_id: Ulid,
    ) -> Option<kata_core::LiveProgressSnapshot> {
        self.dispatcher.ledger().live_progress_snapshot(attempt_id)
    }

    /// Read-only live worker inventory for the REST, SDK and CLI
    /// surfaces. The snapshot comes directly from the supervisor registry and
    /// does not include subordinate workers that have not connected.
    #[must_use]
    pub fn list_workers(&self) -> WorkerInventory {
        self.supervisor.worker_inventory()
    }

    /// Compact workspace-wide awareness projection for planning/research agents
    /// and operator surfaces. This intentionally composes existing read models
    /// instead of adding a second state plane. `event_head` comes from
    /// [`Self::delivery_head`]; an unreadable delivery plane propagates as `Err`,
    /// never as `0`.
    pub fn try_workspace_awareness_snapshot(
        &self,
    ) -> Result<WorkspaceAwarenessSnapshot, ExecutorError> {
        Ok(workspace_awareness_snapshot_from_records(
            now_ms(),
            self.delivery_head()?,
            self.try_list_executions()?,
            self.list_workers(),
        ))
    }

    /// Execution-scoped workspace detail for operator and planning surfaces.
    ///
    /// This augments the ledger's observed invocation worktree evidence with
    /// the main's live workspace-provider lookup when present.
    pub fn execution_workspace_snapshot(
        &self,
        execution_id: Ulid,
    ) -> Result<ExecutionWorkspaceSnapshot, ExecutorError> {
        let record = self
            .try_get_execution_by_ulid(execution_id)?
            .ok_or_else(|| ExecutorError::ExecutionNotFound(execution_id.to_string()))?;
        let workspace_provider_attached = self.workspace_provider.is_some();
        let workspace_provider_backend = self
            .workspace_provider
            .as_ref()
            .map(|provider| provider.backend().as_str().to_string());
        let promotion_snapshots_dirty = self
            .workspace_provider
            .as_ref()
            .is_some_and(|provider| provider.promotion_snapshots_dirty());
        let workspace_status =
            self.workspace_provider.as_ref().and_then(|provider| {
                match provider.workspace_status(&ExecutionWorkspaceKey::execution(execution_id)) {
                    Ok(status) => status,
                    Err(error) => {
                        warn!(
                            %execution_id,
                            error = %error,
                            "workspace_provider: failed to read execution workspace status"
                        );
                        None
                    }
                }
            });
        // The provider read above degrades to "no live worktree" because the
        // provider is a live, best-effort lookup. The head row is durable state,
        // like the execution record read at the top: a failed read fails the
        // endpoint (`DurabilityFailed`) rather than reporting a base it did not read.
        let worktree = match workspace_status.as_ref() {
            Some(status) => Some(execution_workspace_worktree_snapshot(
                status,
                self.recorded_execution_base(execution_id)?,
                record.target.as_ref(),
            )),
            None => None,
        };
        // The expected candidate must be minted in the SAME value space the
        // reports' candidates were stamped in: the RECORDED workspace status
        // (`validation_candidate_binding_for_recorded`, a tree-address hash),
        // the one candidate producer. A candidate minted any other way would
        // mismatch every recorded report, and the endpoint would report a
        // promote the real gate authorizes as `candidate_mismatch`-blocked.
        let expected_candidate = self.workspace_provider
            .as_ref()
            .and_then(|provider| {
                match provider
                    .recorded_workspace_status(&ExecutionWorkspaceKey::execution(execution_id))
                {
                    Ok(Some(recorded)) => {
                        match kata_workflow::worktree_isolation::validation_candidate_binding_for_recorded(
                            execution_id,
                            Some(provider.backend().as_str()),
                            &recorded,
                        ) {
                            Ok(binding) => Some(binding),
                            Err(error) => {
                                warn!(
                                    %execution_id,
                                    error = %error,
                                    "workspace_provider: failed to compute the recorded validation candidate binding"
                                );
                                None
                            }
                        }
                    }
                    Ok(None) => None,
                    Err(error) => {
                        warn!(
                            %execution_id,
                            error = %error,
                            "workspace_provider: failed to read the recorded workspace status"
                        );
                        None
                    }
                }
            });
        let validation_gate = self.validation_criteria_gate_for_record_with_candidate(
            execution_id,
            &record,
            expected_candidate.as_ref(),
        );
        let promotion = execution_workspace_promotion_summary(
            &record,
            workspace_provider_attached,
            promotion_snapshots_dirty,
            worktree.as_ref(),
            &validation_gate,
        );
        let parking = execution_workspace_parking_summary(
            &record,
            workspace_provider_attached,
            worktree.as_ref(),
        );

        Ok(ExecutionWorkspaceSnapshot {
            schema_version: WORKSPACE_AWARENESS_SCHEMA_VERSION,
            execution_id: record.id,
            workflow_name: record.workflow_name,
            status: record.status.as_tag().to_string(),
            workspace_provider_attached,
            workspace_provider_backend,
            worktree,
            promotion,
            parking,
        })
    }

    /// The commit execution `execution_id` forked from: its `/work` head row's
    /// `base_commit`, recorded at admission and moved by no apply or effect.
    ///
    /// The workspace provider's live identity cannot answer this — it stamps
    /// `@`'s first parent, which after a `commit` effect is the candidate's OWN
    /// commit (jj's `commit` leaves a fresh empty `@` on top of it). `None` for an
    /// execution with no recorded jj base: the identity then states no base
    /// rather than a guessed one.
    fn recorded_execution_base(&self, execution_id: Ulid) -> Result<Option<String>, ExecutorError> {
        let head = self
            .execution_lifecycle
            .db()
            .execution_work_tree_head(execution_id)
            .map_err(|error| {
                ExecutorError::DurabilityFailed(format!(
                    "read the /work head row of execution {execution_id}: {error}"
                ))
            })?;
        Ok(head
            .map(|head| head.base_commit)
            .filter(|base| !base.is_empty()))
    }

    /// Test surface: emit a fully-formed `ProgressEvent` — the shape the
    /// capsule arm's projection composes off its `attempts` row — so SSE-level
    /// cells can exercise the `event: progress` pathway with fields an
    /// in-memory-ledger projection does not hold (`dropped`, an attempt
    /// attribution).
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn emit_progress_for_test(&self, event: kata_types::ledger::ProgressEvent) {
        self.dispatcher.ledger().emit_progress(event);
    }
}
