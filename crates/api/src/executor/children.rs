//! Sub-workflow children: the `ChildInvoker` a runner calls to spawn an invoked
//! child execution, and the cancellation fan-out that reaches live children when
//! their parent is cancelled or terminalizes.

#[allow(clippy::wildcard_imports)]
use super::*;

/// The kata-api implementation of the workflow crate's
/// [`ChildInvoker`] seam: a subworkflow stage's `Invoke` under the `oci` profile. See
/// [`WorkflowExecutor::invoke_subworkflow_child`]. Holds a [`Weak`] so the invoker
/// never keeps the executor alive.
struct ExecutorChildInvoker {
    executor: Weak<WorkflowExecutor>,
}

impl ChildInvoker for ExecutorChildInvoker {
    fn invoke_child(&self, invocation: ChildInvocation<'_>) -> KataResult<InvokeChildOutcome> {
        let executor = self.executor.upgrade().ok_or_else(|| {
            KataError::Internal(
                "subworkflow child invoker: the parent executor has been dropped; cannot start \
                 the child execution"
                    .to_string(),
            )
        })?;
        executor.invoke_subworkflow_child(&invocation)
    }
}

impl WorkflowExecutor {
    /// Install child-execution spawning after the executor is
    /// wrapped in its canonical `Arc`. Registers a `Weak` self-reference so that
    /// every runner subsequently built by `submit` can launch a subworkflow
    /// stage's CHILD workflow execution (see [`ExecutorChildInvoker`]).
    ///
    /// Idempotent: the first call wins; later calls are no-ops (`OnceLock`).
    /// Boot calls this exactly once, right after `Arc::new(executor)`. On an
    /// executor where this is never called, runners get no invoker and a
    /// subworkflow stage errors "no ChildInvoker attached". Non-subworkflow
    /// workflows are unaffected either way.
    pub fn install_child_spawning(self: &Arc<Self>) {
        let _ = self.child_spawner_self.set(Arc::downgrade(self));
    }

    /// The [`ChildInvoker`] to attach to a runner, once
    /// [`Self::install_child_spawning`] has run.
    pub(super) fn child_invoker(&self) -> Option<Arc<dyn ChildInvoker>> {
        let weak = self.child_spawner_self.get()?.clone();
        Some(Arc::new(ExecutorChildInvoker { executor: weak }))
    }

    /// START a subworkflow stage's `Invoke` under the `oci` profile: claim the parent's `Invoke`
    /// main attempt parked `awaiting_child_completion` AND admit the bound child program as a
    /// SEPARATE execution, in ONE operational transaction
    /// ([`ExecutionLifecycleFace::invoke_child_execution`]); then run the child exactly as any
    /// admitted execution runs — the ordinary post-acceptance tail of `submit_accepted_as`, which
    /// spawns its runner.
    ///
    /// * A crash before that commit leaves neither the claim nor the child; one after it
    ///   leaves both, and a child left `admitting` is resumed by
    ///   `prepare_in_flight_recovery` like any admitted execution. The parent's resumed
    ///   runner re-presents the stage and CONVERGES on its parked attempt.
    /// * A converged claim admits nothing: the occurrence's convergence is decided inside
    ///   the transaction, and a cheap pre-read here skips the admission work entirely for
    ///   the common re-presentation.
    /// * The child program is the one the parent's check bound, carried in the parent's
    ///   durable checked program; nothing is resolved by name.
    ///
    /// # Errors
    ///
    /// The child's params refused by its declared contract, a terminal parent, and the
    /// admission's durability faults.
    fn invoke_subworkflow_child(
        &self,
        invocation: &ChildInvocation<'_>,
    ) -> KataResult<InvokeChildOutcome> {
        let db = self.execution_lifecycle.db();
        if let Some(converged) =
            converged_invocation(db, invocation.spec.occurrence.occurrence_id())?
        {
            return Ok(converged);
        }
        let outcome = std::sync::Mutex::new(None);
        let store = self.execution_lifecycle.clone();
        let spec = invocation.spec;
        let attempt_id = invocation.attempt_id;
        let accept = |child: Ulid, program: &ExecutionProgram, admitted: &ExecutionInvocation| {
            let invoked = store
                .invoke_child_execution(attempt_id, spec, child, program, admitted)
                .map_err(|error| match error {
                    KataError::Validation(message) => ExecutorError::InvalidDefinition(message),
                    other => ExecutorError::DurabilityFailed(format!(
                        "invoke subworkflow child {child} for parent {}: {other}",
                        spec.occurrence.execution_id()
                    )),
                })?;
            let accepted = matches!(invoked, InvokeChildOutcome::Invoked { .. });
            *outcome.lock().expect("the invocation outcome mutex") = Some(invoked);
            Ok(if accepted {
                Acceptance::Accepted
            } else {
                Acceptance::ClaimAlreadySpent
            })
        };
        let pack = invocation.pack;
        // An isolated child resolves its OWN trunk target at its own admission
        // and freezes it; a parent whose target is not trunk was refused at its
        // own admission (`target_children_unsupported`).
        self.submit_targeted_as(
            Ulid::new(),
            invocation.program.clone(),
            Vec::new(),
            invocation.params.clone(),
            kata_types::params::ParamProvenance::Child,
            None,
            &accept,
        )
        .map_err(|error| match error {
            ExecutorError::InvalidParams { .. }
            | ExecutorError::InvalidDefinition(_)
            | ExecutorError::InvalidTarget(_)
            | ExecutorError::TargetUnresolved(_) => {
                KataError::Validation(format!("subworkflow child pack {pack:?}: {error}"))
            }
            other => KataError::Internal(format!(
                "subworkflow child pack {pack:?}: failed to invoke the child execution: {other}"
            )),
        })?;
        outcome
            .into_inner()
            .expect("the invocation outcome mutex")
            .ok_or_else(|| {
                KataError::Internal(format!(
                    "subworkflow child pack {pack:?}: the admission returned without reaching its \
                     acceptance commit"
                ))
            })
    }

    /// The children every live `Invoke` attempt of `execution_id`
    /// waits on (`OperationalDb::live_invoked_children`).
    pub(super) fn live_invoked_children(
        &self,
        execution_id: Ulid,
    ) -> Result<Vec<Ulid>, ExecutorError> {
        self.execution_lifecycle
            .db()
            .live_invoked_children(execution_id)
            .map(|children| {
                children
                    .into_iter()
                    .map(|child| child.child_execution_id)
                    .collect()
            })
            .map_err(|error| {
                ExecutorError::DurabilityFailed(format!(
                    "read the children execution {execution_id}'s invocations wait on: {error}"
                ))
            })
    }

    /// The TERMINAL-INTENT arm of cancel propagation: once
    /// `execution_id` has latched its outcome (a sibling stage failed, a bound tripped),
    /// cancel every child a live `Invoke` of it still waits on, and their descendants,
    /// through [`Self::cancel`] — which latches the root of its walk first, so each DIRECT
    /// child is latched `cancelled` by this call, not only by the parent's publication or
    /// the next deadline tick. Its own publication then ends each parked `Invoke`
    /// attempt (`OperationalDb::finish_terminalization`), so no child wait
    /// outlives the parent's outcome and no child outlives it unasked. Answers how many
    /// children it asked.
    ///
    /// # Errors
    ///
    /// [`Self::cancel`]'s, for any child.
    pub(super) async fn cancel_invoked_children(
        &self,
        execution_id: Ulid,
        reason: &str,
    ) -> Result<usize, ExecutorError> {
        let children = self.live_invoked_children(execution_id)?;
        for child in &children {
            self.cancel(*child, reason.to_owned()).await?;
        }
        Ok(children.len())
    }
}

/// Once a workflow task has LATCHED its execution's outcome, ask
/// every child a live `Invoke` of it still waits on to cancel
/// ([`WorkflowExecutor::cancel_invoked_children`]). A failure is logged, not propagated:
/// the outcome is already decided, and the parent's publication ends its own `Invoke` wait
/// either way AND latches that child's cancel in the same commit
/// (`OperationalDb::finish_terminalization`), so a child this ask missed
/// still claims nothing more — only work it had already placed runs to its own terminal.
pub(super) async fn cancel_invoked_children_at_terminal_intent(
    executor: Option<&Weak<WorkflowExecutor>>,
    execution_id: Ulid,
) {
    let Some(executor) = executor.and_then(Weak::upgrade) else {
        return;
    };
    let reason = format!(
        "parent execution {execution_id} latched its outcome while this child ran, so nothing \
         will collect its result"
    );
    match executor
        .cancel_invoked_children(execution_id, &reason)
        .await
    {
        Ok(0) => {}
        Ok(asked) => info!(
            %execution_id,
            asked,
            "workflow execution latched its outcome and cancelled the children its invocations \
             waited on"
        ),
        Err(error) => warn!(
            %execution_id,
            %error,
            "workflow execution latched its outcome but could not cancel every child its \
             invocations wait on; the parent's publication latches each child's cancel, and \
             work a child already placed runs to its own terminal"
        ),
    }
}

/// The outcome an `Invoke` occurrence ALREADY holds, read before any admission work: its
/// accepted attempt, or a live main attempt (with the child it waits on). `None` when the
/// occurrence has neither, and only then is a child admitted — the transaction re-decides
/// convergence under the writer lock, so this read is an economy, never the authority.
fn converged_invocation(
    db: &kata_core::OperationalDb,
    occurrence_id: [u8; 32],
) -> KataResult<Option<InvokeChildOutcome>> {
    if let Some(accepted) = db
        .occurrence(occurrence_id)?
        .and_then(|occurrence| occurrence.accepted)
    {
        return Ok(Some(InvokeChildOutcome::AlreadyAccepted {
            attempt_id: accepted.attempt_id,
        }));
    }
    for (attempt_id, state) in db.main_attempts_at_occurrence(occurrence_id)? {
        if kata_core::operational::ATTEMPT_TERMINAL_STATES.contains(&state.as_str()) {
            continue;
        }
        return Ok(Some(InvokeChildOutcome::AlreadyLive {
            attempt_id,
            state,
            child_execution_id: db
                .attempt(attempt_id)?
                .and_then(|row| row.child_execution_id),
        }));
    }
    Ok(None)
}
