//! Admission and authoritative-task lifecycle.
//!
//! The admission gate (closed for ordered shutdown), the active-execution
//! residency budget, the fatal signal an authoritative task raises when it cannot
//! record its own outcome, and the tracking and draining of the background tasks
//! that drive admitted executions.

#[allow(clippy::wildcard_imports)]
use super::*;

#[derive(Debug, Default)]
pub(super) struct ExecutorFatalSignal {
    reason: OnceLock<Arc<str>>,
    changed: tokio::sync::Notify,
}

impl ExecutorFatalSignal {
    fn report(&self, reason: impl Into<String>) {
        let reason: Arc<str> = Arc::from(reason.into());
        if self.reason.set(Arc::clone(&reason)).is_ok() {
            error!(reason = %reason, "workflow executor lost live authority; main restart required");
            self.changed.notify_waiters();
        }
    }

    fn reason(&self) -> Option<Arc<str>> {
        self.reason.get().cloned()
    }

    async fn wait(&self) -> Arc<str> {
        loop {
            if let Some(reason) = self.reason() {
                return reason;
            }
            let changed = self.changed.notified();
            if let Some(reason) = self.reason() {
                return reason;
            }
            changed.await;
        }
    }
}

#[derive(Debug)]
struct AdmissionState {
    open: bool,
    active: usize,
}

#[derive(Debug)]
struct ActiveResidencyState {
    bytes_by_execution: BTreeMap<Ulid, u64>,
    total_bytes: u64,
}

#[derive(Debug)]
pub(super) struct ActiveExecutionResidency {
    max_count: usize,
    max_bytes: u64,
    state: std::sync::Mutex<ActiveResidencyState>,
}

pub(super) struct PendingResidencyReservation {
    pub(super) residency: Arc<ActiveExecutionResidency>,
    pub(super) execution_id: Ulid,
    pub(super) acquired: bool,
    pub(super) committed: bool,
}

impl Drop for PendingResidencyReservation {
    fn drop(&mut self) {
        if self.acquired && !self.committed {
            self.residency.release(self.execution_id);
        }
    }
}

impl ActiveExecutionResidency {
    pub(super) fn empty(max_count: usize, max_bytes: u64) -> Self {
        Self {
            max_count,
            max_bytes,
            state: std::sync::Mutex::new(ActiveResidencyState {
                bytes_by_execution: BTreeMap::new(),
                total_bytes: 0,
            }),
        }
    }

    pub(super) fn reconstruct(&self, rows: Vec<(Ulid, u64)>) -> Result<(), ExecutorError> {
        let mut state = self.state.lock().expect("active residency mutex poisoned");
        for (id, bytes) in rows {
            state.total_bytes = state.total_bytes.checked_add(bytes).ok_or_else(|| {
                ExecutorError::ActiveExecutionCapacity(
                    "persisted active canonical byte total overflowed u64".to_string(),
                )
            })?;
            state.bytes_by_execution.insert(id, bytes);
        }
        if state.bytes_by_execution.len() > self.max_count || state.total_bytes > self.max_bytes {
            return Err(ExecutorError::ActiveExecutionCapacity(format!(
                "persisted active state is count={} bytes={}, configured maxima are count={} bytes={}",
                state.bytes_by_execution.len(),
                state.total_bytes,
                self.max_count,
                self.max_bytes
            )));
        }
        Ok(())
    }

    pub(super) fn reserve(&self, id: Ulid, bytes: u64) -> Result<bool, ExecutorError> {
        let mut state = self.state.lock().expect("active residency mutex poisoned");
        if let Some(existing) = state.bytes_by_execution.get(&id) {
            if *existing == bytes {
                return Ok(false);
            }
            return Err(ExecutorError::DurabilityFailed(format!(
                "active execution {id} was re-presented with {bytes} canonical bytes, but its resident authority has {existing} bytes"
            )));
        }
        let next_count = state
            .bytes_by_execution
            .len()
            .checked_add(1)
            .ok_or_else(|| {
                ExecutorError::ActiveExecutionCapacity(
                    "active execution count overflow".to_string(),
                )
            })?;
        let next_bytes = state.total_bytes.checked_add(bytes).ok_or_else(|| {
            ExecutorError::ActiveExecutionCapacity(
                "active canonical byte total overflow".to_string(),
            )
        })?;
        if next_count > self.max_count || next_bytes > self.max_bytes {
            return Err(ExecutorError::ActiveExecutionCapacity(format!(
                "requested count=1 bytes={bytes}; active count={} bytes={}; configured maxima count={} bytes={}",
                state.bytes_by_execution.len(),
                state.total_bytes,
                self.max_count,
                self.max_bytes
            )));
        }
        state.bytes_by_execution.insert(id, bytes);
        state.total_bytes = next_bytes;
        Ok(true)
    }

    pub(super) fn release(&self, id: Ulid) {
        let mut state = self.state.lock().expect("active residency mutex poisoned");
        if let Some(bytes) = state.bytes_by_execution.remove(&id) {
            state.total_bytes = state
                .total_bytes
                .checked_sub(bytes)
                .expect("tracked active residency underflow");
        }
    }
}

/// Release an execution's TARGET PINS — a step of its terminal cleanup
/// obligation, run before that obligation is marked complete. Once the
/// execution is terminal nothing forks from its frozen head again, so the pins
/// have done their job.
///
/// Only an invocation that froze a target has pins; releasing absent pins is
/// not an error. A release that FAILS — or an invocation that cannot be read to
/// tell — is returned as the error text, and every caller keeps the cleanup
/// obligation PENDING on it, exactly as it does for a workspace teardown that
/// failed: the execution stays `terminalizing` and restart recovery's repair
/// retries the release. A leaked ref is never published as a finished closeout.
pub(super) fn release_terminal_target_pins(
    provider: Option<&Arc<dyn ExecutionWorkspaceProvider>>,
    lifecycle: &ExecutionLifecycleFace,
    execution_id: Ulid,
) -> Result<(), String> {
    let Some(provider) = provider else {
        return Ok(());
    };
    let frozen = lifecycle
        .invocation(execution_id)
        .map_err(|error| {
            format!(
                "read the invocation of execution {execution_id} to release its target pins: \
                 {error}"
            )
        })?
        .is_some_and(|record| record.invocation.target.is_some());
    if !frozen {
        return Ok(());
    }
    provider
        .release_target_pins(execution_id)
        .map_err(|error| format!("release the target pins of execution {execution_id}: {error}"))
}

/// Close-and-drain gate for operations that can create or advance workflow
/// authority. A permit spans the complete creation critical section, including
/// durable writes and task registration, so shutdown cannot take its drain
/// snapshot between a boolean pre-check and the corresponding registration.
#[derive(Debug)]
pub(super) struct AdmissionGate {
    state: std::sync::Mutex<AdmissionState>,
    changed: tokio::sync::Notify,
}

impl AdmissionGate {
    pub(super) fn new() -> Self {
        Self {
            state: std::sync::Mutex::new(AdmissionState {
                open: true,
                active: 0,
            }),
            changed: tokio::sync::Notify::new(),
        }
    }

    fn enter(self: &Arc<Self>) -> Result<AdmissionPermit, ExecutorError> {
        let mut state = self.state.lock().expect("admission mutex poisoned");
        if !state.open {
            return Err(ExecutorError::AdmissionClosed);
        }
        state.active = state.active.saturating_add(1);
        Ok(AdmissionPermit {
            gate: Arc::clone(self),
        })
    }

    fn close(&self) {
        let mut state = self.state.lock().expect("admission mutex poisoned");
        state.open = false;
        drop(state);
        self.changed.notify_waiters();
    }

    async fn wait_quiescent(&self, budget: Duration) -> bool {
        tokio::time::timeout(budget, async {
            loop {
                let notified = self.changed.notified();
                if self.state.lock().expect("admission mutex poisoned").active == 0 {
                    break;
                }
                notified.await;
            }
        })
        .await
        .is_ok()
    }
}

/// How a submit's ACCEPTANCE COMMIT resolved.
///
/// The submit pipeline has exactly one acceptance point, and this is what a caller's
/// acceptance may decide there. Ordinary submission always [`Self::Accepted`]s
/// (`admit_current_execution` converges on a re-presented identity); only a schedule
/// firing claim can spend an instant that is already taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Acceptance {
    /// The execution is durable and the post-acceptance tail should run.
    Accepted,
    /// The caller's durable claim for this work was already spent, so nothing was
    /// submitted. An idempotent no-op, not a failure.
    ClaimAlreadySpent,
}

/// The acceptance commit a submit runs at its ONE acceptance point.
///
/// Parameterizing this commit is what lets a schedule fire put the firing claim, the
/// cursor advance, and the execution in a single transaction WITHOUT a second submit
/// pipeline: a hand-rolled "resolver -> admit -> evidence -> terminalize" sequence
/// would bypass the chokepoint while every test still passed.
pub type AcceptFn<'a> = &'a (
        dyn Fn(Ulid, &ExecutionProgram, &ExecutionInvocation) -> Result<Acceptance, ExecutorError>
            + Send
            + Sync
    );

pub(super) struct AdmissionPermit {
    gate: Arc<AdmissionGate>,
}

impl Drop for AdmissionPermit {
    fn drop(&mut self) {
        let mut state = self.gate.state.lock().expect("admission mutex poisoned");
        state.active = state.active.saturating_sub(1);
        let quiescent = state.active == 0;
        drop(state);
        if quiescent {
            self.gate.changed.notify_waiters();
        }
    }
}

/// Drop guard for authoritative work driven in a request future rather than a
/// detached supervised task. If the request is cancelled or unwinds after
/// durable admission, engine fatal escalation prevents the main from staying
/// live with no driver for that recoverable execution.
pub(super) struct AuthoritativeDriveGuard {
    execution_id: Ulid,
    context: &'static str,
    fatal: Arc<ExecutorFatalSignal>,
    armed: bool,
}

impl AuthoritativeDriveGuard {
    pub(super) fn new(
        execution_id: Ulid,
        context: &'static str,
        fatal: Arc<ExecutorFatalSignal>,
    ) -> Self {
        Self {
            execution_id,
            context,
            fatal,
            armed: true,
        }
    }

    pub(super) fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for AuthoritativeDriveGuard {
    fn drop(&mut self) {
        if self.armed {
            self.fatal.report(format!(
                "{} for execution {} was dropped before terminal lifecycle publication; durable lifecycle remains recoverable",
                self.context, self.execution_id
            ));
        }
    }
}

impl WorkflowExecutor {
    /// Atomically fence every path that can create new workflow authority.
    /// Existing runners may finish under the bounded shutdown drain.
    pub fn close_admission(&self) {
        self.admission.close();
    }

    pub(super) fn enter_admission(&self) -> Result<AdmissionPermit, ExecutorError> {
        self.execution_lifecycle
            .db()
            .require_imports_reconciled()
            .map_err(|error| ExecutorError::DurabilityFailed(error.to_string()))?;
        self.admission.enter()
    }

    /// Wait until every operation admitted before [`Self::close_admission`] has
    /// completed its authority-creation critical section.
    pub async fn wait_for_admission_quiescence(&self, budget: Duration) -> bool {
        self.admission.wait_quiescent(budget).await
    }

    /// Wait for the first loss of live workflow authority. The installed main
    /// must include this future in its top-level select and exit when it
    /// resolves; the durable Running lifecycle is intentionally
    /// preserved for restart recovery.
    pub async fn wait_for_fatal(&self) -> Arc<str> {
        self.fatal.wait().await
    }

    #[must_use]
    pub fn fatal_reason(&self) -> Option<Arc<str>> {
        self.fatal.reason()
    }

    pub(super) fn report_fatal(&self, reason: impl Into<String>) {
        self.fatal.report(reason);
    }

    pub(super) fn mark_terminal_or_fatal(
        &self,
        execution_id: Ulid,
        outcome: ExecutionLifecycleState,
        context: &str,
    ) -> Result<(), ExecutorError> {
        self.begin_terminalization_or_fatal(
            execution_id,
            outcome,
            ExecutionTerminalReason::new(terminal_reason_code(outcome), context.to_string()),
        )?;
        self.finish_terminalization_or_fatal(execution_id, context)
    }

    pub(super) fn begin_terminalization_or_fatal(
        &self,
        execution_id: Ulid,
        outcome: ExecutionLifecycleState,
        reason: ExecutionTerminalReason,
    ) -> Result<(), ExecutorError> {
        self.execution_lifecycle
            .begin_terminalization(execution_id, outcome, &reason)
            .map_err(|error| {
                self.report_fatal(format!(
                    "execution {execution_id} terminal outcome {:?} could not be durably decided: {error}",
                    outcome
                ));
                ExecutorError::DurabilityFailed(format!(
                    "execution {execution_id}; begin {:?} terminalization: {error}",
                    outcome
                ))
            })
    }

    pub(super) fn finish_terminalization_or_fatal(
        &self,
        execution_id: Ulid,
        context: &str,
    ) -> Result<(), ExecutorError> {
        if let Err(error) = release_terminal_target_pins(
            self.workspace_provider.as_ref(),
            &self.execution_lifecycle,
            execution_id,
        ) {
            // The pins are part of the cleanup obligation: it stays pending, and
            // restart recovery's repair retries the release.
            let _ = self.execution_lifecycle.defer_cleanup(execution_id, &error);
            self.report_fatal(format!(
                "execution {execution_id} {context}; terminal cleanup is pending: {error}"
            ));
            return Err(ExecutorError::DurabilityFailed(format!(
                "execution {execution_id} {context}; {error}"
            )));
        }
        self.execution_lifecycle
            .complete_cleanup(execution_id)
            .and_then(|()| {
                self.execution_lifecycle
                    .finish_terminalization(execution_id)
            })
            .map_err(|error| {
                self.report_fatal(format!(
                    "execution {execution_id} {context}; terminal closeout could not be finished: {error}"
                ));
                ExecutorError::DurabilityFailed(format!(
                    "execution {execution_id} {context}; finish terminalization: {error}"
                ))
            })?;
        self.active_residency.release(execution_id);
        Ok(())
    }

    pub(super) fn spawn_authoritative_workflow_task<F>(&self, execution_id: Ulid, future: F)
    where
        F: Future<Output = Result<(), String>> + Send + 'static,
    {
        let fatal = Arc::clone(&self.fatal);
        let task = tokio::spawn(async move {
            match AssertUnwindSafe(future).catch_unwind().await {
                Ok(Ok(())) => {}
                Ok(Err(reason)) => fatal.report(format!(
                    "execution {execution_id} terminalization failed: {reason}"
                )),
                Err(payload) => {
                    let detail = payload
                        .downcast_ref::<&str>()
                        .map(|value| (*value).to_string())
                        .or_else(|| payload.downcast_ref::<String>().cloned())
                        .unwrap_or_else(|| "non-string panic payload".to_string());
                    fatal.report(format!(
                        "authoritative workflow task for execution {execution_id} panicked: {detail}"
                    ));
                }
            }
        });
        self.track_workflow_task(task);
    }

    /// Register a detached workflow task so shutdown can await its
    /// terminal teardown (see [`Self::in_flight_workflow_tasks`]). Prunes
    /// already-finished handles on every registration to keep the vec bounded
    /// on a long-running node.
    ///
    /// `submit` calls this for every run it spawns. `BootRig` also exposes a
    /// compatibility seam for a task spawned outside the executor so it can be
    /// drained at shutdown rather than detached from authority teardown.
    pub fn track_workflow_task(&self, handle: tokio::task::JoinHandle<()>) {
        let mut guard = self
            .in_flight_workflow_tasks
            .lock()
            .expect("in_flight_workflow_tasks mutex poisoned");
        guard.retain(|h| !h.is_finished());
        guard.push(handle);
    }

    /// Await every in-flight workflow task's terminal handling before
    /// the tokio runtime is dropped at shutdown, so a completed / failed run's
    /// workspace park/teardown completes instead of being aborted mid-flight.
    /// Bounded by `budget`: a task that outruns it is left to the boot
    /// reaper's backstop rather than hanging shutdown — a hung shutdown is
    /// worse than a leaked workspace. Returns the number of tasks
    /// that were still in flight and whether every tracked task joined inside
    /// the budget.
    ///
    /// Installed and explicit scratch mains call this after their shutdown
    /// signal / stdin EOF fires and before returning from the runtime block (see
    /// `BootRig::drain_workflow_tasks`).
    pub async fn drain_in_flight_workflow_tasks(
        &self,
        budget: std::time::Duration,
    ) -> (usize, bool) {
        let handles: Vec<tokio::task::JoinHandle<()>> = {
            let mut guard = self
                .in_flight_workflow_tasks
                .lock()
                .expect("in_flight_workflow_tasks mutex poisoned");
            std::mem::take(&mut *guard)
        };
        let in_flight = handles.iter().filter(|h| !h.is_finished()).count();
        let join_all = async {
            for handle in handles {
                // A task that panicked already logged; a JoinError here only
                // means the task is gone, which is exactly the state we want.
                let _ = handle.await;
            }
        };
        let completed = tokio::time::timeout(budget, join_all).await.is_ok();
        if !completed {
            warn!(
                budget_ms = budget.as_millis(),
                "workflow task drain: budget elapsed with tasks still in flight; \
                 the boot reaper will backstop any leaked workspaces"
            );
        }
        (in_flight, completed)
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn spawn_authoritative_failure_for_test(&self, execution_id: Ulid, panic: bool) {
        self.spawn_authoritative_workflow_task(execution_id, async move {
            assert!(!panic, "injected authoritative workflow panic");
            Err("injected persistent terminalization failure".to_string())
        });
    }
}

#[cfg(test)]
mod admission_gate_tests {
    use super::*;

    #[tokio::test]
    async fn close_refuses_new_entries_and_waits_for_prior_permit() {
        let gate = Arc::new(AdmissionGate::new());
        let permit = gate.enter().expect("initial admission");
        gate.close();

        assert!(matches!(gate.enter(), Err(ExecutorError::AdmissionClosed)));
        assert!(
            !gate.wait_quiescent(Duration::from_millis(10)).await,
            "close must not report quiescent while an admitted creation section is live"
        );

        drop(permit);
        assert!(gate.wait_quiescent(Duration::from_secs(1)).await);
    }

    #[test]
    fn active_residency_enforces_count_and_asymmetric_aggregate_bytes() {
        let count = ActiveExecutionResidency::empty(1, 100);
        let first = Ulid::new();
        assert!(count.reserve(first, 1).unwrap());
        assert!(!count.reserve(first, 1).unwrap());
        assert!(matches!(
            count.reserve(first, 2),
            Err(ExecutorError::DurabilityFailed(_))
        ));
        assert!(matches!(
            count.reserve(Ulid::new(), 1),
            Err(ExecutorError::ActiveExecutionCapacity(_))
        ));

        let bytes = ActiveExecutionResidency::empty(3, 100);
        let large = Ulid::new();
        assert!(bytes.reserve(large, 91).unwrap());
        assert!(bytes.reserve(Ulid::new(), 9).unwrap());
        assert!(matches!(
            bytes.reserve(Ulid::new(), 1),
            Err(ExecutorError::ActiveExecutionCapacity(_))
        ));
        bytes.release(large);
        assert!(bytes.reserve(Ulid::new(), 90).unwrap());
    }

    #[test]
    fn restart_reconstruction_refuses_over_cap_and_overflow() {
        let over_cap = ActiveExecutionResidency::empty(1, 10);
        assert!(matches!(
            over_cap.reconstruct(vec![(Ulid::new(), 6), (Ulid::new(), 5)]),
            Err(ExecutorError::ActiveExecutionCapacity(_))
        ));
        let overflow = ActiveExecutionResidency::empty(2, u64::MAX);
        assert!(matches!(
            overflow.reconstruct(vec![(Ulid::new(), u64::MAX), (Ulid::new(), 1)]),
            Err(ExecutorError::ActiveExecutionCapacity(_))
        ));
    }

    #[tokio::test]
    async fn dropped_request_drive_latches_fatal_before_any_subscriber_waits() {
        let fatal = Arc::new(ExecutorFatalSignal::default());
        let execution_id = Ulid::new();
        drop(AuthoritativeDriveGuard::new(
            execution_id,
            "test request drive",
            Arc::clone(&fatal),
        ));

        let reason = fatal.wait().await;
        assert!(
            reason.contains(&execution_id.to_string()),
            "reason={reason}"
        );
        assert!(
            reason.contains("dropped before terminal"),
            "reason={reason}"
        );
    }
}
