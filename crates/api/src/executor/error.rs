//! Typed executor errors: what `WorkflowExecutor` refuses, and how a refusal maps
//! to an HTTP status without stringly-typed comparison.

#[allow(clippy::wildcard_imports)]
use super::*;

/// Concrete errors `WorkflowExecutor::submit_execution_program` can return. Separate
/// from `KataError` so the HTTP handler can pattern-match and pick
/// the right status code without stringly-typed comparisons.
#[derive(Debug, thiserror::Error)]
pub enum ExecutorError {
    /// The authoritative main has withdrawn admission for ordered shutdown.
    #[error("installed main is shutting down and no longer admits new workflow work")]
    AdmissionClosed,
    /// Active canonical admission residency is at its configured capacity.
    #[error("active execution residency capacity exceeded: {0}")]
    ActiveExecutionCapacity(String),
    /// No worker is currently registered and alive. 503.
    #[error("no live worker available to run the workflow")]
    NoWorkers,
    /// At least one worker is live, but none satisfies a checked
    /// execution-program routing requirement. 503: this is capacity,
    /// not a malformed workflow.
    #[error("no eligible worker available: {0}")]
    WorkerCapacityUnavailable(String),
    /// The workflow definition could not be parsed or validated. 400.
    #[error("workflow validation failed: {0}")]
    InvalidDefinition(String),
    /// Caller-supplied invocation params were rejected against the
    /// workflow's declared param contract. 400. `code` is the STABLE `param.*`
    /// refusal code every face surfaces identically; `message` is the operator
    /// detail. A secret param's value is never in either field (a `secret_required`
    /// refusal names only the field).
    #[error("invocation params rejected [{code}]: {message}")]
    InvalidParams { code: &'static str, message: String },
    /// The caller's target was refused before resolution, or the resolved
    /// target failed the structural check — a `target_*` code. 400.
    #[error("target refused: {0}")]
    InvalidTarget(TargetRefusal),
    /// The provider could not resolve the target against this repository
    /// (a trunk it cannot tell, a kind it does not resolve). 400: the answer is
    /// about the request and the repository, and nothing was admitted.
    #[error("target not resolved: {0}")]
    TargetUnresolved(String),
    /// An operator action on an admitted execution refused because the
    /// repository no longer matches the target the execution FROZE, or moved
    /// under it — a `target_*` code, today `target_trunk_renamed` or
    /// `target_trunk_raced` on an operator promote. 409: the request was
    /// well-formed and the execution exists; the repository's state conflicts
    /// with it, and nothing moved.
    #[error("target conflict: {0}")]
    TargetConflict(TargetRefusal),
    /// Confined evaluation child (`kata-eval-child`) is not wired on this
    /// executor, so submitted `SourceBundle`s cannot be compiled. 503.
    #[error("eval_child_not_wired: confined evaluation child is not configured on this node")]
    EvalChildNotWired,
    /// The runner itself refused to start (e.g. invalid DAG shape).
    /// 500 — this is a kata-internal bug, not a client problem.
    #[error("failed to build WorkflowRunner: {0}")]
    RunnerBuildFailed(String),
    /// A required durable write failed before the runner started.
    /// 500 — accepting the run would leave restart/replay evidence weaker
    /// than the checked execution IR that was actually submitted.
    #[error("execution durability failed: {0}")]
    DurabilityFailed(String),
    /// An approve / reject failed. `kind` is set where the failure is known and
    /// is the one thing every face derives its status and op code from;
    /// `detail` is prose for the operator, never classified.
    #[error("approval action failed: {detail}")]
    ApprovalFailed {
        kind: ApprovalFailure,
        detail: String,
    },
    /// A per-execution workspace create / park / promote / recovery failure.
    /// `kind` is set where the failure is known and is the one thing every face
    /// derives its status and op code from; `detail` is prose (often the
    /// execution-workspace provider's own error), never classified.
    #[error("worktree isolation failed: {detail}")]
    WorktreeIsolation {
        kind: WorktreeFailure,
        detail: String,
    },
    /// Execution id is well-formed but unknown to the executor/ledger. 404.
    #[error("execution {0} not found")]
    ExecutionNotFound(String),
    /// Operator policy precondition rejected the requested action. 412.
    #[error("operator policy denied action: {0}")]
    PolicyDenied(String),
    /// The requested agent label is not a public BYO agent-run label
    /// (`SUPPORTED_AGENT_RUN_LABELS`). 400.
    #[error("unsupported agent label: {0}")]
    UnsupportedAgent(String),
    /// Execution exists, but the supplied human-request id is not active. 404.
    #[error("human request {request_id:?} not found in execution {execution_id}")]
    HumanRequestNotFound {
        execution_id: String,
        request_id: String,
    },
    /// Execution exists, but the supplied external-input channel is not
    /// declared by its checked execution program. 404.
    #[error("external input channel {channel:?} not found in execution {execution_id}")]
    ExternalInputChannelNotFound {
        execution_id: String,
        channel: String,
    },
    /// An answer to a blocking human request whose input wait already has its one outcome
    /// (`input_request_already_resolved`, naming the winner), or whose execution's outcome
    /// is published. 409.
    #[error("{0}")]
    InputRequestConflict(String),
}

/// Why an [`ExecutorError::ApprovalFailed`] failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApprovalFailure {
    /// No deciding plane holds the assignment. 404 / `not_found`.
    UnknownAssignment,
    /// The gate cannot take this decision: the assignment belongs to another
    /// execution, no deciding plane holds it as a gate, or a deciding door
    /// refused it `approval_already_decided` / `approval_gate_not_parked`
    /// ([`approval_door_error`]). 409 / `conflict`.
    Conflict,
    /// Anything else. 500 / `engine`.
    Internal,
}

/// Why an [`ExecutorError::WorktreeIsolation`] failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorktreeFailure {
    /// The provider registers no workspace for the execution, or the
    /// registered workspace's path is gone. 404 / `not_found`.
    Missing,
    /// The executor has no execution-workspace provider attached. 503 /
    /// `capacity`.
    Unavailable,
    /// Anything else, including every error the provider itself returns: it
    /// reports no kind, so none is read out of its message. 500 / `engine`.
    Internal,
}

impl ExecutorError {
    pub(crate) fn approval(kind: ApprovalFailure, detail: impl Into<String>) -> Self {
        Self::ApprovalFailed {
            kind,
            detail: detail.into(),
        }
    }

    pub(crate) fn worktree(kind: WorktreeFailure, detail: impl Into<String>) -> Self {
        Self::WorktreeIsolation {
            kind,
            detail: detail.into(),
        }
    }
}

/// The [`ExecutorError`] a deciding door's error surfaces as on approve /
/// reject. The refused set of [`ApprovalFailure::Conflict`] here is EXACTLY a
/// `KataError::Validation` whose text starts with `approval_already_decided: `
/// or `approval_gate_not_parked: ` — the tokens `decide_capsule_approval`,
/// `decide_workspace_effect_approval`, `decide_expansion_approval` and the
/// dispatcher's gate doors raise them with. Every other error — another class,
/// another token, the token anywhere but at the start — is
/// [`ApprovalFailure::Internal`].
pub(crate) fn approval_door_error(error: KataError) -> ExecutorError {
    let refused = match &error {
        KataError::Validation(text) => [
            kata_core::operational::APPROVAL_ALREADY_DECIDED,
            kata_core::operational::APPROVAL_GATE_NOT_PARKED,
        ]
        .iter()
        .any(|code| {
            text.strip_prefix(code)
                .is_some_and(|rest| rest.starts_with(": "))
        }),
        _ => false,
    };
    let kind = if refused {
        ApprovalFailure::Conflict
    } else {
        ApprovalFailure::Internal
    };
    ExecutorError::approval(kind, error.to_string())
}
