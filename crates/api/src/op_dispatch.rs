//! The shared operation dispatch behind every face.
//!
//! [`invoke_operation`] is the single anti-drift seam: one exhaustive `match`
//! over [`Operation`] that binds each class-A operation to its
//! [`WorkflowExecutor`] method. The faces that reach it are the REST
//! `POST /ops/{operation}` route ([`crate::rest::ops`]) and what rides that route:
//! the attached `kata mcp` binding's proxy (`kata::cli::mcp`),
//! `kata run discharge-stop`, `kata run wait` through the Rust SDK's `wait`,
//! `kata run candidate-diff` through the Rust SDK's `candidate_diff`,
//! and `kata run forge-reconcile` through the Rust SDK's `forge_reconcile`. The CLI's other verbs (`kata run approve`,
//! `reject`, `cancel`, `promote`, …) and the SDK's other typed methods use the
//! REST resource routes, which call the executor themselves, and the workstation-local
//! forms (`author`, a path-form or `all` `check`) are served by the CLI and the
//! MCP binding without it. Because the `match` is exhaustive, adding an
//! [`Operation`] variant fails to compile until it is bound here.
//!
//! `op-contract` is a serde/schemars leaf and cannot depend on the executor, so
//! the dispatch that actually reaches an `Arc<WorkflowExecutor>` lives here in
//! `kata-api` (which depends on both). The faces deserialize the *same*
//! `op-contract` request/response structs, so payload drift is already
//! structurally impossible; this dispatch adds the single runtime binding they
//! all share.
//!
//! ## Operation → executor binding
//!
//! | Operation | Executor method | Notes |
//! |-----------|-----------------|-------|
//! | `Check`   | [`WorkflowExecutor::check_source_bundle`] | compile + verify a canonical `SourceBundle` inside the confined evaluation child into a [`kata_op_contract::responses::CheckResponse`]; `all == true` and raw `workflow` names/paths are workstation-local operations packed by the CLI/MCP before reaching the engine face. |
//! | `Run`     | [`WorkflowExecutor::compile_source_bundle`] + [`WorkflowExecutor::submit_execution_program`] | compile a canonical `SourceBundle` inside the confined evaluation child and submit the resulting program; returns the new execution id + status. Raw `workflow` / `workflow_starlark` fields are packed on the workstation (CLI/MCP) and refused on the engine face (`server_requires_source_bundle`). `wait` is honored HERE, bounded by `wait_timeout_secs` (default [`kata_op_contract::requests::DEFAULT_RUN_WAIT_SECS`], ceiling [`kata_op_contract::requests::MAX_RUN_WAIT_SECS`]); an expired bound is a SUCCESS carrying `wait_timed_out: true`, never an error. |
//! | `Observe` | [`WorkflowExecutor::get_execution`] | read one execution record projection, enriched with current/last stage, failure reason, stage outputs, wave/iteration, terminal detail, per-stage summaries in stage-id order with runtime children after their base (always, even `compact`), the candidate commit / parked ref / changed files (diffed only once terminal, paused or awaiting approval), the in-flight attempt's bounded in-memory progress, and a `state_cursor` fingerprint. |
//! | `List`    | [`WorkflowExecutor::list_executions`] | enumerate recent executions (id, status, workflow name, started) so a caller that lost an `execution_id` can recover it. |
//! | `Wait`    | [`WorkflowExecutor::get_execution`] + the operational plane's liveness wake | a multi-run `select`: block until any of up to [`kata_op_contract::requests::MAX_WAIT_EXECUTION_IDS`] executions settles (`wake_on: terminal`) or moves its `state_cursor` (`stage_change`, also woken at once by a stale `known_states` cursor), bounded by `timeout_secs` (default [`kata_op_contract::requests::DEFAULT_WAIT_TIMEOUT_SECS`], ceiling [`kata_op_contract::requests::MAX_WAIT_TIMEOUT_SECS`], refused above it). An elapsed bound is a SUCCESS with `timed_out: true`. Answers a compact observe of every watched execution, in request order. |
//! | `Pause`   | [`WorkflowExecutor::pause`] | durably latch a pause at the next stage boundary (idempotent if already paused; refused on terminal runs). |
//! | `Resume`  | [`WorkflowExecutor::resume`] | clear a durable pause latch and resume scheduling immediately. |
//! | `StageOutput` | [`WorkflowExecutor::get_execution`] | tail-bounded output (`tail_bytes`, default [`kata_op_contract::requests::DEFAULT_STAGE_OUTPUT_TAIL_BYTES`], max [`kata_op_contract::requests::MAX_STAGE_OUTPUT_TAIL_BYTES`]) for one stage (or the failed / last-active stage). |
//! | `CandidateDiff` | [`WorkflowExecutor::get_execution`] + the workspace provider's `recorded_commit_diff` / `recorded_commit_text_diff` | the bounded unified diff of an isolated execution's candidate against its base, narrowed by an optional repo-relative `path`; `max_bytes` (default [`kata_op_contract::requests::DEFAULT_CANDIDATE_DIFF_MAX_BYTES`], ceiling [`kata_op_contract::requests::MAX_CANDIDATE_DIFF_MAX_BYTES`]) is refused outside its range, never clamped. A candidate equal to its base answers empty without a VCS call; a run with no candidate is `conflict`, a node with no provider `capacity`. |
//! | `ClusterStatus` | [`WorkflowExecutor::list_executions`] + [`WorkflowPoolSupervisor::worker_inventory`] | compact cluster health snapshot: live workers/slots (`slots_total`, `slots_available`), active/paused run counts, pending approvals, and available workflow names. |
//! | `Approve` | [`WorkflowExecutor::approve`] | resolves the parked assignment for the execution first. |
//! | `Reject`  | [`WorkflowExecutor::reject`] | as approve, then records a rejection reason. |
//! | `Cancel`  | [`WorkflowExecutor::cancel`] | Asks every live attempt's worker to stop, recording the ask durably first; returns whether any was ASKED (`stop_requested`). Terminal runs are idempotent (`false`). The worker's own terminal frame is the acknowledgement, and parking refuses until it lands. |
//! | `Promote` | [`WorkflowExecutor::promote`] | promote a candidate execution workspace. |
//! | `ForgeReconcile` | [`WorkflowExecutor::reconcile_forge_exports`] | Drive the execution's pending forge exports now, each open intent's observer asked at once; answers each export as it then stands. Refused (`conflict`) for an execution whose authoritative lifecycle is not `Running`, or that has no pending export. |
//! | `DischargeStop` | [`WorkflowExecutor::discharge_worker_stop`] | Discharge one outstanding worker stop on an ATTRIBUTED operator assertion — the exit from the outstanding-stop latch, which otherwise refuses the execution's workspace reclaim forever. There is NO probe mode: nothing can prove a worker process exited. |
//! | `Author`  | (none) | project scaffolding is a workstation-local CLI/MCP operation (`kata init`), not served by an execution node; the engine face returns a usage error. |

use std::sync::Arc;

use kata_op_contract::requests::{
    ApproveRequest, CancelRequest, CandidateDiffRequest, CheckRequest, ClusterStatusRequest,
    DEFAULT_CANDIDATE_DIFF_MAX_BYTES, DEFAULT_RUN_WAIT_SECS, DEFAULT_STAGE_OUTPUT_TAIL_BYTES,
    DEFAULT_WAIT_TIMEOUT_SECS, DischargeStopRequest, ForgeReconcileRequest, ListRequest,
    MAX_CANDIDATE_DIFF_MAX_BYTES, MAX_RUN_WAIT_SECS, MAX_STAGE_OUTPUT_TAIL_BYTES,
    MAX_WAIT_EXECUTION_IDS, MAX_WAIT_TIMEOUT_SECS, ObserveRequest, PauseRequest, PromoteRequest,
    RejectRequest, ResumeRequest, RunRequest, StageOutputRequest, WaitCondition, WaitRequest,
};
use kata_op_contract::responses::{
    ApproveResponse, CancelResponse, CandidateDiffResponse, CheckDiagnostic, CheckResponse,
    ClusterStatusResponse, DEFAULT_LIST_LIMIT, DischargeStopResponse, ExecutionSummary,
    ForgeReconcileResponse, ListResponse, LiveStageProgress, ObserveResponse, PauseResponse,
    PromoteResponse, ReconciledForgeExport, ReconciledForgeIntent, RejectResponse, ResumeResponse,
    RunResponse, StageCapsuleNetwork, StageOutputResponse, StageSummary, StageTokenUsage,
    WaitResponse, WorkerBrief,
};
use kata_op_contract::{OpEnvelope, OpError, Operation};
use kata_program::execution_program::{
    ExecutionProgram, VerifierReport, VerifierSeverity, VerifierStatus,
};
use kata_types::approval::ApprovalPrincipal;
use kata_types::execution::{ExecutionRecord, ExecutionStatus};
use kata_types::identity::ApiScope;
use kata_types::ledger::AgentInvocationStatus;
use kata_types::target::TargetSpec;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use ulid::Ulid;

use crate::auth::{VerifiedApiToken, enforce_admission_constraints};
use crate::executor::{
    ApprovalFailure, ExecutorError, StopDischargeAssertion, SubmissionPrincipal, WorkflowExecutor,
    WorktreeFailure,
};

/// Dispatch one operation against a booted engine, returning the operation's
/// typed response payload as a JSON value (the caller wraps it in an
/// [`OpEnvelope`]) or a machine-classified [`OpError`].
///
/// The `match` over [`Operation`] is exhaustive: a new variant does not compile
/// until it is bound here. That is the structural anti-drift guarantee — no face
/// can silently ship an operation the shared dispatch has not bound.
///
/// # Errors
///
/// Returns an [`OpError`] with a deterministic [`kata_op_contract::OpErrorCode`]
/// for a malformed request (`usage`), a missing execution/workflow
/// (`not_found`), a state conflict (`conflict`), or an engine-internal failure
/// (`engine`).
/// Outcome of invoking an operation with authenticated token constraints.
pub(crate) enum OpDispatchOutcome {
    /// Standard enveloped response (`200 OK` on `/api/v1/ops/{operation}`).
    Envelope {
        envelope: OpEnvelope<Value>,
        target_id: Option<String>,
    },
    /// Fail-closed policy refusal (e.g. token `allowed_workflows` /
    /// `allowed_repos` mismatch) surfaced as HTTP `403 Forbidden`.
    Forbidden(String),
}

enum OpInvokeError {
    Op(OpError),
    Forbidden(String),
}

impl From<OpError> for OpInvokeError {
    fn from(err: OpError) -> Self {
        Self::Op(err)
    }
}

pub async fn invoke_operation(
    engine: &Arc<WorkflowExecutor>,
    op: Operation,
    arguments: Value,
) -> Result<Value, OpError> {
    match invoke_operation_with_auth(engine, op, arguments, None, None, None).await {
        Ok(value) => Ok(value),
        Err(OpInvokeError::Op(err)) => Err(err),
        Err(OpInvokeError::Forbidden(reason)) => Err(OpError::usage(reason)),
    }
}

async fn invoke_operation_with_auth(
    engine: &Arc<WorkflowExecutor>,
    op: Operation,
    arguments: Value,
    principal: Option<&kata_types::approval::ApprovalPrincipal>,
    verified_token: Option<&VerifiedApiToken>,
    target_repo: Option<&str>,
) -> Result<Value, OpInvokeError> {
    match op {
        Operation::Author => Err(OpError::usage(
            "author (project scaffolding) is a workstation-local operation served \
             by the CLI (`kata init`) and the MCP local binding; an execution \
             node does not scaffold project config",
        )
        .into()),
        Operation::Check => Ok(check(engine, arguments).await?),
        Operation::Run => run(engine, arguments, verified_token, target_repo).await,
        Operation::Observe => Ok(observe(engine, arguments).await?),
        Operation::List => Ok(list(engine, arguments)?),
        Operation::Wait => Ok(wait(engine, arguments).await?),
        Operation::Pause => Ok(pause(engine, arguments)?),
        Operation::Resume => Ok(resume(engine, arguments)?),
        Operation::StageOutput => Ok(stage_output(engine, arguments)?),
        Operation::CandidateDiff => Ok(candidate_diff(engine, arguments).await?),
        Operation::ClusterStatus => Ok(cluster_status(engine, arguments)?),
        Operation::Approve => Ok(approve(engine, arguments, principal).await?),
        Operation::Reject => Ok(reject(engine, arguments, principal)?),
        Operation::Cancel => Ok(cancel(engine, arguments).await?),
        Operation::Promote => Ok(promote(engine, arguments)?),
        Operation::DischargeStop => Ok(discharge_stop(engine, arguments, principal)?),
        Operation::ForgeReconcile => Ok(forge_reconcile(engine, arguments).await?),
    }
}

/// The [`ApiScope`] an operation requires to execute. This is the
/// single source of truth the `/ops/{operation}` REST route classifier and the
/// `kata mcp` agent surface both consult, so the scope an operation demands
/// cannot drift between the HTTP face and the embedded MCP face.
///
/// The `match` is exhaustive over [`Operation`]: adding a variant fails to
/// compile until its scope is declared here — the same anti-drift guarantee
/// [`invoke_operation`] gives for the executor binding. Read-only inspection
/// and local compile/scaffold operations are `Viewer`, workload-driving
/// mutations (`run` / `pause` / `resume` / `cancel`) are `Submitter`, and
/// human-gate/authority mutations stay `Operator`.
#[must_use]
pub const fn operation_required_scope(op: Operation) -> ApiScope {
    match op {
        Operation::Author
        | Operation::Check
        | Operation::Observe
        | Operation::List
        | Operation::Wait
        | Operation::StageOutput
        | Operation::CandidateDiff
        | Operation::ClusterStatus => ApiScope::Viewer,
        Operation::Run | Operation::Pause | Operation::Resume | Operation::Cancel => {
            ApiScope::Submitter
        }
        Operation::Approve
        | Operation::Reject
        | Operation::Promote
        | Operation::DischargeStop
        | Operation::ForgeReconcile => ApiScope::Operator,
    }
}

/// [`invoke_operation`] wrapped in the shared [`OpEnvelope`] every face emits.
/// Success and failure both produce a well-formed envelope carrying `op`.
pub async fn invoke_operation_enveloped(
    engine: &Arc<WorkflowExecutor>,
    op: Operation,
    arguments: Value,
) -> OpEnvelope<Value> {
    invoke_operation_enveloped_as(engine, op, arguments, None).await
}

/// [`invoke_operation_with_auth`] wrapped in the shared [`OpEnvelope`] without
/// token allowlist constraints.
pub async fn invoke_operation_enveloped_as(
    engine: &Arc<WorkflowExecutor>,
    op: Operation,
    arguments: Value,
    principal: Option<&kata_types::approval::ApprovalPrincipal>,
) -> OpEnvelope<Value> {
    match invoke_operation_with_auth(engine, op, arguments, principal, None, None).await {
        Ok(data) => OpEnvelope::ok(op, data),
        Err(OpInvokeError::Op(error)) => OpEnvelope::err(op, error),
        Err(OpInvokeError::Forbidden(reason)) => OpEnvelope::err(op, OpError::usage(reason)),
    }
}

/// REST `/api/v1/ops/{operation}` dispatch carrying full authenticated token
/// constraints (`allowed_workflows`, `allowed_repos`, `spend_cap_micros`).
pub(crate) async fn invoke_operation_enveloped_with_auth(
    engine: &Arc<WorkflowExecutor>,
    op: Operation,
    arguments: Value,
    principal: Option<&kata_types::approval::ApprovalPrincipal>,
    verified_token: Option<&VerifiedApiToken>,
    target_repo: Option<&str>,
) -> OpDispatchOutcome {
    match invoke_operation_with_auth(
        engine,
        op,
        arguments,
        principal,
        verified_token,
        target_repo,
    )
    .await
    {
        Ok(data) => {
            let target_id = data
                .get("execution_id")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            OpDispatchOutcome::Envelope {
                envelope: OpEnvelope::ok(op, data),
                target_id,
            }
        }
        Err(OpInvokeError::Op(error)) => OpDispatchOutcome::Envelope {
            envelope: OpEnvelope::err(op, error),
            target_id: None,
        },
        Err(OpInvokeError::Forbidden(reason)) => OpDispatchOutcome::Forbidden(reason),
    }
}

/// One stage's capsule network as the operation contract states it — the
/// [`kata_types::execution_contract::CapsuleNetworkPosture`]'s label and exact
/// authorities, verbatim. The one projection both `check` faces (this engine's
/// and the CLI's local one) and `observe` use.
#[must_use]
pub fn stage_capsule_network(
    stage: &str,
    agent: Option<&str>,
    network: &kata_types::execution_contract::CapsuleNetworkPosture,
) -> StageCapsuleNetwork {
    StageCapsuleNetwork {
        stage: stage.to_owned(),
        agent: agent.map(str::to_owned),
        posture: network.label().to_owned(),
        allowlist: network.allowlist().to_vec(),
    }
}

/// The `check` response's capsule networks: every capsule the compile
/// described, by preflight stage, primary agent then each fallback member.
#[must_use]
pub fn checked_capsule_networks(
    artifact: &kata_program::preflight::WorkflowCompiledArtifact,
) -> Vec<StageCapsuleNetwork> {
    artifact
        .preflight
        .stages
        .iter()
        .flat_map(|stage| {
            stage.capsule_networks.iter().map(|checked| {
                stage_capsule_network(&stage.stage, checked.agent.as_deref(), &checked.network)
            })
        })
        .collect()
}

// --- per-operation bindings ------------------------------------------------

async fn check(engine: &Arc<WorkflowExecutor>, arguments: Value) -> Result<Value, OpError> {
    let req: CheckRequest = deserialize(arguments)?;
    let has_workflow = req
        .workflow
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());
    match (req.source_bundle, has_workflow, req.all) {
        (Some(_), true, _) | (Some(_), _, true) | (None, true, true) => Err(OpError::usage(
            "`check` accepts exactly one input: `source_bundle` on the server, or `workflow` / `all=true` on a workstation",
        )),
        (None, false, false) => Err(OpError::usage(
            "`check` requires a `source_bundle` on the server (or `workflow` / `all=true` on a workstation)",
        )),
        (None, false, true) => Err(OpError::usage(
            "`check` with all=true is a workstation-local operation; use the CLI \
             or MCP local `check --all`. The engine face checks a single packed `source_bundle`",
        )),
        (None, true, false) => Err(OpError::usage(
            "server_requires_source_bundle: `POST /api/v1/ops/check` reads no server-side \
             workflow library; pack a canonical `source_bundle` on the workstation (via `kata` CLI or `kata mcp`)",
        )),
        (Some(raw_bundle), false, false) => {
            let bundle: kata_types::bundle::SourceBundle = serde_json::from_value(raw_bundle)
                .map_err(|e| OpError::usage(format!("invalid source_bundle: {e}")))?;
            let check_engine = Arc::clone(engine);
            let artifact =
                tokio::task::spawn_blocking(move || check_engine.check_source_bundle(&bundle))
                    .await
                    .map_err(|error| OpError::engine(format!("the check task failed: {error}")))?
                    .map_err(executor_error_to_op_error)?;
            let summary =
                summarize_verifier(&artifact.execution_program.verifier, req.deny_warnings);
            let diagnostics = verifier_diagnostics(&artifact.execution_program.verifier);
            to_value(CheckResponse {
                deferred_node_facts: artifact.deferred_node_facts.clone(),
                capsule_networks: checked_capsule_networks(&artifact),
                name: artifact.name,
                passed: summary.passed,
                status: summary.status.label().to_string(),
                error_count: summary.error_count,
                warning_count: summary.warning_count,
                info_count: summary.info_count,
                diagnostics,
            })
        }
    }
}

/// Cadence of the bounded `wait` poll. Deliberately the same 500ms as
/// the client SDK's `DEFAULT_POLL_INTERVAL`, so an operator comparing CLI
/// `--wait` against MCP `run --wait` sees the same responsiveness on both sides
/// of the wire.
const RUN_WAIT_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(500);

async fn run(
    engine: &Arc<WorkflowExecutor>,
    arguments: Value,
    verified_token: Option<&VerifiedApiToken>,
    target_repo: Option<&str>,
) -> Result<Value, OpInvokeError> {
    let req: RunRequest = deserialize(arguments)?;
    let wait_budget = run_wait_budget(&req)?;
    // The target spelling is parsed at the face, by the one parser, before
    // anything compiles.
    let target = req
        .target
        .as_deref()
        .map(TargetSpec::parse)
        .transpose()
        .map_err(|refusal| OpError::usage(format!("target refused: {refusal}")))?;
    let program = compile_run_program(engine, &req).await?;
    if let Err(reason) =
        enforce_admission_constraints(verified_token, &program.workflow_name, target_repo)
    {
        return Err(OpInvokeError::Forbidden(reason));
    }
    let submission_principal = verified_token.map(|token| SubmissionPrincipal {
        submitted_by: token.issued_for.to_string(),
        spend_cap_micros: token.spend_cap_micros,
    });
    // Every face of `run` (`POST /ops/run`, and MCP `tools/call name=run` proxied
    // to it) funnels the typed params through the ONE params-aware submit
    // surface — on a blocking task, because resolving the target reads the
    // repository.
    let submit_engine = Arc::clone(engine);
    let params = req.params;
    let execution_id = tokio::task::spawn_blocking(move || {
        submit_engine.submit_execution_program_with_inputs_and_principal(
            program,
            Vec::new(),
            params,
            // The op-contract face is `POST /ops`, which MCP tools/call proxies
            // to; `mcp` is recorded as the canonical op-contract consumer.
            kata_types::params::ParamProvenance::Mcp,
            target,
            submission_principal,
        )
    })
    .await
    .map_err(|error| OpError::engine(format!("the run submission task failed: {error}")))?
    .map_err(executor_error_to_op_error)?;

    let Some(budget) = wait_budget else {
        // No wait requested: read the submit-time status once and return so the caller can begin
        // observing.
        let status = read_run_status(engine, &execution_id)?;
        return Ok(to_value(RunResponse {
            terminal: status.terminal,
            wait_timed_out: false,
            execution_id,
            status: status.label,
        })?);
    };

    // `wait` is honored HERE, in the shared dispatch, so every face
    // (`POST /ops/run`, and MCP `tools/call name=run` proxied to it) gets the
    // same bounded behaviour. It is bounded because nothing else bounds it: the
    // `/ops` route carries no tower timeout and the client's `reqwest` builder
    // sets no request timeout, so this deadline is the ONLY one.
    //
    // Deliberately NOT copied from the client poller: its terminal-settle
    // re-read. That exists so a client re-reads a settled record for its
    // outputs; `RunResponse` carries only the id, a status, and two flags, so a
    // settle would buy nothing and cost every waiter an extra interval.
    let deadline = tokio::time::Instant::now() + budget;
    loop {
        let status = read_run_status(engine, &execution_id)?;
        if status.terminal {
            return Ok(to_value(RunResponse {
                terminal: true,
                wait_timed_out: false,
                execution_id,
                status: status.label,
            })?);
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Ok(to_value(RunResponse {
                terminal: false,
                wait_timed_out: true,
                execution_id,
                status: status.label,
            })?);
        }
        tokio::time::sleep(RUN_WAIT_POLL_INTERVAL.min(deadline - now)).await;
    }
}

/// One `try_get_execution` read projected into the two things a
/// [`RunResponse`] needs.
///
/// An `Err` here is a lifecycle-store failure and PROPAGATES as an `engine`
/// error; it is never folded into another poll iteration. Swallowing it would
/// turn an unreadable durability plane into a wait timeout — reporting "still
/// running" about an execution whose record cannot be read at all. `Ok(None)`
/// is different and benign: a just-submitted id can briefly have no record, so
/// it reads as the non-terminal `"pending"`.
struct RunStatus {
    label: String,
    terminal: bool,
}

fn read_run_status(
    engine: &Arc<WorkflowExecutor>,
    execution_id: &str,
) -> Result<RunStatus, OpError> {
    let record = engine
        .try_get_execution(execution_id)
        .map_err(executor_error_to_op_error)?;
    Ok(record.map_or_else(
        || RunStatus {
            label: "pending".to_string(),
            terminal: false,
        },
        |record| RunStatus {
            label: status_label(&record.status),
            terminal: record.status.is_terminal(),
        },
    ))
}

/// Resolve a [`RunRequest`]'s wait pairing into an optional poll budget.
///
/// `None` means "do not wait". Every refusal is a `usage` error naming the
/// field, because a bound the node cannot honor must be reported, not clamped —
/// a silent clamp is as false an advertisement as an ignored `wait`.
fn run_wait_budget(req: &RunRequest) -> Result<Option<std::time::Duration>, OpError> {
    match (req.wait, req.wait_timeout_secs) {
        (false, Some(_)) => Err(OpError::usage(
            "`wait_timeout_secs` bounds `wait` and is meaningless without it; set `wait: true` \
             or drop `wait_timeout_secs`",
        )),
        (false, None) => Ok(None),
        (true, None) => Ok(Some(std::time::Duration::from_secs(DEFAULT_RUN_WAIT_SECS))),
        (true, Some(0)) => Err(OpError::usage(
            "`wait_timeout_secs` must be at least 1 second; use `wait: false` to return \
             immediately after submission",
        )),
        (true, Some(secs)) if secs > MAX_RUN_WAIT_SECS => Err(OpError::usage(format!(
            "`wait_timeout_secs` is {secs}, above the {MAX_RUN_WAIT_SECS}s ceiling this face \
             can honor; a longer wait outlives the common 60s proxy/transport idle timeout and \
             would return a dropped connection instead of a structured response. Wait up to \
             {MAX_RUN_WAIT_SECS}s and resume with `observe`."
        ))),
        (true, Some(secs)) => Ok(Some(std::time::Duration::from_secs(secs))),
    }
}

/// Compile a [`RunRequest`]'s canonical `source_bundle` inside the confined
/// evaluation child (`kata-eval-child`).
///
/// The server face never reads a host workflow library and never compiles raw
/// `workflow` / `workflow_starlark` inputs in-process: workstation surfaces
/// (`kata` CLI, `kata mcp`) pack those authoring forms into a canonical
/// `source_bundle` before calling `POST /api/v1/ops/run`.
async fn compile_run_program(
    engine: &Arc<WorkflowExecutor>,
    req: &RunRequest,
) -> Result<ExecutionProgram, OpError> {
    let has_workflow = req
        .workflow
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());
    let has_inline = req
        .workflow_starlark
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());
    match (req.source_bundle.as_ref(), has_workflow, has_inline) {
        (Some(_), true, _) | (Some(_), _, true) | (None, true, true) => Err(OpError::usage(
            "`run` accepts exactly one workflow source (`source_bundle` on the server)",
        )),
        (None, false, false) => Err(OpError::usage(
            "`run` requires a `source_bundle` workflow source",
        )),
        (None, true, false) | (None, false, true) => Err(OpError::usage(
            "server_requires_source_bundle: `POST /api/v1/ops/run` accepts only a canonical \
             `source_bundle` compiled in a confined child; pack `workflow` or `workflow_starlark` \
             on the workstation via `kata` CLI or `kata mcp`",
        )),
        (Some(raw_bundle), false, false) => {
            let bundle: kata_types::bundle::SourceBundle =
                serde_json::from_value(raw_bundle.clone())
                    .map_err(|e| OpError::usage(format!("invalid source_bundle: {e}")))?;
            let compile_engine = Arc::clone(engine);
            tokio::task::spawn_blocking(move || compile_engine.compile_source_bundle(&bundle))
                .await
                .map_err(|error| OpError::engine(format!("the compile task failed: {error}")))?
                .map_err(executor_error_to_op_error)
        }
    }
}

async fn observe(engine: &Arc<WorkflowExecutor>, arguments: Value) -> Result<Value, OpError> {
    let req: ObserveRequest = deserialize(arguments)?;
    let approvals = engine.pending_approvals().unwrap_or_default();
    let reads = read_observe_inputs(engine, &req.execution_id, &approvals)?;
    to_value(observe_snapshot(engine, reads, req.compact).await)
}

/// Everything an observe projects, read from the operational plane alone — no
/// VCS read. [`wait`] re-reads it on every wake; the changed-files diff is
/// read only by [`observe_snapshot`].
struct ObserveInputs {
    record: ExecutionRecord,
    program: ExecutionProgram,
    attempts: Vec<kata_core::operational::RecoveredAttempt>,
    iterations: std::collections::BTreeMap<Ulid, u32>,
    pending_approvals: Vec<String>,
    head: Option<kata_core::operational::ExecutionWorkTreeHead>,
    stages: Vec<StageSummary>,
    now_ms: u64,
}

impl ObserveInputs {
    /// The [`ObserveResponse::state_cursor`] this read projects to.
    fn state_cursor(&self) -> String {
        compute_state_cursor(
            &status_label(&self.record.status),
            matches!(self.record.status, ExecutionStatus::Paused),
            &self.pending_approvals,
            &self.stages,
        )
    }
}

/// Read one execution's [`ObserveInputs`]. Matches the REST
/// `GET /executions/{id}` semantics: a malformed or unknown id is a not-found,
/// not a usage error.
fn read_observe_inputs(
    engine: &Arc<WorkflowExecutor>,
    execution_id: &str,
    all_pending_approvals: &[kata_types::approval::PendingApproval],
) -> Result<ObserveInputs, OpError> {
    let record = engine
        .try_get_execution(execution_id)
        .map_err(executor_error_to_op_error)?
        .ok_or_else(|| OpError::not_found(format!("execution {execution_id} not found")))?;
    let req_id = Ulid::from_string(execution_id)
        .map_err(|error| OpError::engine(format!("served execution id does not parse: {error}")))?;
    // The invocation graph folds over the assignment population;
    // capsule attempts carry their stage liveness on the chain's own rows, so
    // `last_stage`/`current_stage` merge them in rather than reading absent.
    let db = engine.execution_lifecycle().db();
    let attempts = db
        .attempts_for_execution(req_id)
        .map_err(|error| OpError::engine(format!("read attempts for {req_id}: {error}")))?;
    let program = engine
        .execution_program_for_execution(req_id)
        .map_err(executor_error_to_op_error)?;
    let iterations = capsule_loop_iterations(engine, req_id, &attempts, &program)
        .map_err(executor_error_to_op_error)?;
    let pending_approvals = all_pending_approvals
        .iter()
        .filter(|g| g.execution_id == execution_id)
        .map(|g| g.stage_name.clone())
        .collect::<Vec<_>>();
    let terminal_charges = db
        .terminal_stage_charges(req_id)
        .map_err(|error| OpError::engine(format!("read terminal charges for {req_id}: {error}")))?;
    let head = db
        .execution_work_tree_head(req_id)
        .map_err(|error| OpError::engine(format!("read work tree head for {req_id}: {error}")))?;
    let now_ms = unix_now_ms();
    let stages = stage_summaries(StageSummaryInputs {
        record: &record,
        program: &program,
        attempts: &attempts,
        iterations: &iterations,
        pending_approvals: &pending_approvals,
        terminal_charges: &terminal_charges,
        now_ms,
    });
    Ok(ObserveInputs {
        record,
        program,
        attempts,
        iterations,
        pending_approvals,
        head,
        stages,
        now_ms,
    })
}

/// Project [`ObserveInputs`] into the observe contract, adding the candidate's
/// changed files (one VCS read, only for a settled execution) and the in-flight
/// attempt's progress.
async fn observe_snapshot(
    engine: &Arc<WorkflowExecutor>,
    reads: ObserveInputs,
    compact: bool,
) -> ObserveResponse {
    let ObserveInputs {
        record,
        program,
        attempts,
        iterations,
        pending_approvals,
        head,
        stages,
        now_ms,
    } = reads;
    let (base_commit, candidate_commit) = resolve_candidate_commits(&record, head.as_ref());
    let changed_files = observe_changed_files(
        engine,
        &record,
        head.as_ref(),
        &pending_approvals,
        base_commit.as_deref(),
        candidate_commit.as_deref(),
    )
    .await;
    let live_progress = observe_live_progress(engine, &record, &program, &attempts, now_ms);
    let enrichment = ObserveEnrichment {
        stages,
        parked_ref: record
            .evidence
            .parked_candidate
            .as_ref()
            .map(|parked| parked.parked_ref.clone()),
        candidate_commit,
        changed_files,
        live_progress,
    };
    observe_response(
        record,
        &attempts,
        &iterations,
        pending_approvals,
        compact,
        enrichment,
    )
}

/// Wait op: a multi-run `select`. Blocks until a watched execution wakes the
/// wait under `wake_on`, or the bound elapses, then answers a compact observe
/// snapshot of every watched execution.
///
/// The liveness handle is taken BEFORE the entry read: a commit landing between
/// the entry read and the first park is then still unobserved by the handle, and
/// the park returns at once instead of sleeping past it. Each wake re-reads the
/// operational plane only; the VCS diff is read once, for the answer.
async fn wait(engine: &Arc<WorkflowExecutor>, arguments: Value) -> Result<Value, OpError> {
    use kata_core::operational::liveness::Wake;

    let req: WaitRequest = deserialize(arguments)?;
    let budget = wait_budget(&req)?;
    let deadline = tokio::time::Instant::now() + budget;
    let mut liveness = engine.execution_lifecycle().db().liveness();
    let mut final_reads = wait_reads(engine, &req.execution_ids)?;
    let entry_cursors: Vec<String> = final_reads
        .iter()
        .map(ObserveInputs::state_cursor)
        .collect();
    let mut woken: Vec<String> = req
        .execution_ids
        .iter()
        .zip(final_reads.iter().zip(&entry_cursors))
        .filter(|(id, (reads, cursor))| {
            reads.record.status.is_terminal()
                || (req.wake_on == WaitCondition::StageChange
                    && req.known_states.get(id.as_str()).is_some_and(|prev| {
                        prev != *cursor && prev != &status_label(&reads.record.status)
                    }))
        })
        .map(|(id, _)| id.clone())
        .collect();
    let mut timed_out = false;
    while woken.is_empty() {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            timed_out = true;
            break;
        }
        // A bounded park: a writer outside the plane's publish is still caught
        // within a second.
        if liveness
            .wait((deadline - now).min(std::time::Duration::from_secs(1)))
            .await
            == Wake::Closed
        {
            return Err(OpError::engine(
                "the operational plane closed while waiting on executions",
            ));
        }
        let current = wait_reads(engine, &req.execution_ids)?;
        woken = req
            .execution_ids
            .iter()
            .zip(current.iter().zip(&entry_cursors))
            .filter(|(_, (reads, entry_cursor))| {
                reads.record.status.is_terminal()
                    || (req.wake_on == WaitCondition::StageChange
                        && reads.state_cursor().as_str() != entry_cursor.as_str())
            })
            .map(|(id, _)| id.clone())
            .collect();
        final_reads = current;
    }
    // Project the exact `ObserveInputs` that decided `timed_out`/`woken_ids`,
    // so the returned snapshots can never contradict the wake verdict and no
    // redundant SQLite pass runs on exit.
    let mut executions = Vec::with_capacity(final_reads.len());
    for reads in final_reads {
        executions.push(observe_snapshot(engine, reads, true).await);
    }
    to_value(WaitResponse {
        timed_out,
        woken_ids: woken,
        executions,
    })
}

/// [`ObserveInputs`] of each watched execution in request order, sharing one
/// `pending_approvals` read across the batch.
fn wait_reads(
    engine: &Arc<WorkflowExecutor>,
    execution_ids: &[String],
) -> Result<Vec<ObserveInputs>, OpError> {
    let approvals = engine.pending_approvals().unwrap_or_default();
    execution_ids
        .iter()
        .map(|id| read_observe_inputs(engine, id, &approvals))
        .collect()
}

/// Validate a [`WaitRequest`] and resolve its bound. Every refusal is a `usage`
/// error naming the field: a bound the node cannot honor is refused, never clamped.
fn wait_budget(req: &WaitRequest) -> Result<std::time::Duration, OpError> {
    if req.execution_ids.is_empty() {
        return Err(OpError::usage(
            "`wait` requires at least one id in `execution_ids`",
        ));
    }
    if req.execution_ids.len() > MAX_WAIT_EXECUTION_IDS {
        return Err(OpError::usage(format!(
            "`execution_ids` lists {} executions, above the {MAX_WAIT_EXECUTION_IDS} one wait may watch",
            req.execution_ids.len()
        )));
    }
    if req.execution_ids.iter().any(|id| id.trim().is_empty()) {
        return Err(OpError::usage("`execution_ids` carries a blank id"));
    }
    let mut seen = std::collections::HashSet::with_capacity(req.execution_ids.len());
    for id in &req.execution_ids {
        if !seen.insert(id.as_str()) {
            return Err(OpError::usage(format!(
                "`execution_ids` lists duplicate id `{id}`"
            )));
        }
    }
    match req.timeout_secs {
        None => Ok(std::time::Duration::from_secs(DEFAULT_WAIT_TIMEOUT_SECS)),
        Some(0) => Err(OpError::usage(
            "`timeout_secs` must be at least 1 second; use `observe` to read without waiting",
        )),
        Some(secs) if secs > MAX_WAIT_TIMEOUT_SECS => Err(OpError::usage(format!(
            "`timeout_secs` is {secs}, above the {MAX_WAIT_TIMEOUT_SECS}s ceiling; wait up to \
             {MAX_WAIT_TIMEOUT_SECS}s and wait again"
        ))),
        Some(secs) => Ok(std::time::Duration::from_secs(secs)),
    }
}

/// Milliseconds since the unix epoch (0 before it).
fn unix_now_ms() -> u64 {
    u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis()),
    )
    .unwrap_or(u64::MAX)
}

/// The observe fields read beside the execution record: per-stage rows, the
/// candidate commit and its changed paths, and the in-flight attempt's progress.
struct ObserveEnrichment {
    stages: Vec<StageSummary>,
    parked_ref: Option<String>,
    candidate_commit: Option<String>,
    changed_files: Vec<String>,
    live_progress: Option<LiveStageProgress>,
}

/// The paths [`ObserveResponse::changed_files`] carries at most.
const MAX_OBSERVE_CHANGED_FILES: usize = 200;

/// What [`stage_summaries`] reads.
struct StageSummaryInputs<'a> {
    record: &'a ExecutionRecord,
    program: &'a ExecutionProgram,
    attempts: &'a [kata_core::operational::RecoveredAttempt],
    iterations: &'a std::collections::BTreeMap<Ulid, u32>,
    pending_approvals: &'a [String],
    terminal_charges: &'a [(String, kata_types::metering::TerminalCharge)],
    now_ms: u64,
}

/// Whether `stage_id` names a main-resolved synthetic attempt (a `/work`
/// apply or a program-level operation) rather than a stage an operator authored
/// or a runtime child of one.
fn is_internal_stage_id(stage_id: &str) -> bool {
    stage_id.starts_with(kata_types::execution_contract::WORK_APPLY_STAGE_ID_PREFIX)
        || stage_id.starts_with("#op/")
}

/// One [`StageSummary`] per declared stage in stage-id order — the order of
/// [`ExecutionProgram::stages`], a `BTreeMap`; the IR keeps no declaration
/// order — each followed by the runtime child stages (`<base>#child-…`) its
/// attempts ran under, themselves in stage-id order; a child whose base is no
/// declared stage comes last.
fn stage_summaries(inputs: StageSummaryInputs<'_>) -> Vec<StageSummary> {
    use kata_types::execution_contract::CHILD_INVOCATION_MARKER;
    use std::collections::BTreeMap;

    let StageSummaryInputs {
        record,
        program,
        attempts,
        iterations,
        pending_approvals,
        terminal_charges,
        now_ms,
    } = inputs;
    let mut attempts_by_stage: BTreeMap<&str, Vec<&kata_core::operational::RecoveredAttempt>> =
        BTreeMap::new();
    for attempt in attempts {
        let stage_id = attempt.row.stage_id.as_str();
        if is_internal_stage_id(stage_id) {
            continue;
        }
        attempts_by_stage.entry(stage_id).or_default().push(attempt);
    }
    let nodes_by_attempt: BTreeMap<Ulid, &kata_types::ledger::AgentInvocationGraphNode> = record
        .agent_invocation_graph
        .as_ref()
        .map(|graph| {
            graph
                .nodes
                .iter()
                .map(|node| (node.assignment_id, node))
                .collect()
        })
        .unwrap_or_default();
    // The frames are in chain order: the last charge per stage is its latest.
    let charge_by_stage: BTreeMap<&str, &kata_types::metering::TerminalCharge> = terminal_charges
        .iter()
        .map(|(stage, charge)| (stage.as_str(), charge))
        .collect();

    let mut order: Vec<&str> = Vec::with_capacity(program.stages.len());
    for stage_id in program.stages.keys() {
        let sid = stage_id.0.as_str();
        order.push(sid);
        let child_prefix = format!("{sid}{CHILD_INVOCATION_MARKER}");
        order.extend(
            attempts_by_stage
                .keys()
                .copied()
                .filter(|runtime| runtime.starts_with(&child_prefix)),
        );
    }
    let orphan_children: Vec<&str> = attempts_by_stage
        .keys()
        .copied()
        .filter(|runtime| runtime.contains(CHILD_INVOCATION_MARKER) && !order.contains(runtime))
        .collect();
    order.extend(orphan_children);

    order
        .into_iter()
        .map(|sid| {
            let latest = attempts_by_stage
                .get(sid)
                .and_then(|stage_attempts| stage_attempts.last().copied());
            let accepted_output = record.outputs.as_ref().and_then(|outputs| outputs.get(sid));
            let status = if pending_approvals.iter().any(|stage| stage == sid) {
                "awaiting_approval"
            } else if let Some(attempt) = latest {
                match attempt.state.as_deref() {
                    Some("completed") => "completed",
                    Some("failed" | "orphaned") => "failed",
                    Some("cancelled") => "cancelled",
                    Some("skipped") => "skipped",
                    Some("awaiting_approval") => "awaiting_approval",
                    Some(_) => "running",
                    None => "pending",
                }
            } else if accepted_output.is_some() {
                "completed"
            } else {
                "pending"
            };
            let iteration = latest
                .and_then(|attempt| iterations.get(&attempt.row.attempt_id).copied())
                .unwrap_or(OUTSIDE_EVERY_LOOP);
            let elapsed_ms = latest.and_then(|attempt| {
                let start = attempt
                    .row
                    .started_at_ms
                    .or(attempt.row.dispatched_at_ms)
                    .and_then(|ms| u64::try_from(ms).ok())?;
                let end = attempt
                    .row
                    .finished_at_ms
                    .and_then(|ms| u64::try_from(ms).ok())
                    .unwrap_or(now_ms);
                Some(end.saturating_sub(start))
            });
            // The latest attempt's ACCEPTED output: its own graph node's, else —
            // once it (or, with no attempt, the stage) completed — the record's.
            let output = latest
                .and_then(|attempt| nodes_by_attempt.get(&attempt.row.attempt_id))
                .and_then(|node| node.output.as_ref())
                .or_else(|| (status == "completed").then_some(accepted_output).flatten());
            let exit_code = output
                .and_then(|output| output.get("exit_code"))
                .and_then(Value::as_i64)
                .and_then(|code| i32::try_from(code).ok());
            let token_usage = output
                .and_then(|output| output.get("token_usage"))
                .and_then(|usage| {
                    serde_json::from_value::<kata_types::metering::StageUsage>(usage.clone()).ok()
                })
                .or_else(|| {
                    matches!(status, "failed" | "cancelled")
                        .then(|| charge_by_stage.get(sid))
                        .flatten()
                        .and_then(|charge| charge.token_usage.clone())
                })
                .map(|usage| stage_token_usage(&usage));
            StageSummary {
                id: sid.to_owned(),
                status: status.to_owned(),
                iteration,
                elapsed_ms,
                exit_code,
                token_usage,
            }
        })
        .collect()
}

/// Project a metered [`StageUsage`](kata_types::metering::StageUsage) into the
/// observe contract.
fn stage_token_usage(usage: &kata_types::metering::StageUsage) -> StageTokenUsage {
    use kata_types::metering::MeteredCost;
    let quality = match usage.cost {
        MeteredCost::Authoritative { .. } => "authoritative",
        MeteredCost::Estimated { .. } => "estimated",
        MeteredCost::Unavailable { .. } => "unavailable",
    };
    StageTokenUsage {
        input: usage.input,
        output: usage.output,
        cache_read: usage.cache_read,
        cache_write: usage.cache_write,
        cost_micro_usd: usage.cost_micro_usd,
        cost_quality: Some(quality.to_owned()),
    }
}

/// `(base_commit, candidate_commit)` of an execution: the root work tree's
/// base, and its candidate — the parked candidate's commit once parked, else the
/// root head's candidate, else its committed commit. Empty ids read as absent.
pub(crate) fn resolve_candidate_commits(
    record: &ExecutionRecord,
    head: Option<&kata_core::operational::ExecutionWorkTreeHead>,
) -> (Option<String>, Option<String>) {
    let non_empty = |id: &str| (!id.is_empty()).then(|| id.to_owned());
    let base_commit = head.and_then(|head| non_empty(&head.base_commit));
    let candidate_commit = record
        .evidence
        .parked_candidate
        .as_ref()
        .and_then(|parked| non_empty(&parked.commit_sha))
        .or_else(|| head.and_then(|head| non_empty(&head.candidate_commit_id)))
        .or_else(|| head.and_then(|head| non_empty(&head.committed_commit_id)));
    (base_commit, candidate_commit)
}

/// The paths the candidate commit changes against the base, capped at
/// [`MAX_OBSERVE_CHANGED_FILES`]. Read only once the execution is terminal,
/// paused or awaiting approval — a running execution's candidate moves under
/// the reader, so observe spends no VCS read on it. A provider refusal is
/// logged and reads as no paths: observe never fails on it.
async fn observe_changed_files(
    engine: &Arc<WorkflowExecutor>,
    record: &ExecutionRecord,
    head: Option<&kata_core::operational::ExecutionWorkTreeHead>,
    pending_approvals: &[String],
    base_commit: Option<&str>,
    candidate_commit: Option<&str>,
) -> Vec<String> {
    let (Some(base), Some(candidate)) = (base_commit, candidate_commit) else {
        return Vec::new();
    };
    if base == candidate {
        return Vec::new();
    }
    if head.is_some_and(|head| head.head_seq == 0) && record.evidence.parked_candidate.is_none() {
        return Vec::new();
    }
    let settled = record.status.is_terminal()
        || matches!(record.status, ExecutionStatus::Paused)
        || !pending_approvals.is_empty();
    if !settled {
        return Vec::new();
    }
    let Some(provider) = engine.workspace_provider().cloned() else {
        return Vec::new();
    };
    let (base, candidate) = (base.to_owned(), candidate.to_owned());
    let execution_id = record.id.clone();
    let diff =
        tokio::task::spawn_blocking(move || provider.recorded_commit_diff(&base, &candidate)).await;
    match diff {
        Ok(Ok(changes)) => changes
            .into_iter()
            .take(MAX_OBSERVE_CHANGED_FILES)
            .map(|change| change.path.to_string())
            .collect(),
        Ok(Err(error)) => {
            tracing::warn!(%execution_id, %error, "observe: candidate diff refused; reporting no changed files");
            Vec::new()
        }
        Err(error) => {
            tracing::warn!(%execution_id, %error, "observe: candidate diff task failed; reporting no changed files");
            Vec::new()
        }
    }
}

/// The attempt an operator is watching: the newest non-terminal capsule or
/// main-resolved attempt.
fn in_flight_attempt(
    attempts: &[kata_core::operational::RecoveredAttempt],
) -> Option<&kata_core::operational::RecoveredAttempt> {
    attempts
        .iter()
        .filter(|attempt| {
            matches!(
                attempt.arm(),
                Ok(kata_core::operational::AttemptArm::Capsule(_)
                    | kata_core::operational::AttemptArm::Main(_))
            )
        })
        .filter(|attempt| {
            !attempt.state.as_deref().is_some_and(|state| {
                kata_core::operational::ATTEMPT_TERMINAL_STATES.contains(&state)
            })
        })
        .max_by_key(|attempt| {
            (
                attempt
                    .row
                    .dispatched_at_ms
                    .or(attempt.row.started_at_ms)
                    .unwrap_or(0),
                attempt.row.source_seq,
            )
        })
}

/// The in-flight attempt's bounded progress ring, for a non-terminal execution
/// whose in-flight stage did not set `progress_visibility = "off"` — the worker
/// already emits nothing under `off`; this refusal does not rely on it.
fn observe_live_progress(
    engine: &Arc<WorkflowExecutor>,
    record: &ExecutionRecord,
    program: &ExecutionProgram,
    attempts: &[kata_core::operational::RecoveredAttempt],
    now_ms: u64,
) -> Option<LiveStageProgress> {
    if record.status.is_terminal() {
        return None;
    }
    let attempt = in_flight_attempt(attempts)?;
    let stage_id = program.checked_stage_id_for_runtime_stage(&attempt.row.stage_id)?;
    let stage = program.stages.get(&stage_id)?;
    if stage.policies.progress_visibility == kata_types::workflow::ProgressVisibility::Off {
        return None;
    }
    let snapshot = engine.live_progress_for_attempt(attempt.row.attempt_id)?;
    Some(LiveStageProgress {
        stage_id: attempt.row.stage_id.clone(),
        attempt_id: attempt.row.attempt_id.to_string(),
        byte_offset: snapshot.byte_offset,
        dropped: snapshot.dropped,
        last_event_age_ms: now_ms.saturating_sub(snapshot.last_event_at_ms),
        recent_previews: snapshot.recent_previews,
    })
}

/// A deterministic compact fingerprint (16 hex digits of a BLAKE3 digest) over
/// `(status, paused, sorted pending_approvals, stages:(id, status, iteration))`.
/// Each component is length-prefixed, so no two distinct inputs share an
/// encoding.
pub(crate) fn compute_state_cursor(
    status: &str,
    paused: bool,
    pending_approvals: &[String],
    stages: &[StageSummary],
) -> String {
    fn field(buf: &mut Vec<u8>, bytes: &[u8]) {
        buf.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
        buf.extend_from_slice(bytes);
    }
    let mut approvals: Vec<&str> = pending_approvals.iter().map(String::as_str).collect();
    approvals.sort_unstable();
    let mut buf = Vec::new();
    field(&mut buf, status.as_bytes());
    buf.push(u8::from(paused));
    buf.extend_from_slice(&(approvals.len() as u64).to_le_bytes());
    for approval in approvals {
        field(&mut buf, approval.as_bytes());
    }
    buf.extend_from_slice(&(stages.len() as u64).to_le_bytes());
    for stage in stages {
        field(&mut buf, stage.id.as_bytes());
        field(&mut buf, stage.status.as_bytes());
        buf.extend_from_slice(&stage.iteration.to_le_bytes());
    }
    hex::encode(&kata_crypto::blake3_bytes(&buf).as_bytes()[..8])
}

/// The loop iteration each capsule attempt's occurrence path belongs to —
/// [`OUTSIDE_EVERY_LOOP`] when the attempt sits outside every loop. One decode for every surface that reports a capsule
/// attempt's loop position: the memory-writeback matcher reads the same
/// coordinate through
/// [`kata_program::execution_program::loop_iteration_coordinate`].
fn capsule_loop_iterations(
    engine: &Arc<WorkflowExecutor>,
    execution_id: Ulid,
    attempts: &[kata_core::operational::RecoveredAttempt],
    program: &kata_program::execution_program::ExecutionProgram,
) -> Result<std::collections::BTreeMap<Ulid, u32>, ExecutorError> {
    let db = engine.execution_lifecycle().db();
    let mut iterations = std::collections::BTreeMap::new();
    for attempt in attempts {
        let Ok(kata_core::operational::AttemptArm::Capsule(occurrence_id)) = attempt.arm() else {
            continue;
        };
        let iteration = match db.occurrence(occurrence_id.0.0).map_err(|error| {
            ExecutorError::DurabilityFailed(format!(
                "read the occurrence of attempt {} in execution {execution_id}: {error}",
                attempt.row.attempt_id,
            ))
        })? {
            Some(occurrence) => {
                kata_types::execution_contract::OperationPath::from_canonical_bytes(
                    &occurrence.operation_path,
                )
                .and_then(|path| {
                    kata_program::execution_program::loop_iteration_coordinate(&path, program)
                })
                .unwrap_or(OUTSIDE_EVERY_LOOP)
            }
            None => OUTSIDE_EVERY_LOOP,
        };
        iterations.insert(attempt.row.attempt_id, iteration);
    }
    Ok(iterations)
}

/// List op: enumerate recent executions so an agent that lost its
/// `execution_id` can recover it. Projects [`WorkflowExecutor::list_executions`]
/// (oldest-first) into most-recently-submitted-first, capped at `limit` (or
/// [`DEFAULT_LIST_LIMIT`]).
fn list(engine: &Arc<WorkflowExecutor>, arguments: Value) -> Result<Value, OpError> {
    let req: ListRequest = deserialize(arguments)?;
    let limit = req.limit.unwrap_or(DEFAULT_LIST_LIMIT) as usize;
    let mut executions = engine
        .try_list_executions()
        .map_err(executor_error_to_op_error)?;
    // `list_executions` is oldest-first (Ulid order); an agent recovering a
    // lost execution id wants the most recent ones, so reverse before capping.
    executions.reverse();
    let executions = executions
        .into_iter()
        .take(limit)
        .map(|record| ExecutionSummary {
            execution_id: record.id,
            workflow_name: record.workflow_name,
            status: status_label(&record.status),
            submitted_at_ms: record.submitted_at_ms,
        })
        .collect();
    to_value(ListResponse { executions })
}

/// The `iteration` the observe contract reports for a stage outside every loop.
const OUTSIDE_EVERY_LOOP: u32 = 0;

/// Project a rich [`ExecutionRecord`] into the [`ObserveResponse`] contract.
/// No new engine state is invented: every field is derived from data
/// the executor already reconstructs (the record's `outputs`/`error`, and the
/// agent-invocation graph / controller-decision evidence it already carries).
fn observe_response(
    record: ExecutionRecord,
    attempts: &[kata_core::operational::RecoveredAttempt],
    iterations: &std::collections::BTreeMap<Ulid, u32>,
    pending_approvals: Vec<String>,
    compact: bool,
    enrichment: ObserveEnrichment,
) -> ObserveResponse {
    let terminal = record.status.is_terminal();
    let status = status_label(&record.status);

    let nodes = match record.agent_invocation_graph.as_ref() {
        Some(graph) => graph.nodes.as_slice(),
        None => &[],
    };

    // The stage currently dispatched/running, if any — the most-recently
    // created node whose status has not yet reached a terminal state.
    let current_stage = nodes
        .iter()
        .filter(|node| {
            !matches!(
                node.status,
                AgentInvocationStatus::Completed
                    | AgentInvocationStatus::Failed
                    | AgentInvocationStatus::Orphaned
            )
        })
        .max_by_key(|node| node.created_at_ms)
        .map(|node| node.stage_name.to_string());

    // The most-recently-touched stage overall (running or terminal), keyed by
    // the latest of its recorded timestamps.
    let last_active_node = nodes.iter().max_by_key(|node| {
        node.finished_at_ms
            .or(node.started_at_ms)
            .or(node.dispatched_at_ms)
            .unwrap_or(node.created_at_ms)
    });
    // The capsule half of "most-recently-touched stage": an attempt's row
    // carries the same finished/started/dispatched instants the graph nodes
    // read off the assignment fold.
    // Millisecond keys only — a chain `seq` is an order within the attempt
    // plane, never a time comparable to a node's `*_at_ms`.
    let capsule_ms_of = |attempt: &kata_core::operational::RecoveredAttempt| {
        attempt
            .row
            .finished_at_ms
            .or(attempt.row.started_at_ms)
            .or(attempt.row.dispatched_at_ms)
    };
    let last_capsule = attempts
        .iter()
        .filter(|attempt| {
            matches!(
                attempt.arm(),
                Ok(kata_core::operational::AttemptArm::Capsule(_))
            )
        })
        .max_by_key(|attempt| capsule_ms_of(attempt).unwrap_or(attempt.row.source_seq));
    let node_ms = last_active_node.map(|node| {
        node.finished_at_ms
            .or(node.started_at_ms)
            .or(node.dispatched_at_ms)
            .unwrap_or(node.created_at_ms)
    });
    let capsule_ms = last_capsule.and_then(capsule_ms_of);
    let iteration_of = |attempt: &kata_core::operational::RecoveredAttempt| {
        iterations
            .get(&attempt.row.attempt_id)
            .copied()
            .unwrap_or(OUTSIDE_EVERY_LOOP)
    };
    let (last_stage, iteration) = match (last_active_node, last_capsule) {
        (Some(_), Some(attempt))
            if capsule_ms.is_some_and(|capsule_ms| {
                u64::try_from(capsule_ms).unwrap_or(0) >= node_ms.unwrap_or(0)
            }) =>
        {
            (
                Some(attempt.row.stage_id.clone()),
                Some(iteration_of(attempt)),
            )
        }
        (Some(node), _) => (Some(node.stage_name.to_string()), Some(OUTSIDE_EVERY_LOOP)),
        (None, Some(attempt)) => (
            Some(attempt.row.stage_id.clone()),
            Some(iteration_of(attempt)),
        ),
        (None, None) => (None, None),
    };
    // Same merge for "stage currently in flight": a non-terminal attempt —
    // CAPSULE or MAIN-RESOLVED alike (a parked `awaiting_input`, a durable
    // sleep, a parent waiting on its child — all genuinely block the run) —
    // is what an operator is watching. The newer candidate between the
    // assignment-fold graph node and the attempt wins by timestamp; an attempt with
    // no ms stamps yet loses to any timestamped node but beats `None`.
    let current_attempt = in_flight_attempt(attempts);
    let current_stage = match (&current_stage, current_attempt) {
        (Some(_), Some(attempt)) => {
            let attempt_ms = attempt
                .row
                .dispatched_at_ms
                .or(attempt.row.started_at_ms)
                .unwrap_or(0);
            let node_ms = nodes
                .iter()
                .filter(|node| {
                    !matches!(
                        node.status,
                        AgentInvocationStatus::Completed
                            | AgentInvocationStatus::Failed
                            | AgentInvocationStatus::Orphaned
                    )
                })
                .map(|node| node.created_at_ms)
                .max()
                .unwrap_or(0);
            if u64::try_from(attempt_ms).unwrap_or(0) >= node_ms {
                Some(attempt.row.stage_id.clone())
            } else {
                current_stage
            }
        }
        (None, Some(attempt)) => Some(attempt.row.stage_id.clone()),
        _ => current_stage,
    };

    let wave = record
        .evidence
        .controller_decisions
        .last()
        .and_then(|decision| decision.wave_id.clone());

    let failure_reason = record.error.clone();
    let all_outputs = record.outputs.clone().unwrap_or_default();
    let completed_stages: Vec<String> = all_outputs.keys().cloned().collect();
    let stage_outputs = if compact {
        std::collections::BTreeMap::new()
    } else {
        all_outputs
    };
    let paused = matches!(record.status, ExecutionStatus::Paused);
    let pause_reason = record.pause_reason.clone();
    let running_cost_micro_usd = record.running_cost_micro_usd;
    let start_ms = record.started_at_ms.unwrap_or(record.submitted_at_ms);
    let end_ms = record.finished_at_ms.unwrap_or_else(|| {
        u64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_millis()),
        )
        .unwrap_or(start_ms)
    });
    let elapsed_ms = Some(end_ms.saturating_sub(start_ms));

    let terminal_detail = terminal.then(|| match &record.status {
        ExecutionStatus::Failed => format!(
            "failed: {}",
            record
                .error
                .as_deref()
                .unwrap_or("no failure reason recorded")
        ),
        ExecutionStatus::Completed => format!(
            "completed with {} stage output(s){}",
            completed_stages.len(),
            if record.warnings.is_empty() {
                String::new()
            } else {
                format!(" ({} warning(s))", record.warnings.len())
            }
        ),
        ExecutionStatus::Cancelled => match record.error.as_deref() {
            Some(reason) => format!("cancelled: {reason}"),
            None => "cancelled".to_string(),
        },
        ExecutionStatus::Pending | ExecutionStatus::Running | ExecutionStatus::Paused => {
            unreachable!(
                "terminal_detail is only computed when `terminal` is true, and \
                 Pending/Running/Paused are never terminal"
            )
        }
    });

    let mut capsule_networks: Vec<StageCapsuleNetwork> = Vec::new();
    for declared in &record.capsule_networks {
        let row = stage_capsule_network(&declared.stage, None, &declared.network);
        if !capsule_networks.contains(&row) {
            capsule_networks.push(row);
        }
    }

    let ObserveEnrichment {
        stages,
        parked_ref,
        candidate_commit,
        changed_files,
        live_progress,
    } = enrichment;
    let state_cursor = Some(compute_state_cursor(
        &status,
        paused,
        &pending_approvals,
        &stages,
    ));

    ObserveResponse {
        execution_id: record.id,
        workflow_name: record.workflow_name,
        status,
        terminal,
        paused,
        pause_reason,
        current_stage,
        last_stage,
        failure_reason,
        completed_stages,
        stage_outputs,
        pending_approvals,
        running_cost_micro_usd,
        elapsed_ms,
        wave,
        iteration,
        terminal_detail,
        capsule_networks,
        stages,
        parked_ref,
        candidate_commit,
        changed_files,
        live_progress,
        state_cursor,
    }
}

fn pause(engine: &Arc<WorkflowExecutor>, arguments: Value) -> Result<Value, OpError> {
    let req: PauseRequest = deserialize(arguments)?;
    let execution = parse_execution_id(&req.execution_id)?;
    match engine
        .pause(execution, req.reason)
        .map_err(executor_error_to_op_error)?
    {
        kata_core::operational::ExecutionPauseOutcome::Paused => to_value(PauseResponse {
            execution_id: req.execution_id,
            paused: true,
            already_paused: false,
        }),
        kata_core::operational::ExecutionPauseOutcome::AlreadyPaused => to_value(PauseResponse {
            execution_id: req.execution_id,
            paused: true,
            already_paused: true,
        }),
        kata_core::operational::ExecutionPauseOutcome::NotFound => Err(OpError::not_found(
            format!("execution {} not found", req.execution_id),
        )),
        kata_core::operational::ExecutionPauseOutcome::AlreadyTerminal => {
            Err(OpError::conflict(format!(
                "execution {} is already terminal and cannot be paused",
                req.execution_id
            )))
        }
    }
}

fn resume(engine: &Arc<WorkflowExecutor>, arguments: Value) -> Result<Value, OpError> {
    let req: ResumeRequest = deserialize(arguments)?;
    let execution = parse_execution_id(&req.execution_id)?;
    match engine
        .resume(execution)
        .map_err(executor_error_to_op_error)?
    {
        kata_core::operational::ExecutionResumeOutcome::Resumed => to_value(ResumeResponse {
            execution_id: req.execution_id,
            resumed: true,
        }),
        kata_core::operational::ExecutionResumeOutcome::NotPaused => to_value(ResumeResponse {
            execution_id: req.execution_id,
            resumed: false,
        }),
        kata_core::operational::ExecutionResumeOutcome::NotFound => Err(OpError::not_found(
            format!("execution {} not found", req.execution_id),
        )),
        kata_core::operational::ExecutionResumeOutcome::AlreadyTerminal => {
            Err(OpError::conflict(format!(
                "execution {} is already terminal and cannot be resumed",
                req.execution_id
            )))
        }
    }
}

fn tail_utf8(input: &str, max_bytes: usize) -> (String, bool, usize) {
    let total = input.len();
    if total <= max_bytes {
        return (input.to_owned(), false, total);
    }
    let mut start = total - max_bytes;
    while start < total && !input.is_char_boundary(start) {
        start += 1;
    }
    (input[start..].to_owned(), true, total)
}

/// CandidateDiff op: the bounded unified diff of an execution's candidate
/// against its base, optionally narrowed to one repo-relative path. A
/// candidate equal to its base answers empty without asking the provider.
async fn candidate_diff(
    engine: &Arc<WorkflowExecutor>,
    arguments: Value,
) -> Result<Value, OpError> {
    let req: CandidateDiffRequest = deserialize(arguments)?;
    let max_bytes = req.max_bytes.unwrap_or(DEFAULT_CANDIDATE_DIFF_MAX_BYTES);
    if !(1..=MAX_CANDIDATE_DIFF_MAX_BYTES).contains(&max_bytes) {
        return Err(OpError::usage(format!(
            "max_bytes {max_bytes} is outside 1..={MAX_CANDIDATE_DIFF_MAX_BYTES}"
        )));
    }
    let path = req.path.as_deref().map(normalize_diff_path).transpose()?;
    let execution_id = req.execution_id.trim();
    let req_id = parse_execution_id(execution_id)?;
    let record = engine
        .try_get_execution(execution_id)
        .map_err(executor_error_to_op_error)?
        .ok_or_else(|| OpError::not_found(format!("execution {execution_id} not found")))?;
    let head = engine
        .execution_lifecycle()
        .db()
        .execution_work_tree_head(req_id)
        .map_err(|error| OpError::engine(format!("read work tree head for {req_id}: {error}")))?;
    let (Some(base_commit), Some(head_commit)) = resolve_candidate_commits(&record, head.as_ref())
    else {
        return Err(OpError::conflict(format!(
            "execution {execution_id} has no recorded candidate commit (not an isolated workspace run)"
        )));
    };
    let parked_ref = record
        .evidence
        .parked_candidate
        .as_ref()
        .map(|parked| parked.parked_ref.clone());
    let mut response = CandidateDiffResponse {
        execution_id: record.id.clone(),
        base_commit,
        head_commit,
        parked_ref,
        changed_files: Vec::new(),
        diff: String::new(),
        truncated: false,
        total_bytes: Some(0),
    };
    if response.base_commit == response.head_commit
        || (head.is_some_and(|head| head.head_seq == 0)
            && record.evidence.parked_candidate.is_none())
    {
        return to_value(response);
    }
    let Some(provider) = engine.workspace_provider().cloned() else {
        return Err(OpError::capacity(
            "this node has no workspace provider to read a candidate diff from",
        ));
    };
    let (base, candidate) = (response.base_commit.clone(), response.head_commit.clone());
    let filter = path.clone();
    let (changes, text_diff) = tokio::task::spawn_blocking(move || {
        let changes = provider.recorded_commit_diff(&base, &candidate)?;
        let text_diff = provider.recorded_commit_text_diff(
            &base,
            &candidate,
            max_bytes as usize,
            filter.as_deref(),
        )?;
        Ok::<_, kata_types::error::KataError>((changes, text_diff))
    })
    .await
    .map_err(|error| OpError::engine(format!("candidate diff task failed: {error}")))?
    .map_err(|error| match error {
        kata_types::error::KataError::Network(_) | kata_types::error::KataError::Timeout(_) => {
            OpError::network(format!("read candidate diff for {req_id}: {error}"))
        }
        other => OpError::engine(format!("read candidate diff for {req_id}: {other}")),
    })?;
    let dir_prefix = path.as_deref().map(|prefix| format!("{prefix}/"));
    let mut changed_files: Vec<String> = changes
        .into_iter()
        .map(|change| change.path.to_string())
        .filter(|file| match (&path, &dir_prefix) {
            (Some(exact), Some(prefix)) => file == exact || file.starts_with(prefix),
            _ => true,
        })
        .collect();
    changed_files.sort();
    changed_files.truncate(MAX_OBSERVE_CHANGED_FILES);
    response.changed_files = changed_files;
    response.total_bytes = (!text_diff.truncated).then_some(text_diff.text.len());
    response.truncated = text_diff.truncated;
    response.diff = text_diff.text;
    to_value(response)
}

/// A candidate-diff `path`: repo-relative and `/`-separated, at most one
/// trailing `/` dropped. Refuses a blank or absolute path, a `\` or NUL, an
/// empty segment, and any `.` or `..` segment — the provider's prefix matcher
/// would read none of those as the operator meant.
fn normalize_diff_path(raw: &str) -> Result<String, OpError> {
    let refuse = |why: &str| Err(OpError::usage(format!("path {raw:?} {why}")));
    if raw.trim().is_empty() {
        return refuse("is blank");
    }
    if raw.starts_with('/') {
        return refuse("must be repo-relative, not absolute");
    }
    if raw.contains(['\\', '\0']) {
        return refuse("must be /-separated with no NUL");
    }
    let trimmed = raw.strip_suffix('/').unwrap_or(raw);
    if trimmed
        .split('/')
        .any(|segment| segment.is_empty() || segment == "." || segment == "..")
    {
        return refuse("has an empty, '.' or '..' segment");
    }
    Ok(trimmed.to_owned())
}

fn stage_output(engine: &Arc<WorkflowExecutor>, arguments: Value) -> Result<Value, OpError> {
    let req: StageOutputRequest = deserialize(arguments)?;
    let tail_bytes = match req.tail_bytes {
        None => DEFAULT_STAGE_OUTPUT_TAIL_BYTES as usize,
        Some(0) => {
            return Err(OpError::usage(
                "tail_bytes must be >= 1 (or omitted for the 8192-byte default)",
            ));
        }
        Some(n) if n > MAX_STAGE_OUTPUT_TAIL_BYTES => {
            return Err(OpError::usage(format!(
                "tail_bytes {n} exceeds maximum {MAX_STAGE_OUTPUT_TAIL_BYTES}"
            )));
        }
        Some(n) => n as usize,
    };
    let req_id = parse_execution_id(&req.execution_id)?;
    let record = engine
        .try_get_execution(&req.execution_id)
        .map_err(executor_error_to_op_error)?
        .ok_or_else(|| OpError::not_found(format!("execution {} not found", req.execution_id)))?;

    let stage_name = match req.stage {
        Some(stage) if !stage.trim().is_empty() => stage,
        _ => {
            let attempts = engine
                .execution_lifecycle()
                .db()
                .attempts_for_execution(req_id)
                .map_err(|error| OpError::engine(format!("read attempts for {req_id}: {error}")))?;
            // Prefer the most recent failed attempt, else the most recent attempt,
            // else the last completed output key.
            attempts
                .iter()
                .rev()
                .find(|a| a.state.as_deref() == Some("failed"))
                .or_else(|| attempts.last())
                .map(|a| a.row.stage_id.clone())
                .or_else(|| {
                    record
                        .outputs
                        .as_ref()
                        .and_then(|o| o.keys().next_back().cloned())
                })
                .ok_or_else(|| {
                    OpError::not_found(format!(
                        "execution {} has no recorded stages yet",
                        req.execution_id
                    ))
                })?
        }
    };

    match engine
        .try_get_stage_output(&req.execution_id, &stage_name)
        .map_err(executor_error_to_op_error)?
    {
        crate::executor::StageOutputResult::ExecutionNotFound => Err(OpError::not_found(format!(
            "execution {} not found",
            req.execution_id
        ))),
        crate::executor::StageOutputResult::StageNotFound => Err(OpError::not_found(format!(
            "stage {stage_name:?} not found in execution {}",
            req.execution_id
        ))),
        crate::executor::StageOutputResult::NotYetComplete => {
            let text = record.error.as_deref().unwrap_or("");
            let (output, truncated, total_bytes) = tail_utf8(text, tail_bytes);
            let status = if matches!(record.status, ExecutionStatus::Failed) {
                "failed"
            } else {
                "not_ready"
            };
            to_value(StageOutputResponse {
                execution_id: req.execution_id,
                stage: stage_name,
                status: status.to_owned(),
                truncated,
                total_bytes,
                output,
            })
        }
        crate::executor::StageOutputResult::Completed(val) => {
            let raw = serde_json::to_string(&val).unwrap_or_else(|_| "null".to_owned());
            let (output, truncated, total_bytes) = tail_utf8(&raw, tail_bytes);
            to_value(StageOutputResponse {
                execution_id: req.execution_id,
                stage: stage_name,
                status: "completed".to_owned(),
                truncated,
                total_bytes,
                output,
            })
        }
    }
}

fn cluster_status(engine: &Arc<WorkflowExecutor>, arguments: Value) -> Result<Value, OpError> {
    let _req: ClusterStatusRequest = deserialize(arguments)?;
    let executions = engine
        .try_list_executions()
        .map_err(executor_error_to_op_error)?;
    let mut active_executions = 0usize;
    let mut paused_executions = 0usize;
    for rec in &executions {
        match rec.status {
            ExecutionStatus::Pending | ExecutionStatus::Running => active_executions += 1,
            ExecutionStatus::Paused => paused_executions += 1,
            ExecutionStatus::Completed | ExecutionStatus::Failed | ExecutionStatus::Cancelled => {}
        }
    }
    let pending_approvals = engine
        .pending_approvals()
        .map_err(|error| OpError::engine(error.to_string()))?
        .len();
    let inventory = engine.list_workers();
    let workers_total = inventory.len();
    let workers_alive = inventory.iter().filter(|w| w.alive).count();
    let slots_total = inventory
        .iter()
        .filter(|w| w.alive)
        .fold(0u32, |sum, w| sum.saturating_add(w.slots));
    let slots_available = inventory.iter().filter(|w| w.alive).fold(0u32, |sum, w| {
        sum.saturating_add(w.slots.saturating_sub(w.active_assignment_count))
    });
    let workers = inventory
        .into_iter()
        .map(|w| WorkerBrief {
            worker_id: w.id,
            transport: w.transport,
            capabilities: w.capabilities,
            alive: w.alive,
            active_assignments: w.active_assignment_count,
            slots: w.slots,
        })
        .collect();
    // The control plane reads no host workflow library; workstation surfaces
    // enumerate local packs via `kata workflows list`.
    let workflows = Vec::new();
    to_value(ClusterStatusResponse {
        active_executions,
        paused_executions,
        pending_approvals,
        workers_total,
        workers_alive,
        slots_total,
        slots_available,
        workers,
        workflows,
    })
}

fn verifier_diagnostics(report: &VerifierReport) -> Vec<CheckDiagnostic> {
    report
        .diagnostics
        .iter()
        .map(|d| CheckDiagnostic {
            severity: d.severity.label().to_owned(),
            code: Some(d.code.to_string()),
            stage: d.stage.as_ref().map(|s| s.0.to_string()),
            line: d.span.as_ref().map(|s| s.line),
            message: d.message.clone(),
            hint: None,
        })
        .collect()
}

async fn approve(
    engine: &Arc<WorkflowExecutor>,
    arguments: Value,
    principal: Option<&kata_types::approval::ApprovalPrincipal>,
) -> Result<Value, OpError> {
    let req: ApproveRequest = deserialize(arguments)?;
    let execution = parse_execution_id(&req.execution_id)?;
    let assignment = resolve_parked_assignment(engine, &req.execution_id)?;
    engine
        .approve(execution, assignment, principal)
        .await
        .map_err(executor_error_to_op_error)?;
    to_value(ApproveResponse {
        execution_id: req.execution_id,
        approved: true,
    })
}

fn reject(
    engine: &Arc<WorkflowExecutor>,
    arguments: Value,
    principal: Option<&kata_types::approval::ApprovalPrincipal>,
) -> Result<Value, OpError> {
    let req: RejectRequest = deserialize(arguments)?;
    let execution = parse_execution_id(&req.execution_id)?;
    let assignment = resolve_parked_assignment(engine, &req.execution_id)?;
    let reason = req
        .reason
        .unwrap_or_else(|| "operator-initiated rejection".to_string());
    engine
        .reject(execution, assignment, reason, principal)
        .map_err(executor_error_to_op_error)?;
    to_value(RejectResponse {
        execution_id: req.execution_id,
        rejected: true,
    })
}

async fn cancel(engine: &Arc<WorkflowExecutor>, arguments: Value) -> Result<Value, OpError> {
    let req: CancelRequest = deserialize(arguments)?;
    let execution = parse_execution_id(&req.execution_id)?;
    // Unknown/terminal executions are idempotent (nothing live to ask). Running
    // executions are asked to stop, and the acknowledgement is a separate,
    // later event carried on the execution record.
    // `main_side_settled` and `child_executions_cancelled` have no field here: this derived surface answers the worker-stop
    // SUBSET (a derived surface may expose a subset of its principal), and the REST principal
    // carries both counts.
    let outcome = engine
        .cancel(execution, "operator-initiated cancel".to_string())
        .await
        .map_err(executor_error_to_op_error)?;
    to_value(CancelResponse {
        execution_id: req.execution_id,
        stop_requested: outcome.assignments_asked_to_stop > 0,
    })
}

fn promote(engine: &Arc<WorkflowExecutor>, arguments: Value) -> Result<Value, OpError> {
    let req: PromoteRequest = deserialize(arguments)?;
    let execution = parse_execution_id(&req.execution_id)?;
    engine
        .promote(execution)
        .map_err(executor_error_to_op_error)?;
    to_value(PromoteResponse {
        execution_id: req.execution_id,
        promoted: true,
    })
}

/// The `forge_reconcile` binding: the executor's reconcile, each export
/// projected as the store records it. The reconcile reads the remote and may
/// push or run `gh` — minutes against a remote that hangs — so it runs on a
/// blocking task, never on the async handler's worker.
async fn forge_reconcile(
    engine: &Arc<WorkflowExecutor>,
    arguments: Value,
) -> Result<Value, OpError> {
    let req: ForgeReconcileRequest = deserialize(arguments)?;
    let execution = parse_execution_id(&req.execution_id)?;
    let reconcile_engine = Arc::clone(engine);
    let exports =
        tokio::task::spawn_blocking(move || reconcile_engine.reconcile_forge_exports(execution))
            .await
            .map_err(|error| OpError::engine(format!("the forge reconcile task failed: {error}")))?
            .map_err(executor_error_to_op_error)?
            .into_iter()
            .map(|export| ReconciledForgeExport {
                attempt_id: export.attempt_id.to_string(),
                stage_id: export.stage_id,
                state: export.state,
                intent: export.intent.map(|intent| ReconciledForgeIntent {
                    effect_index: intent.id.effect_index,
                    effect: intent.effect.as_str().to_owned(),
                    verdict: intent.verdict().map(|verdict| verdict.as_str().to_owned()),
                    unanswered_reads: intent.unanswered.as_ref().map_or(0, |reads| reads.count),
                    last_read_error: intent.unanswered.map(|reads| reads.last_error),
                    command_error: intent.command_error,
                }),
            })
            .collect();
    to_value(ForgeReconcileResponse {
        execution_id: req.execution_id,
        exports,
    })
}

/// The `discharge_stop` binding.
///
/// # Why the attribution is validated HERE as well as in the executor
///
/// A missing or blank `operator`/`assertion` is a malformed REQUEST the caller
/// can fix, so it is classified `usage` at the contract boundary where every
/// other shape error is. The executor refuses it independently —
/// `StopDischarge::from_provenance` is the constructor that can return `None` —
/// and both must hold. This one is not a substitute for that one; it is the
/// difference between an operator being told which field to fill in and being
/// told the node denied their request.
///
/// # The attribution is the principal the transport proved, when it proved one
///
/// Under a verified token ([`ApprovalPrincipal::Token`]) the `operator` must be the
/// token's own `issued_for`, the label its signature binds, both compared trimmed;
/// any other name is refused `usage`, so the durable record never names someone the
/// token was not issued for. A token whose label is blank names no one, and its
/// discharge is refused `usage` whatever `operator` says (`kata api-token mint`
/// mints no such token). On a face that proves no identity — a loopback listener with auth
/// disabled, or no principal at all — the `operator` is the caller's word, and the
/// record says so by what it is: an operator ASSERTION, `rests_on_a_proof: false`.
fn discharge_stop(
    engine: &Arc<WorkflowExecutor>,
    arguments: Value,
    principal: Option<&ApprovalPrincipal>,
) -> Result<Value, OpError> {
    let req: DischargeStopRequest = deserialize(arguments)?;
    let execution = parse_execution_id(&req.execution_id)?;
    let attempt = Ulid::from_string(req.attempt_id.trim()).map_err(|_| {
        OpError::usage(format!(
            "`discharge_stop` requires `attempt_id` as a ULID, copied from the `attempt_id` field \
             of the worker_stops evidence row: {} is not one",
            req.attempt_id
        ))
    })?;
    if req.lease_epoch < 0 {
        return Err(OpError::usage(
            "`discharge_stop` requires a non-negative `lease_epoch`, copied from the same \
             worker_stops evidence row as `attempt_id`",
        ));
    }
    let operator = non_blank(&req.operator).ok_or_else(|| {
        OpError::usage(
            "`discharge_stop` requires `operator`: the discharge is admissible ONLY because it is \
             attributed, and an unattributed one is indistinguishable from a machine observation \
             in the durable record",
        )
    })?;
    let assertion = non_blank(&req.assertion).ok_or_else(|| {
        OpError::usage(
            "`discharge_stop` requires a non-empty `assertion` stating what was established (e.g. \
             \"worker host terminated; PID 4711 is gone\"): a record saying only that an operator \
             did this tells the next reader nothing about what was checked",
        )
    })?;
    if let Some(ApprovalPrincipal::Token { issued_for }) = principal {
        // The same normal form as `operator`'s: a label is compared trimmed, so a
        // padded one is the label it pads, and a blank one names no one.
        let Some(label) = non_blank(issued_for) else {
            return Err(OpError::usage(
                "`discharge_stop` is attributed to the principal your token proves, and your \
                 token carries a blank `issued_for`, which names no one: discharge with a token \
                 minted with a non-blank `kata api-token mint --issued-for`",
            ));
        };
        if operator != label {
            return Err(OpError::usage(format!(
                "`discharge_stop` is attributed to the principal your token proves: `operator` \
                 must be `{label}`, the token's issued_for, not `{operator}`"
            )));
        }
    }

    let outcome = engine
        .discharge_worker_stop(
            execution,
            attempt,
            req.lease_epoch,
            &StopDischargeAssertion {
                operator,
                assertion,
            },
        )
        .map_err(executor_error_to_op_error)?;
    to_value(DischargeStopResponse {
        execution_id: req.execution_id,
        attempt_id: outcome.attempt_id.to_string(),
        lease_epoch: outcome.lease_epoch,
        discharged: outcome.discharged,
        // From the RECORD THAT STANDS, not from the request: on a re-submission
        // the first operator's attribution is the durable one, and echoing the
        // caller's own would tell a second operator their name landed when it
        // did not.
        operator: outcome.record.operator().unwrap_or_default().to_string(),
        provenance: outcome.record.provenance.as_str().to_string(),
        rests_on_a_proof: outcome.record.rests_on_a_proof(),
        assertion: outcome.record.assertion.clone(),
        outstanding_stops_remaining: outcome.outstanding_remaining,
    })
}

// --- shared helpers --------------------------------------------------------

/// A trimmed, non-empty copy of `value`, or `None`.
fn non_blank(value: &str) -> Option<String> {
    let trimmed = value.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

/// Deserialize the raw arguments into a typed request. A shape mismatch is a
/// caller/usage error (exit 2), never an engine failure.
fn deserialize<T: DeserializeOwned>(arguments: Value) -> Result<T, OpError> {
    serde_json::from_value(arguments)
        .map_err(|e| OpError::usage(format!("invalid arguments for operation: {e}")))
}

/// Serialize a typed response into the JSON payload carried as the envelope's
/// `data`. A serialization failure is an internal engine fault (exit 5).
fn to_value<T: Serialize>(resp: T) -> Result<Value, OpError> {
    serde_json::to_value(resp).map_err(|e| OpError::engine(format!("serializing response: {e}")))
}

/// Parse an execution id, mapping a malformed id to `not_found` (the addressed
/// execution does not exist) to match the REST route semantics.
fn parse_execution_id(id: &str) -> Result<Ulid, OpError> {
    Ulid::from_string(id).map_err(|_| OpError::not_found(format!("execution {id} not found")))
}

/// Resolve the single parked approval-gate assignment for an execution. Zero
/// gates is a not-found; more than one is a conflict the (assignment-free)
/// contract request cannot disambiguate.
fn resolve_parked_assignment(
    engine: &Arc<WorkflowExecutor>,
    execution_id: &str,
) -> Result<Ulid, OpError> {
    // The gate list PROPAGATES an unreadable plane rather than
    // degrading to empty, and this resolver keeps that polarity — an empty list here
    // becomes "no pending approval gate", which would tell the caller a durably
    // parked gate does not exist.
    let mut matching: Vec<String> = engine
        .pending_approvals()
        .map_err(|error| {
            OpError::engine(format!(
                "the deciding planes could not be read for execution {execution_id}'s approval \
                 gates: {error}"
            ))
        })?
        .into_iter()
        .filter(|pending| pending.execution_id == execution_id)
        .map(|pending| pending.assignment_id)
        .collect();
    match matching.len() {
        0 => Err(OpError::not_found(format!(
            "no pending approval gate for execution {execution_id}"
        ))),
        1 => {
            let assignment = matching.remove(0);
            Ulid::from_string(&assignment)
                .map_err(|_| OpError::engine(format!("malformed assignment id {assignment}")))
        }
        _ => Err(OpError::conflict(format!(
            "execution {execution_id} has multiple pending approval gates; \
             resolve them individually via the approvals list"
        ))),
    }
}

/// The wire status label for an execution status, matching the serde
/// snake_case representation the REST record uses.
fn status_label(status: &ExecutionStatus) -> String {
    match status {
        ExecutionStatus::Pending => "pending",
        ExecutionStatus::Running => "running",
        ExecutionStatus::Paused => "paused",
        ExecutionStatus::Completed => "completed",
        ExecutionStatus::Failed => "failed",
        ExecutionStatus::Cancelled => "cancelled",
    }
    .to_string()
}

/// The verifier rollup shared by the `Check` binding, computed identically to
/// the CLI/MCP local `check` binding so all three faces agree byte-for-byte.
struct VerifierSummary {
    status: VerifierStatus,
    passed: bool,
    error_count: usize,
    warning_count: usize,
    info_count: usize,
}

fn summarize_verifier(report: &VerifierReport, deny_warnings: bool) -> VerifierSummary {
    let mut error_count = 0;
    let mut warning_count = 0;
    let mut info_count = 0;
    for diagnostic in &report.diagnostics {
        match diagnostic.severity {
            VerifierSeverity::Error => error_count += 1,
            VerifierSeverity::Warning => warning_count += 1,
            VerifierSeverity::Info => info_count += 1,
        }
    }
    let failure = report.status == VerifierStatus::Error
        || (deny_warnings && report.status == VerifierStatus::Warn);
    VerifierSummary {
        status: report.status,
        passed: !failure,
        error_count,
        warning_count,
        info_count,
    }
}

/// Map an [`ExecutorError`] onto a machine-classified [`OpError`]. This is the
/// single classification every face shares — the REST `/ops` route, and the MCP
/// engine binding, `kata run discharge-stop` and `kata run forge-reconcile` that
/// call it, all surface the
/// identical code, so an
/// agent driver never has to parse prose. The mapping mirrors the status codes
/// the dedicated REST handlers return (400→usage, 404→not_found,
/// 409/412→conflict, 500→engine, 503→capacity).
fn executor_error_to_op_error(err: ExecutorError) -> OpError {
    match err {
        ExecutorError::ExecutionNotFound(_) | ExecutorError::HumanRequestNotFound { .. } => {
            OpError::not_found(err.to_string())
        }
        ExecutorError::InvalidDefinition(_)
        | ExecutorError::UnsupportedAgent(_)
        | ExecutorError::InvalidParams { .. }
        | ExecutorError::InvalidTarget(_)
        | ExecutorError::TargetUnresolved(_)
        | ExecutorError::ExternalInputChannelNotFound { .. } => OpError::usage(err.to_string()),
        ExecutorError::PolicyDenied(_)
        | ExecutorError::InputRequestConflict(_)
        | ExecutorError::TargetConflict(_) => OpError::conflict(err.to_string()),
        ExecutorError::ApprovalFailed { kind, .. } => match kind {
            ApprovalFailure::UnknownAssignment => OpError::not_found(err.to_string()),
            ApprovalFailure::Conflict => OpError::conflict(err.to_string()),
            ApprovalFailure::Internal => OpError::engine(err.to_string()),
        },
        ExecutorError::WorktreeIsolation { kind, .. } => match kind {
            WorktreeFailure::Missing => OpError::not_found(err.to_string()),
            WorktreeFailure::Unavailable => OpError::capacity(err.to_string()),
            WorktreeFailure::Internal => OpError::engine(err.to_string()),
        },
        ExecutorError::AdmissionClosed
        | ExecutorError::ActiveExecutionCapacity(_)
        | ExecutorError::NoWorkers
        | ExecutorError::EvalChildNotWired
        | ExecutorError::WorkerCapacityUnavailable(_) => OpError::capacity(err.to_string()),
        ExecutorError::RunnerBuildFailed(_) | ExecutorError::DurabilityFailed(_) => {
            OpError::engine(err.to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kata_op_contract::OpErrorCode;

    /// Every approval and worktree failure kind reads the same class on the op
    /// face and the REST face, whatever its detail says: the detail is prose and
    /// a kind is never read back out of it. Each detail below is the message
    /// form the OTHER kind's prose triage once keyed on.
    #[test]
    fn approval_and_worktree_kinds_agree_on_every_face_whatever_the_detail() {
        use axum::response::IntoResponse as _;

        let approvals = [
            (
                ApprovalFailure::UnknownAssignment,
                "belongs to execution",
                OpErrorCode::NotFound,
                404,
            ),
            (
                ApprovalFailure::Conflict,
                "unknown assignment",
                OpErrorCode::Conflict,
                409,
            ),
            (
                ApprovalFailure::Internal,
                "approval_already_decided: attempt 01H",
                OpErrorCode::Engine,
                500,
            ),
        ];
        let worktrees = [
            (
                WorktreeFailure::Missing,
                "no workspace provider",
                OpErrorCode::NotFound,
                404,
            ),
            (
                WorktreeFailure::Unavailable,
                "does not exist",
                OpErrorCode::Capacity,
                503,
            ),
            (
                WorktreeFailure::Internal,
                "no worktree registered",
                OpErrorCode::Engine,
                500,
            ),
        ];
        let faces = |make: &dyn Fn() -> ExecutorError, code: OpErrorCode, status: u16| {
            let shown = format!("{:?}", make());
            let op = executor_error_to_op_error(make());
            assert_eq!(op.code, code, "{shown}");
            assert_eq!(op.message, make().to_string(), "{shown}");
            assert_eq!(make().into_response().status().as_u16(), status, "{shown}");
        };
        for (kind, detail, code, status) in approvals {
            faces(&|| ExecutorError::approval(kind, detail), code, status);
        }
        for (kind, detail, code, status) in worktrees {
            faces(&|| ExecutorError::worktree(kind, detail), code, status);
        }
    }

    /// The deciding doors' refusal tokens are a conflict EXACTLY when the token
    /// leads a `Validation` error's text; another class, another token, or the
    /// token anywhere else is an engine failure.
    #[test]
    fn a_deciding_door_refusal_is_a_conflict_only_when_its_token_leads() {
        use kata_core::operational::{APPROVAL_ALREADY_DECIDED, APPROVAL_GATE_NOT_PARKED};
        use kata_types::error::KataError;

        let kind = |error: KataError| match crate::executor::approval_door_error(error) {
            ExecutorError::ApprovalFailed { kind, .. } => kind,
            other => panic!("not an approval failure: {other:?}"),
        };
        for code in [APPROVAL_ALREADY_DECIDED, APPROVAL_GATE_NOT_PARKED] {
            assert_eq!(
                kind(KataError::Validation(format!("{code}: attempt 01H"))),
                ApprovalFailure::Conflict
            );
            for outside in [
                KataError::Validation(format!("dispatcher: {code}: attempt 01H")),
                KataError::Validation(format!("{code} without its colon")),
                KataError::Internal(format!("{code}: attempt 01H")),
            ] {
                let shown = format!("{outside:?}");
                assert_eq!(kind(outside), ApprovalFailure::Internal, "{shown}");
            }
        }
        assert_eq!(
            kind(KataError::Validation(
                "approval_execution_not_running: attempt 01H".to_owned()
            )),
            ApprovalFailure::Internal
        );
    }

    #[test]
    fn status_label_matches_serde_representation() {
        for status in [
            ExecutionStatus::Pending,
            ExecutionStatus::Running,
            ExecutionStatus::Paused,
            ExecutionStatus::Completed,
            ExecutionStatus::Failed,
            ExecutionStatus::Cancelled,
        ] {
            let via_serde = serde_json::to_value(&status).unwrap();
            assert_eq!(via_serde.as_str().unwrap(), status_label(&status));
        }
    }

    #[test]
    fn executor_errors_map_to_deterministic_codes() {
        let cases = [
            (ExecutorError::EvalChildNotWired, OpErrorCode::Capacity),
            (
                ExecutorError::ExecutionNotFound("x".into()),
                OpErrorCode::NotFound,
            ),
            (
                ExecutorError::InvalidDefinition("x".into()),
                OpErrorCode::Usage,
            ),
            (
                ExecutorError::PolicyDenied("x".into()),
                OpErrorCode::Conflict,
            ),
            (ExecutorError::NoWorkers, OpErrorCode::Capacity),
            (
                ExecutorError::WorkerCapacityUnavailable("x".into()),
                OpErrorCode::Capacity,
            ),
        ];
        for (err, expected) in cases {
            assert_eq!(
                executor_error_to_op_error(err).code,
                expected,
                "unexpected code",
            );
        }
    }

    /// An operator promote refused `target_trunk_renamed` or
    /// `target_trunk_raced` by the landing ladder is a CONFLICT on every face
    /// that carries it — the op/MCP/CLI code and the REST status — with the code
    /// in the message; a provider failure that is not exactly one of those
    /// refusals keeps the worktree triage. The refused set of
    /// `WorkflowExecutor::operator_promote_error`, case by case.
    #[test]
    fn a_trunk_renamed_or_raced_promote_refusal_is_a_conflict_on_every_face() {
        use axum::response::IntoResponse as _;
        use kata_types::error::KataError;
        use kata_types::target::{TARGET_NOT_LANDABLE, TARGET_TRUNK_RACED, TARGET_TRUNK_RENAMED};

        for code in [TARGET_TRUNK_RENAMED, TARGET_TRUNK_RACED] {
            let refused = WorkflowExecutor::operator_promote_error(KataError::Validation(format!(
                "{code}: execution 01H's trunk `main` moved; nothing lands"
            )));
            assert!(
                matches!(&refused, ExecutorError::TargetConflict(refusal)
                    if refusal.code() == code),
                "{refused:?}"
            );
            let message = refused.to_string();
            assert!(
                message.contains(&format!("{code}: execution 01H's trunk")),
                "the face's message carries the code and the detail: {message}"
            );
            assert_eq!(refused.into_response().status().as_u16(), 409);
            let op = executor_error_to_op_error(WorkflowExecutor::operator_promote_error(
                KataError::Validation(format!("{code}: `main`")),
            ));
            assert_eq!(op.code, OpErrorCode::Conflict);
            assert!(op.message.contains(code), "{}", op.message);

            // Outside the refused set: the code not leading the message, the
            // code without its `:`, and the code on another error class.
            for other in [
                KataError::Validation(format!("promote failed: {code}: x")),
                KataError::Validation(format!("{code} without a colon")),
                KataError::Internal(format!("{code}: x")),
            ] {
                let shown = format!("{other:?}");
                assert!(
                    matches!(
                        WorkflowExecutor::operator_promote_error(other),
                        ExecutorError::WorktreeIsolation {
                            kind: WorktreeFailure::Internal,
                            ..
                        }
                    ),
                    "{shown} is not the landing ladder's refusal"
                );
            }
        }
        // Another `target_*` code is not a landing conflict either.
        assert!(matches!(
            WorkflowExecutor::operator_promote_error(KataError::Validation(format!(
                "{TARGET_NOT_LANDABLE}: x"
            ))),
            ExecutorError::WorktreeIsolation {
                kind: WorktreeFailure::Internal,
                ..
            }
        ));
    }
}
