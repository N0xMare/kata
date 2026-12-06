//! Typed response struct per class-A operation.
//!
//! Minimal + owned. The api/client MAY convert their richer projection types (e.g.
//! `kata_client::operator_projection::ExecutionExplainSummary`) into these owned structs. A
//! face envelopes only these (`crate::OpResponse`); a richer document of its own — the
//! CLI's `kata workflows check`, `kata explain`, `kata usage` — is emitted bare, never
//! tagged with an operation it is not the response of.

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Default cap on the number of executions [`ListResponse`] returns when the
/// request omits `limit`.
pub const DEFAULT_LIST_LIMIT: u32 = 20;

/// Response for `Operation::Author`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AuthorResponse {
    /// The config path that was created (or would be, under `print`).
    pub config: String,
    /// Whether a file was written (`false` under `print`).
    pub created: bool,
}

/// One structured diagnostic emitted by `Operation::Check` (Starlark parse/eval
/// failure or static verifier finding).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CheckDiagnostic {
    /// Severity label (`error` / `warning` / `info`).
    pub severity: String,
    /// Stable diagnostic code when available (e.g. `V001`, `parse`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    /// Stage name the diagnostic pertains to, if stage-scoped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage: Option<String>,
    /// 1-based source line number when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
    /// Concise actionable diagnostic message.
    pub message: String,
    /// Suggested remediation, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

/// Response for `Operation::Check`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CheckResponse {
    /// Workflow name.
    pub name: String,
    /// Whether the checked program passed the verifier (respecting
    /// `deny_warnings`).
    pub passed: bool,
    /// Verifier status label (`pass` / `warn` / `error`).
    pub status: String,
    /// Verifier error-diagnostic count.
    pub error_count: usize,
    /// Verifier warning-diagnostic count.
    pub warning_count: usize,
    /// Verifier info-diagnostic count.
    pub info_count: usize,
    /// Structured error/warning diagnostics for single-turn debugging.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<CheckDiagnostic>,
    /// The node-dependent fact classes this check DEFERRED — exactly the
    /// classes it did not judge: `agents` (`[agents]` declarations, credential
    /// pairings), `ceilings` (`[node] *_ceiling`) and `egress` (`[node]
    /// egress_allow`) when the process installed no node (`kata check` on a host
    /// with no booted node), `environment` (the bound environment's `PATH`
    /// programs) when it bound none — all judged at admission instead. Empty on
    /// a booted node.
    #[serde(default)]
    pub deferred_node_facts: Vec<String>,
    /// What each capsule-running stage's network will be on this node: one row
    /// per capsule a stage can run — a shell stage's one, an agent stage's
    /// primary then every fallback panel member, each naming its `agent`. Empty
    /// when the check ran
    /// with no node installed (see [`Self::deferred_node_facts`]), and for
    /// `all = true`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capsule_networks: Vec<StageCapsuleNetwork>,
}

/// One stage's capsule network, as the `check` and `observe` operations state
/// it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct StageCapsuleNetwork {
    /// The stage.
    pub stage: String,
    /// On a `check` row of an agent stage, the agent label the capsule runs
    /// under — the primary or a fallback panel member, each stated on its own
    /// row. Absent on a shell stage's row and on every `observe` row (which
    /// states each DECLARED capsule's own network, whichever member it ran).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    /// `offline`, or `egress` (authored `net = "host"`).
    pub posture: String,
    /// The exact `host:port` authorities the capsule may reach; empty for
    /// `offline`.
    pub allowlist: Vec<String>,
}

/// Response for `Operation::Run`.
///
/// `terminal` and `wait_timed_out` are what make a bounded
/// [`crate::requests::RunRequest::wait`] answerable WITHOUT string-matching
/// `status`. A wait that expires is reported here — a successful submission
/// whose observation was cut short — and never as an
/// [`crate::OpError`], which carries no data and would throw away the
/// `execution_id` the caller needs to resume.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RunResponse {
    /// The submitted execution's id.
    pub execution_id: String,
    /// The execution status at return time.
    pub status: String,
    /// Whether `status` is a terminal state. Same word, same meaning as
    /// [`ObserveResponse::terminal`] — an agent reading both responses must not
    /// have to learn two vocabularies for one concept. Always `false` for a
    /// non-waiting run that has not yet been scheduled.
    pub terminal: bool,
    /// `true` ONLY when `wait` was requested and the bound elapsed with the
    /// execution still non-terminal. Never `true` for a run submitted without
    /// `wait`, and never `true` alongside `terminal: true`.
    pub wait_timed_out: bool,
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_false(v: &bool) -> bool {
    !*v
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

/// Response for `Operation::Observe`.
///
/// Projects the engine's rich `ExecutionRecord` so a failed run's
/// response carries enough to DEBUG it (current/last stage, failure reason,
/// stage outputs, wave/iteration, terminal detail) rather than just a status
/// enum. No new engine state is invented here — every field is a projection of
/// data the executor already reconstructs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ObserveResponse {
    /// Execution id.
    pub execution_id: String,
    /// Workflow name.
    pub workflow_name: String,
    /// Execution status label.
    pub status: String,
    /// Whether the execution has reached a terminal state.
    pub terminal: bool,
    /// Whether the execution currently holds a durable stage-boundary pause latch.
    #[serde(default, skip_serializing_if = "is_false")]
    pub paused: bool,
    /// Operator/agent reason attached to an active pause latch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pause_reason: Option<String>,
    /// Name of the stage currently dispatched/running, if any. `None` once
    /// the execution is terminal or before any stage has been observed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_stage: Option<String>,
    /// Name of the most-recently-active stage observed for this execution
    /// (running or terminal), derived from the agent-invocation graph.
    /// `None` when no stage activity has been recorded yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_stage: Option<String>,
    /// The execution-level failure message on a failed run. `None` on
    /// success or while running.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_reason: Option<String>,
    /// Stage names whose outputs are available (always populated even under
    /// `compact = true` so callers know which stages can be inspected via
    /// `stage_output`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub completed_stages: Vec<String>,
    /// Stage outputs recorded so far, keyed by stage name. Populated on a
    /// successful terminal execution unless `compact = true` was requested;
    /// empty on failure or while running.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub stage_outputs: BTreeMap<String, serde_json::Value>,
    /// Pending human-approval gate stage names blocking this execution, if any.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending_approvals: Vec<String>,
    /// Known cumulative spend in micro-USD (lower bound when unmetered stages exist).
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub running_cost_micro_usd: u64,
    /// Elapsed milliseconds from start (or submit) to finish (or now).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub elapsed_ms: Option<u64>,
    /// The wave id of the latest recorded controller decision, when this
    /// execution is part of an autonomous factory sequence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wave: Option<String>,
    /// Retry/resume iteration of the last-active stage (0 for a stage's first
    /// attempt), when a stage has been observed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iteration: Option<u32>,
    /// A short human-readable summary of the terminal outcome. `None` while
    /// the execution is still pending/running.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal_detail: Option<String>,
    /// The network each capsule this execution declared was given, read off
    /// the declared capsule, one row per distinct (stage, network). Empty until
    /// a capsule is declared.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capsule_networks: Vec<StageCapsuleNetwork>,
    /// One row per stage, ordered by stage id (the compiled program keeps no
    /// declaration order), each declared stage followed by the runtime child
    /// stages (`<base>#child-…`) run under it; a child whose base is no
    /// declared stage comes last. Each row reports the stage's latest attempt.
    /// Populated even under `compact = true`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stages: Vec<StageSummary>,
    /// The ref the execution's candidate commit is parked under, once parked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parked_ref: Option<String>,
    /// The execution's candidate commit: the parked candidate when parked,
    /// else the root work tree's candidate (or committed) commit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate_commit: Option<String>,
    /// Paths the candidate commit changes against the execution's base commit,
    /// capped. Computed only once the execution is terminal, paused or awaiting
    /// approval — empty while it is actively running.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub changed_files: Vec<String>,
    /// Bounded in-memory progress of the attempt currently in flight. Absent
    /// once terminal, when the stage's `progress_visibility` is `off`, or when
    /// no progress frame has arrived since this node started.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub live_progress: Option<LiveStageProgress>,
    /// A deterministic compact fingerprint over `(status, paused,
    /// pending_approvals, stages:(id, status, iteration))`: equal across two
    /// observes exactly when none of those moved, so a polling caller compares
    /// it rather than diffing the whole response.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_cursor: Option<String>,
}

/// Token counts and cost one stage's latest attempt reported.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct StageTokenUsage {
    /// Input tokens.
    pub input: u64,
    /// Output tokens.
    pub output: u64,
    /// Prompt-cache read tokens.
    pub cache_read: u64,
    /// Prompt-cache write tokens.
    pub cache_write: u64,
    /// Cost in micro-USD, when a price was known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost_micro_usd: Option<u64>,
    /// `"authoritative" | "estimated" | "unavailable"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost_quality: Option<String>,
}

/// One stage's row in [`ObserveResponse::stages`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct StageSummary {
    /// Stage id.
    pub id: String,
    /// `"pending" | "running" | "awaiting_approval" | "completed" | "failed" |
    /// "cancelled" | "skipped"`.
    pub status: String,
    /// Loop iteration of the latest attempt (0 outside every loop).
    pub iteration: u32,
    /// Milliseconds from the latest attempt's start (or dispatch) to its finish
    /// (or now).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub elapsed_ms: Option<u64>,
    /// `exit_code` read off the latest attempt's accepted output, never
    /// inferred from failure prose.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    /// Token usage of the latest attempt, from its accepted output or, for a
    /// failed/cancelled stage that billed, its terminal charge.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_usage: Option<StageTokenUsage>,
}

/// Bounded in-memory progress of the attempt currently in flight.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LiveStageProgress {
    /// Stage id the attempt runs.
    pub stage_id: String,
    /// The attempt's id.
    pub attempt_id: String,
    /// Highest progress byte offset seen.
    pub byte_offset: u64,
    /// Bytes the worker reported dropping.
    pub dropped: u64,
    /// Milliseconds since the latest progress frame.
    pub last_event_age_ms: u64,
    /// The most recent non-empty previews, oldest first (each bounded).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recent_previews: Vec<String>,
}

/// Response for `Operation::Pause`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PauseResponse {
    /// Execution id paused.
    pub execution_id: String,
    /// `true` once the execution holds a durable pause latch.
    pub paused: bool,
    /// `true` if the execution was already paused prior to this call.
    pub already_paused: bool,
}

/// Response for `Operation::Resume`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ResumeResponse {
    /// Execution id resumed.
    pub execution_id: String,
    /// `true` if an active pause latch was cleared (`false` if already running).
    pub resumed: bool,
}

/// Response for `Operation::StageOutput`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct StageOutputResponse {
    /// Execution id.
    pub execution_id: String,
    /// Stage name inspected.
    pub stage: String,
    /// Stage outcome status (`completed` / `failed` / `running` / `not_ready`).
    pub status: String,
    /// `true` when `output` was tail-truncated to `tail_bytes`.
    pub truncated: bool,
    /// Total byte length of the full serialized stage output before truncation.
    pub total_bytes: usize,
    /// Serialized stage output (or tail slice when `truncated == true`).
    pub output: String,
}

/// Response for `Operation::CandidateDiff`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CandidateDiffResponse {
    /// Execution id.
    pub execution_id: String,
    /// The commit the candidate is diffed against.
    pub base_commit: String,
    /// The candidate commit.
    pub head_commit: String,
    /// The ref the candidate is parked at, once parked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parked_ref: Option<String>,
    /// Changed paths under the requested path, sorted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub changed_files: Vec<String>,
    /// Unified diff, cut at a whole line when `truncated`.
    pub diff: String,
    /// The diff exceeded `max_bytes`.
    pub truncated: bool,
    /// Byte length of the whole diff; absent when `truncated` (it is never read past the bound).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_bytes: Option<usize>,
}

/// Compact summary of one connected worker for [`ClusterStatusResponse`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WorkerBrief {
    /// Worker identifier.
    pub worker_id: String,
    /// Transport / provider label (e.g. `remote_ws`, `local_socket`, `in_process`).
    pub transport: String,
    /// Sorted worker capability labels (e.g. `agent:shell`, `isolation:oci`, `isolation:microvm`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<String>,
    /// Whether the worker's heartbeat is live.
    pub alive: bool,
    /// Currently executing assignments on this worker.
    pub active_assignments: u32,
    /// Concurrent-assignment capacity the worker was registered with (`>= 1`).
    /// `active_assignments` may exceed it: placement never refuses a saturated
    /// worker.
    pub slots: u32,
}

/// Response for `Operation::ClusterStatus`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ClusterStatusResponse {
    /// Number of non-terminal running/pending executions.
    pub active_executions: usize,
    /// Number of currently paused executions.
    pub paused_executions: usize,
    /// Number of pending human-approval gates across all executions.
    pub pending_approvals: usize,
    /// Total registered workers.
    pub workers_total: usize,
    /// Live workers with active heartbeats.
    pub workers_alive: usize,
    /// Sum of `slots` over live workers.
    pub slots_total: u32,
    /// Sum over live workers of their slots not taken by an in-flight
    /// assignment (`slots - active_assignments`, floored at zero per worker).
    pub slots_available: u32,
    /// Per-worker brief summaries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub workers: Vec<WorkerBrief>,
    /// Workflow names currently available in the node's library.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub workflows: Vec<String>,
}

/// One row of `Operation::List`'s enumeration — enough for an agent that lost
/// its `execution_id` to re-acquire it (id, status, workflow name, started).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ExecutionSummary {
    /// Execution id.
    pub execution_id: String,
    /// Workflow name.
    pub workflow_name: String,
    /// Execution status label.
    pub status: String,
    /// Milliseconds since UNIX epoch the execution was submitted.
    pub submitted_at_ms: u64,
}

/// Response for `Operation::List`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ListResponse {
    /// Recent executions, most-recently-submitted first, capped at the
    /// request's `limit` (or [`DEFAULT_LIST_LIMIT`]).
    pub executions: Vec<ExecutionSummary>,
}

/// Response for `Operation::Wait`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WaitResponse {
    /// Whether the bound elapsed before any watched execution woke the wait.
    pub timed_out: bool,
    /// The watched executions that woke the wait, in request order; empty on timeout.
    pub woken_ids: Vec<String>,
    /// A compact observe snapshot of every watched execution, in request order.
    pub executions: Vec<ObserveResponse>,
}

/// Response for `Operation::Approve`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ApproveResponse {
    /// Execution id whose gate was approved.
    pub execution_id: String,
    /// Whether the approval was applied.
    pub approved: bool,
}

/// Response for `Operation::Reject`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RejectResponse {
    /// Execution id whose gate was rejected.
    pub execution_id: String,
    /// Whether the rejection was applied.
    pub rejected: bool,
}

/// Response for `Operation::Cancel`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CancelResponse {
    /// Execution id the stop was asked for.
    pub execution_id: String,
    /// Whether at least one live attempt's worker was ASKED to stop.
    ///
    /// The field is deliberately not named `cancelled`. `true` means a stop frame reached a
    /// transport; it does NOT mean any work ended, and an operator who reads it as "cancelled" will
    /// believe a stage stopped while it is still running and still spending. Whether it actually
    /// stopped is the worker's own attempt-terminal frame, projected at
    /// `ExecutionRecord.evidence.worker_stops[].awaiting_worker_acknowledgement` and readable
    /// through the `observe` operation.
    ///
    /// `false` means there was nothing live to ask — a terminal execution, or one
    /// whose attempts hold no placement.
    pub stop_requested: bool,
}

/// Response for `Operation::Promote`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PromoteResponse {
    /// Execution id whose candidate was promoted.
    pub execution_id: String,
    /// Whether the promotion was applied.
    pub promoted: bool,
}

/// Response for `Operation::ForgeReconcile`: each pending export as the
/// reconcile left it, read back from the store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ForgeReconcileResponse {
    /// Execution id whose exports were reconciled.
    pub execution_id: String,
    /// Every `forge_export` that was pending, in claim order.
    pub exports: Vec<ReconciledForgeExport>,
}

/// One `forge_export` as `Operation::ForgeReconcile` left it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ReconciledForgeExport {
    /// The export's attempt.
    pub attempt_id: String,
    /// Its stage.
    pub stage_id: String,
    /// The attempt's state afterwards: `pending` while an intent stays open,
    /// else how it resolved (`completed`, `failed`, `cancelled`).
    pub state: String,
    /// The attempt's last intent, as recorded; `None` when it recorded none.
    pub intent: Option<ReconciledForgeIntent>,
}

/// A forge intent as recorded, for `Operation::ForgeReconcile`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ReconciledForgeIntent {
    /// The effect's index within its attempt (the marker's `<index>`).
    pub effect_index: i64,
    /// `push` or `pull_request`.
    pub effect: String,
    /// `performed`, `not_performed` or `unclassified`; `None` while open.
    pub verdict: Option<String>,
    /// The observer's reads the remote left unanswered.
    pub unanswered_reads: u32,
    /// What the last unanswered read failed with.
    pub last_read_error: Option<String>,
    /// The error the effect's own command returned, if it returned one.
    pub command_error: Option<String>,
}

/// Response for `Operation::DischargeStop`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DischargeStopResponse {
    /// Execution id whose stop was addressed.
    pub execution_id: String,
    /// The attempt the discharged stop was addressed to.
    pub attempt_id: String,
    /// The generation the discharged stop was addressed to.
    pub lease_epoch: i64,
    /// Whether this call performed the discharge. `false` means it was already
    /// discharged by a BYTE-IDENTICAL earlier assertion — an operator surface's
    /// ordinary double-click, reported rather than hidden. A discharge already
    /// made by the WORKER is a refusal, not this.
    pub discharged: bool,
    /// Who asserted it, echoed back so the caller sees the attribution that
    /// actually landed (which on a re-submission is the FIRST one).
    pub operator: String,
    /// How the discharge was determined. Always `operator_asserted` — see
    /// `DischargeStopRequest` for why there is no probe mode.
    pub provenance: String,
    /// Whether the discharge rests on a machine PROOF. Always `false`, and carried
    /// explicitly rather than assumed: a consumer that re-derived it could invent
    /// its own reading, and the wrong reading here presents a human's judgement as
    /// the engine's confirmation.
    pub rests_on_a_proof: bool,
    /// The operator's own words, echoed from the durable record.
    pub assertion: String,
    /// How many of this execution's stops remain outstanding AFTER the discharge.
    ///
    /// The number the operator actually came for: it is what still refuses their
    /// `park`, and reporting it here saves attempting a destructive operation to
    /// find out. Zero does NOT by itself authorize parking — the predicate also
    /// requires every attempt to have settled.
    pub outstanding_stops_remaining: usize,
}
