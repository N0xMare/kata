/**
 * GENERATED FILE — DO NOT EDIT BY HAND.
 *
 * Source of truth: `sdk/schema/kata-api.openapi.json` (exported by `kata-client`).
 * Regenerate via:  `python3 -B scripts/generate-sdks.py`
 * Verify parity:   `python3 -B scripts/generate-sdks.py --check`
 */

export const OPENAPI_VERSION = "3.1.0" as const;
export const KATA_API_VERSION = "0.0.3" as const;
export const KATA_API_SCHEMA_VERSION = 1 as const;

/** Error body emitted by REST endpoints on 4xx/5xx responses. */
export interface ApiErrorBody {
  detail?: string | null;
  error: string;
  head?: number | null;
  since?: number | null;
  unknown?: string[] | null;
  valid_values?: string[] | null;
}

/** Request body for `POST /api/v1/executions/{id}/approve`. */
export interface ApproveExecutionRequest {
  assignment_id: string;
  guidance?: string | null;
}

/** Response body of `POST /api/v1/executions/{id}/approve`. */
export interface ApproveExecutionResponse {
  guidance_bytes?: number | null;
  guidance_digest?: string | null;
  status: string;
  steering_seq?: number | null;
}

/** Request body for `POST /api/v1/approvals/{gate_id}/approve`. */
export interface ApproveGateRequest {
  guidance?: string | null;
}

/** Response body of `POST /api/v1/approvals/{gate_id}/approve`. */
export interface ApproveGateResponse {
  assignment_id: string;
  execution_id: string;
  guidance_bytes?: number | null;
  guidance_digest?: string | null;
  status: string;
  steering_seq?: number | null;
}

/** Tagged assignment lifecycle status carried inside SSE `LedgerEvent` frames. */
export type AssignmentStatus =
  | {
    kind: "pending";
  }
  | {
    kind: "awaiting_approval";
    reason: string;
    worker_id?: string | null;
  }
  | {
    child_execution_id: string;
    kind: "awaiting_child_completion";
    reason: string;
  }
  | {
    kind: "dispatched";
    worker_id: string;
  }
  | {
    kind: "running";
    worker_id: string;
  }
  | {
    kind: "completed";
    worker_id?: string | null;
  }
  | {
    kind: "failed";
    reason: string;
    worker_id?: string | null;
  }
  | {
    kind: "cancelled";
    reason: string;
    worker_id?: string | null;
  }
  | {
    kind: "orphaned";
    prev_worker?: string | null;
    reason: string;
  }
  | {
    kind: "stalled";
    last_heartbeat_at_ms: number;
    stalled_for_secs: number;
    worker_id: string;
  };

/** One durable audit row returned by `GET /api/v1/audit`. */
export interface AuditEntry {
  /** Unix epoch timestamp in milliseconds when the event was recorded. */
  at_ms: number;
  /** High-level authorization/mutation decision (`allow` or `deny`). */
  decision: string;
  /** Bounded diagnostic detail (`<= 512` UTF-8 bytes; never bearer tokens or bodies). */
  detail: string;
  /** HTTP method (`GET`, `POST`, `PUT`, `DELETE`, ...). */
  method: string;
  /** Verified principal label (or `"anonymous"` / `"invalid-token"` / `"local"`). */
  principal: string;
  /** Matched Axum route template (never raw query strings or secrets). */
  route_template: string;
  /** Scope tier associated with the request (`viewer`, `submitter`, `operator`, `admin`, or `none`). */
  scope: string;
  /** Monotonically increasing audit sequence number. */
  seq: number;
  /** HTTP response status code. */
  status_code: number;
  /** Optional target execution or resource identifier. */
  target_id?: string | null;
}

/** Optional request body for `POST /api/v1/executions/{id}/cancel`. */
export interface CancelExecutionRequest {
  reason?: string | null;
}

/** Response body of `POST /api/v1/executions/{id}/cancel`. */
export interface CancelExecutionResponse {
  assignments_asked_to_stop: number;
  child_executions_cancelled: number;
  main_side_settled: number;
  status: string;
}

/** Capsule network posture (`offline` or `egress` with exact allowlist). */
export type CapsuleNetworkPosture =
  | {
    posture: "offline";
  }
  | {
    allowlist: string[];
    posture: "egress";
  };

/** One structured diagnostic emitted by `Operation::Check` (Starlark parse/eval failure or static verifier finding). */
export interface CheckDiagnostic {
  /** Stable diagnostic code when available (e.g. `V001`, `parse`). */
  code?: string | null;
  /** Suggested remediation, if available. */
  hint?: string | null;
  /** 1-based source line number when available. */
  line?: number | null;
  /** Concise actionable diagnostic message. */
  message: string;
  /** Severity label (`error` / `warning` / `info`). */
  severity: string;
  /** Stage name the diagnostic pertains to, if stage-scoped. */
  stage?: string | null;
}

/** Operation envelope returned by `POST /api/v1/ops/check`. */
export interface CheckOpEnvelope {
  data?: CheckResponse | null;
  error?: OpError | null;
  ok: boolean;
  op: string;
  schema_version: number;
}

/** `Operation::Check` — compile + check a workflow into the checked IR. */
export interface CheckRequest {
  /** Check every effective workflow in the layered library. Served on the caller's machine (the CLI, `kata mcp`); the REST face refuses it `usage`. */
  all?: boolean;
  /** Treat verifier warnings as a failure. */
  deny_warnings?: boolean;
  /** Canonical self-verifying `SourceBundle` JSON payload compiled inside the server's confined evaluation child (zero server-side filesystem reads). */
  source_bundle?: unknown;
  /** Workflow library name or path to a `.star` workflow. Resolved on the caller's workstation (CLI, `kata mcp`); `kata mcp` packs a named library entry into `source_bundle` before calling `POST /api/v1/ops/check`. `None` with `all == true` checks every effective local library workflow. */
  workflow?: string | null;
}

/** Response for `Operation::Check`. */
export interface CheckResponse {
  /** What each capsule-running stage's network will be on this node: one row per capsule a stage can run — a shell stage's one, an agent stage's primary then every fallback panel member, each naming its `agent`. Empty when the check ran with no node installed (see [`Self::deferred_node_facts`]), and for `all = true`. */
  capsule_networks?: StageCapsuleNetwork[];
  /** The node-dependent fact classes this check DEFERRED — exactly the classes it did not judge: `agents` (`[agents]` declarations, credential pairings), `ceilings` (`[node] *_ceiling`) and `egress` (`[node] egress_allow`) when the process installed no node (`kata check` on a host with no booted node), `environment` (the bound environment's `PATH` programs) when it bound none — all judged at admission instead. Empty on a booted node. */
  deferred_node_facts?: string[];
  /** Structured error/warning diagnostics for single-turn debugging. */
  diagnostics?: CheckDiagnostic[];
  /** Verifier error-diagnostic count. */
  error_count: number;
  /** Verifier info-diagnostic count. */
  info_count: number;
  /** Workflow name. */
  name: string;
  /** Whether the checked program passed the verifier (respecting `deny_warnings`). */
  passed: boolean;
  /** Verifier status label (`pass` / `warn` / `error`). */
  status: string;
  /** Verifier warning-diagnostic count. */
  warning_count: number;
}

/** One chronological entry in `GET /api/v1/executions/{id}/timeline`. */
export interface CockpitTimelineEvent {
  at_ms: number;
  attempt_id?: string | null;
  detail?: string | null;
  kind: string;
  model?: string | null;
  seq?: number | null;
  stage?: string | null;
  state?: string | null;
  status?: string | null;
  tool_call_id?: string | null;
}

/** Containment policy section of `GET /api/v1/deployment/facts`. */
export interface ContainmentConfig {
  require_contained_model_stages: boolean;
}

/** Request body for `POST /api/v1/executions`. */
export interface CreateExecutionRequest {
  external_inputs?: ExternalInputAppendRequest[];
  params?: Record<string, unknown>;
  source_bundle: SourceBundle;
  target?: string | null;
}

/** Response body of `POST /api/v1/executions` (`202 Accepted`). */
export interface CreateExecutionResponse {
  id: string;
  status: string;
}

/** Self-verifying deployment facts snapshot served by `GET /api/v1/deployment/facts`. */
export interface DeploymentFactsDocument {
  agents: Record<string, unknown>;
  budget_ceilings: NodeBudgetCeilings;
  containment: ContainmentConfig;
  digest: string;
  egress_allow: EgressAuthority[];
  environment_programs?: string[] | null;
  profile_ceilings?: Record<string, ProfileResourceCeiling>;
  schema_version: number;
}

/** Exact `host:port` egress authority in `GET /api/v1/deployment/facts`. */
export interface EgressAuthority {
  host: string;
  port: number;
}

/** One durable row from `gateway_budget_scopes`, projected for operators. */
export interface EscrowScopeSnapshot {
  ceiling_microdollars?: number | null;
  frozen_reason?: string | null;
  remaining_microdollars?: number | null;
  reserved_microdollars?: number;
  scope_id: string;
  settled_microdollars?: number;
  token_ceiling?: number | null;
  tokens_remaining?: number | null;
  tokens_reserved?: number;
  tokens_settled?: number;
}

/** One durable row from `gateway_slices`, projected for operators. */
export interface EscrowSliceSnapshot {
  attempt_id: string;
  grant_cost_microdollars?: number | null;
  grant_tokens?: number | null;
  has_unknown_usage?: boolean;
  protocol: string;
  refill_count?: number;
  slice_id: string;
  spent_cost_microdollars?: number;
  spent_tokens?: number;
  stage_id: string;
  status: string;
}

/** Aggregate delta summary across compared executions. */
export interface ExecutionComparisonDelta {
  all_same_status: boolean;
  baseline_execution_id: string;
  cost_spread_micro_usd: number;
  differing_output_stages?: string[];
  duration_spread_ms?: number | null;
  fastest_execution_id?: string | null;
  highest_cost_execution_id?: string | null;
  lowest_cost_execution_id?: string | null;
  output_diffs?: ExecutionComparisonOutputDiff[];
  slowest_execution_id?: string | null;
  token_spread: number;
}

/** One execution's comparison entry in `GET /api/v1/executions/compare`. */
export interface ExecutionComparisonItem {
  completed_stages: number;
  cost_micro_usd: number;
  duration_ms?: number | null;
  error?: string | null;
  execution_id: string;
  failed_stages: number;
  finished_at_ms?: number | null;
  gateway_settled_micro_usd: number;
  outputs?: Record<string, unknown> | null;
  stage_count: number;
  stages?: ExecutionComparisonStageSummary[];
  started_at_ms?: number | null;
  status: ExecutionStatus;
  steering_count: number;
  submitted_at_ms: number;
  total_cache_read_tokens: number;
  total_cache_write_tokens: number;
  total_input_tokens: number;
  total_output_tokens: number;
  total_tokens: number;
  workflow_name: string;
}

/** Per-stage output diff across compared executions. */
export interface ExecutionComparisonOutputDiff {
  identical: boolean;
  stage: string;
  values: Record<string, unknown>;
}

/** Response body of `GET /api/v1/executions/compare`. */
export interface ExecutionComparisonResponse {
  delta: ExecutionComparisonDelta;
  executions: ExecutionComparisonItem[];
}

/** Per-stage comparison summary inside `ExecutionComparisonItem`. */
export interface ExecutionComparisonStageSummary {
  cost_micro_usd: number;
  input_tokens: number;
  model_reported?: string | null;
  output_tokens: number;
  stage: string;
  status: string;
}

/** Response body of `GET /api/v1/executions/{id}/diff`. */
export interface ExecutionDiffResponse {
  available: boolean;
  base_commit?: string | null;
  changed_files?: string[];
  diff?: string;
  execution_id: string;
  head_commit?: string | null;
  parked_ref?: string | null;
  total_bytes?: number | null;
  truncated?: boolean;
  unavailable_reason?: string | null;
}

/** Real-time execution-scoped budget & gateway slice escrow telemetry. */
export interface ExecutionEscrowSummary {
  active_slices?: number;
  burn_rate_microdollars_per_min?: number;
  ceiling_microdollars?: number | null;
  elapsed_ms: number;
  execution_id: string;
  frozen?: boolean;
  frozen_reason?: string | null;
  remaining_microdollars?: number | null;
  reserved_microdollars?: number;
  scopes?: EscrowScopeSnapshot[];
  settled_microdollars?: number;
  slices?: EscrowSliceSnapshot[];
  token_ceiling?: number | null;
  tokens_remaining?: number | null;
  tokens_reserved?: number;
  tokens_settled?: number;
}

/** Response body of `GET /api/v1/executions/{id}/graph`. */
export interface ExecutionGraph {
  edges: GraphEdge[];
  elapsed_ms: number;
  error?: string | null;
  escrow?: ExecutionEscrowSummary | null;
  execution_id: string;
  finished_at_ms?: number | null;
  is_cyclic: boolean;
  loops: GraphLoop[];
  nodes: GraphNode[];
  pause_reason?: string | null;
  paused: boolean;
  pending_approvals: GraphPendingApproval[];
  running_cost_micro_usd: number;
  started_at_ms?: number | null;
  stats: GraphStats;
  status: string;
  submitted_at_ms: number;
  workflow_name: string;
  workspace?: GraphWorkspaceActions | null;
}

/** Checked execution-program identity attached to `ExecutionRecord`. */
export interface ExecutionProgramIdentity {
  program_hash: string;
  schema_version: number;
  workflow_class: WorkflowClassIdentity;
}

/** Execution lifecycle record returned by `GET /api/v1/executions` and `GET /api/v1/executions/{id}`. */
export interface ExecutionRecord {
  agent_invocation_graph?: unknown;
  capsule_networks?: ExecutionStageCapsuleNetwork[];
  child_cost_micro_usd?: number;
  error?: string | null;
  evidence?: unknown;
  execution_program?: ExecutionProgramIdentity | null;
  finished_at_ms?: number | null;
  id: string;
  metering?: unknown;
  outputs?: Record<string, unknown> | null;
  pause_reason?: string | null;
  routing?: RoutingDecision[];
  running_cost_micro_usd?: number;
  started_at_ms?: number | null;
  status: ExecutionStatus;
  submitted_at_ms: number;
  target?: unknown;
  warnings?: string[];
  worker_id: string;
  workflow_name: string;
}

/** Declared capsule network row attached to `ExecutionRecord.capsule_networks`. */
export interface ExecutionStageCapsuleNetwork {
  capsule_id: string;
  network: CapsuleNetworkPosture;
  stage: string;
}

/** Aggregate execution lifecycle status on `ExecutionRecord`. */
export type ExecutionStatus =
  | "pending"
  | "running"
  | "paused"
  | "completed"
  | "failed"
  | "cancelled";

/** Response body of `GET /api/v1/executions/{id}/timeline`. */
export interface ExecutionTimelineResponse {
  elapsed_ms: number;
  escrow: ExecutionEscrowSummary;
  events: CockpitTimelineEvent[];
  execution_id: string;
  stage_logs: StageLogTail[];
  status: string;
  workflow_name: string;
}

/** Workspace identity provenance attached to `ParkedExecution`. */
export interface ExecutionWorkspaceIdentity {
  author?: string | null;
  backend: string;
  base_commit_sha?: string | null;
  base_ref?: string | null;
  execution_id: string;
  invocation_id?: string | null;
  schema_version: number;
  stage_name?: string | null;
  target_commit_sha?: string | null;
  target_ref?: string | null;
  workspace_commit_sha?: string | null;
  workspace_ref?: string | null;
}

/** Side-channel external input row accepted on submission or `POST /api/v1/executions/{id}/external-inputs`. */
export interface ExternalInputAppendRequest {
  channel: string;
  input_id?: string | null;
  payload?: unknown;
  source?: string | null;
  target_stage?: string | null;
  text: string;
}

/** One directed edge in `GET /api/v1/executions/{id}/graph`. */
export interface GraphEdge {
  active: boolean;
  from: string;
  kind: string;
  label?: string | null;
  to: string;
  traversed_count: number;
}

/** One review-loop summary in `GET /api/v1/executions/{id}/graph`. */
export interface GraphLoop {
  active: boolean;
  current_iteration: number;
  id: string;
  max_iterations: number;
  reviewer_stage: string;
  worker_stage: string;
}

/** One node in `GET /api/v1/executions/{id}/graph`. */
export interface GraphNode {
  agent: string;
  approval_required?: boolean;
  attempt_id?: string | null;
  duration_ms?: number | null;
  id: string;
  in_loop?: string | null;
  iterations: number;
  kind: string;
  live_preview?: string | null;
  sandbox?: string | null;
  state: string;
  worker_id?: string | null;
}

/** Pending approval summary attached to `GET /api/v1/executions/{id}/graph`. */
export interface GraphPendingApproval {
  assignment_id: string;
  reason?: string | null;
  stage_name: string;
}

/** Cluster + execution stage counts embedded in `GET /api/v1/executions/{id}/graph`. */
export interface GraphStats {
  active_assignments: number;
  active_stages: number;
  completed_stages: number;
  failed_stages: number;
  slots_total: number;
  total_stages: number;
  workers_alive: number;
}

/** Compact workspace action availability embedded in `GET /api/v1/executions/{id}/graph`. */
export interface GraphWorkspaceActions {
  can_park: boolean;
  can_promote: boolean;
  has_candidate: boolean;
  parked: boolean;
  parked_ref?: string | null;
  parking_blockers?: string[];
  parking_status: string;
  promotion_blockers?: string[];
  promotion_status: string;
}

/** Response body of `GET /api/v1/health`. */
export interface HealthSnapshot {
  /** Unix millis of the last subsystem health report (`0` if none reported). */
  last_updated_millis: number;
  /** Per-subsystem health pairs sorted by subsystem identifier. */
  subsystems: [SubsystemId, SubsystemHealth][];
}

/** Payload of `event: ledger` SSE frames from `GET /api/v1/events`. */
export interface LedgerEvent {
  assignment_id: string;
  execution_id: string;
  new_status: AssignmentStatus;
  output?: unknown;
  stage_name: string;
  terminal_charge?: unknown;
}

/** Node-wide capsule budget ceilings in `GET /api/v1/deployment/facts`. */
export interface NodeBudgetCeilings {
  capsule_memory_bytes?: number | null;
  capsule_process_count?: number | null;
  output_bytes: number;
  work_delta_bytes: number;
  work_delta_entries: number;
}

/** A typed operation error carried in an [`crate::OpEnvelope`]. Implements `std::error::Error` so a CLI handler can return it through `anyhow`, and the binary's `main` downcasts to recover the [`OpErrorCode`] and its exit code. */
export interface OpError {
  /** The machine-classified error code driving the exit code. */
  code: OpErrorCode;
  /** A human-readable message. Never load-bearing for machine dispatch. */
  message: string;
  /** Whether re-attempting the identical operation may succeed (e.g. a transient network failure). `false` for usage/not-found/conflict. */
  retryable: boolean;
}

/**
 * A machine-classified operation error code. The `exit_code` mapping is the deterministic CLI exit contract every face shares: the CLI `main` maps a failed [`crate::OpEnvelope`]'s code onto `process::exit`, and the MCP/REST faces surface the same code so an agent driver never has to parse prose.
 *
 * The mapping is TOTAL and STABLE — golden-tested. Never renumber an existing code; add a new variant if a new class is needed.
 */
export type OpErrorCode =
  | "usage"
  | "not_found"
  | "conflict"
  | "engine"
  | "network"
  | "capacity";

/** Optional request body for `POST /api/v1/executions/{id}/park`. */
export interface ParkExecutionRequest {
  ref_name?: string | null;
}

/** Response body of `POST /api/v1/executions/{id}/park`. */
export interface ParkedExecution {
  commit_sha: string;
  identity?: ExecutionWorkspaceIdentity | null;
  parked_ref: string;
  status: string;
}

/** Optional request body for `POST /api/v1/executions/{id}/pause`. */
export interface PauseExecutionRequest {
  reason?: string | null;
}

/** Response body of `POST /api/v1/executions/{id}/pause`. */
export interface PauseExecutionResponse {
  already_paused: boolean;
  paused: boolean;
  status: string;
}

/** One parked assignment awaiting operator sign-off (`GET /api/v1/approvals`). */
export interface PendingApproval {
  assignment_id: string;
  awaiting_since_ms?: number | null;
  capsule?: PendingCapsuleGate | null;
  execution_id: string;
  expansion?: PendingExpansionGate | null;
  params?: unknown[];
  reason: string;
  stage_name: string;
  target?: unknown;
  workspace_effect?: PendingWorkspaceEffectGate | null;
}

/** Capsule detail attached to a pending approval gate. */
export interface PendingCapsuleGate {
  argv: string[];
  capsule_id: string;
  environment_id: string;
  network: CapsuleNetworkPosture;
  produces_files?: string[];
  work_tree_artifact_id: string;
}

/** Bounded-expansion detail attached to a pending approval gate. */
export interface PendingExpansionGate {
  iterations: number;
  maximum: number;
  path: string;
  stage: string;
}

/** Workspace-effect detail attached to a pending approval gate. */
export interface PendingWorkspaceEffectGate {
  candidate_commit: string;
  candidate_tree_id: string;
  forge_base?: string | null;
  forge_remote?: string | null;
  op: string;
  target: string;
}

/** Optional per-profile resource ceiling overrides in `GET /api/v1/deployment/facts`. */
export interface ProfileResourceCeiling {
  capsule_memory_bytes?: number | null;
  capsule_process_count?: number | null;
  output_bytes?: number | null;
  work_delta_bytes?: number | null;
  work_delta_entries?: number | null;
}

/** Payload of `event: progress` SSE frames from `GET /api/v1/events`. */
export interface ProgressEvent {
  assignment_id: string;
  at_ms: number;
  byte_offset: number;
  dropped?: number;
  execution_id: string;
  preview: string;
  stage_name: string;
}

/** Response body of `POST /api/v1/executions/{id}/promote`. */
export interface PromoteExecutionResponse {
  status: string;
}

/** Request body for `POST /api/v1/executions/{id}/reject`. */
export interface RejectExecutionRequest {
  assignment_id: string;
  reason: string;
}

/** Response body of `POST /api/v1/executions/{id}/reject`. */
export interface RejectExecutionResponse {
  status: string;
}

/** Response body of `POST /api/v1/executions/{id}/resume`. */
export interface ResumeExecutionResponse {
  resumed: boolean;
  status: string;
}

/** Branch routing decision recorded on `ExecutionRecord.routing`. */
export interface RoutingDecision {
  condition: string;
  not_taken: string[];
  taken: string;
}

/** Canonical self-verifying workflow source bundle accepted by `POST /api/v1/executions` and `POST /api/v1/ops/check`. */
export interface SourceBundle {
  /** Canonical BLAKE3 self-verifying digest (`kata.source_bundle.v1\0`) over all fields. */
  digest: string;
  /** Canonical relative POSIX path of the root `.star` workflow inside `files`. */
  entry: string;
  /** Optional expected compiled `ExecutionProgram::program_hash` (64 hex chars). */
  expected_program_hash?: string | null;
  /** Per-file BLAKE3 content hashes (`kata.workflow.frontend_source.v1`) matching `files`. */
  file_hashes: Record<string, string>;
  /** Every Starlark source file needed to compile `entry`, keyed by relative path. */
  files: Record<string, string>;
  schema_version: number;
  /** Mapping from `subworkflow(pack = "<name>")` pack name to relative file path. */
  subworkflows?: Record<string, string>;
}

/** Typed Server-Sent Event frame emitted by `GET /api/v1/events`. */
export type SseEventFrame =
  | {
    data: LedgerEvent;
    event: "ledger";
    id?: number | null;
  }
  | {
    data: ProgressEvent;
    event: "progress";
  }
  | {
    data: boolean;
    event: "progress_lagged";
  }
  | {
    data: ExecutionEscrowSummary;
    event: "escrow";
  }
  | {
    data: string;
    event: "error";
  };

/** One stage's capsule network, as the `check` and `observe` operations state it. */
export interface StageCapsuleNetwork {
  /** On a `check` row of an agent stage, the agent label the capsule runs under — the primary or a fallback panel member, each stated on its own row. Absent on a shell stage's row and on every `observe` row (which states each DECLARED capsule's own network, whichever member it ran). */
  agent?: string | null;
  /** The exact `host:port` authorities the capsule may reach; empty for `offline`. */
  allowlist: string[];
  /** `offline`, or `egress` (authored `net = "host"`). */
  posture: string;
  /** The stage. */
  stage: string;
}

/** Bounded stage log tail + session summary for one stage. */
export interface StageLogTail {
  attempt_id?: string | null;
  byte_offset?: number | null;
  model_calls?: number;
  model_reported?: string | null;
  progress_dropped?: number;
  scratch_commits?: number;
  session_events_dropped?: number;
  source: string;
  stage: string;
  state: string;
  stderr_tail: string;
  stdout_tail: string;
  stop_reason?: string | null;
  tool_calls?: number;
  truncated: boolean;
}

/** Request body for `POST /api/v1/executions/{id}/steer`. */
export interface SteerExecutionRequest {
  guidance: string;
}

/** Response body of `POST /api/v1/executions/{id}/steer`. */
export interface SteerExecutionResponse {
  attempt_id: string;
  delivered: boolean;
  execution_id: string;
  guidance_bytes: number;
  guidance_digest: string;
  seq: number;
  status: string;
}

/** Operational health of a single subsystem in `GET /api/v1/health`. */
export type SubsystemHealth =
  | {
    state: "healthy";
  }
  | {
    reason: string;
    since: number;
    state: "degraded";
  }
  | {
    reason: string;
    since: number;
    state: "unavailable";
  };

/** Subsystem identifier in `GET /api/v1/health`. */
export type SubsystemId =
  | "agent"
  | "workflow"
  | "storage"
  | "vcs"
  | "api"
  | "core"
  | "worker_pool";

/** Coarse system identity + uptime snapshot. */
export interface SystemStatus {
  /** Installed-main attachment protocol spoken by the live server. */
  attachment_protocol_version?: number | null;
  /** Version of the authoritative kata binary, not the client library. */
  binary_version?: string | null;
  /** Control endpoint the main bound and advertised. */
  control_endpoint?: string | null;
  /** Immutable data-directory identity for an authoritative main. */
  directory_id?: string | null;
  /** Digest of the executable bytes loaded by the authoritative process. */
  loaded_binary_digest?: string | null;
  /** Digest of the config bytes loaded by the running authoritative main. */
  loaded_config_digest?: string | null;
  /** Canonical config path loaded by the running main. */
  loaded_config_path?: string | null;
  /** Digest of the exact service-environment snapshot loaded at boot. */
  loaded_service_environment_digest?: string | null;
  /** Operator-legible remediation when the state is not fully ready. */
  next_action?: string | null;
  /** Stable identifier for this kata node. `"unknown"` only appears in direct test fixtures that do not attach runtime identity. */
  node_id: string;
  /** Per-boot authority generation for an authoritative main. */
  process_generation?: string | null;
  /** Installed/scratch/unknown authority mode. */
  process_mode?: string;
  /** True only after the listener and runtime prerequisites are ready. */
  ready?: boolean;
  /** `ready`, `degraded`, `recovering`, or an exact fail-closed state. */
  recovery_state?: string;
  /** Wall-clock seconds since the API started accepting requests. */
  uptime_seconds: number;
}

/**
 * Wire-format snapshot of the running kata daemon's build provenance.
 *
 * Returned by `GET /api/v1/version`.
 */
export interface VersionInfo {
  /** RFC-3339 UTC timestamp of when the binary was compiled. */
  build_time: string;
  /** Whether the source tree was dirty at build time. */
  git_dirty: boolean;
  /** Full git commit SHA the daemon was built from. */
  git_sha: string;
  /** Cargo package version of the running daemon. */
  pkg_version: string;
  /** Deterministic BLAKE3 release digest over workspace sources, `Cargo.lock`, and `config/youki-pin.toml` (ADR 0003 §9). */
  release_digest?: string;
}

/** Read-only snapshot of one registered worker (`GET /api/v1/workers`). */
export interface WorkerSnapshot {
  active_assignment_count: number;
  alive: boolean;
  capabilities: string[];
  id: string;
  slots: number;
  transport: string;
}

/** Workflow-class identity embedded inside `ExecutionProgramIdentity`. */
export interface WorkflowClassIdentity {
  id: string;
  schema_version: number;
}
