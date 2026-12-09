import {
  createSseBuffer,
  feedSseChunk,
  validateHttpApiUrl,
  type ParsedSseFrame,
} from "./cockpit";

export type ExecutionStatus =
  | "pending"
  | "running"
  | "paused"
  | "completed"
  | "failed"
  | "cancelled";

export interface ExecutionSummary {
  id: string;
  workflow_name: string;
  status: ExecutionStatus;
  submitted_at_ms: number;
  started_at_ms?: number | null;
  finished_at_ms?: number | null;
  worker_id: string;
  running_cost_micro_usd?: number;
  error?: string | null;
  pause_reason?: string | null;
}

export interface WorkerSnapshot {
  id: string;
  transport: string;
  capabilities: string[];
  alive: boolean;
  active_assignment_count: number;
  slots: number;
}

export interface PendingApproval {
  execution_id: string;
  assignment_id: string;
  stage_name: string;
  reason?: string | null;
}

export interface AuditEntry {
  seq: number;
  at_ms: number;
  principal: string;
  scope: string;
  method: string;
  route_template: string;
  target_id?: string | null;
  status_code: number;
  decision: string;
  detail: string;
}

export interface EscrowScopeSnapshot {
  scope_id: string;
  ceiling_microdollars?: number | null;
  reserved_microdollars: number;
  settled_microdollars: number;
  remaining_microdollars?: number | null;
  token_ceiling?: number | null;
  tokens_reserved: number;
  tokens_settled: number;
  tokens_remaining?: number | null;
  frozen_reason?: string | null;
}

export interface EscrowSliceSnapshot {
  slice_id: string;
  attempt_id: string;
  stage_id: string;
  status: string;
  protocol: string;
  grant_cost_microdollars?: number | null;
  spent_cost_microdollars: number;
  grant_tokens?: number | null;
  spent_tokens: number;
  refill_count: number;
  has_unknown_usage: boolean;
}

export interface ExecutionEscrowSummary {
  execution_id: string;
  elapsed_ms: number;
  ceiling_microdollars?: number | null;
  reserved_microdollars: number;
  settled_microdollars: number;
  remaining_microdollars?: number | null;
  burn_rate_microdollars_per_min: number;
  active_slices: number;
  token_ceiling?: number | null;
  tokens_reserved: number;
  tokens_settled: number;
  tokens_remaining?: number | null;
  frozen: boolean;
  frozen_reason?: string | null;
  scopes: EscrowScopeSnapshot[];
  slices: EscrowSliceSnapshot[];
}

export interface CockpitTimelineEvent {
  seq?: number | null;
  at_ms: number;
  kind: string;
  stage?: string | null;
  attempt_id?: string | null;
  state?: string | null;
  tool_call_id?: string | null;
  model?: string | null;
  status?: string | null;
  detail?: string | null;
}

export interface StageLogTail {
  stage: string;
  attempt_id?: string | null;
  state: string;
  source: string;
  stdout_tail: string;
  stderr_tail: string;
  truncated: boolean;
  byte_offset?: number | null;
  progress_dropped: number;
  tool_calls: number;
  model_calls: number;
  session_events_dropped: number;
  scratch_commits: number;
  model_reported?: string | null;
  stop_reason?: string | null;
}

export interface ExecutionTimelineResponse {
  execution_id: string;
  workflow_name: string;
  status: string;
  elapsed_ms: number;
  escrow: ExecutionEscrowSummary;
  events: CockpitTimelineEvent[];
  stage_logs: StageLogTail[];
}

export interface ExecutionDiffResponse {
  execution_id: string;
  available: boolean;
  unavailable_reason?: string | null;
  base_commit?: string | null;
  head_commit?: string | null;
  parked_ref?: string | null;
  changed_files: string[];
  diff: string;
  truncated: boolean;
  total_bytes?: number | null;
}

export interface SteerExecutionResponse {
  status: string;
  execution_id: string;
  attempt_id: string;
  seq: number;
  guidance_bytes: number;
  guidance_digest: string;
  delivered: boolean;
}

export interface ExecutionComparisonStageSummary {
  stage: string;
  status: string;
  model_reported?: string | null;
  cost_micro_usd: number;
  input_tokens: number;
  output_tokens: number;
}

export interface ExecutionComparisonItem {
  execution_id: string;
  workflow_name: string;
  status: ExecutionStatus;
  submitted_at_ms: number;
  started_at_ms?: number | null;
  finished_at_ms?: number | null;
  duration_ms?: number | null;
  stage_count: number;
  completed_stages: number;
  failed_stages: number;
  cost_micro_usd: number;
  gateway_settled_micro_usd: number;
  total_input_tokens: number;
  total_output_tokens: number;
  total_cache_read_tokens: number;
  total_cache_write_tokens: number;
  total_tokens: number;
  steering_count: number;
  error?: string | null;
  outputs?: Record<string, unknown> | null;
  stages: ExecutionComparisonStageSummary[];
}

export interface ExecutionComparisonOutputDiff {
  stage: string;
  identical: boolean;
  values: Record<string, unknown>;
}

export interface ExecutionComparisonDelta {
  baseline_execution_id: string;
  fastest_execution_id?: string | null;
  slowest_execution_id?: string | null;
  duration_spread_ms?: number | null;
  lowest_cost_execution_id?: string | null;
  highest_cost_execution_id?: string | null;
  cost_spread_micro_usd: number;
  token_spread: number;
  all_same_status: boolean;
  differing_output_stages: string[];
  output_diffs: ExecutionComparisonOutputDiff[];
}

export interface ExecutionComparisonResponse {
  executions: ExecutionComparisonItem[];
  delta: ExecutionComparisonDelta;
}

export interface ParkedExecution {
  status: string;
  parked_ref: string;
  commit_sha: string;
}

export interface GraphWorkspaceActions {
  has_candidate: boolean;
  can_promote: boolean;
  can_park: boolean;
  parked: boolean;
  parked_ref?: string | null;
  promotion_status: string;
  promotion_blockers: string[];
  parking_status: string;
  parking_blockers: string[];
}

export interface SseProgressPayload {
  execution_id: string;
  assignment_id: string;
  stage_name: string;
  byte_offset: number;
  preview: string;
  dropped?: number;
  at_ms: number;
}

export interface SseLedgerPayload {
  execution_id: string;
  assignment_id: string;
  stage_name: string;
  new_status?: {
    kind: string;
    worker_id?: string | null;
    reason?: string | null;
  };
}

export interface GraphNode {
  id: string;
  kind: "agent" | "shell" | "effect" | "sleep" | "subworkflow" | "memory" | "join";
  agent: string;
  state:
    | "pending"
    | "running"
    | "awaiting_approval"
    | "completed"
    | "failed"
    | "cancelled"
    | "skipped";
  iterations: number;
  duration_ms?: number | null;
  worker_id?: string | null;
  attempt_id?: string | null;
  live_preview?: string | null;
  sandbox?: string | null;
  approval_required: boolean;
  in_loop?: string | null;
}

export interface GraphEdge {
  from: string;
  to: string;
  kind: "normal" | "branch" | "loop_back";
  label?: string | null;
  active: boolean;
  traversed_count: number;
}

export interface GraphLoop {
  id: string;
  worker_stage: string;
  reviewer_stage: string;
  current_iteration: number;
  max_iterations: number;
  active: boolean;
}

export interface ExecutionGraph {
  execution_id: string;
  workflow_name: string;
  status: ExecutionStatus;
  paused: boolean;
  pause_reason?: string | null;
  submitted_at_ms: number;
  started_at_ms?: number | null;
  finished_at_ms?: number | null;
  elapsed_ms: number;
  running_cost_micro_usd: number;
  escrow?: ExecutionEscrowSummary | null;
  workspace?: GraphWorkspaceActions | null;
  error?: string | null;
  is_cyclic: boolean;
  nodes: GraphNode[];
  edges: GraphEdge[];
  loops: GraphLoop[];
  pending_approvals: Array<{
    assignment_id: string;
    stage_name: string;
    reason?: string | null;
  }>;
  stats: {
    total_stages: number;
    active_stages: number;
    completed_stages: number;
    failed_stages: number;
    workers_alive: number;
    slots_total: number;
    active_assignments: number;
  };
}

export interface ConnectionConfig {
  apiUrl: string;
  token: string;
}

export class KataApiClient {
  constructor(public config: ConnectionConfig) {}

  private base(): string {
    const valid = validateHttpApiUrl(this.config.apiUrl);
    if (!valid) {
      throw new Error(
        "Invalid API URL: must be an http:// or https:// URL without credentials, query, or hash.",
      );
    }
    return valid;
  }

  private headers(json = false): Record<string, string> {
    const h: Record<string, string> = { Accept: "application/json" };
    if (json) h["Content-Type"] = "application/json";
    if (this.config.token.trim()) {
      h["Authorization"] = `Bearer ${this.config.token.trim()}`;
    }
    return h;
  }

  private async request<T>(path: string, init?: RequestInit): Promise<T> {
    const res = await fetch(`${this.base()}/api/v1${path}`, {
      ...init,
      headers: {
        ...this.headers(Boolean(init?.body)),
        ...(init?.headers as Record<string, string> | undefined),
      },
    });
    if (!res.ok) {
      const body = await res.text().catch(() => "");
      let detail = body || res.statusText;
      try {
        const parsed = JSON.parse(body) as { error?: string; reason?: string };
        if (parsed.error && parsed.reason) {
          detail = `${parsed.error}: ${parsed.reason}`;
        } else if (parsed.error) {
          detail = parsed.error;
        }
      } catch {
        // Keep raw body text.
      }
      throw new Error(`HTTP ${res.status}: ${detail}`);
    }
    return (await res.json()) as T;
  }

  health(): Promise<{ status: string }> {
    return this.request("/health");
  }

  listExecutions(limit = 50): Promise<ExecutionSummary[]> {
    return this.request(`/executions?limit=${limit}`);
  }

  listWorkers(): Promise<WorkerSnapshot[]> {
    return this.request("/workers");
  }

  listApprovals(): Promise<PendingApproval[]> {
    return this.request("/approvals");
  }

  listAudit(opts?: {
    principal?: string;
    method?: string;
    sinceMs?: number;
    limit?: number;
    offset?: number;
  }): Promise<AuditEntry[]> {
    const params = new URLSearchParams();
    if (opts?.principal) params.set("principal", opts.principal);
    if (opts?.method) params.set("method", opts.method);
    if (opts?.sinceMs != null) params.set("since_ms", String(opts.sinceMs));
    if (opts?.limit != null) params.set("limit", String(opts.limit));
    if (opts?.offset != null) params.set("offset", String(opts.offset));
    const qs = params.toString();
    return this.request(`/audit${qs ? `?${qs}` : ""}`);
  }

  getGraph(executionId: string): Promise<ExecutionGraph> {
    return this.request(`/executions/${encodeURIComponent(executionId)}/graph`);
  }

  getTimeline(
    executionId: string,
    opts?: { stage?: string; maxLogBytes?: number; limit?: number },
  ): Promise<ExecutionTimelineResponse> {
    const params = new URLSearchParams();
    if (opts?.stage) params.set("stage", opts.stage);
    if (opts?.maxLogBytes != null) params.set("max_log_bytes", String(opts.maxLogBytes));
    if (opts?.limit != null) params.set("limit", String(opts.limit));
    const qs = params.toString();
    return this.request(
      `/executions/${encodeURIComponent(executionId)}/timeline${qs ? `?${qs}` : ""}`,
    );
  }

  getDiff(
    executionId: string,
    opts?: { path?: string; maxBytes?: number },
  ): Promise<ExecutionDiffResponse> {
    const params = new URLSearchParams();
    if (opts?.path) params.set("path", opts.path);
    if (opts?.maxBytes != null) params.set("max_bytes", String(opts.maxBytes));
    const qs = params.toString();
    return this.request(
      `/executions/${encodeURIComponent(executionId)}/diff${qs ? `?${qs}` : ""}`,
    );
  }

  getStageOutput(executionId: string, stage: string): Promise<unknown> {
    return this.request(
      `/executions/${encodeURIComponent(executionId)}/stages/${encodeURIComponent(stage)}/output`,
    );
  }

  pause(executionId: string, reason?: string): Promise<unknown> {
    return this.request(`/executions/${encodeURIComponent(executionId)}/pause`, {
      method: "POST",
      body: JSON.stringify({ reason: reason ?? "paused via web dashboard" }),
    });
  }

  resume(executionId: string): Promise<unknown> {
    return this.request(`/executions/${encodeURIComponent(executionId)}/resume`, {
      method: "POST",
      body: JSON.stringify({}),
    });
  }

  cancel(executionId: string, reason?: string): Promise<unknown> {
    return this.request(`/executions/${encodeURIComponent(executionId)}/cancel`, {
      method: "POST",
      body: JSON.stringify({ reason: reason ?? "stopped via web dashboard" }),
    });
  }

  approve(executionId: string, assignmentId: string, guidance?: string): Promise<unknown> {
    const body: { assignment_id: string; guidance?: string } = { assignment_id: assignmentId };
    if (guidance !== undefined && guidance.trim() !== "") {
      body.guidance = guidance;
    }
    return this.request(`/executions/${encodeURIComponent(executionId)}/approve`, {
      method: "POST",
      body: JSON.stringify(body),
    });
  }

  approveGate(gateId: string, guidance?: string): Promise<unknown> {
    const body: { guidance?: string } = {};
    if (guidance !== undefined && guidance.trim() !== "") {
      body.guidance = guidance;
    }
    return this.request(`/approvals/${encodeURIComponent(gateId)}/approve`, {
      method: "POST",
      body: JSON.stringify(body),
    });
  }

  steer(executionId: string, guidance: string): Promise<SteerExecutionResponse> {
    return this.request(`/executions/${encodeURIComponent(executionId)}/steer`, {
      method: "POST",
      body: JSON.stringify({ guidance }),
    });
  }

  compareExecutions(ids: string[]): Promise<ExecutionComparisonResponse> {
    const params = new URLSearchParams({ ids: ids.join(",") });
    return this.request(`/executions/compare?${params.toString()}`);
  }

  reject(executionId: string, assignmentId: string, reason: string): Promise<unknown> {
    return this.request(`/executions/${encodeURIComponent(executionId)}/reject`, {
      method: "POST",
      body: JSON.stringify({ assignment_id: assignmentId, reason }),
    });
  }

  promote(executionId: string): Promise<unknown> {
    return this.request(`/executions/${encodeURIComponent(executionId)}/promote`, {
      method: "POST",
      body: JSON.stringify({}),
    });
  }

  park(executionId: string, refName?: string): Promise<ParkedExecution> {
    const payload = refName && refName.trim() ? { ref_name: refName.trim() } : {};
    return this.request(`/executions/${encodeURIComponent(executionId)}/park`, {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  /**
   * Fetch-based SSE subscription supporting `Authorization: Bearer` headers
   * (native EventSource cannot carry custom auth headers). When `executionId`
   * is provided, subscribes with `?execution_id=<id>&cockpit=true` to stream
   * live `ledger`, `progress`, `progress_lagged`, and `escrow` frames.
   */
  subscribeCockpitEvents(
    executionId: string | null,
    onFrame: (frame: ParsedSseFrame) => void,
    onStatus: (state: "connected" | "reconnecting" | "disconnected") => void,
  ): () => void {
    const controller = new AbortController();
    let closed = false;

    const connect = async (): Promise<void> => {
      while (!closed) {
        try {
          const qs = executionId
            ? `?execution_id=${encodeURIComponent(executionId)}&cockpit=true`
            : "";
          const res = await fetch(`${this.base()}/api/v1/events${qs}`, {
            headers: {
              ...this.headers(false),
              Accept: "text/event-stream",
            },
            signal: controller.signal,
          });
          if (!res.ok || !res.body) {
            throw new Error(`SSE HTTP ${res.status}`);
          }
          onStatus("connected");
          const reader = res.body.getReader();
          const decoder = new TextDecoder();
          const buf = createSseBuffer();
          while (!closed) {
            const { done, value } = await reader.read();
            if (done) break;
            const frames = feedSseChunk(buf, decoder.decode(value, { stream: true }));
            for (const frame of frames) {
              onFrame(frame);
            }
          }
        } catch {
          if (closed) return;
          onStatus("reconnecting");
        }
        if (!closed) {
          await new Promise((r) => setTimeout(r, 2500));
        }
      }
    };

    void connect();
    return () => {
      closed = true;
      controller.abort();
      onStatus("disconnected");
    };
  }
}
