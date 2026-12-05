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
    return this.config.apiUrl.replace(/\/+$/, "");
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
      throw new Error(`HTTP ${res.status}: ${body || res.statusText}`);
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

  getGraph(executionId: string): Promise<ExecutionGraph> {
    return this.request(`/executions/${encodeURIComponent(executionId)}/graph`);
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

  approve(executionId: string, assignmentId: string): Promise<unknown> {
    return this.request(`/executions/${encodeURIComponent(executionId)}/approve`, {
      method: "POST",
      body: JSON.stringify({ assignment_id: assignmentId }),
    });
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

  /**
   * Fetch-based SSE subscription supporting `Authorization: Bearer` headers
   * (native EventSource cannot carry custom auth headers).
   */
  subscribeEvents(
    onEvent: () => void,
    onStatus: (state: "connected" | "reconnecting" | "disconnected") => void,
  ): () => void {
    const controller = new AbortController();
    let closed = false;

    const connect = async (): Promise<void> => {
      while (!closed) {
        try {
          const res = await fetch(`${this.base()}/api/v1/events`, {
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
          let buf = "";
          while (!closed) {
            const { done, value } = await reader.read();
            if (done) break;
            buf += decoder.decode(value, { stream: true });
            const chunks = buf.split("\n\n");
            buf = chunks.pop() ?? "";
            if (chunks.some((c) => c.includes("data:"))) {
              onEvent();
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
