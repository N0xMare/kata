import {
  KataApiClient,
  type ExecutionGraph,
  type ExecutionSummary,
  type PendingApproval,
  type WorkerSnapshot,
} from "./api";
import { fmtDuration, renderGraphSvg } from "./graph";

const STORAGE_URL_KEY = "kata.web.apiUrl";
const STORAGE_TOKEN_KEY = "kata.web.token";

interface AppModel {
  apiUrl: string;
  token: string;
  sseState: "connected" | "reconnecting" | "disconnected";
  filter: "all" | "active" | "paused" | "completed" | "failed";
  executions: ExecutionSummary[];
  workers: WorkerSnapshot[];
  approvals: PendingApproval[];
  selectedExecId: string | null;
  selectedStage: string | null;
  graph: ExecutionGraph | null;
  stageOutput: string | null;
  zoom: number;
  error: string | null;
  busyAction: boolean;
}

const model: AppModel = {
  apiUrl: localStorage.getItem(STORAGE_URL_KEY) || "http://127.0.0.1:8400",
  token: localStorage.getItem(STORAGE_TOKEN_KEY) || "",
  sseState: "disconnected",
  filter: "all",
  executions: [],
  workers: [],
  approvals: [],
  selectedExecId: null,
  selectedStage: null,
  graph: null,
  stageOutput: null,
  zoom: 1,
  error: null,
  busyAction: false,
};

let client = new KataApiClient({ apiUrl: model.apiUrl, token: model.token });
let stopSse: (() => void) | null = null;
let refreshTimer: number | null = null;

function esc(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function fmtUsd(microUsd: number): string {
  return `$${(microUsd / 1_000_000).toFixed(4)}`;
}

function filteredExecutions(): ExecutionSummary[] {
  const sorted = [...model.executions].sort(
    (a, b) => b.submitted_at_ms - a.submitted_at_ms,
  );
  if (model.filter === "all") return sorted;
  if (model.filter === "active") {
    return sorted.filter((e) => e.status === "running" || e.status === "pending");
  }
  return sorted.filter((e) => e.status === model.filter);
}

async function refreshCluster(): Promise<void> {
  try {
    const [executions, workers, approvals] = await Promise.all([
      client.listExecutions(60),
      client.listWorkers(),
      client.listApprovals(),
    ]);
    model.executions = executions;
    model.workers = workers;
    model.approvals = approvals;
    model.error = null;

    if (!model.selectedExecId && executions.length > 0) {
      const sorted = [...executions].sort((a, b) => b.submitted_at_ms - a.submitted_at_ms);
      model.selectedExecId = sorted[0].id;
    }
    if (model.selectedExecId) {
      await refreshGraph(model.selectedExecId);
    }
  } catch (err) {
    model.error = err instanceof Error ? err.message : String(err);
  }
  render();
}

async function refreshGraph(executionId: string): Promise<void> {
  try {
    model.graph = await client.getGraph(executionId);
    if (model.selectedStage) {
      await loadStageOutput(executionId, model.selectedStage);
    }
  } catch (err) {
    model.error = err instanceof Error ? err.message : String(err);
  }
}

async function loadStageOutput(executionId: string, stage: string): Promise<void> {
  try {
    const raw = await client.getStageOutput(executionId, stage);
    const text = JSON.stringify(raw, null, 2);
    model.stageOutput = text.length > 16384 ? `…(tail)\n${text.slice(-16384)}` : text;
  } catch (err) {
    model.stageOutput = err instanceof Error ? err.message : String(err);
  }
}

function reconnect(): void {
  localStorage.setItem(STORAGE_URL_KEY, model.apiUrl);
  localStorage.setItem(STORAGE_TOKEN_KEY, model.token);
  client = new KataApiClient({ apiUrl: model.apiUrl, token: model.token });
  if (stopSse) stopSse();
  let debounce: number | null = null;
  stopSse = client.subscribeEvents(
    () => {
      if (debounce !== null) return;
      debounce = window.setTimeout(() => {
        debounce = null;
        void refreshCluster();
      }, 250);
    },
    (state) => {
      model.sseState = state;
      render();
    },
  );
  void refreshCluster();
}

async function runAction(fn: () => Promise<unknown>): Promise<void> {
  model.busyAction = true;
  render();
  try {
    await fn();
    await refreshCluster();
  } catch (err) {
    model.error = err instanceof Error ? err.message : String(err);
  } finally {
    model.busyAction = false;
    render();
  }
}

function render(): void {
  const root = document.getElementById("app");
  if (!root) return;

  const runningCount = model.executions.filter(
    (e) => e.status === "running" || e.status === "pending",
  ).length;
  const pausedCount = model.executions.filter((e) => e.status === "paused").length;
  const aliveWorkers = model.workers.filter((w) => w.alive).length;
  const activeProcs = model.workers.reduce(
    (sum, w) => sum + (w.active_assignment_count || 0),
    0,
  );
  const totalCost = model.executions.reduce(
    (sum, e) => sum + (e.running_cost_micro_usd || 0),
    0,
  );

  const g = model.graph;
  const selectedNode =
    g && model.selectedStage
      ? g.nodes.find((n) => n.id === model.selectedStage) ?? null
      : null;

  const runsHtml = filteredExecutions()
    .map((e) => {
      const elapsed =
        (e.finished_at_ms ?? Date.now()) - (e.started_at_ms ?? e.submitted_at_ms);
      return `
        <button class="run-item ${model.selectedExecId === e.id ? "selected" : ""}" data-exec-id="${esc(e.id)}">
          <div class="run-row">
            <span class="run-name">${esc(e.workflow_name)}</span>
            <span class="badge ${e.status}">${esc(e.status)}</span>
          </div>
          <div class="run-row run-meta">
            <span>${esc(e.id.slice(0, 12))}…</span>
            <span>${fmtDuration(elapsed)} · ${fmtUsd(e.running_cost_micro_usd || 0)}</span>
          </div>
        </button>`;
    })
    .join("");

  const isTerminal =
    g && (g.status === "completed" || g.status === "failed" || g.status === "cancelled");
  const pendingApproval = g?.pending_approvals[0] ?? null;

  root.innerHTML = `
    <div class="shell">
      <header class="topbar">
        <div class="brand">
          <span class="brand-dot ${model.sseState}" title="SSE ${model.sseState}"></span>
          <span>kata</span>
          <span class="run-meta">SSE: ${model.sseState}</span>
        </div>
        <form class="conn-form" id="conn-form">
          <input id="api-url" type="text" value="${esc(model.apiUrl)}" placeholder="http://127.0.0.1:8400" size="28" />
          <input id="api-token" type="password" value="${esc(model.token)}" placeholder="Bearer token (optional)" size="22" />
          <button class="btn primary" type="submit">Connect</button>
        </form>
      </header>

      <section class="stats-strip">
        <div class="stat-card"><span class="stat-label">Running</span><span class="stat-val accent">${runningCount}</span></div>
        <div class="stat-card"><span class="stat-label">Paused</span><span class="stat-val violet">${pausedCount}</span></div>
        <div class="stat-card"><span class="stat-label">Active Procs</span><span class="stat-val accent">${activeProcs}</span></div>
        <div class="stat-card" title="${esc(model.workers.map((w) => `${w.id} (${w.transport}: ${w.capabilities.join(",")})`).join("\n"))}">
          <span class="stat-label">Workers</span><span class="stat-val green">${aliveWorkers}/${model.workers.length}</span>
        </div>
        <div class="stat-card"><span class="stat-label">Approvals</span><span class="stat-val amber">${model.approvals.length}</span></div>
        <div class="stat-card"><span class="stat-label">Spend</span><span class="stat-val">${fmtUsd(totalCost)}</span></div>
      </section>

      <main class="workspace">
        <aside class="sidebar">
          <div class="panel-head">
            <span>Executions (${model.executions.length})</span>
            <button class="chip" id="btn-refresh">Refresh</button>
          </div>
          <div class="filters">
            ${(["all", "active", "paused", "completed", "failed"] as const)
              .map(
                (f) =>
                  `<button class="chip ${model.filter === f ? "active" : ""}" data-filter="${f}">${f}</button>`,
              )
              .join("")}
          </div>
          <div class="run-list">
            ${runsHtml || `<div class="empty-state">No executions found.</div>`}
          </div>
        </aside>

        <section class="canvas-pane">
          <div class="control-bar">
            <div class="run-row" style="gap:10px">
              ${
                g
                  ? `<strong>${esc(g.workflow_name)}</strong>
                     <span class="badge ${g.status}">${esc(g.status)}</span>
                     <span class="run-meta">${g.is_cyclic ? "cyclic loop" : "DAG"} · ${fmtDuration(g.elapsed_ms)} · ${fmtUsd(g.running_cost_micro_usd)}</span>`
                  : `<span class="run-meta">Select an execution to visualize its graph</span>`
              }
            </div>
            <div class="run-row" style="gap:6px">
              <button class="btn" id="zoom-out" title="Zoom out">−</button>
              <button class="btn" id="zoom-reset" title="Reset zoom">${Math.round(model.zoom * 100)}%</button>
              <button class="btn" id="zoom-in" title="Zoom in">+</button>
              ${
                g && !isTerminal && !g.paused
                  ? `<button class="btn warn" id="act-pause" ${model.busyAction ? "disabled" : ""}>Pause</button>`
                  : ""
              }
              ${
                g && g.paused
                  ? `<button class="btn primary" id="act-resume" ${model.busyAction ? "disabled" : ""}>Resume</button>`
                  : ""
              }
              ${
                g && !isTerminal
                  ? `<button class="btn danger" id="act-cancel" ${model.busyAction ? "disabled" : ""}>Stop</button>`
                  : ""
              }
              ${
                pendingApproval
                  ? `<button class="btn approve" id="act-approve" ${model.busyAction ? "disabled" : ""}>Approve ${esc(pendingApproval.stage_name)}</button>
                     <button class="btn danger" id="act-reject" ${model.busyAction ? "disabled" : ""}>Reject</button>`
                  : ""
              }
              ${
                g && g.status === "completed"
                  ? `<button class="btn approve" id="act-promote" ${model.busyAction ? "disabled" : ""}>Promote</button>`
                  : ""
              }
            </div>
          </div>

          <div class="graph-stage">
            ${
              model.error
                ? `<div class="error-banner">${esc(model.error)}</div>`
                : g
                  ? `<div style="transform: scale(${model.zoom}); transform-origin: center;">
                       ${renderGraphSvg(g, model.selectedStage)}
                     </div>`
                  : `<div class="empty-state">Connect to a kata-control node to inspect live workflow graphs.</div>`
            }
          </div>
        </section>

        <aside class="inspector">
          <div class="panel-head">
            <span>${selectedNode ? `Stage · ${esc(selectedNode.id)}` : "Execution Details"}</span>
          </div>
          <div class="inspector-body">
            ${
              selectedNode && g
                ? `
                  <dl class="kv">
                    <dt>State</dt><dd>${esc(selectedNode.state)}</dd>
                    <dt>Kind</dt><dd>${esc(selectedNode.kind)}</dd>
                    <dt>Agent</dt><dd>${esc(selectedNode.agent)}</dd>
                    <dt>Worker</dt><dd>${esc(selectedNode.worker_id ?? "—")}</dd>
                    <dt>Sandbox</dt><dd>${esc(selectedNode.sandbox ?? "—")}</dd>
                    <dt>Iterations</dt><dd>${selectedNode.iterations}</dd>
                    <dt>Duration</dt><dd>${fmtDuration(selectedNode.duration_ms)}</dd>
                  </dl>
                  <div class="stat-label">Stage Output (tail-bounded)</div>
                  <pre class="log-box">${esc(model.stageOutput ?? "Loading…")}</pre>
                `
                : g
                  ? `
                    <dl class="kv">
                      <dt>Execution</dt><dd>${esc(g.execution_id)}</dd>
                      <dt>Status</dt><dd>${esc(g.status)}</dd>
                      <dt>Topology</dt><dd>${g.is_cyclic ? `Cyclic (${g.loops.length} loop)` : "Acyclic DAG"}</dd>
                      <dt>Stages</dt><dd>${g.stats.completed_stages}/${g.stats.total_stages} done (${g.stats.active_stages} active)</dd>
                      <dt>Elapsed</dt><dd>${fmtDuration(g.elapsed_ms)}</dd>
                      <dt>Spend</dt><dd>${fmtUsd(g.running_cost_micro_usd)}</dd>
                      ${g.pause_reason ? `<dt>Pause Reason</dt><dd>${esc(g.pause_reason)}</dd>` : ""}
                    </dl>
                    ${g.error ? `<div class="error-banner">${esc(g.error)}</div>` : ""}
                    <div class="empty-state">Click any stage node in the graph to inspect its output.</div>
                  `
                  : `<div class="empty-state">No execution selected.</div>`
            }
          </div>
        </aside>
      </main>
    </div>
  `;

  // Wire listeners
  document.getElementById("conn-form")?.addEventListener("submit", (ev) => {
    ev.preventDefault();
    model.apiUrl = (document.getElementById("api-url") as HTMLInputElement).value.trim();
    model.token = (document.getElementById("api-token") as HTMLInputElement).value;
    reconnect();
  });

  document.getElementById("btn-refresh")?.addEventListener("click", () => {
    void refreshCluster();
  });

  root.querySelectorAll<HTMLButtonElement>("[data-filter]").forEach((btn) => {
    btn.addEventListener("click", () => {
      model.filter = btn.dataset.filter as AppModel["filter"];
      render();
    });
  });

  root.querySelectorAll<HTMLButtonElement>("[data-exec-id]").forEach((btn) => {
    btn.addEventListener("click", () => {
      model.selectedExecId = btn.dataset.execId ?? null;
      model.selectedStage = null;
      model.stageOutput = null;
      if (model.selectedExecId) {
        void refreshGraph(model.selectedExecId).then(render);
      }
    });
  });

  root.querySelectorAll<SVGGElement>("[data-stage-id]").forEach((el) => {
    el.addEventListener("click", () => {
      const stageId = el.dataset.stageId ?? null;
      model.selectedStage = stageId;
      model.stageOutput = "Loading…";
      render();
      if (model.selectedExecId && stageId) {
        void loadStageOutput(model.selectedExecId, stageId).then(render);
      }
    });
  });

  document.getElementById("zoom-in")?.addEventListener("click", () => {
    model.zoom = Math.min(2, +(model.zoom + 0.15).toFixed(2));
    render();
  });
  document.getElementById("zoom-out")?.addEventListener("click", () => {
    model.zoom = Math.max(0.4, +(model.zoom - 0.15).toFixed(2));
    render();
  });
  document.getElementById("zoom-reset")?.addEventListener("click", () => {
    model.zoom = 1;
    render();
  });

  if (g) {
    document.getElementById("act-pause")?.addEventListener("click", () => {
      void runAction(() => client.pause(g.execution_id));
    });
    document.getElementById("act-resume")?.addEventListener("click", () => {
      void runAction(() => client.resume(g.execution_id));
    });
    document.getElementById("act-cancel")?.addEventListener("click", () => {
      void runAction(() => client.cancel(g.execution_id));
    });
    document.getElementById("act-promote")?.addEventListener("click", () => {
      void runAction(() => client.promote(g.execution_id));
    });
    if (pendingApproval) {
      document.getElementById("act-approve")?.addEventListener("click", () => {
        void runAction(() => client.approve(g.execution_id, pendingApproval.assignment_id));
      });
      document.getElementById("act-reject")?.addEventListener("click", () => {
        const reason = window.prompt("Rejection reason:", "rejected via dashboard");
        if (reason !== null) {
          void runAction(() =>
            client.reject(g.execution_id, pendingApproval.assignment_id, reason),
          );
        }
      });
    }
  }
}

reconnect();
refreshTimer = window.setInterval(() => {
  if (document.visibilityState === "visible") {
    void refreshCluster();
  }
}, 4000);

window.addEventListener("beforeunload", () => {
  if (stopSse) stopSse();
  if (refreshTimer !== null) window.clearInterval(refreshTimer);
});
