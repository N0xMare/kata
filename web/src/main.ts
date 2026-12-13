import {
  KataApiClient,
  KataApiError,
  type CockpitTimelineEvent,
  type EventTransport,
  type ExecutionDiffResponse,
  type ExecutionGraph,
  type ExecutionSummary,
  type ExecutionTimelineResponse,
  type GraphNode,
  type WorkerSnapshot,
} from "./api";
import {
  applyCockpitSseFrame,
  createCockpitStreamState,
  extractReadableStageOutput,
  formatRelativeTime,
  formatSandboxBadge,
  formatTokens,
  formatUsd,
  mergeTimelineEvents,
  normalizeBearerToken,
  parseUnifiedDiff,
  renderDiffLinesSafe,
  resolveInitialConnection,
  validateHttpApiUrl,
  type CockpitStreamState,
} from "./cockpit";
import { buildGraphSvgElement, fmtDuration } from "./graph";
import { computeGraphLayout, isCompactJoinNode } from "./layout";

const STORAGE_URL_KEY = "kata.web.apiUrl";
const STORAGE_TOKEN_KEY = "kata.web.token";

type RunFilter = "all" | "active" | "failed";
type OverviewView = "overview" | "changes";

interface AppModel {
  apiUrl: string;
  token: string;
  sseState: "connected" | "reconnecting" | "disconnected";
  streamTransport: EventTransport;
  sseExecId: string | null;
  connectModalOpen: boolean;
  connecting: boolean;
  connectError: string | null;
  showToken: boolean;
  workersOpen: boolean;
  filter: RunFilter;
  runs: ExecutionSummary[];
  workers: WorkerSnapshot[];
  selectedRunId: string | null;
  selectedStage: string | null;
  overviewView: OverviewView;
  showRawOutput: boolean;
  graph: ExecutionGraph | null;
  timeline: ExecutionTimelineResponse | null;
  diff: ExecutionDiffResponse | null;
  stageOutput: string | null;
  approvalNote: string;
  stream: CockpitStreamState;
  zoom: number;
  panX: number;
  panY: number;
  graphDims: { width: number; height: number } | null;
  needsAutoFit: boolean;
  error: string | null;
  toast: { kind: "ok" | "error"; text: string } | null;
  busyAction: boolean;
}

const initialConn = resolveInitialConnection({
  search: window.location.search,
  savedUrl: localStorage.getItem(STORAGE_URL_KEY),
  savedToken: normalizeBearerToken(localStorage.getItem(STORAGE_TOKEN_KEY)),
});

const model: AppModel = {
  apiUrl: initialConn.apiUrl,
  token: normalizeBearerToken(initialConn.token),
  sseState: "disconnected",
  streamTransport: "sse",
  sseExecId: null,
  connectModalOpen: false,
  connecting: false,
  connectError: null,
  showToken: false,
  workersOpen: false,
  filter: "all",
  runs: [],
  workers: [],
  selectedRunId: null,
  selectedStage: null,
  overviewView: "overview",
  showRawOutput: false,
  graph: null,
  timeline: null,
  diff: null,
  stageOutput: null,
  approvalNote: "",
  stream: createCockpitStreamState(),
  zoom: 1,
  panX: 0,
  panY: 0,
  graphDims: null,
  needsAutoFit: true,
  error: null,
  toast: null,
  busyAction: false,
};

let client = new KataApiClient({ apiUrl: model.apiUrl, token: model.token });
let stopStream: (() => void) | null = null;
let refreshTimer: number | null = null;
let tickTimer: number | null = null;
let sseRefreshDebounce: number | null = null;
let toastTimer: number | null = null;
let loadSeq = 0;
let hasConnected = false;

interface ShellRefs {
  brandMark: HTMLSpanElement;
  connState: HTMLSpanElement;
  globalSafety: HTMLElement;
  workersBtn: HTMLButtonElement;
  workersBtnDot: HTMLSpanElement;
  workersBtnLabel: HTMLSpanElement;
  workersPopover: HTMLElement;
  sidebarCount: HTMLSpanElement;
  filtersBar: HTMLElement;
  runList: HTMLElement;
  runBar: HTMLElement;
  graphViewport: HTMLElement;
  graphTransform: HTMLElement;
  graphEmpty: HTMLElement;
  zoomLabel: HTMLButtonElement;
  inspectorHead: HTMLElement;
  inspectorBody: HTMLElement;
  toastBar: HTMLElement;
  modalBackdrop: HTMLElement;
  urlInput: HTMLInputElement;
  tokenInput: HTMLInputElement;
  tokenToggleBtn: HTMLButtonElement;
  modalError: HTMLElement;
  connectSubmitBtn: HTMLButtonElement;
  modalCloseBtn: HTMLButtonElement;
  modalCancelBtn: HTMLButtonElement;
}

let shell: ShellRefs | null = null;

function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  opts?: {
    className?: string;
    text?: string;
    title?: string;
    type?: string;
    disabled?: boolean;
    onClick?: (ev: MouseEvent) => void;
  },
  ...children: Array<Node | string | null | undefined>
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (opts?.className) node.className = opts.className;
  if (opts?.text !== undefined) node.textContent = opts.text;
  if (opts?.title) node.title = opts.title;
  if (opts?.type && "type" in node) {
    (node as HTMLButtonElement | HTMLInputElement).type = opts.type;
  }
  if (opts?.disabled && "disabled" in node) {
    (node as HTMLButtonElement).disabled = true;
  }
  if (opts?.onClick) {
    const handler = opts.onClick;
    (node as HTMLElement).addEventListener("click", (ev) => handler(ev));
  }
  for (const child of children) {
    if (child == null) continue;
    node.appendChild(typeof child === "string" ? document.createTextNode(child) : child);
  }
  return node;
}

function fmtClock(atMs: number): string {
  if (!Number.isFinite(atMs) || atMs <= 0) return "--:--:--";
  return new Date(atMs).toTimeString().slice(0, 8);
}

function isRunActive(status: ExecutionSummary["status"]): boolean {
  return status === "running" || status === "pending" || status === "paused";
}

function runElapsedMs(run: ExecutionSummary, nowMs: number = Date.now()): number | null {
  const start = run.started_at_ms ?? run.submitted_at_ms;
  if (!start || !Number.isFinite(start)) return null;
  const end =
    run.finished_at_ms && run.finished_at_ms > 0
      ? run.finished_at_ms
      : isRunActive(run.status)
        ? nowMs
        : start;
  return Math.max(0, end - start);
}

function runTotalTokens(run: ExecutionSummary): number {
  return (run.total_input_tokens ?? 0) + (run.total_output_tokens ?? 0);
}

function showToast(kind: "ok" | "error", text: string): void {
  model.toast = { kind, text };
  if (toastTimer !== null) window.clearTimeout(toastTimer);
  toastTimer = window.setTimeout(() => {
    model.toast = null;
    renderToast();
  }, 4200);
  renderToast();
}

function filteredRuns(): ExecutionSummary[] {
  const sorted = [...model.runs].sort((a, b) => b.submitted_at_ms - a.submitted_at_ms);
  if (model.filter === "active") return sorted.filter((r) => isRunActive(r.status));
  if (model.filter === "failed") return sorted.filter((r) => r.status === "failed");
  return sorted;
}

function activeRuns(): ExecutionSummary[] {
  return model.runs.filter((r) => isRunActive(r.status));
}

/* ── Live Event Stream (WS with SSE fallback) ── */
function bindEventStream(executionId: string | null): void {
  if (stopStream) {
    stopStream();
    stopStream = null;
  }
  model.sseExecId = executionId;
  if (!hasConnected) {
    model.sseState = "disconnected";
    renderTopbar();
    return;
  }

  model.sseState = "reconnecting";
  renderTopbar();

  stopStream = client.subscribeCockpitEvents(
    executionId,
    (frame) => {
      const next = applyCockpitSseFrame(model.stream, frame, model.selectedRunId);
      const shouldRefresh = next.needsRefresh;
      model.stream = { ...next, needsRefresh: false };
      if (frame.event === "progress") {
        renderGraphStage();
        renderInspector();
      }
      if (shouldRefresh) {
        scheduleStreamRefresh();
      }
    },
    (state) => {
      model.sseState = state;
      renderTopbar();
    },
    {
      since: model.stream.lastSeq,
      onTransport: (transport) => {
        model.streamTransport = transport;
      },
      onAuthError: (message) => {
        hasConnected = false;
        stopPolling();
        if (stopStream) {
          stopStream();
          stopStream = null;
        }
        model.sseState = "disconnected";
        renderTopbar();
        openConnectModal(message);
      },
    },
  );
}

function scheduleStreamRefresh(): void {
  if (sseRefreshDebounce !== null) return;
  sseRefreshDebounce = window.setTimeout(() => {
    sseRefreshDebounce = null;
    void refreshAll();
  }, 220);
}

function startPolling(): void {
  if (refreshTimer === null) {
    refreshTimer = window.setInterval(() => {
      if (hasConnected) void refreshAll();
    }, 5000);
  }
  if (tickTimer === null) {
    tickTimer = window.setInterval(() => {
      if (!hasConnected) return;
      if (activeRuns().length > 0) {
        renderRunList();
        renderRunBar();
      }
    }, 1000);
  }
}

function stopPolling(): void {
  if (refreshTimer !== null) {
    window.clearInterval(refreshTimer);
    refreshTimer = null;
  }
  if (tickTimer !== null) {
    window.clearInterval(tickTimer);
    tickTimer = null;
  }
}

/* ── Data Loading ── */
async function refreshAll(): Promise<void> {
  if (!hasConnected) return;
  try {
    const [runs, workers] = await Promise.all([
      client.listExecutions(),
      client.listWorkers().catch(() => [] as WorkerSnapshot[]),
    ]);
    model.runs = runs;
    model.workers = workers;
    model.error = null;

    if (!model.selectedRunId && runs.length > 0) {
      const sorted = filteredRuns();
      const first = sorted[0] ?? runs[0];
      if (first) {
        model.selectedRunId = first.id;
        model.needsAutoFit = true;
      }
    } else if (model.selectedRunId && !runs.some((r) => r.id === model.selectedRunId)) {
      const sorted = filteredRuns();
      model.selectedRunId = sorted[0]?.id ?? null;
      model.selectedStage = null;
      model.needsAutoFit = true;
    }

    renderTopbar();
    renderRunList();

    if (model.selectedRunId) {
      await loadSelectedRun(model.selectedRunId, false);
      if (model.sseExecId !== model.selectedRunId) {
        bindEventStream(model.selectedRunId);
      }
    } else {
      model.graph = null;
      model.timeline = null;
      model.diff = null;
      renderRunBar();
      renderGraphStage();
      renderInspector();
    }
  } catch (err) {
    if (err instanceof KataApiError && (err.status === 401 || err.status === 403)) {
      hasConnected = false;
      stopPolling();
      if (stopStream) {
        stopStream();
        stopStream = null;
      }
      model.sseState = "disconnected";
      renderTopbar();
      openConnectModal(err.message);
      return;
    }
    model.error = err instanceof Error ? err.message : String(err);
    renderGraphStage();
  }
}

async function loadSelectedRun(runId: string, resetStream: boolean): Promise<void> {
  const seq = ++loadSeq;
  if (resetStream) {
    model.stream = createCockpitStreamState();
    model.stageOutput = null;
    model.diff = null;
    model.overviewView = "overview";
    model.showRawOutput = false;
    model.needsAutoFit = true;
  }

  const [graphRes, timelineRes, diffRes] = await Promise.allSettled([
    client.getGraph(runId),
    client.getTimeline(runId, { limit: 150 }),
    client.getDiff(runId),
  ]);
  if (seq !== loadSeq) return;

  if (graphRes.status === "fulfilled") {
    model.graph = graphRes.value;
    model.error = null;
  } else {
    model.error =
      graphRes.reason instanceof Error ? graphRes.reason.message : String(graphRes.reason);
  }

  if (timelineRes.status === "fulfilled") {
    model.timeline = timelineRes.value;
  }
  if (diffRes.status === "fulfilled") {
    model.diff = diffRes.value;
  }

  if (model.selectedStage && model.graph) {
    if (!model.graph.nodes.some((n) => n.id === model.selectedStage)) {
      model.selectedStage = null;
    }
  }

  renderRunBar();
  renderGraphStage();
  renderInspector();

  if (model.selectedStage) {
    void loadStageOutput(runId, model.selectedStage);
  }
}

async function loadStageOutput(runId: string, stageId: string): Promise<void> {
  try {
    const out = await client.getStageOutput(runId, stageId);
    if (model.selectedRunId === runId && model.selectedStage === stageId) {
      model.stageOutput = typeof out === "string" ? out : JSON.stringify(out, null, 2);
      renderInspector();
    }
  } catch (err) {
    if (model.selectedRunId === runId && model.selectedStage === stageId) {
      model.stageOutput = err instanceof Error ? err.message : String(err);
      renderInspector();
    }
  }
}

function selectRun(runId: string): void {
  if (model.selectedRunId === runId) return;
  model.selectedRunId = runId;
  model.selectedStage = null;
  model.stageOutput = null;
  model.approvalNote = "";
  renderRunList();
  bindEventStream(runId);
  void loadSelectedRun(runId, true);
}

function selectStage(stageId: string | null): void {
  if (model.selectedStage === stageId) return;
  model.selectedStage = stageId;
  model.stageOutput = null;
  model.showRawOutput = false;
  renderGraphStage();
  renderInspector();
  if (stageId && model.selectedRunId) {
    void loadStageOutput(model.selectedRunId, stageId);
  }
}

/* ── Safety Actions (Pause / Resume / Stop / Global Kill Switch / Approval) ── */
async function runAction(
  label: string,
  fn: () => Promise<unknown>,
  okMessage: string,
): Promise<void> {
  if (model.busyAction) return;
  model.busyAction = true;
  renderTopbar();
  renderRunBar();
  renderInspector();
  try {
    await fn();
    showToast("ok", okMessage);
    await refreshAll();
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    showToast("error", `${label} failed: ${msg}`);
  } finally {
    model.busyAction = false;
    renderTopbar();
    renderRunBar();
    renderInspector();
  }
}

async function pauseAllActive(): Promise<void> {
  const targets = model.runs.filter((r) => r.status === "running" || r.status === "pending");
  if (targets.length === 0) return;
  await runAction(
    "Pause all",
    async () => {
      await Promise.all(targets.map((r) => client.pause(r.id)));
    },
    `Paused ${targets.length} active workflow${targets.length === 1 ? "" : "s"}.`,
  );
}

async function stopAllActive(): Promise<void> {
  const targets = activeRuns();
  if (targets.length === 0) return;
  if (
    !window.confirm(
      `Stop all ${targets.length} active workflow${targets.length === 1 ? "" : "s"}?`,
    )
  ) {
    return;
  }
  await runAction(
    "Stop all",
    async () => {
      await Promise.all(targets.map((r) => client.cancel(r.id)));
    },
    `Stopped ${targets.length} workflow${targets.length === 1 ? "" : "s"}.`,
  );
}

/* ── Connect Modal ── */
function openConnectModal(errorMsg: string | null = null): void {
  model.connectModalOpen = true;
  model.connectError = errorMsg;
  if (shell) {
    shell.urlInput.value = model.apiUrl;
    shell.tokenInput.value = model.token;
    shell.tokenInput.type = model.showToken ? "text" : "password";
    shell.tokenToggleBtn.textContent = model.showToken ? "Hide" : "Show";
  }
  renderConnectModal();
  if (shell) {
    window.setTimeout(() => {
      if (!shell) return;
      if (!shell.tokenInput.value) shell.tokenInput.focus();
      else shell.urlInput.focus();
    }, 0);
  }
}

function closeConnectModal(): void {
  model.connectModalOpen = false;
  model.connectError = null;
  renderConnectModal();
}

async function submitConnect(rawUrl: string, rawToken: string): Promise<void> {
  const validUrl = validateHttpApiUrl(rawUrl);
  if (!validUrl) {
    model.connectError = "API URL must be a valid http:// or https:// origin.";
    renderConnectModal();
    return;
  }
  const normalizedToken = normalizeBearerToken(rawToken);
  model.connecting = true;
  model.connectError = null;
  renderConnectModal();

  const probeClient = new KataApiClient({ apiUrl: validUrl, token: normalizedToken });
  try {
    await probeClient.health().catch(() => undefined);
    await probeClient.listExecutions(1);
    client = probeClient;
    model.apiUrl = validUrl;
    model.token = normalizedToken;
    hasConnected = true;
    localStorage.setItem(STORAGE_URL_KEY, validUrl);
    if (normalizedToken) {
      localStorage.setItem(STORAGE_TOKEN_KEY, normalizedToken);
    } else {
      localStorage.removeItem(STORAGE_TOKEN_KEY);
    }
    model.connecting = false;
    closeConnectModal();
    renderTopbar();
    startPolling();
    await refreshAll();
    if (!stopStream) bindEventStream(model.selectedRunId);
  } catch (err) {
    model.connecting = false;
    model.connectError = err instanceof Error ? err.message : String(err);
    renderConnectModal();
  }
}

/* ── Pan & Zoom Canvas Transform ── */
function applyGraphTransform(): void {
  if (!shell) return;
  shell.graphTransform.style.transform = `translate(${model.panX}px, ${model.panY}px) scale(${model.zoom})`;
  shell.zoomLabel.textContent = `${Math.round(model.zoom * 100)}%`;
}

function fitGraphToViewport(): void {
  if (!shell || !model.graphDims) return;
  const rect = shell.graphViewport.getBoundingClientRect();
  if (rect.width <= 0 || rect.height <= 0) return;
  const pad = 24;
  const scaleX = (rect.width - pad * 2) / model.graphDims.width;
  const scaleY = (rect.height - pad * 2) / model.graphDims.height;
  const targetZoom = Math.max(0.55, Math.min(1.08, Math.min(scaleX, scaleY)));
  model.zoom = Number(targetZoom.toFixed(3));
  model.panX = Math.round((rect.width - model.graphDims.width * model.zoom) / 2);
  model.panY = Math.round((rect.height - model.graphDims.height * model.zoom) / 2);
  model.needsAutoFit = false;
  applyGraphTransform();
}

function adjustZoom(factor: number, anchorX?: number, anchorY?: number): void {
  if (!shell) return;
  const rect = shell.graphViewport.getBoundingClientRect();
  const cx = anchorX ?? rect.width / 2;
  const cy = anchorY ?? rect.height / 2;
  const prevZoom = model.zoom;
  const nextZoom = Math.max(0.35, Math.min(2.0, Number((prevZoom * factor).toFixed(3))));
  if (nextZoom === prevZoom) return;
  const ratio = nextZoom / prevZoom;
  model.panX = cx - (cx - model.panX) * ratio;
  model.panY = cy - (cy - model.panY) * ratio;
  model.zoom = nextZoom;
  applyGraphTransform();
}

/* ── Shell Construction ── */
function mountShell(): void {
  const root = document.getElementById("app")!;

  const brandMark = el("span", { className: "brand-mark disconnected" });
  const connState = el("span", { className: "conn-state", text: "Offline" });
  const brand = el("div", { className: "brand" }, brandMark, el("span", { text: "kata" }), connState);

  const globalSafety = el("div", { className: "global-safety hidden" });

  const workersBtnDot = el("span", { className: "sdot completed" });
  const workersBtnLabel = el("span", { text: "0 workers" });
  const workersBtn = el(
    "button",
    {
      className: "pill-btn",
      type: "button",
      title: "Show worker fleet",
      onClick: (ev) => {
        ev.stopPropagation();
        model.workersOpen = !model.workersOpen;
        renderWorkersPopover();
      },
    },
    workersBtnDot,
    workersBtnLabel,
  );
  const workersPopover = el("div", { className: "workers-popover hidden" });
  workersPopover.addEventListener("click", (ev) => ev.stopPropagation());
  const workersWrap = el("div", { className: "popover-wrap" }, workersBtn, workersPopover);

  const connBtn = el("button", {
    className: "pill-btn subtle",
    type: "button",
    text: "Connection",
    title: "Configure control endpoint",
    onClick: () => openConnectModal(null),
  });

  const topbar = el(
    "header",
    { className: "topbar" },
    brand,
    el("div", { className: "topbar-right" }, globalSafety, workersWrap, connBtn),
  );

  // Left Sidebar: Runs
  const sidebarCount = el("span", { className: "sidebar-count", text: "0" });
  const filtersBar = el("div", { className: "filters" });
  const runList = el("div", { className: "run-list" });
  const sidebar = el(
    "aside",
    { className: "sidebar" },
    el(
      "div",
      { className: "sidebar-head" },
      el("span", { className: "sidebar-title", text: "Runs" }),
      sidebarCount,
    ),
    filtersBar,
    runList,
  );

  // Center Hero Canvas
  const runBar = el("div", { className: "run-bar" });
  const graphTransform = el("div", { className: "graph-transform" });
  const graphEmpty = el("div", { className: "graph-empty" });
  const zoomLabel = el("button", {
    className: "zoom-btn",
    type: "button",
    text: "100%",
    title: "Reset zoom & center (f)",
    onClick: () => fitGraphToViewport(),
  });
  const zoomPill = el(
    "div",
    { className: "zoom-pill" },
    el("button", {
      className: "zoom-btn",
      type: "button",
      text: "−",
      title: "Zoom out",
      onClick: () => adjustZoom(0.85),
    }),
    zoomLabel,
    el("button", {
      className: "zoom-btn",
      type: "button",
      text: "+",
      title: "Zoom in",
      onClick: () => adjustZoom(1.18),
    }),
    el("button", {
      className: "zoom-btn",
      type: "button",
      text: "Fit",
      title: "Fit graph to view (f)",
      onClick: () => fitGraphToViewport(),
    }),
  );
  zoomPill.addEventListener("pointerdown", (ev) => ev.stopPropagation());
  zoomPill.addEventListener("click", (ev) => ev.stopPropagation());

  const graphViewport = el(
    "div",
    { className: "graph-viewport" },
    graphTransform,
    graphEmpty,
    zoomPill,
  );

  // Interactive pan & wheel zoom
  let dragStart: { x: number; y: number; panX: number; panY: number; moved: boolean } | null = null;
  graphViewport.addEventListener("pointerdown", (ev) => {
    if (ev.button !== 0) return;
    const target = ev.target as Element | null;
    if (target?.closest(".graph-node")) return;
    dragStart = { x: ev.clientX, y: ev.clientY, panX: model.panX, panY: model.panY, moved: false };
    graphViewport.classList.add("dragging");
    graphViewport.setPointerCapture(ev.pointerId);
  });
  graphViewport.addEventListener("pointermove", (ev) => {
    if (!dragStart) return;
    const dx = ev.clientX - dragStart.x;
    const dy = ev.clientY - dragStart.y;
    if (Math.abs(dx) > 3 || Math.abs(dy) > 3) dragStart.moved = true;
    model.panX = dragStart.panX + dx;
    model.panY = dragStart.panY + dy;
    applyGraphTransform();
  });
  const endDrag = (ev: PointerEvent) => {
    if (!dragStart) return;
    const wasClick = !dragStart.moved;
    dragStart = null;
    graphViewport.classList.remove("dragging");
    try {
      graphViewport.releasePointerCapture(ev.pointerId);
    } catch {
      // ignore if capture already released
    }
    if (wasClick && model.selectedStage !== null) {
      selectStage(null);
    }
  };
  graphViewport.addEventListener("pointerup", endDrag);
  graphViewport.addEventListener("pointercancel", endDrag);
  graphViewport.addEventListener(
    "wheel",
    (ev) => {
      ev.preventDefault();
      const rect = graphViewport.getBoundingClientRect();
      const ax = ev.clientX - rect.left;
      const ay = ev.clientY - rect.top;
      const factor = ev.deltaY < 0 ? 1.1 : 0.91;
      adjustZoom(factor, ax, ay);
    },
    { passive: false },
  );

  const centerCol = el("main", { className: "center-col" }, runBar, graphViewport);

  // Right Contextual Inspector
  const inspectorHead = el("div", { className: "inspector-head" });
  const inspectorBody = el("div", { className: "inspector-body" });
  const inspector = el("aside", { className: "inspector" }, inspectorHead, inspectorBody);

  const toastBar = el("div", { className: "toast-bar hidden" });

  // Connect Modal
  const urlInput = el("input", { type: "url" });
  urlInput.id = "api-url";
  urlInput.placeholder = "https://your-kata-host";
  urlInput.required = true;
  urlInput.value = model.apiUrl;

  const tokenInput = el("input", { type: "password" });
  tokenInput.id = "api-token";
  tokenInput.placeholder = "Optional if behind Cloudflare Access";
  tokenInput.autocomplete = "off";
  tokenInput.value = model.token;

  const tokenToggleBtn = el("button", {
    className: "pill-btn",
    type: "button",
    text: "Show",
    onClick: () => {
      model.showToken = !model.showToken;
      tokenInput.type = model.showToken ? "text" : "password";
      tokenToggleBtn.textContent = model.showToken ? "Hide" : "Show";
    },
  });

  const modalError = el("div", { className: "error-card hidden" });
  const connectSubmitBtn = el("button", {
    className: "pill-btn primary",
    type: "submit",
    text: "Connect",
  });
  const modalCloseBtn = el("button", {
    className: "pill-btn subtle",
    type: "button",
    text: "✕",
    onClick: () => closeConnectModal(),
  });
  const modalCancelBtn = el("button", {
    className: "pill-btn",
    type: "button",
    text: "Cancel",
    onClick: () => closeConnectModal(),
  });

  const connForm = el(
    "form",
    { className: "conn-form" },
    el("div", { className: "field" }, el("label", { text: "Control URL" }), urlInput),
    el(
      "div",
      { className: "field" },
      el("label", { text: "API Token" }),
      el("div", { className: "token-row" }, tokenInput, tokenToggleBtn),
    ),
    modalError,
    el("div", { className: "modal-foot" }, modalCancelBtn, connectSubmitBtn),
  );
  connForm.addEventListener("submit", (ev) => {
    ev.preventDefault();
    void submitConnect(urlInput.value, tokenInput.value);
  });

  const modalBackdrop = el(
    "div",
    { className: "modal-backdrop hidden" },
    el(
      "div",
      { className: "modal-card" },
      el(
        "div",
        { className: "modal-head" },
        el("span", { className: "modal-title", text: "Connect to kata" }),
        modalCloseBtn,
      ),
      connForm,
    ),
  );
  modalBackdrop.addEventListener("click", (ev) => {
    if (ev.target === modalBackdrop && hasConnected) closeConnectModal();
  });

  const shellEl = el(
    "div",
    { className: "shell" },
    topbar,
    el("div", { className: "workspace" }, sidebar, centerCol, inspector),
    toastBar,
    modalBackdrop,
  );
  root.replaceChildren(shellEl);

  shell = {
    brandMark,
    connState,
    globalSafety,
    workersBtn,
    workersBtnDot,
    workersBtnLabel,
    workersPopover,
    sidebarCount,
    filtersBar,
    runList,
    runBar,
    graphViewport,
    graphTransform,
    graphEmpty,
    zoomLabel,
    inspectorHead,
    inspectorBody,
    toastBar,
    modalBackdrop,
    urlInput,
    tokenInput,
    tokenToggleBtn,
    modalError,
    connectSubmitBtn,
    modalCloseBtn,
    modalCancelBtn,
  };

  // Close workers popover on outside click
  window.addEventListener("click", () => {
    if (model.workersOpen) {
      model.workersOpen = false;
      renderWorkersPopover();
    }
  });

  // Keyboard shortcuts
  window.addEventListener("keydown", (ev) => {
    const tag = (ev.target as HTMLElement | null)?.tagName;
    const isInput = tag === "INPUT" || tag === "TEXTAREA";
    if (ev.key === "Escape") {
      if (model.connectModalOpen && hasConnected) {
        closeConnectModal();
      } else if (model.workersOpen) {
        model.workersOpen = false;
        renderWorkersPopover();
      } else if (model.selectedStage !== null) {
        selectStage(null);
      }
      return;
    }
    if (isInput || model.connectModalOpen) return;

    if (ev.key === "f") {
      fitGraphToViewport();
    } else if (ev.key === "j" || ev.key === "k") {
      const list = filteredRuns();
      if (list.length === 0) return;
      const curIdx = list.findIndex((r) => r.id === model.selectedRunId);
      const nextIdx =
        ev.key === "j"
          ? Math.min(list.length - 1, curIdx + 1)
          : Math.max(0, curIdx <= 0 ? 0 : curIdx - 1);
      if (list[nextIdx]) selectRun(list[nextIdx].id);
    }
  });

  window.addEventListener("resize", () => {
    if (model.graphDims) fitGraphToViewport();
  });
}

/* ── Rendering ── */
function renderTopbar(): void {
  if (!shell) return;
  shell.brandMark.className = `brand-mark ${model.sseState}`;
  shell.connState.textContent =
    model.sseState === "connected"
      ? "Live"
      : model.sseState === "reconnecting"
        ? "Reconnecting"
        : "Offline";

  // Global kill/pause switch (ONLY visible when >=1 run is active)
  const act = activeRuns();
  const runningCount = act.filter((r) => r.status === "running" || r.status === "pending").length;
  if (act.length > 0) {
    shell.globalSafety.className = "global-safety";
    const safetyChildren: Node[] = [
      el("span", {
        className: "global-safety-count",
        text: `${act.length} active`,
      }),
    ];
    if (runningCount > 0) {
      safetyChildren.push(
        el("button", {
          className: "pill-btn sm warn",
          type: "button",
          text: "Pause all",
          disabled: model.busyAction,
          onClick: () => void pauseAllActive(),
        }),
      );
    }
    safetyChildren.push(
      el("button", {
        className: "pill-btn sm danger",
        type: "button",
        text: "Stop all",
        disabled: model.busyAction,
        onClick: () => void stopAllActive(),
      }),
    );
    shell.globalSafety.replaceChildren(...safetyChildren);
  } else {
    shell.globalSafety.className = "global-safety hidden";
    shell.globalSafety.replaceChildren();
  }

  // Workers summary pill
  const aliveWorkers = model.workers.filter((w) => w.alive);
  const activeSlots = aliveWorkers.reduce((s, w) => s + (w.active_assignment_count || 0), 0);
  const totalSlots = aliveWorkers.reduce((s, w) => s + (w.slots || 0), 0);
  shell.workersBtnDot.className = `sdot ${aliveWorkers.length > 0 ? "completed" : "cancelled"}`;
  shell.workersBtnLabel.textContent =
    activeSlots > 0
      ? `${aliveWorkers.length} workers · ${activeSlots}/${totalSlots}`
      : `${aliveWorkers.length} worker${aliveWorkers.length === 1 ? "" : "s"}`;

  renderWorkersPopover();
}

function renderWorkersPopover(): void {
  if (!shell) return;
  if (!model.workersOpen) {
    shell.workersPopover.className = "workers-popover hidden";
    return;
  }
  shell.workersPopover.className = "workers-popover";
  const alive = model.workers.filter((w) => w.alive).length;
  const rows: Node[] = [
    el(
      "div",
      { className: "workers-popover-head" },
      el("span", { text: "Workers" }),
      el("span", { text: `${alive}/${model.workers.length} online` }),
    ),
  ];
  if (model.workers.length === 0) {
    rows.push(el("div", { className: "empty-note", text: "No workers connected." }));
  } else {
    for (const w of model.workers) {
      const isoCap = w.capabilities.find((c) => c.startsWith("isolation:"));
      const isoLabel = formatSandboxBadge(isoCap ? isoCap.slice("isolation:".length) : null);
      rows.push(
        el(
          "div",
          { className: "worker-row" },
          el(
            "div",
            { className: "worker-row-left" },
            el("span", { className: `sdot ${w.alive ? "completed" : "cancelled"}` }),
            el(
              "div",
              {},
              el("div", { className: "worker-name", text: w.name || w.id.slice(0, 14) }),
              isoLabel ? el("div", { className: "worker-caps", text: isoLabel }) : null,
            ),
          ),
          el("span", {
            className: "worker-slots",
            text: `${w.active_assignment_count}/${w.slots}`,
          }),
        ),
      );
    }
  }
  shell.workersPopover.replaceChildren(...rows);
}

function renderFilters(): void {
  if (!shell) return;
  const items: Array<{ id: RunFilter; label: string }> = [
    { id: "all", label: "All" },
    { id: "active", label: "Active" },
    { id: "failed", label: "Failed" },
  ];
  shell.filtersBar.replaceChildren(
    ...items.map((f) =>
      el("button", {
        className: `chip ${model.filter === f.id ? "active" : ""}`,
        type: "button",
        text: f.label,
        onClick: () => {
          model.filter = f.id;
          renderFilters();
          renderRunList();
        },
      }),
    ),
  );
}

function renderRunList(): void {
  if (!shell) return;
  const list = filteredRuns();
  shell.sidebarCount.textContent = String(list.length);
  const now = Date.now();

  if (list.length === 0) {
    shell.runList.replaceChildren(
      el("div", {
        className: "empty-note",
        text: hasConnected ? "No matching workflow runs." : "Not connected.",
      }),
    );
    return;
  }

  shell.runList.replaceChildren(
    ...list.map((r) => {
      const dur = runElapsedMs(r, now);
      const tok = runTotalTokens(r);
      const isSelected = r.id === model.selectedRunId;
      return el(
        "button",
        {
          className: `run-item ${isSelected ? "selected" : ""}`,
          type: "button",
          onClick: () => selectRun(r.id),
        },
        el(
          "div",
          { className: "run-row-top" },
          el("span", { className: `sdot ${r.status}` }),
          el("span", { className: "run-name", text: r.workflow_name }),
        ),
        el(
          "div",
          { className: "run-row-sub" },
          el("span", { text: formatRelativeTime(r.submitted_at_ms, now) }),
          dur !== null ? el("span", { className: "run-dur", text: `· ${fmtDuration(dur)}` }) : null,
          tok > 0 ? el("span", { className: "run-tok", text: `${formatTokens(tok)} tok` }) : null,
        ),
      );
    }),
  );
}

function renderRunBar(): void {
  if (!shell) return;
  const g = model.graph;
  if (!g) {
    shell.runBar.replaceChildren(
      el("div", { className: "run-bar-left" }, el("span", { className: "run-bar-meta", text: "Select a workflow run" })),
    );
    return;
  }

  const now = Date.now();
  const isActive = isRunActive(g.status);
  const liveElapsed =
    isActive && (g.started_at_ms || g.submitted_at_ms)
      ? Math.max(g.elapsed_ms, now - (g.started_at_ms ?? g.submitted_at_ms))
      : g.elapsed_ms;

  const visibleStages = g.nodes.filter((n) => n.kind !== "join" && !n.id.startsWith("__parallel_join_"));
  const doneVisible = visibleStages.filter((n) => n.state === "completed").length;

  const metaParts: string[] = [
    `${doneVisible}/${visibleStages.length || g.stats.total_stages} stages`,
    fmtDuration(liveElapsed),
  ];

  if (g.loops.length > 0) {
    const lp = g.loops[0];
    metaParts.push(`iter ${lp.current_iteration}/${lp.max_iterations}`);
  }

  const tokensSettled = g.escrow?.tokens_settled ?? 0;
  const summaryRun = model.runs.find((r) => r.id === g.execution_id);
  const totalTok = Math.max(tokensSettled, summaryRun ? runTotalTokens(summaryRun) : 0);
  if (totalTok > 0) {
    metaParts.push(`${formatTokens(totalTok)} tok`);
  }
  if (g.running_cost_micro_usd > 0) {
    metaParts.push(formatUsd(g.running_cost_micro_usd));
  }

  const left = el(
    "div",
    { className: "run-bar-left" },
    el("span", { className: `badge ${g.status}`, text: g.status.replace("_", " ") }),
    el("span", { className: "run-bar-title", text: g.workflow_name }),
    el("span", { className: "run-bar-meta", text: metaParts.join(" · ") }),
  );

  const actions = el("div", { className: "run-bar-actions" });
  if (g.pending_approvals.length > 0) {
    actions.append(
      el("span", {
        className: "badge awaiting_approval",
        text: `Approval needed`,
      }),
    );
  }
  if (g.status === "running" || g.status === "pending") {
    actions.append(
      el("button", {
        className: "pill-btn warn",
        type: "button",
        text: "Pause",
        disabled: model.busyAction,
        onClick: () =>
          void runAction(
            "Pause",
            () => client.pause(g.execution_id),
            `Paused ${g.workflow_name}.`,
          ),
      }),
    );
  } else if (g.status === "paused") {
    actions.append(
      el("button", {
        className: "pill-btn primary",
        type: "button",
        text: "Resume",
        disabled: model.busyAction,
        onClick: () =>
          void runAction(
            "Resume",
            () => client.resume(g.execution_id),
            `Resumed ${g.workflow_name}.`,
          ),
      }),
    );
  }
  if (isActive) {
    actions.append(
      el("button", {
        className: "pill-btn danger",
        type: "button",
        text: "Stop",
        disabled: model.busyAction,
        onClick: () => {
          if (window.confirm(`Stop workflow "${g.workflow_name}"?`)) {
            void runAction(
              "Stop",
              () => client.cancel(g.execution_id),
              `Stopped ${g.workflow_name}.`,
            );
          }
        },
      }),
    );
  }

  shell.runBar.replaceChildren(left, actions);
}

function renderGraphStage(): void {
  if (!shell) return;
  if (model.error && !model.graph) {
    shell.graphTransform.replaceChildren();
    shell.graphEmpty.className = "graph-empty";
    shell.graphEmpty.replaceChildren(el("div", { className: "error-card", text: model.error }));
    return;
  }
  if (!model.graph) {
    shell.graphTransform.replaceChildren();
    shell.graphEmpty.className = "graph-empty";
    shell.graphEmpty.replaceChildren(
      el("strong", { text: hasConnected ? "No workflow selected" : "Connect to kata" }),
      el("span", {
        text: hasConnected
          ? "Start a workflow from your agent or CLI to watch it live here."
          : "Sign in or connect to view live workflow graphs.",
      }),
    );
    return;
  }

  shell.graphEmpty.className = "graph-empty hidden";
  const built = buildGraphSvgElement(
    document,
    model.graph,
    model.selectedStage,
    (stageId) => selectStage(stageId),
    model.stream.liveStagePreviews,
  );
  model.graphDims = { width: built.width, height: built.height };
  shell.graphTransform.replaceChildren(built.svg);
  if (model.needsAutoFit) {
    fitGraphToViewport();
  } else {
    applyGraphTransform();
  }
}

function renderApprovalBlock(g: ExecutionGraph, stageFilter: string | null): HTMLElement | null {
  const pending = stageFilter
    ? g.pending_approvals.find((a) => a.stage_name === stageFilter)
    : g.pending_approvals[0];
  if (!pending) return null;

  const noteInput = el("input", {
    className: "approval-input",
    type: "text",
  });
  noteInput.placeholder = "Optional note (e.g. guidance or rejection reason)";
  noteInput.value = model.approvalNote;
  noteInput.addEventListener("input", () => {
    model.approvalNote = noteInput.value;
  });

  return el(
    "div",
    { className: "approval-card" },
    el("div", { className: "approval-head", text: `Approval needed · ${pending.stage_name}` }),
    pending.reason ? el("div", { className: "approval-reason", text: pending.reason }) : null,
    noteInput,
    el(
      "div",
      { className: "approval-actions" },
      el("button", {
        className: "pill-btn approve",
        type: "button",
        text: "Approve",
        disabled: model.busyAction,
        onClick: () =>
          void runAction(
            "Approve",
            () =>
              client.approve(
                g.execution_id,
                pending.assignment_id,
                model.approvalNote.trim() || undefined,
              ),
            `Approved stage ${pending.stage_name}.`,
          ),
      }),
      el("button", {
        className: "pill-btn danger",
        type: "button",
        text: "Reject",
        disabled: model.busyAction,
        onClick: () =>
          void runAction(
            "Reject",
            () =>
              client.reject(
                g.execution_id,
                pending.assignment_id,
                model.approvalNote.trim() || "Rejected from web UI",
              ),
            `Rejected stage ${pending.stage_name}.`,
          ),
      }),
    ),
  );
}

function renderInspector(): void {
  if (!shell) return;
  const g = model.graph;
  if (!g) {
    shell.inspectorHead.replaceChildren(
      el("span", { className: "inspector-title", text: "Inspector" }),
    );
    shell.inspectorBody.replaceChildren(
      el("div", { className: "empty-note", text: "Click any run or stage to inspect live output." }),
    );
    return;
  }

  const selectedNode: GraphNode | null = model.selectedStage
    ? g.nodes.find((n) => n.id === model.selectedStage) ?? null
    : null;

  if (selectedNode) {
    renderStageInspector(g, selectedNode);
  } else {
    renderRunOverviewInspector(g);
  }
}

function renderStageInspector(g: ExecutionGraph, node: GraphNode): void {
  if (!shell) return;
  shell.inspectorHead.replaceChildren(
    el(
      "div",
      { className: "inspector-head-left" },
      el("button", {
        className: "pill-btn subtle",
        type: "button",
        text: "← Run",
        title: "Back to run overview (Esc)",
        onClick: () => selectStage(null),
      }),
      el("span", { className: "inspector-title", text: node.id }),
    ),
    el("span", { className: `badge ${node.state}`, text: node.state.replace("_", " ") }),
  );

  const items: Node[] = [];
  const approval = renderApprovalBlock(g, node.id);
  if (approval) items.push(approval);

  const tail = model.timeline?.stage_logs.find((l) => l.stage === node.id) ?? null;
  const rawSource =
    model.stageOutput ??
    (tail?.stdout_tail && tail.stdout_tail.length > 0 ? tail.stdout_tail : null);
  const parsed = extractReadableStageOutput(rawSource);

  // Compact metadata chips
  const chips: Node[] = [];
  const modelLabel = parsed.model ?? tail?.model_reported ?? (node.agent || node.kind);
  if (modelLabel) {
    chips.push(el("span", { className: "meta-chip" }, el("strong", { text: modelLabel })));
  }
  if (node.worker_id) {
    chips.push(el("span", { className: "meta-chip", text: node.worker_id }));
  }
  const sb = formatSandboxBadge(node.sandbox);
  if (sb) {
    chips.push(el("span", { className: "meta-chip", text: sb }));
  }
  if (node.duration_ms != null) {
    chips.push(el("span", { className: "meta-chip", text: fmtDuration(node.duration_ms) }));
  }
  if (node.iterations > 1) {
    chips.push(el("span", { className: "meta-chip", text: `${node.iterations} iters` }));
  }
  if (parsed.tokensLabel) {
    chips.push(el("span", { className: "meta-chip", text: parsed.tokensLabel }));
  }
  if (chips.length > 0) {
    items.push(el("div", { className: "meta-chips" }, ...chips));
  }

  // Live streaming lines while running
  const liveLines = model.stream.liveStagePreviews[node.id] ?? [];
  if (liveLines.length > 0 || node.live_preview) {
    const text = liveLines.length > 0 ? liveLines.join("\n") : (node.live_preview ?? "");
    items.push(
      el("div", { className: "section-bar" }, el("span", { className: "section-label", text: "Live Stream" })),
      el("pre", { className: "output-box live", text }),
    );
  }

  // Main readable output (with subtle Raw JSON toggle when unwrapped)
  const outHeader = el(
    "div",
    { className: "section-bar" },
    el("span", { className: "section-label", text: "Output" }),
    parsed.isStructuredEnvelope
      ? el("button", {
          className: "pill-btn subtle sm",
          type: "button",
          text: model.showRawOutput ? "Clean view" : "Raw JSON",
          onClick: () => {
            model.showRawOutput = !model.showRawOutput;
            renderInspector();
          },
        })
      : null,
  );
  const outText =
    model.stageOutput === null && !tail?.stdout_tail
      ? node.state === "pending"
        ? "Waiting to run…"
        : node.state === "running"
          ? "Running…"
          : "Loading output…"
      : model.showRawOutput
        ? parsed.raw
        : parsed.primary || "No output recorded.";

  items.push(outHeader, el("pre", { className: "output-box", text: outText }));

  const stderrText = parsed.stderr ?? (tail?.stderr_tail?.trim() || null);
  if (stderrText) {
    items.push(
      el("div", { className: "section-bar" }, el("span", { className: "section-label", text: "Stderr" })),
      el("pre", { className: "output-box stderr", text: stderrText }),
    );
  }

  // Stage-scoped events
  const stageEvents = mergeTimelineEvents(
    model.timeline?.events ?? [],
    model.stream.liveEvents,
    "all",
    node.id,
  );
  if (stageEvents.length > 0) {
    items.push(
      el("div", { className: "section-bar" }, el("span", { className: "section-label", text: "Events" })),
      renderActivityList(stageEvents),
    );
  }

  shell.inspectorBody.replaceChildren(...items);
}

function renderRunOverviewInspector(g: ExecutionGraph): void {
  if (!shell) return;
  const diffFiles = model.diff?.available ? model.diff.changed_files.length : 0;

  const headNodes: Node[] = [
    el("span", {
      className: "inspector-title",
      text: model.overviewView === "changes" ? `Changes (${diffFiles})` : "Overview",
    }),
  ];
  if (diffFiles > 0) {
    headNodes.push(
      el("button", {
        className: `chip ${model.overviewView === "changes" ? "active" : ""}`,
        type: "button",
        text: model.overviewView === "changes" ? "Overview" : `Changes (${diffFiles})`,
        onClick: () => {
          model.overviewView = model.overviewView === "changes" ? "overview" : "changes";
          renderInspector();
        },
      }),
    );
  }
  shell.inspectorHead.replaceChildren(...headNodes);

  if (model.overviewView === "changes" && model.diff?.available) {
    const parsed = parseUnifiedDiff(model.diff.diff);
    if (parsed.length === 0) {
      shell.inspectorBody.replaceChildren(
        el("div", { className: "empty-note", text: "No textual diff changes." }),
      );
      return;
    }
    const diffBox = el("div", { className: "diff-viewer" });
    renderDiffLinesSafe(document, diffBox, parsed);
    shell.inspectorBody.replaceChildren(diffBox);
    return;
  }

  const items: Node[] = [];

  if (g.error) {
    items.push(el("div", { className: "error-card", text: g.error }));
  }

  const approval = renderApprovalBlock(g, null);
  if (approval) items.push(approval);

  // Stages clickable summary list in topological graph order (exclude synthetic joins)
  const layoutOrder = new Map<string, number>();
  computeGraphLayout(g).nodes.forEach((pn, idx) => layoutOrder.set(pn.node.id, pn.layer * 1000 + idx));
  const visibleNodes = g.nodes
    .filter((n) => !isCompactJoinNode(n))
    .sort((a, b) => (layoutOrder.get(a.id) ?? 0) - (layoutOrder.get(b.id) ?? 0));
  items.push(
    el("div", { className: "section-bar" }, el("span", { className: "section-label", text: `Stages (${visibleNodes.length})` })),
    el(
      "div",
      { className: "stage-list" },
      ...visibleNodes.map((n) => {
        const subParts = [n.agent || n.kind, n.worker_id, formatSandboxBadge(n.sandbox)].filter(Boolean);
        return el(
          "button",
          {
            className: "stage-row",
            type: "button",
            onClick: () => selectStage(n.id),
          },
          el("span", { className: `sdot ${n.state}` }),
          el(
            "div",
            { className: "stage-row-main" },
            el("div", { className: "stage-row-name", text: n.id }),
            el("div", { className: "stage-row-sub", text: subParts.join(" · ") }),
          ),
          el(
            "div",
            { className: "stage-row-right" },
            n.iterations > 1 ? el("span", { className: "iter-tag", text: `×${n.iterations}` }) : null,
            el("span", { text: fmtDuration(n.duration_ms) }),
          ),
        );
      }),
    ),
  );

  // Clean activity feed (chronologically sorted & deduplicated across durable + live frames)
  const rawEvents = mergeTimelineEvents(
    model.timeline?.events ?? [],
    model.stream.liveEvents,
    "all",
    null,
  );
  const seenKeys = new Set<string>();
  const events = rawEvents
    .filter((ev) => {
      const k = `${ev.at_ms}|${ev.stage ?? ""}|${ev.detail ?? ev.state ?? ""}`;
      if (seenKeys.has(k)) return false;
      seenKeys.add(k);
      return true;
    })
    .sort((a, b) => a.at_ms - b.at_ms);
  if (events.length > 0) {
    items.push(
      el("div", { className: "section-bar" }, el("span", { className: "section-label", text: "Activity" })),
      renderActivityList(events.slice(-40)),
    );
  }

  // Quiet run footer (click to copy full ID)
  const shortId =
    g.execution_id.length > 14
      ? `${g.execution_id.slice(0, 8)}…${g.execution_id.slice(-4)}`
      : g.execution_id;
  const copyBtn = el("button", {
    className: "copy-id",
    type: "button",
    text: `Run ${shortId}`,
    title: `Copy full ID: ${g.execution_id}`,
    onClick: () => {
      void navigator.clipboard?.writeText(g.execution_id);
      showToast("ok", `Copied ${g.execution_id}`);
    },
  });
  const tokensSettled = g.escrow?.tokens_settled ?? 0;
  const rightFoot =
    g.running_cost_micro_usd > 0
      ? `${formatUsd(g.running_cost_micro_usd)}${tokensSettled > 0 ? ` · ${formatTokens(tokensSettled)} tok` : ""}`
      : tokensSettled > 0
        ? `${formatTokens(tokensSettled)} tok`
        : "";
  items.push(el("div", { className: "run-footer" }, copyBtn, el("span", { text: rightFoot })));

  shell.inspectorBody.replaceChildren(...items);
}

function renderActivityList(events: CockpitTimelineEvent[]): HTMLElement {
  return el(
    "div",
    { className: "activity-list" },
    ...events.map((ev) => {
      const clickable = Boolean(ev.stage);
      return el(
        "div",
        {
          className: `activity-row ${clickable ? "clickable" : ""}`,
          onClick: clickable ? () => selectStage(ev.stage ?? null) : undefined,
        },
        el("span", { className: "activity-time", text: fmtClock(ev.at_ms) }),
        ev.stage ? el("span", { className: "activity-stage", text: ev.stage }) : null,
        el("span", { className: "activity-detail", text: ev.detail || ev.state || ev.kind }),
      );
    }),
  );
}

function renderToast(): void {
  if (!shell) return;
  if (!model.toast) {
    shell.toastBar.className = "toast-bar hidden";
    shell.toastBar.textContent = "";
    return;
  }
  shell.toastBar.className = `toast-bar ${model.toast.kind}`;
  shell.toastBar.textContent = model.toast.text;
}

function renderConnectModal(): void {
  if (!shell) return;
  shell.modalBackdrop.className = model.connectModalOpen ? "modal-backdrop" : "modal-backdrop hidden";
  shell.connectSubmitBtn.disabled = model.connecting;
  shell.connectSubmitBtn.textContent = model.connecting ? "Connecting…" : "Connect";
  shell.modalCloseBtn.className = hasConnected ? "pill-btn subtle" : "pill-btn subtle hidden";
  shell.modalCancelBtn.className = hasConnected ? "pill-btn" : "pill-btn hidden";
  if (model.connectError) {
    shell.modalError.className = "error-card";
    shell.modalError.textContent = model.connectError;
  } else {
    shell.modalError.className = "error-card hidden";
    shell.modalError.textContent = "";
  }
}

/* ── Boot ── */
async function trySameOriginCookieConnect(): Promise<boolean> {
  try {
    const probe = new KataApiClient({ apiUrl: model.apiUrl, token: "" });
    await probe.health().catch(() => undefined);
    await probe.listExecutions(1);
    client = probe;
    model.token = "";
    hasConnected = true;
    renderTopbar();
    startPolling();
    await refreshAll();
    if (!stopStream) bindEventStream(model.selectedRunId);
    return true;
  } catch {
    return false;
  }
}

function reconnect(): void {
  hasConnected = true;
  startPolling();
  void client
    .health()
    .catch(() => undefined)
    .then(() => refreshAll())
    .then(() => {
      if (hasConnected && !stopStream) bindEventStream(model.selectedRunId);
    });
}

function boot(): void {
  mountShell();
  renderFilters();
  renderTopbar();
  renderRunList();
  renderRunBar();
  renderGraphStage();
  renderInspector();

  const hasExplicitApiParam = new URLSearchParams(window.location.search).has("api");
  if (initialConn.autoConnect) {
    reconnect();
  } else if (
    !hasExplicitApiParam &&
    typeof window !== "undefined" &&
    window.location.protocol === "https:" &&
    model.apiUrl === window.location.origin
  ) {
    void trySameOriginCookieConnect().then((ok) => {
      if (!ok) openConnectModal(null);
    });
  } else {
    openConnectModal(null);
  }
}

boot();
