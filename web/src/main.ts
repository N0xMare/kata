import {
  KataApiClient,
  KataApiError,
  type AuditEntry,
  type CockpitTimelineEvent,
  type EventTransport,
  type ExecutionComparisonResponse,
  type ExecutionDiffResponse,
  type ExecutionEscrowSummary,
  type ExecutionGraph,
  type ExecutionSummary,
  type ExecutionTimelineResponse,
  type GraphNode,
  type PendingApproval,
  type StageLogTail,
  type WorkerSnapshot,
} from "./api";
import {
  applyCockpitSseFrame,
  computeEscrowMeter,
  createCockpitStreamState,
  formatTokens,
  formatUsd,
  mergeTimelineEvents,
  normalizeBearerToken,
  parseApiTokenClaims,
  parseUnifiedDiff,
  renderComparisonTableSafe,
  renderDiffLinesSafe,
  resolveInitialConnection,
  validateHttpApiUrl,
  validateSteeringGuidance,
  type CockpitStreamState,
  type TimelineKindFilter,
} from "./cockpit";
import { buildGraphSvgElement, fmtDuration } from "./graph";

const STORAGE_URL_KEY = "kata.web.apiUrl";
const STORAGE_TOKEN_KEY = "kata.web.token";

type InspectorTab = "timeline" | "diff" | "stage" | "escrow" | "compare" | "audit";
const TAB_ORDER: InspectorTab[] = ["timeline", "diff", "stage", "escrow", "compare", "audit"];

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
  filter: "all" | "active" | "paused" | "completed" | "failed";
  executions: ExecutionSummary[];
  workers: WorkerSnapshot[];
  approvals: PendingApproval[];
  selectedExecId: string | null;
  selectedStage: string | null;
  activeTab: InspectorTab;
  timelineFilter: TimelineKindFilter;
  timelineStageFilter: string | null;
  diffPathFilter: string | null;
  graph: ExecutionGraph | null;
  timeline: ExecutionTimelineResponse | null;
  diff: ExecutionDiffResponse | null;
  diffLoading: boolean;
  stageOutput: string | null;
  approvalGuidance: string;
  steerInput: string;
  compareIds: string[];
  comparison: ExecutionComparisonResponse | null;
  compareError: string | null;
  compareLoading: boolean;
  auditEntries: AuditEntry[];
  auditError: string | null;
  auditLoading: boolean;
  stream: CockpitStreamState;
  zoom: number;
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
  filter: "all",
  executions: [],
  workers: [],
  approvals: [],
  selectedExecId: null,
  selectedStage: null,
  activeTab: "timeline",
  timelineFilter: "all",
  timelineStageFilter: null,
  diffPathFilter: null,
  graph: null,
  timeline: null,
  diff: null,
  diffLoading: false,
  stageOutput: null,
  approvalGuidance: "",
  steerInput: "",
  compareIds: [],
  comparison: null,
  compareError: null,
  compareLoading: false,
  auditEntries: [],
  auditError: null,
  auditLoading: false,
  stream: createCockpitStreamState(),
  zoom: 1,
  error: null,
  toast: null,
  busyAction: false,
};

let client = new KataApiClient({ apiUrl: model.apiUrl, token: model.token });
let stopSse: (() => void) | null = null;
let refreshTimer: number | null = null;
let sseRefreshDebounce: number | null = null;
let toastTimer: number | null = null;
let executionLoadSeq = 0;
let hasConnected = false;

interface ShellRefs {
  brandDot: HTMLSpanElement;
  sseLabel: HTMLSpanElement;
  connPill: HTMLButtonElement;
  connPillDot: HTMLSpanElement;
  connPillPrincipal: HTMLSpanElement;
  connPillHost: HTMLSpanElement;
  modalBackdrop: HTMLElement;
  urlInput: HTMLInputElement;
  tokenInput: HTMLInputElement;
  tokenToggleBtn: HTMLButtonElement;
  tokenHint: HTMLSpanElement;
  modalError: HTMLElement;
  connectSubmitBtn: HTMLButtonElement;
  modalCloseBtn: HTMLButtonElement;
  modalCancelBtn: HTMLButtonElement;
  statsStrip: HTMLElement;
  sidebarHeadCount: HTMLSpanElement;
  filtersBar: HTMLElement;
  runList: HTMLElement;
  controlBar: HTMLElement;
  escrowBar: HTMLElement;
  toastBar: HTMLElement;
  graphStage: HTMLElement;
  inspectorTabs: HTMLElement;
  inspectorBody: HTMLElement;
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
    if (typeof child === "string") {
      node.appendChild(document.createTextNode(child));
    } else {
      node.appendChild(child);
    }
  }
  return node;
}

function fmtClock(atMs: number): string {
  if (!Number.isFinite(atMs) || atMs <= 0) return "--:--:--";
  const d = new Date(atMs);
  return d.toTimeString().slice(0, 8);
}

function shortSha(sha?: string | null): string {
  if (!sha) return "—";
  return sha.length > 12 ? sha.slice(0, 12) : sha;
}

function showToast(kind: "ok" | "error", text: string): void {
  model.toast = { kind, text };
  if (toastTimer !== null) {
    window.clearTimeout(toastTimer);
  }
  toastTimer = window.setTimeout(() => {
    model.toast = null;
    renderToast();
  }, 5000);
  renderToast();
}

function activeEscrow(): ExecutionEscrowSummary | null {
  return model.stream.escrow ?? model.timeline?.escrow ?? model.graph?.escrow ?? null;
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

function bindSseStream(executionId: string | null): void {
  if (stopSse) {
    stopSse();
    stopSse = null;
  }
  model.sseExecId = executionId;
  stopSse = client.subscribeCockpitEvents(
    executionId,
    (frame) => {
      const next = applyCockpitSseFrame(model.stream, frame, model.selectedExecId);
      const shouldRefresh = next.needsRefresh;
      model.stream = shouldRefresh ? { ...next, needsRefresh: false } : next;

      if (frame.event === "escrow") {
        renderEscrowBar();
        if (model.activeTab === "escrow") renderInspectorBody();
      } else if (frame.event === "progress" || frame.event === "progress_lagged") {
        if (model.activeTab === "timeline" || model.activeTab === "stage") {
          renderInspectorBody();
        }
      } else if (frame.event === "ledger" || frame.event === "transition") {
        if (model.activeTab === "timeline") renderInspectorBody();
      }

      if (shouldRefresh && sseRefreshDebounce === null) {
        sseRefreshDebounce = window.setTimeout(() => {
          sseRefreshDebounce = null;
          void refreshCluster();
        }, 250);
      }
    },
    (state) => {
      model.sseState = state;
      renderTopbarStatus();
    },
    {
      since: model.stream.lastSeq,
      onTransport: (transport) => {
        model.streamTransport = transport;
        renderTopbarStatus();
      },
      onAuthError: (msg) => {
        hasConnected = false;
        openConnectModal(msg);
      },
    },
  );
}

async function refreshCluster(preloadedExecutions?: ExecutionSummary[]): Promise<void> {
  try {
    const [executions, workers, approvals] = await Promise.all([
      preloadedExecutions ? Promise.resolve(preloadedExecutions) : client.listExecutions(60),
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

    if (model.selectedExecId !== model.sseExecId) {
      model.stream = createCockpitStreamState();
      bindSseStream(model.selectedExecId);
    }

    if (model.selectedExecId) {
      await refreshExecutionDetail(model.selectedExecId);
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    model.error = msg;
    if (err instanceof KataApiError && err.status === 401) {
      hasConnected = false;
      if (stopSse) {
        stopSse();
        stopSse = null;
      }
      openConnectModal(msg);
    }
  }
  renderAll();
}

async function refreshExecutionDetail(executionId: string): Promise<void> {
  const seq = ++executionLoadSeq;
  try {
    const [graph, timeline, diff] = await Promise.all([
      client.getGraph(executionId),
      client.getTimeline(executionId, { maxLogBytes: 8192, limit: 250 }),
      client.getDiff(executionId, {
        path: model.diffPathFilter ?? undefined,
        maxBytes: 65536,
      }),
    ]);
    if (seq !== executionLoadSeq || model.selectedExecId !== executionId) return;

    model.graph = graph;
    model.timeline = timeline;
    model.diff = diff;
    model.diffLoading = false;
    if (!model.stream.escrow) {
      model.stream = { ...model.stream, escrow: timeline.escrow };
    }
    if (model.selectedStage) {
      await loadStageOutput(executionId, model.selectedStage);
    }
  } catch (err) {
    if (seq !== executionLoadSeq) return;
    model.diffLoading = false;
    const msg = err instanceof Error ? err.message : String(err);
    model.error = msg;
    if (err instanceof KataApiError && err.status === 401) {
      hasConnected = false;
      openConnectModal(msg);
    }
  }
}

async function refreshDiffOnly(executionId: string): Promise<void> {
  model.diffLoading = true;
  renderInspectorBody();
  try {
    const diff = await client.getDiff(executionId, {
      path: model.diffPathFilter ?? undefined,
      maxBytes: 65536,
    });
    if (model.selectedExecId === executionId) {
      model.diff = diff;
    }
  } catch (err) {
    model.error = err instanceof Error ? err.message : String(err);
  } finally {
    model.diffLoading = false;
    renderInspectorBody();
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

function selectExecution(executionId: string): void {
  if (model.selectedExecId === executionId) return;
  model.selectedExecId = executionId;
  model.selectedStage = null;
  model.timelineStageFilter = null;
  model.diffPathFilter = null;
  model.stageOutput = null;
  model.approvalGuidance = "";
  model.steerInput = "";
  model.graph = null;
  model.timeline = null;
  model.diff = null;
  model.stream = createCockpitStreamState();
  bindSseStream(executionId);
  renderAll();
  void refreshExecutionDetail(executionId).then(renderAll);
}

function selectStage(stageId: string): void {
  model.selectedStage = stageId;
  model.stageOutput = "Loading…";
  model.activeTab = "stage";
  renderAll();
  if (model.selectedExecId) {
    void loadStageOutput(model.selectedExecId, stageId).then(() => {
      if (model.selectedStage === stageId) renderInspectorBody();
    });
  }
}

function renderConnectModal(): void {
  if (!shell) return;
  shell.modalBackdrop.className = model.connectModalOpen
    ? "modal-backdrop"
    : "modal-backdrop hidden";
  shell.tokenInput.type = model.showToken ? "text" : "password";
  shell.tokenToggleBtn.textContent = model.showToken ? "Hide" : "Show";
  shell.tokenToggleBtn.setAttribute("aria-pressed", String(model.showToken));

  const claims = parseApiTokenClaims(shell.tokenInput.value);
  shell.tokenHint.textContent = normalizeBearerToken(shell.tokenInput.value)
    ? `Principal: ${claims.label}${claims.spendCapUsd ? ` · cap ${claims.spendCapUsd}` : ""}`
    : "Optional for local unauthenticated control nodes. Leading 'Bearer ' is stripped automatically.";

  if (model.connectError) {
    shell.modalError.className = "modal-error";
    shell.modalError.textContent = model.connectError;
  } else {
    shell.modalError.className = "modal-error hidden";
    shell.modalError.textContent = "";
  }

  shell.connectSubmitBtn.disabled = model.connecting;
  shell.connectSubmitBtn.textContent = model.connecting ? "Connecting…" : "Connect";
  shell.modalCloseBtn.disabled = model.connecting;
  shell.modalCancelBtn.disabled = model.connecting;
}

function openConnectModal(errorMsg?: string | null): void {
  model.connectModalOpen = true;
  if (errorMsg !== undefined) {
    model.connectError = errorMsg;
  }
  if (shell) {
    shell.urlInput.value = model.apiUrl;
    shell.tokenInput.value = model.token;
  }
  renderConnectModal();
  if (shell) {
    const target = model.apiUrl ? shell.tokenInput : shell.urlInput;
    window.setTimeout(() => target.focus(), 0);
  }
}

function closeConnectModal(): void {
  if (model.connecting) return;
  model.connectModalOpen = false;
  model.connectError = null;
  renderConnectModal();
}

async function verifyAndConnect(rawUrl: string, rawToken: string): Promise<void> {
  if (model.connecting) return;
  const validUrl = validateHttpApiUrl(rawUrl);
  if (!validUrl) {
    model.connectError =
      "Invalid API URL: enter an http:// or https:// URL without credentials, query, or hash.";
    renderConnectModal();
    return;
  }
  const normalizedToken = normalizeBearerToken(rawToken);
  model.connecting = true;
  model.connectError = null;
  renderConnectModal();

  const candidate = new KataApiClient({ apiUrl: validUrl, token: normalizedToken });
  try {
    await candidate.health();
    const executions = await candidate.listExecutions(60);

    model.apiUrl = validUrl;
    model.token = normalizedToken;
    model.error = null;
    model.connecting = false;
    model.connectModalOpen = false;
    model.connectError = null;
    if (shell) {
      shell.urlInput.value = validUrl;
      shell.tokenInput.value = normalizedToken;
    }

    hasConnected = true;
    localStorage.setItem(STORAGE_URL_KEY, validUrl);
    localStorage.setItem(STORAGE_TOKEN_KEY, normalizedToken);
    client = candidate;
    model.stream = createCockpitStreamState();
    model.sseExecId = null;

    renderConnectModal();
    renderTopbarStatus();
    await refreshCluster(executions);
    if (model.activeTab === "audit") {
      void loadAuditEntries();
    }
  } catch (err) {
    model.connecting = false;
    model.connectError = err instanceof Error ? err.message : String(err);
    renderConnectModal();
  }
}

function reconnect(): void {
  const validUrl = validateHttpApiUrl(model.apiUrl);
  if (!validUrl) {
    const msg =
      "Invalid API URL: enter an http:// or https:// URL without credentials, query, or hash.";
    model.error = msg;
    openConnectModal(msg);
    renderAll();
    return;
  }
  const normalizedToken = normalizeBearerToken(model.token);
  model.apiUrl = validUrl;
  model.token = normalizedToken;
  if (shell) {
    shell.urlInput.value = validUrl;
    shell.tokenInput.value = normalizedToken;
  }
  hasConnected = true;
  localStorage.setItem(STORAGE_URL_KEY, validUrl);
  localStorage.setItem(STORAGE_TOKEN_KEY, normalizedToken);
  client = new KataApiClient({ apiUrl: validUrl, token: normalizedToken });
  model.stream = createCockpitStreamState();
  model.sseExecId = null;
  void client
    .health()
    .catch(() => null)
    .then(() => {
      bindSseStream(model.selectedExecId);
      return refreshCluster();
    })
    .then(() => {
      if (hasConnected && model.activeTab === "audit") {
        void loadAuditEntries();
      }
    });
}

async function loadAuditEntries(): Promise<void> {
  model.auditLoading = true;
  model.auditError = null;
  if (model.activeTab === "audit") renderInspectorBody();
  try {
    model.auditEntries = await client.listAudit({ limit: 100 });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    model.auditEntries = [];
    model.auditError = msg.startsWith("HTTP 403")
      ? "Admin scope required to inspect the durable audit log."
      : msg;
  } finally {
    model.auditLoading = false;
    if (model.activeTab === "audit") renderInspectorBody();
  }
}

async function runAction(
  label: string,
  fn: () => Promise<unknown>,
  describeOk?: (res: unknown) => string,
): Promise<void> {
  model.busyAction = true;
  model.error = null;
  renderControlBar();
  try {
    const result = await fn();
    showToast("ok", describeOk ? describeOk(result) : `${label} succeeded.`);
    await refreshCluster();
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    model.error = msg;
    showToast("error", `${label} failed: ${msg}`);
  } finally {
    model.busyAction = false;
    renderAll();
  }
}

function mountShell(): ShellRefs | null {
  const root = document.getElementById("app");
  if (!root) return null;

  const brandDot = el("span", { className: "brand-dot disconnected", title: "Stream disconnected" });
  const sseLabel = el("span", { className: "run-meta", text: "SSE: disconnected" });
  const brand = el(
    "div",
    { className: "brand" },
    brandDot,
    el("span", { text: "kata cockpit" }),
    sseLabel,
  );

  const connPillDot = el("span", { className: "status-dot disconnected" });
  const connPillPrincipal = el("span", { text: "Connect" });
  const connPillHost = el("span", { className: "conn-pill-host", text: "" });
  const connPill = el(
    "button",
    {
      className: "conn-pill",
      type: "button",
      title: "Configure control-plane connection (c)",
      onClick: () => openConnectModal(null),
    },
    connPillDot,
    connPillPrincipal,
    connPillHost,
    el("kbd", { className: "kbd", text: "c" }),
  );
  const topbarRight = el("div", { className: "topbar-right" }, connPill);
  const topbar = el("header", { className: "topbar" }, brand, topbarRight);

  // Accessible Connect Modal Dialog
  const urlInput = el("input", { className: "field-input", type: "text" });
  urlInput.id = "api-url";
  urlInput.value = model.apiUrl;
  urlInput.placeholder = window.location.protocol.startsWith("http")
    ? window.location.origin
    : "http://127.0.0.1:8400";
  urlInput.autocomplete = "off";
  urlInput.spellcheck = false;
  urlInput.addEventListener("input", () => {
    model.apiUrl = urlInput.value;
    if (model.connectError) {
      model.connectError = null;
      renderConnectModal();
    }
  });

  const tokenInput = el("input", { className: "field-input", type: "password" });
  tokenInput.id = "api-token";
  tokenInput.value = model.token;
  tokenInput.placeholder = "Paste bearer token (optional)";
  tokenInput.autocomplete = "off";
  tokenInput.spellcheck = false;
  tokenInput.addEventListener("input", () => {
    model.token = tokenInput.value;
    if (model.connectError) {
      model.connectError = null;
    }
    renderConnectModal();
    renderTopbarStatus();
  });

  const tokenToggleBtn = el("button", {
    className: "btn",
    type: "button",
    text: "Show",
    title: "Toggle token visibility",
    onClick: () => {
      model.showToken = !model.showToken;
      renderConnectModal();
    },
  });
  tokenToggleBtn.setAttribute("aria-pressed", "false");

  const tokenHint = el("span", { className: "field-hint", text: "" });
  const modalError = el("div", { className: "modal-error hidden" });
  modalError.setAttribute("role", "alert");

  const modalCloseBtn = el("button", {
    className: "btn ghost",
    type: "button",
    text: "×",
    title: "Close (Esc)",
    onClick: () => closeConnectModal(),
  });
  modalCloseBtn.setAttribute("aria-label", "Close");

  const modalCancelBtn = el("button", {
    className: "btn ghost",
    type: "button",
    text: "Cancel",
    onClick: () => closeConnectModal(),
  });
  const connectSubmitBtn = el("button", {
    className: "btn primary",
    type: "submit",
    text: "Connect",
  });

  const urlLabel = el("label", { className: "field-label", text: "Control API URL" });
  urlLabel.htmlFor = "api-url";
  const tokenLabel = el("label", { className: "field-label", text: "Bearer Token" });
  tokenLabel.htmlFor = "api-token";

  const connForm = el(
    "form",
    { className: "conn-form" },
    el("div", { className: "field" }, urlLabel, urlInput),
    el(
      "div",
      { className: "field" },
      tokenLabel,
      el("div", { className: "token-row" }, tokenInput, tokenToggleBtn),
      tokenHint,
    ),
    modalError,
    el("div", { className: "modal-actions" }, modalCancelBtn, connectSubmitBtn),
  );
  connForm.addEventListener("submit", (ev) => {
    ev.preventDefault();
    void verifyAndConnect(urlInput.value, tokenInput.value);
  });

  const modalTitle = el("h2", { className: "modal-title", text: "Connect to kata-control" });
  modalTitle.id = "connect-modal-title";
  const modalCard = el(
    "div",
    { className: "modal-card" },
    el("div", { className: "modal-head" }, modalTitle, modalCloseBtn),
    connForm,
  );
  modalCard.setAttribute("role", "dialog");
  modalCard.setAttribute("aria-modal", "true");
  modalCard.setAttribute("aria-labelledby", "connect-modal-title");

  const modalBackdrop = el("div", { className: "modal-backdrop hidden" }, modalCard);
  modalBackdrop.addEventListener("click", (ev) => {
    if (ev.target === modalBackdrop) {
      closeConnectModal();
    }
  });

  const statsStrip = el("section", { className: "stats-strip" });

  const sidebarHeadCount = el("span", { text: "Executions (0)" });
  const refreshBtn = el("button", {
    className: "chip",
    type: "button",
    text: "Refresh",
    onClick: () => void refreshCluster(),
  });
  const sidebarHead = el("div", { className: "panel-head" }, sidebarHeadCount, refreshBtn);
  const filtersBar = el("div", { className: "filters" });
  const runList = el("div", { className: "run-list" });
  const sidebar = el("aside", { className: "sidebar" }, sidebarHead, filtersBar, runList);

  const controlBar = el("div", { className: "control-bar" });
  const escrowBar = el("div", { className: "escrow-bar hidden" });
  const toastBar = el("div", { className: "toast-host" });
  const graphStage = el("div", { className: "graph-stage" });
  const canvasPane = el(
    "section",
    { className: "canvas-pane" },
    controlBar,
    escrowBar,
    toastBar,
    graphStage,
  );

  const inspectorTabs = el("div", { className: "inspector-tabs" });
  const inspectorBody = el("div", { className: "inspector-body" });
  const inspector = el("aside", { className: "inspector" }, inspectorTabs, inspectorBody);

  const workspace = el("main", { className: "workspace" }, sidebar, canvasPane, inspector);
  const shellEl = el("div", { className: "shell" }, topbar, statsStrip, workspace, modalBackdrop);
  root.replaceChildren(shellEl);

  return {
    brandDot,
    sseLabel,
    connPill,
    connPillDot,
    connPillPrincipal,
    connPillHost,
    modalBackdrop,
    urlInput,
    tokenInput,
    tokenToggleBtn,
    tokenHint,
    modalError,
    connectSubmitBtn,
    modalCloseBtn,
    modalCancelBtn,
    statsStrip,
    sidebarHeadCount,
    filtersBar,
    runList,
    controlBar,
    escrowBar,
    toastBar,
    graphStage,
    inspectorTabs,
    inspectorBody,
  };
}

function shortHost(rawUrl: string): string {
  try {
    return new URL(rawUrl).host;
  } catch {
    return rawUrl;
  }
}

function renderTopbarStatus(): void {
  if (!shell) return;
  const proto = model.streamTransport === "ws" && model.sseState === "connected" ? "WS" : "SSE";
  shell.brandDot.className = `brand-dot ${model.sseState}`;
  shell.brandDot.title = `${proto} ${model.sseState}`;
  shell.sseLabel.textContent = `${proto}: ${model.sseState}`;

  const claims = parseApiTokenClaims(model.token);
  shell.connPillDot.className = `status-dot ${model.sseState}`;
  shell.connPillPrincipal.textContent = hasConnected ? claims.label : "Connect";
  shell.connPillHost.textContent = hasConnected ? shortHost(model.apiUrl) : "";
  shell.connPill.title = hasConnected
    ? `Connected to ${model.apiUrl} as ${claims.principal}${claims.spendCapUsd ? ` · cap ${claims.spendCapUsd}` : ""} (press c)`
    : "Connect to kata-control (press c)";
}

function renderStatsStrip(): void {
  if (!shell) return;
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

  const statCard = (label: string, value: string, tone = "", title?: string) =>
    el(
      "div",
      { className: "stat-card", title },
      el("span", { className: "stat-label", text: label }),
      el("span", { className: `stat-val ${tone}`.trim(), text: value }),
    );

  const workerTitle = model.workers
    .map((w) => `${w.id} (${w.transport}: ${w.capabilities.join(",")})`)
    .join("\n");

  shell.statsStrip.replaceChildren(
    statCard("Running", String(runningCount), "accent"),
    statCard("Paused", String(pausedCount), "violet"),
    statCard("Active Procs", String(activeProcs), "accent"),
    statCard("Workers", `${aliveWorkers}/${model.workers.length}`, "green", workerTitle),
    statCard("Approvals", String(model.approvals.length), "amber"),
    statCard("Total Spend", formatUsd(totalCost)),
  );
}

function renderSidebar(): void {
  if (!shell) return;
  shell.sidebarHeadCount.textContent = `Executions (${model.executions.length})`;

  const filters: Array<AppModel["filter"]> = ["all", "active", "paused", "completed", "failed"];
  shell.filtersBar.replaceChildren(
    ...filters.map((f) =>
      el("button", {
        className: `chip ${model.filter === f ? "active" : ""}`,
        type: "button",
        text: f,
        onClick: () => {
          model.filter = f;
          renderSidebar();
        },
      }),
    ),
  );

  const runs = filteredExecutions();
  if (runs.length === 0) {
    shell.runList.replaceChildren(el("div", { className: "empty-state", text: "No executions found." }));
    return;
  }

  const prevScroll = shell.runList.scrollTop;
  const items = runs.map((e) => {
    const elapsed = (e.finished_at_ms ?? Date.now()) - (e.started_at_ms ?? e.submitted_at_ms);
    return el(
      "button",
      {
        className: `run-item ${model.selectedExecId === e.id ? "selected" : ""}`,
        type: "button",
        onClick: () => selectExecution(e.id),
      },
      el(
        "div",
        { className: "run-row" },
        el("span", { className: "run-name", text: e.workflow_name }),
        el("span", { className: `badge ${e.status}`, text: e.status }),
      ),
      el(
        "div",
        { className: "run-row run-meta" },
        el("span", { text: `${e.id.slice(0, 12)}…` }),
        el("span", { text: `${fmtDuration(elapsed)} · ${formatUsd(e.running_cost_micro_usd || 0)}` }),
      ),
    );
  });
  shell.runList.replaceChildren(...items);
  shell.runList.scrollTop = prevScroll;
}

function renderToast(): void {
  if (!shell) return;
  if (!model.toast) {
    shell.toastBar.replaceChildren();
    return;
  }
  const banner = el(
    "div",
    { className: `toast-banner ${model.toast.kind}` },
    el("span", { text: model.toast.text }),
    el("button", {
      className: "chip",
      type: "button",
      text: "Dismiss",
      onClick: () => {
        model.toast = null;
        renderToast();
      },
    }),
  );
  shell.toastBar.replaceChildren(banner);
}

function renderControlBar(): void {
  if (!shell) return;
  const g = model.graph;
  const isTerminal =
    g != null && (g.status === "completed" || g.status === "failed" || g.status === "cancelled");
  const pendingApproval = g?.pending_approvals[0] ?? null;
  const ws = g?.workspace ?? null;

  const left = el("div", { className: "run-row control-meta" });
  if (g) {
    left.append(
      el("strong", { text: g.workflow_name }),
      el("span", { className: `badge ${g.status}`, text: g.status }),
      el("span", {
        className: "run-meta",
        text: `${g.is_cyclic ? "cyclic loop" : "DAG"} · ${fmtDuration(g.elapsed_ms)} · ${formatUsd(g.running_cost_micro_usd)}`,
      }),
    );
    if (ws?.parked && ws.parked_ref) {
      left.append(
        el("span", {
          className: "badge parked",
          text: `parked: ${ws.parked_ref}`,
        }),
      );
    }
  } else {
    left.append(el("span", { className: "run-meta", text: "Select an execution to inspect live cockpit" }));
  }

  const actions = el("div", { className: "run-row control-actions" });
  actions.append(
    el("button", {
      className: "btn",
      type: "button",
      text: "−",
      title: "Zoom out",
      onClick: () => {
        model.zoom = Math.max(0.4, +(model.zoom - 0.15).toFixed(2));
        renderGraphStage();
        renderControlBar();
      },
    }),
    el("button", {
      className: "btn",
      type: "button",
      text: `${Math.round(model.zoom * 100)}%`,
      title: "Reset zoom",
      onClick: () => {
        model.zoom = 1;
        renderGraphStage();
        renderControlBar();
      },
    }),
    el("button", {
      className: "btn",
      type: "button",
      text: "+",
      title: "Zoom in",
      onClick: () => {
        model.zoom = Math.min(2, +(model.zoom + 0.15).toFixed(2));
        renderGraphStage();
        renderControlBar();
      },
    }),
  );

  if (g) {
    if (!isTerminal && !g.paused) {
      actions.append(
        el("button", {
          className: "btn warn",
          type: "button",
          text: "Pause",
          disabled: model.busyAction,
          onClick: () => void runAction("Pause", () => client.pause(g.execution_id)),
        }),
      );
    }
    if (g.paused) {
      actions.append(
        el("button", {
          className: "btn primary",
          type: "button",
          text: "Resume",
          disabled: model.busyAction,
          onClick: () => void runAction("Resume", () => client.resume(g.execution_id)),
        }),
      );
    }
    if (!isTerminal) {
      actions.append(
        el("button", {
          className: "btn danger",
          type: "button",
          text: "Stop",
          disabled: model.busyAction,
          onClick: () => {
            if (window.confirm(`Stop and cancel execution ${g.execution_id}?`)) {
              void runAction("Stop", () => client.cancel(g.execution_id));
            }
          },
        }),
      );
    }
    if (pendingApproval) {
      actions.append(
        el("button", {
          className: "btn approve",
          type: "button",
          text: `Approve ${pendingApproval.stage_name}`,
          disabled: model.busyAction,
          onClick: () => {
            const guidance = model.approvalGuidance.trim();
            if (guidance) {
              const err = validateSteeringGuidance(guidance);
              if (err) {
                showToast("error", err);
                return;
              }
            }
            void runAction(
              "Approve",
              () => client.approve(g.execution_id, pendingApproval.assignment_id, guidance || undefined),
              () => {
                model.approvalGuidance = "";
                return guidance
                  ? `Approved stage ${pendingApproval.stage_name} with guidance.`
                  : `Approved stage ${pendingApproval.stage_name}.`;
              },
            );
          },
        }),
        el("button", {
          className: "btn danger",
          type: "button",
          text: "Reject",
          disabled: model.busyAction,
          onClick: () => {
            const reason = window.prompt(
              `Reject stage "${pendingApproval.stage_name}" — reason:`,
              "rejected via cockpit",
            );
            if (reason !== null && reason.trim() !== "") {
              if (
                window.confirm(
                  `Confirm rejecting stage "${pendingApproval.stage_name}" on ${g.execution_id}?`,
                )
              ) {
                void runAction(
                  "Reject",
                  () => client.reject(g.execution_id, pendingApproval.assignment_id, reason.trim()),
                  () => `Rejected stage ${pendingApproval.stage_name}.`,
                );
              }
            }
          },
        }),
      );
    }

    const canPromote = ws ? ws.can_promote : g.status === "completed";
    const showPromote = canPromote || (ws != null && ws.has_candidate && ws.promotion_blockers.length > 0);
    if (showPromote) {
      const blockers = ws?.promotion_blockers.join("; ") ?? "";
      actions.append(
        el("button", {
          className: "btn approve",
          type: "button",
          text: "Promote",
          title: canPromote ? "Promote candidate commit onto trunk" : `Blocked: ${blockers}`,
          disabled: model.busyAction || !canPromote,
          onClick: () => {
            const filesNote =
              model.diff && model.diff.available
                ? ` (${model.diff.changed_files.length} changed file(s))`
                : "";
            if (window.confirm(`Promote execution ${g.execution_id}${filesNote} onto trunk?`)) {
              void runAction(
                "Promote",
                () => client.promote(g.execution_id),
                () => `Promoted execution ${g.execution_id} onto trunk.`,
              );
            }
          },
        }),
      );
    }

    const canPark = ws ? ws.can_park : g.status === "completed";
    const showPark = canPark || (ws != null && ws.has_candidate && !ws.parked && ws.parking_blockers.length > 0);
    if (showPark) {
      const blockers = ws?.parking_blockers.join("; ") ?? "";
      actions.append(
        el("button", {
          className: "btn primary",
          type: "button",
          text: "Park",
          title: canPark ? "Park candidate commit on a bookmark/branch ref" : `Blocked: ${blockers}`,
          disabled: model.busyAction || !canPark,
          onClick: () => {
            const refName = window.prompt(
              "Optional park ref name (leave blank for default):",
              "",
            );
            if (refName !== null) {
              void runAction(
                "Park",
                () => client.park(g.execution_id, refName),
                (res) => {
                  const parked = res as { parked_ref?: string };
                  return parked?.parked_ref
                    ? `Parked candidate at ${parked.parked_ref}.`
                    : `Parked execution ${g.execution_id}.`;
                },
              );
            }
          },
        }),
      );
    }
  }

  shell.controlBar.replaceChildren(left, actions);
}

function renderEscrowBar(): void {
  if (!shell) return;
  const escrow = activeEscrow();
  if (!escrow) {
    shell.escrowBar.className = "escrow-bar hidden";
    shell.escrowBar.replaceChildren();
    return;
  }

  const meter = computeEscrowMeter(escrow);
  shell.escrowBar.className = `escrow-bar ${meter.frozen ? "escrow-frozen" : ""}`.trim();

  const barTrack = el("div", { className: "escrow-track" });
  const settledFill = el("div", { className: "escrow-fill settled" });
  settledFill.style.width = `${meter.settledPct}%`;
  const reservedFill = el("div", { className: "escrow-fill reserved" });
  reservedFill.style.width = `${meter.reservedPct}%`;
  barTrack.append(settledFill, reservedFill);

  const metrics = el(
    "div",
    { className: "escrow-metrics" },
    el("span", { className: "escrow-label", text: "ESCROW" }),
    el("span", {
      className: "escrow-val",
      text: `${meter.settledUsd} settled`,
    }),
    el("span", {
      className: "escrow-val amber",
      text: `+ ${meter.reservedUsd} reserved`,
    }),
    el("span", {
      className: "escrow-val muted",
      text: `/ ${meter.ceilingUsd}`,
    }),
    meter.hasCeiling
      ? el("span", {
          className: "escrow-val green",
          text: `${meter.remainingUsd} left (${meter.usedPct.toFixed(1)}%)`,
        })
      : null,
    el("span", {
      className: "escrow-pill burn",
      text: `Burn: ${meter.burnRateLabel}`,
    }),
    el("span", {
      className: "escrow-pill slices",
      text: `Active slices: ${meter.activeSlices}`,
    }),
    meter.tokenSummary
      ? el("span", { className: "escrow-pill tokens", text: meter.tokenSummary })
      : null,
    meter.frozen
      ? el("span", {
          className: "escrow-pill frozen",
          text: `FROZEN${meter.frozenReason ? `: ${meter.frozenReason}` : ""}`,
        })
      : null,
  );

  shell.escrowBar.replaceChildren(metrics, barTrack);
}

function renderGraphStage(): void {
  if (!shell) return;
  if (model.error && !model.graph) {
    shell.graphStage.replaceChildren(el("div", { className: "error-banner", text: model.error }));
    return;
  }
  if (!model.graph) {
    shell.graphStage.replaceChildren(
      el("div", {
        className: "empty-state",
        text: "Connect to a kata-control node to inspect live workflow graphs.",
      }),
    );
    return;
  }

  const wrapper = el("div", { className: "graph-zoom-wrap" });
  wrapper.style.transform = `scale(${model.zoom})`;
  wrapper.style.transformOrigin = "center";
  wrapper.appendChild(
    buildGraphSvgElement(document, model.graph, model.selectedStage, (stageId) =>
      selectStage(stageId),
    ),
  );

  if (model.error) {
    const container = el(
      "div",
      { className: "graph-stage-col" },
      el("div", { className: "error-banner", text: model.error }),
      wrapper,
    );
    shell.graphStage.replaceChildren(container);
  } else {
    shell.graphStage.replaceChildren(wrapper);
  }
}

function switchInspectorTab(tab: InspectorTab): void {
  model.activeTab = tab;
  renderInspectorTabs();
  renderInspectorBody();
  if (tab === "audit" && hasConnected) {
    void loadAuditEntries();
  } else if (tab === "compare" && hasConnected) {
    ensureDefaultCompareSelection();
    if (model.compareIds.length >= 2) {
      void loadComparison();
    }
  }
}

function renderInspectorTabs(): void {
  if (!shell) return;
  const diffCount = model.diff?.available ? model.diff.changed_files.length : 0;
  const tabs: Array<{ id: InspectorTab; label: string }> = [
    { id: "timeline", label: "Timeline & Logs" },
    { id: "diff", label: diffCount > 0 ? `Diff (${diffCount})` : "Diff" },
    { id: "stage", label: model.selectedStage ? `Stage · ${model.selectedStage}` : "Overview" },
    { id: "escrow", label: "Escrow" },
    { id: "compare", label: "Compare" },
    { id: "audit", label: "Audit" },
  ];

  shell.inspectorTabs.replaceChildren(
    ...tabs.map((t, idx) =>
      el("button", {
        className: `tab-btn ${model.activeTab === t.id ? "active" : ""}`,
        type: "button",
        text: t.label,
        title: `${t.label} (${idx + 1})`,
        onClick: () => switchInspectorTab(t.id),
      }),
    ),
  );
}

function renderTimelineRow(ev: CockpitTimelineEvent): HTMLElement {
  const metaParts: string[] = [];
  if (ev.stage) metaParts.push(ev.stage);
  if (ev.model) metaParts.push(ev.model);
  if (ev.status) metaParts.push(ev.status);
  if (ev.tool_call_id) metaParts.push(`#${ev.tool_call_id.slice(0, 8)}`);

  return el(
    "div",
    { className: `tl-row kind-${ev.kind}` },
    el(
      "div",
      { className: "tl-head" },
      el("span", { className: "tl-time", text: fmtClock(ev.at_ms) }),
      el("span", { className: `tl-kind kind-${ev.kind}`, text: ev.kind }),
      metaParts.length > 0
        ? el("span", { className: "tl-meta", text: metaParts.join(" · ") })
        : null,
    ),
    ev.detail ? el("div", { className: "tl-detail", text: ev.detail }) : null,
  );
}

function renderStageLogCard(tail: StageLogTail): HTMLElement {
  const liveLines = model.stream.liveStagePreviews[tail.stage] ?? [];
  const headerMeta = [
    tail.state,
    tail.source,
    tail.tool_calls > 0 ? `${tail.tool_calls} tools` : null,
    tail.model_calls > 0 ? `${tail.model_calls} model` : null,
    tail.truncated ? "tail-bounded" : null,
  ]
    .filter(Boolean)
    .join(" · ");

  const card = el(
    "div",
    { className: "log-card" },
    el(
      "div",
      { className: "log-card-head" },
      el("strong", { text: tail.stage }),
      el("span", { className: "run-meta", text: headerMeta }),
    ),
  );

  if (tail.stdout_tail) {
    card.append(
      el("div", { className: "stat-label", text: "stdout" }),
      el("pre", { className: "log-box compact", text: tail.stdout_tail }),
    );
  }
  if (tail.stderr_tail) {
    card.append(
      el("div", { className: "stat-label", text: "stderr" }),
      el("pre", { className: "log-box compact stderr", text: tail.stderr_tail }),
    );
  }
  if (!tail.stdout_tail && !tail.stderr_tail && liveLines.length > 0) {
    card.append(
      el("div", { className: "stat-label", text: "live progress" }),
      el("pre", { className: "log-box compact", text: liveLines.join("\n") }),
    );
  }
  if (!tail.stdout_tail && !tail.stderr_tail && liveLines.length === 0) {
    card.append(el("div", { className: "run-meta", text: "No log output captured yet." }));
  }
  return card;
}

function renderApprovalGuidanceCard(g: ExecutionGraph): HTMLElement | null {
  const pending = g.pending_approvals[0];
  if (!pending) return null;
  const textarea = document.createElement("textarea");
  textarea.className = "steer-textarea";
  textarea.rows = 2;
  textarea.placeholder = "Optional operator guidance (<= 16 KiB)…";
  textarea.value = model.approvalGuidance;
  textarea.addEventListener("input", () => {
    model.approvalGuidance = textarea.value;
  });
  const approveBtn = el("button", {
    className: "btn approve",
    type: "button",
    text: `Approve ${pending.stage_name}`,
    disabled: model.busyAction,
    onClick: () => {
      const text = model.approvalGuidance.trim();
      if (text) {
        const err = validateSteeringGuidance(text);
        if (err) {
          showToast("error", err);
          return;
        }
      }
      void runAction(
        "Approve",
        () => client.approve(g.execution_id, pending.assignment_id, text || undefined),
        () => {
          model.approvalGuidance = "";
          return text
            ? `Approved ${pending.stage_name} with guidance.`
            : `Approved ${pending.stage_name}.`;
        },
      );
    },
  });
  return el(
    "div",
    { className: "steer-card approval-card" },
    el(
      "div",
      { className: "run-row" },
      el("strong", { text: `Pending Approval · ${pending.stage_name}` }),
      el("span", { className: "badge paused", text: "awaiting" }),
    ),
    pending.reason ? el("div", { className: "run-meta", text: pending.reason }) : null,
    textarea,
    el("div", { className: "run-row" }, approveBtn),
  );
}

function renderLiveSteerBox(g: ExecutionGraph): HTMLElement | null {
  if (g.status !== "running") return null;
  const input = document.createElement("input");
  input.type = "text";
  input.className = "steer-input";
  input.placeholder = "Live steer active agent turn (<= 16 KiB)…";
  input.value = model.steerInput;
  input.addEventListener("input", () => {
    model.steerInput = input.value;
  });
  const submit = () => {
    const err = validateSteeringGuidance(model.steerInput);
    if (err) {
      showToast("error", err);
      return;
    }
    const text = model.steerInput;
    void runAction(
      "Steer",
      () => client.steer(g.execution_id, text),
      (res) => {
        const out = res as { seq?: number; guidance_bytes?: number };
        model.steerInput = "";
        return `Sent live steer #${out?.seq ?? "?"} (${out?.guidance_bytes ?? text.length}B).`;
      },
    );
  };
  input.addEventListener("keydown", (ev) => {
    if (ev.key === "Enter" && !ev.shiftKey) {
      ev.preventDefault();
      submit();
    }
  });
  return el(
    "div",
    { className: "steer-card" },
    el("div", { className: "section-head", text: "Live Agent Steering" }),
    el(
      "div",
      { className: "steer-row" },
      input,
      el("button", {
        className: "btn primary",
        type: "button",
        text: "Steer",
        disabled: model.busyAction,
        onClick: submit,
      }),
    ),
  );
}

function ensureDefaultCompareSelection(): void {
  const valid = new Set(model.executions.map((e) => e.id));
  model.compareIds = model.compareIds.filter((id) => valid.has(id));
  if (model.compareIds.length < 2 && model.executions.length >= 2) {
    const sorted = [...model.executions].sort((a, b) => b.submitted_at_ms - a.submitted_at_ms);
    model.compareIds = [sorted[0].id, sorted[1].id];
  }
}

async function loadComparison(): Promise<void> {
  if (model.compareIds.length < 2) {
    model.comparison = null;
    model.compareError = "Select at least 2 executions to compare.";
    renderInspectorBody();
    return;
  }
  model.compareLoading = true;
  model.compareError = null;
  renderInspectorBody();
  try {
    model.comparison = await client.compareExecutions(model.compareIds);
  } catch (err) {
    model.comparison = null;
    model.compareError = err instanceof Error ? err.message : String(err);
  } finally {
    model.compareLoading = false;
    renderInspectorBody();
  }
}

function renderCompareTab(container: HTMLElement): void {
  ensureDefaultCompareSelection();
  container.append(
    el(
      "div",
      { className: "run-row" },
      el("span", { className: "section-head", text: `Compare Executions (${model.compareIds.length}/16)` }),
      el("button", {
        className: "btn primary",
        type: "button",
        text: model.compareLoading ? "Comparing…" : "Compare",
        disabled: model.compareLoading || model.compareIds.length < 2,
        onClick: () => void loadComparison(),
      }),
    ),
  );

  if (model.executions.length < 2) {
    container.append(
      el("div", {
        className: "empty-state",
        text: "At least 2 executions are needed for side-by-side comparison.",
      }),
    );
    return;
  }

  const picker = el("div", { className: "inline-chips" });
  const sorted = [...model.executions]
    .sort((a, b) => b.submitted_at_ms - a.submitted_at_ms)
    .slice(0, 16);
  for (const run of sorted) {
    const selected = model.compareIds.includes(run.id);
    picker.append(
      el("button", {
        className: `chip ${selected ? "active" : ""}`,
        type: "button",
        text: `${selected ? "✓ " : ""}${run.workflow_name} · ${run.id.slice(0, 8)}`,
        onClick: () => {
          if (selected) {
            model.compareIds = model.compareIds.filter((id) => id !== run.id);
          } else if (model.compareIds.length < 16) {
            model.compareIds = [...model.compareIds, run.id];
          }
          renderInspectorBody();
        },
      }),
    );
  }
  container.append(picker);

  if (model.compareError) {
    container.append(el("div", { className: "warn-banner", text: model.compareError }));
    return;
  }
  if (!model.comparison) {
    container.append(
      el("div", { className: "empty-state", text: "Click Compare to load side-by-side metrics." }),
    );
    return;
  }

  renderComparisonTableSafe(document, container, model.comparison, fmtDuration);
  const d = model.comparison.delta;
  const deltaEntries: Array<[string, string]> = [
    ["Status Match", d.all_same_status ? "identical" : "diverged"],
    ["Fastest", d.fastest_execution_id ? d.fastest_execution_id.slice(0, 12) : "—"],
    ["Duration Spread", d.duration_spread_ms != null ? fmtDuration(d.duration_spread_ms) : "—"],
    ["Lowest Cost", d.lowest_cost_execution_id ? d.lowest_cost_execution_id.slice(0, 12) : "—"],
    ["Cost Spread", formatUsd(d.cost_spread_micro_usd)],
    ["Token Spread", formatTokens(d.token_spread)],
  ];
  if (d.differing_output_stages.length > 0) {
    deltaEntries.push(["Diff Stages", d.differing_output_stages.join(", ")]);
  }
  container.append(kvList(deltaEntries));
}

function renderTimelineTab(container: HTMLElement): void {
  if (!model.selectedExecId) {
    container.replaceChildren(el("div", { className: "empty-state", text: "No execution selected." }));
    return;
  }

  if (model.graph) {
    const approvalCard = renderApprovalGuidanceCard(model.graph);
    if (approvalCard) container.append(approvalCard);
    const steerBox = renderLiveSteerBox(model.graph);
    if (steerBox) container.append(steerBox);
  }

  const kindFilters: Array<{ id: TimelineKindFilter; label: string }> = [
    { id: "all", label: "All" },
    { id: "tools", label: "Tool / Model" },
    { id: "logs", label: "Logs" },
    { id: "stages", label: "Stages" },
  ];

  const filterRow = el("div", { className: "inline-chips" });
  for (const kf of kindFilters) {
    filterRow.append(
      el("button", {
        className: `chip ${model.timelineFilter === kf.id ? "active" : ""}`,
        type: "button",
        text: kf.label,
        onClick: () => {
          model.timelineFilter = kf.id;
          renderInspectorBody();
        },
      }),
    );
  }

  const stageNames = Array.from(
    new Set([
      ...(model.graph?.nodes.map((n) => n.id) ?? []),
      ...(model.timeline?.stage_logs.map((l) => l.stage) ?? []),
    ]),
  );
  if (stageNames.length > 0) {
    const stageRow = el("div", { className: "inline-chips" });
    stageRow.append(
      el("button", {
        className: `chip ${model.timelineStageFilter === null ? "active" : ""}`,
        type: "button",
        text: "All stages",
        onClick: () => {
          model.timelineStageFilter = null;
          renderInspectorBody();
        },
      }),
    );
    for (const st of stageNames) {
      stageRow.append(
        el("button", {
          className: `chip ${model.timelineStageFilter === st ? "active" : ""}`,
          type: "button",
          text: st,
          onClick: () => {
            model.timelineStageFilter = st;
            renderInspectorBody();
          },
        }),
      );
    }
    container.append(filterRow, stageRow);
  } else {
    container.append(filterRow);
  }

  if (model.stream.progressLagged) {
    container.append(
      el("div", {
        className: "warn-banner",
        text: "Live progress stream lagged; some intermediate log frames were skipped.",
      }),
    );
  }

  const events = mergeTimelineEvents(
    model.timeline?.events ?? [],
    model.stream.liveEvents,
    model.timelineFilter,
    model.timelineStageFilter,
  );

  const feedTitle = el("div", {
    className: "section-head",
    text: `Event & Tool-Call Timeline (${events.length})`,
  });
  container.append(feedTitle);

  if (events.length === 0) {
    container.append(
      el("div", { className: "empty-state", text: "No matching timeline events yet." }),
    );
  } else {
    const feed = el("div", { className: "tl-feed" });
    for (const ev of events) {
      feed.appendChild(renderTimelineRow(ev));
    }
    container.append(feed);
  }

  const stageLogs = (model.timeline?.stage_logs ?? []).filter(
    (l) => !model.timelineStageFilter || l.stage === model.timelineStageFilter,
  );
  if (stageLogs.length > 0) {
    container.append(
      el("div", { className: "section-head", text: `Stage Log Tails (${stageLogs.length})` }),
    );
    for (const tail of stageLogs) {
      container.append(renderStageLogCard(tail));
    }
  }
}

function renderDiffTab(container: HTMLElement): void {
  const execId = model.selectedExecId;
  if (!execId) {
    container.replaceChildren(el("div", { className: "empty-state", text: "No execution selected." }));
    return;
  }
  if (model.diffLoading) {
    container.replaceChildren(el("div", { className: "empty-state", text: "Loading candidate diff…" }));
    return;
  }
  const diff = model.diff;
  if (!diff) {
    container.replaceChildren(el("div", { className: "empty-state", text: "Diff not loaded yet." }));
    return;
  }
  if (!diff.available) {
    container.replaceChildren(
      el("div", {
        className: "empty-state",
        text: diff.unavailable_reason || "No candidate diff available for this execution.",
      }),
    );
    return;
  }

  const meta = el(
    "div",
    { className: "diff-meta" },
    el("span", {
      className: "run-meta",
      title: `${diff.base_commit ?? ""}..${diff.head_commit ?? ""}`,
      text: `${shortSha(diff.base_commit)}..${shortSha(diff.head_commit)}`,
    }),
    diff.parked_ref
      ? el("span", { className: "badge parked", text: diff.parked_ref })
      : null,
    diff.truncated
      ? el("span", {
          className: "badge paused",
          text: `truncated (${diff.total_bytes ?? "?"}B)`,
        })
      : null,
    el("button", {
      className: "chip",
      type: "button",
      text: "Reload",
      onClick: () => void refreshDiffOnly(execId),
    }),
  );
  container.append(meta);

  if (diff.changed_files.length > 0) {
    const fileChips = el("div", { className: "inline-chips" });
    fileChips.append(
      el("button", {
        className: `chip ${model.diffPathFilter === null ? "active" : ""}`,
        type: "button",
        text: `All files (${diff.changed_files.length})`,
        onClick: () => {
          model.diffPathFilter = null;
          void refreshDiffOnly(execId);
        },
      }),
    );
    for (const file of diff.changed_files) {
      fileChips.append(
        el("button", {
          className: `chip ${model.diffPathFilter === file ? "active" : ""}`,
          type: "button",
          text: file,
          onClick: () => {
            model.diffPathFilter = file;
            void refreshDiffOnly(execId);
          },
        }),
      );
    }
    container.append(fileChips);
  }

  const parsed = parseUnifiedDiff(diff.diff);
  if (parsed.length === 0) {
    container.append(
      el("div", { className: "empty-state", text: "Candidate has no textual diff changes." }),
    );
    return;
  }

  const diffBox = el("div", { className: "diff-viewer" });
  renderDiffLinesSafe(document, diffBox, parsed);
  container.append(diffBox);
}

function kvList(entries: Array<[string, string]>): HTMLDListElement {
  const dl = el("dl", { className: "kv" });
  for (const [k, v] of entries) {
    dl.append(el("dt", { text: k }), el("dd", { text: v }));
  }
  return dl;
}

function renderStageOrOverviewTab(container: HTMLElement): void {
  const g = model.graph;
  if (!g) {
    container.replaceChildren(el("div", { className: "empty-state", text: "No execution selected." }));
    return;
  }
  const selectedNode: GraphNode | null = model.selectedStage
    ? g.nodes.find((n) => n.id === model.selectedStage) ?? null
    : null;

  if (selectedNode) {
    const tail = model.timeline?.stage_logs.find((l) => l.stage === selectedNode.id) ?? null;
    const entries: Array<[string, string]> = [
      ["Stage", selectedNode.id],
      ["State", selectedNode.state],
      ["Kind", selectedNode.kind],
      ["Agent", selectedNode.agent],
      ["Worker", selectedNode.worker_id ?? "—"],
      ["Attempt", selectedNode.attempt_id ?? "—"],
      ["Sandbox", selectedNode.sandbox ?? "—"],
      ["Iterations", String(selectedNode.iterations)],
      ["Duration", fmtDuration(selectedNode.duration_ms)],
    ];
    if (tail) {
      entries.push(["Tool Calls", String(tail.tool_calls)]);
      entries.push(["Model Calls", String(tail.model_calls)]);
      if (tail.model_reported) entries.push(["Model", tail.model_reported]);
      if (tail.stop_reason) entries.push(["Stop Reason", tail.stop_reason]);
      if (tail.scratch_commits > 0) entries.push(["Scratch Commits", String(tail.scratch_commits)]);
    }

    container.append(
      el(
        "div",
        { className: "run-row" },
        el("span", { className: "section-head", text: `Stage · ${selectedNode.id}` }),
        el("button", {
          className: "chip",
          type: "button",
          text: "Execution overview",
          onClick: () => {
            model.selectedStage = null;
            renderInspectorTabs();
            renderInspectorBody();
          },
        }),
      ),
      kvList(entries),
    );

    const liveLines = model.stream.liveStagePreviews[selectedNode.id] ?? [];
    if (selectedNode.live_preview || liveLines.length > 0) {
      const previewText =
        liveLines.length > 0 ? liveLines.join("\n") : selectedNode.live_preview ?? "";
      container.append(
        el("div", { className: "stat-label", text: "Live Progress" }),
        el("pre", { className: "log-box compact", text: previewText }),
      );
    }

    container.append(
      el("div", { className: "stat-label", text: "Stage Output (tail-bounded)" }),
      el("pre", { className: "log-box", text: model.stageOutput ?? "Loading…" }),
    );
    return;
  }

  const ws = g.workspace;
  const overviewEntries: Array<[string, string]> = [
    ["Execution", g.execution_id],
    ["Status", g.status],
    ["Topology", g.is_cyclic ? `Cyclic (${g.loops.length} loop)` : "Acyclic DAG"],
    [
      "Stages",
      `${g.stats.completed_stages}/${g.stats.total_stages} done (${g.stats.active_stages} active)`,
    ],
    ["Elapsed", fmtDuration(g.elapsed_ms)],
    ["Spend", formatUsd(g.running_cost_micro_usd)],
  ];
  if (g.pause_reason) overviewEntries.push(["Pause Reason", g.pause_reason]);
  if (ws) {
    overviewEntries.push(["Promotion", ws.promotion_status]);
    overviewEntries.push(["Parking", ws.parked_ref ? `parked (${ws.parked_ref})` : ws.parking_status]);
  }
  container.append(kvList(overviewEntries));

  if (ws && ws.promotion_blockers.length > 0) {
    container.append(
      el("div", {
        className: "warn-banner",
        text: `Promotion blockers: ${ws.promotion_blockers.join("; ")}`,
      }),
    );
  }
  if (g.error) {
    container.append(el("div", { className: "error-banner", text: g.error }));
  }
  if (g.pending_approvals.length > 0) {
    const approvalCard = renderApprovalGuidanceCard(g);
    if (approvalCard) container.append(approvalCard);
  }
  const steerBox = renderLiveSteerBox(g);
  if (steerBox) container.append(steerBox);
  container.append(
    el("div", {
      className: "empty-state",
      text: "Click any stage node in the graph to inspect its output and telemetry.",
    }),
  );
}

function renderEscrowTab(container: HTMLElement): void {
  const escrow = activeEscrow();
  if (!escrow) {
    container.replaceChildren(
      el("div", { className: "empty-state", text: "No escrow telemetry available." }),
    );
    return;
  }
  const meter = computeEscrowMeter(escrow);
  container.append(
    kvList([
      ["Settled", meter.settledUsd],
      ["Reserved", meter.reservedUsd],
      ["Remaining", meter.remainingUsd],
      ["Ceiling", meter.ceilingUsd],
      ["Burn Rate", meter.burnRateLabel],
      ["Active Slices", String(meter.activeSlices)],
      ["Tokens", meter.tokenSummary ?? "0"],
      ["Frozen", meter.frozen ? meter.frozenReason ?? "yes" : "no"],
    ]),
  );

  container.append(
    el("div", { className: "section-head", text: `Budget Scopes (${escrow.scopes.length})` }),
  );
  if (escrow.scopes.length === 0) {
    container.append(
      el("div", { className: "run-meta", text: "No durable gateway budget scopes recorded." }),
    );
  } else {
    const list = el("div", { className: "escrow-list" });
    for (const s of escrow.scopes) {
      list.append(
        el(
          "div",
          { className: "escrow-card" },
          el(
            "div",
            { className: "run-row" },
            el("strong", { text: s.scope_id }),
            s.frozen_reason
              ? el("span", { className: "badge failed", text: `frozen: ${s.frozen_reason}` })
              : el("span", { className: "badge completed", text: "active" }),
          ),
          el("div", {
            className: "run-meta",
            text: `cost: ${formatUsd(s.settled_microdollars)} settled · ${formatUsd(s.reserved_microdollars)} res · cap ${s.ceiling_microdollars != null ? formatUsd(s.ceiling_microdollars) : "∞"}`,
          }),
          el("div", {
            className: "run-meta",
            text: `tokens: ${formatTokens(s.tokens_settled)} settled · ${formatTokens(s.tokens_reserved)} res · cap ${s.token_ceiling != null ? formatTokens(s.token_ceiling) : "∞"}`,
          }),
        ),
      );
    }
    container.append(list);
  }

  container.append(
    el("div", { className: "section-head", text: `Gateway Slices (${escrow.slices.length})` }),
  );
  if (escrow.slices.length === 0) {
    container.append(
      el("div", { className: "run-meta", text: "No gateway escrow slices issued." }),
    );
  } else {
    const list = el("div", { className: "escrow-list" });
    for (const sl of escrow.slices) {
      list.append(
        el(
          "div",
          { className: "escrow-card" },
          el(
            "div",
            { className: "run-row" },
            el("strong", { text: `${sl.stage_id} (${sl.protocol})` }),
            el("span", { className: `badge ${sl.status === "open" ? "running" : "completed"}`, text: sl.status }),
          ),
          el("div", {
            className: "run-meta",
            text: `slice ${sl.slice_id.slice(0, 10)}… · spent ${formatUsd(sl.spent_cost_microdollars)} / grant ${sl.grant_cost_microdollars != null ? formatUsd(sl.grant_cost_microdollars) : "∞"} · refills ${sl.refill_count}`,
          }),
          el("div", {
            className: "run-meta",
            text: `tokens ${formatTokens(sl.spent_tokens)} / ${sl.grant_tokens != null ? formatTokens(sl.grant_tokens) : "∞"}${sl.has_unknown_usage ? " · unknown usage" : ""}`,
          }),
        ),
      );
    }
    container.append(list);
  }
}

function renderAuditTab(container: HTMLElement): void {
  container.append(
    el(
      "div",
      { className: "run-row" },
      el("span", { className: "section-head", text: `Audit Log (${model.auditEntries.length})` }),
      el("button", {
        className: "chip",
        type: "button",
        text: model.auditLoading ? "Loading…" : "Refresh",
        disabled: model.auditLoading,
        onClick: () => void loadAuditEntries(),
      }),
    ),
  );
  if (model.auditError) {
    container.append(el("div", { className: "warn-banner", text: model.auditError }));
    return;
  }
  if (model.auditEntries.length === 0) {
    container.append(
      el("div", {
        className: "empty-state",
        text: hasConnected ? "No audit entries recorded." : "Connect with an Admin token to view audit entries.",
      }),
    );
    return;
  }
  const list = el("div", { className: "escrow-list" });
  for (const row of model.auditEntries) {
    const tone = row.decision === "deny" || row.status_code >= 400 ? "failed" : "completed";
    list.append(
      el(
        "div",
        { className: "escrow-card" },
        el(
          "div",
          { className: "run-row" },
          el("strong", { text: `${row.method} ${row.route_template}` }),
          el("span", { className: `badge ${tone}`, text: `${row.status_code} ${row.decision}` }),
        ),
        el("div", {
          className: "run-meta",
          text: `${fmtClock(row.at_ms)} · ${row.principal} (${row.scope})${row.target_id ? ` · ${row.target_id}` : ""}`,
        }),
        row.detail ? el("div", { className: "run-meta", text: row.detail }) : null,
      ),
    );
  }
  container.append(list);
}

function renderInspectorBody(): void {
  if (!shell) return;
  const prevScroll = shell.inspectorBody.scrollTop;
  const frag = document.createDocumentFragment();
  const wrapper = el("div", { className: "inspector-stack" });

  if (model.activeTab === "timeline") {
    renderTimelineTab(wrapper);
  } else if (model.activeTab === "diff") {
    renderDiffTab(wrapper);
  } else if (model.activeTab === "stage") {
    renderStageOrOverviewTab(wrapper);
  } else if (model.activeTab === "compare") {
    renderCompareTab(wrapper);
  } else if (model.activeTab === "audit") {
    renderAuditTab(wrapper);
  } else {
    renderEscrowTab(wrapper);
  }

  frag.appendChild(wrapper);
  shell.inspectorBody.replaceChildren(frag);
  shell.inspectorBody.scrollTop = prevScroll;
}

function isEditableTarget(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  const tag = target.tagName;
  return tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || target.isContentEditable;
}

function handleKeydown(ev: KeyboardEvent): void {
  if (ev.metaKey || ev.ctrlKey || ev.altKey) return;
  if (ev.key === "Escape" && model.connectModalOpen) {
    ev.preventDefault();
    closeConnectModal();
    return;
  }
  if (model.connectModalOpen || isEditableTarget(ev.target)) return;

  if (ev.key === "c") {
    ev.preventDefault();
    openConnectModal(null);
    return;
  }
  if (ev.key === "j" || ev.key === "k") {
    const runs = filteredExecutions();
    if (runs.length === 0) return;
    ev.preventDefault();
    const curIdx = runs.findIndex((r) => r.id === model.selectedExecId);
    const nextIdx =
      curIdx === -1
        ? 0
        : ev.key === "j"
          ? Math.min(runs.length - 1, curIdx + 1)
          : Math.max(0, curIdx - 1);
    selectExecution(runs[nextIdx].id);
    return;
  }
  if (ev.key >= "1" && ev.key <= "6") {
    const tab = TAB_ORDER[Number(ev.key) - 1];
    if (tab) {
      ev.preventDefault();
      switchInspectorTab(tab);
    }
  }
}

function renderAll(): void {
  renderTopbarStatus();
  renderConnectModal();
  renderStatsStrip();
  renderSidebar();
  renderControlBar();
  renderEscrowBar();
  renderToast();
  renderGraphStage();
  renderInspectorTabs();
  renderInspectorBody();
}

shell = mountShell();
renderAll();
window.addEventListener("keydown", handleKeydown);
// Auto-connect when a valid URL was saved in localStorage; otherwise, on same-origin
// http(s) deployments (such as Cloudflare Access-protected ControlDO) silently probe
// `/api/v1/system/status` with browser cookies so Cloudflare Access login enters
// directly without prompting for a second bearer token.
if (initialConn.autoConnect) {
  reconnect();
} else if (
  !new URLSearchParams(window.location.search).has("api") &&
  (window.location.protocol === "https:" || window.location.protocol === "http:") &&
  window.location.origin
) {
  void fetch(`${window.location.origin}/api/v1/system/status`, {
    method: "GET",
    credentials: "same-origin",
  })
    .then((resp) => {
      if (resp.ok) {
        model.apiUrl = window.location.origin;
        model.token = "";
        reconnect();
      } else {
        openConnectModal(null);
      }
    })
    .catch(() => {
      openConnectModal(null);
    });
} else {
  openConnectModal(null);
}

refreshTimer = window.setInterval(() => {
  if (hasConnected && document.visibilityState === "visible") {
    void refreshCluster();
  }
}, 4000);

window.addEventListener("beforeunload", () => {
  if (stopSse) stopSse();
  if (refreshTimer !== null) window.clearInterval(refreshTimer);
  if (sseRefreshDebounce !== null) window.clearTimeout(sseRefreshDebounce);
  if (toastTimer !== null) window.clearTimeout(toastTimer);
});
