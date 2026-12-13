import type {
  CockpitTimelineEvent,
  ExecutionComparisonResponse,
  ExecutionEscrowSummary,
  SseLedgerPayload,
  SseProgressPayload,
} from "./api";

export const MAX_LIVE_EVENTS = 250;
export const MAX_STEERING_GUIDANCE_BYTES = 16_384;

export type DiffLineKind = "file_header" | "hunk" | "add" | "del" | "context";

export interface ParsedDiffLine {
  kind: DiffLineKind;
  oldLine: number | null;
  newLine: number | null;
  text: string;
}

export interface EscrowMeterView {
  hasCeiling: boolean;
  settledUsd: string;
  reservedUsd: string;
  remainingUsd: string;
  ceilingUsd: string;
  burnRateLabel: string;
  settledPct: number;
  reservedPct: number;
  usedPct: number;
  activeSlices: number;
  frozen: boolean;
  frozenReason: string | null;
  tokenSummary: string | null;
}

export interface ParsedSseFrame {
  id: number | null;
  event: string;
  data: string;
}

export interface SseBuffer {
  remainder: string;
}

export interface CockpitStreamState {
  escrow: ExecutionEscrowSummary | null;
  liveEvents: CockpitTimelineEvent[];
  liveStagePreviews: Record<string, string[]>;
  progressLagged: boolean;
  lastSeq: number | null;
  needsRefresh: boolean;
}

export type TimelineKindFilter = "all" | "tools" | "logs" | "stages";

export function formatUsd(microUsd: number): string {
  const safe = Number.isFinite(microUsd) && microUsd > 0 ? Math.floor(microUsd) : 0;
  const dollars = Math.floor(safe / 1_000_000);
  const frac = Math.floor((safe % 1_000_000) / 100);
  return `$${dollars}.${String(frac).padStart(4, "0")}`;
}

export function formatBurnRate(microPerMin: number): string {
  if (!Number.isFinite(microPerMin) || microPerMin <= 0) {
    return "$0.0000/min";
  }
  return `${formatUsd(microPerMin)}/min`;
}

export function formatTokens(tokens: number): string {
  if (!Number.isFinite(tokens) || tokens <= 0) return "0";
  if (tokens >= 1_000_000) return `${(tokens / 1_000_000).toFixed(2)}M`;
  if (tokens >= 1_000) return `${(tokens / 1_000).toFixed(1)}k`;
  return String(Math.floor(tokens));
}

export function computeEscrowMeter(escrow: ExecutionEscrowSummary): EscrowMeterView {
  const ceiling = escrow.ceiling_microdollars ?? null;
  const settled = Math.max(0, escrow.settled_microdollars || 0);
  const reserved = Math.max(0, escrow.reserved_microdollars || 0);
  const remaining =
    escrow.remaining_microdollars != null
      ? Math.max(0, escrow.remaining_microdollars)
      : ceiling != null
        ? Math.max(0, ceiling - settled - reserved)
        : null;

  let settledPct = 0;
  let reservedPct = 0;
  if (ceiling != null && ceiling > 0) {
    settledPct = Math.min(100, (settled / ceiling) * 100);
    reservedPct = Math.min(100 - settledPct, (reserved / ceiling) * 100);
  }
  const usedPct = Math.min(100, settledPct + reservedPct);

  let tokenSummary: string | null = null;
  if (
    escrow.token_ceiling != null ||
    escrow.tokens_settled > 0 ||
    escrow.tokens_reserved > 0
  ) {
    const spent = formatTokens(escrow.tokens_settled);
    const res = escrow.tokens_reserved > 0 ? ` (+${formatTokens(escrow.tokens_reserved)} res)` : "";
    const cap = escrow.token_ceiling != null ? ` / ${formatTokens(escrow.token_ceiling)}` : "";
    tokenSummary = `${spent}${res}${cap} tok`;
  }

  return {
    hasCeiling: ceiling != null && ceiling > 0,
    settledUsd: formatUsd(settled),
    reservedUsd: formatUsd(reserved),
    remainingUsd: remaining != null ? formatUsd(remaining) : "—",
    ceilingUsd: ceiling != null ? formatUsd(ceiling) : "unbounded",
    burnRateLabel:
      escrow.burn_rate_microdollars_per_min > 0
        ? formatBurnRate(escrow.burn_rate_microdollars_per_min)
        : "idle",
    settledPct: Number(settledPct.toFixed(2)),
    reservedPct: Number(reservedPct.toFixed(2)),
    usedPct: Number(usedPct.toFixed(2)),
    activeSlices: escrow.active_slices || 0,
    frozen: Boolean(escrow.frozen),
    frozenReason: escrow.frozen_reason ?? null,
    tokenSummary,
  };
}

const HUNK_RE = /^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@/;

/**
 * Parse a unified diff into typed, line-numbered entries without ever touching
 * HTML. Every line's raw text stays verbatim for safe `textContent` rendering.
 */
export function parseUnifiedDiff(diff: string): ParsedDiffLine[] {
  if (!diff) return [];
  const rawLines = diff.replace(/\r\n/g, "\n").split("\n");
  if (rawLines.length > 0 && rawLines[rawLines.length - 1] === "") {
    rawLines.pop();
  }
  const parsed: ParsedDiffLine[] = [];
  let oldNum: number | null = null;
  let newNum: number | null = null;

  for (const line of rawLines) {
    if (
      line.startsWith("diff --git ") ||
      line.startsWith("index ") ||
      line.startsWith("--- ") ||
      line.startsWith("+++ ") ||
      line.startsWith("new file mode ") ||
      line.startsWith("deleted file mode ")
    ) {
      oldNum = null;
      newNum = null;
      parsed.push({ kind: "file_header", oldLine: null, newLine: null, text: line });
      continue;
    }

    const hunk = HUNK_RE.exec(line);
    if (hunk) {
      oldNum = Number.parseInt(hunk[1], 10);
      newNum = Number.parseInt(hunk[2], 10);
      parsed.push({ kind: "hunk", oldLine: null, newLine: null, text: line });
      continue;
    }

    if (line.startsWith("+")) {
      const currNew = newNum;
      if (newNum !== null) newNum += 1;
      parsed.push({ kind: "add", oldLine: null, newLine: currNew, text: line });
      continue;
    }

    if (line.startsWith("-")) {
      const currOld = oldNum;
      if (oldNum !== null) oldNum += 1;
      parsed.push({ kind: "del", oldLine: currOld, newLine: null, text: line });
      continue;
    }

    if (line.startsWith("\\")) {
      parsed.push({ kind: "context", oldLine: null, newLine: null, text: line });
      continue;
    }

    const currOld = oldNum;
    const currNew = newNum;
    if (oldNum !== null) oldNum += 1;
    if (newNum !== null) newNum += 1;
    parsed.push({ kind: "context", oldLine: currOld, newLine: currNew, text: line });
  }

  return parsed;
}

/**
 * Minimal DOM interfaces so `renderDiffLinesSafe` works identically in browser
 * DOM (`Document` / `HTMLElement`) and lightweight Node unit tests without any
 * HTML string interpolation.
 */
export interface SafeDomElement<Self = unknown> {
  className: string;
  textContent: string | null;
  appendChild<T extends Self>(child: T): T;
}

export interface SafeDomDocument<E extends SafeDomElement<E>> {
  createElement(tag: string): E;
}

/**
 * Render parsed diff lines into `container` strictly through `createElement` +
 * `textContent` — zero `innerHTML`, zero XSS surface.
 */
export function renderDiffLinesSafe<E extends SafeDomElement<E>>(
  doc: SafeDomDocument<E>,
  container: E,
  lines: ParsedDiffLine[],
): void {
  for (const line of lines) {
    const row = doc.createElement("div");
    row.className = `diff-line diff-${line.kind}`;

    const oldCell = doc.createElement("span");
    oldCell.className = "diff-ln";
    oldCell.textContent = line.oldLine !== null ? String(line.oldLine) : "";

    const newCell = doc.createElement("span");
    newCell.className = "diff-ln";
    newCell.textContent = line.newLine !== null ? String(line.newLine) : "";

    const codeCell = doc.createElement("span");
    codeCell.className = "diff-code";
    codeCell.textContent = line.text;

    row.appendChild(oldCell);
    row.appendChild(newCell);
    row.appendChild(codeCell);
    container.appendChild(row);
  }
}

export function createSseBuffer(): SseBuffer {
  return { remainder: "" };
}

/**
 * Incrementally parse a decoded UTF-8 SSE text chunk into complete frames,
 * preserving partial trailing frames across chunk boundaries.
 */
export function feedSseChunk(buf: SseBuffer, chunk: string): ParsedSseFrame[] {
  const normalized = (buf.remainder + chunk).replace(/\r\n/g, "\n");
  const blocks = normalized.split("\n\n");
  buf.remainder = blocks.pop() ?? "";
  const frames: ParsedSseFrame[] = [];

  for (const block of blocks) {
    let eventName = "";
    let id: number | null = null;
    const dataLines: string[] = [];

    for (const line of block.split("\n")) {
      if (!line || line.startsWith(":")) continue;
      const colonIdx = line.indexOf(":");
      const field = colonIdx === -1 ? line : line.slice(0, colonIdx);
      let val = colonIdx === -1 ? "" : line.slice(colonIdx + 1);
      if (val.startsWith(" ")) val = val.slice(1);

      if (field === "event") {
        eventName = val;
      } else if (field === "data") {
        dataLines.push(val);
      } else if (field === "id") {
        const parsed = Number.parseInt(val, 10);
        if (Number.isFinite(parsed) && parsed >= 0) id = parsed;
      }
    }

    if (eventName || dataLines.length > 0) {
      frames.push({
        id,
        event: eventName || "message",
        data: dataLines.join("\n"),
      });
    }
  }
  return frames;
}

export function createCockpitStreamState(): CockpitStreamState {
  return {
    escrow: null,
    liveEvents: [],
    liveStagePreviews: {},
    progressLagged: false,
    lastSeq: null,
    needsRefresh: false,
  };
}

function appendBounded(
  list: CockpitTimelineEvent[],
  ev: CockpitTimelineEvent,
): CockpitTimelineEvent[] {
  const next = [...list, ev];
  return next.length > MAX_LIVE_EVENTS ? next.slice(next.length - MAX_LIVE_EVENTS) : next;
}

/**
 * Pure state-transition reducer for live SSE frames (`escrow`, `progress`,
 * `ledger`, `progress_lagged`). Malformed JSON payloads are ignored safely
 * without corrupting existing cockpit state.
 */
export function applyCockpitSseFrame(
  state: CockpitStreamState,
  frame: ParsedSseFrame,
  selectedExecId: string | null,
): CockpitStreamState {
  if (frame.event === "progress_lagged") {
    return { ...state, progressLagged: true };
  }

  if (frame.event === "escrow") {
    try {
      const payload = JSON.parse(frame.data) as ExecutionEscrowSummary;
      if (selectedExecId && payload.execution_id !== selectedExecId) {
        return state;
      }
      return { ...state, escrow: payload };
    } catch {
      return state;
    }
  }

  if (frame.event === "progress") {
    try {
      const payload = JSON.parse(frame.data) as SseProgressPayload;
      if (selectedExecId && payload.execution_id !== selectedExecId) {
        return state;
      }
      const ev: CockpitTimelineEvent = {
        at_ms: payload.at_ms,
        kind: "stage_progress",
        stage: payload.stage_name,
        attempt_id: payload.assignment_id,
        detail: payload.preview,
      };
      const prevStageLines = state.liveStagePreviews[payload.stage_name] ?? [];
      const nextStageLines = payload.preview
        ? [...prevStageLines, payload.preview].slice(-40)
        : prevStageLines;
      return {
        ...state,
        liveEvents: payload.preview ? appendBounded(state.liveEvents, ev) : state.liveEvents,
        liveStagePreviews: {
          ...state.liveStagePreviews,
          [payload.stage_name]: nextStageLines,
        },
      };
    } catch {
      return state;
    }
  }

  if (frame.event === "ledger" || frame.event === "transition") {
    try {
      const payload = JSON.parse(frame.data) as SseLedgerPayload & {
        seq?: number | null;
        to_status?: string;
        from_status?: string;
        reason?: string | null;
        actor?: string | null;
        recorded_at_ms?: number;
      };
      const nextSeq = frame.id ?? payload.seq ?? state.lastSeq;
      if (selectedExecId && payload.execution_id !== selectedExecId) {
        return { ...state, lastSeq: nextSeq, needsRefresh: true };
      }
      const ev: CockpitTimelineEvent = {
        seq: frame.id ?? payload.seq ?? null,
        at_ms: payload.recorded_at_ms ?? Date.now(),
        kind: "stage_transition",
        stage: payload.stage_name ?? null,
        attempt_id: payload.assignment_id ?? null,
        state: payload.new_status?.kind ?? payload.to_status ?? "unknown",
        detail: payload.new_status?.worker_id
          ? `worker=${payload.new_status.worker_id}`
          : payload.new_status?.reason ??
            payload.reason ??
            payload.new_status?.kind ??
            payload.to_status ??
            "transition",
      };
      return {
        ...state,
        lastSeq: nextSeq,
        needsRefresh: true,
        liveEvents: appendBounded(state.liveEvents, ev),
      };
    } catch {
      return state;
    }
  }

  return state;
}

export function matchesTimelineFilter(
  ev: CockpitTimelineEvent,
  kindFilter: TimelineKindFilter,
  stageFilter: string | null,
): boolean {
  if (stageFilter && ev.stage !== stageFilter) return false;
  if (kindFilter === "all") return true;
  if (kindFilter === "tools") {
    return (
      ev.kind === "tool_call" ||
      ev.kind === "tool_result" ||
      ev.kind === "model_call" ||
      ev.kind === "code_mode_limit" ||
      ev.kind === "code_mode_interpreter_ended" ||
      ev.kind === "turn_end" ||
      ev.kind === "steering_recorded" ||
      ev.kind === "steering_applied"
    );
  }
  if (kindFilter === "logs") {
    return ev.kind === "stage_progress" || ev.kind === "notice";
  }
  return ev.kind === "stage_transition";
}

export function mergeTimelineEvents(
  durable: CockpitTimelineEvent[],
  live: CockpitTimelineEvent[],
  kindFilter: TimelineKindFilter,
  stageFilter: string | null,
): CockpitTimelineEvent[] {
  const seen = new Set<string>();
  const combined: CockpitTimelineEvent[] = [];
  for (const ev of [...durable, ...live]) {
    if (!matchesTimelineFilter(ev, kindFilter, stageFilter)) continue;
    const key = [
      ev.kind,
      ev.stage ?? "",
      ev.attempt_id ?? "",
      ev.seq ?? "",
      ev.tool_call_id ?? "",
      ev.model ?? "",
      ev.state ?? "",
      ev.status ?? "",
      ev.detail ?? "",
    ].join("|");
    if (seen.has(key)) continue;
    seen.add(key);
    combined.push(ev);
  }
  return combined.slice(-MAX_LIVE_EVENTS);
}

export const DEFAULT_API_URL = "http://127.0.0.1:8400";

/**
 * Normalize an operator-supplied or stored bearer token:
 * - Trims leading/trailing whitespace & newlines.
 * - Strips accidental leading `Bearer ` prefixes (case-insensitive, repeated).
 * - Removes embedded CR/LF characters from wrapped copy-paste so `fetch()`
 *   header validation never throws.
 */
export function normalizeBearerToken(raw: string | null | undefined): string {
  if (!raw) return "";
  let cleaned = raw.trim();
  while (/^bearer(?:\s+|$)/i.test(cleaned)) {
    cleaned = cleaned.replace(/^bearer(?:\s+|$)/i, "").trim();
  }
  return cleaned.replace(/[\r\n]+/g, "").trim();
}

/**
 * Parse an HTTP error response from either native `kata-control`
 * (`{ error, reason }`) or edge `ControlDO` (`{ code, message }`) cleanly.
 */
export function parseApiErrorMessage(
  status: number,
  statusText: string,
  body: string,
): string {
  const raw = body.trim();
  let detail = raw || statusText || "Request failed";
  if (raw) {
    try {
      const parsed = JSON.parse(raw) as {
        error?: unknown;
        reason?: unknown;
        code?: unknown;
        message?: unknown;
      };
      const err = typeof parsed.error === "string" ? parsed.error.trim() : "";
      const reason = typeof parsed.reason === "string" ? parsed.reason.trim() : "";
      const code = typeof parsed.code === "string" ? parsed.code.trim() : "";
      const message = typeof parsed.message === "string" ? parsed.message.trim() : "";
      if (err && reason) detail = `${err}: ${reason}`;
      else if (err && message) detail = `${err}: ${message}`;
      else if (code && message) detail = `${code}: ${message}`;
      else if (err) detail = err;
      else if (message) detail = message;
      else if (code) detail = code;
    } catch {
      // Keep trimmed raw response text.
    }
  }
  return `HTTP ${status}: ${detail}`;
}

/**
 * Convert a validated `http(s)://` control-plane base URL into the WebSocket
 * event stream URL (`ws(s)://<host><base>/api/v1/events/ws`).
 * Never appends bearer tokens or secrets to the URL query string.
 */
export function buildEventsWsUrl(apiUrl: string): string {
  const valid = validateHttpApiUrl(apiUrl);
  if (!valid) {
    throw new Error(
      "Invalid API URL: must be an http:// or https:// URL without credentials, query, or hash.",
    );
  }
  const u = new URL(`${valid}/api/v1/events/ws`);
  u.protocol = u.protocol === "https:" ? "wss:" : "ws:";
  u.search = "";
  u.hash = "";
  return u.href;
}

/**
 * Parse one JSON text message delivered over `GET /api/v1/events/ws` into a
 * `ParsedSseFrame` compatible with `applyCockpitSseFrame`. Control frames
 * (`auth_ok`, `pong`, `keepalive`) and malformed payloads return `null`.
 */
export function parseWsEventMessage(raw: string): ParsedSseFrame | null {
  try {
    const msg = JSON.parse(raw) as Record<string, unknown>;
    if (!msg || typeof msg !== "object") return null;
    const type = typeof msg.type === "string" ? msg.type : "";
    if (type === "auth_ok" || type === "pong" || type === "keepalive" || type === "ping") {
      return null;
    }
    const event =
      typeof msg.event === "string" && msg.event
        ? msg.event
        : type && type !== "event"
          ? type
          : "";
    if (!event) return null;
    const rawId = typeof msg.id === "number" ? msg.id : typeof msg.seq === "number" ? msg.seq : null;
    const id = rawId !== null && Number.isFinite(rawId) && rawId >= 0 ? rawId : null;
    const dataField = msg.data !== undefined ? msg.data : msg;
    const data = typeof dataField === "string" ? dataField : JSON.stringify(dataField);
    return { id, event, data };
  } catch {
    return null;
  }
}

/**
 * Strictly validate an operator-supplied or query-supplied kata-control base URL.
 *
 * Accepts ONLY absolute `http://` or `https://` URLs with no embedded credentials,
 * query string, or fragment, and returns the normalized URL with trailing slashes
 * stripped. Rejects `javascript:`, `data:`, `file:`, protocol-relative `//...`,
 * relative paths, and malformed inputs with `null`.
 */
export function validateHttpApiUrl(raw: string | null | undefined): string | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.startsWith("//")) return null;
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return null;
  }
  if (parsed.username !== "" || parsed.password !== "" || parsed.search !== "" || parsed.hash !== "") {
    return null;
  }
  return parsed.href.replace(/\/+$/, "");
}

export interface InitialConnectionInput {
  search: string;
  savedUrl: string | null;
  savedToken: string | null;
  defaultUrl?: string;
  locationOrigin?: string | null;
}

export interface InitialConnectionConfig {
  apiUrl: string;
  token: string;
  autoConnect: boolean;
}

function resolveDefaultApiUrl(defaultUrl?: string, locationOrigin?: string | null): string {
  const explicit = validateHttpApiUrl(defaultUrl);
  if (explicit) return explicit;
  const originCandidate =
    locationOrigin !== undefined
      ? locationOrigin
      : typeof window !== "undefined" &&
          window.location &&
          (window.location.protocol === "http:" || window.location.protocol === "https:")
        ? window.location.origin
        : null;
  return validateHttpApiUrl(originCandidate) ?? DEFAULT_API_URL;
}

/**
 * Resolve initial cockpit connection state safely against `?api=` URL-param
 * hijacking and bearer-token exfiltration:
 *
 * - Whenever `?api=` is present at all, `autoConnect` is ALWAYS `false` and
 *   `token` is ALWAYS `""` so visiting a crafted `?api=https://attacker.example`
 *   link can never dispatch requests or expose a saved `localStorage` bearer
 *   token before the operator explicitly reviews and clicks Connect.
 * - Invalid `?api=` values (e.g. `javascript:`, `data:`, `//...`) are ignored
 *   completely.
 * - When `defaultUrl` is omitted and running on `http:`/`https:`, defaults to
 *   `window.location.origin` so embedded/same-origin deployments work with zero
 *   URL typing.
 * - Only when `?api=` is absent AND `savedUrl` is a valid `http:`/`https:` URL
 *   does the cockpit restore the normalized saved token and auto-connect on load.
 */
export function resolveInitialConnection(
  input: InitialConnectionInput,
): InitialConnectionConfig {
  const fallback = resolveDefaultApiUrl(input.defaultUrl, input.locationOrigin);
  const rawQueryApi = new URLSearchParams(input.search).get("api");
  const validSavedUrl = validateHttpApiUrl(input.savedUrl);

  if (rawQueryApi !== null) {
    const validQueryUrl = validateHttpApiUrl(rawQueryApi);
    return {
      apiUrl: validQueryUrl ?? validSavedUrl ?? fallback,
      token: "",
      autoConnect: false,
    };
  }

  if (validSavedUrl !== null) {
    return {
      apiUrl: validSavedUrl,
      token: normalizeBearerToken(input.savedToken),
      autoConnect: true,
    };
  }

  return {
    apiUrl: fallback,
    token: "",
    autoConnect: false,
  };
}

export interface TokenPrincipalBadge {
  principal: string;
  scope: "viewer" | "submitter" | "operator" | "admin" | null;
  label: string;
  spendCapUsd: string | null;
}

const VALID_SCOPES = new Set(["viewer", "submitter", "operator", "admin"]);

/**
 * Decode display claims (`issued_for`, `scope`, optional `spend_cap_micros`)
 * from an opaque kata base64url API bearer token for UI orientation only.
 * Cryptographic verification always happens server-side.
 */
export function parseApiTokenClaims(rawToken: string | null | undefined): TokenPrincipalBadge {
  const trimmed = normalizeBearerToken(rawToken);
  if (!trimmed) {
    return { principal: "local", scope: null, label: "local", spendCapUsd: null };
  }
  try {
    const b64 = trimmed.replace(/-/g, "+").replace(/_/g, "/");
    const padded = b64 + "=".repeat((4 - (b64.length % 4)) % 4);
    const bin = atob(padded);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) bytes[i] = bin.charCodeAt(i);
    const parsed = JSON.parse(new TextDecoder().decode(bytes)) as {
      issued_for?: unknown;
      scope?: unknown;
      spend_cap_micros?: unknown;
    };
    const principal =
      typeof parsed.issued_for === "string" && parsed.issued_for.trim()
        ? parsed.issued_for.trim()
        : "token";
    const scope =
      typeof parsed.scope === "string" && VALID_SCOPES.has(parsed.scope)
        ? (parsed.scope as TokenPrincipalBadge["scope"])
        : null;
    const spendCapUsd =
      typeof parsed.spend_cap_micros === "number" && Number.isFinite(parsed.spend_cap_micros)
        ? formatUsd(parsed.spend_cap_micros)
        : null;
    const label = scope ? `${principal} · ${scope}` : principal;
    return { principal, scope, label, spendCapUsd };
  } catch {
    return { principal: "token", scope: null, label: "token", spendCapUsd: null };
  }
}

/**
 * Validate operator guidance client-side against the exact server-side 16 KiB,
 * non-empty, no-NUL contract. Returns an error message or `null` when valid.
 */
export function validateSteeringGuidance(raw: string): string | null {
  if (raw.includes("\0")) {
    return "Guidance must not contain NUL bytes.";
  }
  if (raw.trim().length === 0) {
    return "Guidance must not be empty or whitespace-only.";
  }
  const bytes = new TextEncoder().encode(raw).length;
  if (bytes > MAX_STEERING_GUIDANCE_BYTES) {
    return `Guidance exceeds 16 KiB limit (${bytes} / ${MAX_STEERING_GUIDANCE_BYTES} bytes).`;
  }
  return null;
}

/**
 * Render an `ExecutionComparisonResponse` table strictly via `createElement` +
 * `textContent` — zero `innerHTML`, zero XSS surface.
 */
export function renderComparisonTableSafe<E extends SafeDomElement<E>>(
  doc: SafeDomDocument<E>,
  container: E,
  data: ExecutionComparisonResponse,
  formatDur: (ms: number | null | undefined) => string,
): void {
  const table = doc.createElement("table");
  table.className = "compare-table";
  const thead = doc.createElement("thead");
  const headRow = doc.createElement("tr");
  for (const col of ["Execution", "Status", "Duration", "Stages", "Cost", "Tokens"]) {
    const th = doc.createElement("th");
    th.textContent = col;
    headRow.appendChild(th);
  }
  thead.appendChild(headRow);
  table.appendChild(thead);

  const tbody = doc.createElement("tbody");
  for (const item of data.executions) {
    const tr = doc.createElement("tr");
    const cost = Math.max(item.cost_micro_usd || 0, item.gateway_settled_micro_usd || 0);
    const cells = [
      `${item.workflow_name} (${item.execution_id.slice(0, 10)}…)`,
      item.status,
      formatDur(item.duration_ms),
      `${item.completed_stages}/${item.stage_count}`,
      formatUsd(cost),
      formatTokens(item.total_tokens),
    ];
    for (const val of cells) {
      const td = doc.createElement("td");
      td.textContent = val;
      tr.appendChild(td);
    }
    tbody.appendChild(tr);
  }
  table.appendChild(tbody);
  container.appendChild(table);
}

export interface ReadableStageOutput {
  primary: string;
  stderr: string | null;
  model: string | null;
  tokensLabel: string | null;
  raw: string;
  isStructuredEnvelope: boolean;
}

/**
 * Unwrap a raw stage output string (which on Kata / ControlDO may be a
 * structured JSON receipt envelope containing CAS blob references) into clean,
 * human-readable text plus optional model/token metadata.
 */
export function extractReadableStageOutput(raw: string | null | undefined): ReadableStageOutput {
  const source = typeof raw === "string" ? raw : "";
  const trimmed = source.trim();
  if (!trimmed) {
    return {
      primary: "",
      stderr: null,
      model: null,
      tokensLabel: null,
      raw: source,
      isStructuredEnvelope: false,
    };
  }
  if (!trimmed.startsWith("{")) {
    return {
      primary: source,
      stderr: null,
      model: null,
      tokensLabel: null,
      raw: source,
      isStructuredEnvelope: false,
    };
  }

  let obj: Record<string, unknown> | null = null;
  try {
    const parsed = JSON.parse(trimmed) as unknown;
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      obj = parsed as Record<string, unknown>;
    }
  } catch {
    return {
      primary: source,
      stderr: null,
      model: null,
      tokensLabel: null,
      raw: source,
      isStructuredEnvelope: false,
    };
  }
  if (!obj) {
    return {
      primary: source,
      stderr: null,
      model: null,
      tokensLabel: null,
      raw: source,
      isStructuredEnvelope: false,
    };
  }

  // Detect Kata StageOutput API wrapper `{ execution_id, stage, output: ... }`
  const inner =
    obj.output && typeof obj.output === "object" && !Array.isArray(obj.output) && "stage" in obj
      ? (obj.output as Record<string, unknown>)
      : obj;

  const isEnvelope =
    "raw_output" in inner ||
    "parsed" in inner ||
    "content" in inner ||
    "exit_code" in inner ||
    "agent" in inner;

  let model: string | null = null;
  let tokensLabel: string | null = null;
  const agentObj =
    inner.agent && typeof inner.agent === "object" && !Array.isArray(inner.agent)
      ? (inner.agent as Record<string, unknown>)
      : null;
  if (agentObj) {
    if (typeof agentObj.model_reported === "string" && agentObj.model_reported.trim()) {
      model = agentObj.model_reported.trim();
    }
    const usage =
      agentObj.usage && typeof agentObj.usage === "object" && !Array.isArray(agentObj.usage)
        ? (agentObj.usage as Record<string, unknown>)
        : null;
    if (usage) {
      const inp = Number(usage.input ?? 0) + Number(usage.cache_read ?? 0) + Number(usage.cache_write ?? 0);
      const out = Number(usage.output ?? 0);
      if (inp > 0 || out > 0) {
        tokensLabel = `${formatTokens(inp)} in · ${formatTokens(out)} out`;
      }
    }
  }

  const stderrText =
    typeof inner.stderr === "string" && inner.stderr.trim().length > 0 ? inner.stderr.trim() : null;

  if (!isEnvelope) {
    return {
      primary: JSON.stringify(inner, null, 2),
      stderr: stderrText,
      model,
      tokensLabel,
      raw: JSON.stringify(obj, null, 2),
      isStructuredEnvelope: false,
    };
  }

  let primary = "";
  if (inner.parsed !== undefined && inner.parsed !== null) {
    primary =
      typeof inner.parsed === "string" ? inner.parsed : JSON.stringify(inner.parsed, null, 2);
  } else if (typeof inner.content === "string" && inner.content.trim().length > 0) {
    primary = inner.content.trim();
  } else if (typeof inner.raw_output === "string" && inner.raw_output.trim().length > 0) {
    primary = inner.raw_output.trim();
  } else if (typeof inner.stdout === "string" && inner.stdout.trim().length > 0) {
    primary = inner.stdout.trim();
  } else if (typeof inner.exit_code === "number") {
    primary = inner.exit_code === 0 ? "Completed with exit code 0 (no stdout)." : `Exited with code ${inner.exit_code}.`;
  } else {
    primary = JSON.stringify(inner, null, 2);
  }

  return {
    primary,
    stderr: stderrText,
    model,
    tokensLabel,
    raw: JSON.stringify(obj, null, 2),
    isStructuredEnvelope: true,
  };
}

export function formatRelativeTime(atMs: number, nowMs: number = Date.now()): string {
  if (!Number.isFinite(atMs) || atMs <= 0) return "";
  const deltaSec = Math.max(0, Math.floor((nowMs - atMs) / 1000));
  if (deltaSec < 10) return "just now";
  if (deltaSec < 60) return `${deltaSec}s ago`;
  const mins = Math.floor(deltaSec / 60);
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `${hrs}h ago`;
  const days = Math.floor(hrs / 24);
  return `${days}d ago`;
}

export function formatSandboxBadge(sandbox?: string | null): string | null {
  if (!sandbox) return null;
  const s = sandbox.trim().toLowerCase();
  if (!s) return null;
  if (s === "micro_vm" || s === "microvm" || s === "kvm") return "MicroVM";
  if (s === "oci") return "OCI";
  return sandbox;
}
