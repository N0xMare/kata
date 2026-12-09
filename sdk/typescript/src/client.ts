/**
 * Zero-dependency ESM TypeScript client for the `kata-api` REST and SSE surface.
 *
 * Uses native `fetch` and `ReadableStream` SSE parsing — zero runtime npm packages.
 */

import { buildSourceBundle, type BuildSourceBundleOptions } from "./bundle.ts";
import type {
  ApproveExecutionResponse,
  ApproveGateResponse,
  AuditEntry,
  CancelExecutionResponse,
  CheckOpEnvelope,
  CheckResponse,
  CreateExecutionRequest,
  CreateExecutionResponse,
  DeploymentFactsDocument,
  ExecutionComparisonResponse,
  ExecutionDiffResponse,
  ExecutionEscrowSummary,
  ExecutionGraph,
  ExecutionRecord,
  ExecutionStatus,
  ExecutionTimelineResponse,
  ExternalInputAppendRequest,
  HealthSnapshot,
  LedgerEvent,
  OpErrorCode,
  ParkedExecution,
  PauseExecutionResponse,
  PendingApproval,
  ProgressEvent,
  PromoteExecutionResponse,
  RejectExecutionResponse,
  ResumeExecutionResponse,
  SourceBundle,
  SseEventFrame,
  SteerExecutionResponse,
  SystemStatus,
  VersionInfo,
  WorkerSnapshot,
} from "./types.ts";

/** Base error class for every failure surfaced by the TypeScript SDK. */
export class KataError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "KataError";
  }
}

/** Structured HTTP 4xx/5xx error returned by `kata-api`. */
export class KataApiError extends KataError {
  readonly status: number;
  readonly code: string;
  readonly serverMessage: string;
  readonly body: unknown;

  constructor(status: number, code: string, serverMessage: string, body: unknown) {
    super(`kata API ${status} (${code}): ${serverMessage}`);
    this.name = "KataApiError";
    this.status = status;
    this.code = code;
    this.serverMessage = serverMessage;
    this.body = body;
  }
}

/** Typed operation refusal surfaced by `POST /api/v1/ops/{operation}`. */
export class KataOpRefusedError extends KataError {
  readonly operation: string;
  readonly code: OpErrorCode;
  readonly serverMessage: string;
  readonly retryable: boolean;

  constructor(operation: string, code: OpErrorCode, serverMessage: string, retryable: boolean) {
    super(`kata op ${operation} refused (${code}): ${serverMessage}`);
    this.name = "KataOpRefusedError";
    this.operation = operation;
    this.code = code;
    this.serverMessage = serverMessage;
    this.retryable = retryable;
  }
}

export interface KataClientOptions {
  /** Base URL of the kata API server (e.g. `"http://127.0.0.1:8400"`). */
  baseUrl: string;
  /** Optional scoped Ed25519 API bearer token (`Authorization: Bearer ...`). */
  bearerToken?: string;
  /** Optional custom `fetch` implementation (defaults to global `fetch`). */
  fetch?: typeof globalThis.fetch;
}

export interface CheckWorkflowOptions extends BuildSourceBundleOptions {
  denyWarnings?: boolean;
}

export interface SubmitWorkflowOptions extends BuildSourceBundleOptions {
  externalInputs?: ExternalInputAppendRequest[];
  params?: Record<string, unknown>;
  target?: string;
}

export interface ListExecutionsOptions {
  limit?: number;
  offset?: number;
  status?: ExecutionStatus | ExecutionStatus[] | string;
}

export interface ExecutionTimelineOptions {
  stage?: string;
  maxLogBytes?: number;
  limit?: number;
}

export interface ExecutionDiffOptions {
  path?: string;
  maxBytes?: number;
}

export interface ListAuditOptions {
  principal?: string;
  method?: string;
  sinceMs?: number;
  limit?: number;
  offset?: number;
}

export interface StreamEventsOptions {
  executionId?: string;
  status?: string | string[];
  since?: number;
  cockpit?: boolean;
  lastEventId?: number | string;
  signal?: AbortSignal;
}

function sanitizeBaseUrl(raw: string): string {
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch (err) {
    throw new KataError(`invalid baseUrl ${JSON.stringify(raw)}: ${String(err)}`);
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new KataError(
      `invalid baseUrl protocol ${JSON.stringify(parsed.protocol)}: expected http: or https:`,
    );
  }
  if (parsed.username !== "" || parsed.password !== "") {
    throw new KataError(
      "baseUrl must not embed userinfo credentials; pass bearerToken instead",
    );
  }
  if (parsed.search !== "" || parsed.hash !== "") {
    throw new KataError("baseUrl must not contain query parameters or fragments");
  }
  return raw.replace(/\/+$/, "");
}

function validateBearerToken(token: string): string {
  if (token.length === 0) {
    throw new KataError("bearerToken must not be empty");
  }
  if (/[\s\x00-\x1f\x7f]/.test(token)) {
    throw new KataError("bearerToken must not contain whitespace or control characters");
  }
  return token;
}

function encodePathSegment(value: string, fieldName: string): string {
  if (
    value.length === 0 ||
    value === "." ||
    value === ".." ||
    /[/?#\\\x00-\x1f\x7f]/.test(value)
  ) {
    throw new KataError(`invalid ${fieldName} path segment ${JSON.stringify(value)}`);
  }
  return encodeURIComponent(value);
}

function statusToErrorCode(status: number): string {
  switch (status) {
    case 400:
      return "bad_request";
    case 401:
      return "unauthorized";
    case 403:
      return "forbidden";
    case 404:
      return "not_found";
    case 409:
      return "conflict";
    case 412:
      return "precondition_failed";
    case 416:
      return "range_not_satisfiable";
    case 422:
      return "unprocessable_entity";
    case 425:
      return "stage_not_complete";
    case 500:
      return "internal_error";
    case 503:
      return "service_unavailable";
    default:
      return `http_${status}`;
  }
}

async function toApiError(resp: Response): Promise<KataApiError> {
  const rawText = await resp.text();
  let parsed: unknown = rawText;
  let message = rawText.trim() || resp.statusText || `HTTP ${resp.status}`;
  if (rawText.trim().length > 0) {
    try {
      parsed = JSON.parse(rawText);
      if (parsed && typeof parsed === "object" && "error" in parsed) {
        const errField = (parsed as { error?: unknown }).error;
        if (typeof errField === "string" && errField.length > 0) {
          message = errField;
        }
      }
    } catch {
      // Non-JSON error body; keep raw text.
    }
  }
  return new KataApiError(resp.status, statusToErrorCode(resp.status), message, parsed);
}

function parseSseFrame(eventName: string, dataText: string, eventId: string | undefined): SseEventFrame | null {
  if (eventName === "ledger") {
    const parsedId = eventId !== undefined && /^\d+$/.test(eventId) ? Number(eventId) : undefined;
    const frame: Extract<SseEventFrame, { event: "ledger" }> = {
      event: "ledger",
      data: JSON.parse(dataText) as LedgerEvent,
    };
    if (parsedId !== undefined) {
      frame.id = parsedId;
    }
    return frame;
  }
  if (eventName === "progress") {
    return {
      event: "progress",
      data: JSON.parse(dataText) as ProgressEvent,
    };
  }
  if (eventName === "progress_lagged") {
    return {
      event: "progress_lagged",
      data: dataText.trim() === "true",
    };
  }
  if (eventName === "escrow") {
    return {
      event: "escrow",
      data: JSON.parse(dataText) as ExecutionEscrowSummary,
    };
  }
  if (eventName === "error") {
    return {
      event: "error",
      data: dataText,
    };
  }
  return null;
}

/** Ergonomic typed client for the `kata-api` REST + SSE surface. */
export class KataClient {
  readonly baseUrl: string;
  private readonly bearerToken: string | undefined;
  private readonly fetchImpl: typeof globalThis.fetch;

  constructor(options: KataClientOptions) {
    this.baseUrl = sanitizeBaseUrl(options.baseUrl);
    this.bearerToken =
      options.bearerToken !== undefined ? validateBearerToken(options.bearerToken) : undefined;
    this.fetchImpl = options.fetch ?? globalThis.fetch;
  }

  private url(path: string, query?: URLSearchParams): string {
    const qs = query ? query.toString() : "";
    return `${this.baseUrl}/api/v1${path}${qs.length > 0 ? `?${qs}` : ""}`;
  }

  private headers(extra?: Record<string, string>): Record<string, string> {
    const out: Record<string, string> = {
      Accept: "application/json",
      ...extra,
    };
    if (this.bearerToken !== undefined) {
      out.Authorization = `Bearer ${this.bearerToken}`;
    }
    return out;
  }

  private async requestJson<T>(
    method: string,
    path: string,
    options: {
      query?: URLSearchParams;
      body?: unknown;
      acceptStatuses?: readonly number[];
    } = {},
  ): Promise<T> {
    const hasBody = options.body !== undefined;
    const headers = this.headers(hasBody ? { "Content-Type": "application/json" } : undefined);
    const resp = await this.fetchImpl(this.url(path, options.query), {
      method,
      headers,
      body: hasBody ? JSON.stringify(options.body) : undefined,
    });
    const accepted = options.acceptStatuses?.includes(resp.status) ?? false;
    if (!resp.ok && !accepted) {
      throw await toApiError(resp);
    }
    return (await resp.json()) as T;
  }

  /** `GET /api/v1/health` (accepts 200 and 503 with snapshot body). */
  async health(): Promise<HealthSnapshot> {
    return this.requestJson<HealthSnapshot>("GET", "/health", { acceptStatuses: [503] });
  }

  /** `GET /api/v1/system/status`. */
  async systemStatus(): Promise<SystemStatus> {
    return this.requestJson<SystemStatus>("GET", "/system/status");
  }

  /** `GET /api/v1/version`. */
  async version(): Promise<VersionInfo> {
    return this.requestJson<VersionInfo>("GET", "/version");
  }

  /** `GET /api/v1/deployment/facts`. */
  async deploymentFacts(): Promise<DeploymentFactsDocument> {
    return this.requestJson<DeploymentFactsDocument>("GET", "/deployment/facts");
  }

  /**
   * `POST /api/v1/ops/check` — compile and verify a Starlark workflow or prebuilt
   * `SourceBundle` inside the server's confined evaluation child.
   */
  async checkWorkflow(
    sourceOrBundle: string | SourceBundle,
    options: CheckWorkflowOptions = {},
  ): Promise<CheckResponse> {
    const bundle =
      typeof sourceOrBundle === "string"
        ? buildSourceBundle(sourceOrBundle, options)
        : sourceOrBundle;
    const envelope = await this.requestJson<CheckOpEnvelope>("POST", "/ops/check", {
      body: {
        source_bundle: bundle,
        deny_warnings: options.denyWarnings ?? false,
      },
    });
    if (!envelope.ok) {
      const err = envelope.error;
      throw new KataOpRefusedError(
        envelope.op,
        err?.code ?? "engine",
        err?.message ?? "check operation failed",
        err?.retryable ?? false,
      );
    }
    if (envelope.data === undefined || envelope.data === null) {
      throw new KataError("check operation returned ok=true with missing data");
    }
    return envelope.data;
  }

  /**
   * `POST /api/v1/executions` — submit a canonical self-verifying `SourceBundle`
   * (or inline Starlark source auto-packed with BLAKE3).
   */
  async submitWorkflow(
    sourceOrBundle: string | SourceBundle,
    options: SubmitWorkflowOptions = {},
  ): Promise<CreateExecutionResponse> {
    const bundle =
      typeof sourceOrBundle === "string"
        ? buildSourceBundle(sourceOrBundle, options)
        : sourceOrBundle;
    const body: CreateExecutionRequest = { source_bundle: bundle };
    if (options.externalInputs && options.externalInputs.length > 0) {
      body.external_inputs = options.externalInputs;
    }
    if (options.params && Object.keys(options.params).length > 0) {
      body.params = options.params;
    }
    if (options.target !== undefined) {
      body.target = options.target;
    }
    return this.requestJson<CreateExecutionResponse>("POST", "/executions", { body });
  }

  /** `GET /api/v1/executions/{id}`. */
  async getExecution(executionId: string): Promise<ExecutionRecord> {
    return this.requestJson<ExecutionRecord>(
      "GET",
      `/executions/${encodePathSegment(executionId, "executionId")}`,
    );
  }

  /** `GET /api/v1/executions`. */
  async listExecutions(options: ListExecutionsOptions = {}): Promise<ExecutionRecord[]> {
    const query = new URLSearchParams();
    if (options.limit !== undefined) {
      query.set("limit", String(options.limit));
    }
    if (options.offset !== undefined) {
      query.set("offset", String(options.offset));
    }
    if (options.status !== undefined) {
      const statusStr = Array.isArray(options.status) ? options.status.join(",") : options.status;
      if (statusStr.trim().length > 0) {
        query.set("status", statusStr);
      }
    }
    return this.requestJson<ExecutionRecord[]>("GET", "/executions", { query });
  }

  /** `GET /api/v1/executions/{id}/graph`. */
  async executionGraph(executionId: string): Promise<ExecutionGraph> {
    return this.requestJson<ExecutionGraph>(
      "GET",
      `/executions/${encodePathSegment(executionId, "executionId")}/graph`,
    );
  }

  /** `GET /api/v1/executions/{id}/timeline`. */
  async executionTimeline(
    executionId: string,
    options: ExecutionTimelineOptions = {},
  ): Promise<ExecutionTimelineResponse> {
    const query = new URLSearchParams();
    if (options.stage !== undefined && options.stage.trim().length > 0) {
      query.set("stage", options.stage.trim());
    }
    if (options.maxLogBytes !== undefined) {
      query.set("max_log_bytes", String(options.maxLogBytes));
    }
    if (options.limit !== undefined) {
      query.set("limit", String(options.limit));
    }
    return this.requestJson<ExecutionTimelineResponse>(
      "GET",
      `/executions/${encodePathSegment(executionId, "executionId")}/timeline`,
      { query },
    );
  }

  /** `GET /api/v1/executions/{id}/diff`. */
  async executionDiff(
    executionId: string,
    options: ExecutionDiffOptions = {},
  ): Promise<ExecutionDiffResponse> {
    const query = new URLSearchParams();
    if (options.path !== undefined) {
      query.set("path", options.path);
    }
    if (options.maxBytes !== undefined) {
      query.set("max_bytes", String(options.maxBytes));
    }
    return this.requestJson<ExecutionDiffResponse>(
      "GET",
      `/executions/${encodePathSegment(executionId, "executionId")}/diff`,
      { query },
    );
  }

  /** `GET /api/v1/executions/compare?ids=...`. */
  async compareExecutions(ids: readonly string[]): Promise<ExecutionComparisonResponse> {
    if (ids.length < 2 || ids.length > 16) {
      throw new KataError("compareExecutions requires between 2 and 16 execution IDs");
    }
    const query = new URLSearchParams({ ids: ids.join(",") });
    return this.requestJson<ExecutionComparisonResponse>("GET", "/executions/compare", { query });
  }

  /** `GET /api/v1/approvals`. */
  async listApprovals(): Promise<PendingApproval[]> {
    return this.requestJson<PendingApproval[]>("GET", "/approvals");
  }

  /** `GET /api/v1/audit` (requires `Admin` scope). */
  async listAudit(options: ListAuditOptions = {}): Promise<AuditEntry[]> {
    const query = new URLSearchParams();
    if (options.principal !== undefined) {
      query.set("principal", options.principal);
    }
    if (options.method !== undefined) {
      query.set("method", options.method);
    }
    if (options.sinceMs !== undefined) {
      query.set("since_ms", String(options.sinceMs));
    }
    if (options.limit !== undefined) {
      query.set("limit", String(options.limit));
    }
    if (options.offset !== undefined) {
      query.set("offset", String(options.offset));
    }
    return this.requestJson<AuditEntry[]>("GET", "/audit", { query });
  }

  /** `POST /api/v1/executions/{id}/approve`. */
  async approve(
    executionId: string,
    assignmentId: string,
    guidance?: string,
  ): Promise<ApproveExecutionResponse> {
    const body: { assignment_id: string; guidance?: string } = { assignment_id: assignmentId };
    if (guidance !== undefined) {
      body.guidance = guidance;
    }
    return this.requestJson<ApproveExecutionResponse>(
      "POST",
      `/executions/${encodePathSegment(executionId, "executionId")}/approve`,
      { body },
    );
  }

  /** `POST /api/v1/approvals/{gate_id}/approve`. */
  async approveGate(gateId: string, guidance?: string): Promise<ApproveGateResponse> {
    const body: { guidance?: string } = guidance !== undefined ? { guidance } : {};
    return this.requestJson<ApproveGateResponse>(
      "POST",
      `/approvals/${encodePathSegment(gateId, "gateId")}/approve`,
      { body },
    );
  }

  /** `POST /api/v1/executions/{id}/steer`. */
  async steerExecution(executionId: string, guidance: string): Promise<SteerExecutionResponse> {
    return this.requestJson<SteerExecutionResponse>(
      "POST",
      `/executions/${encodePathSegment(executionId, "executionId")}/steer`,
      { body: { guidance } },
    );
  }

  /** `POST /api/v1/executions/{id}/reject`. */
  async reject(
    executionId: string,
    assignmentId: string,
    reason: string,
  ): Promise<RejectExecutionResponse> {
    return this.requestJson<RejectExecutionResponse>(
      "POST",
      `/executions/${encodePathSegment(executionId, "executionId")}/reject`,
      { body: { assignment_id: assignmentId, reason } },
    );
  }

  /** `POST /api/v1/executions/{id}/promote`. */
  async promote(executionId: string): Promise<PromoteExecutionResponse> {
    return this.requestJson<PromoteExecutionResponse>(
      "POST",
      `/executions/${encodePathSegment(executionId, "executionId")}/promote`,
    );
  }

  /** `POST /api/v1/executions/{id}/park`. */
  async park(executionId: string, refName?: string): Promise<ParkedExecution> {
    return this.requestJson<ParkedExecution>(
      "POST",
      `/executions/${encodePathSegment(executionId, "executionId")}/park`,
      refName !== undefined ? { body: { ref_name: refName } } : {},
    );
  }

  /** `POST /api/v1/executions/{id}/cancel`. */
  async cancel(executionId: string, reason?: string): Promise<CancelExecutionResponse> {
    return this.requestJson<CancelExecutionResponse>(
      "POST",
      `/executions/${encodePathSegment(executionId, "executionId")}/cancel`,
      reason !== undefined ? { body: { reason } } : {},
    );
  }

  /** `POST /api/v1/executions/{id}/pause`. */
  async pause(executionId: string, reason?: string): Promise<PauseExecutionResponse> {
    return this.requestJson<PauseExecutionResponse>(
      "POST",
      `/executions/${encodePathSegment(executionId, "executionId")}/pause`,
      reason !== undefined ? { body: { reason } } : {},
    );
  }

  /** `POST /api/v1/executions/{id}/resume`. */
  async resume(executionId: string): Promise<ResumeExecutionResponse> {
    return this.requestJson<ResumeExecutionResponse>(
      "POST",
      `/executions/${encodePathSegment(executionId, "executionId")}/resume`,
    );
  }

  /** `GET /api/v1/workers`. */
  async listWorkers(): Promise<WorkerSnapshot[]> {
    return this.requestJson<WorkerSnapshot[]>("GET", "/workers");
  }

  /**
   * `GET /api/v1/events` — async iterator yielding typed SSE frames
   * (`ledger`, `progress`, `progress_lagged`, `escrow`, `error`).
   */
  async *streamEvents(options: StreamEventsOptions = {}): AsyncGenerator<SseEventFrame> {
    const query = new URLSearchParams();
    if (options.executionId !== undefined) {
      query.set("execution_id", options.executionId);
    }
    if (options.status !== undefined) {
      const joined = Array.isArray(options.status) ? options.status.join(",") : options.status;
      if (joined.trim().length > 0) {
        query.set("status", joined);
      }
    }
    if (options.since !== undefined) {
      query.set("since", String(options.since));
    }
    if (options.cockpit === true) {
      query.set("cockpit", "true");
    }

    const extraHeaders: Record<string, string> = { Accept: "text/event-stream" };
    if (options.lastEventId !== undefined) {
      extraHeaders["Last-Event-ID"] = String(options.lastEventId);
    }

    const internalAbort = new AbortController();
    const onExternalAbort = (): void => {
      internalAbort.abort(options.signal?.reason);
    };
    if (options.signal !== undefined) {
      if (options.signal.aborted) {
        internalAbort.abort(options.signal.reason);
      } else {
        options.signal.addEventListener("abort", onExternalAbort, { once: true });
      }
    }

    const resp = await this.fetchImpl(this.url("/events", query), {
      method: "GET",
      headers: this.headers(extraHeaders),
      signal: internalAbort.signal,
    });
    if (!resp.ok) {
      options.signal?.removeEventListener("abort", onExternalAbort);
      throw await toApiError(resp);
    }
    if (resp.body === null) {
      options.signal?.removeEventListener("abort", onExternalAbort);
      return;
    }

    const reader = resp.body.getReader();
    const decoder = new TextDecoder("utf-8");
    let buffer = "";
    let eventName = "message";
    let eventId: string | undefined;
    let dataLines: string[] = [];

    const flushFrame = (): SseEventFrame | null => {
      if (dataLines.length === 0) {
        eventName = "message";
        eventId = undefined;
        return null;
      }
      const frame = parseSseFrame(eventName, dataLines.join("\n"), eventId);
      eventName = "message";
      eventId = undefined;
      dataLines = [];
      return frame;
    };

    const processLine = (rawLine: string): SseEventFrame | null => {
      const line = rawLine.endsWith("\r") ? rawLine.slice(0, -1) : rawLine;
      if (line === "") {
        return flushFrame();
      }
      if (line.startsWith(":")) {
        return null;
      }
      const colonIdx = line.indexOf(":");
      const field = colonIdx === -1 ? line : line.slice(0, colonIdx);
      let fieldVal = colonIdx === -1 ? "" : line.slice(colonIdx + 1);
      if (fieldVal.startsWith(" ")) {
        fieldVal = fieldVal.slice(1);
      }
      if (field === "event") {
        eventName = fieldVal;
      } else if (field === "data") {
        dataLines.push(fieldVal);
      } else if (field === "id") {
        eventId = fieldVal;
      }
      return null;
    };

    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) {
          buffer += decoder.decode();
          break;
        }
        buffer += decoder.decode(value, { stream: true });
        let newlineIdx = buffer.indexOf("\n");
        while (newlineIdx !== -1) {
          const line = buffer.slice(0, newlineIdx);
          buffer = buffer.slice(newlineIdx + 1);
          const frame = processLine(line);
          if (frame !== null) {
            yield frame;
          }
          newlineIdx = buffer.indexOf("\n");
        }
      }
      if (buffer.length > 0) {
        for (const rem of buffer.split("\n")) {
          const frame = processLine(rem);
          if (frame !== null) {
            yield frame;
          }
        }
        buffer = "";
      }
      const tail = flushFrame();
      if (tail !== null) {
        yield tail;
      }
    } finally {
      options.signal?.removeEventListener("abort", onExternalAbort);
      internalAbort.abort();
      try {
        await reader.cancel();
      } catch {
        // Ignore cancellation errors on already-closed streams.
      }
    }
  }
}
