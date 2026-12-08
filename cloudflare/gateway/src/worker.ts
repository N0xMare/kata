/**
 * Stateless streaming Cloudflare Worker for kata's Model Gateway
 * (`cloudflare/gateway/src/worker.ts`, ADR 0003 §2 & §5, ADR 0005 §3 & Layer 4).
 *
 * - Routes `/control/v1/*` (bearer-authenticated) to `GatewayDOEngine`.
 * - Authenticates `/v1/{responses,messages,chat/completions}` via Web Crypto
 *   Ed25519 (`crypto.subtle`), calls `GatewayDOEngine.admitAndOpenMark`,
 *   strips all client auth headers, injects gateway-held credentials, streams
 *   HTTP 200 SSE responses incrementally through `SseStreamObserver`, settles
 *   marks via `ctx?.waitUntil(...)`, emits in-band SSE cut sentinels on post-head
 *   cuts or truncated EOF, and stamps `x-should-retry: false` (M0 F3).
 */

import {
  ALLOWED_CLIENT_FORWARD_HEADERS,
  GATEWAY_PROTOCOL_VERSION,
  HEADER_ATTEMPT_ID,
  HEADER_LOGIN_MODE,
  HEADER_MODEL,
  HEADER_NODE_INCARNATION,
  HEADER_NODE_PUBKEY,
  HEADER_NODE_SIG,
  HEADER_NODE_TIMESTAMP,
  HEADER_SHOULD_RETRY,
  HEADER_SLICE_ID,
  HEADER_SLICE_LOW_WATER,
  HEADER_UPSTREAM_ACTION,
  MAX_AUTH_SKEW_MS,
  nodeRequestSigningBytes,
  protocolFromCanonicalPath,
  type AdmissionMirrorSnapshot,
  type AdmissionMirrorSyncRequest,
  type AdmissionMirrorSyncResponse,
  type GatewayErrorBody,
  type GatewayRefusalCode,
  type LoginMode,
  type MarkRecord,
  type MarkTerminal,
  type MarkUsage,
  type ModelProtocol,
  type NodeRevocationSyncRequest,
  type NodeRevocationSyncResponse,
  type OAuthCredentialStatus,
  type OAuthCredentialUpsertRequest,
  type OAuthRefreshLockRequest,
  type OAuthRefreshLockResponse,
  type SliceClosedResponse,
  type SliceGrantRequest,
  type SliceGrantResponse,
  type SliceRefillRequest,
  type SliceRevokeRequest,
} from "../../generated/types.ts";
import { constantTimeEqual, sha256Hex, verifyEd25519Signature } from "./crypto.ts";
import {
  GATEWAY_DO_SINGLETON_NAME,
  GatewayDO,
  GatewayRefusalError,
  type OAuthIssuerEndpoints,
  type OpenMarkInput,
  type OpenMarkResult,
  type ResolveOAuthOptions,
  type ResolvedOAuthCredential,
} from "./gateway-do.ts";
import {
  SseStreamObserver,
  applyModelRate,
  extractUsageFromJson,
  isJsonErrorPayload,
  sseCutSentinel,
} from "./sse.ts";

export { GatewayDO };

export interface ExecutionContextLike {
  waitUntil(promise: Promise<unknown>): void;
}

export interface DurableObjectStubLike {
  fetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response>;
}

export interface DurableObjectNamespaceLike {
  idFromName(name: string): unknown;
  get(id: unknown): DurableObjectStubLike;
}

export interface GatewayWorkerEnv {
  KATA_GATEWAY_CONTROL_TOKEN: string;
  OPENAI_BASE_URL?: string;
  OPENAI_API_KEY?: string;
  CHATGPT_BASE_URL?: string;
  ANTHROPIC_BASE_URL?: string;
  ANTHROPIC_API_KEY?: string;
  GOOGLE_BASE_URL?: string;
  GOOGLE_API_KEY?: string;
  ANTIGRAVITY_BASE_URL?: string;
  CLAUDE_OAUTH_URL?: string;
  CHATGPT_ISSUER_URL?: string;
  GOOGLE_TOKEN_URL?: string;
  GOOGLE_OAUTH_CLIENT_ID?: string;
  GOOGLE_OAUTH_CLIENT_SECRET?: string;
  CLAUDE_OAUTH_JSON?: string;
  CHATGPT_OAUTH_JSON?: string;
  GOOGLE_OAUTH_JSON?: string;
  ORPHAN_MARK_TIMEOUT_MS?: string;
  GATEWAY_DO?: DurableObjectNamespaceLike;
}

/**
 * Backend-neutral interface satisfied both by an in-process `GatewayDOEngine`
 * (Node tests) and by a Cloudflare `DurableObjectStub` client (`workerd`).
 */
export interface GatewayEngineClient {
  grantSlice(req: SliceGrantRequest, nowUnixMs?: number): SliceGrantResponse | Promise<SliceGrantResponse>;
  refillSlice(sliceId: string, req: SliceRefillRequest): void | Promise<void>;
  revokeSlice(
    sliceId: string,
    cutReason: string,
    nowUnixMs?: number,
  ): SliceClosedResponse | Promise<SliceClosedResponse>;
  recordNodeRevocation(
    req: NodeRevocationSyncRequest,
    nowUnixMs?: number,
  ): NodeRevocationSyncResponse | Promise<NodeRevocationSyncResponse>;
  getAdmissionMirror(): AdmissionMirrorSnapshot | Promise<AdmissionMirrorSnapshot>;
  syncAdmissionMirror(
    req: AdmissionMirrorSyncRequest,
    nowUnixMs?: number,
  ): AdmissionMirrorSyncResponse | Promise<AdmissionMirrorSyncResponse>;
  isSliceLowWater(sliceId: string): boolean | Promise<boolean>;
  listMarks(sliceId?: string): MarkRecord[] | Promise<MarkRecord[]>;
  acquireOAuthRefreshLock(
    req: OAuthRefreshLockRequest,
    nowUnixMs?: number,
  ): OAuthRefreshLockResponse | Promise<OAuthRefreshLockResponse>;
  upsertOAuthCredential(
    req: OAuthCredentialUpsertRequest,
    nowUnixMs?: number,
  ): OAuthCredentialStatus | Promise<OAuthCredentialStatus>;
  listOAuthCredentialStatuses(): OAuthCredentialStatus[] | Promise<OAuthCredentialStatus[]>;
  resolveOAuthCredential(
    provider: string,
    opts?: ResolveOAuthOptions,
  ): Promise<ResolvedOAuthCredential>;
  admitAndOpenMark(req: OpenMarkInput): Promise<OpenMarkResult>;
  closeMark(
    gatewayGeneration: number,
    markSeq: number,
    terminal: MarkTerminal,
    nowUnixMs?: number,
  ): void | Promise<void>;
}

async function callDoRpc<T>(stub: DurableObjectStubLike, path: string, payload: unknown): Promise<T> {
  const resp = await stub.fetch(`https://gateway.do${path}`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(payload),
  });
  if (resp.status === 204) {
    return undefined as T;
  }
  const text = await resp.text();
  if (!resp.ok) {
    try {
      const err = JSON.parse(text) as Partial<GatewayErrorBody>;
      if (err.code && err.message) {
        throw new GatewayRefusalError(err.code, err.message, Boolean(err.should_retry));
      }
    } catch (inner) {
      if (inner instanceof GatewayRefusalError) {
        throw inner;
      }
    }
    throw new Error(`GatewayDO ${path} failed (${resp.status}): ${text}`);
  }
  return JSON.parse(text) as T;
}

export function createDurableObjectEngineClient(stub: DurableObjectStubLike): GatewayEngineClient {
  return {
    grantSlice: (req, nowUnixMs = Date.now()) =>
      callDoRpc<SliceGrantResponse>(stub, "/_do/grant-slice", { req, now_unix_ms: nowUnixMs }),
    refillSlice: (sliceId, req) =>
      callDoRpc<void>(stub, "/_do/refill-slice", { slice_id: sliceId, req }),
    revokeSlice: (sliceId, reason, nowUnixMs = Date.now()) =>
      callDoRpc<SliceClosedResponse>(stub, "/_do/revoke-slice", {
        slice_id: sliceId,
        reason,
        now_unix_ms: nowUnixMs,
      }),
    recordNodeRevocation: (req, nowUnixMs = Date.now()) =>
      callDoRpc<NodeRevocationSyncResponse>(stub, "/_do/record-node-revocation", {
        req,
        now_unix_ms: nowUnixMs,
      }),
    getAdmissionMirror: () =>
      callDoRpc<AdmissionMirrorSnapshot>(stub, "/_do/get-admission-mirror", {}),
    syncAdmissionMirror: (req, nowUnixMs = Date.now()) =>
      callDoRpc<AdmissionMirrorSyncResponse>(stub, "/_do/sync-admission-mirror", {
        req,
        now_unix_ms: nowUnixMs,
      }),
    isSliceLowWater: async (sliceId) =>
      (await callDoRpc<{ low_water: boolean }>(stub, "/_do/is-slice-low-water", { slice_id: sliceId }))
        .low_water,
    listMarks: (sliceId) => callDoRpc<MarkRecord[]>(stub, "/_do/list-marks", { slice_id: sliceId }),
    acquireOAuthRefreshLock: (req, nowUnixMs = Date.now()) =>
      callDoRpc<OAuthRefreshLockResponse>(stub, "/_do/oauth-lock", { req, now_unix_ms: nowUnixMs }),
    upsertOAuthCredential: (req, nowUnixMs = Date.now()) =>
      callDoRpc<OAuthCredentialStatus>(stub, "/_do/oauth-credentials-upsert", {
        req,
        now_unix_ms: nowUnixMs,
      }),
    listOAuthCredentialStatuses: () =>
      callDoRpc<OAuthCredentialStatus[]>(stub, "/_do/oauth-credentials-list", {}),
    resolveOAuthCredential: (provider, opts = {}) =>
      callDoRpc<ResolvedOAuthCredential>(stub, "/_do/oauth-resolve", {
        provider,
        rejected_access_token: opts.rejectedAccessToken ?? null,
        now_unix_ms: opts.nowUnixMs,
      }),
    admitAndOpenMark: (req) => callDoRpc<OpenMarkResult>(stub, "/_do/admit-and-open-mark", req),
    closeMark: (gatewayGeneration, markSeq, terminal, nowUnixMs = Date.now()) =>
      callDoRpc<void>(stub, "/_do/close-mark", {
        gateway_generation: gatewayGeneration,
        mark_seq: markSeq,
        terminal,
        now_unix_ms: nowUnixMs,
      }),
  };
}

export type FetchLike = (input: string, init?: RequestInit) => Promise<Response>;

function jsonError(
  status: number,
  code: GatewayRefusalCode,
  message: string,
  shouldRetry = false,
): Response {
  const body: GatewayErrorBody = {
    code,
    message,
    should_retry: shouldRetry,
  };
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json",
      [HEADER_SHOULD_RETRY]: shouldRetry ? "true" : "false",
    },
  });
}

function refusalStatus(code: GatewayRefusalCode): number {
  switch (code) {
    case "invalid_signature":
      return 401;
    case "attempt_fenced":
    case "node_revoked":
    case "model_undeclared":
    case "login_mode_mismatch":
    case "endpoint_outside_protocol":
    case "deadline_passed":
      return 403;
    case "bound_exhausted":
    case "slice_grant_exhausted":
    case "bound_unprovable_after_unknown_usage":
      return 429;
    case "invalid_request":
      return 400;
  }
}

export function extractWireUsage(bodyText: string): MarkUsage {
  try {
    return extractUsageFromJson(JSON.parse(bodyText));
  } catch {
    // Streaming SSE responses (`data: {...}` lines): aggregate input_tokens
    // (e.g. Anthropic `message_start`) and output_tokens (e.g. `message_delta`,
    // OpenAI `response.completed`).
  }
  let inputTokens = 0;
  let outputTokens = 0;
  let cacheReadTokens = 0;
  let cacheCreationTokens = 0;
  let costMicros: number | null = null;
  for (const line of bodyText.split(/\r?\n/)) {
    if (!line.startsWith("data:")) {
      continue;
    }
    const payload = line.slice(5).trim();
    if (!payload || payload === "[DONE]") {
      continue;
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(payload);
    } catch {
      continue;
    }
    const u = extractUsageFromJson(parsed);
    if (u.input_tokens > inputTokens) inputTokens = u.input_tokens;
    if (u.output_tokens > outputTokens) outputTokens = u.output_tokens;
    if ((u.cache_read_tokens ?? 0) > cacheReadTokens) cacheReadTokens = u.cache_read_tokens ?? 0;
    if ((u.cache_creation_tokens ?? 0) > cacheCreationTokens) {
      cacheCreationTokens = u.cache_creation_tokens ?? 0;
    }
    if (u.cost_micros !== null) {
      costMicros = costMicros === null ? u.cost_micros : Math.max(costMicros, u.cost_micros);
    }
  }
  return {
    input_tokens: inputTokens,
    output_tokens: outputTokens,
    cache_read_tokens: cacheReadTokens,
    cache_creation_tokens: cacheCreationTokens,
    cost_micros: costMicros,
  };
}

const CLAUDE_OAUTH_BETA = "oauth-2025-04-20";

function mergeClaudeOAuthBetaHeader(existing: string | null): string {
  const trimmed = existing?.trim() ?? "";
  if (!trimmed) return CLAUDE_OAUTH_BETA;
  const parts = trimmed.split(",").map((p) => p.trim().toLowerCase());
  return parts.includes(CLAUDE_OAUTH_BETA) ? trimmed : `${trimmed},${CLAUDE_OAUTH_BETA}`;
}

function isSafeModelId(model: string): boolean {
  return (
    model.length > 0 &&
    model.length <= 128 &&
    !model.includes("..") &&
    /^[A-Za-z0-9._-]+$/.test(model)
  );
}

function issuerFromEnv(env: GatewayWorkerEnv): OAuthIssuerEndpoints {
  return {
    claudeTokenUrl: env.CLAUDE_OAUTH_URL,
    chatgptIssuerUrl: env.CHATGPT_ISSUER_URL,
    googleTokenUrl: env.GOOGLE_TOKEN_URL,
    googleClientId: env.GOOGLE_OAUTH_CLIENT_ID,
    googleClientSecret: env.GOOGLE_OAUTH_CLIENT_SECRET,
  };
}

function prepareAntigravityOAuthBody(
  bodyBytes: Uint8Array,
  model: string,
  project: string | null,
  nowMs: number,
): Uint8Array {
  const parsed = JSON.parse(new TextDecoder().decode(bodyBytes)) as Record<string, unknown>;
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new GatewayRefusalError(
      "invalid_request",
      "GoogleAntigravity request body must be a JSON object",
    );
  }
  if (parsed.request && typeof parsed.request === "object" && !Array.isArray(parsed.request)) {
    if (
      parsed.model !== undefined &&
      parsed.model !== null &&
      (typeof parsed.model !== "string" || parsed.model !== model)
    ) {
      throw new GatewayRefusalError(
        "invalid_request",
        `GoogleAntigravity body model conflicts with admitted model ${model}`,
      );
    }
    // Always stamp the admitted model onto the forwarded envelope so a caller
    // cannot smuggle an unpermitted or unpriced model inside `{"request": {...}}`.
    parsed.model = model;
    if (project && (!parsed.project || typeof parsed.project !== "string")) {
      parsed.project = project;
    }
    return new TextEncoder().encode(JSON.stringify(parsed));
  }
  const wrapped: Record<string, unknown> = {
    model,
    request: parsed,
    userAgent: "antigravity",
    requestType: "agent",
    requestId: `agent/${nowMs}`,
  };
  if (project) {
    wrapped.project = project;
  }
  return new TextEncoder().encode(JSON.stringify(wrapped));
}

interface PreparedUpstreamCall {
  targetUrl: string;
  injectedHeaders: Array<[string, string]>;
  overrideAnthropicBeta: string | null;
  bodyBytes: Uint8Array;
  usedOAuth: { provider: string; accessToken: string } | null;
}

async function prepareUpstreamCall(
  engine: GatewayEngineClient,
  env: GatewayWorkerEnv,
  upstreamFetch: FetchLike,
  nowFn: () => number,
  protocol: ModelProtocol,
  loginMode: LoginMode,
  path: string,
  model: string,
  antigravityAction: string,
  requestHeaders: Headers,
  bodyBytes: Uint8Array,
  preResolvedToken: ResolvedOAuthCredential | null,
): Promise<PreparedUpstreamCall> {
  if (loginMode === "api_key") {
    if (protocol === "anthropic_messages") {
      if (!env.ANTHROPIC_API_KEY) {
        throw new GatewayRefusalError(
          "endpoint_outside_protocol",
          "gateway has no configured Anthropic API key upstream",
        );
      }
      const base = (env.ANTHROPIC_BASE_URL ?? "https://api.anthropic.com").replace(/\/+$/, "");
      return {
        targetUrl: `${base}${path}`,
        injectedHeaders: [["x-api-key", env.ANTHROPIC_API_KEY]],
        overrideAnthropicBeta: null,
        bodyBytes,
        usedOAuth: null,
      };
    }
    if (protocol === "google_antigravity") {
      if (!env.GOOGLE_API_KEY) {
        throw new GatewayRefusalError(
          "endpoint_outside_protocol",
          "gateway has no configured Google API key upstream",
        );
      }
      const base = (env.GOOGLE_BASE_URL ?? "https://generativelanguage.googleapis.com").replace(
        /\/+$/,
        "",
      );
      const query = antigravityAction === "streamGenerateContent" ? "?alt=sse" : "";
      return {
        targetUrl: `${base}/v1beta/models/${model}:${antigravityAction}${query}`,
        injectedHeaders: [["x-goog-api-key", env.GOOGLE_API_KEY]],
        overrideAnthropicBeta: null,
        bodyBytes,
        usedOAuth: null,
      };
    }
    if (!env.OPENAI_API_KEY) {
      throw new GatewayRefusalError(
        "endpoint_outside_protocol",
        `gateway has no configured OpenAI API key upstream for ${protocol}`,
      );
    }
    const base = (env.OPENAI_BASE_URL ?? "https://api.openai.com").replace(/\/+$/, "");
    return {
      targetUrl: `${base}${path}`,
      injectedHeaders: [["authorization", `Bearer ${env.OPENAI_API_KEY}`]],
      overrideAnthropicBeta: null,
      bodyBytes,
      usedOAuth: null,
    };
  }

  if (protocol === "anthropic_messages" && loginMode === "claude_oauth") {
    const tok =
      preResolvedToken ??
      (await engine.resolveOAuthCredential("claude_oauth", {
        nowUnixMs: nowFn(),
        issuer: issuerFromEnv(env),
        refreshFetch: upstreamFetch,
      }));
    const base = (env.ANTHROPIC_BASE_URL ?? "https://api.anthropic.com").replace(/\/+$/, "");
    return {
      targetUrl: `${base}/v1/messages?beta=true`,
      injectedHeaders: [["authorization", `Bearer ${tok.access_token}`]],
      overrideAnthropicBeta: mergeClaudeOAuthBetaHeader(requestHeaders.get("anthropic-beta")),
      bodyBytes,
      usedOAuth: { provider: "claude_oauth", accessToken: tok.access_token },
    };
  }

  if (protocol === "open_ai_responses" && loginMode === "chat_gpt_oauth") {
    const tok =
      preResolvedToken ??
      (await engine.resolveOAuthCredential("chat_gpt_oauth", {
        nowUnixMs: nowFn(),
        issuer: issuerFromEnv(env),
        refreshFetch: upstreamFetch,
      }));
    const base = (env.CHATGPT_BASE_URL ?? "https://chatgpt.com/backend-api/codex").replace(
      /\/+$/,
      "",
    );
    const hdrs: Array<[string, string]> = [["authorization", `Bearer ${tok.access_token}`]];
    if (tok.account_id) {
      hdrs.push(["chatgpt-account-id", tok.account_id]);
    }
    if (tok.fedramp) {
      hdrs.push(["x-openai-fedramp", "true"]);
    }
    return {
      targetUrl: `${base}/responses`,
      injectedHeaders: hdrs,
      overrideAnthropicBeta: null,
      bodyBytes,
      usedOAuth: { provider: "chat_gpt_oauth", accessToken: tok.access_token },
    };
  }

  if (protocol === "google_antigravity" && loginMode === "google_oauth") {
    const tok =
      preResolvedToken ??
      (await engine.resolveOAuthCredential("google_oauth", {
        nowUnixMs: nowFn(),
        issuer: issuerFromEnv(env),
        refreshFetch: upstreamFetch,
      }));
    const base = (
      env.ANTIGRAVITY_BASE_URL ?? "https://daily-cloudcode-pa.googleapis.com"
    ).replace(/\/+$/, "");
    const query = antigravityAction === "streamGenerateContent" ? "?alt=sse" : "";
    const outBody = prepareAntigravityOAuthBody(bodyBytes, model, tok.project, nowFn());
    return {
      targetUrl: `${base}/v1internal:${antigravityAction}${query}`,
      injectedHeaders: [["authorization", `Bearer ${tok.access_token}`]],
      overrideAnthropicBeta: null,
      bodyBytes: outBody,
      usedOAuth: { provider: "google_oauth", accessToken: tok.access_token },
    };
  }

  throw new GatewayRefusalError(
    "login_mode_mismatch",
    `protocol ${protocol} does not support login_mode ${loginMode}`,
  );
}

/**
 * Create a pure Web-Standard `fetch` handler backed by `GatewayDOEngine`.
 * Used both by Cloudflare Workers in production and directly by Node tests.
 */
export function createGatewayFetchHandler(
  engine: GatewayEngineClient,
  env: GatewayWorkerEnv,
  upstreamFetch: FetchLike = (url, init) => fetch(url, init),
  nowFn: () => number = () => Date.now(),
  ctx?: ExecutionContextLike,
): (request: Request, reqCtx?: ExecutionContextLike) => Promise<Response> {
  return async (request: Request, reqCtx?: ExecutionContextLike): Promise<Response> => {
    const execCtx = reqCtx ?? ctx;
    const url = new URL(request.url);
    const path = url.pathname;

    try {
      if (request.method === "GET" && path === "/healthz") {
        return Response.json({ ok: true, protocol_version: GATEWAY_PROTOCOL_VERSION }, { status: 200 });
      }

      // ── Control plane routes (/control/v1/*) ─────────────────────────────
      if (path.startsWith("/control/v1/")) {
        const controlToken =
          typeof env.KATA_GATEWAY_CONTROL_TOKEN === "string"
            ? env.KATA_GATEWAY_CONTROL_TOKEN.trim()
            : "";
        if (!controlToken) {
          return jsonError(
            503,
            "invalid_request",
            "gateway control bearer token is not configured",
            false,
          );
        }
        const auth = request.headers.get("authorization") ?? "";
        const expected = `Bearer ${controlToken}`;
        if (!constantTimeEqual(auth, expected)) {
          return jsonError(401, "invalid_signature", "invalid control bearer token", false);
        }

        if (request.method === "POST" && path === "/control/v1/slices") {
          const body = (await request.json()) as SliceGrantRequest;
          const resp = await engine.grantSlice(body, nowFn());
          return Response.json(resp, { status: 200 });
        }

        const refillMatch = /^\/control\/v1\/slices\/([^/]+)\/refill$/.exec(path);
        if (request.method === "POST" && refillMatch) {
          const body = (await request.json()) as SliceRefillRequest;
          await engine.refillSlice(decodeURIComponent(refillMatch[1]), body);
          return new Response(null, { status: 204 });
        }

        const revokeMatch = /^\/control\/v1\/slices\/([^/]+)\/revoke$/.exec(path);
        if (request.method === "POST" && revokeMatch) {
          const raw = await request.text();
          const body: SliceRevokeRequest = raw
            ? (JSON.parse(raw) as SliceRevokeRequest)
            : { reason: "slice_revoked_cut" };
          const closed = await engine.revokeSlice(
            decodeURIComponent(revokeMatch[1]),
            body.reason,
            nowFn(),
          );
          return Response.json(closed, { status: 200 });
        }

        if (request.method === "POST" && path === "/control/v1/revocations") {
          const body = (await request.json()) as NodeRevocationSyncRequest;
          const resp = await engine.recordNodeRevocation(body, nowFn());
          return Response.json(resp, { status: 200 });
        }

        if (request.method === "GET" && path === "/control/v1/admission-mirror") {
          return Response.json(await engine.getAdmissionMirror(), { status: 200 });
        }

        if (request.method === "POST" && path === "/control/v1/admission-mirror") {
          const body = (await request.json()) as AdmissionMirrorSyncRequest;
          return Response.json(await engine.syncAdmissionMirror(body, nowFn()), { status: 200 });
        }

        if (request.method === "GET" && path === "/control/v1/marks") {
          const sliceId = url.searchParams.get("slice_id") ?? undefined;
          return Response.json(await engine.listMarks(sliceId), { status: 200 });
        }

        if (request.method === "POST" && path === "/control/v1/oauth/lock") {
          const body = (await request.json()) as OAuthRefreshLockRequest;
          const resp = await engine.acquireOAuthRefreshLock(body, nowFn());
          return Response.json(resp, { status: 200 });
        }

        if (request.method === "GET" && path === "/control/v1/oauth/credentials") {
          return Response.json(await engine.listOAuthCredentialStatuses(), { status: 200 });
        }

        if (request.method === "POST" && path === "/control/v1/oauth/credentials") {
          const body = (await request.json()) as OAuthCredentialUpsertRequest;
          const status = await engine.upsertOAuthCredential(body, nowFn());
          return Response.json(status, { status: 200 });
        }

        return jsonError(404, "invalid_request", `unknown control route ${path}`, false);
      }

      // ── Node model proxy routes (/v1/{responses,messages,chat/completions}) ──
      const protocol = protocolFromCanonicalPath(path);
      if (request.method !== "POST" || !protocol) {
        return jsonError(
          403,
          "endpoint_outside_protocol",
          `unsupported gateway route ${request.method} ${path}`,
          false,
        );
      }

      const nowMs = nowFn();
      const pubkey = request.headers.get(HEADER_NODE_PUBKEY)?.toLowerCase() ?? "";
      const sig = request.headers.get(HEADER_NODE_SIG) ?? "";
      const tsRaw = request.headers.get(HEADER_NODE_TIMESTAMP) ?? "";
      const sliceId = request.headers.get(HEADER_SLICE_ID) ?? "";
      const attemptId = request.headers.get(HEADER_ATTEMPT_ID) ?? "";
      const incRaw = request.headers.get(HEADER_NODE_INCARNATION) ?? "";
      const loginModeRaw = request.headers.get(HEADER_LOGIN_MODE);

      if (!pubkey || !sig || !tsRaw || !sliceId || !attemptId || !incRaw) {
        return jsonError(401, "invalid_signature", "missing required node auth header", false);
      }
      const tsMs = Number(tsRaw);
      const inc = Number(incRaw);
      if (!Number.isSafeInteger(tsMs) || !Number.isSafeInteger(inc)) {
        return jsonError(401, "invalid_signature", "malformed timestamp or incarnation", false);
      }
      if (Math.abs(nowMs - tsMs) > MAX_AUTH_SKEW_MS) {
        return jsonError(401, "invalid_signature", "signed request timestamp outside skew window");
      }

      const bodyBytes = new Uint8Array(await request.arrayBuffer());
      const bodySha = await sha256Hex(bodyBytes);
      const preimage = nodeRequestSigningBytes(
        "POST",
        path,
        sliceId,
        attemptId,
        inc,
        tsMs,
        bodySha,
      );
      const verified = await verifyEd25519Signature(pubkey, sig, preimage);
      if (!verified) {
        return jsonError(401, "invalid_signature", "Ed25519 node signature invalid", false);
      }

      const loginMode: LoginMode | null =
        loginModeRaw === null || loginModeRaw === ""
          ? null
          : loginModeRaw === "api_key" ||
              loginModeRaw === "chat_gpt_oauth" ||
              loginModeRaw === "claude_oauth" ||
              loginModeRaw === "google_oauth"
            ? loginModeRaw
            : (() => {
                throw new GatewayRefusalError(
                  "login_mode_mismatch",
                  `unknown login_mode ${loginModeRaw}`,
                );
              })();

      let antigravityAction = "";
      if (protocol === "google_antigravity") {
        antigravityAction =
          request.headers.get(HEADER_UPSTREAM_ACTION)?.trim() || "streamGenerateContent";
        if (
          antigravityAction !== "streamGenerateContent" &&
          antigravityAction !== "generateContent"
        ) {
          return jsonError(
            403,
            "endpoint_outside_protocol",
            `unsupported GoogleAntigravity action ${antigravityAction}`,
          );
        }
      }

      let parsedBody: Record<string, unknown> | null = null;
      try {
        const rawParsed = JSON.parse(new TextDecoder().decode(bodyBytes)) as unknown;
        if (rawParsed && typeof rawParsed === "object" && !Array.isArray(rawParsed)) {
          parsedBody = rawParsed as Record<string, unknown>;
        }
      } catch {
        // handled below
      }
      if (protocol === "google_antigravity" && parsedBody === null) {
        return jsonError(
          400,
          "invalid_request",
          "GoogleAntigravity request body must be a JSON object",
        );
      }

      const headerModel =
        protocol === "google_antigravity"
          ? (request.headers.get(HEADER_MODEL)?.trim() ?? "")
          : "";
      const bodyModelVal = parsedBody ? parsedBody.model : undefined;
      if (
        headerModel &&
        bodyModelVal !== undefined &&
        bodyModelVal !== null &&
        (typeof bodyModelVal !== "string" || bodyModelVal !== headerModel)
      ) {
        return jsonError(
          400,
          "invalid_request",
          `request body \`model\` conflicts with \`${HEADER_MODEL}\` header`,
        );
      }
      const model =
        headerModel || (typeof bodyModelVal === "string" ? bodyModelVal : "");
      if (!model) {
        return jsonError(400, "invalid_request", "request JSON must declare non-empty `model`");
      }
      if (protocol === "google_antigravity" && !isSafeModelId(model)) {
        return jsonError(400, "invalid_request", `invalid GoogleAntigravity model ${model}`);
      }

      let attempt = 0;
      let preResolvedOAuth: ResolvedOAuthCredential | null = null;
      let admitted!: OpenMarkResult;
      let mark!: MarkRecord;
      let upstreamResp!: Response;

      for (;;) {
        admitted = await engine.admitAndOpenMark({
          slice_id: sliceId,
          attempt_id: attemptId,
          node_public_key_hex: pubkey,
          node_incarnation: inc,
          protocol,
          login_mode: loginMode,
          model,
          now_unix_ms: nowFn(),
        });
        mark = admitted.mark;

        let prepared: PreparedUpstreamCall;
        try {
          prepared = await prepareUpstreamCall(
            engine,
            env,
            upstreamFetch,
            nowFn,
            protocol,
            admitted.resolved_login_mode,
            path,
            model,
            antigravityAction,
            request.headers,
            bodyBytes,
            preResolvedOAuth,
          );
          preResolvedOAuth = null;
        } catch (err) {
          await engine.closeMark(
            mark.gateway_generation,
            mark.mark_seq,
            { kind: "not_forwarded", reason: String(err) },
            nowFn(),
          );
          if (err instanceof GatewayRefusalError) {
            return jsonError(refusalStatus(err.code), err.code, err.message, err.shouldRetry);
          }
          return jsonError(503, "invalid_request", String(err), false);
        }

        // Strictly forward allowlisted headers ONLY; drop any client credential headers.
        const outHeaders = new Headers();
        for (const name of ALLOWED_CLIENT_FORWARD_HEADERS) {
          if (name === "anthropic-beta" && prepared.overrideAnthropicBeta !== null) {
            continue;
          }
          const val = request.headers.get(name);
          if (val !== null) {
            outHeaders.set(name, val);
          }
        }
        if (prepared.overrideAnthropicBeta !== null) {
          outHeaders.set("anthropic-beta", prepared.overrideAnthropicBeta);
        }
        if (!outHeaders.has("content-type")) {
          outHeaders.set("content-type", "application/json");
        }
        for (const [k, v] of prepared.injectedHeaders) {
          outHeaders.set(k, v);
        }

        // Enforce slice `deadline_unix_ms` across upstream connect, SSE streaming,
        // and non-SSE body reads (parity with Rust `crates/gateway/src/server.rs`).
        const connectRemainingMs = Math.max(0, admitted.deadline_unix_ms - nowFn());
        if (connectRemainingMs === 0) {
          await engine.closeMark(
            mark.gateway_generation,
            mark.mark_seq,
            { kind: "unknown", reason: "deadline_passed", delivered: false },
            nowFn(),
          );
          return jsonError(
            403,
            "deadline_passed",
            "slice deadline passed before connecting upstream",
            false,
          );
        }

        const fetchAbort = new AbortController();
        let connectTimedOut = false;
        const connectTimer = setTimeout(() => {
          connectTimedOut = true;
          fetchAbort.abort();
        }, connectRemainingMs);

        try {
          upstreamResp = await upstreamFetch(prepared.targetUrl, {
            method: "POST",
            headers: outHeaders,
            body: prepared.bodyBytes,
            signal: fetchAbort.signal,
          });
        } catch (err) {
          clearTimeout(connectTimer);
          if (connectTimedOut || nowFn() >= admitted.deadline_unix_ms) {
            await engine.closeMark(
              mark.gateway_generation,
              mark.mark_seq,
              { kind: "unknown", reason: "deadline_passed", delivered: false },
              nowFn(),
            );
            return jsonError(
              403,
              "deadline_passed",
              "slice deadline passed while awaiting upstream response",
              false,
            );
          }
          const reason = `upstream transport failed: ${String(err)}`;
          await engine.closeMark(
            mark.gateway_generation,
            mark.mark_seq,
            { kind: "unknown", reason, delivered: false },
            nowFn(),
          );
          return jsonError(502, "invalid_request", reason, false);
        }
        clearTimeout(connectTimer);

        // Reactive single-flight OAuth refresh on HTTP 401: close Mark 1 as
        // `rejected(401)`, rotate token under GatewayDO lock, and retry ONCE
        // under a freshly opened Mark 2.
        if (upstreamResp.status === 401 && attempt === 0 && prepared.usedOAuth !== null) {
          await engine.closeMark(
            mark.gateway_generation,
            mark.mark_seq,
            {
              kind: "rejected",
              status_code: 401,
              reason: "upstream HTTP 401; refreshing OAuth token",
            },
            nowFn(),
          );
          try {
            preResolvedOAuth = await engine.resolveOAuthCredential(prepared.usedOAuth.provider, {
              rejectedAccessToken: prepared.usedOAuth.accessToken,
              nowUnixMs: nowFn(),
              issuer: issuerFromEnv(env),
              refreshFetch: upstreamFetch,
            });
            attempt = 1;
            continue;
          } catch (err) {
            return jsonError(503, "invalid_request", String(err), false);
          }
        }
        break;
      }

      const rawCt = upstreamResp.headers.get("content-type")?.trim() || null;
      const requestedSse =
        parsedBody?.stream === true ||
        (request.headers.get("accept")?.toLowerCase().includes("text/event-stream") ?? false) ||
        admitted.resolved_login_mode === "chat_gpt_oauth";
      const isSse =
        upstreamResp.status >= 200 &&
        upstreamResp.status < 300 &&
        (rawCt !== null ? rawCt.toLowerCase().includes("text/event-stream") : requestedSse);
      const ct = isSse ? (rawCt ?? "text/event-stream") : (rawCt ?? "application/json");

      // ── Streaming HTTP 200 SSE proxy (M0 F3 post-head cut refusal) ───────
      if (isSse) {
        const observer = new SseStreamObserver(protocol, admitted.model_rate);
        const reader = upstreamResp.body?.getReader() ?? null;
        let settled = false;
        let canceled = false;
        let resolveSettle!: () => void;
        const settlePromise = new Promise<void>((resolve) => {
          resolveSettle = resolve;
        });
        execCtx?.waitUntil(settlePromise);

        const commitClose = async (terminal: MarkTerminal): Promise<void> => {
          if (settled) return;
          settled = true;
          try {
            await engine.closeMark(mark.gateway_generation, mark.mark_seq, terminal, nowFn());
          } finally {
            resolveSettle();
          }
        };

        const settleCompleted = (): MarkTerminal => {
          const usage = observer.usage();
          const totalTokens = usage.input_tokens + usage.output_tokens;
          if (totalTokens === 0) {
            return {
              kind: "unknown",
              reason: "upstream_usage_missing",
              delivered: true,
            };
          }
          if (admitted.is_cost_bounded && usage.cost_micros === null) {
            return {
              kind: "unknown",
              reason: "upstream_cost_missing",
              delivered: true,
            };
          }
          return {
            kind: "completed",
            usage,
            delivered: true,
          };
        };

        const readable = new ReadableStream<Uint8Array>({
          async pull(controller) {
            if (canceled) {
              return;
            }
            if (!reader) {
              observer.finish();
              controller.enqueue(sseCutSentinel("upstream stream ended before terminal event"));
              await commitClose({
                kind: "unknown",
                reason: "upstream_stream_incomplete_eof",
                delivered: observer.delivered(),
              });
              controller.close();
              return;
            }
            try {
              for (;;) {
                const remMs = admitted.deadline_unix_ms - nowFn();
                if (remMs <= 0) {
                  try {
                    await reader.cancel();
                  } catch {
                    // ignore cancel error
                  }
                  controller.enqueue(sseCutSentinel("slice deadline passed"));
                  await commitClose({
                    kind: "unknown",
                    reason: "deadline_passed",
                    delivered: observer.delivered(),
                  });
                  controller.close();
                  return;
                }
                let timerId: ReturnType<typeof setTimeout> | undefined;
                const raceRes = await (async () => {
                  try {
                    return await Promise.race([
                      reader.read().then((r) => ({ timedOut: false as const, read: r })),
                      new Promise<{ timedOut: true }>((resolve) => {
                        timerId = setTimeout(() => resolve({ timedOut: true }), remMs);
                      }),
                    ]);
                  } finally {
                    if (timerId !== undefined) clearTimeout(timerId);
                  }
                })();

                if (canceled) {
                  return;
                }

                if (raceRes.timedOut) {
                  try {
                    await reader.cancel();
                  } catch {
                    // ignore cancel error
                  }
                  controller.enqueue(sseCutSentinel("slice deadline passed"));
                  await commitClose({
                    kind: "unknown",
                    reason: "deadline_passed",
                    delivered: observer.delivered(),
                  });
                  controller.close();
                  return;
                }

                const { done, value } = raceRes.read;
                if (!done) {
                  if (value && value.byteLength > 0) {
                    observer.feed(value);
                    controller.enqueue(value);
                    return;
                  }
                  // Loop past 0-byte chunks instead of returning without enqueueing.
                  continue;
                }

                observer.finish();
                if (observer.isCleanlyCompleted()) {
                  await commitClose(settleCompleted());
                } else {
                  const errMsg = observer.streamError();
                  let reason: string;
                  if (errMsg !== null) {
                    reason = `upstream_sse_error: ${errMsg}`;
                    controller.enqueue(sseCutSentinel(reason));
                  } else {
                    controller.enqueue(
                      sseCutSentinel("upstream stream ended before terminal event"),
                    );
                    reason = "upstream_stream_incomplete_eof";
                  }
                  await commitClose({
                    kind: "unknown",
                    reason,
                    delivered: observer.delivered(),
                  });
                }
                controller.close();
                return;
              }
            } catch (err) {
              if (canceled) {
                return;
              }
              const reason = `upstream_stream_cut_post_head: ${String(err)}`;
              controller.enqueue(sseCutSentinel(reason));
              await commitClose({
                kind: "unknown",
                reason,
                delivered: observer.delivered(),
              });
              controller.close();
            }
          },
          async cancel() {
            canceled = true;
            try {
              await reader?.cancel();
            } catch {
              // ignore reader cancel error
            }
            // Mirror crates/gateway/src/server.rs::settle_sse_disconnect: if
            // the upstream terminal event + usage already arrived before the
            // client closed the SSE stream (common right after
            // `response.completed` / `message_stop`), settle Completed instead
            // of poisoning the slice with `downstream_disconnected`.
            observer.finish();
            if (observer.isCleanlyCompleted()) {
              await commitClose(settleCompleted());
            } else {
              await commitClose({
                kind: "unknown",
                reason: "downstream_disconnected",
                delivered: observer.delivered(),
              });
            }
          },
        });

        const respHeaders: Record<string, string> = {
          "content-type": ct,
          "cache-control": "no-cache",
          [HEADER_SHOULD_RETRY]: "false",
        };
        if (admitted.low_water) {
          respHeaders[HEADER_SLICE_LOW_WATER] = "true";
        }
        return new Response(readable, {
          status: upstreamResp.status,
          headers: respHeaders,
        });
      }

      // ── Non-SSE responses: buffer inside try/catch with deadline bound ──
      const bodyRemainingMs = admitted.deadline_unix_ms - nowFn();
      if (bodyRemainingMs <= 0) {
        await engine.closeMark(
          mark.gateway_generation,
          mark.mark_seq,
          { kind: "unknown", reason: "deadline_passed", delivered: false },
          nowFn(),
        );
        return jsonError(
          403,
          "deadline_passed",
          "slice deadline passed while reading upstream body",
          false,
        );
      }

      let respText: string;
      let bodyTimerId: ReturnType<typeof setTimeout> | undefined;
      try {
        const bodyRace = await Promise.race([
          upstreamResp.text().then((text) => ({ timedOut: false as const, text })),
          new Promise<{ timedOut: true }>((resolve) => {
            bodyTimerId = setTimeout(() => resolve({ timedOut: true }), bodyRemainingMs);
          }),
        ]);
        if (bodyTimerId !== undefined) clearTimeout(bodyTimerId);
        if (bodyRace.timedOut) {
          await engine.closeMark(
            mark.gateway_generation,
            mark.mark_seq,
            { kind: "unknown", reason: "deadline_passed", delivered: false },
            nowFn(),
          );
          return jsonError(
            403,
            "deadline_passed",
            "slice deadline passed while reading upstream body",
            false,
          );
        }
        respText = bodyRace.text;
      } catch (err) {
        if (bodyTimerId !== undefined) clearTimeout(bodyTimerId);
        const reason = `upstream_body_interrupted: ${String(err)}`;
        await engine.closeMark(
          mark.gateway_generation,
          mark.mark_seq,
          { kind: "unknown", reason, delivered: false },
          nowFn(),
        );
        return jsonError(502, "invalid_request", reason, false);
      }

      if (upstreamResp.status >= 200 && upstreamResp.status < 300) {
        let parsed: unknown;
        try {
          parsed = JSON.parse(respText);
        } catch {
          const reason = "upstream_json_truncated";
          await engine.closeMark(
            mark.gateway_generation,
            mark.mark_seq,
            { kind: "unknown", reason, delivered: false },
            nowFn(),
          );
          return jsonError(502, "invalid_request", reason, false);
        }
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
          const reason = "upstream_json_non_object";
          await engine.closeMark(
            mark.gateway_generation,
            mark.mark_seq,
            { kind: "unknown", reason, delivered: false },
            nowFn(),
          );
          return jsonError(502, "invalid_request", reason, false);
        }
        const jsonErr = isJsonErrorPayload(protocol, parsed);
        if (jsonErr !== null) {
          const reason = `upstream_json_error: ${jsonErr}`;
          await engine.closeMark(
            mark.gateway_generation,
            mark.mark_seq,
            { kind: "unknown", reason, delivered: false },
            nowFn(),
          );
          return jsonError(502, "invalid_request", reason, false);
        }
        const usage = applyModelRate(extractUsageFromJson(parsed), admitted.model_rate);
        const totalTokens = usage.input_tokens + usage.output_tokens;
        const terminal: MarkTerminal =
          totalTokens === 0
            ? { kind: "unknown", reason: "upstream_usage_missing", delivered: true }
            : admitted.is_cost_bounded && usage.cost_micros === null
              ? { kind: "unknown", reason: "upstream_cost_missing", delivered: true }
              : { kind: "completed", usage, delivered: true };
        await engine.closeMark(mark.gateway_generation, mark.mark_seq, terminal, nowFn());
        const lowWater = await engine.isSliceLowWater(sliceId);
        const respHeaders: Record<string, string> = {
          "content-type": ct,
          [HEADER_SHOULD_RETRY]: "false",
        };
        if (lowWater) {
          respHeaders[HEADER_SLICE_LOW_WATER] = "true";
        }
        return new Response(respText, {
          status: upstreamResp.status,
          headers: respHeaders,
        });
      }

      if ([400, 401, 403, 404, 422].includes(upstreamResp.status)) {
        await engine.closeMark(
          mark.gateway_generation,
          mark.mark_seq,
          {
            kind: "rejected",
            status_code: upstreamResp.status,
            reason: `upstream HTTP ${upstreamResp.status}`,
          },
          nowFn(),
        );
        return new Response(respText, {
          status: upstreamResp.status,
          headers: {
            "content-type": ct,
            [HEADER_SHOULD_RETRY]: "false",
          },
        });
      }

      // Transient/ambiguous 5xx / 429 -> Unknown{delivered: false} + x-should-retry: false (M0 F3).
      await engine.closeMark(
        mark.gateway_generation,
        mark.mark_seq,
        {
          kind: "unknown",
          reason: `upstream transient HTTP ${upstreamResp.status}`,
          delivered: false,
        },
        nowFn(),
      );
      return new Response(respText, {
        status: upstreamResp.status,
        headers: {
          "content-type": ct,
          [HEADER_SHOULD_RETRY]: "false",
        },
      });
    } catch (err) {
      if (err instanceof GatewayRefusalError) {
        return jsonError(refusalStatus(err.code), err.code, err.message, err.shouldRetry);
      }
      return jsonError(500, "invalid_request", String(err), false);
    }
  };
}

/**
 * Cloudflare Workers module entrypoint: delegates single-writer SQLite state
 * transitions to the `GATEWAY_DO` Durable Object while streaming provider
 * calls from the stateless edge Worker.
 */
export default {
  async fetch(
    request: Request,
    env: GatewayWorkerEnv,
    ctx?: ExecutionContextLike,
  ): Promise<Response> {
    if (!env.GATEWAY_DO) {
      return jsonError(500, "invalid_request", "GATEWAY_DO Durable Object binding missing", false);
    }
    const stub = env.GATEWAY_DO.get(env.GATEWAY_DO.idFromName(GATEWAY_DO_SINGLETON_NAME));
    const client = createDurableObjectEngineClient(stub);
    const handler = createGatewayFetchHandler(client, env, undefined, undefined, ctx);
    return handler(request, ctx);
  },
};
