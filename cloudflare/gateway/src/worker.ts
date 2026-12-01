/**
 * Stateless streaming Cloudflare Worker for kata's Model Gateway
 * (`cloudflare/gateway/src/worker.ts`, ADR 0003 §5, ADR 0005 §3 & Layer 4).
 *
 * - Routes `/control/v1/*` (bearer-authenticated) to `GatewayDOEngine`.
 * - Authenticates `/v1/{responses,messages,chat/completions}` via Web Crypto
 *   Ed25519 (`crypto.subtle`), calls `GatewayDOEngine.admitAndOpenMark`,
 *   strips all client auth headers, injects gateway-held credentials, forwards
 *   to direct provider URLs OR Cloudflare AI Gateway (`OPENAI_BASE_URL` /
 *   `ANTHROPIC_BASE_URL`), extracts wire usage, closes the mark, and stamps
 *   `x-should-retry: false` on every `Unknown` error (M0 F3).
 */

import {
  ALLOWED_CLIENT_FORWARD_HEADERS,
  HEADER_ATTEMPT_ID,
  HEADER_LOGIN_MODE,
  HEADER_NODE_INCARNATION,
  HEADER_NODE_PUBKEY,
  HEADER_NODE_SIG,
  HEADER_NODE_TIMESTAMP,
  HEADER_SHOULD_RETRY,
  HEADER_SLICE_ID,
  MAX_AUTH_SKEW_MS,
  nodeRequestSigningBytes,
  protocolFromCanonicalPath,
  type GatewayErrorBody,
  type GatewayRefusalCode,
  type LoginMode,
  type MarkTerminal,
  type MarkUsage,
  type ModelProtocol,
  type NodeRevocationSyncRequest,
  type OAuthRefreshLockRequest,
  type SliceGrantRequest,
  type SliceRefillRequest,
  type SliceRevokeRequest,
} from "../../generated/types.ts";
import { constantTimeEqual, sha256Hex, verifyEd25519Signature } from "./crypto.ts";
import { GatewayDO, GatewayDOEngine, GatewayRefusalError } from "./gateway-do.ts";

export { GatewayDO };

export interface GatewayWorkerEnv {
  KATA_GATEWAY_CONTROL_TOKEN: string;
  OPENAI_BASE_URL?: string;
  OPENAI_API_KEY?: string;
  ANTHROPIC_BASE_URL?: string;
  ANTHROPIC_API_KEY?: string;
  ORPHAN_MARK_TIMEOUT_MS?: string;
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
    case "bound_unprovable_after_unknown_usage":
      return 429;
    case "invalid_request":
      return 400;
  }
}

function extractWireUsage(bodyText: string): MarkUsage {
  try {
    const parsed = JSON.parse(bodyText) as {
      usage?: Record<string, unknown>;
      response?: { usage?: Record<string, unknown> };
    };
    const u = parsed.usage ?? parsed.response?.usage;
    if (!u || typeof u !== "object") {
      return { input_tokens: 0, output_tokens: 0, cost_micros: null };
    }
    const input = Number(u.input_tokens ?? u.prompt_tokens ?? 0);
    const output = Number(u.output_tokens ?? u.completion_tokens ?? 0);
    const cost = typeof u.cost_micros === "number" ? u.cost_micros : null;
    return {
      input_tokens: Number.isFinite(input) ? input : 0,
      output_tokens: Number.isFinite(output) ? output : 0,
      cost_micros: cost,
    };
  } catch {
    return { input_tokens: 0, output_tokens: 0, cost_micros: null };
  }
}

function resolveUpstream(
  protocol: ModelProtocol,
  env: GatewayWorkerEnv,
): { baseUrl: string; authHeader: string; authValue: string } | null {
  if (protocol === "anthropic_messages") {
    if (!env.ANTHROPIC_API_KEY) return null;
    return {
      baseUrl: (env.ANTHROPIC_BASE_URL ?? "https://api.anthropic.com").replace(/\/+$/, ""),
      authHeader: "x-api-key",
      authValue: env.ANTHROPIC_API_KEY,
    };
  }
  if (!env.OPENAI_API_KEY) return null;
  return {
    baseUrl: (env.OPENAI_BASE_URL ?? "https://api.openai.com").replace(/\/+$/, ""),
    authHeader: "authorization",
    authValue: `Bearer ${env.OPENAI_API_KEY}`,
  };
}

/**
 * Create a pure Web-Standard `fetch` handler backed by `GatewayDOEngine`.
 * Used both by Cloudflare Workers in production and directly by Node tests.
 */
export function createGatewayFetchHandler(
  engine: GatewayDOEngine,
  env: GatewayWorkerEnv,
  upstreamFetch: FetchLike = (url, init) => fetch(url, init),
  nowFn: () => number = () => Date.now(),
): (request: Request) => Promise<Response> {
  return async (request: Request): Promise<Response> => {
    const url = new URL(request.url);
    const path = url.pathname;

    try {
      if (request.method === "GET" && path === "/healthz") {
        return Response.json({ ok: true, protocol_version: 1 }, { status: 200 });
      }

      // ── Control plane routes (/control/v1/*) ─────────────────────────────
      if (path.startsWith("/control/v1/")) {
        const auth = request.headers.get("authorization") ?? "";
        const expected = `Bearer ${env.KATA_GATEWAY_CONTROL_TOKEN}`;
        if (!constantTimeEqual(auth, expected)) {
          return jsonError(401, "invalid_signature", "invalid control bearer token", false);
        }

        if (request.method === "POST" && path === "/control/v1/slices") {
          const body = (await request.json()) as SliceGrantRequest;
          const resp = engine.grantSlice(body, nowFn());
          return Response.json(resp, { status: 200 });
        }

        const refillMatch = /^\/control\/v1\/slices\/([^/]+)\/refill$/.exec(path);
        if (request.method === "POST" && refillMatch) {
          const body = (await request.json()) as SliceRefillRequest;
          engine.refillSlice(decodeURIComponent(refillMatch[1]), body);
          return new Response(null, { status: 204 });
        }

        const revokeMatch = /^\/control\/v1\/slices\/([^/]+)\/revoke$/.exec(path);
        if (request.method === "POST" && revokeMatch) {
          const raw = await request.text();
          const body: SliceRevokeRequest = raw
            ? (JSON.parse(raw) as SliceRevokeRequest)
            : { reason: "slice_revoked_cut" };
          const closed = engine.revokeSlice(
            decodeURIComponent(revokeMatch[1]),
            body.reason,
            nowFn(),
          );
          return Response.json(closed, { status: 200 });
        }

        if (request.method === "POST" && path === "/control/v1/revocations") {
          const body = (await request.json()) as NodeRevocationSyncRequest;
          const resp = engine.recordNodeRevocation(body, nowFn());
          return Response.json(resp, { status: 200 });
        }

        if (request.method === "GET" && path === "/control/v1/marks") {
          const sliceId = url.searchParams.get("slice_id") ?? undefined;
          return Response.json(engine.listMarks(sliceId), { status: 200 });
        }

        if (request.method === "POST" && path === "/control/v1/oauth/lock") {
          const body = (await request.json()) as OAuthRefreshLockRequest;
          const resp = engine.acquireOAuthRefreshLock(body, nowFn());
          return Response.json(resp, { status: 200 });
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
          : loginModeRaw === "api_key" || loginModeRaw === "chat_gpt_oauth"
            ? loginModeRaw
            : (() => {
                throw new GatewayRefusalError(
                  "login_mode_mismatch",
                  `unknown login_mode ${loginModeRaw}`,
                );
              })();

      let model = "";
      try {
        const parsed = JSON.parse(new TextDecoder().decode(bodyBytes)) as { model?: unknown };
        if (typeof parsed.model === "string") {
          model = parsed.model;
        }
      } catch {
        // handled below
      }
      if (!model) {
        return jsonError(400, "invalid_request", "request JSON must declare non-empty `model`");
      }

      const upstream = resolveUpstream(protocol, env);
      if (!upstream) {
        return jsonError(
          400,
          "endpoint_outside_protocol",
          `gateway has no configured upstream for ${protocol}`,
        );
      }

      const { mark } = await engine.admitAndOpenMark({
        slice_id: sliceId,
        attempt_id: attemptId,
        node_public_key_hex: pubkey,
        node_incarnation: inc,
        protocol,
        login_mode: loginMode,
        model,
        now_unix_ms: nowMs,
      });

      // Strictly forward allowlisted headers ONLY; drop any client credential headers.
      const outHeaders = new Headers();
      for (const name of ALLOWED_CLIENT_FORWARD_HEADERS) {
        const val = request.headers.get(name);
        if (val !== null) {
          outHeaders.set(name, val);
        }
      }
      if (!outHeaders.has("content-type")) {
        outHeaders.set("content-type", "application/json");
      }
      outHeaders.set(upstream.authHeader, upstream.authValue);

      let upstreamResp: Response;
      try {
        upstreamResp = await upstreamFetch(`${upstream.baseUrl}${path}`, {
          method: "POST",
          headers: outHeaders,
          body: bodyBytes,
        });
      } catch (err) {
        const reason = `upstream transport failed: ${String(err)}`;
        engine.closeMark(
          mark.gateway_generation,
          mark.mark_seq,
          { kind: "unknown", reason, delivered: false },
          nowFn(),
        );
        return jsonError(502, "invalid_request", reason, false);
      }

      const respText = await upstreamResp.text();
      const ct = upstreamResp.headers.get("content-type") ?? "application/json";

      if (upstreamResp.status >= 200 && upstreamResp.status < 300) {
        const usage = extractWireUsage(respText);
        const terminal: MarkTerminal = {
          kind: "completed",
          usage,
          delivered: true,
        };
        engine.closeMark(mark.gateway_generation, mark.mark_seq, terminal, nowFn());
        return new Response(respText, {
          status: upstreamResp.status,
          headers: { "content-type": ct },
        });
      }

      if ([400, 401, 403, 404, 422].includes(upstreamResp.status)) {
        engine.closeMark(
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
      engine.closeMark(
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
