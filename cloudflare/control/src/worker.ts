/**
 * Cloudflare Worker edge entrypoint forwarding authenticated HTTP, SSE, and
 * outbound WSS upgrades (`/internal/{node,effects,gateway}-ws`) to the singleton
 * SQLite + Rust WASM [`ControlDO`] (ADR 0009 Part 2).
 */

import {
  CONTROL_DO_SINGLETON_NAME,
  ControlDO as BaseControlDO,
  type ControlDOEnv,
  type DurableObjectStateLike,
} from "./control-do.ts";

// Replaced by `deploy.mjs` with `import BUNDLED_CONTROL_WASM from "./control_wasm.wasm";`
// when bundling for Cloudflare Workers (`workerd`).
const BUNDLED_CONTROL_WASM: WebAssembly.Module | null = null;

export class ControlDO extends BaseControlDO {
  constructor(state: DurableObjectStateLike, env: ControlDOEnv) {
    super(state, env, BUNDLED_CONTROL_WASM ?? env.CONTROL_WASM_MODULE);
  }
}

export interface DurableObjectStubLike {
  fetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response>;
}

export interface DurableObjectNamespaceLike {
  idFromName(name: string): unknown;
  get(id: unknown): DurableObjectStubLike;
}

export interface ControlWorkerEnv extends ControlDOEnv {
  CONTROL_DO?: DurableObjectNamespaceLike;
  REQUIRE_CF_ACCESS?: string;
  CF_ACCESS_SERVICE_CLIENT_ID?: string;
  CF_ACCESS_SERVICE_CLIENT_SECRET?: string;
}

function constantTimeEqual(a: string, b: string): boolean {
  const ab = new TextEncoder().encode(a);
  const bb = new TextEncoder().encode(b);
  if (ab.byteLength !== bb.byteLength) return false;
  let diff = 0;
  for (let i = 0; i < ab.byteLength; i += 1) {
    diff |= ab[i] ^ bb[i];
  }
  return diff === 0;
}

function verifyEdgeAccess(request: Request, env: ControlWorkerEnv, path: string): Response | null {
  if (path === "/api/v1/health") return null;

  const requireAccess = (env.REQUIRE_CF_ACCESS ?? "").trim().toLowerCase() === "true";
  const expectedId = (env.CF_ACCESS_SERVICE_CLIENT_ID ?? "").trim();
  const expectedSecret = (env.CF_ACCESS_SERVICE_CLIENT_SECRET ?? "").trim();

  if (expectedId && expectedSecret) {
    const gotId = request.headers.get("cf-access-client-id") ?? "";
    const gotSecret = request.headers.get("cf-access-client-secret") ?? "";
    if (!constantTimeEqual(gotId, expectedId) || !constantTimeEqual(gotSecret, expectedSecret)) {
      return new Response(
        JSON.stringify({
          code: "cf_access_denied",
          message: "missing or invalid Cloudflare Access service token",
        }),
        { status: 403, headers: { "content-type": "application/json" } },
      );
    }
    return null;
  }

  if (requireAccess) {
    const jwt = request.headers.get("cf-access-jwt-assertion") ?? "";
    if (!jwt.trim()) {
      return new Response(
        JSON.stringify({
          code: "cf_access_required",
          message: "Cloudflare Access JWT assertion required",
        }),
        { status: 403, headers: { "content-type": "application/json" } },
      );
    }
  }
  return null;
}

export function createControlWorkerFetchHandler(
  resolveStub: (env: ControlWorkerEnv) => DurableObjectStubLike,
): (request: Request, env: ControlWorkerEnv) => Promise<Response> {
  return async (request: Request, env: ControlWorkerEnv): Promise<Response> => {
    const url = new URL(request.url);
    const path = url.pathname;

    const isInternalWs =
      path === "/internal/node-ws" ||
      path === "/internal/effects-ws" ||
      path === "/internal/gateway-ws";
    const isApi = path.startsWith("/api/v1/");

    if (!isApi && !isInternalWs) {
      return new Response(
        JSON.stringify({ code: "not_found", message: `unknown control path ${path}` }),
        { status: 404, headers: { "content-type": "application/json" } },
      );
    }

    const accessDenied = verifyEdgeAccess(request, env, path);
    if (accessDenied) return accessDenied;

    if (isInternalWs && request.headers.get("upgrade")?.toLowerCase() !== "websocket") {
      return new Response(
        JSON.stringify({ code: "upgrade_required", message: "expected WebSocket upgrade" }),
        { status: 426, headers: { "content-type": "application/json" } },
      );
    }

    const stub = resolveStub(env);
    return stub.fetch(request);
  };
}

const defaultFetch = createControlWorkerFetchHandler((env) => {
  if (!env.CONTROL_DO) {
    throw new Error("Missing CONTROL_DO Durable Object namespace binding");
  }
  return env.CONTROL_DO.get(env.CONTROL_DO.idFromName(CONTROL_DO_SINGLETON_NAME));
});

export default {
  fetch: defaultFetch,
};
