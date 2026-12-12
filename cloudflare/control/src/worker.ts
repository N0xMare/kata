/**
 * Cloudflare Worker edge entrypoint forwarding authenticated HTTP, SSE, and
 * outbound WSS upgrades (`/internal/{node,effects,gateway}-ws`) to the singleton
 * SQLite + Rust WASM [`ControlDO`] (ADR 0009 Part 2).
 *
 * Security posture (fail-closed by default):
 * - Every route except `GET /api/v1/health` requires edge authentication unless
 *   `REQUIRE_CF_ACCESS` is explicitly set to `"false"` (local unit tests only).
 * - Verifies `CF-Access-Client-Id` + `CF-Access-Client-Secret` in constant time
 *   when configured, AND/OR verifies `cf-access-jwt-assertion` cryptographically
 *   against `CF_ACCESS_TEAM_DOMAIN` JWKS (`RS256` via Web Crypto `crypto.subtle.verify`,
 *   checking `iss`, `aud === CF_ACCESS_AUD`, `exp`, and `nbf`).
 * - Refuses fail-closed (`503`) if neither a complete service-token pair nor a
 *   complete JWT verifier (`CF_ACCESS_TEAM_DOMAIN` + `CF_ACCESS_AUD`) is configured.
 */

import {
  CONTROL_DO_SINGLETON_NAME,
  ControlDO as BaseControlDO,
  EDGE_CF_OWNER_EMAIL_HEADER,
  EDGE_CF_OWNER_SIG_HEADER,
  EDGE_CF_OWNER_TS_HEADER,
  parseCfAccessOwnerEmails,
  signEdgeCfOwnerHeaders,
  type ControlDOEnv,
  type DurableObjectStateLike,
} from "./control-do.ts";

export interface BundledWebAssets {
  indexHtml: string;
  appJs: string;
  appCss: string;
}

// Replaced by `deploy.mjs` with `import BUNDLED_CONTROL_WASM from "./control_wasm.wasm";`
// when bundling for Cloudflare Workers (`workerd`).
const BUNDLED_CONTROL_WASM: WebAssembly.Module | null = null;

// Replaced by `deploy.mjs` with `import BUNDLED_WEB_ASSETS from "./web-assets.js";`
// when bundling for Cloudflare Workers (`workerd`).
const BUNDLED_WEB_ASSETS: BundledWebAssets = { indexHtml: "", appJs: "", appCss: "" };

const COCKPIT_CSP =
  "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; " +
  "connect-src 'self' http: https: ws: wss:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'";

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

export interface CfAccessJwk extends JsonWebKey {
  kid?: string;
  kty?: string;
  alg?: string;
}

export interface ControlWorkerEnv extends ControlDOEnv {
  CONTROL_DO?: DurableObjectNamespaceLike;
  /** Defaults to `"true"` (fail-closed). Set `"false"` ONLY in offline unit tests. */
  REQUIRE_CF_ACCESS?: string;
  CF_ACCESS_SERVICE_CLIENT_ID?: string;
  CF_ACCESS_SERVICE_CLIENT_SECRET?: string;
  /** Cloudflare Access team domain, e.g. `myteam.cloudflareaccess.com`. */
  CF_ACCESS_TEAM_DOMAIN?: string;
  /** Expected Cloudflare Access Application Audience (AUD) tag. */
  CF_ACCESS_AUD?: string;
  /** Optional static JWKS JSON override (offline unit tests). */
  CF_ACCESS_JWKS_JSON?: string;
}

export interface EdgeAccessVerifierOptions {
  nowSecFn?: () => number;
  fetchJwksFn?: (certsUrl: string) => Promise<{ keys: CfAccessJwk[] }>;
  /** Optional static Cockpit UI asset override (offline unit tests). */
  webAssets?: BundledWebAssets;
}

const JWKS_CACHE_TTL_MS = 5 * 60 * 1000;
const jwksCache = new Map<string, { fetchedAtMs: number; keys: CfAccessJwk[] }>();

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

function normalizeTeamDomain(raw: string): string | null {
  const trimmed = raw.trim().replace(/^https?:\/\//i, "").replace(/\/+$/, "").toLowerCase();
  if (!trimmed || trimmed.includes("/") || !/^[a-z0-9.-]+$/.test(trimmed) || trimmed.includes("..")) {
    return null;
  }
  return trimmed;
}

function decodeBase64Url(segment: string): Uint8Array | null {
  if (!segment || !/^[A-Za-z0-9_-]+$/.test(segment)) return null;
  const padded = segment + "=".repeat((4 - (segment.length % 4)) % 4);
  const b64 = padded.replace(/-/g, "+").replace(/_/g, "/");
  try {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) {
      out[i] = bin.charCodeAt(i);
    }
    return out;
  } catch {
    return null;
  }
}

async function defaultFetchJwks(certsUrl: string): Promise<{ keys: CfAccessJwk[] }> {
  const resp = await fetch(certsUrl, { headers: { accept: "application/json" } });
  if (!resp.ok) {
    throw new Error(`JWKS fetch ${certsUrl} failed: HTTP ${resp.status}`);
  }
  const body = (await resp.json()) as { keys?: unknown };
  if (!body || !Array.isArray(body.keys)) {
    throw new Error("JWKS payload missing keys array");
  }
  return { keys: body.keys as CfAccessJwk[] };
}

async function resolveJwksKeys(
  teamDomain: string,
  env: ControlWorkerEnv,
  forceRefresh: boolean,
  options: EdgeAccessVerifierOptions,
): Promise<CfAccessJwk[]> {
  if (env.CF_ACCESS_JWKS_JSON && env.CF_ACCESS_JWKS_JSON.trim().length > 0) {
    const parsed = JSON.parse(env.CF_ACCESS_JWKS_JSON) as { keys?: CfAccessJwk[] };
    if (!parsed || !Array.isArray(parsed.keys)) {
      throw new Error("CF_ACCESS_JWKS_JSON missing keys array");
    }
    return parsed.keys;
  }
  const certsUrl = `https://${teamDomain}/cdn-cgi/access/certs`;
  const nowMs = (options.nowSecFn ? options.nowSecFn() * 1000 : Date.now());
  const cached = jwksCache.get(certsUrl);
  if (!forceRefresh && cached && nowMs - cached.fetchedAtMs < JWKS_CACHE_TTL_MS) {
    return cached.keys;
  }
  const fetcher = options.fetchJwksFn ?? defaultFetchJwks;
  const res = await fetcher(certsUrl);
  jwksCache.set(certsUrl, { fetchedAtMs: nowMs, keys: res.keys });
  return res.keys;
}

/**
 * Cryptographically verify a Cloudflare Access `cf-access-jwt-assertion` RS256 JWT
 * against `https://<teamDomain>/cdn-cgi/access/certs` JWKS, enforcing `iss`, `aud`,
 * `exp`, and `nbf`.
 */
export async function verifyCfAccessJwt(
  token: string,
  teamDomain: string,
  expectedAud: string,
  env: ControlWorkerEnv,
  options: EdgeAccessVerifierOptions = {},
): Promise<{ ok: true; sub?: string; email?: string } | { ok: false; reason: string }> {
  const parts = token.trim().split(".");
  if (parts.length !== 3) {
    return { ok: false, reason: "malformed JWT structure" };
  }
  const [headerB64, payloadB64, sigB64] = parts;
  const headerBytes = decodeBase64Url(headerB64);
  const payloadBytes = decodeBase64Url(payloadB64);
  const sigBytes = decodeBase64Url(sigB64);
  if (!headerBytes || !payloadBytes || !sigBytes || sigBytes.byteLength === 0) {
    return { ok: false, reason: "invalid JWT base64url encoding" };
  }

  let header: { alg?: unknown; kid?: unknown };
  let payload: { iss?: unknown; aud?: unknown; exp?: unknown; nbf?: unknown; sub?: unknown; email?: unknown };
  try {
    header = JSON.parse(new TextDecoder().decode(headerBytes)) as typeof header;
    payload = JSON.parse(new TextDecoder().decode(payloadBytes)) as typeof payload;
  } catch {
    return { ok: false, reason: "invalid JWT JSON" };
  }

  if (header.alg !== "RS256" || typeof header.kid !== "string" || !header.kid.trim()) {
    return { ok: false, reason: "unsupported JWT alg or missing kid" };
  }

  const normalizedIss = typeof payload.iss === "string" ? payload.iss.replace(/\/+$/, "") : "";
  const expectedIss = `https://${teamDomain}`;
  const issMatches = teamDomain.endsWith(".cloudflareaccess.com")
    ? normalizedIss === expectedIss
    : normalizedIss === expectedIss ||
      /^https:\/\/[a-z0-9][a-z0-9-]*\.cloudflareaccess\.com$/.test(normalizedIss);
  if (!issMatches) {
    return { ok: false, reason: "JWT iss mismatch" };
  }

  const audMatches = Array.isArray(payload.aud)
    ? payload.aud.some((entry) => typeof entry === "string" && entry === expectedAud)
    : typeof payload.aud === "string" && payload.aud === expectedAud;
  if (!audMatches) {
    return { ok: false, reason: "JWT aud mismatch" };
  }

  const nowSec = options.nowSecFn ? options.nowSecFn() : Math.floor(Date.now() / 1000);
  if (typeof payload.exp !== "number" || !Number.isFinite(payload.exp) || nowSec >= payload.exp) {
    return { ok: false, reason: "JWT expired or missing exp" };
  }
  if (payload.nbf !== undefined) {
    if (typeof payload.nbf !== "number" || !Number.isFinite(payload.nbf) || nowSec < payload.nbf) {
      return { ok: false, reason: "JWT not yet valid (nbf)" };
    }
  }

  let keys: CfAccessJwk[];
  try {
    keys = await resolveJwksKeys(teamDomain, env, false, options);
  } catch (err) {
    return {
      ok: false,
      reason: `unable to load Access JWKS: ${err instanceof Error ? err.message : String(err)}`,
    };
  }
  let jwk = keys.find((k) => k.kid === header.kid && k.kty === "RSA");
  if (!jwk && !env.CF_ACCESS_JWKS_JSON) {
    try {
      keys = await resolveJwksKeys(teamDomain, env, true, options);
      jwk = keys.find((k) => k.kid === header.kid && k.kty === "RSA");
    } catch {
      // fall through to missing key refusal
    }
  }
  if (!jwk) {
    return { ok: false, reason: `no matching RSA JWK for kid ${header.kid}` };
  }

  try {
    const key = await crypto.subtle.importKey(
      "jwk",
      jwk,
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
      false,
      ["verify"],
    );
    const signingInput = new TextEncoder().encode(`${headerB64}.${payloadB64}`);
    const valid = await crypto.subtle.verify(
      "RSASSA-PKCS1-v1_5",
      key,
      sigBytes as BufferSource,
      signingInput,
    );
    if (!valid) {
      return { ok: false, reason: "JWT RS256 signature verification failed" };
    }
  } catch {
    return { ok: false, reason: "JWT cryptographic verification error" };
  }

  return {
    ok: true,
    sub: typeof payload.sub === "string" ? payload.sub : undefined,
    email:
      typeof payload.email === "string" && payload.email.trim().length > 0
        ? payload.email.trim().toLowerCase()
        : undefined,
  };
}

function extractCookieValue(cookieHeader: string | null, name: string): string {
  if (!cookieHeader) return "";
  for (const part of cookieHeader.split(";")) {
    const trimmed = part.trim();
    const eq = trimmed.indexOf("=");
    if (eq <= 0) continue;
    if (trimmed.slice(0, eq).trim() === name) {
      return trimmed.slice(eq + 1).trim();
    }
  }
  return "";
}

async function verifyEdgeAccessWithIdentity(
  request: Request,
  env: ControlWorkerEnv,
  path: string,
  options: EdgeAccessVerifierOptions = {},
): Promise<{ denied: Response; cfEmail: null } | { denied: null; cfEmail: string | null }> {
  if (request.method === "GET" && path === "/api/v1/health") return { denied: null, cfEmail: null };
  // GitHub webhooks authenticate via constant-time HMAC-SHA256 `X-Hub-Signature-256`
  // inside ControlDO and cannot carry Cloudflare Access headers.
  if (request.method === "POST" && path === "/api/v1/webhooks/github") {
    return { denied: null, cfEmail: null };
  }

  // Fail closed by default: only explicit REQUIRE_CF_ACCESS="false" opts out (tests only).
  if ((env.REQUIRE_CF_ACCESS ?? "true").trim().toLowerCase() === "false") {
    return { denied: null, cfEmail: null };
  }

  const expectedId = (env.CF_ACCESS_SERVICE_CLIENT_ID ?? "").trim();
  const expectedSecret = (env.CF_ACCESS_SERVICE_CLIENT_SECRET ?? "").trim();
  const partialServiceToken = Boolean(expectedId) !== Boolean(expectedSecret);
  const hasServiceToken = Boolean(expectedId && expectedSecret);

  const rawDomain = (env.CF_ACCESS_TEAM_DOMAIN ?? "").trim();
  const expectedAud = (env.CF_ACCESS_AUD ?? "").trim();
  const teamDomain = rawDomain ? normalizeTeamDomain(rawDomain) : null;
  const partialJwtConfig = Boolean(rawDomain) !== Boolean(expectedAud) || (Boolean(rawDomain) && !teamDomain);
  const hasJwtConfig = Boolean(teamDomain && expectedAud);

  if (partialServiceToken || partialJwtConfig || (!hasServiceToken && !hasJwtConfig)) {
    return {
      denied: new Response(
        JSON.stringify({
          code: "cf_access_misconfigured",
          message:
            "Cloudflare Access edge verification is required but neither a complete service token pair " +
            "(CF_ACCESS_SERVICE_CLIENT_ID + CF_ACCESS_SERVICE_CLIENT_SECRET) nor a complete JWT verifier " +
            "(CF_ACCESS_TEAM_DOMAIN + CF_ACCESS_AUD) is configured",
        }),
        { status: 503, headers: { "content-type": "application/json" } },
      ),
      cfEmail: null,
    };
  }

  // 1. Check cryptographic RS256 Cloudflare Access JWT first when configured
  //    (header `cf-access-jwt-assertion` or browser cookie `CF_Authorization`).
  const jwt =
    request.headers.get("cf-access-jwt-assertion")?.trim() ||
    extractCookieValue(request.headers.get("cookie"), "CF_Authorization");
  if (hasJwtConfig && jwt) {
    const verdict = await verifyCfAccessJwt(jwt, teamDomain!, expectedAud, env, options);
    if (verdict.ok) {
      return { denied: null, cfEmail: verdict.email ?? null };
    }
    return {
      denied: new Response(
        JSON.stringify({
          code: "cf_access_jwt_invalid",
          message: `Cloudflare Access JWT rejected: ${verdict.reason}`,
        }),
        { status: 401, headers: { "content-type": "application/json" } },
      ),
      cfEmail: null,
    };
  }

  // 2. Check Service Token headers when configured and supplied directly.
  const gotId = request.headers.get("cf-access-client-id") ?? "";
  const gotSecret = request.headers.get("cf-access-client-secret") ?? "";
  if (hasServiceToken && (gotId || gotSecret)) {
    if (constantTimeEqual(gotId, expectedId) && constantTimeEqual(gotSecret, expectedSecret)) {
      return { denied: null, cfEmail: null };
    }
    return {
      denied: new Response(
        JSON.stringify({
          code: "cf_access_denied",
          message: "invalid Cloudflare Access service token",
        }),
        { status: 403, headers: { "content-type": "application/json" } },
      ),
      cfEmail: null,
    };
  }

  return {
    denied: new Response(
      JSON.stringify({
        code: "cf_access_required",
        message: "missing Cloudflare Access credentials",
      }),
      { status: 401, headers: { "content-type": "application/json" } },
    ),
    cfEmail: null,
  };
}

export async function verifyEdgeAccess(
  request: Request,
  env: ControlWorkerEnv,
  path: string,
  options: EdgeAccessVerifierOptions = {},
): Promise<Response | null> {
  const res = await verifyEdgeAccessWithIdentity(request, env, path, options);
  return res.denied;
}

async function computeStrongEtag(content: string): Promise<string> {
  const bytes = new TextEncoder().encode(content);
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  let hex = "";
  for (let i = 0; i < digest.length; i += 1) {
    hex += digest[i].toString(16).padStart(2, "0");
  }
  return `"${hex}"`;
}

function ifNoneMatchMatches(header: string | null, etag: string): boolean {
  if (!header) return false;
  const trimmed = header.trim();
  if (trimmed === "*") return true;
  for (const part of trimmed.split(",")) {
    const candidate = part.trim().replace(/^W\//i, "");
    if (candidate === etag) return true;
  }
  return false;
}

async function serveStaticCockpitAsset(
  request: Request,
  path: string,
  assets: BundledWebAssets,
): Promise<Response> {
  const baseHeaders: Record<string, string> = {
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "x-frame-options": "DENY",
  };
  const ifNoneMatch = request.headers.get("if-none-match");

  if (path === "/" || path === "/index.html") {
    if (!assets.indexHtml) {
      return new Response(
        JSON.stringify({
          code: "ui_not_bundled",
          message: "Cockpit UI assets were not bundled into this Worker",
        }),
        { status: 404, headers: { "content-type": "application/json", ...baseHeaders } },
      );
    }
    const etag = await computeStrongEtag(assets.indexHtml);
    const headers: Record<string, string> = {
      ...baseHeaders,
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store",
      "content-security-policy": COCKPIT_CSP,
      etag,
    };
    if (ifNoneMatchMatches(ifNoneMatch, etag)) {
      return new Response(null, { status: 304, headers });
    }
    return new Response(assets.indexHtml, { status: 200, headers });
  }
  if (path === "/assets/app.js") {
    if (!assets.appJs) {
      return new Response(
        JSON.stringify({ code: "not_found", message: "Cockpit JS bundle not present" }),
        { status: 404, headers: { "content-type": "application/json", ...baseHeaders } },
      );
    }
    const etag = await computeStrongEtag(assets.appJs);
    const headers: Record<string, string> = {
      ...baseHeaders,
      "content-type": "application/javascript; charset=utf-8",
      "cache-control": "public, no-cache",
      etag,
    };
    if (ifNoneMatchMatches(ifNoneMatch, etag)) {
      return new Response(null, { status: 304, headers });
    }
    return new Response(assets.appJs, { status: 200, headers });
  }
  if (path === "/assets/app.css") {
    if (!assets.appCss) {
      return new Response(
        JSON.stringify({ code: "not_found", message: "Cockpit CSS bundle not present" }),
        { status: 404, headers: { "content-type": "application/json", ...baseHeaders } },
      );
    }
    const etag = await computeStrongEtag(assets.appCss);
    const headers: Record<string, string> = {
      ...baseHeaders,
      "content-type": "text/css; charset=utf-8",
      "cache-control": "public, no-cache",
      etag,
    };
    if (ifNoneMatchMatches(ifNoneMatch, etag)) {
      return new Response(null, { status: 304, headers });
    }
    return new Response(assets.appCss, { status: 200, headers });
  }
  return new Response(JSON.stringify({ code: "not_found", message: `unknown UI path ${path}` }), {
    status: 404,
    headers: { "content-type": "application/json", ...baseHeaders },
  });
}

export function createControlWorkerFetchHandler(
  resolveStub: (env: ControlWorkerEnv) => DurableObjectStubLike,
  options: EdgeAccessVerifierOptions = {},
): (request: Request, env: ControlWorkerEnv) => Promise<Response> {
  return async (request: Request, env: ControlWorkerEnv): Promise<Response> => {
    const url = new URL(request.url);
    const path = url.pathname;

    const isInternalWs =
      path === "/internal/node-ws" ||
      path === "/internal/effects-ws" ||
      path === "/internal/gateway-ws";
    const isApi = path.startsWith("/api/v1/");
    const isContent = path.startsWith("/content/v1/") || path.startsWith("/objects/");
    const isUiRoute =
      request.method === "GET" &&
      (path === "/" ||
        path === "/index.html" ||
        path === "/assets/app.js" ||
        path === "/assets/app.css");

    if (!isApi && !isInternalWs && !isContent && !isUiRoute) {
      return new Response(
        JSON.stringify({ code: "not_found", message: `unknown control path ${path}` }),
        { status: 404, headers: { "content-type": "application/json" } },
      );
    }

    const access = await verifyEdgeAccessWithIdentity(request, env, path, options);
    if (access.denied) return access.denied;

    // Serve static Cockpit UI assets directly from Worker edge with ZERO DO wakeups.
    if (isUiRoute) {
      return serveStaticCockpitAsset(request, path, options.webAssets ?? BUNDLED_WEB_ASSETS);
    }

    if (path === "/api/v1/events/ws") {
      if (
        url.searchParams.has("token") ||
        url.searchParams.has("authorization") ||
        url.searchParams.has("bearer")
      ) {
        return new Response(
          JSON.stringify({
            code: "query_token_forbidden",
            message: "bearer tokens must be sent in the initial WebSocket auth frame, never in query params",
          }),
          { status: 400, headers: { "content-type": "application/json" } },
        );
      }
      if (request.headers.get("upgrade")?.toLowerCase() !== "websocket") {
        return new Response(
          JSON.stringify({ code: "upgrade_required", message: "expected WebSocket upgrade" }),
          { status: 426, headers: { "content-type": "application/json" } },
        );
      }
    }

    if (isInternalWs && request.headers.get("upgrade")?.toLowerCase() !== "websocket") {
      return new Response(
        JSON.stringify({ code: "upgrade_required", message: "expected WebSocket upgrade" }),
        { status: 426, headers: { "content-type": "application/json" } },
      );
    }

    // Always strip any externally supplied internal edge-owner headers before forwarding to ControlDO.
    const fwdHeaders = new Headers(request.headers);
    fwdHeaders.delete(EDGE_CF_OWNER_EMAIL_HEADER);
    fwdHeaders.delete(EDGE_CF_OWNER_TS_HEADER);
    fwdHeaders.delete(EDGE_CF_OWNER_SIG_HEADER);
    if (access.cfEmail && env.KATA_CF_ACCESS_OWNER_EMAILS && env.KATA_CONTROL_SIGNING_KEY_HEX) {
      const owners = parseCfAccessOwnerEmails(env.KATA_CF_ACCESS_OWNER_EMAILS);
      if (owners.includes(access.cfEmail)) {
        const nowMs = options.nowSecFn ? options.nowSecFn() * 1000 : Date.now();
        const signed = await signEdgeCfOwnerHeaders(
          env.KATA_CONTROL_SIGNING_KEY_HEX,
          access.cfEmail,
          nowMs,
        );
        for (const [k, v] of Object.entries(signed)) {
          fwdHeaders.set(k, v);
        }
      }
    }
    const forwardedRequest = new Request(request, { headers: fwdHeaders });

    const stub = resolveStub(env);
    return stub.fetch(forwardedRequest);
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
