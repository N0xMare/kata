/**
 * `ControlDO` — Cloudflare Durable Object SQLite control plane powered by the
 * compiled sans-IO Rust `kata-control-wasm` (`wasm32-wasip1`) engine (ADR 0009 Part 2).
 *
 * - Runs `control-core`'s canonical DDL (`CONTROL_DO_SCHEMA_VERSION = 1`) on DO SQLite.
 * - Routes EVERY auth, node handshake, lease expiry, tunnel handshake, placement,
 *   escrow, approval, steering, and comparison decision through Rust WASM.
 * - Uses Durable Object WebSocket Hibernation (`ctx.acceptWebSocket(ws, ["kind:..."])`
 *   + `ws.serializeAttachment` / `ws.deserializeAttachment`) so live node/effects/gateway
 *   sessions survive hibernation across DO restarts with zero reliance on ephemeral Maps.
 * - Wraps multi-statement SQLite mutations in `transactionSync` (or `BEGIN IMMEDIATE`).
 * - Uses DO `alarm()` for deterministic lease-expiry sweeps via Rust WASM.
 */

import { dispatchControlCore } from "./wasm-bridge.ts";

export const CONTROL_DO_SCHEMA_VERSION = 1;
export const CONTROL_DO_SINGLETON_NAME = `control-v${CONTROL_DO_SCHEMA_VERSION}`;
export const CONTROL_VERSION = "0.0.2-edge";
const MIN_COMPARE_EXECUTIONS = 2;
const MAX_COMPARE_EXECUTIONS = 8;

export type SqlValue = string | number | null | Uint8Array;
export type SqlRow = Record<string, SqlValue>;

export interface SqlStorageAdapter {
  exec(sql: string, ...bindings: SqlValue[]): SqlRow[];
  transactionSync?<T>(fn: () => T): T;
}

export interface AlarmScheduler {
  setAlarm(scheduledTimeMs: number): Promise<void> | void;
}

export interface WebSocketLike {
  send(data: string | ArrayBuffer | Uint8Array): void;
  close(code?: number, reason?: string): void;
  serializeAttachment?(attachment: unknown): void;
  deserializeAttachment?(): unknown;
}

export interface WebSocketHostAdapter {
  acceptWebSocket(ws: WebSocketLike, tags?: string[]): void;
  getWebSockets(tag?: string): WebSocketLike[];
}

export interface DurableObjectStateLike {
  storage: {
    sql: {
      exec(query: string, ...bindings: SqlValue[]): { toArray(): SqlRow[] };
    };
    setAlarm(scheduledTimeMs: number): Promise<void> | void;
    transactionSync?<T>(fn: () => T): T;
  };
  acceptWebSocket?(ws: WebSocketLike, tags?: string[]): void;
  getWebSockets?(tag?: string): WebSocketLike[];
}

export interface ControlDOConfig {
  controlSigningKeyHex: string;
  apiVerifyingKeyHex: string;
  expectedRelease: string;
  expectedExecutorTermHex?: string | null;
  leaseTtlMs?: number;
  renewIntervalMs?: number;
  pinnedEffectsPeerPubkeysHex?: string[];
  /** Per-`gateway_id` Ed25519 pubkey bindings (`gateway_id -> 64 hex chars`). */
  pinnedGatewayPeerPubkeysHex?: Record<string, string>;
  nowFn?: () => number;
  rngHexFn?: () => string;
}

export interface ControlDOEnv {
  KATA_CONTROL_SIGNING_KEY_HEX: string;
  KATA_API_VERIFYING_KEY_HEX: string;
  KATA_EXPECTED_RELEASE?: string;
  KATA_EXPECTED_EXECUTOR_TERM_HEX?: string;
  KATA_LEASE_TTL_MS?: string;
  KATA_RENEW_INTERVAL_MS?: string;
  KATA_EFFECTS_PEER_PUBKEYS_HEX?: string;
  KATA_GATEWAY_PEER_PUBKEYS_HEX?: string;
  CONTROL_WASM_MODULE?: WebAssembly.Module;
}

export interface R2PresignInput {
  endpoint: string;
  bucket: string;
  objectKey: string;
  method: "GET" | "PUT";
  accessKeyId: string;
  secretAccessKey: string;
  expiresSeconds: number;
  region?: string;
  nowMs?: number;
}

export interface OpenAttemptRecord {
  attempt_id: string;
  uses_gateway_marks: boolean;
  has_external_effects: boolean;
  frame_written: boolean;
}

type WsKind = "node" | "effects" | "gateway";

interface WsSessionMeta {
  kind: WsKind;
  authenticated: boolean;
  peerId?: string;
  nodeId?: string;
  nodeName?: string;
  gatewayId?: string;
  generation?: string;
  incarnation?: number;
}

interface PendingRpc {
  ws: WebSocketLike;
  resolve: (value: unknown) => void;
  reject: (err: Error) => void;
}

class GateAlreadyResolvedError extends Error {
  constructor(gateId: string) {
    super(`approval gate ${gateId} already resolved`);
  }
}

export function isHex64(value: unknown): value is string {
  return typeof value === "string" && /^[0-9a-fA-F]{64}$/.test(value.trim());
}

function assertHex64(label: string, value: unknown): string {
  if (!isHex64(value)) {
    throw new Error(`Invalid ${label}: expected 64 hex chars (32 bytes)`);
  }
  return value.trim().toLowerCase();
}

/** Validate canonical `gateway_id` matching ADR 0009 §2.2 (`[a-z0-9._-]`, 1..=128). */
export function validateGatewayId(gatewayId: string): string {
  if (
    typeof gatewayId !== "string" ||
    gatewayId.length === 0 ||
    gatewayId.length > 128 ||
    gatewayId.startsWith(".") ||
    gatewayId.endsWith(".") ||
    gatewayId.startsWith("-") ||
    gatewayId.endsWith("-") ||
    gatewayId.includes("..") ||
    !/^[a-z0-9._-]+$/.test(gatewayId)
  ) {
    throw new Error(
      `Invalid KATA_GATEWAY_PEER_PUBKEYS_HEX gateway_id ${JSON.stringify(gatewayId)}: ` +
        "expected canonical [a-z0-9._-] (1..=128, no leading/trailing '.' or '-', no '..')",
    );
  }
  return gatewayId;
}

/**
 * Parse comma-separated `<gateway_id>=<64-hex-pubkey>` entries from
 * `KATA_GATEWAY_PEER_PUBKEYS_HEX` fail-closed (refuses unbound bare keys and duplicates).
 */
export function parsePinnedGatewayPubkeys(raw: string | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (!raw || raw.trim().length === 0) return out;
  for (const part of raw.split(",")) {
    const entry = part.trim();
    if (!entry) continue;
    const eq = entry.indexOf("=");
    if (eq <= 0 || eq !== entry.lastIndexOf("=")) {
      throw new Error(
        `Invalid KATA_GATEWAY_PEER_PUBKEYS_HEX entry ${JSON.stringify(entry)}: expected '<gateway_id>=<64-hex-pubkey>'`,
      );
    }
    const gwId = validateGatewayId(entry.slice(0, eq).trim());
    const pubkey = assertHex64(`KATA_GATEWAY_PEER_PUBKEYS_HEX[${gwId}]`, entry.slice(eq + 1));
    if (Object.prototype.hasOwnProperty.call(out, gwId)) {
      throw new Error(`Duplicate gateway_id '${gwId}' in KATA_GATEWAY_PEER_PUBKEYS_HEX`);
    }
    out[gwId] = pubkey;
  }
  return out;
}

function defaultRngHex32(): string {
  const buf = new Uint8Array(32);
  crypto.getRandomValues(buf);
  return bytesToHex(buf);
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

function encodeRfc3986(value: string): string {
  return encodeURIComponent(value).replace(
    /[!'()*]/g,
    (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`,
  );
}

async function hmacSha256(key: Uint8Array | string, data: string): Promise<Uint8Array> {
  const rawKey = typeof key === "string" ? new TextEncoder().encode(key) : key;
  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    rawKey as BufferSource,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", cryptoKey, new TextEncoder().encode(data));
  return new Uint8Array(sig);
}

/** Validate an R2/S3 bucket name strictly (DNS-safe, no path separators or traversal). */
export function validateR2BucketName(bucket: string): void {
  if (
    typeof bucket !== "string" ||
    bucket.length < 3 ||
    bucket.length > 63 ||
    bucket.includes("..") ||
    !/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/.test(bucket)
  ) {
    throw new Error(`Invalid R2 bucket name: ${JSON.stringify(bucket)}`);
  }
}

/** Validate an R2 object key fail-closed against traversal, leading slashes, NUL, and control chars. */
export function validateR2ObjectKey(objectKey: string): void {
  if (typeof objectKey !== "string" || objectKey.length === 0 || objectKey.length > 1024) {
    throw new Error("Invalid R2 objectKey: must be 1..=1024 chars");
  }
  if (objectKey.startsWith("/") || objectKey.endsWith("/")) {
    throw new Error("Invalid R2 objectKey: leading or trailing '/' is forbidden");
  }
  if (objectKey.includes("\\") || /[\x00-\x1f\x7f]/.test(objectKey)) {
    throw new Error("Invalid R2 objectKey: backslashes and control characters are forbidden");
  }
  const lower = objectKey.toLowerCase();
  if (
    lower.includes("%2e") ||
    lower.includes("%2f") ||
    lower.includes("%5c") ||
    lower.includes("%00")
  ) {
    throw new Error("Invalid R2 objectKey: encoded traversal or separator sequences are forbidden");
  }
  for (const seg of objectKey.split("/")) {
    if (seg === "" || seg === "." || seg === "..") {
      throw new Error(`Invalid R2 objectKey segment '${seg}'`);
    }
  }
}

/**
 * Zero-dependency AWS S3 SigV4 query-string presigner for Cloudflare R2 content
 * plane object transfers (`GET`/`PUT`), runnable identically in Node 26 and `workerd`.
 */
export async function presignR2ObjectUrl(input: R2PresignInput): Promise<string> {
  if (input.method !== "GET" && input.method !== "PUT") {
    throw new Error(`Invalid R2 presign method: ${String(input.method)}`);
  }
  validateR2BucketName(input.bucket);
  validateR2ObjectKey(input.objectKey);
  if (!input.accessKeyId?.trim() || !input.secretAccessKey?.trim()) {
    throw new Error("R2 presign requires non-empty accessKeyId and secretAccessKey");
  }
  if (!Number.isFinite(input.expiresSeconds) || input.expiresSeconds < 1) {
    throw new Error("R2 presign expiresSeconds must be a finite positive number");
  }

  const region = (input.region ?? "auto").trim() || "auto";
  const expires = Math.max(1, Math.min(604_800, Math.trunc(input.expiresSeconds)));
  const now = new Date(input.nowMs ?? Date.now());
  const amzDate = now.toISOString().replace(/[-:]/g, "").replace(/\.\d{3}Z$/, "Z");
  const dateStamp = amzDate.slice(0, 8);
  const credentialScope = `${dateStamp}/${region}/s3/aws4_request`;

  const base = new URL(input.endpoint);
  if (base.protocol !== "https:" && base.protocol !== "http:") {
    throw new Error(`Invalid R2 endpoint protocol: ${base.protocol}`);
  }
  const keyPath = input.objectKey.split("/").map(encodeRfc3986).join("/");
  const canonicalUri = `/${encodeRfc3986(input.bucket)}/${keyPath}`;

  const queryParams: Array<[string, string]> = [
    ["X-Amz-Algorithm", "AWS4-HMAC-SHA256"],
    ["X-Amz-Credential", `${input.accessKeyId}/${credentialScope}`],
    ["X-Amz-Date", amzDate],
    ["X-Amz-Expires", String(expires)],
    ["X-Amz-SignedHeaders", "host"],
  ];
  queryParams.sort((a, b) => a[0].localeCompare(b[0]));
  const canonicalQuery = queryParams
    .map(([k, v]) => `${encodeRfc3986(k)}=${encodeRfc3986(v)}`)
    .join("&");

  const canonicalRequest = [
    input.method,
    canonicalUri,
    canonicalQuery,
    `host:${base.host}\n`,
    "host",
    "UNSIGNED-PAYLOAD",
  ].join("\n");

  const hashBuf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(canonicalRequest));
  const stringToSign = [
    "AWS4-HMAC-SHA256",
    amzDate,
    credentialScope,
    bytesToHex(new Uint8Array(hashBuf)),
  ].join("\n");

  const kDate = await hmacSha256(`AWS4${input.secretAccessKey}`, dateStamp);
  const kRegion = await hmacSha256(kDate, region);
  const kService = await hmacSha256(kRegion, "s3");
  const kSigning = await hmacSha256(kService, "aws4_request");
  const signature = bytesToHex(await hmacSha256(kSigning, stringToSign));

  return `${base.origin}${canonicalUri}?${canonicalQuery}&X-Amz-Signature=${signature}`;
}

function parseCsvList(raw: string | undefined): string[] {
  if (!raw) return [];
  return raw
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

function makeId(prefix: string, nowMs: number, rngHex: string): string {
  return `${prefix}-${nowMs.toString(36)}-${rngHex.slice(0, 12)}`;
}

async function parseJsonObject(
  request: Request,
  allowEmpty = false,
): Promise<{ ok: true; body: Record<string, unknown> } | { ok: false; response: Response }> {
  let rawText: string;
  try {
    rawText = await request.text();
  } catch {
    return {
      ok: false,
      response: jsonResponse({ code: "invalid_json", message: "failed to read request body" }, 400),
    };
  }
  if (rawText.trim().length === 0) {
    if (allowEmpty) {
      return { ok: true, body: {} };
    }
    return {
      ok: false,
      response: jsonResponse({ code: "invalid_json", message: "request body must be JSON object" }, 400),
    };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    return {
      ok: false,
      response: jsonResponse({ code: "invalid_json", message: "request body must be valid JSON" }, 400),
    };
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return {
      ok: false,
      response: jsonResponse({ code: "invalid_json", message: "request body must be a JSON object" }, 400),
    };
  }
  return { ok: true, body: parsed as Record<string, unknown> };
}

export class ControlDOEngine {
  readonly sql: SqlStorageAdapter;
  readonly wasmModule: WebAssembly.Module;
  readonly config: ControlDOConfig;
  readonly alarmScheduler: AlarmScheduler | null;
  readonly wsHost: WebSocketHostAdapter | null;

  private readonly nowFn: () => number;
  private readonly rngHexFn: () => string;
  private readonly socketMeta = new WeakMap<WebSocketLike, WsSessionMeta>();
  // Used ONLY when `wsHost === null` (non-hibernating test mode without DO WebSocket host).
  private readonly fallbackSockets = new Set<WebSocketLike>();
  private readonly pendingCompiles = new Map<string, PendingRpc>();
  private readonly pendingEffectsRpc = new Map<string, PendingRpc>();
  private readonly pendingGatewayHttp = new Map<string, PendingRpc>();
  private txDepth = 0;

  constructor(
    sql: SqlStorageAdapter,
    wasmModule: WebAssembly.Module,
    config: ControlDOConfig,
    alarmScheduler: AlarmScheduler | null = null,
    wsHost: WebSocketHostAdapter | null = null,
  ) {
    const validatedSigningKey = assertHex64(
      "KATA_CONTROL_SIGNING_KEY_HEX",
      config.controlSigningKeyHex,
    );
    const validatedApiKey = assertHex64("KATA_API_VERIFYING_KEY_HEX", config.apiVerifyingKeyHex);
    const pinnedEffects = (config.pinnedEffectsPeerPubkeysHex ?? []).map((k) =>
      assertHex64("KATA_EFFECTS_PEER_PUBKEYS_HEX", k),
    );
    const pinnedGateways: Record<string, string> = {};
    for (const [rawGwId, rawPub] of Object.entries(config.pinnedGatewayPeerPubkeysHex ?? {})) {
      const gwId = validateGatewayId(rawGwId);
      pinnedGateways[gwId] = assertHex64(`KATA_GATEWAY_PEER_PUBKEYS_HEX[${gwId}]`, rawPub);
    }
    if (
      config.leaseTtlMs !== undefined &&
      (!Number.isFinite(config.leaseTtlMs) || config.leaseTtlMs < 1)
    ) {
      throw new Error(`Invalid KATA_LEASE_TTL_MS: ${String(config.leaseTtlMs)}`);
    }
    if (
      config.renewIntervalMs !== undefined &&
      (!Number.isFinite(config.renewIntervalMs) || config.renewIntervalMs < 1)
    ) {
      throw new Error(`Invalid KATA_RENEW_INTERVAL_MS: ${String(config.renewIntervalMs)}`);
    }

    this.sql = sql;
    this.wasmModule = wasmModule;
    this.config = {
      ...config,
      controlSigningKeyHex: validatedSigningKey,
      apiVerifyingKeyHex: validatedApiKey,
      pinnedEffectsPeerPubkeysHex: pinnedEffects,
      pinnedGatewayPeerPubkeysHex: pinnedGateways,
    };
    this.alarmScheduler = alarmScheduler;
    this.wsHost = wsHost;
    this.nowFn = config.nowFn ?? (() => Date.now());
    this.rngHexFn = config.rngHexFn ?? defaultRngHex32;
    this.initSchema();
  }

  private wasm<T = Record<string, unknown>>(cmd: Record<string, unknown>): T {
    return dispatchControlCore<T>(this.wasmModule, cmd);
  }

  private inTransaction<T>(fn: () => T): T {
    if (typeof this.sql.transactionSync === "function") {
      return this.sql.transactionSync(fn);
    }
    if (this.txDepth > 0) {
      return fn();
    }
    this.txDepth += 1;
    this.sql.exec("BEGIN IMMEDIATE");
    try {
      const result = fn();
      this.sql.exec("COMMIT");
      return result;
    } catch (err) {
      try {
        this.sql.exec("ROLLBACK");
      } catch {
        // preserve original error
      }
      throw err;
    } finally {
      this.txDepth -= 1;
    }
  }

  private initSchema(): void {
    const schemaResp = this.wasm<{
      kind: string;
      schema_version: number;
      singleton_name: string;
      statements: string[];
    }>({ op: "get_schema" });

    if (schemaResp.kind !== "schema") {
      throw new Error(`unexpected get_schema response: ${JSON.stringify(schemaResp)}`);
    }

    const existingTables = new Set(
      this.sql
        .exec("SELECT name FROM sqlite_master WHERE type = 'table'")
        .map((r) => String(r.name ?? "")),
    );
    if (existingTables.has("control_schema")) {
      const rows = this.sql.exec("SELECT schema_version FROM control_schema WHERE id = 1");
      const found = rows.length > 0 ? Number(rows[0].schema_version) : null;
      if (found !== schemaResp.schema_version) {
        throw new Error(
          `unsupported ControlDO schema_version=${String(found)} (expected ${schemaResp.schema_version}); ` +
            `address a fresh empty Durable Object singleton ("${schemaResp.singleton_name}")`,
        );
      }
    } else if (existingTables.has("executions") || existingTables.has("nodes")) {
      throw new Error(
        `legacy unversioned ControlDO SQLite schema refused (expected schema_version=${schemaResp.schema_version})`,
      );
    }

    this.inTransaction(() => {
      for (const stmt of schemaResp.statements) {
        this.sql.exec(stmt);
      }
      this.sql.exec(
        "INSERT OR IGNORE INTO control_schema (id, schema_version) VALUES (1, ?)",
        schemaResp.schema_version,
      );
      this.sql.exec(
        "INSERT OR IGNORE INTO control_meta (id, control_generation, control_incarnation, admission_seq) VALUES (1, 1, 1, 0)",
      );
    });
  }

  private getControlMeta(): { generation: number; incarnation: number; admissionSeq: number } {
    const row = this.sql.exec(
      "SELECT control_generation, control_incarnation, admission_seq FROM control_meta WHERE id = 1",
    )[0];
    return {
      generation: Number(row?.control_generation ?? 1),
      incarnation: Number(row?.control_incarnation ?? 1),
      admissionSeq: Number(row?.admission_seq ?? 0),
    };
  }

  private recordAudit(
    nowMs: number,
    principal: string,
    scope: string,
    method: string,
    route: string,
    decision: string,
    targetId: string | null,
    detail: string,
  ): void {
    this.sql.exec(
      `INSERT INTO api_audit_log (recorded_at_ms, principal, scope, method, route, decision, target_id, detail)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      nowMs,
      principal,
      scope,
      method.toUpperCase(),
      route,
      decision,
      targetId,
      detail,
    );
  }

  private authorize(
    request: Request,
    path: string,
    nowMs: number,
    targetRepo: string | null = null,
    targetWorkflow: string | null = null,
  ):
    | {
        ok: true;
        principal: string;
        scope: string;
        normalizedRoute: string;
        spendCapMicros: number | null;
      }
    | { ok: false; response: Response } {
    const bearer = request.headers.get("authorization") ?? "";
    const resp = this.wasm<{
      kind: string;
      decision: "allow" | "deny";
      principal?: string;
      scope?: string;
      normalized_route: string;
      spend_cap_micros?: number | null;
      status_code?: number;
      code?: string;
      reason?: string;
      held_scope?: string;
    }>({
      op: "authorize_request",
      verifying_key_hex: this.config.apiVerifyingKeyHex,
      bearer_token: bearer,
      method: request.method,
      path,
      now_ms: nowMs,
      ...(targetRepo !== null ? { target_repo: targetRepo } : {}),
      ...(targetWorkflow !== null ? { target_workflow: targetWorkflow } : {}),
    });

    if (resp.decision === "allow") {
      return {
        ok: true,
        principal: resp.principal ?? "unknown",
        scope: resp.scope ?? "viewer",
        normalizedRoute: resp.normalized_route,
        spendCapMicros: resp.spend_cap_micros ?? null,
      };
    }

    this.recordAudit(
      nowMs,
      resp.principal ?? "anonymous",
      resp.held_scope ?? "none",
      request.method,
      resp.normalized_route,
      "deny",
      null,
      `${resp.code ?? "denied"}: ${resp.reason ?? ""}`,
    );
    return {
      ok: false,
      response: jsonResponse(
        { code: resp.code ?? "unauthorized", message: resp.reason ?? "access denied" },
        resp.status_code ?? 401,
      ),
    };
  }

  private getMeta(ws: WebSocketLike): WsSessionMeta | null {
    const inMem = this.socketMeta.get(ws);
    if (inMem) return inMem;
    if (typeof ws.deserializeAttachment === "function") {
      const att = ws.deserializeAttachment();
      if (att && typeof att === "object" && "kind" in att) {
        const meta = att as WsSessionMeta;
        this.socketMeta.set(ws, meta);
        return meta;
      }
    }
    return null;
  }

  private setMeta(ws: WebSocketLike, meta: WsSessionMeta): void {
    this.socketMeta.set(ws, meta);
    if (typeof ws.serializeAttachment === "function") {
      ws.serializeAttachment(meta);
    }
  }

  private listSocketsByKind(kind: WsKind): WebSocketLike[] {
    if (this.wsHost) {
      return this.wsHost.getWebSockets(`kind:${kind}`);
    }
    const out: WebSocketLike[] = [];
    for (const ws of this.fallbackSockets) {
      if (this.getMeta(ws)?.kind === kind) out.push(ws);
    }
    return out;
  }

  private sessionIdForMeta(kind: WsKind, meta: WsSessionMeta): string | null {
    if (kind === "node") return meta.nodeId ?? null;
    if (kind === "effects") return meta.peerId ?? null;
    return meta.gatewayId ?? null;
  }

  /**
   * Reconstruct all live authenticated sockets of `kind` directly from the DO's
   * hibernatable WebSocket registry (`ctx.getWebSockets("kind:...")`) + attachments.
   */
  private listAuthenticatedSessions(
    kind: WsKind,
  ): Array<{ id: string; ws: WebSocketLike; meta: WsSessionMeta }> {
    const out: Array<{ id: string; ws: WebSocketLike; meta: WsSessionMeta }> = [];
    for (const ws of this.listSocketsByKind(kind)) {
      const meta = this.getMeta(ws);
      if (!meta || meta.kind !== kind || !meta.authenticated) continue;
      const id = this.sessionIdForMeta(kind, meta);
      if (id) out.push({ id, ws, meta });
    }
    return out;
  }

  private findAuthenticatedSocket(
    kind: WsKind,
    id?: string,
  ): { id: string; ws: WebSocketLike; meta: WsSessionMeta } | null {
    const sessions = this.listAuthenticatedSessions(kind);
    if (!id) {
      return sessions.length > 0 ? sessions[0] : null;
    }
    for (const s of sessions) {
      if (s.id === id) return s;
    }
    return null;
  }

  private rejectPendingForSocket(ws: WebSocketLike, reason: string): void {
    for (const map of [this.pendingCompiles, this.pendingEffectsRpc, this.pendingGatewayHttp]) {
      for (const [key, entry] of Array.from(map.entries())) {
        if (entry.ws === ws) {
          map.delete(key);
          entry.reject(new Error(reason));
        }
      }
    }
  }

  /** Register a newly upgraded Hibernatable WebSocket for `/internal/{node,effects,gateway}-ws`. */
  acceptInternalWebSocket(kind: WsKind, ws: WebSocketLike): void {
    const meta: WsSessionMeta = { kind, authenticated: false };
    this.setMeta(ws, meta);
    if (this.wsHost) {
      this.wsHost.acceptWebSocket(ws, [`kind:${kind}`]);
    } else {
      this.fallbackSockets.add(ws);
    }
  }

  /** Handle one incoming WebSocket message (called from DO `webSocketMessage` after hibernation wake). */
  async handleWebSocketMessage(ws: WebSocketLike, rawMessage: string | ArrayBuffer): Promise<void> {
    const text =
      typeof rawMessage === "string"
        ? rawMessage
        : new TextDecoder().decode(new Uint8Array(rawMessage));
    const meta = this.getMeta(ws);
    if (!meta) {
      ws.close(1008, "untracked websocket");
      return;
    }

    let parsed: Record<string, unknown>;
    try {
      const decoded = JSON.parse(text);
      if (!decoded || typeof decoded !== "object" || Array.isArray(decoded)) {
        ws.close(1008, "invalid JSON frame");
        return;
      }
      parsed = decoded as Record<string, unknown>;
    } catch {
      ws.close(1008, "invalid JSON frame");
      return;
    }

    const nowMs = this.nowFn();
    if (meta.kind === "node") {
      await this.handleNodeMessage(ws, meta, parsed, text, nowMs);
    } else {
      this.handleTunnelMessage(ws, meta, parsed, nowMs);
    }
  }

  handleWebSocketClose(ws: WebSocketLike): void {
    this.fallbackSockets.delete(ws);
    this.rejectPendingForSocket(ws, "websocket closed before response");
  }

  private loadOpenAttempts(nodeId: string): OpenAttemptRecord[] {
    const rows = this.sql.exec(
      "SELECT open_attempts_json FROM node_leases WHERE node_id = ?",
      nodeId,
    );
    if (rows.length === 0 || !rows[0].open_attempts_json) return [];
    try {
      const parsed = JSON.parse(String(rows[0].open_attempts_json));
      return Array.isArray(parsed) ? (parsed as OpenAttemptRecord[]) : [];
    } catch {
      return [];
    }
  }

  private saveOpenAttempts(nodeId: string, attempts: OpenAttemptRecord[]): void {
    this.sql.exec(
      "UPDATE node_leases SET open_attempts_json = ? WHERE node_id = ?",
      JSON.stringify(attempts),
      nodeId,
    );
  }

  /** Track a newly dispatched attempt in `node_leases.open_attempts_json` for lease/Hello settlement. */
  recordAttemptDispatched(nodeId: string, attempt: OpenAttemptRecord): void {
    this.inTransaction(() => {
      const current = this.loadOpenAttempts(nodeId).filter(
        (a) => a.attempt_id !== attempt.attempt_id,
      );
      current.push(attempt);
      this.saveOpenAttempts(nodeId, current);
    });
  }

  /** Remove a settled attempt from `node_leases.open_attempts_json`. */
  recordAttemptSettled(nodeId: string, attemptId: string): void {
    this.inTransaction(() => {
      const current = this.loadOpenAttempts(nodeId).filter((a) => a.attempt_id !== attemptId);
      this.saveOpenAttempts(nodeId, current);
    });
  }

  /** Place and dispatch a stage via Rust WASM, updating execution state and `node_leases.open_attempts_json`. */
  dispatchStage(input: {
    execution_id: string;
    stage_id: string;
    work_kind: "offline_shell" | "egress_shell" | "agent";
    required_isolation: "oci" | "micro_vm";
    requires_build_cache?: boolean;
    required_capabilities?: string[];
    attempt_id?: string;
  }): Record<string, unknown> {
    const nowMs = this.nowFn();
    const exec = this.loadExecutionState(input.execution_id);
    if (!exec) {
      throw new Error(`execution ${input.execution_id} not found`);
    }
    const connectedIds = new Set(this.listAuthenticatedSessions("node").map((s) => s.id));
    const nodeRows = this.sql.exec(
      `SELECT n.node_id, n.node_name, n.slots, n.state, n.isolation_class,
              n.build_cache_available, n.availability, l.lapsed, l.open_attempts_json
       FROM nodes n LEFT JOIN node_leases l ON l.node_id = n.node_id
       ORDER BY n.node_id ASC`,
    );
    const placementNodes = nodeRows.map((r) => {
      let activeAttempts = 0;
      try {
        const parsed = JSON.parse(String(r.open_attempts_json || "[]"));
        if (Array.isArray(parsed)) activeAttempts = parsed.length;
      } catch {
        activeAttempts = 0;
      }
      const nodeId = String(r.node_id);
      return {
        node_id: nodeId,
        node_name: String(r.node_name),
        online: connectedIds.has(nodeId),
        revoked: String(r.state) === "revoked",
        lease_lapsed: r.lapsed === null ? true : Number(r.lapsed) !== 0,
        containment_certified: true,
        isolation_class: String(r.isolation_class || "oci"),
        build_cache_available: Number(r.build_cache_available) !== 0,
        availability: String(r.availability || "always_on"),
        slots: Number(r.slots),
        active_attempts: activeAttempts,
        capabilities: [],
      };
    });

    const attemptId = input.attempt_id ?? makeId("att", nowMs, this.rngHexFn());
    const resp = this.wasm<Record<string, unknown>>({
      op: "dispatch_stage",
      execution: exec,
      placement: {
        stage_id: input.stage_id,
        work_kind: input.work_kind,
        required_isolation: input.required_isolation,
        requires_build_cache: Boolean(input.requires_build_cache),
        required_capabilities: input.required_capabilities ?? [],
      },
      nodes: placementNodes,
      attempt_id: attemptId,
      now_ms: nowMs,
    });

    if (resp.outcome === "dispatched") {
      const chosenNodeId = String(resp.node_id);
      this.inTransaction(() => {
        this.saveExecutionState(
          resp.execution as Record<string, unknown>,
          resp.transition as Record<string, unknown> | undefined,
        );
        const current = this.loadOpenAttempts(chosenNodeId).filter(
          (a) => a.attempt_id !== attemptId,
        );
        current.push({
          attempt_id: attemptId,
          uses_gateway_marks: input.work_kind === "agent",
          has_external_effects: input.work_kind !== "offline_shell",
          frame_written: true,
        });
        this.saveOpenAttempts(chosenNodeId, current);
      });
    }
    return resp;
  }

  private async handleNodeMessage(
    ws: WebSocketLike,
    meta: WsSessionMeta,
    frame: Record<string, unknown>,
    rawText: string,
    nowMs: number,
  ): Promise<void> {
    if (!meta.authenticated) {
      const payload = frame.payload as Record<string, unknown> | undefined;
      const pubkeyHex = String(payload?.node_public_key_hex ?? "").toLowerCase();
      const rows = pubkeyHex
        ? this.sql.exec("SELECT * FROM nodes WHERE LOWER(public_key_hex) = ?", pubkeyHex)
        : [];
      let admittedNode: Record<string, unknown> | null = null;
      let priorOpenAttempts: unknown[] = [];

      if (rows.length > 0) {
        const n = rows[0];
        const leaseRows = this.sql.exec(
          "SELECT lapsed, open_attempts_json, availability, suspend_window_ms FROM node_leases WHERE node_id = ?",
          String(n.node_id),
        );
        const lease = leaseRows[0];
        if (lease?.open_attempts_json) {
          try {
            priorOpenAttempts = JSON.parse(String(lease.open_attempts_json)) as unknown[];
          } catch {
            priorOpenAttempts = [];
          }
        }
        const curGenStr = String(n.generation ?? "0");
        admittedNode = {
          node_id: String(n.node_id),
          node_name: String(n.node_name),
          public_key_hex: String(n.public_key_hex),
          slots: Number(n.slots),
          revoked: String(n.state) === "revoked",
          current_generation: curGenStr,
          current_incarnation: Number(n.incarnation),
          incarnation_lapsed: lease ? Number(lease.lapsed) !== 0 : false,
          ...(lease && curGenStr !== "0"
            ? {
                pinned_availability: String(lease.availability),
                pinned_suspend_window_ms: Number(lease.suspend_window_ms),
              }
            : {}),
        };
      }

      const ctrlMeta = this.getControlMeta();
      const resp = this.wasm<Record<string, unknown>>({
        op: "verify_node_hello",
        hello: rawText,
        ...(admittedNode ? { admitted_node: admittedNode } : {}),
        prior_open_attempts: priorOpenAttempts,
        policy: {
          control_signing_key_hex: this.config.controlSigningKeyHex,
          control_incarnation: ctrlMeta.incarnation,
          control_generation: ctrlMeta.generation,
          expected_release: this.config.expectedRelease,
          ...(this.config.expectedExecutorTermHex
            ? { expected_executor_term_hex: this.config.expectedExecutorTermHex }
            : {}),
          lease_ttl_ms: this.config.leaseTtlMs ?? 20_000,
          renew_interval_ms: this.config.renewIntervalMs ?? 5_000,
          restore_adoption_pending: false,
        },
        rng_hex: this.rngHexFn(),
        now_ms: nowMs,
      });

      if (resp.type === "welcome") {
        const welcome = resp.welcome as { payload: Record<string, unknown>; signature_hex: string };
        const wp = welcome.payload;
        const nodeId = String(wp.node_id);
        const nodeName = String(wp.node_name);
        const gen = String(resp.generation_str ?? wp.generation);
        const inc = Number(wp.incarnation);
        const isResume = Boolean(resp.is_resume);
        const effTtl = Number(resp.effective_lease_ttl_ms);
        const expiresAt = Number(resp.lease_expires_at_ms);
        const avail = String(payload?.availability ?? "always_on");
        const suspendWin = Number(payload?.suspend_window_ms ?? 0);
        const iso = String(payload?.isolation_class ?? "oci");
        const buildCache = payload?.build_cache_available ? 1 : 0;
        const execTerm = String(payload?.executor_term_hex ?? "");

        this.inTransaction(() => {
          this.sql.exec(
            `UPDATE nodes
             SET generation = ?, incarnation = ?, isolation_class = ?, build_cache_available = ?,
                 availability = ?, suspend_window_ms = ?, executor_term_hex = ?
             WHERE node_id = ?`,
            gen,
            inc,
            iso,
            buildCache,
            avail,
            suspendWin,
            execTerm,
            nodeId,
          );
          if (isResume) {
            this.sql.exec(
              `INSERT INTO node_leases (
                 node_id, generation, incarnation, availability, suspend_window_ms,
                 lease_ttl_ms, last_grant_ms, expires_at_ms, lapsed, open_attempts_json
               ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, '[]')
               ON CONFLICT(node_id) DO UPDATE SET
                 generation = excluded.generation,
                 incarnation = excluded.incarnation,
                 availability = excluded.availability,
                 suspend_window_ms = excluded.suspend_window_ms,
                 lease_ttl_ms = excluded.lease_ttl_ms,
                 last_grant_ms = excluded.last_grant_ms,
                 expires_at_ms = excluded.expires_at_ms,
                 lapsed = 0`,
              nodeId,
              gen,
              inc,
              avail,
              suspendWin,
              effTtl,
              nowMs,
              expiresAt,
            );
          } else {
            // Fresh Hello settled all prior open attempts; clear open_attempts_json.
            this.sql.exec(
              `INSERT INTO node_leases (
                 node_id, generation, incarnation, availability, suspend_window_ms,
                 lease_ttl_ms, last_grant_ms, expires_at_ms, lapsed, open_attempts_json
               ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, '[]')
               ON CONFLICT(node_id) DO UPDATE SET
                 generation = excluded.generation,
                 incarnation = excluded.incarnation,
                 availability = excluded.availability,
                 suspend_window_ms = excluded.suspend_window_ms,
                 lease_ttl_ms = excluded.lease_ttl_ms,
                 last_grant_ms = excluded.last_grant_ms,
                 expires_at_ms = excluded.expires_at_ms,
                 lapsed = 0,
                 open_attempts_json = '[]'`,
              nodeId,
              gen,
              inc,
              avail,
              suspendWin,
              effTtl,
              nowMs,
              expiresAt,
            );
          }
        });

        // Close any superseded older socket for the same node_id.
        for (const existing of this.listAuthenticatedSessions("node")) {
          if (existing.id === nodeId && existing.ws !== ws) {
            this.rejectPendingForSocket(existing.ws, "node reconnected on newer socket");
            existing.ws.close(1001, "superseded");
          }
        }

        const nextMeta: WsSessionMeta = {
          kind: "node",
          authenticated: true,
          nodeId,
          nodeName,
          generation: gen,
          incarnation: inc,
        };
        this.setMeta(ws, nextMeta);
        if (this.alarmScheduler) {
          await this.alarmScheduler.setAlarm(expiresAt);
        }
        ws.send(
          typeof resp.welcome_wire_json === "string"
            ? resp.welcome_wire_json
            : JSON.stringify({ type: "welcome", ...welcome }),
        );
      } else {
        ws.send(
          JSON.stringify({
            type: "refuse",
            code: resp.code ?? "invalid_signature",
            reason: resp.reason ?? "handshake refused",
          }),
        );
        ws.close(1008, String(resp.code ?? "refused"));
      }
      return;
    }

    const frameKind = String(frame.frame ?? "");
    if (frameKind === "lease_renew" && meta.nodeId) {
      const seq = Number(frame.seq ?? 0);
      const rows = this.sql.exec(
        `SELECT n.state, l.lease_ttl_ms, l.lapsed
         FROM nodes n LEFT JOIN node_leases l ON l.node_id = n.node_id
         WHERE n.node_id = ?`,
        meta.nodeId,
      );
      if (rows.length === 0 || String(rows[0].state) === "revoked") {
        ws.send(JSON.stringify({ frame: "revoked", reason: "node_revoked" }));
        ws.close(1008, "node_revoked");
        this.handleWebSocketClose(ws);
        return;
      }
      if (rows[0].lapsed === null || Number(rows[0].lapsed) !== 0) {
        ws.send(JSON.stringify({ frame: "revoked", reason: "lease_lapsed" }));
        ws.close(1008, "lease_lapsed");
        this.handleWebSocketClose(ws);
        return;
      }
      const ttl = Number(rows[0].lease_ttl_ms);
      const expiresAt = nowMs + ttl;
      this.sql.exec(
        "UPDATE node_leases SET last_grant_ms = ?, expires_at_ms = ? WHERE node_id = ?",
        nowMs,
        expiresAt,
        meta.nodeId,
      );
      if (this.alarmScheduler) {
        await this.alarmScheduler.setAlarm(expiresAt);
      }
      ws.send(
        JSON.stringify({
          frame: "lease_granted",
          seq,
          lease_ttl_ms: this.config.leaseTtlMs ?? 20_000,
          control_boottime_ns: nowMs * 1_000_000,
        }),
      );
      return;
    }

    if (frameKind === "attempt_settled" && meta.nodeId && typeof frame.attempt_id === "string") {
      this.recordAttemptSettled(meta.nodeId, frame.attempt_id);
      return;
    }

    if (frameKind === "bundle_compiled" && meta.nodeId) {
      const reqId = typeof frame.request_id === "string" ? frame.request_id : "";
      const gotDigest =
        typeof frame.bundle_digest_hex === "string" ? frame.bundle_digest_hex.toLowerCase() : "";
      if (!reqId || !gotDigest) return;

      const reqRows = this.sql.exec(
        "SELECT node_id, bundle_digest_hex, status FROM compile_requests WHERE request_id = ?",
        reqId,
      );
      if (reqRows.length === 0) return;
      const row = reqRows[0];
      // Strictly bind response to both the assigned node AND the original BLAKE3 bundle digest.
      if (
        String(row.status) !== "pending" ||
        String(row.node_id) !== meta.nodeId ||
        String(row.bundle_digest_hex).toLowerCase() !== gotDigest
      ) {
        return;
      }

      const error = frame.error ? String(frame.error) : null;
      const progDigest = frame.program_digest_hex ? String(frame.program_digest_hex) : null;
      const progJson = frame.program_json ? String(frame.program_json) : null;
      this.inTransaction(() => {
        this.sql.exec(
          `UPDATE compile_requests
           SET status = ?, program_digest_hex = ?, program_json = ?, error = ?, completed_at_ms = ?
           WHERE request_id = ? AND node_id = ? AND status = 'pending'`,
          error ? "failed" : "compiled",
          progDigest,
          progJson,
          error,
          nowMs,
          reqId,
          meta.nodeId!,
        );
      });
      const waiter = this.pendingCompiles.get(reqId);
      if (waiter && waiter.ws === ws) {
        this.pendingCompiles.delete(reqId);
        waiter.resolve(frame);
      }
    }
  }

  private handleTunnelMessage(
    ws: WebSocketLike,
    meta: WsSessionMeta,
    frame: Record<string, unknown>,
    nowMs: number,
  ): void {
    if (!meta.authenticated) {
      const resp = this.wasm<Record<string, unknown>>({
        op: "verify_tunnel_hello",
        expected_role: meta.kind,
        hello: frame,
        pinned_peer_public_keys_hex:
          meta.kind === "effects" ? (this.config.pinnedEffectsPeerPubkeysHex ?? []) : [],
        pinned_gateway_public_keys_hex:
          meta.kind === "gateway" ? (this.config.pinnedGatewayPeerPubkeysHex ?? {}) : {},
        control_signing_key_hex: this.config.controlSigningKeyHex,
        rng_hex: this.rngHexFn(),
        now_ms: nowMs,
      });

      if (resp.status === "welcome") {
        const peerId = String(resp.peer_id);
        const gatewayId = resp.gateway_id ? String(resp.gateway_id) : undefined;
        const targetId = meta.kind === "effects" ? peerId : gatewayId;
        if (targetId) {
          for (const existing of this.listAuthenticatedSessions(meta.kind)) {
            if (existing.id === targetId && existing.ws !== ws) {
              this.rejectPendingForSocket(existing.ws, "tunnel reconnected on newer socket");
              existing.ws.close(1001, "superseded");
            }
          }
        }
        const nextMeta: WsSessionMeta = {
          kind: meta.kind,
          authenticated: true,
          peerId,
          gatewayId,
        };
        this.setMeta(ws, nextMeta);
        ws.send(JSON.stringify(resp.welcome));
      } else {
        const refuseFrame =
          (resp.refuse as Record<string, unknown> | undefined) ?? {
            kind: "tunnel_refuse",
            code: "tunnel_refused",
            reason: "tunnel handshake refused",
          };
        ws.send(JSON.stringify(refuseFrame));
        ws.close(1008, String(refuseFrame.code ?? "tunnel_refused"));
      }
      return;
    }

    const kind = String(frame.kind ?? "");
    if (kind === "ping") {
      ws.send(JSON.stringify({ kind: "pong", ts_ms: Number(frame.ts_ms ?? nowMs) }));
      return;
    }
    if (kind === "effects_rpc_response" && meta.kind === "effects") {
      const streamId = String(frame.stream_id ?? "");
      const pending = this.pendingEffectsRpc.get(streamId);
      if (pending && pending.ws === ws) {
        this.pendingEffectsRpc.delete(streamId);
        pending.resolve(frame.envelope);
      }
      return;
    }
    if (kind === "gateway_http_response" && meta.kind === "gateway") {
      const requestId = String(frame.request_id ?? "");
      const pending = this.pendingGatewayHttp.get(requestId);
      if (pending && pending.ws === ws) {
        this.pendingGatewayHttp.delete(requestId);
        pending.resolve(frame);
      }
    }
  }

  /** Offload Starlark compilation over an authenticated `node` WebSocket (hibernation-safe). */
  async offloadCompileBundle(
    nodeId: string,
    sourceFiles: Record<string, string>,
    entryFile: string,
    inputsJson: unknown = {},
  ): Promise<Record<string, unknown>> {
    const found = this.findAuthenticatedSocket("node", nodeId);
    if (!found) {
      throw new Error(`node ${nodeId} is not connected for CompileBundle offload`);
    }
    const nowMs = this.nowFn();
    const requestId = makeId("cmp", nowMs, this.rngHexFn());
    const digestResp = this.wasm<{ kind: string; bundle_digest_hex: string }>({
      op: "compute_bundle_digest",
      source_files: sourceFiles,
      entry_file: entryFile,
    });
    const digestHex = digestResp.bundle_digest_hex;

    this.sql.exec(
      `INSERT INTO compile_requests (request_id, bundle_digest_hex, entry_file, node_id, status, created_at_ms)
       VALUES (?, ?, ?, ?, 'pending', ?)`,
      requestId,
      digestHex,
      entryFile,
      nodeId,
      nowMs,
    );

    const promise = new Promise<Record<string, unknown>>((resolve, reject) => {
      this.pendingCompiles.set(requestId, {
        ws: found.ws,
        resolve: (v) => resolve(v as Record<string, unknown>),
        reject,
      });
    });

    try {
      found.ws.send(
        JSON.stringify({
          frame: "compile_bundle",
          request_id: requestId,
          bundle_digest_hex: digestHex,
          source_files: sourceFiles,
          entry_file: entryFile,
          inputs_json: inputsJson,
        }),
      );
    } catch (err) {
      this.pendingCompiles.delete(requestId);
      throw err;
    }
    return promise;
  }

  /** Send one multiplexed `effects_rpc_request` over `/internal/effects-ws` (hibernation-safe). */
  async invokeEffectsRpc(envelope: unknown, peerId?: string): Promise<unknown> {
    const found = this.findAuthenticatedSocket("effects", peerId);
    if (!found) {
      throw new Error("no authenticated effects tunnel connected");
    }
    const streamId = makeId("efx", this.nowFn(), this.rngHexFn());
    const promise = new Promise<unknown>((resolve, reject) => {
      this.pendingEffectsRpc.set(streamId, { ws: found.ws, resolve, reject });
    });
    try {
      found.ws.send(
        JSON.stringify({
          kind: "effects_rpc_request",
          stream_id: streamId,
          envelope,
        }),
      );
    } catch (err) {
      this.pendingEffectsRpc.delete(streamId);
      throw err;
    }
    return promise;
  }

  /** Send one multiplexed `gateway_http_request` over `/internal/gateway-ws` (hibernation-safe). */
  async invokeGatewayHttp(
    gatewayId: string,
    method: "GET" | "POST" | "DELETE",
    pathAndQuery: string,
    headers: Array<[string, string]> = [],
    bodyB64 = "",
  ): Promise<{
    request_id: string;
    status: number;
    headers: Array<[string, string]>;
    body_b64: string;
  }> {
    const found = this.findAuthenticatedSocket("gateway", gatewayId);
    if (!found) {
      throw new Error(`gateway tunnel ${gatewayId} is not connected`);
    }
    const requestId = makeId("gwh", this.nowFn(), this.rngHexFn());
    const promise = new Promise<{
      request_id: string;
      status: number;
      headers: Array<[string, string]>;
      body_b64: string;
    }>((resolve, reject) => {
      this.pendingGatewayHttp.set(requestId, {
        ws: found.ws,
        resolve: (v) =>
          resolve(
            v as {
              request_id: string;
              status: number;
              headers: Array<[string, string]>;
              body_b64: string;
            },
          ),
        reject,
      });
    });
    try {
      found.ws.send(
        JSON.stringify({
          kind: "gateway_http_request",
          request_id: requestId,
          method,
          path_and_query: pathAndQuery,
          headers,
          body_b64: bodyB64,
        }),
      );
    } catch (err) {
      this.pendingGatewayHttp.delete(requestId);
      throw err;
    }
    return promise;
  }

  /** Run DO `alarm()` lease-expiry sweep via Rust WASM `EvaluateLeaseExpiry` (hibernation-safe). */
  async sweepExpiredLeases(nowMs = this.nowFn()): Promise<{
    expired: Array<{ node_id: string; settled_actions: unknown[] }>;
    next_alarm_at_ms: number | null;
  }> {
    const leaseRows = this.sql.exec("SELECT * FROM node_leases WHERE lapsed = 0");
    const leases = leaseRows.map((r) => ({
      node_id: String(r.node_id),
      generation: String(r.generation ?? "0"),
      incarnation: Number(r.incarnation),
      availability: String(r.availability),
      suspend_window_ms: Number(r.suspend_window_ms),
      expires_at_ms: Number(r.expires_at_ms),
      lapsed: Number(r.lapsed) !== 0,
      open_attempts: JSON.parse(String(r.open_attempts_json || "[]")),
    }));

    const resp = this.wasm<{
      kind: string;
      expired: Array<{ node_id: string; settled_actions: unknown[] }>;
      next_alarm_at_ms?: number | null;
    }>({
      op: "evaluate_lease_expiry",
      now_ms: nowMs,
      leases,
    });

    if (resp.expired.length > 0) {
      this.inTransaction(() => {
        for (const exp of resp.expired) {
          this.sql.exec(
            "UPDATE node_leases SET lapsed = 1, open_attempts_json = '[]' WHERE node_id = ?",
            exp.node_id,
          );
        }
      });
      for (const exp of resp.expired) {
        for (const sess of this.listAuthenticatedSessions("node")) {
          if (sess.id === exp.node_id) {
            this.rejectPendingForSocket(sess.ws, "node lease lapsed");
            sess.ws.close(1001, "lease_lapsed");
            this.fallbackSockets.delete(sess.ws);
          }
        }
      }
    }
    const nextAlarm = resp.next_alarm_at_ms ?? null;
    if (nextAlarm !== null && this.alarmScheduler) {
      await this.alarmScheduler.setAlarm(nextAlarm);
    }
    return { expired: resp.expired, next_alarm_at_ms: nextAlarm };
  }

  private loadExecutionState(execId: string): Record<string, unknown> | null {
    const rows = this.sql.exec("SELECT * FROM executions WHERE execution_id = ?", execId);
    if (rows.length === 0) return null;
    const r = rows[0];
    return {
      execution_id: String(r.execution_id),
      workflow_name: String(r.workflow_name),
      status: String(r.status),
      ...(r.submitted_by !== null ? { submitted_by: String(r.submitted_by) } : {}),
      ...(r.repo !== null ? { repo: String(r.repo) } : {}),
      ...(r.program_digest_hex !== null ? { program_digest_hex: String(r.program_digest_hex) } : {}),
      cancel_requested: Number(r.cancel_requested) !== 0,
      pause_requested: Number(r.pause_requested) !== 0,
      submitted_at_ms: Number(r.submitted_at_ms),
      ...(r.started_at_ms !== null ? { started_at_ms: Number(r.started_at_ms) } : {}),
      ...(r.finished_at_ms !== null ? { finished_at_ms: Number(r.finished_at_ms) } : {}),
      stages: JSON.parse(String(r.stages_json || "[]")),
      ...(r.error !== null ? { error: String(r.error) } : {}),
      next_transition_seq: Number(r.next_transition_seq),
    };
  }

  private saveExecutionState(
    exec: Record<string, unknown>,
    transition?: Record<string, unknown> | null,
  ): void {
    this.sql.exec(
      `UPDATE executions
       SET status = ?, cancel_requested = ?, pause_requested = ?, started_at_ms = ?,
           finished_at_ms = ?, error = ?, stages_json = ?, next_transition_seq = ?
       WHERE execution_id = ?`,
      String(exec.status),
      exec.cancel_requested ? 1 : 0,
      exec.pause_requested ? 1 : 0,
      exec.started_at_ms !== undefined && exec.started_at_ms !== null
        ? Number(exec.started_at_ms)
        : null,
      exec.finished_at_ms !== undefined && exec.finished_at_ms !== null
        ? Number(exec.finished_at_ms)
        : null,
      exec.error !== undefined && exec.error !== null ? String(exec.error) : null,
      JSON.stringify(exec.stages ?? []),
      Number(exec.next_transition_seq ?? 1),
      String(exec.execution_id),
    );
    if (transition) {
      this.sql.exec(
        `INSERT OR IGNORE INTO execution_transitions
           (execution_id, seq, from_status, to_status, reason, actor, recorded_at_ms)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
        String(transition.execution_id),
        Number(transition.seq),
        String(transition.from_status),
        String(transition.to_status),
        transition.reason ? String(transition.reason) : null,
        transition.actor ? String(transition.actor) : null,
        Number(transition.recorded_at_ms),
      );
    }
  }

  /** Admit a remote node directly into SQLite (used by Admin route and tests). */
  admitNodeRecord(input: {
    node_id: string;
    node_name: string;
    public_key_hex: string;
    slots: number;
  }): void {
    const nodeId = input.node_id.trim();
    const nodeName = input.node_name.trim();
    if (!nodeId || !nodeName) {
      throw new Error("node_id and node_name must be non-empty");
    }
    const pubkey = assertHex64("public_key_hex", input.public_key_hex);
    if (!Number.isInteger(input.slots) || input.slots < 1) {
      throw new Error(`slots must be an integer >= 1, got ${String(input.slots)}`);
    }
    const nowMs = this.nowFn();
    this.sql.exec(
      `INSERT INTO nodes (node_id, node_name, public_key_hex, slots, state, admitted_at_ms)
       VALUES (?, ?, ?, ?, 'admitted', ?)
       ON CONFLICT(node_id) DO UPDATE SET
         node_name = excluded.node_name,
         public_key_hex = excluded.public_key_hex,
         slots = excluded.slots,
         state = 'admitted',
         revoked_at_ms = NULL`,
      nodeId,
      nodeName,
      pubkey,
      input.slots,
      nowMs,
    );
  }

  /** Park a pending approval gate via Rust WASM (helper for execution orchestration & tests). */
  parkApprovalGate(input: {
    execution_id: string;
    gate_id: string;
    assignment_id: string;
    stage_name: string;
    reason: string;
  }): Record<string, unknown> {
    const exec = this.loadExecutionState(input.execution_id);
    if (!exec) throw new Error(`execution ${input.execution_id} not found`);
    const nowMs = this.nowFn();
    const existingRows = this.sql.exec(
      "SELECT * FROM execution_approvals WHERE gate_id = ?",
      input.gate_id,
    );
    const existingGate =
      existingRows.length > 0
        ? {
            gate_id: String(existingRows[0].gate_id),
            execution_id: String(existingRows[0].execution_id),
            assignment_id: String(existingRows[0].assignment_id),
            stage_name: String(existingRows[0].stage_name),
            reason: String(existingRows[0].reason),
            status: String(existingRows[0].status),
            ...(existingRows[0].awaiting_since_ms !== null
              ? { awaiting_since_ms: Number(existingRows[0].awaiting_since_ms) }
              : {}),
          }
        : undefined;
    const resp = this.wasm<Record<string, unknown>>({
      op: "park_approval_gate",
      execution: exec,
      gate_id: input.gate_id,
      assignment_id: input.assignment_id,
      stage_name: input.stage_name,
      reason: input.reason,
      ...(existingGate ? { existing_gate: existingGate } : {}),
      now_ms: nowMs,
    });
    if (resp.outcome !== "parked") {
      throw new Error(`park_approval_gate refused: ${JSON.stringify(resp)}`);
    }
    const gate = resp.gate as Record<string, unknown>;
    this.inTransaction(() => {
      this.saveExecutionState(
        resp.execution as Record<string, unknown>,
        resp.transition as Record<string, unknown> | undefined,
      );
      this.sql.exec(
        `INSERT INTO execution_approvals (
           gate_id, execution_id, assignment_id, stage_name, reason, status, awaiting_since_ms
         ) VALUES (?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(gate_id) DO UPDATE SET
           status = excluded.status,
           awaiting_since_ms = COALESCE(execution_approvals.awaiting_since_ms, excluded.awaiting_since_ms)`,
        String(gate.gate_id),
        String(gate.execution_id),
        String(gate.assignment_id),
        String(gate.stage_name),
        String(gate.reason),
        String(gate.status),
        gate.awaiting_since_ms !== undefined ? Number(gate.awaiting_since_ms) : nowMs,
      );
    });
    return gate;
  }

  /** Handle one REST / SSE HTTP request targeting `/api/v1/*`. */
  async handleHttpRequest(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const path = url.pathname;
    const nowMs = this.nowFn();

    if (request.method === "GET" && path === "/api/v1/health") {
      return jsonResponse({
        ok: true,
        schema_version: CONTROL_DO_SCHEMA_VERSION,
        version: CONTROL_VERSION,
      });
    }

    // Read submission body ahead of authz for POST /api/v1/executions and POST /api/v1/agents/run
    // so repo/workflow allowlists are checked in one atomic WASM `AuthorizeRequest` call.
    let parsedBody: Record<string, unknown> | null = null;
    if (
      request.method === "POST" &&
      (path === "/api/v1/executions" || path === "/api/v1/agents/run")
    ) {
      const parsed = await parseJsonObject(request, false);
      if (!parsed.ok) return parsed.response;
      parsedBody = parsed.body;
    }

    const auth = this.authorize(
      request,
      path,
      nowMs,
      parsedBody && typeof parsedBody.repo === "string" ? parsedBody.repo : null,
      parsedBody && typeof parsedBody.workflow_name === "string" ? parsedBody.workflow_name : null,
    );
    if (!auth.ok) return auth.response;

    // ── GET /api/v1/version ──
    if (request.method === "GET" && path === "/api/v1/version") {
      return jsonResponse({
        version: CONTROL_VERSION,
        schema_version: CONTROL_DO_SCHEMA_VERSION,
        expected_release: this.config.expectedRelease,
      });
    }

    // ── GET /api/v1/cluster/status ──
    if (request.method === "GET" && path === "/api/v1/cluster/status") {
      const nodeCount = this.sql.exec("SELECT COUNT(*) AS c FROM nodes WHERE state = 'admitted'")[0];
      const execCount = this.sql.exec("SELECT COUNT(*) AS c FROM executions")[0];
      const pendingApprovals = this.sql.exec(
        "SELECT COUNT(*) AS c FROM execution_approvals WHERE status = 'pending'",
      )[0];
      const connectedNodes = Array.from(
        new Set(this.listAuthenticatedSessions("node").map((s) => s.id)),
      ).sort();
      const connectedEffects = Array.from(
        new Set(this.listAuthenticatedSessions("effects").map((s) => s.id)),
      ).sort();
      const connectedGateways = Array.from(
        new Set(this.listAuthenticatedSessions("gateway").map((s) => s.id)),
      ).sort();
      return jsonResponse({
        schema_version: CONTROL_DO_SCHEMA_VERSION,
        admitted_nodes: Number(nodeCount?.c ?? 0),
        connected_nodes: connectedNodes,
        connected_effects_tunnels: connectedEffects,
        connected_gateway_tunnels: connectedGateways,
        total_executions: Number(execCount?.c ?? 0),
        pending_approvals: Number(pendingApprovals?.c ?? 0),
      });
    }

    // ── GET /api/v1/nodes ──
    if (request.method === "GET" && path === "/api/v1/nodes") {
      const connectedIds = new Set(this.listAuthenticatedSessions("node").map((s) => s.id));
      const rows = this.sql.exec(
        `SELECT n.node_id, n.node_name, n.public_key_hex, n.slots, n.state, n.generation,
                n.incarnation, n.isolation_class, n.build_cache_available, n.availability,
                n.suspend_window_ms, l.expires_at_ms, l.lapsed
         FROM nodes n LEFT JOIN node_leases l ON l.node_id = n.node_id
         ORDER BY n.node_id ASC`,
      );
      return jsonResponse({
        nodes: rows.map((r) => ({
          ...r,
          build_cache_available: Number(r.build_cache_available) !== 0,
          online: connectedIds.has(String(r.node_id)) && Number(r.lapsed ?? 0) === 0,
        })),
      });
    }

    // ── POST /api/v1/nodes/admit (Admin) ──
    if (request.method === "POST" && path === "/api/v1/nodes/admit") {
      const parsed = await parseJsonObject(request, false);
      if (!parsed.ok) return parsed.response;
      const body = parsed.body;
      const nodeId = typeof body.node_id === "string" ? body.node_id.trim() : "";
      const nodeName = typeof body.node_name === "string" ? body.node_name.trim() : "";
      const pubkeyRaw = typeof body.public_key_hex === "string" ? body.public_key_hex.trim() : "";
      if (!nodeId || !nodeName || !pubkeyRaw) {
        return jsonResponse(
          { code: "invalid_request", message: "node_id, node_name, and public_key_hex required" },
          400,
        );
      }
      if (!isHex64(pubkeyRaw)) {
        return jsonResponse(
          { code: "invalid_public_key", message: "public_key_hex must be 64 hex chars (32 bytes)" },
          400,
        );
      }
      const slotsVal = body.slots === undefined ? 2 : body.slots;
      if (typeof slotsVal !== "number" || !Number.isInteger(slotsVal) || slotsVal < 1) {
        return jsonResponse(
          { code: "invalid_slots", message: "slots must be an integer >= 1" },
          400,
        );
      }

      const normalizedPubkey = pubkeyRaw.toLowerCase();
      let duplicateOwner: string | null = null;
      this.inTransaction(() => {
        const dupRows = this.sql.exec(
          "SELECT node_id FROM nodes WHERE LOWER(public_key_hex) = ? AND node_id != ?",
          normalizedPubkey,
          nodeId,
        );
        if (dupRows.length > 0) {
          duplicateOwner = String(dupRows[0].node_id);
          return;
        }
        this.admitNodeRecord({
          node_id: nodeId,
          node_name: nodeName,
          public_key_hex: normalizedPubkey,
          slots: slotsVal,
        });
        this.recordAudit(
          nowMs,
          auth.principal,
          auth.scope,
          "POST",
          "/api/v1/nodes/admit",
          "allow",
          nodeId,
          `admitted node ${nodeName}`,
        );
      });
      if (duplicateOwner !== null) {
        return jsonResponse(
          {
            code: "duplicate_public_key",
            message: `public_key_hex is already assigned to node ${duplicateOwner}`,
          },
          409,
        );
      }
      return jsonResponse({ admitted: true, node_id: nodeId }, 201);
    }

    // ── POST /api/v1/nodes/:id/revoke (Admin) ──
    const revokeNodeMatch = /^\/api\/v1\/nodes\/([^/]+)\/revoke$/.exec(path);
    if (request.method === "POST" && revokeNodeMatch) {
      const nodeId = decodeURIComponent(revokeNodeMatch[1]);
      this.inTransaction(() => {
        this.sql.exec(
          "UPDATE nodes SET state = 'revoked', revoked_at_ms = ? WHERE node_id = ?",
          nowMs,
          nodeId,
        );
        this.recordAudit(
          nowMs,
          auth.principal,
          auth.scope,
          "POST",
          "/api/v1/nodes/:id/revoke",
          "allow",
          nodeId,
          "revoked node",
        );
      });
      for (const sess of this.listAuthenticatedSessions("node")) {
        if (sess.id === nodeId) {
          try {
            sess.ws.send(JSON.stringify({ frame: "revoked", reason: "node_revoked" }));
          } catch {
            // socket may already be closing
          }
          this.rejectPendingForSocket(sess.ws, "node revoked");
          sess.ws.close(1008, "node_revoked");
          this.fallbackSockets.delete(sess.ws);
        }
      }
      return jsonResponse({ revoked: true, node_id: nodeId });
    }

    // ── POST /api/v1/executions (Submitter) ──
    if (request.method === "POST" && path === "/api/v1/executions") {
      const body = parsedBody ?? {};
      const execId =
        typeof body.execution_id === "string" && body.execution_id.trim().length > 0
          ? body.execution_id.trim()
          : makeId("exec", nowMs, this.rngHexFn());
      const wfName = typeof body.workflow_name === "string" ? body.workflow_name : "";
      const repo = typeof body.repo === "string" ? body.repo : null;
      const stageIds = Array.isArray(body.stage_ids)
        ? body.stage_ids.filter((s): s is string => typeof s === "string")
        : [];
      const resp = this.wasm<Record<string, unknown>>({
        op: "admit_execution",
        execution_id: execId,
        workflow_name: wfName,
        submitted_by: auth.principal,
        ...(repo ? { repo } : {}),
        ...(typeof body.program_digest_hex === "string"
          ? { program_digest_hex: body.program_digest_hex }
          : {}),
        stage_ids: stageIds,
        now_ms: nowMs,
      });
      if (resp.outcome !== "admitted") {
        return jsonResponse({ code: resp.code, message: resp.reason }, 400);
      }
      const exec = resp.execution as Record<string, unknown>;
      const tr = resp.transition as Record<string, unknown>;
      this.inTransaction(() => {
        this.sql.exec(
          `INSERT INTO executions (
             execution_id, workflow_name, status, submitted_by, repo, program_digest_hex,
             inputs_json, submitted_at_ms, stages_json, next_transition_seq
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          execId,
          String(exec.workflow_name),
          String(exec.status),
          auth.principal,
          repo,
          exec.program_digest_hex ? String(exec.program_digest_hex) : null,
          JSON.stringify(body.inputs ?? {}),
          nowMs,
          JSON.stringify(exec.stages ?? []),
          Number(exec.next_transition_seq ?? 2),
        );
        this.sql.exec(
          `INSERT INTO execution_transitions (execution_id, seq, from_status, to_status, reason, actor, recorded_at_ms)
           VALUES (?, ?, ?, ?, ?, ?, ?)`,
          String(tr.execution_id),
          Number(tr.seq),
          String(tr.from_status),
          String(tr.to_status),
          tr.reason ? String(tr.reason) : null,
          tr.actor ? String(tr.actor) : null,
          Number(tr.recorded_at_ms),
        );
        if (auth.spendCapMicros !== null) {
          this.sql.exec(
            `INSERT INTO gateway_budget_scopes (scope_id, execution_id, cost_limit_micros, created_at_ms)
             VALUES (?, NULL, ?, ?)
             ON CONFLICT(scope_id) DO UPDATE SET
               cost_limit_micros = CASE
                 WHEN gateway_budget_scopes.cost_limit_micros IS NULL THEN excluded.cost_limit_micros
                 ELSE MIN(gateway_budget_scopes.cost_limit_micros, excluded.cost_limit_micros)
               END`,
            `principal:${auth.principal}`,
            auth.spendCapMicros,
            nowMs,
          );
        }
        this.recordAudit(
          nowMs,
          auth.principal,
          auth.scope,
          "POST",
          "/api/v1/executions",
          "allow",
          execId,
          `admitted workflow=${wfName}`,
        );
      });
      return jsonResponse({ execution: exec }, 201);
    }

    // ── GET /api/v1/executions/compare?ids=a,b (Viewer) ──
    if (request.method === "GET" && path === "/api/v1/executions/compare") {
      const idsRaw = url.searchParams.get("ids") ?? "";
      const ids = idsRaw
        .split(",")
        .map((s) => s.trim())
        .filter((s) => s.length > 0);
      // Enforce count & uniqueness BEFORE issuing any SQLite query.
      if (ids.length < MIN_COMPARE_EXECUTIONS) {
        return jsonResponse(
          {
            code: "too_few_executions",
            message: `compare requires at least ${MIN_COMPARE_EXECUTIONS} unique executions, got ${ids.length}`,
          },
          400,
        );
      }
      if (ids.length > MAX_COMPARE_EXECUTIONS) {
        return jsonResponse(
          {
            code: "too_many_executions",
            message: `compare accepts at most ${MAX_COMPARE_EXECUTIONS} unique executions, got ${ids.length}`,
          },
          400,
        );
      }
      const seenIds = new Set<string>();
      for (const id of ids) {
        if (seenIds.has(id)) {
          return jsonResponse(
            { code: "duplicate_execution_id", message: `duplicate execution_id "${id}" in compare` },
            400,
          );
        }
        seenIds.add(id);
      }

      const inputs: unknown[] = [];
      for (const id of ids) {
        const rows = this.sql.exec("SELECT * FROM executions WHERE execution_id = ?", id);
        if (rows.length === 0) {
          return jsonResponse({ code: "not_found", message: `execution ${id} not found` }, 404);
        }
        const r = rows[0];
        const steerRows = this.sql.exec(
          "SELECT COUNT(*) AS c FROM execution_steering WHERE execution_id = ?",
          id,
        );
        inputs.push({
          execution_id: String(r.execution_id),
          workflow_name: String(r.workflow_name),
          status: String(r.status),
          submitted_at_ms: Number(r.submitted_at_ms),
          ...(r.started_at_ms !== null ? { started_at_ms: Number(r.started_at_ms) } : {}),
          ...(r.finished_at_ms !== null ? { finished_at_ms: Number(r.finished_at_ms) } : {}),
          cost_micro_usd: Number(r.cost_micro_usd),
          gateway_settled_micro_usd: Number(r.gateway_settled_micro_usd),
          total_input_tokens: Number(r.input_tokens),
          total_output_tokens: Number(r.output_tokens),
          total_cache_read_tokens: Number(r.cache_read_tokens),
          total_cache_write_tokens: Number(r.cache_write_tokens),
          steering_count: Number(steerRows[0]?.c ?? 0),
          ...(r.error !== null ? { error: String(r.error) } : {}),
          ...(r.outputs_json !== null ? { outputs: JSON.parse(String(r.outputs_json)) } : {}),
          stages: JSON.parse(String(r.stages_json || "[]")),
        });
      }
      const resp = this.wasm<Record<string, unknown>>({
        op: "compare_executions",
        executions: inputs,
      });
      if (resp.outcome === "compared") {
        const { outcome: _o, kind: _k, ...payload } = resp;
        return jsonResponse(payload);
      }
      return jsonResponse({ code: resp.code, message: resp.reason }, 400);
    }

    // ── GET /api/v1/executions (Viewer) ──
    if (request.method === "GET" && path === "/api/v1/executions") {
      const rows = this.sql.exec(
        "SELECT execution_id, workflow_name, status, submitted_by, repo, submitted_at_ms, started_at_ms, finished_at_ms FROM executions ORDER BY submitted_at_ms DESC",
      );
      return jsonResponse({ executions: rows });
    }

    // ── GET /api/v1/executions/:id (Viewer) ──
    const execGetMatch = /^\/api\/v1\/executions\/([^/]+)$/.exec(path);
    if (request.method === "GET" && execGetMatch) {
      const execId = decodeURIComponent(execGetMatch[1]);
      const exec = this.loadExecutionState(execId);
      if (!exec) {
        return jsonResponse({ code: "not_found", message: `execution ${execId} not found` }, 404);
      }
      const steering = this.sql.exec(
        "SELECT seq, kind, assignment_id, guidance, guidance_bytes, guidance_digest, principal, delivered_to_worker, recorded_at_ms FROM execution_steering WHERE execution_id = ? ORDER BY seq ASC",
        execId,
      );
      return jsonResponse({ execution: exec, steering });
    }

    // ── POST /api/v1/executions/:id/approve (Operator) ──
    const execApproveMatch = /^\/api\/v1\/executions\/([^/]+)\/approve$/.exec(path);
    if (request.method === "POST" && execApproveMatch) {
      const execId = decodeURIComponent(execApproveMatch[1]);
      const parsed = await parseJsonObject(request, true);
      if (!parsed.ok) return parsed.response;
      const body = parsed.body;
      if (body.approved !== undefined && typeof body.approved !== "boolean") {
        return jsonResponse({ code: "invalid_request", message: "approved must be a boolean" }, 400);
      }
      if (body.guidance !== undefined && body.guidance !== null && typeof body.guidance !== "string") {
        return jsonResponse({ code: "invalid_request", message: "guidance must be a string" }, 400);
      }
      const gateId = typeof body.gate_id === "string" ? body.gate_id : "";
      const assignmentId = typeof body.assignment_id === "string" ? body.assignment_id : "";
      const gateRows = gateId
        ? this.sql.exec(
            "SELECT * FROM execution_approvals WHERE gate_id = ? AND execution_id = ?",
            gateId,
            execId,
          )
        : this.sql.exec(
            "SELECT * FROM execution_approvals WHERE execution_id = ? AND assignment_id = ?",
            execId,
            assignmentId,
          );
      if (gateRows.length === 0) {
        return jsonResponse({ code: "not_found", message: "approval gate not found" }, 404);
      }
      return this.resolveGateRow(
        gateRows[0],
        body.approved !== false,
        typeof body.guidance === "string" ? body.guidance : null,
        auth.principal,
        auth.scope,
        "/api/v1/executions/:id/approve",
        nowMs,
      );
    }

    // ── POST /api/v1/approvals/:gate_id/approve (Operator) ──
    const gateApproveMatch = /^\/api\/v1\/approvals\/([^/]+)\/approve$/.exec(path);
    if (request.method === "POST" && gateApproveMatch) {
      const gateId = decodeURIComponent(gateApproveMatch[1]);
      const parsed = await parseJsonObject(request, true);
      if (!parsed.ok) return parsed.response;
      const body = parsed.body;
      if (body.approved !== undefined && typeof body.approved !== "boolean") {
        return jsonResponse({ code: "invalid_request", message: "approved must be a boolean" }, 400);
      }
      if (body.guidance !== undefined && body.guidance !== null && typeof body.guidance !== "string") {
        return jsonResponse({ code: "invalid_request", message: "guidance must be a string" }, 400);
      }
      const gateRows = this.sql.exec("SELECT * FROM execution_approvals WHERE gate_id = ?", gateId);
      if (gateRows.length === 0) {
        return jsonResponse({ code: "not_found", message: `approval gate ${gateId} not found` }, 404);
      }
      return this.resolveGateRow(
        gateRows[0],
        body.approved !== false,
        typeof body.guidance === "string" ? body.guidance : null,
        auth.principal,
        auth.scope,
        "/api/v1/approvals/:gate_id/approve",
        nowMs,
      );
    }

    // ── POST /api/v1/executions/:id/steer (Operator) ──
    const steerMatch = /^\/api\/v1\/executions\/([^/]+)\/steer$/.exec(path);
    if (request.method === "POST" && steerMatch) {
      const execId = decodeURIComponent(steerMatch[1]);
      const exec = this.loadExecutionState(execId);
      if (!exec) {
        return jsonResponse({ code: "not_found", message: `execution ${execId} not found` }, 404);
      }
      const parsed = await parseJsonObject(request, false);
      if (!parsed.ok) return parsed.response;
      const body = parsed.body;
      const stages = (exec.stages as Array<Record<string, unknown>>) ?? [];
      const activeStage = stages.find((s) => s.status === "running");
      const activeAttemptId =
        typeof body.attempt_id === "string" && body.attempt_id.trim()
          ? body.attempt_id.trim()
          : activeStage?.attempt_id
            ? String(activeStage.attempt_id)
            : null;
      const stageNodeId = activeStage?.node_id ? String(activeStage.node_id) : null;
      // Hibernation-safe lookup of the live worker WebSocket.
      const liveNode = stageNodeId ? this.findAuthenticatedSocket("node", stageNodeId) : null;
      const maxSeqRow = this.sql.exec(
        "SELECT COALESCE(MAX(seq), 0) AS m FROM execution_steering WHERE execution_id = ?",
        execId,
      )[0];

      const resp = this.wasm<Record<string, unknown>>({
        op: "record_live_steering",
        execution: exec,
        ...(activeAttemptId ? { active_attempt_id: activeAttemptId } : {}),
        ...(liveNode ? { active_worker_id: liveNode.id } : {}),
        guidance: typeof body.guidance === "string" ? body.guidance : "",
        principal: auth.principal,
        current_max_steering_seq: Number(maxSeqRow?.m ?? 0),
        now_ms: nowMs,
      });

      if (resp.outcome !== "recorded") {
        const status = resp.code === "steer_no_active_attempt" ? 409 : 400;
        return jsonResponse({ code: resp.code, message: resp.reason }, status);
      }

      const rec = resp.record as Record<string, unknown>;
      this.inTransaction(() => {
        this.sql.exec(
          `INSERT INTO execution_steering (
             execution_id, seq, kind, assignment_id, guidance, guidance_bytes,
             guidance_digest, principal, delivered_to_worker, recorded_at_ms
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          String(rec.execution_id),
          Number(rec.seq),
          String(rec.kind),
          rec.assignment_id ? String(rec.assignment_id) : null,
          String(rec.guidance),
          Number(rec.guidance_bytes),
          String(rec.guidance_digest),
          rec.principal ? String(rec.principal) : null,
          rec.delivered_to_worker ? String(rec.delivered_to_worker) : null,
          Number(rec.recorded_at_ms),
        );
        this.recordAudit(
          nowMs,
          auth.principal,
          auth.scope,
          "POST",
          "/api/v1/executions/:id/steer",
          "allow",
          execId,
          String(resp.audit_detail ?? "live_turn"),
        );
      });

      // Emit exact Serde JSON for `ControlToNodeFrame::Control(WorkerControl::Steer { .. })`:
      // `{"frame":"control","kind":"steer","data":{"attempt_id":"...","seq":N,"guidance":"..."}}`.
      if (liveNode && activeAttemptId) {
        liveNode.ws.send(
          JSON.stringify({
            frame: "control",
            kind: "steer",
            data: {
              attempt_id: activeAttemptId,
              seq: Number(rec.seq),
              guidance: String(rec.guidance),
            },
          }),
        );
      }
      return jsonResponse(resp.response);
    }

    // ── POST /api/v1/executions/:id/{cancel,pause,resume} (Submitter) ──
    const latchMatch = /^\/api\/v1\/executions\/([^/]+)\/(cancel|pause|resume)$/.exec(path);
    if (request.method === "POST" && latchMatch) {
      const execId = decodeURIComponent(latchMatch[1]);
      const opName = latchMatch[2];
      const exec = this.loadExecutionState(execId);
      if (!exec) {
        return jsonResponse({ code: "not_found", message: `execution ${execId} not found` }, 404);
      }
      const stages = (exec.stages as Array<Record<string, unknown>>) ?? [];
      const hasActive = stages.some((s) => s.status === "running");
      const resp = this.wasm<Record<string, unknown>>({
        op: "mutate_execution_latch",
        execution: exec,
        latch_op: opName,
        actor: auth.principal,
        has_active_attempts: hasActive,
        now_ms: nowMs,
      });
      if (resp.outcome !== "updated") {
        return jsonResponse({ code: resp.code, message: resp.reason }, 409);
      }
      this.inTransaction(() => {
        this.saveExecutionState(
          resp.execution as Record<string, unknown>,
          resp.transition as Record<string, unknown> | undefined,
        );
        this.recordAudit(
          nowMs,
          auth.principal,
          auth.scope,
          "POST",
          `/api/v1/executions/:id/${opName}`,
          "allow",
          execId,
          `latch=${opName}`,
        );
      });
      return jsonResponse({ execution: resp.execution });
    }

    // ── GET /api/v1/approvals (Viewer) ──
    if (request.method === "GET" && path === "/api/v1/approvals") {
      const rows = this.sql.exec(
        "SELECT gate_id, execution_id, assignment_id, stage_name, reason, status, awaiting_since_ms FROM execution_approvals WHERE status = 'pending' ORDER BY awaiting_since_ms ASC, gate_id ASC",
      );
      return jsonResponse({ approvals: rows });
    }

    // ── GET /api/v1/audit (Admin) ──
    if (request.method === "GET" && path === "/api/v1/audit") {
      const rows = this.sql.exec(
        "SELECT audit_id, recorded_at_ms, principal, scope, method, route, decision, target_id, detail FROM api_audit_log ORDER BY audit_id ASC",
      );
      return jsonResponse({ entries: rows });
    }

    // ── GET /api/v1/events (Viewer SSE) ──
    if (request.method === "GET" && path === "/api/v1/events") {
      const transitions = this.sql.exec(
        "SELECT execution_id, seq, from_status, to_status, reason, actor, recorded_at_ms FROM execution_transitions ORDER BY recorded_at_ms ASC, seq ASC LIMIT 100",
      );
      const chunks = transitions
        .map((t) => `event: transition\ndata: ${JSON.stringify(t)}\n\n`)
        .join("");
      return new Response(chunks || ": keepalive\n\n", {
        status: 200,
        headers: {
          "content-type": "text/event-stream",
          "cache-control": "no-cache",
        },
      });
    }

    return jsonResponse({ code: "not_found", message: `unknown route ${request.method} ${path}` }, 404);
  }

  private resolveGateRow(
    gateRow: SqlRow,
    approved: boolean,
    guidance: string | null,
    principal: string,
    scope: string,
    route: string,
    nowMs: number,
  ): Response {
    const execId = String(gateRow.execution_id);
    const gateId = String(gateRow.gate_id);
    const exec = this.loadExecutionState(execId);
    if (!exec) {
      return jsonResponse({ code: "not_found", message: `execution ${execId} not found` }, 404);
    }
    const maxSeqRow = this.sql.exec(
      "SELECT COALESCE(MAX(seq), 0) AS m FROM execution_steering WHERE execution_id = ?",
      execId,
    )[0];
    const gate = {
      gate_id: gateId,
      execution_id: execId,
      assignment_id: String(gateRow.assignment_id),
      stage_name: String(gateRow.stage_name),
      reason: String(gateRow.reason),
      status: String(gateRow.status),
      ...(gateRow.awaiting_since_ms !== null
        ? { awaiting_since_ms: Number(gateRow.awaiting_since_ms) }
        : {}),
    };

    const resp = this.wasm<Record<string, unknown>>({
      op: "resolve_approval_gate",
      execution: exec,
      gate,
      approved,
      principal,
      ...(guidance !== null ? { guidance } : {}),
      current_max_steering_seq: Number(maxSeqRow?.m ?? 0),
      now_ms: nowMs,
    });
    if (resp.outcome !== "resolved") {
      const status = resp.code === "gate_already_resolved" ? 409 : 400;
      return jsonResponse({ code: resp.code, message: resp.reason }, status);
    }

    const updatedGate = resp.gate as Record<string, unknown>;
    try {
      this.inTransaction(() => {
        this.sql.exec(
          `UPDATE execution_approvals
           SET status = ?, decided_at_ms = ?, decided_by = ?, guidance = ?, guidance_bytes = ?, guidance_digest = ?
           WHERE gate_id = ? AND status = 'pending'`,
          String(updatedGate.status),
          nowMs,
          principal,
          updatedGate.guidance ? String(updatedGate.guidance) : null,
          updatedGate.guidance_bytes !== undefined ? Number(updatedGate.guidance_bytes) : null,
          updatedGate.guidance_digest ? String(updatedGate.guidance_digest) : null,
          gateId,
        );
        const changed = Number(this.sql.exec("SELECT changes() AS c")[0]?.c ?? 0);
        if (changed !== 1) {
          throw new GateAlreadyResolvedError(gateId);
        }
        this.saveExecutionState(
          resp.execution as Record<string, unknown>,
          resp.transition as Record<string, unknown> | undefined,
        );
        if (resp.steering) {
          const st = resp.steering as Record<string, unknown>;
          this.sql.exec(
            `INSERT INTO execution_steering (
               execution_id, seq, kind, assignment_id, guidance, guidance_bytes,
               guidance_digest, principal, delivered_to_worker, recorded_at_ms
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, ?)`,
            String(st.execution_id),
            Number(st.seq),
            String(st.kind),
            st.assignment_id ? String(st.assignment_id) : null,
            String(st.guidance),
            Number(st.guidance_bytes),
            String(st.guidance_digest),
            st.principal ? String(st.principal) : null,
            Number(st.recorded_at_ms),
          );
        }
        this.recordAudit(
          nowMs,
          principal,
          scope,
          "POST",
          route,
          "allow",
          gateId,
          String(resp.audit_detail ?? "resolved"),
        );
      });
    } catch (err) {
      if (err instanceof GateAlreadyResolvedError) {
        return jsonResponse({ code: "gate_already_resolved", message: err.message }, 409);
      }
      throw err;
    }

    return jsonResponse({
      gate: updatedGate,
      execution: resp.execution,
      ...(resp.steering ? { steering: resp.steering } : {}),
    });
  }
}

/**
 * Cloudflare Workers Durable Object class wrapping [`ControlDOEngine`] with
 * SQLite storage, WebSocket Hibernation (`acceptWebSocket`), and `alarm()` sweeps.
 */
export class ControlDO {
  readonly state: DurableObjectStateLike;
  readonly engine: ControlDOEngine;

  constructor(
    state: DurableObjectStateLike,
    env: ControlDOEnv,
    wasmModuleOverride?: WebAssembly.Module,
  ) {
    this.state = state;
    const wasmModule = wasmModuleOverride ?? env.CONTROL_WASM_MODULE;
    if (!wasmModule) {
      throw new Error("ControlDO requires compiled control_wasm.wasm WebAssembly.Module");
    }
    const sqlAdapter: SqlStorageAdapter = {
      exec(query: string, ...bindings: SqlValue[]): SqlRow[] {
        return state.storage.sql.exec(query, ...bindings).toArray();
      },
      ...(typeof state.storage.transactionSync === "function"
        ? {
            transactionSync: <T>(fn: () => T): T => state.storage.transactionSync!(fn),
          }
        : {}),
    };
    const wsHost: WebSocketHostAdapter | null =
      typeof state.acceptWebSocket === "function" && typeof state.getWebSockets === "function"
        ? {
            acceptWebSocket: (ws, tags) => state.acceptWebSocket!(ws, tags),
            getWebSockets: (tag) => state.getWebSockets!(tag),
          }
        : null;
    this.engine = new ControlDOEngine(
      sqlAdapter,
      wasmModule,
      {
        controlSigningKeyHex: env.KATA_CONTROL_SIGNING_KEY_HEX,
        apiVerifyingKeyHex: env.KATA_API_VERIFYING_KEY_HEX,
        expectedRelease: env.KATA_EXPECTED_RELEASE ?? CONTROL_VERSION,
        expectedExecutorTermHex: env.KATA_EXPECTED_EXECUTOR_TERM_HEX || null,
        leaseTtlMs: env.KATA_LEASE_TTL_MS ? Number(env.KATA_LEASE_TTL_MS) : 20_000,
        renewIntervalMs: env.KATA_RENEW_INTERVAL_MS ? Number(env.KATA_RENEW_INTERVAL_MS) : 5_000,
        pinnedEffectsPeerPubkeysHex: parseCsvList(env.KATA_EFFECTS_PEER_PUBKEYS_HEX),
        pinnedGatewayPeerPubkeysHex: parsePinnedGatewayPubkeys(env.KATA_GATEWAY_PEER_PUBKEYS_HEX),
      },
      { setAlarm: (ts) => state.storage.setAlarm(ts) },
      wsHost,
    );
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const upgrade = request.headers.get("upgrade")?.toLowerCase();
    if (
      upgrade === "websocket" &&
      (url.pathname === "/internal/node-ws" ||
        url.pathname === "/internal/effects-ws" ||
        url.pathname === "/internal/gateway-ws")
    ) {
      const PairCtor = (globalThis as unknown as { WebSocketPair?: new () => [unknown, WebSocketLike] })
        .WebSocketPair;
      if (!PairCtor) {
        return jsonResponse(
          { code: "websocket_unavailable", message: "WebSocketPair runtime unavailable" },
          501,
        );
      }
      const pair = new PairCtor();
      const client = pair[0];
      const server = pair[1];
      const kind =
        url.pathname === "/internal/node-ws"
          ? "node"
          : url.pathname === "/internal/effects-ws"
            ? "effects"
            : "gateway";
      this.engine.acceptInternalWebSocket(kind, server);
      return new Response(null, { status: 101, webSocket: client } as ResponseInit);
    }

    return this.engine.handleHttpRequest(request);
  }

  async webSocketMessage(ws: WebSocketLike, message: string | ArrayBuffer): Promise<void> {
    await this.engine.handleWebSocketMessage(ws, message);
  }

  webSocketClose(ws: WebSocketLike): void {
    this.engine.handleWebSocketClose(ws);
  }

  webSocketError(ws: WebSocketLike): void {
    this.engine.handleWebSocketClose(ws);
  }

  async alarm(): Promise<void> {
    await this.engine.sweepExpiredLeases();
  }
}
