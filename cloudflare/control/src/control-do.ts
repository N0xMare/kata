/**
 * `ControlDO` — Cloudflare Durable Object SQLite control plane powered by the
 * compiled sans-IO Rust `kata-control-wasm` (`wasm32-wasip1`) engine (ADR 0009 Part 2).
 *
 * - Runs `control-core`'s canonical DDL (`CONTROL_DO_SCHEMA_VERSION = 2`) on DO SQLite.
 * - Routes EVERY auth, node handshake, lease expiry, tunnel handshake, placement,
 *   escrow, approval, steering, and comparison decision through Rust WASM.
 * - Uses Durable Object WebSocket Hibernation (`ctx.acceptWebSocket(ws, ["kind:..."])`
 *   + `ws.serializeAttachment` / `ws.deserializeAttachment`) so live node/effects/gateway
 *   sessions survive hibernation across DO restarts with zero reliance on ephemeral Maps.
 * - Wraps multi-statement SQLite mutations in `transactionSync` (or `BEGIN IMMEDIATE`).
 * - Uses DO `alarm()` for deterministic lease-expiry sweeps via Rust WASM.
 */

import {
  bytesToHex,
  buildSignedR2HeadRequest,
  casObjectKey,
  presignR2ObjectUrl,
  presignR2Request,
  validateR2BucketName,
  validateR2ObjectKey,
  verifyR2CommittedObject,
  type PresignedR2Url,
  type R2CommitVerifyResult,
  type R2HeadInput,
  type R2PresignInput,
  type R2PresignMethod,
  type R2PutIntegrity,
  type SignedR2HeadRequest,
} from "./r2-presign.ts";
import { dispatchControlCore } from "./wasm-bridge.ts";
import {
  CONTROL_DO_SCHEMA_VERSION,
  CONTROL_DO_SINGLETON_NAME,
  CONTROL_VERSION,
  MIN_COMPARE_EXECUTIONS,
  MAX_COMPARE_EXECUTIONS,
  MAX_GITHUB_WEBHOOK_BYTES,
  MAX_STEERING_GUIDANCE_BYTES,
  PRESIGN_EXPIRES_SECONDS,
  PRESIGN_HEAD_EXPIRES_SECONDS,
  CONTENT_PROTOCOL_VERSION,
  emptyPostCommitPlan,
  GateAlreadyResolvedError,
  InputWaitAlreadyResolvedError,
  CompileVerificationError,
  type SqlValue,
  type SqlRow,
  type SqlStorageAdapter,
  type AlarmScheduler,
  type WebSocketLike,
  type WebSocketHostAdapter,
  type DurableObjectStateLike,
  type ControlAgentProfile,
  type ControlDOConfig,
  type ControlDOEnv,
  type GatewayLoginMode,
  type GatewayModelProtocol,
  type OpenAttemptRecord,
  type WsKind,
  type WsSessionMeta,
  type PendingRpc,
  type R2RuntimeConfig,
  type StepperPostCommitPlan,
} from "./types.ts";
import {
  BACKUP_EXPORT_TABLES,
  DISPATCH_RETRY_DELAY_MS,
  EDGE_CF_OWNER_EMAIL_HEADER,
  EDGE_CF_OWNER_SIG_HEADER,
  EDGE_CF_OWNER_TS_HEADER,
  EFFECTS_RPC_MAX_AUTH_SKEW_MS,
  EFFECTS_RPC_PROTOCOL_VERSION,
  assertHex64,
  constantTimeEqualBytes,
  constantTimeEqualStrings,
  decodeBase64Bytes,
  decodeBase64UrlBytes,
  defaultRngHex32,
  encodeBase64Bytes,
  encodeUlid,
  ensureWireUlid,
  hexToBytes,
  inferGraphNodeKind,
  isHex64,
  isPlainObject,
  isValidUlid,
  jsonResponse,
  makeId,
  mapStageStatusForGraph,
  normalizeSha256ObjectId,
  parseCfAccessOwnerEmails,
  parseControlAgentsJson,
  parseCsvList,
  parseGatewayTunnelDataUrls,
  parseJsonObject,
  parseJsonSafe,
  parsePinnedGatewayPubkeys,
  sha256HexBytes,
  signEdgeCfOwnerHeaders,
  signEffectsRpcRequestEnvelope,
  validateGatewayId,
  validateGuidanceText,
  verifyEdgeCfOwnerHeaders,
  verifyEffectsRpcResponseEnvelope,
  verifyGitHubHmacSha256,
} from "./crypto-utils.ts";

export {
  EDGE_CF_OWNER_EMAIL_HEADER,
  EDGE_CF_OWNER_SIG_HEADER,
  EDGE_CF_OWNER_TS_HEADER,
  bytesToHex,
  buildSignedR2HeadRequest,
  casObjectKey,
  presignR2ObjectUrl,
  presignR2Request,
  validateR2BucketName,
  validateR2ObjectKey,
  verifyR2CommittedObject,
  CONTROL_DO_SCHEMA_VERSION,
  CONTROL_DO_SINGLETON_NAME,
  CONTROL_VERSION,
  encodeUlid,
  isHex64,
  isValidUlid,
  parseCfAccessOwnerEmails,
  parseControlAgentsJson,
  parseGatewayTunnelDataUrls,
  parsePinnedGatewayPubkeys,
  signEdgeCfOwnerHeaders,
  signEffectsRpcRequestEnvelope,
  validateGatewayId,
  verifyEdgeCfOwnerHeaders,
  verifyEffectsRpcResponseEnvelope,
  type AlarmScheduler,
  type ControlAgentProfile,
  type ControlDOConfig,
  type ControlDOEnv,
  type DurableObjectStateLike,
  type OpenAttemptRecord,
  type PresignedR2Url,
  type R2CommitVerifyResult,
  type R2HeadInput,
  type R2PresignInput,
  type R2PresignMethod,
  type R2PutIntegrity,
  type SignedR2HeadRequest,
  type SqlRow,
  type SqlStorageAdapter,
  type SqlValue,
  type WebSocketHostAdapter,
  type WebSocketLike,
};

export class ControlDOEngine {
  readonly sql: SqlStorageAdapter;
  readonly wasmModule: WebAssembly.Module;
  readonly config: ControlDOConfig;
  readonly alarmScheduler: AlarmScheduler | null;
  readonly wsHost: WebSocketHostAdapter | null;

  private readonly nowFn: () => number;
  private readonly bootedAtMs: number;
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
    const gatewayTunnelDataUrls: Record<string, string> = {};
    for (const [rawGwId, rawUrl] of Object.entries(config.gatewayTunnelDataUrls ?? {})) {
      const gwId = validateGatewayId(rawGwId);
      const trimmedUrl = String(rawUrl ?? "").trim().replace(/\/+$/, "");
      const parsed = new URL(trimmedUrl);
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
        throw new Error(`Invalid gatewayTunnelDataUrls[${gwId}]: expected http:// or https://`);
      }
      gatewayTunnelDataUrls[gwId] = trimmedUrl;
    }
    const gatewayControlToken =
      typeof config.gatewayControlToken === "string" && config.gatewayControlToken.trim().length > 0
        ? config.gatewayControlToken.trim()
        : null;
    const agents: Record<string, ControlAgentProfile> = { ...(config.agents ?? {}) };
    const cfAccessOwnerEmails = (config.cfAccessOwnerEmails ?? [])
      .map((e) => e.trim().toLowerCase())
      .filter((e) => e.length > 0);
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
      gatewayControlToken,
      gatewayTunnelDataUrls,
      agents,
      cfAccessOwnerEmails,
    };
    this.alarmScheduler = alarmScheduler;
    this.wsHost = wsHost;
    this.nowFn = config.nowFn ?? (() => Date.now());
    this.bootedAtMs = this.nowFn();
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
    if (
      schemaResp.schema_version !== CONTROL_DO_SCHEMA_VERSION ||
      schemaResp.singleton_name !== CONTROL_DO_SINGLETON_NAME
    ) {
      throw new Error(
        `ControlDO schema constant mismatch: host expects version=${CONTROL_DO_SCHEMA_VERSION} ` +
          `(${CONTROL_DO_SINGLETON_NAME}) but WASM returned version=${schemaResp.schema_version} ` +
          `(${schemaResp.singleton_name})`,
      );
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
    edgeOwnerEmail: string | null = null,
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
    const owners = this.config.cfAccessOwnerEmails ?? [];
    if (
      bearer.trim().length === 0 &&
      edgeOwnerEmail &&
      owners.includes(edgeOwnerEmail.trim().toLowerCase())
    ) {
      return {
        ok: true,
        principal: edgeOwnerEmail.trim().toLowerCase(),
        scope: "admin",
        normalizedRoute: path,
        spendCapMicros: null,
      };
    }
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

  private getR2Config(): R2RuntimeConfig | null {
    const endpoint = (this.config.r2Endpoint ?? "").trim();
    const bucket = (this.config.r2Bucket ?? "").trim();
    const region = (this.config.r2Region ?? "auto").trim() || "auto";
    const accessKeyId = (this.config.r2AccessKeyId ?? "").trim();
    const secretAccessKey = (this.config.r2SecretAccessKey ?? "").trim();
    if (!endpoint || !bucket || !accessKeyId || !secretAccessKey) {
      return null;
    }
    validateR2BucketName(bucket);
    return { endpoint, bucket, region, accessKeyId, secretAccessKey };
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
  acceptInternalWebSocket(kind: "node" | "effects" | "gateway", ws: WebSocketLike): void {
    const meta: WsSessionMeta = { kind, authenticated: false };
    this.setMeta(ws, meta);
    if (this.wsHost) {
      this.wsHost.acceptWebSocket(ws, [`kind:${kind}`]);
    } else {
      this.fallbackSockets.add(ws);
    }
  }

  /** Register a newly upgraded Hibernatable WebSocket for `GET /api/v1/events/ws`. */
  acceptEventsWebSocket(ws: WebSocketLike, edgeOwnerEmail: string | null = null): void {
    const meta: WsSessionMeta = {
      kind: "events",
      authenticated: false,
      ...(edgeOwnerEmail ? { edgeOwnerEmail: edgeOwnerEmail.trim().toLowerCase() } : {}),
    };
    this.setMeta(ws, meta);
    if (this.wsHost) {
      this.wsHost.acceptWebSocket(ws, ["kind:events"]);
    } else {
      this.fallbackSockets.add(ws);
    }
  }

  /** Push a live cockpit event (`ledger`, `progress`, `escrow`) to subscribed `/api/v1/events/ws` tabs. */
  broadcastCockpitEvent(
    event: "ledger" | "progress" | "escrow",
    executionId: string,
    payload: Record<string, unknown>,
    seq: number | null = null,
  ): void {
    const frame = JSON.stringify({
      type: "event",
      event,
      ...(seq !== null ? { id: seq } : {}),
      data: payload,
    });
    for (const ws of this.listSocketsByKind("events")) {
      const meta = this.getMeta(ws);
      if (!meta || meta.kind !== "events" || !meta.authenticated) continue;
      if (meta.executionId && meta.executionId !== executionId) continue;
      try {
        ws.send(frame);
      } catch {
        this.fallbackSockets.delete(ws);
      }
    }
  }

  private handleEventsWsMessage(
    ws: WebSocketLike,
    meta: WsSessionMeta,
    frame: Record<string, unknown>,
    nowMs: number,
  ): void {
    if (!meta.authenticated) {
      if (frame.type !== "auth" || typeof frame.token !== "string") {
        ws.send(
          JSON.stringify({
            type: "auth_error",
            code: "unauthorized",
            message: "first WebSocket frame must be { type: 'auth', token }",
          }),
        );
        ws.close(4001, "unauthorized");
        this.fallbackSockets.delete(ws);
        return;
      }
      const owners = this.config.cfAccessOwnerEmails ?? [];
      let resp: {
        decision: "allow" | "deny";
        principal?: string;
        scope?: string;
        status_code?: number;
        code?: string;
        reason?: string;
      };
      if (
        frame.token.trim().length === 0 &&
        meta.edgeOwnerEmail &&
        owners.includes(meta.edgeOwnerEmail)
      ) {
        resp = { decision: "allow", principal: meta.edgeOwnerEmail, scope: "admin" };
      } else {
        resp = this.wasm<{
          decision: "allow" | "deny";
          principal?: string;
          scope?: string;
          status_code?: number;
          code?: string;
          reason?: string;
        }>({
          op: "authorize_request",
          verifying_key_hex: this.config.apiVerifyingKeyHex,
          bearer_token: frame.token,
          method: "GET",
          path: "/api/v1/events/ws",
          now_ms: nowMs,
        });
      }
      if (resp.decision !== "allow") {
        const closeCode = resp.status_code === 403 ? 4003 : 4001;
        ws.send(
          JSON.stringify({
            type: "auth_error",
            code: resp.code ?? (closeCode === 4003 ? "forbidden" : "unauthorized"),
            message: resp.reason ?? "access denied",
          }),
        );
        ws.close(closeCode, resp.code ?? "unauthorized");
        this.fallbackSockets.delete(ws);
        return;
      }

      const executionId =
        typeof frame.execution_id === "string" && frame.execution_id.trim().length > 0
          ? frame.execution_id.trim()
          : null;
      const nextMeta: WsSessionMeta = {
        kind: "events",
        authenticated: true,
        principal: resp.principal ?? "unknown",
        scope: resp.scope ?? "viewer",
        executionId,
      };
      this.setMeta(ws, nextMeta);
      ws.send(
        JSON.stringify({
          type: "auth_ok",
          principal: nextMeta.principal,
          scope: nextMeta.scope,
          execution_id: executionId,
        }),
      );

      const since =
        typeof frame.since === "number" && Number.isFinite(frame.since) && frame.since >= 0
          ? Math.floor(frame.since)
          : null;
      const rows = executionId
        ? since !== null
          ? this.sql.exec(
              `SELECT rowid AS event_id, execution_id, seq, from_status, to_status, reason, actor, recorded_at_ms
               FROM execution_transitions
               WHERE execution_id = ? AND seq > ?
               ORDER BY seq ASC LIMIT 200`,
              executionId,
              since,
            )
          : this.sql.exec(
              `SELECT rowid AS event_id, execution_id, seq, from_status, to_status, reason, actor, recorded_at_ms
               FROM execution_transitions
               WHERE execution_id = ?
               ORDER BY seq ASC LIMIT 200`,
              executionId,
            )
        : since !== null
          ? this.sql.exec(
              `SELECT rowid AS event_id, execution_id, seq, from_status, to_status, reason, actor, recorded_at_ms
               FROM execution_transitions
               WHERE rowid > ?
               ORDER BY rowid ASC LIMIT 200`,
              since,
            )
          : this.sql.exec(
              `SELECT rowid AS event_id, execution_id, seq, from_status, to_status, reason, actor, recorded_at_ms
               FROM execution_transitions
               ORDER BY rowid ASC LIMIT 200`,
            );
      for (const r of rows) {
        const seqNum = Number(r.seq);
        const frameId = executionId ? seqNum : Number(r.event_id ?? seqNum);
        ws.send(
          JSON.stringify({
            type: "event",
            event: "ledger",
            id: frameId,
            data: {
              execution_id: String(r.execution_id),
              assignment_id: `${String(r.execution_id)}#${seqNum}`,
              stage_name: "",
              seq: seqNum,
              from_status: String(r.from_status),
              to_status: String(r.to_status),
              new_status: {
                kind: String(r.to_status),
                reason: r.reason ? String(r.reason) : null,
              },
              reason: r.reason ? String(r.reason) : null,
              actor: r.actor ? String(r.actor) : null,
              recorded_at_ms: Number(r.recorded_at_ms),
            },
          }),
        );
      }
      return;
    }

    if (frame.type === "ping") {
      ws.send(JSON.stringify({ type: "pong", ts_ms: nowMs }));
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
    } else if (meta.kind === "events") {
      this.handleEventsWsMessage(ws, meta, parsed, nowMs);
    } else {
      await this.handleTunnelMessage(ws, meta, parsed, nowMs);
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
        isolation_class:
          String(r.isolation_class || "oci").toLowerCase() === "microvm"
            ? "micro_vm"
            : String(r.isolation_class || "oci"),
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
        // Immediately wake any stages queued on `dispatch_retry` now that this worker is online.
        await this.flushDispatchRetries(nowMs);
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
      await this.flushDispatchRetries(nowMs);
      return;
    }

    if (frameKind === "attempt_settled" && meta.nodeId && typeof frame.attempt_id === "string") {
      this.recordAttemptSettled(meta.nodeId, frame.attempt_id);
      await this.flushDispatchRetries(nowMs);
      return;
    }

    if (
      (frameKind === "attempt_completed" ||
        frameKind === "attempt_failed" ||
        frameKind === "attempt_cancelled" ||
        frameKind === "stage_progress" ||
        frameKind === "worker_message") &&
      meta.nodeId
    ) {
      await this.handleWorkerAttemptFrame(meta.nodeId, frame, nowMs);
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

      const waiter = this.pendingCompiles.get(reqId);
      const rawError = frame.error ? String(frame.error) : null;
      const progDigest =
        typeof frame.program_digest_hex === "string" ? frame.program_digest_hex : null;
      const progJson = typeof frame.program_json === "string" ? frame.program_json : null;
      const sigHex = typeof frame.signature_hex === "string" ? frame.signature_hex : null;

      if (rawError) {
        this.inTransaction(() => {
          this.sql.exec(
            `UPDATE compile_requests
             SET status = 'failed', program_digest_hex = NULL, program_json = NULL, error = ?, completed_at_ms = ?
             WHERE request_id = ? AND node_id = ? AND status = 'pending'`,
            rawError,
            nowMs,
            reqId,
            meta.nodeId!,
          );
        });
        if (waiter && waiter.ws === ws) {
          this.pendingCompiles.delete(reqId);
          waiter.resolve(frame);
        }
        return;
      }

      // Fail closed BEFORE caching: cryptographically verify node Ed25519 signature,
      // schema version, carried stage execution classes, and re-derived program hash via WASM!
      const nodeRow = this.sql.exec(
        "SELECT public_key_hex FROM nodes WHERE node_id = ?",
        meta.nodeId,
      )[0];
      const nodePubkeyHex = nodeRow?.public_key_hex ? String(nodeRow.public_key_hex) : "";
      let verifyCode = "invalid_compiled_program";
      let verifyReason = "worker BundleCompiled missing program_json, program_digest_hex, or signature_hex";
      let verifiedHash: string | null = null;

      if (progJson && progDigest && sigHex && nodePubkeyHex) {
        const verResp = this.wasm<Record<string, unknown>>({
          op: "verify_compiled_program",
          program_json: progJson,
          program_digest_hex: progDigest,
          node_signature: {
            node_public_key_hex: nodePubkeyHex,
            request_id: reqId,
            bundle_digest_hex: gotDigest,
            signature_hex: sigHex,
          },
        });
        if (verResp.outcome === "valid" && typeof verResp.program_hash === "string") {
          verifiedHash = verResp.program_hash;
        } else {
          verifyCode = String(verResp.code ?? "invalid_compiled_program");
          verifyReason = String(verResp.reason ?? "compiled program verification failed");
        }
      }

      if (!verifiedHash) {
        this.inTransaction(() => {
          this.sql.exec(
            `UPDATE compile_requests
             SET status = 'failed', program_digest_hex = NULL, program_json = NULL, error = ?, completed_at_ms = ?
             WHERE request_id = ? AND node_id = ? AND status = 'pending'`,
            `${verifyCode}: ${verifyReason}`,
            nowMs,
            reqId,
            meta.nodeId!,
          );
        });
        if (waiter && waiter.ws === ws) {
          this.pendingCompiles.delete(reqId);
          waiter.reject(new CompileVerificationError(verifyCode, verifyReason));
        }
        return;
      }

      this.inTransaction(() => {
        this.sql.exec(
          `UPDATE compile_requests
           SET status = 'compiled', program_digest_hex = ?, program_json = ?, error = NULL, completed_at_ms = ?
           WHERE request_id = ? AND node_id = ? AND status = 'pending'`,
          verifiedHash,
          progJson,
          nowMs,
          reqId,
          meta.nodeId!,
        );
      });
      if (waiter && waiter.ws === ws) {
        this.pendingCompiles.delete(reqId);
        waiter.resolve({ ...frame, program_digest_hex: verifiedHash });
      }
    }
  }

  private async handleWorkerAttemptFrame(
    nodeId: string,
    frame: Record<string, unknown>,
    nowMs: number,
  ): Promise<void> {
    let kind = String(frame.frame ?? "");
    let payload: Record<string, unknown> = frame;

    // Unwrap exact Rust `NodeToControlFrame::WorkerMessage(Box<WorkerMessage>)` Serde JSON:
    // `#[serde(tag = "kind", content = "data", rename_all = "snake_case")]` as well as legacy PascalCase forms.
    if (kind === "worker_message") {
      const wmKind = typeof frame.kind === "string" ? frame.kind : "";
      const wmData = isPlainObject(frame.data) ? frame.data : null;
      if (wmKind === "completed_capsule" && wmData) {
        kind = "attempt_completed";
        payload = wmData;
      } else if (wmKind === "failed" && wmData) {
        kind = "attempt_failed";
        payload = wmData;
      } else if (
        (wmKind === "capsule_progress" || wmKind === "checkpoint" || wmKind === "progress") &&
        wmData
      ) {
        kind = "stage_progress";
        payload = wmData;
      } else if (wmKind === "cancelled" && wmData) {
        kind = "attempt_cancelled";
        payload = wmData;
      } else if (isPlainObject(frame.CompletedCapsule)) {
        kind = "attempt_completed";
        payload = frame.CompletedCapsule;
      } else if (isPlainObject(frame.Failed)) {
        kind = "attempt_failed";
        payload = frame.Failed;
      } else if (isPlainObject(frame.Cancelled)) {
        kind = "attempt_cancelled";
        payload = frame.Cancelled;
      } else if (isPlainObject(frame.CapsuleProgress)) {
        kind = "stage_progress";
        payload = frame.CapsuleProgress;
      } else if (isPlainObject(frame.Checkpoint)) {
        kind = "stage_progress";
        payload = frame.Checkpoint;
      } else if (isPlainObject(frame.Progress)) {
        kind = "stage_progress";
        payload = frame.Progress;
      }
    }

    const attemptId =
      typeof payload.attempt_id === "string"
        ? payload.attempt_id
        : typeof payload.assignment_id === "string"
          ? payload.assignment_id
          : "";
    const openAttempts = this.loadOpenAttempts(nodeId);
    const matched = attemptId ? openAttempts.find((a) => a.attempt_id === attemptId) : undefined;
    const executionId =
      (typeof payload.execution_id === "string" && payload.execution_id) ||
      matched?.execution_id ||
      "";
    const runtimeStage =
      (typeof payload.runtime_stage === "string" && payload.runtime_stage) ||
      (typeof payload.stage_name === "string" && payload.stage_name !== "capsule"
        ? payload.stage_name
        : "") ||
      matched?.runtime_stage ||
      "";

    if (kind === "stage_progress") {
      if (!executionId) return;
      this.broadcastCockpitEvent("progress", executionId, {
        execution_id: executionId,
        assignment_id: attemptId || runtimeStage,
        stage_name: runtimeStage || matched?.base_stage || "",
        byte_offset: Number(payload.byte_offset ?? payload.sequence ?? 0),
        preview:
          typeof payload.preview === "string"
            ? payload.preview
            : typeof payload.message === "string"
              ? payload.message
              : payload.output !== undefined
                ? JSON.stringify(payload.output)
                : "",
        dropped: Number(payload.dropped ?? 0),
        at_ms: nowMs,
      });
      return;
    }

    if (attemptId) {
      this.recordAttemptSettled(nodeId, attemptId);
    }

    if (matched?.slice_id && (kind === "attempt_completed" || kind === "attempt_failed")) {
      const agentReport = isPlainObject(payload.agent) ? payload.agent : null;
      const usage = isPlainObject(agentReport?.usage)
        ? (agentReport!.usage as Record<string, unknown>)
        : isPlainObject(payload.usage)
          ? payload.usage
          : null;
      const costMicros = Number(
        payload.cost_micro_usd ?? usage?.cost_micros ?? usage?.cost_micro_usd ?? 0,
      );
      const inTok = Number(usage?.input_tokens ?? payload.input_tokens ?? 0);
      const outTok = Number(usage?.output_tokens ?? payload.output_tokens ?? 0);
      await this.settleOpenSliceAsync(
        matched.slice_id,
        executionId,
        inTok,
        outTok,
        costMicros,
        kind === "attempt_completed" ? "attempt_completed" : "attempt_failed",
        nowMs,
      );
    }

    if (!executionId || !runtimeStage) {
      await this.flushDispatchRetries(nowMs);
      return;
    }

    if (kind === "attempt_completed") {
      const captureExceeded = payload.capture_exceeded === true;
      const exitCode = typeof payload.exit_code === "number" ? payload.exit_code : null;
      if (captureExceeded || (exitCode !== null && exitCode !== 0)) {
        const failReason = captureExceeded
          ? `capsule capture output bound exceeded (attempt ${attemptId})`
          : `capsule exited with non-zero exit code ${exitCode} (attempt ${attemptId})`;
        await this.stepExecution(
          executionId,
          {
            event: "stage_failed",
            runtime_stage: runtimeStage,
            error: failReason,
            offline_node_loss: false,
          },
          nowMs,
        );
        await this.flushDispatchRetries(nowMs);
        return;
      }

      const agentReport = isPlainObject(payload.agent) ? payload.agent : null;
      // For real Rust `CompletedCapsule` frames, resolve bounded stdout (or agent response)
      // from R2 so template expressions (`stages.<id>.parsed.*`), `branch()`, and `loop()`
      // verdicts read the real container output.
      let hydratedText: string | null = null;
      let hydratedParsed: unknown = payload.parsed;
      if (payload.envelope === undefined && hydratedParsed === undefined) {
        const r2 = this.getR2Config();
        const refObj = isPlainObject(agentReport?.response)
          ? (agentReport!.response as Record<string, unknown>)
          : isPlainObject(payload.stdout)
            ? (payload.stdout as Record<string, unknown>)
            : null;
        const oidRaw =
          typeof refObj?.object_id === "string"
            ? refObj.object_id
            : typeof refObj?.object === "string"
              ? refObj.object
              : null;
        const oid = oidRaw ? normalizeSha256ObjectId(oidRaw) : null;
        const sz = typeof refObj?.size_bytes === "number" ? refObj.size_bytes : 0;
        if (r2 && oid && sz > 0 && sz <= 256 * 1024) {
          try {
            const doFetch = this.config.r2FetchFn ?? fetch;
            const signed = await presignR2Request({
              endpoint: r2.endpoint,
              bucket: r2.bucket,
              region: r2.region,
              accessKeyId: r2.accessKeyId,
              secretAccessKey: r2.secretAccessKey,
              objectKey: casObjectKey(oid),
              method: "GET",
              expiresSeconds: PRESIGN_HEAD_EXPIRES_SECONDS,
              nowMs,
            });
            const resp = await doFetch(signed.url, { method: "GET" });
            if (resp.ok) {
              hydratedText = await resp.text();
              const trimmed = hydratedText.trim();
              if (trimmed.startsWith("{") && trimmed.endsWith("}")) {
                try {
                  hydratedParsed = JSON.parse(trimmed);
                } catch {
                  // Non-JSON stdout is still retained as raw_output/content.
                }
              }
            }
          } catch {
            // Non-fatal: keep ArtifactRef metadata if R2 read unavailable in mock tests.
          }
        }
      }
      const envelope =
        payload.envelope !== undefined
          ? payload.envelope
          : {
              ok: true,
              output: payload.output ?? payload.result ?? null,
              ...(hydratedText !== null ? { raw_output: hydratedText, content: hydratedText } : {}),
              ...(hydratedParsed !== undefined ? { parsed: hydratedParsed } : {}),
              ...(exitCode !== null ? { exit_code: exitCode } : {}),
              ...(payload.stdout !== undefined ? { stdout: payload.stdout } : {}),
              ...(payload.stderr !== undefined ? { stderr: payload.stderr } : {}),
              ...(agentReport !== null ? { agent: agentReport } : {}),
              ...(payload.cost_micro_usd !== undefined
                ? { cost_micro_usd: Number(payload.cost_micro_usd) }
                : {}),
              ...(payload.usage !== undefined ? { usage: payload.usage } : {}),
            };
      const workDeltaObj = isPlainObject(payload.work_delta) ? payload.work_delta : null;
      let workDeltaId: string | undefined =
        typeof payload.work_delta_artifact_id === "string"
          ? payload.work_delta_artifact_id
          : undefined;
      const changedFiles = Array.isArray(payload.observed_changed_files)
        ? payload.observed_changed_files.filter((s): s is string => typeof s === "string")
        : [];
      if (!workDeltaId && workDeltaObj) {
        const candidateId =
          typeof workDeltaObj.artifact_id === "string"
            ? workDeltaObj.artifact_id
            : typeof workDeltaObj.id === "string"
              ? workDeltaObj.id
              : typeof workDeltaObj.object_id === "string"
                ? workDeltaObj.object_id
                : undefined;
        const deltaOidRaw =
          typeof workDeltaObj.object_id === "string" ? workDeltaObj.object_id : null;
        const deltaOid = deltaOidRaw ? normalizeSha256ObjectId(deltaOidRaw) : null;
        const deltaSize =
          typeof workDeltaObj.size_bytes === "number" ? workDeltaObj.size_bytes : 0;
        const r2 = this.getR2Config();
        let isEmptyDelta = false;
        if (r2 && deltaOid && deltaSize > 0 && deltaSize <= 1024 * 1024) {
          try {
            const doFetch = this.config.r2FetchFn ?? fetch;
            const signed = await presignR2Request({
              endpoint: r2.endpoint,
              bucket: r2.bucket,
              region: r2.region,
              accessKeyId: r2.accessKeyId,
              secretAccessKey: r2.secretAccessKey,
              objectKey: casObjectKey(deltaOid),
              method: "GET",
              expiresSeconds: PRESIGN_HEAD_EXPIRES_SECONDS,
              nowMs,
            });
            const resp = await doFetch(signed.url, { method: "GET" });
            if (resp.ok) {
              const deltaJson = parseJsonSafe<Record<string, unknown>>(await resp.text(), {});
              if (Array.isArray(deltaJson.changes)) {
                if (deltaJson.changes.length === 0) {
                  // A `/work`-mapped capsule that touched zero files still emits an empty
                  // TreeDelta (`changes: []`); skip `ApplyWorkDelta` just like native control.
                  isEmptyDelta = true;
                } else if (changedFiles.length === 0) {
                  for (const entry of deltaJson.changes) {
                    if (isPlainObject(entry) && typeof entry.path === "string" && entry.path) {
                      changedFiles.push(entry.path);
                    }
                  }
                }
              }
            }
          } catch {
            // Fall through to treat candidateId conservatively when R2 is unreachable.
          }
        }
        if (!isEmptyDelta) {
          workDeltaId = candidateId;
        }
      }
      await this.stepExecution(
        executionId,
        {
          event: "stage_completed",
          runtime_stage: runtimeStage,
          envelope,
          ...(workDeltaId ? { work_delta_artifact_id: workDeltaId } : {}),
          ...(changedFiles.length > 0 ? { observed_changed_files: changedFiles } : {}),
          enforce_output_closure: Boolean(payload.enforce_output_closure),
        },
        nowMs,
      );
      await this.flushDispatchRetries(nowMs);
      return;
    }

    if (kind === "attempt_failed") {
      const errText =
        typeof payload.error === "string"
          ? payload.error
          : typeof payload.reason === "string"
            ? payload.reason
            : "worker attempt failed";
      await this.stepExecution(
        executionId,
        {
          event: "stage_failed",
          runtime_stage: runtimeStage,
          error: errText,
          ...(payload.provider_failure ? { provider_failure: payload.provider_failure } : {}),
          offline_node_loss: Boolean(payload.offline_node_loss),
          ...(payload.terminal_charge !== undefined
            ? { terminal_charge: payload.terminal_charge }
            : {}),
        },
        nowMs,
      );
      await this.flushDispatchRetries(nowMs);
      return;
    }

    if (kind === "attempt_cancelled") {
      await this.stepExecution(
        executionId,
        {
          event: "cancel_requested",
          actor: nodeId,
          reason: typeof payload.reason === "string" ? payload.reason : "attempt cancelled",
        },
        nowMs,
      );
      await this.flushDispatchRetries(nowMs);
    }
  }

  private async handleTunnelMessage(
    ws: WebSocketLike,
    meta: WsSessionMeta,
    frame: Record<string, unknown>,
    nowMs: number,
  ): Promise<void> {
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
        ...(meta.kind === "effects" ? { member_transfer_mode: "presigned_r2" } : {}),
        now_ms: nowMs,
      });

      if (resp.status === "welcome") {
        const peerId = String(resp.peer_id);
        const peerPublicKeyHex = resp.peer_public_key_hex
          ? String(resp.peer_public_key_hex).toLowerCase()
          : undefined;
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
          peerPublicKeyHex,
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
    if (kind === "effects_rpc_callback" && meta.kind === "effects") {
      await this.handleEffectsRpcCallback(ws, frame, nowMs);
      return;
    }
    if (kind === "effects_rpc_response" && meta.kind === "effects") {
      const streamId = String(frame.stream_id ?? "");
      const pending = this.pendingEffectsRpc.get(streamId);
      if (pending && pending.ws === ws) {
        this.pendingEffectsRpc.delete(streamId);
        const pinnedPubkey = meta.peerPublicKeyHex ?? "";
        if (!pinnedPubkey) {
          pending.reject(new Error("effects tunnel session missing authenticated peerPublicKeyHex"));
          return;
        }
        try {
          const verifiedFrame = await verifyEffectsRpcResponseEnvelope(
            frame.envelope,
            pinnedPubkey,
            nowMs,
          );
          pending.resolve(verifiedFrame);
        } catch (err) {
          pending.reject(err instanceof Error ? err : new Error(String(err)));
        }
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

  private async handleEffectsRpcCallback(
    ws: WebSocketLike,
    frame: Record<string, unknown>,
    nowMs: number,
  ): Promise<void> {
    const streamId = String(frame.stream_id ?? "");
    const cb = isPlainObject(frame.callback) ? frame.callback : null;
    const sendReply = (reply: Record<string, unknown>) => {
      ws.send(
        JSON.stringify({
          kind: "effects_rpc_callback_reply",
          stream_id: streamId,
          reply,
        }),
      );
    };
    const sendErr = (kind: string, message: string) => {
      sendReply({ cb_reply: "err", error: { kind, message } });
    };
    if (!cb || typeof cb.cb !== "string") {
      sendErr("Protocol", "missing callback.cb tag");
      return;
    }

    if (cb.cb === "request_presigned_put") {
      const oid = normalizeSha256ObjectId(cb.object_id);
      const sizeBytes = Number(cb.size_bytes);
      if (!oid || !Number.isSafeInteger(sizeBytes) || sizeBytes < 0) {
        sendErr("InvalidRequest", "invalid object_id or size_bytes for request_presigned_put");
        return;
      }
      const existing = this.sql.exec("SELECT sha256 FROM cas_objects WHERE sha256 = ?", oid);
      if (existing.length > 0) {
        sendReply({ cb_reply: "already_present", object_id: oid });
        return;
      }
      const r2 = this.getR2Config();
      if (!r2) {
        sendErr("Config", "r2_not_configured");
        return;
      }
      const signed = await presignR2Request({
        endpoint: r2.endpoint,
        bucket: r2.bucket,
        region: r2.region,
        accessKeyId: r2.accessKeyId,
        secretAccessKey: r2.secretAccessKey,
        objectKey: casObjectKey(oid),
        method: "PUT",
        expiresSeconds: PRESIGN_EXPIRES_SECONDS,
        nowMs,
        putIntegrity: { contentLength: sizeBytes, contentSha256Hex: oid },
      });
      sendReply({
        cb_reply: "presigned_put",
        transfer: {
          protocol_version: CONTENT_PROTOCOL_VERSION,
          method: "PUT",
          url: signed.url,
          required_headers: signed.requiredHeaders,
          expected_address: `${oid}.sha256`,
          expected_size_bytes: sizeBytes,
          expires_at_unix: signed.expiresAtUnix,
        },
      });
      return;
    }

    if (cb.cb === "commit_presigned_put") {
      const oid = normalizeSha256ObjectId(cb.object_id);
      const sizeBytes = Number(cb.size_bytes);
      if (!oid || !Number.isSafeInteger(sizeBytes) || sizeBytes < 0) {
        sendErr("InvalidRequest", "invalid object_id or size_bytes for commit_presigned_put");
        return;
      }
      const r2 = this.getR2Config();
      if (!r2) {
        sendErr("Config", "r2_not_configured");
        return;
      }
      const r2Key = casObjectKey(oid);
      const verdict = await verifyR2CommittedObject({
        endpoint: r2.endpoint,
        bucket: r2.bucket,
        region: r2.region,
        accessKeyId: r2.accessKeyId,
        secretAccessKey: r2.secretAccessKey,
        objectKey: r2Key,
        expiresSeconds: PRESIGN_HEAD_EXPIRES_SECONDS,
        nowMs,
        expectedSizeBytes: sizeBytes,
        fetchFn: this.config.r2FetchFn,
      });
      if (!verdict.ok) {
        sendErr("Storage", verdict.reason);
        return;
      }
      this.sql.exec(
        `INSERT OR IGNORE INTO cas_objects (sha256, size_bytes, r2_key, created_at_ms)
         VALUES (?, ?, ?, ?)`,
        oid,
        verdict.sizeBytes,
        r2Key,
        nowMs,
      );
      sendReply({ cb_reply: "presigned_put_committed", object_id: oid });
      return;
    }

    if (cb.cb === "request_presigned_get") {
      const oid = normalizeSha256ObjectId(cb.object_id);
      if (!oid) {
        sendErr("InvalidRequest", "invalid object_id for request_presigned_get");
        return;
      }
      const r2 = this.getR2Config();
      if (!r2) {
        sendErr("Config", "r2_not_configured");
        return;
      }
      const row = this.sql.exec("SELECT size_bytes FROM cas_objects WHERE sha256 = ?", oid)[0];
      const expectedSize =
        row !== undefined
          ? Number(row.size_bytes)
          : typeof cb.size_bytes === "number" && Number.isSafeInteger(cb.size_bytes)
            ? cb.size_bytes
            : 0;
      const signed = await presignR2Request({
        endpoint: r2.endpoint,
        bucket: r2.bucket,
        region: r2.region,
        accessKeyId: r2.accessKeyId,
        secretAccessKey: r2.secretAccessKey,
        objectKey: casObjectKey(oid),
        method: "GET",
        expiresSeconds: PRESIGN_EXPIRES_SECONDS,
        nowMs,
      });
      sendReply({
        cb_reply: "presigned_get",
        transfer: {
          protocol_version: CONTENT_PROTOCOL_VERSION,
          method: "GET",
          url: signed.url,
          required_headers: signed.requiredHeaders,
          expected_address: `${oid}.sha256`,
          expected_size_bytes: expectedSize,
          expires_at_unix: signed.expiresAtUnix,
        },
      });
      return;
    }

    if (cb.cb === "classify_liveness") {
      const execId = typeof cb.execution_id === "string" ? cb.execution_id : "";
      const row = execId
        ? this.sql.exec("SELECT status, finished_at_ms FROM executions WHERE execution_id = ?", execId)[0]
        : undefined;
      const status = row ? String(row.status) : "unknown";
      // Match exact Rust `ExecutionLiveness` serde JSON (`"Live"` | `{"Terminal":{"terminal_since_ms":...}}` | `"Unknown"`).
      const liveness =
        status === "pending" || status === "running" || status === "paused"
          ? "Live"
          : row
            ? {
                Terminal: {
                  terminal_since_ms:
                    row.finished_at_ms !== null ? Number(row.finished_at_ms) : null,
                },
              }
            : "Unknown";
      sendReply({ cb_reply: "liveness", liveness });
      return;
    }

    if (cb.cb === "classify_target_pin") {
      const execId = typeof cb.execution_id === "string" ? cb.execution_id : "";
      const row = execId
        ? this.sql.exec("SELECT status FROM executions WHERE execution_id = ?", execId)[0]
        : undefined;
      const status = row ? String(row.status) : "unknown";
      const isLive = status === "pending" || status === "running" || status === "paused";
      // Match exact Rust `TargetPinClaim` serde JSON (`"Unowned"` | `{"Owned":null}`).
      sendReply({ cb_reply: "target_pin", claim: isLive ? { Owned: null } : "Unowned" });
      return;
    }

    sendErr("Protocol", `unsupported effects_rpc_callback '${cb.cb}' on ControlDO`);
  }

  /** Offload Starlark compilation over an authenticated `node` WebSocket (hibernation-safe). */
  async offloadCompileBundle(
    nodeId: string,
    sourceFiles: Record<string, string>,
    entryFile: string,
    inputsJson: unknown = {},
    opts: {
      subworkflows?: Record<string, string>;
      expectedProgramHash?: string | null;
      deploymentFactsJson?: string | null;
    } = {},
  ): Promise<Record<string, unknown>> {
    const found = this.findAuthenticatedSocket("node", nodeId);
    if (!found) {
      throw new Error(`node ${nodeId} is not connected for CompileBundle offload`);
    }
    const nowMs = this.nowFn();
    const requestId = makeId("cmp", nowMs, this.rngHexFn());
    const subworkflows = opts.subworkflows ?? {};
    const expectedProgramHash = opts.expectedProgramHash ?? null;
    const deploymentFactsJson = opts.deploymentFactsJson ?? null;

    const digestResp = this.wasm<{ kind: string; bundle_digest_hex: string }>({
      op: "compute_bundle_digest",
      source_files: sourceFiles,
      entry_file: entryFile,
      ...(Object.keys(subworkflows).length > 0 ? { subworkflows } : {}),
      ...(expectedProgramHash ? { expected_program_hash: expectedProgramHash } : {}),
      ...(deploymentFactsJson ? { deployment_facts_json: deploymentFactsJson } : {}),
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
          ...(Object.keys(subworkflows).length > 0 ? { subworkflows } : {}),
          ...(expectedProgramHash ? { expected_program_hash: expectedProgramHash } : {}),
          ...(deploymentFactsJson ? { deployment_facts_json: deploymentFactsJson } : {}),
        }),
      );
    } catch (err) {
      this.pendingCompiles.delete(requestId);
      throw err;
    }
    return promise;
  }

  /**
   * Send one multiplexed, Ed25519-signed `effects_rpc_request` over `/internal/effects-ws`
   * (hibernation-safe). Automatically signs plain request objects into a Rust v2
   * `SignedRequestEnvelope` (`crates/effects-rpc/src/protocol.rs`) unless the caller already
   * supplied a pre-signed v2 envelope.
   */
  async invokeEffectsRpc(
    requestOrEnvelope: unknown,
    peerId?: string,
    repo?: string | null,
  ): Promise<unknown> {
    const found = this.findAuthenticatedSocket("effects", peerId);
    if (!found) {
      throw new Error("no authenticated effects tunnel connected");
    }
    const nowMs = this.nowFn();
    const isPresigned =
      isPlainObject(requestOrEnvelope) &&
      Number(requestOrEnvelope.protocol_version) === EFFECTS_RPC_PROTOCOL_VERSION &&
      typeof requestOrEnvelope.signature_hex === "string" &&
      typeof requestOrEnvelope.request_json === "string";
    const envelope = isPresigned
      ? requestOrEnvelope
      : await signEffectsRpcRequestEnvelope(
          requestOrEnvelope,
          this.config.controlSigningKeyHex,
          nowMs,
          repo,
        );
    const streamId = makeId("efx", nowMs, this.rngHexFn());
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

  /** Compute the earliest pending wake time across leases, timers, input waits, and cron triggers. */
  async scheduleNextAlarm(): Promise<number | null> {
    const candidates: number[] = [];
    const pushMin = (rows: SqlRow[]) => {
      const val = rows[0]?.m;
      if (val !== null && val !== undefined && Number.isFinite(Number(val))) {
        candidates.push(Number(val));
      }
    };
    pushMin(this.sql.exec("SELECT MIN(expires_at_ms) AS m FROM node_leases WHERE lapsed = 0"));
    pushMin(
      this.sql.exec("SELECT MIN(due_at_ms) AS m FROM execution_timers WHERE fired_at_ms IS NULL"),
    );
    pushMin(
      this.sql.exec(
        "SELECT MIN(deadline_ms) AS m FROM execution_input_waits WHERE status = 'pending' AND deadline_ms IS NOT NULL",
      ),
    );
    pushMin(
      this.sql.exec(
        "SELECT MIN(next_fire_ms) AS m FROM triggers WHERE enabled = 1 AND next_fire_ms IS NOT NULL",
      ),
    );
    if (candidates.length === 0) return null;
    const nextAt = Math.min(...candidates);
    if (this.alarmScheduler) {
      await this.alarmScheduler.setAlarm(nextAt);
    }
    return nextAt;
  }

  /** Run DO `alarm()` lease-expiry sweep via Rust WASM `EvaluateLeaseExpiry` (hibernation-safe). */
  async sweepExpiredLeases(nowMs = this.nowFn()): Promise<{
    expired: Array<{ node_id: string; settled_actions: unknown[] }>;
    next_alarm_at_ms: number | null;
  }> {
    const leaseRows = this.sql.exec("SELECT * FROM node_leases WHERE lapsed = 0");
    const openByNode = new Map<string, OpenAttemptRecord[]>();
    const leases = leaseRows.map((r) => {
      const nodeId = String(r.node_id);
      const openAttempts = parseJsonSafe<OpenAttemptRecord[]>(r.open_attempts_json, []);
      openByNode.set(nodeId, openAttempts);
      return {
        node_id: nodeId,
        generation: String(r.generation ?? "0"),
        incarnation: Number(r.incarnation),
        availability: String(r.availability),
        suspend_window_ms: Number(r.suspend_window_ms),
        expires_at_ms: Number(r.expires_at_ms),
        lapsed: Number(r.lapsed) !== 0,
        open_attempts: openAttempts,
      };
    });

    const resp = this.wasm<{
      kind: string;
      expired: Array<{ node_id: string; settled_actions: unknown[] }>;
      next_alarm_at_ms?: number | null;
    }>({
      op: "evaluate_lease_expiry",
      now_ms: nowMs,
      leases,
    });

    const lostAttempts: OpenAttemptRecord[] = [];
    if (resp.expired.length > 0) {
      this.inTransaction(() => {
        for (const exp of resp.expired) {
          for (const att of openByNode.get(exp.node_id) ?? []) {
            if (att.execution_id && att.runtime_stage) {
              lostAttempts.push(att);
            }
          }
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
      for (const att of lostAttempts) {
        if (att.slice_id && att.execution_id) {
          await this.settleOpenSliceAsync(
            att.slice_id,
            att.execution_id,
            0,
            0,
            0,
            "lease_lapsed",
            nowMs,
          );
        }
        if (att.execution_id && att.runtime_stage) {
          await this.stepExecution(
            att.execution_id,
            {
              event: "stage_failed",
              runtime_stage: att.runtime_stage,
              error: `node lease expired while running ${att.attempt_id}`,
              offline_node_loss: true,
            },
            nowMs,
          );
        }
      }
    }
    const nextAlarm = await this.scheduleNextAlarm();
    return {
      expired: resp.expired,
      next_alarm_at_ms: resp.next_alarm_at_ms ?? nextAlarm,
    };
  }

  /**
   * Retry any durable `dispatch_retry` stage placements queued in `execution_timers`.
   * Called on worker `welcome` / `lease_renew` / `attempt_settled` and on DO `alarm()`.
   */
  async flushDispatchRetries(nowMs = this.nowFn()): Promise<string[]> {
    const rows = this.sql.exec(
      `SELECT timer_id, execution_id, stage_id, payload_json
       FROM execution_timers
       WHERE kind = 'dispatch_retry' AND fired_at_ms IS NULL
       ORDER BY due_at_ms ASC, timer_id ASC`,
    );
    if (rows.length === 0) return [];

    const dispatched: string[] = [];
    const plan = emptyPostCommitPlan();

    this.inTransaction(() => {
      for (const row of rows) {
        const timerId = String(row.timer_id);
        const execId = String(row.execution_id);
        const execRow = this.sql.exec(
          "SELECT status, program_json FROM executions WHERE execution_id = ?",
          execId,
        )[0];
        if (
          !execRow ||
          !execRow.program_json ||
          ["completed", "failed", "cancelled"].includes(String(execRow.status))
        ) {
          this.sql.exec(
            "UPDATE execution_timers SET fired_at_ms = ? WHERE timer_id = ? AND fired_at_ms IS NULL",
            nowMs,
            timerId,
          );
          continue;
        }
        const program = parseJsonSafe<Record<string, unknown>>(execRow.program_json, {});
        const eff = parseJsonSafe<Record<string, unknown>>(row.payload_json, {});
        const placed = this.placeAndPersistDispatchInTx(execId, program, eff, nowMs, plan);
        if (placed) {
          dispatched.push(String(eff.runtime_stage ?? row.stage_id ?? timerId));
        }
      }
    });

    await this.executePostCommitPlan(plan, nowMs);
    return dispatched;
  }

  /**
   * Full Durable Object `alarm()` handler: sweeps expired node leases, retries
   * unplaced stage dispatches (`dispatch_retry`), fires due `execution_timers`
   * (`TimerFired`), times out expired `execution_input_waits` (`HumanInputTimedOut`),
   * fires due cron `triggers` (deduped via `webhook_deliveries` slot key
   * `cron:<id>:<slot>`), and reschedules the next earliest alarm.
   */
  async runAlarm(nowMs = this.nowFn()): Promise<{
    expired_leases: number;
    retried_dispatches: string[];
    fired_timers: string[];
    timed_out_inputs: string[];
    fired_cron_triggers: Array<{ trigger_id: string; slot_key: string; execution_id: string | null }>;
    next_alarm_at_ms: number | null;
  }> {
    const leaseRes = await this.sweepExpiredLeases(nowMs);
    const retriedDispatches = await this.flushDispatchRetries(nowMs);

    // 1. Fire due non-retry execution_timers.
    const dueTimers = this.sql.exec(
      `SELECT timer_id, execution_id FROM execution_timers
       WHERE fired_at_ms IS NULL AND kind != 'dispatch_retry' AND due_at_ms <= ?
       ORDER BY due_at_ms ASC, timer_id ASC`,
      nowMs,
    );
    const firedTimers: string[] = [];
    for (const row of dueTimers) {
      const timerId = String(row.timer_id);
      const execId = String(row.execution_id);
      let claimed = false;
      this.inTransaction(() => {
        this.sql.exec(
          "UPDATE execution_timers SET fired_at_ms = ? WHERE timer_id = ? AND fired_at_ms IS NULL",
          nowMs,
          timerId,
        );
        claimed = Number(this.sql.exec("SELECT changes() AS c")[0]?.c ?? 0) === 1;
      });
      if (claimed) {
        firedTimers.push(timerId);
        await this.stepExecution(execId, { event: "timer_fired", timer_id: timerId }, nowMs);
      }
    }

    // 2. Fire timed-out execution_input_waits.
    const dueInputs = this.sql.exec(
      `SELECT execution_id, request_id FROM execution_input_waits
       WHERE status = 'pending' AND deadline_ms IS NOT NULL AND deadline_ms <= ?
       ORDER BY deadline_ms ASC, request_id ASC`,
      nowMs,
    );
    const timedOutInputs: string[] = [];
    for (const row of dueInputs) {
      const execId = String(row.execution_id);
      const reqId = String(row.request_id);
      let claimed = false;
      this.inTransaction(() => {
        this.sql.exec(
          `UPDATE execution_input_waits
           SET status = 'timed_out', resolved_at_ms = ?
           WHERE execution_id = ? AND request_id = ? AND status = 'pending'`,
          nowMs,
          execId,
          reqId,
        );
        claimed = Number(this.sql.exec("SELECT changes() AS c")[0]?.c ?? 0) === 1;
      });
      if (claimed) {
        timedOutInputs.push(reqId);
        await this.stepExecution(
          execId,
          { event: "human_input_timed_out", request_id: reqId },
          nowMs,
        );
      }
    }

    // 3. Fire due cron triggers (deduped via webhook_deliveries slot key `cron:<id>:<slot>`).
    const dueCrons = this.sql.exec(
      `SELECT trigger_id, name, spec_json, workflow_bundle_json, next_fire_ms
       FROM triggers
       WHERE kind = 'cron' AND enabled = 1 AND next_fire_ms IS NOT NULL AND next_fire_ms <= ?
       ORDER BY next_fire_ms ASC, trigger_id ASC`,
      nowMs,
    );
    const firedCronTriggers: Array<{
      trigger_id: string;
      slot_key: string;
      execution_id: string | null;
    }> = [];
    for (const row of dueCrons) {
      const triggerId = String(row.trigger_id);
      const spec = parseJsonSafe<Record<string, unknown>>(row.spec_json, {});
      const expression = typeof spec.cron === "string" ? spec.cron : "";
      const dueSlotMs = Number(row.next_fire_ms);
      const slotKey = `cron:${triggerId}:${dueSlotMs}`;

      // Advance next_fire_ms via WASM next_cron_fire.
      let nextFireMs: number | null = null;
      if (expression) {
        const nextResp = this.wasm<{
          outcome: string;
          next_fire_at_ms?: number;
        }>({
          op: "next_cron_fire",
          expression,
          now_ms: Math.max(nowMs, dueSlotMs),
        });
        if (nextResp.outcome === "scheduled" && typeof nextResp.next_fire_at_ms === "number") {
          nextFireMs = nextResp.next_fire_at_ms;
        }
      }

      let claimed = false;
      this.inTransaction(() => {
        this.sql.exec(
          `INSERT OR IGNORE INTO webhook_deliveries (delivery_id, source, trigger_id, execution_id, received_at_ms)
           VALUES (?, 'cron', ?, NULL, ?)`,
          slotKey,
          triggerId,
          nowMs,
        );
        claimed = Number(this.sql.exec("SELECT changes() AS c")[0]?.c ?? 0) === 1;
        this.sql.exec(
          "UPDATE triggers SET last_fired_ms = ?, next_fire_ms = ? WHERE trigger_id = ?",
          nowMs,
          nextFireMs,
          triggerId,
        );
      });

      if (!claimed) continue;

      const bundlePayload = parseJsonSafe<Record<string, unknown>>(row.workflow_bundle_json, {});
      const params: Record<string, unknown> = {
        ...(isPlainObject(spec.params) ? spec.params : {}),
      };
      if (isPlainObject(spec.event_params)) {
        const eventCtx: Record<string, unknown> = {
          event: "cron",
          trigger_id: triggerId,
          slot: String(dueSlotMs),
          scheduled_at_ms: dueSlotMs,
        };
        for (const [paramName, fieldName] of Object.entries(spec.event_params)) {
          if (typeof fieldName === "string" && fieldName in eventCtx) {
            params[paramName] = eventCtx[fieldName];
          }
        }
      }

      let executionId: string | null = null;
      try {
        const submitted = await this.admitProgramOrBundle({
          body: {
            ...bundlePayload,
            params,
            ...(typeof spec.target === "string" ? { target: spec.target } : {}),
          },
          principal: `trigger:${triggerId}`,
          scope: "admin",
          spendCapMicros: null,
          nowMs,
          auditRoute: "/internal/cron",
        });
        if (submitted.ok && typeof submitted.executionId === "string") {
          executionId = submitted.executionId;
          this.sql.exec(
            "UPDATE webhook_deliveries SET execution_id = ? WHERE delivery_id = ?",
            executionId,
            slotKey,
          );
        }
      } catch {
        // Trigger delivery stays recorded with execution_id = NULL on dispatch failure.
      }
      firedCronTriggers.push({ trigger_id: triggerId, slot_key: slotKey, execution_id: executionId });
    }

    const nextAlarm = await this.scheduleNextAlarm();
    return {
      expired_leases: leaseRes.expired.length,
      retried_dispatches: retriedDispatches,
      fired_timers: firedTimers,
      timed_out_inputs: timedOutInputs,
      fired_cron_triggers: firedCronTriggers,
      next_alarm_at_ms: nextAlarm,
    };
  }

  private buildPlacementNodes(): Array<Record<string, unknown>> {
    const connectedIds = new Set(this.listAuthenticatedSessions("node").map((s) => s.id));
    const nodeRows = this.sql.exec(
      `SELECT n.node_id, n.node_name, n.slots, n.state, n.isolation_class,
              n.build_cache_available, n.availability, l.lapsed, l.open_attempts_json
       FROM nodes n LEFT JOIN node_leases l ON l.node_id = n.node_id
       ORDER BY n.node_id ASC`,
    );
    return nodeRows.map((r) => {
      const openAttempts = parseJsonSafe<unknown[]>(r.open_attempts_json, []);
      const nodeId = String(r.node_id);
      return {
        node_id: nodeId,
        node_name: String(r.node_name),
        online: connectedIds.has(nodeId),
        revoked: String(r.state) === "revoked",
        lease_lapsed: r.lapsed === null ? true : Number(r.lapsed) !== 0,
        containment_certified: true,
        isolation_class:
          String(r.isolation_class || "oci").toLowerCase() === "microvm"
            ? "micro_vm"
            : String(r.isolation_class || "oci"),
        build_cache_available: Number(r.build_cache_available) !== 0,
        availability: String(r.availability || "always_on"),
        slots: Number(r.slots),
        active_attempts: openAttempts.length,
        capabilities: [],
      };
    });
  }

  private findOnlineCompileNode(): { nodeId: string; publicKeyHex: string } | null {
    const connectedIds = new Set(this.listAuthenticatedSessions("node").map((s) => s.id));
    if (connectedIds.size === 0) return null;
    const rows = this.sql.exec(
      `SELECT n.node_id, n.public_key_hex, n.state, l.lapsed
       FROM nodes n LEFT JOIN node_leases l ON l.node_id = n.node_id
       WHERE n.state != 'revoked'
       ORDER BY n.node_id ASC`,
    );
    for (const r of rows) {
      const nodeId = String(r.node_id);
      const lapsed = r.lapsed === null ? false : Number(r.lapsed) !== 0;
      if (connectedIds.has(nodeId) && !lapsed) {
        return { nodeId, publicKeyHex: String(r.public_key_hex) };
      }
    }
    return null;
  }

  private resolveAgentDispatchSpec(
    agentLabel: string,
    stageDef: Record<string, unknown> | undefined,
  ): {
    adapter: ControlAgentProfile["adapter"];
    model: string;
    credentialRef?: ControlAgentProfile["credentialRef"];
    protocol: GatewayModelProtocol;
    loginMode: GatewayLoginMode;
  } {
    const configured = this.config.agents?.[agentLabel];
    if (configured) {
      return {
        adapter: configured.adapter,
        model: configured.model,
        credentialRef: configured.credentialRef,
        protocol: configured.protocol,
        loginMode: configured.loginMode,
      };
    }
    if (this.config.gatewayControlToken) {
      throw new Error(
        `unknown_agent_profile: stage agent '${agentLabel}' is not configured in KATA_AGENTS_JSON`,
      );
    }
    const policies = isPlainObject(stageDef?.policies)
      ? (stageDef!.policies as Record<string, unknown>)
      : null;
    const modelHint =
      typeof policies?.model_hint === "string" && policies.model_hint.trim().length > 0
        ? policies.model_hint.trim()
        : "default";
    return {
      adapter: "nanocode_anthropic",
      model: modelHint,
      protocol: "anthropic_messages",
      loginMode: "api_key",
    };
  }

  private maybeMintEscrowSliceInTx(
    execId: string,
    attemptId: string,
    nodeId: string,
    nodeIncarnation: number,
    nowMs: number,
    plan: StepperPostCommitPlan,
  ): {
    slice_id: string;
    gateway_id: string;
    grant_tokens: number | null;
    grant_cost_micros: number | null;
    scope_bounds: Array<{
      scope_id: string;
      max_tokens: number | null;
      max_cost_micros: number | null;
    }>;
  } | null {
    const gw = this.findAuthenticatedSocket("gateway");
    const execRow = this.sql.exec(
      "SELECT submitted_by FROM executions WHERE execution_id = ?",
      execId,
    )[0];
    const submittedBy = execRow?.submitted_by ? String(execRow.submitted_by) : null;
    const existingScopeRows = this.sql.exec(
      `SELECT * FROM gateway_budget_scopes
       WHERE execution_id = ? OR scope_id = ?`,
      execId,
      submittedBy ? `principal:${submittedBy}` : "__none__",
    );
    if (!gw && existingScopeRows.length === 0) {
      return null;
    }
    const gatewayId = gw?.id ?? "gateway-default";
    const sliceId = `slice-${attemptId}`;
    const existingScopes = existingScopeRows.map((s) => ({
      scope_id: String(s.scope_id),
      ...(s.execution_id !== null ? { execution_id: String(s.execution_id) } : {}),
      ...(s.token_limit !== null ? { token_limit: Number(s.token_limit) } : {}),
      tokens_escrowed: Number(s.tokens_escrowed),
      tokens_spent: Number(s.tokens_spent),
      ...(s.cost_limit_micros !== null ? { cost_limit_micros: Number(s.cost_limit_micros) } : {}),
      cost_escrowed_micros: Number(s.cost_escrowed_micros),
      cost_spent_micros: Number(s.cost_spent_micros),
      ...(s.frozen_reason !== null ? { frozen_reason: String(s.frozen_reason) } : {}),
      created_at_ms: Number(s.created_at_ms),
    }));
    const scopes =
      existingScopes.length > 0
        ? existingScopes.map((s) => ({
            scope_id: s.scope_id,
            ...(s.token_limit !== undefined ? { token_limit: s.token_limit } : {}),
            ...(s.cost_limit_micros !== undefined
              ? { cost_limit_micros: s.cost_limit_micros }
              : {}),
          }))
        : [{ scope_id: `exec:${execId}` }];

    const resp = this.wasm<Record<string, unknown>>({
      op: "escrow_mint_slice",
      slice_id: sliceId,
      gateway_id: gatewayId,
      gateway_generation: 1,
      execution_id: execId,
      attempt_id: attemptId,
      node_id: nodeId,
      node_incarnation: nodeIncarnation,
      scopes,
      ...(submittedBy ? { submitted_by: submittedBy } : {}),
      desired_chunk_tokens: 100_000,
      desired_chunk_cost_micros: 1_000_000,
      existing_scopes: existingScopes,
      now_ms: nowMs,
    });
    if (resp.outcome !== "granted" || !isPlainObject(resp.slice)) {
      return null;
    }
    const slice = resp.slice;
    const updatedScopes = Array.isArray(resp.updated_scopes)
      ? (resp.updated_scopes as Array<Record<string, unknown>>)
      : [];
    this.sql.exec(
      `INSERT INTO gateway_slices (
         slice_id, gateway_id, gateway_generation, execution_id, attempt_id, node_id,
         node_incarnation, status, grant_tokens, grant_cost_micros, spent_tokens,
         spent_cost_micros, has_unknown_usage, scopes_json, created_at_ms
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      String(slice.slice_id),
      String(slice.gateway_id),
      Number(slice.gateway_generation ?? 1),
      String(slice.execution_id),
      String(slice.attempt_id),
      String(slice.node_id),
      Number(slice.node_incarnation ?? 0),
      String(slice.status ?? "open"),
      slice.grant_tokens !== undefined && slice.grant_tokens !== null
        ? Number(slice.grant_tokens)
        : null,
      slice.grant_cost_micros !== undefined && slice.grant_cost_micros !== null
        ? Number(slice.grant_cost_micros)
        : null,
      Number(slice.spent_tokens ?? 0),
      Number(slice.spent_cost_micros ?? 0),
      slice.has_unknown_usage ? 1 : 0,
      JSON.stringify(slice.scope_ids ?? []),
      Number(slice.created_at_ms ?? nowMs),
    );
    for (const sc of updatedScopes) {
      this.sql.exec(
        `INSERT INTO gateway_budget_scopes (
           scope_id, execution_id, token_limit, tokens_escrowed, tokens_spent,
           cost_limit_micros, cost_escrowed_micros, cost_spent_micros, frozen_reason, created_at_ms
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(scope_id) DO UPDATE SET
           token_limit = excluded.token_limit,
           tokens_escrowed = excluded.tokens_escrowed,
           tokens_spent = excluded.tokens_spent,
           cost_limit_micros = excluded.cost_limit_micros,
           cost_escrowed_micros = excluded.cost_escrowed_micros,
           cost_spent_micros = excluded.cost_spent_micros,
           frozen_reason = excluded.frozen_reason`,
        String(sc.scope_id),
        sc.execution_id ? String(sc.execution_id) : execId,
        sc.token_limit !== undefined && sc.token_limit !== null ? Number(sc.token_limit) : null,
        Number(sc.tokens_escrowed ?? 0),
        Number(sc.tokens_spent ?? 0),
        sc.cost_limit_micros !== undefined && sc.cost_limit_micros !== null
          ? Number(sc.cost_limit_micros)
          : null,
        Number(sc.cost_escrowed_micros ?? 0),
        Number(sc.cost_spent_micros ?? 0),
        sc.frozen_reason ? String(sc.frozen_reason) : null,
        Number(sc.created_at_ms ?? nowMs),
      );
    }
    const escrowSummary = this.buildExecutionEscrowSummary(execId, nowMs);
    if (escrowSummary) {
      plan.broadcasts.push({ eventType: "escrow", executionId: execId, data: escrowSummary });
    }
    const grantTokens =
      slice.grant_tokens !== undefined && slice.grant_tokens !== null
        ? Number(slice.grant_tokens)
        : null;
    const grantCostMicros =
      slice.grant_cost_micros !== undefined && slice.grant_cost_micros !== null
        ? Number(slice.grant_cost_micros)
        : null;
    const scopeBounds = scopes.map((sc) => ({
      scope_id: sc.scope_id,
      max_tokens: sc.token_limit !== undefined ? sc.token_limit : null,
      max_cost_micros: sc.cost_limit_micros !== undefined ? sc.cost_limit_micros : null,
    }));
    return {
      slice_id: sliceId,
      gateway_id: gatewayId,
      grant_tokens: grantTokens,
      grant_cost_micros: grantCostMicros,
      scope_bounds: scopeBounds,
    };
  }

  private async settleOpenSliceAsync(
    sliceId: string,
    execId: string,
    fallbackInputTokens: number,
    fallbackOutputTokens: number,
    fallbackCostMicros: number,
    reason: string,
    nowMs: number,
  ): Promise<void> {
    const sliceRow = this.sql.exec(
      "SELECT * FROM gateway_slices WHERE slice_id = ? AND status != 'settled'",
      sliceId,
    )[0];
    if (!sliceRow) return;

    let inputTokens = Math.max(0, fallbackInputTokens);
    let outputTokens = Math.max(0, fallbackOutputTokens);
    let totalTokens = inputTokens + outputTokens;
    let safeCost = Math.max(0, fallbackCostMicros);
    let hasUnknownUsage = false;
    let freezeReason: string | null = null;
    let adoptedMarks: Array<Record<string, unknown>> = [];
    let gatewayGen = Number(sliceRow.gateway_generation ?? 1);
    const gatewayId = String(sliceRow.gateway_id);

    if (this.config.gatewayControlToken) {
      try {
        const bodyB64 = encodeBase64Bytes(new TextEncoder().encode(JSON.stringify({ reason })));
        const resp = await this.invokeGatewayHttp(
          gatewayId,
          "POST",
          `/control/v1/slices/${encodeURIComponent(sliceId)}/revoke`,
          [
            ["authorization", `Bearer ${this.config.gatewayControlToken}`],
            ["content-type", "application/json"],
          ],
          bodyB64,
        );
        if (resp.status !== 200) {
          hasUnknownUsage = true;
          freezeReason = `gateway_revoke_failed: HTTP ${resp.status}`;
        } else {
          const decodedText = new TextDecoder().decode(decodeBase64Bytes(resp.body_b64));
          const closed = parseJsonSafe<Record<string, unknown>>(decodedText, {});
          if (typeof closed.gateway_generation === "number") {
            gatewayGen = closed.gateway_generation;
          }
          const marks = Array.isArray(closed.marks)
            ? (closed.marks as Array<Record<string, unknown>>)
            : [];
          adoptedMarks = marks;
          let sumIn = 0;
          let sumOut = 0;
          for (const m of marks) {
            const term = isPlainObject(m.terminal) ? m.terminal : null;
            if (term?.kind === "completed" && isPlainObject(term.usage)) {
              sumIn += Math.max(0, Number(term.usage.input_tokens ?? 0));
              sumOut += Math.max(0, Number(term.usage.output_tokens ?? 0));
            }
          }
          inputTokens = sumIn;
          outputTokens = sumOut;
          totalTokens =
            typeof closed.total_tokens_used === "number"
              ? Math.max(0, closed.total_tokens_used)
              : sumIn + sumOut;
          safeCost =
            typeof closed.total_cost_micros_used === "number"
              ? Math.max(0, closed.total_cost_micros_used)
              : 0;
          if (closed.has_unknown_usage === true) {
            hasUnknownUsage = true;
            freezeReason = "gateway_unknown_usage";
          }
        }
      } catch (err) {
        hasUnknownUsage = true;
        freezeReason = `gateway_revoke_failed: ${err instanceof Error ? err.message : String(err)}`;
      }
    }

    this.inTransaction(() => {
      for (const m of adoptedMarks) {
        const term = isPlainObject(m.terminal) ? m.terminal : null;
        const termKind = String(term?.kind ?? "unknown");
        const usage =
          termKind === "completed" && isPlainObject(term?.usage)
            ? (term!.usage as Record<string, unknown>)
            : null;
        this.sql.exec(
          `INSERT OR IGNORE INTO adopted_gateway_marks (
             gateway_id, gateway_generation, mark_seq, slice_id, attempt_id,
             input_tokens, output_tokens, cache_read_tokens, cache_write_tokens,
             cost_micros, is_unknown, terminal_kind, adopted_at_ms
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          gatewayId,
          Number(m.gateway_generation ?? gatewayGen),
          Number(m.mark_seq ?? 0),
          String(m.slice_id ?? sliceId),
          String(m.attempt_id ?? sliceRow.attempt_id ?? ""),
          Math.max(0, Number(usage?.input_tokens ?? 0)),
          Math.max(0, Number(usage?.output_tokens ?? 0)),
          Math.max(0, Number(usage?.cache_read_tokens ?? 0)),
          Math.max(0, Number(usage?.cache_creation_tokens ?? 0)),
          Math.max(0, Number(usage?.cost_micros ?? 0)),
          termKind === "unknown" || termKind === "open" ? 1 : 0,
          termKind,
          nowMs,
        );
      }
      this.sql.exec(
        `UPDATE gateway_slices
         SET status = 'settled', gateway_generation = ?, spent_tokens = ?, spent_cost_micros = ?,
             has_unknown_usage = ?, settled_at_ms = ?
         WHERE slice_id = ?`,
        gatewayGen,
        totalTokens,
        safeCost,
        hasUnknownUsage ? 1 : 0,
        nowMs,
        sliceId,
      );
      this.sql.exec(
        `UPDATE executions
         SET cost_micro_usd = cost_micro_usd + ?,
             gateway_settled_micro_usd = gateway_settled_micro_usd + ?,
             input_tokens = input_tokens + ?,
             output_tokens = output_tokens + ?
         WHERE execution_id = ?`,
        safeCost,
        safeCost,
        inputTokens,
        outputTokens,
        execId,
      );
      const scopeIds = parseJsonSafe<string[]>(sliceRow.scopes_json, []);
      const grantTok = Number(sliceRow.grant_tokens ?? 0);
      const grantCost = Number(sliceRow.grant_cost_micros ?? 0);
      for (const scopeId of scopeIds) {
        this.sql.exec(
          `UPDATE gateway_budget_scopes
           SET tokens_escrowed = MAX(0, tokens_escrowed - ?),
               tokens_spent = tokens_spent + ?,
               cost_escrowed_micros = MAX(0, cost_escrowed_micros - ?),
               cost_spent_micros = cost_spent_micros + ?,
               frozen_reason = COALESCE(frozen_reason, ?)
           WHERE scope_id = ?`,
          grantTok,
          totalTokens,
          grantCost,
          safeCost,
          freezeReason,
          scopeId,
        );
      }
    });
    const escrowSummary = this.buildExecutionEscrowSummary(execId, nowMs);
    if (escrowSummary) {
      this.broadcastCockpitEvent("escrow", execId, escrowSummary);
    }
  }

  /** Must be called INSIDE an active `inTransaction` block. */
  private persistStepperSnapshotInTx(
    execId: string,
    snapshot: Record<string, unknown>,
    eventRecord: Record<string, unknown> | null,
    nowMs: number,
    plan: StepperPostCommitPlan,
  ): void {
    const stagesMap = isPlainObject(snapshot.stages) ? snapshot.stages : {};
    const stageList = Object.values(stagesMap).map((st) => {
      const s = st as Record<string, unknown>;
      return {
        stage_id: String(s.stage_id ?? ""),
        status: String(s.status ?? "pending"),
        ...(s.error ? { error: String(s.error) } : {}),
        ...(s.output !== undefined ? { output: s.output } : {}),
      };
    });
    const budget = isPlainObject(snapshot.budget) ? snapshot.budget : {};
    const budgetMicro = Number(budget.workflow_micro_usd ?? 0);
    const transitions = Array.isArray(snapshot.transitions)
      ? (snapshot.transitions as Array<Record<string, unknown>>)
      : [];

    this.sql.exec(
      `UPDATE executions
       SET status = ?,
           stepper_snapshot_json = ?,
           outputs_json = ?,
           error = ?,
           cancel_requested = ?,
           pause_requested = ?,
           started_at_ms = ?,
           finished_at_ms = ?,
           cost_micro_usd = MAX(cost_micro_usd, ?),
           stages_json = ?,
           next_transition_seq = ?
       WHERE execution_id = ?`,
      String(snapshot.status ?? "pending"),
      JSON.stringify(snapshot),
      isPlainObject(snapshot.outputs) && Object.keys(snapshot.outputs).length > 0
        ? JSON.stringify(snapshot.outputs)
        : null,
      snapshot.error ? String(snapshot.error) : null,
      snapshot.cancel_requested ? 1 : 0,
      snapshot.pause_requested ? 1 : 0,
      snapshot.started_at_ms !== undefined && snapshot.started_at_ms !== null
        ? Number(snapshot.started_at_ms)
        : null,
      snapshot.finished_at_ms !== undefined && snapshot.finished_at_ms !== null
        ? Number(snapshot.finished_at_ms)
        : null,
      budgetMicro,
      JSON.stringify(stageList),
      Number(snapshot.next_transition_seq ?? 2),
      execId,
    );

    if (eventRecord) {
      const maxSeqRow = this.sql.exec(
        "SELECT COALESCE(MAX(seq), 0) AS m FROM execution_stepper_events WHERE execution_id = ?",
        execId,
      )[0];
      const nextSeq = Number(maxSeqRow?.m ?? 0) + 1;
      this.sql.exec(
        `INSERT INTO execution_stepper_events (execution_id, seq, event_json, recorded_at_ms)
         VALUES (?, ?, ?, ?)`,
        execId,
        nextSeq,
        JSON.stringify(eventRecord),
        nowMs,
      );
    }

    for (const tr of transitions) {
      this.sql.exec(
        `INSERT OR IGNORE INTO execution_transitions
           (execution_id, seq, from_status, to_status, reason, actor, recorded_at_ms)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
        String(tr.execution_id ?? execId),
        Number(tr.seq),
        String(tr.from_status ?? "pending"),
        String(tr.to_status ?? "pending"),
        tr.reason ? String(tr.reason) : null,
        tr.actor ? String(tr.actor) : null,
        Number(tr.recorded_at_ms ?? nowMs),
      );
      if (Number(this.sql.exec("SELECT changes() AS c")[0]?.c ?? 0) === 1) {
        const seqNum = Number(tr.seq);
        plan.broadcasts.push({
          eventType: "ledger",
          executionId: execId,
          seq: seqNum,
          data: {
            execution_id: execId,
            assignment_id: `${execId}#${seqNum}`,
            stage_name: "",
            seq: seqNum,
            from_status: String(tr.from_status ?? "pending"),
            to_status: String(tr.to_status ?? "pending"),
            new_status: {
              kind: String(tr.to_status ?? "pending"),
              reason: tr.reason ? String(tr.reason) : null,
            },
            reason: tr.reason ? String(tr.reason) : null,
            actor: tr.actor ? String(tr.actor) : null,
            recorded_at_ms: Number(tr.recorded_at_ms ?? nowMs),
          },
        });
      }
    }
  }

  private resolveEnvironmentAndPlatformIds(): {
    environmentIdHex: string;
    platformIdHex: string;
  } {
    let envHex = isHex64(this.config.defaultEnvironmentIdHex)
      ? this.config.defaultEnvironmentIdHex.trim().toLowerCase()
      : "";
    if (!envHex) {
      const latestCas = this.sql.exec(
        "SELECT sha256 FROM cas_objects ORDER BY created_at_ms DESC LIMIT 1",
      )[0];
      if (latestCas?.sha256 && isHex64(String(latestCas.sha256))) {
        envHex = String(latestCas.sha256).toLowerCase();
      } else {
        envHex = "00".repeat(32);
      }
    }
    const platHex = isHex64(this.config.defaultPlatformIdHex)
      ? this.config.defaultPlatformIdHex.trim().toLowerCase()
      : "01".repeat(32);
    return { environmentIdHex: envHex, platformIdHex: platHex };
  }

  /**
   * Place a `dispatch_command` / `dispatch_agent` effect inside the active transaction.
   * When placed, assembles a 100% canonical Rust `Capsule` + exact `ControlToNodeFrame::Dispatch(
   * DispatchFrame::Capsule(CapsuleAssignment))` via WASM `assemble_capsule_dispatch`,
   * records `cas_objects` + `node_leases.open_attempts_json` + optional escrow slice,
   * and enqueues CAS blob uploads + wire dispatch frame in `plan`.
   * When unplaced (no free slots / offline), persists a durable `execution_timers`
   * (`kind = 'dispatch_retry'`) row in the same transaction so the stage wakes automatically
   * on worker `welcome` / `lease_renew` / `attempt_settled` or DO `alarm()`.
   */
  private placeAndPersistDispatchInTx(
    execId: string,
    program: Record<string, unknown>,
    eff: Record<string, unknown>,
    nowMs: number,
    plan: StepperPostCommitPlan,
  ): boolean {
    const programStages = isPlainObject(program.stages) ? program.stages : {};
    const effKind = String(eff.effect ?? "");
    const runtimeStage = String(eff.runtime_stage ?? "");
    const baseStage = String(eff.base_stage ?? runtimeStage);
    const retryTimerId = `retry:${execId}:${runtimeStage}`;
    const stageDef = isPlainObject(programStages[baseStage])
      ? (programStages[baseStage] as Record<string, unknown>)
      : undefined;
    const execClass = isPlainObject(stageDef?.execution_class)
      ? (stageDef!.execution_class as Record<string, unknown>)
      : null;
    const containment = String(execClass?.containment ?? "").toLowerCase();
    const network = String(execClass?.network ?? "").toLowerCase();
    const policiesObj = isPlainObject(stageDef?.policies)
      ? (stageDef!.policies as Record<string, unknown>)
      : null;
    const sbRef = isPlainObject(policiesObj?.sandbox)
      ? (policiesObj!.sandbox as Record<string, unknown>)
      : null;
    let sbProfile: Record<string, unknown> | null = null;
    if (sbRef?.kind === "inline" && isPlainObject(sbRef.data)) {
      sbProfile = sbRef.data as Record<string, unknown>;
    } else if (sbRef?.kind === "named" && typeof sbRef.data === "string") {
      const profilesMap = isPlainObject(program.sandbox_profiles)
        ? (program.sandbox_profiles as Record<string, unknown>)
        : null;
      if (profilesMap && isPlainObject(profilesMap[sbRef.data])) {
        sbProfile = profilesMap[sbRef.data] as Record<string, unknown>;
      }
    }
    const authoredIso = typeof sbProfile?.isolation === "string" ? sbProfile.isolation.toLowerCase() : "";
    const requiredIsolation =
      authoredIso === "micro_vm" || authoredIso === "microvm" || containment.includes("micro")
        ? "micro_vm"
        : "oci";
    const workKind =
      effKind === "dispatch_agent"
        ? "agent"
        : network.includes("egress")
          ? "egress_shell"
          : "offline_shell";
    const requiresBuildCache = Boolean(policiesObj?.build_cache ?? stageDef?.build_cache);

    const placementResp = this.wasm<Record<string, unknown>>({
      op: "place_stage",
      request: {
        stage_id: runtimeStage,
        work_kind: workKind,
        required_isolation: requiredIsolation,
        requires_build_cache: requiresBuildCache,
        required_capabilities: [],
      },
      nodes: this.buildPlacementNodes(),
    });

    if (placementResp.decision !== "placed") {
      this.sql.exec(
        `INSERT OR REPLACE INTO execution_timers (
           timer_id, execution_id, stage_id, kind, payload_json, due_at_ms, fired_at_ms
         ) VALUES (?, ?, ?, 'dispatch_retry', ?, ?, NULL)`,
        retryTimerId,
        execId,
        runtimeStage,
        JSON.stringify(eff),
        nowMs + DISPATCH_RETRY_DELAY_MS,
      );
      plan.needsAlarmReschedule = true;
      return false;
    }

    const nodeId = String(placementResp.node_id);
    const nodeSess = this.findAuthenticatedSocket("node", nodeId);
    const attemptId = encodeUlid(nowMs, this.rngHexFn());
    const commandId = encodeUlid(nowMs, this.rngHexFn());
    const wireExecUlid = ensureWireUlid(execId, nowMs);
    const ctrlMeta = this.getControlMeta();
    const leaseEpoch = Number(nodeSess?.meta.incarnation ?? 1);
    const timeoutMs = Number(eff.timeout_ms ?? 3_600_000);
    const renderedPrompt =
      effKind === "dispatch_command"
        ? String(eff.command ?? "")
        : String(eff.prompt ?? "");
    const { environmentIdHex, platformIdHex } = this.resolveEnvironmentAndPlatformIds();

    let agentSpec: ReturnType<ControlDOEngine["resolveAgentDispatchSpec"]> | null = null;
    if (effKind === "dispatch_agent") {
      const stageOp = isPlainObject(stageDef?.op) ? (stageDef!.op as Record<string, unknown>) : null;
      const agentLabel = String(
        eff.agent_label ?? stageOp?.agent_label ?? stageOp?.agent ?? "",
      ).trim();
      agentSpec = this.resolveAgentDispatchSpec(agentLabel, stageDef);
    }

    let nodeMemoryBytes: number | undefined;
    let nodeProcessCount: number | undefined;
    const sbImage = isPlainObject(sbProfile?.image)
      ? (sbProfile!.image as Record<string, unknown>)
      : null;
    if (typeof sbImage?.memory_mb === "number" && sbImage.memory_mb > 0) {
      nodeMemoryBytes = Math.floor(sbImage.memory_mb) * 1024 * 1024;
    } else if (effKind === "dispatch_agent") {
      nodeMemoryBytes = 4 * 1024 * 1024 * 1024;
    }
    if (typeof sbImage?.pids === "number" && sbImage.pids > 0) {
      nodeProcessCount = Math.floor(sbImage.pids);
    } else if (effKind === "dispatch_agent") {
      nodeProcessCount = 256;
    }

    const assembled = this.wasm<Record<string, unknown>>({
      op: "assemble_capsule_dispatch",
      program_json: JSON.stringify(program),
      base_stage_id: baseStage,
      rendered_prompt: renderedPrompt,
      attempt_id: attemptId,
      execution_id: wireExecUlid,
      command_id: commandId,
      lease_epoch: leaseEpoch,
      placed_on: nodeId,
      worker_incarnation: Number(nodeSess?.meta.incarnation ?? 1),
      control_generation: ctrlMeta.generation,
      control_incarnation: ctrlMeta.incarnation,
      start_deadline_ms: nowMs + timeoutMs,
      environment_id_hex: environmentIdHex,
      platform_id_hex: platformIdHex,
      ...(nodeMemoryBytes !== undefined ? { node_memory_bytes: nodeMemoryBytes } : {}),
      ...(nodeProcessCount !== undefined ? { node_process_count: nodeProcessCount } : {}),
      ...(agentSpec
        ? {
            agent_adapter: agentSpec.adapter,
            agent_model: agentSpec.model,
            ...(agentSpec.credentialRef ? { agent_credential: agentSpec.credentialRef } : {}),
          }
        : {}),
    });
    if (assembled.outcome !== "assembled" || typeof assembled.dispatch_frame_json !== "string") {
      throw new Error(
        `assemble_capsule_dispatch(${execId}/${runtimeStage}) refused: ` +
          `${String(assembled.code ?? "error")}: ${String(assembled.reason ?? JSON.stringify(assembled))}`,
      );
    }

    const recordBlobInTx = (oid: unknown, b64: unknown, size: unknown) => {
      if (typeof oid !== "string" || typeof b64 !== "string" || typeof size !== "number") return;
      const norm = oid.toLowerCase();
      const already =
        this.sql.exec("SELECT 1 FROM cas_objects WHERE sha256 = ?", norm).length > 0;
      if (already) return;
      this.sql.exec(
        `INSERT OR IGNORE INTO cas_objects (sha256, size_bytes, r2_key, created_at_ms)
         VALUES (?, ?, ?, ?)`,
        norm,
        size,
        casObjectKey(norm),
        nowMs,
      );
      plan.casBlobs.push({ objectId: norm, bytesB64: b64, sizeBytes: size });
    };
    recordBlobInTx(
      assembled.empty_tree_object_id,
      assembled.empty_tree_bytes_b64,
      assembled.empty_tree_size_bytes,
    );
    if (
      typeof assembled.empty_tree_artifact_id_hex === "string" &&
      typeof assembled.empty_tree_object_id === "string" &&
      typeof assembled.empty_tree_size_bytes === "number"
    ) {
      this.sql.exec(
        `INSERT OR REPLACE INTO content_index (kind, content_id_hex, object_sha256, size_bytes, privacy, created_at_ms)
         VALUES ('artifacts', ?, ?, ?, 'public', ?)`,
        assembled.empty_tree_artifact_id_hex.toLowerCase(),
        assembled.empty_tree_object_id.toLowerCase(),
        assembled.empty_tree_size_bytes,
        nowMs,
      );
    }
    recordBlobInTx(
      assembled.capsule_object_id,
      assembled.capsule_bytes_b64,
      assembled.capsule_size_bytes,
    );
    if (assembled.prompt_object_id) {
      recordBlobInTx(
        assembled.prompt_object_id,
        assembled.prompt_bytes_b64,
        assembled.prompt_size_bytes,
      );
      if (
        typeof assembled.prompt_artifact_id_hex === "string" &&
        typeof assembled.prompt_object_id === "string" &&
        typeof assembled.prompt_size_bytes === "number"
      ) {
        this.sql.exec(
          `INSERT OR REPLACE INTO content_index (kind, content_id_hex, object_sha256, size_bytes, privacy, created_at_ms)
           VALUES ('artifacts', ?, ?, ?, 'private', ?)`,
          assembled.prompt_artifact_id_hex.toLowerCase(),
          assembled.prompt_object_id.toLowerCase(),
          assembled.prompt_size_bytes,
          nowMs,
        );
      }
    }

    let sliceGrant: ReturnType<ControlDOEngine["maybeMintEscrowSliceInTx"]> = null;
    if (effKind === "dispatch_agent") {
      sliceGrant = this.maybeMintEscrowSliceInTx(
        execId,
        attemptId,
        nodeId,
        nodeSess?.meta.incarnation ?? 0,
        nowMs,
        plan,
      );
      if (this.config.gatewayControlToken && !sliceGrant) {
        throw new Error(
          `gateway_tunnel_unavailable: cannot dispatch agent stage '${runtimeStage}' without a connected gateway tunnel`,
        );
      }
    }

    const currentOpen = this.loadOpenAttempts(nodeId).filter((a) => a.attempt_id !== attemptId);
    currentOpen.push({
      attempt_id: attemptId,
      uses_gateway_marks: effKind === "dispatch_agent",
      has_external_effects: workKind !== "offline_shell",
      frame_written: true,
      execution_id: execId,
      runtime_stage: runtimeStage,
      base_stage: baseStage,
      ...(typeof assembled.capsule_id_hex === "string"
        ? { capsule_id: assembled.capsule_id_hex }
        : {}),
      ...(typeof assembled.occurrence_id_hex === "string"
        ? { occurrence_id: assembled.occurrence_id_hex }
        : {}),
      ...(sliceGrant ? { slice_id: sliceGrant.slice_id } : {}),
    });
    this.saveOpenAttempts(nodeId, currentOpen);
    this.sql.exec(
      "UPDATE execution_timers SET fired_at_ms = ? WHERE timer_id = ? AND fired_at_ms IS NULL",
      nowMs,
      retryTimerId,
    );
    const dispatchSeqRow = this.sql.exec(
      "SELECT COALESCE(MAX(seq), 0) AS m FROM execution_stepper_events WHERE execution_id = ?",
      execId,
    )[0];
    this.sql.exec(
      `INSERT INTO execution_stepper_events (execution_id, seq, event_json, recorded_at_ms)
       VALUES (?, ?, ?, ?)`,
      execId,
      Number(dispatchSeqRow?.m ?? 0) + 1,
      JSON.stringify({
        event: "stage_dispatched",
        base_stage: baseStage,
        runtime_stage: runtimeStage,
        attempt_id: attemptId,
        node_id: nodeId,
        isolation: requiredIsolation,
      }),
      nowMs,
    );

    if (nodeSess) {
      if (sliceGrant && agentSpec && this.config.gatewayControlToken) {
        const dataUrl = this.config.gatewayTunnelDataUrls?.[sliceGrant.gateway_id];
        if (!dataUrl) {
          throw new Error(
            `gateway_data_url_missing: KATA_GATEWAY_TUNNEL_DATA_URLS has no entry for gateway '${sliceGrant.gateway_id}'`,
          );
        }
        const nodeRow = this.sql.exec(
          "SELECT public_key_hex FROM nodes WHERE node_id = ?",
          nodeId,
        )[0];
        const nodePubHex = String(nodeRow?.public_key_hex ?? nodeSess.meta.peerPublicKeyHex ?? "");
        const nodeGen = Number(nodeSess.meta.generation ?? 1);
        const nodeInc = Number(nodeSess.meta.incarnation ?? 1);
        plan.gatewaySliceGrants.push({
          gatewayId: sliceGrant.gateway_id,
          sliceId: sliceGrant.slice_id,
          execId,
          runtimeStage,
          attemptId,
          nodeId,
          request: {
            slice_id: sliceGrant.slice_id,
            attempt_id: attemptId,
            lease_epoch: leaseEpoch,
            node_id: nodeId,
            node_public_key_hex: nodePubHex,
            node_incarnation: nodeInc,
            node_generation: nodeGen,
            protocol: agentSpec.protocol,
            login_mode: agentSpec.loginMode,
            allowed_models: [agentSpec.model],
            deadline_unix_ms: nowMs + timeoutMs,
            scopes: sliceGrant.scope_bounds,
            grant_tokens: sliceGrant.grant_tokens,
            grant_cost_micros: sliceGrant.grant_cost_micros,
            model_rates: {},
          },
          wsSendsAfterGrant: [
            {
              ws: nodeSess.ws,
              payload: JSON.stringify({
                frame: "gateway_slice",
                attempt_id: attemptId,
                gateway_url: dataUrl,
                slice_id: sliceGrant.slice_id,
                login_mode: agentSpec.loginMode,
              }),
            },
            {
              ws: nodeSess.ws,
              payload: assembled.dispatch_frame_json,
            },
          ],
        });
      } else {
        if (sliceGrant) {
          const dataUrl =
            this.config.gatewayTunnelDataUrls?.[sliceGrant.gateway_id] ??
            `gateway://${sliceGrant.gateway_id}`;
          plan.wsSends.push({
            ws: nodeSess.ws,
            payload: JSON.stringify({
              frame: "gateway_slice",
              attempt_id: attemptId,
              gateway_url: dataUrl,
              slice_id: sliceGrant.slice_id,
              login_mode: agentSpec?.loginMode ?? "api_key",
            }),
          });
        }
        plan.wsSends.push({
          ws: nodeSess.ws,
          payload: assembled.dispatch_frame_json,
        });
      }
    }

    plan.broadcasts.push({
      eventType: "ledger",
      executionId: execId,
      data: {
        execution_id: execId,
        assignment_id: attemptId,
        stage_name: runtimeStage,
        new_status: { kind: "running", worker_id: nodeId },
        recorded_at_ms: nowMs,
      },
    });
    return true;
  }

  /**
   * Persist every durable SQLite side-effect emitted by WASM `init_dag` / `step_dag`
   * inside the caller's SINGLE atomic `inTransaction` block, and collect all async
   * post-commit work (WS frame writes, alarm scheduling, signed effects RPCs, child
   * spawns/wakeups) into `plan`.
   */
  private persistStepperEffectsInTx(
    execId: string,
    program: Record<string, unknown>,
    effects: Array<Record<string, unknown>>,
    nowMs: number,
    plan: StepperPostCommitPlan,
  ): void {
    for (const eff of effects) {
      const effKind = String(eff.effect ?? "");

      if (effKind === "dispatch_command" || effKind === "dispatch_agent") {
        this.placeAndPersistDispatchInTx(execId, program, eff, nowMs, plan);
        continue;
      }

      if (effKind === "park_approval_gate") {
        const gateId = String(eff.gate_id ?? makeId("gate", nowMs, this.rngHexFn()));
        const stageName = String(eff.stage_name ?? eff.runtime_stage ?? "");
        const assignmentId = String(eff.runtime_stage ?? gateId);
        const reason = String(eff.reason ?? "approval required");
        const awaitingSince = Number(eff.awaiting_since_ms ?? nowMs);
        this.sql.exec(
          `INSERT INTO execution_approvals (
             gate_id, execution_id, assignment_id, stage_name, reason, status, awaiting_since_ms
           ) VALUES (?, ?, ?, ?, ?, 'pending', ?)
           ON CONFLICT(gate_id) DO UPDATE SET
             status = 'pending',
             reason = excluded.reason,
             awaiting_since_ms = COALESCE(execution_approvals.awaiting_since_ms, excluded.awaiting_since_ms)`,
          gateId,
          execId,
          assignmentId,
          stageName,
          reason,
          awaitingSince,
        );
        plan.broadcasts.push({
          eventType: "ledger",
          executionId: execId,
          data: {
            execution_id: execId,
            assignment_id: assignmentId,
            stage_name: stageName,
            new_status: { kind: "awaiting_approval", reason },
            recorded_at_ms: nowMs,
          },
        });
        continue;
      }

      if (effKind === "park_timer" || effKind === "schedule_retry_wake") {
        const timerId = String(eff.timer_id ?? makeId("tmr", nowMs, this.rngHexFn()));
        const stageName = String(eff.stage_name ?? eff.runtime_stage ?? "");
        const timerKind = String(
          eff.kind ?? (effKind === "schedule_retry_wake" ? "retry_wake" : "durable_sleep"),
        );
        const wakeAt = Number(eff.wake_at_ms ?? nowMs);
        this.sql.exec(
          `INSERT OR REPLACE INTO execution_timers (
             timer_id, execution_id, stage_id, kind, payload_json, due_at_ms, fired_at_ms
           ) VALUES (?, ?, ?, ?, ?, ?, NULL)`,
          timerId,
          execId,
          stageName,
          timerKind,
          JSON.stringify(eff),
          wakeAt,
        );
        plan.needsAlarmReschedule = true;
        continue;
      }

      if (effKind === "park_input_wait") {
        const requestId = String(eff.request_id ?? makeId("inp", nowMs, this.rngHexFn()));
        const targetStage = String(eff.target_stage ?? "");
        const deadlineMs =
          eff.timeout_at_ms !== undefined && eff.timeout_at_ms !== null
            ? Number(eff.timeout_at_ms)
            : null;
        this.sql.exec(
          `INSERT OR REPLACE INTO execution_input_waits (
             execution_id, request_id, stage_id, status, record_json, deadline_ms, created_at_ms, resolved_at_ms
           ) VALUES (?, ?, ?, 'pending', ?, ?, ?, NULL)`,
          execId,
          requestId,
          targetStage,
          JSON.stringify(eff),
          deadlineMs,
          nowMs,
        );
        if (deadlineMs !== null) plan.needsAlarmReschedule = true;
        continue;
      }

      if (
        effKind === "execute_workspace_effect" ||
        effKind === "apply_work_delta" ||
        effKind === "merge_work_fan_in"
      ) {
        plan.effectsRpcs.push({ execId, effKind, eff });
        continue;
      }

      if (effKind === "spawn_child_execution") {
        const parentStage = String(eff.parent_stage ?? "");
        const childExecId = encodeUlid(nowMs, this.rngHexFn());
        const boundProgram = eff.bound_child_program as Record<string, unknown>;
        const childParams = isPlainObject(eff.params)
          ? Object.entries(eff.params).map(([name, value]) => ({ name, value }))
          : [];
        this.sql.exec(
          `INSERT INTO execution_children (
             child_execution_id, parent_execution_id, parent_stage_id, occurrence_path, status, created_at_ms
           ) VALUES (?, ?, ?, ?, 'pending', ?)`,
          childExecId,
          execId,
          parentStage,
          `${execId}/${parentStage}`,
          nowMs,
        );
        plan.childSpawns.push({
          parentExecId: execId,
          parentStage,
          childExecId,
          boundProgram,
          childParams,
        });
        continue;
      }

      if (effKind === "cancel_child_executions") {
        const childIds = Array.isArray(eff.child_execution_ids)
          ? eff.child_execution_ids.filter((s): s is string => typeof s === "string")
          : [];
        const reason = typeof eff.reason === "string" ? eff.reason : "parent cancelled";
        plan.childCancels.push({ parentExecId: execId, childIds, reason });
        continue;
      }

      if (effKind === "record_execution_terminal") {
        const terminalStatus = String(eff.status ?? "completed");
        const childRows = this.sql.exec(
          "SELECT parent_execution_id, parent_stage_id FROM execution_children WHERE child_execution_id = ? AND settled_at_ms IS NULL",
          execId,
        );
        if (childRows.length > 0) {
          const parentExecId = String(childRows[0].parent_execution_id);
          const parentStageId = String(childRows[0].parent_stage_id);
          const execRow = this.sql.exec(
            "SELECT outputs_json, error FROM executions WHERE execution_id = ?",
            execId,
          )[0];
          const childOutput = execRow?.outputs_json
            ? parseJsonSafe(execRow.outputs_json, null)
            : null;
          const childError = execRow?.error
            ? String(execRow.error)
            : eff.reason
              ? String(eff.reason)
              : null;
          this.sql.exec(
            "UPDATE execution_children SET status = ?, settled_at_ms = ? WHERE child_execution_id = ?",
            terminalStatus,
            nowMs,
            execId,
          );
          plan.parentWakeups.push({
            parentExecId,
            parentStageId,
            childExecId: execId,
            terminalStatus,
            childOutput,
            childError,
          });
        }
      }
    }
  }

  /** Execute all post-commit async I/O collected during an atomic stepper transaction. */
  private async executePostCommitPlan(
    plan: StepperPostCommitPlan,
    nowMs: number,
  ): Promise<void> {
    // 1. Publish canonical Capsule / empty TreeManifest / prompt blobs to R2 BEFORE
    //    sending the `ControlToNodeFrame::Dispatch` frame over `/internal/node-ws`.
    if (plan.casBlobs.length > 0) {
      const r2 = this.getR2Config();
      if (r2) {
        const doFetch = this.config.r2FetchFn ?? fetch;
        const uploaded = new Set<string>();
        for (const blob of plan.casBlobs) {
          if (uploaded.has(blob.objectId)) continue;
          uploaded.add(blob.objectId);
          const bytes = decodeBase64Bytes(blob.bytesB64);
          const sha256Hex = await sha256HexBytes(bytes);
          const signed = await presignR2Request({
            endpoint: r2.endpoint,
            bucket: r2.bucket,
            region: r2.region,
            accessKeyId: r2.accessKeyId,
            secretAccessKey: r2.secretAccessKey,
            objectKey: casObjectKey(blob.objectId),
            method: "PUT",
            expiresSeconds: PRESIGN_HEAD_EXPIRES_SECONDS,
            nowMs,
            putIntegrity: { contentLength: bytes.byteLength, contentSha256Hex: sha256Hex },
          });
          const retryDelays = [150, 400, 900];
          let putResp: Response | null = null;
          for (let attempt = 0; attempt <= retryDelays.length; attempt += 1) {
            putResp = await doFetch(signed.url, {
              method: "PUT",
              headers: {
                ...signed.requiredHeaders,
                "content-type": "application/octet-stream",
              },
              body: bytes as BodyInit,
            });
            if (putResp.ok) break;
            if ((putResp.status === 429 || putResp.status === 503) && attempt < retryDelays.length) {
              await new Promise((r) => setTimeout(r, retryDelays[attempt]));
              continue;
            }
            break;
          }
          if (!putResp || !putResp.ok) {
            throw new Error(
              `r2_cas_put_failed: PUT ${casObjectKey(blob.objectId)} returned HTTP ${putResp?.status ?? 0}`,
            );
          }
        }
      }
    }

    // 1.5. Grant gateway slices over `/internal/gateway-ws` BEFORE sending `GatewaySlice` + `Dispatch`
    //      to the worker node (ADR 0003 §5 fail-closed pre-dispatch slice journal).
    for (const grant of plan.gatewaySliceGrants) {
      let granted = false;
      let errDetail = "";
      try {
        const bodyB64 = encodeBase64Bytes(
          new TextEncoder().encode(JSON.stringify(grant.request)),
        );
        const resp = await this.invokeGatewayHttp(
          grant.gatewayId,
          "POST",
          "/control/v1/slices",
          [
            ["authorization", `Bearer ${this.config.gatewayControlToken ?? ""}`],
            ["content-type", "application/json"],
          ],
          bodyB64,
        );
        if (resp.status === 200) {
          const ackText = new TextDecoder().decode(decodeBase64Bytes(resp.body_b64));
          const ack = parseJsonSafe<Record<string, unknown>>(ackText, {});
          if (typeof ack.gateway_generation === "number") {
            this.sql.exec(
              "UPDATE gateway_slices SET gateway_generation = ? WHERE slice_id = ?",
              ack.gateway_generation,
              grant.sliceId,
            );
          }
          granted = true;
        } else {
          const errBody = new TextDecoder().decode(decodeBase64Bytes(resp.body_b64));
          errDetail = `HTTP ${resp.status}: ${errBody.slice(0, 240)}`;
        }
      } catch (err) {
        errDetail = err instanceof Error ? err.message : String(err);
      }
      if (granted) {
        for (const send of grant.wsSendsAfterGrant) {
          try {
            send.ws.send(send.payload);
          } catch {
            // Socket closed between grant and write; lease sweep handles recovery.
          }
        }
      } else {
        const sliceRow = this.sql.exec(
          "SELECT scopes_json, grant_tokens, grant_cost_micros FROM gateway_slices WHERE slice_id = ?",
          grant.sliceId,
        )[0];
        this.inTransaction(() => {
          this.sql.exec(
            "UPDATE gateway_slices SET status = 'revoked', settled_at_ms = ? WHERE slice_id = ?",
            nowMs,
            grant.sliceId,
          );
          if (sliceRow) {
            const scopeIds = parseJsonSafe<string[]>(sliceRow.scopes_json, []);
            const grantTok = Number(sliceRow.grant_tokens ?? 0);
            const grantCost = Number(sliceRow.grant_cost_micros ?? 0);
            for (const scopeId of scopeIds) {
              this.sql.exec(
                `UPDATE gateway_budget_scopes
                 SET tokens_escrowed = MAX(0, tokens_escrowed - ?),
                     cost_escrowed_micros = MAX(0, cost_escrowed_micros - ?)
                 WHERE scope_id = ?`,
                grantTok,
                grantCost,
                scopeId,
              );
            }
          }
        });
        this.recordAttemptSettled(grant.nodeId, grant.attemptId);
        await this.stepExecution(
          grant.execId,
          {
            event: "stage_failed",
            runtime_stage: grant.runtimeStage,
            error: `gateway_slice_grant_failed: ${errDetail}`,
            offline_node_loss: false,
          },
          this.nowFn(),
        );
      }
    }

    // 2. Flush wire frames (`GatewaySlice` + `ControlToNodeFrame::Dispatch`) over WS.
    for (const send of plan.wsSends) {
      try {
        send.ws.send(send.payload);
      } catch {
        // Socket may close between commit and write; lease sweep handles recovery.
      }
    }
    for (const b of plan.broadcasts) {
      this.broadcastCockpitEvent(b.eventType, b.executionId, b.data, b.seq);
    }
    if (plan.needsAlarmReschedule) {
      await this.scheduleNextAlarm();
    }

    // 3. Execute signed Effects RPCs using exact Rust `EffectsRpcRequest` / `ServerFrame` wire schema.
    for (const rpc of plan.effectsRpcs) {
      const effectsSess = this.findAuthenticatedSocket("effects");
      if (!effectsSess) continue;
      const eff = rpc.eff;
      const wireExecUlid = ensureWireUlid(rpc.execId, nowMs);
      const wsKey = {
        execution_id: wireExecUlid,
        invocation_id: null,
        stage_name: null,
      };
      try {
        if (rpc.effKind === "execute_workspace_effect") {
          const opName = String(eff.op ?? "commit").toLowerCase();
          const expectedWc = String(eff.expected_wc_commit ?? eff.candidate_commit_id ?? "");
          const delivered = String(eff.delivered_commit ?? eff.committed_commit_id ?? expectedWc);
          const effectTag = String(eff.effect_tag ?? `${rpc.execId}:${String(eff.runtime_stage ?? opName)}`);
          let rpcReq: Record<string, unknown>;
          if (opName === "park") {
            rpcReq = {
              method: "park_workspace_effect",
              key: wsKey,
              expected_wc_commit: expectedWc,
              delivered_commit: delivered,
              effect_tag: effectTag,
            };
          } else if (opName === "promote") {
            const pin =
              typeof eff.tree_id === "string" && eff.tree_id.trim().length > 0
                ? { pinned: eff.tree_id.trim() }
                : "unpinned";
            rpcReq = {
              method: "promote_workspace_effect",
              key: wsKey,
              pin,
              expected_wc_commit: expectedWc,
              delivered_commit: delivered,
              effect_tag: effectTag,
              landing_branch: typeof eff.landing_branch === "string" ? eff.landing_branch : null,
            };
          } else if (opName === "teardown") {
            rpcReq = {
              method: "teardown_workspace_effect",
              key: wsKey,
              effect_tag: effectTag,
            };
          } else {
            rpcReq = {
              method: "commit_workspace_effect",
              key: wsKey,
              expected_wc_commit: expectedWc,
              effect_tag: effectTag,
            };
          }
          const reply = (await this.invokeEffectsRpc(rpcReq, effectsSess.id)) as Record<string, unknown>;
          const committed = isPlainObject(reply.committed) ? reply.committed : null;
          const parked = isPlainObject(reply.parked) ? reply.parked : null;
          const promoted = isPlainObject(reply.promoted) ? reply.promoted : null;
          const outputPayload = committed ?? parked ?? promoted ?? reply;
          const newCandidate =
            typeof committed?.new_wc_commit_id === "string"
              ? committed.new_wc_commit_id
              : typeof reply.new_candidate_commit_id === "string"
                ? reply.new_candidate_commit_id
                : undefined;
          const newCommitted =
            typeof committed?.commit_sha === "string"
              ? committed.commit_sha
              : typeof promoted?.commit_sha === "string"
                ? promoted.commit_sha
                : typeof parked?.commit_sha === "string"
                  ? parked.commit_sha
                  : typeof reply.new_committed_commit_id === "string"
                    ? reply.new_committed_commit_id
                    : undefined;
          await this.stepExecution(
            rpc.execId,
            {
              event: "workspace_effect_completed",
              runtime_stage: String(eff.runtime_stage),
              op: eff.op,
              output: outputPayload,
              ...(newCandidate ? { new_candidate_commit_id: newCandidate } : {}),
              ...(newCommitted ? { new_committed_commit_id: newCommitted } : {}),
              ...(typeof reply.new_tree_id === "string" ? { new_tree_id: reply.new_tree_id } : {}),
            },
            this.nowFn(),
          );
        } else if (rpc.effKind === "apply_work_delta" || rpc.effKind === "merge_work_fan_in") {
          const handle = isPlainObject(eff.handle)
            ? eff.handle
            : {
                key: wsKey,
                path: String(eff.workspace_path ?? ""),
                backend: "Jj",
              };
          const delta = isPlainObject(eff.delta)
            ? eff.delta
            : {
                schema_version: 1,
                base: isPlainObject(eff.base_tree_ref)
                  ? eff.base_tree_ref
                  : {
                      schema_version: 14,
                      id: "59ee48d75ae4b4741c2a7cfcbe2b998fa6dab8df43c8599235cdc0c869ef97c7",
                      object_id: "7d5a11b709835ed635ec26632de4360b3d6f9d5de8498fc7fd79253c2b2220b4",
                      size_bytes: 33,
                      privacy: "public",
                    },
                changes: [],
              };
          const reply = (await this.invokeEffectsRpc(
            {
              method: "apply_work_delta",
              handle,
              expected_wc_commit: String(eff.expected_wc_commit ?? ""),
              delta,
              effect_tag: String(eff.effect_tag ?? `${rpc.execId}:${String(eff.runtime_stage ?? eff.join_stage ?? "delta")}`),
            },
            effectsSess.id,
          )) as Record<string, unknown>;
          const applied = isPlainObject(reply.applied) ? reply.applied : reply;
          const commitId =
            typeof applied.commit_id === "string"
              ? applied.commit_id
              : typeof reply.new_candidate_commit_id === "string"
                ? reply.new_candidate_commit_id
                : undefined;
          const treeId =
            typeof applied.tree_id === "string"
              ? applied.tree_id
              : typeof reply.new_tree_id === "string"
                ? reply.new_tree_id
                : undefined;
          if (rpc.effKind === "apply_work_delta") {
            await this.stepExecution(
              rpc.execId,
              {
                event: "work_delta_applied",
                runtime_stage: String(eff.runtime_stage),
                work_coordinate: String(eff.work_coordinate),
                ...(commitId ? { new_candidate_commit_id: commitId } : {}),
                ...(treeId ? { new_tree_id: treeId } : {}),
              },
              this.nowFn(),
            );
          } else {
            await this.stepExecution(
              rpc.execId,
              {
                event: "work_fan_in_merged",
                join_stage: String(eff.join_stage),
                target_coordinate: String(eff.target_coordinate),
                ...(commitId ? { new_candidate_commit_id: commitId } : {}),
                ...(treeId ? { new_tree_id: treeId } : {}),
                ...(Array.isArray(reply.contested_paths)
                  ? { contested_paths: reply.contested_paths }
                  : {}),
              },
              this.nowFn(),
            );
          }
        }
      } catch (err) {
        const errMsg = err instanceof Error ? err.message : String(err);
        if (rpc.effKind === "execute_workspace_effect") {
          await this.stepExecution(
            rpc.execId,
            {
              event: "workspace_effect_failed",
              runtime_stage: String(eff.runtime_stage),
              op: eff.op,
              error: errMsg,
            },
            this.nowFn(),
          );
        } else if (rpc.effKind === "apply_work_delta" || rpc.effKind === "merge_work_fan_in") {
          const targetStage = String(eff.runtime_stage ?? eff.join_stage ?? "");
          if (targetStage) {
            await this.stepExecution(
              rpc.execId,
              {
                event: "stage_failed",
                runtime_stage: targetStage,
                reason: `${rpc.effKind} failed: ${errMsg}`,
                retryable: false,
              },
              this.nowFn(),
            );
          }
        }
      }
    }

    for (const spawn of plan.childSpawns) {
      await this.stepExecution(
        spawn.parentExecId,
        {
          event: "child_execution_spawned",
          parent_stage: spawn.parentStage,
          child_execution_id: spawn.childExecId,
        },
        nowMs,
      );
      await this.initCompiledExecution({
        execId: spawn.childExecId,
        programObj: spawn.boundProgram,
        programJson: JSON.stringify(spawn.boundProgram),
        programHash: String(spawn.boundProgram.program_hash ?? ""),
        invocationParams: spawn.childParams,
        principal: `parent:${spawn.parentExecId}`,
        scope: "admin",
        repo: null,
        spendCapMicros: null,
        nowMs,
        auditRoute: "/internal/subworkflow",
      });
    }

    for (const cancel of plan.childCancels) {
      for (const cid of cancel.childIds) {
        await this.stepExecution(
          cid,
          { event: "cancel_requested", actor: `parent:${cancel.parentExecId}`, reason: cancel.reason },
          nowMs,
        );
      }
    }

    for (const wake of plan.parentWakeups) {
      await this.stepExecution(
        wake.parentExecId,
        {
          event: "child_execution_terminal",
          parent_stage: wake.parentStageId,
          child_execution_id: wake.childExecId,
          status: wake.terminalStatus,
          ...(wake.childOutput !== null ? { output: wake.childOutput } : {}),
          ...(wake.childError !== null ? { error: wake.childError } : {}),
        },
        nowMs,
      );
    }
  }

  /** Advance one stepper-backed execution by a single `StepEvent` atomically and run post-commit I/O. */
  async stepExecution(
    execId: string,
    event: Record<string, unknown>,
    nowMs = this.nowFn(),
  ): Promise<{ snapshot: Record<string, unknown>; effects: Array<Record<string, unknown>> } | null> {
    const rows = this.sql.exec(
      "SELECT program_json, stepper_snapshot_json FROM executions WHERE execution_id = ?",
      execId,
    );
    if (rows.length === 0 || !rows[0].program_json || !rows[0].stepper_snapshot_json) {
      return null;
    }
    const program = JSON.parse(String(rows[0].program_json)) as Record<string, unknown>;
    const snapshot = JSON.parse(String(rows[0].stepper_snapshot_json)) as Record<string, unknown>;

    const resp = this.wasm<Record<string, unknown>>({
      op: "step_dag",
      program,
      snapshot,
      event,
      now_ms: nowMs,
    });
    if (resp.kind === "error") {
      throw new Error(`step_dag(${execId}) failed: ${String(resp.message ?? resp.code)}`);
    }
    const nextSnapshot = resp.snapshot as Record<string, unknown>;
    const effects = Array.isArray(resp.effects)
      ? (resp.effects as Array<Record<string, unknown>>)
      : [];

    const plan = emptyPostCommitPlan();
    this.inTransaction(() => {
      this.persistStepperSnapshotInTx(execId, nextSnapshot, event, nowMs, plan);
      this.persistStepperEffectsInTx(execId, program, effects, nowMs, plan);
    });
    await this.executePostCommitPlan(plan, nowMs);
    return { snapshot: nextSnapshot, effects };
  }

  /** Execute every `StepEffect` emitted by WASM `init_dag` / `step_dag` atomically. */
  async runStepperEffects(
    execId: string,
    program: Record<string, unknown>,
    effects: Array<Record<string, unknown>>,
    nowMs = this.nowFn(),
  ): Promise<void> {
    const plan = emptyPostCommitPlan();
    this.inTransaction(() => {
      this.persistStepperEffectsInTx(execId, program, effects, nowMs, plan);
    });
    await this.executePostCommitPlan(plan, nowMs);
  }

  private async initCompiledExecution(opts: {
    execId: string;
    programObj: Record<string, unknown>;
    programJson: string;
    programHash: string;
    invocationParams: Array<{ name: string; value: unknown }>;
    principal: string;
    scope: string;
    repo: string | null;
    spendCapMicros: number | null;
    nowMs: number;
    auditRoute: string;
  }): Promise<{ snapshot: Record<string, unknown>; effects: Array<Record<string, unknown>> }> {
    const initResp = this.wasm<Record<string, unknown>>({
      op: "init_dag",
      execution_id: opts.execId,
      program: opts.programObj,
      invocation_params: opts.invocationParams,
      submitted_by: opts.principal,
      now_ms: opts.nowMs,
    });
    if (initResp.kind === "error") {
      throw new Error(`init_dag failed: ${String(initResp.message ?? initResp.code)}`);
    }
    const snapshot = initResp.snapshot as Record<string, unknown>;
    const effects = Array.isArray(initResp.effects)
      ? (initResp.effects as Array<Record<string, unknown>>)
      : [];
    const wfName = String(snapshot.workflow_name ?? opts.programObj.workflow_name ?? "");
    const stagesMap = isPlainObject(snapshot.stages) ? snapshot.stages : {};
    const stageList = Object.values(stagesMap).map((st) => {
      const s = st as Record<string, unknown>;
      return {
        stage_id: String(s.stage_id ?? ""),
        status: String(s.status ?? "pending"),
      };
    });

    const plan = emptyPostCommitPlan();
    this.inTransaction(() => {
      this.sql.exec(
        `INSERT INTO executions (
           execution_id, workflow_name, status, submitted_by, repo, program_digest_hex,
           program_json, stepper_snapshot_json, inputs_json, submitted_at_ms, started_at_ms,
           finished_at_ms, stages_json, next_transition_seq
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        opts.execId,
        wfName,
        String(snapshot.status ?? "pending"),
        opts.principal,
        opts.repo,
        opts.programHash,
        opts.programJson,
        JSON.stringify(snapshot),
        JSON.stringify(opts.invocationParams),
        opts.nowMs,
        snapshot.started_at_ms !== undefined && snapshot.started_at_ms !== null
          ? Number(snapshot.started_at_ms)
          : null,
        snapshot.finished_at_ms !== undefined && snapshot.finished_at_ms !== null
          ? Number(snapshot.finished_at_ms)
          : null,
        JSON.stringify(stageList),
        Number(snapshot.next_transition_seq ?? 2),
      );
      this.sql.exec(
        `INSERT INTO execution_stepper_events (execution_id, seq, event_json, recorded_at_ms)
         VALUES (?, 0, ?, ?)`,
        opts.execId,
        JSON.stringify({ event: "init_dag", program_hash: opts.programHash }),
        opts.nowMs,
      );
      const transitions = Array.isArray(snapshot.transitions)
        ? (snapshot.transitions as Array<Record<string, unknown>>)
        : [];
      for (const tr of transitions) {
        this.sql.exec(
          `INSERT OR IGNORE INTO execution_transitions
             (execution_id, seq, from_status, to_status, reason, actor, recorded_at_ms)
           VALUES (?, ?, ?, ?, ?, ?, ?)`,
          String(tr.execution_id ?? opts.execId),
          Number(tr.seq),
          String(tr.from_status ?? "pending"),
          String(tr.to_status ?? "pending"),
          tr.reason ? String(tr.reason) : null,
          tr.actor ? String(tr.actor) : null,
          Number(tr.recorded_at_ms ?? opts.nowMs),
        );
      }
      if (opts.spendCapMicros !== null) {
        this.sql.exec(
          `INSERT INTO gateway_budget_scopes (scope_id, execution_id, cost_limit_micros, created_at_ms)
           VALUES (?, NULL, ?, ?)
           ON CONFLICT(scope_id) DO UPDATE SET
             cost_limit_micros = CASE
               WHEN gateway_budget_scopes.cost_limit_micros IS NULL THEN excluded.cost_limit_micros
               ELSE MIN(gateway_budget_scopes.cost_limit_micros, excluded.cost_limit_micros)
             END`,
          `principal:${opts.principal}`,
          opts.spendCapMicros,
          opts.nowMs,
        );
      }
      this.recordAudit(
        opts.nowMs,
        opts.principal,
        opts.scope,
        "POST",
        opts.auditRoute,
        "allow",
        opts.execId,
        `admitted workflow=${wfName} hash=${opts.programHash.slice(0, 12)}`,
      );
      this.persistStepperEffectsInTx(opts.execId, opts.programObj, effects, opts.nowMs, plan);
    });

    await this.executePostCommitPlan(plan, opts.nowMs);
    return { snapshot, effects };
  }

  private async admitProgramOrBundle(opts: {
    body: Record<string, unknown>;
    principal: string;
    scope: string;
    spendCapMicros: number | null;
    nowMs: number;
    auditRoute: string;
    bearerHeader?: string | null;
  }): Promise<
    | { ok: true; executionId: string; status: number; payload: Record<string, unknown> }
    | { ok: false; status: number; code: string; message: string }
  > {
    const body = opts.body;
    const execId =
      typeof body.execution_id === "string" && body.execution_id.trim().length > 0
        ? body.execution_id.trim()
        : encodeUlid(opts.nowMs, this.rngHexFn());
    const repo = typeof body.repo === "string" ? body.repo : null;

    let programJson: string | null = null;
    let programDigestHex: string | null = null;
    let expectedProgramHash: string | null = null;

    if (isPlainObject(body.source_bundle)) {
      const sb = body.source_bundle;
      const entry = typeof sb.entry === "string" ? sb.entry.trim() : "";
      const filesRaw = isPlainObject(sb.files) ? sb.files : null;
      if (!entry || !filesRaw || Object.keys(filesRaw).length === 0) {
        return {
          ok: false,
          status: 400,
          code: "invalid_source_bundle",
          message: "source_bundle must carry non-empty entry and files map",
        };
      }
      const sourceFiles: Record<string, string> = {};
      for (const [k, v] of Object.entries(filesRaw)) {
        if (typeof v !== "string") {
          return {
            ok: false,
            status: 400,
            code: "invalid_source_bundle",
            message: `source_bundle.files[${JSON.stringify(k)}] must be a string`,
          };
        }
        sourceFiles[k] = v;
      }
      const subworkflows: Record<string, string> = {};
      if (isPlainObject(sb.subworkflows)) {
        for (const [k, v] of Object.entries(sb.subworkflows)) {
          if (typeof v === "string") subworkflows[k] = v;
        }
      }
      expectedProgramHash =
        typeof sb.expected_program_hash === "string" && sb.expected_program_hash.trim()
          ? sb.expected_program_hash.trim()
          : null;
      const deploymentFactsJson =
        typeof sb.deployment_facts_json === "string"
          ? sb.deployment_facts_json
          : isPlainObject(sb.deployment_facts)
            ? JSON.stringify(sb.deployment_facts)
            : null;

      const digestResp = this.wasm<{ kind: string; bundle_digest_hex: string }>({
        op: "compute_bundle_digest",
        source_files: sourceFiles,
        entry_file: entry,
        ...(Object.keys(subworkflows).length > 0 ? { subworkflows } : {}),
        ...(expectedProgramHash ? { expected_program_hash: expectedProgramHash } : {}),
        ...(deploymentFactsJson ? { deployment_facts_json: deploymentFactsJson } : {}),
      });
      const bundleDigestHex = digestResp.bundle_digest_hex;

      // 1. Check compile_requests cache for an already-verified compiled program.
      const cachedRows = this.sql.exec(
        `SELECT program_digest_hex, program_json FROM compile_requests
         WHERE bundle_digest_hex = ? AND status = 'compiled'
           AND program_json IS NOT NULL AND program_digest_hex IS NOT NULL
         ORDER BY completed_at_ms DESC LIMIT 1`,
        bundleDigestHex,
      );
      if (cachedRows.length > 0) {
        const candJson = String(cachedRows[0].program_json);
        const candDigest = String(cachedRows[0].program_digest_hex);
        const ver = this.wasm<Record<string, unknown>>({
          op: "verify_compiled_program",
          program_json: candJson,
          program_digest_hex: candDigest,
          ...(expectedProgramHash ? { expected_program_hash: expectedProgramHash } : {}),
        });
        if (ver.outcome === "valid") {
          programJson = candJson;
          programDigestHex = String(ver.program_hash);
        }
      }

      // 2. Cache miss: offload CompileBundle over `/internal/node-ws` and verify Ed25519 signature + hash.
      if (!programJson) {
        const compiler = this.findOnlineCompileNode();
        if (!compiler) {
          return {
            ok: false,
            status: 503,
            code: "no_compile_worker_available",
            message: "no online non-revoked worker node available to compile source_bundle",
          };
        }
        let compiledFrame: Record<string, unknown>;
        try {
          compiledFrame = await this.offloadCompileBundle(
            compiler.nodeId,
            sourceFiles,
            entry,
            body.params ?? body.inputs ?? {},
            { subworkflows, expectedProgramHash, deploymentFactsJson },
          );
        } catch (err) {
          if (err instanceof CompileVerificationError) {
            return {
              ok: false,
              status: 400,
              code: err.code,
              message: err.message,
            };
          }
          return {
            ok: false,
            status: 503,
            code: "compile_offload_failed",
            message: err instanceof Error ? err.message : String(err),
          };
        }
        if (compiledFrame.error) {
          return {
            ok: false,
            status: 400,
            code: "compile_failed",
            message: String(compiledFrame.error),
          };
        }
        const rawProgJson =
          typeof compiledFrame.program_json === "string" ? compiledFrame.program_json : "";
        const rawProgDigest =
          typeof compiledFrame.program_digest_hex === "string"
            ? compiledFrame.program_digest_hex
            : "";
        const rawSig =
          typeof compiledFrame.signature_hex === "string" ? compiledFrame.signature_hex : "";
        const reqId = typeof compiledFrame.request_id === "string" ? compiledFrame.request_id : "";
        if (!rawProgJson || !rawProgDigest || !rawSig) {
          this.sql.exec(
            "UPDATE compile_requests SET status = 'failed', error = ? WHERE request_id = ?",
            "missing program_json, program_digest_hex, or Ed25519 signature_hex",
            reqId,
          );
          return {
            ok: false,
            status: 400,
            code: "invalid_compiled_program",
            message: "worker BundleCompiled missing program_json, program_digest_hex, or signature_hex",
          };
        }

        const verifyResp = this.wasm<Record<string, unknown>>({
          op: "verify_compiled_program",
          program_json: rawProgJson,
          program_digest_hex: rawProgDigest,
          ...(expectedProgramHash ? { expected_program_hash: expectedProgramHash } : {}),
          node_signature: {
            node_public_key_hex: compiler.publicKeyHex,
            request_id: reqId,
            bundle_digest_hex: bundleDigestHex,
            signature_hex: rawSig,
          },
        });
        if (verifyResp.outcome !== "valid") {
          this.sql.exec(
            "UPDATE compile_requests SET status = 'failed', error = ? WHERE request_id = ?",
            String(verifyResp.reason ?? verifyResp.code ?? "verification_failed"),
            reqId,
          );
          return {
            ok: false,
            status: 400,
            code: String(verifyResp.code ?? "invalid_compiled_program"),
            message: String(verifyResp.reason ?? "compiled program verification failed"),
          };
        }
        programJson = rawProgJson;
        programDigestHex = String(verifyResp.program_hash);
      }
    } else if (typeof body.program_json === "string" || isPlainObject(body.program)) {
      const rawJson =
        typeof body.program_json === "string" ? body.program_json : JSON.stringify(body.program);
      let parsedProg: Record<string, unknown>;
      try {
        parsedProg = JSON.parse(rawJson) as Record<string, unknown>;
      } catch {
        return {
          ok: false,
          status: 400,
          code: "invalid_program_json",
          message: "program_json is not valid JSON",
        };
      }
      const claimedDigest =
        typeof body.program_digest_hex === "string"
          ? body.program_digest_hex
          : typeof parsedProg.program_hash === "string"
            ? parsedProg.program_hash
            : "";
      const ver = this.wasm<Record<string, unknown>>({
        op: "verify_compiled_program",
        program_json: rawJson,
        program_digest_hex: claimedDigest,
      });
      if (ver.outcome !== "valid") {
        return {
          ok: false,
          status: 400,
          code: String(ver.code ?? "invalid_compiled_program"),
          message: String(ver.reason ?? "program verification failed"),
        };
      }
      programJson = rawJson;
      programDigestHex = String(ver.program_hash);
    }

    if (programJson && programDigestHex) {
      const programObj = JSON.parse(programJson) as Record<string, unknown>;
      const compiledWfName = String(programObj.workflow_name ?? "");
      if (opts.bearerHeader && compiledWfName) {
        const recheck = this.wasm<{ decision: string; status_code?: number; code?: string; reason?: string }>({
          op: "authorize_request",
          verifying_key_hex: this.config.apiVerifyingKeyHex,
          bearer_token: opts.bearerHeader,
          method: "POST",
          path: "/api/v1/executions",
          now_ms: opts.nowMs,
          ...(repo ? { target_repo: repo } : {}),
          target_workflow: compiledWfName,
        });
        if (recheck.decision !== "allow") {
          return {
            ok: false,
            status: recheck.status_code ?? 403,
            code: recheck.code ?? "workflow_not_allowed",
            message: recheck.reason ?? "workflow not allowed by token policy",
          };
        }
      }
      const invocationParams: Array<{ name: string; value: unknown }> = [];
      if (isPlainObject(body.params)) {
        for (const [name, value] of Object.entries(body.params)) {
          invocationParams.push({ name, value });
        }
      } else if (Array.isArray(body.invocation_params)) {
        for (const item of body.invocation_params) {
          if (isPlainObject(item) && typeof item.name === "string") {
            invocationParams.push({ name: item.name, value: item.value ?? null });
          }
        }
      }
      await this.initCompiledExecution({
        execId,
        programObj,
        programJson,
        programHash: programDigestHex,
        invocationParams,
        principal: opts.principal,
        scope: opts.scope,
        repo,
        spendCapMicros: opts.spendCapMicros,
        nowMs: opts.nowMs,
        auditRoute: opts.auditRoute,
      });

      if (Array.isArray(body.external_inputs)) {
        for (const item of body.external_inputs) {
          if (isPlainObject(item) && typeof item.channel_id === "string") {
            await this.stepExecution(
              execId,
              {
                event: "external_input_received",
                channel_id: item.channel_id,
                payload: item.payload ?? item.content ?? null,
              },
              opts.nowMs,
            );
          }
        }
      }

      const freshRow = this.sql.exec(
        "SELECT * FROM executions WHERE execution_id = ?",
        execId,
      )[0];
      const freshSnap = freshRow?.stepper_snapshot_json
        ? parseJsonSafe<Record<string, unknown>>(freshRow.stepper_snapshot_json, {})
        : {};
      const execSummary = freshRow ? this.formatExecutionRecord(freshRow) : null;
      return {
        ok: true,
        executionId: execId,
        status: 201,
        payload: {
          id: execId,
          execution_id: execId,
          workflow_name: compiledWfName,
          status: String(freshSnap.status ?? freshRow?.status ?? "pending"),
          program_hash: programDigestHex,
          execution: execSummary ?? { execution_id: execId, workflow_name: compiledWfName },
          snapshot: freshSnap,
        },
      };
    }

    // Legacy lightweight admission (used by Wave 1/2 tests without a compiled ExecutionProgram).
    const wfName = typeof body.workflow_name === "string" ? body.workflow_name : "";
    const stageIds = Array.isArray(body.stage_ids)
      ? body.stage_ids.filter((s): s is string => typeof s === "string")
      : [];
    const resp = this.wasm<Record<string, unknown>>({
      op: "admit_execution",
      execution_id: execId,
      workflow_name: wfName,
      submitted_by: opts.principal,
      ...(repo ? { repo } : {}),
      ...(typeof body.program_digest_hex === "string"
        ? { program_digest_hex: body.program_digest_hex }
        : {}),
      stage_ids: stageIds,
      now_ms: opts.nowMs,
    });
    if (resp.outcome !== "admitted") {
      return {
        ok: false,
        status: 400,
        code: String(resp.code ?? "invalid_request"),
        message: String(resp.reason ?? "execution admission refused"),
      };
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
        opts.principal,
        repo,
        exec.program_digest_hex ? String(exec.program_digest_hex) : null,
        JSON.stringify(body.inputs ?? {}),
        opts.nowMs,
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
      if (opts.spendCapMicros !== null) {
        this.sql.exec(
          `INSERT INTO gateway_budget_scopes (scope_id, execution_id, cost_limit_micros, created_at_ms)
           VALUES (?, NULL, ?, ?)
           ON CONFLICT(scope_id) DO UPDATE SET
             cost_limit_micros = CASE
               WHEN gateway_budget_scopes.cost_limit_micros IS NULL THEN excluded.cost_limit_micros
               ELSE MIN(gateway_budget_scopes.cost_limit_micros, excluded.cost_limit_micros)
             END`,
          `principal:${opts.principal}`,
          opts.spendCapMicros,
          opts.nowMs,
        );
      }
      this.recordAudit(
        opts.nowMs,
        opts.principal,
        opts.scope,
        "POST",
        opts.auditRoute,
        "allow",
        execId,
        `admitted workflow=${wfName}`,
      );
    });
    this.broadcastCockpitEvent(
      "ledger",
      execId,
      {
        execution_id: execId,
        assignment_id: `${execId}#${Number(tr.seq)}`,
        stage_name: "",
        seq: Number(tr.seq),
        from_status: String(tr.from_status),
        to_status: String(tr.to_status),
        new_status: { kind: String(tr.to_status), reason: tr.reason ? String(tr.reason) : null },
        recorded_at_ms: Number(tr.recorded_at_ms),
      },
      Number(tr.seq),
    );
    return {
      ok: true,
      executionId: execId,
      status: 201,
      payload: { id: execId, execution: exec },
    };
  }

  private formatExecutionRecord(r: SqlRow): Record<string, unknown> {
    const id = String(r.execution_id);
    const totalCost = Math.max(
      Number(r.cost_micro_usd ?? 0),
      Number(r.gateway_settled_micro_usd ?? 0),
    );
    return {
      id,
      execution_id: id,
      workflow_name: String(r.workflow_name),
      status: String(r.status),
      submitted_by: r.submitted_by !== null ? String(r.submitted_by) : null,
      repo: r.repo !== null ? String(r.repo) : null,
      submitted_at_ms: Number(r.submitted_at_ms),
      started_at_ms: r.started_at_ms !== null ? Number(r.started_at_ms) : null,
      finished_at_ms: r.finished_at_ms !== null ? Number(r.finished_at_ms) : null,
      worker_id: "control-do",
      running_cost_micro_usd: totalCost,
      total_cost_microdollars: totalCost,
      total_input_tokens: Number(r.input_tokens ?? 0),
      total_output_tokens: Number(r.output_tokens ?? 0),
      error: r.error !== null ? String(r.error) : null,
      pause_reason: Number(r.pause_requested ?? 0) !== 0 ? "paused" : null,
    };
  }

  private buildExecutionEscrowSummary(execId: string, nowMs: number): Record<string, unknown> | null {
    const execRow = this.sql.exec("SELECT * FROM executions WHERE execution_id = ?", execId)[0];
    if (!execRow) return null;
    const submittedBy = execRow.submitted_by ? String(execRow.submitted_by) : null;
    const scopeRows = this.sql.exec(
      `SELECT * FROM gateway_budget_scopes
       WHERE execution_id = ? OR scope_id = ?
       ORDER BY scope_id ASC`,
      execId,
      submittedBy ? `principal:${submittedBy}` : "__none__",
    );
    const sliceRows = this.sql.exec(
      "SELECT * FROM gateway_slices WHERE execution_id = ? ORDER BY created_at_ms ASC, slice_id ASC",
      execId,
    );

    const startRef =
      execRow.started_at_ms !== null ? Number(execRow.started_at_ms) : Number(execRow.submitted_at_ms);
    const endRef = execRow.finished_at_ms !== null ? Number(execRow.finished_at_ms) : nowMs;
    const elapsedMs = Math.max(0, endRef - startRef);

    let ceilingMicros: number | null = null;
    let reservedMicros = 0;
    let settledMicros = Number(execRow.gateway_settled_micro_usd ?? 0);
    let tokenCeiling: number | null = null;
    let tokensReserved = 0;
    let tokensSettled = Number(execRow.input_tokens ?? 0) + Number(execRow.output_tokens ?? 0);
    let frozen = false;
    let frozenReason: string | null = null;

    const scopes = scopeRows.map((s) => {
      const cLim = s.cost_limit_micros !== null ? Number(s.cost_limit_micros) : null;
      const cRes = Number(s.cost_escrowed_micros ?? 0);
      const cSp = Number(s.cost_spent_micros ?? 0);
      const tLim = s.token_limit !== null ? Number(s.token_limit) : null;
      const tRes = Number(s.tokens_escrowed ?? 0);
      const tSp = Number(s.tokens_spent ?? 0);
      if (cLim !== null) ceilingMicros = ceilingMicros === null ? cLim : Math.min(ceilingMicros, cLim);
      if (tLim !== null) tokenCeiling = tokenCeiling === null ? tLim : Math.min(tokenCeiling, tLim);
      reservedMicros += cRes;
      settledMicros = Math.max(settledMicros, cSp);
      tokensReserved += tRes;
      tokensSettled = Math.max(tokensSettled, tSp);
      if (s.frozen_reason !== null) {
        frozen = true;
        if (!frozenReason) frozenReason = String(s.frozen_reason);
      }
      return {
        scope_id: String(s.scope_id),
        ceiling_microdollars: cLim,
        reserved_microdollars: cRes,
        settled_microdollars: cSp,
        remaining_microdollars: cLim !== null ? Math.max(0, cLim - cSp - cRes) : null,
        token_ceiling: tLim,
        tokens_reserved: tRes,
        tokens_settled: tSp,
        tokens_remaining: tLim !== null ? Math.max(0, tLim - tSp - tRes) : null,
        ...(s.frozen_reason !== null ? { frozen_reason: String(s.frozen_reason) } : {}),
      };
    });

    const slices = sliceRows.map((sl) => ({
      slice_id: String(sl.slice_id),
      attempt_id: String(sl.attempt_id),
      stage_id: String(sl.attempt_id),
      status: String(sl.status),
      protocol: "gateway-ws",
      grant_cost_microdollars:
        sl.grant_cost_micros !== null ? Number(sl.grant_cost_micros) : null,
      spent_cost_microdollars: Number(sl.spent_cost_micros ?? 0),
      grant_tokens: sl.grant_tokens !== null ? Number(sl.grant_tokens) : null,
      spent_tokens: Number(sl.spent_tokens ?? 0),
      refill_count: 0,
      has_unknown_usage: Number(sl.has_unknown_usage ?? 0) !== 0,
    }));

    const activeSlices = slices.filter((sl) => sl.status === "open" || sl.status === "pending_grant").length;
    const burnRate = elapsedMs > 0 ? Math.floor((settledMicros * 60_000) / elapsedMs) : 0;

    return {
      execution_id: execId,
      elapsed_ms: elapsedMs,
      ceiling_microdollars: ceilingMicros,
      reserved_microdollars: reservedMicros,
      settled_microdollars: settledMicros,
      remaining_microdollars:
        ceilingMicros !== null ? Math.max(0, ceilingMicros - settledMicros - reservedMicros) : null,
      burn_rate_microdollars_per_min: burnRate,
      active_slices: activeSlices,
      token_ceiling: tokenCeiling,
      tokens_reserved: tokensReserved,
      tokens_settled: tokensSettled,
      tokens_remaining:
        tokenCeiling !== null ? Math.max(0, tokenCeiling - tokensSettled - tokensReserved) : null,
      frozen,
      ...(frozenReason ? { frozen_reason: frozenReason } : {}),
      scopes,
      slices,
    };
  }

  private buildWorkerSnapshots(): Array<Record<string, unknown>> {
    const connectedIds = new Set(this.listAuthenticatedSessions("node").map((s) => s.id));
    const rows = this.sql.exec(
      `SELECT n.node_id, n.node_name, n.slots, n.state, n.isolation_class,
              n.build_cache_available, n.availability, l.lapsed, l.open_attempts_json
       FROM nodes n LEFT JOIN node_leases l ON l.node_id = n.node_id
       ORDER BY n.node_id ASC`,
    );
    return rows.map((r) => {
      const nodeId = String(r.node_id);
      const openAttempts = parseJsonSafe<unknown[]>(r.open_attempts_json, []);
      const alive =
        String(r.state) !== "revoked" &&
        connectedIds.has(nodeId) &&
        (r.lapsed === null || Number(r.lapsed) === 0);
      const capabilities: string[] = [
        `isolation:${String(r.isolation_class || "oci")}`,
        `availability:${String(r.availability || "always_on")}`,
      ];
      if (Number(r.build_cache_available) !== 0) {
        capabilities.push("build_cache");
      }
      return {
        id: nodeId,
        name: String(r.node_name),
        transport: "wss",
        capabilities,
        alive,
        active_assignment_count: openAttempts.length,
        slots: Number(r.slots),
      };
    });
  }

  private buildExecutionGraph(execId: string, nowMs: number): Record<string, unknown> | null {
    const row = this.sql.exec("SELECT * FROM executions WHERE execution_id = ?", execId)[0];
    if (!row) return null;
    const program = row.program_json ? parseJsonSafe<Record<string, unknown>>(row.program_json, {}) : null;
    const snapshot = row.stepper_snapshot_json
      ? parseJsonSafe<Record<string, unknown>>(row.stepper_snapshot_json, {})
      : null;

    const approvalRows = this.sql.exec(
      `SELECT gate_id, assignment_id, stage_name, reason
       FROM execution_approvals
       WHERE execution_id = ? AND status = 'pending'
       ORDER BY awaiting_since_ms ASC, gate_id ASC`,
      execId,
    );
    const pendingApprovals = approvalRows.map((a) => ({
      gate_id: String(a.gate_id),
      assignment_id: String(a.assignment_id),
      stage_name: String(a.stage_name),
      reason: a.reason ? String(a.reason) : null,
    }));

    const workers = this.buildWorkerSnapshots();
    const workersAlive = workers.filter((w) => w.alive === true).length;
    const slotsTotal = workers.reduce((acc, w) => acc + Number(w.slots ?? 0), 0);
    const activeAssignments = workers.reduce(
      (acc, w) => acc + Number(w.active_assignment_count ?? 0),
      0,
    );

    const nodeNamesById = new Map<string, string>();
    for (const w of workers) {
      if (typeof w.id === "string" && typeof w.name === "string") {
        nodeNamesById.set(w.id, w.name);
      }
    }

    const stepperRows = this.sql.exec(
      `SELECT seq, event_json, recorded_at_ms
       FROM execution_stepper_events
       WHERE execution_id = ?
       ORDER BY seq ASC`,
      execId,
    );
    interface StageTelemetry {
      dispatches: number;
      lastStartMs: number | null;
      lastEndMs: number | null;
      lastWorker: string | null;
      lastAttemptId: string | null;
      lastIsolation: string | null;
    }
    const telemetryByBase = new Map<string, StageTelemetry>();
    const runtimeToBase = new Map<string, string>();
    const ensureTel = (base: string): StageTelemetry => {
      let t = telemetryByBase.get(base);
      if (!t) {
        t = {
          dispatches: 0,
          lastStartMs: null,
          lastEndMs: null,
          lastWorker: null,
          lastAttemptId: null,
          lastIsolation: null,
        };
        telemetryByBase.set(base, t);
      }
      return t;
    };
    for (const sr of stepperRows) {
      const ev = parseJsonSafe<Record<string, unknown>>(sr.event_json, {});
      const atMs = Number(sr.recorded_at_ms ?? 0);
      const evKind = String(ev.event ?? "");
      if (evKind === "stage_dispatched") {
        const base = String(ev.base_stage ?? ev.runtime_stage ?? "");
        const rtName = String(ev.runtime_stage ?? base);
        if (!base) continue;
        runtimeToBase.set(rtName, base);
        const t = ensureTel(base);
        t.dispatches += 1;
        t.lastStartMs = atMs;
        t.lastEndMs = null;
        const nid = typeof ev.node_id === "string" ? ev.node_id : null;
        t.lastWorker = nid ? (nodeNamesById.get(nid) ?? nid) : t.lastWorker;
        t.lastAttemptId = typeof ev.attempt_id === "string" ? ev.attempt_id : t.lastAttemptId;
        t.lastIsolation = typeof ev.isolation === "string" ? ev.isolation : t.lastIsolation;
      } else if (evKind === "stage_completed" || evKind === "stage_failed") {
        const rtName = String(ev.runtime_stage ?? "");
        const base =
          runtimeToBase.get(rtName) ??
          (rtName.includes("#") ? rtName.slice(0, rtName.indexOf("#")) : rtName);
        if (!base) continue;
        const t = ensureTel(base);
        t.lastEndMs = atMs;
      }
    }

    const pendingApprovalStages = new Set(pendingApprovals.map((a) => a.stage_name));
    const nodes: Array<Record<string, unknown>> = [];
    const edges: Array<Record<string, unknown>> = [];
    const loops: Array<Record<string, unknown>> = [];

    if (program && isPlainObject(program.stages)) {
      const snapStages = isPlainObject(snapshot?.stages) ? snapshot!.stages : {};
      const snapLoops = isPlainObject(snapshot?.loops) ? snapshot!.loops : {};
      const progLoops = Array.isArray(program.review_loops)
        ? (program.review_loops as Array<Record<string, unknown>>)
        : [];
      const profilesMap = isPlainObject(program.sandbox_profiles)
        ? (program.sandbox_profiles as Record<string, unknown>)
        : null;
      const loopMembership = new Map<string, string>();
      for (let i = 0; i < progLoops.length; i += 1) {
        const l = progLoops[i];
        const loopId = `loop-${i}`;
        const workerStage = String(l.worker_stage ?? "");
        const reviewerStage = String(l.reviewer_stage ?? "");
        if (workerStage) loopMembership.set(workerStage, loopId);
        if (reviewerStage) loopMembership.set(reviewerStage, loopId);
        const rtLoop = isPlainObject(snapLoops[String(i)])
          ? (snapLoops[String(i)] as Record<string, unknown>)
          : null;
        const workerTel = telemetryByBase.get(workerStage);
        const curIter = Math.max(Number(rtLoop?.iteration ?? 0), workerTel?.dispatches ?? 0);
        loops.push({
          id: loopId,
          worker_stage: workerStage,
          reviewer_stage: reviewerStage,
          current_iteration: curIter,
          max_iterations: Number(l.max_iterations ?? 1),
          active: rtLoop ? rtLoop.resolved === undefined : false,
        });
      }

      const stageStateMap = new Map<string, string>();
      for (const [stageId, rawDef] of Object.entries(program.stages)) {
        const def = isPlainObject(rawDef) ? rawDef : {};
        const rt = isPlainObject(snapStages[stageId])
          ? (snapStages[stageId] as Record<string, unknown>)
          : null;
        const tel = telemetryByBase.get(stageId) ?? null;
        const policies = isPlainObject(def.policies) ? def.policies : {};
        const env = isPlainObject(def.invocation_envelope) ? def.invocation_envelope : {};
        const op = isPlainObject(def.op) ? def.op : {};
        const outObj = isPlainObject(rt?.output) ? (rt!.output as Record<string, unknown>) : null;
        const outAgent = isPlainObject(outObj?.agent)
          ? (outObj!.agent as Record<string, unknown>)
          : null;
        const modelReported =
          typeof outAgent?.model_reported === "string" && outAgent.model_reported.trim().length > 0
            ? outAgent.model_reported.trim()
            : null;
        const baseAgent =
          modelReported ??
          (typeof op.agent_label === "string" && op.agent_label.trim().length > 0
            ? op.agent_label.trim()
            : typeof op.agent === "string" && op.agent.trim().length > 0
              ? op.agent.trim()
              : typeof env.agent === "string" && env.agent.trim().length > 0
                ? env.agent.trim()
                : "shell");

        let sandbox: string | null = tel?.lastIsolation ?? null;
        if (!sandbox) {
          const sbRef = isPlainObject(policies.sandbox)
            ? (policies.sandbox as Record<string, unknown>)
            : null;
          let sbProfile: Record<string, unknown> | null = null;
          if (sbRef?.kind === "inline" && isPlainObject(sbRef.data)) {
            sbProfile = sbRef.data as Record<string, unknown>;
          } else if (sbRef?.kind === "named" && typeof sbRef.data === "string" && profilesMap) {
            const p = profilesMap[sbRef.data];
            if (isPlainObject(p)) sbProfile = p;
          }
          if (typeof sbProfile?.isolation === "string" && sbProfile.isolation.trim().length > 0) {
            sandbox = sbProfile.isolation.trim().toLowerCase();
          } else if (typeof def.sandbox === "string") {
            sandbox = def.sandbox;
          }
        }

        const rawStatus = pendingApprovalStages.has(stageId)
          ? "awaiting_approval"
          : mapStageStatusForGraph(String(rt?.status ?? "pending"));
        stageStateMap.set(stageId, rawStatus);

        let durationMs: number | null = null;
        if (tel && tel.lastStartMs !== null) {
          const endMs =
            tel.lastEndMs !== null
              ? tel.lastEndMs
              : rawStatus === "running" || rawStatus === "awaiting_approval"
                ? nowMs
                : row.finished_at_ms !== null
                  ? Number(row.finished_at_ms)
                  : nowMs;
          durationMs = Math.max(0, endMs - tel.lastStartMs);
        }

        const iterCount = Math.max(
          Number(rt?.iteration ?? 0),
          tel?.dispatches ?? 0,
          rawStatus === "completed" || rawStatus === "failed" || rawStatus === "running" ? 1 : 0,
        );

        nodes.push({
          id: stageId,
          kind: inferGraphNodeKind(def, stageId),
          agent: baseAgent,
          state: rawStatus,
          iterations: iterCount,
          duration_ms: durationMs,
          worker_id: tel?.lastWorker ?? null,
          attempt_id:
            tel?.lastAttemptId ??
            (rt?.active_runtime_stage ? String(rt.active_runtime_stage) : null),
          live_preview: null,
          sandbox,
          approval_required: Boolean(policies.approval_required),
          in_loop: loopMembership.get(stageId) ?? null,
        });
      }

      // Build branch label lookup `(from, to) -> tag`.
      const branchLabels = new Map<string, string>();
      const branchRoutes = Array.isArray(program.branch_routes)
        ? (program.branch_routes as Array<Record<string, unknown>>)
        : [];
      for (const br of branchRoutes) {
        const cond = String(br.condition_stage ?? "");
        const arms = Array.isArray(br.arms) ? (br.arms as Array<Record<string, unknown>>) : [];
        for (const arm of arms) {
          const tag = typeof arm.tag === "string" ? arm.tag : "";
          const targets = Array.isArray(arm.targets) ? arm.targets : [];
          for (const tgt of targets) {
            if (cond && typeof tgt === "string" && tag) {
              branchLabels.set(`${cond}\0${tgt}`, tag);
            }
          }
        }
      }

      const progEdges = Array.isArray(program.edges)
        ? (program.edges as Array<Record<string, unknown>>)
        : [];
      for (const e of progEdges) {
        const from = String(e.from ?? "");
        const to = String(e.to ?? "");
        const fromState = stageStateMap.get(from) ?? "pending";
        const toState = stageStateMap.get(to) ?? "pending";
        const branchTag = branchLabels.get(`${from}\0${to}`) ?? null;
        const toDispatches = telemetryByBase.get(to)?.dispatches ?? 0;
        const traversed =
          toDispatches > 0
            ? toDispatches
            : fromState === "completed" && toState !== "pending" && toState !== "skipped"
              ? 1
              : 0;
        const active =
          fromState === "completed" && (toState === "running" || toState === "awaiting_approval");
        edges.push({
          from,
          to,
          kind: branchTag ? "branch" : "normal",
          label: branchTag,
          active,
          traversed_count: traversed,
        });
      }

      // Explicit cyclic back-edges for review loops (matching native kata-control).
      for (const l of progLoops) {
        const workerStage = String(l.worker_stage ?? "");
        const reviewerStage = String(l.reviewer_stage ?? "");
        const maxIter = Number(l.max_iterations ?? 1);
        if (!workerStage || !reviewerStage) continue;
        const workerCount = telemetryByBase.get(workerStage)?.dispatches ?? 0;
        const reviewerCount = telemetryByBase.get(reviewerStage)?.dispatches ?? 0;
        const backTraversals = Math.min(Math.max(0, workerCount - 1), reviewerCount);
        const workerRunning = stageStateMap.get(workerStage) === "running" && workerCount > 1;
        edges.push({
          from: reviewerStage,
          to: workerStage,
          kind: "loop_back",
          label: `refine (max ${maxIter})`,
          active: workerRunning,
          traversed_count: backTraversals,
        });
      }
    } else {
      const legacyStages = parseJsonSafe<Array<Record<string, unknown>>>(row.stages_json, []);
      for (const st of legacyStages) {
        nodes.push({
          id: String(st.stage_id ?? ""),
          kind: "shell",
          agent: "shell",
          state: mapStageStatusForGraph(String(st.status ?? "pending")),
          iterations: 0,
          duration_ms: null,
          worker_id: st.node_id ? String(st.node_id) : null,
          attempt_id: st.attempt_id ? String(st.attempt_id) : null,
          live_preview: null,
          sandbox: null,
          approval_required: false,
          in_loop: null,
        });
      }
    }

    const startRef =
      row.started_at_ms !== null ? Number(row.started_at_ms) : Number(row.submitted_at_ms);
    const endRef = row.finished_at_ms !== null ? Number(row.finished_at_ms) : nowMs;
    const elapsedMs = Math.max(0, endRef - startRef);
    const runningCost = Math.max(
      Number(row.cost_micro_usd ?? 0),
      Number(row.gateway_settled_micro_usd ?? 0),
    );
    const escrow = this.buildExecutionEscrowSummary(execId, nowMs);

    return {
      execution_id: execId,
      workflow_name: String(row.workflow_name),
      status: String(row.status),
      paused: Number(row.pause_requested ?? 0) !== 0 || String(row.status) === "paused",
      pause_reason: Number(row.pause_requested ?? 0) !== 0 ? "paused" : null,
      submitted_at_ms: Number(row.submitted_at_ms),
      started_at_ms: row.started_at_ms !== null ? Number(row.started_at_ms) : null,
      finished_at_ms: row.finished_at_ms !== null ? Number(row.finished_at_ms) : null,
      elapsed_ms: elapsedMs,
      running_cost_micro_usd: runningCost,
      escrow,
      workspace: null,
      error: row.error !== null ? String(row.error) : null,
      is_cyclic: loops.length > 0,
      nodes,
      edges,
      loops,
      pending_approvals: pendingApprovals,
      stats: {
        total_stages: nodes.length,
        active_stages: nodes.filter((n) => n.state === "running").length,
        completed_stages: nodes.filter((n) => n.state === "completed").length,
        failed_stages: nodes.filter((n) => n.state === "failed").length,
        workers_alive: workersAlive,
        slots_total: slotsTotal,
        active_assignments: activeAssignments,
      },
    };
  }

  private buildExecutionTimeline(
    execId: string,
    stageFilter: string | null,
    limit: number,
    nowMs: number,
  ): Record<string, unknown> | null {
    const row = this.sql.exec("SELECT * FROM executions WHERE execution_id = ?", execId)[0];
    if (!row) return null;
    const escrow = this.buildExecutionEscrowSummary(execId, nowMs);
    const transitions = this.sql.exec(
      `SELECT seq, from_status, to_status, reason, actor, recorded_at_ms
       FROM execution_transitions
       WHERE execution_id = ?
       ORDER BY seq ASC LIMIT ?`,
      execId,
      limit,
    );
    const steering = this.sql.exec(
      `SELECT seq, kind, assignment_id, guidance, principal, recorded_at_ms
       FROM execution_steering
       WHERE execution_id = ?
       ORDER BY seq ASC LIMIT ?`,
      execId,
      limit,
    );
    const events: Array<Record<string, unknown>> = [];
    for (const t of transitions) {
      events.push({
        seq: Number(t.seq),
        at_ms: Number(t.recorded_at_ms),
        kind: "stage_transition",
        stage: null,
        attempt_id: null,
        state: String(t.to_status),
        tool_call_id: null,
        model: null,
        status: String(t.to_status),
        detail: t.reason ? String(t.reason) : `${String(t.from_status)} -> ${String(t.to_status)}`,
      });
    }
    for (const s of steering) {
      events.push({
        seq: Number(s.seq),
        at_ms: Number(s.recorded_at_ms),
        kind: "steering_recorded",
        stage: null,
        attempt_id: s.assignment_id ? String(s.assignment_id) : null,
        state: String(s.kind),
        tool_call_id: null,
        model: null,
        status: "recorded",
        detail: String(s.guidance),
      });
    }
    const nodeNameRows = this.sql.exec("SELECT node_id, node_name FROM nodes");
    const nodeNameMap = new Map<string, string>();
    for (const nr of nodeNameRows) {
      nodeNameMap.set(String(nr.node_id), String(nr.node_name));
    }
    const stepperEvents = this.sql.exec(
      `SELECT seq, event_json, recorded_at_ms
       FROM execution_stepper_events
       WHERE execution_id = ?
       ORDER BY seq ASC LIMIT ?`,
      execId,
      limit,
    );
    const runtimeStageToBase = new Map<string, string>();
    for (const se of stepperEvents) {
      const ev = parseJsonSafe<Record<string, unknown>>(se.event_json, {});
      const evKind = String(ev.event ?? "");
      if (evKind === "stage_dispatched") {
        const base = String(ev.base_stage ?? ev.runtime_stage ?? "");
        const rtName = String(ev.runtime_stage ?? base);
        if (base) runtimeStageToBase.set(rtName, base);
        const nid = typeof ev.node_id === "string" ? ev.node_id : null;
        const workerLabel = nid ? (nodeNameMap.get(nid) ?? nid) : "worker";
        events.push({
          seq: Number(se.seq),
          at_ms: Number(se.recorded_at_ms),
          kind: "stage_transition",
          stage: base || null,
          attempt_id: typeof ev.attempt_id === "string" ? ev.attempt_id : null,
          state: "running",
          tool_call_id: null,
          model: null,
          status: "running",
          detail: `dispatched on ${workerLabel}${ev.isolation ? ` (${String(ev.isolation)})` : ""}`,
        });
      } else if (evKind === "stage_completed" || evKind === "stage_failed") {
        const rtName = String(ev.runtime_stage ?? "");
        const base =
          runtimeStageToBase.get(rtName) ??
          (rtName.includes("#") ? rtName.slice(0, rtName.indexOf("#")) : rtName);
        events.push({
          seq: Number(se.seq),
          at_ms: Number(se.recorded_at_ms),
          kind: "stage_transition",
          stage: base || null,
          attempt_id: null,
          state: evKind === "stage_completed" ? "completed" : "failed",
          tool_call_id: null,
          model: null,
          status: evKind === "stage_completed" ? "completed" : "failed",
          detail:
            evKind === "stage_completed"
              ? "completed"
              : typeof ev.error === "string"
                ? ev.error
                : "failed",
        });
      }
    }
    events.sort((a, b) => Number(a.at_ms) - Number(b.at_ms));
    const filteredEvents = stageFilter
      ? events.filter((e) => e.stage === stageFilter)
      : events.slice(-limit);

    const snapshot = row.stepper_snapshot_json
      ? parseJsonSafe<Record<string, unknown>>(row.stepper_snapshot_json, {})
      : null;
    const stageLogs: Array<Record<string, unknown>> = [];
    if (snapshot && isPlainObject(snapshot.stages)) {
      for (const [stName, rawSt] of Object.entries(snapshot.stages)) {
        if (stageFilter && stName !== stageFilter) continue;
        const st = isPlainObject(rawSt) ? rawSt : {};
        const outObj = isPlainObject(st.output) ? (st.output as Record<string, unknown>) : null;
        const outAgent = isPlainObject(outObj?.agent)
          ? (outObj!.agent as Record<string, unknown>)
          : null;
        const outText = st.output !== undefined && st.output !== null ? JSON.stringify(st.output) : "";
        const errText = st.error ? String(st.error) : "";
        stageLogs.push({
          stage: stName,
          attempt_id: st.active_runtime_stage ? String(st.active_runtime_stage) : null,
          state: String(st.status ?? "pending"),
          source: "control-do",
          stdout_tail: outText,
          stderr_tail: errText,
          truncated: false,
          byte_offset: outText.length,
          progress_dropped: 0,
          tool_calls: 0,
          model_calls: outAgent ? 1 : 0,
          session_events_dropped: 0,
          scratch_commits: 0,
          model_reported:
            typeof outAgent?.model_reported === "string" ? outAgent.model_reported : null,
          stop_reason: typeof outAgent?.stop_reason === "string" ? outAgent.stop_reason : null,
        });
      }
    }

    const startRef =
      row.started_at_ms !== null ? Number(row.started_at_ms) : Number(row.submitted_at_ms);
    const endRef = row.finished_at_ms !== null ? Number(row.finished_at_ms) : nowMs;
    return {
      execution_id: execId,
      workflow_name: String(row.workflow_name),
      status: String(row.status),
      elapsed_ms: Math.max(0, endRef - startRef),
      escrow,
      events: filteredEvents,
      stage_logs: stageLogs,
    };
  }

  private buildObserveProjection(
    execId: string,
    compact: boolean,
    nowMs: number,
  ): Record<string, unknown> | null {
    const graph = this.buildExecutionGraph(execId, nowMs);
    if (!graph) return null;
    const row = this.sql.exec("SELECT * FROM executions WHERE execution_id = ?", execId)[0];
    if (!row) return null;
    const status = String(graph.status ?? row.status ?? "pending");
    const terminal = status === "completed" || status === "failed" || status === "cancelled";
    const paused = Boolean(graph.paused);
    const nodes = Array.isArray(graph.nodes)
      ? (graph.nodes as Array<Record<string, unknown>>)
      : [];
    const pendingApprovals = Array.isArray(graph.pending_approvals)
      ? (graph.pending_approvals as Array<Record<string, unknown>>).map((a) =>
          String(a.stage_name ?? ""),
        )
      : [];
    const snapshot = row.stepper_snapshot_json
      ? parseJsonSafe<Record<string, unknown>>(row.stepper_snapshot_json, {})
      : null;
    const snapStages = isPlainObject(snapshot?.stages) ? snapshot!.stages : {};

    const sortedNodes = [...nodes].sort((a, b) => String(a.id).localeCompare(String(b.id)));
    const stages: Array<Record<string, unknown>> = [];
    const completedStages: string[] = [];
    const stageOutputs: Record<string, unknown> = {};
    let currentStage: string | null = null;
    let lastStage: string | null = null;
    let lastIter: number | null = null;

    for (const n of sortedNodes) {
      const id = String(n.id ?? "");
      const st = String(n.state ?? "pending");
      const iter = Number(n.iterations ?? 0);
      const rt = isPlainObject(snapStages[id]) ? (snapStages[id] as Record<string, unknown>) : null;
      const outObj = isPlainObject(rt?.output) ? (rt!.output as Record<string, unknown>) : null;
      const exitCode = typeof outObj?.exit_code === "number" ? outObj.exit_code : undefined;

      let tokenUsage: Record<string, unknown> | undefined;
      const outAgent = isPlainObject(outObj?.agent)
        ? (outObj!.agent as Record<string, unknown>)
        : null;
      const usage = isPlainObject(outAgent?.usage)
        ? (outAgent!.usage as Record<string, unknown>)
        : null;
      if (usage) {
        const costObj = isPlainObject(usage.cost) ? (usage.cost as Record<string, unknown>) : null;
        tokenUsage = {
          input: Number(usage.input ?? 0),
          output: Number(usage.output ?? 0),
          cache_read: Number(usage.cache_read ?? 0),
          cache_write: Number(usage.cache_write ?? 0),
          ...(typeof costObj?.quality === "string" ? { cost_quality: costObj.quality } : {}),
        };
      }

      stages.push({
        id,
        status: st,
        iteration: iter > 0 ? iter - 1 : 0,
        ...(typeof n.duration_ms === "number" ? { elapsed_ms: n.duration_ms } : {}),
        ...(exitCode !== undefined ? { exit_code: exitCode } : {}),
        ...(tokenUsage ? { token_usage: tokenUsage } : {}),
      });

      if (st === "running" || st === "awaiting_approval") {
        currentStage = id;
        lastStage = id;
        lastIter = iter > 0 ? iter - 1 : 0;
      } else if (st === "completed" || st === "failed") {
        lastStage = id;
        lastIter = iter > 0 ? iter - 1 : 0;
      }
      if (rt?.output !== undefined && rt.output !== null) {
        completedStages.push(id);
        if (!compact && status === "completed") {
          stageOutputs[id] = rt.output;
        }
      }
    }

    const cursorSig = [
      status,
      paused ? "1" : "0",
      pendingApprovals.join(","),
      ...stages.map((s) => `${String(s.id)}:${String(s.status)}:${String(s.iteration)}`),
    ].join("|");

    return {
      execution_id: execId,
      workflow_name: String(row.workflow_name),
      status,
      terminal,
      ...(paused ? { paused: true } : {}),
      ...(graph.pause_reason ? { pause_reason: String(graph.pause_reason) } : {}),
      ...(!terminal && currentStage ? { current_stage: currentStage } : {}),
      ...(lastStage ? { last_stage: lastStage } : {}),
      ...(row.error !== null ? { failure_reason: String(row.error) } : {}),
      ...(completedStages.length > 0 ? { completed_stages: completedStages } : {}),
      ...(Object.keys(stageOutputs).length > 0 ? { stage_outputs: stageOutputs } : {}),
      ...(pendingApprovals.length > 0 ? { pending_approvals: pendingApprovals } : {}),
      ...(Number(graph.running_cost_micro_usd ?? 0) > 0
        ? { running_cost_micro_usd: Number(graph.running_cost_micro_usd) }
        : {}),
      elapsed_ms: Number(graph.elapsed_ms ?? 0),
      ...(lastIter !== null ? { iteration: lastIter } : {}),
      ...(terminal
        ? {
            terminal_detail:
              row.error !== null
                ? String(row.error)
                : `${status} (${completedStages.length}/${stages.length} stages)`,
          }
        : {}),
      stages,
      state_cursor: cursorSig,
    };
  }

  private async handleUnifiedOp(
    opName: string,
    body: Record<string, unknown>,
    auth: { principal: string; scope: string; spendCapMicros: number | null },
    nowMs: number,
    bearerHeader: string | null,
  ): Promise<Response> {
    const ok = (data: unknown) =>
      jsonResponse({ op: opName, schema_version: 1, ok: true, data }, 200);
    const err = (
      code: "usage" | "not_found" | "conflict" | "engine" | "network" | "capacity",
      message: string,
      retryable = false,
    ) =>
      jsonResponse(
        { op: opName, schema_version: 1, ok: false, error: { code, message, retryable } },
        200,
      );

    if (opName === "cluster_status") {
      const workers = this.buildWorkerSnapshots();
      const alive = workers.filter((w) => w.alive === true);
      const slotsTotal = alive.reduce((s, w) => s + Number(w.slots ?? 0), 0);
      const slotsAvailable = alive.reduce(
        (s, w) => s + Math.max(0, Number(w.slots ?? 0) - Number(w.active_assignment_count ?? 0)),
        0,
      );
      const activeExecs = Number(
        this.sql.exec(
          "SELECT COUNT(*) AS c FROM executions WHERE status IN ('pending', 'running')",
        )[0]?.c ?? 0,
      );
      const pausedExecs = Number(
        this.sql.exec("SELECT COUNT(*) AS c FROM executions WHERE status = 'paused'")[0]?.c ?? 0,
      );
      const pendingApprovals = Number(
        this.sql.exec("SELECT COUNT(*) AS c FROM execution_approvals WHERE status = 'pending'")[0]
          ?.c ?? 0,
      );
      return ok({
        active_executions: activeExecs,
        paused_executions: pausedExecs,
        pending_approvals: pendingApprovals,
        workers_total: workers.length,
        workers_alive: alive.length,
        slots_total: slotsTotal,
        slots_available: slotsAvailable,
        workers: workers.map((w) => ({
          worker_id: typeof w.name === "string" && w.name ? w.name : String(w.id),
          transport: String(w.transport ?? "wss"),
          capabilities: Array.isArray(w.capabilities) ? w.capabilities : [],
          alive: Boolean(w.alive),
          active_assignments: Number(w.active_assignment_count ?? 0),
          slots: Number(w.slots ?? 1),
        })),
        workflows: [],
      });
    }

    if (opName === "list") {
      const limitRaw = body.limit !== undefined ? Number(body.limit) : 20;
      if (!Number.isFinite(limitRaw) || limitRaw < 1 || limitRaw > 200) {
        return err("usage", "limit must be between 1 and 200");
      }
      const limit = Math.floor(limitRaw);
      const statusFilter =
        typeof body.status === "string" && body.status.trim() ? body.status.trim() : null;
      const wfFilter =
        typeof body.workflow === "string" && body.workflow.trim() ? body.workflow.trim() : null;
      const conds: string[] = [];
      const params: unknown[] = [];
      if (statusFilter) {
        conds.push("status = ?");
        params.push(statusFilter);
      }
      if (wfFilter) {
        conds.push("workflow_name = ?");
        params.push(wfFilter);
      }
      const where = conds.length > 0 ? `WHERE ${conds.join(" AND ")}` : "";
      params.push(limit);
      const rows = this.sql.exec(
        `SELECT execution_id, workflow_name, status, submitted_at_ms
         FROM executions ${where}
         ORDER BY submitted_at_ms DESC, execution_id DESC
         LIMIT ?`,
        ...params,
      );
      return ok({
        executions: rows.map((r) => ({
          execution_id: String(r.execution_id),
          workflow_name: String(r.workflow_name),
          status: String(r.status),
          submitted_at_ms: Number(r.submitted_at_ms),
        })),
      });
    }

    if (opName === "observe") {
      const execId = typeof body.execution_id === "string" ? body.execution_id.trim() : "";
      if (!execId) return err("usage", "execution_id is required");
      const obs = this.buildObserveProjection(execId, Boolean(body.compact), nowMs);
      if (!obs) return err("not_found", `execution ${execId} not found`);
      return ok(obs);
    }

    if (opName === "run") {
      const wait = Boolean(body.wait);
      const hasTimeout = body.wait_timeout_secs !== undefined && body.wait_timeout_secs !== null;
      if (hasTimeout && !wait) {
        return err("usage", "wait_timeout_secs requires wait = true");
      }
      let waitSecs = 30;
      if (hasTimeout) {
        const n = Number(body.wait_timeout_secs);
        if (!Number.isInteger(n) || n < 1 || n > 50) {
          return err("usage", "wait_timeout_secs must be an integer in 1..=50");
        }
        waitSecs = n;
      }
      const result = await this.admitProgramOrBundle({
        body,
        principal: auth.principal,
        scope: auth.scope,
        spendCapMicros: auth.spendCapMicros,
        nowMs,
        auditRoute: "/api/v1/ops/run",
        bearerHeader,
      });
      if (!result.ok) {
        const mapped =
          result.status === 400
            ? "usage"
            : result.status === 404
              ? "not_found"
              : result.status === 409
                ? "conflict"
                : result.status === 503
                  ? "capacity"
                  : "engine";
        return err(mapped, result.message, mapped === "capacity");
      }
      const execId = String(result.payload.execution_id ?? result.payload.id ?? "");
      let status = String(result.payload.status ?? "pending");
      let terminal = status === "completed" || status === "failed" || status === "cancelled";
      let waitTimedOut = false;
      if (wait && !terminal && execId) {
        const deadline = Date.now() + waitSecs * 1000;
        while (Date.now() < deadline) {
          await new Promise((r) => setTimeout(r, 400));
          const cur = this.sql.exec(
            "SELECT status FROM executions WHERE execution_id = ?",
            execId,
          )[0];
          if (cur) {
            status = String(cur.status);
            terminal = status === "completed" || status === "failed" || status === "cancelled";
            if (terminal) break;
          }
        }
        if (!terminal) waitTimedOut = true;
      }
      return ok({
        execution_id: execId,
        status,
        terminal,
        wait_timed_out: waitTimedOut,
      });
    }

    if (opName === "wait") {
      const ids = Array.isArray(body.execution_ids)
        ? body.execution_ids.map((v) => String(v).trim()).filter(Boolean)
        : [];
      if (ids.length === 0 || ids.length > 32) {
        return err("usage", "execution_ids must contain 1..=32 execution ids");
      }
      const timeoutSecs =
        body.timeout_secs !== undefined && body.timeout_secs !== null
          ? Number(body.timeout_secs)
          : 60;
      if (!Number.isInteger(timeoutSecs) || timeoutSecs < 1 || timeoutSecs > 600) {
        return err("usage", "timeout_secs must be an integer in 1..=600");
      }
      const wakeOn = body.wake_on === "terminal" ? "terminal" : "stage_change";
      const known = isPlainObject(body.known_states)
        ? (body.known_states as Record<string, string>)
        : {};

      const evaluate = (tMs: number) => {
        const observations: Array<Record<string, unknown>> = [];
        const woken: string[] = [];
        for (const id of ids) {
          const obs = this.buildObserveProjection(id, true, tMs);
          if (!obs) return { missing: id as string, observations, woken };
          observations.push(obs);
          const isTerm = Boolean(obs.terminal);
          const cursor = String(obs.state_cursor ?? "");
          const st = String(obs.status ?? "");
          const knownVal = typeof known[id] === "string" ? known[id] : null;
          if (isTerm) {
            woken.push(id);
          } else if (
            wakeOn === "stage_change" &&
            knownVal !== null &&
            knownVal !== cursor &&
            knownVal !== st
          ) {
            woken.push(id);
          }
        }
        return { missing: null as string | null, observations, woken };
      };

      let snap = evaluate(nowMs);
      if (snap.missing) {
        return err("not_found", `execution ${snap.missing} not found`);
      }
      const baselineCursors = new Map<string, string>();
      for (const o of snap.observations) {
        baselineCursors.set(String(o.execution_id), String(o.state_cursor ?? ""));
      }

      const deadline = Date.now() + timeoutSecs * 1000;
      while (snap.woken.length === 0 && Date.now() < deadline) {
        await new Promise((r) => setTimeout(r, 400));
        snap = evaluate(Date.now());
        if (snap.missing) {
          return err("not_found", `execution ${snap.missing} not found`);
        }
        if (wakeOn === "stage_change" && snap.woken.length === 0) {
          for (const o of snap.observations) {
            const eid = String(o.execution_id);
            if (String(o.state_cursor ?? "") !== baselineCursors.get(eid)) {
              snap.woken.push(eid);
            }
          }
        }
      }
      return ok({
        timed_out: snap.woken.length === 0,
        woken_ids: snap.woken,
        executions: snap.observations,
      });
    }

    if (opName === "pause" || opName === "resume" || opName === "cancel") {
      const execId = typeof body.execution_id === "string" ? body.execution_id.trim() : "";
      if (!execId) return err("usage", "execution_id is required");
      const row = this.sql.exec(
        "SELECT status, pause_requested, stepper_snapshot_json FROM executions WHERE execution_id = ?",
        execId,
      )[0];
      if (!row) return err("not_found", `execution ${execId} not found`);
      const prevStatus = String(row.status);
      const wasPaused = Number(row.pause_requested ?? 0) !== 0 || prevStatus === "paused";
      const isTerminal =
        prevStatus === "completed" || prevStatus === "failed" || prevStatus === "cancelled";
      const reason = typeof body.reason === "string" ? body.reason : undefined;

      if (opName === "cancel" && isTerminal) {
        return ok({ execution_id: execId, stop_requested: false });
      }
      if (row.stepper_snapshot_json) {
        const event =
          opName === "cancel"
            ? { event: "cancel_requested", actor: auth.principal, ...(reason ? { reason } : {}) }
            : opName === "pause"
              ? { event: "pause_requested", actor: auth.principal, ...(reason ? { reason } : {}) }
              : { event: "resume_requested", actor: auth.principal };
        await this.stepExecution(execId, event, nowMs);
      }
      this.recordAudit(
        nowMs,
        auth.principal,
        auth.scope,
        "POST",
        `/api/v1/ops/${opName}`,
        "allow",
        execId,
        `op=${opName}`,
      );
      if (opName === "pause") {
        return ok({ execution_id: execId, paused: true, already_paused: wasPaused });
      }
      if (opName === "resume") {
        return ok({ execution_id: execId, resumed: wasPaused });
      }
      return ok({ execution_id: execId, stop_requested: !isTerminal });
    }

    if (opName === "stage_output") {
      const execId = typeof body.execution_id === "string" ? body.execution_id.trim() : "";
      const stage = typeof body.stage === "string" ? body.stage.trim() : "";
      if (!execId || !stage) return err("usage", "execution_id and stage are required");
      const tailBytesRaw =
        body.tail_bytes !== undefined && body.tail_bytes !== null
          ? Number(body.tail_bytes)
          : 8192;
      if (!Number.isInteger(tailBytesRaw) || tailBytesRaw < 1 || tailBytesRaw > 65536) {
        return err("usage", "tail_bytes must be an integer in 1..=65536");
      }
      const row = this.sql.exec(
        "SELECT stepper_snapshot_json, stages_json FROM executions WHERE execution_id = ?",
        execId,
      )[0];
      if (!row) return err("not_found", `execution ${execId} not found`);
      const snapshot = row.stepper_snapshot_json
        ? parseJsonSafe<Record<string, unknown>>(row.stepper_snapshot_json, {})
        : null;
      const stObj =
        snapshot && isPlainObject(snapshot.stages) && isPlainObject(snapshot.stages[stage])
          ? (snapshot.stages[stage] as Record<string, unknown>)
          : null;
      if (!stObj) return err("not_found", `stage ${stage} not found on execution ${execId}`);
      const fullStr =
        stObj.output !== undefined && stObj.output !== null
          ? typeof stObj.output === "string"
            ? stObj.output
            : JSON.stringify(stObj.output, null, 2)
          : stObj.error
            ? String(stObj.error)
            : "";
      const bytes = new TextEncoder().encode(fullStr);
      const truncated = bytes.byteLength > tailBytesRaw;
      const outStr = truncated
        ? new TextDecoder("utf-8", { fatal: false }).decode(
            bytes.subarray(bytes.byteLength - tailBytesRaw),
          )
        : fullStr;
      return ok({
        execution_id: execId,
        stage,
        status: String(stObj.status ?? "not_ready"),
        truncated,
        total_bytes: bytes.byteLength,
        output: outStr,
      });
    }

    if (opName === "candidate_diff") {
      const execId = typeof body.execution_id === "string" ? body.execution_id.trim() : "";
      if (!execId) return err("usage", "execution_id is required");
      const row = this.sql.exec(
        "SELECT execution_id FROM executions WHERE execution_id = ?",
        execId,
      )[0];
      if (!row) return err("not_found", `execution ${execId} not found`);
      const effSess = this.findAuthenticatedSocket("effects");
      if (!effSess) {
        return err("capacity", "no authenticated effects tunnel connected", true);
      }
      try {
        const wireExecUlid = ensureWireUlid(execId, nowMs);
        const wsKey = { execution_id: wireExecUlid, invocation_id: null, stage_name: null };
        const statusReply = (await this.invokeEffectsRpc(
          { method: "recorded_workspace_status", key: wsKey },
          effSess.id,
        )) as Record<string, unknown>;
        const wsStatus = isPlainObject(statusReply.status) ? statusReply.status : null;
        const headCommit = typeof wsStatus?.head === "string" ? wsStatus.head : "";
        const baseCommit = typeof wsStatus?.base === "string" ? wsStatus.base : headCommit;
        if (!headCommit) {
          return err("conflict", `execution ${execId} has no recorded workspace candidate commit`);
        }
        const maxBytes =
          body.max_bytes !== undefined && Number.isFinite(Number(body.max_bytes)) && Number(body.max_bytes) > 0
            ? Math.floor(Number(body.max_bytes))
            : 262_144;
        const pathFilter = typeof body.path === "string" ? body.path : null;
        const diffReply = (await this.invokeEffectsRpc(
          {
            method: "recorded_commit_text_diff",
            base_commit: baseCommit,
            head_commit: headCommit,
            max_bytes: maxBytes,
            path: pathFilter,
          },
          effSess.id,
        )) as Record<string, unknown>;
        const diffObj = isPlainObject(diffReply.diff) ? diffReply.diff : diffReply;
        const diffText = typeof diffObj.text === "string" ? diffObj.text : "";
        const truncated = Boolean(diffObj.truncated);
        return ok({
          execution_id: execId,
          base_commit: baseCommit,
          head_commit: headCommit,
          changed_files: Array.isArray(diffObj.changed_files) ? diffObj.changed_files : [],
          diff: diffText,
          truncated,
          ...(!truncated ? { total_bytes: new TextEncoder().encode(diffText).byteLength } : {}),
        });
      } catch (e) {
        return err("engine", e instanceof Error ? e.message : String(e));
      }
    }

    if (opName === "check") {
      if (body.all === true) {
        return err("usage", "check(all=true) is workstation-local and not supported over REST");
      }
      if (!isPlainObject(body.source_bundle)) {
        return err("usage", "source_bundle is required for remote check");
      }
      const sb = body.source_bundle;
      const entry = typeof sb.entry === "string" ? sb.entry.trim() : "";
      const filesRaw = isPlainObject(sb.files) ? sb.files : null;
      if (!entry || !filesRaw || Object.keys(filesRaw).length === 0) {
        return err("usage", "source_bundle must carry non-empty entry and files map");
      }
      const sourceFiles: Record<string, string> = {};
      for (const [k, v] of Object.entries(filesRaw)) {
        if (typeof v !== "string") {
          return err("usage", `source_bundle.files[${JSON.stringify(k)}] must be a string`);
        }
        sourceFiles[k] = v;
      }
      const compiler = this.findOnlineCompileNode();
      if (!compiler) {
        return err("capacity", "no online worker available to compile source_bundle", true);
      }
      try {
        const compiledFrame = await this.offloadCompileBundle(
          compiler.nodeId,
          sourceFiles,
          entry,
          {},
        );
        if (compiledFrame.error) {
          return ok({
            name: entry,
            passed: false,
            status: "error",
            error_count: 1,
            warning_count: 0,
            info_count: 0,
            diagnostics: [{ severity: "error", message: String(compiledFrame.error) }],
            deferred_node_facts: [],
            capsule_networks: [],
          });
        }
        const progObj =
          typeof compiledFrame.program_json === "string"
            ? parseJsonSafe<Record<string, unknown>>(compiledFrame.program_json, {})
            : {};
        return ok({
          name: String(progObj.workflow_name ?? entry),
          passed: true,
          status: "pass",
          error_count: 0,
          warning_count: 0,
          info_count: 0,
          diagnostics: [],
          deferred_node_facts: [],
          capsule_networks: [],
        });
      } catch (e) {
        return ok({
          name: entry,
          passed: false,
          status: "error",
          error_count: 1,
          warning_count: 0,
          info_count: 0,
          diagnostics: [{ severity: "error", message: e instanceof Error ? e.message : String(e) }],
          deferred_node_facts: [],
          capsule_networks: [],
        });
      }
    }

    if (opName === "approve" || opName === "reject") {
      const execId = typeof body.execution_id === "string" ? body.execution_id.trim() : "";
      if (!execId) return err("usage", "execution_id is required");
      const pending = this.sql.exec(
        `SELECT gate_id, assignment_id, stage_name
         FROM execution_approvals
         WHERE execution_id = ? AND status = 'pending'
         ORDER BY awaiting_since_ms ASC LIMIT 1`,
        execId,
      )[0];
      if (!pending) return err("conflict", `no pending approval gate for execution ${execId}`);
      const gateId = String(pending.gate_id);
      const stageName = String(pending.stage_name);
      const note =
        typeof body.guidance === "string"
          ? body.guidance
          : typeof body.reason === "string"
            ? body.reason
            : undefined;
      const stepEvent =
        opName === "approve"
          ? {
              event: "approval_granted",
              gate_id: gateId,
              stage_id: stageName,
              actor: auth.principal,
              ...(note ? { guidance: note } : {}),
            }
          : {
              event: "approval_rejected",
              gate_id: gateId,
              stage_id: stageName,
              actor: auth.principal,
              reason: note ?? "rejected",
            };
      this.sql.exec(
        `UPDATE execution_approvals
         SET status = ?, decided_at_ms = ?, decided_by = ?, guidance = ?
         WHERE gate_id = ? AND status = 'pending'`,
        opName === "approve" ? "approved" : "rejected",
        nowMs,
        auth.principal,
        note ?? null,
        gateId,
      );
      await this.stepExecution(execId, stepEvent, nowMs);
      return ok(
        opName === "approve"
          ? { execution_id: execId, approved: true }
          : { execution_id: execId, rejected: true },
      );
    }

    return jsonResponse({ code: "not_found", message: `unknown operation '${opName}'` }, 404);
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

  /** Handle one REST / SSE / Content-Plane HTTP request. */
  async handleHttpRequest(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const path = url.pathname;
    const nowMs = this.nowFn();

    // ── GET /api/v1/health (Public) ──
    if (request.method === "GET" && path === "/api/v1/health") {
      return jsonResponse({
        status: "ok",
        ok: true,
        control_plane: "cloudflare-do",
        events_ws: true,
        schema_version: CONTROL_DO_SCHEMA_VERSION,
        version: CONTROL_VERSION,
        last_updated_millis: nowMs,
        subsystems: [],
      });
    }

    // ── POST /api/v1/webhooks/github (Public HMAC-SHA256 route — bypasses bearer auth) ──
    if (request.method === "POST" && path === "/api/v1/webhooks/github") {
      return this.handleGitHubWebhook(request, nowMs);
    }

    const edgeOwnerEmail = await verifyEdgeCfOwnerHeaders(
      request,
      this.config.controlSigningKeyHex,
      this.config.cfAccessOwnerEmails ?? [],
      nowMs,
    );

    // ── Content Plane HTTP routes (`/content/v1/*` and `/objects/*`) ──
    if (path.startsWith("/content/v1/") || path.startsWith("/objects/")) {
      return this.handleContentPlaneRequest(request, path, nowMs, edgeOwnerEmail);
    }

    // ── GET /api/v1/events/ws non-upgraded guard (never accept bearer tokens in query params) ──
    if (path === "/api/v1/events/ws") {
      if (
        url.searchParams.has("token") ||
        url.searchParams.has("authorization") ||
        url.searchParams.has("bearer")
      ) {
        return jsonResponse(
          {
            code: "query_token_forbidden",
            message: "bearer tokens must be sent in the initial WebSocket auth frame, never in query params",
          },
          400,
        );
      }
      return jsonResponse(
        { code: "upgrade_required", message: "expected WebSocket upgrade for /api/v1/events/ws" },
        426,
      );
    }

    // Read submission body ahead of authz for POST /api/v1/executions, POST /api/v1/ops/run,
    // and POST /api/v1/agents/run so repo/workflow allowlists are checked in one atomic WASM call.
    let parsedBody: Record<string, unknown> | null = null;
    if (
      request.method === "POST" &&
      (path === "/api/v1/executions" || path === "/api/v1/agents/run" || path === "/api/v1/ops/run")
    ) {
      const parsed = await parseJsonObject(request, false);
      if (!parsed.ok) return parsed.response;
      parsedBody = parsed.body;
    }

    let targetWorkflow: string | null = null;
    if (parsedBody) {
      if (typeof parsedBody.workflow_name === "string" && parsedBody.workflow_name.trim()) {
        targetWorkflow = parsedBody.workflow_name;
      } else if (isPlainObject(parsedBody.program) && typeof parsedBody.program.workflow_name === "string") {
        targetWorkflow = parsedBody.program.workflow_name;
      } else if (typeof parsedBody.program_json === "string") {
        try {
          const p = JSON.parse(parsedBody.program_json) as Record<string, unknown>;
          if (typeof p.workflow_name === "string") targetWorkflow = p.workflow_name;
        } catch {
          // validated below
        }
      }
    }

    const auth = this.authorize(
      request,
      path,
      nowMs,
      parsedBody && typeof parsedBody.repo === "string" ? parsedBody.repo : null,
      targetWorkflow,
      edgeOwnerEmail,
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

    // ── GET /api/v1/system/status (Viewer — KataClient::system_status / `kata status`) ──
    if (request.method === "GET" && path === "/api/v1/system/status") {
      return jsonResponse({
        node_id: "control-do",
        process_mode: "cloudflare-do",
        recovery_state: "ready",
        ready: true,
        uptime_seconds: Math.max(0, Math.floor((nowMs - this.bootedAtMs) / 1000)),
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

    // ── GET /api/v1/workers (Viewer — bare WorkerSnapshot[]) ──
    if (request.method === "GET" && path === "/api/v1/workers") {
      return jsonResponse(this.buildWorkerSnapshots());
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

    // ── POST /api/v1/ops/:operation (unified kata-op-contract route for MCP + SDK) ──
    const opsMatch = /^\/api\/v1\/ops\/([a-z_]+)$/.exec(path);
    if (request.method === "POST" && opsMatch) {
      const opName = opsMatch[1];
      let body: Record<string, unknown>;
      if (parsedBody !== null) {
        body = parsedBody;
      } else {
        const parsed = await parseJsonObject(request, true);
        if (!parsed.ok) {
          return jsonResponse({
            op: opName,
            schema_version: 1,
            ok: false,
            error: { code: "usage", message: "invalid JSON request body", retryable: false },
          });
        }
        body = parsed.body;
      }
      return this.handleUnifiedOp(
        opName,
        body,
        auth,
        nowMs,
        request.headers.get("authorization"),
      );
    }

    // ── POST /api/v1/executions (Submitter) ──
    if (request.method === "POST" && path === "/api/v1/executions") {
      const result = await this.admitProgramOrBundle({
        body: parsedBody ?? {},
        principal: auth.principal,
        scope: auth.scope,
        spendCapMicros: auth.spendCapMicros,
        nowMs,
        auditRoute: "/api/v1/executions",
        bearerHeader: request.headers.get("authorization"),
      });
      if (!result.ok) {
        return jsonResponse({ code: result.code, message: result.message }, result.status);
      }
      return jsonResponse(result.payload, result.status);
    }

    // ── GET /api/v1/executions/compare?ids=a,b (Viewer) ──
    if (request.method === "GET" && path === "/api/v1/executions/compare") {
      const idsRaw = url.searchParams.get("ids") ?? "";
      const ids = idsRaw
        .split(",")
        .map((s) => s.trim())
        .filter((s) => s.length > 0);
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

    // ── GET /api/v1/executions (Viewer — bare ExecutionRecord[]) ──
    if (request.method === "GET" && path === "/api/v1/executions") {
      const limitRaw = Number(url.searchParams.get("limit") ?? 50);
      const offsetRaw = Number(url.searchParams.get("offset") ?? 0);
      const limit = Number.isFinite(limitRaw) && limitRaw > 0 ? Math.min(Math.floor(limitRaw), 500) : 50;
      const offset = Number.isFinite(offsetRaw) && offsetRaw >= 0 ? Math.floor(offsetRaw) : 0;
      const statusFilterRaw = url.searchParams.get("status");
      const validStatuses = new Set(["pending", "running", "paused", "completed", "failed", "cancelled"]);
      if (statusFilterRaw) {
        const tags = statusFilterRaw
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean);
        for (const tag of tags) {
          if (!validStatuses.has(tag)) {
            return jsonResponse({ code: "invalid_status", message: `unknown status filter '${tag}'` }, 400);
          }
        }
        const placeholders = tags.map(() => "?").join(", ");
        const rows = this.sql.exec(
          `SELECT * FROM executions WHERE status IN (${placeholders}) ORDER BY submitted_at_ms DESC LIMIT ? OFFSET ?`,
          ...tags,
          limit,
          offset,
        );
        return jsonResponse(rows.map((r) => this.formatExecutionRecord(r)));
      }
      const rows = this.sql.exec(
        "SELECT * FROM executions ORDER BY submitted_at_ms DESC LIMIT ? OFFSET ?",
        limit,
        offset,
      );
      return jsonResponse(rows.map((r) => this.formatExecutionRecord(r)));
    }

    // ── GET /api/v1/executions/:id/graph (Viewer) ──
    const execGraphMatch = /^\/api\/v1\/executions\/([^/]+)\/graph$/.exec(path);
    if (request.method === "GET" && execGraphMatch) {
      const execId = decodeURIComponent(execGraphMatch[1]);
      const graph = this.buildExecutionGraph(execId, nowMs);
      if (!graph) {
        return jsonResponse({ code: "not_found", message: `execution ${execId} not found` }, 404);
      }
      return jsonResponse(graph);
    }

    // ── GET /api/v1/executions/:id/timeline (Viewer) ──
    const execTimelineMatch = /^\/api\/v1\/executions\/([^/]+)\/timeline$/.exec(path);
    if (request.method === "GET" && execTimelineMatch) {
      const execId = decodeURIComponent(execTimelineMatch[1]);
      const stageFilter = url.searchParams.get("stage");
      const limitRaw = Number(url.searchParams.get("limit") ?? 200);
      const limit = Number.isFinite(limitRaw) && limitRaw > 0 ? Math.min(Math.floor(limitRaw), 1000) : 200;
      const timeline = this.buildExecutionTimeline(execId, stageFilter, limit, nowMs);
      if (!timeline) {
        return jsonResponse({ code: "not_found", message: `execution ${execId} not found` }, 404);
      }
      return jsonResponse(timeline);
    }

    // ── GET /api/v1/executions/:id/diff (Viewer) ──
    const execDiffMatch = /^\/api\/v1\/executions\/([^/]+)\/diff$/.exec(path);
    if (request.method === "GET" && execDiffMatch) {
      const execId = decodeURIComponent(execDiffMatch[1]);
      const row = this.sql.exec("SELECT execution_id FROM executions WHERE execution_id = ?", execId)[0];
      if (!row) {
        return jsonResponse({ code: "not_found", message: `execution ${execId} not found` }, 404);
      }
      const effSess = this.findAuthenticatedSocket("effects");
      if (!effSess) {
        return jsonResponse({
          execution_id: execId,
          available: false,
          unavailable_reason: "no authenticated effects tunnel connected",
          base_commit: null,
          head_commit: null,
          parked_ref: null,
          changed_files: [],
          diff: "",
          truncated: false,
          total_bytes: 0,
        });
      }
      try {
        const wireExecUlid = ensureWireUlid(execId, nowMs);
        const wsKey = { execution_id: wireExecUlid, invocation_id: null, stage_name: null };
        const statusReply = (await this.invokeEffectsRpc(
          { method: "recorded_workspace_status", key: wsKey },
          effSess.id,
        )) as Record<string, unknown>;
        const wsStatus = isPlainObject(statusReply.status) ? statusReply.status : null;
        const headCommit = typeof wsStatus?.head === "string" ? wsStatus.head : "";
        const baseCommit = url.searchParams.get("base_commit") ?? headCommit;
        if (!headCommit) {
          return jsonResponse({
            execution_id: execId,
            available: false,
            unavailable_reason: "no recorded workspace head commit available",
            base_commit: null,
            head_commit: null,
            parked_ref: null,
            changed_files: [],
            diff: "",
            truncated: false,
            total_bytes: 0,
          });
        }
        const maxBytesParam = url.searchParams.get("max_bytes");
        const maxBytes =
          maxBytesParam && Number.isFinite(Number(maxBytesParam)) && Number(maxBytesParam) > 0
            ? Math.floor(Number(maxBytesParam))
            : 262_144;
        const diffReply = (await this.invokeEffectsRpc(
          {
            method: "recorded_commit_text_diff",
            base_commit: baseCommit,
            head_commit: headCommit,
            max_bytes: maxBytes,
            path: url.searchParams.get("path"),
          },
          effSess.id,
        )) as Record<string, unknown>;
        const diffObj = isPlainObject(diffReply.diff) ? diffReply.diff : diffReply;
        const diffText = typeof diffObj.text === "string" ? diffObj.text : "";
        return jsonResponse({
          execution_id: execId,
          available: true,
          unavailable_reason: null,
          base_commit: baseCommit,
          head_commit: headCommit,
          parked_ref: null,
          changed_files: [],
          diff: diffText,
          truncated: Boolean(diffObj.truncated),
          total_bytes: new TextEncoder().encode(diffText).byteLength,
        });
      } catch (err) {
        return jsonResponse({
          execution_id: execId,
          available: false,
          unavailable_reason: err instanceof Error ? err.message : String(err),
          changed_files: [],
          diff: "",
          truncated: false,
        });
      }
    }

    // ── GET /api/v1/executions/:id/workspace (Viewer) ──
    const execWorkspaceMatch = /^\/api\/v1\/executions\/([^/]+)\/workspace$/.exec(path);
    if (request.method === "GET" && execWorkspaceMatch) {
      const execId = decodeURIComponent(execWorkspaceMatch[1]);
      const row = this.sql.exec("SELECT execution_id FROM executions WHERE execution_id = ?", execId)[0];
      if (!row) {
        return jsonResponse({ code: "not_found", message: `execution ${execId} not found` }, 404);
      }
      const effSess = this.findAuthenticatedSocket("effects");
      if (!effSess) {
        return jsonResponse({
          execution_id: execId,
          available: false,
          unavailable_reason: "no authenticated effects tunnel connected",
        });
      }
      try {
        const wireExecUlid = ensureWireUlid(execId, nowMs);
        const reply = (await this.invokeEffectsRpc(
          {
            method: "recorded_workspace_status",
            key: { execution_id: wireExecUlid, invocation_id: null, stage_name: null },
          },
          effSess.id,
        )) as Record<string, unknown>;
        const wsStatus = isPlainObject(reply.status) ? reply.status : null;
        return jsonResponse(
          wsStatus
            ? { execution_id: execId, available: true, ...wsStatus }
            : { execution_id: execId, available: false, unavailable_reason: "workspace not found" },
        );
      } catch (err) {
        return jsonResponse({
          execution_id: execId,
          available: false,
          unavailable_reason: err instanceof Error ? err.message : String(err),
        });
      }
    }

    // ── GET /api/v1/executions/:id/stages/:stage/output (Viewer) ──
    const stageOutputMatch = /^\/api\/v1\/executions\/([^/]+)\/stages\/([^/]+)\/output$/.exec(path);
    if (request.method === "GET" && stageOutputMatch) {
      const execId = decodeURIComponent(stageOutputMatch[1]);
      const stageName = decodeURIComponent(stageOutputMatch[2]);
      const row = this.sql.exec(
        "SELECT stepper_snapshot_json, outputs_json, stages_json FROM executions WHERE execution_id = ?",
        execId,
      )[0];
      if (!row) {
        return jsonResponse({ code: "not_found", message: `execution ${execId} not found` }, 404);
      }
      const snap = row.stepper_snapshot_json
        ? parseJsonSafe<Record<string, unknown>>(row.stepper_snapshot_json, {})
        : null;
      if (snap) {
        const outputs = isPlainObject(snap.outputs) ? snap.outputs : {};
        if (stageName in outputs) {
          return jsonResponse({ execution_id: execId, stage: stageName, output: outputs[stageName] });
        }
        const stages = isPlainObject(snap.stages) ? snap.stages : {};
        const st = isPlainObject(stages[stageName]) ? (stages[stageName] as Record<string, unknown>) : null;
        if (st && st.output !== undefined && st.output !== null) {
          return jsonResponse({ execution_id: execId, stage: stageName, output: st.output });
        }
      }
      const outMap = row.outputs_json ? parseJsonSafe<Record<string, unknown>>(row.outputs_json, {}) : {};
      if (stageName in outMap) {
        return jsonResponse({ execution_id: execId, stage: stageName, output: outMap[stageName] });
      }
      return jsonResponse(
        { code: "not_found", message: `output for stage '${stageName}' on execution ${execId} not found` },
        404,
      );
    }

    // ── GET /api/v1/executions/:id/escrow (Viewer) ──
    const execEscrowMatch = /^\/api\/v1\/executions\/([^/]+)\/escrow$/.exec(path);
    if (request.method === "GET" && execEscrowMatch) {
      const execId = decodeURIComponent(execEscrowMatch[1]);
      const summary = this.buildExecutionEscrowSummary(execId, nowMs);
      if (!summary) {
        return jsonResponse({ code: "not_found", message: `execution ${execId} not found` }, 404);
      }
      return jsonResponse(summary);
    }

    // ── GET /api/v1/escrow (Viewer) ──
    if (request.method === "GET" && path === "/api/v1/escrow") {
      const scopeRows = this.sql.exec("SELECT * FROM gateway_budget_scopes ORDER BY scope_id ASC");
      const sliceRows = this.sql.exec(
        "SELECT * FROM gateway_slices ORDER BY created_at_ms DESC, slice_id ASC LIMIT 200",
      );
      const scopes = scopeRows.map((s) => {
        const cLim = s.cost_limit_micros !== null ? Number(s.cost_limit_micros) : null;
        const cRes = Number(s.cost_escrowed_micros ?? 0);
        const cSp = Number(s.cost_spent_micros ?? 0);
        const tLim = s.token_limit !== null ? Number(s.token_limit) : null;
        const tRes = Number(s.tokens_escrowed ?? 0);
        const tSp = Number(s.tokens_spent ?? 0);
        return {
          scope_id: String(s.scope_id),
          execution_id: s.execution_id !== null ? String(s.execution_id) : null,
          ceiling_microdollars: cLim,
          reserved_microdollars: cRes,
          settled_microdollars: cSp,
          remaining_microdollars: cLim !== null ? Math.max(0, cLim - cSp - cRes) : null,
          token_ceiling: tLim,
          tokens_reserved: tRes,
          tokens_settled: tSp,
          tokens_remaining: tLim !== null ? Math.max(0, tLim - tSp - tRes) : null,
          ...(s.frozen_reason !== null ? { frozen_reason: String(s.frozen_reason) } : {}),
        };
      });
      const slices = sliceRows.map((sl) => ({
        slice_id: String(sl.slice_id),
        execution_id: String(sl.execution_id),
        attempt_id: String(sl.attempt_id),
        stage_id: String(sl.attempt_id),
        status: String(sl.status),
        protocol: "gateway-ws",
        grant_cost_microdollars:
          sl.grant_cost_micros !== null ? Number(sl.grant_cost_micros) : null,
        spent_cost_microdollars: Number(sl.spent_cost_micros ?? 0),
        grant_tokens: sl.grant_tokens !== null ? Number(sl.grant_tokens) : null,
        spent_tokens: Number(sl.spent_tokens ?? 0),
        refill_count: 0,
        has_unknown_usage: Number(sl.has_unknown_usage ?? 0) !== 0,
      }));
      return jsonResponse({
        scopes,
        slices,
        total_reserved_microdollars: scopes.reduce((acc, s) => acc + s.reserved_microdollars, 0),
        total_settled_microdollars: scopes.reduce((acc, s) => acc + s.settled_microdollars, 0),
      });
    }

    // ── GET /api/v1/executions/:id (Viewer) ──
    const execGetMatch = /^\/api\/v1\/executions\/([^/]+)$/.exec(path);
    if (request.method === "GET" && execGetMatch) {
      const execId = decodeURIComponent(execGetMatch[1]);
      const row = this.sql.exec("SELECT * FROM executions WHERE execution_id = ?", execId)[0];
      const exec = this.loadExecutionState(execId);
      if (!exec || !row) {
        return jsonResponse({ code: "not_found", message: `execution ${execId} not found` }, 404);
      }
      const steering = this.sql.exec(
        "SELECT seq, kind, assignment_id, guidance, guidance_bytes, guidance_digest, principal, delivered_to_worker, recorded_at_ms FROM execution_steering WHERE execution_id = ? ORDER BY seq ASC",
        execId,
      );
      const record = this.formatExecutionRecord(row);
      return jsonResponse({
        ...record,
        execution: exec,
        steering,
        ...(row.outputs_json ? { outputs: parseJsonSafe(row.outputs_json, null) } : {}),
      });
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
        : assignmentId
          ? this.sql.exec(
              "SELECT * FROM execution_approvals WHERE execution_id = ? AND (assignment_id = ? OR gate_id = ?)",
              execId,
              assignmentId,
              assignmentId,
            )
          : this.sql.exec(
              "SELECT * FROM execution_approvals WHERE execution_id = ? AND status = 'pending' ORDER BY awaiting_since_ms ASC LIMIT 1",
              execId,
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

    // ── POST /api/v1/executions/:id/reject (Operator) ──
    const execRejectMatch = /^\/api\/v1\/executions\/([^/]+)\/reject$/.exec(path);
    if (request.method === "POST" && execRejectMatch) {
      const execId = decodeURIComponent(execRejectMatch[1]);
      const parsed = await parseJsonObject(request, true);
      if (!parsed.ok) return parsed.response;
      const body = parsed.body;
      const reasonRaw =
        typeof body.reason === "string"
          ? body.reason
          : typeof body.guidance === "string"
            ? body.guidance
            : null;
      const gateId = typeof body.gate_id === "string" ? body.gate_id : "";
      const assignmentId = typeof body.assignment_id === "string" ? body.assignment_id : "";
      const gateRows = gateId
        ? this.sql.exec(
            "SELECT * FROM execution_approvals WHERE gate_id = ? AND execution_id = ?",
            gateId,
            execId,
          )
        : assignmentId
          ? this.sql.exec(
              "SELECT * FROM execution_approvals WHERE execution_id = ? AND (assignment_id = ? OR gate_id = ?)",
              execId,
              assignmentId,
              assignmentId,
            )
          : this.sql.exec(
              "SELECT * FROM execution_approvals WHERE execution_id = ? AND status = 'pending' ORDER BY awaiting_since_ms ASC LIMIT 1",
              execId,
            );
      if (gateRows.length === 0) {
        return jsonResponse({ code: "not_found", message: "approval gate not found" }, 404);
      }
      return this.resolveGateRow(
        gateRows[0],
        false,
        reasonRaw,
        auth.principal,
        auth.scope,
        "/api/v1/executions/:id/reject",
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
      const gateRows = this.sql.exec(
        "SELECT * FROM execution_approvals WHERE gate_id = ? OR assignment_id = ?",
        gateId,
        gateId,
      );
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

    // ── POST /api/v1/executions/:id/park (Operator) ──
    const parkMatch = /^\/api\/v1\/executions\/([^/]+)\/park$/.exec(path);
    if (request.method === "POST" && parkMatch) {
      const execId = decodeURIComponent(parkMatch[1]);
      const row = this.sql.exec("SELECT execution_id FROM executions WHERE execution_id = ?", execId)[0];
      if (!row) {
        return jsonResponse({ code: "not_found", message: `execution ${execId} not found` }, 404);
      }
      const parsed = await parseJsonObject(request, true);
      if (!parsed.ok) return parsed.response;
      const refName =
        typeof parsed.body.ref_name === "string" && parsed.body.ref_name.trim()
          ? parsed.body.ref_name.trim()
          : null;
      const effSess = this.findAuthenticatedSocket("effects");
      if (!effSess) {
        return jsonResponse(
          { code: "effects_unavailable", message: "no authenticated effects tunnel connected" },
          503,
        );
      }
      const wireExecUlid = ensureWireUlid(execId, nowMs);
      const reply = (await this.invokeEffectsRpc(
        {
          method: "park_workspace",
          key: { execution_id: wireExecUlid, invocation_id: null, stage_name: null },
          label: refName,
        },
        effSess.id,
      )) as Record<string, unknown>;
      const parked = isPlainObject(reply.parked) ? reply.parked : reply;
      this.recordAudit(
        nowMs,
        auth.principal,
        auth.scope,
        "POST",
        "/api/v1/executions/:id/park",
        "allow",
        execId,
        `parked ref=${String(parked?.ref_name ?? refName ?? "")}`,
      );
      return jsonResponse({
        status: "parked",
        parked_ref: String(parked?.ref_name ?? `refs/heads/parked/${refName ?? execId}`),
        commit_sha: String(parked?.commit_sha ?? ""),
      });
    }

    // ── POST /api/v1/executions/:id/promote (Operator) ──
    const promoteMatch = /^\/api\/v1\/executions\/([^/]+)\/promote$/.exec(path);
    if (request.method === "POST" && promoteMatch) {
      const execId = decodeURIComponent(promoteMatch[1]);
      const row = this.sql.exec("SELECT execution_id FROM executions WHERE execution_id = ?", execId)[0];
      if (!row) {
        return jsonResponse({ code: "not_found", message: `execution ${execId} not found` }, 404);
      }
      const parsed = await parseJsonObject(request, true);
      if (!parsed.ok) return parsed.response;
      if (Object.keys(parsed.body).length > 0) {
        return jsonResponse(
          { code: "invalid_request", message: "promote accepts no request parameters" },
          422,
        );
      }
      const effSess = this.findAuthenticatedSocket("effects");
      if (!effSess) {
        return jsonResponse(
          { code: "effects_unavailable", message: "no authenticated effects tunnel connected" },
          503,
        );
      }
      const wireExecUlid = ensureWireUlid(execId, nowMs);
      const reply = (await this.invokeEffectsRpc(
        {
          method: "promote_workspace",
          key: { execution_id: wireExecUlid, invocation_id: null, stage_name: null },
          pin: "unpinned",
          landing_branch: null,
        },
        effSess.id,
      )) as Record<string, unknown>;
      const promoted = isPlainObject(reply.promoted) ? reply.promoted : reply;
      this.recordAudit(
        nowMs,
        auth.principal,
        auth.scope,
        "POST",
        "/api/v1/executions/:id/promote",
        "allow",
        execId,
        "promoted candidate",
      );
      return jsonResponse({ status: "promoted", ...(isPlainObject(promoted) ? promoted : {}) });
    }

    // ── POST /api/v1/executions/:id/human-request-answer (Operator) ──
    const humanAnswerMatch = /^\/api\/v1\/executions\/([^/]+)\/human-request-answer$/.exec(path);
    if (request.method === "POST" && humanAnswerMatch) {
      const execId = decodeURIComponent(humanAnswerMatch[1]);
      const row = this.sql.exec(
        "SELECT execution_id, program_json, stepper_snapshot_json FROM executions WHERE execution_id = ?",
        execId,
      )[0];
      if (!row) {
        return jsonResponse({ code: "not_found", message: `execution ${execId} not found` }, 404);
      }
      const parsed = await parseJsonObject(request, false);
      if (!parsed.ok) return parsed.response;
      const requestId = typeof parsed.body.request_id === "string" ? parsed.body.request_id.trim() : "";
      const answer = typeof parsed.body.answer === "string" ? parsed.body.answer : "";
      if (!requestId || !answer.trim()) {
        return jsonResponse(
          { code: "invalid_request", message: "request_id and non-empty answer are required" },
          400,
        );
      }
      const waitRows = this.sql.exec(
        "SELECT * FROM execution_input_waits WHERE execution_id = ? AND request_id = ?",
        execId,
        requestId,
      );
      if (waitRows.length === 0) {
        return jsonResponse(
          { code: "not_found", message: `input wait ${requestId} not found on execution ${execId}` },
          404,
        );
      }
      if (String(waitRows[0].status) !== "pending") {
        return jsonResponse(
          { code: "already_resolved", message: `input wait ${requestId} is already ${String(waitRows[0].status)}` },
          409,
        );
      }

      const stepEvent = {
        event: "human_input_answered",
        request_id: requestId,
        answer,
        principal: auth.principal,
      };
      let programObj: Record<string, unknown> | null = null;
      let nextSnapshot: Record<string, unknown> | null = null;
      let effects: Array<Record<string, unknown>> = [];
      if (row.program_json && row.stepper_snapshot_json) {
        programObj = JSON.parse(String(row.program_json)) as Record<string, unknown>;
        const snapshot = JSON.parse(String(row.stepper_snapshot_json)) as Record<string, unknown>;
        const stepResp = this.wasm<Record<string, unknown>>({
          op: "step_dag",
          program: programObj,
          snapshot,
          event: stepEvent,
          now_ms: nowMs,
        });
        if (stepResp.kind === "error") {
          return jsonResponse(
            {
              code: String(stepResp.code ?? "step_failed"),
              message: String(stepResp.message ?? "step_dag failed"),
            },
            409,
          );
        }
        nextSnapshot = stepResp.snapshot as Record<string, unknown>;
        effects = Array.isArray(stepResp.effects)
          ? (stepResp.effects as Array<Record<string, unknown>>)
          : [];
      }

      const plan = emptyPostCommitPlan();
      try {
        this.inTransaction(() => {
          this.sql.exec(
            `UPDATE execution_input_waits
             SET status = 'answered', resolved_at_ms = ?
             WHERE execution_id = ? AND request_id = ? AND status = 'pending'`,
            nowMs,
            execId,
            requestId,
          );
          if (Number(this.sql.exec("SELECT changes() AS c")[0]?.c ?? 0) !== 1) {
            throw new InputWaitAlreadyResolvedError(requestId);
          }
          this.recordAudit(
            nowMs,
            auth.principal,
            auth.scope,
            "POST",
            "/api/v1/executions/:id/human-request-answer",
            "allow",
            execId,
            `answered request_id=${requestId}`,
          );
          if (programObj && nextSnapshot) {
            this.persistStepperSnapshotInTx(execId, nextSnapshot, stepEvent, nowMs, plan);
            this.persistStepperEffectsInTx(execId, programObj, effects, nowMs, plan);
          }
        });
      } catch (err) {
        if (err instanceof InputWaitAlreadyResolvedError) {
          return jsonResponse({ code: "already_resolved", message: err.message }, 409);
        }
        throw err;
      }

      await this.executePostCommitPlan(plan, nowMs);
      return jsonResponse({
        status: "answered",
        execution_id: execId,
        request_id: requestId,
        ...(nextSnapshot ? { execution_status: nextSnapshot.status } : {}),
      });
    }

    // ── POST /api/v1/executions/:id/external-inputs (Submitter) ──
    const extInputMatch = /^\/api\/v1\/executions\/([^/]+)\/external-inputs$/.exec(path);
    if (request.method === "POST" && extInputMatch) {
      const execId = decodeURIComponent(extInputMatch[1]);
      const row = this.sql.exec("SELECT execution_id FROM executions WHERE execution_id = ?", execId)[0];
      if (!row) {
        return jsonResponse({ code: "not_found", message: `execution ${execId} not found` }, 404);
      }
      const parsed = await parseJsonObject(request, false);
      if (!parsed.ok) return parsed.response;
      const channelId =
        typeof parsed.body.channel_id === "string"
          ? parsed.body.channel_id.trim()
          : typeof parsed.body.channel === "string"
            ? parsed.body.channel.trim()
            : "";
      if (!channelId) {
        return jsonResponse(
          { code: "invalid_request", message: "channel_id is required" },
          400,
        );
      }
      const payload = parsed.body.payload !== undefined ? parsed.body.payload : parsed.body.content ?? null;
      this.recordAudit(
        nowMs,
        auth.principal,
        auth.scope,
        "POST",
        "/api/v1/executions/:id/external-inputs",
        "allow",
        execId,
        `external_input channel=${channelId}`,
      );
      const stepRes = await this.stepExecution(
        execId,
        {
          event: "external_input_received",
          channel_id: channelId,
          payload,
        },
        nowMs,
      );
      return jsonResponse({
        status: "accepted",
        execution_id: execId,
        channel_id: channelId,
        ...(stepRes ? { execution_status: stepRes.snapshot.status } : {}),
      });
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
      await this.stepExecution(
        execId,
        {
          event: "live_steering_recorded",
          principal: auth.principal,
          guidance: String(rec.guidance),
          ...(activeAttemptId ? { assignment_id: activeAttemptId } : {}),
        },
        nowMs,
      );
      return jsonResponse(resp.response);
    }

    // ── POST /api/v1/executions/:id/{cancel,pause,resume} (Submitter) ──
    const latchMatch = /^\/api\/v1\/executions\/([^/]+)\/(cancel|pause|resume)$/.exec(path);
    if (request.method === "POST" && latchMatch) {
      const execId = decodeURIComponent(latchMatch[1]);
      const opName = latchMatch[2];
      const row = this.sql.exec(
        "SELECT stepper_snapshot_json FROM executions WHERE execution_id = ?",
        execId,
      )[0];
      const exec = this.loadExecutionState(execId);
      if (!exec || !row) {
        return jsonResponse({ code: "not_found", message: `execution ${execId} not found` }, 404);
      }
      const parsed = await parseJsonObject(request, true);
      const reason =
        parsed.ok && typeof parsed.body.reason === "string" ? parsed.body.reason : undefined;

      if (row.stepper_snapshot_json) {
        const event =
          opName === "cancel"
            ? { event: "cancel_requested", actor: auth.principal, ...(reason ? { reason } : {}) }
            : opName === "pause"
              ? { event: "pause_requested", actor: auth.principal, ...(reason ? { reason } : {}) }
              : { event: "resume_requested", actor: auth.principal };
        const stepRes = await this.stepExecution(execId, event, nowMs);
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
        return jsonResponse({ execution: stepRes?.snapshot ?? exec });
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

    // ── GET /api/v1/approvals (Viewer — bare PendingApproval[]) ──
    if (request.method === "GET" && path === "/api/v1/approvals") {
      const rows = this.sql.exec(
        "SELECT gate_id, execution_id, assignment_id, stage_name, reason, status, awaiting_since_ms FROM execution_approvals WHERE status = 'pending' ORDER BY awaiting_since_ms ASC, gate_id ASC",
      );
      return jsonResponse(
        rows.map((r) => ({
          gate_id: String(r.gate_id),
          execution_id: String(r.execution_id),
          assignment_id: String(r.assignment_id),
          stage_name: String(r.stage_name),
          reason: r.reason ? String(r.reason) : null,
          status: String(r.status),
          awaiting_since_ms: r.awaiting_since_ms !== null ? Number(r.awaiting_since_ms) : null,
        })),
      );
    }

    // ── GET /api/v1/audit (Admin — bare AuditEntry[]) ──
    if (request.method === "GET" && path === "/api/v1/audit") {
      const principalFilter = url.searchParams.get("principal");
      const methodFilter = url.searchParams.get("method");
      const sinceMsRaw = url.searchParams.get("since_ms");
      const limitRaw = Number(url.searchParams.get("limit") ?? 500);
      const offsetRaw = Number(url.searchParams.get("offset") ?? 0);
      const limit = Number.isFinite(limitRaw) && limitRaw > 0 ? Math.min(Math.floor(limitRaw), 2000) : 500;
      const offset = Number.isFinite(offsetRaw) && offsetRaw >= 0 ? Math.floor(offsetRaw) : 0;

      const clauses: string[] = [];
      const bindings: SqlValue[] = [];
      if (principalFilter) {
        clauses.push("principal = ?");
        bindings.push(principalFilter);
      }
      if (methodFilter) {
        clauses.push("UPPER(method) = ?");
        bindings.push(methodFilter.toUpperCase());
      }
      if (sinceMsRaw !== null && Number.isFinite(Number(sinceMsRaw))) {
        clauses.push("recorded_at_ms >= ?");
        bindings.push(Number(sinceMsRaw));
      }
      const where = clauses.length > 0 ? `WHERE ${clauses.join(" AND ")}` : "";
      const rows = this.sql.exec(
        `SELECT audit_id, recorded_at_ms, principal, scope, method, route, decision, target_id, detail
         FROM api_audit_log ${where}
         ORDER BY audit_id ASC LIMIT ? OFFSET ?`,
        ...bindings,
        limit,
        offset,
      );
      return jsonResponse(
        rows.map((r) => {
          const decision = String(r.decision);
          const detail = String(r.detail ?? "");
          const statusCode =
            decision === "allow"
              ? 200
              : detail.includes("insufficient_scope") || detail.includes("_not_allowed")
                ? 403
                : 401;
          return {
            seq: Number(r.audit_id),
            at_ms: Number(r.recorded_at_ms),
            principal: String(r.principal),
            scope: String(r.scope),
            method: String(r.method),
            route_template: String(r.route),
            target_id: r.target_id !== null ? String(r.target_id) : null,
            status_code: statusCode,
            decision,
            detail,
          };
        }),
      );
    }

    // ── GET /api/v1/agents & GET /api/v1/agents/run (Viewer) ──
    if (request.method === "GET" && (path === "/api/v1/agents" || path === "/api/v1/agents/run")) {
      const workers = this.buildWorkerSnapshots();
      const aliveWorkers = workers.filter((w) => w.alive === true);
      const totalSlots = aliveWorkers.reduce((acc, w) => acc + Number(w.slots ?? 0), 0);
      const activeSlots = aliveWorkers.reduce(
        (acc, w) => acc + Number(w.active_assignment_count ?? 0),
        0,
      );
      return jsonResponse({
        agents: [
          {
            label: "default",
            available: totalSlots > 0,
            slots_total: totalSlots,
            slots_free: Math.max(0, totalSlots - activeSlots),
          },
        ],
        accepted_request: {
          model_hint: true,
          timeout_ms: false,
          allowed_tools: true,
          output_schema: true,
        },
        local_capacity: {
          workers_alive: aliveWorkers.length,
          slots_total: totalSlots,
          slots_free: Math.max(0, totalSlots - activeSlots),
        },
      });
    }

    // ── POST /api/v1/agents/run (Submitter) ──
    if (request.method === "POST" && path === "/api/v1/agents/run") {
      const body = parsedBody ?? {};
      const prompt = typeof body.prompt === "string" ? body.prompt : "";
      const agent = typeof body.agent === "string" ? body.agent : "";
      if (!prompt.trim() || !agent.trim()) {
        return jsonResponse(
          { code: "invalid_request", message: "prompt and agent must be non-empty" },
          400,
        );
      }
      const workers = this.buildWorkerSnapshots().filter((w) => w.alive === true);
      if (workers.length === 0) {
        return jsonResponse(
          { code: "no_workers", message: "no live execution capacity is available" },
          503,
        );
      }
      const runId = encodeUlid(nowMs, this.rngHexFn());
      const res = await this.admitProgramOrBundle({
        body: {
          execution_id: runId,
          workflow_name: "api.agent_run",
          repo: typeof body.repo === "string" ? body.repo : undefined,
          stage_ids: ["agent_turn"],
          inputs: { prompt, agent, model_hint: body.model_hint ?? null },
        },
        principal: auth.principal,
        scope: auth.scope,
        spendCapMicros: auth.spendCapMicros,
        nowMs,
        auditRoute: "/api/v1/agents/run",
      });
      if (!res.ok) {
        return jsonResponse({ code: res.code, message: res.message }, res.status);
      }
      return jsonResponse(
        {
          run_id: runId,
          execution_id: runId,
          agent,
          status: "pending",
        },
        200,
      );
    }

    // ── GET /api/v1/triggers (Viewer) ──
    if (request.method === "GET" && path === "/api/v1/triggers") {
      const rows = this.sql.exec("SELECT * FROM triggers ORDER BY created_at_ms ASC, trigger_id ASC");
      return jsonResponse(rows.map((r) => this.formatTriggerRow(r)));
    }

    // ── POST /api/v1/triggers (Admin) ──
    if (request.method === "POST" && path === "/api/v1/triggers") {
      const parsed = await parseJsonObject(request, false);
      if (!parsed.ok) return parsed.response;
      return this.handleCreateTrigger(parsed.body, auth.principal, auth.scope, nowMs);
    }

    // ── DELETE /api/v1/triggers/:id (Admin) ──
    const deleteTriggerMatch = /^\/api\/v1\/triggers\/([^/]+)$/.exec(path);
    if (request.method === "DELETE" && deleteTriggerMatch) {
      const triggerId = decodeURIComponent(deleteTriggerMatch[1]);
      let deleted = false;
      this.inTransaction(() => {
        this.sql.exec("DELETE FROM triggers WHERE trigger_id = ?", triggerId);
        deleted = Number(this.sql.exec("SELECT changes() AS c")[0]?.c ?? 0) === 1;
        if (deleted) {
          this.recordAudit(
            nowMs,
            auth.principal,
            auth.scope,
            "DELETE",
            "/api/v1/triggers/:id",
            "allow",
            triggerId,
            "deleted trigger",
          );
        }
      });
      if (!deleted) {
        return jsonResponse({ code: "not_found", message: `trigger '${triggerId}' not found` }, 404);
      }
      await this.scheduleNextAlarm();
      return new Response(null, { status: 204 });
    }

    // ── POST /api/v1/admin/backup (Admin) ──
    if (request.method === "POST" && path === "/api/v1/admin/backup") {
      return this.handleAdminBackup(auth.principal, auth.scope, nowMs);
    }

    // ── GET /api/v1/events (Viewer SSE — preserved for CLI/SDK `--watch`) ──
    if (request.method === "GET" && path === "/api/v1/events") {
      const filterExecId = url.searchParams.get("execution_id");
      const sinceRaw = url.searchParams.get("since");
      const sinceSeq =
        sinceRaw !== null && Number.isFinite(Number(sinceRaw)) ? Math.floor(Number(sinceRaw)) : null;
      const transitions = filterExecId
        ? sinceSeq !== null
          ? this.sql.exec(
              "SELECT execution_id, seq, from_status, to_status, reason, actor, recorded_at_ms FROM execution_transitions WHERE execution_id = ? AND seq > ? ORDER BY seq ASC LIMIT 100",
              filterExecId,
              sinceSeq,
            )
          : this.sql.exec(
              "SELECT execution_id, seq, from_status, to_status, reason, actor, recorded_at_ms FROM execution_transitions WHERE execution_id = ? ORDER BY seq ASC LIMIT 100",
              filterExecId,
            )
        : this.sql.exec(
            "SELECT execution_id, seq, from_status, to_status, reason, actor, recorded_at_ms FROM execution_transitions ORDER BY recorded_at_ms ASC, seq ASC LIMIT 100",
          );
      const chunks = transitions
        .map((t) => `id: ${Number(t.seq)}\nevent: transition\ndata: ${JSON.stringify(t)}\n\n`)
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

  private async handleContentPlaneRequest(
    request: Request,
    path: string,
    nowMs: number,
    edgeOwnerEmail: string | null = null,
  ): Promise<Response> {
    // Refuse inline blob/object proxy paths fail-closed: ControlDO NEVER buffers blob bytes in RAM.
    if (
      path.startsWith("/content/v1/blobs/") ||
      path.startsWith("/content/v1/objects/") ||
      path.startsWith("/objects/")
    ) {
      return jsonResponse(
        {
          code: "presigned_r2_required",
          message:
            "ControlDO does not proxy inline blobs; use POST /content/v1/presign/{put,commit,get}/{sha256}",
        },
        410,
      );
    }

    // Authenticate content plane callers with EITHER the dedicated `KATA_CONTENT_PLANE_TOKEN`
    // static bearer token (matching Rust `kata-worker` / `kata-content` clients) OR an
    // Ed25519 `kata.v2.api.token` verified via WASM `authorize_request`.
    const configuredContentToken = (this.config.contentPlaneToken ?? "").trim();
    const rawAuthHeader = (request.headers.get("authorization") ?? "").trim();
    let contentAuthorized = false;
    if (configuredContentToken && /^bearer\s+/i.test(rawAuthHeader)) {
      const providedToken = rawAuthHeader.replace(/^bearer\s+/i, "").trim();
      if (providedToken.length > 0 && constantTimeEqualStrings(providedToken, configuredContentToken)) {
        contentAuthorized = true;
      }
    }
    if (!contentAuthorized) {
      const isMutating =
        path.startsWith("/content/v1/presign/put/") ||
        path.startsWith("/content/v1/presign/commit/");
      const auth = this.authorize(
        request,
        isMutating ? "/api/v1/executions/content/external-inputs" : "/api/v1/version",
        nowMs,
        null,
        null,
        edgeOwnerEmail,
      );
      if (!auth.ok) return auth.response;
    }

    const presignMatch = /^\/content\/v1\/presign\/(get|put|commit)\/([^/]+)$/.exec(path);
    if (request.method === "POST" && presignMatch) {
      const action = presignMatch[1];
      const sha = normalizeSha256ObjectId(decodeURIComponent(presignMatch[2]));
      if (!sha) {
        return jsonResponse(
          { code: "invalid_object_id", message: "expected 64-hex SHA-256 object id" },
          400,
        );
      }
      const r2 = this.getR2Config();
      if (!r2) {
        return jsonResponse(
          { code: "r2_not_configured", message: "R2 presigned content plane is not configured" },
          503,
        );
      }

      if (action === "put") {
        const parsed = await parseJsonObject(request, false);
        if (!parsed.ok) return parsed.response;
        const sizeBytes = Number(parsed.body.size_bytes);
        if (!Number.isSafeInteger(sizeBytes) || sizeBytes < 0) {
          return jsonResponse(
            { code: "invalid_request", message: "size_bytes must be a non-negative integer" },
            400,
          );
        }
        const existing = this.sql.exec(
          "SELECT size_bytes FROM cas_objects WHERE sha256 = ?",
          sha,
        )[0];
        if (existing && Number(existing.size_bytes) === sizeBytes) {
          return jsonResponse(
            {
              address: `${sha}.sha256`,
              size_bytes: sizeBytes,
              backend: "r2-presigned",
            },
            208,
          );
        }
        const signed = await presignR2Request({
          endpoint: r2.endpoint,
          bucket: r2.bucket,
          region: r2.region,
          accessKeyId: r2.accessKeyId,
          secretAccessKey: r2.secretAccessKey,
          objectKey: casObjectKey(sha),
          method: "PUT",
          expiresSeconds: PRESIGN_EXPIRES_SECONDS,
          nowMs,
          putIntegrity: { contentLength: sizeBytes, contentSha256Hex: sha },
        });
        return jsonResponse({
          protocol_version: CONTENT_PROTOCOL_VERSION,
          method: "PUT",
          url: signed.url,
          required_headers: signed.requiredHeaders,
          expected_address: `${sha}.sha256`,
          expected_size_bytes: sizeBytes,
          expires_at_unix: signed.expiresAtUnix,
        });
      }

      if (action === "commit") {
        const parsed = await parseJsonObject(request, false);
        if (!parsed.ok) return parsed.response;
        const sizeBytes = Number(parsed.body.size_bytes);
        if (!Number.isSafeInteger(sizeBytes) || sizeBytes < 0) {
          return jsonResponse(
            { code: "invalid_request", message: "size_bytes must be a non-negative integer" },
            400,
          );
        }
        const existingCommit = this.sql.exec(
          "SELECT size_bytes FROM cas_objects WHERE sha256 = ?",
          sha,
        )[0];
        if (existingCommit && Number(existingCommit.size_bytes) === sizeBytes) {
          return jsonResponse({
            address: `${sha}.sha256`,
            size_bytes: sizeBytes,
            backend: "r2-presigned",
          });
        }
        const r2Key = casObjectKey(sha);
        const verdict = await verifyR2CommittedObject({
          endpoint: r2.endpoint,
          bucket: r2.bucket,
          region: r2.region,
          accessKeyId: r2.accessKeyId,
          secretAccessKey: r2.secretAccessKey,
          objectKey: r2Key,
          expiresSeconds: PRESIGN_HEAD_EXPIRES_SECONDS,
          nowMs,
          expectedSizeBytes: sizeBytes,
          fetchFn: this.config.r2FetchFn,
        });
        if (!verdict.ok) {
          return jsonResponse(
            { code: "commit_verification_failed", message: verdict.reason },
            verdict.status === 404 ? 404 : 409,
          );
        }
        this.sql.exec(
          `INSERT OR IGNORE INTO cas_objects (sha256, size_bytes, r2_key, created_at_ms)
           VALUES (?, ?, ?, ?)`,
          sha,
          verdict.sizeBytes,
          r2Key,
          nowMs,
        );
        return jsonResponse({
          address: `${sha}.sha256`,
          size_bytes: verdict.sizeBytes,
          backend: "r2-presigned",
        });
      }

      // action === "get"
      const row = this.sql.exec("SELECT size_bytes FROM cas_objects WHERE sha256 = ?", sha)[0];
      if (!row) {
        return jsonResponse(
          { code: "not_found", message: `CAS object ${sha} not found` },
          404,
        );
      }
      const signed = await presignR2Request({
        endpoint: r2.endpoint,
        bucket: r2.bucket,
        region: r2.region,
        accessKeyId: r2.accessKeyId,
        secretAccessKey: r2.secretAccessKey,
        objectKey: casObjectKey(sha),
        method: "GET",
        expiresSeconds: PRESIGN_EXPIRES_SECONDS,
        nowMs,
      });
      return jsonResponse({
        protocol_version: CONTENT_PROTOCOL_VERSION,
        method: "GET",
        url: signed.url,
        required_headers: signed.requiredHeaders,
        expected_address: `${sha}.sha256`,
        expected_size_bytes: Number(row.size_bytes),
        expires_at_unix: signed.expiresAtUnix,
      });
    }

    const indexMatch = /^\/content\/v1\/index\/(environments|artifacts)\/([^/]+)$/.exec(path);
    if (request.method === "PUT" && indexMatch) {
      const kind = indexMatch[1];
      const id = normalizeSha256ObjectId(decodeURIComponent(indexMatch[2]));
      if (!id) {
        return jsonResponse({ code: "invalid_id", message: "expected 64-hex content id" }, 400);
      }
      const parsed = await parseJsonObject(request, false);
      if (!parsed.ok) return parsed.response;
      const objSha = normalizeSha256ObjectId(parsed.body.object_id_hex);
      const sizeBytes = Number(parsed.body.size_bytes);
      const privacy =
        parsed.body.privacy === "private" || parsed.body.privacy === "public"
          ? String(parsed.body.privacy)
          : "public";
      if (!objSha || !Number.isSafeInteger(sizeBytes) || sizeBytes < 0) {
        return jsonResponse(
          { code: "invalid_request", message: "object_id_hex (64-hex) and non-negative size_bytes required" },
          400,
        );
      }
      this.sql.exec(
        `INSERT OR REPLACE INTO content_index (kind, content_id_hex, object_sha256, size_bytes, privacy, created_at_ms)
         VALUES (?, ?, ?, ?, ?, ?)`,
        kind,
        id,
        objSha,
        sizeBytes,
        privacy,
        nowMs,
      );
      return jsonResponse({ indexed: true, kind, id, object_id_hex: objSha, size_bytes: sizeBytes }, 200);
    }
    if (request.method === "GET" && indexMatch) {
      const kind = indexMatch[1];
      const id = normalizeSha256ObjectId(decodeURIComponent(indexMatch[2]));
      if (!id) {
        return jsonResponse({ code: "invalid_id", message: "expected 64-hex content id" }, 400);
      }
      const idxRow = this.sql.exec(
        "SELECT object_sha256, size_bytes, privacy FROM content_index WHERE kind = ? AND content_id_hex = ?",
        kind,
        id,
      )[0];
      const objSha = idxRow
        ? String(idxRow.object_sha256)
        : (() => {
            const casRow = this.sql.exec("SELECT sha256 FROM cas_objects WHERE sha256 = ?", id)[0];
            return casRow ? String(casRow.sha256) : null;
          })();
      const sizeBytes = idxRow
        ? Number(idxRow.size_bytes)
        : (() => {
            const casRow = this.sql.exec("SELECT size_bytes FROM cas_objects WHERE sha256 = ?", id)[0];
            return casRow ? Number(casRow.size_bytes) : 0;
          })();
      if (!objSha) {
        return jsonResponse({ code: "not_found", message: `${kind} entry ${id} not found` }, 404);
      }
      if (kind === "environments") {
        return jsonResponse({
          object_id_hex: objSha,
          size_bytes: sizeBytes,
          released: false,
          root_promoted: true,
        });
      }
      return jsonResponse({
        object_id_hex: objSha,
        size_bytes: sizeBytes,
        privacy: idxRow ? String(idxRow.privacy) : "private",
      });
    }

    return jsonResponse({ code: "not_found", message: `unknown content route ${request.method} ${path}` }, 404);
  }

  private formatTriggerRow(r: SqlRow): Record<string, unknown> {
    const spec = parseJsonSafe<Record<string, unknown>>(r.spec_json, {});
    const bundle = parseJsonSafe<Record<string, unknown>>(r.workflow_bundle_json, {});
    const sb = isPlainObject(bundle.source_bundle) ? bundle.source_bundle : null;
    const filesObj = sb && isPlainObject(sb.files) ? sb.files : {};
    return {
      id: String(r.trigger_id),
      kind: String(r.kind),
      name: String(r.name),
      enabled: Number(r.enabled) !== 0,
      github: spec.github ?? null,
      cron: spec.cron ?? null,
      next_fire_ms: r.next_fire_ms !== null ? Number(r.next_fire_ms) : null,
      next_fire_at:
        r.next_fire_ms !== null ? new Date(Number(r.next_fire_ms)).toISOString() : null,
      last_fired_ms: r.last_fired_ms !== null ? Number(r.last_fired_ms) : null,
      source_bundle: sb
        ? {
            entry: sb.entry ?? null,
            digest: sb.digest ?? null,
            files: Object.keys(filesObj),
          }
        : null,
      params: spec.params ?? {},
      event_params: spec.event_params ?? {},
      target: spec.target ?? null,
      created_at_ms: Number(r.created_at_ms),
    };
  }

  private async handleCreateTrigger(
    body: Record<string, unknown>,
    principal: string,
    scope: string,
    nowMs: number,
  ): Promise<Response> {
    const id = typeof body.id === "string" ? body.id.trim() : "";
    if (!id || !/^[a-z0-9][a-z0-9_-]{0,63}$/.test(id)) {
      return jsonResponse(
        { code: "invalid_trigger", message: "trigger id must match [a-z0-9][a-z0-9_-]{0,63}" },
        400,
      );
    }
    const hasGithub = isPlainObject(body.github);
    const hasCron = typeof body.cron === "string" && body.cron.trim().length > 0;
    if (hasGithub === hasCron) {
      return jsonResponse(
        { code: "invalid_trigger", message: "trigger must specify exactly one of 'github' or 'cron'" },
        400,
      );
    }
    if (!isPlainObject(body.source_bundle) && typeof body.program_json !== "string" && !isPlainObject(body.program)) {
      return jsonResponse(
        { code: "invalid_trigger", message: "trigger must carry source_bundle or program_json" },
        400,
      );
    }

    let nextFireMs: number | null = null;
    const kind = hasCron ? "cron" : "github";
    if (hasCron) {
      const cronExpr = String(body.cron).trim();
      const cronResp = this.wasm<{
        outcome: string;
        next_fire_at_ms?: number;
        code?: string;
        reason?: string;
      }>({
        op: "next_cron_fire",
        expression: cronExpr,
        now_ms: nowMs,
      });
      if (cronResp.outcome !== "scheduled" || typeof cronResp.next_fire_at_ms !== "number") {
        return jsonResponse(
          {
            code: cronResp.code ?? "invalid_cron_expression",
            message: cronResp.reason ?? "invalid cron expression",
          },
          400,
        );
      }
      nextFireMs = cronResp.next_fire_at_ms;
    } else {
      const gh = body.github as Record<string, unknown>;
      if (typeof gh.event !== "string" || !gh.event.trim()) {
        return jsonResponse(
          { code: "invalid_trigger", message: "github.event must be a non-empty string" },
          400,
        );
      }
      if (
        gh.event === "issue_comment" &&
        (!Array.isArray(gh.author_associations) || gh.author_associations.length === 0)
      ) {
        return jsonResponse(
          {
            code: "invalid_trigger",
            message: "issue_comment trigger requires non-empty github.author_associations",
          },
          400,
        );
      }
    }

    const name = typeof body.name === "string" && body.name.trim() ? body.name.trim() : id;
    const spec = {
      ...(hasGithub ? { github: body.github } : {}),
      ...(hasCron ? { cron: String(body.cron).trim() } : {}),
      params: isPlainObject(body.params) ? body.params : {},
      event_params: isPlainObject(body.event_params) ? body.event_params : {},
      ...(typeof body.target === "string" ? { target: body.target } : {}),
    };
    const workflowBundle = {
      ...(isPlainObject(body.source_bundle) ? { source_bundle: body.source_bundle } : {}),
      ...(typeof body.program_json === "string" ? { program_json: body.program_json } : {}),
      ...(isPlainObject(body.program) ? { program: body.program } : {}),
    };
    const enabled = body.enabled === false ? 0 : 1;

    this.inTransaction(() => {
      this.sql.exec(
        `INSERT INTO triggers (
           trigger_id, kind, name, spec_json, workflow_bundle_json, enabled, next_fire_ms, created_at_ms
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(trigger_id) DO UPDATE SET
           kind = excluded.kind,
           name = excluded.name,
           spec_json = excluded.spec_json,
           workflow_bundle_json = excluded.workflow_bundle_json,
           enabled = excluded.enabled,
           next_fire_ms = excluded.next_fire_ms`,
        id,
        kind,
        name,
        JSON.stringify(spec),
        JSON.stringify(workflowBundle),
        enabled,
        nextFireMs,
        nowMs,
      );
      this.recordAudit(
        nowMs,
        principal,
        scope,
        "POST",
        "/api/v1/triggers",
        "allow",
        id,
        `registered ${kind} trigger`,
      );
    });

    if (nextFireMs !== null) {
      await this.scheduleNextAlarm();
    }
    const row = this.sql.exec("SELECT * FROM triggers WHERE trigger_id = ?", id)[0];
    return jsonResponse(this.formatTriggerRow(row), 201);
  }

  private async handleGitHubWebhook(request: Request, nowMs: number): Promise<Response> {
    const secret = (this.config.githubWebhookSecret ?? "").trim();
    if (!secret) {
      return jsonResponse(
        {
          code: "webhook_not_configured",
          message: "KATA_GITHUB_WEBHOOK_SECRET is not configured; refusing all webhook deliveries",
        },
        503,
      );
    }

    const declaredLen = request.headers.get("content-length");
    if (declaredLen !== null && Number(declaredLen) > MAX_GITHUB_WEBHOOK_BYTES) {
      return jsonResponse(
        {
          code: "payload_too_large",
          message: `GitHub webhook payload exceeds ${MAX_GITHUB_WEBHOOK_BYTES} bytes`,
        },
        413,
      );
    }

    let bodyBytes: Uint8Array;
    try {
      const ab = await request.arrayBuffer();
      bodyBytes = new Uint8Array(ab);
    } catch {
      return jsonResponse({ code: "invalid_body", message: "failed to read webhook body" }, 400);
    }
    if (bodyBytes.byteLength > MAX_GITHUB_WEBHOOK_BYTES) {
      return jsonResponse(
        {
          code: "payload_too_large",
          message: `GitHub webhook payload exceeds ${MAX_GITHUB_WEBHOOK_BYTES} bytes`,
        },
        413,
      );
    }

    const sigOk = await verifyGitHubHmacSha256(
      secret,
      request.headers.get("x-hub-signature-256"),
      bodyBytes,
    );
    if (!sigOk) {
      return jsonResponse(
        { code: "invalid_signature", message: "GitHub X-Hub-Signature-256 verification failed" },
        401,
      );
    }

    const deliveryId = (request.headers.get("x-github-delivery") ?? "").trim();
    if (!deliveryId || deliveryId.length > 128 || /[\x00-\x1f\x7f\s]/.test(deliveryId)) {
      return jsonResponse(
        { code: "missing_delivery_id", message: "valid X-GitHub-Delivery header is required" },
        400,
      );
    }
    const eventName = (request.headers.get("x-github-event") ?? "").trim().toLowerCase();
    if (!eventName) {
      return jsonResponse(
        { code: "missing_event", message: "X-GitHub-Event header is required" },
        400,
      );
    }

    let payload: Record<string, unknown>;
    try {
      const parsed = JSON.parse(new TextDecoder().decode(bodyBytes));
      if (!isPlainObject(parsed)) {
        return jsonResponse({ code: "invalid_json", message: "webhook body must be a JSON object" }, 400);
      }
      payload = parsed;
    } catch {
      return jsonResponse({ code: "invalid_json", message: "webhook body is not valid JSON" }, 400);
    }

    if (eventName === "ping") {
      return jsonResponse({ ok: true, event: "ping", delivery_id: deliveryId }, 200);
    }

    // Deduplicate X-GitHub-Delivery atomically in webhook_deliveries under the `github:`
    // namespace (strictly disjoint from `cron:<trigger_id>:<slot>` keys).
    const deliveryKey = `github:${deliveryId}`;
    const existingRows = this.sql.exec(
      "SELECT delivery_id, trigger_id, execution_id FROM webhook_deliveries WHERE delivery_id = ?",
      deliveryKey,
    );
    if (existingRows.length > 0) {
      return jsonResponse(
        {
          ok: true,
          duplicate: true,
          delivery_id: deliveryId,
          execution_id: existingRows[0].execution_id ? String(existingRows[0].execution_id) : null,
        },
        200,
      );
    }

    const action = typeof payload.action === "string" ? payload.action : "";
    const repoObj = isPlainObject(payload.repository) ? payload.repository : null;
    const repoFullName = typeof repoObj?.full_name === "string" ? repoObj.full_name : "";
    const prObj = isPlainObject(payload.pull_request) ? payload.pull_request : null;
    const issueObj = isPlainObject(payload.issue) ? payload.issue : null;
    const commentObj = isPlainObject(payload.comment) ? payload.comment : null;
    const rawLabels = Array.isArray(prObj?.labels)
      ? prObj.labels
      : Array.isArray(issueObj?.labels)
        ? issueObj.labels
        : [];
    const labelNames = rawLabels
      .map((l) => (isPlainObject(l) && typeof l.name === "string" ? l.name : ""))
      .filter(Boolean);
    const authorAssoc = String(
      commentObj?.author_association ??
        prObj?.author_association ??
        issueObj?.author_association ??
        "",
    ).toUpperCase();
    const commentBody = typeof commentObj?.body === "string" ? commentObj.body : "";
    const firstCommentLine = commentBody.split(/\r?\n/, 1)[0]?.trim() ?? "";

    const triggerRows = this.sql.exec(
      "SELECT * FROM triggers WHERE kind = 'github' AND enabled = 1 ORDER BY created_at_ms ASC, trigger_id ASC",
    );
    const matched: SqlRow[] = [];
    for (const row of triggerRows) {
      const spec = parseJsonSafe<Record<string, unknown>>(row.spec_json, {});
      const gh = isPlainObject(spec.github) ? spec.github : null;
      if (!gh) continue;
      if (String(gh.event ?? "").toLowerCase() !== eventName) continue;
      if (Array.isArray(gh.actions) && gh.actions.length > 0 && !gh.actions.includes(action)) {
        continue;
      }
      if (
        Array.isArray(gh.repos) &&
        gh.repos.length > 0 &&
        !gh.repos.some((r) => typeof r === "string" && r.toLowerCase() === repoFullName.toLowerCase())
      ) {
        continue;
      }
      if (
        Array.isArray(gh.labels) &&
        gh.labels.length > 0 &&
        !gh.labels.some((l) => typeof l === "string" && labelNames.includes(l))
      ) {
        continue;
      }
      if (
        Array.isArray(gh.author_associations) &&
        gh.author_associations.length > 0 &&
        !gh.author_associations.some(
          (a) => typeof a === "string" && a.toUpperCase() === authorAssoc,
        )
      ) {
        continue;
      }
      if (typeof gh.command === "string" && gh.command.trim()) {
        const cmd = gh.command.trim();
        if (firstCommentLine !== cmd && !firstCommentLine.startsWith(`${cmd} `)) {
          continue;
        }
      }
      matched.push(row);
    }

    let claimed = false;
    this.inTransaction(() => {
      this.sql.exec(
        `INSERT OR IGNORE INTO webhook_deliveries (delivery_id, source, trigger_id, execution_id, received_at_ms)
         VALUES (?, 'github', ?, NULL, ?)`,
        deliveryKey,
        matched.length > 0 ? String(matched[0].trigger_id) : null,
        nowMs,
      );
      claimed = Number(this.sql.exec("SELECT changes() AS c")[0]?.c ?? 0) === 1;
    });
    if (!claimed) {
      return jsonResponse({ ok: true, duplicate: true, delivery_id: deliveryId }, 200);
    }

    const admissions: Array<Record<string, unknown>> = [];
    let admittedCount = 0;
    let retryableFailures = 0;
    let nonRetryableFailures = 0;
    for (const row of matched) {
      const triggerId = String(row.trigger_id);
      const spec = parseJsonSafe<Record<string, unknown>>(row.spec_json, {});
      const bundle = parseJsonSafe<Record<string, unknown>>(row.workflow_bundle_json, {});
      const params: Record<string, unknown> = {
        ...(isPlainObject(spec.params) ? spec.params : {}),
      };
      const ghEventCtx: Record<string, unknown> = {
        event: eventName,
        action,
        repo: repoFullName,
        delivery_id: deliveryId,
        pr_number: typeof prObj?.number === "number" ? prObj.number : typeof issueObj?.number === "number" ? issueObj.number : null,
      };
      if (isPlainObject(spec.event_params)) {
        for (const [paramName, fieldName] of Object.entries(spec.event_params)) {
          if (typeof fieldName === "string" && fieldName in ghEventCtx) {
            params[paramName] = ghEventCtx[fieldName];
          }
        }
      }
      const submitted = await this.admitProgramOrBundle({
        body: {
          ...bundle,
          params,
          ...(repoFullName ? { repo: repoFullName } : {}),
          ...(typeof spec.target === "string" ? { target: spec.target } : {}),
        },
        principal: `webhook:github:${triggerId}`,
        scope: "admin",
        spendCapMicros: null,
        nowMs,
        auditRoute: "/api/v1/webhooks/github",
      });
      if (submitted.ok) {
        admittedCount += 1;
        this.sql.exec(
          "UPDATE webhook_deliveries SET trigger_id = ?, execution_id = ? WHERE delivery_id = ?",
          triggerId,
          submitted.executionId,
          deliveryKey,
        );
        admissions.push({
          trigger_id: triggerId,
          status: "admitted",
          execution_id: submitted.executionId,
        });
      } else {
        if (submitted.status === 503) {
          retryableFailures += 1;
        } else {
          nonRetryableFailures += 1;
        }
        admissions.push({
          trigger_id: triggerId,
          status: "refused",
          code: submitted.code,
          detail: submitted.message,
        });
      }
    }

    // If matched triggers all failed with retryable 503 (e.g. no online compile worker),
    // release the delivery_id slot and return 503 so GitHub retries are not silently lost.
    if (
      matched.length > 0 &&
      admittedCount === 0 &&
      nonRetryableFailures === 0 &&
      retryableFailures > 0
    ) {
      this.sql.exec("DELETE FROM webhook_deliveries WHERE delivery_id = ?", deliveryKey);
      return jsonResponse(
        {
          ok: false,
          code: "webhook_dispatch_unavailable",
          message: "all matched triggers failed with transient 503; delivery released for retry",
          delivery_id: deliveryId,
          event: eventName,
          matched_triggers: matched.length,
          admissions,
        },
        503,
      );
    }

    return jsonResponse(
      {
        ok: true,
        duplicate: false,
        delivery_id: deliveryId,
        event: eventName,
        matched_triggers: matched.length,
        admissions,
      },
      202,
    );
  }

  private async handleAdminBackup(
    principal: string,
    scope: string,
    nowMs: number,
  ): Promise<Response> {
    const r2 = this.getR2Config();
    if (!r2) {
      return jsonResponse(
        { code: "r2_not_configured", message: "R2 backup target is not configured" },
        503,
      );
    }

    const backupId = `do-${nowMs}-${this.rngHexFn().slice(0, 12)}`;
    const snapshotKey = `backups/${backupId}/snapshot.json`;
    const manifestKey = `backups/${backupId}/backup-manifest.json`;

    // Export all non-secret DO SQLite tables atomically inside transactionSync (ZERO private keys/secrets!).
    const exportedTables: Record<string, SqlRow[]> = {};
    const tableCounts: Record<string, number> = {};
    let meta = { generation: 1, incarnation: 1, admissionSeq: 0 };
    this.inTransaction(() => {
      meta = this.getControlMeta();
      for (const tableName of BACKUP_EXPORT_TABLES) {
        const rows = this.sql.exec(`SELECT * FROM ${tableName}`);
        exportedTables[tableName] = rows;
        tableCounts[tableName] = rows.length;
      }
    });

    const snapshotPayload = {
      backup_id: backupId,
      created_at_ms: nowMs,
      schema_version: CONTROL_DO_SCHEMA_VERSION,
      control_generation: meta.generation,
      control_incarnation: meta.incarnation,
      tables: exportedTables,
    };
    const snapshotBytes = new TextEncoder().encode(JSON.stringify(snapshotPayload));
    const snapshotSha256 = await sha256HexBytes(snapshotBytes);

    const doFetch = this.config.r2FetchFn ?? fetch;

    // 1. Upload snapshot.json FIRST with SigV4-signed content-length + x-amz-content-sha256.
    const signedSnap = await presignR2Request({
      endpoint: r2.endpoint,
      bucket: r2.bucket,
      region: r2.region,
      accessKeyId: r2.accessKeyId,
      secretAccessKey: r2.secretAccessKey,
      objectKey: snapshotKey,
      method: "PUT",
      expiresSeconds: PRESIGN_HEAD_EXPIRES_SECONDS,
      nowMs,
      putIntegrity: { contentLength: snapshotBytes.byteLength, contentSha256Hex: snapshotSha256 },
    });
    const snapResp = await doFetch(signedSnap.url, {
      method: "PUT",
      headers: {
        ...signedSnap.requiredHeaders,
        "content-type": "application/json",
      },
      body: snapshotBytes as BodyInit,
    });
    if (!snapResp.ok) {
      return jsonResponse(
        {
          code: "backup_upload_failed",
          message: `R2 snapshot PUT failed with HTTP ${snapResp.status}`,
        },
        502,
      );
    }

    // 2. Upload commit-point backup-manifest.json LAST so partial backups are never visible as complete.
    const manifestPayload = {
      backup_id: backupId,
      created_at_ms: nowMs,
      schema_version: CONTROL_DO_SCHEMA_VERSION,
      control_generation: meta.generation,
      control_incarnation: meta.incarnation,
      snapshot_key: snapshotKey,
      snapshot_sha256: snapshotSha256,
      snapshot_size_bytes: snapshotBytes.byteLength,
      table_counts: tableCounts,
    };
    const manifestBytes = new TextEncoder().encode(JSON.stringify(manifestPayload));
    const manifestSha256 = await sha256HexBytes(manifestBytes);
    const signedManifest = await presignR2Request({
      endpoint: r2.endpoint,
      bucket: r2.bucket,
      region: r2.region,
      accessKeyId: r2.accessKeyId,
      secretAccessKey: r2.secretAccessKey,
      objectKey: manifestKey,
      method: "PUT",
      expiresSeconds: PRESIGN_HEAD_EXPIRES_SECONDS,
      nowMs,
      putIntegrity: { contentLength: manifestBytes.byteLength, contentSha256Hex: manifestSha256 },
    });
    const manifestResp = await doFetch(signedManifest.url, {
      method: "PUT",
      headers: {
        ...signedManifest.requiredHeaders,
        "content-type": "application/json",
      },
      body: manifestBytes as BodyInit,
    });
    if (!manifestResp.ok) {
      return jsonResponse(
        {
          code: "backup_manifest_failed",
          message: `R2 manifest PUT failed with HTTP ${manifestResp.status}`,
        },
        502,
      );
    }

    this.recordAudit(
      nowMs,
      principal,
      scope,
      "POST",
      "/api/v1/admin/backup",
      "allow",
      backupId,
      `snapshot=${snapshotKey} sha256=${snapshotSha256.slice(0, 16)}`,
    );

    return jsonResponse({
      backup_id: backupId,
      snapshot_key: snapshotKey,
      manifest_key: manifestKey,
      snapshot_sha256: snapshotSha256,
      snapshot_size_bytes: snapshotBytes.byteLength,
      created_at_ms: nowMs,
      table_counts: tableCounts,
    });
  }

  private async resolveGateRow(
    gateRow: SqlRow,
    approved: boolean,
    guidance: string | null,
    principal: string,
    scope: string,
    route: string,
    nowMs: number,
  ): Promise<Response> {
    const execId = String(gateRow.execution_id);
    const gateId = String(gateRow.gate_id);
    const execRow = this.sql.exec(
      "SELECT program_json, stepper_snapshot_json FROM executions WHERE execution_id = ?",
      execId,
    )[0];
    if (!execRow) {
      return jsonResponse({ code: "not_found", message: `execution ${execId} not found` }, 404);
    }

    // Stepper-backed executions resolve gates atomically in ONE transaction alongside
    // WASM `step_dag` (`ApprovalDecided`), snapshot persistence, and emitted effects.
    if (execRow.program_json && execRow.stepper_snapshot_json) {
      if (guidance !== null) {
        const errMsg = validateGuidanceText(guidance);
        if (errMsg) {
          return jsonResponse({ code: "invalid_guidance", message: errMsg }, 400);
        }
      }
      if (String(gateRow.status) !== "pending") {
        return jsonResponse(
          { code: "gate_already_resolved", message: `approval gate ${gateId} already resolved` },
          409,
        );
      }

      const guidanceBytes = guidance !== null ? new TextEncoder().encode(guidance).byteLength : null;
      const guidanceDigest =
        guidance !== null ? await sha256HexBytes(new TextEncoder().encode(guidance)) : null;

      const programObj = JSON.parse(String(execRow.program_json)) as Record<string, unknown>;
      const snapshot = JSON.parse(String(execRow.stepper_snapshot_json)) as Record<string, unknown>;
      const approvalEvent = {
        event: "approval_decided",
        gate_id: gateId,
        approved,
        principal,
        ...(guidance !== null ? { guidance } : {}),
      };
      const stepResp = this.wasm<Record<string, unknown>>({
        op: "step_dag",
        program: programObj,
        snapshot,
        event: approvalEvent,
        now_ms: nowMs,
      });
      if (stepResp.kind === "error") {
        return jsonResponse(
          {
            code: String(stepResp.code ?? "step_failed"),
            message: String(stepResp.message ?? "step_dag approval_decided failed"),
          },
          409,
        );
      }
      const nextSnapshot = stepResp.snapshot as Record<string, unknown>;
      const effects = Array.isArray(stepResp.effects)
        ? (stepResp.effects as Array<Record<string, unknown>>)
        : [];

      const plan = emptyPostCommitPlan();
      try {
        this.inTransaction(() => {
          this.sql.exec(
            `UPDATE execution_approvals
             SET status = ?, decided_at_ms = ?, decided_by = ?, guidance = ?, guidance_bytes = ?, guidance_digest = ?
             WHERE gate_id = ? AND status = 'pending'`,
            approved ? "approved" : "rejected",
            nowMs,
            principal,
            guidance,
            guidanceBytes,
            guidanceDigest,
            gateId,
          );
          const changed = Number(this.sql.exec("SELECT changes() AS c")[0]?.c ?? 0);
          if (changed !== 1) {
            throw new GateAlreadyResolvedError(gateId);
          }
          if (guidance !== null && guidanceBytes !== null && guidanceDigest !== null) {
            const maxSeqRow = this.sql.exec(
              "SELECT COALESCE(MAX(seq), 0) AS m FROM execution_steering WHERE execution_id = ?",
              execId,
            )[0];
            const nextSeq = Number(maxSeqRow?.m ?? 0) + 1;
            this.sql.exec(
              `INSERT INTO execution_steering (
                 execution_id, seq, kind, assignment_id, guidance, guidance_bytes,
                 guidance_digest, principal, delivered_to_worker, recorded_at_ms
               ) VALUES (?, ?, 'approval_guidance', ?, ?, ?, ?, ?, NULL, ?)`,
              execId,
              nextSeq,
              String(gateRow.assignment_id),
              guidance,
              guidanceBytes,
              guidanceDigest,
              principal,
              nowMs,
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
            approved ? "approved" : "rejected",
          );
          this.persistStepperSnapshotInTx(execId, nextSnapshot, approvalEvent, nowMs, plan);
          this.persistStepperEffectsInTx(execId, programObj, effects, nowMs, plan);
        });
      } catch (err) {
        if (err instanceof GateAlreadyResolvedError) {
          return jsonResponse({ code: "gate_already_resolved", message: err.message }, 409);
        }
        throw err;
      }

      await this.executePostCommitPlan(plan, nowMs);
      return jsonResponse({
        status: approved ? "approved" : "rejected",
        gate: {
          gate_id: gateId,
          execution_id: execId,
          assignment_id: String(gateRow.assignment_id),
          stage_name: String(gateRow.stage_name),
          status: approved ? "approved" : "rejected",
          decided_by: principal,
          decided_at_ms: nowMs,
          ...(guidance !== null ? { guidance, guidance_bytes: guidanceBytes, guidance_digest: guidanceDigest } : {}),
        },
        execution: nextSnapshot,
      });
    }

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
      status: approved ? "approved" : "rejected",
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
        gatewayControlToken: env.KATA_GATEWAY_CONTROL_TOKEN || null,
        gatewayTunnelDataUrls: parseGatewayTunnelDataUrls(env.KATA_GATEWAY_TUNNEL_DATA_URLS),
        agents: parseControlAgentsJson(env.KATA_AGENTS_JSON),
        r2Endpoint: env.R2_ENDPOINT || null,
        r2Bucket: env.R2_BUCKET || null,
        r2Region: env.R2_REGION || null,
        r2AccessKeyId: env.R2_ACCESS_KEY_ID || null,
        r2SecretAccessKey: env.R2_SECRET_ACCESS_KEY || null,
        githubWebhookSecret: env.KATA_GITHUB_WEBHOOK_SECRET || null,
        contentPlaneToken: env.KATA_CONTENT_PLANE_TOKEN || null,
        cfAccessOwnerEmails: parseCfAccessOwnerEmails(env.KATA_CF_ACCESS_OWNER_EMAILS),
        defaultEnvironmentIdHex: env.DEFAULT_ENVIRONMENT_ID || null,
        defaultPlatformIdHex: env.DEFAULT_PLATFORM_ID || null,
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
        url.pathname === "/internal/gateway-ws" ||
        url.pathname === "/api/v1/events/ws")
    ) {
      if (
        url.pathname === "/api/v1/events/ws" &&
        (url.searchParams.has("token") ||
          url.searchParams.has("authorization") ||
          url.searchParams.has("bearer"))
      ) {
        return jsonResponse(
          {
            code: "query_token_forbidden",
            message: "bearer tokens must be sent in the initial WebSocket auth frame, never in query params",
          },
          400,
        );
      }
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
      if (url.pathname === "/api/v1/events/ws") {
        const edgeOwnerEmail = await verifyEdgeCfOwnerHeaders(
          request,
          this.engine.config.controlSigningKeyHex,
          this.engine.config.cfAccessOwnerEmails ?? [],
          Date.now(),
        );
        this.engine.acceptEventsWebSocket(server, edgeOwnerEmail);
      } else {
        const kind =
          url.pathname === "/internal/node-ws"
            ? "node"
            : url.pathname === "/internal/effects-ws"
              ? "effects"
              : "gateway";
        this.engine.acceptInternalWebSocket(kind, server);
      }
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
    await this.engine.runAlarm();
  }
}
