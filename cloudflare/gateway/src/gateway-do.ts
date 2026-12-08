/**
 * `GatewayDO` — Cloudflare Durable Object SQLite engine implementing the exact
 * ADR 0003 §2 & §5 Model Gateway contract (`kata-gateway-contract` v2).
 *
 * Responsibilities:
 * - Single-writer SQLite transactions for slices, cross-slice bounded scopes
 *   (M0 F2), durable `OPEN`/`CLOSED`/`UNKNOWN` marks, monotonic admission &
 *   revocation mirror (ADR 0003 §2), and single-refresher OAuth locks.
 * - Immutable mark closing (`AND terminal_kind = 'open'`) so late streams can
 *   never overwrite revoked or alarm-settled `Unknown` marks.
 * - Durable Object `alarm()` handler settling orphaned `OPEN` marks as
 *   `Unknown { reason: "alarm_orphan_timeout", delivered: true }` after
 *   isolate/stream loss (ADR 0005 §3).
 */

import type {
  AdmissionMirrorSnapshot,
  AdmissionMirrorSyncRequest,
  AdmissionMirrorSyncResponse,
  GatewayRefusalCode,
  LoginMode,
  MarkRecord,
  MarkTerminal,
  MirroredAdmittedNode,
  MirroredRevocation,
  ModelPricingRate,
  ModelProtocol,
  NodeRevocationSyncRequest,
  NodeRevocationSyncResponse,
  OAuthCredentialStatus,
  OAuthCredentialUpsertRequest,
  OAuthRefreshLockRequest,
  OAuthRefreshLockResponse,
  SliceClosedResponse,
  SliceGrantRequest,
  SliceGrantResponse,
  SliceRefillRequest,
} from "../../generated/types.ts";

export type OAuthProviderKey = "claude_oauth" | "chat_gpt_oauth" | "google_oauth";

export const DEFAULT_CLAUDE_TOKEN_URL = "https://platform.claude.com/v1/oauth/token";
export const DEFAULT_CLAUDE_CLIENT_ID = "9d1c250a-e61b-44d9-88ed-5944d1962f5e";
export const DEFAULT_CLAUDE_SCOPES = [
  "user:profile",
  "user:inference",
  "user:sessions:claude_code",
  "user:mcp_servers",
  "user:file_upload",
  "user:plugins",
];
export const DEFAULT_CHATGPT_ISSUER_URL = "https://auth.openai.com";
export const DEFAULT_CHATGPT_CLIENT_ID = "app_EMoamEEZ73f0CkXaXp7hrann";
export const DEFAULT_GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token";
export const DEFAULT_OAUTH_REFRESH_MARGIN_MS = 5 * 60 * 1_000;

export interface OAuthIssuerEndpoints {
  claudeTokenUrl?: string;
  claudeClientId?: string;
  chatgptIssuerUrl?: string;
  chatgptClientId?: string;
  googleTokenUrl?: string;
  googleClientId?: string;
  googleClientSecret?: string;
  refreshMarginMs?: number;
}

export interface ResolvedOAuthCredential {
  provider: OAuthProviderKey;
  access_token: string;
  expires_at_unix_ms: number | null;
  revision: number;
  account_id: string | null;
  organization_id: string | null;
  fedramp: boolean;
  project: string | null;
}

export interface ResolveOAuthOptions {
  rejectedAccessToken?: string | null;
  nowUnixMs?: number;
  issuer?: OAuthIssuerEndpoints;
  refreshFetch?: (input: string, init?: RequestInit) => Promise<Response>;
}

export function normalizeOAuthProvider(raw: string): OAuthProviderKey | null {
  switch (raw.trim().toLowerCase()) {
    case "claude_oauth":
    case "claude":
    case "anthropic":
    case "anthropic_claude":
      return "claude_oauth";
    case "chat_gpt_oauth":
    case "chatgpt":
    case "openai":
    case "openai_chatgpt":
      return "chat_gpt_oauth";
    case "google_oauth":
    case "google":
    case "antigravity":
    case "google_antigravity":
      return "google_oauth";
    default:
      return null;
  }
}

function decodeBase64UrlJson(segment: string): Record<string, unknown> | null {
  try {
    const padded = segment.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (segment.length % 4)) % 4);
    const bin = atob(padded);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) {
      bytes[i] = bin.charCodeAt(i);
    }
    const parsed = JSON.parse(new TextDecoder().decode(bytes)) as unknown;
    return parsed && typeof parsed === "object" ? (parsed as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

function jwtExpMs(jwt: string): number | null {
  const parts = jwt.split(".");
  if (parts.length < 2) return null;
  const payload = decodeBase64UrlJson(parts[1]);
  return typeof payload?.exp === "number" && Number.isFinite(payload.exp)
    ? Math.trunc(payload.exp * 1000)
    : null;
}

function jwtChatGptAccountId(jwt: string): string | null {
  const parts = jwt.split(".");
  if (parts.length < 2) return null;
  const payload = decodeBase64UrlJson(parts[1]);
  const auth = payload?.["https://api.openai.com/auth"];
  if (auth && typeof auth === "object") {
    const acct = (auth as Record<string, unknown>).chatgpt_account_id;
    if (typeof acct === "string" && acct.trim().length > 0) {
      return acct;
    }
  }
  return null;
}

function parseSeedOAuthJson(
  provider: OAuthProviderKey,
  rawJson: string,
): OAuthCredentialUpsertRequest | null {
  let root: Record<string, unknown>;
  try {
    const parsed = JSON.parse(rawJson) as unknown;
    if (!parsed || typeof parsed !== "object") return null;
    root = parsed as Record<string, unknown>;
  } catch {
    return null;
  }
  // Support kata-worker revision envelopes (`{ revision, state: "<json>" }`)
  if (typeof root.state === "string") {
    try {
      const inner = JSON.parse(root.state) as Record<string, unknown>;
      if (provider === "claude_oauth") {
        const st = inner.state as Record<string, unknown> | undefined;
        const tok = st?.token as Record<string, unknown> | undefined;
        const id = st?.identity as Record<string, unknown> | undefined;
        if (typeof tok?.access === "string" && tok.access.length > 0) {
          return {
            provider,
            access_token: tok.access,
            refresh_token: typeof tok.refresh === "string" ? tok.refresh : "",
            expires_at_unix_ms: typeof tok.expires_at === "number" ? tok.expires_at : null,
            account_id:
              (typeof id?.account === "string" ? id.account : null) ??
              (typeof tok.expected_account === "string" ? tok.expected_account : null),
            organization_id:
              (typeof id?.organization === "string" ? id.organization : null) ??
              (typeof tok.expected_organization === "string" ? tok.expected_organization : null),
            scopes: Array.isArray(tok.scopes)
              ? tok.scopes.filter((s): s is string => typeof s === "string")
              : [],
            fedramp: false,
            project: null,
          };
        }
      } else if (provider === "chat_gpt_oauth") {
        const cred = inner.credential as Record<string, unknown> | undefined;
        if (typeof cred?.access_token === "string" && cred.access_token.length > 0) {
          return {
            provider,
            access_token: cred.access_token,
            refresh_token: typeof cred.refresh_token === "string" ? cred.refresh_token : "",
            expires_at_unix_ms: typeof cred.expires_at === "number" ? cred.expires_at : null,
            account_id: typeof cred.account_id === "string" ? cred.account_id : null,
            organization_id: null,
            scopes: [],
            fedramp: Boolean(cred.fedramp),
            project: null,
          };
        }
      }
    } catch {
      return null;
    }
  }
  if (typeof root.access_token === "string" && root.access_token.trim().length > 0) {
    let expMs: number | null = null;
    if (typeof root.expires_at_unix_ms === "number") {
      expMs = root.expires_at_unix_ms;
    } else if (typeof root.expires_at === "number") {
      expMs = root.expires_at < 1_000_000_000_000 ? root.expires_at * 1000 : root.expires_at;
    }
    return {
      provider,
      access_token: root.access_token,
      refresh_token: typeof root.refresh_token === "string" ? root.refresh_token : "",
      expires_at_unix_ms: expMs,
      account_id: typeof root.account_id === "string" ? root.account_id : null,
      organization_id: typeof root.organization_id === "string" ? root.organization_id : null,
      scopes: Array.isArray(root.scopes)
        ? root.scopes.filter((s): s is string => typeof s === "string")
        : [],
      fedramp: Boolean(root.fedramp),
      project: typeof root.project === "string" ? root.project : null,
    };
  }
  return null;
}

export type SqlValue = string | number | null | Uint8Array;
export type SqlRow = Record<string, SqlValue>;

/** Minimal SQLite adapter satisfied by both Cloudflare DO `storage.sql` and Node `node:sqlite`. */
export interface SqlStorageAdapter {
  exec(sql: string, ...bindings: SqlValue[]): SqlRow[];
}

export interface AlarmScheduler {
  setAlarm(scheduledTimeMs: number): Promise<void> | void;
}

export class GatewayRefusalError extends Error {
  readonly code: GatewayRefusalCode;
  readonly shouldRetry: boolean;

  constructor(code: GatewayRefusalCode, message: string, shouldRetry = false) {
    super(message);
    this.code = code;
    this.shouldRetry = shouldRetry;
  }
}

export interface OpenMarkInput {
  slice_id: string;
  attempt_id: string;
  node_public_key_hex: string;
  node_incarnation: number;
  protocol: ModelProtocol;
  login_mode: LoginMode | null;
  model: string;
  now_unix_ms: number;
}

export interface OpenMarkResult {
  mark: MarkRecord;
  resolved_login_mode: LoginMode;
  model_rate: ModelPricingRate | null;
  deadline_unix_ms: number;
  low_water: boolean;
  is_token_bounded: boolean;
  is_cost_bounded: boolean;
}

export const GATEWAY_DO_SCHEMA_VERSION = 3;
export const GATEWAY_DO_SINGLETON_NAME = `singleton-v${GATEWAY_DO_SCHEMA_VERSION}`;

export class GatewayDOEngine {
  readonly sql: SqlStorageAdapter;
  readonly alarmScheduler: AlarmScheduler | null;
  readonly orphanMarkTimeoutMs: number;
  readonly gatewayGeneration: number;
  private readonly inFlightOAuthRefreshes = new Map<OAuthProviderKey, Promise<ResolvedOAuthCredential>>();

  constructor(
    sql: SqlStorageAdapter,
    alarmScheduler: AlarmScheduler | null,
    orphanMarkTimeoutMs = 90_000,
    nowUnixMs = Date.now(),
  ) {
    this.sql = sql;
    this.alarmScheduler = alarmScheduler;
    this.orphanMarkTimeoutMs = orphanMarkTimeoutMs;
    this.gatewayGeneration = this.initSchemaAndRecover(nowUnixMs);
  }

  private initSchemaAndRecover(nowUnixMs: number): number {
    // Explicit durable schema-version gate (AGENTS.md): refuse any legacy
    // unversioned DO (such as pre-v3 `"singleton"` lacking `slices.model_rates_json`)
    // or mismatched schema version rather than failing later with opaque SQLITE_ERROR.
    const existingTables = new Set(
      this.sql
        .exec("SELECT name FROM sqlite_master WHERE type = 'table'")
        .map((r) => String(r.name ?? "")),
    );
    if (existingTables.has("gateway_schema")) {
      const rows = this.sql.exec("SELECT schema_version FROM gateway_schema WHERE id = 1");
      const found = rows.length > 0 ? Number(rows[0].schema_version) : null;
      if (found !== GATEWAY_DO_SCHEMA_VERSION) {
        throw new GatewayRefusalError(
          "invalid_request",
          `unsupported GatewayDO schema_version=${String(found)} (expected ${GATEWAY_DO_SCHEMA_VERSION}); ` +
            `address a fresh empty Durable Object singleton ("${GATEWAY_DO_SINGLETON_NAME}")`,
        );
      }
    } else if (
      existingTables.has("gateway_meta") ||
      existingTables.has("slices") ||
      existingTables.has("marks") ||
      existingTables.has("oauth_credentials")
    ) {
      throw new GatewayRefusalError(
        "invalid_request",
        `legacy unversioned GatewayDO SQLite schema refused (expected schema_version=${GATEWAY_DO_SCHEMA_VERSION}); ` +
          `address a fresh empty Durable Object singleton ("${GATEWAY_DO_SINGLETON_NAME}")`,
      );
    }

    this.sql.exec(`CREATE TABLE IF NOT EXISTS gateway_schema (
      id INTEGER PRIMARY KEY CHECK (id = 1),
      schema_version INTEGER NOT NULL
    )`);
    this.sql.exec(
      `INSERT OR IGNORE INTO gateway_schema (id, schema_version) VALUES (1, ?)`,
      GATEWAY_DO_SCHEMA_VERSION,
    );
    this.sql.exec(`CREATE TABLE IF NOT EXISTS gateway_meta (
      id INTEGER PRIMARY KEY CHECK (id = 1),
      gateway_generation INTEGER NOT NULL
    )`);
    this.sql.exec(`CREATE TABLE IF NOT EXISTS slices (
      slice_id TEXT PRIMARY KEY,
      attempt_id TEXT NOT NULL,
      lease_epoch INTEGER NOT NULL,
      node_id TEXT NOT NULL,
      node_public_key_hex TEXT NOT NULL,
      node_incarnation INTEGER NOT NULL,
      node_generation INTEGER NOT NULL,
      protocol TEXT NOT NULL,
      login_mode TEXT NOT NULL,
      allowed_models_json TEXT NOT NULL,
      model_rates_json TEXT NOT NULL DEFAULT '{}',
      deadline_unix_ms INTEGER NOT NULL,
      grant_tokens INTEGER,
      grant_cost_micros INTEGER,
      closed INTEGER NOT NULL DEFAULT 0,
      journaled_at_unix_ms INTEGER NOT NULL
    )`);
    this.sql.exec(`CREATE TABLE IF NOT EXISTS slice_scopes (
      slice_id TEXT NOT NULL,
      scope_id TEXT NOT NULL,
      max_tokens INTEGER,
      max_cost_micros INTEGER,
      PRIMARY KEY (slice_id, scope_id)
    )`);
    this.sql.exec(`CREATE INDEX IF NOT EXISTS idx_slice_scopes_scope_id ON slice_scopes(scope_id)`);
    this.sql.exec(`CREATE TABLE IF NOT EXISTS marks (
      gateway_generation INTEGER NOT NULL,
      mark_seq INTEGER NOT NULL,
      slice_id TEXT NOT NULL,
      attempt_id TEXT NOT NULL,
      model TEXT NOT NULL,
      protocol TEXT NOT NULL,
      opened_at_unix_ms INTEGER NOT NULL,
      closed_at_unix_ms INTEGER,
      terminal_kind TEXT NOT NULL,
      terminal_json TEXT NOT NULL,
      input_tokens INTEGER NOT NULL DEFAULT 0,
      output_tokens INTEGER NOT NULL DEFAULT 0,
      cache_read_tokens INTEGER NOT NULL DEFAULT 0,
      cache_creation_tokens INTEGER NOT NULL DEFAULT 0,
      cost_micros INTEGER NOT NULL DEFAULT 0,
      is_unknown INTEGER NOT NULL DEFAULT 0,
      delivered INTEGER NOT NULL DEFAULT 1,
      PRIMARY KEY (gateway_generation, mark_seq)
    )`);
    this.sql.exec(`CREATE INDEX IF NOT EXISTS idx_marks_slice_id ON marks(slice_id)`);
    this.sql.exec(`CREATE TABLE IF NOT EXISTS mirror_meta (
      id INTEGER PRIMARY KEY CHECK (id = 1),
      admission_seq INTEGER NOT NULL DEFAULT 0
    )`);
    this.sql.exec(`INSERT OR IGNORE INTO mirror_meta (id, admission_seq) VALUES (1, 0)`);
    this.sql.exec(`CREATE TABLE IF NOT EXISTS mirrored_admitted_nodes (
      public_key_hex TEXT PRIMARY KEY,
      node_id TEXT NOT NULL,
      node_name TEXT NOT NULL,
      slots INTEGER NOT NULL,
      admitted_at_unix_ms INTEGER NOT NULL
    )`);
    this.sql.exec(`CREATE TABLE IF NOT EXISTS mirrored_revocations (
      public_key_hex TEXT PRIMARY KEY,
      node_id TEXT NOT NULL,
      node_name TEXT NOT NULL DEFAULT '',
      revoked_at_unix_ms INTEGER NOT NULL,
      mirrored_at_unix_ms INTEGER NOT NULL
    )`);
    this.sql.exec(`CREATE TABLE IF NOT EXISTS oauth_refresh_locks (
      provider TEXT PRIMARY KEY,
      holder_id TEXT NOT NULL,
      expires_at_unix_ms INTEGER NOT NULL
    )`);
    this.sql.exec(`CREATE TABLE IF NOT EXISTS oauth_credentials (
      provider TEXT PRIMARY KEY,
      revision INTEGER NOT NULL DEFAULT 1,
      access_token TEXT NOT NULL,
      refresh_token TEXT NOT NULL DEFAULT '',
      expires_at_unix_ms INTEGER,
      account_id TEXT,
      organization_id TEXT,
      scopes_json TEXT NOT NULL DEFAULT '[]',
      fedramp INTEGER NOT NULL DEFAULT 0,
      project TEXT,
      updated_at_unix_ms INTEGER NOT NULL
    )`);

    // Preserve `gateway_generation` and live `open` marks across normal DO
    // eviction/hibernation wakes (ADR 0005 §3: stateless Worker isolates stream
    // long-lived turns while DO orphan alarms settle genuinely abandoned marks).
    // Mint a fresh random positive 48-bit generation ONLY when DO storage is
    // freshly created or wiped (`SliceBudget.tla::GwLoseData`).
    const meta = this.sql.exec("SELECT gateway_generation FROM gateway_meta WHERE id = 1");
    if (meta.length > 0 && Number(meta[0].gateway_generation) > 0) {
      return Number(meta[0].gateway_generation);
    }
    const rand = new Uint32Array(2);
    crypto.getRandomValues(rand);
    const freshGen = Math.max(1, (rand[0] & 0xffff) * 0x100000000 + rand[1]);
    this.sql.exec(
      `INSERT INTO gateway_meta (id, gateway_generation) VALUES (1, ?)
       ON CONFLICT(id) DO UPDATE SET gateway_generation = excluded.gateway_generation`,
      freshGen,
    );
    return freshGen;
  }

  grantSlice(req: SliceGrantRequest, nowUnixMs = Date.now()): SliceGrantResponse {
    if (!req.slice_id.trim() || !req.attempt_id.trim()) {
      throw new GatewayRefusalError("invalid_request", "slice_id and attempt_id must be non-empty");
    }
    this.sql.exec(
      `INSERT INTO slices (
        slice_id, attempt_id, lease_epoch, node_id, node_public_key_hex,
        node_incarnation, node_generation, protocol, login_mode,
        allowed_models_json, model_rates_json, deadline_unix_ms, grant_tokens,
        grant_cost_micros, closed, journaled_at_unix_ms
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)`,
      req.slice_id,
      req.attempt_id,
      req.lease_epoch,
      req.node_id,
      req.node_public_key_hex.toLowerCase(),
      req.node_incarnation,
      req.node_generation,
      req.protocol,
      req.login_mode,
      JSON.stringify(req.allowed_models),
      JSON.stringify(req.model_rates ?? {}),
      req.deadline_unix_ms,
      req.grant_tokens,
      req.grant_cost_micros,
      nowUnixMs,
    );

    for (const scope of req.scopes) {
      this.sql.exec(
        `INSERT INTO slice_scopes (slice_id, scope_id, max_tokens, max_cost_micros)
         VALUES (?, ?, ?, ?)`,
        req.slice_id,
        scope.scope_id,
        scope.max_tokens,
        scope.max_cost_micros,
      );
    }

    return {
      gateway_generation: this.gatewayGeneration,
      slice_id: req.slice_id,
      journaled_at_unix_ms: nowUnixMs,
    };
  }

  refillSlice(sliceId: string, req: SliceRefillRequest): void {
    const existing = this.sql.exec(
      "SELECT slice_id FROM slices WHERE slice_id = ? AND closed = 0",
      sliceId,
    );
    if (existing.length === 0) {
      throw new GatewayRefusalError("attempt_fenced", `slice ${sliceId} is unknown or closed`);
    }
    const sliceUnknown = this.sql.exec(
      "SELECT COALESCE(MAX(is_unknown), 0) AS has_unknown FROM marks WHERE slice_id = ?",
      sliceId,
    )[0];
    if (Number(sliceUnknown.has_unknown) !== 0) {
      throw new GatewayRefusalError(
        "bound_unprovable_after_unknown_usage",
        `slice ${sliceId} holds an Unknown mark; refill refused`,
      );
    }
    const scopeUnknown = this.sql.exec(
      `SELECT COALESCE(MAX(m.is_unknown), 0) AS has_unknown
       FROM marks m
       INNER JOIN slice_scopes ss_other ON ss_other.slice_id = m.slice_id
       INNER JOIN slice_scopes ss_self ON ss_self.scope_id = ss_other.scope_id
       WHERE ss_self.slice_id = ?`,
      sliceId,
    )[0];
    if (Number(scopeUnknown.has_unknown) !== 0) {
      throw new GatewayRefusalError(
        "bound_unprovable_after_unknown_usage",
        `enclosing scope of slice ${sliceId} holds an Unknown mark; refill refused`,
      );
    }

    this.sql.exec(
      `UPDATE slices
       SET grant_tokens = CASE
               WHEN grant_tokens IS NULL THEN NULL
               WHEN ? IS NOT NULL THEN MAX(grant_tokens, ?)
               ELSE grant_tokens + ?
           END,
           grant_cost_micros = CASE
               WHEN grant_cost_micros IS NULL THEN NULL
               WHEN ? IS NOT NULL THEN MAX(grant_cost_micros, ?)
               ELSE grant_cost_micros + ?
           END
       WHERE slice_id = ? AND closed = 0`,
      req.target_grant_tokens ?? null,
      req.target_grant_tokens ?? null,
      req.add_tokens,
      req.target_grant_cost_micros ?? null,
      req.target_grant_cost_micros ?? null,
      req.add_cost_micros,
      sliceId,
    );
  }

  recordNodeRevocation(
    req: NodeRevocationSyncRequest,
    nowUnixMs = Date.now(),
  ): NodeRevocationSyncResponse {
    const keyHex = req.node_public_key_hex.toLowerCase();
    const existing = this.sql.exec(
      "SELECT node_name FROM mirrored_admitted_nodes WHERE public_key_hex = ?",
      keyHex,
    );
    const nodeName = existing.length > 0 ? String(existing[0].node_name) : "";
    this.sql.exec("DELETE FROM mirrored_admitted_nodes WHERE public_key_hex = ?", keyHex);
    this.sql.exec(
      `INSERT INTO mirrored_revocations (
        public_key_hex, node_id, node_name, revoked_at_unix_ms, mirrored_at_unix_ms
       ) VALUES (?, ?, ?, ?, ?)
       ON CONFLICT(public_key_hex) DO UPDATE SET
         node_id = excluded.node_id,
         node_name = CASE
           WHEN excluded.node_name != '' THEN excluded.node_name
           ELSE mirrored_revocations.node_name
         END,
         revoked_at_unix_ms = excluded.revoked_at_unix_ms,
         mirrored_at_unix_ms = excluded.mirrored_at_unix_ms`,
      keyHex,
      req.node_id,
      nodeName,
      req.revoked_at_unix_ms,
      nowUnixMs,
    );
    const currentSeq = Number(
      this.sql.exec("SELECT admission_seq FROM mirror_meta WHERE id = 1")[0].admission_seq,
    );
    const nextSeq = Math.max(currentSeq, req.admission_seq ?? 0);
    this.sql.exec("UPDATE mirror_meta SET admission_seq = ? WHERE id = 1", nextSeq);

    return {
      node_id: req.node_id,
      node_public_key_hex: keyHex,
      gateway_generation: this.gatewayGeneration,
      mirrored_at_unix_ms: nowUnixMs,
    };
  }

  getAdmissionMirror(): AdmissionMirrorSnapshot {
    const admissionSeq = Number(
      this.sql.exec("SELECT admission_seq FROM mirror_meta WHERE id = 1")[0].admission_seq,
    );
    const admittedRows = this.sql.exec(
      `SELECT node_id, node_name, public_key_hex, slots, admitted_at_unix_ms
       FROM mirrored_admitted_nodes
       ORDER BY node_id ASC, public_key_hex ASC`,
    );
    const admittedNodes: MirroredAdmittedNode[] = admittedRows.map((r) => ({
      node_id: String(r.node_id),
      node_name: String(r.node_name),
      public_key_hex: String(r.public_key_hex),
      slots: Number(r.slots),
      admitted_at_unix_ms: Number(r.admitted_at_unix_ms),
    }));
    const revokedRows = this.sql.exec(
      `SELECT node_id, node_name, public_key_hex, revoked_at_unix_ms, mirrored_at_unix_ms
       FROM mirrored_revocations
       ORDER BY node_id ASC, public_key_hex ASC`,
    );
    const revokedNodes: MirroredRevocation[] = revokedRows.map((r) => ({
      node_id: String(r.node_id),
      node_name: String(r.node_name),
      public_key_hex: String(r.public_key_hex),
      revoked_at_unix_ms: Number(r.revoked_at_unix_ms),
      mirrored_at_unix_ms: Number(r.mirrored_at_unix_ms),
    }));
    return {
      admission_seq: admissionSeq,
      admitted_nodes: admittedNodes,
      revoked_nodes: revokedNodes,
    };
  }

  syncAdmissionMirror(
    req: AdmissionMirrorSyncRequest,
    nowUnixMs = Date.now(),
  ): AdmissionMirrorSyncResponse {
    const currentSeq = Number(
      this.sql.exec("SELECT admission_seq FROM mirror_meta WHERE id = 1")[0].admission_seq,
    );
    if (req.admission_seq < currentSeq) {
      return {
        status: "admission_rolled_back",
        mirror: this.getAdmissionMirror(),
      };
    }

    for (const rev of req.revoked_nodes) {
      const keyHex = rev.public_key_hex.toLowerCase();
      const mirroredAt = rev.mirrored_at_unix_ms > 0 ? rev.mirrored_at_unix_ms : nowUnixMs;
      this.sql.exec(
        `INSERT INTO mirrored_revocations (
          public_key_hex, node_id, node_name, revoked_at_unix_ms, mirrored_at_unix_ms
         ) VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(public_key_hex) DO UPDATE SET
           node_id = excluded.node_id,
           node_name = CASE
             WHEN excluded.node_name != '' THEN excluded.node_name
             ELSE mirrored_revocations.node_name
           END,
           revoked_at_unix_ms = excluded.revoked_at_unix_ms,
           mirrored_at_unix_ms = excluded.mirrored_at_unix_ms`,
        keyHex,
        rev.node_id,
        rev.node_name ?? "",
        rev.revoked_at_unix_ms,
        mirroredAt,
      );
    }

    const revokedSet = new Set(
      this.sql
        .exec("SELECT public_key_hex FROM mirrored_revocations")
        .map((r) => String(r.public_key_hex)),
    );

    this.sql.exec("DELETE FROM mirrored_admitted_nodes");
    for (const node of req.admitted_nodes) {
      const keyHex = node.public_key_hex.toLowerCase();
      if (revokedSet.has(keyHex)) {
        continue;
      }
      this.sql.exec(
        `INSERT INTO mirrored_admitted_nodes (
          public_key_hex, node_id, node_name, slots, admitted_at_unix_ms
         ) VALUES (?, ?, ?, ?, ?)`,
        keyHex,
        node.node_id,
        node.node_name,
        Math.max(1, Math.trunc(node.slots)),
        node.admitted_at_unix_ms,
      );
    }

    this.sql.exec("UPDATE mirror_meta SET admission_seq = ? WHERE id = 1", req.admission_seq);
    return {
      status: "accepted",
      admission_seq: req.admission_seq,
      gateway_generation: this.gatewayGeneration,
      synced_at_unix_ms: nowUnixMs,
    };
  }

  isSliceLowWater(sliceId: string): boolean {
    const rows = this.sql.exec(
      "SELECT grant_tokens, grant_cost_micros, closed FROM slices WHERE slice_id = ?",
      sliceId,
    );
    if (rows.length === 0) return false;
    const grantTokens = rows[0].grant_tokens === null ? null : Number(rows[0].grant_tokens);
    const grantCost = rows[0].grant_cost_micros === null ? null : Number(rows[0].grant_cost_micros);
    if (Number(rows[0].closed) !== 0 || (grantTokens === null && grantCost === null)) {
      return false;
    }
    const scopes = this.sql.exec(
      "SELECT scope_id, max_tokens, max_cost_micros FROM slice_scopes WHERE slice_id = ?",
      sliceId,
    );
    if (scopes.length === 0) return false;
    for (const sc of scopes) {
      const summed = this.sql.exec(
        `SELECT COALESCE(SUM(m.input_tokens + m.output_tokens), 0) AS tokens,
                COALESCE(SUM(m.cost_micros), 0) AS cost,
                COALESCE(MAX(m.is_unknown), 0) AS has_unknown
         FROM marks m
         INNER JOIN slice_scopes ss ON ss.slice_id = m.slice_id
         WHERE ss.scope_id = ?`,
        String(sc.scope_id),
      )[0];
      if (Number(summed.has_unknown) !== 0) return false;
      if (sc.max_tokens !== null && Number(summed.tokens) >= Number(sc.max_tokens)) return false;
      if (sc.max_cost_micros !== null && Number(summed.cost) >= Number(sc.max_cost_micros)) {
        return false;
      }
    }
    const used = this.sql.exec(
      `SELECT COALESCE(SUM(input_tokens + output_tokens), 0) AS tokens,
              COALESCE(SUM(cost_micros), 0) AS cost,
              COALESCE(MAX(is_unknown), 0) AS has_unknown
       FROM marks WHERE slice_id = ?`,
      sliceId,
    )[0];
    if (Number(used.has_unknown) !== 0) return false;
    const tokenLow = grantTokens !== null && grantTokens > 0 && Number(used.tokens) * 4 >= grantTokens * 3;
    const costLow = grantCost !== null && grantCost > 0 && Number(used.cost) * 4 >= grantCost * 3;
    return tokenLow || costLow;
  }

  async admitAndOpenMark(req: OpenMarkInput): Promise<OpenMarkResult> {
    const keyHex = req.node_public_key_hex.toLowerCase();

    // 1. Revocation mirror check.
    const rev = this.sql.exec(
      "SELECT 1 AS hit FROM mirrored_revocations WHERE public_key_hex = ?",
      keyHex,
    );
    if (rev.length > 0) {
      throw new GatewayRefusalError("node_revoked", `node ${keyHex} is revoked in gateway mirror`);
    }

    // 2. Slice existence + fence check.
    const rows = this.sql.exec(
      `SELECT attempt_id, node_public_key_hex, node_incarnation, protocol,
              login_mode, allowed_models_json, model_rates_json, deadline_unix_ms,
              grant_tokens, grant_cost_micros, closed
       FROM slices WHERE slice_id = ?`,
      req.slice_id,
    );
    if (rows.length === 0) {
      throw new GatewayRefusalError("attempt_fenced", `unknown slice ${req.slice_id}`);
    }
    const slice = rows[0];
    if (
      Number(slice.closed) !== 0 ||
      String(slice.attempt_id) !== req.attempt_id ||
      String(slice.node_public_key_hex) !== keyHex ||
      Number(slice.node_incarnation) !== req.node_incarnation
    ) {
      throw new GatewayRefusalError(
        "attempt_fenced",
        `slice ${req.slice_id} closed or fence mismatch`,
      );
    }

    // 3. Protocol, login mode, and model declaration check.
    if (String(slice.protocol) !== req.protocol) {
      throw new GatewayRefusalError(
        "endpoint_outside_protocol",
        `endpoint protocol ${req.protocol} != slice ${String(slice.protocol)}`,
      );
    }
    const sliceLoginMode = String(slice.login_mode) as LoginMode;
    if (req.login_mode !== null && req.login_mode !== sliceLoginMode) {
      throw new GatewayRefusalError(
        "login_mode_mismatch",
        `requested login_mode ${req.login_mode} != slice ${sliceLoginMode}`,
      );
    }
    const allowedModels = JSON.parse(String(slice.allowed_models_json)) as string[];
    if (!allowedModels.includes(req.model)) {
      throw new GatewayRefusalError(
        "model_undeclared",
        `model ${req.model} not in allowed_models`,
      );
    }
    const modelRates = JSON.parse(String(slice.model_rates_json || "{}")) as Record<
      string,
      ModelPricingRate
    >;
    const modelRate = modelRates[req.model] ?? null;

    // 4. Slice deadline check.
    const deadlineUnixMs = Number(slice.deadline_unix_ms);
    if (req.now_unix_ms >= deadlineUnixMs) {
      throw new GatewayRefusalError(
        "deadline_passed",
        `slice ${req.slice_id} deadline passed`,
      );
    }

    // 6 BEFORE 5 (ADR 0003 §5 M0 F2): Cross-slice enclosing scope check FIRST!
    const scopes = this.sql.exec(
      "SELECT scope_id, max_tokens, max_cost_micros FROM slice_scopes WHERE slice_id = ?",
      req.slice_id,
    );
    for (const sc of scopes) {
      const scopeId = String(sc.scope_id);
      const summed = this.sql.exec(
        `SELECT COALESCE(SUM(m.input_tokens + m.output_tokens), 0) AS tokens,
                COALESCE(SUM(m.cost_micros), 0) AS cost,
                COALESCE(MAX(m.is_unknown), 0) AS has_unknown
         FROM marks m
         INNER JOIN slice_scopes ss ON ss.slice_id = m.slice_id
         WHERE ss.scope_id = ?`,
        scopeId,
      )[0];
      if (Number(summed.has_unknown) !== 0) {
        throw new GatewayRefusalError(
          "bound_unprovable_after_unknown_usage",
          `scope ${scopeId} contains an Unknown mark`,
        );
      }
      if (sc.max_tokens !== null && Number(summed.tokens) >= Number(sc.max_tokens)) {
        throw new GatewayRefusalError(
          "bound_exhausted",
          `scope ${scopeId} token bound exhausted across slices`,
        );
      }
      if (sc.max_cost_micros !== null && Number(summed.cost) >= Number(sc.max_cost_micros)) {
        throw new GatewayRefusalError(
          "bound_exhausted",
          `scope ${scopeId} cost bound exhausted across slices`,
        );
      }
    }

    // 5. Slice-level grant & unknown usage check.
    const sliceUsage = this.sql.exec(
      `SELECT COALESCE(SUM(input_tokens + output_tokens), 0) AS tokens,
              COALESCE(SUM(cost_micros), 0) AS cost,
              COALESCE(MAX(is_unknown), 0) AS has_unknown
       FROM marks WHERE slice_id = ?`,
      req.slice_id,
    )[0];
    const grantTokens = slice.grant_tokens === null ? null : Number(slice.grant_tokens);
    const grantCost = slice.grant_cost_micros === null ? null : Number(slice.grant_cost_micros);
    if ((grantTokens !== null || grantCost !== null) && Number(sliceUsage.has_unknown) !== 0) {
      throw new GatewayRefusalError(
        "bound_unprovable_after_unknown_usage",
        `slice ${req.slice_id} has Unknown usage`,
      );
    }
    if (grantTokens !== null && Number(sliceUsage.tokens) >= grantTokens) {
      if (scopes.length > 0) {
        throw new GatewayRefusalError(
          "slice_grant_exhausted",
          `slice ${req.slice_id} token grant exhausted; request SliceRefill`,
          true,
        );
      }
      throw new GatewayRefusalError("bound_exhausted", `slice ${req.slice_id} token grant exhausted`);
    }
    if (grantCost !== null && Number(sliceUsage.cost) >= grantCost) {
      if (scopes.length > 0) {
        throw new GatewayRefusalError(
          "slice_grant_exhausted",
          `slice ${req.slice_id} cost grant exhausted; request SliceRefill`,
          true,
        );
      }
      throw new GatewayRefusalError("bound_exhausted", `slice ${req.slice_id} cost grant exhausted`);
    }

    // 7. Commit OPEN mark before forwarding + arm DO orphan-settlement alarm.
    const seqRow = this.sql.exec(
      "SELECT COALESCE(MAX(mark_seq), 0) + 1 AS next_seq FROM marks WHERE gateway_generation = ?",
      this.gatewayGeneration,
    )[0];
    const markSeq = Number(seqRow.next_seq);
    const openTerminal: MarkTerminal = { kind: "open" };
    this.sql.exec(
      `INSERT INTO marks (
        gateway_generation, mark_seq, slice_id, attempt_id, model, protocol,
        opened_at_unix_ms, closed_at_unix_ms, terminal_kind, terminal_json,
        input_tokens, output_tokens, cache_read_tokens, cache_creation_tokens,
        cost_micros, is_unknown, delivered
      ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, 'open', ?, 0, 0, 0, 0, 0, 0, 1)`,
      this.gatewayGeneration,
      markSeq,
      req.slice_id,
      req.attempt_id,
      req.model,
      req.protocol,
      req.now_unix_ms,
      JSON.stringify(openTerminal),
    );

    if (this.alarmScheduler) {
      const oldestRow = this.sql.exec(
        "SELECT MIN(opened_at_unix_ms) AS oldest FROM marks WHERE terminal_kind = 'open'",
      );
      const oldestOpened =
        oldestRow.length > 0 && oldestRow[0].oldest !== null
          ? Number(oldestRow[0].oldest)
          : req.now_unix_ms;
      await this.alarmScheduler.setAlarm(oldestOpened + this.orphanMarkTimeoutMs);
    }

    const isTokenBounded =
      grantTokens !== null || scopes.some((s) => s.max_tokens !== null);
    const isCostBounded =
      grantCost !== null || scopes.some((s) => s.max_cost_micros !== null);

    return {
      mark: {
        gateway_generation: this.gatewayGeneration,
        mark_seq: markSeq,
        slice_id: req.slice_id,
        attempt_id: req.attempt_id,
        model: req.model,
        protocol: req.protocol,
        opened_at_unix_ms: req.now_unix_ms,
        closed_at_unix_ms: null,
        terminal: openTerminal,
      },
      resolved_login_mode: sliceLoginMode,
      model_rate: modelRate,
      deadline_unix_ms: deadlineUnixMs,
      low_water: this.isSliceLowWater(req.slice_id),
      is_token_bounded: isTokenBounded,
      is_cost_bounded: isCostBounded,
    };
  }

  closeMark(
    gatewayGeneration: number,
    markSeq: number,
    terminal: MarkTerminal,
    nowUnixMs = Date.now(),
  ): void {
    let inputTokens = 0;
    let outputTokens = 0;
    let cacheReadTokens = 0;
    let cacheCreationTokens = 0;
    let costMicros = 0;
    let isUnknown = 0;
    let delivered = 0;

    if (terminal.kind === "completed") {
      inputTokens = terminal.usage.input_tokens;
      outputTokens = terminal.usage.output_tokens;
      cacheReadTokens = terminal.usage.cache_read_tokens ?? 0;
      cacheCreationTokens = terminal.usage.cache_creation_tokens ?? 0;
      costMicros = terminal.usage.cost_micros ?? 0;
      delivered = terminal.delivered ? 1 : 0;
    } else if (terminal.kind === "unknown") {
      isUnknown = 1;
      delivered = terminal.delivered ? 1 : 0;
    } else if (terminal.kind === "open") {
      delivered = 1;
    }

    // Strictly guard `AND terminal_kind = 'open'` so a concurrent stream close can
    // never overwrite a revoked or alarm-settled Unknown mark.
    this.sql.exec(
      `UPDATE marks
       SET terminal_kind = ?,
           terminal_json = ?,
           closed_at_unix_ms = ?,
           input_tokens = ?,
           output_tokens = ?,
           cache_read_tokens = ?,
           cache_creation_tokens = ?,
           cost_micros = ?,
           is_unknown = ?,
           delivered = ?
       WHERE gateway_generation = ? AND mark_seq = ? AND terminal_kind = 'open'`,
      terminal.kind,
      JSON.stringify(terminal),
      nowUnixMs,
      inputTokens,
      outputTokens,
      cacheReadTokens,
      cacheCreationTokens,
      costMicros,
      isUnknown,
      delivered,
      gatewayGeneration,
      markSeq,
    );
  }

  revokeSlice(sliceId: string, cutReason: string, nowUnixMs = Date.now()): SliceClosedResponse {
    const rows = this.sql.exec(
      "SELECT grant_tokens, grant_cost_micros FROM slices WHERE slice_id = ?",
      sliceId,
    );
    if (rows.length === 0) {
      throw new GatewayRefusalError("attempt_fenced", `unknown slice ${sliceId}`);
    }
    const grantTokens = rows[0].grant_tokens === null ? null : Number(rows[0].grant_tokens);
    const grantCost =
      rows[0].grant_cost_micros === null ? null : Number(rows[0].grant_cost_micros);

    this.sql.exec("UPDATE slices SET closed = 1 WHERE slice_id = ?", sliceId);

    const cutTerminal: MarkTerminal = {
      kind: "unknown",
      reason: cutReason,
      delivered: true,
    };
    this.sql.exec(
      `UPDATE marks
       SET terminal_kind = 'unknown',
           terminal_json = ?,
           closed_at_unix_ms = ?,
           is_unknown = 1,
           delivered = 1
       WHERE slice_id = ? AND terminal_kind = 'open'`,
      JSON.stringify(cutTerminal),
      nowUnixMs,
      sliceId,
    );

    const marks = this.listMarks(sliceId);
    let totalTokensUsed = 0;
    let totalCostUsed = 0;
    let hasUnknownUsage = false;
    for (const m of marks) {
      if (m.terminal.kind === "completed") {
        totalTokensUsed += m.terminal.usage.input_tokens + m.terminal.usage.output_tokens;
        totalCostUsed += m.terminal.usage.cost_micros ?? 0;
      } else if (m.terminal.kind === "unknown" || m.terminal.kind === "open") {
        hasUnknownUsage = true;
      }
    }

    // `SliceBudget.tla`: unknown usage locks unspent escrow permanently (0 returned).
    const unspentTokens =
      hasUnknownUsage || grantTokens === null ? 0 : Math.max(0, grantTokens - totalTokensUsed);
    const unspentCost =
      hasUnknownUsage || grantCost === null ? 0 : Math.max(0, grantCost - totalCostUsed);

    return {
      gateway_generation: this.gatewayGeneration,
      slice_id: sliceId,
      marks,
      total_tokens_used: totalTokensUsed,
      total_cost_micros_used: totalCostUsed,
      unspent_tokens_returned: unspentTokens,
      unspent_cost_micros_returned: unspentCost,
      has_unknown_usage: hasUnknownUsage,
    };
  }

  listMarks(sliceId?: string): MarkRecord[] {
    const rows = sliceId
      ? this.sql.exec(
          `SELECT gateway_generation, mark_seq, slice_id, attempt_id, model, protocol,
                  opened_at_unix_ms, closed_at_unix_ms, terminal_json
           FROM marks WHERE slice_id = ?
           ORDER BY gateway_generation ASC, mark_seq ASC`,
          sliceId,
        )
      : this.sql.exec(
          `SELECT gateway_generation, mark_seq, slice_id, attempt_id, model, protocol,
                  opened_at_unix_ms, closed_at_unix_ms, terminal_json
           FROM marks
           ORDER BY gateway_generation ASC, mark_seq ASC`,
        );

    return rows.map((r) => ({
      gateway_generation: Number(r.gateway_generation),
      mark_seq: Number(r.mark_seq),
      slice_id: String(r.slice_id),
      attempt_id: String(r.attempt_id),
      model: String(r.model),
      protocol: String(r.protocol) as ModelProtocol,
      opened_at_unix_ms: Number(r.opened_at_unix_ms),
      closed_at_unix_ms: r.closed_at_unix_ms === null ? null : Number(r.closed_at_unix_ms),
      terminal: JSON.parse(String(r.terminal_json)) as MarkTerminal,
    }));
  }

  acquireOAuthRefreshLock(
    req: OAuthRefreshLockRequest,
    nowUnixMs = Date.now(),
  ): OAuthRefreshLockResponse {
    const rows = this.sql.exec(
      "SELECT holder_id, expires_at_unix_ms FROM oauth_refresh_locks WHERE provider = ?",
      req.provider,
    );
    const newExpiry = nowUnixMs + req.ttl_ms;
    if (rows.length > 0) {
      const curHolder = String(rows[0].holder_id);
      const curExpiry = Number(rows[0].expires_at_unix_ms);
      if (curExpiry > nowUnixMs && curHolder !== req.holder_id) {
        return {
          acquired: false,
          current_holder_id: curHolder,
          expires_at_unix_ms: curExpiry,
        };
      }
    }
    this.sql.exec(
      `INSERT INTO oauth_refresh_locks (provider, holder_id, expires_at_unix_ms)
       VALUES (?, ?, ?)
       ON CONFLICT(provider) DO UPDATE SET
         holder_id = excluded.holder_id,
         expires_at_unix_ms = excluded.expires_at_unix_ms`,
      req.provider,
      req.holder_id,
      newExpiry,
    );
    return {
      acquired: true,
      current_holder_id: req.holder_id,
      expires_at_unix_ms: newExpiry,
    };
  }

  /**
   * Seed an OAuth credential from an optional Worker secret binding ONLY when
   * no row exists yet in SQLite (never overwrites an already-rotated token!).
   */
  seedOAuthCredentialIfAbsent(
    provider: OAuthProviderKey,
    rawJson: string,
    nowUnixMs = Date.now(),
  ): boolean {
    const existing = this.sql.exec(
      "SELECT 1 AS hit FROM oauth_credentials WHERE provider = ?",
      provider,
    );
    if (existing.length > 0) {
      return false;
    }
    const req = parseSeedOAuthJson(provider, rawJson);
    if (!req) {
      return false;
    }
    this.upsertOAuthCredential(req, nowUnixMs);
    return true;
  }

  /**
   * Store or rotate an OAuth credential in `GatewayDO` SQLite with a monotonic
   * revision bump. Returns safe metadata-only status (never includes tokens).
   */
  upsertOAuthCredential(
    req: OAuthCredentialUpsertRequest,
    nowUnixMs = Date.now(),
  ): OAuthCredentialStatus {
    const provider = normalizeOAuthProvider(req.provider);
    if (!provider) {
      throw new GatewayRefusalError(
        "invalid_request",
        `unsupported OAuth provider ${req.provider}`,
      );
    }
    if (!req.access_token || !req.access_token.trim()) {
      throw new GatewayRefusalError("invalid_request", "OAuth access_token must not be empty");
    }
    const prevRows = this.sql.exec(
      `SELECT revision, account_id, organization_id, scopes_json, project
       FROM oauth_credentials WHERE provider = ?`,
      provider,
    );
    const prev = prevRows.length > 0 ? prevRows[0] : null;
    const nextRev = prev ? Number(prev.revision) + 1 : 1;
    const expiresAt = req.expires_at_unix_ms ?? jwtExpMs(req.access_token);
    const accountId =
      (req.account_id && req.account_id.trim() ? req.account_id : null) ??
      (provider === "chat_gpt_oauth" ? jwtChatGptAccountId(req.access_token) : null) ??
      (prev && typeof prev.account_id === "string" ? prev.account_id : null);
    const orgId =
      (req.organization_id && req.organization_id.trim() ? req.organization_id : null) ??
      (prev && typeof prev.organization_id === "string" ? prev.organization_id : null);
    const scopes =
      req.scopes && req.scopes.length > 0
        ? req.scopes
        : prev && typeof prev.scopes_json === "string"
          ? (JSON.parse(prev.scopes_json) as string[])
          : [];
    const project =
      (req.project && req.project.trim() ? req.project : null) ??
      (prev && typeof prev.project === "string" ? prev.project : null);
    const fedramp = Boolean(req.fedramp);

    this.sql.exec(
      `INSERT INTO oauth_credentials (
        provider, revision, access_token, refresh_token, expires_at_unix_ms,
        account_id, organization_id, scopes_json, fedramp, project, updated_at_unix_ms
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(provider) DO UPDATE SET
        revision = excluded.revision,
        access_token = excluded.access_token,
        refresh_token = excluded.refresh_token,
        expires_at_unix_ms = excluded.expires_at_unix_ms,
        account_id = excluded.account_id,
        organization_id = excluded.organization_id,
        scopes_json = excluded.scopes_json,
        fedramp = excluded.fedramp,
        project = excluded.project,
        updated_at_unix_ms = excluded.updated_at_unix_ms`,
      provider,
      nextRev,
      req.access_token,
      req.refresh_token ?? "",
      expiresAt,
      accountId,
      orgId,
      JSON.stringify(scopes),
      fedramp ? 1 : 0,
      project,
      nowUnixMs,
    );

    return {
      provider,
      revision: nextRev,
      expires_at_unix_ms: expiresAt,
      has_refresh_token: Boolean(req.refresh_token && req.refresh_token.trim().length > 0),
      account_id: accountId,
      organization_id: orgId,
      updated_at_unix_ms: nowUnixMs,
    };
  }

  /** Return safe metadata-only status for every stored OAuth credential (zero secrets). */
  listOAuthCredentialStatuses(): OAuthCredentialStatus[] {
    const rows = this.sql.exec(
      `SELECT provider, revision, refresh_token, expires_at_unix_ms,
              account_id, organization_id, updated_at_unix_ms
       FROM oauth_credentials ORDER BY provider ASC`,
    );
    return rows.map((r) => ({
      provider: String(r.provider),
      revision: Number(r.revision),
      expires_at_unix_ms: r.expires_at_unix_ms === null ? null : Number(r.expires_at_unix_ms),
      has_refresh_token: typeof r.refresh_token === "string" && r.refresh_token.trim().length > 0,
      account_id: typeof r.account_id === "string" ? r.account_id : null,
      organization_id: typeof r.organization_id === "string" ? r.organization_id : null,
      updated_at_unix_ms: Number(r.updated_at_unix_ms),
    }));
  }

  /**
   * Single-flight serialized OAuth resolver inside `GatewayDO`:
   * concurrent requests sharing one rotating refresh token coalesce onto ONE
   * in-flight refresh promise and adopt the committed `revision + 1` token from
   * SQLite without EVER double-spending a rotating refresh token.
   */
  async resolveOAuthCredential(
    rawProvider: string,
    opts: ResolveOAuthOptions = {},
  ): Promise<ResolvedOAuthCredential> {
    const provider = normalizeOAuthProvider(rawProvider);
    if (!provider) {
      throw new GatewayRefusalError("invalid_request", `unsupported OAuth provider ${rawProvider}`);
    }
    const nowMs = opts.nowUnixMs ?? Date.now();
    const marginMs = opts.issuer?.refreshMarginMs ?? DEFAULT_OAUTH_REFRESH_MARGIN_MS;
    const rejected = opts.rejectedAccessToken ?? null;

    const readCurrent = () => {
      const rows = this.sql.exec(
        `SELECT provider, revision, access_token, refresh_token, expires_at_unix_ms,
                account_id, organization_id, scopes_json, fedramp, project
         FROM oauth_credentials WHERE provider = ?`,
        provider,
      );
      return rows.length > 0 ? rows[0] : null;
    };

    const rowToResolved = (r: SqlRow): ResolvedOAuthCredential => ({
      provider,
      access_token: String(r.access_token),
      expires_at_unix_ms: r.expires_at_unix_ms === null ? null : Number(r.expires_at_unix_ms),
      revision: Number(r.revision),
      account_id: typeof r.account_id === "string" ? r.account_id : null,
      organization_id: typeof r.organization_id === "string" ? r.organization_id : null,
      fedramp: Number(r.fedramp) !== 0,
      project: typeof r.project === "string" ? r.project : null,
    });

    const isFresh = (r: SqlRow): boolean => {
      const token = String(r.access_token);
      if (!token.trim()) return false;
      const exp = r.expires_at_unix_ms === null ? null : Number(r.expires_at_unix_ms);
      if (rejected !== null) {
        if (token === rejected) return false;
        return exp === null || exp > nowMs + 5_000;
      }
      return exp === null || exp > nowMs + marginMs;
    };

    const current = readCurrent();
    if (!current) {
      throw new GatewayRefusalError(
        "invalid_request",
        `gateway has no stored OAuth credential for ${provider}; upsert via /control/v1/oauth/credentials`,
      );
    }
    if (isFresh(current)) {
      return rowToResolved(current);
    }

    // Coalesce concurrent refreshers for `provider` onto a single in-flight promise.
    const existingFlight = this.inFlightOAuthRefreshes.get(provider);
    if (existingFlight) {
      return await existingFlight;
    }

    const doRefresh = (async (): Promise<ResolvedOAuthCredential> => {
      const latest = readCurrent();
      if (!latest) {
        throw new GatewayRefusalError(
          "invalid_request",
          `gateway OAuth credential for ${provider} vanished`,
        );
      }
      if (isFresh(latest)) {
        return rowToResolved(latest);
      }
      const refreshToken = String(latest.refresh_token ?? "");
      if (!refreshToken.trim()) {
        throw new GatewayRefusalError(
          "invalid_request",
          `gateway OAuth credential for ${provider} is expired and has no refresh_token`,
        );
      }

      const fetchFn = opts.refreshFetch ?? ((url, init) => fetch(url, init));
      const issuer = opts.issuer ?? {};
      const oldScopes = JSON.parse(String(latest.scopes_json || "[]")) as string[];
      const oldAccountId = typeof latest.account_id === "string" ? latest.account_id : null;
      const oldOrgId = typeof latest.organization_id === "string" ? latest.organization_id : null;
      const oldProject = typeof latest.project === "string" ? latest.project : null;
      const oldFedramp = Number(latest.fedramp) !== 0;

      let newAccessToken = "";
      let newRefreshToken = refreshToken;
      let newExpiresAt: number | null = null;
      let newAccountId = oldAccountId;
      let newOrgId = oldOrgId;
      let newScopes = oldScopes;

      if (provider === "claude_oauth") {
        const scopes = (oldScopes.length > 0 ? oldScopes : DEFAULT_CLAUDE_SCOPES).filter(
          (s) => s !== "org:create_api_key",
        );
        const resp = await fetchFn(issuer.claudeTokenUrl ?? DEFAULT_CLAUDE_TOKEN_URL, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            grant_type: "refresh_token",
            refresh_token: refreshToken,
            client_id: issuer.claudeClientId ?? DEFAULT_CLAUDE_CLIENT_ID,
            scope: (scopes.length > 0 ? scopes : ["user:profile", "user:inference"]).join(" "),
          }),
        });
        const text = await resp.text();
        if (resp.status !== 200) {
          throw new Error(`Claude OAuth refresh failed (HTTP ${resp.status}): ${text.slice(0, 200)}`);
        }
        const parsed = JSON.parse(text) as Record<string, unknown>;
        if (typeof parsed.access_token !== "string" || !parsed.access_token.trim()) {
          throw new Error("Claude OAuth refresh response missing access_token");
        }
        newAccessToken = parsed.access_token;
        if (typeof parsed.refresh_token === "string" && parsed.refresh_token.trim()) {
          newRefreshToken = parsed.refresh_token;
        }
        const expIn = typeof parsed.expires_in === "number" ? parsed.expires_in : 3600;
        newExpiresAt = nowMs + expIn * 1000;
        const acctObj = parsed.account as { uuid?: unknown } | undefined;
        const orgObj = parsed.organization as { uuid?: unknown } | undefined;
        if (typeof acctObj?.uuid === "string") {
          if (oldAccountId && acctObj.uuid !== oldAccountId) {
            throw new Error("Claude OAuth refresh returned a different account UUID; refusing");
          }
          newAccountId = acctObj.uuid;
        }
        if (typeof orgObj?.uuid === "string") {
          if (oldOrgId && orgObj.uuid !== oldOrgId) {
            throw new Error("Claude OAuth refresh returned a different organization UUID; refusing");
          }
          newOrgId = orgObj.uuid;
        }
        if (typeof parsed.scope === "string") {
          newScopes = parsed.scope.split(/\s+/).filter(Boolean);
        }
      } else if (provider === "chat_gpt_oauth") {
        const issuerBase = (issuer.chatgptIssuerUrl ?? DEFAULT_CHATGPT_ISSUER_URL).replace(
          /\/+$/,
          "",
        );
        const resp = await fetchFn(`${issuerBase}/oauth/token`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            client_id: issuer.chatgptClientId ?? DEFAULT_CHATGPT_CLIENT_ID,
            grant_type: "refresh_token",
            refresh_token: refreshToken,
          }),
        });
        const text = await resp.text();
        if (resp.status < 200 || resp.status >= 300) {
          throw new Error(
            `ChatGPT OAuth refresh failed (HTTP ${resp.status}): ${text.slice(0, 200)}`,
          );
        }
        const parsed = JSON.parse(text) as Record<string, unknown>;
        if (typeof parsed.access_token !== "string" || !parsed.access_token.trim()) {
          throw new Error("ChatGPT OAuth refresh response missing access_token");
        }
        newAccessToken = parsed.access_token;
        if (typeof parsed.refresh_token === "string" && parsed.refresh_token.trim()) {
          newRefreshToken = parsed.refresh_token;
        }
        const idToken = typeof parsed.id_token === "string" ? parsed.id_token : null;
        const rotatedAcct =
          (idToken ? jwtChatGptAccountId(idToken) : null) ?? jwtChatGptAccountId(newAccessToken);
        if (rotatedAcct && oldAccountId && rotatedAcct !== oldAccountId) {
          throw new Error("ChatGPT OAuth refresh returned a different account_id; refusing");
        }
        newAccountId = rotatedAcct ?? oldAccountId;
        newExpiresAt =
          typeof parsed.expires_in === "number"
            ? nowMs + parsed.expires_in * 1000
            : jwtExpMs(newAccessToken);
      } else {
        // google_oauth
        const form = new URLSearchParams();
        form.set("grant_type", "refresh_token");
        form.set("refresh_token", refreshToken);
        if (issuer.googleClientId) form.set("client_id", issuer.googleClientId);
        if (issuer.googleClientSecret) form.set("client_secret", issuer.googleClientSecret);
        const resp = await fetchFn(issuer.googleTokenUrl ?? DEFAULT_GOOGLE_TOKEN_URL, {
          method: "POST",
          headers: { "content-type": "application/x-www-form-urlencoded" },
          body: form.toString(),
        });
        const text = await resp.text();
        if (resp.status < 200 || resp.status >= 300) {
          throw new Error(`Google OAuth refresh failed (HTTP ${resp.status}): ${text.slice(0, 200)}`);
        }
        const parsed = JSON.parse(text) as Record<string, unknown>;
        if (typeof parsed.access_token !== "string" || !parsed.access_token.trim()) {
          throw new Error("Google OAuth refresh response missing access_token");
        }
        newAccessToken = parsed.access_token;
        if (typeof parsed.refresh_token === "string" && parsed.refresh_token.trim()) {
          newRefreshToken = parsed.refresh_token;
        }
        const expIn = typeof parsed.expires_in === "number" ? parsed.expires_in : 3600;
        newExpiresAt = nowMs + expIn * 1000;
      }

      // Commit rotated token with `revision + 1` to SQLite BEFORE returning!
      const status = this.upsertOAuthCredential(
        {
          provider,
          access_token: newAccessToken,
          refresh_token: newRefreshToken,
          expires_at_unix_ms: newExpiresAt,
          account_id: newAccountId,
          organization_id: newOrgId,
          scopes: newScopes,
          fedramp: oldFedramp,
          project: oldProject,
        },
        nowMs,
      );

      return {
        provider,
        access_token: newAccessToken,
        expires_at_unix_ms: newExpiresAt,
        revision: status.revision,
        account_id: newAccountId,
        organization_id: newOrgId,
        fedramp: oldFedramp,
        project: oldProject,
      };
    })();

    this.inFlightOAuthRefreshes.set(provider, doRefresh);
    try {
      return await doRefresh;
    } finally {
      if (this.inFlightOAuthRefreshes.get(provider) === doRefresh) {
        this.inFlightOAuthRefreshes.delete(provider);
      }
    }
  }

  /**
   * Durable Object `alarm()` handler (ADR 0005 §3): settles any orphaned `OPEN`
   * mark older than `orphanMarkTimeoutMs` as `Unknown { reason: "alarm_orphan_timeout", delivered: true }`,
   * and reschedules the alarm if younger `OPEN` marks remain in flight.
   */
  async settleOrphanedOpenMarks(nowUnixMs = Date.now()): Promise<number> {
    const cutoff = nowUnixMs - this.orphanMarkTimeoutMs;
    const stale = this.sql.exec(
      "SELECT gateway_generation, mark_seq FROM marks WHERE terminal_kind = 'open' AND opened_at_unix_ms <= ?",
      cutoff,
    );
    const orphanTerminal: MarkTerminal = {
      kind: "unknown",
      reason: "alarm_orphan_timeout",
      delivered: true,
    };
    const orphanJson = JSON.stringify(orphanTerminal);
    for (const row of stale) {
      this.sql.exec(
        `UPDATE marks
         SET terminal_kind = 'unknown',
             terminal_json = ?,
             closed_at_unix_ms = ?,
             is_unknown = 1,
             delivered = 1
         WHERE gateway_generation = ? AND mark_seq = ? AND terminal_kind = 'open'`,
        orphanJson,
        nowUnixMs,
        Number(row.gateway_generation),
        Number(row.mark_seq),
      );
    }

    const remaining = this.sql.exec(
      "SELECT MIN(opened_at_unix_ms) AS oldest FROM marks WHERE terminal_kind = 'open'",
    );
    if (this.alarmScheduler && remaining.length > 0 && remaining[0].oldest !== null) {
      await this.alarmScheduler.setAlarm(Number(remaining[0].oldest) + this.orphanMarkTimeoutMs);
    }
    return stale.length;
  }
}

/** Cloudflare Durable Object runtime wrapper around `GatewayDOEngine`. */
export interface DurableObjectStateLike {
  storage: {
    sql: {
      exec(query: string, ...bindings: SqlValue[]): { toArray(): SqlRow[] };
    };
    setAlarm(scheduledTime: number): Promise<void>;
  };
}

export interface GatewayDOEnv {
  ORPHAN_MARK_TIMEOUT_MS?: string;
  CLAUDE_OAUTH_URL?: string;
  CHATGPT_ISSUER_URL?: string;
  GOOGLE_TOKEN_URL?: string;
  GOOGLE_OAUTH_CLIENT_ID?: string;
  GOOGLE_OAUTH_CLIENT_SECRET?: string;
  CLAUDE_OAUTH_JSON?: string;
  CHATGPT_OAUTH_JSON?: string;
  GOOGLE_OAUTH_JSON?: string;
}

export class GatewayDO {
  readonly engine: GatewayDOEngine;
  private readonly env: GatewayDOEnv;

  constructor(ctx: DurableObjectStateLike, env: GatewayDOEnv) {
    this.env = env;
    const adapter: SqlStorageAdapter = {
      exec(query: string, ...bindings: SqlValue[]): SqlRow[] {
        return ctx.storage.sql.exec(query, ...bindings).toArray();
      },
    };
    const timeoutMs = Number(env.ORPHAN_MARK_TIMEOUT_MS ?? "90000");
    this.engine = new GatewayDOEngine(
      adapter,
      { setAlarm: (ts) => ctx.storage.setAlarm(ts) },
      Number.isFinite(timeoutMs) && timeoutMs > 0 ? timeoutMs : 90_000,
    );
    if (env.CLAUDE_OAUTH_JSON) {
      this.engine.seedOAuthCredentialIfAbsent("claude_oauth", env.CLAUDE_OAUTH_JSON);
    }
    if (env.CHATGPT_OAUTH_JSON) {
      this.engine.seedOAuthCredentialIfAbsent("chat_gpt_oauth", env.CHATGPT_OAUTH_JSON);
    }
    if (env.GOOGLE_OAUTH_JSON) {
      this.engine.seedOAuthCredentialIfAbsent("google_oauth", env.GOOGLE_OAUTH_JSON);
    }
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const path = url.pathname;
    try {
      if (request.method === "POST" && path === "/_do/grant-slice") {
        const body = (await request.json()) as {
          req: SliceGrantRequest;
          now_unix_ms: number;
        };
        return Response.json(this.engine.grantSlice(body.req, body.now_unix_ms), { status: 200 });
      }
      if (request.method === "POST" && path === "/_do/refill-slice") {
        const body = (await request.json()) as {
          slice_id: string;
          req: SliceRefillRequest;
        };
        this.engine.refillSlice(body.slice_id, body.req);
        return new Response(null, { status: 204 });
      }
      if (request.method === "POST" && path === "/_do/revoke-slice") {
        const body = (await request.json()) as {
          slice_id: string;
          reason: string;
          now_unix_ms: number;
        };
        return Response.json(
          this.engine.revokeSlice(body.slice_id, body.reason, body.now_unix_ms),
          { status: 200 },
        );
      }
      if (request.method === "POST" && path === "/_do/record-node-revocation") {
        const body = (await request.json()) as {
          req: NodeRevocationSyncRequest;
          now_unix_ms: number;
        };
        return Response.json(this.engine.recordNodeRevocation(body.req, body.now_unix_ms), {
          status: 200,
        });
      }
      if (request.method === "POST" && path === "/_do/get-admission-mirror") {
        return Response.json(this.engine.getAdmissionMirror(), { status: 200 });
      }
      if (request.method === "POST" && path === "/_do/sync-admission-mirror") {
        const body = (await request.json()) as {
          req: AdmissionMirrorSyncRequest;
          now_unix_ms: number;
        };
        return Response.json(this.engine.syncAdmissionMirror(body.req, body.now_unix_ms), {
          status: 200,
        });
      }
      if (request.method === "POST" && path === "/_do/is-slice-low-water") {
        const body = (await request.json()) as { slice_id: string };
        return Response.json({ low_water: this.engine.isSliceLowWater(body.slice_id) }, { status: 200 });
      }
      if (request.method === "POST" && path === "/_do/list-marks") {
        const body = (await request.json()) as { slice_id?: string };
        return Response.json(this.engine.listMarks(body.slice_id), { status: 200 });
      }
      if (request.method === "POST" && path === "/_do/oauth-lock") {
        const body = (await request.json()) as {
          req: OAuthRefreshLockRequest;
          now_unix_ms: number;
        };
        return Response.json(this.engine.acquireOAuthRefreshLock(body.req, body.now_unix_ms), {
          status: 200,
        });
      }
      if (request.method === "POST" && path === "/_do/oauth-credentials-upsert") {
        const body = (await request.json()) as {
          req: OAuthCredentialUpsertRequest;
          now_unix_ms: number;
        };
        return Response.json(this.engine.upsertOAuthCredential(body.req, body.now_unix_ms), {
          status: 200,
        });
      }
      if (request.method === "POST" && path === "/_do/oauth-credentials-list") {
        return Response.json(this.engine.listOAuthCredentialStatuses(), { status: 200 });
      }
      if (request.method === "POST" && path === "/_do/oauth-resolve") {
        const body = (await request.json()) as {
          provider: string;
          rejected_access_token?: string | null;
          now_unix_ms?: number;
        };
        const resolved = await this.engine.resolveOAuthCredential(body.provider, {
          rejectedAccessToken: body.rejected_access_token ?? null,
          nowUnixMs: body.now_unix_ms,
          issuer: {
            claudeTokenUrl: this.env.CLAUDE_OAUTH_URL,
            chatgptIssuerUrl: this.env.CHATGPT_ISSUER_URL,
            googleTokenUrl: this.env.GOOGLE_TOKEN_URL,
            googleClientId: this.env.GOOGLE_OAUTH_CLIENT_ID,
            googleClientSecret: this.env.GOOGLE_OAUTH_CLIENT_SECRET,
          },
        });
        return Response.json(resolved, { status: 200 });
      }
      if (request.method === "POST" && path === "/_do/admit-and-open-mark") {
        const body = (await request.json()) as OpenMarkInput;
        return Response.json(await this.engine.admitAndOpenMark(body), { status: 200 });
      }
      if (request.method === "POST" && path === "/_do/close-mark") {
        const body = (await request.json()) as {
          gateway_generation: number;
          mark_seq: number;
          terminal: MarkTerminal;
          now_unix_ms: number;
        };
        this.engine.closeMark(
          body.gateway_generation,
          body.mark_seq,
          body.terminal,
          body.now_unix_ms,
        );
        return new Response(null, { status: 204 });
      }
      return Response.json(
        { code: "invalid_request", message: `unknown DO route ${path}`, should_retry: false },
        { status: 404 },
      );
    } catch (err) {
      if (err instanceof GatewayRefusalError) {
        return Response.json(
          { code: err.code, message: err.message, should_retry: err.shouldRetry },
          { status: 409 },
        );
      }
      return Response.json(
        { code: "invalid_request", message: String(err), should_retry: false },
        { status: 500 },
      );
    }
  }

  async alarm(): Promise<void> {
    await this.engine.settleOrphanedOpenMarks(Date.now());
  }
}
