/**
 * Shared types, constants, error classes, and durable post-commit plans for
 * Cloudflare `ControlDO` (ADR 0009).
 */

export const CONTROL_DO_SCHEMA_VERSION = 2;
export const CONTROL_DO_SINGLETON_NAME = `control-v${CONTROL_DO_SCHEMA_VERSION}`;
export const CONTROL_VERSION = "0.0.2-edge";
export const MIN_COMPARE_EXECUTIONS = 2;
export const MAX_COMPARE_EXECUTIONS = 8;
export const MAX_GITHUB_WEBHOOK_BYTES = 1024 * 1024;
export const MAX_STEERING_GUIDANCE_BYTES = 16 * 1024;
export const PRESIGN_EXPIRES_SECONDS = 900;
export const PRESIGN_HEAD_EXPIRES_SECONDS = 300;
export const CONTENT_PROTOCOL_VERSION = 1;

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

export type ControlAgentAdapterKind =
  | "nanocode_anthropic"
  | "nanocode_openai"
  | "nanocode_antigravity";

export type GatewayModelProtocol =
  | "anthropic_messages"
  | "open_ai_responses"
  | "open_ai_chat_completions"
  | "google_antigravity";

export type GatewayLoginMode =
  | "api_key"
  | "claude_oauth"
  | "chat_gpt_oauth"
  | "google_oauth";

export interface ControlAgentProfile {
  adapter: ControlAgentAdapterKind;
  model: string;
  credentialRef: {
    mode: "api_key" | "subscription";
    source: { kind: "kata_login" } | { kind: "env_var"; var: string };
  };
  protocol: GatewayModelProtocol;
  loginMode: GatewayLoginMode;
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
  /** Shared control-plane bearer token authenticating `/control/v1/slices*` on tunneled gateways. */
  gatewayControlToken?: string | null;
  /** Worker-reachable HTTP(S) data-plane base URL per tunneled `gateway_id`. */
  gatewayTunnelDataUrls?: Record<string, string>;
  /** Named agent profiles mapping Starlark `agent = "<label>"` to adapter, model, protocol & login mode. */
  agents?: Record<string, ControlAgentProfile>;
  /** Cloudflare R2 S3-compatible endpoint, bucket, region, and access credentials. */
  r2Endpoint?: string | null;
  r2Bucket?: string | null;
  r2Region?: string | null;
  r2AccessKeyId?: string | null;
  r2SecretAccessKey?: string | null;
  /** Shared HMAC-SHA256 secret for `POST /api/v1/webhooks/github`. */
  githubWebhookSecret?: string | null;
  /** Optional shared bearer token for `/content/v1/presign/*` and `/content/v1/index/*` (`kata-worker --content-plane-token`). */
  contentPlaneToken?: string | null;
  /** Optional comma-separated lowercase emails authenticated via verified Cloudflare Access JWT as browser admins. */
  cfAccessOwnerEmails?: string[];
  /** Optional default 64-hex `EnvironmentId` / `PlatformId` for canonical `Capsule` assembly. */
  defaultEnvironmentIdHex?: string | null;
  defaultPlatformIdHex?: string | null;
  /** Optional fetch override for R2 HEAD / PUT requests in offline tests. */
  r2FetchFn?: (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;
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
  KATA_GATEWAY_CONTROL_TOKEN?: string;
  KATA_GATEWAY_TUNNEL_DATA_URLS?: string;
  KATA_AGENTS_JSON?: string;
  R2_ENDPOINT?: string;
  R2_BUCKET?: string;
  R2_REGION?: string;
  R2_ACCESS_KEY_ID?: string;
  R2_SECRET_ACCESS_KEY?: string;
  KATA_GITHUB_WEBHOOK_SECRET?: string;
  KATA_CONTENT_PLANE_TOKEN?: string;
  KATA_CF_ACCESS_OWNER_EMAILS?: string;
  DEFAULT_ENVIRONMENT_ID?: string;
  DEFAULT_PLATFORM_ID?: string;
  CONTROL_WASM_MODULE?: WebAssembly.Module;
}

export interface OpenAttemptRecord {
  attempt_id: string;
  uses_gateway_marks: boolean;
  has_external_effects: boolean;
  frame_written: boolean;
  execution_id?: string;
  runtime_stage?: string;
  base_stage?: string;
  slice_id?: string;
  capsule_id?: string;
  occurrence_id?: string;
}

export type WsKind = "node" | "effects" | "gateway" | "events";

export interface WsSessionMeta {
  kind: WsKind;
  authenticated: boolean;
  peerId?: string;
  peerPublicKeyHex?: string;
  nodeId?: string;
  nodeName?: string;
  gatewayId?: string;
  generation?: string;
  incarnation?: number;
  principal?: string;
  scope?: string;
  executionId?: string | null;
  edgeOwnerEmail?: string | null;
}

export interface R2RuntimeConfig {
  endpoint: string;
  bucket: string;
  region: string;
  accessKeyId: string;
  secretAccessKey: string;
}

export interface PendingRpc {
  ws: WebSocketLike;
  resolve: (value: unknown) => void;
  reject: (err: Error) => void;
}

export class GateAlreadyResolvedError extends Error {
  constructor(gateId: string) {
    super(`approval gate ${gateId} already resolved`);
  }
}

export class InputWaitAlreadyResolvedError extends Error {
  constructor(requestId: string) {
    super(`input wait ${requestId} already resolved`);
  }
}

export class CompileVerificationError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.code = code;
  }
}

export interface StepperPostCommitPlan {
  casBlobs: Array<{ objectId: string; bytesB64: string; sizeBytes: number }>;
  gatewaySliceGrants: Array<{
    gatewayId: string;
    sliceId: string;
    execId: string;
    runtimeStage: string;
    attemptId: string;
    nodeId: string;
    request: Record<string, unknown>;
    wsSendsAfterGrant: Array<{ ws: WebSocketLike; payload: string }>;
  }>;
  wsSends: Array<{ ws: WebSocketLike; payload: string }>;
  broadcasts: Array<{
    eventType: "ledger" | "progress" | "escrow";
    executionId: string;
    data: Record<string, unknown>;
    seq?: number;
  }>;
  needsAlarmReschedule: boolean;
  effectsRpcs: Array<{
    execId: string;
    effKind: "execute_workspace_effect" | "apply_work_delta" | "merge_work_fan_in";
    eff: Record<string, unknown>;
  }>;
  childSpawns: Array<{
    parentExecId: string;
    parentStage: string;
    childExecId: string;
    boundProgram: Record<string, unknown>;
    childParams: Array<{ name: string; value: unknown }>;
  }>;
  childCancels: Array<{ parentExecId: string; childIds: string[]; reason: string }>;
  parentWakeups: Array<{
    parentExecId: string;
    parentStageId: string;
    childExecId: string;
    terminalStatus: string;
    childOutput: unknown;
    childError: string | null;
  }>;
}

export function emptyPostCommitPlan(): StepperPostCommitPlan {
  return {
    casBlobs: [],
    gatewaySliceGrants: [],
    wsSends: [],
    broadcasts: [],
    needsAlarmReschedule: false,
    effectsRpcs: [],
    childSpawns: [],
    childCancels: [],
    parentWakeups: [],
  };
}

