/**
 * Generated wire types matching `crates/gateway-contract` (`kata-gateway-contract`)
 * and `cloudflare/generated/gateway-schemas.json` (ADR 0005 §3 & Layer 4).
 *
 * Single source of truth: `crates/gateway-contract/src/lib.rs`.
 * Regenerate schemas via `cargo run -p kata-gateway-bin -- --print-schemas > cloudflare/generated/gateway-schemas.json`.
 */

export const GATEWAY_PROTOCOL_VERSION = 2 as const;
export const GATEWAY_NODE_AUTH_DOMAIN = "kata.gateway.node.v1\0" as const;
export const MAX_AUTH_SKEW_MS = 30_000 as const;

export const HEADER_NODE_PUBKEY = "x-kata-node-pubkey" as const;
export const HEADER_NODE_SIG = "x-kata-node-sig" as const;
export const HEADER_NODE_TIMESTAMP = "x-kata-node-ts" as const;
export const HEADER_SLICE_ID = "x-kata-slice-id" as const;
export const HEADER_ATTEMPT_ID = "x-kata-attempt-id" as const;
export const HEADER_NODE_INCARNATION = "x-kata-node-incarnation" as const;
export const HEADER_LOGIN_MODE = "x-kata-login-mode" as const;
export const HEADER_SHOULD_RETRY = "x-should-retry" as const;
export const HEADER_SLICE_LOW_WATER = "x-kata-slice-low-water" as const;

export const ALLOWED_CLIENT_FORWARD_HEADERS: readonly string[] = [
  "content-type",
  "accept",
  "anthropic-version",
  "anthropic-beta",
  "openai-beta",
];

export type ModelProtocol =
  | "open_ai_responses"
  | "anthropic_messages"
  | "open_ai_chat_completions";

export type LoginMode = "api_key" | "chat_gpt_oauth";

export type GatewayRefusalCode =
  | "attempt_fenced"
  | "node_revoked"
  | "model_undeclared"
  | "login_mode_mismatch"
  | "endpoint_outside_protocol"
  | "deadline_passed"
  | "bound_exhausted"
  | "slice_grant_exhausted"
  | "bound_unprovable_after_unknown_usage"
  | "invalid_signature"
  | "invalid_request";

export interface GatewayErrorBody {
  code: GatewayRefusalCode;
  message: string;
  should_retry: boolean;
}

export interface ScopeBound {
  scope_id: string;
  max_tokens: number | null;
  max_cost_micros: number | null;
}

export interface ModelPricingRate {
  input_micro_usd_per_mtok: number;
  output_micro_usd_per_mtok: number;
  cache_read_micro_usd_per_mtok: number;
  cache_write_micro_usd_per_mtok: number;
}

export interface SliceGrantRequest {
  slice_id: string;
  attempt_id: string;
  lease_epoch: number;
  node_id: string;
  node_public_key_hex: string;
  node_incarnation: number;
  node_generation: number;
  protocol: ModelProtocol;
  login_mode: LoginMode;
  allowed_models: string[];
  deadline_unix_ms: number;
  scopes: ScopeBound[];
  grant_tokens: number | null;
  grant_cost_micros: number | null;
  model_rates?: Record<string, ModelPricingRate>;
}

export interface SliceGrantResponse {
  gateway_generation: number;
  slice_id: string;
  journaled_at_unix_ms: number;
}

export interface SliceRefillRequest {
  add_tokens: number;
  add_cost_micros: number;
  target_grant_tokens?: number | null;
  target_grant_cost_micros?: number | null;
}

export interface MarkUsage {
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens?: number;
  cache_creation_tokens?: number;
  cost_micros: number | null;
}

export type MarkTerminal =
  | { kind: "open" }
  | { kind: "completed"; usage: MarkUsage; delivered: boolean }
  | { kind: "rejected"; status_code: number; reason: string }
  | { kind: "not_forwarded"; reason: string }
  | { kind: "unknown"; reason: string; delivered: boolean };

export interface MarkRecord {
  gateway_generation: number;
  mark_seq: number;
  slice_id: string;
  attempt_id: string;
  model: string;
  protocol: ModelProtocol;
  opened_at_unix_ms: number;
  closed_at_unix_ms: number | null;
  terminal: MarkTerminal;
}

export interface SliceRevokeRequest {
  reason: string;
}

export interface SliceClosedResponse {
  gateway_generation: number;
  slice_id: string;
  marks: MarkRecord[];
  total_tokens_used: number;
  total_cost_micros_used: number;
  unspent_tokens_returned: number;
  unspent_cost_micros_returned: number;
  has_unknown_usage: boolean;
}

export interface NodeRevocationSyncRequest {
  node_id: string;
  node_public_key_hex: string;
  revoked_at_unix_ms: number;
  admission_seq?: number;
}

export interface NodeRevocationSyncResponse {
  node_id: string;
  node_public_key_hex: string;
  gateway_generation: number;
  mirrored_at_unix_ms: number;
}

export interface MirroredAdmittedNode {
  node_id: string;
  node_name: string;
  public_key_hex: string;
  slots: number;
  admitted_at_unix_ms: number;
}

export interface MirroredRevocation {
  node_id: string;
  node_name?: string;
  public_key_hex: string;
  revoked_at_unix_ms: number;
  mirrored_at_unix_ms: number;
}

export interface AdmissionMirrorSnapshot {
  admission_seq: number;
  admitted_nodes: MirroredAdmittedNode[];
  revoked_nodes: MirroredRevocation[];
}

export interface AdmissionMirrorSyncRequest {
  admission_seq: number;
  admitted_nodes: MirroredAdmittedNode[];
  revoked_nodes: MirroredRevocation[];
}

export type AdmissionMirrorSyncResponse =
  | {
      status: "accepted";
      admission_seq: number;
      gateway_generation: number;
      synced_at_unix_ms: number;
    }
  | {
      status: "admission_rolled_back";
      mirror: AdmissionMirrorSnapshot;
    };

export interface OAuthRefreshLockRequest {
  provider: string;
  holder_id: string;
  ttl_ms: number;
}

export interface OAuthRefreshLockResponse {
  acquired: boolean;
  current_holder_id: string;
  expires_at_unix_ms: number;
}

export type SliceEffectVerdict =
  | "proven_not_performed"
  | "outcome_reported"
  | "proven_ambiguous";

export function canonicalPathForProtocol(protocol: ModelProtocol): string {
  switch (protocol) {
    case "open_ai_responses":
      return "/v1/responses";
    case "anthropic_messages":
      return "/v1/messages";
    case "open_ai_chat_completions":
      return "/v1/chat/completions";
  }
}

export function protocolFromCanonicalPath(path: string): ModelProtocol | null {
  switch (path) {
    case "/v1/responses":
      return "open_ai_responses";
    case "/v1/messages":
      return "anthropic_messages";
    case "/v1/chat/completions":
      return "open_ai_chat_completions";
    default:
      return null;
  }
}

export function nodeRequestSigningBytes(
  method: string,
  canonicalPath: string,
  sliceId: string,
  attemptId: string,
  nodeIncarnation: number,
  timestampMs: number,
  bodySha256Hex: string,
): Uint8Array {
  const payload =
    `${GATEWAY_NODE_AUTH_DOMAIN}${method}\n${canonicalPath}\n${sliceId}\n` +
    `${attemptId}\n${nodeIncarnation}\n${timestampMs}\n${bodySha256Hex}`;
  return new TextEncoder().encode(payload);
}
