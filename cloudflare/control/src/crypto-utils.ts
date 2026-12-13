/**
 * Zero-dependency WebCrypto, ULID, Ed25519 envelope signing/verification,
 * GitHub HMAC-SHA256, and JSON/graph helpers for Cloudflare `ControlDO`.
 */

import { bytesToHex } from "./r2-presign.ts";
import {
  MAX_STEERING_GUIDANCE_BYTES,
  type ControlAgentAdapterKind,
  type ControlAgentProfile,
  type GatewayLoginMode,
  type GatewayModelProtocol,
  type SqlValue,
} from "./types.ts";

export function isHex64(value: unknown): value is string {
  return typeof value === "string" && /^[0-9a-fA-F]{64}$/.test(value.trim());
}

export function assertHex64(label: string, value: unknown): string {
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

/**
 * Parse comma-separated `<gateway_id>=<http(s)://...>` worker data-plane base URLs
 * from `KATA_GATEWAY_TUNNEL_DATA_URLS` fail-closed.
 */
export function parseGatewayTunnelDataUrls(raw: string | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (!raw || raw.trim().length === 0) return out;
  for (const part of raw.split(",")) {
    const entry = part.trim();
    if (!entry) continue;
    const eq = entry.indexOf("=");
    if (eq <= 0) {
      throw new Error(
        `Invalid KATA_GATEWAY_TUNNEL_DATA_URLS entry ${JSON.stringify(entry)}: expected '<gateway_id>=<url>'`,
      );
    }
    const gwId = validateGatewayId(entry.slice(0, eq).trim());
    const rawUrl = entry.slice(eq + 1).trim();
    let parsed: URL;
    try {
      parsed = new URL(rawUrl);
    } catch {
      throw new Error(
        `Invalid KATA_GATEWAY_TUNNEL_DATA_URLS[${gwId}] URL ${JSON.stringify(rawUrl)}: expected http:// or https:// URL`,
      );
    }
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      throw new Error(
        `Invalid KATA_GATEWAY_TUNNEL_DATA_URLS[${gwId}] URL ${JSON.stringify(rawUrl)}: expected http:// or https:// scheme`,
      );
    }
    if (Object.prototype.hasOwnProperty.call(out, gwId)) {
      throw new Error(`Duplicate gateway_id '${gwId}' in KATA_GATEWAY_TUNNEL_DATA_URLS`);
    }
    out[gwId] = rawUrl.replace(/\/+$/, "");
  }
  return out;
}

const ENV_VAR_NAME_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;

/**
 * Parse `KATA_AGENTS_JSON` into validated agent profiles matching `kata.toml` `[agents.<name>]`.
 * Fail-closed on malformed JSON, unknown adapters, empty models, or invalid credential shapes.
 */
export function parseControlAgentsJson(
  raw: string | undefined,
): Record<string, ControlAgentProfile> {
  const out: Record<string, ControlAgentProfile> = {};
  if (!raw || raw.trim().length === 0) return out;
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new Error(
      `Invalid KATA_AGENTS_JSON: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  if (!isPlainObject(parsed)) {
    throw new Error("Invalid KATA_AGENTS_JSON: expected top-level JSON object");
  }
  for (const [label, rawEntry] of Object.entries(parsed)) {
    const trimmedLabel = label.trim();
    if (!trimmedLabel) {
      throw new Error("Invalid KATA_AGENTS_JSON: agent label must be non-empty");
    }
    if (!isPlainObject(rawEntry)) {
      throw new Error(`Invalid KATA_AGENTS_JSON[${trimmedLabel}]: expected object`);
    }
    const adapterRaw = String(rawEntry.adapter ?? "").trim();
    let adapter: ControlAgentAdapterKind;
    let protocol: GatewayModelProtocol;
    if (adapterRaw === "nanocode_anthropic") {
      adapter = "nanocode_anthropic";
      protocol = "anthropic_messages";
    } else if (adapterRaw === "nanocode_openai") {
      adapter = "nanocode_openai";
      protocol = "open_ai_responses";
    } else if (adapterRaw === "nanocode_antigravity") {
      adapter = "nanocode_antigravity";
      protocol = "google_antigravity";
    } else {
      throw new Error(
        `Invalid KATA_AGENTS_JSON[${trimmedLabel}].adapter ${JSON.stringify(adapterRaw)}: expected nanocode_anthropic, nanocode_openai, or nanocode_antigravity`,
      );
    }
    const model = String(rawEntry.model ?? "").trim();
    if (!model) {
      throw new Error(`Invalid KATA_AGENTS_JSON[${trimmedLabel}].model: must be non-empty`);
    }
    const cred = rawEntry.credential;
    if (!isPlainObject(cred)) {
      throw new Error(
        `Invalid KATA_AGENTS_JSON[${trimmedLabel}].credential: expected { mode, source }`,
      );
    }
    const modeRaw = String(cred.mode ?? "").trim();
    const sourceRaw = String(cred.source ?? "").trim();
    if (modeRaw !== "api_key" && modeRaw !== "subscription") {
      throw new Error(
        `Invalid KATA_AGENTS_JSON[${trimmedLabel}].credential.mode ${JSON.stringify(modeRaw)}: expected 'api_key' or 'subscription'`,
      );
    }
    let credentialSource: { kind: "kata_login" } | { kind: "env_var"; var: string };
    if (sourceRaw === "kata_login") {
      credentialSource = { kind: "kata_login" };
    } else if (sourceRaw.startsWith("env:")) {
      const varName = sourceRaw.slice(4);
      if (!ENV_VAR_NAME_RE.test(varName)) {
        throw new Error(
          `Invalid KATA_AGENTS_JSON[${trimmedLabel}].credential.source ${JSON.stringify(sourceRaw)}: invalid env var name`,
        );
      }
      credentialSource = { kind: "env_var", var: varName };
    } else {
      throw new Error(
        `Invalid KATA_AGENTS_JSON[${trimmedLabel}].credential.source ${JSON.stringify(sourceRaw)}: expected 'kata_login' or 'env:<VAR>'`,
      );
    }
    let loginMode: GatewayLoginMode;
    if (modeRaw === "api_key") {
      loginMode = "api_key";
    } else if (adapter === "nanocode_anthropic") {
      loginMode = "claude_oauth";
    } else if (adapter === "nanocode_openai") {
      loginMode = "chat_gpt_oauth";
    } else {
      loginMode = "google_oauth";
    }
    out[trimmedLabel] = {
      adapter,
      model,
      credentialRef: { mode: modeRaw, source: credentialSource },
      protocol,
      loginMode,
    };
  }
  return out;
}

export function defaultRngHex32(): string {
  const buf = new Uint8Array(32);
  crypto.getRandomValues(buf);
  return bytesToHex(buf);
}

export function parseCsvList(raw: string | undefined): string[] {
  if (!raw) return [];
  return raw
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

export const EDGE_CF_OWNER_EMAIL_HEADER = "x-kata-edge-cf-owner-email";
export const EDGE_CF_OWNER_TS_HEADER = "x-kata-edge-cf-owner-ts";
export const EDGE_CF_OWNER_SIG_HEADER = "x-kata-edge-cf-owner-sig";
const EDGE_CF_OWNER_DOMAIN = "kata.cf.owner.v1\0";
const EDGE_CF_OWNER_MAX_SKEW_MS = 30_000;

/** Parse comma-separated lowercase owner email addresses for Cloudflare Access browser auth. */
export function parseCfAccessOwnerEmails(raw: string | undefined): string[] {
  if (!raw || raw.trim().length === 0) return [];
  const out: string[] = [];
  for (const part of raw.split(",")) {
    const email = part.trim().toLowerCase();
    if (!email) continue;
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      throw new Error(`Invalid KATA_CF_ACCESS_OWNER_EMAILS entry: ${JSON.stringify(email)}`);
    }
    if (!out.includes(email)) out.push(email);
  }
  return out;
}

/** Sign edge-verified Cloudflare Access owner identity forwarded from Worker to ControlDO. */
export async function signEdgeCfOwnerHeaders(
  signingKeyHex: string,
  email: string,
  nowMs: number,
): Promise<Record<string, string>> {
  const normEmail = email.trim().toLowerCase();
  const ts = String(Math.floor(nowMs));
  const key = await crypto.subtle.importKey(
    "raw",
    hexToBytes(signingKeyHex) as BufferSource,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign(
    "HMAC",
    key,
    new TextEncoder().encode(`${EDGE_CF_OWNER_DOMAIN}${normEmail}\0${ts}`),
  );
  return {
    [EDGE_CF_OWNER_EMAIL_HEADER]: normEmail,
    [EDGE_CF_OWNER_TS_HEADER]: ts,
    [EDGE_CF_OWNER_SIG_HEADER]: bytesToHex(new Uint8Array(sig)),
  };
}

/** Verify Worker-signed Cloudflare Access owner headers inside ControlDO (fail-closed). */
export async function verifyEdgeCfOwnerHeaders(
  request: Request,
  signingKeyHex: string,
  allowedEmails: string[],
  nowMs: number,
): Promise<string | null> {
  if (allowedEmails.length === 0) return null;
  const email = (request.headers.get(EDGE_CF_OWNER_EMAIL_HEADER) ?? "").trim().toLowerCase();
  const tsRaw = (request.headers.get(EDGE_CF_OWNER_TS_HEADER) ?? "").trim();
  const sigHex = (request.headers.get(EDGE_CF_OWNER_SIG_HEADER) ?? "").trim().toLowerCase();
  if (!email || !tsRaw || !isHex64(sigHex)) return null;
  if (!allowedEmails.includes(email)) return null;
  const tsNum = Number(tsRaw);
  if (!Number.isSafeInteger(tsNum) || Math.abs(nowMs - tsNum) > EDGE_CF_OWNER_MAX_SKEW_MS) {
    return null;
  }
  const key = await crypto.subtle.importKey(
    "raw",
    hexToBytes(signingKeyHex) as BufferSource,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const expectedSig = bytesToHex(
    new Uint8Array(
      await crypto.subtle.sign(
        "HMAC",
        key,
        new TextEncoder().encode(`${EDGE_CF_OWNER_DOMAIN}${email}\0${tsRaw}`),
      ),
    ),
  );
  return constantTimeEqualStrings(sigHex, expectedSig) ? email : null;
}

export function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

export const CROCKFORD_BASE32 = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/** Encode a canonical 26-char Crockford Base32 ULID matching Rust `ulid::Ulid`. */
export function encodeUlid(timestampMs: number, rngHex: string): string {
  const safeMs = BigInt(Math.max(0, Math.floor(timestampMs))) & ((1n << 48n) - 1n);
  const cleanedHex = rngHex.replace(/[^0-9a-fA-F]/g, "").padEnd(20, "0").slice(0, 20);
  const rand80 = BigInt(`0x${cleanedHex}`);

  const chars = new Array<string>(26);
  let t = safeMs;
  for (let i = 9; i >= 0; i -= 1) {
    chars[i] = CROCKFORD_BASE32[Number(t & 31n)];
    t >>= 5n;
  }
  let r = rand80;
  for (let i = 25; i >= 10; i -= 1) {
    chars[i] = CROCKFORD_BASE32[Number(r & 31n)];
    r >>= 5n;
  }
  return chars.join("");
}

/** Check whether `raw` is a syntactically valid 26-char Crockford Base32 ULID. */
export function isValidUlid(raw: string): boolean {
  return /^[0-7][0-9A-HJKMNP-TV-Z]{25}$/i.test(raw.trim());
}

/**
 * Return `raw` verbatim when it is already a canonical 26-char ULID; otherwise derive
 * a deterministic 26-char Crockford ULID so synthetic test execution IDs still cross
 * strict Rust `ulid::Ulid` wire boundaries cleanly.
 */
export function ensureWireUlid(raw: string, fallbackMs: number): string {
  const trimmed = raw.trim();
  if (isValidUlid(trimmed)) {
    return trimmed.toUpperCase();
  }
  // Deterministic 80-bit FNV-1a-derived hex suffix so identical synthetic IDs map identically.
  let h1 = 0xcbf29ce484222325n;
  let h2 = 0xaf63dc4c8601ec8cn;
  for (let i = 0; i < trimmed.length; i += 1) {
    const ch = BigInt(trimmed.charCodeAt(i));
    h1 = ((h1 ^ ch) * 0x100000001b3n) & ((1n << 64n) - 1n);
    h2 = ((h2 ^ (ch + 17n)) * 0x100000001b3n) & ((1n << 64n) - 1n);
  }
  const hex20 = (h1.toString(16).padStart(16, "0") + h2.toString(16).padStart(16, "0")).slice(0, 20);
  return encodeUlid(fallbackMs, hex20);
}

export function decodeBase64Bytes(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

export function encodeBase64Bytes(bytes: Uint8Array): string {
  let bin = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    bin += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(bin);
}

export function makeId(prefix: string, nowMs: number, rngHex: string): string {
  return `${prefix}-${nowMs.toString(36)}-${rngHex.slice(0, 12)}`;
}

export const BACKUP_EXPORT_TABLES = [
  "control_schema",
  "control_meta",
  "executions",
  "execution_transitions",
  "execution_approvals",
  "execution_steering",
  "nodes",
  "node_leases",
  "gateway_slices",
  "adopted_gateway_marks",
  "gateway_budget_scopes",
  "api_audit_log",
  "compile_requests",
  "execution_stepper_events",
  "execution_timers",
  "execution_children",
  "execution_input_waits",
  "cas_objects",
  "content_index",
  "triggers",
  "webhook_deliveries",
] as const;

export async function sha256HexBytes(bytes: Uint8Array): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", bytes as BufferSource);
  return bytesToHex(new Uint8Array(digest));
}

export function constantTimeEqualBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) return false;
  let diff = 0;
  for (let i = 0; i < a.byteLength; i += 1) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

export function constantTimeEqualStrings(a: string, b: string): boolean {
  const enc = new TextEncoder();
  return constantTimeEqualBytes(enc.encode(a), enc.encode(b));
}

export const EFFECTS_RPC_PROTOCOL_VERSION = 2;
export const EFFECTS_RPC_MAX_AUTH_SKEW_MS = 30_000;
export const DISPATCH_RETRY_DELAY_MS = 5_000;
export const ED25519_PKCS8_PREFIX = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
]);
export const ED25519_SPKI_PREFIX = new Uint8Array([
  0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
]);

export function hexToBytes(hexStr: string): Uint8Array | null {
  const clean = hexStr.trim();
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) return null;
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function decodeBase64UrlBytes(b64url: string): Uint8Array {
  const padded = b64url + "=".repeat((4 - (b64url.length % 4)) % 4);
  const b64 = padded.replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
  return out;
}

export async function importEd25519SigningKey(
  seedHex: string,
): Promise<{ privateKey: CryptoKey; publicKeyHex: string }> {
  const seed = hexToBytes(seedHex);
  if (!seed || seed.byteLength !== 32) {
    throw new Error("Ed25519 signing seed must be 32 bytes (64 hex chars)");
  }
  const pkcs8 = new Uint8Array(ED25519_PKCS8_PREFIX.length + 32);
  pkcs8.set(ED25519_PKCS8_PREFIX, 0);
  pkcs8.set(seed, ED25519_PKCS8_PREFIX.length);
  const privateKey = await crypto.subtle.importKey("pkcs8", pkcs8, "Ed25519", true, ["sign"]);
  const jwk = (await crypto.subtle.exportKey("jwk", privateKey)) as { x?: string };
  if (!jwk.x) throw new Error("Ed25519 key export missing public coordinate x");
  const publicKeyHex = bytesToHex(decodeBase64UrlBytes(jwk.x));
  return { privateKey, publicKeyHex };
}

/**
 * Sign an `EffectsRpcRequest` payload into an exact Rust `SignedRequestEnvelope`
 * (`crates/effects-rpc/src/protocol.rs`, protocol_version = 2).
 */
export async function signEffectsRpcRequestEnvelope(
  request: unknown,
  controlSigningKeyHex: string,
  timestampUnixMs: number,
  repo?: string | null,
): Promise<{
  protocol_version: number;
  control_pubkey_hex: string;
  timestamp_unix_ms: number;
  repo?: string;
  signature_hex: string;
  request_json: string;
}> {
  const requestJson = typeof request === "string" ? request : JSON.stringify(request);
  const bodySha = await sha256HexBytes(new TextEncoder().encode(requestJson));
  const repoLabel = repo ?? "";
  const preimage = new TextEncoder().encode(
    `kata-effects-rpc-v${EFFECTS_RPC_PROTOCOL_VERSION}\n${timestampUnixMs}\n${repoLabel}\n${bodySha}`,
  );
  const { privateKey, publicKeyHex } = await importEd25519SigningKey(controlSigningKeyHex);
  const sigBytes = new Uint8Array(
    await crypto.subtle.sign("Ed25519", privateKey, preimage as BufferSource),
  );
  return {
    protocol_version: EFFECTS_RPC_PROTOCOL_VERSION,
    control_pubkey_hex: publicKeyHex,
    timestamp_unix_ms: timestampUnixMs,
    ...(repo ? { repo } : {}),
    signature_hex: bytesToHex(sigBytes),
    request_json: requestJson,
  };
}

/**
 * Cryptographically verify a Rust `SignedResponseEnvelope` (`crates/effects-rpc/src/protocol.rs`)
 * against the authenticated effects peer's pinned Ed25519 verifying key and unwrap
 * `ServerFrame::FinalOk` / `ServerFrame::FinalErr`.
 */
export async function verifyEffectsRpcResponseEnvelope(
  envelope: unknown,
  expectedEffectsPubkeyHex: string,
  nowMs: number,
  maxSkewMs = EFFECTS_RPC_MAX_AUTH_SKEW_MS,
): Promise<unknown> {
  if (!isPlainObject(envelope)) {
    throw new Error("effects_rpc_response missing SignedResponseEnvelope object");
  }
  const proto = Number(envelope.protocol_version);
  if (proto !== EFFECTS_RPC_PROTOCOL_VERSION) {
    throw new Error(
      `unsupported effects rpc response protocol_version ${String(envelope.protocol_version)}`,
    );
  }
  const ts = Number(envelope.timestamp_unix_ms);
  if (!Number.isFinite(ts) || Math.abs(nowMs - ts) > maxSkewMs) {
    throw new Error(`effects rpc response timestamp skew exceeds ${maxSkewMs}ms`);
  }
  const gotPub =
    typeof envelope.effects_pubkey_hex === "string"
      ? envelope.effects_pubkey_hex.trim().toLowerCase()
      : "";
  const expectedPub = expectedEffectsPubkeyHex.trim().toLowerCase();
  if (!gotPub || !constantTimeEqualStrings(gotPub, expectedPub)) {
    throw new Error("effects rpc response pubkey does not match authenticated tunnel peer");
  }
  const pubBytes = hexToBytes(gotPub);
  const sigBytes =
    typeof envelope.signature_hex === "string" ? hexToBytes(envelope.signature_hex) : null;
  if (!pubBytes || pubBytes.byteLength !== 32 || !sigBytes || sigBytes.byteLength !== 64) {
    throw new Error("effects rpc response carries malformed pubkey or Ed25519 signature");
  }
  if (typeof envelope.response_json !== "string") {
    throw new Error("effects rpc response missing response_json");
  }
  const spki = new Uint8Array(ED25519_SPKI_PREFIX.length + 32);
  spki.set(ED25519_SPKI_PREFIX, 0);
  spki.set(pubBytes, ED25519_SPKI_PREFIX.length);
  const verifyingKey = await crypto.subtle.importKey("spki", spki, "Ed25519", false, ["verify"]);
  const bodySha = await sha256HexBytes(new TextEncoder().encode(envelope.response_json));
  const preimage = new TextEncoder().encode(
    `kata-effects-rpc-resp-v${proto}\n${ts}\n${bodySha}`,
  );
  const ok = await crypto.subtle.verify(
    "Ed25519",
    verifyingKey,
    sigBytes as BufferSource,
    preimage as BufferSource,
  );
  if (!ok) {
    throw new Error("effects rpc SignedResponseEnvelope Ed25519 verification failed");
  }
  const serverFrame = JSON.parse(envelope.response_json) as Record<string, unknown>;
  if (!isPlainObject(serverFrame) || typeof serverFrame.frame !== "string") {
    throw new Error("effects rpc response_json is not a valid ServerFrame");
  }
  if (serverFrame.frame === "final_err") {
    const errType = typeof serverFrame.error_type === "string" ? serverFrame.error_type : "";
    const errDetail =
      errType === "target_refusal" && typeof serverFrame.code === "string"
        ? `${serverFrame.code}: ${String(serverFrame.message ?? "")}`
        : errType === "kata" && typeof serverFrame.kind === "string"
          ? `${serverFrame.kind}: ${String(serverFrame.message ?? "")}`
          : typeof serverFrame.message === "string"
            ? serverFrame.message
            : JSON.stringify(serverFrame);
    throw new Error(`effects rpc final_err: ${errDetail}`);
  }
  if (serverFrame.frame !== "final_ok") {
    throw new Error(`unexpected effects rpc ServerFrame '${serverFrame.frame}'`);
  }
  return serverFrame;
}

export async function verifyGitHubHmacSha256(
  secret: string,
  signatureHeader: string | null,
  bodyBytes: Uint8Array,
): Promise<boolean> {
  if (!signatureHeader) return false;
  const trimmed = signatureHeader.trim();
  if (!trimmed.startsWith("sha256=")) return false;
  const hexSig = trimmed.slice("sha256=".length);
  if (!/^[0-9a-fA-F]{64}$/.test(hexSig)) return false;
  const provided = new Uint8Array(32);
  for (let i = 0; i < 32; i += 1) {
    provided[i] = Number.parseInt(hexSig.slice(i * 2, i * 2 + 2), 16);
  }
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const expected = new Uint8Array(
    await crypto.subtle.sign("HMAC", key, bodyBytes as BufferSource),
  );
  return constantTimeEqualBytes(provided, expected);
}

export function normalizeSha256ObjectId(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim().toLowerCase();
  const stripped = trimmed.endsWith(".sha256") ? trimmed.slice(0, -".sha256".length) : trimmed;
  if (!/^[0-9a-f]{64}$/.test(stripped)) return null;
  return stripped;
}

export function validateGuidanceText(raw: string): string | null {
  if (raw.includes("\0")) return "guidance must not contain NUL bytes";
  if (raw.trim().length === 0) return "guidance must not be empty or whitespace-only";
  const byteLen = new TextEncoder().encode(raw).byteLength;
  if (byteLen > MAX_STEERING_GUIDANCE_BYTES) {
    return `guidance exceeds 16 KiB limit (${byteLen} / ${MAX_STEERING_GUIDANCE_BYTES} bytes)`;
  }
  return null;
}

export function isPlainObject(v: unknown): v is Record<string, unknown> {
  return Boolean(v) && typeof v === "object" && !Array.isArray(v);
}

export function parseJsonSafe<T = unknown>(raw: SqlValue | undefined, fallback: T): T {
  if (raw === null || raw === undefined) return fallback;
  try {
    return JSON.parse(String(raw)) as T;
  } catch {
    return fallback;
  }
}

export function mapStageStatusForGraph(
  status: string,
): "pending" | "running" | "awaiting_approval" | "completed" | "failed" | "cancelled" | "skipped" {
  switch (status) {
    case "completed":
      return "completed";
    case "failed":
      return "failed";
    case "cancelled":
      return "cancelled";
    case "skipped":
      return "skipped";
    case "awaiting_approval":
    case "awaiting_input":
      return "awaiting_approval";
    case "running":
    case "awaiting_work_apply":
    case "awaiting_work_merge":
    case "awaiting_child":
    case "awaiting_fanout":
    case "awaiting_context":
    case "awaiting_memory":
    case "awaiting_timer":
      return "running";
    default:
      return "pending";
  }
}

export function inferGraphNodeKind(
  stageDef: Record<string, unknown> | undefined,
  stageId = "",
): "agent" | "shell" | "effect" | "sleep" | "subworkflow" | "memory" | "join" {
  if (!stageDef) {
    return stageId.startsWith("__parallel_join_") ? "join" : "shell";
  }
  const synthesized =
    typeof stageDef.synthesized === "string" ? stageDef.synthesized.toLowerCase() : "";
  if (
    synthesized === "parallel_join" ||
    synthesized === "paralleljoin" ||
    stageId.startsWith("__parallel_join_")
  ) {
    return "join";
  }
  const op = isPlainObject(stageDef.op) ? stageDef.op : null;
  const opAgent = typeof op?.agent === "string" ? op.agent.toLowerCase() : "";
  if (opAgent === "shell") return "shell";
  if (opAgent === "workspace_effect") return "effect";
  if (opAgent === "sleep") return "sleep";
  if (opAgent === "subworkflow") return "subworkflow";
  if (opAgent === "memory_snapshot") return "memory";
  const opKind = typeof op?.kind === "string" ? op.kind.toLowerCase() : "";
  const exec = isPlainObject(op?.execute) ? op.execute : null;
  const execKind = typeof exec?.kind === "string" ? exec.kind.toLowerCase() : "";
  if (opKind.includes("wait") || execKind.includes("wait") || opKind === "sleep") return "sleep";
  if (opKind.includes("invoke") || opKind.includes("subworkflow")) return "subworkflow";
  if (opKind.includes("effect") || execKind.includes("effect") || stageDef.workspace_effect) {
    return "effect";
  }
  if (opKind.includes("memory")) return "memory";
  if (opKind.includes("join") || opKind.includes("gate")) return "join";
  const env = isPlainObject(stageDef.invocation_envelope) ? stageDef.invocation_envelope : null;
  const agent = typeof env?.agent === "string" ? env.agent : opAgent;
  if (agent && agent !== "shell" && agent !== "command") return "agent";
  const cls = isPlainObject(stageDef.execution_class) ? stageDef.execution_class : null;
  if (cls && String(cls.computation ?? "").toLowerCase().includes("model")) return "agent";
  return "shell";
}

export async function parseJsonObject(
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

