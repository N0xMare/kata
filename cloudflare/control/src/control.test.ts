/**
 * Independent Native-vs-WASM Differential Parity Suite + Full `ControlDO`
 * End-to-End Suite (`cloudflare/control/src/control.test.ts`, ADR 0009 Part 2).
 *
 * Runs natively on Node 26+ with ZERO `npm install`:
 *   node --test cloudflare/control/src/control.test.ts
 */

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import {
  createHash,
  createHmac,
  createPrivateKey,
  createPublicKey,
  sign as edSign,
  verify as edVerify,
} from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  CONTROL_DO_SCHEMA_VERSION,
  CONTROL_DO_SINGLETON_NAME,
  ControlDOEngine,
  buildSignedR2HeadRequest,
  bytesToHex,
  casObjectKey,
  encodeUlid,
  isValidUlid,
  parseControlAgentsJson,
  parseGatewayTunnelDataUrls,
  parsePinnedGatewayPubkeys,
  presignR2ObjectUrl,
  presignR2Request,
  verifyR2CommittedObject,
  type SqlRow,
  type SqlStorageAdapter,
  type SqlValue,
  type WebSocketHostAdapter,
  type WebSocketLike,
} from "./control-do.ts";
import {
  MAX_WASM_STDIN_BYTES,
  assertSansIoWasmImports,
  dispatchControlCoreRaw,
  loadControlWasmModuleFromBytes,
  runSansIoWasmBytes,
} from "./wasm-bridge.ts";
import workerDefault, {
  ControlDO,
  createControlWorkerFetchHandler,
  type ControlWorkerEnv,
} from "./worker.ts";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../../..");
const WASM_RELEASE_PATH = join(
  REPO_ROOT,
  "target",
  "wasm32-wasip1",
  "wasm-release",
  "kata-control-wasm.wasm",
);
const WASM_PATH =
  process.env.KATA_CONTROL_WASM_PATH ||
  (existsSync(WASM_RELEASE_PATH)
    ? WASM_RELEASE_PATH
    : join(REPO_ROOT, "target", "wasm32-wasip1", "release", "kata-control-wasm.wasm"));
const NATIVE_BIN_PATH =
  process.env.KATA_CONTROL_NATIVE_BIN ||
  join(REPO_ROOT, "target", "debug", "kata-control-wasm");

const PKCS8_ED25519_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const SPKI_ED25519_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

function loadSharedWasm(): WebAssembly.Module {
  assert.ok(
    existsSync(WASM_PATH),
    `compiled WASM not found at ${WASM_PATH}; run \`just control-wasm-build\` first`,
  );
  return loadControlWasmModuleFromBytes(new Uint8Array(readFileSync(WASM_PATH)));
}

function runNativeControlBin(cmdJson: string): string {
  assert.ok(
    existsSync(NATIVE_BIN_PATH),
    `native kata-control-wasm binary not found at ${NATIVE_BIN_PATH}; run \`cargo build -p kata-control-wasm\` first`,
  );
  return execFileSync(NATIVE_BIN_PATH, [], {
    input: cmdJson,
    encoding: "utf8",
    maxBuffer: 16 * 1024 * 1024,
  });
}

function ed25519KeypairFromSeedByte(seedByte: number): {
  seedHex: string;
  publicKeyHex: string;
  privateKey: ReturnType<typeof createPrivateKey>;
  publicKey: ReturnType<typeof createPublicKey>;
} {
  const seed = Buffer.alloc(32, seedByte);
  const privateKey = createPrivateKey({
    key: Buffer.concat([PKCS8_ED25519_PREFIX, seed]),
    format: "der",
    type: "pkcs8",
  });
  const publicKey = createPublicKey(privateKey);
  const spki = publicKey.export({ format: "der", type: "spki" });
  const rawPub = spki.subarray(spki.length - 32);
  return {
    seedHex: seed.toString("hex"),
    publicKeyHex: rawPub.toString("hex"),
    privateKey,
    publicKey,
  };
}

function verifyEd25519Hex(publicKeyHex: string, msg: Uint8Array, sigHex: string): boolean {
  const pubKey = createPublicKey({
    key: Buffer.concat([SPKI_ED25519_PREFIX, Buffer.from(publicKeyHex, "hex")]),
    format: "der",
    type: "spki",
  });
  return edVerify(null, msg, pubKey, Buffer.from(sigHex, "hex"));
}

function canonicalJsonBytes(value: unknown): Uint8Array {
  const sort = (v: unknown): unknown => {
    if (Array.isArray(v)) return v.map(sort);
    if (v && typeof v === "object") {
      const out: Record<string, unknown> = {};
      for (const k of Object.keys(v as Record<string, unknown>).sort()) {
        const val = (v as Record<string, unknown>)[k];
        if (val !== undefined) out[k] = sort(val);
      }
      return out;
    }
    return v;
  };
  return new TextEncoder().encode(JSON.stringify(sort(value)));
}

function pushLenPrefixed(chunks: Buffer[], bytes: Buffer): void {
  const lenBuf = Buffer.alloc(8);
  lenBuf.writeBigUInt64BE(BigInt(bytes.length), 0);
  chunks.push(lenBuf, bytes);
}

function pushOptStrList(chunks: Buffer[], list: string[] | null): void {
  if (list === null) {
    chunks.push(Buffer.from([0x00]));
    return;
  }
  chunks.push(Buffer.from([0x01]));
  const cnt = Buffer.alloc(8);
  cnt.writeBigUInt64BE(BigInt(list.length), 0);
  chunks.push(cnt);
  for (const item of list) {
    pushLenPrefixed(chunks, Buffer.from(item, "utf8"));
  }
}

/** Independent JS implementation of `kata.v2.api.token` signing (zero Rust code shared). */
function mintApiTokenV2(opts: {
  privateKey: ReturnType<typeof createPrivateKey>;
  scope: "viewer" | "submitter" | "operator" | "admin";
  issuedFor: string;
  issuedAtMs: number;
  expiresAtMs: number | null;
  allowedRepos?: string[] | null;
  allowedWorkflows?: string[] | null;
  spendCapMicros?: number | null;
}): string {
  const scopeTag: Record<string, number> = {
    viewer: 0x01,
    submitter: 0x02,
    operator: 0x03,
    admin: 0x04,
  };
  const chunks: Buffer[] = [];
  pushLenPrefixed(chunks, Buffer.from("kata.v2.api.token", "utf8"));
  chunks.push(Buffer.from([scopeTag[opts.scope]]));
  pushLenPrefixed(chunks, Buffer.from(opts.issuedFor, "utf8"));

  const writeInstant = (ms: number) => {
    const secs = BigInt(Math.floor(ms / 1000));
    const nanos = (ms % 1000) * 1_000_000;
    const b = Buffer.alloc(12);
    b.writeBigInt64BE(secs, 0);
    b.writeUInt32BE(nanos, 8);
    chunks.push(b);
  };
  writeInstant(opts.issuedAtMs);
  if (opts.expiresAtMs !== null) {
    chunks.push(Buffer.from([0x01]));
    writeInstant(opts.expiresAtMs);
  } else {
    chunks.push(Buffer.from([0x00]));
  }
  pushOptStrList(chunks, opts.allowedRepos ?? null);
  pushOptStrList(chunks, opts.allowedWorkflows ?? null);
  if (opts.spendCapMicros !== undefined && opts.spendCapMicros !== null) {
    const b = Buffer.alloc(9);
    b[0] = 0x01;
    b.writeBigUInt64BE(BigInt(opts.spendCapMicros), 1);
    chunks.push(b);
  } else {
    chunks.push(Buffer.from([0x00]));
  }

  const sig = edSign(null, Buffer.concat(chunks), opts.privateKey);
  const tokenObj: Record<string, unknown> = {
    scope: opts.scope,
    issued_for: opts.issuedFor,
    issued_at: new Date(opts.issuedAtMs).toISOString(),
    expires_at: opts.expiresAtMs !== null ? new Date(opts.expiresAtMs).toISOString() : null,
    ...(opts.allowedRepos !== undefined && opts.allowedRepos !== null
      ? { allowed_repos: opts.allowedRepos }
      : {}),
    ...(opts.allowedWorkflows !== undefined && opts.allowedWorkflows !== null
      ? { allowed_workflows: opts.allowedWorkflows }
      : {}),
    ...(opts.spendCapMicros !== undefined && opts.spendCapMicros !== null
      ? { spend_cap_micros: opts.spendCapMicros }
      : {}),
    signature: bytesToHex(new Uint8Array(sig)),
  };
  return Buffer.from(JSON.stringify(tokenObj), "utf8").toString("base64url");
}

function signNodeHelloV3(
  payload: Record<string, unknown>,
  privateKey: ReturnType<typeof createPrivateKey>,
): Record<string, unknown> {
  const msg = Buffer.concat([
    Buffer.from("kata.node.session.v3\0node-hello\0", "utf8"),
    Buffer.from(JSON.stringify(payload), "utf8"),
  ]);
  const sig = edSign(null, msg, privateKey);
  return { payload, signature_hex: sig.toString("hex") };
}

function signTunnelHelloFrame(
  payload: Record<string, unknown>,
  role: "effects" | "gateway",
  privateKey: ReturnType<typeof createPrivateKey>,
): Record<string, unknown> {
  const domain =
    role === "effects" ? "kata.effects.tunnel.v1\0" : "kata.gateway.tunnel.v1\0";
  const msg = Buffer.concat([
    Buffer.from(`${domain}hello\0`, "utf8"),
    Buffer.from(canonicalJsonBytes(payload)),
  ]);
  const sig = edSign(null, msg, privateKey);
  return { kind: "tunnel_hello", payload, signature_hex: sig.toString("hex") };
}

function signEffectsRpcResponseEnvelope(
  serverFrame: Record<string, unknown>,
  privateKey: ReturnType<typeof createPrivateKey>,
  effectsPubkeyHex: string,
  timestampUnixMs: number,
): Record<string, unknown> {
  const responseJson = JSON.stringify(serverFrame);
  const bodySha = createHash("sha256").update(responseJson, "utf8").digest("hex");
  const preimage = Buffer.from(
    `kata-effects-rpc-resp-v2\n${timestampUnixMs}\n${bodySha}`,
    "utf8",
  );
  const sigHex = edSign(null, preimage, privateKey).toString("hex");
  return {
    protocol_version: 2,
    effects_pubkey_hex: effectsPubkeyHex,
    timestamp_unix_ms: timestampUnixMs,
    signature_hex: sigHex,
    response_json: responseJson,
  };
}

async function waitForSent(ws: MockWebSocket, prevLen: number): Promise<void> {
  const deadline = Date.now() + 2_000;
  for (let i = 0; i < 20 && ws.sent.length <= prevLen; i += 1) {
    await new Promise((r) => setImmediate(r));
  }
  while (ws.sent.length <= prevLen && Date.now() < deadline) {
    await new Promise((r) => setTimeout(r, 5));
  }
  assert.ok(ws.sent.length > prevLen, `expected websocket to receive frame beyond ${prevLen}`);
}

function makeNodeSqliteAdapter(): { db: DatabaseSync; adapter: SqlStorageAdapter } {
  const db = new DatabaseSync(":memory:");
  const adapter: SqlStorageAdapter = {
    exec(sql: string, ...bindings: SqlValue[]): SqlRow[] {
      const stmt = db.prepare(sql);
      if (stmt.columns().length > 0) {
        return stmt.all(...bindings) as SqlRow[];
      }
      stmt.run(...bindings);
      return [];
    },
  };
  return { db, adapter };
}

interface MockWebSocket extends WebSocketLike {
  sent: string[];
  closed: { code?: number; reason?: string } | null;
  tags: string[];
}

function makeMockWsHost(): {
  host: WebSocketHostAdapter;
  createSocket: () => MockWebSocket;
} {
  const all: MockWebSocket[] = [];
  return {
    host: {
      acceptWebSocket(ws: WebSocketLike, tags: string[] = []) {
        const m = ws as MockWebSocket;
        m.tags = [...tags];
        if (!all.includes(m)) all.push(m);
      },
      getWebSockets(tag?: string): WebSocketLike[] {
        return all.filter((s) => !s.closed && (!tag || s.tags.includes(tag)));
      },
    },
    createSocket(): MockWebSocket {
      let attachment: unknown = null;
      return {
        sent: [],
        closed: null,
        tags: [],
        send(data: string | ArrayBuffer | Uint8Array) {
          this.sent.push(
            typeof data === "string"
              ? data
              : new TextDecoder().decode(data instanceof Uint8Array ? data : new Uint8Array(data)),
          );
        },
        close(code?: number, reason?: string) {
          this.closed = { code, reason };
        },
        serializeAttachment(att: unknown) {
          attachment = structuredClone(att);
        },
        deserializeAttachment() {
          return attachment ? structuredClone(attachment) : null;
        },
      };
    },
  };
}

// ── Test 1: WASM bridge fail-closed import audit ──────────────────────────────
test("wasm-bridge refuses forged WASM importing clock_time_get, poll_oneoff, or path_open", () => {
  for (const forbidden of ["clock_time_get", "clock_res_get", "poll_oneoff", "path_open", "sock_accept"]) {
    const modName = Buffer.from("wasi_snapshot_preview1");
    const impName = Buffer.from(forbidden);
    const impBody = Buffer.concat([
      Buffer.from([1]),
      Buffer.from([modName.length]),
      modName,
      Buffer.from([impName.length]),
      impName,
      Buffer.from([0x00, 0x00]),
    ]);
    const wasm = Buffer.concat([
      Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]),
      Buffer.from([1, 4, 1, 0x60, 0, 0]),
      Buffer.from([2, impBody.length]),
      impBody,
    ]);
    assert.throws(
      () => loadControlWasmModuleFromBytes(new Uint8Array(wasm)),
      new RegExp(forbidden),
      `forged import ${forbidden} must be refused`,
    );
  }
  const realMod = loadSharedWasm();
  assertSansIoWasmImports(realMod);
});

// ── Test 2: Byte-for-byte Native Rust vs WASM Differential Parity ────────────
test("Native kata-control-wasm binary and WASM bridge produce byte-for-byte identical JSON across all command families", () => {
  const wasmMod = loadSharedWasm();
  const controlKp = ed25519KeypairFromSeedByte(0x11);
  const apiKp = ed25519KeypairFromSeedByte(0x22);
  const nodeKp = ed25519KeypairFromSeedByte(0x33);
  const peerKp = ed25519KeypairFromSeedByte(0x44);
  const nowMs = 1_700_000_000_000;

  const submitterToken = mintApiTokenV2({
    privateKey: apiKp.privateKey,
    scope: "submitter",
    issuedFor: "ci-bot",
    issuedAtMs: nowMs - 10_000,
    expiresAtMs: nowMs + 600_000,
    allowedRepos: ["org/kata"],
    allowedWorkflows: ["ci-gate"],
    spendCapMicros: 5_000_000,
  });

  const nodeHelloPayload = {
    protocol_version: 3,
    node_public_key_hex: nodeKp.publicKeyHex,
    node_nonce_hex: "11".repeat(32),
    generation: 2,
    incarnation: 1,
    release: "0.0.2+parity",
    executor_term_hex: "aa".repeat(32),
    isolation_class: "oci",
    build_cache_available: true,
    availability: "intermittent",
    suspend_window_ms: 120_000,
    containment_certified: true,
    subtree_clean: true,
    slots: 4,
    intake_schema_version: 1,
    prior_intake: [],
    mode: { kind: "hello" },
  };
  const nodeHello = signNodeHelloV3(nodeHelloPayload, nodeKp.privateKey);

  const effectsHello = signTunnelHelloFrame(
    {
      nonce_hex: "22".repeat(32),
      peer_id: "effects-1",
      protocol_version: 1,
      public_key_hex: peerKp.publicKeyHex,
      role: "effects",
      timestamp_unix_ms: nowMs,
    },
    "effects",
    peerKp.privateKey,
  );

  const gatewayHello = signTunnelHelloFrame(
    {
      gateway_id: "gw-res-1",
      nonce_hex: "33".repeat(32),
      peer_id: "gw-peer-1",
      protocol_version: 1,
      public_key_hex: peerKp.publicKeyHex,
      role: "gateway",
      timestamp_unix_ms: nowMs,
    },
    "gateway",
    peerKp.privateKey,
  );

  const vectors: Array<{ name: string; cmd: Record<string, unknown> }> = [
    { name: "get_schema", cmd: { op: "get_schema" } },
    {
      name: "auth_allow_submitter_constrained",
      cmd: {
        op: "authorize_request",
        verifying_key_hex: apiKp.publicKeyHex,
        bearer_token: `Bearer ${submitterToken}`,
        method: "POST",
        path: "/api/v1/executions",
        now_ms: nowMs,
        target_repo: "org/kata",
        target_workflow: "ci-gate",
      },
    },
    {
      name: "auth_deny_repo_not_allowed",
      cmd: {
        op: "authorize_request",
        verifying_key_hex: apiKp.publicKeyHex,
        bearer_token: submitterToken,
        method: "POST",
        path: "/api/v1/executions",
        now_ms: nowMs,
        target_repo: "org/evil",
        target_workflow: "ci-gate",
      },
    },
    {
      name: "auth_deny_audit_scope",
      cmd: {
        op: "authorize_request",
        verifying_key_hex: apiKp.publicKeyHex,
        bearer_token: submitterToken,
        method: "GET",
        path: "/api/v1/audit",
        now_ms: nowMs,
      },
    },
    {
      name: "verify_node_hello_intermittent_wiped_gen",
      cmd: {
        op: "verify_node_hello",
        hello: nodeHello,
        admitted_node: {
          node_id: "n-1",
          node_name: "laptop",
          public_key_hex: nodeKp.publicKeyHex,
          slots: 2,
          revoked: false,
          current_generation: 1,
          current_incarnation: 3,
          incarnation_lapsed: false,
        },
        prior_open_attempts: [
          {
            attempt_id: "att-off",
            uses_gateway_marks: false,
            has_external_effects: false,
            frame_written: true,
          },
          {
            attempt_id: "att-gw",
            uses_gateway_marks: true,
            has_external_effects: true,
            frame_written: true,
          },
          {
            attempt_id: "att-egress",
            uses_gateway_marks: false,
            has_external_effects: true,
            frame_written: true,
          },
        ],
        policy: {
          control_signing_key_hex: controlKp.seedHex,
          control_incarnation: 1,
          control_generation: 1,
          expected_release: "0.0.2+parity",
          expected_executor_term_hex: "aa".repeat(32),
          lease_ttl_ms: 20_000,
          renew_interval_ms: 5_000,
          restore_adoption_pending: false,
        },
        rng_hex: "77".repeat(32),
        now_ms: nowMs,
      },
    },
    {
      name: "verify_tunnel_hello_effects",
      cmd: {
        op: "verify_tunnel_hello",
        expected_role: "effects",
        hello: effectsHello,
        pinned_peer_public_keys_hex: [peerKp.publicKeyHex],
        control_signing_key_hex: controlKp.seedHex,
        rng_hex: "88".repeat(32),
        now_ms: nowMs,
      },
    },
    {
      name: "verify_tunnel_hello_gateway",
      cmd: {
        op: "verify_tunnel_hello",
        expected_role: "gateway",
        hello: gatewayHello,
        pinned_peer_public_keys_hex: [],
        pinned_gateway_public_keys_hex: { "gw-res-1": peerKp.publicKeyHex },
        control_signing_key_hex: controlKp.seedHex,
        rng_hex: "99".repeat(32),
        now_ms: nowMs,
      },
    },
    {
      name: "verify_tunnel_hello_gateway_spoof_refused",
      cmd: {
        op: "verify_tunnel_hello",
        expected_role: "gateway",
        hello: gatewayHello,
        pinned_peer_public_keys_hex: [peerKp.publicKeyHex],
        pinned_gateway_public_keys_hex: { "gw-other": peerKp.publicKeyHex },
        control_signing_key_hex: controlKp.seedHex,
        rng_hex: "99".repeat(32),
        now_ms: nowMs,
      },
    },
    {
      name: "verify_tunnel_hello_refused_skew",
      cmd: {
        op: "verify_tunnel_hello",
        expected_role: "gateway",
        hello: gatewayHello,
        pinned_peer_public_keys_hex: [],
        pinned_gateway_public_keys_hex: { "gw-res-1": peerKp.publicKeyHex },
        control_signing_key_hex: controlKp.seedHex,
        rng_hex: "99".repeat(32),
        now_ms: nowMs + 301_000,
      },
    },
    {
      name: "place_stage_intermittent_refused_for_agent",
      cmd: {
        op: "place_stage",
        request: {
          stage_id: "draft",
          work_kind: "agent",
          required_isolation: "oci",
          requires_build_cache: false,
        },
        nodes: [
          {
            node_id: "n-lap",
            node_name: "laptop",
            online: true,
            revoked: false,
            lease_lapsed: false,
            containment_certified: true,
            isolation_class: "oci",
            build_cache_available: true,
            availability: "intermittent",
            slots: 4,
            active_attempts: 0,
          },
        ],
      },
    },
    {
      name: "place_stage_offline_allowed_on_intermittent",
      cmd: {
        op: "place_stage",
        request: {
          stage_id: "test",
          work_kind: "offline_shell",
          required_isolation: "oci",
          requires_build_cache: true,
        },
        nodes: [
          {
            node_id: "n-lap",
            node_name: "laptop",
            online: true,
            revoked: false,
            lease_lapsed: false,
            containment_certified: true,
            isolation_class: "oci",
            build_cache_available: true,
            availability: "intermittent",
            slots: 4,
            active_attempts: 0,
          },
        ],
      },
    },
    {
      name: "compute_bundle_digest_canonical",
      cmd: {
        op: "compute_bundle_digest",
        source_files: {
          "z.star": "z = 1\n",
          "a.star": "a = 2\n",
        },
        entry_file: "a.star",
      },
    },
    {
      name: "escrow_mint_principal_tighten_only",
      cmd: {
        op: "escrow_mint_slice",
        slice_id: "sl-p1",
        gateway_id: "gw-res-1",
        gateway_generation: 7,
        execution_id: "ex-p1",
        attempt_id: "att-p1",
        node_id: "n-1",
        node_incarnation: 1,
        scopes: [],
        submitted_by: "ci-bot",
        principal_spend_cap_micros: 5_000,
        desired_chunk_tokens: 1_000,
        desired_chunk_cost_micros: 1_000,
        existing_scopes: [
          {
            scope_id: "principal:ci-bot",
            execution_id: null,
            token_limit: null,
            tokens_escrowed: 0,
            tokens_spent: 0,
            cost_limit_micros: 1_200,
            cost_escrowed_micros: 0,
            cost_spent_micros: 500,
            frozen_reason: null,
            created_at_ms: nowMs - 1000,
          },
        ],
        now_ms: nowMs,
      },
    },
    {
      name: "resolve_approval_gate_with_guidance",
      cmd: {
        op: "resolve_approval_gate",
        execution: {
          execution_id: "ex-1",
          workflow_name: "wf",
          status: "awaiting_approval",
          submitted_at_ms: nowMs - 1000,
          stages: [],
          next_transition_seq: 2,
        },
        gate: {
          gate_id: "g-1",
          execution_id: "ex-1",
          assignment_id: "att-1",
          stage_name: "review",
          reason: "sign-off",
          status: "pending",
          awaiting_since_ms: nowMs - 500,
        },
        approved: true,
        principal: "op-1",
        guidance: "check edge cases thoroughly",
        current_max_steering_seq: 0,
        now_ms: nowMs,
      },
    },
    {
      name: "mutate_execution_latch_pause",
      cmd: {
        op: "mutate_execution_latch",
        execution: {
          execution_id: "ex-1",
          workflow_name: "wf",
          status: "running",
          submitted_at_ms: nowMs - 1000,
          stages: [],
          next_transition_seq: 2,
        },
        latch_op: "pause",
        actor: "sub-1",
        has_active_attempts: false,
        now_ms: nowMs,
      },
    },
    {
      name: "compare_executions_ab",
      cmd: {
        op: "compare_executions",
        executions: [
          {
            execution_id: "ex-a",
            workflow_name: "wf",
            status: "completed",
            submitted_at_ms: 1000,
            started_at_ms: 1000,
            finished_at_ms: 2500,
            cost_micro_usd: 1200,
            gateway_settled_micro_usd: 1200,
            total_input_tokens: 100,
            total_output_tokens: 50,
            steering_count: 1,
            outputs: { build: { ok: true } },
            stages: [{ stage_id: "build", status: "completed", cost_micro_usd: 1200, input_tokens: 100, output_tokens: 50 }],
          },
          {
            execution_id: "ex-b",
            workflow_name: "wf",
            status: "completed",
            submitted_at_ms: 1000,
            started_at_ms: 1000,
            finished_at_ms: 1800,
            cost_micro_usd: 800,
            gateway_settled_micro_usd: 800,
            total_input_tokens: 80,
            total_output_tokens: 40,
            steering_count: 0,
            outputs: { build: { ok: false } },
            stages: [{ stage_id: "build", status: "completed", cost_micro_usd: 800, input_tokens: 80, output_tokens: 40 }],
          },
        ],
      },
    },
  ];

  for (const vec of vectors) {
    const cmdJson = JSON.stringify(vec.cmd);
    const nativeRaw = runNativeControlBin(cmdJson);
    const wasmResult = dispatchControlCoreRaw(wasmMod, cmdJson);
    assert.equal(
      wasmResult.rawJson,
      nativeRaw,
      `Native vs WASM JSON divergence on vector '${vec.name}'`,
    );
  }
});

// ── Test 3: Full ControlDO End-to-End (SQLite + WS Hibernation + Alarm + REST/SSE) ──
test("ControlDO end-to-end: schema gate, node handshake/offload/alarm, effects+gateway tunnels, RBAC, approval guidance, live steering, compare, audit, and R2 presign", async () => {
  const wasmMod = loadSharedWasm();
  let clockMs = 1_700_000_000_000;
  let rngSeq = 1;
  const alarms: number[] = [];

  const controlKp = ed25519KeypairFromSeedByte(0x51);
  const apiKp = ed25519KeypairFromSeedByte(0x52);
  const nodeKp = ed25519KeypairFromSeedByte(0x53);
  const effectsKp = ed25519KeypairFromSeedByte(0x54);
  const gatewayKp = ed25519KeypairFromSeedByte(0x55);
  const rogueKp = ed25519KeypairFromSeedByte(0x56);

  const { db, adapter } = makeNodeSqliteAdapter();
  const wsHarness = makeMockWsHost();
  const engine = new ControlDOEngine(
    adapter,
    wasmMod,
    {
      controlSigningKeyHex: controlKp.seedHex,
      apiVerifyingKeyHex: apiKp.publicKeyHex,
      expectedRelease: "0.0.2+edge-test",
      expectedExecutorTermHex: "ee".repeat(32),
      leaseTtlMs: 20_000,
      renewIntervalMs: 5_000,
      pinnedEffectsPeerPubkeysHex: [effectsKp.publicKeyHex],
      pinnedGatewayPeerPubkeysHex: { "gw-res-1": gatewayKp.publicKeyHex },
      nowFn: () => clockMs,
      rngHexFn: () => (rngSeq++).toString(16).padStart(64, "0"),
    },
    { setAlarm: (ts) => void alarms.push(ts) },
    wsHarness.host,
  );

  // Schema version gate refuses mismatched schema version.
  const badSqlite = makeNodeSqliteAdapter();
  badSqlite.adapter.exec("CREATE TABLE control_schema (id INTEGER PRIMARY KEY, schema_version INTEGER NOT NULL)");
  badSqlite.adapter.exec("INSERT INTO control_schema (id, schema_version) VALUES (1, 99)");
  assert.throws(
    () =>
      new ControlDOEngine(badSqlite.adapter, wasmMod, {
        controlSigningKeyHex: controlKp.seedHex,
        apiVerifyingKeyHex: apiKp.publicKeyHex,
        expectedRelease: "0.0.2+edge-test",
      }),
    /unsupported ControlDO schema_version=99/,
  );

  // Mint tokens for all 4 RBAC tiers.
  const viewerTok = mintApiTokenV2({
    privateKey: apiKp.privateKey,
    scope: "viewer",
    issuedFor: "viewer-1",
    issuedAtMs: clockMs - 1000,
    expiresAtMs: clockMs + 3_600_000,
  });
  const submitterTok = mintApiTokenV2({
    privateKey: apiKp.privateKey,
    scope: "submitter",
    issuedFor: "alice",
    issuedAtMs: clockMs - 1000,
    expiresAtMs: clockMs + 3_600_000,
    allowedRepos: ["org/kata"],
    allowedWorkflows: ["ship-it"],
    spendCapMicros: 2_000_000,
  });
  const operatorTok = mintApiTokenV2({
    privateKey: apiKp.privateKey,
    scope: "operator",
    issuedFor: "op-lead",
    issuedAtMs: clockMs - 1000,
    expiresAtMs: clockMs + 3_600_000,
  });
  const adminTok = mintApiTokenV2({
    privateKey: apiKp.privateKey,
    scope: "admin",
    issuedFor: "root-admin",
    issuedAtMs: clockMs - 1000,
    expiresAtMs: clockMs + 3_600_000,
  });

  const apiCall = (method: string, path: string, token?: string, body?: unknown) =>
    engine.handleHttpRequest(
      new Request(`https://ctrl.example.test${path}`, {
        method,
        headers: {
          ...(token ? { authorization: `Bearer ${token}` } : {}),
          ...(body !== undefined ? { "content-type": "application/json" } : {}),
        },
        ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
      }),
    );

  // 1. Public health + authenticated version.
  const health = await apiCall("GET", "/api/v1/health");
  assert.equal(health.status, 200);
  assert.equal(((await health.json()) as { schema_version: number }).schema_version, CONTROL_DO_SCHEMA_VERSION);

  assert.equal((await apiCall("GET", "/api/v1/version")).status, 401);
  assert.equal((await apiCall("GET", "/api/v1/version", viewerTok)).status, 200);

  // 2. Admin admits node; Operator refused 403.
  assert.equal(
    (
      await apiCall("POST", "/api/v1/nodes/admit", operatorTok, {
        node_id: "node-1",
        node_name: "box-1",
        public_key_hex: nodeKp.publicKeyHex,
        slots: 4,
      })
    ).status,
    403,
  );
  assert.equal(
    (
      await apiCall("POST", "/api/v1/nodes/admit", adminTok, {
        node_id: "node-1",
        node_name: "box-1",
        public_key_hex: nodeKp.publicKeyHex,
        slots: 4,
      })
    ).status,
    201,
  );

  // 3. Node outbound WS handshake (`NodeHello` v3) -> verified `ControlWelcome` + `LeaseRenew` + `CompileBundle`.
  const nodeWs = wsHarness.createSocket();
  engine.acceptInternalWebSocket("node", nodeWs);
  const nodeHello = signNodeHelloV3(
    {
      protocol_version: 3,
      node_public_key_hex: nodeKp.publicKeyHex,
      node_nonce_hex: "aa".repeat(32),
      generation: 1,
      incarnation: 1,
      release: "0.0.2+edge-test",
      executor_term_hex: "ee".repeat(32),
      isolation_class: "oci",
      build_cache_available: true,
      availability: "always_on",
      suspend_window_ms: 0,
      containment_certified: true,
      subtree_clean: true,
      slots: 4,
      intake_schema_version: 1,
      prior_intake: [],
      mode: { kind: "hello" },
    },
    nodeKp.privateKey,
  );
  await engine.handleWebSocketMessage(nodeWs, JSON.stringify(nodeHello));
  assert.equal(nodeWs.sent.length, 1);
  const welcomeResp = JSON.parse(nodeWs.sent[0]) as {
    type: string;
    payload: Record<string, unknown>;
    signature_hex: string;
  };
  assert.equal(welcomeResp.type, "welcome");
  const welcomeBytes = Buffer.concat([
    Buffer.from("kata.node.session.v3\0control-welcome\0", "utf8"),
    Buffer.from(JSON.stringify(welcomeResp.payload), "utf8"),
  ]);
  assert.equal(
    verifyEd25519Hex(controlKp.publicKeyHex, welcomeBytes, welcomeResp.signature_hex),
    true,
    "ControlWelcome signature must verify independently against control public key",
  );
  assert.ok(alarms.length >= 1, "node handshake must schedule DO lease-expiry alarm");

  // LeaseRenew extends lease & returns lease_granted.
  clockMs += 5_000;
  await engine.handleWebSocketMessage(
    nodeWs,
    JSON.stringify({ frame: "lease_renew", seq: 1, node_boottime_ns: clockMs * 1_000_000 }),
  );
  assert.equal(JSON.parse(nodeWs.sent[1]).frame, "lease_granted");

  // CompileBundle offload round-trip over hibernatable node WS (cryptographically Ed25519-signed).
  const { programJson: shipProgJson, programHash: shipProgHash } = buildCheckedExecutionProgramJson(
    wasmMod,
    { workflowName: "ship-it", stages: [{ id: "s", prompt: "hi" }] },
  );
  const compilePromise = engine.offloadCompileBundle(
    "node-1",
    { "main.star": "s = stage(id='s', prompt='hi')\nworkflow('ship-it', root=[s])\n" },
    "main.star",
    {},
  );
  const compileFrame = JSON.parse(nodeWs.sent[2]) as {
    frame: string;
    request_id: string;
    bundle_digest_hex: string;
  };
  assert.equal(compileFrame.frame, "compile_bundle");
  assert.equal(compileFrame.bundle_digest_hex.length, 64);
  const shipSig = signCompileBundleResultHex(
    nodeKp.privateKey,
    compileFrame.request_id,
    compileFrame.bundle_digest_hex,
    true,
    shipProgHash,
    null,
  );
  await engine.handleWebSocketMessage(
    nodeWs,
    JSON.stringify({
      frame: "bundle_compiled",
      request_id: compileFrame.request_id,
      bundle_digest_hex: compileFrame.bundle_digest_hex,
      program_digest_hex: shipProgHash,
      program_json: shipProgJson,
      signature_hex: shipSig,
    }),
  );
  const compiledRes = await compilePromise;
  assert.equal(compiledRes.program_digest_hex, shipProgHash);
  const compileRow = db
    .prepare("SELECT status, program_digest_hex FROM compile_requests WHERE request_id = ?")
    .get(compileFrame.request_id) as { status: string; program_digest_hex: string };
  assert.equal(compileRow.status, "compiled");
  assert.equal(compileRow.program_digest_hex, shipProgHash);

  // 4. Outbound Effects & Gateway WSS tunnels + multiplexed RPC + unpinned refusal.
  const effectsWs = wsHarness.createSocket();
  engine.acceptInternalWebSocket("effects", effectsWs);
  await engine.handleWebSocketMessage(
    effectsWs,
    JSON.stringify(
      signTunnelHelloFrame(
        {
          nonce_hex: "41".repeat(32),
          peer_id: "effects-home",
          protocol_version: 1,
          public_key_hex: effectsKp.publicKeyHex,
          role: "effects",
          timestamp_unix_ms: clockMs,
        },
        "effects",
        effectsKp.privateKey,
      ),
    ),
  );
  const effWelcome = JSON.parse(effectsWs.sent[0]) as {
    kind: string;
    payload: Record<string, unknown>;
    signature_hex: string;
  };
  assert.equal(effWelcome.kind, "tunnel_welcome");
  const effWelcomeMsg = Buffer.concat([
    Buffer.from("kata.effects.tunnel.v1\0welcome\0", "utf8"),
    Buffer.from(canonicalJsonBytes(effWelcome.payload)),
  ]);
  assert.equal(
    verifyEd25519Hex(controlKp.publicKeyHex, effWelcomeMsg, effWelcome.signature_hex),
    true,
  );
  await engine.handleWebSocketMessage(effectsWs, JSON.stringify({ kind: "ping", ts_ms: clockMs }));
  assert.equal(JSON.parse(effectsWs.sent[1]).kind, "pong");

  const beforeEffRpcLen = effectsWs.sent.length;
  const rpcPromise = engine.invokeEffectsRpc({ op: "workspace_head" });
  await waitForSent(effectsWs, beforeEffRpcLen);
  const rpcReq = JSON.parse(effectsWs.sent[effectsWs.sent.length - 1]) as {
    kind: string;
    stream_id: string;
    envelope: {
      protocol_version: number;
      control_pubkey_hex: string;
      timestamp_unix_ms: number;
      signature_hex: string;
      request_json: string;
    };
  };
  assert.equal(rpcReq.kind, "effects_rpc_request");
  assert.equal(rpcReq.envelope.protocol_version, 2);
  assert.equal(rpcReq.envelope.control_pubkey_hex, controlKp.publicKeyHex);
  const reqBodySha = createHash("sha256").update(rpcReq.envelope.request_json, "utf8").digest("hex");
  const reqPreimage = Buffer.from(
    `kata-effects-rpc-v2\n${rpcReq.envelope.timestamp_unix_ms}\n\n${reqBodySha}`,
    "utf8",
  );
  assert.equal(
    verifyEd25519Hex(controlKp.publicKeyHex, reqPreimage, rpcReq.envelope.signature_hex),
    true,
    "outgoing effects_rpc_request must carry valid Ed25519 SignedRequestEnvelope",
  );
  await engine.handleWebSocketMessage(
    effectsWs,
    JSON.stringify({
      kind: "effects_rpc_response",
      stream_id: rpcReq.stream_id,
      envelope: signEffectsRpcResponseEnvelope(
        { frame: "final_ok", head: "abc123" },
        effectsKp.privateKey,
        effectsKp.publicKeyHex,
        clockMs,
      ),
    }),
  );
  assert.deepEqual(await rpcPromise, { frame: "final_ok", head: "abc123" });

  const gwWs = wsHarness.createSocket();
  engine.acceptInternalWebSocket("gateway", gwWs);
  await engine.handleWebSocketMessage(
    gwWs,
    JSON.stringify(
      signTunnelHelloFrame(
        {
          gateway_id: "gw-res-1",
          nonce_hex: "42".repeat(32),
          peer_id: "gw-home",
          protocol_version: 1,
          public_key_hex: gatewayKp.publicKeyHex,
          role: "gateway",
          timestamp_unix_ms: clockMs,
        },
        "gateway",
        gatewayKp.privateKey,
      ),
    ),
  );
  assert.equal(JSON.parse(gwWs.sent[0]).kind, "tunnel_welcome");
  const gwHttpPromise = engine.invokeGatewayHttp("gw-res-1", "GET", "/control/v1/marks");
  const gwHttpReq = JSON.parse(gwWs.sent[1]) as { kind: string; request_id: string };
  assert.equal(gwHttpReq.kind, "gateway_http_request");
  await engine.handleWebSocketMessage(
    gwWs,
    JSON.stringify({
      kind: "gateway_http_response",
      request_id: gwHttpReq.request_id,
      status: 200,
      headers: [["content-type", "application/json"]],
      body_b64: Buffer.from("[]").toString("base64"),
    }),
  );
  const gwHttpResp = await gwHttpPromise;
  assert.equal(gwHttpResp.status, 200);

  // Unpinned tunnel peer is refused with `tunnel_refuse` (`unknown_peer`) and closed.
  const rogueWs = wsHarness.createSocket();
  engine.acceptInternalWebSocket("gateway", rogueWs);
  await engine.handleWebSocketMessage(
    rogueWs,
    JSON.stringify(
      signTunnelHelloFrame(
        {
          gateway_id: "gw-rogue",
          nonce_hex: "43".repeat(32),
          peer_id: "rogue",
          protocol_version: 1,
          public_key_hex: rogueKp.publicKeyHex,
          role: "gateway",
          timestamp_unix_ms: clockMs,
        },
        "gateway",
        rogueKp.privateKey,
      ),
    ),
  );
  const rogueRefuse = JSON.parse(rogueWs.sent[0]) as { kind: string; code: string };
  assert.equal(rogueRefuse.kind, "tunnel_refuse");
  assert.equal(rogueRefuse.code, "unknown_peer");
  assert.equal(rogueWs.closed?.code, 1008);

  // 5. Execution submit, principal spend cap persistence, approval guidance, live steering, compare, audit, SSE.
  assert.equal(
    (
      await apiCall("POST", "/api/v1/executions", submitterTok, {
        execution_id: "ex-bad",
        workflow_name: "ship-it",
        repo: "org/unauthorized",
      })
    ).status,
    403,
  );
  const sub1 = await apiCall("POST", "/api/v1/executions", submitterTok, {
    execution_id: "ex-1",
    workflow_name: "ship-it",
    repo: "org/kata",
    stage_ids: ["review"],
  });
  assert.equal(sub1.status, 201);
  const sub2 = await apiCall("POST", "/api/v1/executions", submitterTok, {
    execution_id: "ex-2",
    workflow_name: "ship-it",
    repo: "org/kata",
    stage_ids: ["review"],
  });
  assert.equal(sub2.status, 201);

  // Verify tighten-only `principal:alice` spend cap persisted in DO SQLite.
  const capRow = db
    .prepare("SELECT cost_limit_micros FROM gateway_budget_scopes WHERE scope_id = 'principal:alice'")
    .get() as { cost_limit_micros: number };
  assert.equal(capRow.cost_limit_micros, 2_000_000);

  // Park approval gate -> approve with guidance -> verify secret guidance never leaks into audit log.
  engine.parkApprovalGate({
    execution_id: "ex-1",
    gate_id: "gate-1",
    assignment_id: "att-1",
    stage_name: "review",
    reason: "needs sign-off",
  });
  const approvalsResp = await apiCall("GET", "/api/v1/approvals", viewerTok);
  assert.equal(approvalsResp.status, 200);
  const approvalsList = (await approvalsResp.json()) as Array<{ execution_id: string; assignment_id: string }>;
  assert.ok(Array.isArray(approvalsList), "GET /api/v1/approvals must return a bare array");
  assert.equal(approvalsList.length, 1);

  const approveResp = await apiCall("POST", "/api/v1/approvals/gate-1/approve", operatorTok, {
    guidance: "CONFIDENTIAL-GUIDANCE-TOKEN-9942: add property tests",
  });
  assert.equal(approveResp.status, 200);

  // Mark stage running on node-1 so live steering delivers to node-1 WS.
  db.prepare("UPDATE executions SET stages_json = ? WHERE execution_id = 'ex-1'").run(
    JSON.stringify([
      {
        stage_id: "review",
        status: "running",
        attempt_id: "att-live-1",
        node_id: "node-1",
        cost_micro_usd: 400,
        input_tokens: 50,
        output_tokens: 25,
      },
    ]),
  );
  const steerResp = await apiCall("POST", "/api/v1/executions/ex-1/steer", operatorTok, {
    guidance: "focus on error handling",
  });
  assert.equal(steerResp.status, 200);
  const steerBody = (await steerResp.json()) as { seq: number; delivered: boolean };
  assert.equal(steerBody.seq, 2);
  assert.equal(steerBody.delivered, true);
  const steerFrame = JSON.parse(nodeWs.sent[nodeWs.sent.length - 1]) as Record<string, unknown>;
  assert.deepEqual(
    steerFrame,
    {
      frame: "control",
      kind: "steer",
      data: {
        attempt_id: "att-live-1",
        seq: 2,
        guidance: "focus on error handling",
      },
    },
    "live steering must emit exact ControlToNodeFrame::Control(WorkerControl::Steer) wire JSON",
  );

  // Audit log is Admin-only and NEVER leaks raw guidance text.
  assert.equal((await apiCall("GET", "/api/v1/audit", operatorTok)).status, 403);
  const auditResp = await apiCall("GET", "/api/v1/audit", adminTok);
  assert.equal(auditResp.status, 200);
  const auditText = await auditResp.text();
  assert.ok(!auditText.includes("CONFIDENTIAL-GUIDANCE-TOKEN-9942"));
  assert.ok(auditText.includes("blake3="));

  // Cancel latch + compare + SSE events.
  assert.equal((await apiCall("POST", "/api/v1/executions/ex-2/cancel", submitterTok)).status, 200);
  const compareResp = await apiCall("GET", "/api/v1/executions/compare?ids=ex-1,ex-2", viewerTok);
  assert.equal(compareResp.status, 200);
  const cmpBody = (await compareResp.json()) as { executions: unknown[]; delta: { all_same_status: boolean } };
  assert.equal(cmpBody.executions.length, 2);
  assert.equal(cmpBody.delta.all_same_status, false);

  const sseResp = await apiCall("GET", "/api/v1/events", viewerTok);
  assert.equal(sseResp.status, 200);
  assert.equal(sseResp.headers.get("content-type"), "text/event-stream");
  assert.ok((await sseResp.text()).includes("event: transition"));

  // 6. DO `alarm()` lease expiry sweep lapses expired node-1 and closes its WS.
  clockMs += 30_000;
  const sweep = await engine.sweepExpiredLeases(clockMs);
  assert.equal(sweep.expired.length, 1);
  assert.equal(sweep.expired[0].node_id, "node-1");
  assert.equal(nodeWs.closed?.code, 1001);
  const leaseRow = db
    .prepare("SELECT lapsed FROM node_leases WHERE node_id = 'node-1'")
    .get() as { lapsed: number };
  assert.equal(leaseRow.lapsed, 1);

  // 7. Worker entrypoint + Cloudflare Access enforcement + ControlDO stub routing.
  const controlDo = new ControlDO(
    {
      storage: {
        sql: {
          exec(query: string, ...bindings: SqlValue[]) {
            return { toArray: () => adapter.exec(query, ...bindings) };
          },
        },
        async setAlarm() {},
      },
    },
    {
      KATA_CONTROL_SIGNING_KEY_HEX: controlKp.seedHex,
      KATA_API_VERIFYING_KEY_HEX: apiKp.publicKeyHex,
      KATA_EXPECTED_RELEASE: "0.0.2+edge-test",
      CONTROL_WASM_MODULE: wasmMod,
    },
  );
  const workerEnv: ControlWorkerEnv = {
    KATA_CONTROL_SIGNING_KEY_HEX: controlKp.seedHex,
    KATA_API_VERIFYING_KEY_HEX: apiKp.publicKeyHex,
    CF_ACCESS_SERVICE_CLIENT_ID: "svc-id-1",
    CF_ACCESS_SERVICE_CLIENT_SECRET: "svc-secret-1",
    CONTROL_DO: {
      idFromName: (name: string) => {
        assert.equal(name, CONTROL_DO_SINGLETON_NAME);
        return name;
      },
      get: () => ({
        fetch: (input: RequestInfo | URL, init?: RequestInit) =>
          controlDo.fetch(input instanceof Request ? input : new Request(input, init)),
      }),
    },
  };
  assert.equal(
    (await workerDefault.fetch(new Request("https://ctrl.example.test/api/v1/version"), workerEnv))
      .status,
    401,
  );
  assert.equal(
    (
      await workerDefault.fetch(
        new Request("https://ctrl.example.test/api/v1/version", {
          headers: {
            "cf-access-client-id": "svc-id-1",
            "cf-access-client-secret": "wrong-secret",
          },
        }),
        workerEnv,
      )
    ).status,
    403,
  );
  const liveViewerTok = mintApiTokenV2({
    privateKey: apiKp.privateKey,
    scope: "viewer",
    issuedFor: "viewer-live",
    issuedAtMs: Date.now() - 10_000,
    expiresAtMs: Date.now() + 3_600_000,
  });
  assert.equal(
    (
      await workerDefault.fetch(
        new Request("https://ctrl.example.test/api/v1/version", {
          headers: {
            "cf-access-client-id": "svc-id-1",
            "cf-access-client-secret": "svc-secret-1",
            authorization: `Bearer ${liveViewerTok}`,
          },
        }),
        workerEnv,
      )
    ).status,
    200,
  );

  // 8. R2 SigV4 presigner produces deterministic query-signed URL.
  const presigned = await presignR2ObjectUrl({
    endpoint: "https://acct123.r2.cloudflarestorage.com",
    bucket: "kata-cas",
    objectKey: "blobs/sha256/abcdef",
    method: "GET",
    accessKeyId: "AKIAEXAMPLE",
    secretAccessKey: "secret-example",
    expiresSeconds: 300,
    nowMs: 1_700_000_000_000,
  });
  assert.ok(presigned.startsWith("https://acct123.r2.cloudflarestorage.com/kata-cas/blobs/sha256/abcdef?"));
  assert.ok(presigned.includes("X-Amz-Algorithm=AWS4-HMAC-SHA256"));
  assert.ok(presigned.includes("X-Amz-Signature="));
});

test("wasm-bridge enforces 16 MiB stdin pre-check, EFAULT guest pointer bounds, and EFBIG stdout cap", () => {
  const wasmMod = loadSharedWasm();
  // 1. > 16 MiB stdin rejected BEFORE instantiating WASM.
  const huge = new Uint8Array(MAX_WASM_STDIN_BYTES + 1);
  assert.throws(() => runSansIoWasmBytes(wasmMod, huge), /exceeds hard cap/);

  // 2. Crafted minimal WASM calling fd_write(1, iovPtr=0, 1, nwrittenPtr=16) with iov={ptr,len}
  //    at memory[0..8], then exiting with proc_exit(errno).
  function buildFdWriteProbeWasm(bufPtr: number, bufLen: number): WebAssembly.Module {
    const uleb = (n: number): number[] => {
      const out: number[] = [];
      let v = n >>> 0;
      do {
        let b = v & 0x7f;
        v >>>= 7;
        if (v !== 0) b |= 0x80;
        out.push(b);
      } while (v !== 0);
      return out;
    };
    const sleb = (n: number): number[] => {
      const out: number[] = [];
      let v = n | 0;
      let more = true;
      while (more) {
        let b = v & 0x7f;
        v >>= 7;
        if ((v === 0 && (b & 0x40) === 0) || (v === -1 && (b & 0x40) !== 0)) {
          more = false;
        } else {
          b |= 0x80;
        }
        out.push(b);
      }
      return out;
    };
    const sec = (id: number, payload: number[]) => [id, ...uleb(payload.length), ...payload];
    const str = (s: string) => {
      const b = Array.from(new TextEncoder().encode(s));
      return [...uleb(b.length), ...b];
    };
    const types = [
      3,
      0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f, // type 0: fd_write
      0x60, 1, 0x7f, 0, // type 1: proc_exit
      0x60, 0, 0, // type 2: _start
    ];
    const imports = [
      2,
      ...str("wasi_snapshot_preview1"), ...str("fd_write"), 0x00, 0,
      ...str("wasi_snapshot_preview1"), ...str("proc_exit"), 0x00, 1,
    ];
    const funcs = [1, 2]; // 1 defined func (idx 2) of type 2
    const mem = [1, 0x00, 1]; // 1 page = 65536 bytes
    const exportsSec = [
      2,
      ...str("memory"), 0x02, 0,
      ...str("_start"), 0x00, 2,
    ];
    const body = [
      0, // 0 locals
      // memory[0..4] = bufPtr
      0x41, 0x00, 0x41, ...sleb(bufPtr), 0x36, 0x02, 0x00,
      // memory[4..8] = bufLen
      0x41, 0x04, 0x41, ...sleb(bufLen), 0x36, 0x02, 0x00,
      // call fd_write(1, 0, 1, 16) -> errno on stack -> call proc_exit(errno)
      0x41, 0x01, 0x41, 0x00, 0x41, 0x01, 0x41, 0x10, 0x10, 0x00,
      0x10, 0x01,
      0x0b,
    ];
    const code = [1, ...uleb(body.length), ...body];
    const bytes = new Uint8Array([
      0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
      ...sec(1, types),
      ...sec(2, imports),
      ...sec(3, funcs),
      ...sec(5, mem),
      ...sec(7, exportsSec),
      ...sec(10, code),
    ]);
    return new WebAssembly.Module(bytes);
  }

  // Out-of-bounds buffer pointer past 64 KiB linear memory returns WASI EFAULT (21).
  const oobMod = buildFdWriteProbeWasm(65_500, 100);
  const oobRes = runSansIoWasmBytes(oobMod, new Uint8Array());
  assert.equal(oobRes.exitCode, 21, "out-of-bounds fd_write must return WASI EFAULT (21)");

  // Valid buffer exceeding maxStdoutBytes returns WASI EFBIG (27).
  const capMod = buildFdWriteProbeWasm(32, 128);
  const capRes = runSansIoWasmBytes(capMod, new Uint8Array(), { maxStdoutBytes: 64 });
  assert.equal(capRes.exitCode, 27, "stdout exceeding cap must return WASI EFBIG (27)");
});

test("Worker edge authentication fails closed on missing/dummy Access config and cryptographically verifies RS256 CF Access JWTs", async () => {
  const wasmMod = loadSharedWasm();
  const controlKp = ed25519KeypairFromSeedByte(0x61);
  const apiKp = ed25519KeypairFromSeedByte(0x62);
  const { adapter } = makeNodeSqliteAdapter();

  // Startup key validation fails closed on missing/malformed signing or verifying keys.
  assert.throws(
    () =>
      new ControlDOEngine(adapter, wasmMod, {
        controlSigningKeyHex: "bad-key",
        apiVerifyingKeyHex: apiKp.publicKeyHex,
        expectedRelease: "0.0.2+edge-test",
      }),
    /Invalid KATA_CONTROL_SIGNING_KEY_HEX/,
  );
  assert.throws(
    () =>
      new ControlDOEngine(adapter, wasmMod, {
        controlSigningKeyHex: controlKp.seedHex,
        apiVerifyingKeyHex: "",
        expectedRelease: "0.0.2+edge-test",
      }),
    /Invalid KATA_API_VERIFYING_KEY_HEX/,
  );

  // Generate an ephemeral RS256 RSA keypair for CF Access JWT verification testing.
  const rsaPair = await crypto.subtle.generateKey(
    {
      name: "RSASSA-PKCS1-v1_5",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    },
    true,
    ["sign", "verify"],
  );
  const pubJwk = (await crypto.subtle.exportKey("jwk", rsaPair.publicKey)) as Record<string, unknown>;
  pubJwk.kid = "cf-test-kid-1";
  const jwksJson = JSON.stringify({ keys: [pubJwk] });

  const b64url = (v: Uint8Array | string) =>
    Buffer.from(typeof v === "string" ? v : v).toString("base64url");
  const signJwt = async (payload: Record<string, unknown>, kid = "cf-test-kid-1") => {
    const header = b64url(JSON.stringify({ alg: "RS256", typ: "JWT", kid }));
    const body = b64url(JSON.stringify(payload));
    const sig = await crypto.subtle.sign(
      "RSASSA-PKCS1-v1_5",
      rsaPair.privateKey,
      new TextEncoder().encode(`${header}.${body}`),
    );
    return `${header}.${body}.${b64url(new Uint8Array(sig))}`;
  };

  let nowSec = 1_700_000_100;
  const handler = createControlWorkerFetchHandler(
    () => ({ fetch: async () => new Response(JSON.stringify({ ok: true }), { status: 200 }) }),
    { nowSecFn: () => nowSec },
  );

  // 1. Missing Access config fails closed with 503 even when REQUIRE_CF_ACCESS is omitted.
  const baseEnv: ControlWorkerEnv = {
    KATA_CONTROL_SIGNING_KEY_HEX: controlKp.seedHex,
    KATA_API_VERIFYING_KEY_HEX: apiKp.publicKeyHex,
  };
  assert.equal(
    (await handler(new Request("https://ctrl.example.test/api/v1/version"), baseEnv)).status,
    503,
  );
  // Dummy JWT with no verifier configured MUST NOT pass.
  assert.equal(
    (
      await handler(
        new Request("https://ctrl.example.test/internal/node-ws", {
          headers: { upgrade: "websocket", "cf-access-jwt-assertion": "dummy" },
        }),
        { ...baseEnv, REQUIRE_CF_ACCESS: "true" },
      )
    ).status,
    503,
  );

  // 2. Configured JWT verifier rejects dummy, wrong aud, expired, future nbf, tampered sig; accepts valid RS256 JWT.
  const jwtEnv: ControlWorkerEnv = {
    ...baseEnv,
    CF_ACCESS_TEAM_DOMAIN: "kata-team.cloudflareaccess.com",
    CF_ACCESS_AUD: "aud-tag-123",
    CF_ACCESS_JWKS_JSON: jwksJson,
  };
  assert.equal(
    (
      await handler(
        new Request("https://ctrl.example.test/api/v1/version", {
          headers: { "cf-access-jwt-assertion": "dummy" },
        }),
        jwtEnv,
      )
    ).status,
    401,
  );

  const validJwt = await signJwt({
    iss: "https://kata-team.cloudflareaccess.com",
    aud: ["aud-tag-123"],
    sub: "ops@kata.test",
    nbf: nowSec - 10,
    exp: nowSec + 300,
  });
  assert.equal(
    (
      await handler(
        new Request("https://ctrl.example.test/api/v1/version", {
          headers: { "cf-access-jwt-assertion": validJwt },
        }),
        jwtEnv,
      )
    ).status,
    200,
  );

  // Tampered signature rejected 401.
  const tamperedJwt = `${validJwt.slice(0, -4)}AAAA`;
  assert.equal(
    (
      await handler(
        new Request("https://ctrl.example.test/api/v1/version", {
          headers: { "cf-access-jwt-assertion": tamperedJwt },
        }),
        jwtEnv,
      )
    ).status,
    401,
  );

  // Wrong aud rejected 401.
  const badAudJwt = await signJwt({
    iss: "https://kata-team.cloudflareaccess.com",
    aud: ["other-aud"],
    exp: nowSec + 300,
  });
  assert.equal(
    (
      await handler(
        new Request("https://ctrl.example.test/api/v1/version", {
          headers: { "cf-access-jwt-assertion": badAudJwt },
        }),
        jwtEnv,
      )
    ).status,
    401,
  );

  // Expired exp rejected 401.
  const expiredJwt = await signJwt({
    iss: "https://kata-team.cloudflareaccess.com",
    aud: ["aud-tag-123"],
    exp: nowSec - 1,
  });
  assert.equal(
    (
      await handler(
        new Request("https://ctrl.example.test/api/v1/version", {
          headers: { "cf-access-jwt-assertion": expiredJwt },
        }),
        jwtEnv,
      )
    ).status,
    401,
  );

  // Future nbf rejected 401.
  const futureNbfJwt = await signJwt({
    iss: "https://kata-team.cloudflareaccess.com",
    aud: ["aud-tag-123"],
    nbf: nowSec + 120,
    exp: nowSec + 300,
  });
  assert.equal(
    (
      await handler(
        new Request("https://ctrl.example.test/api/v1/version", {
          headers: { "cf-access-jwt-assertion": futureNbfJwt },
        }),
        jwtEnv,
      )
    ).status,
    401,
  );

  // 3. When BOTH service-token and JWT verification are configured (real Cloudflare
  //    Access Service Auth edge behavior), CF Access strips `cf-access-client-secret`,
  //    leaves `cf-access-client-id`, and injects RS256 `cf-access-jwt-assertion`.
  //    Valid edge-signed JWT must succeed (200); forged JWT must fail closed (401).
  const dualAccessEnv: ControlWorkerEnv = {
    ...jwtEnv,
    CF_ACCESS_SERVICE_CLIENT_ID: "svc-id-1",
    CF_ACCESS_SERVICE_CLIENT_SECRET: "svc-secret-1",
  };
  assert.equal(
    (
      await handler(
        new Request("https://ctrl.example.test/api/v1/version", {
          headers: {
            "cf-access-client-id": "svc-id-1",
            "cf-access-jwt-assertion": validJwt,
          },
        }),
        dualAccessEnv,
      )
    ).status,
    200,
  );
  assert.equal(
    (
      await handler(
        new Request("https://ctrl.example.test/api/v1/version", {
          headers: {
            "cf-access-client-id": "svc-id-1",
            "cf-access-jwt-assertion": tamperedJwt,
          },
        }),
        dualAccessEnv,
      )
    ).status,
    401,
  );

  // 4. App-hostname JWKS mode (`CF_ACCESS_TEAM_DOMAIN = "<app-host>"`) accepts
  //    `https://<team>.cloudflareaccess.com` issuer signed by the app's JWKS, and
  //    still rejects arbitrary non-Cloudflare-Access issuers.
  const appHostJwtEnv: ControlWorkerEnv = {
    ...baseEnv,
    CF_ACCESS_TEAM_DOMAIN: "ctrl.example.test",
    CF_ACCESS_AUD: "aud-tag-123",
    CF_ACCESS_JWKS_JSON: jwksJson,
  };
  assert.equal(
    (
      await handler(
        new Request("https://ctrl.example.test/api/v1/version", {
          headers: { "cf-access-jwt-assertion": validJwt },
        }),
        appHostJwtEnv,
      )
    ).status,
    200,
  );
  const badIssJwt = await signJwt({
    iss: "https://evil.example.invalid",
    aud: ["aud-tag-123"],
    exp: nowSec + 300,
  });
  assert.equal(
    (
      await handler(
        new Request("https://ctrl.example.test/api/v1/version", {
          headers: { "cf-access-jwt-assertion": badIssJwt },
        }),
        appHostJwtEnv,
      )
    ).status,
    401,
  );

  // GET /api/v1/health remains public, while POST /api/v1/health does NOT bypass Access.
  assert.equal(
    (await handler(new Request("https://ctrl.example.test/api/v1/health"), baseEnv)).status,
    200,
  );
  assert.equal(
    (
      await handler(
        new Request("https://ctrl.example.test/api/v1/health", { method: "POST" }),
        baseEnv,
      )
    ).status,
    503,
  );
});

test("ControlDO hibernation recovery, disconnect RPC rejection, authz guards, input validation, and R2 traversal refusal", async () => {
  const wasmMod = loadSharedWasm();
  const controlKp = ed25519KeypairFromSeedByte(0x71);
  const apiKp = ed25519KeypairFromSeedByte(0x72);
  const node1Kp = ed25519KeypairFromSeedByte(0x73);
  const node2Kp = ed25519KeypairFromSeedByte(0x74);
  const effectsKp = ed25519KeypairFromSeedByte(0x75);
  const gatewayKp = ed25519KeypairFromSeedByte(0x76);
  const gateway2Kp = ed25519KeypairFromSeedByte(0x77);

  // Per-gateway_id env parser refuses bare unbound keys, invalid gateway_ids, and duplicates.
  assert.throws(
    () => parsePinnedGatewayPubkeys(gatewayKp.publicKeyHex),
    /expected '<gateway_id>=<64-hex-pubkey>'/,
  );
  assert.throws(
    () => parsePinnedGatewayPubkeys(`BAD_UPPER=${gatewayKp.publicKeyHex}`),
    /Invalid KATA_GATEWAY_PEER_PUBKEYS_HEX gateway_id/,
  );
  assert.throws(
    () => parsePinnedGatewayPubkeys(`gw-a=${gatewayKp.publicKeyHex},gw-a=${gateway2Kp.publicKeyHex}`),
    /Duplicate gateway_id/,
  );
  assert.deepEqual(
    parsePinnedGatewayPubkeys(`gw-hib-1=${gatewayKp.publicKeyHex},gw-hib-2=${gateway2Kp.publicKeyHex}`),
    { "gw-hib-1": gatewayKp.publicKeyHex, "gw-hib-2": gateway2Kp.publicKeyHex },
  );

  let clockMs = 1_700_100_000_000;
  let rngSeq = 1;
  const nextRng = () => {
    const hex = (rngSeq++).toString(16).padStart(64, "a");
    return hex.slice(-64);
  };
  const { db, adapter } = makeNodeSqliteAdapter();
  const wsHarness = makeMockWsHost();
  const alarms: number[] = [];

  const mkConfig = () => ({
    controlSigningKeyHex: controlKp.seedHex,
    apiVerifyingKeyHex: apiKp.publicKeyHex,
    expectedRelease: "0.0.2+hib",
    leaseTtlMs: 20_000,
    renewIntervalMs: 5_000,
    pinnedEffectsPeerPubkeysHex: [effectsKp.publicKeyHex],
    pinnedGatewayPeerPubkeysHex: {
      "gw-hib-1": gatewayKp.publicKeyHex,
      "gw-hib-2": gateway2Kp.publicKeyHex,
    },
    nowFn: () => clockMs,
    rngHexFn: nextRng,
  });

  const engineBefore = new ControlDOEngine(
    adapter,
    wasmMod,
    mkConfig(),
    { setAlarm: (ts) => void alarms.push(ts) },
    wsHarness.host,
  );

  const adminTok = mintApiTokenV2({
    privateKey: apiKp.privateKey,
    scope: "admin",
    issuedFor: "admin",
    issuedAtMs: clockMs - 1000,
    expiresAtMs: clockMs + 3_600_000,
  });
  const opTok = mintApiTokenV2({
    privateKey: apiKp.privateKey,
    scope: "operator",
    issuedFor: "op",
    issuedAtMs: clockMs - 1000,
    expiresAtMs: clockMs + 3_600_000,
  });
  const viewerTok = mintApiTokenV2({
    privateKey: apiKp.privateKey,
    scope: "viewer",
    issuedFor: "viewer",
    issuedAtMs: clockMs - 1000,
    expiresAtMs: clockMs + 3_600_000,
  });

  const call = (eng: ControlDOEngine, method: string, path: string, token: string, rawBody?: string) =>
    eng.handleHttpRequest(
      new Request(`https://ctrl.example.test${path}`, {
        method,
        headers: {
          authorization: `Bearer ${token}`,
          ...(rawBody !== undefined ? { "content-type": "application/json" } : {}),
        },
        ...(rawBody !== undefined ? { body: rawBody } : {}),
      }),
    );

  // Strict /nodes/admit validation: bad JSON -> 400, slots < 1 -> 400, invalid pubkey -> 400, dup pubkey -> 409.
  assert.equal((await call(engineBefore, "POST", "/api/v1/nodes/admit", adminTok, "{bad")).status, 400);
  assert.equal(
    (
      await call(
        engineBefore,
        "POST",
        "/api/v1/nodes/admit",
        adminTok,
        JSON.stringify({
          node_id: "node-1",
          node_name: "box-1",
          public_key_hex: node1Kp.publicKeyHex,
          slots: 0,
        }),
      )
    ).status,
    400,
  );
  assert.equal(
    (
      await call(
        engineBefore,
        "POST",
        "/api/v1/nodes/admit",
        adminTok,
        JSON.stringify({
          node_id: "node-1",
          node_name: "box-1",
          public_key_hex: "not-hex",
          slots: 2,
        }),
      )
    ).status,
    400,
  );
  assert.equal(
    (
      await call(
        engineBefore,
        "POST",
        "/api/v1/nodes/admit",
        adminTok,
        JSON.stringify({
          node_id: "node-1",
          node_name: "box-1",
          public_key_hex: node1Kp.publicKeyHex,
          slots: 2,
        }),
      )
    ).status,
    201,
  );
  assert.equal(
    (
      await call(
        engineBefore,
        "POST",
        "/api/v1/nodes/admit",
        adminTok,
        JSON.stringify({
          node_id: "node-dup",
          node_name: "dup",
          public_key_hex: node1Kp.publicKeyHex,
          slots: 2,
        }),
      )
    ).status,
    409,
  );
  engineBefore.admitNodeRecord({
    node_id: "node-2",
    node_name: "box-2",
    public_key_hex: node2Kp.publicKeyHex,
    slots: 2,
  });

  // Authenticate node-1, node-2, effects, and gateway on engineBefore.
  const node1Ws = wsHarness.createSocket();
  engineBefore.acceptInternalWebSocket("node", node1Ws);
  await engineBefore.handleWebSocketMessage(
    node1Ws,
    JSON.stringify(
      signNodeHelloV3(
        {
          protocol_version: 3,
          node_public_key_hex: node1Kp.publicKeyHex,
          node_nonce_hex: "11".repeat(32),
          generation: 1,
          incarnation: 1,
          release: "0.0.2+hib",
          executor_term_hex: "ee".repeat(32),
          isolation_class: "oci",
          build_cache_available: true,
          availability: "always_on",
          suspend_window_ms: 0,
          containment_certified: true,
          subtree_clean: true,
          slots: 2,
          intake_schema_version: 1,
          prior_intake: [],
          mode: { kind: "hello" },
        },
        node1Kp.privateKey,
      ),
    ),
  );
  assert.equal(JSON.parse(node1Ws.sent[0]).type, "welcome");

  const node2Ws = wsHarness.createSocket();
  engineBefore.acceptInternalWebSocket("node", node2Ws);
  await engineBefore.handleWebSocketMessage(
    node2Ws,
    JSON.stringify(
      signNodeHelloV3(
        {
          protocol_version: 3,
          node_public_key_hex: node2Kp.publicKeyHex,
          node_nonce_hex: "12".repeat(32),
          generation: 1,
          incarnation: 1,
          release: "0.0.2+hib",
          executor_term_hex: "ee".repeat(32),
          isolation_class: "oci",
          build_cache_available: false,
          availability: "always_on",
          suspend_window_ms: 0,
          containment_certified: true,
          subtree_clean: true,
          slots: 2,
          intake_schema_version: 1,
          prior_intake: [],
          mode: { kind: "hello" },
        },
        node2Kp.privateKey,
      ),
    ),
  );
  assert.equal(JSON.parse(node2Ws.sent[0]).type, "welcome");

  const effectsWs = wsHarness.createSocket();
  engineBefore.acceptInternalWebSocket("effects", effectsWs);
  await engineBefore.handleWebSocketMessage(
    effectsWs,
    JSON.stringify(
      signTunnelHelloFrame(
        {
          nonce_hex: "21".repeat(32),
          peer_id: "effects-hib",
          protocol_version: 1,
          public_key_hex: effectsKp.publicKeyHex,
          role: "effects",
          timestamp_unix_ms: clockMs,
        },
        "effects",
        effectsKp.privateKey,
      ),
    ),
  );
  assert.equal(JSON.parse(effectsWs.sent[0]).kind, "tunnel_welcome");

  const gwWs = wsHarness.createSocket();
  engineBefore.acceptInternalWebSocket("gateway", gwWs);
  await engineBefore.handleWebSocketMessage(
    gwWs,
    JSON.stringify(
      signTunnelHelloFrame(
        {
          gateway_id: "gw-hib-1",
          nonce_hex: "22".repeat(32),
          peer_id: "gw-hib-peer",
          protocol_version: 1,
          public_key_hex: gatewayKp.publicKeyHex,
          role: "gateway",
          timestamp_unix_ms: clockMs,
        },
        "gateway",
        gatewayKp.privateKey,
      ),
    ),
  );
  assert.equal(JSON.parse(gwWs.sent[0]).kind, "tunnel_welcome");

  // Multi-gateway spoofing check: gateway2Kp (authorized ONLY for gw-hib-2) claiming gw-hib-1
  // MUST be refused fail-closed without superseding real gw-hib-1!
  const spoofGwWs = wsHarness.createSocket();
  engineBefore.acceptInternalWebSocket("gateway", spoofGwWs);
  await engineBefore.handleWebSocketMessage(
    spoofGwWs,
    JSON.stringify(
      signTunnelHelloFrame(
        {
          gateway_id: "gw-hib-1",
          nonce_hex: "23".repeat(32),
          peer_id: "gw-hib-2-spoof",
          protocol_version: 1,
          public_key_hex: gateway2Kp.publicKeyHex,
          role: "gateway",
          timestamp_unix_ms: clockMs,
        },
        "gateway",
        gateway2Kp.privateKey,
      ),
    ),
  );
  const spoofRefuse = JSON.parse(spoofGwWs.sent[0]) as { kind: string; code: string };
  assert.equal(spoofRefuse.kind, "tunnel_refuse");
  assert.equal(spoofRefuse.code, "unknown_peer");
  assert.equal(spoofGwWs.closed?.code, 1008);
  assert.equal(gwWs.closed, null, "real gw-hib-1 session MUST remain untouched on spoof attempt");

  // Admit execution and dispatch stage via engineBefore (populates node_leases.open_attempts_json!).
  assert.equal(
    (
      await call(
        engineBefore,
        "POST",
        "/api/v1/executions",
        adminTok,
        JSON.stringify({ execution_id: "ex-hib", workflow_name: "wf", stage_ids: ["s1"] }),
      )
    ).status,
    201,
  );
  const dispRes = engineBefore.dispatchStage({
    execution_id: "ex-hib",
    stage_id: "s1",
    work_kind: "agent",
    required_isolation: "oci",
    requires_build_cache: true,
    attempt_id: "att-hib-1",
  });
  assert.equal(dispRes.outcome, "dispatched");
  assert.equal(dispRes.node_id, "node-1");
  const openRow = db
    .prepare("SELECT open_attempts_json FROM node_leases WHERE node_id = 'node-1'")
    .get() as { open_attempts_json: string };
  assert.equal(JSON.parse(openRow.open_attempts_json).length, 1);

  // === SIMULATE DO HIBERNATION: instantiate brand-new ControlDOEngine over same SQLite + WS host ===
  const engineAfter = new ControlDOEngine(
    adapter,
    wasmMod,
    mkConfig(),
    { setAlarm: (ts) => void alarms.push(ts) },
    wsHarness.host,
  );

  // 1. Post-hibernation cluster status & nodes list reconstruct all live sockets from attachments.
  const statusResp = await call(engineAfter, "GET", "/api/v1/cluster/status", viewerTok);
  assert.equal(statusResp.status, 200);
  const statusJson = (await statusResp.json()) as {
    connected_nodes: string[];
    connected_effects_tunnels: string[];
    connected_gateway_tunnels: string[];
  };
  assert.deepEqual(statusJson.connected_nodes, ["node-1", "node-2"]);
  assert.deepEqual(statusJson.connected_effects_tunnels, ["effects-hib"]);
  assert.deepEqual(statusJson.connected_gateway_tunnels, ["gw-hib-1"]);

  // 2. Post-hibernation live steering delivers exact WorkerControl::Steer JSON over hibernated node1Ws.
  const steerResp = await call(
    engineAfter,
    "POST",
    "/api/v1/executions/ex-hib/steer",
    opTok,
    JSON.stringify({ guidance: "post-hibernation steer" }),
  );
  assert.equal(steerResp.status, 200);
  const steerJson = (await steerResp.json()) as { delivered: boolean; seq: number };
  assert.equal(steerJson.delivered, true);
  assert.deepEqual(JSON.parse(node1Ws.sent[node1Ws.sent.length - 1]), {
    frame: "control",
    kind: "steer",
    data: { attempt_id: "att-hib-1", seq: 1, guidance: "post-hibernation steer" },
  });

  // 3. Post-hibernation RPC over hibernated effects & gateway tunnels + immediate rejection on close.
  const beforeHibEffLen = effectsWs.sent.length;
  const effPromise = engineAfter.invokeEffectsRpc({ op: "ping_rpc" });
  await waitForSent(effectsWs, beforeHibEffLen);
  const effReq = JSON.parse(effectsWs.sent[effectsWs.sent.length - 1]) as { stream_id: string };
  await engineAfter.handleWebSocketMessage(
    effectsWs,
    JSON.stringify({
      kind: "effects_rpc_response",
      stream_id: effReq.stream_id,
      envelope: signEffectsRpcResponseEnvelope(
        { frame: "final_ok", ok: 1 },
        effectsKp.privateKey,
        effectsKp.publicKeyHex,
        clockMs,
      ),
    }),
  );
  assert.deepEqual(await effPromise, { frame: "final_ok", ok: 1 });

  const gwPending = engineAfter.invokeGatewayHttp("gw-hib-1", "GET", "/control/v1/marks");
  engineAfter.handleWebSocketClose(gwWs);
  await assert.rejects(gwPending, /websocket closed before response/);

  // 4. bundle_compiled refuses spoofed node (node-2 answering node-1's compile) & mismatched digest!
  const { programJson: hibProgJson, programHash: hibProgHash } = buildCheckedExecutionProgramJson(
    wasmMod,
    { workflowName: "hib-wf", stages: [{ id: "s1", prompt: "ok" }] },
  );
  const compilePending = engineAfter.offloadCompileBundle(
    "node-1",
    { "main.star": "x = 1\n" },
    "main.star",
  );
  const cmpFrame = JSON.parse(node1Ws.sent[node1Ws.sent.length - 1]) as {
    request_id: string;
    bundle_digest_hex: string;
  };
  // Node-2 tries to spoof reply for node-1's request -> ignored!
  await engineAfter.handleWebSocketMessage(
    node2Ws,
    JSON.stringify({
      frame: "bundle_compiled",
      request_id: cmpFrame.request_id,
      bundle_digest_hex: cmpFrame.bundle_digest_hex,
      program_digest_hex: "ff".repeat(32),
    }),
  );
  // Node-1 sends wrong bundle_digest_hex -> ignored!
  await engineAfter.handleWebSocketMessage(
    node1Ws,
    JSON.stringify({
      frame: "bundle_compiled",
      request_id: cmpFrame.request_id,
      bundle_digest_hex: "00".repeat(32),
      program_digest_hex: "ff".repeat(32),
    }),
  );
  const stillPending = db
    .prepare("SELECT status FROM compile_requests WHERE request_id = ?")
    .get(cmpFrame.request_id) as { status: string };
  assert.equal(stillPending.status, "pending");
  const hibSig = signCompileBundleResultHex(
    node1Kp.privateKey,
    cmpFrame.request_id,
    cmpFrame.bundle_digest_hex,
    true,
    hibProgHash,
    null,
  );
  await engineAfter.handleWebSocketMessage(
    node1Ws,
    JSON.stringify({
      frame: "bundle_compiled",
      request_id: cmpFrame.request_id,
      bundle_digest_hex: cmpFrame.bundle_digest_hex,
      program_digest_hex: hibProgHash,
      program_json: hibProgJson,
      signature_hex: hibSig,
    }),
  );
  assert.equal((await compilePending).program_digest_hex, hibProgHash);

  // 5. Revoked node cannot renew lease (`lease_renew` refused even if lease row is not yet lapsed).
  db.prepare("UPDATE nodes SET state = 'revoked' WHERE node_id = 'node-2'").run();
  await engineAfter.handleWebSocketMessage(
    node2Ws,
    JSON.stringify({ frame: "lease_renew", seq: 9, node_boottime_ns: clockMs * 1_000_000 }),
  );
  assert.equal(JSON.parse(node2Ws.sent[node2Ws.sent.length - 1]).frame, "revoked");
  assert.equal(node2Ws.closed?.code, 1008);

  // 6. Malformed JSON on /approve and /steer returns 400 (never silently swallowed).
  engineAfter.parkApprovalGate({
    execution_id: "ex-hib",
    gate_id: "gate-hib",
    assignment_id: "att-hib-1",
    stage_name: "s1",
    reason: "check",
  });
  assert.equal(
    (await call(engineAfter, "POST", "/api/v1/approvals/gate-hib/approve", opTok, "{bad")).status,
    400,
  );
  assert.equal(
    (await call(engineAfter, "POST", "/api/v1/executions/ex-hib/steer", opTok, "{bad")).status,
    400,
  );
  // Compare pre-validates count/uniqueness before SQLite lookup (nonexistent duplicate returns 400 not 404).
  assert.equal(
    (await call(engineAfter, "GET", "/api/v1/executions/compare?ids=missing,missing", viewerTok))
      .status,
    400,
  );
  assert.equal(
    (await call(engineAfter, "GET", "/api/v1/executions/compare?ids=only-one", viewerTok)).status,
    400,
  );

  // 7. Post-hibernation DO `alarm()` sweep settles open attempts and closes hibernated node1Ws.
  clockMs += 30_000;
  const hibSweep = await engineAfter.sweepExpiredLeases(clockMs);
  assert.equal(hibSweep.expired.some((e) => e.node_id === "node-1"), true);
  assert.equal(
    (hibSweep.expired.find((e) => e.node_id === "node-1")?.settled_actions ?? []).length,
    1,
    "alarm sweep must settle open_attempts_json tracked for node-1",
  );
  assert.equal(node1Ws.closed?.code, 1001);

  // 8. R2 presigner refuses path traversal, leading slashes, NUL, backslashes, and bad bucket names.
  for (const badKey of ["", "/leading", "../escape", "a/../b", "a/./b", "a\\b", "a\0b", "a/%2e%2e/b"]) {
    await assert.rejects(
      presignR2ObjectUrl({
        endpoint: "https://acct.r2.cloudflarestorage.com",
        bucket: "kata-cas",
        objectKey: badKey,
        method: "GET",
        accessKeyId: "AKIA",
        secretAccessKey: "SECRET",
        expiresSeconds: 60,
      }),
      /Invalid R2 objectKey/,
    );
  }
  await assert.rejects(
    presignR2ObjectUrl({
      endpoint: "https://acct.r2.cloudflarestorage.com",
      bucket: "../bad",
      objectKey: "ok/blob",
      method: "GET",
      accessKeyId: "AKIA",
      secretAccessKey: "SECRET",
      expiresSeconds: 60,
    }),
    /Invalid R2 bucket name/,
  );

  // 9. 63-bit node storage generation (> JS Number.MAX_SAFE_INTEGER = 2^53 - 1,
  //    as minted by real `kata-worker` ULID entropy) MUST authenticate losslessly
  //    across Hello, SQLite persistence, ControlWelcome signature, Resume, and alarm sweep!
  const largeGenStr = "117756266673860218";
  assert.notEqual(String(Number(largeGenStr)), largeGenStr, "fixture must exceed JS safe integer");
  const node3Kp = ed25519KeypairFromSeedByte(0x79);
  assert.equal(
    (
      await call(
        engineAfter,
        "POST",
        "/api/v1/nodes/admit",
        adminTok,
        JSON.stringify({
          node_id: "node-u63",
          node_name: "box-u63",
          public_key_hex: node3Kp.publicKeyHex,
          slots: 2,
        }),
      )
    ).status,
    201,
  );
  const buildSignedRawHello = (modeJson: string, nonceHex: string, subtreeClean: boolean) => {
    const payloadJson =
      `{"protocol_version":3,"node_public_key_hex":"${node3Kp.publicKeyHex}",` +
      `"node_nonce_hex":"${nonceHex}","generation":${largeGenStr},"incarnation":1,` +
      `"release":"0.0.2+hib","executor_term_hex":"${"ee".repeat(32)}",` +
      `"isolation_class":"oci","build_cache_available":false,"availability":"always_on",` +
      `"suspend_window_ms":0,"containment_certified":true,"subtree_clean":${subtreeClean},` +
      `"slots":2,"intake_schema_version":1,"prior_intake":[],"mode":${modeJson}}`;
    const msg = Buffer.concat([
      Buffer.from("kata.node.session.v3\0node-hello\0", "utf8"),
      Buffer.from(payloadJson, "utf8"),
    ]);
    const sigHex = edSign(null, msg, node3Kp.privateKey).toString("hex");
    return `{"payload":${payloadJson},"signature_hex":"${sigHex}"}`;
  };
  const node3Ws = wsHarness.createSocket();
  engineAfter.acceptInternalWebSocket("node", node3Ws);
  await engineAfter.handleWebSocketMessage(
    node3Ws,
    buildSignedRawHello('{"kind":"hello"}', "77".repeat(32), true),
  );
  assert.equal(node3Ws.sent.length, 1);
  const rawWelcome = node3Ws.sent[0];
  assert.ok(
    rawWelcome.includes(`"generation":${largeGenStr}`),
    `ControlWelcome must preserve exact 63-bit generation, got: ${rawWelcome}`,
  );
  // Extract exact verbatim `"payload":{...}` bytes and verify Ed25519 signature independently!
  const payloadMatch = rawWelcome.match(/"payload":(\{.*\}),"signature_hex":"([0-9a-f]{128})"/);
  assert.ok(payloadMatch, `unexpected welcome wire JSON: ${rawWelcome}`);
  assert.equal(
    verifyEd25519Hex(
      controlKp.publicKeyHex,
      Buffer.concat([
        Buffer.from("kata.node.session.v3\0control-welcome\0", "utf8"),
        Buffer.from(payloadMatch[1], "utf8"),
      ]),
      payloadMatch[2],
    ),
    true,
    "ControlWelcome wire signature MUST verify byte-for-byte with 63-bit generation",
  );
  // Reconnect with Resume carrying exact same 63-bit generation -> must succeed (not stale/rounded)!
  const node3ResumeWs = wsHarness.createSocket();
  engineAfter.acceptInternalWebSocket("node", node3ResumeWs);
  await engineAfter.handleWebSocketMessage(
    node3ResumeWs,
    buildSignedRawHello(
      '{"kind":"resume","held_attempts":[],"expected_control_incarnation":1,"expected_control_generation":1}',
      "88".repeat(32),
      false,
    ),
  );
  assert.equal(node3ResumeWs.sent.length, 1);
  assert.ok(
    node3ResumeWs.sent[0].includes('"type":"welcome"') &&
      node3ResumeWs.sent[0].includes(`"generation":${largeGenStr}`),
    `Resume with 63-bit generation must welcome cleanly, got: ${node3ResumeWs.sent[0]}`,
  );
});

test("ControlDO schema v2 creates all v2 tables/indexes and refuses pre-existing v1 DO SQLite fail-closed on boot", () => {
  assert.equal(CONTROL_DO_SCHEMA_VERSION, 2);
  assert.equal(CONTROL_DO_SINGLETON_NAME, "control-v2");

  const wasmMod = loadSharedWasm();
  const controlKp = ed25519KeypairFromSeedByte(0x81);
  const apiKp = ed25519KeypairFromSeedByte(0x82);

  // 1. Fresh v2 database creates every v2 table, column, and partial index.
  const fresh = makeNodeSqliteAdapter();
  new ControlDOEngine(fresh.adapter, wasmMod, {
    controlSigningKeyHex: controlKp.seedHex,
    apiVerifyingKeyHex: apiKp.publicKeyHex,
    expectedRelease: "0.0.2+v2-test",
  });

  const versionRow = fresh.db
    .prepare("SELECT schema_version FROM control_schema WHERE id = 1")
    .get() as { schema_version: number };
  assert.equal(versionRow.schema_version, 2);

  const tables = new Set(
    (
      fresh.db
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table'")
        .all() as Array<{ name: string }>
    ).map((r) => r.name),
  );
  for (const expectedTable of [
    "control_schema",
    "control_meta",
    "executions",
    "execution_stepper_events",
    "execution_timers",
    "execution_children",
    "execution_input_waits",
    "cas_objects",
    "triggers",
    "webhook_deliveries",
  ]) {
    assert.ok(tables.has(expectedTable), `missing v2 table '${expectedTable}'`);
  }

  const execCols = new Set(
    (fresh.db.prepare("PRAGMA table_info(executions)").all() as Array<{ name: string }>).map(
      (c) => c.name,
    ),
  );
  assert.ok(execCols.has("program_json"), "executions missing program_json column");
  assert.ok(execCols.has("stepper_snapshot_json"), "executions missing stepper_snapshot_json column");

  const indexes = new Set(
    (
      fresh.db
        .prepare("SELECT name FROM sqlite_master WHERE type = 'index'")
        .all() as Array<{ name: string }>
    ).map((r) => r.name),
  );
  for (const expectedIdx of [
    "idx_execution_timers_due",
    "idx_execution_children_parent",
    "idx_triggers_next_fire",
  ]) {
    assert.ok(indexes.has(expectedIdx), `missing v2 index '${expectedIdx}'`);
  }

  // 2. Regression: pre-existing v1 DO SQLite database MUST be refused fail-closed on boot
  //    without migrating or mutating any existing v1 table.
  const legacyV1 = makeNodeSqliteAdapter();
  legacyV1.db.exec(`
    CREATE TABLE control_schema (id INTEGER PRIMARY KEY CHECK (id = 1), schema_version INTEGER NOT NULL);
    INSERT INTO control_schema (id, schema_version) VALUES (1, 1);
    CREATE TABLE executions (execution_id TEXT PRIMARY KEY, workflow_name TEXT NOT NULL, status TEXT NOT NULL);
    INSERT INTO executions (execution_id, workflow_name, status) VALUES ('ex-v1', 'legacy', 'completed');
  `);

  assert.throws(
    () =>
      new ControlDOEngine(legacyV1.adapter, wasmMod, {
        controlSigningKeyHex: controlKp.seedHex,
        apiVerifyingKeyHex: apiKp.publicKeyHex,
        expectedRelease: "0.0.2+v2-test",
      }),
    /unsupported ControlDO schema_version=1 \(expected 2\).*control-v2/,
  );

  // Confirm v1 DB was left completely untouched (zero v2 tables created, schema_version still 1).
  const v1Row = legacyV1.db
    .prepare("SELECT schema_version FROM control_schema WHERE id = 1")
    .get() as { schema_version: number };
  assert.equal(v1Row.schema_version, 1);
  const v1Tables = new Set(
    (
      legacyV1.db
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table'")
        .all() as Array<{ name: string }>
    ).map((r) => r.name),
  );
  assert.equal(v1Tables.has("execution_stepper_events"), false);
  assert.equal(v1Tables.has("triggers"), false);
  assert.equal(v1Tables.has("cas_objects"), false);
});

test("r2-presign produces byte-identical SigV4 signatures to Rust r2_sigv4.rs (GET, PUT, HEAD) and verifies HEAD commits", async () => {
  // 1. PUT golden vector matching `crates/content-plane/src/r2_sigv4.rs::presign_put_binds_content_length_and_sha256_and_refuses_tampering`.
  const putNowMs = Date.UTC(2026, 11, 1, 12, 0, 0);
  const payload = new TextEncoder().encode("r2-presigned-payload");
  const digest = await crypto.subtle.digest("SHA-256", payload);
  const sha = bytesToHex(new Uint8Array(digest));
  assert.equal(sha, "921da07a9e9a6f8a66c508f6d9540691fe02bc926cda60e48d7f20e3ea40dcae");
  const objectKey = casObjectKey(sha);
  assert.equal(objectKey, `cas/92/${sha}.sha256`);

  const putSigned = await presignR2Request({
    method: "PUT",
    endpoint: "http://127.0.0.1:9999",
    bucket: "kata-cas",
    objectKey,
    region: "auto",
    accessKeyId: "kata-test-key",
    secretAccessKey: "kata-test-secret",
    nowMs: putNowMs,
    expiresSeconds: 120,
    putIntegrity: {
      contentLength: payload.byteLength,
      contentSha256Hex: sha.toUpperCase(), // normalized to lowercase
    },
  });
  assert.deepEqual(putSigned.requiredHeaders, {
    "content-length": "20",
    "x-amz-content-sha256": sha,
  });
  assert.equal(putSigned.expiresAtUnix, Math.floor(putNowMs / 1000) + 120);
  assert.ok(
    putSigned.url.includes("X-Amz-SignedHeaders=content-length%3Bhost%3Bx-amz-content-sha256"),
    `PUT must sign content-length;host;x-amz-content-sha256, got: ${putSigned.url}`,
  );
  assert.ok(
    putSigned.url.endsWith(
      "&X-Amz-Signature=13257bdc12cfa30b8eacc1ce0d98c25c24ee6a5e585963af2566bbf4ebe5f9cf",
    ),
    `PUT SigV4 signature diverged from r2_sigv4.rs golden vector: ${putSigned.url}`,
  );

  // 2. GET golden vector matching `crates/content-plane/src/r2_sigv4.rs::presign_get_matches_aws_sigv4_reference_vector`.
  const getNowMs = Date.UTC(2013, 4, 24, 0, 0, 0);
  const awsAccessKey = ["AKIA", "IOSFODNN7EXAMPLE"].join("");
  const awsSecretKey = ["wJalrXUtnFEMI/", "K7MDENG/", "bPxRfiCYEXAMPLEKEY"].join("");
  const getSigned = await presignR2Request({
    method: "GET",
    endpoint: "https://s3.amazonaws.com",
    bucket: "examplebucket",
    objectKey: "test.txt",
    region: "us-east-1",
    accessKeyId: awsAccessKey,
    secretAccessKey: awsSecretKey,
    nowMs: getNowMs,
    expiresSeconds: 86_400,
  });
  assert.deepEqual(getSigned.requiredHeaders, {});
  assert.ok(
    getSigned.url.startsWith("https://s3.amazonaws.com/examplebucket/test.txt?"),
    `unexpected GET base URL: ${getSigned.url}`,
  );
  assert.ok(
    getSigned.url.endsWith(
      "&X-Amz-Signature=733255ef022bec3f2a8701cd61d4b371f3f28c9f193a1f02279211d48d5193d7",
    ),
    `GET SigV4 signature diverged from r2_sigv4.rs golden vector: ${getSigned.url}`,
  );

  // 3. HEAD golden vector + zero-body commit verification helper.
  const headBuilt = await buildSignedR2HeadRequest({
    endpoint: "http://127.0.0.1:9999",
    bucket: "kata-cas",
    objectKey,
    region: "auto",
    accessKeyId: "kata-test-key",
    secretAccessKey: "kata-test-secret",
    nowMs: putNowMs,
    expiresSeconds: 120,
  });
  assert.equal(headBuilt.request.method, "HEAD");
  assert.equal(headBuilt.request.body, null);
  assert.ok(
    headBuilt.url.endsWith(
      "&X-Amz-Signature=3f64bd63fd6eff3c2d423de3a576854d8d1fcd06d845b0e7def36577df0b2aed",
    ),
    `HEAD SigV4 signature diverged from r2_sigv4.rs golden vector: ${headBuilt.url}`,
  );

  let seenMethod = "";
  const verifiedOk = await verifyR2CommittedObject({
    endpoint: "http://127.0.0.1:9999",
    bucket: "kata-cas",
    objectKey,
    region: "auto",
    accessKeyId: "kata-test-key",
    secretAccessKey: "kata-test-secret",
    nowMs: putNowMs,
    expiresSeconds: 120,
    expectedSizeBytes: 20,
    fetchFn: async (req) => {
      const r = req as Request;
      seenMethod = r.method;
      return new Response(null, { status: 200, headers: { "content-length": "20" } });
    },
  });
  assert.equal(seenMethod, "HEAD");
  assert.deepEqual(verifiedOk, { ok: true, sizeBytes: 20 });

  // Mismatched Content-Length, missing header, and 404 all fail closed.
  const verifiedMismatch = await verifyR2CommittedObject({
    endpoint: "http://127.0.0.1:9999",
    bucket: "kata-cas",
    objectKey,
    accessKeyId: "kata-test-key",
    secretAccessKey: "kata-test-secret",
    nowMs: putNowMs,
    expiresSeconds: 120,
    expectedSizeBytes: 20,
    fetchFn: async () => new Response(null, { status: 200, headers: { "content-length": "21" } }),
  });
  assert.equal(verifiedMismatch.ok, false);

  const verifiedMissing = await verifyR2CommittedObject({
    endpoint: "http://127.0.0.1:9999",
    bucket: "kata-cas",
    objectKey,
    accessKeyId: "kata-test-key",
    secretAccessKey: "kata-test-secret",
    nowMs: putNowMs,
    expiresSeconds: 120,
    expectedSizeBytes: 20,
    fetchFn: async () => new Response(null, { status: 404 }),
  });
  assert.equal(verifiedMissing.ok, false);
  assert.equal(verifiedMissing.status, 404);

  // 4. Fail-closed parameter guards: PUT without putIntegrity, GET with putIntegrity, bad expiry.
  await assert.rejects(
    presignR2Request({
      method: "PUT",
      endpoint: "http://127.0.0.1:9999",
      bucket: "kata-cas",
      objectKey,
      accessKeyId: "kata-test-key",
      secretAccessKey: "kata-test-secret",
      expiresSeconds: 120,
    }),
    /requires putIntegrity/,
  );
  await assert.rejects(
    presignR2Request({
      method: "GET",
      endpoint: "http://127.0.0.1:9999",
      bucket: "kata-cas",
      objectKey,
      accessKeyId: "kata-test-key",
      secretAccessKey: "kata-test-secret",
      expiresSeconds: 120,
      putIntegrity: { contentLength: 20, contentSha256Hex: sha },
    }),
    /must not specify putIntegrity/,
  );
  await assert.rejects(
    presignR2Request({
      method: "GET",
      endpoint: "http://127.0.0.1:9999",
      bucket: "kata-cas",
      objectKey,
      accessKeyId: "kata-test-key",
      secretAccessKey: "kata-test-secret",
      expiresSeconds: 604_801,
    }),
    /X-Amz-Expires/,
  );
});

// ── Helper: build a real checked ExecutionProgram JSON verified by WASM ──────
function buildCheckedExecutionProgramJson(
  wasmMod: WebAssembly.Module,
  opts: {
    workflowName: string;
    stages: Array<{
      id: string;
      prompt: string;
      agent?: string;
      isolation?: "oci" | "micro_vm";
      dependsOn?: string[];
      approvalRequired?: boolean;
      approvalReason?: string;
    }>;
  },
): { programJson: string; programHash: string; programObj: Record<string, unknown> } {
  const zeroHash = "00".repeat(32);
  const stagesMap: Record<string, unknown> = {};
  const edges: Array<{ from: string; to: string }> = [];
  for (const st of opts.stages) {
    const agent = st.agent ?? "shell";
    const isAgent = agent !== "shell";
    const deps = st.dependsOn ?? [];
    for (const d of deps) {
      edges.push({ from: d, to: st.id });
    }
    stagesMap[st.id] = {
      stage_id: st.id,
      op: {
        kind: "stage",
        agent,
        agent_label: agent,
        prompt_present: st.prompt.trim().length > 0,
        prompt_template: st.prompt,
      },
      contract_hash: zeroHash,
      depends_on: deps,
      outputs: [],
      policies: {
        cache_policy: "omitted",
        approval_required: Boolean(st.approvalRequired),
        ...(st.approvalReason ? { approval_reason: st.approvalReason } : {}),
        timeout_ms: 60_000,
        sandbox: {
          kind: "inline",
          data: {
            exec: { kind: "oci" },
            fs: { kind: "workspace_ro" },
            net: { kind: "offline" },
            ...(st.isolation ? { isolation: st.isolation } : {}),
          },
        },
        validate_retries: 0,
        cost_budget: { mode: "unlimited" },
        progress_visibility: "summary",
        exit_policy: "zero_success",
      },
      invocation_envelope: {
        topology_kind: "single",
        root: {
          kind: "root",
          role: st.id,
          agent,
          required: true,
        },
        children: [],
        dynamic_fanout: false,
      },
      execution_class: {
        computation: "process_action",
        determinism: isAgent ? "nondeterministic" : "deterministic",
        containment: "contained",
        workspace: "read_only",
        network: "offline",
        external_issuance: "none",
        pre_commit_recovery: "recompute_allowed",
      },
    };
  }

  const prog: Record<string, unknown> = {
    schema_version: 11,
    workflow_name: opts.workflowName,
    source: {
      format: "starlark",
      frontend: "starlark",
      normalized_definition_hash: "11".repeat(32),
      source_hash: "22".repeat(32),
      import_hashes: {},
      compiler: { compiler: "kata-test", evaluator: "starlark" },
    },
    program_hash: zeroHash,
    workflow_class: {
      schema_version: 1,
      id: zeroHash,
    },
    summary: {
      stage_count: opts.stages.length,
      edge_count: edges.length,
      review_loop_count: 0,
      sandbox_profile_count: 0,
      planned_invocation_count: opts.stages.length,
      worktree_isolated: true,
      human_request_count: 0,
      external_input_channel_count: 0,
      memory_selector_count: 0,
      memory_writeback_count: 0,
      validation_criterion_count: 0,
    },
    workflow_budget: { mode: "unlimited" },
    stages: stagesMap,
    edges,
    verifier: { status: "pass", diagnostics: [] },
  };

  // Ask WASM `verify_compiled_program` once with placeholder hash so it re-derives the exact BLAKE3 hash!
  const probe = dispatchControlCoreRaw(
    wasmMod,
    JSON.stringify({
      op: "verify_compiled_program",
      program_json: JSON.stringify(prog),
      program_digest_hex: zeroHash,
    }),
  ).parsed as { outcome: string; code?: string; reason?: string; program_hash?: string };

  let derivedHash = probe.program_hash ?? "";
  if (probe.outcome !== "valid") {
    const m = /re-derives ([0-9a-f]{64})/i.exec(String(probe.reason ?? ""));
    assert.ok(
      m,
      `failed to construct valid ExecutionProgram fixture: ${JSON.stringify(probe)}`,
    );
    derivedHash = m[1];
  }
  prog.program_hash = derivedHash;
  (prog.workflow_class as Record<string, unknown>).id = derivedHash;
  const programJson = JSON.stringify(prog);
  const verified = dispatchControlCoreRaw(
    wasmMod,
    JSON.stringify({
      op: "verify_compiled_program",
      program_json: programJson,
      program_digest_hex: derivedHash,
    }),
  ).parsed as { outcome: string; program_hash?: string };
  assert.equal(verified.outcome, "valid", `fixture must pass verify_compiled_program: ${JSON.stringify(verified)}`);
  return { programJson, programHash: derivedHash, programObj: prog };
}

function signCompileBundleResultHex(
  privateKey: ReturnType<typeof createPrivateKey>,
  requestId: string,
  bundleDigestHex: string,
  ok: boolean,
  programDigestHex: string | null,
  error: string | null,
): string {
  const chunks: Buffer[] = [Buffer.from("kata-compile-bundle-result-v1\0", "utf8")];
  const pushStr = (s: string) => {
    const bytes = Buffer.from(s, "utf8");
    const len = Buffer.alloc(8);
    len.writeBigUInt64LE(BigInt(bytes.length), 0);
    chunks.push(len, bytes);
  };
  const pushOpt = (s: string | null) => {
    if (s === null) {
      chunks.push(Buffer.from([0]));
    } else {
      chunks.push(Buffer.from([1]));
      pushStr(s);
    }
  };
  pushStr(requestId);
  pushStr(bundleDigestHex);
  chunks.push(Buffer.from([ok ? 1 : 0]));
  pushOpt(programDigestHex);
  pushOpt(error);
  return edSign(null, Buffer.concat(chunks), privateKey).toString("hex");
}

// ── Test 9: ComputeBundleDigestCommand full parity (subworkflows + expected_program_hash + deployment_facts) ──
test("ComputeBundleDigestCommand full native vs WASM parity with subworkflows, expected_program_hash, and deployment_facts_json", () => {
  const wasmMod = loadSharedWasm();
  const cmd = JSON.stringify({
    op: "compute_bundle_digest",
    source_files: {
      "main.star": "workflow('main', root=[stage(id='s1', prompt='echo 1')])\n",
      "sub/child.star": "workflow('child', root=[stage(id='c1', prompt='echo 2')])\n",
    },
    entry_file: "main.star",
    subworkflows: { child_pack: "sub/child.star" },
    expected_program_hash: "ab".repeat(32),
    deployment_facts_json: '{"region":"edge"}',
  });
  const nativeOut = runNativeControlBin(cmd);
  const wasmOut = dispatchControlCoreRaw(wasmMod, cmd).rawJson;
  assert.equal(wasmOut, nativeOut, "native vs WASM full bundle digest must match byte-for-byte");

  const minimalCmd = JSON.stringify({
    op: "compute_bundle_digest",
    source_files: {
      "main.star": "workflow('main', root=[stage(id='s1', prompt='echo 1')])\n",
      "sub/child.star": "workflow('child', root=[stage(id='c1', prompt='echo 2')])\n",
    },
    entry_file: "main.star",
  });
  const minimalOut = dispatchControlCoreRaw(wasmMod, minimalCmd).parsed as { bundle_digest_hex: string };
  const fullOut = JSON.parse(wasmOut) as { bundle_digest_hex: string };
  assert.notEqual(fullOut.bundle_digest_hex, minimalOut.bundle_digest_hex);
});

// ── Test 10: Full SourceBundle -> CompileBundle + Ed25519 verify + Cache -> InitDag -> Parallel + ApprovalGate -> Completed + Bare-Array Cockpit DTOs ──
test("ControlDO Wave 3 full DAG runner: SourceBundle offload + Ed25519 verify + cache + Parallel + ApprovalGate + bare-array Cockpit DTOs", async () => {
  const wasmMod = loadSharedWasm();
  const controlKp = ed25519KeypairFromSeedByte(0x61);
  const apiKp = ed25519KeypairFromSeedByte(0x62);
  const nodeKp = ed25519KeypairFromSeedByte(0x63);
  const { adapter } = makeNodeSqliteAdapter();
  const wsHarness = makeMockWsHost();
  let clockMs = 1_730_000_000_000;
  let rngSeq = 0;

  const engine = new ControlDOEngine(
    adapter,
    wasmMod,
    {
      controlSigningKeyHex: controlKp.seedHex,
      apiVerifyingKeyHex: apiKp.publicKeyHex,
      expectedRelease: "0.0.2+wave3",
      leaseTtlMs: 30_000,
      renewIntervalMs: 5_000,
      nowFn: () => clockMs,
      rngHexFn: () => (++rngSeq).toString(16).padStart(12, "0").padEnd(64, "a"),
    },
    { setAlarm: () => {} },
    wsHarness.host,
  );

  const adminTok = mintApiTokenV2({
    privateKey: apiKp.privateKey,
    scope: "admin",
    issuedFor: "ops-admin",
    issuedAtMs: clockMs - 5_000,
    expiresAtMs: clockMs + 3_600_000,
  });
  const submitterTok = mintApiTokenV2({
    privateKey: apiKp.privateKey,
    scope: "submitter",
    issuedFor: "ci-submitter",
    issuedAtMs: clockMs - 5_000,
    expiresAtMs: clockMs + 3_600_000,
  });
  const operatorTok = mintApiTokenV2({
    privateKey: apiKp.privateKey,
    scope: "operator",
    issuedFor: "ops-reviewer",
    issuedAtMs: clockMs - 5_000,
    expiresAtMs: clockMs + 3_600_000,
  });
  const viewerTok = mintApiTokenV2({
    privateKey: apiKp.privateKey,
    scope: "viewer",
    issuedFor: "cockpit-viewer",
    issuedAtMs: clockMs - 5_000,
    expiresAtMs: clockMs + 3_600_000,
  });

  const apiCall = (method: string, path: string, tok?: string, body?: unknown) =>
    engine.handleHttpRequest(
      new Request(`https://ctrl.example.test${path}`, {
        method,
        headers: {
          ...(tok ? { authorization: `Bearer ${tok}` } : {}),
          ...(body !== undefined ? { "content-type": "application/json" } : {}),
        },
        ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
      }),
    );

  // Health includes control_plane: "cloudflare-do" and status: "ok".
  const health = (await (await apiCall("GET", "/api/v1/health")).json()) as Record<string, unknown>;
  assert.equal(health.status, "ok");
  assert.equal(health.control_plane, "cloudflare-do");
  assert.equal(health.events_ws, true);

  const bundlePayload = {
    source_bundle: {
      entry: "main.star",
      files: {
        "main.star":
          "a = stage(id='build_a', prompt='echo A')\nb = stage(id='build_b', prompt='echo B')\nd = stage(id='deploy', prompt='echo DEPLOY', depends_on=[a, b], approval_required=True)\nworkflow('release-dag', root=[a, b, d])\n",
      },
    },
  };

  // 1. No online worker -> 503 no_compile_worker_available.
  const noWorkerResp = await apiCall("POST", "/api/v1/executions", submitterTok, bundlePayload);
  assert.equal(noWorkerResp.status, 503);

  // 2. Admit & connect worker node-1.
  assert.equal(
    (
      await apiCall("POST", "/api/v1/nodes/admit", adminTok, {
        node_id: "node-w3",
        node_name: "worker-w3",
        public_key_hex: nodeKp.publicKeyHex,
        slots: 4,
      })
    ).status,
    201,
  );
  const nodeWs = wsHarness.createSocket();
  engine.acceptInternalWebSocket("node", nodeWs);
  await engine.handleWebSocketMessage(
    nodeWs,
    JSON.stringify(
      signNodeHelloV3(
        {
          protocol_version: 3,
          node_public_key_hex: nodeKp.publicKeyHex,
          node_nonce_hex: "11".repeat(32),
          generation: 1,
          incarnation: 1,
          release: "0.0.2+wave3",
          executor_term_hex: "aa".repeat(32),
          isolation_class: "oci",
          build_cache_available: true,
          availability: "always_on",
          suspend_window_ms: 0,
          containment_certified: true,
          subtree_clean: true,
          slots: 4,
          intake_schema_version: 1,
          prior_intake: [],
          mode: { kind: "hello" },
        },
        nodeKp.privateKey,
      ),
    ),
  );
  assert.equal(JSON.parse(nodeWs.sent[0]).type, "welcome");

  // Build real checked ExecutionProgram: parallel (build_a, build_b) -> approval-gated deploy!
  const { programJson, programHash } = buildCheckedExecutionProgramJson(wasmMod, {
    workflowName: "release-dag",
    stages: [
      { id: "build_a", prompt: "echo A" },
      { id: "build_b", prompt: "echo B" },
      {
        id: "deploy",
        prompt: "echo DEPLOY",
        dependsOn: ["build_a", "build_b"],
        approvalRequired: true,
        approvalReason: "production sign-off required",
      },
    ],
  });

  // 3. Forged BundleCompiled signature is refused 400 fail-closed!
  const badCompilePromise = apiCall("POST", "/api/v1/executions", submitterTok, bundlePayload);
  await new Promise((r) => setImmediate(r));
  const badCmpFrame = JSON.parse(nodeWs.sent[nodeWs.sent.length - 1]) as {
    frame: string;
    request_id: string;
    bundle_digest_hex: string;
  };
  assert.equal(badCmpFrame.frame, "compile_bundle");
  await engine.handleWebSocketMessage(
    nodeWs,
    JSON.stringify({
      frame: "bundle_compiled",
      request_id: badCmpFrame.request_id,
      bundle_digest_hex: badCmpFrame.bundle_digest_hex,
      program_digest_hex: programHash,
      program_json: programJson,
      signature_hex: "00".repeat(64),
    }),
  );
  const badSubmitResp = await badCompilePromise;
  assert.equal(badSubmitResp.status, 400);
  assert.equal(((await badSubmitResp.json()) as { code: string }).code, "invalid_node_signature");

  // 4. Properly Ed25519-signed BundleCompiled succeeds -> InitDag immediately dispatches parallel build_a + build_b!
  const sentCountBefore = nodeWs.sent.length;
  const submitPromise = apiCall("POST", "/api/v1/executions", submitterTok, {
    ...bundlePayload,
    execution_id: "exec-dag-1",
  });
  await new Promise((r) => setImmediate(r));
  const cmpFrame = JSON.parse(nodeWs.sent[sentCountBefore]) as {
    frame: string;
    request_id: string;
    bundle_digest_hex: string;
  };
  assert.equal(cmpFrame.frame, "compile_bundle");
  const validSig = signCompileBundleResultHex(
    nodeKp.privateKey,
    cmpFrame.request_id,
    cmpFrame.bundle_digest_hex,
    true,
    programHash,
    null,
  );
  await engine.handleWebSocketMessage(
    nodeWs,
    JSON.stringify({
      frame: "bundle_compiled",
      request_id: cmpFrame.request_id,
      bundle_digest_hex: cmpFrame.bundle_digest_hex,
      program_digest_hex: programHash,
      program_json: programJson,
      signature_hex: validSig,
    }),
  );
  const submitResp = await submitPromise;
  assert.equal(submitResp.status, 201);
  const submitJson = (await submitResp.json()) as { id: string; program_hash: string; status: string };
  assert.equal(submitJson.id, "exec-dag-1");
  assert.equal(submitJson.program_hash, programHash);

  // Two parallel canonical Rust ControlToNodeFrame::Dispatch(DispatchFrame::Capsule(CapsuleAssignment)) frames!
  const dispatchedFrames = nodeWs.sent
    .slice(sentCountBefore + 1)
    .map((s) => JSON.parse(s) as { frame?: string; capsule?: Record<string, unknown> })
    .filter((f) => f.frame === "dispatch" && Boolean(f.capsule));
  assert.equal(dispatchedFrames.length, 2, "parallel root stages build_a and build_b must both dispatch");
  for (const df of dispatchedFrames) {
    const cap = df.capsule!;
    assert.ok(isValidUlid(String(cap.attempt_id)), "attempt_id must be valid 26-char ULID");
    assert.ok(isValidUlid(String(cap.execution_id)), "execution_id must be valid 26-char ULID");
    assert.ok(isValidUlid(String(cap.command_id)), "command_id must be valid 26-char ULID");
    assert.equal(cap.placed_on, "node-w3");
    assert.equal("runtime_stage" in cap, false, "CapsuleAssignment must not carry unknown runtime_stage field");
    const capRef = cap.capsule as { id: string; object: string; size_bytes: number };
    assert.match(capRef.id, /^[0-9a-f]{64}$/);
    assert.match(capRef.object, /^[0-9a-f]{64}$/);
    assert.ok(capRef.size_bytes > 0);
  }

  // 5. Second submission of identical SourceBundle hits compile_requests cache (ZERO new compile_bundle frame)!
  const beforeCachedSubmit = nodeWs.sent.length;
  const cachedSubmit = await apiCall("POST", "/api/v1/executions", submitterTok, {
    ...bundlePayload,
    execution_id: "exec-dag-cached",
  });
  assert.equal(cachedSubmit.status, 201);
  const cachedFrames = nodeWs.sent
    .slice(beforeCachedSubmit)
    .map((s) => JSON.parse(s) as Record<string, unknown>);
  assert.equal(
    cachedFrames.filter((f) => f.frame === "compile_bundle").length,
    0,
    "cached SourceBundle must not re-offload CompileBundle",
  );

  // 6. Worker completes build_a and build_b via canonical NodeToControlFrame::WorkerMessage (attempt_id only!) -> deploy parks on ApprovalGate!
  for (const df of dispatchedFrames) {
    clockMs += 100;
    const cap = df.capsule!;
    await engine.handleWebSocketMessage(
      nodeWs,
      JSON.stringify({
        frame: "worker_message",
        kind: "completed_capsule",
        data: {
          attempt_id: cap.attempt_id,
          exit_code: 0,
          capture_exceeded: false,
          envelope: { ok: true, content: `done ${String(cap.attempt_id)}` },
        },
      }),
    );
  }

  // Bare-array GET /api/v1/approvals shows deploy parked!
  const approvals = (await (await apiCall("GET", "/api/v1/approvals", viewerTok)).json()) as Array<{
    gate_id: string;
    execution_id: string;
    assignment_id: string;
    stage_name: string;
    reason: string;
  }>;
  assert.ok(Array.isArray(approvals));
  const deployGate = approvals.find((a) => a.execution_id === "exec-dag-1" && a.stage_name === "deploy");
  assert.ok(deployGate, "deploy stage must park on approval gate after parallel join");

  // 7. Operator approves deploy with guidance -> dispatches deploy ControlToNodeFrame::Dispatch -> completes execution!
  const beforeApproveLen = nodeWs.sent.length;
  const approveResp = await apiCall("POST", "/api/v1/executions/exec-dag-1/approve", operatorTok, {
    assignment_id: deployGate.assignment_id,
    guidance: "roll out to canary first",
  });
  assert.equal(approveResp.status, 200);
  const deployFrame = nodeWs.sent
    .slice(beforeApproveLen)
    .map((s) => JSON.parse(s) as { frame?: string; capsule?: Record<string, unknown> })
    .find((f) => f.frame === "dispatch" && Boolean(f.capsule));
  assert.ok(deployFrame?.capsule, "approving deploy gate must dispatch deploy ControlToNodeFrame::Dispatch");

  clockMs += 100;
  await engine.handleWebSocketMessage(
    nodeWs,
    JSON.stringify({
      frame: "worker_message",
      kind: "completed_capsule",
      data: {
        attempt_id: deployFrame.capsule.attempt_id,
        exit_code: 0,
        capture_exceeded: false,
        envelope: { ok: true, deployed: true, version: "v3" },
      },
    }),
  );

  // 8. Verify bare-array Cockpit DTOs & graph/timeline/stage-output/workers/escrow/agents endpoints!
  const execList = (await (await apiCall("GET", "/api/v1/executions", viewerTok)).json()) as Array<Record<string, unknown>>;
  assert.ok(Array.isArray(execList), "GET /api/v1/executions must return bare array");
  const completedRec = execList.find((e) => e.id === "exec-dag-1");
  assert.equal(completedRec?.status, "completed");

  const workersList = (await (await apiCall("GET", "/api/v1/workers", viewerTok)).json()) as Array<Record<string, unknown>>;
  assert.ok(Array.isArray(workersList), "GET /api/v1/workers must return bare array");
  assert.equal(workersList[0].id, "node-w3");
  assert.equal(workersList[0].alive, true);

  const graph = (await (await apiCall("GET", "/api/v1/executions/exec-dag-1/graph", viewerTok)).json()) as {
    status: string;
    nodes: Array<{
      id: string;
      state: string;
      iterations: number;
      worker_id: string | null;
      duration_ms: number | null;
      sandbox: string | null;
    }>;
    edges: Array<{ from: string; to: string; active: boolean; traversed_count: number }>;
  };
  assert.equal(graph.status, "completed");
  assert.equal(graph.nodes.length, 3);
  assert.equal(graph.edges.length, 2);
  assert.ok(graph.nodes.every((n) => n.state === "completed"));
  assert.ok(graph.nodes.every((n) => n.iterations >= 1), "completed stages must report >=1 iteration");
  assert.ok(
    graph.nodes.every((n) => typeof n.worker_id === "string" && n.worker_id.length > 0),
    `dispatched stages must report friendly worker name: ${JSON.stringify(graph.nodes)}`,
  );
  assert.ok(
    graph.nodes.every((n) => typeof n.duration_ms === "number" && n.duration_ms >= 0),
    `completed stages must report duration_ms: ${JSON.stringify(graph.nodes)}`,
  );
  assert.ok(
    graph.edges.every((e) => e.active === false && e.traversed_count >= 1),
    `completed edges must not remain active: ${JSON.stringify(graph.edges)}`,
  );

  const timeline = (await (await apiCall("GET", "/api/v1/executions/exec-dag-1/timeline", viewerTok)).json()) as {
    execution_id: string;
    events: Array<{ stage?: string | null; detail?: string | null }>;
    stage_logs: unknown[];
  };
  assert.equal(timeline.execution_id, "exec-dag-1");
  assert.ok(timeline.events.length >= 2);
  assert.ok(
    timeline.events.some((e) => e.stage === "deploy" && String(e.detail ?? "").includes("dispatched")),
    `timeline must include stage-attributed dispatch events: ${JSON.stringify(timeline.events)}`,
  );
  assert.equal(timeline.stage_logs.length, 3);

  const stageOut = (await (await apiCall("GET", "/api/v1/executions/exec-dag-1/stages/deploy/output", viewerTok)).json()) as {
    output: { deployed: boolean };
  };
  assert.equal(stageOut.output.deployed, true);

  const auditList = (await (await apiCall("GET", "/api/v1/audit", adminTok)).json()) as Array<Record<string, unknown>>;
  assert.ok(Array.isArray(auditList), "GET /api/v1/audit must return bare array");
  assert.ok(typeof auditList[0].seq === "number" && typeof auditList[0].route_template === "string");

  assert.equal((await apiCall("GET", "/api/v1/escrow", viewerTok)).status, 200);
  assert.equal((await apiCall("GET", "/api/v1/executions/exec-dag-1/escrow", viewerTok)).status, 200);
  assert.equal((await apiCall("GET", "/api/v1/agents", viewerTok)).status, 200);
  const sysStatus = (await (await apiCall("GET", "/api/v1/system/status", viewerTok)).json()) as {
    node_id: string;
    ready: boolean;
    uptime_seconds: number;
  };
  assert.equal(sysStatus.node_id, "control-do");
  assert.equal(sysStatus.ready, true);
  assert.ok(typeof sysStatus.uptime_seconds === "number");

  // 9. Verify unified POST /api/v1/ops/:operation MCP/SDK contract + RBAC enforcement.
  const csEnv = (await (await apiCall("POST", "/api/v1/ops/cluster_status", viewerTok, {})).json()) as {
    op: string;
    schema_version: number;
    ok: boolean;
    data: { workers_alive: number; slots_total: number; workers: Array<{ worker_id: string }> };
  };
  assert.equal(csEnv.op, "cluster_status");
  assert.equal(csEnv.schema_version, 1);
  assert.equal(csEnv.ok, true);
  assert.equal(csEnv.data.workers_alive, 1);
  assert.equal(csEnv.data.slots_total, 4);

  const listEnv = (await (await apiCall("POST", "/api/v1/ops/list", viewerTok, { limit: 5 })).json()) as {
    ok: boolean;
    data: { executions: Array<{ execution_id: string; status: string }> };
  };
  assert.equal(listEnv.ok, true);
  assert.ok(listEnv.data.executions.some((e) => e.execution_id === "exec-dag-1"));

  const obsEnv = (await (
    await apiCall("POST", "/api/v1/ops/observe", viewerTok, { execution_id: "exec-dag-1", compact: true })
  ).json()) as {
    ok: boolean;
    data: { execution_id: string; terminal: boolean; completed_stages: string[]; state_cursor: string };
  };
  assert.equal(obsEnv.ok, true);
  assert.equal(obsEnv.data.terminal, true);
  assert.equal(obsEnv.data.completed_stages.length, 3);
  assert.ok(typeof obsEnv.data.state_cursor === "string" && obsEnv.data.state_cursor.length > 0);

  const outEnv = (await (
    await apiCall("POST", "/api/v1/ops/stage_output", viewerTok, { execution_id: "exec-dag-1", stage: "deploy" })
  ).json()) as {
    ok: boolean;
    data: { stage: string; status: string; output: string };
  };
  assert.equal(outEnv.ok, true);
  assert.equal(outEnv.data.stage, "deploy");
  assert.ok(outEnv.data.output.includes("deployed"));

  const waitEnv = (await (
    await apiCall("POST", "/api/v1/ops/wait", viewerTok, { execution_ids: ["exec-dag-1"], timeout_secs: 5 })
  ).json()) as {
    ok: boolean;
    data: { timed_out: boolean; woken_ids: string[] };
  };
  assert.equal(waitEnv.ok, true);
  assert.equal(waitEnv.data.timed_out, false);
  assert.deepEqual(waitEnv.data.woken_ids, ["exec-dag-1"]);

  // RBAC: Viewer token refused Submitter op `run`; unknown op fails closed to Admin (403 for viewer).
  assert.equal((await apiCall("POST", "/api/v1/ops/run", viewerTok, {})).status, 403);
  assert.equal((await apiCall("POST", "/api/v1/ops/approve", viewerTok, { execution_id: "exec-dag-1" })).status, 403);
  assert.equal((await apiCall("POST", "/api/v1/ops/does_not_exist", adminTok, {})).status, 404);
});

// ── Test 11: Presigned R2 Content Plane + 410 /blobs/* + 503 unset + /internal/effects-ws presigned_r2 callback ──
test("ControlDO Presigned R2 content plane, 410 on /blobs/* and /objects/*, and zero-RAM effects_rpc_callback", async () => {
  const wasmMod = loadSharedWasm();
  const controlKp = ed25519KeypairFromSeedByte(0x71);
  const apiKp = ed25519KeypairFromSeedByte(0x72);
  const effectsKp = ed25519KeypairFromSeedByte(0x73);
  const nowMs = 1_730_000_000_000;
  const tok = mintApiTokenV2({
    privateKey: apiKp.privateKey,
    scope: "admin",
    issuedFor: "worker-content",
    issuedAtMs: nowMs - 1000,
    expiresAtMs: nowMs + 600_000,
  });

  // 1. Fail closed 503 r2_not_configured when R2 creds are omitted, and 410 on /blobs/* and /objects/*.
  const { adapter: noR2Sql } = makeNodeSqliteAdapter();
  const noR2Engine = new ControlDOEngine(noR2Sql, wasmMod, {
    controlSigningKeyHex: controlKp.seedHex,
    apiVerifyingKeyHex: apiKp.publicKeyHex,
    expectedRelease: "0.0.2",
    nowFn: () => nowMs,
  });
  const blobSha = createHash("sha256").update("hello zero-ram r2").digest("hex");
  const unconfResp = await noR2Engine.handleHttpRequest(
    new Request(`https://ctrl.example.test/content/v1/presign/put/${blobSha}`, {
      method: "POST",
      headers: { authorization: `Bearer ${tok}`, "content-type": "application/json" },
      body: JSON.stringify({ size_bytes: 17 }),
    }),
  );
  assert.equal(unconfResp.status, 503);
  assert.equal(((await unconfResp.json()) as { code: string }).code, "r2_not_configured");

  const goneBlobs = await noR2Engine.handleHttpRequest(
    new Request(`https://ctrl.example.test/content/v1/blobs/${blobSha}`, { method: "GET" }),
  );
  assert.equal(goneBlobs.status, 410);
  assert.equal(((await goneBlobs.json()) as { code: string }).code, "presigned_r2_required");

  const goneObjs = await noR2Engine.handleHttpRequest(
    new Request(`https://ctrl.example.test/objects/${blobSha}`, { method: "GET" }),
  );
  assert.equal(goneObjs.status, 410);

  // 2. With R2 configured: presign PUT -> zero-body HEAD commit -> cas_objects -> presign GET + index!
  const mockR2HeadSizes = new Map<string, number>();
  const { adapter } = makeNodeSqliteAdapter();
  const wsHarness = makeMockWsHost();
  const engine = new ControlDOEngine(
    adapter,
    wasmMod,
    {
      controlSigningKeyHex: controlKp.seedHex,
      apiVerifyingKeyHex: apiKp.publicKeyHex,
      expectedRelease: "0.0.2",
      pinnedEffectsPeerPubkeysHex: [effectsKp.publicKeyHex],
      r2Endpoint: "https://acct.r2.cloudflarestorage.com",
      r2Bucket: "kata-cas-prod",
      r2Region: "auto",
      r2AccessKeyId: "AKIA-TEST-KEY",
      r2SecretAccessKey: "SECRET-TEST-KEY",
      r2FetchFn: async (input) => {
        const reqUrl = input instanceof Request ? input.url : String(input);
        const keyMatch = /\/kata-cas-prod\/(cas\/[^?]+)/.exec(reqUrl);
        const key = keyMatch?.[1] ?? "";
        const sz = mockR2HeadSizes.get(key);
        if (sz === undefined) return new Response(null, { status: 404 });
        return new Response(null, { status: 200, headers: { "content-length": String(sz) } });
      },
      nowFn: () => nowMs,
      rngHexFn: () => "88".repeat(32),
    },
    null,
    wsHarness.host,
  );

  const putGrantResp = await engine.handleHttpRequest(
    new Request(`https://ctrl.example.test/content/v1/presign/put/${blobSha}`, {
      method: "POST",
      headers: { authorization: `Bearer ${tok}`, "content-type": "application/json" },
      body: JSON.stringify({ size_bytes: 17 }),
    }),
  );
  assert.equal(putGrantResp.status, 200);
  const putGrant = (await putGrantResp.json()) as {
    method: string;
    url: string;
    required_headers: Record<string, string>;
  };
  assert.equal(putGrant.method, "PUT");
  assert.equal(putGrant.required_headers["x-amz-content-sha256"], blobSha);
  assert.equal(putGrant.required_headers["content-length"], "17");

  // Commit before R2 object exists -> 404.
  const commitMissing = await engine.handleHttpRequest(
    new Request(`https://ctrl.example.test/content/v1/presign/commit/${blobSha}`, {
      method: "POST",
      headers: { authorization: `Bearer ${tok}`, "content-type": "application/json" },
      body: JSON.stringify({ size_bytes: 17 }),
    }),
  );
  assert.equal(commitMissing.status, 404);

  // Simulate direct client PUT to R2, then commit -> 200 ContentReceipt + presign GET + index!
  mockR2HeadSizes.set(casObjectKey(blobSha), 17);
  const commitOk = await engine.handleHttpRequest(
    new Request(`https://ctrl.example.test/content/v1/presign/commit/${blobSha}`, {
      method: "POST",
      headers: { authorization: `Bearer ${tok}`, "content-type": "application/json" },
      body: JSON.stringify({ size_bytes: 17 }),
    }),
  );
  assert.equal(commitOk.status, 200);
  const receipt = (await commitOk.json()) as { address: string; size_bytes: number };
  assert.equal(receipt.address, `${blobSha}.sha256`);
  assert.equal(receipt.size_bytes, 17);

  const getGrantResp = await engine.handleHttpRequest(
    new Request(`https://ctrl.example.test/content/v1/presign/get/${blobSha}`, {
      method: "POST",
      headers: { authorization: `Bearer ${tok}` },
    }),
  );
  assert.equal(getGrantResp.status, 200);
  assert.equal(((await getGrantResp.json()) as { method: string }).method, "GET");

  const idxResp = await engine.handleHttpRequest(
    new Request(`https://ctrl.example.test/content/v1/index/artifacts/${blobSha}`, {
      method: "GET",
      headers: { authorization: `Bearer ${tok}` },
    }),
  );
  assert.equal(idxResp.status, 200);
  assert.equal(((await idxResp.json()) as { object_id_hex: string }).object_id_hex, blobSha);

  // 3. /internal/effects-ws handshake advertises signed `member_transfer_mode: "presigned_r2"` and handles callbacks!
  const effWs = wsHarness.createSocket();
  engine.acceptInternalWebSocket("effects", effWs);
  await engine.handleWebSocketMessage(
    effWs,
    JSON.stringify(
      signTunnelHelloFrame(
        {
          nonce_hex: "aa".repeat(32),
          peer_id: "effects-r2-1",
          protocol_version: 1,
          public_key_hex: effectsKp.publicKeyHex,
          role: "effects",
          timestamp_unix_ms: nowMs,
        },
        "effects",
        effectsKp.privateKey,
      ),
    ),
  );
  const effWelcome = JSON.parse(effWs.sent[0]) as {
    kind: string;
    payload: { member_transfer_mode?: string };
  };
  assert.equal(effWelcome.kind, "tunnel_welcome");
  assert.equal(effWelcome.payload.member_transfer_mode, "presigned_r2");

  // Callback 1: RequestPresignedPut for already-committed blobSha -> AlreadyPresent!
  await engine.handleWebSocketMessage(
    effWs,
    JSON.stringify({
      kind: "effects_rpc_callback",
      stream_id: "s-1",
      callback: { cb: "request_presigned_put", object_id: blobSha, size_bytes: 17 },
    }),
  );
  const cb1 = JSON.parse(effWs.sent[effWs.sent.length - 1]) as {
    kind: string;
    reply: { cb_reply: string; object_id: string };
  };
  assert.equal(cb1.kind, "effects_rpc_callback_reply");
  assert.equal(cb1.reply.cb_reply, "already_present");

  // Callback 2: RequestPresignedPut for new sha -> PresignedPut -> CommitPresignedPut -> RequestPresignedGet!
  const newSha = createHash("sha256").update("new-delta-member").digest("hex");
  await engine.handleWebSocketMessage(
    effWs,
    JSON.stringify({
      kind: "effects_rpc_callback",
      stream_id: "s-2",
      callback: { cb: "request_presigned_put", object_id: newSha, size_bytes: 16 },
    }),
  );
  const cb2 = JSON.parse(effWs.sent[effWs.sent.length - 1]) as {
    reply: { cb_reply: string; transfer: { method: string; url: string } };
  };
  assert.equal(cb2.reply.cb_reply, "presigned_put");
  assert.equal(cb2.reply.transfer.method, "PUT");

  mockR2HeadSizes.set(casObjectKey(newSha), 16);
  await engine.handleWebSocketMessage(
    effWs,
    JSON.stringify({
      kind: "effects_rpc_callback",
      stream_id: "s-2",
      callback: { cb: "commit_presigned_put", object_id: newSha, size_bytes: 16 },
    }),
  );
  const cb3 = JSON.parse(effWs.sent[effWs.sent.length - 1]) as { reply: { cb_reply: string } };
  assert.equal(cb3.reply.cb_reply, "presigned_put_committed");

  await engine.handleWebSocketMessage(
    effWs,
    JSON.stringify({
      kind: "effects_rpc_callback",
      stream_id: "s-2",
      callback: { cb: "request_presigned_get", object_id: newSha },
    }),
  );
  const cb4 = JSON.parse(effWs.sent[effWs.sent.length - 1]) as {
    reply: { cb_reply: string; transfer: { method: string; expected_size_bytes: number } };
  };
  assert.equal(cb4.reply.cb_reply, "presigned_get");
  assert.equal(cb4.reply.transfer.method, "GET");
  assert.equal(cb4.reply.transfer.expected_size_bytes, 16);
});

// ── Test 12: Hibernatable WebSocket Event Stream (/api/v1/events/ws) ─────────
test("Hibernatable /api/v1/events/ws refuses query tokens, verifies auth frame via WASM, replays transitions, and pushes live events", async () => {
  const wasmMod = loadSharedWasm();
  const controlKp = ed25519KeypairFromSeedByte(0x81);
  const apiKp = ed25519KeypairFromSeedByte(0x82);
  const { adapter } = makeNodeSqliteAdapter();
  const wsHarness = makeMockWsHost();
  const nowMs = 1_730_000_000_000;

  const engine = new ControlDOEngine(
    adapter,
    wasmMod,
    {
      controlSigningKeyHex: controlKp.seedHex,
      apiVerifyingKeyHex: apiKp.publicKeyHex,
      expectedRelease: "0.0.2",
      nowFn: () => nowMs,
      rngHexFn: () => "aa".repeat(32),
    },
    null,
    wsHarness.host,
  );

  const viewerTok = mintApiTokenV2({
    privateKey: apiKp.privateKey,
    scope: "viewer",
    issuedFor: "ui-tab",
    issuedAtMs: nowMs - 1000,
    expiresAtMs: nowMs + 600_000,
  });
  const submitterTok = mintApiTokenV2({
    privateKey: apiKp.privateKey,
    scope: "submitter",
    issuedFor: "ci",
    issuedAtMs: nowMs - 1000,
    expiresAtMs: nowMs + 600_000,
  });

  // Query-param bearer token MUST be refused 400!
  const queryTokResp = await engine.handleHttpRequest(
    new Request(`https://ctrl.example.test/api/v1/events/ws?token=${viewerTok}`),
  );
  assert.equal(queryTokResp.status, 400);
  assert.equal(((await queryTokResp.json()) as { code: string }).code, "query_token_forbidden");

  // Bad token in initial auth frame -> auth_error + close 4001.
  const badWs = wsHarness.createSocket();
  engine.acceptEventsWebSocket(badWs);
  await engine.handleWebSocketMessage(badWs, JSON.stringify({ type: "auth", token: "forged-token" }));
  assert.equal(JSON.parse(badWs.sent[0]).type, "auth_error");
  assert.equal(badWs.closed?.code, 4001);

  // Seed one execution before subscribing so replay delivers it, then push live mutation!
  const sub1 = await engine.handleHttpRequest(
    new Request("https://ctrl.example.test/api/v1/executions", {
      method: "POST",
      headers: { authorization: `Bearer ${submitterTok}`, "content-type": "application/json" },
      body: JSON.stringify({ execution_id: "ev-ex-1", workflow_name: "demo" }),
    }),
  );
  assert.equal(sub1.status, 201);

  const goodWs = wsHarness.createSocket();
  engine.acceptEventsWebSocket(goodWs);
  await engine.handleWebSocketMessage(
    goodWs,
    JSON.stringify({ type: "auth", token: viewerTok, execution_id: "ev-ex-1", since: 0 }),
  );
  assert.equal(JSON.parse(goodWs.sent[0]).type, "auth_ok");
  assert.equal(goodWs.sent.length, 2, "must replay missed transition after auth_ok");
  assert.equal(JSON.parse(goodWs.sent[1]).event, "ledger");

  // Broadcast live progress event -> received on subscribed tab!
  engine.broadcastCockpitEvent("progress", "ev-ex-1", {
    execution_id: "ev-ex-1",
    assignment_id: "att-1",
    stage_name: "build",
    byte_offset: 42,
    preview: "compiling...",
    at_ms: nowMs,
  });
  assert.equal(goodWs.sent.length, 3);
  assert.equal(JSON.parse(goodWs.sent[2]).event, "progress");
});

// ── Test 13: GitHub HMAC Webhooks (bypassing Access & bearer), Cron Triggers, and DO alarm() dedupe ──
test("GitHub HMAC-SHA256 webhooks, durable cron triggers, and DO alarm() cron slot dedupe", async () => {
  const wasmMod = loadSharedWasm();
  const controlKp = ed25519KeypairFromSeedByte(0x91);
  const apiKp = ed25519KeypairFromSeedByte(0x92);
  const { adapter } = makeNodeSqliteAdapter();
  const alarms: number[] = [];
  let clockMs = Date.UTC(2026, 0, 1, 0, 0, 0); // 2026-01-01T00:00:00Z
  const webhookSecret = "gh-super-secret-hmac-key";

  const engine = new ControlDOEngine(
    adapter,
    wasmMod,
    {
      controlSigningKeyHex: controlKp.seedHex,
      apiVerifyingKeyHex: apiKp.publicKeyHex,
      expectedRelease: "0.0.2",
      githubWebhookSecret: webhookSecret,
      nowFn: () => clockMs,
      rngHexFn: () => "bb".repeat(32),
    },
    { setAlarm: (ts) => alarms.push(ts) },
  );

  // Worker edge handler MUST bypass Cloudflare Access for POST /api/v1/webhooks/github!
  const workerHandler = createControlWorkerFetchHandler(() => ({
    fetch: (req) => engine.handleHttpRequest(req as Request),
  }));
  const strictAccessEnv: ControlWorkerEnv = {
    KATA_CONTROL_SIGNING_KEY_HEX: controlKp.seedHex,
    KATA_API_VERIFYING_KEY_HEX: apiKp.publicKeyHex,
    REQUIRE_CF_ACCESS: "true",
    CF_ACCESS_SERVICE_CLIENT_ID: "svc-id",
    CF_ACCESS_SERVICE_CLIENT_SECRET: "svc-secret",
  };

  const adminTok = mintApiTokenV2({
    privateKey: apiKp.privateKey,
    scope: "admin",
    issuedFor: "admin",
    issuedAtMs: clockMs - 5000,
    expiresAtMs: clockMs + 3_600_000,
  });
  const viewerTok = mintApiTokenV2({
    privateKey: apiKp.privateKey,
    scope: "viewer",
    issuedFor: "viewer",
    issuedAtMs: clockMs - 5000,
    expiresAtMs: clockMs + 3_600_000,
  });

  const { programJson } = buildCheckedExecutionProgramJson(wasmMod, {
    workflowName: "ci-trigger-wf",
    stages: [{ id: "check", prompt: "echo ok" }],
  });

  // RBAC: Viewer refused 403 on POST /api/v1/triggers; Admin allowed 201!
  const viewerCreate = await engine.handleHttpRequest(
    new Request("https://ctrl.example.test/api/v1/triggers", {
      method: "POST",
      headers: { authorization: `Bearer ${viewerTok}`, "content-type": "application/json" },
      body: JSON.stringify({ id: "gh-pr", github: { event: "pull_request" }, program_json: programJson }),
    }),
  );
  assert.equal(viewerCreate.status, 403);

  const ghCreate = await engine.handleHttpRequest(
    new Request("https://ctrl.example.test/api/v1/triggers", {
      method: "POST",
      headers: { authorization: `Bearer ${adminTok}`, "content-type": "application/json" },
      body: JSON.stringify({
        id: "gh-pr",
        github: { event: "pull_request", actions: ["opened"], repos: ["org/kata"] },
        program_json: programJson,
      }),
    }),
  );
  assert.equal(ghCreate.status, 201);

  // Oversized > 1 MiB webhook refused 413!
  const hugeBody = "x".repeat(1024 * 1024 + 10);
  const hugeResp = await workerHandler(
    new Request("https://ctrl.example.test/api/v1/webhooks/github", {
      method: "POST",
      body: hugeBody,
    }),
    strictAccessEnv,
  );
  assert.equal(hugeResp.status, 413);

  // Invalid HMAC signature refused 401 (still bypassing CF Access)!
  const ghBody = JSON.stringify({
    action: "opened",
    repository: { full_name: "org/kata" },
    pull_request: { number: 42 },
  });
  const badSigResp = await workerHandler(
    new Request("https://ctrl.example.test/api/v1/webhooks/github", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-github-event": "pull_request",
        "x-github-delivery": "deliv-100",
        "x-hub-signature-256": `sha256=${"00".repeat(32)}`,
      },
      body: ghBody,
    }),
    strictAccessEnv,
  );
  assert.equal(badSigResp.status, 401);

  // Valid HMAC-SHA256 delivery dispatches execution (202), and redelivery deduplicates (200 duplicate: true)!
  const validHmac = `sha256=${createHmac("sha256", webhookSecret).update(ghBody).digest("hex")}`;
  const goodResp = await workerHandler(
    new Request("https://ctrl.example.test/api/v1/webhooks/github", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-github-event": "pull_request",
        "x-github-delivery": "deliv-100",
        "x-hub-signature-256": validHmac,
      },
      body: ghBody,
    }),
    strictAccessEnv,
  );
  assert.equal(goodResp.status, 202);
  const goodJson = (await goodResp.json()) as { matched_triggers: number; admissions: Array<{ status: string }> };
  assert.equal(goodJson.matched_triggers, 1);
  assert.equal(goodJson.admissions[0].status, "admitted");

  const dupResp = await workerHandler(
    new Request("https://ctrl.example.test/api/v1/webhooks/github", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-github-event": "pull_request",
        "x-github-delivery": "deliv-100",
        "x-hub-signature-256": validHmac,
      },
      body: ghBody,
    }),
    strictAccessEnv,
  );
  assert.equal(dupResp.status, 200);
  assert.equal(((await dupResp.json()) as { duplicate: boolean }).duplicate, true);

  // Cron trigger: register `*/5 * * * *`, verify alarm scheduled at +5m, fire via runAlarm(), verify dedupe, then DELETE!
  const cronCreate = await engine.handleHttpRequest(
    new Request("https://ctrl.example.test/api/v1/triggers", {
      method: "POST",
      headers: { authorization: `Bearer ${adminTok}`, "content-type": "application/json" },
      body: JSON.stringify({
        id: "every-5m",
        cron: "*/5 * * * *",
        program_json: programJson,
      }),
    }),
  );
  assert.equal(cronCreate.status, 201);
  const cronView = (await cronCreate.json()) as { next_fire_ms: number };
  assert.equal(cronView.next_fire_ms, Date.UTC(2026, 0, 1, 0, 5, 0));
  assert.ok(
    alarms.length > 0 && alarms[alarms.length - 1] <= cronView.next_fire_ms,
    "cron trigger registration must schedule DO alarm at or before next_fire_ms",
  );

  clockMs = cronView.next_fire_ms;
  const alarmRes1 = await engine.runAlarm(clockMs);
  assert.equal(alarmRes1.fired_cron_triggers.length, 1);
  assert.equal(alarmRes1.fired_cron_triggers[0].slot_key, `cron:every-5m:${cronView.next_fire_ms}`);
  assert.ok(alarmRes1.fired_cron_triggers[0].execution_id);

  // Running alarm again at the same timestamp must NOT double-fire (next_fire_ms advanced + slot deduped).
  const alarmRes2 = await engine.runAlarm(clockMs);
  assert.equal(alarmRes2.fired_cron_triggers.length, 0);

  // List triggers (Viewer allowed) & DELETE trigger (Admin).
  const listTrg = await engine.handleHttpRequest(
    new Request("https://ctrl.example.test/api/v1/triggers", {
      headers: { authorization: `Bearer ${viewerTok}` },
    }),
  );
  assert.equal(listTrg.status, 200);
  assert.equal(((await listTrg.json()) as unknown[]).length, 2);

  const delTrg = await engine.handleHttpRequest(
    new Request("https://ctrl.example.test/api/v1/triggers/every-5m", {
      method: "DELETE",
      headers: { authorization: `Bearer ${adminTok}` },
    }),
  );
  assert.equal(delTrg.status, 204);
});

// ── Test 14: POST /api/v1/admin/backup uploads snapshot before manifest with ZERO secret leakage ──
test("POST /api/v1/admin/backup exports DO SQLite atomically to R2 (manifest last) with ZERO secret leakage", async () => {
  const wasmMod = loadSharedWasm();
  const controlKp = ed25519KeypairFromSeedByte(0xa1);
  const apiKp = ed25519KeypairFromSeedByte(0xa2);
  const { adapter } = makeNodeSqliteAdapter();
  const nowMs = 1_730_000_000_000;
  const r2Secret = "SUPER-SECRET-R2-KEY-NEVER-BACKUP";
  const webhookSecret = "SUPER-SECRET-GH-WEBHOOK-NEVER-BACKUP";
  const uploaded: Array<{ key: string; bodyText: string; shaHeader: string }> = [];

  const engine = new ControlDOEngine(adapter, wasmMod, {
    controlSigningKeyHex: controlKp.seedHex,
    apiVerifyingKeyHex: apiKp.publicKeyHex,
    expectedRelease: "0.0.2",
    r2Endpoint: "https://acct.r2.cloudflarestorage.com",
    r2Bucket: "kata-backups",
    r2Region: "auto",
    r2AccessKeyId: "AKIA-BACKUP",
    r2SecretAccessKey: r2Secret,
    githubWebhookSecret: webhookSecret,
    r2FetchFn: async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      const m = /\/kata-backups\/([^?]+)/.exec(url);
      const bodyBytes = init?.body instanceof Uint8Array ? init.body : new Uint8Array();
      const hdrs = (init?.headers ?? {}) as Record<string, string>;
      uploaded.push({
        key: m?.[1] ?? url,
        bodyText: new TextDecoder().decode(bodyBytes),
        shaHeader: hdrs["x-amz-content-sha256"] ?? "",
      });
      return new Response(null, { status: 200 });
    },
    nowFn: () => nowMs,
    rngHexFn: () => "cc".repeat(32),
  });

  const adminTok = mintApiTokenV2({
    privateKey: apiKp.privateKey,
    scope: "admin",
    issuedFor: "ops-admin",
    issuedAtMs: nowMs - 1000,
    expiresAtMs: nowMs + 600_000,
  });
  const opTok = mintApiTokenV2({
    privateKey: apiKp.privateKey,
    scope: "operator",
    issuedFor: "ops-user",
    issuedAtMs: nowMs - 1000,
    expiresAtMs: nowMs + 600_000,
  });

  // Operator refused 403; Admin succeeds 200!
  assert.equal(
    (
      await engine.handleHttpRequest(
        new Request("https://ctrl.example.test/api/v1/admin/backup", {
          method: "POST",
          headers: { authorization: `Bearer ${opTok}` },
        }),
      )
    ).status,
    403,
  );

  const backupResp = await engine.handleHttpRequest(
    new Request("https://ctrl.example.test/api/v1/admin/backup", {
      method: "POST",
      headers: { authorization: `Bearer ${adminTok}` },
    }),
  );
  assert.equal(backupResp.status, 200);
  const meta = (await backupResp.json()) as {
    backup_id: string;
    snapshot_key: string;
    manifest_key: string;
    snapshot_sha256: string;
  };
  assert.equal(uploaded.length, 2);
  assert.equal(uploaded[0].key, meta.snapshot_key, "snapshot.json MUST be uploaded first");
  assert.equal(uploaded[1].key, meta.manifest_key, "backup-manifest.json MUST be uploaded LAST");

  const actualSha = createHash("sha256").update(uploaded[0].bodyText).digest("hex");
  assert.equal(actualSha, meta.snapshot_sha256);
  assert.equal(uploaded[0].shaHeader, meta.snapshot_sha256);

  // Verify ZERO secret leakage into snapshot or manifest!
  const allBackupText = uploaded[0].bodyText + uploaded[1].bodyText;
  assert.ok(!allBackupText.includes(controlKp.seedHex), "control signing private key MUST NOT be in backup");
  assert.ok(!allBackupText.includes(r2Secret), "R2 secret access key MUST NOT be in backup");
  assert.ok(!allBackupText.includes(webhookSecret), "GitHub webhook secret MUST NOT be in backup");
});

// ── Test 15: Worker edge static Cockpit UI hosting behind verifyEdgeAccess (zero DO wakeups) ──
test("Worker edge serves static Cockpit UI behind verifyEdgeAccess with strict CSP, nosniff, no-cache+ETag assets, and zero DO wakeups", async () => {
  let doFetchCalls = 0;
  const handler = createControlWorkerFetchHandler(
    () => ({
      fetch: async () => {
        doFetchCalls += 1;
        return new Response(JSON.stringify({ ok: true }));
      },
    }),
    {
      webAssets: {
        indexHtml: "<!doctype html><html><body>kata cockpit</body></html>",
        appJs: "console.log('kata-cockpit');",
        appCss: "body { color: #fff; }",
      },
    },
  );
  const env: ControlWorkerEnv = {
    KATA_CONTROL_SIGNING_KEY_HEX: "11".repeat(32),
    KATA_API_VERIFYING_KEY_HEX: "22".repeat(32),
    REQUIRE_CF_ACCESS: "true",
    CF_ACCESS_SERVICE_CLIENT_ID: "cockpit-svc-id",
    CF_ACCESS_SERVICE_CLIENT_SECRET: "cockpit-svc-secret",
  };
  const accessHeaders = {
    "cf-access-client-id": "cockpit-svc-id",
    "cf-access-client-secret": "cockpit-svc-secret",
  };

  // Unauthenticated request to `/` is refused 401 by verifyEdgeAccess (zero DO wakeups)!
  const unauthHtml = await handler(new Request("https://ctrl.example.test/"), env);
  assert.equal(unauthHtml.status, 401);
  assert.equal(doFetchCalls, 0);

  // Authenticated `GET /` & `GET /index.html` served directly from edge with strict CSP + nosniff + zero DO wakeups!
  const htmlResp = await handler(
    new Request("https://ctrl.example.test/", { headers: accessHeaders }),
    env,
  );
  assert.equal(htmlResp.status, 200);
  assert.equal(htmlResp.headers.get("content-type"), "text/html; charset=utf-8");
  assert.equal(htmlResp.headers.get("x-content-type-options"), "nosniff");
  assert.ok(htmlResp.headers.get("content-security-policy")?.includes("default-src 'self'"));
  assert.equal(await htmlResp.text(), "<!doctype html><html><body>kata cockpit</body></html>");

  const jsResp = await handler(
    new Request("https://ctrl.example.test/assets/app.js", { headers: accessHeaders }),
    env,
  );
  assert.equal(jsResp.status, 200);
  assert.equal(jsResp.headers.get("content-type"), "application/javascript; charset=utf-8");
  assert.equal(jsResp.headers.get("x-content-type-options"), "nosniff");
  assert.equal(jsResp.headers.get("cache-control"), "public, no-cache");

  const cssResp = await handler(
    new Request("https://ctrl.example.test/assets/app.css", { headers: accessHeaders }),
    env,
  );
  assert.equal(cssResp.status, 200);
  assert.equal(cssResp.headers.get("content-type"), "text/css; charset=utf-8");
  assert.equal(cssResp.headers.get("cache-control"), "public, no-cache");

  assert.equal(doFetchCalls, 0, "static Cockpit UI routes MUST NEVER wake the Durable Object");
});

// ── Test 16: Regression — forged/unsigned BundleCompiled rejected BEFORE caching ──
test("Forged or unsigned BundleCompiled is rejected fail-closed BEFORE compile_requests caching", async () => {
  const wasmMod = loadSharedWasm();
  const controlKp = ed25519KeypairFromSeedByte(0xb1);
  const apiKp = ed25519KeypairFromSeedByte(0xb2);
  const nodeKp = ed25519KeypairFromSeedByte(0xb3);
  const { db, adapter } = makeNodeSqliteAdapter();
  const wsHarness = makeMockWsHost();
  let clockMs = 1_730_000_000_000;
  let rngSeq = 0;

  const engine = new ControlDOEngine(
    adapter,
    wasmMod,
    {
      controlSigningKeyHex: controlKp.seedHex,
      apiVerifyingKeyHex: apiKp.publicKeyHex,
      expectedRelease: "0.0.2",
      nowFn: () => clockMs,
      rngHexFn: () => (++rngSeq).toString(16).padStart(12, "0").padEnd(64, "b"),
    },
    null,
    wsHarness.host,
  );
  engine.admitNodeRecord({
    node_id: "node-poison",
    node_name: "poison-test-worker",
    public_key_hex: nodeKp.publicKeyHex,
    slots: 2,
  });
  const nodeWs = wsHarness.createSocket();
  engine.acceptInternalWebSocket("node", nodeWs);
  await engine.handleWebSocketMessage(
    nodeWs,
    JSON.stringify(
      signNodeHelloV3(
        {
          protocol_version: 3,
          node_public_key_hex: nodeKp.publicKeyHex,
          node_nonce_hex: "b4".repeat(32),
          generation: 1,
          incarnation: 1,
          release: "0.0.2",
          executor_term_hex: "bb".repeat(32),
          isolation_class: "oci",
          build_cache_available: false,
          availability: "always_on",
          suspend_window_ms: 0,
          containment_certified: true,
          subtree_clean: true,
          slots: 2,
          intake_schema_version: 1,
          prior_intake: [],
          mode: { kind: "hello" },
        },
        nodeKp.privateKey,
      ),
    ),
  );
  assert.equal(JSON.parse(nodeWs.sent[0]).type, "welcome");

  const submitterTok = mintApiTokenV2({
    privateKey: apiKp.privateKey,
    scope: "submitter",
    issuedFor: "ci",
    issuedAtMs: clockMs - 1000,
    expiresAtMs: clockMs + 600_000,
  });
  const { programJson, programHash } = buildCheckedExecutionProgramJson(wasmMod, {
    workflowName: "cache-poison-wf",
    stages: [{ id: "step1", prompt: "echo ok" }],
  });
  const bundlePayload = {
    source_bundle: {
      entry: "main.star",
      files: { "main.star": "workflow('cache-poison-wf', root=[stage(id='step1', prompt='echo ok')])\n" },
    },
  };

  // 1. Unsigned BundleCompiled -> rejected 400 AND compile_requests row is marked failed with NULL program_json.
  const prevLen1 = nodeWs.sent.length;
  const sub1Promise = engine.handleHttpRequest(
    new Request("https://ctrl.example.test/api/v1/executions", {
      method: "POST",
      headers: { authorization: `Bearer ${submitterTok}`, "content-type": "application/json" },
      body: JSON.stringify(bundlePayload),
    }),
  );
  await waitForSent(nodeWs, prevLen1);
  const req1 = JSON.parse(nodeWs.sent[nodeWs.sent.length - 1]) as {
    request_id: string;
    bundle_digest_hex: string;
  };
  await engine.handleWebSocketMessage(
    nodeWs,
    JSON.stringify({
      frame: "bundle_compiled",
      request_id: req1.request_id,
      bundle_digest_hex: req1.bundle_digest_hex,
      program_digest_hex: programHash,
      program_json: programJson,
      // Intentionally omit signature_hex!
    }),
  );
  const sub1Resp = await sub1Promise;
  assert.equal(sub1Resp.status, 400);
  const row1 = db
    .prepare("SELECT status, program_json, program_digest_hex FROM compile_requests WHERE request_id = ?")
    .get(req1.request_id) as { status: string; program_json: string | null; program_digest_hex: string | null };
  assert.equal(row1.status, "failed");
  assert.equal(row1.program_json, null);
  assert.equal(row1.program_digest_hex, null);

  // 2. Second identical submission MUST NOT hit cache — it must offload a fresh compile_bundle frame!
  const prevLen2 = nodeWs.sent.length;
  const sub2Promise = engine.handleHttpRequest(
    new Request("https://ctrl.example.test/api/v1/executions", {
      method: "POST",
      headers: { authorization: `Bearer ${submitterTok}`, "content-type": "application/json" },
      body: JSON.stringify(bundlePayload),
    }),
  );
  await waitForSent(nodeWs, prevLen2);
  const req2 = JSON.parse(nodeWs.sent[nodeWs.sent.length - 1]) as {
    frame: string;
    request_id: string;
    bundle_digest_hex: string;
  };
  assert.equal(req2.frame, "compile_bundle");
  assert.notEqual(req2.request_id, req1.request_id);

  // Properly sign second reply -> succeeds 201 and caches verified program!
  const validSig = signCompileBundleResultHex(
    nodeKp.privateKey,
    req2.request_id,
    req2.bundle_digest_hex,
    true,
    programHash,
    null,
  );
  await engine.handleWebSocketMessage(
    nodeWs,
    JSON.stringify({
      frame: "bundle_compiled",
      request_id: req2.request_id,
      bundle_digest_hex: req2.bundle_digest_hex,
      program_digest_hex: programHash,
      program_json: programJson,
      signature_hex: validSig,
    }),
  );
  assert.equal((await sub2Promise).status, 201);
});

// ── Test 17: Regression — Ed25519 Signed Effects RPC fail-closed + KATA_CONTENT_PLANE_TOKEN auth ──
test("Effects RPC verifies Ed25519 SignedResponseEnvelope fail-closed and /content/v1 accepts KATA_CONTENT_PLANE_TOKEN", async () => {
  const wasmMod = loadSharedWasm();
  const controlKp = ed25519KeypairFromSeedByte(0xc1);
  const apiKp = ed25519KeypairFromSeedByte(0xc2);
  const effectsKp = ed25519KeypairFromSeedByte(0xc3);
  const evilKp = ed25519KeypairFromSeedByte(0xc4);
  const { adapter } = makeNodeSqliteAdapter();
  const wsHarness = makeMockWsHost();
  const nowMs = 1_730_000_000_000;
  const contentToken = "kata-content-plane-static-secret-token";

  const engine = new ControlDOEngine(
    adapter,
    wasmMod,
    {
      controlSigningKeyHex: controlKp.seedHex,
      apiVerifyingKeyHex: apiKp.publicKeyHex,
      expectedRelease: "0.0.2",
      pinnedEffectsPeerPubkeysHex: [effectsKp.publicKeyHex],
      contentPlaneToken: contentToken,
      r2Endpoint: "https://acct.r2.cloudflarestorage.com",
      r2Bucket: "kata-cas-auth",
      r2Region: "auto",
      r2AccessKeyId: "AKIA-TEST",
      r2SecretAccessKey: "SECRET-TEST",
      nowFn: () => nowMs,
      rngHexFn: () => "c5".repeat(32),
    },
    null,
    wsHarness.host,
  );

  // Connect authenticated effects tunnel.
  const effWs = wsHarness.createSocket();
  engine.acceptInternalWebSocket("effects", effWs);
  await engine.handleWebSocketMessage(
    effWs,
    JSON.stringify(
      signTunnelHelloFrame(
        {
          nonce_hex: "c6".repeat(32),
          peer_id: "effects-signed",
          protocol_version: 1,
          public_key_hex: effectsKp.publicKeyHex,
          role: "effects",
          timestamp_unix_ms: nowMs,
        },
        "effects",
        effectsKp.privateKey,
      ),
    ),
  );
  assert.equal(JSON.parse(effWs.sent[0]).kind, "tunnel_welcome");

  // 1. Unsigned effects_rpc_response -> rejected!
  let prevLen = effWs.sent.length;
  const p1 = engine.invokeEffectsRpc({ op: "workspace_head" });
  await waitForSent(effWs, prevLen);
  const r1 = JSON.parse(effWs.sent[effWs.sent.length - 1]) as { stream_id: string };
  await engine.handleWebSocketMessage(
    effWs,
    JSON.stringify({ kind: "effects_rpc_response", stream_id: r1.stream_id, envelope: { head: "fake" } }),
  );
  await assert.rejects(p1, /protocol_version/);

  // 2. Response signed by wrong keypair (evilKp) -> rejected!
  prevLen = effWs.sent.length;
  const p2 = engine.invokeEffectsRpc({ op: "workspace_head" });
  await waitForSent(effWs, prevLen);
  const r2 = JSON.parse(effWs.sent[effWs.sent.length - 1]) as { stream_id: string };
  await engine.handleWebSocketMessage(
    effWs,
    JSON.stringify({
      kind: "effects_rpc_response",
      stream_id: r2.stream_id,
      envelope: signEffectsRpcResponseEnvelope(
        { frame: "final_ok", head: "evil" },
        evilKp.privateKey,
        evilKp.publicKeyHex,
        nowMs,
      ),
    }),
  );
  await assert.rejects(p2, /pubkey does not match/);

  // 3. Response signed by effectsKp with tampered response_json -> rejected!
  prevLen = effWs.sent.length;
  const p3 = engine.invokeEffectsRpc({ op: "workspace_head" });
  await waitForSent(effWs, prevLen);
  const r3 = JSON.parse(effWs.sent[effWs.sent.length - 1]) as { stream_id: string };
  const tamperedEnv = signEffectsRpcResponseEnvelope(
    { frame: "final_ok", head: "good" },
    effectsKp.privateKey,
    effectsKp.publicKeyHex,
    nowMs,
  );
  tamperedEnv.response_json = JSON.stringify({ frame: "final_ok", head: "tampered" });
  await engine.handleWebSocketMessage(
    effWs,
    JSON.stringify({ kind: "effects_rpc_response", stream_id: r3.stream_id, envelope: tamperedEnv }),
  );
  await assert.rejects(p3, /Ed25519 verification failed/);

  // 4. Valid signed ServerFrame::FinalErr -> rejects with final_err!
  prevLen = effWs.sent.length;
  const p4 = engine.invokeEffectsRpc({ op: "workspace_head" });
  await waitForSent(effWs, prevLen);
  const r4 = JSON.parse(effWs.sent[effWs.sent.length - 1]) as { stream_id: string };
  await engine.handleWebSocketMessage(
    effWs,
    JSON.stringify({
      kind: "effects_rpc_response",
      stream_id: r4.stream_id,
      envelope: signEffectsRpcResponseEnvelope(
        { frame: "final_err", message: "repo locked" },
        effectsKp.privateKey,
        effectsKp.publicKeyHex,
        nowMs,
      ),
    }),
  );
  await assert.rejects(p4, /final_err: repo locked/);

  // 5. /content/v1/presign/put/:sha256 accepts matching KATA_CONTENT_PLANE_TOKEN, rejects wrong token 401, still accepts Ed25519 API token!
  const sha = createHash("sha256").update("token-check").digest("hex");
  const okStatic = await engine.handleHttpRequest(
    new Request(`https://ctrl.example.test/content/v1/presign/put/${sha}`, {
      method: "POST",
      headers: { authorization: `Bearer ${contentToken}`, "content-type": "application/json" },
      body: JSON.stringify({ size_bytes: 11 }),
    }),
  );
  assert.equal(okStatic.status, 200);

  const badStatic = await engine.handleHttpRequest(
    new Request(`https://ctrl.example.test/content/v1/presign/put/${sha}`, {
      method: "POST",
      headers: { authorization: "Bearer wrong-static-token", "content-type": "application/json" },
      body: JSON.stringify({ size_bytes: 11 }),
    }),
  );
  assert.equal(badStatic.status, 401);

  const apiTok = mintApiTokenV2({
    privateKey: apiKp.privateKey,
    scope: "submitter",
    issuedFor: "worker-api",
    issuedAtMs: nowMs - 1000,
    expiresAtMs: nowMs + 600_000,
  });
  const okApiTok = await engine.handleHttpRequest(
    new Request(`https://ctrl.example.test/content/v1/presign/put/${sha}`, {
      method: "POST",
      headers: { authorization: `Bearer ${apiTok}`, "content-type": "application/json" },
      body: JSON.stringify({ size_bytes: 11 }),
    }),
  );
  assert.equal(okApiTok.status, 200);
});

// ── Test 18: Regression — unplaced stage durable dispatch_retry wakes on slot release & worker connect ──
test("Unplaced stages persist durable dispatch_retry timers and wake automatically on slot release and worker welcome", async () => {
  const wasmMod = loadSharedWasm();
  const controlKp = ed25519KeypairFromSeedByte(0xd1);
  const apiKp = ed25519KeypairFromSeedByte(0xd2);
  const nodeKp = ed25519KeypairFromSeedByte(0xd3);
  const { db, adapter } = makeNodeSqliteAdapter();
  const wsHarness = makeMockWsHost();
  const alarms: number[] = [];
  let clockMs = 1_730_000_000_000;
  let rngSeq = 0;

  const engine = new ControlDOEngine(
    adapter,
    wasmMod,
    {
      controlSigningKeyHex: controlKp.seedHex,
      apiVerifyingKeyHex: apiKp.publicKeyHex,
      expectedRelease: "0.0.2",
      nowFn: () => clockMs,
      rngHexFn: () => (++rngSeq).toString(16).padStart(12, "0").padEnd(64, "d"),
    },
    { setAlarm: (ts) => void alarms.push(ts) },
    wsHarness.host,
  );
  const submitterTok = mintApiTokenV2({
    privateKey: apiKp.privateKey,
    scope: "submitter",
    issuedFor: "ci",
    issuedAtMs: clockMs - 1000,
    expiresAtMs: clockMs + 600_000,
  });
  const { programJson } = buildCheckedExecutionProgramJson(wasmMod, {
    workflowName: "retry-wake-wf",
    stages: [{ id: "work", prompt: "echo work" }],
  });

  // 1. Submit exec-offline while ZERO workers are online -> persisted as durable dispatch_retry!
  const offlineResp = await engine.handleHttpRequest(
    new Request("https://ctrl.example.test/api/v1/executions", {
      method: "POST",
      headers: { authorization: `Bearer ${submitterTok}`, "content-type": "application/json" },
      body: JSON.stringify({ execution_id: "exec-offline", program_json: programJson }),
    }),
  );
  assert.equal(offlineResp.status, 201);
  const pendingRetry1 = db
    .prepare("SELECT kind, due_at_ms, fired_at_ms FROM execution_timers WHERE execution_id = 'exec-offline'")
    .get() as { kind: string; due_at_ms: number; fired_at_ms: number | null };
  assert.equal(pendingRetry1.kind, "dispatch_retry");
  assert.equal(pendingRetry1.fired_at_ms, null);
  assert.ok(alarms.includes(pendingRetry1.due_at_ms), "unplaced stage must schedule DO alarm");

  // 2. Admit & connect a 1-slot worker -> welcome immediately wakes & dispatches exec-offline!
  engine.admitNodeRecord({
    node_id: "node-1slot",
    node_name: "single-slot-worker",
    public_key_hex: nodeKp.publicKeyHex,
    slots: 1,
  });
  const nodeWs = wsHarness.createSocket();
  engine.acceptInternalWebSocket("node", nodeWs);
  await engine.handleWebSocketMessage(
    nodeWs,
    JSON.stringify(
      signNodeHelloV3(
        {
          protocol_version: 3,
          node_public_key_hex: nodeKp.publicKeyHex,
          node_nonce_hex: "d4".repeat(32),
          generation: 1,
          incarnation: 1,
          release: "0.0.2",
          executor_term_hex: "dd".repeat(32),
          isolation_class: "oci",
          build_cache_available: false,
          availability: "always_on",
          suspend_window_ms: 0,
          containment_certified: true,
          subtree_clean: true,
          slots: 1,
          intake_schema_version: 1,
          prior_intake: [],
          mode: { kind: "hello" },
        },
        nodeKp.privateKey,
      ),
    ),
  );
  const firstDispatch = nodeWs.sent
    .map((s) => JSON.parse(s) as { frame?: string; capsule?: Record<string, unknown> })
    .find((f) => f.frame === "dispatch" && Boolean(f.capsule));
  assert.ok(firstDispatch?.capsule, "worker welcome must immediately wake queued dispatch_retry stage");
  assert.ok(isValidUlid(String(firstDispatch.capsule.attempt_id)));
  assert.ok(isValidUlid(String(firstDispatch.capsule.execution_id)));

  // 3. Submit exec-queued while the 1-slot worker is saturated -> queues durable dispatch_retry!
  const beforeQueued = nodeWs.sent.length;
  const queuedResp = await engine.handleHttpRequest(
    new Request("https://ctrl.example.test/api/v1/executions", {
      method: "POST",
      headers: { authorization: `Bearer ${submitterTok}`, "content-type": "application/json" },
      body: JSON.stringify({ execution_id: "exec-queued", program_json: programJson }),
    }),
  );
  assert.equal(queuedResp.status, 201);
  assert.equal(nodeWs.sent.length, beforeQueued, "saturated worker must not receive over-capacity dispatch");
  const pendingRetry2 = db
    .prepare("SELECT kind, fired_at_ms FROM execution_timers WHERE execution_id = 'exec-queued'")
    .get() as { kind: string; fired_at_ms: number | null };
  assert.equal(pendingRetry2.kind, "dispatch_retry");
  assert.equal(pendingRetry2.fired_at_ms, null);

  // 4. Worker completes exec-offline via canonical WorkerMessage (attempt_id only) -> frees slot -> immediately wakes exec-queued!
  clockMs += 500;
  await engine.handleWebSocketMessage(
    nodeWs,
    JSON.stringify({
      frame: "worker_message",
      kind: "completed_capsule",
      data: {
        attempt_id: firstDispatch.capsule.attempt_id,
        exit_code: 0,
        capture_exceeded: false,
        envelope: { ok: true, output: "done-1" },
      },
    }),
  );
  const secondDispatch = nodeWs.sent
    .slice(beforeQueued)
    .map((s) => JSON.parse(s) as { frame?: string; capsule?: Record<string, unknown> })
    .find((f) => f.frame === "dispatch" && Boolean(f.capsule));
  assert.ok(secondDispatch?.capsule, "freeing worker slot must immediately wake queued dispatch_retry stage");
  assert.notEqual(secondDispatch.capsule.attempt_id, firstDispatch.capsule.attempt_id);
  const clearedRetry2 = db
    .prepare("SELECT fired_at_ms FROM execution_timers WHERE execution_id = 'exec-queued'")
    .get() as { fired_at_ms: number | null };
  assert.notEqual(clearedRetry2.fired_at_ms, null);
});

// ── Test 19: Regression — GitHub 503 retry cleanup, global /events/ws rowid replay, Worker ETag 304 + CSP ──
test("GitHub 503 releases delivery_id for retry, global /api/v1/events/ws replays by rowid, and Worker UI serves ETag 304 + CSP", async () => {
  const wasmMod = loadSharedWasm();
  const controlKp = ed25519KeypairFromSeedByte(0xe1);
  const apiKp = ed25519KeypairFromSeedByte(0xe2);
  const nodeKp = ed25519KeypairFromSeedByte(0xe3);
  const { db, adapter } = makeNodeSqliteAdapter();
  const wsHarness = makeMockWsHost();
  let clockMs = 1_730_000_000_000;
  let rngSeq = 0;
  const webhookSecret = "gh-retry-test-secret";

  const engine = new ControlDOEngine(
    adapter,
    wasmMod,
    {
      controlSigningKeyHex: controlKp.seedHex,
      apiVerifyingKeyHex: apiKp.publicKeyHex,
      expectedRelease: "0.0.2",
      githubWebhookSecret: webhookSecret,
      nowFn: () => clockMs,
      rngHexFn: () => (++rngSeq).toString(16).padStart(12, "0").padEnd(64, "e"),
    },
    null,
    wsHarness.host,
  );
  const adminTok = mintApiTokenV2({
    privateKey: apiKp.privateKey,
    scope: "admin",
    issuedFor: "admin",
    issuedAtMs: clockMs - 1000,
    expiresAtMs: clockMs + 600_000,
  });
  const viewerTok = mintApiTokenV2({
    privateKey: apiKp.privateKey,
    scope: "viewer",
    issuedFor: "viewer",
    issuedAtMs: clockMs - 1000,
    expiresAtMs: clockMs + 600_000,
  });

  // Register a GitHub trigger requiring remote SourceBundle compile (fails 503 when no worker is connected).
  const createTrg = await engine.handleHttpRequest(
    new Request("https://ctrl.example.test/api/v1/triggers", {
      method: "POST",
      headers: { authorization: `Bearer ${adminTok}`, "content-type": "application/json" },
      body: JSON.stringify({
        id: "gh-bundle-trg",
        github: { event: "push", repos: ["org/kata"] },
        source_bundle: {
          entry: "main.star",
          files: { "main.star": "workflow('gh-wf', root=[stage(id='s', prompt='hi')])\n" },
        },
      }),
    }),
  );
  assert.equal(createTrg.status, 201);

  const ghBody = JSON.stringify({ repository: { full_name: "org/kata" } });
  const sig = `sha256=${createHmac("sha256", webhookSecret).update(ghBody).digest("hex")}`;
  const sendHook = () =>
    engine.handleHttpRequest(
      new Request("https://ctrl.example.test/api/v1/webhooks/github", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-github-event": "push",
          "x-github-delivery": "deliv-transient-503",
          "x-hub-signature-256": sig,
        },
        body: ghBody,
      }),
    );

  // 1. No worker connected -> returns 503 and releases `github:deliv-transient-503`!
  const fail503 = await sendHook();
  assert.equal(fail503.status, 503);
  const delivCount = db
    .prepare("SELECT COUNT(*) AS c FROM webhook_deliveries WHERE delivery_id = 'github:deliv-transient-503'")
    .get() as { c: number };
  assert.equal(delivCount.c, 0, "transient 503 webhook failure must release delivery_id for GitHub retry");

  // 2. Connect worker, retry exact same X-GitHub-Delivery -> succeeds 202!
  engine.admitNodeRecord({
    node_id: "node-gh",
    node_name: "gh-compiler",
    public_key_hex: nodeKp.publicKeyHex,
    slots: 2,
  });
  const nodeWs = wsHarness.createSocket();
  engine.acceptInternalWebSocket("node", nodeWs);
  await engine.handleWebSocketMessage(
    nodeWs,
    JSON.stringify(
      signNodeHelloV3(
        {
          protocol_version: 3,
          node_public_key_hex: nodeKp.publicKeyHex,
          node_nonce_hex: "e4".repeat(32),
          generation: 1,
          incarnation: 1,
          release: "0.0.2",
          executor_term_hex: "ee".repeat(32),
          isolation_class: "oci",
          build_cache_available: false,
          availability: "always_on",
          suspend_window_ms: 0,
          containment_certified: true,
          subtree_clean: true,
          slots: 2,
          intake_schema_version: 1,
          prior_intake: [],
          mode: { kind: "hello" },
        },
        nodeKp.privateKey,
      ),
    ),
  );
  const { programJson, programHash } = buildCheckedExecutionProgramJson(wasmMod, {
    workflowName: "gh-wf",
    stages: [{ id: "s", prompt: "hi" }],
  });
  const prevLen = nodeWs.sent.length;
  const retryPromise = sendHook();
  await waitForSent(nodeWs, prevLen);
  const cmp = JSON.parse(nodeWs.sent[nodeWs.sent.length - 1]) as {
    request_id: string;
    bundle_digest_hex: string;
  };
  await engine.handleWebSocketMessage(
    nodeWs,
    JSON.stringify({
      frame: "bundle_compiled",
      request_id: cmp.request_id,
      bundle_digest_hex: cmp.bundle_digest_hex,
      program_digest_hex: programHash,
      program_json: programJson,
      signature_hex: signCompileBundleResultHex(
        nodeKp.privateKey,
        cmp.request_id,
        cmp.bundle_digest_hex,
        true,
        programHash,
        null,
      ),
    }),
  );
  const ok202 = await retryPromise;
  assert.equal(ok202.status, 202);
  const ok202Json = (await ok202.json()) as { duplicate: boolean; admissions: Array<{ status: string }> };
  assert.equal(ok202Json.duplicate, false);
  assert.equal(ok202Json.admissions[0].status, "admitted");
  // Third delivery deduplicates properly!
  const dup200 = await sendHook();
  assert.equal(dup200.status, 200);
  assert.equal(((await dup200.json()) as { duplicate: boolean }).duplicate, true);

  // 3. Global /api/v1/events/ws replay across multiple executions uses monotonic SQLite rowid!
  const sub1 = await engine.handleHttpRequest(
    new Request("https://ctrl.example.test/api/v1/executions", {
      method: "POST",
      headers: { authorization: `Bearer ${adminTok}`, "content-type": "application/json" },
      body: JSON.stringify({ execution_id: "ev-global-1", workflow_name: "wf1" }),
    }),
  );
  assert.equal(sub1.status, 201);
  const sub2 = await engine.handleHttpRequest(
    new Request("https://ctrl.example.test/api/v1/executions", {
      method: "POST",
      headers: { authorization: `Bearer ${adminTok}`, "content-type": "application/json" },
      body: JSON.stringify({ execution_id: "ev-global-2", workflow_name: "wf2" }),
    }),
  );
  assert.equal(sub2.status, 201);

  const allWs = wsHarness.createSocket();
  engine.acceptEventsWebSocket(allWs);
  await engine.handleWebSocketMessage(allWs, JSON.stringify({ type: "auth", token: viewerTok, since: 0 }));
  const allEvents = allWs.sent.slice(1).map((s) => JSON.parse(s) as { id: number; data: { execution_id: string } });
  const ev1 = allEvents.find((e) => e.data.execution_id === "ev-global-1");
  const ev2 = allEvents.find((e) => e.data.execution_id === "ev-global-2");
  assert.ok(ev1 && ev2 && ev2.id > ev1.id, "global replay event ids must be strictly monotonic across executions");

  const resumedWs = wsHarness.createSocket();
  engine.acceptEventsWebSocket(resumedWs);
  await engine.handleWebSocketMessage(
    resumedWs,
    JSON.stringify({ type: "auth", token: viewerTok, since: ev1.id }),
  );
  const resumedEvents = resumedWs.sent
    .slice(1)
    .map((s) => JSON.parse(s) as { id: number; data: { execution_id: string } });
  assert.ok(
    resumedEvents.some((e) => e.data.execution_id === "ev-global-2"),
    "global since replay must include newer execution ev-global-2 even though its per-exec seq is 1",
  );
  assert.ok(
    !resumedEvents.some((e) => e.data.execution_id === "ev-global-1"),
    "global since replay must not re-send already-seen ev-global-1",
  );

  // 4. Worker static Cockpit UI: strong SHA-256 ETag, If-None-Match -> 304 Not Modified, and aligned CSP!
  let doCalls = 0;
  const handler = createControlWorkerFetchHandler(
    () => ({
      fetch: async () => {
        doCalls += 1;
        return new Response("ok");
      },
    }),
    {
      webAssets: {
        indexHtml: "<!doctype html><html><body>cockpit-v3</body></html>",
        appJs: "export const v = 3;",
        appCss: "body{margin:0}",
      },
    },
  );
  const env: ControlWorkerEnv = {
    KATA_CONTROL_SIGNING_KEY_HEX: controlKp.seedHex,
    KATA_API_VERIFYING_KEY_HEX: apiKp.publicKeyHex,
    REQUIRE_CF_ACCESS: "false",
  };
  const rHtml = await handler(new Request("https://ctrl.example.test/"), env);
  assert.equal(rHtml.status, 200);
  const csp = rHtml.headers.get("content-security-policy") ?? "";
  assert.ok(
    csp.includes("connect-src 'self' http: https: ws: wss:"),
    `expected aligned connect-src in CSP, got: ${csp}`,
  );
  const htmlEtag = rHtml.headers.get("etag") ?? "";
  assert.match(htmlEtag, /^"[0-9a-f]{64}"$/);

  const rHtml304 = await handler(
    new Request("https://ctrl.example.test/", { headers: { "if-none-match": htmlEtag } }),
    env,
  );
  assert.equal(rHtml304.status, 304);
  assert.equal(await rHtml304.text(), "");

  const rJs = await handler(new Request("https://ctrl.example.test/assets/app.js"), env);
  const jsEtag = rJs.headers.get("etag") ?? "";
  assert.match(jsEtag, /^"[0-9a-f]{64}"$/);
  const rJs304 = await handler(
    new Request("https://ctrl.example.test/assets/app.js", { headers: { "if-none-match": jsEtag } }),
    env,
  );
  assert.equal(rJs304.status, 304);
  assert.equal(doCalls, 0);
});

// ── Test 20: Full Live Rust Wire Interop — ULIDs, R2 Capsule Upload, WorkerMessage & EffectsRpcRequest ──
test("ControlDO mints canonical ULIDs, uploads Capsule + empty tree to R2 before Dispatch, handles CapsuleProgress/CompletedCapsule, and emits exact Rust EffectsRpcRequest", async () => {
  const wasmMod = loadSharedWasm();
  const controlKp = ed25519KeypairFromSeedByte(0xf1);
  const apiKp = ed25519KeypairFromSeedByte(0xf2);
  const nodeKp = ed25519KeypairFromSeedByte(0xf3);
  const effectsKp = ed25519KeypairFromSeedByte(0xf4);
  const { adapter } = makeNodeSqliteAdapter();
  const wsHarness = makeMockWsHost();
  const r2Objects = new Map<string, Uint8Array>();
  let clockMs = 1_730_000_000_000;
  let rngSeq = 0;

  const engine = new ControlDOEngine(
    adapter,
    wasmMod,
    {
      controlSigningKeyHex: controlKp.seedHex,
      apiVerifyingKeyHex: apiKp.publicKeyHex,
      expectedRelease: "0.0.2",
      pinnedEffectsPeerPubkeysHex: [effectsKp.publicKeyHex],
      defaultEnvironmentIdHex: "11".repeat(32),
      defaultPlatformIdHex: "22".repeat(32),
      r2Endpoint: "https://acct.r2.cloudflarestorage.com",
      r2Bucket: "kata-cas-interop",
      r2Region: "auto",
      r2AccessKeyId: "AKIA-INTEROP",
      r2SecretAccessKey: "SECRET-INTEROP",
      r2FetchFn: async (input, init) => {
        const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
        const m = /\/kata-cas-interop\/([^?]+)/.exec(url);
        const key = m?.[1] ?? url;
        if (init?.method === "PUT") {
          const bytes = init.body instanceof Uint8Array ? init.body : new Uint8Array();
          r2Objects.set(key, bytes);
          return new Response(null, { status: 200 });
        }
        if ((init?.method ?? "GET") === "GET") {
          const found = r2Objects.get(key);
          if (found) return new Response(found, { status: 200 });
        }
        return new Response(null, { status: 404 });
      },
      nowFn: () => clockMs,
      rngHexFn: () => (++rngSeq).toString(16).padStart(12, "0").padEnd(64, "f"),
    },
    null,
    wsHarness.host,
  );

  // Verify encodeUlid produces valid 26-char Crockford Base32 ULIDs.
  const sampleUlid = encodeUlid(clockMs, "0123456789abcdef0123");
  assert.equal(sampleUlid.length, 26);
  assert.ok(isValidUlid(sampleUlid));

  // Admit & connect worker + effects tunnel + events WS subscriber.
  engine.admitNodeRecord({
    node_id: "node-interop",
    node_name: "interop-worker",
    public_key_hex: nodeKp.publicKeyHex,
    slots: 2,
  });
  const nodeWs = wsHarness.createSocket();
  engine.acceptInternalWebSocket("node", nodeWs);
  await engine.handleWebSocketMessage(
    nodeWs,
    JSON.stringify(
      signNodeHelloV3(
        {
          protocol_version: 3,
          node_public_key_hex: nodeKp.publicKeyHex,
          node_nonce_hex: "f5".repeat(32),
          generation: 1,
          incarnation: 4,
          release: "0.0.2",
          executor_term_hex: "ff".repeat(32),
          isolation_class: "oci",
          build_cache_available: false,
          availability: "always_on",
          suspend_window_ms: 0,
          containment_certified: true,
          subtree_clean: true,
          slots: 2,
          intake_schema_version: 1,
          prior_intake: [],
          mode: { kind: "hello" },
        },
        nodeKp.privateKey,
      ),
    ),
  );
  assert.equal(JSON.parse(nodeWs.sent[0]).type, "welcome");

  const effWs = wsHarness.createSocket();
  engine.acceptInternalWebSocket("effects", effWs);
  await engine.handleWebSocketMessage(
    effWs,
    JSON.stringify(
      signTunnelHelloFrame(
        {
          nonce_hex: "f6".repeat(32),
          peer_id: "effects-interop",
          protocol_version: 1,
          public_key_hex: effectsKp.publicKeyHex,
          role: "effects",
          timestamp_unix_ms: clockMs,
        },
        "effects",
        effectsKp.privateKey,
      ),
    ),
  );
  assert.equal(JSON.parse(effWs.sent[0]).kind, "tunnel_welcome");

  const adminTok = mintApiTokenV2({
    privateKey: apiKp.privateKey,
    scope: "admin",
    issuedFor: "interop-admin",
    issuedAtMs: clockMs - 1000,
    expiresAtMs: clockMs + 600_000,
  });

  // 1. Submit execution WITHOUT explicit execution_id -> mints real ULID + uploads Capsule + empty tree to R2!
  const { programJson } = buildCheckedExecutionProgramJson(wasmMod, {
    workflowName: "interop-wf",
    stages: [{ id: "run_cmd", prompt: "echo interop-ok" }],
  });
  const subResp = await engine.handleHttpRequest(
    new Request("https://ctrl.example.test/api/v1/executions", {
      method: "POST",
      headers: { authorization: `Bearer ${adminTok}`, "content-type": "application/json" },
      body: JSON.stringify({ program_json: programJson }),
    }),
  );
  assert.equal(subResp.status, 201);
  const subJson = (await subResp.json()) as { id: string };
  assert.ok(isValidUlid(subJson.id), `default execution_id must be valid 26-char ULID, got ${subJson.id}`);

  const dispatchMsg = nodeWs.sent
    .map((s) => JSON.parse(s) as { frame?: string; capsule?: Record<string, unknown> })
    .find((f) => f.frame === "dispatch");
  assert.ok(dispatchMsg?.capsule, "must send ControlToNodeFrame::Dispatch");
  const assign = dispatchMsg.capsule;
  assert.equal(assign.execution_id, subJson.id);
  assert.ok(isValidUlid(String(assign.attempt_id)));
  assert.ok(isValidUlid(String(assign.command_id)));
  assert.equal(assign.placed_on, "node-interop");
  assert.equal(assign.worker_incarnation, 4);
  const capRef = assign.capsule as { id: string; object: string; size_bytes: number };

  // Both Capsule bytes and empty TreeManifest bytes MUST have been uploaded to R2 BEFORE Dispatch!
  const uploadedCapBytes = r2Objects.get(casObjectKey(capRef.object));
  assert.ok(uploadedCapBytes, "canonical Capsule JSON blob must be uploaded to R2 before Dispatch");
  assert.equal(uploadedCapBytes.byteLength, capRef.size_bytes);
  const parsedCapJson = JSON.parse(new TextDecoder().decode(uploadedCapBytes)) as {
    id: string;
    environment: string;
    platform: string;
  };
  assert.equal(parsedCapJson.id, capRef.id);
  assert.equal(parsedCapJson.environment, "11".repeat(32));
  assert.equal(parsedCapJson.platform, "22".repeat(32));

  // Worker can immediately fetch a presigned GET URL for `assignment.capsule.object`!
  const presignGetResp = await engine.handleHttpRequest(
    new Request(`https://ctrl.example.test/content/v1/presign/get/${capRef.object}`, {
      method: "POST",
      headers: { authorization: `Bearer ${adminTok}` },
    }),
  );
  assert.equal(presignGetResp.status, 200);

  // 2. Canonical WorkerMessage::CapsuleProgress broadcasts live progress to /api/v1/events/ws!
  const evWs = wsHarness.createSocket();
  engine.acceptEventsWebSocket(evWs);
  await engine.handleWebSocketMessage(
    evWs,
    JSON.stringify({ type: "auth", token: adminTok, execution_id: subJson.id }),
  );
  const evBefore = evWs.sent.length;
  await engine.handleWebSocketMessage(
    nodeWs,
    JSON.stringify({
      frame: "worker_message",
      kind: "capsule_progress",
      data: {
        attempt_id: assign.attempt_id,
        byte_offset: 128,
        preview: "interop-ok\n",
        dropped: 0,
      },
    }),
  );
  assert.equal(evWs.sent.length, evBefore + 1);
  const progEv = JSON.parse(evWs.sent[evWs.sent.length - 1]) as {
    event: string;
    data: { preview: string; byte_offset: number };
  };
  assert.equal(progEv.event, "progress");
  assert.equal(progEv.data.preview, "interop-ok\n");
  assert.equal(progEv.data.byte_offset, 128);

  // 3. Exact Rust EffectsRpcRequest wire format on /workspace, /park, and classify_liveness / classify_target_pin callbacks!
  await engine.handleWebSocketMessage(
    effWs,
    JSON.stringify({
      kind: "effects_rpc_callback",
      stream_id: "cb-live",
      callback: { cb: "classify_liveness", execution_id: subJson.id },
    }),
  );
  assert.deepEqual(
    JSON.parse(effWs.sent[effWs.sent.length - 1]).reply,
    { cb_reply: "liveness", liveness: "Live" },
  );

  await engine.handleWebSocketMessage(
    effWs,
    JSON.stringify({
      kind: "effects_rpc_callback",
      stream_id: "cb-pin",
      callback: { cb: "classify_target_pin", execution_id: subJson.id },
    }),
  );
  assert.deepEqual(
    JSON.parse(effWs.sent[effWs.sent.length - 1]).reply,
    { cb_reply: "target_pin", claim: { Owned: null } },
  );

  const beforeWsReq = effWs.sent.length;
  const wsStatusPromise = engine.handleHttpRequest(
    new Request(`https://ctrl.example.test/api/v1/executions/${subJson.id}/workspace`, {
      method: "GET",
      headers: { authorization: `Bearer ${adminTok}` },
    }),
  );
  await waitForSent(effWs, beforeWsReq);
  const wsReqFrame = JSON.parse(effWs.sent[effWs.sent.length - 1]) as {
    stream_id: string;
    envelope: { request_json: string };
  };
  assert.deepEqual(JSON.parse(wsReqFrame.envelope.request_json), {
    method: "recorded_workspace_status",
    key: { execution_id: subJson.id, invocation_id: null, stage_name: null },
  });
  await engine.handleWebSocketMessage(
    effWs,
    JSON.stringify({
      kind: "effects_rpc_response",
      stream_id: wsReqFrame.stream_id,
      envelope: signEffectsRpcResponseEnvelope(
        {
          frame: "final_ok",
          result_type: "optional_recorded_workspace_status",
          status: { workspace_root: "/ws/run", head: "deadbeef", tree_id: "cafebabe" },
        },
        effectsKp.privateKey,
        effectsKp.publicKeyHex,
        clockMs,
      ),
    }),
  );
  const wsStatusResp = await wsStatusPromise;
  assert.equal(wsStatusResp.status, 200);
  const wsStatusJson = (await wsStatusResp.json()) as { available: boolean; head: string; tree_id: string };
  assert.equal(wsStatusJson.available, true);
  assert.equal(wsStatusJson.head, "deadbeef");
  assert.equal(wsStatusJson.tree_id, "cafebabe");

  // Complete attempt via attempt_id-only CompletedCapsule with a real Rust empty TreeDelta work_delta
  // stored in R2: an empty `/work` delta (changes: []) must NOT trap the stage in awaiting_work_apply!
  const emptyDeltaBytes = new TextEncoder().encode(
    JSON.stringify({
      schema_version: 14,
      base: {
        schema_version: 14,
        id: "59ee48d75ae4b4741c2a7cfcbe2b998fa6dab8df43c8599235cdc0c869ef97c7",
        object_id: "7d5a11b709835ed635ec26632de4360b3d6f9d5de8498fc7fd79253c2b2220b4",
        size_bytes: 33,
        privacy: "public",
      },
      changes: [],
    }),
  );
  const emptyDeltaSha = createHash("sha256").update(emptyDeltaBytes).digest("hex");
  r2Objects.set(`cas/${emptyDeltaSha.slice(0, 2)}/${emptyDeltaSha}.sha256`, emptyDeltaBytes);
  await engine.handleWebSocketMessage(
    nodeWs,
    JSON.stringify({
      frame: "worker_message",
      kind: "completed_capsule",
      data: {
        attempt_id: assign.attempt_id,
        exit_code: 0,
        capture_exceeded: false,
        work_delta: {
          schema_version: 14,
          id: "96".repeat(32),
          object_id: emptyDeltaSha,
          size_bytes: emptyDeltaBytes.byteLength,
          privacy: "private",
        },
        envelope: { ok: true, output: "interop-ok" },
      },
    }),
  );
  const doneExec = (await (
    await engine.handleHttpRequest(
      new Request(`https://ctrl.example.test/api/v1/executions/${subJson.id}`, {
        headers: { authorization: `Bearer ${adminTok}` },
      }),
    )
  ).json()) as { status: string };
  assert.equal(doneExec.status, "completed");

  // Regression: /content/v1/index/environments/:id must return released:false + root_promoted:true
  // (in kata-worker plane_index::resolve_environment, `released: true` refuses the env as GC-released).
  const envIdHex = "66".repeat(32);
  const manifestSha = "aa".repeat(32);
  const putIdxResp = await engine.handleHttpRequest(
    new Request(`https://ctrl.example.test/content/v1/index/environments/${envIdHex}`, {
      method: "PUT",
      headers: {
        authorization: `Bearer ${adminTok}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({ object_id_hex: manifestSha, size_bytes: 163145 }),
    }),
  );
  assert.equal(putIdxResp.status, 200);
  const getIdxResp = await engine.handleHttpRequest(
    new Request(`https://ctrl.example.test/content/v1/index/environments/${envIdHex}`, {
      headers: { authorization: `Bearer ${adminTok}` },
    }),
  );
  assert.equal(getIdxResp.status, 200);
  const idxJson = (await getIdxResp.json()) as {
    object_id_hex: string;
    size_bytes: number;
    released: boolean;
    root_promoted: boolean;
  };
  assert.equal(idxJson.object_id_hex, manifestSha);
  assert.equal(idxJson.size_bytes, 163145);
  assert.equal(idxJson.released, false, "active environment must NOT be marked GC-released");
  assert.equal(idxJson.root_promoted, true);
});

test("ControlDO gateway tunnel data URL & agent profile parsers fail closed on malformed inputs", () => {
  const urls = parseGatewayTunnelDataUrls(
    "tars2-gw=https://gw.example.test/, other-gw=http://100.95.154.4:8460",
  );
  assert.deepEqual(urls, {
    "tars2-gw": "https://gw.example.test",
    "other-gw": "http://100.95.154.4:8460",
  });
  assert.throws(
    () => parseGatewayTunnelDataUrls("tars2-gw=ftp://bad.example"),
    /http:\/\/ or https:\/\//i,
  );
  assert.throws(
    () => parseGatewayTunnelDataUrls("tars2-gw=https://a.test,tars2-gw=https://b.test"),
    /Duplicate gateway_id/i,
  );
  assert.throws(() => parseGatewayTunnelDataUrls("not-a-binding"), /expected '<gateway_id>=<url>'/i);

  const agents = parseControlAgentsJson(
    JSON.stringify({
      claude_oauth: {
        adapter: "nanocode_anthropic",
        model: "claude-sonnet-5-5",
        credential: { mode: "subscription", source: "kata_login" },
      },
      anthropic_api: {
        adapter: "nanocode_anthropic",
        model: "claude-sonnet-5-5",
        credential: { mode: "api_key", source: "env:ANTHROPIC_API_KEY" },
      },
      chatgpt_oauth: {
        adapter: "nanocode_openai",
        model: "gpt-6-luna",
        credential: { mode: "subscription", source: "kata_login" },
      },
    }),
  );
  assert.equal(agents.claude_oauth.protocol, "anthropic_messages");
  assert.equal(agents.claude_oauth.loginMode, "claude_oauth");
  assert.equal(agents.anthropic_api.protocol, "anthropic_messages");
  assert.equal(agents.anthropic_api.loginMode, "api_key");
  assert.equal(agents.chatgpt_oauth.protocol, "open_ai_responses");
  assert.equal(agents.chatgpt_oauth.loginMode, "chat_gpt_oauth");

  assert.throws(() => parseControlAgentsJson("not-json"), /KATA_AGENTS_JSON/);
  assert.throws(
    () =>
      parseControlAgentsJson(
        JSON.stringify({
          bad: {
            adapter: "unknown_adapter",
            model: "x",
            credential: { mode: "api_key", source: "env:X" },
          },
        }),
      ),
    /adapter/,
  );
});

test("ControlDO live gateway tunnel slice grant + pre-settlement revoke adopts marks and fails closed on grant error or unknown usage", async () => {
  const wasmMod = loadSharedWasm();
  const { adapter: sql } = makeNodeSqliteAdapter();
  const wsHarness = makeMockWsHost();
  const controlKp = ed25519KeypairFromSeedByte(0x81);
  const apiKp = ed25519KeypairFromSeedByte(0x82);
  const gwKp = ed25519KeypairFromSeedByte(0x83);
  const nodeKp = ed25519KeypairFromSeedByte(0x84);
  let clockMs = 1_770_000_000_000;
  let rngTick = 0;

  const engine = new ControlDOEngine(
    sql,
    wasmMod,
    {
      controlSigningKeyHex: controlKp.seedHex,
      apiVerifyingKeyHex: apiKp.publicKeyHex,
      expectedRelease: "0.0.3",
      leaseTtlMs: 30_000,
      renewIntervalMs: 5_000,
      pinnedGatewayPeerPubkeysHex: { "tars2-gw": gwKp.publicKeyHex },
      gatewayControlToken: "gw-ctrl-secret-tok",
      gatewayTunnelDataUrls: { "tars2-gw": "http://100.95.154.4:8460" },
      agents: parseControlAgentsJson(
        JSON.stringify({
          claude_oauth: {
            adapter: "nanocode_anthropic",
            model: "claude-sonnet-5-5",
            credential: { mode: "subscription", source: "kata_login" },
          },
          chatgpt_oauth: {
            adapter: "nanocode_openai",
            model: "gpt-6-luna",
            credential: { mode: "subscription", source: "kata_login" },
          },
        }),
      ),
      nowFn: () => {
        clockMs += 100;
        return clockMs;
      },
      rngHexFn: () => {
        rngTick += 1;
        return rngTick.toString(16).padStart(64, "a");
      },
    },
    null,
    wsHarness.host,
  );

  // 1. Connect residential gateway tunnel `tars2-gw`.
  const gwWs = wsHarness.createSocket();
  engine.acceptInternalWebSocket("gateway", gwWs);
  await engine.handleWebSocketMessage(
    gwWs,
    JSON.stringify(
      signTunnelHelloFrame(
        {
          gateway_id: "tars2-gw",
          nonce_hex: "81".repeat(32),
          peer_id: "tars2-gw",
          protocol_version: 1,
          public_key_hex: gwKp.publicKeyHex,
          role: "gateway",
          timestamp_unix_ms: clockMs,
        },
        "gateway",
        gwKp.privateKey,
      ),
    ),
  );
  assert.equal(JSON.parse(gwWs.sent[0]).kind, "tunnel_welcome");

  // 2. Admit & connect OCI worker node `tars1-oci`.
  sql.exec(
    `INSERT INTO nodes (node_id, node_name, public_key_hex, slots, state, admitted_at_ms)
     VALUES ('tars1-oci', 'tars1-oci', ?, 2, 'active', ?)`,
    nodeKp.publicKeyHex,
    clockMs,
  );
  const nodeWs = wsHarness.createSocket();
  engine.acceptInternalWebSocket("node", nodeWs);
  await engine.handleWebSocketMessage(
    nodeWs,
    JSON.stringify(
      signNodeHelloV3(
        {
          protocol_version: 3,
          node_public_key_hex: nodeKp.publicKeyHex,
          node_nonce_hex: "82".repeat(32),
          generation: 4,
          incarnation: 2,
          release: "0.0.3",
          executor_term_hex: "ff".repeat(32),
          isolation_class: "oci",
          build_cache_available: false,
          availability: "always_on",
          suspend_window_ms: 0,
          containment_certified: true,
          subtree_clean: true,
          slots: 2,
          intake_schema_version: 1,
          prior_intake: [],
          mode: { kind: "hello" },
        },
        nodeKp.privateKey,
      ),
    ),
  );
  assert.equal(JSON.parse(nodeWs.sent[0]).type, "welcome");

  const adminTok = mintApiTokenV2({
    privateKey: apiKp.privateKey,
    scope: "admin",
    issuedFor: "gw-test-admin",
    issuedAtMs: clockMs - 1000,
    expiresAtMs: clockMs + 600_000,
  });

  // 3. Submit a `claude_oauth` agent stage -> ControlDO MUST POST /control/v1/slices BEFORE dispatching to worker!
  const { programJson } = buildCheckedExecutionProgramJson(wasmMod, {
    workflowName: "stack-b-claude-oauth",
    stages: [{ id: "ask", agent: "claude_oauth", prompt: "Return ok" }],
  });
  const startPromise = engine.handleHttpRequest(
    new Request("https://ctrl.example.test/api/v1/executions", {
      method: "POST",
      headers: { authorization: `Bearer ${adminTok}`, "content-type": "application/json" },
      body: JSON.stringify({ program_json: programJson }),
    }),
  );

  await waitForSent(gwWs, 1);
  assert.equal(
    nodeWs.sent.length,
    1,
    "worker must NOT receive GatewaySlice or Dispatch before gateway acknowledges slice grant",
  );
  const grantHttpFrame = JSON.parse(gwWs.sent[1]) as {
    kind: string;
    request_id: string;
    method: string;
    path_and_query: string;
    headers: Array<[string, string]>;
    body_b64: string;
  };
  assert.equal(grantHttpFrame.kind, "gateway_http_request");
  assert.equal(grantHttpFrame.method, "POST");
  assert.equal(grantHttpFrame.path_and_query, "/control/v1/slices");
  assert.ok(
    grantHttpFrame.headers.some(
      ([k, v]) => k.toLowerCase() === "authorization" && v === "Bearer gw-ctrl-secret-tok",
    ),
  );
  const grantBody = JSON.parse(Buffer.from(grantHttpFrame.body_b64, "base64").toString("utf8")) as {
    slice_id: string;
    attempt_id: string;
    node_id: string;
    node_public_key_hex: string;
    node_incarnation: number;
    node_generation: number;
    protocol: string;
    login_mode: string;
    allowed_models: string[];
  };
  assert.equal(grantBody.node_id, "tars1-oci");
  assert.equal(grantBody.node_public_key_hex, nodeKp.publicKeyHex);
  assert.equal(grantBody.node_incarnation, 2);
  assert.equal(grantBody.node_generation, 4);
  assert.equal(grantBody.protocol, "anthropic_messages");
  assert.equal(grantBody.login_mode, "claude_oauth");
  assert.deepEqual(grantBody.allowed_models, ["claude-sonnet-5-5"]);

  await engine.handleWebSocketMessage(
    gwWs,
    JSON.stringify({
      kind: "gateway_http_response",
      request_id: grantHttpFrame.request_id,
      status: 200,
      headers: [["content-type", "application/json"]],
      body_b64: Buffer.from(
        JSON.stringify({
          gateway_generation: 7,
          slice_id: grantBody.slice_id,
          journaled_at_unix_ms: clockMs,
        }),
      ).toString("base64"),
    }),
  );

  const startResp = await startPromise;
  assert.equal(startResp.status, 201);
  const { id: execId } = (await startResp.json()) as { id: string };

  assert.equal(nodeWs.sent.length, 3, "worker must receive GatewaySlice then Dispatch after grant");
  const sliceFrame = JSON.parse(nodeWs.sent[1]) as {
    frame: string;
    attempt_id: string;
    gateway_url: string;
    slice_id: string;
    login_mode: string;
  };
  assert.equal(sliceFrame.frame, "gateway_slice");
  assert.equal(sliceFrame.attempt_id, grantBody.attempt_id);
  assert.equal(sliceFrame.gateway_url, "http://100.95.154.4:8460");
  assert.equal(sliceFrame.slice_id, grantBody.slice_id);
  assert.equal(sliceFrame.login_mode, "claude_oauth");
  assert.equal(JSON.parse(nodeWs.sent[2]).frame, "dispatch");

  // 4. Worker completes attempt -> ControlDO MUST POST /control/v1/slices/:id/revoke and adopt marks!
  const settlePromise = engine.handleWebSocketMessage(
    nodeWs,
    JSON.stringify({
      frame: "worker_message",
      kind: "completed_capsule",
      data: {
        attempt_id: grantBody.attempt_id,
        execution_id: execId,
        runtime_stage: "ask",
        exit_code: 0,
        envelope: { ok: true, parsed: { ok: true } },
      },
    }),
  );
  await waitForSent(gwWs, 2);
  const revokeFrame = JSON.parse(gwWs.sent[2]) as {
    kind: string;
    request_id: string;
    method: string;
    path_and_query: string;
  };
  assert.equal(revokeFrame.method, "POST");
  assert.equal(
    revokeFrame.path_and_query,
    `/control/v1/slices/${encodeURIComponent(grantBody.slice_id)}/revoke`,
  );
  await engine.handleWebSocketMessage(
    gwWs,
    JSON.stringify({
      kind: "gateway_http_response",
      request_id: revokeFrame.request_id,
      status: 200,
      headers: [["content-type", "application/json"]],
      body_b64: Buffer.from(
        JSON.stringify({
          gateway_generation: 7,
          slice_id: grantBody.slice_id,
          marks: [
            {
              gateway_generation: 7,
              mark_seq: 1,
              slice_id: grantBody.slice_id,
              attempt_id: grantBody.attempt_id,
              model: "claude-sonnet-5-5",
              protocol: "anthropic_messages",
              opened_at_unix_ms: clockMs,
              closed_at_unix_ms: clockMs,
              terminal: {
                kind: "completed",
                delivered: true,
                usage: {
                  input_tokens: 1200,
                  output_tokens: 45,
                  cache_read_tokens: 900,
                  cache_creation_tokens: 100,
                  cost_micros: 4200,
                },
              },
            },
          ],
          total_tokens_used: 1245,
          total_cost_micros_used: 4200,
          unspent_tokens_returned: 98755,
          unspent_cost_micros_returned: 995800,
          has_unknown_usage: false,
        }),
      ).toString("base64"),
    }),
  );
  await settlePromise;

  const adopted = sql.exec(
    "SELECT gateway_id, gateway_generation, mark_seq, input_tokens, output_tokens, cost_micros, terminal_kind FROM adopted_gateway_marks WHERE slice_id = ?",
    grantBody.slice_id,
  );
  assert.equal(adopted.length, 1);
  assert.equal(adopted[0].gateway_id, "tars2-gw");
  assert.equal(Number(adopted[0].gateway_generation), 7);
  assert.equal(Number(adopted[0].input_tokens), 1200);
  assert.equal(Number(adopted[0].output_tokens), 45);
  assert.equal(Number(adopted[0].cost_micros), 4200);
  assert.equal(adopted[0].terminal_kind, "completed");

  const execRow = sql.exec(
    "SELECT status, input_tokens, output_tokens, gateway_settled_micro_usd FROM executions WHERE execution_id = ?",
    execId,
  )[0];
  assert.equal(execRow.status, "completed");
  assert.equal(Number(execRow.input_tokens), 1200);
  assert.equal(Number(execRow.output_tokens), 45);
  assert.equal(Number(execRow.gateway_settled_micro_usd), 4200);

  // 5. Fail-closed check: if gateway refuses POST /control/v1/slices with 403, worker NEVER receives Dispatch!
  const { programJson: prog2Json } = buildCheckedExecutionProgramJson(wasmMod, {
    workflowName: "stack-b-grant-refused",
    stages: [{ id: "ask2", agent: "chatgpt_oauth", prompt: "Return ok" }],
  });
  const sentBefore = nodeWs.sent.length;
  const start2Promise = engine.handleHttpRequest(
    new Request("https://ctrl.example.test/api/v1/executions", {
      method: "POST",
      headers: { authorization: `Bearer ${adminTok}`, "content-type": "application/json" },
      body: JSON.stringify({ program_json: prog2Json }),
    }),
  );
  await waitForSent(gwWs, 3);
  const grant2Frame = JSON.parse(gwWs.sent[3]) as { request_id: string; body_b64: string };
  const grant2Body = JSON.parse(Buffer.from(grant2Frame.body_b64, "base64").toString("utf8")) as {
    protocol: string;
    login_mode: string;
    allowed_models: string[];
  };
  assert.equal(grant2Body.protocol, "open_ai_responses");
  assert.equal(grant2Body.login_mode, "chat_gpt_oauth");
  assert.deepEqual(grant2Body.allowed_models, ["gpt-6-luna"]);
  await engine.handleWebSocketMessage(
    gwWs,
    JSON.stringify({
      kind: "gateway_http_response",
      request_id: grant2Frame.request_id,
      status: 403,
      headers: [["content-type", "application/json"]],
      body_b64: Buffer.from(JSON.stringify({ code: "forbidden", message: "revoked" })).toString("base64"),
    }),
  );
  const start2Resp = await start2Promise;
  assert.equal(start2Resp.status, 201);
  const { id: exec2Id } = (await start2Resp.json()) as { id: string };
  assert.equal(nodeWs.sent.length, sentBefore, "worker must NOT receive frames when gateway grant fails");
  const exec2Row = sql.exec("SELECT status, error FROM executions WHERE execution_id = ?", exec2Id)[0];
  assert.equal(exec2Row.status, "failed");
  assert.match(String(exec2Row.error), /gateway_slice_grant_failed/);

  // 6. Fail-closed check: if SliceClosed reports `has_unknown_usage: true`, enclosing budget scope freezes!
  const { programJson: prog3Json } = buildCheckedExecutionProgramJson(wasmMod, {
    workflowName: "stack-b-unknown-usage",
    stages: [{ id: "ask3", agent: "claude_oauth", prompt: "Return ok" }],
  });
  const gwBefore3 = gwWs.sent.length;
  const start3Promise = engine.handleHttpRequest(
    new Request("https://ctrl.example.test/api/v1/executions", {
      method: "POST",
      headers: { authorization: `Bearer ${adminTok}`, "content-type": "application/json" },
      body: JSON.stringify({ program_json: prog3Json }),
    }),
  );
  await waitForSent(gwWs, gwBefore3);
  const grant3Frame = JSON.parse(gwWs.sent[gwBefore3]) as { request_id: string; body_b64: string };
  const grant3Body = JSON.parse(Buffer.from(grant3Frame.body_b64, "base64").toString("utf8")) as {
    slice_id: string;
    attempt_id: string;
  };
  await engine.handleWebSocketMessage(
    gwWs,
    JSON.stringify({
      kind: "gateway_http_response",
      request_id: grant3Frame.request_id,
      status: 200,
      headers: [["content-type", "application/json"]],
      body_b64: Buffer.from(
        JSON.stringify({
          gateway_generation: 7,
          slice_id: grant3Body.slice_id,
          journaled_at_unix_ms: clockMs,
        }),
      ).toString("base64"),
    }),
  );
  const start3Resp = await start3Promise;
  assert.equal(start3Resp.status, 201);
  const { id: exec3Id } = (await start3Resp.json()) as { id: string };
  const gwBeforeRevoke3 = gwWs.sent.length;
  const settle3Promise = engine.handleWebSocketMessage(
    nodeWs,
    JSON.stringify({
      frame: "worker_message",
      kind: "failed",
      data: {
        attempt_id: grant3Body.attempt_id,
        execution_id: exec3Id,
        runtime_stage: "ask3",
        error: "mid-stream cut",
      },
    }),
  );
  await waitForSent(gwWs, gwBeforeRevoke3);
  const revoke3Frame = JSON.parse(gwWs.sent[gwBeforeRevoke3]) as { request_id: string };
  await engine.handleWebSocketMessage(
    gwWs,
    JSON.stringify({
      kind: "gateway_http_response",
      request_id: revoke3Frame.request_id,
      status: 200,
      headers: [["content-type", "application/json"]],
      body_b64: Buffer.from(
        JSON.stringify({
          gateway_generation: 7,
          slice_id: grant3Body.slice_id,
          marks: [
            {
              gateway_generation: 7,
              mark_seq: 2,
              slice_id: grant3Body.slice_id,
              attempt_id: grant3Body.attempt_id,
              model: "claude-sonnet-5-5",
              protocol: "anthropic_messages",
              opened_at_unix_ms: clockMs,
              closed_at_unix_ms: clockMs,
              terminal: { kind: "unknown", reason: "stream_cut", delivered: true },
            },
          ],
          total_tokens_used: 0,
          total_cost_micros_used: 0,
          unspent_tokens_returned: 0,
          unspent_cost_micros_returned: 0,
          has_unknown_usage: true,
        }),
      ).toString("base64"),
    }),
  );
  await settle3Promise;
  const slice3Row = sql.exec(
    "SELECT has_unknown_usage, status FROM gateway_slices WHERE slice_id = ?",
    grant3Body.slice_id,
  )[0];
  assert.equal(Number(slice3Row.has_unknown_usage), 1);
  assert.equal(slice3Row.status, "settled");
  const scope3Row = sql.exec(
    "SELECT frozen_reason FROM gateway_budget_scopes WHERE execution_id = ?",
    exec3Id,
  )[0];
  assert.equal(scope3Row.frozen_reason, "gateway_unknown_usage");

  // 7. Regression: POST /content/v1/presign/put/:sha returns 208 Already Reported when already in cas_objects!
  const dupSha = "7d5a11b709835ed635ec26632de4360b3d6f9d5de8498fc7fd79253c2b2220b4";
  const r2Engine = new ControlDOEngine(
    makeNodeSqliteAdapter().adapter,
    wasmMod,
    {
      controlSigningKeyHex: controlKp.seedHex,
      apiVerifyingKeyHex: apiKp.publicKeyHex,
      expectedRelease: "0.0.3",
      r2Endpoint: "https://acct.r2.cloudflarestorage.com",
      r2Bucket: "kata-e2e-cas",
      r2Region: "auto",
      r2AccessKeyId: "ak",
      r2SecretAccessKey: "sk",
      nowFn: () => clockMs,
    },
    null,
    wsHarness.host,
  );
  r2Engine.sql.exec(
    "INSERT INTO cas_objects (sha256, size_bytes, r2_key, created_at_ms) VALUES (?, ?, ?, ?)",
    dupSha,
    33,
    casObjectKey(dupSha),
    clockMs,
  );
  const dupResp = await r2Engine.handleHttpRequest(
    new Request(`https://ctrl.example.test/content/v1/presign/put/${dupSha}`, {
      method: "POST",
      headers: { authorization: `Bearer ${adminTok}`, "content-type": "application/json" },
      body: JSON.stringify({ size_bytes: 33 }),
    }),
  );
  assert.equal(dupResp.status, 208, "already-committed CAS object must short-circuit with 208 Already Reported");
  const dupBody = (await dupResp.json()) as { address: string; size_bytes: number; backend: string };
  assert.equal(dupBody.address, `${dupSha}.sha256`);
  assert.equal(dupBody.size_bytes, 33);
  assert.equal(dupBody.backend, "r2-presigned");

  // 8. Regression: stage declaring sandbox_profile(isolation = "microvm") MUST NEVER place on an OCI-only worker!
  const { programJson: kvmProgJson } = buildCheckedExecutionProgramJson(wasmMod, {
    workflowName: "stack-b-kvm-isolation",
    stages: [{ id: "kvm_only", prompt: "uname -r", isolation: "micro_vm" }],
  });
  const ociSentBeforeKvm = nodeWs.sent.length;
  const kvmSubResp = await engine.handleHttpRequest(
    new Request("https://ctrl.example.test/api/v1/executions", {
      method: "POST",
      headers: { authorization: `Bearer ${adminTok}`, "content-type": "application/json" },
      body: JSON.stringify({ program_json: kvmProgJson }),
    }),
  );
  assert.equal(kvmSubResp.status, 201);
  assert.equal(
    nodeWs.sent.length,
    ociSentBeforeKvm,
    "microvm-isolated stage MUST NOT be dispatched to an OCI-only worker",
  );
  // Admit & connect a real micro_vm worker -> queued microvm stage places strictly onto it!
  const kvmKp = ed25519KeypairFromSeedByte(0x89);
  sql.exec(
    `INSERT INTO nodes (node_id, node_name, public_key_hex, slots, state, admitted_at_ms)
     VALUES ('tars1-kvm', 'tars1-kvm', ?, 1, 'active', ?)`,
    kvmKp.publicKeyHex,
    clockMs,
  );
  const kvmWs = wsHarness.createSocket();
  engine.acceptInternalWebSocket("node", kvmWs);
  await engine.handleWebSocketMessage(
    kvmWs,
    JSON.stringify(
      signNodeHelloV3(
        {
          protocol_version: 3,
          node_public_key_hex: kvmKp.publicKeyHex,
          node_nonce_hex: "89".repeat(32),
          generation: 1,
          incarnation: 1,
          release: "0.0.3",
          executor_term_hex: "ff".repeat(32),
          isolation_class: "micro_vm",
          build_cache_available: false,
          availability: "always_on",
          suspend_window_ms: 0,
          containment_certified: true,
          subtree_clean: true,
          slots: 1,
          intake_schema_version: 1,
          prior_intake: [],
          mode: { kind: "hello" },
        },
        kvmKp.privateKey,
      ),
    ),
  );
  const kvmDispatches = kvmWs.sent
    .map((s) => JSON.parse(s) as { frame?: string; capsule?: { isolation?: string } })
    .filter((f) => f.frame === "dispatch");
  assert.equal(kvmDispatches.length, 1, "queued microvm stage must place onto newly connected micro_vm worker");
  assert.equal(kvmDispatches[0].capsule?.isolation, "micro_vm");
  assert.equal(nodeWs.sent.length, ociSentBeforeKvm, "OCI worker still must not receive microvm dispatch");
});

test("Cloudflare Access owner-email bridge authenticates browser HTTP + events WS without bearer token and refuses spoofing or privilege escalation", async () => {
  const wasmMod = loadSharedWasm();
  const { adapter: sql } = makeNodeSqliteAdapter();
  const wsHarness = makeMockWsHost();
  const controlKp = ed25519KeypairFromSeedByte(0x91);
  const apiKp = ed25519KeypairFromSeedByte(0x92);
  const nowSec = 1_770_000_000;
  const nowMs = nowSec * 1000;

  const rsaKp = await crypto.subtle.generateKey(
    { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    true,
    ["sign", "verify"],
  );
  const pubJwk = (await crypto.subtle.exportKey("jwk", rsaKp.publicKey)) as JsonWebKey & { kid?: string; alg?: string };
  pubJwk.kid = "owner-kid-1";
  pubJwk.alg = "RS256";
  const jwksJson = JSON.stringify({ keys: [pubJwk] });
  const signAccessJwt = async (payload: Record<string, unknown>) => {
    const hdr = Buffer.from(JSON.stringify({ alg: "RS256", kid: "owner-kid-1", typ: "JWT" })).toString("base64url");
    const pay = Buffer.from(JSON.stringify(payload)).toString("base64url");
    const sig = Buffer.from(
      await crypto.subtle.sign("RSASSA-PKCS1-v1_5", rsaKp.privateKey, new TextEncoder().encode(`${hdr}.${pay}`)),
    ).toString("base64url");
    return `${hdr}.${pay}.${sig}`;
  };

  const engine = new ControlDOEngine(
    sql,
    wasmMod,
    {
      controlSigningKeyHex: controlKp.seedHex,
      apiVerifyingKeyHex: apiKp.publicKeyHex,
      expectedRelease: "0.0.3",
      cfAccessOwnerEmails: ["cjmace@proton.me"],
      nowFn: () => nowMs,
    },
    null,
    wsHarness.host,
  );
  const stub = {
    fetch: async (input: RequestInfo | URL, init?: RequestInit) => {
      const req = input instanceof Request ? input : new Request(input, init);
      return engine.handleHttpRequest(req);
    },
  };
  const handler = createControlWorkerFetchHandler(() => stub, { nowSecFn: () => nowSec });
  const env: ControlWorkerEnv = {
    KATA_CONTROL_SIGNING_KEY_HEX: controlKp.seedHex,
    KATA_API_VERIFYING_KEY_HEX: apiKp.publicKeyHex,
    REQUIRE_CF_ACCESS: "true",
    CF_ACCESS_TEAM_DOMAIN: "kata-team.cloudflareaccess.com",
    CF_ACCESS_AUD: "aud-owner-test",
    CF_ACCESS_JWKS_JSON: jwksJson,
    CF_ACCESS_SERVICE_CLIENT_ID: "svc-id",
    CF_ACCESS_SERVICE_CLIENT_SECRET: "svc-secret",
    KATA_CF_ACCESS_OWNER_EMAILS: "cjmace@proton.me",
  };

  // 1. Valid owner CF_Authorization cookie authenticates GET /api/v1/audit as admin with ZERO bearer token!
  const ownerJwt = await signAccessJwt({
    iss: "https://kata-team.cloudflareaccess.com",
    aud: ["aud-owner-test"],
    sub: "owner-sub",
    email: "cjmace@proton.me",
    nbf: nowSec - 10,
    exp: nowSec + 300,
  });
  const cookieResp = await handler(
    new Request("https://ctrl.example.test/api/v1/audit", {
      headers: { cookie: `foo=bar; CF_Authorization=${ownerJwt}` },
    }),
    env,
  );
  assert.equal(cookieResp.status, 200, "owner CF_Authorization cookie must grant admin access without bearer token");

  // 2. Non-owner Access JWT passes edge Access but is REFUSED 401 by ControlDO without bearer token!
  const otherJwt = await signAccessJwt({
    iss: "https://kata-team.cloudflareaccess.com",
    aud: ["aud-owner-test"],
    sub: "other-sub",
    email: "stranger@example.com",
    nbf: nowSec - 10,
    exp: nowSec + 300,
  });
  const otherResp = await handler(
    new Request("https://ctrl.example.test/api/v1/audit", {
      headers: { "cf-access-jwt-assertion": otherJwt },
    }),
    env,
  );
  assert.equal(otherResp.status, 401, "non-owner email must NOT authenticate without bearer token");

  // 3. Spoofed internal headers with Service Auth (no owner JWT) MUST be stripped by Worker and refused 401!
  const spoofResp = await handler(
    new Request("https://ctrl.example.test/api/v1/audit", {
      headers: {
        "cf-access-client-id": "svc-id",
        "cf-access-client-secret": "svc-secret",
        "x-kata-edge-cf-owner-email": "cjmace@proton.me",
        "x-kata-edge-cf-owner-ts": String(nowMs),
        "x-kata-edge-cf-owner-sig": "00".repeat(32),
      },
    }),
    env,
  );
  assert.equal(spoofResp.status, 401, "spoofed edge owner headers must be stripped and refused");

  // 4. Explicit Viewer bearer token sent alongside owner CF Access JWT is NOT escalated (still 403 on /audit)!
  const viewerTok = mintApiTokenV2({
    privateKey: apiKp.privateKey,
    scope: "viewer",
    issuedFor: "viewer-check",
    issuedAtMs: nowMs - 1000,
    expiresAtMs: nowMs + 600_000,
  });
  const noEscalationResp = await handler(
    new Request("https://ctrl.example.test/api/v1/audit", {
      headers: {
        "cf-access-jwt-assertion": ownerJwt,
        authorization: `Bearer ${viewerTok}`,
      },
    }),
    env,
  );
  assert.equal(noEscalationResp.status, 403, "explicit viewer bearer token must never be escalated by owner JWT");

  // 5. Hibernatable /api/v1/events/ws accepts empty token when edgeOwnerEmail is verified!
  const evWs = wsHarness.createSocket();
  engine.acceptEventsWebSocket(evWs, "cjmace@proton.me");
  await engine.handleWebSocketMessage(
    evWs,
    JSON.stringify({ type: "auth", token: "", execution_id: null, since: null }),
  );
  assert.equal(JSON.parse(evWs.sent[0]).type, "auth_ok");
  assert.equal(JSON.parse(evWs.sent[0]).principal, "cjmace@proton.me");
  assert.equal(JSON.parse(evWs.sent[0]).scope, "admin");
});
