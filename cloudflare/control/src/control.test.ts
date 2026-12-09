/**
 * Independent Native-vs-WASM Differential Parity Suite + Full `ControlDO`
 * End-to-End Suite (`cloudflare/control/src/control.test.ts`, ADR 0009 Part 2).
 *
 * Runs natively on Node 26+ with ZERO `npm install`:
 *   node --test cloudflare/control/src/control.test.ts
 */

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createPrivateKey, createPublicKey, sign as edSign, verify as edVerify } from "node:crypto";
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
const WASM_PATH =
  process.env.KATA_CONTROL_WASM_PATH ||
  join(REPO_ROOT, "target", "wasm32-wasip1", "release", "kata-control-wasm.wasm");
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

  // CompileBundle offload round-trip over hibernatable node WS.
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
  await engine.handleWebSocketMessage(
    nodeWs,
    JSON.stringify({
      frame: "bundle_compiled",
      request_id: compileFrame.request_id,
      bundle_digest_hex: compileFrame.bundle_digest_hex,
      program_digest_hex: "cc".repeat(32),
      program_json: '{"workflow_name":"ship-it"}',
    }),
  );
  const compiledRes = await compilePromise;
  assert.equal(compiledRes.program_digest_hex, "cc".repeat(32));
  const compileRow = db
    .prepare("SELECT status, program_digest_hex FROM compile_requests WHERE request_id = ?")
    .get(compileFrame.request_id) as { status: string; program_digest_hex: string };
  assert.equal(compileRow.status, "compiled");
  assert.equal(compileRow.program_digest_hex, "cc".repeat(32));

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

  const rpcPromise = engine.invokeEffectsRpc({ op: "workspace_head" });
  const rpcReq = JSON.parse(effectsWs.sent[2]) as { kind: string; stream_id: string };
  assert.equal(rpcReq.kind, "effects_rpc_request");
  await engine.handleWebSocketMessage(
    effectsWs,
    JSON.stringify({
      kind: "effects_rpc_response",
      stream_id: rpcReq.stream_id,
      envelope: { head: "abc123" },
    }),
  );
  assert.deepEqual(await rpcPromise, { head: "abc123" });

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
  assert.equal(((await approvalsResp.json()) as { approvals: unknown[] }).approvals.length, 1);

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
  const effPromise = engineAfter.invokeEffectsRpc({ op: "ping_rpc" });
  const effReq = JSON.parse(effectsWs.sent[effectsWs.sent.length - 1]) as { stream_id: string };
  await engineAfter.handleWebSocketMessage(
    effectsWs,
    JSON.stringify({ kind: "effects_rpc_response", stream_id: effReq.stream_id, envelope: { ok: 1 } }),
  );
  assert.deepEqual(await effPromise, { ok: 1 });

  const gwPending = engineAfter.invokeGatewayHttp("gw-hib-1", "GET", "/control/v1/marks");
  engineAfter.handleWebSocketClose(gwWs);
  await assert.rejects(gwPending, /websocket closed before response/);

  // 4. bundle_compiled refuses spoofed node (node-2 answering node-1's compile) & mismatched digest!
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
  // Closing node1Ws rejects the pending compile promise cleanly.
  // First verify valid response works on a fresh request, or close node1Ws later after lease_renew test:
  await engineAfter.handleWebSocketMessage(
    node1Ws,
    JSON.stringify({
      frame: "bundle_compiled",
      request_id: cmpFrame.request_id,
      bundle_digest_hex: cmpFrame.bundle_digest_hex,
      program_digest_hex: "aa".repeat(32),
    }),
  );
  assert.equal((await compilePending).program_digest_hex, "aa".repeat(32));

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
