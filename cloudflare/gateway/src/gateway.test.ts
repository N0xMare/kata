/**
 * End-to-end tests for `cloudflare/gateway/` (GatewayDO + streaming Worker +
 * Web Crypto Ed25519 + SQLite + alarm() orphan settlement).
 *
 * Runs natively on Node 26+ with ZERO npm install (`node --test gateway/src/gateway.test.ts`).
 */

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";

import {
  GATEWAY_PROTOCOL_VERSION,
  HEADER_ATTEMPT_ID,
  HEADER_LOGIN_MODE,
  HEADER_MODEL,
  HEADER_NODE_INCARNATION,
  HEADER_NODE_PUBKEY,
  HEADER_NODE_SIG,
  HEADER_NODE_TIMESTAMP,
  HEADER_SHOULD_RETRY,
  HEADER_SLICE_ID,
  HEADER_SLICE_LOW_WATER,
  HEADER_UPSTREAM_ACTION,
  nodeRequestSigningBytes,
  type AdmissionMirrorSnapshot,
  type AdmissionMirrorSyncResponse,
  type GatewayErrorBody,
  type OAuthCredentialStatus,
  type SliceClosedResponse,
  type SliceGrantRequest,
} from "../../generated/types.ts";
import { bytesToHex, sha256Hex } from "./crypto.ts";
import {
  GatewayDO,
  GatewayDOEngine,
  type SqlRow,
  type SqlStorageAdapter,
  type SqlValue,
} from "./gateway-do.ts";
import { SseStreamObserver } from "./sse.ts";
import workerDefault, {
  createGatewayFetchHandler,
  extractWireUsage,
  type FetchLike,
  type GatewayWorkerEnv,
} from "./worker.ts";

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

async function generateEd25519NodeKeypair(): Promise<{
  publicKeyHex: string;
  privateKey: CryptoKey;
}> {
  const pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  const rawPub = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  return {
    publicKeyHex: bytesToHex(rawPub),
    privateKey: pair.privateKey,
  };
}

async function signProxyRequest(opts: {
  url: string;
  path: string;
  sliceId: string;
  attemptId: string;
  nodeIncarnation: number;
  loginMode?: string;
  nowMs: number;
  nodePublicKeyHex: string;
  nodePrivateKey: CryptoKey;
  extraHeaders?: Record<string, string>;
  body: unknown;
}): Promise<Request> {
  const bodyBytes = new TextEncoder().encode(JSON.stringify(opts.body));
  const bodySha = await sha256Hex(bodyBytes);
  const preimage = nodeRequestSigningBytes(
    "POST",
    opts.path,
    opts.sliceId,
    opts.attemptId,
    opts.nodeIncarnation,
    opts.nowMs,
    bodySha,
  );
  const sigBuf = await crypto.subtle.sign({ name: "Ed25519" }, opts.nodePrivateKey, preimage);
  const headers = new Headers(opts.extraHeaders ?? {});
  headers.set("content-type", "application/json");
  headers.set(HEADER_NODE_PUBKEY, opts.nodePublicKeyHex);
  headers.set(HEADER_NODE_SIG, bytesToHex(new Uint8Array(sigBuf)));
  headers.set(HEADER_NODE_TIMESTAMP, String(opts.nowMs));
  headers.set(HEADER_SLICE_ID, opts.sliceId);
  headers.set(HEADER_ATTEMPT_ID, opts.attemptId);
  headers.set(HEADER_NODE_INCARNATION, String(opts.nodeIncarnation));
  if (opts.loginMode) {
    headers.set(HEADER_LOGIN_MODE, opts.loginMode);
  }
  return new Request(`${opts.url}${opts.path}`, {
    method: "POST",
    headers,
    body: bodyBytes,
  });
}

test("generated gateway-schemas.json matches protocol version and exports all 27 schemas", () => {
  const raw = readFileSync(new URL("../../generated/gateway-schemas.json", import.meta.url), "utf8");
  const parsed = JSON.parse(raw) as {
    protocol_version: number;
    schemas: Record<string, unknown>;
  };
  assert.equal(parsed.protocol_version, GATEWAY_PROTOCOL_VERSION);
  assert.equal(Object.keys(parsed.schemas).length, 27);
  assert.ok("SliceGrantRequest" in parsed.schemas);
  assert.ok("MarkRecord" in parsed.schemas);
  assert.ok("GatewayRefusalCode" in parsed.schemas);
  assert.ok("AdmissionMirrorSnapshot" in parsed.schemas);
  assert.ok("ModelPricingRate" in parsed.schemas);
  assert.ok("OAuthCredentialUpsertRequest" in parsed.schemas);
  assert.ok("OAuthCredentialStatus" in parsed.schemas);
  assert.ok("WsAuthEnvelope" in parsed.schemas);
});

test("Cloudflare Worker + GatewayDO enforces Ed25519 auth, credential injection, M0 F2 cross-slice bounds, M0 F3 no-retry, revocations, and alarm() orphan settlement", async () => {
  let clockMs = 1_700_000_000_000;
  const alarms: number[] = [];
  const { adapter } = makeNodeSqliteAdapter();
  const engine = new GatewayDOEngine(
    adapter,
    { setAlarm: (ts) => void alarms.push(ts) },
    90_000,
    clockMs,
  );

  const env: GatewayWorkerEnv = {
    KATA_GATEWAY_CONTROL_TOKEN: "cf-control-token",
    ANTHROPIC_BASE_URL: "https://gateway.ai.cloudflare.com/v1/acct-test/gw-test/anthropic",
    ANTHROPIC_API_KEY: "cf-gw-anthropic-key",
    OPENAI_BASE_URL: "https://api.openai.com",
    OPENAI_API_KEY: "cf-gw-openai-key",
  };

  const observedUpstream: Array<{ url: string; headers: Headers; body: string }> = [];
  let nextStatus = 200;
  let nextUsage = { input_tokens: 40, output_tokens: 20, cost_micros: 600 };

  const mockFetch: FetchLike = async (input, init) => {
    const hdrs = new Headers(init?.headers);
    const bodyText =
      init?.body instanceof Uint8Array
        ? new TextDecoder().decode(init.body)
        : String(init?.body ?? "");
    observedUpstream.push({ url: input, headers: hdrs, body: bodyText });
    if (nextStatus !== 200) {
      return new Response(JSON.stringify({ error: `HTTP ${nextStatus}` }), {
        status: nextStatus,
        headers: { "content-type": "application/json" },
      });
    }
    return new Response(
      JSON.stringify({
        id: "msg_cf_01",
        usage: nextUsage,
      }),
      { status: 200, headers: { "content-type": "application/json" } },
    );
  };

  const handler = createGatewayFetchHandler(engine, env, mockFetch, () => clockMs);
  const nodeA = await generateEd25519NodeKeypair();
  const nodeB = await generateEd25519NodeKeypair();

  // 1. Grant two sibling slices sharing bounded scope `scope-cf-1` (max_tokens = 100).
  const grantSlice = async (req: SliceGrantRequest) => {
    const r = await handler(
      new Request("https://gw.example.test/control/v1/slices", {
        method: "POST",
        headers: {
          authorization: "Bearer cf-control-token",
          "content-type": "application/json",
        },
        body: JSON.stringify(req),
      }),
    );
    assert.equal(r.status, 200);
  };

  await grantSlice({
    slice_id: "sl-a",
    attempt_id: "att-a",
    lease_epoch: 1,
    node_id: "node-a",
    node_public_key_hex: nodeA.publicKeyHex,
    node_incarnation: 1,
    node_generation: 1,
    protocol: "anthropic_messages",
    login_mode: "api_key",
    allowed_models: ["claude-sonnet-4"],
    deadline_unix_ms: clockMs + 60_000,
    scopes: [{ scope_id: "scope-cf-1", max_tokens: 100, max_cost_micros: null }],
    grant_tokens: 200,
    grant_cost_micros: null,
  });

  await grantSlice({
    slice_id: "sl-b",
    attempt_id: "att-b",
    lease_epoch: 1,
    node_id: "node-b",
    node_public_key_hex: nodeB.publicKeyHex,
    node_incarnation: 1,
    node_generation: 1,
    protocol: "open_ai_responses",
    login_mode: "api_key",
    allowed_models: ["gpt-5"],
    deadline_unix_ms: clockMs + 60_000,
    scopes: [{ scope_id: "scope-cf-1", max_tokens: 100, max_cost_micros: null }],
    grant_tokens: 200,
    grant_cost_micros: null,
  });

  // 2. Signed request via Cloudflare AI Gateway base URL strips rogue client credentials.
  const reqA = await signProxyRequest({
    url: "https://gw.example.test",
    path: "/v1/messages",
    sliceId: "sl-a",
    attemptId: "att-a",
    nodeIncarnation: 1,
    loginMode: "api_key",
    nowMs: clockMs,
    nodePublicKeyHex: nodeA.publicKeyHex,
    nodePrivateKey: nodeA.privateKey,
    extraHeaders: {
      "anthropic-version": "2023-06-01",
      "x-api-key": "rogue-node-key",
      authorization: "Bearer rogue-bearer",
    },
    body: { model: "claude-sonnet-4", messages: [{ role: "user", content: "hi" }] },
  });
  const respA = await handler(reqA);
  assert.equal(respA.status, 200);
  assert.equal(observedUpstream.length, 1);
  assert.equal(
    observedUpstream[0].url,
    "https://gateway.ai.cloudflare.com/v1/acct-test/gw-test/anthropic/v1/messages",
  );
  assert.equal(observedUpstream[0].headers.get("x-api-key"), "cf-gw-anthropic-key");
  assert.equal(observedUpstream[0].headers.get("authorization"), null);
  assert.equal(observedUpstream[0].headers.get("anthropic-version"), "2023-06-01");
  assert.ok(alarms.length >= 1, "opening a mark must schedule a DO orphan-settlement alarm");

  // 3. M0 F2 cross-slice exhaustion: Node B spends 50 tokens -> total = 110 >= 100.
  nextUsage = { input_tokens: 30, output_tokens: 20, cost_micros: 500 };
  const reqB = await signProxyRequest({
    url: "https://gw.example.test",
    path: "/v1/responses",
    sliceId: "sl-b",
    attemptId: "att-b",
    nodeIncarnation: 1,
    nowMs: clockMs,
    nodePublicKeyHex: nodeB.publicKeyHex,
    nodePrivateKey: nodeB.privateKey,
    body: { model: "gpt-5" },
  });
  assert.equal((await handler(reqB)).status, 200);

  const reqA2 = await signProxyRequest({
    url: "https://gw.example.test",
    path: "/v1/messages",
    sliceId: "sl-a",
    attemptId: "att-a",
    nodeIncarnation: 1,
    nowMs: clockMs,
    nodePublicKeyHex: nodeA.publicKeyHex,
    nodePrivateKey: nodeA.privateKey,
    body: { model: "claude-sonnet-4" },
  });
  const respA2 = await handler(reqA2);
  assert.equal(respA2.status, 429);
  const errA2 = (await respA2.json()) as GatewayErrorBody;
  assert.equal(errA2.code, "bound_exhausted");

  // 4. Upstream 500 -> Unknown + x-should-retry: false (M0 F3) + poisons scope.
  await grantSlice({
    slice_id: "sl-u",
    attempt_id: "att-u",
    lease_epoch: 1,
    node_id: "node-a",
    node_public_key_hex: nodeA.publicKeyHex,
    node_incarnation: 1,
    node_generation: 1,
    protocol: "anthropic_messages",
    login_mode: "api_key",
    allowed_models: ["claude-sonnet-4"],
    deadline_unix_ms: clockMs + 60_000,
    scopes: [{ scope_id: "scope-cf-u", max_tokens: 10_000, max_cost_micros: null }],
    grant_tokens: 10_000,
    grant_cost_micros: null,
  });
  nextStatus = 500;
  const reqU = await signProxyRequest({
    url: "https://gw.example.test",
    path: "/v1/messages",
    sliceId: "sl-u",
    attemptId: "att-u",
    nodeIncarnation: 1,
    nowMs: clockMs,
    nodePublicKeyHex: nodeA.publicKeyHex,
    nodePrivateKey: nodeA.privateKey,
    body: { model: "claude-sonnet-4" },
  });
  const respU = await handler(reqU);
  assert.equal(respU.status, 500);
  assert.equal(respU.headers.get(HEADER_SHOULD_RETRY), "false");

  nextStatus = 200;
  const reqU2 = await signProxyRequest({
    url: "https://gw.example.test",
    path: "/v1/messages",
    sliceId: "sl-u",
    attemptId: "att-u",
    nodeIncarnation: 1,
    nowMs: clockMs,
    nodePublicKeyHex: nodeA.publicKeyHex,
    nodePrivateKey: nodeA.privateKey,
    body: { model: "claude-sonnet-4" },
  });
  const respU2 = await handler(reqU2);
  assert.equal(respU2.status, 429);
  assert.equal(((await respU2.json()) as GatewayErrorBody).code, "bound_unprovable_after_unknown_usage");

  // 5. SliceRevoke -> SliceClosed returns exact marks + unspent grant.
  const revokeResp = await handler(
    new Request("https://gw.example.test/control/v1/slices/sl-a/revoke", {
      method: "POST",
      headers: { authorization: "Bearer cf-control-token" },
    }),
  );
  assert.equal(revokeResp.status, 200);
  const closedA = (await revokeResp.json()) as SliceClosedResponse;
  assert.equal(closedA.total_tokens_used, 60);
  assert.equal(closedA.unspent_tokens_returned, 140);
  assert.equal(closedA.has_unknown_usage, false);

  // 6. Node revocation mirror refuses Node B immediately (`node_revoked`).
  const revSync = await handler(
    new Request("https://gw.example.test/control/v1/revocations", {
      method: "POST",
      headers: {
        authorization: "Bearer cf-control-token",
        "content-type": "application/json",
      },
      body: JSON.stringify({
        node_id: "node-b",
        node_public_key_hex: nodeB.publicKeyHex,
        revoked_at_unix_ms: clockMs,
      }),
    }),
  );
  assert.equal(revSync.status, 200);

  const reqBRevoked = await signProxyRequest({
    url: "https://gw.example.test",
    path: "/v1/responses",
    sliceId: "sl-b",
    attemptId: "att-b",
    nodeIncarnation: 1,
    nowMs: clockMs,
    nodePublicKeyHex: nodeB.publicKeyHex,
    nodePrivateKey: nodeB.privateKey,
    body: { model: "gpt-5" },
  });
  const respBRevoked = await handler(reqBRevoked);
  assert.equal(respBRevoked.status, 403);
  assert.equal(((await respBRevoked.json()) as GatewayErrorBody).code, "node_revoked");

  // 7. Single-refresher OAuth lock mutual exclusion.
  const lock1 = await (
    await handler(
      new Request("https://gw.example.test/control/v1/oauth/lock", {
        method: "POST",
        headers: {
          authorization: "Bearer cf-control-token",
          "content-type": "application/json",
        },
        body: JSON.stringify({ provider: "openai_chatgpt", holder_id: "h1", ttl_ms: 30_000 }),
      }),
    )
  ).json();
  assert.equal((lock1 as { acquired: boolean }).acquired, true);

  const lock2 = await (
    await handler(
      new Request("https://gw.example.test/control/v1/oauth/lock", {
        method: "POST",
        headers: {
          authorization: "Bearer cf-control-token",
          "content-type": "application/json",
        },
        body: JSON.stringify({ provider: "openai_chatgpt", holder_id: "h2", ttl_ms: 30_000 }),
      }),
    )
  ).json();
  assert.equal((lock2 as { acquired: boolean }).acquired, false);

  // 8. DO `alarm()` orphan mark settlement: open a mark, simulate Worker isolate loss
  //    (never calling closeMark), advance clock past ORPHAN_MARK_TIMEOUT_MS, fire alarm().
  await grantSlice({
    slice_id: "sl-orphan",
    attempt_id: "att-orphan",
    lease_epoch: 1,
    node_id: "node-a",
    node_public_key_hex: nodeA.publicKeyHex,
    node_incarnation: 1,
    node_generation: 1,
    protocol: "anthropic_messages",
    login_mode: "api_key",
    allowed_models: ["claude-sonnet-4"],
    deadline_unix_ms: clockMs + 300_000,
    scopes: [],
    grant_tokens: null,
    grant_cost_micros: null,
  });
  await engine.admitAndOpenMark({
    slice_id: "sl-orphan",
    attempt_id: "att-orphan",
    node_public_key_hex: nodeA.publicKeyHex,
    node_incarnation: 1,
    protocol: "anthropic_messages",
    login_mode: "api_key",
    model: "claude-sonnet-4",
    now_unix_ms: clockMs,
  });
  const settledCount = await engine.settleOrphanedOpenMarks(clockMs + 95_000);
  assert.equal(settledCount, 1);
  const orphanMarks = engine.listMarks("sl-orphan");
  assert.equal(orphanMarks.length, 1);
  assert.deepEqual(orphanMarks[0].terminal, {
    kind: "unknown",
    reason: "alarm_orphan_timeout",
    delivered: true,
  });
});

test("extractWireUsage parses both plain JSON and Anthropic SSE streams", () => {
  const sseBody = [
    "event: message_start",
    'data: {"type":"message_start","message":{"id":"msg_1","usage":{"input_tokens":42,"output_tokens":1}}}',
    "",
    "event: content_block_delta",
    'data: {"type":"content_block_delta","delta":{"type":"text_delta","text":"hi"}}',
    "",
    "event: message_delta",
    'data: {"type":"message_delta","usage":{"output_tokens":19}}',
    "",
    "event: message_stop",
    'data: {"type":"message_stop"}',
  ].join("\n");
  assert.deepEqual(extractWireUsage(sseBody), {
    input_tokens: 42,
    output_tokens: 19,
    cache_read_tokens: 0,
    cache_creation_tokens: 0,
    cost_micros: null,
  });

  // Anthropic reports `input_tokens` exclusive of cache_read_input_tokens and
  // cache_creation_input_tokens; both JSON and SSE must fold them into input_tokens
  // so prompt-cached turns cannot bypass GatewayDO's token budget.
  const anthropicCachedJson = JSON.stringify({
    id: "msg_cache_1",
    usage: {
      input_tokens: 6,
      cache_read_input_tokens: 18500,
      cache_creation_input_tokens: 420,
      output_tokens: 135,
    },
  });
  assert.deepEqual(extractWireUsage(anthropicCachedJson), {
    input_tokens: 6 + 18500 + 420,
    output_tokens: 135,
    cache_read_tokens: 18500,
    cache_creation_tokens: 420,
    cost_micros: null,
  });

  const anthropicCachedSse = [
    "event: message_start",
    'data: {"type":"message_start","message":{"id":"msg_2","usage":{"input_tokens":6,"cache_read_input_tokens":12000,"cache_creation_input_tokens":300,"output_tokens":1}}}',
    "",
    "event: message_delta",
    'data: {"type":"message_delta","usage":{"output_tokens":88}}',
  ].join("\n");
  assert.deepEqual(extractWireUsage(anthropicCachedSse), {
    input_tokens: 6 + 12000 + 300,
    output_tokens: 88,
    cache_read_tokens: 12000,
    cache_creation_tokens: 300,
    cost_micros: null,
  });

  // OpenAI `input_tokens` is already inclusive of `input_tokens_details.cached_tokens`.
  const openaiCachedJson = JSON.stringify({
    usage: {
      input_tokens: 500,
      input_tokens_details: { cached_tokens: 400 },
      output_tokens: 50,
    },
  });
  assert.deepEqual(extractWireUsage(openaiCachedJson), {
    input_tokens: 500,
    output_tokens: 50,
    cache_read_tokens: 400,
    cache_creation_tokens: 0,
    cost_micros: null,
  });
});

test("default Worker fetch routes through GatewayDO.fetch stub RPC cleanly", async () => {
  const { adapter } = makeNodeSqliteAdapter();
  const gatewayDo = new GatewayDO(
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
    { ORPHAN_MARK_TIMEOUT_MS: "90000" },
  );

  const env: GatewayWorkerEnv = {
    KATA_GATEWAY_CONTROL_TOKEN: "do-rpc-secret",
    GATEWAY_DO: {
      idFromName: (name: string) => name,
      get: () => ({
        fetch: (input: RequestInfo | URL, init?: RequestInit) =>
          gatewayDo.fetch(input instanceof Request ? input : new Request(input, init)),
      }),
    },
  };

  const healthResp = await workerDefault.fetch(
    new Request("https://kata-gateway.workers.dev/healthz"),
    env,
  );
  assert.equal(healthResp.status, 200);
  assert.deepEqual(await healthResp.json(), { ok: true, protocol_version: GATEWAY_PROTOCOL_VERSION });

  const node = await generateEd25519NodeKeypair();
  const grantResp = await workerDefault.fetch(
    new Request("https://kata-gateway.workers.dev/control/v1/slices", {
      method: "POST",
      headers: {
        authorization: "Bearer do-rpc-secret",
        "content-type": "application/json",
      },
      body: JSON.stringify({
        slice_id: "sl-do-rpc",
        attempt_id: "att-do-rpc",
        lease_epoch: 1,
        node_id: "node-do",
        node_public_key_hex: node.publicKeyHex,
        node_incarnation: 1,
        node_generation: 1,
        protocol: "anthropic_messages",
        login_mode: "api_key",
        allowed_models: ["claude-haiku-4-5-20251001"],
        deadline_unix_ms: Date.now() + 60_000,
        scopes: [],
        grant_tokens: 1000,
        grant_cost_micros: null,
      } satisfies SliceGrantRequest),
    }),
    env,
  );
  assert.equal(grantResp.status, 200);
  const granted = (await grantResp.json()) as { slice_id: string; gateway_generation: number };
  assert.equal(granted.slice_id, "sl-do-rpc");
  assert.ok(granted.gateway_generation >= 1);

  const revokeResp = await workerDefault.fetch(
    new Request("https://kata-gateway.workers.dev/control/v1/slices/sl-do-rpc/revoke", {
      method: "POST",
      headers: {
        authorization: "Bearer do-rpc-secret",
        "content-type": "application/json",
      },
      body: JSON.stringify({ reason: "test_done" }),
    }),
    env,
  );
  assert.equal(revokeResp.status, 200);
  const closed = (await revokeResp.json()) as SliceClosedResponse;
  assert.equal(closed.slice_id, "sl-do-rpc");
  assert.equal(closed.unspent_tokens_returned, 1000);
});

test("Cloudflare parity: SliceGrantExhausted, model_rates cost pricing, admission mirror rollback, and M0 F3 streaming cuts", async () => {
  const clockMs = 1_700_000_000_000;
  const { adapter } = makeNodeSqliteAdapter();
  const engine = new GatewayDOEngine(adapter, null, 90_000, clockMs);

  const env: GatewayWorkerEnv = {
    KATA_GATEWAY_CONTROL_TOKEN: "cf-parity-token",
    ANTHROPIC_API_KEY: "cf-anth-key",
    OPENAI_API_KEY: "cf-oai-key",
  };

  type StreamMode =
    | "cost_json"
    | "mid_stream_error"
    | "incomplete_eof_pre_output"
    | "sse_error_event"
    | "truncated_json"
    | "clean_sse";
  let mode: StreamMode = "cost_json";
  let fetchCount = 0;

  const mockFetch: FetchLike = async () => {
    fetchCount += 1;
    if (mode === "cost_json") {
      return new Response(
        JSON.stringify({
          id: "msg_cf_cost",
          usage: {
            input_tokens: 20,
            cache_read_input_tokens: 40,
            cache_creation_input_tokens: 0,
            output_tokens: 10,
          },
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }
    if (mode === "mid_stream_error") {
      const enc = new TextEncoder();
      let step = 0;
      const body = new ReadableStream<Uint8Array>({
        pull(controller) {
          if (step === 0) {
            step = 1;
            controller.enqueue(
              enc.encode(
                'event: message_start\ndata: {"type":"message_start","message":{"id":"m1","usage":{"input_tokens":10}}}\n\n' +
                  'event: content_block_delta\ndata: {"type":"content_block_delta","delta":{"type":"text_delta","text":"hi"}}\n\n',
              ),
            );
          } else {
            controller.error(new Error("simulated upstream reset"));
          }
        },
      });
      return new Response(body, {
        status: 200,
        headers: { "content-type": "text/event-stream" },
      });
    }
    if (mode === "incomplete_eof_pre_output") {
      const body = new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(
            new TextEncoder().encode(
              'event: message_start\ndata: {"type":"message_start","message":{"id":"m2","usage":{"input_tokens":10}}}\n\n',
            ),
          );
          controller.close();
        },
      });
      return new Response(body, {
        status: 200,
        headers: { "content-type": "text/event-stream" },
      });
    }
    if (mode === "sse_error_event") {
      const body = new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(
            new TextEncoder().encode(
              'event: message_start\ndata: {"type":"message_start","message":{"id":"m3"}}\n\n' +
                'event: error\ndata: {"type":"error","error":{"type":"overloaded_error","message":"overloaded"}}\n\n',
            ),
          );
          controller.close();
        },
      });
      return new Response(body, {
        status: 200,
        headers: { "content-type": "text/event-stream" },
      });
    }
    if (mode === "truncated_json") {
      return new Response('{"id":"trunc","usage":', {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }
    // clean_sse
    const body = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(
          new TextEncoder().encode(
            'event: message_start\ndata: {"type":"message_start","message":{"id":"m4","usage":{"input_tokens":15,"output_tokens":1}}}\n\n' +
              'event: content_block_delta\ndata: {"type":"content_block_delta","delta":{"type":"text_delta","text":"ok"}}\n\n' +
              'event: message_delta\ndata: {"type":"message_delta","usage":{"output_tokens":5}}\n\n' +
              'event: message_stop\ndata: {"type":"message_stop"}\n\n',
          ),
        );
        controller.close();
      },
    });
    return new Response(body, {
      status: 200,
      headers: { "content-type": "text/event-stream" },
    });
  };

  const waitUntilPromises: Array<Promise<unknown>> = [];
  const execCtx = { waitUntil: (p: Promise<unknown>) => void waitUntilPromises.push(p) };
  const handler = createGatewayFetchHandler(engine, env, mockFetch, () => clockMs, execCtx);
  const node = await generateEd25519NodeKeypair();

  // 1. SliceGrantExhausted -> Refill -> Scope BoundExhausted + model_rates cost pricing
  const grant = async (req: SliceGrantRequest) => {
    const r = await handler(
      new Request("https://gw.example.test/control/v1/slices", {
        method: "POST",
        headers: {
          authorization: "Bearer cf-parity-token",
          "content-type": "application/json",
        },
        body: JSON.stringify(req),
      }),
    );
    assert.equal(r.status, 200);
  };

  await grant({
    slice_id: "sl-cf-refill",
    attempt_id: "att-cf-refill",
    lease_epoch: 1,
    node_id: "node-cf",
    node_public_key_hex: node.publicKeyHex,
    node_incarnation: 1,
    node_generation: 1,
    protocol: "anthropic_messages",
    login_mode: "api_key",
    allowed_models: ["claude-sonnet-4"],
    deadline_unix_ms: clockMs + 60_000,
    scopes: [{ scope_id: "scope-cf-refill", max_tokens: 140, max_cost_micros: 4_000 }],
    grant_tokens: 60,
    grant_cost_micros: 2_000,
    model_rates: {
      "claude-sonnet-4": {
        input_micro_usd_per_mtok: 30_000_000,
        output_micro_usd_per_mtok: 100_000_000,
        cache_read_micro_usd_per_mtok: 10_000_000,
        cache_write_micro_usd_per_mtok: 40_000_000,
      },
    },
  });

  const sendMsg = async (sliceId: string, attemptId: string) =>
    handler(
      await signProxyRequest({
        url: "https://gw.example.test",
        path: "/v1/messages",
        sliceId,
        attemptId,
        nodeIncarnation: 1,
        nowMs: clockMs,
        nodePublicKeyHex: node.publicKeyHex,
        nodePrivateKey: node.privateKey,
        body: { model: "claude-sonnet-4" },
      }),
    );

  const r1 = await sendMsg("sl-cf-refill", "att-cf-refill");
  assert.equal(r1.status, 200);
  assert.equal(r1.headers.get(HEADER_SHOULD_RETRY), "false");
  assert.equal(r1.headers.get(HEADER_SLICE_LOW_WATER), "true");

  // Call 2 -> SliceGrantExhausted (should_retry: true, zero upstream calls!)
  const r2 = await sendMsg("sl-cf-refill", "att-cf-refill");
  assert.equal(r2.status, 429);
  const err2 = (await r2.json()) as GatewayErrorBody;
  assert.equal(err2.code, "slice_grant_exhausted");
  assert.equal(err2.should_retry, true);
  assert.equal(fetchCount, 1);

  // Refill -> Call 2 succeeds -> Call 3 hits scope ceiling -> BoundExhausted (should_retry: false)
  const refillResp = await handler(
    new Request("https://gw.example.test/control/v1/slices/sl-cf-refill/refill", {
      method: "POST",
      headers: {
        authorization: "Bearer cf-parity-token",
        "content-type": "application/json",
      },
      body: JSON.stringify({ add_tokens: 80, add_cost_micros: 2_000 }),
    }),
  );
  assert.equal(refillResp.status, 204);
  assert.equal((await sendMsg("sl-cf-refill", "att-cf-refill")).status, 200);
  const r3 = await sendMsg("sl-cf-refill", "att-cf-refill");
  assert.equal(r3.status, 429);
  const err3 = (await r3.json()) as GatewayErrorBody;
  assert.equal(err3.code, "bound_exhausted");
  assert.equal(err3.should_retry, false);

  const closedRefill = engine.revokeSlice("sl-cf-refill", "done", clockMs);
  assert.equal(closedRefill.total_tokens_used, 140);
  assert.equal(closedRefill.total_cost_micros_used, 4_000);

  // 2. Admission mirror sync & rollback protection
  const syncOk = (await (
    await handler(
      new Request("https://gw.example.test/control/v1/admission-mirror", {
        method: "POST",
        headers: {
          authorization: "Bearer cf-parity-token",
          "content-type": "application/json",
        },
        body: JSON.stringify({
          admission_seq: 4,
          admitted_nodes: [
            {
              node_id: "node-cf",
              node_name: "cf-1",
              public_key_hex: node.publicKeyHex,
              slots: 2,
              admitted_at_unix_ms: 1000,
            },
          ],
          revoked_nodes: [
            {
              node_id: "node-bad",
              node_name: "bad",
              public_key_hex: "bb".repeat(32),
              revoked_at_unix_ms: 2000,
              mirrored_at_unix_ms: 2000,
            },
          ],
        }),
      }),
    )
  ).json()) as AdmissionMirrorSyncResponse;
  assert.equal(syncOk.status, "accepted");

  const syncRollback = (await (
    await handler(
      new Request("https://gw.example.test/control/v1/admission-mirror", {
        method: "POST",
        headers: {
          authorization: "Bearer cf-parity-token",
          "content-type": "application/json",
        },
        body: JSON.stringify({
          admission_seq: 1,
          admitted_nodes: [],
          revoked_nodes: [],
        }),
      }),
    )
  ).json()) as AdmissionMirrorSyncResponse;
  assert.equal(syncRollback.status, "admission_rolled_back");
  if (syncRollback.status === "admission_rolled_back") {
    assert.equal(syncRollback.mirror.admission_seq, 4);
    assert.equal(syncRollback.mirror.revoked_nodes.length, 1);
  }
  const snap = (await (
    await handler(
      new Request("https://gw.example.test/control/v1/admission-mirror", {
        method: "GET",
        headers: { authorization: "Bearer cf-parity-token" },
      }),
    )
  ).json()) as AdmissionMirrorSnapshot;
  assert.equal(snap.admission_seq, 4);

  // 3. M0 F3 streaming cuts, incomplete EOF, SSE error, truncated JSON, and immutable closeMark
  const grantUnbounded = async (sliceId: string) =>
    grant({
      slice_id: sliceId,
      attempt_id: `att-${sliceId}`,
      lease_epoch: 1,
      node_id: "node-cf",
      node_public_key_hex: node.publicKeyHex,
      node_incarnation: 1,
      node_generation: 1,
      protocol: "anthropic_messages",
      login_mode: "api_key",
      allowed_models: ["claude-sonnet-4"],
      deadline_unix_ms: clockMs + 60_000,
      scopes: [],
      grant_tokens: null,
      grant_cost_micros: null,
    });

  // 3a. Mid-stream error after output delta
  await grantUnbounded("sl-cf-cut");
  mode = "mid_stream_error";
  const cutBefore = fetchCount;
  const respCut = await sendMsg("sl-cf-cut", "att-sl-cf-cut");
  assert.equal(respCut.status, 200);
  assert.equal(respCut.headers.get(HEADER_SHOULD_RETRY), "false");
  const cutBody = await respCut.text();
  await Promise.all(waitUntilPromises);
  assert.ok(cutBody.includes("kata_gateway_stream_cut"));
  assert.equal(fetchCount, cutBefore + 1);
  const cutMarks = engine.listMarks("sl-cf-cut");
  assert.equal(cutMarks.length, 1);
  assert.equal(cutMarks[0].terminal.kind, "unknown");
  if (cutMarks[0].terminal.kind === "unknown") {
    assert.equal(cutMarks[0].terminal.delivered, true);
    assert.ok(cutMarks[0].terminal.reason.startsWith("upstream_stream_cut_post_head"));
  }

  // 3b. Clean EOF without message_stop (before output -> delivered: false)
  await grantUnbounded("sl-cf-eof");
  mode = "incomplete_eof_pre_output";
  const respEof = await sendMsg("sl-cf-eof", "att-sl-cf-eof");
  const eofBody = await respEof.text();
  await Promise.all(waitUntilPromises);
  assert.ok(eofBody.includes("kata_gateway_stream_cut"));
  assert.deepEqual(engine.listMarks("sl-cf-eof")[0].terminal, {
    kind: "unknown",
    reason: "upstream_stream_incomplete_eof",
    delivered: false,
  });

  // 3c. Mid-stream SSE error event -> Unknown (not Completed!)
  await grantUnbounded("sl-cf-sse-err");
  mode = "sse_error_event";
  await (await sendMsg("sl-cf-sse-err", "att-sl-cf-sse-err")).text();
  await Promise.all(waitUntilPromises);
  assert.equal(engine.listMarks("sl-cf-sse-err")[0].terminal.kind, "unknown");

  // 3d. Truncated HTTP 200 JSON -> 502 + x-should-retry: false + Unknown{delivered: false}
  await grantUnbounded("sl-cf-trunc");
  mode = "truncated_json";
  const respTrunc = await sendMsg("sl-cf-trunc", "att-sl-cf-trunc");
  assert.equal(respTrunc.status, 502);
  assert.equal(respTrunc.headers.get(HEADER_SHOULD_RETRY), "false");
  assert.deepEqual(engine.listMarks("sl-cf-trunc")[0].terminal, {
    kind: "unknown",
    reason: "upstream_json_truncated",
    delivered: false,
  });

  // 3e. Clean SSE -> Completed with exact usage, and immutable closeMark after revoke!
  await grantUnbounded("sl-cf-clean");
  mode = "clean_sse";
  const respClean = await sendMsg("sl-cf-clean", "att-sl-cf-clean");
  assert.equal(respClean.status, 200);
  assert.equal(respClean.headers.get(HEADER_SHOULD_RETRY), "false");
  await respClean.text();
  await Promise.all(waitUntilPromises);
  assert.deepEqual(engine.listMarks("sl-cf-clean")[0].terminal, {
    kind: "completed",
    usage: {
      input_tokens: 15,
      output_tokens: 5,
      cache_read_tokens: 0,
      cache_creation_tokens: 0,
      cost_micros: null,
    },
    delivered: true,
  });

  // Immutable closeMark: open mark -> revokeSlice -> late closeMark(Completed) ignored!
  await grantUnbounded("sl-cf-immut");
  const openRes = await engine.admitAndOpenMark({
    slice_id: "sl-cf-immut",
    attempt_id: "att-sl-cf-immut",
    node_public_key_hex: node.publicKeyHex,
    node_incarnation: 1,
    protocol: "anthropic_messages",
    login_mode: "api_key",
    model: "claude-sonnet-4",
    now_unix_ms: clockMs,
  });
  const revImmut = engine.revokeSlice("sl-cf-immut", "slice_revoked_cut", clockMs);
  assert.equal(revImmut.has_unknown_usage, true);
  assert.equal(revImmut.unspent_tokens_returned, 0);
  engine.closeMark(
    openRes.mark.gateway_generation,
    openRes.mark.mark_seq,
    {
      kind: "completed",
      usage: { input_tokens: 1, output_tokens: 1, cost_micros: null },
      delivered: true,
    },
    clockMs + 1,
  );
  assert.deepEqual(engine.listMarks("sl-cf-immut")[0].terminal, {
    kind: "unknown",
    reason: "slice_revoked_cut",
    delivered: true,
  });
});

test("Cloudflare L3 hardening: DO eviction preserves open mark & generation, alarm scheduled on open, deadline/0-byte-chunk/usage invariants", async () => {
  const clockMs = 1_700_000_000_000;
  const { adapter } = makeNodeSqliteAdapter();
  let scheduledAlarm: number | null = null;
  const alarmTarget = {
    setAlarm: async (scheduledTime: number) => {
      scheduledAlarm = scheduledTime;
    },
  };
  const engine1 = new GatewayDOEngine(adapter, alarmTarget, 90_000, clockMs);
  const gen1 = engine1.gatewayGeneration;
  assert.ok(gen1 >= 1);

  const node = await generateEd25519NodeKeypair();
  engine1.grantSlice(
    {
      slice_id: "sl-evict",
      attempt_id: "att-evict",
      lease_epoch: 1,
      node_id: "node-evict",
      node_public_key_hex: node.publicKeyHex,
      node_incarnation: 1,
      node_generation: 1,
      protocol: "anthropic_messages",
      login_mode: "api_key",
      allowed_models: ["claude-sonnet-4"],
      deadline_unix_ms: clockMs + 60_000,
      scopes: [],
      grant_tokens: 1_000,
      grant_cost_micros: null,
    },
    clockMs,
  );
  const openRes = await engine1.admitAndOpenMark({
    slice_id: "sl-evict",
    attempt_id: "att-evict",
    node_public_key_hex: node.publicKeyHex,
    node_incarnation: 1,
    protocol: "anthropic_messages",
    login_mode: "api_key",
    model: "claude-sonnet-4",
    now_unix_ms: clockMs,
  });
  assert.equal(scheduledAlarm, clockMs + 90_000, "admitAndOpenMark must arm DO orphan alarm");

  // Simulate DO eviction / hibernation wake over the SAME persisted SQLite storage.
  const engine2 = new GatewayDOEngine(adapter, alarmTarget, 90_000, clockMs + 1_000);
  assert.equal(
    engine2.gatewayGeneration,
    gen1,
    "DO eviction wake over intact storage must preserve gateway_generation",
  );
  assert.equal(
    engine2.listMarks("sl-evict")[0].terminal.kind,
    "open",
    "DO eviction wake must NOT clobber live in-flight open marks before alarm()",
  );
  engine2.closeMark(
    openRes.mark.gateway_generation,
    openRes.mark.mark_seq,
    {
      kind: "completed",
      usage: { input_tokens: 25, output_tokens: 10, cost_micros: null },
      delivered: true,
    },
    clockMs + 1_500,
  );
  assert.equal(engine2.listMarks("sl-evict")[0].terminal.kind, "completed");

  // Idempotent refill with target_grant_tokens does not double-add.
  engine2.refillSlice("sl-evict", {
    add_tokens: 500,
    add_cost_micros: 0,
    target_grant_tokens: 1_500,
  });
  engine2.refillSlice("sl-evict", {
    add_tokens: 500,
    add_cost_micros: 0,
    target_grant_tokens: 1_500,
  });
  const revEvict = engine2.revokeSlice("sl-evict", "done", clockMs + 2_000);
  assert.equal(revEvict.unspent_tokens_returned, 1_465);

  // Worker-level P0-6, P1-7, P2-5 tests: 0-byte chunk loop, usage.iterations[], missing usage, non-object JSON, and deadline abort.
  const { adapter: workerAdapter } = makeNodeSqliteAdapter();
  const realNow = Date.now();
  const wEngine = new GatewayDOEngine(workerAdapter, null, 90_000, realNow);
  const env: GatewayWorkerEnv = {
    KATA_GATEWAY_CONTROL_TOKEN: "cf-l3-token",
    ANTHROPIC_API_KEY: "cf-l3-key",
    OPENAI_API_KEY: "cf-l3-oai",
  };
  let workerMode: "zero_byte_sse" | "iterations_json" | "no_usage_json" | "non_object_json" | "slow_fetch" =
    "zero_byte_sse";
  const waitUntilPromises: Promise<unknown>[] = [];
  const execCtx = { waitUntil: (p: Promise<unknown>) => { waitUntilPromises.push(p); } };
  const handler = createGatewayFetchHandler(
    wEngine,
    env,
    async (_input, init) => {
      if (workerMode === "zero_byte_sse") {
        const enc = new TextEncoder();
        const stream = new ReadableStream<Uint8Array>({
          start(c) {
            c.enqueue(new Uint8Array(0));
            c.enqueue(enc.encode('event: message_start\ndata: {"type":"message_start","message":{"usage":{"input_tokens":12}}}\n\n'));
            c.enqueue(new Uint8Array(0));
            c.enqueue(enc.encode('event: message_delta\ndata: {"type":"message_delta","usage":{"output_tokens":8}}\n\n'));
            c.enqueue(enc.encode('event: message_stop\ndata: {"type":"message_stop"}\n\n'));
            c.close();
          },
        });
        return new Response(stream, { status: 200, headers: { "content-type": "text/event-stream" } });
      }
      if (workerMode === "iterations_json") {
        return Response.json({
          id: "msg_iter",
          usage: {
            input_tokens: 0,
            output_tokens: 0,
            iterations: [
              { input_tokens: 30, output_tokens: 5 },
              { input_tokens: 10, output_tokens: 2 },
            ],
          },
        });
      }
      if (workerMode === "no_usage_json") {
        return Response.json({ id: "msg_empty", content: [] });
      }
      if (workerMode === "non_object_json") {
        return new Response("[1,2,3]", { status: 200, headers: { "content-type": "application/json" } });
      }
      return await new Promise<Response>((_resolve, reject) => {
        const sig = init?.signal;
        if (sig?.aborted) {
          reject(new Error("aborted"));
          return;
        }
        sig?.addEventListener("abort", () => reject(new Error("aborted_by_deadline")));
      });
    },
    () => Date.now(),
    execCtx,
  );

  const grantFor = (sliceId: string, deadlineMs: number) =>
    wEngine.grantSlice(
      {
        slice_id: sliceId,
        attempt_id: `att-${sliceId}`,
        lease_epoch: 1,
        node_id: "node-l3",
        node_public_key_hex: node.publicKeyHex,
        node_incarnation: 1,
        node_generation: 1,
        protocol: "anthropic_messages",
        login_mode: "api_key",
        allowed_models: ["claude-sonnet-4"],
        deadline_unix_ms: deadlineMs,
        scopes: [],
        grant_tokens: 1_000,
        grant_cost_micros: null,
      },
      Date.now(),
    );

  const postAnth = async (sliceId: string) =>
    handler(
      await signProxyRequest({
        url: "https://kata-gateway.workers.dev",
        path: "/v1/messages",
        sliceId,
        attemptId: `att-${sliceId}`,
        nodeIncarnation: 1,
        nowMs: Date.now(),
        nodePublicKeyHex: node.publicKeyHex,
        nodePrivateKey: node.privateKey,
        body: { model: "claude-sonnet-4", stream: false },
      }),
      execCtx,
    );

  // Zero-byte chunks in SSE stream must not stall or prematurely end pull().
  grantFor("sl-0byte", Date.now() + 60_000);
  workerMode = "zero_byte_sse";
  const r0 = await postAnth("sl-0byte");
  assert.equal(r0.status, 200);
  const text0 = await r0.text();
  await Promise.all(waitUntilPromises);
  assert.ok(text0.includes("message_stop"));
  assert.deepEqual(wEngine.listMarks("sl-0byte")[0].terminal, {
    kind: "completed",
    usage: { input_tokens: 12, output_tokens: 8, cache_read_tokens: 0, cache_creation_tokens: 0, cost_micros: null },
    delivered: true,
  });

  // `usage.iterations[]` summing.
  grantFor("sl-iter", Date.now() + 60_000);
  workerMode = "iterations_json";
  assert.equal((await postAnth("sl-iter")).status, 200);
  assert.deepEqual(wEngine.listMarks("sl-iter")[0].terminal, {
    kind: "completed",
    usage: { input_tokens: 40, output_tokens: 7, cache_read_tokens: 0, cache_creation_tokens: 0, cost_micros: null },
    delivered: true,
  });

  // Missing usage on HTTP 200 -> Unknown{upstream_usage_missing, delivered: true}.
  grantFor("sl-nousage", Date.now() + 60_000);
  workerMode = "no_usage_json";
  assert.equal((await postAnth("sl-nousage")).status, 200);
  assert.deepEqual(wEngine.listMarks("sl-nousage")[0].terminal, {
    kind: "unknown",
    reason: "upstream_usage_missing",
    delivered: true,
  });

  // Non-object JSON array -> 502 + Unknown{upstream_json_non_object, delivered: false}.
  grantFor("sl-nonobj", Date.now() + 60_000);
  workerMode = "non_object_json";
  assert.equal((await postAnth("sl-nonobj")).status, 502);
  assert.deepEqual(wEngine.listMarks("sl-nonobj")[0].terminal, {
    kind: "unknown",
    reason: "upstream_json_non_object",
    delivered: false,
  });

  // P1-7: Short deadline aborts hung upstream fetch promptly with 403 deadline_passed.
  grantFor("sl-deadline", Date.now() + 150);
  workerMode = "slow_fetch";
  const rSlow = await postAnth("sl-deadline");
  assert.equal(rSlow.status, 403);
  assert.deepEqual(wEngine.listMarks("sl-deadline")[0].terminal, {
    kind: "unknown",
    reason: "deadline_passed",
    delivered: false,
  });
});

test("Cloudflare GatewayDO S3 parity: single-flight OAuth refresh coalescing, Claude/ChatGPT OAuth, 401 new-mark refresh, and Google Antigravity", async () => {
  const { adapter } = makeNodeSqliteAdapter();
  const clockMs = 1_750_000_000_000;
  const engine = new GatewayDOEngine(adapter, null, 90_000, clockMs);
  const node = await generateEd25519NodeKeypair();

  const env: GatewayWorkerEnv = {
    KATA_GATEWAY_CONTROL_TOKEN: "cf-s3-control-token",
    ANTHROPIC_BASE_URL: "https://mock-anthropic.test",
    CHATGPT_BASE_URL: "https://mock-chatgpt.test/backend-api/codex",
    GOOGLE_BASE_URL: "https://mock-google.test",
    GOOGLE_API_KEY: "real-google-api-key-cf",
    ANTIGRAVITY_BASE_URL: "https://mock-antigravity.test",
    CLAUDE_OAUTH_URL: "https://mock-claude-oauth.test/token",
    CHATGPT_ISSUER_URL: "https://mock-chatgpt-issuer.test",
    GOOGLE_TOKEN_URL: "https://mock-google-oauth.test/token",
  };

  let claudeRefreshCalls = 0;
  let chatgptRefreshCalls = 0;
  let claudeRefreshRound = 0;
  let forceNextClaude401 = false;
  const seenUpstreamCalls: Array<{ url: string; headers: Headers; body: string }> = [];
  const waitUntilPromises: Promise<unknown>[] = [];
  const execCtx = {
    waitUntil: (p: Promise<unknown>) => {
      waitUntilPromises.push(p);
    },
  };

  const mockFetch: FetchLike = async (input, init) => {
    const hdrs = new Headers(init?.headers);
    const bodyStr =
      typeof init?.body === "string"
        ? init.body
        : init?.body instanceof Uint8Array
          ? new TextDecoder().decode(init.body)
          : "";
    seenUpstreamCalls.push({ url: input, headers: hdrs, body: bodyStr });

    if (input === "https://mock-claude-oauth.test/token") {
      claudeRefreshCalls += 1;
      claudeRefreshRound += 1;
      await new Promise((r) => setTimeout(r, 25));
      return Response.json({
        access_token: `claude-access-r${claudeRefreshRound}`,
        refresh_token: `claude-refresh-r${claudeRefreshRound}`,
        expires_in: 3600,
        account: { uuid: "acct-claude-1" },
        organization: { uuid: "org-claude-1" },
      });
    }
    if (input === "https://mock-chatgpt-issuer.test/oauth/token") {
      chatgptRefreshCalls += 1;
      await new Promise((r) => setTimeout(r, 25));
      return Response.json({
        access_token: "chatgpt-access-rotated",
        refresh_token: "chatgpt-refresh-rotated",
        expires_in: 3600,
      });
    }
    if (input.startsWith("https://mock-anthropic.test/v1/messages")) {
      if (forceNextClaude401) {
        forceNextClaude401 = false;
        return Response.json({ error: { message: "token expired" } }, { status: 401 });
      }
      return Response.json({
        id: "msg_oauth_ok",
        type: "message",
        usage: { input_tokens: 20, output_tokens: 10 },
      });
    }
    if (input === "https://mock-chatgpt.test/backend-api/codex/responses") {
      return Response.json({
        id: "resp_chatgpt_ok",
        status: "completed",
        usage: { input_tokens: 15, output_tokens: 7 },
      });
    }
    if (input.startsWith("https://mock-google.test/v1beta/models/gemini-2.5-pro:streamGenerateContent")) {
      const enc = new TextEncoder();
      const sse =
        'data: {"candidates":[{"content":{"parts":[{"text":"hello"}]}}]}\n\n' +
        'data: {"candidates":[{"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":30,"candidatesTokenCount":12,"thoughtsTokenCount":3,"cachedContentTokenCount":5}}\n\n';
      return new Response(
        new ReadableStream({
          start(c) {
            c.enqueue(enc.encode(sse));
            c.close();
          },
        }),
        { status: 200, headers: { "content-type": "text/event-stream" } },
      );
    }
    if (input.startsWith("https://mock-antigravity.test/v1internal:generateContent")) {
      return Response.json({
        response: {
          candidates: [{ content: { parts: [{ text: "ok" }] }, finishReason: "STOP" }],
          usageMetadata: { promptTokenCount: 18, candidatesTokenCount: 6 },
        },
      });
    }
    return new Response("not found", { status: 404 });
  };

  const handler = createGatewayFetchHandler(engine, env, mockFetch, () => clockMs, execCtx);

  // 1. Control upsert of expired Claude & ChatGPT OAuth credentials + fresh Google OAuth.
  for (const req of [
    {
      provider: "claude_oauth",
      access_token: "claude-access-stale",
      refresh_token: "claude-refresh-0",
      expires_at_unix_ms: clockMs - 10_000,
      account_id: "acct-claude-1",
      organization_id: "org-claude-1",
      scopes: ["user:profile", "user:inference"],
      fedramp: false,
      project: null,
    },
    {
      provider: "chat_gpt_oauth",
      access_token: "chatgpt-access-stale",
      refresh_token: "chatgpt-refresh-0",
      expires_at_unix_ms: clockMs - 10_000,
      account_id: "acct-chatgpt-42",
      organization_id: null,
      scopes: [],
      fedramp: false,
      project: null,
    },
    {
      provider: "google_oauth",
      access_token: "google-access-fresh",
      refresh_token: "google-refresh-0",
      expires_at_unix_ms: clockMs + 3_600_000,
      account_id: null,
      organization_id: null,
      scopes: [],
      fedramp: false,
      project: "proj-antigravity-9",
    },
  ]) {
    const r = await handler(
      new Request("https://gw.example.test/control/v1/oauth/credentials", {
        method: "POST",
        headers: {
          authorization: "Bearer cf-s3-control-token",
          "content-type": "application/json",
        },
        body: JSON.stringify(req),
      }),
    );
    assert.equal(r.status, 200);
  }

  // Metadata-only GET /control/v1/oauth/credentials NEVER exposes secret token values.
  const listResp = await handler(
    new Request("https://gw.example.test/control/v1/oauth/credentials", {
      method: "GET",
      headers: { authorization: "Bearer cf-s3-control-token" },
    }),
  );
  assert.equal(listResp.status, 200);
  const listText = await listResp.text();
  assert.ok(!listText.includes("claude-access-stale"));
  assert.ok(!listText.includes("claude-refresh-0"));
  assert.ok(!listText.includes("chatgpt-refresh-0"));
  const statuses = JSON.parse(listText) as OAuthCredentialStatus[];
  assert.equal(statuses.length, 3);

  // 2. Concurrent single-flight coalescing: 20 simultaneous calls -> EXACTLY 1 issuer refresh per provider!
  const [claudeTokens, chatgptTokens] = await Promise.all([
    Promise.all(
      Array.from({ length: 20 }, () =>
        engine.resolveOAuthCredential("claude_oauth", {
          nowUnixMs: clockMs,
          issuer: { claudeTokenUrl: env.CLAUDE_OAUTH_URL },
          refreshFetch: mockFetch,
        }),
      ),
    ),
    Promise.all(
      Array.from({ length: 20 }, () =>
        engine.resolveOAuthCredential("chat_gpt_oauth", {
          nowUnixMs: clockMs,
          issuer: { chatgptIssuerUrl: env.CHATGPT_ISSUER_URL },
          refreshFetch: mockFetch,
        }),
      ),
    ),
  ]);
  assert.equal(claudeRefreshCalls, 1, "20 concurrent Claude refreshes must coalesce to 1");
  assert.equal(chatgptRefreshCalls, 1, "20 concurrent ChatGPT refreshes must coalesce to 1");
  assert.ok(claudeTokens.every((t) => t.access_token === "claude-access-r1" && t.revision === 2));
  assert.ok(chatgptTokens.every((t) => t.access_token === "chatgpt-access-rotated" && t.revision === 2));

  // 3. Claude OAuth proxy + reactive 401 refresh under NEW Mark 2!
  engine.grantSlice(
    {
      slice_id: "sl-claude-oauth",
      attempt_id: "att-claude-oauth",
      lease_epoch: 1,
      node_id: "node-s3",
      node_public_key_hex: node.publicKeyHex,
      node_incarnation: 1,
      node_generation: 1,
      protocol: "anthropic_messages",
      login_mode: "claude_oauth",
      allowed_models: ["claude-sonnet-4"],
      deadline_unix_ms: clockMs + 60_000,
      scopes: [],
      grant_tokens: 1_000,
      grant_cost_micros: null,
    },
    clockMs,
  );
  forceNextClaude401 = true;
  const claudeResp = await handler(
    await signProxyRequest({
      url: "https://gw.example.test",
      path: "/v1/messages",
      sliceId: "sl-claude-oauth",
      attemptId: "att-claude-oauth",
      nodeIncarnation: 1,
      loginMode: "claude_oauth",
      nowMs: clockMs,
      nodePublicKeyHex: node.publicKeyHex,
      nodePrivateKey: node.privateKey,
      extraHeaders: {
        authorization: "Bearer decoy-node-token",
        "anthropic-beta": "prompt-caching-2024-07-31",
      },
      body: { model: "claude-sonnet-4", max_tokens: 64 },
    }),
  );
  assert.equal(claudeResp.status, 200);
  assert.equal(claudeRefreshCalls, 2, "401 must trigger exactly one reactive refresh");
  const claudeMarks = engine.listMarks("sl-claude-oauth");
  assert.equal(claudeMarks.length, 2, "401 refresh must open a new Mark 2");
  assert.equal(claudeMarks[0].terminal.kind, "rejected");
  assert.equal(claudeMarks[1].terminal.kind, "completed");
  const lastClaudeUpstream = seenUpstreamCalls
    .filter((c) => c.url.startsWith("https://mock-anthropic.test"))
    .at(-1)!;
  assert.equal(lastClaudeUpstream.url, "https://mock-anthropic.test/v1/messages?beta=true");
  assert.equal(lastClaudeUpstream.headers.get("authorization"), "Bearer claude-access-r2");
  assert.equal(
    lastClaudeUpstream.headers.get("anthropic-beta"),
    "prompt-caching-2024-07-31,oauth-2025-04-20",
  );

  // 4. ChatGPT OAuth proxy -> ChatGPT backend URL + ChatGPT-Account-ID header!
  engine.grantSlice(
    {
      slice_id: "sl-chatgpt-oauth",
      attempt_id: "att-chatgpt-oauth",
      lease_epoch: 1,
      node_id: "node-s3",
      node_public_key_hex: node.publicKeyHex,
      node_incarnation: 1,
      node_generation: 1,
      protocol: "open_ai_responses",
      login_mode: "chat_gpt_oauth",
      allowed_models: ["gpt-5.4"],
      deadline_unix_ms: clockMs + 60_000,
      scopes: [],
      grant_tokens: 1_000,
      grant_cost_micros: null,
    },
    clockMs,
  );
  const chatgptResp = await handler(
    await signProxyRequest({
      url: "https://gw.example.test",
      path: "/v1/responses",
      sliceId: "sl-chatgpt-oauth",
      attemptId: "att-chatgpt-oauth",
      nodeIncarnation: 1,
      loginMode: "chat_gpt_oauth",
      nowMs: clockMs,
      nodePublicKeyHex: node.publicKeyHex,
      nodePrivateKey: node.privateKey,
      extraHeaders: { "chatgpt-account-id": "decoy-acct" },
      body: { model: "gpt-5.4", input: "hi" },
    }),
  );
  assert.equal(chatgptResp.status, 200);
  const lastChatGptUpstream = seenUpstreamCalls
    .filter((c) => c.url.includes("mock-chatgpt.test"))
    .at(-1)!;
  assert.equal(
    lastChatGptUpstream.headers.get("authorization"),
    "Bearer chatgpt-access-rotated",
  );
  assert.equal(lastChatGptUpstream.headers.get("chatgpt-account-id"), "acct-chatgpt-42");

  // 5. Google Antigravity proxy (`api_key` SSE + `google_oauth` JSON + invalid action refusal).
  engine.grantSlice(
    {
      slice_id: "sl-ag-apikey",
      attempt_id: "att-ag-apikey",
      lease_epoch: 1,
      node_id: "node-s3",
      node_public_key_hex: node.publicKeyHex,
      node_incarnation: 1,
      node_generation: 1,
      protocol: "google_antigravity",
      login_mode: "api_key",
      allowed_models: ["gemini-2.5-pro"],
      deadline_unix_ms: clockMs + 60_000,
      scopes: [],
      grant_tokens: 1_000,
      grant_cost_micros: null,
    },
    clockMs,
  );
  const badActionResp = await handler(
    await signProxyRequest({
      url: "https://gw.example.test",
      path: "/v1/antigravity",
      sliceId: "sl-ag-apikey",
      attemptId: "att-ag-apikey",
      nodeIncarnation: 1,
      nowMs: clockMs,
      nodePublicKeyHex: node.publicKeyHex,
      nodePrivateKey: node.privateKey,
      extraHeaders: {
        [HEADER_MODEL]: "gemini-2.5-pro",
        [HEADER_UPSTREAM_ACTION]: "deleteModel",
      },
      body: { contents: [] },
    }),
  );
  assert.equal(badActionResp.status, 403);

  const agStreamResp = await handler(
    await signProxyRequest({
      url: "https://gw.example.test",
      path: "/v1/antigravity",
      sliceId: "sl-ag-apikey",
      attemptId: "att-ag-apikey",
      nodeIncarnation: 1,
      nowMs: clockMs,
      nodePublicKeyHex: node.publicKeyHex,
      nodePrivateKey: node.privateKey,
      extraHeaders: {
        "x-goog-api-key": "decoy-google-key",
        [HEADER_MODEL]: "gemini-2.5-pro",
        [HEADER_UPSTREAM_ACTION]: "streamGenerateContent",
      },
      body: { contents: [{ role: "user", parts: [{ text: "hi" }] }] },
    }),
    execCtx,
  );
  assert.equal(agStreamResp.status, 200);
  await agStreamResp.text();
  await Promise.all(waitUntilPromises);
  const agApiCall = seenUpstreamCalls
    .filter((c) => c.url.includes("mock-google.test"))
    .at(-1)!;
  assert.equal(agApiCall.headers.get("x-goog-api-key"), "real-google-api-key-cf");
  assert.deepEqual(engine.listMarks("sl-ag-apikey")[0].terminal, {
    kind: "completed",
    usage: {
      input_tokens: 30,
      output_tokens: 15,
      cache_read_tokens: 5,
      cache_creation_tokens: 0,
      cost_micros: null,
    },
    delivered: true,
  });

  engine.grantSlice(
    {
      slice_id: "sl-ag-oauth",
      attempt_id: "att-ag-oauth",
      lease_epoch: 1,
      node_id: "node-s3",
      node_public_key_hex: node.publicKeyHex,
      node_incarnation: 1,
      node_generation: 1,
      protocol: "google_antigravity",
      login_mode: "google_oauth",
      allowed_models: ["gemini-2.5-pro"],
      deadline_unix_ms: clockMs + 60_000,
      scopes: [],
      grant_tokens: 1_000,
      grant_cost_micros: null,
    },
    clockMs,
  );
  const agOAuthResp = await handler(
    await signProxyRequest({
      url: "https://gw.example.test",
      path: "/v1/antigravity",
      sliceId: "sl-ag-oauth",
      attemptId: "att-ag-oauth",
      nodeIncarnation: 1,
      loginMode: "google_oauth",
      nowMs: clockMs,
      nodePublicKeyHex: node.publicKeyHex,
      nodePrivateKey: node.privateKey,
      extraHeaders: {
        [HEADER_MODEL]: "gemini-2.5-pro",
        [HEADER_UPSTREAM_ACTION]: "generateContent",
      },
      body: { contents: [{ role: "user", parts: [{ text: "hi" }] }] },
    }),
  );
  assert.equal(agOAuthResp.status, 200);
  const agOAuthCall = seenUpstreamCalls
    .filter((c) => c.url.includes("mock-antigravity.test"))
    .at(-1)!;
  assert.equal(agOAuthCall.headers.get("authorization"), "Bearer google-access-fresh");
  assert.equal(JSON.parse(agOAuthCall.body).project, "proj-antigravity-9");
  assert.equal(JSON.parse(agOAuthCall.body).model, "gemini-2.5-pro");
  assert.deepEqual(engine.listMarks("sl-ag-oauth")[0].terminal, {
    kind: "completed",
    usage: {
      input_tokens: 18,
      output_tokens: 6,
      cache_read_tokens: 0,
      cache_creation_tokens: 0,
      cost_micros: null,
    },
    delivered: true,
  });

  // 7. Model allowlist & pricing bypass regression: mismatched body `model` vs
  //    `x-kata-model` inside pre-wrapped `{"request": {...}}` MUST fail 400
  //    BEFORE opening any mark or sending upstream.
  const callsBeforeConflict = seenUpstreamCalls.length;
  const conflictResp = await handler(
    await signProxyRequest({
      url: "https://gw.example.test",
      path: "/v1/antigravity",
      sliceId: "sl-ag-oauth",
      attemptId: "att-ag-oauth",
      nodeIncarnation: 1,
      loginMode: "google_oauth",
      nowMs: clockMs,
      nodePublicKeyHex: node.publicKeyHex,
      nodePrivateKey: node.privateKey,
      extraHeaders: {
        [HEADER_MODEL]: "gemini-2.5-pro",
        [HEADER_UPSTREAM_ACTION]: "generateContent",
      },
      body: { model: "gemini-2.5-ultra-unpermitted", request: { contents: [] } },
    }),
  );
  assert.equal(conflictResp.status, 400);
  assert.equal(seenUpstreamCalls.length, callsBeforeConflict);
  assert.equal(engine.listMarks("sl-ag-oauth").length, 1);

  // Pre-wrapped `{"request": {...}}` without `model` MUST have the admitted
  // `x-kata-model` stamped onto `parsed.model`.
  const prewrappedResp = await handler(
    await signProxyRequest({
      url: "https://gw.example.test",
      path: "/v1/antigravity",
      sliceId: "sl-ag-oauth",
      attemptId: "att-ag-oauth",
      nodeIncarnation: 1,
      loginMode: "google_oauth",
      nowMs: clockMs,
      nodePublicKeyHex: node.publicKeyHex,
      nodePrivateKey: node.privateKey,
      extraHeaders: {
        [HEADER_MODEL]: "gemini-2.5-pro",
        [HEADER_UPSTREAM_ACTION]: "generateContent",
      },
      body: { request: { contents: [{ role: "user", parts: [{ text: "wrapped" }] }] } },
    }),
  );
  assert.equal(prewrappedResp.status, 200);
  const prewrappedUpstream = seenUpstreamCalls
    .filter((c) => c.url.includes("mock-antigravity.test"))
    .at(-1)!;
  assert.equal(JSON.parse(prewrappedUpstream.body).model, "gemini-2.5-pro");
  assert.equal(JSON.parse(prewrappedUpstream.body).project, "proj-antigravity-9");

  // 8. Control plane fail-closed check: missing/blank `KATA_GATEWAY_CONTROL_TOKEN`
  //    MUST fail closed with 503 and NEVER accept `"Bearer undefined"` or `"Bearer "`.
  const noTokenHandler = createGatewayFetchHandler(
    engine,
    { ...env, KATA_GATEWAY_CONTROL_TOKEN: "" },
    mockFetch,
    () => clockMs,
    execCtx,
  );
  const missingTokenHandler = createGatewayFetchHandler(
    engine,
    { ...env, KATA_GATEWAY_CONTROL_TOKEN: undefined as unknown as string },
    mockFetch,
    () => clockMs,
    execCtx,
  );
  for (const h of [noTokenHandler, missingTokenHandler]) {
    for (const auth of ["Bearer undefined", "Bearer ", ""]) {
      const resp = await h(
        new Request("https://gw.example.test/control/v1/oauth/credentials", {
          method: "GET",
          headers: auth ? { authorization: auth } : {},
        }),
      );
      assert.equal(resp.status, 503);
    }
  }
});

test("GatewayDOEngine refuses legacy unversioned or mismatched SQLite schemas fail-closed", () => {
  // 1. Legacy pre-v3 SQLite DO (e.g. deployed `"singleton"` lacking `slices.model_rates_json`).
  const legacy = makeNodeSqliteAdapter();
  legacy.db.exec(`CREATE TABLE slices (slice_id TEXT PRIMARY KEY, attempt_id TEXT NOT NULL)`);
  assert.throws(
    () => new GatewayDOEngine(legacy.adapter, null),
    /legacy unversioned GatewayDO SQLite schema refused.*schema_version=3.*singleton-v3/,
  );

  // 2. Older or newer explicit schema_version row is refused.
  for (const badVersion of [2, 99]) {
    const bad = makeNodeSqliteAdapter();
    bad.db.exec(`CREATE TABLE gateway_schema (id INTEGER PRIMARY KEY CHECK (id = 1), schema_version INTEGER NOT NULL)`);
    bad.db.prepare(`INSERT INTO gateway_schema (id, schema_version) VALUES (1, ?)`).run(badVersion);
    assert.throws(
      () => new GatewayDOEngine(bad.adapter, null),
      new RegExp(`unsupported GatewayDO schema_version=${badVersion}.*expected 3.*singleton-v3`),
    );
  }

  // 3. Fresh empty DO stamps schema_version = 3 and reopens cleanly preserving gateway_generation.
  const fresh = makeNodeSqliteAdapter();
  const first = new GatewayDOEngine(fresh.adapter, null);
  const versionRow = fresh.db.prepare("SELECT schema_version FROM gateway_schema WHERE id = 1").get() as {
    schema_version: number;
  };
  assert.equal(versionRow.schema_version, 3);
  const reopened = new GatewayDOEngine(fresh.adapter, null);
  assert.equal(reopened.gatewayGeneration, first.gatewayGeneration);
});

test("Cloudflare Worker streams HTTP 200 ChatGPT OAuth SSE responses with absent Content-Type header", async () => {
  const { adapter } = makeNodeSqliteAdapter();
  const engine = new GatewayDOEngine(adapter, null, 90_000, 1_700_000_000_000);
  const node = await generateEd25519NodeKeypair();
  const nowMs = 1_700_000_000_000;

  engine.upsertOAuthCredential(
    {
      provider: "chatgpt",
      access_token: "chatgpt-live-tok",
      refresh_token: "chatgpt-rt",
      expires_at_unix_ms: nowMs + 3_600_000,
      account_id: "acct-codex-1",
      scopes: [],
      fedramp: false,
    },
    nowMs,
  );
  engine.grantSlice(
    {
      slice_id: "sl-cf-ct-none",
      attempt_id: "att-cf-ct-none",
      lease_epoch: 1,
      node_id: "node-cf-ct",
      node_public_key_hex: node.publicKeyHex,
      node_incarnation: 1,
      node_generation: 1,
      protocol: "open_ai_responses",
      login_mode: "chat_gpt_oauth",
      allowed_models: ["gpt-6-luna"],
      deadline_unix_ms: nowMs + 60_000,
      scopes: [],
      grant_tokens: 1_000,
      grant_cost_micros: null,
    },
    nowMs,
  );

  const pending: Promise<unknown>[] = [];
  const execCtx = { waitUntil: (p: Promise<unknown>) => void pending.push(p) };
  const sseText =
    'event: response.created\ndata: {"type":"response.created","response":{"id":"resp_cf_1"}}\n\n' +
    'event: response.completed\ndata: {"type":"response.completed","response":{"id":"resp_cf_1","status":"completed","usage":{"input_tokens":19,"output_tokens":7}}}\n\n';
  const mockFetch: FetchLike = async () => {
    const stream = new ReadableStream<Uint8Array>({
      start(c) {
        c.enqueue(new TextEncoder().encode(sseText));
        c.close();
      },
    });
    // Explicitly omit Content-Type header (matching chatgpt.com/backend-api/codex/responses).
    return new Response(stream, { status: 200 });
  };

  const handler = createGatewayFetchHandler(
    engine,
    {
      KATA_GATEWAY_CONTROL_TOKEN: "ctrl-tok",
      CHATGPT_BACKEND_BASE_URL: "https://mock-chatgpt.test/backend-api/codex",
    },
    mockFetch,
    () => nowMs,
    execCtx,
  );
  const resp = await handler(
    await signProxyRequest({
      url: "https://gw.example.test",
      path: "/v1/responses",
      sliceId: "sl-cf-ct-none",
      attemptId: "att-cf-ct-none",
      nodeIncarnation: 1,
      loginMode: "chat_gpt_oauth",
      nowMs,
      nodePublicKeyHex: node.publicKeyHex,
      nodePrivateKey: node.privateKey,
      body: { model: "gpt-6-luna", stream: true, input: "hi" },
    }),
  );
  assert.equal(resp.status, 200);
  assert.equal(resp.headers.get("content-type"), "text/event-stream");
  const text = await resp.text();
  assert.ok(text.includes("response.completed"));
  await Promise.all(pending);

  const marks = engine.listMarks("sl-cf-ct-none");
  assert.equal(marks.length, 1);
  assert.equal(marks[0].terminal.kind, "completed");
  if (marks[0].terminal.kind === "completed") {
    assert.equal(marks[0].terminal.usage.input_tokens, 19);
    assert.equal(marks[0].terminal.usage.output_tokens, 7);
  }
});

test("ChatGPT Codex SSE observer extracts input_tokens_details.cache_write_tokens and keeps pre-output metadata undelivered", () => {
  const rate = {
    input_micro_usd_per_mtok: 2_000_000,
    output_micro_usd_per_mtok: 10_000_000,
    cache_read_micro_usd_per_mtok: 200_000,
    cache_write_micro_usd_per_mtok: 5_000_000,
  };
  const obs = new SseStreamObserver("open_ai_responses", rate);
  obs.feedJsonEvent(
    JSON.stringify({ type: "codex.rate_limits", plan_type: "pro", rate_limits: {}, credits: {} }),
  );
  obs.feedJsonEvent(JSON.stringify({ type: "codex.response.metadata", headers: {} }));
  obs.feedJsonEvent(
    JSON.stringify({ type: "response.created", sequence_number: 0, response: { id: "r1" } }),
  );
  obs.feedJsonEvent(
    JSON.stringify({ type: "response.metadata", sequence_number: 1, response_id: "r1", metadata: {} }),
  );
  obs.feedJsonEvent(
    JSON.stringify({ type: "responsesapi.websocket_timing", timing_metrics: {} }),
  );
  assert.equal(obs.delivered(), false);

  obs.feedJsonEvent(
    JSON.stringify({ type: "response.output_text.delta", sequence_number: 2, delta: "OK" }),
  );
  assert.equal(obs.delivered(), true);
  obs.feedJsonEvent(
    JSON.stringify({
      type: "response.completed",
      sequence_number: 3,
      response: {
        id: "r1",
        status: "completed",
        usage: {
          input_tokens: 1000,
          input_tokens_details: {
            cached_tokens: 300,
            cache_write_tokens: 200,
            cache_write_tokens_details: { ttl_30m_tokens: 200, ttl_12h_tokens: 0 },
          },
          output_tokens: 50,
          output_tokens_details: { reasoning_tokens: 0 },
          total_tokens: 1050,
        },
      },
    }),
  );
  assert.equal(obs.isCleanlyCompleted(), true);
  assert.deepEqual(obs.usage(), {
    input_tokens: 1000,
    output_tokens: 50,
    cache_read_tokens: 300,
    cache_creation_tokens: 200,
    cost_micros: 2560,
  });
});

test("Cloudflare Worker settles completed SSE mark when downstream cancels after terminal event, and keeps mid-stream/missing-usage disconnects fail-closed", async () => {
  const { adapter } = makeNodeSqliteAdapter();
  const nowMs = 1_700_000_000_000;
  const engine = new GatewayDOEngine(adapter, null, 90_000, nowMs);
  const node = await generateEd25519NodeKeypair();

  engine.upsertOAuthCredential(
    {
      provider: "chatgpt",
      access_token: "chatgpt-live-tok",
      refresh_token: "chatgpt-rt",
      expires_at_unix_ms: nowMs + 3_600_000,
      account_id: "acct-codex-1",
      scopes: [],
      fedramp: false,
    },
    nowMs,
  );

  const grantSlice = (sliceId: string, grantCostMicros: number | null) => {
    engine.grantSlice(
      {
        slice_id: sliceId,
        attempt_id: `att-${sliceId}`,
        lease_epoch: 1,
        node_id: "node-cf-cancel",
        node_public_key_hex: node.publicKeyHex,
        node_incarnation: 1,
        node_generation: 1,
        protocol: "open_ai_responses",
        login_mode: "chat_gpt_oauth",
        allowed_models: ["gpt-6-luna"],
        deadline_unix_ms: nowMs + 60_000,
        scopes: [],
        grant_tokens: 10_000,
        grant_cost_micros: grantCostMicros,
      },
      nowMs,
    );
  };

  let nextChunk = "";
  let upstreamCanceled = false;
  const mockFetch: FetchLike = async () => {
    upstreamCanceled = false;
    let sent = false;
    // Upstream delivers the first SSE chunk and holds the connection open (no EOF)
    // until canceled, mirroring clients that close right after `response.completed`.
    const stream = new ReadableStream<Uint8Array>({
      pull(controller) {
        if (!sent) {
          sent = true;
          controller.enqueue(new TextEncoder().encode(nextChunk));
          return;
        }
        return new Promise<void>(() => {
          // Intentionally unresolved until downstream cancels.
        });
      },
      cancel() {
        upstreamCanceled = true;
      },
    });
    return new Response(stream, {
      status: 200,
      headers: { "content-type": "text/event-stream" },
    });
  };

  const runDisconnectCase = async (
    sliceId: string,
    sseChunk: string,
    grantCostMicros: number | null = null,
  ) => {
    grantSlice(sliceId, grantCostMicros);
    nextChunk = sseChunk;
    const pending: Promise<unknown>[] = [];
    const execCtx = { waitUntil: (p: Promise<unknown>) => void pending.push(p) };
    const handler = createGatewayFetchHandler(
      engine,
      {
        KATA_GATEWAY_CONTROL_TOKEN: "ctrl-tok",
        CHATGPT_BACKEND_BASE_URL: "https://mock-chatgpt.test/backend-api/codex",
      },
      mockFetch,
      () => nowMs,
      execCtx,
    );
    const resp = await handler(
      await signProxyRequest({
        url: "https://gw.example.test",
        path: "/v1/responses",
        sliceId,
        attemptId: `att-${sliceId}`,
        nodeIncarnation: 1,
        loginMode: "chat_gpt_oauth",
        nowMs,
        nodePublicKeyHex: node.publicKeyHex,
        nodePrivateKey: node.privateKey,
        body: { model: "gpt-6-luna", stream: true, input: "hi" },
      }),
    );
    assert.equal(resp.status, 200);
    assert.ok(resp.body);
    const reader = resp.body.getReader();
    const first = await reader.read();
    assert.equal(first.done, false);
    // Downstream closes immediately upon reading the first chunk, before upstream EOF.
    await reader.cancel();
    await Promise.all(pending);
    assert.equal(upstreamCanceled, true);
    const marks = engine.listMarks(sliceId);
    assert.equal(marks.length, 1);
    return marks[0].terminal;
  };

  // 1. Clean terminal event + usage before disconnect -> Completed (not downstream_disconnected).
  const completedTerm = await runDisconnectCase(
    "sl-cf-cancel-done",
    'event: response.output_text.delta\ndata: {"type":"response.output_text.delta","delta":"OK"}\n\n' +
      'event: response.completed\ndata: {"type":"response.completed","response":{"id":"r_done","status":"completed","usage":{"input_tokens":41,"output_tokens":13}}}\n\n',
  );
  assert.deepEqual(completedTerm, {
    kind: "completed",
    usage: {
      input_tokens: 41,
      output_tokens: 13,
      cache_read_tokens: 0,
      cache_creation_tokens: 0,
      cost_micros: null,
    },
    delivered: true,
  });

  // 2. Mid-stream disconnect before terminal event -> Unknown{downstream_disconnected, delivered: true}.
  const midTerm = await runDisconnectCase(
    "sl-cf-cancel-mid",
    'event: response.output_text.delta\ndata: {"type":"response.output_text.delta","delta":"partial"}\n\n',
  );
  assert.deepEqual(midTerm, {
    kind: "unknown",
    reason: "downstream_disconnected",
    delivered: true,
  });

  // 3. Terminal event with zero usage before disconnect -> fail-closed upstream_usage_missing.
  const zeroUsageTerm = await runDisconnectCase(
    "sl-cf-cancel-zero-usage",
    'event: response.completed\ndata: {"type":"response.completed","response":{"id":"r_zero","status":"completed","usage":{"input_tokens":0,"output_tokens":0}}}\n\n',
  );
  assert.deepEqual(zeroUsageTerm, {
    kind: "unknown",
    reason: "upstream_usage_missing",
    delivered: true,
  });

  // 4. Terminal event on cost-bounded slice without pricing rate -> fail-closed upstream_cost_missing.
  const missingCostTerm = await runDisconnectCase(
    "sl-cf-cancel-missing-cost",
    'event: response.completed\ndata: {"type":"response.completed","response":{"id":"r_cost","status":"completed","usage":{"input_tokens":20,"output_tokens":5}}}\n\n',
    10_000,
  );
  assert.deepEqual(missingCostTerm, {
    kind: "unknown",
    reason: "upstream_cost_missing",
    delivered: true,
  });
});
