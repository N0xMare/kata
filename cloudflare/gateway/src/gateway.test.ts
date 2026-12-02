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
  HEADER_NODE_INCARNATION,
  HEADER_NODE_PUBKEY,
  HEADER_NODE_SIG,
  HEADER_NODE_TIMESTAMP,
  HEADER_SHOULD_RETRY,
  HEADER_SLICE_ID,
  nodeRequestSigningBytes,
  type GatewayErrorBody,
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

test("generated gateway-schemas.json matches protocol version and exports all 18 schemas", () => {
  const raw = readFileSync(new URL("../../generated/gateway-schemas.json", import.meta.url), "utf8");
  const parsed = JSON.parse(raw) as {
    protocol_version: number;
    schemas: Record<string, unknown>;
  };
  assert.equal(parsed.protocol_version, GATEWAY_PROTOCOL_VERSION);
  assert.equal(Object.keys(parsed.schemas).length, 18);
  assert.ok("SliceGrantRequest" in parsed.schemas);
  assert.ok("MarkRecord" in parsed.schemas);
  assert.ok("GatewayRefusalCode" in parsed.schemas);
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
  assert.deepEqual(await healthResp.json(), { ok: true, protocol_version: 1 });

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
  assert.equal(granted.gateway_generation, 1);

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
