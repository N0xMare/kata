/**
 * Live-server E2E test suite for the zero-dependency TypeScript SDK (`@kata/sdk`).
 *
 * Driven by `crates/api/tests/sdk_schema_parity.rs` against a real spawned
 * `kata-api` Axum HTTP server with real Ed25519 bearer auth, SQLite, CAS,
 * `kata-eval-child`, and a real colocated `JjBackend` workspace provider.
 */

import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  KataApiError,
  KataClient,
  KataError,
  KataOpRefusedError,
  buildSourceBundle,
  workflowSourceHash,
} from "../src/index.ts";

const API_URL = process.env.KATA_TEST_API_URL;
const BEARER_TOKEN = process.env.KATA_TEST_BEARER_TOKEN;
const OPERATE_TOKEN = process.env.KATA_TEST_OPERATE_TOKEN;
const COMPLETED_EXEC_ID = process.env.KATA_TEST_EXECUTION_ID;
const ESCROW_EXEC_ID = process.env.KATA_TEST_ESCROW_EXECUTION_ID;
const DIFF_EXEC_ID = process.env.KATA_TEST_DIFF_EXECUTION_ID;
const PARK_EXEC_ID = process.env.KATA_TEST_TS_PARK_EXECUTION_ID;
const EXPECTED_BUNDLE_DIGEST = process.env.KATA_TEST_EXPECTED_BUNDLE_DIGEST;
const EXPECTED_BUNDLE_FILE_HASH = process.env.KATA_TEST_EXPECTED_BUNDLE_FILE_HASH;
const EXPECTED_BUNDLE_SOURCE = process.env.KATA_TEST_EXPECTED_BUNDLE_SOURCE;

async function waitForStatus(client, executionId, predicate, timeoutMs = 15_000) {
  const deadline = Date.now() + timeoutMs;
  let lastRecord;
  while (Date.now() < deadline) {
    lastRecord = await client.getExecution(executionId);
    if (predicate(lastRecord)) {
      return lastRecord;
    }
    await new Promise((resolve) => setTimeout(resolve, 40));
  }
  throw new Error(
    `timed out waiting for execution ${executionId}; last record=${JSON.stringify(lastRecord)}`,
  );
}

async function waitForPendingApproval(client, executionId, timeoutMs = 15_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const approvals = await client.listApprovals();
    const hit = approvals.find((item) => item.execution_id === executionId);
    if (hit) {
      return hit;
    }
    await new Promise((resolve) => setTimeout(resolve, 40));
  }
  throw new Error(`timed out waiting for pending approval on ${executionId}`);
}

describe("KataClient unit invariants", () => {
  it("refuses invalid baseUrl schemes, userinfo, query/hash, and unsafe bearer tokens", () => {
    for (const badUrl of [
      "file:///etc/passwd",
      "ftp://127.0.0.1:21",
      "javascript:alert(1)",
    ]) {
      assert.throws(
        () => new KataClient({ baseUrl: badUrl }),
        (err) => err instanceof KataError && err.message.includes("protocol"),
      );
    }
    assert.throws(
      () => new KataClient({ baseUrl: "http://user:pass@127.0.0.1:8400" }),
      (err) => err instanceof KataError && err.message.includes("userinfo"),
    );
    for (const badUrl of [
      "http://127.0.0.1:8400?foo=bar",
      "http://127.0.0.1:8400#frag",
    ]) {
      assert.throws(
        () => new KataClient({ baseUrl: badUrl }),
        (err) => err instanceof KataError && err.message.includes("query"),
      );
    }
    assert.throws(
      () => new KataClient({ baseUrl: "http://127.0.0.1:8400", bearerToken: "" }),
      (err) => err instanceof KataError && err.message.includes("empty"),
    );
    for (const badToken of [
      "   ",
      " tok",
      "tok ",
      "bad token",
      "tok\r\nX-Injected: yes",
      "tok\x00null",
    ]) {
      assert.throws(
        () => new KataClient({ baseUrl: "http://127.0.0.1:8400", bearerToken: badToken }),
        (err) => err instanceof KataError && err.message.includes("whitespace"),
      );
    }
  });

  it("refuses unsafe executionId path segments before issuing HTTP requests", async () => {
    let fetchCalled = false;
    const client = new KataClient({
      baseUrl: "http://127.0.0.1:8400",
      fetch: async () => {
        fetchCalled = true;
        throw new Error("fetch must not be called for invalid path segments");
      },
    });
    for (const badId of ["", ".", "..", "a/b", "a\\b", "id?x=1", "id#frag", "id\nnext"]) {
      await assert.rejects(
        () => client.getExecution(badId),
        (err) => err instanceof KataError && err.message.includes("executionId"),
      );
      await assert.rejects(
        () => client.executionGraph(badId),
        (err) => err instanceof KataError && err.message.includes("executionId"),
      );
      await assert.rejects(
        () => client.cancel(badId),
        (err) => err instanceof KataError && err.message.includes("executionId"),
      );
      await assert.rejects(
        () => client.steerExecution(badId, "guide"),
        (err) => err instanceof KataError && err.message.includes("executionId"),
      );
      await assert.rejects(
        () => client.approveGate(badId, "guide"),
        (err) => err instanceof KataError && err.message.includes("gateId"),
      );
    }
    await assert.rejects(
      () => client.compareExecutions(["only-one"]),
      (err) => err instanceof KataError && err.message.includes("between 2 and 16"),
    );
    assert.equal(fetchCalled, false);
  });

  it("validates SourceBundle paths, subworkflow targets, expectedProgramHash, and UTF-8 key order", () => {
    const src = 's = stage(id = "s", prompt = "ok")\nworkflow("w", root = [s])\n';
    for (const badPath of ["", "/abs.star", "dir/", "../escape.star", "a/../b.star", "a//b.star", "a\\b.star", "a\0b.star"]) {
      assert.throws(
        () => buildSourceBundle(src, { entry: badPath }),
        /bundle_invalid_path/,
      );
    }
    assert.throws(
      () => buildSourceBundle(src, { entry: "main.star", subworkflows: { child: "missing.star" } }),
      /bundle_subworkflow_target_missing/,
    );
    assert.throws(
      () => buildSourceBundle(src, { expectedProgramHash: "A".repeat(64) }),
      /64-character lowercase hex/,
    );
    assert.throws(
      () => buildSourceBundle(src, { expectedProgramHash: "not-hex" }),
      /64-character lowercase hex/,
    );

    // UTF-8 byte order places U+E000 (0xEE 0x80 0x80) BEFORE U+10000 (0xF0 0x90 0x80 0x80),
    // whereas JS UTF-16 code-unit sorting reverses them (0xD800 < 0xE000).
    const keyBmpHigh = "\uE000.star";
    const keySupp = "\u{10000}.star";
    const utf8Bundle = buildSourceBundle(src, {
      entry: "main.star",
      files: { [keySupp]: src, [keyBmpHigh]: src },
    });
    assert.deepEqual(Object.keys(utf8Bundle.files), ["main.star", keyBmpHigh, keySupp]);
  });

  it("flushes a final SSE frame on EOF even without a trailing newline", async () => {
    const encoder = new TextEncoder();
    const payload = "event: error\ndata: eof-without-newline";
    const mockFetch = async () =>
      new Response(
        new ReadableStream({
          start(controller) {
            controller.enqueue(encoder.encode(payload));
            controller.close();
          },
        }),
        { status: 200, headers: { "Content-Type": "text/event-stream" } },
      );
    const client = new KataClient({ baseUrl: "http://127.0.0.1:8400", fetch: mockFetch });
    const frames = [];
    for await (const frame of client.streamEvents()) {
      frames.push(frame);
    }
    assert.deepEqual(frames, [{ event: "error", data: "eof-without-newline" }]);
  });

  it("matches Rust BLAKE3 SourceBundle digests byte-for-byte across multi-chunk inputs", () => {
    const source =
      EXPECTED_BUNDLE_SOURCE ??
      's = stage(id = "s", prompt = "hello")\nworkflow("demo", root = [s])\n';
    const bundle = buildSourceBundle(source, { entry: "large.star" });
    assert.equal(bundle.schema_version, 1);
    assert.equal(bundle.entry, "large.star");
    assert.equal(bundle.file_hashes["large.star"], workflowSourceHash(source));
    assert.match(bundle.digest, /^[0-9a-f]{64}$/);
    if (EXPECTED_BUNDLE_FILE_HASH) {
      assert.equal(bundle.file_hashes["large.star"], EXPECTED_BUNDLE_FILE_HASH);
    }
    if (EXPECTED_BUNDLE_DIGEST) {
      assert.equal(bundle.digest, EXPECTED_BUNDLE_DIGEST);
    }
  });
});

describe("KataClient live server E2E", { skip: !API_URL }, () => {
  const client = new KataClient({
    baseUrl: API_URL ?? "http://127.0.0.1:1",
    bearerToken: BEARER_TOKEN,
  });
  const unauthClient = new KataClient({
    baseUrl: API_URL ?? "http://127.0.0.1:1",
  });
  const forgedClient = new KataClient({
    baseUrl: API_URL ?? "http://127.0.0.1:1",
    bearerToken: "forged-not-a-valid-ed25519-token",
  });
  const operateClient = OPERATE_TOKEN
    ? new KataClient({
        baseUrl: API_URL ?? "http://127.0.0.1:1",
        bearerToken: OPERATE_TOKEN,
      })
    : null;

  it("enforces bearer auth (401) and scope (403) while keeping /health public", async () => {
    const health = await unauthClient.health();
    assert.ok(Array.isArray(health.subsystems));
    const apiEntry = health.subsystems.find(([id]) => id === "api");
    assert.ok(apiEntry, "expected api subsystem in health snapshot");
    assert.equal(apiEntry[1].state, "healthy");

    await assert.rejects(
      () => unauthClient.listExecutions(),
      (err) => err instanceof KataApiError && err.status === 401 && err.code === "unauthorized",
    );
    await assert.rejects(
      () => forgedClient.version(),
      (err) => err instanceof KataApiError && err.status === 401 && err.code === "unauthorized",
    );
    if (operateClient && DIFF_EXEC_ID) {
      await assert.rejects(
        () => operateClient.promote(DIFF_EXEC_ID),
        (err) => err instanceof KataApiError && err.status === 403 && err.code === "forbidden",
      );
    }
  });

  it("reads systemStatus, version, deploymentFacts, and listWorkers", async () => {
    const status = await client.systemStatus();
    assert.equal(status.node_id, "sdk-parity-node");

    const ver = await client.version();
    assert.equal(ver.git_sha, "deadbeef00000000000000000000000000000000");
    assert.equal(ver.git_dirty, false);
    assert.equal(ver.pkg_version, "0.0.3");

    const facts = await client.deploymentFacts();
    assert.equal(facts.schema_version, 1);
    assert.equal(facts.containment.require_contained_model_stages, true);
    assert.ok(facts.egress_allow.some((e) => e.host === "api.example.com" && e.port === 443));

    const workers = await client.listWorkers();
    assert.ok(Array.isArray(workers));
    assert.ok(workers.length >= 1);
    assert.equal(workers[0].alive, true);
  });

  it("checks valid and invalid Starlark workflows via /api/v1/ops/check", async () => {
    const validStarlark = `
work = stage(id = "work", agent = "default", prompt = "hello from ts check")
workflow("ts-check-wf", root = [work])
`;
    const checked = await client.checkWorkflow(validStarlark, { entry: "ts-check.star" });
    assert.equal(checked.passed, true);
    assert.equal(checked.name, "ts-check-wf");
    assert.equal(checked.error_count, 0);

    await assert.rejects(
      () => client.checkWorkflow("def broken(:\n", { entry: "broken.star" }),
      (err) => err instanceof KataOpRefusedError && err.operation === "check",
    );
  });

  it("reads execution record, list, cockpit /graph, /timeline, and /diff", async () => {
    assert.ok(COMPLETED_EXEC_ID, "KATA_TEST_EXECUTION_ID must be set");
    assert.ok(DIFF_EXEC_ID, "KATA_TEST_DIFF_EXECUTION_ID must be set");

    const rec = await client.getExecution(COMPLETED_EXEC_ID);
    assert.equal(rec.id, COMPLETED_EXEC_ID);
    assert.equal(rec.status, "completed");

    const listed = await client.listExecutions({ limit: 50 });
    assert.ok(listed.some((item) => item.id === COMPLETED_EXEC_ID));

    const graph = await client.executionGraph(COMPLETED_EXEC_ID);
    assert.equal(graph.execution_id, COMPLETED_EXEC_ID);
    assert.equal(graph.workflow_name, "sdk-cockpit-wf");
    assert.ok(graph.nodes.some((n) => n.id === "work" && n.state === "completed"));

    assert.ok(ESCROW_EXEC_ID, "KATA_TEST_ESCROW_EXECUTION_ID must be set");
    const escrowGraph = await client.executionGraph(ESCROW_EXEC_ID);
    assert.ok(escrowGraph.escrow, "expected live escrow summary on graph");
    assert.equal(escrowGraph.escrow.ceiling_microdollars, 500_000);
    assert.equal(escrowGraph.escrow.reserved_microdollars, 120_000);
    assert.equal(escrowGraph.escrow.remaining_microdollars, 380_000);
    assert.equal(escrowGraph.escrow.active_slices, 1);

    const timeline = await client.executionTimeline(COMPLETED_EXEC_ID);
    assert.equal(timeline.execution_id, COMPLETED_EXEC_ID);
    assert.ok(timeline.events.some((e) => e.kind === "model_call" && e.model === "claude-sonnet-4-6"));
    assert.ok(timeline.events.some((e) => e.kind === "tool_call" && e.tool_call_id === "toolu_sdk_01"));
    assert.equal(timeline.stage_logs.length, 1);
    assert.equal(timeline.stage_logs[0].source, "cas_capture");
    assert.ok(timeline.stage_logs[0].stdout_tail.includes("sdk-live-stdout-tail"));

    const boundedTimeline = await client.executionTimeline(COMPLETED_EXEC_ID, {
      stage: "work",
      maxLogBytes: 12,
      limit: 20,
    });
    assert.equal(boundedTimeline.stage_logs[0].truncated, true);
    assert.ok(boundedTimeline.stage_logs[0].stdout_tail.length <= 12);

    const diff = await client.executionDiff(DIFF_EXEC_ID);
    assert.equal(diff.available, true);
    assert.deepEqual(diff.changed_files, ["docs/notes.md", "src/lib.rs"]);
    assert.ok(diff.diff.includes("+pub fn polyglot_sdk_diff() -> bool { true }"));

    const narrowedDiff = await client.executionDiff(DIFF_EXEC_ID, { path: "src/lib.rs" });
    assert.deepEqual(narrowedDiff.changed_files, ["src/lib.rs"]);
    assert.ok(!narrowedDiff.diff.includes("SDK Diff Notes"));

    await assert.rejects(
      () => client.executionDiff(DIFF_EXEC_ID, { path: "../etc/passwd" }),
      (err) => err instanceof KataApiError && err.status === 400 && err.code === "bad_request",
    );
  });

  it("submits workflows, drives approve/reject/pause/resume/cancel, park, and promote errors", async () => {
    // 1. Plain submit -> runs through real eval-child and completes
    const plainStarlark = `
work = stage(id = "work", agent = "default", prompt = "ts sdk run")
workflow("ts-live-run", root = [work])
`;
    const submitted = await client.submitWorkflow(plainStarlark, { entry: "ts-live.star" });
    assert.equal(submitted.status, "pending");
    const done = await waitForStatus(client, submitted.id, (r) => r.status === "completed");
    assert.equal(done.workflow_name, "ts-live-run");

    // 2. Approval gate -> approve -> completes
    const gatedStarlark = `
gated = stage(id = "gated", agent = "default", prompt = "ts gated", approval = True)
workflow("ts-gated-wf", root = [gated])
`;
    const approveSub = await client.submitWorkflow(gatedStarlark, { entry: "ts-approve.star" });
    const pendingApprove = await waitForPendingApproval(client, approveSub.id);
    assert.equal(pendingApprove.stage_name, "gated");
    const approveResp = await client.approve(approveSub.id, pendingApprove.assignment_id);
    assert.equal(approveResp.status, "approved");
    const approvedRec = await waitForStatus(client, approveSub.id, (r) => r.status === "completed");
    assert.equal(approvedRec.status, "completed");

    // 3. Approval gate -> pause/resume + reject -> fails with rejection reason
    const rejectSub = await client.submitWorkflow(gatedStarlark, { entry: "ts-reject.star" });
    const pendingReject = await waitForPendingApproval(client, rejectSub.id);
    const paused = await client.pause(rejectSub.id, "ts pause check");
    assert.equal(paused.paused, true);
    const resumed = await client.resume(rejectSub.id);
    assert.equal(resumed.resumed, true);
    const rejectResp = await client.reject(
      rejectSub.id,
      pendingReject.assignment_id,
      "ts sdk rejected gate",
    );
    assert.equal(rejectResp.status, "rejected");
    const rejectedRec = await waitForStatus(client, rejectSub.id, (r) => r.status === "failed");
    assert.ok(rejectedRec.error && rejectedRec.error.includes("ts sdk rejected gate"));

    // 4. Approval gate -> cancel -> settled cancelled
    const cancelSub = await client.submitWorkflow(gatedStarlark, { entry: "ts-cancel.star" });
    await waitForPendingApproval(client, cancelSub.id);
    const cancelResp = await client.cancel(cancelSub.id, "ts sdk cancel");
    assert.equal(cancelResp.status, "stop_requested");
    assert.ok(cancelResp.main_side_settled >= 1);
    const cancelledRec = await waitForStatus(
      client,
      cancelSub.id,
      (r) => r.status === "cancelled",
    );
    assert.equal(cancelledRec.status, "cancelled");

    // 5. Park isolated candidate + verify promote 412 precondition error
    assert.ok(PARK_EXEC_ID, "KATA_TEST_TS_PARK_EXECUTION_ID must be set");
    const parked = await client.park(PARK_EXEC_ID, "ts-sdk-park");
    assert.equal(parked.status, "parked");
    assert.ok(parked.parked_ref.includes("parked/ts-sdk-park"));
    assert.ok(parked.commit_sha.length >= 8);

    assert.ok(DIFF_EXEC_ID, "KATA_TEST_DIFF_EXECUTION_ID must be set");
    await assert.rejects(
      () => client.promote(DIFF_EXEC_ID),
      (err) =>
        err instanceof KataApiError && err.status === 412 && err.code === "precondition_failed",
    );
  });

  it("streams live cockpit escrow and ledger SSE frames via streamEvents()", async () => {
    assert.ok(COMPLETED_EXEC_ID, "KATA_TEST_EXECUTION_ID must be set");

    // 1. Cockpit escrow stream delivers immediate `event: escrow` frame
    assert.ok(ESCROW_EXEC_ID, "KATA_TEST_ESCROW_EXECUTION_ID must be set");
    const escrowAbort = new AbortController();
    const escrowTimer = setTimeout(() => escrowAbort.abort(), 5_000);
    let receivedEscrow = null;
    try {
      for await (const frame of client.streamEvents({
        executionId: ESCROW_EXEC_ID,
        cockpit: true,
        signal: escrowAbort.signal,
      })) {
        if (frame.event === "escrow") {
          receivedEscrow = frame.data;
          break;
        }
      }
    } finally {
      clearTimeout(escrowTimer);
    }
    assert.ok(receivedEscrow, "expected live event: escrow SSE frame");
    assert.equal(receivedEscrow.execution_id, ESCROW_EXEC_ID);
    assert.equal(receivedEscrow.ceiling_microdollars, 500_000);
    assert.equal(receivedEscrow.reserved_microdollars, 120_000);

    // 2. Ledger replay stream delivers durable `event: ledger` frame with numeric sequence id
    const ledgerAbort = new AbortController();
    const ledgerTimer = setTimeout(() => ledgerAbort.abort(), 5_000);
    let receivedLedger = null;
    try {
      for await (const frame of client.streamEvents({
        executionId: COMPLETED_EXEC_ID,
        since: 0,
        signal: ledgerAbort.signal,
      })) {
        if (frame.event === "ledger") {
          receivedLedger = frame;
          break;
        }
      }
    } finally {
      clearTimeout(ledgerTimer);
    }
    assert.ok(receivedLedger, "expected live event: ledger SSE frame");
    assert.equal(receivedLedger.data.execution_id, COMPLETED_EXEC_ID);
    assert.equal(typeof receivedLedger.id, "number");
    assert.ok(receivedLedger.id >= 1);

    // 3. Invalid status filter surfaces structured 400 KataApiError
    await assert.rejects(async () => {
      for await (const _frame of client.streamEvents({ status: "not_a_real_status" })) {
        break;
      }
    }, (err) => err instanceof KataApiError && err.status === 400 && err.code === "bad_request");
  });

  it("compares executions side-by-side and enforces steer conflict on terminal execution", async () => {
    assert.ok(COMPLETED_EXEC_ID && DIFF_EXEC_ID, "execution IDs must be set");
    const cmp = await client.compareExecutions([COMPLETED_EXEC_ID, DIFF_EXEC_ID]);
    assert.equal(cmp.executions.length, 2);
    assert.equal(cmp.executions[0].execution_id, COMPLETED_EXEC_ID);
    assert.equal(cmp.executions[1].execution_id, DIFF_EXEC_ID);
    assert.equal(cmp.delta.baseline_execution_id, COMPLETED_EXEC_ID);

    await assert.rejects(
      () => client.steerExecution(COMPLETED_EXEC_ID, "terminal steer check"),
      (err) => err instanceof KataApiError && err.status === 409 && err.code === "conflict",
    );
  });
});
