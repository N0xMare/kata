import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { registerHooks } from "node:module";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import {
  applyCockpitSseFrame,
  buildEventsWsUrl,
  computeEscrowMeter,
  createCockpitStreamState,
  createSseBuffer,
  DEFAULT_API_URL,
  extractReadableStageOutput,
  feedSseChunk,
  formatBurnRate,
  formatRelativeTime,
  formatSandboxBadge,
  formatTokens,
  formatUsd,
  MAX_LIVE_EVENTS,
  MAX_STEERING_GUIDANCE_BYTES,
  mergeTimelineEvents,
  normalizeBearerToken,
  parseApiErrorMessage,
  parseApiTokenClaims,
  parseUnifiedDiff,
  parseWsEventMessage,
  renderComparisonTableSafe,
  renderDiffLinesSafe,
  resolveInitialConnection,
  validateHttpApiUrl,
  validateSteeringGuidance,
  type SafeDomDocument,
  type SafeDomElement,
} from "./cockpit.ts";

// Resolve extensionless relative imports (e.g. `./cockpit` inside `api.ts`) under Node's
// strip-only TypeScript runner without altering Vite's bundler tsconfig.
registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier.startsWith("./") && !specifier.endsWith(".ts") && !specifier.endsWith(".js")) {
      return nextResolve(`${specifier}.ts`, context);
    }
    return nextResolve(specifier, context);
  },
});

const { KataApiClient, KataApiError } = await import("./api.ts");

class MockElement implements SafeDomElement<MockElement> {
  readonly tag: string;
  className = "";
  textContent: string | null = null;
  readonly children: MockElement[] = [];

  constructor(tag: string) {
    this.tag = tag;
  }

  get innerHTML(): string {
    throw new Error("XSS violation: innerHTML read is forbidden");
  }

  set innerHTML(_val: string) {
    throw new Error("XSS violation: innerHTML write is forbidden");
  }

  appendChild<T extends MockElement>(child: T): T {
    this.children.push(child);
    return child;
  }
}

function makeMockDoc(): SafeDomDocument<MockElement> {
  return {
    createElement(tag: string): MockElement {
      return new MockElement(tag);
    },
  };
}

describe("unified diff parsing and zero-XSS rendering", () => {
  it("parses headers, hunks, additions, deletions, context, and line numbers", () => {
    const raw = [
      "diff --git a/src/app.ts b/src/app.ts",
      "index 1111111..2222222 100644",
      "--- a/src/app.ts",
      "+++ b/src/app.ts",
      "@@ -10,4 +10,5 @@ export function demo() {",
      " const keep = true;",
      "-const oldVal = 1;",
      "+const newVal = 2;",
      "+const extra = 3;",
      " return keep;",
      "\\ No newline at end of file",
      "",
    ].join("\r\n");

    const lines = parseUnifiedDiff(raw);
    assert.equal(lines.length, 11);
    assert.equal(lines[0].kind, "file_header");
    assert.equal(lines[4].kind, "hunk");
    assert.deepEqual(lines[5], {
      kind: "context",
      oldLine: 10,
      newLine: 10,
      text: " const keep = true;",
    });
    assert.deepEqual(lines[6], {
      kind: "del",
      oldLine: 11,
      newLine: null,
      text: "-const oldVal = 1;",
    });
    assert.deepEqual(lines[7], {
      kind: "add",
      oldLine: null,
      newLine: 11,
      text: "+const newVal = 2;",
    });
    assert.deepEqual(lines[8], {
      kind: "add",
      oldLine: null,
      newLine: 12,
      text: "+const extra = 3;",
    });
    assert.deepEqual(lines[9], {
      kind: "context",
      oldLine: 12,
      newLine: 13,
      text: " return keep;",
    });
    assert.equal(lines[10].kind, "context");
    assert.equal(lines[10].oldLine, null);
  });

  it("renders adversarial HTML/XSS payloads strictly via textContent with zero innerHTML", () => {
    const xssDiff = [
      "@@ -1,2 +1,2 @@",
      '-<img src=x onerror="alert(1)">',
      '+<script>alert("xss")</script>',
    ].join("\n");

    const parsed = parseUnifiedDiff(xssDiff);
    const doc = makeMockDoc();
    const container = new MockElement("div");

    renderDiffLinesSafe(doc, container, parsed);

    assert.equal(container.children.length, 3);
    assert.equal(container.children[0].className, "diff-line diff-hunk");
    assert.equal(container.children[1].className, "diff-line diff-del");
    assert.equal(container.children[1].children[0].textContent, "1");
    assert.equal(container.children[1].children[1].textContent, "");
    assert.equal(container.children[1].children[2].textContent, '-<img src=x onerror="alert(1)">');

    assert.equal(container.children[2].className, "diff-line diff-add");
    assert.equal(container.children[2].children[0].textContent, "");
    assert.equal(container.children[2].children[1].textContent, "1");
    assert.equal(container.children[2].children[2].textContent, '+<script>alert("xss")</script>');
  });

  it("enforces zero innerHTML / outerHTML / insertAdjacentHTML across all dashboard source files", () => {
    const srcDir = dirname(fileURLToPath(import.meta.url));
    const files = readdirSync(srcDir).filter((f) => f.endsWith(".ts") && !f.endsWith(".test.ts"));
    assert.ok(files.length >= 4, "expected dashboard source files");
    const forbidden = /\.(innerHTML|outerHTML|insertAdjacentHTML)\b|\[\s*["'](innerHTML|outerHTML|insertAdjacentHTML)["']\s*\]|document\.write\s*\(/;
    for (const file of files) {
      const contents = readFileSync(join(srcDir, file), "utf8");
      assert.doesNotMatch(contents, forbidden, `forbidden HTML sink found in ${file}`);
    }
  });
});

describe("escrow formatting and burn-rate meter", () => {
  it("formats microdollars, burn rates, and token counts cleanly", () => {
    assert.equal(formatUsd(0), "$0.0000");
    assert.equal(formatUsd(-500), "$0.0000");
    assert.equal(formatUsd(125_400), "$0.1254");
    assert.equal(formatUsd(2_500_000), "$2.5000");
    assert.equal(formatBurnRate(0), "$0.0000/min");
    assert.equal(formatBurnRate(45_000), "$0.0450/min");
    assert.equal(formatTokens(420), "420");
    assert.equal(formatTokens(12_500), "12.5k");
    assert.equal(formatTokens(1_500_000), "1.50M");
  });

  it("computes bounded escrow meter percentages, tokens, and frozen state", () => {
    const meter = computeEscrowMeter({
      execution_id: "exec-1",
      elapsed_ms: 60_000,
      ceiling_microdollars: 1_000_000,
      reserved_microdollars: 250_000,
      settled_microdollars: 350_000,
      remaining_microdollars: 400_000,
      burn_rate_microdollars_per_min: 350_000,
      active_slices: 2,
      token_ceiling: 100_000,
      tokens_reserved: 5_000,
      tokens_settled: 20_000,
      tokens_remaining: 75_000,
      frozen: true,
      frozen_reason: "scope_exhausted",
      scopes: [],
      slices: [],
    });

    assert.equal(meter.hasCeiling, true);
    assert.equal(meter.settledUsd, "$0.3500");
    assert.equal(meter.reservedUsd, "$0.2500");
    assert.equal(meter.remainingUsd, "$0.4000");
    assert.equal(meter.ceilingUsd, "$1.0000");
    assert.equal(meter.burnRateLabel, "$0.3500/min");
    assert.equal(meter.settledPct, 35);
    assert.equal(meter.reservedPct, 25);
    assert.equal(meter.usedPct, 60);
    assert.equal(meter.activeSlices, 2);
    assert.equal(meter.frozen, true);
    assert.equal(meter.frozenReason, "scope_exhausted");
    assert.equal(meter.tokenSummary, "20.0k (+5.0k res) / 100.0k tok");
  });

  it("handles unbounded ceilings, zero burn rate, and clamps overflow safely", () => {
    const unbounded = computeEscrowMeter({
      execution_id: "exec-2",
      elapsed_ms: 0,
      ceiling_microdollars: null,
      reserved_microdollars: 0,
      settled_microdollars: 0,
      remaining_microdollars: null,
      burn_rate_microdollars_per_min: 0,
      active_slices: 0,
      token_ceiling: null,
      tokens_reserved: 0,
      tokens_settled: 0,
      tokens_remaining: null,
      frozen: false,
      frozen_reason: null,
      scopes: [],
      slices: [],
    });
    assert.equal(unbounded.hasCeiling, false);
    assert.equal(unbounded.ceilingUsd, "unbounded");
    assert.equal(unbounded.remainingUsd, "—");
    assert.equal(unbounded.burnRateLabel, "idle");
    assert.equal(unbounded.tokenSummary, null);

    const overflow = computeEscrowMeter({
      execution_id: "exec-3",
      elapsed_ms: 1000,
      ceiling_microdollars: 100_000,
      reserved_microdollars: 80_000,
      settled_microdollars: 90_000,
      remaining_microdollars: 0,
      burn_rate_microdollars_per_min: 50_000,
      active_slices: 1,
      token_ceiling: null,
      tokens_reserved: 0,
      tokens_settled: 0,
      tokens_remaining: null,
      frozen: false,
      frozen_reason: null,
      scopes: [],
      slices: [],
    });
    assert.equal(overflow.settledPct, 90);
    assert.equal(overflow.reservedPct, 10);
    assert.equal(overflow.usedPct, 100);
  });
});

describe("SSE chunk parsing and cockpit state transitions", () => {
  it("parses frames split across arbitrary chunk boundaries and ignores comments", () => {
    const buf = createSseBuffer();
    const first = feedSseChunk(buf, ":keepalive\r\n\r\nid: 7\r\nevent: ledger\r\ndata: {\"a\":");
    assert.equal(first.length, 0);

    const second = feedSseChunk(
      buf,
      "1}\r\n\r\nevent: escrow\ndata: {\"execution_id\":\"e1\"}\n\n",
    );
    assert.equal(second.length, 2);
    assert.deepEqual(second[0], { id: 7, event: "ledger", data: '{"a":1}' });
    assert.deepEqual(second[1], { id: null, event: "escrow", data: '{"execution_id":"e1"}' });
  });

  it("applies escrow, progress, ledger, and progress_lagged frames cleanly and bounds ring size", () => {
    let state = createCockpitStreamState();

    // Matching escrow frame updates live escrow snapshot.
    state = applyCockpitSseFrame(
      state,
      {
        id: null,
        event: "escrow",
        data: JSON.stringify({
          execution_id: "exec-A",
          elapsed_ms: 30_000,
          ceiling_microdollars: 500_000,
          reserved_microdollars: 100_000,
          settled_microdollars: 50_000,
          remaining_microdollars: 350_000,
          burn_rate_microdollars_per_min: 100_000,
          active_slices: 1,
          token_ceiling: null,
          tokens_reserved: 0,
          tokens_settled: 0,
          tokens_remaining: null,
          frozen: false,
          frozen_reason: null,
          scopes: [],
          slices: [],
        }),
      },
      "exec-A",
    );
    assert.equal(state.escrow?.settled_microdollars, 50_000);
    assert.equal(state.escrow?.active_slices, 1);

    // Mismatched escrow frame is ignored.
    const unchanged = applyCockpitSseFrame(
      state,
      {
        id: null,
        event: "escrow",
        data: JSON.stringify({ execution_id: "exec-OTHER", settled_microdollars: 999 }),
      },
      "exec-A",
    );
    assert.equal(unchanged.escrow?.settled_microdollars, 50_000);

    // Matching progress frame appends to liveEvents and liveStagePreviews.
    state = applyCockpitSseFrame(
      state,
      {
        id: null,
        event: "progress",
        data: JSON.stringify({
          execution_id: "exec-A",
          assignment_id: "att-1",
          stage_name: "code",
          byte_offset: 128,
          preview: "running cargo test...",
          at_ms: 1700000001000,
        }),
      },
      "exec-A",
    );
    assert.equal(state.liveEvents.length, 1);
    assert.equal(state.liveEvents[0].kind, "stage_progress");
    assert.deepEqual(state.liveStagePreviews["code"], ["running cargo test..."]);

    // Matching ledger frame updates seq, sets needsRefresh, and records stage_transition.
    state = applyCockpitSseFrame(
      state,
      {
        id: 42,
        event: "ledger",
        data: JSON.stringify({
          execution_id: "exec-A",
          assignment_id: "att-1",
          stage_name: "code",
          new_status: { kind: "completed", worker_id: "w-1" },
        }),
      },
      "exec-A",
    );
    assert.equal(state.lastSeq, 42);
    assert.equal(state.needsRefresh, true);
    assert.equal(state.liveEvents.length, 2);
    assert.equal(state.liveEvents[1].kind, "stage_transition");
    assert.equal(state.liveEvents[1].detail, "worker=w-1");

    // progress_lagged toggles flag without throwing; malformed JSON is ignored safely.
    state = applyCockpitSseFrame(state, { id: null, event: "progress_lagged", data: "{}" }, "exec-A");
    assert.equal(state.progressLagged, true);

    const beforeBad = state;
    state = applyCockpitSseFrame(state, { id: null, event: "escrow", data: "{not-json" }, "exec-A");
    assert.equal(state, beforeBad);

    // Ring buffer never exceeds MAX_LIVE_EVENTS.
    for (let i = 0; i < MAX_LIVE_EVENTS + 30; i += 1) {
      state = applyCockpitSseFrame(
        state,
        {
          id: null,
          event: "progress",
          data: JSON.stringify({
            execution_id: "exec-A",
            assignment_id: "att-1",
            stage_name: "code",
            byte_offset: i,
            preview: `line ${i}`,
            at_ms: 1700000002000 + i,
          }),
        },
        "exec-A",
      );
    }
    assert.equal(state.liveEvents.length, MAX_LIVE_EVENTS);
    assert.equal(state.liveEvents[state.liveEvents.length - 1].detail, `line ${MAX_LIVE_EVENTS + 29}`);
  });

  it("merges, deduplicates, and filters durable + live timeline events", () => {
    const durable = [
      {
        seq: 1,
        at_ms: 1000,
        kind: "stage_transition",
        stage: "plan",
        attempt_id: "a1",
        state: "running",
        detail: "worker=w1",
      },
      {
        at_ms: 1100,
        kind: "tool_call",
        stage: "code",
        attempt_id: "a2",
        tool_call_id: "tc1",
        detail: "read_file src/lib.rs",
      },
      {
        at_ms: 1200,
        kind: "model_call",
        stage: "code",
        attempt_id: "a2",
        model: "mock-model",
        detail: "in=100 out=40",
      },
    ];
    const live = [
      // Duplicate of durable seq 1
      {
        seq: 1,
        at_ms: 1000,
        kind: "stage_transition",
        stage: "plan",
        attempt_id: "a1",
        state: "running",
        detail: "worker=w1",
      },
      {
        at_ms: 1300,
        kind: "stage_progress",
        stage: "code",
        attempt_id: "a2",
        detail: "compiling...",
      },
    ];

    assert.equal(mergeTimelineEvents(durable, live, "all", null).length, 4);
    assert.equal(mergeTimelineEvents(durable, live, "tools", null).length, 2);
    assert.equal(mergeTimelineEvents(durable, live, "logs", null).length, 1);
    assert.equal(mergeTimelineEvents(durable, live, "stages", null).length, 1);
    assert.equal(mergeTimelineEvents(durable, live, "all", "code").length, 3);
    assert.equal(mergeTimelineEvents(durable, live, "tools", "plan").length, 0);
  });
});

describe("first-load browser hygiene and ?api= connection security", () => {
  it("declares an inline SVG favicon in index.html so browsers never 404 on /favicon.ico", () => {
    const webRoot = dirname(dirname(fileURLToPath(import.meta.url)));
    const html = readFileSync(join(webRoot, "index.html"), "utf8");
    assert.match(html, /<link\b[^>]*rel=["']icon["'][^>]*href=["']data:image\/svg\+xml,/);
  });

  it("validateHttpApiUrl accepts only http(s) URLs without credentials, query, or hash", () => {
    assert.equal(validateHttpApiUrl("http://127.0.0.1:8400"), "http://127.0.0.1:8400");
    assert.equal(validateHttpApiUrl("https://kata.tailnet.ts.net///"), "https://kata.tailnet.ts.net");
    assert.equal(
      validateHttpApiUrl("  https://kata.example/base/  "),
      "https://kata.example/base",
    );

    for (const bad of [
      null,
      undefined,
      "",
      "   ",
      "javascript:alert(1)",
      "JAVASCRIPT:alert(1)",
      "data:text/html,<script>alert(1)</script>",
      "file:///etc/passwd",
      "ftp://example.com",
      "//attacker.example",
      "/relative/path",
      "http://user:pass@127.0.0.1:8400",
      "https://kata.example?token=leak",
      "https://kata.example#frag",
      "not a url",
    ]) {
      assert.equal(validateHttpApiUrl(bad), null, `expected ${JSON.stringify(bad)} to be rejected`);
    }
  });

  it("prevents ?api= bearer-token exfiltration and localStorage hijack for returning operators", () => {
    // (a) Crafted attacker URL when operator has saved URL + bearer token in localStorage:
    //     MUST NOT auto-connect and MUST clear token to "".
    const attacker = resolveInitialConnection({
      search: "?api=https://attacker.example",
      savedUrl: "https://kata.tailnet.ts.net",
      savedToken: "super-secret-admin-bearer",
    });
    assert.deepEqual(attacker, {
      apiUrl: "https://attacker.example",
      token: "",
      autoConnect: false,
    });

    // (b) Invalid schemes in ?api= are rejected/ignored completely and never auto-connect.
    for (const bad of [
      "?api=javascript:alert(1)",
      "?api=data:text/html,%3Cscript%3Ealert(1)%3C/script%3E",
      "?api=//attacker.example",
    ]) {
      const res = resolveInitialConnection({
        search: bad,
        savedUrl: "https://kata.tailnet.ts.net",
        savedToken: "super-secret-admin-bearer",
      });
      assert.deepEqual(res, {
        apiUrl: "https://kata.tailnet.ts.net",
        token: "",
        autoConnect: false,
      });
    }

    // (c) Normal ?api=http://127.0.0.1:8400 pre-fills only the URL safely without auto-connecting
    //     or leaking another origin's token.
    const normalQuery = resolveInitialConnection({
      search: "?api=http://127.0.0.1:8400/",
      savedUrl: "https://prod.kata.example",
      savedToken: "prod-secret-token",
    });
    assert.deepEqual(normalQuery, {
      apiUrl: "http://127.0.0.1:8400",
      token: "",
      autoConnect: false,
    });

    // (d) Returning operator with no ?api= and valid saved http(s) URL auto-connects cleanly.
    const returning = resolveInitialConnection({
      search: "",
      savedUrl: "https://kata.tailnet.ts.net/",
      savedToken: "saved-token",
    });
    assert.deepEqual(returning, {
      apiUrl: "https://kata.tailnet.ts.net",
      token: "saved-token",
      autoConnect: true,
    });

    // (e) Fresh browser (or invalid saved URL in localStorage) never auto-connects.
    const fresh = resolveInitialConnection({
      search: "",
      savedUrl: null,
      savedToken: "stale-orphan-token",
    });
    assert.deepEqual(fresh, {
      apiUrl: "http://127.0.0.1:8400",
      token: "",
      autoConnect: false,
    });
    const corruptedSaved = resolveInitialConnection({
      search: "",
      savedUrl: "javascript:alert(1)",
      savedToken: "stale-token",
    });
    assert.deepEqual(corruptedSaved, {
      apiUrl: "http://127.0.0.1:8400",
      token: "",
      autoConnect: false,
    });
  });

  it("gates startup reconnect() strictly on initialConn.autoConnect in main.ts", () => {
    const srcDir = dirname(fileURLToPath(import.meta.url));
    const mainTs = readFileSync(join(srcDir, "main.ts"), "utf8");
    assert.match(mainTs, /if\s*\(\s*initialConn\.autoConnect\s*\)\s*\{\s*reconnect\(\);/);
  });

  it("decodes principal, scope, and spend cap from v2 API tokens safely", () => {
    assert.deepEqual(parseApiTokenClaims(""), {
      principal: "local",
      scope: null,
      label: "local",
      spendCapUsd: null,
    });

    const payload = JSON.stringify({
      scope: "submitter",
      issued_for: "alice",
      spend_cap_micros: 2_500_000,
    });
    const encoded = Buffer.from(payload, "utf8")
      .toString("base64")
      .replace(/\+/g, "-")
      .replace(/\//g, "_")
      .replace(/=+$/g, "");
    assert.deepEqual(parseApiTokenClaims(encoded), {
      principal: "alice",
      scope: "submitter",
      label: "alice · submitter",
      spendCapUsd: "$2.5000",
    });

    // Malformed tokens never throw or echo raw token bytes.
    assert.deepEqual(parseApiTokenClaims("not-valid-base64!!!"), {
      principal: "token",
      scope: null,
      label: "token",
      spendCapUsd: null,
    });
  });
});

describe("durable steering guidance validation and safe A/B comparison rendering", () => {
  it("enforces exact 16 KiB, non-empty, no-NUL guidance bounds", () => {
    assert.equal(validateSteeringGuidance("prioritize unit tests"), null);
    assert.equal(validateSteeringGuidance("a".repeat(MAX_STEERING_GUIDANCE_BYTES)), null);
    assert.match(validateSteeringGuidance("") ?? "", /empty/i);
    assert.match(validateSteeringGuidance("   \n\t ") ?? "", /empty/i);
    assert.match(validateSteeringGuidance("bad\0nul") ?? "", /NUL/i);
    assert.match(
      validateSteeringGuidance("a".repeat(MAX_STEERING_GUIDANCE_BYTES + 1)) ?? "",
      /16 KiB/i,
    );
  });

  it("renders comparison tables strictly via textContent with zero innerHTML", () => {
    const doc = makeMockDoc();
    const container = new MockElement("div");
    renderComparisonTableSafe(
      doc,
      container,
      {
        executions: [
          {
            execution_id: "01TESTEXEC0000000000000001",
            workflow_name: '<img src=x onerror="alert(1)">',
            status: "completed",
            submitted_at_ms: 1000,
            started_at_ms: 1000,
            finished_at_ms: 2500,
            duration_ms: 1500,
            stage_count: 2,
            completed_stages: 2,
            failed_stages: 0,
            cost_micro_usd: 1500,
            gateway_settled_micro_usd: 1500,
            total_input_tokens: 200,
            total_output_tokens: 100,
            total_cache_read_tokens: 0,
            total_cache_write_tokens: 0,
            total_tokens: 300,
            steering_count: 1,
            stages: [],
          },
          {
            execution_id: "01TESTEXEC0000000000000002",
            workflow_name: "variant-b",
            status: "completed",
            submitted_at_ms: 1000,
            started_at_ms: 1000,
            finished_at_ms: 4000,
            duration_ms: 3000,
            stage_count: 2,
            completed_stages: 2,
            failed_stages: 0,
            cost_micro_usd: 5000,
            gateway_settled_micro_usd: 5000,
            total_input_tokens: 400,
            total_output_tokens: 200,
            total_cache_read_tokens: 0,
            total_cache_write_tokens: 0,
            total_tokens: 600,
            steering_count: 0,
            stages: [],
          },
        ],
        delta: {
          baseline_execution_id: "01TESTEXEC0000000000000001",
          fastest_execution_id: "01TESTEXEC0000000000000001",
          slowest_execution_id: "01TESTEXEC0000000000000002",
          duration_spread_ms: 1500,
          lowest_cost_execution_id: "01TESTEXEC0000000000000001",
          highest_cost_execution_id: "01TESTEXEC0000000000000002",
          cost_spread_micro_usd: 3500,
          token_spread: 300,
          all_same_status: true,
          differing_output_stages: [],
          output_diffs: [],
        },
      },
      (ms) => (ms != null ? `${ms}ms` : "—"),
    );

    assert.equal(container.children.length, 1);
    const table = container.children[0];
    assert.equal(table.className, "compare-table");
    const tbody = table.children[1];
    assert.equal(tbody.children.length, 2);
    assert.equal(
      tbody.children[0].children[0].textContent,
      '<img src=x onerror="alert(1)"> (01TESTEXEC…)',
    );
    assert.equal(tbody.children[0].children[4].textContent, "$0.0015");
    assert.equal(tbody.children[1].children[5].textContent, "600");
  });
});

describe("connect flow hygiene: token normalization, same-origin default, error parsing, and WS/SSE streaming", () => {
  it("normalizeBearerToken trims whitespace/newlines and strips accidental Bearer prefixes", () => {
    assert.equal(normalizeBearerToken(""), "");
    assert.equal(normalizeBearerToken("   \r\n\t  "), "");
    assert.equal(normalizeBearerToken(null), "");
    assert.equal(normalizeBearerToken(undefined), "");
    assert.equal(normalizeBearerToken("  tok_abc123 \n"), "tok_abc123");
    assert.equal(normalizeBearerToken("Bearer tok_abc123"), "tok_abc123");
    assert.equal(normalizeBearerToken("  bearer   tok_abc123\r\n"), "tok_abc123");
    assert.equal(normalizeBearerToken("BEARER Bearer   tok_abc123  "), "tok_abc123");
    assert.equal(normalizeBearerToken("Bearer\ntok_part1\r\ntok_part2\n"), "tok_part1tok_part2");
    assert.equal(normalizeBearerToken("plain-token.xyz"), "plain-token.xyz");

    // parseApiTokenClaims also normalizes leading Bearer + whitespace safely.
    const payload = JSON.stringify({ scope: "admin", issued_for: "bob" });
    const encoded = Buffer.from(payload, "utf8")
      .toString("base64")
      .replace(/\+/g, "-")
      .replace(/\//g, "_")
      .replace(/=+$/g, "");
    assert.equal(parseApiTokenClaims(`  Bearer ${encoded}\n`).label, "bob · admin");
  });

  it("resolveInitialConnection defaults to window.location.origin on http(s) when defaultUrl is omitted", () => {
    // Explicit locationOrigin (same-origin embedded/edge deployment)
    const embedded = resolveInitialConnection({
      search: "",
      savedUrl: null,
      savedToken: null,
      locationOrigin: "https://control.kata.workers.dev",
    });
    assert.deepEqual(embedded, {
      apiUrl: "https://control.kata.workers.dev",
      token: "",
      autoConnect: false,
    });

    // Global window.location fallback on https: and http:, ignored on file:
    const prevWindow = (globalThis as { window?: unknown }).window;
    try {
      (globalThis as { window?: unknown }).window = {
        location: { protocol: "https:", origin: "https://cockpit.example.com" },
      };
      assert.deepEqual(
        resolveInitialConnection({ search: "", savedUrl: null, savedToken: null }),
        { apiUrl: "https://cockpit.example.com", token: "", autoConnect: false },
      );

      // Explicit defaultUrl still takes precedence over window.location.origin
      assert.deepEqual(
        resolveInitialConnection({
          search: "",
          savedUrl: null,
          savedToken: null,
          defaultUrl: "http://127.0.0.1:9000",
        }),
        { apiUrl: "http://127.0.0.1:9000", token: "", autoConnect: false },
      );

      // Non-http(s) protocol falls back to DEFAULT_API_URL
      (globalThis as { window?: unknown }).window = {
        location: { protocol: "file:", origin: "null" },
      };
      assert.deepEqual(
        resolveInitialConnection({ search: "", savedUrl: null, savedToken: null }),
        { apiUrl: DEFAULT_API_URL, token: "", autoConnect: false },
      );
    } finally {
      if (prevWindow === undefined) {
        delete (globalThis as { window?: unknown }).window;
      } else {
        (globalThis as { window?: unknown }).window = prevWindow;
      }
    }

    // Returning operator saved token is normalized automatically
    const saved = resolveInitialConnection({
      search: "",
      savedUrl: "https://kata.example",
      savedToken: "  Bearer saved_tok_123\n",
    });
    assert.deepEqual(saved, {
      apiUrl: "https://kata.example",
      token: "saved_tok_123",
      autoConnect: true,
    });
  });

  it("parseApiErrorMessage cleanly formats both {error,reason} and {code,message} JSON errors", () => {
    assert.equal(
      parseApiErrorMessage(
        401,
        "Unauthorized",
        JSON.stringify({ error: "unauthorized", reason: "token expired" }),
      ),
      "HTTP 401: unauthorized: token expired",
    );
    assert.equal(
      parseApiErrorMessage(
        403,
        "Forbidden",
        JSON.stringify({ code: "scope_denied", message: "operator scope required" }),
      ),
      "HTTP 403: scope_denied: operator scope required",
    );
    assert.equal(
      parseApiErrorMessage(400, "Bad Request", JSON.stringify({ error: "invalid_payload" })),
      "HTTP 400: invalid_payload",
    );
    assert.equal(
      parseApiErrorMessage(500, "Internal Server Error", JSON.stringify({ message: "boom" })),
      "HTTP 500: boom",
    );
    assert.equal(
      parseApiErrorMessage(502, "Bad Gateway", "upstream unavailable"),
      "HTTP 502: upstream unavailable",
    );
    assert.equal(parseApiErrorMessage(503, "Service Unavailable", ""), "HTTP 503: Service Unavailable");
  });

  it("builds token-free WS event URLs, parses WS event frames, and sends auth frame or falls back to SSE", async () => {
    assert.equal(
      buildEventsWsUrl("https://kata.example/sub/"),
      "wss://kata.example/sub/api/v1/events/ws",
    );
    assert.equal(
      buildEventsWsUrl("http://127.0.0.1:8400"),
      "ws://127.0.0.1:8400/api/v1/events/ws",
    );

    assert.equal(parseWsEventMessage(JSON.stringify({ type: "auth_ok" })), null);
    assert.equal(parseWsEventMessage(JSON.stringify({ type: "pong" })), null);
    assert.equal(parseWsEventMessage("not-json"), null);
    assert.deepEqual(
      parseWsEventMessage(
        JSON.stringify({
          type: "event",
          event: "ledger",
          id: 9,
          data: { execution_id: "e1", stage_name: "code" },
        }),
      ),
      { id: 9, event: "ledger", data: '{"execution_id":"e1","stage_name":"code"}' },
    );

    // 1. ControlDO WebSocket path: sends auth frame (never puts token in URL) and delivers frames.
    const prevWs = globalThis.WebSocket;
    const prevFetch = globalThis.fetch;
    try {
      const wsSent: string[] = [];
      const wsUrls: string[] = [];
      class FakeOpenWs {
        private listeners = new Map<string, Array<(ev: unknown) => void>>();
        constructor(url: string) {
          wsUrls.push(url);
          queueMicrotask(() => {
            this.emit("open", {});
            queueMicrotask(() => {
              this.emit("message", {
                data: JSON.stringify({
                  type: "event",
                  event: "transition",
                  id: 12,
                  data: { execution_id: "exec-ws", seq: 12, to_status: "running" },
                }),
              });
            });
          });
        }
        addEventListener(type: string, cb: (ev: unknown) => void) {
          const list = this.listeners.get(type) ?? [];
          list.push(cb);
          this.listeners.set(type, list);
        }
        send(data: string) {
          wsSent.push(data);
        }
        close() {
          this.emit("close", { code: 1000, reason: "" });
        }
        private emit(type: string, ev: unknown) {
          for (const cb of this.listeners.get(type) ?? []) cb(ev);
        }
      }
      (globalThis as { WebSocket?: unknown }).WebSocket = FakeOpenWs;

      const client = new KataApiClient({
        apiUrl: "https://edge.kata.example",
        token: "  Bearer secret_tok_99\n",
      });
      const frames: Array<{ id: number | null; event: string; data: string }> = [];
      const transports: string[] = [];
      const stop = client.subscribeCockpitEvents(
        "exec-ws",
        (f) => frames.push(f),
        () => {},
        { since: 5, onTransport: (t) => transports.push(t) },
      );

      await new Promise((r) => setTimeout(r, 20));
      stop();

      assert.deepEqual(wsUrls, ["wss://edge.kata.example/api/v1/events/ws"]);
      assert.equal(wsUrls[0].includes("secret_tok_99"), false);
      assert.deepEqual(JSON.parse(wsSent[0]), {
        type: "auth",
        token: "secret_tok_99",
        execution_id: "exec-ws",
        since: 5,
      });
      assert.deepEqual(transports, ["ws"]);
      assert.equal(frames.length, 1);
      assert.equal(frames[0].event, "transition");
      assert.equal(frames[0].id, 12);

      // 2. Native kata-control fallback: WS fails before open -> falls back to SSE immediately.
      class FakeFailWs {
        private listeners = new Map<string, Array<(ev: unknown) => void>>();
        constructor(_url: string) {
          queueMicrotask(() => {
            for (const cb of this.listeners.get("error") ?? []) cb({});
            for (const cb of this.listeners.get("close") ?? []) cb({ code: 1006, reason: "" });
          });
        }
        addEventListener(type: string, cb: (ev: unknown) => void) {
          const list = this.listeners.get(type) ?? [];
          list.push(cb);
          this.listeners.set(type, list);
        }
        send() {}
        close() {}
      }
      (globalThis as { WebSocket?: unknown }).WebSocket = FakeFailWs;

      const fetchHeaders: Array<Record<string, string>> = [];
      (globalThis as { fetch?: unknown }).fetch = async (
        _url: string,
        init?: { headers?: Record<string, string> },
      ) => {
        fetchHeaders.push(init?.headers ?? {});
        const encoder = new TextEncoder();
        let sent = false;
        return {
          ok: true,
          status: 200,
          statusText: "OK",
          body: {
            getReader() {
              return {
                async read() {
                  if (!sent) {
                    sent = true;
                    return {
                      done: false,
                      value: encoder.encode(
                        'id: 3\nevent: ledger\ndata: {"execution_id":"exec-sse"}\n\n',
                      ),
                    };
                  }
                  return new Promise(() => {});
                },
              };
            },
          },
        };
      };

      const sseClient = new KataApiClient({
        apiUrl: "http://127.0.0.1:8400",
        token: "bearer  tok_sse_1\r\n",
      });
      const sseFrames: Array<{ id: number | null; event: string; data: string }> = [];
      const sseTransports: string[] = [];
      const stopSse = sseClient.subscribeCockpitEvents(
        "exec-sse",
        (f) => sseFrames.push(f),
        () => {},
        { onTransport: (t) => sseTransports.push(t) },
      );

      await new Promise((r) => setTimeout(r, 30));
      stopSse();

      assert.deepEqual(sseTransports, ["sse"]);
      assert.equal(fetchHeaders[0]?.Authorization, "Bearer tok_sse_1");
      assert.equal(sseFrames.length, 1);
      assert.equal(sseFrames[0].event, "ledger");
      assert.equal(sseFrames[0].id, 3);

      // 3. Native health snapshot (`{ last_updated_millis, subsystems }`) routes directly to SSE
      //    without attempting a failing WS upgrade.
      let wsAttemptedForNative = false;
      (globalThis as { WebSocket?: unknown }).WebSocket = class {
        constructor() {
          wsAttemptedForNative = true;
        }
      };
      (globalThis as { fetch?: unknown }).fetch = async (url: string) => {
        if (url.endsWith("/api/v1/health")) {
          return {
            ok: true,
            status: 200,
            statusText: "OK",
            json: async () => ({ last_updated_millis: 1, subsystems: [] }),
          };
        }
        return {
          ok: true,
          status: 200,
          statusText: "OK",
          body: {
            getReader() {
              return { read: () => new Promise(() => {}) };
            },
          },
        };
      };
      const nativeClient = new KataApiClient({ apiUrl: "http://127.0.0.1:8400", token: "tok" });
      await nativeClient.health();
      const nativeTransports: string[] = [];
      const stopNative = nativeClient.subscribeCockpitEvents(
        null,
        () => {},
        () => {},
        { onTransport: (t) => nativeTransports.push(t) },
      );
      await new Promise((r) => setTimeout(r, 20));
      stopNative();
      assert.equal(wsAttemptedForNative, false);
      assert.deepEqual(nativeTransports, ["sse"]);

      // 4. KataApiError exposes HTTP status + parsed {code,message}.
      (globalThis as { fetch?: unknown }).fetch = async () => ({
        ok: false,
        status: 401,
        statusText: "Unauthorized",
        text: async () => JSON.stringify({ code: "unauthorized", message: "invalid bearer token" }),
      });
      await assert.rejects(
        () => sseClient.listExecutions(),
        (err: unknown) =>
          err instanceof KataApiError &&
          err.status === 401 &&
          err.message === "HTTP 401: unauthorized: invalid bearer token",
      );
    } finally {
      (globalThis as { WebSocket?: unknown }).WebSocket = prevWs;
      (globalThis as { fetch?: unknown }).fetch = prevFetch;
    }
  });
});

describe("readable stage output unwrapping and compact display helpers", () => {
  it("unwraps structured Kata agent/shell receipt envelopes into clean output + model + tokens", () => {
    const raw = JSON.stringify({
      agent: {
        adapter: "nanocode_anthropic",
        model_reported: "claude-sonnet-5-5",
        usage: { input: 4, cache_write: 8617, cache_read: 0, output: 22 },
      },
      content: '{"ok": true, "env": "prod-stack-b"}',
      parsed: { env: "prod-stack-b", ok: true },
      raw_output: '{"ok": true, "env": "prod-stack-b"}',
      exit_code: 0,
      ok: true,
    });
    const out = extractReadableStageOutput(raw);
    assert.equal(out.isStructuredEnvelope, true);
    assert.equal(out.model, "claude-sonnet-5-5");
    assert.equal(out.tokensLabel, "8.6k in · 22 out");
    assert.ok(out.primary.includes('"env": "prod-stack-b"'));
    assert.ok(!out.primary.includes("nanocode_anthropic"), "clean view hides internal envelope metadata");
    assert.ok(out.raw.includes("nanocode_anthropic"), "raw view preserves full JSON");

    const plain = extractReadableStageOutput("hello stdout");
    assert.equal(plain.isStructuredEnvelope, false);
    assert.equal(plain.primary, "hello stdout");
    assert.equal(plain.model, null);
  });

  it("formats relative timestamps and sandbox isolation badges cleanly", () => {
    const now = 1_700_000_000_000;
    assert.equal(formatRelativeTime(now - 3_000, now), "just now");
    assert.equal(formatRelativeTime(now - 42_000, now), "42s ago");
    assert.equal(formatRelativeTime(now - 5 * 60_000, now), "5m ago");
    assert.equal(formatRelativeTime(now - 3 * 3600_000, now), "3h ago");
    assert.equal(formatSandboxBadge("micro_vm"), "MicroVM");
    assert.equal(formatSandboxBadge("oci"), "OCI");
    assert.equal(formatSandboxBadge(null), null);
  });
});
