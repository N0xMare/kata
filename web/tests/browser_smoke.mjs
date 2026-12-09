#!/usr/bin/env node
/**
 * Zero-dependency real headless Chromium E2E smoke for `web/dist/` against a
 * real ephemeral `kata-control serve` + `kata-effects` stack.
 *
 * Drives the built production cockpit via Chrome DevTools Protocol (CDP) over
 * Node's built-in WebSocket client:
 *   1. Clean first load with zero console errors, zero page exceptions, and
 *      zero 404/CORS network failures.
 *   2. Real Ed25519 `signed_token` bearer authentication (`kata api-token mint`)
 *      across opt-in CORS (`KATA_CORS_ORIGIN`).
 *   3. Live execution list, SVG DAG rendering, and persistent SSE connection.
 *   4. Switching across `Timeline & Logs`, `Candidate Diff`, and `Escrow` tabs
 *      with real API/effects/escrow DOM content verified.
 *   5. Mutating operator actions (`Park` verified independently via `git show-ref`,
 *      plus `Pause` -> `Stop` cancellation) with live UI refresh.
 *
 * Usage:
 *   node web/tests/browser_smoke.mjs
 *
 * Environment overrides:
 *   KATA_CHROME_BIN   Chromium binary (defaults to `chromium` on PATH, or
 *                     invokes `nix shell nixpkgs#chromium -c chromium`).
 *   KATA_TARGET_DIR   Cargo target profile dir (defaults to `<repo>/target/debug`).
 */

import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(SCRIPT_DIR, "../..");
const TARGET_DIR = process.env.KATA_TARGET_DIR || path.join(REPO_ROOT, "target/debug");
const CONTROL_BIN = path.join(TARGET_DIR, "kata-control");
const EFFECTS_BIN = path.join(TARGET_DIR, "kata-effects");
const CLI_BIN = path.join(TARGET_DIR, "kata");
const DIST_DIR = fs.existsSync(path.join(REPO_ROOT, "web/dist/index.html"))
  ? path.join(REPO_ROOT, "web/dist")
  : path.join(REPO_ROOT, "crates/api/web-dist");

const { buildSourceBundle } = await import(path.join(REPO_ROOT, "sdk/typescript/src/bundle.ts"));

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
  ".json": "application/json; charset=utf-8",
  ".ico": "image/x-icon",
};

function freePort() {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.listen(0, "127.0.0.1", () => {
      const p = s.address().port;
      s.close(() => resolve(p));
    });
    s.on("error", reject);
  });
}

function waitStderrLine(child, prefix, label, timeoutMs = 45000) {
  return new Promise((resolve, reject) => {
    let buf = "";
    let all = "";
    const timer = setTimeout(
      () => reject(new Error(`${label} timed out waiting for ${prefix}; stderr:\n${all}`)),
      timeoutMs,
    );
    const onData = (chunk) => {
      const s = chunk.toString("utf8");
      buf += s;
      all += s;
      let idx;
      while ((idx = buf.indexOf("\n")) !== -1) {
        const line = buf.slice(0, idx).trim();
        buf = buf.slice(idx + 1);
        if (line.startsWith(prefix)) {
          clearTimeout(timer);
          resolve(line.slice(prefix.length).trim());
          return;
        }
      }
    };
    child.stderr.on("data", onData);
    child.on("exit", (code) => {
      clearTimeout(timer);
      reject(new Error(`${label} exited (${code}) before ${prefix}; stderr:\n${all}`));
    });
  });
}

function ulidToBytesHex(ulidStr) {
  const ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
  let v = 0n;
  for (const ch of ulidStr.toUpperCase()) {
    const idx = ALPHABET.indexOf(ch);
    if (idx < 0) throw new Error(`bad ulid char: ${ch}`);
    v = (v << 5n) | BigInt(idx);
  }
  return v.toString(16).padStart(32, "0");
}

function resolveChromiumSpawn(cdpPort, profileDir) {
  const args = [
    "--headless=new",
    "--disable-gpu",
    "--no-sandbox",
    "--disable-dev-shm-usage",
    `--remote-debugging-port=${cdpPort}`,
    `--user-data-dir=${profileDir}`,
    "about:blank",
  ];
  if (process.env.KATA_CHROME_BIN) {
    return [process.env.KATA_CHROME_BIN, args];
  }
  try {
    const bin = execFileSync("which", ["chromium"], { stdio: ["ignore", "pipe", "ignore"] })
      .toString()
      .trim();
    if (bin) return [bin, args];
  } catch {
    // Fall back to Nix-provided chromium.
  }
  return ["nix", ["shell", "nixpkgs#chromium", "-c", "chromium", ...args]];
}

class CdpClient {
  constructor(wsUrl) {
    this.wsUrl = wsUrl;
    this.nextId = 1;
    this.pending = new Map();
    this.listeners = new Map();
  }
  async connect() {
    await new Promise((resolve, reject) => {
      this.ws = new WebSocket(this.wsUrl);
      this.ws.addEventListener("open", () => resolve());
      this.ws.addEventListener("error", (e) => reject(e));
      this.ws.addEventListener("message", (ev) => {
        const msg = JSON.parse(String(ev.data));
        if (msg.id) {
          const p = this.pending.get(msg.id);
          if (p) {
            this.pending.delete(msg.id);
            if (msg.error) p.reject(new Error(`CDP ${msg.error.code}: ${msg.error.message}`));
            else p.resolve(msg.result);
          }
        } else if (msg.method) {
          for (const cb of this.listeners.get(msg.method) || []) cb(msg.params);
        }
      });
    });
  }
  on(method, cb) {
    if (!this.listeners.has(method)) this.listeners.set(method, []);
    this.listeners.get(method).push(cb);
  }
  send(method, params = {}) {
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }
  async evalJs(expression) {
    const res = await this.send("Runtime.evaluate", {
      expression,
      returnByValue: true,
      awaitPromise: true,
    });
    if (res.exceptionDetails) {
      throw new Error(`Page eval exception: ${JSON.stringify(res.exceptionDetails)}`);
    }
    return res.result?.value;
  }
  async waitFor(expression, label, timeoutMs = 45000) {
    const start = Date.now();
    while (Date.now() - start < timeoutMs) {
      const val = await this.evalJs(expression);
      if (val) return val;
      await new Promise((r) => setTimeout(r, 150));
    }
    const diag = await this.evalJs(`(() => ({
      controlBar: document.querySelector('.control-bar')?.textContent,
      toast: document.querySelector('.toast-host')?.textContent,
      error: document.querySelector('.error-banner')?.textContent,
      sse: document.querySelector('.brand .run-meta')?.textContent,
    }))()`).catch(() => null);
    throw new Error(`Timed out waiting for: ${label}; dom=${JSON.stringify(diag)}`);
  }
  close() {
    try {
      this.ws?.close();
    } catch {
      // ignore close errors during teardown
    }
  }
}

for (const bin of [CONTROL_BIN, EFFECTS_BIN, CLI_BIN]) {
  assert.ok(fs.existsSync(bin), `missing required binary: ${bin} (build first)`);
}
assert.ok(
  fs.existsSync(path.join(DIST_DIR, "index.html")),
  `missing built cockpit bundle at ${DIST_DIR} (run \`just web-dist-build\`)`,
);

const tmpBase =
  process.env.KATA_SMOKE_TMPDIR || (fs.existsSync("/dev/shm") ? "/dev/shm" : os.tmpdir());
const tmpDir = fs.mkdtempSync(path.join(tmpBase, "kata-lm-web-"));
const procs = [];
let staticServer = null;
let cdp = null;

try {
  // 1. Initialize isolated colocated git repo.
  const repoDir = path.join(tmpDir, "repo");
  fs.mkdirSync(path.join(repoDir, "src"), { recursive: true });
  const gitEnv = {
    ...process.env,
    GIT_AUTHOR_NAME: "Kata Smoke",
    GIT_AUTHOR_EMAIL: "kata-smoke@localhost",
    GIT_COMMITTER_NAME: "Kata Smoke",
    GIT_COMMITTER_EMAIL: "kata-smoke@localhost",
  };
  execFileSync("git", ["init", "-q", "-b", "main"], { cwd: repoDir, env: gitEnv });
  fs.writeFileSync(path.join(repoDir, "src/lib.rs"), "pub fn base() -> i32 {\n    1\n}\n");
  execFileSync("git", ["add", "-A"], { cwd: repoDir, env: gitEnv });
  execFileSync("git", ["commit", "-q", "-m", "initial base commit"], { cwd: repoDir, env: gitEnv });
  const baseSha = execFileSync("git", ["rev-parse", "main"], { cwd: repoDir }).toString().trim();

  // 2. Generate control-plane Ed25519 identity + mint real signed admin bearer token.
  const keyDir = path.join(tmpDir, "keys");
  fs.mkdirSync(keyDir, { recursive: true, mode: 0o700 });
  const controlPubHex = execFileSync(CONTROL_BIN, ["keygen", "--out-dir", keyDir])
    .toString()
    .trim();
  const controlKeyFile = path.join(keyDir, "control.ed25519.key");
  const controlPubFile = path.join(keyDir, "control.ed25519.pub");
  const bearerToken = execFileSync(CLI_BIN, [
    "api-token",
    "mint",
    "--scope",
    "admin",
    "--signing-key-file",
    controlKeyFile,
    "--issued-for",
    "cockpit-browser-smoke",
    "--expires-in",
    "1h",
  ])
    .toString()
    .trim()
    .split("\n")
    .pop()
    .trim();

  // 3. Start isolated `kata-effects`.
  const effectsSock = path.join(tmpDir, "kata-effects.sock");
  const effectsProc = spawn(
    EFFECTS_BIN,
    ["--repo", repoDir, "--socket", effectsSock, "--control-pubkey", controlPubHex],
    { stdio: ["ignore", "pipe", "pipe"] },
  );
  procs.push(effectsProc);
  await waitStderrLine(effectsProc, "KATA_EFFECTS_LISTENING=", "kata-effects");

  // 4. Start static HTTP server serving freshly built `web/dist/`.
  const uiPort = await freePort();
  const uiOrigin = `http://127.0.0.1:${uiPort}`;
  staticServer = http.createServer((req, res) => {
    const reqPath = (req.url || "/").split("?")[0];
    const rel = reqPath === "/" ? "index.html" : reqPath.replace(/^\/+/, "");
    const full = path.join(DIST_DIR, rel);
    if (!full.startsWith(DIST_DIR) || !fs.existsSync(full) || fs.statSync(full).isDirectory()) {
      res.writeHead(404, { "Content-Type": "text/plain" });
      res.end("Not Found");
      return;
    }
    const ext = path.extname(full);
    res.writeHead(200, { "Content-Type": MIME[ext] || "application/octet-stream" });
    fs.createReadStream(full).pipe(res);
  });
  await new Promise((r) => staticServer.listen(uiPort, "127.0.0.1", r));

  // 5. Boot real `kata-control serve` with Ed25519 bearer auth + opt-in CORS.
  const dataDir = path.join(tmpDir, "control-data");
  const idDir = path.join(tmpDir, "control-identity");
  fs.mkdirSync(dataDir, { recursive: true, mode: 0o700 });
  fs.mkdirSync(idDir, { recursive: true, mode: 0o700 });
  const cfgPath = path.join(tmpDir, "kata.toml");
  fs.writeFileSync(
    cfgPath,
    `[node]
id = "cockpit-e2e-control"
data_dir = ${JSON.stringify(dataDir)}
identity_dir = ${JSON.stringify(idDir)}

[workers]
dispatch_deadline_ms = 5000
heartbeat_interval_ms = 200
heartbeat_grace_ms = 10000
max_workers = 4

[api]
bind = "127.0.0.1:0"

[api.auth]
type = "signed_token"
verifying_key_file = ${JSON.stringify(controlPubFile)}
`,
  );

  const spawnControl = async (corsOrigin = uiOrigin) => {
    const env = { ...process.env };
    if (corsOrigin) {
      env.KATA_CORS_ORIGIN = corsOrigin;
    } else {
      delete env.KATA_CORS_ORIGIN;
    }
    const p = spawn(
      CONTROL_BIN,
      [
        "serve",
        "--config",
        cfgPath,
        "--identity-dir",
        idDir,
        "--control-key-file",
        controlKeyFile,
        "--effects-socket",
        effectsSock,
      ],
      {
        env,
        stdio: ["ignore", "pipe", "pipe"],
      },
    );
    procs.push(p);
    const addr = await waitStderrLine(p, "KATA_CONTROL_LISTENING=", "kata-control");
    return { proc: p, url: `http://${addr}` };
  };

  let ctrl = await spawnControl();
  const unauthRes = await fetch(`${ctrl.url}/api/v1/executions`);
  assert.equal(unauthRes.status, 401, "unauthenticated API access must be refused");

  // 6. Submit isolated candidate execution and record a real workspace diff + escrow state.
  const candStarlark = `
prep = memory_snapshot(id = "prep", kind = "", status = "")
verify = memory_snapshot(id = "verify", kind = "", status = "", depends_on = [prep])
workflow(
    "cockpit-candidate-wf",
    root = [prep],
    worktree_isolated = True,
    cost_budget = cost_budget(mode = "warn", limit_usd = 0.50),
    bounds = [token_bound(100000)],
)
`;
  const candBundle = buildSourceBundle(candStarlark, { entry: "candidate.star" });
  const submitCand = await fetch(`${ctrl.url}/api/v1/executions`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${bearerToken}` },
    body: JSON.stringify({ source_bundle: candBundle }),
  });
  assert.equal(submitCand.status, 202);
  const submitCandJson = await submitCand.json();
  const candExecId = submitCandJson.execution_id || submitCandJson.id;

  let candStatus = "";
  for (let i = 0; i < 80; i++) {
    const j = await (
      await fetch(`${ctrl.url}/api/v1/executions/${candExecId}`, {
        headers: { Authorization: `Bearer ${bearerToken}` },
      })
    ).json();
    candStatus = j.status;
    if (candStatus === "completed") break;
    await new Promise((r) => setTimeout(r, 150));
  }
  assert.equal(candStatus, "completed");

  const wsDir = path.join(repoDir, "agents", candExecId);
  assert.ok(fs.existsSync(wsDir), `expected isolated workspace at ${wsDir}`);
  fs.writeFileSync(
    path.join(wsDir, "src/lib.rs"),
    "pub fn base() -> i32 {\n    1\n}\n\npub fn cockpit_verified() -> bool {\n    true\n}\n",
  );
  fs.mkdirSync(path.join(wsDir, "docs"), { recursive: true });
  fs.writeFileSync(
    path.join(wsDir, "docs/cockpit_proof.md"),
    "# Live Cockpit Diff Proof\n\nRendered via headless Chromium.\n",
  );
  execFileSync("jj", ["commit", "-m", "candidate cockpit edit"], {
    cwd: wsDir,
    env: gitEnv,
    stdio: "ignore",
  });
  const candSha = execFileSync("jj", ["log", "-r", "@-", "--no-graph", "-T", "commit_id"], {
    cwd: wsDir,
  })
    .toString()
    .trim();

  // Record work_tree head & escrow slice on disk, then restart kata-control cleanly.
  ctrl.proc.kill("SIGTERM");
  await new Promise((r) => setTimeout(r, 500));

  const execHex = ulidToBytesHex(candExecId);
  const opDb = path.join(dataDir, "operational.db");
  const nowMs = Date.now();
  execFileSync("python3", [
    "-c",
    `
import sqlite3, hashlib

exec_id = bytes.fromhex(${JSON.stringify(execHex)})
op = sqlite3.connect(${JSON.stringify(opDb)})
row = op.execute("SELECT attempt_id FROM attempts WHERE execution_id = ? AND stage_id = 'prep' LIMIT 1", (exec_id,)).fetchone()
assert row is not None
attempt_id = row[0]

empty_oid = hashlib.sha256(b"").digest()
op.execute("INSERT OR IGNORE INTO artifacts (artifact_id, object_id, size_bytes, privacy, kind, created_at_ms) VALUES (?, ?, 0, 'public', 'tree', ?)", (empty_oid, empty_oid, ${nowMs}))
op.execute("""
INSERT OR REPLACE INTO execution_work_tree_heads
(execution_id, branch, base_commit, work_tree_artifact_id, candidate_commit_id, committed_commit_id, head_seq, join_stage, forked_from, fork_base_artifact_id, recorded_at_ms)
VALUES (?, '', ?, ?, ?, ?, 1, '', '', NULL, ?)
""", (exec_id, ${JSON.stringify(baseSha)}, empty_oid, ${JSON.stringify(candSha)}, ${JSON.stringify(candSha)}, ${nowMs}))

scope_id = "exec:" + ${JSON.stringify(candExecId)}
op.execute("""
INSERT OR REPLACE INTO gateway_budget_scopes
(execution_id, scope_id, token_limit, tokens_escrowed, tokens_spent, cost_limit_micros, cost_escrowed_micros, cost_spent_micros, frozen_reason, frozen_at_ms, created_at_ms)
VALUES (?, ?, 100000, 12000, 8400, 500000, 80000, 42500, NULL, NULL, ?)
""", (exec_id, scope_id, ${nowMs}))

op.execute("""
INSERT OR REPLACE INTO gateway_slices
(slice_id, execution_id, attempt_id, node_id, node_public_key_hex, node_incarnation, gateway_generation, protocol, login_mode, status, grant_tokens, grant_cost_micros, spent_tokens, spent_cost_micros, has_unknown_usage, refill_count, deadline_unix_ms, created_at_ms, closed_at_ms)
VALUES ('slice-cockpit-01', ?, ?, 'worker-smoke', ?, 1, 1, 'anthropic_messages', 'api_key', 'closed', 20000, 120000, 8400, 42500, 0, 1, ?, ?, ?)
""", (exec_id, attempt_id, "00"*32, ${nowMs + 3600000}, ${nowMs}, ${nowMs + 500}))
op.commit()
`,
  ]);

  ctrl = await spawnControl();

  // 7. Submit live running 3-stage DAG (`init` -> `hold` -> `finish`) for Pause/Stop mutations.
  const liveStarlark = `
init = memory_snapshot(id = "init", kind = "", status = "")
hold = sleep(id = "hold", for_ms = 600000, depends_on = [init])
finish = memory_snapshot(id = "finish", kind = "", status = "", depends_on = [hold])
workflow(
    "cockpit-live-dag",
    root = [init],
    cost_budget = cost_budget(mode = "warn", limit_usd = 1.00),
)
`;
  const liveBundle = buildSourceBundle(liveStarlark, { entry: "live.star" });
  const submitLive = await fetch(`${ctrl.url}/api/v1/executions`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${bearerToken}` },
    body: JSON.stringify({ source_bundle: liveBundle }),
  });
  assert.equal(submitLive.status, 202);

  // 8. Spawn headless Chromium and attach via CDP WebSocket.
  const cdpPort = await freePort();
  const chromeProfile = path.join(tmpDir, "chrome-profile");
  fs.mkdirSync(chromeProfile, { recursive: true });
  const [chromeCmd, chromeArgs] = resolveChromiumSpawn(cdpPort, chromeProfile);
  const chromeProc = spawn(chromeCmd, chromeArgs, {
    detached: true,
    stdio: ["ignore", "pipe", "pipe"],
  });
  procs.push(chromeProc);

  let wsUrl = null;
  for (let i = 0; i < 80; i++) {
    try {
      const targets = await (await fetch(`http://127.0.0.1:${cdpPort}/json`)).json();
      const page = targets.find((t) => t.type === "page" && t.webSocketDebuggerUrl);
      if (page) {
        wsUrl = page.webSocketDebuggerUrl;
        break;
      }
    } catch {
      // retry until CDP listens
    }
    await new Promise((r) => setTimeout(r, 150));
  }
  assert.ok(wsUrl, "Chromium CDP endpoint did not come up");

  cdp = new CdpClient(wsUrl);
  await cdp.connect();
  await cdp.send("Page.enable");
  await cdp.send("Runtime.enable");
  await cdp.send("Log.enable");
  await cdp.send("Network.enable");

  const consoleErrors = [];
  const pageExceptions = [];
  const failedRequests = [];
  const httpErrors = [];
  const allRequestUrls = [];
  const reqUrls = new Map();
  let trackSameOriginOrigin = null;
  const sameOriginCorsHeaders = [];

  cdp.on("Runtime.consoleAPICalled", (p) => {
    if (p.type === "error" || p.type === "warning") {
      consoleErrors.push({
        type: p.type,
        args: (p.args || []).map((a) => a.value ?? a.description ?? a.type),
      });
    }
  });
  cdp.on("Runtime.exceptionThrown", (p) => pageExceptions.push(p.exceptionDetails));
  cdp.on("Log.entryAdded", (p) => {
    if (p.entry?.level === "error") {
      consoleErrors.push({ source: "Log", text: p.entry.text, url: p.entry.url });
    }
  });
  cdp.on("Network.requestWillBeSent", (p) => {
    reqUrls.set(p.requestId, p.request.url);
    allRequestUrls.push(p.request.url);
  });
  cdp.on("Network.loadingFailed", (p) => {
    failedRequests.push({
      url: reqUrls.get(p.requestId),
      errorText: p.errorText,
      canceled: Boolean(p.canceled),
    });
  });
  cdp.on("Network.responseReceived", (p) => {
    if (p.response.status >= 400) {
      httpErrors.push({ url: p.response.url, status: p.response.status });
    }
    if (trackSameOriginOrigin && p.response.url.startsWith(trackSameOriginOrigin)) {
      const headers = p.response.headers || {};
      for (const [k, v] of Object.entries(headers)) {
        if (k.toLowerCase() === "access-control-allow-origin") {
          sameOriginCorsHeaders.push({ url: p.response.url, value: v });
        }
      }
    }
  });

  let nextPromptText = "";
  cdp.on("Page.javascriptDialogOpening", async (p) => {
    await cdp.send("Page.handleJavaScriptDialog", {
      accept: true,
      promptText: p.type === "prompt" ? nextPromptText : undefined,
    });
  });

  // Load fresh page — must open Connect modal with zero errors before Connect.
  await cdp.send("Page.navigate", { url: `${uiOrigin}/` });
  await cdp.waitFor(
    `document.querySelector('.modal-backdrop:not(.hidden) #api-url') !== null`,
    "connect modal open on fresh load",
  );
  await new Promise((r) => setTimeout(r, 500));
  assert.deepEqual(consoleErrors, [], "fresh load console errors");
  assert.deepEqual(pageExceptions, [], "fresh load page exceptions");
  assert.deepEqual(failedRequests, [], "fresh load failed requests");
  assert.deepEqual(httpErrors, [], "fresh load HTTP >= 400 errors");

  // Authenticate with real signed bearer token (including accidental leading
  // `Bearer ` + surrounding whitespace/newline to prove normalization) via modal.
  await cdp.evalJs(`(() => {
    const u = document.querySelector('#api-url');
    const t = document.querySelector('#api-token');
    u.value = ${JSON.stringify(ctrl.url)};
    u.dispatchEvent(new Event('input', { bubbles: true }));
    t.value = ${JSON.stringify(`  Bearer ${bearerToken}\n`)};
    t.dispatchEvent(new Event('input', { bubbles: true }));
    document.querySelector('form.conn-form button[type="submit"]').click();
  })()`);

  await cdp.waitFor(
    `document.querySelector('.modal-backdrop.hidden') !== null`,
    "connect modal closed after verified connect",
  );
  const storedNormalizedToken = await cdp.evalJs(`localStorage.getItem('kata.web.token')`);
  assert.equal(
    storedNormalizedToken,
    bearerToken,
    "stored bearer token must be normalized (no leading Bearer or whitespace)",
  );

  await cdp.waitFor(`document.querySelectorAll('.run-item').length >= 2`, "execution list");
  await cdp.waitFor(`document.querySelector('.graph-stage svg') !== null`, "DAG SVG");
  await cdp.waitFor(`document.body.innerText.includes('SSE: connected')`, "SSE connected");

  // Select `cockpit-candidate-wf` and verify Timeline & Logs, Diff, Escrow, and Park.
  await cdp.evalJs(`(() => {
    const btn = Array.from(document.querySelectorAll('.run-item')).find((b) => b.textContent.includes('cockpit-candidate-wf'));
    btn.click();
  })()`);
  await cdp.waitFor(
    `document.querySelector('.control-bar')?.textContent?.includes('cockpit-candidate-wf')`,
    "candidate workflow selected",
  );
  await cdp.waitFor(`document.querySelector('.escrow-bar:not(.hidden)') !== null`, "escrow bar");
  await cdp.waitFor(
    `document.querySelector('.inspector-tabs')?.textContent?.includes('Diff (2)')`,
    "Diff (2) tab",
  );

  const timelineText = await cdp.evalJs(`document.querySelector('.inspector-body')?.textContent || ''`);
  assert.ok(timelineText.includes("Event & Tool-Call Timeline"), "timeline heading rendered");
  assert.ok(timelineText.includes("stage_transition"), "stage transitions rendered");

  // Switch to Candidate Diff tab.
  await cdp.evalJs(`(() => {
    Array.from(document.querySelectorAll('.tab-btn')).find((b) => b.textContent.startsWith('Diff')).click();
  })()`);
  await cdp.waitFor(`document.querySelector('.diff-viewer') !== null`, "diff viewer");
  const diffLines = await cdp.evalJs(`document.querySelectorAll('.diff-viewer .diff-line').length`);
  assert.ok(diffLines > 0, `expected >0 rendered diff lines, got ${diffLines}`);

  // Switch to Escrow tab.
  await cdp.evalJs(`(() => {
    Array.from(document.querySelectorAll('.tab-btn')).find((b) => b.textContent === 'Escrow').click();
  })()`);
  await cdp.waitFor(
    `(document.querySelector('.inspector-body')?.textContent || '').includes('slice-cock')`,
    "escrow slice rendered",
  );

  // Switch to Compare tab and verify side-by-side comparison table renders cleanly.
  await cdp.evalJs(`(() => {
    Array.from(document.querySelectorAll('.tab-btn')).find((b) => b.textContent === 'Compare').click();
  })()`);
  await cdp.waitFor(
    `document.querySelectorAll('.compare-table tbody tr').length === 2`,
    "compare table rendered with 2 executions",
  );

  // Trigger Park mutation and verify both UI update and independent git ref creation.
  nextPromptText = "cockpit-e2e-parked";
  await cdp.evalJs(`(() => {
    Array.from(document.querySelectorAll('.control-actions button'))
      .find((b) => b.textContent === 'Park' && !b.disabled)
      .click();
  })()`);
  await cdp.waitFor(
    `(document.querySelector('.control-bar')?.textContent || '').includes('parked:')`,
    "parked badge",
  );
  const gitRefs = execFileSync("git", ["show-ref"], { cwd: repoDir }).toString();
  assert.ok(
    gitRefs.includes(`${candSha} refs/heads/parked/cockpit-e2e-parked`),
    `expected parked ref in git:\n${gitRefs}`,
  );

  // Select `cockpit-live-dag` and verify Pause -> Stop REST mutations + UI updates.
  await cdp.evalJs(`(() => {
    Array.from(document.querySelectorAll('.run-item'))
      .find((b) => b.textContent.includes('cockpit-live-dag'))
      .click();
  })()`);
  await cdp.waitFor(
    `document.querySelector('.control-bar')?.textContent?.includes('cockpit-live-dag')`,
    "live dag selected",
  );
  await cdp.evalJs(`(() => {
    Array.from(document.querySelectorAll('.control-actions button'))
      .find((b) => b.textContent === 'Pause')
      .click();
  })()`);
  await cdp.waitFor(
    `(document.querySelector('.control-bar')?.textContent || '').includes('paused')`,
    "paused badge",
  );
  await cdp.evalJs(`(() => {
    Array.from(document.querySelectorAll('.control-actions button'))
      .find((b) => b.textContent === 'Stop')
      .click();
  })()`);
  await cdp.waitFor(
    `(document.querySelector('.control-bar')?.textContent || '').includes('cancelled')`,
    "cancelled badge",
  );

  const finalSse = await cdp.evalJs(`document.querySelector('.brand .run-meta')?.textContent`);
  assert.equal(finalSse, "SSE: connected");

  // Security proof: with real `kata.web.apiUrl` + `kata.web.token` persisted in
  // localStorage, visiting `?api=https://attacker.invalid` MUST NOT auto-connect,
  // MUST NOT send any request to attacker.invalid, MUST clear `#api-token` to "",
  // and MUST leave `localStorage.getItem('kata.web.apiUrl')` intact.
  await cdp.send("Page.navigate", { url: `${uiOrigin}/?api=https://attacker.invalid` });
  await cdp.waitFor(
    `document.querySelector('.modal-backdrop:not(.hidden) #api-url') !== null`,
    "attacker query load opens connect modal",
  );
  await new Promise((r) => setTimeout(r, 500));
  const attackerState = await cdp.evalJs(`(() => ({
    urlInput: document.querySelector('#api-url')?.value,
    tokenInput: document.querySelector('#api-token')?.value,
    storedUrl: localStorage.getItem('kata.web.apiUrl'),
    sse: document.querySelector('.brand .run-meta')?.textContent,
  }))()`);
  assert.equal(attackerState.urlInput, "https://attacker.invalid");
  assert.equal(attackerState.tokenInput, "", "saved bearer token must NOT populate under ?api=");
  assert.equal(
    attackerState.storedUrl,
    ctrl.url,
    "localStorage kata.web.apiUrl must NOT be overwritten by ?api= before Connect",
  );
  assert.equal(attackerState.sse, "SSE: disconnected", "?api= must NOT auto-connect");
  assert.deepEqual(
    allRequestUrls.filter((u) => {
      try {
        return new URL(u).hostname === "attacker.invalid";
      } catch {
        return false;
      }
    }),
    [],
    "zero requests may be dispatched to ?api= origin before operator clicks Connect",
  );

  // Invalid URL scheme (`javascript:`) in `?api=` must be ignored completely.
  await cdp.send("Page.navigate", {
    url: `${uiOrigin}/?api=${encodeURIComponent("javascript:alert(1)")}`,
  });
  await cdp.waitFor(`document.querySelector('#api-url') !== null`, "invalid scheme query load");
  await new Promise((r) => setTimeout(r, 300));
  const badSchemeState = await cdp.evalJs(`(() => ({
    urlInput: document.querySelector('#api-url')?.value,
    tokenInput: document.querySelector('#api-token')?.value,
    sse: document.querySelector('.brand .run-meta')?.textContent,
  }))()`);
  assert.equal(badSchemeState.urlInput, ctrl.url, "javascript: ?api= must be rejected");
  assert.equal(badSchemeState.tokenInput, "", "invalid ?api= must not pre-populate token");
  assert.equal(badSchemeState.sse, "SSE: disconnected", "invalid ?api= must not auto-connect");

  // Same-origin embedded Cockpit proof: restart kata-control with ZERO CORS
  // configuration (`KATA_CORS_ORIGIN` unset) and load `http://127.0.0.1:<port>/`
  // directly in headless Chromium to verify embedded assets, strict CSP, ETag
  // 304, same-origin default `#api-url`, and authenticated API/SSE with zero
  // CORS headers needed.
  ctrl.proc.kill("SIGTERM");
  await new Promise((r) => setTimeout(r, 500));
  const embeddedCtrl = await spawnControl("");

  const htmlRes = await fetch(`${embeddedCtrl.url}/`);
  assert.equal(htmlRes.status, 200, "embedded GET / must return 200");
  assert.equal(htmlRes.headers.get("content-type"), "text/html; charset=utf-8");
  assert.equal(htmlRes.headers.get("x-content-type-options"), "nosniff");
  assert.equal(htmlRes.headers.get("referrer-policy"), "no-referrer");
  assert.ok(
    (htmlRes.headers.get("content-security-policy") || "").includes("default-src 'self'"),
    "embedded GET / must include strict CSP",
  );
  assert.equal(
    htmlRes.headers.get("access-control-allow-origin"),
    null,
    "embedded same-origin GET / must emit zero CORS headers",
  );
  const htmlEtag = htmlRes.headers.get("etag");
  assert.ok(htmlEtag && htmlEtag.startsWith('"'), `expected strong ETag, got ${htmlEtag}`);
  const html304 = await fetch(`${embeddedCtrl.url}/`, {
    headers: { "If-None-Match": htmlEtag },
  });
  assert.equal(html304.status, 304, "embedded GET / matching ETag must return 304");

  trackSameOriginOrigin = embeddedCtrl.url;
  await cdp.send("Page.navigate", { url: `${embeddedCtrl.url}/` });
  await cdp.waitFor(
    `document.querySelector('.modal-backdrop:not(.hidden) #api-url') !== null`,
    "embedded same-origin connect modal open",
  );
  const embeddedDefaultUrl = await cdp.evalJs(`document.querySelector('#api-url')?.value`);
  assert.equal(
    embeddedDefaultUrl,
    embeddedCtrl.url,
    "same-origin embedded cockpit must default #api-url to window.location.origin",
  );
  await cdp.evalJs(`(() => {
    const t = document.querySelector('#api-token');
    t.value = ${JSON.stringify(bearerToken)};
    t.dispatchEvent(new Event('input', { bubbles: true }));
    document.querySelector('form.conn-form button[type="submit"]').click();
  })()`);
  await cdp.waitFor(
    `document.querySelector('.modal-backdrop.hidden') !== null`,
    "embedded same-origin connect modal closed",
  );
  await cdp.waitFor(`document.querySelectorAll('.run-item').length >= 2`, "embedded execution list");
  await cdp.waitFor(`document.querySelector('.graph-stage svg') !== null`, "embedded DAG SVG");
  await cdp.waitFor(`document.body.innerText.includes('SSE: connected')`, "embedded SSE connected");
  assert.deepEqual(
    sameOriginCorsHeaders,
    [],
    `same-origin embedded cockpit must require zero CORS headers: ${JSON.stringify(sameOriginCorsHeaders)}`,
  );

  const realFailedRequests = failedRequests.filter(
    (r) => !(r.canceled && r.url && r.url.includes("/api/v1/events")),
  );
  assert.deepEqual(consoleErrors, [], `console errors: ${JSON.stringify(consoleErrors)}`);
  assert.deepEqual(pageExceptions, [], `page exceptions: ${JSON.stringify(pageExceptions)}`);
  assert.deepEqual(realFailedRequests, [], `failed requests: ${JSON.stringify(realFailedRequests)}`);
  assert.deepEqual(httpErrors, [], `HTTP >= 400 errors: ${JSON.stringify(httpErrors)}`);

  console.log(
    `web browser_smoke: PASS (diffLines=${diffLines}, parkedRef=refs/heads/parked/cockpit-e2e-parked, sse=${finalSse}, apiQueryGuarded=true, embeddedSameOrigin=true, corsHeadersOnSameOrigin=0, consoleErrors=0, pageExceptions=0, failedRequests=0)`,
  );
} finally {
  if (cdp) cdp.close();
  if (staticServer) staticServer.close();
  for (const p of procs) {
    try {
      process.kill(-p.pid, "SIGTERM");
    } catch {
      try {
        p.kill("SIGTERM");
      } catch {
        // ignore
      }
    }
  }
  await new Promise((r) => setTimeout(r, 400));
  for (const p of procs) {
    try {
      process.kill(-p.pid, "SIGKILL");
    } catch {
      try {
        p.kill("SIGKILL");
      } catch {
        // ignore
      }
    }
  }
  fs.rmSync(tmpDir, { recursive: true, force: true });
}
