#!/usr/bin/env node
/**
 * Zero-dependency Cloudflare Workers + SQLite ControlDO + Rust WASM deployer
 * (ADR 0009 Part 2).
 *
 * Strips TypeScript from `cloudflare/control/src/{wasm-bridge,control-do,worker}.ts`
 * via Node 26 `stripTypeScriptTypes`, syntax-checks every ESM module, verifies
 * the compiled `control_wasm.wasm` binary (magic header + sans-IO import audit),
 * and uploads it as a `Content-Type: application/wasm` multipart ES module part
 * alongside stripped JS modules via the Cloudflare REST API (zero `wrangler` or
 * `npm install`).
 *
 * Security posture (default):
 *   - ALWAYS sets `previews_enabled: false`.
 *   - Disables `workers.dev` (`enabled: false`) by default unless `--allow-workers-dev`.
 *   - Supports `--dry-run` for offline bundle + WASM verification.
 *
 * Usage:
 *   node cloudflare/control/deploy.mjs [--dry-run] [--name kata-control] \
 *     [--wasm target/wasm32-wasip1/release/kata-control-wasm.wasm] \
 *     [--hostname <fqdn>] [--allow-workers-dev]
 */

import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { stripTypeScriptTypes } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { assertSansIoWasmImports } from "./src/wasm-bridge.ts";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const DEFAULT_WASM_PATH = join(
  REPO_ROOT,
  "target",
  "wasm32-wasip1",
  "release",
  "kata-control-wasm.wasm",
);

function parseArgs(argv) {
  const opts = {
    dryRun: false,
    name: process.env.CF_CONTROL_WORKER_NAME || "kata-control",
    wasmPath: process.env.KATA_CONTROL_WASM_PATH || DEFAULT_WASM_PATH,
    hostname: process.env.CF_CONTROL_HOSTNAME || "",
    allowWorkersDev: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--dry-run") {
      opts.dryRun = true;
    } else if (arg === "--allow-workers-dev") {
      opts.allowWorkersDev = true;
    } else if (arg === "--name" && argv[i + 1]) {
      opts.name = argv[++i];
    } else if (arg === "--wasm" && argv[i + 1]) {
      opts.wasmPath = resolve(argv[++i]);
    } else if (arg === "--hostname" && argv[i + 1]) {
      opts.hostname = argv[++i].trim().toLowerCase().replace(/\.$/, "");
    } else if (arg === "--help" || arg === "-h") {
      console.log(
        "Usage: node cloudflare/control/deploy.mjs [--dry-run] [--name kata-control] " +
          "[--wasm <path.wasm>] [--hostname <fqdn>] [--allow-workers-dev]",
      );
      process.exit(0);
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }
  if (opts.hostname && opts.allowWorkersDev) {
    throw new Error("Refusing --allow-workers-dev alongside --hostname");
  }
  return opts;
}

function loadEnv() {
  const env = { ...process.env };
  const dotEnvPath = join(REPO_ROOT, ".env");
  if (existsSync(dotEnvPath)) {
    for (const rawLine of readFileSync(dotEnvPath, "utf8").split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line || line.startsWith("#")) continue;
      const eq = line.indexOf("=");
      if (eq === -1) continue;
      const key = line.slice(0, eq).trim();
      if (env[key] !== undefined && env[key] !== "") continue;
      let val = line.slice(eq + 1).trim();
      if (
        (val.startsWith('"') && val.endsWith('"')) ||
        (val.startsWith("'") && val.endsWith("'"))
      ) {
        val = val.slice(1, -1);
      }
      env[key] = val;
    }
  }
  return env;
}

function compileModule(relPath, rewrites) {
  const tsSource = readFileSync(join(REPO_ROOT, relPath), "utf8");
  let jsSource = stripTypeScriptTypes(tsSource, { mode: "strip" });
  for (const [from, to] of rewrites) {
    jsSource = jsSource.replaceAll(from, to);
  }
  return jsSource;
}

async function cfApi(url, cfHeaders, init = {}) {
  const resp = await fetch(url, {
    ...init,
    headers: {
      ...cfHeaders,
      ...(init.body ? { "content-type": "application/json" } : {}),
      ...(init.headers || {}),
    },
  });
  const json = await resp
    .json()
    .catch(() => ({ success: false, errors: [{ message: `HTTP ${resp.status}` }] }));
  if (!resp.ok || !json.success) {
    throw new Error(
      `Cloudflare API ${init.method || "GET"} ${url} failed (${resp.status}): ${JSON.stringify(json.errors ?? json)}`,
    );
  }
  return json.result;
}

const opts = parseArgs(process.argv.slice(2));
if (!existsSync(opts.wasmPath)) {
  throw new Error(
    `Compiled WASM binary not found at ${opts.wasmPath}. Run \`just control-wasm-build\` first.`,
  );
}
const wasmBytes = readFileSync(opts.wasmPath);
if (
  wasmBytes.length < 8 ||
  wasmBytes[0] !== 0x00 ||
  wasmBytes[1] !== 0x61 ||
  wasmBytes[2] !== 0x73 ||
  wasmBytes[3] !== 0x6d
) {
  throw new Error(`Invalid WebAssembly binary header at ${opts.wasmPath}`);
}
const compiledWasm = new WebAssembly.Module(wasmBytes);
assertSansIoWasmImports(compiledWasm);

const workerPlaceholder = "const BUNDLED_CONTROL_WASM";
const modules = {
  "wasm-bridge.js": compileModule("cloudflare/control/src/wasm-bridge.ts", []),
  "control-do.js": compileModule("cloudflare/control/src/control-do.ts", [
    ["./wasm-bridge.ts", "./wasm-bridge.js"],
  ]),
  "worker.js": compileModule("cloudflare/control/src/worker.ts", [
    ["./control-do.ts", "./control-do.js"],
  ]).replace(
    /const BUNDLED_CONTROL_WASM\b[^;]*;/,
    'import BUNDLED_CONTROL_WASM from "./control_wasm.wasm";',
  ),
};
if (!modules["worker.js"].includes('import BUNDLED_CONTROL_WASM from "./control_wasm.wasm";')) {
  throw new Error(
    `Failed to bind ./control_wasm.wasm ESM import into worker.js (missing ${workerPlaceholder})`,
  );
}

const stageDir = mkdtempSync(join(tmpdir(), "kata-cf-ctrl-"));
try {
  for (const [name, code] of Object.entries(modules)) {
    const outPath = join(stageDir, name);
    writeFileSync(outPath, code, "utf8");
    execFileSync(process.execPath, ["--check", outPath], { stdio: "inherit" });
  }
} finally {
  rmSync(stageDir, { recursive: true, force: true });
}
console.log(
  `Compiled and syntax-checked ${Object.keys(modules).length} ESM modules + control_wasm.wasm (${wasmBytes.length} bytes, sans-IO imports verified)`,
);

if (opts.dryRun) {
  console.log(
    `Dry-run OK for Worker '${opts.name}' (previews_enabled=false, workers_dev=${opts.allowWorkersDev}, wasm=${opts.wasmPath}; no Cloudflare API calls made).`,
  );
  process.exit(0);
}

const env = loadEnv();
const cfToken = env.CLOUDFLARE_API_KEY;
const accountId = env.CLOUDFLARE_ACCOUNT_ID;
if (!cfToken) throw new Error("Missing CLOUDFLARE_API_KEY (set in environment or .env)");
if (!accountId) throw new Error("Missing CLOUDFLARE_ACCOUNT_ID (set in environment or .env)");
if (!env.KATA_CONTROL_SIGNING_KEY_HEX) {
  throw new Error("Missing KATA_CONTROL_SIGNING_KEY_HEX");
}
if (!env.KATA_API_VERIFYING_KEY_HEX) {
  throw new Error("Missing KATA_API_VERIFYING_KEY_HEX");
}

const cfHeaders = {
  Authorization: `Bearer ${cfToken}`,
  "user-agent": "kata-deploy/0.0.2",
};
const apiBase = `https://api.cloudflare.com/client/v4/accounts/${accountId}`;

const checkResp = await fetch(`${apiBase}/workers/scripts/${opts.name}/settings`, {
  headers: cfHeaders,
});
const scriptExists = checkResp.ok;

const bindings = [
  { type: "durable_object_namespace", name: "CONTROL_DO", class_name: "ControlDO" },
  {
    type: "plain_text",
    name: "KATA_LEASE_TTL_MS",
    text: env.KATA_LEASE_TTL_MS || "20000",
  },
  {
    type: "plain_text",
    name: "KATA_RENEW_INTERVAL_MS",
    text: env.KATA_RENEW_INTERVAL_MS || "5000",
  },
  {
    type: "plain_text",
    name: "REQUIRE_CF_ACCESS",
    text: env.REQUIRE_CF_ACCESS || "true",
  },
  {
    type: "secret_text",
    name: "KATA_CONTROL_SIGNING_KEY_HEX",
    text: env.KATA_CONTROL_SIGNING_KEY_HEX.trim(),
  },
  {
    type: "secret_text",
    name: "KATA_API_VERIFYING_KEY_HEX",
    text: env.KATA_API_VERIFYING_KEY_HEX.trim(),
  },
];
for (const optSecret of [
  "KATA_EFFECTS_PEER_PUBKEYS_HEX",
  "KATA_GATEWAY_PEER_PUBKEYS_HEX",
  "KATA_EXPECTED_RELEASE",
  "KATA_EXPECTED_EXECUTOR_TERM_HEX",
]) {
  if (env[optSecret]) {
    bindings.push({ type: "secret_text", name: optSecret, text: env[optSecret].trim() });
  }
}

const metadata = {
  main_module: "worker.js",
  compatibility_date: "2026-04-01",
  bindings,
};
if (!scriptExists) {
  metadata.migrations = {
    new_tag: "v1",
    new_sqlite_classes: ["ControlDO"],
  };
} else {
  metadata.exports = {
    ControlDO: { type: "durable-object", storage: "sqlite" },
  };
}

const form = new FormData();
form.append(
  "metadata",
  new Blob([JSON.stringify(metadata)], { type: "application/json" }),
  "metadata.json",
);
for (const [name, code] of Object.entries(modules)) {
  form.append(name, new Blob([code], { type: "application/javascript+module" }), name);
}
form.append(
  "control_wasm.wasm",
  new Blob([wasmBytes], { type: "application/wasm" }),
  "control_wasm.wasm",
);

const deployResp = await fetch(`${apiBase}/workers/scripts/${opts.name}`, {
  method: "PUT",
  headers: cfHeaders,
  body: form,
});
const deployJson = await deployResp.json();
if (!deployResp.ok || !deployJson.success) {
  throw new Error(
    `Worker deploy failed (${deployResp.status}): ${JSON.stringify(deployJson.errors ?? deployJson)}`,
  );
}

const subdomainResult = await cfApi(`${apiBase}/workers/scripts/${opts.name}/subdomain`, cfHeaders, {
  method: "POST",
  body: JSON.stringify({
    enabled: Boolean(opts.allowWorkersDev),
    previews_enabled: false,
  }),
});
console.log(
  `Deployed '${opts.name}' with control_wasm.wasm (${wasmBytes.length} bytes): workers_dev=${subdomainResult.enabled}, previews_enabled=${subdomainResult.previews_enabled}`,
);
