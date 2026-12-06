#!/usr/bin/env node
/**
 * Zero-dependency Cloudflare Workers + SQLite GatewayDO deployer.
 *
 * Compiles `cloudflare/gateway/src/*.ts` + `cloudflare/generated/types.ts` via
 * Node 26 built-in `stripTypeScriptTypes`, syntax-checks every ESM module, and
 * deploys directly through the Cloudflare REST API (no `wrangler` or `npm install`).
 *
 * Usage:
 *   node cloudflare/gateway/deploy.mjs [--dry-run] [--name kata-gateway] [--token-file ~/.config/kata/gateway-control.token]
 *
 * Environment (or `.env` in repo root):
 *   CLOUDFLARE_API_KEY        (required unless --dry-run)
 *   CLOUDFLARE_ACCOUNT_ID     (required unless --dry-run)
 *   ANTHROPIC_API_KEY         (optional secret binding)
 *   OPENAI_API_KEY            (optional secret binding)
 *   ANTHROPIC_BASE_URL        (default: https://api.anthropic.com)
 *   OPENAI_BASE_URL           (default: https://api.openai.com)
 *   KATA_GATEWAY_CONTROL_TOKEN (optional; auto-generated & saved 0600 to --token-file if unset)
 */

import { execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { stripTypeScriptTypes } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../..");

function parseArgs(argv) {
  const opts = {
    dryRun: false,
    name: process.env.CF_WORKER_NAME || "kata-gateway",
    tokenFile:
      process.env.CF_CONTROL_TOKEN_FILE ||
      join(process.env.HOME || tmpdir(), ".config", "kata", "gateway-control.token"),
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--dry-run") {
      opts.dryRun = true;
    } else if (arg === "--name" && argv[i + 1]) {
      opts.name = argv[++i];
    } else if (arg === "--token-file" && argv[i + 1]) {
      opts.tokenFile = argv[++i];
    } else if (arg === "--help" || arg === "-h") {
      console.log(
        "Usage: node cloudflare/gateway/deploy.mjs [--dry-run] [--name <worker-name>] [--token-file <path>]",
      );
      process.exit(0);
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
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

function loadOrCreateControlToken(tokenFile, envToken) {
  if (envToken && envToken.trim().length >= 16) {
    return envToken.trim();
  }
  if (existsSync(tokenFile)) {
    const existing = readFileSync(tokenFile, "utf8").trim();
    if (existing.length >= 16) {
      return existing;
    }
  }
  mkdirSync(dirname(tokenFile), { recursive: true });
  const generated = randomBytes(32).toString("hex");
  writeFileSync(tokenFile, `${generated}\n`, { mode: 0o600 });
  chmodSync(tokenFile, 0o600);
  return generated;
}

const opts = parseArgs(process.argv.slice(2));
const modules = {
  "types.js": compileModule("cloudflare/generated/types.ts", []),
  "crypto.js": compileModule("cloudflare/gateway/src/crypto.ts", []),
  "sse.js": compileModule("cloudflare/gateway/src/sse.ts", [
    ["../../generated/types.ts", "./types.js"],
  ]),
  "gateway-do.js": compileModule("cloudflare/gateway/src/gateway-do.ts", [
    ["../../generated/types.ts", "./types.js"],
  ]),
  "worker.js": compileModule("cloudflare/gateway/src/worker.ts", [
    ["../../generated/types.ts", "./types.js"],
    ["./crypto.ts", "./crypto.js"],
    ["./sse.ts", "./sse.js"],
    ["./gateway-do.ts", "./gateway-do.js"],
  ]),
};

const stageDir = mkdtempSync(join(tmpdir(), "kata-cf-gw-"));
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
  `Compiled and syntax-checked ${Object.keys(modules).length} ESM modules (${Object.keys(modules).join(", ")})`,
);

if (opts.dryRun) {
  console.log(`Dry-run OK for Worker '${opts.name}' (no Cloudflare API calls made).`);
  process.exit(0);
}

const env = loadEnv();
const cfToken = env.CLOUDFLARE_API_KEY;
const accountId = env.CLOUDFLARE_ACCOUNT_ID;
if (!cfToken) throw new Error("Missing CLOUDFLARE_API_KEY (set in environment or .env)");
if (!accountId) throw new Error("Missing CLOUDFLARE_ACCOUNT_ID (set in environment or .env)");

const controlToken = loadOrCreateControlToken(opts.tokenFile, env.KATA_GATEWAY_CONTROL_TOKEN);
const cfHeaders = { Authorization: `Bearer ${cfToken}` };
const apiBase = `https://api.cloudflare.com/client/v4/accounts/${accountId}`;

const subResp = await fetch(`${apiBase}/workers/subdomain`, { headers: cfHeaders });
const subJson = await subResp.json();
if (!subResp.ok || !subJson.success || !subJson.result?.subdomain) {
  throw new Error(
    `Failed to read workers.dev subdomain (${subResp.status}): ${JSON.stringify(subJson.errors ?? subJson)}`,
  );
}
const subdomain = subJson.result.subdomain;

const checkResp = await fetch(`${apiBase}/workers/scripts/${opts.name}/settings`, {
  headers: cfHeaders,
});
const scriptExists = checkResp.ok;

const bindings = [
  { type: "durable_object_namespace", name: "GATEWAY_DO", class_name: "GatewayDO" },
  {
    type: "plain_text",
    name: "OPENAI_BASE_URL",
    text: env.OPENAI_BASE_URL || "https://api.openai.com",
  },
  {
    type: "plain_text",
    name: "ANTHROPIC_BASE_URL",
    text: env.ANTHROPIC_BASE_URL || "https://api.anthropic.com",
  },
  {
    type: "plain_text",
    name: "ORPHAN_MARK_TIMEOUT_MS",
    text: env.ORPHAN_MARK_TIMEOUT_MS || "90000",
  },
  { type: "secret_text", name: "KATA_GATEWAY_CONTROL_TOKEN", text: controlToken },
];
if (env.ANTHROPIC_API_KEY) {
  bindings.push({ type: "secret_text", name: "ANTHROPIC_API_KEY", text: env.ANTHROPIC_API_KEY });
}
if (env.OPENAI_API_KEY) {
  bindings.push({ type: "secret_text", name: "OPENAI_API_KEY", text: env.OPENAI_API_KEY });
}

const metadata = {
  main_module: "worker.js",
  compatibility_date: "2026-04-01",
  bindings,
};
if (!scriptExists) {
  metadata.migrations = {
    new_tag: "v1",
    new_sqlite_classes: ["GatewayDO"],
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

const enableResp = await fetch(`${apiBase}/workers/scripts/${opts.name}/subdomain`, {
  method: "POST",
  headers: { ...cfHeaders, "content-type": "application/json" },
  body: JSON.stringify({ enabled: true }),
});
const enableJson = await enableResp.json();
if (!enableResp.ok || !enableJson.success) {
  throw new Error(
    `Enabling workers.dev failed (${enableResp.status}): ${JSON.stringify(enableJson.errors ?? enableJson)}`,
  );
}

const workerUrl = `https://${opts.name}.${subdomain}.workers.dev`;
let healthOk = false;
for (let i = 0; i < 10; i += 1) {
  try {
    const r = await fetch(`${workerUrl}/healthz`);
    if (r.status === 200) {
      healthOk = true;
      break;
    }
  } catch {
    // edge propagation
  }
  await new Promise((res) => setTimeout(res, 1500));
}
if (!healthOk) {
  throw new Error(`Worker did not respond 200 on ${workerUrl}/healthz`);
}

const marksResp = await fetch(`${workerUrl}/control/v1/marks`, {
  headers: { Authorization: `Bearer ${controlToken}` },
});
if (marksResp.status !== 200) {
  throw new Error(`GatewayDO SQLite check failed: HTTP ${marksResp.status}`);
}

console.log(`Deployed '${opts.name}' -> ${workerUrl}`);
console.log(`Healthz + GatewayDO SQLite verified OK (control token file: ${opts.tokenFile})`);
