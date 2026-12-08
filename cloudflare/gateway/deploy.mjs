#!/usr/bin/env node
/**
 * Zero-dependency Cloudflare Workers + SQLite GatewayDO deployer.
 *
 * Compiles `cloudflare/gateway/src/*.ts` + `cloudflare/generated/types.ts` via
 * Node 26 built-in `stripTypeScriptTypes`, syntax-checks every ESM module, and
 * deploys directly through the Cloudflare REST API (no `wrangler` or `npm install`).
 *
 * Security posture (default):
 *   - ALWAYS sets `previews_enabled: false` (never exposes per-version preview URLs).
 *   - Disables `workers.dev` (`enabled: false`) by default unless `--allow-workers-dev`
 *     is passed explicitly for temporary development testing.
 *   - With `--hostname <fqdn>` (recommended: an opaque subdomain on a private zone,
 *     e.g. `<opaque>.example.com`):
 *       - `--route-mode wildcard-route` (default): creates a proxied `AAAA 100::`
 *         DNS record (skip with `--skip-dns` if already created in Cloudflare DNS)
 *         + Workers Route `<fqdn>/*` covered by Universal SSL wildcard cert (no
 *         per-host CT log entry), and keeps `workers.dev` disabled.
 *       - `--route-mode custom-domain`: attaches a Workers Custom Domain via
 *         `/workers/domains` (requires no `Zone:DNS:Edit` permission) and keeps
 *         `workers.dev` disabled.
 *   - With `--configure-access`, idempotently configures two path-scoped Cloudflare
 *     Access Service Auth apps on `<fqdn>`:
 *       1. `<fqdn>/control/*` -> allows ONLY the `kata-control` Service Token.
 *       2. `<fqdn>`           -> allows `kata-worker` and `kata-control` Service Tokens.
 *     Mints missing tokens once and saves them owner-only (`0600`) under `--config-dir`.
 *
 * Usage:
 *   node cloudflare/gateway/deploy.mjs [--dry-run] [--name kata-gateway] \
 *     [--hostname <fqdn>] [--route-mode wildcard-route|custom-domain] [--skip-dns] \
 *     [--configure-access] [--allow-workers-dev] \
 *     [--config-dir ~/.config/kata] [--token-file ~/.config/kata/gateway-control.token] \
 *     [--cf-access-client-id <id>] [--cf-access-client-secret-file <path>]
 *
 * Environment (or `.env` in repo root):
 *   CLOUDFLARE_API_KEY                   (required unless --dry-run)
 *   CLOUDFLARE_ACCOUNT_ID                (required unless --dry-run)
 *   CF_GATEWAY_HOSTNAME                  (optional; same as --hostname)
 *   ANTHROPIC_API_KEY                    (optional secret binding)
 *   OPENAI_API_KEY                       (optional secret binding)
 *   ANTHROPIC_BASE_URL                   (default: https://api.anthropic.com)
 *   OPENAI_BASE_URL                      (default: https://api.openai.com)
 *   KATA_GATEWAY_CONTROL_TOKEN           (optional; auto-generated 0600 if unset)
 *   KATA_GATEWAY_CF_ACCESS_CLIENT_ID     (optional; for post-deploy probes)
 *   KATA_GATEWAY_CF_ACCESS_CLIENT_SECRET_FILE (optional; for post-deploy probes)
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
  const defaultConfigDir = join(process.env.HOME || tmpdir(), ".config", "kata");
  const opts = {
    dryRun: false,
    name: process.env.CF_WORKER_NAME || "kata-gateway",
    hostname: process.env.CF_GATEWAY_HOSTNAME || "",
    routeMode: process.env.CF_GATEWAY_ROUTE_MODE || "wildcard-route",
    skipDns: false,
    allowWorkersDev: false,
    configureAccess: false,
    configDir: defaultConfigDir,
    tokenFile: process.env.CF_CONTROL_TOKEN_FILE || "",
    cfAccessClientId:
      process.env.KATA_GATEWAY_CF_ACCESS_CLIENT_ID || process.env.CF_ACCESS_CLIENT_ID || "",
    cfAccessClientSecretFile: process.env.KATA_GATEWAY_CF_ACCESS_CLIENT_SECRET_FILE || "",
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--dry-run") {
      opts.dryRun = true;
    } else if (arg === "--allow-workers-dev") {
      opts.allowWorkersDev = true;
    } else if (arg === "--configure-access") {
      opts.configureAccess = true;
    } else if (arg === "--skip-dns") {
      opts.skipDns = true;
    } else if (arg === "--name" && argv[i + 1]) {
      opts.name = argv[++i];
    } else if (arg === "--hostname" && argv[i + 1]) {
      opts.hostname = argv[++i].trim().toLowerCase().replace(/\.$/, "");
    } else if (arg === "--route-mode" && argv[i + 1]) {
      opts.routeMode = argv[++i].trim();
    } else if (arg === "--config-dir" && argv[i + 1]) {
      opts.configDir = argv[++i];
    } else if (arg === "--token-file" && argv[i + 1]) {
      opts.tokenFile = argv[++i];
    } else if (arg === "--cf-access-client-id" && argv[i + 1]) {
      opts.cfAccessClientId = argv[++i].trim();
    } else if (arg === "--cf-access-client-secret-file" && argv[i + 1]) {
      opts.cfAccessClientSecretFile = argv[++i];
    } else if (arg === "--help" || arg === "-h") {
      console.log(
        "Usage: node cloudflare/gateway/deploy.mjs [--dry-run] [--name <worker>] " +
          "[--hostname <fqdn>] [--route-mode wildcard-route|custom-domain] [--skip-dns] " +
          "[--configure-access] [--allow-workers-dev] " +
          "[--config-dir <dir>] [--token-file <path>] " +
          "[--cf-access-client-id <id>] [--cf-access-client-secret-file <path>]",
      );
      process.exit(0);
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }
  if (!["wildcard-route", "custom-domain"].includes(opts.routeMode)) {
    throw new Error(`Invalid --route-mode '${opts.routeMode}': expected 'wildcard-route' or 'custom-domain'`);
  }
  if (!opts.tokenFile) {
    opts.tokenFile = join(opts.configDir, "gateway-control.token");
  }
  if (opts.configureAccess && !opts.hostname) {
    throw new Error("--configure-access requires --hostname <fqdn>");
  }
  if (opts.hostname && opts.allowWorkersDev) {
    throw new Error("Refusing --allow-workers-dev alongside --hostname: disable workers.dev when routing via a custom hostname");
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

function writeSecretFile(path, content) {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, `${content.trim()}\n`, { mode: 0o600 });
  chmodSync(path, 0o600);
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
  const generated = randomBytes(32).toString("hex");
  writeSecretFile(tokenFile, generated);
  return generated;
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
  const json = await resp.json().catch(() => ({ success: false, errors: [{ message: `HTTP ${resp.status}` }] }));
  if (!resp.ok || !json.success) {
    throw new Error(`Cloudflare API ${init.method || "GET"} ${url} failed (${resp.status}): ${JSON.stringify(json.errors ?? json)}`);
  }
  return json.result;
}

async function findZoneForHostname(hostname, cfHeaders) {
  const zones = await cfApi("https://api.cloudflare.com/client/v4/zones?per_page=50", cfHeaders);
  let best = null;
  for (const z of zones) {
    const zname = String(z.name || "").toLowerCase();
    if (hostname === zname || hostname.endsWith(`.${zname}`)) {
      if (!best || zname.length > best.name.length) {
        best = z;
      }
    }
  }
  if (!best) {
    throw new Error(`No active Cloudflare zone matches hostname '${hostname}'`);
  }
  return best;
}

async function ensureWildcardProxiedRoute(zone, hostname, scriptName, cfHeaders, skipDns) {
  const zoneBase = `https://api.cloudflare.com/client/v4/zones/${zone.id}`;
  // 1. Proxied placeholder AAAA 100:: record so Cloudflare Universal SSL wildcard
  //    cert (`*.<zone>`) terminates TLS without minting a per-hostname CT cert.
  if (!skipDns) {
    let existingDns;
    try {
      existingDns = await cfApi(
        `${zoneBase}/dns_records?name=${encodeURIComponent(hostname)}`,
        cfHeaders,
      );
    } catch (err) {
      throw new Error(
        `${err.message}\n` +
          `Hint: add a proxied AAAA 100:: record for '${hostname}' in zone '${zone.name}' ` +
          `and re-run with --skip-dns, grant Zone:DNS:Edit to CLOUDFLARE_API_KEY, or use --route-mode custom-domain.`,
      );
    }
    const proxiedAaaa = existingDns.find(
      (r) => r.type === "AAAA" && r.content === "100::" && r.proxied === true,
    );
    if (!proxiedAaaa) {
      if (existingDns.length > 0) {
        throw new Error(
          `Refusing to overwrite unexpected DNS record(s) at ${hostname}: ${JSON.stringify(existingDns.map((r) => ({ type: r.type, content: r.content, proxied: r.proxied })))}`,
        );
      }
      await cfApi(`${zoneBase}/dns_records`, cfHeaders, {
        method: "POST",
        body: JSON.stringify({
          type: "AAAA",
          name: hostname,
          content: "100::",
          proxied: true,
          ttl: 1,
          comment: `kata-gateway route placeholder for Worker '${scriptName}'`,
        }),
      });
    }
  }

  // 2. Workers Route `<hostname>/*` -> `scriptName`.
  const pattern = `${hostname}/*`;
  const routes = await cfApi(`${zoneBase}/workers/routes`, cfHeaders);
  const existingRoute = routes.find((r) => r.pattern === pattern);
  if (!existingRoute) {
    await cfApi(`${zoneBase}/workers/routes`, cfHeaders, {
      method: "POST",
      body: JSON.stringify({ pattern, script: scriptName }),
    });
  } else if (existingRoute.script !== scriptName) {
    await cfApi(`${zoneBase}/workers/routes/${existingRoute.id}`, cfHeaders, {
      method: "PUT",
      body: JSON.stringify({ pattern, script: scriptName }),
    });
  }
}

async function ensureCustomDomain(apiBase, zone, hostname, scriptName, cfHeaders) {
  await cfApi(`${apiBase}/workers/domains`, cfHeaders, {
    method: "PUT",
    body: JSON.stringify({
      environment: "production",
      hostname,
      service: scriptName,
      zone_id: zone.id,
    }),
  });
}

async function ensureServiceToken(apiBase, cfHeaders, tokenName, idFile, secretFile) {
  const existingTokens = await cfApi(`${apiBase}/access/service_tokens`, cfHeaders);
  const existing = existingTokens.find((t) => t.name === tokenName);
  if (existing && existsSync(idFile) && existsSync(secretFile)) {
    const localId = readFileSync(idFile, "utf8").trim();
    const localSecret = readFileSync(secretFile, "utf8").trim();
    if (localId === existing.client_id && localSecret.length >= 16) {
      return { id: existing.id, clientId: localId, clientSecret: localSecret, created: false };
    }
  }
  if (existing) {
    // Rotate cleanly if local secret file is missing so Cloudflare & local files stay in sync.
    const rotated = await cfApi(`${apiBase}/access/service_tokens/${existing.id}/rotate`, cfHeaders, {
      method: "POST",
    });
    writeSecretFile(idFile, rotated.client_id);
    writeSecretFile(secretFile, rotated.client_secret);
    return {
      id: rotated.id,
      clientId: rotated.client_id,
      clientSecret: rotated.client_secret,
      created: true,
    };
  }
  const created = await cfApi(`${apiBase}/access/service_tokens`, cfHeaders, {
    method: "POST",
    body: JSON.stringify({ name: tokenName }),
  });
  writeSecretFile(idFile, created.client_id);
  writeSecretFile(secretFile, created.client_secret);
  return {
    id: created.id,
    clientId: created.client_id,
    clientSecret: created.client_secret,
    created: true,
  };
}

async function ensureAccessAppWithServicePolicy(
  apiBase,
  cfHeaders,
  { appName, domain, policyName, allowedTokenIds },
) {
  const apps = await cfApi(`${apiBase}/access/apps`, cfHeaders);
  let app = apps.find((a) => a.domain === domain);
  const appPayload = {
    name: appName,
    domain,
    type: "self_hosted",
    session_duration: "24h",
    app_launcher_visible: false,
  };
  if (!app) {
    app = await cfApi(`${apiBase}/access/apps`, cfHeaders, {
      method: "POST",
      body: JSON.stringify(appPayload),
    });
  } else {
    app = await cfApi(`${apiBase}/access/apps/${app.id}`, cfHeaders, {
      method: "PUT",
      body: JSON.stringify(appPayload),
    });
  }

  const policies = await cfApi(`${apiBase}/access/apps/${app.id}/policies`, cfHeaders);
  const include = allowedTokenIds.map((tokenId) => ({ service_token: { token_id: tokenId } }));
  const policyPayload = {
    name: policyName,
    decision: "non_identity",
    precedence: 1,
    include,
  };
  const existingPolicy = policies.find((p) => p.name === policyName);
  if (!existingPolicy) {
    await cfApi(`${apiBase}/access/apps/${app.id}/policies`, cfHeaders, {
      method: "POST",
      body: JSON.stringify(policyPayload),
    });
  } else {
    await cfApi(`${apiBase}/access/apps/${app.id}/policies/${existingPolicy.id}`, cfHeaders, {
      method: "PUT",
      body: JSON.stringify(policyPayload),
    });
  }
  return app;
}

async function waitForStatus(url, init, expectStatus, label) {
  let lastStatus = 0;
  for (let i = 0; i < 15; i += 1) {
    try {
      const r = await fetch(url, { redirect: "manual", ...init });
      lastStatus = r.status;
      if (expectStatus(r.status)) {
        return r;
      }
    } catch {
      // edge propagation
    }
    await new Promise((res) => setTimeout(res, 1500));
  }
  throw new Error(`${label} failed at ${url}: last HTTP status ${lastStatus}`);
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
  console.log(
    `Dry-run OK for Worker '${opts.name}' (previews_enabled=false, workers_dev=${opts.allowWorkersDev}, hostname=${opts.hostname || "<none>"}; no Cloudflare API calls made).`,
  );
  process.exit(0);
}

const env = loadEnv();
const cfToken = env.CLOUDFLARE_API_KEY;
const accountId = env.CLOUDFLARE_ACCOUNT_ID;
if (!cfToken) throw new Error("Missing CLOUDFLARE_API_KEY (set in environment or .env)");
if (!accountId) throw new Error("Missing CLOUDFLARE_ACCOUNT_ID (set in environment or .env)");

const controlToken = loadOrCreateControlToken(opts.tokenFile, env.KATA_GATEWAY_CONTROL_TOKEN);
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
    name: "CHATGPT_BASE_URL",
    text: env.CHATGPT_BASE_URL || "https://chatgpt.com/backend-api/codex",
  },
  {
    type: "plain_text",
    name: "GOOGLE_BASE_URL",
    text: env.GOOGLE_BASE_URL || "https://generativelanguage.googleapis.com",
  },
  {
    type: "plain_text",
    name: "ANTIGRAVITY_BASE_URL",
    text: env.ANTIGRAVITY_BASE_URL || "https://daily-cloudcode-pa.googleapis.com",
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
if (env.GOOGLE_API_KEY || env.GEMINI_API_KEY) {
  bindings.push({
    type: "secret_text",
    name: "GOOGLE_API_KEY",
    text: env.GOOGLE_API_KEY || env.GEMINI_API_KEY,
  });
}
for (const secretName of [
  "CLAUDE_OAUTH_JSON",
  "CHATGPT_OAUTH_JSON",
  "GOOGLE_OAUTH_JSON",
  "GOOGLE_OAUTH_CLIENT_ID",
  "GOOGLE_OAUTH_CLIENT_SECRET",
]) {
  if (env[secretName]) {
    bindings.push({ type: "secret_text", name: secretName, text: env[secretName] });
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
    new_sqlite_classes: ["GatewayDO"],
  };
} else {
  metadata.exports = {
    GatewayDO: { type: "durable-object", storage: "sqlite" },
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

// Always disable per-version preview URLs; only enable workers.dev on explicit opt-in.
const subdomainResult = await cfApi(`${apiBase}/workers/scripts/${opts.name}/subdomain`, cfHeaders, {
  method: "POST",
  body: JSON.stringify({
    enabled: Boolean(opts.allowWorkersDev),
    previews_enabled: false,
  }),
});
console.log(
  `Subdomain policy set for '${opts.name}': enabled=${subdomainResult.enabled}, previews_enabled=${subdomainResult.previews_enabled}`,
);

let workerUrl = "";
let controlAccessHeaders = {};
let workerAccessHeaders = null;

if (opts.hostname) {
  const zone = await findZoneForHostname(opts.hostname, cfHeaders);
  if (opts.routeMode === "custom-domain") {
    await ensureCustomDomain(apiBase, zone, opts.hostname, opts.name, cfHeaders);
    console.log(`Attached Workers Custom Domain '${opts.hostname}' in zone '${zone.name}' -> '${opts.name}'`);
  } else {
    await ensureWildcardProxiedRoute(zone, opts.hostname, opts.name, cfHeaders, opts.skipDns);
    console.log(
      `Bound wildcard-proxied route '${opts.hostname}/*' in zone '${zone.name}' -> '${opts.name}'` +
        (opts.skipDns ? " (--skip-dns)" : ""),
    );
  }
  workerUrl = `https://${opts.hostname}`;

  if (opts.configureAccess) {
    const ctrlIdFile = join(opts.configDir, "gateway-cf-access-control.id");
    const ctrlSecretFile = join(opts.configDir, "gateway-cf-access-control.secret");
    const wrkIdFile = join(opts.configDir, "gateway-cf-access-worker.id");
    const wrkSecretFile = join(opts.configDir, "gateway-cf-access-worker.secret");

    const ctrlTok = await ensureServiceToken(
      apiBase,
      cfHeaders,
      `${opts.name}-control`,
      ctrlIdFile,
      ctrlSecretFile,
    );
    const wrkTok = await ensureServiceToken(
      apiBase,
      cfHeaders,
      `${opts.name}-worker`,
      wrkIdFile,
      wrkSecretFile,
    );

    // Path-scoped Access app #1: `/control/*` allows ONLY `kata-control`'s Service Token.
    await ensureAccessAppWithServicePolicy(apiBase, cfHeaders, {
      appName: `${opts.name} (control)`,
      domain: `${opts.hostname}/control/*`,
      policyName: "kata-control-service-auth",
      allowedTokenIds: [ctrlTok.id],
    });
    // Root Access app #2: `/v1/*` and `/healthz` allow worker & control Service Tokens.
    await ensureAccessAppWithServicePolicy(apiBase, cfHeaders, {
      appName: `${opts.name} (proxy)`,
      domain: opts.hostname,
      policyName: "kata-gateway-service-auth",
      allowedTokenIds: [wrkTok.id, ctrlTok.id],
    });

    controlAccessHeaders = {
      "CF-Access-Client-Id": ctrlTok.clientId,
      "CF-Access-Client-Secret": ctrlTok.clientSecret,
    };
    workerAccessHeaders = {
      "CF-Access-Client-Id": wrkTok.clientId,
      "CF-Access-Client-Secret": wrkTok.clientSecret,
    };
    console.log(
      `Configured Cloudflare Access Service Auth for '${opts.hostname}' (control token files: ${ctrlIdFile}, ${ctrlSecretFile}; worker token files: ${wrkIdFile}, ${wrkSecretFile})`,
    );
  }
} else if (opts.allowWorkersDev) {
  const sub = await cfApi(`${apiBase}/workers/subdomain`, cfHeaders);
  workerUrl = `https://${opts.name}.${sub.subdomain}.workers.dev`;
}

if (!Object.keys(controlAccessHeaders).length && opts.cfAccessClientId) {
  let secret = env.KATA_GATEWAY_CF_ACCESS_CLIENT_SECRET || env.CF_ACCESS_CLIENT_SECRET || "";
  if (opts.cfAccessClientSecretFile) {
    secret = readFileSync(opts.cfAccessClientSecretFile, "utf8").trim();
  }
  if (!secret) {
    throw new Error("--cf-access-client-id was set without --cf-access-client-secret-file or CF_ACCESS_CLIENT_SECRET");
  }
  controlAccessHeaders = {
    "CF-Access-Client-Id": opts.cfAccessClientId,
    "CF-Access-Client-Secret": secret,
  };
}

if (!workerUrl) {
  console.log(
    `Deployed '${opts.name}' with ZERO public routes (workers.dev disabled, preview_urls disabled).`,
  );
  console.log(
    `Pass --hostname <opaque>.<your-zone> --configure-access to expose behind Cloudflare Access Service Auth.`,
  );
  process.exit(0);
}

// Verify Access edge blocking & role separation when Access was configured.
if (opts.configureAccess && workerAccessHeaders) {
  await waitForStatus(
    `${workerUrl}/healthz`,
    {},
    (s) => s === 302 || s === 403,
    "Unauthenticated /healthz must be blocked by Cloudflare Access",
  );
  await waitForStatus(
    `${workerUrl}/control/v1/marks`,
    { headers: { ...workerAccessHeaders, Authorization: `Bearer ${controlToken}` } },
    (s) => s === 302 || s === 403,
    "Worker Service Token must be blocked on /control/* by Cloudflare Access",
  );
  await waitForStatus(
    `${workerUrl}/healthz`,
    { headers: workerAccessHeaders },
    (s) => s === 200,
    "Worker Service Token must reach /healthz",
  );
  console.log("Verified Cloudflare Access edge blocking (unauth blocked, worker token blocked on /control/*).");
}

const healthResp = await waitForStatus(
  `${workerUrl}/healthz`,
  { headers: controlAccessHeaders },
  (s) => s === 200,
  "Control /healthz check",
);
const healthJson = await healthResp.json();
if (!healthJson || healthJson.ok !== true) {
  throw new Error(`/healthz returned unexpected payload: ${JSON.stringify(healthJson)}`);
}

const marksResp = await waitForStatus(
  `${workerUrl}/control/v1/marks`,
  { headers: { ...controlAccessHeaders, Authorization: `Bearer ${controlToken}` } },
  (s) => s === 200,
  "GatewayDO SQLite /control/v1/marks check",
);
if (marksResp.status !== 200) {
  throw new Error(`GatewayDO SQLite check failed: HTTP ${marksResp.status}`);
}

console.log(`Deployed '${opts.name}' -> ${workerUrl}`);
console.log(
  `Healthz + GatewayDO SQLite verified OK (protocol_version=${healthJson.protocol_version}, control token file: ${opts.tokenFile})`,
);
