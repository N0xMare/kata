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
 *   - With `--hostname <fqdn>`:
 *       - `--route-mode custom-domain` (default): attaches a Workers Custom Domain
 *         via `PUT /accounts/:id/workers/domains` (no `Zone:DNS:Edit` needed).
 *       - `--route-mode wildcard-route`: creates a proxied `AAAA 100::` DNS record
 *         (skip with `--skip-dns`) + Workers Route `<fqdn>/*`.
 *   - With `--configure-access`, idempotently configures a Cloudflare Access Service
 *     Auth app on `<fqdn>`, saves the token `0600` under `--config-dir`, and binds
 *     `CF_ACCESS_SERVICE_CLIENT_ID` / `CF_ACCESS_SERVICE_CLIENT_SECRET` into the Worker.
 *   - Refuses deploy fail-closed when `REQUIRE_CF_ACCESS !== "false"` and neither
 *     service-token credentials nor JWT (`CF_ACCESS_TEAM_DOMAIN` + `CF_ACCESS_AUD`)
 *     are configured.
 *
 * Usage:
 *   node cloudflare/control/deploy.mjs [--dry-run] [--name kata-control] \
 *     [--wasm target/wasm32-wasip1/release/kata-control-wasm.wasm] \
 *     [--hostname <fqdn>] [--route-mode custom-domain|wildcard-route] [--skip-dns] \
 *     [--configure-access] [--config-dir ~/.config/kata] [--allow-workers-dev]
 */

import { execFileSync } from "node:child_process";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { stripTypeScriptTypes } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { assertSansIoWasmImports } from "./src/wasm-bridge.ts";
import {
  parseControlAgentsJson,
  parseGatewayTunnelDataUrls,
  parsePinnedGatewayPubkeys,
} from "./src/control-do.ts";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const WASM_RELEASE_PATH = join(
  REPO_ROOT,
  "target",
  "wasm32-wasip1",
  "wasm-release",
  "kata-control-wasm.wasm",
);
const DEFAULT_WASM_PATH = existsSync(WASM_RELEASE_PATH)
  ? WASM_RELEASE_PATH
  : join(REPO_ROOT, "target", "wasm32-wasip1", "release", "kata-control-wasm.wasm");

function isHex64(value) {
  return typeof value === "string" && /^[0-9a-fA-F]{64}$/.test(value.trim());
}

function parseArgs(argv) {
  const defaultConfigDir = join(process.env.HOME || tmpdir(), ".config", "kata");
  const opts = {
    dryRun: false,
    name: process.env.CF_CONTROL_WORKER_NAME || "kata-control",
    wasmPath: process.env.KATA_CONTROL_WASM_PATH || DEFAULT_WASM_PATH,
    hostname: (process.env.CF_CONTROL_HOSTNAME || "").trim().toLowerCase().replace(/\.$/, ""),
    routeMode: process.env.CF_CONTROL_ROUTE_MODE || "custom-domain",
    skipDns: false,
    configureAccess: false,
    configDir: defaultConfigDir,
    allowWorkersDev: false,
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
    } else if (arg === "--wasm" && argv[i + 1]) {
      opts.wasmPath = resolve(argv[++i]);
    } else if (arg === "--hostname" && argv[i + 1]) {
      opts.hostname = argv[++i].trim().toLowerCase().replace(/\.$/, "");
    } else if (arg === "--route-mode" && argv[i + 1]) {
      opts.routeMode = argv[++i].trim();
    } else if (arg === "--config-dir" && argv[i + 1]) {
      opts.configDir = argv[++i];
    } else if (arg === "--help" || arg === "-h") {
      console.log(
        "Usage: node cloudflare/control/deploy.mjs [--dry-run] [--name kata-control] " +
          "[--wasm <path.wasm>] [--hostname <fqdn>] [--route-mode custom-domain|wildcard-route] " +
          "[--skip-dns] [--configure-access] [--config-dir <dir>] [--allow-workers-dev]",
      );
      process.exit(0);
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }
  if (!["custom-domain", "wildcard-route"].includes(opts.routeMode)) {
    throw new Error(
      `Invalid --route-mode '${opts.routeMode}': expected 'custom-domain' or 'wildcard-route'`,
    );
  }
  if (opts.configureAccess && !opts.hostname) {
    throw new Error("--configure-access requires --hostname <fqdn>");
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

function writeSecretFile(path, content) {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, `${content.trim()}\n`, { mode: 0o600 });
  chmodSync(path, 0o600);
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

async function ensureWildcardProxiedRoute(zone, hostname, scriptName, cfHeaders, skipDns) {
  const zoneBase = `https://api.cloudflare.com/client/v4/zones/${zone.id}`;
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
          comment: `kata-control route placeholder for Worker '${scriptName}'`,
        }),
      });
    }
  }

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

async function ensureServiceToken(apiBase, cfHeaders, tokenName, idFile, secretFile) {
  const existingTokens = await cfApi(`${apiBase}/access/service_tokens`, cfHeaders);
  const existing = existingTokens.find((t) => t.name === tokenName);
  if (existing && existsSync(idFile) && existsSync(secretFile)) {
    const localId = readFileSync(idFile, "utf8").trim();
    const localSecret = readFileSync(secretFile, "utf8").trim();
    if (localId === existing.client_id && localSecret.length >= 16) {
      return { id: existing.id, clientId: localId, clientSecret: localSecret };
    }
  }
  if (existing) {
    const rotated = await cfApi(
      `${apiBase}/access/service_tokens/${existing.id}/rotate`,
      cfHeaders,
      { method: "POST" },
    );
    writeSecretFile(idFile, rotated.client_id);
    writeSecretFile(secretFile, rotated.client_secret);
    return { id: rotated.id, clientId: rotated.client_id, clientSecret: rotated.client_secret };
  }
  const created = await cfApi(`${apiBase}/access/service_tokens`, cfHeaders, {
    method: "POST",
    body: JSON.stringify({ name: tokenName }),
  });
  writeSecretFile(idFile, created.client_id);
  writeSecretFile(secretFile, created.client_secret);
  return { id: created.id, clientId: created.client_id, clientSecret: created.client_secret };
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
  let lastErr = "";
  // Brand-new Workers Custom Domains can take ~10-60s for edge DNS + TLS cert
  // issuance; poll up to 90s before failing.
  for (let i = 0; i < 45; i += 1) {
    try {
      const r = await fetch(url, { redirect: "manual", ...init });
      lastStatus = r.status;
      lastErr = "";
      if (expectStatus(r.status)) {
        return r;
      }
    } catch (err) {
      lastErr = err instanceof Error ? err.message : String(err);
    }
    await new Promise((res) => setTimeout(res, 2000));
  }
  throw new Error(
    `${label} failed at ${url}: last HTTP status ${lastStatus}${lastErr ? ` (${lastErr})` : ""}`,
  );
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

function loadBundledWebAssetsModule(dryRun) {
  const candidates = [
    join(REPO_ROOT, "crates", "api", "web-dist"),
    join(REPO_ROOT, "target", "web-dist"),
  ];
  let indexHtml = "";
  let appJs = "";
  let appCss = "";
  let sourceDir = "<stub>";
  for (const dir of candidates) {
    const htmlPath = join(dir, "index.html");
    const jsPath = join(dir, "assets", "app.js");
    const cssPath = join(dir, "assets", "app.css");
    if (existsSync(htmlPath) && existsSync(jsPath) && existsSync(cssPath)) {
      indexHtml = readFileSync(htmlPath, "utf8");
      appJs = readFileSync(jsPath, "utf8");
      appCss = readFileSync(cssPath, "utf8");
      sourceDir = dir;
      break;
    }
  }
  const bundled = Boolean(indexHtml && appJs && appCss);
  if (!dryRun && !bundled) {
    throw new Error(
      `Cockpit UI bundle not found in ${candidates.join(" or ")}. ` +
        `Build web-dist (e.g. \`just web-dist-build\`) before deploying (use --dry-run to syntax-check without UI assets).`,
    );
  }
  const code = `export default ${JSON.stringify({ indexHtml, appJs, appCss })};\n`;
  return { code, sourceDir, bundled };
}

const workerPlaceholder = "const BUNDLED_CONTROL_WASM";
const webAssetsPlaceholder = "const BUNDLED_WEB_ASSETS";
const webAssetsBundle = loadBundledWebAssetsModule(opts.dryRun);
const modules = {
  "types.js": compileModule("cloudflare/control/src/types.ts", []),
  "wasm-bridge.js": compileModule("cloudflare/control/src/wasm-bridge.ts", []),
  "r2-presign.js": compileModule("cloudflare/control/src/r2-presign.ts", []),
  "crypto-utils.js": compileModule("cloudflare/control/src/crypto-utils.ts", [
    ["./r2-presign.ts", "./r2-presign.js"],
    ["./types.ts", "./types.js"],
  ]),
  "web-assets.js": webAssetsBundle.code,
  "control-do.js": compileModule("cloudflare/control/src/control-do.ts", [
    ["./wasm-bridge.ts", "./wasm-bridge.js"],
    ["./r2-presign.ts", "./r2-presign.js"],
    ["./types.ts", "./types.js"],
    ["./crypto-utils.ts", "./crypto-utils.js"],
  ]),
  "worker.js": compileModule("cloudflare/control/src/worker.ts", [
    ["./control-do.ts", "./control-do.js"],
  ])
    .replace(
      /const BUNDLED_CONTROL_WASM\b[^;]*;/,
      'import BUNDLED_CONTROL_WASM from "./control_wasm.wasm";',
    )
    .replace(
      /const BUNDLED_WEB_ASSETS\b[^;]*;/,
      'import BUNDLED_WEB_ASSETS from "./web-assets.js";',
    ),
};
if (!modules["worker.js"].includes('import BUNDLED_CONTROL_WASM from "./control_wasm.wasm";')) {
  throw new Error(
    `Failed to bind ./control_wasm.wasm ESM import into worker.js (missing ${workerPlaceholder})`,
  );
}
if (!modules["worker.js"].includes('import BUNDLED_WEB_ASSETS from "./web-assets.js";')) {
  throw new Error(
    `Failed to bind ./web-assets.js ESM import into worker.js (missing ${webAssetsPlaceholder})`,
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
    `Dry-run OK for Worker '${opts.name}' (previews_enabled=false, workers_dev=${opts.allowWorkersDev}, ` +
      `hostname=${opts.hostname || "<none>"}, route_mode=${opts.routeMode}, wasm=${opts.wasmPath}; no Cloudflare API calls made).`,
  );
  process.exit(0);
}

const env = loadEnv();
const cfToken = env.CLOUDFLARE_API_KEY;
const accountId = env.CLOUDFLARE_ACCOUNT_ID;
if (!cfToken) throw new Error("Missing CLOUDFLARE_API_KEY (set in environment or .env)");
if (!accountId) throw new Error("Missing CLOUDFLARE_ACCOUNT_ID (set in environment or .env)");
if (!isHex64(env.KATA_CONTROL_SIGNING_KEY_HEX)) {
  throw new Error("Missing or invalid KATA_CONTROL_SIGNING_KEY_HEX (expected 64 hex chars)");
}
if (!isHex64(env.KATA_API_VERIFYING_KEY_HEX)) {
  throw new Error("Missing or invalid KATA_API_VERIFYING_KEY_HEX (expected 64 hex chars)");
}
if (env.KATA_EFFECTS_PEER_PUBKEYS_HEX) {
  for (const key of env.KATA_EFFECTS_PEER_PUBKEYS_HEX.split(",")
    .map((s) => s.trim())
    .filter(Boolean)) {
    if (!isHex64(key)) {
      throw new Error("Invalid KATA_EFFECTS_PEER_PUBKEYS_HEX entry (expected 64 hex chars)");
    }
  }
}
if (env.KATA_GATEWAY_PEER_PUBKEYS_HEX) {
  // Validates '<gateway_id>=<64-hex-pubkey>' entries and refuses unbound bare keys or duplicates.
  parsePinnedGatewayPubkeys(env.KATA_GATEWAY_PEER_PUBKEYS_HEX);
}
if (env.KATA_GATEWAY_TUNNEL_DATA_URLS) {
  parseGatewayTunnelDataUrls(env.KATA_GATEWAY_TUNNEL_DATA_URLS);
}
if (env.KATA_AGENTS_JSON) {
  parseControlAgentsJson(env.KATA_AGENTS_JSON);
}

const requireCfAccess = (env.REQUIRE_CF_ACCESS ?? "true").trim().toLowerCase() !== "false";

const cfHeaders = {
  Authorization: `Bearer ${cfToken}`,
  "user-agent": "kata-deploy/0.0.4",
};
const apiBase = `https://api.cloudflare.com/client/v4/accounts/${accountId}`;

let serviceClientId = (env.CF_ACCESS_SERVICE_CLIENT_ID ?? "").trim();
let serviceClientSecret = (env.CF_ACCESS_SERVICE_CLIENT_SECRET ?? "").trim();
let accessTeamDomain = (env.CF_ACCESS_TEAM_DOMAIN ?? "").trim();
let accessAud = (env.CF_ACCESS_AUD ?? "").trim();
let mintedAccessToken = null;

if (opts.configureAccess) {
  const idFile = join(opts.configDir, "control-cf-access.id");
  const secretFile = join(opts.configDir, "control-cf-access.secret");
  mintedAccessToken = await ensureServiceToken(
    apiBase,
    cfHeaders,
    `${opts.name}-service`,
    idFile,
    secretFile,
  );
  serviceClientId = mintedAccessToken.clientId;
  serviceClientSecret = mintedAccessToken.clientSecret;
  console.log(
    `Ensured Cloudflare Access service token '${opts.name}-service' (files: ${idFile}, ${secretFile})`,
  );
  if (opts.hostname) {
    const app = await ensureAccessAppWithServicePolicy(apiBase, cfHeaders, {
      appName: `${opts.name} (control plane)`,
      domain: opts.hostname,
      policyName: "kata-control-service-auth",
      allowedTokenIds: [mintedAccessToken.id],
    });
    if (!accessAud && typeof app?.aud === "string" && app.aud.trim()) {
      accessAud = app.aud.trim();
    }
    if (!accessTeamDomain) {
      try {
        const org = await cfApi(`${apiBase}/access/organizations`, cfHeaders);
        if (typeof org?.auth_domain === "string" && org.auth_domain.trim()) {
          accessTeamDomain = org.auth_domain.trim();
        }
      } catch {
        // Token lacks `Access: Organizations` scope; Cloudflare Access serves
        // the exact account RSA JWKS directly at `https://<hostname>/cdn-cgi/access/certs`.
      }
      if (!accessTeamDomain) {
        accessTeamDomain = opts.hostname;
      }
    }
    console.log(`Configured Cloudflare Access Service Auth app on '${opts.hostname}'`);
  }
}

const hasServiceToken = Boolean(serviceClientId && serviceClientSecret);
const hasJwtConfig = Boolean(accessTeamDomain && accessAud);
if (Boolean(serviceClientId) !== Boolean(serviceClientSecret)) {
  throw new Error(
    "CF_ACCESS_SERVICE_CLIENT_ID and CF_ACCESS_SERVICE_CLIENT_SECRET must both be set together",
  );
}
if (Boolean(accessTeamDomain) !== Boolean(accessAud)) {
  throw new Error("CF_ACCESS_TEAM_DOMAIN and CF_ACCESS_AUD must both be set together");
}
if (requireCfAccess && !hasServiceToken && !hasJwtConfig) {
  throw new Error(
    "Refusing fail-open deploy: REQUIRE_CF_ACCESS=true requires either " +
      "(CF_ACCESS_SERVICE_CLIENT_ID + CF_ACCESS_SERVICE_CLIENT_SECRET or --configure-access) " +
      "or (CF_ACCESS_TEAM_DOMAIN + CF_ACCESS_AUD)",
  );
}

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
    text: requireCfAccess ? "true" : "false",
  },
  {
    type: "secret_text",
    name: "KATA_CONTROL_SIGNING_KEY_HEX",
    text: env.KATA_CONTROL_SIGNING_KEY_HEX.trim().toLowerCase(),
  },
  {
    type: "secret_text",
    name: "KATA_API_VERIFYING_KEY_HEX",
    text: env.KATA_API_VERIFYING_KEY_HEX.trim().toLowerCase(),
  },
];

if (hasServiceToken) {
  bindings.push({
    type: "secret_text",
    name: "CF_ACCESS_SERVICE_CLIENT_ID",
    text: serviceClientId,
  });
  bindings.push({
    type: "secret_text",
    name: "CF_ACCESS_SERVICE_CLIENT_SECRET",
    text: serviceClientSecret,
  });
}
if (hasJwtConfig) {
  bindings.push({ type: "plain_text", name: "CF_ACCESS_TEAM_DOMAIN", text: accessTeamDomain });
  bindings.push({ type: "plain_text", name: "CF_ACCESS_AUD", text: accessAud });
}
for (const optPlain of [
  "R2_ENDPOINT",
  "R2_BUCKET",
  "R2_REGION",
  "KATA_EXPECTED_RELEASE",
  "DEFAULT_ENVIRONMENT_ID",
  "DEFAULT_PLATFORM_ID",
  "KATA_GATEWAY_TUNNEL_DATA_URLS",
  "KATA_AGENTS_JSON",
  "KATA_CF_ACCESS_OWNER_EMAILS",
]) {
  if (env[optPlain]) {
    bindings.push({ type: "plain_text", name: optPlain, text: env[optPlain].trim() });
  }
}
for (const optSecret of [
  "KATA_EFFECTS_PEER_PUBKEYS_HEX",
  "KATA_GATEWAY_PEER_PUBKEYS_HEX",
  "KATA_GATEWAY_CONTROL_TOKEN",
  "KATA_EXPECTED_EXECUTOR_TERM_HEX",
  "KATA_GITHUB_WEBHOOK_SECRET",
  "KATA_CONTENT_PLANE_TOKEN",
  "R2_ACCESS_KEY_ID",
  "R2_SECRET_ACCESS_KEY",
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
  `Subdomain policy set for '${opts.name}': enabled=${subdomainResult.enabled}, previews_enabled=${subdomainResult.previews_enabled}`,
);

let workerUrl = "";
if (opts.hostname) {
  const zone = await findZoneForHostname(opts.hostname, cfHeaders);
  if (opts.routeMode === "custom-domain") {
    await ensureCustomDomain(apiBase, zone, opts.hostname, opts.name, cfHeaders);
    console.log(
      `Attached Workers Custom Domain '${opts.hostname}' in zone '${zone.name}' -> '${opts.name}'`,
    );
    // Allow Cloudflare's authoritative DNS record to publish before first lookup
    // so local stub resolvers (systemd-resolved) do not cache a premature NXDOMAIN.
    await new Promise((res) => setTimeout(res, 6000));
  } else {
    await ensureWildcardProxiedRoute(zone, opts.hostname, opts.name, cfHeaders, opts.skipDns);
    console.log(
      `Bound wildcard-proxied route '${opts.hostname}/*' in zone '${zone.name}' -> '${opts.name}'` +
        (opts.skipDns ? " (--skip-dns)" : ""),
    );
  }
  workerUrl = `https://${opts.hostname}`;
} else if (opts.allowWorkersDev) {
  const sub = await cfApi(`${apiBase}/workers/subdomain`, cfHeaders);
  workerUrl = `https://${opts.name}.${sub.subdomain}.workers.dev`;
}

if (!workerUrl) {
  console.log(
    `Deployed '${opts.name}' with control_wasm.wasm (${wasmBytes.length} bytes) and ZERO public routes (workers.dev disabled, preview_urls disabled).`,
  );
  process.exit(0);
}

const healthHeaders = hasServiceToken
  ? { "CF-Access-Client-Id": serviceClientId, "CF-Access-Client-Secret": serviceClientSecret }
  : {};
const healthResp = await waitForStatus(
  `${workerUrl}/api/v1/health`,
  { headers: healthHeaders },
  (s) => s === 200,
  "ControlDO /api/v1/health check",
);
const healthJson = await healthResp.json();
if (!healthJson || (healthJson.ok !== true && healthJson.status !== "ok")) {
  throw new Error(`/api/v1/health returned unexpected payload: ${JSON.stringify(healthJson)}`);
}
console.log(
  `Deployed '${opts.name}' -> ${workerUrl} (control_wasm.wasm=${wasmBytes.length} bytes, schema_version=${healthJson.schema_version})`,
);
