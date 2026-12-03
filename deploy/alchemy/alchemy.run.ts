/**
 * Alchemy Infrastructure-as-Effects stack for kata Topology B (ADR 0005 & ADR 0006).
 *
 * Provisions and wires the Cloudflare edge half of Topology B:
 *   1. Cloudflare R2 bucket (`ContentPlane`) — zero-egress SHA-256 CAS,
 *      Firecracker `env.erofs` toolchain images, and optional Nix binary cache.
 *      Decorated with `RemovalPolicy.retain()` so `alchemy destroy` never drops
 *      immutable artifacts.
 *   2. Cloudflare Model Gateway Worker + SQLite `GatewayDO` (`Gateway`) —
 *      deployed directly from `../../cloudflare/gateway/src/worker.ts` (zero
 *      duplicated runtime code), holding LLM provider API keys and the
 *      control-plane bearer token strictly as Cloudflare `secret_text` bindings.
 *
 * Boundary invariant:
 *   - Nix builds immutable host/guest artifacts (`kata-*`, `youki`, `firecracker`,
 *     `vmlinux`, `env.erofs` closures).
 *   - Alchemy provisions the Cloudflare edge + wires URLs, buckets, and secrets.
 *   - Kata's Rust engine stays 100% decoupled from Alchemy on the runtime path.
 *
 * Usage:
 *   cd deploy/alchemy
 *   npm install
 *   npm run plan                         # preview diff (read-only)
 *   npm run deploy                       # provision R2 + Gateway Worker/DO
 *   KATA_ADOPT_EXISTING=1 npx alchemy deploy --adopt
 *   npm run dev                          # local workerd + local R2 emulation
 */
import * as Cloudflare from "@alchemy.run/cloudflare";
import * as Alchemy from "alchemy";
import * as AdoptPolicy from "alchemy/AdoptPolicy";
import * as RemovalPolicy from "alchemy/RemovalPolicy";
import * as Config from "effect/Config";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";

const DEFAULT_ANTHROPIC_BASE_URL = "https://api.anthropic.com";
const DEFAULT_OPENAI_BASE_URL = "https://api.openai.com";
const DEFAULT_ORPHAN_MARK_TIMEOUT_MS = "90000";

export default Alchemy.Stack(
  "kata-topology-b",
  {
    providers: Cloudflare.providers(),
    state: Alchemy.localState(),
    secrets: [
      Alchemy.Secrets.DotEnv({ path: "../../.env" }),
      Alchemy.Secrets.ProcessEnv(),
    ],
  },
  Effect.gen(function* () {
    const stage = yield* Alchemy.Stage;
    const cfEnvEffect = yield* Cloudflare.CloudflareEnvironment;
    const cfEnv = yield* cfEnvEffect;

    const workerName = yield* Config.String("CF_WORKER_NAME").pipe(
      Config.withDefault(stage === "prod" ? "kata-gateway" : `kata-gateway-${stage}`),
    );
    const r2BucketName = yield* Config.String("R2_BUCKET").pipe(
      Config.withDefault(stage === "prod" ? "kata-cas" : `kata-cas-${stage}`),
    );
    const adoptExisting = yield* Config.Boolean("KATA_ADOPT_EXISTING").pipe(
      Config.withDefault(false),
    );

    const anthropicBaseUrl = yield* Config.String("ANTHROPIC_BASE_URL").pipe(
      Config.withDefault(DEFAULT_ANTHROPIC_BASE_URL),
    );
    const openaiBaseUrl = yield* Config.String("OPENAI_BASE_URL").pipe(
      Config.withDefault(DEFAULT_OPENAI_BASE_URL),
    );
    const orphanMarkTimeoutMs = yield* Config.String("ORPHAN_MARK_TIMEOUT_MS").pipe(
      Config.withDefault(DEFAULT_ORPHAN_MARK_TIMEOUT_MS),
    );
    const customDomain = yield* Config.option(Config.String("KATA_GATEWAY_DOMAIN"));

    // Control token & upstream LLM keys (bound as Cloudflare secret_text).
    const controlToken = yield* Config.Redacted("KATA_GATEWAY_CONTROL_TOKEN");
    const anthropicApiKey = yield* Config.option(Config.Redacted("ANTHROPIC_API_KEY"));
    const openaiApiKey = yield* Config.option(Config.Redacted("OPENAI_API_KEY"));

    // 1. Cloudflare R2 Content Plane bucket (CAS + Firecracker env.erofs + Nix cache).
    // Retained across stack teardown so artifacts are never silently deleted.
    const contentBucket = yield* Cloudflare.R2.Bucket("ContentPlane", {
      name: r2BucketName,
    }).pipe(RemovalPolicy.retain(), AdoptPolicy.adopt(adoptExisting));

    // 2. Cloudflare Model Gateway Worker + SQLite GatewayDO.
    const gatewayDo = Cloudflare.DurableObject("GatewayDO", {
      className: "GatewayDO",
      storage: "sqlite",
    });

    const gatewayWorker = yield* Cloudflare.Worker("Gateway", {
      name: workerName,
      main: "../../cloudflare/gateway/src/worker.ts",
      compatibility: { date: "2026-04-01" },
      ...(Option.isSome(customDomain) ? { domain: customDomain.value } : {}),
      env: {
        GATEWAY_DO: gatewayDo,
        ANTHROPIC_BASE_URL: anthropicBaseUrl,
        OPENAI_BASE_URL: openaiBaseUrl,
        ORPHAN_MARK_TIMEOUT_MS: orphanMarkTimeoutMs,
        KATA_GATEWAY_CONTROL_TOKEN: controlToken,
        ...(Option.isSome(anthropicApiKey) ? { ANTHROPIC_API_KEY: anthropicApiKey.value } : {}),
        ...(Option.isSome(openaiApiKey) ? { OPENAI_API_KEY: openaiApiKey.value } : {}),
      },
    }).pipe(AdoptPolicy.adopt(adoptExisting));

    return {
      stage,
      accountId: cfEnv.accountId,
      gatewayUrl: gatewayWorker.url,
      gatewayWorkerName: gatewayWorker.workerName,
      r2BucketName: contentBucket.bucketName,
      r2Endpoint: `https://${cfEnv.accountId}.r2.cloudflarestorage.com`,
    };
  }),
);
