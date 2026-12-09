# @kata/sdk

Zero-dependency, schema-generated ESM TypeScript client for the [kata](https://github.com/N0xMare/kata) REST and Server-Sent Events (SSE) API.

- **Zero runtime dependencies** — uses native `fetch`, `ReadableStream`, and a pure-TypeScript BLAKE3 `SourceBundle` builder matching `kata-types` byte-for-byte.
- **Generated from OpenAPI 3.1** — every request, response, and SSE frame type is generated directly from `sdk/schema/kata-api.openapi.json`.
- **Requires Node.js >= 22**.

## Install

```sh
npm install @kata/sdk
```

## Quickstart

```ts
import {
  KataApiError,
  KataClient,
  KataOpRefusedError,
  buildSourceBundle,
} from "@kata/sdk";

const client = new KataClient({
  baseUrl: process.env.KATA_API_URL ?? "http://127.0.0.1:8400",
  bearerToken: process.env.KATA_API_TOKEN,
});

const workflowSource = `
work = stage(id = "work", agent = "default", prompt = "Inspect and summarize the repo")
workflow("demo", root = [work])
`;

// 1. Statically check a Starlark workflow in the server's confined eval child
const checked = await client.checkWorkflow(workflowSource, { entry: "demo.star" });
console.log("checked:", checked.name, "passed:", checked.passed);

// 2. Submit inline Starlark (auto-packed into a BLAKE3 SourceBundle)
const created = await client.submitWorkflow(workflowSource, { entry: "demo.star" });
console.log("submitted:", created.id, created.status);

// Or pack a multi-file SourceBundle explicitly:
const bundle = buildSourceBundle(workflowSource, { entry: "demo.star" });
console.log("bundle digest:", bundle.digest);

// 3. Observe execution status, graph, timeline, and live SSE stream
const record = await client.getExecution(created.id);
const graph = await client.executionGraph(created.id);
const timeline = await client.executionTimeline(created.id, { maxLogBytes: 4096 });
console.log(record.status, graph.nodes.length, timeline.events.length);

const controller = new AbortController();
setTimeout(() => controller.abort(), 5_000);
for await (const frame of client.streamEvents({
  executionId: created.id,
  cockpit: true,
  since: 0,
  signal: controller.signal,
})) {
  if (frame.event === "ledger") {
    console.log("ledger seq", frame.id, frame.data.stage_name, frame.data.new_status.kind);
  } else if (frame.event === "escrow") {
    console.log("remaining microdollars:", frame.data.remaining_microdollars);
  }
}

// 4. Approve pending gates and inspect candidate diffs
for (const gate of await client.listApprovals()) {
  if (gate.execution_id === created.id) {
    await client.approve(gate.execution_id, gate.assignment_id);
  }
}

const diff = await client.executionDiff(created.id);
if (diff.available) {
  console.log("changed files:", diff.changed_files);
  console.log(diff.diff);
}
```

## Errors

- `KataApiError` — HTTP 4xx/5xx responses with `status`, `code`, `serverMessage`, and parsed `body`.
- `KataOpRefusedError` — structured refusals from `POST /api/v1/ops/*` (`checkWorkflow`) with `operation`, `code`, `serverMessage`, and `retryable`.
- `KataError` — client-side validation errors (unsafe URLs, bearer tokens, or path segments).

## License

Dual-licensed under [MIT](https://github.com/N0xMare/kata/blob/main/LICENSE-MIT) or [Apache-2.0](https://github.com/N0xMare/kata/blob/main/LICENSE-APACHE), at your option.
