# kata-sdk

Zero-dependency, schema-generated Python 3.11+ client for the [kata](https://github.com/N0xMare/kata) REST and Server-Sent Events (SSE) API.

- **Zero runtime dependencies** — uses Python standard library `http.client`, `urllib.parse`, and a pure-Python BLAKE3 `SourceBundle` builder matching `kata-types` byte-for-byte.
- **Generated from OpenAPI 3.1** — every request, response, and SSE frame type is generated directly from `sdk/schema/kata-api.openapi.json` as frozen dataclasses and `Literal` unions, with PEP 561 `py.typed` typing support.
- **Requires Python >= 3.11**.

## Install

With [uv](https://docs.astral.sh/uv/):

```sh
uv add kata-sdk
```

With pip:

```sh
pip install kata-sdk
```

## Quickstart

```python
import os

from kata_sdk import (
    KataApiError,
    KataClient,
    KataOpRefusedError,
    SseEventFrameEscrow,
    SseEventFrameLedger,
    build_source_bundle,
)

client = KataClient(
    os.environ.get("KATA_API_URL", "http://127.0.0.1:8400"),
    bearer_token=os.environ.get("KATA_API_TOKEN"),
)

workflow_source = """
work = stage(id = "work", agent = "default", prompt = "Inspect and summarize the repo")
workflow("demo", root = [work])
"""

# 1. Statically check a Starlark workflow in the server's confined eval child
checked = client.check_workflow(workflow_source, entry="demo.star")
print("checked:", checked.name, "passed:", checked.passed)

# 2. Submit inline Starlark (auto-packed into a BLAKE3 SourceBundle)
created = client.submit_workflow(workflow_source, entry="demo.star")
print("submitted:", created.id, created.status)

# Or pack a multi-file SourceBundle explicitly:
bundle = build_source_bundle(workflow_source, entry="demo.star")
print("bundle digest:", bundle.digest)

# 3. Observe execution status, graph, timeline, and live SSE stream
record = client.get_execution(created.id)
graph = client.execution_graph(created.id)
timeline = client.execution_timeline(created.id, max_log_bytes=4096)
print(record.status, len(graph.nodes), len(timeline.events))

stream = client.stream_events(execution_id=created.id, cockpit=True, since=0, timeout=5.0)
try:
    for frame in stream:
        if isinstance(frame, SseEventFrameLedger):
            print("ledger seq", frame.id, frame.data.stage_name, frame.data.new_status.kind)
        elif isinstance(frame, SseEventFrameEscrow):
            print("remaining microdollars:", frame.data.remaining_microdollars)
finally:
    stream.close()

# 4. Approve pending gates and inspect candidate diffs
for gate in client.list_approvals():
    if gate.execution_id == created.id:
        client.approve(gate.execution_id, gate.assignment_id)

diff = client.execution_diff(created.id)
if diff.available:
    print("changed files:", diff.changed_files)
    print(diff.diff)
```

## Errors

- `KataApiError` — HTTP 4xx/5xx responses with `status`, `code`, `server_message`, and parsed `body`.
- `KataOpRefusedError` — structured refusals from `POST /api/v1/ops/*` (`check_workflow`) with `operation`, `code`, `server_message`, and `retryable`.
- `KataError` — client-side validation errors (unsafe URLs, bearer tokens, or path segments).

## License

Dual-licensed under [MIT](https://github.com/N0xMare/kata/blob/main/LICENSE-MIT) or [Apache-2.0](https://github.com/N0xMare/kata/blob/main/LICENSE-APACHE), at your option.
