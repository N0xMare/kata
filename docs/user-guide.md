# kata User & Operator Guide

This guide covers authoring Starlark workflows, configuring `kata-control` and `kata-worker`, running Topology A (all-Linux) and Topology B (Cloudflare R2 + Workers Model Gateway), choosing between rootless OCI and Firecracker KVM isolation, and managing durable state.

---

## 1. Execution Model & Topologies

Every kata deployment separates four concerns:

1. **Control Plane (`kata-control`)** — holds all durable SQLite state, compiles Starlark packs into content-hashed IR, schedules capsules strictly by isolation class, mints short-lived spend slices, and orchestrates recovery on restart.
2. **Effects Plane (`kata-effects`)** — owns the `jj`/git repository and forge (`gh`) operations. Executes signed RPCs from `kata-control` using idempotent `forge_intents` permits ([ADR 0002](spec/0002-effect-permits.md)).
3. **Model Gateway (`kata-gateway` or `cloudflare/gateway/`)** — holds all LLM provider API keys (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`), verifies per-request Ed25519 worker signatures, enforces slice budgets, and records authoritative per-request marks that `kata-control` adopts into `operational.db`.
4. **Execution Workers (`kata-worker`)** — stateless, credential-free Linux nodes that execute capsules under delegated cgroup v2 (`kata-capsules.slice`) using either:
   - **Rootless OCI (`--isolation oci`)**: pinned `youki` 0.7.0 + seccomp filter + AppArmor profile.
   - **Firecracker KVM (`--isolation microvm`)**: pinned Firecracker 1.16.1 + PVH Linux 6.18.53 + cached read-only Nix `erofs` rootfs + `virtio-vsock` transport (zero hardware NICs on `net = "offline"`, loopback `lo` up via `NETLINK_ROUTE` for hermetic `127.0.0.1` tests).

### Topology A vs. Topology B ([ADR 0005](spec/0005-two-topology-protocols.md))

| Plane | Topology A (All-Linux Native) | Topology B (Cloudflare Hybrid) |
|---|---|---|
| **Control & Effects** | `kata-control` + `kata-effects` | `kata-control` + `kata-effects` |
| **Content Plane (CAS)** | Local HTTP/h2 CAS broker (`--content-plane-listen`) | Direct worker SigV4 presigned GET/PUT to Cloudflare R2 (`--r2-endpoint`, `--r2-bucket`) |
| **Model Gateway** | Local `kata-gateway` binary (`--gateway-url`) | Cloudflare Worker + SQLite `GatewayDO` (`cloudflare/gateway/deploy.mjs`) |
| **Secrets on Workers** | Zero vendor keys, zero repo/forge keys | Zero vendor keys, zero R2 keys, zero repo/forge keys |

---

## 2. Configuration (`kata.toml`)

`kata.toml` uses strict closed-door parsing (`deny_unknown_fields`): unknown keys or misspelled sections fail at load with an actionable error. See [config/kata.example.toml](../config/kata.example.toml) for a fully annotated reference.

### Node Identity & Nix Environment

Every capsule runs inside the exact Nix store closure declared under `[node.environment]`. kata never invents a toolchain or falls back to host `PATH`:

```toml
[node]
id = "kata-control-01"
data_dir = "~/.kata/data"
egress_allow = ["index.crates.io:443", "static.crates.io:443"]
capsule_memory_bytes_ceiling = 1610612736
capsule_process_count_ceiling = 512

[node.environment]
label = "kata-env"
system = "x86_64-linux"
nixpkgs_attribute = "nixpkgs#busybox"
store_paths = [
  "/nix/store/00000000000000000000000000000000-busybox-static-1.37.0"
]
path_prepend = [
  "/nix/store/00000000000000000000000000000000-busybox-static-1.37.0/bin"
]

[node.environment.integrity_policy]
verify = "nar_hash_only"
sigs_needed = 0
required_signers = []
allow_unsigned_content_addressed = true
verify_contents_at_declare = true
```

### API Server & Signed Token Auth

Loopback binds may use `type = "disabled"` for single-operator local use; enable Ed25519 scoped bearer tokens (`operate`, `approve`, `admin`) whenever exposing the API behind a tunnel:

```toml
[api]
bind = "127.0.0.1:8400"

[api.auth]
type = "signed_token"
verifying_key_env = "API_VERIFYING_KEY"
```

### Agents, Models & Credentials

kata's embedded agent harness is `nanocode` (`nanocode_anthropic` for Anthropic Messages API, `nanocode_openai` for OpenAI Responses API). Role names (`default`, `reviewer`, `gate`) map directly to `agent = "..."` in Starlark stages:

```toml
[agents.default]
adapter = "nanocode_anthropic"
credential = { mode = "api_key", source = "env:ANTHROPIC_API_KEY" }
model = "claude-sonnet-5-5"
reasoning_effort = "medium"

[agents.reviewer]
adapter = "nanocode_anthropic"
credential = { mode = "api_key", source = "env:ANTHROPIC_API_KEY" }
model = "claude-haiku-5-5"
reasoning_effort = "medium"

[agents.shell]
```

- When `kata-control` runs with `--gateway-url`, remote workers receive per-attempt Ed25519 `GatewaySliceGrant` leases and authenticate directly to the Model Gateway — **no `ANTHROPIC_API_KEY` or `OPENAI_API_KEY` is needed on `kata-control` or `kata-worker`**.
- For standalone local logins without a gateway, use `kata-worker login openai` (`credential = { mode = "subscription", source = "kata_login" }`) or `kata-worker login anthropic --api-key`.
- Custom per-model pricing rows can be declared under `[[pricing.models]]` when a model is not in the built-in Anthropic table.

### VCS, Runtime & Containment

```toml
[runtime]
max_concurrent_dispatches = 256
max_active_executions = 1024
max_active_execution_bytes = 536870912
model_reuse_max_age_secs = 604800

[workers]
dispatch_deadline_ms = 30000
assignment_start_deadline_ms = 900000
heartbeat_interval_ms = 10000
heartbeat_grace_ms = 30000
max_workers = 4

[vcs]
jj_repo = ".."
trunk = "main"

[containment]
require_contained_model_stages = true
```

### Legacy Standalone Worker Config

A standalone local-socket worker daemon reads its main's `cas.db` read-only via `main_data_dir`:

```toml
# kata-worker config
main_data_dir = "/home/you/.local/share/kata"
```

---

## 3. Authoring Starlark Workflows

Workflows are pure, machine-independent Starlark files (no host paths, no branch literals).

### Sandbox Profiles & Isolation Classes

Every stage declares a workspace view (`"ro"` default, or `"rw"`), network posture (`"offline"` default, or `"host"` restricted to `[node] egress_allow`), and optional isolation class (`"oci"` default, or `"microvm"`):

```python
fc_rw = sandbox_profile(
    workspace = "rw",
    net = "offline",
    isolation = "microvm",
    image = {"memory_mb": 512, "pids": 128},
)

fc_ro = sandbox_profile(
    workspace = "ro",
    net = "offline",
    isolation = "microvm",
)
```

- **Zero weaker fallback:** A stage declaring `isolation = "microvm"` is strictly routed to workers advertising `isolation:microvm`. If only OCI workers are enrolled, dispatch refuses fail-closed with `isolation_class_unavailable`.
- **Capsule bounds:** `image = {"memory_mb": N, "pids": M}` authors the capsule's memory bound (MiB) and process-count bound (`pids.max`); each defaults to the node's capsule default (512 MiB, 64 processes) when omitted, `0` or an unknown key is refused at load, and a bound strictly over `[node] capsule_memory_bytes_ceiling` / `capsule_process_count_ceiling` (or the stage's named profile's `[node.profile_ceilings.<name>]` override) is refused at check as `capsule_budget_over_node_ceiling`. Under `isolation = "microvm"` the process bound is recorded but the Firecracker guest does not enforce a `pids.max` today. `image.ref` and `image.cpus` are refused (`per_stage_image_unsupported_under_oci`).
- **Read-only enforcement:** A `workspace = "ro"` stage that mutates `/work` (outside `.gitignore`) fails cleanly and applies nothing. (For Python test runs in `ro` stages, pass `PYTHONDONTWRITEBYTECODE=1 python3 -B`.)

### Stages, Contracts, Loops & Validation Criteria

- **Deterministic shell stages:** `agent = "shell"` with `run = "..."`. Structured JSON printed to stdout populates `outputs` / `produces` contracts; artifacts written to `/out` are captured into CAS.
- **Agent turns:** `agent = "default"` (or `"reviewer"`, `"gate"`) with `prompt = "..."`. The agent loop runs in the worker while all file/shell tools execute inside the isolated capsule via static `kata-toolhost`.
- **Loops:** `loop(body = sequence(implement, verify), gate = review, max_iterations = 3, on_exhaustion = "escalate")`. Inside prompts, use `{{ review.iteration }}`, `{{ review.feedback }}`, `{{ stages.<id>.parsed.<field> }}`, and `{{ workspace.changed_files }}`.
- **Required validation criteria:** Attach `validation_criteria = [validation_criterion(..., required = True)]` to `workflow(...)`; `kata promote` refuses to land an execution unless every required criterion passed.

Browse [workflows/examples/](../workflows/examples/README.md) for complete patterns (`gate-fix-loop.star`, `code-review-loop.star`, `branch-routing.star`, `human-gate-approval.star`, `fanout-merge.star`).

### Editor support (`kata lsp`)

`kata lsp` is a Language Server Protocol server (JSON-RPC 2.0 over stdio, full text sync) for `.star` packs; point any LSP client at the command `kata lsp --stdio` for the `starlark` language. It runs no node and needs no API:

- **Diagnostics** compile the open buffer exactly as `kata check <pack.star>` does (node-less; `load(..)` resolves against the workflow library roots plus the pack's own directory) and report the refusal at the span the compiler names — a syntax error, a Starlark eval error, a collect-all DSL definition error, or a failure inside a loaded helper on the line that called it. A pack that checks reports its verifier diagnostics plus these lints: `agent_stage_unbounded` (warning: no `token_bound`/`cost_bound`/`time_bound` or `cost_budget` covers an agent stage), `agent_stage_spend_unbounded` (hint: bounded by time alone), `shell_stage_network_egress` (warning: a shell stage authoring `net = "host"`), `shell_stage_whole_tree_reads` (hint: no `reads` closure), `shell_stage_hand_built_json` (hint: JSON assembled with `printf`/`tr`/`echo` instead of `shell_capture_stage` / `capture =`), and `writable_stage_not_worktree_isolated` (warning).
- **Hover** shows a builtin's signature, docstring, parameters and closed values from the DSL catalog (`kata workflows schema`), and a `load(..)`ed or `kata/std.star` helper's signature from its `def`.
- **Completion** offers builtins and helpers (an unloaded `kata/std.star` helper brings its `load(..)`), the keywords of the call under the cursor, and the closed values of the slot it is in (`capture = "`, `field("`, `reads = "`, ...).

---

## 4. Deploying Topology B (Cloudflare R2 + Workers Model Gateway)

### Deploy the Edge Model Gateway

With `CLOUDFLARE_ACCOUNT_ID`, `CLOUDFLARE_API_KEY`, and `ANTHROPIC_API_KEY` (and/or `OPENAI_API_KEY`) in `.env`, deploy onto a private-zone hostname behind path-scoped Cloudflare Access Service Auth (`workers.dev` and `preview_urls` stay disabled):

```sh
node cloudflare/gateway/deploy.mjs \
  --hostname <opaque-subdomain>.<your-zone> \
  --configure-access
```

This compiles `cloudflare/gateway/src/*.ts` using Node's built-in TypeScript stripping (zero `wrangler` or `npm install`), deploys the Worker + SQLite `GatewayDO`, disables `workers.dev` and per-version `preview_urls`, binds a proxied `AAAA 100::` record + Workers Route covered by Universal SSL wildcard TLS, configures two path-scoped Cloudflare Access Service Auth apps (`<hostname>/control/*` allowing only `kata-control`, and `<hostname>` allowing `kata-worker` + `kata-control`), saves all tokens owner-only (`0600`) under `~/.config/kata/`, and verifies edge blocking, role isolation, `/healthz`, and `/control/v1/marks`.

### Wire `kata-control` and `kata-worker` to R2 + Cloudflare Gateway

Start `kata-control` with R2 SigV4 credentials and its Access Service Token (held **only** by `kata-control`, never sent to workers):

```sh
export KATA_GATEWAY_CONTROL_TOKEN="$(cat ~/.config/kata/gateway-control.token)"
export KATA_GATEWAY_CF_ACCESS_CLIENT_ID="$(cat ~/.config/kata/gateway-cf-access-control.id)"
export KATA_GATEWAY_CF_ACCESS_CLIENT_SECRET_FILE="$HOME/.config/kata/gateway-cf-access-control.secret"
export KATA_R2_ACCESS_KEY_ID="<r2-access-key-id>"
export KATA_R2_SECRET_ACCESS_KEY="<r2-secret-access-key>"

kata-control serve \
  --config kata.toml \
  --effects-socket /run/kata/effects.sock \
  --gateway-url https://<opaque-subdomain>.<your-zone> \
  --content-plane-listen 0.0.0.0:8401 \
  --content-plane-token "$CP_TOKEN" \
  --r2-endpoint "https://<account-id>.r2.cloudflarestorage.com" \
  --r2-bucket kata-e2e-cas \
  --node-session-listen 0.0.0.0:8402
```

Enrolled `kata-worker` nodes pass their separate worker Access Service Token (`--gateway-cf-access-client-id` + `--gateway-cf-access-client-secret-file` / `KATA_GATEWAY_CF_ACCESS_CLIENT_ID` + `KATA_GATEWAY_CF_ACCESS_CLIENT_SECRET_FILE`, enforced owner-only `0600` — blocked from `/control/*` at Cloudflare's edge), upload/download CAS objects directly via short-lived R2 SigV4 presigned URLs (with R2 enforcing exact `content-length` and `x-amz-content-sha256`), and sign model requests with their own Ed25519 node keys.

---

## 5. Operating kata (`kata` CLI)

Common operator commands against `--api-url` (or `KATA_API_URL`):

| Command | Action |
|---|---|
| `kata check <pack.star>` | Statically compile and validate a workflow pack without running it |
| `kata run <pack.star> --watch` | Submit a SourceBundle and stream live stage transitions until terminal |
| `kata run wait <id>... [--timeout-secs <n>] [--wake-on terminal\|stage-change]` | Block on up to 32 executions at once (the `wait` operation, `POST /api/v1/ops/wait`) until any settles — or, with `stage-change`, moves a stage — or the bound elapses; prints `timed_out`, `woken_ids` and a compact snapshot of each. Exits non-zero on an elapsed bound or a woken failed/cancelled run |
| `kata run candidate-diff <id> [--path <path>] [--max-bytes <n>]` | Print what an isolated execution's candidate changed against its base (the `candidate_diff` operation, `POST /api/v1/ops/candidate_diff`): the changed files, then the unified diff, narrowed to one repo-relative file or directory and bounded by `--max-bytes` (default 32768, max 262144; a cut diff ends on a whole line and says so) |
| `kata ps` | List executions, status, worker assignment, and metered cost |
| `kata show <id>` | Inspect full execution state, stage outputs, token usage, and capsule network posture |
| `kata logs <id> [stage] [--tail-bytes <n>]` | Fetch tail-bounded output for a stage (or all stages) |
| `kata pause <id>` / `kata resume <id>` | Durably pause an execution at the next stage boundary or resume a paused execution |
| `kata approve <id>` / `kata reject <id>` | Resolve a pending human gate or escalated review loop |
| `kata cancel <id>` | Cancel an in-flight execution and fence active worker attempts |
| `kata promote <id>` | Land a completed, validated execution onto trunk via `kata-effects` |
| `kata status` / `kata workers` | Inspect control-plane status and live worker slots/capabilities |
| `kata skill install --host claude-code\|agents\|codex [--connect <url>]` | Install kata's MCP registration and authoring/operations skill into a coding agent |
| `kata mcp [--connect <url>] [--no-engine]` | Run the concurrent stdio MCP server (API-derived OPERATE tools + workstation-local `check`/`author`/catalog forms per [ADR 0004](spec/0004-mcp-workstation-local-forms.md)) |
| `kata lsp [--stdio]` | Run the Starlark language server for workflow packs over stdio (see [Editor support](#editor-support-kata-lsp)) |

Worker administration:
- `kata-worker certify --isolation oci|microvm` — verify kernel/runtime preconditions and print `executor_term`.
- `kata-control node token-create|admit|list|set-slots|revoke` — manage enrolled execution nodes and live slot ceilings.

---

## 6. Durable Formats & Upgrades

kata refuses to boot against an older durable schema rather than running silent migrations. Use `kata-control upgrade --dry-run --data-dir <dir>` to inspect a directory before upgrading.

- **The operational database is at schema 53** (stores execution lifecycles with `submitted_by`/`principal_spend_cap_micros`, `execution_pauses` durable pause latches, transitions, attempts with `worker_incarnation`, `control_plane_meta` and `node_lapsed_incarnations`, `forge_intents` per-effect permits, `gateway_budget_scopes`/`gateway_slices`/`gateway_slice_scopes` escrow state scoped by `gateway_id`, `adopted_gateway_marks` keyed idempotently by `(gateway_id, gateway_generation, mark_seq)`, and `api_audit_log`). A data directory at any other schema is refused at boot: `operational.db schema version <n> is not the clean runtime version 53; use a new empty data directory and preserve this directory offline`.
- **The delivery event log (`ledger_events.db`) is at schema 4.** Any other version is refused at boot: `event log schema version <n> is not the clean runtime version 4; use a new empty data directory and preserve this directory offline`.
- **The worker membrane store (`idempotency.db`) is at schema 2.**
- **The native memory store (`memory.db`) is at schema 3.** Any other version is refused at boot: `memory.db schema version <n> is not the clean runtime version 3; use a new empty data directory and preserve this directory offline`.
- **Checked programs are at schema 11** (every checked-program schema bump also bumps the operational schema).
- **The execution contract is at version 14** (forbids proxy env vars and `XDG_RUNTIME_DIR` inside agent turns; binds `nanocode_openai` / `nanocode_anthropic`, `kata_login` / `env:` credentials, and frozen git branch views).
- **Identity directories carry `IDENTITY_FORMAT = 1` (`0700`)** separated from `data_dir`: `kata-control` keeps `control.ed25519.{key,pub}` and `admission.db` (`NodeRegistry` v2); `kata-gateway` keeps `admission_mirror.db` v1 alongside `gateway.db` v2 in its data dir; `kata-worker` keeps `node.ed25519.{key,pub}`. Offline `kata-control restore` bumps `control_generation`, holds dispatch for `W`, and reconciles against the gateway revocation mirror on boot (`--no-gateway-mirror` drops all admitted node keys explicitly).
- **Release digest (`kata-release-digest`):** every daemon embeds a deterministic BLAKE3 digest over the workspace sources, `Cargo.lock`, and runtime pins (`youki`/`firecracker`), surfaced at `GET /api/v1/version` and enforced on node-session handshakes (`NODE_SESSION_PROTOCOL_VERSION = 2`).
