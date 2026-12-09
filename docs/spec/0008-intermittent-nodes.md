# ADR 0008: Intermittent / Sleeping Execution Nodes

- Status: Accepted
- Date: 2026-12-09
- Scope: execution node availability classes (`AlwaysOn` vs `Intermittent`), Remote Node
  Session protocol v3, fail-closed offline-only capsule placement, kernel `cgroup.freeze`
  on disconnect with `CLOCK_BOOTTIME` suspend windows, `SettlementVerdict::LostWithoutExternalEffect`,
  and zero-budget-freeze automatic re-dispatch.
- Amends: [ADR 0003](0003-process-topology.md) §4 ("Suspend" and intake settlement).

## Context

ADR 0003 §4 assumes execution nodes are always-on Linux servers whose 20 s `CLOCK_BOOTTIME`
lease kills every capsule shortly after any disconnect, and whose unannounced host sleep
thaws processes in no fixed order. Developers and operators, however, frequently attach
intermittent machines — laptops that sleep (S3/suspend-to-RAM), desktop workstations, or
preemptible/spot nodes — to accelerate deterministic build and test stages.

Allowing an intermittent node to host arbitrary capsules violates ADR 0001 and ADR 0003's
safety boundaries:

1. **External side effects & model spend:** An `Agent` capsule (holding a Model Gateway
   slice) or a `NetPolicy::Egress` capsule (reaching external hosts) may already have
   issued irreversible external calls before a node sleeps or drops. Settling such an
   attempt after a silent timeout must remain fail-closed (`ProvenAmbiguous` /
   `DeferToMarks` with bounded-scope freeze on unclosed/unknown gateway usage).
2. **Post-settlement execution across host sleep:** If a capsule is left runnable across
   host suspend, waking after control-plane settlement lets it run in parallel with a
   re-dispatched attempt before user-space lease loops execute.
3. **Budget-freeze amplification:** Treating a lost offline deterministic build on a
   sleeping laptop as `ProvenAmbiguous` / `UncertainStop` would falsely freeze execution
   and principal spend budgets or halt workflows even though zero external effects or
   model calls could ever have occurred.

## Decision

### 1. Availability Classes & Remote Node Session Protocol v3 (`kata-node-session`)

The Remote Node Session protocol bumps to **version 3** with zero v2 fallback:

- `NODE_SESSION_PROTOCOL_VERSION = 3`
- `NODE_SESSION_DOMAIN = b"kata.node.session.v3\0"`

`NodeAvailability` defines the two signed availability classes carried inside
`NodeHelloPayload`:

```rust
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum NodeAvailability {
    #[default]
    AlwaysOn,
    Intermittent,
}
```

`NodeHelloPayload` adds two signed fields covered by the node's Ed25519 signature over
`NODE_SESSION_DOMAIN || "node-hello\0" || json(payload)`:

- `availability: NodeAvailability` (`#[serde(default)]` -> `AlwaysOn`)
- `suspend_window_ms: u64` (`#[serde(default)]` -> `0`)

Handshake validation (`RemoteNodeSessionServer::validate_and_commit_hello`) fails closed
with `ControlRefusalCode::InvalidAvailability` (`"invalid_availability"`):

| `availability` | Allowed `suspend_window_ms` | Otherwise |
| --- | --- | --- |
| `AlwaysOn` | `0` | Refused `invalid_availability` |
| `Intermittent` | `1..=MAX_SUSPEND_WINDOW_MS` (`86_400_000` ms = 24 h) | Refused `invalid_availability` |

Any wire tamper to `availability` or `suspend_window_ms` invalidates the Ed25519
signature (`invalid_signature`). Verified values propagate onto `ConnectedNodeSession` so
`kata-control` registers `AVAILABILITY_INTERMITTENT_CAPABILITY = "availability:intermittent"`
for `Intermittent` nodes and configures `ControlLeaseTracker` with effective lease window
`L_eff = L + suspend_window_ms`.

### 2. Fail-Closed Offline-Only Placement Boundary (`kata-workflow`, `kata-control`)

`kata-workflow::dispatcher` defines:

- `AVAILABILITY_INTERMITTENT_CAPABILITY = "availability:intermittent"`
- `ALWAYS_ON_WORKER_UNAVAILABLE = "always_on_worker_unavailable"`

Placement enforces a strict fail-closed partition between availability classes:

- **Eligible on `Intermittent` nodes:** **ONLY** `NetPolicy::Offline` non-agent shell
  capsules (`CapsuleProcess::Command` + `CapsuleNetwork::Offline`, zero gateway slices,
  zero external egress, zero workspace VCS/forge effects).
- **Refused on `Intermittent` nodes:** Any `Agent` stage (`CapsuleProcess::Agent`) OR
  `NetPolicy::Egress` stage (`CapsuleNetwork::Egress`) MUST exclude every worker carrying
  `availability:intermittent`. If only intermittent workers satisfy the remaining
  isolation/build-cache requirements, placement refuses fail-closed with
  `always_on_worker_unavailable` (zero fallback onto intermittent nodes).
- Workspace effects (`kata-effects`) never execute on remote worker nodes.

### 3. Kernel `cgroup.freeze` & `CLOCK_BOOTTIME` Suspend Window (`kata-worker`)

On Linux cgroup v2, `crates/worker/src/oci_cgroup.rs` provides three symlink-safe
(`symlink_metadata` + `O_NOFOLLOW`) control primitives over each active capsule's
kata-owned cgroup (`kata.oci.<container_id>/` for rootless OCI, `kata-fc-<tag>/` for
Firecracker — never freezing the sibling `provider/` cgroup so the provider's 50 ms
`CLOCK_BOOTTIME` kill loop remains active):

1. `freeze_cgroup(dir)`: writes `"1"` to `cgroup.freeze` and polls `cgroup.events` up to
   a bounded timeout until `frozen 1` is observed.
2. `thaw_cgroup(dir)`: writes `"0"` to `cgroup.freeze` and polls `cgroup.events` up to a
   bounded timeout until `frozen 0` is observed.
3. `kill_cgroup(dir)`: writes `"1"` to `cgroup.kill` (which kills frozen tasks directly
   in the kernel without thawing them).

When an `Intermittent` node loses its WebSocket transport to `kata-control` at local
`CLOCK_BOOTTIME` instant `t_disc`:

1. If `t_disc >= live_lease_deadline_ns` (lease already expired), immediately kill all
   held capsule cgroups and transition to `LeaseLapsed`.
2. Otherwise, immediately `freeze_cgroup` every active held capsule cgroup. If any freeze
   fails, fail closed: kill all held cgroups and transition to `LeaseLapsed`.
3. Extend the local reconnect and provider `LeaseUntil` deadline to
   `D_suspend = min(t_disc + S, live_lease_deadline_ns + S)` on `CLOCK_BOOTTIME` (which
   continues advancing across host S3/suspend).
4. Because `t_send <= t_recv` and `t_disc < t_send + L`,
   `D_suspend < t_send + L + S <= t_recv + (L + S) < t_recv + (L + S)*(1 + ρ) + K + slack`,
   preserving `LeaseOrder.tla::NoCapsuleAfterSettlement` across host sleep. Even if the
   host wakes well past `D_suspend`, the capsule's cgroup remains kernel-frozen until
   `cgroup.kill = 1` terminates it without running a single post-settlement instruction.
5. **Resume within window (`boottime_ns() < D_suspend`):** `kata-control` accepts
   `HelloMode::Resume`, advances the node's lease tracker, and replies with `Welcome`; the
   node calls `thaw_cgroup` on every frozen capsule cgroup and continues execution
   seamlessly, flushing buffered durable frames FIFO.
6. **Window expiry or `LeaseLapsed` / `Revoked`:** the node calls `kill_cgroup` on every
   held capsule cgroup, drains the empty subtree, sweeps stale provider cgroups, and
   (unless revoked/shutting down) reconnects with a fresh incremented-incarnation `Hello`.

Operator CLI (`kata-worker connect`) and NixOS (`nix/modules/kata-node.nix`):

- `--availability always-on|intermittent` (`KATA_NODE_AVAILABILITY`, default `always-on`)
- `--suspend-window-secs <u64>` (`KATA_NODE_SUSPEND_WINDOW_SECS`, default `1800` when
  `intermittent`, `0` when `always-on`)
- Fail-closed startup refusal when `always-on` is paired with `--suspend-window-secs > 0`,
  or when `intermittent` is paired with `0` or `> 86400`.

### 4. `SettlementVerdict::LostWithoutExternalEffect` & Zero-Budget-Freeze Auto-Retry

`crates/node-session/src/intake.rs` adds `SettlementVerdict::LostWithoutExternalEffect`
beside `ProvenNotPerformed`, `ProvenAmbiguous`, and `DeferToMarks`.

Settlement rule for an open prior-incarnation or expired-lease attempt:

| Attempt Class | External Effects / Marks | Verdict on Loss / Expiry | Budget Impact | Retry Behavior |
| --- | --- | --- | --- | --- |
| `Offline` non-agent shell (`!uses_gateway_marks && !has_external_effects`) | None | `LostWithoutExternalEffect` (on started/wiped loss) or `ProvenNotPerformed` (never started) | `StageUsage::unbilled()` (zero spend, zero budget/scope freeze) | Eligible for automatic re-dispatch on another eligible worker |
| `Agent` (gateway-marked) | Model Gateway slice | `DeferToMarks` (ADR 0003 §4–§5) | Slice revoked; unknown/unclosed freezes enclosing scopes | ADR 0003 §5 mark verdict |
| `Egress` shell / external effects | External network / effects | `ProvenAmbiguous` (ADR 0003 §4) | Fails closed (`UncertainStop` / ambiguous) | Never auto-retried |

Any attempt with external effects (`CapsuleNetwork::Egress`) or Model Gateway slices
(`uses_gateway_marks == true`) strictly retains ADR 0003 §4–§5's fail-closed settlement
and NEVER receives `LostWithoutExternalEffect`.

When `kata-workflow` settles an `Offline` non-agent shell attempt as
`LostWithoutExternalEffect`:

- `capsule_settlement.rs` records `DeliveryFailureProvenance::ProvenNotPerformed` and
  `StageUsage::unbilled()` (never `ProvenAmbiguous`, never `Unavailable` charge, zero
  budget or principal scope freeze).
- `WorkflowRunner` automatically re-dispatches the lost offline shell stage onto another
  eligible worker up to a bounded retry count (`INTERMITTENT_NODE_RERUNS = 2`) without
  operator intervention.

## Verification

- Protocol v3 constants, Ed25519 signature tamper coverage over `availability` and
  `suspend_window_ms`, fail-closed handshake validation, and `LostWithoutExternalEffect`
  intake settlement matrix in `crates/node-session`.
- CLI and NixOS contract tests in `bin/kata-worker/tests/daemon_wiring_e2e.rs` and
  `bin/kata-control/tests/nixos_module_contract.rs`.
- Live kernel rootless-`youki` freeze/thaw proof in
  `crates/worker/tests/oci_provider_live.rs`
  (`oci_cgroup_freeze_and_thaw_pauses_and_resumes_running_youki_container_live`) asserting
  `cgroup.events` (`frozen 1` -> `frozen 0`) and independent mounted-file tick pause and
  resumption.
- Multi-node host-free settlement, `CLOCK_BOOTTIME` suspend-window resume/expiry,
  offline-only placement refusal (`always_on_worker_unavailable`), zero-budget-freeze, and
  automatic re-dispatch proofs in `crates/workflow/tests/intermittent_nodes.rs`.
