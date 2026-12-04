# Performance, Size & Efficiency Baseline

Reproduce this snapshot on any Linux host with:

```bash
just perf-report      # release binary sizes + Starlark check latencies + Criterion (--quick)
just footprint-check  # release size & kata-control boot RSS ceilings (enforced in L1 gate-push)
just bench-baseline   # save full Criterion baseline (`just bench-check` guards >20% regressions)
```

Measurements below were recorded on Linux (`x86_64`, NVMe, KVM enabled, `kata` `main` post-Phase 2D).

## 1. Artifact Sizes & Memory Footprint (Enforced in L1)

| Artifact | Measured | L1 Gate Ceiling | Recipe |
| --- | ---: | ---: | --- |
| `kata` (CLI + MCP server + embedded stdlib) | **19.54 MiB** | 64 MiB | `just footprint-check` |
| `kata-control` (API + durable SQLite engine) | **33.23 MiB** | 64 MiB | `just footprint-check` |
| `kata-worker` (worker + nanocode + OCI/KVM drivers) | **54.92 MiB** | 96 MiB | `just footprint-check` |
| `kata-provider-youki` (OCI isolation helper) | **0.78 MiB** | — | — |
| `kata-provider-firecracker` (KVM VMM helper) | **1.05 MiB** | — | — |
| `kata-oci-hook` (OCI lifecycle hook) | **0.37 MiB** | — | — |
| `kata-vm-init` (static musl guest PID 1) | **0.80 MiB** | — | — |
| `kata-control` idle boot RSS (`VmRSS`) | **24 MiB** | 64 MiB | `just footprint-check` |
| `web/` dashboard production bundle (gzipped total) | **9.16 KiB** | 25 KiB | `just web-check` |
| `kata://dsl/summary` MCP resource | **6.42 KiB** | 10 KiB | `cli::mcp::tests` |

## 2. Starlark Frontend & Static IR Check Latency

End-to-end release CLI invocation (`kata check workflows/std/<pack>.star`, process spawn + Starlark eval + IR lowering + static analysis, 5 runs each):

| Canonical Pack | Min | Median | Max |
| --- | ---: | ---: | ---: |
| `ci-gate.star` | 9.8 ms | **13.3 ms** | 73.3 ms |
| `sweep.star` (parallel 3-lane DAG) | 10.1 ms | **10.8 ms** | 11.4 ms |
| `implement.star` (cyclic verify loop + commit) | 10.4 ms | **12.5 ms** | 13.4 ms |
| `review-fix.star` (cyclic review loop) | 10.1 ms | **11.5 ms** | 11.7 ms |
| `debug-fix.star` (repro + cyclic fix loop) | 10.3 ms | **11.7 ms** | 12.2 ms |

## 3. Core Engine Microbenchmarks (Criterion `--quick`)

| Benchmark | Measured Median | What It Measures |
| --- | ---: | --- |
| `validate_retry/accept` | **4.71 µs** | Structured output schema validation (pass) |
| `validate_retry/reject_type_mismatch` | **3.77 µs** | Structured output schema validation (fail) |
| `dispatch_render_prompt/plain` | **5.01 µs** | Stage prompt render (no template vars) |
| `dispatch_render_prompt/templated` | **7.77 µs** | Stage prompt render (MiniJinja template) |
| `replay_fold/8` | **167.1 µs** | Transition-chain fold (8 events) |
| `replay_fold/32` | **681.2 µs** | Transition-chain fold (32 events) |
| `replay_fold/128` | **3.65 ms** | Transition-chain fold (128 events) |
| `recovery_100k/per_execution_indexed` | **2.63 ms** | Indexed crash recovery over 100k-event SQLite log |
| `recovery_100k/whole_chain_scan_filter` | **114.8 ms** | Unindexed full-chain scan baseline (43.6× slower) |
| `chain_claim_attempt` | **13.48 ms** | Durable SQLite fsync commit for attempt claim |

## 4. Live Isolation Overhead (Measured in L1 `gate-containment`)

| Isolation Route | Measured Wall Clock | Proof Cell (`gate-containment`) |
| --- | ---: | --- |
| Rootless OCI (`youki`) stage + allowlisted env | **141–246 ms** | `oci_runtime_live::the_certification_runtime_keeps_only_the_allowlisted_environment_live` |
| Firecracker KVM microVM (`linux-6.18.53` + vsock delta sync) | **1.063 s** | `firecracker_provider_live::firecracker_shell_stage_runs_and_syncs_work_delta_over_vsock_live` |
| Firecracker KVM microVM + full agent toolhost session | **1.147 s** | `firecracker_provider_live::firecracker_agent_toolhost_session_runs_over_vsock_live` |
| Firecracker KVM abrupt VMM SIGKILL + cgroup reap | **393 ms** | `firecracker_provider_live::firecracker_abrupt_provider_sigkill_reaps_vmm_via_cgroup_kill_live` |
| Firecracker tampered `env.erofs` fail-closed refusal | **214 ms** | `firecracker_provider_live::firecracker_tampered_env_erofs_is_refused_fail_closed_live` |
| Firecracker prebuilt Nix EROFS Python + ContentPlane cache | **5.996 s** | `firecracker_provider_live::firecracker_prebuilt_nix_erofs_python_and_content_plane_cache_live` |

## 5. Gate Wall-Clock Profile

| Layer | Wall Clock (warm sccache) | Dominant Steps |
| --- | ---: | --- |
| L1 Commit (`just gate`) | ~2.5 min | `test` (5,431+ tests, 137 s) ∥ `test-doc`; `lint` ∥ `test-build` ∥ `preflight` |
| L1 Push (`just gate-push`) | ~5.9 min | `build` (release LTO, 141 s), `oci-live-smoke` (OCI + KVM live, 131 s), `test-soak` (47 s) |
