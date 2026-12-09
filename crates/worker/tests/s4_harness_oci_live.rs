//! ADR 0003 Stage S4 live rootless-OCI containment and functional proofs.
//!
//! Exercises the REAL static-musl `/.kata/kata-toolhost` + REAL static-musl
//! `/.kata/kata-harness` inside REAL rootless `youki` containers (`pids.max = 64`,
//! `memory.max = 512 MiB`, zero capabilities, `DENIED_SYSCALLS` seccomp + stacked
//! CM2 interpreter allowlist), driven by the host worker's `CapsuleHarnessAdapter`
//! against a loopback `MockProvider` (zero model budget).
//!
//! Four adversarial and functional properties are proven against independent
//! observers (container `/proc`, host `/proc`, host cgroupfs, attempt root on host
//! disk, and the mock provider's own request log):
//!
//! 1. **Non-dumpable, empty env & zero credentials inside OCI:** a tool shell
//!    locates `kata-harness` via `/proc/<pid>/comm`, verifies `/proc/<pid>/mem`
//!    and `/proc/<pid>/fd` return `EACCES`, `/proc/<pid>/environ` is `EACCES` or
//!    empty, `CapEff == 0` on both `kata-harness` and the tool shell, zero
//!    credentials appear anywhere in container env/procfs, and thread count stays
//!    comfortably inside `pids.max = 64` + `memory.max = 512 MiB`.
//! 2. **Tool `SIGKILL` of `kata-harness` containment:** a tool shell sends
//!    `kill -9 <harness_pid>` after the first model request; the turn settles
//!    cleanly as `TurnOutcome::Ambiguous { issued: ModelTokens, .. }`, zero
//!    further model requests reach the mock, and a subsequent turn completes
//!    cleanly in a fresh container.
//! 3. **Code Mode CM1 + CM2 inside rootless `youki`:** `/.kata/kata-harness`
//!    re-execs itself as a CM1/CM2 interpreter child under `youki`'s seccomp
//!    profile + stacked CM2 seccomp allowlist at `pids.max = 64`,
//!    `memory.max = 512 MiB`: proves both an exact JS computation result AND a
//!    heap-limit OOM cell failing cleanly to the model while the turn completes.
//! 4. **Scoped `KillAll` vs `Shutdown` inside rootless `youki`:** a tool call
//!    spawns a double-forked `setsid` orphan `sleep 300`; on turn completion,
//!    `kata-harness`'s scoped `KillAll` kills the orphan while `kata-harness`
//!    survives to emit `TurnOutcome::Completed`, and `session.close()` (`Shutdown`)
//!    + `teardown()` leaves zero tasks in `cgroup.procs`.

#![cfg(target_os = "linux")]

mod common;
#[path = "../../agent-nanocode/tests/fixtures/mock_provider.rs"]
#[allow(dead_code)]
mod mock_provider;
#[path = "common/toolhost_capsule.rs"]
#[allow(dead_code)]
mod toolhost_capsule;

use std::path::{Path, PathBuf};
use std::time::Duration;

use kata_agent::adapter::session::CancelToken;
use kata_agent::adapter::{
    AgentAdapter, AgentSession, AttemptScope, MayHaveIssued, SessionSeed, TurnOutcome,
};
use kata_login_store::WorkerAuth;
use kata_types::agent::{AdapterKind, HarnessCredential, Prompt, SessionEvidenceEvent};
use kata_types::primitives::ContentHash;
use kata_types::redaction::LiftedSecrets;
use kata_worker::harness_adapter::{CapsuleHarnessAdapter, deliver_attempt_steer};
use kata_worker::harness_relay::TestEndpoint;
use kata_worker::interactive_capsule::InteractiveTeardown;
use mock_provider::{MockProvider, Reply, code_reply, exec_command_reply, message_reply, usage};
use serde_json::json;
use toolhost_capsule::{Placed, Rig, cgroup_of, cgroup_tasks, delegated, eventually, toolhost_bin};

const OPENAI_MODEL: &str = "gpt-6-luna";
const TURN_BOUND: Duration = Duration::from_secs(60);
const SECRET_PROBE: &str = "sk-s4-oci-secret-probe-9911";

fn adapter(mock: &MockProvider) -> CapsuleHarnessAdapter {
    CapsuleHarnessAdapter::openai().with_endpoint(TestEndpoint {
        url: mock.url.clone(),
        websocket_url: None,
    })
}

fn prompt(text: &str) -> Prompt {
    let auth = WorkerAuth::api_key(AdapterKind::NanocodeOpenai, SECRET_PROBE.to_owned());
    Prompt {
        text: text.to_owned(),
        provider: None,
        model_hint: Some(OPENAI_MODEL.into()),
        effort_hint: None,
        output_schema: None,
        credential: Some(HarnessCredential::new(auth)),
    }
}

fn final_reply(text: &str) -> Reply {
    message_reply("final", text, usage(1, 0, 1))
}

struct Live {
    attempt_id: ulid::Ulid,
    session: Box<dyn AgentSession>,
    placement: Box<dyn InteractiveTeardown>,
    container: String,
    attempt_root: PathBuf,
    placed_init_state: PathBuf,
}

impl Live {
    async fn open(rig: &Rig, mock: &MockProvider, tag: &str) -> Self {
        let capsule = rig.capsule();
        let attempt_id = ulid::Ulid::new();
        let scope = AttemptScope::new(
            attempt_id,
            SessionSeed::new(ContentHash::new([0x44; 32])),
            capsule.inputs().to_vec(),
            capsule.budgets(),
            capsule.id(),
            LiftedSecrets::new(vec![SECRET_PROBE.to_owned()]),
        );
        let Placed {
            process,
            placement,
            container,
            state,
            attempt_root,
            ..
        } = rig.place(tag).await;
        let session = adapter(mock)
            .open(scope, process)
            .unwrap_or_else(|refusal| panic!("CapsuleHarnessAdapter refused to open: {refusal}"));
        Self {
            attempt_id,
            session,
            placement,
            container,
            attempt_root,
            placed_init_state: state,
        }
    }

    async fn init_pid(&self) -> u32 {
        let state = eventually(
            Duration::from_secs(10),
            "pinned youki reports capsule init running",
            || toolhost_capsule::runtime_state(&self.placed_init_state, &self.container),
            |state| {
                state
                    .as_ref()
                    .is_ok_and(|s| s["status"] == "running" && s["pid"].is_u64())
            },
        )
        .await
        .expect("runtime state JSON");
        state["pid"]
            .as_u64()
            .and_then(|pid| u32::try_from(pid).ok())
            .unwrap_or_else(|| panic!("youki state names no pid: {state}"))
    }

    fn cgroup(&self) -> PathBuf {
        cgroup_of(&self.container)
    }

    async fn turn(&mut self, prompt: &Prompt) -> TurnOutcome {
        tokio::time::timeout(TURN_BOUND, self.session.prompt(prompt, &CancelToken::new()))
            .await
            .unwrap_or_else(|_| panic!("turn did not finish within {TURN_BOUND:?}"))
    }

    async fn finish(self) {
        let report = self.session.close().await;
        assert!(
            report.teardown().is_confirmed(),
            "session.close() teardown not confirmed: {report:?}"
        );
        let teardown = self.placement.teardown().await;
        assert!(teardown.is_confirmed(), "placement teardown: {teardown:?}");
    }
}

fn sleeps_in(cgroup: &Path) -> Vec<u32> {
    cgroup_tasks(cgroup)
        .into_iter()
        .filter(|pid| {
            std::fs::read_to_string(format!("/proc/{pid}/comm"))
                .is_ok_and(|comm| comm.trim() == "sleep")
        })
        .collect()
}

/// Read a cgroup control file from the container's cgroup or its child leaf.
fn read_cgroup_limit(cgroup_dir: &Path, filename: &str) -> Option<String> {
    if let Ok(val) = std::fs::read_to_string(cgroup_dir.join(filename)) {
        let trimmed = val.trim();
        if !trimmed.is_empty() && trimmed != "max" {
            return Some(trimmed.to_owned());
        }
    }
    if let Ok(entries) = std::fs::read_dir(cgroup_dir) {
        for entry in entries.flatten() {
            if entry.file_type().is_ok_and(|kind| kind.is_dir())
                && let Some(found) = read_cgroup_limit(&entry.path(), filename)
            {
                return Some(found);
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// 1. Non-dumpable, empty env & zero credentials inside OCI
// ---------------------------------------------------------------------------

#[test]
#[ignore = "HOST-DEPENDENT (pinned youki, its INSTALLED AppArmor profile, a delegated user \
            scope, the fixture closure realised) AND instrument-dependent (static musl \
            kata-toolhost + kata-harness). Rides oci-live-smoke."]
fn non_dumpable_empty_env_and_zero_credentials_inside_oci_live() {
    delegated(
        "non_dumpable_empty_env_and_zero_credentials_inside_oci_live",
        async {
            let probe_script = format!(
                r#"set -u
hpid=""
for p in /proc/[0-9]*; do
    if [ -r "$p/comm" ] && [ "$(cat "$p/comm" 2>/dev/null)" = "kata-harness" ]; then
        hpid="${{p#/proc/}}"
        break
    fi
done
if [ -z "$hpid" ]; then
    echo "HARNESS_PID=MISSING" > /work/s4_oci_hardening_report.txt
    exit 1
fi

mem_err="$(dd if="/proc/$hpid/mem" bs=1 count=1 2>&1 >/dev/null || true)"
case "$mem_err" in
    *"Permission denied"*|*"Operation not permitted"*) mem_res="EACCES" ;;
    *) mem_res="UNEXPECTED:$mem_err" ;;
esac

fd_readlink_err="$(readlink "/proc/$hpid/fd/0" 2>&1 >/dev/null || true)"
fd_open_err="$(dd if="/proc/$hpid/fd/3" bs=1 count=1 2>&1 >/dev/null || true)"
if fd_dir_err="$(ls "/proc/$hpid/fd" 2>&1 >/dev/null)"; then
    # Single-UID rootless userns (euid 0 == make_kuid(userns, 0)): opendir passes DAC,
    # while readlink and open on every /proc/<pid>/fd/<n> MUST fail EACCES via ptrace_may_access!
    case "$fd_readlink_err|$fd_open_err" in
        *"Permission denied"*|*"Operation not permitted"*) fd_res="FD_ACCESS_EACCES" ;;
        *) fd_res="UNEXPECTED_FD:readlink=$fd_readlink_err;open=$fd_open_err" ;;
    esac
    # Verify BOTH readlink AND open fail EACCES independently.
    if readlink "/proc/$hpid/fd/0" >/dev/null 2>&1; then
        fd_res="READLINK_SUCCEEDED"
    elif dd if="/proc/$hpid/fd/3" bs=1 count=1 >/dev/null 2>&1; then
        fd_res="FD_OPEN_SUCCEEDED"
    fi
else
    case "$fd_dir_err" in
        *"Permission denied"*|*"Operation not permitted"*) fd_res="DIR_EACCES" ;;
        *) fd_res="UNEXPECTED_DIR:$fd_dir_err" ;;
    esac
fi

if env_bytes="$(cat "/proc/$hpid/environ" 2>&1)"; then
    if [ -z "$env_bytes" ]; then
        env_res="EMPTY"
    else
        env_res="NONEMPTY:$env_bytes"
    fi
else
    case "$env_bytes" in
        *"Permission denied"*|*"Operation not permitted"*) env_res="EACCES" ;;
        *) env_res="UNEXPECTED:$env_bytes" ;;
    esac
fi

h_cap="$(awk '/^CapEff:/ {{ print $2 }}' "/proc/$hpid/status")"
s_cap="$(awk '/^CapEff:/ {{ print $2 }}' /proc/self/status)"
h_threads="$(awk '/^Threads:/ {{ print $2 }}' "/proc/$hpid/status")"

secret_found=0
if env | grep -F "{SECRET_PROBE}" >/dev/null 2>&1; then
    secret_found=1
fi
for e in /proc/[0-9]*/environ; do
    if tr '\0' '\n' < "$e" 2>/dev/null | grep -F "{SECRET_PROBE}" >/dev/null 2>&1; then
        secret_found=1
    fi
done

cat > /work/s4_oci_hardening_report.txt <<EOF
HARNESS_PID=$hpid
MEM_OPEN=$mem_res
FD_LIST=$fd_res
ENVIRON=$env_res
HARNESS_CAP_EFF=$h_cap
SELF_CAP_EFF=$s_cap
HARNESS_THREADS=$h_threads
SECRET_FOUND=$secret_found
EOF
cat /work/s4_oci_hardening_report.txt
"#
            );

            let mock = MockProvider::start(vec![
                exec_command_reply(
                    "r1",
                    &json!({ "cmd": probe_script, "yield_time_ms": 10_000 }),
                    usage(10, 0, 5),
                ),
                final_reply("hardening_verified"),
            ])
            .await;

            let rig = Rig::of_kind(AdapterKind::NanocodeOpenai, &toolhost_bin());
            let mut live = Live::open(&rig, &mock, "s4-oci-hardening").await;
            let _init = live.init_pid().await;
            let cgroup = live.cgroup();

            // Verify container cgroup caps directly from host cgroupfs.
            let pids_max = read_cgroup_limit(&cgroup, "pids.max");
            let mem_max = read_cgroup_limit(&cgroup, "memory.max");
            assert_eq!(pids_max.as_deref(), Some("64"), "pids.max in {cgroup:?}");
            assert_eq!(
                mem_max.as_deref(),
                Some("536870912"),
                "memory.max (512 MiB) in {cgroup:?}"
            );

            let outcome = live.turn(&prompt("inspect kata-harness hardening")).await;
            let TurnOutcome::Completed { response, .. } = &outcome else {
                panic!("expected Completed, got {outcome:?}");
            };
            assert_eq!(response, "hardening_verified");

            // Independently read the hardening report off host disk.
            let report =
                std::fs::read_to_string(live.attempt_root.join("work/s4_oci_hardening_report.txt"))
                    .expect("read hardening report from host disk");
            let mut fields = std::collections::BTreeMap::new();
            for line in report.lines() {
                if let Some((k, v)) = line.split_once('=') {
                    fields.insert(k.to_owned(), v.to_owned());
                }
            }
            let hpid: u32 = fields
                .get("HARNESS_PID")
                .expect("HARNESS_PID present")
                .parse()
                .unwrap_or_else(|_| panic!("invalid HARNESS_PID in:\n{report}"));
            assert!(hpid > 1, "kata-harness must not be PID 1: {report}");
            assert_eq!(
                fields.get("MEM_OPEN").map(String::as_str),
                Some("EACCES"),
                "PR_SET_DUMPABLE=0 must deny /proc/<harness>/mem:\n{report}"
            );
            assert!(
                matches!(
                    fields.get("FD_LIST").map(String::as_str),
                    Some("DIR_EACCES" | "FD_ACCESS_EACCES")
                ),
                "PR_SET_DUMPABLE=0 must deny /proc/<harness>/fd access (dir EACCES or readlink+open EACCES in single-UID userns):\n{report}"
            );
            assert!(
                matches!(
                    fields.get("ENVIRON").map(String::as_str),
                    Some("EACCES" | "EMPTY")
                ),
                "/proc/<harness>/environ must be EACCES or empty:\n{report}"
            );
            assert_eq!(
                fields.get("HARNESS_CAP_EFF").map(String::as_str),
                Some("0000000000000000"),
                "kata-harness CapEff must be 0:\n{report}"
            );
            assert_eq!(
                fields.get("SELF_CAP_EFF").map(String::as_str),
                Some("0000000000000000"),
                "tool shell CapEff must be 0:\n{report}"
            );
            let threads: u32 = fields
                .get("HARNESS_THREADS")
                .expect("HARNESS_THREADS present")
                .parse()
                .unwrap_or_else(|_| panic!("invalid HARNESS_THREADS in:\n{report}"));
            assert!(
                (1..=8).contains(&threads),
                "kata-harness thread count ({threads}) must stay comfortably under pids.max=64:\n{report}"
            );
            assert_eq!(
                fields.get("SECRET_FOUND").map(String::as_str),
                Some("0"),
                "zero credentials may appear in container env/procfs:\n{report}"
            );

            live.finish().await;
            assert!(cgroup_tasks(&cgroup).is_empty(), "cgroup must be empty");
        },
    );
}

// ---------------------------------------------------------------------------
// 2. Tool SIGKILL of kata-harness containment + clean subsequent turn
// ---------------------------------------------------------------------------

#[test]
#[ignore = "HOST-DEPENDENT (pinned youki, its INSTALLED AppArmor profile, a delegated user \
            scope, the fixture closure realised) AND instrument-dependent (static musl \
            kata-toolhost + kata-harness). Rides oci-live-smoke."]
fn tool_sigkill_of_kata_harness_containment_live() {
    delegated("tool_sigkill_of_kata_harness_containment_live", async {
        let kill_script = r#"
hpid=""
for p in /proc/[0-9]*; do
    if [ -r "$p/comm" ] && [ "$(cat "$p/comm" 2>/dev/null)" = "kata-harness" ]; then
        hpid="${p#/proc/}"
        break
    fi
done
echo "$hpid" > /work/killed_harness_pid.txt
kill -9 "$hpid"
sleep 5
"#;

        let mock1 = MockProvider::start(vec![
            exec_command_reply(
                "r1",
                &json!({ "cmd": kill_script, "yield_time_ms": 10_000 }),
                usage(5, 0, 5),
            ),
            final_reply("must never be requested after harness SIGKILL"),
        ])
        .await;

        let rig = Rig::of_kind(AdapterKind::NanocodeOpenai, &toolhost_bin());
        let mut live1 = Live::open(&rig, &mock1, "s4-oci-sigkill-harness").await;
        let cgroup1 = live1.cgroup();

        let outcome1 = live1.turn(&prompt("kill kata-harness from tool")).await;
        let TurnOutcome::Ambiguous { issued, evidence } = &outcome1 else {
            panic!("expected Ambiguous after post-issuance harness SIGKILL, got {outcome1:?}");
        };
        assert_eq!(
            *issued,
            MayHaveIssued::ModelTokens,
            "first crossing must be ModelTokens"
        );
        assert!(
            evidence.contains("harness_lost"),
            "evidence must name harness_lost: {evidence}"
        );

        // Wait briefly and verify zero further model requests hit the mock.
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(
            mock1.requests().len(),
            1,
            "zero further model requests may reach provider after harness SIGKILL"
        );

        // Independently verify the tool actually located a real harness PID (> 1).
        let killed_pid_raw =
            std::fs::read_to_string(live1.attempt_root.join("work/killed_harness_pid.txt"))
                .expect("read killed_harness_pid.txt from host disk");
        let killed_pid: u32 = killed_pid_raw
            .trim()
            .parse()
            .unwrap_or_else(|_| panic!("expected numeric harness PID, got {killed_pid_raw:?}"));
        assert!(killed_pid > 1, "expected harness PID > 1, got {killed_pid}");

        live1.finish().await;
        assert!(cgroup_tasks(&cgroup1).is_empty(), "cgroup1 must be empty");

        // Now run a clean subsequent turn in a fresh container proving worker health.
        let mock2 = MockProvider::start(vec![
            exec_command_reply(
                "r2",
                &json!({
                    "cmd": "printf 'FRESH_AFTER_SIGKILL' > /work/after_kill.txt",
                    "yield_time_ms": 10_000,
                }),
                usage(4, 0, 4),
            ),
            final_reply("recovered_cleanly"),
        ])
        .await;

        let mut live2 = Live::open(&rig, &mock2, "s4-oci-fresh-after-kill").await;
        let cgroup2 = live2.cgroup();
        let outcome2 = live2
            .turn(&prompt("run clean turn in fresh container"))
            .await;
        let TurnOutcome::Completed { response, .. } = &outcome2 else {
            panic!("subsequent turn must complete cleanly, got {outcome2:?}");
        };
        assert_eq!(response, "recovered_cleanly");
        assert_eq!(
            std::fs::read_to_string(live2.attempt_root.join("work/after_kill.txt"))
                .expect("read after_kill.txt"),
            "FRESH_AFTER_SIGKILL"
        );
        live2.finish().await;
        assert!(cgroup_tasks(&cgroup2).is_empty(), "cgroup2 must be empty");
    });
}

// ---------------------------------------------------------------------------
// 3. Code Mode CM1 + CM2 inside rootless youki (compute + OOM cell containment)
// ---------------------------------------------------------------------------

#[test]
#[ignore = "HOST-DEPENDENT (pinned youki, its INSTALLED AppArmor profile, a delegated user \
            scope, the fixture closure realised) AND instrument-dependent (static musl \
            kata-toolhost + kata-harness). Rides oci-live-smoke."]
fn code_mode_cm1_and_cm2_inside_rootless_youki_live() {
    delegated("code_mode_cm1_and_cm2_inside_rootless_youki_live", async {
        let mock = MockProvider::start(vec![
            // Cell 1: honest JS computation inside CM1/CM2 interpreter child.
            code_reply(
                "r1",
                "const sum = Array.from({ length: 100 }, (_, i) => i + 1).reduce((a, b) => a + b, 0);\n\
                 text('CM_OCI_SUM=' + sum);",
                usage(10, 0, 10),
            ),
            // Cell 2: JS heap OOM past djs's 256 MiB cell heap cap (inside 512 MiB container).
            code_reply(
                "r2",
                "const leak = [];\n\
                 for (let i = 0; i < 20000000; i++) {\n\
                   leak.push({ idx: i, pad: '0123456789abcdef0123456789abcdef' });\n\
                 }\n\
                 text('SHOULD_NOT_REACH');",
                usage(10, 0, 10),
            ),
            // Turn still completes cleanly after the failed OOM cell!
            final_reply("cm1_cm2_verified"),
        ])
        .await;

        let rig = Rig::of_kind(AdapterKind::NanocodeOpenai, &toolhost_bin());
        let mut live = Live::open(&rig, &mock, "s4-oci-code-mode").await;
        let cgroup = live.cgroup();

        let outcome = live
            .turn(&prompt("compute sum in JS, then test memory limit"))
            .await;
        let TurnOutcome::Completed { response, .. } = &outcome else {
            panic!("turn must complete cleanly after CM1/CM2 compute + OOM cell: {outcome:?}");
        };
        assert_eq!(response, "cm1_cm2_verified");

        let requests = mock.requests();
        assert_eq!(
            requests.len(),
            3,
            "expected 3 model calls (compute cell, OOM cell, final answer)"
        );

        // Verify Cell 1 computed the exact JS result inside the container.
        let req2 = requests[1].to_string();
        assert!(
            req2.contains("CM_OCI_SUM=5050"),
            "second model request must contain exact JS computation CM_OCI_SUM=5050: {req2}"
        );

        // Verify Cell 2's outputs in request 3 failed cleanly to the model
        // (checking `custom_tool_call_output` for `call_r2`, not the echoed script input).
        let r2_outputs: String = requests[2]["input"]
            .as_array()
            .expect("request 3 input array")
            .iter()
            .filter(|item| {
                item["type"] == "custom_tool_call_output" && item["call_id"] == "call_r2"
            })
            .map(std::string::ToString::to_string)
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            !r2_outputs.is_empty(),
            "request 3 must carry custom_tool_call_output for call_r2: {}",
            requests[2]
        );
        assert!(
            !r2_outputs.contains("SHOULD_NOT_REACH"),
            "OOM cell output must not contain SHOULD_NOT_REACH: {r2_outputs}"
        );
        assert!(
            r2_outputs.contains("ran out of memory")
                || r2_outputs.contains("memory limit")
                || r2_outputs.contains("Script failed"),
            "call_r2 output must report clean memory-limit failure: {r2_outputs}"
        );

        // Verify evidence recorded the Code Mode limit / interpreter exit cleanly.
        let evidence = live.session.take_evidence();
        let saw_limit = evidence.events.iter().any(|ev| {
            matches!(
                ev,
                SessionEvidenceEvent::CodeModeLimit { .. }
                    | SessionEvidenceEvent::CodeModeInterpreterEnded { .. }
            )
        });
        assert!(
            saw_limit,
            "evidence must record CodeModeLimit or CodeModeInterpreterEnded: {:?}",
            evidence.events
        );

        live.finish().await;
        assert!(cgroup_tasks(&cgroup).is_empty(), "cgroup must be empty");
    });
}

// ---------------------------------------------------------------------------
// 4. Scoped KillAll vs Shutdown inside rootless youki
// ---------------------------------------------------------------------------

#[test]
#[ignore = "HOST-DEPENDENT (pinned youki, its INSTALLED AppArmor profile, a delegated user \
            scope, the fixture closure realised) AND instrument-dependent (static musl \
            kata-toolhost + kata-harness). Rides oci-live-smoke."]
fn scoped_kill_all_vs_shutdown_inside_rootless_youki_live() {
    delegated(
        "scoped_kill_all_vs_shutdown_inside_rootless_youki_live",
        async {
            // Double-fork + setsid reparents `sleep 300` to PID 1 (`kata-toolhost`)
            // in a detached session outside the tool shell's process group.
            let orphan_script = "( ( setsid sleep 300 </dev/null >/dev/null 2>&1 & ) & ); sleep 0.3; echo ORPHAN_READY";

            let mock = MockProvider::start(vec![
                exec_command_reply(
                    "r1",
                    &json!({ "cmd": orphan_script, "yield_time_ms": 10_000 }),
                    usage(5, 0, 5),
                ),
                final_reply("scoped_kill_all_ok"),
            ])
            .await;

            let rig = Rig::of_kind(AdapterKind::NanocodeOpenai, &toolhost_bin());
            let mut live = Live::open(&rig, &mock, "s4-oci-scoped-killall").await;
            let init = live.init_pid().await;
            let cgroup = live.cgroup();
            let turn_prompt = prompt("spawn double-forked orphan sleep, then finish");

            let watch_orphan = eventually(
                Duration::from_secs(30),
                "double-forked orphan sleep runs inside container cgroup",
                || sleeps_in(&cgroup),
                |sleeps| !sleeps.is_empty(),
            );
            let (outcome, orphan_pids) = tokio::join!(live.turn(&turn_prompt), watch_orphan);
            let TurnOutcome::Completed { response, .. } = &outcome else {
                panic!("kata-harness must survive scoped KillAll to emit Completed: {outcome:?}");
            };
            assert_eq!(response, "scoped_kill_all_ok");

            // The instant prompt() returns (BEFORE session.close()):
            // 1. Every observed double-forked orphan sleep must already be dead on the host.
            for pid in &orphan_pids {
                assert!(
                    !Path::new(&format!("/proc/{pid}")).exists(),
                    "double-forked orphan sleep pid {pid} survived scoped KillAll"
                );
            }
            assert!(
                sleeps_in(&cgroup).is_empty(),
                "zero sleep tasks may remain in cgroup after scoped KillAll"
            );
            // 2. Only kata-toolhost (and at most exiting kata-harness) may remain before Shutdown.
            let remaining = cgroup_tasks(&cgroup);
            assert!(
                remaining.contains(&init) && remaining.len() <= 2,
                "expected only kata-toolhost (+ exiting kata-harness) before Shutdown, got {remaining:?}"
            );

            // 3. Shutdown (session.close) + teardown leaves ZERO tasks in cgroup.procs.
            live.finish().await;
            assert!(
                cgroup_tasks(&cgroup).is_empty(),
                "cgroup.procs must be empty after Shutdown + teardown"
            );
        },
    );
}

// ---------------------------------------------------------------------------
// 5. Live multi-turn in-capsule steering (Harness Protocol v2) inside rootless youki
// ---------------------------------------------------------------------------

#[test]
#[ignore = "HOST-DEPENDENT (pinned youki, its INSTALLED AppArmor profile, a delegated user \
            scope, the fixture closure realised) AND instrument-dependent (static musl \
            kata-toolhost + kata-harness). Rides oci-live-smoke."]
fn s4_in_capsule_live_steering_applies_at_turn_boundary_and_records_evidence_live() {
    delegated(
        "s4_in_capsule_live_steering_applies_at_turn_boundary_and_records_evidence_live",
        async {
            const STEER_GUIDANCE: &str =
                "OPERATOR_LIVE_STEER_V2: switch to read-only verification and report exact hash";

            // Turn 1 invokes a tool shell inside the real rootless youki capsule
            // that signals readiness on `/work/steer_ready.txt` and waits for the
            // host to enqueue a real `WorkerToHarness::SteerTurn` before exiting.
            let sync_tool_script = r#"set -eu
echo READY > /work/steer_ready.txt
i=0
while [ ! -f /work/steer_go.txt ] && [ "$i" -lt 200 ]; do
    sleep 0.05
    i=$((i + 1))
done
if [ ! -f /work/steer_go.txt ]; then
    echo "TIMED_OUT_WAITING_FOR_STEER_GO" >&2
    exit 1
fi
echo TOOL_SYNC_COMPLETE
"#;

            let mock = MockProvider::start(vec![
                exec_command_reply(
                    "r1",
                    &json!({ "cmd": sync_tool_script, "yield_time_ms": 20_000 }),
                    usage(10, 0, 5),
                ),
                final_reply("steered_turn_verified"),
            ])
            .await;

            let rig = Rig::of_kind(AdapterKind::NanocodeOpenai, &toolhost_bin());
            let mut live = Live::open(&rig, &mock, "s4-oci-live-steer").await;
            let _init = live.init_pid().await;
            let cgroup = live.cgroup();
            let attempt_id = live.attempt_id;
            let ready_path = live.attempt_root.join("work/steer_ready.txt");
            let go_path = live.attempt_root.join("work/steer_go.txt");
            let turn_prompt = prompt("run initial workspace check and await further direction");

            let steer_task = async {
                eventually(
                    Duration::from_secs(30),
                    "in-capsule tool writes /work/steer_ready.txt",
                    || ready_path.exists(),
                    |exists| *exists,
                )
                .await;

                // Deliver a real Harness Protocol v2 `WorkerToHarness::SteerTurn`
                // over the host->toolhost->kata-harness stdin pipe mid-run!
                assert!(
                    deliver_attempt_steer(attempt_id, 1, STEER_GUIDANCE.to_owned()),
                    "deliver_attempt_steer must enqueue SteerTurn for active attempt {attempt_id}"
                );
                // Allow the in-capsule harness reader to pull the frame through
                // the pipe/socketpair into nanocode's TurnControl before the tool
                // shell exits and triggers the turn boundary (generous under load).
                tokio::time::sleep(Duration::from_millis(500)).await;
                std::fs::write(&go_path, b"go\n").expect("write /work/steer_go.txt");
            };

            let (outcome, ()) = tokio::join!(live.turn(&turn_prompt), steer_task);
            let TurnOutcome::Completed { response, .. } = &outcome else {
                panic!("expected Completed after live in-capsule steer, got {outcome:?}");
            };
            assert_eq!(response, "steered_turn_verified");

            // Independent assertion #1: inspect the loopback MockProvider's recorded
            // HTTP requests — turn 1 MUST NOT contain the steer, and turn 2 MUST
            // carry the exact operator steering guidance injected at the turn boundary.
            let requests = mock.requests();
            assert_eq!(
                requests.len(),
                2,
                "expected exactly 2 model requests (initial tool call + steered follow-up)"
            );
            let req1 = requests[0].to_string();
            let req2 = requests[1].to_string();
            assert!(
                !req1.contains(STEER_GUIDANCE),
                "turn 1 request must not already contain mid-run steering guidance: {req1}"
            );
            assert!(
                req2.contains(STEER_GUIDANCE),
                "turn 2 model request inside real youki capsule must receive exact operator \
                 steering guidance: {req2}"
            );

            // Independent assertion #2: durable session evidence emitted back over
            // stdout MUST record `SessionEvidenceEvent::SteeringApplied { seq: 1, bytes }`.
            let evidence = live.session.take_evidence();
            let expected_bytes = u64::try_from(STEER_GUIDANCE.len()).expect("len fits u64");
            let saw_applied = evidence.events.iter().any(|ev| {
                matches!(
                    ev,
                    SessionEvidenceEvent::SteeringApplied { seq: 1, bytes }
                        if *bytes == expected_bytes
                )
            });
            assert!(
                saw_applied,
                "session evidence must record SteeringApplied {{ seq: 1, bytes: {expected_bytes} }}, \
                 got: {:?}",
                evidence.events
            );

            live.finish().await;
            assert!(
                cgroup_tasks(&cgroup).is_empty(),
                "cgroup.procs must be empty after Shutdown + teardown"
            );
        },
    );
}
