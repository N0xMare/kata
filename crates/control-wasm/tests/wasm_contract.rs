//! Formal sans-IO contract and native-vs-`wasm32-wasip1` byte-for-byte parity
//! tests for `kata-control-wasm` (ADR 0009 Part 2 + Wave 2).
//!
//! Proves directly from the compiled `wasm32-wasip1` binary's WASM Import
//! Section (section id 2) that `kata-control-wasm.wasm` imports ONLY the closed
//! `wasi_snapshot_preview1` stdio/env/exit + `random_get` set — ZERO
//! `clock_time_get`, ZERO `clock_res_get`, ZERO filesystem (`path_*`, `fd_open`,
//! `fd_prestat_*`), ZERO `poll_oneoff`, and ZERO socket I/O (`sock_*`).
//!
//! `random_get` enters solely via Rust `libstd`'s
//! `std::collections::hash_map::RandomState` (SipHash key initialization inside
//! `minijinja` / `regex_automata`); `cloudflare/control/src/wasm-bridge.ts`
//! stubs `random_get` with a fixed deterministic constant (NEVER
//! `crypto.getRandomValues`), preserving 100% deterministic sans-IO execution.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use kata_control_core::kata_program_ir::execution_program::hashing::{
    prompt_template_hash, stage_contract_hash, workflow_class_identity,
};
use kata_control_core::kata_program_ir::execution_program::{
    EXECUTION_PROGRAM_SCHEMA_VERSION, ExecutionExternalInputChannels, ExecutionHumanRequestQueue,
    ExecutionInvocationEnvelope, ExecutionMemorySelectors, ExecutionMemoryWritebacks,
    ExecutionProgram, ExecutionProgramEdge, ExecutionProgramSource, ExecutionProgramStage,
    ExecutionProgramSummary, ExecutionPromptRendering, ExecutionStageOp, ExecutionStageOpKind,
    ExecutionStagePolicies, ExecutionValidationCriteria, PayloadMarkers, StagePayload,
    VerifierReport, VerifierStatus, derive_execution_class_from_parts, materialize_sandbox,
    rederive_program_hash,
};
use kata_control_core::kata_program_ir::invocation_plan::{
    InvocationRoleKind, InvocationRolePreview,
};
use kata_control_core::stepper::state::{
    InitDagCommand, ReplayDagCommand, StepDagCommand, StepEvent, TimestampedStepEvent,
};
use kata_control_core::stepper::{
    CompileResultSignature, NextCronFireCommand, NextCronFireDecision,
    VerifyCompiledProgramCommand, VerifyCompiledProgramDecision,
    compile_bundle_result_signing_bytes,
};
use kata_control_core::{ControlCoreCommand, ControlCoreResponse};
use kata_crypto::SigningKey;
use kata_types::budget::BudgetPolicy;
use kata_types::cache::CachePolicy;
use kata_types::memory::MemoryScope;
use kata_types::primitives::ContentHash;
use kata_types::workflow::{
    ProgressVisibility, ShellExitPolicy, StageId, WorkflowCompilerIdentity, WorkflowSourceFormat,
};

/// Closed allowlist of WASI Preview 1 imports permitted in `kata-control-wasm.wasm`.
///
/// `random_get` comes solely from `libstd::collections::hash_map::RandomState`
/// (SipHash key initialization inside `IndexMap`/`minijinja`/`regex`) and is
/// stubbed with a fixed deterministic constant in `wasm-bridge.ts` (NEVER
/// `crypto.getRandomValues`).
const ALLOWED_WASI_IMPORTS: &[&str] = &[
    "fd_read",
    "fd_write",
    "environ_get",
    "environ_sizes_get",
    "proc_exit",
    "random_get",
];

/// Explicitly forbidden WASI ambient-authority imports (clocks, filesystem,
/// preopens, polling, sockets).
const FORBIDDEN_WASI_IMPORTS: &[&str] = &[
    "clock_time_get",
    "clock_res_get",
    "fd_open",
    "fd_prestat_get",
    "fd_prestat_dir_name",
    "path_open",
    "path_filestat_get",
    "path_create_directory",
    "path_unlink_file",
    "poll_oneoff",
    "sock_accept",
    "sock_recv",
    "sock_send",
    "sock_shutdown",
];

/// Maximum raw compiled `.wasm` binary size ceiling (8 MiB raw; ~1.75 MiB gzipped).
const MAX_RAW_WASM_BYTES: usize = 8 * 1024 * 1024;

/// Hard maximum accepted command payload on `stdin` (16 MiB).
const MAX_STDIN_BYTES: usize = 16 * 1024 * 1024;

/// One parsed entry from a WebAssembly binary's Import Section (section id 2).
#[derive(Clone, Debug, PartialEq, Eq)]
struct WasmImport {
    module: String,
    name: String,
}

fn read_uleb128(bytes: &[u8], pos: &mut usize) -> Result<u32, String> {
    let mut result = 0u32;
    let mut shift = 0u32;
    loop {
        let byte = *bytes
            .get(*pos)
            .ok_or_else(|| "unexpected EOF in ULEB128".to_owned())?;
        *pos += 1;
        result |= u32::from(byte & 0x7F)
            .checked_shl(shift)
            .ok_or_else(|| "ULEB128 shift overflow".to_owned())?;
        if (byte & 0x80) == 0 {
            return Ok(result);
        }
        shift += 7;
        if shift >= 35 {
            return Err("ULEB128 too long".to_owned());
        }
    }
}

fn read_wasm_name(bytes: &[u8], pos: &mut usize) -> Result<String, String> {
    let len = usize::try_from(read_uleb128(bytes, pos)?).map_err(|e| e.to_string())?;
    let end = pos
        .checked_add(len)
        .ok_or_else(|| "name length overflow".to_owned())?;
    let slice = bytes
        .get(*pos..end)
        .ok_or_else(|| "unexpected EOF in WASM name".to_owned())?;
    *pos = end;
    String::from_utf8(slice.to_vec()).map_err(|e| format!("invalid UTF-8 WASM name: {e}"))
}

fn skip_limits(bytes: &[u8], pos: &mut usize) -> Result<(), String> {
    let flags = *bytes
        .get(*pos)
        .ok_or_else(|| "unexpected EOF in limits".to_owned())?;
    *pos += 1;
    let _min = read_uleb128(bytes, pos)?;
    if flags & 0x01 != 0 {
        let _max = read_uleb128(bytes, pos)?;
    }
    Ok(())
}

/// Parse every `(module, name)` import from a WebAssembly binary's Import Section.
fn parse_wasm_imports(bytes: &[u8]) -> Result<Vec<WasmImport>, String> {
    if bytes.len() < 8 || &bytes[0..4] != b"\0asm" || bytes[4..8] != [1, 0, 0, 0] {
        return Err("invalid WebAssembly magic or version header".to_owned());
    }
    let mut pos = 8usize;
    let mut imports = Vec::new();

    while pos < bytes.len() {
        let section_id = bytes[pos];
        pos += 1;
        let section_len =
            usize::try_from(read_uleb128(bytes, &mut pos)?).map_err(|e| e.to_string())?;
        let section_end = pos
            .checked_add(section_len)
            .ok_or_else(|| "section length overflow".to_owned())?;
        if section_end > bytes.len() {
            return Err("WASM section extends past EOF".to_owned());
        }

        if section_id == 2 {
            let count = read_uleb128(bytes, &mut pos)?;
            for _ in 0..count {
                let module = read_wasm_name(bytes, &mut pos)?;
                let name = read_wasm_name(bytes, &mut pos)?;
                let kind = *bytes
                    .get(pos)
                    .ok_or_else(|| "unexpected EOF in import kind".to_owned())?;
                pos += 1;
                match kind {
                    0x00 => {
                        let _type_idx = read_uleb128(bytes, &mut pos)?;
                    }
                    0x01 => {
                        pos += 1; // reftype
                        skip_limits(bytes, &mut pos)?;
                    }
                    0x02 => {
                        skip_limits(bytes, &mut pos)?;
                    }
                    0x03 => {
                        pos += 2; // valtype + mutability
                    }
                    other => return Err(format!("unknown WASM import kind 0x{other:02x}")),
                }
                imports.push(WasmImport { module, name });
            }
            if pos != section_end {
                return Err("import section trailing bytes".to_owned());
            }
        } else {
            pos = section_end;
        }
    }

    Ok(imports)
}

fn validate_imports_sans_io(imports: &[WasmImport]) -> Result<(), String> {
    for imp in imports {
        if imp.module != "wasi_snapshot_preview1" {
            return Err(format!(
                "forbidden non-WASI import module {:?}::{}",
                imp.module, imp.name
            ));
        }
        if FORBIDDEN_WASI_IMPORTS.contains(&imp.name.as_str()) {
            return Err(format!(
                "forbidden ambient-authority WASI import: {}::{}",
                imp.module, imp.name
            ));
        }
        if !ALLOWED_WASI_IMPORTS.contains(&imp.name.as_str()) {
            return Err(format!(
                "unexpected WASI import outside closed allowlist: {}::{}",
                imp.module, imp.name
            ));
        }
    }
    Ok(())
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root two levels above crates/control-wasm")
        .to_path_buf()
}

fn newest_mtime(dir: &Path) -> Option<std::time::SystemTime> {
    let mut latest = None;
    let entries = std::fs::read_dir(dir).ok()?;
    for entry in entries.flatten() {
        let path = entry.path();
        let mtime = if path.is_dir() {
            newest_mtime(&path)
        } else {
            entry.metadata().ok().and_then(|m| m.modified().ok())
        };
        if let Some(t) = mtime {
            latest = Some(latest.map_or(t, |cur: std::time::SystemTime| cur.max(t)));
        }
    }
    latest
}

fn prebuilt_release_wasm_if_fresh(root: &Path) -> Option<PathBuf> {
    let candidate = [
        root.join("target")
            .join("wasm32-wasip1")
            .join("wasm-release")
            .join("kata-control-wasm.wasm"),
        root.join("target")
            .join("wasm32-wasip1")
            .join("release")
            .join("kata-control-wasm.wasm"),
    ]
    .into_iter()
    .find(|p| p.is_file())?;
    let wasm_mtime = std::fs::metadata(&candidate).ok()?.modified().ok()?;
    for rel in [
        "crates/control-core/src",
        "crates/control-core/Cargo.toml",
        "crates/control-wasm/src",
        "crates/control-wasm/Cargo.toml",
        "crates/program-ir/src",
        "crates/types/src",
    ] {
        let path = root.join(rel);
        let src_mtime = if path.is_dir() {
            newest_mtime(&path)
        } else {
            std::fs::metadata(&path)
                .ok()
                .and_then(|m| m.modified().ok())
        };
        if let Some(t) = src_mtime
            && t > wasm_mtime
        {
            return None;
        }
    }
    Some(candidate)
}

fn ensure_release_wasm() -> PathBuf {
    if let Ok(override_path) = std::env::var("KATA_CONTROL_WASM_PATH") {
        let path = PathBuf::from(override_path);
        assert!(
            path.is_file(),
            "KATA_CONTROL_WASM_PATH does not exist: {}",
            path.display()
        );
        return path;
    }

    let root = workspace_root();
    if let Some(fresh) = prebuilt_release_wasm_if_fresh(&root) {
        return fresh;
    }

    let target_dir = root.join("target").join("wasm-contract");
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
    let output = Command::new(cargo)
        .current_dir(&root)
        .args([
            "build",
            "--offline",
            "--locked",
            "-p",
            "kata-control-wasm",
            "--target",
            "wasm32-wasip1",
            "--profile",
            "wasm-release",
            "--target-dir",
        ])
        .arg(&target_dir)
        .output()
        .expect("run cargo build for kata-control-wasm wasm32-wasip1");
    assert!(
        output.status.success(),
        "failed to build kata-control-wasm for wasm32-wasip1:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let wasm_path = target_dir
        .join("wasm32-wasip1")
        .join("wasm-release")
        .join("kata-control-wasm.wasm");
    assert!(
        wasm_path.is_file(),
        "expected compiled wasm at {}",
        wasm_path.display()
    );
    wasm_path
}

fn run_native_bin_raw(stdin_bytes: &[u8]) -> Vec<u8> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_kata-control-wasm"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn kata-control-wasm");
    child
        .stdin
        .take()
        .expect("stdin pipe")
        .write_all(stdin_bytes)
        .expect("write stdin");
    let out = child.wait_with_output().expect("wait kata-control-wasm");
    assert!(
        out.status.success(),
        "kata-control-wasm exited non-zero: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

fn run_native_bin(stdin_bytes: &[u8]) -> ControlCoreResponse {
    serde_json::from_slice(&run_native_bin_raw(stdin_bytes)).expect("parse ControlCoreResponse")
}

/// Execute `kata-control-wasm.wasm` inside Node with a strict deterministic
/// WASI Preview 1 host (fixed constant `random_get` stub — zero ambient RNG,
/// zero clocks, zero FS/sockets) and return raw compact stdout bytes.
fn run_wasm_bin_raw(wasm_path: &Path, stdin_bytes: &[u8]) -> Vec<u8> {
    const NODE_RUNNER: &str = r"
const fs = require('fs');
const wasmBytes = fs.readFileSync(process.argv[1]);
const stdinBytes = fs.readFileSync(0);
let stdinOffset = 0;
const stdoutChunks = [];
let memory;
const dv = () => new DataView(memory.buffer);
const u8 = () => new Uint8Array(memory.buffer);
class WasiExit extends Error { constructor(code) { super('exit'); this.code = code; } }
const wasi = {
  fd_read(fd, iovsPtr, iovsLen, nreadPtr) {
    if (fd !== 0) return 8;
    const mem = u8(), view = dv();
    let total = 0;
    for (let i = 0; i < (iovsLen >>> 0); i++) {
      const ptr = view.getUint32((iovsPtr >>> 0) + i * 8, true);
      const len = view.getUint32((iovsPtr >>> 0) + i * 8 + 4, true);
      const rem = stdinBytes.length - stdinOffset;
      if (rem <= 0) break;
      const n = Math.min(len, rem);
      mem.set(stdinBytes.subarray(stdinOffset, stdinOffset + n), ptr);
      stdinOffset += n;
      total += n;
    }
    view.setUint32(nreadPtr >>> 0, total, true);
    return 0;
  },
  fd_write(fd, iovsPtr, iovsLen, nwrittenPtr) {
    if (fd !== 1 && fd !== 2) return 8;
    const mem = u8(), view = dv();
    let total = 0;
    for (let i = 0; i < (iovsLen >>> 0); i++) {
      const ptr = view.getUint32((iovsPtr >>> 0) + i * 8, true);
      const len = view.getUint32((iovsPtr >>> 0) + i * 8 + 4, true);
      if (fd === 1 && len > 0) stdoutChunks.push(Buffer.from(mem.slice(ptr, ptr + len)));
      total += len;
    }
    view.setUint32(nwrittenPtr >>> 0, total, true);
    return 0;
  },
  environ_sizes_get(cPtr, bPtr) {
    const view = dv();
    view.setUint32(cPtr >>> 0, 0, true);
    view.setUint32(bPtr >>> 0, 0, true);
    return 0;
  },
  environ_get() { return 0; },
  random_get(bufPtr, bufLen) {
    const mem = u8();
    const base = bufPtr >>> 0;
    const len = bufLen >>> 0;
    for (let i = 0; i < len; i++) mem[base + i] = (0xA5 ^ (i & 0xFF)) & 0xFF;
    return 0;
  },
  proc_exit(code) { throw new WasiExit(code); },
};
const mod = new WebAssembly.Module(wasmBytes);
const inst = new WebAssembly.Instance(mod, { wasi_snapshot_preview1: wasi });
memory = inst.exports.memory;
let code = 0;
try { inst.exports._start(); } catch (e) { if (e instanceof WasiExit) code = e.code; else throw e; }
process.stdout.write(Buffer.concat(stdoutChunks));
process.exit(code);
";

    let mut child = Command::new("node")
        .args(["-e", NODE_RUNNER])
        .arg(wasm_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn node WASI runner");
    child
        .stdin
        .take()
        .expect("stdin pipe")
        .write_all(stdin_bytes)
        .expect("write stdin");
    let out = child.wait_with_output().expect("wait node WASI runner");
    assert!(
        out.status.success(),
        "wasm32-wasip1 execution failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

fn sample_execution_program() -> ExecutionProgram {
    let make_stage = |name: &str, agent: &str, prompt: &str, deps: &[&str]| {
        let op = ExecutionStageOp {
            kind: ExecutionStageOpKind::Stage,
            agent: agent.into(),
            agent_label: Some(agent.into()),
            agent_panel: Vec::new(),
            prompt_rendering: ExecutionPromptRendering::Template,
            prompt_present: !prompt.trim().is_empty(),
            prompt_template: prompt.to_owned(),
            prompt_hash: prompt_template_hash(prompt, ExecutionPromptRendering::Template),
        };
        let sandbox = materialize_sandbox(&op, None);
        let policies = ExecutionStagePolicies {
            cache_policy: CachePolicy::default(),
            approval_required: false,
            approval_reason: None,
            model_hint: None,
            timeout_ms: 60_000,
            output_bytes: None,
            work_delta_bytes: None,
            work_delta_entries: None,
            output_schema: None,
            allowed_tools: Vec::new(),
            required_capabilities: Vec::new(),
            sandbox,
            working_tree: None,
            validate_retries: 0,
            validate_feedback_template: None,
            cost_budget: BudgetPolicy::Unlimited,
            progress_visibility: ProgressVisibility::Summary,
            exit_policy: ShellExitPolicy::ZeroSuccess,
            shell_capture: None,
            build_cache: None,
        };
        let stage_id = StageId(name.into());
        let depends_on: Vec<StageId> = deps.iter().map(|d| StageId((*d).into())).collect();
        let inv = ExecutionInvocationEnvelope {
            topology_kind: "single".into(),
            root: InvocationRolePreview {
                kind: InvocationRoleKind::Root,
                role: name.into(),
                agent: Some(agent.into()),
                required: true,
            },
            children: Vec::new(),
            max_concurrency: None,
            fanout_limit: None,
            dynamic_fanout: false,
            mutation_policy: None,
            review_quorum: None,
        };
        let derived = derive_execution_class_from_parts(
            StagePayload::of(PayloadMarkers {
                durable_sleep: false,
                synthesized: None,
                subworkflow: false,
                memory_snapshot: false,
            }),
            &op,
            policies.sandbox.as_ref(),
            &BTreeMap::new(),
            &[],
        )
        .unwrap();
        let contract_hash = stage_contract_hash(
            &stage_id,
            &op,
            &depends_on,
            &[],
            &policies,
            &inv,
            derived.class,
        );
        ExecutionProgramStage {
            stage_id,
            op,
            contract_hash,
            depends_on,
            outputs: Vec::new(),
            policies,
            invocation_envelope: inv,
            execution_class: derived.class,
            input_schema: None,
            reads: Vec::new(),
            produces_files: Vec::new(),
            subworkflow: None,
            durable_sleep: None,
            memory_snapshot: None,
            synthesized: None,
            authored_span: None,
            workspace_effect_op: None,
        }
    };

    let s1 = make_stage("build", "shell", "echo build-ok", &[]);
    let s2 = make_stage(
        "review",
        "codex",
        "Review build output: {{ stages.build.content }}",
        &["build"],
    );
    let mut stages = BTreeMap::new();
    stages.insert(s1.stage_id.clone(), s1);
    stages.insert(s2.stage_id.clone(), s2);
    let edges = vec![ExecutionProgramEdge {
        from: StageId("build".into()),
        to: StageId("review".into()),
    }];
    let source = ExecutionProgramSource {
        format: WorkflowSourceFormat::Starlark,
        frontend: "starlark".into(),
        normalized_definition_hash: ContentHash::new([0x11; 32]),
        source_hash: Some(ContentHash::new([0x22; 32])),
        import_hashes: BTreeMap::new(),
        compiler: WorkflowCompilerIdentity {
            compiler: "kata-test".into(),
            evaluator: "starlark".into(),
        },
    };
    let mut prog = ExecutionProgram {
        schema_version: EXECUTION_PROGRAM_SCHEMA_VERSION,
        workflow_name: "wasm-parity".into(),
        source: source.clone(),
        program_hash: ContentHash::new([0u8; 32]),
        workflow_class: workflow_class_identity(&source, ContentHash::new([0u8; 32]), &stages),
        summary: ExecutionProgramSummary {
            stage_count: 2,
            edge_count: 1,
            review_loop_count: 0,
            sandbox_profile_count: 0,
            planned_invocation_count: 2,
            worktree_isolated: true,
            human_request_count: 0,
            external_input_channel_count: 0,
            memory_selector_count: 0,
            memory_writeback_count: 0,
            validation_criterion_count: 0,
        },
        workflow_budget: BudgetPolicy::Unlimited,
        bounds: Vec::new(),
        branch_routes: Vec::new(),
        max_concurrency: None,
        stages,
        edges,
        review_loops: Vec::new(),
        sandbox_profiles: BTreeMap::new(),
        human_request_queue: ExecutionHumanRequestQueue::default(),
        external_input_channels: ExecutionExternalInputChannels::default(),
        params: Vec::new(),
        memory_selectors: ExecutionMemorySelectors::default(),
        memory_writebacks: ExecutionMemoryWritebacks::default(),
        memory_scope: MemoryScope::Global,
        validation_criteria: ExecutionValidationCriteria::default(),
        workflow_pattern: None,
        verifier: VerifierReport {
            status: VerifierStatus::Pass,
            diagnostics: Vec::new(),
        },
    };
    prog.program_hash = rederive_program_hash(&prog);
    prog.workflow_class = workflow_class_identity(&prog.source, prog.program_hash, &prog.stages);
    prog
}

#[test]
fn wasm_import_parser_refuses_planted_clock_and_path_imports() {
    let mut wasm = Vec::new();
    wasm.extend_from_slice(b"\0asm\x01\x00\x00\x00");
    wasm.extend_from_slice(&[1, 4, 1, 0x60, 0, 0]);
    let mut imp_sec = Vec::new();
    imp_sec.push(2);
    for name in ["clock_time_get", "path_open"] {
        let mod_name = b"wasi_snapshot_preview1";
        imp_sec.push(u8::try_from(mod_name.len()).unwrap());
        imp_sec.extend_from_slice(mod_name);
        imp_sec.push(u8::try_from(name.len()).unwrap());
        imp_sec.extend_from_slice(name.as_bytes());
        imp_sec.push(0x00);
        imp_sec.push(0x00);
    }
    wasm.push(2);
    wasm.push(u8::try_from(imp_sec.len()).unwrap());
    wasm.extend_from_slice(&imp_sec);

    let imports = parse_wasm_imports(&wasm).expect("parse synthetic wasm");
    assert_eq!(imports.len(), 2);
    let err = validate_imports_sans_io(&imports).expect_err("clock_time_get must be refused");
    assert!(err.contains("clock_time_get"), "unexpected err: {err}");
}

#[test]
fn compiled_wasm32_wasip1_binary_contains_only_closed_allowlist_imports() {
    let wasm_path = ensure_release_wasm();
    let bytes = std::fs::read(&wasm_path).expect("read compiled .wasm");

    assert!(
        bytes.len() <= MAX_RAW_WASM_BYTES,
        "kata-control-wasm.wasm size {} bytes exceeds {MAX_RAW_WASM_BYTES} byte raw ceiling",
        bytes.len()
    );

    let imports = parse_wasm_imports(&bytes).expect("parse real kata-control-wasm.wasm imports");
    assert!(
        !imports.is_empty(),
        "expected WASI stdio imports in compiled kata-control-wasm.wasm"
    );
    validate_imports_sans_io(&imports).unwrap_or_else(|err| {
        panic!("sans-IO WASM import audit failed: {err}\nall imports: {imports:?}");
    });
}

#[test]
fn native_binary_dispatches_commands_and_enforces_16mib_stdin_cap() {
    let cmd_bytes = serde_json::to_vec(&ControlCoreCommand::GetSchema).unwrap();
    let resp = run_native_bin(&cmd_bytes);
    match resp {
        ControlCoreResponse::Schema(spec) => {
            assert_eq!(spec.schema_version, 2);
            assert_eq!(spec.singleton_name, "control-v2");
            assert!(spec.statements.len() >= 20);
        }
        other => panic!("expected Schema response, got {other:?}"),
    }

    let bad_json = run_native_bin(b"{not valid json");
    assert!(matches!(
        bad_json,
        ControlCoreResponse::Error { ref code, .. } if code == "invalid_command_json"
    ));

    let oversized = vec![b' '; MAX_STDIN_BYTES + 16];
    let too_big = run_native_bin(&oversized);
    assert!(matches!(
        too_big,
        ControlCoreResponse::Error { ref code, .. } if code == "input_too_large"
    ));
}

#[test]
fn native_vs_wasm32_wasip1_byte_for_byte_parity_and_determinism() {
    let wasm_path = ensure_release_wasm();
    let prog = sample_execution_program();
    let prog_json = serde_json::to_string(&prog).unwrap();
    let digest_hex = prog.program_hash.to_string();

    let sk = SigningKey::from_seed([0x55; 32]);
    let pk_hex = hex::encode(sk.verifying_key().to_bytes());
    let sign_msg = compile_bundle_result_signing_bytes(
        "req-wasm-1",
        "bundle-digest-1",
        true,
        Some(&digest_hex),
        None,
    );
    let sig_hex = hex::encode(sk.sign(&sign_msg).to_bytes());

    let assert_parity_and_determinism = |cmd: &ControlCoreCommand, label: &str| -> Vec<u8> {
        let input = serde_json::to_vec(cmd).unwrap();
        let native_out = run_native_bin_raw(&input);
        let wasm_out_1 = run_wasm_bin_raw(&wasm_path, &input);
        let wasm_out_2 = run_wasm_bin_raw(&wasm_path, &input);
        assert_eq!(
            native_out, wasm_out_1,
            "{label}: native vs wasm32-wasip1 stdout bytes diverged"
        );
        assert_eq!(
            wasm_out_1, wasm_out_2,
            "{label}: two identical wasm32-wasip1 invocations produced non-deterministic stdout"
        );
        native_out
    };

    // 1. VerifyCompiledProgram (valid Ed25519 signature + hash + schema + execution classes).
    let verify_cmd =
        ControlCoreCommand::VerifyCompiledProgram(Box::new(VerifyCompiledProgramCommand {
            program_json: prog_json,
            program_digest_hex: digest_hex.clone(),
            expected_program_hash: Some(digest_hex),
            node_signature: Some(CompileResultSignature {
                node_public_key_hex: pk_hex,
                request_id: "req-wasm-1".to_owned(),
                bundle_digest_hex: "bundle-digest-1".to_owned(),
                signature_hex: sig_hex,
            }),
        }));
    let verify_raw = assert_parity_and_determinism(&verify_cmd, "VerifyCompiledProgram");
    let verify_resp: ControlCoreResponse = serde_json::from_slice(&verify_raw).unwrap();
    assert!(matches!(
        verify_resp,
        ControlCoreResponse::VerifyCompiledProgram(VerifyCompiledProgramDecision::Valid {
            signature_verified: true,
            stage_count: 2,
            ..
        })
    ));

    // 2. NextCronFire.
    let cron_cmd = ControlCoreCommand::NextCronFire(NextCronFireCommand {
        expression: "*/15 9-17 * * 1-5".to_owned(),
        now_ms: 1_796_982_600_000,
    });
    let cron_raw = assert_parity_and_determinism(&cron_cmd, "NextCronFire");
    let cron_resp: ControlCoreResponse = serde_json::from_slice(&cron_raw).unwrap();
    assert!(matches!(
        cron_resp,
        ControlCoreResponse::NextCronFire(NextCronFireDecision::Scheduled { .. })
    ));

    // 3. InitDag.
    let init_payload = InitDagCommand {
        execution_id: "exec-wasm-parity".to_owned(),
        program: prog.clone(),
        invocation_params: Vec::new(),
        initial_work_head: None,
        submitted_by: Some("ci".to_owned()),
        now_ms: 1_700_000_000_000,
    };
    let init_raw = assert_parity_and_determinism(
        &ControlCoreCommand::InitDag(Box::new(init_payload.clone())),
        "InitDag",
    );
    let init_snap = match serde_json::from_slice::<ControlCoreResponse>(&init_raw).unwrap() {
        ControlCoreResponse::InitDag(dec) => *dec.snapshot,
        other => panic!("expected InitDag response, got {other:?}"),
    };

    // 4. StepDag (complete `build`, rendering `review` prompt via minijinja).
    let ev1 = StepEvent::StageCompleted {
        runtime_stage: "build".into(),
        envelope: serde_json::json!({"content": "artifact-99"}),
        work_delta_artifact_id: None,
        observed_changed_files: Vec::new(),
        enforce_output_closure: false,
    };
    let step1_raw = assert_parity_and_determinism(
        &ControlCoreCommand::StepDag(Box::new(StepDagCommand {
            program: prog.clone(),
            snapshot: init_snap,
            event: ev1.clone(),
            now_ms: 1_700_000_001_000,
        })),
        "StepDag#1",
    );
    let snap1 = match serde_json::from_slice::<ControlCoreResponse>(&step1_raw).unwrap() {
        ControlCoreResponse::StepDag(dec) => *dec.snapshot,
        other => panic!("expected StepDag response, got {other:?}"),
    };

    let ev2 = StepEvent::StageCompleted {
        runtime_stage: "review".into(),
        envelope: serde_json::json!({"content": "lgtm"}),
        work_delta_artifact_id: None,
        observed_changed_files: Vec::new(),
        enforce_output_closure: false,
    };
    let step2_raw = assert_parity_and_determinism(
        &ControlCoreCommand::StepDag(Box::new(StepDagCommand {
            program: prog,
            snapshot: snap1,
            event: ev2.clone(),
            now_ms: 1_700_000_002_000,
        })),
        "StepDag#2",
    );
    let live_final_snap = match serde_json::from_slice::<ControlCoreResponse>(&step2_raw).unwrap() {
        ControlCoreResponse::StepDag(dec) => *dec.snapshot,
        other => panic!("expected StepDag response, got {other:?}"),
    };

    // 5. ReplayDag -> byte-for-byte identical across native, wasm #1, wasm #2, AND live step fold!
    let replay_raw = assert_parity_and_determinism(
        &ControlCoreCommand::ReplayDag(Box::new(ReplayDagCommand {
            init: init_payload,
            events: vec![
                TimestampedStepEvent {
                    event: ev1,
                    now_ms: 1_700_000_001_000,
                },
                TimestampedStepEvent {
                    event: ev2,
                    now_ms: 1_700_000_002_000,
                },
            ],
        })),
        "ReplayDag",
    );
    let replay_final_snap =
        match serde_json::from_slice::<ControlCoreResponse>(&replay_raw).unwrap() {
            ControlCoreResponse::ReplayDag(dec) => {
                assert_eq!(dec.events_applied, 2);
                *dec.snapshot
            }
            other => panic!("expected ReplayDag response, got {other:?}"),
        };

    assert_eq!(
        serde_json::to_vec(&live_final_snap).unwrap(),
        serde_json::to_vec(&replay_final_snap).unwrap(),
        "live step fold and replay_dag must yield byte-identical snapshots"
    );
}
