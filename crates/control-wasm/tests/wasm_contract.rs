//! Formal sans-IO contract and CLI parity tests for `kata-control-wasm`
//! (ADR 0009 Part 2).
//!
//! Proves directly from the compiled `wasm32-wasip1` binary's WASM Import
//! Section (section id 2) that `kata-control-wasm.wasm` imports ONLY safe
//! `wasi_snapshot_preview1` stdio/args/env/exit symbols — ZERO `clock_time_get`,
//! ZERO `random_get`, ZERO filesystem (`path_*`), and ZERO socket/poll I/O!

#![forbid(unsafe_code)]

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use kata_control_core::{ControlCoreCommand, ControlCoreResponse};

/// Strict allowlist of WASI Preview 1 imports permitted in `kata-control-wasm.wasm`.
const ALLOWED_WASI_IMPORTS: &[&str] = &[
    "fd_read",
    "fd_write",
    "fd_close",
    "fd_fdstat_get",
    "fd_prestat_get",
    "fd_prestat_dir_name",
    "args_sizes_get",
    "args_get",
    "environ_sizes_get",
    "environ_get",
    "proc_exit",
];

/// Explicitly forbidden WASI ambient-authority imports (clock, RNG, filesystem, sockets).
const FORBIDDEN_WASI_IMPORTS: &[&str] = &[
    "clock_time_get",
    "clock_res_get",
    "random_get",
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
                "unexpected WASI import outside stdio/args/env/exit allowlist: {}::{}",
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
    // Build into a dedicated target dir so parallel `just test` never contends on
    // `target/` cargo locks while always auditing the exact current tree's WASM output.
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
            "--release",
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
        .join("release")
        .join("kata-control-wasm.wasm");
    assert!(
        wasm_path.is_file(),
        "expected compiled wasm at {}",
        wasm_path.display()
    );
    wasm_path
}

fn run_native_bin(stdin_bytes: &[u8]) -> ControlCoreResponse {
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
    serde_json::from_slice(&out.stdout).expect("parse ControlCoreResponse JSON")
}

#[test]
fn wasm_import_parser_refuses_planted_clock_and_random_imports() {
    // Minimal synthetic WASM with a type section (0->0) and import section importing
    // `wasi_snapshot_preview1::clock_time_get` and `wasi_snapshot_preview1::random_get`.
    let mut wasm = Vec::new();
    wasm.extend_from_slice(b"\0asm\x01\x00\x00\x00");
    // Section 1 (Type): 1 func type () -> ()
    wasm.extend_from_slice(&[1, 4, 1, 0x60, 0, 0]);
    // Section 2 (Import): 2 function imports
    let mut imp_sec = Vec::new();
    imp_sec.push(2);
    for name in ["clock_time_get", "random_get"] {
        let mod_name = b"wasi_snapshot_preview1";
        imp_sec.push(u8::try_from(mod_name.len()).unwrap());
        imp_sec.extend_from_slice(mod_name);
        imp_sec.push(u8::try_from(name.len()).unwrap());
        imp_sec.extend_from_slice(name.as_bytes());
        imp_sec.push(0x00); // func import
        imp_sec.push(0x00); // type index 0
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
fn compiled_wasm32_wasip1_binary_contains_only_stdio_args_env_exit_imports() {
    let wasm_path = ensure_release_wasm();
    let bytes = std::fs::read(&wasm_path).expect("read compiled .wasm");

    assert!(
        bytes.len() <= 2 * 1024 * 1024,
        "kata-control-wasm.wasm size {} bytes exceeds 2 MiB raw ceiling",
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
fn native_binary_dispatches_commands_and_enforces_8mib_stdin_cap() {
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

    let oversized = vec![b' '; 8 * 1024 * 1024 + 16];
    let too_big = run_native_bin(&oversized);
    assert!(matches!(
        too_big,
        ControlCoreResponse::Error { ref code, .. } if code == "input_too_large"
    ));
}
