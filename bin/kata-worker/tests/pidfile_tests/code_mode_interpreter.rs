//! ADR 0003 Stage S4: `kata-worker` links ZERO Code Mode / nanocode / djs
//! crates and MUST NOT act as a Code Mode interpreter process. CM1/CM2
//! execution belongs strictly inside in-capsule `kata-harness`.

use std::process::Command;

/// **`kata-worker` refuses Code Mode interpreter invocation instead of
/// executing a cell.**
///
/// **Would red if:** `main` still dispatched to `kata_code_mode_host::run_if_interpreter()`
/// (the process would enter the interpreter loop and emit a Ready frame on
/// stdout rather than exiting non-zero with a CLI refusal).
#[test]
fn kata_worker_does_not_act_as_a_code_mode_interpreter() {
    let output = Command::new(env!("CARGO_BIN_EXE_kata-worker"))
        .arg("--__kata-code-mode-interpreter")
        .output()
        .expect("spawn kata-worker with legacy interpreter flag");
    assert!(
        !output.status.success(),
        "kata-worker must refuse legacy Code Mode interpreter flags (status={:?}, stdout={}, stderr={})",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert!(
        output.stdout.is_empty(),
        "kata-worker must not emit interpreter Ready frames on stdout: {:?}",
        String::from_utf8_lossy(&output.stdout),
    );
}
