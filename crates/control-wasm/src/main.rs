//! Pure-Rust `wasm32-wasip1` stdin/stdout JSON engine over [`kata_control_core`]
//! (ADR 0009 Part 2).
//!
//! Reads a single bounded [`ControlCoreCommand`] JSON document from `stdin`
//! (hard cap: 16 MiB), dispatches purely through [`kata_control_core::dispatch`]
//! with zero ambient clock, RNG, environment, or filesystem access, and writes
//! a single compact [`ControlCoreResponse`] JSON document to `stdout`.

#![forbid(unsafe_code)]

use std::io::{self, Read as _, Write as _};

use kata_control_core::{ControlCoreCommand, ControlCoreResponse, dispatch};

/// Hard maximum accepted command payload on `stdin` (16 MiB).
const MAX_STDIN_BYTES: usize = 16 * 1024 * 1024;

fn main() {
    let mut input = Vec::new();
    let limit = u64::try_from(MAX_STDIN_BYTES).unwrap_or(u64::MAX) + 1;
    let response = match io::stdin().take(limit).read_to_end(&mut input) {
        Err(err) => ControlCoreResponse::Error {
            code: "stdin_read_error".to_owned(),
            message: format!("failed to read stdin: {err}"),
        },
        Ok(_) if input.len() > MAX_STDIN_BYTES => ControlCoreResponse::Error {
            code: "input_too_large".to_owned(),
            message: format!("command payload exceeds maximum size of {MAX_STDIN_BYTES} bytes"),
        },
        Ok(_) => match serde_json::from_slice::<ControlCoreCommand>(&input) {
            Ok(cmd) => dispatch(cmd),
            Err(err) => ControlCoreResponse::Error {
                code: "invalid_command_json".to_owned(),
                message: format!("failed to parse ControlCoreCommand JSON: {err}"),
            },
        },
    };

    let stdout = io::stdout();
    let mut handle = stdout.lock();
    if serde_json::to_writer(&mut handle, &response).is_err() || handle.flush().is_err() {
        std::process::exit(1);
    }
}
