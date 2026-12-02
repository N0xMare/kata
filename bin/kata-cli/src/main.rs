#![forbid(unsafe_code)]

use std::process::ExitCode;

fn main() -> ExitCode {
    kata_cli::cli::run_main()
}
