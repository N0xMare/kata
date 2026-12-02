//! `kata execution-provider list | inspect | certify` — thin CLI wrapper over
//! [`kata_worker::execution_provider_report`].

use anyhow::{Result, bail};

use super::output::OutputFormat;
use super::types::ExecutionProviderCmd;

/// Run `kata execution-provider <cmd>`.
///
/// # Errors
/// Propagates rendering failures, an unknown backend spelling, and — for
/// `certify` — the refusal itself, so the shell exit code carries the verdict.
pub fn run_execution_provider_cmd(cmd: ExecutionProviderCmd, format: OutputFormat) -> Result<()> {
    let (report, refusal) = match cmd {
        ExecutionProviderCmd::List => (kata_worker::execution_provider_report::list_report(), None),
        ExecutionProviderCmd::Inspect { provider } => (
            kata_worker::execution_provider_report::inspect_report(&provider)?,
            None,
        ),
        ExecutionProviderCmd::Certify { provider } => {
            kata_worker::execution_provider_report::certify_report(&provider)?
        }
    };

    match format {
        OutputFormat::Json => {
            super::output::emit_record(&report)?;
        }
        OutputFormat::Human => {
            print!(
                "{}",
                kata_worker::execution_provider_report::render_report(&report)
            );
        }
    }

    if let Some(refusal) = refusal {
        bail!("{refusal}");
    }
    Ok(())
}
