//! `kata-control node environment release <id>` — retires an unbound promoted
//! Nix node environment under exclusive `<data_dir>/main.lock` authority.

use std::path::PathBuf;

use anyhow::{Context, Result, bail};

use crate::admin::upgrade::resolve_data_dir;
use crate::data_dir_lock::DataDirLock;

/// Refusal token while `kata-control serve` holds `<data_dir>/main.lock`.
pub const RELEASE_REQUIRES_STOPPED_MAIN: &str = "node_environment_release_requires_stopped_main";

/// `kata-control node environment release <id> [--data-dir <dir> | --config <path>] [--json]`.
pub fn run_release_cmd(
    environment: &str,
    data_dir: Option<PathBuf>,
    config: Option<PathBuf>,
    json: bool,
) -> Result<()> {
    let environment_id: [u8; 32] = hex::decode(environment)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .with_context(|| {
            format!("`{environment}` is not a 64-hex-digit environment id (boot logs it)")
        })?;
    let data_dir = resolve_data_dir(data_dir, config)?;
    if !data_dir.join("operational.db").exists() {
        bail!(
            "no operational nucleus at {}; there is no environment to release",
            data_dir.display()
        );
    }
    let authority_lock = DataDirLock::acquire(&data_dir, None).with_context(|| {
        format!(
            "{RELEASE_REQUIRES_STOPPED_MAIN}: kata-control holds the data-directory lock for {}; \
             stop it and retry",
            data_dir.display()
        )
    })?;
    let data_dir = authority_lock.data_dir().to_path_buf();
    let db = kata_core::OperationalDb::open(data_dir.join("operational.db"))
        .context("open the operational nucleus")?;
    kata_core::environment::release_environment(&db, &data_dir, environment_id)
        .with_context(|| format!("release Nix environment {environment}"))?;
    if json {
        println!(
            "{}",
            serde_json::json!({"environment_id": environment, "released": true})
        );
    } else {
        println!("released Nix environment {environment}");
    }
    Ok(())
}
