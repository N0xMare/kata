//! Dedicated Linux System 2 control-plane binary (`kata-control`,
//! ADR 0003 §1 & S1, ADR 0005 Layer 1C).
//!
//! Owns durable workflow authority (`operational.db`, `stage_cache.db`/CAS,
//! `memory.db`, `ledger_events.db`), serves the REST/SSE API and
//! `GET /api/v1/deployment/facts`, and compiles submitted [`SourceBundle`]s
//! inside a re-executed, seccomp-confined `kata-eval-child`.
//!
//! Links ZERO worker, agent, nanocode, Code Mode, or QuickJS crates (enforced
//! by `tests/dependency_closure_guard.rs` via `cargo tree`).

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use kata_api::executor::WorkflowExecutor;
use kata_api::server::ApiServer;
use kata_api::state::AppState;
use kata_core::ConfigManager;
use kata_core::ledger::InFlightLedger;
use kata_core::operational::OperationalDb;
use kata_core::store::{SqliteNativeMemoryStore, SqliteWorkflowStore};
use kata_core::{SubsystemHealth, SubsystemId, SystemHealth};
use kata_eval_child::EvalChildProgram;
use kata_program::library::WorkflowLibrary;
use kata_transport::heartbeat::HeartbeatMonitor;
use kata_transport::supervisor::WorkerPoolSupervisor;
use kata_types::deployment_facts::DeploymentFacts;
use kata_workflow::delivery_service::DeliveryService;
use kata_workflow::dispatcher::Dispatcher;
use kata_workflow::execution_lifecycle::ExecutionLifecycleFace;

#[derive(Debug, Parser)]
#[command(
    name = "kata-control",
    version,
    about = "Kata System 2 control plane (durable authority + API + confined eval child)"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Boot and run the control-plane API and durable authority in the foreground.
    Serve {
        /// Node/control-plane configuration file (`kata.toml`).
        #[arg(long)]
        config: PathBuf,
    },
    /// Emit the self-verifying DeploymentFactsDocument JSON derived from a
    /// `kata.toml` configuration without starting a server.
    Facts {
        /// Configuration file (`kata.toml`).
        #[arg(long)]
        config: PathBuf,
        /// Optional output path (writes to stdout when omitted).
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

fn main() -> ExitCode {
    // Dispatch into the confined one-shot evaluation child FIRST, before any
    // CLI parse, config load, or thread spawn. Never returns when re-exec'd
    // with `kata_eval_child::EVAL_CHILD_ARGS`.
    kata_eval_child::run_if_eval_child();

    let cli = Cli::parse();
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(error) => {
            eprintln!("Error: failed to build tokio runtime: {error}");
            return ExitCode::FAILURE;
        }
    };
    match rt.block_on(run(cli)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Error: {error:#}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Command::Serve { config } => serve(&config).await,
        Command::Facts { config, out } => emit_facts(&config, out.as_deref()),
    }
}

fn emit_facts(config_path: &Path, out: Option<&Path>) -> Result<()> {
    let manager = ConfigManager::load(config_path)
        .with_context(|| format!("load config {}", config_path.display()))?;
    let cfg = manager.get();
    let facts = DeploymentFacts::from_config(&cfg, None).map_err(|e| anyhow::anyhow!("{e}"))?;
    let json = facts.to_json_pretty().map_err(|e| anyhow::anyhow!("{e}"))?;
    if let Some(out_path) = out {
        std::fs::write(out_path, json).with_context(|| format!("write {}", out_path.display()))?;
    } else {
        println!("{json}");
    }
    Ok(())
}

async fn serve(config_path: &Path) -> Result<()> {
    let manager = ConfigManager::load(config_path)
        .with_context(|| format!("load config {}", config_path.display()))?;
    let cfg = manager.get();

    std::fs::create_dir_all(&cfg.node.data_dir).with_context(|| {
        format!(
            "create control-plane data directory {}",
            cfg.node.data_dir.display()
        )
    })?;

    let health = Arc::new(SystemHealth::new());
    health.report(SubsystemId::Api, SubsystemHealth::Healthy);

    let supervisor = Arc::new(WorkerPoolSupervisor::new());
    let heartbeat = Arc::new(HeartbeatMonitor::new(
        Duration::from_millis(cfg.workers.heartbeat_interval_ms),
        Duration::from_millis(cfg.workers.heartbeat_grace_ms),
    ));

    let stage_cache = Arc::new(
        SqliteWorkflowStore::open(cfg.node.data_dir.join("stage_cache.db"))
            .context("open stage_cache.db / CAS")?
            .with_model_reuse_max_age(cfg.runtime.model_reuse_max_age_secs),
    );
    let ledger = InFlightLedger::open_at(&cfg.node.data_dir.join("ledger_events.db"))
        .context("open ledger_events.db")?;
    let operational = Arc::new(
        OperationalDb::open_with_cas(
            cfg.node.data_dir.join("operational.db"),
            stage_cache.shared_cas(),
        )
        .context("open operational.db")?,
    );
    ledger
        .bind_operational(&operational)
        .context("bind ledger to operational.db")?;
    let execution_lifecycle = ExecutionLifecycleFace::new(Arc::clone(&operational));

    let memory_store = Arc::new(
        SqliteNativeMemoryStore::open(cfg.node.data_dir.join("memory.db"))
            .context("open memory.db")?,
    );

    let dispatcher = Arc::new(
        Dispatcher::new(
            Arc::clone(&supervisor),
            Arc::clone(&heartbeat),
            Arc::clone(&ledger),
        )
        .with_execution_lifecycle(execution_lifecycle.clone())
        .with_send_timeout(Duration::from_millis(cfg.workers.dispatch_deadline_ms))
        .with_max_concurrent_dispatches(cfg.runtime.max_concurrent_dispatches),
    );

    let delivery_service = Arc::new(DeliveryService::new(
        Arc::clone(execution_lifecycle.db()),
        Arc::clone(&ledger),
    ));
    delivery_service
        .catch_up()
        .context("catch up delivery service")?;
    let delivery_task = {
        let svc = Arc::clone(&delivery_service);
        tokio::spawn(async move {
            svc.run().await;
        })
    };
    let bookkeeper_task = {
        let disp = Arc::clone(&dispatcher);
        tokio::spawn(async move {
            disp.run_bookkeeper().await;
        })
    };

    let library = Arc::new(WorkflowLibrary::default_roots());
    let workflow_executor = Arc::new(
        WorkflowExecutor::new(Arc::clone(&dispatcher), supervisor, library)
            .with_execution_lifecycle(execution_lifecycle)
            .with_cache_store(stage_cache)
            .with_memory_store(Arc::clone(&memory_store)),
    );

    let deployment_facts =
        DeploymentFacts::from_config(&cfg, None).map_err(|e| anyhow::anyhow!("{e}"))?;

    let state = AppState::with_executor(health, workflow_executor)
        .with_memory_store(memory_store)
        .with_deployment_facts(deployment_facts)
        .with_eval_child_program(EvalChildProgram::this_executable())
        .with_runtime_status(cfg.node.id.clone());

    let listener = tokio::net::TcpListener::bind(&cfg.api.bind)
        .await
        .with_context(|| format!("bind API listener on {}", cfg.api.bind))?;
    let bound_addr = listener.local_addr().context("read bound API address")?;

    let mut api_cfg = cfg.api.clone();
    api_cfg.bind = bound_addr.to_string();
    let server = ApiServer::build(&api_cfg, state).context("build ApiServer")?;
    let mut server_task = server.spawn_on(listener);

    eprintln!("KATA_CONTROL_LISTENING={bound_addr}");
    tracing::info!(%bound_addr, node_id = %cfg.node.id, "kata-control listening");

    wait_for_shutdown_signal().await;

    let _ = server_task.finish_shutdown(Duration::from_secs(5)).await;
    delivery_task.abort();
    bookkeeper_task.abort();
    Ok(())
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).expect("install SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
