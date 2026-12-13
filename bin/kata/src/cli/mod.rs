//! Thin, macOS/Linux-portable `kata` toolchain & remote-control CLI surface.
//!
//! Links ZERO runtime, database, VCS, worker, agent, or Linux-only crates.

mod api_token;
mod cockpit;
mod context;
mod eval;
mod evidence;
mod init;
mod lsp;
pub mod mcp;
mod operator;
mod output;
mod skill;
mod types;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use kata_client::KataClient;
use kata_op_contract::OpError;
use kata_program::bundle::pack_source_bundle_from_file;
use kata_program::library::WorkflowLibrary;
use kata_program::preflight::build_workflow_compiled_artifact_from_file_with_facts;
use kata_types::bundle::SourceBundle;
use kata_types::config::KataConfig;
use kata_types::deployment_facts::DeploymentFacts;
use kata_types::execution::{ExecutionRecord, ExecutionStatus};

pub use output::OutputFormat;
pub use types::{
    ApiTokenCmd, BundleCmd, CliApiScope, ContextCmd, EvidenceCmd, FactoryCmd, MemoryCmd, RunCmd,
    SkillCmd, SkillHost, SteerCmd, WaitWakeOn, WorkflowsCmd,
};

use self::context::{ClientConfig, ContextEntry, config_path, resolve_current_endpoint};

#[derive(Debug, Parser)]
#[command(
    name = "kata",
    version,
    about = "Thin, portable kata toolchain & remote-control client CLI"
)]
pub struct Cli {
    /// Base URL of the remote kata-control API (overrides saved context and KATA_API_URL).
    #[arg(long, global = true)]
    pub api_url: Option<String>,

    /// Named deployment context from `~/.config/kata/config.toml`.
    #[arg(long, env = "KATA_CONTEXT", global = true)]
    pub context: Option<String>,

    /// Output format (`human` or `json`). `run list` emits newline-delimited
    /// JSON (NDJSON), one execution record per line, under `--format json` / `--json`.
    #[arg(long, value_enum, default_value_t = OutputFormat::Human, global = true)]
    pub format: OutputFormat,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Check a `.star` workflow pack (or `--all` library workflows) without running it.
    Check {
        /// Workflow library name or path to a `.star` file (omit when passing `--all`).
        #[arg(required_unless_present = "all", conflicts_with = "all")]
        workflow: Option<String>,
        /// Check every workflow discovered in the local layered library.
        #[arg(long)]
        all: bool,
        /// Target deployment to judge against — either an API base URL
        /// (`http://...` / `https://...`) or a local DeploymentFacts JSON file.
        #[arg(long, conflicts_with = "config")]
        against: Option<String>,
        /// Local `kata.toml` whose `[node]` facts to judge against.
        #[arg(long, env = "KATA_CONFIG", conflicts_with = "against")]
        config: Option<PathBuf>,
        /// Exit non-zero if the compiled program has verifier warnings.
        #[arg(long)]
        deny_warnings: bool,
    },
    /// Compile a `.star` workflow pack into checked IR JSON.
    Build {
        /// Workflow library name or path to a `.star` file.
        workflow: String,
        /// Write compiled artifact JSON to this path (stdout if omitted).
        #[arg(long)]
        out: Option<PathBuf>,
        /// Target deployment (`http(s)://...` or local facts JSON file).
        #[arg(long, conflicts_with = "config")]
        against: Option<String>,
        /// Local `kata.toml` whose `[node]` facts to judge against.
        #[arg(long, env = "KATA_CONFIG", conflicts_with = "against")]
        config: Option<PathBuf>,
        /// Exit non-zero if the compiled program has verifier warnings.
        #[arg(long)]
        deny_warnings: bool,
    },
    /// Pack or verify canonical self-verifying workflow SourceBundles.
    Bundle {
        #[command(subcommand)]
        cmd: BundleCmd,
    },
    /// Inspect, check, test, or dump the schema catalog for workflows.
    Workflows {
        #[command(subcommand)]
        cmd: WorkflowsCmd,
    },
    /// Submit a workflow (packing local `.star` files into a SourceBundle) or
    /// invoke run-scoped operator controls (`list`, `show`, `output`, `current`,
    /// `wait`, `candidate-diff`, `pause`, `resume`, `approve`, `reject`,
    /// `cancel`, `promote`, `park`, `forge-reconcile`, `discharge-stop`).
    Run {
        #[command(subcommand)]
        cmd: Option<RunCmd>,
        /// Workflow library name, `.star` file path, or pre-packed `.json` bundle.
        workflow: Option<String>,
        /// Typed invocation param `name=value` (repeatable).
        #[arg(long = "param", value_name = "NAME=VALUE")]
        param: Vec<String>,
        /// JSON object file providing invocation params (merged with `--param`).
        #[arg(long = "params-file")]
        params_file: Option<PathBuf>,
        /// Target ref (`trunk` or `pr:<N>`).
        #[arg(long)]
        target: Option<String>,
        /// Pin the locally compiled `program_hash` in the submitted SourceBundle
        /// so the server refuses any compiler disagreement by name.
        #[arg(long)]
        pin_hash: bool,
        /// Stream live status/stage progress until the execution reaches a
        /// terminal state (exits non-zero on failure or cancellation).
        #[arg(long, short = 'w')]
        watch: bool,
    },
    /// Manage saved remote deployment contexts (`~/.config/kata/config.toml`).
    Context {
        #[command(subcommand)]
        cmd: ContextCmd,
    },
    /// List recent executions on the remote kata-control API.
    #[command(alias = "list")]
    Ps {
        /// Maximum number of executions to display.
        #[arg(long, default_value_t = 20)]
        limit: usize,
        /// Filter by status (`pending`, `running`, `completed`, `failed`, `cancelled`).
        #[arg(long)]
        status: Option<String>,
    },
    /// Fetch and display stage outputs/logs for an execution.
    Logs {
        /// Execution ID.
        execution_id: String,
        /// Optional specific stage name (shows all stages when omitted).
        stage: Option<String>,
        /// Tail-truncate output to at most this many UTF-8 bytes (token-bounded mode for agents).
        #[arg(long, value_name = "BYTES")]
        tail_bytes: Option<usize>,
    },
    /// Stream live SSE events for an execution until terminal.
    Watch {
        #[arg(required_unless_present = "current", conflicts_with = "current")]
        execution_id: Option<String>,
        #[arg(long)]
        current: bool,
        #[arg(long, requires = "current")]
        active: bool,
        #[arg(long)]
        include_outputs: bool,
        #[arg(long, default_value_t = 300)]
        timeout_secs: u64,
    },
    /// Tail the global execution ledger SSE event stream.
    Events {
        #[arg(long)]
        filter_execution: Option<String>,
        #[arg(long = "status")]
        status: Vec<String>,
        #[arg(long)]
        since: Option<u64>,
        #[arg(long = "exit-on")]
        exit_on: Vec<String>,
    },
    /// Render the replay trace for an execution.
    Replay {
        #[arg(required_unless_present = "current", conflicts_with = "current")]
        execution_id: Option<String>,
        #[arg(long)]
        current: bool,
        #[arg(long, requires = "current")]
        active: bool,
        #[arg(long)]
        include_outputs: bool,
    },
    /// Render a compact run summary for an execution.
    RunSummary {
        #[arg(required_unless_present = "current", conflicts_with = "current")]
        execution_id: Option<String>,
        #[arg(long)]
        current: bool,
        #[arg(long, requires = "current")]
        active: bool,
    },
    /// Explain an execution's routing, gates, and outcome.
    Explain {
        #[arg(required_unless_present = "current", conflicts_with = "current")]
        execution_id: Option<String>,
        #[arg(long)]
        current: bool,
        #[arg(long, requires = "current")]
        active: bool,
    },
    /// Render a closeout report or export a report bundle for an execution.
    Report {
        #[arg(required_unless_present = "current", conflicts_with = "current")]
        execution_id: Option<String>,
        #[arg(long)]
        current: bool,
        #[arg(long, requires = "current")]
        active: bool,
        #[arg(long)]
        bundle: bool,
        #[arg(long, value_name = "DIR", conflicts_with = "bundle")]
        bundle_dir: Option<PathBuf>,
    },
    /// Render an execution's stage timeline.
    Timeline {
        #[arg(required_unless_present = "current", conflicts_with = "current")]
        execution_id: Option<String>,
        #[arg(long)]
        current: bool,
        #[arg(long, requires = "current")]
        active: bool,
    },
    /// Diff an execution's outputs or workspace changes for a stage.
    Diff {
        execution_id: String,
        #[arg(long)]
        stage: String,
    },
    /// Summarize token/cost usage across recent executions.
    Usage {
        #[arg(long, default_value = "7d")]
        since: String,
    },
    /// Run an A/B evaluation matrix across named variant input sets and compare results.
    Eval {
        /// Workflow name, `.star` file path, or pre-packed `.json` SourceBundle.
        workflow: String,
        /// Path to a JSON array of 2..=16 named variant input objects
        /// (`[{"name": "sonnet", "inputs": {...}}, ...]`).
        #[arg(long)]
        matrix: PathBuf,
        /// Wait until every submitted variant execution reaches a terminal status.
        #[arg(long)]
        wait: bool,
        /// Emit machine-readable JSON comparison output.
        #[arg(long)]
        json: bool,
    },
    /// Steer an active execution live (`kata steer <exec-id> <guidance>`), or run
    /// steering/evidence subcommands.
    Steer {
        #[command(subcommand)]
        cmd: Option<SteerCmd>,
        /// Execution ULID to steer live (when no subcommand is given).
        execution_id: Option<String>,
        /// Bounded operator steering guidance (`<= 16 KiB`, non-empty).
        guidance: Option<String>,
    },
    /// Native memory/context commands backed by the running Kata API node.
    Memory {
        #[command(subcommand)]
        cmd: MemoryCmd,
    },
    /// Product-facing controller commands for autonomous factory workflows.
    Factory {
        #[command(subcommand)]
        cmd: FactoryCmd,
    },
    /// Promote an execution's parked candidate branch onto trunk.
    Promote { execution_id: String },
    /// Park an execution's workspace onto a durable branch ref.
    Park {
        execution_id: String,
        /// Optional explicit parked ref name.
        #[arg(long)]
        ref_name: Option<String>,
    },
    /// Fetch and verify `GET /api/v1/deployment/facts` from the remote API.
    Facts {
        /// Optional path to write the verified DeploymentFactsDocument JSON.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Query `GET /api/v1/health`.
    Health,
    /// Query `GET /api/v1/system/status`.
    Status,
    /// Query `GET /api/v1/version` (and optionally compare against this CLI's build).
    Version {
        #[arg(long)]
        compare: bool,
    },
    /// List pending approvals from the remote API.
    Approvals,
    /// List registered workers from the remote API.
    Workers,
    /// Print workspace awareness snapshot (or one execution's workspace view).
    Workspace {
        /// Optional execution ID to inspect that execution's workspace details.
        execution_id: Option<String>,
    },
    /// Print one execution's workspace awareness view.
    ExecutionWorkspace { execution_id: String },
    /// Show a single execution record by id.
    Show { execution_id: String },
    /// Cancel a running or paused execution by id.
    Cancel {
        execution_id: String,
        #[arg(long, default_value = "cancelled via kata")]
        reason: String,
    },
    /// Durably pause a running execution at its next stage boundary.
    Pause {
        execution_id: String,
        #[arg(long)]
        reason: Option<String>,
    },
    /// Resume a paused execution immediately.
    Resume { execution_id: String },
    /// Approve a parked execution gate (with optional bounded operator guidance).
    Approve {
        /// Execution ULID or approval gate (assignment) ULID.
        execution_id: String,
        /// Optional assignment ID (auto-resolved when the execution has exactly
        /// one pending approval gate, or omitted when passing a gate ID directly).
        assignment_id: Option<String>,
        /// Optional bounded operator guidance (`<= 16 KiB`) attached durably to
        /// the approval decision.
        #[arg(long)]
        guidance: Option<String>,
    },
    /// Reject a parked execution gate.
    Reject {
        execution_id: String,
        /// Optional assignment ID (auto-resolved when the execution has exactly
        /// one pending approval gate).
        assignment_id: Option<String>,
        #[arg(long, default_value = "rejected via kata")]
        reason: String,
    },
    /// Initialize a project-local `.kata/` configuration and starter workflows.
    Init {
        /// Path to write `kata.toml` (defaults to `.kata/kata.toml`).
        #[arg(long, default_value = ".kata/kata.toml")]
        config: PathBuf,
        /// Replace an existing `kata.toml` (saving a `.toml.bak` backup).
        #[arg(long)]
        force: bool,
        /// Print the rendered `kata.toml` to stdout without touching disk.
        #[arg(long)]
        print: bool,
    },
    /// Validate a `kata.toml` configuration file offline.
    Config {
        #[command(subcommand)]
        cmd: ConfigCmd,
    },
    /// Mint scoped, ed25519-signed API bearer tokens.
    ApiToken {
        #[command(subcommand)]
        cmd: ApiTokenCmd,
    },
    /// Inspect preserved offline evidence packets.
    Evidence {
        #[command(subcommand)]
        cmd: EvidenceCmd,
    },
    /// Wire kata MCP + authoring skill into a host coding agent.
    Skill {
        #[command(subcommand)]
        cmd: SkillCmd,
    },
    /// Run the Starlark language server for workflow packs: compiler
    /// diagnostics, budget/posture lints, hover docs and completions over
    /// LSP JSON-RPC 2.0 on stdin/stdout.
    Lsp {
        /// Serve over stdin/stdout (the only transport; accepted for editors
        /// that pass it).
        #[arg(long)]
        stdio: bool,
    },
    /// Run the thin OPERATE-only stdio JSON-RPC 2.0 MCP server.
    Mcp {
        /// Serve only workstation-local `author`/`check` and the DSL catalog
        /// without connecting to a remote `kata-control` API.
        #[arg(long, conflicts_with = "connect")]
        no_engine: bool,
        /// Remote `kata-control` API URL to attach to (overrides `--api-url` / context).
        #[arg(long, value_name = "URL", conflicts_with = "no_engine")]
        connect: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum ConfigCmd {
    /// Parse, validate, and judge declared `[agents.*]` blocks in `kata.toml`.
    Check {
        /// Path to `kata.toml`.
        #[arg(long)]
        config: PathBuf,
    },
}

/// Map a CLI error onto kata's deterministic exit-code contract.
#[must_use]
pub fn exit_code_for_error(err: &anyhow::Error) -> i32 {
    use kata_client::KataClientError;

    if let Some(client_err) = err.downcast_ref::<KataClientError>() {
        match client_err {
            KataClientError::SseClosedWithoutMatch { .. } => return 65,
            KataClientError::CursorStale => return 66,
            _ => {}
        }
        if let Some(code) = client_err.op_error_code() {
            return code.exit_code();
        }
    }
    err.downcast_ref::<OpError>().map_or(1, OpError::exit_code)
}

pub(crate) fn failed_execution_is_an_engine_error(
    execution_id: impl std::fmt::Display,
    reason: &str,
) -> anyhow::Error {
    OpError::engine(format!("execution {execution_id} failed: {reason}")).into()
}

pub(crate) fn cancelled_execution_is_an_engine_error(
    execution_id: impl std::fmt::Display,
) -> anyhow::Error {
    OpError::engine(format!("execution {execution_id} was cancelled")).into()
}

pub(crate) fn looks_like_path(s: &str) -> bool {
    let path = Path::new(s);
    path.is_file()
        || s.contains(std::path::MAIN_SEPARATOR)
        || s.contains('/')
        || path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("star"))
}

/// Top-level CLI entry point invoked by `src/main.rs`.
pub fn run_main() -> ExitCode {
    if kata_types::operator_dotenv_enabled() {
        let _ = dotenvy::dotenv();
    }
    let cli = Cli::parse();
    match dispatch(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Error: {error:#}");
            let code = exit_code_for_error(&error);
            ExitCode::from(u8::try_from(code).unwrap_or(1))
        }
    }
}

fn run_config_check_cmd(path: &Path) -> Result<()> {
    let raw =
        std::fs::read_to_string(path).with_context(|| format!("read config {}", path.display()))?;
    let cfg: KataConfig =
        toml::from_str(&raw).with_context(|| format!("parse config {}", path.display()))?;
    cfg.validate()
        .map_err(|e| anyhow::anyhow!("config validation failed for {}: {e}", path.display()))?;

    kata_types::containment_policy::install_node_containment_policy(cfg.containment);
    kata_types::node_profile::mark_node_installed();
    kata_types::node_profile::install_node_agents(cfg.agents.clone());

    let mut unservable = Vec::new();
    for (label, agent) in &cfg.agents {
        if agent.is_deterministic() {
            continue;
        }
        let selects = format!("agent `{label}`");
        if let Err(refusal) =
            kata_program::execution_program::refuse_agent_block(&selects, label, agent)
        {
            unservable.push(format!("`[agents.{label}]`: {refusal}"));
        }
    }

    println!("config {} parsed and validated OK", path.display());
    println!("  node.id       = {}", cfg.node.id);
    println!("  node.data_dir = {}", cfg.node.data_dir.display());
    println!("  api.bind      = {}", cfg.api.bind);
    println!("  agents        = {} defined", cfg.agents.len());
    if !unservable.is_empty() {
        println!("  unservable agent blocks = {}", unservable.len());
        for block in &unservable {
            println!("    {block}");
        }
        bail!(
            "config {} parsed and validated OK, but {} agent block(s) are unservable — every stage \
             that selects one is refused at check and at admission: {}",
            path.display(),
            unservable.len(),
            unservable.join("; ")
        );
    }
    Ok(())
}

fn block_on<T>(future: impl std::future::Future<Output = Result<T>>) -> Result<T> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("building tokio runtime for CLI command")?
        .block_on(future)
}

fn resolve_api_url(cli_api_url: Option<&str>, cli_context: Option<&str>) -> Result<String> {
    Ok(resolve_current_endpoint(cli_api_url, cli_context)?.api_url)
}

fn build_client(cli_api_url: Option<&str>, cli_context: Option<&str>) -> Result<KataClient> {
    resolve_current_endpoint(cli_api_url, cli_context)?.to_client()
}

#[allow(clippy::too_many_lines)]
fn dispatch(cli: Cli) -> Result<()> {
    let api_url_opt = cli.api_url.as_deref();
    let context_opt = cli.context.as_deref();
    let format = cli.format;

    match cli.command {
        Command::Init {
            config,
            force,
            print,
        } => init::run_init_cmd(config, force, print),
        Command::Config {
            cmd: ConfigCmd::Check { config },
        } => run_config_check_cmd(&config),
        Command::ApiToken { cmd } => api_token::run_api_token_cmd(cmd),
        Command::Evidence { cmd } => evidence::run_evidence_cmd(cmd),
        Command::Skill { cmd } => match cmd {
            SkillCmd::Install { host, dir, connect } => {
                skill::run_skill_install_cmd(host, dir, connect)
            }
        },
        Command::Context { cmd } => run_context_cmd(cmd, api_url_opt, context_opt, format),
        Command::Watch {
            execution_id,
            current,
            active,
            include_outputs,
            timeout_secs,
        } => {
            let api_url = resolve_api_url(api_url_opt, context_opt)?;
            operator::run_watch_cmd(
                &api_url,
                execution_id,
                current,
                active,
                include_outputs,
                timeout_secs,
            )
        }
        Command::Events {
            filter_execution,
            status,
            since,
            exit_on,
        } => {
            let api_url = resolve_api_url(api_url_opt, context_opt)?;
            operator::run_events_cmd(&api_url, filter_execution, status, since, exit_on)
        }
        Command::Replay {
            execution_id,
            current,
            active,
            include_outputs,
        } => {
            let api_url = resolve_api_url(api_url_opt, context_opt)?;
            operator::run_replay_cmd(&api_url, execution_id, current, active, include_outputs)
        }
        Command::RunSummary {
            execution_id,
            current,
            active,
        } => {
            let api_url = resolve_api_url(api_url_opt, context_opt)?;
            operator::run_run_summary_cmd(&api_url, execution_id, current, active)
        }
        Command::Explain {
            execution_id,
            current,
            active,
        } => {
            let api_url = resolve_api_url(api_url_opt, context_opt)?;
            operator::run_explain_cmd(&api_url, execution_id, current, active, format)
        }
        Command::Report {
            execution_id,
            current,
            active,
            bundle,
            bundle_dir,
        } => {
            let api_url = resolve_api_url(api_url_opt, context_opt)?;
            operator::run_report_cmd(
                &api_url,
                execution_id,
                current,
                active,
                operator::ReportOutputMode::from_flags(bundle, bundle_dir),
                format,
            )
        }
        Command::Timeline {
            execution_id,
            current,
            active,
        } => {
            let api_url = resolve_api_url(api_url_opt, context_opt)?;
            operator::run_timeline_cmd(&api_url, execution_id, current, active, format)
        }
        Command::Diff {
            execution_id,
            stage,
        } => {
            let api_url = resolve_api_url(api_url_opt, context_opt)?;
            operator::run_diff_cmd(&api_url, execution_id, stage, format)
        }
        Command::Usage { since } => {
            let api_url = resolve_api_url(api_url_opt, context_opt)?;
            operator::run_usage_cmd(&api_url, &since, format)
        }
        Command::Eval {
            workflow,
            matrix,
            wait,
            json,
        } => block_on(async {
            let client = build_client(api_url_opt, context_opt)?;
            eval::run_eval_cmd(&client, workflow, &matrix, wait, json, format).await
        }),
        Command::Steer {
            cmd: Some(sub),
            execution_id: None,
            guidance: None,
        } => {
            let api_url = resolve_api_url(api_url_opt, context_opt)?;
            operator::run_steer_cmd(&api_url, sub)
        }
        Command::Steer {
            cmd: Some(_), ..
        } => Err(OpError::usage(
            "cannot combine a `steer` subcommand with positional `<execution_id> <guidance>` arguments",
        )
        .into()),
        Command::Steer {
            cmd: None,
            execution_id,
            guidance,
        } => {
            let execution_id = execution_id.ok_or_else(|| {
                OpError::usage(
                    "specify `<execution_id> <guidance>` or a `steer` subcommand \
                     (e.g. `kata steer <exec-id> \"focus on tests\"`)",
                )
            })?;
            let guidance = guidance.ok_or_else(|| {
                OpError::usage("`kata steer <execution_id> <guidance>` requires guidance text")
            })?;
            kata_types::steering::validate_steering_guidance(&guidance)
                .map_err(OpError::usage)?;
            block_on(async {
                let client = build_client(api_url_opt, context_opt)?;
                let resp = client.steer_execution(&execution_id, &guidance).await?;
                match format {
                    OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&resp)?),
                    OutputFormat::Human => println!(
                        "steered {} (attempt={}, seq={}, bytes={}, delivered={})",
                        resp.execution_id,
                        resp.attempt_id,
                        resp.seq,
                        resp.guidance_bytes,
                        resp.delivered
                    ),
                }
                Ok(())
            })
        }
        Command::Memory { cmd } => {
            let api_url = resolve_api_url(api_url_opt, context_opt)?;
            operator::run_memory_cmd(&api_url, cmd)
        }
        Command::Factory { cmd } => {
            let api_url = resolve_api_url(api_url_opt, context_opt)?;
            operator::run_factory_cmd(&api_url, cmd, format)
        }
        Command::ExecutionWorkspace { execution_id } => {
            let api_url = resolve_api_url(api_url_opt, context_opt)?;
            operator::run_execution_workspace_cmd(&api_url, execution_id)
        }
        Command::Version { compare } => {
            if compare {
                let api_url = resolve_api_url(api_url_opt, context_opt)?;
                operator::run_version_cmd(&api_url, true)
            } else {
                block_on(async {
                    let client = build_client(api_url_opt, context_opt)?;
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&client.version().await?)?
                    );
                    Ok(())
                })
            }
        }
        Command::Run {
            cmd: Some(sub),
            workflow: None,
            ..
        } => {
            let api_url = resolve_api_url(api_url_opt, context_opt)?;
            operator::run_run_cmd(&api_url, sub, format)
        }
        Command::Run {
            cmd: Some(_),
            workflow: Some(_),
            ..
        } => Err(OpError::usage("cannot pass both a workflow and a `run` subcommand").into()),
        Command::Run {
            cmd: None,
            workflow,
            param,
            params_file,
            target,
            pin_hash,
            watch,
        } => {
            let workflow = workflow.ok_or_else(|| {
                OpError::usage(
                    "specify a workflow name/path or a `run` subcommand (e.g. `run list`)",
                )
            })?;
            let params = operator::parse_cli_params(&param, params_file.as_deref())?;
            block_on(run_workflow_submit(
                api_url_opt,
                context_opt,
                format,
                workflow,
                params,
                target,
                pin_hash,
                watch,
            ))
        }
        Command::Check {
            workflow,
            all,
            against,
            config,
            deny_warnings,
        } => block_on(run_check_cmd(
            workflow,
            all,
            against,
            config,
            deny_warnings,
            format,
        )),
        Command::Build {
            workflow,
            out,
            against,
            config,
            deny_warnings,
        } => block_on(run_build_cmd(workflow, out, against, config, deny_warnings)),
        Command::Bundle { cmd } => block_on(run_bundle_cmd(cmd, format)),
        Command::Workflows { cmd } => run_workflows_cmd(cmd, format),
        Command::Ps { limit, status } => {
            block_on(run_ps_cmd(api_url_opt, context_opt, limit, status, format))
        }
        Command::Logs {
            execution_id,
            stage,
            tail_bytes,
        } => block_on(run_logs_cmd(
            api_url_opt,
            context_opt,
            execution_id,
            stage,
            tail_bytes,
            format,
        )),
        Command::Promote { execution_id } => block_on(async {
            let client = build_client(api_url_opt, context_opt)?;
            client.promote(&execution_id).await?;
            match format {
                OutputFormat::Json => println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "promoted": execution_id,
                    }))?
                ),
                OutputFormat::Human => println!("promoted {execution_id}"),
            }
            Ok(())
        }),
        Command::Park {
            execution_id,
            ref_name,
        } => block_on(async {
            let client = build_client(api_url_opt, context_opt)?;
            let parked = client.park(&execution_id, ref_name.as_deref()).await?;
            match format {
                OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&parked)?),
                OutputFormat::Human => {
                    println!(
                        "parked {execution_id} -> {} ({})",
                        parked.parked_ref, parked.commit_sha
                    );
                }
            }
            Ok(())
        }),
        Command::Facts { out } => block_on(async {
            let client = build_client(api_url_opt, context_opt)?;
            let facts = client.deployment_facts().await?;
            let json = facts.to_json_pretty().map_err(|e| anyhow::anyhow!("{e}"))?;
            if let Some(out_path) = out {
                std::fs::write(&out_path, json)
                    .with_context(|| format!("write {}", out_path.display()))?;
            } else {
                println!("{json}");
            }
            Ok(())
        }),
        Command::Health => {
            let api_url = resolve_api_url(api_url_opt, context_opt)?;
            operator::run_health_cmd(&api_url)
        }
        Command::Status => {
            let api_url = resolve_api_url(api_url_opt, context_opt)?;
            operator::run_status_cmd(&api_url)
        }
        Command::Approvals => {
            let api_url = resolve_api_url(api_url_opt, context_opt)?;
            operator::run_approvals_cmd(&api_url)
        }
        Command::Workers => {
            let api_url = resolve_api_url(api_url_opt, context_opt)?;
            operator::run_workers_cmd(&api_url)
        }
        Command::Workspace { execution_id } => {
            let api_url = resolve_api_url(api_url_opt, context_opt)?;
            if let Some(id) = execution_id {
                operator::run_execution_workspace_cmd(&api_url, id)
            } else {
                operator::run_workspace_cmd(&api_url)
            }
        }
        Command::Show { execution_id } => block_on(async {
            let client = build_client(api_url_opt, context_opt)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&client.observe(&execution_id).await?)?
            );
            Ok(())
        }),
        Command::Cancel {
            execution_id,
            reason,
        } => block_on(async {
            let client = build_client(api_url_opt, context_opt)?;
            client.cancel(&execution_id, &reason).await?;
            println!("cancelled {execution_id}");
            Ok(())
        }),
        Command::Pause {
            execution_id,
            reason,
        } => block_on(async {
            let client = build_client(api_url_opt, context_opt)?;
            let out = client.pause(&execution_id, reason.as_deref()).await?;
            match format {
                OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&out)?),
                OutputFormat::Human => {
                    if out.already_paused {
                        println!("already paused {execution_id}");
                    } else {
                        println!("paused {execution_id}");
                    }
                }
            }
            Ok(())
        }),
        Command::Resume { execution_id } => block_on(async {
            let client = build_client(api_url_opt, context_opt)?;
            let out = client.resume(&execution_id).await?;
            match format {
                OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&out)?),
                OutputFormat::Human => {
                    if out.resumed {
                        println!("resumed {execution_id}");
                    } else {
                        println!("not paused {execution_id}");
                    }
                }
            }
            Ok(())
        }),
        Command::Approve {
            execution_id,
            assignment_id,
            guidance,
        } => {
            if let Some(text) = guidance.as_deref() {
                kata_types::steering::validate_steering_guidance(text)
                    .map_err(OpError::usage)?;
            }
            block_on(async {
                let client = build_client(api_url_opt, context_opt)?;
                if let Some(explicit_assignment) = assignment_id {
                    client
                        .approve_with_guidance(
                            &execution_id,
                            &explicit_assignment,
                            guidance.as_deref(),
                        )
                        .await?;
                    match format {
                        OutputFormat::Json => println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "approved": execution_id,
                                "assignment_id": explicit_assignment,
                                "guidance_attached": guidance.is_some(),
                            }))?
                        ),
                        OutputFormat::Human => {
                            println!("approved {execution_id} ({explicit_assignment})");
                        }
                    }
                    return Ok(());
                }
                let approvals = client.list_approvals().await?;
                if let Some(gate) = approvals
                    .iter()
                    .find(|gate| gate.assignment_id == execution_id)
                {
                    let resp = client
                        .approve_gate_with_guidance(&gate.assignment_id, guidance.as_deref())
                        .await?;
                    match format {
                        OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&resp)?),
                        OutputFormat::Human => println!(
                            "approved {} ({})",
                            gate.execution_id, gate.assignment_id
                        ),
                    }
                    return Ok(());
                }
                let Ok(resolved_assignment) =
                    resolve_gate_assignment_id(&client, &execution_id, None).await
                else {
                    let resp = client
                        .approve_gate_with_guidance(&execution_id, guidance.as_deref())
                        .await?;
                    match format {
                        OutputFormat::Json => {
                            println!("{}", serde_json::to_string_pretty(&resp)?);
                        }
                        OutputFormat::Human => {
                            let resolved_exec = resp
                                .get("execution_id")
                                .and_then(serde_json::Value::as_str)
                                .unwrap_or(&execution_id);
                            let resolved_gate = resp
                                .get("assignment_id")
                                .and_then(serde_json::Value::as_str)
                                .unwrap_or(&execution_id);
                            println!("approved {resolved_exec} ({resolved_gate})");
                        }
                    }
                    return Ok(());
                };
                client
                    .approve_with_guidance(&execution_id, &resolved_assignment, guidance.as_deref())
                    .await?;
                match format {
                    OutputFormat::Json => println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "approved": execution_id,
                            "assignment_id": resolved_assignment,
                            "guidance_attached": guidance.is_some(),
                        }))?
                    ),
                    OutputFormat::Human => {
                        println!("approved {execution_id} ({resolved_assignment})");
                    }
                }
                Ok(())
            })
        }
        Command::Reject {
            execution_id,
            assignment_id,
            reason,
        } => block_on(async {
            let client = build_client(api_url_opt, context_opt)?;
            let assignment_id =
                resolve_gate_assignment_id(&client, &execution_id, assignment_id).await?;
            client
                .reject(&execution_id, &assignment_id, &reason)
                .await?;
            match format {
                OutputFormat::Json => println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "rejected": execution_id,
                        "assignment_id": assignment_id,
                        "reason": reason,
                    }))?
                ),
                OutputFormat::Human => println!("rejected {execution_id} ({assignment_id})"),
            }
            Ok(())
        }),
        Command::Lsp { stdio: _ } => lsp::serve_stdio(),
        Command::Mcp { no_engine, connect } => block_on(async {
            let binding = if no_engine {
                mcp::ThinMcpBinding::LocalOnly
            } else {
                let effective_api = connect.as_deref().or(api_url_opt);
                let client = build_client(effective_api, context_opt)?;
                mcp::ThinMcpBinding::Remote(Box::new(client))
            };
            mcp::serve_stdio(binding).await
        }),
    }
}

fn run_workflows_cmd(cmd: WorkflowsCmd, format: OutputFormat) -> Result<()> {
    match cmd {
        WorkflowsCmd::List { all } => {
            let lib = WorkflowLibrary::default_roots();
            let entries = if all {
                lib.list()
            } else {
                lib.list_effective()
            };
            match format {
                OutputFormat::Json => {
                    let json_entries: Vec<serde_json::Value> = entries
                        .iter()
                        .map(|e| {
                            serde_json::json!({
                                "name": e.name,
                                "path": e.path.display().to_string(),
                                "root_priority": e.root_priority,
                            })
                        })
                        .collect();
                    println!("{}", serde_json::to_string_pretty(&json_entries)?);
                }
                OutputFormat::Human => {
                    for entry in entries {
                        println!("{}\t{}", entry.name, entry.path.display());
                    }
                }
            }
            Ok(())
        }
        WorkflowsCmd::Inspect { name, config } => block_on(async {
            let facts = resolve_facts(None, config.as_deref()).await?;
            let (path, roots) = resolve_workflow_path(&name)?;
            let artifact = build_workflow_compiled_artifact_from_file_with_facts(
                &path,
                &roots,
                facts.as_ref(),
            )
            .map_err(|e| anyhow::anyhow!("{e}"))?;
            match format {
                OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&artifact)?),
                OutputFormat::Human => {
                    println!(
                        "name={} path={} stages={} edges={} program_hash={}",
                        artifact.name,
                        path.display(),
                        artifact.stage_count,
                        artifact.edge_count,
                        artifact.execution_program.program_hash
                    );
                }
            }
            Ok(())
        }),
        WorkflowsCmd::Check {
            workflow,
            all,
            deny_warnings,
            config,
            against,
        } => block_on(run_check_cmd(
            workflow,
            all,
            against,
            config,
            deny_warnings,
            format,
        )),
        WorkflowsCmd::Test {
            fixture,
            show_rendered,
        } => {
            let library = WorkflowLibrary::default_roots();
            let outcome = kata_program::test_harness::check_fixture_file(
                Path::new(&fixture),
                library.roots(),
            )
            .with_context(|| format!("driving workflow fixture {fixture}"))?;
            if show_rendered {
                println!(
                    "rendered prompts ({} stage(s)):",
                    outcome.run.rendered_prompts.len()
                );
                for (stage, prompt) in &outcome.run.rendered_prompts {
                    println!("  ── {stage} ──");
                    for line in prompt.lines() {
                        println!("    {line}");
                    }
                }
                println!();
            }
            if outcome.passed() {
                println!(
                    "PASS {fixture}: {} ran, {} skipped, {} branch(es), {} loop(s)",
                    outcome.run.ran.len(),
                    outcome.run.skipped.len(),
                    outcome.run.branch_taken.len(),
                    outcome.run.loop_iterations.len(),
                );
                Ok(())
            } else {
                for failure in &outcome.failures {
                    eprintln!("  - {failure}");
                }
                bail!(
                    "FAIL {fixture}: {} assertion(s) did not hold",
                    outcome.failures.len()
                );
            }
        }
        WorkflowsCmd::Schema { compact, symbol } => {
            if let Some(name) = symbol {
                let Some(val) = kata_program::dsl_catalog::dsl_symbol_json(&name) else {
                    bail!("unknown DSL builtin symbol: {name}");
                };
                println!("{}", serde_json::to_string_pretty(&val)?);
            } else if compact {
                print!("{}", kata_program::dsl_catalog::dsl_summary_markdown());
            } else {
                let catalog = kata_program::dsl_catalog::dsl_catalog();
                println!("{}", serde_json::to_string_pretty(&catalog)?);
            }
            Ok(())
        }
    }
}

async fn run_check_cmd(
    workflow: Option<String>,
    all: bool,
    against: Option<String>,
    config: Option<PathBuf>,
    deny_warnings: bool,
    format: OutputFormat,
) -> Result<()> {
    let facts = resolve_facts(against.as_deref(), config.as_deref()).await?;
    if all {
        let library = WorkflowLibrary::default_roots();
        let entries = library.list();
        let mut passed = 0usize;
        let mut failed = 0usize;
        let mut results = Vec::with_capacity(entries.len());
        for entry in entries {
            let roots = roots_with_file_parent(&entry.path);
            match build_workflow_compiled_artifact_from_file_with_facts(
                &entry.path,
                &roots,
                facts.as_ref(),
            ) {
                Ok(artifact) => {
                    let warn_fail = deny_warnings && !artifact.preflight.warnings.is_empty();
                    if warn_fail {
                        failed += 1;
                        results.push(serde_json::json!({
                            "name": entry.name,
                            "path": entry.path.display().to_string(),
                            "status": "failed",
                            "error": format!("{} warning(s) under --deny-warnings", artifact.preflight.warnings.len()),
                        }));
                    } else {
                        passed += 1;
                        results.push(serde_json::json!({
                            "name": artifact.name,
                            "path": entry.path.display().to_string(),
                            "status": "passed",
                            "program_hash": artifact.execution_program.program_hash.to_string(),
                        }));
                    }
                }
                Err(err) => {
                    failed += 1;
                    results.push(serde_json::json!({
                        "name": entry.name,
                        "path": entry.path.display().to_string(),
                        "status": "failed",
                        "error": err.to_string(),
                    }));
                }
            }
        }
        match format {
            OutputFormat::Json => {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "total": passed + failed,
                        "passed": passed,
                        "failed": failed,
                        "workflows": results,
                    }))?
                );
            }
            OutputFormat::Human => {
                println!(
                    "workflow check --all: {} (total={} passed={} failed={})",
                    if failed == 0 { "passed" } else { "failed" },
                    passed + failed,
                    passed,
                    failed,
                );
                for r in &results {
                    println!(
                        "  - {:<6} {} {}",
                        r["status"].as_str().unwrap_or(""),
                        r["name"].as_str().unwrap_or(""),
                        r["path"].as_str().unwrap_or(""),
                    );
                }
            }
        }
        if failed > 0 {
            bail!("{failed} workflow(s) failed check --all");
        }
        return Ok(());
    }
    let wf = workflow.ok_or_else(|| OpError::usage("specify a workflow or `--all`"))?;
    let (path, roots) = resolve_workflow_path(&wf)?;
    let artifact =
        build_workflow_compiled_artifact_from_file_with_facts(&path, &roots, facts.as_ref())
            .map_err(|e| anyhow::anyhow!("{e}"))?;
    if deny_warnings && !artifact.preflight.warnings.is_empty() {
        bail!(
            "workflow {:?} produced {} warning(s) under --deny-warnings",
            artifact.name,
            artifact.preflight.warnings.len()
        );
    }
    match format {
        OutputFormat::Json => {
            let mut error_count = 0usize;
            let mut warning_count = 0usize;
            let mut info_count = 0usize;
            for diag in &artifact.execution_program.verifier.diagnostics {
                match diag.severity {
                    kata_program::execution_program::VerifierSeverity::Error => error_count += 1,
                    kata_program::execution_program::VerifierSeverity::Warning => {
                        warning_count += 1;
                    }
                    kata_program::execution_program::VerifierSeverity::Info => info_count += 1,
                }
            }
            let status = artifact.execution_program.verifier.status;
            let passed = status != kata_program::execution_program::VerifierStatus::Error
                && !(deny_warnings
                    && status == kata_program::execution_program::VerifierStatus::Warn);
            let status_str = match status {
                kata_program::execution_program::VerifierStatus::Pass => "pass",
                kata_program::execution_program::VerifierStatus::Warn => "warn",
                kata_program::execution_program::VerifierStatus::Error => "error",
            };
            let diagnostics = artifact
                .execution_program
                .verifier
                .diagnostics
                .iter()
                .map(|d| kata_op_contract::responses::CheckDiagnostic {
                    severity: d.severity.label().to_owned(),
                    code: Some(d.code.to_string()),
                    stage: d.stage.as_ref().map(|s| s.0.to_string()),
                    line: d.span.as_ref().map(|s| s.line),
                    message: d.message.clone(),
                    hint: None,
                })
                .collect();
            let resp = kata_op_contract::responses::CheckResponse {
                name: artifact.name.clone(),
                passed,
                status: status_str.to_owned(),
                error_count,
                warning_count,
                info_count,
                diagnostics,
                deferred_node_facts: artifact.deferred_node_facts.clone(),
                capsule_networks: Vec::new(),
            };
            let envelope =
                kata_op_contract::OpEnvelope::ok(kata_op_contract::Operation::Check, resp);
            println!("{}", serde_json::to_string_pretty(&envelope)?);
        }
        OutputFormat::Human => {
            println!(
                "ok: {} ({} stages, {} edges, program_hash={})",
                artifact.name,
                artifact.stage_count,
                artifact.edge_count,
                artifact.execution_program.program_hash
            );
            if !artifact.deferred_node_facts.is_empty() {
                println!(
                    "note: not judged without a booted node: {}",
                    artifact.deferred_node_facts.join(", ")
                );
            }
        }
    }
    Ok(())
}

async fn run_build_cmd(
    workflow: String,
    out: Option<PathBuf>,
    against: Option<String>,
    config: Option<PathBuf>,
    deny_warnings: bool,
) -> Result<()> {
    let facts = resolve_facts(against.as_deref(), config.as_deref()).await?;
    let (path, roots) = resolve_workflow_path(&workflow)?;
    let artifact =
        build_workflow_compiled_artifact_from_file_with_facts(&path, &roots, facts.as_ref())
            .map_err(|e| anyhow::anyhow!("{e}"))?;
    if deny_warnings && !artifact.preflight.warnings.is_empty() {
        bail!(
            "workflow {:?} produced {} warning(s) under --deny-warnings",
            artifact.name,
            artifact.preflight.warnings.len()
        );
    }
    let rendered = serde_json::to_string_pretty(&artifact)?;
    if let Some(out_path) = out {
        std::fs::write(&out_path, rendered)
            .with_context(|| format!("write {}", out_path.display()))?;
    } else {
        println!("{rendered}");
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_workflow_submit(
    api_url_opt: Option<&str>,
    context_opt: Option<&str>,
    format: OutputFormat,
    workflow: String,
    params: serde_json::Map<String, serde_json::Value>,
    target: Option<String>,
    pin_hash: bool,
    watch: bool,
) -> Result<()> {
    let client = build_client(api_url_opt, context_opt)?;
    let path = Path::new(&workflow);
    let is_json_ext = path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("json"));
    let is_star_ext = path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("star"));
    let is_path = path.is_file()
        || workflow.contains(std::path::MAIN_SEPARATOR)
        || is_star_ext
        || is_json_ext;

    let exec = if is_path && is_json_ext {
        let bytes = std::fs::read(path).with_context(|| format!("read {}", path.display()))?;
        let bundle = SourceBundle::from_json_bytes(&bytes).map_err(|e| anyhow::anyhow!("{e}"))?;
        client
            .run_source_bundle_with_params(&bundle, &[], &params, target.as_deref())
            .await?
    } else if is_path {
        let roots = roots_with_file_parent(path);
        let expected_hash = if pin_hash {
            let artifact =
                build_workflow_compiled_artifact_from_file_with_facts(path, &roots, None)
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
            Some(artifact.execution_program.program_hash)
        } else {
            None
        };
        let bundle = pack_source_bundle_from_file(path, &roots, expected_hash)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        client
            .run_source_bundle_with_params(&bundle, &[], &params, target.as_deref())
            .await?
    } else {
        let lib = WorkflowLibrary::default_roots();
        let resolved = lib
            .resolve(&workflow)
            .with_context(|| format!("workflow {workflow:?} not found in local library"))?;
        let roots = roots_with_file_parent(&resolved);
        let expected_hash = if pin_hash {
            let artifact =
                build_workflow_compiled_artifact_from_file_with_facts(&resolved, &roots, None)
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
            Some(artifact.execution_program.program_hash)
        } else {
            None
        };
        let bundle = pack_source_bundle_from_file(&resolved, &roots, expected_hash)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        client
            .run_source_bundle_with_params(&bundle, &[], &params, target.as_deref())
            .await?
    };

    if !watch {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "id": exec.id(),
                "status": "pending",
            }))?
        );
        return Ok(());
    }

    let final_rec = cockpit::watch_execution_cockpit(&client, exec.id(), format).await?;
    match format {
        OutputFormat::Json => {
            println!("{}", serde_json::to_string_pretty(&final_rec)?);
        }
        OutputFormat::Human => {
            print_execution_summary(&final_rec);
        }
    }
    if final_rec.status != ExecutionStatus::Completed {
        return Err(match final_rec.status {
            ExecutionStatus::Cancelled => cancelled_execution_is_an_engine_error(&final_rec.id),
            _ => failed_execution_is_an_engine_error(
                &final_rec.id,
                final_rec.error.as_deref().unwrap_or("non-completed status"),
            ),
        });
    }
    Ok(())
}

async fn run_ps_cmd(
    api_url_opt: Option<&str>,
    context_opt: Option<&str>,
    limit: usize,
    status: Option<String>,
    format: OutputFormat,
) -> Result<()> {
    let client = build_client(api_url_opt, context_opt)?;
    let mut rows = client.list().await?;
    if let Some(filter) = status.as_deref() {
        let target = filter.to_ascii_lowercase();
        rows.retain(|r| format!("{:?}", r.status).to_ascii_lowercase() == target);
    }
    rows.sort_by_key(|a| std::cmp::Reverse(a.submitted_at_ms));
    rows.truncate(limit);
    match format {
        OutputFormat::Json => {
            println!("{}", serde_json::to_string_pretty(&rows)?);
        }
        OutputFormat::Human => {
            if rows.is_empty() {
                println!("no executions");
            } else {
                println!(
                    "{:<28} {:<10} {:<24} {:<12} WORKER",
                    "EXECUTION_ID", "STATUS", "WORKFLOW", "COST_USD"
                );
                for r in &rows {
                    println!(
                        "{:<28} {:<10} {:<24} {:<12} {}",
                        r.id,
                        format!("{:?}", r.status).to_ascii_lowercase(),
                        r.workflow_name,
                        format_micro_usd(r.running_cost_micro_usd),
                        r.worker_id
                    );
                }
            }
        }
    }
    Ok(())
}

fn truncate_tail_utf8(s: &str, max_bytes: usize) -> (&str, bool) {
    if s.len() <= max_bytes {
        return (s, false);
    }
    let mut start = s.len() - max_bytes;
    while start < s.len() && !s.is_char_boundary(start) {
        start += 1;
    }
    (&s[start..], true)
}

async fn run_logs_cmd(
    api_url_opt: Option<&str>,
    context_opt: Option<&str>,
    execution_id: String,
    stage: Option<String>,
    tail_bytes: Option<usize>,
    format: OutputFormat,
) -> Result<()> {
    let client = build_client(api_url_opt, context_opt)?;
    if let Some(stage_name) = stage {
        let out = client.get_stage_output(&execution_id, &stage_name).await?;
        if let Some(limit) = tail_bytes {
            let raw = serde_json::to_string(&out)?;
            let (slice, truncated) = truncate_tail_utf8(&raw, limit);
            match format {
                OutputFormat::Json => println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "execution_id": execution_id,
                        "stage": stage_name,
                        "truncated": truncated,
                        "total_bytes": raw.len(),
                        "output": slice,
                    }))?
                ),
                OutputFormat::Human => {
                    if truncated {
                        println!("=== {stage_name} (tail {}/{}) ===", slice.len(), raw.len());
                    } else {
                        println!("=== {stage_name} ===");
                    }
                    println!("{slice}");
                }
            }
            return Ok(());
        }
        match format {
            OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&out)?),
            OutputFormat::Human => print_stage_output_human(&stage_name, &out),
        }
        return Ok(());
    }
    let rec = client.observe(&execution_id).await?;
    match format {
        OutputFormat::Json => {
            let payload = serde_json::json!({
                "id": rec.id,
                "status": rec.status,
                "outputs": rec.outputs,
                "error": rec.error,
            });
            let rendered = serde_json::to_string_pretty(&payload)?;
            if let Some(limit) = tail_bytes {
                let (slice, _) = truncate_tail_utf8(&rendered, limit);
                println!("{slice}");
            } else {
                println!("{rendered}");
            }
        }
        OutputFormat::Human => {
            if let Some(outputs) = &rec.outputs {
                for (name, val) in outputs {
                    if let Some(limit) = tail_bytes {
                        let raw = serde_json::to_string(val)?;
                        let (slice, truncated) = truncate_tail_utf8(&raw, limit);
                        if truncated {
                            println!("=== {name} (tail {}/{}) ===", slice.len(), raw.len());
                        } else {
                            println!("=== {name} ===");
                        }
                        println!("{slice}");
                    } else {
                        print_stage_output_human(name, val);
                    }
                }
            } else {
                println!(
                    "execution {} ({:?}): no stage outputs yet",
                    rec.id, rec.status
                );
            }
            if let Some(err) = &rec.error {
                eprintln!("error: {err}");
            }
        }
    }
    Ok(())
}

fn run_context_cmd(
    cmd: ContextCmd,
    cli_api_url: Option<&str>,
    cli_context: Option<&str>,
    format: OutputFormat,
) -> Result<()> {
    let path = config_path()?;
    let mut cfg = ClientConfig::load_from(&path)?;
    match cmd {
        ContextCmd::Set {
            name,
            api_url,
            token_file,
            cf_access_client_id_file,
            cf_access_client_secret_file,
            default,
        } => {
            let trimmed = name.trim();
            if trimmed.is_empty() {
                bail!("context name must be non-empty");
            }
            if cf_access_client_id_file.is_some() != cf_access_client_secret_file.is_some() {
                bail!(
                    "--cf-access-client-id-file and --cf-access-client-secret-file must both be set together"
                );
            }
            cfg.contexts.insert(
                trimmed.to_owned(),
                ContextEntry {
                    api_url: api_url.trim().trim_end_matches('/').to_owned(),
                    token_file,
                    cf_access_client_id_file,
                    cf_access_client_secret_file,
                },
            );
            if default || cfg.default_context.is_none() {
                cfg.default_context = Some(trimmed.to_owned());
            }
            cfg.save_to(&path)?;
            match format {
                OutputFormat::Json => println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "saved": trimmed,
                        "default_context": cfg.default_context,
                        "config_path": path.display().to_string(),
                    }))?
                ),
                OutputFormat::Human => {
                    println!(
                        "saved context `{trimmed}` in {} (default={})",
                        path.display(),
                        cfg.default_context.as_deref() == Some(trimmed)
                    );
                }
            }
            Ok(())
        }
        ContextCmd::Use { name } => {
            if !cfg.contexts.contains_key(&name) {
                bail!("unknown context `{name}`");
            }
            cfg.default_context = Some(name.clone());
            cfg.save_to(&path)?;
            println!("active default context set to `{name}`");
            Ok(())
        }
        ContextCmd::List => {
            match format {
                OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&cfg)?),
                OutputFormat::Human => {
                    if cfg.contexts.is_empty() {
                        println!("no saved contexts ({})", path.display());
                    } else {
                        for (name, entry) in &cfg.contexts {
                            let mark = if cfg.default_context.as_deref() == Some(name.as_str()) {
                                "*"
                            } else {
                                " "
                            };
                            let tok = entry
                                .token_file
                                .as_ref()
                                .map(|p| format!(" (token_file={})", p.display()))
                                .unwrap_or_default();
                            println!("{mark} {name:<16} {}{tok}", entry.api_url);
                        }
                    }
                }
            }
            Ok(())
        }
        ContextCmd::Show { name } => {
            let resolved = resolve_current_endpoint(cli_api_url, name.as_deref().or(cli_context))?;
            match format {
                OutputFormat::Json => println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "context": resolved.context_name,
                        "api_url": resolved.api_url,
                        "authenticated": resolved.bearer_token.is_some(),
                        "cf_access": resolved.cf_access.is_some(),
                        "config_path": path.display().to_string(),
                    }))?
                ),
                OutputFormat::Human => {
                    println!(
                        "context={} api_url={} authenticated={} cf_access={}",
                        resolved.context_name.as_deref().unwrap_or("<none>"),
                        resolved.api_url,
                        resolved.bearer_token.is_some(),
                        resolved.cf_access.is_some(),
                    );
                }
            }
            Ok(())
        }
        ContextCmd::Remove { name } => {
            if cfg.contexts.remove(&name).is_none() {
                bail!("unknown context `{name}`");
            }
            if cfg.default_context.as_deref() == Some(name.as_str()) {
                cfg.default_context = cfg.contexts.keys().next().cloned();
            }
            cfg.save_to(&path)?;
            println!("removed context `{name}`");
            Ok(())
        }
    }
}

async fn resolve_gate_assignment_id(
    client: &KataClient,
    execution_id: &str,
    explicit: Option<String>,
) -> Result<String> {
    if let Some(id) = explicit.filter(|s| !s.trim().is_empty()) {
        return Ok(id);
    }
    let matches: Vec<_> = client
        .list_approvals()
        .await?
        .into_iter()
        .filter(|a| a.execution_id == execution_id)
        .collect();
    match matches.as_slice() {
        [only] => Ok(only.assignment_id.clone()),
        [] => bail!(
            "no pending approval gate found for execution {execution_id}; check `kata approvals`"
        ),
        many => {
            let ids = many
                .iter()
                .map(|a| format!("{} ({})", a.assignment_id, a.stage_name))
                .collect::<Vec<_>>()
                .join(", ");
            bail!(
                "execution {execution_id} has {} pending approval gates; pass an explicit \
                 assignment_id: {ids}",
                many.len()
            );
        }
    }
}

fn format_micro_usd(micro_usd: u64) -> String {
    cockpit::format_micro_usd(micro_usd)
}

fn print_execution_summary(rec: &ExecutionRecord) {
    println!(
        "execution={} workflow={} status={:?} worker={} cost={}",
        rec.id,
        rec.workflow_name,
        rec.status,
        rec.worker_id,
        format_micro_usd(rec.running_cost_micro_usd)
    );
    if let Some(parked) = &rec.evidence.parked_candidate {
        println!("parked_ref={} ({})", parked.parked_ref, parked.commit_sha);
    }
    if let Some(outputs) = &rec.outputs {
        for (stage, val) in outputs {
            print_stage_output_human(stage, val);
        }
    }
}

fn print_stage_output_human(stage: &str, val: &serde_json::Value) {
    println!("--- stage: {stage} ---");
    if let Some(exit) = val.get("exit_code").and_then(serde_json::Value::as_i64) {
        println!("exit_code: {exit}");
    }
    if let Some(usage) = val.get("token_usage").filter(|u| !u.is_null()) {
        println!("token_usage: {usage}");
    }
    if let Some(content) = val
        .get("content")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
    {
        println!("{content}");
    }
}

async fn run_bundle_cmd(cmd: BundleCmd, format: OutputFormat) -> Result<()> {
    match cmd {
        BundleCmd::Pack {
            workflow,
            out,
            pin_hash,
            against,
        } => {
            let roots = roots_with_file_parent(&workflow);
            let expected_hash = if pin_hash {
                let facts = resolve_facts(against.as_deref(), None).await?;
                let artifact = build_workflow_compiled_artifact_from_file_with_facts(
                    &workflow,
                    &roots,
                    facts.as_ref(),
                )
                .map_err(|e| anyhow::anyhow!("{e}"))?;
                Some(artifact.execution_program.program_hash)
            } else {
                None
            };
            let bundle = pack_source_bundle_from_file(&workflow, &roots, expected_hash)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            let rendered = serde_json::to_string_pretty(&bundle)?;
            if let Some(out_path) = out {
                std::fs::write(&out_path, rendered)
                    .with_context(|| format!("write {}", out_path.display()))?;
            } else {
                println!("{rendered}");
            }
            Ok(())
        }
        BundleCmd::Verify { bundle } => {
            let bytes =
                std::fs::read(&bundle).with_context(|| format!("read {}", bundle.display()))?;
            let decoded =
                SourceBundle::from_json_bytes(&bytes).map_err(|e| anyhow::anyhow!("{e}"))?;
            match format {
                OutputFormat::Json => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "ok": true,
                            "entry": decoded.entry,
                            "file_count": decoded.files.len(),
                            "subworkflow_count": decoded.subworkflows.len(),
                            "digest": decoded.digest,
                            "expected_program_hash": decoded.expected_program_hash,
                        }))?
                    );
                }
                OutputFormat::Human => {
                    println!(
                        "ok: {} ({} files, {} subworkflows, digest={})",
                        decoded.entry,
                        decoded.files.len(),
                        decoded.subworkflows.len(),
                        decoded.digest
                    );
                }
            }
            Ok(())
        }
    }
}

async fn resolve_facts(
    against: Option<&str>,
    config: Option<&Path>,
) -> Result<Option<DeploymentFacts>> {
    if let Some(target) = against {
        if target.starts_with("http://") || target.starts_with("https://") {
            let client = KataClient::new_with_env_token(target)?;
            let facts = client.deployment_facts().await?;
            return Ok(Some(facts));
        }
        let bytes = std::fs::read(target)
            .with_context(|| format!("read deployment facts file {target:?}"))?;
        let facts = DeploymentFacts::from_json_bytes(&bytes).map_err(|e| anyhow::anyhow!("{e}"))?;
        return Ok(Some(facts));
    }
    if let Some(cfg_path) = config {
        let raw = std::fs::read_to_string(cfg_path)
            .with_context(|| format!("read config {}", cfg_path.display()))?;
        let cfg: KataConfig =
            toml::from_str(&raw).with_context(|| format!("parse {}", cfg_path.display()))?;
        let facts = DeploymentFacts::from_config(&cfg, None).map_err(|e| anyhow::anyhow!("{e}"))?;
        return Ok(Some(facts));
    }
    Ok(None)
}

fn resolve_workflow_path(workflow: &str) -> Result<(PathBuf, Vec<PathBuf>)> {
    let candidate = Path::new(workflow);
    if candidate.is_file()
        || workflow.contains(std::path::MAIN_SEPARATOR)
        || candidate
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("star"))
    {
        if !candidate.is_file() {
            bail!("workflow file not found: {}", candidate.display());
        }
        return Ok((candidate.to_path_buf(), roots_with_file_parent(candidate)));
    }
    let lib = WorkflowLibrary::default_roots();
    let resolved = lib.resolve(workflow).map_err(|e| anyhow::anyhow!("{e}"))?;
    let mut roots = lib.roots().to_vec();
    if let Some(parent) = resolved.parent()
        && !roots.iter().any(|r| r == parent)
    {
        roots.insert(0, parent.to_path_buf());
    }
    Ok((resolved, roots))
}

fn roots_with_file_parent(path: &Path) -> Vec<PathBuf> {
    let mut roots = WorkflowLibrary::default_roots().roots().to_vec();
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && !roots.iter().any(|r| r == parent)
    {
        roots.insert(0, parent.to_path_buf());
    }
    roots
}

#[cfg(test)]
mod approve_reject_tests {
    use super::*;
    use axum::Router;
    use axum::routing::get;
    use serde_json::json;

    #[tokio::test]
    async fn resolve_gate_assignment_id_auto_resolves_single_gate_and_refuses_ambiguous() {
        const EXEC_ONE: &str = "01HV0VZTBP7TX5DQ1V0G7WB3S1";
        const EXEC_TWO: &str = "01HV0VZTBP7TX5DQ1V0G7WB3S2";
        const EXEC_NONE: &str = "01HV0VZTBP7TX5DQ1V0G7WB3S3";
        let app = Router::new().route(
            "/api/v1/approvals",
            get(|| async {
                axum::Json(json!([
                    {
                        "execution_id": EXEC_ONE,
                        "assignment_id": "01HV0VZTBP7TX5DQ1V0G7WB3A1",
                        "stage_name": "deploy",
                        "reason": "approve deploy"
                    },
                    {
                        "execution_id": EXEC_TWO,
                        "assignment_id": "01HV0VZTBP7TX5DQ1V0G7WB3A2",
                        "stage_name": "gate_a",
                        "reason": "gate a"
                    },
                    {
                        "execution_id": EXEC_TWO,
                        "assignment_id": "01HV0VZTBP7TX5DQ1V0G7WB3A3",
                        "stage_name": "gate_b",
                        "reason": "gate b"
                    }
                ]))
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let client = KataClient::new(format!("http://{addr}")).unwrap();

        // Explicit assignment_id is returned directly without querying.
        assert_eq!(
            resolve_gate_assignment_id(&client, EXEC_NONE, Some("01EXPLICIT".to_owned()))
                .await
                .unwrap(),
            "01EXPLICIT"
        );
        // Single pending gate auto-resolves cleanly.
        assert_eq!(
            resolve_gate_assignment_id(&client, EXEC_ONE, None)
                .await
                .unwrap(),
            "01HV0VZTBP7TX5DQ1V0G7WB3A1"
        );
        // Multiple pending gates refuse cleanly naming both IDs.
        let ambig = resolve_gate_assignment_id(&client, EXEC_TWO, None)
            .await
            .unwrap_err()
            .to_string();
        assert!(ambig.contains("01HV0VZTBP7TX5DQ1V0G7WB3A2"), "{ambig}");
        assert!(ambig.contains("01HV0VZTBP7TX5DQ1V0G7WB3A3"), "{ambig}");
        // Zero pending gates refuse cleanly.
        assert!(
            resolve_gate_assignment_id(&client, EXEC_NONE, None)
                .await
                .is_err()
        );

        srv.abort();
    }
}
