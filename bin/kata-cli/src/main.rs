//! Thin, macOS/Linux-portable kata toolchain & client CLI (ADR 0003 §1 & A4,
//! ADR 0005 Layer 1C).
//!
//! Holds ZERO runtime, database, VCS, worker, agent, or Linux-only crates —
//! strictly authoring (`check`, `build`, `bundle`, `workflows`) and remote
//! API/SDK operations (`run`, `status`, `health`, `version`, `facts`,
//! `approvals`, `workers`, `workspace`, `cancel`, `approve`, `reject`).

#![forbid(unsafe_code)]

mod context;
mod mcp;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand, ValueEnum};
use futures::StreamExt as _;
use kata_client::KataClient;
use kata_program::bundle::pack_source_bundle_from_file;
use kata_program::library::WorkflowLibrary;
use kata_program::preflight::build_workflow_compiled_artifact_from_file_with_facts;
use kata_types::bundle::SourceBundle;
use kata_types::config::KataConfig;
use kata_types::deployment_facts::DeploymentFacts;
use kata_types::execution::{ExecutionRecord, ExecutionStatus};

use crate::context::{ClientConfig, ContextEntry, config_path, resolve_current_endpoint};

#[derive(Debug, Clone, Copy, ValueEnum)]
enum OutputFormat {
    Human,
    Json,
}

#[derive(Debug, Parser)]
#[command(
    name = "kata-cli",
    version,
    about = "Thin, portable kata toolchain & remote-control client CLI"
)]
struct Cli {
    /// Base URL of the remote kata-control API (overrides saved context and KATA_API_URL).
    #[arg(long, global = true)]
    api_url: Option<String>,

    /// Named deployment context from `~/.config/kata/config.toml`.
    #[arg(long, env = "KATA_CONTEXT", global = true)]
    context: Option<String>,

    /// Output format (`human` or `json`).
    #[arg(long, value_enum, default_value_t = OutputFormat::Human, global = true)]
    format: OutputFormat,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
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
        /// Local `kata.toml` whose `[node]` facts to judge against (all classes
        /// except `environment`).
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
    /// Inspect workflows and the Starlark DSL schema catalog.
    Workflows {
        #[command(subcommand)]
        cmd: WorkflowsCmd,
    },
    /// Submit a workflow (packing local `.star` files into a SourceBundle) to
    /// the remote kata-control API.
    Run {
        /// Workflow library name, `.star` file path, or pre-packed `.json` bundle.
        workflow: String,
        /// Typed invocation param `name=value` (repeatable).
        #[arg(long = "param", value_name = "NAME=VALUE")]
        param: Vec<String>,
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
    /// Query `GET /api/v1/version`.
    Version,
    /// List pending approvals from the remote API.
    Approvals,
    /// List registered workers from the remote API.
    Workers,
    /// Print workspace awareness snapshot (or one execution's workspace view).
    Workspace {
        /// Optional execution ID to inspect that execution's workspace details.
        execution_id: Option<String>,
    },
    /// Show a single execution record by id.
    Show { execution_id: String },
    /// Cancel a running execution by id.
    Cancel {
        execution_id: String,
        #[arg(long, default_value = "cancelled via kata-cli")]
        reason: String,
    },
    /// Approve a parked execution gate.
    Approve {
        execution_id: String,
        #[arg(long, default_value = "operator")]
        approver: String,
    },
    /// Reject a parked execution gate.
    Reject {
        execution_id: String,
        #[arg(long, default_value = "operator")]
        approver: String,
        #[arg(long, default_value = "rejected via kata-cli")]
        reason: String,
    },
    /// Run the thin OPERATE-only stdio JSON-RPC 2.0 MCP server.
    Mcp {
        /// Serve only workstation-local `author`/`check` and the DSL catalog
        /// without connecting to a remote `kata-control` API.
        #[arg(long)]
        no_engine: bool,
    },
}

#[derive(Debug, Subcommand)]
enum ContextCmd {
    /// Save or update a named deployment context.
    Set {
        name: String,
        #[arg(long)]
        api_url: String,
        #[arg(long)]
        token_file: Option<PathBuf>,
        /// Also make this the default context.
        #[arg(long)]
        default: bool,
    },
    /// Switch the active default context.
    Use { name: String },
    /// List all saved contexts.
    List,
    /// Show the resolved active (or named) context.
    Show { name: Option<String> },
    /// Delete a saved context.
    Remove { name: String },
}

#[derive(Debug, Subcommand)]
enum BundleCmd {
    /// Pack a `.star` workflow and all transitive `load()`/`subworkflow()` files
    /// into a canonical self-verifying `SourceBundle` JSON document.
    Pack {
        /// Path to the root `.star` workflow file.
        workflow: PathBuf,
        /// Output JSON path (writes to stdout when omitted).
        #[arg(long)]
        out: Option<PathBuf>,
        /// Compile locally and embed `expected_program_hash` in the bundle.
        #[arg(long)]
        pin_hash: bool,
        /// Optional deployment facts target (`http(s)://...` or JSON file) used
        /// when `--pin-hash` compiles locally.
        #[arg(long)]
        against: Option<String>,
    },
    /// Verify a `SourceBundle` JSON file's schema, paths, bounds, file hashes,
    /// and self-digest.
    Verify {
        /// Path to the `SourceBundle` JSON file.
        bundle: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum WorkflowsCmd {
    /// List workflows from the local layered library.
    List,
    /// Emit the machine-readable Starlark DSL catalog JSON.
    Schema,
}

fn main() -> ExitCode {
    if kata_types::operator_dotenv_enabled() {
        let _ = dotenvy::dotenv();
    }
    let cli = Cli::parse();
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(error) => {
            eprintln!("Error: failed to start async runtime: {error}");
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
        Command::Check {
            workflow,
            all,
            against,
            config,
            deny_warnings,
        } => {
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
                            let warn_fail =
                                deny_warnings && !artifact.preflight.warnings.is_empty();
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
                match cli.format {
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
            let wf = workflow.ok_or_else(|| anyhow::anyhow!("specify a workflow or `--all`"))?;
            let (path, roots) = resolve_workflow_path(&wf)?;
            let artifact = build_workflow_compiled_artifact_from_file_with_facts(
                &path,
                &roots,
                facts.as_ref(),
            )
            .map_err(|e| anyhow::anyhow!("{e}"))?;
            if deny_warnings && !artifact.preflight.warnings.is_empty() {
                bail!(
                    "workflow {:?} produced {} warning(s) under --deny-warnings",
                    artifact.name,
                    artifact.preflight.warnings.len()
                );
            }
            match cli.format {
                OutputFormat::Json => {
                    println!("{}", serde_json::to_string_pretty(&artifact)?);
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
        Command::Build {
            workflow,
            out,
            against,
            config,
            deny_warnings,
        } => {
            let facts = resolve_facts(against.as_deref(), config.as_deref()).await?;
            let (path, roots) = resolve_workflow_path(&workflow)?;
            let artifact = build_workflow_compiled_artifact_from_file_with_facts(
                &path,
                &roots,
                facts.as_ref(),
            )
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
        Command::Bundle { cmd } => run_bundle_cmd(cmd, cli.format).await,
        Command::Workflows { cmd } => match cmd {
            WorkflowsCmd::List => {
                let lib = WorkflowLibrary::default_roots();
                let entries = lib.list_effective();
                match cli.format {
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
            WorkflowsCmd::Schema => {
                let catalog = kata_program::dsl_catalog::dsl_catalog();
                println!("{}", serde_json::to_string_pretty(&catalog)?);
                Ok(())
            }
        },
        Command::Run {
            workflow,
            param,
            target,
            pin_hash,
            watch,
        } => {
            let client = build_client(cli.api_url.as_deref(), cli.context.as_deref())?;
            let params = parse_params(&param)?;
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
                let bytes =
                    std::fs::read(path).with_context(|| format!("read {}", path.display()))?;
                let bundle =
                    SourceBundle::from_json_bytes(&bytes).map_err(|e| anyhow::anyhow!("{e}"))?;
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
                client
                    .run_with_params(&workflow, &[], &params, target.as_deref())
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

            let final_rec = watch_execution(&client, exec.id(), cli.format).await?;
            match cli.format {
                OutputFormat::Json => {
                    println!("{}", serde_json::to_string_pretty(&final_rec)?);
                }
                OutputFormat::Human => {
                    print_execution_summary(&final_rec);
                }
            }
            if final_rec.status != ExecutionStatus::Completed {
                bail!(
                    "execution {} ended with status {:?}{}",
                    final_rec.id,
                    final_rec.status,
                    final_rec
                        .error
                        .as_deref()
                        .map(|e| format!(": {e}"))
                        .unwrap_or_default()
                );
            }
            Ok(())
        }
        Command::Context { cmd } => run_context_cmd(
            cmd,
            cli.api_url.as_deref(),
            cli.context.as_deref(),
            cli.format,
        ),
        Command::Ps { limit, status } => {
            let client = build_client(cli.api_url.as_deref(), cli.context.as_deref())?;
            let mut rows = client.list().await?;
            if let Some(filter) = status.as_deref() {
                let target = filter.to_ascii_lowercase();
                rows.retain(|r| format!("{:?}", r.status).to_ascii_lowercase() == target);
            }
            rows.sort_by_key(|a| std::cmp::Reverse(a.submitted_at_ms));
            rows.truncate(limit);
            match cli.format {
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
        Command::Logs {
            execution_id,
            stage,
        } => {
            let client = build_client(cli.api_url.as_deref(), cli.context.as_deref())?;
            if let Some(stage_name) = stage {
                let out = client.get_stage_output(&execution_id, &stage_name).await?;
                match cli.format {
                    OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&out)?),
                    OutputFormat::Human => print_stage_output_human(&stage_name, &out),
                }
                return Ok(());
            }
            let rec = client.observe(&execution_id).await?;
            match cli.format {
                OutputFormat::Json => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "id": rec.id,
                            "status": rec.status,
                            "outputs": rec.outputs,
                            "error": rec.error,
                        }))?
                    );
                }
                OutputFormat::Human => {
                    if let Some(outputs) = &rec.outputs {
                        for (name, val) in outputs {
                            print_stage_output_human(name, val);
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
        Command::Promote { execution_id } => {
            let client = build_client(cli.api_url.as_deref(), cli.context.as_deref())?;
            client.promote(&execution_id).await?;
            match cli.format {
                OutputFormat::Json => println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "promoted": execution_id,
                    }))?
                ),
                OutputFormat::Human => println!("promoted {execution_id}"),
            }
            Ok(())
        }
        Command::Park {
            execution_id,
            ref_name,
        } => {
            let client = build_client(cli.api_url.as_deref(), cli.context.as_deref())?;
            let parked = client.park(&execution_id, ref_name.as_deref()).await?;
            match cli.format {
                OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&parked)?),
                OutputFormat::Human => {
                    println!(
                        "parked {execution_id} -> {} ({})",
                        parked.parked_ref, parked.commit_sha
                    );
                }
            }
            Ok(())
        }
        Command::Facts { out } => {
            let client = build_client(cli.api_url.as_deref(), cli.context.as_deref())?;
            let facts = client.deployment_facts().await?;
            let json = facts.to_json_pretty().map_err(|e| anyhow::anyhow!("{e}"))?;
            if let Some(out_path) = out {
                std::fs::write(&out_path, json)
                    .with_context(|| format!("write {}", out_path.display()))?;
            } else {
                println!("{json}");
            }
            Ok(())
        }
        Command::Health => {
            let client = build_client(cli.api_url.as_deref(), cli.context.as_deref())?;
            println!("{}", serde_json::to_string_pretty(&client.health().await?)?);
            Ok(())
        }
        Command::Status => {
            let client = build_client(cli.api_url.as_deref(), cli.context.as_deref())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&client.system_status().await?)?
            );
            Ok(())
        }
        Command::Version => {
            let client = build_client(cli.api_url.as_deref(), cli.context.as_deref())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&client.version().await?)?
            );
            Ok(())
        }
        Command::Approvals => {
            let client = build_client(cli.api_url.as_deref(), cli.context.as_deref())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&client.list_approvals().await?)?
            );
            Ok(())
        }
        Command::Workers => {
            let client = build_client(cli.api_url.as_deref(), cli.context.as_deref())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&client.list_workers().await?)?
            );
            Ok(())
        }
        Command::Workspace { execution_id } => {
            let client = build_client(cli.api_url.as_deref(), cli.context.as_deref())?;
            if let Some(id) = execution_id {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&client.execution_workspace(&id).await?)?
                );
            } else {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&client.workspace_awareness().await?)?
                );
            }
            Ok(())
        }
        Command::Show { execution_id } => {
            let client = build_client(cli.api_url.as_deref(), cli.context.as_deref())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&client.observe(&execution_id).await?)?
            );
            Ok(())
        }
        Command::Cancel {
            execution_id,
            reason,
        } => {
            let client = build_client(cli.api_url.as_deref(), cli.context.as_deref())?;
            client.cancel(&execution_id, &reason).await?;
            println!("cancelled {execution_id}");
            Ok(())
        }
        Command::Approve {
            execution_id,
            approver,
        } => {
            let client = build_client(cli.api_url.as_deref(), cli.context.as_deref())?;
            client.approve(&execution_id, &approver).await?;
            println!("approved {execution_id}");
            Ok(())
        }
        Command::Reject {
            execution_id,
            approver,
            reason,
        } => {
            let client = build_client(cli.api_url.as_deref(), cli.context.as_deref())?;
            client.reject(&execution_id, &approver, &reason).await?;
            println!("rejected {execution_id}");
            Ok(())
        }
        Command::Mcp { no_engine } => {
            let binding = if no_engine {
                mcp::ThinMcpBinding::LocalOnly
            } else {
                let client = build_client(cli.api_url.as_deref(), cli.context.as_deref())?;
                mcp::ThinMcpBinding::Remote(Box::new(client))
            };
            mcp::serve_stdio(binding).await
        }
    }
}

fn build_client(cli_api_url: Option<&str>, cli_context: Option<&str>) -> Result<KataClient> {
    resolve_current_endpoint(cli_api_url, cli_context)?.to_client()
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
            default,
        } => {
            let trimmed = name.trim();
            if trimmed.is_empty() {
                bail!("context name must be non-empty");
            }
            cfg.contexts.insert(
                trimmed.to_owned(),
                ContextEntry {
                    api_url: api_url.trim().trim_end_matches('/').to_owned(),
                    token_file,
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
                        "config_path": path.display().to_string(),
                    }))?
                ),
                OutputFormat::Human => {
                    println!(
                        "context={} api_url={} authenticated={}",
                        resolved.context_name.as_deref().unwrap_or("<none>"),
                        resolved.api_url,
                        resolved.bearer_token.is_some()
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

async fn watch_execution(
    client: &KataClient,
    execution_id: &str,
    format: OutputFormat,
) -> Result<ExecutionRecord> {
    if matches!(format, OutputFormat::Human) {
        eprintln!("watching execution {execution_id}...");
    }

    let mut seen_stages: BTreeSet<String> = BTreeSet::new();
    let mut sse = client
        .subscribe_events(None)
        .await
        .ok()
        .map(|s| s.filter_execution(execution_id.to_owned()));

    loop {
        let rec = client.observe(execution_id).await?;
        if matches!(format, OutputFormat::Human)
            && let Some(outputs) = &rec.outputs
        {
            for (stage, val) in outputs {
                if seen_stages.insert(stage.clone()) {
                    let exit = val.get("exit_code").and_then(serde_json::Value::as_i64);
                    eprintln!(
                        "  [stage completed] {stage}{}",
                        exit.map(|c| format!(" (exit={c})")).unwrap_or_default()
                    );
                }
            }
        }
        if rec.status.is_terminal() {
            return Ok(rec);
        }

        if let Some(stream) = sse.as_mut() {
            match tokio::time::timeout(Duration::from_millis(500), stream.next()).await {
                Ok(Some(Ok(ev))) => {
                    if matches!(format, OutputFormat::Human) {
                        eprintln!("  [stage] {} -> {:?}", ev.stage_name, ev.new_status);
                    }
                }
                Ok(None | Some(Err(_))) => {
                    // SSE closed or lagged; fall back to clean bounded observe ticks.
                    sse = None;
                }
                Err(_) => {}
            }
        } else {
            tokio::time::sleep(Duration::from_millis(400)).await;
        }
    }
}

fn format_micro_usd(micro_usd: u64) -> String {
    let dollars = micro_usd / 1_000_000;
    let frac = (micro_usd % 1_000_000) / 100;
    format!("${dollars}.{frac:04}")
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

fn parse_params(raw_params: &[String]) -> Result<serde_json::Map<String, serde_json::Value>> {
    let mut map = serde_json::Map::new();
    for item in raw_params {
        let Some((key, val)) = item.split_once('=') else {
            bail!("invalid --param {item:?}: expected NAME=VALUE");
        };
        let parsed = serde_json::from_str::<serde_json::Value>(val)
            .unwrap_or_else(|_| serde_json::Value::String(val.to_owned()));
        map.insert(key.to_owned(), parsed);
    }
    Ok(map)
}
