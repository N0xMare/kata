//! Thin, macOS/Linux-portable System 1 CLI for kata (ADR 0003 §1 & A4,
//! ADR 0005 Layer 1C).
//!
//! Holds ZERO runtime, database, VCS, worker, agent, or Linux-only crates —
//! strictly authoring (`check`, `build`, `bundle`, `workflows`) and remote
//! API/SDK operations (`run`, `status`, `health`, `version`, `facts`,
//! `approvals`, `workers`, `workspace`, `cancel`, `approve`, `reject`).

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand, ValueEnum};
use kata_client::KataClient;
use kata_program::bundle::pack_source_bundle_from_file;
use kata_program::library::WorkflowLibrary;
use kata_program::preflight::build_workflow_compiled_artifact_from_file_with_facts;
use kata_types::bundle::SourceBundle;
use kata_types::config::KataConfig;
use kata_types::deployment_facts::DeploymentFacts;

#[derive(Debug, Clone, Copy, ValueEnum)]
enum OutputFormat {
    Human,
    Json,
}

#[derive(Debug, Parser)]
#[command(
    name = "kata-cli",
    version,
    about = "Thin, portable System 1 authoring and remote-control CLI for kata"
)]
struct Cli {
    /// Base URL of the remote kata-control API.
    #[arg(
        long,
        env = "KATA_API_URL",
        default_value = "http://127.0.0.1:8400",
        global = true
    )]
    api_url: String,

    /// Output format (`human` or `json`).
    #[arg(long, value_enum, default_value_t = OutputFormat::Human, global = true)]
    format: OutputFormat,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Check a `.star` workflow pack without running it.
    Check {
        /// Workflow library name or path to a `.star` file.
        workflow: String,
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
    /// Print workspace awareness snapshot from the remote API.
    Workspace,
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
        } => {
            let client = KataClient::new_with_env_token(&cli.api_url)?;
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
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "id": exec.id(),
                    "status": "pending",
                }))?
            );
            Ok(())
        }
        Command::Facts { out } => {
            let client = KataClient::new_with_env_token(&cli.api_url)?;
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
            let client = KataClient::new_with_env_token(&cli.api_url)?;
            println!("{}", serde_json::to_string_pretty(&client.health().await?)?);
            Ok(())
        }
        Command::Status => {
            let client = KataClient::new_with_env_token(&cli.api_url)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&client.system_status().await?)?
            );
            Ok(())
        }
        Command::Version => {
            let client = KataClient::new_with_env_token(&cli.api_url)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&client.version().await?)?
            );
            Ok(())
        }
        Command::Approvals => {
            let client = KataClient::new_with_env_token(&cli.api_url)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&client.list_approvals().await?)?
            );
            Ok(())
        }
        Command::Workers => {
            let client = KataClient::new_with_env_token(&cli.api_url)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&client.list_workers().await?)?
            );
            Ok(())
        }
        Command::Workspace => {
            let client = KataClient::new_with_env_token(&cli.api_url)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&client.workspace_awareness().await?)?
            );
            Ok(())
        }
        Command::Show { execution_id } => {
            let client = KataClient::new_with_env_token(&cli.api_url)?;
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
            let client = KataClient::new_with_env_token(&cli.api_url)?;
            client.cancel(&execution_id, &reason).await?;
            println!("cancelled {execution_id}");
            Ok(())
        }
        Command::Approve {
            execution_id,
            approver,
        } => {
            let client = KataClient::new_with_env_token(&cli.api_url)?;
            client.approve(&execution_id, &approver).await?;
            println!("approved {execution_id}");
            Ok(())
        }
        Command::Reject {
            execution_id,
            approver,
            reason,
        } => {
            let client = KataClient::new_with_env_token(&cli.api_url)?;
            client.reject(&execution_id, &approver, &reason).await?;
            println!("rejected {execution_id}");
            Ok(())
        }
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
