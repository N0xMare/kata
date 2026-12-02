//! `kata-control config check --config <path>`: validates a `kata.toml`
//! end-to-end (`ConfigManager::load` + `KataConfig::validate` + the CHECK's
//! config-only judgement of every declared `[agents.<label>]` block).

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context, Result};
use kata_core::ConfigManager;
use kata_program::library::WorkflowLibrary;
use kata_types::config::{AgentBackendConfig, ApiAuthConfig, VcsConfig};

fn agent_backend_kind(cfg: &AgentBackendConfig) -> String {
    match cfg {
        AgentBackendConfig::Harness { adapter, .. } => adapter
            .as_deref()
            .filter(|a| !a.is_empty())
            .unwrap_or("harness")
            .to_owned(),
        AgentBackendConfig::Shell { .. } => "shell".to_owned(),
    }
}

fn agent_backend_model(cfg: &AgentBackendConfig) -> String {
    match cfg {
        AgentBackendConfig::Harness { model, .. } => {
            model.clone().unwrap_or_else(|| "<default>".to_owned())
        }
        AgentBackendConfig::Shell { .. } => "<n/a>".to_owned(),
    }
}

fn is_model_backed(cfg: &AgentBackendConfig) -> bool {
    matches!(cfg, AgentBackendConfig::Harness { .. })
}

/// Build the per-agent summary lines printed under `agents = N defined`.
pub fn render_agent_listing(
    agents: &BTreeMap<String, AgentBackendConfig>,
    indent: &str,
) -> Vec<String> {
    if agents.is_empty() {
        return no_model_agent_advisory(indent);
    }
    let default_name: Option<&str> = if agents.contains_key("default") {
        Some("default")
    } else if agents.len() == 1 {
        agents.keys().next().map(String::as_str)
    } else {
        None
    };

    let mut out = Vec::with_capacity(agents.len());
    for (name, backend) in agents {
        let suffix = if Some(name.as_str()) == default_name {
            " [default]"
        } else {
            ""
        };
        out.push(format!(
            "{indent}{name} -> {ty} (model: {model}){suffix}",
            ty = agent_backend_kind(backend),
            model = agent_backend_model(backend),
        ));
    }
    if !agents.values().any(is_model_backed) {
        out.extend(no_model_agent_advisory(indent));
    }
    out
}

fn no_model_agent_advisory(indent: &str) -> Vec<String> {
    vec![
        format!("{indent}NO MODEL-BACKED AGENT IS CONFIGURED."),
        format!(
            "{indent}  RUNS: `agent = \"shell\"` stages, which is the whole `std.hello` starter."
        ),
        format!(
            "{indent}  DOES NOT: any stage selecting a model agent — `kata check --config` refuses it"
        ),
        format!(
            "{indent}  `adapter_undeclared`, and that includes the `std.software_factory.*` starters,"
        ),
        format!("{indent}  whose stages select `agent = \"default\"`."),
        format!(
            "{indent}  FIX: add an `[agents.default]` block (e.g. `adapter = \"nanocode_openai\"`"
        ),
        format!("{indent}  or `adapter = \"nanocode_anthropic\"` with a declared `credential`)."),
    ]
}

/// Build VCS preflight lines for `kata-control config check`.
pub fn render_vcs_preflight(vcs: &VcsConfig, data_dir: &Path, indent: &str) -> Vec<String> {
    let mut out = Vec::new();
    let jj_exists = vcs.jj_repo.exists();
    let jj_metadata_exists = vcs.jj_repo.join(".jj").is_dir();
    out.push(format!("{indent}vcs.jj_repo = {}", vcs.jj_repo.display()));
    out.push(format!("{indent}vcs.jj_repo.exists = {jj_exists}"));
    out.push(format!("{indent}vcs.jj_repo.has_jj = {jj_metadata_exists}"));
    if vcs.jj_repo.is_relative() {
        out.push(format!(
            "{indent}warning: vcs.jj_repo is relative; it resolves from the daemon launch directory"
        ));
    }
    if !jj_metadata_exists {
        out.push(format!(
            "{indent}warning: native jj provider will initialize vcs.jj_repo on first boot"
        ));
    }
    let artifact_roots = kata_workflow::repo_artifacts::repo_local_artifact_paths(vcs, data_dir);
    if !artifact_roots.is_empty() {
        out.push(format!(
            "{indent}note: kata writes {} inside vcs.jj_repo; ensure that repository ignores them",
            artifact_roots
                .iter()
                .map(|root| format!("{root}/"))
                .collect::<Vec<_>>()
                .join(" and "),
        ));
    }
    out
}

/// Build the resolved stdlib roots lines for `kata-control config check`.
pub fn render_stdlib_roots(library: &WorkflowLibrary, indent: &str) -> Vec<String> {
    let roots = library.roots();
    let mut out = Vec::with_capacity(roots.len() + 2);
    out.push(format!(
        "{indent}workflow stdlib roots = {} configured",
        roots.len()
    ));
    for root in roots {
        let marker = if root.is_dir() { "exists" } else { "missing" };
        out.push(format!("{indent}  [{marker}] {}", root.display()));
    }
    if let Some(warning) = kata_program::library::no_roots_present_warning(roots) {
        out.push(format!("{indent}  WARNING: {warning}"));
    }
    out
}

/// Validate a config file and print a typed summary on success.
pub fn config_check(path: &Path) -> Result<()> {
    let config_mgr = ConfigManager::load(path)
        .with_context(|| format!("config validation failed for {}", path.display()))?;
    let cfg = config_mgr.snapshot();
    let unservable = unservable_agent_blocks(&cfg);
    println!("config {} parsed and validated OK", path.display());
    println!("  node.id       = {}", cfg.node.id);
    println!("  node.data_dir = {}", cfg.node.data_dir.display());
    println!("  api.bind      = {}", cfg.api.bind);
    println!("  api.auth      = {}", api_auth_label(&cfg.api.auth));
    println!(
        "  workers.transports = {} configured",
        cfg.workers.transports.len()
    );
    println!("  workers.max_workers = {}", cfg.workers.max_workers);
    println!(
        "  runtime.max_concurrent_dispatches = {} (concurrent dispatch submissions; NOT running stages)",
        cfg.runtime.max_concurrent_dispatches
    );
    println!(
        "    running stages are bounded per-execution by workflow(max_concurrency=N) in Starlark"
    );

    println!("  agents = {} defined", cfg.agents.len());
    for line in render_agent_listing(&cfg.agents, "    ") {
        println!("{line}");
    }
    for line in render_vcs_preflight(&cfg.vcs, &cfg.node.data_dir, "    ") {
        println!("{line}");
    }

    let library = WorkflowLibrary::default_roots();
    for line in render_stdlib_roots(&library, "  ") {
        println!("{line}");
    }

    if unservable.is_empty() {
        return Ok(());
    }
    let blocks = unservable
        .iter()
        .map(|(label, refusal)| format!("`[agents.{label}]`: {refusal}"))
        .collect::<Vec<_>>();
    println!("  unservable agent blocks = {}", blocks.len());
    for block in &blocks {
        println!("    {block}");
    }
    anyhow::bail!(
        "config {} parsed and validated OK, but {} agent block(s) are unservable — every stage \
         that selects one is refused at check and at admission: {}",
        path.display(),
        blocks.len(),
        blocks.join("; ")
    )
}

fn unservable_agent_blocks(
    cfg: &kata_types::KataConfig,
) -> Vec<(String, kata_types::error::KataError)> {
    super::install_node_facts_from_config(cfg);
    cfg.agents
        .iter()
        .filter_map(|(label, agent)| match judge_agent_block(label, agent) {
            Some(Err(refusal)) => Some((label.clone(), refusal)),
            Some(Ok(_)) | None => None,
        })
        .collect()
}

/// Judge a declared `[agents.<label>]` block on config alone.
pub fn judge_agent_block(
    label: &str,
    agent: &AgentBackendConfig,
) -> Option<kata_types::error::KataResult<kata_types::agent::AdapterKind>> {
    if agent.is_deterministic() {
        return None;
    }
    let selects = format!("agent `{label}`");
    Some(kata_program::execution_program::refuse_agent_block(
        &selects, label, agent,
    ))
}

fn api_auth_label(auth: &ApiAuthConfig) -> &'static str {
    match auth {
        ApiAuthConfig::SignedToken { .. } => "signed_token",
        ApiAuthConfig::Disabled {} => "disabled",
    }
}
