//! Shared subcommand enums and value types for the thin `kata` CLI.

use std::path::PathBuf;

use clap::{Subcommand, ValueEnum};

/// Saved remote deployment context commands (`~/.config/kata/config.toml`).
#[derive(Debug, Subcommand)]
pub enum ContextCmd {
    /// Save or update a named deployment context.
    Set {
        name: String,
        #[arg(long)]
        api_url: String,
        #[arg(long)]
        token_file: Option<PathBuf>,
        /// Optional path to a file containing `CF-Access-Client-Id`.
        #[arg(long)]
        cf_access_client_id_file: Option<PathBuf>,
        /// Optional path to a file containing `CF-Access-Client-Secret`.
        #[arg(long)]
        cf_access_client_secret_file: Option<PathBuf>,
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

/// Self-verifying workflow SourceBundle commands.
#[derive(Debug, Subcommand)]
pub enum BundleCmd {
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

/// Offline evidence-packet commands for reviewing preserved proof artifacts.
#[derive(Debug, Subcommand)]
pub enum EvidenceCmd {
    /// Summarize one evidence packet directory or JSON evidence file.
    Summary {
        /// Evidence packet directory, `evidence-summary.json`, or `*-evidence.json` file.
        path: PathBuf,
        /// Emit a machine-readable JSON summary.
        #[arg(long)]
        json: bool,
        /// Exit nonzero unless the evidence packet has a passing status.
        #[arg(long)]
        strict: bool,
    },
    /// List evidence packets under a directory.
    List {
        /// Root directory to scan for evidence packet summaries.
        path: PathBuf,
        /// Emit a machine-readable JSON list.
        #[arg(long)]
        json: bool,
        /// Exit nonzero if any discovered packet is not passing.
        #[arg(long)]
        strict: bool,
    },
}

/// Steering/evidence commands backed by the running Kata API node.
#[derive(Debug, Subcommand)]
pub enum SteerCmd {
    /// List human-request evidence rows across executions.
    HumanRequests {
        #[arg(long)]
        execution_id: Option<String>,
        #[arg(long, conflicts_with_all = ["answered", "unanswered"])]
        status: Option<String>,
        #[arg(long, conflicts_with = "unanswered")]
        answered: bool,
        #[arg(long, conflicts_with = "answered")]
        unanswered: bool,
    },
    /// Answer one human-request row by exact request id, resuming it if blocking.
    AnswerHumanRequest {
        execution_id: String,
        request_id: String,
        answer_summary: String,
        #[arg(long)]
        steering_id: Option<u64>,
    },
    /// List external input evidence rows across executions.
    ExternalInputs {
        #[arg(long)]
        execution_id: Option<String>,
        #[arg(long)]
        channel: Option<String>,
    },
    /// Append one checked external-input row for prompt/context consumption.
    AppendExternalInput {
        execution_id: String,
        channel: String,
        text: String,
        #[arg(long)]
        input_id: Option<String>,
        #[arg(long)]
        source: Option<String>,
        #[arg(long)]
        target_stage: Option<String>,
        #[arg(long)]
        payload_json: Option<String>,
    },
}

/// Native memory/context commands backed by the running Kata API node.
#[derive(Debug, Subcommand)]
pub enum MemoryCmd {
    /// Print a read-only memory snapshot, optionally filtered by kind/status.
    Snapshot {
        #[arg(long, conflicts_with = "kinds")]
        kind: Option<String>,
        #[arg(long)]
        kinds: Option<String>,
        #[arg(long, conflicts_with = "statuses")]
        status: Option<String>,
        #[arg(long)]
        statuses: Option<String>,
        #[arg(long)]
        query: Option<String>,
        #[arg(long)]
        limit: Option<u32>,
        #[arg(long)]
        out_dir: Option<PathBuf>,
    },
    /// Print one memory object by id.
    Get { id: String },
    /// Apply one proposal JSON file.
    Propose {
        #[arg(long)]
        file: PathBuf,
    },
    /// Apply every proposal JSON file in a filesystem inbox directory.
    ImportInbox {
        #[arg(long, default_value = ".kata/memory/inbox")]
        dir: PathBuf,
        #[arg(long, conflicts_with = "delete_processed")]
        archive_dir: Option<PathBuf>,
        #[arg(long)]
        delete_processed: bool,
    },
}

/// Product-facing controller commands for autonomous factory workflows.
#[derive(Debug, Subcommand)]
pub enum FactoryCmd {
    /// Submit a factory workflow to the running Kata API node.
    Run {
        workflow: String,
        #[arg(long, conflicts_with = "wait")]
        watch: bool,
        #[arg(long, conflicts_with = "watch")]
        wait: bool,
        #[arg(long, conflicts_with = "context_file")]
        context: Option<String>,
        #[arg(long = "context-file")]
        context_file: Option<PathBuf>,
        #[arg(long)]
        channel: Option<String>,
        #[arg(long)]
        input_id: Option<String>,
        #[arg(long)]
        source: Option<String>,
        #[arg(long)]
        target_stage: Option<String>,
        #[arg(long)]
        payload_json: Option<String>,
        #[arg(long, requires = "watch")]
        include_outputs: bool,
        #[arg(long, default_value_t = 60)]
        timeout_secs: u64,
        #[arg(long, default_value_t = 500)]
        poll_ms: u64,
    },
    /// Append operator steering/context to a factory workflow run.
    Steer {
        #[arg(required_unless_present = "current", conflicts_with = "current")]
        execution_id: Option<String>,
        #[arg(long)]
        current: bool,
        #[arg(long, requires = "current")]
        active: bool,
        #[arg(
            long,
            required_unless_present = "context_file",
            conflicts_with = "context_file"
        )]
        context: Option<String>,
        #[arg(long = "context-file")]
        context_file: Option<PathBuf>,
        #[arg(long, default_value = "operator_steering")]
        channel: String,
        #[arg(long)]
        input_id: Option<String>,
        #[arg(long, default_value = "operator")]
        source: String,
        #[arg(long)]
        target_stage: Option<String>,
        #[arg(long)]
        payload_json: Option<String>,
    },
    /// Show the latest controller decision and whether Kata can apply it.
    Status {
        #[arg(required_unless_present = "current", conflicts_with = "current")]
        execution_id: Option<String>,
        #[arg(long)]
        current: bool,
        #[arg(long, requires = "current")]
        active: bool,
    },
    /// Show the current live or parked factory candidate packet.
    Candidate {
        #[arg(required_unless_present = "current", conflicts_with = "current")]
        execution_id: Option<String>,
        #[arg(long)]
        current: bool,
        #[arg(long, requires = "current")]
        active: bool,
    },
    /// Print the unified factory closeout report for one execution.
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
    /// Apply one controller decision through Kata's policy-aware runtime path.
    Apply {
        #[arg(required_unless_present = "current", conflicts_with = "current")]
        execution_id: Option<String>,
        #[arg(long)]
        current: bool,
        #[arg(long, requires = "current")]
        active: bool,
        #[arg(long)]
        decision_id: String,
        #[arg(long)]
        action: Option<String>,
        #[arg(long)]
        channel: Option<String>,
        #[arg(long)]
        input_id: Option<String>,
        #[arg(long, default_value = "factory_controller")]
        source: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        resume_claimed_side_effect: bool,
    },
    /// Finalize an incomplete controller application claim after verification.
    Finalize {
        #[arg(required_unless_present = "current", conflicts_with = "current")]
        execution_id: Option<String>,
        #[arg(long)]
        current: bool,
        #[arg(long, requires = "current")]
        active: bool,
        #[arg(long)]
        decision_id: String,
        #[arg(long)]
        action: Option<String>,
        #[arg(long)]
        next_execution_id: Option<String>,
        #[arg(long)]
        parked_ref: Option<String>,
        #[arg(long)]
        commit_sha: Option<String>,
        #[arg(long)]
        promoted_ref: Option<String>,
        #[arg(long)]
        promoted_commit_sha: Option<String>,
        #[arg(long, default_value = "factory_controller_finalize")]
        source: String,
        #[arg(long)]
        reason: String,
        #[arg(long = "evidence", required = true)]
        evidence: Vec<String>,
        #[arg(long)]
        confirm_side_effect: bool,
    },
}

/// `kata run wait --wake-on`: the CLI face of [`kata_op_contract::requests::WaitCondition`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum WaitWakeOn {
    /// A listed execution settles.
    Terminal,
    /// A listed execution settles or moves a stage.
    StageChange,
}

/// Operator subcommands under `kata run`.
#[derive(Debug, Subcommand)]
pub enum RunCmd {
    /// List executions known by the API node.
    List {
        #[arg(long)]
        limit: Option<usize>,
        #[arg(long)]
        status: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Show one execution record.
    Show { execution_id: String },
    /// Fetch execution outputs, or one completed stage output.
    Output {
        execution_id: String,
        stage: Option<String>,
    },
    /// Print the newest execution known by the API node.
    Current {
        #[arg(long)]
        active: bool,
    },
    /// Block until any listed execution settles (or, with
    /// `--wake-on stage-change`, moves a stage), riding the `wait` operation.
    /// Prints the wait's answer: `timed_out`, `woken_ids` and a compact
    /// snapshot of every listed execution. A woken run that failed or was
    /// cancelled, or an elapsed bound, exits non-zero.
    Wait {
        /// Execution ids to watch (1..=32).
        #[arg(required = true, num_args = 1..=32)]
        execution_ids: Vec<String>,
        /// Total bound in seconds (1..=2592000); longer than one server wait
        /// (600 s) it is waited out in consecutive waits.
        #[arg(long, default_value_t = 60, value_parser = clap::value_parser!(u64).range(1..=2_592_000))]
        timeout_secs: u64,
        /// What wakes the wait.
        #[arg(long, value_enum, default_value_t = WaitWakeOn::Terminal)]
        wake_on: WaitWakeOn,
    },
    /// Print the unified diff of an isolated execution's candidate against its
    /// base, riding the `candidate_diff` operation: the changed files, then the
    /// diff, bounded by `--max-bytes` and narrowed by `--path`.
    CandidateDiff {
        execution_id: String,
        /// Repo-relative file or directory to narrow the diff to.
        #[arg(long)]
        path: Option<String>,
        /// Byte bound on the diff (1..=262144).
        #[arg(long, default_value_t = kata_op_contract::requests::DEFAULT_CANDIDATE_DIFF_MAX_BYTES, value_parser = clap::value_parser!(u32).range(1..=i64::from(kata_op_contract::requests::MAX_CANDIDATE_DIFF_MAX_BYTES)))]
        max_bytes: u32,
    },
    /// Approve a parked human gate.
    Approve {
        execution_id: String,
        assignment_id: String,
        /// Optional bounded operator guidance (`<= 16 KiB`).
        #[arg(long)]
        guidance: Option<String>,
    },
    /// Reject a parked human gate.
    Reject {
        execution_id: String,
        assignment_id: String,
        reason: String,
    },
    /// Ask every live attempt's worker to stop.
    Cancel {
        execution_id: String,
        #[arg(long)]
        reason: Option<String>,
    },
    /// Durably pause a non-terminal execution at its next stage boundary.
    Pause {
        execution_id: String,
        #[arg(long)]
        reason: Option<String>,
    },
    /// Resume a paused execution immediately.
    Resume { execution_id: String },
    /// Promote a completed execution's candidate workspace onto the base branch.
    Promote { execution_id: String },
    /// Ask a pending forge export's remote and forge again, now.
    ForgeReconcile { execution_id: String },
    /// Park an isolated execution candidate under `refs/heads/parked/...`.
    Park {
        execution_id: String,
        #[arg(long)]
        ref_name: Option<String>,
    },
    /// Discharge an outstanding worker stop that no worker will answer.
    DischargeStop {
        execution_id: String,
        #[arg(long)]
        attempt_id: String,
        #[arg(long)]
        lease_epoch: i64,
        #[arg(long)]
        operator: String,
        #[arg(long)]
        assertion: String,
    },
}

/// Subcommands for `kata workflows`.
#[derive(Debug, Subcommand)]
pub enum WorkflowsCmd {
    /// List all workflows available in the standard library.
    List {
        /// Show every matching file, including shadowed rows.
        #[arg(long)]
        all: bool,
    },
    /// Print the resolved file path, source format, and summary for a named workflow.
    Inspect {
        name: String,
        #[arg(long, env = "KATA_CONFIG")]
        config: Option<PathBuf>,
    },
    /// Compile and preflight a workflow without executing it.
    Check {
        workflow: Option<String>,
        #[arg(long)]
        all: bool,
        #[arg(long)]
        deny_warnings: bool,
        #[arg(long, env = "KATA_CONFIG")]
        config: Option<PathBuf>,
        #[arg(long)]
        against: Option<String>,
    },
    /// Drive a workflow with RECORDED stage outputs and assert routing/prompts.
    Test {
        fixture: String,
        #[arg(long)]
        show_rendered: bool,
    },
    /// Print the Starlark DSL catalog (full JSON, `--compact` Markdown summary, or `--symbol <name>`).
    Schema {
        /// Print a compact token-efficient Markdown summary (~1.5k tokens) instead of full JSON.
        #[arg(long, conflicts_with = "symbol")]
        compact: bool,
        /// Print full docs and enum domains for a single DSL builtin (e.g. `stage`, `loop`).
        #[arg(long, value_name = "NAME")]
        symbol: Option<String>,
    },
}

/// Subcommands for `kata skill` — wire kata into a host coding agent.
#[derive(Debug, Subcommand)]
pub enum SkillCmd {
    /// Register kata as an MCP server for a host agent and install the kata skill.
    Install {
        #[arg(long, value_enum)]
        host: SkillHost,
        #[arg(long, default_value = ".")]
        dir: PathBuf,
        /// Optional remote kata-control API URL (e.g. `https://kata.tailnet.ts.net`)
        /// passed to `kata mcp --connect <URL>` in the generated MCP config.
        #[arg(long, value_name = "URL")]
        connect: Option<String>,
    },
}

/// Host coding agent selector for `kata skill install`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
#[value(rename_all = "kebab-case")]
pub enum SkillHost {
    ClaudeCode,
    Agents,
    Codex,
}

/// Scope selector for `kata api-token mint`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
#[value(rename_all = "snake_case")]
pub enum CliApiScope {
    Viewer,
    Submitter,
    Operator,
    Admin,
}

impl From<CliApiScope> for kata_types::identity::ApiScope {
    fn from(s: CliApiScope) -> Self {
        match s {
            CliApiScope::Viewer => Self::Viewer,
            CliApiScope::Submitter => Self::Submitter,
            CliApiScope::Operator => Self::Operator,
            CliApiScope::Admin => Self::Admin,
        }
    }
}

/// Subcommands for `kata api-token`.
#[derive(Debug, Subcommand)]
pub enum ApiTokenCmd {
    /// Mint a scoped, ed25519-signed API bearer token.
    Mint {
        #[arg(long, value_enum)]
        scope: CliApiScope,
        #[arg(long)]
        signing_key_file: Option<PathBuf>,
        #[arg(long, default_value = "operator-cli")]
        issued_for: String,
        #[arg(long)]
        expires_in: Option<String>,
        /// Optional allowlist of repository identifiers this token may target (repeatable).
        #[arg(long = "allow-repo", value_name = "REPO")]
        allow_repo: Vec<String>,
        /// Optional allowlist of compiled workflow names this token may admit (repeatable).
        #[arg(long = "allow-workflow", value_name = "NAME")]
        allow_workflow: Vec<String>,
        /// Optional cumulative spend cap in US dollars (e.g. `5`, `12.50`).
        #[arg(long = "spend-cap-usd", value_name = "DOLLARS")]
        spend_cap_usd: Option<String>,
    },
}
