//! `kata-control upgrade` — read-only compatibility preview plus current-format
//! apply validation against a data directory before `kata-control serve` boots.
//! The runtime never migrates a data directory in place.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use kata_core::{ConfigManager, OperationalDb};
use kata_program::execution_program::VerifierStatus;
use kata_program::library::WorkflowLibrary;
use kata_program::preflight::build_workflow_compiled_artifact_from_file;
use kata_workflow::execution_program_store::{
    IncompatibleExecutionProgram, inspect_blocking_incompatible_programs_immutable,
};

use crate::data_dir_lock::DataDirLock;

/// Which retained programs block, and why the others do not.
pub const BLOCKING_PROGRAMS_SCOPE: &str = "These are the programs of NON-TERMINAL \
     executions (admitting, running or terminalizing): the execution lifecycle is the \
     top-level terminal authority, and assignment rows are not, because a completed \
     predecessor may have an undispatched successor, so every such execution's program is \
     checked whether or not it holds a live assignment. A terminal execution's program is \
     retained evidence and blocks nothing (an execution record whose program this binary \
     cannot read carries a `checked_program_unreadable:` warning).";

const BLOCKING_PROGRAMS_NO_REMOVAL: &str = "Kata will not rewrite or dispatch such a program \
     under a different execution boundary, and NO Kata binary has an operation that removes a \
     checked-program row (there is no `kata prune` subcommand and no API route that \
     prunes).";

const WRITING_BINARY_MOVES: &str = "Finishing or cancelling these executions with the binary \
     that wrote them clears this refusal: that binary stamps this binary's operational schema \
     (a data directory any other schema stamped is refused before this check, at its version, \
     so no binary of an earlier schema can finish them here). The two supported moves are (1) \
     finish or cancel these executions with the Kata binary that wrote these programs, which \
     can still dispatch them, then run this one — a move that exists only for a program at \
     this binary's checked-program schema, because one whose header names another schema, or \
     none, was written by no binary that opens this directory — or (2) run this binary \
     against a different `[node] data_dir` — a fresh `kata init` project is the shortest \
     route — leaving this directory intact as evidence.";

const NO_WRITING_BINARY_MOVES: &str = "Every program named here has a header that names \
     another checked-program schema, or none, so no binary that opens this directory wrote \
     it: every checked-program schema bump moves the operational schema, and a data \
     directory another one stamped is refused before this check. The one supported move is \
     to run this binary against a different `[node] data_dir` — a fresh `kata init` project \
     is the shortest route — leaving this directory intact as evidence.";

const BLOCKING_PROGRAMS_NO_FORCING: &str = "Do not hand-edit or delete rows to force it. Run \
     `kata-control upgrade --dry-run --data-dir <dir>` for the per-execution reasons; see \
     docs/architecture/0001-replacement-architecture.md";

/// Shared refusal phrasing for both `kata-control serve` boot and `kata-control upgrade`.
pub fn blocking_programs_refusal(blocking: &[IncompatibleExecutionProgram]) -> String {
    let reasons = blocking
        .iter()
        .map(|program| {
            format!(
                "{}: {}",
                program.execution_id,
                program.incompatibility.reason()
            )
        })
        .collect::<Vec<_>>()
        .join("; ");
    format!(
        "incompatible checked program(s) remain: {reasons}. {BLOCKING_PROGRAMS_SCOPE} {}",
        blocking_programs_recourse(blocking)
    )
}

/// Actionable recourse for a blocking program set.
pub fn blocking_programs_recourse(blocking: &[IncompatibleExecutionProgram]) -> String {
    let moves = if blocking
        .iter()
        .all(|program| program.incompatibility.is_schema_verdict())
    {
        NO_WRITING_BINARY_MOVES
    } else {
        WRITING_BINARY_MOVES
    };
    format!("{BLOCKING_PROGRAMS_NO_REMOVAL} {moves} {BLOCKING_PROGRAMS_NO_FORCING}")
}

/// `kata-control upgrade [--data-dir <dir> | --config <path>] [--dry-run | --apply]`.
pub fn run_upgrade_cmd(
    data_dir: Option<PathBuf>,
    config: Option<PathBuf>,
    dry_run: bool,
    apply: bool,
) -> Result<()> {
    let data_dir = resolve_data_dir(data_dir, config)?;
    if apply {
        run_apply(&data_dir)
    } else {
        run_dry_run(&data_dir, dry_run)
    }
}

/// Resolve the data dir: `--data-dir` wins; else read `node.data_dir` from `--config`.
pub fn resolve_data_dir(data_dir: Option<PathBuf>, config: Option<PathBuf>) -> Result<PathBuf> {
    if let Some(dir) = data_dir {
        return Ok(dir);
    }
    if let Some(config) = config {
        let mgr = ConfigManager::load(&config)
            .with_context(|| format!("failed to load config at {}", config.display()))?;
        return Ok(mgr.snapshot().node.data_dir.clone());
    }
    bail!(
        "pass --data-dir <dir> (or --config <path> naming node.data_dir) to locate operational.db"
    );
}

fn run_dry_run(data_dir: &Path, explicit: bool) -> Result<()> {
    let data_dir = data_dir.canonicalize().with_context(|| {
        format!(
            "resolving upgrade preview data directory {}",
            data_dir.display()
        )
    })?;
    let operational_path = data_dir.join("operational.db");

    println!("--- kata-control upgrade (dry run) ---");
    println!("data_dir  = {}", data_dir.display());
    println!("operational.db = {}", operational_path.display());
    println!(
        "target operational schema version = {}",
        kata_core::operational::OPERATIONAL_SCHEMA_VERSION
    );
    kata_core::refuse_newer_operational_schema(&operational_path)
        .with_context(|| format!("failed to scan {}", operational_path.display()))?;

    let reason = match classify_durable_format(&data_dir) {
        DurableFormat::Current => {
            let blocking = execution_program_compatibility_plan(&data_dir)?;
            print_execution_program_compatibility_plan(&blocking);
            print_installed_artifact_compat_sweep(&data_dir);
            if blocking.is_empty() {
                println!("status = up to date; nothing to migrate.");
            } else {
                println!(
                    "status = blocked; {} incompatible checked program(s) of non-terminal executions; boot refuses this directory for the same programs.",
                    blocking.len()
                );
                println!("scope = {BLOCKING_PROGRAMS_SCOPE}");
                println!("remediation = {}", blocking_programs_recourse(&blocking));
                println!("no changes made (dry run).");
            }
            println!("--------------------------------------");
            return Ok(());
        }
        DurableFormat::NonCurrent { reason } => reason,
    };

    print_installed_artifact_compat_sweep(&data_dir);
    println!("non-current format detected = {reason}");
    println!("status = non-current format; this binary provides no in-place migration.");
    println!(
        "remediation = initialize a new empty data directory and preserve {} offline.",
        data_dir.display()
    );
    println!("no changes made (dry run).");
    if !explicit {
        println!(
            "(this was a read-only preview — the default. Pass --dry-run to make it explicit.)"
        );
    }
    println!("--------------------------------------");
    Ok(())
}

fn run_apply(data_dir: &Path) -> Result<()> {
    preflight_apply(data_dir)?;

    let authority_lock = DataDirLock::acquire(data_dir, None).with_context(|| {
        format!(
            "upgrade cannot acquire exclusive control-plane authority for {}; stop kata-control before applying the upgrade",
            data_dir.display()
        )
    })?;
    let data_dir = authority_lock.data_dir();
    let blocking = preflight_apply(data_dir)?;

    println!("--- kata-control upgrade (apply) ---");
    println!("data_dir  = {}", data_dir.display());
    println!(
        "operational.db = {}",
        data_dir.join("operational.db").display()
    );
    print_execution_program_compatibility_plan(&blocking);
    print_installed_artifact_compat_sweep(data_dir);
    println!("status = clean format is current; no in-place migration is available.");
    println!("------------------------------------");
    Ok(())
}

enum DurableFormat {
    Current,
    NonCurrent { reason: String },
}

fn classify_durable_format(data_dir: &Path) -> DurableFormat {
    let verdict = kata_core::durable_assets::refuse_undeclared_databases(data_dir).and_then(|()| {
        OperationalDb::refuse_noncurrent_file_schema(data_dir.join("operational.db"))
    });
    match verdict {
        Ok(()) => DurableFormat::Current,
        Err(error) => DurableFormat::NonCurrent {
            reason: error.to_string(),
        },
    }
}

fn preflight_apply(data_dir: &Path) -> Result<Vec<IncompatibleExecutionProgram>> {
    if let DurableFormat::NonCurrent { reason } = classify_durable_format(data_dir) {
        bail!(
            "upgrade refused: {reason}. Initialize a new empty data directory and preserve {} \
             offline",
            data_dir.display()
        );
    }
    let blocking = execution_program_compatibility_plan(data_dir)?;
    refuse_blocking_programs(&blocking)?;
    Ok(blocking)
}

fn refuse_blocking_programs(blocking: &[IncompatibleExecutionProgram]) -> Result<()> {
    if blocking.is_empty() {
        return Ok(());
    }
    bail!("upgrade refused: {}", blocking_programs_refusal(blocking))
}

/// The retained checked programs that block this binary on `data_dir`.
pub fn execution_program_compatibility_plan(
    data_dir: &Path,
) -> Result<Vec<IncompatibleExecutionProgram>> {
    let operational_path = data_dir.join("operational.db");
    inspect_blocking_incompatible_programs_immutable(&operational_path)
        .with_context(|| format!("failed to scan {}", operational_path.display()))
}

fn print_execution_program_compatibility_plan(blocking: &[IncompatibleExecutionProgram]) {
    println!(
        "blocking checked programs (non-terminal executions this binary cannot dispatch) = {}",
        blocking.len()
    );
    for program in blocking {
        println!(
            "  BLOCKED {}: {}",
            program.execution_id,
            program.incompatibility.reason(),
        );
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum InstalledArtifactKind {
    Pack,
    ScheduleTarget { schedule_id: String },
    SchedulePin { schedule_id: String },
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct InstalledArtifactFinding {
    kind: InstalledArtifactKind,
    name: String,
    source: Option<String>,
    diagnostic: String,
}

fn sweep_installed_artifact_compat(
    library: &WorkflowLibrary,
    data_dir: &Path,
) -> Vec<InstalledArtifactFinding> {
    let mut findings = Vec::new();
    for entry in library.list_effective() {
        match build_workflow_compiled_artifact_from_file(&entry.path, library.roots()) {
            Ok(artifact) => {
                if artifact.execution_program.verifier.status == VerifierStatus::Error {
                    findings.push(InstalledArtifactFinding {
                        kind: InstalledArtifactKind::Pack,
                        name: entry.name.clone(),
                        source: Some(entry.path.display().to_string()),
                        diagnostic: format!(
                            "compiles but the checked-program verifier reports {} error diagnostic(s)",
                            artifact
                                .execution_program
                                .verifier
                                .diagnostics
                                .iter()
                                .filter(|d| d.severity
                                    == kata_program::execution_program::VerifierSeverity::Error)
                                .count()
                        ),
                    });
                }
            }
            Err(e) => findings.push(InstalledArtifactFinding {
                kind: InstalledArtifactKind::Pack,
                name: entry.name.clone(),
                source: Some(entry.path.display().to_string()),
                diagnostic: format!("{e:#}"),
            }),
        }
    }

    let operational_path = data_dir.join("operational.db");
    if operational_path.exists() {
        match kata_workflow::schedule::inspect_schedule_targets_immutable(&operational_path) {
            Ok(rows) => {
                for (schedule_id, target) in rows {
                    match library.resolve(&target) {
                        Ok(path) => {
                            if let Err(e) =
                                build_workflow_compiled_artifact_from_file(&path, library.roots())
                            {
                                findings.push(InstalledArtifactFinding {
                                    kind: InstalledArtifactKind::ScheduleTarget { schedule_id },
                                    name: target,
                                    source: Some(path.display().to_string()),
                                    diagnostic: format!("{e:#}"),
                                });
                            }
                        }
                        Err(e) => findings.push(InstalledArtifactFinding {
                            kind: InstalledArtifactKind::ScheduleTarget { schedule_id },
                            name: target,
                            source: None,
                            diagnostic: format!(
                                "submit target no longer resolves in the workflow library: {e}"
                            ),
                        }),
                    }
                }
            }
            Err(e) => findings.push(InstalledArtifactFinding {
                kind: InstalledArtifactKind::ScheduleTarget {
                    schedule_id: "<table>".to_string(),
                },
                name: operational_path.display().to_string(),
                source: None,
                diagnostic: format!("could not read the durable schedule table: {e}"),
            }),
        }
        match kata_workflow::schedule::inspect_incompatible_pinned_programs_immutable(
            &operational_path,
        ) {
            Ok(rows) => {
                for row in rows {
                    findings.push(InstalledArtifactFinding {
                        kind: InstalledArtifactKind::SchedulePin {
                            schedule_id: row.schedule_id,
                        },
                        name: row.submit_pack,
                        source: None,
                        diagnostic: format!(
                            "its PINNED program cannot be admitted by this binary ({}); nothing \
                             refuses the upgrade, but the occurrence due at next_fire_ms={} is \
                             LOST, as is every one after it, until the target compiles and boot \
                             rebinds it",
                            row.reason,
                            row.next_fire_ms.map_or_else(
                                || "<unreadable cursor>".to_string(),
                                |ms| ms.to_string()
                            ),
                        ),
                    });
                }
            }
            Err(e) => findings.push(InstalledArtifactFinding {
                kind: InstalledArtifactKind::SchedulePin {
                    schedule_id: "<table>".to_string(),
                },
                name: operational_path.display().to_string(),
                source: None,
                diagnostic: format!("could not read the durable schedule pins: {e}"),
            }),
        }
    }

    findings
}

fn print_installed_artifact_compat_sweep(data_dir: &Path) {
    let library = WorkflowLibrary::default_roots();
    let findings = sweep_installed_artifact_compat(&library, data_dir);
    println!(
        "installed workflow packs / schedule targets that no longer compile = {}",
        findings.len()
    );
    if findings.is_empty() {
        return;
    }
    println!(
        "  report-only: kata does not rewrite a pack. Fix each under the current binary, then \
         re-run `kata check --all`."
    );
    for finding in &findings {
        let label = match &finding.kind {
            InstalledArtifactKind::Pack => "PACK".to_string(),
            InstalledArtifactKind::ScheduleTarget { schedule_id } => {
                format!("SCHEDULE[{schedule_id}]->submit")
            }
            InstalledArtifactKind::SchedulePin { schedule_id } => {
                format!("SCHEDULE-PIN[{schedule_id}] (FIRES NOTHING)")
            }
        };
        let source = finding.source.as_deref().unwrap_or("<unresolved>");
        println!("  {label} {} ({source})", finding.name);
        println!("      {}", finding.diagnostic);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn undecodable_current_schema_blocker() -> IncompatibleExecutionProgram {
        use kata_workflow::execution_program_store::{
            CURRENT_EXECUTION_PROGRAM_SCHEMA_VERSION, ExecutionProgramIncompatibility,
        };
        IncompatibleExecutionProgram {
            execution_id: ulid::Ulid::from_parts(1, 1),
            schema_version: Some(u64::from(CURRENT_EXECUTION_PROGRAM_SCHEMA_VERSION)),
            incompatibility: ExecutionProgramIncompatibility::UndecodableCurrentSchema {
                detail: "missing field `stages`".to_string(),
            },
        }
    }

    fn legacy_schema_blocker() -> IncompatibleExecutionProgram {
        use kata_workflow::execution_program_store::ExecutionProgramIncompatibility;
        IncompatibleExecutionProgram {
            execution_id: ulid::Ulid::from_parts(2, 2),
            schema_version: Some(2),
            incompatibility: ExecutionProgramIncompatibility::LegacySchema { version: 2 },
        }
    }

    #[test]
    fn the_incompatible_program_refusal_names_only_recourse_that_exists() {
        let blocked = vec![undecodable_current_schema_blocker()];
        let err = refuse_blocking_programs(&blocked)
            .expect_err("a non-terminal incompatible row must refuse the upgrade");
        let message = err.to_string();
        assert!(!message.contains("retention/prune operation"));
        assert!(
            message.contains("NO Kata binary has an operation that removes a checked-program row")
        );
        assert!(message.contains(
            "Finishing or cancelling these executions with the binary that wrote them clears this refusal"
        ));
        assert!(message.contains("`[node] data_dir`"));
        assert!(message.contains("kata init"));
        assert_eq!(
            message.strip_prefix("upgrade refused: "),
            Some(blocking_programs_refusal(&blocked).as_str())
        );
        refuse_blocking_programs(&[]).expect("no blocked rows, no refusal");
    }

    #[test]
    fn a_schema_verdict_blocker_is_offered_no_writing_binary() {
        let blocked = vec![legacy_schema_blocker()];
        let message = refuse_blocking_programs(&blocked)
            .expect_err("a non-terminal legacy-schema row must refuse the upgrade")
            .to_string();
        let lowered = message.to_lowercase();
        for offer in [
            "finish",
            "cancel",
            "binary that wrote",
            "can still dispatch",
        ] {
            assert!(!lowered.contains(offer), "{offer:?}: {message}");
        }
        assert!(message.contains("`[node] data_dir`") && message.contains("kata init"));
    }

    #[test]
    fn compat_sweep_flags_stale_pack_and_schedule_target() {
        use kata_program::schedule::{ScheduleSpec, ScheduleTrigger};
        use kata_workflow::schedule::ScheduleFace;

        let lib_root = tempfile::tempdir().unwrap();
        std::fs::write(
            lib_root.path().join("good-pack.star"),
            "s = stage(id = \"s\", prompt = \"do\", agent = \"codex\")\n\
             workflow(\"good-pack\", root = [s])\n",
        )
        .unwrap();
        std::fs::write(
            lib_root.path().join("stale-pack.star"),
            "s = stage(id = \"s\", prompt = \"do\", agent = \"codex\")\n\
             workflow(\"stale-pack\", root = [undefined_stage])\n",
        )
        .unwrap();

        let data_dir = tempfile::tempdir().unwrap();
        let pinned = kata_program::execution_program::compile_starlark_execution_program(
            "s = stage(id = \"s\", prompt = \"do\", agent = \"codex\")\n\
             workflow(\"good-pack\", root = [s])\n",
            "good-pack.star",
            &[],
        )
        .unwrap();
        {
            let face = ScheduleFace::new(std::sync::Arc::new(
                kata_core::OperationalDb::open(data_dir.path().join("operational.db")).unwrap(),
            ));
            for (id, pack) in [
                ("nightly-stale", "stale-pack"),
                ("nightly-good", "good-pack"),
            ] {
                face.install(
                    &ScheduleSpec {
                        id: id.into(),
                        submit_pack: pack.into(),
                        trigger: ScheduleTrigger::Interval { every_ms: 60_000 },
                        on_missed: kata_program::schedule::MissedPolicy::default(),
                        params: serde_json::Map::new(),
                    },
                    &pinned,
                    0,
                )
                .unwrap();
            }
        }

        let library = WorkflowLibrary::new(vec![lib_root.path().to_path_buf()]);
        let findings = sweep_installed_artifact_compat(&library, data_dir.path());
        let pack = findings
            .iter()
            .find(|f| f.kind == InstalledArtifactKind::Pack)
            .expect("stale pack must be flagged");
        assert_eq!(pack.name, "stale-pack");
        assert!(pack.diagnostic.contains("undefined_stage"));
    }
}
