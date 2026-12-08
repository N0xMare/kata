//! Live Terminal Cockpit for `kata run --watch`.
//!
//! Streams real-time stage status transitions, mid-stage log previews, agent
//! tool-call / model-call timeline entries, live slice/scope escrow burn-rate
//! telemetry, and inline bounded candidate diff previews with exact next
//! operator one-liners (`kata approve ...`, `kata promote ...`, `kata park ...`).
//!
//! Degrades cleanly to plain ASCII/UTF-8 with zero ANSI escape codes when
//! stderr is not a TTY or `NO_COLOR` is set, and emits zero cockpit text in
//! `--format json` mode so structured JSON consumers remain untouched.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::io::{IsTerminal as _, Write};
use std::time::Duration;

use anyhow::Result;
use futures::StreamExt as _;
use kata_client::{
    CockpitTimelineEvent, EventFrame, ExecutionDiffResponse, ExecutionEscrowSummary,
    ExecutionRecord, GraphPendingApproval, GraphWorkspaceActions, KataClient,
};

use crate::cli::output::OutputFormat;

/// Maximum unified diff bytes fetched for an inline terminal preview.
const CLI_DIFF_PREVIEW_MAX_BYTES: u32 = 8_192;
/// Maximum unified diff lines rendered inline in the terminal cockpit.
const CLI_DIFF_PREVIEW_MAX_LINES: usize = 48;

// Minimal ANSI helpers — only applied when `ansi == true`.
const RESET: &str = "\x1b[0m";
const BOLD: &str = "\x1b[1m";
const DIM: &str = "\x1b[2m";
const CYAN: &str = "\x1b[36m";
const GREEN: &str = "\x1b[32m";
const AMBER: &str = "\x1b[33m";
const RED: &str = "\x1b[31m";
const MAGENTA: &str = "\x1b[35m";

fn paint(ansi: bool, code: &str, text: &str) -> String {
    if ansi {
        format!("{code}{text}{RESET}")
    } else {
        text.to_owned()
    }
}

/// Format micro-USD as `$D.DDDD` using exact integer math.
#[must_use]
pub(crate) fn format_micro_usd(micro_usd: u64) -> String {
    let dollars = micro_usd / 1_000_000;
    let frac = (micro_usd % 1_000_000) / 100;
    format!("${dollars}.{frac:04}")
}

/// Format a single live escrow & burn-rate telemetry line.
#[must_use]
pub(crate) fn format_escrow_line(escrow: &ExecutionEscrowSummary, ansi: bool) -> String {
    let tag = paint(ansi, MAGENTA, "[escrow]");
    let mut parts = Vec::new();
    let spent = format_micro_usd(escrow.settled_microdollars);
    if let Some(ceiling) = escrow.ceiling_microdollars {
        parts.push(format!("spent {spent} / {}", format_micro_usd(ceiling)));
    } else {
        parts.push(format!("spent {spent}"));
    }
    if escrow.reserved_microdollars > 0 {
        parts.push(format!(
            "reserved {}",
            format_micro_usd(escrow.reserved_microdollars)
        ));
    }
    if let Some(rem) = escrow.remaining_microdollars {
        parts.push(format!("rem {}", format_micro_usd(rem)));
    }
    if escrow.burn_rate_microdollars_per_min > 0 {
        let rate = format!(
            "{}/min",
            format_micro_usd(escrow.burn_rate_microdollars_per_min)
        );
        parts.push(format!("burn {}", paint(ansi, AMBER, &rate)));
    }
    if escrow.active_slices > 0 {
        parts.push(format!(
            "active_slices={}",
            paint(ansi, CYAN, &escrow.active_slices.to_string())
        ));
    }
    if let Some(reason) = escrow.frozen_reason.as_deref() {
        parts.push(paint(ansi, RED, &format!("FROZEN({reason})")));
    }
    format!("  {tag} {}", parts.join("  "))
}

/// Format a stage transition line from a durable ledger event.
#[must_use]
pub(crate) fn format_stage_transition_line(
    stage: &str,
    status_tag: &str,
    worker: Option<&str>,
    ansi: bool,
) -> String {
    let status_color = match status_tag {
        "completed" => GREEN,
        "failed" | "orphaned" | "stalled" => RED,
        "awaiting_approval" => AMBER,
        "running" | "dispatched" => CYAN,
        "cancelled" => MAGENTA,
        _ => DIM,
    };
    let label = paint(ansi, status_color, status_tag);
    let stage_fmt = paint(ansi, BOLD, stage);
    let worker_suffix = worker
        .map(|w| format!(" {}", paint(ansi, DIM, &format!("(worker={w})"))))
        .unwrap_or_default();
    format!(
        "  {} {stage_fmt} -> {label}{worker_suffix}",
        paint(ansi, DIM, "[stage]")
    )
}

/// Format mid-stage streaming log lines from a `ProgressEvent` preview.
#[must_use]
pub(crate) fn format_progress_lines(
    stage: &str,
    byte_offset: u64,
    preview: &str,
    ansi: bool,
) -> Vec<String> {
    let prefix = paint(ansi, DIM, &format!("[log:{stage} +{byte_offset}B]"));
    preview
        .lines()
        .map(str::trim_end)
        .filter(|line| !line.is_empty())
        .map(|line| format!("    {prefix} {line}"))
        .collect()
}

/// Format one structured agent session / tool-call timeline entry.
///
/// Returns `None` for `stage_transition` / `stage_progress` (which are
/// streamed directly via live SSE frames).
#[must_use]
pub(crate) fn format_timeline_event_line(ev: &CockpitTimelineEvent, ansi: bool) -> Option<String> {
    let stage = ev.stage.as_deref().unwrap_or("-");
    match ev.kind.as_str() {
        "tool_call" => {
            let id = ev.tool_call_id.as_deref().unwrap_or("?");
            Some(format!(
                "    {} {}",
                paint(ansi, CYAN, &format!("[tool:{stage}]")),
                paint(ansi, BOLD, &format!("call {id}"))
            ))
        }
        "tool_result" => {
            let id = ev.tool_call_id.as_deref().unwrap_or("?");
            let status = ev.status.as_deref().unwrap_or("unknown");
            let color = if status == "completed" { GREEN } else { AMBER };
            Some(format!(
                "    {} result {id} -> {}",
                paint(ansi, CYAN, &format!("[tool:{stage}]")),
                paint(ansi, color, status)
            ))
        }
        "model_call" => {
            let model = ev.model.as_deref().unwrap_or("unknown");
            let outcome = ev.status.as_deref().unwrap_or("completed");
            let color = if outcome == "completed" { GREEN } else { RED };
            Some(format!(
                "    {} {model} -> {}",
                paint(ansi, MAGENTA, &format!("[model:{stage}]")),
                paint(ansi, color, outcome)
            ))
        }
        "code_mode_limit" | "code_mode_interpreter_ended" | "turn_end" | "notice" => {
            let detail = ev.detail.as_deref().unwrap_or(&ev.kind);
            Some(format!(
                "    {} {detail}",
                paint(ansi, AMBER, &format!("[session:{stage}]"))
            ))
        }
        _ => None,
    }
}

/// Render a bounded inline unified candidate diff preview.
#[must_use]
pub(crate) fn format_diff_preview(
    diff: &ExecutionDiffResponse,
    max_lines: usize,
    ansi: bool,
) -> String {
    let mut out = String::new();
    let base = diff
        .base_commit
        .as_deref()
        .map_or("?", |c| c.get(..10).unwrap_or(c));
    let head = diff
        .head_commit
        .as_deref()
        .map_or("?", |c| c.get(..10).unwrap_or(c));
    let header = format!(
        "candidate diff {base}..{head} ({} file(s))",
        diff.changed_files.len()
    );
    let _ = writeln!(out, "  {}", paint(ansi, BOLD, &header));
    for file in diff.changed_files.iter().take(12) {
        let _ = writeln!(out, "    {}", paint(ansi, CYAN, file));
    }
    if diff.changed_files.len() > 12 {
        let _ = writeln!(
            out,
            "    {}",
            paint(
                ansi,
                DIM,
                &format!("... +{} more file(s)", diff.changed_files.len() - 12)
            )
        );
    }

    if !diff.diff.is_empty() {
        let total_lines = diff.diff.lines().count();
        for line in diff.diff.lines().take(max_lines) {
            let styled = if line.starts_with("+++") || line.starts_with("---") {
                paint(ansi, BOLD, line)
            } else if line.starts_with("@@") {
                paint(ansi, CYAN, line)
            } else if line.starts_with('+') {
                paint(ansi, GREEN, line)
            } else if line.starts_with('-') {
                paint(ansi, RED, line)
            } else {
                paint(ansi, DIM, line)
            };
            let _ = writeln!(out, "    {styled}");
        }
        if total_lines > max_lines || diff.truncated {
            let note = format!(
                "... diff preview bounded; run `kata run candidate-diff {}` for full diff",
                diff.execution_id
            );
            let _ = writeln!(out, "    {}", paint(ansi, DIM, &note));
        }
    }
    out
}

/// Format exact actionable CLI one-liners when an execution parks on an
/// approval gate.
#[must_use]
pub(crate) fn format_gate_action_hint(
    execution_id: &str,
    approval: &GraphPendingApproval,
    ansi: bool,
) -> String {
    let mut out = String::new();
    let banner = format!(
        "[approval gate] stage '{}' parked (assignment={})",
        approval.stage_name, approval.assignment_id
    );
    let _ = writeln!(out, "  {}", paint(ansi, AMBER, &banner));
    if let Some(reason) = approval.reason.as_deref().filter(|r| !r.is_empty()) {
        let _ = writeln!(out, "    reason: {reason}");
    }
    let approve_cmd = format!("kata approve {execution_id} {}", approval.assignment_id);
    let reject_cmd = format!(
        "kata reject {execution_id} {} --reason \"<why>\"",
        approval.assignment_id
    );
    let _ = writeln!(out, "    approve: {}", paint(ansi, GREEN, &approve_cmd));
    let _ = writeln!(out, "    reject:  {}", paint(ansi, RED, &reject_cmd));
    out
}

/// Format exact actionable CLI one-liners once an isolated candidate settles.
#[must_use]
pub(crate) fn format_post_completion_hints(
    execution_id: &str,
    workspace: &GraphWorkspaceActions,
    ansi: bool,
) -> Vec<String> {
    let mut lines = Vec::new();
    if workspace.can_promote {
        lines.push(format!(
            "  next: promote -> {}",
            paint(ansi, GREEN, &format!("kata promote {execution_id}"))
        ));
    }
    if workspace.can_park {
        lines.push(format!(
            "  next: park    -> {}", // kata-spacing: intentional
            paint(ansi, CYAN, &format!("kata park {execution_id}"))
        ));
    }
    if let Some(parked_ref) = workspace.parked_ref.as_deref() {
        lines.push(format!(
            "  parked ref: {} (diff: {})",
            paint(ansi, CYAN, parked_ref),
            paint(
                ansi,
                DIM,
                &format!("kata run candidate-diff {execution_id}")
            )
        ));
    }
    lines
}

fn timeline_dedup_key(ev: &CockpitTimelineEvent) -> String {
    format!(
        "{}|{}|{}|{}|{}|{}|{}",
        ev.kind,
        ev.stage.as_deref().unwrap_or(""),
        ev.attempt_id.as_deref().unwrap_or(""),
        ev.tool_call_id.as_deref().unwrap_or(""),
        ev.model.as_deref().unwrap_or(""),
        ev.status.as_deref().unwrap_or(""),
        ev.detail.as_deref().unwrap_or(""),
    )
}

fn escrow_fingerprint(e: &ExecutionEscrowSummary) -> (u64, u64, Option<u64>, usize, u64, bool) {
    (
        e.settled_microdollars,
        e.reserved_microdollars,
        e.ceiling_microdollars,
        e.active_slices,
        // Bucket burn rate to nearest 1_000 micro-USD ($0.001/min) so idle clock
        // ticks do not spam identical lines.
        e.burn_rate_microdollars_per_min / 1_000,
        e.frozen,
    )
}

/// Run the live terminal cockpit against `execution_id` until terminal,
/// writing live human updates to stderr (TTY-aware, plain fallback) and
/// leaving stdout untouched for the final summary / `--format json` output.
pub(crate) async fn watch_execution_cockpit(
    client: &KataClient,
    execution_id: &str,
    format: OutputFormat,
) -> Result<ExecutionRecord> {
    let stderr = std::io::stderr();
    let ansi = stderr.is_terminal() && std::env::var_os("NO_COLOR").is_none();
    let mut handle = stderr.lock();
    watch_execution_cockpit_to(client, execution_id, format, ansi, &mut handle).await
}

/// Testable core of `kata run --watch`: streams live stage transitions,
/// progress previews, agent tool-call timeline entries, escrow burn rate, and
/// inline candidate diff previews into `out`.
#[allow(clippy::too_many_lines)]
pub(crate) async fn watch_execution_cockpit_to<W: Write>(
    client: &KataClient,
    execution_id: &str,
    format: OutputFormat,
    ansi: bool,
    out: &mut W,
) -> Result<ExecutionRecord> {
    let human = matches!(format, OutputFormat::Human);

    let mut seen_stages_completed: BTreeSet<String> = BTreeSet::new();
    let mut seen_approvals: BTreeSet<String> = BTreeSet::new();
    let mut seen_timeline_keys: BTreeSet<String> = BTreeSet::new();
    let mut last_escrow_fp: Option<(u64, u64, Option<u64>, usize, u64, bool)> = None;
    let mut last_diff_head: Option<String> = None;

    let mut sse = client
        .subscribe_cockpit_frames(execution_id, None)
        .await
        .ok()
        .map(|s| s.filter_execution(execution_id.to_owned()));

    let initial = client.observe(execution_id).await?;
    if human {
        let banner = format!(
            "kata cockpit  exec={execution_id}  workflow={}  status={}",
            initial.workflow_name,
            initial.status.as_tag()
        );
        let _ = writeln!(out, "{}", paint(ansi, BOLD, &banner));
        let _ = out.flush();
    }

    let mut current = initial;
    loop {
        if human {
            if let Some(outputs) = &current.outputs {
                for (stage, val) in outputs {
                    if seen_stages_completed.insert(stage.clone()) {
                        let exit = val.get("exit_code").and_then(serde_json::Value::as_i64);
                        let suffix = exit.map(|c| format!(" (exit={c})")).unwrap_or_default();
                        let _ = writeln!(
                            out,
                            "  {} {stage}{suffix}",
                            paint(ansi, GREEN, "[stage completed]")
                        );
                    }
                }
            }

            // Pull timeline for newly completed tool/model session events + escrow.
            if let Ok(tl) = client
                .execution_timeline(execution_id, None, Some(4096), Some(200))
                .await
            {
                for ev in &tl.events {
                    if let Some(line) = format_timeline_event_line(ev, ansi)
                        && seen_timeline_keys.insert(timeline_dedup_key(ev))
                    {
                        let _ = writeln!(out, "{line}");
                    }
                }
                let fp = escrow_fingerprint(&tl.escrow);
                if (tl.escrow.settled_microdollars > 0
                    || tl.escrow.reserved_microdollars > 0
                    || tl.escrow.ceiling_microdollars.is_some()
                    || tl.escrow.active_slices > 0
                    || tl.escrow.frozen)
                    && last_escrow_fp != Some(fp)
                {
                    last_escrow_fp = Some(fp);
                    let _ = writeln!(out, "{}", format_escrow_line(&tl.escrow, ansi));
                }
            }

            // Inspect graph for parked approval gates or post-completion candidate hints.
            if let Ok(graph) = client.execution_graph(execution_id).await {
                for approval in &graph.pending_approvals {
                    if seen_approvals.insert(approval.assignment_id.clone()) {
                        if let Ok(diff) = client
                            .execution_diff(execution_id, None, Some(CLI_DIFF_PREVIEW_MAX_BYTES))
                            .await
                            && diff.available
                            && (!diff.changed_files.is_empty() || !diff.diff.is_empty())
                        {
                            let head_key = diff.head_commit.clone();
                            if head_key != last_diff_head {
                                last_diff_head = head_key;
                                let _ = write!(
                                    out,
                                    "{}",
                                    format_diff_preview(&diff, CLI_DIFF_PREVIEW_MAX_LINES, ansi)
                                );
                            }
                        }
                        let _ = write!(
                            out,
                            "{}",
                            format_gate_action_hint(execution_id, approval, ansi)
                        );
                    }
                }

                if current.status.is_terminal() {
                    if let Ok(diff) = client
                        .execution_diff(execution_id, None, Some(CLI_DIFF_PREVIEW_MAX_BYTES))
                        .await
                        && diff.available
                        && (!diff.changed_files.is_empty() || !diff.diff.is_empty())
                        && diff.head_commit != last_diff_head
                    {
                        last_diff_head.clone_from(&diff.head_commit);
                        let _ = write!(
                            out,
                            "{}",
                            format_diff_preview(&diff, CLI_DIFF_PREVIEW_MAX_LINES, ansi)
                        );
                    }
                    if let Some(ws) = graph.workspace.as_ref() {
                        for hint in format_post_completion_hints(execution_id, ws, ansi) {
                            let _ = writeln!(out, "{hint}");
                        }
                    }
                }
            }
            let _ = out.flush();
        }

        if current.status.is_terminal() {
            return Ok(current);
        }

        if let Some(stream) = sse.as_mut() {
            match tokio::time::timeout(Duration::from_millis(500), stream.next()).await {
                Ok(Some(Ok(EventFrame::Ledger(ev)))) => {
                    if human {
                        let _ = writeln!(
                            out,
                            "{}",
                            format_stage_transition_line(
                                ev.stage_name.as_str(),
                                ev.new_status.tag(),
                                ev.new_status.worker_id().map(AsRef::as_ref),
                                ansi,
                            )
                        );
                        let _ = out.flush();
                    }
                }
                Ok(Some(Ok(EventFrame::Progress(ev)))) => {
                    if human {
                        for line in format_progress_lines(
                            ev.stage_name.as_str(),
                            ev.byte_offset,
                            &ev.preview,
                            ansi,
                        ) {
                            let _ = writeln!(out, "{line}");
                        }
                        let _ = out.flush();
                    }
                    // Continue draining SSE frames immediately without forcing a full poll on every log line.
                    continue;
                }
                Ok(Some(Ok(EventFrame::Escrow(escrow)))) => {
                    if human {
                        let fp = escrow_fingerprint(&escrow);
                        if (escrow.settled_microdollars > 0
                            || escrow.reserved_microdollars > 0
                            || escrow.ceiling_microdollars.is_some()
                            || escrow.active_slices > 0
                            || escrow.frozen)
                            && last_escrow_fp != Some(fp)
                        {
                            last_escrow_fp = Some(fp);
                            let _ = writeln!(out, "{}", format_escrow_line(&escrow, ansi));
                            let _ = out.flush();
                        }
                    }
                    continue;
                }
                Ok(Some(Ok(EventFrame::ProgressLagged))) => {
                    if human {
                        let _ = writeln!(
                            out,
                            "  {}",
                            paint(ansi, AMBER, "[progress lagged: some log previews dropped]")
                        );
                        let _ = out.flush();
                    }
                }
                Ok(None | Some(Err(_))) => {
                    sse = None;
                }
                Err(_) => {}
            }
        } else {
            tokio::time::sleep(Duration::from_millis(400)).await;
        }

        current = client.observe(execution_id).await?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::response::sse::{Event, Sse};
    use axum::routing::get;
    use futures::stream;
    use serde_json::json;
    use std::convert::Infallible;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn sample_escrow() -> ExecutionEscrowSummary {
        ExecutionEscrowSummary {
            execution_id: "01HV0VZTBP7TX5DQ1V0G7WB3SK".to_owned(),
            elapsed_ms: 30_000,
            ceiling_microdollars: Some(500_000),
            reserved_microdollars: 100_000,
            settled_microdollars: 60_000,
            remaining_microdollars: Some(340_000),
            burn_rate_microdollars_per_min: 120_000,
            active_slices: 1,
            token_ceiling: Some(100_000),
            tokens_reserved: 10_000,
            tokens_settled: 20_000,
            tokens_remaining: Some(70_000),
            frozen: false,
            frozen_reason: None,
            scopes: Vec::new(),
            slices: Vec::new(),
        }
    }

    #[test]
    fn escrow_line_renders_plain_and_ansi_and_omits_zero_burn_rate() {
        let mut escrow = sample_escrow();
        let plain = format_escrow_line(&escrow, false);
        assert!(
            !plain.contains('\x1b'),
            "non-TTY must emit zero ANSI: {plain}"
        );
        assert!(plain.contains("spent $0.0600 / $0.5000"), "{plain}");
        assert!(plain.contains("reserved $0.1000"), "{plain}");
        assert!(plain.contains("rem $0.3400"), "{plain}");
        assert!(plain.contains("burn $0.1200/min"), "{plain}");
        assert!(plain.contains("active_slices=1"), "{plain}");

        let colored = format_escrow_line(&escrow, true);
        assert!(colored.contains('\x1b'), "TTY mode uses ANSI styling");

        escrow.burn_rate_microdollars_per_min = 0;
        let no_burn = format_escrow_line(&escrow, false);
        assert!(
            !no_burn.contains("burn "),
            "burn rate must be omitted when 0: {no_burn}"
        );
    }

    #[test]
    fn diff_preview_and_action_hints_render_cleanly() {
        let diff = ExecutionDiffResponse {
            execution_id: "01HV0VZTBP7TX5DQ1V0G7WB3SK".to_owned(),
            available: true,
            unavailable_reason: None,
            base_commit: Some("aaaa1111bbbb2222".to_owned()),
            head_commit: Some("cccc3333dddd4444".to_owned()),
            parked_ref: None,
            changed_files: vec!["src/lib.rs".to_owned()],
            diff: "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1 +1,2 @@\n pub fn a() {}\n+pub fn b() {}\n"
                .to_owned(),
            truncated: false,
            total_bytes: Some(79),
        };
        let plain = format_diff_preview(&diff, 20, false);
        assert!(!plain.contains('\x1b'));
        assert!(plain.contains("candidate diff aaaa1111bb..cccc3333dd (1 file(s))"));
        assert!(plain.contains("+pub fn b() {}"));

        let ansi = format_diff_preview(&diff, 20, true);
        assert!(ansi.contains(GREEN));
        assert!(ansi.contains(CYAN));

        let gate = format_gate_action_hint(
            "01HV0VZTBP7TX5DQ1V0G7WB3SK",
            &GraphPendingApproval {
                assignment_id: "01HV0VZTBP7TX5DQ1V0G7WB3SM".to_owned(),
                stage_name: "deploy".to_owned(),
                reason: Some("review diff before deploy".to_owned()),
            },
            false,
        );
        assert!(
            gate.contains("kata approve 01HV0VZTBP7TX5DQ1V0G7WB3SK 01HV0VZTBP7TX5DQ1V0G7WB3SM")
        );
        assert!(gate.contains("kata reject 01HV0VZTBP7TX5DQ1V0G7WB3SK 01HV0VZTBP7TX5DQ1V0G7WB3SM"));

        let hints = format_post_completion_hints(
            "01HV0VZTBP7TX5DQ1V0G7WB3SK",
            &GraphWorkspaceActions {
                has_candidate: true,
                can_promote: true,
                can_park: true,
                parked: false,
                parked_ref: None,
                promotion_status: "clean".to_owned(),
                promotion_blockers: Vec::new(),
                parking_status: "ready".to_owned(),
                parking_blockers: Vec::new(),
            },
            false,
        );
        assert!(
            hints
                .iter()
                .any(|l| l.contains("kata promote 01HV0VZTBP7TX5DQ1V0G7WB3SK"))
        );
        assert!(
            hints
                .iter()
                .any(|l| l.contains("kata park 01HV0VZTBP7TX5DQ1V0G7WB3SK"))
        );
    }

    #[tokio::test]
    async fn live_cockpit_watch_streams_sse_logs_tool_calls_escrow_and_diff_from_local_server() {
        const EXEC: &str = "01HV0VZTBP7TX5DQ1V0G7WB3SK";
        const ASSIGN: &str = "01HV0VZTBP7TX5DQ1V0G7WB3SM";
        let poll_count = Arc::new(AtomicUsize::new(0));
        let poll_for_observe = Arc::clone(&poll_count);
        let poll_for_graph = Arc::clone(&poll_count);

        let app = Router::new()
            .route(
                "/api/v1/executions/{id}",
                get(move || {
                    let c = poll_for_observe.fetch_add(1, Ordering::SeqCst);
                    async move {
                        let status = if c >= 2 { "completed" } else { "running" };
                        let outputs = if c >= 2 {
                            json!({ "implement": { "exit_code": 0, "content": "done" } })
                        } else {
                            json!(null)
                        };
                        axum::Json(json!({
                            "id": EXEC,
                            "workflow_name": "cockpit-demo",
                            "status": status,
                            "submitted_at_ms": 1_000,
                            "started_at_ms": 1_100,
                            "finished_at_ms": if c >= 2 { json!(31_100) } else { json!(null) },
                            "worker_id": "w1",
                            "outputs": outputs,
                            "error": null,
                            "running_cost_micro_usd": 60_000
                        }))
                    }
                }),
            )
            .route(
                "/api/v1/executions/{id}/graph",
                get(move || {
                    let c = poll_for_graph.load(Ordering::SeqCst);
                    async move {
                        let pending = if c < 2 {
                            json!([{
                                "assignment_id": ASSIGN,
                                "stage_name": "deploy",
                                "reason": "confirm diff"
                            }])
                        } else {
                            json!([])
                        };
                        axum::Json(json!({
                            "execution_id": EXEC,
                            "workflow_name": "cockpit-demo",
                            "status": if c >= 2 { "completed" } else { "running" },
                            "paused": false,
                            "submitted_at_ms": 1_000,
                            "elapsed_ms": 30_000,
                            "running_cost_micro_usd": 60_000,
                            "is_cyclic": false,
                            "nodes": [],
                            "edges": [],
                            "loops": [],
                            "pending_approvals": pending,
                            "workspace": {
                                "has_candidate": true,
                                "can_promote": true,
                                "can_park": true,
                                "parked": false,
                                "promotion_status": "clean",
                                "promotion_blockers": [],
                                "parking_status": "ready",
                                "parking_blockers": []
                            },
                            "stats": {
                                "total_stages": 1,
                                "active_stages": 0,
                                "completed_stages": 1,
                                "failed_stages": 0,
                                "workers_alive": 1,
                                "slots_total": 2,
                                "active_assignments": 0
                            }
                        }))
                    }
                }),
            )
            .route(
                "/api/v1/executions/{id}/timeline",
                get(|| async {
                    axum::Json(json!({
                        "execution_id": EXEC,
                        "workflow_name": "cockpit-demo",
                        "status": "running",
                        "elapsed_ms": 30_000,
                        "escrow": {
                            "execution_id": EXEC,
                            "elapsed_ms": 30_000,
                            "ceiling_microdollars": 500_000,
                            "reserved_microdollars": 100_000,
                            "settled_microdollars": 60_000,
                            "remaining_microdollars": 340_000,
                            "burn_rate_microdollars_per_min": 120_000,
                            "active_slices": 1,
                            "frozen": false,
                            "scopes": [],
                            "slices": []
                        },
                        "events": [
                            {
                                "at_ms": 2_000,
                                "kind": "model_call",
                                "stage": "implement",
                                "model": "claude-sonnet-4-6",
                                "status": "completed"
                            },
                            {
                                "at_ms": 2_100,
                                "kind": "tool_call",
                                "stage": "implement",
                                "tool_call_id": "toolu_99"
                            },
                            {
                                "at_ms": 2_200,
                                "kind": "tool_result",
                                "stage": "implement",
                                "tool_call_id": "toolu_99",
                                "status": "completed"
                            }
                        ],
                        "stage_logs": []
                    }))
                }),
            )
            .route(
                "/api/v1/executions/{id}/diff",
                get(|| async {
                    axum::Json(json!({
                        "execution_id": EXEC,
                        "available": true,
                        "base_commit": "1111111111aa",
                        "head_commit": "2222222222bb",
                        "changed_files": ["src/main.rs"],
                        "diff": "--- a/src/main.rs\n+++ b/src/main.rs\n@@ -1 +1,2 @@\n fn main() {}\n+fn cockpit() {}\n",
                        "truncated": false,
                        "total_bytes": 78
                    }))
                }),
            )
            .route(
                "/api/v1/events",
                get(|| async {
                    let frames: Vec<Result<Event, Infallible>> = vec![
                        Ok(Event::default().event("progress").data(
                            json!({
                                "execution_id": EXEC,
                                "assignment_id": ASSIGN,
                                "stage_name": "implement",
                                "byte_offset": 64,
                                "preview": "running cargo check...",
                                "dropped": 0,
                                "at_ms": 1_500
                            })
                            .to_string(),
                        )),
                        Ok(Event::default().id("1").event("ledger").data(
                            json!({
                                "execution_id": EXEC,
                                "assignment_id": ASSIGN,
                                "stage_name": "implement",
                                "new_status": { "kind": "completed", "worker_id": "w1" },
                                "output": null
                            })
                            .to_string(),
                        )),
                    ];
                    Sse::new(stream::iter(frames))
                }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = KataClient::new(format!("http://{addr}")).unwrap();

        // 1. Human non-TTY watch captures full live cockpit without ANSI escapes.
        let mut buf = Vec::new();
        let rec = watch_execution_cockpit_to(&client, EXEC, OutputFormat::Human, false, &mut buf)
            .await
            .expect("watch succeeds");
        assert_eq!(
            rec.status,
            kata_types::execution::ExecutionStatus::Completed
        );
        let rendered = String::from_utf8(buf).unwrap();
        assert!(
            !rendered.contains('\x1b'),
            "plain mode must omit ANSI: {rendered}"
        );
        assert!(rendered.contains("kata cockpit"), "{rendered}");
        assert!(rendered.contains("running cargo check..."), "{rendered}");
        assert!(
            rendered.contains("[model:implement] claude-sonnet-4-6 -> completed"),
            "{rendered}"
        );
        assert!(
            rendered.contains("[tool:implement] call toolu_99"),
            "{rendered}"
        );
        assert!(
            rendered.contains("[tool:implement] result toolu_99 -> completed"),
            "{rendered}"
        );
        assert!(rendered.contains("spent $0.0600 / $0.5000"), "{rendered}");
        assert!(rendered.contains("burn $0.1200/min"), "{rendered}");
        assert!(rendered.contains("+fn cockpit() {}"), "{rendered}");
        assert!(
            rendered.contains(&format!("kata approve {EXEC} {ASSIGN}")),
            "{rendered}"
        );
        assert!(
            rendered.contains(&format!("kata promote {EXEC}")),
            "{rendered}"
        );

        // 2. JSON mode emits zero cockpit output to the buffer.
        let mut json_buf = Vec::new();
        let rec_json =
            watch_execution_cockpit_to(&client, EXEC, OutputFormat::Json, true, &mut json_buf)
                .await
                .expect("json watch succeeds");
        assert_eq!(
            rec_json.status,
            kata_types::execution::ExecutionStatus::Completed
        );
        assert!(
            json_buf.is_empty(),
            "--format json must emit zero cockpit lines: {:?}",
            String::from_utf8_lossy(&json_buf)
        );

        srv.abort();
    }
}
