//! `kata eval <workflow.star> --matrix <variants.json> [--wait] [--json]`.
//!
//! Parses a bounded JSON array of named variant input maps, submits one
//! execution per variant via `KataClient`, optionally waits until every variant
//! reaches a terminal status, queries `GET /api/v1/executions/compare`, and
//! renders a side-by-side comparison table (or structured JSON).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use kata_client::KataClient;
use kata_client::types::{
    ExecutionComparisonItem, ExecutionComparisonResponse, MAX_COMPARE_EXECUTIONS,
    MIN_COMPARE_EXECUTIONS,
};
use kata_program::bundle::pack_source_bundle_from_file;
use kata_types::bundle::SourceBundle;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::{OutputFormat, format_micro_usd, resolve_workflow_path, roots_with_file_parent};

/// One named variant entry in `--matrix <variants.json>`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EvalMatrixVariant {
    pub name: String,
    #[serde(default)]
    pub inputs: Map<String, Value>,
}

/// One submitted variant mapped to its execution ULID.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct SubmittedVariant {
    pub name: String,
    pub execution_id: String,
    pub inputs: Map<String, Value>,
}

/// Combined structured output of `kata eval`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct EvalRunReport {
    pub workflow: String,
    pub waited: bool,
    pub variants: Vec<SubmittedVariant>,
    pub comparison: ExecutionComparisonResponse,
}

/// Parse and validate a bounded JSON variant matrix (`2..=16` unique named entries).
pub(crate) fn parse_matrix_json(raw: &str) -> Result<Vec<EvalMatrixVariant>> {
    let variants: Vec<EvalMatrixVariant> =
        serde_json::from_str(raw).context("matrix file must be a JSON array of variant objects")?;
    if variants.len() < MIN_COMPARE_EXECUTIONS || variants.len() > MAX_COMPARE_EXECUTIONS {
        bail!(
            "eval matrix requires between {MIN_COMPARE_EXECUTIONS} and {MAX_COMPARE_EXECUTIONS} \
             variants (got {})",
            variants.len()
        );
    }
    let mut seen = BTreeSet::new();
    for variant in &variants {
        let trimmed = variant.name.trim();
        if trimmed.is_empty() {
            bail!("eval matrix variant name must be non-empty");
        }
        if !seen.insert(trimmed.to_owned()) {
            bail!("eval matrix contains duplicate variant name {trimmed:?}");
        }
    }
    Ok(variants)
}

fn load_eval_bundle(workflow: &str) -> Result<SourceBundle> {
    let candidate = Path::new(workflow);
    if candidate
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
        && candidate.is_file()
    {
        let bytes =
            std::fs::read(candidate).with_context(|| format!("read {}", candidate.display()))?;
        return SourceBundle::from_json_bytes(&bytes).map_err(|e| anyhow::anyhow!("{e}"));
    }
    let (resolved, roots) = resolve_workflow_path(workflow)?;
    let roots = if roots.is_empty() {
        roots_with_file_parent(&resolved)
    } else {
        roots
    };
    pack_source_bundle_from_file(&resolved, &roots, None).map_err(|e| anyhow::anyhow!("{e}"))
}

/// Execute an A/B eval matrix against `client` and return the structured report.
pub(crate) async fn execute_eval_matrix(
    client: &KataClient,
    workflow: &str,
    bundle: &SourceBundle,
    variants: &[EvalMatrixVariant],
    wait: bool,
    poll_interval: Duration,
) -> Result<EvalRunReport> {
    let mut submitted = Vec::with_capacity(variants.len());
    for variant in variants {
        let exec = client
            .run_source_bundle_with_params(bundle, &[], &variant.inputs, None)
            .await
            .with_context(|| format!("submit eval variant {:?}", variant.name))?;
        submitted.push(SubmittedVariant {
            name: variant.name.clone(),
            execution_id: exec.id().to_owned(),
            inputs: variant.inputs.clone(),
        });
    }

    if wait {
        let mut pending: BTreeSet<String> = submitted
            .iter()
            .map(|entry| entry.execution_id.clone())
            .collect();
        while !pending.is_empty() {
            let mut finished_now = Vec::new();
            for exec_id in &pending {
                let rec = client
                    .observe(exec_id)
                    .await
                    .with_context(|| format!("poll eval execution {exec_id}"))?;
                if rec.is_terminal() {
                    finished_now.push(exec_id.clone());
                }
            }
            for exec_id in finished_now {
                pending.remove(&exec_id);
            }
            if !pending.is_empty() {
                tokio::time::sleep(poll_interval).await;
            }
        }
    }

    let ids: Vec<&str> = submitted
        .iter()
        .map(|entry| entry.execution_id.as_str())
        .collect();
    let comparison = client
        .compare_executions(&ids)
        .await
        .context("compare eval executions")?;

    Ok(EvalRunReport {
        workflow: workflow.to_owned(),
        waited: wait,
        variants: submitted,
        comparison,
    })
}

fn format_duration_ms(duration_ms: Option<u64>) -> String {
    match duration_ms {
        Some(ms) if ms < 1_000 => format!("{ms}ms"),
        Some(ms) => format!("{}.{:02}s", ms / 1_000, (ms % 1_000) / 10),
        None => "-".to_owned(),
    }
}

/// Render a human-readable side-by-side A/B evaluation comparison table.
pub(crate) fn render_eval_table(report: &EvalRunReport) -> String {
    let names_by_id: BTreeMap<&str, &str> = report
        .variants
        .iter()
        .map(|v| (v.execution_id.as_str(), v.name.as_str()))
        .collect();

    let mut out = String::new();
    let _ = writeln!(
        out,
        "{:<16} {:<28} {:<10} {:<10} {:<10} {:<12} {:<10}",
        "VARIANT", "EXECUTION_ID", "STATUS", "DURATION", "STAGES", "COST_USD", "TOKENS"
    );
    for item in &report.comparison.executions {
        let variant_name = names_by_id
            .get(item.execution_id.as_str())
            .copied()
            .unwrap_or("-");
        let stages = format!("{}/{}", item.completed_stages, item.stage_count);
        let cost = effective_cost(item);
        let _ = writeln!(
            out,
            "{:<16} {:<28} {:<10} {:<10} {:<10} {:<12} {:<10}",
            variant_name,
            item.execution_id,
            item.status.as_tag(),
            format_duration_ms(item.duration_ms),
            stages,
            format_micro_usd(cost),
            item.total_tokens,
        );
    }

    let delta = &report.comparison.delta;
    let label_for = |id: Option<&str>| -> String {
        id.map_or_else(
            || "-".to_owned(),
            |exec_id| {
                names_by_id
                    .get(exec_id)
                    .map_or_else(|| exec_id.to_owned(), |name| format!("{name} ({exec_id})"))
            },
        )
    };
    let _ = writeln!(
        out,
        "\ndelta: all_same_status={} fastest={} lowest_cost={} duration_spread={} cost_spread={} token_spread={}",
        delta.all_same_status,
        label_for(delta.fastest_execution_id.as_deref()),
        label_for(delta.lowest_cost_execution_id.as_deref()),
        format_duration_ms(delta.duration_spread_ms),
        format_micro_usd(delta.cost_spread_micro_usd),
        delta.token_spread,
    );
    if !delta.differing_output_stages.is_empty() {
        let _ = writeln!(
            out,
            "differing_output_stages: {}",
            delta.differing_output_stages.join(", ")
        );
    }
    out
}

fn effective_cost(item: &ExecutionComparisonItem) -> u64 {
    item.cost_micro_usd.max(item.gateway_settled_micro_usd)
}

/// Maximum `--matrix` JSON file size read by `kata eval` (1 MiB).
const MAX_EVAL_MATRIX_BYTES: u64 = 1_048_576;

/// Entrypoint for `kata eval <workflow.star> --matrix <variants.json> [--wait] [--json]`.
pub(crate) async fn run_eval_cmd(
    client: &KataClient,
    workflow: String,
    matrix_path: &Path,
    wait: bool,
    json_flag: bool,
    format: OutputFormat,
) -> Result<()> {
    let meta = std::fs::metadata(matrix_path)
        .with_context(|| format!("stat eval matrix {}", matrix_path.display()))?;
    if meta.len() > MAX_EVAL_MATRIX_BYTES {
        bail!(
            "eval matrix {} is {} bytes, exceeding maximum of {} bytes",
            matrix_path.display(),
            meta.len(),
            MAX_EVAL_MATRIX_BYTES
        );
    }
    let raw = std::fs::read_to_string(matrix_path)
        .with_context(|| format!("read eval matrix {}", matrix_path.display()))?;
    let variants = parse_matrix_json(&raw)?;
    let bundle = load_eval_bundle(&workflow)?;
    let report = execute_eval_matrix(
        client,
        &workflow,
        &bundle,
        &variants,
        wait,
        Duration::from_millis(250),
    )
    .await?;

    if json_flag || matches!(format, OutputFormat::Json) {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print!("{}", render_eval_table(&report));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use axum::extract::{Path as AxumPath, Query, State};
    use axum::http::StatusCode;
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use serde_json::json;

    use super::*;

    #[test]
    fn parse_matrix_json_validates_bounds_and_uniqueness() {
        let valid = r#"[
            {"name": "sonnet", "inputs": {"model": "claude-sonnet-4-6"}},
            {"name": "opus", "inputs": {"model": "claude-opus-4-6"}}
        ]"#;
        let parsed = parse_matrix_json(valid).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].name, "sonnet");
        assert_eq!(parsed[1].inputs["model"], "claude-opus-4-6");

        // Fewer than 2 variants refused.
        assert!(parse_matrix_json(r#"[{"name": "only", "inputs": {}}]"#).is_err());

        // Duplicate variant names refused.
        assert!(
            parse_matrix_json(r#"[{"name": "dup", "inputs": {}}, {"name": "dup", "inputs": {}}]"#)
                .is_err()
        );

        // Blank name refused.
        assert!(
            parse_matrix_json(r#"[{"name": "  ", "inputs": {}}, {"name": "ok", "inputs": {}}]"#)
                .is_err()
        );

        // More than 16 variants refused.
        let too_many: Vec<_> = (0..17)
            .map(|i| json!({"name": format!("v{i}"), "inputs": {}}))
            .collect();
        assert!(parse_matrix_json(&serde_json::to_string(&too_many).unwrap()).is_err());

        // Unknown key refused (deny_unknown_fields).
        assert!(
            parse_matrix_json(r#"[{"name": "a", "params": {}}, {"name": "b", "inputs": {}}]"#)
                .is_err()
        );
    }

    #[tokio::test]
    async fn execute_eval_matrix_submits_waits_and_compares_end_to_end() {
        #[derive(Default)]
        struct MockState {
            submitted_params: Mutex<Vec<Value>>,
            exec_ids: Vec<String>,
            counter: AtomicUsize,
            polls: AtomicUsize,
        }

        let exec_a = ulid::Ulid::new().to_string();
        let exec_b = ulid::Ulid::new().to_string();
        let state = Arc::new(MockState {
            submitted_params: Mutex::new(Vec::new()),
            exec_ids: vec![exec_a.clone(), exec_b.clone()],
            counter: AtomicUsize::new(0),
            polls: AtomicUsize::new(0),
        });

        let app = Router::new()
            .route(
                "/api/v1/executions",
                post(
                    |State(st): State<Arc<MockState>>, Json(body): Json<Value>| async move {
                        st.submitted_params
                            .lock()
                            .unwrap()
                            .push(body.get("params").cloned().unwrap_or(Value::Null));
                        let idx = st.counter.fetch_add(1, Ordering::SeqCst);
                        let id = st.exec_ids[idx].clone();
                        (StatusCode::ACCEPTED, Json(json!({ "id": id, "status": "pending" })))
                    },
                ),
            )
            .route(
                "/api/v1/executions/{id}",
                get(
                    |State(st): State<Arc<MockState>>, AxumPath(id): AxumPath<String>| async move {
                        let poll = st.polls.fetch_add(1, Ordering::SeqCst);
                        let status = if poll < 1 { "running" } else { "completed" };
                        Json(json!({
                            "id": id,
                            "workflow_name": "eval-wf",
                            "status": status,
                            "submitted_at_ms": 1000,
                            "started_at_ms": 1005,
                            "finished_at_ms": if status == "completed" { json!(2505) } else { Value::Null },
                            "worker_id": "w1",
                            "outputs": if status == "completed" { json!({"score": {"val": 1}}) } else { Value::Null },
                            "error": Value::Null,
                            "running_cost_micro_usd": 1200,
                            "warnings": []
                        }))
                    },
                ),
            )
            .route(
                "/api/v1/executions/compare",
                get(
                    |Query(q): Query<BTreeMap<String, String>>| async move {
                        let ids: Vec<&str> = q
                            .get("ids")
                            .map(|s| s.split(',').collect())
                            .unwrap_or_default();
                        assert_eq!(ids.len(), 2);
                        Json(json!({
                            "executions": [
                                {
                                    "execution_id": ids[0],
                                    "workflow_name": "eval-wf",
                                    "status": "completed",
                                    "submitted_at_ms": 1000,
                                    "started_at_ms": 1000,
                                    "finished_at_ms": 2200,
                                    "duration_ms": 1200,
                                    "stage_count": 1,
                                    "completed_stages": 1,
                                    "failed_stages": 0,
                                    "cost_micro_usd": 1500,
                                    "gateway_settled_micro_usd": 1500,
                                    "total_input_tokens": 200,
                                    "total_output_tokens": 100,
                                    "total_cache_read_tokens": 0,
                                    "total_cache_write_tokens": 0,
                                    "total_tokens": 300,
                                    "steering_count": 0,
                                    "outputs": {"answer": {"score": 9}},
                                    "stages": []
                                },
                                {
                                    "execution_id": ids[1],
                                    "workflow_name": "eval-wf",
                                    "status": "completed",
                                    "submitted_at_ms": 1000,
                                    "started_at_ms": 1000,
                                    "finished_at_ms": 3400,
                                    "duration_ms": 2400,
                                    "stage_count": 1,
                                    "completed_stages": 1,
                                    "failed_stages": 0,
                                    "cost_micro_usd": 4500,
                                    "gateway_settled_micro_usd": 4500,
                                    "total_input_tokens": 400,
                                    "total_output_tokens": 200,
                                    "total_cache_read_tokens": 0,
                                    "total_cache_write_tokens": 0,
                                    "total_tokens": 600,
                                    "steering_count": 0,
                                    "outputs": {"answer": {"score": 10}},
                                    "stages": []
                                }
                            ],
                            "delta": {
                                "baseline_execution_id": ids[0],
                                "fastest_execution_id": ids[0],
                                "slowest_execution_id": ids[1],
                                "duration_spread_ms": 1200,
                                "lowest_cost_execution_id": ids[0],
                                "highest_cost_execution_id": ids[1],
                                "cost_spread_micro_usd": 3000,
                                "token_spread": 300,
                                "all_same_status": true,
                                "differing_output_stages": ["answer"],
                                "output_diffs": []
                            }
                        }))
                    },
                ),
            )
            .with_state(Arc::clone(&state));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = KataClient::new(format!("http://{addr}")).unwrap();
        let bundle = SourceBundle::new(
            "eval.star".to_owned(),
            BTreeMap::from([(
                "eval.star".to_owned(),
                "s = stage(id = \"s\", agent = \"shell\", run = \"echo ok\")\nworkflow(\"eval-wf\", root = [s])\n".to_owned(),
            )]),
            BTreeMap::new(),
            None,
        )
        .unwrap();
        let variants = parse_matrix_json(
            r#"[
                {"name": "fast", "inputs": {"tier": "fast"}},
                {"name": "deep", "inputs": {"tier": "deep"}}
            ]"#,
        )
        .unwrap();

        let report = execute_eval_matrix(
            &client,
            "eval.star",
            &bundle,
            &variants,
            true,
            Duration::from_millis(10),
        )
        .await
        .unwrap();

        assert_eq!(report.variants.len(), 2);
        assert_eq!(report.variants[0].execution_id, exec_a);
        assert_eq!(report.variants[1].execution_id, exec_b);
        assert_eq!(
            *state.submitted_params.lock().unwrap(),
            vec![json!({"tier": "fast"}), json!({"tier": "deep"})]
        );
        assert_eq!(
            report.comparison.delta.fastest_execution_id.as_deref(),
            Some(exec_a.as_str())
        );

        let table = render_eval_table(&report);
        assert!(table.contains("fast"), "{table}");
        assert!(table.contains("deep"), "{table}");
        assert!(table.contains("differing_output_stages: answer"), "{table}");

        srv.abort();
    }
}
