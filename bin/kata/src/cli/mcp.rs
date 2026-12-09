//! Thin, zero-runtime-dependency stdio JSON-RPC 2.0 MCP server for `kata mcp`.
//!
//! Speaks line-delimited JSON-RPC 2.0 on stdin/stdout (stdout is protocol-only;
//! diagnostics go to stderr) and handles up to `MAX_IN_FLIGHT_REQUESTS` (64)
//! requests concurrently so blocking `wait` calls never starve concurrent
//! `observe`/`cluster_status`/`pause`/`cancel` calls. Enforces the ADR 0004
//! SUBMITTER-only capability ceiling (`Author`, `Check`, `Run`, `Observe`,
//! `List`, `Wait`, `Pause`, `Resume`, `Cancel`, `StageOutput`, `CandidateDiff`,
//! `ClusterStatus` — OPERATOR-scoped human-gate mutations, `promote`,
//! `discharge_stop`, and `forge_reconcile` are absent from `tools/list` and
//! refused on `tools/call`).

use std::future::Future;
use std::path::Path;
use std::sync::Arc;

use anyhow::Result;
use kata_client::{KataClient, KataClientError};
use kata_op_contract::requests::{AuthorRequest, CheckRequest, RunRequest};
use kata_op_contract::responses::{AuthorResponse, CheckDiagnostic, CheckResponse};
use kata_op_contract::{OpEnvelope, OpError, Operation, descriptors};
use kata_program::dsl_catalog::{dsl_catalog, dsl_summary_markdown, dsl_symbol_json};
use kata_program::library::WorkflowLibrary;
use kata_program::preflight::build_workflow_compiled_artifact_from_file_with_facts;
use kata_types::identity::ApiScope;
use serde_json::{Value, json};
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::sync::{Mutex, Semaphore, mpsc};
use tokio::task::{JoinError, JoinSet};

/// Compact token-efficient Markdown summary of the Starlark DSL (~1.5k tokens).
pub const DSL_SUMMARY_RESOURCE_URI: &str = "kata://dsl/summary";
/// Resource URI prefix for on-demand per-builtin DSL documentation (`kata://dsl/symbol/<name>`).
pub const DSL_SYMBOL_RESOURCE_PREFIX: &str = "kata://dsl/symbol/";
/// Resource template URI advertised via `resources/templates/list`.
pub const DSL_SYMBOL_RESOURCE_TEMPLATE: &str = "kata://dsl/symbol/{name}";
/// Stable MCP resource URI exposing the full machine-readable Starlark DSL catalog.
pub const DSL_CATALOG_RESOURCE_URI: &str = "kata://dsl/catalog";
const MCP_PROTOCOL_VERSION: &str = "2024-11-05";
/// Requests one stdio session handles at once; the stdin reader blocks beyond it.
const MAX_IN_FLIGHT_REQUESTS: usize = 64;

/// Required API scope per contract [`Operation`] (mirrors `kata_api::op_dispatch`).
const fn operation_required_scope(op: Operation) -> ApiScope {
    match op {
        Operation::Author
        | Operation::Check
        | Operation::Observe
        | Operation::List
        | Operation::Wait
        | Operation::StageOutput
        | Operation::CandidateDiff
        | Operation::ClusterStatus => ApiScope::Viewer,
        Operation::Run | Operation::Pause | Operation::Resume | Operation::Cancel => {
            ApiScope::Submitter
        }
        Operation::Approve
        | Operation::Reject
        | Operation::Promote
        | Operation::DischargeStop
        | Operation::ForgeReconcile => ApiScope::Operator,
    }
}

/// Whether the thin SUBMITTER-ceiling MCP surface permits `op`.
#[must_use]
pub const fn surface_permits(op: Operation) -> bool {
    scope_ceiling::permits(op)
}

/// Type-witness SUBMITTER-ceiling: no dispatch arm can be reached without
/// passing [`SubmitterPermitted::check`].
mod scope_ceiling {
    use super::{ApiScope, OpError, Operation, operation_required_scope};

    pub const SURFACE_CEILING: ApiScope = ApiScope::Submitter;

    #[must_use]
    pub const fn permits(op: Operation) -> bool {
        SURFACE_CEILING.permits(operation_required_scope(op))
    }

    #[derive(Clone, Copy)]
    pub struct SubmitterPermitted(Operation);

    impl SubmitterPermitted {
        pub fn check(op: Operation) -> Result<Self, OpError> {
            if !permits(op) {
                let required = operation_required_scope(op);
                return Err(OpError::usage(format!(
                    "operation `{op}` requires {required:?} scope; the `kata mcp` agent \
                     surface is capped at Submitter scope and cannot drive human-gate \
                     mutations. Resolve gates from the operator CLI/API with an \
                     operator-scoped token."
                )));
            }
            Ok(Self(op))
        }

        pub const fn op(self) -> Operation {
            self.0
        }
    }
}

/// Binding for `kata-cli mcp`: either `--no-engine` (workstation-local `author`
/// and `check` only) or proxying remote operations to `kata-control`.
pub enum ThinMcpBinding {
    LocalOnly,
    Remote(Box<KataClient>),
}

impl ThinMcpBinding {
    pub async fn invoke(&self, op: Operation, arguments: Value) -> Result<Value, OpError> {
        let permitted = scope_ceiling::SubmitterPermitted::check(op)?;
        match self {
            Self::LocalOnly => invoke_local(permitted.op(), arguments),
            Self::Remote(client) => invoke_remote(client, permitted.op(), arguments).await,
        }
    }
}

/// Trim verbose multi-paragraph `schemars` descriptions down to their concise
/// first sentence and drop `$schema`/`title` boilerplate so `tools/list` stays
/// ultra-compact in agent context windows.
fn compact_input_schema(mut schema: Value) -> Value {
    if let Some(obj) = schema.as_object_mut() {
        obj.remove("$schema");
        obj.remove("title");
        obj.remove("description");
        if let Some(props) = obj.get_mut("properties").and_then(Value::as_object_mut) {
            for prop in props.values_mut() {
                if let Some(pobj) = prop.as_object_mut()
                    && let Some(desc) = pobj.get("description").and_then(Value::as_str)
                {
                    let first_para = desc.split("\n\n").next().unwrap_or(desc);
                    let one_line = first_para.split_whitespace().collect::<Vec<_>>().join(" ");
                    let trimmed = match one_line.find(". ") {
                        Some(idx) if idx < 160 => one_line[..=idx].to_owned(),
                        _ if one_line.len() > 160 => {
                            let mut end = 157;
                            while !one_line.is_char_boundary(end) {
                                end -= 1;
                            }
                            format!("{}...", &one_line[..end])
                        }
                        _ => one_line,
                    };
                    pobj.insert("description".to_owned(), Value::String(trimmed));
                }
            }
        }
    }
    schema
}

fn tools_list() -> Vec<Value> {
    descriptors()
        .into_iter()
        .filter(|d| scope_ceiling::permits(d.op))
        .map(|d| {
            json!({
                "name": d.name,
                "description": d.op.summary(),
                "inputSchema": compact_input_schema(d.request_schema),
            })
        })
        .collect()
}

fn operation_for_tool(name: &str) -> Option<Operation> {
    serde_json::from_value(Value::String(name.to_owned())).ok()
}

fn invoke_local(op: Operation, arguments: Value) -> Result<Value, OpError> {
    match op {
        Operation::Author => {
            let req: AuthorRequest = serde_json::from_value(arguments)
                .map_err(|e| OpError::usage(format!("invalid author request: {e}")))?;
            author_local(&req)
        }
        Operation::Check => {
            let req: CheckRequest = serde_json::from_value(arguments)
                .map_err(|e| OpError::usage(format!("invalid check request: {e}")))?;
            check_local(&req, None)
        }
        Operation::Run
        | Operation::Observe
        | Operation::List
        | Operation::Wait
        | Operation::Pause
        | Operation::Resume
        | Operation::StageOutput
        | Operation::CandidateDiff
        | Operation::ClusterStatus
        | Operation::Approve
        | Operation::Reject
        | Operation::Cancel
        | Operation::Promote
        | Operation::DischargeStop
        | Operation::ForgeReconcile => Err(OpError::network(format!(
            "operation `{op}` requires a connected kata-control deployment"
        ))),
    }
}

async fn invoke_remote(
    client: &KataClient,
    op: Operation,
    arguments: Value,
) -> Result<Value, OpError> {
    match op {
        Operation::Author => return invoke_local(op, arguments),
        Operation::Check => {
            let mut req: CheckRequest = serde_json::from_value(arguments.clone())
                .map_err(|e| OpError::usage(format!("invalid check request: {e}")))?;
            let reads_local = req.all
                || req.workflow.as_deref().is_some_and(|w| {
                    let p = Path::new(w);
                    p.is_file()
                        || w.contains(std::path::MAIN_SEPARATOR)
                        || p.extension()
                            .is_some_and(|e| e.eq_ignore_ascii_case("star"))
                });
            if reads_local {
                let facts = client.deployment_facts().await.ok();
                return check_local(&req, facts.as_ref());
            }
            if req.source_bundle.is_none()
                && let Some(workflow) = req
                    .workflow
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            {
                let lib = WorkflowLibrary::default_roots();
                let path = lib.resolve(workflow).map_err(|e| {
                    OpError::not_found(format!("workflow {workflow:?} not found: {e}"))
                })?;
                let bundle = pack_bundle_for_file(&path, &lib)?;
                req.source_bundle = Some(
                    serde_json::to_value(&bundle)
                        .map_err(|e| OpError::engine(format!("encode source_bundle: {e}")))?,
                );
                req.workflow = None;
                let val = serde_json::to_value(&req)
                    .map_err(|e| OpError::engine(format!("encode check request: {e}")))?;
                return proxy_op(client, op, val).await;
            }
        }
        Operation::Run => {
            let mut req: RunRequest = serde_json::from_value(arguments)
                .map_err(|e| OpError::usage(format!("invalid run request: {e}")))?;
            let has_workflow = req
                .workflow
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty());
            let has_inline = req
                .workflow_starlark
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty());
            if req.source_bundle.is_none() {
                if has_workflow && has_inline {
                    return Err(OpError::usage(
                        "`run` accepts exactly one workflow source: `workflow`, `workflow_starlark`, or `source_bundle`",
                    ));
                }
                let lib = WorkflowLibrary::default_roots();
                if let Some(workflow) = req
                    .workflow
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let path = Path::new(workflow);
                    let resolved = if path.is_file()
                        || workflow.contains(std::path::MAIN_SEPARATOR)
                        || path
                            .extension()
                            .is_some_and(|e| e.eq_ignore_ascii_case("star"))
                    {
                        if !path.is_file() {
                            return Err(OpError::not_found(format!(
                                "workflow file not found: {}",
                                path.display()
                            )));
                        }
                        path.to_path_buf()
                    } else {
                        lib.resolve(workflow).map_err(|e| {
                            OpError::not_found(format!("workflow {workflow:?} not found: {e}"))
                        })?
                    };
                    let bundle = pack_bundle_for_file(&resolved, &lib)?;
                    req.source_bundle = Some(
                        serde_json::to_value(&bundle)
                            .map_err(|e| OpError::engine(format!("encode source_bundle: {e}")))?,
                    );
                    req.workflow = None;
                    req.workflow_filename = None;
                } else if let Some(star_src) = req
                    .workflow_starlark
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                {
                    let entry = req
                        .workflow_filename
                        .as_deref()
                        .and_then(|raw| Path::new(raw).file_name())
                        .and_then(|name| name.to_str())
                        .filter(|name| kata_types::bundle::validate_bundle_path(name).is_ok())
                        .unwrap_or("inline.star");
                    let bundle = kata_program::bundle::pack_source_bundle_from_starlark(
                        entry,
                        star_src,
                        lib.roots(),
                        None,
                    )
                    .map_err(|e| OpError::usage(e.to_string()))?;
                    req.source_bundle = Some(
                        serde_json::to_value(&bundle)
                            .map_err(|e| OpError::engine(format!("encode source_bundle: {e}")))?,
                    );
                    req.workflow_starlark = None;
                    req.workflow_filename = None;
                }
            }
            let val = serde_json::to_value(&req)
                .map_err(|e| OpError::engine(format!("encode run request: {e}")))?;
            return proxy_op(client, op, val).await;
        }
        _ => {}
    }

    proxy_op(client, op, arguments).await
}

async fn proxy_op(client: &KataClient, op: Operation, arguments: Value) -> Result<Value, OpError> {
    let raw = client
        .invoke_op(op.as_str(), &arguments)
        .await
        .map_err(map_client_error)?;
    let envelope: OpEnvelope<Value> = serde_json::from_value(raw)
        .map_err(|e| OpError::engine(format!("decode remote op envelope: {e}")))?;
    if envelope.ok {
        Ok(envelope.data.unwrap_or(Value::Null))
    } else {
        Err(envelope
            .error
            .unwrap_or_else(|| OpError::engine("remote op returned error without payload")))
    }
}

fn pack_bundle_for_file(
    path: &Path,
    lib: &WorkflowLibrary,
) -> Result<kata_types::bundle::SourceBundle, OpError> {
    let mut roots = lib.roots().to_vec();
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && !roots.iter().any(|r| r == parent)
    {
        roots.insert(0, parent.to_path_buf());
    }
    kata_program::bundle::pack_source_bundle_from_file(path, &roots, None)
        .map_err(|e| OpError::usage(e.to_string()))
}

fn map_client_error(err: KataClientError) -> OpError {
    OpError::network(err.to_string())
}

fn author_local(req: &AuthorRequest) -> Result<Value, OpError> {
    if req.config.trim().is_empty() {
        return Err(OpError::usage("config path must be non-empty"));
    }
    let resp: AuthorResponse = super::init::author_for_contract(req)?;
    serde_json::to_value(resp).map_err(|e| OpError::engine(e.to_string()))
}

fn check_local(
    req: &CheckRequest,
    facts: Option<&kata_types::deployment_facts::DeploymentFacts>,
) -> Result<Value, OpError> {
    let lib = WorkflowLibrary::default_roots();
    let targets: Vec<std::path::PathBuf> = if req.all {
        lib.list_effective().into_iter().map(|e| e.path).collect()
    } else if let Some(wf) = req.workflow.as_deref() {
        let p = Path::new(wf);
        if p.is_file() {
            vec![p.to_path_buf()]
        } else {
            let resolved = lib
                .resolve(wf)
                .map_err(|e| OpError::not_found(format!("resolve workflow {wf:?}: {e}")))?;
            vec![resolved]
        }
    } else {
        return Err(OpError::usage(
            "check requires either `workflow` or `all = true`",
        ));
    };

    let mut error_count = 0usize;
    let mut warning_count = 0usize;
    let mut info_count = 0usize;
    let mut diagnostics = Vec::new();
    let mut deferred_node_facts = Vec::new();
    let mut last_name = if req.all {
        "all".to_owned()
    } else {
        req.workflow.clone().unwrap_or_default()
    };

    for path in &targets {
        let mut roots = lib.roots().to_vec();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
            && !roots.iter().any(|r| r == parent)
        {
            roots.insert(0, parent.to_path_buf());
        }
        match build_workflow_compiled_artifact_from_file_with_facts(path, &roots, facts) {
            Ok(artifact) => {
                if !req.all {
                    last_name = artifact.name;
                    deferred_node_facts = artifact.deferred_node_facts;
                }
                for d in &artifact.execution_program.verifier.diagnostics {
                    match d.severity {
                        kata_program::execution_program::VerifierSeverity::Error => {
                            error_count += 1;
                        }
                        kata_program::execution_program::VerifierSeverity::Warning => {
                            warning_count += 1;
                        }
                        kata_program::execution_program::VerifierSeverity::Info => {
                            info_count += 1;
                        }
                    }
                    diagnostics.push(CheckDiagnostic {
                        severity: d.severity.label().to_owned(),
                        code: Some(d.code.to_string()),
                        stage: d.stage.as_ref().map(|s| s.0.to_string()),
                        line: d.span.as_ref().map(|s| s.line),
                        message: d.message.clone(),
                        hint: None,
                    });
                }
            }
            Err(err) => {
                error_count += 1;
                diagnostics.push(CheckDiagnostic {
                    severity: "error".to_owned(),
                    code: Some("compile".to_owned()),
                    stage: None,
                    line: None,
                    message: format!("{}: {err}", path.display()),
                    hint: Some(
                        "Inspect builtin signatures via resource `kata://dsl/summary` or `kata://dsl/symbol/<name>`."
                            .to_owned(),
                    ),
                });
            }
        }
    }

    let passed = error_count == 0 && (!req.deny_warnings || warning_count == 0);
    let status = if error_count > 0 {
        "error"
    } else if warning_count > 0 {
        "warn"
    } else {
        "pass"
    }
    .to_owned();

    let resp = CheckResponse {
        name: last_name,
        passed,
        status,
        error_count,
        warning_count,
        info_count,
        diagnostics,
        deferred_node_facts,
        capsule_networks: Vec::new(),
    };
    serde_json::to_value(resp).map_err(|e| OpError::engine(e.to_string()))
}

/// Handle one JSON-RPC 2.0 message, returning `None` for notifications.
pub async fn handle_rpc_line(binding: &ThinMcpBinding, line: &str) -> Option<Value> {
    let parsed: Value = match serde_json::from_str(line) {
        Ok(v) => v,
        Err(err) => {
            return Some(json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": { "code": -32700, "message": format!("parse error: {err}") }
            }));
        }
    };
    let id = parsed.get("id").cloned();
    let method = parsed.get("method").and_then(Value::as_str).unwrap_or("");
    let params = parsed.get("params").cloned().unwrap_or_else(|| json!({}));

    // Notifications carry no `id` and expect no reply.
    let id = id?;

    let result = match method {
        "initialize" => Ok(json!({
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": {
                "tools": {},
                "resources": {}
            },
            "serverInfo": {
                "name": "kata",
                "version": env!("CARGO_PKG_VERSION"),
            }
        })),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({ "tools": tools_list() })),
        "tools/call" => {
            let name = params
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let arguments = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            match operation_for_tool(name) {
                None => Err((-32602, format!("unknown tool: {name}"))),
                Some(op) => {
                    let envelope = match binding.invoke(op, arguments).await {
                        Ok(val) => OpEnvelope::ok(op, val),
                        Err(err) => OpEnvelope::err(op, err),
                    };
                    let is_error = !envelope.ok;
                    let text = serde_json::to_string(&envelope).unwrap_or_else(|_| "{}".to_owned());
                    Ok(json!({
                        "content": [{ "type": "text", "text": text }],
                        "isError": is_error,
                    }))
                }
            }
        }
        "resources/list" => Ok(json!({
            "resources": [
                {
                    "uri": DSL_SUMMARY_RESOURCE_URI,
                    "name": "kata Starlark DSL summary (compact)",
                    "description": "Token-efficient Markdown cheat-sheet of all DSL builtins and enum domains (~1.5k tokens).",
                    "mimeType": "text/markdown",
                },
                {
                    "uri": DSL_CATALOG_RESOURCE_URI,
                    "name": "kata Starlark DSL catalog (full JSON)",
                    "description": "Complete machine-readable JSON catalog of every DSL builtin (~91 KB).",
                    "mimeType": "application/json",
                }
            ]
        })),
        "resources/templates/list" => Ok(json!({
            "resourceTemplates": [{
                "uriTemplate": DSL_SYMBOL_RESOURCE_TEMPLATE,
                "name": "kata Starlark DSL builtin lookup",
                "description": "Full param types, defaults, docs, and enum domains for a single DSL builtin (e.g. kata://dsl/symbol/stage).",
                "mimeType": "application/json",
            }]
        })),
        "resources/read" => {
            let uri = params
                .get("uri")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if uri == DSL_SUMMARY_RESOURCE_URI {
                Ok(json!({
                    "contents": [{
                        "uri": DSL_SUMMARY_RESOURCE_URI,
                        "mimeType": "text/markdown",
                        "text": dsl_summary_markdown(),
                    }]
                }))
            } else if uri == DSL_CATALOG_RESOURCE_URI {
                let text = serde_json::to_string_pretty(&dsl_catalog())
                    .unwrap_or_else(|_| "{}".to_owned());
                Ok(json!({
                    "contents": [{
                        "uri": DSL_CATALOG_RESOURCE_URI,
                        "mimeType": "application/json",
                        "text": text,
                    }]
                }))
            } else if let Some(symbol) = uri.strip_prefix(DSL_SYMBOL_RESOURCE_PREFIX) {
                match dsl_symbol_json(symbol) {
                    Some(val) => {
                        let text = serde_json::to_string(&val).unwrap_or_else(|_| "{}".to_owned());
                        Ok(json!({
                            "contents": [{
                                "uri": uri,
                                "mimeType": "application/json",
                                "text": text,
                            }]
                        }))
                    }
                    None => Err((-32602, format!("unknown DSL builtin symbol: {symbol}"))),
                }
            } else {
                Err((-32602, format!("unknown resource URI: {uri}")))
            }
        }
        other => Err((-32601, format!("method not found: {other}"))),
    };

    Some(match result {
        Ok(res) => json!({ "jsonrpc": "2.0", "id": id, "result": res }),
        Err((code, message)) => {
            json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
        }
    })
}

/// Serve line-delimited JSON-RPC 2.0 on stdin/stdout until stdin closes (EOF).
pub async fn serve_stdio(binding: ThinMcpBinding) -> Result<()> {
    let (tx, mut rx) = tokio::sync::mpsc::channel::<String>(MAX_IN_FLIGHT_REQUESTS);
    std::thread::spawn(move || {
        use std::io::BufRead as _;
        let stdin = std::io::stdin();
        for line in stdin.lock().lines() {
            match line {
                Ok(l) => {
                    if !l.trim().is_empty() && tx.blocking_send(l).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });

    serve_lines(Arc::new(binding), &mut rx, tokio::io::stdout()).await
}

async fn serve_lines<W: AsyncWrite + Unpin + Send + 'static>(
    binding: Arc<ThinMcpBinding>,
    rx: &mut mpsc::Receiver<String>,
    out: W,
) -> Result<()> {
    serve_lines_with_limit(binding, rx, out, MAX_IN_FLIGHT_REQUESTS).await
}

async fn serve_lines_with_limit<W: AsyncWrite + Unpin + Send + 'static>(
    binding: Arc<ThinMcpBinding>,
    rx: &mut mpsc::Receiver<String>,
    out: W,
    max_in_flight: usize,
) -> Result<()> {
    serve_lines_with_handler(rx, out, max_in_flight, move |line| {
        let binding = Arc::clone(&binding);
        async move { handle_rpc_line(&binding, &line).await }
    })
    .await
}

/// Dispatch every line to `handler` concurrently, at most `max_in_flight` at once,
/// so a parked `wait`/`run` never head-of-line blocks the calls behind it.
///
/// Completed requests are reaped while waiting for a permit or the next line, so a
/// stdout write error or a panicking request ends the session at once rather than
/// at stdin EOF. On EOF every request still in flight is drained before returning.
async fn serve_lines_with_handler<W, F, Fut>(
    rx: &mut mpsc::Receiver<String>,
    out: W,
    max_in_flight: usize,
    handler: F,
) -> Result<()>
where
    W: AsyncWrite + Unpin + Send + 'static,
    F: Fn(String) -> Fut,
    Fut: Future<Output = Option<Value>> + Send + 'static,
{
    let permits = Arc::new(Semaphore::new(max_in_flight.max(1)));
    let out = Arc::new(Mutex::new(out));
    let mut tasks: JoinSet<Result<()>> = JoinSet::new();

    loop {
        let permit = loop {
            tokio::select! {
                biased;
                Some(joined) = tasks.join_next(), if !tasks.is_empty() => check_task_result(joined)?,
                permit = Arc::clone(&permits).acquire_owned() => break permit?,
            }
        };
        let line = loop {
            tokio::select! {
                biased;
                Some(joined) = tasks.join_next(), if !tasks.is_empty() => check_task_result(joined)?,
                line = rx.recv() => break line,
            }
        };
        let Some(line) = line else {
            drop(permit);
            break;
        };

        let reply = handler(line);
        let out = Arc::clone(&out);
        tasks.spawn(async move {
            let _permit = permit;
            if let Some(reply) = reply.await {
                write_rpc_reply(&out, &reply).await?;
            }
            Ok(())
        });
    }

    while let Some(joined) = tasks.join_next().await {
        check_task_result(joined)?;
    }
    Ok(())
}

fn check_task_result(joined: Result<Result<()>, JoinError>) -> Result<()> {
    joined.map_err(|err| anyhow::anyhow!("MCP request task failed: {err}"))?
}

/// Write one reply as a single newline-terminated frame. The frame is encoded before
/// the lock is taken and written whole under it, so concurrent replies never interleave.
async fn write_rpc_reply<W: AsyncWrite + Unpin>(out: &Mutex<W>, reply: &Value) -> Result<()> {
    let mut bytes = serde_json::to_vec(reply)?;
    bytes.push(b'\n');
    let mut out = out.lock().await;
    out.write_all(&bytes).await?;
    out.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn thin_mcp_enforces_operate_ceiling_and_serves_dsl_catalog() {
        let binding = ThinMcpBinding::LocalOnly;

        let list_reply = handle_rpc_line(
            &binding,
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
        )
        .await
        .unwrap();
        let names: Vec<&str> = list_reply["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        assert!(names.contains(&"check"));
        assert!(names.contains(&"run"));
        assert!(names.contains(&"observe"));
        assert!(names.contains(&"wait"));
        assert!(names.contains(&"pause"));
        assert!(names.contains(&"resume"));
        assert!(names.contains(&"cancel"));
        assert!(names.contains(&"stage_output"));
        assert!(names.contains(&"candidate_diff"));
        assert!(names.contains(&"cluster_status"));
        assert!(!names.contains(&"approve"));
        assert!(!names.contains(&"reject"));
        assert!(!names.contains(&"promote"));
        assert!(!names.contains(&"discharge_stop"));
        assert!(!names.contains(&"forge_reconcile"));

        // Token-efficiency guard: compacted tools/list must stay compact (< 10 KiB).
        let tools_json = serde_json::to_string(&list_reply["result"]["tools"]).unwrap();
        assert!(
            tools_json.len() < 10_240,
            "tools/list payload regressed to {} bytes (budget < 10240)",
            tools_json.len()
        );

        let approve_reply = handle_rpc_line(
            &binding,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"approve","arguments":{"execution_id":"x"}}}"#,
        )
        .await
        .unwrap();
        assert_eq!(approve_reply["result"]["isError"], true);
        let text = approve_reply["result"]["content"][0]["text"]
            .as_str()
            .unwrap();
        assert!(
            text.contains("capped at Submitter scope"),
            "expected ceiling error: {text}"
        );

        // Compact DSL summary resource must be < 10 KiB (vs ~91 KiB full catalog).
        let summary_reply = handle_rpc_line(
            &binding,
            r#"{"jsonrpc":"2.0","id":3,"method":"resources/read","params":{"uri":"kata://dsl/summary"}}"#,
        )
        .await
        .unwrap();
        let summary_text = summary_reply["result"]["contents"][0]["text"]
            .as_str()
            .unwrap();
        assert!(summary_text.contains("`stage("));
        assert!(
            summary_text.len() < 10_240,
            "kata://dsl/summary regressed to {} bytes (budget < 10240)",
            summary_text.len()
        );

        // Per-symbol lookup resource.
        let sym_reply = handle_rpc_line(
            &binding,
            r#"{"jsonrpc":"2.0","id":4,"method":"resources/read","params":{"uri":"kata://dsl/symbol/stage"}}"#,
        )
        .await
        .unwrap();
        let sym_text = sym_reply["result"]["contents"][0]["text"].as_str().unwrap();
        assert!(sym_text.contains("\"name\":\"stage\""));
        assert!(sym_text.contains("enum_domains"));

        // Full catalog still works.
        let res_reply = handle_rpc_line(
            &binding,
            r#"{"jsonrpc":"2.0","id":5,"method":"resources/read","params":{"uri":"kata://dsl/catalog"}}"#,
        )
        .await
        .unwrap();
        let catalog_text = res_reply["result"]["contents"][0]["text"].as_str().unwrap();
        assert!(catalog_text.contains("stage"));
    }

    #[tokio::test]
    async fn check_local_returns_structured_diagnostics_on_starlark_error() {
        let dir = tempfile::tempdir().unwrap();
        let bad = dir.path().join("broken.star");
        std::fs::write(
            &bad,
            "workflow(\"broken\", stages=[stage(unknown_kwarg=1)])\n",
        )
        .unwrap();

        let binding = ThinMcpBinding::LocalOnly;
        let req = json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "check",
                "arguments": { "workflow": bad.display().to_string() }
            }
        });
        let reply = handle_rpc_line(&binding, &req.to_string()).await.unwrap();
        let text = reply["result"]["content"][0]["text"].as_str().unwrap();
        let env: Value = serde_json::from_str(text).unwrap();
        assert_eq!(env["ok"], true);
        assert_eq!(env["data"]["passed"], false);
        assert_eq!(env["data"]["error_count"], 1);
        let diags = env["data"]["diagnostics"].as_array().unwrap();
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0]["severity"], "error");
        assert!(
            diags[0]["message"]
                .as_str()
                .unwrap()
                .contains("broken.star"),
            "diagnostic should explain the compile failure: {diags:?}"
        );
    }

    // ── concurrent dispatch ──────────────────────────────────────────────────
    //
    // Every cell reads the replies off the far end of a pipe (an observer that shares no
    // code with the dispatcher) and synchronises on oneshot gates, never on sleeps.

    use std::collections::{BTreeSet, HashMap};
    use std::time::Duration;

    use tokio::io::{AsyncBufReadExt, BufReader, DuplexStream, Lines};
    use tokio::sync::oneshot;

    const PROMPT: Duration = Duration::from_secs(10);

    type Gates = Arc<std::sync::Mutex<HashMap<u64, oneshot::Receiver<()>>>>;

    fn request(id: u64, method: &str) -> String {
        json!({ "jsonrpc": "2.0", "id": id, "method": method }).to_string()
    }

    fn line_id(line: &str) -> Option<u64> {
        serde_json::from_str::<Value>(line)
            .ok()
            .and_then(|v| v.get("id").and_then(Value::as_u64))
    }

    /// A handler that parks every request whose id has a gate until the gate opens,
    /// then answers it through the real `handle_rpc_line` on the local binding.
    fn gated_handler(
        gates: Gates,
        started: Option<mpsc::UnboundedSender<u64>>,
    ) -> impl Fn(String) -> std::pin::Pin<Box<dyn Future<Output = Option<Value>> + Send>> {
        move |line: String| {
            let gate =
                line_id(&line).and_then(|id| gates.lock().unwrap().remove(&id).map(|g| (id, g)));
            let started = started.clone();
            Box::pin(async move {
                if let Some((id, gate)) = gate {
                    if let Some(started) = &started {
                        started.send(id).unwrap();
                    }
                    gate.await.expect("gate sender kept alive until released");
                }
                handle_rpc_line(&ThinMcpBinding::LocalOnly, &line).await
            })
        }
    }

    async fn next_reply(lines: &mut Lines<BufReader<DuplexStream>>) -> Value {
        let line = tokio::time::timeout(PROMPT, lines.next_line())
            .await
            .expect("reply arrives promptly")
            .expect("read stdout pipe")
            .expect("a reply line before EOF");
        let reply: Value = serde_json::from_str(&line).expect("each line is one whole JSON value");
        assert_eq!(reply["jsonrpc"], "2.0", "framed JSON-RPC reply: {line}");
        assert!(
            reply.get("id").is_some(),
            "a reply always carries an id: {line}"
        );
        reply
    }

    async fn expect_eof(lines: &mut Lines<BufReader<DuplexStream>>) {
        let tail = tokio::time::timeout(PROMPT, lines.next_line())
            .await
            .expect("EOF arrives promptly")
            .expect("read stdout pipe");
        assert_eq!(tail, None, "no line after the last reply");
    }

    /// Let every runnable task on this current-thread runtime run to its next park.
    async fn settle() {
        for _ in 0..64 {
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test]
    async fn parked_request_does_not_block_concurrent_requests_and_drains_on_eof() {
        let (release, gate) = oneshot::channel();
        let gates: Gates = Arc::new(std::sync::Mutex::new(HashMap::from([(1, gate)])));
        let (tx, mut rx) = mpsc::channel::<String>(MAX_IN_FLIGHT_REQUESTS);
        let (writer, reader) = tokio::io::duplex(64 * 1024);
        let mut lines = BufReader::new(reader).lines();
        let handler = gated_handler(gates, None);
        let mut serve = tokio::spawn(async move {
            serve_lines_with_handler(&mut rx, writer, MAX_IN_FLIGHT_REQUESTS, handler).await
        });

        tx.send(request(1, "ping")).await.unwrap();
        tx.send(json!({"jsonrpc":"2.0","method":"notifications/initialized"}).to_string())
            .await
            .unwrap();
        tx.send("{not-json".to_owned()).await.unwrap();
        tx.send(request(2, "ping")).await.unwrap();
        tx.send(request(3, "tools/list")).await.unwrap();

        let mut fast = Vec::new();
        for _ in 0..3 {
            fast.push(next_reply(&mut lines).await);
        }
        let ids: BTreeSet<String> = fast.iter().map(|r| r["id"].to_string()).collect();
        assert_eq!(
            ids,
            BTreeSet::from(["null".to_owned(), "2".to_owned(), "3".to_owned()]),
            "the parse error, id 2 and id 3 overtake the parked id 1: {fast:?}"
        );
        let parse_error = fast.iter().find(|r| r["id"].is_null()).unwrap();
        assert_eq!(parse_error["error"]["code"], -32700);
        assert!(fast.iter().any(|r| r["result"]["tools"].is_array()));

        // stdin EOF while id 1 is still parked: the session must stay up to answer it.
        drop(tx);
        settle().await;
        assert!(
            !serve.is_finished(),
            "EOF must not abandon the parked request"
        );

        release.send(()).unwrap();
        let parked = next_reply(&mut lines).await;
        assert_eq!(parked["id"], 1);
        assert_eq!(parked["result"], json!({}));
        expect_eof(&mut lines).await;
        tokio::time::timeout(PROMPT, &mut serve)
            .await
            .expect("serve_lines returns after draining")
            .expect("serve task joins")
            .expect("clean EOF");
    }

    #[tokio::test]
    async fn serve_lines_enforces_max_in_flight_backpressure_and_drains_all() {
        let mut releases = HashMap::new();
        let mut gate_map = HashMap::new();
        for id in 1..=4 {
            let (release, gate) = oneshot::channel::<()>();
            releases.insert(id, release);
            gate_map.insert(id, gate);
        }
        let gates: Gates = Arc::new(std::sync::Mutex::new(gate_map));
        let (started_tx, mut started) = mpsc::unbounded_channel::<u64>();
        let (tx, mut rx) = mpsc::channel::<String>(8);
        let (writer, reader) = tokio::io::duplex(64 * 1024);
        let mut lines = BufReader::new(reader).lines();
        let handler = gated_handler(gates, Some(started_tx));
        let serve =
            tokio::spawn(
                async move { serve_lines_with_handler(&mut rx, writer, 2, handler).await },
            );

        for id in 1..=4 {
            tx.send(request(id, "ping")).await.unwrap();
        }

        let mut in_flight = BTreeSet::new();
        let mut peak_in_flight = 0;
        for _ in 0..2 {
            let id = tokio::time::timeout(PROMPT, started.recv())
                .await
                .expect("a request starts promptly")
                .expect("handler alive");
            in_flight.insert(id);
        }
        peak_in_flight = peak_in_flight.max(in_flight.len());
        settle().await;
        assert!(
            started.try_recv().is_err(),
            "a third request started past max_in_flight = 2"
        );
        assert_eq!(peak_in_flight, 2);

        let mut answered = Vec::new();
        for _ in 0..4 {
            let oldest = *in_flight.first().expect("a request in flight");
            releases.remove(&oldest).unwrap().send(()).unwrap();
            let reply = next_reply(&mut lines).await;
            let id = reply["id"].as_u64().expect("numeric id");
            assert_eq!(id, oldest, "the released request is the one answered");
            in_flight.remove(&id);
            answered.push(id);
            if answered.len() <= 2 {
                let id = tokio::time::timeout(PROMPT, started.recv())
                    .await
                    .expect("a freed permit admits the next request")
                    .expect("handler alive");
                in_flight.insert(id);
                peak_in_flight = peak_in_flight.max(in_flight.len());
            }
            settle().await;
            assert!(
                started.try_recv().is_err(),
                "no request started past the limit"
            );
        }
        assert_eq!(
            answered.iter().copied().collect::<BTreeSet<_>>(),
            BTreeSet::from([1, 2, 3, 4])
        );
        assert_eq!(peak_in_flight, 2);

        drop(tx);
        expect_eof(&mut lines).await;
        tokio::time::timeout(PROMPT, serve)
            .await
            .expect("serve_lines returns")
            .expect("serve task joins")
            .expect("clean EOF");
    }

    #[tokio::test]
    async fn serve_lines_propagates_stdout_write_error_without_waiting_for_stdin_eof() {
        let (_release, gate) = oneshot::channel();
        let gates: Gates = Arc::new(std::sync::Mutex::new(HashMap::from([(1, gate)])));
        let (tx, mut rx) = mpsc::channel::<String>(MAX_IN_FLIGHT_REQUESTS);
        let (writer, reader) = tokio::io::duplex(64 * 1024);
        drop(reader);
        let handler = gated_handler(gates, None);
        let serve = tokio::spawn(async move {
            serve_lines_with_handler(&mut rx, writer, MAX_IN_FLIGHT_REQUESTS, handler).await
        });

        tx.send(request(1, "ping")).await.unwrap();
        tx.send(request(2, "ping")).await.unwrap();

        let err = tokio::time::timeout(PROMPT, serve)
            .await
            .expect("the write error ends the session while stdin is still open")
            .expect("serve task joins")
            .expect_err("a closed stdout is an error");
        let io = err
            .downcast_ref::<std::io::Error>()
            .unwrap_or_else(|| panic!("an io error, got {err:#}"));
        assert_eq!(io.kind(), std::io::ErrorKind::BrokenPipe);
        // stdin stayed open throughout: the error did not wait for EOF.
        drop(tx);
    }

    #[tokio::test]
    async fn parked_http_wait_does_not_block_concurrent_observe_over_mcp() {
        use axum::routing::post;

        let (wait_arrived_tx, wait_arrived) = oneshot::channel::<()>();
        let (release_wait, wait_gate) = oneshot::channel::<()>();
        let wait_state = Arc::new(std::sync::Mutex::new(Some((wait_arrived_tx, wait_gate))));
        let app = axum::Router::new()
            .route(
                "/api/v1/ops/wait",
                post(move || {
                    let parked = wait_state.lock().unwrap().take();
                    async move {
                        let (arrived, gate) = parked.expect("one wait call");
                        arrived.send(()).unwrap();
                        gate.await.unwrap();
                        axum::Json(
                            serde_json::to_value(OpEnvelope::ok(
                                Operation::Wait,
                                json!({ "marker": "waited" }),
                            ))
                            .unwrap(),
                        )
                    }
                }),
            )
            .route(
                "/api/v1/ops/observe",
                post(|| async {
                    axum::Json(
                        serde_json::to_value(OpEnvelope::ok(
                            Operation::Observe,
                            json!({ "marker": "observed" }),
                        ))
                        .unwrap(),
                    )
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = KataClient::new(format!("http://{addr}")).expect("client");
        let binding = Arc::new(ThinMcpBinding::Remote(Box::new(client)));
        let (tx, mut rx) = mpsc::channel::<String>(MAX_IN_FLIGHT_REQUESTS);
        let (writer, reader) = tokio::io::duplex(256 * 1024);
        let mut lines = BufReader::new(reader).lines();
        let mut serve = tokio::spawn(async move { serve_lines(binding, &mut rx, writer).await });

        let call = |id: u64, tool: &str| {
            json!({
                "jsonrpc": "2.0", "id": id, "method": "tools/call",
                "params": { "name": tool, "arguments": { "execution_id": "exec-1" } }
            })
            .to_string()
        };
        tx.send(call(1, "wait")).await.unwrap();
        tokio::time::timeout(PROMPT, async {
            tokio::select! {
                arrived = wait_arrived => arrived.expect("wait handler alive"),
                reply = next_reply(&mut lines) => {
                    panic!("the wait was answered before it parked at the server: {reply}")
                }
            }
        })
        .await
        .expect("the wait reaches the server");

        tx.send(call(2, "observe")).await.unwrap();
        tx.send(request(3, "tools/list")).await.unwrap();
        let mut fast = HashMap::new();
        for _ in 0..2 {
            let reply = next_reply(&mut lines).await;
            fast.insert(reply["id"].as_u64().unwrap(), reply);
        }
        let observe_text = fast[&2]["result"]["content"][0]["text"].as_str().unwrap();
        let observe: Value = serde_json::from_str(observe_text).unwrap();
        assert_eq!(observe["ok"], true, "{observe}");
        assert_eq!(observe["data"]["marker"], "observed");
        assert!(fast[&3]["result"]["tools"].is_array());

        drop(tx);
        settle().await;
        assert!(!serve.is_finished(), "EOF must not abandon the parked wait");
        release_wait.send(()).unwrap();
        let waited = next_reply(&mut lines).await;
        assert_eq!(waited["id"], 1);
        let wait_text = waited["result"]["content"][0]["text"].as_str().unwrap();
        let wait: Value = serde_json::from_str(wait_text).unwrap();
        assert_eq!(wait["data"]["marker"], "waited", "{wait}");
        expect_eof(&mut lines).await;
        tokio::time::timeout(PROMPT, &mut serve)
            .await
            .expect("serve_lines returns after draining")
            .expect("serve task joins")
            .expect("clean EOF");
        server.abort();
    }
}
