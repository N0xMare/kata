//! Thin, zero-runtime-dependency stdio JSON-RPC 2.0 MCP server for `kata-cli mcp`.
//!
//! Speaks line-delimited JSON-RPC 2.0 on stdin/stdout (stdout is protocol-only;
//! diagnostics go to stderr). Enforces the exact same OPERATE-only capability
//! ceiling as ADR 0004 (`Author`, `Check`, `Run`, `Observe`, `List` only —
//! human-gate mutations and `forge_reconcile` are absent from `tools/list` and
//! refused on `tools/call`).

use std::path::Path;

use anyhow::Result;
use kata_client::{KataClient, KataClientError};
use kata_op_contract::requests::{AuthorRequest, CheckRequest, RunRequest};
use kata_op_contract::responses::{AuthorResponse, CheckResponse};
use kata_op_contract::{OpEnvelope, OpError, Operation, descriptors};
use kata_program::dsl_catalog::dsl_catalog;
use kata_program::library::WorkflowLibrary;
use kata_program::preflight::build_workflow_compiled_artifact_from_file_with_facts;
use kata_types::identity::ApiScope;
use serde_json::{Value, json};
use tokio::io::{AsyncWrite, AsyncWriteExt};

/// Stable MCP resource URI exposing the machine-readable Starlark DSL catalog.
pub const DSL_CATALOG_RESOURCE_URI: &str = "kata://dsl/catalog";
const MCP_PROTOCOL_VERSION: &str = "2024-11-05";

/// Required API scope per contract [`Operation`] (mirrors `kata_api::op_dispatch`).
const fn operation_required_scope(op: Operation) -> ApiScope {
    match op {
        Operation::Author
        | Operation::Check
        | Operation::Run
        | Operation::Observe
        | Operation::List => ApiScope::Operate,
        Operation::Approve
        | Operation::Reject
        | Operation::Cancel
        | Operation::Promote
        | Operation::DischargeStop
        | Operation::ForgeReconcile => ApiScope::Approve,
    }
}

/// Whether the thin OPERATE-only MCP surface permits `op`.
#[must_use]
pub const fn surface_permits(op: Operation) -> bool {
    scope_ceiling::permits(op)
}

/// Type-witness OPERATE-only ceiling: no dispatch arm can be reached without
/// passing [`OperatePermitted::check`].
mod scope_ceiling {
    use super::{ApiScope, OpError, Operation, operation_required_scope};

    pub const SURFACE_CEILING: ApiScope = ApiScope::Operate;

    #[must_use]
    pub const fn permits(op: Operation) -> bool {
        SURFACE_CEILING.permits(operation_required_scope(op))
    }

    #[derive(Clone, Copy)]
    pub struct OperatePermitted(Operation);

    impl OperatePermitted {
        pub fn check(op: Operation) -> Result<Self, OpError> {
            if !permits(op) {
                let required = operation_required_scope(op);
                return Err(OpError::usage(format!(
                    "operation `{op}` requires {required:?} scope; the `kata-cli mcp` agent \
                     surface is OPERATE-only and cannot drive human-gate mutations. Resolve \
                     gates from the operator CLI/API with an approve-scoped token."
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
        let permitted = scope_ceiling::OperatePermitted::check(op)?;
        match self {
            Self::LocalOnly => invoke_local(permitted.op(), arguments),
            Self::Remote(client) => invoke_remote(client, permitted.op(), arguments).await,
        }
    }
}

fn tools_list() -> Vec<Value> {
    descriptors()
        .into_iter()
        .filter(|d| scope_ceiling::permits(d.op))
        .map(|d| {
            json!({
                "name": d.name,
                "description": format!("kata `{}` operation", d.name),
                "inputSchema": d.request_schema,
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
            let req: CheckRequest = serde_json::from_value(arguments.clone())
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
        }
        Operation::Run => {
            let mut req: RunRequest = serde_json::from_value(arguments)
                .map_err(|e| OpError::usage(format!("invalid run request: {e}")))?;
            if let Some(workflow) = req.workflow.as_deref() {
                let path = Path::new(workflow);
                if path.is_file()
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
                    let star_src = std::fs::read_to_string(path)
                        .map_err(|e| OpError::engine(format!("read {}: {e}", path.display())))?;
                    req.workflow_starlark = Some(star_src);
                    req.workflow_filename = Some(path.display().to_string());
                    req.workflow = None;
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

fn map_client_error(err: KataClientError) -> OpError {
    OpError::network(err.to_string())
}

fn author_local(req: &AuthorRequest) -> Result<Value, OpError> {
    let target = Path::new(req.config.trim());
    if req.config.trim().is_empty() {
        return Err(OpError::usage("config path must be non-empty"));
    }
    if target.exists() && !req.force && !req.print {
        return Err(OpError::conflict(format!(
            "config file already exists: {} (pass force=true to overwrite)",
            target.display()
        )));
    }
    let template = "# kata project configuration\n\
                    [agents.shell]\n\
                    \n\
                    [agents.default]\n\
                    adapter = \"nanocode_anthropic\"\n\
                    credential = { mode = \"api_key\", source = \"env:ANTHROPIC_API_KEY\" }\n\
                    model = \"claude-sonnet-4-6\"\n";
    if !req.print {
        if let Some(parent) = target.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .map_err(|e| OpError::engine(format!("create {}: {e}", parent.display())))?;
        }
        std::fs::write(target, template)
            .map_err(|e| OpError::engine(format!("write {}: {e}", target.display())))?;
    }
    let resp = AuthorResponse {
        config: target.display().to_string(),
        created: !req.print,
    };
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
                warning_count += artifact.preflight.warnings.len();
            }
            Err(_) => {
                error_count += 1;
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
        info_count: 0,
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
                "name": "kata-cli",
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
            "resources": [{
                "uri": DSL_CATALOG_RESOURCE_URI,
                "name": "kata Starlark DSL catalog",
                "mimeType": "application/json",
            }]
        })),
        "resources/read" => {
            let uri = params
                .get("uri")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if uri == DSL_CATALOG_RESOURCE_URI {
                let text = serde_json::to_string_pretty(&dsl_catalog())
                    .unwrap_or_else(|_| "{}".to_owned());
                Ok(json!({
                    "contents": [{
                        "uri": DSL_CATALOG_RESOURCE_URI,
                        "mimeType": "application/json",
                        "text": text,
                    }]
                }))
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
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    std::thread::spawn(move || {
        use std::io::BufRead as _;
        let stdin = std::io::stdin();
        for line in stdin.lock().lines() {
            match line {
                Ok(l) => {
                    if !l.trim().is_empty() && tx.send(l).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });

    let mut stdout = tokio::io::stdout();
    serve_lines(&binding, &mut rx, &mut stdout).await
}

async fn serve_lines<W: AsyncWrite + Unpin>(
    binding: &ThinMcpBinding,
    rx: &mut tokio::sync::mpsc::UnboundedReceiver<String>,
    out: &mut W,
) -> Result<()> {
    while let Some(line) = rx.recv().await {
        if let Some(reply) = handle_rpc_line(binding, &line).await {
            let mut bytes = serde_json::to_vec(&reply)?;
            bytes.push(b'\n');
            out.write_all(&bytes).await?;
            out.flush().await?;
        }
    }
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
        assert!(!names.contains(&"approve"));
        assert!(!names.contains(&"promote"));
        assert!(!names.contains(&"cancel"));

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
            text.contains("OPERATE-only"),
            "expected ceiling error: {text}"
        );

        let res_reply = handle_rpc_line(
            &binding,
            r#"{"jsonrpc":"2.0","id":3,"method":"resources/read","params":{"uri":"kata://dsl/catalog"}}"#,
        )
        .await
        .unwrap();
        let catalog_text = res_reply["result"]["contents"][0]["text"].as_str().unwrap();
        assert!(catalog_text.contains("stage"));
    }
}
