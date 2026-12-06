//! Child-side entrypoint for one confined evaluation process.

use std::io::{self, Read, Write};
use std::sync::{Arc, Mutex, OnceLock};

use kata_program::target_namespace::TARGET_KEYS;
use kata_program::template::WORKSPACE_READ_KEYS;
use kata_types::error::KataError;
use minijinja::value::{Enumerator, Object, from_args};
use minijinja::{Error as JinjaError, ErrorKind as JinjaErrorKind, State, Value as JinjaValue};

use crate::wire::{
    EvalChildHandshake, EvalChildInit, EvalChildLimits, EvalChildMessage, EvalChildRequest,
    EvalChildResponse, MAX_TEMPLATE_HOST_CALLS, ParentHostReply, TargetTemplateSnapshot,
    TemplateHostCall, WorkspaceTemplateSnapshot, read_frame, write_frame,
};

pub const EXIT_OK: i32 = 0;
pub const EXIT_REFUSED: i32 = 1;
pub const EXIT_BROKEN: i32 = 2;

/// Descriptor 0 is the UnixStream socketpair to the parent supervisor.
struct ParentSocket;

#[cfg(target_os = "linux")]
impl Read for ParentSocket {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        Ok(rustix::io::read(io::stdin(), buf)?)
    }
}

#[cfg(target_os = "linux")]
impl Write for ParentSocket {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        Ok(rustix::io::write(io::stdin(), buf)?)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(not(target_os = "linux"))]
impl Read for ParentSocket {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        io::stdin().read(buf)
    }
}

#[cfg(not(target_os = "linux"))]
impl Write for ParentSocket {
    fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "confined eval-child is only supported on Linux",
        ))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Run one confined evaluation child from start to exit.
pub(crate) fn run() -> i32 {
    let mut sock = ParentSocket;

    #[cfg(target_os = "linux")]
    if let Err(why) = close_inherited_descriptors() {
        return refuse(&mut sock, &why);
    }

    #[cfg(target_os = "linux")]
    if let Err(error) =
        rustix::process::set_parent_process_death_signal(Some(rustix::process::Signal::KILL))
    {
        return refuse(&mut sock, &format!("PR_SET_PDEATHSIG failed ({error})"));
    }

    let init: EvalChildInit = match read_frame(&mut sock) {
        Ok(init) => init,
        Err(_) => return EXIT_BROKEN,
    };

    #[cfg(target_os = "linux")]
    {
        let current_ppid = rustix::process::getppid().map(|pid| pid.as_raw_nonzero().get());
        if current_ppid != i32::try_from(init.parent_pid).ok() {
            return EXIT_OK;
        }
        if let Err(why) = apply_resource_limits(init.limits) {
            return refuse(&mut sock, &why);
        }
    }

    if let Err(why) = crate::syscall_filter::install() {
        return refuse(&mut sock, &why);
    }

    if write_frame(&mut sock, &EvalChildHandshake::Ready).is_err() {
        return EXIT_BROKEN;
    }

    let request: EvalChildRequest = match read_frame(&mut sock) {
        Ok(req) => req,
        Err(_) => return EXIT_BROKEN,
    };

    let rpc = HostRpcClient::new(sock);
    let response = execute_request(request, &rpc);
    if rpc
        .send_terminal(&EvalChildMessage::Response(response))
        .is_err()
    {
        return EXIT_BROKEN;
    }
    EXIT_OK
}

struct HostRpcState {
    sock: ParentSocket,
    calls_used: usize,
}

#[derive(Clone)]
struct HostRpcClient {
    inner: Arc<Mutex<HostRpcState>>,
}

impl HostRpcClient {
    fn new(sock: ParentSocket) -> Self {
        Self {
            inner: Arc::new(Mutex::new(HostRpcState {
                sock,
                calls_used: 0,
            })),
        }
    }

    fn call(&self, call: TemplateHostCall) -> Result<serde_json::Value, String> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| "eval-child host RPC lock poisoned".to_owned())?;
        if guard.calls_used >= MAX_TEMPLATE_HOST_CALLS {
            return Err(format!(
                "template_host_call_limit_exceeded: template exceeded {MAX_TEMPLATE_HOST_CALLS} host queries"
            ));
        }
        guard.calls_used += 1;
        write_frame(&mut guard.sock, &EvalChildMessage::HostCall(call))
            .map_err(|e| format!("eval-child host call write failed: {e}"))?;
        let reply: ParentHostReply = read_frame(&mut guard.sock)
            .map_err(|e| format!("eval-child host reply read failed: {e}"))?;
        match reply {
            ParentHostReply::Value(value) => Ok(value),
            ParentHostReply::Error(message) => Err(message),
        }
    }

    fn send_terminal(&self, msg: &EvalChildMessage) -> io::Result<()> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| io::Error::other("eval-child host RPC lock poisoned"))?;
        write_frame(&mut guard.sock, msg)
    }
}

#[derive(Clone)]
struct ChildWorkspaceReads {
    snapshot: WorkspaceTemplateSnapshot,
    rpc: HostRpcClient,
}

impl std::fmt::Debug for ChildWorkspaceReads {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChildWorkspaceReads")
            .field("head", &self.snapshot.head)
            .field("tree_id", &self.snapshot.tree_id)
            .field("has_provider", &self.snapshot.has_provider)
            .finish_non_exhaustive()
    }
}

impl Object for ChildWorkspaceReads {
    fn get_value(self: &Arc<Self>, key: &JinjaValue) -> Option<JinjaValue> {
        match key.as_str()? {
            "changed_files" => Some(JinjaValue::from_serialize(&self.snapshot.changed_files)),
            "head" | "head_sha" => Some(JinjaValue::from(self.snapshot.head.clone())),
            "tree_id" => Some(JinjaValue::from(self.snapshot.tree_id.clone())),
            "diff" => Some(JinjaValue::from_serialize(&self.snapshot.diff)),
            _ => None,
        }
    }

    fn enumerate(self: &Arc<Self>) -> Enumerator {
        Enumerator::Str(WORKSPACE_READ_KEYS)
    }

    fn call_method(
        self: &Arc<Self>,
        _state: &State<'_, '_>,
        method: &str,
        args: &[JinjaValue],
    ) -> Result<JinjaValue, JinjaError> {
        match method {
            "query" => {
                let (revset, limit): (String, Option<usize>) = from_args(args)?;
                if !self.snapshot.has_provider {
                    return Err(JinjaError::new(
                        JinjaErrorKind::InvalidOperation,
                        "workspace.query failed: no ExecutionWorkspaceProvider is attached",
                    ));
                }
                let result = self
                    .rpc
                    .call(TemplateHostCall::WorkspaceQuery { revset, limit })
                    .map_err(|err| JinjaError::new(JinjaErrorKind::InvalidOperation, err))?;
                Ok(JinjaValue::from_serialize(&result))
            }
            other => Err(JinjaError::new(
                JinjaErrorKind::UnknownMethod,
                format!("workspace has no method `{other}`"),
            )),
        }
    }
}

#[derive(Clone)]
struct ChildTargetReads {
    snapshot: TargetTemplateSnapshot,
    rpc: HostRpcClient,
    changes: Arc<OnceLock<Result<serde_json::Value, String>>>,
    diff: Arc<OnceLock<Result<serde_json::Value, String>>>,
}

impl std::fmt::Debug for ChildTargetReads {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChildTargetReads")
            .field("spec", &self.snapshot.spec)
            .field("kind", &self.snapshot.kind)
            .field("has_range", &self.snapshot.has_range)
            .finish_non_exhaustive()
    }
}

impl ChildTargetReads {
    fn new(snapshot: TargetTemplateSnapshot, rpc: HostRpcClient) -> Self {
        Self {
            snapshot,
            rpc,
            changes: Arc::new(OnceLock::new()),
            diff: Arc::new(OnceLock::new()),
        }
    }

    fn invalid(message: &str) -> JinjaValue {
        JinjaValue::from(JinjaError::new(
            JinjaErrorKind::InvalidOperation,
            message.to_owned(),
        ))
    }

    fn fetch_changes(&self) -> Option<&Result<serde_json::Value, String>> {
        if !self.snapshot.has_range {
            return None;
        }
        Some(
            self.changes
                .get_or_init(|| self.rpc.call(TemplateHostCall::TargetChanges)),
        )
    }

    fn fetch_diff(&self) -> Option<&Result<serde_json::Value, String>> {
        if !self.snapshot.has_range {
            return None;
        }
        Some(
            self.diff
                .get_or_init(|| self.rpc.call(TemplateHostCall::TargetDiff)),
        )
    }
}

impl Object for ChildTargetReads {
    fn get_value(self: &Arc<Self>, key: &JinjaValue) -> Option<JinjaValue> {
        Some(match key.as_str()? {
            "spec" => JinjaValue::from(self.snapshot.spec.clone()),
            "kind" => JinjaValue::from(self.snapshot.kind.clone()),
            "head" => self
                .snapshot
                .head
                .as_deref()
                .map_or_else(|| JinjaValue::from(()), JinjaValue::from),
            "branch" => self
                .snapshot
                .branch
                .as_deref()
                .map_or_else(|| JinjaValue::from(()), JinjaValue::from),
            "compare" => self
                .snapshot
                .compare
                .as_ref()
                .map_or_else(|| JinjaValue::from(()), JinjaValue::from_serialize),
            "pr" => self
                .snapshot
                .pr
                .as_ref()
                .map_or_else(|| JinjaValue::from(()), JinjaValue::from_serialize),
            "changed_files" => match self.fetch_changes() {
                None => JinjaValue::from(()),
                Some(Err(err)) => Self::invalid(err),
                Some(Ok(payload)) => match payload.get("changed_files") {
                    Some(files) => JinjaValue::from_serialize(files),
                    None => Self::invalid("target.changed_files: malformed host reply"),
                },
            },
            "changed_files_truncated" => match self.fetch_changes() {
                None => JinjaValue::from(false),
                Some(Err(err)) => Self::invalid(err),
                Some(Ok(payload)) => match payload
                    .get("truncated")
                    .and_then(serde_json::Value::as_bool)
                {
                    Some(truncated) => JinjaValue::from(truncated),
                    None => Self::invalid("target.changed_files_truncated: malformed host reply"),
                },
            },
            "diff" => match self.fetch_diff() {
                None => JinjaValue::from(()),
                Some(Err(err)) => Self::invalid(err),
                Some(Ok(payload)) => {
                    match payload.get("text").and_then(serde_json::Value::as_str) {
                        Some(text) => JinjaValue::from(text.to_owned()),
                        None => Self::invalid("target.diff: malformed host reply"),
                    }
                }
            },
            "diff_truncated" => match self.fetch_diff() {
                None => JinjaValue::from(false),
                Some(Err(err)) => Self::invalid(err),
                Some(Ok(payload)) => match payload
                    .get("truncated")
                    .and_then(serde_json::Value::as_bool)
                {
                    Some(truncated) => JinjaValue::from(truncated),
                    None => Self::invalid("target.diff_truncated: malformed host reply"),
                },
            },
            _ => return None,
        })
    }

    fn enumerate(self: &Arc<Self>) -> Enumerator {
        Enumerator::Str(TARGET_KEYS)
    }
}

fn execute_request(request: EvalChildRequest, rpc: &HostRpcClient) -> EvalChildResponse {
    match request {
        EvalChildRequest::CompileSourceBundle { bundle, facts } => {
            let verified_facts = match facts
                .map(kata_types::deployment_facts::DeploymentFacts::from_document)
                .transpose()
            {
                Ok(facts) => facts,
                Err(KataError::Validation(msg)) => {
                    return EvalChildResponse::ValidationError(msg);
                }
                Err(other) => return EvalChildResponse::InternalError(other.to_string()),
            };
            match kata_program::execution_program::compile_source_bundle_with_facts(
                &bundle,
                verified_facts.as_ref(),
            ) {
                Ok(program) => EvalChildResponse::Compiled(Box::new(program)),
                Err(KataError::Validation(msg)) => EvalChildResponse::ValidationError(msg),
                Err(other) => EvalChildResponse::InternalError(other.to_string()),
            }
        }
        EvalChildRequest::CheckSourceBundle { bundle, facts } => {
            let verified_facts = match facts
                .map(kata_types::deployment_facts::DeploymentFacts::from_document)
                .transpose()
            {
                Ok(facts) => facts,
                Err(KataError::Validation(msg)) => {
                    return EvalChildResponse::ValidationError(msg);
                }
                Err(other) => return EvalChildResponse::InternalError(other.to_string()),
            };
            match kata_program::preflight::build_workflow_compiled_artifact_from_bundle_with_facts(
                &bundle,
                verified_facts.as_ref(),
            ) {
                Ok(artifact) => EvalChildResponse::Checked(Box::new(artifact)),
                Err(KataError::Validation(msg)) => EvalChildResponse::ValidationError(msg),
                Err(other) => EvalChildResponse::InternalError(other.to_string()),
            }
        }
        EvalChildRequest::RenderTemplate {
            stage_name,
            template,
            prior_outputs,
            review_ctx,
            human_requests_ctx,
            external_inputs_ctx,
            memory_ctx,
            params,
            workspace,
            target,
            fuel,
        } => {
            let workspace_obj = workspace.map(|snapshot| {
                JinjaValue::from_object(ChildWorkspaceReads {
                    snapshot,
                    rpc: rpc.clone(),
                })
            });
            let target_obj = target.map(|snapshot| {
                JinjaValue::from_object(ChildTargetReads::new(snapshot, rpc.clone()))
            });
            let effective_fuel = fuel.or(Some(kata_program::template::TEMPLATE_DEFAULT_FUEL));
            match kata_program::template::render_prompt_with_runtime_context_and_fuel(
                &stage_name,
                &template,
                &prior_outputs,
                review_ctx.as_ref(),
                human_requests_ctx.as_ref(),
                external_inputs_ctx.as_ref(),
                memory_ctx.as_ref(),
                params.as_ref(),
                workspace_obj,
                target_obj,
                effective_fuel,
            ) {
                Ok(rendered) => EvalChildResponse::Rendered(rendered),
                Err(KataError::Validation(msg)) => EvalChildResponse::ValidationError(msg),
                Err(other) => EvalChildResponse::InternalError(other.to_string()),
            }
        }
        EvalChildRequest::RenderValidateFeedback {
            feedback_template,
            error,
            fuel,
        } => match kata_program::template::render_validate_feedback_fragment_with_fuel(
            &feedback_template,
            &error,
            fuel,
        ) {
            Ok(rendered) => EvalChildResponse::Rendered(rendered),
            Err(KataError::Validation(msg)) => EvalChildResponse::ValidationError(msg),
            Err(other) => EvalChildResponse::InternalError(other.to_string()),
        },
        #[cfg(test)]
        EvalChildRequest::ProbeForbiddenSyscall => {
            // Attempting to create an IPv4 TCP socket MUST end this process
            // immediately with SIGSYS under the installed seccomp allowlist.
            let _ = std::net::TcpListener::bind("127.0.0.1:0");
            EvalChildResponse::InternalError(
                "forbidden socket syscall unexpectedly survived seccomp".to_owned(),
            )
        }
    }
}

fn refuse(sock: &mut ParentSocket, why: &str) -> i32 {
    let message: String = format!("eval-child confinement refused: {why}")
        .chars()
        .take(4096)
        .collect();
    let _ = write_frame(sock, &EvalChildHandshake::Refused { message });
    EXIT_REFUSED
}

#[cfg(target_os = "linux")]
fn apply_resource_limits(limits: EvalChildLimits) -> Result<(), String> {
    use rustix::process::{Resource, Rlimit, setrlimit};

    // Write oom_score_adj BEFORE PR_SET_DUMPABLE=0 makes /proc/self root-owned.
    let _ = std::fs::write("/proc/self/oom_score_adj", "1000");

    setrlimit(
        Resource::As,
        Rlimit {
            current: Some(limits.address_space_bytes),
            maximum: Some(limits.address_space_bytes),
        },
    )
    .map_err(|error| format!("RLIMIT_AS failed ({error})"))?;

    setrlimit(
        Resource::Cpu,
        Rlimit {
            current: Some(limits.cpu_seconds),
            maximum: Some(limits.cpu_seconds),
        },
    )
    .map_err(|error| format!("RLIMIT_CPU failed ({error})"))?;

    setrlimit(
        Resource::Core,
        Rlimit {
            current: Some(0),
            maximum: Some(0),
        },
    )
    .map_err(|error| format!("RLIMIT_CORE failed ({error})"))?;

    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
        .map_err(|error| format!("PR_SET_DUMPABLE(0) failed ({error})"))?;

    Ok(())
}

#[cfg(target_os = "linux")]
fn close_inherited_descriptors() -> Result<(), String> {
    use std::os::fd::RawFd;

    let listed = std::fs::read_dir("/proc/self/fd")
        .map_err(|error| format!("/proc/self/fd cannot be listed ({error})"))?;
    let inherited: Vec<RawFd> = listed
        .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse().ok())
        .filter(|fd| *fd > 2)
        .collect();
    for fd in inherited {
        // SAFETY: Closing inherited descriptors > 2 right after exec touches
        // no Rust memory; no Rust object owns those descriptors yet.
        #[allow(unsafe_code)]
        let closed = unsafe { libc::close(fd) };
        if closed == -1 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::EBADF) {
                continue;
            }
            return Err(format!(
                "inherited descriptor {fd} could not be closed ({error})"
            ));
        }
    }
    Ok(())
}
