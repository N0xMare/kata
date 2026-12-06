//! Parent-side supervisor spawning one confined evaluation child per request.

use std::collections::BTreeMap;
use std::io::Read;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::os::unix::process::ExitStatusExt;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use kata_program::execution_program::{ExecutionProgram, rederive_program_hash};
use kata_program::preflight::WorkflowCompiledArtifact;
use kata_types::bundle::SourceBundle;
use kata_types::deployment_facts::DeploymentFacts;
use kata_types::error::{KataError, KataResult};
use smol_str::SmolStr;

use crate::EvalChildProgram;
use crate::wire::{
    EvalChildHandshake, EvalChildInit, EvalChildLimits, EvalChildMessage, EvalChildRequest,
    EvalChildResponse, MAX_TEMPLATE_HOST_CALLS, ParentHostReply, TargetTemplateSnapshot,
    TemplateHostCall, WorkspaceTemplateSnapshot, read_frame, write_frame,
};

const STDERR_CAP: usize = 64 << 10;

fn verify_compiled_program_from_child(
    bundle: &SourceBundle,
    compiled: &ExecutionProgram,
) -> KataResult<()> {
    // Parent-side independent re-verification: never trust an IR returned from
    // an evaluation child without checking its closed-world classes, its
    // canonical re-derived hash, and the bundle's expected_program_hash.
    compiled
        .validate_carried_stage_execution_classes()
        .map_err(|invalid| {
            KataError::Internal(format!("eval_child_invalid_execution_class: {invalid}"))
        })?;
    let rederived = rederive_program_hash(compiled);
    if rederived != compiled.program_hash {
        return Err(KataError::Internal(format!(
            "eval_child_program_hash_tampered: child returned program_hash {}, rederived {rederived}",
            compiled.program_hash
        )));
    }
    if let Some(expected) = bundle.expected_program_hash
        && expected != compiled.program_hash
    {
        return Err(KataError::Validation(format!(
            "bundle_program_hash_mismatch: bundle expected program_hash {expected}, \
             but recompilation produced {}",
            compiled.program_hash
        )));
    }
    Ok(())
}

/// Compile a [`SourceBundle`] inside a fresh confined evaluation child and
/// re-verify the returned [`ExecutionProgram`] in the parent before admitting it.
pub fn compile_source_bundle_confined(
    program: &EvalChildProgram,
    limits: EvalChildLimits,
    bundle: &SourceBundle,
    facts: Option<&DeploymentFacts>,
) -> KataResult<ExecutionProgram> {
    // Verify structural invariants and self-digest BEFORE spawning a child.
    bundle.verify()?;

    let response = run_one_shot(
        program,
        limits,
        &EvalChildRequest::CompileSourceBundle {
            bundle: bundle.clone(),
            facts: facts.map(DeploymentFacts::to_document),
        },
    )?;

    let compiled = match response {
        EvalChildResponse::Compiled(program) => *program,
        EvalChildResponse::ValidationError(msg) => return Err(KataError::Validation(msg)),
        EvalChildResponse::InternalError(msg) => return Err(KataError::Internal(msg)),
        EvalChildResponse::Checked(_) | EvalChildResponse::Rendered(_) => {
            return Err(KataError::Internal(
                "eval_child_protocol_error: expected Compiled response for SourceBundle".to_owned(),
            ));
        }
    };

    verify_compiled_program_from_child(bundle, &compiled)?;
    Ok(compiled)
}

/// Check and preflight a [`SourceBundle`] inside a fresh confined evaluation
/// child and re-verify the returned [`WorkflowCompiledArtifact`]'s
/// [`ExecutionProgram`] in the parent before returning it.
pub fn check_source_bundle_confined(
    program: &EvalChildProgram,
    limits: EvalChildLimits,
    bundle: &SourceBundle,
    facts: Option<&DeploymentFacts>,
) -> KataResult<WorkflowCompiledArtifact> {
    bundle.verify()?;

    let response = run_one_shot(
        program,
        limits,
        &EvalChildRequest::CheckSourceBundle {
            bundle: bundle.clone(),
            facts: facts.map(DeploymentFacts::to_document),
        },
    )?;

    let artifact = match response {
        EvalChildResponse::Checked(artifact) => *artifact,
        EvalChildResponse::ValidationError(msg) => return Err(KataError::Validation(msg)),
        EvalChildResponse::InternalError(msg) => return Err(KataError::Internal(msg)),
        EvalChildResponse::Compiled(_) | EvalChildResponse::Rendered(_) => {
            return Err(KataError::Internal(
                "eval_child_protocol_error: expected Checked response for CheckSourceBundle"
                    .to_owned(),
            ));
        }
    };

    verify_compiled_program_from_child(bundle, &artifact.execution_program)?;
    Ok(artifact)
}

/// Render a prompt template inside a fresh confined evaluation child without
/// `workspace`/`target` host callbacks.
#[allow(clippy::too_many_arguments)]
pub fn render_template_confined(
    program: &EvalChildProgram,
    limits: EvalChildLimits,
    stage_name: &str,
    template: &str,
    prior_outputs: &BTreeMap<SmolStr, serde_json::Value>,
    review_ctx: Option<&serde_json::Value>,
    human_requests_ctx: Option<&serde_json::Value>,
    external_inputs_ctx: Option<&serde_json::Value>,
    memory_ctx: Option<&serde_json::Value>,
    params: Option<&serde_json::Value>,
    fuel: Option<u64>,
) -> KataResult<String> {
    render_template_confined_with_host(
        program,
        limits,
        stage_name,
        template,
        prior_outputs,
        review_ctx,
        human_requests_ctx,
        external_inputs_ctx,
        memory_ctx,
        params,
        None,
        None,
        fuel,
        |_| ParentHostReply::Error("template host callbacks are not configured".to_owned()),
    )
}

/// Render a prompt template inside a fresh confined evaluation child under
/// minijinja fuel, `RLIMIT_AS`, `RLIMIT_CPU`, seccomp, and a wall-clock kill,
/// servicing read-only `workspace.query` / `target.changed_files` / `target.diff`
/// callbacks over fd 0 via `host_handler`.
#[allow(clippy::too_many_arguments)]
pub fn render_template_confined_with_host<F>(
    program: &EvalChildProgram,
    limits: EvalChildLimits,
    stage_name: &str,
    template: &str,
    prior_outputs: &BTreeMap<SmolStr, serde_json::Value>,
    review_ctx: Option<&serde_json::Value>,
    human_requests_ctx: Option<&serde_json::Value>,
    external_inputs_ctx: Option<&serde_json::Value>,
    memory_ctx: Option<&serde_json::Value>,
    params: Option<&serde_json::Value>,
    workspace: Option<WorkspaceTemplateSnapshot>,
    target: Option<TargetTemplateSnapshot>,
    fuel: Option<u64>,
    host_handler: F,
) -> KataResult<String>
where
    F: FnMut(TemplateHostCall) -> ParentHostReply,
{
    let response = run_one_shot_with_host(
        program,
        limits,
        &EvalChildRequest::RenderTemplate {
            stage_name: stage_name.to_owned(),
            template: template.to_owned(),
            prior_outputs: prior_outputs.clone(),
            review_ctx: review_ctx.cloned(),
            human_requests_ctx: human_requests_ctx.cloned(),
            external_inputs_ctx: external_inputs_ctx.cloned(),
            memory_ctx: memory_ctx.cloned(),
            params: params.cloned(),
            workspace,
            target,
            fuel,
        },
        host_handler,
    )?;

    match response {
        EvalChildResponse::Rendered(rendered) => Ok(rendered),
        EvalChildResponse::ValidationError(msg) => Err(KataError::Validation(msg)),
        EvalChildResponse::InternalError(msg) => Err(KataError::Internal(msg)),
        EvalChildResponse::Compiled(_) | EvalChildResponse::Checked(_) => Err(KataError::Internal(
            "eval_child_protocol_error: expected Rendered response for RenderTemplate".to_owned(),
        )),
    }
}

/// Render a validation-retry feedback fragment inside a fresh confined
/// evaluation child under minijinja fuel, resource limits, seccomp, and a
/// wall-clock kill.
pub fn render_validate_feedback_confined(
    program: &EvalChildProgram,
    limits: EvalChildLimits,
    feedback_template: &str,
    error: &str,
    fuel: Option<u64>,
) -> KataResult<String> {
    let response = run_one_shot(
        program,
        limits,
        &EvalChildRequest::RenderValidateFeedback {
            feedback_template: feedback_template.to_owned(),
            error: error.to_owned(),
            fuel,
        },
    )?;

    match response {
        EvalChildResponse::Rendered(rendered) => Ok(rendered),
        EvalChildResponse::ValidationError(msg) => Err(KataError::Validation(msg)),
        EvalChildResponse::InternalError(msg) => Err(KataError::Internal(msg)),
        EvalChildResponse::Compiled(_) | EvalChildResponse::Checked(_) => Err(KataError::Internal(
            "eval_child_protocol_error: expected Rendered response for RenderValidateFeedback"
                .to_owned(),
        )),
    }
}

pub(crate) fn run_one_shot(
    program: &EvalChildProgram,
    limits: EvalChildLimits,
    request: &EvalChildRequest,
) -> KataResult<EvalChildResponse> {
    run_one_shot_with_host(program, limits, request, |_| {
        ParentHostReply::Error(
            "eval-child host callbacks are not permitted for this request".to_owned(),
        )
    })
}

pub(crate) fn run_one_shot_with_host<F>(
    program: &EvalChildProgram,
    limits: EvalChildLimits,
    request: &EvalChildRequest,
    mut host_handler: F,
) -> KataResult<EvalChildResponse>
where
    F: FnMut(TemplateHostCall) -> ParentHostReply,
{
    let (mut parent_sock, child_sock) = UnixStream::pair()
        .map_err(|error| KataError::Internal(format!("eval-child socketpair failed: {error}")))?;
    let (parent_stderr, child_stderr) = UnixStream::pair().map_err(|error| {
        KataError::Internal(format!("eval-child stderr socketpair failed: {error}"))
    })?;

    let deadline = Instant::now() + limits.wall_timeout();
    parent_sock
        .set_read_timeout(Some(limits.wall_timeout()))
        .map_err(|error| KataError::Internal(format!("eval-child set_read_timeout: {error}")))?;
    parent_sock
        .set_write_timeout(Some(limits.wall_timeout()))
        .map_err(|error| KataError::Internal(format!("eval-child set_write_timeout: {error}")))?;

    let mut child = Command::new(&program.path)
        .args(&program.args)
        .env_clear()
        .env("TZ", "")
        .stdin(Stdio::from(OwnedFd::from(child_sock)))
        .stdout(Stdio::null())
        .stderr(Stdio::from(OwnedFd::from(child_stderr)))
        .spawn()
        .map_err(|error| {
            KataError::Internal(format!(
                "failed to spawn confined eval-child {}: {error}",
                program.path.display()
            ))
        })?;

    let drain = thread::spawn(move || drain_stderr(parent_stderr));

    let done = Arc::new(AtomicBool::new(false));
    let done_watchdog = Arc::clone(&done);
    let child_pid = child.id();
    let watchdog = thread::spawn(move || {
        while !done_watchdog.load(Ordering::Acquire) {
            if Instant::now() >= deadline {
                kill_pid(child_pid);
                return;
            }
            thread::sleep(Duration::from_millis(20));
        }
    });

    let init = EvalChildInit {
        limits,
        parent_pid: std::process::id(),
    };

    let io_result = (|| -> Result<EvalChildResponse, String> {
        write_frame(&mut parent_sock, &init)
            .map_err(|error| format!("write init frame: {error}"))?;
        let handshake: EvalChildHandshake = read_frame(&mut parent_sock)
            .map_err(|error| format!("read confinement handshake: {error}"))?;
        match handshake {
            EvalChildHandshake::Ready => {}
            EvalChildHandshake::Refused { message } => return Err(message),
        }
        write_frame(&mut parent_sock, request)
            .map_err(|error| format!("write request frame: {error}"))?;
        let mut host_calls = 0usize;
        loop {
            let message: EvalChildMessage = read_frame(&mut parent_sock)
                .map_err(|error| format!("read child message frame: {error}"))?;
            match message {
                EvalChildMessage::Response(response) => return Ok(response),
                EvalChildMessage::HostCall(call) => {
                    host_calls += 1;
                    if host_calls > MAX_TEMPLATE_HOST_CALLS {
                        return Err(format!(
                            "template_host_call_limit_exceeded: child exceeded {MAX_TEMPLATE_HOST_CALLS} host queries"
                        ));
                    }
                    let reply = host_handler(call);
                    write_frame(&mut parent_sock, &reply)
                        .map_err(|error| format!("write host reply frame: {error}"))?;
                }
            }
        }
    })();

    drop(parent_sock);
    done.store(true, Ordering::Release);
    let _ = watchdog.join();
    let status = wait_and_reap(&mut child, deadline);
    let stderr_tail = drain.join().unwrap_or_default();

    match io_result {
        Ok(response) => Ok(response),
        Err(io_err) => {
            let status_note = match status {
                Some(exit) if exit.signal().is_some() => {
                    format!(
                        "eval-child terminated by signal {}",
                        exit.signal().unwrap_or(0)
                    )
                }
                Some(exit) => format!("eval-child exited with status {exit}"),
                None => "eval-child status unavailable".to_owned(),
            };
            let stderr_note = if stderr_tail.is_empty() {
                String::new()
            } else {
                format!("; stderr: {stderr_tail}")
            };
            Err(KataError::Validation(format!(
                "eval_child_failed: {status_note} ({io_err}){stderr_note}"
            )))
        }
    }
}

fn wait_and_reap(child: &mut Child, deadline: Instant) -> Option<std::process::ExitStatus> {
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Some(status),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    return child.wait().ok();
                }
                thread::sleep(Duration::from_millis(5));
            }
            Err(_) => return None,
        }
    }
}

#[cfg(target_os = "linux")]
fn kill_pid(pid: u32) {
    if let Some(pid) = rustix::process::Pid::from_raw(pid.cast_signed()) {
        let _ = rustix::process::kill_process(pid, rustix::process::Signal::KILL);
    }
}

#[cfg(not(target_os = "linux"))]
fn kill_pid(_pid: u32) {}

fn drain_stderr(mut reader: UnixStream) -> String {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let remaining = STDERR_CAP.saturating_sub(buf.len());
                if remaining > 0 {
                    buf.extend_from_slice(&chunk[..n.min(remaining)]);
                }
            }
        }
    }
    String::from_utf8_lossy(&buf).trim().to_owned()
}
