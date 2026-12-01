//! Child-side entrypoint for one confined evaluation process.

use std::io::{self, Read, Write};

use kata_types::error::KataError;

use crate::wire::{
    EvalChildHandshake, EvalChildInit, EvalChildLimits, EvalChildRequest, EvalChildResponse,
    read_frame, write_frame,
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

    let response = execute_request(request);
    if write_frame(&mut sock, &response).is_err() {
        return EXIT_BROKEN;
    }
    EXIT_OK
}

fn execute_request(request: EvalChildRequest) -> EvalChildResponse {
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
        EvalChildRequest::RenderTemplate {
            stage_name,
            template,
            prior_outputs,
            review_ctx,
            human_requests_ctx,
            external_inputs_ctx,
            memory_ctx,
            params,
            fuel,
        } => {
            match kata_program::template::render_prompt_with_runtime_context_and_fuel(
                &stage_name,
                &template,
                &prior_outputs,
                review_ctx.as_ref(),
                human_requests_ctx.as_ref(),
                external_inputs_ctx.as_ref(),
                memory_ctx.as_ref(),
                params.as_ref(),
                None,
                None,
                fuel,
            ) {
                Ok(rendered) => EvalChildResponse::Rendered(rendered),
                Err(KataError::Validation(msg)) => EvalChildResponse::ValidationError(msg),
                Err(other) => EvalChildResponse::InternalError(other.to_string()),
            }
        }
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
