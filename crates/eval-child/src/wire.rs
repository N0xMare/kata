//! Length-prefixed JSON wire frames between the parent supervisor and one
//! confined evaluation child.

use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::time::Duration;

use kata_program::execution_program::ExecutionProgram;
use kata_program::preflight::WorkflowCompiledArtifact;
use kata_types::bundle::SourceBundle;
use kata_types::deployment_facts::DeploymentFactsDocument;
use serde::{Deserialize, Serialize};
use smol_str::SmolStr;

/// Hard frame cap for any single message crossed over the child socket (16 MiB).
pub const FRAME_CAP: usize = 16 << 20;

/// Maximum number of host callbacks (`workspace.query`, `target.changed_files`,
/// `target.diff`) a single confined template render may invoke.
pub const MAX_TEMPLATE_HOST_CALLS: usize = 16;

/// Pure-data snapshot of the `workspace` read-plane namespace sent into one
/// confined template render. Lazy `workspace.query(...)` calls round-trip back
/// to the parent over fd 0 via [`TemplateHostCall::WorkspaceQuery`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceTemplateSnapshot {
    pub head: String,
    pub tree_id: String,
    pub changed_files: Vec<SmolStr>,
    pub diff: serde_json::Value,
    pub has_provider: bool,
}

/// Pure-data snapshot of the `target` read-plane namespace sent into one
/// confined template render. Lazy `changed_files` and `diff` reads round-trip
/// back to the parent over fd 0 (memoized per render inside the child).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetTemplateSnapshot {
    pub spec: String,
    pub kind: String,
    pub head: Option<String>,
    pub branch: Option<String>,
    pub compare: Option<serde_json::Value>,
    pub pr: Option<serde_json::Value>,
    pub has_range: bool,
}

/// One read-only host query initiated by a confined template render over fd 0.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum TemplateHostCall {
    WorkspaceQuery {
        revset: String,
        limit: Option<usize>,
    },
    TargetChanges,
    TargetDiff,
}

/// Parent's reply to a single [`TemplateHostCall`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ParentHostReply {
    Value(serde_json::Value),
    Error(String),
}

/// Resource limits enforced on one confined evaluation child.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvalChildLimits {
    /// Virtual address-space ceiling (`RLIMIT_AS`) in bytes.
    pub address_space_bytes: u64,
    /// CPU time ceiling (`RLIMIT_CPU`) in seconds.
    pub cpu_seconds: u64,
    /// Hard wall-clock deadline in milliseconds before the parent sends SIGKILL.
    pub wall_timeout_ms: u64,
}

impl Default for EvalChildLimits {
    fn default() -> Self {
        Self {
            // 1 GiB covers the mapped binary, allocator arenas, and Starlark
            // heap while capping pathological allocations (`"x" * n`).
            address_space_bytes: 1 << 30,
            cpu_seconds: 10,
            wall_timeout_ms: 15_000,
        }
    }
}

impl EvalChildLimits {
    #[must_use]
    pub const fn wall_timeout(&self) -> Duration {
        Duration::from_millis(self.wall_timeout_ms)
    }
}

/// First frame written by the parent before the child confines itself and
/// installs its seccomp allowlist. Carries no untrusted payload.
#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct EvalChildInit {
    pub limits: EvalChildLimits,
    pub parent_pid: u32,
}

/// Handshake emitted by the child immediately after all confinement steps
/// (including seccomp installation) have succeeded.
#[derive(Debug, Serialize, Deserialize)]
pub(crate) enum EvalChildHandshake {
    Ready,
    Refused { message: String },
}

/// One evaluation job sent after the child is confined and has answered `Ready`.
#[derive(Debug, Serialize, Deserialize)]
pub(crate) enum EvalChildRequest {
    CompileSourceBundle {
        bundle: SourceBundle,
        facts: Option<DeploymentFactsDocument>,
    },
    CheckSourceBundle {
        bundle: SourceBundle,
        facts: Option<DeploymentFactsDocument>,
    },
    RenderTemplate {
        stage_name: String,
        template: String,
        prior_outputs: BTreeMap<SmolStr, serde_json::Value>,
        review_ctx: Option<serde_json::Value>,
        human_requests_ctx: Option<serde_json::Value>,
        external_inputs_ctx: Option<serde_json::Value>,
        memory_ctx: Option<serde_json::Value>,
        params: Option<serde_json::Value>,
        workspace: Option<WorkspaceTemplateSnapshot>,
        target: Option<TargetTemplateSnapshot>,
        fuel: Option<u64>,
    },
    RenderValidateFeedback {
        feedback_template: String,
        error: String,
        fuel: Option<u64>,
    },
    /// Probe that attempts a forbidden syscall (creating a socket) AFTER
    /// confinement so tests can prove the kernel ends the child with SIGSYS.
    #[cfg(test)]
    ProbeForbiddenSyscall,
}

/// Message emitted by the child after receiving an [`EvalChildRequest`].
#[derive(Debug, Serialize, Deserialize)]
pub(crate) enum EvalChildMessage {
    HostCall(TemplateHostCall),
    Response(EvalChildResponse),
}

/// Terminal reply emitted by the child before exiting.
#[derive(Debug, Serialize, Deserialize)]
pub(crate) enum EvalChildResponse {
    Compiled(Box<ExecutionProgram>),
    Checked(Box<WorkflowCompiledArtifact>),
    Rendered(String),
    ValidationError(String),
    InternalError(String),
}

pub(crate) fn write_frame<W: Write, T: Serialize>(writer: &mut W, value: &T) -> io::Result<()> {
    let payload =
        serde_json::to_vec(value).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    if payload.len() > FRAME_CAP {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "eval-child frame length {} exceeds FRAME_CAP {FRAME_CAP}",
                payload.len()
            ),
        ));
    }
    let len = u32::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "frame length overflow"))?;
    writer.write_all(&len.to_le_bytes())?;
    writer.write_all(&payload)?;
    writer.flush()
}

pub(crate) fn read_frame<R: Read, T: for<'de> Deserialize<'de>>(reader: &mut R) -> io::Result<T> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf)?;
    let len = usize::try_from(u32::from_le_bytes(len_buf)).unwrap_or(usize::MAX);
    if len > FRAME_CAP {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("eval-child incoming frame length {len} exceeds FRAME_CAP {FRAME_CAP}"),
        ));
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf)?;
    serde_json::from_slice(&buf).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}
