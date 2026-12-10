"""GENERATED FILE — DO NOT EDIT BY HAND.

Source of truth: `sdk/schema/kata-api.openapi.json` (exported by `kata-client`).
Regenerate via:  `python3 -B scripts/generate-sdks.py`
Verify parity:   `python3 -B scripts/generate-sdks.py --check`
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Literal

OPENAPI_VERSION: str = "3.1.0"
KATA_API_VERSION: str = "0.0.3"
KATA_API_SCHEMA_VERSION: int = 1


ExecutionStatus = Literal["pending", "running", "paused", "completed", "failed", "cancelled"]
OpErrorCode = Literal["usage", "not_found", "conflict", "engine", "network", "capacity"]
SubsystemId = Literal["agent", "workflow", "storage", "vcs", "api", "core", "worker_pool"]


@dataclass(frozen=True)
class AssignmentStatusPending:
    kind: Literal["pending"] = "pending"

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AssignmentStatusPending:
        return cls(
            kind="pending",
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['kind'] = self.kind
        return out


@dataclass(frozen=True)
class AssignmentStatusAwaitingApproval:
    reason: str
    kind: Literal["awaiting_approval"] = "awaiting_approval"
    worker_id: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AssignmentStatusAwaitingApproval:
        return cls(
            reason=data['reason'],
            kind="awaiting_approval",
            worker_id=None if 'worker_id' not in data or data['worker_id'] is None else data['worker_id'],
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['reason'] = self.reason
        out['kind'] = self.kind
        if self.worker_id is not None:
            out['worker_id'] = self.worker_id
        return out


@dataclass(frozen=True)
class AssignmentStatusAwaitingChildCompletion:
    child_execution_id: str
    reason: str
    kind: Literal["awaiting_child_completion"] = "awaiting_child_completion"

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AssignmentStatusAwaitingChildCompletion:
        return cls(
            child_execution_id=data['child_execution_id'],
            reason=data['reason'],
            kind="awaiting_child_completion",
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['child_execution_id'] = self.child_execution_id
        out['reason'] = self.reason
        out['kind'] = self.kind
        return out


@dataclass(frozen=True)
class AssignmentStatusDispatched:
    worker_id: str
    kind: Literal["dispatched"] = "dispatched"

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AssignmentStatusDispatched:
        return cls(
            worker_id=data['worker_id'],
            kind="dispatched",
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['worker_id'] = self.worker_id
        out['kind'] = self.kind
        return out


@dataclass(frozen=True)
class AssignmentStatusRunning:
    worker_id: str
    kind: Literal["running"] = "running"

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AssignmentStatusRunning:
        return cls(
            worker_id=data['worker_id'],
            kind="running",
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['worker_id'] = self.worker_id
        out['kind'] = self.kind
        return out


@dataclass(frozen=True)
class AssignmentStatusCompleted:
    kind: Literal["completed"] = "completed"
    worker_id: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AssignmentStatusCompleted:
        return cls(
            kind="completed",
            worker_id=None if 'worker_id' not in data or data['worker_id'] is None else data['worker_id'],
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['kind'] = self.kind
        if self.worker_id is not None:
            out['worker_id'] = self.worker_id
        return out


@dataclass(frozen=True)
class AssignmentStatusFailed:
    reason: str
    kind: Literal["failed"] = "failed"
    worker_id: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AssignmentStatusFailed:
        return cls(
            reason=data['reason'],
            kind="failed",
            worker_id=None if 'worker_id' not in data or data['worker_id'] is None else data['worker_id'],
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['reason'] = self.reason
        out['kind'] = self.kind
        if self.worker_id is not None:
            out['worker_id'] = self.worker_id
        return out


@dataclass(frozen=True)
class AssignmentStatusCancelled:
    reason: str
    kind: Literal["cancelled"] = "cancelled"
    worker_id: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AssignmentStatusCancelled:
        return cls(
            reason=data['reason'],
            kind="cancelled",
            worker_id=None if 'worker_id' not in data or data['worker_id'] is None else data['worker_id'],
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['reason'] = self.reason
        out['kind'] = self.kind
        if self.worker_id is not None:
            out['worker_id'] = self.worker_id
        return out


@dataclass(frozen=True)
class AssignmentStatusOrphaned:
    reason: str
    kind: Literal["orphaned"] = "orphaned"
    prev_worker: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AssignmentStatusOrphaned:
        return cls(
            reason=data['reason'],
            kind="orphaned",
            prev_worker=None if 'prev_worker' not in data or data['prev_worker'] is None else data['prev_worker'],
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['reason'] = self.reason
        out['kind'] = self.kind
        if self.prev_worker is not None:
            out['prev_worker'] = self.prev_worker
        return out


@dataclass(frozen=True)
class AssignmentStatusStalled:
    last_heartbeat_at_ms: int
    stalled_for_secs: int
    worker_id: str
    kind: Literal["stalled"] = "stalled"

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AssignmentStatusStalled:
        return cls(
            last_heartbeat_at_ms=data['last_heartbeat_at_ms'],
            stalled_for_secs=data['stalled_for_secs'],
            worker_id=data['worker_id'],
            kind="stalled",
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['last_heartbeat_at_ms'] = self.last_heartbeat_at_ms
        out['stalled_for_secs'] = self.stalled_for_secs
        out['worker_id'] = self.worker_id
        out['kind'] = self.kind
        return out


AssignmentStatus = AssignmentStatusPending | AssignmentStatusAwaitingApproval | AssignmentStatusAwaitingChildCompletion | AssignmentStatusDispatched | AssignmentStatusRunning | AssignmentStatusCompleted | AssignmentStatusFailed | AssignmentStatusCancelled | AssignmentStatusOrphaned | AssignmentStatusStalled


def parse_assignment_status(data: Mapping[str, Any]) -> AssignmentStatus:
    tag = data.get('kind')
    if tag == 'pending':
        return AssignmentStatusPending.from_dict(data)
    elif tag == 'awaiting_approval':
        return AssignmentStatusAwaitingApproval.from_dict(data)
    elif tag == 'awaiting_child_completion':
        return AssignmentStatusAwaitingChildCompletion.from_dict(data)
    elif tag == 'dispatched':
        return AssignmentStatusDispatched.from_dict(data)
    elif tag == 'running':
        return AssignmentStatusRunning.from_dict(data)
    elif tag == 'completed':
        return AssignmentStatusCompleted.from_dict(data)
    elif tag == 'failed':
        return AssignmentStatusFailed.from_dict(data)
    elif tag == 'cancelled':
        return AssignmentStatusCancelled.from_dict(data)
    elif tag == 'orphaned':
        return AssignmentStatusOrphaned.from_dict(data)
    elif tag == 'stalled':
        return AssignmentStatusStalled.from_dict(data)
    raise ValueError(f"unknown AssignmentStatus discriminator {tag!r}")


@dataclass(frozen=True)
class CapsuleNetworkPostureOffline:
    posture: Literal["offline"] = "offline"

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> CapsuleNetworkPostureOffline:
        return cls(
            posture="offline",
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['posture'] = self.posture
        return out


@dataclass(frozen=True)
class CapsuleNetworkPostureEgress:
    allowlist: list[str]
    posture: Literal["egress"] = "egress"

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> CapsuleNetworkPostureEgress:
        return cls(
            allowlist=list(data['allowlist']),
            posture="egress",
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['allowlist'] = list(self.allowlist)
        out['posture'] = self.posture
        return out


CapsuleNetworkPosture = CapsuleNetworkPostureOffline | CapsuleNetworkPostureEgress


def parse_capsule_network_posture(data: Mapping[str, Any]) -> CapsuleNetworkPosture:
    tag = data.get('posture')
    if tag == 'offline':
        return CapsuleNetworkPostureOffline.from_dict(data)
    elif tag == 'egress':
        return CapsuleNetworkPostureEgress.from_dict(data)
    raise ValueError(f"unknown CapsuleNetworkPosture discriminator {tag!r}")


@dataclass(frozen=True)
class SseEventFrameLedger:
    data: LedgerEvent
    event: Literal["ledger"] = "ledger"
    id: int | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SseEventFrameLedger:
        return cls(
            data=LedgerEvent.from_dict(data['data']),
            event="ledger",
            id=None if 'id' not in data or data['id'] is None else data['id'],
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['data'] = self.data.to_dict()
        out['event'] = self.event
        if self.id is not None:
            out['id'] = self.id
        return out


@dataclass(frozen=True)
class SseEventFrameProgress:
    data: ProgressEvent
    event: Literal["progress"] = "progress"

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SseEventFrameProgress:
        return cls(
            data=ProgressEvent.from_dict(data['data']),
            event="progress",
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['data'] = self.data.to_dict()
        out['event'] = self.event
        return out


@dataclass(frozen=True)
class SseEventFrameProgressLagged:
    data: bool
    event: Literal["progress_lagged"] = "progress_lagged"

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SseEventFrameProgressLagged:
        return cls(
            data=data['data'],
            event="progress_lagged",
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['data'] = self.data
        out['event'] = self.event
        return out


@dataclass(frozen=True)
class SseEventFrameEscrow:
    data: ExecutionEscrowSummary
    event: Literal["escrow"] = "escrow"

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SseEventFrameEscrow:
        return cls(
            data=ExecutionEscrowSummary.from_dict(data['data']),
            event="escrow",
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['data'] = self.data.to_dict()
        out['event'] = self.event
        return out


@dataclass(frozen=True)
class SseEventFrameError:
    data: str
    event: Literal["error"] = "error"

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SseEventFrameError:
        return cls(
            data=data['data'],
            event="error",
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['data'] = self.data
        out['event'] = self.event
        return out


SseEventFrame = SseEventFrameLedger | SseEventFrameProgress | SseEventFrameProgressLagged | SseEventFrameEscrow | SseEventFrameError


def parse_sse_event_frame(data: Mapping[str, Any]) -> SseEventFrame:
    tag = data.get('event')
    if tag == 'ledger':
        return SseEventFrameLedger.from_dict(data)
    elif tag == 'progress':
        return SseEventFrameProgress.from_dict(data)
    elif tag == 'progress_lagged':
        return SseEventFrameProgressLagged.from_dict(data)
    elif tag == 'escrow':
        return SseEventFrameEscrow.from_dict(data)
    elif tag == 'error':
        return SseEventFrameError.from_dict(data)
    raise ValueError(f"unknown SseEventFrame discriminator {tag!r}")


@dataclass(frozen=True)
class SubsystemHealthHealthy:
    state: Literal["healthy"] = "healthy"

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SubsystemHealthHealthy:
        return cls(
            state="healthy",
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['state'] = self.state
        return out


@dataclass(frozen=True)
class SubsystemHealthDegraded:
    reason: str
    since: int
    state: Literal["degraded"] = "degraded"

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SubsystemHealthDegraded:
        return cls(
            reason=data['reason'],
            since=data['since'],
            state="degraded",
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['reason'] = self.reason
        out['since'] = self.since
        out['state'] = self.state
        return out


@dataclass(frozen=True)
class SubsystemHealthUnavailable:
    reason: str
    since: int
    state: Literal["unavailable"] = "unavailable"

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SubsystemHealthUnavailable:
        return cls(
            reason=data['reason'],
            since=data['since'],
            state="unavailable",
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['reason'] = self.reason
        out['since'] = self.since
        out['state'] = self.state
        return out


SubsystemHealth = SubsystemHealthHealthy | SubsystemHealthDegraded | SubsystemHealthUnavailable


def parse_subsystem_health(data: Mapping[str, Any]) -> SubsystemHealth:
    tag = data.get('state')
    if tag == 'healthy':
        return SubsystemHealthHealthy.from_dict(data)
    elif tag == 'degraded':
        return SubsystemHealthDegraded.from_dict(data)
    elif tag == 'unavailable':
        return SubsystemHealthUnavailable.from_dict(data)
    raise ValueError(f"unknown SubsystemHealth discriminator {tag!r}")


@dataclass(frozen=True)
class ApiErrorBody:
    """Error body emitted by REST endpoints on 4xx/5xx responses."""

    error: str
    detail: str | None = None
    head: int | None = None
    since: int | None = None
    unknown: list[str] | None = None
    valid_values: list[str] | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ApiErrorBody:
        return cls(
            error=data['error'],
            detail=None if 'detail' not in data or data['detail'] is None else data['detail'],
            head=None if 'head' not in data or data['head'] is None else data['head'],
            since=None if 'since' not in data or data['since'] is None else data['since'],
            unknown=None if 'unknown' not in data or data['unknown'] is None else (None if data['unknown'] is None else list(data['unknown'])),
            valid_values=None if 'valid_values' not in data or data['valid_values'] is None else (None if data['valid_values'] is None else list(data['valid_values'])),
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['error'] = self.error
        if self.detail is not None:
            out['detail'] = self.detail
        if self.head is not None:
            out['head'] = self.head
        if self.since is not None:
            out['since'] = self.since
        if self.unknown is not None:
            out['unknown'] = (None if self.unknown is None else list(self.unknown))
        if self.valid_values is not None:
            out['valid_values'] = (None if self.valid_values is None else list(self.valid_values))
        return out


@dataclass(frozen=True)
class ApproveExecutionRequest:
    """Request body for `POST /api/v1/executions/{id}/approve`."""

    assignment_id: str
    guidance: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ApproveExecutionRequest:
        return cls(
            assignment_id=data['assignment_id'],
            guidance=None if 'guidance' not in data or data['guidance'] is None else data['guidance'],
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['assignment_id'] = self.assignment_id
        if self.guidance is not None:
            out['guidance'] = self.guidance
        return out


@dataclass(frozen=True)
class ApproveExecutionResponse:
    """Response body of `POST /api/v1/executions/{id}/approve`."""

    status: str
    guidance_bytes: int | None = None
    guidance_digest: str | None = None
    steering_seq: int | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ApproveExecutionResponse:
        return cls(
            status=data['status'],
            guidance_bytes=None if 'guidance_bytes' not in data or data['guidance_bytes'] is None else data['guidance_bytes'],
            guidance_digest=None if 'guidance_digest' not in data or data['guidance_digest'] is None else data['guidance_digest'],
            steering_seq=None if 'steering_seq' not in data or data['steering_seq'] is None else data['steering_seq'],
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['status'] = self.status
        if self.guidance_bytes is not None:
            out['guidance_bytes'] = self.guidance_bytes
        if self.guidance_digest is not None:
            out['guidance_digest'] = self.guidance_digest
        if self.steering_seq is not None:
            out['steering_seq'] = self.steering_seq
        return out


@dataclass(frozen=True)
class ApproveGateRequest:
    """Request body for `POST /api/v1/approvals/{gate_id}/approve`."""

    guidance: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ApproveGateRequest:
        return cls(
            guidance=None if 'guidance' not in data or data['guidance'] is None else data['guidance'],
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        if self.guidance is not None:
            out['guidance'] = self.guidance
        return out


@dataclass(frozen=True)
class ApproveGateResponse:
    """Response body of `POST /api/v1/approvals/{gate_id}/approve`."""

    assignment_id: str
    execution_id: str
    status: str
    guidance_bytes: int | None = None
    guidance_digest: str | None = None
    steering_seq: int | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ApproveGateResponse:
        return cls(
            assignment_id=data['assignment_id'],
            execution_id=data['execution_id'],
            status=data['status'],
            guidance_bytes=None if 'guidance_bytes' not in data or data['guidance_bytes'] is None else data['guidance_bytes'],
            guidance_digest=None if 'guidance_digest' not in data or data['guidance_digest'] is None else data['guidance_digest'],
            steering_seq=None if 'steering_seq' not in data or data['steering_seq'] is None else data['steering_seq'],
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['assignment_id'] = self.assignment_id
        out['execution_id'] = self.execution_id
        out['status'] = self.status
        if self.guidance_bytes is not None:
            out['guidance_bytes'] = self.guidance_bytes
        if self.guidance_digest is not None:
            out['guidance_digest'] = self.guidance_digest
        if self.steering_seq is not None:
            out['steering_seq'] = self.steering_seq
        return out


@dataclass(frozen=True)
class AuditEntry:
    """One durable audit row returned by `GET /api/v1/audit`."""

    at_ms: int
    decision: str
    detail: str
    method: str
    principal: str
    route_template: str
    scope: str
    seq: int
    status_code: int
    target_id: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AuditEntry:
        return cls(
            at_ms=data['at_ms'],
            decision=data['decision'],
            detail=data['detail'],
            method=data['method'],
            principal=data['principal'],
            route_template=data['route_template'],
            scope=data['scope'],
            seq=data['seq'],
            status_code=data['status_code'],
            target_id=None if 'target_id' not in data or data['target_id'] is None else data['target_id'],
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['at_ms'] = self.at_ms
        out['decision'] = self.decision
        out['detail'] = self.detail
        out['method'] = self.method
        out['principal'] = self.principal
        out['route_template'] = self.route_template
        out['scope'] = self.scope
        out['seq'] = self.seq
        out['status_code'] = self.status_code
        if self.target_id is not None:
            out['target_id'] = self.target_id
        return out


@dataclass(frozen=True)
class CancelExecutionRequest:
    """Optional request body for `POST /api/v1/executions/{id}/cancel`."""

    reason: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> CancelExecutionRequest:
        return cls(
            reason=None if 'reason' not in data or data['reason'] is None else data['reason'],
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        if self.reason is not None:
            out['reason'] = self.reason
        return out


@dataclass(frozen=True)
class CancelExecutionResponse:
    """Response body of `POST /api/v1/executions/{id}/cancel`."""

    assignments_asked_to_stop: int
    child_executions_cancelled: int
    main_side_settled: int
    status: str

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> CancelExecutionResponse:
        return cls(
            assignments_asked_to_stop=data['assignments_asked_to_stop'],
            child_executions_cancelled=data['child_executions_cancelled'],
            main_side_settled=data['main_side_settled'],
            status=data['status'],
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['assignments_asked_to_stop'] = self.assignments_asked_to_stop
        out['child_executions_cancelled'] = self.child_executions_cancelled
        out['main_side_settled'] = self.main_side_settled
        out['status'] = self.status
        return out


@dataclass(frozen=True)
class CheckDiagnostic:
    """One structured diagnostic emitted by `Operation::Check` (Starlark parse/eval failure or static verifier finding)."""

    message: str
    severity: str
    code: str | None = None
    hint: str | None = None
    line: int | None = None
    stage: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> CheckDiagnostic:
        return cls(
            message=data['message'],
            severity=data['severity'],
            code=None if 'code' not in data or data['code'] is None else data['code'],
            hint=None if 'hint' not in data or data['hint'] is None else data['hint'],
            line=None if 'line' not in data or data['line'] is None else data['line'],
            stage=None if 'stage' not in data or data['stage'] is None else data['stage'],
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['message'] = self.message
        out['severity'] = self.severity
        if self.code is not None:
            out['code'] = self.code
        if self.hint is not None:
            out['hint'] = self.hint
        if self.line is not None:
            out['line'] = self.line
        if self.stage is not None:
            out['stage'] = self.stage
        return out


@dataclass(frozen=True)
class CheckOpEnvelope:
    """Operation envelope returned by `POST /api/v1/ops/check`."""

    ok: bool
    op: str
    schema_version: int
    data: CheckResponse | None = None
    error: OpError | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> CheckOpEnvelope:
        return cls(
            ok=data['ok'],
            op=data['op'],
            schema_version=data['schema_version'],
            data=None if 'data' not in data or data['data'] is None else (None if data['data'] is None else CheckResponse.from_dict(data['data'])),
            error=None if 'error' not in data or data['error'] is None else (None if data['error'] is None else OpError.from_dict(data['error'])),
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['ok'] = self.ok
        out['op'] = self.op
        out['schema_version'] = self.schema_version
        if self.data is not None:
            out['data'] = (None if self.data is None else self.data.to_dict())
        if self.error is not None:
            out['error'] = (None if self.error is None else self.error.to_dict())
        return out


@dataclass(frozen=True)
class CheckRequest:
    """`Operation::Check` — compile + check a workflow into the checked IR."""

    all: bool = False
    deny_warnings: bool = False
    source_bundle: Any = None
    workflow: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> CheckRequest:
        return cls(
            all=False if 'all' not in data or data['all'] is None else data['all'],
            deny_warnings=False if 'deny_warnings' not in data or data['deny_warnings'] is None else data['deny_warnings'],
            source_bundle=None if 'source_bundle' not in data or data['source_bundle'] is None else data['source_bundle'],
            workflow=None if 'workflow' not in data or data['workflow'] is None else data['workflow'],
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['all'] = self.all
        out['deny_warnings'] = self.deny_warnings
        if self.source_bundle is not None:
            out['source_bundle'] = self.source_bundle
        if self.workflow is not None:
            out['workflow'] = self.workflow
        return out


@dataclass(frozen=True)
class CheckResponse:
    """Response for `Operation::Check`."""

    error_count: int
    info_count: int
    name: str
    passed: bool
    status: str
    warning_count: int
    capsule_networks: list[StageCapsuleNetwork] = field(default_factory=list)
    deferred_node_facts: list[str] = field(default_factory=list)
    diagnostics: list[CheckDiagnostic] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> CheckResponse:
        return cls(
            error_count=data['error_count'],
            info_count=data['info_count'],
            name=data['name'],
            passed=data['passed'],
            status=data['status'],
            warning_count=data['warning_count'],
            capsule_networks=[] if 'capsule_networks' not in data or data['capsule_networks'] is None else [StageCapsuleNetwork.from_dict(_item) for _item in data['capsule_networks']],
            deferred_node_facts=[] if 'deferred_node_facts' not in data or data['deferred_node_facts'] is None else list(data['deferred_node_facts']),
            diagnostics=[] if 'diagnostics' not in data or data['diagnostics'] is None else [CheckDiagnostic.from_dict(_item) for _item in data['diagnostics']],
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['error_count'] = self.error_count
        out['info_count'] = self.info_count
        out['name'] = self.name
        out['passed'] = self.passed
        out['status'] = self.status
        out['warning_count'] = self.warning_count
        out['capsule_networks'] = [_item.to_dict() for _item in self.capsule_networks]
        out['deferred_node_facts'] = list(self.deferred_node_facts)
        out['diagnostics'] = [_item.to_dict() for _item in self.diagnostics]
        return out


@dataclass(frozen=True)
class CockpitTimelineEvent:
    """One chronological entry in `GET /api/v1/executions/{id}/timeline`."""

    at_ms: int
    kind: str
    attempt_id: str | None = None
    detail: str | None = None
    model: str | None = None
    seq: int | None = None
    stage: str | None = None
    state: str | None = None
    status: str | None = None
    tool_call_id: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> CockpitTimelineEvent:
        return cls(
            at_ms=data['at_ms'],
            kind=data['kind'],
            attempt_id=None if 'attempt_id' not in data or data['attempt_id'] is None else data['attempt_id'],
            detail=None if 'detail' not in data or data['detail'] is None else data['detail'],
            model=None if 'model' not in data or data['model'] is None else data['model'],
            seq=None if 'seq' not in data or data['seq'] is None else data['seq'],
            stage=None if 'stage' not in data or data['stage'] is None else data['stage'],
            state=None if 'state' not in data or data['state'] is None else data['state'],
            status=None if 'status' not in data or data['status'] is None else data['status'],
            tool_call_id=None if 'tool_call_id' not in data or data['tool_call_id'] is None else data['tool_call_id'],
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['at_ms'] = self.at_ms
        out['kind'] = self.kind
        if self.attempt_id is not None:
            out['attempt_id'] = self.attempt_id
        if self.detail is not None:
            out['detail'] = self.detail
        if self.model is not None:
            out['model'] = self.model
        if self.seq is not None:
            out['seq'] = self.seq
        if self.stage is not None:
            out['stage'] = self.stage
        if self.state is not None:
            out['state'] = self.state
        if self.status is not None:
            out['status'] = self.status
        if self.tool_call_id is not None:
            out['tool_call_id'] = self.tool_call_id
        return out


@dataclass(frozen=True)
class ContainmentConfig:
    """Containment policy section of `GET /api/v1/deployment/facts`."""

    require_contained_model_stages: bool

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ContainmentConfig:
        return cls(
            require_contained_model_stages=data['require_contained_model_stages'],
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['require_contained_model_stages'] = self.require_contained_model_stages
        return out


@dataclass(frozen=True)
class CreateExecutionRequest:
    """Request body for `POST /api/v1/executions`."""

    source_bundle: SourceBundle
    external_inputs: list[ExternalInputAppendRequest] = field(default_factory=list)
    params: dict[str, Any] = field(default_factory=dict)
    target: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> CreateExecutionRequest:
        return cls(
            source_bundle=SourceBundle.from_dict(data['source_bundle']),
            external_inputs=[] if 'external_inputs' not in data or data['external_inputs'] is None else [ExternalInputAppendRequest.from_dict(_item) for _item in data['external_inputs']],
            params={} if 'params' not in data or data['params'] is None else dict(data['params']),
            target=None if 'target' not in data or data['target'] is None else data['target'],
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['source_bundle'] = self.source_bundle.to_dict()
        out['external_inputs'] = [_item.to_dict() for _item in self.external_inputs]
        out['params'] = dict(self.params)
        if self.target is not None:
            out['target'] = self.target
        return out


@dataclass(frozen=True)
class CreateExecutionResponse:
    """Response body of `POST /api/v1/executions` (`202 Accepted`)."""

    id: str
    status: str

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> CreateExecutionResponse:
        return cls(
            id=data['id'],
            status=data['status'],
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['id'] = self.id
        out['status'] = self.status
        return out


@dataclass(frozen=True)
class DeploymentFactsDocument:
    """Self-verifying deployment facts snapshot served by `GET /api/v1/deployment/facts`."""

    agents: dict[str, Any]
    budget_ceilings: NodeBudgetCeilings
    containment: ContainmentConfig
    digest: str
    egress_allow: list[EgressAuthority]
    schema_version: int
    environment_programs: list[str] | None = None
    profile_ceilings: dict[str, ProfileResourceCeiling] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> DeploymentFactsDocument:
        return cls(
            agents=dict(data['agents']),
            budget_ceilings=NodeBudgetCeilings.from_dict(data['budget_ceilings']),
            containment=ContainmentConfig.from_dict(data['containment']),
            digest=data['digest'],
            egress_allow=[EgressAuthority.from_dict(_item) for _item in data['egress_allow']],
            schema_version=data['schema_version'],
            environment_programs=None if 'environment_programs' not in data or data['environment_programs'] is None else (None if data['environment_programs'] is None else list(data['environment_programs'])),
            profile_ceilings={} if 'profile_ceilings' not in data or data['profile_ceilings'] is None else {_k: ProfileResourceCeiling.from_dict(_val) for _k, _val in data['profile_ceilings'].items()},
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['agents'] = dict(self.agents)
        out['budget_ceilings'] = self.budget_ceilings.to_dict()
        out['containment'] = self.containment.to_dict()
        out['digest'] = self.digest
        out['egress_allow'] = [_item.to_dict() for _item in self.egress_allow]
        out['schema_version'] = self.schema_version
        if self.environment_programs is not None:
            out['environment_programs'] = (None if self.environment_programs is None else list(self.environment_programs))
        out['profile_ceilings'] = {_k: _val.to_dict() for _k, _val in self.profile_ceilings.items()}
        return out


@dataclass(frozen=True)
class EgressAuthority:
    """Exact `host:port` egress authority in `GET /api/v1/deployment/facts`."""

    host: str
    port: int

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> EgressAuthority:
        return cls(
            host=data['host'],
            port=data['port'],
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['host'] = self.host
        out['port'] = self.port
        return out


@dataclass(frozen=True)
class EscrowScopeSnapshot:
    """One durable row from `gateway_budget_scopes`, projected for operators."""

    scope_id: str
    ceiling_microdollars: int | None = None
    frozen_reason: str | None = None
    remaining_microdollars: int | None = None
    reserved_microdollars: int = 0
    settled_microdollars: int = 0
    token_ceiling: int | None = None
    tokens_remaining: int | None = None
    tokens_reserved: int = 0
    tokens_settled: int = 0

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> EscrowScopeSnapshot:
        return cls(
            scope_id=data['scope_id'],
            ceiling_microdollars=None if 'ceiling_microdollars' not in data or data['ceiling_microdollars'] is None else data['ceiling_microdollars'],
            frozen_reason=None if 'frozen_reason' not in data or data['frozen_reason'] is None else data['frozen_reason'],
            remaining_microdollars=None if 'remaining_microdollars' not in data or data['remaining_microdollars'] is None else data['remaining_microdollars'],
            reserved_microdollars=0 if 'reserved_microdollars' not in data or data['reserved_microdollars'] is None else data['reserved_microdollars'],
            settled_microdollars=0 if 'settled_microdollars' not in data or data['settled_microdollars'] is None else data['settled_microdollars'],
            token_ceiling=None if 'token_ceiling' not in data or data['token_ceiling'] is None else data['token_ceiling'],
            tokens_remaining=None if 'tokens_remaining' not in data or data['tokens_remaining'] is None else data['tokens_remaining'],
            tokens_reserved=0 if 'tokens_reserved' not in data or data['tokens_reserved'] is None else data['tokens_reserved'],
            tokens_settled=0 if 'tokens_settled' not in data or data['tokens_settled'] is None else data['tokens_settled'],
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['scope_id'] = self.scope_id
        if self.ceiling_microdollars is not None:
            out['ceiling_microdollars'] = self.ceiling_microdollars
        if self.frozen_reason is not None:
            out['frozen_reason'] = self.frozen_reason
        if self.remaining_microdollars is not None:
            out['remaining_microdollars'] = self.remaining_microdollars
        out['reserved_microdollars'] = self.reserved_microdollars
        out['settled_microdollars'] = self.settled_microdollars
        if self.token_ceiling is not None:
            out['token_ceiling'] = self.token_ceiling
        if self.tokens_remaining is not None:
            out['tokens_remaining'] = self.tokens_remaining
        out['tokens_reserved'] = self.tokens_reserved
        out['tokens_settled'] = self.tokens_settled
        return out


@dataclass(frozen=True)
class EscrowSliceSnapshot:
    """One durable row from `gateway_slices`, projected for operators."""

    attempt_id: str
    protocol: str
    slice_id: str
    stage_id: str
    status: str
    grant_cost_microdollars: int | None = None
    grant_tokens: int | None = None
    has_unknown_usage: bool = False
    refill_count: int = 0
    spent_cost_microdollars: int = 0
    spent_tokens: int = 0

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> EscrowSliceSnapshot:
        return cls(
            attempt_id=data['attempt_id'],
            protocol=data['protocol'],
            slice_id=data['slice_id'],
            stage_id=data['stage_id'],
            status=data['status'],
            grant_cost_microdollars=None if 'grant_cost_microdollars' not in data or data['grant_cost_microdollars'] is None else data['grant_cost_microdollars'],
            grant_tokens=None if 'grant_tokens' not in data or data['grant_tokens'] is None else data['grant_tokens'],
            has_unknown_usage=False if 'has_unknown_usage' not in data or data['has_unknown_usage'] is None else data['has_unknown_usage'],
            refill_count=0 if 'refill_count' not in data or data['refill_count'] is None else data['refill_count'],
            spent_cost_microdollars=0 if 'spent_cost_microdollars' not in data or data['spent_cost_microdollars'] is None else data['spent_cost_microdollars'],
            spent_tokens=0 if 'spent_tokens' not in data or data['spent_tokens'] is None else data['spent_tokens'],
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['attempt_id'] = self.attempt_id
        out['protocol'] = self.protocol
        out['slice_id'] = self.slice_id
        out['stage_id'] = self.stage_id
        out['status'] = self.status
        if self.grant_cost_microdollars is not None:
            out['grant_cost_microdollars'] = self.grant_cost_microdollars
        if self.grant_tokens is not None:
            out['grant_tokens'] = self.grant_tokens
        out['has_unknown_usage'] = self.has_unknown_usage
        out['refill_count'] = self.refill_count
        out['spent_cost_microdollars'] = self.spent_cost_microdollars
        out['spent_tokens'] = self.spent_tokens
        return out


@dataclass(frozen=True)
class ExecutionComparisonDelta:
    """Aggregate delta summary across compared executions."""

    all_same_status: bool
    baseline_execution_id: str
    cost_spread_micro_usd: int
    token_spread: int
    differing_output_stages: list[str] = field(default_factory=list)
    duration_spread_ms: int | None = None
    fastest_execution_id: str | None = None
    highest_cost_execution_id: str | None = None
    lowest_cost_execution_id: str | None = None
    output_diffs: list[ExecutionComparisonOutputDiff] = field(default_factory=list)
    slowest_execution_id: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ExecutionComparisonDelta:
        return cls(
            all_same_status=data['all_same_status'],
            baseline_execution_id=data['baseline_execution_id'],
            cost_spread_micro_usd=data['cost_spread_micro_usd'],
            token_spread=data['token_spread'],
            differing_output_stages=[] if 'differing_output_stages' not in data or data['differing_output_stages'] is None else list(data['differing_output_stages']),
            duration_spread_ms=None if 'duration_spread_ms' not in data or data['duration_spread_ms'] is None else data['duration_spread_ms'],
            fastest_execution_id=None if 'fastest_execution_id' not in data or data['fastest_execution_id'] is None else data['fastest_execution_id'],
            highest_cost_execution_id=None if 'highest_cost_execution_id' not in data or data['highest_cost_execution_id'] is None else data['highest_cost_execution_id'],
            lowest_cost_execution_id=None if 'lowest_cost_execution_id' not in data or data['lowest_cost_execution_id'] is None else data['lowest_cost_execution_id'],
            output_diffs=[] if 'output_diffs' not in data or data['output_diffs'] is None else [ExecutionComparisonOutputDiff.from_dict(_item) for _item in data['output_diffs']],
            slowest_execution_id=None if 'slowest_execution_id' not in data or data['slowest_execution_id'] is None else data['slowest_execution_id'],
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['all_same_status'] = self.all_same_status
        out['baseline_execution_id'] = self.baseline_execution_id
        out['cost_spread_micro_usd'] = self.cost_spread_micro_usd
        out['token_spread'] = self.token_spread
        out['differing_output_stages'] = list(self.differing_output_stages)
        if self.duration_spread_ms is not None:
            out['duration_spread_ms'] = self.duration_spread_ms
        if self.fastest_execution_id is not None:
            out['fastest_execution_id'] = self.fastest_execution_id
        if self.highest_cost_execution_id is not None:
            out['highest_cost_execution_id'] = self.highest_cost_execution_id
        if self.lowest_cost_execution_id is not None:
            out['lowest_cost_execution_id'] = self.lowest_cost_execution_id
        out['output_diffs'] = [_item.to_dict() for _item in self.output_diffs]
        if self.slowest_execution_id is not None:
            out['slowest_execution_id'] = self.slowest_execution_id
        return out


@dataclass(frozen=True)
class ExecutionComparisonItem:
    """One execution's comparison entry in `GET /api/v1/executions/compare`."""

    completed_stages: int
    cost_micro_usd: int
    execution_id: str
    failed_stages: int
    gateway_settled_micro_usd: int
    stage_count: int
    status: ExecutionStatus
    steering_count: int
    submitted_at_ms: int
    total_cache_read_tokens: int
    total_cache_write_tokens: int
    total_input_tokens: int
    total_output_tokens: int
    total_tokens: int
    workflow_name: str
    duration_ms: int | None = None
    error: str | None = None
    finished_at_ms: int | None = None
    outputs: dict[str, Any] | None = None
    stages: list[ExecutionComparisonStageSummary] = field(default_factory=list)
    started_at_ms: int | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ExecutionComparisonItem:
        return cls(
            completed_stages=data['completed_stages'],
            cost_micro_usd=data['cost_micro_usd'],
            execution_id=data['execution_id'],
            failed_stages=data['failed_stages'],
            gateway_settled_micro_usd=data['gateway_settled_micro_usd'],
            stage_count=data['stage_count'],
            status=data['status'],
            steering_count=data['steering_count'],
            submitted_at_ms=data['submitted_at_ms'],
            total_cache_read_tokens=data['total_cache_read_tokens'],
            total_cache_write_tokens=data['total_cache_write_tokens'],
            total_input_tokens=data['total_input_tokens'],
            total_output_tokens=data['total_output_tokens'],
            total_tokens=data['total_tokens'],
            workflow_name=data['workflow_name'],
            duration_ms=None if 'duration_ms' not in data or data['duration_ms'] is None else data['duration_ms'],
            error=None if 'error' not in data or data['error'] is None else data['error'],
            finished_at_ms=None if 'finished_at_ms' not in data or data['finished_at_ms'] is None else data['finished_at_ms'],
            outputs=None if 'outputs' not in data or data['outputs'] is None else (None if data['outputs'] is None else dict(data['outputs'])),
            stages=[] if 'stages' not in data or data['stages'] is None else [ExecutionComparisonStageSummary.from_dict(_item) for _item in data['stages']],
            started_at_ms=None if 'started_at_ms' not in data or data['started_at_ms'] is None else data['started_at_ms'],
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['completed_stages'] = self.completed_stages
        out['cost_micro_usd'] = self.cost_micro_usd
        out['execution_id'] = self.execution_id
        out['failed_stages'] = self.failed_stages
        out['gateway_settled_micro_usd'] = self.gateway_settled_micro_usd
        out['stage_count'] = self.stage_count
        out['status'] = self.status
        out['steering_count'] = self.steering_count
        out['submitted_at_ms'] = self.submitted_at_ms
        out['total_cache_read_tokens'] = self.total_cache_read_tokens
        out['total_cache_write_tokens'] = self.total_cache_write_tokens
        out['total_input_tokens'] = self.total_input_tokens
        out['total_output_tokens'] = self.total_output_tokens
        out['total_tokens'] = self.total_tokens
        out['workflow_name'] = self.workflow_name
        if self.duration_ms is not None:
            out['duration_ms'] = self.duration_ms
        if self.error is not None:
            out['error'] = self.error
        if self.finished_at_ms is not None:
            out['finished_at_ms'] = self.finished_at_ms
        if self.outputs is not None:
            out['outputs'] = (None if self.outputs is None else dict(self.outputs))
        out['stages'] = [_item.to_dict() for _item in self.stages]
        if self.started_at_ms is not None:
            out['started_at_ms'] = self.started_at_ms
        return out


@dataclass(frozen=True)
class ExecutionComparisonOutputDiff:
    """Per-stage output diff across compared executions."""

    identical: bool
    stage: str
    values: dict[str, Any]

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ExecutionComparisonOutputDiff:
        return cls(
            identical=data['identical'],
            stage=data['stage'],
            values=dict(data['values']),
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['identical'] = self.identical
        out['stage'] = self.stage
        out['values'] = dict(self.values)
        return out


@dataclass(frozen=True)
class ExecutionComparisonResponse:
    """Response body of `GET /api/v1/executions/compare`."""

    delta: ExecutionComparisonDelta
    executions: list[ExecutionComparisonItem]

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ExecutionComparisonResponse:
        return cls(
            delta=ExecutionComparisonDelta.from_dict(data['delta']),
            executions=[ExecutionComparisonItem.from_dict(_item) for _item in data['executions']],
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['delta'] = self.delta.to_dict()
        out['executions'] = [_item.to_dict() for _item in self.executions]
        return out


@dataclass(frozen=True)
class ExecutionComparisonStageSummary:
    """Per-stage comparison summary inside `ExecutionComparisonItem`."""

    cost_micro_usd: int
    input_tokens: int
    output_tokens: int
    stage: str
    status: str
    model_reported: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ExecutionComparisonStageSummary:
        return cls(
            cost_micro_usd=data['cost_micro_usd'],
            input_tokens=data['input_tokens'],
            output_tokens=data['output_tokens'],
            stage=data['stage'],
            status=data['status'],
            model_reported=None if 'model_reported' not in data or data['model_reported'] is None else data['model_reported'],
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['cost_micro_usd'] = self.cost_micro_usd
        out['input_tokens'] = self.input_tokens
        out['output_tokens'] = self.output_tokens
        out['stage'] = self.stage
        out['status'] = self.status
        if self.model_reported is not None:
            out['model_reported'] = self.model_reported
        return out


@dataclass(frozen=True)
class ExecutionDiffResponse:
    """Response body of `GET /api/v1/executions/{id}/diff`."""

    available: bool
    execution_id: str
    base_commit: str | None = None
    changed_files: list[str] = field(default_factory=list)
    diff: str = ''
    head_commit: str | None = None
    parked_ref: str | None = None
    total_bytes: int | None = None
    truncated: bool = False
    unavailable_reason: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ExecutionDiffResponse:
        return cls(
            available=data['available'],
            execution_id=data['execution_id'],
            base_commit=None if 'base_commit' not in data or data['base_commit'] is None else data['base_commit'],
            changed_files=[] if 'changed_files' not in data or data['changed_files'] is None else list(data['changed_files']),
            diff='' if 'diff' not in data or data['diff'] is None else data['diff'],
            head_commit=None if 'head_commit' not in data or data['head_commit'] is None else data['head_commit'],
            parked_ref=None if 'parked_ref' not in data or data['parked_ref'] is None else data['parked_ref'],
            total_bytes=None if 'total_bytes' not in data or data['total_bytes'] is None else data['total_bytes'],
            truncated=False if 'truncated' not in data or data['truncated'] is None else data['truncated'],
            unavailable_reason=None if 'unavailable_reason' not in data or data['unavailable_reason'] is None else data['unavailable_reason'],
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['available'] = self.available
        out['execution_id'] = self.execution_id
        if self.base_commit is not None:
            out['base_commit'] = self.base_commit
        out['changed_files'] = list(self.changed_files)
        out['diff'] = self.diff
        if self.head_commit is not None:
            out['head_commit'] = self.head_commit
        if self.parked_ref is not None:
            out['parked_ref'] = self.parked_ref
        if self.total_bytes is not None:
            out['total_bytes'] = self.total_bytes
        out['truncated'] = self.truncated
        if self.unavailable_reason is not None:
            out['unavailable_reason'] = self.unavailable_reason
        return out


@dataclass(frozen=True)
class ExecutionEscrowSummary:
    """Real-time execution-scoped budget & gateway slice escrow telemetry."""

    elapsed_ms: int
    execution_id: str
    active_slices: int = 0
    burn_rate_microdollars_per_min: int = 0
    ceiling_microdollars: int | None = None
    frozen: bool = False
    frozen_reason: str | None = None
    remaining_microdollars: int | None = None
    reserved_microdollars: int = 0
    scopes: list[EscrowScopeSnapshot] = field(default_factory=list)
    settled_microdollars: int = 0
    slices: list[EscrowSliceSnapshot] = field(default_factory=list)
    token_ceiling: int | None = None
    tokens_remaining: int | None = None
    tokens_reserved: int = 0
    tokens_settled: int = 0

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ExecutionEscrowSummary:
        return cls(
            elapsed_ms=data['elapsed_ms'],
            execution_id=data['execution_id'],
            active_slices=0 if 'active_slices' not in data or data['active_slices'] is None else data['active_slices'],
            burn_rate_microdollars_per_min=0 if 'burn_rate_microdollars_per_min' not in data or data['burn_rate_microdollars_per_min'] is None else data['burn_rate_microdollars_per_min'],
            ceiling_microdollars=None if 'ceiling_microdollars' not in data or data['ceiling_microdollars'] is None else data['ceiling_microdollars'],
            frozen=False if 'frozen' not in data or data['frozen'] is None else data['frozen'],
            frozen_reason=None if 'frozen_reason' not in data or data['frozen_reason'] is None else data['frozen_reason'],
            remaining_microdollars=None if 'remaining_microdollars' not in data or data['remaining_microdollars'] is None else data['remaining_microdollars'],
            reserved_microdollars=0 if 'reserved_microdollars' not in data or data['reserved_microdollars'] is None else data['reserved_microdollars'],
            scopes=[] if 'scopes' not in data or data['scopes'] is None else [EscrowScopeSnapshot.from_dict(_item) for _item in data['scopes']],
            settled_microdollars=0 if 'settled_microdollars' not in data or data['settled_microdollars'] is None else data['settled_microdollars'],
            slices=[] if 'slices' not in data or data['slices'] is None else [EscrowSliceSnapshot.from_dict(_item) for _item in data['slices']],
            token_ceiling=None if 'token_ceiling' not in data or data['token_ceiling'] is None else data['token_ceiling'],
            tokens_remaining=None if 'tokens_remaining' not in data or data['tokens_remaining'] is None else data['tokens_remaining'],
            tokens_reserved=0 if 'tokens_reserved' not in data or data['tokens_reserved'] is None else data['tokens_reserved'],
            tokens_settled=0 if 'tokens_settled' not in data or data['tokens_settled'] is None else data['tokens_settled'],
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['elapsed_ms'] = self.elapsed_ms
        out['execution_id'] = self.execution_id
        out['active_slices'] = self.active_slices
        out['burn_rate_microdollars_per_min'] = self.burn_rate_microdollars_per_min
        if self.ceiling_microdollars is not None:
            out['ceiling_microdollars'] = self.ceiling_microdollars
        out['frozen'] = self.frozen
        if self.frozen_reason is not None:
            out['frozen_reason'] = self.frozen_reason
        if self.remaining_microdollars is not None:
            out['remaining_microdollars'] = self.remaining_microdollars
        out['reserved_microdollars'] = self.reserved_microdollars
        out['scopes'] = [_item.to_dict() for _item in self.scopes]
        out['settled_microdollars'] = self.settled_microdollars
        out['slices'] = [_item.to_dict() for _item in self.slices]
        if self.token_ceiling is not None:
            out['token_ceiling'] = self.token_ceiling
        if self.tokens_remaining is not None:
            out['tokens_remaining'] = self.tokens_remaining
        out['tokens_reserved'] = self.tokens_reserved
        out['tokens_settled'] = self.tokens_settled
        return out


@dataclass(frozen=True)
class ExecutionGraph:
    """Response body of `GET /api/v1/executions/{id}/graph`."""

    edges: list[GraphEdge]
    elapsed_ms: int
    execution_id: str
    is_cyclic: bool
    loops: list[GraphLoop]
    nodes: list[GraphNode]
    paused: bool
    pending_approvals: list[GraphPendingApproval]
    running_cost_micro_usd: int
    stats: GraphStats
    status: str
    submitted_at_ms: int
    workflow_name: str
    error: str | None = None
    escrow: ExecutionEscrowSummary | None = None
    finished_at_ms: int | None = None
    pause_reason: str | None = None
    started_at_ms: int | None = None
    workspace: GraphWorkspaceActions | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ExecutionGraph:
        return cls(
            edges=[GraphEdge.from_dict(_item) for _item in data['edges']],
            elapsed_ms=data['elapsed_ms'],
            execution_id=data['execution_id'],
            is_cyclic=data['is_cyclic'],
            loops=[GraphLoop.from_dict(_item) for _item in data['loops']],
            nodes=[GraphNode.from_dict(_item) for _item in data['nodes']],
            paused=data['paused'],
            pending_approvals=[GraphPendingApproval.from_dict(_item) for _item in data['pending_approvals']],
            running_cost_micro_usd=data['running_cost_micro_usd'],
            stats=GraphStats.from_dict(data['stats']),
            status=data['status'],
            submitted_at_ms=data['submitted_at_ms'],
            workflow_name=data['workflow_name'],
            error=None if 'error' not in data or data['error'] is None else data['error'],
            escrow=None if 'escrow' not in data or data['escrow'] is None else (None if data['escrow'] is None else ExecutionEscrowSummary.from_dict(data['escrow'])),
            finished_at_ms=None if 'finished_at_ms' not in data or data['finished_at_ms'] is None else data['finished_at_ms'],
            pause_reason=None if 'pause_reason' not in data or data['pause_reason'] is None else data['pause_reason'],
            started_at_ms=None if 'started_at_ms' not in data or data['started_at_ms'] is None else data['started_at_ms'],
            workspace=None if 'workspace' not in data or data['workspace'] is None else (None if data['workspace'] is None else GraphWorkspaceActions.from_dict(data['workspace'])),
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['edges'] = [_item.to_dict() for _item in self.edges]
        out['elapsed_ms'] = self.elapsed_ms
        out['execution_id'] = self.execution_id
        out['is_cyclic'] = self.is_cyclic
        out['loops'] = [_item.to_dict() for _item in self.loops]
        out['nodes'] = [_item.to_dict() for _item in self.nodes]
        out['paused'] = self.paused
        out['pending_approvals'] = [_item.to_dict() for _item in self.pending_approvals]
        out['running_cost_micro_usd'] = self.running_cost_micro_usd
        out['stats'] = self.stats.to_dict()
        out['status'] = self.status
        out['submitted_at_ms'] = self.submitted_at_ms
        out['workflow_name'] = self.workflow_name
        if self.error is not None:
            out['error'] = self.error
        if self.escrow is not None:
            out['escrow'] = (None if self.escrow is None else self.escrow.to_dict())
        if self.finished_at_ms is not None:
            out['finished_at_ms'] = self.finished_at_ms
        if self.pause_reason is not None:
            out['pause_reason'] = self.pause_reason
        if self.started_at_ms is not None:
            out['started_at_ms'] = self.started_at_ms
        if self.workspace is not None:
            out['workspace'] = (None if self.workspace is None else self.workspace.to_dict())
        return out


@dataclass(frozen=True)
class ExecutionProgramIdentity:
    """Checked execution-program identity attached to `ExecutionRecord`."""

    program_hash: str
    schema_version: int
    workflow_class: WorkflowClassIdentity

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ExecutionProgramIdentity:
        return cls(
            program_hash=data['program_hash'],
            schema_version=data['schema_version'],
            workflow_class=WorkflowClassIdentity.from_dict(data['workflow_class']),
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['program_hash'] = self.program_hash
        out['schema_version'] = self.schema_version
        out['workflow_class'] = self.workflow_class.to_dict()
        return out


@dataclass(frozen=True)
class ExecutionRecord:
    """Execution lifecycle record returned by `GET /api/v1/executions` and `GET /api/v1/executions/{id}`."""

    id: str
    status: ExecutionStatus
    submitted_at_ms: int
    worker_id: str
    workflow_name: str
    agent_invocation_graph: Any = None
    capsule_networks: list[ExecutionStageCapsuleNetwork] = field(default_factory=list)
    child_cost_micro_usd: int = 0
    error: str | None = None
    evidence: Any = None
    execution_program: ExecutionProgramIdentity | None = None
    finished_at_ms: int | None = None
    metering: Any = None
    outputs: dict[str, Any] | None = None
    pause_reason: str | None = None
    routing: list[RoutingDecision] = field(default_factory=list)
    running_cost_micro_usd: int = 0
    started_at_ms: int | None = None
    target: Any = None
    warnings: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ExecutionRecord:
        return cls(
            id=data['id'],
            status=data['status'],
            submitted_at_ms=data['submitted_at_ms'],
            worker_id=data['worker_id'],
            workflow_name=data['workflow_name'],
            agent_invocation_graph=None if 'agent_invocation_graph' not in data or data['agent_invocation_graph'] is None else data['agent_invocation_graph'],
            capsule_networks=[] if 'capsule_networks' not in data or data['capsule_networks'] is None else [ExecutionStageCapsuleNetwork.from_dict(_item) for _item in data['capsule_networks']],
            child_cost_micro_usd=0 if 'child_cost_micro_usd' not in data or data['child_cost_micro_usd'] is None else data['child_cost_micro_usd'],
            error=None if 'error' not in data or data['error'] is None else data['error'],
            evidence=None if 'evidence' not in data or data['evidence'] is None else data['evidence'],
            execution_program=None if 'execution_program' not in data or data['execution_program'] is None else (None if data['execution_program'] is None else ExecutionProgramIdentity.from_dict(data['execution_program'])),
            finished_at_ms=None if 'finished_at_ms' not in data or data['finished_at_ms'] is None else data['finished_at_ms'],
            metering=None if 'metering' not in data or data['metering'] is None else data['metering'],
            outputs=None if 'outputs' not in data or data['outputs'] is None else (None if data['outputs'] is None else dict(data['outputs'])),
            pause_reason=None if 'pause_reason' not in data or data['pause_reason'] is None else data['pause_reason'],
            routing=[] if 'routing' not in data or data['routing'] is None else [RoutingDecision.from_dict(_item) for _item in data['routing']],
            running_cost_micro_usd=0 if 'running_cost_micro_usd' not in data or data['running_cost_micro_usd'] is None else data['running_cost_micro_usd'],
            started_at_ms=None if 'started_at_ms' not in data or data['started_at_ms'] is None else data['started_at_ms'],
            target=None if 'target' not in data or data['target'] is None else data['target'],
            warnings=[] if 'warnings' not in data or data['warnings'] is None else list(data['warnings']),
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['id'] = self.id
        out['status'] = self.status
        out['submitted_at_ms'] = self.submitted_at_ms
        out['worker_id'] = self.worker_id
        out['workflow_name'] = self.workflow_name
        if self.agent_invocation_graph is not None:
            out['agent_invocation_graph'] = self.agent_invocation_graph
        out['capsule_networks'] = [_item.to_dict() for _item in self.capsule_networks]
        out['child_cost_micro_usd'] = self.child_cost_micro_usd
        if self.error is not None:
            out['error'] = self.error
        if self.evidence is not None:
            out['evidence'] = self.evidence
        if self.execution_program is not None:
            out['execution_program'] = (None if self.execution_program is None else self.execution_program.to_dict())
        if self.finished_at_ms is not None:
            out['finished_at_ms'] = self.finished_at_ms
        if self.metering is not None:
            out['metering'] = self.metering
        if self.outputs is not None:
            out['outputs'] = (None if self.outputs is None else dict(self.outputs))
        if self.pause_reason is not None:
            out['pause_reason'] = self.pause_reason
        out['routing'] = [_item.to_dict() for _item in self.routing]
        out['running_cost_micro_usd'] = self.running_cost_micro_usd
        if self.started_at_ms is not None:
            out['started_at_ms'] = self.started_at_ms
        if self.target is not None:
            out['target'] = self.target
        out['warnings'] = list(self.warnings)
        return out


@dataclass(frozen=True)
class ExecutionStageCapsuleNetwork:
    """Declared capsule network row attached to `ExecutionRecord.capsule_networks`."""

    capsule_id: str
    network: CapsuleNetworkPosture
    stage: str

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ExecutionStageCapsuleNetwork:
        return cls(
            capsule_id=data['capsule_id'],
            network=parse_capsule_network_posture(data['network']),
            stage=data['stage'],
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['capsule_id'] = self.capsule_id
        out['network'] = self.network.to_dict()
        out['stage'] = self.stage
        return out


@dataclass(frozen=True)
class ExecutionTimelineResponse:
    """Response body of `GET /api/v1/executions/{id}/timeline`."""

    elapsed_ms: int
    escrow: ExecutionEscrowSummary
    events: list[CockpitTimelineEvent]
    execution_id: str
    stage_logs: list[StageLogTail]
    status: str
    workflow_name: str

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ExecutionTimelineResponse:
        return cls(
            elapsed_ms=data['elapsed_ms'],
            escrow=ExecutionEscrowSummary.from_dict(data['escrow']),
            events=[CockpitTimelineEvent.from_dict(_item) for _item in data['events']],
            execution_id=data['execution_id'],
            stage_logs=[StageLogTail.from_dict(_item) for _item in data['stage_logs']],
            status=data['status'],
            workflow_name=data['workflow_name'],
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['elapsed_ms'] = self.elapsed_ms
        out['escrow'] = self.escrow.to_dict()
        out['events'] = [_item.to_dict() for _item in self.events]
        out['execution_id'] = self.execution_id
        out['stage_logs'] = [_item.to_dict() for _item in self.stage_logs]
        out['status'] = self.status
        out['workflow_name'] = self.workflow_name
        return out


@dataclass(frozen=True)
class ExecutionWorkspaceIdentity:
    """Workspace identity provenance attached to `ParkedExecution`."""

    backend: str
    execution_id: str
    schema_version: int
    author: str | None = None
    base_commit_sha: str | None = None
    base_ref: str | None = None
    invocation_id: str | None = None
    stage_name: str | None = None
    target_commit_sha: str | None = None
    target_ref: str | None = None
    workspace_commit_sha: str | None = None
    workspace_ref: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ExecutionWorkspaceIdentity:
        return cls(
            backend=data['backend'],
            execution_id=data['execution_id'],
            schema_version=data['schema_version'],
            author=None if 'author' not in data or data['author'] is None else data['author'],
            base_commit_sha=None if 'base_commit_sha' not in data or data['base_commit_sha'] is None else data['base_commit_sha'],
            base_ref=None if 'base_ref' not in data or data['base_ref'] is None else data['base_ref'],
            invocation_id=None if 'invocation_id' not in data or data['invocation_id'] is None else data['invocation_id'],
            stage_name=None if 'stage_name' not in data or data['stage_name'] is None else data['stage_name'],
            target_commit_sha=None if 'target_commit_sha' not in data or data['target_commit_sha'] is None else data['target_commit_sha'],
            target_ref=None if 'target_ref' not in data or data['target_ref'] is None else data['target_ref'],
            workspace_commit_sha=None if 'workspace_commit_sha' not in data or data['workspace_commit_sha'] is None else data['workspace_commit_sha'],
            workspace_ref=None if 'workspace_ref' not in data or data['workspace_ref'] is None else data['workspace_ref'],
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['backend'] = self.backend
        out['execution_id'] = self.execution_id
        out['schema_version'] = self.schema_version
        if self.author is not None:
            out['author'] = self.author
        if self.base_commit_sha is not None:
            out['base_commit_sha'] = self.base_commit_sha
        if self.base_ref is not None:
            out['base_ref'] = self.base_ref
        if self.invocation_id is not None:
            out['invocation_id'] = self.invocation_id
        if self.stage_name is not None:
            out['stage_name'] = self.stage_name
        if self.target_commit_sha is not None:
            out['target_commit_sha'] = self.target_commit_sha
        if self.target_ref is not None:
            out['target_ref'] = self.target_ref
        if self.workspace_commit_sha is not None:
            out['workspace_commit_sha'] = self.workspace_commit_sha
        if self.workspace_ref is not None:
            out['workspace_ref'] = self.workspace_ref
        return out


@dataclass(frozen=True)
class ExternalInputAppendRequest:
    """Side-channel external input row accepted on submission or `POST /api/v1/executions/{id}/external-inputs`."""

    channel: str
    text: str
    input_id: str | None = None
    payload: Any = None
    source: str | None = None
    target_stage: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ExternalInputAppendRequest:
        return cls(
            channel=data['channel'],
            text=data['text'],
            input_id=None if 'input_id' not in data or data['input_id'] is None else data['input_id'],
            payload=None if 'payload' not in data or data['payload'] is None else data['payload'],
            source=None if 'source' not in data or data['source'] is None else data['source'],
            target_stage=None if 'target_stage' not in data or data['target_stage'] is None else data['target_stage'],
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['channel'] = self.channel
        out['text'] = self.text
        if self.input_id is not None:
            out['input_id'] = self.input_id
        if self.payload is not None:
            out['payload'] = self.payload
        if self.source is not None:
            out['source'] = self.source
        if self.target_stage is not None:
            out['target_stage'] = self.target_stage
        return out


@dataclass(frozen=True)
class GraphEdge:
    """One directed edge in `GET /api/v1/executions/{id}/graph`."""

    active: bool
    from_: str
    kind: str
    to: str
    traversed_count: int
    label: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> GraphEdge:
        return cls(
            active=data['active'],
            from_=data['from'],
            kind=data['kind'],
            to=data['to'],
            traversed_count=data['traversed_count'],
            label=None if 'label' not in data or data['label'] is None else data['label'],
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['active'] = self.active
        out['from'] = self.from_
        out['kind'] = self.kind
        out['to'] = self.to
        out['traversed_count'] = self.traversed_count
        if self.label is not None:
            out['label'] = self.label
        return out


@dataclass(frozen=True)
class GraphLoop:
    """One review-loop summary in `GET /api/v1/executions/{id}/graph`."""

    active: bool
    current_iteration: int
    id: str
    max_iterations: int
    reviewer_stage: str
    worker_stage: str

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> GraphLoop:
        return cls(
            active=data['active'],
            current_iteration=data['current_iteration'],
            id=data['id'],
            max_iterations=data['max_iterations'],
            reviewer_stage=data['reviewer_stage'],
            worker_stage=data['worker_stage'],
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['active'] = self.active
        out['current_iteration'] = self.current_iteration
        out['id'] = self.id
        out['max_iterations'] = self.max_iterations
        out['reviewer_stage'] = self.reviewer_stage
        out['worker_stage'] = self.worker_stage
        return out


@dataclass(frozen=True)
class GraphNode:
    """One node in `GET /api/v1/executions/{id}/graph`."""

    agent: str
    id: str
    iterations: int
    kind: str
    state: str
    approval_required: bool = False
    attempt_id: str | None = None
    duration_ms: int | None = None
    in_loop: str | None = None
    live_preview: str | None = None
    sandbox: str | None = None
    worker_id: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> GraphNode:
        return cls(
            agent=data['agent'],
            id=data['id'],
            iterations=data['iterations'],
            kind=data['kind'],
            state=data['state'],
            approval_required=False if 'approval_required' not in data or data['approval_required'] is None else data['approval_required'],
            attempt_id=None if 'attempt_id' not in data or data['attempt_id'] is None else data['attempt_id'],
            duration_ms=None if 'duration_ms' not in data or data['duration_ms'] is None else data['duration_ms'],
            in_loop=None if 'in_loop' not in data or data['in_loop'] is None else data['in_loop'],
            live_preview=None if 'live_preview' not in data or data['live_preview'] is None else data['live_preview'],
            sandbox=None if 'sandbox' not in data or data['sandbox'] is None else data['sandbox'],
            worker_id=None if 'worker_id' not in data or data['worker_id'] is None else data['worker_id'],
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['agent'] = self.agent
        out['id'] = self.id
        out['iterations'] = self.iterations
        out['kind'] = self.kind
        out['state'] = self.state
        out['approval_required'] = self.approval_required
        if self.attempt_id is not None:
            out['attempt_id'] = self.attempt_id
        if self.duration_ms is not None:
            out['duration_ms'] = self.duration_ms
        if self.in_loop is not None:
            out['in_loop'] = self.in_loop
        if self.live_preview is not None:
            out['live_preview'] = self.live_preview
        if self.sandbox is not None:
            out['sandbox'] = self.sandbox
        if self.worker_id is not None:
            out['worker_id'] = self.worker_id
        return out


@dataclass(frozen=True)
class GraphPendingApproval:
    """Pending approval summary attached to `GET /api/v1/executions/{id}/graph`."""

    assignment_id: str
    stage_name: str
    reason: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> GraphPendingApproval:
        return cls(
            assignment_id=data['assignment_id'],
            stage_name=data['stage_name'],
            reason=None if 'reason' not in data or data['reason'] is None else data['reason'],
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['assignment_id'] = self.assignment_id
        out['stage_name'] = self.stage_name
        if self.reason is not None:
            out['reason'] = self.reason
        return out


@dataclass(frozen=True)
class GraphStats:
    """Cluster + execution stage counts embedded in `GET /api/v1/executions/{id}/graph`."""

    active_assignments: int
    active_stages: int
    completed_stages: int
    failed_stages: int
    slots_total: int
    total_stages: int
    workers_alive: int

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> GraphStats:
        return cls(
            active_assignments=data['active_assignments'],
            active_stages=data['active_stages'],
            completed_stages=data['completed_stages'],
            failed_stages=data['failed_stages'],
            slots_total=data['slots_total'],
            total_stages=data['total_stages'],
            workers_alive=data['workers_alive'],
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['active_assignments'] = self.active_assignments
        out['active_stages'] = self.active_stages
        out['completed_stages'] = self.completed_stages
        out['failed_stages'] = self.failed_stages
        out['slots_total'] = self.slots_total
        out['total_stages'] = self.total_stages
        out['workers_alive'] = self.workers_alive
        return out


@dataclass(frozen=True)
class GraphWorkspaceActions:
    """Compact workspace action availability embedded in `GET /api/v1/executions/{id}/graph`."""

    can_park: bool
    can_promote: bool
    has_candidate: bool
    parked: bool
    parking_status: str
    promotion_status: str
    parked_ref: str | None = None
    parking_blockers: list[str] = field(default_factory=list)
    promotion_blockers: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> GraphWorkspaceActions:
        return cls(
            can_park=data['can_park'],
            can_promote=data['can_promote'],
            has_candidate=data['has_candidate'],
            parked=data['parked'],
            parking_status=data['parking_status'],
            promotion_status=data['promotion_status'],
            parked_ref=None if 'parked_ref' not in data or data['parked_ref'] is None else data['parked_ref'],
            parking_blockers=[] if 'parking_blockers' not in data or data['parking_blockers'] is None else list(data['parking_blockers']),
            promotion_blockers=[] if 'promotion_blockers' not in data or data['promotion_blockers'] is None else list(data['promotion_blockers']),
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['can_park'] = self.can_park
        out['can_promote'] = self.can_promote
        out['has_candidate'] = self.has_candidate
        out['parked'] = self.parked
        out['parking_status'] = self.parking_status
        out['promotion_status'] = self.promotion_status
        if self.parked_ref is not None:
            out['parked_ref'] = self.parked_ref
        out['parking_blockers'] = list(self.parking_blockers)
        out['promotion_blockers'] = list(self.promotion_blockers)
        return out


@dataclass(frozen=True)
class HealthSnapshot:
    """Response body of `GET /api/v1/health`."""

    last_updated_millis: int
    subsystems: list[tuple[SubsystemId, SubsystemHealth]]

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> HealthSnapshot:
        return cls(
            last_updated_millis=data['last_updated_millis'],
            subsystems=[(_item[0], parse_subsystem_health(_item[1])) for _item in data['subsystems']],
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['last_updated_millis'] = self.last_updated_millis
        out['subsystems'] = [[_item[0], _item[1].to_dict()] for _item in self.subsystems]
        return out


@dataclass(frozen=True)
class LedgerEvent:
    """Payload of `event: ledger` SSE frames from `GET /api/v1/events`."""

    assignment_id: str
    execution_id: str
    new_status: AssignmentStatus
    stage_name: str
    output: Any = None
    terminal_charge: Any = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> LedgerEvent:
        return cls(
            assignment_id=data['assignment_id'],
            execution_id=data['execution_id'],
            new_status=parse_assignment_status(data['new_status']),
            stage_name=data['stage_name'],
            output=None if 'output' not in data or data['output'] is None else data['output'],
            terminal_charge=None if 'terminal_charge' not in data or data['terminal_charge'] is None else data['terminal_charge'],
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['assignment_id'] = self.assignment_id
        out['execution_id'] = self.execution_id
        out['new_status'] = self.new_status.to_dict()
        out['stage_name'] = self.stage_name
        if self.output is not None:
            out['output'] = self.output
        if self.terminal_charge is not None:
            out['terminal_charge'] = self.terminal_charge
        return out


@dataclass(frozen=True)
class NodeBudgetCeilings:
    """Node-wide capsule budget ceilings in `GET /api/v1/deployment/facts`."""

    output_bytes: int
    work_delta_bytes: int
    work_delta_entries: int
    capsule_memory_bytes: int | None = None
    capsule_process_count: int | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> NodeBudgetCeilings:
        return cls(
            output_bytes=data['output_bytes'],
            work_delta_bytes=data['work_delta_bytes'],
            work_delta_entries=data['work_delta_entries'],
            capsule_memory_bytes=None if 'capsule_memory_bytes' not in data or data['capsule_memory_bytes'] is None else data['capsule_memory_bytes'],
            capsule_process_count=None if 'capsule_process_count' not in data or data['capsule_process_count'] is None else data['capsule_process_count'],
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['output_bytes'] = self.output_bytes
        out['work_delta_bytes'] = self.work_delta_bytes
        out['work_delta_entries'] = self.work_delta_entries
        if self.capsule_memory_bytes is not None:
            out['capsule_memory_bytes'] = self.capsule_memory_bytes
        if self.capsule_process_count is not None:
            out['capsule_process_count'] = self.capsule_process_count
        return out


@dataclass(frozen=True)
class OpError:
    """A typed operation error carried in an [`crate::OpEnvelope`]. Implements `std::error::Error` so a CLI handler can return it through `anyhow`, and the binary's `main` downcasts to recover the [`OpErrorCode`] and its exit code."""

    code: OpErrorCode
    message: str
    retryable: bool

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> OpError:
        return cls(
            code=data['code'],
            message=data['message'],
            retryable=data['retryable'],
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['code'] = self.code
        out['message'] = self.message
        out['retryable'] = self.retryable
        return out


@dataclass(frozen=True)
class ParkExecutionRequest:
    """Optional request body for `POST /api/v1/executions/{id}/park`."""

    ref_name: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ParkExecutionRequest:
        return cls(
            ref_name=None if 'ref_name' not in data or data['ref_name'] is None else data['ref_name'],
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        if self.ref_name is not None:
            out['ref_name'] = self.ref_name
        return out


@dataclass(frozen=True)
class ParkedExecution:
    """Response body of `POST /api/v1/executions/{id}/park`."""

    commit_sha: str
    parked_ref: str
    status: str
    identity: ExecutionWorkspaceIdentity | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ParkedExecution:
        return cls(
            commit_sha=data['commit_sha'],
            parked_ref=data['parked_ref'],
            status=data['status'],
            identity=None if 'identity' not in data or data['identity'] is None else (None if data['identity'] is None else ExecutionWorkspaceIdentity.from_dict(data['identity'])),
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['commit_sha'] = self.commit_sha
        out['parked_ref'] = self.parked_ref
        out['status'] = self.status
        if self.identity is not None:
            out['identity'] = (None if self.identity is None else self.identity.to_dict())
        return out


@dataclass(frozen=True)
class PauseExecutionRequest:
    """Optional request body for `POST /api/v1/executions/{id}/pause`."""

    reason: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> PauseExecutionRequest:
        return cls(
            reason=None if 'reason' not in data or data['reason'] is None else data['reason'],
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        if self.reason is not None:
            out['reason'] = self.reason
        return out


@dataclass(frozen=True)
class PauseExecutionResponse:
    """Response body of `POST /api/v1/executions/{id}/pause`."""

    already_paused: bool
    paused: bool
    status: str

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> PauseExecutionResponse:
        return cls(
            already_paused=data['already_paused'],
            paused=data['paused'],
            status=data['status'],
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['already_paused'] = self.already_paused
        out['paused'] = self.paused
        out['status'] = self.status
        return out


@dataclass(frozen=True)
class PendingApproval:
    """One parked assignment awaiting operator sign-off (`GET /api/v1/approvals`)."""

    assignment_id: str
    execution_id: str
    reason: str
    stage_name: str
    awaiting_since_ms: int | None = None
    capsule: PendingCapsuleGate | None = None
    expansion: PendingExpansionGate | None = None
    params: list[Any] = field(default_factory=list)
    target: Any = None
    workspace_effect: PendingWorkspaceEffectGate | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> PendingApproval:
        return cls(
            assignment_id=data['assignment_id'],
            execution_id=data['execution_id'],
            reason=data['reason'],
            stage_name=data['stage_name'],
            awaiting_since_ms=None if 'awaiting_since_ms' not in data or data['awaiting_since_ms'] is None else data['awaiting_since_ms'],
            capsule=None if 'capsule' not in data or data['capsule'] is None else (None if data['capsule'] is None else PendingCapsuleGate.from_dict(data['capsule'])),
            expansion=None if 'expansion' not in data or data['expansion'] is None else (None if data['expansion'] is None else PendingExpansionGate.from_dict(data['expansion'])),
            params=[] if 'params' not in data or data['params'] is None else list(data['params']),
            target=None if 'target' not in data or data['target'] is None else data['target'],
            workspace_effect=None if 'workspace_effect' not in data or data['workspace_effect'] is None else (None if data['workspace_effect'] is None else PendingWorkspaceEffectGate.from_dict(data['workspace_effect'])),
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['assignment_id'] = self.assignment_id
        out['execution_id'] = self.execution_id
        out['reason'] = self.reason
        out['stage_name'] = self.stage_name
        if self.awaiting_since_ms is not None:
            out['awaiting_since_ms'] = self.awaiting_since_ms
        if self.capsule is not None:
            out['capsule'] = (None if self.capsule is None else self.capsule.to_dict())
        if self.expansion is not None:
            out['expansion'] = (None if self.expansion is None else self.expansion.to_dict())
        out['params'] = list(self.params)
        if self.target is not None:
            out['target'] = self.target
        if self.workspace_effect is not None:
            out['workspace_effect'] = (None if self.workspace_effect is None else self.workspace_effect.to_dict())
        return out


@dataclass(frozen=True)
class PendingCapsuleGate:
    """Capsule detail attached to a pending approval gate."""

    argv: list[str]
    capsule_id: str
    environment_id: str
    network: CapsuleNetworkPosture
    work_tree_artifact_id: str
    produces_files: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> PendingCapsuleGate:
        return cls(
            argv=list(data['argv']),
            capsule_id=data['capsule_id'],
            environment_id=data['environment_id'],
            network=parse_capsule_network_posture(data['network']),
            work_tree_artifact_id=data['work_tree_artifact_id'],
            produces_files=[] if 'produces_files' not in data or data['produces_files'] is None else list(data['produces_files']),
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['argv'] = list(self.argv)
        out['capsule_id'] = self.capsule_id
        out['environment_id'] = self.environment_id
        out['network'] = self.network.to_dict()
        out['work_tree_artifact_id'] = self.work_tree_artifact_id
        out['produces_files'] = list(self.produces_files)
        return out


@dataclass(frozen=True)
class PendingExpansionGate:
    """Bounded-expansion detail attached to a pending approval gate."""

    iterations: int
    maximum: int
    path: str
    stage: str

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> PendingExpansionGate:
        return cls(
            iterations=data['iterations'],
            maximum=data['maximum'],
            path=data['path'],
            stage=data['stage'],
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['iterations'] = self.iterations
        out['maximum'] = self.maximum
        out['path'] = self.path
        out['stage'] = self.stage
        return out


@dataclass(frozen=True)
class PendingWorkspaceEffectGate:
    """Workspace-effect detail attached to a pending approval gate."""

    candidate_commit: str
    candidate_tree_id: str
    op: str
    target: str
    forge_base: str | None = None
    forge_remote: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> PendingWorkspaceEffectGate:
        return cls(
            candidate_commit=data['candidate_commit'],
            candidate_tree_id=data['candidate_tree_id'],
            op=data['op'],
            target=data['target'],
            forge_base=None if 'forge_base' not in data or data['forge_base'] is None else data['forge_base'],
            forge_remote=None if 'forge_remote' not in data or data['forge_remote'] is None else data['forge_remote'],
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['candidate_commit'] = self.candidate_commit
        out['candidate_tree_id'] = self.candidate_tree_id
        out['op'] = self.op
        out['target'] = self.target
        if self.forge_base is not None:
            out['forge_base'] = self.forge_base
        if self.forge_remote is not None:
            out['forge_remote'] = self.forge_remote
        return out


@dataclass(frozen=True)
class ProfileResourceCeiling:
    """Optional per-profile resource ceiling overrides in `GET /api/v1/deployment/facts`."""

    capsule_memory_bytes: int | None = None
    capsule_process_count: int | None = None
    output_bytes: int | None = None
    work_delta_bytes: int | None = None
    work_delta_entries: int | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ProfileResourceCeiling:
        return cls(
            capsule_memory_bytes=None if 'capsule_memory_bytes' not in data or data['capsule_memory_bytes'] is None else data['capsule_memory_bytes'],
            capsule_process_count=None if 'capsule_process_count' not in data or data['capsule_process_count'] is None else data['capsule_process_count'],
            output_bytes=None if 'output_bytes' not in data or data['output_bytes'] is None else data['output_bytes'],
            work_delta_bytes=None if 'work_delta_bytes' not in data or data['work_delta_bytes'] is None else data['work_delta_bytes'],
            work_delta_entries=None if 'work_delta_entries' not in data or data['work_delta_entries'] is None else data['work_delta_entries'],
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        if self.capsule_memory_bytes is not None:
            out['capsule_memory_bytes'] = self.capsule_memory_bytes
        if self.capsule_process_count is not None:
            out['capsule_process_count'] = self.capsule_process_count
        if self.output_bytes is not None:
            out['output_bytes'] = self.output_bytes
        if self.work_delta_bytes is not None:
            out['work_delta_bytes'] = self.work_delta_bytes
        if self.work_delta_entries is not None:
            out['work_delta_entries'] = self.work_delta_entries
        return out


@dataclass(frozen=True)
class ProgressEvent:
    """Payload of `event: progress` SSE frames from `GET /api/v1/events`."""

    assignment_id: str
    at_ms: int
    byte_offset: int
    execution_id: str
    preview: str
    stage_name: str
    dropped: int = 0

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ProgressEvent:
        return cls(
            assignment_id=data['assignment_id'],
            at_ms=data['at_ms'],
            byte_offset=data['byte_offset'],
            execution_id=data['execution_id'],
            preview=data['preview'],
            stage_name=data['stage_name'],
            dropped=0 if 'dropped' not in data or data['dropped'] is None else data['dropped'],
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['assignment_id'] = self.assignment_id
        out['at_ms'] = self.at_ms
        out['byte_offset'] = self.byte_offset
        out['execution_id'] = self.execution_id
        out['preview'] = self.preview
        out['stage_name'] = self.stage_name
        out['dropped'] = self.dropped
        return out


@dataclass(frozen=True)
class PromoteExecutionResponse:
    """Response body of `POST /api/v1/executions/{id}/promote`."""

    status: str

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> PromoteExecutionResponse:
        return cls(
            status=data['status'],
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['status'] = self.status
        return out


@dataclass(frozen=True)
class RejectExecutionRequest:
    """Request body for `POST /api/v1/executions/{id}/reject`."""

    assignment_id: str
    reason: str

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> RejectExecutionRequest:
        return cls(
            assignment_id=data['assignment_id'],
            reason=data['reason'],
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['assignment_id'] = self.assignment_id
        out['reason'] = self.reason
        return out


@dataclass(frozen=True)
class RejectExecutionResponse:
    """Response body of `POST /api/v1/executions/{id}/reject`."""

    status: str

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> RejectExecutionResponse:
        return cls(
            status=data['status'],
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['status'] = self.status
        return out


@dataclass(frozen=True)
class ResumeExecutionResponse:
    """Response body of `POST /api/v1/executions/{id}/resume`."""

    resumed: bool
    status: str

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ResumeExecutionResponse:
        return cls(
            resumed=data['resumed'],
            status=data['status'],
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['resumed'] = self.resumed
        out['status'] = self.status
        return out


@dataclass(frozen=True)
class RoutingDecision:
    """Branch routing decision recorded on `ExecutionRecord.routing`."""

    condition: str
    not_taken: list[str]
    taken: str

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> RoutingDecision:
        return cls(
            condition=data['condition'],
            not_taken=list(data['not_taken']),
            taken=data['taken'],
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['condition'] = self.condition
        out['not_taken'] = list(self.not_taken)
        out['taken'] = self.taken
        return out


@dataclass(frozen=True)
class SourceBundle:
    """Canonical self-verifying workflow source bundle accepted by `POST /api/v1/executions` and `POST /api/v1/ops/check`."""

    digest: str
    entry: str
    file_hashes: dict[str, str]
    files: dict[str, str]
    schema_version: int
    expected_program_hash: str | None = None
    subworkflows: dict[str, str] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SourceBundle:
        return cls(
            digest=data['digest'],
            entry=data['entry'],
            file_hashes=dict(data['file_hashes']),
            files=dict(data['files']),
            schema_version=data['schema_version'],
            expected_program_hash=None if 'expected_program_hash' not in data or data['expected_program_hash'] is None else data['expected_program_hash'],
            subworkflows={} if 'subworkflows' not in data or data['subworkflows'] is None else dict(data['subworkflows']),
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['digest'] = self.digest
        out['entry'] = self.entry
        out['file_hashes'] = dict(self.file_hashes)
        out['files'] = dict(self.files)
        out['schema_version'] = self.schema_version
        if self.expected_program_hash is not None:
            out['expected_program_hash'] = self.expected_program_hash
        out['subworkflows'] = dict(self.subworkflows)
        return out


@dataclass(frozen=True)
class StageCapsuleNetwork:
    """One stage's capsule network, as the `check` and `observe` operations state it."""

    allowlist: list[str]
    posture: str
    stage: str
    agent: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> StageCapsuleNetwork:
        return cls(
            allowlist=list(data['allowlist']),
            posture=data['posture'],
            stage=data['stage'],
            agent=None if 'agent' not in data or data['agent'] is None else data['agent'],
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['allowlist'] = list(self.allowlist)
        out['posture'] = self.posture
        out['stage'] = self.stage
        if self.agent is not None:
            out['agent'] = self.agent
        return out


@dataclass(frozen=True)
class StageLogTail:
    """Bounded stage log tail + session summary for one stage."""

    source: str
    stage: str
    state: str
    stderr_tail: str
    stdout_tail: str
    truncated: bool
    attempt_id: str | None = None
    byte_offset: int | None = None
    model_calls: int = 0
    model_reported: str | None = None
    progress_dropped: int = 0
    scratch_commits: int = 0
    session_events_dropped: int = 0
    stop_reason: str | None = None
    tool_calls: int = 0

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> StageLogTail:
        return cls(
            source=data['source'],
            stage=data['stage'],
            state=data['state'],
            stderr_tail=data['stderr_tail'],
            stdout_tail=data['stdout_tail'],
            truncated=data['truncated'],
            attempt_id=None if 'attempt_id' not in data or data['attempt_id'] is None else data['attempt_id'],
            byte_offset=None if 'byte_offset' not in data or data['byte_offset'] is None else data['byte_offset'],
            model_calls=0 if 'model_calls' not in data or data['model_calls'] is None else data['model_calls'],
            model_reported=None if 'model_reported' not in data or data['model_reported'] is None else data['model_reported'],
            progress_dropped=0 if 'progress_dropped' not in data or data['progress_dropped'] is None else data['progress_dropped'],
            scratch_commits=0 if 'scratch_commits' not in data or data['scratch_commits'] is None else data['scratch_commits'],
            session_events_dropped=0 if 'session_events_dropped' not in data or data['session_events_dropped'] is None else data['session_events_dropped'],
            stop_reason=None if 'stop_reason' not in data or data['stop_reason'] is None else data['stop_reason'],
            tool_calls=0 if 'tool_calls' not in data or data['tool_calls'] is None else data['tool_calls'],
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['source'] = self.source
        out['stage'] = self.stage
        out['state'] = self.state
        out['stderr_tail'] = self.stderr_tail
        out['stdout_tail'] = self.stdout_tail
        out['truncated'] = self.truncated
        if self.attempt_id is not None:
            out['attempt_id'] = self.attempt_id
        if self.byte_offset is not None:
            out['byte_offset'] = self.byte_offset
        out['model_calls'] = self.model_calls
        if self.model_reported is not None:
            out['model_reported'] = self.model_reported
        out['progress_dropped'] = self.progress_dropped
        out['scratch_commits'] = self.scratch_commits
        out['session_events_dropped'] = self.session_events_dropped
        if self.stop_reason is not None:
            out['stop_reason'] = self.stop_reason
        out['tool_calls'] = self.tool_calls
        return out


@dataclass(frozen=True)
class SteerExecutionRequest:
    """Request body for `POST /api/v1/executions/{id}/steer`."""

    guidance: str

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SteerExecutionRequest:
        return cls(
            guidance=data['guidance'],
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['guidance'] = self.guidance
        return out


@dataclass(frozen=True)
class SteerExecutionResponse:
    """Response body of `POST /api/v1/executions/{id}/steer`."""

    attempt_id: str
    delivered: bool
    execution_id: str
    guidance_bytes: int
    guidance_digest: str
    seq: int
    status: str

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SteerExecutionResponse:
        return cls(
            attempt_id=data['attempt_id'],
            delivered=data['delivered'],
            execution_id=data['execution_id'],
            guidance_bytes=data['guidance_bytes'],
            guidance_digest=data['guidance_digest'],
            seq=data['seq'],
            status=data['status'],
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['attempt_id'] = self.attempt_id
        out['delivered'] = self.delivered
        out['execution_id'] = self.execution_id
        out['guidance_bytes'] = self.guidance_bytes
        out['guidance_digest'] = self.guidance_digest
        out['seq'] = self.seq
        out['status'] = self.status
        return out


@dataclass(frozen=True)
class SystemStatus:
    """Coarse system identity + uptime snapshot."""

    node_id: str
    uptime_seconds: int
    attachment_protocol_version: int | None = None
    binary_version: str | None = None
    control_endpoint: str | None = None
    directory_id: str | None = None
    loaded_binary_digest: str | None = None
    loaded_config_digest: str | None = None
    loaded_config_path: str | None = None
    loaded_service_environment_digest: str | None = None
    next_action: str | None = None
    process_generation: str | None = None
    process_mode: str = ''
    ready: bool = False
    recovery_state: str = ''

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SystemStatus:
        return cls(
            node_id=data['node_id'],
            uptime_seconds=data['uptime_seconds'],
            attachment_protocol_version=None if 'attachment_protocol_version' not in data or data['attachment_protocol_version'] is None else data['attachment_protocol_version'],
            binary_version=None if 'binary_version' not in data or data['binary_version'] is None else data['binary_version'],
            control_endpoint=None if 'control_endpoint' not in data or data['control_endpoint'] is None else data['control_endpoint'],
            directory_id=None if 'directory_id' not in data or data['directory_id'] is None else data['directory_id'],
            loaded_binary_digest=None if 'loaded_binary_digest' not in data or data['loaded_binary_digest'] is None else data['loaded_binary_digest'],
            loaded_config_digest=None if 'loaded_config_digest' not in data or data['loaded_config_digest'] is None else data['loaded_config_digest'],
            loaded_config_path=None if 'loaded_config_path' not in data or data['loaded_config_path'] is None else data['loaded_config_path'],
            loaded_service_environment_digest=None if 'loaded_service_environment_digest' not in data or data['loaded_service_environment_digest'] is None else data['loaded_service_environment_digest'],
            next_action=None if 'next_action' not in data or data['next_action'] is None else data['next_action'],
            process_generation=None if 'process_generation' not in data or data['process_generation'] is None else data['process_generation'],
            process_mode='' if 'process_mode' not in data or data['process_mode'] is None else data['process_mode'],
            ready=False if 'ready' not in data or data['ready'] is None else data['ready'],
            recovery_state='' if 'recovery_state' not in data or data['recovery_state'] is None else data['recovery_state'],
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['node_id'] = self.node_id
        out['uptime_seconds'] = self.uptime_seconds
        if self.attachment_protocol_version is not None:
            out['attachment_protocol_version'] = self.attachment_protocol_version
        if self.binary_version is not None:
            out['binary_version'] = self.binary_version
        if self.control_endpoint is not None:
            out['control_endpoint'] = self.control_endpoint
        if self.directory_id is not None:
            out['directory_id'] = self.directory_id
        if self.loaded_binary_digest is not None:
            out['loaded_binary_digest'] = self.loaded_binary_digest
        if self.loaded_config_digest is not None:
            out['loaded_config_digest'] = self.loaded_config_digest
        if self.loaded_config_path is not None:
            out['loaded_config_path'] = self.loaded_config_path
        if self.loaded_service_environment_digest is not None:
            out['loaded_service_environment_digest'] = self.loaded_service_environment_digest
        if self.next_action is not None:
            out['next_action'] = self.next_action
        if self.process_generation is not None:
            out['process_generation'] = self.process_generation
        out['process_mode'] = self.process_mode
        out['ready'] = self.ready
        out['recovery_state'] = self.recovery_state
        return out


@dataclass(frozen=True)
class VersionInfo:
    """Wire-format snapshot of the running kata daemon's build provenance.  Returned by `GET /api/v1/version`."""

    build_time: str
    git_dirty: bool
    git_sha: str
    pkg_version: str
    release_digest: str = ''

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> VersionInfo:
        return cls(
            build_time=data['build_time'],
            git_dirty=data['git_dirty'],
            git_sha=data['git_sha'],
            pkg_version=data['pkg_version'],
            release_digest='' if 'release_digest' not in data or data['release_digest'] is None else data['release_digest'],
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['build_time'] = self.build_time
        out['git_dirty'] = self.git_dirty
        out['git_sha'] = self.git_sha
        out['pkg_version'] = self.pkg_version
        out['release_digest'] = self.release_digest
        return out


@dataclass(frozen=True)
class WorkerSnapshot:
    """Read-only snapshot of one registered worker (`GET /api/v1/workers`)."""

    active_assignment_count: int
    alive: bool
    capabilities: list[str]
    id: str
    slots: int
    transport: str

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> WorkerSnapshot:
        return cls(
            active_assignment_count=data['active_assignment_count'],
            alive=data['alive'],
            capabilities=list(data['capabilities']),
            id=data['id'],
            slots=data['slots'],
            transport=data['transport'],
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['active_assignment_count'] = self.active_assignment_count
        out['alive'] = self.alive
        out['capabilities'] = list(self.capabilities)
        out['id'] = self.id
        out['slots'] = self.slots
        out['transport'] = self.transport
        return out


@dataclass(frozen=True)
class WorkflowClassIdentity:
    """Workflow-class identity embedded inside `ExecutionProgramIdentity`."""

    id: str
    schema_version: int

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> WorkflowClassIdentity:
        return cls(
            id=data['id'],
            schema_version=data['schema_version'],
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        out['id'] = self.id
        out['schema_version'] = self.schema_version
        return out
