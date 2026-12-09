"""Zero-dependency Python 3.10+ client for the `kata-api` REST and SSE surface.

Uses Python standard library `http.client` and `urllib.parse` exclusively.
"""

from __future__ import annotations

import http.client
import json
import ssl
from collections.abc import Generator, Mapping, Sequence
from typing import Any
from urllib.parse import quote, urlencode, urlparse

from .bundle import build_source_bundle
from .types import (
    ApproveExecutionResponse,
    ApproveGateResponse,
    AuditEntry,
    CancelExecutionResponse,
    CheckOpEnvelope,
    CheckResponse,
    CreateExecutionResponse,
    DeploymentFactsDocument,
    ExecutionComparisonResponse,
    ExecutionDiffResponse,
    ExecutionEscrowSummary,
    ExecutionGraph,
    ExecutionRecord,
    ExecutionTimelineResponse,
    ExternalInputAppendRequest,
    HealthSnapshot,
    LedgerEvent,
    OpErrorCode,
    ParkedExecution,
    PauseExecutionResponse,
    PendingApproval,
    ProgressEvent,
    PromoteExecutionResponse,
    RejectExecutionResponse,
    ResumeExecutionResponse,
    SourceBundle,
    SseEventFrame,
    SseEventFrameError,
    SseEventFrameEscrow,
    SseEventFrameLedger,
    SseEventFrameProgress,
    SseEventFrameProgressLagged,
    SteerExecutionResponse,
    SystemStatus,
    VersionInfo,
    WorkerSnapshot,
)


class KataError(Exception):
    """Base error class for every failure surfaced by the Python SDK."""


class KataApiError(KataError):
    """Structured HTTP 4xx/5xx error returned by `kata-api`."""

    def __init__(self, status: int, code: str, server_message: str, body: Any) -> None:
        super().__init__(f"kata API {status} ({code}): {server_message}")
        self.status = status
        self.code = code
        self.server_message = server_message
        self.body = body


class KataOpRefusedError(KataError):
    """Typed operation refusal surfaced by `POST /api/v1/ops/{operation}`."""

    def __init__(
        self,
        operation: str,
        code: OpErrorCode,
        server_message: str,
        retryable: bool,
    ) -> None:
        super().__init__(f"kata op {operation} refused ({code}): {server_message}")
        self.operation = operation
        self.code = code
        self.server_message = server_message
        self.retryable = retryable


_STATUS_CODES: dict[int, str] = {
    400: "bad_request",
    401: "unauthorized",
    403: "forbidden",
    404: "not_found",
    409: "conflict",
    412: "precondition_failed",
    416: "range_not_satisfiable",
    422: "unprocessable_entity",
    425: "stage_not_complete",
    500: "internal_error",
    503: "service_unavailable",
}


def _status_to_error_code(status: int) -> str:
    return _STATUS_CODES.get(status, f"http_{status}")


def _sanitize_base_url(raw: str) -> tuple[str, str, int | None, str]:
    parsed = urlparse(raw)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise KataError(f"invalid base_url {raw!r}: expected http(s)://host[:port]")
    if parsed.username is not None or parsed.password is not None:
        raise KataError("base_url must not embed userinfo credentials; pass bearer_token instead")
    if parsed.query or parsed.fragment:
        raise KataError("base_url must not contain query parameters or fragments")
    base_path = parsed.path.rstrip("/")
    return parsed.scheme, parsed.hostname, parsed.port, base_path


def _validate_bearer_token(token: str) -> str:
    if not token:
        raise KataError("bearer_token must not be empty")
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in token):
        raise KataError("bearer_token must not contain whitespace or control characters")
    return token


def _encode_path_segment(value: str, field_name: str) -> str:
    if (
        not value
        or value in (".", "..")
        or any(ch in "/?#\\" or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)
    ):
        raise KataError(f"invalid {field_name} path segment {value!r}")
    return quote(value, safe="")


def _parse_error(status: int, reason: str, raw_bytes: bytes) -> KataApiError:
    raw_text = raw_bytes.decode("utf-8", errors="replace")
    parsed: Any = raw_text
    message = raw_text.strip() or reason or f"HTTP {status}"
    if raw_text.strip():
        try:
            parsed = json.loads(raw_text)
            if isinstance(parsed, dict) and isinstance(parsed.get("error"), str) and parsed["error"]:
                message = parsed["error"]
        except json.JSONDecodeError:
            pass
    return KataApiError(status, _status_to_error_code(status), message, parsed)


def _parse_sse_frame(event_name: str, data_text: str, event_id: str | None) -> SseEventFrame | None:
    if event_name == "ledger":
        parsed_id = int(event_id) if event_id is not None and event_id.isdigit() else None
        return SseEventFrameLedger(
            data=LedgerEvent.from_dict(json.loads(data_text)),
            id=parsed_id,
        )
    if event_name == "progress":
        return SseEventFrameProgress(data=ProgressEvent.from_dict(json.loads(data_text)))
    if event_name == "progress_lagged":
        return SseEventFrameProgressLagged(data=data_text.strip() == "true")
    if event_name == "escrow":
        return SseEventFrameEscrow(data=ExecutionEscrowSummary.from_dict(json.loads(data_text)))
    if event_name == "error":
        return SseEventFrameError(data=data_text)
    return None


class KataClient:
    """Ergonomic typed client for the `kata-api` REST + SSE surface."""

    def __init__(
        self,
        base_url: str,
        *,
        bearer_token: str | None = None,
        timeout: float = 31.0,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        scheme, host, port, base_path = _sanitize_base_url(base_url)
        self.base_url = base_url.rstrip("/")
        self._scheme = scheme
        self._host = host
        self._port = port
        self._base_path = base_path
        self._bearer_token = (
            _validate_bearer_token(bearer_token) if bearer_token is not None else None
        )
        self._timeout = timeout
        self._ssl_context = ssl_context

    def _connect(self, timeout: float | None = None) -> http.client.HTTPConnection:
        effective_timeout = self._timeout if timeout is None else timeout
        if self._scheme == "https":
            return http.client.HTTPSConnection(
                self._host,
                self._port,
                timeout=effective_timeout,
                context=self._ssl_context,
            )
        return http.client.HTTPConnection(
            self._host,
            self._port,
            timeout=effective_timeout,
        )

    def _path(self, route: str, query: Mapping[str, str] | None = None) -> str:
        qs = f"?{urlencode(query)}" if query else ""
        return f"{self._base_path}/api/v1{route}{qs}"

    def _headers(self, extra: Mapping[str, str] | None = None) -> dict[str, str]:
        out: dict[str, str] = {"Accept": "application/json"}
        if extra:
            out.update(extra)
        if self._bearer_token is not None:
            out["Authorization"] = f"Bearer {self._bearer_token}"
        return out

    def _request_json(
        self,
        method: str,
        route: str,
        *,
        query: Mapping[str, str] | None = None,
        body: Any = None,
        accept_statuses: tuple[int, ...] = (),
    ) -> Any:
        payload: bytes | None = None
        extra_headers: dict[str, str] = {}
        if body is not None:
            payload = json.dumps(body).encode("utf-8")
            extra_headers["Content-Type"] = "application/json"

        conn = self._connect()
        try:
            conn.request(method, self._path(route, query), body=payload, headers=self._headers(extra_headers))
            resp = conn.getresponse()
            raw = resp.read()
            if not (200 <= resp.status < 300) and resp.status not in accept_statuses:
                raise _parse_error(resp.status, resp.reason, raw)
            return json.loads(raw.decode("utf-8"))
        finally:
            conn.close()

    def health(self) -> HealthSnapshot:
        """`GET /api/v1/health` (accepts 200 and 503 with snapshot body)."""
        data = self._request_json("GET", "/health", accept_statuses=(503,))
        return HealthSnapshot.from_dict(data)

    def system_status(self) -> SystemStatus:
        """`GET /api/v1/system/status`."""
        return SystemStatus.from_dict(self._request_json("GET", "/system/status"))

    def version(self) -> VersionInfo:
        """`GET /api/v1/version`."""
        return VersionInfo.from_dict(self._request_json("GET", "/version"))

    def deployment_facts(self) -> DeploymentFactsDocument:
        """`GET /api/v1/deployment/facts`."""
        return DeploymentFactsDocument.from_dict(self._request_json("GET", "/deployment/facts"))

    def check_workflow(
        self,
        source_or_bundle: str | SourceBundle,
        *,
        entry: str = "inline.star",
        files: Mapping[str, str] | None = None,
        subworkflows: Mapping[str, str] | None = None,
        expected_program_hash: str | None = None,
        deny_warnings: bool = False,
    ) -> CheckResponse:
        """`POST /api/v1/ops/check` — compile and verify a Starlark workflow or `SourceBundle`."""
        bundle = (
            build_source_bundle(
                source_or_bundle,
                entry=entry,
                files=files,
                subworkflows=subworkflows,
                expected_program_hash=expected_program_hash,
            )
            if isinstance(source_or_bundle, str)
            else source_or_bundle
        )
        raw = self._request_json(
            "POST",
            "/ops/check",
            body={
                "source_bundle": bundle.to_dict(),
                "deny_warnings": deny_warnings,
            },
        )
        envelope = CheckOpEnvelope.from_dict(raw)
        if not envelope.ok:
            err = envelope.error
            raise KataOpRefusedError(
                envelope.op,
                err.code if err is not None else "engine",
                err.message if err is not None else "check operation failed",
                err.retryable if err is not None else False,
            )
        if envelope.data is None:
            raise KataError("check operation returned ok=true with missing data")
        return envelope.data

    def submit_workflow(
        self,
        source_or_bundle: str | SourceBundle,
        *,
        entry: str = "inline.star",
        files: Mapping[str, str] | None = None,
        subworkflows: Mapping[str, str] | None = None,
        expected_program_hash: str | None = None,
        external_inputs: Sequence[ExternalInputAppendRequest] | None = None,
        params: Mapping[str, Any] | None = None,
        target: str | None = None,
    ) -> CreateExecutionResponse:
        """`POST /api/v1/executions` — submit a canonical `SourceBundle` or inline Starlark."""
        bundle = (
            build_source_bundle(
                source_or_bundle,
                entry=entry,
                files=files,
                subworkflows=subworkflows,
                expected_program_hash=expected_program_hash,
            )
            if isinstance(source_or_bundle, str)
            else source_or_bundle
        )
        body: dict[str, Any] = {"source_bundle": bundle.to_dict()}
        if external_inputs:
            body["external_inputs"] = [item.to_dict() for item in external_inputs]
        if params:
            body["params"] = dict(params)
        if target is not None:
            body["target"] = target
        return CreateExecutionResponse.from_dict(self._request_json("POST", "/executions", body=body))

    def get_execution(self, execution_id: str) -> ExecutionRecord:
        """`GET /api/v1/executions/{id}`."""
        return ExecutionRecord.from_dict(
            self._request_json(
                "GET", f"/executions/{_encode_path_segment(execution_id, 'execution_id')}"
            )
        )

    def list_executions(
        self,
        *,
        limit: int | None = None,
        offset: int | None = None,
        status: str | Sequence[str] | None = None,
    ) -> list[ExecutionRecord]:
        """`GET /api/v1/executions`."""
        query: dict[str, str] = {}
        if limit is not None:
            query["limit"] = str(limit)
        if offset is not None:
            query["offset"] = str(offset)
        if status is not None:
            joined = status if isinstance(status, str) else ",".join(status)
            if joined.strip():
                query["status"] = joined
        items = self._request_json("GET", "/executions", query=query or None)
        return [ExecutionRecord.from_dict(item) for item in items]

    def execution_graph(self, execution_id: str) -> ExecutionGraph:
        """`GET /api/v1/executions/{id}/graph`."""
        return ExecutionGraph.from_dict(
            self._request_json(
                "GET", f"/executions/{_encode_path_segment(execution_id, 'execution_id')}/graph"
            )
        )

    def execution_timeline(
        self,
        execution_id: str,
        *,
        stage: str | None = None,
        max_log_bytes: int | None = None,
        limit: int | None = None,
    ) -> ExecutionTimelineResponse:
        """`GET /api/v1/executions/{id}/timeline`."""
        query: dict[str, str] = {}
        if stage is not None and stage.strip():
            query["stage"] = stage.strip()
        if max_log_bytes is not None:
            query["max_log_bytes"] = str(max_log_bytes)
        if limit is not None:
            query["limit"] = str(limit)
        return ExecutionTimelineResponse.from_dict(
            self._request_json(
                "GET",
                f"/executions/{_encode_path_segment(execution_id, 'execution_id')}/timeline",
                query=query or None,
            )
        )

    def execution_diff(
        self,
        execution_id: str,
        *,
        path: str | None = None,
        max_bytes: int | None = None,
    ) -> ExecutionDiffResponse:
        """`GET /api/v1/executions/{id}/diff`."""
        query: dict[str, str] = {}
        if path is not None:
            query["path"] = path
        if max_bytes is not None:
            query["max_bytes"] = str(max_bytes)
        return ExecutionDiffResponse.from_dict(
            self._request_json(
                "GET",
                f"/executions/{_encode_path_segment(execution_id, 'execution_id')}/diff",
                query=query or None,
            )
        )

    def compare_executions(self, ids: Sequence[str]) -> ExecutionComparisonResponse:
        """`GET /api/v1/executions/compare?ids=...`."""
        if not (2 <= len(ids) <= 16):
            raise KataError("compare_executions requires between 2 and 16 execution IDs")
        return ExecutionComparisonResponse.from_dict(
            self._request_json("GET", "/executions/compare", query={"ids": ",".join(ids)})
        )

    def list_approvals(self) -> list[PendingApproval]:
        """`GET /api/v1/approvals`."""
        items = self._request_json("GET", "/approvals")
        return [PendingApproval.from_dict(item) for item in items]

    def list_audit(
        self,
        *,
        principal: str | None = None,
        method: str | None = None,
        since_ms: int | None = None,
        limit: int | None = None,
        offset: int | None = None,
    ) -> list[AuditEntry]:
        """`GET /api/v1/audit` (requires `Admin` scope)."""
        query: dict[str, str] = {}
        if principal is not None:
            query["principal"] = principal
        if method is not None:
            query["method"] = method
        if since_ms is not None:
            query["since_ms"] = str(since_ms)
        if limit is not None:
            query["limit"] = str(limit)
        if offset is not None:
            query["offset"] = str(offset)
        items = self._request_json("GET", "/audit", query=query or None)
        return [AuditEntry.from_dict(item) for item in items]

    def approve(
        self,
        execution_id: str,
        assignment_id: str,
        *,
        guidance: str | None = None,
    ) -> ApproveExecutionResponse:
        """`POST /api/v1/executions/{id}/approve`."""
        body: dict[str, Any] = {"assignment_id": assignment_id}
        if guidance is not None:
            body["guidance"] = guidance
        return ApproveExecutionResponse.from_dict(
            self._request_json(
                "POST",
                f"/executions/{_encode_path_segment(execution_id, 'execution_id')}/approve",
                body=body,
            )
        )

    def approve_gate(
        self,
        gate_id: str,
        *,
        guidance: str | None = None,
    ) -> ApproveGateResponse:
        """`POST /api/v1/approvals/{gate_id}/approve`."""
        body: dict[str, Any] = {"guidance": guidance} if guidance is not None else {}
        return ApproveGateResponse.from_dict(
            self._request_json(
                "POST",
                f"/approvals/{_encode_path_segment(gate_id, 'gate_id')}/approve",
                body=body,
            )
        )

    def steer_execution(self, execution_id: str, guidance: str) -> SteerExecutionResponse:
        """`POST /api/v1/executions/{id}/steer`."""
        return SteerExecutionResponse.from_dict(
            self._request_json(
                "POST",
                f"/executions/{_encode_path_segment(execution_id, 'execution_id')}/steer",
                body={"guidance": guidance},
            )
        )

    def reject(
        self,
        execution_id: str,
        assignment_id: str,
        reason: str,
    ) -> RejectExecutionResponse:
        """`POST /api/v1/executions/{id}/reject`."""
        return RejectExecutionResponse.from_dict(
            self._request_json(
                "POST",
                f"/executions/{_encode_path_segment(execution_id, 'execution_id')}/reject",
                body={"assignment_id": assignment_id, "reason": reason},
            )
        )

    def promote(self, execution_id: str) -> PromoteExecutionResponse:
        """`POST /api/v1/executions/{id}/promote`."""
        return PromoteExecutionResponse.from_dict(
            self._request_json(
                "POST", f"/executions/{_encode_path_segment(execution_id, 'execution_id')}/promote"
            )
        )

    def park(self, execution_id: str, *, ref_name: str | None = None) -> ParkedExecution:
        """`POST /api/v1/executions/{id}/park`."""
        body = {"ref_name": ref_name} if ref_name is not None else None
        return ParkedExecution.from_dict(
            self._request_json(
                "POST",
                f"/executions/{_encode_path_segment(execution_id, 'execution_id')}/park",
                body=body,
            )
        )

    def cancel(self, execution_id: str, *, reason: str | None = None) -> CancelExecutionResponse:
        """`POST /api/v1/executions/{id}/cancel`."""
        body = {"reason": reason} if reason is not None else None
        return CancelExecutionResponse.from_dict(
            self._request_json(
                "POST",
                f"/executions/{_encode_path_segment(execution_id, 'execution_id')}/cancel",
                body=body,
            )
        )

    def pause(self, execution_id: str, *, reason: str | None = None) -> PauseExecutionResponse:
        """`POST /api/v1/executions/{id}/pause`."""
        body = {"reason": reason} if reason is not None else None
        return PauseExecutionResponse.from_dict(
            self._request_json(
                "POST",
                f"/executions/{_encode_path_segment(execution_id, 'execution_id')}/pause",
                body=body,
            )
        )

    def resume(self, execution_id: str) -> ResumeExecutionResponse:
        """`POST /api/v1/executions/{id}/resume`."""
        return ResumeExecutionResponse.from_dict(
            self._request_json(
                "POST", f"/executions/{_encode_path_segment(execution_id, 'execution_id')}/resume"
            )
        )

    def list_workers(self) -> list[WorkerSnapshot]:
        """`GET /api/v1/workers`."""
        items = self._request_json("GET", "/workers")
        return [WorkerSnapshot.from_dict(item) for item in items]

    def stream_events(
        self,
        *,
        execution_id: str | None = None,
        status: str | Sequence[str] | None = None,
        since: int | None = None,
        cockpit: bool = False,
        last_event_id: int | str | None = None,
        timeout: float | None = None,
    ) -> Generator[SseEventFrame, None, None]:
        """`GET /api/v1/events` — streaming iterator yielding typed `SseEventFrame` instances."""
        query: dict[str, str] = {}
        if execution_id is not None:
            query["execution_id"] = execution_id
        if status is not None:
            joined = status if isinstance(status, str) else ",".join(status)
            if joined.strip():
                query["status"] = joined
        if since is not None:
            query["since"] = str(since)
        if cockpit:
            query["cockpit"] = "true"

        extra: dict[str, str] = {"Accept": "text/event-stream"}
        if last_event_id is not None:
            extra["Last-Event-ID"] = str(last_event_id)

        conn = self._connect(timeout=timeout)
        try:
            conn.request("GET", self._path("/events", query or None), headers=self._headers(extra))
            resp = conn.getresponse()
            if not (200 <= resp.status < 300):
                raw = resp.read()
                raise _parse_error(resp.status, resp.reason, raw)

            event_name = "message"
            event_id: str | None = None
            data_lines: list[str] = []

            while True:
                raw_line = resp.readline()
                if not raw_line:
                    break
                line = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
                if line == "":
                    if data_lines:
                        frame = _parse_sse_frame(event_name, "\n".join(data_lines), event_id)
                        event_name = "message"
                        event_id = None
                        data_lines = []
                        if frame is not None:
                            yield frame
                    else:
                        event_name = "message"
                        event_id = None
                    continue
                if line.startswith(":"):
                    continue
                if ":" in line:
                    field, field_val = line.split(":", 1)
                    if field_val.startswith(" "):
                        field_val = field_val[1:]
                else:
                    field, field_val = line, ""

                if field == "event":
                    event_name = field_val
                elif field == "data":
                    data_lines.append(field_val)
                elif field == "id":
                    event_id = field_val

            if data_lines:
                frame = _parse_sse_frame(event_name, "\n".join(data_lines), event_id)
                if frame is not None:
                    yield frame
        finally:
            conn.close()
