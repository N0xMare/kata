"""Live-server E2E test suite for the zero-dependency Python SDK (`kata_sdk`).

Driven by `crates/api/tests/sdk_schema_parity.rs` against a real spawned
`kata-api` Axum HTTP server with real Ed25519 bearer auth, SQLite, CAS,
`kata-eval-child`, and a real colocated `JjBackend` workspace provider.
"""

from __future__ import annotations

import os
import time
import unittest

from kata_sdk import (
    KataApiError,
    KataClient,
    KataError,
    KataOpRefusedError,
    SseEventFrameEscrow,
    SseEventFrameLedger,
    build_source_bundle,
    workflow_source_hash,
)

API_URL = os.environ.get("KATA_TEST_API_URL")
BEARER_TOKEN = os.environ.get("KATA_TEST_BEARER_TOKEN")
OPERATE_TOKEN = os.environ.get("KATA_TEST_OPERATE_TOKEN")
COMPLETED_EXEC_ID = os.environ.get("KATA_TEST_EXECUTION_ID")
ESCROW_EXEC_ID = os.environ.get("KATA_TEST_ESCROW_EXECUTION_ID")
DIFF_EXEC_ID = os.environ.get("KATA_TEST_DIFF_EXECUTION_ID")
PARK_EXEC_ID = os.environ.get("KATA_TEST_PY_PARK_EXECUTION_ID")
EXPECTED_BUNDLE_DIGEST = os.environ.get("KATA_TEST_EXPECTED_BUNDLE_DIGEST")
EXPECTED_BUNDLE_FILE_HASH = os.environ.get("KATA_TEST_EXPECTED_BUNDLE_FILE_HASH")
EXPECTED_BUNDLE_SOURCE = os.environ.get("KATA_TEST_EXPECTED_BUNDLE_SOURCE")


def _wait_for_status(client: KataClient, execution_id: str, target_status: str, timeout_s: float = 15.0):
    deadline = time.monotonic() + timeout_s
    last_rec = None
    while time.monotonic() < deadline:
        last_rec = client.get_execution(execution_id)
        if last_rec.status == target_status:
            return last_rec
        time.sleep(0.04)
    raise AssertionError(
        f"timed out waiting for execution {execution_id} status={target_status!r}; last={last_rec!r}"
    )


def _wait_for_pending_approval(client: KataClient, execution_id: str, timeout_s: float = 15.0):
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        for item in client.list_approvals():
            if item.execution_id == execution_id:
                return item
        time.sleep(0.04)
    raise AssertionError(f"timed out waiting for pending approval on {execution_id}")


class KataSdkUnitTests(unittest.TestCase):
    def test_refuses_invalid_urls_and_tokens(self) -> None:
        for bad_url in ("file:///etc/passwd", "ftp://127.0.0.1:21"):
            with self.assertRaisesRegex(KataError, "invalid base_url"):
                KataClient(bad_url)
        with self.assertRaisesRegex(KataError, "userinfo"):
            KataClient("http://user:pass@127.0.0.1:8400")
        for bad_url in ("http://127.0.0.1:8400?foo=bar", "http://127.0.0.1:8400#frag"):
            with self.assertRaisesRegex(KataError, "query"):
                KataClient(bad_url)
        with self.assertRaisesRegex(KataError, "empty"):
            KataClient("http://127.0.0.1:8400", bearer_token="")
        for bad_token in (
            "   ",
            " tok",
            "tok ",
            "bad token",
            "tok\r\nX-Injected: yes",
            "tok\x00null",
        ):
            with self.assertRaisesRegex(KataError, "whitespace"):
                KataClient("http://127.0.0.1:8400", bearer_token=bad_token)

    def test_refuses_unsafe_execution_id_path_segments(self) -> None:
        client = KataClient("http://127.0.0.1:1")
        for bad_id in ("", ".", "..", "a/b", "a\\b", "id?x=1", "id#frag", "id\nnext"):
            with self.assertRaisesRegex(KataError, "execution_id"):
                client.get_execution(bad_id)
            with self.assertRaisesRegex(KataError, "execution_id"):
                client.execution_graph(bad_id)
            with self.assertRaisesRegex(KataError, "execution_id"):
                client.cancel(bad_id)
            with self.assertRaisesRegex(KataError, "execution_id"):
                client.steer_execution(bad_id, "guide")
            with self.assertRaisesRegex(KataError, "gate_id"):
                client.approve_gate(bad_id, guidance="guide")
        with self.assertRaisesRegex(KataError, "between 2 and 16"):
            client.compare_executions(["only-one"])

    def test_validates_source_bundle_paths_subworkflows_and_hex(self) -> None:
        src = 's = stage(id = "s", prompt = "ok")\nworkflow("w", root = [s])\n'
        for bad_path in (
            "",
            "/abs.star",
            "dir/",
            "../escape.star",
            "a/../b.star",
            "a//b.star",
            "a\\b.star",
            "a\x00b.star",
        ):
            with self.assertRaisesRegex(ValueError, "bundle_invalid_path"):
                build_source_bundle(src, entry=bad_path)
        with self.assertRaisesRegex(ValueError, "bundle_subworkflow_target_missing"):
            build_source_bundle(
                src, entry="main.star", subworkflows={"child": "missing.star"}
            )
        with self.assertRaisesRegex(ValueError, "64-character lowercase hex"):
            build_source_bundle(src, expected_program_hash="A" * 64)
        with self.assertRaisesRegex(ValueError, "64-character lowercase hex"):
            build_source_bundle(src, expected_program_hash="not-hex")

    def test_blake3_source_bundle_matches_rust_byte_for_byte(self) -> None:
        source = (
            EXPECTED_BUNDLE_SOURCE
            or 's = stage(id = "s", prompt = "hello")\nworkflow("demo", root = [s])\n'
        )
        bundle = build_source_bundle(source, entry="large.star")
        self.assertEqual(bundle.schema_version, 1)
        self.assertEqual(bundle.entry, "large.star")
        self.assertEqual(bundle.file_hashes["large.star"], workflow_source_hash(source))
        self.assertEqual(len(bundle.digest), 64)
        if EXPECTED_BUNDLE_FILE_HASH:
            self.assertEqual(bundle.file_hashes["large.star"], EXPECTED_BUNDLE_FILE_HASH)
        if EXPECTED_BUNDLE_DIGEST:
            self.assertEqual(bundle.digest, EXPECTED_BUNDLE_DIGEST)


@unittest.skipUnless(API_URL, "KATA_TEST_API_URL is required for live server E2E tests")
class KataSdkLiveE2ETests(unittest.TestCase):
    def setUp(self) -> None:
        assert API_URL is not None
        self.client = KataClient(API_URL, bearer_token=BEARER_TOKEN)
        self.unauth_client = KataClient(API_URL)
        self.forged_client = KataClient(API_URL, bearer_token="forged-not-a-valid-ed25519-token")
        self.operate_client = (
            KataClient(API_URL, bearer_token=OPERATE_TOKEN) if OPERATE_TOKEN else None
        )

    def test_auth_refusal_and_public_health(self) -> None:
        health = self.unauth_client.health()
        api_sub = [entry for entry in health.subsystems if entry[0] == "api"]
        self.assertEqual(len(api_sub), 1)
        self.assertEqual(api_sub[0][1].state, "healthy")

        with self.assertRaises(KataApiError) as ctx_unauth:
            self.unauth_client.list_executions()
        self.assertEqual(ctx_unauth.exception.status, 401)
        self.assertEqual(ctx_unauth.exception.code, "unauthorized")

        with self.assertRaises(KataApiError) as ctx_forged:
            self.forged_client.version()
        self.assertEqual(ctx_forged.exception.status, 401)
        self.assertEqual(ctx_forged.exception.code, "unauthorized")

        if self.operate_client and DIFF_EXEC_ID:
            with self.assertRaises(KataApiError) as ctx_scope:
                self.operate_client.promote(DIFF_EXEC_ID)
            self.assertEqual(ctx_scope.exception.status, 403)
            self.assertEqual(ctx_scope.exception.code, "forbidden")

    def test_metadata_endpoints(self) -> None:
        status = self.client.system_status()
        self.assertEqual(status.node_id, "sdk-parity-node")

        ver = self.client.version()
        self.assertEqual(ver.git_sha, "deadbeef00000000000000000000000000000000")
        self.assertFalse(ver.git_dirty)
        self.assertEqual(ver.pkg_version, "0.0.3")

        facts = self.client.deployment_facts()
        self.assertEqual(facts.schema_version, 1)
        self.assertTrue(facts.containment.require_contained_model_stages)
        self.assertTrue(
            any(e.host == "api.example.com" and e.port == 443 for e in facts.egress_allow)
        )

        workers = self.client.list_workers()
        self.assertGreaterEqual(len(workers), 1)
        self.assertTrue(workers[0].alive)

    def test_check_workflow_accepts_valid_and_refuses_invalid(self) -> None:
        valid_starlark = (
            'work = stage(id = "work", agent = "default", prompt = "hello from py check")\n'
            'workflow("py-check-wf", root = [work])\n'
        )
        checked = self.client.check_workflow(valid_starlark, entry="py-check.star")
        self.assertTrue(checked.passed)
        self.assertEqual(checked.name, "py-check-wf")
        self.assertEqual(checked.error_count, 0)

        with self.assertRaises(KataOpRefusedError) as ctx_bad:
            self.client.check_workflow("def broken(:\n", entry="broken.star")
        self.assertEqual(ctx_bad.exception.operation, "check")

    def test_cockpit_graph_timeline_and_diff(self) -> None:
        assert COMPLETED_EXEC_ID is not None
        assert DIFF_EXEC_ID is not None

        rec = self.client.get_execution(COMPLETED_EXEC_ID)
        self.assertEqual(rec.id, COMPLETED_EXEC_ID)
        self.assertEqual(rec.status, "completed")

        listed = self.client.list_executions(limit=50)
        self.assertTrue(any(item.id == COMPLETED_EXEC_ID for item in listed))

        graph = self.client.execution_graph(COMPLETED_EXEC_ID)
        self.assertEqual(graph.execution_id, COMPLETED_EXEC_ID)
        self.assertEqual(graph.workflow_name, "sdk-cockpit-wf")
        self.assertTrue(any(n.id == "work" and n.state == "completed" for n in graph.nodes))

        assert ESCROW_EXEC_ID is not None
        escrow_graph = self.client.execution_graph(ESCROW_EXEC_ID)
        self.assertIsNotNone(escrow_graph.escrow)
        assert escrow_graph.escrow is not None
        self.assertEqual(escrow_graph.escrow.ceiling_microdollars, 500_000)
        self.assertEqual(escrow_graph.escrow.reserved_microdollars, 120_000)
        self.assertEqual(escrow_graph.escrow.remaining_microdollars, 380_000)
        self.assertEqual(escrow_graph.escrow.active_slices, 1)

        timeline = self.client.execution_timeline(COMPLETED_EXEC_ID)
        self.assertEqual(timeline.execution_id, COMPLETED_EXEC_ID)
        self.assertTrue(
            any(e.kind == "model_call" and e.model == "claude-sonnet-4-6" for e in timeline.events)
        )
        self.assertTrue(
            any(e.kind == "tool_call" and e.tool_call_id == "toolu_sdk_01" for e in timeline.events)
        )
        self.assertEqual(len(timeline.stage_logs), 1)
        self.assertEqual(timeline.stage_logs[0].source, "cas_capture")
        self.assertIn("sdk-live-stdout-tail", timeline.stage_logs[0].stdout_tail)

        bounded = self.client.execution_timeline(
            COMPLETED_EXEC_ID, stage="work", max_log_bytes=12, limit=20
        )
        self.assertTrue(bounded.stage_logs[0].truncated)
        self.assertLessEqual(len(bounded.stage_logs[0].stdout_tail), 12)

        diff = self.client.execution_diff(DIFF_EXEC_ID)
        self.assertTrue(diff.available)
        self.assertEqual(diff.changed_files, ["docs/notes.md", "src/lib.rs"])
        self.assertIn("+pub fn polyglot_sdk_diff() -> bool { true }", diff.diff)

        narrowed = self.client.execution_diff(DIFF_EXEC_ID, path="src/lib.rs")
        self.assertEqual(narrowed.changed_files, ["src/lib.rs"])
        self.assertNotIn("SDK Diff Notes", narrowed.diff)

        with self.assertRaises(KataApiError) as ctx_bad_path:
            self.client.execution_diff(DIFF_EXEC_ID, path="../etc/passwd")
        self.assertEqual(ctx_bad_path.exception.status, 400)
        self.assertEqual(ctx_bad_path.exception.code, "bad_request")

    def test_submit_approvals_lifecycle_park_and_promote(self) -> None:
        # 1. Plain workflow submission -> completes
        plain_starlark = (
            'work = stage(id = "work", agent = "default", prompt = "py sdk run")\n'
            'workflow("py-live-run", root = [work])\n'
        )
        submitted = self.client.submit_workflow(plain_starlark, entry="py-live.star")
        self.assertEqual(submitted.status, "pending")
        done = _wait_for_status(self.client, submitted.id, "completed")
        self.assertEqual(done.workflow_name, "py-live-run")

        # 2. Approval gate -> approve -> completes
        gated_starlark = (
            'gated = stage(id = "gated", agent = "default", prompt = "py gated", approval = True)\n'
            'workflow("py-gated-wf", root = [gated])\n'
        )
        approve_sub = self.client.submit_workflow(gated_starlark, entry="py-approve.star")
        pending_approve = _wait_for_pending_approval(self.client, approve_sub.id)
        self.assertEqual(pending_approve.stage_name, "gated")
        approve_resp = self.client.approve(approve_sub.id, pending_approve.assignment_id)
        self.assertEqual(approve_resp.status, "approved")
        _wait_for_status(self.client, approve_sub.id, "completed")

        # 3. Approval gate -> pause/resume + reject -> failed with rejection reason
        reject_sub = self.client.submit_workflow(gated_starlark, entry="py-reject.star")
        pending_reject = _wait_for_pending_approval(self.client, reject_sub.id)
        paused = self.client.pause(reject_sub.id, reason="py pause check")
        self.assertTrue(paused.paused)
        resumed = self.client.resume(reject_sub.id)
        self.assertTrue(resumed.resumed)
        reject_resp = self.client.reject(
            reject_sub.id, pending_reject.assignment_id, "py sdk rejected gate"
        )
        self.assertEqual(reject_resp.status, "rejected")
        rejected_rec = _wait_for_status(self.client, reject_sub.id, "failed")
        self.assertIsNotNone(rejected_rec.error)
        assert rejected_rec.error is not None
        self.assertIn("py sdk rejected gate", rejected_rec.error)

        # 4. Approval gate -> cancel -> cancelled
        cancel_sub = self.client.submit_workflow(gated_starlark, entry="py-cancel.star")
        _wait_for_pending_approval(self.client, cancel_sub.id)
        cancel_resp = self.client.cancel(cancel_sub.id, reason="py sdk cancel")
        self.assertEqual(cancel_resp.status, "stop_requested")
        self.assertGreaterEqual(cancel_resp.main_side_settled, 1)
        _wait_for_status(self.client, cancel_sub.id, "cancelled")

        # 5. Park isolated candidate + verify promote 412 precondition error
        assert PARK_EXEC_ID is not None
        parked = self.client.park(PARK_EXEC_ID, ref_name="py-sdk-park")
        self.assertEqual(parked.status, "parked")
        self.assertIn("parked/py-sdk-park", parked.parked_ref)
        self.assertGreaterEqual(len(parked.commit_sha), 8)

        assert DIFF_EXEC_ID is not None
        with self.assertRaises(KataApiError) as ctx_promote:
            self.client.promote(DIFF_EXEC_ID)
        self.assertEqual(ctx_promote.exception.status, 412)
        self.assertEqual(ctx_promote.exception.code, "precondition_failed")

    def test_sse_stream_events(self) -> None:
        assert COMPLETED_EXEC_ID is not None

        # 1. Cockpit escrow stream emits immediate `event: escrow` frame
        assert ESCROW_EXEC_ID is not None
        received_escrow = None
        stream = self.client.stream_events(
            execution_id=ESCROW_EXEC_ID, cockpit=True, timeout=5.0
        )
        try:
            for frame in stream:
                if isinstance(frame, SseEventFrameEscrow):
                    received_escrow = frame.data
                    break
        finally:
            stream.close()
        self.assertIsNotNone(received_escrow)
        assert received_escrow is not None
        self.assertEqual(received_escrow.execution_id, ESCROW_EXEC_ID)
        self.assertEqual(received_escrow.ceiling_microdollars, 500_000)
        self.assertEqual(received_escrow.reserved_microdollars, 120_000)

        # 2. Ledger replay stream emits durable `event: ledger` frame with numeric sequence id
        received_ledger = None
        ledger_stream = self.client.stream_events(
            execution_id=COMPLETED_EXEC_ID, since=0, timeout=5.0
        )
        try:
            for frame in ledger_stream:
                if isinstance(frame, SseEventFrameLedger):
                    received_ledger = frame
                    break
        finally:
            ledger_stream.close()
        self.assertIsNotNone(received_ledger)
        assert received_ledger is not None
        self.assertEqual(received_ledger.data.execution_id, COMPLETED_EXEC_ID)
        self.assertIsInstance(received_ledger.id, int)
        assert received_ledger.id is not None
        self.assertGreaterEqual(received_ledger.id, 1)

        # 3. Unknown status filter refuses 400
        with self.assertRaises(KataApiError) as ctx_bad_status:
            bad_stream = self.client.stream_events(status="not_a_real_status", timeout=5.0)
            try:
                next(bad_stream)
            finally:
                bad_stream.close()
        self.assertEqual(ctx_bad_status.exception.status, 400)
        self.assertEqual(ctx_bad_status.exception.code, "bad_request")

    def test_compare_executions_and_steer_conflict(self) -> None:
        assert COMPLETED_EXEC_ID is not None
        assert DIFF_EXEC_ID is not None
        cmp = self.client.compare_executions([COMPLETED_EXEC_ID, DIFF_EXEC_ID])
        self.assertEqual(len(cmp.executions), 2)
        self.assertEqual(cmp.executions[0].execution_id, COMPLETED_EXEC_ID)
        self.assertEqual(cmp.executions[1].execution_id, DIFF_EXEC_ID)
        self.assertEqual(cmp.delta.baseline_execution_id, COMPLETED_EXEC_ID)

        with self.assertRaises(KataApiError) as ctx_steer:
            self.client.steer_execution(COMPLETED_EXEC_ID, "terminal steer check")
        self.assertEqual(ctx_steer.exception.status, 409)
        self.assertEqual(ctx_steer.exception.code, "conflict")


if __name__ == "__main__":
    unittest.main()
