"""v2 Source Sync Foundation (S1–S4) targeted acceptance tests.

Covers the scheduling decision table/rounds/restart, conditional run ownership
and stale takeover, the independent source collector namespace and canonical
URI preflight, Gitea CI capability/404 semantics, duplicate commit SHA
handling, and Source/CI/Origin data-quality domain closure.
"""

from __future__ import annotations

import contextlib
import io
import json
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from threading import Barrier
from unittest import mock
from urllib.parse import parse_qs, urlsplit

from crl.adapters.gitea import build_source_collection as build_gitea_source
from crl.adapters.contracts import ApplicationRef
from crl.collectors.gitea_client import GiteaClient
from crl.config_v2 import validate_and_build_config_v2
from crl.config_v2_assembly import DictSecretResolver
from crl.database import connect, migrate
from crl.github_source_sync import (
    SOURCE_GITEA_COLLECTOR,
    SOURCE_ORIGIN_COLLECTOR,
    canonical_source_repository_uri,
    run_gitea_source_ci_sync,
)
from crl.http_transport import TransportError
from crl.imports import (
    begin_sync_run,
    claim_source_sync_run,
    fail_source_sync_run,
)
from crl.shared import stable_id, utcnow
from crl.sync_state import make_dq_id
from crl.worker import Worker, _V2WorkerConfig

_API_ORIGIN = "http://gitea.local"
_UI_ORIGIN = "http://gitea-ui.local"
_CANONICAL_URI = f"{_API_ORIGIN}/acme/app"
_TOKEN_ENV = "CRL_GITEA_READ_TOKEN"
_SHA_A = "a" * 40
_SHA_B = "b" * 40
_APP = "example.com/example"


def _commit(sha: str = _SHA_A, *, ref=None, date="2026-01-01T00:00:00Z"):
    return {
        "sha": sha,
        "ref": ref,
        "commit": {"author": {"date": date}},
    }


def _run(sha: str = _SHA_A, *, run_id=7, attempt=1):
    return {
        "id": run_id,
        "attempt": attempt,
        "status": "completed",
        "conclusion": "success",
        "head_sha": sha,
        "workflow_name": "ci",
    }


def _transport_error(code: str, attempts: int, status: int | None = None):
    error = TransportError(code, "simulated", status=status)
    error.attempts = attempts
    return error


class _GiteaFakeTransport:
    """Page-aware fake Gitea transport with explicit attempt metadata."""

    def __init__(
        self,
        *,
        repo: dict | None = None,
        commit_pages: list | None = None,
        run_pages: list | None = None,
    ):
        self.repo = repo or {
            "full_name": "acme/app",
            "name": "app",
            "id": 1,
            "html_url": f"{_API_ORIGIN}/acme/app",
        }
        self.commit_pages = commit_pages if commit_pages is not None else [
            [_commit()],
            [],
        ]
        self.run_pages = run_pages if run_pages is not None else [[], []]
        self.requests: list[str] = []
        self.authorize_calls: list[str] = []

    def authorize_gitea(self, token: str) -> None:
        self.authorize_calls.append(token)

    def get_json(self, url: str, **kwargs):
        self.requests.append(url)
        page = int(parse_qs(urlsplit(url).query).get("page", ["1"])[0])
        if "/actions/runs" in url:
            return self._page(self.run_pages, page)
        if "/commits" in url:
            return self._page(self.commit_pages, page)
        return self.repo

    @staticmethod
    def _page(pages: list, page: int):
        if page > len(pages):
            return []
        value = pages[page - 1]
        if isinstance(value, Exception):
            raise value
        return value


def _gitea_config(
    *,
    targets: list[dict] | None = None,
    applications: list[dict] | None = None,
    adapters: list[dict] | None = None,
    page_size: int = 50,
) -> dict:
    return {
        "config_version": 2,
        "runtime": {
            "data_dir": "data",
            "listen_host": "127.0.0.1",
            "listen_port": 8080,
        },
        "limits": {
            "request_timeout_seconds": 15,
            "max_response_bytes": 1048576,
            "max_pages": 20,
            "page_size": page_size,
            "max_attempts": 3,
        },
        "adapters": adapters or [{
            "id": "gitea.default",
            "implementation": "builtin.gitea.v1",
            "api_origin": _API_ORIGIN,
            "ui_origin": _UI_ORIGIN,
            "credential": {"type": "bearer_env", "token_env": _TOKEN_ENV},
        }],
        "applications": applications or [
            {"slug": _APP, "display_name": "Example"},
        ],
        "targets": targets or [{
            "key": "gitea:app",
            "kind": "source_repository",
            "application": _APP,
            "adapter": "gitea.default",
            "locator": {"owner": "acme", "repository": "app"},
        }],
        "verification_policies": [],
    }


def _source_target(
    key: str,
    repository: str,
    *,
    application: str = _APP,
    adapter: str = "gitea.default",
) -> dict:
    return {
        "key": key,
        "kind": "source_repository",
        "application": application,
        "adapter": adapter,
        "locator": {"owner": "acme", "repository": repository},
    }


class _DbCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.db_path = str(self.tmp / "crl.db")
        conn = connect(self.db_path)
        migrate(conn)
        conn.close()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _conn(self):
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _doc(self, raw: dict):
        return validate_and_build_config_v2(raw)

    def _resolver(self, value: str = "token-canary"):
        return DictSecretResolver({_TOKEN_ENV: value})

    def _run_gitea(self, doc, transport, *, resolver=None):
        return run_gitea_source_ci_sync(
            doc, "gitea:app", self.db_path,
            resolver or self._resolver(), transport=transport,
        )

    def _insert_dq(
        self,
        collector: str,
        target_key: str,
        resource_kind: str,
        external_ref: str | None,
        issue_code: str,
        *,
        active: int = 1,
    ) -> str:
        now = utcnow()
        dq_id = make_dq_id(
            collector, target_key, resource_kind, external_ref, issue_code)
        conn = self._conn()
        try:
            conn.execute(
                "INSERT OR REPLACE INTO data_quality_issues "
                "(id, collector, target_key, resource_kind, external_ref, "
                "issue_code, message, first_seen_at, last_seen_at, "
                "occurrence_count, active) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)",
                (dq_id, collector, target_key, resource_kind, external_ref,
                 issue_code, "test issue", now, now, active),
            )
            conn.commit()
        finally:
            conn.close()
        return dq_id


class SchedulingTests(_DbCase):
    def _worker(self, target_count: int, repository_prefix: str = "repo"):
        raw = _gitea_config(
            applications=[],
            targets=[
                _source_target(
                    f"gitea:{repository_prefix}{i}",
                    f"{repository_prefix}{i}",
                    application="default",
                )
                for i in range(target_count)
            ],
        )
        doc = self._doc(raw)
        config = _V2WorkerConfig(
            doc,
            data_dir=str(self.tmp),
            admin_token="admin",
            raw_config_sha256="0" * 64,
        )
        return Worker(config)

    def _fake_clock(self, worker: Worker, start: float = 1000.0) -> list[float]:
        clock = [start]
        worker._source_sync_now = lambda: clock[0]
        return clock

    def _queue_operation(
        self,
        op_id: str,
        op_type: str = "scan-source",
        *,
        target_kind: str = "sourceRevision",
        target_uri: str = "https://example.invalid/org/repo",
    ) -> None:
        now = utcnow()
        conn = self._conn()
        try:
            conn.execute(
                "INSERT INTO operations (id, operation_type, target_kind, "
                "target_uri, request_json, requested_by, idempotency_key, "
                "status, created_at, queued_at, updated_at) VALUES "
                "(?, ?, ?, ?, '{}', 'test', ?, 'queued', ?, ?, ?)",
                (op_id, op_type, target_kind, target_uri, op_id,
                 now, now, now),
            )
            conn.commit()
        finally:
            conn.close()

    def _operation_state(self, op_id: str) -> tuple:
        conn = self._conn()
        try:
            row = conn.execute(
                "SELECT status, attempt_count FROM operations WHERE id = ?",
                (op_id,),
            ).fetchone()
        finally:
            conn.close()
        return (row["status"], row["attempt_count"])

    def _worker_run_count(self) -> int:
        conn = self._conn()
        try:
            return conn.execute(
                "SELECT COUNT(*) AS n FROM worker_runs").fetchone()["n"]
        finally:
            conn.close()

    def _run_bounded_decisions(self, worker: Worker, count: int = 3) -> dict:
        worker._setup_signal_handlers = lambda: None
        worker._reconcile_artifact_evidence_batches = lambda: None
        worker._source_sync_now = lambda: 1000.0
        worker._tier0_periodic_last_refresh = 1000.0
        decisions: list[int] = []
        original = worker._run_loop_iteration
        runs_before = self._worker_run_count()

        def _bounded():
            code = original()
            decisions.append(code)
            if len(decisions) == count:
                worker._running = False
            return code

        worker._run_loop_iteration = _bounded
        with mock.patch("crl.operations.queue.claim_next") as claim, \
                mock.patch("time.monotonic", return_value=1000.0), \
                mock.patch("time.sleep") as sleep:
            self.assertEqual(worker.run_loop(), 0)
        self.assertEqual(decisions, [0] * count)
        return {
            "sleeps": sleep.call_count,
            "claims": claim.call_count,
            "workerRuns": self._worker_run_count() - runs_before,
        }

    def test_first_due_is_startup_plus_900_and_restart_resets(self):
        worker = self._worker(2)
        clock = self._fake_clock(worker)
        worker._source_sync_start()
        self.assertEqual(worker._source_sync_next_due, clock[0] + 900)
        self.assertFalse(worker._source_sync_pending(clock[0] + 899))

        restarted = self._worker(2)
        clock2 = self._fake_clock(restarted, start=5000.0)
        restarted._source_sync_start()
        self.assertEqual(restarted._source_sync_next_due, clock2[0] + 900)
        self.assertFalse(restarted._source_sync_pending(clock2[0] + 899))

    def test_round_is_bounded_to_eight_and_resumes_at_first_unattempted(self):
        worker = self._worker(10)
        clock = self._fake_clock(worker)
        calls: list[str] = []
        worker._source_sync_runner = (
            lambda target, now: calls.append(target.repository_uri)
            or {"status": "succeeded"}
        )
        worker._source_sync_start()
        clock[0] = worker._source_sync_next_due
        self.assertTrue(worker._source_sync_pending(clock[0]))
        self.assertEqual(len(worker._source_sync_round.targets), 8)
        with contextlib.redirect_stdout(io.StringIO()):
            for _ in range(8):
                worker._source_sync_attempt_next_target(clock[0])
        self.assertEqual(len(calls), 8)
        self.assertEqual(worker._source_sync_cursor, 8)
        self.assertIsNone(worker._source_sync_round)
        completion_due = worker._source_sync_next_due
        self.assertEqual(completion_due, clock[0] + 900)

        clock[0] = completion_due
        self.assertTrue(worker._source_sync_pending(clock[0]))
        self.assertEqual(len(worker._source_sync_round.targets), 2)
        with contextlib.redirect_stdout(io.StringIO()):
            for _ in range(2):
                worker._source_sync_attempt_next_target(clock[0])
        self.assertEqual(len(calls), 10)
        self.assertEqual(worker._source_sync_cursor, 0)

    def test_three_way_credit_order_operation_tier0_then_source(self):
        worker = self._worker(2)
        clock = self._fake_clock(worker)
        sequence: list[str] = []
        worker._run_cycle = lambda operation_id=None: (
            sequence.append("operation") or (True, 0)
        )
        worker._tier0_periodic_due = lambda: True
        worker._maybe_run_tier0_periodic_refresh = (
            lambda: sequence.append("tier0")
        )
        worker._source_sync_runner = (
            lambda target, now: sequence.append("source")
            or {"status": "succeeded"}
        )
        worker._source_sync_start()
        clock[0] = worker._source_sync_next_due
        with contextlib.redirect_stdout(io.StringIO()):
            for _ in range(6):
                worker._run_loop_iteration()
        self.assertEqual(sequence, [
            "operation", "tier0", "source",
            "operation", "tier0", "source",
        ])

    def test_operation_crossing_due_services_source_before_next_operation(self):
        worker = self._worker(1)
        clock = self._fake_clock(worker, start=1000.0)
        worker._source_sync_start()
        clock[0] = 1899.0
        source_calls: list[str] = []
        cycle_calls: list[str] = []
        queued: list[str] = []

        def _run_cycle(operation_id=None):
            cycle_calls.append("op1")
            clock[0] = 1901.0
            queued.append("op2")
            return True, 0

        worker._run_cycle = _run_cycle
        worker._has_claimable_work = lambda: True
        worker._source_sync_runner = (
            lambda target, now: source_calls.append(target.repository_uri)
            or {"status": "succeeded"}
        )
        with contextlib.redirect_stdout(io.StringIO()):
            worker._run_loop_iteration()
            self.assertEqual(cycle_calls, ["op1"])
            self.assertEqual(source_calls, [])
            self.assertIsNotNone(worker._source_sync_round)
            worker._run_loop_iteration()

        self.assertEqual(cycle_calls, ["op1"])
        self.assertEqual(queued, ["op2"])
        self.assertEqual(source_calls, [
            worker._source_sync_targets[0].repository_uri,
        ])

    def test_tier0_crossing_due_services_source_before_next_operation(self):
        worker = self._worker(1)
        clock = self._fake_clock(worker, start=1000.0)
        worker._source_sync_start()
        clock[0] = 1899.0
        source_calls: list[str] = []
        cycle_calls: list[str] = []
        queued: list[str] = []

        worker._run_cycle = (
            lambda operation_id=None: cycle_calls.append("idle") or (False, 0)
        )
        worker._reconcile_artifact_evidence_batches = lambda: None
        worker._tier0_periodic_due = lambda: True

        def _tier0():
            clock[0] = 1901.0
            queued.append("op2")
            return True

        worker._maybe_run_tier0_periodic_refresh = _tier0
        worker._source_sync_runner = (
            lambda target, now: source_calls.append(target.repository_uri)
            or {"status": "succeeded"}
        )
        with contextlib.redirect_stdout(io.StringIO()):
            worker._run_loop_iteration()
            self.assertEqual(cycle_calls, ["idle"])
            self.assertEqual(source_calls, [])
            self.assertIsNotNone(worker._source_sync_round)
            worker._run_loop_iteration()

        self.assertEqual(cycle_calls, ["idle"])
        self.assertEqual(queued, ["op2"])
        self.assertEqual(source_calls, [
            worker._source_sync_targets[0].repository_uri,
        ])

    def test_backoff_1025_failures_is_capped_without_overflow(self):
        worker = self._worker(1)
        worker._source_sync_start()
        target = worker._source_sync_targets[0]
        uri = target.repository_uri
        worker._source_sync_runner = (
            lambda target, now: {"status": "failed"}
        )
        now = 1000.0
        with contextlib.redirect_stdout(io.StringIO()):
            for failure in range(1, 1026):
                worker._source_sync_service_target(target, now)
                delay = (900.0, 1800.0, 3600.0)[min(failure - 1, 2)]
                self.assertEqual(
                    worker._source_sync_backoff_until[uri] - now, delay)
                now += delay

        worker._source_sync_runner = (
            lambda target, now: {"status": "succeeded"}
        )
        with contextlib.redirect_stdout(io.StringIO()):
            worker._source_sync_service_target(target, now)
        self.assertNotIn(uri, worker._source_sync_backoff_until)
        self.assertNotIn(uri, worker._source_sync_failure_counts)

    def test_unclaimable_queue_and_empty_queue_both_idle_wait(self):
        empty = self._run_bounded_decisions(self._worker(1))
        self.assertGreaterEqual(empty["sleeps"], 2)
        self.assertEqual(empty["claims"], 0)
        self.assertEqual(empty["workerRuns"], 0)

        worker = self._worker(1)
        self._queue_operation("disabled-op", "scan-source")
        unclaimable = self._run_bounded_decisions(worker)
        self.assertGreaterEqual(unclaimable["sleeps"], 2)
        self.assertEqual(unclaimable["claims"], 0)
        self.assertEqual(unclaimable["workerRuns"], 0)
        self.assertEqual(self._operation_state("disabled-op"), ("queued", 0))

    def test_unclaimable_queue_does_not_block_due_source(self):
        self._queue_operation("disabled-op", "scan-source")
        worker = self._worker(1)
        calls: list[str] = []
        worker._source_sync_runner = (
            lambda target, now: calls.append(target.repository_uri)
            or {"status": "succeeded"}
        )
        worker._source_sync_now = lambda: 1000.0
        worker._source_sync_start()
        worker._source_sync_now = lambda: 1900.0
        worker._tier0_periodic_last_refresh = 1900.0
        with mock.patch("time.monotonic", return_value=1900.0), \
                contextlib.redirect_stdout(io.StringIO()):
            worker._run_loop_iteration()
        self.assertEqual(calls, [worker._source_sync_targets[0].repository_uri])
        self.assertEqual(self._operation_state("disabled-op"), ("queued", 0))

    def test_tier0_due_with_unclaimable_queue_still_runs(self):
        self._queue_operation("disabled-op", "scan-source")
        worker = self._worker(1)
        tier0_calls: list[int] = []
        worker._run_tier0_periodic_refresh = (
            lambda: tier0_calls.append(1)
        )
        worker._source_sync_now = lambda: 1000.0
        worker._tier0_periodic_last_refresh = -10_000.0
        with mock.patch("time.monotonic", return_value=1000.0), \
                mock.patch("time.sleep") as sleep, \
                contextlib.redirect_stdout(io.StringIO()):
            worker._run_loop_iteration()
        self.assertEqual(tier0_calls, [1])
        self.assertEqual(sleep.call_count, 0)
        self.assertEqual(self._operation_state("disabled-op"), ("queued", 0))

    def test_claimable_operation_runs_immediately(self):
        from crl.operations.queue import create_management_operation

        conn = self._conn()
        try:
            conn.execute("BEGIN IMMEDIATE")
            create_management_operation(
                conn,
                operation_type="create-application",
                target={"kind": "application", "slug": "b5-app"},
                requested_by="test",
                idempotency_key="b5-claimable",
            )
            conn.commit()
        finally:
            conn.close()
        worker = self._worker(1)
        self.assertTrue(worker._has_claimable_work())
        with mock.patch("time.monotonic", return_value=1000.0), \
                mock.patch("time.sleep") as sleep, \
                contextlib.redirect_stdout(io.StringIO()):
            worker._run_loop_iteration()
        self.assertEqual(sleep.call_count, 0)
        conn = self._conn()
        try:
            app = conn.execute(
                "SELECT COUNT(*) AS n FROM applications WHERE slug = ?",
                ("b5-app",),
            ).fetchone()["n"]
            op = conn.execute(
                "SELECT status, attempt_count FROM operations "
                "WHERE idempotency_key = 'b5-claimable'",
            ).fetchone()
        finally:
            conn.close()
        self.assertEqual(app, 1)
        self.assertEqual((op["status"], op["attempt_count"]),
                         ("succeeded", 1))

    def test_backoff_skips_without_network_and_failure_is_observable(self):
        worker = self._worker(1)
        clock = self._fake_clock(worker)
        calls: list[str] = []
        worker._source_sync_runner = (
            lambda target, now: calls.append(target.repository_uri)
            or {"status": "failed", "errorCode": "provider_auth_rejected"}
        )
        worker._source_sync_start()
        target = worker._source_sync_targets[0]
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            worker._source_sync_service_target(target, clock[0])
            worker._source_sync_service_target(target, clock[0] + 899)
        self.assertEqual(len(calls), 1)
        output = buffer.getvalue()
        self.assertIn('"status": "failed"', output)
        self.assertIn('"status": "skipped_backoff"', output)
        self.assertIn(SOURCE_GITEA_COLLECTOR, output)
        self.assertIn(_CANONICAL_URI.replace("acme/app", "acme/repo0"), output)

    def test_duplicate_uri_preflight_skips_every_target_with_zero_network(self):
        raw = _gitea_config(targets=[
            _source_target("gitea:one", "app", application="default"),
            _source_target("gitea:two", "app", application="default"),
        ])
        doc = self._doc(raw)
        worker = Worker(_V2WorkerConfig(
            doc, data_dir=str(self.tmp), admin_token="admin",
            raw_config_sha256="0" * 64,
        ))
        clock = self._fake_clock(worker)
        calls: list[str] = []
        worker._source_sync_runner = lambda target, now: calls.append(
            target.repository_uri)
        worker._source_sync_start()
        clock[0] = worker._source_sync_next_due
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            self.assertTrue(worker._source_sync_pending(clock[0]))
            for _ in range(2):
                worker._source_sync_attempt_next_target(clock[0])
        self.assertEqual(calls, [])
        logs = buffer.getvalue()
        self.assertEqual(logs.count("skipped_duplicate_repository"), 2)
        self.assertEqual(logs.count("source_sync_duplicate_repository"), 2)
        conn = self._conn()
        try:
            for table in ("sync_runs", "data_quality_issues",
                          "repositories", "source_revisions", "build_runs"):
                count = conn.execute(
                    f"SELECT COUNT(*) AS n FROM {table}").fetchone()["n"]
                self.assertEqual(count, 0, table)
        finally:
            conn.close()

    def test_idle_reconcile_runs_abandoned_batch_before_wait(self):
        now = utcnow()
        conn = self._conn()
        try:
            conn.execute(
                "INSERT INTO operations (id, operation_type, target_kind, "
                "target_uri, request_json, requested_by, idempotency_key, "
                "status, created_at, queued_at, updated_at) "
                "VALUES ('parent', 'complete-artifact-evidence-batch', "
                "'artifactSelection', 'audit', '{}', 'audit', 'parent', "
                "'failed', ?, ?, ?)",
                (now, now, now),
            )
            conn.execute(
                "INSERT INTO artifact_evidence_batches "
                "(id, parent_operation_id, mode, status, plan_digest, "
                "request_sha256, idempotency_key, selected_count, total_count, "
                "succeeded_count, partial_count, running_count, queued_count, "
                "skipped_count, blocked_count, failed_count, cancelled_count, "
                "created_at) VALUES ('batch', 'parent', 'fill-gaps', 'planning', "
                "?, ?, 'batch', 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, ?)",
                ("sha256:" + "a" * 64, "b" * 64, now),
            )
            conn.commit()
        finally:
            conn.close()
        worker = self._worker(1)
        worker._setup_signal_handlers = lambda: None
        worker._source_sync_now = lambda: 1000.0
        worker._tier0_periodic_last_refresh = 1000.0

        def _stop_after_wait(delay):
            worker._running = False

        with mock.patch("time.monotonic", return_value=1000.0), \
                mock.patch("time.sleep", side_effect=_stop_after_wait) as wait, \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(worker.run_loop(), 0)
        wait.assert_called_once()
        conn = self._conn()
        try:
            state = conn.execute(
                "SELECT status, error_code FROM artifact_evidence_batches "
                "WHERE id = 'batch'").fetchone()
        finally:
            conn.close()
        self.assertEqual((state["status"], state["error_code"]),
                         ("failed", "batch_coordinator_error"))

    def test_idle_reconcile_child_is_not_swallowed_by_sleep(self):
        from crl.operations.queue import create_management_operation

        worker = self._worker(1)
        worker._source_sync_now = lambda: 1000.0
        worker._tier0_periodic_last_refresh = 1000.0
        created = {"done": False}

        def _reconcile():
            if created["done"]:
                return
            created["done"] = True
            conn = self._conn()
            try:
                conn.execute("BEGIN IMMEDIATE")
                create_management_operation(
                    conn,
                    operation_type="create-application",
                    target={"kind": "application", "slug": "b10-child"},
                    requested_by="test",
                    idempotency_key="b10-child",
                )
                conn.commit()
            finally:
                conn.close()

        worker._reconcile_artifact_evidence_batches = _reconcile
        executed: list[str] = []
        worker._execute = lambda claimed: (
            executed.append(claimed["id"]) or 0
        )
        with mock.patch("time.monotonic", return_value=1000.0), \
                mock.patch("time.sleep") as sleep, \
                contextlib.redirect_stdout(io.StringIO()):
            worker._run_loop_iteration()
            self.assertEqual(sleep.call_count, 0)
            self.assertTrue(worker._has_claimable_work())
            worker._run_loop_iteration()
        self.assertEqual(len(executed), 1)

    def test_run_once_and_recover_stale_never_execute_source(self):
        worker = self._worker(1)
        clock = self._fake_clock(worker)
        calls: list[str] = []
        worker._source_sync_runner = lambda target, now: calls.append(
            target.repository_uri)
        worker._source_sync_start()
        clock[0] = worker._source_sync_next_due
        with contextlib.redirect_stdout(io.StringIO()):
            worker.run_once()
            worker.recover_stale()
        self.assertEqual(calls, [])


class OwnershipTests(_DbCase):
    def test_busy_and_stale_takeover_are_conditional(self):
        uri = _CANONICAL_URI
        begin_sync_run(self.db_path, SOURCE_GITEA_COLLECTOR, uri, "old-run")
        conn = self._conn()
        try:
            conn.execute(
                "UPDATE sync_runs SET started_at = ? WHERE id = ?",
                ((datetime.now(timezone.utc) - timedelta(hours=7)).isoformat(),
                 "old-run"),
            )
            conn.commit()
        finally:
            conn.close()

        claim = claim_source_sync_run(
            self.db_path, SOURCE_GITEA_COLLECTOR, uri, "new-run")
        self.assertEqual(claim["status"], "takeover")
        self.assertEqual(claim["previousRunId"], "old-run")

        conn = self._conn()
        try:
            rows = {
                row["id"]: row["status"] for row in conn.execute(
                    "SELECT id, status FROM sync_runs ORDER BY id")
            }
        finally:
            conn.close()
        self.assertEqual(rows, {"new-run": "running", "old-run": "failed"})

        busy = claim_source_sync_run(
            self.db_path, SOURCE_GITEA_COLLECTOR, uri, "third-run")
        self.assertEqual(busy["status"], "busy")

    def _make_stale_run(self, run_id: str = "old-run") -> None:
        begin_sync_run(self.db_path, SOURCE_GITEA_COLLECTOR,
                       _CANONICAL_URI, run_id)
        conn = self._conn()
        try:
            conn.execute(
                "UPDATE sync_runs SET started_at = ? WHERE id = ?",
                ((datetime.now(timezone.utc) - timedelta(hours=7)).isoformat(),
                 run_id),
            )
            conn.commit()
        finally:
            conn.close()

    def _preflight_expected_id(self, run_id: str = "old-run") -> str | None:
        doc = self._doc(_gitea_config(targets=[
            _source_target("gitea:app", "app", application="default"),
        ]))
        worker = Worker(_V2WorkerConfig(
            doc, data_dir=str(self.tmp), admin_token="admin",
            raw_config_sha256="0" * 64,
        ))
        target = worker._source_sync_targets[0]
        skip, expected = worker._source_running_preflight(target)
        self.assertIsNone(skip)
        self.assertEqual(expected, run_id)
        return expected

    def _candidate_result(self, expected_stale_run_id: str):
        doc = self._doc(_gitea_config(targets=[
            _source_target("gitea:app", "app", application="default"),
        ]))
        transport = _GiteaFakeTransport(
            commit_pages=[[_commit(ref="candidate")]], run_pages=[[_run()]])
        result = run_gitea_source_ci_sync(
            doc, "gitea:app", self.db_path, self._resolver(),
            transport=transport,
            expected_stale_run_id=expected_stale_run_id,
        )
        return result, transport

    def test_stale_preflight_old_owner_success_aborts_candidate(self):
        self._make_stale_run("old-run")
        expected = self._preflight_expected_id("old-run")
        conn = self._conn()
        try:
            conn.execute(
                "UPDATE sync_runs SET status = 'succeeded', finished_at = ? "
                "WHERE id = 'old-run'", (utcnow(),))
            conn.execute(
                "INSERT INTO sync_checkpoints "
                "(collector, target_key, cursor_json, last_attempt_at, "
                "last_success_at, last_run_id) "
                "VALUES (?, ?, '{\"version\":1}', ?, ?, 'old-run') "
                "ON CONFLICT(collector, target_key) DO UPDATE SET "
                "cursor_json = excluded.cursor_json, "
                "last_success_at = excluded.last_success_at, "
                "last_run_id = excluded.last_run_id",
                (SOURCE_GITEA_COLLECTOR, _CANONICAL_URI, utcnow(), utcnow()),
            )
            conn.commit()
            before = conn.execute(
                "SELECT cursor_json, last_success_at, last_run_id "
                "FROM sync_checkpoints").fetchone()
            before = tuple(before)
        finally:
            conn.close()

        result, transport = self._candidate_result(expected)
        self.assertEqual(result["status"], "skipped_busy")
        self.assertEqual(transport.requests, [])
        conn = self._conn()
        try:
            runs = {row["id"]: row["status"] for row in conn.execute(
                "SELECT id, status FROM sync_runs")}
            after = conn.execute(
                "SELECT cursor_json, last_success_at, last_run_id "
                "FROM sync_checkpoints").fetchone()
            after = tuple(after)
        finally:
            conn.close()
        self.assertEqual(runs, {"old-run": "succeeded"})
        self.assertEqual(after, before)

    def test_stale_preflight_old_owner_failure_aborts_candidate(self):
        self._make_stale_run("old-run")
        expected = self._preflight_expected_id("old-run")
        self.assertTrue(fail_source_sync_run(
            self.db_path, SOURCE_GITEA_COLLECTOR, _CANONICAL_URI,
            "old-run", "owner_failed", "owner failed"))
        conn = self._conn()
        try:
            before = conn.execute(
                "SELECT cursor_json, last_success_at, last_run_id, "
                "last_error_code FROM sync_checkpoints").fetchone()
            before = tuple(before)
        finally:
            conn.close()

        result, transport = self._candidate_result(expected)
        self.assertEqual(result["status"], "skipped_busy")
        self.assertEqual(transport.requests, [])
        conn = self._conn()
        try:
            runs = {row["id"]: row["status"] for row in conn.execute(
                "SELECT id, status FROM sync_runs")}
            after = conn.execute(
                "SELECT cursor_json, last_success_at, last_run_id, "
                "last_error_code FROM sync_checkpoints").fetchone()
            after = tuple(after)
        finally:
            conn.close()
        self.assertEqual(runs, {"old-run": "failed"})
        self.assertEqual(after, before)

    def test_worker_preflight_carries_old_run_into_candidate_claim(self):
        self._make_stale_run("old-run")
        doc = self._doc(_gitea_config(targets=[
            _source_target("gitea:app", "app", application="default"),
        ]))
        worker = Worker(_V2WorkerConfig(
            doc, data_dir=str(self.tmp), admin_token="admin",
            raw_config_sha256="0" * 64,
        ))
        target = worker._source_sync_targets[0]
        transport = _GiteaFakeTransport(
            commit_pages=[[_commit(ref="candidate")]])

        def _runner(selected, now):
            conn = self._conn()
            try:
                conn.execute(
                    "UPDATE sync_runs SET status = 'succeeded', "
                    "finished_at = ? WHERE id = 'old-run'", (utcnow(),))
                conn.commit()
            finally:
                conn.close()
            return run_gitea_source_ci_sync(
                doc, "gitea:app", self.db_path, self._resolver(),
                transport=transport,
            )

        worker._source_sync_runner = _runner
        with contextlib.redirect_stdout(io.StringIO()):
            worker._source_sync_service_target(target, 1900.0)
        self.assertEqual(transport.requests, [])
        conn = self._conn()
        try:
            runs = {row["id"]: row["status"] for row in conn.execute(
                "SELECT id, status FROM sync_runs")}
        finally:
            conn.close()
        self.assertEqual(runs, {"old-run": "succeeded"})

    def test_stale_expected_claim_wins_when_old_still_running(self):
        self._make_stale_run("old-run")
        expected = self._preflight_expected_id("old-run")
        claim = claim_source_sync_run(
            self.db_path, SOURCE_GITEA_COLLECTOR, _CANONICAL_URI,
            "new-run", expected_stale_run_id=expected,
        )
        self.assertEqual(claim["status"], "takeover")
        self.assertEqual(claim["previousRunId"], "old-run")
        conn = self._conn()
        try:
            runs = {row["id"]: row["status"] for row in conn.execute(
                "SELECT id, status FROM sync_runs")}
        finally:
            conn.close()
        self.assertEqual(runs, {"new-run": "running", "old-run": "failed"})

    def test_non_stale_running_is_busy_or_aborted_not_taken_over(self):
        uri = _CANONICAL_URI
        begin_sync_run(self.db_path, SOURCE_GITEA_COLLECTOR, uri, "fresh-run")
        busy = claim_source_sync_run(
            self.db_path, SOURCE_GITEA_COLLECTOR, uri, "new-run")
        self.assertEqual(busy["status"], "busy")
        aborted = claim_source_sync_run(
            self.db_path, SOURCE_GITEA_COLLECTOR, uri, "new-run",
            expected_stale_run_id="fresh-run",
        )
        self.assertEqual(aborted["status"], "aborted")
        conn = self._conn()
        try:
            runs = {row["id"]: row["status"] for row in conn.execute(
                "SELECT id, status FROM sync_runs")}
        finally:
            conn.close()
        self.assertEqual(runs, {"fresh-run": "running"})

    def test_normal_claim_without_running_row(self):
        claim = claim_source_sync_run(
            self.db_path, SOURCE_GITEA_COLLECTOR, _CANONICAL_URI,
            "normal-run",
        )
        self.assertEqual(claim["status"], "claimed")
        self.assertIsNone(claim["previousRunId"])
        conn = self._conn()
        try:
            runs = {row["id"]: row["status"] for row in conn.execute(
                "SELECT id, status FROM sync_runs")}
        finally:
            conn.close()
        self.assertEqual(runs, {"normal-run": "running"})

    def test_clock_rollback_never_takes_over_early(self):
        uri = _CANONICAL_URI
        begin_sync_run(self.db_path, SOURCE_GITEA_COLLECTOR, uri, "clock-run")
        rolled_back = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
        claim = claim_source_sync_run(
            self.db_path, SOURCE_GITEA_COLLECTOR, uri, "new-run",
            now=rolled_back,
        )
        self.assertEqual(claim["status"], "busy")
        conn = self._conn()
        try:
            rows = conn.execute(
                "SELECT id, status FROM sync_runs").fetchall()
        finally:
            conn.close()
        self.assertEqual([(r["id"], r["status"]) for r in rows],
                         [("clock-run", "running")])

    def test_successful_run_is_never_overwritten_by_late_failure(self):
        uri = _CANONICAL_URI
        begin_sync_run(self.db_path, SOURCE_GITEA_COLLECTOR, uri, "success-run")
        conn = self._conn()
        try:
            conn.execute(
                "UPDATE sync_runs SET status = 'succeeded', finished_at = ? "
                "WHERE id = ?", (utcnow(), "success-run"))
            conn.commit()
        finally:
            conn.close()

        self.assertFalse(fail_source_sync_run(
            self.db_path, SOURCE_GITEA_COLLECTOR, uri, "success-run",
            "late_failure", "late failure"))
        conn = self._conn()
        try:
            row = conn.execute(
                "SELECT status, error_code FROM sync_runs WHERE id = ?",
                ("success-run",)).fetchone()
            checkpoint = conn.execute(
                "SELECT COUNT(*) AS n FROM sync_checkpoints").fetchone()["n"]
        finally:
            conn.close()
        self.assertEqual(row["status"], "succeeded")
        self.assertIsNone(row["error_code"])
        self.assertEqual(checkpoint, 0)

    def test_failed_run_checkpoint_is_written_once(self):
        uri = _CANONICAL_URI
        begin_sync_run(self.db_path, SOURCE_GITEA_COLLECTOR, uri, "fail-run")
        self.assertTrue(fail_source_sync_run(
            self.db_path, SOURCE_GITEA_COLLECTOR, uri, "fail-run",
            "provider_auth_rejected", "rejected"))
        self.assertFalse(fail_source_sync_run(
            self.db_path, SOURCE_GITEA_COLLECTOR, uri, "fail-run",
            "late_failure", "late failure"))
        conn = self._conn()
        try:
            checkpoint = conn.execute(
                "SELECT last_error_code, last_error_message "
                "FROM sync_checkpoints").fetchone()
            run_row = conn.execute(
                "SELECT status, error_code FROM sync_runs WHERE id = ?",
                ("fail-run",)).fetchone()
        finally:
            conn.close()
        self.assertEqual(run_row["status"], "failed")
        self.assertEqual(run_row["error_code"], "provider_auth_rejected")
        self.assertEqual(checkpoint["last_error_code"],
                         "provider_auth_rejected")
        self.assertEqual(checkpoint["last_error_message"], "rejected")


class IdentityTests(_DbCase):
    def _gitea_worker(self, repository: str = "app"):
        doc = self._doc(_gitea_config(targets=[
            _source_target("gitea:app", repository, application="default"),
        ]))
        worker = Worker(_V2WorkerConfig(
            doc, data_dir=str(self.tmp), admin_token="admin",
            raw_config_sha256="0" * 64,
        ))
        return worker, doc

    def _stale_run(self, collector: str, run_id: str) -> None:
        begin_sync_run(self.db_path, collector, _CANONICAL_URI, run_id)
        conn = self._conn()
        try:
            conn.execute(
                "UPDATE sync_runs SET started_at = ? WHERE id = ?",
                ((datetime.now(timezone.utc) - timedelta(hours=7)).isoformat(),
                 run_id),
            )
            conn.commit()
        finally:
            conn.close()

    def test_cross_provider_claim_race_allows_one_owner(self):
        barrier = Barrier(2, timeout=5)

        def _claim(collector: str, run_id: str):
            barrier.wait()
            return claim_source_sync_run(
                self.db_path, collector, _CANONICAL_URI, run_id)

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(
                lambda args: _claim(*args),
                (("source-gitea", "gitea-run"),
                 ("source-github", "github-run")),
            ))
        self.assertCountEqual(
            [result["status"] for result in results],
            ["claimed", "busy"],
        )
        conn = self._conn()
        try:
            running = conn.execute(
                "SELECT collector FROM sync_runs "
                "WHERE target_key = ? AND status = 'running'",
                (_CANONICAL_URI,),
            ).fetchall()
        finally:
            conn.close()
        self.assertEqual(len(running), 1)

    def test_cross_provider_non_stale_busy(self):
        begin_sync_run(self.db_path, "source-github",
                       _CANONICAL_URI, "github-owner")
        worker, _doc = self._gitea_worker()
        target = worker._source_sync_targets[0]
        skip, expected = worker._source_running_preflight(target)
        self.assertEqual((skip, expected), ("skipped_busy", None))
        claim = claim_source_sync_run(
            self.db_path, "source-gitea", _CANONICAL_URI, "gitea-run")
        self.assertEqual(claim["status"], "busy")
        self.assertEqual(claim["previousRunId"], "github-owner")
        conn = self._conn()
        try:
            runs = {row["id"]: row["status"] for row in conn.execute(
                "SELECT id, status FROM sync_runs")}
        finally:
            conn.close()
        self.assertEqual(runs, {"github-owner": "running"})

    def test_cross_provider_stale_takeover_uses_any_owner_id(self):
        self._stale_run("source-github", "github-owner")
        worker, _doc = self._gitea_worker()
        target = worker._source_sync_targets[0]
        skip, expected = worker._source_running_preflight(target)
        self.assertIsNone(skip)
        self.assertEqual(expected, "github-owner")
        claim = claim_source_sync_run(
            self.db_path, "source-gitea", _CANONICAL_URI,
            "gitea-run", expected_stale_run_id=expected)
        self.assertEqual(claim["status"], "takeover")
        self.assertEqual(claim["previousRunId"], "github-owner")
        self.assertFalse(fail_source_sync_run(
            self.db_path, "source-github", _CANONICAL_URI,
            "github-owner", "late_failure", "late failure"))
        conn = self._conn()
        try:
            runs = {row["id"]: (row["collector"], row["status"])
                    for row in conn.execute(
                        "SELECT id, collector, status FROM sync_runs")}
        finally:
            conn.close()
        self.assertEqual(runs, {
            "github-owner": ("source-github", "failed"),
            "gitea-run": ("source-gitea", "running"),
        })

    def test_cross_provider_stale_lost_aborts_candidate(self):
        for terminal in ("succeeded", "failed"):
            with self.subTest(terminal=terminal):
                conn = self._conn()
                try:
                    conn.execute("DELETE FROM sync_runs")
                    conn.commit()
                finally:
                    conn.close()
                self._stale_run("source-github", "github-owner")
                worker, _doc = self._gitea_worker()
                target = worker._source_sync_targets[0]
                _skip, expected = worker._source_running_preflight(target)
                conn = self._conn()
                try:
                    conn.execute(
                        "UPDATE sync_runs SET status = ? WHERE id = ?",
                        (terminal, "github-owner"))
                    conn.commit()
                finally:
                    conn.close()
                claim = claim_source_sync_run(
                    self.db_path, "source-gitea", _CANONICAL_URI,
                    "gitea-run", expected_stale_run_id=expected)
                self.assertEqual(claim["status"], "aborted")
                conn = self._conn()
                try:
                    rows = {row["id"]: row["status"] for row in conn.execute(
                        "SELECT id, status FROM sync_runs")}
                finally:
                    conn.close()
                self.assertEqual(rows, {"github-owner": terminal})

    def test_legacy_v1_gitea_empty_commits_succeeds_but_v2_fails_closed(self):
        from crl import sync
        from crl.adapters.contracts import ApplicationRef
        from crl.adapters.gitea import BuiltinGiteaAdapter, GiteaTargetSpec
        from tests.test_slice3_exception_boundary import _fake_cfg

        v2_result = self._run_gitea(
            self._doc(_gitea_config()),
            _GiteaFakeTransport(commit_pages=[[]], run_pages=[[]]),
        )
        self.assertEqual(v2_result["status"], "failed")
        conn = self._conn()
        try:
            for table in ("repositories", "source_revisions", "build_runs"):
                self.assertEqual(
                    conn.execute(
                        f"SELECT COUNT(*) AS n FROM {table}").fetchone()["n"],
                    0,
                    table,
                )
            successful = conn.execute(
                "SELECT COUNT(*) AS n FROM sync_checkpoints "
                "WHERE last_success_at IS NOT NULL").fetchone()["n"]
        finally:
            conn.close()
        self.assertEqual(successful, 0)

        key = "gitea:acme/app"
        cfg = _fake_cfg(str(self.tmp), {"gitea": {key: {
            "owner": "acme",
            "repository": "app",
            "app_slug": "example",
            "app_display_name": "Example",
        }}}, extra={"ops_gitea_dispatch_enabled": False})

        class _FakeTransport:
            def authorize_gitea(self, value):
                pass

            def get_json(self, url, **kwargs):
                if "/commits" in url or "/actions/runs" in url:
                    return []
                return {"id": 1, "name": "app", "full_name": "acme/app"}

        transport = _FakeTransport()
        adapter = BuiltinGiteaAdapter(
            descriptor=sync.build_gitea_descriptor(cfg),
            transport=transport,
            base_url=cfg.gitea_base_url,
            page_size=cfg.sync_page_size,
            max_pages=cfg.sync_max_pages,
            max_attempts=cfg.sync_max_attempts,
            retry_base_seconds=1,
            retry_max_seconds=8,
            targets={key: GiteaTargetSpec(
                ApplicationRef("example", "Example"), "acme", "app")},
        )
        legacy = sync._sync_gitea_target(cfg, transport, adapter, key)
        conn = self._conn()
        try:
            repo_count = conn.execute(
                "SELECT COUNT(*) AS n FROM repositories").fetchone()["n"]
            legacy_checkpoint = conn.execute(
                "SELECT last_success_at FROM sync_checkpoints "
                "WHERE collector = 'gitea' AND target_key = ?", (key,)
            ).fetchone()
        finally:
            conn.close()
        self.assertEqual(legacy["status"], "succeeded")
        self.assertEqual(repo_count, 1)
        self.assertIsNotNone(legacy_checkpoint["last_success_at"])

    def test_cross_provider_normal_claim(self):
        claim = claim_source_sync_run(
            self.db_path, "source-github", _CANONICAL_URI, "github-run")
        self.assertEqual(claim["status"], "claimed")
        self.assertIsNone(claim["previousRunId"])

    def test_gitea_uses_api_origin_and_old_namespace_is_untouched(self):
        conn = self._conn()
        try:
            conn.execute(
                "INSERT INTO sync_runs (id, collector, target_key, status, "
                "started_at) VALUES ('legacy-run', 'gitea', ?, 'running', ?)",
                (_CANONICAL_URI, utcnow()),
            )
            conn.commit()
        finally:
            conn.close()
        self._insert_dq(
            "gitea", _CANONICAL_URI, "commit", _SHA_A, "legacy_source")

        transport = _GiteaFakeTransport(run_pages=[[_run()]])
        result = self._run_gitea(self._doc(_gitea_config()), transport)
        self.assertEqual(result["status"], "succeeded")
        self.assertEqual(result["collector"], SOURCE_GITEA_COLLECTOR)
        self.assertEqual(result["repositoryUri"], _CANONICAL_URI)

        conn = self._conn()
        try:
            legacy = conn.execute(
                "SELECT status FROM sync_runs WHERE id = 'legacy-run'"
            ).fetchone()
            legacy_dq = conn.execute(
                "SELECT active FROM data_quality_issues "
                "WHERE collector = 'gitea'").fetchone()
            new_runs = conn.execute(
                "SELECT collector, target_key FROM sync_runs "
                "WHERE id != 'legacy-run'").fetchall()
            repo = conn.execute(
                "SELECT canonical_uri FROM repositories").fetchone()
        finally:
            conn.close()
        self.assertEqual(legacy["status"], "running")
        self.assertEqual(legacy_dq["active"], 1)
        self.assertEqual(new_runs[0]["collector"], SOURCE_GITEA_COLLECTOR)
        self.assertEqual(new_runs[0]["target_key"], _CANONICAL_URI)
        self.assertEqual(repo["canonical_uri"], _CANONICAL_URI)

    def test_target_key_equal_to_uri_still_uses_source_collector(self):
        raw = _gitea_config(targets=[{
            "key": _CANONICAL_URI,
            "kind": "source_repository",
            "application": _APP,
            "adapter": "gitea.default",
            "locator": {"owner": "acme", "repository": "app"},
        }])
        doc = self._doc(raw)
        self._insert_dq(
            "gitea", _CANONICAL_URI, "commit", _SHA_A, "legacy_source")
        result = run_gitea_source_ci_sync(
            doc, _CANONICAL_URI, self.db_path, self._resolver(),
            transport=_GiteaFakeTransport(run_pages=[[_run()]]),
        )
        self.assertEqual(result["status"], "succeeded")
        conn = self._conn()
        try:
            legacy = conn.execute(
                "SELECT active FROM data_quality_issues "
                "WHERE collector = 'gitea'").fetchone()
            run_row = conn.execute(
                "SELECT collector, target_key FROM sync_runs").fetchone()
        finally:
            conn.close()
        self.assertEqual(legacy["active"], 1)
        self.assertEqual(run_row["collector"], SOURCE_GITEA_COLLECTOR)
        self.assertEqual(run_row["target_key"], _CANONICAL_URI)

    def test_same_api_origin_different_ui_origins_duplicate_preflight(self):
        adapters = [
            {
                "id": "gitea.one",
                "implementation": "builtin.gitea.v1",
                "api_origin": _API_ORIGIN,
                "ui_origin": "http://ui-one.local",
                "credential": {"type": "bearer_env", "token_env": _TOKEN_ENV},
            },
            {
                "id": "gitea.two",
                "implementation": "builtin.gitea.v1",
                "api_origin": _API_ORIGIN,
                "ui_origin": "http://ui-two.local",
                "credential": {"type": "bearer_env", "token_env": _TOKEN_ENV},
            },
        ]
        raw = _gitea_config(
            adapters=adapters,
            applications=[],
            targets=[
                _source_target(
                    "one", "app", application="default", adapter="gitea.one"),
                _source_target(
                    "two", "app", application="default", adapter="gitea.two"),
            ],
        )
        doc = self._doc(raw)
        targets = [doc.target_by_key["one"], doc.target_by_key["two"]]
        uris = {canonical_source_repository_uri(doc, t) for t in targets}
        self.assertEqual(uris, {_CANONICAL_URI})

        worker = Worker(_V2WorkerConfig(
            doc, data_dir=str(self.tmp), admin_token="admin",
            raw_config_sha256="0" * 64,
        ))
        clock = [1000.0]
        worker._source_sync_now = lambda: clock[0]
        calls = []
        worker._source_sync_runner = lambda target, now: calls.append(target)
        worker._source_sync_start()
        clock[0] = worker._source_sync_next_due
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            worker._source_sync_pending(clock[0])
            for _ in range(2):
                worker._source_sync_attempt_next_target(clock[0])
        self.assertEqual(calls, [])
        self.assertEqual(
            buffer.getvalue().count("skipped_duplicate_repository"), 2)


class CiAndDataQualityTests(_DbCase):
    def test_gitea_empty_repository_fails_closed_without_business_writes(self):
        transport = _GiteaFakeTransport(
            commit_pages=[[]], run_pages=[[]])
        result = self._run_gitea(self._doc(_gitea_config()), transport)
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["errorCode"], "source_revisions_empty")
        conn = self._conn()
        try:
            for table in ("repositories", "source_revisions", "build_runs"):
                count = conn.execute(
                    f"SELECT COUNT(*) AS n FROM {table}").fetchone()["n"]
                self.assertEqual(count, 0, table)
            run_row = conn.execute(
                "SELECT status, error_code FROM sync_runs").fetchone()
            checkpoint = conn.execute(
                "SELECT last_attempt_at, last_success_at, last_error_code "
                "FROM sync_checkpoints").fetchone()
        finally:
            conn.close()
        self.assertEqual(run_row["status"], "failed")
        self.assertEqual(run_row["error_code"], "source_revisions_empty")
        self.assertIsNotNone(checkpoint["last_attempt_at"])
        self.assertIsNone(checkpoint["last_success_at"])
        self.assertEqual(checkpoint["last_error_code"],
                         "source_revisions_empty")

    def test_gitea_empty_commits_with_nonempty_ci_still_fails(self):
        transport = _GiteaFakeTransport(
            commit_pages=[[]], run_pages=[[_run()]])
        result = self._run_gitea(self._doc(_gitea_config()), transport)
        self.assertEqual(result["status"], "failed")
        conn = self._conn()
        try:
            for table in ("repositories", "source_revisions", "build_runs"):
                count = conn.execute(
                    f"SELECT COUNT(*) AS n FROM {table}").fetchone()["n"]
                self.assertEqual(count, 0, table)
        finally:
            conn.close()
        # The empty Source snapshot fails before CI is even collected/imported.
        self.assertFalse(any("/actions/runs" in url for url in transport.requests))

    def test_gitea_nonempty_commits_empty_ci_is_valid_source_snapshot(self):
        transport = _GiteaFakeTransport(
            commit_pages=[[_commit()]], run_pages=[[]])
        result = self._run_gitea(self._doc(_gitea_config()), transport)
        self.assertEqual(result["status"], "succeeded")
        conn = self._conn()
        try:
            revisions = conn.execute(
                "SELECT COUNT(*) AS n FROM source_revisions").fetchone()["n"]
            builds = conn.execute(
                "SELECT COUNT(*) AS n FROM build_runs").fetchone()["n"]
            capability_dq = conn.execute(
                "SELECT COUNT(*) AS n FROM data_quality_issues "
                "WHERE issue_code = 'collector_capability_missing'").fetchone()["n"]
            checkpoint = conn.execute(
                "SELECT last_success_at FROM sync_checkpoints "
                "WHERE collector = ? AND target_key = ?",
                (SOURCE_GITEA_COLLECTOR, _CANONICAL_URI),
            ).fetchone()
        finally:
            conn.close()
        self.assertEqual(revisions, 1)
        self.assertEqual(builds, 0)
        self.assertEqual(capability_dq, 0)
        self.assertIsNotNone(checkpoint["last_success_at"])

    def test_empty_source_failure_preserves_prior_successful_checkpoint(self):
        doc = self._doc(_gitea_config())
        healthy = _GiteaFakeTransport(
            commit_pages=[[_commit()]], run_pages=[[]])
        self.assertEqual(self._run_gitea(doc, healthy)["status"], "succeeded")
        conn = self._conn()
        try:
            before = conn.execute(
                "SELECT cursor_json, last_success_at, last_run_id "
                "FROM sync_checkpoints").fetchone()
            repo_count = conn.execute(
                "SELECT COUNT(*) AS n FROM repositories").fetchone()["n"]
        finally:
            conn.close()

        failed = self._run_gitea(doc, _GiteaFakeTransport(
            commit_pages=[[]], run_pages=[[]]))
        self.assertEqual(failed["status"], "failed")
        conn = self._conn()
        try:
            after = conn.execute(
                "SELECT cursor_json, last_success_at, last_run_id, "
                "last_error_code FROM sync_checkpoints").fetchone()
            counts = {
                table: conn.execute(
                    f"SELECT COUNT(*) AS n FROM {table}").fetchone()["n"]
                for table in ("repositories", "source_revisions", "build_runs")
            }
        finally:
            conn.close()
        self.assertEqual(counts, {
            "repositories": repo_count,
            "source_revisions": 1,
            "build_runs": 0,
        })
        self.assertEqual(after["cursor_json"], before["cursor_json"])
        self.assertEqual(after["last_success_at"], before["last_success_at"])
        self.assertEqual(after["last_run_id"], before["last_run_id"])
        self.assertEqual(after["last_error_code"],
                         "source_revisions_empty")

    def test_capability_missing_imports_source_with_ci_dq(self):
        transport = _GiteaFakeTransport(run_pages=[
            _transport_error("http_404", 1, 404),
        ])
        result = self._run_gitea(self._doc(_gitea_config()), transport)
        self.assertEqual(result["status"], "succeeded_with_warnings")
        conn = self._conn()
        try:
            revisions = conn.execute(
                "SELECT COUNT(*) AS n FROM source_revisions").fetchone()["n"]
            builds = conn.execute(
                "SELECT COUNT(*) AS n FROM build_runs").fetchone()["n"]
            dq = conn.execute(
                "SELECT collector, target_key, resource_kind, issue_code "
                "FROM data_quality_issues").fetchone()
            checkpoint = conn.execute(
                "SELECT last_success_at FROM sync_checkpoints "
                "WHERE collector = ? AND target_key = ?",
                (SOURCE_GITEA_COLLECTOR, _CANONICAL_URI),
            ).fetchone()
        finally:
            conn.close()
        self.assertEqual(revisions, 1)
        self.assertEqual(builds, 0)
        self.assertEqual(dq["collector"], SOURCE_GITEA_COLLECTOR)
        self.assertEqual(dq["target_key"], _CANONICAL_URI)
        self.assertEqual(dq["resource_kind"], "workflow_run")
        self.assertEqual(dq["issue_code"], "collector_capability_missing")
        self.assertIsNotNone(checkpoint["last_success_at"])

    def test_ci_404_after_retry_or_later_page_is_a_failure(self):
        def client(pages):
            return GiteaClient(
                transport=_GiteaFakeTransport(run_pages=pages),
                base_url=_API_ORIGIN,
                owner="acme",
                repository="app",
                page_size=1,
                max_pages=5,
                max_attempts=3,
            )

        first_attempt = client([_transport_error("http_404", 1, 404)])
        self.assertEqual(first_attempt.get_workflow_runs(), [])
        self.assertTrue(first_attempt.workflow_runs_capability_missing)

        retried = client([_transport_error("http_404", 2, 404)])
        with self.assertRaises(TransportError):
            retried.get_workflow_runs()

        later_page = client([
            [_run(run_id=1)],
            _transport_error("http_404", 1, 404),
        ])
        with self.assertRaises(TransportError):
            later_page.get_workflow_runs()

        third_page = client([
            [_run(run_id=1)],
            [_run(run_id=2)],
            _transport_error("http_404", 1, 404),
        ])
        with self.assertRaises(TransportError):
            third_page.get_workflow_runs()

        empty = client([[]])
        self.assertEqual(empty.get_workflow_runs(), [])
        self.assertFalse(empty.workflow_runs_capability_missing)

    def test_ci_auth_failure_fails_target_without_business_writes(self):
        transport = _GiteaFakeTransport(run_pages=[
            _transport_error("http_401", 1, 401),
        ])
        result = self._run_gitea(self._doc(_gitea_config()), transport)
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["errorCode"], "provider_auth_rejected")
        conn = self._conn()
        try:
            for table in ("repositories", "source_revisions", "build_runs",
                          "data_quality_issues"):
                count = conn.execute(
                    f"SELECT COUNT(*) AS n FROM {table}").fetchone()["n"]
                self.assertEqual(count, 0, table)
            run_row = conn.execute(
                "SELECT status, error_code FROM sync_runs").fetchone()
            checkpoint = conn.execute(
                "SELECT last_success_at FROM sync_checkpoints").fetchone()
        finally:
            conn.close()
        self.assertEqual(run_row["status"], "failed")
        self.assertEqual(run_row["error_code"], "provider_auth_rejected")
        self.assertIsNone(checkpoint["last_success_at"])

    def test_invalid_first_ref_is_isolated_and_valid_duplicate_wins(self):
        transport = _GiteaFakeTransport(commit_pages=[[
            {
                "sha": _SHA_A,
                "ref": {},
                "commit": {"author": {"date": "2026-01-01T00:00:00Z"}},
            },
            _commit(ref="valid", date="2026-02-01T00:00:00Z"),
        ]])
        result = self._run_gitea(self._doc(_gitea_config()), transport)
        self.assertEqual(result["status"], "succeeded_with_warnings")
        conn = self._conn()
        try:
            revisions = conn.execute(
                "SELECT commit_sha, ref, committed_at FROM source_revisions"
            ).fetchall()
            dq = conn.execute(
                "SELECT issue_code, active FROM data_quality_issues "
                "WHERE issue_code = 'invalid_commit'").fetchall()
            checkpoint = conn.execute(
                "SELECT last_success_at FROM sync_checkpoints "
                "WHERE collector = ? AND target_key = ?",
                (SOURCE_GITEA_COLLECTOR, _CANONICAL_URI),
            ).fetchone()
        finally:
            conn.close()
        self.assertEqual([(r["commit_sha"], r["ref"], r["committed_at"])
                          for r in revisions],
                         [(_SHA_A, "valid", "2026-02-01T00:00:00Z")])
        self.assertEqual(len(dq), 1)
        self.assertEqual(dq[0]["active"], 1)
        self.assertIsNotNone(checkpoint["last_success_at"])

    def test_invalid_committed_at_is_isolated(self):
        transport = _GiteaFakeTransport(commit_pages=[[
            {
                "sha": _SHA_A,
                "ref": "invalid-first",
                "commit": {"author": {"date": {}}},
            },
            _commit(ref="valid", date="2026-02-01T00:00:00Z"),
        ]])
        result = self._run_gitea(self._doc(_gitea_config()), transport)
        self.assertEqual(result["status"], "succeeded_with_warnings")
        conn = self._conn()
        try:
            revision = conn.execute(
                "SELECT ref, committed_at FROM source_revisions").fetchone()
            dq = conn.execute(
                "SELECT COUNT(*) AS n FROM data_quality_issues "
                "WHERE issue_code = 'invalid_commit' AND active = 1"
            ).fetchone()["n"]
        finally:
            conn.close()
        self.assertEqual((revision["ref"], revision["committed_at"]),
                         ("valid", "2026-02-01T00:00:00Z"))
        self.assertEqual(dq, 1)

    def test_all_invalid_duplicate_sha_fails_closed(self):
        transport = _GiteaFakeTransport(commit_pages=[[
            {"sha": _SHA_A, "ref": {}, "commit": {
                "author": {"date": "2026-01-01T00:00:00Z"}}},
            {"sha": _SHA_A, "ref": [], "commit": {
                "author": {"date": "2026-02-01T00:00:00Z"}}},
        ]])
        result = self._run_gitea(self._doc(_gitea_config()), transport)
        self.assertEqual(result["status"], "failed")
        conn = self._conn()
        try:
            counts = {
                table: conn.execute(
                    f"SELECT COUNT(*) AS n FROM {table}").fetchone()["n"]
                for table in ("repositories", "source_revisions", "build_runs")
            }
            checkpoint = conn.execute(
                "SELECT last_success_at FROM sync_checkpoints").fetchone()
        finally:
            conn.close()
        self.assertEqual(counts, {
            "repositories": 0,
            "source_revisions": 0,
            "build_runs": 0,
        })
        self.assertIsNone(checkpoint["last_success_at"])

    def test_persisted_duplicate_sha_conflict_preserves_projection(self):
        doc = self._doc(_gitea_config())
        transport = _GiteaFakeTransport(commit_pages=[[
            _commit(ref="persisted", date="2026-01-01T00:00:00Z"),
        ]])
        self.assertEqual(self._run_gitea(doc, transport)["status"], "succeeded")
        conn = self._conn()
        try:
            before = conn.execute(
                "SELECT id, commit_sha, ref, committed_at "
                "FROM source_revisions").fetchone()
        finally:
            conn.close()

        conflict = _GiteaFakeTransport(commit_pages=[[
            _commit(ref="first-in-batch", date="2026-02-01T00:00:00Z"),
            _commit(ref="second-in-batch", date="2026-03-01T00:00:00Z"),
        ]])
        result = self._run_gitea(doc, conflict)
        self.assertEqual(result["status"], "succeeded_with_warnings")

        conn = self._conn()
        try:
            rows = conn.execute(
                "SELECT id, commit_sha, ref, committed_at "
                "FROM source_revisions").fetchall()
            dq = conn.execute(
                "SELECT issue_code, active FROM data_quality_issues "
                "WHERE issue_code = 'duplicate_commit_conflict'").fetchall()
        finally:
            conn.close()
        self.assertEqual(len(rows), 1)
        self.assertEqual(dict(rows[0]), dict(before))
        self.assertEqual(len(dq), 1)
        self.assertEqual(dq[0]["active"], 1)

    def test_empty_db_duplicate_sha_conflict_keeps_first_record(self):
        transport = _GiteaFakeTransport(commit_pages=[[
            _commit(ref="first-in-batch", date="2026-02-01T00:00:00Z"),
            _commit(ref="second-in-batch", date="2026-03-01T00:00:00Z"),
        ]])
        result = self._run_gitea(self._doc(_gitea_config()), transport)
        self.assertEqual(result["status"], "succeeded_with_warnings")
        conn = self._conn()
        try:
            rows = conn.execute(
                "SELECT commit_sha, ref, committed_at "
                "FROM source_revisions").fetchall()
            dq = conn.execute(
                "SELECT issue_code, external_ref, active "
                "FROM data_quality_issues").fetchall()
        finally:
            conn.close()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["commit_sha"], _SHA_A)
        self.assertEqual(rows[0]["ref"], "first-in-batch")
        self.assertEqual(rows[0]["committed_at"], "2026-02-01T00:00:00Z")
        self.assertEqual(len(dq), 1)
        self.assertEqual(dq[0]["external_ref"], _SHA_A)
        self.assertEqual(dq[0]["issue_code"], "duplicate_commit_conflict")

    def test_identical_duplicate_sha_has_no_conflict_dq(self):
        commit = _commit(ref="main", date="2026-01-01T00:00:00Z")
        transport = _GiteaFakeTransport(commit_pages=[[commit, dict(commit)]])
        result = self._run_gitea(self._doc(_gitea_config()), transport)
        self.assertEqual(result["status"], "succeeded")
        conn = self._conn()
        try:
            revisions = conn.execute(
                "SELECT COUNT(*) AS n FROM source_revisions").fetchone()["n"]
            dq = conn.execute(
                "SELECT COUNT(*) AS n FROM data_quality_issues "
                "WHERE issue_code = 'duplicate_commit_conflict'").fetchone()["n"]
        finally:
            conn.close()
        self.assertEqual(revisions, 1)
        self.assertEqual(dq, 0)

    def test_normal_single_record_update_semantics_unchanged(self):
        doc = self._doc(_gitea_config())
        first = _GiteaFakeTransport(commit_pages=[[
            _commit(ref="persisted", date="2026-01-01T00:00:00Z"),
        ]])
        self.assertEqual(self._run_gitea(doc, first)["status"], "succeeded")
        second = _GiteaFakeTransport(commit_pages=[[
            _commit(ref="updated", date="2026-02-01T00:00:00Z"),
        ]])
        self.assertEqual(self._run_gitea(doc, second)["status"], "succeeded")
        conn = self._conn()
        try:
            row = conn.execute(
                "SELECT ref, committed_at FROM source_revisions").fetchone()
            dq = conn.execute(
                "SELECT COUNT(*) AS n FROM data_quality_issues "
                "WHERE issue_code = 'duplicate_commit_conflict'").fetchone()["n"]
        finally:
            conn.close()
        self.assertEqual(row["ref"], "updated")
        self.assertEqual(row["committed_at"], "2026-02-01T00:00:00Z")
        self.assertEqual(dq, 0)

    def test_repeat_conflict_sync_has_one_revision_and_one_active_dq(self):
        doc = self._doc(_gitea_config())
        conflict = _GiteaFakeTransport(commit_pages=[[
            _commit(ref="first-in-batch", date="2026-02-01T00:00:00Z"),
            _commit(ref="second-in-batch", date="2026-03-01T00:00:00Z"),
        ]])
        for _ in range(2):
            self.assertEqual(
                self._run_gitea(doc, conflict)["status"],
                "succeeded_with_warnings",
            )
        conn = self._conn()
        try:
            revisions = conn.execute(
                "SELECT COUNT(*) AS n FROM source_revisions").fetchone()["n"]
            dq_rows = conn.execute(
                "SELECT occurrence_count, active FROM data_quality_issues "
                "WHERE issue_code = 'duplicate_commit_conflict'").fetchall()
        finally:
            conn.close()
        self.assertEqual(revisions, 1)
        self.assertEqual(len(dq_rows), 1)
        self.assertEqual(dq_rows[0]["active"], 1)
        self.assertGreaterEqual(dq_rows[0]["occurrence_count"], 2)

    def test_repeat_sync_is_idempotent_for_revisions_and_build_runs(self):
        doc = self._doc(_gitea_config())
        transport = _GiteaFakeTransport(run_pages=[[_run()]])
        self.assertEqual(self._run_gitea(doc, transport)["status"], "succeeded")
        self.assertEqual(self._run_gitea(doc, transport)["status"], "succeeded")
        conn = self._conn()
        try:
            counts = {
                table: conn.execute(
                    f"SELECT COUNT(*) AS n FROM {table}").fetchone()["n"]
                for table in ("repositories", "source_revisions",
                              "build_runs", "sync_runs")
            }
        finally:
            conn.close()
        self.assertEqual(counts, {
            "repositories": 1,
            "source_revisions": 1,
            "build_runs": 1,
            "sync_runs": 2,
        })

    def test_duplicate_sha_keeps_first_revision_and_records_conflict(self):
        transport = _GiteaFakeTransport(commit_pages=[[
            _commit(ref="main"),
            _commit(ref="other", date="2026-02-01T00:00:00Z"),
        ]])
        result = self._run_gitea(self._doc(_gitea_config()), transport)
        self.assertEqual(result["status"], "succeeded_with_warnings")
        conn = self._conn()
        try:
            revisions = conn.execute(
                "SELECT commit_sha, ref FROM source_revisions").fetchall()
            dq = conn.execute(
                "SELECT resource_kind, external_ref, issue_code "
                "FROM data_quality_issues").fetchall()
        finally:
            conn.close()
        self.assertEqual([(r["commit_sha"], r["ref"]) for r in revisions],
                         [(_SHA_A, "main")])
        self.assertEqual(len(dq), 1)
        self.assertEqual(dq[0]["external_ref"], _SHA_A)
        self.assertEqual(dq[0]["issue_code"], "duplicate_commit_conflict")

    def test_identical_duplicate_sha_is_silently_deduped(self):
        application = ApplicationRef(slug=_APP, display_name="Example")
        revision = _commit(ref="main")
        collection = build_gitea_source(
            target_key="gitea:app",
            adapter_id="gitea.default",
            application=application,
            repo_json={
                "full_name": "acme/app",
                "name": "app",
                "id": 1,
                "html_url": f"{_API_ORIGIN}/acme/app",
            },
            commits_json=[revision, dict(revision)],
            base_url=_API_ORIGIN,
            origin=_API_ORIGIN,
        )
        self.assertEqual(len(collection.revisions), 1)
        self.assertEqual(collection.quality, tuple())

    def _seed_origin_artifacts(self):
        conn = self._conn()
        try:
            repo = conn.execute(
                "SELECT id, application_id FROM repositories").fetchone()
            build = conn.execute(
                "SELECT id, revision_id FROM build_runs").fetchone()
            now = utcnow()
            art_a = stable_id("art", f"oci://h/a:sha256:{'a' * 64}")
            art_b = stable_id("art", f"oci://h/b:sha256:{'b' * 64}")
            for artifact_id, digest in ((art_a, "a" * 64), (art_b, "b" * 64)):
                conn.execute(
                    "INSERT INTO artifacts (id, application_id, repository_uri, "
                    "digest_algorithm, digest_hex, artifact_kind) "
                    "VALUES (?, ?, 'oci://h/a', 'sha256', ?, 'ociImage')",
                    (artifact_id, repo["application_id"], digest),
                )
            conn.execute(
                "INSERT INTO source_artifact_links "
                "(id, source_repository_uri, commit_sha, source_revision_id, "
                "artifact_id, artifact_repository_uri, digest_hex, build_run_id, "
                "provider, external_run_id, attempt, link_source, link_status, "
                "observed_at, last_seen_at) "
                "VALUES (?, ?, ?, ?, ?, 'oci://h/a', ?, ?, 'gitea', '7', 1, "
                "'trusted-build-result', 'verified', ?, ?)",
                (stable_id("sal", f"{_CANONICAL_URI}:a"), _CANONICAL_URI,
                 _SHA_A, build["revision_id"], art_a, "a" * 64,
                 build["id"], now, now),
            )
            conn.commit()
        finally:
            conn.close()
        return art_a, art_b

    def test_source_ci_origin_dq_domains_close_independently(self):
        transport = _GiteaFakeTransport(run_pages=[[_run()]])
        doc = self._doc(_gitea_config())
        self.assertEqual(
            self._run_gitea(doc, transport)["status"], "succeeded")
        art_a, art_b = self._seed_origin_artifacts()
        source_dq = self._insert_dq(
            SOURCE_GITEA_COLLECTOR, _CANONICAL_URI, "commit", _SHA_A,
            "old_source")
        ci_dq = self._insert_dq(
            SOURCE_GITEA_COLLECTOR, _CANONICAL_URI, "workflow_run", None,
            "old_ci")
        origin_a = self._insert_dq(
            SOURCE_ORIGIN_COLLECTOR, _CANONICAL_URI, "artifact_origin",
            art_a, "old_origin")
        origin_b = self._insert_dq(
            SOURCE_ORIGIN_COLLECTOR, _CANONICAL_URI, "artifact_origin",
            art_b, "old_origin")
        legacy = self._insert_dq(
            "gitea", _CANONICAL_URI, "commit", _SHA_A, "legacy_source")

        self.assertEqual(
            self._run_gitea(doc, transport)["status"], "succeeded")
        conn = self._conn()
        try:
            active = {
                row["id"]: row["active"] for row in conn.execute(
                    "SELECT id, active FROM data_quality_issues")
            }
            origin = conn.execute(
                "SELECT origin_class FROM artifact_origins "
                "WHERE artifact_id = ?", (art_a,)).fetchone()
            origin_b_row = conn.execute(
                "SELECT 1 FROM artifact_origins WHERE artifact_id = ?",
                (art_b,)).fetchone()
        finally:
            conn.close()
        self.assertEqual(active[source_dq], 0)
        self.assertEqual(active[ci_dq], 0)
        self.assertEqual(active[origin_a], 0)
        self.assertEqual(active[origin_b], 1)
        self.assertEqual(active[legacy], 1)
        self.assertEqual(origin["origin_class"], "platform-built")
        self.assertIsNone(origin_b_row)

    def test_v2_capability_missing_keeps_old_invalid_workflow_dq(self):
        old = self._insert_dq(
            SOURCE_GITEA_COLLECTOR, _CANONICAL_URI, "workflow_run", "7",
            "invalid_workflow_run")
        result = self._run_gitea(
            self._doc(_gitea_config()),
            _GiteaFakeTransport(run_pages=[
                _transport_error("http_404", 1, 404)]),
        )
        self.assertEqual(result["status"], "succeeded_with_warnings")
        conn = self._conn()
        try:
            old_row = conn.execute(
                "SELECT active FROM data_quality_issues WHERE id = ?",
                (old,)).fetchone()
            capability = conn.execute(
                "SELECT active FROM data_quality_issues "
                "WHERE issue_code = 'collector_capability_missing'").fetchone()
            revisions = conn.execute(
                "SELECT COUNT(*) AS n FROM source_revisions").fetchone()["n"]
        finally:
            conn.close()
        self.assertEqual(old_row["active"], 1)
        self.assertEqual(capability["active"], 1)
        self.assertEqual(revisions, 1)

    def test_capability_missing_does_not_close_prior_ci_dq(self):
        doc = self._doc(_gitea_config())
        self.assertEqual(
            self._run_gitea(
                doc, _GiteaFakeTransport(run_pages=[[_run()]]))["status"],
            "succeeded",
        )
        ci_dq = self._insert_dq(
            SOURCE_GITEA_COLLECTOR, _CANONICAL_URI, "workflow_run", None,
            "old_ci")
        result = self._run_gitea(
            doc, _GiteaFakeTransport(run_pages=[
                _transport_error("http_404", 1, 404)]))
        self.assertEqual(result["status"], "succeeded_with_warnings")
        conn = self._conn()
        try:
            old = conn.execute(
                "SELECT active FROM data_quality_issues WHERE id = ?",
                (ci_dq,)).fetchone()
            capability = conn.execute(
                "SELECT active FROM data_quality_issues "
                "WHERE issue_code = 'collector_capability_missing'").fetchone()
        finally:
            conn.close()
        self.assertEqual(old["active"], 1)
        self.assertEqual(capability["active"], 1)

    def test_claim_write_lock_fails_without_run_or_business_write(self):
        transport = _GiteaFakeTransport(run_pages=[[_run()]])
        with mock.patch(
            "crl.imports.database.open_connection",
            side_effect=sqlite3.OperationalError("database is locked"),
        ):
            result = self._run_gitea(
                self._doc(_gitea_config()), transport)
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["errorCode"], "source_sync_claim_failed")
        conn = self._conn()
        try:
            for table in ("sync_runs", "sync_checkpoints",
                          "data_quality_issues", "repositories"):
                count = conn.execute(
                    f"SELECT COUNT(*) AS n FROM {table}").fetchone()["n"]
                self.assertEqual(count, 0, table)
        finally:
            conn.close()

    def test_failure_termination_lock_leaves_run_running_not_successful(self):
        transport = _GiteaFakeTransport(run_pages=[
            _transport_error("http_401", 1, 401),
        ])
        with mock.patch(
            "crl.github_source_sync.fail_source_sync_run",
            side_effect=sqlite3.OperationalError("database is locked"),
        ):
            result = self._run_gitea(
                self._doc(_gitea_config()), transport)
        self.assertEqual(result["status"], "failed")
        conn = self._conn()
        try:
            run_row = conn.execute(
                "SELECT status FROM sync_runs").fetchone()
            checkpoint = conn.execute(
                "SELECT COUNT(*) AS n FROM sync_checkpoints").fetchone()["n"]
        finally:
            conn.close()
        self.assertEqual(run_row["status"], "running")
        self.assertEqual(checkpoint, 0)

    def test_missing_token_has_zero_network_run_and_business_writes(self):
        transport = _GiteaFakeTransport(run_pages=[[_run()]])
        from crl.adapters.gitea_v2_factory import GiteaV2AssemblyError

        with self.assertRaises(GiteaV2AssemblyError):
            self._run_gitea(
                self._doc(_gitea_config()), transport,
                resolver=DictSecretResolver({}),
            )
        self.assertEqual(transport.requests, [])
        self.assertEqual(transport.authorize_calls, [])
        conn = self._conn()
        try:
            for table in ("sync_runs", "sync_checkpoints",
                          "data_quality_issues", "repositories",
                          "source_revisions", "build_runs"):
                count = conn.execute(
                    f"SELECT COUNT(*) AS n FROM {table}").fetchone()["n"]
                self.assertEqual(count, 0, table)
        finally:
            conn.close()


class BoundaryCompatibilityTests(_DbCase):
    def _legacy_ci_404(self, responses):
        from collections import deque
        from email.message import Message
        from urllib.error import HTTPError
        from urllib.parse import parse_qs, urlsplit

        from crl import sync
        from crl.adapters.contracts import ApplicationRef
        from crl.adapters.gitea import BuiltinGiteaAdapter, GiteaTargetSpec
        from crl.http_transport import BoundedHTTPTransport
        from tests.test_slice3_exception_boundary import _fake_cfg

        key = "gitea:acme/app"
        cfg = _fake_cfg(str(self.tmp), {"gitea": {key: {
            "owner": "acme",
            "repository": "app",
            "app_slug": "example",
            "app_display_name": "Example",
        }}}, extra={"ops_gitea_dispatch_enabled": False})
        todo = deque(responses)
        pages: list[int] = []

        class _Opener:
            def open(self, request, timeout):
                parsed = urlsplit(request.full_url)
                page = int(parse_qs(parsed.query).get("page", ["1"])[0])
                if "/actions/runs" in parsed.path:
                    pages.append(page)
                    item = todo.popleft()
                elif "/commits" in parsed.path:
                    item = ([{"sha": "a" * 40}] if page == 1 else [])
                else:
                    item = {"id": 1, "name": "app", "full_name": "acme/app"}
                if isinstance(item, int):
                    raise HTTPError(
                        request.full_url, item, "synthetic", Message(), None)
                body = io.BytesIO(json.dumps(item).encode())
                body.headers = Message()
                return body

        transport = BoundedHTTPTransport(sleep_fn=lambda _: None)
        adapter = BuiltinGiteaAdapter(
            descriptor=sync.build_gitea_descriptor(cfg),
            transport=transport,
            base_url=cfg.gitea_base_url,
            page_size=1,
            max_pages=cfg.sync_max_pages,
            max_attempts=2,
            retry_base_seconds=1,
            retry_max_seconds=1,
            targets={key: GiteaTargetSpec(
                ApplicationRef("example", "Example"), "acme", "app")},
        )
        with mock.patch(
            "crl.http_transport._build_no_redirect_opener",
            return_value=_Opener(),
        ):
            result = sync._sync_gitea_target(cfg, transport, adapter, key)
        self.assertFalse(todo)
        conn = self._conn()
        try:
            counts = tuple(conn.execute(
                f"SELECT COUNT(*) AS n FROM {table}").fetchone()["n"]
                for table in ("repositories", "source_revisions", "build_runs"))
            dq = [row["issue_code"] for row in conn.execute(
                "SELECT issue_code FROM data_quality_issues WHERE active = 1")]
            success = conn.execute(
                "SELECT COUNT(*) AS n FROM sync_checkpoints "
                "WHERE last_success_at IS NOT NULL").fetchone()["n"]
        finally:
            conn.close()
        return result["status"], pages, counts, dq, success

    def test_legacy_gitea_missing_closes_old_workflow_dq(self):
        old = self._insert_dq(
            "gitea", "gitea:acme/app", "workflow_run", "7",
            "invalid_workflow_run")
        status, _pages, counts, dq, success = self._legacy_ci_404([503, 404])
        conn = self._conn()
        try:
            old_row = conn.execute(
                "SELECT active, resolved_at FROM data_quality_issues "
                "WHERE id = ?", (old,)).fetchone()
        finally:
            conn.close()
        self.assertEqual(status, "succeeded_with_warnings")
        self.assertEqual(counts, (1, 1, 0))
        self.assertEqual((old_row["active"], old_row["resolved_at"] is None),
                         (0, False))
        self.assertEqual(dq, ["collector_capability_missing"])
        self.assertEqual(success, 1)

    def test_legacy_gitea_visible_ci_closes_old_workflow_dq(self):
        old = self._insert_dq(
            "gitea", "gitea:acme/app", "workflow_run", "7",
            "invalid_workflow_run")
        status, _pages, _counts, dq, success = self._legacy_ci_404([[]])
        conn = self._conn()
        try:
            old_row = conn.execute(
                "SELECT active FROM data_quality_issues WHERE id = ?",
                (old,)).fetchone()
        finally:
            conn.close()
        self.assertEqual(status, "succeeded")
        self.assertEqual(old_row["active"], 0)
        self.assertEqual(dq, [])
        self.assertEqual(success, 1)

    def test_legacy_gitea_missing_without_old_dq_records_capability(self):
        status, _pages, counts, dq, success = self._legacy_ci_404([503, 404])
        self.assertEqual(status, "succeeded_with_warnings")
        self.assertEqual(counts, (1, 1, 0))
        self.assertEqual(dq, ["collector_capability_missing"])
        self.assertEqual(success, 1)

    def test_legacy_gitea_retry_then_404_is_capability_missing(self):
        self.assertEqual(
            self._legacy_ci_404([503, 404]),
            ("succeeded_with_warnings", [1, 1], (1, 1, 0),
             ["collector_capability_missing"], 1),
        )

    def test_legacy_gitea_second_page_404_is_capability_missing(self):
        self.assertEqual(
            self._legacy_ci_404([
                [{"id": 7, "head_sha": "a" * 40, "status": "completed"}],
                404,
            ]),
            ("succeeded_with_warnings", [1, 2], (1, 1, 0),
             ["collector_capability_missing"], 1),
        )


if __name__ == "__main__":
    unittest.main()
