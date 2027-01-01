"""Artifact-centric operation and scheduling boundaries."""
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from crl.api_read_handlers import _operation_detail
from crl.database import connect, migrate, open_connection
from crl.config_v2 import ConfigV2Error, validate_and_build_config_v2
from crl.operations.queue import create_operation
from crl.worker import Worker


class SourceRetirementTests(unittest.TestCase):
    def test_retired_configuration_rejected(self):
        raw = json.loads((Path(__file__).resolve().parents[1] / "config.example.json").read_text())
        self.assertTrue(validate_and_build_config_v2(raw))
        self.assertFalse(any(t["kind"] == "source_repository" for t in raw["targets"]))
        target = dict(key="gitea:app", kind="source_repository", application="default",
                      adapter="gitea.default", locator=dict(owner="team", repository="app"))
        for change in ({"targets": [target]}, {"operations": {"gitea_dispatch": {}}},
                       {"operations": {"allowed_operation_types": ["scan-source"]}},
                       {"operations": {"allowed_operation_types": ["trusted-build"]}}):
            with self.subTest(change=change), self.assertRaises(ConfigV2Error):
                validate_and_build_config_v2({**raw, **change})

    def test_retired_operations_never_enqueue_or_execute(self):
        conn = sqlite3.connect(":memory:")
        self.addCleanup(conn.close)
        for op in ("scan-source", "trusted-build"):
            with self.assertRaisesRegex(ValueError, "operation_type_retired"):
                create_operation(conn, operation_type=op, target={"kind": "sourceRevision"},
                                 requested_by="test", idempotency_key="retired", ops_config={})
            result = Worker.__new__(Worker)._dispatch_claimed_operation({}, op)
            self.assertEqual((result["status"], result["error_code"]), ("blocked", "operation_type_retired"))
        self.assertEqual(conn.total_changes, 0)

    def test_operation_precedes_due_oci_refresh(self):
        w = Worker.__new__(Worker)
        w._has_claimable_work = Mock(side_effect=[True, False])
        w._tier0_periodic_due = Mock(return_value=True)
        w._run_cycle = Mock(side_effect=[(True, 0), (False, 0)])
        w._reconcile_artifact_evidence_batches = Mock()
        w._maybe_run_tier0_periodic_refresh = Mock()
        w._run_loop_iteration()
        w._maybe_run_tier0_periodic_refresh.assert_not_called()
        w._run_loop_iteration()
        w._maybe_run_tier0_periodic_refresh.assert_called_once_with()

    def test_idle_recovery_before_sleep(self):
        w = Worker.__new__(Worker)
        w._has_claimable_work = Mock(side_effect=[False, True, False, False])
        w._tier0_periodic_due = Mock(return_value=False)
        w._reconcile_artifact_evidence_batches = Mock()
        with patch("time.sleep") as sleep:
            w._run_loop_iteration()
            sleep.assert_not_called()
            w._run_loop_iteration()
            sleep.assert_called_once_with(5)
        self.assertEqual(w._reconcile_artifact_evidence_batches.call_count, 2)

    def _database(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = str(Path(tmp.name) / "crl.db")
        conn = connect(path)
        try:
            migrate(conn)
        finally:
            conn.close()
        return path

    def test_historical_dispatch_readable(self):
        path = self._database()
        with open_connection(path) as conn:
            conn.execute("INSERT INTO applications VALUES ('app','team','Team','t')")
            conn.execute("INSERT INTO repositories (id,application_id,canonical_uri,provider) "
                         "VALUES ('repo','app','https://git.example/team/app','gitea')")
            conn.execute("INSERT INTO operations (id,operation_type,target_kind,target_uri,"
                         "request_json,requested_by,idempotency_key,status,created_at,queued_at,updated_at) "
                         "VALUES ('op','trusted-build','sourceRevision','https://git.example/team/app',"
                         "'{}','test','key','succeeded','t','t','t')")
            conn.execute("INSERT INTO operation_dispatch_records "
                         "(id,operation_id,provider,repository_id,workflow_id,ref,commit_sha,"
                         "request_sha256,status,dispatched_at,response_summary_json) "
                         "VALUES ('d','op','gitea','repo','build.yml','main',?,?,'dispatched','t','{}')",
                         ('a' * 40, 'b' * 64))
            conn.commit()
        handler = Mock(db_path=path)
        _operation_detail(handler, "op", True)
        status, detail, _ = handler._json_response.call_args.args
        self.assertEqual(status, 200)
        self.assertEqual(detail["dispatch"][0]["workflowId"], "build.yml")

    def test_idle_reconcile_runs_abandoned_batch_before_wait(self):
        path = self._database()
        now = "2026-01-01T00:00:00Z"
        conn = connect(path)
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
        worker = Worker.__new__(Worker)
        worker._db_path = path
        worker._config = Mock(objects_dir=str(Path(path).parent))
        worker._tier0_periodic_due = Mock(return_value=False)
        with patch("time.sleep") as wait:
            worker._run_loop_iteration()
            wait.assert_called_once_with(5)
        with open_connection(path) as conn:
            state = conn.execute(
                "SELECT status, error_code FROM artifact_evidence_batches WHERE id = 'batch'"
            ).fetchone()
        self.assertEqual(tuple(state), ("failed", "batch_coordinator_error"))
