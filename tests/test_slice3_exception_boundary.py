import json
import os
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


class SyncStatusRunningTests(unittest.TestCase):
    """sync-status: running target without checkpoint must have lastAttemptAt."""

    @classmethod
    def setUpClass(cls):
        cls._tmpdir = tempfile.TemporaryDirectory()
        from tests.test_api import TestConfig
        cls.config = TestConfig(cls._tmpdir.name)
        os.makedirs(cls.config.data_dir, exist_ok=True)

        from crl.database import connect, migrate
        conn = connect(cls.config.db_path)
        migrate(conn)
        conn.close()

        # Insert a running sync_run with NO checkpoint.
        conn = sqlite3.connect(cls.config.db_path)
        conn.execute(
            "INSERT INTO sync_runs (id, collector, target_key, status, "
            "started_at, pages_fetched, records_seen, "
            "records_imported, records_quarantined) "
            "VALUES ('run-a', 'harbor', 'harbor:test/r', 'running', "
            "'2026-02-01T00:00:00Z', 1, 0, 0, 0)"
        )
        # Add a second run with the same started_at to test deterministic ordering.
        conn.execute(
            "INSERT INTO sync_runs (id, collector, target_key, status, "
            "started_at, pages_fetched, records_seen, "
            "records_imported, records_quarantined) "
            "VALUES ('run-b', 'harbor', 'harbor:test/r', 'succeeded_with_warnings', "
            "'2026-02-01T00:00:00Z', 2, 0, 0, 0)"
        )
        conn.commit()
        conn.close()

        cls.config.sync_gitea_targets = {}
        cls.config.sync_harbor_targets = {"harbor:test/r": {}}

        from crl.api import _load_static_files, create_server
        _load_static_files()
        cls.server = create_server(cls.config, cls.config.db_path)
        cls._thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls._thread.start()
        time.sleep(0.1)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls._thread.join(timeout=2)
        cls._tmpdir.cleanup()

    def _get(self, path):
        import http.client as hc
        conn = hc.HTTPConnection(self.config.listen_host,
                                 self.server.server_address[1], timeout=5)
        conn.request("GET", path)
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        return json.loads(data)

    def test_running_target_has_last_attempt_at(self):
        body = self._get("/api/v1/sync-status")
        targets = body.get("targets", [])
        self.assertEqual(len(targets), 1, f"Expected 1 target, got {targets}")
        t = targets[0]
        self.assertEqual(t["status"], "succeeded_with_warnings",
                         "Most recent run should be succeeded_with_warnings "
                         "(deterministic from id DESC)")
        self.assertIsNotNone(t["lastAttemptAt"],
                             "lastAttemptAt must not be null for running/succeeded target")
        self.assertEqual(t["lastAttemptAt"], "2026-02-01T00:00:00Z")
        self.assertEqual(t["totalRuns"], 2)
        self.assertEqual(t["runningRuns"], 1)


if __name__ == "__main__":
    unittest.main()
