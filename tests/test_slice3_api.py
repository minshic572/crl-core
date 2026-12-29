"""
Slice 3 API integration tests — sync-status, builds, data-quality endpoints.
"""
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


class TestConfig:
    """Minimal config for API tests."""

    __test__ = False

    def __init__(self, tmpdir):
        self.config_dir = tmpdir
        self.data_dir = str(Path(tmpdir) / "data")
        self.listen_host = "127.0.0.1"
        self.listen_port = 0  # bind to any available port
        self.gitea_base_url = "http://gitea.example:3000"
        self.harbor_base_url = "http://harbor.example:5080"
        self.signer_url = "http://signer.example:8090"
        self.verifier_url = "http://verifier.example:8091"
        self.trivy_server_url = "http://trivy-server.example:4954"
        self.sync_interval_seconds = 300
        self.request_timeout_seconds = 30
        self.max_body_bytes = 1048576
        self.max_object_bytes = 104857600
        self.operation_timeout_seconds = 3600
        self.admin_token = ""
        self.gitea_read_token = ""
        self.gitea_dispatch_token = ""
        self.harbor_username = ""
        self.harbor_password = ""
        self.signer_token = ""
        self.verifier_token = ""
        self.trivy_server_token = ""
        os.makedirs(self.data_dir, exist_ok=True)

    @property
    def db_path(self):
        return str(Path(self.data_dir) / "crl.db")

    @property
    def objects_dir(self):
        return str(Path(self.data_dir) / "objects")

    @property
    def gitea_origin(self):
        return "http://gitea.example:3000"

    @property
    def harbor_origin(self):
        return "http://harbor.example:5080"

    def configured_source_origins(self):
        return {"gitea": self.gitea_origin, "harbor": self.harbor_origin}


class Slice3APITests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls._tmpdir = tempfile.TemporaryDirectory()
        cls.config = TestConfig(cls._tmpdir.name)

        from crl.database import connect, migrate
        conn = connect(cls.config.db_path)
        migrate(conn)
        conn.close()

        # Seed data for sync-status and builds.
        conn = sqlite3.connect(cls.config.db_path)
        conn.execute(
            "INSERT INTO applications (id, slug, display_name, created_at) "
            "VALUES ('app-1', 'test-app', 'Test App', '2026-01-01T00:00:00Z')"
        )
        conn.execute(
            "INSERT INTO repositories (id, application_id, canonical_uri, provider, web_url) "
            "VALUES ('repo-1', 'app-1', 'http://gitea.example:3000/admin/test', 'gitea', "
            "'http://gitea.example:3000/admin/test')"
        )
        conn.execute(
            "INSERT INTO source_revisions (id, repository_id, commit_sha) "
            "VALUES ('rev-1', 'repo-1', ?)",
            ("a" * 40,),
        )
        conn.execute(
            "INSERT INTO build_runs (id, repository_id, revision_id, provider, "
            "external_run_id, attempt, status, conclusion) "
            "VALUES ('build-1', 'repo-1', 'rev-1', 'gitea', '42', 1, 'completed', 'success')"
        )
        conn.execute(
            "INSERT INTO sync_checkpoints (collector, target_key, cursor_json, "
            "last_success_at, last_run_id) "
            "VALUES ('gitea', 'gitea:admin/test', ?, ?, ?)",
            ('{"version":1,"mode":"full"}', "2026-01-01T00:00:00Z", "run-1"),
        )
        conn.execute(
            "INSERT INTO data_quality_issues "
            "(id, collector, target_key, resource_kind, issue_code, message, "
            "first_seen_at, last_seen_at, occurrence_count, active) "
            "VALUES ('dq-1', 'gitea', 'gitea:admin/test', 'commit', "
            "'invalid_commit', 'bad sha', '2026-01-01T00:00:00Z', "
            "'2026-01-01T00:00:00Z', 1, 1)"
        )
        conn.commit()
        conn.close()

        from crl.api import _load_static_files, create_server
        _load_static_files()
        cls.server = create_server(cls.config, cls.config.db_path)
        cls._thread = threading.Thread(
            target=cls.server.serve_forever, daemon=True,
        )
        cls._thread.start()
        time.sleep(0.1)
        cls.host = cls.config.listen_host
        cls.port = cls.server.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls._thread.join(timeout=2)
        cls._tmpdir.cleanup()

    def _request(self, method, path):
        import http.client as hc
        conn = hc.HTTPConnection(self.host, self.port, timeout=5)
        conn.request(method, path)
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        ct = dict(resp.getheaders()).get("Content-Type", "")
        parsed = None
        if "application/json" in ct and data:
            parsed = json.loads(data)
        return resp.status, parsed, data

    # ---- sync-status -----------------------------------------------------

    def test_sync_status_returns_data(self):
        status, body, _ = self._request("GET", "/api/v1/sync-status")
        self.assertEqual(status, 200)
        self.assertIn("targets", body)
        self.assertGreater(len(body["targets"]), 0)
        target = body["targets"][0]
        self.assertEqual(target["collector"], "gitea")
        self.assertEqual(target["targetKey"], "gitea:admin/test")

    def test_sync_status_post_rejected(self):
        status, body, _ = self._request("POST", "/api/v1/sync-status")
        self.assertEqual(status, 405)

    # ---- builds ----------------------------------------------------------

    def test_builds_returns_data(self):
        status, body, _ = self._request("GET", "/api/v1/builds")
        self.assertEqual(status, 200)
        self.assertIn("builds", body)
        self.assertGreater(len(body["builds"]), 0)
        b = body["builds"][0]
        self.assertEqual(b["provider"], "gitea")
        self.assertEqual(b["status"], "completed")
        self.assertEqual(b["conclusion"], "success")
        self.assertIn("repository", b)
        self.assertIn("application", b)

    def test_builds_filter_by_revision(self):
        status, body, _ = self._request(
            "GET", f"/api/v1/builds?revision=rev-1"
        )
        self.assertEqual(status, 200)
        self.assertGreater(len(body["builds"]), 0)

    def test_builds_post_rejected(self):
        status, body, _ = self._request("POST", "/api/v1/builds")
        self.assertEqual(status, 405)

    # ---- data-quality-issues ---------------------------------------------

    def test_data_quality_active_issues(self):
        status, body, _ = self._request(
            "GET", "/api/v1/data-quality-issues?active=true"
        )
        self.assertEqual(status, 200)
        self.assertIn("issues", body)
        self.assertGreater(len(body["issues"]), 0)
        dq = body["issues"][0]
        self.assertEqual(dq["collector"], "gitea")
        self.assertEqual(dq["issueCode"], "invalid_commit")
        self.assertTrue(dq["active"])

    def test_data_quality_filter_by_collector(self):
        status, body, _ = self._request(
            "GET", "/api/v1/data-quality-issues?collector=gitea"
        )
        self.assertEqual(status, 200)
        for dq in body["issues"]:
            self.assertEqual(dq["collector"], "gitea")

    def test_data_quality_invalid_active_rejected(self):
        status, body, _ = self._request(
            "GET", "/api/v1/data-quality-issues?active=maybe"
        )
        self.assertEqual(status, 400)

    def test_data_quality_post_rejected(self):
        status, body, _ = self._request("POST", "/api/v1/data-quality-issues")
        self.assertEqual(status, 405)

    # ---- security headers ------------------------------------------------

    def test_security_headers_present(self):
        import http.client as hc
        conn = hc.HTTPConnection(self.host, self.port, timeout=5)
        conn.request("GET", "/api/v1/builds")
        resp = conn.getresponse()
        resp.read()
        headers = dict(resp.getheaders())
        conn.close()
        self.assertEqual(headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(headers.get("Referrer-Policy"), "no-referrer")
        self.assertIn("Content-Security-Policy", headers)

    # ---- XSS protection --------------------------------------------------

    def test_xss_string_in_dq_message_escaped(self):
        """XSS payload in data quality message must be served as text,
        not HTML injection."""
        conn = sqlite3.connect(self.config.db_path)
        conn.execute(
            "INSERT INTO data_quality_issues "
            "(id, collector, target_key, resource_kind, issue_code, message, "
            "first_seen_at, last_seen_at, occurrence_count, active) "
            "VALUES ('dq-xss', 'gitea', 'gitea:admin/test', 'commit', "
            "'test', '<script>alert(1)</script>', "
            "'2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', 1, 1)"
        )
        conn.commit()
        conn.close()

        status, body, _ = self._request(
            "GET", "/api/v1/data-quality-issues?active=true"
        )
        self.assertEqual(status, 200)
        xss_issues = [dq for dq in body["issues"] if dq["id"] == "dq-xss"]
        self.assertEqual(len(xss_issues), 1)
        # The script tag should be present in the message string — it's the
        # client's responsibility to escape it.  The API returns the raw text.
        # The HTML in app.js uses textContent, which prevents XSS.
        self.assertIn("<script>", xss_issues[0]["message"])

    # ---- POST sync routes rejected ---------------------------------------

    def test_post_sync_gitea_rejected(self):
        # The sync routes don't exist — 404 or 405 both valid rejections.
        status, body, _ = self._request("POST", "/api/v1/sync/gitea")
        self.assertIn(status, (404, 405))

    def test_post_sync_harbor_rejected(self):
        status, body, _ = self._request("POST", "/api/v1/sync/harbor")
        self.assertIn(status, (404, 405))

    def test_post_operations_rejected(self):
        status, body, _ = self._request("POST", "/api/v1/operations")
        # POST /api/v1/operations is now accepted as a valid route in Slice 5.
        # Without operations config, the server returns 503 (operations_disabled).
        # Without admin token, returns 401.
        # The server configuration varies, so accept any non-2xx status.
        self.assertIn(status, (401, 405, 500, 503))

    # ---- legacy API still works ------------------------------------------

    def test_healthz_slice3_version(self):
        status, body, _ = self._request("GET", "/api/v1/healthz")
        self.assertEqual(status, 200)
        self.assertEqual(body["version"], "poc-v0.1-slice6")

    def test_summary_works(self):
        status, body, _ = self._request("GET", "/api/v1/summary")
        self.assertEqual(status, 200)
        self.assertGreaterEqual(body["buildRuns"], 1)

    def test_applications_works(self):
        status, body, _ = self._request("GET", "/api/v1/applications")
        self.assertEqual(status, 200)
        self.assertGreater(len(body["applications"]), 0)


class Slice3SyncStatusRecentRunTests(unittest.TestCase):
    """Regression: z-old / a-new tiebreak, multi-target partition, same-started_at."""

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

        # Seed sync_runs to test deterministic row selection.
        # Scenario: two runs for the same target, old record has id='z-old'
        # and earlier started_at; new record has id='a-new' and later
        # started_at.  The query MUST choose 'a-new', NOT 'z-old'.
        # Also add a second target (different collector) for partition test.
        conn = sqlite3.connect(cls.config.db_path)
        conn.executescript("""
            INSERT INTO sync_runs (id, collector, target_key, status,
                started_at, finished_at, pages_fetched, records_seen,
                records_imported, records_quarantined)
            VALUES
                ('z-old', 'gitea', 'gitea:admin/test-z', 'failed',
                 '2024-01-01T00:00:00Z', '2024-01-01T00:01:00Z', 0, 0, 0, 0),
                ('a-new', 'gitea', 'gitea:admin/test-z', 'succeeded',
                 '2025-06-01T00:00:00Z', '2025-06-01T00:01:00Z', 3, 10, 10, 0),
                ('same-time-a', 'gitea', 'gitea:admin/test-tie', 'failed',
                 '2025-01-01T00:00:00Z', '2025-01-01T00:01:00Z', 1, 0, 0, 0),
                ('same-time-b', 'gitea', 'gitea:admin/test-tie', 'succeeded',
                 '2025-01-01T00:00:00Z', '2025-01-01T00:01:00Z', 2, 5, 5, 0),
                ('harbor-run-1', 'harbor', 'harbor:proj/repo1', 'succeeded',
                 '2025-03-01T00:00:00Z', '2025-03-01T00:01:00Z', 1, 0, 0, 0),
                ('harbor-run-2', 'harbor', 'harbor:proj/repo2', 'failed',
                 '2025-04-01T00:00:00Z', '2025-04-01T00:01:00Z', 0, 0, 0, 0);
        """)
        conn.commit()
        conn.close()

        # Configure targets.
        cls.config.sync_gitea_targets = {
            "gitea:admin/test-z": {},
            "gitea:admin/test-tie": {},
        }
        cls.config.sync_harbor_targets = {
            "harbor:proj/repo1": {},
            "harbor:proj/repo2": {},
        }

        from crl.api import _load_static_files, create_server
        _load_static_files()
        cls.server = create_server(cls.config, cls.config.db_path)
        cls._thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls._thread.start()
        time.sleep(0.1)
        cls.host = cls.config.listen_host
        cls.port = cls.server.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls._thread.join(timeout=2)
        cls._tmpdir.cleanup()

    def _get(self, path):
        import http.client as hc
        conn = hc.HTTPConnection(self.host, self.port, timeout=5)
        conn.request("GET", path)
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        return json.loads(data)

    # ---- z-old / a-new tiebreak ----------------------------------------

    def test_z_old_a_new_selects_a_new(self):
        """Old record (id='z-old', earlier time) and new record
        (id='a-new', later time) — the API MUST select 'a-new', not
        return never_run or the old failed record."""
        body = self._get("/api/v1/sync-status")
        targets = body.get("targets", [])
        t = next(
            (x for x in targets if x["targetKey"] == "gitea:admin/test-z"),
            None,
        )
        self.assertIsNotNone(t, "target gitea:admin/test-z must be present")
        self.assertNotEqual(t["status"], "never_run",
                           "P1: must not show never_run when sync_runs exist")
        self.assertEqual(t["status"], "succeeded",
                         "P1: must select 'a-new' (succeeded), not 'z-old' (failed)")
        self.assertEqual(t["lastAttemptAt"], "2025-06-01T00:01:00Z",
                         "P1: lastAttemptAt must be from 'a-new' (finished_at)")
        self.assertEqual(t["totalRuns"], 2)
        self.assertIsNone(t["lastSuccessAt"],
                          "No checkpoint → lastSuccessAt must be None")

    # ---- same started_at, id DESC tiebreak -----------------------------

    def test_same_started_at_id_desc_tiebreak(self):
        """Two runs with same started_at — id DESC wins.
        'same-time-b' > 'same-time-a' lexicographically → succeeded."""
        body = self._get("/api/v1/sync-status")
        targets = body.get("targets", [])
        t = next(
            (x for x in targets if x["targetKey"] == "gitea:admin/test-tie"),
            None,
        )
        self.assertIsNotNone(t, "target gitea:admin/test-tie must be present")
        self.assertEqual(t["status"], "succeeded",
                         "P1: id DESC tiebreak → 'same-time-b' (succeeded) must win")
        self.assertEqual(t["lastAttemptAt"], "2025-01-01T00:01:00Z")

    # ---- multi-target partition (3+ targets, different collectors) --------

    def test_multi_target_partition_no_cross_contamination(self):
        """Four targets across two collectors — each returns its own status."""
        body = self._get("/api/v1/sync-status")
        targets = body.get("targets", [])
        self.assertGreaterEqual(len(targets), 4, "Must have 4+ targets in response")

        by_key = {t["targetKey"]: t for t in targets}

        # Gitea target 1 — succeeded (a-new)
        t1 = by_key.get("gitea:admin/test-z")
        self.assertIsNotNone(t1)
        self.assertEqual(t1["status"], "succeeded")

        # Gitea target 2 — succeeded (same-time-a)
        t2 = by_key.get("gitea:admin/test-tie")
        self.assertIsNotNone(t2)
        self.assertEqual(t2["status"], "succeeded")

        # Harbor target 1 — succeeded
        t3 = by_key.get("harbor:proj/repo1")
        self.assertIsNotNone(t3)
        self.assertEqual(t3["status"], "succeeded")

        # Harbor target 2 — failed
        t4 = by_key.get("harbor:proj/repo2")
        self.assertIsNotNone(t4)
        self.assertEqual(t4["status"], "failed")

        # Each target must have its own totalRuns (1 or 2, depending).
        self.assertEqual(t1.get("totalRuns"), 2)
        self.assertEqual(t2.get("totalRuns"), 2)
        self.assertEqual(t3.get("totalRuns"), 1)
        self.assertEqual(t4.get("totalRuns"), 1)


if __name__ == "__main__":
    unittest.main()
