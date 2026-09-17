"""
Slice 3 exception boundary tests — authorized/client construct/begin_sync_run
failures for both Gitea and Harbor.  Uses unittest.mock.patch for clean
injection and restoration.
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
from unittest.mock import patch, MagicMock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


def _fake_cfg(tmpdir: str, targets: dict, extra: dict | None = None):
    """Build a minimal config-like object for sync target tests."""
    base = {
        "db_path": tmpdir + "/crl.db",
        "gitea_base_url": "http://gitea.example:3000",
        "gitea_origin": "http://gitea.example:3000",
        "harbor_base_url": "http://harbor.example:5080",
        "harbor_origin": "http://harbor.example:5080",
        "gitea_read_token": "tok",
        "harbor_username": "u",
        "harbor_password": "p",
        "sync_page_size": 50,
        "sync_max_pages": 100,
        "sync_max_attempts": 2,
        "sync_retry_base_seconds": 1,
        "sync_retry_max_seconds": 30,
        "request_timeout_seconds": 10,
        "sync_max_response_bytes": 4_194_304,
        "sync_lock_path": tmpdir + "/lock",
        "sync_gitea_targets": targets.get("gitea", {}),
        "sync_harbor_targets": targets.get("harbor", {}),
    }
    if extra:
        base.update(extra)
    return type("Cfg", (), base)()


class GiteaExceptionBoundaryTests(unittest.TestCase):

    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        from crl.database import connect, migrate
        conn = connect(self._tmpdir.name + "/crl.db")
        migrate(conn)
        conn.close()

    def tearDown(self):
        self._tmpdir.cleanup()

    def _assert_failed_response(self, result, expected_code, injected_secret=None,
                                expected_collector="gitea"):
        """Precise assertion helper for exception boundary tests.

        Args:
            expected_code: The expected errorCode in the result dict (e.g.
                ``"sync_init_failed"``).
            injected_secret: Unique secret string injected into the exception
                message for this test.  Must NOT appear in the full JSON
                response.  Pass ``None`` when the exception message contains
                no secret.
            expected_collector: Expected collector value (``"gitea"`` or
                ``"harbor"``).
        """
        combined = json.dumps(result, ensure_ascii=False)
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["errorCode"], expected_code)
        self.assertEqual(result["collector"], expected_collector)
        self.assertIn("errorMessage", result)
        if injected_secret is not None:
            self.assertNotIn(injected_secret, combined,
                             "Secrets must not appear in response")
        self.assertNotIn("Traceback", combined,
                         "No traceback in response")

    # ------------------------------------------------------------------
    # authorize failure
    # ------------------------------------------------------------------

    def test_authorize_failure_handled(self):
        """Gitea authorize raises → failed dict, no traceback, no secret leaked."""
        from crl.http_transport import BoundedHTTPTransport
        with patch.object(BoundedHTTPTransport, "authorize_gitea",
                          side_effect=RuntimeError("auth failed SECRET-abc-token")):
            import crl.sync as sm
            with patch.object(sm, "begin_sync_run"), patch.object(sm, "fail_sync_run"):
                from crl.sync import _sync_gitea_target
                t = BoundedHTTPTransport(timeout_seconds=5)
                cfg = _fake_cfg(self._tmpdir.name, {
                    "gitea": {"gitea:admin/test": {
                        "owner": "admin", "repository": "test",
                        "app_slug": "test", "app_display_name": "T",
                    }}
                })
                result = _sync_gitea_target(cfg, t, object(),
                                            "gitea:admin/test")
                self._assert_failed_response(
                    result,
                    expected_code="sync_init_failed",
                    injected_secret="SECRET-abc-token",
                    expected_collector="gitea",
                )
                sm.begin_sync_run.assert_not_called()

    # ------------------------------------------------------------------
    # client construction failure
    # ------------------------------------------------------------------

    def test_client_construct_failure_handled(self):
        """GiteaClient construction raises inside the Adapter → failed
        dict, no secret leaked (P1-B seam: the client is constructed at
        collection time, after the sync run record exists)."""
        import crl.sync as sm
        from crl.http_transport import BoundedHTTPTransport
        mock_gitea = MagicMock(side_effect=TypeError("bad args SECRET-xyz"))
        with patch("crl.adapters.gitea.GiteaClient", mock_gitea):
            with patch.object(sm, "begin_sync_run"), patch.object(sm, "fail_sync_run"):
                from crl.sync import (
                    _build_gitea_sync_registry, _sync_gitea_target,
                )
                t = BoundedHTTPTransport(timeout_seconds=5)
                cfg = _fake_cfg(self._tmpdir.name, {
                    "gitea": {"gitea:admin/test": {
                        "owner": "admin", "repository": "test",
                        "app_slug": "test", "app_display_name": "T",
                    }}
                }, extra={
                    "ops_gitea_dispatch_enabled": False,
                    "evidence_harbor_registry": None,
                })
                registry = _build_gitea_sync_registry(cfg, t)
                result = _sync_gitea_target(
                    cfg, t, registry.implementation_for("gitea:admin/test"),
                    "gitea:admin/test",
                )
                self._assert_failed_response(
                    result,
                    expected_code="sync_failed",
                    injected_secret="SECRET-xyz",
                    expected_collector="gitea",
                )
                mock_gitea.assert_called_once()
                sm.begin_sync_run.assert_called_once()
                sm.fail_sync_run.assert_called_once()

    # ------------------------------------------------------------------
    # begin_sync_run failure
    # ------------------------------------------------------------------

    def test_begin_sync_run_failure_handled(self):
        """Gitea begin_sync_run raises → failed dict."""
        import crl.sync as sm
        from crl.http_transport import BoundedHTTPTransport
        with patch.object(sm, "begin_sync_run",
                          side_effect=OSError("disk full")):
            with patch.object(sm, "fail_sync_run"):
                from crl.sync import _sync_gitea_target
                t = BoundedHTTPTransport(timeout_seconds=5)
                cfg = _fake_cfg(self._tmpdir.name, {
                    "gitea": {"gitea:admin/test": {
                        "owner": "admin", "repository": "test",
                        "app_slug": "test", "app_display_name": "T",
                    }}
                })
                result = _sync_gitea_target(cfg, t, object(),
                                            "gitea:admin/test")
                self._assert_failed_response(
                    result,
                    expected_code="sync_init_failed",
                    expected_collector="gitea",
                )


class HarborExceptionBoundaryTests(unittest.TestCase):

    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        from crl.database import connect, migrate
        conn = connect(self._tmpdir.name + "/crl.db")
        migrate(conn)
        conn.close()

    def tearDown(self):
        self._tmpdir.cleanup()

    def _assert_failed_response(self, result, expected_code, injected_secret=None,
                                expected_collector="harbor"):
        """Precise assertion helper for Harbor exception boundary tests."""
        combined = json.dumps(result, ensure_ascii=False)
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["errorCode"], expected_code)
        self.assertEqual(result["collector"], expected_collector)
        self.assertIn("errorMessage", result)
        if injected_secret is not None:
            self.assertNotIn(injected_secret, combined,
                             "Secrets must not appear in response")
        self.assertNotIn("Traceback", combined,
                         "No traceback in response")

    # ------------------------------------------------------------------
    # authorize failure
    # ------------------------------------------------------------------

    def test_authorize_failure_handled(self):
        """Harbor authorize raises → failed dict, no secret leaked."""
        from crl.http_transport import BoundedHTTPTransport
        with patch.object(BoundedHTTPTransport, "authorize_harbor",
                          side_effect=RuntimeError("bad creds SECRET-harbor-auth")):
            import crl.sync as sm
            with patch.object(sm, "begin_sync_run"), patch.object(sm, "fail_sync_run"):
                from crl.sync import _sync_harbor_target
                t = BoundedHTTPTransport(timeout_seconds=5)
                cfg = _fake_cfg(self._tmpdir.name, {
                    "harbor": {"harbor:test/repo": {
                        "project": "test", "repository": "repo",
                        "web_url": "", "app_slug": "test", "app_display_name": "T",
                    }}
                })
                result = _sync_harbor_target(cfg, t, object(), "harbor:test/repo")
                self._assert_failed_response(
                    result,
                    expected_code="sync_init_failed",
                    injected_secret="SECRET-harbor-auth",
                    expected_collector="harbor",
                )
                sm.begin_sync_run.assert_not_called()

    # ------------------------------------------------------------------
    # client construction failure
    # ------------------------------------------------------------------

    def test_client_construct_failure_handled(self):
        """HarborClient construction raises inside the Adapter → failed dict
        with no traceback or secret.  P1-C: the client is constructed lazily
        inside ``collect_artifacts`` (after the run is begun), so the failure
        is recorded as ``sync_failed`` — never a capability or an init
        failure, and never a leaked traceback."""
        import crl.sync as sm
        import crl.adapters.harbor as harbor_adapter_mod
        from crl.adapters.assembly import build_harbor_descriptor
        from crl.adapters.contracts import ApplicationRef
        from crl.adapters.harbor import (
            BuiltinHarborObservationExtension,
            HarborTargetSpec,
        )
        from crl.http_transport import BoundedHTTPTransport
        mock_harbor = MagicMock(side_effect=TypeError("bad args SECRET-harbor-construct"))
        with patch.object(harbor_adapter_mod, "HarborClient", mock_harbor):
            with patch.object(sm, "begin_sync_run"), patch.object(sm, "fail_sync_run"):
                from crl.sync import _sync_harbor_target
                t = BoundedHTTPTransport(timeout_seconds=5)
                cfg = _fake_cfg(self._tmpdir.name, {
                    "harbor": {"harbor:test/repo": {
                        "project": "test", "repository": "repo",
                        "web_url": "", "app_slug": "test", "app_display_name": "T",
                    }}
                })
                adapter = BuiltinHarborObservationExtension(
                    descriptor=build_harbor_descriptor(cfg),
                    transport=t,
                    base_url=cfg.harbor_base_url,
                    page_size=cfg.sync_page_size,
                    max_pages=cfg.sync_max_pages,
                    max_attempts=cfg.sync_max_attempts,
                    retry_base_seconds=cfg.sync_retry_base_seconds,
                    retry_max_seconds=cfg.sync_retry_max_seconds,
                    targets={"harbor:test/repo": HarborTargetSpec(
                        application=ApplicationRef(slug="test", display_name="T"),
                        project="test", repository="repo", web_url="",
                    )},
                )
                result = _sync_harbor_target(cfg, t, adapter, "harbor:test/repo")
                self._assert_failed_response(
                    result,
                    expected_code="sync_failed",
                    injected_secret="SECRET-harbor-construct",
                    expected_collector="harbor",
                )
                mock_harbor.assert_called_once()
                sm.begin_sync_run.assert_called_once()

    # ------------------------------------------------------------------
    # begin_sync_run failure
    # ------------------------------------------------------------------

    def test_begin_sync_run_failure_handled(self):
        """Harbor begin_sync_run raises → failed dict."""
        import crl.sync as sm
        from crl.http_transport import BoundedHTTPTransport
        with patch.object(sm, "begin_sync_run",
                          side_effect=OSError("disk full")):
            with patch.object(sm, "fail_sync_run"):
                from crl.sync import _sync_harbor_target
                t = BoundedHTTPTransport(timeout_seconds=5)
                cfg = _fake_cfg(self._tmpdir.name, {
                    "harbor": {"harbor:test/repo": {
                        "project": "test", "repository": "repo",
                        "web_url": "", "app_slug": "test", "app_display_name": "T",
                    }}
                })
                result = _sync_harbor_target(cfg, t, object(), "harbor:test/repo")
                self._assert_failed_response(
                    result,
                    expected_code="sync_init_failed",
                    expected_collector="harbor",
                )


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
