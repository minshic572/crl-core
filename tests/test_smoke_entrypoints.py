"""M1 smoke: entry points start, read-only routes answer, inclusion path is
fixture-driven.

- both retained entry points start: ``python -m crl.api --help`` and
  ``python -m crl.worker --help`` exit zero;
- the read-only API answers on loopback with a seeded ``scope_repositories``
  row (``/api/v1/healthz``, ``/api/v1/scope/repositories``,
  ``/api/v1/scope/observed-repositories`` and the static UI);
- the inclusion path is driven end-to-end without external components by
  ``tests/test_selection_sync_worker.py`` (loopback fake OCI registry only).

No Harbor/Gitea/Trivy/Signer is started and no outbound network is used.
"""

from __future__ import annotations

import http.client
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class EntrypointSmokeTests(unittest.TestCase):
    def _help_exits_zero(self, module: str) -> None:
        proc = subprocess.run(
            [sys.executable, "-m", module, "--help"],
            cwd=_REPO_ROOT, capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("usage", proc.stdout.lower())

    def test_api_entrypoint_starts(self) -> None:
        self._help_exits_zero("crl.api")

    def test_worker_entrypoint_starts(self) -> None:
        self._help_exits_zero("crl.worker")


class ReadOnlyRouteSmokeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        from tests.test_api import TestConfig

        cls._tmpdir = tempfile.TemporaryDirectory()
        cls.config = TestConfig(cls._tmpdir.name)

        from crl.database import connect, migrate
        conn = connect(cls.config.db_path)
        migrate(conn)
        conn.execute(
            "INSERT INTO operations (id, operation_type, target_kind, "
            "target_uri, request_json, requested_by, idempotency_key, status, "
            "created_at, queued_at, updated_at) VALUES ('op-smoke', "
            "'sync-repository-selection', 'ociRepository', 'selection', "
            "'{}', 'smoke', 'key-op-smoke', 'succeeded', "
            "'2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00', "
            "'2026-01-01T00:00:00+00:00')"
        )
        conn.execute(
            "INSERT INTO scope_repositories (repository_uri, adapter_id, "
            "application, managed_at, source_operation_id) VALUES "
            "('oci://registry.example.com/team/app', 'builtin.oci.v1', 'shop', "
            "'2026-01-01T00:00:00+00:00', 'op-smoke')"
        )
        conn.commit()
        conn.close()

        from crl.api import _load_static_files, create_server
        _load_static_files()
        cls.server = create_server(cls.config, cls.config.db_path)
        cls._thread = threading.Thread(
            target=cls.server.serve_forever, daemon=True)
        cls._thread.start()
        time.sleep(0.1)
        cls.host = cls.config.listen_host
        cls.port = cls.server.server_address[1]

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        cls._thread.join(timeout=2)
        cls._tmpdir.cleanup()

    def _get(self, path: str) -> tuple[int, bytes]:
        conn = http.client.HTTPConnection(self.host, self.port, timeout=5)
        conn.request("GET", path)
        resp = conn.getresponse()
        data = resp.read()
        status = resp.status
        conn.close()
        return status, data

    def test_healthz_ok(self) -> None:
        status, data = self._get("/api/v1/healthz")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(data)["status"], "ok")

    def test_managed_scope_projection_returns_seeded_row(self) -> None:
        status, data = self._get("/api/v1/scope/repositories")
        self.assertEqual(status, 200)
        body = json.loads(data)
        self.assertEqual(body["count"], 1)
        uris = [item["repositoryUri"] for item in body["items"]]
        self.assertEqual(uris, ["oci://registry.example.com/team/app"])

    def test_observed_scope_projection_answers(self) -> None:
        status, data = self._get("/api/v1/scope/observed-repositories")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(data)["count"], 0)

    def test_static_ui_answers(self) -> None:
        for path in ("/", "/styles.css", "/app-core.js", "/app.js"):
            with self.subTest(path=path):
                status, data = self._get(path)
                self.assertEqual(status, 200)
                self.assertTrue(data)


if __name__ == "__main__":
    unittest.main()
