"""
Tests for the HTTP API — health, summary, static UI, error handling, security.
"""

import http.client
import ast
import contextlib
import io
import json
import os
import re
import socket
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
import unittest.mock
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


_UI_SCRIPTS = (
    "/app-core.js", "/app-catalog.js", "/app-artifacts.js", "/app-completion.js",
    "/app-origins.js", "/app-batch.js", "/app-reports.js", "/app.js",
)


class TestConfig:
    """Minimal fake config for the API test server."""

    def __init__(self, data_dir: str):
        self.data_dir = data_dir
        self.listen_host = "127.0.0.1"
        self.listen_port = 0  # OS picks a free port
        self.gitea_base_url = "http://gitea.example:3000"
        self.harbor_base_url = "http://harbor.example:5080"
        self.signer_url = "http://signer.example:8090"
        self.verifier_url = "http://verifier.example:8091"
        self.trivy_server_url = "http://trivy-server.example:4954"
        self.sync_interval_seconds = 300
        self.request_timeout_seconds = 30
        self.max_body_bytes = 1_048_576
        self.max_object_bytes = 104_857_600
        self.operation_timeout_seconds = 3600
        self.admin_token = "test-admin-token"

    @property
    def gitea_origin(self):
        return "http://gitea.example:3000"

    @property
    def harbor_origin(self):
        return "http://harbor.example:5080"

    @property
    def db_path(self):
        return str(Path(self.data_dir) / "crl.db")

    @property
    def objects_dir(self):
        return str(Path(self.data_dir) / "objects")

    def configured_source_origins(self):
        """Mirror the real Config opaque source-to-origin mapping (P1-D)."""
        return {"gitea": self.gitea_origin, "harbor": self.harbor_origin}


class APITestCase(unittest.TestCase):
    """Test the HTTP API with a live server on a random port."""

    @classmethod
    def setUpClass(cls):
        cls._tmpdir = tempfile.TemporaryDirectory()
        cls.config = TestConfig(cls._tmpdir.name)

        from crl.database import connect, migrate
        cls.mig_conn = connect(cls.config.db_path)
        migrate(cls.mig_conn)
        cls.mig_conn.close()

        from crl.api import _load_static_files, create_server
        _load_static_files()
        cls.server = create_server(cls.config, cls.config.db_path)

        cls._thread = threading.Thread(target=cls.server.serve_forever,
                                       daemon=True)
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

    def _request(self, method: str, path: str,
                 body: bytes | None = None,
                 headers: dict | None = None
                 ) -> tuple[int, dict | None, bytes, dict]:
        conn = http.client.HTTPConnection(self.host, self.port, timeout=5)
        hdrs = headers or {}
        conn.request(method, path, body=body, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
        resp_headers = dict(resp.getheaders())
        conn.close()

        content_type = resp_headers.get("Content-Type", "")
        parsed = None
        if "application/json" in content_type and data:
            try:
                parsed = json.loads(data)
            except json.JSONDecodeError:
                pass
        return resp.status, parsed, data, resp_headers

    # ---- healthz --------------------------------------------------------

    def test_healthz_returns_ok(self):
        status, body, _, _ = self._request("GET", "/api/v1/healthz")
        self.assertEqual(status, 200)
        self.assertEqual(body["status"], "ok")
        self.assertEqual(body["version"], "poc-v0.1-slice6")
        self.assertEqual(body["database"], "ok")

    def test_healthz_head(self):
        conn = http.client.HTTPConnection(self.host, self.port, timeout=5)
        conn.request("HEAD", "/api/v1/healthz")
        resp = conn.getresponse()
        self.assertEqual(resp.status, 200)
        data = resp.read()
        self.assertEqual(len(data), 0)

    def test_healthz_503_when_db_unavailable(self):
        """If the database file cannot be opened, healthz returns 503."""
        import os

        # Point to a directory that cannot be used as a database path.
        handler_cls = self.server.RequestHandlerClass
        old_path = handler_cls.db_path
        handler_cls.db_path = "/dev/null/nonexistent/crl.db"
        try:
            status, body, _, _ = self._request("GET", "/api/v1/healthz")
            self.assertEqual(status, 503)
            self.assertEqual(body["status"], "degraded")
        finally:
            handler_cls.db_path = old_path

    # ---- summary --------------------------------------------------------

    def test_summary_empty_database(self):
        status, body, _, _ = self._request("GET", "/api/v1/summary")
        self.assertEqual(status, 200)
        self.assertEqual(body["applications"], 0)
        self.assertEqual(body["repositories"], 0)
        self.assertEqual(body["revisions"], 0)
        self.assertEqual(body["buildRuns"], 0)
        self.assertEqual(body["artifacts"], 0)
        self.assertEqual(body["evidenceRecords"], 0)
        self.assertEqual(body["operations"]["queued"], 0)
        self.assertEqual(body["operations"]["running"], 0)
        self.assertEqual(body["operations"]["succeeded"], 0)
        self.assertEqual(body["operations"]["failed"], 0)

    def test_summary_stable_structure(self):
        _, body1, _, _ = self._request("GET", "/api/v1/summary")
        _, body2, _, _ = self._request("GET", "/api/v1/summary")
        self.assertEqual(set(body1.keys()), set(body2.keys()))
        self.assertEqual(body1, body2)

    def test_summary_503_when_db_unavailable(self):
        handler_cls = self.server.RequestHandlerClass
        old_path = handler_cls.db_path
        handler_cls.db_path = "/dev/null/nonexistent/crl.db"
        try:
            status, body, _, _ = self._request("GET", "/api/v1/summary")
            self.assertEqual(status, 503)
            self.assertEqual(body["error"]["code"], "database_unavailable")
        finally:
            handler_cls.db_path = old_path

    # ---- static UI ------------------------------------------------------

    def test_index_returns_html(self):
        status, _, raw, hdrs = self._request("GET", "/")
        self.assertEqual(status, 200)
        ct = hdrs.get("Content-Type", "")
        self.assertIn("text/html", ct)
        self.assertIn(b"<html", raw.lower())
        self.assertNotIn(b'data-trust-legacy-note="1"', raw)
        self.assertNotIn(b'class="nav-trust"', raw)

    def test_static_css(self):
        status, _, raw, hdrs = self._request("GET", "/styles.css")
        self.assertEqual(status, 200)
        self.assertIn("text/css", hdrs.get("Content-Type", ""))

    def test_static_js(self):
        for path in _UI_SCRIPTS:
            with self.subTest(path=path):
                status, _, raw, hdrs = self._request("GET", path)
                self.assertEqual(status, 200)
                self.assertIn("javascript", hdrs.get("Content-Type", ""))
                self.assertTrue(raw)

    # ---- CE-ARTIFACT-HIDE ------------------------------------------------

    def test_ce_artifact_hide_absent_is_front_end_only_and_digest_reachable(
            self):
        """The artifact list hides ``absent`` rows in the front end only.

        The API still returns the absent Artifact (list and direct ``?digest``
        lookup), and the hide is a client-side filter behind an explicit,
        default-checked toggle — never an API query parameter and never a
        deletion.
        """
        static = Path(__file__).resolve().parent.parent / "crl" / "static"
        with open(static / "index.html", encoding="utf-8") as handle:
            index_html = handle.read()
        app_js = "\n".join(
            (static / name[1:]).read_text(encoding="utf-8") for name in _UI_SCRIPTS
        )
        self.assertIn('id="artifact-hide-absent"', index_html)
        self.assertIn('id="artifact-hide-absent" checked', index_html)
        self.assertIn('art.registryPresence === "absent"', app_js)
        self.assertIn("hideAbsent", app_js)
        # The list request never carries a hide parameter (front-end filter).
        self.assertNotIn("hideAbsent=", app_js)
        self.assertNotIn("hide_absent", app_js)

        digest_hex = "b" * 64
        repository_uri = "oci://harbor.example:5080/team/hidden"
        artifact_id = "art-" + "b" * 64
        conn = sqlite3.connect(self.config.db_path)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute(
                "INSERT INTO artifacts (id, repository_uri, "
                "digest_algorithm, digest_hex, artifact_kind, last_seen_at) "
                "VALUES (?, ?, 'sha256', ?, 'ociImage', NULL)",
                (artifact_id, repository_uri, digest_hex))
            conn.execute(
                "INSERT INTO repository_observations (id, repository_uri, "
                "adapter_id, observed_at, completeness, baseline_advancing, "
                "detail_code) VALUES (?, ?, 'builtin.harbor.v1', "
                "'2026-01-01T00:00:00+00:00', 'complete', 1, "
                "'authoritative_absent')",
                ("ro-" + "b" * 64, repository_uri))
            conn.commit()
            status, body, _, _ = self._request("GET", "/api/v1/artifacts")
            self.assertEqual(status, 200)
            listed = [a for a in body["artifacts"]
                      if a["digest"] == f"sha256:{digest_hex}"]
            self.assertEqual(len(listed), 1)
            self.assertEqual(listed[0]["registryPresence"], "absent")
            status, body, _, _ = self._request(
                "GET", f"/api/v1/artifacts?digest={digest_hex}")
            self.assertEqual(status, 200)
            self.assertIn(f"sha256:{digest_hex}",
                          [a["digest"] for a in body["artifacts"]])
        finally:
            conn.execute("DELETE FROM repository_observations WHERE id = ?",
                         ("ro-" + "b" * 64,))
            conn.execute("DELETE FROM artifacts WHERE id = ?", (artifact_id,))
            conn.commit()
            conn.close()

    # ---- unknown route --------------------------------------------------

    def test_unknown_route_404(self):
        status, body, _, _ = self._request("GET", "/api/v1/nonexistent")
        self.assertEqual(status, 404)
        self.assertIn("error", body)
        self.assertEqual(body["error"]["code"], "not_found")

    def test_unknown_route_no_traceback(self):
        _, body, raw, _ = self._request("GET", "/api/v1/nonexistent")
        raw_str = raw.decode("utf-8", errors="replace")
        self.assertNotIn("Traceback", raw_str)
        self.assertNotIn("File \"", raw_str)

    # ---- method not allowed ---------------------------------------------

    def test_post_returns_405(self):
        status, body, _, hdrs = self._request("POST", "/api/v1/healthz")
        self.assertEqual(status, 405)
        self.assertEqual(body["error"]["code"], "method_not_allowed")
        self.assertIn("Allow", hdrs)

    def test_put_returns_405(self):
        status, body, _, hdrs = self._request("PUT", "/api/v1/summary",
                                               body=b"{}")
        self.assertEqual(status, 405)

    def test_delete_returns_405(self):
        status, body, _, _ = self._request("DELETE", "/api/v1/healthz")
        self.assertEqual(status, 405)

    def test_patch_returns_405(self):
        status, body, _, _ = self._request("PATCH", "/")
        self.assertEqual(status, 405)

    def test_post_unknown_route_returns_405(self):
        status, body, _, hdrs = self._request("POST", "/api/v1/nonexistent")
        self.assertEqual(status, 405)
        self.assertIn("Allow", hdrs)
        self.assertEqual(hdrs["Allow"], "GET, HEAD")

    # ---- content-length validation --------------------------------------

    def test_non_numeric_content_length_returns_400(self):
        status, body, _, _ = self._request(
            "GET", "/api/v1/healthz",
            headers={"Content-Length": "abcdef"},
        )
        self.assertEqual(status, 400)
        self.assertEqual(body["error"]["code"], "bad_request")

    def test_negative_content_length_returns_400(self):
        status, body, _, _ = self._request(
            "GET", "/api/v1/healthz",
            headers={"Content-Length": "-1"},
        )
        self.assertEqual(status, 400)

    def test_oversized_content_length_returns_413(self):
        """Content-Length exceeding max_body_bytes must return 413, not 200."""
        status, body, _, hdrs = self._request(
            "GET", "/api/v1/healthz",
            headers={"Content-Length": str(self.config.max_body_bytes + 1)},
        )
        self.assertEqual(status, 413)
        self.assertEqual(body["error"]["code"], "payload_too_large")
        # Security headers must still be present on error responses.
        self.assertEqual(hdrs.get("X-Content-Type-Options"), "nosniff")

    def test_content_length_at_limit_accepted(self):
        """Content-Length exactly at max_body_bytes should be accepted."""
        status, body, _, _ = self._request(
            "GET", "/api/v1/healthz",
            headers={"Content-Length": str(self.config.max_body_bytes)},
        )
        self.assertEqual(status, 200)

    # ---- security headers -----------------------------------------------

    def test_security_headers_present(self):
        _, _, _, hdrs = self._request("GET", "/api/v1/healthz")
        self.assertEqual(hdrs.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(hdrs.get("Referrer-Policy"), "no-referrer")
        self.assertEqual(hdrs.get("Cache-Control"), "no-store")

    def test_security_headers_on_error(self):
        _, _, _, hdrs = self._request("GET", "/api/v1/nonexistent")
        self.assertEqual(hdrs.get("X-Content-Type-Options"), "nosniff")

    def test_security_headers_on_405(self):
        _, _, _, hdrs = self._request("POST", "/api/v1/healthz")
        self.assertEqual(hdrs.get("X-Content-Type-Options"), "nosniff")

    def test_security_headers_on_413(self):
        _, _, _, hdrs = self._request(
            "GET", "/api/v1/healthz",
            headers={"Content-Length": str(self.config.max_body_bytes + 1)},
        )
        self.assertEqual(hdrs.get("X-Content-Type-Options"), "nosniff")

    def test_csp_no_unsafe_inline(self):
        """CSP must not include 'unsafe-inline' — no inline styles/scripts used."""
        _, _, _, hdrs = self._request("GET", "/")
        csp = hdrs.get("Content-Security-Policy", "")
        self.assertIn("default-src 'self'", csp)
        self.assertNotIn("unsafe-inline", csp)
        self.assertIn("style-src 'self'", csp)
        self.assertIn("script-src 'self'", csp)

    # ---- error body shape -----------------------------------------------

    def test_error_response_shape(self):
        status, body, _, _ = self._request("GET", "/api/v1/nonexistent")
        self.assertIn("error", body)
        err = body["error"]
        self.assertIn("code", err)
        self.assertIn("message", err)
        self.assertIn("requestId", err)

    def test_error_body_consistent_for_405(self):
        """405 errors must have the same shape as 404."""
        status, body, _, _ = self._request("POST", "/api/v1/healthz")
        err = body["error"]
        self.assertIn("code", err)
        self.assertIn("requestId", err)

    # ---- no secrets in response -----------------------------------------

    def test_error_no_paths_or_secrets(self):
        _, body, raw, _ = self._request("GET", "/api/v1/nonexistent")
        raw_str = raw.decode("utf-8", errors="replace")
        self.assertNotIn(self._tmpdir.name, raw_str)
        self.assertNotIn("admin_token", raw_str.lower())

    # ---- HTML escaping --------------------------------------------------

    def test_static_html_escapes_script_tag(self):
        _, _, raw, _ = self._request("GET", "/")
        html_str = raw.decode("utf-8", errors="replace")
        scripts = re.findall(r'<script src="([^"]+)"></script>', html_str)
        self.assertEqual(tuple(scripts), _UI_SCRIPTS)
        self.assertEqual(html_str.lower().count("<script"), len(_UI_SCRIPTS))


_API_ROOT = Path(__file__).resolve().parent.parent / "crl"
_API_PY = _API_ROOT / "api_operations.py"

# Frozen token-protected handler set, derived mechanically from the actual
# ``_ops_check_admin_token(self)`` call points (design §6.1).
FROZEN_TOKEN_HANDLERS = frozenset({
    "_create_operation",
    "_cancel_operation",
    "_artifact_evidence_batches_preview",
    "_artifact_evidence_batches_create",
    "_artifact_evidence_batch_cancel",
    "_artifact_sync_evidence",
})


def derive_admin_token_handlers(source: str) -> frozenset[str]:
    """Return the enclosing function names of every admin-token call point."""
    tree = ast.parse(source)
    handlers: set[str] = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.FunctionDef):
            continue
        for child in ast.walk(node):
            if (isinstance(child, ast.Call)
                    and isinstance(child.func, ast.Name)
                    and child.func.id == "_ops_check_admin_token"):
                handlers.add(node.name)
    return frozenset(handlers)


class AdminTokenRouteSetTests(unittest.TestCase):
    """SCOPE-CE-TOKEN-BYPASS: the five Admin Token gates stay intact."""

    # (method, path, body, request headers) for the frozen protected set.
    ROUTES = (
        ("POST", "/api/v1/operations",
         b'{"operationType":"verify-artifact",'
         b'"target":{"kind":"ociArtifact","artifactId":"a"}}'),
        ("POST", "/api/v1/operations/op-nope/cancel", b"{}"),
        ("POST", "/api/v1/artifact-evidence-batches/preview",
         b'{"mode":"fill-gaps","artifactIds":["a"]}'),
        ("POST", "/api/v1/artifact-evidence-batches", b"{}"),
        ("POST", "/api/v1/artifact-evidence-batches/aeb-" + "0" * 64
         + "/cancel", b"{}"),
        # v0.1 scope-discovery-sync: the Artifact evidence-sync write route.
        ("POST", "/api/v1/artifacts/art-" + "0" * 64
         + "/sync-evidence", b"{}"),
    )

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.config = TestConfig(self._tmp.name)
        from crl.database import connect, migrate
        conn = connect(self.config.db_path)
        migrate(conn)
        conn.close()
        from crl.api import _load_static_files, create_server
        _load_static_files()
        self.server = create_server(self.config, self.config.db_path)
        self._thread = threading.Thread(
            target=self.server.serve_forever, daemon=True)
        self._thread.start()
        self.addCleanup(self._thread.join, 2)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.host = self.config.listen_host
        self.port = self.server.server_address[1]

    def _post(self, path: str, body: bytes, headers: dict) -> tuple:
        conn = http.client.HTTPConnection(self.host, self.port, timeout=5)
        self.addCleanup(conn.close)
        conn.request("POST", path, body=body, headers=headers)
        response = conn.getresponse()
        data = response.read()
        parsed = None
        if data:
            try:
                parsed = json.loads(data)
            except json.JSONDecodeError:
                parsed = None
        return response.status, parsed

    def _write_counts(self) -> tuple[int, int]:
        conn = sqlite3.connect(self.config.db_path)
        try:
            ops = conn.execute(
                "SELECT COUNT(*) FROM operations").fetchone()[0]
            scope = conn.execute(
                "SELECT COUNT(*) FROM scope_repositories").fetchone()[0]
        finally:
            conn.close()
        return ops, scope

    def _assert_token_handlers(self, paths):
        found = {}
        for path in paths:
            handlers = derive_admin_token_handlers(path.read_text(encoding="utf-8"))
            if handlers:
                found[path] = handlers
        self.assertEqual(found, {_API_PY: FROZEN_TOKEN_HANDLERS})

    def test_derived_call_points_equal_frozen_expected(self):
        self._assert_token_handlers(_API_ROOT.glob("api*.py"))

    def test_omitting_operation_module_fails_token_check(self):
        with self.assertRaises(AssertionError):
            self._assert_token_handlers(
                p for p in _API_ROOT.glob("api*.py") if p != _API_PY
            )

    def test_removal_control_changes_the_derivation(self):
        source = _API_PY.read_text(encoding="utf-8")
        mutated = source.replace(
            "_ops_check_admin_token(self)", "_ops_check_admin_token_removed(self)",
            1)
        self.assertNotEqual(mutated, source)
        self.assertNotEqual(
            derive_admin_token_handlers(mutated), FROZEN_TOKEN_HANDLERS)
        self.assertNotIn(
            "removed(self)",
            _API_PY.read_text(encoding="utf-8"))

    def test_each_protected_route_rejects_without_token_zero_writes(self):
        before = self._write_counts()
        for method, path, body in self.ROUTES:
            with self.subTest(path=path):
                status, parsed = self._post(
                    path, body, {"Content-Type": "application/json"})
                self.assertEqual(status, 401, path)
                self.assertEqual(
                    parsed["error"]["code"], "admin_token_required", path)
        self.assertEqual(self._write_counts(), before)
        self.assertEqual(before, (0, 0))

    def test_wrong_token_is_rejected_with_invalid_code(self):
        before = self._write_counts()
        for _method, path, body in self.ROUTES:
            with self.subTest(path=path):
                status, parsed = self._post(
                    path, body, {"Content-Type": "application/json",
                                 "X-CRL-Admin-Token": "wrong-token"})
                self.assertEqual(status, 403, path)
                self.assertEqual(
                    parsed["error"]["code"], "admin_token_required", path)
        self.assertEqual(self._write_counts(), before)


def _free_loopback_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]
    finally:
        sock.close()


class V2MainStartupTests(unittest.TestCase):
    """CE-V2-START: ``_main_v2`` must create the single 8090 listener.

    The real ``create_server`` factory is used on an ephemeral loopback port;
    a thin wrapper answers ``/api/v1/healthz`` and ``/scope`` once, shuts the
    listener down, then raises ``KeyboardInterrupt`` so ``_main_v2`` returns.
    No persistent component is started.
    """

    def _raw_doc(self, data_dir: str, port: int, operations) -> dict:
        doc = {
            "config_version": 2,
            "runtime": {
                "data_dir": data_dir, "listen_host": "127.0.0.1",
                "listen_port": port,
            },
            "limits": {
                "request_timeout_seconds": 5, "max_response_bytes": 1 << 20,
                "max_pages": 4, "page_size": 10, "max_attempts": 2,
            },
            "adapters": [],
            "applications": [],
            "targets": [],
            "verification_policies": [],
        }
        if operations is not None:
            doc["operations"] = operations
        return doc

    def _run_once(self, operations) -> dict:
        from crl.api import _main_v2
        from crl.config_v2 import validate_and_build_config_v2

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        data_dir = tmp.name
        port = _free_loopback_port()
        raw = self._raw_doc(data_dir, port, operations)
        doc = validate_and_build_config_v2(raw)
        observed: dict = {}

        import crl.api as api_module
        real_create_server = api_module.create_server

        class HealthCheckingServer:
            def __init__(self, real, scope_runtime):
                self.real = real
                self.scope_runtime = scope_runtime

            @staticmethod
            def _get(path: str, host_header: str | None = None):
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
                headers = {"Host": host_header} if host_header else {}
                conn.request("GET", path, headers=headers)
                response = conn.getresponse()
                body = response.read()
                conn.close()
                return response.status, body

            def serve_forever(self):
                thread = threading.Thread(
                    target=self.real.serve_forever, daemon=True)
                thread.start()
                try:
                    deadline = time.monotonic() + 5
                    while True:
                        try:
                            status, body = self._get("/api/v1/healthz")
                            if status == 200:
                                observed["health"] = json.loads(body)
                                break
                        except OSError:
                            pass
                        if time.monotonic() >= deadline:
                            raise AssertionError("healthz was not reachable")
                        time.sleep(0.02)
                    observed["scopeStatus"], _ = self._get(
                        "/scope", host_header=f"127.0.0.1:{port}")
                finally:
                    self.real.shutdown()
                raise KeyboardInterrupt

            def server_close(self):
                observed["closed"] = True
                self.real.server_close()

        def fake_create_server(config, db_path, scope_runtime=None):
            observed["factoryCalls"] = observed.get("factoryCalls", 0) + 1
            observed["scopeRuntime"] = scope_runtime
            observed["dbPath"] = db_path
            real = real_create_server(
                config, db_path, scope_runtime=scope_runtime)
            return HealthCheckingServer(real, scope_runtime)

        env = {
            key: value for key, value in os.environ.items()
            if key not in (
                "CRL_BIND_HOST", "CRL_BIND_PORT", "CRL_DATA_DIR",
                "CRL_ADMIN_TOKEN",
            )
        }
        env["CRL_BIND_HOST"] = "127.0.0.1"
        env["CRL_BIND_PORT"] = str(port)
        sink = io.StringIO()
        with unittest.mock.patch.dict(os.environ, env, clear=True), \
                unittest.mock.patch.object(
                    api_module, "create_server", side_effect=fake_create_server), \
                contextlib.redirect_stdout(sink), \
                contextlib.redirect_stderr(sink):
            _main_v2(doc, raw)
        observed["dbPathActual"] = os.path.join(data_dir, "crl.db")
        return observed

    def test_v2_main_calls_create_server_healthz_and_scope(self):
        for operations in (None, {}):
            with self.subTest(operations=operations):
                observed = self._run_once(operations)
                self.assertEqual(observed["factoryCalls"], 1)
                self.assertIsNotNone(observed["scopeRuntime"])
                self.assertEqual(observed["dbPath"], observed["dbPathActual"])
                self.assertEqual(observed["health"]["status"], "ok")
                self.assertEqual(observed["scopeStatus"], 200)
                self.assertTrue(observed["closed"])
                conn = sqlite3.connect(observed["dbPath"])
                try:
                    names = {
                        row[0] for row in conn.execute(
                            "SELECT name FROM schema_migrations")
                    }
                finally:
                    conn.close()
                self.assertIn("003_scope_repository_status", names)
                self.assertIn("004_operations_management", names)
                self.assertIn("005_per_evidence_verification", names)


if __name__ == "__main__":
    unittest.main()
