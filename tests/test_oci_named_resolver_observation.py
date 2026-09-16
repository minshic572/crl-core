"""Real-transport observation tests (design PE1–PE5/PE6/PE7/P E8 via HTTP).

Drives the frozen ``OciNamedResolver`` (real urllib HTTP) through a local
loopback server so media-type, digest, not-found and authorization failures
are exercised end to end, not only through an injected fake source.
"""

from __future__ import annotations

import hashlib
import http.server
import json
import sqlite3
import threading
import unittest
from urllib.parse import urlsplit

from crl import database
from crl.collectors.oci_named_resolve import OciNamedResolver
from crl.config_v2 import AdapterV2
from crl.config_v2_assembly import OperatorScopedAuth
from crl.registry_presence import (
    ABSENT,
    PRESENT,
    UNKNOWN,
    OciNamedResolverObservationSource,
    latest_baseline,
    latest_observed_set,
    object_presence,
    observe_repository,
    repository_presence,
)

_REPO_URI = "oci://registry.test/team/app"
_REPO_PATH = "team/app"
_BODY = json.dumps({"schemaVersion": 2, "mediaType":
                    "application/vnd.oci.image.manifest.v1+json"}).encode()
_DIGEST = hashlib.sha256(_BODY).hexdigest()
_WRONG = "b" * 64


class _Handler(http.server.BaseHTTPRequestHandler):
    server_version = "crl-test"

    def log_message(self, *args):  # pragma: no cover - silence
        pass

    def _send(self, status, body=b"", content_type="application/json",
              dcd=None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        if dcd:
            self.send_header("Docker-Content-Digest", dcd)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):  # noqa: N802
        scenario = self.server.scenario
        path = urlsplit(self.path).path
        if path.endswith("/tags/list"):
            if scenario == "name_unknown":
                self._send(404, json.dumps({"errors": [
                    {"code": "NAME_UNKNOWN", "message": "n", "detail": {}}]}
                ).encode())
            elif scenario == "unauthorized":
                self._send(401, json.dumps({"errors": [
                    {"code": "UNAUTHORIZED", "message": "u", "detail": {}}]}
                ).encode())
            elif scenario == "tags_partial":
                self._send(500, b"{}")
            else:
                self._send(200, json.dumps(
                    {"name": _REPO_PATH, "tags": ["v1"]}).encode())
            return
        if "/manifests/" in path:
            if scenario == "bad_media_type":
                self._send(200, _BODY, content_type="application/x-nope",
                           dcd=f"sha256:{_DIGEST}")
            elif scenario == "digest_mismatch":
                self._send(
                    200, _BODY,
                    content_type="application/vnd.oci.image.manifest.v1+json",
                    dcd=f"sha256:{_WRONG}")
            else:
                self._send(
                    200, _BODY,
                    content_type="application/vnd.oci.image.manifest.v1+json",
                    dcd=f"sha256:{_DIGEST}")
            return
        self._send(404, b"{}")


class _Server:
    def __init__(self, scenario):
        self.httpd = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
        self.httpd.scenario = scenario
        self.thread = threading.Thread(
            target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.port = self.httpd.server_address[1]

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


def _observe(scenario):
    server = _Server(scenario)
    try:
        adapter = AdapterV2(
            id="oci-1",
            implementation="builtin.oci-distribution.v1",
            kind="oci",
            api_origin=None,
            ui_origin=None,
            registry_origin=f"http://127.0.0.1:{server.port}",
            allow_http=True,
            credential=None,
            registry_credential=None,
            token_realms=(),
            attestation_bundle_origins=(),
        )
        auth = OperatorScopedAuth(adapter_id="oci-1")
        resolver = OciNamedResolver(adapter=adapter, auth=auth)
        source = OciNamedResolverObservationSource(resolver)
        conn = sqlite3.connect(":memory:")
        conn.row_factory = sqlite3.Row
        database.migrate(conn)
        result = observe_repository(
            conn,
            repository_uri=_REPO_URI,
            adapter_id="oci-1",
            source=source,
            observed_at="2026-01-01T00:00:00+00:00",
        )
        baseline = latest_baseline(conn, _REPO_URI)
        state = (
            repository_presence(baseline),
            object_presence(baseline, latest_observed_set(conn, _REPO_URI),
                            _DIGEST),
        )
        conn.close()
        return result, state
    finally:
        server.close()


class RealTransportObservationTests(unittest.TestCase):
    def test_complete_closed_loop(self):
        result, state = _observe("ok")
        self.assertEqual(result["completeness"], "complete")
        self.assertTrue(result["baseline_advancing"])
        self.assertEqual(state, (PRESENT, PRESENT))

    def test_invalid_media_type_does_not_advance(self):
        result, state = _observe("bad_media_type")
        self.assertEqual(result["completeness"], "partial")
        self.assertFalse(result["baseline_advancing"])
        self.assertEqual(state, (UNKNOWN, UNKNOWN))

    def test_digest_mismatch_does_not_advance(self):
        result, state = _observe("digest_mismatch")
        self.assertEqual(result["completeness"], "partial")
        self.assertFalse(result["baseline_advancing"])
        self.assertEqual(state, (UNKNOWN, UNKNOWN))

    def test_name_unknown_is_authoritative_absent(self):
        result, state = _observe("name_unknown")
        self.assertTrue(result["authoritative_absent"])
        self.assertEqual(state, (ABSENT, ABSENT))

    def test_unauthorized_does_not_advance(self):
        result, state = _observe("unauthorized")
        self.assertFalse(result["baseline_advancing"])
        self.assertEqual(state, (UNKNOWN, UNKNOWN))

    def test_tags_list_error_does_not_advance(self):
        result, state = _observe("tags_partial")
        self.assertFalse(result["baseline_advancing"])
        self.assertEqual(state, (UNKNOWN, UNKNOWN))


if __name__ == "__main__":
    unittest.main()
