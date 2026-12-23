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
import re
import threading
import time
import unittest
import unittest.mock
from urllib.parse import parse_qs, urlsplit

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
        self.server.accept_headers.append((path, self.headers.get("Accept", "")))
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
            if scenario == "require_manifest_accept":
                accept = self.headers.get("Accept", "")
                required = (
                    "application/vnd.oci.image.manifest.v1+json",
                    "application/vnd.oci.image.index.v1+json",
                    "application/vnd.docker.distribution.manifest.v2+json",
                    "application/vnd.docker.distribution.manifest.list.v2+json",
                )
                if not all(media_type in accept for media_type in required):
                    self._send(404, json.dumps({"errors": [
                        {"code": "NAME_UNKNOWN", "message": "n", "detail": {}}]}
                    ).encode())
                    return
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
        self.httpd.accept_headers = []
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


class _PagingHandler(http.server.BaseHTTPRequestHandler):
    """Tags/list pagination + body-read fault scenarios (B1/B3)."""

    server_version = "crl-test"

    def log_message(self, *args):  # pragma: no cover - silence
        pass

    def _send(self, status, body=b"", headers=()):
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):  # noqa: N802
        parsed = urlsplit(self.path)
        scenario = self.server.scenario
        if not parsed.path.endswith("/tags/list"):
            self._send(404, b"{}")
            return
        query = parse_qs(parsed.query)
        last = query.get("last", [""])[0]
        next_link = ('Link', '</v2/team/app/tags/list?n=1&last=v1>; '
                             'rel="next"')
        if scenario == "paged":
            if last == "":
                self._send(200, json.dumps({"tags": ["v1"]}).encode(),
                           headers=(next_link,))
            else:
                self._send(200, json.dumps({"tags": ["v2"]}).encode())
            return
        if scenario == "short_with_loop":
            self._send(200, json.dumps({"tags": ["v1"]}).encode(),
                       headers=(next_link,))
            return
        if scenario == "cross_origin":
            self._send(200, json.dumps({"tags": ["v1"]}).encode(),
                       headers=(("Link",
                                 '<http://127.0.0.1:1/v2/team/app/tags/list'
                                 '?n=1&last=v1>; rel="next"'),))
            return
        if scenario == "malformed":
            self._send(200, json.dumps({"tags": ["v1"]}).encode(),
                       headers=(("Link", '<http://>; rel="next"'),))
            return
        if scenario == "bare_next":
            self._send(200, json.dumps({"tags": ["v1"]}).encode(),
                       headers=(("Link", 'rel="next"'),))
            return
        if scenario == "unclosed_gt":
            self._send(200, json.dumps({"tags": ["v1"]}).encode(),
                       headers=(("Link",
                                 '</v2/team/app/tags/list?n=1&last=v1; '
                                 'rel="next"'),))
            return
        if scenario == "empty_target":
            self._send(200, json.dumps({"tags": ["v1"]}).encode(),
                       headers=(("Link", '<>; rel="next"'),))
            return
        if scenario == "duplicate_next":
            self._send(
                200, json.dumps({"tags": ["v1"]}).encode(),
                headers=(("Link",
                          '</v2/team/app/tags/list?n=1&last=v1>; rel="next", '
                          '</v2/team/app/tags/list?n=1&last=v1>; '
                          'rel="next"'),))
            return
        if scenario == "conflicting_next":
            self._send(
                200, json.dumps({"tags": ["v1"]}).encode(),
                headers=(("Link",
                          '</v2/team/app/tags/list?n=1&last=v1>; rel="next", '
                          '</v2/team/app/tags/list?n=1&last=v2>; '
                          'rel="next"'),))
            return
        if scenario == "bad_port":
            self._send(
                200, json.dumps({"tags": ["v1"]}).encode(),
                headers=(("Link",
                          '<http://127.0.0.1:bad/v2/team/app/tags/list'
                          '?n=1&last=v1>; rel="next"'),))
            return
        if scenario == "other_repo":
            self._send(
                200, json.dumps({"tags": ["v1"]}).encode(),
                headers=(("Link",
                          '</v2/team/other/tags/list?n=1&last=v1>; '
                          'rel="next"'),))
            return
        if scenario == "colon_next":
            self._send(
                200, json.dumps({"tags": ["v1"]}).encode(),
                headers=(("Link",
                          '</v2/team/app/tags/list?n=1&last=v1>; '
                          'rel:next'),))
            return
        if scenario == "title_mentions_next":
            self._send(
                200, json.dumps({"tags": ["v1"]}).encode(),
                headers=(("Link",
                          '</v2/team/app/tags/list?n=1&last=v1>; '
                          'title="see rel=next page"'),))
            return
        if scenario == "unbalanced_quote":
            self._send(
                200, json.dumps({"tags": ["v1"]}).encode(),
                headers=(("Link",
                          '</v2/team/app/tags/list?n=1&last=v1>; '
                          'rel="next'),))
            return
        if scenario == "cap_exhausted":
            cursor = int(last) + 1 if last.isdigit() else 0
            self._send(
                200, json.dumps({"tags": [f"t{cursor}"]}).encode(),
                headers=(("Link",
                          f'</v2/team/app/tags/list?n=1&last={cursor}>; '
                          f'rel="next"'),))
            return
        if scenario == "body_timeout":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", "64")
            self.end_headers()
            self.wfile.flush()
            time.sleep(self.server.stall_seconds)
            self.wfile.write(b'{"tags": []}')
            return
        if scenario == "invalid_body":
            self._send(200, b"not json")
            return
        if scenario == "truncated_body":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", "100")
            self.end_headers()
            self.wfile.write(b"x")
            self.wfile.flush()
            self.close_connection = True
            return
        self._send(200, json.dumps({"tags": ["v1"]}).encode())


class _PagingServer:
    def __init__(self, scenario, stall_seconds=0.0):
        self.httpd = http.server.HTTPServer(("127.0.0.1", 0), _PagingHandler)
        self.httpd.scenario = scenario
        self.httpd.stall_seconds = stall_seconds
        self.thread = threading.Thread(
            target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.port = self.httpd.server_address[1]

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


class TagsListPaginationTests(unittest.TestCase):
    """B1/B3: pagination completeness by Link and body-read fault mapping."""

    def _list(self, scenario, *, timeout=5, stall_seconds=0.0):
        server = _PagingServer(scenario, stall_seconds=stall_seconds)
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
            resolver = OciNamedResolver(
                adapter=adapter, auth=OperatorScopedAuth(adapter_id="oci-1"),
                timeout_seconds=timeout)
            return resolver.list_tags(_REPO_PATH)
        finally:
            server.close()

    def test_short_page_with_valid_next_is_followed_to_completion(self):
        tags, complete, error = self._list("paged")
        self.assertEqual(tags, ("v1", "v2"))
        self.assertTrue(complete)
        self.assertIsNone(error)

    def test_short_page_with_looping_next_fails_closed(self):
        tags, complete, error = self._list("short_with_loop")
        self.assertFalse(complete)
        self.assertEqual(error, "inventory_partial")
        self.assertNotIn("v2", tags)

    def test_cross_origin_next_fails_closed(self):
        _tags, complete, error = self._list("cross_origin")
        self.assertFalse(complete)
        self.assertEqual(error, "inventory_partial")

    def test_malformed_next_fails_closed(self):
        _tags, complete, error = self._list("malformed")
        self.assertFalse(complete)
        self.assertEqual(error, "inventory_partial")

    def test_bare_next_without_target_fails_closed(self):
        _tags, complete, error = self._list("bare_next")
        self.assertFalse(complete)
        self.assertEqual(error, "inventory_partial")

    def test_unclosed_target_fails_closed(self):
        _tags, complete, error = self._list("unclosed_gt")
        self.assertFalse(complete)
        self.assertEqual(error, "inventory_partial")

    def test_empty_target_fails_closed(self):
        _tags, complete, error = self._list("empty_target")
        self.assertFalse(complete)
        self.assertEqual(error, "inventory_partial")

    def test_duplicate_next_fails_closed(self):
        _tags, complete, error = self._list("duplicate_next")
        self.assertFalse(complete)
        self.assertEqual(error, "inventory_partial")

    def test_conflicting_next_fails_closed(self):
        _tags, complete, error = self._list("conflicting_next")
        self.assertFalse(complete)
        self.assertEqual(error, "inventory_partial")

    def test_unbalanced_quote_header_fails_closed(self):
        _tags, complete, error = self._list("unbalanced_quote")
        self.assertFalse(complete)
        self.assertEqual(error, "inventory_partial")

    def test_bad_port_is_transport_error_not_value_error(self):
        _tags, complete, error = self._list("bad_port")
        self.assertFalse(complete)
        self.assertEqual(error, "inventory_partial")
        from crl.collectors.oci_named_resolve import (
            OciTransportError,
            _resolve_same_origin,
        )
        with self.assertRaises(OciTransportError):
            _resolve_same_origin(
                "http://127.0.0.1:bad/v2/team/app/tags/list?n=1&last=v1",
                "http://127.0.0.1:1/v2/team/app/tags/list?n=1",
                "http://127.0.0.1:1", "team/app")

    def test_same_origin_other_repository_next_fails_closed(self):
        _tags, complete, error = self._list("other_repo")
        self.assertFalse(complete)
        self.assertEqual(error, "inventory_partial")

    def test_colon_separated_rel_next_is_followed_not_treated_as_last_page(self):
        # A provider that spells the relation ``rel:next`` still declares a
        # next page; treating it as "no next" would import a partial set.
        _tags, complete, error = self._list("colon_next")
        self.assertFalse(complete)
        self.assertEqual(error, "inventory_partial")

    def test_title_mentioning_rel_next_does_not_declare_a_relation(self):
        # The relation comes from the ``rel`` parameter VALUE only; a ``title``
        # that happens to contain the text ``rel=next`` declares nothing.
        tags, complete, error = self._list("title_mentions_next")
        self.assertTrue(complete)
        self.assertIsNone(error)
        self.assertEqual(tags, ("v1",))

    def test_disabling_strict_rel_next_detection_flips_the_counterexample(self):
        # Disabling relation detection (no relation token can be recognised)
        # makes a malformed Link silently look like "no next" (fail-open),
        # proving the strict parser is load-bearing for the fail-closed
        # regressions above.
        import crl.collectors.oci_named_resolve as mod
        with unittest.mock.patch.object(
                mod, "_link_relation_tokens", lambda part: (False, set())):
            tags, complete, error = self._list("bare_next")
        self.assertTrue(complete)
        self.assertIsNone(error)
        self.assertEqual(tags, ("v1",))

    def test_page_cap_exhausted_with_pending_next_fails_closed(self):
        _tags, complete, error = self._list("cap_exhausted")
        self.assertFalse(complete)
        self.assertEqual(error, "inventory_partial")

    def test_body_read_timeout_fails_closed(self):
        _tags, complete, error = self._list(
            "body_timeout", timeout=0.2, stall_seconds=0.6)
        self.assertFalse(complete)
        self.assertEqual(error, "inventory_partial")

    def test_truncated_body_fails_closed(self):
        _tags, complete, error = self._list("truncated_body")
        self.assertFalse(complete)
        self.assertEqual(error, "inventory_partial")

    def test_invalid_body_fails_closed(self):
        _tags, complete, error = self._list("invalid_body")
        self.assertFalse(complete)
        self.assertEqual(error, "inventory_partial")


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

    def test_manifest_request_advertises_supported_media_types(self):
        result, state = _observe("require_manifest_accept")
        self.assertEqual(result["completeness"], "complete")
        self.assertTrue(result["baseline_advancing"])
        self.assertEqual(state, (PRESENT, PRESENT))

    def test_manifest_accept_header_includes_oci_and_docker_types(self):
        server = _Server("ok")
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
            resolver = OciNamedResolver(
                adapter=adapter, auth=OperatorScopedAuth(adapter_id="oci-1"))
            digest, error = resolver.resolve_tag(_REPO_PATH, "v1")
        finally:
            server.close()
        self.assertEqual(digest, f"sha256:{_DIGEST}")
        self.assertIsNone(error)
        accepts = [
            value for path, value in server.httpd.accept_headers
            if "/manifests/" in path]
        self.assertEqual(len(accepts), 1)
        accept = accepts[0]
        self.assertNotEqual(accept.strip(), "application/json")
        for media_type in (
                "application/vnd.oci.image.manifest.v1+json",
                "application/vnd.oci.image.index.v1+json",
                "application/vnd.docker.distribution.manifest.v2+json",
                "application/vnd.docker.distribution.manifest.list.v2+json"):
            self.assertIn(media_type, accept)


if __name__ == "__main__":
    unittest.main()
