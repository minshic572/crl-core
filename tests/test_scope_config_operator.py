"""Operator HTTP surface tests — P2-I M1 (S0/S1).

Live loopback instance (stdlib http.client only, single-threaded server):
frozen route/method table with zero-state-change counterexamples, exact
Host/Origin plus CSRF gates, POST body and multipart structural bounds,
file-size vectors, TTL/version/idempotency/confirm/export semantics, and
startup fail-closed gates.  No provider traffic exists in M1.
"""

from __future__ import annotations

import http.client
import hashlib
import json as _jsonmod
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
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer, ThreadingHTTPServer

json = _jsonmod  # module-level json alias (helpers below use json.dumps)

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from crl import scope_config_operator as scope_operator_module
from crl.api import _V2ReadOnlyConfig, create_server
from crl.config_v2_assembly import DictSecretResolver
from crl.config_v2 import validate_and_build_config_v2
from crl.database import connect, migrate
from crl.collectors.oci_named_resolve import (
    INVENTORY_PARTIAL, OCI_MANIFEST_OR_TAG_NOT_FOUND,
    OCI_MANIFEST_RESOLUTION_UNSUPPORTED, OCI_REPOSITORY_NOT_FOUND,
    OCI_TAGS_LIST_UNSUPPORTED, OciNamedResolver, _map_oci_http_error,
)
from crl.config_v2_assembly import OperatorScopedAuth
from crl.oci_transport import OciTransportError
from crl.scope_config_operator import (
    GET_ROUTES,
    OPERATOR_BODY_TOO_LARGE,
    OPERATOR_CSRF_REJECTED,
    OPERATOR_FORBIDDEN_FIELD,
    OPERATOR_INPUT_REJECTED,
    OPERATOR_METHOD_NOT_ALLOWED,
    OPERATOR_ORIGIN_REJECTED,
    OPERATOR_SESSION_EXPIRED,
    OPERATOR_UNKNOWN_ADAPTER,
    OPERATOR_VERSION_CONFLICT,
    POST_ROUTES,
    SCOPE_CONSOLE_MERGED_MESSAGE,
    SCOPE_REQUEST_READ_DEADLINE_SECONDS,
    SELF_CHECK_FAILED_CODE,
    OperatorHandler,
    RepositoryCandidate,
    _read_scope_paths,
    _scope_paths_for_origin,
    build_runtime,
    main as scope_operator_main,
)
from crl.scope_repositories import scope_repository_uri
from crl.operations.queue import (
    SELECTION_OPERATION_TYPE,
    SELECTION_REQUEST_SCHEMA,
    SELECTION_TARGET_KIND,
    SELECTION_TARGET_URI,
    create_operation,
)
from crl.shared import stable_id
from crl.worker import Worker, _V2WorkerConfig

SHOP = "127.0.0.1:5199/shop"
TEAM = "127.0.0.1:5199/team"
TEAM_OCI = "127.0.0.1:5200/team"


def _base_doc(*, targets=(), harbor_origin="http://127.0.0.1:5199",
              oci_origin="http://127.0.0.1:5200", harbor_credential=None):
    return {
        "config_version": 2,
        "runtime": {"data_dir": "data", "listen_host": "127.0.0.1",
                    "listen_port": 8080},
        "limits": {"request_timeout_seconds": 5, "max_response_bytes": 1 << 20,
                   "max_pages": 4, "page_size": 10, "max_attempts": 2},
        "adapters": [
            {"id": "harbor.obs", "implementation": "builtin.harbor.v1",
             "registry_origin": harbor_origin, "allow_http": True,
             "registry_credential": (
                 harbor_credential or {"type": "none"}),
             "token_realms": []},
            {"id": "oci.shop", "implementation": "builtin.oci-distribution.v1",
             "registry_origin": oci_origin, "allow_http": True,
             "registry_credential": {"type": "none"}, "token_realms": []},
            # v0.1 Slice 1: the same-registry collect adapter paired with the
            # Harbor enumeration adapter (matching the real harbor-selected
            # config) so Confirm can resolve a collect-capable target binding.
            {"id": "oci.registry",
             "implementation": "builtin.oci-distribution.v1",
             "registry_origin": harbor_origin, "allow_http": True,
             "registry_credential": {"type": "none"}, "token_realms": []},
        ],
        "applications": [{"slug": SHOP}, {"slug": "default"}],
        "targets": list(targets),
        "verification_policies": [],
    }


def _target(key, adapter, repository):
    return {
        "key": key, "kind": "oci_repository", "application": SHOP,
        "adapter": adapter,
        "locator": {"repository": repository, "tags": [], "digests": [],
                    "include_index_children": False, "max_index_children": 16},
        "evidence_sources": [{"adapter": adapter}],
        "verification_bindings": [],
    }


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _oci_manifest(*, docker=True, annotation=None, config=None):
    media = ("application/vnd.docker.distribution.manifest.v2+json"
             if docker else "application/vnd.oci.image.manifest.v1+json")
    doc = {
        "schemaVersion": 2, "mediaType": media,
        "config": config or {"mediaType": media,
                             "digest": f"sha256:{'0' * 64}", "size": 2},
        "layers": [],
    }
    if annotation is not None:
        doc["annotations"] = {"v": annotation}
    return json.dumps(doc).encode(), media


class FakeOciRegistryHttp:
    """Loopback OCI Distribution stub (tags/list + manifests), request log."""

    def __init__(self):
        self.lock = threading.Lock()
        self.tags: dict[str, list[str]] = {}
        self.manifests: dict[str, tuple] = {}
        self.request_paths: list[str] = []
        self.tags_status = 200
        self.catalog_status = 200
        self.manifest_status = 200
        self.tags_error_body = b""
        self.manifest_error_body = b""
        self.manifest_sleep_seconds = 0.0
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                outer._handle(self)

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._server.server_address[1]
        self.origin = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            kwargs={"poll_interval": 0.02}, daemon=True)
        self._thread.start()

    def close(self):
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)

    def put_repo(self, name, tag_to_body_mt):
        for tag, (body, media) in tag_to_body_mt.items():
            digest = f"sha256:{_sha256_hex(body)}"
            self.manifests[f"{name}:{digest}"] = (body, media, digest)
            self.manifests[f"{name}:{tag}"] = (body, media, digest)
            self.tags.setdefault(name, []).append(tag)
        self.tags[name] = sorted(set(self.tags[name]))

    def _handle(self, handler):
        parsed = urllib.parse.urlsplit(handler.path)
        path = parsed.path
        with self.lock:
            self.request_paths.append(path)
        if path == "/v2/_catalog":
            if self.catalog_status != 200:
                handler.send_response(self.catalog_status)
                handler.send_header("Content-Length", "0")
                handler.end_headers()
                return
            query = urllib.parse.parse_qs(parsed.query)
            size = int(query.get("n", ["50"])[0])
            last = query.get("last", [""])[0]
            names = sorted(self.tags)
            if last and last in names:
                names = names[names.index(last) + 1:]
            page = names[:size]
            body = _jsonmod.dumps(
                {"repositories": page}).encode()
            handler.send_response(200)
            handler.send_header("Content-Type", "application/json")
            handler.send_header("Content-Length", str(len(body)))
            handler.end_headers()
            handler.wfile.write(body)
            return
        parts = path.strip("/").split("/")
        if len(parts) < 4 or parts[0] != "v2":
            handler.send_response(404)
            handler.send_header("Content-Length", "0")
            handler.end_headers()
            return
        if "tags/list" in path:
            if self.tags_status != 200:
                handler.send_response(self.tags_status)
                handler.send_header("Content-Length", str(len(self.tags_error_body)))
                handler.end_headers()
                handler.wfile.write(self.tags_error_body)
                return
            name = path[len("/v2/"):-len("/tags/list")]
            tags = sorted(self.tags.get(name, []))
            query = urllib.parse.parse_qs(parsed.query)
            size = int(query.get("n", ["100"])[0])
            last = query.get("last", [""])[0]
            if last:
                tags = [tag for tag in tags if tag > last]
            has_more = len(tags) > size
            page = tags[:size]
            body = _jsonmod.dumps({"name": name, "tags": page}).encode()
            handler.send_response(200)
            handler.send_header("Content-Type", "application/json")
            if has_more and page:
                nxt = (f"/v2/{name}/tags/list?n={size}"
                       f"&last={urllib.parse.quote(page[-1], safe='')}")
                handler.send_header("Link", f'<{nxt}>; rel="next"')
            handler.send_header("Content-Length", str(len(body)))
            handler.end_headers()
            handler.wfile.write(body)
            return
        if "/manifests/" in path:
            if self.manifest_sleep_seconds:
                import time as _time
                _time.sleep(self.manifest_sleep_seconds)
            if self.manifest_status != 200:
                handler.send_response(self.manifest_status)
                handler.send_header("Content-Length", str(len(self.manifest_error_body)))
                handler.end_headers()
                handler.wfile.write(self.manifest_error_body)
                return
            name = path[len("/v2/"):path.index("/manifests/")]
            ref = path.rsplit("/", 1)[-1]
            entry = self.manifests.get(f"{name}:{ref}")
            if entry is None:
                handler.send_response(404)
                handler.send_header("Content-Length", "0")
                handler.end_headers()
                return
            body, media_type, digest = entry
            handler.send_response(200)
            handler.send_header("Content-Type", media_type)
            handler.send_header("Docker-Content-Digest", digest)
            handler.send_header("Content-Length", str(len(body)))
            handler.end_headers()
            handler.wfile.write(body)
            return
        handler.send_response(404)
        handler.send_header("Content-Length", "0")
        handler.end_headers()


class OperatorHttpCase(unittest.TestCase):
    """Per-test loopback operator instance with digest-proof helpers."""

    def _spawn(self, base_raw, resolver=None):
        # v0.1 Slice 1: every spawned operator points at a per-test migrated
        # SQLite queue so Confirm can enqueue a real Operation.
        if getattr(self, "_data_dir", None) is None:
            tmp = tempfile.TemporaryDirectory()
            self.addCleanup(tmp.cleanup)
            self._data_dir = tmp.name
            conn = connect(os.path.join(self._data_dir, "crl.db"))
            migrate(conn)
            conn.close()
        base_raw = dict(base_raw)
        base_raw["runtime"] = {
            **dict(base_raw.get("runtime", {})),
            "data_dir": self._data_dir,
        }
        doc = validate_and_build_config_v2(base_raw)
        runtime = build_runtime(
            doc=doc,
            base_raw=base_raw,
            resolver=resolver or DictSecretResolver({}),
            listen_host="127.0.0.1", port=0, data_dir=self._data_dir)
        # Per-server handler/runtime binding: the shared ``OperatorHandler``
        # class attribute is cross-test state and can leak a runtime between
        # concurrently-finishing loopback servers.
        class _BoundOperatorHandler(OperatorHandler):
            pass

        _BoundOperatorHandler.runtime = runtime

        # Request-idle synchronization: the operator sends the HTTP response
        # before its handler ``finally`` releases a claimed idempotency token,
        # so a client reading session state immediately after the response can
        # race the release.  ``idle`` is set once the server has fully
        # processed the request (including ``finally``).
        class _OperatorServer(HTTPServer):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                self.processed = 0
                self.processed_cond = threading.Condition()

            def process_request(self, request, client_address):
                try:
                    super().process_request(request, client_address)
                finally:
                    with self.processed_cond:
                        self.processed += 1
                        self.processed_cond.notify_all()

            def wait_for_request(self, previous: int, timeout: float = 5) -> bool:
                with self.processed_cond:
                    return self.processed_cond.wait_for(
                        lambda: self.processed > previous, timeout)

        server = _OperatorServer(("127.0.0.1", 0), _BoundOperatorHandler)
        server.request_queue_size = 8
        runtime.port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever,
                                  kwargs={"poll_interval": 0.02},
                                  daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.runtime = runtime
        self.server = server
        self.origin = f"http://127.0.0.1:{runtime.port}"
        return runtime

    def setUp(self):
        self._data_dir = None
        self._spawn(_base_doc())

    # -- low-level HTTP -----------------------------------------------------

    def _request(self, method, path, *, body=b"", headers=None,
                 host=None):
        conn = http.client.HTTPConnection("127.0.0.1",
                                          self.runtime.port, timeout=10)
        self.addCleanup(conn.close)
        final = dict(headers or {})
        if host is not None:
            final["Host"] = host
        previous = getattr(self.server, "processed", 0)
        conn.request(method, path, body=body, headers=final)
        response = conn.getresponse()
        payload = response.read()
        result = (response.status, dict(response.getheaders()), payload)
        response.close()
        wait_for_request = getattr(self.server, "wait_for_request", None)
        if wait_for_request is not None:
            self.assertTrue(
                wait_for_request(previous),
                "operator server did not finish the request")
        return result

    def _get(self, path, **kwargs):
        return self._request("GET", path, **kwargs)

    def _post(self, path, fields, *, origin=True, csrf=True,
              content_type="application/x-www-form-urlencoded"):
        pairs = []
        for name, value in fields:
            if name == "csrf_token" and not csrf:
                continue
            pairs.append(
                f"{urllib.parse.quote_plus(name)}="
                f"{urllib.parse.quote_plus(value)}")
        body = "&".join(pairs).encode()
        headers = {"Content-Type": content_type,
                   "Content-Length": str(len(body))}
        if origin:
            headers["Origin"] = self.origin
        if csrf and not any(n == "csrf_token" for n, _v in fields):
            body = (f"csrf_token={self.runtime.session.csrf_token}"
                    + ("&" + body.decode() if body else "")).encode()
            headers["Content-Length"] = str(len(body))
        return self._request("POST", path, body=body, headers=headers)

    def _digest(self):
        return self.runtime.session.digest()

    def _choose(self, adapter="harbor.obs"):
        status, _headers, _body = self._post(
            "/select", [("adapter_id", adapter)])
        self.assertIn(status, (303,))

    def test_get_routes_are_complete_state_read_only(self):
        self._choose(adapter="oci.shop")
        self._post("/select", [("single", "team/app")])
        before = self.runtime.session.snapshot()
        for path in ("/", "/candidates", "/preview", "/diff", "/export",
                 "/status"):
            self._get(path)
            self.assertEqual(self.runtime.session.snapshot(), before, path)

    def test_selected_adapter_scoped_auth_rejects_worker_selector(self):
        doc = _base_doc()
        doc["adapters"][1]["registry_credential"] = {
            "type": "bearer_env", "token_env": "CRL_WORKER_CANARY"}
        resolver = DictSecretResolver({"CRL_WORKER_CANARY": "synthetic"})
        self._spawn(doc, resolver=resolver)
        self._choose(adapter="oci.shop")
        self._post("/select", [("single", "team/app")])
        status, _headers, body = self._post(
            "/inventory", [("refetch", "1")])
        self.assertEqual(status, 400)
        self.assertIn(b"operator_input_rejected", body)

    def test_oci_404_405_mapping_is_mutually_exclusive(self):
        self.assertEqual(
            _map_oci_http_error(
                OciTransportError("NAME_UNKNOWN", "", status=404),
                repository="team/app", manifest=False),
            OCI_REPOSITORY_NOT_FOUND)
        self.assertEqual(
            _map_oci_http_error(
                OciTransportError("MANIFEST_UNKNOWN", "", status=404),
                repository="team/app", manifest=True),
            OCI_MANIFEST_OR_TAG_NOT_FOUND)
        self.assertEqual(
            _map_oci_http_error(
                OciTransportError("MANIFEST_UNKNOWN", "", status=405),
                repository="team/app", manifest=False),
            OCI_TAGS_LIST_UNSUPPORTED)
        self.assertEqual(
            _map_oci_http_error(
                OciTransportError("NAME_UNKNOWN", "", status=405),
                repository="team/app", manifest=True),
            OCI_MANIFEST_RESOLUTION_UNSUPPORTED)
        self.assertEqual(
            _map_oci_http_error(
                OciTransportError("http_404", "", status=404),
                repository="team/app", manifest=True),
            INVENTORY_PARTIAL)

    # -- assertions -----------------------------------------------------------

    def assertSecurityHeaders(self, headers):
        lowered = {k.lower(): v for k, v in headers.items()}
        self.assertEqual(lowered.get("x-frame-options"), "DENY")
        self.assertEqual(lowered.get("x-content-type-options"), "nosniff")
        self.assertEqual(lowered.get("cache-control"), "no-store")
        self.assertIn("default-src 'none'",
                      lowered.get("content-security-policy", ""))
        self.assertIn("form-action 'self'",
                      lowered.get("content-security-policy", ""))

    def assertRefused(self, status, body, code):
        self.assertIn(code.encode(), body)


class RouteMethodSurfaceTests(OperatorHttpCase):
    """S1: frozen route/method surface with zero-state-change proofs."""

    def test_get_start_renders_adapters(self):
        status, headers, body = self._get("/")
        self.assertEqual(status, 200)
        self.assertSecurityHeaders(headers)
        self.assertIn(b"harbor.obs", body)
        self.assertIn(b"oci.shop", body)
        self.assertIn(b"<a href=\"/\">Dashboard</a>", body)
        self.assertIn(b"<a href=\"/scope\">Scope home</a>", body)

    def test_ce_ui_adapter_current_follows_choose(self):
        _s, _h, before = self._get("/")
        self.assertIn(b"Current adapter: <strong>(none)</strong>", before)
        self.assertNotIn(b"Continue to candidates", before)
        self._choose(adapter="harbor.obs")
        _s, _h, after = self._get("/")
        self.assertIn(
            b"Current adapter: <strong>harbor.obs</strong>", after)
        self.assertIn(
            b'<option value="harbor.obs" selected>', after)
        self.assertNotIn(b'<option value="oci.shop" selected>', after)
        self.assertIn(b"Continue to candidates", after)

    def test_get_on_action_routes_is_405_without_state_change(self):
        for path in ("/inventory", "/select", "/confirm", "/clear"):
            before = self._digest()
            status, headers, body = self._get(path)
            self.assertEqual(status, 405, path)
            self.assertSecurityHeaders(headers)
            self.assertRefused(status, body, OPERATOR_METHOD_NOT_ALLOWED)
            self.assertEqual(self._digest(), before)

    def test_removed_resolve_route_is_unknown_for_get_and_post(self):
        # CE-REMOVE-RESOLVE: the whole /scope/resolve page and its POST action
        # (tags:/digests:/list_tags:/resolve_now) are gone; the path is now an
        # unknown route for both methods, with zero state change.
        before = self._digest()
        for method in ("GET", "POST"):
            status, _headers, body = self._request(
                method, "/resolve",
                body=b"resolve_now=1" if method == "POST" else b"",
                headers=({"Content-Type":
                          "application/x-www-form-urlencoded",
                          "Content-Length": "12"} if method == "POST"
                         else None))
            self.assertEqual(status, 404, method)
            self.assertRefused(status, body, OPERATOR_INPUT_REJECTED)
        for field in ("tags:team/app", "digests:team/app",
                      "list_tags:team/app", "resolve_now"):
            status, _h, _b = self._post(
                "/select", [(field, "sha256:" + "0" * 64)])
            self.assertEqual(status, 400, field)
        self.assertEqual(self._digest(), before)

    def test_post_on_render_routes_is_405_without_state_change(self):
        for path in ("/", "/candidates", "/preview", "/diff", "/export",
                 "/status"):
            before = self._digest()
            status, _headers, body = self._post(path, [])
            self.assertEqual(status, 405, path)
            self.assertRefused(status, body, OPERATOR_METHOD_NOT_ALLOWED)
            self.assertEqual(self._digest(), before)

    def test_unknown_routes_404_without_state_change(self):
        before = self._digest()
        status, _h, body = self._get("/nope")
        self.assertEqual(status, 404)
        self.assertRefused(status, body, OPERATOR_INPUT_REJECTED)
        status, _h, _b = self._post("/nope", [])
        self.assertEqual(status, 404)
        self.assertEqual(self._digest(), before)

    def test_get_with_query_is_405_without_state_change(self):
        before = self._digest()
        status, _h, body = self._get("/candidates?action=select")
        self.assertEqual(status, 405)
        self.assertRefused(status, body, OPERATOR_METHOD_NOT_ALLOWED)
        self.assertEqual(self._digest(), before)

    def test_unsupported_methods_405(self):
        for method in ("PUT", "DELETE", "PATCH"):
            status, _h, body = self._request(method, "/select")
            self.assertEqual(status, 405, method)
            self.assertRefused(status, body, OPERATOR_METHOD_NOT_ALLOWED)


    def test_inventory_on_unwired_adapter_is_capability_missing(self):
        # The route keeps its fail-closed capability branch: an adapter the
        # predicate does not wire refuses with zero session change and zero
        # network.  All declared Registry adapters are wired today, so the
        # predicated-off branch is exercised by disabling the predicate seam.
        import crl.scope_config_operator as opmod
        original = opmod.implementation_supports_repository_inventory
        opmod.implementation_supports_repository_inventory = lambda impl: False
        self.addCleanup(
            setattr, opmod, "implementation_supports_repository_inventory",
            original)
        self._choose(adapter="oci.shop")
        before = self._digest()
        status, _h, body = self._post("/inventory", [])
        self.assertEqual(status, 200)
        self.assertRefused(status, body, "inventory_capability_missing")
        self.assertEqual(self._digest(), before)


class OriginCsrfGateTests(OperatorHttpCase):
    """S1: exact Host/Origin plus CSRF gates (SI-8 counterexamples)."""

    def test_post_without_origin_rejected_without_state_change(self):
        before = self._digest()
        status, _h, body = self._post(
            "/select", [("adapter_id", "harbor.obs")], origin=False)
        self.assertEqual(status, 403)
        self.assertRefused(status, body, OPERATOR_ORIGIN_REJECTED)
        self.assertEqual(self._digest(), before)

    def test_post_with_wrong_origin_rejected(self):
        before = self._digest()
        conn = http.client.HTTPConnection(
            "127.0.0.1", self.runtime.port, timeout=10)
        self.addCleanup(conn.close)
        body = ("csrf_token=" + self.runtime.session.csrf_token).encode()
        conn.request(
            "POST", "/select", body=body,
            headers={"Content-Type": "application/x-www-form-urlencoded",
                     "Content-Length": str(len(body)),
                     "Origin": "http://127.0.0.1:9"})
        response = conn.getresponse()
        payload = response.read()
        self.assertEqual(response.status, 403)
        self.assertRefused(response.status, payload, OPERATOR_ORIGIN_REJECTED)
        response.close()
        self.assertEqual(self._digest(), before)

    def test_post_with_wrong_host_rejected(self):
        before = self._digest()
        body = ("csrf_token=" + self.runtime.session.csrf_token).encode()
        conn = http.client.HTTPConnection(
            "127.0.0.1", self.runtime.port, timeout=10)
        self.addCleanup(conn.close)
        conn.putrequest("POST", "/select", skip_host=True)
        conn.putheader("Host", "evil.invalid")
        conn.putheader("Content-Type",
                       "application/x-www-form-urlencoded")
        conn.putheader("Content-Length", str(len(body)))
        conn.putheader("Origin", self.origin)
        conn.endheaders(body)
        response = conn.getresponse()
        payload = response.read()
        self.assertEqual(response.status, 403)
        self.assertRefused(
            response.status, payload, OPERATOR_ORIGIN_REJECTED)
        response.close()
        self.assertEqual(self._digest(), before)

    def test_post_with_bad_csrf_rejected_without_state_change(self):
        before = self._digest()
        status, _h, body = self._post(
            "/select", [("csrf_token", "0" * 64),
                        ("adapter_id", "harbor.obs")])
        self.assertEqual(status, 403)
        self.assertRefused(status, body, OPERATOR_CSRF_REJECTED)
        self.assertEqual(self._digest(), before)

    def test_forbidden_infrastructure_field_rejected(self):
        before = self._digest()
        status, _h, body = self._post(
            "/select", [("adapter_id", "harbor.obs"), ("origin", "http://x")])
        self.assertEqual(status, 400)
        self.assertRefused(status, body, OPERATOR_FORBIDDEN_FIELD)
        self.assertEqual(self._digest(), before)

    def test_unknown_field_rejected(self):
        before = self._digest()
        status, _h, body = self._post(
            "/select", [("adapter_id", "harbor.obs"), ("admin", "1")])
        self.assertEqual(status, 400)
        self.assertRefused(status, body, OPERATOR_INPUT_REJECTED)
        self.assertEqual(self._digest(), before)

    def test_unknown_adapter_rejected(self):
        status, _h, body = self._post(
            "/select", [("adapter_id", "oci.ghost")])
        self.assertEqual(status, 400)
        self.assertRefused(status, body, OPERATOR_UNKNOWN_ADAPTER)


class BodyBoundTests(OperatorHttpCase):
    """S0/S1: POST body and multipart structural bounds."""

    def _multipart(self, parts, boundary="BOUNDARY"):
        chunks = []
        for name, filename, payload, extra_headers in parts:
            header = (
                f'--{boundary}\r\n'
                f'Content-Disposition: form-data; name="{name}"'
                + (f'; filename="{filename}"' if filename else '')
                + '\r\n')
            for key, value in extra_headers:
                header += f"{key}: {value}\r\n"
            chunks.append(header.encode("latin-1") + b"\r\n" + payload)
        body = b"".join(chunks) + f"--{boundary}--\r\n".encode("latin-1")
        return body, f"multipart/form-data; boundary={boundary}"

    def _post_multipart(self, body, content_type):
        headers = {"Content-Type": content_type,
                   "Content-Length": str(len(body)),
                   "Origin": self.origin}
        return self._request("POST", "/select", body=body, headers=headers)

    def test_body_over_budget_is_413_without_state_change(self):
        before = self._digest()
        big = b"a" * (524288 + 1)
        status, _h, body = self._request(
            "POST", "/select", body=big,
            headers={"Content-Type": "application/x-www-form-urlencoded",
                     "Content-Length": str(len(big)),
                     "Origin": self.origin})
        self.assertEqual(status, 413)
        self.assertRefused(status, body, OPERATOR_BODY_TOO_LARGE)
        self.assertEqual(self._digest(), before)

    def test_multipart_unknown_field_rejected(self):
        before = self._digest()
        body, content_type = self._multipart([
            ("csrf_token", None,
             self.runtime.session.csrf_token.encode(), []),
            ("evil", None, b"x", []),
        ])
        status, _h, payload = self._post_multipart(body, content_type)
        self.assertEqual(status, 400)
        self.assertRefused(status, payload, OPERATOR_INPUT_REJECTED)
        self.assertEqual(self._digest(), before)

    def _side_effect_counts(self) -> dict:
        conn = connect(os.path.join(self._data_dir, "crl.db"))
        try:
            return {
                table: conn.execute(
                    f"SELECT COUNT(*) AS n FROM {table}").fetchone()["n"]
                for table in ("operations", "applications",
                              "scope_repositories")
            }
        finally:
            conn.close()

    def test_application_and_display_name_fields_rejected_both_encodings(self):
        self._choose()
        for field in ("application", "display_name"):
            with self.subTest(encoding="urlencoded", field=field):
                before = self._digest()
                before_counts = self._side_effect_counts()
                status, _h, body = self._post(
                    "/select",
                    [("adapter_id", "oci.ghost"), (field, "forbidden")])
                self.assertEqual(status, 400)
                self.assertRefused(status, body, OPERATOR_INPUT_REJECTED)
                self.assertNotIn(b"operator_unknown_adapter", body)
                self.assertEqual(self._digest(), before)
                self.assertEqual(self._side_effect_counts(), before_counts)
            with self.subTest(encoding="multipart", field=field):
                before = self._digest()
                before_counts = self._side_effect_counts()
                parts = [
                    ("csrf_token", None,
                     self.runtime.session.csrf_token.encode(), []),
                    ("adapter_id", None, b"oci.ghost", []),
                    (field, None, b"forbidden", []),
                ]
                body, content_type = self._multipart(parts)
                status, _h, payload = self._post_multipart(
                    body, content_type)
                self.assertEqual(status, 400)
                self.assertRefused(status, payload,
                                   OPERATOR_INPUT_REJECTED)
                self.assertNotIn(b"operator_unknown_adapter", payload)
                self.assertEqual(self._digest(), before)
                self.assertEqual(self._side_effect_counts(), before_counts)

    def test_field_rejection_precedes_idempotency_consumption(self):
        self._choose()
        token = "field-reject-token"
        for field in ("application", "display_name"):
            with self.subTest(field=field):
                before = self._digest()
                status, _h, body = self._post(
                    "/inventory",
                    [("idempotency_token", token), (field, "forbidden")])
                self.assertEqual(status, 400)
                self.assertRefused(status, body, OPERATOR_INPUT_REJECTED)
                self.assertEqual(self._digest(), before)
                self.assertNotIn(
                    token, self.runtime.session.used_idempotency_tokens)

    def test_multipart_over_four_fields_rejected(self):
        body, content_type = self._multipart(
            [("csrf_token", None,
              self.runtime.session.csrf_token.encode(), [])]
            + [(f"repositories_file", f"f{i}.txt", b"team/app\n", [])
               for i in range(4)])
        status, _h, payload = self._post_multipart(body, content_type)
        self.assertEqual(status, 400)
        self.assertRefused(status, payload, OPERATOR_INPUT_REJECTED)

    def test_multipart_overlong_field_name_rejected(self):
        body, content_type = self._multipart([
            ("csrf_token", None,
             self.runtime.session.csrf_token.encode(), []),
            ("x" * 65, None, b"team/app\n", []),
        ])
        status, _h, payload = self._post_multipart(body, content_type)
        self.assertEqual(status, 400)
        self.assertRefused(status, payload, OPERATOR_INPUT_REJECTED)

    def test_multipart_oversized_part_headers_rejected(self):
        body, content_type = self._multipart([
            ("csrf_token", None,
             self.runtime.session.csrf_token.encode(),
             [("X-Pad", "y" * 2048)]),
        ])
        status, _h, payload = self._post_multipart(body, content_type)
        self.assertEqual(status, 400)
        self.assertRefused(status, payload, OPERATOR_INPUT_REJECTED)

    def test_file_at_262144_accepted(self):
        self._choose()
        line = b"team/app\n"
        repeats = 262144 // len(line)
        payload = line * repeats
        self.assertLessEqual(len(payload), 262144)
        body, content_type = self._multipart([
            ("csrf_token", None,
             self.runtime.session.csrf_token.encode(), []),
            ("repositories_file", "repos.txt", payload, []),
        ])
        status, _h, _payload = self._post_multipart(body, content_type)
        self.assertIn(status, (303,))
        self.assertGreater(len(self.runtime.session.candidates), 0)

    def test_file_at_262145_refused_whole_batch(self):
        self._choose()
        before = self._digest()
        payload = b"a" * 262145
        body, content_type = self._multipart([
            ("csrf_token", None,
             self.runtime.session.csrf_token.encode(), []),
            ("repositories_file", "repos.txt", payload, []),
        ])
        status, _h, resp = self._post_multipart(body, content_type)
        self.assertEqual(status, 400)
        self.assertRefused(status, resp, OPERATOR_INPUT_REJECTED)
        self.assertEqual(self._digest(), before)


class SelectFlowTests(OperatorHttpCase):
    """S1: context, manual import, checkbox, withdraw, expiry."""

    def test_manual_single_and_bulk_with_dedup(self):
        self._choose()
        status, _h, _b = self._post(
            "/select", [("single", "team/app")])
        self.assertEqual(status, 303)
        status, _h, _b = self._post(
            "/select", [("bulk", "team/app\nteam/other\nbad..name/x")])
        self.assertEqual(status, 400)
        self.assertEqual(
            sorted(c.repository
                   for c in self.runtime.session.candidates.values()),
            ["team/app"])

    def test_bulk_bad_line_refuses_whole_batch(self):
        self._choose()
        before = self._digest()
        status, _h, body = self._post(
            "/select", [("bulk", "team/ok\nBAD LINE\nteam/also-ok")])
        self.assertEqual(status, 400)
        self.assertRefused(status, body, OPERATOR_INPUT_REJECTED)
        self.assertIn(b"line 2", body)
        self.assertEqual(self._digest(), before)

    def test_checkbox_unknown_row_rejected(self):
        self._choose()
        before = self._digest()
        status, _h, body = self._post("/select", [("repo", "team/ghost")])
        self.assertEqual(status, 400)
        self.assertRefused(status, body, OPERATOR_INPUT_REJECTED)
        self.assertEqual(self._digest(), before)

    def test_withdraw_unknown_row_is_noop_success(self):
        self._choose()
        self._post("/select", [("single", "team/app")])
        before_version = self.runtime.session.version
        status, _h, _b = self._post("/select", [("withdraw", "team/app")])
        self.assertEqual(status, 303)
        self.assertGreater(self.runtime.session.version, before_version)
        self.assertEqual(len(self.runtime.session.withdrawn_log), 1)

    def test_expired_session_clears_on_post(self):
        self._choose()
        self._post("/select", [("single", "team/app")])
        self.runtime.session._last_active_monotonic -= 1801.0
        status, _h, body = self._post("/select", [("single", "team/x")])
        self.assertEqual(status, 400)
        self.assertRefused(status, body, OPERATOR_SESSION_EXPIRED)
        self.assertEqual(self.runtime.session.candidates, {})


class FollowConfirmExportTests(OperatorHttpCase):
    """S1: repository-level follow selection, confirm gate, export download."""

    def _select_repo(self):
        self._choose(adapter="oci.shop")
        self._post("/select", [("single", "team/app")])

    def test_candidates_page_has_no_tag_selection_step(self):
        self._select_repo()
        status, _h, body = self._get("/candidates")
        self.assertEqual(status, 200)
        self.assertNotIn(b"/scope/resolve", body)
        self.assertNotIn(b"resolve_now", body)
        self.assertNotIn(b"tags:team/app", body)
        self.assertNotIn(b"digests:team/app", body)

    def test_confirm_requires_ack_and_version(self):
        self._select_repo()
        version = self.runtime.session.version
        status, _h, body = self._post(
            "/confirm", [("version", str(version))])
        self.assertEqual(status, 400)
        self.assertRefused(status, body, OPERATOR_INPUT_REJECTED)
        status, _h, body = self._post(
            "/confirm", [("version", str(version + 99)),
                         ("confirm_ack", "on")])
        self.assertEqual(status, 409)
        self.assertRefused(status, body, OPERATOR_VERSION_CONFLICT)
        status, _h, _b = self._post(
            "/confirm", [("version", str(version)),
                         ("confirm_ack", "on")])
        self.assertEqual(status, 303)
        self.assertTrue(self.runtime.session.confirmed)

    def test_confirm_empty_selection_rejected(self):
        self._choose()
        version = self.runtime.session.version
        status, _h, body = self._post(
            "/confirm", [("version", str(version)),
                         ("confirm_ack", "on")])
        self.assertEqual(status, 400)
        self.assertRefused(status, body, OPERATOR_INPUT_REJECTED)

    def test_export_requires_confirmation(self):
        self._select_repo()
        status, _h, body = self._get("/export")
        self.assertEqual(status, 400)
        self.assertRefused(status, body, OPERATOR_INPUT_REJECTED)

    def test_export_download_deterministic_with_headers(self):
        self._select_repo()
        version = self.runtime.session.version
        self._post("/confirm", [("version", str(version)),
                                ("confirm_ack", "on")])
        first = self._get("/export")
        second = self._get("/export")
        for status, headers, body in (first, second):
            self.assertEqual(status, 200)
            self.assertSecurityHeaders(headers)
            lowered = {k.lower(): v for k, v in headers.items()}
            self.assertIn("attachment", lowered.get("content-disposition", ""))
            self.assertIn("scope-candidates.json",
                          lowered.get("content-disposition", ""))
        self.assertEqual(first[2], second[2])
        self.assertIn(b"oci:team--app", first[2])
        # The exported candidate is a follow target: tags/digests empty and
        # follow_repository_tags true (never a baked preview tag list).
        exported = json.loads(first[2].decode("utf-8"))
        target = next(t for t in exported["targets"]
                      if t["key"] == "oci:team--app")
        self.assertEqual(target["locator"]["tags"], [])
        self.assertEqual(target["locator"]["digests"], [])
        self.assertTrue(target["locator"]["follow_repository_tags"])

    def test_export_self_check_failure_closed(self):
        targets = [_target(f"base-{i}", "oci.shop", f"base/repo{i}")
                   for i in range(256)]
        self._spawn(_base_doc(targets=targets))
        self._select_repo()
        version = self.runtime.session.version
        self._post("/confirm", [("version", str(version)),
                                ("confirm_ack", "on")])
        status, _h, body = self._get("/export")
        self.assertEqual(status, 400)
        self.assertRefused(status, body, SELF_CHECK_FAILED_CODE)


class SelectionSyncEnqueueTests(OperatorHttpCase):
    """S1: Confirm enqueues one sync-repository-selection Operation."""

    def _select_and_confirm(self, adapter="oci.shop", token=None):
        self._choose(adapter=adapter)
        self._post("/select", [("single", "team/app")])
        version = self.runtime.session.version
        fields = [("version", str(version)), ("confirm_ack", "on")]
        if token is not None:
            fields.append(("idempotency_token", token))
        return self._post("/confirm", fields)

    def _rows(self):
        conn = connect(os.path.join(self._data_dir, "crl.db"))
        try:
            rows = [dict(r) for r in conn.execute(
                "SELECT operation_type, target_kind, target_uri, request_json,"
                " status FROM operations ORDER BY created_at")]
        finally:
            conn.close()
        return rows

    def _business_counts(self):
        conn = connect(os.path.join(self._data_dir, "crl.db"))
        try:
            return {
                table: conn.execute(
                    f"SELECT COUNT(*) AS n FROM {table}").fetchone()["n"]
                for table in ("artifacts", "evidence_records",
                              "oci_referrer_records")
            }
        finally:
            conn.close()

    def test_confirm_enqueues_single_operation_and_status_view(self):
        before = self._business_counts()
        status, _h, _b = self._select_and_confirm()
        self.assertEqual(status, 303)
        rows = self._rows()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["operation_type"],
                         "sync-repository-selection")
        self.assertEqual(rows[0]["target_kind"], "ociRepository")
        self.assertEqual(rows[0]["target_uri"], "selection")
        self.assertEqual(rows[0]["status"], "queued")
        request = json.loads(rows[0]["request_json"])["request"]
        self.assertEqual(request["schema"],
                         "crl-repository-selection-sync-v1")
        self.assertEqual(request["adapterId"], "oci.shop")
        self.assertEqual(request["targets"][0]["repository"], "team/app")
        self.assertEqual(request["targets"][0]["tags"], [])
        self.assertEqual(request["targets"][0]["digests"], [])
        self.assertTrue(request["targets"][0]["followRepositoryTags"])
        # The request thread wrote only the queue: no business-table row and
        # no discovery happened.
        self.assertEqual(self._business_counts(), before)
        # The status view shows the enqueued Operation id and state.
        status, headers, body = self._get("/status")
        self.assertEqual(status, 200)
        self.assertSecurityHeaders(headers)
        op_id = self.runtime.session.last_operation_id
        self.assertIn(op_id.encode(), body)
        self.assertIn(b"queued", body)

    def _queue_counts(self):
        conn = connect(os.path.join(self._data_dir, "crl.db"))
        try:
            return {
                table: conn.execute(
                    f"SELECT COUNT(*) AS n FROM {table}").fetchone()["n"]
                for table in ("operations", "operation_events",
                              "scope_repositories")
            }
        finally:
            conn.close()

    def _seed_scope_rows(self, rows, origin="http://127.0.0.1:5200"):
        conn = connect(os.path.join(self._data_dir, "crl.db"))
        try:
            conn.execute("PRAGMA foreign_keys = ON")
            conn.execute(
                "INSERT OR IGNORE INTO operations (id, operation_type, "
                "target_kind, target_uri, request_json, requested_by, "
                "idempotency_key, status, created_at, queued_at, updated_at) "
                "VALUES ('op-seed', 'sync-repository-selection', "
                "'ociRepository', 'selection', '{}', 'test', 'key-op-seed', "
                "'succeeded', '2026-01-01T00:00:00+00:00', "
                "'2026-01-01T00:00:00+00:00', "
                "'2026-01-01T00:00:00+00:00')")
            for repository, status in rows:
                conn.execute(
                    "INSERT INTO scope_repositories (repository_uri, "
                    "adapter_id, application, managed_at, "
                    "source_operation_id, status) VALUES (?, 'oci.shop', "
                    "'shop', '2026-01-01T00:00:00+00:00', 'op-seed', ?)",
                    (scope_repository_uri(origin, repository), status))
            conn.commit()
        finally:
            conn.close()

    def _scope_status(self, repository, origin="http://127.0.0.1:5200"):
        conn = connect(os.path.join(self._data_dir, "crl.db"))
        try:
            row = conn.execute(
                "SELECT status FROM scope_repositories WHERE repository_uri = ?",
                (scope_repository_uri(origin, repository),)).fetchone()
        finally:
            conn.close()
        return None if row is None else row["status"]

    def _operation(self, operation_id):
        conn = connect(os.path.join(self._data_dir, "crl.db"))
        try:
            row = conn.execute(
                "SELECT operation_type, status FROM operations WHERE id = ?",
                (operation_id,)).fetchone()
        finally:
            conn.close()
        return dict(row)

    def test_inactive_repository_confirm_is_409_with_zero_enqueue(self):
        self._seed_scope_rows([("team/app", "inactive")])
        before = self._queue_counts()
        status, _h, body = self._select_and_confirm()
        self.assertEqual(status, 409)
        self.assertRefused(status, body, "repository_inactive")
        self.assertEqual(self._queue_counts(), before)
        self.assertFalse(self.runtime.session.confirmed)
        self.assertEqual(self._scope_status("team/app"), "inactive")

    def test_mixed_active_inactive_batch_is_rejected_whole(self):
        self._seed_scope_rows([
            ("team/app", "active"),
            ("team/web", "inactive"),
        ])
        self._choose(adapter="oci.shop")
        self._post("/select", [("single", "team/app")])
        self._post("/select", [("single", "team/web")])
        before = self._queue_counts()
        version = self.runtime.session.version
        status, _h, body = self._post(
            "/confirm", [("version", str(version)),
                         ("confirm_ack", "on")])
        self.assertEqual(status, 409)
        self.assertRefused(status, body, "repository_inactive")
        self.assertEqual(self._queue_counts(), before)
        self.assertFalse(self.runtime.session.confirmed)
        self.assertEqual(self._scope_status("team/app"), "active")
        self.assertEqual(self._scope_status("team/web"), "inactive")

    def test_active_repository_confirm_still_enqueues(self):
        self._seed_scope_rows([("team/app", "active")])
        before = self._queue_counts()
        status, _h, _b = self._select_and_confirm()
        self.assertEqual(status, 303)
        self.assertTrue(self.runtime.session.confirmed)
        after = self._queue_counts()
        self.assertEqual(after["operations"], before["operations"] + 1)
        self.assertEqual(after["operation_events"],
                         before["operation_events"] + 1)
        self.assertEqual(after["scope_repositories"],
                         before["scope_repositories"])
        operation = self._operation(self.runtime.session.last_operation_id)
        self.assertEqual(operation["operation_type"],
                         "sync-repository-selection")
        self.assertEqual(operation["status"], "queued")

    def test_scope_status_check_shares_the_queue_transaction(self):
        self._seed_scope_rows([("team/app", "active")])
        real_create = scope_operator_module.create_operation
        attempts = []

        def _wrapped_create(conn, **kwargs):
            attempts.append(conn.in_transaction)
            competitor = sqlite3.connect(
                os.path.join(self._data_dir, "crl.db"), timeout=0)
            try:
                competitor.execute("BEGIN IMMEDIATE")
                competitor.execute(
                    "UPDATE scope_repositories SET status = 'inactive' "
                    "WHERE repository_uri = ?",
                    (scope_repository_uri(
                        "http://127.0.0.1:5200", "team/app"),))
                competitor.commit()
                attempts.append("committed")
            except sqlite3.OperationalError:
                attempts.append("blocked")
                competitor.rollback()
            finally:
                competitor.close()
            return real_create(conn, **kwargs)

        with unittest.mock.patch(
                "crl.scope_config_operator.create_operation",
                _wrapped_create):
            status, _h, _b = self._select_and_confirm()
        self.assertEqual(status, 303)
        self.assertEqual(attempts, [True, "blocked"])
        self.assertEqual(self._scope_status("team/app"), "active")
        self.assertEqual(
            self._operation(self.runtime.session.last_operation_id)["status"],
            "queued")

    def test_scope_confirm_uses_shared_gate_when_entry_check_is_absent(self):
        self._seed_scope_rows([("team/app", "inactive")])
        before = self._queue_counts()
        with unittest.mock.patch.object(
                scope_operator_module.ScopeConsoleMixin,
                "_reject_inactive_selection_targets",
                lambda *_a, **_k: None):
            status, _h, body = self._select_and_confirm()
        self.assertEqual(status, 409)
        self.assertRefused(status, body, "repository_inactive")
        self.assertEqual(self._queue_counts(), before)
        self.assertFalse(self.runtime.session.confirmed)

    def test_ce_follow_not_baked_into_confirmed_request(self):
        # CE-FOLLOW-NOT-BAKED: the enqueued request carries only the follow
        # shape (empty tags/digests); any preview-time tag list is never
        # baked into the stored Operation.
        status, _h, _b = self._select_and_confirm(token="not-baked-token")
        self.assertEqual(status, 303)
        request = json.loads(self._rows()[0]["request_json"])["request"]
        target = request["targets"][0]
        self.assertEqual(target["tags"], [])
        self.assertEqual(target["digests"], [])
        self.assertTrue(target["followRepositoryTags"])

    def test_confirm_is_idempotent_for_one_token(self):
        token = "idem-" + "2" * 16
        status, _h, _b = self._select_and_confirm(token=token)
        self.assertEqual(status, 303)
        self.assertEqual(len(self._rows()), 1)
        # A repeat submission of the consumed token is a no-op redirect and
        # must never enqueue a second Operation.
        version = self.runtime.session.version
        status, _h, _b = self._post(
            "/confirm", [("version", str(version)),
                         ("confirm_ack", "on"),
                         ("idempotency_token", token)])
        self.assertEqual(status, 303)
        self.assertEqual(len(self._rows()), 1)

    def test_confirm_without_collect_adapter_fails_closed(self):
        doc = _base_doc()
        doc["adapters"] = [a for a in doc["adapters"]
                           if a["id"] != "oci.registry"]
        self._spawn(doc)
        self._choose(adapter="harbor.obs")
        self._post("/select", [("single", "team/app")])
        version = self.runtime.session.version
        status, _h, body = self._post(
            "/confirm", [("version", str(version)),
                         ("confirm_ack", "on")])
        self.assertEqual(status, 400)
        self.assertRefused(status, body, "operator_no_collect_adapter")
        self.assertEqual(self._rows(), [])

    def test_status_view_without_operation_is_neutral(self):
        status, _h, body = self._get("/status")
        self.assertEqual(status, 200)
        self.assertIn(b"No sync Operation", body)


class MergedApiScopeInactiveGateTests(unittest.TestCase):
    """BACKEND-R4-B1: the real merged API ``/scope`` mount enforces the gate.

    Exercises the production mount (``crl.api.create_server`` with a scope
    runtime), not only the standalone handler, for an inactive repository.
    """

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.data_dir = tmp.name
        self.db_path = os.path.join(self.data_dir, "crl.db")
        conn = connect(self.db_path)
        migrate(conn)
        conn.close()
        raw = _base_doc()
        raw["runtime"] = {**raw["runtime"], "data_dir": self.data_dir}
        doc = validate_and_build_config_v2(raw)
        self.runtime = build_runtime(
            doc=doc, base_raw=raw, resolver=DictSecretResolver({}),
            listen_host="127.0.0.1", port=0, data_dir=self.data_dir)
        config = _V2ReadOnlyConfig(
            doc, data_dir=self.data_dir, listen_host="127.0.0.1",
            listen_port=0)
        self.server = create_server(
            config, self.db_path, scope_runtime=self.runtime)
        self.runtime.port = self.server.server_address[1]
        self.thread = threading.Thread(
            target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.thread.join, 5)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.origin = f"http://127.0.0.1:{self.runtime.port}"

    def _post(self, path, fields):
        body = urllib.parse.urlencode(fields).encode()
        headers = {
            "Content-Type": "application/x-www-form-urlencoded",
            "Content-Length": str(len(body)),
            "Origin": self.origin,
        }
        conn = http.client.HTTPConnection(
            "127.0.0.1", self.runtime.port, timeout=10)
        self.addCleanup(conn.close)
        conn.request("POST", path, body=body, headers=headers)
        response = conn.getresponse()
        payload = response.read()
        response.close()
        return response.status, payload

    def _seed_inactive(self, repository):
        conn = connect(self.db_path)
        try:
            conn.execute("PRAGMA foreign_keys = ON")
            conn.execute(
                "INSERT INTO operations (id, operation_type, target_kind, "
                "target_uri, request_json, requested_by, idempotency_key, "
                "status, created_at, queued_at, updated_at) VALUES "
                "('op-seed', 'sync-repository-selection', 'ociRepository', "
                "'selection', '{}', 'test', 'key-op-seed', 'succeeded', "
                "'2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00', "
                "'2026-01-01T00:00:00+00:00')")
            conn.execute(
                "INSERT INTO scope_repositories (repository_uri, adapter_id, "
                "application, managed_at, source_operation_id, status) "
                "VALUES (?, 'oci.shop', 'shop', "
                "'2026-01-01T00:00:00+00:00', 'op-seed', 'inactive')",
                (scope_repository_uri("http://127.0.0.1:5200", repository),))
            conn.commit()
        finally:
            conn.close()

    def _counts(self):
        conn = connect(self.db_path)
        try:
            return {
                table: conn.execute(
                    f"SELECT COUNT(*) AS n FROM {table}").fetchone()["n"]
                for table in ("operations", "operation_events")
            }
        finally:
            conn.close()

    def test_merged_api_scope_confirm_rejects_inactive_with_zero_enqueue(self):
        self._seed_inactive("team/app")
        before = self._counts()
        csrf = self.runtime.session.csrf_token
        status, _b = self._post("/scope/select", {
            "csrf_token": csrf, "adapter_id": "oci.shop"})
        self.assertEqual(status, 303)
        status, _b = self._post("/scope/select", {
            "csrf_token": csrf, "single": "team/app"})
        self.assertEqual(status, 303)
        status, body = self._post("/scope/confirm", {
            "csrf_token": csrf,
            "version": str(self.runtime.session.version),
            "confirm_ack": "on",
        })
        self.assertEqual(status, 409)
        self.assertIn(b"repository_inactive", body)
        self.assertEqual(self._counts(), before)
        self.assertFalse(self.runtime.session.confirmed)


class ScopeGroupedSelectionCounterexampleTests(OperatorHttpCase):
    """v0.1 scope-grouped-selection named counterexamples on the /scope台面.

    CE-APP-DEFAULT, CE-BATCH-LIMIT, CE-GROUP-NO-PREFIX-AUTH (enqueue shape),
    CE-REQTHREAD-NOWRITE and CE-SECRET-EXITS.  No provider traffic: candidates
    are seeded through the existing manual-import path.
    """

    def _seed(self, repos, adapter="oci.shop"):
        self._choose(adapter=adapter)
        for repo in repos:
            status, _h, _b = self._post("/select", [("single", repo)])
            self.assertEqual(status, 303, repo)

    def _operations(self):
        conn = connect(os.path.join(self._data_dir, "crl.db"))
        try:
            return [dict(r) for r in conn.execute(
                "SELECT id, request_json, status FROM operations "
                "ORDER BY created_at, id")]
        finally:
            conn.close()

    def _counts(self, tables):
        conn = connect(os.path.join(self._data_dir, "crl.db"))
        try:
            return {
                table: conn.execute(
                    f"SELECT COUNT(*) AS n FROM {table}").fetchone()["n"]
                for table in tables
            }
        finally:
            conn.close()

    def _confirm(self):
        version = self.runtime.session.version
        return self._post(
            "/confirm", [("version", str(version)), ("confirm_ack", "on")])

    def test_ce_scope_default_application(self):
        self._seed(["team/app", "other/web"])
        for group in ("team", "other"):
            status, _h, _b = self._post(
                "/select", [("group", group), ("select_group", "1")])
            self.assertEqual(status, 303)
        status, _h, _b = self._confirm()
        self.assertEqual(status, 303)
        request = json.loads(self._operations()[0]["request_json"])["request"]
        self.assertEqual(
            [t["application"] for t in request["targets"]],
            ["default", "default"])
        self.assertEqual(
            sorted(t["repository"] for t in request["targets"]),
            ["other/web", "team/app"])

    def test_ce_group_no_prefix_auth_expands_to_explicit_uris(self):
        self._seed(["team/app", "team/web"])
        status, _h, _b = self._post(
            "/select", [("group", "team"),
                        ("select_group", "1")])
        self.assertEqual(status, 303)
        self.assertEqual(len(self.runtime.session.candidates), 2)
        status, _h, _b = self._confirm()
        self.assertEqual(status, 303)
        request = json.loads(self._operations()[0]["request_json"])["request"]
        repositories = sorted(t["repository"] for t in request["targets"])
        self.assertEqual(repositories, ["team/app", "team/web"])
        self.assertEqual(
            {t["application"] for t in request["targets"]}, {"default"})
        # Never a prefix/group selector: every target is a full explicit path.
        self.assertTrue(all(t["followRepositoryTags"]
                            for t in request["targets"]))

    def test_ce_batch_limit_splits_into_explicit_batches(self):
        repos = [f"team/repo{i:03d}" for i in range(257)]
        bulk = "\n".join(repos)
        self._choose(adapter="oci.shop")
        status, _h, _b = self._post("/select", [("bulk", bulk)])
        self.assertEqual(status, 303)
        self.assertEqual(len(self.runtime.session.candidates), 257)
        status, _h, _b = self._confirm()
        self.assertEqual(status, 303)
        operations = self._operations()
        self.assertEqual(len(operations), 2)
        sizes = []
        for operation in operations:
            request = json.loads(operation["request_json"])["request"]
            sizes.append(len(request["targets"]))
            self.assertLessEqual(len(request["targets"]), 256)
        self.assertEqual(sorted(sizes), [1, 256])
        # Zero scope write on the request thread; only the queue was written.
        self.assertEqual(self._counts(["scope_repositories"])[
            "scope_repositories"], 0)

    def test_ce_ui_batch_note_before_confirm(self):
        repos = [f"team/repo{i:03d}" for i in range(257)]
        self._choose(adapter="oci.shop")
        self.assertEqual(self._post("/select", [
            ("bulk", "\n".join(repos))])[0], 303)
        status, _h, body = self._get("/preview")
        self.assertEqual(status, 200)
        self.assertIn(b"This will enqueue 2 Operations", body)
        self.assertIn(b"batches of up to 256", body)
        self.assertIn(b"View generated configuration diff", body)
        self.assertNotIn(b"<pre>", body)

    def test_ce_reqthread_nowrite_only_enqueues(self):
        self._seed(["team/app"])
        tables = ["operations", "operation_events", "scope_repositories",
                  "artifacts", "evidence_records"]
        before = self._counts(tables)
        self._post("/select", [("group", "team"),
                               ("select_group", "1")])
        status, _h, _b = self._confirm()
        self.assertEqual(status, 303)
        after = self._counts(tables)
        self.assertEqual(after["operations"], before["operations"] + 1)
        self.assertGreaterEqual(
            after["operation_events"], before["operation_events"])
        for table in ("scope_repositories", "artifacts", "evidence_records"):
            self.assertEqual(after[table], before[table], table)

    def test_ce_secret_exits_forbidden_field(self):
        self._seed(["team/app"])
        before = self._digest()
        secret = "s3cr3t-token-value"
        status, _h, body = self._post(
            "/select", [("group", "team"), ("token", secret)])
        self.assertEqual(status, 400)
        self.assertRefused(status, body, OPERATOR_FORBIDDEN_FIELD)
        self.assertNotIn(secret.encode(), body)
        self.assertEqual(self._digest(), before)

    def _origin(self) -> str:
        return next(row[2] for row in self.runtime.registry_adapters()
                    if row[0] == "oci.shop")

    def _rendered_group_form(
        self, body: bytes, group: str,
    ) -> tuple[str, str, list[tuple[str, str]]]:
        text = body.decode("utf-8")
        for match in re.finditer(
                r'<form id="(g-\d+)"[^>]*>(.*?)</form>', text, re.S):
            form_id, inner = match.groups()
            if f'name="group" value="{group}"' in inner:
                fields = re.findall(
                    r'<input type="hidden" name="([^"]+)" value="([^"]*)"',
                    inner)
                return form_id, text, fields
        self.fail(f"rendered group form not found: {group}")

    def test_ce_form_real_submit_apply(self):
        self._seed(["team/app", "team/web"])
        status, _h, body = self._get("/candidates")
        self.assertEqual(status, 200)
        form_id, text, fields = self._rendered_group_form(body, "team")
        self.assertNotIn("idempotency_token", [name for name, _v in fields])
        self.assertIn(
            f'<input type="checkbox" name="repo" form="{form_id}" '
            f'value="team/app" checked>', text)
        origin = self._origin()
        status, _h, _b = self._post(
            "/select", fields + [("repo", "team/app")])
        self.assertEqual(status, 303)
        self.assertTrue(
            self.runtime.session.candidates[(origin, "team/app")].selected)
        self.assertFalse(
            self.runtime.session.candidates[(origin, "team/web")].selected)

    def test_ce_form_select_all_subtree(self):
        self._seed(["team/direct", "team/child/nested"])
        status, _h, body = self._get("/candidates")
        self.assertEqual(status, 200)
        _form_id, _text, fields = self._rendered_group_form(body, "team")
        self.assertNotIn("idempotency_token", [name for name, _v in fields])
        status, _h, _b = self._post(
            "/select", fields + [("select_group", "1")])
        self.assertEqual(status, 303)
        origin = self._origin()
        self.assertTrue(
            self.runtime.session.candidates[(origin, "team/direct")].selected)
        self.assertTrue(
            self.runtime.session.candidates[
                (origin, "team/child/nested")].selected)

    def test_ce_form_fieldset_not_widened(self):
        self._seed(["team/app"])
        status, _h, body = self._get("/candidates")
        self.assertEqual(status, 200)
        _form_id, _text, fields = self._rendered_group_form(body, "team")
        for forbidden in ("application", "display_name",
                          "idempotency_token"):
            with self.subTest(field=forbidden):
                status, _h, body = self._post(
                    "/select", fields + [(forbidden, "forbidden")])
                self.assertEqual(status, 400)
                self.assertIn(b"unexpected form field", body)

    def test_ce_uncheck_remove(self):
        self._seed(["team/app", "team/web"])
        self.assertEqual(self._post("/select", [
            ("group", "team"),
            ("select_group", "1")])[0], 303)
        origin = self._origin()
        self.assertTrue(all(
            candidate.selected
            for candidate in self.runtime.session.candidates.values()))
        status, _h, _b = self._post("/select", [
            ("group", "team"), ("repo", "team/app")])
        self.assertEqual(status, 303)
        candidates = self.runtime.session.candidates
        self.assertTrue(candidates[(origin, "team/app")].selected)
        self.assertFalse(candidates[(origin, "team/web")].selected)
        status, _h, _b = self._confirm()
        self.assertEqual(status, 303)
        request = json.loads(self._operations()[0]["request_json"])["request"]
        self.assertEqual(
            [target["repository"] for target in request["targets"]],
            ["team/app"])

    def test_ce_uncheck_all(self):
        self._seed(["team/app", "team/web"])
        self.assertEqual(self._post("/select", [
            ("group", "team"),
            ("select_group", "1")])[0], 303)
        origin = self._origin()
        status, _h, body = self._post("/select", [
            ("group", "team")])
        self.assertEqual(status, 303)
        for path in ("team/app", "team/web"):
            self.assertFalse(
                self.runtime.session.candidates[(origin, path)].selected)
        status, _h, body = self._get("/preview")
        self.assertEqual(status, 200)
        self.assertIn(b"3. Review and confirm", body)
        self.assertIn(b"<details open><summary>0 repositories</summary>",
                      body)
        self.assertIn(b"No repositories selected", body)
        self.assertIn(b"Back to selection", body)
        self.assertNotIn(b"name=\"confirm_ack\"", body)
        self.assertNotIn(b">Confirm<", body)
        self.assertNotIn(b"Will be included/re-confirmed", body)
        self.assertNotIn(b"Already managed, unchanged", body)
        self.assertNotIn(b"Continue to preview", body)
        status, _h, body = self._get("/candidates")
        self.assertIn(b"0 selected", body)

    def test_ce_uncheck_scope_direct_rows_only(self):
        self._seed([
            "team/parent", "team/parent/child", "team/sibling"])
        origin = self._origin()
        self.assertEqual(self._post("/select", [
            ("group", "team"),
            ("select_group", "1")])[0], 303)
        self.assertEqual(self._post("/select", [
            ("group", "team/parent"),
            ("select_group", "1")])[0], 303)
        status, _h, _b = self._post("/select", [
            ("group", "team/parent")])
        self.assertEqual(status, 303)
        candidates = self.runtime.session.candidates
        self.assertTrue(candidates[(origin, "team/parent")].selected)
        self.assertTrue(candidates[(origin, "team/sibling")].selected)
        self.assertFalse(
            candidates[(origin, "team/parent/child")].selected)

    def test_ce_select_group_parent_and_child(self):
        self._seed(["team/direct", "team/child/nested"])
        origin = self._origin()
        self._post("/select", [("group", "team")])
        self._post("/select", [
            ("group", "team/child")])
        self.assertEqual(self._post("/select", [
            ("group", "team"),
            ("select_group", "1")])[0], 303)
        candidates = self.runtime.session.candidates
        self.assertTrue(candidates[(origin, "team/direct")].selected)
        self.assertTrue(candidates[(origin, "team/child/nested")].selected)
        status, _h, body = self._get("/candidates")
        self.assertEqual(status, 200)
        self.assertIn(b"2 selected", body)

    def test_ce_select_group_child_only_parent(self):
        self._seed(["team/child/nested"])
        origin = self._origin()
        self._post("/select", [
            ("group", "team/child")])
        self.assertEqual(self._post("/select", [
            ("group", "team"),
            ("select_group", "1")])[0], 303)
        self.assertTrue(
            self.runtime.session.candidates[
                (origin, "team/child/nested")].selected)

    def test_ce_select_group_sibling_isolation(self):
        self._seed(["team/a/app", "team/b/app"])
        origin = self._origin()
        self._post("/select", [("group", "team/b")])
        self.assertEqual(self._post("/select", [
            ("group", "team/a"),
            ("select_group", "1")])[0], 303)
        candidates = self.runtime.session.candidates
        self.assertTrue(candidates[(origin, "team/a/app")].selected)
        self.assertFalse(candidates[(origin, "team/b/app")].selected)

    def test_ce_select_all_then_apply_cancels_only_direct_row(self):
        self._seed([
            "team/direct1", "team/direct2", "team/child/nested"])
        origin = self._origin()
        self.assertEqual(self._post("/select", [
            ("group", "team"),
            ("select_group", "1")])[0], 303)
        self.assertTrue(all(
            candidate.selected
            for candidate in self.runtime.session.candidates.values()))
        status, _h, _b = self._post("/select", [
            ("group", "team"),
            ("repo", "team/direct1")])
        self.assertEqual(status, 303)
        candidates = self.runtime.session.candidates
        self.assertTrue(candidates[(origin, "team/direct1")].selected)
        self.assertFalse(candidates[(origin, "team/direct2")].selected)
        self.assertTrue(
            candidates[(origin, "team/child/nested")].selected)
        status, _h, body = self._get("/candidates")
        self.assertEqual(status, 200)
        self.assertIn(b"2 selected", body)


class ScopeProjectionCounterexampleTests(OperatorHttpCase):
    """B1 regression: the real migrated scope projection feeds the counts.

    A real migrated SQLite database with authoritative ``scope_repositories``
    rows (one observed, one not observed) must produce non-empty included
    counts and show both rows; the projection never uses a synthetic probe
    repository.
    """

    def _insert_scope_rows(self, rows):
        conn = connect(os.path.join(self._data_dir, "crl.db"))
        try:
            conn.execute("PRAGMA foreign_keys = ON")
            conn.execute(
                "INSERT INTO operations (id, operation_type, target_kind, "
                "target_uri, request_json, requested_by, idempotency_key, "
                "status, created_at, queued_at, updated_at) VALUES "
                "('op-seed', 'sync-repository-selection', 'ociRepository', "
                "'selection', '{}', 'test', 'key-op-seed', 'succeeded', "
                "'2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00', "
                "'2026-01-01T00:00:00+00:00')")
            for uri, app in rows:
                conn.execute(
                    "INSERT INTO scope_repositories (repository_uri, "
                    "adapter_id, application, managed_at, "
                    "source_operation_id) VALUES (?, 'oci.shop', ?, "
                    "'2026-01-01T00:00:00+00:00', 'op-seed')", (uri, app))
            conn.commit()
        finally:
            conn.close()

    def test_b1_real_migrated_scope_projection_and_page_counts(self):
        origin = "http://127.0.0.1:5200"
        self._insert_scope_rows([
            (scope_repository_uri(origin, "team/app"), "shop"),
            (scope_repository_uri(origin, "team/ghost"), "shop"),
        ])
        self.assertEqual(
            _scope_paths_for_origin(self.runtime, origin),
            {"team/app", "team/ghost"})
        self._choose(adapter="oci.shop")
        self._post("/select", [("single", "team/app")])   # observed + included
        self._post("/select", [("single", "team/new")])   # observed + not
        status, _h, body = self._get("/candidates")
        self.assertEqual(status, 200)
        self.assertIn(b"<summary>team ", body)
        self.assertIn(b"2 included, 1 not included", body)
        # The unobserved but authoritative row is shown read-only.
        self.assertIn(b"team/ghost", body)
        self.assertIn(b"[included] team/ghost", body)

    def test_ce_ui_stats_and_preview(self):
        origin = "http://127.0.0.1:5200"
        managed = [
            (scope_repository_uri(origin, f"team/managed{i:02d}"), "shop")
            for i in range(30)
        ]
        self._insert_scope_rows(managed)
        self._choose(adapter="oci.shop")
        for index in range(6):
            self.runtime.session.upsert_candidate(RepositoryCandidate(
                registry_origin=origin,
                repository=f"team/observed{index}",
                source="manual-single",
                observed_at="2026-01-01T00:00:00+00:00",
                completeness="partial",
            ))
        status, _headers, body = self._get("/candidates")
        self.assertEqual(status, 200)
        self.assertIn(b"Will be included/re-confirmed: 0", body)
        self.assertIn(b"Already managed, unchanged: 30", body)
        self.assertIn(b"Observed, not selected: 6", body)
        self.assertIn(b"Errors/collisions: 0", body)
        self.assertNotIn(b"excluded team/observed0: not selected", body)
        self.assertNotIn(b"href=\"/scope/preview\"", body)
        selected = [
            ("group", "team"),
            *[("repo", f"team/observed{index}") for index in range(6)],
        ]
        self.assertEqual(self._post("/select", selected)[0], 303)
        status, _headers, body = self._get("/candidates")
        self.assertEqual(status, 200)
        self.assertIn(b"Will be included/re-confirmed: 6", body)
        self.assertIn(b"Already managed, unchanged: 30", body)
        self.assertIn(b"Observed, not selected: 0", body)
        self.assertIn(b"6 selected", body)
        self.assertEqual(body.count(b"href=\"/scope/preview\""), 2)
        status, _headers, preview = self._get("/preview")
        self.assertEqual(status, 200)
        self.assertIn(b"3. Review and confirm", preview)
        self.assertNotIn(b"4. Confirm selection", preview)
        self.assertIn(b"<details open><summary>6 repositories</summary>",
                      preview)
        self.assertEqual(preview.count(b"<li><code>"), 6)
        self.assertNotIn(b"application <code>", preview)
        self.assertNotIn(b"Already managed, unchanged", preview)
        self.assertNotIn(b"Observed, not selected", preview)
        self.assertIn(b"Back to selection", preview)
        self.assertIn(b"View generated configuration diff", preview)
        self.assertIn(b"href=\"/scope/diff\"", preview)
        self.assertNotIn(b"excluded team/observed0: not selected", preview)
        self.assertNotIn(b"<pre>", preview)
        status, _headers, diff = self._get("/diff")
        self.assertEqual(status, 200)
        self.assertIn(b"Generated configuration diff", diff)
        self.assertIn(b"<pre>", diff)

    def test_ce_ui_selected_excludes_included_rows(self):
        origin = "http://127.0.0.1:5200"
        managed = scope_repository_uri(origin, "team/managed")
        self._insert_scope_rows([(managed, "shop")])
        self._choose(adapter="oci.shop")
        self._post("/select", [("single", "team/managed")])
        self._post("/select", [("single", "team/pending")])
        status, _h, body = self._get("/candidates")
        self.assertEqual(status, 200)
        self.assertIn(b"1 included, 1 not included, 1 selected", body)
        # Included rows are excluded from selected; the unmanaged pending row
        # can still be deselected.
        self.assertEqual(self._post("/select", [
            ("group", "team")])[0], 303)
        status, _h, body = self._get("/candidates")
        self.assertEqual(status, 200)
        self.assertIn(b"1 included, 1 not included, 0 selected", body)

    def test_ce_ui_confirmed_state_status_export_and_start_new(self):
        self._choose(adapter="oci.shop")
        self._post("/select", [("single", "team/app")])
        self._post("/select", [
            ("group", "team"), ("select_group", "1")])
        version = self.runtime.session.version
        status, _h, _b = self._post(
            "/confirm", [("version", str(version)),
                         ("confirm_ack", "on")])
        self.assertEqual(status, 303)
        for path in ("/", "/candidates"):
            status, _h, body = self._get(path)
            self.assertEqual(status, 200, path)
            self.assertIn(b"Selection confirmed and enqueued", body)
            self.assertNotIn(b"Enqueued 1 sync Operation", body)
            self.assertIn(b"View status", body)
            self.assertIn(b"Download export", body)
            self.assertIn(b"Start new selection", body)
        status, _h, status_body = self._get("/status")
        self.assertEqual(status, 200)
        self.assertIn(b"Sync operation", status_body)
        self.assertIn(b"Start new selection", status_body)
        status, _h, _export = self._get("/export")
        self.assertEqual(status, 200)
        conn = connect(os.path.join(self._data_dir, "crl.db"))
        try:
            before = conn.execute(
                "SELECT COUNT(*) AS n FROM scope_repositories"
            ).fetchone()["n"]
        finally:
            conn.close()
        self.assertEqual(self._post("/clear", [])[0], 303)
        self.assertIsNone(self.runtime.session.adapter_id)
        self.assertEqual(self.runtime.session.candidates, {})
        self.assertIsNone(self.runtime.session.last_notice)
        self.assertFalse(self.runtime.session.confirmed)
        status, _h, body = self._get("/")
        self.assertEqual(status, 200)
        self.assertNotIn(b"Selection confirmed and enqueued", body)
        conn = connect(os.path.join(self._data_dir, "crl.db"))
        try:
            after = conn.execute(
                "SELECT COUNT(*) AS n FROM scope_repositories"
            ).fetchone()["n"]
        finally:
            conn.close()
        self.assertEqual(after, before)

    def test_b1_projection_unavailable_is_fail_closed_and_attributed(self):
        db_path = os.path.join(self._data_dir, "crl.db")
        with open(db_path, "wb") as handle:
            handle.write(b"not a sqlite database")
        paths, available = _read_scope_paths(
            self.runtime, "http://127.0.0.1:5200")
        self.assertFalse(available)
        self.assertEqual(paths, set())
        self._choose(adapter="oci.shop")
        status, _h, body = self._get("/candidates")
        self.assertEqual(status, 200)
        self.assertIn(b"authoritative scope projection is unavailable", body)
        # Writes that depend on the projection refuse closed.
        self._post("/select", [("single", "team/app")])
        status, _h, body = self._post(
            "/select", [("group", "team"),
                        ("select_group", "1")])
        self.assertEqual(status, 400)
        self.assertRefused(status, body, OPERATOR_INPUT_REJECTED)


class ConsoleWorkerRecorrectionTests(OperatorHttpCase):
    """CE-APP-RECORRECT end to end through the console and the Worker.

    ``/scope`` selection -> enqueued ``sync-repository-selection`` Operation ->
    Worker -> exactly one scope row plus derived artifact application; console
    included rows are read-only while server re-submission remains supported.
    """

    def setUp(self):
        from tests.test_selection_sync_worker import (
            MEDIA_MANIFEST, FakeOciRegistry, _manifest_body)
        self.registry = FakeOciRegistry()
        self.addCleanup(self.registry.close)
        self.registry.put_tag(
            "acme/app", "latest", _manifest_body("console-rec"),
            MEDIA_MANIFEST)
        self._env = unittest.mock.patch.dict(
            os.environ,
            {"CRL_REPOSITORY_SELECTION_OPERATIONS_ENABLED": "1"})
        self._env.start()
        self.addCleanup(self._env.stop)
        self._data_dir = None
        self._spawn(_base_doc(oci_origin=self.registry.origin))

    def _worker_config(self):
        raw = _base_doc(oci_origin=self.registry.origin)
        raw["runtime"] = {
            **dict(raw.get("runtime", {})), "data_dir": self._data_dir}
        doc = validate_and_build_config_v2(raw)
        return _V2WorkerConfig(
            doc, data_dir=self._data_dir, admin_token="t",
            raw_config_sha256="a" * 64, raw_document=raw)

    def _run_worker(self, operation_id=None):
        operation_id = operation_id or self.runtime.session.last_operation_id
        self.assertIsNotNone(operation_id)
        self.assertEqual(
            Worker(self._worker_config()).run_once(
                operation_id=operation_id), 0)

    def _rows(self):
        conn = connect(os.path.join(self._data_dir, "crl.db"))
        try:
            return [dict(r) for r in conn.execute(
                "SELECT repository_uri, application FROM scope_repositories "
                "ORDER BY repository_uri")]
        finally:
            conn.close()

    def _artifact_application_ids(self, repository_uri):
        conn = connect(os.path.join(self._data_dir, "crl.db"))
        try:
            return {r["application_id"] for r in conn.execute(
                "SELECT application_id FROM artifacts "
                "WHERE repository_uri = ?", (repository_uri,))}
        finally:
            conn.close()

    def _last_targets(self):
        conn = connect(os.path.join(self._data_dir, "crl.db"))
        try:
            row = conn.execute(
                "SELECT request_json FROM operations "
                "ORDER BY created_at DESC, id DESC LIMIT 1").fetchone()
        finally:
            conn.close()
        request = json.loads(row["request_json"])["request"]
        return [(t["repository"], t["application"])
                for t in request["targets"]]

    def _confirm(self):
        version = self.runtime.session.version
        status, _h, _b = self._post(
            "/confirm", [("version", str(version)), ("confirm_ack", "on")])
        self.assertEqual(status, 303)

    def _enqueue_acme_inclusion(self) -> str:
        self._choose(adapter="oci.shop")
        self._post("/select", [("single", "acme/app")])
        self._post("/select", [("group", "acme"),
                               ("select_group", "1")])
        self._confirm()
        operation_id = self.runtime.session.last_operation_id
        self.assertIsNotNone(operation_id)
        return operation_id

    def _inject_scope_write_failure(self) -> None:
        conn = connect(os.path.join(self._data_dir, "crl.db"))
        try:
            conn.execute(
                "CREATE TRIGGER fail_scope_insert BEFORE INSERT ON "
                "scope_repositories BEGIN SELECT RAISE(ABORT, 'injected'); END")
            conn.commit()
        finally:
            conn.close()

    def _run_failing_worker(self, operation_id: str) -> None:
        with unittest.mock.patch(
                "crl.legacy_022_single_source."
                "run_generic_oci_single_source_discovery",
                return_value={"status": "succeeded"}):
            self.assertEqual(
                Worker(self._worker_config()).run_once(
                    operation_id=operation_id), 1)

    def test_ce_server_resubmit_existing_uri(self):
        origin = self.registry.origin
        canonical = scope_repository_uri(origin, "acme/app")
        self._choose(adapter="oci.shop")
        self._post("/select", [("single", "acme/app")])
        self._post("/select", [("group", "acme"),
                               ("select_group", "1")])
        self._confirm()
        self.assertEqual(self._last_targets(), [("acme/app", "default")])
        self._run_worker()
        rows = self._rows()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["repository_uri"], canonical)
        self.assertEqual(rows[0]["application"], "default")
        self.assertEqual(
            self._artifact_application_ids(canonical),
            {stable_id("app", "default")})
        conn = connect(os.path.join(self._data_dir, "crl.db"))
        try:
            apps = {row["slug"]: row["id"] for row in conn.execute(
                "SELECT slug, id FROM applications")}
        finally:
            conn.close()
        self.assertEqual(apps, {"default": stable_id("app", "default")})
        # The included row is read-only on the console: [included], no checkbox.
        status, _h, body = self._get("/candidates")
        self.assertEqual(status, 200)
        self.assertIn(b"[included] acme/app", body)
        self.assertNotIn(b'name="repo"', body)
        self.assertNotIn(b"Re-confirm", body)
        # Server capability unchanged: re-submit the already-managed URI
        # through the Operation queue; the Worker re-syncs evidence and
        # applies the operation's application value.
        request = {
            "schema": SELECTION_REQUEST_SCHEMA,
            "adapterId": "oci.shop",
            "targets": [{
                "repository": "acme/app", "tags": [], "digests": [],
                "application": SHOP, "followRepositoryTags": True,
            }],
        }
        conn = connect(os.path.join(self._data_dir, "crl.db"))
        try:
            conn.execute("BEGIN IMMEDIATE")
            try:
                created = create_operation(
                    conn,
                    operation_type=SELECTION_OPERATION_TYPE,
                    target={"kind": SELECTION_TARGET_KIND,
                            "uri": SELECTION_TARGET_URI},
                    requested_by="test-server-resubmit",
                    idempotency_key="server-resubmit-existing",
                    ops_config={},
                    selection_request=request,
                    selection_document=self.runtime.doc,
                )
                conn.commit()
            except BaseException:
                conn.rollback()
                raise
        finally:
            conn.close()
        self._run_worker(created["operation"]["id"])
        rows = self._rows()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["application"], SHOP)
        self.assertEqual(
            self._artifact_application_ids(canonical),
            {stable_id("app", SHOP)})
        conn = connect(os.path.join(self._data_dir, "crl.db"))
        try:
            apps_after = {row["slug"]: row["id"] for row in conn.execute(
                "SELECT slug, id FROM applications")}
        finally:
            conn.close()
        self.assertEqual(apps_after["default"], stable_id("app", "default"))
        self.assertEqual(set(apps_after), {"default", SHOP})

    def test_ce_scope_no_o2_create_atomic_failure(self):
        operation_id = self._enqueue_acme_inclusion()
        self._inject_scope_write_failure()
        self._run_failing_worker(operation_id)
        conn = connect(os.path.join(self._data_dir, "crl.db"))
        try:
            self.assertEqual(conn.execute(
                "SELECT COUNT(*) AS n FROM applications").fetchone()["n"], 0)
            self.assertEqual(conn.execute(
                "SELECT COUNT(*) AS n FROM scope_repositories"
            ).fetchone()["n"], 0)
            self.assertEqual(conn.execute(
                "SELECT COUNT(*) AS n FROM artifacts").fetchone()["n"], 0)
            status = conn.execute(
                "SELECT status, error_code FROM operations WHERE id = ?",
                (operation_id,)).fetchone()
            self.assertEqual(status["status"], "failed")
            self.assertEqual(status["error_code"], "scope_persistence_failed")
        finally:
            conn.close()

    def test_ce_scope_no_o2_create_preserves_existing_applications(self):
        seeded_at = "2026-01-01T00:00:00+00:00"
        default_id = stable_id("app", "default")
        other_id = stable_id("app", SHOP)
        conn = connect(os.path.join(self._data_dir, "crl.db"))
        try:
            conn.executemany(
                "INSERT INTO applications (id, slug, display_name, created_at) "
                "VALUES (?, ?, ?, ?)",
                [(default_id, "default", "Seeded default", seeded_at),
                 (other_id, SHOP, "Seeded other", seeded_at)])
            conn.commit()
        finally:
            conn.close()
        operation_id = self._enqueue_acme_inclusion()
        self._inject_scope_write_failure()
        self._run_failing_worker(operation_id)
        conn = connect(os.path.join(self._data_dir, "crl.db"))
        try:
            applications = [dict(row) for row in conn.execute(
                "SELECT id, slug, display_name, created_at FROM applications "
                "ORDER BY slug")]
            self.assertEqual(applications, [
                {
                    "id": other_id,
                    "slug": SHOP,
                    "display_name": "Seeded other",
                    "created_at": seeded_at,
                },
                {
                    "id": default_id,
                    "slug": "default",
                    "display_name": "Seeded default",
                    "created_at": seeded_at,
                },
            ])
            self.assertEqual(conn.execute(
                "SELECT COUNT(*) AS n FROM scope_repositories"
            ).fetchone()["n"], 0)
            self.assertEqual(conn.execute(
                "SELECT COUNT(*) AS n FROM artifacts").fetchone()["n"], 0)
            status = conn.execute(
                "SELECT status, error_code FROM operations WHERE id = ?",
                (operation_id,)).fetchone()
            self.assertEqual(status["status"], "failed")
            self.assertEqual(status["error_code"], "scope_persistence_failed")
        finally:
            conn.close()


class StartupGateTests(unittest.TestCase):
    """S0: mounted-constructor fail-closed gates (no server started)."""

    def _doc(self, raw=None):
        return validate_and_build_config_v2(raw or _base_doc())

    def test_non_loopback_listen_host_refused(self):
        with self.assertRaises(SystemExit):
            build_runtime(
                doc=self._doc(), base_raw=_base_doc(),
                resolver=DictSecretResolver({}),
                listen_host="0.0.0.0", port=8081, data_dir="data")

    def test_api_legal_port_domain_accepts_8080(self):
        # The mounted console follows the API legal host/port domain; 8080 is
        # no longer excluded (only the host surface is loopback-only).
        runtime = build_runtime(
            doc=self._doc(), base_raw=_base_doc(),
            resolver=DictSecretResolver({}),
            listen_host="127.0.0.1", port=8080, data_dir="data")
        self.assertEqual(runtime.port, 8080)

    def test_ipv6_loopback_host_accepted(self):
        runtime = build_runtime(
            doc=self._doc(), base_raw=_base_doc(),
            resolver=DictSecretResolver({}),
            listen_host="::1", port=8090, data_dir="data")
        self.assertEqual(runtime.host_header, "[::1]:8090")
        self.assertEqual(runtime.origin, "http://[::1]:8090")

    def test_out_of_range_port_refused(self):
        with self.assertRaises(SystemExit):
            build_runtime(
                doc=self._doc(), base_raw=_base_doc(),
                resolver=DictSecretResolver({}),
                listen_host="127.0.0.1", port=70000, data_dir="data")

    def test_mounted_constructor_does_not_revalidate_document(self):
        # The mounted seam consumes an already-validated document; it performs
        # no second read/validate of the raw document (SCOPE-CE-CONFIG-ONCE).
        doc = self._doc()
        runtime = build_runtime(
            doc=doc, base_raw={"not": "a validated document"},
            resolver=DictSecretResolver({}),
            listen_host="127.0.0.1", port=0, data_dir="data")
        self.assertIs(runtime.doc, doc)
        self.assertEqual(runtime.base_raw, {"not": "a validated document"})


class HarborInventoryHttpTests(OperatorHttpCase):
    """S2/S3 slice: Harbor inventory through the frozen route surface."""

    def _spawn_harbor(self, doc_credential=None, resolver=None):
        import json as _json

        state = {"projects": [{"id": 1, "name": "team"}],
                 "repos": {"team": [{"id": 2, "name": "team/app"}]},
                 "artifacts": {("team", "app"): [
                     {"id": 3,
                      "digest": "sha256:" + "a" * 64,
                      "tags": [{"name": "stable"}, {"name": "edge"}]}]},
                 "status": 200, "artifact_status": 200,
                 "seen_auth": []}

        class _Fake(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                from urllib.parse import urlsplit as _split
                path = _split(self.path).path
                with_auth = self.headers.get("Authorization")
                if with_auth:
                    state["seen_auth"].append(with_auth)
                if state["status"] != 200 and path.startswith(
                        "/api/v2.0/projects"):
                    self.send_response(state["status"])
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if "/artifacts" in path and state["artifact_status"] != 200:
                    self.send_response(state["artifact_status"])
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if path == "/api/v2.0/projects":
                    items = state["projects"]
                elif path.endswith("/repositories") and "/artifacts" not in path:
                    project = path.split("/")[4]
                    items = state["repos"].get(project, [])
                elif "/artifacts" in path:
                    parts = path.split("/")
                    items = state["artifacts"].get(
                        (parts[4], parts[6]), [])
                else:
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                body = _json.dumps(items).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("X-Total-Count", str(len(items)))
                self.end_headers()
                self.wfile.write(body)

        server = ThreadingHTTPServer(("127.0.0.1", 0), _Fake)
        thread = threading.Thread(
            target=server.serve_forever, kwargs={"poll_interval": 0.02},
            daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        origin = f"http://127.0.0.1:{server.server_address[1]}"
        self._spawn(_base_doc(harbor_origin=origin,
                              harbor_credential=doc_credential),
                    resolver=resolver)
        self.harbor_state = state
        return origin

    def setUp(self):
        self._spawn_harbor()

    def test_inventory_request_resolves_only_selected_adapter_credentials(self):
        class TracingResolver(DictSecretResolver):
            def __init__(self, values):
                super().__init__(values)
                self.calls = []

            def resolve(self, selector):
                self.calls.append(selector)
                return super().resolve(selector)

        resolver = TracingResolver({
            "CRL_H_U": "synthetic-user", "CRL_H_P": "synthetic-pass"})
        self._spawn_harbor(
            doc_credential={"type": "basic_env", "username_env": "CRL_H_U",
                            "password_env": "CRL_H_P"},
            resolver=resolver)
        self._choose()
        self._post("/inventory", [])
        self.assertEqual(resolver.calls, ["CRL_H_U", "CRL_H_P"])

    def test_inventory_flow_groups_and_select(self):
        self._choose()
        status, _h, _b = self._post("/inventory", [])
        self.assertEqual(status, 303)
        # Enumeration fills options only; nothing is pre-selected.
        self.assertEqual(len(self.runtime.session.candidates), 1)
        self.assertFalse(next(iter(self.runtime.session.candidates.values())).selected)
        status, _h, body = self._get("/candidates")
        self.assertEqual(status, 200)
        self.assertIn(b"<summary>team ", body)
        self.assertIn(b"team/app", body)
        self.assertIn(b"stable", body)
        self.assertNotIn(
            b'type="checkbox" name="repo" value="team/app" checked', body)
        status, _h, _b = self._post("/select", [("repo", "team/app")])
        self.assertEqual(status, 303)

    def test_candidates_page_for_subset_selection_has_no_resolve_step(self):
        # MT-F07: two enumerated repositories, only one selected; the console
        # goes straight from repository selection to preview — no tag/digest
        # resolve form is rendered for any row.
        self.harbor_state["repos"]["team"] = [
            {"id": 2, "name": "team/app"}, {"id": 4, "name": "team/other"}]
        self._choose()
        self._post("/inventory", [])
        self.assertEqual(len(self.runtime.session.candidates), 2)
        self._post("/select", [("repo", "team/app")])
        status, _h, body = self._get("/candidates")
        self.assertEqual(status, 200)
        self.assertNotIn(b'action="/scope/resolve"', body)
        self.assertNotIn(b'name="tags:team/app"', body)
        self.assertIn(b'href="/scope/preview"', body)

    def test_forward_links_resolve_to_preview_and_export(self):
        self._choose()
        self._post("/inventory", [])
        self._post("/select", [("repo", "team/app")])
        status, _h, body = self._get("/candidates")
        self.assertEqual(status, 200)
        self.assertIn(b'href="/scope/preview"', body)
        version = self.runtime.session.version
        self._post("/confirm", [("version", str(version)),
                                ("confirm_ack", "on")])
        status, _h, body = self._get("/preview")
        self.assertEqual(status, 200)
        self.assertIn(b'href="/scope/export"', body)

    def test_harbor_auto_and_manual_identity_merges_with_lineage(self):
        self._choose()
        self._post("/inventory", [])
        self._post("/select", [("repo", "team/app")])
        self._post("/select", [("single", "team/app")])
        origin = self.runtime.registry_adapters()[0][2]
        candidate = self.runtime.session.candidates[
            (origin, "team/app")]
        self.assertEqual(candidate.source, "harbor-inventory+manual-single")
        self.assertEqual(candidate.completeness, "authoritative")
        status, _headers, body = self._get("/preview")
        self.assertEqual(status, 200)
        self.assertIn(b"<details open><summary>1 repositories</summary>",
                      body)
        self.assertIn(b"<li><code>team/app</code></li>", body)
        self.assertNotIn(b"application <code>", body)
        self.assertIn(b"View generated configuration diff", body)
        self.assertNotIn(b"source=harbor-inventory+manual-single", body)

    def test_harbor_partial_lineage_survives_preview_and_report(self):
        self._choose()
        self.harbor_state["artifact_status"] = 500
        status, _headers, _body = self._post("/inventory", [])
        self.assertEqual(status, 303)
        candidate = next(iter(self.runtime.session.candidates.values()))
        self.assertEqual(candidate.source, "harbor-inventory")
        self.assertEqual(candidate.completeness, "partial")
        self.assertEqual(candidate.error, "inventory_partial")
        status, _headers, body = self._get("/preview")
        self.assertEqual(status, 200)
        self.assertIn(b"3. Review and confirm", body)
        self.assertIn(b"<details open><summary>0 repositories</summary>",
                      body)
        self.assertIn(b"No repositories selected", body)
        self.assertIn(b"Back to selection", body)
        self.assertNotIn(b"name=\"confirm_ack\"", body)
        self.assertNotIn(b"Observed, not selected", body)
        self.assertIn(b"inventory_partial", body)
        self.assertNotIn(b"source=harbor-inventory", body)
        self.assertNotIn(b"completeness=partial", body)

    def test_inventory_empty_selection_confirms_nothing(self):
        # S0 empty-selection vector on the Harbor path: enumerated but
        # unchecked rows yield no candidates and a stable refusal.
        self._choose()
        self._post("/inventory", [])
        version = self.runtime.session.version
        status, _h, body = self._post(
            "/confirm", [("version", str(version)),
                         ("confirm_ack", "on")])
        self.assertEqual(status, 400)
        self.assertRefused(status, body, OPERATOR_INPUT_REJECTED)

    def test_refetch_preserves_selections(self):
        self._choose()
        self._post("/inventory", [])
        self._post("/select", [("repo", "team/app")])
        before = self.runtime.session.digest()
        self._post("/inventory", [])
        candidate = next(iter(self.runtime.session.candidates.values()))
        self.assertTrue(candidate.selected)
        self.assertIsNotNone(before)

    def test_inventory_401_records_notice_without_candidates(self):
        self._choose()
        self.harbor_state["status"] = 401
        before = self.runtime.session.version
        status, _h, _b = self._post("/inventory", [])
        self.assertEqual(status, 303)
        self.assertEqual(self.runtime.session.candidates, {})
        self.assertGreater(self.runtime.session.version, before)
        status, _h, body = self._get("/candidates")
        self.assertIn(b"inventory_unauthorized", body)

    def test_basic_credential_reaches_registry(self):
        self._spawn_harbor(
            doc_credential={"type": "basic_env",
                            "username_env": "CRL_H_U",
                            "password_env": "CRL_H_P"},
            resolver=DictSecretResolver(
                {"CRL_H_U": "synthetic-operator-user",
                 "CRL_H_P": "synthetic-operator-pass"}))
        self._choose()
        self._post("/inventory", [])
        self.assertTrue(self.harbor_state["seen_auth"])
        self.assertTrue(all(v.startswith("Basic ")
                            for v in self.harbor_state["seen_auth"]))
        self.assertEqual(len(self.runtime.session.tag_options), 1)
        self.assertEqual(len(self.runtime.session.candidates), 1)
        self.assertFalse(next(iter(self.runtime.session.candidates.values())).selected)

    def test_missing_registry_secret_is_deferred_to_selected_post(self):
        # Startup loads only public adapter metadata; the selected POST
        # performs the scoped secret assembly.
        runtime = build_runtime(
                doc=validate_and_build_config_v2(_base_doc(
                    targets=[],
                    harbor_origin="http://127.0.0.1:5199",
                    harbor_credential={
                        "type": "basic_env",
                        "username_env": "CRL_H_U",
                        "password_env": "CRL_H_P"})),
                base_raw=_base_doc(
                    targets=[],
                    harbor_origin="http://127.0.0.1:5199",
                    harbor_credential={
                        "type": "basic_env",
                        "username_env": "CRL_H_U",
                        "password_env": "CRL_H_P"}),
                resolver=DictSecretResolver({}),
                listen_host="127.0.0.1", port=0, data_dir="data")
        self.assertIsNotNone(runtime)


class OciManualFlowHttpTests(OperatorHttpCase):
    """S2/S3 slice: generic-OCI manual paths, named resolution, no-catalog.

    The OCI adapter serves manual paths only: single/bulk/file import,
    named tag-list refresh, tag→digest resolution with P2-C cross-checks,
    redrift/newly_resolved report lines, withdrawn display semantics,
    auto/manual equivalence golden, and canary desensitization.
    """

    def _spawn_oci(self, resolver=None):
        self.oci_registry = FakeOciRegistryHttp()
        self.addCleanup(self.oci_registry.close)
        body_a, media = _oci_manifest(docker=True, annotation="a")
        body_b, media = _oci_manifest(docker=True, annotation="b")
        self.oci_registry.put_repo(
            "team/app",
            {"stable": (body_a, media), "edge": (body_b, media)})
        self.oci_registry.put_repo("team/other", {"old": (body_a, media)})
        self._spawn(_base_doc(oci_origin=self.oci_registry.origin),
                    resolver=resolver)
        self._choose(adapter="oci.shop")

    def setUp(self):
        self._spawn_oci()

    def test_oci_catalog_enumeration_flat_and_source(self):
        status, _h, _b = self._post("/inventory", [])
        self.assertEqual(status, 303)
        candidates = self.runtime.session.candidates
        self.assertEqual(
            sorted(c.repository for c in candidates.values()),
            ["team/app", "team/other"])
        for candidate in candidates.values():
            self.assertEqual(candidate.source, "oci-catalog")
            self.assertEqual(candidate.completeness, "partial")
            self.assertFalse(candidate.selected)
            self.assertEqual(candidate.display, ())
        self.assertEqual(self.runtime.session.project_errors, {})
        self.assertTrue(any("_catalog" in p
                            for p in self.oci_registry.request_paths))
        status, _headers, body = self._get("/candidates")
        self.assertEqual(status, 200)
        self.assertNotIn(b"Project:", body)
        self.assertNotIn(b"0 projects", body)
        self.assertIn(b"Refetch inventory", body)
        self.assertIn(b"repositories=2", body)
        self.assertNotIn(b"inventory authoritative", body)
        status, _headers, preview = self._get("/preview")
        self.assertEqual(status, 200)
        self.assertIn(b"3. Review and confirm", preview)
        self.assertIn(b"<details open><summary>0 repositories</summary>",
                      preview)
        self.assertIn(b"No repositories selected", preview)
        self.assertIn(b"Back to selection", preview)
        self.assertNotIn(b"name=\"confirm_ack\"", preview)
        self.assertNotIn(b"Observed, not selected", preview)
        self.assertNotIn(b"source=oci-catalog", preview)
        self.assertNotIn(b"completeness=partial", preview)

    def test_oci_catalog_unavailable_is_partial_not_authoritative(self):
        self.oci_registry.catalog_status = 404
        status, _h, _b = self._post("/inventory", [])
        self.assertEqual(status, 303)
        self.assertEqual(self.runtime.session.candidates, {})
        status, _headers, body = self._get("/candidates")
        self.assertEqual(status, 200)
        self.assertIn(b"catalog_endpoint_unavailable", body)
        self.assertNotIn(b"inventory authoritative", body)

    def test_oci_enumeration_does_not_default_select_tags(self):
        self._post("/inventory", [])
        key = (self.oci_registry.origin, "team/app")
        self.assertIn(key, self.runtime.session.candidates)
        self.assertFalse(self.runtime.session.candidates[key].selected)
        before = self._digest()
        # The retired resolve action is an unknown route with zero change.
        status, _h, body = self._post("/resolve", [("resolve_now", "1")])
        self.assertEqual(status, 404)
        self.assertRefused(status, body, OPERATOR_INPUT_REJECTED)
        self.assertEqual(self._digest(), before)
        self.assertFalse(self.runtime.session.candidates[key].selected)

    def test_manual_import_no_catalog(self):
        self._post("/select", [("single", "team/app")])
        # Whole-batch refusal: an invalid line rejects the batch and the
        # selection is unchanged; a clean batch then adds the second repo.
        status, _h, body = self._post(
            "/select", [("bulk", "team/other\nbad..repo")])
        self.assertEqual(status, 400)
        self.assertRefused(status, body, OPERATOR_INPUT_REJECTED)
        self.assertEqual(
            sorted(c.repository
                   for c in self.runtime.session.candidates.values()),
            ["team/app"])
        status, _h, _b = self._post("/select", [("bulk", "team/other")])
        self.assertEqual(status, 303)
        self.assertEqual(
            sorted(c.repository
                   for c in self.runtime.session.candidates.values()),
            ["team/app", "team/other"])
        self.assertEqual(
            [p for p in self.oci_registry.request_paths if "_catalog" in p],
            [])

    def test_selection_never_calls_the_registry(self):
        # The confirm path is repository-level and never probes the registry
        # on the request thread: no tags/list and no catalog call happen when
        # a repository is selected, previewed and confirmed.
        self._post("/select", [("single", "team/app")])
        version = self.runtime.session.version
        status, _h, _b = self._post(
            "/confirm", [("version", str(version)), ("confirm_ack", "on")])
        self.assertEqual(status, 303)
        paths = self.oci_registry.request_paths
        self.assertFalse(any("tags/list" in p for p in paths))
        self.assertFalse(any("_catalog" in p for p in paths))
        self.assertFalse(any("manifests" in p for p in paths))

    def test_real_loopback_oci_timeout_maps_to_inventory_partial(self):
        self.oci_registry.manifest_sleep_seconds = 0.1
        adapter = self.runtime.doc.adapter_by_id["oci.shop"]
        resolver = OciNamedResolver(
            adapter=adapter,
            auth=OperatorScopedAuth(adapter_id="oci.shop"),
            timeout_seconds=0.01,
            max_response_bytes=1 << 20,
            max_attempts=1,
        )
        digest, error = resolver.resolve_tag("team/app", "stable")
        self.assertIsNone(digest)
        self.assertEqual(error, INVENTORY_PARTIAL)

    def test_withdrawn_candidate_display_only(self):
        self._post("/select", [("single", "team/app")])
        status, _h, body = self._get("/candidates")
        self.assertNotIn(b"Withdraw", body)
        self.assertNotIn(b'name="withdraw"', body)
        # Server-side handler is retained and still accepts the POST.
        self._post("/select", [("withdraw", "team/app")])
        status, _h, body = self._get("/candidates")
        self.assertEqual(status, 200)
        self.assertIn(b"withdrawn", body)
        self.assertNotIn(b'name="withdraw"', body)
        self.assertEqual(self.runtime.session.candidates, {})

    def test_auto_manual_equivalence_golden(self):
        # Auto (Harbor) path here is not available on the OCI adapter, so
        # the golden proves the reverse: two manual sources producing the
        # same identity yield ONE candidate whose source is merged.
        self._post("/select", [("single", "team/app")])
        self._post("/select", [("bulk", "team/app")])
        self.assertEqual(len(self.runtime.session.candidates), 1)
        candidate = next(iter(self.runtime.session.candidates.values()))
        self.assertEqual(candidate.source, "manual-batch+manual-single")

    def test_canary_repo_and_provider_text_never_escape_to_export(self):
        self._post("/select", [("single", "team/app")])
        version = self.runtime.session.version
        self._post("/confirm", [("version", str(version)),
                                ("confirm_ack", "on")])
        status, _headers, body = self._get("/export")
        self.assertEqual(status, 200)
        # The exported candidate is the follow target (repository only); no
        # secret/host text and no provider body enters the download.
        exported = json.loads(body.decode("utf-8"))
        target = next(t for t in exported["targets"]
                      if t["key"] == "oci:team--app")
        self.assertEqual(target["locator"]["tags"], [])
        self.assertEqual(target["locator"]["digests"], [])
        self.assertTrue(target["locator"]["follow_repository_tags"])
        for forbidden in (b"Traceback", b"Authorization", b"Bearer"):
            self.assertNotIn(forbidden, body)


class R1aFirstRunAndInventoryGuardTests(OperatorHttpCase):
    """R1a A-1/A-2 (S0-S2): fresh-session entry plus inventory token guard.

    The inventory walk is stubbed at the ``run_inventory`` boundary
    (call counting only, zero network): duplicate submissions under one
    token must perform zero additional walks with a deterministic redirect,
    and a failed walk must release the token with a stable refusal code.
    """

    def _stub_walk(self, behavior):
        import crl.scope_config_operator as opmod
        calls: list[int] = []

        def _fake(**kwargs):
            calls.append(1)
            return behavior(kwargs["session"], calls)

        previous = opmod.run_inventory
        opmod.run_inventory = _fake
        self.addCleanup(setattr, opmod, "run_inventory", previous)
        return calls

    def _ok_walk(self):
        return self._stub_walk(lambda session, calls: ["walk complete."])

    def test_fresh_session_candidates_renders_first_run_entry(self):
        self._choose()
        status, headers, body = self._get("/candidates")
        self.assertEqual(status, 200)
        self.assertSecurityHeaders(headers)
        # Zero-checkbox dead end is gone: Refetch path is present.
        self.assertIn(b"Refetch inventory", body)
        self.assertIn(b"action=\"/scope/inventory\"", body)
        self.assertIn(b"single request thread", body)
        self.assertIn(b"soft walk budget", body)
        self.assertIn(b"idempotency_token", body)

    def test_no_context_candidates_has_no_refetch(self):
        status, _h, body = self._get("/candidates")
        self.assertEqual(status, 200)
        self.assertNotIn(b"Refetch inventory", body)

    def test_start_page_continue_guidance_with_context(self):
        _s, _h, before = self._get("/")
        self.assertNotIn(b"Continue to candidates", before)
        self._choose()
        _s, _h, after = self._get("/")
        self.assertEqual(_s, 200)
        self.assertIn(b"Continue to candidates", after)
        self.assertIn(b"href=\"/scope/candidates\"", after)

    def test_candidates_fragment_guides_update_to_preview(self):
        self._choose()
        _s, _h, body = self._get("/candidates")
        self.assertIn(b"Refetch inventory", body)
        self.assertNotIn(b"href=\"/scope/preview\"", body)
        self._post("/select", [("single", "team/app")])
        self._post("/select", [("repo", "team/app")])
        _s, _h, body = self._get("/candidates")
        self.assertEqual(body.count(b"href=\"/scope/preview\""), 2)

    def test_inventory_duplicate_token_performs_zero_extra_walks(self):
        self._choose()
        calls = self._ok_walk()
        token = "idem-" + "2" * 16
        status, _h, _b = self._post(
            "/inventory", [("idempotency_token", token)])
        self.assertEqual(status, 303)
        self.assertEqual(len(calls), 1)
        mid = self._digest()
        status, headers, _b = self._post(
            "/inventory", [("idempotency_token", token)])
        # Deterministic post-dequeue response: redirect, zero new walks,
        # zero state change.
        self.assertEqual(status, 303)
        self.assertEqual(
            dict(headers).get("Location"), "/scope/candidates")
        self.assertEqual(len(calls), 1)
        self.assertEqual(self._digest(), mid)

    def test_inventory_failed_walk_releases_token_with_stable_code(self):
        from crl.adapters.capabilities import AdapterContractError
        self._choose()
        calls = self._stub_walk(
            lambda session, _calls: (_ for _ in ()).throw(
                AdapterContractError("synthetic_probe_failure")))
        token = "idem-" + "3" * 16
        before = self._digest()
        status, _h, body = self._post(
            "/inventory", [("idempotency_token", token)])
        self.assertEqual(status, 400)
        self.assertRefused(status, body, OPERATOR_INPUT_REJECTED)
        self.assertEqual(len(calls), 1)
        self.assertEqual(self._digest(), before)
        # Token released: the same value walks again instead of short
        # circuiting as a duplicate.
        status, _h, _b = self._post(
            "/inventory", [("idempotency_token", token)])
        self.assertEqual(status, 400)
        self.assertEqual(len(calls), 2)

    def test_inventory_without_token_still_walks_once(self):
        self._choose()
        calls = self._ok_walk()
        status, _h, _b = self._post("/inventory", [])
        self.assertEqual(status, 303)
        self.assertEqual(len(calls), 1)

    def _disable_wiring(self):
        import crl.scope_config_operator as opmod
        original = opmod.implementation_supports_repository_inventory
        opmod.implementation_supports_repository_inventory = lambda impl: False
        self.addCleanup(
            setattr, opmod, "implementation_supports_repository_inventory",
            original)

    def test_capability_missing_releases_claimed_token(self):
        self._disable_wiring()
        self._choose(adapter="oci.shop")
        token = "idem-" + "4" * 16
        before = self._digest()
        status, _h, body = self._post(
            "/inventory", [("idempotency_token", token)])
        self.assertEqual(status, 200)
        self.assertRefused(status, body, "inventory_capability_missing")
        self.assertEqual(self._digest(), before)
        # Retry with the same value is treated as first use (no walk
        # exists on this adapter, so the stable refusal repeats).
        status, _h, body = self._post(
            "/inventory", [("idempotency_token", token)])
        self.assertEqual(status, 200)
        self.assertRefused(status, body, "inventory_capability_missing")

    # -- r5 remediation vectors (F-H1/F-H2) --------------------------------

    def test_generic_fresh_candidates_offers_catalog_refetch(self):
        # F-H1 (r4 supersede): generic OCI now has a catalog enumeration
        # entry; a fresh session renders the Refetch path and GET stays
        # read-only (zero network, zero mutation).
        self._choose(adapter="oci.shop")
        before = self._digest()
        status, headers, body = self._get("/candidates")
        self.assertEqual(status, 200)
        self.assertSecurityHeaders(headers)
        self.assertIn(b"Refetch inventory", body)
        self.assertIn(b"action=\"/scope/inventory\"", body)
        self.assertNotIn(b"Harbor inventory", body)
        self.assertNotIn(b"Project:", body)
        self.assertEqual(self._digest(), before)

    def test_unwired_inventory_runs_zero_walks_with_token(self):
        # F-H1/F-H2: capability-missing refusal performs zero walks and
        # holds no token, so the same-value retry repeats the refusal.
        self._disable_wiring()
        self._choose(adapter="oci.shop")
        calls = self._ok_walk()
        token = "idem-" + "5" * 16
        before = self._digest()
        status, _h, body = self._post(
            "/inventory", [("idempotency_token", token)])
        self.assertEqual(status, 200)
        self.assertRefused(status, body, "inventory_capability_missing")
        self.assertEqual(calls, [])
        self.assertEqual(self._digest(), before)
        status, _h, body = self._post(
            "/inventory", [("idempotency_token", token)])
        self.assertEqual(status, 200)
        self.assertRefused(status, body, "inventory_capability_missing")
        self.assertEqual(calls, [])

    def test_missing_credential_same_token_retries_same_failure(self):
        # F-H2: scoped-auth OperatorError releases the token; the retry
        # re-executes assembly (counted) and returns the same stable 400.
        from crl.config_v2_assembly import DictSecretResolver as _Dict

        class _Counting(_Dict):
            def __init__(self):
                super().__init__({})
                self.calls: list[str] = []

            def resolve(self, selector):
                self.calls.append(selector)
                return super().resolve(selector)

        resolver = _Counting()
        self._spawn(_base_doc(harbor_credential={
            "type": "basic_env", "username_env": "CRL_R5_U",
            "password_env": "CRL_R5_P"}), resolver=resolver)
        self._choose()
        token = "idem-" + "6" * 16
        before = self._digest()
        status, _h, first = self._post(
            "/inventory", [("idempotency_token", token)])
        self.assertEqual(status, 400)
        self.assertRefused(status, first, OPERATOR_INPUT_REJECTED)
        self.assertEqual(self._digest(), before)
        status, _h, second = self._post(
            "/inventory", [("idempotency_token", token)])
        self.assertEqual(status, 400)
        self.assertRefused(status, second, OPERATOR_INPUT_REJECTED)
        self.assertEqual(first, second)
        # Assembly re-ran for both attempts (no 303 short-circuit).
        self.assertGreaterEqual(len(resolver.calls), 2)
        self.assertEqual(self._digest(), before)

    def test_unexpected_exception_same_token_retries_same_failure(self):
        # F-H2: an unexpected walk Exception releases the token; the
        # retry re-invokes the walk and returns the same stable 500.
        self._choose()
        calls = self._stub_walk(
            lambda session, _calls: (_ for _ in ()).throw(
                RuntimeError("synthetic")))
        token = "idem-" + "7" * 16
        before = self._digest()
        status, _h, first = self._post(
            "/inventory", [("idempotency_token", token)])
        self.assertEqual(status, 500)
        self.assertRefused(status, first, OPERATOR_INPUT_REJECTED)
        self.assertEqual(len(calls), 1)
        self.assertEqual(self._digest(), before)
        status, _h, second = self._post(
            "/inventory", [("idempotency_token", token)])
        self.assertEqual(status, 500)
        self.assertRefused(status, second, OPERATOR_INPUT_REJECTED)
        self.assertEqual(first, second)
        self.assertEqual(len(calls), 2)
        self.assertEqual(self._digest(), before)


# ---------------------------------------------------------------------------
# Merged 8090 console: mounted /scope surface, single read, read deadline,
# 8081 retirement and the navigation entry.
# ---------------------------------------------------------------------------

FROZEN_SCOPE_GET_ROUTES = frozenset({
    "/", "/candidates", "/preview", "/diff", "/export", "/status",
})
FROZEN_SCOPE_POST_ROUTES = frozenset({
    "/inventory", "/select", "/confirm", "/clear",
})


def reconcile_scope_route_table(
    get_routes, post_routes,
) -> None:
    """Mechanical route-table reconciliation (fails on any removal/rename)."""
    if frozenset(get_routes) != FROZEN_SCOPE_GET_ROUTES:
        raise AssertionError(
            f"scope GET routes drifted: "
            f"{sorted(frozenset(get_routes) ^ FROZEN_SCOPE_GET_ROUTES)}")
    if frozenset(post_routes) != FROZEN_SCOPE_POST_ROUTES:
        raise AssertionError(
            f"scope POST routes drifted: "
            f"{sorted(frozenset(post_routes) ^ FROZEN_SCOPE_POST_ROUTES)}")


class _MountedScopeHarness(unittest.TestCase):
    """Shared live 8090 harness: API plus mounted /scope console."""

    def setUp(self):
        from tests.test_api import TestConfig
        from crl.api import _load_static_files, create_server

        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        conn = connect(os.path.join(self._tmp.name, "crl.db"))
        migrate(conn)
        conn.close()
        self.cfg = TestConfig(self._tmp.name)
        self.raw = _base_doc()
        self.raw["runtime"] = {
            **dict(self.raw.get("runtime", {})),
            "data_dir": self._tmp.name,
        }
        self.doc = validate_and_build_config_v2(self.raw)
        self.runtime = build_runtime(
            doc=self.doc, base_raw=self.raw,
            resolver=DictSecretResolver({}),
            listen_host="127.0.0.1", port=0, data_dir=self._tmp.name)
        _load_static_files()
        self.server = create_server(
            self.cfg, self.cfg.db_path, scope_runtime=self.runtime)
        self.runtime.port = self.server.server_address[1]
        self._thread = threading.Thread(
            target=self.server.serve_forever,
            kwargs={"poll_interval": 0.02}, daemon=True)
        self._thread.start()
        self.addCleanup(self._thread.join, 5)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.host = "127.0.0.1"
        self.port = self.runtime.port
        self.origin = f"http://127.0.0.1:{self.port}"

    def _req(self, method, path, *, body=b"", headers=None):
        conn = http.client.HTTPConnection(self.host, self.port, timeout=10)
        self.addCleanup(conn.close)
        conn.request(method, path, body=body, headers=headers or {})
        response = conn.getresponse()
        data = response.read()
        return response.status, dict(response.getheaders()), data

    def _host_headers(self):
        return {"Host": f"127.0.0.1:{self.port}"}

    def _row_counts(self):
        conn = connect(self.cfg.db_path)
        try:
            ops = conn.execute(
                "SELECT COUNT(*) AS n FROM operations").fetchone()["n"]
            scope = conn.execute(
                "SELECT COUNT(*) AS n FROM scope_repositories").fetchone()["n"]
        finally:
            conn.close()
        return ops, scope

    # -- route/method matrix + reconciliation ------------------------------


class MountedScopeConsoleTests(_MountedScopeHarness):
    """The console mounted beside the API on one 8090 listener."""

    def test_route_matrix_and_api_surface_unchanged(self):
        for path in FROZEN_SCOPE_GET_ROUTES:
            status, headers, _b = self._req(
                "GET", f"/scope{path}" if path != "/" else "/scope",
                headers=self._host_headers())
            self.assertNotIn(status, (404, 405), path)
            lowered = {k.lower(): v for k, v in headers.items()}
            self.assertEqual(lowered.get("x-frame-options"), "DENY")
            self.assertIn("default-src 'none'",
                          lowered.get("content-security-policy", ""))
        for path in ("/scope", "/scope/candidates", "/scope/preview",
                     "/scope/diff", "/scope/export", "/scope/status"):
            self.assertEqual(
                self._req("HEAD", path, headers=self._host_headers())[0], 405)
            self.assertEqual(
                self._req("GET", path + "?query=1",
                          headers=self._host_headers())[0], 405)
        for path in FROZEN_SCOPE_POST_ROUTES:
            self.assertEqual(
                self._req("GET", f"/scope{path}",
                          headers=self._host_headers())[0], 405)
            self.assertNotIn(
                self._req("POST", f"/scope{path}", headers=self._host_headers())[0],
                (404, 405))
            for method in ("PUT", "PATCH", "DELETE", "OPTIONS"):
                self.assertEqual(
                    self._req(method, f"/scope{path}",
                              headers=self._host_headers())[0], 405)
        for method in ("GET", "POST"):
            self.assertEqual(
                self._req(method, "/scope/unknown",
                          headers=self._host_headers())[0], 404)
        for method in ("PUT", "PATCH", "DELETE", "OPTIONS"):
            self.assertEqual(
                self._req(method, "/scope/unknown",
                          headers=self._host_headers())[0], 405)
        self.assertEqual(
            self._req("GET", "/scope", headers=self._host_headers())[0], 200)
        self.assertEqual(
            self._req("GET", "/scope/", headers=self._host_headers())[0], 200)
        # /api/v1/* projections keep their own route/method semantics.
        self.assertEqual(self._req("GET", "/api/v1/healthz")[0], 200)
        self.assertEqual(self._req("POST", "/api/v1/healthz")[0], 405)
        self.assertEqual(self._req("GET", "/api/v1/nonexistent")[0], 404)

    def test_route_table_reconciles_and_removal_control_fails(self):
        reconcile_scope_route_table(GET_ROUTES, POST_ROUTES)
        for mutated_get, mutated_post in (
            (GET_ROUTES - {"/status"}, POST_ROUTES),
            (GET_ROUTES, POST_ROUTES - {"/confirm"}),
            (GET_ROUTES | {"/ghost"}, POST_ROUTES),
        ):
            with self.assertRaises(AssertionError):
                reconcile_scope_route_table(mutated_get, mutated_post)

    def test_scope_pages_emit_prefixed_links_and_never_reach_api(self):
        status, _h, body = self._req(
            "GET", "/scope", headers=self._host_headers())
        self.assertEqual(status, 200)
        self.assertIn(b'action="/scope/select"', body)
        self.assertNotIn(b'action="/select"', body)
        import crl.scope_config_operator as opmod
        with open(opmod.__file__, encoding="utf-8") as handle:
            source = handle.read()
        self.assertNotIn("_ops_check_admin_token", source)
        self.assertNotIn("/api/v1/", source)

    # -- protocol + read deadline ------------------------------------------

    def test_protocol_http_1_0_and_connection_closed_after_response(self):
        from crl.api import _Handler
        self.assertEqual(_Handler.protocol_version, "HTTP/1.0")
        sock = socket.create_connection((self.host, self.port), timeout=5)
        self.addCleanup(sock.close)
        sock.settimeout(5)
        request = (
            f"GET /api/v1/healthz HTTP/1.1\r\nHost: {self.host}:{self.port}\r\n"
            f"Connection: keep-alive\r\n\r\n".encode())
        sock.sendall(request)
        data = b""
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
        self.assertTrue(data.startswith(b"HTTP/1.0 "), data[:20])

    def test_read_deadline_constant_frozen(self):
        self.assertEqual(SCOPE_REQUEST_READ_DEADLINE_SECONDS, 10)
        self.assertTrue(
            10 <= SCOPE_REQUEST_READ_DEADLINE_SECONDS <= 30)

    def test_idle_and_trickle_connections_closed_within_deadline(self):
        deadline = SCOPE_REQUEST_READ_DEADLINE_SECONDS

        idle = socket.create_connection((self.host, self.port),
                                        timeout=deadline + 5)
        self.addCleanup(idle.close)
        idle.settimeout(deadline + 5)
        started = time.monotonic()
        self.assertEqual(idle.recv(1), b"")
        idle_elapsed = time.monotonic() - started
        self.assertGreaterEqual(idle_elapsed, deadline - 1.0)
        self.assertLessEqual(idle_elapsed, deadline + 3.0)

        trickle = socket.create_connection((self.host, self.port),
                                           timeout=deadline + 5)
        self.addCleanup(trickle.close)
        trickle.settimeout(deadline + 5)
        started = time.monotonic()
        sent = 0
        closed = False
        try:
            while sent < deadline + 5:
                trickle.sendall(b"G")
                sent += 1
                time.sleep(1.0)
                if time.monotonic() - started > deadline + 3.0:
                    break
        except OSError:
            closed = True
        trickle_elapsed = time.monotonic() - started
        if not closed:
            try:
                closed = trickle.recv(1) == b""
            except OSError:
                closed = True
        self.assertTrue(closed, "trickle connection was not closed")
        self.assertLessEqual(trickle_elapsed, deadline + 4.0)
        self.assertLess(sent, deadline + 5)
        # A later normal request is served.
        self.assertEqual(self._req("GET", "/api/v1/healthz")[0], 200)


class ScopeConfigOnceTests(unittest.TestCase):
    """SCOPE-CE-CONFIG-ONCE: the console uses the startup raw document."""

    def test_console_uses_startup_raw_document_after_file_replacement(self):
        from crl.config import load_startup_config
        from crl.api import _load_static_files, create_server
        from tests.test_api import TestConfig

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = os.path.join(tmp.name, "config.json")
        raw_a = _base_doc()
        raw_a["runtime"] = {
            **dict(raw_a.get("runtime", {})), "data_dir": tmp.name}
        with open(path, "w", encoding="utf-8") as handle:
            _jsonmod.dump(raw_a, handle)
        doc_a, _sha, raw_loaded = load_startup_config(path)
        runtime = build_runtime(
            doc=doc_a, base_raw=raw_loaded,
            resolver=DictSecretResolver({}),
            listen_host="127.0.0.1", port=0, data_dir=tmp.name)

        raw_b = _base_doc()
        raw_b["runtime"] = {
            **dict(raw_b.get("runtime", {})), "data_dir": tmp.name}
        for adapter in raw_b["adapters"]:
            adapter["id"] = adapter["id"] + ".changed"
        for application in raw_b["applications"]:
            application["slug"] = "changed"
        with open(path, "w", encoding="utf-8") as handle:
            _jsonmod.dump(raw_b, handle)

        conn = connect(os.path.join(tmp.name, "crl.db"))
        migrate(conn)
        conn.close()
        cfg = TestConfig(tmp.name)
        _load_static_files()
        server = create_server(cfg, cfg.db_path, scope_runtime=runtime)
        runtime.port = server.server_address[1]
        thread = threading.Thread(
            target=server.serve_forever,
            kwargs={"poll_interval": 0.02}, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        host = {"Host": f"127.0.0.1:{runtime.port}"}

        def get(path):
            conn_ = http.client.HTTPConnection(
                "127.0.0.1", runtime.port, timeout=10)
            self.addCleanup(conn_.close)
            conn_.request("GET", path, headers=host)
            response = conn_.getresponse()
            data = response.read()
            return response.status, data

        status, body = get("/scope")
        self.assertEqual(status, 200)
        self.assertIn(b"harbor.obs (", body)
        self.assertNotIn(b"changed", body)
        # The console holds the same raw object the startup loader produced.
        self.assertIs(runtime.base_raw, raw_loaded)
        self.assertEqual(get("/scope/preview")[0], 200)
        self.assertEqual(get("/scope/diff")[0], 200)


class ScopeOriginZeroSideEffectTests(_MountedScopeHarness):
    """SCOPE-CE-ORIGIN: /scope gates fail closed with zero Operations."""

    def test_origin_csrf_host_gates_fail_closed_and_succeed_when_open(self):
        csrf = self.runtime.session.csrf_token
        urlencoded = "application/x-www-form-urlencoded"
        ops_before, scope_before = self._row_counts()
        # Wrong Origin -> refused before body/CSRF, zero Operation.
        status, _h, body = self._req(
            "POST", "/scope/select",
            body=f"csrf_token={csrf}&adapter_id=harbor.obs"
                 .encode(),
            headers={**self._host_headers(), "Origin": "http://evil",
                     "Content-Type": urlencoded})
        self.assertEqual(status, 403)
        self.assertIn(OPERATOR_ORIGIN_REJECTED.encode(), body)
        # Missing CSRF with correct Origin -> refused (shape gate), zero
        # Operation; a present-but-wrong CSRF value reaches the constant-time
        # compare and is refused there.
        status, _h, body = self._req(
            "POST", "/scope/select", body=b"adapter_id=harbor.obs",
            headers={**self._host_headers(), "Origin": self.origin,
                     "Content-Type": urlencoded})
        self.assertIn(status, (400, 403))
        status, _h, body = self._req(
            "POST", "/scope/select",
            body=b"csrf_token=wrong&adapter_id=harbor.obs",
            headers={**self._host_headers(), "Origin": self.origin,
                     "Content-Type": urlencoded})
        self.assertEqual(status, 403)
        self.assertIn(OPERATOR_CSRF_REJECTED.encode(), body)
        # Wrong Host -> refused.
        status, _h, body = self._req(
            "POST", "/scope/select",
            body=f"csrf_token={csrf}&adapter_id=harbor.obs"
                 .encode(),
            headers={"Host": "example.com", "Origin": self.origin,
                     "Content-Type": urlencoded})
        self.assertEqual(status, 403)
        self.assertEqual(self._row_counts(), (ops_before, scope_before))
        # Gates open: the same mutation succeeds.
        status, headers, _b = self._req(
            "POST", "/scope/select",
            body=f"csrf_token={csrf}&adapter_id=harbor.obs"
                 .encode(),
            headers={**self._host_headers(), "Origin": self.origin,
                     "Content-Type": urlencoded})
        self.assertEqual(status, 303)


class ScopeWriteThreadTests(_MountedScopeHarness):
    """SCOPE-CE-WRITE-THREAD: the request thread never writes scope rows."""

    def test_confirm_enqueues_operation_without_scope_write(self):
        csrf = self.runtime.session.csrf_token
        urlencoded = "application/x-www-form-urlencoded"

        def post(path, body):
            return self._req(
                "POST", path, body=body.encode(),
                headers={**self._host_headers(), "Origin": self.origin,
                         "Content-Type": urlencoded})

        self.assertEqual(post(
            "/scope/select",
            f"csrf_token={csrf}&adapter_id=harbor.obs")[0], 303)
        self.assertEqual(post(
            "/scope/select", f"csrf_token={csrf}&single=team/app")[0], 303)
        ops_before, scope_before = self._row_counts()
        self.assertEqual(scope_before, 0)
        version = self.runtime.session.version
        self.assertEqual(post(
            "/scope/confirm",
            f"csrf_token={csrf}&version={version}&confirm_ack=on")[0], 303)
        ops_after, scope_after = self._row_counts()
        self.assertEqual(ops_after, ops_before + 1)
        self.assertEqual(scope_after, 0)


class RetiredStandaloneEntrypointTests(unittest.TestCase):
    """SCOPE-CE-RETIRE: the retired entrypoint never binds a socket."""

    def test_retired_entrypoint_does_not_bind(self):
        original = socket.socket.bind
        binds: list = []

        def _record(sock_self, *args, **kwargs):
            binds.append(args)
            return original(sock_self, *args, **kwargs)

        socket.socket.bind = _record
        try:
            code = scope_operator_main([])
        finally:
            socket.socket.bind = original
        self.assertNotEqual(code, 0)
        self.assertEqual(binds, [])

    def test_retirement_notice_is_stable_and_points_at_scope(self):
        import contextlib
        import io as _io
        err = _io.StringIO()
        with contextlib.redirect_stderr(err):
            code = scope_operator_main([])
        self.assertNotEqual(code, 0)
        self.assertEqual(err.getvalue().strip(), SCOPE_CONSOLE_MERGED_MESSAGE)
        self.assertIn("/scope", err.getvalue())
        self.assertNotIn("listening", err.getvalue())


class NavigationEntryTests(unittest.TestCase):
    """The SPA nav gains a sibling /scope entry with full-page jump semantics."""

    _STATIC = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "crl", "static")

    def test_index_has_sibling_scope_entry(self):
        with open(os.path.join(self._STATIC, "index.html"),
                  encoding="utf-8") as handle:
            html = handle.read()
        self.assertIn('href="/scope"', html)
        self.assertIn('class="nav-scope"', html)

    def test_app_js_does_not_spa_wire_the_scope_entry(self):
        for name in os.listdir(self._STATIC):
            if name.endswith(".js"):
                with open(os.path.join(self._STATIC, name), encoding="utf-8") as handle:
                    self.assertNotIn("nav-scope", handle.read(), name)


if __name__ == "__main__":
    unittest.main()
