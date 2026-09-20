"""Upstream proxy alignment — realm token requests follow environment proxies.

The bounded ``OciTransport`` content requests have always followed the standard
environment proxy variables through urllib's default ``ProxyHandler``.  The
token-realm request used a private opener that explicitly installed
``ProxyHandler({})`` (no environment proxy).  These tests prove the two paths
are now aligned:

- a loopback fake HTTP proxy observes the token-realm request when
  ``HTTP_PROXY`` points at it;
- a direct assertion on the realm opener's handler chain confirms the default
  environment proxy handler is populated (and no empty ``ProxyHandler``);
- with no proxy configured the realm request fails closed rather than silently
  succeeding;
- the old no-proxy opener shape is rebuilt locally and shown NOT to reach the
  proxy (negative control — the positive test is falsifiable);
- the removed factory is gone from the module.

No external network is used: every server binds 127.0.0.1 on an ephemeral port.
"""

from __future__ import annotations

import json
import os
import threading
import unittest
import unittest.mock
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from crl.adapters.oci_realm_contract import TokenRealmEntry
from crl.oci_transport import (
    OciTransport,
    OciTransportError,
    _build_no_redirect_opener,
)

_ENV_KEYS = ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy",
             "NO_PROXY", "no_proxy")

_CHALLENGE = (
    'Bearer realm="http://realm.invalid/token", '
    'service="registry.test", scope="repository:team/app:pull"'
)


def _env(**values):
    patcher = unittest.mock.patch.dict(os.environ, values, clear=False)
    patcher.start()
    for key in _ENV_KEYS:
        if key not in values:
            os.environ.pop(key, None)
    return patcher


class _FakeProxy:
    """A minimal loopback HTTP proxy that logs absolute-form request targets."""

    def __init__(self) -> None:
        self.requests: list[str] = []
        self.lock = threading.Lock()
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
            target=lambda: self._server.serve_forever(poll_interval=0.02),
            daemon=True)
        self._thread.start()

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()

    def _handle(self, handler: BaseHTTPRequestHandler) -> None:
        with self.lock:
            self.requests.append(handler.path)
        if "/token" in handler.path:
            payload = json.dumps({"token": "loopback-bearer"}).encode()
            handler.send_response(200)
            handler.send_header("Content-Type", "application/json")
            handler.send_header("Content-Length", str(len(payload)))
            handler.end_headers()
            handler.wfile.write(payload)
            return
        handler.send_response(502)
        handler.send_header("Content-Length", "0")
        handler.end_headers()


def _realm_transport() -> OciTransport:
    """A transport whose token realm is a non-routable host (proxy-only)."""
    realm = TokenRealmEntry(
        realm_url="http://realm.invalid/token",
        service="registry.test",
        username=None,
        password=None,
    )
    return OciTransport(
        registry_base_url="http://registry.test",
        registry_origin="http://registry.test",
        repository="team/app",
        timeout_seconds=5,
        token_realm_entries=(realm,),
    )


def _old_no_proxy_opener():
    """The pre-alignment realm opener shape (empty ProxyHandler + no redirects)."""

    class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            try:
                fp.close()
            except Exception:
                pass
            raise urllib.error.URLError("redirect was rejected")

    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        NoRedirectHandler(),
        urllib.request.HTTPHandler(),
        urllib.request.HTTPSHandler(),
    )


class RealmProxyAlignmentTests(unittest.TestCase):
    def test_realm_opener_uses_generated_environment_proxy_handler(self):
        """The realm opener must consult the environment proxy map.

        urllib's ``build_opener`` injects the default ``ProxyHandler()``; with
        proxy variables set its ``proxies`` mapping must contain the
        environment values.  The old implementation pinned ``ProxyHandler({})``,
        whose ``proxies`` is an empty dict and never consults the environment.
        ``getproxies`` is patched to the environment-only resolver so a host
        system proxy configuration cannot mask the assertion.
        """
        patcher = _env(HTTP_PROXY="http://127.0.0.1:18080")
        try:
            with unittest.mock.patch.object(
                    urllib.request, "getproxies",
                    urllib.request.getproxies_environment):
                opener = _build_no_redirect_opener()
        finally:
            patcher.stop()
        proxy_handlers = [
            handler for handler in opener.handlers
            if isinstance(handler, urllib.request.ProxyHandler)
        ]
        self.assertEqual(len(proxy_handlers), 1)
        self.assertTrue(proxy_handlers[0].proxies,
                        "the realm opener must not pin an empty ProxyHandler")
        self.assertEqual(proxy_handlers[0].proxies.get("http"),
                         "http://127.0.0.1:18080")

    def test_realm_request_visible_to_loopback_proxy(self):
        """A realm exchange reaches the request through the configured proxy."""
        proxy = _FakeProxy()
        self.addCleanup(proxy.close)
        patcher = _env(HTTP_PROXY=proxy.origin)
        try:
            transport = _realm_transport()
            token = transport._handle_401_challenge_strict(
                {"WWW-Authenticate": _CHALLENGE})
        finally:
            patcher.stop()
        self.assertEqual(token, "loopback-bearer")
        self.assertTrue(proxy.requests,
                        "the token request was not observed by the proxy")
        self.assertTrue(any("realm.invalid" in path for path in proxy.requests),
                        f"unexpected proxy targets: {proxy.requests}")

    def test_control_old_no_proxy_opener_does_not_reach_proxy(self):
        """Negative control: the removed no-proxy opener never hits the proxy."""
        proxy = _FakeProxy()
        self.addCleanup(proxy.close)
        patcher = _env(HTTP_PROXY=proxy.origin)
        try:
            transport = _realm_transport()
            with unittest.mock.patch(
                    "crl.oci_transport._build_no_redirect_opener",
                    _old_no_proxy_opener):
                with self.assertRaises(OciTransportError):
                    transport._handle_401_challenge_strict(
                        {"WWW-Authenticate": _CHALLENGE})
        finally:
            patcher.stop()
        self.assertEqual(
            proxy.requests, [],
            "the no-proxy opener must not consult the environment proxy")

    def test_realm_request_fails_closed_without_proxy(self):
        """With no proxy configured the non-routable realm cannot be reached."""
        patcher = _env()
        try:
            transport = _realm_transport()
            with self.assertRaises(OciTransportError):
                transport._handle_401_challenge_strict(
                    {"WWW-Authenticate": _CHALLENGE})
        finally:
            patcher.stop()

    def test_no_proxy_opener_factory_is_removed(self):
        import crl.oci_transport as transport_module

        self.assertFalse(
            hasattr(transport_module, "_build_no_redirect_no_proxy_opener"),
            "the no-proxy opener factory must be removed")


if __name__ == "__main__":
    unittest.main()
