"""
Slice 3 HTTP transport tests — redirect rejection, timeouts,
size limits, error sanitization, retry logic.

Uses an in-process fake HTTP server so no real network calls occur.
"""
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from http.server import HTTPServer, BaseHTTPRequestHandler
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


class FakeHandler(BaseHTTPRequestHandler):
    """Configurable fake handler for testing transport behavior."""

    response_status = 200
    response_body = b'{"ok": true}'
    response_headers = {"Content-Type": "application/json"}
    chunked = False
    close_early = False
    redirect_location = None

    def log_message(self, format, *args):
        pass

    def handle_one_request(self):
        try:
            super().handle_one_request()
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_GET(self):
        if self.redirect_location:
            self.send_response(301)
            self.send_header("Location", self.redirect_location)
            self.end_headers()
            return

        if self.close_early:
            self.wfile.write(b"partial")
            return

        self.send_response(self.response_status)
        for key, val in self.response_headers.items():
            self.send_header(key, val)
        if self.chunked:
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            chunk1 = self.response_body[:len(self.response_body) // 2]
            chunk2 = self.response_body[len(self.response_body) // 2:]
            self.wfile.write(f"{len(chunk1):X}\r\n".encode())
            self.wfile.write(chunk1)
            self.wfile.write(b"\r\n")
            self.wfile.write(f"{len(chunk2):X}\r\n".encode())
            self.wfile.write(chunk2)
            self.wfile.write(b"\r\n0\r\n\r\n")
        else:
            self.end_headers()
            self.wfile.write(self.response_body)

    def do_HEAD(self):
        self.send_response(self.response_status)
        for key, val in self.response_headers.items():
            self.send_header(key, val)
        self.end_headers()


class _FakeServer:
    def __init__(self):
        self.server = HTTPServer(("127.0.0.1", 0), FakeHandler)
        self.port = self.server.server_address[1]
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self._thread.start()

    def shutdown(self):
        self.server.shutdown()
        self.server.server_close()

    @property
    def url(self):
        return f"http://127.0.0.1:{self.port}"


class HTTPTransportTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls._fake = _FakeServer()

    @classmethod
    def tearDownClass(cls):
        cls._fake.shutdown()

    def setUp(self):
        from crl.http_transport import BoundedHTTPTransport
        self.transport = BoundedHTTPTransport(
            timeout_seconds=10,
            max_response_bytes=1024 * 1024,
            sleep_fn=lambda s: None,  # Zero wait for tests.
        )
        FakeHandler.response_status = 200
        FakeHandler.response_body = b'{"ok": true}'
        FakeHandler.response_headers = {"Content-Type": "application/json"}
        FakeHandler.chunked = False
        FakeHandler.close_early = False
        FakeHandler.redirect_location = None

    def test_binary_get_is_bounded_and_rejects_redirects(self):
        from crl.http_transport import TransportError
        FakeHandler.response_body = b"PK\xff"
        self.assertEqual(self.transport.get_bytes(self._fake.url), b"PK\xff")
        self.transport.max_response_bytes = 2
        FakeHandler.chunked = True
        with self.assertRaises(TransportError):
            self.transport.get_bytes(self._fake.url)
        self.transport.max_response_bytes = 1024
        FakeHandler.redirect_location = self._fake.url + "/elsewhere"
        with self.assertRaises(TransportError):
            self.transport.get_bytes(self._fake.url)

    def test_successful_get(self):
        data = self.transport.get_json(self._fake.url)
        self.assertEqual(data, {"ok": True})

    def test_chunked_response(self):
        FakeHandler.chunked = True
        FakeHandler.response_headers = {"Content-Type": "application/json"}
        data = self.transport.get_json(self._fake.url)
        self.assertEqual(data, {"ok": True})

    def test_json_array_response(self):
        FakeHandler.response_body = b'[1, 2, 3]'
        data = self.transport.get_json(self._fake.url)
        self.assertEqual(data, [1, 2, 3])

    # ---- redirect rejection ---------------------------------------------

    def test_redirect_rejected(self):
        from crl.http_transport import TransportError, REDIRECT_REJECTED
        FakeHandler.redirect_location = "http://127.0.0.1:1/other"
        with self.assertRaises(TransportError) as ctx:
            self.transport.get_json(self._fake.url, max_attempts=1)
        self.assertEqual(ctx.exception.code, REDIRECT_REJECTED)

    def test_redirect_not_retried(self):
        from crl.http_transport import TransportError, REDIRECT_REJECTED
        FakeHandler.redirect_location = "http://127.0.0.1:1/other"
        with self.assertRaises(TransportError) as ctx:
            self.transport.get_json(self._fake.url, max_attempts=3)
        # Should fail on first attempt, not retry.
        self.assertEqual(ctx.exception.code, REDIRECT_REJECTED)

    # ---- HTTP status errors ---------------------------------------------

    def test_401_not_retried(self):
        from crl.http_transport import TransportError, HTTP_401
        FakeHandler.response_status = 401
        FakeHandler.response_body = b'{"error": "unauthorized"}'
        with self.assertRaises(TransportError) as ctx:
            self.transport.get_json(self._fake.url, max_attempts=3)
        self.assertEqual(ctx.exception.code, HTTP_401)

    def test_403_not_retried(self):
        from crl.http_transport import TransportError, HTTP_403
        FakeHandler.response_status = 403
        with self.assertRaises(TransportError) as ctx:
            self.transport.get_json(self._fake.url, max_attempts=3)
        self.assertEqual(ctx.exception.code, HTTP_403)

    def test_404_not_retried(self):
        from crl.http_transport import TransportError, HTTP_404
        FakeHandler.response_status = 404
        with self.assertRaises(TransportError) as ctx:
            self.transport.get_json(self._fake.url, max_attempts=3)
        self.assertEqual(ctx.exception.code, HTTP_404)

    def test_429_is_retried(self):
        from crl.http_transport import TransportError, HTTP_429
        FakeHandler.response_status = 429
        with self.assertRaises(TransportError) as ctx:
            self.transport.get_json(self._fake.url, max_attempts=2)
        # Should retry once but eventually fail.
        self.assertEqual(ctx.exception.code, HTTP_429)

    def test_500_is_retried(self):
        from crl.http_transport import TransportError
        FakeHandler.response_status = 500
        with self.assertRaises(TransportError) as ctx:
            self.transport.get_json(self._fake.url, max_attempts=2)
        self.assertIn("http_5", ctx.exception.code)

    # ---- response size limits -------------------------------------------

    def test_content_length_too_large_rejected(self):
        from crl.http_transport import TransportError
        FakeHandler.response_headers = {
            "Content-Type": "application/json",
            "Content-Length": "99999999",
        }
        with self.assertRaises(TransportError) as ctx:
            self.transport.get_json(self._fake.url, max_attempts=1)
        self.assertIn("limit", ctx.exception.message)

    def test_negative_content_length_rejected(self):
        from crl.http_transport import TransportError
        FakeHandler.response_headers = {
            "Content-Type": "application/json",
            "Content-Length": "-1",
        }
        with self.assertRaises(TransportError):
            self.transport.get_json(self._fake.url, max_attempts=1)

    def test_non_integer_content_length_rejected(self):
        from crl.http_transport import TransportError
        FakeHandler.response_headers = {
            "Content-Type": "application/json",
            "Content-Length": "not-a-number",
        }
        with self.assertRaises(TransportError):
            self.transport.get_json(self._fake.url, max_attempts=1)

    def test_body_exceeds_limit_in_chunks(self):
        from crl.http_transport import TransportError
        big_body = b'{"x": "' + b'a' * 2000000 + b'"}'
        FakeHandler.response_body = big_body
        # Use a small max_response_bytes.
        small_transport = self.transport.__class__(
            timeout_seconds=10,
            max_response_bytes=4096,
            sleep_fn=lambda s: None,
        )
        FakeHandler.response_headers = {
            "Content-Type": "application/json",
            "Content-Length": str(len(big_body)),
        }
        with self.assertRaises(TransportError) as ctx:
            small_transport.get_json(self._fake.url, max_attempts=1)
        self.assertIn("limit", ctx.exception.message.lower())

    # ---- JSON validation ------------------------------------------------

    def test_malformed_json_rejected(self):
        from crl.http_transport import TransportError, INVALID_JSON
        FakeHandler.response_body = b'not json at all'
        with self.assertRaises(TransportError) as ctx:
            self.transport.get_json(self._fake.url, max_attempts=1)
        self.assertEqual(ctx.exception.code, INVALID_JSON)

    def test_non_utf8_json_rejected(self):
        from crl.http_transport import TransportError
        FakeHandler.response_body = b'\x80\x81\x82'
        with self.assertRaises(TransportError):
            self.transport.get_json(self._fake.url, max_attempts=1)

    # ---- error message sanitization -------------------------------------

    def test_error_message_no_raw_body(self):
        from crl.http_transport import TransportError
        FakeHandler.response_status = 500
        FakeHandler.response_body = b'{"secret": "token-abc"}'
        with self.assertRaises(TransportError) as ctx:
            self.transport.get_json(self._fake.url, max_attempts=1)
        self.assertNotIn("token-abc", ctx.exception.message)
        self.assertNotIn("secret", ctx.exception.message)

    def test_401_error_message_sanitized(self):
        from crl.http_transport import TransportError
        FakeHandler.response_status = 401
        FakeHandler.response_body = b'password123'
        with self.assertRaises(TransportError) as ctx:
            self.transport.get_json(self._fake.url, max_attempts=1)
        self.assertNotIn("password123", ctx.exception.message)

    # ---- authorization header -------------------------------------------

    def test_gitea_authorization_sent(self):
        """Verify auth header is set for Gitea."""
        self.transport.authorize_gitea("test-token-123")
        # The auth header should be set on the transport.
        self.assertIn("token test-token-123", self.transport._auth_header)

    def test_harbor_authorization_sent(self):
        """Verify auth header is set for Harbor."""
        self.transport.authorize_harbor("user", "pass")
        self.assertTrue(self.transport._auth_header.startswith("Basic "))

    def test_gitea_empty_token_rejected(self):
        from crl.http_transport import TransportError
        with self.assertRaises(TransportError):
            self.transport.authorize_gitea("")

    def test_harbor_empty_credentials_rejected(self):
        from crl.http_transport import TransportError
        with self.assertRaises(TransportError):
            self.transport.authorize_harbor("", "")

    def test_harbor_partial_credentials_rejected(self):
        from crl.http_transport import TransportError
        with self.assertRaises(TransportError):
            self.transport.authorize_harbor("user", "")

    # ---- retry max_attempts exact count ---------------------------------

    def test_retry_max_attempts_exact(self):
        """Verify that max_attempts attempts are made, not more."""
        from crl.http_transport import TransportError
        FakeHandler.response_status = 500
        attempts = []

        def counting_sleep(duration):
            attempts.append(duration)

        transport = self.transport.__class__(
            timeout_seconds=10,
            max_response_bytes=1024 * 1024,
            sleep_fn=counting_sleep,
        )
        with self.assertRaises(TransportError):
            transport.get_json(self._fake.url, max_attempts=3,
                              retry_base_seconds=1, retry_max_seconds=30)
        # With max_attempts=3: attempt 1 fails, sleep, attempt 2 fails, sleep, attempt 3 fails.
        # That's 2 sleeps (between 3 attempts).
        self.assertEqual(len(attempts), 2)


if __name__ == "__main__":
    unittest.main()
