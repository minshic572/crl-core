"""Bounded security tests for the Verifier client.

Covers the two audit blockers:

- B1: a ``verified`` conclusion must be bound to the exact requested OCI
  reference (authority + repository path + ``@sha256:<64 lowercase hex>``).
- B2: the authenticated request must stay on the configured Verifier Origin
  and must never follow any 3xx (same Origin included).

Every server binds ``127.0.0.1`` on an ephemeral port; no external network.
"""

from __future__ import annotations

import json
import os
import sys
import threading
import unittest
from unittest import mock
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from crl.operations.signer_client import SignerClient, SignerError
from crl.verifier_client import (
    VerifierError,
    VERIFIER_EXECUTION_ERROR,
    VERIFIER_IDENTITY_MISMATCH,
    VERIFIER_REDIRECT_REJECTED,
    VERIFIER_REJECTED,
    VERIFIER_VERIFIED,
    VerifierClient,
)

DIGEST_HEX = "a" * 64
TOKEN = "test-verifier-token"
BASIS = {
    "precisePolicyDigest": "c" * 64, "signerId": "test-signer",
    "publicKeySha256": "d" * 64, "trustAnchorDigest": "e" * 64,
}
REQUEST = {
    "requestId": "test-precise", "protocolVersion": "1", "kind": "external-bundle",
    "subject": {"repositoryUri": "oci://harbor.example:5080/acme/app",
                "digest": "sha256:" + DIGEST_HEX},
    "object": {"sha256": "b" * 64, "sizeBytes": 128,
               "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json"},
    "statement": {"sha256": "f" * 64, "predicateType": "https://cyclonedx.org/bom"},
}


def _verified_response(request_body: dict) -> dict:
    return {
        "status": "verified", "requestId": request_body["requestId"],
        "binding": "bound_full", "trust": BASIS,
        "object": {**request_body["object"], "subject": request_body["subject"],
                   "statementSha256": request_body["statement"]["sha256"],
                   "predicateType": request_body["statement"]["predicateType"]},
    }


class ClientRouteTests(unittest.TestCase):
    def test_old_posts_blocked_before_network(self):
        for client, path, error in (
            (VerifierClient("http://127.0.0.1:4961", TOKEN), "/v1/verify", VerifierError),
            (SignerClient("http://127.0.0.1:4960", TOKEN), "/v1/sign", SignerError),
        ):
            with self.subTest(path=path), mock.patch(
                    "urllib.request.OpenerDirector.open",
                    side_effect=AssertionError("unexpected network request")) as send:
                with self.assertRaises(error) as ctx:
                    client._post_json(path, b"{}", auth=True)
                self.assertTrue(ctx.exception.code.endswith("_client_bad_path"))
                send.assert_not_called()


class FakeVerifierServer:
    """Loopback Verifier with a request log and programmable responses."""

    def __init__(self):
        self.lock = threading.Lock()
        self.requests: list[dict] = []
        self.status = 200
        self.location: str | None = None
        self.responder = _verified_response
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                outer._handle(self)

            def do_GET(self):
                outer._handle(self)

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._server.server_address[1]
        self.origin = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(
            target=lambda: self._server.serve_forever(poll_interval=0.02),
            daemon=True)
        self._thread.start()

    def _handle(self, handler: BaseHTTPRequestHandler) -> None:
        length = int(handler.headers.get("Content-Length") or 0)
        raw = handler.rfile.read(length) if length else b""
        try:
            body = json.loads(raw) if raw else {}
        except ValueError:
            body = {}
        with self.lock:
            self.requests.append({
                "method": handler.command,
                "path": handler.path,
                "authorization": handler.headers.get("Authorization"),
                "body": body,
            })
        if self.location is not None:
            handler.send_response(self.status)
            handler.send_header("Location", self.location)
            handler.send_header("Content-Length", "0")
            handler.end_headers()
            return
        if self.status == 204:
            handler.send_response(self.status)
            handler.end_headers()
            return
        payload = json.dumps(self.responder(body)).encode()
        handler.send_response(self.status)
        handler.send_header("Content-Type", "application/json")
        handler.send_header("Content-Length", str(len(payload)))
        handler.end_headers()
        handler.wfile.write(payload)

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()


class VerifierClientTests(unittest.TestCase):
    def setUp(self):
        self.server = FakeVerifierServer()
        self.addCleanup(self.server.close)

    def _client(self, origin: str | None = None) -> VerifierClient:
        return VerifierClient(
            verifier_url=origin or self.server.origin,
            verifier_token=TOKEN,
            timeout_seconds=5,
        )

    def _verify(self):
        return self._client().verify_evidence(REQUEST, expected_basis=BASIS)

    def test_matching_receipt_returns_verified(self):
        result = self._verify()
        self.assertEqual(result["status"], VERIFIER_VERIFIED)
        self.assertIsNone(result["error_code"])
        self.assertEqual(result["receipt"]["object"]["subject"], REQUEST["subject"])
        self.assertEqual(len(self.server.requests), 1)
        self.assertEqual(self.server.requests[0]["path"], "/v1/verify-evidence")
        self.assertEqual(self.server.requests[0]["authorization"], f"Bearer {TOKEN}")

    def test_non_200_is_execution_error_even_with_verified_body(self):
        for status in (201, 202, 204, 206, 422):
            with self.subTest(status=status):
                self.server.status = status
                result = self._verify()
                self.assertEqual(result["status"], VERIFIER_EXECUTION_ERROR)
                self.assertEqual(result["error_code"], f"http_{status}")
                self.assertEqual(result["receipt"], {})

    def test_subject_identity_mismatch(self):
        for change in (
            {"digest": "sha256:" + "0" * 64},
            {"repositoryUri": "oci://harbor.example:5080/acme/other"},
            {"repositoryUri": "oci://other.example:5080/acme/app"},
            {"repositoryUri": 123}, None,
        ):
            def responder(body):
                receipt = _verified_response(body)
                if change is None:
                    del receipt["object"]["subject"]
                else:
                    receipt["object"]["subject"].update(change)
                return receipt

            with self.subTest(change=change):
                self.server.responder = responder
                result = self._verify()
                self.assertEqual(result["status"], VERIFIER_EXECUTION_ERROR)
                self.assertEqual(result["error_code"], VERIFIER_IDENTITY_MISMATCH)
                self.assertEqual(result["receipt"], {})

    def test_cross_origin_redirect_is_rejected(self):
        other = FakeVerifierServer()
        self.addCleanup(other.close)
        self.server.status = 302
        self.server.location = f"{other.origin}/v1/verify-evidence"

        result = self._verify()

        self.assertEqual(result["status"], VERIFIER_EXECUTION_ERROR)
        self.assertEqual(result["error_code"], VERIFIER_REDIRECT_REJECTED)
        self.assertEqual(len(self.server.requests), 1)
        self.assertEqual(other.requests, [])
        self.assertFalse(any(
            request.get("authorization")
            for request in other.requests))

    # -- CE-V5: same-Origin redirect still rejected -------------------------

    def test_same_origin_redirect_is_rejected(self):
        self.server.status = 302
        self.server.location = f"{self.server.origin}/v1/verify-again"

        result = self._verify()

        self.assertEqual(result["status"], VERIFIER_EXECUTION_ERROR)
        self.assertEqual(result["error_code"], VERIFIER_REDIRECT_REJECTED)
        self.assertEqual(len(self.server.requests), 1)
        self.assertEqual(self.server.requests[0]["path"], "/v1/verify-evidence")

    def test_bound_rejection(self):
        def responder(body):
            return {**_verified_response(body), "status": "rejected",
                    "error": {"code": "signature_not_trusted"}}

        self.server.responder = responder
        self.assertEqual(self._verify()["status"], VERIFIER_REJECTED)


if __name__ == "__main__":
    unittest.main()
