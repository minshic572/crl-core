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
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from crl.verifier_client import (
    VERIFIER_EXECUTION_ERROR,
    VERIFIER_IDENTITY_MISMATCH,
    VERIFIER_REDIRECT_REJECTED,
    VERIFIER_REJECTED,
    VERIFIER_VERIFIED,
    VerifierClient,
)

DIGEST_HEX = "a" * 64
IMAGE_REF = f"harbor.example:5080/acme/app@sha256:{DIGEST_HEX}"
TOKEN = "test-verifier-token"


def _verified_response(request_body: dict) -> dict:
    return {
        "status": "verified",
        "imageRef": request_body.get("imageRef"),
        "trustPolicyDigest": "sha256:" + "c" * 64,
        "signatureCount": 1,
        "attestations": [],
    }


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

    # -- CE-V6: matching imageRef stays verified ----------------------------

    def test_verified_matching_image_ref_returns_verified(self):
        result = self._client().verify(IMAGE_REF)
        self.assertEqual(result["status"], VERIFIER_VERIFIED)
        self.assertIsNone(result["error_code"])
        self.assertEqual(result["details"]["imageRef"], IMAGE_REF)
        self.assertEqual(len(self.server.requests), 1)
        self.assertEqual(
            self.server.requests[0]["authorization"], f"Bearer {TOKEN}")

    # -- CE-V9: HTTP 201 is not a verified success --------------------------

    def test_http_201_verified_is_execution_error(self):
        self.server.status = 201
        result = self._client().verify(IMAGE_REF)
        self.assertEqual(result["status"], VERIFIER_EXECUTION_ERROR)
        self.assertEqual(result["error_code"], "verifier_unexpected_status")
        self.assertEqual(result["details"], {})

    # -- CE-V10: other non-200 2xx are not verified successes ---------------

    def test_http_202_verified_is_execution_error(self):
        self.server.status = 202
        result = self._client().verify(IMAGE_REF)
        self.assertEqual(result["status"], VERIFIER_EXECUTION_ERROR)
        self.assertEqual(result["error_code"], "verifier_unexpected_status")
        self.assertEqual(result["details"], {})

    def test_http_204_without_body_is_execution_error(self):
        self.server.status = 204
        result = self._client().verify(IMAGE_REF)
        self.assertEqual(result["status"], VERIFIER_EXECUTION_ERROR)
        self.assertEqual(result["error_code"], "verifier_unexpected_status")
        self.assertEqual(result["details"], {})

    def test_http_206_verified_is_execution_error(self):
        self.server.status = 206
        result = self._client().verify(IMAGE_REF)
        self.assertEqual(result["status"], VERIFIER_EXECUTION_ERROR)
        self.assertEqual(result["error_code"], "verifier_unexpected_status")
        self.assertEqual(result["details"], {})

    # -- CE-V1/V2/V3: identity binding --------------------------------------

    def _identity_mismatch(self, response_ref) -> dict:
        def responder(request_body: dict) -> dict:
            payload = _verified_response(request_body)
            if response_ref is _MISSING:
                payload.pop("imageRef", None)
            else:
                payload["imageRef"] = response_ref
            return payload

        self.server.responder = responder
        return self._client().verify(IMAGE_REF)

    def _assert_identity_mismatch(self, result: dict) -> None:
        self.assertEqual(result["status"], VERIFIER_EXECUTION_ERROR)
        self.assertEqual(result["error_code"], VERIFIER_IDENTITY_MISMATCH)
        self.assertEqual(result["details"], {})

    def test_different_digest_is_execution_error(self):
        response_ref = f"harbor.example:5080/acme/app@sha256:{'b' * 64}"
        self._assert_identity_mismatch(self._identity_mismatch(response_ref))

    def test_different_repository_is_execution_error(self):
        response_ref = f"harbor.example:5080/other/app@sha256:{DIGEST_HEX}"
        self._assert_identity_mismatch(self._identity_mismatch(response_ref))

    def test_different_authority_is_execution_error(self):
        response_ref = f"other.example:5080/acme/app@sha256:{DIGEST_HEX}"
        self._assert_identity_mismatch(self._identity_mismatch(response_ref))

    def test_missing_image_ref_is_execution_error(self):
        self._assert_identity_mismatch(self._identity_mismatch(_MISSING))

    def test_non_string_image_ref_is_execution_error(self):
        self._assert_identity_mismatch(self._identity_mismatch(123))

    # -- CE-V4: cross-Origin redirect rejected ------------------------------

    def test_cross_origin_redirect_is_rejected(self):
        other = FakeVerifierServer()
        self.addCleanup(other.close)
        self.server.status = 302
        self.server.location = f"{other.origin}/v1/verify"

        result = self._client().verify(IMAGE_REF)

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

        result = self._client().verify(IMAGE_REF)

        self.assertEqual(result["status"], VERIFIER_EXECUTION_ERROR)
        self.assertEqual(result["error_code"], VERIFIER_REDIRECT_REJECTED)
        self.assertEqual(len(self.server.requests), 1)
        self.assertEqual(self.server.requests[0]["path"], "/v1/verify")

    # -- CE-V7: rejection semantics unchanged -------------------------------

    def test_422_is_rejected(self):
        self.server.status = 422

        def responder(request_body: dict) -> dict:
            return {
                "status": "rejected",
                "trustPolicyDigest": "sha256:" + "c" * 64,
                "imageRef": request_body.get("imageRef"),
            }

        self.server.responder = responder
        result = self._client().verify(IMAGE_REF)

        self.assertEqual(result["status"], VERIFIER_REJECTED)
        self.assertEqual(result["error_code"], "http_422")


class _MissingImageRef:
    """Sentinel distinguishing an absent key from a non-string value."""


_MISSING = _MissingImageRef()


if __name__ == "__main__":
    unittest.main()
