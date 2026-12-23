from __future__ import annotations

import importlib.util
import json
import os
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
SERVICES = ROOT / "trust-services"
EXAMPLE = SERVICES / "trust-example"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def _request(url: str, *, method: str = "GET", data: bytes | None = None,
             token: str | None = None) -> tuple[int, dict]:
    request = urllib.request.Request(url, method=method, data=data)
    if data is not None:
        request.add_header("Content-Type", "application/json")
    if token is not None:
        request.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            body = response.read()
            return response.status, json.loads(body) if body else {}
    except urllib.error.HTTPError as error:
        body = error.read()
        return error.code, json.loads(body) if body else {}


class Phase2ExposureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp = tempfile.TemporaryDirectory()
        temp = Path(cls.tmp.name)
        private_key = temp / "cosign.key"
        private_key.write_text("test-only-key", encoding="utf-8")
        signer_env = mock.patch.dict(os.environ, {
            "SIGNER_TOKEN": "test-signer-token",
            "COSIGN_PRIVATE_KEY_PATH": str(private_key),
            "ALLOWED_IMAGE_PREFIX": "harbor.crl:5080/",
        }, clear=False)
        signer_env.start()
        cls.addClassCleanup(signer_env.stop)
        cls.signer = _load(
            "signer_phase1_exposure", SERVICES / "signer_service.py")

        public_key = temp / "cosign.pub"
        public_key.write_text(
            (EXAMPLE / "cosign.pub.example").read_text(encoding="utf-8"),
            encoding="utf-8")
        policy = json.loads(
            (EXAMPLE / "trust-policy.example.json").read_text(
                encoding="utf-8"))
        policy["publicKeyPath"] = str(public_key)
        policy_path = temp / "trust-policy.json"
        policy_path.write_text(json.dumps(policy), encoding="utf-8")
        verifier_env = mock.patch.dict(os.environ, {
            "VERIFIER_TOKEN": "test-verifier-token",
            "TRUST_POLICY_PATH": str(policy_path),
        }, clear=False)
        verifier_env.start()
        cls.addClassCleanup(verifier_env.stop)
        cls.verifier = _load(
            "verifier_phase1_manifest_kind",
            SERVICES / "verifier_service.py")

    @classmethod
    def tearDownClass(cls) -> None:
        cls.tmp.cleanup()

    def _serve(self, handler) -> tuple[ThreadingHTTPServer, threading.Thread]:
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join, 5)
        self.addCleanup(server.shutdown)
        return server, thread

    def test_signer_precise_routes_fail_closed_without_valid_request(
            self) -> None:
        server, _thread = self._serve(self.signer.SignerHandler)
        base = f"http://127.0.0.1:{server.server_port}"
        status, body = _request(
            base + "/v1/sign-manifest", method="POST",
            data=json.dumps({"imageRef": "harbor.crl:5080/team/app@sha256:"
                             + "a" * 64}).encode())
        self.assertEqual(status, 401)
        self.assertEqual(body, {"error": "unauthorized"})
        status, body = _request(
            base + "/v1/sign-manifest", method="POST",
            data=json.dumps({"imageRef": "harbor.crl:5080/team/app@sha256:"
                             + "a" * 64}).encode(),
            token="test-signer-token")
        self.assertEqual(status, 400)
        self.assertEqual(body.get("status"), "error")
        self.assertEqual(body.get("error"), "signing_request_id_invalid")
        status, body = _request(
            base + "/v1/signed-manifests/" + "b" * 64)
        self.assertEqual(status, 401)
        self.assertEqual(body, {"error": "unauthorized"})
        status, body = _request(
            base + "/v1/signed-manifests/" + "b" * 64,
            token="test-signer-token")
        self.assertEqual(status, 404)
        self.assertEqual(body, {"error": "not found"})
        status, _body = _request(base + "/healthz")
        self.assertEqual(status, 200)
        status, _body = _request(
            base + "/v1/sign", method="POST", data=b"{}")
        self.assertEqual(status, 401)

    def test_verifier_precise_route_accepts_manifest_kind(self) -> None:
        server, _thread = self._serve(self.verifier.VerifierHandler)
        base = f"http://127.0.0.1:{server.server_port}"
        body = json.dumps({
            "protocolVersion": "1",
            "requestId": "req-r4",
            "kind": "crl-observation-manifest",
        }).encode()
        status, parsed = _request(
            base + "/v1/verify-evidence", method="POST", data=body,
            token="test-verifier-token")
        self.assertEqual(status, 400)
        self.assertNotEqual(parsed, {"error": "kind is not supported"})


if __name__ == "__main__":
    unittest.main()
