"""
External-Origin Phase 4 — Worker startup pinned-Cosign preflight (P2-1 R2).

Design §5.1 / P1-1: when ``trusted_vendors`` is non-empty the Worker must fail
closed unless the fixed ``/usr/local/bin/cosign`` is present, is the current
platform's checksum-pinned release asset, and reports the exact pinned version.
The binary is NOT configurable: ``evidence.vendor_cosign_binary`` is rejected
as an unknown key.  Test doubles enter ONLY through an explicit test seam
(``mock.patch`` of ``crl.vendor_verifier.CosignTool``) — never via config, the
API or an Operation request.
"""

import json
import os
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest import mock

from crl.config import ConfigError, load_config
from crl.spki import extract_public_key_der, public_key_sha256
from crl.vendor_verifier import VendorVerificationError
from crl.worker import Worker


def _base_config(tmp: Path) -> dict:
    cfg = json.loads((Path(__file__).resolve().parent.parent
                      / "config.example.json").read_text(encoding="utf-8"))
    cfg["data_dir"] = str(tmp / "data")
    cfg["operations"]["enabled"] = True
    cfg["operations"]["worker_id"] = "w"
    return cfg


def _write_config(tmp: Path, *, vendors: bool) -> Path:
    cfg = _base_config(tmp)
    if vendors:
        subprocess.run(["openssl", "genpkey", "-algorithm", "RSA",
                        "-pkeyopt", "rsa_keygen_bits:2048",
                        "-out", str(tmp / "k.pem")],
                       check=True, stderr=subprocess.DEVNULL)
        subprocess.run(["openssl", "pkey", "-in", str(tmp / "k.pem"),
                        "-pubout", "-out", str(tmp / "pub.pem")],
                       check=True, stderr=subprocess.DEVNULL)
        pub = (tmp / "pub.pem").read_text(encoding="utf-8")
        digest = public_key_sha256(extract_public_key_der(pub))
        cfg["trusted_vendors"] = [{
            "id": "v1", "display_name": "Vendor One",
            "keys": [{"key_id": "k1", "public_key": pub,
                      "public_key_sha256": digest}],
        }]
    path = tmp / "config.json"
    path.write_text(json.dumps(cfg), encoding="utf-8")
    return path


class _FakeTool:
    """Test-only stand-in for CosignTool used by the Worker preflight."""

    def __init__(self, *, version_ok: bool = True,
                 error_code: str | None = None):
        self._version_ok = version_ok
        self._error_code = error_code

    def assert_pinned_version(self) -> str:
        if not self._version_ok:
            raise VendorVerificationError(
                self._error_code or "vendor_cosign_execution_error",
                "forced test failure")
        return "v3.1.2"


def _patch_tool(fake: _FakeTool):
    """Explicit test seam: replace CosignTool only for the preflight."""
    return mock.patch("crl.vendor_verifier.CosignTool",
                      lambda **kw: fake)


class WorkerStartupPreflightTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        (self.tmp / "data").mkdir(parents=True, exist_ok=True)
        self.addCleanup(self._tmp.cleanup)
        self._env = mock.patch.dict(os.environ, {
            "CRL_VERIFIER_TOKEN": "t", "GITEA_DISPATCH_TOKEN": "t",
            "CRL_SIGNER_TOKEN": "t", "HARBOR_USERNAME": "u",
            "HARBOR_PASSWORD": "p",
        })
        self._env.start()
        self.addCleanup(self._env.stop)

    def test_no_vendors_skips_preflight(self):
        path = _write_config(self.tmp, vendors=False)
        cfg = load_config(str(path))
        # Even without the real fixed binary the Worker must start (no vendors
        # -> no preflight; Phase 5 off).
        Worker(cfg)

    def test_config_rejects_vendor_cosign_binary_unknown_key(self):
        cfg = _base_config(self.tmp)
        cfg["evidence"]["vendor_cosign_binary"] = "/tmp/evil-cosign"
        path = self.tmp / "config.json"
        path.write_text(json.dumps(cfg), encoding="utf-8")
        with self.assertRaises(ConfigError) as ctx:
            load_config(str(path))
        self.assertIn("unknown config key 'evidence.vendor_cosign_binary'",
                      str(ctx.exception))

    def test_vendors_with_pinned_cosign_ok(self):
        path = _write_config(self.tmp, vendors=True)
        cfg = load_config(str(path))
        self.assertTrue(cfg.trusted_vendors)
        with _patch_tool(_FakeTool(version_ok=True)):
            Worker(cfg)  # must not raise

    def test_vendors_with_wrong_version_fails_closed(self):
        path = _write_config(self.tmp, vendors=True)
        cfg = load_config(str(path))
        with _patch_tool(_FakeTool(version_ok=False,
                                   error_code="vendor_cosign_version_mismatch")):
            with self.assertRaises(ConfigError) as ctx:
                Worker(cfg)
        self.assertIn("vendor cosign startup preflight failed", str(ctx.exception))

    def test_vendors_with_missing_binary_fails_closed(self):
        path = _write_config(self.tmp, vendors=True)
        cfg = load_config(str(path))
        with _patch_tool(_FakeTool(version_ok=False,
                                   error_code="vendor_cosign_missing")):
            with self.assertRaises(ConfigError) as ctx:
                Worker(cfg)
        self.assertIn("vendor_cosign_missing", str(ctx.exception))

    def test_preflight_uses_fixed_production_constructor(self):
        # The Worker must construct CosignTool WITHOUT any binary/version
        # override — prove the factory receives only the fixed-path contract.
        captured: dict = {}

        def factory(**kw):
            captured.update(kw)
            return _FakeTool(version_ok=True)

        path = _write_config(self.tmp, vendors=True)
        cfg = load_config(str(path))
        with mock.patch("crl.vendor_verifier.CosignTool", factory):
            Worker(cfg)
        self.assertNotIn("binary", captured)
        self.assertNotIn("expected_version", captured)
        self.assertIn("workdir", captured)
        self.assertIn("registry_authority", captured)
        self.assertIn("timeout_seconds", captured)


if __name__ == "__main__":
    unittest.main()
