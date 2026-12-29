"""
External-Origin Phase 4 — Worker startup pinned-Cosign preflight (P2-1 R2).

Design §5.1 / P1-1: when ``trusted_vendors`` is non-empty the Worker must fail
closed unless the fixed ``/usr/local/bin/cosign`` is present, is the current
platform's checksum-pinned release asset, and reports the exact pinned version.
The binary is NOT configurable: test doubles enter ONLY through an explicit
test seam (``mock.patch`` of ``crl.vendor_verifier.CosignTool``) — never via
config, the API or an Operation request.
"""

import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from crl.config import ConfigError
from crl.vendor_config import validate_trusted_vendors
from crl.vendor_verifier import VendorVerificationError
from crl.worker import Worker
from tests.test_spki import RSA2048_PUB, RSA2048_DER_DIGEST


def _runtime_config(tmp: Path, *, vendors: bool) -> SimpleNamespace:
    trusted_vendors = []
    if vendors:
        trusted_vendors = validate_trusted_vendors([{
            "id": "v1", "display_name": "Vendor One",
            "keys": [{"key_id": "k1", "public_key": RSA2048_PUB,
                      "public_key_sha256": RSA2048_DER_DIGEST}],
        }])
    return SimpleNamespace(
        data_dir=str(tmp / "data"),
        db_path=str(tmp / "data" / "crl.db"),
        ops_enabled=True,
        ops_gitea_dispatch_enabled=False,
        gitea_dispatch_token=None,
        ops_allowed_operation_types=[],
        signer_token=None,
        verifier_token=None,
        trusted_vendors=trusted_vendors,
        evidence_vendor_registry_authority="harbor.example:5080",
        evidence_vendor_cosign_timeout_seconds=30,
    )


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

    def test_no_vendors_skips_preflight(self):
        cfg = _runtime_config(self.tmp, vendors=False)
        Worker(cfg)

    def test_vendors_with_pinned_cosign_ok(self):
        cfg = _runtime_config(self.tmp, vendors=True)
        self.assertTrue(cfg.trusted_vendors)
        with _patch_tool(_FakeTool(version_ok=True)):
            Worker(cfg)

    def test_vendors_with_wrong_version_fails_closed(self):
        cfg = _runtime_config(self.tmp, vendors=True)
        with _patch_tool(_FakeTool(version_ok=False,
                                   error_code="vendor_cosign_version_mismatch")):
            with self.assertRaises(ConfigError) as ctx:
                Worker(cfg)
        self.assertIn("vendor cosign startup preflight failed", str(ctx.exception))

    def test_vendors_with_missing_binary_fails_closed(self):
        cfg = _runtime_config(self.tmp, vendors=True)
        with _patch_tool(_FakeTool(version_ok=False,
                                   error_code="vendor_cosign_missing")):
            with self.assertRaises(ConfigError) as ctx:
                Worker(cfg)
        self.assertIn("vendor_cosign_missing", str(ctx.exception))

    def test_preflight_uses_fixed_production_constructor(self):
        captured: dict = {}

        def factory(**kw):
            captured.update(kw)
            return _FakeTool(version_ok=True)

        cfg = _runtime_config(self.tmp, vendors=True)
        with mock.patch("crl.vendor_verifier.CosignTool", factory):
            Worker(cfg)
        self.assertNotIn("binary", captured)
        self.assertNotIn("expected_version", captured)
        self.assertIn("workdir", captured)
        self.assertIn("registry_authority", captured)
        self.assertIn("timeout_seconds", captured)


if __name__ == "__main__":
    unittest.main()
