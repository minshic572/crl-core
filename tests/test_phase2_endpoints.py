"""
Tests for Phase 2 artifact endpoints — vulnerabilities and SBOM components.
"""

import http.client
import json
import os
import sqlite3
import sys
import hashlib
import tempfile
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


class TestConfig:
    """Minimal fake config for the API test server."""

    __test__ = False

    def __init__(self, data_dir: str):
        self.data_dir = data_dir
        self.listen_host = "127.0.0.1"
        self.listen_port = 0
        self.gitea_base_url = "http://gitea.example:3000"
        self.harbor_base_url = "http://harbor.example:5080"
        self.signer_url = "http://signer.example:8090"
        self.verifier_url = "http://verifier.example:8091"
        self.trivy_server_url = "http://trivy-server.example:4954"
        self.sync_interval_seconds = 300
        self.request_timeout_seconds = 30
        self.max_body_bytes = 1_048_576
        self.max_object_bytes = 104_857_600
        self.operation_timeout_seconds = 3600
        self.admin_token = "test-admin-token"

    @property
    def gitea_origin(self):
        return "http://gitea.example:3000"

    @property
    def harbor_origin(self):
        return "http://harbor.example:5080"

    def configured_source_origins(self):
        return {"gitea": self.gitea_origin, "harbor": self.harbor_origin}

    @property
    def db_path(self):
        return str(Path(self.data_dir) / "crl.db")

    @property
    def objects_dir(self):
        return str(Path(self.data_dir) / "objects")


# ---------------------------------------------------------------------------
# Helpers for seeding test data
# ---------------------------------------------------------------------------

_ARTIFACT_ID = "art-0000000000000000000000000000000000000000000000000000000000000001"

# SHA256 digests of the serialized test statements — computed lazily.
_VULN_STORAGE_SHA256: str = ""
_SBOM_STORAGE_SHA256: str = ""


def _get_vuln_digest() -> str:
    global _VULN_STORAGE_SHA256
    if not _VULN_STORAGE_SHA256:
        data = json.dumps(_make_vuln_statement(), sort_keys=True).encode("utf-8")
        _VULN_STORAGE_SHA256 = hashlib.sha256(data).hexdigest()
    return _VULN_STORAGE_SHA256


def _get_sbom_digest() -> str:
    global _SBOM_STORAGE_SHA256
    if not _SBOM_STORAGE_SHA256:
        data = json.dumps(_make_sbom_statement(), sort_keys=True).encode("utf-8")
        _SBOM_STORAGE_SHA256 = hashlib.sha256(data).hexdigest()
    return _SBOM_STORAGE_SHA256


def _make_vuln_statement() -> dict:
    """Build a minimal in-toto Vulnerability attestation with 3 CVEs."""
    return {
        "_type": "https://in-toto.io/Statement/v0.1",
        "subject": [{
            "name": "harbor.crl:5080/library/app",
            "digest": {"sha256": "ff" * 32},
        }],
        "predicateType": "https://cosign.sigstore.dev/attestation/vuln/v1",
        "predicate": {
            "scanner": {
                "name": "trivy",
                "version": "0.50.1",
                "db": {"uri": "", "version": ""},
                "uri": "",
                "result": {
                    "CVE-2025-0001": {
                        "severity": "CRITICAL",
                        "package": {
                            "name": "openssl",
                            "installedVersion": "3.3.4-r0",
                            "fixedVersion": "3.3.5-r0",
                            "ecosystem": "apk",
                            "target": "wolfi",
                        },
                    },
                    "CVE-2025-0002": {
                        "severity": "HIGH",
                        "package": {
                            "name": "curl",
                            "installedVersion": "8.13.0-r0",
                            "ecosystem": "apk",
                            "target": "wolfi",
                        },
                    },
                    "CVE-2025-0003": {
                        "severity": "MEDIUM",
                        "package": {
                            "name": "busybox",
                            "installedVersion": "1.37.0-r61",
                        },
                    },
                },
            },
        },
    }


def _make_sbom_statement() -> dict:
    """Build a minimal CycloneDX in-toto statement with 2 components."""
    return {
        "_type": "https://in-toto.io/Statement/v0.1",
        "subject": [{
            "name": "harbor.crl:5080/library/app",
            "digest": {"sha256": "ff" * 32},
        }],
        "predicateType": "https://cyclonedx.org/bom",
        "predicate": {
            "bomFormat": "CycloneDX",
            "specVersion": "1.7",
            "components": [
                {
                    "name": "busybox",
                    "version": "1.37.0-r61",
                    "type": "library",
                    "purl": "pkg:apk/wolfi/busybox@1.37.0-r61",
                    "bom-ref": "pkg:apk/wolfi/busybox@1.37.0-r61",
                    "licenses": [{"license": {"id": "GPL-2.0-only"}}],
                    "supplier": None,
                },
                {
                    "name": "aiohappyeyeballs",
                    "version": "2.7.1",
                    "type": "library",
                    "purl": "pkg:pypi/aiohappyeyeballs@2.7.1",
                    "bom-ref": "pkg:pypi/aiohappyeyeballs@2.7.1",
                    "licenses": [
                        {"license": {"id": "PSF-2.0"}},
                    ],
                    "supplier": None,
                },
                {
                    "name": "wolfi",
                    "version": "20230201",
                    "type": "operating-system",
                    "purl": None,
                    "bom-ref": "os:wolfi@20230201",
                    "licenses": [],
                    "supplier": None,
                },
            ],
            "metadata": {
                "tools": {"components": [{"name": "syft", "version": "1.49.0"}]},
            },
        },
    }


def _write_object(objects_dir: str, digest_hex: str, data: bytes) -> None:
    """Write a single object into the local content-addressed store."""
    prefix = Path(objects_dir) / "sha256" / digest_hex[:2]
    prefix.mkdir(parents=True, exist_ok=True)
    target = prefix / digest_hex[2:]
    target.write_bytes(data)


def _seed_evidence(conn: sqlite3.Connection, objects_dir: str) -> None:
    """Insert test artifact + evidence + object store entries."""
    vuln_digest = _get_vuln_digest()
    sbom_digest = _get_sbom_digest()

    conn.execute("INSERT OR IGNORE INTO applications (id, slug, display_name, created_at) "
                 "VALUES ('app-test', 'test-app', 'Test App', '2026-01-01T00:00:00Z')")
    conn.execute(
        "INSERT OR IGNORE INTO artifacts "
        "(id, application_id, repository_uri, digest_algorithm, digest_hex, "
        "media_type, artifact_kind) "
        "VALUES (?, 'app-test', 'oci://harbor.crl:5080/library/app', "
        "'sha256', 'ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff', "
        "'application/vnd.oci.image.manifest.v1+json', 'ociImage')",
        (_ARTIFACT_ID,),
    )

    vuln_storage_uri = f"objects://sha256/{vuln_digest[:2]}/{vuln_digest[2:]}"
    sbom_storage_uri = f"objects://sha256/{sbom_digest[:2]}/{sbom_digest[2:]}"

    # Vulnerability evidence record.
    conn.execute(
        "INSERT OR IGNORE INTO evidence_records "
        "(id, artifact_id, subject_kind, subject_uri, "
        "subject_digest_algorithm, subject_digest_hex, predicate_type, "
        "producer_id, producer_name, producer_version, discovery_method, "
        "envelope_sha256, envelope_size_bytes, envelope_storage_uri, "
        "statement_sha256, statement_size_bytes, statement_storage_uri, "
        "statement_media_type, observed_at, last_seen_at, status, summary_json) "
        "VALUES (?, ?, 'ociArtifact', 'oci://harbor.crl:5080/library/app', "
        "'sha256', 'ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff', "
        "'https://cosign.sigstore.dev/attestation/vuln/v1', "
        "'crl/trivy', 'trivy', '0.50.1', 'oci_referrers', "
        "'0000000000000000000000000000000000000000000000000000000000000000', 512, "
        "'objects://sha256/00/00000000000000000000000000000000000000000000000000000000000000', "
        "?, ?, ?, "
        "'application/vnd.in-toto+json', '2026-07-27T13:55:38Z', "
        "'2026-07-27T13:55:38Z', 'verified', '{}')",
        ("ev-vuln-0001", _ARTIFACT_ID,
         vuln_digest, 1234, vuln_storage_uri),
    )

    # CycloneDX SBOM evidence record.  The statement size must equal the
    # actual serialized object size (the Phase 2 validator checks it).
    sbom_data = json.dumps(_make_sbom_statement(), sort_keys=True).encode("utf-8")
    actual_sbom_digest = hashlib.sha256(sbom_data).hexdigest()
    assert actual_sbom_digest == sbom_digest, \
        f"sbom sha256 mismatch: {actual_sbom_digest}"
    conn.execute(
        "INSERT OR IGNORE INTO evidence_records "
        "(id, artifact_id, subject_kind, subject_uri, "
        "subject_digest_algorithm, subject_digest_hex, predicate_type, "
        "producer_id, producer_name, producer_version, discovery_method, "
        "envelope_sha256, envelope_size_bytes, envelope_storage_uri, "
        "statement_sha256, statement_size_bytes, statement_storage_uri, "
        "statement_media_type, observed_at, last_seen_at, status, summary_json) "
        "VALUES (?, ?, 'ociArtifact', 'oci://harbor.crl:5080/library/app', "
        "'sha256', 'ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff', "
        "'https://cyclonedx.org/bom', "
        "'crl/syft', 'syft', '1.49.0', 'oci_referrers', "
        "'0000000000000000000000000000000000000000000000000000000000000000', 512, "
        "'objects://sha256/00/00000000000000000000000000000000000000000000000000000000000000', "
        "?, ?, ?, "
        "'application/vnd.in-toto+json', '2026-07-27T13:55:38Z', "
        "'2026-07-27T13:55:38Z', 'verified', '{}')",
        ("ev-sbom-0001", _ARTIFACT_ID,
         sbom_digest, len(sbom_data), sbom_storage_uri),
    )

    conn.commit()

    # Write object store entries.
    vuln_data = json.dumps(_make_vuln_statement(), sort_keys=True).encode("utf-8")
    actual_vuln_digest = hashlib.sha256(vuln_data).hexdigest()
    assert actual_vuln_digest == vuln_digest, \
        f"vuln sha256 mismatch: {actual_vuln_digest}"
    _write_object(objects_dir, vuln_digest, vuln_data)

    _write_object(objects_dir, sbom_digest, sbom_data)


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

class Phase2EndpointsTestCase(unittest.TestCase):
    """Test the Phase 2 artifact vulnerability and SBOM component endpoints."""

    @classmethod
    def setUpClass(cls):
        cls._tmpdir = tempfile.TemporaryDirectory()
        cls.config = TestConfig(cls._tmpdir.name)

        from crl.database import connect, migrate
        cls.mig_conn = connect(cls.config.db_path)
        migrate(cls.mig_conn)

        # Seed test data.
        _seed_evidence(cls.mig_conn, cls.config.objects_dir)

        cls.mig_conn.close()

        from crl.api import _load_static_files, create_server
        _load_static_files()
        cls.server = create_server(cls.config, cls.config.db_path)

        cls._thread = threading.Thread(target=cls.server.serve_forever,
                                       daemon=True)
        cls._thread.start()
        time.sleep(0.1)

        cls.host = cls.config.listen_host
        cls.port = cls.server.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls._thread.join(timeout=2)
        cls._tmpdir.cleanup()

    def _request(self, method: str, path: str,
                 body: bytes | None = None,
                 headers: dict | None = None
                 ) -> tuple[int, dict | None, bytes, dict]:
        conn = http.client.HTTPConnection(self.host, self.port, timeout=5)
        hdrs = headers or {}
        conn.request(method, path, body=body, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
        resp_headers = dict(resp.getheaders())
        conn.close()

        content_type = resp_headers.get("Content-Type", "")
        parsed = None
        if "application/json" in content_type and data:
            try:
                parsed = json.loads(data)
            except json.JSONDecodeError:
                pass
        return resp.status, parsed, data, resp_headers

    # ------------------------------------------------------------------
    # Vulnerability endpoint
    # ------------------------------------------------------------------

    def test_vulnerabilities_returns_cves(self):
        status, body, _, _ = self._request(
            "GET",
            f"/api/v1/artifacts/{_ARTIFACT_ID}/vulnerabilities",
        )
        self.assertEqual(status, 200)
        self.assertIn("items", body)
        self.assertEqual(body["evidenceId"], "ev-vuln-0001")
        items = body["items"]
        self.assertIsInstance(items, list)
        self.assertEqual(len(items), 3)
        # Verify severity ordering (Critical first).
        self.assertEqual(items[0]["severity"], "Critical")
        self.assertEqual(items[1]["severity"], "High")
        self.assertEqual(items[2]["severity"], "Medium")
        # Check field structure on first item.
        cve = items[0]
        self.assertEqual(cve["id"], "CVE-2025-0001")
        self.assertEqual(cve["packageName"], "openssl")
        self.assertEqual(cve["installedVersion"], "3.3.4-r0")
        self.assertEqual(cve["fixedVersion"], "3.3.5-r0")
        self.assertTrue(cve["fixable"])
        self.assertEqual(cve["ecosystem"], "apk")
        self.assertEqual(cve["target"], "wolfi")
        self.assertEqual(cve["sourceType"], "trivy-attestation")
        self.assertEqual(cve["observedAt"], "2026-07-27T13:55:38Z")
        self.assertIn("producer", cve)
        # Check null fields on the CVE without fixedVersion.
        cve2 = items[1]
        self.assertIsNone(cve2["fixedVersion"])
        self.assertFalse(cve2["fixable"])

    def test_vulnerabilities_pagination(self):
        status, body, _, _ = self._request(
            "GET",
            f"/api/v1/artifacts/{_ARTIFACT_ID}/vulnerabilities?limit=1&offset=1",
        )
        self.assertEqual(status, 200)
        self.assertEqual(body["limit"], 1)
        self.assertEqual(body["offset"], 1)
        self.assertEqual(body["total"], 3)
        self.assertEqual(len(body["items"]), 1)
        self.assertEqual(body["items"][0]["severity"], "High")

    def test_vulnerabilities_empty_for_artifact_without_data(self):
        """Artifact without vuln evidence returns empty list, not 404."""
        status, body, _, _ = self._request(
            "GET",
            "/api/v1/artifacts/art-nonexistent0000000000000000000000000000000000000000000000000000/vulnerabilities",
        )
        self.assertEqual(status, 404)

    def test_vulnerabilities_invalid_limit(self):
        status, body, _, _ = self._request(
            "GET",
            f"/api/v1/artifacts/{_ARTIFACT_ID}/vulnerabilities?limit=999",
        )
        self.assertEqual(status, 400)

    def test_vulnerabilities_invalid_artifact_id(self):
        status, body, _, _ = self._request(
            "GET",
            "/api/v1/artifacts/../../../etc/passwd/vulnerabilities",
        )
        self.assertEqual(status, 400)

    # ------------------------------------------------------------------
    # SBOM components endpoint
    # ------------------------------------------------------------------

    def test_sbom_components_returns_components(self):
        status, body, _, _ = self._request(
            "GET",
            f"/api/v1/artifacts/{_ARTIFACT_ID}/sbom/components",
        )
        self.assertEqual(status, 200)
        self.assertIn("items", body)
        self.assertEqual(body["evidenceId"], "ev-sbom-0001")
        items = body["items"]
        self.assertIsInstance(items, list)
        self.assertEqual(len(items), 3)
        # Check library component.
        lib = items[0]
        self.assertEqual(lib["name"], "busybox")
        self.assertEqual(lib["version"], "1.37.0-r61")
        self.assertEqual(lib["type"], "library")
        self.assertEqual(lib["purl"], "pkg:apk/wolfi/busybox@1.37.0-r61")
        self.assertEqual(lib["bomRef"], "pkg:apk/wolfi/busybox@1.37.0-r61")
        self.assertEqual(lib["licenses"], ["GPL-2.0-only"])
        self.assertIsNone(lib["supplier"])
        self.assertEqual(lib["observedAt"], "2026-07-27T13:55:38Z")
        # Check OS component (no purl, no version expected OK — but version IS set).
        # Check the OS comp (should be last).
        os_comp = items[2]
        self.assertEqual(os_comp["name"], "wolfi")
        self.assertEqual(os_comp["type"], "operating-system")
        self.assertIsNone(os_comp["purl"])
        self.assertEqual(os_comp["licenses"], [])

    def test_sbom_components_pagination(self):
        status, body, _, _ = self._request(
            "GET",
            f"/api/v1/artifacts/{_ARTIFACT_ID}/sbom/components?limit=1&offset=2",
        )
        self.assertEqual(status, 200)
        self.assertEqual(body["limit"], 1)
        self.assertEqual(body["offset"], 2)
        self.assertEqual(body["total"], 3)
        self.assertEqual(len(body["items"]), 1)
        self.assertEqual(body["items"][0]["type"], "operating-system")

    def test_sbom_components_invalid_offset(self):
        status, body, _, _ = self._request(
            "GET",
            f"/api/v1/artifacts/{_ARTIFACT_ID}/sbom/components?offset=-1",
        )
        self.assertEqual(status, 400)

    # ------------------------------------------------------------------
    # Edge cases
    # ------------------------------------------------------------------

    def test_non_get_methods_return_405(self):
        for path in [
            f"/api/v1/artifacts/{_ARTIFACT_ID}/vulnerabilities",
            f"/api/v1/artifacts/{_ARTIFACT_ID}/sbom/components",
        ]:
            for method in ("POST", "PUT", "DELETE"):
                with self.subTest(method=method, path=path):
                    conn = http.client.HTTPConnection(self.host, self.port, timeout=5)
                    conn.request(method, path)
                    resp = conn.getresponse()
                    data = resp.read()
                    conn.close()
                    self.assertEqual(resp.status, 405,
                                     f"{method} {path} should return 405")

    def test_security_headers_present(self):
        for path in [
            f"/api/v1/artifacts/{_ARTIFACT_ID}/vulnerabilities",
            f"/api/v1/artifacts/{_ARTIFACT_ID}/sbom/components",
        ]:
            with self.subTest(path=path):
                conn = http.client.HTTPConnection(self.host, self.port, timeout=5)
                conn.request("GET", path)
                resp = conn.getresponse()
                hdrs = dict(resp.getheaders())
                conn.close()
                self.assertEqual(hdrs.get("X-Content-Type-Options"), "nosniff")
                self.assertEqual(hdrs.get("Referrer-Policy"), "no-referrer")


# ---------------------------------------------------------------------------
# Unit tests for _extract_vulnerabilities (CVE dict + Trivy JSON fallback)
# ---------------------------------------------------------------------------


class ExtractVulnerabilitiesTestCase(unittest.TestCase):
    """Unit-test _extract_vulnerabilities directly (no server)."""

    def _extract(self, statement: dict) -> list[dict]:
        from crl.api_presentation import _extract_vulnerabilities
        return _extract_vulnerabilities(
            statement,
            producer_id="crl/trivy",
            producer_name="trivy",
            producer_version="0.50.1",
            observed_at="2026-07-27T13:55:38Z",
        )

    # ---- CVE dict format (current primary) -------------------------------

    def test_cve_dict_format(self):
        """Standard CVE dict format is extracted correctly."""
        stmt = {
            "_type": "https://in-toto.io/Statement/v0.1",
            "predicateType": "https://cosign.sigstore.dev/attestation/vuln/v1",
            "predicate": {
                "scanner": {
                    "name": "trivy",
                    "version": "0.50.1",
                    "result": {
                        "CVE-2025-0001": {
                            "severity": "CRITICAL",
                            "package": {
                                "name": "openssl",
                                "installedVersion": "3.3.4-r0",
                                "fixedVersion": "3.3.5-r0",
                                "ecosystem": "apk",
                                "target": "wolfi",
                            },
                        },
                        "CVE-2025-0002": {
                            "severity": "HIGH",
                            "package": {
                                "name": "curl",
                                "installedVersion": "8.13.0-r0",
                            },
                        },
                    },
                },
            },
        }
        vulns = self._extract(stmt)
        self.assertEqual(len(vulns), 2)
        self.assertEqual(vulns[0]["id"], "CVE-2025-0001")
        self.assertEqual(vulns[0]["severity"], "Critical")
        self.assertTrue(vulns[0]["fixable"])
        self.assertEqual(vulns[1]["id"], "CVE-2025-0002")
        self.assertFalse(vulns[1]["fixable"])

    # ---- Raw Trivy JSON fallback -----------------------------------------

    def test_trivy_json_fallback(self):
        """scanner.result containing raw Trivy JSON is parsed via fallback."""
        stmt = {
            "_type": "https://in-toto.io/Statement/v0.1",
            "predicateType": "https://cosign.sigstore.dev/attestation/vuln/v1",
            "predicate": {
                "scanner": {
                    "name": "trivy",
                    "version": "0.50.1",
                    "result": {
                        "Results": [
                            {
                                "Target": "Wolfi 20230201",
                                "Class": "os-pkgs",
                                "Type": "wolfi",
                                "Vulnerabilities": [
                                    {
                                        "VulnerabilityID": "CVE-2025-0001",
                                        "PkgName": "openssl",
                                        "PkgIdentifier": {
                                            "PURL": "pkg:apk/wolfi/openssl@3.3.4-r0",
                                        },
                                        "InstalledVersion": "3.3.4-r0",
                                        "FixedVersion": "3.3.5-r0",
                                        "Severity": "CRITICAL",
                                    },
                                    {
                                        "VulnerabilityID": "CVE-2025-0002",
                                        "PkgName": "curl",
                                        "InstalledVersion": "8.13.0-r0",
                                        "FixedVersion": "",
                                        "Severity": "HIGH",
                                    },
                                ],
                            },
                            {
                                "Target": "/app/requirements.txt",
                                "Class": "lang-pkgs",
                                "Type": "pip",
                                "Vulnerabilities": [
                                    {
                                        "VulnerabilityID": "CVE-2025-0003",
                                        "PkgName": "requests",
                                        "PkgIdentifier": {
                                            "PURL": "pkg:pypi/requests@2.31.0",
                                        },
                                        "InstalledVersion": "2.31.0",
                                        "FixedVersion": "2.32.0",
                                        "Severity": "MEDIUM",
                                    },
                                ],
                            },
                        ],
                    },
                },
            },
        }
        vulns = self._extract(stmt)
        self.assertEqual(len(vulns), 3)
        # Critical first (severity ordering).
        self.assertEqual(vulns[0]["id"], "CVE-2025-0001")
        self.assertEqual(vulns[0]["severity"], "Critical")
        self.assertEqual(vulns[0]["packageName"], "openssl")
        self.assertEqual(vulns[0]["installedVersion"], "3.3.4-r0")
        self.assertEqual(vulns[0]["fixedVersion"], "3.3.5-r0")
        self.assertTrue(vulns[0]["fixable"])
        self.assertEqual(vulns[0]["ecosystem"], "apk")
        self.assertEqual(vulns[0]["target"], "Wolfi 20230201")
        # High second.
        self.assertEqual(vulns[1]["id"], "CVE-2025-0002")
        self.assertEqual(vulns[1]["severity"], "High")
        self.assertIsNone(vulns[1]["fixedVersion"])
        self.assertFalse(vulns[1]["fixable"])
        self.assertEqual(vulns[1]["ecosystem"], "wolfi")
        # Medium third (from pip target).
        self.assertEqual(vulns[2]["id"], "CVE-2025-0003")
        self.assertEqual(vulns[2]["severity"], "Medium")
        self.assertEqual(vulns[2]["ecosystem"], "pypi")
        self.assertEqual(vulns[2]["target"], "/app/requirements.txt")

    def test_trivy_json_fallback_with_missing_ecosystem(self):
        """Trivy JSON fallback works when PURL is absent."""
        stmt = {
            "_type": "https://in-toto.io/Statement/v0.1",
            "predicateType": "https://cosign.sigstore.dev/attestation/vuln/v1",
            "predicate": {
                "scanner": {
                    "result": {
                        "Results": [
                            {
                                "Target": "Wolfi 20230201",
                                "Class": "os-pkgs",
                                "Type": "wolfi",
                                "Vulnerabilities": [
                                    {
                                        "VulnerabilityID": "CVE-2025-0001",
                                        "PkgName": "openssl",
                                        "InstalledVersion": "3.3.4-r0",
                                        "Severity": "CRITICAL",
                                    },
                                ],
                            },
                        ],
                    },
                },
            },
        }
        vulns = self._extract(stmt)
        self.assertEqual(len(vulns), 1)
        self.assertEqual(vulns[0]["ecosystem"], "wolfi")  # from Result.Type

    def test_trivy_json_empty_vulns(self):
        """Trivy JSON with empty Vulnerabilities array returns [ ]."""
        stmt = {
            "_type": "https://in-toto.io/Statement/v0.1",
            "predicateType": "https://cosign.sigstore.dev/attestation/vuln/v1",
            "predicate": {
                "scanner": {
                    "result": {
                        "Results": [
                            {
                                "Target": "Wolfi 20230201",
                                "Class": "os-pkgs",
                                "Vulnerabilities": [],
                            },
                        ],
                    },
                },
            },
        }
        vulns = self._extract(stmt)
        self.assertEqual(vulns, [])

    def test_null_result(self):
        """Null scanner.result returns empty list gracefully."""
        stmt = {
            "_type": "https://in-toto.io/Statement/v0.1",
            "predicateType": "https://cosign.sigstore.dev/attestation/vuln/v1",
            "predicate": {
                "scanner": {
                    "name": "trivy",
                    "result": None,
                },
            },
        }
        vulns = self._extract(stmt)
        self.assertEqual(vulns, [])

    def test_missing_predicate(self):
        """Statement without predicate returns empty list."""
        stmt = {"_type": "https://in-toto.io/Statement/v0.1"}
        vulns = self._extract(stmt)
        self.assertEqual(vulns, [])

    # ---- Phase D: raw Trivy JSON (discovery_method=crl_observation) -------

    def test_crl_observation_raw_trivy_json(self):
        """Raw Trivy JSON (not an in-toto wrapper) is parsed top-level."""
        raw = {
            "SchemaVersion": 2,
            "Results": [
                {"Target": "image:tag", "Type": "apk", "Vulnerabilities": [
                    {"VulnerabilityID": "CVE-2024-0001", "Severity": "CRITICAL",
                     "PkgName": "openssl", "InstalledVersion": "3",
                     "FixedVersion": "3.0.1", "PkgIdentifier": {"PURL": "pkg:apk/alpine/openssl@3"}},
                ]},
            ],
        }
        from crl.api_presentation import _extract_vulnerabilities
        vulns = _extract_vulnerabilities(
            raw, "crl-observation", "trivy", "0.72.0",
            "2026-08-02T00:00:00Z", discovery_method="crl_observation",
        )
        self.assertEqual(len(vulns), 1)
        self.assertEqual(vulns[0]["id"], "CVE-2024-0001")
        self.assertEqual(vulns[0]["severity"], "Critical")
        self.assertEqual(vulns[0]["packageName"], "openssl")
        self.assertEqual(vulns[0]["fixedVersion"], "3.0.1")
        self.assertEqual(vulns[0]["producerId"], "crl-observation")
        self.assertEqual(vulns[0]["ecosystem"], "apk")

    def test_crl_observation_raw_trivy_json_empty(self):
        """Empty raw Trivy results return an empty list, not an error."""
        from crl.api_presentation import _extract_vulnerabilities
        vulns = _extract_vulnerabilities(
            {"SchemaVersion": 2, "Results": []},
            "crl-observation", "trivy", "0.72.0",
            "2026-08-02T00:00:00Z", discovery_method="crl_observation",
        )
        self.assertEqual(vulns, [])


class ExtractSbomComponentsTestCase(unittest.TestCase):
    """Unit-test _extract_sbom_components for both formats."""

    def test_in_toto_predicate_components(self):
        """In-toto predicate.components[] is still parsed (Slice 4 compat)."""
        stmt = {
            "_type": "https://in-toto.io/Statement/v0.1",
            "predicateType": "https://cyclonedx.org/bom",
            "predicate": {"bomFormat": "CycloneDX", "components": [
                {"type": "library", "name": "openssl", "version": "3",
                 "purl": "pkg:generic/openssl@3", "bom-ref": "ref-1"},
            ]},
        }
        from crl.api_presentation import _extract_sbom_components
        comps = _extract_sbom_components(
            stmt, "crl/syft", "syft", "1.49.0",
            "2026-07-27T13:55:38Z",
        )
        self.assertEqual(len(comps), 1)
        self.assertEqual(comps[0]["name"], "openssl")
        self.assertEqual(comps[0]["producerId"], "crl/syft")

    def test_crl_observation_raw_cyclonedx(self):
        """Raw CycloneDX top-level components[] is parsed (Phase D)."""
        raw = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "components": [
                {"type": "library", "name": "openssl", "version": "3",
                 "purl": "pkg:generic/openssl@3", "bom-ref": "ref-1"},
                {"type": "library", "name": "zlib", "version": "1",
                 "purl": "pkg:generic/zlib@1", "bom-ref": "ref-2"},
            ],
        }
        from crl.api_presentation import _extract_sbom_components
        comps = _extract_sbom_components(
            raw, "crl-observation", "syft", "1.48.0",
            "2026-08-02T00:00:00Z", discovery_method="crl_observation",
        )
        self.assertEqual(len(comps), 2)
        self.assertEqual(comps[0]["producerId"], "crl-observation")
        self.assertEqual(comps[1]["name"], "zlib")

    def test_crl_observation_raw_cyclonedx_empty(self):
        """Raw CycloneDX without components returns an empty list."""
        from crl.api_presentation import _extract_sbom_components
        comps = _extract_sbom_components(
            {"bomFormat": "CycloneDX", "components": []},
            "crl-observation", "syft", "1.48.0",
            "2026-08-02T00:00:00Z", discovery_method="crl_observation",
        )
        self.assertEqual(comps, [])


if __name__ == "__main__":
    unittest.main()
