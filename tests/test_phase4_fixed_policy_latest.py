"""
External-Origin Phase 4 — "latest fixed-policy" single-row determinism (P1-5).

Migration 020 allows a fixed-policy row per (artifact, verifier, policy,
verified_at), so two rows with the SAME verified_at but opposite statuses are
legal.  Every "latest fixed-policy" read point must resolve that tie on a
single line (``verified_at DESC, id DESC``) — never by ``MAX(verified_at)``
stitching, which can select both sides of the pair.  These tests lock the
API filter/list/detail, eligibility gap and policy facts to one authoritative
row and prove vendor rows never shadow or inject a standard result.
"""

import http.client
import json
import os
import tempfile
import threading
import time
import unittest
from pathlib import Path

from crl.database import connect, migrate
from crl.evidence_importer import _upsert_verification_record
from crl.operation_eligibility import _verification_gap
from crl.policy import load_artifact_policy_facts

HARBOR_ORIGIN = "http://harbor.crl:5080"
REPO = "oci://harbor.crl:5080/target-v3-cicd/target-v3-cicd"
DIGEST_X = "a" * 64
DIGEST_Y = "b" * 64
SAME_AT = "2026-01-01T00:00:00Z"


def _base_config(data_dir: str) -> dict:
    return {
        "data_dir": data_dir,
        "listen_host": "127.0.0.1",
        "listen_port": 8080,
        "gitea_base_url": "http://gitea.crl:3000",
        "harbor_base_url": "http://harbor.crl:5080",
        "signer_url": "http://signer.example:8090",
        "verifier_url": "http://verifier.example:8091",
        "trivy_server_url": "http://trivy-server.example:4954",
        "sync_interval_seconds": 300,
        "request_timeout_seconds": 30,
        "max_body_bytes": 1048576,
        "max_object_bytes": 104857600,
        "operation_timeout_seconds": 3600,
        "sync": {"page_size": 50, "max_pages": 100, "max_response_bytes": 4194304,
                 "max_attempts": 3, "retry_base_seconds": 1, "retry_max_seconds": 30,
                 "applications": [
                     {"slug": "target-v3-cicd", "display_name": "Target v3 CICD",
                      "gitea_repositories": [],
                      "harbor_repositories": []}]},
        "evidence": {"enabled": True, "max_referrers_pages": 20,
                     "max_referrers_per_page": 100, "max_manifest_bytes": 1048576,
                     "max_blob_bytes": 16777216,
                     "max_total_blob_bytes_per_artifact": 67108864,
                     "max_evidence_per_artifact": 50,
                     "allow_cosign_legacy_fallback": True,
                     "verifier_timeout_seconds": 30, "oci_repositories": [],
                     "harbor_registry": {
                         "registry_base_url": "http://harbor.crl:5080",
                         "registry_origin": "http://harbor.crl:5080",
                         "allow_http": True,
                         "auth": {"type": "basic", "username_env": "OCI_USER",
                                  "password_env": "OCI_PASS"}}},
        "operations": {"enabled": True, "worker_id": "w", "lease_seconds": 300,
                       "heartbeat_interval_seconds": 30,
                       "stale_running_after_seconds": 900, "max_attempts": 1,
                       "max_events_per_operation": 200, "max_event_message_bytes": 2048,
                       "max_result_json_bytes": 65536, "tool_timeout_seconds": 10,
                       "tool_output_max_bytes": 16777216,
                       "allow_tool_operations": False,
                       "allowed_operation_types": ["verify-evidence"],
                       "gitea_dispatch": {"enabled": False, "timeout_seconds": 30,
                                          "repositories": []}},
        "trusted_upstreams": [],
        "trusted_vendors": [],
    }


def _insert_artifact(conn, artifact_id, digest):
    conn.execute(
        "INSERT OR IGNORE INTO artifacts (id, repository_uri, digest_algorithm, "
        " digest_hex, artifact_kind) VALUES (?, ?, 'sha256', ?, 'image')",
        (artifact_id, REPO, digest),
    )


def _insert_evidence(conn, artifact_id, predicate):
    stmt = ("c" * 64) + predicate[-4:]
    ev_id = f"ev-{artifact_id}-sbom"
    conn.execute(
        "INSERT OR IGNORE INTO evidence_records "
        "(id, artifact_id, application_id, subject_kind, subject_uri, "
        " subject_digest_algorithm, subject_digest_hex, predicate_type, "
        " producer_id, producer_name, producer_version, discovery_method, "
        " referrer_digest, referrer_media_type, envelope_sha256, "
        " envelope_size_bytes, envelope_storage_uri, statement_sha256, "
        " statement_size_bytes, statement_storage_uri, statement_media_type, "
        " observed_at, last_seen_at, status, summary_json, signature_profile) "
        "VALUES (?, ?, NULL, 'ociArtifact', ?, 'sha256', ?, ?, "
        " 'crl/trusted-build', 'tb', '1.0', 'oci_referrers', NULL, NULL, ?, "
        " 10, ?, ?, 10, ?, 'application/json', ?, ?, 'verified', '{}', 'crl-signed')",
        (ev_id, artifact_id, REPO, "a" * 64, predicate,
         stmt, "objects://sha256/", stmt, stmt,
         SAME_AT, SAME_AT),
    )
    return ev_id


def _insert_fixed(conn, rid, artifact_id, status, verified_at,
                  trust_policy_digest="sha256:tp", verifier_id="crl-verifier"):
    conn.execute(
        "INSERT INTO verification_records (id, artifact_id, verifier_id, "
        " verifier_url_origin, trust_policy_digest, verification_kind, "
        " trust_anchor_digest, status, verified_at, details_json) "
        "VALUES (?, ?, ?, 'http://verifier.example:8091', "
        " ?, 'fixed-policy', ?, ?, ?, '{}')",
        (rid, artifact_id, verifier_id, trust_policy_digest,
         trust_policy_digest, status, verified_at),
    )


def _insert_vendor(conn, rid, artifact_id, status, verified_at):
    conn.execute(
        "INSERT INTO verification_records (id, artifact_id, verifier_id, "
        " verifier_url_origin, trust_policy_digest, verification_kind, "
        " subject_referrer_digest, vendor_id, public_key_sha256, "
        " trust_anchor_digest, status, verified_at, details_json) "
        "VALUES (?, ?, 'crl-vendor-cosign-3.1.2', 'local://cosign', '', "
        " 'vendor-signature', ?, 'acme-v1', ?, ?, ?, ?, '{}')",
        (rid, artifact_id, "sha256:" + "d" * 64, "sha256:" + "e" * 64,
         "0" * 64, status, verified_at),
    )


class FixedPolicyLatestDeterminismTests(unittest.TestCase):
    """Direct (non-HTTP) consistency for gap + policy facts."""

    def setUp(self):
        self._conn = connect(":memory:")
        migrate(self._conn)
        _insert_artifact(self._conn, "art-x", DIGEST_X)
        _insert_artifact(self._conn, "art-y", DIGEST_Y)

    def tearDown(self):
        self._conn.close()

    def _seed_same_time_pair(self):
        # art-x: verified + rejected at the SAME timestamp under DIFFERENT
        # verifiers (both rows legal under uq_fixed_policy_verification_identity)
        # -> verified_at DESC, id DESC makes 'vr-a2' (rejected) authoritative.
        # A newer vendor execution_error row must never shadow it.
        _insert_fixed(self._conn, "vr-a1", "art-x", "verified", SAME_AT,
                      verifier_id="verifier-A")
        _insert_fixed(self._conn, "vr-a2", "art-x", "rejected", SAME_AT,
                      verifier_id="verifier-B")
        _insert_vendor(self._conn, "vs-1", "art-x", "execution_error",
                       "2026-01-02T00:00:00Z")
        # art-y: single verified at an EARLIER time.
        _insert_fixed(self._conn, "vr-b1", "art-y", "verified",
                      "2025-12-01T00:00:00Z")
        self._conn.commit()

    def test_eligibility_gap_uses_single_row(self):
        self._seed_same_time_pair()
        self.assertEqual(_verification_gap(self._conn, "art-x")["status"],
                         "rejected")
        self.assertEqual(_verification_gap(self._conn, "art-y")["status"],
                         "verified")

    def test_policy_facts_latest_is_rejected(self):
        self._seed_same_time_pair()
        facts = load_artifact_policy_facts(self._conn, "art-x")
        self.assertIsNotNone(facts)
        self.assertEqual(len(facts["verifications"]), 2)
        # Ordered verified_at DESC, id DESC -> rejected first.
        self.assertEqual(facts["verifications"][0]["status"], "rejected")

    def test_same_verified_at_different_verifier_policy_kept_distinct(self):
        self._seed_same_time_pair()
        # A third row at the SAME time under yet another verifier/policy is a
        # legal distinct row; verified_at DESC, id DESC deterministically picks
        # the highest id ('vr-a9' -> verified) — never both sides.
        _insert_fixed(self._conn, "vr-a9", "art-x", "verified", SAME_AT,
                      trust_policy_digest="sha256:other",
                      verifier_id="verifier-C")
        self._conn.commit()
        self.assertEqual(_verification_gap(self._conn, "art-x")["status"],
                         "verified")


class FixedPolicyLatestApiTests(unittest.TestCase):
    """End-to-end HTTP consistency: filter/list/detail."""

    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmpdir.name)
        self._data_dir = str(self.tmp / "data")
        Path(self._data_dir).mkdir(parents=True, exist_ok=True)
        self._db_path = str(self.tmp / "crl.db")
        self._conn = connect(self._db_path)
        migrate(self._conn)

        _insert_artifact(self._conn, "art-x", DIGEST_X)
        _insert_artifact(self._conn, "art-y", DIGEST_Y)
        _insert_evidence(self._conn, "art-x", "https://cyclonedx.org/bom")
        # art-x: same-time verified+rejected pair (different verifiers) ->
        # latest is rejected.
        _insert_fixed(self._conn, "vr-a1", "art-x", "verified", SAME_AT,
                      verifier_id="verifier-A")
        _insert_fixed(self._conn, "vr-a2", "art-x", "rejected", SAME_AT,
                      verifier_id="verifier-B")
        _insert_vendor(self._conn, "vs-1", "art-x", "execution_error",
                       "2026-01-02T00:00:00Z")
        # art-y: single verified.
        _insert_fixed(self._conn, "vr-b1", "art-y", "verified",
                      "2025-12-01T00:00:00Z")
        self._conn.commit()

        config_path = self.tmp / "config.json"
        config_path.write_text(json.dumps(_base_config(self._data_dir)),
                               encoding="utf-8")
        os.environ.setdefault("CRL_ADMIN_TOKEN", "test-admin-token-123")

        from crl.api import _load_static_files, create_server
        from crl.config import load_config
        _load_static_files()
        self._config = load_config(str(config_path))
        self._config.listen_port = 0
        self._server = create_server(self._config, self._db_path)
        self._thread = threading.Thread(target=self._server.serve_forever,
                                        daemon=True)
        self._thread.start()
        time.sleep(0.05)
        self._port = self._server.server_address[1]

    def tearDown(self):
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2)
        self._conn.close()
        self._tmpdir.cleanup()

    def _get(self, path: str) -> tuple[int, dict]:
        conn = http.client.HTTPConnection("127.0.0.1", self._port, timeout=5)
        try:
            conn.request("GET", path)
            resp = conn.getresponse()
            data = resp.read().decode("utf-8")
            return resp.status, json.loads(data)
        finally:
            conn.close()

    def test_status_filter_never_double_matches(self):
        status, body = self._get("/api/v1/trust/artifacts?status=verified")
        self.assertEqual(status, 200)
        ids = {item["artifactId"] for item in body["items"]}
        self.assertNotIn("art-x", ids, "art-x latest is rejected")
        self.assertIn("art-y", ids)

        status, body = self._get("/api/v1/trust/artifacts?status=rejected")
        self.assertEqual(status, 200)
        ids = {item["artifactId"] for item in body["items"]}
        self.assertIn("art-x", ids)
        self.assertNotIn("art-y", ids)

    def test_list_latest_verification_single_row(self):
        status, body = self._get("/api/v1/trust/artifacts")
        self.assertEqual(status, 200)
        by_id = {item["artifactId"]: item["latestVerification"]
                 for item in body["items"]}
        self.assertEqual(by_id["art-x"]["status"], "rejected")
        self.assertEqual(by_id["art-y"]["status"], "verified")

    def test_evidence_list_latest_is_rejected(self):
        status, body = self._get("/api/v1/evidence")
        self.assertEqual(status, 200)
        item = body["items"][0]
        self.assertEqual(item["latestVerification"]["status"], "rejected")

    def test_evidence_detail_verifications_ordered(self):
        status, body = self._get("/api/v1/evidence")
        self.assertEqual(status, 200)
        evidence_id = body["items"][0]["id"]
        status, detail = self._get(f"/api/v1/evidence/{evidence_id}")
        self.assertEqual(status, 200)
        # verifications are fixed-policy only and ordered latest-first.
        self.assertEqual(detail["verificationHistory"][0]["status"], "rejected")


class ImporterFixedPolicyUpsertRetiredTests(unittest.TestCase):
    def test_upsert_is_rejected_with_zero_write(self):
        from crl.evidence_importer import LegacyVerificationRetired
        conn = connect(":memory:")
        migrate(conn)
        _insert_artifact(conn, "art-x", DIGEST_X)
        with self.assertRaises(LegacyVerificationRetired) as ctx:
            _upsert_verification_record(conn, {
                "id": "vr-imp", "artifact_id": "art-x", "evidence_id": None,
                "verifier_id": "crl-verifier",
                "verifier_url_origin": "http://verifier.example:8091",
                "trust_policy_digest": "sha256:deadbeef", "status": "verified",
                "verified_at": SAME_AT, "error_code": None, "error_message": None,
                "details_json": "{}",
            })
        self.assertEqual(ctx.exception.code, "legacy_verification_retired")
        row = conn.execute(
            "SELECT COUNT(*) AS n FROM verification_records").fetchone()
        self.assertEqual(row["n"], 0)
        conn.close()


if __name__ == "__main__":
    unittest.main()
