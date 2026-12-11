from __future__ import annotations

import base64
import hashlib
import json
import os
import sqlite3
import tempfile
import unittest
from unittest import mock

from crl import database
from crl import per_evidence_verification as pev
from crl.object_store import ObjectStore

BASIS = ("p", "s", "k", "a")
BASIS_JSON = {
    "precisePolicyDigest": "p",
    "signerId": "s",
    "publicKeySha256": "k",
    "trustAnchorDigest": "a",
}
REPOSITORY = "oci://h/team/r"
ARTIFACT_DIGEST_HEX = "a" * 64


def _seed(conn: sqlite3.Connection) -> None:
    conn.execute(
        "INSERT INTO applications (id, slug, display_name, created_at) "
        "VALUES ('app','app','app','2026-01-01T00:00:00+00:00')")
    conn.execute(
        "INSERT INTO artifacts (id, application_id, repository_uri, "
        "digest_algorithm, digest_hex, artifact_kind) "
        "VALUES ('art','app',?, 'sha256', ?, 'image')",
        (REPOSITORY, ARTIFACT_DIGEST_HEX))
    conn.execute(
        "INSERT INTO operations (id, operation_type, target_kind, target_uri, "
        "target_id, request_json, requested_by, idempotency_key, status, "
        "created_at, queued_at, updated_at) VALUES ('op-scope', "
        "'sync-repository-selection','ociRepository',?,'art','{}','test',"
        "'scope','succeeded','x','x','x')", (REPOSITORY,))
    conn.execute(
        "INSERT INTO scope_repositories (repository_uri, adapter_id, "
        "application, managed_at, source_operation_id, status) "
        "VALUES (?, 'oci.default','app','x','op-scope','active')",
        (REPOSITORY,))


def _bundle() -> tuple[bytes, str, str]:
    raw = b"statement"
    envelope = json.dumps({
        "mediaType": pev.BUNDLE_MEDIA_TYPE,
        "dsseEnvelope": {
            "payload": base64.b64encode(raw).decode("ascii"),
        },
    }).encode()
    return envelope, hashlib.sha256(envelope).hexdigest(), \
        hashlib.sha256(raw).hexdigest()


def _request(envelope: bytes, statement_sha: str) -> dict:
    return {
        "protocolVersion": "1", "requestId": "op",
        "kind": "external-bundle",
        "object": {
            "mediaType": pev.BUNDLE_MEDIA_TYPE,
            "encoding": "base64",
            "bytes": base64.b64encode(envelope).decode("ascii"),
            "sha256": hashlib.sha256(envelope).hexdigest(),
            "sizeBytes": len(envelope),
        },
        "statement": {
            "predicateType": "https://cyclonedx.org/bom",
            "sha256": statement_sha,
        },
        "subject": {
            "repositoryUri": REPOSITORY,
            "digest": "sha256:" + ARTIFACT_DIGEST_HEX,
        },
    }


class TerminalObjectRecheckTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmp.name, "crl.db")
        conn = database.connect(self.db_path)
        database.migrate(conn)
        _seed(conn)
        self.envelope, self.envelope_sha, self.statement_sha = _bundle()
        store = ObjectStore(os.path.join(self.tmp.name, "objects"))
        store.put(self.envelope, self.envelope_sha)
        conn.execute(
            "INSERT INTO evidence_records (id, artifact_id, application_id, "
            "subject_kind, subject_uri, subject_digest_algorithm, "
            "subject_digest_hex, predicate_type, producer_id, discovery_method, "
            "envelope_sha256, envelope_size_bytes, envelope_storage_uri, "
            "statement_sha256, statement_size_bytes, statement_storage_uri, "
            "statement_media_type, observed_at, last_seen_at, status, "
            "summary_json) VALUES ('ev','art','app','ociArtifact',?,'sha256',?,"
            "'https://cyclonedx.org/bom','vendor','oci_referrers',?,?,?,?,1,?,"
            "'application/json','2026-01-01T00:00:00+00:00',"
            "'2026-01-01T00:00:00+00:00','discovered_unverified','{}')",
            (REPOSITORY, ARTIFACT_DIGEST_HEX, self.envelope_sha,
             len(self.envelope), "objects://sha256/" + self.envelope_sha,
             self.statement_sha, "objects://sha256/" + self.envelope_sha))
        conn.execute(
            "INSERT INTO operations (id, operation_type, target_kind, "
            "target_uri, target_digest, target_id, request_json, requested_by, "
            "idempotency_key, status, attempt_count, lease_token, "
            "lease_expires_at, created_at, queued_at, updated_at) "
            "VALUES ('op','verify-evidence','evidence',?,?,'art',?,'test',"
            "'key','running',1,'lease','2999-01-01T00:00:00+00:00','x','x','x')",
            (REPOSITORY, "sha256:" + self.statement_sha,
             json.dumps({
                 "operationType": "verify-evidence",
                 "target": {
                     "kind": "evidence", "artifactId": "art",
                     "evidenceId": "ev", "repositoryUri": REPOSITORY,
                     "digest": "sha256:" + self.statement_sha,
                 },
                 "verificationRequest": _request(
                     self.envelope, self.statement_sha),
                 "expectedBasis": BASIS_JSON,
             })))
        conn.commit()
        conn.close()

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _worker(self):
        from crl.worker import Worker
        config = type("Config", (), {
            "objects_dir": os.path.join(self.tmp.name, "objects"),
            "verifier_url": "https://verifier.internal:4961",
            "verifier_token": "token",
            "evidence_verifier_timeout_seconds": 30,
            "sync_max_response_bytes": 1 << 20,
            "expected_precise_policy_digest": "p",
            "expected_signer_id": "s",
            "expected_public_key_sha256": "k",
            "expected_trust_anchor_digest": "a",
        })()
        worker = Worker.__new__(Worker)
        worker._db_path = self.db_path
        worker._config = config
        return worker

    def _claimed(self) -> dict:
        return {
            "id": "op", "target_id": "art", "target_uri": REPOSITORY,
            "target_digest": "sha256:" + self.statement_sha,
            "attempt_count": 1, "lease_token": "lease",
        }

    def _record(self) -> dict:
        return {
            "evidence_id": "ev", "artifact_id": "art", "operation_id": "op",
            "attempt_scope": "single", "kind": "external-bundle",
            "status": "verified", "signature_object_sha256": self.envelope_sha,
            "subject": REPOSITORY + "@sha256:" + ARTIFACT_DIGEST_HEX,
            "predicate_type": "https://cyclonedx.org/bom",
            "producer_id": "vendor",
            "statement_sha256": self.statement_sha,
            "precise_policy_digest": "p", "signer_id": "s",
            "public_key_sha256": "k", "trust_anchor_digest": "a",
            "details": {"objectSizeBytes": len(self.envelope)},
            "verified_at": "x",
        }

    def test_object_change_downgrades_receipt_to_execution_error(self) -> None:
        worker = self._worker()
        result = {"per_evidence_records": [self._record()]}
        with database.open_connection(self.db_path) as conn:
            conn.execute(
                "UPDATE evidence_records SET envelope_sha256 = ? WHERE id='ev'",
                ("0" * 64,))
            code = worker._verify_evidence_terminal_recheck(
                conn, self._claimed(), result)
        self.assertIsNotNone(code)
        self.assertEqual(
            result["per_evidence_records"][0]["status"], "execution_error")
        self.assertIsNone(result["per_evidence_records"][0]["verified_at"])

    def test_unchanged_object_passes_recheck(self) -> None:
        worker = self._worker()
        result = {"per_evidence_records": [self._record()]}
        with database.open_connection(self.db_path) as conn:
            self.assertIsNone(worker._verify_evidence_terminal_recheck(
                conn, self._claimed(), result))
        self.assertEqual(
            result["per_evidence_records"][0]["status"], "verified")

    def test_missing_membership_downgrades_after_call(self) -> None:
        worker = self._worker()
        result = {"per_evidence_records": [self._record()]}
        with database.open_connection(self.db_path) as conn:
            conn.execute(
                "DELETE FROM scope_repositories WHERE repository_uri=?",
                (REPOSITORY,))
            code = worker._verify_evidence_terminal_recheck(
                conn, self._claimed(), result)
        self.assertEqual(code, "evidence_identity_changed_in_flight")


class ScopeInactiveInflightTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmp.name, "crl.db")
        conn = database.connect(self.db_path)
        database.migrate(conn)
        _seed(conn)
        conn.execute(
            "UPDATE scope_repositories SET status='inactive' "
            "WHERE repository_uri=?", (REPOSITORY,))
        self.envelope, self.envelope_sha, self.statement_sha = _bundle()
        ObjectStore(os.path.join(self.tmp.name, "objects")).put(
            self.envelope, self.envelope_sha)
        conn.execute(
            "INSERT INTO evidence_records (id, artifact_id, application_id, "
            "subject_kind, subject_uri, subject_digest_algorithm, "
            "subject_digest_hex, predicate_type, producer_id, discovery_method, "
            "envelope_sha256, envelope_size_bytes, envelope_storage_uri, "
            "statement_sha256, statement_size_bytes, statement_storage_uri, "
            "statement_media_type, observed_at, last_seen_at, status, "
            "summary_json) VALUES ('ev','art','app','ociArtifact',?,'sha256',?,"
            "'https://cyclonedx.org/bom','vendor','oci_referrers',?,?,?,?,1,?,"
            "'application/json','2026-01-01T00:00:00+00:00',"
            "'2026-01-01T00:00:00+00:00','discovered_unverified','{}')",
            (REPOSITORY, ARTIFACT_DIGEST_HEX, self.envelope_sha,
             len(self.envelope), "objects://sha256/" + self.envelope_sha,
             self.statement_sha, "objects://sha256/" + self.envelope_sha))
        conn.commit()
        conn.close()

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _insert(self, status: str, lease_expires_at: str | None) -> None:
        request = json.dumps({
            "operationType": "verify-evidence",
            "target": {
                "kind": "evidence", "artifactId": "art",
                "evidenceId": "ev", "repositoryUri": REPOSITORY,
                "digest": "sha256:" + self.statement_sha,
            },
            "verificationRequest": _request(
                self.envelope, self.statement_sha),
            "expectedBasis": BASIS_JSON,
        })
        with database.open_connection(self.db_path) as conn:
            conn.execute(
                "INSERT INTO operations (id, operation_type, target_kind, "
                "target_uri, target_digest, target_id, request_json, "
                "requested_by, idempotency_key, status, attempt_count, "
                "lease_token, lease_expires_at, created_at, queued_at, "
                "updated_at) VALUES ('op-inflight','verify-evidence',"
                "'evidence',?,?,'art',?,'test','inflight',?,1,'OLD',?,"
                "'2026-01-01T00:00:00+00:00','2026-01-01T00:00:00+00:00',"
                "'2026-01-01T00:00:00+00:00')",
                (REPOSITORY, "sha256:" + self.statement_sha, request, status,
                 lease_expires_at))
            conn.commit()

    def _worker(self):
        from crl.worker import Worker
        config = type("Config", (), {
            "objects_dir": os.path.join(self.tmp.name, "objects"),
            "verifier_url": "https://verifier.internal:4961",
            "verifier_token": "token",
            "evidence_verifier_timeout_seconds": 30,
            "sync_max_response_bytes": 1 << 20,
            "expected_precise_policy_digest": "p",
            "expected_signer_id": "s",
            "expected_public_key_sha256": "k",
            "expected_trust_anchor_digest": "a",
        })()
        worker = Worker.__new__(Worker)
        worker._db_path = self.db_path
        worker._config = config
        return worker

    def test_recovery_only_requires_membership(self) -> None:
        self._insert("running", "2000-01-01T00:00:00+00:00")
        with database.open_connection(self.db_path) as conn:
            claimed = __import__(
                "crl.operations.queue", fromlist=["claim_next"]
            ).claim_next(conn, "w", 60)
        self.assertIsNotNone(claimed)
        self.assertTrue(claimed["recovered"])
        with mock.patch("crl.verifier_client.VerifierClient") as client:
            client.return_value.verify_evidence.return_value = {
                "status": "verified", "error_code": None,
                "error_message": None,
                "trust": dict(BASIS_JSON),
            }
            result = self._worker()._handle_verify_evidence(claimed)
        self.assertEqual(result["status"], "succeeded")

    def test_first_claim_inactive_fails_before_call(self) -> None:
        self._insert("queued", None)
        with database.open_connection(self.db_path) as conn:
            claimed = __import__(
                "crl.operations.queue", fromlist=["claim_next"]
            ).claim_next(conn, "w", 60)
        self.assertFalse(claimed["recovered"])
        with mock.patch("crl.verifier_client.VerifierClient") as client:
            result = self._worker()._handle_verify_evidence(claimed)
            client.assert_not_called()
        self.assertEqual(result["error_code"], "repository_inactive")
        self.assertNotIn("per_evidence_records", result)


if __name__ == "__main__":
    unittest.main()
