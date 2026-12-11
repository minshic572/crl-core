"""AUD-PEV-LEASE-LOST-FINALIZE: independent lease-loss injection.

The old Worker claims an Operation, then loses custody to a new owner before
its terminal transaction.  ``finish_operation`` must reject the stale lease and
the whole terminal transaction must roll back: zero fact rows, zero terminal
state, zero events and zero object-store writes.  The new owner keeps the
Operation and can still finish it.

The control disables the lease check and shows the same injection commits the
fact projection — proving the rollback (not the fixture) is load-bearing.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import tempfile
import types
import unittest
import unittest.mock

from crl import database
from crl.database import open_connection
from crl.object_store import ObjectStore
from crl.operations.queue import finish_operation
from crl.worker import Worker

URI = "oci://h/team/r"
DIGEST_HEX = "a" * 64
DIGEST = "sha256:" + DIGEST_HEX
ARTIFACT_ID = "art-lease"
EVIDENCE_ID = "ev-lease"
OP_ID = "op-lease"
ENVELOPE = b"lease-envelope"
ENVELOPE_SHA = hashlib.sha256(ENVELOPE).hexdigest()


def _seed(conn: sqlite3.Connection) -> None:
    conn.execute(
        "INSERT INTO operations (id, operation_type, target_kind, target_uri, "
        "request_json, requested_by, idempotency_key, status, created_at, "
        "queued_at, updated_at) VALUES ('op-seed', "
        "'sync-repository-selection', 'ociRepository', 'selection', '{}', "
        "'test', 'seed-key', 'succeeded', '2026-01-01T00:00:00+00:00', "
        "'2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00')")
    conn.execute(
        "INSERT INTO scope_repositories (repository_uri, adapter_id, "
        "application, managed_at, source_operation_id, status) VALUES "
        "(?, 'oci.default', 'app', '2026-01-01T00:00:00+00:00', 'op-seed', "
        "'active')",
        (URI,),
    )
    conn.execute(
        "INSERT INTO artifacts (id, repository_uri, digest_algorithm, "
        "digest_hex, artifact_kind) VALUES (?, ?, 'sha256', ?, 'ociImage')",
        (ARTIFACT_ID, URI, DIGEST_HEX),
    )
    conn.execute(
        "INSERT INTO evidence_records (id, artifact_id, subject_kind, "
        "subject_uri, subject_digest_algorithm, subject_digest_hex, "
        "predicate_type, producer_id, discovery_method, envelope_sha256, "
        "envelope_size_bytes, envelope_storage_uri, statement_sha256, "
        "statement_size_bytes, statement_storage_uri, statement_media_type, "
        "observed_at, last_seen_at, status, summary_json) VALUES (?, ?, "
        "'ociArtifact', ?, 'sha256', ?, 'https://cyclonedx.org/bom', "
        "'crl-observation', 'crl_observation', ?, ?, ?, ?, ?, ?, "
        "'application/json', '2026-01-01T00:00:00+00:00', "
        "'2026-01-01T00:00:00+00:00', 'discovered_unverified', '{}')",
        (EVIDENCE_ID, ARTIFACT_ID, URI, DIGEST_HEX, ENVELOPE_SHA,
         len(ENVELOPE), "objects://sha256/" + ENVELOPE_SHA, ENVELOPE_SHA,
         len(ENVELOPE), "objects://sha256/" + ENVELOPE_SHA),
    )
    request_json = json.dumps({
        "operationType": "verify-evidence",
        "target": {
            "kind": "evidence", "artifactId": ARTIFACT_ID,
            "evidenceId": EVIDENCE_ID, "repositoryUri": URI,
            "digest": "sha256:" + ENVELOPE_SHA,
        },
        "verificationRequest": {
            "kind": "external-bundle",
            "object": {
                "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
                "sha256": ENVELOPE_SHA, "sizeBytes": len(ENVELOPE),
            },
            "statement": {
                "sha256": ENVELOPE_SHA,
                "predicateType": "https://cyclonedx.org/bom",
            },
            "subject": {
                "repositoryUri": URI, "digest": "sha256:" + DIGEST_HEX,
            },
        },
        "expectedBasis": {
            "precisePolicyDigest": "p", "signerId": "s",
            "publicKeySha256": "k", "trustAnchorDigest": "a",
        },
    })
    conn.execute(
        "INSERT INTO operations (id, operation_type, target_kind, target_uri, "
        "target_digest, target_id, request_json, requested_by, "
        "idempotency_key, status, lease_token, worker_id, lease_expires_at, "
        "created_at, queued_at, started_at, updated_at) VALUES (?, "
        "'verify-evidence', 'evidence', ?, ?, ?, ?, 'test', 'lease-key', "
        "'running', 'OLD', 'w1', '2999-01-01T00:00:00+00:00', "
        "'2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00', "
        "'2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00')",
        (OP_ID, URI, "sha256:" + ENVELOPE_SHA, ARTIFACT_ID, request_json),
    )
    conn.commit()


def _claimed() -> dict:
    return {
        "id": OP_ID,
        "operation_type": "verify-evidence",
        "target_kind": "evidence",
        "target_id": ARTIFACT_ID,
        "target_uri": URI,
        "target_digest": "sha256:" + ENVELOPE_SHA,
        "lease_token": "OLD",
    }


def _verification_result() -> dict:
    return {
        "status": "succeeded",
        "result_json": "{}",
        "event_message": "per-evidence verification recorded",
        "event_details_json": "{}",
        "per_evidence_records": [{
            "evidence_id": EVIDENCE_ID,
            "artifact_id": ARTIFACT_ID,
            "operation_id": OP_ID,
            "attempt_scope": "single",
            "kind": "external-bundle",
            "status": "verified",
            "subject": URI + "@sha256:" + DIGEST_HEX,
            "predicate_type": "https://cyclonedx.org/bom",
            "producer_id": "crl-observation",
            "statement_sha256": ENVELOPE_SHA,
            "signature_object_sha256": ENVELOPE_SHA,
            "error_code": None,
            "error_message": None,
            "details": {"objectSizeBytes": len(ENVELOPE)},
            "verified_at": "2026-01-01T00:00:05+00:00",
            "precise_policy_digest": "p",
            "signer_id": "s",
            "public_key_sha256": "k",
            "trust_anchor_digest": "a",
        }],
    }


class LeaseLostFinalizeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db_path = os.path.join(self.tmp.name, "crl.db")
        self.objects_dir = os.path.join(self.tmp.name, "objects")
        conn = database.connect(self.db_path)
        database.migrate(conn)
        _seed(conn)
        conn.close()
        ObjectStore(self.objects_dir).put(ENVELOPE, ENVELOPE_SHA)

    def _worker(self) -> Worker:
        config = types.SimpleNamespace(
            ops_enabled=True,
            ops_allowed_operation_types=["verify-evidence"],
            ops_allow_tool_operations=False,
            ops_signing_enabled=False,
            ops_gitea_dispatch_enabled=False,
            trusted_vendors=[],
            ops_worker_id="w1",
            ops_lease_seconds=300,
            ops_heartbeat_interval_seconds=30,
            ops_stale_running_after_seconds=600,
            ops_max_events_per_operation=100,
            ops_max_result_json_bytes=65536,
            ops_max_event_message_bytes=2048,
            data_dir=self.tmp.name,
            db_path=self.db_path,
            objects_dir=self.objects_dir,
            harbor_origin=None,
            expected_precise_policy_digest="p",
            expected_signer_id="s",
            expected_public_key_sha256="k",
            expected_trust_anchor_digest="a",
        )
        return Worker(config)

    def _takeover(self) -> None:
        with open_connection(self.db_path) as conn:
            updated = conn.execute(
                "UPDATE operations SET lease_token = 'NEW-OWNER', "
                "worker_id = 'w2' WHERE id = ? AND lease_token = 'OLD'",
                (OP_ID,),
            )
            self.assertEqual(updated.rowcount, 1)
            conn.commit()

    def _operation_row(self) -> dict:
        with open_connection(self.db_path) as conn:
            return dict(conn.execute(
                "SELECT status, lease_token, worker_id, error_code, "
                "result_json, result_object_sha256, finished_at "
                "FROM operations WHERE id = ?", (OP_ID,)).fetchone())

    def _counts(self) -> dict:
        with open_connection(self.db_path) as conn:
            return {
                table: conn.execute(
                    f"SELECT COUNT(*) AS n FROM {table}").fetchone()["n"]
                for table in (
                    "evidence_verification_records", "operation_events")
            }

    def _object_files(self) -> list[str]:
        found: list[str] = []
        for dirpath, _dirs, files in os.walk(self.objects_dir):
            for name in files:
                found.append(os.path.join(dirpath, name))
        return found

    def _run_old_worker(self, worker: Worker) -> tuple[int, dict]:
        captured: dict = {}

        def handler(claimed):
            self._takeover()
            captured.update(self._operation_row())
            return _verification_result()

        worker._handle_verify_evidence = handler
        return worker._execute(_claimed()), captured

    def test_lease_lost_finalize_writes_nothing_and_new_owner_finishes(self):
        worker = self._worker()
        before_counts = self._counts()
        before_objects = self._object_files()
        self.assertEqual(before_counts["evidence_verification_records"], 0)

        exit_code, after_takeover = self._run_old_worker(worker)

        self.assertEqual(exit_code, 1)
        self.assertEqual(self._operation_row(), after_takeover)
        self.assertEqual(after_takeover["status"], "running")
        self.assertEqual(after_takeover["lease_token"], "NEW-OWNER")
        self.assertIsNone(after_takeover["finished_at"])
        self.assertEqual(self._counts(), before_counts)
        self.assertEqual(self._object_files(), before_objects)

        with open_connection(self.db_path) as conn:
            self.assertTrue(finish_operation(
                conn, OP_ID, "NEW-OWNER", "succeeded",
                result_json="{}", event_message="new owner finished"))
            conn.commit()
        final = self._operation_row()
        self.assertEqual(final["status"], "succeeded")
        self.assertIsNone(final["lease_token"])

    def test_control_without_lease_check_commits_fact_projection(self):
        worker = self._worker()
        before_op = self._operation_row()

        def no_lease_check(*_args, **_kwargs):
            return True

        with unittest.mock.patch(
                "crl.operations.queue.finish_operation", no_lease_check), \
                unittest.mock.patch.object(
                    Worker, "_lease_still_owned", return_value=True):
            exit_code, after_takeover = self._run_old_worker(worker)

        self.assertEqual(exit_code, 0)
        self.assertEqual(self._counts()["evidence_verification_records"], 1)
        self.assertEqual(self._operation_row(), after_takeover)
        self.assertNotEqual(after_takeover, before_op)
        self.assertEqual(after_takeover["status"], "running")
        self.assertEqual(after_takeover["lease_token"], "NEW-OWNER")
        self.assertFalse(ObjectStore(self.objects_dir).exists("b" * 64))


if __name__ == "__main__":
    unittest.main()
