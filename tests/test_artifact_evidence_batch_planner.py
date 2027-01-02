"""CE-SHARED-GATE-BATCH: the shared inactive creation gate covers batch children.

An active batch plan is created, the repository is then set inactive, and
``materialize_batch`` must converge to zero new child Operations with
Step/Item blocked/skipped — never a partial or failing batch.
"""

from __future__ import annotations

import os
import sqlite3
import tempfile
import unittest
import unittest.mock

from crl import artifact_evidence_batch_coordinator as coordinator_module
from crl.artifact_evidence_batch_coordinator import (
    create_batch_and_parent,
    materialize_batch,
)
from crl.artifact_evidence_batch_planner import compute_batch_plan
from crl.config_v2 import validate_and_build_config_v2
from crl.database import connect, migrate, open_connection
from crl.shared import stable_id
from crl.worker import _V2WorkerConfig

URI = "oci://127.0.0.1:5999/team/app"
ADAPTER_ID = "oci.default"
DIGEST_HEX = "a" * 64
DIGEST = "sha256:" + DIGEST_HEX
APP = "example.com/app"
VERIFIER_TOKEN = "verifier-token-value"
SIGNER_TOKEN = "signer-token-value"
TRIVY_TOKEN = "trivy-token-value"


def _raw_doc(operations: dict) -> dict:
    return {
        "config_version": 2,
        "runtime": {
            "data_dir": "data", "listen_host": "127.0.0.1",
            "listen_port": 8080,
        },
        "limits": {
            "request_timeout_seconds": 5, "max_response_bytes": 1_048_576,
            "max_pages": 4, "page_size": 10, "max_attempts": 2,
        },
        "adapters": [{
            "id": ADAPTER_ID,
            "implementation": "builtin.oci-distribution.v1",
            "registry_origin": "http://127.0.0.1:5999",
            "allow_http": True,
            "registry_credential": {"type": "none"},
            "token_realms": [],
        }],
        "targets": [],
        "verification_policies": [],
        "operations": operations,
    }


def _batch_ops_doc() -> dict:
    return _raw_doc({
        "allowed_operation_types": [
            "generate-artifact-sbom",
            "scan-artifact-vulnerabilities",
            "attest-crl-observation",
            "complete-artifact-evidence-batch",
        ],
        "allow_tool_operations": True,
        "tool": {"trivy_server_url": "http://127.0.0.1:4954"},
        "verifier": {
            "verifier_url": "https://verifier.internal:4961/verifier"},
        "signing": {
            "enabled": True,
            "signer_url": "https://signer.internal:4960/signer",
            "signer_id": "signer-1",
        },
        "artifact_evidence_batches": {"enabled": True},
    })


class BatchHarness:
    def __init__(self, test: unittest.TestCase, raw: dict):
        tmp = tempfile.TemporaryDirectory()
        test.addCleanup(tmp.cleanup)
        self.data_dir = os.path.join(tmp.name, "data")
        os.makedirs(self.data_dir, exist_ok=True)
        self.db_path = os.path.join(self.data_dir, "crl.db")
        self.objects_dir = os.path.join(self.data_dir, "objects")
        self.doc = validate_and_build_config_v2(raw)
        conn = connect(self.db_path)
        migrate(conn)
        conn.close()

    def config(self) -> _V2WorkerConfig:
        return _V2WorkerConfig(
            self.doc, data_dir=self.data_dir, admin_token="",
            raw_config_sha256="a" * 64, raw_document={})

    def seed_scope_and_present_artifact(self) -> str:
        artifact_id = stable_id("art", f"{URI}|{DIGEST_HEX}")
        with open_connection(self.db_path) as conn:
            conn.execute(
                "INSERT INTO operations (id, operation_type, target_kind, "
                "target_uri, request_json, requested_by, idempotency_key, "
                "status, created_at, queued_at, updated_at) VALUES "
                "('op-seed', 'sync-repository-selection', 'ociRepository', "
                "'selection', '{}', 'test', 'seed-key', 'succeeded', "
                "'2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00', "
                "'2026-01-01T00:00:00+00:00')")
            conn.execute(
                "INSERT INTO scope_repositories (repository_uri, adapter_id, "
                "application, managed_at, source_operation_id, status) VALUES "
                "(?, ?, ?, '2026-01-01T00:00:00+00:00', 'op-seed', 'active')",
                (URI, ADAPTER_ID, APP))
            conn.execute(
                "INSERT INTO artifacts (id, repository_uri, digest_algorithm, "
                "digest_hex, artifact_kind, last_seen_at) VALUES (?, ?, "
                "'sha256', ?, 'ociImage', '2026-01-01T00:00:02+00:00')",
                (artifact_id, URI, DIGEST_HEX))
            conn.execute(
                "INSERT INTO repository_observations (id, repository_uri, "
                "adapter_id, observed_at, completeness, baseline_advancing, "
                "detail_code, source_operation_id) VALUES ('ro-1', ?, ?, "
                "'2026-01-01T00:00:01+00:00', 'complete', 1, NULL, 'op-seed')",
                (URI, ADAPTER_ID))
            conn.execute(
                "INSERT INTO tag_observations (id, repository_uri, tag, digest, "
                "observed_at, source_operation_id, source_run_id) VALUES "
                "('to-1', ?, 'latest', ?, '2026-01-01T00:00:01+00:00', "
                "'op-seed', 'ro-1')", (URI, DIGEST))
            conn.commit()
        return artifact_id

    def set_status(self, status: str) -> None:
        with open_connection(self.db_path) as conn:
            conn.execute(
                "UPDATE scope_repositories SET status = ? "
                "WHERE repository_uri = ?", (status, URI))
            conn.commit()

    def create_batch(self, artifact_id: str) -> dict:
        config = self.config()
        with open_connection(self.db_path) as conn:
            plan = compute_batch_plan(
                conn, config, self.objects_dir, "fill-gaps", [artifact_id])
            conn.execute("BEGIN IMMEDIATE")
            try:
                created = create_batch_and_parent(
                    conn, config=config, objects_dir=self.objects_dir,
                    mode="fill-gaps", artifact_ids=[artifact_id],
                    plan_digest=plan["planDigest"],
                    idempotency_key="shared-inactive-batch-key",
                    requested_by="test")
                conn.commit()
            except BaseException:
                conn.rollback()
                raise
        return created

    def child_operations(self, batch_id: str) -> list[dict]:
        with open_connection(self.db_path) as conn:
            rows = conn.execute(
                "SELECT operation_type, status FROM operations "
                "WHERE requested_by = ?", (f"batch:{batch_id}",)).fetchall()
        return [dict(row) for row in rows]

    def steps(self, batch_id: str) -> list[dict]:
        with open_connection(self.db_path) as conn:
            rows = conn.execute(
                "SELECT s.operation_type, s.status, s.reason_code, "
                "s.operation_id, i.status AS item_status, "
                "i.reason_code AS item_reason "
                "FROM artifact_evidence_batch_steps s "
                "JOIN artifact_evidence_batch_items i ON i.id = s.batch_item_id "
                "WHERE i.batch_id = ? ORDER BY s.sequence ASC", (batch_id,)
            ).fetchall()
        return [dict(row) for row in rows]

    def batch(self, batch_id: str) -> dict:
        with open_connection(self.db_path) as conn:
            row = conn.execute(
                "SELECT status, error_code FROM artifact_evidence_batches "
                "WHERE id = ?", (batch_id,)).fetchone()
        return dict(row)

    def operation_counts(self) -> dict:
        with open_connection(self.db_path) as conn:
            return {
                table: conn.execute(
                    f"SELECT COUNT(*) AS n FROM {table}").fetchone()["n"]
                for table in ("operations", "operation_events")
            }


class BatchInactiveGateTests(unittest.TestCase):
    def setUp(self):
        patcher = unittest.mock.patch.dict(os.environ, {
            "CRL_VERIFIER_TOKEN": VERIFIER_TOKEN,
            "CRL_SIGNER_TOKEN": SIGNER_TOKEN,
            "TRIVY_SERVER_TOKEN": TRIVY_TOKEN,
        }, clear=False)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.harness = BatchHarness(self, _batch_ops_doc())
        self.artifact_id = self.harness.seed_scope_and_present_artifact()
        self.config = self.harness.config()

    def test_independent_signature_dependencies(self):
        for mode in ("fill-gaps", "refresh-crl-evidence"):
            with self.subTest(mode=mode), open_connection(self.harness.db_path) as conn:
                plan = compute_batch_plan(conn, self.config, self.harness.objects_dir,
                                          mode, [self.artifact_id])
                self.assertEqual(plan["operationCounts"]["attestCrlObservation"], 2)
                steps = plan["items"][0]["steps"]
                self.assertEqual(len(steps), 4)
                self.assertEqual({
                    step["observationGroup"]: step["dependsOn"] for step in steps
                    if step["action"] == "attest-crl-observation"
                }, {"sbom": ["generate-artifact-sbom"],
                    "vuln": ["scan-artifact-vulnerabilities"]})

    def test_signature_groups_survive_reopen_and_reject_invalid_groups(self):
        batch_id = self.harness.create_batch(self.artifact_id)["batchId"]
        args = (self.harness.db_path, self.config, self.harness.objects_dir)
        materialize_batch(*args, batch_id)
        with open_connection(self.harness.db_path) as conn:
            self.assertEqual(migrate(conn), [])
            for invalid in ("vuln", "base", "application", ""):
                with self.assertRaises(sqlite3.IntegrityError):
                    conn.execute("UPDATE artifact_evidence_batch_steps "
                                 "SET observation_group=? WHERE observation_group='sbom'",
                                 (invalid,))
                conn.rollback()
        coordinator_module.coordinator_tick(*args)
        with open_connection(self.harness.db_path) as conn:
            groups = conn.execute(
                "SELECT observation_group, status FROM artifact_evidence_batch_steps "
                "WHERE operation_type='attest-crl-observation'")
            self.assertEqual(dict(groups), {"sbom": "waiting_dependency",
                                            "vuln": "waiting_dependency"})
        self.assertEqual(len(self.harness.child_operations(batch_id)), 2)

    def test_inactive_after_admission_creates_no_child(self):
        created = self.harness.create_batch(self.artifact_id)
        real_create = coordinator_module._create_step_child
        attempts = []

        def _set_inactive_then_create(*args, **kwargs):
            # Deterministic timing (audit R5): the active plan/admission has
            # already run; the repository becomes inactive immediately before
            # the child-creation boundary.
            self.harness.set_status("inactive")
            attempts.append(True)
            return real_create(*args, **kwargs)

        before = self.harness.operation_counts()
        with unittest.mock.patch(
                "crl.artifact_evidence_batch_coordinator._create_step_child",
                _set_inactive_then_create):
            outcome = materialize_batch(
                self.harness.db_path, self.config, self.harness.objects_dir,
                created["batchId"])
        self.assertTrue(attempts)
        self.assertEqual(self.harness.child_operations(created["batchId"]), [])
        self.assertEqual(self.harness.operation_counts(), before)
        steps = self.harness.steps(created["batchId"])
        self.assertTrue(steps)
        self.assertTrue(all(step["operation_id"] is None for step in steps))
        self.assertTrue(any(step["reason_code"] == "repository_inactive"
                            for step in steps))
        self.assertTrue(all(step["status"] in ("blocked", "skipped")
                            for step in steps))
        self.assertEqual(outcome["status"], "blocked")
        self.assertNotEqual(outcome["status"], "failed")
        self.assertIsNone(self.harness.batch(created["batchId"])["error_code"])
        self.assertTrue(all(step["item_status"] in ("blocked", "skipped")
                            for step in steps))

    def test_active_control_still_creates_children(self):
        created = self.harness.create_batch(self.artifact_id)
        outcome = materialize_batch(
            self.harness.db_path, self.config, self.harness.objects_dir,
            created["batchId"])
        children = self.harness.child_operations(created["batchId"])
        self.assertTrue(children)
        self.assertTrue(all(
            child["status"] == "queued" for child in children))
        self.assertNotEqual(outcome["status"], "failed")
