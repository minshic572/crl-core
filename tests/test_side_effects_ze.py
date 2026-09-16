"""Named side-effect counterexamples ZE1–ZE7 (design §4.4.3 / §6).

Each counterexample asserts the three independent dimensions required by the
design: the committed DB projection, the object store, and the
``operations/tmp`` directory.
"""

from __future__ import annotations

import hashlib
import os
import sqlite3
import tempfile
import types
import unittest

from crl import database
from crl.database import open_connection
from crl.evidence_importer import DiscoveryScopeRevoked, complete_discovery_run
from crl.object_store import (
    ObjectStore,
    clean_orphans,
    object_lease_acquire,
    object_lease_release,
    referenced_sha256,
)
from crl.operations.queue import create_operation, finish_operation
from crl.shared import stable_id
from crl.worker import Worker

_URI = "oci://ghcr.io/acme/widget"
_OP = "op-ze"


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _seed_operation(conn, op_id=_OP, *, status="succeeded",
                    lease_token=None, result_object_sha256=None):
    conn.execute(
        "INSERT INTO operations (id, operation_type, target_kind, target_uri, "
        "request_json, requested_by, idempotency_key, status, lease_token, "
        "result_object_sha256, created_at, queued_at, started_at, updated_at) "
        "VALUES (?, 'sync-repository-selection', 'ociRepository', 'selection', "
        "'{}', 'test', ?, ?, ?, ?, '2026-01-01T00:00:00+00:00', "
        "'2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00', "
        "'2026-01-01T00:00:00+00:00')",
        (op_id, f"key-{op_id}", status, lease_token, result_object_sha256),
    )


def _seed_scope(conn, op_id=_OP):
    conn.execute(
        "INSERT INTO scope_repositories (repository_uri, adapter_id, "
        "application, managed_at, source_operation_id) VALUES (?, "
        "'builtin.oci.v1', 'app', '2026-01-01T00:00:00+00:00', ?)",
        (_URI, op_id),
    )


def _seed_artifact(conn, digest_hex="a" * 64):
    artifact_id = stable_id("art", f"{_URI}|{digest_hex}")
    conn.execute(
        "INSERT INTO artifacts (id, repository_uri, digest_algorithm, "
        "digest_hex, artifact_kind) VALUES (?, ?, 'sha256', ?, 'ociImage')",
        (artifact_id, _URI, digest_hex),
    )
    return artifact_id


def _write(path, data=b"payload"):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(data)


class SideEffectCounterexampleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db_path = os.path.join(self.tmp.name, "crl.db")
        self.objects_dir = os.path.join(self.tmp.name, "objects")
        self.ops_tmp = os.path.join(self.tmp.name, "operations", "tmp")
        os.makedirs(self.ops_tmp, exist_ok=True)
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        database.migrate(conn)
        conn.commit()
        conn.close()

    def _count(self, table):
        with open_connection(self.db_path) as conn:
            return conn.execute(
                f"SELECT COUNT(*) AS n FROM {table}").fetchone()["n"]

    def _files_under(self, root):
        found = []
        for dirpath, _dirs, files in os.walk(root):
            for name in files:
                found.append(os.path.join(dirpath, name))
        return found

    # -- ZE1 ----------------------------------------------------------------
    def test_ze1_creation_time_rejection_has_zero_side_effects(self):
        with open_connection(self.db_path) as conn:
            artifact_id = _seed_artifact(conn)
            conn.commit()
            with self.assertRaises(ValueError) as ctx:
                create_operation(
                    conn,
                    operation_type="generate-artifact-sbom",
                    target={
                        "kind": "ociArtifact",
                        "artifactId": artifact_id,
                        "repositoryUri": _URI,
                        "digest": "sha256:" + "a" * 64,
                    },
                    requested_by="test",
                    idempotency_key="ze1",
                    ops_config={"sync_applications": []},
                )
            self.assertIn("target_not_allowed", str(ctx.exception))
            self.assertEqual(
                conn.execute("SELECT COUNT(*) FROM operations").fetchone()[0],
                0,
            )
            self.assertEqual(
                conn.execute(
                    "SELECT COUNT(*) FROM operation_events").fetchone()[0],
                0,
            )
        # Object store and temp directory are untouched.
        self.assertEqual(self._files_under(self.objects_dir), [])
        self.assertEqual(self._files_under(self.ops_tmp), [])

    # -- ZE2 ----------------------------------------------------------------
    def test_ze2_worker_preflight_rejection_is_blocked_without_handler(self):
        with open_connection(self.db_path) as conn:
            _seed_operation(conn, status="running", lease_token="L1")
            artifact_id = _seed_artifact(conn)
            conn.commit()
        claimed = {
            "id": _OP,
            "operation_type": "generate-artifact-sbom",
            "target_kind": "ociArtifact",
            "target_id": artifact_id,
            "target_uri": _URI,
            "target_digest": "sha256:" + "a" * 64,
        }
        fake_self = types.SimpleNamespace(
            _db_path=self.db_path,
            _config=types.SimpleNamespace(
                ops_allowed_operation_types=["generate-artifact-sbom"],
                ops_allow_tool_operations=True,
                ops_signing_enabled=True,
            ),
        )
        result = Worker._managed_scope_preflight(
            fake_self, claimed, "generate-artifact-sbom")
        self.assertIsNotNone(result)
        self.assertEqual(result["status"], "blocked")
        self.assertEqual(result["error_code"], "target_not_allowed")
        # No handler ran, no external call, no object/temp write.
        self.assertEqual(self._files_under(self.objects_dir), [])
        self.assertEqual(self._files_under(self.ops_tmp), [])
        self.assertEqual(self._count("evidence_records"), 0)
        # In scope, the same preflight authorizes.
        with open_connection(self.db_path) as conn:
            _seed_scope(conn)
            conn.commit()
        self.assertIsNone(Worker._managed_scope_preflight(
            fake_self, claimed, "generate-artifact-sbom"))

    # -- ZE3 ----------------------------------------------------------------
    def test_ze3_terminal_rejection_leaves_no_visible_evidence(self):
        with open_connection(self.db_path) as conn:
            _seed_operation(conn, status="running", lease_token="L1")
            artifact_id = _seed_artifact(conn)
            conn.commit()
        store = ObjectStore(self.objects_dir)
        payload = b"external-result"
        digest = _sha256(payload)
        store.put(payload, digest)
        _write(os.path.join(self.ops_tmp, _OP, "tool-output.json"), b"out")

        with self.assertRaises(DiscoveryScopeRevoked):
            complete_discovery_run(
                self.db_path,
                run_id="run-1",
                target_key="t",
                artifact_id=artifact_id,
                repository_uri=_URI,
                digest_hex="a" * 64,
                harbor_origin="http://harbor.example.com",
                referrers_capability="unknown",
                legacy_fallback_state="not_attempted",
                referrers_pages_fetched=0,
                referrers_seen=0,
                manifests_fetched=0,
                blobs_fetched=0,
                evidence_entries=[],
                referrer_entries=[],
                verification_entry=None,
                verifier_status=None,
                dq_entries=[],
                evidence_imported=0,
                records_quarantined=0,
                evidence_state="unknown",
                terminal_revalidator=lambda conn: "target_not_allowed",
            )
        # DB projection: no visible evidence / verification / run rows.
        self.assertEqual(self._count("evidence_records"), 0)
        self.assertEqual(self._count("verification_records"), 0)
        self.assertEqual(self._count("oci_discovery_runs"), 0)
        self.assertEqual(self._count("oci_referrer_records"), 0)
        # The already-persisted object and temp output may remain as invisible
        # orphans — allowed, but never referenced.
        self.assertTrue(store.exists(digest))
        self.assertTrue(os.path.exists(
            os.path.join(self.ops_tmp, _OP, "tool-output.json")))

    # -- ZE4 ----------------------------------------------------------------
    def test_ze4_lease_lost_rolls_back_terminal_projection(self):
        with open_connection(self.db_path) as conn:
            _seed_operation(conn, status="running", lease_token="L1")
            artifact_id = _seed_artifact(conn)
            conn.commit()
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                "INSERT INTO verification_records (id, artifact_id, "
                "verifier_id, verifier_url_origin, trust_policy_digest, "
                "trust_anchor_digest, status, verified_at, details_json) "
                "VALUES ('vr-1', ?, 'verifier', 'https://v.example', "
                "'sha256:p', 'sha256:p', 'verified', "
                "'2026-01-01T00:00:00+00:00', '{}')",
                (artifact_id,),
            )
            ok = finish_operation(conn, _OP, "WRONG-LEASE", "succeeded")
            self.assertFalse(ok)
            conn.rollback()
        finally:
            conn.close()
        # DB projection: whole transaction (incl. terminal state) rolled back.
        self.assertEqual(self._count("verification_records"), 0)
        with open_connection(self.db_path) as conn:
            row = conn.execute(
                "SELECT status FROM operations WHERE id = ?", (_OP,)
            ).fetchone()
            self.assertEqual(row["status"], "running")
        # Object store: nothing written on the rolled-back path.
        self.assertEqual(self._files_under(self.objects_dir), [])
        # operations/tmp: no residue.
        self.assertEqual(self._files_under(self.ops_tmp), [])

    # -- ZE5 ----------------------------------------------------------------
    def test_ze5_cleaner_never_creates_dangling_reference(self):
        store = ObjectStore(self.objects_dir)
        old_ref = _sha256(b"referenced")
        old_orphan = _sha256(b"orphan")
        in_flight = _sha256(b"in-flight")
        store.put(b"referenced", old_ref)
        store.put(b"orphan", old_orphan)
        with open_connection(self.db_path) as conn:
            _seed_operation(conn, result_object_sha256=old_ref)
            conn.commit()
        # An in-flight writer registers a committed lease BEFORE writing.
        with open_connection(self.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            object_lease_acquire(conn, in_flight, "worker", now_epoch=1.0,
                                 ttl_seconds=1000)
            conn.commit()
        store.put(b"in-flight", in_flight)
        for path in self._files_under(self.objects_dir):
            os.utime(path, (1.0, 1.0))

        with open_connection(self.db_path) as conn:
            deleted = clean_orphans(
                store, conn, now_epoch=2.0, ttl_seconds=0)
            referenced = referenced_sha256(conn)
        # DB projection: the orphan reference is untouched.
        self.assertEqual(self._count("operations"), 1)
        # Object store: referenced + leased survive, orphan removed.
        self.assertEqual(deleted["objects"], 1)
        self.assertTrue(store.exists(old_ref))
        self.assertTrue(store.exists(in_flight))
        self.assertFalse(store.exists(old_orphan))
        for digest in referenced:
            self.assertTrue(store.exists(digest), digest)

        # The in-flight writer commits its reference and releases the lease in
        # one transaction; a second pass still keeps every referenced object.
        with open_connection(self.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            self.assertTrue(object_lease_release(conn, in_flight, "worker"))
            conn.execute(
                "UPDATE operations SET result_object_sha256 = ? WHERE id = ?",
                (in_flight, _OP))
            conn.commit()
        with open_connection(self.db_path) as conn:
            referenced = referenced_sha256(conn)
            clean_orphans(store, conn, now_epoch=2.0, ttl_seconds=0)
        self.assertIn(in_flight, referenced)
        for digest in referenced:
            self.assertTrue(store.exists(digest), digest)
        # operations/tmp: no residue is produced by the cleaner.
        self.assertEqual(self._files_under(self.ops_tmp), [])

    # -- ZE6 ----------------------------------------------------------------
    def test_ze6_operations_tmp_residue_is_cleaned(self):
        stale = os.path.join(self.ops_tmp, "op-stale", "out.txt")
        _write(stale, b"stale")
        os.utime(os.path.dirname(stale), (1000.0, 1000.0))
        os.utime(stale, (1000.0, 1000.0))
        fresh = os.path.join(self.ops_tmp, "op-fresh", "out.txt")
        _write(fresh, b"fresh")
        os.utime(os.path.dirname(fresh), (5000.0, 5000.0))
        os.utime(fresh, (5000.0, 5000.0))

        store = ObjectStore(self.objects_dir)
        with open_connection(self.db_path) as conn:
            deleted = clean_orphans(
                store, conn, operations_tmp_dir=self.ops_tmp,
                now_epoch=2000.0, ttl_seconds=0)
        self.assertEqual(deleted["operation_tmp_dirs"], 1)
        self.assertFalse(os.path.exists(os.path.dirname(stale)))
        self.assertTrue(os.path.exists(fresh))
        # Object store dimension: cleanup does not touch objects.
        self.assertEqual(self._files_under(self.objects_dir), [])
        # No visible evidence is produced by cleanup.
        self.assertEqual(self._count("evidence_records"), 0)

    # -- ZE7 ----------------------------------------------------------------
    def test_ze7_repeated_writes_are_idempotent(self):
        store = ObjectStore(self.objects_dir)
        payload = b"same-content"
        digest = _sha256(payload)
        first = store.put(payload, digest)
        second = store.put(payload, digest)
        self.assertEqual(first, second)
        self.assertEqual(len(self._files_under(self.objects_dir)), 1)
        # Repeated lease acquire/release is idempotent and leaves no row.
        with open_connection(self.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            object_lease_acquire(conn, digest, "worker", now_epoch=1.0,
                                 ttl_seconds=100)
            object_lease_acquire(conn, digest, "worker", now_epoch=1.0,
                                 ttl_seconds=100)
            self.assertEqual(
                conn.execute(
                    "SELECT COUNT(*) AS n FROM object_leases"
                ).fetchone()["n"], 1)
            self.assertTrue(object_lease_release(conn, digest, "worker"))
            conn.commit()
            self.assertEqual(
                conn.execute(
                    "SELECT COUNT(*) AS n FROM object_leases"
                ).fetchone()["n"], 0)
        self.assertEqual(self._count("evidence_records"), 0)
        # operations/tmp: idempotent writes leave no temporary residue.
        self.assertEqual(self._files_under(self.ops_tmp), [])


if __name__ == "__main__":
    unittest.main()
