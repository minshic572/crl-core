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
        "worker_id, lease_expires_at, result_object_sha256, created_at, "
        "queued_at, started_at, updated_at) "
        "VALUES (?, 'sync-repository-selection', 'ociRepository', 'selection', "
        "'{}', 'test', ?, ?, ?, ?, ?, ?, '2026-01-01T00:00:00+00:00', "
        "'2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00', "
        "'2026-01-01T00:00:00+00:00')",
        (op_id, f"key-{op_id}", status, lease_token,
         "w1" if lease_token else None,
         "2999-01-01T00:00:00+00:00" if lease_token else None,
         result_object_sha256),
    )


def _seed_scope(conn, op_id=_OP):
    conn.execute(
        "INSERT OR IGNORE INTO scope_repositories (repository_uri, adapter_id, "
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


def _write(path, data=b"payload"):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(data)


class _WorkerHarness:
    """Real Worker execution harness for the ZE terminal-path counterexamples."""

    def __init__(self, tmp_dir: str, db_path: str, objects_dir: str):
        self.tmp_dir = tmp_dir
        self.db_path = db_path
        self.objects_dir = objects_dir
        self.ops_tmp = os.path.join(tmp_dir, "operations", "tmp")

    def seed_artifact(self, digest_hex="a" * 64):
        with open_connection(self.db_path) as conn:
            artifact_id = _seed_artifact(conn, digest_hex=digest_hex)
            conn.commit()
        return artifact_id

    def seed_running_operation(self, artifact_id, digest_hex, op_id):
        with open_connection(self.db_path) as conn:
            _seed_operation(conn, op_id=op_id, status="running",
                            lease_token="L1")
            conn.execute(
                "UPDATE operations SET operation_type='generate-artifact-sbom', "
                "target_kind='ociArtifact', target_uri=?, target_digest=?, "
                "target_id=? WHERE id=?",
                (_URI, "sha256:" + digest_hex, artifact_id, op_id))
            _seed_scope(conn, op_id=op_id)
            conn.commit()

    def claimed(self, artifact_id, digest_hex, op_id):
        return {
            "id": op_id,
            "operation_type": "generate-artifact-sbom",
            "target_kind": "ociArtifact",
            "target_id": artifact_id,
            "target_uri": _URI,
            "target_digest": "sha256:" + digest_hex,
            "lease_token": "L1",
        }

    def worker(self, allowed=("generate-artifact-sbom",)):
        config = types.SimpleNamespace(
            ops_enabled=True,
            ops_allowed_operation_types=list(allowed),
            ops_allow_tool_operations=True,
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
            data_dir=self.tmp_dir,
            db_path=self.db_path,
            objects_dir=self.objects_dir,
            harbor_origin="http://harbor.example.com",
        )
        return Worker(config)

    def result_record(self, artifact_id, digest_hex, op_id, owner):
        return {
            "status": "succeeded",
            "result_json": "{}",
            "result_object_uri": f"objects://sha256/{digest_hex}",
            "result_object_sha256": digest_hex,
            "event_message": "result object produced",
            "event_details_json": "{}",
            "result_object_record": {
                "id": stable_id("ro", f"{op_id}|{digest_hex}"),
                "operation_id": op_id,
                "artifact_id": artifact_id,
                "result_kind": "cyclonedx-sbom-json",
                "media_type": "application/json",
                "sha256_hex": digest_hex,
                "size_bytes": 9,
                "storage_uri": f"objects://sha256/{digest_hex}",
                "created_at": "2026-01-01T00:00:00+00:00",
                "summary_json": "{}",
                "lease_owner": owner,
            },
        }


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
    def test_ze4_object_written_then_object_lease_lost(self):
        """Real Worker terminal path: object written, then object lease lost."""
        harness = _WorkerHarness(self.tmp.name, self.db_path, self.objects_dir)
        digest = _sha256(b"sbom-body")
        artifact_id = harness.seed_artifact(digest_hex=digest)
        harness.seed_running_operation(artifact_id, digest, "op-ze")
        worker = harness.worker()

        def handler(claimed):
            # The handler persisted the object, then the object write lease was
            # lost (reclaimed) before the terminal transaction.
            store = ObjectStore(self.objects_dir)
            store.put(b"sbom-body", digest)
            _write(os.path.join(self.ops_tmp, "op-ze", "sbom.json"), b"tmp-out")
            return harness.result_record(artifact_id, digest, "op-ze", "w1")

        worker._handle_generate_artifact_sbom = handler
        worker._execute(harness.claimed(artifact_id, digest, "op-ze"))

        # DB projection: blocked terminal, zero reference / result-object rows.
        with open_connection(self.db_path) as conn:
            op = conn.execute(
                "SELECT status, error_code, result_object_sha256 "
                "FROM operations WHERE id = 'op-ze'").fetchone()
            self.assertEqual(op["status"], "blocked")
            self.assertEqual(op["error_code"], "object_lease_lost")
            self.assertIsNone(op["result_object_sha256"])
            self.assertEqual(
                conn.execute(
                    "SELECT COUNT(*) AS n FROM operation_result_objects"
                ).fetchone()["n"], 0)
            self.assertEqual(
                conn.execute(
                    "SELECT COUNT(*) AS n FROM evidence_records"
                ).fetchone()["n"], 0)
        # Object store: the already-written object survives as an invisible
        # orphan (actual product).
        store = ObjectStore(self.objects_dir)
        self.assertTrue(store.exists(digest))
        # operations/tmp: the handler's tool output remains (allowed residue).
        self.assertEqual(
            self._files_under(os.path.join(self.ops_tmp, "op-ze")),
            [os.path.join(self.ops_tmp, "op-ze", "sbom.json")])

    def test_ze4_control_without_lease_check_commits_dangling_reference(self):
        """Disabling the lease check must make ZE4's assertions fail.

        With the terminal lease release/verify bypassed, the terminal
        transaction commits a reference to an object the cleaner already
        reclaimed — i.e. ZE4's ``zero reference`` / ``object exists`` checks
        would fail.  This proves the protection is load-bearing.
        """
        harness = _WorkerHarness(self.tmp.name, self.db_path, self.objects_dir)
        digest = _sha256(b"sbom-body")
        artifact_id = harness.seed_artifact(digest_hex=digest)
        harness.seed_running_operation(artifact_id, digest, "op-ze")
        worker = harness.worker()
        worker._recheck_result_object_lease = (
            lambda conn, result: None)  # protection disabled

        def handler(claimed):
            # The object was reclaimed by the cleaner; nothing to restore.
            return harness.result_record(artifact_id, digest, "op-ze", "w1")

        worker._handle_generate_artifact_sbom = handler
        worker._execute(harness.claimed(artifact_id, digest, "op-ze"))

        with open_connection(self.db_path) as conn:
            op = conn.execute(
                "SELECT status, result_object_sha256 FROM operations "
                "WHERE id = 'op-ze'").fetchone()
            self.assertEqual(op["status"], "succeeded")
            self.assertEqual(op["result_object_sha256"], digest)
            self.assertEqual(
                conn.execute(
                    "SELECT COUNT(*) AS n FROM operation_result_objects"
                ).fetchone()["n"], 1)
        # The committed reference points at an object that does not exist.
        self.assertFalse(ObjectStore(self.objects_dir).exists(digest))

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
    def test_ze7_lease_lost_retry_same_content(self):
        """Object lease lost, then a same-content retry must not create
        duplicate/ghost projections, grow the object store, or leak tmp."""
        harness = _WorkerHarness(self.tmp.name, self.db_path, self.objects_dir)
        data = b"sbom-retry"
        digest = _sha256(data)
        artifact_id = harness.seed_artifact(digest_hex=digest)
        worker = harness.worker()

        # Attempt 1: lease acquired, object written, lease reclaimed -> blocked.
        harness.seed_running_operation(artifact_id, digest, "op-1")

        def handler1(claimed):
            with open_connection(self.db_path) as conn:
                conn.execute("BEGIN IMMEDIATE")
                object_lease_acquire(conn, digest, "w1", now_epoch=1.0,
                                     ttl_seconds=100)
                conn.commit()
            ObjectStore(self.objects_dir).put(data, digest)
            with open_connection(self.db_path) as conn:
                conn.execute("BEGIN IMMEDIATE")
                object_lease_release(conn, digest, "w1")  # reclaimed
                conn.commit()
            _write(os.path.join(self.ops_tmp, "op-1", "sbom.json"), b"t1")
            return harness.result_record(artifact_id, digest, "op-1", "w1")

        worker._handle_generate_artifact_sbom = handler1
        worker._execute(harness.claimed(artifact_id, digest, "op-1"))
        with open_connection(self.db_path) as conn:
            self.assertEqual(
                conn.execute("SELECT status FROM operations WHERE id='op-1'"
                             ).fetchone()["status"], "blocked")
        files_after_attempt_1 = sorted(self._files_under(self.objects_dir))

        # Stale recovery path: an expired running operation is recovered.
        with open_connection(self.db_path) as conn:
            _seed_operation(conn, op_id="op-stale", status="running",
                            lease_token="L9")
            conn.execute(
                "UPDATE operations SET lease_expires_at="
                "'2000-01-01T00:00:00+00:00' WHERE id='op-stale'")
            conn.commit()
        from crl.operations.queue import recover_stale as _recover_stale
        with open_connection(self.db_path) as conn:
            recovered = _recover_stale(conn, 600)
        self.assertIn("op-stale", recovered)
        with open_connection(self.db_path) as conn:
            self.assertEqual(
                conn.execute("SELECT status FROM operations WHERE id='op-stale'"
                             ).fetchone()["status"], "failed")

        # Attempt 2 (retry, same content): the production helper holds the
        # lease until the terminal transaction commits the reference.
        harness.seed_running_operation(artifact_id, digest, "op-2")

        def handler2(claimed):
            _store, owner = worker._write_result_object_with_lease(data, digest)
            _write(os.path.join(self.ops_tmp, "op-2", "sbom.json"), b"t2")
            return harness.result_record(artifact_id, digest, "op-2", owner)

        worker._handle_generate_artifact_sbom = handler2
        worker._execute(harness.claimed(artifact_id, digest, "op-2"))

        # DB projection: exactly one committed reference, no ghosts.
        with open_connection(self.db_path) as conn:
            self.assertEqual(
                conn.execute("SELECT status FROM operations WHERE id='op-2'"
                             ).fetchone()["status"], "succeeded")
            ref = conn.execute(
                "SELECT result_object_sha256 FROM operations WHERE id='op-2'"
            ).fetchone()["result_object_sha256"]
            self.assertEqual(ref, digest)
            self.assertEqual(
                conn.execute(
                    "SELECT COUNT(*) AS n FROM operation_result_objects"
                ).fetchone()["n"], 1)
            self.assertEqual(
                conn.execute(
                    "SELECT COUNT(*) AS n FROM evidence_records"
                ).fetchone()["n"], 0)
            self.assertEqual(
                conn.execute(
                    "SELECT COUNT(*) AS n FROM object_leases"
                ).fetchone()["n"], 0)
        # Object store: content-addressed reuse, no growth.
        files_after_attempt_2 = sorted(self._files_under(self.objects_dir))
        self.assertEqual(files_after_attempt_2, files_after_attempt_1)
        self.assertTrue(ObjectStore(self.objects_dir).exists(digest))
        # operations/tmp: exactly one residue per attempt, no runaway growth.
        self.assertEqual(
            len(self._files_under(os.path.join(self.ops_tmp, "op-1"))), 1)
        self.assertEqual(
            len(self._files_under(os.path.join(self.ops_tmp, "op-2"))), 1)
        self.assertEqual(
            self._files_under(os.path.join(self.ops_tmp, "op-stale")), [])


if __name__ == "__main__":
    unittest.main()
