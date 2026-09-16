"""F-01 orphan-cleaner race counterexamples.

These are the auditor's independent counterexamples, fixed as deterministic
tests.  On the pre-remediation cleaner they FAIL (a referenced object is
deleted / a reference-read failure is swallowed); on the remediated cleaner
they PASS.  Each test asserts the object store and DB projection dimensions.
"""

from __future__ import annotations

import hashlib
import os
import sqlite3
import tempfile
import unittest

from crl import database, object_store
from crl.database import open_connection
from crl.object_store import (
    CleanupError,
    ObjectStore,
    clean_orphans,
    object_lease_acquire,
    object_lease_release,
    referenced_sha256,
)

_URI = "oci://ghcr.io/acme/widget"


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _age(paths, when=1.0):
    for path in paths:
        os.utime(path, (when, when))


class CleanerRaceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db_path = os.path.join(self.tmp.name, "crl.db")
        self.objects_dir = os.path.join(self.tmp.name, "objects")
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        database.migrate(conn)
        conn.commit()
        conn.close()

    def _files_under(self, root):
        if not os.path.isdir(root):
            return []
        out = []
        for dirpath, _dirs, files in os.walk(root):
            for name in files:
                out.append(os.path.join(dirpath, name))
        return out

    def _seed_operation(self, conn, result_object_sha256=None, op_id="op-1"):
        conn.execute(
            "INSERT INTO operations (id, operation_type, target_kind, "
            "target_uri, request_json, requested_by, idempotency_key, status, "
            "result_object_sha256, created_at, queued_at, updated_at) VALUES "
            "(?, 'sync-repository-selection', 'ociRepository', 'selection', "
            "'{}', 'test', ?, 'succeeded', ?, '2026-01-01T00:00:00+00:00', "
            "'2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00')",
            (op_id, f"key-{op_id}", result_object_sha256),
        )

    # -- AUDIT-ZE5-INTERLEAVING (stale reference snapshot) ------------------
    def test_stale_reference_snapshot_cannot_delete_referenced_object(self):
        store = ObjectStore(self.objects_dir)
        digest = _sha256(b"committed-result")
        store.put(b"committed-result", digest)
        _age(self._files_under(self.objects_dir))
        with open_connection(self.db_path) as conn:
            self._seed_operation(conn, result_object_sha256=digest)
            conn.commit()

        original = referenced_sha256

        def _stale(_conn):
            return set()

        object_store.referenced_sha256 = _stale
        try:
            with open_connection(self.db_path) as conn:
                deleted = clean_orphans(
                    store, conn, now_epoch=2.0, ttl_seconds=0)
        finally:
            object_store.referenced_sha256 = original

        # The committed reference must still point at an existing object.
        self.assertTrue(store.exists(digest), "dangling reference created")
        self.assertEqual(deleted["objects"], 0)
        with open_connection(self.db_path) as conn:
            row = conn.execute(
                "SELECT result_object_sha256 FROM operations WHERE id = 'op-1'"
            ).fetchone()
            self.assertEqual(row["result_object_sha256"], digest)

    def test_control_disabling_reference_protections_deletes_object(self):
        """Control: with both reference protections disabled, the cleaner DOES
        delete a referenced object.  This proves the protections are
        load-bearing and that the anti-race assertion would fail without them.
        """
        store = ObjectStore(self.objects_dir)
        digest = _sha256(b"committed-result")
        store.put(b"committed-result", digest)
        _age(self._files_under(self.objects_dir))
        with open_connection(self.db_path) as conn:
            self._seed_operation(conn, result_object_sha256=digest)
            conn.commit()

        original_ref = object_store.referenced_sha256
        original_digest = object_store._digest_is_referenced
        object_store.referenced_sha256 = lambda conn: set()
        object_store._digest_is_referenced = lambda conn, d: False
        try:
            with open_connection(self.db_path) as conn:
                clean_orphans(store, conn, now_epoch=2.0, ttl_seconds=0)
        finally:
            object_store.referenced_sha256 = original_ref
            object_store._digest_is_referenced = original_digest
        # Protection disabled -> the committed reference is now dangling.
        self.assertFalse(store.exists(digest))

    # -- AUDIT-CLEANER-REFERENCE-READ-FAILURE -------------------------------
    def test_reference_read_failure_is_fail_closed(self):
        store = ObjectStore(self.objects_dir)
        orphan = _sha256(b"orphan")
        store.put(b"orphan", orphan)
        _age(self._files_under(self.objects_dir))

        original_cols = object_store._REFERENCED_SHA256_COLUMNS
        object_store._REFERENCED_SHA256_COLUMNS = (("no_such_table", "x"),)
        try:
            with open_connection(self.db_path) as conn:
                with self.assertRaises(CleanupError):
                    clean_orphans(store, conn, now_epoch=2.0, ttl_seconds=0)
        finally:
            object_store._REFERENCED_SHA256_COLUMNS = original_cols
        # Fail-closed: nothing was deleted when the reference set could not be
        # proven complete.
        self.assertTrue(store.exists(orphan))

    # -- write lock unavailable ---------------------------------------------
    def test_cleaner_fails_closed_when_write_lock_unavailable(self):
        store = ObjectStore(self.objects_dir)
        orphan = _sha256(b"orphan")
        store.put(b"orphan", orphan)
        _age(self._files_under(self.objects_dir))

        holder = sqlite3.connect(self.db_path)
        with open_connection(self.db_path) as conn:
            conn.execute("PRAGMA busy_timeout = 0")
            holder.execute("BEGIN IMMEDIATE")
            try:
                with self.assertRaises(CleanupError):
                    clean_orphans(store, conn, now_epoch=2.0, ttl_seconds=0)
            finally:
                holder.rollback()
                holder.close()
        self.assertTrue(store.exists(orphan))

    # -- lease protocol ------------------------------------------------------
    def test_lease_protects_in_flight_object(self):
        store = ObjectStore(self.objects_dir)
        digest = _sha256(b"in-flight")
        with open_connection(self.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            object_lease_acquire(conn, digest, "worker", now_epoch=1.0,
                                 ttl_seconds=1000)
            conn.commit()
        store.put(b"in-flight", digest)
        _age(self._files_under(self.objects_dir))

        with open_connection(self.db_path) as conn:
            deleted = clean_orphans(store, conn, now_epoch=1.0, ttl_seconds=0)
        self.assertTrue(store.exists(digest))
        self.assertEqual(deleted["objects"], 0)

    def test_expired_lease_reclaim_makes_reference_commit_fail_closed(self):
        store = ObjectStore(self.objects_dir)
        digest = _sha256(b"expired")
        with open_connection(self.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            object_lease_acquire(conn, digest, "worker", now_epoch=1.0,
                                 ttl_seconds=1)
            conn.commit()
        store.put(b"expired", digest)
        _age(self._files_under(self.objects_dir))

        with open_connection(self.db_path) as conn:
            clean_orphans(store, conn, now_epoch=100.0, ttl_seconds=0)
            # The writer's release now fails closed; no reference is committed.
            self.assertFalse(object_lease_release(conn, digest, "worker"))
            committed = conn.execute(
                "SELECT COUNT(*) AS n FROM operations "
                "WHERE result_object_sha256 = ?", (digest,)).fetchone()["n"]
            self.assertEqual(committed, 0)
        self.assertFalse(store.exists(digest))

    def test_lease_release_and_reference_commit_protect_object(self):
        store = ObjectStore(self.objects_dir)
        digest = _sha256(b"leased-committed")
        with open_connection(self.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            object_lease_acquire(conn, digest, "worker", now_epoch=1.0,
                                 ttl_seconds=1000)
            conn.commit()
        store.put(b"leased-committed", digest)
        _age(self._files_under(self.objects_dir))

        with open_connection(self.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            self.assertTrue(object_lease_release(conn, digest, "worker"))
            self._seed_operation(conn, result_object_sha256=digest)
            conn.commit()
        with open_connection(self.db_path) as conn:
            clean_orphans(store, conn, now_epoch=2.0, ttl_seconds=0)
        self.assertTrue(store.exists(digest))

    def test_max_deletions_and_ttl_preserved(self):
        store = ObjectStore(self.objects_dir)
        first = _sha256(b"first")
        second = _sha256(b"second")
        fresh = _sha256(b"fresh")
        store.put(b"first", first)
        store.put(b"second", second)
        store.put(b"fresh", fresh)
        old_paths = [p for p in self._files_under(self.objects_dir)
                     if not p.endswith(fresh)]
        _age(old_paths, when=1.0)
        recent = [p for p in self._files_under(self.objects_dir)
                  if p.endswith(fresh)]
        _age(recent, when=10.0)

        with open_connection(self.db_path) as conn:
            deleted = clean_orphans(
                store, conn, now_epoch=5.0, ttl_seconds=2,
                max_deletions=1)
        self.assertEqual(deleted["objects"], 1)
        survivors = [d for d in (first, second) if store.exists(d)]
        self.assertEqual(len(survivors), 1)
        self.assertTrue(store.exists(fresh))


if __name__ == "__main__":
    unittest.main()
