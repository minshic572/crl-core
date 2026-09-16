"""Production result-object write-lease protocol (design Z2/Z3).

Verifies that the Worker writer path actually acquires a committed lease
before writing a result object and releases it fail-closed in the terminal
transaction.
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
from crl.object_store import ObjectStore
from crl.worker import Worker


class WorkerResultObjectLeaseTests(unittest.TestCase):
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
        self.fake_self = types.SimpleNamespace(
            _db_path=self.db_path,
            _config=types.SimpleNamespace(
                objects_dir=self.objects_dir,
                ops_worker_id="worker-1",
            ),
        )
        self.fake_self._acquire_result_object_lease = types.MethodType(
            Worker._acquire_result_object_lease, self.fake_self)
        self.write = types.MethodType(
            Worker._write_result_object_with_lease, self.fake_self)
        self.recheck = types.MethodType(
            Worker._recheck_result_object_lease, self.fake_self)

    def _lease_count(self):
        with open_connection(self.db_path) as conn:
            return conn.execute(
                "SELECT COUNT(*) AS n FROM object_leases").fetchone()["n"]

    def test_writer_acquires_lease_then_releases_in_terminal(self):
        data = b"result-object"
        digest = hashlib.sha256(data).hexdigest()
        store, owner = self.write(data, digest)
        self.assertTrue(store.exists(digest))
        self.assertEqual(self._lease_count(), 1)

        record = {"sha256_hex": digest, "lease_owner": owner}
        with open_connection(self.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            code = self.recheck(conn, {"result_object_record": record})
            conn.commit()
        self.assertIsNone(code)
        self.assertEqual(self._lease_count(), 0)

    def test_recheck_fails_closed_when_lease_reclaimed(self):
        digest = "a" * 64
        record = {"sha256_hex": digest, "lease_owner": "worker-1"}
        with open_connection(self.db_path) as conn:
            code = self.recheck(conn, {"result_object_record": record})
        self.assertEqual(code, "object_lease_lost")

    def test_recheck_ignores_records_without_lease(self):
        with open_connection(self.db_path) as conn:
            code = self.recheck(
                conn, {"result_object_record": {"sha256_hex": "b" * 64}})
        self.assertIsNone(code)

    def test_object_survives_cleaner_while_leased(self):
        data = b"leased-result"
        digest = hashlib.sha256(data).hexdigest()
        store, _owner = self.write(data, digest)
        for dirpath, _dirs, files in os.walk(self.objects_dir):
            for name in files:
                os.utime(os.path.join(dirpath, name), (1.0, 1.0))
        from crl.object_store import clean_orphans
        with open_connection(self.db_path) as conn:
            clean_orphans(store, conn, now_epoch=2.0, ttl_seconds=0)
        self.assertTrue(store.exists(digest))


if __name__ == "__main__":
    unittest.main()
