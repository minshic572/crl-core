"""
Tests for the local content-addressed object store.
"""

import hashlib
import os
import tempfile
import unittest
from pathlib import Path

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


class DigestValidationTests(unittest.TestCase):
    """Tests for the unified digest validation helper."""

    def test_valid_64_hex(self):
        from crl.object_store import _validate_digest_hex
        self.assertEqual(_validate_digest_hex("a" * 64), "a" * 64)

    def test_numeric_hex(self):
        from crl.object_store import _validate_digest_hex
        self.assertEqual(_validate_digest_hex("0" * 64), "0" * 64)

    def test_short_rejected(self):
        from crl.object_store import _validate_digest_hex
        with self.assertRaises(ValueError):
            _validate_digest_hex("ab")

    def test_long_rejected(self):
        from crl.object_store import _validate_digest_hex
        with self.assertRaises(ValueError):
            _validate_digest_hex("a" * 65)

    def test_uppercase_rejected(self):
        from crl.object_store import _validate_digest_hex
        with self.assertRaises(ValueError):
            _validate_digest_hex("A" * 64)

    def test_non_hex_rejected(self):
        from crl.object_store import _validate_digest_hex
        with self.assertRaises(ValueError):
            _validate_digest_hex("g" * 64)

    def test_slash_rejected(self):
        from crl.object_store import _validate_digest_hex
        with self.assertRaises(ValueError):
            _validate_digest_hex("/" * 64)

    def test_dot_dot_rejected(self):
        from crl.object_store import _validate_digest_hex
        with self.assertRaises(ValueError):
            _validate_digest_hex(".." + "a" * 62)

    def test_backslash_rejected(self):
        from crl.object_store import _validate_digest_hex
        with self.assertRaises(ValueError):
            _validate_digest_hex("\\" * 64)

    def test_control_char_rejected(self):
        from crl.object_store import _validate_digest_hex
        with self.assertRaises(ValueError):
            _validate_digest_hex("\x00" + "a" * 63)

    def test_empty_rejected(self):
        from crl.object_store import _validate_digest_hex
        with self.assertRaises(ValueError):
            _validate_digest_hex("")

    def test_non_string_rejected(self):
        from crl.object_store import _validate_digest_hex
        with self.assertRaises(ValueError):
            _validate_digest_hex(12345)  # type: ignore[arg-type]


class ObjectStorePathTests(unittest.TestCase):
    """Tests for path safety."""

    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self._tmpdir.name)
        from crl.object_store import ObjectStore
        self.store = ObjectStore(str(self.root))

    def tearDown(self):
        self._tmpdir.cleanup()

    def test_valid_digest_stays_in_root(self):
        digest = "a" * 64
        p = self.store._object_path(digest)
        self.assertTrue(str(p).startswith(str(self.root.resolve())))

    def test_digest_with_slashes_rejected_by_validation(self):
        from crl.object_store import _validate_digest_hex
        with self.assertRaises(ValueError):
            _validate_digest_hex("ab" + "/../" + "c" * 59)

    def test_digest_with_dots_rejected_by_validation(self):
        from crl.object_store import _validate_digest_hex
        with self.assertRaises(ValueError):
            _validate_digest_hex(".." + "a" * 62)


class ObjectStoreTests(unittest.TestCase):

    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self._tmpdir.name)
        from crl.object_store import ObjectStore
        self.store = ObjectStore(str(self.root))

    def tearDown(self):
        self._tmpdir.cleanup()

    # ---- basic put/get --------------------------------------------------

    def test_put_and_get(self):
        data = b"hello, content-addressed storage"
        digest = hashlib.sha256(data).hexdigest()
        rel = self.store.put(data, digest)
        self.assertIn("sha256/", rel)

        retrieved = self.store.get(digest)
        self.assertEqual(retrieved, data)

    def test_exists(self):
        data = b"test exists"
        digest = hashlib.sha256(data).hexdigest()
        self.assertFalse(self.store.exists(digest))
        self.store.put(data, digest)
        self.assertTrue(self.store.exists(digest))

    # ---- digest mismatch ------------------------------------------------

    def test_put_rejects_mismatched_digest(self):
        data = b"some data"
        wrong = "a" * 64
        with self.assertRaises(ValueError) as ctx:
            self.store.put(data, wrong)
        self.assertIn("digest mismatch", str(ctx.exception))

    def test_put_rejects_invalid_digest(self):
        data = b"xxx"
        with self.assertRaises(ValueError):
            self.store.put(data, "not-a-valid-digest")

    # ---- size limit -----------------------------------------------------

    def test_put_rejects_oversized_data(self):
        store = self.store
        with self.assertRaises(ValueError) as ctx:
            store.put(b"x" * (store.max_size + 1), "a" * 64)
        self.assertIn("exceeds limit", str(ctx.exception))

    # ---- corrupted storage detection ------------------------------------

    def test_put_detects_corrupted_existing(self):
        data = b"original"
        digest = hashlib.sha256(data).hexdigest()
        self.store.put(data, digest)

        obj_path = self.root / "sha256" / digest[:2] / digest[2:]
        obj_path.write_bytes(b"tampered")

        with self.assertRaises(ValueError) as ctx:
            self.store.put(data, digest)
        self.assertIn("corrupted", str(ctx.exception))

    def test_get_detects_corrupted_on_read(self):
        data = b"original"
        digest = hashlib.sha256(data).hexdigest()
        self.store.put(data, digest)

        obj_path = self.root / "sha256" / digest[:2] / digest[2:]
        obj_path.write_bytes(b"tampered")

        with self.assertRaises(ValueError) as ctx:
            self.store.get(digest)
        self.assertIn("corrupted", str(ctx.exception))

    # ---- idempotent put -------------------------------------------------

    def test_put_is_idempotent(self):
        data = b"idempotent"
        digest = hashlib.sha256(data).hexdigest()
        r1 = self.store.put(data, digest)
        r2 = self.store.put(data, digest)
        self.assertEqual(r1, r2)

    # ---- missing object -------------------------------------------------

    def test_get_missing_returns_none(self):
        self.assertIsNone(self.store.get("a" * 64))

    # ---- empty data -----------------------------------------------------

    def test_empty_data(self):
        data = b""
        digest = hashlib.sha256(data).hexdigest()
        rel = self.store.put(data, digest)
        retrieved = self.store.get(digest)
        self.assertEqual(retrieved, b"")

    # ---- binary data ----------------------------------------------------

    def test_binary_data_roundtrip(self):
        data = bytes(range(256))
        digest = hashlib.sha256(data).hexdigest()
        self.store.put(data, digest)
        self.assertEqual(self.store.get(digest), data)

    # ---- invalid digest on get/exists -----------------------------------

    def test_get_invalid_digest_rejected(self):
        with self.assertRaises(ValueError):
            self.store.get("not-a-valid-digest")

    def test_exists_invalid_digest_rejected(self):
        with self.assertRaises(ValueError):
            self.store.exists("GG" + "a" * 62)


class DirectoryFsyncTests(unittest.TestCase):
    """Verify _fsync_dir is called during put and errors propagate."""

    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self._tmpdir.name)
        from crl.object_store import ObjectStore
        self.store = ObjectStore(str(self.root))

    def tearDown(self):
        self._tmpdir.cleanup()

    def test_put_triggers_fsync(self):
        """Verify that put() completes without errors — the fsync calls are
        exercised on the real file system."""
        import crl.object_store as mod

        calls = []
        saved = mod._fsync_dir

        def _fake_fsync_dir(p):
            calls.append(str(p))
            saved(p)

        mod._fsync_dir = _fake_fsync_dir
        try:
            data = b"fsync-test"
            digest = hashlib.sha256(data).hexdigest()
            self.store.put(data, digest)
            self.assertGreater(len(calls), 0)
        finally:
            mod._fsync_dir = saved

    def test_fsync_error_propagates(self):
        """When _fsync_dir raises OSError, put() must raise it — no silent swallow."""
        import crl.object_store as mod

        saved = mod._fsync_dir

        def _fake_always_fails(p):
            raise OSError("simulated fsync failure")

        mod._fsync_dir = _fake_always_fails
        try:
            data = b"should-fail"
            digest = hashlib.sha256(data).hexdigest()
            with self.assertRaises(OSError) as ctx:
                self.store.put(data, digest)
            self.assertIn("simulated fsync failure", str(ctx.exception))
        finally:
            mod._fsync_dir = saved

    def test_fsync_closes_fd_despite_error(self):
        """When os.fsync inside _fsync_dir raises, the fd must still be closed."""
        import crl.object_store as mod

        closed_fds = []
        saved_close = os.close

        def _tracked_close(fd):
            closed_fds.append(fd)
            saved_close(fd)

        # Call _fsync_dir directly.  os.open will succeed (real dir exists),
        # then os.fsync will fail on a non-fd argument because we replace
        # os.fsync, and the try/finally must still call os.close.
        fsync_called = []
        saved_fsync = os.fsync

        def _failing_fsync(fd):
            fsync_called.append(fd)
            raise OSError("simulated fsync failure")

        os.fsync = _failing_fsync
        os.close = _tracked_close
        try:
            with self.assertRaises(OSError):
                mod._fsync_dir(self.root)
            self.assertGreater(len(fsync_called), 0,
                               "fsync was never called — test invalid")
            self.assertEqual(len(closed_fds), 1,
                             "fd was not closed after fsync failure")
            self.assertIn(fsync_called[0], closed_fds,
                          "a different fd was closed than was opened")
        finally:
            os.fsync = saved_fsync
            os.close = saved_close


if __name__ == "__main__":
    unittest.main()
