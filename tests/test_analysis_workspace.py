import signal
import subprocess
import sys
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from crl.analysis.workspace import Limits, WorkspaceError, _deadline, _slot


class WorkspaceTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)

    def test_reject_invalid_limits(self):
        for key, value in (("seconds", True), ("seconds", 0), ("entries", 0),
                           ("download", 2**31+1), ("expanded", -1), ("total", 1.5)):
            with self.subTest(key=key), self.assertRaisesRegex(WorkspaceError, "invalid_limits"):
                Limits(**{key: value})

    def test_lock_survives_contention_and_kill(self):
        code = """
from crl.analysis.workspace import _slot
from tempfile import mkdtemp
from pathlib import Path
import sys, time
with _slot(Path(sys.argv[1])) as directory:
    for prefix in ('crl-image-', 'crl-rootfs-'):
        path = Path(mkdtemp(dir=directory, prefix=prefix)) / '0'
        path.write_bytes(b'synthetic')
    print('ready', flush=True)
    time.sleep(30)
"""
        with subprocess.Popen([sys.executable, "-B", "-c", code, str(self.base)],
                              stdout=subprocess.PIPE, text=True) as proc:
            try:
                self.assertEqual(proc.stdout.readline().strip(), "ready")
                with self.assertRaisesRegex(WorkspaceError, "busy"):
                    with _slot(self.base):
                        self.fail("second owner")
                self.assertEqual(len(list(self.base.rglob("0"))), 2)
            finally:
                proc.kill()
                proc.wait()
        with _slot(self.base):
            self.assertFalse(list(self.base.rglob("0")))

    def test_cleanup_is_scoped(self):
        outside = self.base / "crl-image-abcdefgh"
        outside.mkdir()
        marker = outside / "0"
        marker.write_bytes(b"keep")
        with _slot(self.base) as directory:
            unrelated = directory / "other"
            unrelated.mkdir()
        with _slot(self.base):
            self.assertTrue(unrelated.exists())
            self.assertTrue(marker.exists())
        link = directory / "crl-rootfs-abcdefgh"
        link.symlink_to(outside, target_is_directory=True)
        with self.assertRaisesRegex(WorkspaceError, "unsafe_workspace"):
            with _slot(self.base):
                self.fail("followed link")
        self.assertTrue(marker.exists())

    def test_workspace_root_must_be_private(self):
        with _slot(self.base) as directory:
            self.assertEqual(directory.stat().st_mode & 0o777, 0o700)
        directory.chmod(0o755)
        with self.assertRaisesRegex(WorkspaceError, "unsafe_workspace"):
            with _slot(self.base):
                self.fail("shared directory")

    def test_timeout_unwinds_and_restores_timer(self):
        previous = signal.getsignal(signal.SIGALRM)
        with self.assertRaisesRegex(WorkspaceError, "timeout"):
            with _deadline(0.03):
                try:
                    time.sleep(3)
                except Exception:
                    self.fail("timeout swallowed by ordinary exception handling")
        self.assertEqual(signal.getitimer(signal.ITIMER_REAL), (0, 0))
        self.assertIs(signal.getsignal(signal.SIGALRM), previous)

    def test_timer_conflict_and_non_main_thread(self):
        def attempt():
            with self.assertRaisesRegex(WorkspaceError, "timer_unavailable"):
                with _deadline(1):
                    self.fail("unprotected")
        with patch("signal.getitimer", return_value=(10, 0)):
            attempt()
        with ThreadPoolExecutor(max_workers=1) as pool:
            pool.submit(attempt).result()

    def test_interrupt_releases_slot(self):
        with self.assertRaises(KeyboardInterrupt):
            with _slot(self.base), _deadline(1):
                raise KeyboardInterrupt
        with _slot(self.base):
            self.assertEqual(signal.getitimer(signal.ITIMER_REAL), (0, 0))

    def test_partial_directory_with_foreign_items_is_preserved(self):
        with _slot(self.base) as directory:
            pass
        suspect = directory / "crl-image-abcdefgh"
        suspect.mkdir(mode=0o700)
        (suspect / "0").write_bytes(b"keep")
        (suspect / "other").write_bytes(b"other")
        iterdir = Path.iterdir
        with patch.object(Path, "iterdir", lambda path: iter(sorted(iterdir(path)))):
            with self.assertRaisesRegex(WorkspaceError, "unsafe_workspace"):
                with _slot(self.base):
                    self.fail("unexpected content")
        self.assertEqual((suspect / "0").read_bytes(), b"keep")

    def test_foreign_alarm_handler_not_replaced(self):
        old = signal.signal(signal.SIGALRM, signal.SIG_IGN)
        try:
            with self.assertRaisesRegex(WorkspaceError, "timer_unavailable"):
                with _deadline(1):
                    self.fail("replaced")
            self.assertEqual(signal.getsignal(signal.SIGALRM), signal.SIG_IGN)
        finally:
            signal.signal(signal.SIGALRM, old)

    def test_alarm_at_disarm_restores_handler_and_allows_next_job(self):
        previous = signal.getsignal(signal.SIGALRM)

        def fire_on_exit(timer, seconds):
            if not seconds:
                signal.getsignal(signal.SIGALRM)(signal.SIGALRM, None)

        try:
            with patch("signal.setitimer", side_effect=fire_on_exit):
                with self.assertRaisesRegex(WorkspaceError, "timeout"):
                    with _deadline(1):
                        pass
            self.assertIs(signal.getsignal(signal.SIGALRM), previous)
            with _deadline(1):
                pass
        finally:
            signal.signal(signal.SIGALRM, previous)

    def test_reap_interrupted_tool_inside_rootfs_only(self):
        with _slot(self.base) as directory:
            pass
        root = directory / "crl-rootfs-abcdefgh"
        root.mkdir(mode=0o700)
        tool = root / "crl-tool-abcdefgh"
        tool.mkdir(mode=0o700)
        inputs = tool / "input" / "app"
        inputs.mkdir(parents=True)
        (inputs / "one.py").write_bytes(b"synthetic")
        keep = self.base / "keep"
        keep.write_bytes(b"keep")
        (tool / "link").symlink_to(keep)
        with _slot(self.base):
            self.assertFalse(root.exists())
            self.assertEqual(keep.read_bytes(), b"keep")
