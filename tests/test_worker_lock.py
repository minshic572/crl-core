"""Worker file-lock recovery tests for the CE-LOCK-* counterexamples."""

from __future__ import annotations

import hashlib
import json
import os
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from crl.database import open_connection
from crl.worker import _acquire_file_lock, _release_file_lock

ROOT = Path(__file__).resolve().parent.parent
LOCK_TIMEOUT_SECONDS = 20.0
WORKER_TIMEOUT_SECONDS = 30.0

_HOLD_LOCK_SCRIPT = """\
import sys
import time
from crl.worker import _acquire_file_lock

fd = _acquire_file_lock(sys.argv[1])
if fd is None:
    print("busy", flush=True)
    raise SystemExit(1)
print("locked", flush=True)
while True:
    time.sleep(60)
"""


def _config_document(data_dir: str) -> dict:
    return {
        "config_version": 2,
        "runtime": {
            "data_dir": data_dir,
            "listen_host": "127.0.0.1",
            "listen_port": 8080,
        },
        "limits": {
            "request_timeout_seconds": 5,
            "max_response_bytes": 1_048_576,
            "max_pages": 4,
            "page_size": 10,
            "max_attempts": 2,
        },
        "adapters": [{
            "id": "oci.default",
            "implementation": "builtin.oci-distribution.v1",
            "registry_origin": "http://127.0.0.1:5999",
            "allow_http": True,
            "registry_credential": {"type": "none"},
            "token_realms": [],
        }],
        "applications": [{"slug": "default"}],
        "targets": [],
        "verification_policies": [],
        "operations": {
            "allowed_operation_types": ["complete-artifact-evidence-batch"],
            "artifact_evidence_batches": {"enabled": True},
        },
    }


class WorkerLockTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.data_dir = Path(self._tmp.name)
        self.lock_path = self.data_dir / "worker.lock"
        self.db_path = self.data_dir / "crl.db"
        self.config_path = self.data_dir / "config.json"
        self.config_path.write_text(
            json.dumps(_config_document(str(self.data_dir))), encoding="utf-8")
        self.env = dict(os.environ)
        for key in (
            "CRL_CONFIG",
            "CRL_DATA_DIR",
            "CRL_ADMIN_TOKEN",
            "CRL_REPOSITORY_SELECTION_OPERATIONS_ENABLED",
            "CRL_VERIFIER_TOKEN",
            "CRL_SIGNER_TOKEN",
            "TRIVY_SERVER_TOKEN",
        ):
            self.env.pop(key, None)
        self._processes: list[subprocess.Popen] = []

    def _close_pipes(self, proc: subprocess.Popen) -> None:
        for stream in (proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass

    def _reap(self, proc: subprocess.Popen) -> None:
        if proc.poll() is None:
            proc.kill()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
        self._close_pipes(proc)

    def _spawn(self, argv: list[str]) -> subprocess.Popen:
        proc = subprocess.Popen(
            argv,
            cwd=str(ROOT),
            env=self.env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self._processes.append(proc)
        self.addCleanup(self._reap, proc)
        return proc

    def _spawn_worker(self, *args: str) -> subprocess.Popen:
        return self._spawn([
            sys.executable, "-m", "crl.worker",
            "--config", str(self.config_path), *args,
        ])

    def _spawn_script(self, code: str, *args: str) -> subprocess.Popen:
        return self._spawn([sys.executable, "-c", code, *args])

    def _run_worker(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [
                sys.executable, "-m", "crl.worker",
                "--config", str(self.config_path), *args,
            ],
            cwd=str(ROOT),
            env=self.env,
            capture_output=True,
            text=True,
            timeout=WORKER_TIMEOUT_SECONDS,
        )

    def _run_script(self, code: str, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, "-c", code, *args],
            cwd=str(ROOT),
            env=self.env,
            capture_output=True,
            text=True,
            timeout=WORKER_TIMEOUT_SECONDS,
        )

    def _wait_lock_held(self, proc: subprocess.Popen) -> None:
        deadline = time.monotonic() + LOCK_TIMEOUT_SECONDS
        while time.monotonic() < deadline:
            fd = _acquire_file_lock(str(self.lock_path))
            if fd is None:
                return
            _release_file_lock(str(self.lock_path), fd)
            if proc.poll() is not None:
                stdout, stderr = proc.communicate(timeout=5)
                self.fail(
                    "process exited before taking the lock: "
                    f"rc={proc.returncode} stdout={stdout!r} stderr={stderr!r}"
                )
            time.sleep(0.02)
        self.fail("process did not take the worker lock in time")

    def _wait_lock_released(self) -> None:
        deadline = time.monotonic() + LOCK_TIMEOUT_SECONDS
        while time.monotonic() < deadline:
            fd = _acquire_file_lock(str(self.lock_path))
            if fd is not None:
                _release_file_lock(str(self.lock_path), fd)
                return
            time.sleep(0.02)
        self.fail("worker lock was not released")

    def _stop(self, proc: subprocess.Popen) -> None:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=10)

    def test_lock_file_persists_and_is_reusable(self):
        fd = _acquire_file_lock(str(self.lock_path))
        self.assertIsNotNone(fd)
        self.assertTrue(self.lock_path.exists())
        self.assertEqual(
            stat.S_IMODE(os.stat(self.lock_path).st_mode), 0o644)
        _release_file_lock(str(self.lock_path), fd)
        self.assertTrue(self.lock_path.exists())
        self.assertEqual(self.lock_path.read_bytes(), b"")
        for _ in range(2):
            fd = _acquire_file_lock(str(self.lock_path))
            self.assertIsNotNone(fd)
            _release_file_lock(str(self.lock_path), fd)
            self.assertTrue(self.lock_path.exists())

    def test_two_workers_only_one_runs(self):
        holder = self._spawn_worker("--loop")
        self._wait_lock_held(holder)
        contender = self._run_worker("--run-once")
        self.assertEqual(contender.returncode, 3)
        lines = [line for line in contender.stderr.splitlines() if line.strip()]
        self.assertTrue(lines)
        payload = json.loads(lines[-1])
        self.assertEqual(payload["error"], "worker_lock_held")
        self.assertEqual(payload["message"], "another worker is already running")
        self._stop(holder)
        self._wait_lock_released()

    def test_stale_lock_after_sigkill_is_recovered(self):
        holder = self._spawn_worker("--loop")
        self._wait_lock_held(holder)
        holder.send_signal(signal.SIGKILL)
        holder.wait(timeout=10)
        self.assertTrue(self.lock_path.exists())
        self._wait_lock_released()
        result = self._run_worker("--run-once")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("worker_lock_held", result.stderr)
        self.assertTrue(self.lock_path.exists())

    def test_lock_released_on_construction_and_runtime_failures(self):
        prefix = (
            "import sys\n"
            "import crl.worker as worker\n"
            "from crl.config import ConfigError\n"
            "{patch}\n"
            "sys.argv = ['crl.worker', '--config', sys.argv[1], '{mode}']\n"
            "try:\n"
            "    worker.main()\n"
            "except BaseException:\n"
            "    pass\n"
        )
        cases = (
            (
                "construct_config_error",
                "--run-once",
                "class _RaisingWorker:\n"
                "    def __init__(self, config):\n"
                "        raise ConfigError('boom')\n"
                "worker.Worker = _RaisingWorker",
            ),
            (
                "run_once_runtime_error",
                "--run-once",
                "def _boom(self, operation_id=None):\n"
                "    raise RuntimeError('boom')\n"
                "worker.Worker.run_once = _boom",
            ),
            (
                "run_loop_keyboard_interrupt",
                "--loop",
                "def _boom(self):\n"
                "    raise KeyboardInterrupt()\n"
                "worker.Worker.run_loop = _boom",
            ),
        )
        for name, mode, patch in cases:
            with self.subTest(case=name):
                result = self._run_script(
                    prefix.format(patch=patch, mode=mode),
                    str(self.config_path),
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertTrue(self.lock_path.exists())
                self._wait_lock_released()

    def test_lock_contention_has_no_business_side_effects(self):
        config_before = hashlib.sha256(
            self.config_path.read_bytes()).hexdigest()
        holder = self._spawn_script(_HOLD_LOCK_SCRIPT, str(self.lock_path))
        self._wait_lock_held(holder)
        contender = self._run_worker("--run-once")
        self.assertEqual(contender.returncode, 3)
        self.assertIn("worker_lock_held", contender.stderr)
        with open_connection(str(self.db_path)) as conn:
            self.assertEqual(
                conn.execute("SELECT COUNT(*) AS n FROM worker_runs")
                .fetchone()["n"], 0)
            self.assertEqual(
                conn.execute("SELECT COUNT(*) AS n FROM operations")
                .fetchone()["n"], 0)
        self.assertEqual(
            hashlib.sha256(self.config_path.read_bytes()).hexdigest(),
            config_before)
        self._stop(holder)

    def test_standalone_lock_does_not_create_database(self):
        fd = _acquire_file_lock(str(self.lock_path))
        self.assertIsNotNone(fd)
        _release_file_lock(str(self.lock_path), fd)
        self.assertEqual(
            sorted(path.name for path in self.data_dir.iterdir()),
            ["config.json", "worker.lock"],
        )


if __name__ == "__main__":
    unittest.main()
