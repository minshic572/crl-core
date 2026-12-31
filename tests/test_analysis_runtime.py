import hashlib
import os
import subprocess
import sys
import time
import unittest
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from crl.analysis.fetch import Image, Layer, TAR_LAYER
from crl.analysis.identify import RuntimeConfig, identify_application
from crl.analysis.manifest import build_manifest
from crl.analysis.rootfs import merged_rootfs
from crl.analysis.runtime import controlled_tool
from tests.test_analysis_rootfs import archive


class RuntimeTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        raw = archive(("app/one.py", b"synthetic"), ("app/-two.py", b"two"),
                      ("app/.config", b"ignore"), ("lib/other.py", b"unselected"))
        layer = Layer(self.base / "layer", "sha256:" + hashlib.sha256(raw).hexdigest(), TAR_LAYER)
        layer.path.write_bytes(raw)
        image = Image("oci://example.test/team/app", "root", "manifest", "linux/arm64", (layer,))
        self.view = self.enterContext(merged_rootfs(image, workspace=self.base))
        identity = identify_application(self.view.entries, RuntimeConfig("/app"), image.platform)
        self.manifest = build_manifest(self.view, identity)
        self.ids = self.manifest.selected_ids
        self.version = ("-I", "-B", "-c", "print('v1')")
        self.scan = ("-I", "-B", "-c", """import os,sys
assert sys.argv[1:]==['input/app/-two.py','input/app/one.py']
assert 'SYNTH_SECRET' not in os.environ
assert not os.path.exists('input/app/.config')
assert not os.path.exists('input/lib/other.py')
assert open(sys.argv[2],'rb').read()==b'synthetic'
assert os.stat(sys.argv[2]).st_mode & 0o222 == 0
print('safe')
print('discard',file=sys.stderr)
sys.exit(1)""")

    def session(self, **kwargs):
        return controlled_tool(self.view, self.manifest, executable=Path(sys.executable),
                               version_args=self.version, scan_args=self.scan, **kwargs)

    def test_controlled_invocation_and_mapping(self):
        with patch.dict(os.environ, SYNTH_SECRET="not inherited"), self.session() as (execute, resolve):
            self.assertEqual(execute(self.version, ()), (0, b"v1\n"))
            self.assertEqual(execute(self.scan, self.ids), (1, b"safe\n"))
            self.assertEqual(resolve("input/app/one.py"), self.ids[1])
            self.assertEqual(resolve("./input/app/-two.py"), self.ids[0])
            for name in ("app/one.py", "/input/app/one.py", "input/app/../app/one.py", "input/lib/other.py"):
                with self.assertRaises(ValueError):
                    resolve(name)
            with self.assertRaises(ValueError):
                execute(self.scan, self.ids)
        with self.assertRaises(ValueError):
            resolve("input/app/one.py")
        self.assertFalse(list(self.view._directory.glob("crl-tool-*")))

    def test_reject_changed_arguments_or_selection(self):
        with self.session() as (execute, _):
            with self.assertRaises(ValueError):
                execute(self.scan, self.ids)
            execute(self.version, ())
            with patch("subprocess.Popen") as launch:
                for args, ids in ((self.version, ()), (self.scan + ("--extra",), self.ids),
                                  (self.scan, self.ids[::-1]), (self.scan, self.ids[:1])):
                    with self.assertRaises(ValueError):
                        execute(args, ids)
                launch.assert_not_called()
        with self.assertRaises(ValueError):
            execute(self.scan, self.ids)

    def test_staged_content_must_match(self):
        with self.session() as (execute, _):
            execute(self.version, ())
            with patch.object(type(self.view), "read_bytes", return_value=b"bad"), patch("subprocess.Popen") as launch:
                with self.assertRaises(ValueError):
                    execute(self.scan, self.ids)
                launch.assert_not_called()
        self.assertFalse(list(self.view._directory.glob("crl-tool-*")))

    def test_budget_and_traversal(self):
        current = self.manifest
        item = next(f for f in current.files if f.selected)
        for path in ("../bad", "/tmp/bad", "app/../bad", "app//bad", "app\\bad"):
            self.manifest = replace(current, files=tuple(
                replace(f, path=path) if f == item else f for f in current.files))
            with self.assertRaises(ValueError), self.session():
                self.fail("unsafe path")
        self.manifest = current
        with self.assertRaises(OSError), self.session(max_input_bytes=2):
            self.fail("over budget")

    def test_timeout_and_output_limit(self):
        for code, error in (("import time; time.sleep(10)", TimeoutError),
                            ("print('x'*1024)", OSError)):
            self.scan = ("-I", "-B", "-c", code)
            start = time.monotonic()
            with self.assertRaises(error), self.session(timeout_seconds=1, max_output_bytes=64) as (execute, _):
                execute(self.version, ())
                execute(self.scan, self.ids)
            self.assertLess(time.monotonic() - start, 5)
            self.assertFalse(list(self.view._directory.glob("crl-tool-*")))

    def test_invalid_profile_and_staging_budget(self):
        with self.assertRaises(ValueError), self.session(timeout_seconds=0):
            self.fail("invalid timeout allowed")
        self.view = replace(self.view, staging_bytes=1)
        with self.assertRaises(OSError), self.session():
            self.fail("workspace budget exceeded")

    def test_version_failure_cannot_launch_scan(self):
        self.version = ("-I", "-c", "raise SystemExit(2)")
        with self.session() as (execute, _):
            self.assertEqual(execute(self.version, ()), (2, b""))
            with self.assertRaises(ValueError):
                execute(self.scan, self.ids)

    def test_interrupt_kills_process_and_removes_staged_tree(self):
        self.scan = ("-I", "-c", "import time; time.sleep(10)")
        launch = subprocess.Popen
        children = []

        def record(*args, **kwargs):
            children.append(launch(*args, **kwargs))
            return children[-1]

        with self.session() as (execute, _):
            execute(self.version, ())
            with patch("subprocess.Popen", side_effect=record), \
                    patch("selectors.DefaultSelector.select", side_effect=KeyboardInterrupt):
                with self.assertRaises(KeyboardInterrupt):
                    execute(self.scan, self.ids)
        self.assertIsNotNone(children[0].returncode)
        self.assertFalse(list(self.view._directory.glob("crl-tool-*")))
