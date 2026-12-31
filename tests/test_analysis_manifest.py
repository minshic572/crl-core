import hashlib
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from crl.analysis.fetch import Image, Layer
from crl.analysis.identify import (
    ApplicationIdentity, RuntimeConfig, RuntimeEnvironment, identify_application, parse_runtime_config,
)
from crl.analysis.manifest import (
    SELECTION_POLICY, ManifestError, build_manifest,
)
from crl.analysis.rootfs import Rootfs, RootfsError, merged_rootfs
from tests.test_analysis_rootfs import archive

TAR = "application/vnd.oci.image.layer.v1.tar"


class ManifestTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.work = self.base / "work"
        self.work.mkdir()
        self.n = 0

    def view(self, *entries):
        self.n += 1
        raw = archive(*entries)
        path = self.base / str(self.n)
        path.write_bytes(raw)
        layer = Layer(path, "sha256:" + hashlib.sha256(raw).hexdigest(), TAR)
        image = Image("oci://example.test/team/app", "root", "manifest", "linux/arm64", (layer,))
        return merged_rootfs(image, workspace=self.work)

    def manifest_for(self, view, working_dir="/app"):
        identity = identify_application(view.entries, RuntimeConfig(working_dir), "linux/arm64")
        return build_manifest(view, identity)

    def by_path(self, manifest):
        return {item.path: item for item in manifest.files}

    def test_selection_reasons_digests_and_limits(self):
        big = b"#" * (1024 * 1024 + 1)
        with self.view(
            ("app/main.py", b"print('ok')\n"),
            ("app/bad.py", b"def broken(:\n"),
            ("app/bytes.py", b"\xff\xfe\x00"),
            ("app/empty.py", b""),
            ("app/big.py", big),
            ("app/web.js", b"console.log(1)\n"),
            ("app/blob.bin", b"bin"),
            ("app/__pycache__/main.cpython-311.pyc", b"bytecode"),
            ("app/node_modules/x/index.js", b"module.exports = 1\n"),
            ("usr/bin/python3.11", b"\x7fELF" + b"\x00" * 4),
            ("opt/custom/tool", b"opaque"),
            ("etc/", None),
        ) as view:
            manifest = self.manifest_for(view)
        files = self.by_path(manifest)
        self.assertEqual(manifest.selection_policy, SELECTION_POLICY)
        self.assertEqual([item.file_id for item in manifest.files],
                         [f"F{i}" for i in range(1, len(manifest.files) + 1)])
        self.assertEqual([item.path for item in manifest.files], sorted(files))
        self.assertEqual(set(manifest.selected_ids), {
            files["app/main.py"].file_id, files["app/bad.py"].file_id,
            files["app/bytes.py"].file_id,
        })
        for path in ("app/main.py", "app/bad.py", "app/bytes.py"):
            item = files[path]
            self.assertTrue(item.selected)
            self.assertEqual(item.reason, "selected_python_application_source")
            self.assertEqual(item.ownership, "application")
            self.assertEqual(item.applicability, "supported")
            expected = "sha256:" + hashlib.sha256(
                {"app/main.py": b"print('ok')\n", "app/bad.py": b"def broken(:\n",
                 "app/bytes.py": b"\xff\xfe\x00"}[path]).hexdigest()
            self.assertEqual(item.sha256, expected)
        self.assertEqual((files["app/empty.py"].selected, files["app/empty.py"].reason),
                         (False, "excluded_empty_file"))
        self.assertEqual(files["app/big.py"].reason, "excluded_source_size_limit")
        self.assertIn("source_size_limit", files["app/big.py"].limitations)
        self.assertEqual(files["app/web.js"].reason, "excluded_source_language_javascript")
        self.assertEqual(files["app/blob.bin"].reason, "excluded_binary_extension")
        self.assertEqual(files["app/__pycache__/main.cpython-311.pyc"].reason,
                         "excluded_python_bytecode")
        self.assertEqual(files["app/node_modules/x/index.js"].reason,
                         "excluded_ownership_third_party_dependency")
        self.assertEqual(files["usr/bin/python3.11"].reason, "excluded_ownership_system")
        self.assertEqual(files["opt/custom/tool"].reason, "excluded_ownership_unknown")
        self.assertTrue(files["app/big.py"].required)
        self.assertEqual(set(manifest.required_ids),
                         set(manifest.selected_ids) | {files["app/big.py"].file_id})
        self.assertIn("unknown_ownership_present", manifest.limitations)
        self.assertEqual(manifest.scope_limitations, ("source_size_limit",))
        self.assertEqual(manifest.skipped_entries, (("directory", 1),))
        self.assertTrue(manifest.manifest_sha256.startswith("sha256:"))
        self.assertEqual(manifest.counts,
                         (("excluded", 8), ("files", 11), ("required", 4), ("selected", 3)))

    def test_required_denominator_keeps_over_limit_and_unreadable_files(self):
        with self.view(("app/a.py", b"x = 1\n"), ("app/b.py", b"y = 2\n" * 5),
                       ("app/c.py", b"z = 3\n")) as view:
            original = Rootfs.sha256

            def broken(root, name):
                if name == "app/c.py":
                    raise RootfsError("unavailable")
                return original(root, name)

            with patch.object(Rootfs, "sha256", broken):
                identity = identify_application(
                    view.entries, RuntimeConfig("/app"), "linux/arm64")
                manifest = build_manifest(view, identity, max_source_bytes=16)
        files = self.by_path(manifest)
        self.assertEqual(manifest.required_ids,
                         (files["app/a.py"].file_id, files["app/b.py"].file_id,
                          files["app/c.py"].file_id))
        self.assertEqual(manifest.selected_ids, (files["app/a.py"].file_id,))
        self.assertTrue(files["app/b.py"].required)
        self.assertFalse(files["app/b.py"].selected)
        self.assertEqual(files["app/b.py"].reason, "excluded_source_size_limit")
        self.assertTrue(files["app/c.py"].required)
        self.assertFalse(files["app/c.py"].selected)
        self.assertEqual(files["app/c.py"].reason, "excluded_read_failed")
        self.assertEqual(manifest.scope_limitations,
                         ("source_read_failed", "source_size_limit"))
        self.assertEqual(manifest.counts,
                         (("excluded", 2), ("files", 3), ("required", 3), ("selected", 1)))

    def test_identity_state_and_unknown_ownership_limit_coverage(self):
        with self.view(("etc/os-release", b"id=x\n"), ("opt/custom/tool", b"opaque")) as view:
            identity = identify_application(view.entries, RuntimeConfig(), "linux/arm64")
            manifest = build_manifest(view, identity)
        self.assertEqual(manifest.identity_status, "insufficient")
        self.assertEqual(manifest.identity_reason, "no_runtime_hints")
        self.assertEqual(manifest.required_ids, ())
        self.assertIn("identity_insufficient_no_runtime_hints", manifest.scope_limitations)
        self.assertIn("unknown_ownership_present", manifest.limitations)
        self.assertNotIn("unknown_ownership_present", manifest.scope_limitations)
        failed = ApplicationIdentity(
            "failed", "invalid_input", (), (), RuntimeEnvironment("linux/arm64", (), ()), ())
        with self.view(("etc/os-release", b"id=x\n")) as view:
            manifest = build_manifest(view, failed)
        self.assertIn("identity_failed_invalid_input", manifest.scope_limitations)
        self.assertEqual(manifest.identity_status, "failed")

    def test_missing_entrypoint_limits_scope_despite_conventional_directory(self):
        with self.view(("app/a.py", b"pass")) as view:
            runtime = parse_runtime_config({"config": {"Entrypoint": ["python", "/app/missing.py"]}})
            identity = identify_application(view.entries, runtime, "linux/arm64")
            manifest = build_manifest(view, identity)
            clean = self.manifest_for(view, working_dir=None)
        self.assertEqual(manifest.identity_status, "identified")
        self.assertEqual(manifest.selected_ids, ("F1",))
        self.assertIn("entrypoint_script_missing", manifest.scope_limitations)
        self.assertIn("entrypoint_script_missing", manifest.limitations)
        self.assertNotEqual(manifest.manifest_sha256, clean.manifest_sha256)

    def test_only_unknown_python_candidates_affect_scope(self):
        for name, data, blocks in (("LICENSE", b"text", False), ("other.py", b"", False),
                                   ("other.py", b"pass", True), ("other.pyc", b"abc", False)):
            with self.subTest(name=name), self.view(("app/a.py", b"pass"), ("opt/" + name, data)) as view:
                manifest = self.manifest_for(view)
                self.assertEqual(manifest.required_ids, ("F1",))
                self.assertIn("unknown_ownership_present", manifest.limitations)
                self.assertEqual("unknown_ownership_present" in manifest.scope_limitations, blocks)

    def test_explicit_root_script_does_not_claim_entire_image(self):
        with self.view(("main.py", b"pass"), ("other.py", b"pass")) as view:
            runtime = parse_runtime_config({"config": {"Entrypoint": ["python", "--"], "Cmd": ["/main.py"]}})
            identity = identify_application(view.entries, runtime, "linux/arm64")
            manifest = build_manifest(view, identity)
        self.assertEqual(identity.status, "identified")
        self.assertEqual(manifest.selected_ids, ("F1",))
        self.assertEqual(manifest.files[1].ownership, "unknown")

    def test_python_source_starting_with_mz_is_selected(self):
        with self.view(("app/main.py", b"MZ = 1\nprint(MZ)\n")) as view:
            manifest = self.manifest_for(view)
        item = manifest.files[0]
        self.assertTrue(item.selected)
        self.assertEqual(item.reason, "selected_python_application_source")

    def test_read_failures_stay_in_denominator_and_limit_scope(self):
        with self.view(("app/main.py", b"x = 1\n"), ("app/other.py", b"y = 2\n")) as view:
            original = Rootfs.sha256

            def broken(root, name):
                if name == "app/main.py":
                    raise RootfsError("unavailable")
                return original(root, name)

            with patch.object(Rootfs, "sha256", broken):
                manifest = self.manifest_for(view)
        files = self.by_path(manifest)
        self.assertEqual(len(manifest.files), 2)
        self.assertIsNone(files["app/main.py"].sha256)
        self.assertFalse(files["app/main.py"].selected)
        self.assertEqual(files["app/main.py"].reason, "excluded_read_failed")
        self.assertIn("read_failed", files["app/main.py"].limitations)
        self.assertTrue(files["app/other.py"].selected)
        self.assertIn("source_read_failed", manifest.scope_limitations)
        self.assertIn("digest_read_failed", manifest.limitations)
        self.assertEqual(manifest.required_ids,
                         (files["app/main.py"].file_id, files["app/other.py"].file_id))
        self.assertEqual(manifest.counts,
                         (("excluded", 1), ("files", 2), ("required", 2), ("selected", 1)))

    def test_prefix_failure_keeps_entry_and_records_limitation(self):
        with self.view(("app/main.py", b"x = 1\n")) as view:
            with patch.object(Rootfs, "read_prefix", side_effect=RootfsError("unavailable")):
                manifest = self.manifest_for(view)
        item = manifest.files[0]
        self.assertEqual(item.reason, "selected_python_application_source")
        self.assertIn("prefix_read_failed", item.limitations)
        self.assertIn("prefix_read_failed", manifest.limitations)

    def test_manifest_is_frozen_before_parsing_and_does_not_execute(self):
        with self.view(("app/main.py", b"import os\n"), ("app/bad.py", b"def (")) as view:
            with patch("subprocess.run", side_effect=AssertionError), \
                    patch("ast.parse", side_effect=AssertionError):
                manifest = self.manifest_for(view)
        self.assertEqual(len(manifest.selected_ids), 2)

    def test_deterministic_digest_and_validation(self):
        entries = (("app/main.py", b"print('a')\n"), ("app/util.py", b"x = 1\n"),
                   ("usr/bin/tool", b"bin"))
        with self.view(*entries) as view:
            first = self.manifest_for(view)
        with self.view(*reversed(entries)) as view:
            second = self.manifest_for(view)
        self.assertEqual(first, second)
        with self.view(("app/main.py", b"print('changed')\n")) as view:
            changed = self.manifest_for(view)
        self.assertNotEqual(first.manifest_sha256, changed.manifest_sha256)
        with self.view(("app/main.py", b"x")) as view:
            with self.assertRaisesRegex(ManifestError, "invalid_identity"):
                build_manifest(view, None)
            with self.assertRaisesRegex(ManifestError, "invalid_limit"):
                build_manifest(view, identify_application(
                    view.entries, RuntimeConfig("/app"), "linux/arm64"), max_source_bytes=True)


if __name__ == "__main__":
    unittest.main()
