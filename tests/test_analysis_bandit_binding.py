import hashlib
import json
import os
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from crl.analysis import bandit_binding as binding
from crl.analysis.fetch import Image, Layer, TAR_LAYER
from crl.analysis.identify import RuntimeConfig, identify_application
from crl.analysis.manifest import build_manifest
from crl.analysis.rootfs import merged_rootfs
from tests.test_analysis_rootfs import archive


class BindingTests(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(TemporaryDirectory()))
        self.tool = Path(os.environ.get("CRL_TEST_BANDIT", "/missing/bandit"))

    def prepare(self, *files, limit=1024):
        data = archive(*files)
        layer = Layer(self.base / "layer", "sha256:" + hashlib.sha256(data).hexdigest(), TAR_LAYER)
        layer.path.write_bytes(data)
        image = Image("oci://example.test/team/app", "root", "manifest", "linux/arm64", (layer,))
        view = self.enterContext(merged_rootfs(image, workspace=self.base))
        identity = identify_application(view.entries, RuntimeConfig("/app"), image.platform)
        return view, build_manifest(view, identity, max_source_bytes=limit)

    def test_no_selection_never_invokes_adapter(self):
        view, manifest = self.prepare(("app/main.py", b"pass"), limit=1)
        self.assertEqual(len(manifest.required_ids), 1)
        with patch.object(binding, "controlled_tool") as tool:
            self.assertIsNone(binding.run_local_bandit(view, manifest, executable=self.tool))
            tool.assert_not_called()

    def test_approved_profile_and_failure_before_launch(self):
        view, manifest = self.prepare(("app/main.py", b"pass"))
        with patch.object(binding.executor, "SCAN_ARGS", ("--changed",)), \
                patch.object(binding, "controlled_tool") as tool:
            result = binding.run_local_bandit(view, manifest, executable=self.tool)
            self.assertEqual(result["error"], "tool_error")
            tool.assert_not_called()
        result = binding.run_local_bandit(view, manifest, executable=self.base / "missing")
        self.assertEqual(result, dict(execution="failed", error="tool_error", files=None, findings=None))
        self.assertRegex(binding.RULES_AND_CONFIG_SHA256, r"^[0-9a-f]{64}$")

    @unittest.skipUnless(os.environ.get("CRL_TEST_BANDIT"), "requires isolated Bandit 1.9.4")
    def test_offline_real_report_and_cleanup(self):
        view, manifest = self.prepare(
            ("app/one/main.py", b"assert True, 'OMIT_SYNTHETIC'\n"),
            ("app/two/main.py", b"def incomplete(\n"),
            ("app/three/space name.py", b"assert True  # nosec B101\n"),
            ("app/.bandit", b"ignored"),
        )
        ids = {f.path: f.file_id for f in manifest.files}
        result = binding.run_local_bandit(view, manifest, executable=self.tool)
        self.assertEqual(result["execution"], "completed")
        self.assertEqual(result["files"], {ids["app/one/main.py"]: "checked",
                                           ids["app/two/main.py"]: "error",
                                           ids["app/three/space name.py"]: "checked"})
        self.assertEqual([(r["file"], r["ruleId"]) for r in result["findings"]],
                         [(ids["app/one/main.py"], "B101")])
        for value in ("OMIT_SYNTHETIC", "main.py", "input/", str(self.base)):
            self.assertNotIn(value, json.dumps(result))
        self.assertFalse(list(self.base.rglob("crl-tool-*")))

    @unittest.skipUnless(os.environ.get("CRL_TEST_BANDIT"), "requires isolated Bandit 1.9.4")
    def test_real_clean_and_output_limit(self):
        view, manifest = self.prepare(("app/main.py", b"value = 1\n"))
        result = binding.run_local_bandit(view, manifest, executable=self.tool)
        self.assertEqual(result, dict(execution="completed", error=None, files={"F1": "checked"}, findings=[]))
        result = binding.run_local_bandit(view, manifest, executable=self.tool, max_output_bytes=128)
        self.assertEqual(result, dict(execution="failed", error="tool_error", files=None, findings=None))
        self.assertFalse(list(self.base.rglob("crl-tool-*")))

    def test_timeout_has_no_partial_report(self):
        view, manifest = self.prepare(("app/one.py", b"pass"))
        replies = [(0, b"bandit 1.9.4\n"), TimeoutError("OMIT_SYNTHETIC")]
        with patch("crl.analysis.runtime._run", side_effect=replies) as run:
            result = binding.run_local_bandit(view, manifest, executable=Path(sys.executable))
        self.assertEqual(run.call_count, 2)
        self.assertEqual(result, dict(execution="failed", error="timeout", files=None, findings=None))
        self.assertFalse(list(self.base.rglob("crl-tool-*")))

    def test_summary_selection_and_unknown(self):
        for files, expected in [
            ([("app/main.py", b"pass")], "zero"),
            ([("app/main.py", b"")], "not_applicable"),
            ([("other/main.py", b"pass")], "unknown"),
        ]:
            view, manifest = self.prepare(*files, limit=1)
            result = binding.assess_bandit(view, manifest, executable=self.tool)
            self.assertEqual(result["execution"], "not_run")
            self.assertEqual(result["coverage"]["status"], expected)
            self.assertIsNone(result["findings"])

    def test_summary_reconciles_denominator(self):
        from crl.analysis.rootfs import Rootfs, RootfsError
        original = Rootfs.sha256
        def digest(view, path):
            if path.endswith("b.py"):
                raise RootfsError("private")
            return original(view, path)
        with patch.object(Rootfs, "sha256", digest):
            view, manifest = self.prepare(("app/a.py", b"pass"), ("app/b.py", b"pass"),
                                          ("app/c.py", b"12345"), ("app/d.pyc", b"x"), limit=4)
        from crl.analysis.result import normalize
        report = dict(execution="completed", files={"F1": "checked"}, error=None, findings=[])
        result = normalize(manifest, report, parsed={"F1": True})
        cov = result["coverage"]
        self.assertEqual([cov[k] for k in ("status", "required", "selected", "checked", "errors", "skipped")],
                         ["partial", 3, 1, 1, 1, 1])
        self.assertEqual(sum(cov["excluded"].values()), 1)
        self.assertEqual(result["findings"], [])
        self.assertNotIn("app/", json.dumps(result))

    def test_malformed_provider_fields_fail_before_statement(self):
        from crl.analysis.result import normalize
        _, manifest = self.prepare(("app/main.py", b"pass"))
        finding = dict(file="F1", ruleId="B101", severity="LOW", confidence="HIGH",
                       startLine=1, endLine=1)
        for key in ("status", "file", "severity", "confidence"):
            for bad in (None, [], {}):
                with self.subTest(key=key, value=bad):
                    report = dict(execution="completed", error=None, files={"F1": "checked"},
                                  findings=[finding.copy()])
                    if key == "status":
                        report["files"]["F1"] = bad
                    else:
                        report["findings"][0][key] = bad
                    result = normalize(manifest, report, parsed={"F1": True})
                    self.assertEqual(result["error"], "invalid_report")
                    self.assertIsNone(result["findings"])

    def test_summary_invalid_and_unchecked(self):
        from dataclasses import replace
        from crl.analysis.result import normalize
        _, manifest = self.prepare(("app/main.py", b"pass"))
        report = dict(execution="completed", files={"F1": "checked"}, error=None, findings=[])
        for bad in [None, dict(report, files={}), dict(report, files={"F1": "private"}),
                    dict(report, findings=[{"message": "private"}]), dict(report, findings=None)]:
            result = normalize(manifest, bad, parsed={"F1": True})
            self.assertEqual(result["coverage"]["status"], "unknown")
            self.assertIsNone(result["findings"])
            self.assertNotIn("private", json.dumps(result))
        for bad in [replace(manifest, required_ids=()), replace(manifest, manifest_sha256="private")]:
            self.assertEqual(normalize(bad, report, parsed={"F1": True})["execution"], "failed")
        self.assertEqual(normalize(manifest, report, parsed={})["execution"], "failed")
        for status in ("checked", "error", "skipped"):
            data = dict(report, files={"F1": status}, findings=[] if status == "checked" else None)
            result = normalize(manifest, data, parsed={"F1": status != "checked"})
            self.assertEqual(result["coverage"]["status"], "zero")
            self.assertIsNone(result["findings"])

    @unittest.skipUnless(os.environ.get("CRL_TEST_BANDIT"), "requires isolated Bandit 1.9.4")
    def test_summary_real(self):
        for source, expected in [(b"pass", "complete"), (b"def broken(", "partial")]:
            view, manifest = self.prepare(("app/a.py", b"assert True\n"), ("app/b.py", source))
            result = binding.assess_bandit(view, manifest, executable=self.tool)
            self.assertEqual(result["coverage"]["status"], expected)
            self.assertEqual(result["findings"][0]["ruleId"], "B101")
            self.assertNotIn("app/", json.dumps(result))
            self.assertFalse(list(self.base.rglob("crl-tool-*")))

    def test_complete_empty_requires_known_scope(self):
        from crl.analysis.result import normalize
        from crl.analysis.rootfs import Rootfs, RootfsError
        report = dict(execution="completed", files={"F1": "checked"}, error=None, findings=[])
        _, manifest = self.prepare(("app/a.py", b"pass"))
        clean = normalize(manifest, report, parsed={"F1": True})
        self.assertEqual(clean["coverage"]["status"], "complete")
        self.assertEqual(clean["findings"], [])
        failure = dict(execution="failed", error="timeout", files=None, findings=None)
        result = normalize(manifest, failure, parsed={})
        self.assertEqual(result["error"], "timeout")
        self.assertIsNone(result["findings"])
        with patch.object(Rootfs, "read_prefix", side_effect=RootfsError("private")):
            _, limited = self.prepare(("app/a.py", b"pass"))
        result = normalize(limited, report, parsed={"F1": True})
        self.assertEqual(result["coverage"]["status"], "partial")
        self.assertIn({"reason": "prefix_read_failed"}, result["coverage"]["limitations"])

    def test_findings_preserve_duplicates_and_reject_untrusted_fields(self):
        from crl.analysis.result import normalize
        _, manifest = self.prepare(("app/a.py", b"pass"))
        item = dict(file="F1", ruleId="B101", severity="LOW", confidence="HIGH", startLine=1, endLine=1)
        report = dict(execution="completed", files={"F1": "checked"}, error=None, findings=[item, item])
        self.assertEqual(normalize(manifest, report, parsed={"F1": True})["findings"], [item, item])
        for extra in [dict(code="private"), dict(startLine=True), dict(file="F2"), dict(ruleId="private")]:
            result = normalize(manifest, dict(report, findings=[item | extra]), parsed={"F1": True})
            self.assertEqual(result["error"], "invalid_report")
            self.assertNotIn("private", json.dumps(result))
