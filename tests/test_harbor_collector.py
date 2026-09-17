"""
Tests for the Harbor collector/parser module.
All fixtures loaded via the JSON fixture loader.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from tests.fixtures import load_fixture

HARBOR_BASE_URL = "http://harbor.crl:5080"


class HarborArtifactParserTests(unittest.TestCase):

    def test_parse_artifact_image_index(self):
        from crl.collectors.harbor import parse_artifact
        art = parse_artifact(
            load_fixture("harbor/artifact_index.json"),
            "target-v3-cicd/target-v3-cicd", "app-1", HARBOR_BASE_URL,
        )
        self.assertEqual(art.artifact_kind, "ociImageIndex")
        self.assertEqual(
            art.digest_hex,
            "63cd954307239a7282189c6471221b734c2643d137081806361696217f2d35ad",
        )
        self.assertIn("target-v3-cicd", art.repository_uri)
        self.assertTrue(art.id.startswith("art-"))

    def test_parse_artifact_no_vulnerabilities(self):
        from crl.collectors.harbor import parse_artifact
        art = parse_artifact(
            load_fixture("harbor/no_vuln_artifact.json"),
            "target-v3-cicd/target-v3-cicd", "app-1", HARBOR_BASE_URL,
        )
        self.assertEqual(art.artifact_kind, "ociImage")
        self.assertEqual(art.platform_arch, "amd64")

    def test_parse_multi_platform_index(self):
        from crl.collectors.harbor import parse_artifact
        art = parse_artifact(
            load_fixture("harbor/multi_platform_index.json"),
            "target-v3-cicd/target-v3-cicd", "app-1", HARBOR_BASE_URL,
        )
        self.assertEqual(art.artifact_kind, "ociImageIndex")

    def test_parse_artifact_stable_id(self):
        from crl.collectors.harbor import parse_artifact
        fx = load_fixture("harbor/artifact_index.json")
        a1 = parse_artifact(fx, "target-v3-cicd/target-v3-cicd", "app-1", HARBOR_BASE_URL)
        a2 = parse_artifact(fx, "target-v3-cicd/target-v3-cicd", "app-1", HARBOR_BASE_URL)
        self.assertEqual(a1.id, a2.id)

    def test_parse_artifact_missing_digest(self):
        from crl.collectors.harbor import parse_artifact
        bad = {"type": "IMAGE", "id": 1}
        with self.assertRaises(ValueError):
            parse_artifact(bad, "repo", "app-1", HARBOR_BASE_URL)

    def test_parse_artifact_bad_digest(self):
        from crl.collectors.harbor import parse_artifact
        bad = {"type": "IMAGE", "digest": "sha512:abcdef", "id": 1}
        with self.assertRaises(ValueError):
            parse_artifact(bad, "repo", "app-1", HARBOR_BASE_URL)

    def test_parse_artifact_bad_size_bool_raises(self):
        from crl.collectors.harbor import parse_artifact
        bad = {
            "id": 1, "type": "IMAGE",
            "digest": "sha256:" + "a" * 64,
            "size": True,
            "extra_attrs": {},
            "tags": None,
            "references": [],
            "scan_overview": {},
        }
        with self.assertRaises(ValueError):
            parse_artifact(bad, "repo", "app-1", HARBOR_BASE_URL)


class HarborTagParserTests(unittest.TestCase):

    def test_parse_tags_normal(self):
        from crl.collectors.harbor import parse_tags
        fx = load_fixture("harbor/artifact_index.json")
        tags = parse_tags(fx, "art-1", "oci://harbor.crl:5080/target-v3-cicd/target-v3-cicd")
        self.assertEqual(len(tags), 2)
        tag_names = {t.tag for t in tags}
        self.assertIn("latest", tag_names)
        self.assertIn("sha-7afe032173a6", tag_names)

    def test_parse_tags_none(self):
        from crl.collectors.harbor import parse_tags
        tags = parse_tags({"tags": None}, "art-1", "oci://h.crl:5080/repo")
        self.assertEqual(len(tags), 0)

    def test_parse_tags_not_list_raises(self):
        from crl.collectors.harbor import parse_tags
        with self.assertRaises(ValueError):
            parse_tags({"tags": "not-a-list", "id": 1}, "art-1", "oci://h.crl:5080/repo")

    def test_parse_tags_empty(self):
        from crl.collectors.harbor import parse_tags
        tags = parse_tags({"tags": []}, "art-1", "oci://h.crl:5080/repo")
        self.assertEqual(len(tags), 0)

    def test_parse_tags_whitespace_raises(self):
        from crl.collectors.harbor import parse_tags
        bad = {
            "id": 1,
            "tags": [{"name": "   ", "push_time": "2026-01-01T00:00:00Z"}],
        }
        with self.assertRaises(ValueError):
            parse_tags(bad, "art-1", "oci://h.crl:5080/repo")


class HarborVulnerabilityParserTests(unittest.TestCase):

    def test_parse_vuln_summary(self):
        from crl.collectors.harbor import parse_vulnerability_summary
        fx = load_fixture("harbor/artifact_index.json")
        summary = parse_vulnerability_summary(fx, "art-1")
        self.assertIsNotNone(summary)
        self.assertEqual(summary.total, 12)
        self.assertEqual(summary.critical, 0)
        self.assertEqual(summary.high, 2)
        self.assertEqual(summary.medium, 6)
        self.assertEqual(summary.low, 4)

    def test_parse_no_vulnerabilities(self):
        from crl.collectors.harbor import parse_vulnerability_summary
        fx = load_fixture("harbor/no_vuln_artifact.json")
        summary = parse_vulnerability_summary(fx, "art-1")
        self.assertIsNone(summary)

    def test_parse_malformed_scan_overview_raises(self):
        from crl.collectors.harbor import parse_vulnerability_summary
        bad = {
            "id": 1,
            "scan_overview": "not-an-object",
        }
        with self.assertRaises(ValueError):
            parse_vulnerability_summary(bad, "art-1")

    def test_parse_bool_severity_raises(self):
        from crl.collectors.harbor import parse_vulnerability_summary
        bad = {
            "id": 1,
            "scan_overview": {
                "application/vnd.security.vulnerability.report; version=1.1": {
                    "summary": {
                        "total": 1, "fixable": 0,
                        "summary": {"Critical": True},
                    },
                },
            },
        }
        with self.assertRaises(ValueError):
            parse_vulnerability_summary(bad, "art-1")

    def test_parse_negative_severity_raises(self):
        from crl.collectors.harbor import parse_vulnerability_summary
        bad = {
            "id": 1,
            "scan_overview": {
                "application/vnd.security.vulnerability.report; version=1.1": {
                    "summary": {
                        "total": 1, "fixable": 0,
                        "summary": {"Critical": -1},
                    },
                },
            },
        }
        with self.assertRaises(ValueError):
            parse_vulnerability_summary(bad, "art-1")


class HarborAccessoryParserTests(unittest.TestCase):

    def test_parse_accessories(self):
        from crl.collectors.harbor import parse_accessories
        fx = load_fixture("harbor/accessories.json")
        accs = parse_accessories(fx, "art-1")
        self.assertEqual(len(accs), 3)
        types = {a.accessory_type for a in accs}
        self.assertIn("cosign.signature", types)
        self.assertIn("cosign.sbom", types)

    def test_parse_many_accessories(self):
        from crl.collectors.harbor import parse_accessories
        fx = load_fixture("harbor/many_accessories.json")
        accs = parse_accessories(fx, "art-1")
        self.assertEqual(len(accs), 5)

    def test_parse_accessory_missing_type(self):
        from crl.collectors.harbor import parse_accessories
        with self.assertRaises(ValueError):
            parse_accessories(
                [{"id": 401, "artifact_id": 1,
                  "digest": "sha256:" + "9" * 64,
                  "size": 1024,
                  "creation_time": "2026-07-26T10:00:00.000Z"}],
                "art-1",
            )

    def test_parse_accessory_bad_digest_raises(self):
        from crl.collectors.harbor import parse_accessories
        with self.assertRaises(ValueError):
            parse_accessories(
                [{"artifact_id": 1, "digest": "bad", "type": "cosign.sbom"}],
                "art-1",
            )


class HarborParserNoNetworkTests(unittest.TestCase):

    def test_no_network_imports(self):
        import crl.collectors.harbor as mod
        source = mod.__file__
        if source is None:
            self.skipTest("no source file")
        with open(source) as fh:
            content = fh.read()
        self.assertNotIn("import urllib.request", content)
        self.assertNotIn("import urllib3", content)
        self.assertNotIn("import requests", content)
        self.assertNotIn("from http.client", content)


if __name__ == "__main__":
    unittest.main()
