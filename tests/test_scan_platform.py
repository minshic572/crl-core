"""
Scan platform resolution tests — multi-platform OCI image scanning.

Covers the pure resolver helpers, the Harbor references client method, the
fail-safe end-to-end resolver, and the fixed argument arrays produced by the
tool handlers when a platform is pinned.
"""

import json
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from crl.operations import scan_resolver as resolver


class ChildPlatformsTests(unittest.TestCase):
    def test_valid_refs_extracted(self):
        refs = [
            {"child_digest": "sha256:aa", "platform": {"os": "linux", "architecture": "amd64"}},
            {"child_digest": "sha256:bb", "platform": {"os": "linux", "architecture": "arm64"}},
        ]
        self.assertEqual(
            resolver.child_platforms(refs),
            [("linux", "amd64"), ("linux", "arm64")],
        )

    def test_unknown_and_malformed_refs_ignored(self):
        refs = [
            {"child_digest": "sha256:aa", "platform": {"os": "linux", "architecture": "unknown"}},
            {"child_digest": "sha256:bb", "platform": {"os": "unknown", "architecture": "arm64"}},
            {"child_digest": "sha256:cc", "platform": {"os": "linux"}},
            {"child_digest": "sha256:dd", "platform": "not-a-dict"},
            {"child_digest": "sha256:ee"},  # no platform key
            "junk",
            {"child_digest": "sha256:ff", "platform": {"os": "windows", "architecture": "amd64"}},
        ]
        self.assertEqual(
            resolver.child_platforms(refs),
            [("windows", "amd64")],
        )

    def test_empty_refs(self):
        self.assertEqual(resolver.child_platforms([]), [])


class SelectPlatformTests(unittest.TestCase):
    def test_prefers_runtime_match(self):
        refs = [
            {"platform": {"os": "linux", "architecture": "arm64"}},
            {"platform": {"os": "linux", "architecture": "amd64"}},
        ]
        self.assertEqual(resolver.select_platform(refs, "linux", "amd64"), "linux/amd64")

    def test_single_candidate_fallback_when_no_runtime_match(self):
        refs = [{"platform": {"os": "linux", "architecture": "arm64"}}]
        self.assertEqual(resolver.select_platform(refs, "linux", "amd64"), "linux/arm64")

    def test_ambiguous_returns_none(self):
        refs = [
            {"platform": {"os": "linux", "architecture": "arm64"}},
            {"platform": {"os": "linux", "architecture": "ppc64le"}},
        ]
        self.assertIsNone(resolver.select_platform(refs, "linux", "amd64"))

    def test_no_children_returns_none(self):
        self.assertIsNone(resolver.select_platform([], "linux", "amd64"))


class SplitRepositoryPathTests(unittest.TestCase):
    def test_oci_scheme(self):
        self.assertEqual(
            resolver._split_repository_path(
                "oci://harbor.crl:5080/cyber-resilience/dashboard"
            ),
            ("cyber-resilience", "dashboard"),
        )

    def test_no_scheme(self):
        self.assertEqual(
            resolver._split_repository_path("harbor.crl:5080/cyber-resilience/dashboard"),
            ("cyber-resilience", "dashboard"),
        )

    def test_missing_project_returns_empty(self):
        self.assertEqual(resolver._split_repository_path("oci://harbor.crl:5080/"), ("", ""))


class RuntimePlatformTests(unittest.TestCase):
    def test_amd64_normalisation(self):
        with mock.patch.object(resolver._platform_mod, "machine", return_value="x86_64"), \
             mock.patch.object(resolver._platform_mod, "system", return_value="Linux"):
            self.assertEqual(resolver.runtime_platform(), ("linux", "amd64"))

    def test_arm64_normalisation(self):
        with mock.patch.object(resolver._platform_mod, "machine", return_value="aarch64"), \
             mock.patch.object(resolver._platform_mod, "system", return_value="Linux"):
            self.assertEqual(resolver.runtime_platform(), ("linux", "arm64"))


class ResolveScanPlatformTests(unittest.TestCase):
    BASE = "http://harbor.crl:5080"

    def _refs(self, *platforms):
        return [
            {"child_digest": f"sha256:{i:064x}", "platform": {"os": os, "architecture": arch}}
            for i, (os, arch) in enumerate(platforms)
        ]

    def test_missing_creds_returns_none(self):
        result = resolver.resolve_scan_platform(
            "oci://harbor.crl:5080/proj/repo", "a" * 64,
            harbor_base_url=self.BASE, harbor_username="", harbor_password="",
        )
        self.assertIsNone(result)

    def test_arm64_only_image_resolved_from_references(self):
        refs = self._refs(("linux", "arm64"), ("unknown", "unknown"))
        fake = mock.Mock()
        fake.get_artifact_references.return_value = refs
        with mock.patch.object(resolver._platform_mod, "machine", return_value="x86_64"), \
             mock.patch.object(resolver._platform_mod, "system", return_value="Linux"), \
             mock.patch("crl.collectors.harbor_client.HarborClient", return_value=fake):
            platform = resolver.resolve_scan_platform(
                "oci://harbor.crl:5080/cyber-resilience/dashboard", "a" * 64,
                harbor_base_url=self.BASE, harbor_username="u", harbor_password="p",
            )
        self.assertEqual(platform, "linux/arm64")

    def test_runtime_match_preferred(self):
        refs = self._refs(("linux", "arm64"), ("linux", "amd64"))
        fake = mock.Mock()
        fake.get_artifact_references.return_value = refs
        with mock.patch.object(resolver._platform_mod, "machine", return_value="x86_64"), \
             mock.patch.object(resolver._platform_mod, "system", return_value="Linux"), \
             mock.patch("crl.collectors.harbor_client.HarborClient", return_value=fake):
            platform = resolver.resolve_scan_platform(
                "harbor.crl:5080/cyber-resilience/dashboard", "a" * 64,
                harbor_base_url=self.BASE, harbor_username="u", harbor_password="p",
            )
        self.assertEqual(platform, "linux/amd64")

    def test_single_manifest_no_references_returns_none(self):
        fake = mock.Mock()
        fake.get_artifact_references.return_value = []
        with mock.patch("crl.collectors.harbor_client.HarborClient", return_value=fake):
            platform = resolver.resolve_scan_platform(
                "harbor.crl:5080/cyber-resilience/dashboard", "a" * 64,
                harbor_base_url=self.BASE, harbor_username="u", harbor_password="p",
            )
        self.assertIsNone(platform)

    def test_ambiguous_returns_none(self):
        fake = mock.Mock()
        fake.get_artifact_references.return_value = self._refs(
            ("linux", "arm64"), ("linux", "ppc64le"),
        )
        with mock.patch.object(resolver._platform_mod, "machine", return_value="x86_64"), \
             mock.patch.object(resolver._platform_mod, "system", return_value="Linux"), \
             mock.patch("crl.collectors.harbor_client.HarborClient", return_value=fake):
            platform = resolver.resolve_scan_platform(
                "harbor.crl:5080/cyber-resilience/dashboard", "a" * 64,
                harbor_base_url=self.BASE, harbor_username="u", harbor_password="p",
            )
        self.assertIsNone(platform)

    def test_transport_error_is_fail_safe(self):
        fake = mock.Mock()
        fake.get_artifact_references.side_effect = RuntimeError("harbor down")
        with mock.patch("crl.collectors.harbor_client.HarborClient", return_value=fake):
            platform = resolver.resolve_scan_platform(
                "harbor.crl:5080/cyber-resilience/dashboard", "a" * 64,
                harbor_base_url=self.BASE, harbor_username="u", harbor_password="p",
            )
        self.assertIsNone(platform)


class HarborClientReferencesTests(unittest.TestCase):
    """HarborClient.get_artifact_references parses the artifact detail response."""

    def _client_with_response(self, response):
        from crl.collectors.harbor_client import HarborClient
        transport = mock.Mock()
        transport.get_json.return_value = response
        return HarborClient(
            transport=transport, base_url="http://harbor.crl:5080",
            project="cyber-resilience", repository="dashboard",
        )

    def test_references_returned(self):
        client = self._client_with_response({
            "media_type": "application/vnd.oci.image.index.v1+json",
            "references": [
                {"child_digest": "sha256:aa", "platform": {"os": "linux", "architecture": "arm64"}},
            ],
        })
        refs = client.get_artifact_references("a" * 64)
        self.assertEqual(len(refs), 1)
        self.assertEqual(refs[0]["platform"]["architecture"], "arm64")

    def test_missing_references_is_empty(self):
        client = self._client_with_response({"media_type": "application/vnd.docker.distribution.manifest.v2+json"})
        self.assertEqual(client.get_artifact_references("a" * 64), [])

    def test_non_list_references_raises(self):
        from crl.http_transport import TransportError
        client = self._client_with_response({"references": "oops"})
        with self.assertRaises(TransportError):
            client.get_artifact_references("a" * 64)


class ToolHandlerPlatformArgsTests(unittest.TestCase):
    """Tool subprocess argument arrays pin the resolved platform."""

    def _write_through_run(self, calls, output_arg_flag):
        def fake_run(args, **kwargs):
            calls.append((list(args), kwargs.get("shell")))
            output_flag = "--output" if output_arg_flag == "--output" else "-o"
            flag_idx = args.index(output_flag)
            path = args[flag_idx + 1]
            if path.startswith("cyclonedx-json="):
                path = path.split("=", 1)[1]
            Path(path).parent.mkdir(parents=True, exist_ok=True)
            if output_flag == "--output":
                payload = json.dumps({"Results": []}).encode()
            else:
                # Syft must now produce a valid CycloneDX document for a
                # success (CRL-SYFT-02 fail-closed validation).
                payload = json.dumps({
                    "bomFormat": "CycloneDX",
                    "specVersion": "1.5",
                    "components": [],
                }).encode()
            Path(path).write_bytes(payload)
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        return fake_run

    def _subslice(self, args, needle):
        """Return True when ``needle`` appears contiguously in ``args``."""
        n = len(needle)
        return any(args[i:i + n] == list(needle) for i in range(len(args) - n + 1))

    def test_trivy_platform_pins_remote_source(self):
        from crl.operations.tool_handlers import run_trivy_image
        calls = []
        with mock.patch(
            "crl.operations.tool_handlers.subprocess.run",
            side_effect=self._write_through_run(calls, "--output"),
        ), mock.patch(
            "crl.operations.tool_handlers._detect_tool_version",
            return_value=("0.72.0", "2"),
        ):
            result = run_trivy_image(
                image_ref="harbor.crl:5080/cyber-resilience/dashboard@sha256:aa",
                trivy_server_url="http://trivy-server:4954",
                output_dir="/tmp/scan-out",
                platform="linux/arm64",
            )
        self.assertTrue(result.success, result.error_message)
        args, shell = calls[0]
        self.assertFalse(shell)
        self.assertTrue(self._subslice(args, ["--image-src", "remote"]))
        self.assertTrue(self._subslice(args, ["--platform", "linux/arm64"]))
        self.assertLess(
            args.index("--image-src"), args.index("--platform"),
        )

    def test_trivy_no_platform_no_remote_pin(self):
        from crl.operations.tool_handlers import run_trivy_image
        calls = []
        with mock.patch(
            "crl.operations.tool_handlers.subprocess.run",
            side_effect=self._write_through_run(calls, "--output"),
        ), mock.patch(
            "crl.operations.tool_handlers._detect_tool_version",
            return_value=("0.72.0", "2"),
        ):
            result = run_trivy_image(
                image_ref="harbor.crl:5080/cyber-resilience/dashboard@sha256:aa",
                trivy_server_url="http://trivy-server:4954",
                output_dir="/tmp/scan-out",
                platform=None,
            )
        self.assertTrue(result.success, result.error_message)
        args, _ = calls[0]
        self.assertNotIn("--image-src", args)
        self.assertNotIn("--platform", args)

    def test_trivy_invalid_platform_ignored(self):
        from crl.operations.tool_handlers import _platform_arg
        self.assertEqual(_platform_arg("linux/amd64"),
                         ["--image-src", "remote", "--platform", "linux/amd64"])
        self.assertEqual(_platform_arg("linux"), [])
        self.assertEqual(_platform_arg("../../../etc/passwd"), [])
        self.assertEqual(_platform_arg(""), [])
        self.assertEqual(_platform_arg(None), [])

    def test_syft_platform_pin(self):
        from crl.operations.tool_handlers import run_syft_sbom
        calls = []
        with mock.patch(
            "crl.operations.tool_handlers.subprocess.run",
            side_effect=self._write_through_run(calls, "-o"),
        ), mock.patch(
            "crl.operations.tool_handlers._detect_tool_version",
            return_value=("1.48.0", None),
        ):
            result = run_syft_sbom(
                image_ref="harbor.crl:5080/cyber-resilience/dashboard@sha256:aa",
                output_dir="/tmp/scan-out",
                platform="linux/arm64",
            )
        self.assertTrue(result.success, result.error_message)
        args, _ = calls[0]
        self.assertEqual(args[1], "harbor.crl:5080/cyber-resilience/dashboard@sha256:aa")
        self.assertTrue(self._subslice(args, ["--platform", "linux/arm64"]))


class HarborClientNestedRepositoryTests(unittest.TestCase):
    """Harbor repository names containing '/' must be double-encoded.

    Harbor's ``{repository_name}`` path segment decodes the route once, so a
    single ``%2F`` is turned back into a literal '/' and route matching fails
    (404).  The official API requires ``a/b`` to be sent as ``a%252Fb``.
    """

    BASE = "http://harbor.crl:5080"

    def _client(self, transport):
        from crl.collectors.harbor_client import HarborClient
        return HarborClient(
            transport=transport, base_url=self.BASE,
            project="cyber-resilience", repository="library/wolfi-python",
        )

    def _recording(self, response):
        transport = mock.Mock()
        got = []
        transport.get_json.side_effect = lambda url, **kw: (got.append(url), response)[1]
        return transport, got

    def test_encode_repository_double_encodes_slash(self):
        from crl.collectors.harbor_client import HarborClient
        c = HarborClient(transport=mock.Mock(), base_url=self.BASE,
                         project="p", repository="x")
        self.assertEqual(c._encode_repository("a/b"), "a%252Fb")
        self.assertEqual(c._encode_repository("library/wolfi-python"),
                         "library%252Fwolfi-python")
        self.assertEqual(c._encode_repository("a/b/c"), "a%252Fb%252Fc")
        self.assertEqual(c._encode_repository("dashboard"), "dashboard")

    def test_get_artifacts_double_encodes_nested_repository(self):
        transport, got = self._recording([])
        self._client(transport).get_artifacts()
        self.assertEqual(len(got), 1)
        url = got[0]
        self.assertIn("/repositories/library%252Fwolfi-python/artifacts", url)
        self.assertNotIn("library%2Fwolfi-python", url)

    def test_get_artifact_references_double_encodes_repository(self):
        transport, got = self._recording({
            "media_type": "application/vnd.oci.image.index.v1+json",
            "references": [],
        })
        client = self._client(transport)
        client.get_artifact_references("a" * 64)
        self.assertEqual(len(got), 1)
        url = got[0]
        self.assertIn("/repositories/library%252Fwolfi-python/artifacts/", url)

    def test_get_accessories_double_encodes_repository(self):
        transport, got = self._recording([])
        self._client(transport).get_accessories("a" * 64)
        self.assertEqual(len(got), 1)
        url = got[0]
        self.assertIn("/repositories/library%252Fwolfi-python/artifacts/", url)
        self.assertNotIn("%2Fwolfi", url)


if __name__ == "__main__":
    unittest.main()