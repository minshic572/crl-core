"""
Tests for crl.shared.validate_upstream_repository_path and the default
strip-harbor-project inference (docs/design/
verify-upstream-registry-repository-input.md §5 / §6).

The validator is the SINGLE production implementation shared by the API/queue,
the eligibility default inference and the Worker pre-flight; these tests lock
the conservative grammar and every stable error code.
"""

import unittest

from crl.shared import (
    UpstreamRepositoryPathError,
    infer_upstream_repository_default,
    validate_upstream_repository_path,
)

HARBOR_ORIGIN = "http://harbor.example:5080"

_ACCEPT = [
    "library/python",
    "cilium/cilium",
    "org/team/image",
    "repo",
    "wolfi-base",
    "team_name/image.name",
    "a",
    "a/b/c/d/e/f/g/h/i/j/k/l/m/n/o/p/q/r/s/t/u/v/w/x/y/z/0/1/2/3",
]


class AcceptTests(unittest.TestCase):
    def test_accept_list(self):
        for value in _ACCEPT:
            with self.subTest(value=value):
                self.assertEqual(
                    validate_upstream_repository_path(value), value)
                self.assertEqual(
                    validate_upstream_repository_path(
                        value, configured_registry="registry-1.docker.io"),
                    value,
                )


class RejectTests(unittest.TestCase):
    def _code(self, value, *, registry=None):
        with self.assertRaises(UpstreamRepositoryPathError) as ctx:
            validate_upstream_repository_path(value, configured_registry=registry)
        return ctx.exception.code

    def test_uri_scheme_forbidden(self):
        for value in (
            "https://docker.io/library/python",
            "http://registry.example/repo",
        ):
            self.assertEqual(self._code(value),
                             "repository_path_uri_forbidden", value)

    def test_registry_prefix_forbidden(self):
        self.assertEqual(
            self._code("docker.io/library/python"),
            "repository_path_registry_prefix_forbidden")
        self.assertEqual(
            self._code("registry.example:5000/team/image"),
            "repository_path_registry_prefix_forbidden")
        # First segment exactly equal to the configured registry host.
        self.assertEqual(
            self._code("registry-1.docker.io/library/python",
                       registry="registry-1.docker.io"),
            "repository_path_registry_prefix_forbidden")
        # Port is stripped before the exact-host comparison.
        self.assertEqual(
            self._code("127.0.0.1/library/python", registry="127.0.0.1:5000"),
            "repository_path_registry_prefix_forbidden")

    def test_tag_forbidden(self):
        self.assertEqual(self._code("library/python:3.13"),
                         "repository_path_tag_forbidden")

    def test_digest_forbidden(self):
        self.assertEqual(
            self._code("library/python@sha256:" + "a" * 64),
            "repository_path_digest_forbidden")
        self.assertEqual(
            self._code("sha256:" + "a" * 64),
            "repository_path_digest_forbidden")

    def test_leading_trailing_slashes(self):
        for value in ("/library/python", "library/python/", "library//python"):
            self.assertEqual(self._code(value),
                             "repository_path_invalid_segment", value)

    def test_upper_case_forbidden(self):
        self.assertEqual(self._code("Library/Python"),
                         "repository_path_not_lowercase")

    def test_dotdot_forbidden(self):
        self.assertEqual(self._code("library/../python"),
                         "repository_path_invalid_segment")

    def test_percent_encoding_forbidden(self):
        self.assertEqual(self._code("library/%2e%2e/python"),
                         "repository_path_uri_forbidden")

    def test_backslash_forbidden(self):
        self.assertEqual(self._code("library\\python"),
                         "repository_path_uri_forbidden")

    def test_whitespace_forbidden(self):
        self.assertEqual(self._code("library python"),
                         "repository_path_control_character")
        self.assertEqual(self._code("library\t/python"),
                         "repository_path_control_character")
        self.assertEqual(self._code(" library/python "),
                         "repository_path_control_character")

    def test_control_characters_forbidden(self):
        self.assertEqual(self._code("library/\x00python"),
                         "repository_path_control_character")
        self.assertEqual(self._code("library/\r\npython"),
                         "repository_path_control_character")

    def test_unicode_lookalike_forbidden(self):
        self.assertEqual(self._code("lιbrary/python"),
                         "repository_path_uri_forbidden")

    def test_invalid_segment_shapes(self):
        for value in ("foo.", "-foo", "foo-", "foo_", ".foo", "foo..bar"):
            self.assertEqual(self._code(value),
                             "repository_path_invalid_segment", value)

    def test_too_long(self):
        self.assertEqual(self._code("a" * 513), "repository_path_too_long")

    def test_too_many_segments(self):
        value = "/".join(["a"] * 33)
        self.assertEqual(self._code(value),
                         "repository_path_too_many_segments")

    def test_129_byte_segment(self):
        self.assertEqual(self._code("a" * 129),
                         "repository_path_invalid_segment")

    def test_non_string(self):
        for value in (None, 123, ["a/b"], b"library/python"):
            self.assertEqual(self._code(value),
                             "repository_path_invalid_type", value)

    def test_empty_and_blank(self):
        self.assertEqual(self._code(""), "repository_path_required")
        self.assertEqual(self._code("   "), "repository_path_required")

    def test_userinfo_forbidden(self):
        self.assertEqual(self._code("user@host/library/python"),
                         "repository_path_digest_forbidden")

    def test_ipv6_brackets_forbidden(self):
        self.assertEqual(self._code("[::1]/library/python"),
                         "repository_path_uri_forbidden")

    def test_localhost_prefix_forbidden(self):
        self.assertEqual(self._code("localhost/library/python"),
                         "repository_path_registry_prefix_forbidden")

    def test_error_does_not_echo_raw_input(self):
        raw = "EVIL://<user>@secret-token/../library/python"
        with self.assertRaises(UpstreamRepositoryPathError) as ctx:
            validate_upstream_repository_path(raw)
        self.assertNotIn(raw, str(ctx.exception))


class InferenceTests(unittest.TestCase):
    def test_three_design_examples(self):
        cases = [
            ("oci://harbor.example:5080/cyber-resilience/cilium/cilium",
             "cilium/cilium"),
            ("oci://harbor.example:5080/cyber-resilience/library/wolfi-python",
             "library/wolfi-python"),
            ("oci://harbor.example:5080/target-v3-cicd/target-v3-cicd",
             "target-v3-cicd"),
        ]
        for uri, expected in cases:
            with self.subTest(uri=uri):
                result = infer_upstream_repository_default(uri, HARBOR_ORIGIN)
                self.assertEqual(result["status"], "suggested")
                self.assertEqual(result["method"], "strip-harbor-project")
                self.assertEqual(result["defaultRepositoryPath"], expected)

    def test_invalid_harbor_uri_unavailable(self):
        result = infer_upstream_repository_default(
            "https://evil.example/repo", HARBOR_ORIGIN)
        self.assertEqual(result["status"], "unavailable")
        self.assertEqual(result["defaultRepositoryPath"], None)

    def test_authority_mismatch_unavailable(self):
        result = infer_upstream_repository_default(
            "oci://other.example:5080/proj/repo", HARBOR_ORIGIN)
        self.assertEqual(result["status"], "unavailable")

    def test_empty_remainder_unavailable(self):
        # A single-segment path under the authority cannot be a managed Harbor
        # repository (it must have at least project/repository).
        result = infer_upstream_repository_default(
            "oci://harbor.example:5080/single", HARBOR_ORIGIN)
        self.assertEqual(result["status"], "unavailable")

    def test_remainder_fails_validator_unavailable(self):
        # The Harbor project drop leaves an invalid/forbidden remainder.
        result = infer_upstream_repository_default(
            "oci://harbor.example:5080/proj/registry-1.docker.io/x",
            HARBOR_ORIGIN)
        self.assertEqual(result["status"], "unavailable")

    def test_pure_no_side_effects(self):
        # Zero write / zero network: simply must not raise for valid/invalid.
        infer_upstream_repository_default(
            "oci://harbor.example:5080/cyber-resilience/cilium/cilium",
            HARBOR_ORIGIN)
        infer_upstream_repository_default("garbage", HARBOR_ORIGIN)


if __name__ == "__main__":
    unittest.main()
