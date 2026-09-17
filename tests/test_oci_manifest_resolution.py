"""Generic OCI Manifest/Index resolution tests — P2-C (design §6.3/§6.4).

Pure validation semantics: digest/body/header/media/size tamper
counterexamples, tag resolution establishing exactly one complete body
digest, deterministic one-level index expansion with hard/target limits,
duplicate/malformed descriptors and bounded platform fields.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from crl.oci_manifest_resolution import (
    HARD_MAX_INDEX_CHILDREN,
    MEDIA_TYPE_OCI_INDEX,
    MEDIA_TYPE_OCI_MANIFEST,
    IndexChild,
    OciManifestResolutionError,
    expand_index_children,
    referrers_tag_for_digest,
    resolve_manifest_response,
)

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "oci_generic"
VALID_HEX = "a" * 64


def _manifest_bytes(**overrides) -> bytes:
    doc = json.loads((FIXTURES / "image-manifest.json").read_text())
    doc.update(overrides)
    return json.dumps(doc).encode("utf-8")


def _index_bytes(children=None) -> bytes:
    doc = json.loads((FIXTURES / "image-index.json").read_text())
    if children is not None:
        doc["manifests"] = children
    return json.dumps(doc).encode("utf-8")


class ResolveManifestResponseTests(unittest.TestCase):
    """S0: single digest/tamper counterexamples."""

    def test_digest_request_matches_body(self):
        raw = _manifest_bytes()
        resolved = resolve_manifest_response(
            raw,
            content_type=MEDIA_TYPE_OCI_MANIFEST,
            requested_digest=f"sha256:{hashlib.sha256(raw).hexdigest()}",
            max_bytes=1 << 20,
        )
        self.assertEqual(resolved.kind, "manifest")
        self.assertEqual(resolved.digest, f"sha256:{hashlib.sha256(raw).hexdigest()}")
        self.assertEqual(resolved.size_bytes, len(raw))

    def test_digest_tamper_rejected(self):
        raw = _manifest_bytes()
        other = f"sha256:{'b' * 64}"
        with self.assertRaises(OciManifestResolutionError) as ctx:
            resolve_manifest_response(
                raw, content_type=MEDIA_TYPE_OCI_MANIFEST,
                requested_digest=other, max_bytes=1 << 20)
        self.assertEqual(ctx.exception.code, "digest_mismatch")

    def test_docker_content_digest_must_be_canonical_and_equal(self):
        raw = _manifest_bytes()
        body_digest = f"sha256:{hashlib.sha256(raw).hexdigest()}"
        for bad_dcd in ("sha256:" + "c" * 64, "SHA256:NOTCANON", "deadbeef"):
            with self.assertRaises(OciManifestResolutionError) as ctx:
                resolve_manifest_response(
                    raw, content_type=MEDIA_TYPE_OCI_MANIFEST,
                    docker_content_digest=bad_dcd, max_bytes=1 << 20)
            self.assertIn(ctx.exception.code, (
                "invalid_docker_content_digest", "digest_mismatch"))
        # Canonical + equal passes.
        resolved = resolve_manifest_response(
            raw, content_type=MEDIA_TYPE_OCI_MANIFEST,
            docker_content_digest=body_digest.upper(), max_bytes=1 << 20)
        self.assertEqual(resolved.digest, body_digest)

    def test_media_type_allowlist_enforced(self):
        raw = _manifest_bytes()
        for content_type in (
            "application/json",
            "text/plain",
            "",
            None,
        ):
            with self.assertRaises(OciManifestResolutionError) as ctx:
                resolve_manifest_response(
                    raw, content_type=content_type, max_bytes=1 << 20)
            self.assertEqual(ctx.exception.code, "unexpected_manifest_media_type")

    def test_size_bound_enforced_and_value_free_errors(self):
        raw = _manifest_bytes()
        with self.assertRaises(OciManifestResolutionError) as ctx:
            resolve_manifest_response(
                raw, content_type=MEDIA_TYPE_OCI_MANIFEST, max_bytes=8)
        self.assertEqual(ctx.exception.code, "manifest_too_large")
        self.assertNotIn("mediaType", str(ctx.exception))

    def test_invalid_json_rejected(self):
        with self.assertRaises(OciManifestResolutionError) as ctx:
            resolve_manifest_response(
                b"{not-json", content_type=MEDIA_TYPE_OCI_MANIFEST,
                max_bytes=1 << 20)
        self.assertEqual(ctx.exception.code, "invalid_manifest_json")

    def test_tag_resolution_establishes_exactly_one_body_digest(self):
        raw = _manifest_bytes()
        resolved = resolve_manifest_response(
            raw, content_type=MEDIA_TYPE_OCI_MANIFEST, max_bytes=1 << 20)
        self.assertEqual(
            resolved.digest, f"sha256:{hashlib.sha256(raw).hexdigest()}")

    def test_empty_body_rejected(self):
        with self.assertRaises(OciManifestResolutionError) as ctx:
            resolve_manifest_response(
                b"", content_type=MEDIA_TYPE_OCI_MANIFEST, max_bytes=1024)
        self.assertEqual(ctx.exception.code, "empty_manifest_response")


class ExpandIndexChildrenTests(unittest.TestCase):

    def _child(self, hex_prefix, *, media=MEDIA_TYPE_OCI_MANIFEST, size=100,
               platform=None):
        desc = {
            "mediaType": media,
            "digest": f"sha256:{hex_prefix * (64 // len(hex_prefix))}",
            "size": size,
        }
        if platform is not None:
            desc["platform"] = platform
        return desc

    def test_children_off_imports_only_the_index(self):
        expansion = expand_index_children(
            {"manifests": [self._child("aa")]},
            include_children=False, max_children=16)
        self.assertEqual(expansion.children, ())
        self.assertEqual(expansion.problems, ())
        self.assertFalse(expansion.truncated)

    def test_deterministic_order_by_os_arch_variant_digest(self):
        children = [
            self._child("bb", platform={"os": "linux", "architecture": "arm64"}),
            self._child("aa", platform={"os": "linux", "architecture": "amd64"}),
            self._child("cc", platform={"os": "linux", "architecture": "arm64",
                                        "variant": "v8"}),
        ]
        expansion = expand_index_children(
            {"manifests": children}, include_children=True, max_children=16)
        keys = [
            (c.os or "", c.architecture or "", c.variant or "", c.digest)
            for c in expansion.children
        ]
        self.assertEqual(keys, sorted(keys))
        self.assertEqual(expansion.children[0].architecture, "amd64")

    def test_hard_limit_64_applies(self):
        children = [
            self._child(f"{i % 16:x}{i // 16:x}", platform={"os": "linux"})
            for i in range(HARD_MAX_INDEX_CHILDREN + 10)
        ]
        expansion = expand_index_children(
            {"manifests": children}, include_children=True,
            max_children=HARD_MAX_INDEX_CHILDREN)
        self.assertEqual(len(expansion.children), HARD_MAX_INDEX_CHILDREN)
        self.assertTrue(expansion.truncated)
        self.assertIn("index_children_limit_exceeded", expansion.problems)

    def test_target_limit_lower_than_hard_limit_is_respected(self):
        children = [
            self._child(f"{i:064x}") for i in range(20)
        ]
        expansion = expand_index_children(
            {"manifests": children}, include_children=True, max_children=3)
        self.assertEqual(len(expansion.children), 3)
        self.assertTrue(expansion.truncated)

    def test_duplicate_child_reported_and_collapsed(self):
        dup = self._child("ab")
        expansion = expand_index_children(
            {"manifests": [dup, dict(dup)]},
            include_children=True, max_children=16)
        self.assertEqual(len(expansion.children), 1)
        self.assertIn("duplicate_index_child", expansion.problems)

    def test_malformed_descriptors_isolated_as_problems(self):
        bad_cases = [
            {"mediaType": MEDIA_TYPE_OCI_MANIFEST, "digest": "sha256:short", "size": 5},
            {"mediaType": "application/json", "digest": f"sha256:{'a' * 64}", "size": 5},
            {"mediaType": MEDIA_TYPE_OCI_MANIFEST, "digest": f"sha256:{'a' * 64}",
             "size": -3},
            {"mediaType": MEDIA_TYPE_OCI_MANIFEST, "digest": f"sha256:{'a' * 64}",
             "size": True},
            {"mediaType": MEDIA_TYPE_OCI_MANIFEST, "digest": f"sha256:{'a' * 64}",
             "size": 5, "platform": "not-a-dict"},
            {"mediaType": MEDIA_TYPE_OCI_MANIFEST, "digest": f"sha256:{'a' * 64}",
             "size": 5, "platform": {"os": " linux"}},
            {"mediaType": MEDIA_TYPE_OCI_MANIFEST, "digest": f"sha256:{'a' * 64}"},
        ]
        expansion = expand_index_children(
            {"manifests": bad_cases}, include_children=True, max_children=64)
        self.assertEqual(expansion.children, ())
        # Problems are stable codes reported per category (de-duplicated in
        # deterministic order); every malformed case is excluded, never
        # silently dropped.
        self.assertEqual(sorted(set(expansion.problems)), sorted({
            "malformed_index_child",
            "malformed_index_child_media_type",
            "malformed_index_child_size",
            "malformed_index_child_platform",
        }))

    def test_valid_platform_fields_bounded(self):
        long_os = "l" * 200
        expansion = expand_index_children(
            {"manifests": [
                self._child("ee", platform={"os": long_os, "architecture": "amd64"}),
            ]},
            include_children=True, max_children=16)
        self.assertEqual(expansion.children, ())
        self.assertIn("malformed_index_child_platform", expansion.problems)

    def test_index_without_manifests_array_fails_closed(self):
        with self.assertRaises(OciManifestResolutionError) as ctx:
            expand_index_children(
                {}, include_children=True, max_children=16)
        self.assertEqual(ctx.exception.code, "invalid_index_shape")

    def test_nested_index_child_media_type_rejected_at_descriptor_level(self):
        expansion = expand_index_children(
            {"manifests": [
                self._child("ff", media=MEDIA_TYPE_OCI_INDEX),
            ]},
            include_children=True, max_children=16)
        self.assertEqual(expansion.children, ())
        self.assertIn("malformed_index_child_media_type", expansion.problems)


class ReferrersTagHelperTests(unittest.TestCase):

    def test_standard_referrers_tag(self):
        self.assertEqual(referrers_tag_for_digest(VALID_HEX), f"sha256-{VALID_HEX}")
        with self.assertRaises(OciManifestResolutionError):
            referrers_tag_for_digest("NOT-HEX")


if __name__ == "__main__":
    unittest.main()
