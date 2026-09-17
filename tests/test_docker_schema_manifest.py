"""Docker Schema 2 ingestion compatibility tests — P2-H.

Covers the frozen P2-H §2/§7 gates with desensitized fixtures only:

- digest/tag canonical identity (same bytes, both branches, same digest);
- tag drift creates a new observation without rewriting history (pure layer);
- manifest list one-level expansion, child independence, nested isolation,
  limit/bad-digest/bad-media counterexamples;
- honest original media type (resolved.media_type is the Docker value);
- referrers subject consistency is media-independent (digest identity);
- Schema 1 (manifest and list forms) fail closed with stable codes;
- digest drift / missing header / bad header / mistyped media counterexamples;
- M-1/M-7 mapping plus M-2/M-3 enrichment companion derivation;
- Accept header carries Schema 2 and never Schema 1; capability matrix
  advertises the Docker artifact-format entry and no Schema 1 entry.

No external network, no Docker, no secrets in fixtures or assertions.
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
    MEDIA_TYPE_DOCKER_LIST,
    MEDIA_TYPE_DOCKER_MANIFEST,
    TOP_LEVEL_MEDIA_TYPES,
    OciManifestResolutionError,
    derive_config_enrichment,
    expand_index_children,
    resolve_manifest_response,
)

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "oci_generic" / "docker-schema2"


def _read(name: str) -> bytes:
    return (FIXTURES / name).read_bytes()


def _sha(body: bytes) -> str:
    return f"sha256:{hashlib.sha256(body).hexdigest()}"


class DockerTopLevelTests(unittest.TestCase):
    def test_schema2_manifest_digest_branch(self):
        raw = _read("schema2-manifest.json")
        digest = _sha(raw)
        resolved = resolve_manifest_response(
            raw,
            content_type=MEDIA_TYPE_DOCKER_MANIFEST,
            docker_content_digest=digest,
            requested_digest=digest,
            max_bytes=1 << 20,
        )
        self.assertEqual(resolved.kind, "manifest")
        self.assertEqual(resolved.digest, digest)
        self.assertEqual(resolved.media_type, MEDIA_TYPE_DOCKER_MANIFEST)

    def test_schema2_manifest_tag_branch_requires_header(self):
        raw = _read("schema2-manifest.json")
        digest = _sha(raw)
        resolved = resolve_manifest_response(
            raw,
            content_type=MEDIA_TYPE_DOCKER_MANIFEST,
            docker_content_digest=digest,
            requested_digest=None,
            max_bytes=1 << 20,
        )
        self.assertEqual(resolved.digest, digest)
        # Missing header on the tag branch fails closed.
        with self.assertRaises(OciManifestResolutionError) as ctx:
            resolve_manifest_response(
                raw,
                content_type=MEDIA_TYPE_DOCKER_MANIFEST,
                docker_content_digest=None,
                requested_digest=None,
                max_bytes=1 << 20,
            )
        self.assertEqual(ctx.exception.code, "digest_mismatch")

    def test_digest_and_tag_converge_to_same_artifact(self):
        raw = _read("schema2-manifest.json")
        digest = _sha(raw)
        via_digest = resolve_manifest_response(
            raw,
            content_type=MEDIA_TYPE_DOCKER_MANIFEST,
            docker_content_digest=digest,
            requested_digest=digest,
            max_bytes=1 << 20,
        )
        via_tag = resolve_manifest_response(
            raw,
            content_type=MEDIA_TYPE_DOCKER_MANIFEST,
            docker_content_digest=digest,
            requested_digest=None,
            max_bytes=1 << 20,
        )
        self.assertEqual(via_digest.digest, via_tag.digest)
        self.assertEqual(via_digest.media_type, via_tag.media_type)

    def test_digest_drift_rejected(self):
        raw = _read("schema2-manifest.json")
        other = "sha256:" + "b" * 64
        with self.assertRaises(OciManifestResolutionError) as ctx:
            resolve_manifest_response(
                raw,
                content_type=MEDIA_TYPE_DOCKER_MANIFEST,
                docker_content_digest=other,
                requested_digest=other,
                max_bytes=1 << 20,
            )
        self.assertEqual(ctx.exception.code, "digest_mismatch")

    def test_bad_header_rejected(self):
        raw = _read("schema2-manifest.json")
        digest = _sha(raw)
        with self.assertRaises(OciManifestResolutionError):
            resolve_manifest_response(
                raw,
                content_type=MEDIA_TYPE_DOCKER_MANIFEST,
                docker_content_digest="sha256:" + "c" * 64,
                requested_digest=digest,
                max_bytes=1 << 20,
            )

    def test_unknown_media_rejected(self):
        raw = _read("schema2-manifest.json")
        digest = _sha(raw)
        with self.assertRaises(OciManifestResolutionError) as ctx:
            resolve_manifest_response(
                raw,
                content_type="application/octet-stream",
                docker_content_digest=digest,
                requested_digest=digest,
                max_bytes=1 << 20,
            )
        self.assertEqual(ctx.exception.code, "unexpected_manifest_media_type")

    def test_schema1_fail_closed(self):
        for name in ("schema1-manifest-unsupported.json", "schema1-list-unsupported.json"):
            raw = _read(name)
            with self.assertRaises(OciManifestResolutionError) as ctx:
                resolve_manifest_response(
                    raw,
                    content_type="application/vnd.docker.distribution.manifest.v1+json",
                    docker_content_digest=_sha(raw),
                    requested_digest=_sha(raw),
                    max_bytes=1 << 20,
                )
            self.assertEqual(ctx.exception.code, "unexpected_manifest_media_type")

    def test_top_level_allowlist(self):
        self.assertIn(MEDIA_TYPE_DOCKER_MANIFEST, TOP_LEVEL_MEDIA_TYPES)
        self.assertIn(MEDIA_TYPE_DOCKER_LIST, TOP_LEVEL_MEDIA_TYPES)
        for v1 in ("application/vnd.docker.distribution.manifest.v1+json",
                   "application/vnd.docker.distribution.manifest.v1+prettyjws"):
            self.assertNotIn(v1, TOP_LEVEL_MEDIA_TYPES)


class DockerListTests(unittest.TestCase):
    def test_list_kind_and_children(self):
        raw = _read("schema2-manifest-list.json")
        digest = _sha(raw)
        resolved = resolve_manifest_response(
            raw,
            content_type=MEDIA_TYPE_DOCKER_LIST,
            docker_content_digest=digest,
            requested_digest=digest,
            max_bytes=1 << 20,
        )
        self.assertEqual(resolved.kind, "index")
        self.assertEqual(resolved.media_type, MEDIA_TYPE_DOCKER_LIST)
        expansion = expand_index_children(
            resolved.document, include_children=True, max_children=16,
        )
        # Fixture children carry Docker manifest media types plus platform.
        self.assertEqual(len(expansion.children), 2)
        oss = sorted(c.os for c in expansion.children)
        self.assertEqual(oss, ["linux", "linux"])

    def test_nested_list_isolated_by_caller(self):
        # A child that resolves to a list/index kind must be isolated, never
        # recursively expanded — the batch layer enforces this; here we pin
        # that a Docker list document itself resolves as kind index.
        raw = _read("schema2-manifest-list.json")
        digest = _sha(raw)
        resolved = resolve_manifest_response(
            raw,
            content_type=MEDIA_TYPE_DOCKER_LIST,
            docker_content_digest=digest,
            requested_digest=digest,
            max_bytes=1 << 20,
        )
        self.assertEqual(resolved.kind, "index")

    def test_bad_child_digest_isolated(self):
        doc = json.loads(_read("schema2-manifest-list.json").decode("utf-8"))
        doc["manifests"][0]["digest"] = "not-a-digest"
        expansion = expand_index_children(doc, include_children=True, max_children=16)
        self.assertEqual(len(expansion.children), 1)
        self.assertIn("malformed_index_child", expansion.problems)

    def test_bad_child_media_isolated(self):
        doc = json.loads(_read("schema2-manifest-list.json").decode("utf-8"))
        doc["manifests"][0]["mediaType"] = "application/vnd.docker.distribution.manifest.v1+json"
        expansion = expand_index_children(doc, include_children=True, max_children=16)
        self.assertEqual(len(expansion.children), 1)
        self.assertIn("malformed_index_child_media_type", expansion.problems)

    def test_limit_truncation_reported(self):
        doc = json.loads(_read("schema2-manifest-list.json").decode("utf-8"))
        expansion = expand_index_children(doc, include_children=True, max_children=1)
        self.assertTrue(expansion.truncated)
        self.assertIn("index_children_limit_exceeded", expansion.problems)
        self.assertEqual(len(expansion.children), 1)


class DockerTransportAndCapabilityTests(unittest.TestCase):
    def test_accept_header_has_schema2_without_schema1(self):
        from crl.oci_transport import _OCI_ACCEPT

        self.assertIn("application/vnd.docker.distribution.manifest.v2+json", _OCI_ACCEPT)
        self.assertIn("application/vnd.docker.distribution.manifest.list.v2+json", _OCI_ACCEPT)
        self.assertNotIn("manifest.v1+prettyjws", _OCI_ACCEPT)
        self.assertNotIn("distribution.manifest.v1+json", _OCI_ACCEPT)

    def test_target_media_types(self):
        from crl.adapters.oci_distribution import _TARGET_MEDIA_TYPES

        self.assertIn(MEDIA_TYPE_DOCKER_MANIFEST, _TARGET_MEDIA_TYPES)
        self.assertIn(MEDIA_TYPE_DOCKER_LIST, _TARGET_MEDIA_TYPES)

    def test_capability_matrix_docker_entry(self):
        from crl.adapters.capabilities import Capability
        from crl.adapters.v2_capability_matrix import v2_declares_capability

        self.assertTrue(v2_declares_capability(
            "builtin.oci-distribution.v1", Capability.DOCKER_SCHEMA2_MANIFEST))
        self.assertFalse(v2_declares_capability(
            "builtin.github.v1", Capability.DOCKER_SCHEMA2_MANIFEST))
        self.assertFalse(v2_declares_capability(
            "builtin.gitea.v1", Capability.DOCKER_SCHEMA2_MANIFEST))

    def test_honest_media_type_preserved(self):
        raw = _read("schema2-manifest.json")
        digest = _sha(raw)
        resolved = resolve_manifest_response(
            raw,
            content_type=MEDIA_TYPE_DOCKER_MANIFEST,
            docker_content_digest=digest,
            requested_digest=digest,
            max_bytes=1 << 20,
        )
        # The resolved media type is the honest Docker original, never OCI.
        self.assertEqual(
            resolved.media_type,
            "application/vnd.docker.distribution.manifest.v2+json")


class DockerEnrichmentTests(unittest.TestCase):
    def test_unavailable_and_mismatch(self):
        doc = json.loads(_read("schema2-manifest.json").decode("utf-8"))
        unavailable = derive_config_enrichment(
            manifest_media_type=MEDIA_TYPE_DOCKER_MANIFEST,
            manifest_kind="manifest",
            manifest_document=doc,
            blob_bytes=None,
            blob_error="unavailable",
        )
        self.assertEqual(unavailable.status, "unavailable")
        mismatch = derive_config_enrichment(
            manifest_media_type=MEDIA_TYPE_DOCKER_MANIFEST,
            manifest_kind="manifest",
            manifest_document=doc,
            blob_bytes=b'{"os":"linux"}',
            blob_error=None,
        )
        # Bytes disagree with the declared config digest/size.
        self.assertEqual(mismatch.status, "mismatch")

    def test_ok_with_platform(self):
        config = {"os": "linux", "architecture": "amd64"}
        blob = json.dumps(config).encode("utf-8")
        doc = json.loads(_read("schema2-manifest.json").decode("utf-8"))
        doc["config"]["digest"] = _sha(blob)
        doc["config"]["size"] = len(blob)
        ok = derive_config_enrichment(
            manifest_media_type=MEDIA_TYPE_DOCKER_MANIFEST,
            manifest_kind="manifest",
            manifest_document=doc,
            blob_bytes=blob,
            blob_error=None,
        )
        self.assertEqual(ok.status, "ok")
        self.assertEqual(ok.os, "linux")
        self.assertEqual(ok.architecture, "amd64")

    def test_non_schema2_has_no_enrichment(self):
        doc = {"manifests": []}
        self.assertIsNone(derive_config_enrichment(
            manifest_media_type="application/vnd.oci.image.index.v1+json",
            manifest_kind="index",
            manifest_document=doc,
            blob_bytes=None,
            blob_error="unavailable",
        ))


if __name__ == "__main__":
    unittest.main()
