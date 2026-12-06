"""OCI Distribution (Core) adapter tests — P1-C/P1-D (design §8.2).

The OCI Core adapter wraps the existing ``OciEvidenceClient`` /
``OciTransport`` and carries OCI Manifest/Descriptor/Digest, Referrers, the
approved legacy fallback, Registry Presence and bounded object fetch — pure
OCI Distribution semantics.

P1-D: the Adapter exposes canonical discovery (``DiscoveredObjectBatch`` of
``DiscoveredObjectDescriptor`` — never raw Provider dicts), canonical object
fetch (``FetchedEvidenceObject``) and canonical presence (``PresenceFact``).
The engine only calls these public methods and never reads private transport.

OCI Core must NOT import Harbor clients, ``crl.project_scope``, Harbor config
or query ``harbor_*`` tables (guarded by tests/test_core_provider_boundaries.py).
"""

from __future__ import annotations

import hashlib
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from crl.adapters.capabilities import (
    AdapterContractError,
    AdapterDescriptor,
    AdapterKind,
    Capability,
)
from crl.adapters.contracts import (
    AdapterResult,
    AdapterStatus,
    AuthorizedArtifactSubject,
    CAPABILITY_MISSING_CODES,
    DiscoveredObjectDescriptor,
    FetchedEvidenceObject,
    PresenceFact,
)
from crl.adapters.oci_distribution import (
    OCI_IMPLEMENTATION,
    BuiltinOciDistributionAdapter,
    OciLegacyFallbackResult,
)

ORIGIN = "http://harbor.example:5080"
REPOSITORY = "proj/service-a"
REPOSITORY_URI = f"oci://harbor.example:5080/{REPOSITORY}"
DIGEST_HEX = "a" * 64


def _descriptor(origin: str = ORIGIN) -> AdapterDescriptor:
    return AdapterDescriptor(
        adapter_id="oci.default",
        implementation=OCI_IMPLEMENTATION,
        kinds=frozenset({AdapterKind.ATTESTATION_SOURCE}),
        capabilities=frozenset({
            Capability.OCI_MANIFEST_GET,
            Capability.OCI_REFERRERS,
            Capability.OCI_REFERRERS_FALLBACK,
            Capability.REGISTRY_PRESENCE,
        }),
        origin=origin,
    )


def _subject(digest_hex=DIGEST_HEX, repository_uri=REPOSITORY_URI):
    return AuthorizedArtifactSubject(
        target_key=f"oci:{ORIGIN}/{REPOSITORY}@sha256:{digest_hex}",
        artifact_id="art-1",
        repository_uri=repository_uri,
        digest_algorithm="sha256",
        digest_hex=digest_hex,
        application_id="app-1",
        adapter_id="oci.default",
        scope_fingerprint="b" * 64,
    )


class _FakeTransport:
    """Recording fake OCI transport (the exact seam the adapter reads).

    ``manifest_by_tag`` maps a legacy tag (``sha256-<hex>.att``/``.sig``) to
    a ``bytes`` payload (found), ``None`` (absent → 404) or an
    ``OciTransportError`` instance (the exact failure to surface).
    """

    def __init__(self, origin=ORIGIN, repository=REPOSITORY,
                 referrers=(), cap_error=None, referrers_error=None,
                 manifest_error=None, absent=False, manifest_by_tag=None,
                 manifest_media_type="application/vnd.oci.image.manifest.v1+json"):
        self.origin = origin
        self.repository = repository
        self._referrers = list(referrers)
        self._cap_error = cap_error
        self._referrers_error = referrers_error
        self._manifest_error = manifest_error
        self._absent = absent
        self._manifest_by_tag = dict(manifest_by_tag or {})
        self._manifest_media_type = manifest_media_type
        self.calls: list[str] = []

    def get_referrers_full(self, digest_hex, **kwargs):
        self.calls.append(f"referrers:{digest_hex}")
        if self._referrers_error is not None:
            raise self._referrers_error
        return self._referrers, 1, self._cap_error

    def get_manifest(self, digest_or_tag, *, allowed_media_types=None):
        self.calls.append(f"manifest:{digest_or_tag}")
        from crl.oci_transport import OciTransportError

        if digest_or_tag in self._manifest_by_tag:
            entry = self._manifest_by_tag[digest_or_tag]
            if isinstance(entry, Exception):
                raise entry
            if entry is None:
                raise OciTransportError("http_404", "not found", status=404)
            raw = entry if isinstance(entry, bytes) else entry.encode()
            return raw, {"schemaVersion": 2}, self._manifest_media_type
        if self._manifest_error is not None:
            raise self._manifest_error
        if self._absent:
            raise OciTransportError("http_404", "not found", status=404)
        return b"raw", {"schemaVersion": 2}, self._manifest_media_type

    def get_blob(self, digest):
        self.calls.append(f"blob:{digest}")
        from crl.oci_transport import OciTransportError
        return b"blob-bytes"


class _FakeClient:
    """OciEvidenceClient stand-in exposing the adapter's required surface."""

    def __init__(self, transport=None, allow_legacy_fallback=True,
                 legacy_state="not_found", legacy_referrers=(),
                 fetch_result=None):
        self._transport = transport or _FakeTransport()
        self._allow_legacy_fallback = allow_legacy_fallback
        self._legacy_state = legacy_state
        self._legacy_referrers = list(legacy_referrers)
        self._fetch_result = fetch_result
        self._max_referrers_per_page = 100
        self._max_referrers_pages = 20
        self._max_attempts = 3
        self._retry_base_seconds = 1
        self._retry_max_seconds = 30

    def discover(self, digest_hex):
        return {"referrers_capability": "supported", "legacy_fallback_state": "x",
                "referrers": [], "referrer_errors": [], "legacy_referrers": [],
                "referrers_pages_fetched": 0, "referrers_seen": 0, "error_code": None}

    def _discover_legacy(self, digest_hex):
        return {"state": self._legacy_state, "referrers": list(self._legacy_referrers)}

    def fetch_evidence_blob(self, ref_digest, repo_uri,
                            *, expected_media_type=None,
                            expected_size=None):
        self.last_expected_media_type = expected_media_type
        self.last_expected_size = expected_size
        if self._fetch_result is not None:
            return self._fetch_result
        raw = b"envelope-bytes"
        return raw, "application/vnd.dsse.envelope.v1+json", None


def _make_adapter(client=None, descriptor=None, repository_uri=REPOSITORY_URI):
    return BuiltinOciDistributionAdapter(
        descriptor=descriptor or _descriptor(),
        client=client or _FakeClient(),
        repository_uri=repository_uri,
    )


def _referrer(digest_hex, *, media_type="application/vnd.dsse.envelope.v1+json",
              artifact_type=None, size=100, annotations=None):
    return {"mediaType": media_type,
            "digest": f"sha256:{digest_hex}",
            "artifactType": artifact_type,
            "size": size,
            "annotations": annotations or {}}


class BuiltinOciDistributionAdapterConstructionTests(unittest.TestCase):

    def test_valid_construction(self):
        adapter = _make_adapter()
        self.assertIsInstance(adapter, BuiltinOciDistributionAdapter)
        self.assertEqual(adapter.descriptor, _descriptor())

    def test_wrong_implementation_rejected(self):
        with self.assertRaises(AdapterContractError):
            BuiltinOciDistributionAdapter(
                descriptor=_descriptor(origin=None),
                client=_FakeClient(),
                repository_uri=REPOSITORY_URI,
            )

    def test_missing_kind_or_capability_rejected(self):
        from crl.adapters.capabilities import AdapterDescriptor as AD
        for kinds, capabilities in (
            (frozenset({AdapterKind.OCI_REGISTRY}),
             frozenset({Capability.REGISTRY_PRESENCE})),
            (frozenset({AdapterKind.ATTESTATION_SOURCE}),
             frozenset({Capability.OCI_MANIFEST_GET})),
        ):
            with self.assertRaises(AdapterContractError):
                BuiltinOciDistributionAdapter(
                    descriptor=AD(
                        adapter_id="oci.default",
                        implementation=OCI_IMPLEMENTATION,
                        kinds=kinds,
                        capabilities=capabilities,
                        origin=ORIGIN,
                    ),
                    client=_FakeClient(),
                    repository_uri=REPOSITORY_URI,
                )

    def test_misbound_origin_rejected(self):
        transport = _FakeTransport(origin="http://evil.example:9999")
        with self.assertRaises(AdapterContractError):
            _make_adapter(_FakeClient(transport=transport))

    def test_misbound_repository_rejected(self):
        transport = _FakeTransport(repository="other/repo")
        with self.assertRaises(AdapterContractError):
            _make_adapter(_FakeClient(transport=transport))

    def test_non_canonical_repository_uri_rejected(self):
        for bad in ("", "not-a-uri", "https://harbor.example/proj/a",
                    "oci://harbor.example:5080/proj/a?x=1",
                    "oci://user@harbor.example:5080/proj/a",
                    "oci://harbor.example:5080",
                    "oci://harbor.example:99999/proj/a"):
            with self.assertRaises(AdapterContractError, msg=bad):
                _make_adapter(repository_uri=bad)


class DiscoveredObjectBatchTests(unittest.TestCase):

    def test_referrers_supported_is_success_with_canonical_descriptors(self):
        referrer = _referrer("b" * 64)
        transport = _FakeTransport(referrers=[referrer])
        result = _make_adapter(_FakeClient(transport=transport)).discover(_subject())
        self.assertEqual(result.status, AdapterStatus.SUCCEEDED)
        value = result.value
        self.assertEqual(value.referrers_capability, "supported")
        self.assertEqual(value.legacy_fallback_state, "not_attempted")
        self.assertEqual(value.records_seen, 1)
        self.assertEqual(len(value.descriptors), 1)
        desc = value.descriptors[0]
        self.assertIsInstance(desc, DiscoveredObjectDescriptor)
        self.assertEqual(desc.digest, f"sha256:{'b' * 64}")
        self.assertEqual(desc.discovery_method, "oci_referrers")
        self.assertEqual(value.quality_problems, ())
        self.assertEqual(transport.calls, [f"referrers:{DIGEST_HEX}"])

    def test_malformed_referrer_isolated_as_quality_problem(self):
        bad = {"mediaType": "application/vnd.dsse.envelope.v1+json",
               "digest": "not-a-digest", "size": -5}
        transport = _FakeTransport(referrers=[bad])
        result = _make_adapter(_FakeClient(transport=transport)).discover(_subject())
        self.assertEqual(result.status, AdapterStatus.SUCCEEDED)
        self.assertEqual(result.value.descriptors, ())
        self.assertEqual(len(result.value.quality_problems), 1)
        self.assertEqual(result.value.quality_problems[0].code,
                         "malformed_descriptor")

    def test_referrers_missing_is_capability_missing_not_success(self):
        transport = _FakeTransport(cap_error="http_404")
        result = _make_adapter(_FakeClient(transport=transport)).discover(_subject())
        self.assertEqual(result.status, AdapterStatus.CAPABILITY_MISSING)
        self.assertIsNone(result.value)
        self.assertEqual(result.capability, Capability.OCI_REFERRERS)
        self.assertIn(result.problem.code, CAPABILITY_MISSING_CODES)
        self.assertFalse(result.problem.retryable)

    def test_referrers_error_is_failure_not_capability_missing(self):
        from crl.oci_transport import OciTransportError
        transport = _FakeTransport(referrers_error=OciTransportError(
            "http_401", "unauthorized", status=401))
        result = _make_adapter(_FakeClient(transport=transport)).discover(_subject())
        self.assertEqual(result.status, AdapterStatus.FAILED_PERMANENT)
        self.assertEqual(result.problem.code, "provider_auth_rejected")

    def test_referrers_retryable_error_is_retryable_failure(self):
        from crl.oci_transport import OciTransportError
        transport = _FakeTransport(referrers_error=OciTransportError(
            "network_timeout", "timeout"))
        result = _make_adapter(_FakeClient(transport=transport)).discover(_subject())
        self.assertEqual(result.status, AdapterStatus.FAILED_RETRYABLE)
        self.assertTrue(result.problem.retryable)

    def test_invalid_json_maps_to_unexpected_response_shape(self):
        """Closing P2-1: the real ``invalid_json`` transport code must map to
        the documented ``unexpected_response_shape`` — never the generic
        ``provider_request_failed``."""
        from crl.oci_transport import OciTransportError
        transport = _FakeTransport(referrers_error=OciTransportError(
            "invalid_json", "malformed body"))
        result = _make_adapter(_FakeClient(transport=transport)).discover(_subject())
        self.assertEqual(result.status, AdapterStatus.FAILED_PERMANENT)
        self.assertEqual(result.problem.code, "unexpected_response_shape")
        for token in ("malformed body", "invalid_json"):
            self.assertNotIn(token, result.problem.safe_message,
                             "response-body canary must not leak")

    def test_subject_digest_must_be_full_sha256_hex(self):
        adapter = _make_adapter()
        for bad in ("", "x", "A" * 64, "a" * 63, "a" * 65,
                    "../manifest?token=secret"):
            with self.assertRaises(AdapterContractError, msg=bad):
                adapter.discover(_subject(digest_hex=bad))

    def test_foreign_subject_repository_fails_closed(self):
        adapter = _make_adapter()
        with self.assertRaises(AdapterContractError):
            adapter.discover(_subject(repository_uri="oci://other.example/x"))

    def test_non_subject_rejected(self):
        adapter = _make_adapter()
        with self.assertRaises(AdapterContractError):
            adapter.discover({"digest_hex": DIGEST_HEX})


class OciLegacyFallbackTests(unittest.TestCase):

    def _att_tag(self):
        return f"sha256-{DIGEST_HEX}.att"

    def _sig_tag(self):
        return f"sha256-{DIGEST_HEX}.sig"

    def test_fallback_enabled_success(self):
        client = _FakeClient(
            allow_legacy_fallback=True,
            transport=_FakeTransport(manifest_by_tag={
                self._att_tag(): b"att-blob",
                self._sig_tag(): None,  # only .att is present
            }),
        )
        result = _make_adapter(client).discover_legacy_fallback(_subject())
        self.assertEqual(result.status, AdapterStatus.SUCCEEDED)
        value = result.value
        self.assertIsInstance(value, OciLegacyFallbackResult)
        self.assertEqual(value.state, "succeeded")
        self.assertEqual(len(value.descriptors), 1)
        self.assertEqual(value.descriptors[0].discovery_method, "cosign_legacy")
        self.assertTrue(value.descriptors[0].digest.startswith("sha256:"))

    def test_fallback_both_tags_absent_is_not_found_success(self):
        client = _FakeClient(
            allow_legacy_fallback=True,
            transport=_FakeTransport(manifest_by_tag={
                self._att_tag(): None, self._sig_tag(): None,
            }),
        )
        result = _make_adapter(client).discover_legacy_fallback(_subject())
        self.assertEqual(result.status, AdapterStatus.SUCCEEDED)
        self.assertEqual(result.value.state, "not_found")
        self.assertEqual(result.value.descriptors, ())

    def test_fallback_401_is_permanent_failure_not_not_found(self):
        from crl.oci_transport import OciTransportError

        client = _FakeClient(
            allow_legacy_fallback=True,
            transport=_FakeTransport(manifest_by_tag={
                self._att_tag(): OciTransportError(
                    "http_401", "unauthorized", status=401),
            }),
        )
        result = _make_adapter(client).discover_legacy_fallback(_subject())
        self.assertEqual(result.status, AdapterStatus.FAILED_PERMANENT,
                         "an auth failure must never become SUCCEEDED/not_found")
        self.assertEqual(result.problem.code, "provider_auth_rejected")

    def test_fallback_timeout_is_retryable_failure_not_not_found(self):
        from crl.oci_transport import OciTransportError

        client = _FakeClient(
            allow_legacy_fallback=True,
            transport=_FakeTransport(manifest_by_tag={
                self._att_tag(): OciTransportError("network_timeout", "timeout"),
            }),
        )
        result = _make_adapter(client).discover_legacy_fallback(_subject())
        self.assertEqual(result.status, AdapterStatus.FAILED_RETRYABLE,
                         "a network timeout must never become not_found")
        self.assertTrue(result.problem.retryable)

    def test_fallback_one_tag_absent_other_fails_is_failure(self):
        from crl.oci_transport import OciTransportError

        client = _FakeClient(
            allow_legacy_fallback=True,
            transport=_FakeTransport(manifest_by_tag={
                self._att_tag(): None,  # absent is fine
                self._sig_tag(): OciTransportError("http_403", "forbidden", status=403),
            }),
        )
        result = _make_adapter(client).discover_legacy_fallback(_subject())
        self.assertEqual(result.status, AdapterStatus.FAILED_PERMANENT)
        self.assertEqual(result.problem.code, "provider_auth_rejected")

    def test_fallback_malformed_response_is_failure(self):
        from crl.oci_transport import OciTransportError

        client = _FakeClient(
            allow_legacy_fallback=True,
            transport=_FakeTransport(manifest_by_tag={
                self._att_tag(): OciTransportError(
                    "unexpected_media_type", "bad media type", status=200),
            }),
        )
        result = _make_adapter(client).discover_legacy_fallback(_subject())
        self.assertEqual(result.status, AdapterStatus.FAILED_PERMANENT)
        self.assertEqual(result.problem.code, "unexpected_response_shape")

    def test_fallback_disabled_is_capability_missing(self):
        client = _FakeClient(allow_legacy_fallback=False)
        result = _make_adapter(client).discover_legacy_fallback(_subject())
        self.assertEqual(result.status, AdapterStatus.CAPABILITY_MISSING)
        self.assertEqual(result.capability, Capability.OCI_REFERRERS_FALLBACK)
        self.assertIn(result.problem.code, CAPABILITY_MISSING_CODES)

    def test_fallback_requires_valid_digest_and_repository(self):
        adapter = _make_adapter()
        with self.assertRaises(AdapterContractError):
            adapter.discover_legacy_fallback(_subject(digest_hex="x"))
        with self.assertRaises(AdapterContractError):
            adapter.discover_legacy_fallback(
                _subject(repository_uri="oci://other.example/x"))


class OciPresenceTests(unittest.TestCase):

    def test_present(self):
        adapter = _make_adapter()
        result = adapter.check_presence(_subject())
        self.assertEqual(result.status, AdapterStatus.SUCCEEDED)
        fact = result.value
        self.assertIsInstance(fact, PresenceFact)
        self.assertTrue(fact.present)
        self.assertEqual(fact.reason, "present")

    def test_absent_on_404(self):
        transport = _FakeTransport(absent=True)
        adapter = _make_adapter(_FakeClient(transport=transport))
        result = adapter.check_presence(_subject())
        self.assertEqual(result.status, AdapterStatus.SUCCEEDED)
        self.assertFalse(result.value.present)
        self.assertEqual(result.value.reason, "absent")

    def test_transport_failure_is_failure_not_absence(self):
        from crl.oci_transport import OciTransportError
        transport = _FakeTransport(manifest_error=OciTransportError(
            "http_401", "unauthorized", status=401))
        adapter = _make_adapter(_FakeClient(transport=transport))
        result = adapter.check_presence(_subject())
        self.assertEqual(result.status, AdapterStatus.FAILED_PERMANENT)
        self.assertIsNone(result.value)
        self.assertEqual(result.problem.code, "provider_auth_rejected")

    def test_invalid_digest_or_foreign_repository_fails_closed(self):
        adapter = _make_adapter()
        with self.assertRaises(AdapterContractError):
            adapter.check_presence(_subject(digest_hex="A" * 64))
        with self.assertRaises(AdapterContractError):
            adapter.check_presence(_subject(repository_uri="oci://other.example/x"))


class OciFetchObjectTests(unittest.TestCase):

    def _descriptor(self):
        return DiscoveredObjectDescriptor(
            digest=f"sha256:{'c' * 64}",
            media_type="application/vnd.dsse.envelope.v1+json",
            artifact_type=None,
            size_bytes=len(b"envelope-bytes"), annotations={},
            discovery_method="oci_referrers")

    def test_fetch_success_returns_verified_content(self):
        content = b"envelope-bytes"
        client = _FakeClient(
            fetch_result=(content, "application/vnd.dsse.envelope.v1+json", None))
        adapter = _make_adapter(client)
        result = adapter.fetch_object(_subject(), self._descriptor())
        self.assertEqual(result.status, AdapterStatus.SUCCEEDED)
        obj = result.value
        self.assertIsInstance(obj, FetchedEvidenceObject)
        self.assertEqual(obj.content, content)
        self.assertEqual(obj.content_digest,
                         f"sha256:{hashlib.sha256(content).hexdigest()}")

    def test_fetch_transport_failure_is_stable_failure(self):
        client = _FakeClient(
            fetch_result=(None, None, "http_404"))
        adapter = _make_adapter(client)
        result = adapter.fetch_object(_subject(), self._descriptor())
        self.assertEqual(result.status, AdapterStatus.FAILED_PERMANENT)
        self.assertIsNone(result.value)

    def test_fetch_requires_canonical_descriptor_and_subject(self):
        adapter = _make_adapter()
        with self.assertRaises(AdapterContractError):
            adapter.fetch_object(_subject(), {"digest": "x"})
        with self.assertRaises(AdapterContractError):
            adapter.fetch_object({"digest_hex": DIGEST_HEX}, self._descriptor())
        with self.assertRaises(AdapterContractError):
            adapter.fetch_object(_subject(repository_uri="oci://other.example/x"),
                                 self._descriptor())


class RealOciEvidenceClientIntegrationTests(unittest.TestCase):
    """P2-4/P1-D: the adapter must work through a REAL OciEvidenceClient bound
    to a recording fake transport — not a hand-written discover dict."""

    def test_discover_via_real_client_transport(self):
        from crl.oci_client import OciEvidenceClient

        referrer = _referrer("b" * 64)
        transport = _FakeTransport(referrers=[referrer])
        client = OciEvidenceClient(transport=transport)
        adapter = BuiltinOciDistributionAdapter(
            descriptor=_descriptor(), client=client, repository_uri=REPOSITORY_URI,
        )
        result = adapter.discover(_subject())
        self.assertEqual(result.status, AdapterStatus.SUCCEEDED)
        self.assertEqual(result.value.records_seen, 1)
        self.assertEqual(len(result.value.descriptors), 1)

    def test_presence_via_real_client_transport(self):
        from crl.oci_client import OciEvidenceClient

        transport = _FakeTransport()
        client = OciEvidenceClient(transport=transport)
        adapter = BuiltinOciDistributionAdapter(
            descriptor=_descriptor(), client=client, repository_uri=REPOSITORY_URI,
        )
        result = adapter.check_presence(_subject())
        self.assertEqual(result.status, AdapterStatus.SUCCEEDED)
        self.assertTrue(result.value.present)

    def test_legacy_fallback_via_real_client_transport(self):
        from crl.oci_client import OciEvidenceClient

        transport = _FakeTransport(absent=False)
        client = OciEvidenceClient(transport=transport,
                                   allow_legacy_fallback=False)
        adapter = BuiltinOciDistributionAdapter(
            descriptor=_descriptor(), client=client, repository_uri=REPOSITORY_URI,
        )
        result = adapter.discover_legacy_fallback(_subject())
        self.assertEqual(result.status, AdapterStatus.CAPABILITY_MISSING)

    def test_fetch_via_real_client_transport(self):
        from crl.oci_client import OciEvidenceClient

        # A DSSE-envelope manifest is returned directly by the client.
        transport = _FakeTransport(
            manifest_media_type="application/vnd.dsse.envelope.v1+json")
        client = OciEvidenceClient(transport=transport)
        adapter = BuiltinOciDistributionAdapter(
            descriptor=_descriptor(), client=client, repository_uri=REPOSITORY_URI,
        )
        result = adapter.fetch_object(
            _subject(),
            DiscoveredObjectDescriptor(
                digest=f"sha256:{'c' * 64}",
                media_type="application/vnd.dsse.envelope.v1+json",
                artifact_type=None, size_bytes=len(b"raw"), annotations={},
                discovery_method="oci_referrers"),
        )
        self.assertEqual(result.status, AdapterStatus.SUCCEEDED)
        self.assertEqual(result.value.content, b"raw")


if __name__ == "__main__":
    unittest.main()

class DescriptorCrossCheckTests(unittest.TestCase):
    """P2-C-03 remediation: referrer manifest/direct bytes AND evidence
    layer blobs are cross-checked against their descriptors' declared media
    type and size (size compared unconditionally, including zero)."""

    DSSE = "application/vnd.dsse.envelope.v1+json"
    IN_TOTO = "application/vnd.in-toto+json"

    def _real_adapter(self, transport):
        from crl.oci_client import OciEvidenceClient

        return BuiltinOciDistributionAdapter(
            descriptor=_descriptor(), client=OciEvidenceClient(transport=transport),
            repository_uri=REPOSITORY_URI,
        )

    def _referrer(self, digest_hex, *, media_type, size):
        return DiscoveredObjectDescriptor(
            digest=f"sha256:{digest_hex}", media_type=media_type,
            artifact_type=None, size_bytes=size, annotations={},
            discovery_method="oci_referrers")

    def _direct_manifest_transport(self, body, served_media):
        from crl.oci_transport import OciTransportError

        hex_ = hashlib.sha256(body).hexdigest()

        class T(_FakeTransport):
            def get_manifest(self, digest_or_tag, *, allowed_media_types=None):
                if digest_or_tag == f"sha256:{hex_}":
                    return body, {"layers": []}, served_media
                raise OciTransportError("http_404", "nf", status=404)

            def get_blob(self, digest):
                raise OciTransportError("http_404", "nf", status=404)

        return T(), hex_, body

    def test_direct_dsse_media_mismatch_rejected(self):
        body = b'{"payloadType":"x"}'
        transport, hex_, _ = self._direct_manifest_transport(body, self.IN_TOTO)
        adapter = self._real_adapter(transport)
        result = adapter.fetch_object(
            _subject(), self._referrer(hex_, media_type=self.DSSE, size=len(body)))
        self.assertEqual(result.status, AdapterStatus.FAILED_PERMANENT)
        self.assertIn(result.problem.code, (
            "descriptor_media_mismatch", "unexpected_response_shape"))

    def test_direct_dsse_size_mismatch_rejected_including_zero(self):
        body = b'{"payloadType":"x"}'
        for declared in (999, 0):
            with self.subTest(declared=declared):
                transport, hex_, _ = self._direct_manifest_transport(
                    body, self.DSSE)
                adapter = self._real_adapter(transport)
                result = adapter.fetch_object(
                    _subject(),
                    self._referrer(hex_, media_type=self.DSSE, size=declared))
                self.assertEqual(result.status, AdapterStatus.FAILED_PERMANENT)
                self.assertIn(result.problem.code, (
                    "descriptor_size_mismatch", "unexpected_response_shape"))

    def test_layer_declared_size_mismatch_rejected_unconditionally(self):
        from crl.oci_transport import OciTransportError

        envelope = b'{"payloadType":"y"}'
        blob_digest = f"sha256:{hashlib.sha256(envelope).hexdigest()}"

        for declared in (999, 0):
            with self.subTest(declared=declared):
                manifest_local = json.dumps({
                    "schemaVersion": 2, "mediaType":
                    "application/vnd.oci.artifact.manifest.v1+json",
                    "layers": [{"mediaType": self.DSSE,
                                "digest": blob_digest, "size": declared}],
                }).encode()
                local_hex = hashlib.sha256(manifest_local).hexdigest()

                class T2(_FakeTransport):
                    def get_manifest(self, digest_or_tag, *,
                                     allowed_media_types=None):
                        if digest_or_tag == f"sha256:{local_hex}":
                            return (manifest_local,
                                    json.loads(manifest_local),
                                    "application/vnd.oci.artifact.manifest.v1+json")
                        raise OciTransportError("http_404", "nf", status=404)

                    def get_blob(self, digest):
                        if digest == blob_digest:
                            return envelope
                        raise OciTransportError("http_404", "nf", status=404)

                adapter = self._real_adapter(T2())
                result = adapter.fetch_object(
                    _subject(),
                    self._referrer(local_hex,
                                   media_type="application/vnd.oci.artifact.manifest.v1+json",
                                   size=len(manifest_local)))
                self.assertEqual(result.status, AdapterStatus.FAILED_PERMANENT)
                self.assertEqual(result.problem.code, "layer_size_mismatch")

    def test_matching_descriptors_still_succeed(self):
        body = b'{"payloadType":"x"}'
        transport, hex_, _ = self._direct_manifest_transport(body, self.DSSE)
        adapter = self._real_adapter(transport)
        result = adapter.fetch_object(
            _subject(),
            self._referrer(hex_, media_type=self.DSSE, size=len(body)))
        self.assertEqual(result.status, AdapterStatus.SUCCEEDED)
        self.assertEqual(result.value.content_digest[7:],
                         hashlib.sha256(body).hexdigest())


class LayerMediaPolicyTests(unittest.TestCase):
    """R2 audit P2-C-03 residual counterexamples.

    The SELECTED evidence layer's mediaType is validated as a bounded string
    under the reviewed Evidence-layer policy before any bytes become a
    candidate: missing/non-string/malformed shapes are
    malformed_layer_descriptor; valid shapes outside the approved policy are
    layer_media_not_allowed.  Approved forms still succeed.
    """

    DSSE = "application/vnd.dsse.envelope.v1+json"
    IN_TOTO = "application/vnd.in-toto+json"
    SIGSTORE_BUNDLE = "application/vnd.dev.sigstore.bundle.v0.3+json"

    def _adapter(self, layer_media, *, blob=b'{"payloadType":"x"}'):
        from crl.oci_client import OciEvidenceClient
        from crl.oci_transport import OciTransportError

        blob_digest = f"sha256:{hashlib.sha256(blob).hexdigest()}"
        manifest = {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.artifact.manifest.v1+json",
            "layers": [{"digest": blob_digest, "size": len(blob)}],
        }
        if layer_media is not None:
            manifest["layers"][0]["mediaType"] = layer_media
        body = json.dumps(manifest).encode()
        ref_hex = hashlib.sha256(body).hexdigest()

        class T(_FakeTransport):
            def get_manifest(self, digest_or_tag, *,
                             allowed_media_types=None):
                if digest_or_tag == f"sha256:{ref_hex}":
                    return (body, json.loads(body),
                            "application/vnd.oci.artifact.manifest.v1+json")
                raise OciTransportError("http_404", "nf", status=404)

            def get_blob(self, digest):
                if digest == blob_digest:
                    return blob
                raise OciTransportError("http_404", "nf", status=404)

        adapter = BuiltinOciDistributionAdapter(
            descriptor=_descriptor(),
            client=OciEvidenceClient(transport=T()),
            repository_uri=REPOSITORY_URI,
        )
        descriptor = DiscoveredObjectDescriptor(
            digest=f"sha256:{ref_hex}",
            media_type="application/vnd.oci.artifact.manifest.v1+json",
            artifact_type=None, size_bytes=len(body), annotations={},
            discovery_method="oci_referrers")
        return adapter, descriptor, blob

    def _fetch(self, layer_media):
        adapter, descriptor, blob = self._adapter(layer_media)
        result = adapter.fetch_object(_subject(), descriptor)
        return result, blob

    # Malformed shapes surface under the reviewed stable problem vocabulary
    # (unexpected_response_shape); policy rejections carry their own code.
    def test_missing_layer_media_is_malformed(self):
        result, _blob = self._fetch(None)
        self.assertEqual(result.status, AdapterStatus.FAILED_PERMANENT)
        self.assertEqual(result.problem.code, "unexpected_response_shape")

    def test_non_string_layer_media_is_malformed(self):
        for bad in (123, ["application/vnd.dsse.envelope.v1+json"], {}, True):
            with self.subTest(bad=bad):
                result, _blob = self._fetch(bad)
                self.assertEqual(result.status, AdapterStatus.FAILED_PERMANENT)
                self.assertEqual(result.problem.code,
                                 "unexpected_response_shape")

    def test_unreviewed_layer_media_is_not_allowed(self):
        for media in ("application/x-unreviewed",
                      "application/octet-stream",
                      "text/plain"):
            with self.subTest(media=media):
                result, _blob = self._fetch(media)
                self.assertEqual(result.status, AdapterStatus.FAILED_PERMANENT)
                self.assertEqual(result.problem.code,
                                 "layer_media_not_allowed")

    def test_approved_layer_media_succeeds(self):
        for media in (self.DSSE, self.IN_TOTO):
            with self.subTest(media=media):
                result, blob = self._fetch(media)
                self.assertEqual(result.status, AdapterStatus.SUCCEEDED)
                self.assertEqual(result.value.media_type, media)
                self.assertEqual(result.value.content_digest[7:],
                                 hashlib.sha256(blob).hexdigest())

    def test_sigstore_bundle_layer_media_succeeds(self):
        result, blob = self._fetch(self.SIGSTORE_BUNDLE)
        self.assertEqual(result.status, AdapterStatus.SUCCEEDED)
        self.assertEqual(result.value.media_type, self.SIGSTORE_BUNDLE)
        self.assertEqual(result.value.content_digest[7:],
                         hashlib.sha256(blob).hexdigest())
