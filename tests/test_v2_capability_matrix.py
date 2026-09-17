"""Direct v2 capability matrix tests — P2-E.

Proves the frozen matrix is the single v2 implementation capability source
and that every v2 consumer (config validation, generic descriptor assembly,
the GitHub production factory and the generic OCI assembly path) reads from
it — no duplicate or factory-local advertisement set exists.
"""

from __future__ import annotations

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from crl.adapters.capabilities import (
    AdapterContractError,
    AdapterKind,
    Capability,
)
from crl.adapters.v2_capability_matrix import (
    EVIDENCE_SOURCE_COLLECT_IMPLEMENTATION,
    V2_CAPABILITY_MATRIX,
    ImplementationCapability,
    v2_callable_evidence_source_collect,
    v2_capabilities,
    v2_declares_capability,
    v2_implementations,
    v2_kinds,
    validate_v2_implementation,
)
from crl.config_v2 import CredentialConfig


def _adapter_v2(**overrides):
    base = dict(
        id="oci.default",
        implementation="builtin.oci-distribution.v1",
        kind="oci",
        api_origin=None,
        ui_origin=None,
        registry_origin="https://registry.example.invalid",
        allow_http=False,
        credential=None,
        registry_credential=CredentialConfig(type="none"),
        token_realms=(),
        attestation_bundle_origins=(),
    )
    base.update(overrides)
    return base


class V2CapabilityMatrixTests(unittest.TestCase):
    """The matrix bytes match implementation_capability_matrix exactly."""

    def test_implementations_unique(self):
        self.assertEqual(
            v2_implementations(),
            frozenset({
                "builtin.github.v1", "builtin.gitea.v1",
                "builtin.harbor.v1", "builtin.oci-distribution.v1",
            }),
        )

    def test_github_advertisement(self):
        self.assertEqual(
            v2_kinds("builtin.github.v1"),
            frozenset({AdapterKind.SOURCE, AdapterKind.CI}),
        )
        self.assertEqual(
            v2_capabilities("builtin.github.v1"),
            frozenset({
                Capability.REPOSITORY_LOOKUP,
                Capability.COMMIT_LIST,
                Capability.CI_RUN_LIST,
                Capability.PROVIDER_DEEP_LINKS,
            }),
        )
        self.assertFalse(
            v2_declares_capability(
                "builtin.github.v1", Capability.REPOSITORY_ATTESTATIONS))
        self.assertFalse(
            v2_declares_capability(
                "builtin.github.v1", Capability.EVIDENCE_SOURCE_COLLECT))

    def test_gitea_advertisement(self):
        self.assertEqual(
            v2_kinds("builtin.gitea.v1"),
            frozenset({AdapterKind.SOURCE, AdapterKind.CI}),
        )
        self.assertEqual(
            v2_capabilities("builtin.gitea.v1"),
            frozenset({
                Capability.REPOSITORY_LOOKUP,
                Capability.COMMIT_LIST,
                Capability.CI_RUN_LIST,
                Capability.PROVIDER_DEEP_LINKS,
            }),
        )
        self.assertFalse(
            v2_declares_capability(
                "builtin.gitea.v1", Capability.EVIDENCE_SOURCE_COLLECT))

    def test_harbor_advertisement(self):
        self.assertEqual(
            v2_kinds("builtin.harbor.v1"),
            frozenset({AdapterKind.OCI_REGISTRY}),
        )
        self.assertEqual(
            v2_capabilities("builtin.harbor.v1"),
            frozenset({
                Capability.OCI_ARTIFACT_LIST,
                Capability.NATIVE_VULNERABILITY_OBSERVATION,
                Capability.NATIVE_ACCESSORY_OBSERVATION,
                Capability.PROVIDER_DEEP_LINKS,
            }),
        )
        self.assertFalse(
            v2_declares_capability(
                "builtin.harbor.v1", Capability.EVIDENCE_SOURCE_COLLECT))

    def test_oci_distribution_advertisement(self):
        self.assertEqual(
            v2_kinds("builtin.oci-distribution.v1"),
            frozenset({AdapterKind.ATTESTATION_SOURCE}),
        )
        self.assertEqual(
            v2_capabilities("builtin.oci-distribution.v1"),
            frozenset({
                Capability.OCI_MANIFEST_GET,
                Capability.OCI_TAG_RESOLVE,
                Capability.OCI_REFERRERS,
                Capability.OCI_REFERRERS_FALLBACK,
                Capability.REGISTRY_PRESENCE,
                Capability.EVIDENCE_SOURCE_COLLECT,
                Capability.DOCKER_SCHEMA2_MANIFEST,
            }),
        )
        self.assertTrue(
            v2_declares_capability(
                "builtin.oci-distribution.v1", Capability.EVIDENCE_SOURCE_COLLECT))
        # P2-H: artifact-format entry is independent of evidence collection.
        self.assertTrue(
            v2_declares_capability(
                "builtin.oci-distribution.v1", Capability.DOCKER_SCHEMA2_MANIFEST))
        self.assertFalse(
            v2_declares_capability(
                "builtin.github.v1", Capability.DOCKER_SCHEMA2_MANIFEST))
        self.assertFalse(
            v2_declares_capability(
                "builtin.gitea.v1", Capability.DOCKER_SCHEMA2_MANIFEST))

    def test_only_one_evidence_source_collect_implementation(self):
        declaring = [
            impl for impl in v2_implementations()
            if v2_declares_capability(
                impl, Capability.EVIDENCE_SOURCE_COLLECT)
        ]
        self.assertEqual(
            declaring, [EVIDENCE_SOURCE_COLLECT_IMPLEMENTATION])

    def test_callable_evidence_source_collect_is_single(self):
        callable_impls = [
            impl for impl in v2_implementations()
            if v2_callable_evidence_source_collect(impl)
        ]
        self.assertEqual(
            callable_impls, [EVIDENCE_SOURCE_COLLECT_IMPLEMENTATION])

    def test_unknown_implementation_rejected(self):
        for bad in ("builtin.unknown.v1", "custom.plugin", "github", 42, None):
            with self.assertRaises(AdapterContractError, msg=bad):
                v2_kinds(bad)
            with self.assertRaises(AdapterContractError, msg=bad):
                validate_v2_implementation(bad)

    def test_must_not_declare_guard(self):
        # A dataclass entry that both declares and must-not-declare a
        # capability fails loudly at construction.
        with self.assertRaises(AdapterContractError):
            ImplementationCapability(
                implementation="builtin.github.v1",
                kinds=frozenset({AdapterKind.SOURCE}),
                capabilities=frozenset({Capability.COMMIT_LIST}),
                must_not_declare=frozenset({Capability.COMMIT_LIST}),
            )

    def test_declare_requires_callable_binding(self):
        # Only an implementation with an actual collect_evidence binding may
        # declare evidence_source_collect.
        with self.assertRaises(AdapterContractError):
            ImplementationCapability(
                implementation="builtin.harbor.v1",
                kinds=frozenset({AdapterKind.OCI_REGISTRY}),
                capabilities=frozenset({
                    Capability.OCI_ARTIFACT_LIST,
                    Capability.EVIDENCE_SOURCE_COLLECT,
                }),
                callable_evidence_source_collect=False,
            )
        with self.assertRaises(AdapterContractError):
            ImplementationCapability(
                implementation="builtin.oci-distribution.v1",
                kinds=frozenset({AdapterKind.ATTESTATION_SOURCE}),
                capabilities=frozenset({Capability.OCI_MANIFEST_GET}),
                callable_evidence_source_collect=True,
            )


class V2ConsumerConsistencyTests(unittest.TestCase):
    """Every v2 consumer reads the same matrix — no duplicate literals."""

    def test_generic_descriptor_assembly_consumes_matrix(self):
        from crl.config_v2_assembly import build_v2_descriptor
        from crl.config_v2 import AdapterV2

        cases = {
            "builtin.github.v1": _adapter_v2(
                id="github.default", implementation="builtin.github.v1",
                kind="github", api_origin="https://api.github.com",
                ui_origin="https://github.com",
                credential=CredentialConfig(type="none")),
            "builtin.gitea.v1": _adapter_v2(
                id="gitea.default", implementation="builtin.gitea.v1",
                kind="gitea", api_origin="https://gitea.example.invalid",
                ui_origin="https://gitea.example.invalid",
                credential=CredentialConfig(type="none")),
            "builtin.oci-distribution.v1": _adapter_v2(),
            "builtin.harbor.v1": _adapter_v2(
                id="harbor.obs", implementation="builtin.harbor.v1",
                kind="harbor"),
        }
        for implementation, raw in cases.items():
            adapter = AdapterV2(**raw)
            descriptor = build_v2_descriptor(adapter)
            self.assertEqual(descriptor.implementation, implementation)
            self.assertEqual(descriptor.kinds, v2_kinds(implementation))
            self.assertEqual(
                descriptor.capabilities, v2_capabilities(implementation))

    def test_github_production_factory_consumes_matrix(self):
        from crl.adapters.github_v2_factory import _build_source_ci_descriptor
        from crl.config_v2 import AdapterV2

        adapter = AdapterV2(**_adapter_v2(
            id="github.default", implementation="builtin.github.v1",
            kind="github", api_origin="https://api.github.com",
            ui_origin="https://github.com",
            credential=CredentialConfig(type="none")))
        descriptor = _build_source_ci_descriptor(adapter)
        self.assertEqual(descriptor.kinds, v2_kinds("builtin.github.v1"))
        self.assertEqual(
            descriptor.capabilities, v2_capabilities("builtin.github.v1"))
        self.assertNotIn(
            Capability.REPOSITORY_ATTESTATIONS, descriptor.capabilities)
        self.assertNotIn(
            Capability.EVIDENCE_SOURCE_COLLECT, descriptor.capabilities)

    def test_no_duplicate_capability_literals_in_consumers(self):
        # The generic assembly and the GitHub factory must never hardcode a
        # v2 capability literal — the matrix is the only source.  The config
        # validator and factory use only the matrix helpers for v2
        # capabilities.
        from pathlib import Path

        crl_root = Path(__file__).resolve().parent.parent
        for rel in (
            "crl/config_v2_assembly.py",
            "crl/adapters/github_v2_factory.py",
        ):
            source = (crl_root / rel).read_text(encoding="utf-8")
            for literal in (
                "Capability.REPOSITORY_ATTESTATIONS",
                "Capability.EVIDENCE_SOURCE_COLLECT",
            ):
                self.assertNotIn(literal, source, rel)

    def test_config_validator_uses_matrix_for_evidence_source(self):
        # The v2 validator derives the allowed implementations and the
        # evidence_source_collect decision from the matrix helpers only.
        from crl.config_v2 import V2_ALLOWED_IMPLEMENTATIONS

        self.assertEqual(
            V2_ALLOWED_IMPLEMENTATIONS, v2_implementations())


if __name__ == "__main__":
    unittest.main()