"""Adapter/Capability foundation — P1-A.

This package holds the canonical Adapter contracts (capabilities,
contracts, registry) introduced by docs/P1-ADAPTER-CAPABILITY-DETAILED-DESIGN.md
§11 P1-A.  No production orchestration path is switched to it yet.

Import rules enforced by tests/test_core_provider_boundaries.py and a
runtime purity test:

- ``capabilities``, ``contracts`` and ``registry`` stay pure: they may
  import ``crl.models``, the shared pure ``crl.validation`` validators and
  each other — never the database, HTTP/OCI transports, Provider
  clients/parsers, configuration or the API layer.  Importing this package
  therefore never loads ``crl.config``.
- ``assembly`` is the single module allowed to import the configuration
  implementation; it is NOT imported eagerly here (use
  ``crl.adapters.assembly`` explicitly, or the lazy attributes below).
- ``registry`` registers built-in adapters explicitly only; it must never
  use importlib, entry points, file scanning or caller-supplied module
  names.
"""

from .capabilities import (
    AdapterContractError,
    AdapterDescriptor,
    AdapterKind,
    Availability,
    BUILTIN_IMPLEMENTATIONS,
    Capability,
    exact_origin,
)
from .contracts import (
    AdapterProblem,
    AdapterResult,
    AdapterStatus,
    ApplicationRef,
    ApprovedCompletionPlan,
    AuthorizedArtifactSubject,
    CICollection,
    CollectionStats,
    CompletionMode,
    CompletionPlan,
    CompletionReceipt,
    CompletionRequest,
    DataQualityCandidate,
    DiscoveredObjectBatch,
    DiscoveredObjectDescriptor,
    EvidenceDiscoveryPlan,
    EvidenceSourceAdapter,
    EvidenceSourceBinding,
    EvidenceSourceCollection,
    EvidenceVerificationBinding,
    ExternalLinkCandidate,
    FetchedEvidenceCandidate,
    FetchedEvidenceObject,
    PresenceFact,
    ProviderObservationBatch,
    RegistryImportBatch,
    SnapshotAuthority,
    SourceCollection,
    SourceImportBatch,
    VerificationRequest,
    VerificationStatus,
    VerificationOutcome,
    binding_source_identity,
    compute_binding_fingerprint,
    compute_plan_fingerprint,
    validate_locator_kind,
)
from .registry import (
    AdapterRegistry,
    AdapterRegistryError,
    BoundTarget,
)

__all__ = [
    "AdapterContractError",
    "AdapterDescriptor",
    "AdapterKind",
    "AdapterProblem",
    "AdapterRegistry",
    "AdapterRegistryError",
    "AdapterResult",
    "AdapterStatus",
    "ApplicationRef",
    "ApprovedCompletionPlan",
    "AuthorizedArtifactSubject",
    "Availability",
    "BUILTIN_IMPLEMENTATIONS",
    "BoundTarget",
    "CICollection",
    "Capability",
    "CollectionStats",
    "CompletionMode",
    "CompletionPlan",
    "CompletionReceipt",
    "CompletionRequest",
    "DataQualityCandidate",
    "DiscoveredObjectBatch",
    "DiscoveredObjectDescriptor",
    "EvidenceDiscoveryPlan",
    "EvidenceSourceAdapter",
    "EvidenceSourceBinding",
    "EvidenceSourceCollection",
    "EvidenceVerificationBinding",
    "ExternalLinkCandidate",
    "FetchedEvidenceCandidate",
    "FetchedEvidenceObject",
    "PresenceFact",
    "ProviderObservationBatch",
    "RegistryImportBatch",
    "SnapshotAuthority",
    "SourceCollection",
    "SourceImportBatch",
    "VerificationOutcome",
    "VerificationRequest",
    "VerificationStatus",
    "binding_source_identity",
    "compute_binding_fingerprint",
    "compute_plan_fingerprint",
    "exact_origin",
    "validate_locator_kind",
]


def __getattr__(name: str):
    """Lazily forward compatibility-assembly symbols.

    ``build_compat_registry`` and its adapter-id constants pull in the
    configuration implementation, so they are only loaded on explicit
    access (audit P1-1: contract imports must stay config-free).
    """
    if name in {
        "build_compat_registry",
        "build_gitea_descriptor",
        "build_harbor_descriptor",
        "build_oci_descriptor",
        "GITEA_ADAPTER_ID",
        "GITEA_IMPLEMENTATION",
        "HARBOR_ADAPTER_ID",
        "HARBOR_IMPLEMENTATION",
        "OCI_ADAPTER_ID",
        "OCI_IMPLEMENTATION",
    }:
        from . import assembly

        return getattr(assembly, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
