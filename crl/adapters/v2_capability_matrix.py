"""Immutable v2 implementation capability matrix — P2-E.

This module is the **only** v2 implementation capability source.  The v2
config validator, the generic descriptor assembly, the GitHub production
factory and the generic OCI production assembly path all consume these frozen
kinds/capabilities; no fixture, provider-name branch, factory-local constant
or future-capability comment may advertise an additional v2 capability.

Semantics (P2-E implementation_capability_matrix):

- ``kinds``/``capabilities`` are the frozen advertisement for each built-in
  implementation.  A declared capability means the implementation *may*
  provide it; per-call availability remains a separate runtime judgement.
- Only ``builtin.oci-distribution.v1`` declares ``evidence_source_collect``
  and it is the ONLY implementation whose accepted production binding may
  call ``collect_evidence`` (``callable_evidence_source_collect``).
- ``must_not_declare`` is a fail-closed guard: these premature future/
  optional capabilities must never be advertised by the implementation.
  The dataclass invariant ``declare evidence_source_collect`` ⟺
  ``callable_evidence_source_collect`` is enforced at construction, so a
  provider with no actual ``collect_evidence`` binding can never advertise
  the capability.

This module is pure contract: it imports only
:mod:`crl.adapters.capabilities` — never the database, transports, Provider
clients/parsers, configuration or the API layer.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Mapping

from .capabilities import (
    BUILTIN_IMPLEMENTATIONS,
    AdapterContractError,
    AdapterKind,
    Capability,
)


@dataclass(slots=True, frozen=True)
class ImplementationCapability:
    """One frozen v2 implementation advertisement entry."""

    implementation: str
    kinds: frozenset[AdapterKind]
    capabilities: frozenset[Capability]
    must_not_declare: frozenset[Capability] = frozenset()
    callable_evidence_source_collect: bool = False

    def __post_init__(self) -> None:
        if self.implementation not in BUILTIN_IMPLEMENTATIONS:
            raise AdapterContractError(
                f"'{self.implementation}' is not a registered built-in "
                "implementation"
            )
        if not self.kinds:
            raise AdapterContractError(
                f"{self.implementation} must declare at least one kind")
        if not self.capabilities:
            raise AdapterContractError(
                f"{self.implementation} must declare at least one capability")
        for member in self.kinds:
            if not isinstance(member, AdapterKind):
                raise AdapterContractError(
                    f"{self.implementation} kinds must be AdapterKind members")
        for member in self.capabilities:
            if not isinstance(member, Capability):
                raise AdapterContractError(
                    f"{self.implementation} capabilities must be Capability "
                    "members")
        for member in self.must_not_declare:
            if not isinstance(member, Capability):
                raise AdapterContractError(
                    f"{self.implementation} must_not_declare must contain "
                    "Capability members")
        forbidden = self.capabilities & self.must_not_declare
        if forbidden:
            raise AdapterContractError(
                f"{self.implementation} must not declare "
                f"{sorted(c.value for c in forbidden)}")
        if self.callable_evidence_source_collect:
            if Capability.EVIDENCE_SOURCE_COLLECT not in self.capabilities:
                raise AdapterContractError(
                    f"{self.implementation} is callable for "
                    "evidence_source_collect but does not declare it")
        else:
            if Capability.EVIDENCE_SOURCE_COLLECT in self.capabilities:
                raise AdapterContractError(
                    "only an implementation with an actual collect_evidence "
                    f"binding may declare evidence_source_collect: "
                    f"{self.implementation} is not callable for it")


# The frozen, authoritative v2 matrix (P2-E implementation_capability_matrix).
V2_CAPABILITY_MATRIX: Mapping[str, ImplementationCapability] = {
    "builtin.github.v1": ImplementationCapability(
        implementation="builtin.github.v1",
        kinds=frozenset({AdapterKind.SOURCE, AdapterKind.CI}),
        capabilities=frozenset({
            Capability.REPOSITORY_LOOKUP,
            Capability.COMMIT_LIST,
            Capability.CI_RUN_LIST,
            Capability.PROVIDER_DEEP_LINKS,
        }),
        must_not_declare=frozenset({
            Capability.REPOSITORY_ATTESTATIONS,
            Capability.EVIDENCE_SOURCE_COLLECT,
        }),
    ),
    "builtin.gitea.v1": ImplementationCapability(
        implementation="builtin.gitea.v1",
        kinds=frozenset({AdapterKind.SOURCE, AdapterKind.CI}),
        capabilities=frozenset({
            Capability.REPOSITORY_LOOKUP,
            Capability.COMMIT_LIST,
            Capability.CI_RUN_LIST,
            Capability.PROVIDER_DEEP_LINKS,
        }),
        must_not_declare=frozenset({
            Capability.EVIDENCE_SOURCE_COLLECT,
        }),
    ),
    "builtin.harbor.v1": ImplementationCapability(
        implementation="builtin.harbor.v1",
        kinds=frozenset({AdapterKind.OCI_REGISTRY}),
        capabilities=frozenset({
            Capability.OCI_ARTIFACT_LIST,
            Capability.NATIVE_VULNERABILITY_OBSERVATION,
            Capability.NATIVE_ACCESSORY_OBSERVATION,
            Capability.PROVIDER_DEEP_LINKS,
        }),
        must_not_declare=frozenset({
            Capability.EVIDENCE_SOURCE_COLLECT,
        }),
    ),
    "builtin.oci-distribution.v1": ImplementationCapability(
        implementation="builtin.oci-distribution.v1",
        kinds=frozenset({AdapterKind.ATTESTATION_SOURCE}),
        capabilities=frozenset({
            Capability.OCI_MANIFEST_GET,
            Capability.OCI_TAG_RESOLVE,
            Capability.OCI_REFERRERS,
            Capability.OCI_REFERRERS_FALLBACK,
            Capability.REGISTRY_PRESENCE,
            Capability.EVIDENCE_SOURCE_COLLECT,
            Capability.DOCKER_SCHEMA2_MANIFEST,
        }),
        must_not_declare=frozenset(),
        callable_evidence_source_collect=True,
    ),
}

# Exactly one implementation is callable for collect_evidence (the OCI
# Distribution binding).  Enforced structurally by the dataclass invariant and
# asserted by the direct matrix tests.
EVIDENCE_SOURCE_COLLECT_IMPLEMENTATION = "builtin.oci-distribution.v1"


def _entry(implementation: str) -> ImplementationCapability:
    if not isinstance(implementation, str):
        raise AdapterContractError(
            "implementation selector must be a string")
    entry = V2_CAPABILITY_MATRIX.get(implementation)
    if entry is None:
        raise AdapterContractError(
            f"'{implementation}' is not an allowed v2 built-in implementation")
    return entry


def validate_v2_implementation(implementation: str) -> str:
    """Return *implementation* unchanged once it is a registered v2 selector."""
    _entry(implementation)
    return implementation


def v2_implementations() -> frozenset[str]:
    """The registered v2 implementation selectors (unique matrix keys)."""
    return frozenset(V2_CAPABILITY_MATRIX)


def v2_kinds(implementation: str) -> frozenset[AdapterKind]:
    """The frozen v2 kinds advertised for one implementation."""
    return _entry(implementation).kinds


def v2_capabilities(implementation: str) -> frozenset[Capability]:
    """The frozen v2 capabilities advertised for one implementation."""
    return _entry(implementation).capabilities


def v2_declares_capability(
    implementation: str, capability: Capability,
) -> bool:
    """Whether one implementation advertises *capability* in the v2 matrix."""
    if not isinstance(capability, Capability):
        raise AdapterContractError("capability must be a Capability member")
    return capability in _entry(implementation).capabilities


def v2_callable_evidence_source_collect(implementation: str) -> bool:
    """Whether the accepted production binding of *implementation* may call
    ``collect_evidence`` (the sole OCI Distribution route)."""
    return _entry(implementation).callable_evidence_source_collect