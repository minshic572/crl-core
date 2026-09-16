"""Adapter identity, capability and availability model — P1-A.

Fixed enums and the immutable :class:`AdapterDescriptor`.  This module is a
pure contract: it must not import the database, HTTP/OCI transports, Provider
clients/parsers, configuration or the API layer (guarded by
tests/test_core_provider_boundaries.py).

Semantics (P1 design §5.1/§5.2):

- ``adapter_id`` is the stable, server-configuration-scoped identity used in
  config and audit records; ``implementation`` selects a built-in
  implementation.  Neither is a trust anchor — canonical identity remains
  Repository URI, full Commit SHA, full OCI Digest and content SHA-256.
- A declared Capability means the implementation *may* provide the
  capability; per-call availability is a separate runtime judgement
  (:class:`Availability`).  ``401/403`` is a permission failure, never
  ``Availability.MISSING``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum
from urllib.parse import urlsplit


class AdapterContractError(ValueError):
    """A contract invariant was violated.

    Raised for programming/assembly errors so they fail loudly in tests and
    at startup; runtime external failures are represented as
    :class:`~crl.adapters.contracts.AdapterResult` values instead.
    """


class AdapterKind(str, Enum):
    """Kind of Provider integration an adapter implements."""

    SOURCE = "source"
    CI = "ci"
    ATTESTATION_SOURCE = "attestation_source"
    OCI_REGISTRY = "oci_registry"
    VERIFICATION = "verification"
    COMPLETION = "completion"


class Capability(str, Enum):
    """Fixed P1 capability vocabulary — no free-form strings."""

    REPOSITORY_LOOKUP = "repository_lookup"
    COMMIT_LIST = "commit_list"
    CI_RUN_LIST = "ci_run_list"
    CI_DISPATCH = "ci_dispatch"
    OCI_ARTIFACT_LIST = "oci_artifact_list"
    OCI_MANIFEST_GET = "oci_manifest_get"
    OCI_TAG_RESOLVE = "oci_tag_resolve"
    OCI_REFERRERS = "oci_referrers"
    OCI_REFERRERS_FALLBACK = "oci_referrers_fallback"
    REGISTRY_PRESENCE = "registry_presence"
    DOCKER_SCHEMA2_MANIFEST = "docker_schema2_manifest"
    EVIDENCE_SOURCE_COLLECT = "evidence_source_collect"
    REPOSITORY_ATTESTATIONS = "repository_attestations"
    NATIVE_VULNERABILITY_OBSERVATION = "native_vulnerability_observation"
    NATIVE_ACCESSORY_OBSERVATION = "native_accessory_observation"
    PROVIDER_DEEP_LINKS = "provider_deep_links"
    VERIFICATION = "verification"
    COMPLETION_DETECT = "completion_detect"
    COMPLETION_LOCAL = "completion_local"
    COMPLETION_DISPATCH = "completion_dispatch"


class Availability(str, Enum):
    """Runtime availability judgement for a capability on a given call.

    - ``AVAILABLE``: endpoint and permission worked.
    - ``MISSING``: the provider/version does not have the capability.  Only
      reviewed endpoint responses and parser judgement may produce this.
    - ``DISABLED``: server-side configuration explicitly turned it off.
    - ``DEGRADED``: capability exists but this call only produced a
      non-authoritative/partial result.
    """

    AVAILABLE = "available"
    MISSING = "missing"
    DISABLED = "disabled"
    DEGRADED = "degraded"


# Adapter ids are server-configuration identifiers, e.g. "source.internal".
_ADAPTER_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,127}$")

# The fixed set of built-in implementation selectors (P1).  Registering any
# other selector fails closed — there is no dynamic loading, so an unknown
# selector is always a programming/assembly error.  Extending this set is a
# deliberate contract change reviewed with the adapter that adds it.
BUILTIN_IMPLEMENTATIONS = frozenset({
    "builtin.gitea.v1",
    "builtin.harbor.v1",
    "builtin.oci-distribution.v1",
    "builtin.github.v1",
})
_IMPLEMENTATION_RE = re.compile(r"^builtin\.[a-z0-9][a-z0-9._-]{0,63}$")

_MAX_ORIGIN_LENGTH = 253


def exact_origin(value: str) -> str:
    """Validate and normalise an exact ``scheme://host[:port]`` origin.

    Accepts only http/https with a host, optional explicit port, and nothing
    else: no userinfo, path, query, fragment or control characters.  The
    host is lowercased and IPv6 literals keep their brackets so the result
    stays a valid, re-parseable authority.  (The config layer's origin
    builders currently drop IPv6 brackets — a known defect pinned by a
    compatibility characteristic test; IPv6-literal configured origins fail
    closed in the compat assembly until it is fixed.)  Raises
    :class:`AdapterContractError` on any other input.
    """
    if not isinstance(value, str):
        raise AdapterContractError("origin must be a string")
    if not value:
        raise AdapterContractError("origin must not be empty")
    if len(value) > _MAX_ORIGIN_LENGTH:
        raise AdapterContractError("origin exceeds maximum length")
    if any(ord(ch) < 0x20 for ch in value):
        raise AdapterContractError("origin contains control characters")
    try:
        parsed = urlsplit(value)
        port = parsed.port
    except ValueError as exc:
        raise AdapterContractError("origin has an invalid host or port") from exc
    if parsed.scheme not in ("http", "https"):
        raise AdapterContractError(
            f"origin scheme must be http or https, got '{parsed.scheme}'"
        )
    if parsed.username is not None or parsed.password is not None:
        raise AdapterContractError("origin must not contain userinfo")
    if not parsed.hostname:
        raise AdapterContractError("origin must include a hostname")
    if parsed.path not in ("", "/"):
        raise AdapterContractError("origin must not contain a path")
    if parsed.query or parsed.fragment:
        raise AdapterContractError("origin must not contain query or fragment")
    if port is not None and not (1 <= port <= 65535):
        raise AdapterContractError(f"origin port out of range: {port}")

    host = parsed.hostname.lower()
    if ":" in host:
        host = f"[{host}]"
    origin = f"{parsed.scheme}://{host}"
    if port is not None:
        origin += f":{port}"
    return origin


def validate_adapter_id(value: str) -> str:
    """Validate an adapter id and return it unchanged."""
    if not isinstance(value, str):
        raise AdapterContractError("adapter_id must be a string")
    if not _ADAPTER_ID_RE.match(value):
        raise AdapterContractError(
            "adapter_id must be 1-128 characters matching "
            "[a-z0-9][a-z0-9._-] (e.g. 'source.internal')"
        )
    return value


def _require_identifier_set(
    value, field_name: str, member_type: type,
) -> frozenset:
    if isinstance(value, (str, bytes)):
        raise AdapterContractError(
            f"{field_name} must be an iterable of {member_type.__name__} members"
        )
    if not isinstance(value, frozenset):
        try:
            value = frozenset(value)
        except TypeError:
            raise AdapterContractError(
                f"{field_name} must be an iterable of {member_type.__name__}"
            )
    if not value:
        raise AdapterContractError(f"{field_name} must not be empty")
    for item in value:
        if not isinstance(item, member_type):
            raise AdapterContractError(
                f"{field_name} entries must be {member_type.__name__} members"
            )
    return value


@dataclass(slots=True, frozen=True)
class AdapterDescriptor:
    """Immutable description of a registered adapter binding.

    ``origin`` is the normalised exact Origin for network adapters and
    ``None`` for non-network adapters (e.g. local verification providers).
    """

    adapter_id: str
    implementation: str
    kinds: frozenset[AdapterKind]
    capabilities: frozenset[Capability]
    origin: str | None

    def __post_init__(self) -> None:
        validate_adapter_id(self.adapter_id)

        if not isinstance(self.implementation, str) or not _IMPLEMENTATION_RE.match(
            self.implementation
        ):
            raise AdapterContractError(
                "implementation must be a built-in selector matching "
                "builtin.<name> (e.g. 'builtin.gitea.v1')"
            )
        if self.implementation not in BUILTIN_IMPLEMENTATIONS:
            raise AdapterContractError(
                f"implementation '{self.implementation}' is not one of the "
                f"registered built-in implementations "
                f"{sorted(BUILTIN_IMPLEMENTATIONS)}"
            )

        object.__setattr__(
            self, "kinds", _require_identifier_set(self.kinds, "kinds", AdapterKind)
        )
        object.__setattr__(
            self,
            "capabilities",
            _require_identifier_set(self.capabilities, "capabilities", Capability),
        )

        if self.origin is not None:
            normalised = exact_origin(self.origin)
            object.__setattr__(self, "origin", normalised)

    def has_capability(self, capability: Capability) -> bool:
        return capability in self.capabilities

    def has_kind(self, kind: AdapterKind) -> bool:
        return kind in self.kinds
