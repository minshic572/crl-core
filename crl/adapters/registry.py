"""Explicit built-in adapter registry — P1-A.

The registry binds :class:`~crl.adapters.capabilities.AdapterDescriptor`
entries and immutable :class:`BoundTarget` rows.  It is explicitly
assembled at process start / CLI assembly time — never inside an HTTP
request thread — and supports **built-in adapters only**: no importlib, no
entry points, no file scanning, no caller-supplied module names (guarded by
tests/test_core_provider_boundaries.py).

This module stays a pure structure layer: it never imports the
configuration implementation.  The compatibility assembly that converts a
validated ``Config`` lives in :mod:`crl.adapters.assembly`.

Fail-closed guarantees (P1 design §7.1, audit P1-2):

- ``adapter_id`` and ``target_key`` are globally unique;
- a target can only reference a registered adapter;
- a network adapter (``origin is not None``) MUST be registered with an
  ``expected_origin`` that exactly equals its declared, normalised Origin —
  omitting the parameter is an error, not a bypass;
- an implementation, when bound, must expose a ``descriptor`` equal to the
  registered descriptor — arbitrary objects fail closed;
- secrets stay in environment variables and transports — they never enter
  descriptors or targets;
- resolving an implementation for a target whose adapter has no bound
  implementation raises (P1-A registered descriptors only; P1-B/C/D bound the
  Gitea, Harbor-observation and OCI implementations, so production
  orchestration always resolves a bound instance).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .capabilities import (
    AdapterDescriptor,
    AdapterKind,
    Capability,
    exact_origin,
    validate_adapter_id,
)
from .contracts import ApplicationRef, validate_target_key


class AdapterRegistryError(ValueError):
    """Fail-closed registry assembly or lookup error."""


# Runtime structural checks for bound implementations.  An implementation
# must expose the callable methods its descriptor's kinds (and, where a
# capability implies an extra Protocol method, capabilities) demand — a
# bare object carrying only an equal ``descriptor`` fails closed.
# Kinds map to the §6 read/execution Protocols; SOURCE+CI descriptors
# therefore require BOTH method families.
_REQUIRED_METHODS_BY_KIND: dict[AdapterKind, tuple[str, ...]] = {
    AdapterKind.SOURCE: ("collect_repository",),
    AdapterKind.CI: ("collect_runs",),
    AdapterKind.OCI_REGISTRY: ("collect_artifacts",),
    AdapterKind.ATTESTATION_SOURCE: ("discover",),
    AdapterKind.VERIFICATION: ("verify",),
    AdapterKind.COMPLETION: ("plan", "execute"),
}
_REQUIRED_METHODS_BY_CAPABILITY: dict[Capability, tuple[str, ...]] = {
    Capability.REGISTRY_PRESENCE: ("check_presence",),
    Capability.OCI_MANIFEST_GET: ("fetch_object",),
}


@dataclass(slots=True, frozen=True)
class BoundTarget:
    """A sync target bound to one registered adapter.

    ``opaque_locator`` is interpreted only by the bound adapter (e.g.
    ``owner/repository`` or ``project/repository``); it is never requested
    as a URL directly.
    """

    target_key: str
    adapter_id: str
    application: ApplicationRef
    opaque_locator: str

    def __post_init__(self) -> None:
        validate_target_key(self.target_key)
        validate_adapter_id(self.adapter_id)
        if not isinstance(self.application, ApplicationRef):
            raise AdapterRegistryError(
                "BoundTarget.application must be an ApplicationRef"
            )
        if not isinstance(self.opaque_locator, str) or not self.opaque_locator:
            raise AdapterRegistryError(
                "BoundTarget.opaque_locator must be a non-empty string"
            )
        if len(self.opaque_locator) > 512:
            raise AdapterRegistryError(
                "BoundTarget.opaque_locator exceeds maximum length of 512"
            )
        if any(ord(ch) < 0x20 for ch in self.opaque_locator):
            raise AdapterRegistryError(
                "BoundTarget.opaque_locator contains control characters"
            )


class AdapterRegistry:
    """Mutable-during-assembly, immutable-after-``freeze()`` registry."""

    def __init__(self) -> None:
        self._descriptors: dict[str, AdapterDescriptor] = {}
        self._implementations: dict[str, Any] = {}
        self._targets: dict[str, BoundTarget] = {}
        self._frozen = False

    # -- assembly -----------------------------------------------------------

    def register_adapter(
        self,
        descriptor: AdapterDescriptor,
        implementation: Any = None,
        *,
        expected_origin: str | None = None,
    ) -> None:
        """Register one built-in adapter descriptor.

        ``implementation`` is the bound adapter instance (not the class),
        whose ``descriptor`` attribute must equal ``descriptor`` and which
        must expose the callable methods the descriptor's kinds and
        capabilities require.  Production phases bind instances; ``None`` is
        used only for descriptors that have no bound implementation yet.
        ``expected_origin`` is the configuration-normalised Origin; it is
        REQUIRED for network adapters (``descriptor.origin is not None``)
        and must match exactly, and must stay ``None`` for non-network
        adapters.
        """
        self._ensure_mutable("register_adapter")
        if not isinstance(descriptor, AdapterDescriptor):
            raise AdapterRegistryError(
                "descriptor must be an AdapterDescriptor"
            )
        if implementation is not None and isinstance(implementation, type):
            raise AdapterRegistryError(
                "implementation must be a bound adapter instance, not a class"
            )
        if implementation is not None:
            bound_descriptor = getattr(implementation, "descriptor", None)
            if not isinstance(bound_descriptor, AdapterDescriptor):
                raise AdapterRegistryError(
                    "implementation must expose a bound AdapterDescriptor "
                    "as its 'descriptor' attribute"
                )
            if bound_descriptor != descriptor:
                raise AdapterRegistryError(
                    "implementation descriptor does not equal the "
                    "registered descriptor"
                )
            required: list[str] = []
            for kind in descriptor.kinds:
                required.extend(_REQUIRED_METHODS_BY_KIND.get(kind, ()))
            for capability in descriptor.capabilities:
                required.extend(_REQUIRED_METHODS_BY_CAPABILITY.get(capability, ()))
            missing = sorted({
                method for method in required
                if not callable(getattr(implementation, method, None))
            })
            if missing:
                raise AdapterRegistryError(
                    f"implementation for '{descriptor.adapter_id}' does not "
                    f"provide the methods its kinds/capabilities require "
                    f"(missing: {missing})"
                )
        if descriptor.origin is None:
            if expected_origin is not None:
                raise AdapterRegistryError(
                    f"non-network adapter '{descriptor.adapter_id}' must "
                    f"not declare an expected_origin"
                )
        else:
            if expected_origin is None:
                raise AdapterRegistryError(
                    f"network adapter '{descriptor.adapter_id}' requires "
                    f"expected_origin to pin its configured Origin"
                )
            configured = exact_origin(expected_origin)
            if descriptor.origin != configured:
                raise AdapterRegistryError(
                    f"adapter '{descriptor.adapter_id}' declares origin "
                    f"'{descriptor.origin}' which does not equal the "
                    f"configured origin '{configured}'"
                )
        if descriptor.adapter_id in self._descriptors:
            raise AdapterRegistryError(
                f"adapter_id '{descriptor.adapter_id}' is already registered"
            )
        self._descriptors[descriptor.adapter_id] = descriptor
        if implementation is not None:
            self._implementations[descriptor.adapter_id] = implementation

    def register_target(self, target: BoundTarget) -> None:
        """Bind one target to an already-registered adapter."""
        self._ensure_mutable("register_target")
        if not isinstance(target, BoundTarget):
            raise AdapterRegistryError("target must be a BoundTarget")
        if target.adapter_id not in self._descriptors:
            raise AdapterRegistryError(
                f"target '{target.target_key}' references unregistered "
                f"adapter '{target.adapter_id}'"
            )
        if target.target_key in self._targets:
            raise AdapterRegistryError(
                f"target_key '{target.target_key}' is already registered"
            )
        self._targets[target.target_key] = target

    def freeze(self) -> "AdapterRegistry":
        """Seal the registry; further registration attempts fail closed."""
        self._frozen = True
        return self

    # -- lookup -------------------------------------------------------------

    @property
    def frozen(self) -> bool:
        return self._frozen

    @property
    def adapter_ids(self) -> tuple[str, ...]:
        return tuple(self._descriptors)

    @property
    def target_keys(self) -> tuple[str, ...]:
        return tuple(self._targets)

    def descriptor_for(self, adapter_id: str) -> AdapterDescriptor:
        try:
            return self._descriptors[adapter_id]
        except KeyError:
            raise AdapterRegistryError(
                f"unknown adapter_id '{adapter_id}'"
            ) from None

    def target_for(self, target_key: str) -> BoundTarget:
        try:
            return self._targets[target_key]
        except KeyError:
            raise AdapterRegistryError(
                f"unknown target_key '{target_key}' — CLI --target only "
                f"accepts exact keys registered in the bound registry"
            ) from None

    def implementation_for(self, target_key: str) -> Any:
        """Resolve the bound adapter instance for a target (fail-closed)."""
        target = self.target_for(target_key)
        implementation = self._implementations.get(target.adapter_id)
        if implementation is None:
            raise AdapterRegistryError(
                f"adapter '{target.adapter_id}' has no bound implementation"
            )
        return implementation

    def targets_for_adapter(self, adapter_id: str) -> tuple[BoundTarget, ...]:
        self.descriptor_for(adapter_id)
        return tuple(
            target for target in self._targets.values()
            if target.adapter_id == adapter_id
        )

    def _ensure_mutable(self, operation: str) -> None:
        if self._frozen:
            raise AdapterRegistryError(
                f"registry is frozen; {operation} is not allowed"
            )
