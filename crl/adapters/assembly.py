"""Compatibility configuration assembly — P1-A.

This is the only module in the package allowed to import the configuration
implementation (``crl.config``); the contract and registry modules stay
pure so contract consumers never transitively load configuration side
effects (audit P1-1).  Assembly runs at process start / CLI assembly time,
never inside an HTTP request thread.

``build_compat_registry`` converts the current validated
:class:`~crl.config.Config` (top-level Gitea/Harbor fields,
``sync.applications`` target maps, ``evidence.harbor_registry``) into a
frozen registry of descriptors and targets.  P1-B adds an optional
``gitea_implementation`` parameter: production orchestration constructs the
bound :class:`~crl.adapters.gitea.BuiltinGiteaAdapter` (this module stays
import-pure — the instance is injected, never imported here) and registers
it against the identical descriptor, making the registry the production
dispatch surface for the Gitea sync path.  P2 introduces the public
``adapters[]`` config format once a second real Provider exists; P1 must
not guess it.
"""

from __future__ import annotations

from ..config import Config
from .capabilities import (
    AdapterDescriptor,
    AdapterKind,
    Capability,
    exact_origin,
)
from .contracts import ApplicationRef
from .registry import AdapterRegistry, BoundTarget

# Adapter identities for the single-Gitea / single-Harbor deployment that
# the current JSON config describes.
GITEA_ADAPTER_ID = "gitea.default"
GITEA_IMPLEMENTATION = "builtin.gitea.v1"
HARBOR_ADAPTER_ID = "harbor.default"
HARBOR_IMPLEMENTATION = "builtin.harbor.v1"
OCI_ADAPTER_ID = "oci.default"
OCI_IMPLEMENTATION = "builtin.oci-distribution.v1"


def build_gitea_descriptor(config: Config) -> AdapterDescriptor:
    """The Gitea adapter descriptor for the configured deployment.

    Shared by the descriptor-only compat registry and by production
    implementation binding so the registry's equality check is guaranteed
    by construction.
    """
    return AdapterDescriptor(
        adapter_id=GITEA_ADAPTER_ID,
        implementation=GITEA_IMPLEMENTATION,
        kinds=frozenset({AdapterKind.SOURCE, AdapterKind.CI}),
        capabilities=(
            frozenset({
                Capability.REPOSITORY_LOOKUP,
                Capability.COMMIT_LIST,
                Capability.CI_RUN_LIST,
                Capability.PROVIDER_DEEP_LINKS,
            })
            | (
                {Capability.COMPLETION_DISPATCH}
                if config.ops_gitea_dispatch_enabled
                else frozenset()
            )
        ),
        origin=exact_origin(config.gitea_origin),
    )


def build_harbor_descriptor(config: Config) -> AdapterDescriptor:
    """The Harbor observation-extension descriptor for the configured
    deployment.

    The Harbor adapter is an OCI_REGISTRY adapter: it collects the Harbor
    Artifact list, Tags, Provider-native vulnerability/accessory observations
    and the Provider UI deep link.  It is NOT an OCI Distribution adapter —
    Manifest/Referrers/Presence live on the OCI Core adapter
    (:data:`OCI_ADAPTER_ID`).
    """
    return AdapterDescriptor(
        adapter_id=HARBOR_ADAPTER_ID,
        implementation=HARBOR_IMPLEMENTATION,
        kinds=frozenset({AdapterKind.OCI_REGISTRY}),
        capabilities=frozenset({
            Capability.OCI_ARTIFACT_LIST,
            Capability.NATIVE_VULNERABILITY_OBSERVATION,
            Capability.NATIVE_ACCESSORY_OBSERVATION,
            Capability.PROVIDER_DEEP_LINKS,
        }),
        origin=exact_origin(config.harbor_origin),
    )


def build_oci_descriptor(config: Config) -> AdapterDescriptor:
    """The OCI Distribution (Core) adapter descriptor for the configured
    deployment.

    Kind ``ATTESTATION_SOURCE`` only: the OCI Core adapter carries OCI
    Manifest/Descriptor/Digest, Referrers, the approved legacy fallback and
    Registry Presence — it never lists artifacts (that is the Harbor
    observation extension's OCI_REGISTRY job).
    """
    return AdapterDescriptor(
        adapter_id=OCI_ADAPTER_ID,
        implementation=OCI_IMPLEMENTATION,
        kinds=frozenset({AdapterKind.ATTESTATION_SOURCE}),
        capabilities=frozenset({
            Capability.OCI_MANIFEST_GET,
            Capability.OCI_REFERRERS,
            Capability.OCI_REFERRERS_FALLBACK,
            Capability.REGISTRY_PRESENCE,
        }),
        origin=exact_origin(
            config.evidence_harbor_registry["registry_origin"]
        ),
    )


def build_compat_registry(
    config: Config,
    *,
    gitea_implementation=None,
    harbor_implementation=None,
    oci_implementation=None,
    harbor_targets: list[tuple[str, dict]] | None = None,
) -> AdapterRegistry:
    """Convert a validated ``Config`` into a frozen bound registry.

    ``gitea_implementation`` / ``harbor_implementation`` /
    ``oci_implementation`` are production bindings: pre-built adapter
    instances whose ``descriptor`` equals the corresponding
    ``build_*_descriptor`` output.  They are passed in by the orchestration
    layer because this module must not import Provider implementations
    (guarded by tests/test_core_provider_boundaries.py).

    ``harbor_targets`` is the CURRENT, effective Harbor target set (the
    legacy static targets merged with the authorized, deduplicated managed
    dynamic targets — audit P1-1).  When provided it is registered verbatim
    so ``implementation_for`` resolves dynamic targets too; when ``None`` the
    registry falls back to the static ``config.sync_harbor_targets``.
    """
    registry = AdapterRegistry()

    registry.register_adapter(
        build_gitea_descriptor(config),
        gitea_implementation,
        expected_origin=config.gitea_origin,
    )
    for target_key, info in config.sync_gitea_targets.items():
        registry.register_target(BoundTarget(
            target_key=target_key,
            adapter_id=GITEA_ADAPTER_ID,
            application=ApplicationRef(
                slug=info["app_slug"],
                display_name=info["app_display_name"],
            ),
            opaque_locator=f"{info['owner']}/{info['repository']}",
        ))

    registry.register_adapter(
        build_harbor_descriptor(config),
        harbor_implementation,
        expected_origin=config.harbor_origin,
    )
    effective_harbor_targets = (
        harbor_targets if harbor_targets is not None
        else list(config.sync_harbor_targets.items())
    )
    for target_key, info in effective_harbor_targets:
        registry.register_target(BoundTarget(
            target_key=target_key,
            adapter_id=HARBOR_ADAPTER_ID,
            application=ApplicationRef(
                slug=info["app_slug"],
                display_name=info["app_display_name"],
            ),
            opaque_locator=f"{info['project']}/{info['repository']}",
        ))

    # The OCI Distribution binding exists only when the fixed internal
    # registry template is configured.  It carries no static targets —
    # evidence targets come from the (P1-D) EvidenceTargetSource.
    if config.evidence_harbor_registry is not None:
        registry.register_adapter(
            build_oci_descriptor(config),
            oci_implementation,
            expected_origin=config.evidence_harbor_registry["registry_origin"],
        )

    return registry.freeze()
