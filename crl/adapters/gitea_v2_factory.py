"""Gitea Source/CI adapter binding assembly — P2-H (frozen seam).

Server-side factory that binds one
:class:`~crl.adapters.gitea.BuiltinGiteaAdapter` to one validated
configuration-v2 ``source_repository`` target on a ``builtin.gitea.v1``
adapter.  Mirrors :mod:`crl.adapters.github_v2_factory`职责边界: document
binding assembly only, no DB IO.  Every URL, Origin, owner/repository,
credential selector and bound limit derives from frozen server configuration
plus role-scoped secret material.

Fail-closed guarantees (P2-H §3):

- descriptor comes only from ``config_v2_assembly.build_v2_descriptor``;
- ``bearer_env`` resolves via resolver then ``BoundedHTTPTransport.authorize_gitea``;
  ``none`` stays anonymous and never calls authorize; other types rejected;
- credentials never enter the adapter constructor (transport only);
- only ``source_repository`` targets owned by the SAME ``builtin.gitea.v1``
  adapter are bound; mismatches fail loudly before any network/SQLite effect;
- the descriptor/target/implementation register into a fresh frozen
  :class:`~crl.adapters.registry.AdapterRegistry` whose expected Origin is
  pinned to the exact configured Gitea API Origin.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from ..config_v2 import (
    AdapterV2,
    ConfigV2Error,
    TargetV2,
    ValidatedConfigDocument,
)
from ..config_v2_assembly import SecretResolver, build_v2_descriptor, build_v2_target
from ..http_transport import BoundedHTTPTransport
from .capabilities import AdapterDescriptor, exact_origin
from .contracts import AdapterContractError, ApplicationRef
from .gitea import (
    GITEA_IMPLEMENTATION,
    BuiltinGiteaAdapter,
    GiteaTargetSpec,
)
from .registry import AdapterRegistry


class GiteaV2AssemblyError(ConfigV2Error):
    """A fail-closed Gitea Source/CI assembly failure (stable message)."""


@dataclass(slots=True, frozen=True)
class GiteaAdapterBinding:
    """One frozen Gitea binding: descriptor + implementation + registry."""

    descriptor: AdapterDescriptor
    adapter: BuiltinGiteaAdapter
    registry: AdapterRegistry
    repository_uri: str
    target_key: str


def _resolve_secret(
    resolver: SecretResolver, selector: str, what: str,
) -> str:
    value = resolver.resolve(selector)
    if not isinstance(value, str) or not value:
        raise GiteaV2AssemblyError(
            f"required {what} secret is missing or empty")
    return value


def _resolve_gitea_target(
    doc: ValidatedConfigDocument, target_key: str,
) -> tuple[TargetV2, AdapterV2]:
    """Resolve the configured source-repository target on builtin.gitea.v1.

    Raises :class:`GiteaV2AssemblyError` before any side effect.
    """
    if not isinstance(doc, ValidatedConfigDocument):
        raise GiteaV2AssemblyError(
            "gitea source sync requires a ValidatedConfigDocument")
    if not isinstance(target_key, str) or not target_key:
        raise GiteaV2AssemblyError("target_key must be a non-empty string")
    target = doc.target_by_key.get(target_key)
    if target is None:
        raise GiteaV2AssemblyError("target key is not configured")
    if target.kind != "source_repository" or target.source_locator is None:
        raise GiteaV2AssemblyError(
            "Gitea bindings require a source_repository target")
    adapter_v2 = doc.adapter_by_id.get(target.adapter)
    if adapter_v2 is None:
        raise GiteaV2AssemblyError("target adapter is not configured")
    if adapter_v2.kind != "gitea" \
            or adapter_v2.implementation != GITEA_IMPLEMENTATION:
        raise GiteaV2AssemblyError(
            "target is not owned by a builtin.gitea.v1 adapter")
    if target.adapter != adapter_v2.id:
        raise GiteaV2AssemblyError("target adapter binding mismatch")
    return target, adapter_v2


def build_gitea_binding(
    doc: ValidatedConfigDocument,
    adapter_v2: AdapterV2,
    target_v2: TargetV2,
    resolver: SecretResolver,
    *,
    transport: Any = None,
) -> GiteaAdapterBinding:
    """Assemble the frozen Gitea Source/CI binding for one v2 target.

    ``transport`` is a test-only injection point for recording/loopback fake
    transports; production always uses a fresh
    :class:`~crl.http_transport.BoundedHTTPTransport`.  An injected
    transport never changes the frozen request Origin, path or headers.
    """
    if doc.adapter_by_id.get(adapter_v2.id) is not adapter_v2:
        raise GiteaV2AssemblyError(
            "adapter binding does not belong to the validated document")
    if doc.target_by_key.get(target_v2.key) is not target_v2:
        raise GiteaV2AssemblyError(
            "target binding does not belong to the validated document")
    if target_v2.kind != "source_repository" or target_v2.source_locator is None:
        raise GiteaV2AssemblyError(
            "Gitea bindings require a source_repository target")
    if adapter_v2.kind != "gitea" \
            or adapter_v2.implementation != GITEA_IMPLEMENTATION:
        raise GiteaV2AssemblyError(
            "Gitea bindings require builtin.gitea.v1")
    if target_v2.adapter != adapter_v2.id:
        raise GiteaV2AssemblyError(
            "target must be owned by the same gitea adapter")

    credential = adapter_v2.credential
    assert credential is not None  # config validator guarantees this
    bearer_token: str | None = None
    if credential.type == "bearer_env":
        bearer_token = _resolve_secret(
            resolver, credential.token_env, "gitea bearer",
        )
    elif credential.type != "none":
        raise GiteaV2AssemblyError(
            "gitea credential type is invalid")

    limits = doc.limits
    descriptor = build_v2_descriptor(adapter_v2)
    api_origin = adapter_v2.api_origin or ""
    ui_origin = adapter_v2.ui_origin or api_origin
    exact_origin(api_origin)
    exact_origin(ui_origin)

    owner = target_v2.source_locator.owner
    repository = target_v2.source_locator.repository
    application = ApplicationRef(
        slug=target_v2.application, display_name=target_v2.application,
    )

    # Source-sync claim/checkpoint/DQ identity uses the API Origin (the same
    # canonical URI the Gitea business import persists).  The UI Origin is a
    # display deep link only and never participates in identity.
    repository_uri = f"{api_origin.rstrip('/')}/{owner}/{repository}"

    if transport is None:
        transport = BoundedHTTPTransport(
            timeout_seconds=limits.request_timeout_seconds,
            max_response_bytes=limits.max_response_bytes,
        )
    if bearer_token is not None:
        transport.authorize_gitea(bearer_token)
    # credential.type == "none": deliberately anonymous — never authorize.

    adapter = BuiltinGiteaAdapter(
        descriptor=descriptor,
        transport=transport,
        base_url=api_origin,
        page_size=limits.page_size,
        max_pages=limits.max_pages,
        max_attempts=limits.max_attempts,
        retry_base_seconds=1,
        retry_max_seconds=min(limits.max_attempts * 2, 30),
        targets={target_v2.key: GiteaTargetSpec(
            application=application,
            owner=owner,
            repository=repository,
        )},
        legacy_ci_404_compat=False,
    )

    registry = AdapterRegistry()
    registry.register_adapter(
        descriptor, adapter, expected_origin=api_origin)
    registry.register_target(build_v2_target(adapter_v2, target_v2))
    frozen = registry.freeze()
    return GiteaAdapterBinding(
        descriptor=descriptor,
        adapter=adapter,
        registry=frozen,
        repository_uri=repository_uri,
        target_key=target_v2.key,
    )


def require_authorized_route(
    binding: GiteaAdapterBinding,
    target_adapter_id: str,
    target_key: str,
):
    """Prove a target routes through THIS registered Gitea binding."""
    if target_adapter_id != binding.descriptor.adapter_id:
        raise AdapterContractError(
            "target adapter_id does not route through the registered "
            "Gitea Source/CI binding")
    if target_key != binding.target_key:
        raise AdapterContractError(
            "target key is not bound to this Gitea Source/CI binding")
    try:
        resolved = binding.registry.implementation_for(target_key)
    except Exception as exc:  # pragma: no cover - defensive
        raise AdapterContractError(
            "no bound implementation for the Gitea route") from exc
    if resolved is not binding.adapter:
        raise AdapterContractError(
            "registered implementation mismatch for the Gitea route")
    if binding.descriptor.implementation != GITEA_IMPLEMENTATION:
        raise AdapterContractError(
            "the registered route is not builtin.gitea.v1")
    return binding.adapter
