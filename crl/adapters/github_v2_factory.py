"""GitHub Source/CI adapter binding assembly — P2-D (P2 design §7).

Server-side factory that binds one
:class:`~crl.adapters.github.BuiltinGitHubAdapter` to one validated
configuration-v2 ``source_repository`` target on a ``builtin.github.v1``
adapter.  This is an **assembly** module (like P2-C's
:mod:`crl.adapters.oci_v2_factory`): it is the only place allowed to
construct the GitHub client/transport for the P2-D Source/CI path, and it
derives every URL, Origin, owner/repository, credential selector and bound
limit from frozen server configuration plus role-scoped secret material.  No
caller-supplied URL, header, credential, repository or override is possible.

Fail-closed guarantees:

- a configured ``bearer_env`` with a missing or empty value fails BEFORE any
  client construction, network or SQLite work — it never downgrades to
  anonymous; anonymous requires explicit ``credential.type=none``;
- the GitHub credential is resolved here and stays memory-only inside the
  binding (never in ``repr``, exceptions, logs, SQLite, DQ or evidence);
- only the official ``https://api.github.com`` / ``https://github.com``
  origins are accepted;
- only ``source_repository`` targets owned by the SAME ``builtin.github.v1``
  adapter are bound; cross-adapter/unknown/non-GitHub targets fail before
  network or write;
- the descriptor/target/implementation are registered into a fresh frozen
  :class:`~crl.adapters.registry.AdapterRegistry` whose expected Origin is
  pinned to the official GitHub API Origin.

P2-D binds and invokes Source/CI only.  The frozen future Repository
Attestations/Evidence capabilities stay declared on the descriptor (P2-B)
but no ``collect_evidence``, attestation endpoint, bundle URL, cursor,
Evidence persistence or verifier call is reachable through this binding.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from ..collectors.github_client import (
    GITHUB_API_ORIGIN,
    GITHUB_MAX_ATTEMPTS_HARD,
    GitHubHTTPTransport,
)
from ..config_v2 import (
    AdapterV2,
    LimitsV2,
    TargetV2,
    ValidatedConfigDocument,
)
from ..config_v2_assembly import SecretResolver
from .capabilities import AdapterDescriptor, exact_origin
from .contracts import AdapterContractError, ApplicationRef
from .github import (
    GITHUB_IMPLEMENTATION,
    GITHUB_UI_ORIGIN,
    BuiltinGitHubAdapter,
    GitHubTargetSpec,
)
from .registry import AdapterRegistry, BoundTarget
from .v2_capability_matrix import (
    v2_capabilities,
    v2_kinds,
)


class GitHubV2AssemblyError(ValueError):
    """A fail-closed GitHub Source/CI assembly failure (stable message)."""


@dataclass(slots=True, frozen=True)
class GitHubAdapterBinding:
    """One frozen GitHub binding: descriptor + implementation + registry."""

    descriptor: AdapterDescriptor
    adapter: BuiltinGitHubAdapter
    registry: AdapterRegistry
    repository_uri: str
    target_key: str


def _resolve_secret(
    resolver: SecretResolver, selector: str, what: str,
) -> str:
    value = resolver.resolve(selector)
    if not isinstance(value, str) or not value:
        raise GitHubV2AssemblyError(
            f"required {what} secret is missing or empty")
    return value


def _build_source_ci_descriptor(adapter_v2: AdapterV2) -> AdapterDescriptor:
    """The frozen P2-D production descriptor: Source/CI only.

    Kinds and capabilities come exclusively from the unique v2 capability
    matrix (:mod:`crl.adapters.v2_capability_matrix`) for
    ``builtin.github.v1`` — exactly Source/CI kinds and the four Source/CI
    capabilities.  No ``repository_attestations``, ``evidence_source_collect``,
    attestation, bundle, evidence or verifier path is advertised through this
    binding.
    """
    implementation = adapter_v2.implementation
    return AdapterDescriptor(
        adapter_id=adapter_v2.id,
        implementation=implementation,
        kinds=v2_kinds(implementation),
        capabilities=v2_capabilities(implementation),
        origin=exact_origin(adapter_v2.api_origin or GITHUB_API_ORIGIN),
    )


def build_github_binding(
    doc: ValidatedConfigDocument,
    adapter_v2: AdapterV2,
    target_v2: TargetV2,
    resolver: SecretResolver,
    *,
    transport: Any = None,
) -> GitHubAdapterBinding:
    """Assemble the frozen GitHub Source/CI binding for one v2 target.

    ``transport`` is a test-only injection point for recording/loopback fake
    transports; production always uses the fixed
    :class:`~crl.collectors.github_client.GitHubHTTPTransport`.  An injected
    transport never changes the frozen request Origin, path or headers — the
    client still constructs official ``https://api.github.com`` URLs and the
    fixed request headers internally.
    """
    if doc.adapter_by_id.get(adapter_v2.id) is not adapter_v2:
        raise GitHubV2AssemblyError(
            "adapter binding does not belong to the validated document")
    if doc.target_by_key.get(target_v2.key) is not target_v2:
        raise GitHubV2AssemblyError(
            "target binding does not belong to the validated document")
    if target_v2.kind != "source_repository" or target_v2.source_locator is None:
        raise GitHubV2AssemblyError(
            "GitHub bindings require a source_repository target")
    if adapter_v2.kind != "github":
        raise GitHubV2AssemblyError(
            "GitHub bindings require builtin.github.v1")
    if target_v2.adapter != adapter_v2.id:
        raise GitHubV2AssemblyError(
            "target must be owned by the same github adapter")

    credential = adapter_v2.credential
    assert credential is not None  # config validator guarantees this
    bearer_token: str | None = None
    if credential.type == "bearer_env":
        bearer_token = _resolve_secret(
            resolver, credential.token_env, "github bearer",
        )
    elif credential.type != "none":
        raise GitHubV2AssemblyError(
            "github credential type is invalid")

    limits: LimitsV2 = doc.limits
    # Apply the GitHub hard attempt cap HERE (assembly), so a validated v2
    # max_attempts above it fails before begin_sync_run — never as a
    # lazy-client runtime failure after a SQLite side effect (P2-D-03).
    if not isinstance(limits.max_attempts, int) or not (
        1 <= limits.max_attempts <= GITHUB_MAX_ATTEMPTS_HARD
    ):
        raise GitHubV2AssemblyError(
            f"github max_attempts exceeds the hard cap of "
            f"{GITHUB_MAX_ATTEMPTS_HARD}")
    descriptor = _build_source_ci_descriptor(adapter_v2)
    api_origin = adapter_v2.api_origin or GITHUB_API_ORIGIN
    ui_origin = adapter_v2.ui_origin or GITHUB_UI_ORIGIN
    exact_origin(api_origin)
    exact_origin(ui_origin)

    owner = target_v2.source_locator.owner
    repository = target_v2.source_locator.repository
    application = ApplicationRef(
        slug=target_v2.application, display_name=target_v2.application,
    )

    repository_uri = f"{ui_origin.rstrip('/')}/{owner}/{repository}"

    if transport is None:
        transport = GitHubHTTPTransport(
            api_origin=api_origin,
            timeout_seconds=limits.request_timeout_seconds,
            max_response_bytes=limits.max_response_bytes,
        )
    adapter = BuiltinGitHubAdapter(
        descriptor=descriptor,
        transport=transport,
        api_origin=api_origin,
        ui_origin=ui_origin,
        timeout_seconds=limits.request_timeout_seconds,
        max_response_bytes=limits.max_response_bytes,
        page_size=limits.page_size,
        max_pages=limits.max_pages,
        max_attempts=limits.max_attempts,
        retry_base_seconds=1,
        retry_max_seconds=min(limits.max_attempts * 2, 30),
        bearer_token=bearer_token,
        targets={target_v2.key: GitHubTargetSpec(
            application=application,
            owner=owner,
            repository=repository,
        )},
    )

    registry = AdapterRegistry()
    registry.register_adapter(
        descriptor, adapter, expected_origin=api_origin)
    registry.register_target(BoundTarget(
        target_key=target_v2.key,
        adapter_id=target_v2.adapter,
        application=application,
        opaque_locator=f"{owner}/{repository}",
    ))
    return GitHubAdapterBinding(
        descriptor=descriptor,
        adapter=adapter,
        registry=registry.freeze(),
        repository_uri=repository_uri,
        target_key=target_v2.key,
    )


def require_authorized_route(
    binding: GitHubAdapterBinding,
    target_adapter_id: str,
    target_key: str,
) -> BuiltinGitHubAdapter:
    """Prove a target routes through THIS registered GitHub binding.

    Fails closed unless the target's ``adapter_id`` resolves in the frozen
    registry to the bound ``builtin.github.v1`` implementation AND the target
    key is bound to this adapter.  This is the routing half of the P2-D
    single-binding proof.
    """
    if target_adapter_id != binding.descriptor.adapter_id:
        raise AdapterContractError(
            "target adapter_id does not route through the registered "
            "GitHub Source/CI binding")
    if target_key != binding.target_key:
        raise AdapterContractError(
            "target key is not bound to this GitHub Source/CI binding")
    try:
        resolved = binding.registry.implementation_for(target_key)
    except Exception as exc:  # pragma: no cover - defensive
        raise AdapterContractError(
            "no bound implementation for the GitHub route") from exc
    if resolved is not binding.adapter:
        raise AdapterContractError(
            "registered implementation mismatch for the GitHub route")
    if binding.descriptor.implementation != GITHUB_IMPLEMENTATION:
        raise AdapterContractError(
            "the registered route is not builtin.github.v1")
    return binding.adapter