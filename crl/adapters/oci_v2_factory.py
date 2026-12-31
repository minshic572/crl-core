"""Generic OCI adapter binding assembly — P2-C (P2 design §6.5).

Server-side factory that binds one
:class:`~crl.adapters.oci_distribution.BuiltinOciDistributionAdapter` to one
validated configuration-v2 ``oci_repository`` target on a
``builtin.oci-distribution.v1`` adapter.  This is an **assembly** module: it is the only place allowed to
construct the OCI transport/client for the generic-OCI path, and it derives
every URL, Origin, repository, credential selector, realm entry and bound
from frozen server configuration plus role-scoped secret material.  No
caller-supplied URL, header, credential, realm or repository override is
possible.

Fail-closed guarantees:

- required secrets missing ⇒ error before any transport construction;
- the exact canonical token-realm table is built from the validated
  ``token_realms`` entries with THAT entry's own resolved credentials;
  Registry credentials never enter it;
- the strict OCI Manifest/Index media-type allowlist is applied to every
  target-resolution response;
- the cosign legacy fallback stays disabled for generic v2 bindings (the
  approved Distribution 1.1 referrers-tag fallback is the only generic-v2
  fallback);
- the descriptor/target/implementation are registered into a fresh frozen
  :class:`~crl.adapters.registry.AdapterRegistry` whose expected Origin is
  pinned to the configured registry Origin.
"""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlsplit

from ..config_v2 import (
    AdapterV2,
    LimitsV2,
    TargetV2,
    ValidatedConfigDocument,
)
from ..config_v2_assembly import SecretResolver, build_v2_descriptor
from ..oci_client import OciEvidenceClient
from ..oci_transport import OciTransport
from .capabilities import AdapterDescriptor
from .contracts import ApplicationRef, AdapterContractError
from .oci_distribution import BuiltinOciDistributionAdapter
from .oci_realm_contract import TokenRealmEntry
from .registry import AdapterRegistry, BoundTarget

# Fixed bounds derived from the validated v2 limits (server configuration —
# not caller-controlled).  The aggregate evidence-byte budget per artifact
# is four times the per-object response bound, capped at 256 MiB.
_MAX_TOTAL_BLOB_FACTOR = 4
_MAX_TOTAL_BLOB_CAP = 256 * 1024 * 1024
_MAX_EVIDENCE_PER_ARTIFACT = 50


class OciV2AssemblyError(ValueError):
    """A fail-closed generic-OCI assembly failure (stable message)."""


@dataclass(slots=True, frozen=True)
class GenericOciAdapterBinding:
    """One frozen adapter binding: descriptor + implementation + registry."""

    descriptor: AdapterDescriptor
    adapter: BuiltinOciDistributionAdapter
    registry: AdapterRegistry
    repository_uri: str
    target_key: str


def _registry_authority(registry_origin: str) -> str:
    parsed = urlsplit(registry_origin)
    authority = parsed.hostname or ""
    if ":" in authority:
        authority = f"[{authority}]"
    if parsed.port is not None:
        authority += f":{parsed.port}"
    return authority


def _resolve_secret(
    resolver: SecretResolver, selector: str | None, what: str,
) -> str | None:
    if selector is None:
        return None
    value = resolver.resolve(selector)
    if not isinstance(value, str) or not value:
        raise OciV2AssemblyError(
            f"required {what} secret is missing or empty")
    return value


def build_token_realm_entries(
    adapter_v2: AdapterV2,
    resolver: SecretResolver,
) -> tuple[TokenRealmEntry, ...]:
    """Resolve the exact token-realm table for one adapter binding.

    Each configured entry's own credential (``none`` = explicitly anonymous,
    or that entry's independent ``basic_env`` selectors) is resolved here.
    Registry credentials are never reused; missing enabled-entry secrets
    fail closed before any network work.
    """
    entries: list[TokenRealmEntry] = []
    for index, realm in enumerate(adapter_v2.token_realms):
        username: str | None = None
        password: str | None = None
        if realm.credential.type == "basic_env":
            username = _resolve_secret(
                resolver, realm.credential.username_env,
                f"token realm #{index} username",
            )
            password = _resolve_secret(
                resolver, realm.credential.password_env,
                f"token realm #{index} password",
            )
        elif realm.credential.type != "none":
            raise OciV2AssemblyError(
                "token realm credential type is invalid")
        entries.append(TokenRealmEntry(
            realm_url=realm.realm_url,
            service=realm.service,
            username=username,
            password=password,
        ))
    return tuple(entries)


def build_registry_transport(
    adapter_v2: AdapterV2, repository: str, limits: LimitsV2, resolver: SecretResolver,
) -> OciTransport:
    registry_credential = adapter_v2.registry_credential
    assert registry_credential is not None  # config validator guarantees this
    username: str | None = None
    password: str | None = None
    bearer: str | None = None
    if registry_credential.type == "basic_env":
        username = _resolve_secret(
            resolver, registry_credential.username_env,
            "registry username")
        password = _resolve_secret(
            resolver, registry_credential.password_env,
            "registry password")
    elif registry_credential.type == "bearer_env":
        bearer = _resolve_secret(
            resolver, registry_credential.token_env,
            "registry bearer token")
    # type == "none": deliberately no credential material at all.

    realm_entries = build_token_realm_entries(adapter_v2, resolver)

    max_object_bytes = limits.max_response_bytes
    return OciTransport(
        registry_base_url=adapter_v2.registry_origin or "",
        registry_origin=adapter_v2.registry_origin or "",
        repository=repository,
        timeout_seconds=limits.request_timeout_seconds,
        max_manifest_bytes=max_object_bytes,
        max_blob_bytes=max_object_bytes,
        username=username,
        password=password,
        bearer_token=bearer,
        token_realm_entries=realm_entries,
    )


def build_generic_oci_binding(
    doc: ValidatedConfigDocument,
    adapter_v2: AdapterV2,
    target_v2: TargetV2,
    resolver: SecretResolver,
    *,
    allow_referrers_tag_fallback: bool = True,
) -> GenericOciAdapterBinding:
    """Assemble the frozen generic-OCI binding for one v2 target."""
    if doc.adapter_by_id.get(adapter_v2.id) is not adapter_v2:
        raise OciV2AssemblyError(
            "adapter binding does not belong to the validated document")
    if doc.target_by_key.get(target_v2.key) is not target_v2:
        raise OciV2AssemblyError(
            "target binding does not belong to the validated document")
    if target_v2.kind != "oci_repository" or target_v2.oci_locator is None:
        raise OciV2AssemblyError(
            "generic OCI bindings require an oci_repository target")
    if adapter_v2.kind != "oci":
        raise OciV2AssemblyError(
            "generic OCI bindings require builtin.oci-distribution.v1")

    limits: LimitsV2 = doc.limits
    max_object_bytes = limits.max_response_bytes
    total_blob_bytes = min(
        max_object_bytes * _MAX_TOTAL_BLOB_FACTOR, _MAX_TOTAL_BLOB_CAP)

    repository = target_v2.oci_locator.repository
    transport = build_registry_transport(adapter_v2, repository, limits, resolver)
    client = OciEvidenceClient(
        transport=transport,
        max_referrers_pages=limits.max_pages,
        max_referrers_per_page=limits.page_size,
        max_manifest_bytes=max_object_bytes,
        max_blob_bytes=max_object_bytes,
        max_total_blob_bytes=total_blob_bytes,
        max_evidence_count=_MAX_EVIDENCE_PER_ARTIFACT,
        # The cosign legacy fallback is legacy-v1 compatibility only and is
        # NEVER silently enabled for generic v2 targets (P2 design §12.2).
        allow_legacy_fallback=False,
        max_attempts=limits.max_attempts,
        retry_base_seconds=1,
        retry_max_seconds=min(limits.max_attempts * 2, 30),
    )
    client._allow_referrers_tag_fallback = bool(allow_referrers_tag_fallback)

    descriptor = build_v2_descriptor(adapter_v2)
    repository_uri = f"oci://{_registry_authority(adapter_v2.registry_origin or '')}/{repository}"
    adapter = BuiltinOciDistributionAdapter(
        descriptor=descriptor,
        client=client,
        repository_uri=repository_uri,
    )

    registry = AdapterRegistry()
    registry.register_adapter(
        descriptor, adapter, expected_origin=adapter_v2.registry_origin)
    registry.register_target(BoundTarget(
        target_key=target_v2.key,
        adapter_id=target_v2.adapter,
        application=ApplicationRef(
            slug=target_v2.application,
            display_name=target_v2.application,
        ),
        opaque_locator=repository,
    ))
    return GenericOciAdapterBinding(
        descriptor=descriptor,
        adapter=adapter,
        registry=registry.freeze(),
        repository_uri=repository_uri,
        target_key=target_v2.key,
    )


def require_authorized_route(
    binding: GenericOciAdapterBinding,
    subject_adapter_id: str,
    subject_repository_uri: str,
) -> BuiltinOciDistributionAdapter:
    """Prove a subject routes through THIS registered OCI binding.

    Fails closed unless the subject's ``adapter_id`` resolves in the frozen
    registry to the bound ``builtin.oci-distribution.v1`` implementation AND
    the subject's repository URI equals the binding's repository URI.  This
    is the routing check for single-source OCI discovery.
    """
    if subject_adapter_id != binding.descriptor.adapter_id:
        raise AdapterContractError(
            "subject adapter_id does not route through the registered "
            "generic OCI binding")
    try:
        resolved = binding.registry.implementation_for(binding.target_key)
    except Exception as exc:  # pragma: no cover - defensive
        raise AdapterContractError(
            "no bound implementation for the OCI route") from exc
    if resolved is not binding.adapter:
        raise AdapterContractError(
            "registered implementation mismatch for the OCI route")
    if binding.descriptor.implementation != "builtin.oci-distribution.v1":
        raise AdapterContractError(
            "the registered route is not builtin.oci-distribution.v1")
    if subject_repository_uri != binding.repository_uri:
        raise AdapterContractError(
            "subject repository URI does not match the binding")
    return binding.adapter
