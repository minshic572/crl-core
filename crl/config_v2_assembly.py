"""Configuration v2 — two-stage role assembly (P2-B, P2 design §5.5/§4.3).

Loads a :class:`~crl.config_v2.ValidatedConfigDocument`, then
``assemble_for_role(role, SecretResolver)``:

1. Parses and validates all non-secret structure (done by
   :mod:`crl.config_v2`);
2. Resolves **only** the selectors required by the given role and the
   bindings enabled for that role, constructing an immutable
   :class:`RoleAssembly` of frozen descriptors, targets, plans and the
   role-scoped secret material.

The role is selected by the fixed process entry point/API — never by config
or caller-controlled HTTP input.  This module does NOT construct or call any
GitHub, generic OCI, Harbor or Gitea network client; it produces descriptors,
targets and plans only.  Missing required enabled-role secrets fail before
any network construction, project-module side effect, filesystem/object write
or SQLite access.

Roles (P2 §5.5):

- ``web``: resolves no Provider/Registry/realm/Verifier/Signer/tool secret.
- ``collector``: resolves only read credentials for enabled source/CI/registry
  metadata bindings and their exact realm selectors.
- ``discovery``: resolves only enabled Evidence-source Registry/realm
  credentials (the single generic OCI evidence source).  The ``verifier``
  call-token projection is future-only and never enabled in v2.
- ``worker``: only explicitly configured Operation-scoped selectors (P2-B does
  not change Worker behavior, so it resolves none in v2).
- ``migration-report``: resolves zero runtime secrets.
- ``operator``: resolves only read-only registry/realm selectors of the
  oci/harbor adapters the operator may serve (P2-I scope assistant).  Web
  Admin/session, Worker, Signer, Verifier and Dispatch selectors are never
  visible to this role.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol
from urllib.parse import urlsplit

from .adapters.capabilities import (
    AdapterContractError,
    AdapterDescriptor,
    exact_origin,
)
from .adapters.contracts import (
    ApplicationRef,
    AuthorizedArtifactSubject,
    EvidenceDiscoveryPlan,
    EvidenceSourceBinding,
    EvidenceVerificationBinding,
    compute_binding_fingerprint,
    compute_plan_fingerprint,
)
from .adapters.oci_realm_contract import TokenRealmEntry
from .adapters.registry import BoundTarget
from .adapters.v2_capability_matrix import (
    v2_capabilities,
    v2_kinds,
)
from .config_v2 import (
    AdapterV2,
    ConfigV2Error,
    TargetV2,
    ValidatedConfigDocument,
)

ROLE_WEB = "web"
ROLE_COLLECTOR = "collector"
ROLE_DISCOVERY = "discovery"
ROLE_WORKER = "worker"
ROLE_MIGRATION_REPORT = "migration-report"
ROLE_OPERATOR = "operator"

ROLES = frozenset({
    ROLE_WEB,
    ROLE_COLLECTOR,
    ROLE_DISCOVERY,
    ROLE_WORKER,
    ROLE_MIGRATION_REPORT,
    ROLE_OPERATOR,
})

# Selector names only — never values.
MAX_RESOLVED_SELECTORS = 256


class SecretResolver(Protocol):
    """Resolves a secret value by its selector name (bounded mapping or
    injected resolver).  Returns ``None`` when the secret is absent."""

    def resolve(self, selector: str) -> str | None: ...


class DictSecretResolver:
    """A bounded mapping-backed :class:`SecretResolver` for tests and local
    process entry points.  Stores only the selectors actually populated."""

    def __init__(self, values: dict[str, str] | None = None):
        self._values: dict[str, str] = {}
        if values:
            if len(values) > MAX_RESOLVED_SELECTORS:
                raise ConfigV2Error("secret resolver exceeds selector limit")
            for key, value in values.items():
                if not isinstance(key, str) or not isinstance(value, str):
                    raise ConfigV2Error("secret resolver values must be strings")
                self._values[key] = value

    def resolve(self, selector: str) -> str | None:
        if not isinstance(selector, str):
            raise ConfigV2Error("secret selector must be a string")
        return self._values.get(selector)


@dataclass(slots=True, frozen=True)
class SecretMaterial:
    """Role-scoped, bounded secret material.

    Holds only selector names that were resolved for the role.  This object is
    never serialized into reports or the config document; its values exist only
    in the process-local assembly.
    """

    selectors: tuple[str, ...] = ()

    def __repr__(self) -> str:
        return f"SecretMaterial(selectors={self.selectors})"


@dataclass(slots=True, frozen=True)
class RoleAssembly:
    """Immutable per-role assembly of descriptors, targets, plans and the
    role-scoped secret material."""

    role: str
    descriptors: tuple[AdapterDescriptor, ...]
    targets: tuple[BoundTarget, ...]
    plans: tuple[EvidenceDiscoveryPlan, ...]
    secrets: SecretMaterial

    def __repr__(self) -> str:
        return (
            f"RoleAssembly(role={self.role}, descriptors={len(self.descriptors)}, "
            f"targets={len(self.targets)}, plans={len(self.plans)})"
        )


@dataclass(slots=True, frozen=True)
class OperatorScopedAuth:
    """Action-local, adapter-scoped authentication material.

    Network code receives values, never a resolver, runtime, or selector
    name.  The frozen projection is deliberately not a resolver interface.
    """

    adapter_id: str
    username: str | None = None
    password: str | None = None
    bearer_token: str | None = None
    token_realm_entries: tuple[TokenRealmEntry, ...] = ()

    def __repr__(self) -> str:
        return (
            f"OperatorScopedAuth(adapter_id={self.adapter_id!r}, "
            f"credential={'basic' if self.username is not None else 'bearer' if self.bearer_token is not None else 'none'}, "
            f"realms={len(self.token_realm_entries)})"
        )


# ---------------------------------------------------------------------------
# Descriptor builders (P2 §4.3)
# ---------------------------------------------------------------------------


def build_v2_descriptor(adapter: AdapterV2) -> AdapterDescriptor:
    """Build the frozen AdapterDescriptor for one v2 adapter binding.

    Kinds and capabilities come exclusively from the unique v2 capability
    matrix (:mod:`crl.adapters.v2_capability_matrix`) — no factory-local
    advertisement set exists.  Does not construct or bind any network
    implementation — descriptor only.
    """
    implementation = adapter.implementation
    if adapter.kind in ("github", "gitea"):
        origin = exact_origin(adapter.api_origin or "")
    elif adapter.kind in ("oci", "harbor"):
        origin = exact_origin(adapter.registry_origin or "")
    else:
        raise ConfigV2Error("config_v2 adapter kind is unsupported")
    return AdapterDescriptor(
        adapter_id=adapter.id,
        implementation=implementation,
        kinds=v2_kinds(implementation),
        capabilities=v2_capabilities(implementation),
        origin=origin,
    )


def _registry_authority(registry_origin: str) -> str:
    parsed = urlsplit(registry_origin)
    authority = parsed.hostname or ""
    if ":" in authority:
        authority = f"[{authority}]"
    if parsed.port is not None:
        authority += f":{parsed.port}"
    return authority


def require_target_applications(conn: Any, doc: Any) -> None:
    """Fail closed when a target names an application not present at runtime.

    Configuration never creates application rows.  ``default`` is the system
    identity and is always acceptable; every other target application must
    already exist.  Raises :class:`ConfigV2Error` with a stable, non-secret
    message instead of implicitly creating an application.
    """
    from .application_identity import DEFAULT_APPLICATION

    for target in doc.targets:
        application = target.application
        if application == DEFAULT_APPLICATION:
            continue
        row = conn.execute(
            "SELECT 1 FROM applications WHERE slug = ?", (application,),
        ).fetchone()
        if row is None:
            raise ConfigV2Error(
                "config_v2.targets[].application is not managed")


def build_v2_target(adapter: AdapterV2, target: TargetV2) -> BoundTarget:
    """Build the immutable BoundTarget for one v2 target."""
    if target.kind == "source_repository":
        locator = target.source_locator
        opaque = f"{locator.owner}/{locator.repository}"
    else:
        locator = target.oci_locator
        opaque = locator.repository
    return BoundTarget(
        target_key=target.key,
        adapter_id=target.adapter,
        application=ApplicationRef(
            slug=target.application, display_name=target.application,
        ),
        opaque_locator=opaque,
    )


def _build_subject(
    adapter: AdapterV2,
    target: TargetV2,
    digest: str,
    digest_hex: str,
) -> AuthorizedArtifactSubject:
    authority = _registry_authority(adapter.registry_origin)
    repository_path = target.oci_locator.repository
    repository_uri = f"oci://{authority}/{repository_path}"
    target_key = f"oci:{authority}/{repository_path}@sha256:{digest_hex}"
    # Deterministic, secret-free Artifact identity derived from the canonical
    # Repository URI PLUS the full digest — never digest-only, so the same
    # digest in two repositories yields distinct Artifact identities.
    artifact_id = _artifact_id(repository_uri, digest_hex)
    scope_fingerprint = _scope_fingerprint(
        repository_uri, digest_hex, target.application, target.adapter,
    )
    return AuthorizedArtifactSubject(
        target_key=target_key,
        artifact_id=artifact_id,
        repository_uri=repository_uri,
        digest_algorithm="sha256",
        digest_hex=digest_hex,
        application_id=target.application,
        adapter_id=target.adapter,
        scope_fingerprint=scope_fingerprint,
    )


def _artifact_id(repository_uri: str, digest_hex: str) -> str:
    """SHA-256 over the canonical Repository URI + full digest."""
    import hashlib
    return hashlib.sha256(
        f"{repository_uri}@sha256:{digest_hex}".encode("utf-8")
    ).hexdigest()


def _scope_fingerprint(
    repository_uri: str,
    digest_hex: str,
    application: str,
    adapter_id: str,
) -> str:
    import hashlib
    facts = "|".join((repository_uri, digest_hex, application, adapter_id))
    return hashlib.sha256(facts.encode("utf-8")).hexdigest()


def build_v2_plans(
    adapter_by_id: dict[str, AdapterV2],
    policy_by_id: dict,
    target: TargetV2,
) -> tuple[EvidenceDiscoveryPlan, ...]:
    """Build discovery plans for one v2 target.

    In P2-B, plans are built for explicit full digests in the OCI target
    locator (Tag resolution is a P2-C network path and never becomes Artifact
    identity here).  A source-repository-only target produces no discovery
    plan, and an OCI target with NO enabled evidence source produces no plan
    — the ``EvidenceDiscoveryPlan.sources`` non-empty invariant is never
    violated and no empty plan is manufactured (P2-E).  A
    ``follow_repository_tags=true`` target has empty tags/digests (mixed
    selectors are rejected by the validator) and therefore also yields no
    plan here: it never manufactures an empty plan, leaving subject
    resolution to the facts layer's current tag-bindings follow branch.
    """
    if target.kind != "oci_repository" or not target.oci_locator.digests \
            or target.oci_locator.follow_repository_tags:
        return ()
    if not target.evidence_sources:
        return ()
    adapter = adapter_by_id[target.adapter]
    plans: list[EvidenceDiscoveryPlan] = []
    for digest in target.oci_locator.digests:
        digest_hex = digest[7:]
        subject = _build_subject(adapter, target, digest, digest_hex)
        sources = _build_sources(
            target, subject, adapter_by_id,
        )
        bindings = _build_verification_bindings(
            target, sources, policy_by_id,
        )
        plan_fingerprint = compute_plan_fingerprint(subject, sources, bindings)
        plans.append(EvidenceDiscoveryPlan(
            subject=subject,
            sources=sources,
            verification_bindings=bindings,
            plan_fingerprint=plan_fingerprint,
        ))
    return tuple(plans)


def _build_sources(
    target: TargetV2,
    subject: AuthorizedArtifactSubject,
    adapter_by_id: dict[str, AdapterV2],
) -> tuple[EvidenceSourceBinding, ...]:
    sources: list[EvidenceSourceBinding] = []
    for src in target.evidence_sources:
        if src.source_target is None:
            fingerprint = compute_binding_fingerprint(
                src.adapter, None,
                repository_uri=subject.repository_uri,
                subject_digest_hex=subject.digest_hex,
            )
            sources.append(EvidenceSourceBinding(
                adapter_id=src.adapter,
                source_target_key=None,
                binding_fingerprint=fingerprint,
                repository_uri=subject.repository_uri,
                subject_digest_hex=subject.digest_hex,
            ))
        else:
            fingerprint = compute_binding_fingerprint(
                src.adapter, src.source_target,
            )
            sources.append(EvidenceSourceBinding(
                adapter_id=src.adapter,
                source_target_key=src.source_target,
                binding_fingerprint=fingerprint,
            ))
    return tuple(sources)


def _build_verification_bindings(
    target: TargetV2,
    sources: tuple[EvidenceSourceBinding, ...],
    policy_by_id: dict,
) -> tuple[EvidenceVerificationBinding, ...]:
    source_fp_by_identity: dict[tuple[str, str | None], str] = {}
    for source in sources:
        source_fp_by_identity[
            (source.adapter_id, source.source_target_key)
        ] = source.binding_fingerprint
    bindings: list[EvidenceVerificationBinding] = []
    for vb in target.verification_bindings:
        identity = (vb.source.adapter, vb.source.source_target)
        source_fp = source_fp_by_identity[identity]
        policy = policy_by_id[vb.policy]
        bindings.append(EvidenceVerificationBinding(
            source_binding_fingerprint=source_fp,
            policy_id=policy.id,
            expected_policy_digest=policy.canonical_digest,
            expected_trusted_root_digest=policy.trusted_root_digest,
        ))
    return tuple(bindings)


# ---------------------------------------------------------------------------
# Role-scoped secret projection
# ---------------------------------------------------------------------------


def _adapter_enabled_for_role(
    doc: ValidatedConfigDocument,
    adapter_id: str,
    role: str,
) -> bool:
    """Whether an adapter's credentials are resolved for the given role.

    - collector: only adapters actually used by a configured target (a
      ``source_repository`` target on a github/gitea adapter or an
      ``oci_repository`` target on an oci/harbor adapter).  An unused,
      merely-configured Adapter is NOT enabled, so it neither receives nor
      requires a credential.
    - discovery: only adapters referenced as an evidence source on any target.
    - operator: only oci/harbor-kind adapters actually used by a configured
      target (the scope assistant never serves Source/CI adapters).
    - web / worker / migration-report: none.
    """
    if role == ROLE_COLLECTOR:
        for target in doc.targets:
            if target.adapter == adapter_id:
                return True
        return False
    if role == ROLE_DISCOVERY:
        for target in doc.targets:
            for src in target.evidence_sources:
                if src.adapter == adapter_id:
                    return True
        return False
    if role == ROLE_OPERATOR:
        adapter = doc.adapter_by_id.get(adapter_id)
        if adapter is None or adapter.kind not in ("oci", "harbor"):
            return False
        for target in doc.targets:
            if target.adapter == adapter_id:
                return True
        return False
    return False


def _required_selectors_for_role(
    doc: ValidatedConfigDocument,
    role: str,
) -> set[str]:
    """The selector names a role must resolve.

    Empty for web/worker/report.  The operator role resolves only the
    read-only registry/realm selectors of its enabled oci/harbor adapters —
    never Web Admin/session, Worker, Signer, Verifier, or Dispatch
    selectors (those live outside adapter registry/realm bindings).
    """
    required: set[str] = set()
    if role == ROLE_DISCOVERY:
        # Frozen Verifier call-token selector projection (P2 §5.5): the
        # discovery role resolves the Verifier call token selector when one is
        # configured.  Values never leak into repr/serialization.
        if doc.verifier_token_env is not None:
            required.add(doc.verifier_token_env)
    if role == ROLE_OPERATOR:
        for adapter in doc.adapters:
            if not _adapter_enabled_for_role(doc, adapter.id, role):
                continue
            cred = adapter.registry_credential
            if cred is not None and cred.type != "none":
                required.update(cred.env_selectors)
            for realm in adapter.token_realms:
                if realm.credential.type != "none":
                    required.update(realm.credential.env_selectors)
        return required
    if role not in (ROLE_COLLECTOR, ROLE_DISCOVERY):
        return required
    for adapter in doc.adapters:
        if not _adapter_enabled_for_role(doc, adapter.id, role):
            continue
        for cred in (adapter.credential, adapter.registry_credential):
            if cred is not None and cred.type != "none":
                required.update(cred.env_selectors)
        for realm in adapter.token_realms:
            if realm.credential.type != "none":
                required.update(realm.credential.env_selectors)
    return required


def assemble_for_role(
    doc: ValidatedConfigDocument,
    role: str,
    resolver: SecretResolver,
) -> RoleAssembly:
    """Two-stage role assembly.

    Assumes *doc* is already fully validated and canonicalised (all non-secret
    structure).  Resolves only the selectors required by *role* and the enabled
    bindings, failing closed on any missing required selector.  Returns frozen
    descriptors, targets, plans and the role-scoped secret material.
    """
    if role not in ROLES:
        raise ConfigV2Error("config_v2_role_unknown")
    if not isinstance(doc, ValidatedConfigDocument):
        raise ConfigV2Error("assemble_for_role requires a ValidatedConfigDocument")

    # Resolve required selectors first — missing enabled-role secrets fail
    # before any descriptor/target/plan construction (no side effects yet).
    required = _required_selectors_for_role(doc, role)
    resolved: list[str] = []
    for selector in sorted(required):
        value = resolver.resolve(selector)
        if value is None:
            raise ConfigV2Error(
                f"config_v2_role_secret_missing: role '{role}' requires "
                f"selector '{selector}'"
            )
        resolved.append(selector)

    descriptors: list[AdapterDescriptor] = [
        build_v2_descriptor(a) for a in doc.adapters
    ]
    adapter_by_id = {a.id: a for a in doc.adapters}
    targets: list[BoundTarget] = [
        build_v2_target(adapter_by_id[t.adapter], t) for t in doc.targets
    ]
    plans: list[EvidenceDiscoveryPlan] = []
    policy_by_id = {p.id: p for p in doc.policies}
    for target in doc.targets:
        plans.extend(build_v2_plans(adapter_by_id, policy_by_id, target))

    return RoleAssembly(
        role=role,
        descriptors=tuple(descriptors),
        targets=tuple(targets),
        plans=tuple(plans),
        secrets=SecretMaterial(selectors=tuple(resolved)),
    )


def assemble_operator_metadata(doc: ValidatedConfigDocument) -> RoleAssembly:
    """Build the non-secret startup projection for the operator UI."""
    descriptors = tuple(build_v2_descriptor(a) for a in doc.adapters)
    adapter_by_id = {a.id: a for a in doc.adapters}
    targets = tuple(
        build_v2_target(adapter_by_id[t.adapter], t) for t in doc.targets)
    plans: list[EvidenceDiscoveryPlan] = []
    policy_by_id = {p.id: p for p in doc.policies}
    for target in doc.targets:
        plans.extend(build_v2_plans(adapter_by_id, policy_by_id, target))
    return RoleAssembly(
        role=ROLE_OPERATOR,
        descriptors=descriptors,
        targets=targets,
        plans=tuple(plans),
        secrets=SecretMaterial(),
    )


def _operator_secret(
    resolver: SecretResolver, selector: str | None, what: str,
) -> str | None:
    if selector is None:
        return None
    # The selector remains configuration-only.  Reject role-owned names at
    # the operator boundary before a value can become an Authorization header.
    upper = selector.upper()
    if any(marker in upper for marker in (
            "WORKER", "SIGNER", "VERIFIER", "DISPATCH", "ADMIN", "SESSION")):
        raise ConfigV2Error(f"operator selector policy rejected {what}")
    value = resolver.resolve(selector)
    if not isinstance(value, str) or not value:
        raise ConfigV2Error(f"operator secret missing for {what}")
    return value


def assemble_operator_adapter(
    doc: ValidatedConfigDocument, adapter_id: str, resolver: SecretResolver,
) -> OperatorScopedAuth:
    """Resolve only the selected adapter's Registry/Realm read credentials."""
    adapter = doc.adapter_by_id.get(adapter_id)
    if adapter is None or adapter.kind not in ("oci", "harbor"):
        raise ConfigV2Error("operator_unknown_adapter")
    credential = adapter.registry_credential
    username: str | None = None
    password: str | None = None
    bearer: str | None = None
    if credential is not None and credential.type == "basic_env":
        username = _operator_secret(resolver, credential.username_env, "registry username")
        password = _operator_secret(resolver, credential.password_env, "registry password")
    elif credential is not None and credential.type == "bearer_env":
        bearer = _operator_secret(resolver, credential.token_env, "registry bearer")
    elif credential is not None and credential.type != "none":
        raise ConfigV2Error("operator registry credential type invalid")
    realms: list[TokenRealmEntry] = []
    for index, realm in enumerate(adapter.token_realms):
        realm_user: str | None = None
        realm_password: str | None = None
        if realm.credential.type == "basic_env":
            realm_user = _operator_secret(
                resolver, realm.credential.username_env,
                f"token realm {index} username")
            realm_password = _operator_secret(
                resolver, realm.credential.password_env,
                f"token realm {index} password")
        elif realm.credential.type != "none":
            raise ConfigV2Error("operator token realm credential type invalid")
        realms.append(TokenRealmEntry(
            realm_url=realm.realm_url, service=realm.service,
            username=realm_user, password=realm_password))
    return OperatorScopedAuth(
        adapter_id=adapter_id, username=username, password=password,
        bearer_token=bearer, token_realm_entries=tuple(realms))
