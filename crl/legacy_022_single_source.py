"""Migration 022 single-source compatibility persistence — P2-C.

The ONLY P2-C production Evidence persistence bridge.  It accepts exactly
one generic-OCI plan/subject and delegates to the existing subject-only
:class:`~crl.evidence_discovery.EvidenceDiscoveryEngine` plus the existing
Migration 022 run/checkpoint/referrer importer semantics.  This is
**compatibility persistence, never generic multi-source persistence**: one
artifact-routed ``builtin.oci-distribution.v1`` binding per run, no
binding-fingerprint state, no GitHub state and no new locator kinds are
written anywhere.

Fail-closed proofs performed BEFORE any network or write:

- the plan carries exactly ONE source; zero or two-or-more sources fail;
- that one source is the artifact route (``source_target_key is None``);
- the subject's adapter route resolves through a registered
  ``builtin.oci-distribution.v1`` binding whose repository URI equals the
  subject's — no GitHub/non-OCI/Harbor-extension source can arrive here;
- the plan contains NO verification binding (P2-E policy bindings fail the
  run closed instead of being persisted through the 022 bridge).

This module is an assembly/orchestration seam: it imports the existing
importer/engine surface and the generic-OCI factory, never Harbor clients,
``crl.project_scope`` or any GitHub module.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlsplit

from .adapters.capabilities import Capability
from .adapters.contracts import (
    AdapterContractError,
    AdapterResult,
    AdapterStatus,
    ApplicationRef,
    AuthorizedArtifactSubject,
    CollectionStats,
    DataQualityCandidate,
    DiscoveredObjectBatch,
    DiscoveredObjectDescriptor,
    EvidenceDiscoveryPlan,
    RegistryImportBatch,
    SnapshotAuthority,
)
from .adapters.oci_v2_factory import (
    GenericOciAdapterBinding,
    build_generic_oci_binding,
    require_authorized_route,
)
from .config_v2 import ValidatedConfigDocument
from .config_v2_assembly import SecretResolver
from .database import open_connection
from .configured_oci_targets import (
    ConfiguredOciEvidenceTargetSource,
    GenericOciTargetFacts,
)
from .evidence_discovery import EvidenceDiscoveryEngine
from .imports import begin_sync_run, fail_sync_run
from .models import Artifact, ArtifactTag
from .normalized_imports import import_registry_batch
from .object_store import ObjectStore
from .oci_manifest_resolution import (
    OciManifestResolutionError,
    expand_index_children,
    normalize_media_type,
)
from .shared import stable_id, utcnow
from .sync_state import make_run_id

# Stable fail-closed codes (value-free).
ERR_PLAN_TYPE = "plan_type_invalid"
ERR_PLAN_NOT_SINGLE_SOURCE = "plan_not_single_source"
ERR_PLAN_SOURCE_TARGETED = "plan_source_targeted"
ERR_PLAN_ROUTE_MISMATCH = "plan_route_mismatch"
ERR_PLAN_HAS_VERIFICATION_BINDING = "plan_verification_binding_unsupported"

# Compatibility persistence label added to every bridge result so reports
# can never present this path as generic multi-source persistence.
PERSISTENCE_LABEL = "legacy-022-single-source-compatibility"

# Follow-repository import fail-closed codes (value-free).  A follow target is
# imported ONLY from a complete ``tags/list`` enumeration; any non-complete
# enumeration (over-limit, unfinished paging, provider/transport error,
# truncated entries or a tag that does not resolve) imports nothing.
ERR_FOLLOW_ENUMERATION_UNAVAILABLE = "follow_enumeration_unavailable"
ERR_FOLLOW_ENUMERATION_INCOMPLETE = "follow_tag_enumeration_incomplete"


class Legacy022PersistenceError(ValueError):
    """A fail-closed Migration 022 compatibility bridge rejection.

    ``args[0]`` is always a short stable code (never a sentence, response
    fragment or credential material); an optional safe message may follow.
    """

    def __init__(self, code: str, message: str | None = None):
        self.code = code
        super().__init__(code, *(message,) if message else [])


class _ReferrersFallbackDiscoverAdapter:
    """AttestationSourceAdapter view adding the standard 1.1 fallback.

    Wraps the real generic-OCI adapter for the subject-only engine: primary
    Referrers first; ONLY on an exact endpoint-not-available judgement — and
    only when enabled on the binding — the Distribution 1.1 referrers-tag
    fallback supplies descriptors with the persistable discovery method
    ``oci_referrers`` (the 022 CHECK vocabulary).  Auth/network/parse
    failures propagate as failures, never as authoritative empties.  The
    cosign legacy fallback stays permanently unavailable for v2 bindings.
    """

    def __init__(self, inner):
        self.descriptor = inner.descriptor
        self._inner = inner

    def discover(
        self, subject: AuthorizedArtifactSubject,
    ) -> AdapterResult[DiscoveredObjectBatch]:
        primary = self._inner.discover(subject)
        if primary.status is not AdapterStatus.CAPABILITY_MISSING:
            return primary
        fallback = self._inner.discover_referrers_tag_fallback(subject)
        if fallback.status is not AdapterStatus.SUCCEEDED:
            # A hard fallback failure propagates; a disabled fallback keeps
            # the original capability-missing outcome.
            if fallback.status is AdapterStatus.CAPABILITY_MISSING:
                return primary
            return fallback
        value = fallback.value
        return AdapterResult.success(DiscoveredObjectBatch(
            subject=subject,
            referrers_capability=(
                "supported" if value.descriptors else "missing"),
            legacy_fallback_state="not_attempted",
            descriptors=value.descriptors,
            quality_problems=value.quality_problems,
            pages_fetched=1,
            records_seen=len(value.descriptors),
        ))

    def discover_legacy_fallback(self, subject):
        # Cosign legacy tags are a separately marked legacy-v1 capability
        # and must not be silently enabled for generic v2 targets.
        return AdapterResult.capability_missing(
            Capability.OCI_REFERRERS_FALLBACK,
            "capability_not_supported",
            "cosign legacy fallback is disabled for generic OCI bindings",
        )

    def fetch_object(self, subject, descriptor):
        return self._inner.fetch_object(subject, descriptor)


@dataclass(slots=True)
class V022CompatibilityEngineSettings:
    """The exact attribute surface :class:`EvidenceDiscoveryEngine` reads.

    Values are derived once from the validated server-side assembly; nothing
    is caller-controlled at runtime.  Vendor verification is disabled (no
    trusted vendors), Link-A extraction has no Gitea origin, and the cosign
    legacy fallback stays disabled for generic OCI bindings.
    """

    db_path: str
    evidence_lock_path: str
    harbor_origin: str
    verifier_url: str = ""
    gitea_origin: str = ""
    trusted_vendors: tuple = ()
    evidence_allow_cosign_legacy_fallback: bool = False
    evidence_max_evidence_per_artifact: int = 50
    evidence_max_total_blob_bytes_per_artifact: int = 64 * 1024 * 1024
    evidence_max_blob_bytes: int = 16 * 1024 * 1024
    evidence_crl_signer_identities: frozenset = frozenset()
    evidence_vendor_registry_authority: str = ""


def _origin_of(repository_uri: str) -> str:
    parsed = urlsplit(repository_uri)
    if parsed.scheme != "oci" or not parsed.hostname:
        raise AdapterContractError(
            "subject repository URI must be a canonical oci:// URI")
    origin = f"{parsed.scheme}://{parsed.hostname}"
    if parsed.port is not None:
        origin += f":{parsed.port}"
    return origin


class Legacy022SingleSourcePersistenceAdapter:
    """Run ONE generic-OCI plan through the existing 022 persistence."""

    def __init__(
        self,
        *,
        settings: V022CompatibilityEngineSettings,
        object_store: ObjectStore,
        target_source: ConfiguredOciEvidenceTargetSource,
        bindings_by_adapter_id: dict[str, GenericOciAdapterBinding],
        verifier_client: Any | None = None,
        source_origins: tuple[str, ...] | None = None,
    ):
        if not isinstance(target_source, ConfiguredOciEvidenceTargetSource):
            raise Legacy022PersistenceError(
                "bridge_target_source_type")
        if not bindings_by_adapter_id:
            raise Legacy022PersistenceError(
                "bridge_binding_registry_empty")
        self._settings = settings
        self._store = object_store
        self._target_source = target_source
        self._bindings = dict(bindings_by_adapter_id)
        self._verifier_client = verifier_client
        self._source_origins = source_origins

    # -- fail-closed plan proof ---------------------------------------------

    def _prove_single_generic_oci_plan(
        self,
        plan: EvidenceDiscoveryPlan,
    ) -> _ReferrersFallbackDiscoverAdapter:
        """Prove the plan is exactly one artifact-routed generic-OCI source.

        Zero, two-or-more, targeted, non-OCI or verification-bound plans all
        fail here — before any network request or database write.
        """
        if not isinstance(plan, EvidenceDiscoveryPlan):
            raise Legacy022PersistenceError(
                ERR_PLAN_TYPE, "the 022 bridge requires an "
                "EvidenceDiscoveryPlan")
        sources = plan.sources
        if len(sources) != 1:
            raise Legacy022PersistenceError(ERR_PLAN_NOT_SINGLE_SOURCE)
        source = sources[0]
        if source.source_target_key is not None:
            raise Legacy022PersistenceError(ERR_PLAN_SOURCE_TARGETED)
        if plan.verification_bindings:
            raise Legacy022PersistenceError(ERR_PLAN_HAS_VERIFICATION_BINDING)
        subject = plan.subject
        if source.adapter_id != subject.adapter_id:
            raise Legacy022PersistenceError(ERR_PLAN_ROUTE_MISMATCH)
        binding = self._bindings.get(subject.adapter_id)
        if binding is None:
            raise Legacy022PersistenceError(ERR_PLAN_ROUTE_MISMATCH)
        try:
            adapter = require_authorized_route(
                binding, subject.adapter_id, subject.repository_uri)
        except AdapterContractError:
            raise Legacy022PersistenceError(ERR_PLAN_ROUTE_MISMATCH) from None
        return _ReferrersFallbackDiscoverAdapter(adapter)

    # -- public entry ---------------------------------------------------------

    def run_plan(self, plan: EvidenceDiscoveryPlan) -> dict:
        """Validate *plan* then delegate to the subject-only 022 engine."""
        adapter_wrapper = self._prove_single_generic_oci_plan(plan)

        # Pre-network scope revalidation through the SAME configured source.
        drift = self._target_source.revalidate_plan(plan)
        if drift is not None:
            return {
                "targetKey": plan.subject.target_key,
                "status": "failed",
                "errorCode": drift,
                "errorMessage": (
                    "the configured OCI scope changed before evidence "
                    "discovery"),
                "persistence": PERSISTENCE_LABEL,
            }

        settings = self._settings
        engine = EvidenceDiscoveryEngine(
            config=settings,
            object_store=self._store,
            target_source=self._target_source,
            adapter_resolver=lambda _subject: adapter_wrapper,
            verifier_client=self._verifier_client,
            vendor_tool_factory=None,
            source_origins=self._source_origins,
        )
        result = engine.discover(plan.subject)
        labeled = dict(result)
        labeled["persistence"] = PERSISTENCE_LABEL
        return labeled


# ---------------------------------------------------------------------------
# Generic OCI target → canonical RegistryImportBatch import (Migration 022)
# ---------------------------------------------------------------------------

GENERIC_OCI_COLLECTOR = "oci"


def sqlite_artifact_projection(db_path: str):
    """Read-only ``(artifact_id, digest_hex)`` projection for one repository.

    Returned callable is used by :class:`ConfiguredOciEvidenceTargetSource`
    to authorize already-imported artifacts.  Opens an independent read-only
    connection per call (never caching a shared connection).
    """
    from .database import open_connection

    def _projection(repository_uri: str):
        """Top-level artifacts plus CURRENT tag bindings of one repository.

        Platform-qualified rows are included (F-01 remediation): a
        digest-pinned or tag-routed target whose manifest resolved to a
        platform-qualified artifact must authorize that persisted identity.
        Platform children never extend scope on their own; the target source
        narrows both inputs through each target's configured selector scope.
        """
        with open_connection(db_path) as conn:
            artifact_rows = conn.execute(
                "SELECT digest_hex, id FROM artifacts "
                "WHERE repository_uri = ? "
                "ORDER BY digest_hex ASC, id ASC",
                (repository_uri,),
            ).fetchall()
            tag_rows = conn.execute(
                "SELECT t.tag AS tag, a.digest_hex AS digest_hex "
                "FROM artifact_tags t "
                "JOIN artifacts a ON a.id = t.artifact_id "
                "WHERE t.repository_uri = ? ORDER BY t.tag ASC",
                (repository_uri,),
            ).fetchall()
        return (
            tuple((row["digest_hex"], row["id"]) for row in artifact_rows),
            tuple((row["tag"], row["digest_hex"]) for row in tag_rows),
        )

    return _projection


def sqlite_scope_membership(db_path: str):
    """Read-only authoritative-scope membership predicate (W3).

    Returned callable answers whether a canonical Repository URI is currently
    a member of ``scope_repositories``.  It opens an independent read-only
    connection per call (never caching a shared connection).
    """
    from .database import open_connection
    from .project_scope import repository_is_in_scope

    def _member(repository_uri: str) -> bool:
        with open_connection(db_path) as conn:
            return repository_is_in_scope(conn, repository_uri)

    return _member


def canonical_artifact_id(
    repository_uri: str,
    digest_algorithm: str,
    digest_hex: str,
    *,
    platform_os: str | None = None,
    platform_arch: str | None = None,
) -> str:
    """The exact canonical Artifact id the normalized importer re-derives
    (``stable_id('art', <uri>:<algo>:<digest>[:os][:arch])``) — the batch can
    never persist a caller-controlled identity."""
    seed = f"{repository_uri}:{digest_algorithm}:{digest_hex}"
    if platform_os:
        seed += f":{platform_os}"
    if platform_arch:
        seed += f":{platform_arch}"
    return stable_id("art", seed)


def _artifact_model(
    facts: GenericOciTargetFacts,
    *,
    digest: str,
    media_type: str,
    size_bytes: int,
    platform_os: str | None,
    platform_arch: str | None,
) -> Artifact:
    digest_hex = digest[7:]
    # P2-H honest media type: the original value persists in media_type;
    # artifact_kind stays the existing 022 vocabulary (index-like kinds for
    # OCI index plus Docker list, image otherwise).
    if media_type.endswith("index.v1+json") or media_type.endswith(
        "manifest.list.v2+json"
    ):
        kind = "ociImageIndex"
    else:
        kind = "ociImage"
    return Artifact(
        id=canonical_artifact_id(
            facts.repository_uri, "sha256", digest_hex,
            platform_os=platform_os, platform_arch=platform_arch),
        application_id=stable_id("app", facts.application),
        repository_uri=facts.repository_uri,
        digest_algorithm="sha256",
        digest_hex=digest_hex,
        media_type=media_type,
        artifact_kind=kind,
        platform_os=platform_os,
        platform_arch=platform_arch,
        size_bytes=size_bytes,
    )


def _record_problem(
    problems: list[str], quality: list, code: str,
    external_ref: str | None,
) -> None:
    if code not in problems:
        problems.append(code)
    quality.append(DataQualityCandidate(
        resource_kind="artifact",
        external_ref=external_ref,
        issue_code=code,
        safe_message="generic OCI object failed complete verification",
    ))


def build_generic_oci_registry_batch(
    binding: GenericOciAdapterBinding,
    facts: GenericOciTargetFacts,
    *,
    observed_at: str | None = None,
    allow_empty_selectors: bool = False,
) -> RegistryImportBatch:
    """Drive configured Digest/Tag resolution and build the canonical batch.

    Every accepted body is size-/media-type-bounded and SHA-256 recomputed by
    the adapter; any mismatch imports nothing.  Index expansion is at most
    one level within min(target limit, 64); each approved child Manifest is
    fetched by full digest and cross-checked; a nested Index is isolated as
    ``nested_index_unsupported`` and never recursively expanded.  Any problem
    downgrades the snapshot to PARTIAL so no checkpoint can advance on an
    incomplete child set.  The Tag observation refers only to the top-level
    object of its own resolution.
    """
    if binding.target_key != facts.target_key:
        raise Legacy022PersistenceError(
            "target_binding_mismatch")
    if not facts.digests and not facts.tags and not allow_empty_selectors:
        raise Legacy022PersistenceError(
            "target_has_no_selectors")
    adapter = binding.adapter
    now = observed_at or utcnow()
    problems: list[str] = []
    quality: list[DataQualityCandidate] = []
    artifacts: list[Artifact] = []
    tags: list[ArtifactTag] = []
    top_ids: set[str] = set()
    requests = [0]

    def _resolve_top_level(ref: str):
        """Resolve one configured Digest or resolved-Tag digest."""
        result = adapter.resolve_manifest_object(ref)
        requests[0] += 1
        if result.status is not AdapterStatus.SUCCEEDED \
                or result.value is None:
            code = (
                result.problem.code if result.problem is not None
                else "provider_request_failed"
            )
            return None, code
        return result.value, None

    def _import_top(resolved, tag: str | None = None) -> Artifact:
        enrichment = getattr(resolved, "config_enrichment", None)
        if enrichment is not None and getattr(enrichment, "status", None) in (
            "unavailable",
            "mismatch",
        ):
            # P2-H §2.4 M-2/M-3: platform NULL, DQ via the frozen codes with
            # digest-prefix refs; authority downgrades to PARTIAL downstream.
            platform_os = None
            platform_arch = None
        elif enrichment is not None and getattr(enrichment, "status", None) == "ok":
            platform_os = getattr(enrichment, "os", None)
            platform_arch = getattr(enrichment, "architecture", None)
        else:
            platform_os = None
            platform_arch = None
        top = _artifact_model(
            facts,
            digest=resolved.digest,
            media_type=resolved.media_type,
            size_bytes=resolved.size_bytes,
            platform_os=platform_os,
            platform_arch=platform_arch,
        )
        if top.id in top_ids:
            # The same canonical top-level object was already imported via an
            # explicit digest (digests are processed before tags).  Record only
            # the tag observation; never duplicate the artifact or its children.
            if tag is not None:
                tags.append(ArtifactTag(
                    artifact_id=top.id,
                    repository_uri=facts.repository_uri,
                    tag=tag,
                    observed_at=now,
                ))
            return top
        artifacts.append(top)
        top_ids.add(top.id)
        if enrichment is not None:
            status = getattr(enrichment, "status", None)
            if status == "unavailable":
                _record_problem(
                    problems, quality, "config_blob_unavailable",
                    resolved.digest[:19])
            elif status == "mismatch":
                _record_problem(
                    problems, quality, "digest_mismatch",
                    resolved.digest[:19])
            elif status == "ok" and (platform_os is None or platform_arch is None):
                _record_problem(
                    problems, quality, "platform_undetermined",
                    resolved.digest[:19])
        if tag is not None:
            # Tag is an observation on the TOP-LEVEL object only — never a
            # child identity and never part of any canonical ID.
            tags.append(ArtifactTag(
                artifact_id=top.id,
                repository_uri=facts.repository_uri,
                tag=tag,
                observed_at=now,
            ))
        if resolved.kind == "index":
            expansion = expand_index_children(
                resolved.document,
                include_children=facts.include_index_children,
                max_children=facts.max_index_children,
            )
            for code in expansion.problems:
                _record_problem(problems, quality, code, None)
            for child in expansion.children:
                child_result = adapter.resolve_manifest_object(child.digest)
                requests[0] += 1
                if child_result.status is not AdapterStatus.SUCCEEDED \
                        or child_result.value is None:
                    code = (
                        child_result.problem.code
                        if child_result.problem is not None
                        else "provider_request_failed"
                    )
                    _record_problem(problems, quality, code, child.digest[:19])
                    continue
                child_resolved = child_result.value
                if child_resolved.kind == "index" \
                        or child_resolved.media_type.endswith("index.v1+json") \
                        or child_resolved.media_type.endswith(
                            "manifest.list.v2+json"):
                    # A nested Index/List is isolated, never recursively expanded.
                    _record_problem(
                        problems, quality, "nested_index_unsupported",
                        child.digest[:19])
                    continue
                if normalize_media_type(child.media_type) != \
                        normalize_media_type(child_resolved.media_type):
                    # The served child must be exactly the approved Manifest
                    # type its descriptor declared — even when both types
                    # are individually allowed.
                    _record_problem(
                        problems, quality, "index_child_media_mismatch",
                        child.digest[:19])
                    continue
                if child.size_bytes is None or \
                        child_resolved.size_bytes != child.size_bytes:
                    # Declared descriptor size is compared UNCONDITIONALLY
                    # (including zero) with the fetched body (P2-C-03).
                    _record_problem(
                        problems, quality, "index_child_size_mismatch",
                        child.digest[:19])
                    continue
                artifacts.append(Artifact(
                    id=canonical_artifact_id(
                        facts.repository_uri, "sha256", child.digest[7:],
                        platform_os=child.os,
                        platform_arch=child.architecture),
                    application_id=stable_id("app", facts.application),
                    repository_uri=facts.repository_uri,
                    digest_algorithm="sha256",
                    digest_hex=child.digest[7:],
                    media_type=child_resolved.media_type,
                    artifact_kind="ociImage",
                    platform_os=child.os,
                    platform_arch=child.architecture,
                    size_bytes=child_resolved.size_bytes,
                ))
                # Children never inherit the Tag identity; they are secondary
                # projections of the top-level Index only.
        return top

    # Deterministic order: fixed digests first, then tag resolutions.
    for digest in facts.digests:
        resolved, error = _resolve_top_level(digest)
        if error is not None:
            _record_problem(problems, quality, error, digest[:19])
            continue
        _import_top(resolved)

    for tag in facts.tags:
        resolution = adapter.resolve_tag(tag)
        requests[0] += 1
        if resolution.status is not AdapterStatus.SUCCEEDED \
                or resolution.value is None:
            code = (
                resolution.problem.code if resolution.problem is not None
                else "provider_request_failed"
            )
            _record_problem(problems, quality, code, f"tag:{tag[:32]}")
            continue
        resolved, error = _resolve_top_level(resolution.value.digest)
        if error is not None:
            # The tag established a digest whose body no longer verifies —
            # fail closed without importing anything for this tag.
            _record_problem(problems, quality, error, f"tag:{tag[:32]}")
            continue
        _import_top(resolved, tag=tag)

    if not top_ids and problems:
        # Every configured selector failed complete verification — importing
        # an empty snapshot would misrepresent the outcome as a warned
        # success.  Fail the run closed instead.
        raise Legacy022PersistenceError("target_resolution_failed")

    authority = (
        SnapshotAuthority.AUTHORITATIVE if not problems
        else SnapshotAuthority.PARTIAL
    )
    return RegistryImportBatch(
        target_key=facts.target_key,
        adapter_id=binding.descriptor.adapter_id,
        application=ApplicationRef(
            slug=facts.application, display_name=facts.application),
        repository_uri=facts.repository_uri,
        artifacts=tuple(artifacts),
        tags=tuple(tags),
        links=(),
        quality=tuple(quality),
        authority=authority,
        stats=CollectionStats(pages_fetched=requests[0], records_seen=requests[0]),
        primary_ids=frozenset(top_ids) if top_ids else None,
    )


def make_follow_tag_enumerator(
    doc: ValidatedConfigDocument,
    adapter_id: str,
    resolver: SecretResolver,
) -> Callable[[str], tuple[tuple[str, ...], str | None]] | None:
    """Build the read-only ``tags/list`` enumerator for one follow target.

    Reuses the existing named resolver (``OciNamedResolver``) assembled through
    the same server-fixed ``assemble_operator_adapter`` path as the Worker's
    Tier 0 source: the registry origin and credentials come ONLY from the
    validated document, never from the caller.  Returns ``None`` when the
    adapter is unknown/not an OCI registry or credential assembly fails, so the
    caller fails the follow import closed instead of importing a partial set.
    """
    from .collectors.oci_named_resolve import OciNamedResolver
    from .config_v2_assembly import assemble_operator_adapter

    adapter = doc.adapter_by_id.get(adapter_id)
    if adapter is None or adapter.kind not in ("oci", "harbor"):
        return None
    limits = doc.limits
    try:
        auth = assemble_operator_adapter(doc, adapter_id, resolver)
        named = OciNamedResolver(
            adapter=adapter,
            auth=auth,
            timeout_seconds=limits.request_timeout_seconds,
            max_response_bytes=limits.max_response_bytes,
            max_attempts=limits.max_attempts,
        )
    except Exception:
        return None

    def enumerate_tags(repository: str) -> tuple[tuple[str, ...], str | None]:
        tags, complete, error = named.list_tags(repository)
        if error is not None or not complete:
            return (), ERR_FOLLOW_ENUMERATION_INCOMPLETE
        return tuple(tags), None

    return enumerate_tags


def _fail_run_best_effort(
    db_path: str, collector: str, target_key: str, run_id: str,
    error_code: str, error_message: str,
) -> None:
    """Best-effort terminal write; never raises out of the ledger finalizer."""
    try:
        fail_sync_run(
            db_path, collector, target_key, run_id, error_code, error_message)
    except Exception:
        pass


def _finalize_running_run(
    db_path: str, collector: str, target_key: str, run_id: str,
) -> None:
    """Fail a still-``running`` sync run so it is never left non-terminal.

    Reads the run status on its own short connection and only updates a run
    that is still ``running``; an already ``succeeded``/``failed`` run is left
    untouched.  Never raises.
    """
    try:
        with open_connection(db_path) as conn:
            row = conn.execute(
                "SELECT status FROM sync_runs WHERE id = ?", (run_id,)
            ).fetchone()
        if row is not None and row["status"] == "running":
            _fail_run_best_effort(
                db_path, collector, target_key, run_id,
                "oci_target_import_failed",
                "generic OCI target import did not terminate")
    except Exception:
        pass


def import_configured_oci_target(
    db_path: str,
    binding: GenericOciAdapterBinding,
    facts: GenericOciTargetFacts,
    *,
    collector: str = GENERIC_OCI_COLLECTOR,
    follow_tag_enumerator: (
        Callable[[str], tuple[tuple[str, ...], str | None]] | None
    ) = None,
) -> dict:
    """Import one configured generic-OCI target atomically into Migration 022.

    Creates the sync run, drives configured Digest/Tag resolution through the
    bound adapter, builds the canonical batch and commits it via the existing
    normalized importer.  On any failure the run is marked failed and nothing
    beyond existing 022 semantics is written.

    A ``follow_repository_tags`` target first enumerates the repository's
    CURRENT tags through the read-only named resolver and imports only a
    COMPLETE enumeration: over-limit, unfinished paging, provider/transport
    error, truncation or any tag that fails to resolve fails the run closed and
    imports no partial tag set.
    """
    is_follow = bool(facts.follow_repository_tags)
    if is_follow:
        if follow_tag_enumerator is None:
            return {
                "status": "failed",
                "errorCode": ERR_FOLLOW_ENUMERATION_UNAVAILABLE,
                "errorMessage": (
                    "no server-fixed registry access is available to "
                    "enumerate the repository tags"),
                "persistence": PERSISTENCE_LABEL,
            }
    elif not facts.digests and not facts.tags:
        fail_summary = {
            "status": "failed",
            "errorCode": "oci_target_has_no_selectors",
            "errorMessage": "the target has no configured selectors",
            "persistence": PERSISTENCE_LABEL,
        }
        return fail_summary
    run_id = make_run_id(collector, facts.target_key)
    begin_sync_run(db_path, collector, facts.target_key, run_id)
    # B3: every exit path after ``begin_sync_run`` must terminate the run
    # ledger as ``succeeded``/``failed`` with a stable error_code.  The body
    # maps bounded failures explicitly and the ``finally`` fails a still
    # ``running`` run (e.g. a BaseException escape), so a permanent ``running``
    # row is impossible.
    try:
        if is_follow:
            enumerated, error = follow_tag_enumerator(facts.repository)
            if error is not None:
                fail_sync_run(
                    db_path, collector, facts.target_key, run_id, error,
                    "follow repository tag enumeration was incomplete",
                )
                return {
                    "status": "failed",
                    "errorCode": error,
                    "errorMessage": (
                        "follow repository tag enumeration was incomplete"),
                    "runId": run_id,
                    "persistence": PERSISTENCE_LABEL,
                }
            facts = replace(
                facts, tags=tuple(enumerated), follow_repository_tags=False)
        try:
            batch = build_generic_oci_registry_batch(
                binding, facts, allow_empty_selectors=is_follow)
            if is_follow and (
                batch.authority is not SnapshotAuthority.AUTHORITATIVE
                or len(batch.tags) != len(facts.tags)
            ):
                raise Legacy022PersistenceError(
                    ERR_FOLLOW_ENUMERATION_INCOMPLETE)
        except (Legacy022PersistenceError, OciManifestResolutionError,
                AdapterContractError) as exc:
            code = getattr(exc, "code", None) or (
                str(exc).split(":")[0]
                if isinstance(exc, Legacy022PersistenceError)
                else "oci_target_import_failed"
            )
            fail_sync_run(
                db_path, collector, facts.target_key, run_id,
                code if code else "oci_target_import_failed",
                "generic OCI target import failed",
            )
            return {
                "status": "failed",
                "errorCode": code,
                "errorMessage": "generic OCI target import failed",
                "runId": run_id,
                "persistence": PERSISTENCE_LABEL,
            }
        try:
            imported, quarantined, total = import_registry_batch(
                db_path,
                batch,
                binding.descriptor,
                run_id=run_id,
                collector=collector,
                pages_fetched=batch.stats.pages_fetched,
                records_seen=batch.stats.records_seen,
            )
        except Exception:
            fail_sync_run(
                db_path, collector, facts.target_key, run_id,
                "registry_batch_import_failed",
                "canonical registry batch import failed",
            )
            return {
                "status": "failed",
                "errorCode": "registry_batch_import_failed",
                "errorMessage": "canonical registry batch import failed",
                "runId": run_id,
                "persistence": PERSISTENCE_LABEL,
            }
    except Exception:
        # Bounded normalization of any unexpected escape: the run is failed
        # with a stable code instead of being left ``running``.
        _fail_run_best_effort(
            db_path, collector, facts.target_key, run_id,
            "oci_target_import_failed",
            "generic OCI target import failed unexpectedly")
        return {
            "status": "failed",
            "errorCode": "oci_target_import_failed",
            "errorMessage": "generic OCI target import failed",
            "runId": run_id,
            "persistence": PERSISTENCE_LABEL,
        }
    finally:
        _finalize_running_run(
            db_path, collector, facts.target_key, run_id)
    return {
        "status": (
            "succeeded_with_warnings" if quarantined else "succeeded"),
        "recordsImported": imported,
        "recordsQuarantined": quarantined,
        "authority": batch.authority.value,
        "runId": run_id,
        "persistence": PERSISTENCE_LABEL,
    }


# ---------------------------------------------------------------------------
# Explicit v2 generic-OCI single-source programmatic path
# ---------------------------------------------------------------------------


def run_generic_oci_single_source_discovery(
    doc: ValidatedConfigDocument,
    resolver: SecretResolver,
    *,
    db_path: str,
    objects_dir: str,
    max_object_bytes: int,
    evidence_lock_dir: str,
    target_key: str | None = None,
    artifact_id: str | None = None,
    allow_referrers_tag_fallback: bool = True,
    verifier_client: Any | None = None,
) -> dict:
    """The explicit v2 generic-OCI single-source entry point.

    Resolves exactly one configured target/artifact plan, imports the
    canonical Artifact/Tag projection through :class:`RegistryImportBatch`
    onto Migration 022, then delegates Evidence discovery through
    :class:`Legacy022SingleSourcePersistenceAdapter`.  ``target_key`` must be
    an exact configured generic-OCI key or ``artifact_id`` an already-
    imported artifact still authorized by one — bare URLs/repositories/
    tags/digests never expand scope.
    """
    if (target_key is None) == (artifact_id is None):
        return {
            "status": "failed",
            "errorCode": "target_selection_required",
            "errorMessage": (
                "exactly one of target_key or artifact_id is required"),
            "persistence": PERSISTENCE_LABEL,
        }
    from .configured_oci_targets import GenericOciTargetFacts

    # Server-side assembly of validated facts: only generic OCI targets.
    facts_by_key: dict[str, GenericOciTargetFacts] = {}
    adapters_by_id = {
        a.id: a for a in doc.adapters if a.kind == "oci"
    }
    for target in doc.targets:
        adapter_v2 = adapters_by_id.get(target.adapter)
        target_loc = target.oci_locator
        if adapter_v2 is None or target.kind != "oci_repository" \
                or target_loc is None:
            continue
        policy_digests = []
        for vb in target.verification_bindings:
            policy = doc.policy_by_id.get(vb.policy)
            if policy is not None:
                policy_digests.append(
                    (vb.source.adapter, vb.source.source_target,
                     policy.canonical_digest))
        facts_by_key[target.key] = GenericOciTargetFacts(
            target_key=target.key,
            application=target.application,
            adapter_id=target.adapter,
            implementation=adapter_v2.implementation,
            registry_origin=adapter_v2.registry_origin or "",
            repository=target_loc.repository,
            digests=tuple(target_loc.digests),
            tags=tuple(target_loc.tags),
            include_index_children=target_loc.include_index_children,
            max_index_children=target_loc.max_index_children,
            follow_repository_tags=target_loc.follow_repository_tags,
            evidence_sources=tuple(
                (src.adapter, src.source_target)
                for src in target.evidence_sources
            ),
            verification_policy_digests=tuple(policy_digests),
        )
    if not facts_by_key:
        return {
            "status": "failed",
            "errorCode": "no_generic_oci_targets_configured",
            "errorMessage": (
                "the configuration declares no builtin.oci-distribution.v1 "
                "target"),
            "persistence": PERSISTENCE_LABEL,
        }

    source = ConfiguredOciEvidenceTargetSource(
        facts_by_key,
        artifact_projection=sqlite_artifact_projection(db_path),
        scope_membership=sqlite_scope_membership(db_path),
    )
    # Target-key selection needs no pre-import subjects (a Tag-only target
    # authorizes its subject only AFTER the first import); artifact-id
    # selection must resolve an ALREADY imported, still-authorized artifact.
    if artifact_id is not None:
        pre_plans = source.resolve_plan(artifact_id=artifact_id)
        if len(pre_plans) != 1:
            return {
                "status": "failed",
                "errorCode": "target_resolution_not_unique",
                "errorMessage": (
                    "exactly one configured target or authorized artifact "
                    "must match"),
                "persistence": PERSISTENCE_LABEL,
            }
        try:
            # The EXACT matched target — never a same-Repository sibling.
            facts = source.facts_for_subject(pre_plans[0].subject)
        except AdapterContractError:
            return {
                "status": "failed",
                "errorCode": "target_resolution_not_unique",
                "errorMessage": "no configured target matches the artifact",
                "persistence": PERSISTENCE_LABEL,
            }
    else:
        if target_key not in facts_by_key:
            return {
                "status": "failed",
                "errorCode": "target_resolution_not_unique",
                "errorMessage": (
                    f"'{target_key}' is not a configured generic OCI "
                    "target key"),
                "persistence": PERSISTENCE_LABEL,
            }
        facts = facts_by_key[target_key]

    # Bind ONLY the adapter route this target actually uses.
    subject_adapter = facts.adapter_id
    adapter_v2 = adapters_by_id[subject_adapter]
    binding = build_generic_oci_binding(
        doc, adapter_v2,
        doc.target_by_key[facts.target_key],
        resolver,
        allow_referrers_tag_fallback=allow_referrers_tag_fallback,
    )

    source_origins = tuple(
        adapter.ui_origin
        for adapter in doc.adapters
        if adapter.kind == "gitea"
        and isinstance(adapter.ui_origin, str)
        and adapter.ui_origin
    )
    settings = V022CompatibilityEngineSettings(
        db_path=db_path,
        evidence_lock_path=str(Path(evidence_lock_dir) / "evidence.lock"),
        harbor_origin=_origin_of(facts.repository_uri),
        verifier_url=doc.operations.verifier.verifier_url or "",
    )
    persistence = Legacy022SingleSourcePersistenceAdapter(
        settings=settings,
        object_store=ObjectStore(objects_dir, max_object_bytes),
        target_source=source,
        bindings_by_adapter_id={subject_adapter: binding},
        verifier_client=verifier_client,
        source_origins=source_origins,
    )

    # One generic OCI binding per run: canonical Artifact/Tag import first,
    # then the compatibility-persisted discovery run(s).  A follow target
    # enumerates its current tags through the server-fixed named resolver.
    follow_enumerator = (
        make_follow_tag_enumerator(doc, subject_adapter, resolver)
        if facts.follow_repository_tags else None
    )
    import_summary = import_configured_oci_target(
        db_path, binding, facts,
        follow_tag_enumerator=follow_enumerator,
    )
    if import_summary.get("status") == "failed":
        merged = dict(import_summary)
        merged.setdefault("discovery", None)
        return merged

    # Re-resolve AFTER import so already-imported artifacts are authorized
    # with their persisted IDs; any scope drift fails closed in the bridge.
    if target_key is not None:
        post_plans = source.resolve_plan(target_key=target_key)
    else:
        post_plans = source.resolve_plan(artifact_id=artifact_id)
    discovery_results = [
        persistence.run_plan(post_plan) for post_plan in post_plans
    ]
    failed = any(r.get("status") == "failed" for r in discovery_results)
    warned = any(
        r.get("status") == "succeeded_with_warnings"
        for r in discovery_results
    )
    merged = dict(import_summary)
    if failed:
        merged["status"] = "failed"
        merged["errorCode"] = next(
            (r.get("errorCode") for r in discovery_results
             if r.get("status") == "failed"),
            "evidence_discovery_failed",
        )
    elif warned and merged.get("status") == "succeeded":
        # A warned compatibility discovery run must never be reported as a
        # clean success.
        merged["status"] = "succeeded_with_warnings"
    merged["discovery"] = discovery_results
    return merged
