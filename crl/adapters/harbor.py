"""Builtin Harbor Observation Extension — P1-C (design §8.2).

The Harbor path is split into three responsibilities (design §8.2):

1. :class:`BuiltinOciDistributionAdapter` (``crl/adapters/oci_distribution.py``):
   OCI Manifest/Descriptor/Digest, Referrers, the approved legacy fallback and
   Registry Presence — pure OCI Distribution semantics.
2. **This module**: the Harbor *observation* extension — the Harbor Artifact
   list, Tags, Provider-native vulnerability summaries, Accessories and the
   Provider UI deep link, emitted as canonical Registry / Provider-Observation
   batches.  It may call OCI Core, but OCI Core never imports this module.
3. ``ManagedHarborEvidenceTargetSource`` (``crl/project_scope.py``): Project
   inventory, managed scope, Application binding and Evidence-target
   authorization — a compatibility management extension kept unchanged here.

This module wraps the existing fixed-version
:class:`~crl.collectors.harbor_client.HarborClient` and the pure
:mod:`crl.collectors.harbor` parser — neither is rewritten or moved.  Raw
Harbor JSON is parsed HERE into canonical objects; the normalized importer
never sees Provider JSON.  Vulnerability/accessory observations are Provider
Observations and can never enter ``evidence_records``.

Runtime external failures leave as :class:`AdapterResult` values; assembly
and contract violations raise (they are programming errors).  ``401``/``403``
are permanent auth failures, never a missing capability.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, replace
from typing import Any, Mapping

from ..collectors.harbor import (
    parse_accessories,
    parse_artifact,
    parse_tags,
    parse_vulnerability_summary,
)
from ..collectors.harbor_client import HarborClient
from ..http_transport import TransportError
from ..models import Artifact
from ..shared import oci_repository_uri, stable_id
from .capabilities import (
    AdapterDescriptor,
    AdapterKind,
    exact_origin,
)
from .contracts import (
    AdapterContractError,
    AdapterResult,
    ApplicationRef,
    CollectionStats,
    DataQualityCandidate,
    ExternalLinkCandidate,
    ProviderObservationBatch,
    RegistryImportBatch,
    SnapshotAuthority,
)

HARBOR_IMPLEMENTATION = "builtin.harbor.v1"

# Steady DQ messages (fixed sanitized strings — audit P1-4: no raw Provider
# values, exception text or response fragments).
_ARTIFACT_PARSE_ERROR_MESSAGE = "artifact parse error: invalid artifact record"
_TAG_PARSE_ERROR_MESSAGE = "tag parse error: invalid tag record"
_VULN_PARSE_ERROR_MESSAGE = (
    "vulnerability parse error: invalid vulnerability summary"
)
_ACCESSORY_PARSE_ERROR_MESSAGE = "accessory parse error: invalid accessory record"

# Audit P1-4: DQ external references are format-whitelisted or replaced by an
# irreversible digest so a token/URL/raw response value can never reach DQ,
# SQLite or API output.
_DIGEST_REF_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_TAG_REF_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$")


def _irreversible_ref(raw: Any) -> str:
    encoded = str(raw).encode("utf-8", errors="replace")
    return f"sha256:{hashlib.sha256(encoded).hexdigest()[:16]}"


def _artifact_ref(art_json: dict[str, Any]) -> str:
    digest = art_json.get("digest")
    if isinstance(digest, str) and _DIGEST_REF_RE.match(digest):
        return digest
    if digest is not None:
        return _irreversible_ref(digest)
    return "<unknown>"


def _tag_ref(tag: str) -> str:
    if _TAG_REF_RE.match(tag):
        return tag
    return _irreversible_ref(tag)


_CHILD_REFERENCE_ERROR_MESSAGE = "artifact reference parse error: invalid child reference"


def _child_artifacts(
    art_json: dict[str, Any],
    repository_uri: str,
    app_id: str,
    quality: list[DataQualityCandidate],
) -> list[Artifact]:
    """Parse an OCI image index's ``references[]`` into canonical child
    Artifact models (audit P1-2).

    A malformed child reference is isolated as a data-quality candidate
    (``invalid_child_reference``) and marks the snapshot as not fully usable —
    the child manifest is never fabricated from a malformed digest/platform.
    """
    references = art_json.get("references")
    if references is None:
        return []
    if not isinstance(references, list):
        quality.append(DataQualityCandidate(
            resource_kind="artifact",
            external_ref=_artifact_ref(art_json),
            issue_code="invalid_child_reference",
            safe_message=_CHILD_REFERENCE_ERROR_MESSAGE,
        ))
        return []
    children: list[Artifact] = []
    for ref in references:
        if not isinstance(ref, dict):
            quality.append(DataQualityCandidate(
                resource_kind="artifact",
                external_ref=_artifact_ref(art_json),
                issue_code="invalid_child_reference",
                safe_message=_CHILD_REFERENCE_ERROR_MESSAGE,
            ))
            continue
        child_digest = ref.get("child_digest")
        if not (isinstance(child_digest, str)
                and _DIGEST_REF_RE.match(child_digest)):
            quality.append(DataQualityCandidate(
                resource_kind="artifact",
                external_ref=_artifact_ref(art_json),
                issue_code="invalid_child_reference",
                safe_message=_CHILD_REFERENCE_ERROR_MESSAGE,
            ))
            continue
        platform = ref.get("platform", {}) or {}
        if not isinstance(platform, dict):
            quality.append(DataQualityCandidate(
                resource_kind="artifact",
                external_ref=_artifact_ref(art_json),
                issue_code="invalid_child_reference",
                safe_message=_CHILD_REFERENCE_ERROR_MESSAGE,
            ))
            continue
        platform_os, os_ok = _platform_field(platform.get("os"))
        platform_arch, arch_ok = _platform_field(platform.get("architecture"))
        if not (os_ok and arch_ok):
            # One malformed child reference is ONE quarantine record — the
            # caller appends a single invalid_child_reference candidate (audit
            # closing P2-2), never one per invalid field.
            quality.append(DataQualityCandidate(
                resource_kind="artifact",
                external_ref=_artifact_ref(art_json),
                issue_code="invalid_child_reference",
                safe_message=_CHILD_REFERENCE_ERROR_MESSAGE,
            ))
            continue  # the child is NOT constructed
        digest_hex = child_digest[7:]
        seed = f"{repository_uri}:sha256:{digest_hex}"
        if platform_os:
            seed += f":{platform_os}"
        if platform_arch:
            seed += f":{platform_arch}"
        children.append(Artifact(
            id=stable_id("art", seed),
            application_id=app_id,
            repository_uri=repository_uri,
            digest_algorithm="sha256",
            digest_hex=digest_hex,
            media_type=None,
            artifact_kind="ociImage",
            platform_os=platform_os,
            platform_arch=platform_arch,
            size_bytes=None,
        ))
    return children


_PLATFORM_FIELD_MAX_LENGTH = 128


def _platform_field(value: Any) -> tuple[str | None, bool]:
    """Strictly validate one child platform field (``os``/``architecture``,
    audit P1-2).

    ``None``/missing is allowed (no platform).  Otherwise the value must be a
    bounded, non-empty, control-character-free string without surrounding
    whitespace.  Returns ``(value_or_None, valid)`` — it never appends data
    quality candidates itself; the caller appends ONE ``invalid_child_reference``
    per malformed reference (audit closing P2-2).
    """
    if value is None:
        return None, True
    if not isinstance(value, str) or not value:
        return None, False
    if len(value) > _PLATFORM_FIELD_MAX_LENGTH:
        return None, False
    if any(ord(ch) < 0x20 for ch in value):
        return None, False
    if value.strip() != value:
        return None, False
    return value, True


# Transport error code → (AdapterProblem code, sanitized message, retryable).
# Fixed messages only — never raw exception text, response bodies or URLs.
_TRANSPORT_FAILURE_MAP: dict[str, tuple[str, str, bool]] = {
    "http_401": ("provider_auth_rejected",
                 "Harbor rejected the request credentials", False),
    "http_403": ("provider_auth_rejected",
                 "Harbor rejected the request credentials", False),
    "bad_config": ("bad_config",
                   "Harbor transport authorization is not configured", False),
    "http_404": ("provider_not_found",
                 "Harbor endpoint or repository was not found", False),
    "http_429": ("provider_transport_failed",
                 "Harbor request failed after bounded retries", True),
    "http_5xx": ("provider_transport_failed",
                 "Harbor request failed after bounded retries", True),
    "network_timeout": ("provider_transport_failed",
                        "Harbor request failed after bounded retries", True),
    "network_unreachable": ("provider_transport_failed",
                            "Harbor request failed after bounded retries", True),
    "response_too_large": ("response_too_large",
                           "Harbor response exceeded the configured size bound",
                           False),
    "unexpected_json_shape": ("unexpected_response_shape",
                              "Harbor response did not match the expected "
                              "JSON shape", False),
    "pagination_limit_exceeded": ("pagination_limit_exceeded",
                                  "Harbor pagination reached the configured "
                                  "page limit", False),
}


def _transport_failure(exc: TransportError) -> AdapterResult[Any]:
    code, message, retryable = _TRANSPORT_FAILURE_MAP.get(
        exc.code, ("provider_request_failed", "Harbor request failed", False),
    )
    if retryable:
        return AdapterResult.retryable_failure(code, message)
    return AdapterResult.permanent_failure(code, message)


@dataclass(slots=True, frozen=True)
class HarborTargetSpec:
    """One allowed Harbor sync target bound at adapter construction."""

    application: ApplicationRef
    project: str
    repository: str
    web_url: str


@dataclass(slots=True, frozen=True)
class HarborSyncFacts:
    """Per-collection sync facts the orchestrator needs for the legacy CLI
    result and the canonical import calls.

    ``anomalous_empty_count`` / ``accessory_fetch_failures`` mirror the
    pre-P1-C accounting (DQ rows written but NOT counted as quarantined);
    ``accessory_trusted_digests`` are the artifacts whose accessory snapshot
    fetch + parse fully succeeded (only those may be reconciled).
    """

    authority: SnapshotAuthority
    anomalous_empty_count: int
    accessory_fetch_failures: int
    accessory_trusted_digests: frozenset[str]
    warnings: tuple[str, ...]


def derive_harbor_authority(
    artifact_count: int | None,
    artifacts_len: int,
) -> tuple[SnapshotAuthority, int, str | None]:
    """Judge snapshot authority from the trusted count metadata vs the
    fetched artifact list (design §5.4; audit P1-5).

    - ``artifact_count > 0`` but an EMPTY list is INDETERMINATE;
    - ``artifact_count == 0`` with an empty list is AUTHORITATIVE;
    - no ``artifact_count`` metadata with an empty list is INDETERMINATE;
    - ANY mismatch between a trusted ``artifact_count`` and the fetched list
      length (empty, short, or over) is INDETERMINATE — a truncated page,
      pagination anomaly or count drift must never look authoritative enough
      to end tags, resolve old DQ or advance the success checkpoint;
    - only a trusted count that EXACTLY equals the fetched length (or no
      count at all with a non-empty list) is AUTHORITATIVE.

    Returns ``(authority, anomalous_empty_count, warning)``.
    """
    if artifact_count is not None:
        if artifact_count == 0:
            if artifacts_len == 0:
                return SnapshotAuthority.AUTHORITATIVE, 0, None
            return (
                SnapshotAuthority.INDETERMINATE, 1,
                f"artifact_count conflict: repository metadata says 0 "
                f"artifacts but the API returned {artifacts_len}",
            )
        if artifacts_len == 0:
            return (
                SnapshotAuthority.INDETERMINATE, 1,
                f"anomalous empty artifact snapshot: artifact_count="
                f"{artifact_count} in repository metadata but API returned "
                f"0 artifacts",
            )
        if artifacts_len != artifact_count:
            return (
                SnapshotAuthority.INDETERMINATE, 1,
                f"artifact_count conflict: repository metadata says "
                f"{artifact_count} artifacts but the API returned "
                f"{artifacts_len}",
            )
        return SnapshotAuthority.AUTHORITATIVE, 0, None
    if artifacts_len == 0:
        return (
            SnapshotAuthority.INDETERMINATE, 1,
            "cannot determine if empty artifact snapshot is authoritative "
            "(no artifact_count in repository metadata)",
        )
    return SnapshotAuthority.AUTHORITATIVE, 0, None


def build_registry_batch(
    target_key: str,
    adapter_id: str,
    application: ApplicationRef,
    repository_name: str,
    base_url: str,
    origin: str,
    web_url: str,
    artifacts_json: list[dict[str, Any]],
    accessories_by_digest: dict[str, list[dict[str, Any]]] | None,
    *,
    authority: SnapshotAuthority,
    anomalous_empty_count: int = 0,
) -> RegistryImportBatch:
    """Parse pre-fetched Harbor artifact JSON into a
    :class:`RegistryImportBatch`.

    The canonical OCI objects (Artifact, ArtifactTag) and the validated
    repository UI link are produced HERE.  Bad sub-records (artifacts, tags)
    are isolated as data-quality candidates with the legacy issue codes; a
    parse failure or an illegal artifact downgrades an AUTHORITATIVE snapshot
    to PARTIAL so old tags are never ended on a partially-usable snapshot.

    Accessory/vulnerability observations are NOT part of this batch — they
    are Provider Observations emitted by :func:`build_observation_batch`.
    """
    exact = exact_origin(origin)
    repository_uri = oci_repository_uri(base_url, repository_name)
    app_id = stable_id("app", application.slug)

    quality: list[DataQualityCandidate] = []
    artifacts = []
    tags = []
    snapshot_tags: set[str] = set()
    top_level_ids: set[str] = set()
    illegal = False

    for i, art_json in enumerate(artifacts_json):
        if not isinstance(art_json, dict):
            quality.append(DataQualityCandidate(
                resource_kind="artifact",
                external_ref=None,
                issue_code="invalid_json_shape",
                safe_message=f"artifacts[{i}] is not a JSON object",
            ))
            illegal = True
            continue
        try:
            art = parse_artifact(art_json, repository_name, app_id, base_url)
        except (ValueError, TypeError, KeyError):
            quality.append(DataQualityCandidate(
                resource_kind="artifact",
                external_ref=_artifact_ref(art_json),
                issue_code="invalid_artifact",
                safe_message=_ARTIFACT_PARSE_ERROR_MESSAGE,
            ))
            illegal = True
            continue

        try:
            parsed_tags = parse_tags(art_json, art.id, repository_uri)
        except (ValueError, TypeError, KeyError):
            quality.append(DataQualityCandidate(
                resource_kind="tag",
                external_ref=_artifact_ref(art_json),
                issue_code="invalid_tag",
                safe_message=_TAG_PARSE_ERROR_MESSAGE,
            ))
            illegal = True
            parsed_tags = []

        for t in parsed_tags:
            if t.tag in snapshot_tags:
                quality.append(DataQualityCandidate(
                    resource_kind="tag",
                    external_ref=_tag_ref(t.tag),
                    issue_code="ambiguous_tag",
                    safe_message=f"tag '{t.tag}' appears on multiple artifacts",
                ))
            else:
                snapshot_tags.add(t.tag)
                tags.append(t)
        artifacts.append(art)
        top_level_ids.add(art.id)

        # Platform child manifests (OCI image index references).  A malformed
        # child reference makes the snapshot partially unusable — never end
        # tags on a snapshot that cannot fully describe its artifacts.
        quality_before = len(quality)
        for child in _child_artifacts(art_json, repository_uri, app_id, quality):
            artifacts.append(child)
        if len(quality) > quality_before:
            illegal = True

    # An illegal sub-record means the snapshot cannot prove tag coverage:
    # downgrade AUTHORITATIVE to PARTIAL (never end old tags).
    if illegal and authority is SnapshotAuthority.AUTHORITATIVE:
        authority = SnapshotAuthority.PARTIAL

    links: tuple[ExternalLinkCandidate, ...] = ()
    link = build_repository_link(target_key, exact, web_url)
    if link is not None:
        links = (link,)

    accessory_count = sum(
        len(accs) for accs in (accessories_by_digest or {}).values()
    )
    # The top-level artifacts only — child manifests are secondary
    # projections and must not inflate the legacy records_imported count.
    # An empty snapshot carries no primary set (all-absent).
    primary_ids = frozenset(top_level_ids) if top_level_ids else None
    return RegistryImportBatch(
        target_key=target_key,
        adapter_id=adapter_id,
        application=application,
        repository_uri=repository_uri,
        artifacts=tuple(artifacts),
        tags=tuple(tags),
        links=links,
        quality=tuple(quality),
        authority=authority,
        # Legacy counting: one page per endpoint (project + repositories +
        # artifacts); accessories counted as records seen, not pages.
        stats=CollectionStats(
            pages_fetched=3,
            records_seen=len(artifacts_json) + accessory_count,
        ),
        primary_ids=primary_ids,
    )


def build_repository_link(
    target_key: str,
    origin: str,
    web_url: str,
) -> ExternalLinkCandidate | None:
    """The repository UI deep link: the configured ``web_url`` only when it
    belongs to the exact Origin, otherwise the validated generic project
    fallback — exactly the legacy ``_upsert_harbor_external_links`` policy.
    """
    exact = exact_origin(origin)
    if web_url:
        try:
            return ExternalLinkCandidate(
                subject_kind="repository",
                subject_id=target_key,
                rel="repository-ui",
                href=web_url,
                origin=exact,
            )
        except AdapterContractError:
            pass
    try:
        return ExternalLinkCandidate(
            subject_kind="repository",
            subject_id=target_key,
            rel="repository-ui",
            href=f"{exact}/harbor/projects",
            origin=exact,
        )
    except AdapterContractError:
        return None


def build_observation_batch(
    target_key: str,
    adapter_id: str,
    repository_name: str,
    base_url: str,
    artifacts_json: list[dict[str, Any]],
    accessories_by_digest: dict[str, list[dict[str, Any]]] | None,
    application: ApplicationRef,
    *,
    authority: SnapshotAuthority,
) -> tuple[ProviderObservationBatch, frozenset[str]]:
    """Parse Harbor-native vulnerability/accessory observations into a
    :class:`ProviderObservationBatch`.

    Accessory observations are Provider Observations — they never become
    Evidence records.  Returns ``(batch, accessory_trusted_digests)`` where
    the trusted set is the artifacts whose accessory snapshot fetch + parse
    fully succeeded (only those may be reconciled by the importer).
    """
    app_id = stable_id("app", application.slug)
    repository_uri = oci_repository_uri(base_url, repository_name)
    accessory_trusted_digests: set[str] = set()
    vulnerabilities = []
    accessories = []
    quality: list[DataQualityCandidate] = []

    for i, art_json in enumerate(artifacts_json):
        if not isinstance(art_json, dict):
            continue  # already isolated as a registry-quality candidate
        try:
            art = parse_artifact(art_json, repository_name, app_id, base_url)
        except (ValueError, TypeError, KeyError):
            continue  # already isolated as a registry-quality candidate
        try:
            vuln = parse_vulnerability_summary(art_json, art.id)
            if vuln is not None:
                vulnerabilities.append(vuln)
        except (ValueError, TypeError):
            quality.append(DataQualityCandidate(
                resource_kind="vulnerability",
                external_ref=_artifact_ref(art_json),
                issue_code="invalid_vulnerability_summary",
                safe_message=_VULN_PARSE_ERROR_MESSAGE,
            ))
        digest_hex = art.digest_hex
        if accessories_by_digest is not None and digest_hex in accessories_by_digest:
            acc_list = accessories_by_digest[digest_hex]
            try:
                parsed = parse_accessories(acc_list, art.id)
                accessories.extend(parsed)
                accessory_trusted_digests.add(digest_hex)
            except (ValueError, TypeError):
                quality.append(DataQualityCandidate(
                    resource_kind="accessory",
                    external_ref=_artifact_ref(art_json),
                    issue_code="invalid_accessory",
                    safe_message=_ACCESSORY_PARSE_ERROR_MESSAGE,
                ))

    return (
        ProviderObservationBatch(
            target_key=target_key,
            adapter_id=adapter_id,
            repository_uri=repository_uri,
            vulnerabilities=tuple(vulnerabilities),
            accessories=tuple(accessories),
            quality=tuple(quality),
            authority=authority,
        ),
        frozenset(accessory_trusted_digests),
    )


# ---------------------------------------------------------------------------
# Builtin adapter implementation
# ---------------------------------------------------------------------------

class BuiltinHarborObservationExtension:
    """Harbor observation extension over the fixed-version Harbor client.

    Constructed (at process/CLI assembly time) with one Harbor Base URL, its
    exact Origin, request bounds and the allowed target set; runtime methods
    accept only a bound ``target_key`` — never URLs, headers or credentials.

    ``collect_artifacts`` fetches the project/repository/artifact/accessory
    data and emits the canonical :class:`RegistryImportBatch`; it caches the
    fetched Provider data so ``collect_observations`` can emit the canonical
    :class:`ProviderObservationBatch`.  Per-collection sync facts are exposed
    via :attr:`sync_facts`.
    """

    def __init__(
        self,
        descriptor: AdapterDescriptor,
        transport: Any,
        base_url: str,
        page_size: int,
        max_pages: int,
        max_attempts: int,
        retry_base_seconds: int,
        retry_max_seconds: int,
        targets: Mapping[str, HarborTargetSpec],
    ):
        if not isinstance(descriptor, AdapterDescriptor):
            raise AdapterContractError(
                "BuiltinHarborObservationExtension requires an "
                "AdapterDescriptor"
            )
        if descriptor.implementation != HARBOR_IMPLEMENTATION:
            raise AdapterContractError(
                "BuiltinHarborObservationExtension must be bound to "
                f"'{HARBOR_IMPLEMENTATION}', got '{descriptor.implementation}'"
            )
        if AdapterKind.OCI_REGISTRY not in descriptor.kinds:
            raise AdapterContractError(
                "BuiltinHarborObservationExtension descriptor must declare "
                "the OCI_REGISTRY kind"
            )
        base_origin = exact_origin(base_url)
        if descriptor.origin is None or descriptor.origin != base_origin:
            raise AdapterContractError(
                "BuiltinHarborObservationExtension descriptor origin must "
                "equal the configured Harbor base URL origin"
            )

        self.descriptor = descriptor
        self._transport = transport
        self._base_url = base_url
        self._page_size = page_size
        self._max_pages = max_pages
        self._max_attempts = max_attempts
        self._retry_base_seconds = retry_base_seconds
        self._retry_max_seconds = retry_max_seconds
        self._targets = dict(targets)

        # Per-collection cache (memory only, never persisted).
        self._sync_facts: HarborSyncFacts | None = None
        self._last_artifacts_json: list[dict[str, Any]] = []
        self._last_accessories_by_digest: dict[str, list[dict[str, Any]]] = {}
        self._last_authority: SnapshotAuthority | None = None
        self._last_repository_name: str | None = None

    @property
    def sync_facts(self) -> HarborSyncFacts:
        if self._sync_facts is None:
            raise AdapterContractError(
                "collect_artifacts must run before reading sync_facts"
            )
        return self._sync_facts

    def _spec_for(self, target_key: str) -> HarborTargetSpec:
        try:
            return self._targets[target_key]
        except KeyError:
            raise AdapterContractError(
                f"target_key '{target_key}' is not bound to this adapter"
            ) from None

    def _client_for(self, target_key: str) -> HarborClient:
        spec = self._spec_for(target_key)
        return HarborClient(
            transport=self._transport,
            base_url=self._base_url,
            project=spec.project,
            repository=spec.repository,
            web_url=spec.web_url,
            page_size=self._page_size,
            max_pages=self._max_pages,
            max_attempts=self._max_attempts,
            retry_base_seconds=self._retry_base_seconds,
            retry_max_seconds=self._retry_max_seconds,
        )

    def _repository_name(self, target_key: str) -> str:
        spec = self._spec_for(target_key)
        return f"{spec.project}/{spec.repository}"

    # -- OCIRegistryAdapter --------------------------------------------------

    def collect_artifacts(self, target_key: str) -> AdapterResult[RegistryImportBatch]:
        """Collect the canonical artifact/tag snapshot for one target.

        A repository that is not present in the project is a permanent
        ``provider_not_found``; 401/403/network/parse failures map to their
        stable failure codes.  Capability missing is never fabricated from a
        transport failure.
        """
        spec = self._spec_for(target_key)
        client = self._client_for(target_key)
        repository_name = self._repository_name(target_key)

        try:
            client.get_project()          # page 1 — project existence
            repos = client.get_repositories()  # page 2 — repository metadata
            artifacts_json = client.get_artifacts()  # page 3 — artifact list
        except TransportError as exc:
            return _transport_failure(exc)

        repo_meta = None
        for r in repos:
            if isinstance(r, dict) and r.get("name") == repository_name:
                repo_meta = r
                break
        if repo_meta is None:
            return AdapterResult.permanent_failure(
                "provider_not_found",
                "Harbor repository was not found in the project",
            )

        artifact_count = None
        ac = repo_meta.get("artifact_count")
        if isinstance(ac, int) and not isinstance(ac, bool):
            artifact_count = ac

        authority, anomalous_empty_count, anomaly_warning = (
            derive_harbor_authority(artifact_count, len(artifacts_json))
        )

        # Accessories — per top-level artifact digest.  A partial FETCH
        # failure (bounded transport error) is isolated: the artifact keeps
        # its old observations and the failure is counted (DQ + warning).
        # Trust is only granted once the accessory response also PARSES —
        # ``collect_observations`` recomputes the authoritative trusted set
        # from fetch-success AND parse-success (audit P1-3).  Programming /
        # contract errors are never swallowed as network failures.
        accessories_by_digest: dict[str, list[dict[str, Any]]] = {}
        accessory_trusted_digests: set[str] = set()
        accessory_fetch_failures = 0
        for art in artifacts_json:
            if not isinstance(art, dict):
                continue
            digest = art.get("digest", "")
            if not (isinstance(digest, str) and digest.startswith("sha256:")):
                continue
            digest_hex = digest[7:]
            try:
                accs = client.get_accessories(digest_hex)
                accessories_by_digest[digest_hex] = accs
                accessory_trusted_digests.add(digest_hex)
            except TransportError:
                accessory_fetch_failures += 1

        batch = build_registry_batch(
            target_key=target_key,
            adapter_id=self.descriptor.adapter_id,
            application=spec.application,
            repository_name=repository_name,
            base_url=self._base_url,
            origin=self.descriptor.origin,
            web_url=spec.web_url,
            artifacts_json=artifacts_json,
            accessories_by_digest=accessories_by_digest,
            authority=authority,
            anomalous_empty_count=anomalous_empty_count,
        )

        warnings: list[str] = []
        if anomaly_warning is not None:
            warnings.append(anomaly_warning)
        if accessory_fetch_failures > 0:
            warnings.append(
                f"{accessory_fetch_failures} artifact(s) had accessory "
                f"fetch failures"
            )

        self._sync_facts = HarborSyncFacts(
            authority=batch.authority,
            anomalous_empty_count=anomalous_empty_count,
            accessory_fetch_failures=accessory_fetch_failures,
            accessory_trusted_digests=frozenset(accessory_trusted_digests),
            warnings=tuple(warnings),
        )
        self._last_artifacts_json = artifacts_json
        self._last_accessories_by_digest = accessories_by_digest
        self._last_authority = batch.authority
        self._last_repository_name = repository_name

        return AdapterResult.success(batch, warnings=tuple(warnings))

    def collect_observations(
        self, target_key: str,
    ) -> AdapterResult[ProviderObservationBatch]:
        """Build the canonical Provider-Observation batch from the snapshot
        cached by :meth:`collect_artifacts`.

        Accessory/vulnerability summaries are Provider Observations — the
        importer never writes them to ``evidence_records``.

        The authoritative ``accessory_trusted_digests`` is computed HERE
        (fetch success AND parse success) and written back into
        :attr:`sync_facts`, so a malformed accessory response is never
        treated as a trusted empty snapshot that could delete old
        observations (audit P1-3).
        """
        spec = self._spec_for(target_key)
        if self._sync_facts is None or self._last_artifacts_json is None:
            raise AdapterContractError(
                "collect_artifacts must run before collect_observations"
            )
        batch, trusted = build_observation_batch(
            target_key=target_key,
            adapter_id=self.descriptor.adapter_id,
            repository_name=self._last_repository_name,
            base_url=self._base_url,
            artifacts_json=self._last_artifacts_json,
            accessories_by_digest=self._last_accessories_by_digest,
            application=spec.application,
            authority=self._last_authority,
        )
        # Replace the provisional fetch-derived trusted set with the
        # authoritative parse-derived one.
        self._sync_facts = replace(
            self._sync_facts, accessory_trusted_digests=trusted,
        )
        return AdapterResult.success(batch)