"""Builtin OCI Distribution Adapter — P1-C/P1-D (design §8.2).

Wraps the existing :class:`~crl.oci_client.OciEvidenceClient` and
:class:`~crl.oci_transport.OciTransport` (neither is rewritten or moved).
This is the **OCI Core** surface: OCI Manifest/Descriptor/Digest, Referrers,
the approved legacy fallback, Registry Presence and bounded object fetch —
pure OCI Distribution semantics.

P1-D: the Adapter exposes bounded discovery and object fetch through the
canonical contracts — :meth:`discover` returns a
:class:`~crl.adapters.contracts.DiscoveredObjectBatch` of canonical
:class:`~crl.adapters.contracts.DiscoveredObjectDescriptor` objects (never raw
Provider descriptor dicts), :meth:`fetch_object` returns a
:class:`~crl.adapters.contracts.FetchedEvidenceObject`, and
:meth:`check_presence` returns a canonical :class:`PresenceFact`.  The
:class:`~crl.evidence_discovery.EvidenceDiscoveryEngine` only calls these
public methods — it never reads the adapter's private client/transport or
Provider response JSON.

Import discipline (guarded by tests/test_core_provider_boundaries.py): OCI
Core must NOT import Harbor clients, ``crl.project_scope``, Harbor config
implementation or query ``harbor_*`` tables.  Harbor extensions MAY call OCI
Core; OCI Core never depends on Harbor extensions.

Security/state invariants (audit P1-6):

- every artifact identity is validated as a full lowercase SHA-256 hex digest
  and every repository identity as a canonical ``oci://`` URI — no partial
  digests, query-bearing or credential-shaped inputs are accepted;
- the adapter verifies the bound transport's Origin against the Descriptor
  Origin and the declared Repository URI against the transport's repository,
  so discovery/presence/fetch can never run against a mis-bound Registry;
- ``401``/``403``/network/parse failures are permanent/retryable failures,
  never ``CAPABILITY_MISSING``;
- Referrers endpoint ``404``/``405``/``406`` is ``CAPABILITY_MISSING`` with no
  payload, and it NEVER silently runs an unapproved fallback — the approved
  Cosign legacy fallback is a separate explicit capability
  (:meth:`discover_legacy_fallback`), so an auth/timeout/parse failure can
  never be masked by an implicit fallback.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from ..oci_client import OciEvidenceClient
from ..oci_manifest_resolution import (
    MEDIA_TYPE_DOCKER_LIST,
    MEDIA_TYPE_DOCKER_MANIFEST,
    MEDIA_TYPE_OCI_INDEX,
    normalize_media_type,
    OciManifestResolutionError,
    ResolvedOciObject,
    derive_config_enrichment,
    expand_index_children,
    referrers_tag_for_digest,
    resolve_manifest_response,
)
from ..oci_transport import OciTransportError
from .capabilities import AdapterDescriptor, AdapterKind, Capability
from .contracts import (
    AdapterContractError,
    AdapterProblem,
    AdapterResult,
    AdapterStatus,
    AuthorizedArtifactSubject,
    DiscoveredObjectBatch,
    DiscoveredObjectDescriptor,
    EvidenceSourceCollection,
    FetchedEvidenceCandidate,
    FetchedEvidenceObject,
    PresenceFact,
    SnapshotAuthority,
    compute_binding_fingerprint,
)

OCI_IMPLEMENTATION = "builtin.oci-distribution.v1"

# Strict target-resolution media policy (P2 design §6.1/§6.3; P2-H adds
# Docker Schema 2 Manifest plus Manifest List v2 — Schema 1 never listed).
# Digest/Tag target resolution and the referrers-tag fallback index accept
# ONLY these four.  Evidence referrer fetches use their own reviewed
# policy inside :mod:`crl.oci_client` — the two policies never mix.
_TARGET_MEDIA_TYPES = frozenset({
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.oci.image.index.v1+json",
    MEDIA_TYPE_DOCKER_MANIFEST,
    MEDIA_TYPE_DOCKER_LIST,
})

_DIGEST_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_URI_LENGTH_MAX = 1024

# Bounded tag allowlist shape (a configured selector, never identity).
_TAG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")

# Referrers capability judgements produced by the OCI transport/client.
_REFERRERS_SUPPORTED = "supported"
_REFERRERS_MISSING = "missing"
_REFERRERS_ERROR = "error"

# Stable codes for referrer descriptors that do not survive the Adapter
# boundary (isolated as quality problems — never silently persisted).
_PROBLEM_MALFORMED_DESCRIPTOR = "malformed_descriptor"
_PROBLEM_INVALID_MEDIA_TYPE = "invalid_media_type"


@dataclass(slots=True, frozen=True)
class OciLegacyFallbackResult:
    """Outcome of the APPROVED Cosign legacy fallback capability.

    ``descriptors`` are canonical :class:`DiscoveredObjectDescriptor` values
    with ``discovery_method='cosign_legacy'``; ``state`` is ``succeeded`` or
    ``not_found`` (a hard failure is a FAILED AdapterResult, never a fake
    ``not_found``).
    """

    state: str
    descriptors: tuple[DiscoveredObjectDescriptor, ...]


@dataclass(slots=True, frozen=True)
class OciTagResolution:
    """Outcome of one configured-tag resolution (P2 design §6.4).

    ``digest`` is the complete verified body digest and becomes the Artifact
    identity; the tag itself is only an observation and never enters any
    canonical identity.
    """

    tag: str
    digest: str
    media_type: str


@dataclass(slots=True, frozen=True)
class OciReferrersFallbackResult:
    """Outcome of the OCI Distribution 1.1 referrers-tag fallback.

    The standard generic-v2 fallback: on an exact primary Referrers endpoint
    404 the client may fetch the standard referrers tag
    (``sha256-<digest>``), which must be an OCI Index whose manifests are the
    referrer descriptors.  ``state`` is ``succeeded`` or ``not_found``; any
    other outcome is a FAILED AdapterResult, never a masked ``not_found``.
    """

    state: str
    descriptors: tuple[DiscoveredObjectDescriptor, ...]
    quality_problems: tuple[AdapterProblem, ...] = ()


# Transport error code → (AdapterProblem code, sanitized message, retryable).
# Fixed messages only — never raw exception text, response bodies or URLs.
_OCI_TRANSPORT_FAILURE_MAP: dict[str, tuple[str, str, bool]] = {
    "http_401": ("provider_auth_rejected",
                 "Registry rejected the request credentials", False),
    "http_403": ("provider_auth_rejected",
                 "Registry rejected the request credentials", False),
    "http_404": ("provider_not_found",
                 "Registry endpoint or object was not found", False),
    "http_429": ("provider_transport_failed",
                 "Registry request failed after bounded retries", True),
    "http_5xx": ("provider_transport_failed",
                 "Registry request failed after bounded retries", True),
    "network_timeout": ("provider_transport_failed",
                        "Registry request failed after bounded retries", True),
    "network_unreachable": ("provider_transport_failed",
                            "Registry request failed after bounded retries", True),
    "digest_mismatch": ("digest_mismatch",
                        "Registry object digest did not match", False),
    "manifest_too_large": ("response_too_large",
                           "Registry manifest exceeded the configured "
                           "size bound", False),
    "blob_too_large": ("response_too_large",
                       "Registry blob exceeded the configured size bound", False),
    "total_blob_limit_exceeded": ("response_too_large",
                                  "Registry blob download exceeded the "
                                  "configured total bound", False),
    "unexpected_media_type": ("unexpected_response_shape",
                              "Registry object had an unexpected media type",
                              False),
    "malformed_descriptor": ("unexpected_response_shape",
                             "Registry descriptor was malformed", False),
    "challenge_parse_error": ("provider_auth_failed",
                              "Registry token challenge could not be parsed",
                              False),
    "descriptor_media_mismatch": ("descriptor_media_mismatch",
                                  "Referrer media type did not match its "
                                  "descriptor", False),
    "descriptor_size_mismatch": ("descriptor_size_mismatch",
                                 "Referrer size did not match its "
                                 "descriptor", False),
    "layer_size_mismatch": ("layer_size_mismatch",
                            "Evidence layer size did not match its "
                            "descriptor", False),
    "layer_media_not_allowed": ("layer_media_not_allowed",
                                "Evidence layer media type is not an "
                                "approved evidence form", False),
    "token_realm_not_configured": ("token_realm_not_configured",
                                   "Registry token challenge did not match "
                                   "any configured token realm entry",
                                   False),
    "token_request_failed": ("provider_auth_failed",
                             "Registry token request failed", False),
    "redirect_rejected": ("redirect_rejected",
                          "Registry redirect was rejected", False),
    "pagination_inconsistent": ("pagination_inconsistent",
                                "Registry pagination was inconsistent", False),
    "pagination_limit_exceeded": ("pagination_limit_exceeded",
                                  "Registry pagination reached the "
                                  "configured limit", False),
    "unexpected_json_shape": ("unexpected_response_shape",
                              "Registry response did not match the "
                              "expected JSON shape", False),
    "invalid_json": ("unexpected_response_shape",
                     "Registry response did not match the expected JSON "
                     "shape", False),
    # Object-fetch failures produced by the evidence client.
    "unexpected_manifest_shape": ("unexpected_response_shape",
                                  "Referrer manifest had an unexpected shape",
                                  False),
    "no_layers_in_manifest": ("unexpected_response_shape",
                              "Referrer manifest had no evidence layers",
                              False),
    "malformed_layer_descriptor": ("unexpected_response_shape",
                                   "Referrer layer descriptor was malformed",
                                   False),
    "layer_missing_digest": ("unexpected_response_shape",
                             "Referrer layer descriptor had no digest",
                             False),
    "unsupported_referrer_media_type": (
        "unsupported_referrer_media_type",
        "Referrer media type cannot carry evidence", False),
}

_OCI_REFERRERS_MISSING_MESSAGE = (
    "OCI referrers endpoint is not available for this registry"
)
_OCI_LEGACY_FALLBACK_DISABLED_MESSAGE = (
    "OCI legacy fallback is disabled by server configuration"
)


def _transport_failure(exc: OciTransportError) -> AdapterResult[Any]:
    """Map a bounded-OCI-transport failure to a stable AdapterResult."""
    return _failure_for_code(exc.code)


def _failure_for_code(code: str) -> AdapterResult[Any]:
    problem_code, message, retryable = _OCI_TRANSPORT_FAILURE_MAP.get(
        code, ("provider_request_failed", "Registry request failed", False),
    )
    if retryable:
        return AdapterResult.retryable_failure(problem_code, message)
    return AdapterResult.permanent_failure(problem_code, message)


def _require_digest_hex(value: Any) -> str:
    if not isinstance(value, str) or not _DIGEST_HEX_RE.match(value):
        raise AdapterContractError(
            "subject digest_hex must be a full 64-char lowercase sha256 hex"
        )
    return value


def _require_canonical_oci_uri(value: Any) -> str:
    if not isinstance(value, str) or not value:
        raise AdapterContractError("repository_uri must be a non-empty string")
    if len(value) > _URI_LENGTH_MAX:
        raise AdapterContractError("repository_uri exceeds maximum length")
    try:
        parsed = urlsplit(value)
        port = parsed.port
    except ValueError:
        raise AdapterContractError("repository_uri has an invalid host or port")
    if parsed.scheme != "oci":
        raise AdapterContractError("repository_uri must use the oci:// scheme")
    if parsed.username is not None or parsed.password is not None:
        raise AdapterContractError("repository_uri must not contain userinfo")
    if not parsed.hostname:
        raise AdapterContractError("repository_uri must include a registry host")
    if port is not None and not (1 <= port <= 65535):
        raise AdapterContractError("repository_uri port out of range")
    if parsed.query or parsed.fragment:
        raise AdapterContractError(
            "repository_uri must not contain a query or fragment"
        )
    if not parsed.path or not parsed.path.startswith("/") or parsed.path == "/":
        raise AdapterContractError(
            "repository_uri must include a repository path"
        )
    return value


def _transport_repository_uri(transport: Any) -> str:
    """The canonical ``oci://`` URI a bound transport actually serves."""
    origin = getattr(transport, "origin", "")
    repository = getattr(transport, "repository", "")
    if not isinstance(origin, str) or "://" not in origin:
        raise AdapterContractError(
            "OCI transport must expose a valid origin and repository"
        )
    authority = origin.split("://", 1)[1]
    return f"oci://{authority}/{repository}"


# Referrer descriptors that survive the Adapter boundary must carry a full
# sha256 digest, a bounded size and a reviewed media type — a malformed
# descriptor is isolated as a quality problem, never persisted.
_VALID_REFERRER_MEDIA_TYPES = frozenset({
    "application/vnd.oci.artifact.manifest.v1+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.dev.cosign.simplesigning.v1+json",
    "application/vnd.dsse.envelope.v1+json",
    "application/vnd.in-toto+json",
    "application/vnd.oci.image.index.v1+json",
})


def _build_canonical_descriptor(
    desc: dict[str, Any],
    discovery_method: str,
) -> DiscoveredObjectDescriptor | None:
    """Convert one raw OCI referrer descriptor to a canonical object, or None.

    The Adapter performs descriptor type/digest/media-type/annotation/size
    validation here — raw Provider dictionaries never cross into the engine.
    """
    media_type = desc.get("mediaType")
    if not isinstance(media_type, str) or media_type not in _VALID_REFERRER_MEDIA_TYPES:
        return None
    digest = desc.get("digest")
    if not isinstance(digest, str) or not digest.startswith("sha256:"):
        return None
    if not _DIGEST_HEX_RE.match(digest[7:]):
        return None
    size = desc.get("size")
    if size is not None and (
        isinstance(size, bool) or not isinstance(size, int) or size < 0
    ):
        return None
    artifact_type = desc.get("artifactType")
    if artifact_type is not None and not isinstance(artifact_type, str):
        artifact_type = None
    annotations = desc.get("annotations")
    if not isinstance(annotations, dict):
        # Absent/non-dict annotations normalize to empty — an OCI
        # descriptor may legally omit the field entirely.
        annotations = {}
    try:
        return DiscoveredObjectDescriptor(
            digest=digest,
            media_type=media_type,
            artifact_type=artifact_type,
            size_bytes=size,
            annotations=annotations,
            discovery_method=discovery_method,
        )
    except AdapterContractError:
        return None


def _annotations_legacy(*, signature: bool) -> dict[str, str]:
    if signature:
        return {"cosign.legacy": "true", "cosign.kind": "signature"}
    return {"cosign.legacy": "true"}


class BuiltinOciDistributionAdapter:
    """OCI Distribution adapter over a bound ``OciEvidenceClient``.

    Constructed (at process/CLI assembly time) with an
    :class:`~crl.adapters.capabilities.AdapterDescriptor` and a pre-bound
    ``OciEvidenceClient`` whose transport already carries the fixed Registry
    base URL, Origin, repository and credential binding.  The declared
    repository URI and the Descriptor Origin are verified against the actual
    transport binding so discovery/presence/fetch never runs on a mis-bound
    Registry/Repository (audit P1-6).
    """

    def __init__(
        self,
        descriptor: AdapterDescriptor,
        client: OciEvidenceClient,
        repository_uri: str,
    ):
        if not isinstance(descriptor, AdapterDescriptor):
            raise AdapterContractError(
                "BuiltinOciDistributionAdapter requires an AdapterDescriptor"
            )
        if descriptor.implementation != OCI_IMPLEMENTATION:
            raise AdapterContractError(
                "BuiltinOciDistributionAdapter must be bound to "
                f"'{OCI_IMPLEMENTATION}', got '{descriptor.implementation}'"
            )
        if AdapterKind.ATTESTATION_SOURCE not in descriptor.kinds:
            raise AdapterContractError(
                "BuiltinOciDistributionAdapter descriptor must declare the "
                "ATTESTATION_SOURCE kind"
            )
        if not descriptor.has_capability(Capability.REGISTRY_PRESENCE):
            raise AdapterContractError(
                "BuiltinOciDistributionAdapter descriptor must declare "
                "REGISTRY_PRESENCE"
            )
        if not callable(getattr(client, "discover", None)):
            raise AdapterContractError(
                "BuiltinOciDistributionAdapter requires an OciEvidenceClient "
                "exposing discover()"
            )
        transport = getattr(client, "_transport", None)
        if transport is None or not callable(getattr(transport, "get_referrers_full", None)):
            raise AdapterContractError(
                "BuiltinOciDistributionAdapter requires a transport exposing "
                "get_referrers_full"
            )
        _require_canonical_oci_uri(repository_uri)

        # Binding verification: Descriptor Origin must equal the transport
        # Origin, and the declared repository URI must equal the URI the
        # transport actually serves (audit P1-6).
        transport_origin = getattr(transport, "origin", None)
        if transport_origin is None or transport_origin != descriptor.origin:
            raise AdapterContractError(
                "BuiltinOciDistributionAdapter transport origin does not "
                "match the descriptor origin — refusing to bind a "
                "mis-bound Registry"
            )
        if _transport_repository_uri(transport) != repository_uri:
            raise AdapterContractError(
                "BuiltinOciDistributionAdapter declared repository_uri does "
                "not match the transport's bound repository — refusing to "
                "bind a mis-bound Repository"
            )

        self.descriptor = descriptor
        self._client = client
        self._transport = transport
        self._repository_uri = repository_uri

    def _require_subject(self, subject: Any, operation: str) -> AuthorizedArtifactSubject:
        if not isinstance(subject, AuthorizedArtifactSubject):
            raise AdapterContractError(
                f"{operation} requires an AuthorizedArtifactSubject"
            )
        _require_digest_hex(subject.digest_hex)
        if subject.repository_uri != self._repository_uri:
            raise AdapterContractError(
                "subject repository_uri must match the adapter's bound "
                "repository"
            )
        return subject

    def _referrers_bounds(self) -> dict[str, int]:
        return {
            "page_size": getattr(self._client, "_max_referrers_per_page", 100),
            "max_pages": getattr(self._client, "_max_referrers_pages", 20),
            "max_attempts": getattr(self._client, "_max_attempts", 3),
            "retry_base_seconds": getattr(self._client, "_retry_base_seconds", 1),
            "retry_max_seconds": getattr(self._client, "_retry_max_seconds", 30),
        }

    # -- AttestationSourceAdapter ------------------------------------------

    def discover(
        self, subject: Any,
    ) -> AdapterResult[DiscoveredObjectBatch]:
        """Discover OCI referrers for an authorized artifact subject.

        Primary OCI 1.1 Referrers ONLY — the approved legacy fallback is a
        separate explicit capability (:meth:`discover_legacy_fallback`) and
        is never run implicitly on a missing primary.  Referrers capability
        missing is ``CAPABILITY_MISSING`` (no payload, never an authoritative
        empty snapshot); 401/403/network/parse failures are
        permanent/retryable failures — the categories never mix.  Malformed
        referrer descriptors are isolated as ``quality_problems``.
        """
        subject = self._require_subject(subject, "discover")
        bounds = self._referrers_bounds()
        try:
            manifests, pages_fetched, cap_error = (
                self._transport.get_referrers_full(
                    subject.digest_hex,
                    page_size=bounds["page_size"],
                    max_pages=bounds["max_pages"],
                    max_attempts=bounds["max_attempts"],
                    retry_base_seconds=bounds["retry_base_seconds"],
                    retry_max_seconds=bounds["retry_max_seconds"],
                )
            )
        except OciTransportError as exc:
            return _transport_failure(exc)

        if cap_error:
            if cap_error != "http_404":
                # 405/406 and every other transport failure classification
                # are stable permanent/retryable failures — NEVER the
                # capability-missing signal that gates the generic-v2
                # referrers-tag fallback (P2-C-02).
                return _failure_for_code(cap_error)
            return AdapterResult.capability_missing(
                Capability.OCI_REFERRERS,
                "endpoint_not_available",
                _OCI_REFERRERS_MISSING_MESSAGE,
            )

        descriptors: list[DiscoveredObjectDescriptor] = []
        problems: list[AdapterProblem] = []
        for desc in manifests:
            if not isinstance(desc, dict):
                problems.append(AdapterProblem(
                    code=_PROBLEM_MALFORMED_DESCRIPTOR,
                    safe_message="Registry referrer descriptor was malformed",
                    retryable=False,
                ))
                continue
            canonical = _build_canonical_descriptor(desc, "oci_referrers")
            if canonical is None:
                problems.append(AdapterProblem(
                    code=_PROBLEM_MALFORMED_DESCRIPTOR,
                    safe_message="Registry referrer descriptor was malformed",
                    retryable=False,
                ))
            else:
                descriptors.append(canonical)

        return AdapterResult.success(DiscoveredObjectBatch(
            subject=subject,
            referrers_capability=_REFERRERS_SUPPORTED,
            legacy_fallback_state="not_attempted",
            descriptors=tuple(descriptors),
            quality_problems=tuple(problems),
            pages_fetched=pages_fetched,
            records_seen=len(manifests),
        ))

    def discover_legacy_fallback(
        self, subject: Any,
    ) -> AdapterResult[OciLegacyFallbackResult]:
        """The APPROVED Cosign legacy fallback capability (single tags, no
        enumeration).

        Only reachable when the server explicitly allowed it; a
        missing/disabled fallback is ``CAPABILITY_MISSING``.  Each fixed
        ``.att``/``.sig`` tag request is issued HERE and only an ``HTTP 404``
        means that tag is absent — ``401``/``403``, ``429``/``5xx``, timeouts
        and malformed responses are surfaced as their stable permanent or
        retryable failures and are NEVER masked as a successful ``not_found``
        (audit re-check P1-1).
        """
        subject = self._require_subject(subject, "discover_legacy_fallback")
        if not getattr(self._client, "_allow_legacy_fallback", False):
            return AdapterResult.capability_missing(
                Capability.OCI_REFERRERS_FALLBACK,
                "capability_not_supported",
                _OCI_LEGACY_FALLBACK_DISABLED_MESSAGE,
            )
        referrers: list[DiscoveredObjectDescriptor] = []
        found_any = False
        for tag, artifact_type, annotations in (
            (f"sha256-{subject.digest_hex}.att",
             "application/vnd.dsse.envelope.v1+json",
             _annotations_legacy(signature=False)),
            (f"sha256-{subject.digest_hex}.sig",
             "application/vnd.dev.cosign.simplesigning.v1+json",
             _annotations_legacy(signature=True)),
        ):
            try:
                raw, _data, media_type = self._transport.get_manifest(tag)
            except OciTransportError as exc:
                if exc.status == 404:
                    continue  # this legacy tag is genuinely absent
                return _transport_failure(exc)
            referrers.append(DiscoveredObjectDescriptor(
                digest=f"sha256:{hashlib.sha256(raw).hexdigest()}",
                media_type=media_type,
                artifact_type=artifact_type,
                size_bytes=len(raw),
                annotations=annotations,
                discovery_method="cosign_legacy",
            ))
            found_any = True
        state = "succeeded" if found_any else "not_found"
        return AdapterResult.success(OciLegacyFallbackResult(
            state=state,
            descriptors=tuple(referrers),
        ))

    # -- P2-C generic OCI target resolution ----------------------------------

    @staticmethod
    def _require_tag(value: Any) -> str:
        if not isinstance(value, str) or not _TAG_RE.match(value):
            raise AdapterContractError(
                "tag must be a bounded allowlist selector "
                "([A-Za-z0-9][A-Za-z0-9._-]{0,63})"
            )
        return value

    def _resolve_object_response(
        self, digest_or_tag: str, *, requested_digest: str | None,
    ) -> ResolvedOciObject:
        """Fetch one manifest response and validate it completely.

        Recomputes the body SHA-256, compares any requested digest and any
        declared ``Docker-Content-Digest``, and enforces the strict
        Manifest/Index media-type allowlist (P2-H: OCI plus Docker Schema 2)
        plus the configured size bound.  For Schema 2 single manifests with
        a well-formed config descriptor one bounded blob GET derives the
        frozen ok/unavailable/mismatch companion (P2-H §2.4); list/index
        children keep platform from the index descriptor only.  Raises
        :class:`OciTransportError` (mapped failures) or
        :class:`OciManifestResolutionError` (stable value-free codes).
        """
        raw, _data, content_type, headers = self._transport.get_manifest_full(
            digest_or_tag,
            allowed_media_types=_TARGET_MEDIA_TYPES,
        )
        resolved = resolve_manifest_response(
            raw,
            content_type=content_type,
            docker_content_digest=headers.get("Docker-Content-Digest"),
            requested_digest=requested_digest,
            max_bytes=getattr(self._transport, "_max_manifest_bytes", 1048576),
        )
        enrichment = self._fetch_config_enrichment(resolved)
        if enrichment is not None:
            import dataclasses as _dataclasses

            resolved = _dataclasses.replace(
                resolved, config_enrichment=enrichment,
            )
        return resolved

    def _fetch_config_enrichment(
        self, resolved: ResolvedOciObject,
    ):
        """One bounded config-blob GET for Schema 2 single manifests."""
        from ..oci_manifest_resolution import ConfigEnrichment

        if resolved.media_type != MEDIA_TYPE_DOCKER_MANIFEST:
            return None
        if resolved.kind != "manifest":
            return None
        config = resolved.document.get("config")
        if not isinstance(config, dict):
            return None
        config_digest = config.get("digest")
        if not (
            isinstance(config_digest, str)
            and config_digest.startswith("sha256:")
        ):
            return None
        try:
            blob_bytes = self._transport.get_blob(config_digest)
        except Exception:
            return derive_config_enrichment(
                manifest_media_type=resolved.media_type,
                manifest_kind=resolved.kind,
                manifest_document=resolved.document,
                blob_bytes=None,
                blob_error="unavailable",
            )
        return derive_config_enrichment(
            manifest_media_type=resolved.media_type,
            manifest_kind=resolved.kind,
            manifest_document=resolved.document,
            blob_bytes=blob_bytes,
            blob_error=None,
        )

    def resolve_manifest_object(
        self, digest_or_tag: str,
    ) -> AdapterResult[ResolvedOciObject]:
        """Resolve one configured Digest/Tag to a fully verified object.

        Used by the generic-OCI target assembly (never by evidence
        discovery).  A digest request must match its body; a tag request
        establishes exactly one complete body digest.  Any mismatch imports
        nothing.
        """
        if not isinstance(digest_or_tag, str) or not digest_or_tag:
            raise AdapterContractError("digest_or_tag must be a non-empty string")
        if digest_or_tag.startswith("sha256:"):
            if not _DIGEST_HEX_RE.match(digest_or_tag[7:]):
                raise AdapterContractError(
                    "digest must be a full lowercase sha256:<64hex> form"
                )
            requested: str | None = digest_or_tag
        else:
            self._require_tag(digest_or_tag)
            requested = None
        try:
            resolved = self._resolve_object_response(
                digest_or_tag, requested_digest=requested,
            )
        except OciTransportError as exc:
            return _transport_failure(exc)
        except OciManifestResolutionError:
            return _failure_for_code("unexpected_media_type")
        return AdapterResult.success(resolved)

    def resolve_tag(self, tag: str) -> AdapterResult[OciTagResolution]:
        """Resolve one configured allowlist Tag to a full body digest.

        The tag never becomes Artifact identity; only the verified complete
        body digest does.  Media type and size bounds apply; an incomplete or
        mismatched resolution fails without any import.
        """
        self._require_tag(tag)
        if not self.descriptor.has_capability(Capability.OCI_TAG_RESOLVE):
            return AdapterResult.capability_missing(
                Capability.OCI_TAG_RESOLVE,
                "capability_not_supported",
                "OCI tag resolution is not supported by this adapter binding",
            )
        result = self.resolve_manifest_object(tag)
        if result.status is not AdapterStatus.SUCCEEDED:
            problem = result.problem
            return AdapterResult.permanent_failure(
                problem.code if problem is not None else "provider_request_failed",
                problem.safe_message if problem is not None
                else "Registry request failed",
            )
        resolved = result.value
        return AdapterResult.success(OciTagResolution(
            tag=tag,
            digest=resolved.digest,
            media_type=resolved.media_type,
        ))

    def discover_referrers_tag_fallback(
        self, subject: Any,
    ) -> AdapterResult[OciReferrersFallbackResult]:
        """The standard OCI Distribution 1.1 referrers-tag fallback.

        Only reachable when explicitly enabled on this binding AND only after
        an exact primary Referrers endpoint 404 (the caller enforces the
        trigger condition).  Fetches the standard referrers tag
        ``sha256-<digest>``, which must be an OCI Index whose manifests are
        the referrer descriptors.  A tag 404 is a genuine ``not_found``;
        auth/network/parse/media failures are stable failures — never a
        masked ``not_found`` and never an authoritative empty snapshot.
        """
        subject = self._require_subject(subject, "discover_referrers_tag_fallback")
        if not getattr(self._client, "_allow_referrers_tag_fallback", False):
            return AdapterResult.capability_missing(
                Capability.OCI_REFERRERS_FALLBACK,
                "capability_not_supported",
                "OCI referrers-tag fallback is disabled for this binding",
            )
        tag = referrers_tag_for_digest(subject.digest_hex)
        try:
            resolved = self._resolve_object_response(tag, requested_digest=None)
        except OciTransportError as exc:
            if exc.status == 404:
                return AdapterResult.success(OciReferrersFallbackResult(
                    state="not_found", descriptors=(),
                ))
            return _transport_failure(exc)
        except OciManifestResolutionError:
            return AdapterResult.permanent_failure(
                "unexpected_response_shape",
                "Referrers fallback tag did not resolve to a valid index",
            )
        if resolved.kind != "index" or resolved.media_type != MEDIA_TYPE_OCI_INDEX:
            return AdapterResult.permanent_failure(
                "unexpected_response_shape",
                "Referrers fallback tag must carry an OCI image index",
            )
        descriptors: list[DiscoveredObjectDescriptor] = []
        problems: list[AdapterProblem] = []
        for desc in resolved.document.get("manifests", []):
            if not isinstance(desc, dict):
                problems.append(AdapterProblem(
                    code=_PROBLEM_MALFORMED_DESCRIPTOR,
                    safe_message="Registry referrer descriptor was malformed",
                    retryable=False,
                ))
                continue
            canonical = _build_canonical_descriptor(desc, "oci_referrers")
            if canonical is None:
                problems.append(AdapterProblem(
                    code=_PROBLEM_MALFORMED_DESCRIPTOR,
                    safe_message="Registry referrer descriptor was malformed",
                    retryable=False,
                ))
            else:
                descriptors.append(canonical)
        state = "succeeded" if descriptors else "not_found"
        return AdapterResult.success(OciReferrersFallbackResult(
            state=state,
            descriptors=tuple(descriptors),
            quality_problems=tuple(problems),
        ))

    def collect_evidence(
        self,
        subject: Any,
        source_target_key: str | None,
    ) -> AdapterResult[EvidenceSourceCollection]:
        """High-level EvidenceSourceAdapter collection (P2-B contract).

        Completes all Provider-specific pagination, locator handling and
        bounded downloads inside the Adapter: primary Referrers first, then —
        ONLY on an exact primary endpoint-not-available judgement and only
        when enabled — the standard Distribution 1.1 referrers-tag fallback.
        Each candidate's referrer descriptor is verified against its own
        digest before its evidence bytes are fetched; ``source_locator_digest``
        identifies the discovered descriptor and ``content_digest`` is
        recomputed over the delivered evidence bytes — the two are never
        substituted.  Any failed fetch makes the collection partial; it can
        never be represented as a clean authoritative empty result.
        """
        subject = self._require_subject(subject, "collect_evidence")
        if source_target_key is not None:
            raise AdapterContractError(
                "generic OCI evidence collection only supports the "
                "artifact-routed source (source_target_key=None)"
            )
        binding_fingerprint = compute_binding_fingerprint(
            self.descriptor.adapter_id,
            None,
            repository_uri=subject.repository_uri,
            subject_digest_hex=subject.digest_hex,
        )

        primary = self.discover(subject)
        pages_fetched = 0
        fallback_used = False
        descriptors: tuple[DiscoveredObjectDescriptor, ...] = ()
        problems: list[AdapterProblem] = []
        if primary.status in (AdapterStatus.FAILED_RETRYABLE,
                              AdapterStatus.FAILED_PERMANENT):
            return primary
        if primary.status is AdapterStatus.CAPABILITY_MISSING:
            fallback = self.discover_referrers_tag_fallback(subject)
            if fallback.status in (AdapterStatus.FAILED_RETRYABLE,
                                   AdapterStatus.FAILED_PERMANENT):
                return fallback
            if fallback.status is AdapterStatus.CAPABILITY_MISSING:
                # Both primary and (disabled) fallback unavailable.
                return primary
            value = fallback.value
            descriptors = value.descriptors
            problems.extend(value.quality_problems)
            pages_fetched = 1
            fallback_used = True
        else:
            descriptors = primary.value.descriptors
            problems.extend(primary.value.quality_problems)
            pages_fetched = primary.value.pages_fetched

        objects: list[FetchedEvidenceCandidate] = []
        fetch_failures = 0
        for descriptor in descriptors:
            fetched = self.fetch_object(subject, descriptor)
            if fetched.status is not AdapterStatus.SUCCEEDED:
                fetch_failures += 1
                problems.append(AdapterProblem(
                    code=(
                        fetched.problem.code if fetched.problem is not None
                        else "blob_fetch_failed"
                    ),
                    safe_message="failed to fetch evidence blob",
                    retryable=False,
                ))
                continue
            obj = fetched.value
            objects.append(FetchedEvidenceCandidate(
                locator_kind="oci_descriptor",
                source_locator_digest=descriptor.digest,
                content_digest=obj.content_digest,
                media_type=obj.media_type,
                artifact_type=descriptor.artifact_type,
                raw_bytes=obj.content,
                discovery_method=descriptor.discovery_method,
                annotations=dict(descriptor.annotations),
            ))

        authority = SnapshotAuthority.AUTHORITATIVE
        if problems or fetch_failures:
            authority = SnapshotAuthority.PARTIAL
        records_seen = len(descriptors)
        return AdapterResult.success(EvidenceSourceCollection(
            subject=subject,
            adapter_id=self.descriptor.adapter_id,
            binding_fingerprint=binding_fingerprint,
            authority=authority,
            objects=tuple(objects),
            quality=tuple(problems),
            pages_fetched=pages_fetched,
            records_seen=records_seen,
        ), warnings=(
            ("referrers_tag_fallback_used",) if fallback_used else ()
        ))

    # -- Registry presence ---------------------------------------------------

    def check_presence(self, subject: Any) -> AdapterResult[PresenceFact]:
        """Check whether an authorized artifact digest is present in the
        bound repository.

        ``404`` is a definitive ``absent``; other transport failures are
        stable failures (never a false absence).  A subject bound to a
        different repository or with a non-canonical digest fails closed.
        """
        subject = self._require_subject(subject, "check_presence")
        try:
            self._transport.get_manifest(f"sha256:{subject.digest_hex}")
        except OciTransportError as exc:
            if exc.status == 404:
                return AdapterResult.success(PresenceFact(
                    repository_uri=subject.repository_uri,
                    digest_hex=subject.digest_hex,
                    present=False, reason="absent",
                ))
            return _transport_failure(exc)
        return AdapterResult.success(PresenceFact(
            repository_uri=subject.repository_uri,
            digest_hex=subject.digest_hex,
            present=True, reason="present",
        ))

    # -- Object fetch ---------------------------------------------------------

    def fetch_object(
        self,
        subject: Any,
        descriptor: DiscoveredObjectDescriptor,
    ) -> AdapterResult[FetchedEvidenceObject]:
        """Fetch one discovered evidence object through a public method.

        The engine never reads this adapter's private client/transport
        attributes; it calls :meth:`fetch_object` with a canonical descriptor
        from the discovery batch.  The transport verifies the content digest
        during the fetch (manifest/blob digest check); ``content_digest`` is
        recomputed here so a tampered object is rejected before it reaches the
        engine.  Object/size bounds remain the transport's server-fixed ones.
        """
        subject = self._require_subject(subject, "fetch_object")
        if not isinstance(descriptor, DiscoveredObjectDescriptor):
            raise AdapterContractError(
                "fetch_object requires a DiscoveredObjectDescriptor"
            )
        if descriptor.discovery_method not in ("oci_referrers", "cosign_legacy"):
            raise AdapterContractError(
                "fetch_object descriptor has an unknown discovery method"
            )
        blob_raw, blob_media_type, fetch_error = self._client.fetch_evidence_blob(
            descriptor.digest, self._repository_uri,
            expected_media_type=descriptor.media_type,
            expected_size=descriptor.size_bytes,
        )
        if fetch_error or blob_raw is None:
            return _failure_for_code(fetch_error or "provider_request_failed")
        effective_media_type = blob_media_type or descriptor.media_type
        if (
            descriptor.size_bytes is not None
            and normalize_media_type(effective_media_type)
            == normalize_media_type(descriptor.media_type)
            and len(blob_raw) != descriptor.size_bytes
        ):
            # Direct-form defense in depth: when the delivered bytes carry
            # the descriptor's own media type they must also match its size
            # (layered forms were already cross-checked by the client).
            return AdapterResult.permanent_failure(
                "descriptor_size_mismatch",
                "Referrer size did not match its descriptor",
            )
        return AdapterResult.success(FetchedEvidenceObject(
            descriptor=descriptor,
            content=blob_raw,
            media_type=blob_media_type or descriptor.media_type,
            content_digest=f"sha256:{hashlib.sha256(blob_raw).hexdigest()}",
        ))