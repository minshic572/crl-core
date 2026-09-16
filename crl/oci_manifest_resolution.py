"""Generic OCI Manifest/Index resolution semantics — P2-C (P2 design §6.3/§6.4).

Pure validation layer for one OCI Distribution manifest response.  No
network, no database, no transport, no configuration (the caller supplies
already-fetched bytes plus the response headers it wants cross-checked).

Frozen P2-C semantics implemented here:

- Every accepted Manifest/Index body is size- and media-type-bounded and
  SHA-256 recomputed.  A digest request must match the requested digest; a
  declared ``Docker-Content-Digest`` must be canonical and equal the body
  digest.  Tag resolution establishes exactly one complete body digest or
  fails without any import.
- Index expansion is at most one level.  Each child descriptor must carry a
  full lowercase sha256 digest, a non-negative bounded size, an allowed
  Manifest media type and bounded os/architecture/variant fields.  Children
  are processed deterministically by (os, architecture, variant, digest).
  A malformed/duplicate child descriptor never aborts the whole expansion —
  it is reported as a stable problem so the caller can mark the snapshot
  partial (an incomplete child set can never be authoritative).  Truncation
  to the effective child limit is likewise reported, never silent.

All error messages are value-free: they carry stable codes and fixed text,
never response bodies, digests-under-test beyond bounded prefixes, URLs or
credential material.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any

# Full lowercase sha256 hex and the prefixed digest form.
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

# The only top-level object media types generic OCI target resolution
# accepts (OCI Image Manifest and OCI Image Index — P2 design §6.1;
# P2-H adds Docker Schema 2 Manifest plus Manifest List v2 one level).
MEDIA_TYPE_OCI_MANIFEST = "application/vnd.oci.image.manifest.v1+json"
MEDIA_TYPE_OCI_INDEX = "application/vnd.oci.image.index.v1+json"
MEDIA_TYPE_DOCKER_MANIFEST = "application/vnd.docker.distribution.manifest.v2+json"
MEDIA_TYPE_DOCKER_LIST = "application/vnd.docker.distribution.manifest.list.v2+json"
TOP_LEVEL_MEDIA_TYPES = frozenset({
    MEDIA_TYPE_OCI_MANIFEST,
    MEDIA_TYPE_OCI_INDEX,
    MEDIA_TYPE_DOCKER_MANIFEST,
    MEDIA_TYPE_DOCKER_LIST,
})

# Docker Schema 1 forms are never accepted — response-side unsupported
# fail-closed (P2-H §2.1/§2.4 M-7).  They are absent from every allowlist so
# resolution raises unexpected_manifest_media_type without any import.
SCHEMA1_MEDIA_TYPES = frozenset({
    "application/vnd.docker.distribution.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v1+prettyjws",
})

# Child descriptors of an index must point at a Manifest (never another
# Index — nested indexes are isolated as unsupported by the caller when the
# fetched child turns out to be an Index).
CHILD_MANIFEST_MEDIA_TYPES = frozenset({
    MEDIA_TYPE_OCI_MANIFEST,
    "application/vnd.oci.artifact.manifest.v1+json",
    MEDIA_TYPE_DOCKER_MANIFEST,
})

# Absolute hard limit on expanded index children (P2 design §6.3); the
# target's configured max_index_children may only lower it.
HARD_MAX_INDEX_CHILDREN = 64

# Bounded platform fields.
_PLATFORM_FIELD_MAX = 128

# Descriptor size bound mirror (contract-level guard; the transport applies
# its own operational byte bound on every fetch).
_MAX_DESCRIPTOR_SIZE_BYTES = 2 * 1024 ** 3


class OciManifestResolutionError(ValueError):
    """A stable, value-free OCI manifest resolution failure."""

    def __init__(self, code: str, message: str):
        self.code = code
        super().__init__(message)


def _is_full_sha256_hex(value: Any) -> bool:
    return isinstance(value, str) and bool(_SHA256_HEX_RE.match(value))


def normalize_media_type(content_type: str | None) -> str:
    """Lowercased ``type/subtype`` of a Content-Type value (parameters and
    whitespace stripped); ``""`` when missing/empty."""
    base = (content_type or "").split(";", 1)[0].strip().lower()
    return base


@dataclass(slots=True, frozen=True)
class ConfigEnrichment:
    """Bounded config-blob companion for one Schema 2 single manifest.

    ``status`` is ``ok`` (with parsed ``os``/``architecture``, either may be
    None when absent), ``unavailable`` (bounded blob GET failed) or
    ``mismatch`` (blob bytes disagree with the config descriptor).  The
    batch consumer maps unavailable/mismatch plus ok-without-platform to the
    frozen DQ codes; absence of enrichment means no M-2/M-3 handling.
    """

    status: str
    os: str | None = None
    architecture: str | None = None


@dataclass(slots=True, frozen=True)
class ResolvedOciObject:
    """One completely verified top-level Manifest/Index response."""

    digest: str            # full "sha256:<64hex>" of the body
    media_type: str        # normalized response media type (honest original)
    size_bytes: int
    document: dict         # parsed JSON body (dict)
    kind: str              # "manifest" | "index"
    config_enrichment: ConfigEnrichment | None = None

    def __post_init__(self) -> None:
        if self.kind not in ("manifest", "index"):
            raise OciManifestResolutionError(
                "invalid_resolved_kind", "resolved object kind is invalid",
            )


@dataclass(slots=True, frozen=True)
class IndexChild:
    """One validated index child descriptor (deterministic order key)."""

    digest: str            # full "sha256:<64hex>"
    media_type: str
    size_bytes: int
    os: str | None
    architecture: str | None
    variant: str | None


def resolve_manifest_response(
    raw: bytes,
    *,
    content_type: str | None,
    docker_content_digest: str | None = None,
    requested_digest: str | None = None,
    max_bytes: int,
) -> ResolvedOciObject:
    """Validate one manifest/index GET response body completely.

    Order of checks (each fail-closed, value-free):

    1. non-empty body within *max_bytes*;
    2. normalized Content-Type in :data:`TOP_LEVEL_MEDIA_TYPES` (P2-H: OCI
       plus Docker Schema 2; Schema 1 and unknown fail closed);
    3. SHA-256 recomputation over the exact bytes;
    4. requested-digest equality (digest requests only);
    5. declared ``Docker-Content-Digest`` canonicality + equality; P2-H tag
       branch (``requested_digest is None``) for Docker media types requires
       the header present and equal — OCI tag history is preserved;
    6. strict JSON object parse;
    7. kind derivation (Index/List requires a ``manifests`` array);
    8. P2-H Docker Schema 2 descriptor cross-checks (config/layers).

    Raises :class:`OciManifestResolutionError` with a stable code on any
    failure — the caller must then import nothing and advance nothing.
    """
    if not isinstance(raw, bytes) or not raw:
        raise OciManifestResolutionError(
            "empty_manifest_response", "registry returned an empty manifest body",
        )
    if len(raw) > max_bytes:
        raise OciManifestResolutionError(
            "manifest_too_large", "registry manifest exceeded the size bound",
        )

    media_type = normalize_media_type(content_type)
    if media_type not in TOP_LEVEL_MEDIA_TYPES:
        raise OciManifestResolutionError(
            "unexpected_manifest_media_type",
            "registry manifest had an unexpected media type",
        )

    digest = f"sha256:{hashlib.sha256(raw).hexdigest()}"

    if requested_digest is not None:
        if not (
            isinstance(requested_digest, str)
            and requested_digest.startswith("sha256:")
            and _is_full_sha256_hex(requested_digest[7:])
        ):
            raise OciManifestResolutionError(
                "invalid_requested_digest",
                "requested digest is not a full sha256 digest",
            )
        if requested_digest != digest:
            raise OciManifestResolutionError(
                "digest_mismatch",
                "registry manifest body did not match the requested digest",
            )

    if docker_content_digest:
        dcd = docker_content_digest.strip().lower()
        if not dcd.startswith("sha256:") or not _is_full_sha256_hex(dcd[7:]):
            raise OciManifestResolutionError(
                "invalid_docker_content_digest",
                "declared Docker-Content-Digest is not canonical",
            )
        if dcd != digest:
            raise OciManifestResolutionError(
                "digest_mismatch",
                "declared Docker-Content-Digest did not match the body digest",
            )
    elif requested_digest is None and media_type in (
        MEDIA_TYPE_DOCKER_MANIFEST,
        MEDIA_TYPE_DOCKER_LIST,
    ):
        # P2-H §2.2 tag branch for Docker Subjects: no pre-check of
        # request-vs-response; the response MUST carry a valid header equal
        # to the body digest, else fail closed without any import.
        raise OciManifestResolutionError(
            "digest_mismatch",
            "Docker tag response carried no Docker-Content-Digest",
        )

    try:
        document = json.loads(raw.decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise OciManifestResolutionError(
            "invalid_manifest_json", "manifest body is not valid UTF-8 JSON",
        ) from None
    if not isinstance(document, dict):
        raise OciManifestResolutionError(
            "invalid_manifest_json", "manifest body must be a JSON object",
        )

    if media_type in (MEDIA_TYPE_OCI_INDEX, MEDIA_TYPE_DOCKER_LIST):
        kind = "index"
    else:
        kind = "manifest"
    if kind == "index" and not isinstance(document.get("manifests"), list):
        raise OciManifestResolutionError(
            "invalid_index_shape", "OCI index body has no manifests array",
        )
    if media_type == MEDIA_TYPE_DOCKER_MANIFEST:
        _validate_docker_schema2_manifest(document)
    elif media_type == MEDIA_TYPE_DOCKER_LIST:
        _validate_docker_manifest_list(document)

    return ResolvedOciObject(
        digest=digest,
        media_type=media_type,
        size_bytes=len(raw),
        document=document,
        kind=kind,
    )


def _require_descriptor_digest(value: Any) -> str:
    if not (
        isinstance(value, str)
        and value.startswith("sha256:")
        and _is_full_sha256_hex(value[7:])
    ):
        raise OciManifestResolutionError(
            "malformed_descriptor", "descriptor digest is malformed",
        )
    return value


def _require_descriptor_size(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) \
            or value < 0 or value > _MAX_DESCRIPTOR_SIZE_BYTES:
        raise OciManifestResolutionError(
            "malformed_descriptor", "descriptor size is malformed",
        )
    return value


def _validate_docker_schema2_manifest(document: dict) -> None:
    """Cross-check one Docker Schema 2 manifest (fail-closed, value-free).

    Requires schemaVersion 2, a well-formed config descriptor and a layers
    array whose entries each carry digest/size/mediaType.  Any drift raises
    the existing stable codes (malformed_descriptor / unexpected_media_type).
    """
    if document.get("schemaVersion") != 2:
        raise OciManifestResolutionError(
            "malformed_descriptor", "Docker manifest schemaVersion is invalid",
        )
    config = document.get("config")
    if not isinstance(config, dict):
        raise OciManifestResolutionError(
            "malformed_descriptor", "Docker manifest config is malformed",
        )
    _require_descriptor_digest(config.get("digest"))
    _require_descriptor_size(config.get("size"))
    if not isinstance(config.get("mediaType"), str) or not config.get("mediaType"):
        raise OciManifestResolutionError(
            "unexpected_media_type", "Docker config media type is invalid",
        )
    layers = document.get("layers")
    if not isinstance(layers, list):
        raise OciManifestResolutionError(
            "malformed_descriptor", "Docker manifest layers are malformed",
        )
    for entry in layers:
        if not isinstance(entry, dict):
            raise OciManifestResolutionError(
                "malformed_descriptor", "Docker layer descriptor is malformed",
            )
        _require_descriptor_digest(entry.get("digest"))
        _require_descriptor_size(entry.get("size"))
        if not isinstance(entry.get("mediaType"), str) or not entry.get("mediaType"):
            raise OciManifestResolutionError(
                "unexpected_media_type", "Docker layer media type is invalid",
            )


def _validate_docker_manifest_list(document: dict) -> None:
    """Cross-check one Docker Manifest List v2 (fail-closed, value-free)."""
    if document.get("schemaVersion") != 2:
        raise OciManifestResolutionError(
            "malformed_descriptor", "Docker manifest list schemaVersion is invalid",
        )
    manifests = document.get("manifests")
    if not isinstance(manifests, list):
        raise OciManifestResolutionError(
            "invalid_index_shape", "Docker manifest list has no manifests array",
        )
    for entry in manifests:
        if not isinstance(entry, dict):
            raise OciManifestResolutionError(
                "malformed_descriptor", "Docker list child is malformed",
            )
        _require_descriptor_digest(entry.get("digest"))
        _require_descriptor_size(entry.get("size"))
        if not isinstance(entry.get("mediaType"), str) or not entry.get("mediaType"):
            raise OciManifestResolutionError(
                "unexpected_media_type", "Docker list child media type is invalid",
            )


def derive_config_enrichment(
    *,
    manifest_media_type: str,
    manifest_kind: str,
    manifest_document: dict,
    blob_bytes: bytes | None,
    blob_error: str | None,
) -> ConfigEnrichment | None:
    """Derive the frozen ok/unavailable/mismatch companion (P2-H §2.4).

    Only Schema 2 single manifests (non-list/index) with a well-formed
    config descriptor participate; every other shape returns None (no
    M-2/M-3 handling).  ``blob_error`` non-None means unavailable;
    ``blob_bytes`` None means unavailable; digest/size/media disagreement
    means mismatch; otherwise ok with bounded os/architecture (None when
    absent).
    """
    if manifest_media_type != MEDIA_TYPE_DOCKER_MANIFEST:
        return None
    if manifest_kind != "manifest":
        return None
    config = manifest_document.get("config") if isinstance(manifest_document, dict) else None
    if not isinstance(config, dict):
        return None
    try:
        _require_descriptor_digest(config.get("digest"))
        _require_descriptor_size(config.get("size"))
    except OciManifestResolutionError:
        return None
    if blob_error is not None or blob_bytes is None:
        return ConfigEnrichment(status="unavailable")
    import hashlib as _hashlib
    import json as _json

    computed = f"sha256:{_hashlib.sha256(blob_bytes).hexdigest()}"
    declared = str(config.get("digest") or "").strip().lower()
    if computed != declared or len(blob_bytes) != int(config.get("size") or -1):
        return ConfigEnrichment(status="mismatch")
    try:
        payload = _json.loads(blob_bytes.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return ConfigEnrichment(status="mismatch")
    if not isinstance(payload, dict):
        return ConfigEnrichment(status="mismatch")
    raw_os = payload.get("os")
    raw_arch = payload.get("architecture")
    try:
        parsed_os = _platform_field(raw_os)
        parsed_arch = _platform_field(raw_arch)
    except OciManifestResolutionError:
        return ConfigEnrichment(status="mismatch")
    return ConfigEnrichment(status="ok", os=parsed_os, architecture=parsed_arch)


def _platform_field(value: Any) -> str | None:
    """Bounded platform field: ``None`` allowed, otherwise a non-empty,
    control-character-free string without surrounding whitespace."""
    if value is None:
        return None
    if not isinstance(value, str) or not value:
        raise OciManifestResolutionError(
            "malformed_index_child_platform",
            "index child platform field is malformed",
        )
    if len(value) > _PLATFORM_FIELD_MAX:
        raise OciManifestResolutionError(
            "malformed_index_child_platform",
            "index child platform field exceeds the length bound",
        )
    if any(ord(ch) < 0x20 for ch in value) or value.strip() != value:
        raise OciManifestResolutionError(
            "malformed_index_child_platform",
            "index child platform field contains control characters or "
            "surrounding whitespace",
        )
    return value


@dataclass(slots=True, frozen=True)
class IndexExpansion:
    """Deterministic result of a one-level index expansion."""

    children: tuple[IndexChild, ...]
    problems: tuple[str, ...]   # stable problem codes (partial authority)
    truncated: bool


def expand_index_children(
    document: dict,
    *,
    include_children: bool,
    max_children: int,
) -> IndexExpansion:
    """Expand one validated OCI Index document's child descriptors.

    - ``include_children=False`` imports only the Index itself (zero children,
      never an implicit host-platform selection).
    - Each descriptor must carry a full lowercase sha256 digest, a non-negative
      bounded size, an allowed Manifest media type and bounded platform
      fields; a malformed descriptor is excluded AND reported as a stable
      problem (never silently dropped, never fatal for the other children).
    - Duplicate child digests keep the first occurrence after deterministic
      ordering and are reported as ``duplicate_index_child``.
    - Children beyond min(max_children, HARD_MAX_INDEX_CHILDREN) are truncated
      deterministically and reported as ``index_children_limit_exceeded``.
    """
    if include_children:
        if not isinstance(max_children, int) or isinstance(max_children, bool) \
                or max_children < 1:
            raise OciManifestResolutionError(
                "invalid_index_children_limit",
                "configured index children limit is invalid",
            )
    manifests = document.get("manifests") if isinstance(document, dict) else None
    if manifests is None or not isinstance(manifests, list):
        raise OciManifestResolutionError(
            "invalid_index_shape", "OCI index body has no manifests array",
        )
    if not include_children:
        return IndexExpansion(children=(), problems=(), truncated=False)

    limit = min(max_children, HARD_MAX_INDEX_CHILDREN)
    candidates: list[IndexChild] = []
    problems: list[str] = []
    for desc in manifests:
        if not isinstance(desc, dict):
            problems.append("malformed_index_child")
            continue
        digest = desc.get("digest")
        if not (
            isinstance(digest, str)
            and digest.startswith("sha256:")
            and _is_full_sha256_hex(digest[7:])
        ):
            problems.append("malformed_index_child")
            continue
        media_type = normalize_media_type(desc.get("mediaType"))
        if media_type not in CHILD_MANIFEST_MEDIA_TYPES:
            problems.append("malformed_index_child_media_type")
            continue
        size = desc.get("size")
        if isinstance(size, bool) or not isinstance(size, int) \
                or size < 0 or size > _MAX_DESCRIPTOR_SIZE_BYTES:
            problems.append("malformed_index_child_size")
            continue
        platform = desc.get("platform")
        if platform is not None and not isinstance(platform, dict):
            problems.append("malformed_index_child_platform")
            continue
        platform = platform or {}
        try:
            child_os = _platform_field(platform.get("os"))
            child_arch = _platform_field(platform.get("architecture"))
            child_variant = _platform_field(platform.get("variant"))
        except OciManifestResolutionError:
            problems.append("malformed_index_child_platform")
            continue
        candidates.append(IndexChild(
            digest=digest,
            media_type=media_type,
            size_bytes=size,
            os=child_os,
            architecture=child_arch,
            variant=child_variant,
        ))

    # Deterministic order: os, architecture, variant, digest.
    candidates.sort(key=lambda c: (
        c.os or "", c.architecture or "", c.variant or "", c.digest,
    ))

    # Duplicates (after ordering, keeping the first occurrence).
    deduped: list[IndexChild] = []
    seen: set[str] = set()
    duplicate_seen = False
    for child in candidates:
        if child.digest in seen:
            duplicate_seen = True
            continue
        seen.add(child.digest)
        deduped.append(child)
    if duplicate_seen:
        problems.append("duplicate_index_child")

    truncated = len(deduped) > limit
    if truncated:
        problems.append("index_children_limit_exceeded")
        deduped = deduped[:limit]

    return IndexExpansion(
        children=tuple(deduped),
        # Deterministic problem order (first-occurrence, de-duplicated).
        problems=tuple(dict.fromkeys(problems)),
        truncated=truncated,
    )


def referrers_tag_for_digest(digest_hex: str) -> str:
    """The standard OCI Distribution 1.1 referrers tag for a subject digest."""
    if not _is_full_sha256_hex(digest_hex):
        raise OciManifestResolutionError(
            "invalid_subject_digest", "subject digest is not a full sha256 hex",
        )
    return f"sha256-{digest_hex}"
