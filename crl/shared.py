"""
Shared identifiers and common helpers for the control plane.

- _stable_id: deterministic, 64-char SHA-256 prefixed ID
- _oci_repository_uri: canonical OCI URI from a base URL and repository name
- _utcnow: UTC RFC 3339 timestamp
- _json_str: safe JSON serialisation
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit


# Length bounds for canonical OCI path segments.  Shared so Project/
# Repository validation and the API's exact ``repositoryUri`` filter use
# exactly the same limits and cannot drift.
_MAX_OCI_SEGMENT_LEN = 128
_MAX_OCI_REPOSITORY_NAME_LEN = 1024

# ---------------------------------------------------------------------------
# Upstream repository path validation (docs/design/
# verify-upstream-registry-repository-input.md §5)
# ---------------------------------------------------------------------------
#
# The client-declared ``repositoryPath`` is the ONLY client-controlled string
# that ever reaches the upstream OCI ``<name>``.  It is validated by this one
# shared production function from the API/queue, the eligibility default
# inference and the Worker pre-flight — callers never copy the grammar.

_MAX_UPSTREAM_REPOSITORY_PATH_BYTES = 512
_MAX_UPSTREAM_REPOSITORY_SEGMENTS = 32
_MAX_UPSTREAM_REPOSITORY_SEGMENT_BYTES = 128

# Conservative OCI repository-name subset fixed by the design:
#   segment := [a-z0-9]+(?:[._-][a-z0-9]+)*
#   path    := segment(?:/segment)*
_UPSTREAM_SEGMENT_RE = re.compile(r"^[a-z0-9]+(?:[._-][a-z0-9]+)*$")

# Stable error codes — see the design §5.  HTTP messages never echo the raw
# invalid input.
UPSTREAM_REPOSITORY_PATH_REQUIRED = "repository_path_required"
UPSTREAM_REPOSITORY_PATH_INVALID_TYPE = "repository_path_invalid_type"
UPSTREAM_REPOSITORY_PATH_TOO_LONG = "repository_path_too_long"
UPSTREAM_REPOSITORY_PATH_TOO_MANY_SEGMENTS = "repository_path_too_many_segments"
UPSTREAM_REPOSITORY_PATH_INVALID_SEGMENT = "repository_path_invalid_segment"
UPSTREAM_REPOSITORY_PATH_NOT_LOWERCASE = "repository_path_not_lowercase"
UPSTREAM_REPOSITORY_PATH_CONTROL_CHARACTER = "repository_path_control_character"
UPSTREAM_REPOSITORY_PATH_URI_FORBIDDEN = "repository_path_uri_forbidden"
UPSTREAM_REPOSITORY_PATH_REGISTRY_PREFIX_FORBIDDEN = (
    "repository_path_registry_prefix_forbidden"
)
UPSTREAM_REPOSITORY_PATH_TAG_FORBIDDEN = "repository_path_tag_forbidden"
UPSTREAM_REPOSITORY_PATH_DIGEST_FORBIDDEN = "repository_path_digest_forbidden"


class UpstreamRepositoryPathError(ValueError):
    """A ``repositoryPath`` failed the shared upstream validator.

    ``code`` carries the stable design error code; the message is sanitized
    and never echoes the raw (possibly malicious) input.
    """

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def _registry_hostname(configured_registry: str) -> str:
    """Extract the bare hostname from a config ``host[:port]`` registry.

    Never raises: the caller already validated the registry value, and even a
    degraded authority must not allow the prefix check to be skipped (failing
    closed to an empty hostname simply disables the exact-match sub-check, the
    generic dot/localhost checks below still run).
    """
    try:
        parsed = urlsplit(f"https://{configured_registry}")
        hostname = parsed.hostname
        if hostname:
            return hostname
    except ValueError:
        pass
    if ":" in configured_registry:
        host = configured_registry.rsplit(":", 1)[0]
        if host.startswith("[") and host.endswith("]"):
            return host[1:-1]
        return host
    return configured_registry


def validate_upstream_repository_path(
    value: object,
    *,
    configured_registry: str | None = None,
) -> str:
    """Validate a client-declared upstream ``repositoryPath`` (design §5).

    Returns the input string unchanged on success (no case folding, no URL
    decode, no Unicode normalization, no ``library/`` expansion, no
    registry-specific rewrite, no silent trim — ``" library/python "`` is
    rejected, never repaired).  Raises :class:`UpstreamRepositoryPathError`
    carrying a stable design error code otherwise.

    *configured_registry* is the server-fixed ``host[:port]`` authority of the
    upstream entry when known (API/Worker); it is ``None`` for the Artifact
    default inference where no registry has been chosen yet.  The configured
    registry enables the exact registry-prefix rejection; the generic dot /
    ``localhost`` prefix checks always run.
    """
    if not isinstance(value, str):
        raise UpstreamRepositoryPathError(
            UPSTREAM_REPOSITORY_PATH_INVALID_TYPE,
            "upstream repository path must be a string",
        )
    if not value:
        raise UpstreamRepositoryPathError(
            UPSTREAM_REPOSITORY_PATH_REQUIRED,
            "upstream repository path is required",
        )
    # A whitespace-only value is "empty after trim" and must never be silently
    # repaired — reject it as required rather than trimming it.
    if not value.strip():
        raise UpstreamRepositoryPathError(
            UPSTREAM_REPOSITORY_PATH_REQUIRED,
            "upstream repository path must not be blank",
        )
    if len(value.encode("utf-8")) > _MAX_UPSTREAM_REPOSITORY_PATH_BYTES:
        raise UpstreamRepositoryPathError(
            UPSTREAM_REPOSITORY_PATH_TOO_LONG,
            "upstream repository path exceeds 512 UTF-8 bytes",
        )

    for ch in value:
        if ord(ch) < 0x20 or ch == "\x7f" or ch.isspace():
            raise UpstreamRepositoryPathError(
                UPSTREAM_REPOSITORY_PATH_CONTROL_CHARACTER,
                "upstream repository path contains whitespace or control "
                "characters",
            )

    # URI / reference injection families, checked before the character set so
    # the stable codes match the design's intent.
    if "://" in value:
        raise UpstreamRepositoryPathError(
            UPSTREAM_REPOSITORY_PATH_URI_FORBIDDEN,
            "upstream repository path must not contain a URI scheme",
        )
    if "%" in value:
        raise UpstreamRepositoryPathError(
            UPSTREAM_REPOSITORY_PATH_URI_FORBIDDEN,
            "upstream repository path must not contain percent-encoding",
        )
    if "\\" in value:
        raise UpstreamRepositoryPathError(
            UPSTREAM_REPOSITORY_PATH_URI_FORBIDDEN,
            "upstream repository path must not contain backslashes",
        )
    if "[" in value or "]" in value:
        raise UpstreamRepositoryPathError(
            UPSTREAM_REPOSITORY_PATH_URI_FORBIDDEN,
            "upstream repository path must not contain IPv6/host syntax",
        )

    if any(ch in "ABCDEFGHIJKLMNOPQRSTUVWXYZ" for ch in value):
        raise UpstreamRepositoryPathError(
            UPSTREAM_REPOSITORY_PATH_NOT_LOWERCASE,
            "upstream repository path must be lowercase",
        )

    if value.startswith("sha256:") or "@sha256:" in value:
        raise UpstreamRepositoryPathError(
            UPSTREAM_REPOSITORY_PATH_DIGEST_FORBIDDEN,
            "upstream repository path must not contain a digest reference",
        )
    if "@" in value:
        raise UpstreamRepositoryPathError(
            UPSTREAM_REPOSITORY_PATH_DIGEST_FORBIDDEN,
            "upstream repository path must not contain userinfo or a digest "
            "reference",
        )
    if ":" in value:
        first_segment = value.split("/", 1)[0]
        if ":" in first_segment:
            raise UpstreamRepositoryPathError(
                UPSTREAM_REPOSITORY_PATH_REGISTRY_PREFIX_FORBIDDEN,
                "upstream repository path must not start with a registry "
                "authority",
            )
        raise UpstreamRepositoryPathError(
            UPSTREAM_REPOSITORY_PATH_TAG_FORBIDDEN,
            "upstream repository path must not contain a tag reference",
        )

    if any(ch not in "abcdefghijklmnopqrstuvwxyz0123456789._-" and ch != "/"
           for ch in value):
        raise UpstreamRepositoryPathError(
            UPSTREAM_REPOSITORY_PATH_URI_FORBIDDEN,
            "upstream repository path contains disallowed characters",
        )

    if value.startswith("/") or value.endswith("/") or "//" in value:
        raise UpstreamRepositoryPathError(
            UPSTREAM_REPOSITORY_PATH_INVALID_SEGMENT,
            "upstream repository path must not have leading/trailing or "
            "repeated slashes",
        )

    segments = value.split("/")
    if len(segments) > _MAX_UPSTREAM_REPOSITORY_SEGMENTS:
        raise UpstreamRepositoryPathError(
            UPSTREAM_REPOSITORY_PATH_TOO_MANY_SEGMENTS,
            f"upstream repository path exceeds {_MAX_UPSTREAM_REPOSITORY_SEGMENTS} "
            "segments",
        )
    for segment in segments:
        if not segment:
            raise UpstreamRepositoryPathError(
                UPSTREAM_REPOSITORY_PATH_INVALID_SEGMENT,
                "upstream repository path contains an empty segment",
            )
        if len(segment.encode("utf-8")) > _MAX_UPSTREAM_REPOSITORY_SEGMENT_BYTES:
            raise UpstreamRepositoryPathError(
                UPSTREAM_REPOSITORY_PATH_INVALID_SEGMENT,
                f"upstream repository path segment exceeds "
                f"{_MAX_UPSTREAM_REPOSITORY_SEGMENT_BYTES} bytes",
            )
        if not _UPSTREAM_SEGMENT_RE.fullmatch(segment):
            raise UpstreamRepositoryPathError(
                UPSTREAM_REPOSITORY_PATH_INVALID_SEGMENT,
                "upstream repository path contains an invalid segment",
            )

    first = segments[0]
    if "." in first:
        raise UpstreamRepositoryPathError(
            UPSTREAM_REPOSITORY_PATH_REGISTRY_PREFIX_FORBIDDEN,
            "upstream repository path must not start with a host-like segment",
        )
    if first == "localhost":
        raise UpstreamRepositoryPathError(
            UPSTREAM_REPOSITORY_PATH_REGISTRY_PREFIX_FORBIDDEN,
            "upstream repository path must not start with a host-like segment",
        )
    if configured_registry is not None:
        configured_host = _registry_hostname(configured_registry)
        if configured_host and first == configured_host:
            raise UpstreamRepositoryPathError(
                UPSTREAM_REPOSITORY_PATH_REGISTRY_PREFIX_FORBIDDEN,
                "upstream repository path must not repeat the configured "
                "registry host",
            )

    return value


def infer_upstream_repository_default(
    repository_uri: str,
    harbor_origin: str,
) -> dict[str, Any]:
    """Derive the deterministic ``strip-harbor-project`` default suggestion.

    Pure, zero-write, zero-network (design §6): parses the Artifact's stored
    canonical Repository URI, confirms the authority equals the server-fixed
    Harbor origin, drops exactly the first (Harbor Project) path segment and
    re-validates the remainder with the shared validator.  The result is an
    unauthorised UI suggestion — it never authorizes an Operation, never skips
    payload validation and never writes an Origin.

    Returns:
        ``{"method": "strip-harbor-project", "status": "suggested",
        "defaultRepositoryPath": str}`` on success, or
        ``{"method": "strip-harbor-project", "status": "unavailable",
        "reasonCode": "repository_inference_unavailable",
        "defaultRepositoryPath": None}`` on any failure.
    """
    base: dict[str, Any] = {
        "method": "strip-harbor-project",
        "defaultRepositoryPath": None,
    }
    try:
        canonical = parse_canonical_oci_repository_uri(repository_uri)
        parsed = urlsplit(canonical)
        uri_authority = parsed.hostname
        if parsed.port is not None:
            uri_authority = f"{uri_authority}:{parsed.port}"
        origin_parsed = urlsplit(harbor_origin)
        if origin_parsed.scheme not in ("http", "https"):
            return {**base, "status": "unavailable",
                    "reasonCode": "repository_inference_unavailable"}
        origin_authority = origin_parsed.hostname
        if origin_parsed.port is not None:
            origin_authority = f"{origin_authority}:{origin_parsed.port}"
        if not uri_authority or uri_authority != origin_authority:
            return {**base, "status": "unavailable",
                    "reasonCode": "repository_inference_unavailable"}
    except ValueError:
        return {**base, "status": "unavailable",
                "reasonCode": "repository_inference_unavailable"}

    path = parsed.path
    segments = [seg for seg in path.split("/") if seg != ""]
    if len(segments) < 2:
        return {**base, "status": "unavailable",
                "reasonCode": "repository_inference_unavailable"}
    remainder = "/".join(segments[1:])
    if not remainder:
        return {**base, "status": "unavailable",
                "reasonCode": "repository_inference_unavailable"}
    try:
        validate_upstream_repository_path(remainder, configured_registry=None)
    except UpstreamRepositoryPathError:
        return {**base, "status": "unavailable",
                "reasonCode": "repository_inference_unavailable"}

    return {
        "method": "strip-harbor-project",
        "status": "suggested",
        "defaultRepositoryPath": remainder,
    }


def validate_percent_encoding(value: str, subject: str) -> None:
    """Reject any percent-encoding in a canonical OCI identity.

    OCI Project/Repository identity segments are literal path segments: a
    percent-encoded byte is always identity-ambiguous (``%2E`` decodes to
    ``.``, ``%2E%2E`` to ``..``, ``%70`` to ``p``, ``%2F`` to ``/``) and can
    make two different spellings resolve to the same canonical identity.  The
    design contract (compare decoded/normalised segments; reject ``.``/``..``
    and ambiguous encodings) is therefore enforced by rejecting every ``%`` —
    the segment must be the canonical, literal spelling.
    """
    if "%" in value:
        raise ValueError(
            f"{subject} must not contain percent-encoding"
        )


def validate_oci_segment(segment: str, subject: str) -> None:
    """Validate one canonical OCI path segment (no '/').

    Rejects whitespace-padding, empty values, ``.``/``..``, path separators,
    control characters, URI-syntax characters (``\\ ? # @``) and malformed or
    non-canonical percent-encoding.
    """
    if segment != segment.strip():
        raise ValueError(f"{subject} must not have leading or trailing whitespace")
    if not segment:
        raise ValueError(f"{subject} must be a non-empty path segment")
    if segment in (".", ".."):
        raise ValueError(f"{subject} must not be '.' or '..'")
    if "/" in segment or "\\" in segment:
        raise ValueError(f"{subject} must not contain path separators")
    if any(ch.isspace() for ch in segment):
        raise ValueError(f"{subject} must not contain whitespace")
    if any(ord(ch) < 0x20 for ch in segment):
        raise ValueError(f"{subject} contains control characters")
    for ch in "?@#":
        if ch in segment:
            raise ValueError(
                f"{subject} must not contain URI-syntax character '{ch}'"
            )
    validate_percent_encoding(segment, subject)
    if len(segment) > _MAX_OCI_SEGMENT_LEN:
        raise ValueError(
            f"{subject} exceeds maximum segment length of {_MAX_OCI_SEGMENT_LEN}"
        )


def parse_canonical_oci_repository_uri(uri: str) -> str:
    """Strictly parse and canonicalize an ``oci://`` repository URI.

    Accepts only canonical Repository URIs produced by this platform:
    scheme ``oci``, no userinfo, no query/fragment, no leading/trailing or
    repeated slashes, no ``.``/``..`` segments, no control characters and no
    malformed/non-canonical percent-encoding.  The path must contain at least
    a project segment and a repository segment.

    Returns the canonical normalized URI string.  Raises ``ValueError`` for
    any non-conforming input — arbitrary Harbor URLs, userinfo, query,
    fragment, repeated slashes, ``.``/``..`` and illegal percent-encoding are
    all rejected so an exact ``repository_uri = ?`` filter can never be
    bypassed by a look-alike.
    """
    if not isinstance(uri, str) or not uri:
        raise ValueError("repository URI must be a non-empty string")
    parsed = urlsplit(uri)
    if parsed.scheme != "oci":
        raise ValueError(
            f"repository URI scheme must be 'oci', got {parsed.scheme!r}"
        )
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("repository URI must not contain userinfo")
    if not parsed.hostname:
        raise ValueError("repository URI must have an authority")
    if parsed.query:
        raise ValueError("repository URI must not contain a query string")
    if parsed.fragment:
        raise ValueError("repository URI must not contain a fragment")

    path = parsed.path
    if not path.startswith("/"):
        raise ValueError("repository URI path must be absolute")
    rel = path[1:]
    if not rel or rel.endswith("/") or "//" in rel:
        raise ValueError("repository URI path must not be empty or have "
                         "repeated slashes")
    segments = rel.split("/")
    if len(segments) < 2:
        raise ValueError("repository URI must contain a project and a "
                         "repository path segment")
    if len(rel) > _MAX_OCI_REPOSITORY_NAME_LEN:
        raise ValueError(
            f"repository URI path exceeds maximum length of "
            f"{_MAX_OCI_REPOSITORY_NAME_LEN}"
        )
    for seg in segments:
        validate_oci_segment(seg, "repository URI path segment")

    authority = parsed.hostname
    if parsed.port is not None:
        authority = f"{authority}:{parsed.port}"
    # Restore IPv6 brackets — urlsplit strips them from hostname.
    if parsed.hostname and ":" in parsed.hostname:
        authority = authority.replace(parsed.hostname, f"[{parsed.hostname}]", 1)
    return f"oci://{authority}/{rel}"


def stable_id(prefix: str, seed: str) -> str:
    """Derive a deterministic, content-addressed platform ID.

    Uses the full 64-character SHA-256 hex digest — not truncated —
    so the collision resistance matches the hash function.
    """
    digest = hashlib.sha256(seed.encode("utf-8")).hexdigest()
    return f"{prefix}-{digest}"


def oci_repository_uri(harbor_base_url: str, repository_name: str) -> str:
    """Build a canonical OCI repository URI.

    Parses *harbor_base_url* with ``urlsplit`` to extract the
    registry authority (netloc), then composes::

        oci://<authority>/<repository_name>

    Raises ``ValueError`` for invalid or unsafe URLs.
    """
    parsed = urlsplit(harbor_base_url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(
            f"harbor_base_url must be http or https, got {parsed.scheme!r}"
        )
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("harbor_base_url must not contain userinfo")
    if not parsed.hostname:
        raise ValueError("harbor_base_url must have a hostname")
    if parsed.query:
        raise ValueError("harbor_base_url must not contain a query string")
    if parsed.fragment:
        raise ValueError("harbor_base_url must not contain a fragment")

    authority = parsed.hostname
    if parsed.port is not None:
        authority = f"{authority}:{parsed.port}"
    # Restore IPv6 brackets — urlsplit strips them from hostname.
    if parsed.hostname and ":" in parsed.hostname:
        authority = authority.replace(parsed.hostname, f"[{parsed.hostname}]", 1)
    return f"oci://{authority}/{repository_name}"


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


def json_str(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True)


def validate_external_link_href(href: str, allowed_origins: list[str]) -> str | None:
    """Return *href* if it passes origin validation, otherwise None.

    *allowed_origins* is a list of allowed URL origins (scheme://host:port).

    P1-B remediation (audit P2-1): moved verbatim from ``crl.config`` so
    Provider-neutral importers can validate external links without loading
    the configuration implementation; ``crl.config`` re-exports it for
    compatibility.
    """
    try:
        if any(ord(ch) < 0x20 for ch in href):
            return None
        parsed = urlsplit(href)
    except ValueError:
        return None
    if parsed.scheme not in ("http", "https"):
        return None
    if parsed.username is not None or parsed.password is not None:
        return None
    if not parsed.hostname:
        return None
    if parsed.port is not None and (parsed.port < 1 or parsed.port > 65535):
        return None

    # Build the origin for comparison.
    origin = f"{parsed.scheme}://{parsed.hostname}"
    if parsed.port is not None:
        origin += f":{parsed.port}"

    for allowed in allowed_origins:
        if origin == allowed:
            return href
    return None
