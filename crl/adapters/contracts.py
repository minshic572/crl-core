"""Canonical Adapter contracts — P1-A.

Result envelope, snapshot authority, canonical collection batches and the
Adapter Protocols (P1 design §5.3–§6).  This module is a pure contract: it
imports :mod:`crl.models`, :mod:`crl.validation` (shared pure identifier
validators) and :mod:`crl.adapters.capabilities` only — never the database,
HTTP/OCI transports, Provider clients/parsers, configuration or the API
layer (guarded by tests/test_core_provider_boundaries.py).

The batch dataclasses enforce the structural invariants an Adapter must
satisfy *before* leaving its boundary: identity shape (full commit SHAs,
full sha256 digests, canonical URIs), uniqueness, cross-object references,
exact origins and sanitized messages.  Re-validating core identity and
cross-object relations against the database remains the Importer's duty —
an Adapter-supplied batch is never trusted blindly.  Bad *sub-records* are
still isolated as data-quality candidates by the Adapter; batch-level
invariant failures fail the whole batch.

Types quoted in the Adapter Protocols are the canonical P1-D contracts
defined in this module: :class:`AuthorizedArtifactSubject`,
:class:`DiscoveredObjectBatch`, :class:`DiscoveredObjectDescriptor`,
:class:`FetchedEvidenceObject`, :class:`PresenceFact`, the Verification and
Completion request/result dataclasses and the :class:`EvidenceTargetSource`
Protocol.  The Protocol shapes are fixed here so orchestrators can be written
against them.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from enum import Enum
from typing import Generic, Protocol, TypeVar
from urllib.parse import urlsplit


def hashlib_sha256_hex(data: bytes) -> str:
    """Content SHA-256 hex of *data* (shared by contract invariants)."""
    return hashlib.sha256(data).hexdigest()

from ..models import (
    AccessoryObservation,
    Artifact,
    ArtifactTag,
    BuildRun,
    Repository,
    SourceRevision,
    VulnerabilityObservation,
)
from ..validation import (
    validate_commit_sha,
    validate_sha256_digest,
    validate_sha256_digest_hex,
)
from .capabilities import (
    AdapterContractError,
    Availability,
    Capability,
    exact_origin,
    validate_adapter_id,
)

T = TypeVar("T")


# ---------------------------------------------------------------------------
# Shared validation helpers (fail loudly on invariant violations)
# ---------------------------------------------------------------------------

_TARGET_KEY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9:_./-]{0,255}$")
_KIND_TOKEN_RE = re.compile(r"^[a-z][a-z0-9-]{0,63}$")
_CODE_TOKEN_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
# Lowercase state tokens (e.g. ``not_attempted``, ``oci_referrers``).
_STATE_TOKEN_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
# Full lowercase sha256 hex and the ``sha256:<hex>`` prefixed form.
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_SHA256_PREFIXED_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
# Legacy Provider-kind values persisted verbatim (projection compatibility):
# the Harbor parser emits camelCase artifact kinds (``ociImage``,
# ``ociImageIndex``) and dotted accessory types (``cosign.sbom``).  These are
# display/persistence namespace values, not Core-identity tokens, so they use
# their own bounded pattern instead of the strict lowercase contract token.
_PROVIDER_KIND_RE = re.compile(r"^[A-Za-z][A-Za-z0-9._-]{0,127}$")

_MAX_SAFE_MESSAGE = 512
_MAX_DQ_MESSAGE = 1024
_MAX_URL_LENGTH = 2048
_MAX_URI_LENGTH = 1024


def _require_str(value, field_name: str, *, max_length: int) -> str:
    if not isinstance(value, str):
        raise AdapterContractError(f"{field_name} must be a string")
    if not value:
        raise AdapterContractError(f"{field_name} must not be empty")
    if len(value) > max_length:
        raise AdapterContractError(
            f"{field_name} exceeds maximum length of {max_length}"
        )
    if any(ord(ch) < 0x20 for ch in value):
        raise AdapterContractError(f"{field_name} contains control characters")
    return value


def _require_safe_text(value, field_name: str, *, max_length: int) -> str:
    """Require a non-empty, bounded, control-character-free message."""
    return _require_str(value, field_name, max_length=max_length)


# Leak canaries for adapter-produced messages.  These never prove a message
# is safe — they fail closed on the known shapes of credential/header/body/
# local-path material so an adapter cannot smuggle raw exception text,
# response fragments or request context into DQ, logs or API projections.
_LEAK_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?:proxy-)?authorization\s*:", re.I),
     "authorization header material"),
    (re.compile(r"\bbearer\s+[a-z0-9._~+/=-]", re.I),
     "bearer token material"),
    (re.compile(r"(?:set-)?cookie\s*:", re.I), "cookie header material"),
    (re.compile(r"://[^/\s:@]+:[^/\s@]+@"), "userinfo credentials"),
    (re.compile(r"(?<![0-9a-zA-Z.])(?:/Users/|/home/|/tmp/|/private/|/var/|/root/)", re.I),
     "local filesystem path"),
    (re.compile(r"[a-zA-Z]:\\+Users\\", re.I), "local filesystem path"),
    # JSON bodies with credential-looking keys ("token":"...", "password":
    # "..." — including multi-field bodies).
    (re.compile(
        r"\"[a-z0-9_]*(?:token|password|passwd|secret|api[_-]?key)\"\s*:\s*\"",
        re.I,
    ), "response body with credential fields"),
    (re.compile(r"\{[^{}]*\"(?:access_)?token\"\s*:", re.I),
     "response body with token field"),
    # URLs carrying credential-like query parameters.
    (re.compile(
        r"[?&](?:token|access_token|id_token|refresh_token|api[_-]?key|"
        r"apikey|password|passwd|secret|jwt|sig|signature|assertion)=",
        re.I,
    ), "credential-bearing URL query"),
)


def _require_sanitized_text(value, field_name: str, *, max_length: int) -> str:
    """Safe text for Adapter problems, warnings and DQ messages."""
    text = _require_str(value, field_name, max_length=max_length)
    for pattern, description in _LEAK_PATTERNS:
        if pattern.search(text):
            raise AdapterContractError(
                f"{field_name} appears to contain {description} — pass a "
                f"stable code plus a reviewed safe message instead"
            )
    return text


def _require_identifier(value, field_name: str, *, max_length: int = 128) -> str:
    """Require a non-empty bounded identifier without control characters."""
    text = _require_str(value, field_name, max_length=max_length)
    if text.strip() != text:
        raise AdapterContractError(f"{field_name} must not have surrounding whitespace")
    return text


def _require_http_url(value, field_name: str) -> str:
    """Structural http(s) URL check for canonical repository URIs."""
    _require_str(value, field_name, max_length=_MAX_URI_LENGTH)
    try:
        parsed = urlsplit(value)
        port = parsed.port
    except ValueError:
        raise AdapterContractError(f"{field_name} has an invalid host or port")
    if parsed.scheme not in ("http", "https"):
        raise AdapterContractError(f"{field_name} must use http or https")
    if parsed.username is not None or parsed.password is not None:
        raise AdapterContractError(f"{field_name} must not contain userinfo")
    if not parsed.hostname:
        raise AdapterContractError(f"{field_name} must include a hostname")
    if port is not None and not (1 <= port <= 65535):
        raise AdapterContractError(f"{field_name} port out of range: {port}")
    if not parsed.path:
        raise AdapterContractError(f"{field_name} must include a path")
    if parsed.query or parsed.fragment:
        raise AdapterContractError(
            f"{field_name} must not contain a query or fragment"
        )
    return value


def _require_token(value, field_name: str, pattern: re.Pattern[str]) -> str:
    _require_str(value, field_name, max_length=256)
    if not pattern.match(value):
        raise AdapterContractError(
            f"{field_name} must match {pattern.pattern}"
        )
    return value


def validate_target_key(value) -> str:
    if not isinstance(value, str):
        raise AdapterContractError("target_key must be a string")
    if not _TARGET_KEY_RE.match(value):
        raise AdapterContractError(
            "target_key must be 1-256 characters matching "
            "[A-Za-z0-9][A-Za-z0-9:_./-] (e.g. 'gitea:owner/repository')"
        )
    return value


# Evidence discovery-run target keys carry the OCI digest suffix
# (``oci:http://harbor.crl:5080/proj/repo@sha256:<64hex>`` — legacy discovery
# checkpoint/run identity) and the CLI form (``oci:<authority>/<path>@sha256:``
# without the scheme), so ``@`` is an allowed character here.
_EVIDENCE_TARGET_KEY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9:_./@-]{0,511}$")


def validate_evidence_target_key(value) -> str:
    if not isinstance(value, str):
        raise AdapterContractError("evidence target_key must be a string")
    if not _EVIDENCE_TARGET_KEY_RE.match(value):
        raise AdapterContractError(
            "evidence target_key must be 1-512 characters matching "
            "[A-Za-z0-9][A-Za-z0-9:_./@-] "
            "(e.g. 'oci:http://harbor.crl:5080/proj/repo@sha256:<hex>')"
        )
    return value


def _require_int(value, field_name: str, *, minimum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise AdapterContractError(f"{field_name} must be an integer")
    if value < minimum:
        raise AdapterContractError(f"{field_name} must be >= {minimum}")
    return value


def _as_tuple(value, field_name: str, item_type: type) -> tuple:
    if isinstance(value, (str, bytes)):
        raise AdapterContractError(
            f"{field_name} must be an iterable of {item_type.__name__}"
        )
    if not isinstance(value, tuple):
        try:
            value = tuple(value)
        except TypeError:
            raise AdapterContractError(
                f"{field_name} must be an iterable of {item_type.__name__}"
            )
    for item in value:
        if not isinstance(item, item_type):
            raise AdapterContractError(
                f"{field_name} entries must be {item_type.__name__} instances"
            )
    return value


def _require_unique(items: tuple, field_name: str, describe) -> None:
    seen: set = set()
    for item in items:
        key = describe(item)
        if key in seen:
            raise AdapterContractError(
                f"{field_name} contains duplicate canonical identity: {key}"
            )
        seen.add(key)


def _require_canonical_oci_uri(value, field_name: str) -> str:
    _require_str(value, field_name, max_length=_MAX_URI_LENGTH)
    try:
        parsed = urlsplit(value)
        port = parsed.port
    except ValueError:
        raise AdapterContractError(f"{field_name} has an invalid host or port")
    if parsed.scheme != "oci":
        raise AdapterContractError(f"{field_name} must use the oci:// scheme")
    if parsed.username is not None or parsed.password is not None:
        raise AdapterContractError(f"{field_name} must not contain userinfo")
    if not parsed.hostname:
        raise AdapterContractError(f"{field_name} must include a registry host")
    if port is not None and not (1 <= port <= 65535):
        raise AdapterContractError(f"{field_name} port out of range: {port}")
    if parsed.query or parsed.fragment:
        raise AdapterContractError(
            f"{field_name} must not contain a query or fragment"
        )
    if not parsed.path or not parsed.path.startswith("/"):
        raise AdapterContractError(f"{field_name} must include a path")
    return value


def _require_sha256_hex(value, field_name: str) -> str:
    """Require a bounded 64-character lowercase sha256 hex string."""
    if not isinstance(value, str) or not _SHA256_HEX_RE.match(value):
        raise AdapterContractError(
            f"{field_name} must be a 64-character lowercase sha256 hex string"
        )
    return value


def _require_sha256_digest(value, field_name: str) -> str:
    """Require the ``sha256:<64hex>`` prefixed form."""
    if not isinstance(value, str) or not _SHA256_PREFIXED_RE.match(value):
        raise AdapterContractError(
            f"{field_name} must be a full 'sha256:<64 lowercase hex>' digest"
        )
    return value


def _require_state_token(value, field_name: str) -> str:
    _require_str(value, field_name, max_length=64)
    if not _STATE_TOKEN_RE.match(value):
        raise AdapterContractError(
            f"{field_name} must match {_STATE_TOKEN_RE.pattern}"
        )
    return value


def _normalize_annotations(value, field_name: str) -> tuple[tuple[str, str], ...]:
    """Normalize an annotations mapping into a sorted, immutable key-value list.

    Accepts a mapping of ``str -> str`` or an iterable of ``(key, value)``
    pairs (the shape a frozen dataclass carries) and returns a deterministic
    ``(key, value)`` tuple sorted by key.  Duplicate keys are REJECTED (never
    silently collapsed), and the entry count and aggregate size are bounded so
    an untrusted Adapter cannot bypass the canonical boundary with oversized
    annotation data.
    """
    if isinstance(value, (str, bytes)):
        raise AdapterContractError(
            f"{field_name} must be a mapping or an iterable of (key, value) pairs"
        )
    if isinstance(value, dict):
        items: list[tuple[Any, Any]] = list(value.items())
    elif isinstance(value, (tuple, list)):
        items = []
        for item in value:
            if not isinstance(item, (tuple, list)) or len(item) != 2:
                raise AdapterContractError(
                    f"{field_name} entries must be (key, value) pairs"
                )
            items.append((item[0], item[1]))
    else:
        raise AdapterContractError(
            f"{field_name} must be a mapping or an iterable of (key, value) pairs"
        )
    if len(items) > _MAX_ANNOTATION_ENTRIES:
        raise AdapterContractError(
            f"{field_name} exceeds the maximum of {_MAX_ANNOTATION_ENTRIES} entries"
        )
    normalized: list[tuple[str, str]] = []
    seen: set[str] = set()
    total_chars = 0
    for key, item in items:
        if not isinstance(key, str):
            raise AdapterContractError(f"{field_name} keys must be strings")
        key = _require_str(key, f"{field_name} key", max_length=256)
        if not isinstance(item, str):
            raise AdapterContractError(f"{field_name} values must be strings")
        item = _require_str(item, f"{field_name} value", max_length=1024)
        if key in seen:
            raise AdapterContractError(
                f"{field_name} contains a duplicate annotation key"
            )
        seen.add(key)
        normalized.append((key, item))
        total_chars += len(key) + len(item)
    if total_chars > _MAX_ANNOTATION_TOTAL_CHARS:
        raise AdapterContractError(
            f"{field_name} total size exceeds the maximum of "
            f"{_MAX_ANNOTATION_TOTAL_CHARS} characters"
        )
    return tuple(sorted(normalized))


# A single canonical object descriptor size cannot exceed this hard aggregate
# cap (contract-level guard; the Adapter still applies its own operational
# bounds).  Far larger values are treated as malformed, never accepted.
_MAX_DESCRIPTOR_SIZE_BYTES = 2 * 1024 ** 3  # 2 GiB

# Annotation entry/aggregate bounds for canonical descriptors.
_MAX_ANNOTATION_ENTRIES = 64
_MAX_ANNOTATION_TOTAL_CHARS = 16 * 1024


def _require_media_type(value, field_name: str) -> str:
    """Require a bounded media type with a reviewed type/subtype grammar.

    Rejects control characters, whitespace, empty segments, quoted-string
    parameters and anything that is not ``type/subtype[;token=token...]`` with
    bounded tokens — so a value like ``"not a media type"`` or an unbounded
    blob of text never crosses the canonical boundary.
    """
    _require_str(value, field_name, max_length=256)
    if not _MEDIA_TYPE_RE.fullmatch(value):
        raise AdapterContractError(
            f"{field_name} must be a valid media type (type/subtype)"
        )
    return value


_MEDIA_TYPE_RE = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]{0,63}/"
    r"[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]{0,63}"
    r"(?:;[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]{0,63}="
    r"[A-Za-z0-9!#$&^_.+-]{1,127})*$"
)


# ---------------------------------------------------------------------------
# Call results and stable failures (§5.3)
# ---------------------------------------------------------------------------


class AdapterStatus(str, Enum):
    """Stable outcome status of a single Adapter call."""

    SUCCEEDED = "succeeded"
    SUCCEEDED_WITH_WARNINGS = "succeeded_with_warnings"
    CAPABILITY_MISSING = "capability_missing"
    FAILED_RETRYABLE = "failed_retryable"
    FAILED_PERMANENT = "failed_permanent"


# Fixed capability-missing problem codes.  Only reviewed endpoint-response
# and parser judgements may classify a call as capability missing — auth
# failures (401/403), parse errors and network errors are never "missing".
# Conversely these codes may only appear on capability-missing results.
CAPABILITY_MISSING_CODES = frozenset({
    "endpoint_not_available",    # reviewed endpoint response says absent
    "capability_not_supported",  # provider/version lacks the capability
})


@dataclass(slots=True, frozen=True)
class AdapterProblem:
    """Stable, sanitized failure description.

    ``safe_message`` must never contain secrets, full response bodies, local
    paths, userinfo or arbitrary request headers (known leak shapes are
    rejected at construction).  ``code`` is a stable token covered by
    contract tests; internal correlation ids may be logged alongside but
    never replace it.
    """

    code: str
    safe_message: str
    retryable: bool

    def __post_init__(self) -> None:
        _require_token(self.code, "AdapterProblem.code", _CODE_TOKEN_RE)
        _require_sanitized_text(
            self.safe_message, "AdapterProblem.safe_message",
            max_length=_MAX_SAFE_MESSAGE,
        )
        if not isinstance(self.retryable, bool):
            raise AdapterContractError("AdapterProblem.retryable must be a bool")


@dataclass(slots=True, frozen=True)
class AdapterResult(Generic[T]):
    """Result envelope for every Adapter call.

    Invariants (violations raise :class:`AdapterContractError` — these are
    programming errors, not runtime outcomes):

    - success statuses carry ``value`` and no ``problem``/``capability``;
      plain ``SUCCEEDED`` carries no warnings;
    - ``SUCCEEDED_WITH_WARNINGS`` additionally carries at least one warning;
    - failure statuses carry ``problem`` and no ``value``; ``problem``'s
      ``retryable`` flag must agree with the status, and its code must not
      belong to the capability-missing category;
    - ``CAPABILITY_MISSING`` carries the missing ``capability`` and a
      problem whose code is one of :data:`CAPABILITY_MISSING_CODES`; every
      other status must leave ``capability`` as ``None``.
    """

    status: AdapterStatus
    value: T | None
    warnings: tuple[str, ...] = ()
    capability: Capability | None = None
    problem: AdapterProblem | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.status, AdapterStatus):
            raise AdapterContractError("status must be an AdapterStatus member")

        warnings = _as_tuple(self.warnings, "warnings", str)
        for warning in warnings:
            _require_sanitized_text(
                warning, "warnings entry", max_length=_MAX_SAFE_MESSAGE,
            )
        object.__setattr__(self, "warnings", warnings)

        if self.status in (AdapterStatus.SUCCEEDED, AdapterStatus.SUCCEEDED_WITH_WARNINGS):
            if self.value is None:
                raise AdapterContractError(
                    f"{self.status.value} requires a value"
                )
            if self.problem is not None:
                raise AdapterContractError(
                    f"{self.status.value} must not carry a problem"
                )
            if self.capability is not None:
                raise AdapterContractError(
                    f"{self.status.value} must not carry a capability"
                )
            if self.status is AdapterStatus.SUCCEEDED and warnings:
                raise AdapterContractError(
                    "succeeded must not carry warnings — use "
                    "succeeded_with_warnings"
                )
            if self.status is AdapterStatus.SUCCEEDED_WITH_WARNINGS and not warnings:
                raise AdapterContractError(
                    "succeeded_with_warnings requires at least one warning"
                )
        elif self.status is AdapterStatus.CAPABILITY_MISSING:
            if self.value is not None:
                raise AdapterContractError(
                    "capability_missing must not carry a value"
                )
            if self.problem is None:
                raise AdapterContractError(
                    "capability_missing requires a problem"
                )
            if self.capability is None:
                raise AdapterContractError(
                    "capability_missing requires the missing capability"
                )
            if self.problem.retryable:
                raise AdapterContractError(
                    "capability_missing problems must not be retryable"
                )
            if self.problem.code not in CAPABILITY_MISSING_CODES:
                raise AdapterContractError(
                    "capability_missing problem code must be one of "
                    f"{sorted(CAPABILITY_MISSING_CODES)} — auth, parse and "
                    "network failures are never a missing capability"
                )
        else:
            if self.value is not None:
                raise AdapterContractError(
                    f"{self.status.value} must not carry a value"
                )
            if self.problem is None:
                raise AdapterContractError(
                    f"{self.status.value} requires a problem"
                )
            if self.capability is not None:
                raise AdapterContractError(
                    f"{self.status.value} must not carry a capability"
                )
            if self.problem.code in CAPABILITY_MISSING_CODES:
                raise AdapterContractError(
                    f"{self.problem.code} is a capability-missing code and "
                    "cannot be reported as a plain failure"
                )
            expected_retryable = (
                self.status is AdapterStatus.FAILED_RETRYABLE
            )
            if self.problem.retryable is not expected_retryable:
                raise AdapterContractError(
                    f"{self.status.value} problem retryable flag must be "
                    f"{expected_retryable}"
                )

    @classmethod
    def success(cls, value: T, warnings: tuple[str, ...] = ()) -> "AdapterResult[T]":
        return cls(
            status=(
                AdapterStatus.SUCCEEDED_WITH_WARNINGS if warnings
                else AdapterStatus.SUCCEEDED
            ),
            value=value,
            warnings=warnings,
        )

    @classmethod
    def capability_missing(
        cls,
        capability: Capability,
        code: str,
        safe_message: str,
    ) -> "AdapterResult[T]":
        if code not in CAPABILITY_MISSING_CODES:
            raise AdapterContractError(
                f"capability_missing code must be one of "
                f"{sorted(CAPABILITY_MISSING_CODES)}, got '{code}'"
            )
        return cls(
            status=AdapterStatus.CAPABILITY_MISSING,
            value=None,
            capability=capability,
            problem=AdapterProblem(
                code=code, safe_message=safe_message, retryable=False,
            ),
        )

    @classmethod
    def retryable_failure(
        cls, code: str, safe_message: str,
    ) -> "AdapterResult[T]":
        if code in CAPABILITY_MISSING_CODES:
            raise AdapterContractError(
                f"'{code}' is a capability-missing code — use "
                "AdapterResult.capability_missing"
            )
        return cls(
            status=AdapterStatus.FAILED_RETRYABLE,
            value=None,
            problem=AdapterProblem(
                code=code, safe_message=safe_message, retryable=True,
            ),
        )

    @classmethod
    def permanent_failure(
        cls, code: str, safe_message: str,
    ) -> "AdapterResult[T]":
        if code in CAPABILITY_MISSING_CODES:
            raise AdapterContractError(
                f"'{code}' is a capability-missing code — use "
                "AdapterResult.capability_missing"
            )
        return cls(
            status=AdapterStatus.FAILED_PERMANENT,
            value=None,
            problem=AdapterProblem(
                code=code, safe_message=safe_message, retryable=False,
            ),
        )


# ---------------------------------------------------------------------------
# Snapshot authority (§5.4)
# ---------------------------------------------------------------------------


class SnapshotAuthority(str, Enum):
    """Deletion/checkpoint semantics of a collected snapshot.

    - ``AUTHORITATIVE``: all approved pagination completed and integrity
      checks passed — old bindings may be ended and the success checkpoint
      advanced.
    - ``PARTIAL``: known to cover only part of the data — may add or refresh
      seen objects, must never delete unseen objects.
    - ``INDETERMINATE``: empty responses, count conflicts or upstream errors
      made coverage unknowable — must not delete or advance a success
      checkpoint.  A missing capability is never an authoritative empty
      snapshot.
    """

    AUTHORITATIVE = "authoritative"
    PARTIAL = "partial"
    INDETERMINATE = "indeterminate"


# ---------------------------------------------------------------------------
# Canonical candidates and batches (§5.5)
# ---------------------------------------------------------------------------


@dataclass(slots=True, frozen=True)
class ApplicationRef:
    """Application attribution for a collected target."""

    slug: str
    display_name: str

    def __post_init__(self) -> None:
        from ..application_identity import (
            ApplicationIdentityError,
            is_simple_application_slug,
            normalize_application_key,
        )

        _require_str(self.slug, "ApplicationRef.slug", max_length=512)
        try:
            normalize_application_key(self.slug)
        except ApplicationIdentityError:
            if not is_simple_application_slug(self.slug):
                raise AdapterContractError(
                    "ApplicationRef.slug is not a valid application key"
                ) from None
        _require_str(
            self.display_name, "ApplicationRef.display_name", max_length=256,
        )


@dataclass(slots=True, frozen=True)
class ExternalLinkCandidate:
    """A Provider deep link validated against its exact Origin.

    ``origin`` must be the exact Origin of ``href``; the Importer re-checks
    against the Descriptor Origin anyway.  Adapters produce these — the
    Importer/API never synthesises URLs from Provider names.
    """

    subject_kind: str
    subject_id: str
    rel: str
    href: str
    origin: str

    def __post_init__(self) -> None:
        _require_token(
            self.subject_kind, "ExternalLinkCandidate.subject_kind",
            _KIND_TOKEN_RE,
        )
        _require_str(
            self.subject_id, "ExternalLinkCandidate.subject_id", max_length=256,
        )
        _require_token(
            self.rel, "ExternalLinkCandidate.rel", _KIND_TOKEN_RE,
        )
        _require_str(self.href, "ExternalLinkCandidate.href", max_length=_MAX_URL_LENGTH)

        origin = exact_origin(self.origin)
        object.__setattr__(self, "origin", origin)

        try:
            parsed = urlsplit(self.href)
        except ValueError:
            raise AdapterContractError("ExternalLinkCandidate.href is not a valid URL")
        if parsed.scheme not in ("http", "https"):
            raise AdapterContractError(
                "ExternalLinkCandidate.href scheme must be http or https"
            )
        if parsed.username is not None or parsed.password is not None:
            raise AdapterContractError(
                "ExternalLinkCandidate.href must not contain userinfo"
            )
        if not parsed.hostname:
            raise AdapterContractError(
                "ExternalLinkCandidate.href must include a hostname"
            )
        href_host = parsed.hostname.lower()
        if ":" in href_host:
            href_host = f"[{href_host}]"
        href_origin = f"{parsed.scheme}://{href_host}"
        if parsed.port is not None:
            href_origin += f":{parsed.port}"
        if href_origin != origin:
            raise AdapterContractError(
                "ExternalLinkCandidate.href must belong to the declared origin"
            )


@dataclass(slots=True, frozen=True)
class DataQualityCandidate:
    """A data-quality observation isolated from a bad sub-record.

    ``safe_message`` must never carry secrets, raw response bodies or local
    paths.
    """

    resource_kind: str
    external_ref: str | None
    issue_code: str
    safe_message: str

    def __post_init__(self) -> None:
        _require_token(
            self.resource_kind, "DataQualityCandidate.resource_kind",
            _KIND_TOKEN_RE,
        )
        if self.external_ref is not None:
            _require_str(
                self.external_ref, "DataQualityCandidate.external_ref",
                max_length=256,
            )
        _require_token(
            self.issue_code, "DataQualityCandidate.issue_code", _CODE_TOKEN_RE,
        )
        _require_sanitized_text(
            self.safe_message, "DataQualityCandidate.safe_message",
            max_length=_MAX_DQ_MESSAGE,
        )


@dataclass(slots=True, frozen=True)
class CollectionStats:
    """Bounded counting facts for one collection pass."""

    pages_fetched: int
    records_seen: int

    def __post_init__(self) -> None:
        _require_int(self.pages_fetched, "CollectionStats.pages_fetched", minimum=0)
        _require_int(self.records_seen, "CollectionStats.records_seen", minimum=0)


# ---------------------------------------------------------------------------
# Core-identity validation for canonical objects (§5.5 constraints).
#
# ``crl.models`` objects are plain data carriers; the batch boundary is where
# identity shape is enforced before anything reaches the Importer.  The
# Importer still re-validates against the database — these checks make an
# untrusted Adapter fail loudly at the contract edge instead of persisting
# non-canonical identities.
# ---------------------------------------------------------------------------

_PROVIDER_NAMESPACE_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")


def _validate_repository(repository: Repository) -> None:
    _require_identifier(repository.id, "Repository.id")
    _require_identifier(repository.application_id, "Repository.application_id")
    _require_http_url(repository.canonical_uri, "Repository.canonical_uri")
    # ``provider`` is a display/persistence namespace only — never a trust
    # key — but it still must be a non-empty canonical token.
    if not isinstance(repository.provider, str) or not _PROVIDER_NAMESPACE_RE.match(
        repository.provider
    ):
        raise AdapterContractError(
            "Repository.provider must be a non-empty namespace token "
            "(e.g. 'gitea')"
        )
    if repository.provider_external_ref is not None:
        _require_identifier(
            repository.provider_external_ref,
            "Repository.provider_external_ref", max_length=256,
        )
    if repository.web_url is not None:
        _require_http_url(repository.web_url, "Repository.web_url")


def _validate_revision(revision: SourceRevision) -> None:
    _require_identifier(revision.id, "SourceRevision.id")
    _require_identifier(revision.repository_id, "SourceRevision.repository_id")
    try:
        validate_commit_sha(revision.commit_sha)
    except ValueError as exc:
        raise AdapterContractError(
            f"SourceRevision.commit_sha is not a full commit SHA ({exc})"
        ) from None


def _validate_build_run(run: BuildRun) -> None:
    _require_identifier(run.id, "BuildRun.id")
    if run.repository_id is not None:
        _require_identifier(run.repository_id, "BuildRun.repository_id")
    if not isinstance(run.provider, str) or not _PROVIDER_NAMESPACE_RE.match(
        run.provider
    ):
        raise AdapterContractError(
            "BuildRun.provider must be a non-empty namespace token "
            "(e.g. 'gitea')"
        )
    _require_identifier(run.external_run_id, "BuildRun.external_run_id")
    _require_int(run.attempt, "BuildRun.attempt", minimum=1)
    _require_identifier(run.status, "BuildRun.status", max_length=64)
    if run.head_sha is not None:
        try:
            validate_commit_sha(run.head_sha)
        except ValueError as exc:
            raise AdapterContractError(
                f"BuildRun.head_sha is not a full commit SHA ({exc})"
            ) from None


def validate_build_run(run: BuildRun) -> None:
    """Public single-record ``BuildRun`` shape validation (regression
    remediation P2-1).

    The exact check :class:`CICollection` applies per record at
    construction.  Adapters call this per parsed run so a contract-
    violating record (control characters, bad id shape, non-full head
    SHA, …) can be isolated as a data-quality candidate instead of
    failing the whole collection — there is no second, drifting copy of
    the field rules.  Raises :class:`AdapterContractError` on the first
    violation.
    """
    _validate_build_run(run)


def _validate_artifact(artifact: Artifact) -> None:
    _require_identifier(artifact.id, "Artifact.id")
    if artifact.digest_algorithm != "sha256":
        raise AdapterContractError(
            "Artifact.digest_algorithm must be 'sha256'"
        )
    try:
        validate_sha256_digest_hex(artifact.digest_hex)
    except ValueError as exc:
        raise AdapterContractError(
            f"Artifact.digest_hex is not a full sha256 digest ({exc})"
        ) from None
    _require_token(
        artifact.artifact_kind, "Artifact.artifact_kind", _PROVIDER_KIND_RE,
    )
    if artifact.size_bytes is not None:
        _require_int(artifact.size_bytes, "Artifact.size_bytes", minimum=0)
    # Platform identity participates in the canonical artifact identity seed,
    # so a malformed platform value must fail the batch boundary (defense in
    # depth — the Harbor Adapter already validates child platforms strictly,
    # audit re-check P1-2).
    for field in ("platform_os", "platform_arch"):
        value = getattr(artifact, field)
        if value is None:
            continue
        _require_str(value, f"Artifact.{field}", max_length=128)
        if value.strip() != value:
            raise AdapterContractError(
                f"Artifact.{field} must not have surrounding whitespace"
            )


def _validate_tag(tag: ArtifactTag) -> None:
    _require_identifier(tag.artifact_id, "ArtifactTag.artifact_id")
    _require_identifier(tag.tag, "ArtifactTag.tag", max_length=128)
    _require_identifier(tag.observed_at, "ArtifactTag.observed_at", max_length=64)


def _validate_vulnerability(observation: VulnerabilityObservation) -> None:
    _require_identifier(
        observation.artifact_id, "VulnerabilityObservation.artifact_id",
    )
    for field in (
        "total", "fixable", "critical", "high", "medium", "low",
    ):
        _require_int(
            getattr(observation, field),
            f"VulnerabilityObservation.{field}", minimum=0,
        )


def _validate_accessory(observation: AccessoryObservation) -> None:
    _require_identifier(
        observation.parent_artifact_id,
        "AccessoryObservation.parent_artifact_id",
    )
    try:
        validate_sha256_digest(observation.accessory_digest)
    except ValueError as exc:
        raise AdapterContractError(
            f"AccessoryObservation.accessory_digest is not a full sha256 "
            f"digest ({exc})"
        ) from None
    _require_token(
        observation.accessory_type,
        "AccessoryObservation.accessory_type", _PROVIDER_KIND_RE,
    )
    if observation.size is not None:
        _require_int(observation.size, "AccessoryObservation.size", minimum=0)


@dataclass(slots=True, frozen=True)
class SourceCollection:
    """Canonical repository + revision snapshot from a Source Adapter."""

    target_key: str
    adapter_id: str
    application: ApplicationRef
    repository: Repository
    revisions: tuple[SourceRevision, ...]
    links: tuple[ExternalLinkCandidate, ...]
    quality: tuple[DataQualityCandidate, ...]
    authority: SnapshotAuthority
    stats: CollectionStats

    def __post_init__(self) -> None:
        validate_target_key(self.target_key)
        validate_adapter_id(self.adapter_id)
        if not isinstance(self.application, ApplicationRef):
            raise AdapterContractError("application must be an ApplicationRef")
        if not isinstance(self.repository, Repository):
            raise AdapterContractError("repository must be a Repository")
        if not isinstance(self.authority, SnapshotAuthority):
            raise AdapterContractError("authority must be a SnapshotAuthority member")
        if not isinstance(self.stats, CollectionStats):
            raise AdapterContractError("stats must be a CollectionStats")

        revisions = _as_tuple(self.revisions, "revisions", SourceRevision)
        object.__setattr__(self, "revisions", revisions)
        links = _as_tuple(self.links, "links", ExternalLinkCandidate)
        object.__setattr__(self, "links", links)
        quality = _as_tuple(self.quality, "quality", DataQualityCandidate)
        object.__setattr__(self, "quality", quality)

        _validate_repository(self.repository)
        _require_unique(revisions, "revisions", lambda r: r.id)
        _require_unique(revisions, "revisions", lambda r: r.commit_sha)
        for revision in revisions:
            _validate_revision(revision)
            if revision.repository_id != self.repository.id:
                raise AdapterContractError(
                    "revisions must all belong to the batch repository"
                )


def deduplicate_source_revisions(
    revisions: list[SourceRevision],
    quality: list[DataQualityCandidate],
) -> tuple[tuple[SourceRevision, ...], tuple[DataQualityCandidate, ...]]:
    """Collapse duplicate commit identities before the SourceCollection.

    A complete SHA keeps exactly one Revision.  An identical duplicate record
    is dropped silently; a duplicate carrying different metadata is not
    allowed to overwrite the first (stable-order) projection and is isolated
    as a ``duplicate_commit_conflict`` DataQualityCandidate.  The helper is
    pure and shared by every Source Adapter so the duplicate rule cannot
    diverge between providers.
    """
    retained: dict[str, SourceRevision] = {}
    ordered: list[SourceRevision] = []
    for revision in revisions:
        existing = retained.get(revision.commit_sha)
        if existing is None:
            retained[revision.commit_sha] = revision
            ordered.append(revision)
            continue
        if (
            existing.ref == revision.ref
            and existing.committed_at == revision.committed_at
        ):
            continue
        quality.append(DataQualityCandidate(
            resource_kind="commit",
            external_ref=revision.commit_sha,
            issue_code="duplicate_commit_conflict",
            safe_message=(
                "duplicate commit metadata conflicts with the retained "
                "revision"
            ),
        ))
    return tuple(ordered), tuple(quality)


@dataclass(slots=True, frozen=True)
class CICollection:
    """Canonical CI build-run snapshot from a CI Adapter."""

    target_key: str
    adapter_id: str
    build_runs: tuple[BuildRun, ...]
    links: tuple[ExternalLinkCandidate, ...]
    quality: tuple[DataQualityCandidate, ...]
    authority: SnapshotAuthority
    stats: CollectionStats

    def __post_init__(self) -> None:
        validate_target_key(self.target_key)
        validate_adapter_id(self.adapter_id)
        if not isinstance(self.authority, SnapshotAuthority):
            raise AdapterContractError("authority must be a SnapshotAuthority member")
        if not isinstance(self.stats, CollectionStats):
            raise AdapterContractError("stats must be a CollectionStats")

        build_runs = _as_tuple(self.build_runs, "build_runs", BuildRun)
        object.__setattr__(self, "build_runs", build_runs)
        links = _as_tuple(self.links, "links", ExternalLinkCandidate)
        object.__setattr__(self, "links", links)
        quality = _as_tuple(self.quality, "quality", DataQualityCandidate)
        object.__setattr__(self, "quality", quality)

        repositories_seen: set[str] = set()
        for run in build_runs:
            _validate_build_run(run)
            if run.repository_id is not None:
                repositories_seen.add(run.repository_id)
        if len(repositories_seen) > 1:
            raise AdapterContractError(
                "build_runs must all belong to one repository"
            )

        _require_unique(build_runs, "build_runs", lambda r: r.id)
        _require_unique(
            build_runs, "build_runs",
            lambda r: (r.repository_id, r.provider, r.external_run_id, r.attempt),
        )


@dataclass(slots=True, frozen=True)
class SourceImportBatch:
    """One atomic source import unit: repository snapshot plus optional CI.

    ``ci`` is ``None`` when the CI capability was not authoritatively
    collected — the recorded ``ci_availability`` distinguishes ``missing``,
    ``disabled`` and ``degraded``; an empty authoritative ``CICollection``
    must never be fabricated in its place.  ``ci_availability`` is
    ``AVAILABLE`` if and only if ``ci`` is present.
    """

    source: SourceCollection
    ci: CICollection | None
    ci_availability: Availability = Availability.AVAILABLE

    def __post_init__(self) -> None:
        if not isinstance(self.source, SourceCollection):
            raise AdapterContractError("source must be a SourceCollection")
        if not isinstance(self.ci_availability, Availability):
            raise AdapterContractError(
                "ci_availability must be an Availability member"
            )
        if self.ci is not None:
            if not isinstance(self.ci, CICollection):
                raise AdapterContractError("ci must be a CICollection or None")
            if self.ci.target_key != self.source.target_key:
                raise AdapterContractError(
                    "ci collection must target the same target_key as source"
                )
            if self.ci.adapter_id != self.source.adapter_id:
                raise AdapterContractError(
                    "ci collection must come from the same adapter as source"
                )
            if self.ci_availability is not Availability.AVAILABLE:
                raise AdapterContractError(
                    "a present ci collection requires "
                    "ci_availability=AVAILABLE — partial or degraded "
                    "snapshots are expressed via the collection authority"
                )
            revision_ids = {r.id for r in self.source.revisions}
            revision_shas = {r.commit_sha for r in self.source.revisions}
            for run in self.ci.build_runs:
                if run.repository_id is not None and (
                    run.repository_id != self.source.repository.id
                ):
                    raise AdapterContractError(
                        "ci build_runs must belong to the source repository"
                    )
                if run.revision_id is not None and (
                    run.revision_id not in revision_ids
                ):
                    raise AdapterContractError(
                        "ci build_run revision_id must reference a revision "
                        "in the source collection"
                    )
                if run.head_sha is not None and run.head_sha not in revision_shas:
                    raise AdapterContractError(
                        "ci build_run head_sha must match a revision in the "
                        "source collection — isolate unresolvable runs as "
                        "data-quality candidates instead"
                    )
        else:
            if self.ci_availability is Availability.AVAILABLE:
                raise AdapterContractError(
                    "ci=None requires ci_availability of missing, disabled "
                    "or degraded"
                )


@dataclass(slots=True, frozen=True)
class RegistryImportBatch:
    """Canonical OCI registry artifact/tag snapshot.

    ``artifacts`` holds BOTH the top-level artifacts of the snapshot and the
    platform child manifests referenced by OCI image indexes.  ``primary_ids``
    marks the top-level artifacts so the Importer can keep the legacy
    ``records_imported`` accounting (application + top-level artifacts only —
    children and observations are secondary projections).  When ``None`` every
    artifact is treated as primary (backward compatible).
    """

    target_key: str
    adapter_id: str
    application: ApplicationRef
    repository_uri: str
    artifacts: tuple[Artifact, ...]
    tags: tuple[ArtifactTag, ...]
    links: tuple[ExternalLinkCandidate, ...]
    quality: tuple[DataQualityCandidate, ...]
    authority: SnapshotAuthority
    stats: CollectionStats
    primary_ids: frozenset[str] | None = None

    def __post_init__(self) -> None:
        validate_target_key(self.target_key)
        validate_adapter_id(self.adapter_id)
        if not isinstance(self.application, ApplicationRef):
            raise AdapterContractError("application must be an ApplicationRef")
        _require_canonical_oci_uri(
            self.repository_uri, "RegistryImportBatch.repository_uri",
        )
        if not isinstance(self.authority, SnapshotAuthority):
            raise AdapterContractError("authority must be a SnapshotAuthority member")
        if not isinstance(self.stats, CollectionStats):
            raise AdapterContractError("stats must be a CollectionStats")

        artifacts = _as_tuple(self.artifacts, "artifacts", Artifact)
        object.__setattr__(self, "artifacts", artifacts)
        tags = _as_tuple(self.tags, "tags", ArtifactTag)
        object.__setattr__(self, "tags", tags)
        links = _as_tuple(self.links, "links", ExternalLinkCandidate)
        object.__setattr__(self, "links", links)
        quality = _as_tuple(self.quality, "quality", DataQualityCandidate)
        object.__setattr__(self, "quality", quality)

        _require_unique(artifacts, "artifacts", lambda a: a.id)
        _require_unique(
            artifacts, "artifacts",
            lambda a: (a.digest_algorithm, a.digest_hex),
        )
        artifact_ids = {a.id for a in artifacts}
        for artifact in artifacts:
            _validate_artifact(artifact)
            if artifact.repository_uri != self.repository_uri:
                raise AdapterContractError(
                    "artifacts must all belong to the batch repository_uri"
                )
        for tag in tags:
            _validate_tag(tag)
            if tag.repository_uri != self.repository_uri:
                raise AdapterContractError(
                    "tags must all belong to the batch repository_uri"
                )
            if tag.artifact_id not in artifact_ids:
                raise AdapterContractError(
                    "tags must reference artifacts inside the same batch"
                )

        if self.primary_ids is not None:
            primary = frozenset(self.primary_ids)
            object.__setattr__(self, "primary_ids", primary)
            if not primary:
                raise AdapterContractError(
                    "primary_ids must not be empty when provided"
                )
            if not primary.issubset(artifact_ids):
                raise AdapterContractError(
                    "primary_ids must reference artifacts inside the batch"
                )


@dataclass(slots=True, frozen=True)
class ProviderObservationBatch:
    """Provider-native observations (vulnerability/accessory summaries).

    These are Provider Observations — they never become Evidence records.
    ``quality`` carries Provider-Observation parse failures (e.g. an
    invalid vulnerability or accessory record) isolated by the Adapter;
    it is distinct from the Registry batch quality.

    ``repository_uri`` ties the observations to one canonical repository so
    the Importer can verify that every observation references an Artifact of
    THIS repository — a cross-repository/cross-target reference fails the
    batch instead of polluting another target's projection.
    """

    target_key: str
    adapter_id: str
    repository_uri: str
    vulnerabilities: tuple[VulnerabilityObservation, ...]
    accessories: tuple[AccessoryObservation, ...]
    authority: SnapshotAuthority
    quality: tuple[DataQualityCandidate, ...] = ()

    def __post_init__(self) -> None:
        validate_target_key(self.target_key)
        validate_adapter_id(self.adapter_id)
        _require_canonical_oci_uri(
            self.repository_uri, "ProviderObservationBatch.repository_uri",
        )
        if not isinstance(self.authority, SnapshotAuthority):
            raise AdapterContractError("authority must be a SnapshotAuthority member")

        vulnerabilities = _as_tuple(
            self.vulnerabilities, "vulnerabilities", VulnerabilityObservation,
        )
        object.__setattr__(self, "vulnerabilities", vulnerabilities)
        accessories = _as_tuple(
            self.accessories, "accessories", AccessoryObservation,
        )
        object.__setattr__(self, "accessories", accessories)
        quality = _as_tuple(self.quality, "quality", DataQualityCandidate)
        object.__setattr__(self, "quality", quality)

        _require_unique(
            vulnerabilities, "vulnerabilities", lambda v: v.artifact_id,
        )
        for observation in vulnerabilities:
            _validate_vulnerability(observation)
        _require_unique(
            accessories, "accessories",
            lambda a: (a.parent_artifact_id, a.accessory_digest, a.accessory_type),
        )
        for observation in accessories:
            _validate_accessory(observation)


# ---------------------------------------------------------------------------
# Fixed Verification/Completion vocabularies (§6)
# ---------------------------------------------------------------------------


class VerificationStatus(str, Enum):
    """Fixed verification outcome states."""

    VERIFIED = "verified"
    REJECTED = "rejected"
    EXECUTION_ERROR = "execution_error"


class CompletionMode(str, Enum):
    """Fixed Provider-neutral completion modes."""

    DETECT_ONLY = "detect-only"
    GENERATE_LOCALLY = "generate-locally"
    DISPATCH_TO_PROVIDER = "dispatch-to-provider"


# ---------------------------------------------------------------------------
# Authorized artifact subject (§7.2, P1-D)
# ---------------------------------------------------------------------------


@dataclass(slots=True, frozen=True)
class AuthorizedArtifactSubject:
    """The immutable, server-authorized subject of one evidence discovery.

    Produced exclusively by an :class:`EvidenceTargetSource` (server-side
    assembly): the managed Harbor scope or an explicit server-created
    allowlist.  It is the ONLY artifact identity the discovery engine and the
    OCI adapter accept — a Core caller can never hand in a bare
    repository/digest and have it authorized.

    Invariants:

    - ``digest_algorithm`` is exactly ``sha256`` and ``digest_hex`` is a full
      64-lowercase-hex digest;
    - ``repository_uri`` is a canonical ``oci://`` URI with no userinfo,
      query or fragment;
    - ``scope_fingerprint`` is a bounded 64-character lowercase SHA-256 of the
      server-authoritative scope facts (recomputed by ``revalidate`` and
      compared — it is routing/audit data, never a bearer capability);
    - the subject carries no URL credentials, auth headers, environment
      variable values, raw Provider JSON or mutable configuration;
    - stable Core identity remains ``repository_uri`` + ``digest_hex``;
      ``adapter_id`` and ``scope_fingerprint`` are routing/audit data only.
    """

    target_key: str
    artifact_id: str
    repository_uri: str
    digest_algorithm: str
    digest_hex: str
    application_id: str
    adapter_id: str
    scope_fingerprint: str

    def __post_init__(self) -> None:
        validate_evidence_target_key(self.target_key)
        _require_identifier(
            self.artifact_id, "AuthorizedArtifactSubject.artifact_id",
        )
        _require_canonical_oci_uri(
            self.repository_uri, "AuthorizedArtifactSubject.repository_uri",
        )
        if self.digest_algorithm != "sha256":
            raise AdapterContractError(
                "AuthorizedArtifactSubject.digest_algorithm must be 'sha256'"
            )
        _require_sha256_hex(
            self.digest_hex, "AuthorizedArtifactSubject.digest_hex",
        )
        _require_identifier(
            self.application_id, "AuthorizedArtifactSubject.application_id",
        )
        validate_adapter_id(self.adapter_id)
        _require_sha256_hex(
            self.scope_fingerprint,
            "AuthorizedArtifactSubject.scope_fingerprint",
        )


# ---------------------------------------------------------------------------
# Discovered objects (§5.5 / P1-D)
# ---------------------------------------------------------------------------


@dataclass(slots=True, frozen=True)
class DiscoveredObjectDescriptor:
    """One canonical, adapter-validated evidence object descriptor.

    Raw Provider descriptor dictionaries never cross the Adapter boundary:
    the Adapter performs type, digest, media-type, annotation, count and size
    validation before returning these canonical objects (P1-D).
    """

    digest: str
    media_type: str
    artifact_type: str | None
    size_bytes: int | None
    annotations: tuple[tuple[str, str], ...]
    discovery_method: str

    def __post_init__(self) -> None:
        _require_sha256_digest(
            self.digest, "DiscoveredObjectDescriptor.digest",
        )
        _require_media_type(
            self.media_type, "DiscoveredObjectDescriptor.media_type",
        )
        if self.artifact_type is not None:
            _require_media_type(
                self.artifact_type,
                "DiscoveredObjectDescriptor.artifact_type",
            )
        if self.size_bytes is not None:
            _require_int(
                self.size_bytes, "DiscoveredObjectDescriptor.size_bytes",
                minimum=0,
            )
            if self.size_bytes > _MAX_DESCRIPTOR_SIZE_BYTES:
                raise AdapterContractError(
                    "DiscoveredObjectDescriptor.size_bytes exceeds the "
                    f"maximum of {_MAX_DESCRIPTOR_SIZE_BYTES}"
                )
        # Pass the raw value (mapping or tuple of pairs) so duplicate keys are
        # REJECTED before normalization — never silently collapsed by a dict.
        object.__setattr__(
            self, "annotations",
            _normalize_annotations(
                self.annotations,
                "DiscoveredObjectDescriptor.annotations",
            ),
        )
        _require_state_token(
            self.discovery_method,
            "DiscoveredObjectDescriptor.discovery_method",
        )

    def to_referrer_dict(self) -> dict[str, Any]:
        """Reconstruct the Provider-neutral descriptor dict used by legacy
        consumers (e.g. the Phase 5 vendor scan).  This is derived from the
        canonical descriptor only — never from raw Provider JSON."""
        return {
            "mediaType": self.media_type,
            "digest": self.digest,
            "artifactType": self.artifact_type,
            "size": self.size_bytes,
            "annotations": dict(self.annotations),
        }


@dataclass(slots=True, frozen=True)
class DiscoveredObjectBatch:
    """The canonical outcome of one AttestationSourceAdapter discovery call.

    ``referrers_capability`` records the primary capability judgement
    (``supported`` or ``missing``) and ``legacy_fallback_state`` the approved
    legacy fallback state (``not_attempted`` / ``disabled`` / ``succeeded`` /
    ``not_found`` / ``failed``).  ``descriptors`` carries the combined
    discovered objects; malformed descriptors are isolated as
    ``quality_problems``, never silently persisted.  A capability-missing
    result has NO batch value — it is ``AdapterResult.capability_missing``,
    never an authoritative empty snapshot.
    """

    subject: AuthorizedArtifactSubject
    referrers_capability: str
    legacy_fallback_state: str
    descriptors: tuple[DiscoveredObjectDescriptor, ...]
    quality_problems: tuple[AdapterProblem, ...]
    pages_fetched: int
    records_seen: int

    def __post_init__(self) -> None:
        if not isinstance(self.subject, AuthorizedArtifactSubject):
            raise AdapterContractError(
                "DiscoveredObjectBatch.subject must be an "
                "AuthorizedArtifactSubject"
            )
        _require_state_token(
            self.referrers_capability,
            "DiscoveredObjectBatch.referrers_capability",
        )
        _require_state_token(
            self.legacy_fallback_state,
            "DiscoveredObjectBatch.legacy_fallback_state",
        )
        descriptors = _as_tuple(
            self.descriptors, "descriptors", DiscoveredObjectDescriptor,
        )
        object.__setattr__(self, "descriptors", descriptors)
        quality = _as_tuple(
            self.quality_problems, "quality_problems", AdapterProblem,
        )
        object.__setattr__(self, "quality_problems", quality)
        _require_unique(
            descriptors, "descriptors",
            lambda d: (d.discovery_method, d.digest),
        )
        _require_int(
            self.pages_fetched, "DiscoveredObjectBatch.pages_fetched",
            minimum=0,
        )
        _require_int(
            self.records_seen, "DiscoveredObjectBatch.records_seen", minimum=0,
        )


@dataclass(slots=True, frozen=True)
class FetchedEvidenceObject:
    """Bounded immutable evidence bytes returned by the Adapter.

    ``content_digest`` is the verified SHA-256 of ``content`` (recomputed and
    compared at construction); the Adapter must also have verified the content
    against its expected digest during the fetch (the OCI transport verifies
    manifest/blob digests).  ``media_type`` is the effective media type of the
    fetched content.
    """

    descriptor: DiscoveredObjectDescriptor
    content: bytes
    media_type: str
    content_digest: str

    def __post_init__(self) -> None:
        if not isinstance(self.descriptor, DiscoveredObjectDescriptor):
            raise AdapterContractError(
                "FetchedEvidenceObject.descriptor must be a "
                "DiscoveredObjectDescriptor"
            )
        if not isinstance(self.content, bytes) or not self.content:
            raise AdapterContractError(
                "FetchedEvidenceObject.content must be non-empty bytes"
            )
        _require_media_type(
            self.media_type, "FetchedEvidenceObject.media_type",
        )
        _require_sha256_digest(
            self.content_digest, "FetchedEvidenceObject.content_digest",
        )
        if self.content_digest[7:] != hashlib_sha256_hex(self.content):
            raise AdapterContractError(
                "FetchedEvidenceObject.content_digest does not match the "
                "fetched content"
            )


@dataclass(slots=True, frozen=True)
class PresenceFact:
    """Registry presence fact for one authorized artifact subject."""

    repository_uri: str
    digest_hex: str
    present: bool
    reason: str

    def __post_init__(self) -> None:
        _require_canonical_oci_uri(
            self.repository_uri, "PresenceFact.repository_uri",
        )
        _require_sha256_hex(self.digest_hex, "PresenceFact.digest_hex")
        if not isinstance(self.present, bool):
            raise AdapterContractError("PresenceFact.present must be a bool")
        _require_state_token(self.reason, "PresenceFact.reason")


# ---------------------------------------------------------------------------
# Verification / Completion minimum contracts (§6, P1-D)
# ---------------------------------------------------------------------------


@dataclass(slots=True, frozen=True)
class VerificationRequest:
    """A fixed-policy verification request identifying immutable subjects.

    ``envelope_digest`` pins the evidence envelope and ``trust_policy_digest``
    pins the FIXED trust-policy digest that must be used (required — a request
    that is not bound to any trust policy is rejected); ``evidence_id`` is the
    standard Evidence row it covers (``None`` for artifact-level).  Contains no
    URLs, headers, credentials or mutable configuration.
    """

    artifact_id: str
    repository_uri: str
    digest_hex: str
    evidence_id: str | None
    envelope_digest: str
    trust_policy_digest: str

    def __post_init__(self) -> None:
        _require_identifier(
            self.artifact_id, "VerificationRequest.artifact_id",
        )
        _require_canonical_oci_uri(
            self.repository_uri, "VerificationRequest.repository_uri",
        )
        _require_sha256_hex(self.digest_hex, "VerificationRequest.digest_hex")
        if self.evidence_id is not None:
            _require_identifier(
                self.evidence_id, "VerificationRequest.evidence_id",
            )
        _require_sha256_digest(
            self.envelope_digest, "VerificationRequest.envelope_digest",
        )
        _require_sha256_digest(
            self.trust_policy_digest,
            "VerificationRequest.trust_policy_digest",
        )


@dataclass(slots=True, frozen=True)
class VerificationOutcome:
    """Structured verification result.  ``rejected`` and ``execution_error``
    remain distinct; error fields are bounded and sanitized."""

    verifier_id: str
    status: VerificationStatus
    verified_at: str
    error_code: str | None
    error_message: str | None
    details_json: str

    def __post_init__(self) -> None:
        _require_identifier(
            self.verifier_id, "VerificationOutcome.verifier_id",
        )
        if not isinstance(self.status, VerificationStatus):
            raise AdapterContractError(
                "VerificationOutcome.status must be a VerificationStatus member"
            )
        _require_identifier(
            self.verified_at, "VerificationOutcome.verified_at", max_length=64,
        )
        if self.error_code is not None:
            _require_token(
                self.error_code, "VerificationOutcome.error_code",
                _CODE_TOKEN_RE,
            )
        if self.error_message is not None:
            _require_sanitized_text(
                self.error_message, "VerificationOutcome.error_message",
                max_length=_MAX_SAFE_MESSAGE,
            )
        _require_str(
            self.details_json, "VerificationOutcome.details_json",
            max_length=_MAX_SAFE_MESSAGE * 4,
        )


@dataclass(slots=True, frozen=True)
class CompletionRequest:
    """A Provider-neutral completion request for one artifact evidence type."""

    artifact_id: str
    repository_uri: str
    digest_hex: str
    evidence_type: str
    mode: CompletionMode

    def __post_init__(self) -> None:
        _require_identifier(
            self.artifact_id, "CompletionRequest.artifact_id",
        )
        _require_canonical_oci_uri(
            self.repository_uri, "CompletionRequest.repository_uri",
        )
        _require_sha256_hex(self.digest_hex, "CompletionRequest.digest_hex")
        _require_token(
            self.evidence_type, "CompletionRequest.evidence_type",
            _KIND_TOKEN_RE,
        )
        if not isinstance(self.mode, CompletionMode):
            raise AdapterContractError(
                "CompletionRequest.mode must be a CompletionMode member"
            )


@dataclass(slots=True, frozen=True)
class CompletionPlan:
    """A digest-bound, immutable completion plan.

    ``content_digest`` binds the plan content so an approval references an
    immutable identity — a later change to the plan is a different plan.
    """

    plan_id: str
    content_digest: str
    mode: CompletionMode
    artifact_id: str
    repository_uri: str
    digest_hex: str

    def __post_init__(self) -> None:
        _require_identifier(self.plan_id, "CompletionPlan.plan_id")
        _require_sha256_digest(
            self.content_digest, "CompletionPlan.content_digest",
        )
        if not isinstance(self.mode, CompletionMode):
            raise AdapterContractError(
                "CompletionPlan.mode must be a CompletionMode member"
            )
        _require_identifier(
            self.artifact_id, "CompletionPlan.artifact_id",
        )
        _require_canonical_oci_uri(
            self.repository_uri, "CompletionPlan.repository_uri",
        )
        _require_sha256_hex(self.digest_hex, "CompletionPlan.digest_hex")


@dataclass(slots=True, frozen=True)
class ApprovedCompletionPlan:
    """A plan approval bound to the immutable plan identity.

    ``plan_id`` + ``content_digest`` must reference an existing immutable
    :class:`CompletionPlan`; the approving party can never change the plan.
    """

    plan_id: str
    content_digest: str

    def __post_init__(self) -> None:
        _require_identifier(self.plan_id, "ApprovedCompletionPlan.plan_id")
        _require_sha256_digest(
            self.content_digest, "ApprovedCompletionPlan.content_digest",
        )


@dataclass(slots=True, frozen=True)
class CompletionReceipt:
    """A dispatch/acceptance receipt.

    ``status == accepted`` only means the Provider accepted the task — it
    NEVER sets Evidence complete; completion is established by a later
    re-discovery of the produced evidence.
    """

    plan_id: str
    content_digest: str
    status: str
    external_ref: str | None

    def __post_init__(self) -> None:
        _require_identifier(self.plan_id, "CompletionReceipt.plan_id")
        _require_sha256_digest(
            self.content_digest, "CompletionReceipt.content_digest",
        )
        _require_state_token(self.status, "CompletionReceipt.status")
        if self.external_ref is not None:
            _require_identifier(
                self.external_ref, "CompletionReceipt.external_ref",
                max_length=256,
            )


# ---------------------------------------------------------------------------
# Evidence target source (§7.2, P1-D)
# ---------------------------------------------------------------------------


class EvidenceTargetSource(Protocol):
    """Server-side source of authorized artifact subjects.

    Implementations (``ManagedHarborEvidenceTargetSource`` — a compatibility
    management extension; ``ExplicitEvidenceTargetSource`` — a server-created
    in-memory allowlist for internal programmatic assembly and contract tests)
    own the enumeration, exact resolution and revalidation of authorized
    evidence targets.  Core code (the discovery engine) consumes only
    :class:`AuthorizedArtifactSubject` values produced here.
    """

    def enumerate_authorized(
        self, limit: int,
    ) -> tuple[AuthorizedArtifactSubject, ...]:
        """Return the current authorized subjects, deterministically ordered,
        deduplicated and bounded — a hard aggregate overflow fails the whole
        batch closed."""
        ...

    def resolve_target(
        self,
        target_key: str | None = None,
        artifact_id: str | None = None,
    ) -> tuple[AuthorizedArtifactSubject, ...]:
        """Resolve one authorized subject by exact canonical ``target_key`` or
        ``artifact_id``.  Returns an empty tuple when nothing matches."""
        ...

    def revalidate(self, subject: AuthorizedArtifactSubject) -> str | None:
        """Re-validate *subject* against the same authoritative source.

        Returns ``None`` when the subject is still authorized (current
        artifact identity, application binding, effective scope, adapter
        binding and scope fingerprint all match); otherwise a stable error
        code.  A revoke or drift fails closed and the caller must never write
        evidence projections."""
        ...

    def revalidate_in_transaction(
        self, conn: Any, subject: AuthorizedArtifactSubject,
    ) -> str | None:
        """Re-validate *subject* on the caller's open write-transaction
        connection (already inside ``BEGIN IMMEDIATE``), immediately before any
        projection DML — the terminal TOCTOU boundary.

        Returns ``None`` when still authorized, otherwise a stable error code.
        Implementations MUST run on the supplied connection (never opening a
        new one) and MUST NOT commit or roll back the caller's transaction.
        """
        ...


# ---------------------------------------------------------------------------
# Adapter Protocols (§6)
# ---------------------------------------------------------------------------
#
# Adapters are constructed with a fixed Base URL, Origin, credential
# selector, timeout, pagination and response-size bounds.  Runtime methods
# accept only a registered ``target_key`` or an authorized immutable
# subject — never URLs, headers or credentials.


class SourceRepositoryAdapter(Protocol):
    descriptor: AdapterDescriptor

    def collect_repository(self, target_key: str) -> AdapterResult[SourceCollection]: ...


class CIAdapter(Protocol):
    descriptor: AdapterDescriptor

    def collect_runs(self, target_key: str) -> AdapterResult[CICollection]: ...


class OCIRegistryAdapter(Protocol):
    descriptor: AdapterDescriptor

    def collect_artifacts(self, target_key: str) -> AdapterResult[RegistryImportBatch]: ...

    def check_presence(
        self, subject: AuthorizedArtifactSubject,
    ) -> AdapterResult[PresenceFact]: ...


class AttestationSourceAdapter(Protocol):
    descriptor: AdapterDescriptor

    def discover(
        self, subject: AuthorizedArtifactSubject,
    ) -> AdapterResult[DiscoveredObjectBatch]: ...

    def fetch_object(
        self,
        subject: AuthorizedArtifactSubject,
        descriptor: DiscoveredObjectDescriptor,
    ) -> AdapterResult[FetchedEvidenceObject]:
        """Fetch one discovered evidence object through a public Adapter
        method — the engine never reads Adapter private transport attributes
        or Provider response JSON."""
        ...


class VerificationProvider(Protocol):
    descriptor: AdapterDescriptor

    def verify(self, request: VerificationRequest) -> VerificationOutcome: ...


class CompletionProvider(Protocol):
    descriptor: AdapterDescriptor

    def plan(self, request: CompletionRequest) -> CompletionPlan: ...

    def execute(self, plan: ApprovedCompletionPlan) -> CompletionReceipt: ...


# ---------------------------------------------------------------------------
# Multi-source evidence discovery contracts — P2-B (P2 design §4.1/§4.2)
# ---------------------------------------------------------------------------
#
# These pure contracts separate the *authorized artifact identity* from the
# *evidence sources* it is discovered from, and keep the verification-policy
# binding separate from the discovery binding.  They never carry dynamic
# URLs, Provider Authorization headers, cursors, cookies or private Provider
# IDs, and the adapter_id alone is never a discovery-state identity.

# The fixed, frozen locator-kinds for a fetched evidence candidate.
LOCATOR_KIND_OCI_DESCRIPTOR = "oci_descriptor"
LOCATOR_KIND_CONTENT_ADDRESSED = "content_addressed"
LOCATOR_KINDS = frozenset({
    LOCATOR_KIND_OCI_DESCRIPTOR,
    LOCATOR_KIND_CONTENT_ADDRESSED,
})

# Bounded, deduplicated source set size for one discovery plan (P2 §4.1).
MAX_PLAN_SOURCES = 8
# A source may bind at most this many *distinct* canonical policy digests.
MAX_POLICY_DIGESTS_PER_SOURCE = 4

_LOCATOR_KIND_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")


def validate_locator_kind(value: str) -> str:
    """Require a member of the fixed :data:`LOCATOR_KINDS` vocabulary."""
    if not isinstance(value, str) or value not in LOCATOR_KINDS:
        raise AdapterContractError(
            f"locator_kind must be one of {sorted(LOCATOR_KINDS)}"
        )
    return value


def binding_source_identity(
    adapter_id: str,
    source_target_key: str | None,
    *,
    repository_uri: str | None = None,
    subject_digest_hex: str | None = None,
) -> tuple[str, str]:
    """Canonical discovery-source identity.

    Returns ``(identity_key, canonical_repr)`` where ``identity_key`` is the
    deterministic tuple used for deduplication/ordering and ``canonical_repr``
    is the exact text hashed for the binding fingerprint.

    - A source-repository target uses ``(adapter_id, source_target_key)``.
    - An OCI artifact-routed source uses ``(adapter_id, repository_uri +
      subject_digest)``; ``source_target_key`` is ``None``.  This route is only
      valid when both the canonical repository URI and the full subject digest
      are supplied (never a bare adapter_id / empty identity).
    """
    validate_adapter_id(adapter_id)
    if source_target_key is not None:
        if repository_uri is not None or subject_digest_hex is not None:
            raise AdapterContractError(
                "a source-repository target binding must not also carry an "
                "artifact route"
            )
        validate_target_key(source_target_key)
        canonical = f"{adapter_id}|target:{source_target_key}"
        return (adapter_id, source_target_key), canonical
    if repository_uri is None or subject_digest_hex is None:
        raise AdapterContractError(
            "an artifact-routed source binding requires repository_uri and "
            "subject_digest_hex"
        )
    _require_canonical_oci_uri(repository_uri, "binding repository_uri")
    _require_sha256_hex(subject_digest_hex, "binding subject_digest_hex")
    canonical = f"{adapter_id}|artifact:{repository_uri}@sha256:{subject_digest_hex}"
    return (adapter_id, repository_uri, subject_digest_hex), canonical


def compute_binding_fingerprint(
    adapter_id: str,
    source_target_key: str | None,
    *,
    repository_uri: str | None = None,
    subject_digest_hex: str | None = None,
) -> str:
    """SHA-256 over the complete canonical discovery identity."""
    _, canonical = binding_source_identity(
        adapter_id,
        source_target_key,
        repository_uri=repository_uri,
        subject_digest_hex=subject_digest_hex,
    )
    return f"sha256:{hashlib_sha256_hex(canonical.encode('utf-8'))}"


@dataclass(slots=True, frozen=True)
class EvidenceSourceBinding:
    """One immutable discovery-source binding on an authorized subject.

    ``source_target_key`` is a source-repository target in the same
    Application (``None`` only for the artifact-routed OCI referrers case).
    ``binding_fingerprint`` is the SHA-256 of the complete canonical
    discovery identity — never the adapter_id alone.

    The fingerprint is *authenticated to its facts*: :meth:`__post_init__`
    recomputes it from the binding's own canonical identity and rejects any
    well-formed digest that does not match, so a forged or drifted fingerprint
    cannot pass the pure contract.  For the artifact-routed OCI case the
    canonical repository URI and full subject digest are carried on the
    binding so the identity can always be recomputed deterministically.
    """

    adapter_id: str
    source_target_key: str | None
    binding_fingerprint: str
    repository_uri: str | None = None
    subject_digest_hex: str | None = None

    def __post_init__(self) -> None:
        validate_adapter_id(self.adapter_id)
        if self.source_target_key is not None:
            if self.repository_uri is not None or self.subject_digest_hex is not None:
                raise AdapterContractError(
                    "a source-repository target binding must not carry an "
                    "artifact route"
                )
            validate_target_key(self.source_target_key)
        else:
            if self.repository_uri is None or self.subject_digest_hex is None:
                raise AdapterContractError(
                    "an artifact-routed binding requires repository_uri and "
                    "subject_digest_hex"
                )
        _require_sha256_digest(
            self.binding_fingerprint,
            "EvidenceSourceBinding.binding_fingerprint",
        )
        expected = compute_binding_fingerprint(
            self.adapter_id,
            self.source_target_key,
            repository_uri=self.repository_uri,
            subject_digest_hex=self.subject_digest_hex,
        )
        if self.binding_fingerprint != expected:
            raise AdapterContractError(
                "EvidenceSourceBinding.binding_fingerprint does not match its "
                "canonical identity facts"
            )


@dataclass(slots=True, frozen=True)
class EvidenceVerificationBinding:
    """One fixed verification-policy binding on a discovery source.

    ``policy_id`` is a lookup/display label only — the identity is
    ``source_binding_fingerprint + expected_policy_digest +
    expected_trusted_root_digest``.  A source may bind at most
    :data:`MAX_POLICY_DIGESTS_PER_SOURCE` distinct policy digests; duplicate
    digests under different ids fail the whole configuration closed.
    """

    source_binding_fingerprint: str
    policy_id: str
    expected_policy_digest: str
    expected_trusted_root_digest: str

    def __post_init__(self) -> None:
        _require_sha256_digest(
            self.source_binding_fingerprint,
            "EvidenceVerificationBinding.source_binding_fingerprint",
        )
        _require_identifier(self.policy_id, "EvidenceVerificationBinding.policy_id")
        _require_sha256_digest(
            self.expected_policy_digest,
            "EvidenceVerificationBinding.expected_policy_digest",
        )
        _require_sha256_digest(
            self.expected_trusted_root_digest,
            "EvidenceVerificationBinding.expected_trusted_root_digest",
        )


@dataclass(slots=True, frozen=True)
class EvidenceDiscoveryPlan:
    """A complete, immutable discovery plan for one authorized subject.

    Invariants (P2 §4.1):

    - ``subject`` keeps its P1 ``adapter_id`` only as the registry-routing
      compatibility surface; new logic must not infer a unique Evidence Source
      from it;
    - ``sources`` is non-empty, bounded to :data:`MAX_PLAN_SOURCES`,
      deduplicated by the complete binding identity and deterministically
      sorted;
    - ``plan_fingerprint`` covers the authorized artifact scope, the complete
      source binding fingerprints and all expected policy/trusted-root
      digests, and is revalidated before collection and again before any
      in-memory state transition.
    """

    subject: AuthorizedArtifactSubject
    sources: tuple[EvidenceSourceBinding, ...]
    verification_bindings: tuple[EvidenceVerificationBinding, ...]
    plan_fingerprint: str

    def __post_init__(self) -> None:
        if not isinstance(self.subject, AuthorizedArtifactSubject):
            raise AdapterContractError(
                "EvidenceDiscoveryPlan.subject must be an "
                "AuthorizedArtifactSubject"
            )
        sources = _as_tuple(self.sources, "sources", EvidenceSourceBinding)
        if not sources:
            raise AdapterContractError(
                "EvidenceDiscoveryPlan.sources must not be empty"
            )
        if len(sources) > MAX_PLAN_SOURCES:
            raise AdapterContractError(
                f"EvidenceDiscoveryPlan.sources exceeds the maximum of "
                f"{MAX_PLAN_SOURCES}"
            )
        # Deduplicate + deterministically sort by the complete binding
        # identity; the fingerprint is part of the identity so two bindings
        # with equal adapter+key but different fingerprints fail closed.
        seen: set[str] = set()
        ordered: list[EvidenceSourceBinding] = []
        for source in sources:
            if source.binding_fingerprint in seen:
                raise AdapterContractError(
                    "EvidenceDiscoveryPlan.sources contains a duplicate "
                    "discovery binding identity"
                )
            seen.add(source.binding_fingerprint)
            ordered.append(source)
        ordered.sort(
            key=lambda s: (
                s.adapter_id.casefold(),
                s.source_target_key or "",
                s.binding_fingerprint,
            )
        )
        object.__setattr__(self, "sources", tuple(ordered))

        bindings = _as_tuple(
            self.verification_bindings, "verification_bindings",
            EvidenceVerificationBinding,
        )
        # Each verification binding must reference a source in this plan, and
        # the distinct canonical policy digests per source are bounded.
        source_by_fp = {s.binding_fingerprint: s for s in self.sources}
        digest_sets: dict[str, set[str]] = {}
        for binding in bindings:
            if binding.source_binding_fingerprint not in source_by_fp:
                raise AdapterContractError(
                    "EvidenceDiscoveryPlan verification binding references "
                    "an unknown source binding fingerprint"
                )
            digests = digest_sets.setdefault(
                binding.source_binding_fingerprint, set()
            )
            if binding.expected_policy_digest in digests:
                raise AdapterContractError(
                    "EvidenceDiscoveryPlan verification bindings contain a "
                    "duplicate canonical policy digest for one source"
                )
            digests.add(binding.expected_policy_digest)
            if len(digests) > MAX_POLICY_DIGESTS_PER_SOURCE:
                raise AdapterContractError(
                    "EvidenceDiscoveryPlan has more than "
                    f"{MAX_POLICY_DIGESTS_PER_SOURCE} distinct policy digests "
                    "on one source"
                )
        # Deterministically sort by the complete canonical binding tuple so
        # input-order permutations never change the plan fingerprint.
        ordered_bindings = sorted(
            bindings,
            key=lambda b: (
                b.source_binding_fingerprint,
                b.expected_policy_digest,
                b.expected_trusted_root_digest,
            ),
        )
        object.__setattr__(
            self, "verification_bindings", tuple(ordered_bindings),
        )

        _require_sha256_digest(
            self.plan_fingerprint, "EvidenceDiscoveryPlan.plan_fingerprint",
        )
        expected_plan = compute_plan_fingerprint(
            self.subject, self.sources, self.verification_bindings,
        )
        if self.plan_fingerprint != expected_plan:
            raise AdapterContractError(
                "EvidenceDiscoveryPlan.plan_fingerprint does not match its "
                "canonical plan facts"
            )


def compute_plan_fingerprint(
    subject: AuthorizedArtifactSubject,
    sources: tuple[EvidenceSourceBinding, ...],
    verification_bindings: tuple[EvidenceVerificationBinding, ...],
) -> str:
    """SHA-256 over the complete canonical plan facts.

    Covers the authorized artifact scope (repository_uri + digest_hex +
    application_id + scope fingerprint), the sorted complete source binding
    fingerprints and the sorted verification bindings by their *complete*
    canonical tuple — source binding fingerprint + policy digest + trusted-root
    digest — so a policy-to-source reassignment or a trusted-root swap changes
    the fingerprint.  Deterministic across runs.
    """
    if not isinstance(subject, AuthorizedArtifactSubject):
        raise AdapterContractError(
            "compute_plan_fingerprint requires an AuthorizedArtifactSubject"
        )
    scope = (
        f"{subject.repository_uri}|{subject.digest_hex}|"
        f"{subject.application_id}|{subject.scope_fingerprint}"
    )
    source_fps = sorted(s.binding_fingerprint for s in sources)
    policy_parts = sorted(
        (
            b.source_binding_fingerprint,
            b.expected_policy_digest,
            b.expected_trusted_root_digest,
        )
        for b in verification_bindings
    )
    parts = [
        "plan-v2",
        scope,
        ";".join(source_fps),
        ";".join(f"{s}|{p}|{r}" for s, p, r in policy_parts),
    ]
    return f"sha256:{hashlib_sha256_hex('||'.join(parts).encode('utf-8'))}"


@dataclass(slots=True, frozen=True)
class FetchedEvidenceCandidate:
    """A bounded, already-downloaded evidence object crossing the Adapter
    boundary (P2 §4.2).

    Locator/content digest separation is frozen:

    - ``locator_kind == oci_descriptor`` requires ``source_locator_digest``
      (the referrer manifest/index Descriptor digest) and the content digest
      is computed over ``raw_bytes`` — never substituted for the locator;
    - ``locator_kind == content_addressed`` (e.g. GitHub Bundle) requires
      ``source_locator_digest is None`` and a content digest over
      ``raw_bytes``;
    - ``content_digest`` must always equal the SHA-256 of ``raw_bytes``.
    """

    locator_kind: str
    source_locator_digest: str | None
    content_digest: str
    media_type: str
    artifact_type: str | None
    raw_bytes: bytes
    discovery_method: str
    annotations: tuple[tuple[str, str], ...]

    def __post_init__(self) -> None:
        validate_locator_kind(self.locator_kind)
        if self.locator_kind == LOCATOR_KIND_OCI_DESCRIPTOR:
            if self.source_locator_digest is None:
                raise AdapterContractError(
                    "oci_descriptor requires source_locator_digest"
                )
            _require_sha256_digest(
                self.source_locator_digest,
                "FetchedEvidenceCandidate.source_locator_digest",
            )
        else:  # content_addressed
            if self.source_locator_digest is not None:
                raise AdapterContractError(
                    "content_addressed requires source_locator_digest to be None"
                )
        _require_sha256_digest(
            self.content_digest, "FetchedEvidenceCandidate.content_digest",
        )
        _require_media_type(
            self.media_type, "FetchedEvidenceCandidate.media_type",
        )
        if self.artifact_type is not None:
            _require_media_type(
                self.artifact_type, "FetchedEvidenceCandidate.artifact_type",
            )
        if not isinstance(self.raw_bytes, bytes) or not self.raw_bytes:
            raise AdapterContractError(
                "FetchedEvidenceCandidate.raw_bytes must be non-empty bytes"
            )
        if self.content_digest[7:] != hashlib_sha256_hex(self.raw_bytes):
            raise AdapterContractError(
                "FetchedEvidenceCandidate.content_digest does not match the "
                "raw_bytes content"
            )
        _require_state_token(
            self.discovery_method,
            "FetchedEvidenceCandidate.discovery_method",
        )
        object.__setattr__(
            self, "annotations",
            _normalize_annotations(
                self.annotations, "FetchedEvidenceCandidate.annotations",
            ),
        )


@dataclass(slots=True, frozen=True)
class EvidenceSourceCollection:
    """The canonical result of one Adapter evidence-source collection.

    ``authority`` reflects only whether the approved scope and pagination
    completed (never evidence trust).  A source failure/revocation never
    rolls back another source's completed in-memory result, but the aggregate
    cannot be authoritative success when any required source is partial,
    failed or revoked.
    """

    subject: AuthorizedArtifactSubject
    adapter_id: str
    binding_fingerprint: str
    authority: SnapshotAuthority
    objects: tuple[FetchedEvidenceCandidate, ...]
    quality: tuple[AdapterProblem, ...]
    pages_fetched: int
    records_seen: int

    def __post_init__(self) -> None:
        if not isinstance(self.subject, AuthorizedArtifactSubject):
            raise AdapterContractError(
                "EvidenceSourceCollection.subject must be an "
                "AuthorizedArtifactSubject"
            )
        validate_adapter_id(self.adapter_id)
        _require_sha256_digest(
            self.binding_fingerprint,
            "EvidenceSourceCollection.binding_fingerprint",
        )
        if not isinstance(self.authority, SnapshotAuthority):
            raise AdapterContractError(
                "EvidenceSourceCollection.authority must be a "
                "SnapshotAuthority member"
            )
        objects = _as_tuple(
            self.objects, "objects", FetchedEvidenceCandidate,
        )
        # Deduplicate by (discovery_method, content_digest) so a single
        # Statement is not copied as two objects from one source run.
        seen: set[tuple[str, str]] = set()
        for obj in objects:
            key = (obj.discovery_method, obj.content_digest)
            if key in seen:
                raise AdapterContractError(
                    "EvidenceSourceCollection.objects contains a duplicate "
                    "content identity"
                )
            seen.add(key)
        object.__setattr__(self, "objects", objects)
        quality = _as_tuple(self.quality, "quality", AdapterProblem)
        object.__setattr__(self, "quality", quality)
        _require_int(
            self.pages_fetched, "EvidenceSourceCollection.pages_fetched",
            minimum=0,
        )
        _require_int(
            self.records_seen, "EvidenceSourceCollection.records_seen",
            minimum=0,
        )


class EvidenceSourceAdapter(Protocol):
    """A high-level adapter that collects evidence for one discovery source.

    The Adapter completes all Provider-specific pagination, locator handling
    and bounded download; dynamic URLs/headers/cursors never cross back into
    Core.  ``source_target_key`` is the same-Application source-repository
    target or ``None`` for the artifact-routed OCI case.
    """

    descriptor: AdapterDescriptor

    def collect_evidence(
        self,
        subject: AuthorizedArtifactSubject,
        source_target_key: str | None,
    ) -> AdapterResult[EvidenceSourceCollection]: ...


# Plan-oriented TargetSource extension — P2 §4.1.  The old subject-only
# methods remain the P1 compatibility surface; plan methods are the new
# discovery contract.  In P2-B they are implemented by pure/in-memory
# collaborators only and are NOT wired to the production Engine.


class EvidencePlanTargetSource(Protocol):
    """Server-side source of authorized discovery plans.

    The canonical plan is recomputed and revalidated before any collection
    and again immediately before any in-memory state transition, so a scope,
    source or policy revocation fails the write closed.
    """

    def enumerate_authorized_plans(
        self, limit: int,
    ) -> tuple[EvidenceDiscoveryPlan, ...]:
        """Return the current authorized plans, deterministically ordered,
        deduplicated and bounded — aggregate overflow fails closed."""
        ...

    def resolve_plan(
        self,
        target_key: str | None = None,
        artifact_id: str | None = None,
    ) -> tuple[EvidenceDiscoveryPlan, ...]:
        """Resolve authorized plan(s) by exact canonical ``target_key`` or
        ``artifact_id``; empty tuple when nothing matches."""
        ...

    def revalidate_plan(self, plan: EvidenceDiscoveryPlan) -> str | None:
        """Re-validate *plan* against the same authoritative source.  Returns
        ``None`` when still authorized (identity, scope, sources and policy
        digests all match); otherwise a stable fail-closed error code."""
        ...

    def revalidate_plan_in_transaction(
        self, conn: Any, plan: EvidenceDiscoveryPlan,
    ) -> str | None:
        """Terminal revalidation on the caller's open write-transaction
        connection — the terminal TOCTOU boundary.  Must run on the supplied
        connection, never commit/rollback the caller's transaction."""
        ...
