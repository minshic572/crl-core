"""API request-validation and error primitives extracted from :mod:`crl.api`."""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import urlsplit

from . import database
from .operations.queue import (
    ERR_APPLICATION_EXISTS,
    ERR_APPLICATION_NOT_FOUND,
    ERR_APPLICATION_RESERVED,
    ERR_IDEMPOTENCY_CONFLICT,
    ERR_OPERATION_IN_PROGRESS,
    ERR_REPOSITORY_INACTIVE,
    ERR_REPOSITORY_NOT_FOUND,
    ERR_REQUEST_TOO_LARGE,
)
from .shared import parse_canonical_oci_repository_uri as _parse_oci_uri


_PROVENANCE_REPO_URI_MAX = 2048
_MAX_QUERY_VALUE_LEN = 256
_COMMIT_SHA_40_64_RE = re.compile(r"^[0-9a-f]{40}$|^[0-9a-f]{64}$")


class _HttpError(Exception):
    def __init__(self, status: int, code: str, message: str,
                 headers: dict[str, str] | None = None):
        self.status = status
        self.code = code
        self.message = message
        self.headers = headers or {}


def _validate_full_commit_sha(value: str) -> str:
    """Validate a full commit SHA: 40 or 64 lowercase hex.

    Rejects prefixes, tags, refs, uppercase hex, and control characters.
    This matches migration 008's CHECK constraint
    ``length(commit_sha) IN (40,64)`` so that 64-byte Commit SHAs written
    by Link-A can be queried.  (``validate_commit_sha`` only accepts 40.)
    """
    if not isinstance(value, str) or not _COMMIT_SHA_40_64_RE.match(value):
        raise _HttpError(
            400, "bad_request",
            "commit SHA must be 40 or 64 lowercase hex characters")
    return value


# A sha256 digest query value: bare 64 lowercase hex, or prefixed.
_DIGEST_BARE_RE = re.compile(r"^[0-9a-f]{64}$")
_DIGEST_PREFIXED_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


def _normalize_digest_query(value: str) -> str:
    """Normalise a digest query parameter to bare 64 lowercase hex.

    Phase 0 contract: accepts both ``<64 lowercase hex>`` and
    ``sha256:<64 lowercase hex>`` and normalises internally to bare hex so
    the SQLite index (``digest_hex``) can be filtered exactly.  Any other
    value is a 400 ``bad_request``.
    """
    if not isinstance(value, str):
        raise _HttpError(400, "bad_request", "digest must be sha256 hex")
    if _DIGEST_BARE_RE.match(value):
        return value
    if _DIGEST_PREFIXED_RE.match(value):
        return value[len("sha256:"):]
    raise _HttpError(400, "bad_request", "digest must be sha256 hex")


# Evidence ID used by the SLSA Provenance read-only API.  Platform IDs are
# ``ev-<64hex>``; the regex below also guarantees the value is safe to embed
# verbatim in a ``Content-Disposition`` filename (no quotes / CRLF / path).
_EVIDENCE_ID_RE = re.compile(r"^[A-Za-z0-9._-]+$")


def _validate_evidence_id(evidence_id: str) -> None:
    if not evidence_id or len(evidence_id) > 128:
        raise _HttpError(400, "bad_request", "invalid evidence ID")
    if "/" in evidence_id or ".." in evidence_id:
        raise _HttpError(400, "bad_request", "invalid evidence ID")
    if _EVIDENCE_ID_RE.match(evidence_id) is None:
        raise _HttpError(400, "bad_request", "invalid evidence ID")


def _normalize_provenance_repository_uri(value: str) -> str:
    """Validate a Provenance ``repositoryUri`` query parameter.

    Applies only the existing, unambiguous OCI Repository URI normalization
    (``parse_canonical_oci_repository_uri``); no case-folding of the path, no
    path-segment removal, no Tag resolution, no network redirects.  Tags and
    digests are additionally rejected because canonical OCI repository path
    segments never contain ``:``.
    """
    if not isinstance(value, str) or not value:
        raise _HttpError(400, "bad_request",
                         "repositoryUri must not be empty")
    if len(value) > _PROVENANCE_REPO_URI_MAX:
        raise _HttpError(400, "bad_request", "repositoryUri is too long")
    if any(ord(ch) < 0x20 for ch in value):
        raise _HttpError(400, "bad_request",
                         "repositoryUri contains control characters")
    try:
        canonical = _parse_oci_uri(value)
    except ValueError as exc:
        raise _HttpError(400, "bad_request", f"invalid repositoryUri: {exc}")
    # Reject a Tag/Digest smuggled into the canonical path: OCI repository
    # path segments never contain a colon.
    path = canonical[len("oci://"):]
    sep = path.find("/")
    rel = path[sep + 1:] if sep != -1 else ""
    if ":" in rel:
        raise _HttpError(400, "bad_request",
                         "repositoryUri must not contain a tag or digest")
    return canonical


def _normalize_source_repo_uri(value: str) -> str:
    """Validate a Git source repository URI (http/https, no userinfo).

    Rejects control characters, empty values, non-http(s) schemes,
    userinfo, query strings, and fragments.
    """
    stripped = value.strip()
    if not stripped:
        raise _HttpError(400, "bad_request",
                         "sourceRepositoryUri must not be empty")
    if len(stripped) > _MAX_QUERY_VALUE_LEN:
        raise _HttpError(400, "bad_request",
                         "sourceRepositoryUri is too long")
    if any(ord(ch) < 0x20 for ch in stripped):
        raise _HttpError(400, "bad_request",
                         "sourceRepositoryUri contains control characters")
    try:
        parsed = urlsplit(stripped)
    except ValueError:
        raise _HttpError(400, "bad_request",
                         "sourceRepositoryUri is not a valid URI")
    if parsed.scheme not in ("http", "https"):
        raise _HttpError(400, "bad_request",
                         "sourceRepositoryUri scheme must be http or https")
    if parsed.username is not None or parsed.password is not None:
        raise _HttpError(400, "bad_request",
                         "sourceRepositoryUri must not contain userinfo")
    if not parsed.hostname:
        raise _HttpError(400, "bad_request",
                         "sourceRepositoryUri must include a hostname")
    if parsed.query:
        raise _HttpError(400, "bad_request",
                         "sourceRepositoryUri must not contain a query string")
    if parsed.fragment:
        raise _HttpError(400, "bad_request",
                         "sourceRepositoryUri must not contain a fragment")
    return stripped


def _normalize_artifact_repo_uri(value: str) -> str:
    """Validate an OCI artifact repository URI (oci://authority/name...).

    Rejects control characters, non-oci schemes, userinfo, query strings,
    and fragments.
    """
    stripped = value.strip()
    if not stripped:
        raise _HttpError(400, "bad_request",
                         "artifactRepositoryUri must not be empty")
    if len(stripped) > _MAX_QUERY_VALUE_LEN:
        raise _HttpError(400, "bad_request",
                         "artifactRepositoryUri is too long")
    if any(ord(ch) < 0x20 for ch in stripped):
        raise _HttpError(400, "bad_request",
                         "artifactRepositoryUri contains control characters")
    try:
        parsed = urlsplit(stripped)
    except ValueError:
        raise _HttpError(400, "bad_request",
                         "artifactRepositoryUri is not a valid URI")
    if parsed.scheme != "oci":
        raise _HttpError(400, "bad_request",
                         "artifactRepositoryUri scheme must be oci")
    if parsed.username is not None or parsed.password is not None:
        raise _HttpError(400, "bad_request",
                         "artifactRepositoryUri must not contain userinfo")
    if not parsed.hostname:
        raise _HttpError(400, "bad_request",
                         "artifactRepositoryUri must include a hostname")
    if parsed.query:
        raise _HttpError(400, "bad_request",
                         "artifactRepositoryUri must not contain a query string")
    if parsed.fragment:
        raise _HttpError(400, "bad_request",
                         "artifactRepositoryUri must not contain a fragment")
    return stripped


_MATERIAL_EVIDENCE_ID_RE = re.compile(r"[A-Za-z0-9._-]+")


def _validate_material_evidence_id(value: str) -> None:
    if not isinstance(value, str) or not value or len(value) > 128:
        raise _HttpError(400, "bad_request", "invalid evidence ID")
    if "/" in value or ".." in value:
        raise _HttpError(400, "bad_request", "invalid evidence ID")
    if _MATERIAL_EVIDENCE_ID_RE.fullmatch(value) is None:
        raise _HttpError(400, "bad_request", "invalid evidence ID")


_AEB_ID_RE = re.compile(r"^aeb-[0-9a-f]{64}$")
_AEB_STATUS_VALUES = frozenset({
    "queued", "planning", "running", "succeeded",
    "completed_with_failures", "blocked", "cancelling", "cancelled", "failed",
})


def _validate_aeb_id(value: str) -> str:
    if not isinstance(value, str) or not _AEB_ID_RE.match(value):
        raise _HttpError(400, "bad_request", "invalid batch id")
    return value


def _try_parse_json(body_bytes: bytes):    # type: ignore[return]
    """Try to parse request body as JSON, raise _HttpError on failure."""
    if len(body_bytes) > 65536:
        raise _HttpError(413, ERR_REQUEST_TOO_LARGE,
                        "request body exceeds 64 KiB limit")
    try:
        return json.loads(body_bytes.decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise _HttpError(400, "bad_request", "request body is not valid JSON")


def _parse_json_strict(body_bytes: bytes):    # type: ignore[return]
    """Parse JSON while rejecting duplicate keys (closed Scope envelopes)."""
    def _pairs(items):
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate key")
            result[key] = value
        return result

    try:
        return json.loads(body_bytes.decode("utf-8"), object_pairs_hook=_pairs)
    except (json.JSONDecodeError, UnicodeDecodeError, ValueError):
        raise _HttpError(400, "bad_request", "request body is not valid JSON")


def _repository_status(db_path: str, repository_uri: str) -> str | None:
    with database.open_connection(db_path) as conn:
        row = conn.execute(
            "SELECT status FROM scope_repositories WHERE repository_uri = ?",
            (repository_uri,),
        ).fetchone()
    return None if row is None else row["status"]


def _reject_inactive_target(db_path: str, target: dict[str, Any]) -> None:
    """Tier 1/2 creation gate: an inactive repository accepts no new work."""
    raw_uri = target.get("repositoryUri")
    if raw_uri is None:
        raw_uri = target.get("uri")
    if not isinstance(raw_uri, str):
        return
    try:
        uri = _parse_oci_uri(raw_uri)
    except ValueError:
        return
    if _repository_status(db_path, uri) == "inactive":
        raise _HttpError(409, ERR_REPOSITORY_INACTIVE,
                         "the repository is inactive")


def _management_error_status(code: str) -> int:
    if code == ERR_APPLICATION_NOT_FOUND or code == ERR_REPOSITORY_NOT_FOUND:
        return 404
    if code in (ERR_APPLICATION_EXISTS, ERR_APPLICATION_RESERVED,
                ERR_OPERATION_IN_PROGRESS, ERR_IDEMPOTENCY_CONFLICT):
        return 409
    return 400
