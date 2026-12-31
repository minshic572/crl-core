"""
Shared read-only OCI Artifact runtime revalidation (W3).

One stable source of truth for the core Artifact identity + authorization
checks that Operation creation, the Worker pre-flight and the Worker
terminal-transaction re-check must all perform **independently**.  Every check
fails closed with a stable error code; there is no substring/prefix identity
matching, no external call, and no write.

Authorization (design §4.1/§4.2): the single predicate is whether the
Artifact's canonical Repository URI is a member of ``scope_repositories``.
Harbor project management / inventory, Provider-private grouping, project
prefixes, application matching and frozen configuration targets are NOT
authorization predicates.  The membership denial code is the unified stable
``target_not_allowed``.

The call sites still execute their own checks (each opens its own connection
or reuses the terminal-transaction connection) — they simply share the same
semantics and error codes, so the creation thread, the Worker pre-flight and
the post-external-return re-check can never drift on what counts as a valid,
currently-authorized OCI Artifact target.
"""

from __future__ import annotations

import re
import sqlite3
from typing import Any

from .project_scope import repository_is_in_scope
from .shared import parse_canonical_oci_repository_uri

# ---------------------------------------------------------------------------
# Stable error codes
# ---------------------------------------------------------------------------

ERR_TARGET_NOT_FOUND = "target_not_found"
ERR_TARGET_NOT_ALLOWED = "target_not_allowed"
ERR_INVALID_ARTIFACT_PROJECTION = "invalid_artifact_projection"
ERR_OPERATION_TYPE_DISABLED = "operation_type_disabled"
ERR_TOOL_OPERATIONS_DISABLED = "tool_operations_disabled"
ERR_SIGNING_DISABLED = "signing_disabled"

# Blocked codes reachable from the shared runtime preflight (the same stable
# codes used by the Operation creation thread / API).
_ARTIFACT_SCOPE_CODES = frozenset({
    ERR_TARGET_NOT_FOUND,
    ERR_TARGET_NOT_ALLOWED,
    ERR_INVALID_ARTIFACT_PROJECTION,
})

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


class ArtifactRuntimeError(Exception):
    """A stable, sanitized Artifact runtime revalidation failure.

    ``code`` is a stable, non-sensitive error code.  The message is fixed and
    never carries the exception text, DB content, URL userinfo, Authorization,
    Token or response fragments.
    """

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


def is_runtime_error_code(code: str) -> bool:
    """True when *code* is a code produced by this module."""
    return code in _ARTIFACT_SCOPE_CODES


def _load_artifact_row(
    conn: sqlite3.Connection,
    artifact_id: str,
) -> Any:
    """Load an Artifact row and validate its stored identity is canonical.

    Fails closed with ``ArtifactRuntimeError`` when the row is missing, its
    Repository URI is not canonical, or its digest is not a full lowercase
    ``sha256:<64hex>``.
    """
    row = conn.execute(
        "SELECT id, repository_uri, digest_algorithm, digest_hex, "
        "       application_id, last_seen_at, artifact_kind, platform_os, platform_arch "
        "FROM artifacts WHERE id = ?",
        (artifact_id,),
    ).fetchone()
    if row is None:
        raise ArtifactRuntimeError(ERR_TARGET_NOT_FOUND)
    try:
        canonical = parse_canonical_oci_repository_uri(row["repository_uri"])
    except ValueError:
        raise ArtifactRuntimeError(ERR_INVALID_ARTIFACT_PROJECTION)
    if canonical != row["repository_uri"]:
        raise ArtifactRuntimeError(ERR_INVALID_ARTIFACT_PROJECTION)
    if row["digest_algorithm"] != "sha256" or not _SHA256_HEX_RE.match(
            row["digest_hex"]):
        raise ArtifactRuntimeError(ERR_INVALID_ARTIFACT_PROJECTION)
    return row


def validate_artifact_identity(
    conn: sqlite3.Connection,
    *,
    artifact_id: str,
    claimed_repository_uri: str,
    claimed_digest_algorithm: str,
    claimed_digest_hex: str,
) -> Any:
    """Validate an Artifact row exists and matches the claimed identity exactly.

    Requires the Artifact's stable ID, canonical Repository URI,
    ``digest_algorithm=sha256`` and 64-lowercase-hex digest to all match the
    claimed target.  Any mismatch fails closed with a stable code.
    """
    row = _load_artifact_row(conn, artifact_id)
    if row["repository_uri"] != claimed_repository_uri:
        raise ArtifactRuntimeError(ERR_TARGET_NOT_FOUND)
    if (claimed_digest_algorithm != row["digest_algorithm"]
            or claimed_digest_hex != row["digest_hex"]):
        raise ArtifactRuntimeError(ERR_TARGET_NOT_FOUND)
    return row


def load_validated_artifact(
    conn: sqlite3.Connection,
    artifact_id: str,
) -> Any:
    """Load an Artifact and validate its stored identity is canonical
    (format-only check, no claimed comparison).  Used by the read-only
    eligibility calculator.
    """
    return _load_artifact_row(conn, artifact_id)


def validate_artifact_scope(
    conn: sqlite3.Connection,
    *,
    artifact: Any,
) -> None:
    """Re-validate authorization for a validated Artifact row.

    The single predicate is membership of the Artifact's canonical Repository
    URI in ``scope_repositories``.  Anything else — including a frozen
    configuration target, Harbor inventory presence or project management —
    cannot authorize.  Raises ``ArtifactRuntimeError('target_not_allowed')``
    when the Repository is not in scope.
    """
    repository_uri = artifact["repository_uri"]
    if not repository_is_in_scope(conn, repository_uri):
        raise ArtifactRuntimeError(ERR_TARGET_NOT_ALLOWED)


def revalidate_artifact_runtime(
    conn: sqlite3.Connection,
    *,
    artifact_id: str,
    claimed_repository_uri: str,
    claimed_digest_algorithm: str,
    claimed_digest_hex: str,
    check_scope: bool = True,
) -> Any:
    """Shared read-only OCI Artifact identity + scope revalidation entry point.

    Raises ``ArtifactRuntimeError`` with a stable code on any failure and
    returns the validated Artifact row on success.  ``check_scope=False`` skips
    the scope check (used only where the caller supplies its own scope
    resolution, never to bypass authorization).
    """
    artifact = validate_artifact_identity(
        conn,
        artifact_id=artifact_id,
        claimed_repository_uri=claimed_repository_uri,
        claimed_digest_algorithm=claimed_digest_algorithm,
        claimed_digest_hex=claimed_digest_hex,
    )
    if check_scope:
        validate_artifact_scope(conn, artifact=artifact)
    return artifact


def analysis_platform(artifact: Any) -> str | None:
    if artifact["artifact_kind"] == "ociImageIndex":
        return None
    parts = (artifact["platform_os"], artifact["platform_arch"])
    if any(not isinstance(p, str) or p == "unknown" or
           not re.fullmatch(r"[a-z0-9][a-z0-9_.-]{0,31}", p) for p in parts):
        return None
    return "/".join(parts)
