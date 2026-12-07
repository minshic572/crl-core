"""v0.1 Slice 2 — authoritative managed-repository scope and read-only projection.

This module owns the ONE authoritative Scope table introduced by Migration 027,
``scope_repositories``.  It is deliberately split into two halves:

* the **Writer** (:func:`record_managed_repositories`) is called ONLY by the
  Worker, inside the same ``BEGIN IMMEDIATE`` transaction as the successful
  ``sync-repository-selection`` Operation terminal state.  The HTTP request
  thread never calls it, so a failed or unconfirmed selection can never leave a
  half-written inclusion.
* the **read-only projection** (:func:`list_managed_repositories` and
  :func:`list_observed_repositories`) is pure ``SELECT`` over
  ``scope_repositories`` plus the neutral, rebuildable
  ``observed_repositories`` discovery projection (W5 neutralization).  Harbor
  inventory staging is adapter-private and never authorizes or confirms.

Stable identity is the canonical OCI Repository URI
(``oci://<authority>/<path>``) — never a Tag, Branch, digest or Provider-private
id.  ``repository_uri`` is the unique key, so a repeated inclusion is idempotent
and never produces a duplicate row.

W3: :func:`repository_is_in_scope` is the single authorization membership
query used by the whole authorization path.
"""

from __future__ import annotations

import re
import sqlite3
from typing import Any, Iterable

from .database import open_connection
from .application_identity import (
    ApplicationIdentityError,
    derived_display_name,
    normalize_application_key,
    normalize_application_reference,
    normalize_display_name,
)
from .shared import parse_canonical_oci_repository_uri, stable_id

# ---------------------------------------------------------------------------
# Projection schemas (read-only API shapes)
# ---------------------------------------------------------------------------

MANAGED_REPOSITORIES_SCHEMA = "crl-managed-repositories-v1"
OBSERVED_REPOSITORIES_SCHEMA = "crl-observed-repositories-v1"

# The number of included repositories in a single selection sync is bounded by
# the frozen request contract (SELECTION_TARGETS_MAX in crl.operations.queue).
MAX_MANAGED_PER_WRITE = 256

# Stable error code surfaced when the authoritative write fails closed.
ERR_SCOPE_PERSISTENCE_FAILED = "scope_persistence_failed"

_ADAPTER_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")


class ScopePersistenceError(Exception):
    """Raised when the authoritative managed-scope write must fail closed."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def _require_adapter_id(value: Any) -> str:
    if not isinstance(value, str) or not _ADAPTER_ID_RE.match(value):
        raise ScopePersistenceError("invalid_scope_adapter_id")
    return value


def _require_application(value: Any) -> str:
    try:
        return normalize_application_reference(value)
    except ApplicationIdentityError:
        raise ScopePersistenceError("invalid_scope_application") from None


def scope_repository_uri(registry_origin: str, repository: str) -> str:
    """Return the canonical ``oci://<authority>/<path>`` managed identity.

    ``registry_origin`` is the server-fixed adapter origin (never client input)
    and ``repository`` is the validated selection path.  The result is parsed by
    the shared canonical OCI Repository URI parser, so a malformed origin or
    path fails closed instead of producing a look-alike identity.
    """
    from .application_identity import canonical_registry_authority

    authority = canonical_registry_authority(registry_origin)
    if authority is None:
        raise ScopePersistenceError("invalid_scope_registry_origin")
    try:
        return parse_canonical_oci_repository_uri(
            f"oci://{authority}/{repository}")
    except ValueError:
        raise ScopePersistenceError("invalid_scope_repository_uri") from None


def record_managed_repositories(
    conn: sqlite3.Connection,
    *,
    adapter_id: str,
    entries: Iterable[tuple[str, str] | tuple[str, str, str | None]],
    source_operation_id: str,
    managed_at: str,
    configured_display_names: dict[str, str] | None = None,
) -> int:
    """Idempotently persist the explicitly included repositories.

    *entries* is a sequence of ``(repository_uri, application)`` or
    ``(repository_uri, application, nickname)`` tuples with canonical
    ``oci://`` URIs.  The unique key ``repository_uri`` makes a repeated
    inclusion an update, never a duplicate row.

    Missing ``applications`` rows are created in the SAME transaction with
    ``id = stable_id('app', slug)``.  The display-name precedence is configured
    explicit value > request nickname > the key's last path component, and an
    existing row is never updated (``ON CONFLICT(slug) DO NOTHING``).

    This function executes only parameterised ``INSERT ... ON CONFLICT``
    statements on the caller's connection and NEVER commits or rolls back: the
    Worker terminal transaction owns the atomic boundary, so the managed rows
    and the Operation's ``succeeded`` state commit together or not at all.

    Raises :class:`ScopePersistenceError` on any invalid input or bound
    violation — the caller must fail the Operation closed instead of writing a
    partial inclusion.
    """
    adapter = _require_adapter_id(adapter_id)
    if not isinstance(source_operation_id, str) \
            or not 1 <= len(source_operation_id) <= 128:
        raise ScopePersistenceError("invalid_scope_source_operation")
    if not isinstance(managed_at, str) \
            or not 1 <= len(managed_at) <= 64:
        raise ScopePersistenceError("invalid_scope_managed_at")

    normalized: dict[str, str] = {}
    nicknames: dict[str, str] = {}
    for entry in entries:
        if not isinstance(entry, (tuple, list)) or len(entry) not in (2, 3):
            raise ScopePersistenceError("invalid_scope_entry")
        repository_uri, application = entry[0], entry[1]
        nickname_raw = entry[2] if len(entry) == 3 else None
        try:
            canonical = parse_canonical_oci_repository_uri(repository_uri)
        except ValueError:
            raise ScopePersistenceError("invalid_scope_repository_uri") from None
        normalized[canonical] = _require_application(application)
        try:
            nickname = normalize_display_name(nickname_raw)
        except ApplicationIdentityError:
            raise ScopePersistenceError(
                "invalid_scope_application_display_name") from None
        if nickname is not None:
            previous = nicknames.get(normalized[canonical])
            if previous is not None and previous != nickname:
                raise ScopePersistenceError(
                    "conflicting_scope_application_display_name")
            nicknames[normalized[canonical]] = nickname

    if len(normalized) > MAX_MANAGED_PER_WRITE:
        raise ScopePersistenceError("scope_entry_limit_exceeded")

    configured: dict[str, str] = {}
    for slug, display_name in (configured_display_names or {}).items():
        try:
            key = normalize_application_key(slug)
            name = normalize_display_name(display_name)
        except ApplicationIdentityError:
            raise ScopePersistenceError(
                "invalid_scope_configured_display_name") from None
        if name is not None:
            configured[key] = name

    conn.execute("SAVEPOINT crl_scope_write")
    try:
        for application in sorted(set(normalized.values())):
            display_name = (
                configured.get(application)
                or nicknames.get(application)
                or derived_display_name(application)
            )
            conn.execute(
                "INSERT INTO applications (id, slug, display_name, created_at) "
                "VALUES (?, ?, ?, ?) ON CONFLICT(slug) DO NOTHING",
                (stable_id("app", application), application, display_name,
                 managed_at),
            )

        for repository_uri in sorted(normalized):
            conn.execute(
                "INSERT INTO scope_repositories ("
                "repository_uri, adapter_id, application, managed_at, "
                "source_operation_id) VALUES (?, ?, ?, ?, ?) "
                "ON CONFLICT(repository_uri) DO UPDATE SET "
                "adapter_id = excluded.adapter_id, "
                "application = excluded.application, "
                "managed_at = excluded.managed_at, "
                "source_operation_id = excluded.source_operation_id",
                (repository_uri, adapter, normalized[repository_uri],
                 managed_at, source_operation_id),
            )
    except Exception:
        conn.execute("ROLLBACK TO crl_scope_write")
        conn.execute("RELEASE crl_scope_write")
        raise ScopePersistenceError(ERR_SCOPE_PERSISTENCE_FAILED) from None
    conn.execute("RELEASE crl_scope_write")
    return len(normalized)


# ---------------------------------------------------------------------------
# Read-only projections
# ---------------------------------------------------------------------------

def list_managed_repositories(db_path: str) -> dict[str, Any]:
    """Return the authoritative 'included / managed' Repository list.

    Deterministic ordering by ``repository_uri``.  ``source_operation_id`` is
    the exact Selection Sync Operation that last declared the inclusion.
    """
    with open_connection(db_path) as conn:
        rows = conn.execute(
            "SELECT repository_uri, adapter_id, application, managed_at, "
            "source_operation_id FROM scope_repositories "
            "ORDER BY repository_uri ASC"
        ).fetchall()
    items = [{
        "repositoryUri": row["repository_uri"],
        "adapterId": row["adapter_id"],
        "application": row["application"],
        "managedAt": row["managed_at"],
        "sourceOperationId": row["source_operation_id"],
    } for row in rows]
    return {
        "schema": MANAGED_REPOSITORIES_SCHEMA,
        "count": len(items),
        "items": items,
    }


def list_observed_repositories(db_path: str) -> dict[str, Any]:
    """Return the neutral 'observed' Repository discovery projection.

    Reads the rebuildable, read-only ``observed_repositories`` table (Harbor
    inventory is unconditionally neutralized there).  This projection never
    participates in authorization or confirmation; a row's ``managed`` flag is
    True exactly when its canonical Repository URI is in the authoritative
    ``scope_repositories`` table.

    Ordering is deterministic by ``repository_uri`` on the same row.
    """
    with open_connection(db_path) as conn:
        rows = conn.execute(
            "SELECT o.repository_uri, o.repository_path, o.project_name, "
            "o.adapter_id, o.observed_at, "
            "CASE WHEN sr.repository_uri IS NULL THEN 0 ELSE 1 END AS managed "
            "FROM observed_repositories o "
            "LEFT JOIN scope_repositories sr "
            "ON sr.repository_uri = o.repository_uri "
            "ORDER BY o.repository_uri ASC"
        ).fetchall()
    items = [{
        "repositoryUri": row["repository_uri"],
        "repositoryPath": row["repository_path"],
        "projectName": row["project_name"],
        "adapterId": row["adapter_id"],
        "visibilityStatus": "visible",
        "observedAt": row["observed_at"],
        "managed": bool(row["managed"]),
    } for row in rows]
    return {
        "schema": OBSERVED_REPOSITORIES_SCHEMA,
        "count": len(items),
        "items": items,
    }


def repository_is_in_scope(
    conn: sqlite3.Connection,
    repository_uri: str,
) -> bool:
    """True only when the canonical Repository URI is in ``scope_repositories``.

    This is the single authorization membership predicate (W3).  A non-canonical
    or malformed URI never authorizes.
    """
    if not isinstance(repository_uri, str) or not repository_uri:
        return False
    try:
        canonical = parse_canonical_oci_repository_uri(repository_uri)
    except ValueError:
        return False
    row = conn.execute(
        "SELECT 1 FROM scope_repositories WHERE repository_uri = ?",
        (canonical,),
    ).fetchone()
    return row is not None


def record_observed_repositories(
    conn: sqlite3.Connection,
    *,
    adapter_id: str,
    entries: Iterable[tuple[str, str]],
    observed_at: str,
) -> int:
    """Idempotently persist the neutral discovery projection.

    *entries* is a sequence of ``(repository_uri, project_name)`` pairs with
    canonical ``oci://`` URIs.  Executes only parameterised
    ``INSERT ... ON CONFLICT`` statements on the caller's connection; the
    caller owns the transaction.  Never commits or rolls back.  A repeated
    observation is an update, never a duplicate row.
    """
    adapter = _require_adapter_id(adapter_id)
    if not isinstance(observed_at, str) or not 1 <= len(observed_at) <= 64:
        raise ScopePersistenceError("invalid_observed_at")
    normalized: dict[str, str] = {}
    for pair in entries:
        if not isinstance(pair, (tuple, list)) or len(pair) != 2:
            raise ScopePersistenceError("invalid_observed_entry")
        repository_uri, project_name = pair
        try:
            canonical = parse_canonical_oci_repository_uri(repository_uri)
        except ValueError:
            raise ScopePersistenceError(
                "invalid_observed_repository_uri") from None
        if not isinstance(project_name, str) or not (
                1 <= len(project_name) <= 128):
            raise ScopePersistenceError("invalid_observed_project_name")
        normalized[canonical] = project_name
    if len(normalized) > MAX_MANAGED_PER_WRITE:
        raise ScopePersistenceError("observed_entry_limit_exceeded")
    for repository_uri in sorted(normalized):
        path = repository_uri[len("oci://"):].partition("/")[2]
        conn.execute(
            "INSERT INTO observed_repositories ("
            "adapter_id, repository_uri, repository_path, project_name, "
            "observed_at) VALUES (?, ?, ?, ?, ?) "
            "ON CONFLICT(adapter_id, repository_uri) DO UPDATE SET "
            "repository_path = excluded.repository_path, "
            "project_name = excluded.project_name, "
            "observed_at = excluded.observed_at",
            (adapter, repository_uri, path, normalized[repository_uri],
             observed_at),
        )
    return len(normalized)
