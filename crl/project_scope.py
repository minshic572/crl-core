"""
Repository scope — single authorization authority (W3).

``scope_repositories`` (canonical Repository URI unique key, written only by
the Worker inside a successful selection-sync Operation transaction) is the
ONLY authorization scope authority.  This module exposes the read helpers the
Operation creation thread, the Worker pre-flight / terminal re-check, the batch
planner/coordinator and the dynamic sync target builder share, so they can
never drift on what "currently authorized" means.

Design contract (docs/review-handoffs/...-design-r5.md §4.1/§4.2/§3.7.2):

- The single predicate is membership of the Artifact's canonical Repository URI
  in ``scope_repositories``.
- Harbor project management, Harbor inventory, Provider-private grouping,
  project prefixes, application matching and frozen configuration targets are
  NOT authorization predicates.  The legacy managed-project JOIN and the
  ``ManagedHarbor*`` compatibility layer are removed.
- There is no dependency on the retired DSR / Phase G tables.
"""

from __future__ import annotations

import sqlite3
from typing import Any

from .shared import parse_canonical_oci_repository_uri

# Stable error codes.  Only ``target_not_allowed`` is produced by the W3
# authorization path; the remaining codes are retained as named constants so
# downstream response vocabularies stay stable, but they are never the result
# of the single scope predicate.
ERR_TARGET_NOT_ALLOWED = "target_not_allowed"

# Legacy Harbor/policy codes — no longer produced by the authorization path.
ERR_HARBOR_PROJECT_NOT_FOUND = "harbor_project_not_found"
ERR_HARBOR_PROJECT_NOT_VISIBLE = "harbor_project_not_visible"
ERR_HARBOR_REPOSITORY_NOT_FOUND = "harbor_repository_not_found"
ERR_HARBOR_REPOSITORY_NOT_VISIBLE = "harbor_repository_not_visible"
ERR_APPLICATION_NOT_FOUND = "application_not_found"
ERR_MANAGED_PROJECT_REQUIRED = "managed_project_required"
ERR_MANAGED_PROJECT_SCOPE_REVOKED = "managed_project_scope_revoked"
ERR_PROJECT_PREFIX_MISMATCH = "project_prefix_mismatch"
ERR_POLICY_CONFIG_CONFLICT = "policy_config_conflict"
ERR_MANAGED_PROJECT_APPLICATION_CONFLICT = "managed_project_application_conflict"
ERR_DYNAMIC_TARGET_LIMIT_EXCEEDED = "dynamic_target_limit_exceeded"

# Upper bound for a single dynamic target build query.
_DEFAULT_MAX_DYNAMIC_TARGETS = 5000


def _repository_path(repository_uri: str) -> str:
    """Return the canonical path part (authority-stripped) of a URI."""
    canonical = parse_canonical_oci_repository_uri(repository_uri)
    rest = canonical[len("oci://"):]
    _authority, _slash, path = rest.partition("/")
    return path


def repository_is_in_scope(
    conn: sqlite3.Connection,
    repository_uri: str,
) -> bool:
    """True only when the canonical Repository URI is in ``scope_repositories``.

    This is the single authorization predicate for every Tier 1 / Tier 2
    operation.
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


def scope_row_for_repository(
    conn: sqlite3.Connection,
    repository_uri: str,
) -> Any:
    """Return the authoritative ``scope_repositories`` row, or None."""
    if not isinstance(repository_uri, str) or not repository_uri:
        return None
    try:
        canonical = parse_canonical_oci_repository_uri(repository_uri)
    except ValueError:
        return None
    return conn.execute(
        "SELECT repository_uri, adapter_id, application, managed_at, "
        "source_operation_id FROM scope_repositories WHERE repository_uri = ?",
        (canonical,),
    ).fetchone()


def managed_scope_for_repository(
    conn: sqlite3.Connection,
    repository_uri: str,
    harbor_origin: str | None = None,
) -> dict[str, Any]:
    """Return the W3 scope status for one canonical Repository URI.

    ``in_inventory`` / ``managed_row_exists`` / ``effective`` are all exactly
    "the Repository URI is a member of ``scope_repositories``".  The legacy
    Harbor vocabulary is kept only as inert field names for callers that still
    render the projection; ``harbor_origin`` is accepted for call-site
    compatibility and is never a predicate.
    """
    del harbor_origin
    row = scope_row_for_repository(conn, repository_uri)
    present = row is not None
    project_name = None
    if present:
        try:
            project_name = _repository_path(row["repository_uri"]).split("/")[0]
        except ValueError:
            project_name = None
    return {
        "in_inventory": present,
        "managed_row_exists": present,
        "effective": present,
        "repository_id": None,
        "repository_visibility": "visible" if present else None,
        "project_id": None,
        "project_prefix": None,
        "project_visibility": None,
        "registry_origin": None,
        "project_name": project_name,
        "managed_enabled": 1 if present else None,
        "config_version": None,
        "application_id": None,
        "application_slug": row["application"] if present else None,
        "application_display_name": None,
        "application_exists": False,
    }


def managed_scope_block_reason(
    conn: sqlite3.Connection,
    repository_uri: str,
    artifact_application_id: str | None = None,
    harbor_origin: str | None = None,
) -> str | None:
    """Return None: W3 has exactly one scope predicate (membership).

    Kept as a stable seam for callers that historically layered a second
    Harbor/policy predicate.  Application and project-prefix mismatches are no
    longer authorization failures (design §4.1).
    """
    del conn, repository_uri, artifact_application_id, harbor_origin
    return None


def _target_from_scope_row(row: Any) -> dict[str, Any]:
    repository_uri = row["repository_uri"]
    try:
        path = _repository_path(repository_uri)
    except ValueError:
        path = ""
    project_name, _slash, repository_path = path.partition("/")
    return {
        "target_key": f"harbor:managed:{repository_uri}",
        "project": project_name,
        "repository": repository_path or path,
        "app_slug": row["application"],
        "app_display_name": row["application"],
        "web_url": "",
        "repository_uri": repository_uri,
        "project_id": None,
        "repository_id": None,
        "project_prefix": None,
        "registry_origin": None,
        "application_id": None,
    }


def list_dynamic_harbor_targets(
    conn: sqlite3.Connection,
    harbor_origin: str | None = None,
    max_targets: int = _DEFAULT_MAX_DYNAMIC_TARGETS,
) -> list[dict[str, Any]]:
    """Build the current dynamic Repository sync targets from the sole
    authoritative ``scope_repositories`` table with a stable ordering.

    ``harbor_origin`` is accepted for call-site compatibility and never
    filters the authoritative scope.  Raises ``ValueError`` with
    ``dynamic_target_limit_exceeded`` when the scope exceeds *max_targets*.
    """
    del harbor_origin
    rows = conn.execute(
        "SELECT repository_uri, adapter_id, application FROM scope_repositories "
        "ORDER BY repository_uri ASC LIMIT ?",
        (max_targets + 1,),
    ).fetchall()
    if len(rows) > max_targets:
        raise ValueError(
            f"{ERR_DYNAMIC_TARGET_LIMIT_EXCEEDED}: more than {max_targets} "
            f"repositories are currently in the authoritative scope"
        )
    return [_target_from_scope_row(row) for row in rows]


def resolve_dynamic_target_by_uri(
    conn: sqlite3.Connection,
    harbor_origin: str | None,
    repository_uri: str,
) -> dict[str, Any] | None:
    """Resolve *repository_uri* to its current dynamic target, or None.

    None means the URI is not in the authoritative scope.
    """
    del harbor_origin
    row = scope_row_for_repository(conn, repository_uri)
    if row is None:
        return None
    return _target_from_scope_row(row)
