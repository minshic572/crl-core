"""Management-operation terminal-transaction helpers for the Worker.

Extracted from :meth:`crl.worker.Worker._apply_management_operation_tx`;
behavior and SQL are unchanged.
"""

from __future__ import annotations

import json
from typing import Any

from .shared import utcnow


def management_application_identity(
    conn: Any,
    slug: str,
    created_at: Any,
    queued_at: str,
    now: str,
) -> tuple[str | None, str | None]:
    from .operations.queue import ensure_default_application
    if slug == "default":
        return ensure_default_application(conn, now), None
    if not isinstance(slug, str) or not isinstance(created_at, str):
        return None, "application_not_found"
    row = conn.execute(
        "SELECT id, created_at FROM applications WHERE slug = ?",
        (slug,),
    ).fetchone()
    if row is None or row["created_at"] != created_at \
            or not (row["created_at"] < queued_at):
        return None, "application_not_found"
    return row["id"], None


def management_failure(
    code: str, message: str,
) -> dict[str, Any]:
    return {
        "status": "failed",
        "error_code": code,
        "error_message": message,
        "event_message": f"management operation failed: {code}",
        "event_details_json": "{}",
    }


def apply_management_operation_tx(
    conn: Any, claimed: dict[str, Any],
) -> dict[str, Any]:
    """Apply one management Operation inside the terminal transaction."""
    from .application_identity import is_simple_application_slug
    from .operations.queue import (
        _non_management_conflict,
        ensure_default_application,
    )
    from .shared import stable_id

    operation = conn.execute(
        "SELECT operation_type, target_kind, target_uri, request_json, "
        "queued_at FROM operations WHERE id = ?",
        (claimed["id"],),
    ).fetchone()
    if operation is None:
        return management_failure(
            "operation_not_found", "operation not found")
    try:
        request = json.loads(operation["request_json"])
    except (json.JSONDecodeError, TypeError):
        return management_failure(
            "invalid_target", "stored management request is invalid")
    op_type = operation["operation_type"]
    target = request.get("target") or {}
    slug = target.get("slug")
    uri = target.get("uri")
    now = utcnow()

    if op_type == "create-application":
        if not is_simple_application_slug(slug):
            return management_failure(
                "invalid_application_slug", "invalid application slug")
        if slug.lower() == "default":
            return management_failure(
                "application_reserved",
                "the default application is reserved")
        if conn.execute(
                "SELECT 1 FROM applications WHERE slug = ?", (slug,),
        ).fetchone() is not None:
            return management_failure(
                "application_exists", "application already exists")
        app_id = stable_id("app", slug)
        conn.execute("SAVEPOINT crl_management")
        try:
            conn.execute(
                "INSERT INTO applications "
                "(id, slug, display_name, created_at) VALUES (?, ?, ?, ?)",
                (app_id, slug, slug, now),
            )
        except Exception:
            conn.execute("ROLLBACK TO crl_management")
            conn.execute("RELEASE crl_management")
            return management_failure(
                "management_persistence_failed",
                "application could not be created")
        conn.execute("RELEASE crl_management")
        details = {
            "applicationId": app_id,
            "applicationSlug": slug,
            "createdAt": now,
        }
        return {
            "status": "succeeded",
            "result_json": json.dumps(
                {"application": details}, sort_keys=True),
            "event_message": "application created",
            "event_details_json": json.dumps(details, sort_keys=True),
        }

    if op_type == "delete-application":
        if slug == "default":
            return management_failure(
                "application_reserved",
                "the default application is reserved")
        app_row = conn.execute(
            "SELECT id, created_at FROM applications WHERE slug = ?",
            (slug,),
        ).fetchone()
        created_at = request.get("applicationCreatedAt")
        if app_row is None or not isinstance(created_at, str) \
                or app_row["created_at"] != created_at \
                or not (app_row["created_at"] < operation["queued_at"]):
            return management_failure(
                "application_not_found", "application not found")
        if _non_management_conflict(conn, app_slug=slug):
            return management_failure(
                "operation_in_progress",
                "a non-management operation affects this application")
        try:
            default_id = ensure_default_application(conn, now)
        except Exception:
            return management_failure(
                "management_persistence_failed",
                "management persistence failed")
        app_id = app_row["id"]
        conn.execute("SAVEPOINT crl_management")
        try:
            scope_moved = conn.execute(
                "UPDATE scope_repositories SET application = 'default' "
                "WHERE application = ?", (slug,)).rowcount
            artifacts_moved = conn.execute(
                "UPDATE artifacts SET application_id = ? "
                "WHERE application_id = ?", (default_id, app_id)).rowcount
            evidence_moved = conn.execute(
                "UPDATE evidence_records SET application_id = ? "
                "WHERE application_id = ?", (default_id, app_id)).rowcount
            repositories_moved = conn.execute(
                "UPDATE repositories SET application_id = ? "
                "WHERE application_id = ?", (default_id, app_id)).rowcount
            deleted = conn.execute(
                "DELETE FROM applications WHERE id = ? AND slug = ?",
                (app_id, slug)).rowcount
            if deleted != 1:
                raise RuntimeError("application row changed")
        except Exception:
            conn.execute("ROLLBACK TO crl_management")
            conn.execute("RELEASE crl_management")
            return management_failure(
                "management_persistence_failed",
                "management persistence failed")
        conn.execute("RELEASE crl_management")
        details = {
            "applicationId": app_id,
            "applicationSlug": slug,
            "createdAt": created_at,
            "migrated": {
                "scopeRepositories": scope_moved,
                "artifacts": artifacts_moved,
                "evidenceRecords": evidence_moved,
                "repositories": repositories_moved,
            },
            "movedTo": "default",
        }
        return {
            "status": "succeeded",
            "result_json": json.dumps(
                {"deletedApplication": details}, sort_keys=True),
            "event_message": "application deleted and references moved",
            "event_details_json": json.dumps(details, sort_keys=True),
        }

    if op_type == "assign-repository-application":
        application = request.get("application")
        created_at = request.get("applicationCreatedAt")
        try:
            app_id, identity_error = management_application_identity(
                conn, application, created_at, operation["queued_at"], now)
        except Exception:
            return management_failure(
                "management_persistence_failed",
                "management persistence failed")
        if identity_error is not None:
            return management_failure(
                identity_error, "application not found")
        if conn.execute(
                "SELECT 1 FROM scope_repositories "
                "WHERE repository_uri = ?", (uri,)).fetchone() is None:
            return management_failure(
                "repository_not_found", "repository not in scope")
        if _non_management_conflict(conn, repository_uri=uri):
            return management_failure(
                "operation_in_progress",
                "a non-management operation affects this repository")
        conn.execute("SAVEPOINT crl_management")
        try:
            scope_updated = conn.execute(
                "UPDATE scope_repositories SET application = ? "
                "WHERE repository_uri = ?",
                (application, uri)).rowcount
            if scope_updated != 1:
                raise RuntimeError("repository row changed")
            artifacts_updated = conn.execute(
                "UPDATE artifacts SET application_id = ? "
                "WHERE repository_uri = ?",
                (app_id, uri)).rowcount
            evidence_updated = conn.execute(
                "UPDATE evidence_records SET application_id = ? "
                "WHERE artifact_id IN "
                "(SELECT id FROM artifacts WHERE repository_uri = ?)",
                (app_id, uri)).rowcount
        except Exception:
            conn.execute("ROLLBACK TO crl_management")
            conn.execute("RELEASE crl_management")
            return management_failure(
                "management_persistence_failed",
                "management persistence failed")
        conn.execute("RELEASE crl_management")
        details = {
            "repositoryUri": uri,
            "application": application,
            "artifacts": artifacts_updated,
            "evidenceRecords": evidence_updated,
        }
        return {
            "status": "succeeded",
            "result_json": json.dumps(
                {"assignment": details}, sort_keys=True),
            "event_message": "repository application updated",
            "event_details_json": json.dumps(details, sort_keys=True),
        }

    if op_type == "set-repository-status":
        from .operations.queue import REPOSITORY_STATUS_VALUES
        new_status = request.get("status")
        if new_status not in REPOSITORY_STATUS_VALUES:
            return management_failure(
                "invalid_repository_status", "invalid repository status")
        application = request.get("applicationSlug")
        created_at = request.get("applicationCreatedAt")
        try:
            _app_id, identity_error = management_application_identity(
                conn, application, created_at, operation["queued_at"], now)
        except Exception:
            return management_failure(
                "management_persistence_failed",
                "management persistence failed")
        if identity_error is not None:
            return management_failure(
                identity_error, "application not found")
        if conn.execute(
                "SELECT 1 FROM scope_repositories "
                "WHERE repository_uri = ?", (uri,)).fetchone() is None:
            return management_failure(
                "repository_not_found", "repository not in scope")
        conn.execute("SAVEPOINT crl_management")
        try:
            updated = conn.execute(
                "UPDATE scope_repositories SET status = ? "
                "WHERE repository_uri = ?",
                (new_status, uri)).rowcount
            if updated != 1:
                raise RuntimeError("repository row changed")
        except Exception:
            conn.execute("ROLLBACK TO crl_management")
            conn.execute("RELEASE crl_management")
            return management_failure(
                "management_persistence_failed",
                "management persistence failed")
        conn.execute("RELEASE crl_management")
        details = {
            "repositoryUri": uri,
            "status": new_status,
            "application": application,
        }
        return {
            "status": "succeeded",
            "result_json": json.dumps(
                {"status": details}, sort_keys=True),
            "event_message": "repository status updated",
            "event_details_json": json.dumps(details, sort_keys=True),
        }

    return management_failure(
        "unsupported_operation_type", "unknown management operation")
