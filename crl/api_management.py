"""Management-operation API helper extracted from :mod:`crl.api`."""

from __future__ import annotations

from typing import Any

from . import database
from .api_validation import _HttpError, _management_error_status
from .operations.queue import (
    ERR_INVALID_APPLICATION_SLUG,
    ERR_INVALID_IDEMPOTENCY_KEY,
    ERR_INVALID_REPOSITORY_STATUS,
    create_management_operation,
)


_MANAGEMENT_TOP_FIELDS = {
    "create-application": frozenset({
        "operationType", "target", "idempotencyKey"}),
    "delete-application": frozenset({
        "operationType", "target", "idempotencyKey"}),
    "assign-repository-application": frozenset({
        "operationType", "target", "idempotencyKey", "application"}),
    "set-repository-status": frozenset({
        "operationType", "target", "idempotencyKey", "status"}),
}
_MANAGEMENT_TARGET_FIELDS = {
    "create-application": frozenset({"kind", "slug"}),
    "delete-application": frozenset({"kind", "slug"}),
    "assign-repository-application": frozenset({"kind", "uri"}),
    "set-repository-status": frozenset({"kind", "uri"}),
}


def _create_management_operation_api(
    handler: Any, body_obj: dict[str, Any], body: bool,
) -> None:
    operation_type = body_obj["operationType"]
    allowed = _MANAGEMENT_TOP_FIELDS[operation_type]
    for key in body_obj:
        if key not in allowed:
            raise _HttpError(400, "bad_request",
                             f"unknown top-level field for {operation_type}")
    target = body_obj.get("target")
    if not isinstance(target, dict):
        raise _HttpError(400, "bad_request", "target must be an object")
    for key in target:
        if key not in _MANAGEMENT_TARGET_FIELDS[operation_type]:
            raise _HttpError(400, "bad_request",
                             f"unknown target field for {operation_type}")

    header_key = handler.headers.get("Idempotency-Key")
    body_key = body_obj.get("idempotencyKey")
    if isinstance(body_key, str):
        body_key = body_key.strip() or None
    if header_key is not None:
        header_key = header_key.strip() or None
    if header_key is not None and body_key is not None \
            and header_key != body_key:
        raise _HttpError(400, ERR_INVALID_IDEMPOTENCY_KEY,
                         "Idempotency-Key header and body disagree")
    idempotency_key = header_key if header_key is not None else body_key
    if not idempotency_key:
        raise _HttpError(400, ERR_INVALID_IDEMPOTENCY_KEY,
                         "an explicit Idempotency-Key is required")

    application = body_obj.get("application")
    if operation_type == "assign-repository-application" \
            and not isinstance(application, str):
        raise _HttpError(400, ERR_INVALID_APPLICATION_SLUG,
                         "application is required")
    status = body_obj.get("status")
    if operation_type == "set-repository-status" \
            and not isinstance(status, str):
        raise _HttpError(400, ERR_INVALID_REPOSITORY_STATUS,
                         "status is required")

    with database.open_connection(handler.db_path) as conn:
        conn.execute("BEGIN IMMEDIATE")
        try:
            result = create_management_operation(
                conn,
                operation_type=operation_type,
                target=target,
                requested_by="api",
                idempotency_key=idempotency_key,
                application=application,
                status=status,
            )
            conn.commit()
        except ValueError as exc:
            conn.rollback()
            msg = str(exc)
            code = msg.split(":", 1)[0] or "bad_request"
            raise _HttpError(_management_error_status(code), code, msg)
        except Exception:
            conn.rollback()
            raise

    if result["noop"]:
        handler._json_response(200, {"changed": False}, body)
        return
    status_code = 201 if result["created"] else 200
    handler._json_response(status_code, result["operation"], body)
