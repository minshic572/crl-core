"""Read-only API read handlers extracted from :mod:`crl.api`.

These handlers serve bounded read-only projections (operations, worker
status, artifact evidence batches) and perform no writes.
"""

from __future__ import annotations

import json
from typing import Any

from . import database
from .api_presentation import (
    _aeb_item,
    _aeb_step,
    _aeb_summary,
    _build_upstream_declaration,
    _public_operation_request,
)
from .api_validation import (
    _AEB_STATUS_VALUES,
    _HttpError,
    _validate_aeb_id,
)
from .operations.queue import ERR_OPERATION_NOT_FOUND


def _operations_list(self, body: bool) -> None:  # type: ignore[no-untyped-def]
    try:
        op_type_filter = self._query_param("operationType")
        status_filter = self._query_param("status")
        target_filter = self._query_param("target")
        limit_str = self._query_param("limit")

        limit = 100
        if limit_str is not None:
            try:
                limit = int(limit_str)
            except ValueError:
                raise _HttpError(400, "bad_request", "limit must be an integer")
            if limit < 1 or limit > 200:
                raise _HttpError(400, "bad_request", "limit must be 1-200")

        query = "SELECT * FROM operations WHERE 1=1"
        params: list[str] = []

        if op_type_filter is not None:
            query += " AND operation_type = ?"
            params.append(op_type_filter)
        if status_filter is not None:
            query += " AND status = ?"
            params.append(status_filter)
        if target_filter is not None:
            query += " AND (target_uri LIKE ? OR target_digest LIKE ?)"
            p = f"%{target_filter}%"
            params.extend([p, p])

        query += " ORDER BY created_at DESC, id DESC LIMIT ?"
        params.append(str(limit))

        with database.open_connection(self.db_path) as conn:
            rows = conn.execute(query, params).fetchall()
    except _HttpError:
        raise
    except Exception:
        raise _HttpError(503, "database_unavailable",
                        "could not query operations")

    items = []
    for row in rows:
        items.append({
            "id": row["id"],
            "operationType": row["operation_type"],
            "target": {
                "kind": row["target_kind"],
                "uri": row["target_uri"],
                "digest": row["target_digest"],
            },
            "status": row["status"],
            "statusReason": row["status_reason"],
            "attemptCount": row["attempt_count"],
            "createdAt": row["created_at"],
            "startedAt": row["started_at"],
            "finishedAt": row["finished_at"],
            "updatedAt": row["updated_at"],
            "error": None,
            "result": None,
        })
        if row["error_code"]:
            items[-1]["error"] = {
                "code": row["error_code"],
                "message": row["error_message"],
            }
        if row["result_json"]:
            try:
                items[-1]["result"] = json.loads(row["result_json"])
            except json.JSONDecodeError:
                pass

    result = {"items": items, "limit": limit}
    self._json_response(200, result, body)

# --------------- GET /api/v1/operations/{id} ----------------------

def _operation_detail(self, operation_id: str, body: bool) -> None:  # type: ignore[no-untyped-def]
    if not operation_id or len(operation_id) > 128:
        raise _HttpError(400, "bad_request", "invalid operation ID")
    try:
        with database.open_connection(self.db_path) as conn:
            row = conn.execute(
                "SELECT * FROM operations WHERE id = ?",
                (operation_id,),
            ).fetchone()
            if not row:
                raise _HttpError(404, ERR_OPERATION_NOT_FOUND,
                                "operation not found")

            # Load recent events.
            events = conn.execute(
                "SELECT sequence, event_type, status, message, "
                "details_json, created_at "
                "FROM operation_events WHERE operation_id = ? "
                "ORDER BY sequence ASC LIMIT 50",
                (operation_id,),
            ).fetchall()

            # Load dispatch records.
            dispatches = conn.execute(
                "SELECT * FROM operation_dispatch_records "
                "WHERE operation_id = ?",
                (operation_id,),
            ).fetchall()

            # Load result objects.
            result_objects = conn.execute(
                "SELECT * FROM operation_result_objects "
                "WHERE operation_id = ?",
                (operation_id,),
            ).fetchall()

    except _HttpError:
        raise
    except Exception:
        raise _HttpError(503, "database_unavailable",
                        "could not query operation detail")

        return

    detail: dict[str, Any] = {
        "id": row["id"],
        "operationType": row["operation_type"],
        "target": {
            "kind": row["target_kind"],
            "uri": row["target_uri"],
            "digest": row["target_digest"],
        },
        "status": row["status"],
        "statusReason": row["status_reason"],
        "attemptCount": row["attempt_count"],
        "workerId": row["worker_id"],
        "createdAt": row["created_at"],
        "startedAt": row["started_at"],
        "finishedAt": row["finished_at"],
        "updatedAt": row["updated_at"],
        "request": None,
        "events": [],
        "error": None,
        "result": None,
        "dispatch": [],
        "resultObjects": [],
        "externalLinks": [],
        "signature": None,
    }

    if row["request_json"]:
        try:
            detail["request"] = _public_operation_request(
                row["operation_type"], json.loads(row["request_json"]))
        except json.JSONDecodeError:
            pass
    if row["error_code"]:
        detail["error"] = {
            "code": row["error_code"],
            "message": row["error_message"],
        }
    if row["result_json"]:
        try:
            detail["result"] = json.loads(row["result_json"])
        except json.JSONDecodeError:
            pass

    for ev in events:
        ev_obj = {
            "sequence": ev["sequence"],
            "eventType": ev["event_type"],
            "status": ev["status"],
            "message": ev["message"],
            "createdAt": ev["created_at"],
        }
        try:
            ev_obj["details"] = json.loads(ev["details_json"])
        except json.JSONDecodeError:
            ev_obj["details"] = {}
        detail["events"].append(ev_obj)

    for d in dispatches:
        detail["dispatch"].append({
            "id": d["id"],
            "provider": d["provider"],
            "workflowId": d["workflow_id"],
            "ref": d["ref"],
            "status": d["status"],
            "externalRunId": d["external_run_id"],
            "externalUrl": d["external_url"],
            "errorCode": d["error_code"],
        })

    for ro in result_objects:
        detail["resultObjects"].append({
            "id": ro["id"],
            "resultKind": ro["result_kind"],
            "mediaType": ro["media_type"],
            "sha256": ro["sha256"],
            "sizeBytes": ro["size_bytes"],
            "storageUri": ro["storage_uri"],
            "createdAt": ro["created_at"],
        })

    # Slice 6: include signature record for any operation that has one.
    # Must be outside the for-ro loop so it runs even with no result objects.
    if operation_id:
        with database.open_connection(self.db_path) as sig_conn:
            sig_row = sig_conn.execute(
                """SELECT id, status, signer_id, signer_url_origin,
                   evidence_set_sha256, evidence_manifest_sha256,
                   signed_at, verifier_record_id, error_code, error_message
                   FROM operation_signature_records
                   WHERE operation_id = ?""",
                (operation_id,),
            ).fetchone()
            if sig_row:
                sig_data: dict[str, Any] = {
                    "status": sig_row["status"],
                    "signerId": sig_row["signer_id"],
                    "signerUrlOrigin": sig_row["signer_url_origin"],
                    "evidenceSetSha256": sig_row["evidence_set_sha256"],
                    "evidenceManifestSha256": sig_row["evidence_manifest_sha256"],
                    "signedAt": sig_row["signed_at"],
                    "verifierRecordId": sig_row["verifier_record_id"],
                    "error": None,
                }
                if sig_row["error_code"]:
                    sig_data["error"] = {
                        "code": sig_row["error_code"],
                        "message": sig_row["error_message"],
                    }
                detail["signature"] = sig_data

    # External-Origin Phase 3: append-only upstream declaration audit for a
    # verify-upstream operation (design §9.5).
    if operation_id:
        with database.open_connection(self.db_path) as uod_conn:
            uod_row = uod_conn.execute(
                "SELECT id, upstream_id, source_registry, "
                "source_repository, source_digest, declaration_method, "
                "inference_method, actor_type, actor_id, "
                "authentication_method, verification_status, "
                "verification_reason, manifest_sha256, declared_at, "
                "verified_at "
                "FROM upstream_origin_declarations WHERE operation_id = ?",
                (operation_id,),
            ).fetchone()
            if uod_row:
                detail["upstreamDeclaration"] = _build_upstream_declaration(
                    uod_row)

    self._json_response(200, detail, body)

# --------------- GET /api/v1/operations/{id}/events --------------

def _operation_events(self, operation_id: str, body: bool) -> None:  # type: ignore[no-untyped-def]
    if not operation_id or len(operation_id) > 128:
        raise _HttpError(400, "bad_request", "invalid operation ID")
    limit_str = self._query_param("limit")
    limit = 100
    if limit_str is not None:
        try:
            limit = int(limit_str)
        except ValueError:
            raise _HttpError(400, "bad_request", "limit must be an integer")
        if limit < 1 or limit > 200:
            raise _HttpError(400, "bad_request", "limit must be 1-200")

    try:
        with database.open_connection(self.db_path) as conn:
            # Verify operation exists.
            op = conn.execute(
                "SELECT id, operation_type FROM operations WHERE id = ?",
                (operation_id,),
            ).fetchone()
            if not op:
                raise _HttpError(404, ERR_OPERATION_NOT_FOUND,
                                "operation not found")
            events = conn.execute(
                "SELECT sequence, event_type, status, message, "
                "details_json, created_at "
                "FROM operation_events WHERE operation_id = ? "
                "ORDER BY sequence ASC LIMIT ?",
                (operation_id, limit),
            ).fetchall()
    except _HttpError:
        raise
    except Exception:
        raise _HttpError(503, "database_unavailable",
                        "could not query operation events")

    items = []
    for ev in events:
        ev_obj = {
            "sequence": ev["sequence"],
            "eventType": ev["event_type"],
            "status": ev["status"],
            "message": ev["message"],
            "createdAt": ev["created_at"],
        }
        try:
            ev_obj["details"] = json.loads(ev["details_json"])
        except json.JSONDecodeError:
            ev_obj["details"] = {}
        items.append(ev_obj)

    self._json_response(200, {
        "operationId": operation_id,
        "events": items,
        "limit": limit,
    }, body)

# --------------- GET /api/v1/worker-status ------------------------

def _worker_status(self, body: bool) -> None:  # type: ignore[no-untyped-def]
    try:
        with database.open_connection(self.db_path) as conn:
            # Latest worker run.
            latest = conn.execute(
                "SELECT * FROM worker_runs ORDER BY started_at DESC LIMIT 1"
            ).fetchone()

            # Active leases.
            running_count = conn.execute(
                "SELECT COUNT(*) as n FROM operations WHERE status = 'running'"
            ).fetchone()["n"]

            queued_count = conn.execute(
                "SELECT COUNT(*) as n FROM operations WHERE status = 'queued'"
            ).fetchone()["n"]

    except Exception:
        raise _HttpError(503, "database_unavailable",
                        "could not query worker status")

    result: dict[str, Any] = {
        "operationsQueued": queued_count,
        "operationsRunning": running_count,
    }

    if latest:
        result["latestWorkerRun"] = {
            "id": latest["id"],
            "workerId": latest["worker_id"],
            "startedAt": latest["started_at"],
            "stoppedAt": latest["stopped_at"],
            "status": latest["status"],
            "claimedCount": latest["claimed_count"],
            "succeededCount": latest["succeeded_count"],
            "failedCount": latest["failed_count"],
            "blockedCount": latest["blocked_count"],
        }
    else:
        result["latestWorkerRun"] = None

    self._json_response(200, result, body)


def _artifact_evidence_batches_list(self, body: bool) -> None:  # type: ignore[no-untyped-def]
    """GET/HEAD /api/v1/artifact-evidence-batches — bounded list."""
    limit = 50
    offset = 0
    status_filter = None
    status_str = self._query_param("status")
    if status_str is not None:
        if status_str not in _AEB_STATUS_VALUES:
            raise _HttpError(400, "bad_request",
                             "status must be a valid batch status")
        status_filter = status_str
    limit_str = self._query_param("limit")
    offset_str = self._query_param("offset")
    if limit_str is not None:
        try:
            limit = int(limit_str)
        except ValueError:
            raise _HttpError(400, "bad_request", "limit must be an integer")
        if limit < 1 or limit > 100:
            raise _HttpError(400, "bad_request", "limit must be 1-100")
    if offset_str is not None:
        try:
            offset = int(offset_str)
        except ValueError:
            raise _HttpError(400, "bad_request", "offset must be an integer")
        if offset < 0 or offset > 10000:
            raise _HttpError(400, "bad_request", "offset must be 0-10000")

    query = ("SELECT id, parent_operation_id, mode, status, plan_digest, "
             "selected_count, total_count, succeeded_count, partial_count, "
             "running_count, queued_count, skipped_count, blocked_count, "
             "failed_count, cancelled_count, created_at, started_at, "
             "finished_at, cancel_requested_at, error_code "
             "FROM artifact_evidence_batches")
    params: list[Any] = []
    if status_filter is not None:
        query += " WHERE status = ?"
        params.append(status_filter)
    query += " ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?"
    params.extend([limit, offset])

    try:
        with database.open_connection(self.db_path) as conn:
            total = conn.execute(
                "SELECT COUNT(*) FROM artifact_evidence_batches"
                + (" WHERE status = ?" if status_filter else ""),
                params[:1] if status_filter else [],
            ).fetchone()[0]
            rows = conn.execute(query, params).fetchall()
    except _HttpError:
        raise
    except Exception:
        raise _HttpError(503, "database_unavailable",
                         "could not query artifact evidence batches")

    items = [_aeb_summary(r) for r in rows]
    self._json_response(200, {
        "items": items,
        "limit": limit,
        "offset": offset,
        "total": total,
    }, body)


def _artifact_evidence_batch_detail(self, batch_id: str, body: bool) -> None:  # type: ignore[no-untyped-def]
    """GET/HEAD /api/v1/artifact-evidence-batches/{batchId}."""
    _validate_aeb_id(batch_id)
    try:
        with database.open_connection(self.db_path) as conn:
            row = conn.execute(
                "SELECT * FROM artifact_evidence_batches WHERE id = ?",
                (batch_id,),
            ).fetchone()
            if row is None:
                raise _HttpError(404, "not_found", "batch not found")
            result = _aeb_summary(row)
            result["parentOperationId"] = row["parent_operation_id"]
            result["requestSha256"] = row["request_sha256"]
    except _HttpError:
        raise
    except Exception:
        raise _HttpError(503, "database_unavailable",
                         "could not query the batch")
    self._json_response(200, result, body)


def _artifact_evidence_batch_items(self, batch_id: str, body: bool) -> None:  # type: ignore[no-untyped-def]
    """GET/HEAD /api/v1/artifact-evidence-batches/{batchId}/items."""
    _validate_aeb_id(batch_id)
    limit = 100
    offset = 0
    limit_str = self._query_param("limit")
    offset_str = self._query_param("offset")
    if limit_str is not None:
        try:
            limit = int(limit_str)
        except ValueError:
            raise _HttpError(400, "bad_request", "limit must be an integer")
        if limit < 1 or limit > 200:
            raise _HttpError(400, "bad_request", "limit must be 1-200")
    if offset_str is not None:
        try:
            offset = int(offset_str)
        except ValueError:
            raise _HttpError(400, "bad_request", "offset must be an integer")
        if offset < 0 or offset > 10000:
            raise _HttpError(400, "bad_request", "offset must be 0-10000")

    try:
        with database.open_connection(self.db_path) as conn:
            exists = conn.execute(
                "SELECT id FROM artifact_evidence_batches WHERE id = ?",
                (batch_id,),
            ).fetchone()
            if exists is None:
                raise _HttpError(404, "not_found", "batch not found")
            total = conn.execute(
                "SELECT COUNT(*) FROM artifact_evidence_batch_items "
                "WHERE batch_id = ?",
                (batch_id,),
            ).fetchone()[0]
            item_rows = conn.execute(
                "SELECT * FROM artifact_evidence_batch_items "
                "WHERE batch_id = ? ORDER BY sequence ASC, id ASC "
                "LIMIT ? OFFSET ?",
                (batch_id, limit, offset),
            ).fetchall()
            step_rows = conn.execute(
                "SELECT s.*, i.sequence AS item_sequence "
                "FROM artifact_evidence_batch_steps s "
                "JOIN artifact_evidence_batch_items i ON i.id = s.batch_item_id "
                "WHERE i.batch_id = ? ORDER BY i.sequence ASC, s.sequence ASC",
                (batch_id,),
            ).fetchall()
    except _HttpError:
        raise
    except Exception:
        raise _HttpError(503, "database_unavailable",
                         "could not query batch items")

    steps_by_item: dict[str, list[dict[str, Any]]] = {}
    for step in step_rows:
        steps_by_item.setdefault(step["batch_item_id"], []).append(
            _aeb_step(step))

    items = []
    for item in item_rows:
        items.append(_aeb_item(item, steps_by_item.get(item["id"], [])))
    self._json_response(200, {
        "items": items,
        "limit": limit,
        "offset": offset,
        "total": total,
    }, body)
