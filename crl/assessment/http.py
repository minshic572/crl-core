from __future__ import annotations

import calendar
import secrets
from contextlib import closing
from datetime import datetime, timezone
from typing import Any

from ..object_store import ObjectStore
from . import _request_basis, actions, aggregate, b1, facts, state
from .batch import QueryError, summaries
from .facts import AssessmentError
from .material import MaterialIndex, add_material_issues, material_index
from .pagination import Pager

_BATCH_PATH = "/api/v1/artifact-assessment-summaries"
_DETAIL_PREFIX = "/api/v1/artifacts/"
_DETAIL_SUFFIX = "/assessment"
_APPLICATION_GAP_SUFFIX = "/application-analysis-gap"
_PAGER = Pager()
_VERSION_HEADER = "X-Assessment-Version"
_B3 = "b3-artifact-assessment-v1"


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _utc_timestamp(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S") + f".{dt.microsecond // 1000:03d}Z"


def _datetime_ms(dt: datetime) -> int:
    return calendar.timegm(dt.utctimetuple()) * 1000 + dt.microsecond // 1000


def _new_request_id() -> str:
    return "req-" + secrets.token_hex(16)


def _error_payload(code: str, message: str, request_id: str) -> dict[str, Any]:
    return {"error": {"code": code, "message": message, "requestId": request_id}}


def _query_pairs(handler: Any) -> list[tuple[str, str]]:
    path = getattr(handler, "path", None)
    if not isinstance(path, str):
        raise QueryError("invalid_assessment_request")
    if "?" not in path:
        return []
    raw = path.split("?", 1)[1]
    if not raw:
        return []
    if raw.count("&") >= 20:
        raise QueryError("invalid_assessment_request")
    pairs: list[tuple[str, str]] = []
    for part in raw.split("&"):
        if not part:
            raise QueryError("invalid_assessment_request")
        if "=" in part:
            key, value = part.split("=", 1)
        else:
            key, value = part, ""
        if not key:
            raise QueryError("invalid_assessment_request")
        pairs.append((key, value))
    return pairs


def _load_detail(
    config: Any,
    db_path: str,
    store: Any,
    artifact_id: str,
    basis: Any,
    evaluated_at: str,
    *, include_provenance: bool = False,
) -> tuple[dict[str, Any], MaterialIndex]:
    basis_tuple = _request_basis(basis)
    try:
        upstream_configured = bool(getattr(config, "trusted_upstreams", ()))
        vendor_configured = bool(getattr(config, "trusted_vendors", ()))
        conn = facts._connect_readonly(db_path)
    except Exception:
        raise AssessmentError("assessment_unavailable") from None
    with closing(conn):
        loaded = facts.load_facts(
            db_path,
            store,
            artifact_id,
            basis_tuple,
            upstream_configured=upstream_configured,
            selector_matches=False,
            vendor_configured=vendor_configured,
            connection=conn,
        )
        if loaded.artifact is None:
            raise AssessmentError("artifact_not_found")
        if upstream_configured:
            try:
                options = config.trusted_upstream_options_for_repository(
                    loaded.artifact["repository_uri"]
                )
                loaded.selector_matches = bool(options)
            except Exception:
                raise AssessmentError("assessment_unavailable") from None
        evaluated = state.evaluate_artifact(loaded, include_provenance=include_provenance)
        raw = aggregate.aggregate(loaded, evaluated)
        raw["evaluatedAt"] = evaluated_at
        detail = b1.serialize(raw, evaluated_at)
        raw["actions"] = actions.project_actions(conn, detail, config)
        return raw, (material_index(conn, loaded, "sbom") |
                     material_index(conn, loaded, "vuln")) if include_provenance else {}


def _handle_batch(
    handler: Any, basis: Any, request_id: str
) -> dict[str, Any]:
    pairs = _query_pairs(handler)
    db_path = handler.db_path
    if db_path is None:
        raise QueryError("request_failed")
    store = ObjectStore(handler.objects_dir)
    evaluated_at = _utc_timestamp(_utc_now())
    return summaries(
        db_path,
        store,
        pairs,
        evaluated_at,
        request_id=request_id,
        basis=basis,
    )


def _load_application_gap(
    config: Any,
    db_path: str,
    store: Any,
    artifact_id: str,
    basis: Any,
    evaluated_at: str,
) -> dict[str, Any]:
    basis_tuple = _request_basis(basis)
    try:
        upstream_configured = bool(getattr(config, "trusted_upstreams", ()))
        vendor_configured = bool(getattr(config, "trusted_vendors", ()))
        conn = facts._connect_readonly(db_path)
    except Exception:
        raise AssessmentError("assessment_unavailable") from None
    with closing(conn):
        loaded = facts.load_facts(
            db_path,
            store,
            artifact_id,
            basis_tuple,
            upstream_configured=upstream_configured,
            selector_matches=False,
            vendor_configured=vendor_configured,
            connection=conn,
        )
        if loaded.artifact is None:
            raise AssessmentError("artifact_not_found")
        evaluated = state.evaluate(loaded, observation_group="application")
        gap = aggregate.application_evidence_gap(evaluated)
        member = next((aggregate.evidence_item(item) for item in evaluated["evidence"]
                       if item["isMember"] and item["predicate"] == "application"), None)
        if member:
            add_material_issues([member], material_index(conn, loaded, "application"), store)
        return {
            "artifactId": artifact_id,
            "repositoryUri": loaded.artifact["repository_uri"],
            "digest": f"sha256:{loaded.artifact['digest_hex']}",
            "evaluatedAt": evaluated_at,
            "gap": gap,
            "member": member,
            "action": actions.application_action(conn, config, loaded, gap),
        }


def _handle_application_gap(
    handler: Any, artifact_id: str, basis: Any,
) -> dict[str, Any]:
    db_path = handler.db_path
    if db_path is None:
        raise QueryError("request_failed")
    now = _utc_now()
    evaluated_at = _utc_timestamp(now)
    try:
        return _load_application_gap(
            handler.config,
            db_path,
            ObjectStore(handler.objects_dir),
            artifact_id,
            basis,
            evaluated_at,
        )
    except AssessmentError as exc:
        raise QueryError(exc.code) from None


def _handle_detail(
    handler: Any, artifact_id: str, basis: Any
) -> tuple[dict[str, Any], dict[str, str]]:
    pairs = _query_pairs(handler)
    db_path = handler.db_path
    if db_path is None:
        raise QueryError("request_failed")
    now = _utc_now()
    evaluated_at = _utc_timestamp(now)
    config = handler.config
    versions = handler.headers.get_all(_VERSION_HEADER, [])
    if versions and versions != [_B3]:
        raise QueryError("invalid_assessment_request")

    store = ObjectStore(handler.objects_dir)
    materials: MaterialIndex = {}

    def load() -> dict[str, Any]:
        nonlocal materials
        raw, materials = _load_detail(
            config,
            db_path,
            store,
            artifact_id,
            basis,
            evaluated_at,
            include_provenance=bool(versions),
        )
        return raw

    detail, headers = _PAGER.page(
        artifact_id,
        pairs,
        load,
        now_ms=_datetime_ms(now),
    )
    headers["Vary"] = _VERSION_HEADER
    if versions:
        add_material_issues(detail["evidence"]["items"], materials, store)
        headers[_VERSION_HEADER] = _B3
    return detail, headers


def dispatch(handler: Any, method: str, path: str, basis: Any) -> bool:
    if not isinstance(path, str):
        return False
    if path == _BATCH_PATH:
        route = "batch"
        artifact_id = ""
    elif path.startswith(_DETAIL_PREFIX) and path.endswith(_DETAIL_SUFFIX):
        artifact_id = path[len(_DETAIL_PREFIX):len(path) - len(_DETAIL_SUFFIX)]
        if not artifact_id or "/" in artifact_id:
            return False
        route = "detail"
    elif path.startswith(_DETAIL_PREFIX) and path.endswith(_APPLICATION_GAP_SUFFIX):
        artifact_id = path[
            len(_DETAIL_PREFIX):-len(_APPLICATION_GAP_SUFFIX)]
        if not artifact_id or "/" in artifact_id:
            return False
        route = "application_gap"
    else:
        return False

    request_id = _new_request_id()
    headers: dict[str, str] = {}
    try:
        if method not in ("GET", "HEAD"):
            status = 405
            headers = {"Allow": "GET, HEAD"}
            payload = _error_payload(
                "method_not_allowed", "Method not allowed.", request_id
            )
        elif route == "batch":
            payload = _handle_batch(handler, basis, request_id)
            status = 200
        elif route == "application_gap":
            if not facts.is_artifact_id(artifact_id):
                raise QueryError("invalid_artifact_id")
            payload = _handle_application_gap(handler, artifact_id, basis)
            status = 200
        else:
            payload, headers = _handle_detail(handler, artifact_id, basis)
            status = 200
    except Exception as exc:
        error = exc if isinstance(exc, QueryError) else QueryError("request_failed")
        status = error.status
        payload = _error_payload(error.code, error.message, request_id)

    handler._json_response(status, payload, method != "HEAD", headers=headers)
    return True
