from __future__ import annotations

import re
import sqlite3
from typing import Any

from .facts import AssessmentError

ACTIONS = (
    "generate-artifact-sbom",
    "scan-artifact-vulnerabilities",
    "attest-crl-observation",
    "verify-upstream",
)
_SBOM, _SCAN, _ATTEST, _UPSTREAM = ACTIONS
_OBS_FILLABLE = frozenset({"missing", "invalid"})
_ATTEST_FILLABLE = frozenset({
    "missing", "invalid", "rejected", "execution_error", "stale",
})
_UPSTREAM_FILLABLE = frozenset({"missing", "rejected", "execution_error"})
_PROTECTED = frozenset({"protected_origin_class", "protected_source"})
_OP_ID = re.compile(r"^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$")


def _invalid() -> AssessmentError:
    return AssessmentError("invalid_assessment_projection")


def _valid_op_id(value: Any) -> bool:
    return (
        isinstance(value, str)
        and 3 <= len(value) <= 67
        and bool(_OP_ID.fullmatch(value))
    )


def _detail_view(
    detail: Any,
) -> tuple[str, bool, str, str, bool, str, str, str | None]:
    if not isinstance(detail, dict):
        raise _invalid()
    artifact_id = detail.get("artifactId")
    scope = detail.get("scope")
    observations = detail.get("observations")
    gaps = detail.get("gaps")
    if not isinstance(artifact_id, str) or not artifact_id:
        raise _invalid()
    if not isinstance(scope, dict) or not isinstance(scope.get("status"), str):
        raise _invalid()
    if not isinstance(observations, dict):
        raise _invalid()
    items = observations.get("items")
    complete = observations.get("complete")
    if not isinstance(items, list) or not isinstance(complete, bool):
        raise _invalid()
    if not isinstance(gaps, dict):
        raise _invalid()
    statuses: dict[str, str] = {}
    for row in items:
        if not isinstance(row, dict):
            raise _invalid()
        predicate = row.get("predicate")
        status = row.get("status")
        if not isinstance(predicate, str) or not isinstance(status, str):
            raise _invalid()
        statuses[predicate] = status
    signatures = gaps["manifests"]
    available = [name for name in ("sbom", "vuln") if statuses.get(name) == "available"]
    complete = bool(available)
    attestation = next((signatures[k] for k in available
                        if signatures[k]["status"] in _ATTEST_FILLABLE), {"status": "verified"})
    upstream = gaps.get("upstream")
    if not isinstance(attestation, dict) or not isinstance(upstream, dict):
        raise _invalid()
    att_status = attestation.get("status")
    up_status = upstream.get("status")
    up_reason = upstream.get("reason")
    if not isinstance(att_status, str) or not isinstance(up_status, str):
        raise _invalid()
    if up_reason is not None and not isinstance(up_reason, str):
        raise _invalid()
    return (
        artifact_id,
        scope["status"] == "active",
        statuses.get("sbom", "missing"),
        statuses.get("vuln", "missing"),
        complete,
        att_status,
        up_status,
        up_reason,
    )


def _active_operations(
    conn: sqlite3.Connection,
    artifact_id: str,
    types: tuple[str, ...] = ACTIONS,
) -> dict[str, dict[str, str]]:
    sql = f"""
        SELECT id, operation_type, status
        FROM (
            SELECT id, operation_type, status,
                   ROW_NUMBER() OVER (
                       PARTITION BY operation_type
                       ORDER BY created_at DESC, id DESC
                   ) AS rn
            FROM operations
            WHERE target_id = ?
              AND operation_type IN ({",".join("?" for _ in types)})
              AND status IN ('queued', 'running')
        )
        WHERE rn = 1
        LIMIT {len(types)}
    """
    try:
        rows = conn.execute(sql, (artifact_id, *types)).fetchall()
    except Exception:
        raise AssessmentError("assessment_unavailable") from None
    active: dict[str, dict[str, str]] = {}
    for row in rows:
        try:
            op_id, action, status = row[0], row[1], row[2]
        except Exception:
            raise _invalid() from None
        if (
            not _valid_op_id(op_id)
            or action not in types
            or status not in ("queued", "running")
        ):
            raise _invalid()
        active[action] = {"id": op_id, "status": status}
    return active


def _common_gate(action: str, config: Any) -> str | None:
    enabled = (
        config.get("ops_enabled", False)
        if isinstance(config, dict)
        else getattr(config, "ops_enabled", False)
    )
    if not enabled:
        return "operations_disabled"
    allowed = (
        config.get("ops_allowed_operation_types", ())
        if isinstance(config, dict)
        else getattr(config, "ops_allowed_operation_types", ())
    )
    if not allowed or action not in allowed:
        return "operation_type_disabled"
    return None


def _upstream_gate(status: str, reason: str | None) -> str | None:
    if reason == "not_configured":
        return "upstream_not_configured"
    if reason == "no_allowed_selector":
        return "upstream_target_not_allowed"
    if reason in _PROTECTED:
        return "upstream_not_applicable"
    if status == "not_applicable":
        return "upstream_not_applicable"
    return None


def _gate(
    action: str,
    config: Any,
    scope_active: bool,
    complete: bool,
    up_status: str,
    up_reason: str | None,
) -> str | None:
    failed = _common_gate(action, config)
    if failed is not None:
        return failed
    if action == _ATTEST:
        signing = (
            config.get("ops_signing_enabled", False)
            if isinstance(config, dict)
            else getattr(config, "ops_signing_enabled", False)
        )
        if not signing:
            return "signing_disabled"
        if not scope_active:
            return "target_not_allowed"
        if not complete:
            return "incomplete_crl_observation_evidence"
        return None
    if action == _UPSTREAM:
        if not scope_active:
            return "target_not_allowed"
        return _upstream_gate(up_status, up_reason)
    tools = (
        config.get("ops_allow_tool_operations", False)
        if isinstance(config, dict)
        else getattr(config, "ops_allow_tool_operations", False)
    )
    if not tools:
        return "tool_operations_disabled"
    if not scope_active:
        return "target_not_allowed"
    return None


def _fillable(
    action: str,
    sbom: str,
    vuln: str,
    complete: bool,
    att_status: str,
    up_status: str,
    up_reason: str | None,
) -> bool:
    if action == _SBOM:
        return sbom in _OBS_FILLABLE
    if action == _SCAN:
        return vuln in _OBS_FILLABLE
    if action == _ATTEST:
        return complete and att_status in _ATTEST_FILLABLE
    return (
        up_status in _UPSTREAM_FILLABLE
        and up_status != "not_applicable"
        and up_reason not in _PROTECTED
    )


def _item(
    action: str,
    active: dict[str, str] | None,
    gate: str | None,
    fillable: bool,
) -> dict[str, Any]:
    flight = (
        None
        if active is None
        else {"id": active["id"], "status": active["status"]}
    )
    if active is not None:
        qualified = False
        suggested = False
        cause = "operation_already_active"
    elif gate is not None:
        qualified = False
        suggested = False
        cause = gate
    elif fillable:
        qualified = True
        suggested = True
        cause = "evidence_missing"
    else:
        qualified = True
        suggested = False
        cause = "up_to_date"
    return {
        "actionType": action,
        "fillable": fillable,
        "qualified": qualified,
        "suggested": suggested,
        "cause": cause,
        "inFlight": flight,
    }


def _project(
    conn: sqlite3.Connection,
    detail: dict[str, Any],
    config: Any,
) -> dict[str, Any]:
    (
        artifact_id,
        scope_active,
        sbom,
        vuln,
        complete,
        att_status,
        up_status,
        up_reason,
    ) = _detail_view(detail)
    active = _active_operations(conn, artifact_id)
    items: list[dict[str, Any]] = []
    for action in ACTIONS:
        fillable = _fillable(
            action, sbom, vuln, complete, att_status, up_status, up_reason,
        )
        gate = _gate(
            action, config, scope_active, complete, up_status, up_reason,
        )
        items.append(_item(action, active.get(action), gate, fillable))
    return {"items": items}


def project_actions(
    conn: sqlite3.Connection,
    detail: dict[str, Any],
    config: Any,
) -> dict[str, Any]:
    try:
        return _project(conn, detail, config)
    except AssessmentError:
        raise
    except Exception:
        raise AssessmentError("assessment_unavailable") from None


def application_action(conn: sqlite3.Connection, config: Any, loaded: Any, gap: dict) -> dict:
    from ..artifact_runtime import analysis_platform

    kind = "analyze-artifact-application"
    active = _active_operations(conn, loaded.artifact["id"], (kind,)).get(kind)
    cause = _gate(kind, config, loaded.scope_status == "active", True, "", None)
    if not cause:
        cause = _gate(_ATTEST, config, True, True, "", None)
    platform = analysis_platform(loaded.artifact)
    if active:
        cause = "operation_already_running"
    return {"actionType": kind, "qualified": cause is None, "cause": cause,
            "suggested": cause is None and gap["status"] == "missing",
            "platform": platform, "inFlight": active}
