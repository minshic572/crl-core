from __future__ import annotations

import sqlite3
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, cast

from . import aggregate, b1, facts, state
from .facts import AssessmentError, Facts, ObjectReader

_Basis = tuple[str, str, str, str] | None

_ERROR_MESSAGES: dict[str, str] = {
    "invalid_assessment_request": "Invalid assessment request.",
    "invalid_cursor": "Invalid assessment request.",
    "tampered": "Invalid assessment request.",
    "collection_mismatch": "Invalid assessment request.",
    "cross_artifact": "Invalid assessment request.",
    "expired": "Invalid assessment request.",
    "context_mismatch": "Invalid assessment request.",
    "out_of_range": "Invalid assessment request.",
    "invalid_artifact_id": "Invalid artifact identifier.",
    "artifact_not_found": "Artifact not found.",
    "assessment_unavailable": "Assessment is unavailable.",
    "invalid_assessment_projection": "Assessment projection is invalid.",
    "request_failed": "Request could not be completed.",
}

_ERROR_STATUS: dict[str, int] = {
    "invalid_assessment_request": 400,
    "invalid_cursor": 400,
    "tampered": 400,
    "collection_mismatch": 400,
    "cross_artifact": 400,
    "expired": 410,
    "context_mismatch": 409,
    "out_of_range": 400,
    "invalid_artifact_id": 400,
    "artifact_not_found": 404,
    "assessment_unavailable": 503,
    "invalid_assessment_projection": 500,
    "request_failed": 500,
}

_BASIS_KEYS: tuple[str, ...] = (
    "precisePolicyDigest",
    "signerId",
    "publicKeySha256",
    "trustAnchorDigest",
)

_PROJECTION_ERRORS: tuple[type[BaseException], ...] = (
    AssessmentError,
    KeyError,
    TypeError,
    ValueError,
    IndexError,
    AttributeError,
)

_ARTIFACT_SQL = "SELECT * FROM artifacts WHERE id IN ({ids})"
_SCOPE_SQL = "SELECT * FROM scope_repositories WHERE repository_uri IN ({ids})"

_CHILD_TABLES: tuple[tuple[str, str, str], ...] = (
    (
        "evidence",
        "artifact_id",
        "SELECT * FROM evidence_records WHERE artifact_id IN ({ids}) "
        "ORDER BY artifact_id ASC, last_seen_at DESC, id DESC",
    ),
    (
        "operations",
        "target_id",
        "SELECT * FROM operations WHERE target_id IN ({ids}) "
        "AND operation_type IN ('verify-evidence', 'attest-crl-observation') "
        "ORDER BY target_id ASC, created_at ASC, id ASC",
    ),
    (
        "records",
        "artifact_id",
        "SELECT * FROM evidence_verification_records WHERE artifact_id IN ({ids}) "
        "ORDER BY artifact_id ASC, created_at ASC, id ASC",
    ),
    (
        "manifests",
        "artifact_id",
        "SELECT * FROM signed_manifest_objects WHERE artifact_id IN ({ids}) "
        "ORDER BY artifact_id ASC, created_at ASC, id ASC",
    ),
    (
        "paths",
        "artifact_id",
        "SELECT * FROM artifact_origin_paths WHERE artifact_id IN ({ids}) "
        "ORDER BY artifact_id ASC, last_seen_at DESC, id DESC",
    ),
    (
        "declarations",
        "artifact_id",
        "SELECT * FROM upstream_origin_declarations WHERE artifact_id IN ({ids}) "
        "ORDER BY artifact_id ASC, declared_at DESC, id DESC",
    ),
    (
        "audits",
        "artifact_id",
        "SELECT * FROM vendor_signature_verifications WHERE artifact_id IN ({ids}) "
        "ORDER BY artifact_id ASC, last_seen_at DESC, id DESC",
    ),
    (
        "origins",
        "artifact_id",
        "SELECT * FROM artifact_origins WHERE artifact_id IN ({ids})",
    ),
)


class QueryError(Exception):
    def __init__(self, code: str) -> None:
        safe_code = code if code in _ERROR_MESSAGES else "request_failed"
        self.code = safe_code
        self.status = _ERROR_STATUS[safe_code]
        self.message = _ERROR_MESSAGES[safe_code]
        super().__init__(self.message)


@dataclass
class _Loaded:
    artifacts: dict[str, dict[str, Any]]
    scopes: dict[str, str]
    rows: dict[str, dict[str, list[dict[str, Any]]]]
    invalid: set[str]


def _parse_pairs(pairs: Any) -> list[str]:
    if not isinstance(pairs, list):
        raise QueryError("invalid_assessment_request")
    values: list[Any] = []
    for pair in pairs:
        if not isinstance(pair, tuple) or len(pair) != 2:
            raise QueryError("invalid_assessment_request")
        key, value = pair
        if not isinstance(key, str) or key != "artifactId":
            raise QueryError("invalid_assessment_request")
        values.append(value)
    if not 1 <= len(values) <= 20:
        raise QueryError("invalid_assessment_request")
    for value in values:
        if not facts.is_artifact_id(value):
            raise QueryError("invalid_artifact_id")
    return sorted(set(values))


def _parse_basis(value: Any) -> _Basis:
    if value is None:
        return None
    if not isinstance(value, Mapping) or set(value.keys()) != set(_BASIS_KEYS):
        raise QueryError("invalid_assessment_request")
    values = tuple(value[key] for key in _BASIS_KEYS)
    if not all(item is None or isinstance(item, str) for item in values):
        raise QueryError("invalid_assessment_request")
    if all(isinstance(item, str) and item for item in values):
        return cast(_Basis, values)
    return None


def _error_item(artifact_id: str, code: str, request_id: str) -> dict[str, Any]:
    return {
        "artifactId": artifact_id,
        "status": "unavailable",
        "error": {
            "code": code,
            "message": _ERROR_MESSAGES[code],
            "requestId": request_id,
        },
    }


def _in_params(values: list[str]) -> tuple[str, tuple[str, ...]]:
    return ",".join("?" for _ in values), tuple(values)


def _select_rows(
    conn: sqlite3.Connection,
    sql: str,
    params: tuple[Any, ...],
) -> list[dict[str, Any]]:
    return [
        facts._normalize_row_timestamps(dict(row))
        for row in conn.execute(sql, params)
    ]


def _mark_invalid(
    artifact_id: str,
    invalid: set[str],
    active: list[str],
    active_set: set[str],
    rows: dict[str, dict[str, list[dict[str, Any]]]],
) -> None:
    if artifact_id in invalid:
        return
    invalid.add(artifact_id)
    active_set.discard(artifact_id)
    if artifact_id in active:
        active.remove(artifact_id)
    for table_rows in rows.values():
        table_rows.pop(artifact_id, None)


def _prune_budget(
    active: list[str],
    active_set: set[str],
    budgets: dict[str, int],
    invalid: set[str],
    rows: dict[str, dict[str, list[dict[str, Any]]]],
) -> None:
    limit = facts.MAX_FETCHED_ROWS
    for artifact_id in list(active):
        if budgets.get(artifact_id, 0) >= limit:
            _mark_invalid(artifact_id, invalid, active, active_set, rows)


def _load_grouped(
    conn: sqlite3.Connection,
    active: list[str],
    target: dict[str, list[dict[str, Any]]],
    rows: dict[str, dict[str, list[dict[str, Any]]]],
    budgets: dict[str, int],
    invalid: set[str],
    key_column: str,
    sql_template: str,
) -> None:
    if not active:
        return
    active_set = set(active)
    _prune_budget(active, active_set, budgets, invalid, rows)
    if not active:
        return
    limit = facts.MAX_FETCHED_ROWS
    remaining_by_artifact: dict[str, int] = {}
    selected_ids: list[str] = []
    for artifact_id in list(active):
        remaining = limit - budgets.get(artifact_id, 0)
        if remaining <= 0:
            _mark_invalid(artifact_id, invalid, active, active_set, rows)
            continue
        remaining_by_artifact[artifact_id] = remaining
        selected_ids.append(artifact_id)
    if not selected_ids:
        return
    placeholders, in_params = _in_params(selected_ids)
    order_marker = "ORDER BY "
    if order_marker in sql_template:
        base_sql, order_clause = sql_template.split(order_marker, 1)
    else:
        base_sql, order_clause = sql_template, None
    inner_sql = base_sql.replace(
        "SELECT *",
        "SELECT *, "
        f"COUNT(*) OVER (PARTITION BY {key_column}) AS __total_rows, "
        f"ROW_NUMBER() OVER (PARTITION BY {key_column}) AS __row_num",
        1,
    ).format(ids=placeholders)
    case_terms: list[str] = []
    case_params: list[Any] = []
    for artifact_id in selected_ids:
        case_terms.append(
            "WHEN ? THEN CASE WHEN __total_rows > ? "
            "THEN 1 ELSE __total_rows END"
        )
        case_params.extend(
            (artifact_id, remaining_by_artifact[artifact_id])
        )
    sql = (
        f"SELECT * FROM ({inner_sql}) WHERE __row_num <= CASE {key_column} "
        + " ".join(case_terms)
        + " ELSE 0 END"
    )
    if order_clause is not None:
        sql = f"{sql} ORDER BY {order_clause}"
    cursor = conn.execute(sql, in_params + tuple(case_params))
    for raw in cursor:
        artifact_id = raw[key_column]
        if not isinstance(artifact_id, str) or artifact_id not in active_set:
            continue
        remaining = remaining_by_artifact.get(artifact_id)
        if remaining is None:
            continue
        total_rows = raw["__total_rows"]
        if not isinstance(total_rows, int) or total_rows > remaining:
            _mark_invalid(artifact_id, invalid, active, active_set, rows)
            continue
        if budgets.get(artifact_id, 0) >= limit:
            _mark_invalid(artifact_id, invalid, active, active_set, rows)
            continue
        row = dict(raw)
        row.pop("__total_rows", None)
        row.pop("__row_num", None)
        budgets[artifact_id] = budgets.get(artifact_id, 0) + 1
        target.setdefault(artifact_id, []).append(
            facts._normalize_row_timestamps(row)
        )


def _load_artifacts(
    conn: sqlite3.Connection,
    artifact_ids: list[str],
) -> dict[str, dict[str, Any]]:
    placeholders, params = _in_params(artifact_ids)
    selected = _select_rows(conn, _ARTIFACT_SQL.format(ids=placeholders), params)
    requested = set(artifact_ids)
    artifacts: dict[str, dict[str, Any]] = {}
    for row in selected:
        artifact_id = row.get("id")
        if (
            isinstance(artifact_id, str)
            and artifact_id in requested
            and artifact_id not in artifacts
        ):
            artifacts[artifact_id] = row
    return artifacts


def _load_scope_rows(
    conn: sqlite3.Connection,
    repo_ids: list[str],
) -> dict[str, list[dict[str, Any]]]:
    if not repo_ids:
        return {}
    placeholders, params = _in_params(repo_ids)
    selected = _select_rows(conn, _SCOPE_SQL.format(ids=placeholders), params)
    grouped: dict[str, list[dict[str, Any]]] = {}
    for row in selected:
        repository_uri = row.get("repository_uri")
        if isinstance(repository_uri, str):
            grouped.setdefault(repository_uri, []).append(row)
    return grouped


def _apply_scopes(
    active: list[str],
    active_set: set[str],
    artifacts: dict[str, dict[str, Any]],
    scope_rows: dict[str, list[dict[str, Any]]],
    budgets: dict[str, int],
    invalid: set[str],
    rows: dict[str, dict[str, list[dict[str, Any]]]],
) -> dict[str, str]:
    limit = facts.MAX_FETCHED_ROWS
    scopes: dict[str, str] = {}
    for artifact_id in list(active):
        repository_uri = artifacts[artifact_id]["repository_uri"]
        matches = scope_rows.get(repository_uri, [])
        if budgets[artifact_id] + len(matches) > limit:
            _mark_invalid(artifact_id, invalid, active, active_set, rows)
            continue
        budgets[artifact_id] += len(matches)
        if not matches:
            scopes[artifact_id] = "not_in_scope"
            continue
        status = matches[0].get("status")
        if status not in ("active", "inactive"):
            _mark_invalid(artifact_id, invalid, active, active_set, rows)
            continue
        scopes[artifact_id] = status
    return scopes


def _load_children(
    conn: sqlite3.Connection,
    active: list[str],
    rows: dict[str, dict[str, list[dict[str, Any]]]],
    budgets: dict[str, int],
    invalid: set[str],
) -> None:
    for name, key_column, sql_template in _CHILD_TABLES:
        if not active:
            break
        _load_grouped(
            conn,
            active,
            rows[name],
            rows,
            budgets,
            invalid,
            key_column,
            sql_template,
        )


def _read_snapshot(conn: sqlite3.Connection, artifact_ids: list[str]) -> _Loaded:
    artifacts = _load_artifacts(conn, artifact_ids)
    rows: dict[str, dict[str, list[dict[str, Any]]]] = {
        name: {} for name, _, _ in _CHILD_TABLES
    }
    invalid: set[str] = set()
    active = sorted(artifacts)
    active_set = set(active)
    budgets = {artifact_id: 1 for artifact_id in active}
    for artifact_id in list(active):
        if not isinstance(artifacts[artifact_id].get("repository_uri"), str):
            _mark_invalid(artifact_id, invalid, active, active_set, rows)
    _prune_budget(active, active_set, budgets, invalid, rows)
    repo_ids = sorted(
        {artifacts[artifact_id]["repository_uri"] for artifact_id in active}
    )
    scope_rows = _load_scope_rows(conn, repo_ids)
    scopes = _apply_scopes(
        active,
        active_set,
        artifacts,
        scope_rows,
        budgets,
        invalid,
        rows,
    )
    _load_children(conn, active, rows, budgets, invalid)
    return _Loaded(
        artifacts=artifacts,
        scopes=scopes,
        rows=rows,
        invalid=invalid,
    )


def _load_snapshot(db_path: str, artifact_ids: list[str]) -> _Loaded:
    try:
        conn = facts._connect_readonly(db_path)
    except Exception:
        raise QueryError("assessment_unavailable") from None
    try:
        return _read_snapshot(conn, artifact_ids)
    except QueryError:
        raise
    except Exception:
        raise QueryError("assessment_unavailable") from None
    finally:
        try:
            conn.close()
        except Exception:
            pass


def _make_facts(
    loaded: _Loaded,
    artifact_id: str,
    basis: _Basis,
    reader: ObjectReader,
) -> Facts:
    rows = loaded.rows
    return Facts(
        artifact=loaded.artifacts[artifact_id],
        scope_status=loaded.scopes.get(artifact_id),
        evidence=rows["evidence"].get(artifact_id, []),
        operations=rows["operations"].get(artifact_id, []),
        records=rows["records"].get(artifact_id, []),
        manifests=rows["manifests"].get(artifact_id, []),
        paths=rows["paths"].get(artifact_id, []),
        declarations=rows["declarations"].get(artifact_id, []),
        audits=rows["audits"].get(artifact_id, []),
        origins=rows["origins"].get(artifact_id, []),
        basis=basis,
        upstream_configured=False,
        selector_matches=False,
        vendor_configured=False,
        reader=reader,
    )


def _artifact_fields(
    facts_obj: Facts,
    evaluated_at: str,
) -> tuple[str, str, str, str]:
    artifact = facts_obj.artifact
    if artifact is None:
        raise AssessmentError("artifact_not_found")
    artifact_id = artifact.get("id")
    b1._require(facts.is_artifact_id(artifact_id))
    repository_uri = artifact.get("repository_uri")
    b1._require(
        isinstance(repository_uri, str)
        and len(repository_uri) <= 255
        and bool(b1._REPO_RE.match(repository_uri))
    )
    digest_hex = artifact.get("digest_hex")
    b1._require(facts.is_hex64(digest_hex))
    digest = "sha256:" + digest_hex
    b1._require(bool(b1._DIGEST_RE.match(digest)))
    b1._require(facts.is_timestamp(evaluated_at))
    scope_status = b1._enum(facts_obj.scope_status, b1.SCOPE_STATUS)
    return artifact_id, repository_uri, digest, scope_status


def _evidence_summary(evaluated: dict[str, Any]) -> dict[str, Any]:
    full = evaluated.get("evidence")
    if not isinstance(full, list) or len(full) > 4096:
        raise AssessmentError("invalid_assessment_projection")
    counts = {key: 0 for key in b1.SIX}
    for item in full:
        if not isinstance(item, dict):
            raise AssessmentError("invalid_assessment_projection")
        status = item.get("status")
        if not isinstance(status, str) or status not in counts:
            raise AssessmentError("invalid_assessment_projection")
        b1._evidence_item(item)
        counts[status] += 1
    validated_counts = b1._counts(counts)
    return {
        "verifiedCount": validated_counts["verified"],
        "candidateCount": len(full),
        "counts": validated_counts,
        "latestObservedAt": b1._nullable_timestamp(
            evaluated.get("latestObservedAt")
        ),
        "latestVerifiedObservedAt": b1._nullable_timestamp(
            evaluated.get("latestVerifiedObservedAt")
        ),
    }


def _members_summary(evaluated: dict[str, Any]) -> dict[str, Any]:
    raw = evaluated.get("members")
    if not isinstance(raw, list) or len(raw) > 64:
        raise AssessmentError("invalid_assessment_projection")
    verified_count = sum(
        1
        for item in raw
        if isinstance(item, dict) and item.get("status") == "verified"
    )
    section = b1._members_section(
        {
            "items": raw,
            "memberCount": len(raw),
            "verifiedCount": verified_count,
        }
    )
    return {
        "memberCount": section["memberCount"],
        "verifiedCount": section["verifiedCount"],
    }


def _summarize(facts_obj: Facts, evaluated_at: str) -> dict[str, Any]:
    artifact_id, repository_uri, digest, scope_status = _artifact_fields(
        facts_obj, evaluated_at
    )
    evaluated = state.evaluate_artifact(facts_obj)
    evidence = _evidence_summary(evaluated)
    manifests = b1.manifest_sections(evaluated["manifests"])
    members = _members_summary(evaluated)
    legacy = b1._legacy_section(aggregate._legacy_info(facts_obj))
    return {
        "artifactId": artifact_id,
        "repositoryUri": repository_uri,
        "digest": digest,
        "evaluatedAt": evaluated_at,
        "scope": {"status": scope_status},
        "evidence": evidence,
        "manifests": manifests,
        "members": members,
        "legacy": legacy,
    }


def _build_items(
    loaded: _Loaded,
    store: Any,
    artifact_ids: list[str],
    evaluated_at: str,
    basis: _Basis,
    request_id: str,
) -> list[dict[str, Any]]:
    reader = ObjectReader(store)
    items: list[dict[str, Any]] = []
    for artifact_id in artifact_ids:
        if artifact_id not in loaded.artifacts:
            items.append(
                _error_item(artifact_id, "artifact_not_found", request_id)
            )
            continue
        if artifact_id in loaded.invalid:
            items.append(
                _error_item(
                    artifact_id, "invalid_assessment_projection", request_id
                )
            )
            continue
        try:
            facts_obj = _make_facts(loaded, artifact_id, basis, reader)
            summary = _summarize(facts_obj, evaluated_at)
        except _PROJECTION_ERRORS:
            items.append(
                _error_item(
                    artifact_id, "invalid_assessment_projection", request_id
                )
            )
            continue
        items.append(
            {
                "artifactId": artifact_id,
                "status": "available",
                "summary": summary,
            }
        )
    return items


def summaries(
    db_path: str,
    store: Any,
    pairs: list[tuple[str, str]],
    evaluated_at: str,
    *,
    request_id: str,
    basis: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    try:
        artifact_ids = _parse_pairs(pairs)
        if not isinstance(evaluated_at, str) or not facts.is_timestamp(
            evaluated_at
        ):
            raise QueryError("invalid_assessment_request")
        if not isinstance(db_path, str) or not db_path:
            raise QueryError("invalid_assessment_request")
        if (
            not isinstance(request_id, str)
            or "\n" in request_id
            or "\r" in request_id
            or not facts.is_b1_id(request_id)
        ):
            raise QueryError("invalid_assessment_request")
        clean_basis = _parse_basis(basis)
        loaded = _load_snapshot(db_path, artifact_ids)
        items = _build_items(
            loaded,
            store,
            artifact_ids,
            evaluated_at,
            clean_basis,
            request_id,
        )
        return {"items": items}
    except QueryError:
        raise
    except AssessmentError as exc:
        raise QueryError(exc.code) from None
    except Exception:
        raise QueryError("request_failed") from None
