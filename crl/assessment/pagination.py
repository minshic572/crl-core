from __future__ import annotations

import base64
import binascii
import calendar
import hashlib
import hmac
import json
import os
import re
import threading
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from . import b1
from .state import PRED_ORDER
from .batch import QueryError
from .facts import (
    AssessmentError,
    is_artifact_id,
    is_attempt_id,
    is_evidence_id,
    is_timestamp,
)

NEXT_HEADER = "X-Assessment-Evidence-Next-Cursor"

_DEFAULT_LIMIT = 50
_MAX_LIMIT = 100
_MAX_EVIDENCE = 4096
_TTL_MS = 600000
_VERSION = 1
_COLLECTION_EVIDENCE = 1
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_CURSOR_RE = re.compile(r"evc1\.[A-Za-z0-9_-]{215}")
_LIMIT_RE = re.compile(r"0|[1-9][0-9]*")
_CAUSES = frozenset((
    "operation_already_active",
    "operations_disabled",
    "operation_type_disabled",
    "tool_operations_disabled",
    "signing_disabled",
    "target_not_allowed",
    "incomplete_crl_observation_evidence",
    "upstream_not_configured",
    "upstream_target_not_allowed",
    "upstream_not_applicable",
    "evidence_missing",
    "up_to_date",
))
_ACTION_TYPES = (
    "generate-artifact-sbom",
    "scan-artifact-vulnerabilities",
    "attest-crl-observation",
    "verify-upstream",
)
_ACTION_KEYS = frozenset((
    "actionType", "cause", "fillable", "inFlight", "qualified", "suggested",
))
_IN_FLIGHT_KEYS = frozenset(("id", "status"))
_IN_FLIGHT_STATUSES = frozenset(("queued", "running"))
_PROCESS_LOCK = threading.Lock()
_PROCESS_STATE: tuple[int, bytes, bytes] | None = None


def _reset_after_fork() -> None:
    global _PROCESS_LOCK, _PROCESS_STATE
    _PROCESS_LOCK = threading.Lock()
    _PROCESS_STATE = None


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_reset_after_fork)


def _process_material() -> tuple[bytes, bytes]:
    global _PROCESS_STATE
    pid = os.getpid()
    state = _PROCESS_STATE
    if state is not None and state[0] == pid:
        return state[1], state[2]
    with _PROCESS_LOCK:
        state = _PROCESS_STATE
        if state is None or state[0] != pid:
            state = (pid, os.urandom(32), os.urandom(8))
            _PROCESS_STATE = state
        return state[1], state[2]


def _parse_limit(raw: Any) -> int:
    if not isinstance(raw, str) or _LIMIT_RE.fullmatch(raw) is None:
        raise QueryError("invalid_assessment_request")
    if len(raw) > 3:
        raise QueryError("out_of_range")
    value = int(raw)
    if not 1 <= value <= _MAX_LIMIT:
        raise QueryError("out_of_range")
    return value


def _parse_query(pairs: Any) -> tuple[int, bool, bool, Any]:
    if not isinstance(pairs, list):
        raise QueryError("invalid_assessment_request")
    limit_present = False
    cursor_present = False
    limit_raw: Any = None
    cursor_raw: Any = None
    for pair in pairs:
        if not isinstance(pair, (tuple, list)) or len(pair) != 2:
            raise QueryError("invalid_assessment_request")
        key, value = pair
        if key == "evidenceLimit":
            if limit_present:
                raise QueryError("invalid_assessment_request")
            limit_present = True
            limit_raw = value
        elif key == "evidenceCursor":
            if cursor_present:
                raise QueryError("invalid_assessment_request")
            cursor_present = True
            cursor_raw = value
        else:
            raise QueryError("invalid_assessment_request")
    limit = _parse_limit(limit_raw) if limit_present else _DEFAULT_LIMIT
    return limit, limit_present, cursor_present, cursor_raw


def _parse_cursor(token: Any) -> dict[str, Any]:
    if not isinstance(token, str) or len(token) != 220 or _CURSOR_RE.fullmatch(token) is None:
        raise QueryError("invalid_cursor")
    body = token[5:]
    try:
        raw = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
    except (binascii.Error, ValueError):
        raise QueryError("invalid_cursor") from None
    if len(raw) != 161:
        raise QueryError("invalid_cursor")
    if base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != body:
        raise QueryError("invalid_cursor")
    payload = raw[:129]
    return {
        "version": payload[0],
        "key_id": payload[1:9],
        "artifact_bytes": payload[9:77],
        "collection": payload[77],
        "limit": payload[78],
        "offset": int.from_bytes(payload[79:81], "big"),
        "issued": int.from_bytes(payload[81:89], "big"),
        "evaluated": int.from_bytes(payload[89:97], "big"),
        "fp": payload[97:129],
        "payload": payload,
        "mac": raw[129:],
    }


def _validate_cursor(
    cursor: dict[str, Any],
    artifact_id: str,
    now_ms: int,
    explicit_limit: int | None,
    key: bytes,
    key_id: bytes,
) -> dict[str, Any]:
    if not hmac.compare_digest(cursor["key_id"], key_id):
        raise QueryError("invalid_cursor")
    expected = hmac.new(key, b"evc1\x00" + cursor["payload"], hashlib.sha256).digest()
    if not hmac.compare_digest(expected, cursor["mac"]):
        raise QueryError("tampered")
    if cursor["version"] != _VERSION:
        raise QueryError("invalid_cursor")
    try:
        artifact = cursor["artifact_bytes"].decode("ascii")
    except UnicodeDecodeError:
        raise QueryError("invalid_cursor") from None
    if cursor["collection"] != _COLLECTION_EVIDENCE:
        raise QueryError("collection_mismatch")
    if artifact != artifact_id:
        raise QueryError("cross_artifact")
    if now_ms >= int(cursor["issued"]) + _TTL_MS:
        raise QueryError("expired")
    bound_limit = int(cursor["limit"])
    if not 1 <= bound_limit <= _MAX_LIMIT:
        raise QueryError("out_of_range")
    if explicit_limit is not None and explicit_limit != bound_limit:
        raise QueryError("context_mismatch")
    return cursor


def _to_u16(value: int) -> bytes:
    if type(value) is not int or not 0 <= value <= 0xFFFF:
        raise QueryError("request_failed")
    return value.to_bytes(2, "big")


def _to_u64(value: int) -> bytes:
    if type(value) is not int or not 0 <= value <= 0xFFFFFFFFFFFFFFFF:
        raise QueryError("request_failed")
    return value.to_bytes(8, "big")


def _ts_to_ms(value: str) -> int:
    try:
        parsed = datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        raise QueryError("invalid_assessment_projection") from None
    return calendar.timegm(parsed.timetuple()) * 1000 + parsed.microsecond // 1000


def _ms_to_ts(value: int) -> str:
    if value < 0:
        raise QueryError("request_failed")
    try:
        parsed = _EPOCH + timedelta(milliseconds=value)
    except (OverflowError, ValueError):
        raise QueryError("request_failed") from None
    return parsed.strftime("%Y-%m-%dT%H:%M:%S") + f".{value % 1000:03d}Z"


def _issue_cursor(
    artifact_id: str,
    page_limit: int,
    next_offset: int,
    issued_ms: int,
    evaluated_ms: int,
    fingerprint: bytes,
    key: bytes,
    key_id: bytes,
) -> str:
    if not 1 <= page_limit <= _MAX_LIMIT:
        raise QueryError("request_failed")
    payload = (
        bytes((_VERSION,))
        + key_id
        + artifact_id.encode("ascii")
        + bytes((_COLLECTION_EVIDENCE, page_limit))
        + _to_u16(next_offset)
        + _to_u64(issued_ms)
        + _to_u64(evaluated_ms)
        + fingerprint
    )
    if len(payload) != 129:
        raise QueryError("request_failed")
    mac = hmac.new(key, b"evc1\x00" + payload, hashlib.sha256).digest()
    body = base64.urlsafe_b64encode(payload + mac).rstrip(b"=").decode("ascii")
    return "evc1." + body


def _map_assessment_error(code: str) -> str:
    if code in ("invalid_assessment_projection", "forbidden_public_field"):
        return "invalid_assessment_projection"
    if code in (
        "artifact_not_found",
        "invalid_artifact_id",
        "assessment_unavailable",
        "invalid_assessment_request",
        "request_failed",
    ):
        return code
    return "request_failed"


def _load_once(load: Callable[[], dict[str, Any]]) -> Any:
    try:
        return load()
    except AssessmentError as exc:
        raise QueryError(_map_assessment_error(exc.code)) from None
    except QueryError:
        raise
    except Exception:
        raise QueryError("request_failed") from None


def _nullable_timestamp(value: Any) -> str | None:
    if value is None:
        return None
    if not is_timestamp(value):
        raise QueryError("invalid_assessment_projection")
    return value


def _normalize_item(item: Any) -> dict[str, Any]:
    if not isinstance(item, dict):
        raise QueryError("invalid_assessment_projection")
    evidence_id = item.get("evidenceId")
    predicate = item.get("predicate")
    status = item.get("status")
    source = item.get("source")
    if not is_evidence_id(evidence_id):
        raise QueryError("invalid_assessment_projection")
    if not isinstance(predicate, str) or predicate not in PRED_ORDER:
        raise QueryError("invalid_assessment_projection")
    if not isinstance(status, str) or status not in b1.EVIDENCE_STATUS:
        raise QueryError("invalid_assessment_projection")
    if source is not None and (not isinstance(source, str) or source not in b1.EVIDENCE_SOURCE):
        raise QueryError("invalid_assessment_projection")
    observed_at = _nullable_timestamp(item.get("observedAt"))
    verified_at = _nullable_timestamp(item.get("verifiedAt"))
    attempt_id = item.get("attemptId")
    if attempt_id is not None and not is_attempt_id(attempt_id):
        raise QueryError("invalid_assessment_projection")
    return {
        "evidenceId": evidence_id,
        "predicate": predicate,
        "status": status,
        "source": source,
        "observedAt": observed_at,
        "verifiedAt": verified_at,
        "attemptId": attempt_id,
    }


def _full_facts(raw: dict[str, Any]) -> list[dict[str, Any]]:
    evidence = raw.get("evidence")
    if not isinstance(evidence, dict):
        raise QueryError("invalid_assessment_projection")
    full = evidence.get("items")
    if not isinstance(full, list) or len(full) > _MAX_EVIDENCE:
        raise QueryError("invalid_assessment_projection")
    candidate = evidence.get("candidateCount")
    if type(candidate) is not int or candidate != len(full):
        raise QueryError("invalid_assessment_projection")
    facts = [_normalize_item(item) for item in full]
    facts.sort(key=lambda item: (PRED_ORDER[item["predicate"]], item["evidenceId"]))
    return facts


def _normalize_in_flight(value: Any) -> dict[str, Any] | None:
    if value is None:
        return None
    if not isinstance(value, dict) or set(value.keys()) != _IN_FLIGHT_KEYS:
        raise QueryError("invalid_assessment_projection")
    in_flight_id = value["id"]
    status = value["status"]
    if (
        not isinstance(in_flight_id, str)
        or not (3 <= len(in_flight_id) <= 67)
        or re.fullmatch(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*", in_flight_id) is None
        or not isinstance(status, str)
        or status not in _IN_FLIGHT_STATUSES
    ):
        raise QueryError("invalid_assessment_projection")
    return {"id": in_flight_id, "status": status}


def _normalize_actions(raw: dict[str, Any]) -> dict[str, Any]:
    if "actions" not in raw:
        return {}
    value = raw["actions"]
    if not isinstance(value, dict):
        raise QueryError("invalid_assessment_projection")
    if not value:
        return {}
    if set(value.keys()) != {"items"}:
        raise QueryError("invalid_assessment_projection")
    items = value["items"]
    if not isinstance(items, list) or len(items) != len(_ACTION_TYPES):
        raise QueryError("invalid_assessment_projection")
    result: list[dict[str, Any]] = []
    for index, item in enumerate(items):
        if not isinstance(item, dict) or set(item.keys()) != _ACTION_KEYS:
            raise QueryError("invalid_assessment_projection")
        action_type = item["actionType"]
        cause = item["cause"]
        fillable = item["fillable"]
        in_flight = item["inFlight"]
        qualified = item["qualified"]
        suggested = item["suggested"]
        if not isinstance(action_type, str) or action_type != _ACTION_TYPES[index]:
            raise QueryError("invalid_assessment_projection")
        if not isinstance(cause, str) or cause not in _CAUSES:
            raise QueryError("invalid_assessment_projection")
        if type(fillable) is not bool or type(qualified) is not bool or type(suggested) is not bool:
            raise QueryError("invalid_assessment_projection")
        normalized_in_flight = _normalize_in_flight(in_flight)
        result.append({
            "actionType": action_type,
            "cause": cause,
            "fillable": fillable,
            "inFlight": normalized_in_flight,
            "qualified": qualified,
            "suggested": suggested,
        })
    return {"items": result}


def _b1_detail(raw: dict[str, Any], evaluated_at: Any) -> dict[str, Any]:
    try:
        return b1.serialize(raw, evaluated_at)
    except AssessmentError as exc:
        if exc.code in ("invalid_assessment_projection", "forbidden_public_field"):
            raise QueryError("invalid_assessment_projection") from None
        raise QueryError("request_failed") from None
    except (TypeError, ValueError, KeyError, AttributeError):
        raise QueryError("invalid_assessment_projection") from None


def _snapshot_fingerprint(detail: dict[str, Any], facts: list[dict[str, Any]]) -> bytes:
    evidence = dict(detail["evidence"])
    evidence.pop("items", None)
    evidence.pop("truncated", None)
    snapshot = {key: value for key, value in detail.items() if key != "evaluatedAt"}
    snapshot["evidence"] = evidence
    snapshot["evidenceFacts"] = facts
    encoded = json.dumps(snapshot, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).digest()


def _normalize_snapshot(
    raw: Any, artifact_id: str
) -> tuple[dict[str, Any], list[dict[str, Any]], bytes, int]:
    if not isinstance(raw, dict):
        raise QueryError("invalid_assessment_projection")
    facts = _full_facts(raw)
    detail = _b1_detail(raw, raw.get("evaluatedAt"))
    if any(item["predicate"] not in detail["gaps"]["evidence"] for item in facts):
        raise QueryError("invalid_assessment_projection")
    if detail["artifactId"] != artifact_id:
        raise QueryError("invalid_assessment_projection")
    detail["actions"] = _normalize_actions(raw)
    fingerprint = _snapshot_fingerprint(detail, facts)
    current_evaluated_ms = _ts_to_ms(detail["evaluatedAt"])
    return detail, facts, fingerprint, current_evaluated_ms


class Pager:
    def __init__(self, key: bytes | None = None, key_id: bytes | None = None) -> None:
        if (key is None) != (key_id is None):
            raise ValueError("key and key_id must be provided together")
        if key is not None:
            if (
                not isinstance(key, bytes)
                or len(key) != 32
                or not isinstance(key_id, bytes)
                or len(key_id) != 8
            ):
                raise ValueError("invalid pagination key")
        self._key = key
        self._key_id = key_id

    def _material(self) -> tuple[bytes, bytes]:
        if self._key is None or self._key_id is None:
            return _process_material()
        return self._key, self._key_id

    def page(
        self,
        artifact_id: str,
        pairs: list[tuple[str, str]],
        load: Callable[[], dict[str, Any]],
        *,
        now_ms: int,
    ) -> tuple[dict[str, Any], dict[str, str]]:
        try:
            return self._page(artifact_id, pairs, load, now_ms)
        except QueryError:
            raise
        except Exception:
            raise QueryError("request_failed") from None

    def _page(
        self,
        artifact_id: str,
        pairs: list[tuple[str, str]],
        load: Callable[[], dict[str, Any]],
        now_ms: int,
    ) -> tuple[dict[str, Any], dict[str, str]]:
        limit, limit_present, cursor_present, cursor_raw = _parse_query(pairs)
        if not is_artifact_id(artifact_id):
            raise QueryError("invalid_artifact_id")
        cursor: dict[str, Any] | None = None
        key: bytes | None = None
        key_id: bytes | None = None
        if cursor_present:
            parsed = _parse_cursor(cursor_raw)
            key, key_id = self._material()
            cursor = _validate_cursor(
                parsed,
                artifact_id,
                now_ms,
                limit if limit_present else None,
                key,
                key_id,
            )
        raw = _load_once(load)
        detail, facts, fingerprint, current_evaluated_ms = _normalize_snapshot(raw, artifact_id)
        if cursor is not None:
            if not hmac.compare_digest(fingerprint, cursor["fp"]):
                raise QueryError("context_mismatch")
            offset = int(cursor["offset"])
            if not 1 <= offset < len(facts):
                raise QueryError("out_of_range")
            page_limit = int(cursor["limit"])
            issued_ms = int(cursor["issued"])
            evaluated_ms = int(cursor["evaluated"])
            evaluated_at = _ms_to_ts(evaluated_ms)
        else:
            offset = 0
            page_limit = limit
            issued_ms = now_ms
            evaluated_ms = current_evaluated_ms
            evaluated_at = detail["evaluatedAt"]
        detail["evidence"]["items"] = facts[offset:offset + page_limit]
        detail["evidence"]["truncated"] = False
        detail["evaluatedAt"] = evaluated_at
        headers: dict[str, str] = {}
        next_offset = offset + page_limit
        if next_offset < len(facts):
            if key is None or key_id is None:
                key, key_id = self._material()
            headers[NEXT_HEADER] = _issue_cursor(
                artifact_id,
                page_limit,
                next_offset,
                issued_ms,
                evaluated_ms,
                fingerprint,
                key,
                key_id,
            )
        return detail, headers
