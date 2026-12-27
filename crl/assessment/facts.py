from __future__ import annotations

import hashlib
import os
import re
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote

ERROR_MESSAGES = {
    "invalid_artifact_id": "Invalid artifact identifier.",
    "artifact_not_found": "Artifact not found.",
    "invalid_assessment_request": "Invalid assessment request.",
    "assessment_unavailable": "Assessment is unavailable.",
    "forbidden_public_field": "Forbidden public field.",
    "invalid_assessment_projection": "Assessment projection is invalid.",
    "request_failed": "Request could not be completed.",
}

MAX_FETCHED_ROWS = 50_000
MAX_OBJECT_BYTES = 24 * 1024 * 1024

_ARTIFACT_ID_RE = re.compile(r"^art-[0-9a-f]{64}$")
_ID_RE = re.compile(r"^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$")
_SOURCE_KEY_RE = re.compile(
    r"^(?:unknown-local|[a-z][a-z0-9-]{0,31}:[A-Za-z0-9][A-Za-z0-9._-]{0,127})(?![\s\S])"
)
_TS_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}[.][0-9]{3}Z$")
_STORAGE_TS_RE = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:[.][0-9]{1,6})?(?:Z|[+-][0-9]{2}:[0-9]{2})$"
)


def _normalize_timestamp_value(value: Any) -> Any:
    if not isinstance(value, str) or not _STORAGE_TS_RE.match(value):
        return value
    parsed_value = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        parsed = datetime.fromisoformat(parsed_value)
    except ValueError:
        return value
    if parsed.tzinfo is None:
        return value
    utc = parsed.astimezone(timezone.utc)
    return f"{utc.strftime('%Y-%m-%dT%H:%M:%S')}.{utc.microsecond // 1000:03d}Z"


def _normalize_row_timestamps(row: dict[str, Any]) -> dict[str, Any]:
    for key, value in row.items():
        if isinstance(value, str):
            row[key] = _normalize_timestamp_value(value)
    return row


class AssessmentError(Exception):
    def __init__(self, code: str) -> None:
        safe_code = code if code in ERROR_MESSAGES else "request_failed"
        self.code = safe_code
        self.message = ERROR_MESSAGES[safe_code]
        super().__init__(self.message)


def is_artifact_id(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 68 and bool(_ARTIFACT_ID_RE.match(value))


def is_b1_id(value: Any) -> bool:
    return (
        isinstance(value, str)
        and 3 <= len(value) <= 64
        and bool(_ID_RE.match(value))
    )


def is_source_key(value: Any) -> bool:
    return isinstance(value, str) and len(value) <= 161 and bool(_SOURCE_KEY_RE.match(value))


def is_timestamp(value: Any) -> bool:
    if not isinstance(value, str) or len(value) != 24 or not _TS_RE.match(value):
        return False
    try:
        datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%fZ")
    except ValueError:
        return False
    return True


def is_hex64(value: Any) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(ch in "0123456789abcdef" for ch in value)
    )


def is_evidence_id(value: Any) -> bool:
    if not isinstance(value, str) or "\n" in value:
        return False
    return is_b1_id(value) or (
        len(value) == 67
        and value.startswith("ev-")
        and is_hex64(value[3:])
    )


def is_attempt_id(value: Any) -> bool:
    if not isinstance(value, str) or "\n" in value:
        return False
    return is_b1_id(value) or (
        len(value) == 67
        and value.startswith("op-")
        and is_hex64(value[3:])
    )


def sha256_hex(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


class ObjectReader:
    def __init__(self, store: Any) -> None:
        self._store = store
        self._cache: dict[str, tuple[str, bytes | None]] = {}

    def read(self, digest_hex: str) -> tuple[str, bytes | None]:
        if not is_hex64(digest_hex):
            return "mismatch", None
        cached = self._cache.get(digest_hex)
        if cached is not None:
            return cached
        result = self._read_uncached(digest_hex)
        self._cache[digest_hex] = result
        return result

    def _read_uncached(self, digest_hex: str) -> tuple[str, bytes | None]:
        store = self._store
        if store is None:
            return "missing", None
        try:
            bounded = getattr(store, "read_bounded", None)
            if callable(bounded):
                raw = bounded(digest_hex, max_bytes=MAX_OBJECT_BYTES)
            else:
                getter = getattr(store, "get", None)
                if not callable(getter):
                    return "unreadable", None
                raw = getter(digest_hex)
        except (FileNotFoundError, KeyError):
            return "missing", None
        except Exception as exc:
            code = getattr(exc, "code", None)
            if code == "missing":
                return "missing", None
            if code in ("too_large", "mismatch"):
                return "mismatch", None
            return "unreadable", None
        if raw is None:
            return "missing", None
        if not isinstance(raw, (bytes, bytearray)):
            return "unreadable", None
        data = bytes(raw)
        if len(data) > MAX_OBJECT_BYTES:
            return "mismatch", None
        if sha256_hex(data) != digest_hex:
            return "mismatch", None
        return "ok", data


@dataclass
class Facts:
    artifact: dict[str, Any] | None
    scope_status: str | None
    evidence: list[dict[str, Any]]
    operations: list[dict[str, Any]]
    records: list[dict[str, Any]]
    manifests: list[dict[str, Any]]
    paths: list[dict[str, Any]]
    declarations: list[dict[str, Any]]
    audits: list[dict[str, Any]]
    origins: list[dict[str, Any]]
    basis: tuple[str, str, str, str] | None
    upstream_configured: bool
    selector_matches: bool
    vendor_configured: bool
    reader: ObjectReader


def _fetch(
    conn: sqlite3.Connection,
    sql: str,
    params: tuple[Any, ...],
    budget: list[int],
) -> list[dict[str, Any]]:
    remaining = MAX_FETCHED_ROWS - budget[0]
    if remaining <= 0:
        raise AssessmentError("invalid_assessment_projection")
    cursor = conn.execute(sql, params)
    rows = cursor.fetchmany(remaining + 1)
    if len(rows) > remaining:
        raise AssessmentError("invalid_assessment_projection")
    budget[0] += len(rows)
    return [_normalize_row_timestamps(dict(row)) for row in rows]


def _connect_readonly(db_path: str) -> sqlite3.Connection:
    absolute = os.path.abspath(db_path)
    uri = "file:" + quote(absolute, safe="/:") + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True, isolation_level=None, timeout=1.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA query_only = ON")
    conn.execute("PRAGMA busy_timeout = 1000")
    conn.execute("BEGIN")
    return conn


def load_facts(
    db_path: str,
    store: Any,
    artifact_id: str,
    basis: tuple[str, str, str, str] | None,
    upstream_configured: bool,
    selector_matches: bool,
    vendor_configured: bool,
    *,
    connection: sqlite3.Connection | None = None,
) -> Facts:
    reader = ObjectReader(store)
    empty = Facts(
        None, None, [], [], [], [], [], [], [], [], basis,
        upstream_configured, selector_matches, vendor_configured, reader,
    )
    try:
        conn = connection if connection is not None else _connect_readonly(db_path)
    except Exception:
        raise AssessmentError("assessment_unavailable") from None
    try:
        budget = [0]
        artifact_rows = _fetch(
            conn, "SELECT * FROM artifacts WHERE id = ?", (artifact_id,), budget,
        )
        if not artifact_rows:
            return empty
        artifact = artifact_rows[0]
        repository_uri = artifact.get("repository_uri")
        if not isinstance(repository_uri, str):
            raise AssessmentError("invalid_assessment_projection")
        scopes = _fetch(
            conn,
            "SELECT status FROM scope_repositories WHERE repository_uri = ?",
            (repository_uri,),
            budget,
        )
        if not scopes:
            scope_status = "not_in_scope"
        else:
            scope_status = scopes[0].get("status")
            if scope_status not in ("active", "inactive"):
                raise AssessmentError("invalid_assessment_projection")
        evidence = _fetch(
            conn,
            "SELECT * FROM evidence_records WHERE artifact_id = ? "
            "ORDER BY last_seen_at DESC, id DESC",
            (artifact_id,),
            budget,
        )
        operations = _fetch(
            conn,
            "SELECT * FROM operations WHERE target_id = ? "
            "AND operation_type IN ('verify-evidence', 'attest-crl-observation') "
            "ORDER BY created_at ASC, id ASC",
            (artifact_id,),
            budget,
        )
        records = _fetch(
            conn,
            "SELECT * FROM evidence_verification_records WHERE artifact_id = ? "
            "ORDER BY created_at ASC, id ASC",
            (artifact_id,),
            budget,
        )
        manifests = _fetch(
            conn,
            "SELECT * FROM signed_manifest_objects WHERE artifact_id = ? "
            "ORDER BY created_at ASC, id ASC",
            (artifact_id,),
            budget,
        )
        paths = _fetch(
            conn,
            "SELECT * FROM artifact_origin_paths WHERE artifact_id = ? "
            "ORDER BY last_seen_at DESC, id DESC",
            (artifact_id,),
            budget,
        )
        declarations = _fetch(
            conn,
            "SELECT * FROM upstream_origin_declarations WHERE artifact_id = ? "
            "ORDER BY declared_at DESC, id DESC",
            (artifact_id,),
            budget,
        )
        audits = _fetch(
            conn,
            "SELECT * FROM vendor_signature_verifications WHERE artifact_id = ? "
            "ORDER BY last_seen_at DESC, id DESC",
            (artifact_id,),
            budget,
        )
        origins = _fetch(
            conn,
            "SELECT * FROM artifact_origins WHERE artifact_id = ?",
            (artifact_id,),
            budget,
        )
        return Facts(
            artifact, scope_status, evidence, operations, records, manifests,
            paths, declarations, audits, origins, basis,
            upstream_configured, selector_matches, vendor_configured, reader,
        )
    except AssessmentError:
        raise
    except sqlite3.Error:
        raise AssessmentError("assessment_unavailable") from None
    except Exception:
        raise AssessmentError("assessment_unavailable") from None
    finally:
        try:
            if connection is None:
                conn.close()
        except Exception:
            pass
