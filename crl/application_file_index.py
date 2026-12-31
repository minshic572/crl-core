"""Validated derived file index bound to application analysis evidence."""

from __future__ import annotations

import json
import re
import sqlite3
from typing import Any

MAX_FILE_INDEX_BYTES = 1024 * 1024
MAX_FILE_INDEX_ENTRIES = 4096
_MAX_PATH_BYTES = 4096
_MAX_PATH_SEGMENTS = 64
_FILE_ID = re.compile(r"^F[1-9][0-9]{0,8}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_INVALID_PATH = re.compile(r"[\\\x00-\x1f\x7f-\x9f\ud800-\udfff]")
_DRIVE_PREFIX = re.compile(r"^[A-Za-z]:")
_INDEX_KEYS = frozenset({"file", "path", "sha256"})


def validate_relative_path(value: Any) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError("invalid file path")
    if _INVALID_PATH.search(value) or _DRIVE_PREFIX.match(value):
        raise ValueError("invalid file path")
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError("invalid file path") from None
    if len(encoded) > _MAX_PATH_BYTES:
        raise ValueError("invalid file path")
    parts = value.split("/")
    if len(parts) > _MAX_PATH_SEGMENTS or any(
            part in ("", ".", "..") for part in parts):
        raise ValueError("invalid file path")
    return value


def _normalize_file_index(entries: Any) -> list[dict[str, Any]]:
    if not isinstance(entries, (list, tuple)) or not entries or \
            len(entries) > MAX_FILE_INDEX_ENTRIES:
        raise ValueError("invalid file index")
    clean: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    seen_paths: set[str] = set()
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != _INDEX_KEYS:
            raise ValueError("invalid file index")
        file_id = entry.get("file")
        path = validate_relative_path(entry.get("path"))
        sha = entry.get("sha256")
        if not isinstance(file_id, str) or _FILE_ID.fullmatch(file_id) is None:
            raise ValueError("invalid file index")
        if sha is not None and (
                not isinstance(sha, str) or _SHA256.fullmatch(sha) is None):
            raise ValueError("invalid file index")
        if file_id in seen_ids or path in seen_paths:
            raise ValueError("invalid file index")
        seen_ids.add(file_id)
        seen_paths.add(path)
        clean.append({"file": file_id, "path": path, "sha256": sha})
    return clean


def encode_file_index(entries: Any) -> str:
    clean = _normalize_file_index(entries)
    raw = json.dumps(clean, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    if len(raw) > MAX_FILE_INDEX_BYTES:
        raise ValueError("file index too large")
    return raw


def decode_file_index(raw: Any) -> list[dict[str, Any]]:
    if not isinstance(raw, str) or not raw or len(raw) > MAX_FILE_INDEX_BYTES:
        raise ValueError("invalid file index")
    return _normalize_file_index(json.loads(raw))


def build_file_index(manifest_files: Any) -> str:
    entries = []
    for row in manifest_files:
        if not row.required:
            continue
        entries.append({
            "file": row.file_id,
            "path": row.path,
            "sha256": (row.sha256.removeprefix("sha256:")
                       if row.sha256 else None),
        })
    return encode_file_index(entries)


def _statement_files(files: Any) -> list[tuple[str, str | None]]:
    if not isinstance(files, list) or len(files) > MAX_FILE_INDEX_ENTRIES:
        raise ValueError("invalid statement files")
    clean: list[tuple[str, str | None]] = []
    seen: set[str] = set()
    for entry in files:
        if not isinstance(entry, dict):
            raise ValueError("invalid statement files")
        file_id = entry.get("file")
        sha = entry.get("sha256")
        if not isinstance(file_id, str) or _FILE_ID.fullmatch(file_id) is None:
            raise ValueError("invalid statement files")
        if sha is not None and (
                not isinstance(sha, str) or _SHA256.fullmatch(sha) is None):
            raise ValueError("invalid statement files")
        if file_id in seen:
            raise ValueError("invalid statement files")
        seen.add(file_id)
        clean.append((file_id, sha))
    return clean


def statement_file_binding(statement: Any) -> tuple[str, list[tuple[str, str | None]]]:
    if not isinstance(statement, dict):
        raise ValueError("invalid statement")
    predicate = statement.get("predicate")
    if not isinstance(predicate, dict):
        raise ValueError("invalid statement")
    coverage = predicate.get("coverage")
    if not isinstance(coverage, dict):
        raise ValueError("invalid statement")
    manifest_sha256 = coverage.get("manifestSha256")
    if not isinstance(manifest_sha256, str) or \
            _SHA256.fullmatch(manifest_sha256) is None:
        raise ValueError("invalid statement")
    return manifest_sha256, _statement_files(predicate.get("files"))


def bind_file_index(
    entries: Any,
    manifest_sha256: Any,
    statement_files: list[tuple[str, str | None]],
) -> list[dict[str, Any]]:
    clean = _normalize_file_index(entries)
    if not isinstance(manifest_sha256, str) or \
            _SHA256.fullmatch(manifest_sha256) is None:
        raise ValueError("invalid manifest sha")
    if not isinstance(statement_files, list):
        raise ValueError("invalid statement files")
    expected: list[tuple[str, str | None]] = []
    seen: set[str] = set()
    for pair in statement_files:
        if not isinstance(pair, tuple) or len(pair) != 2:
            raise ValueError("invalid statement files")
        file_id, sha = pair
        if not isinstance(file_id, str) or _FILE_ID.fullmatch(file_id) is None:
            raise ValueError("invalid statement files")
        if sha is not None and (
                not isinstance(sha, str) or _SHA256.fullmatch(sha) is None):
            raise ValueError("invalid statement files")
        if file_id in seen:
            raise ValueError("invalid statement files")
        seen.add(file_id)
        expected.append((file_id, sha))
    if [(entry["file"], entry["sha256"]) for entry in clean] != expected:
        raise ValueError("file index binding mismatch")
    return clean


def insert_file_index(
    conn: sqlite3.Connection,
    *,
    evidence_id: str,
    statement_sha256: str,
    manifest_sha256: str,
    files_json: str,
    created_at: str,
) -> None:
    if not isinstance(evidence_id, str) or not evidence_id or \
            len(evidence_id) > 128:
        raise ValueError("invalid evidence id")
    if not isinstance(statement_sha256, str) or \
            _SHA256.fullmatch(statement_sha256) is None:
        raise ValueError("invalid statement sha")
    if not isinstance(manifest_sha256, str) or \
            _SHA256.fullmatch(manifest_sha256) is None:
        raise ValueError("invalid manifest sha")
    if not isinstance(created_at, str) or not created_at or len(created_at) > 64:
        raise ValueError("invalid created at")
    if encode_file_index(decode_file_index(files_json)) != files_json:
        raise ValueError("non-canonical file index")
    conn.execute(
        "INSERT INTO application_analysis_file_index "
        "(evidence_id, statement_sha256, manifest_sha256, files_json, created_at) "
        "VALUES (?, ?, ?, ?, ?) "
        "ON CONFLICT(evidence_id) DO NOTHING",
        (evidence_id, statement_sha256, manifest_sha256, files_json, created_at),
    )
    row = conn.execute(
        "SELECT statement_sha256, manifest_sha256, files_json "
        "FROM application_analysis_file_index WHERE evidence_id = ?",
        (evidence_id,),
    ).fetchone()
    if row is None or row["statement_sha256"] != statement_sha256 or \
            row["manifest_sha256"] != manifest_sha256 or \
            row["files_json"] != files_json:
        raise ValueError("application_file_index_conflict")


def read_file_index(
    conn: sqlite3.Connection,
    *,
    evidence_id: str,
    statement_sha256: str,
    manifest_sha256: str,
    statement_files: list[tuple[str, str | None]],
) -> list[dict[str, Any]] | None:
    if not isinstance(evidence_id, str) or not evidence_id:
        return None
    row = conn.execute(
        "SELECT statement_sha256, manifest_sha256, files_json "
        "FROM application_analysis_file_index WHERE evidence_id = ?",
        (evidence_id,),
    ).fetchone()
    if row is None:
        return None
    if row["statement_sha256"] != statement_sha256 or \
            row["manifest_sha256"] != manifest_sha256:
        return None
    try:
        entries = decode_file_index(row["files_json"])
        return bind_file_index(entries, manifest_sha256, statement_files)
    except (ValueError, TypeError):
        return None
