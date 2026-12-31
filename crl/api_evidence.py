from __future__ import annotations

import json
import re
import sqlite3
from typing import Any

from . import database
from .analysis.bandit_rules import RULE_DESCRIPTIONS, bandit_rule_description
from .api_presentation import _build_crl_observation, _predicate_short_name
from .api_queries import _get_object_store
from .api_validation import _HttpError
from .application_file_index import read_file_index, statement_file_binding
from .evidence_types import APPLICATION_ANALYSIS_PREDICATE


_EVIDENCE_SUMMARY_TEXT_KEYS = (
    "bomFormat", "componentName", "componentVersion", "tool", "platform",
    "buildType", "builderId", "schemaVersion", "scannerName", "scannerVersion",
)
_EVIDENCE_SUMMARY_COUNT_KEYS = (
    "componentCount", "totalComponents", "critical", "high", "medium", "low",
    "unknown", "artifactCount", "resultCount", "findingCount",
)
_COVERAGE_COUNT_KEYS = ("required", "selected", "checked", "errors", "skipped")
_COVERAGE_STATUSES = frozenset({
    "complete", "partial", "zero", "not_applicable", "unknown",
})
_EVIDENCE_SUMMARY_MAX_RAW = 4096
_EVIDENCE_SUMMARY_MAX_TEXT = 512
_EVIDENCE_SUMMARY_MAX_COUNT = 1_000_000_000
_ANALYSIS_FILE = re.compile(r"^F[1-9][0-9]{0,8}$")
_ANALYSIS_RULE = re.compile(r"^B[0-9]{3}$")
_ANALYSIS_CODE = re.compile(r"^[a-z0-9_]{1,64}$")
_ANALYSIS_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_ANALYSIS_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
_ANALYSIS_PLATFORM = re.compile(
    r"^[a-z0-9][a-z0-9_.-]{0,31}(?:/[a-z0-9][a-z0-9_.-]{0,31}){1,2}$")
_ANALYSIS_LEVELS = frozenset({"LOW", "MEDIUM", "HIGH", "UNDEFINED"})
_ANALYSIS_FILE_STATUSES = frozenset({"checked", "error", "skipped"})
_ANALYSIS_COVERAGE_STATUSES = frozenset({"complete", "partial"})


def _analysis_text(value: Any, limit: int = 128) -> str:
    if not isinstance(value, str) or not value or len(value) > limit:
        raise ValueError("invalid analysis value")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise ValueError("invalid analysis value")
    return value


def _analysis_count(value: Any) -> int:
    if type(value) is not int or value < 0 or value > 1_000_000_000:
        raise ValueError("invalid count")
    return value


def _application_analysis_projection(statement: Any) -> dict[str, Any]:
    if not isinstance(statement, dict):
        raise ValueError("invalid statement")
    predicate = statement.get("predicate")
    if not isinstance(predicate, dict):
        raise ValueError("invalid predicate")
    tool = predicate.get("tool")
    if not isinstance(tool, dict):
        raise ValueError("invalid tool")
    platform = _analysis_text(predicate.get("platform"), 64)
    if _ANALYSIS_PLATFORM.fullmatch(platform) is None:
        raise ValueError("invalid platform")
    manifest_digest = _analysis_text(predicate.get("manifestDigest"), 80)
    if _ANALYSIS_DIGEST.fullmatch(manifest_digest) is None:
        raise ValueError("invalid manifest digest")
    selection_policy = _analysis_text(predicate.get("selectionPolicy"), 64)
    started_at = _analysis_text(predicate.get("startedAt"), 64)
    finished_at = _analysis_text(predicate.get("finishedAt"), 64)
    coverage = predicate.get("coverage")
    if not isinstance(coverage, dict):
        raise ValueError("invalid coverage")
    coverage_status = coverage.get("status")
    if coverage_status not in _ANALYSIS_COVERAGE_STATUSES:
        raise ValueError("invalid coverage status")
    coverage_manifest = coverage.get("manifestSha256")
    if not isinstance(coverage_manifest, str) or \
            _ANALYSIS_SHA256.fullmatch(coverage_manifest) is None:
        raise ValueError("invalid coverage manifest")
    clean_coverage: dict[str, Any] = {
        "status": coverage_status,
        "manifestSha256": coverage_manifest,
    }
    for key in ("required", "selected", "checked", "errors", "skipped"):
        clean_coverage[key] = _analysis_count(coverage.get(key))
    excluded = coverage.get("excluded", {})
    if not isinstance(excluded, dict) or len(excluded) > 64:
        raise ValueError("invalid excluded")
    clean_excluded = {}
    for key, value in excluded.items():
        if not isinstance(key, str) or _ANALYSIS_CODE.fullmatch(key) is None:
            raise ValueError("invalid excluded key")
        clean_excluded[key] = _analysis_count(value)
    clean_coverage["excluded"] = clean_excluded
    limitations = coverage.get("limitations", [])
    if not isinstance(limitations, list) or len(limitations) > 4096:
        raise ValueError("invalid limitations")
    clean_limitations = []
    for entry in limitations:
        if not isinstance(entry, dict):
            raise ValueError("invalid limitation")
        reason = entry.get("reason")
        if not isinstance(reason, str) or \
                _ANALYSIS_CODE.fullmatch(reason) is None:
            raise ValueError("invalid limitation")
        item = {"reason": reason}
        if "file" in entry:
            file_id = entry.get("file")
            if not isinstance(file_id, str) or \
                    _ANALYSIS_FILE.fullmatch(file_id) is None:
                raise ValueError("invalid limitation file")
            item["file"] = file_id
        clean_limitations.append(item)
    clean_coverage["limitations"] = clean_limitations

    files = predicate.get("files")
    if not isinstance(files, list) or len(files) > 4096:
        raise ValueError("invalid files")
    clean_files = []
    for entry in files:
        if not isinstance(entry, dict):
            raise ValueError("invalid file")
        file_id = entry.get("file")
        status = entry.get("status")
        sha = entry.get("sha256")
        if not isinstance(file_id, str) or \
                _ANALYSIS_FILE.fullmatch(file_id) is None or \
                status not in _ANALYSIS_FILE_STATUSES:
            raise ValueError("invalid file")
        if sha is not None and (
                not isinstance(sha, str) or
                _ANALYSIS_SHA256.fullmatch(sha) is None):
            raise ValueError("invalid file sha")
        clean_files.append(
            {"file": file_id, "status": status, "sha256": sha})

    findings = predicate.get("findings")
    if not isinstance(findings, list) or len(findings) > 100000:
        raise ValueError("invalid findings")
    clean_findings = []
    for entry in findings:
        if not isinstance(entry, dict):
            raise ValueError("invalid finding")
        rule_id = entry.get("ruleId")
        severity = entry.get("severity")
        confidence = entry.get("confidence")
        file_id = entry.get("file")
        start = entry.get("startLine")
        end = entry.get("endLine")
        if not isinstance(rule_id, str) or \
                _ANALYSIS_RULE.fullmatch(rule_id) is None or \
                severity not in _ANALYSIS_LEVELS or \
                confidence not in _ANALYSIS_LEVELS or \
                not isinstance(file_id, str) or \
                _ANALYSIS_FILE.fullmatch(file_id) is None:
            raise ValueError("invalid finding")
        if type(start) is not int or type(end) is not int or \
                start < 1 or end < start:
            raise ValueError("invalid finding lines")
        clean_findings.append({
            "ruleId": rule_id, "severity": severity,
            "confidence": confidence, "file": file_id,
            "startLine": start, "endLine": end,
            "description": bandit_rule_description(rule_id),
        })
    return {
        "platform": platform,
        "manifestDigest": manifest_digest,
        "selectionPolicy": selection_policy,
        "startedAt": started_at,
        "finishedAt": finished_at,
        "tool": {
            "name": _analysis_text(tool.get("name"), 64),
            "version": _analysis_text(tool.get("version"), 64),
        },
        "coverage": clean_coverage,
        "files": clean_files,
        "findings": clean_findings,
    }


def _summary_text(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text or len(text) > _EVIDENCE_SUMMARY_MAX_TEXT:
        return None
    if any(ord(ch) < 0x20 for ch in text):
        return None
    return text


def _summary_count(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    if value < 0 or value > _EVIDENCE_SUMMARY_MAX_COUNT:
        return None
    return value


def _build_evidence_summary(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, str) or not raw or len(raw) > _EVIDENCE_SUMMARY_MAX_RAW:
        return {}
    try:
        payload = json.loads(raw)
    except Exception:
        return {}
    if not isinstance(payload, dict):
        return {}
    out: dict[str, Any] = {}
    for key in _EVIDENCE_SUMMARY_TEXT_KEYS:
        text = _summary_text(payload.get(key))
        if text is not None:
            out[key] = text
    for key in _EVIDENCE_SUMMARY_COUNT_KEYS:
        count = _summary_count(payload.get(key))
        if count is not None:
            out[key] = count
    component_types = payload.get("componentTypes")
    if isinstance(component_types, dict) and len(component_types) <= 32:
        clean_types: dict[str, int] = {}
        for key, value in component_types.items():
            key_text = _summary_text(key)
            count = _summary_count(value)
            if key_text is None or len(key_text) > 64 or count is None:
                continue
            clean_types[key_text] = count
        if clean_types:
            out["componentTypes"] = clean_types
    coverage = payload.get("coverage")
    if isinstance(coverage, dict):
        clean_coverage: dict[str, Any] = {}
        status = coverage.get("status")
        if isinstance(status, str) and status in _COVERAGE_STATUSES:
            clean_coverage["status"] = status
        for key in _COVERAGE_COUNT_KEYS:
            count = _summary_count(coverage.get(key))
            if count is not None:
                clean_coverage[key] = count
        if clean_coverage:
            out["coverage"] = clean_coverage
    by_rule = payload.get("findingsByRule")
    if isinstance(by_rule, list) and len(by_rule) <= 64:
        clean_rules = []
        for entry in by_rule:
            if not isinstance(entry, dict):
                continue
            rule_id = entry.get("ruleId")
            count = _summary_count(entry.get("count"))
            if not isinstance(rule_id, str) or \
                    rule_id not in RULE_DESCRIPTIONS or count is None:
                continue
            clean_rules.append({
                "ruleId": rule_id,
                "count": count,
                "description": bandit_rule_description(rule_id),
            })
        if clean_rules:
            out["findingsByRule"] = clean_rules
    by_severity = payload.get("findingsBySeverity")
    if isinstance(by_severity, dict):
        clean_severity = {}
        for level in ("HIGH", "MEDIUM", "LOW", "UNDEFINED"):
            count = _summary_count(by_severity.get(level))
            if count is not None and count > 0:
                clean_severity[level] = count
        if clean_severity:
            out["findingsBySeverity"] = clean_severity
    return out


def application_card_summaries(conn: sqlite3.Connection, artifact_ids: list[str]) -> dict[str, dict]:
    if not artifact_ids:
        return {}
    placeholders = ",".join("?" for _ in artifact_ids)
    rows = conn.execute(f"""
        SELECT artifact_id, summary_json FROM (
            SELECT e.artifact_id, e.summary_json,
                   ROW_NUMBER() OVER (PARTITION BY e.artifact_id
                     ORDER BY e.last_seen_at DESC, e.observed_at DESC, e.id DESC) AS rn
            FROM evidence_records e JOIN artifacts a ON a.id = e.artifact_id
            WHERE e.artifact_id IN ({placeholders}) AND e.predicate_type = ?
              AND e.producer_id = 'crl-observation' AND e.discovery_method = 'crl_observation'
              AND e.subject_uri = a.repository_uri AND e.subject_digest_hex = a.digest_hex
              AND e.subject_digest_algorithm = a.digest_algorithm
        ) WHERE rn = 1
    """, (*artifact_ids, APPLICATION_ANALYSIS_PREDICATE))
    result = {}
    for row in rows:
        summary = _build_evidence_summary(row["summary_json"])
        coverage = summary.get("coverage", {})
        checked, required = coverage.get("checked", 0), coverage.get("required", 0)
        if (coverage.get("status") not in ("complete", "partial") or not 0 < checked <= required
                or (coverage["status"] == "complete" and checked != required)
                or "findingCount" not in summary or "platform" not in summary):
            continue
        result[row["artifact_id"]] = {
            "platform": summary["platform"], "findingCount": summary["findingCount"],
            "coverage": {"status": coverage["status"], "checked": checked, "required": required},
        }
    return result


class EvidenceEndpoints:
    # ---- evidence list (Slice 4) ------------------------------------------

    def _evidence_list(self, body: bool) -> None:
        """GET /api/v1/evidence"""
        try:
            with database.open_connection(self.db_path) as conn:
                artifact_id = self._query_param("artifactId")
                subject_digest = self._query_param("subject")
                predicate_type = self._query_param("predicateType")
                status = self._query_param("status")
                limit_str = self._query_param("limit")

                limit = 100
                if limit_str is not None:
                    try:
                        limit = int(limit_str)
                    except ValueError:
                        raise _HttpError(400, "bad_request", "limit must be an integer")
                    if limit < 1 or limit > 200:
                        raise _HttpError(400, "bad_request", "limit must be 1-200")

                if predicate_type is not None and not predicate_type.startswith("https://"):
                    raise _HttpError(400, "bad_request",
                                    "predicateType must be a full URI")

                query = (
                    "SELECT er.id, er.artifact_id, er.subject_kind, er.subject_uri, "
                    "er.subject_digest_algorithm, er.subject_digest_hex, "
                    "er.predicate_type, er.producer_id, er.producer_name, "
                    "er.producer_version, er.discovery_method, "
                    "er.statement_sha256, er.statement_size_bytes, er.statement_storage_uri, "
                    "er.observed_at, er.last_seen_at, er.status, "
                    "er.signature_profile, er.signature_identity, "
                    "er.crl_tool_name, er.crl_tool_version, er.crl_vuln_db_version, "
                    "er.crl_scan_db_ref, er.crl_config_digest, "
                    "er.crl_started_at, er.crl_finished_at, er.summary_json "
                    "FROM evidence_records er "
                )
                params: list[str] = []
                conditions: list[str] = []

                if artifact_id is not None:
                    conditions.append("er.artifact_id = ?")
                    params.append(artifact_id)
                if subject_digest is not None:
                    conditions.append("er.subject_digest_hex = ?")
                    params.append(subject_digest)
                if predicate_type is not None:
                    conditions.append("er.predicate_type = ?")
                    params.append(predicate_type)
                if status is not None:
                    if status not in ("discovered_unverified", "verified",
                                      "rejected", "execution_error"):
                        raise _HttpError(400, "bad_request",
                                        f"invalid status filter: {status}")
                    conditions.append("er.status = ?")
                    params.append(status)

                if conditions:
                    query += " WHERE " + " AND ".join(conditions)

                query += " ORDER BY er.last_seen_at DESC, er.id DESC LIMIT ?"
                params.append(str(limit))

                rows = conn.execute(query, params).fetchall()

                # Fetch latest verifications for all returned artifacts
                # inside the connection block before it closes.
                latest_ver_map: dict[str, dict[str, str]] = {}
                latest_ev_ver_map: dict[str, dict[str, Any]] = {}
                if rows:
                    art_ids = [r["artifact_id"] for r in rows]
                    placeholders = ",".join("?" for _ in art_ids)
                    ver_rows = conn.execute(
                        "SELECT artifact_id, status, trust_policy_digest, "
                        "verified_at FROM ("
                        "  SELECT artifact_id, status, trust_policy_digest, "
                        "         verified_at, "
                        "         ROW_NUMBER() OVER ("
                        "           PARTITION BY artifact_id "
                        "           ORDER BY verified_at DESC, id DESC"
                        "         ) AS rn "
                        "  FROM verification_records "
                        f"  WHERE artifact_id IN ({placeholders}) "
                        "    AND verification_kind = 'fixed-policy'"
                        ") WHERE rn = 1",
                        art_ids,
                    ).fetchall()
                    for vr in ver_rows:
                        aid = vr["artifact_id"]
                        if aid not in latest_ver_map:
                            latest_ver_map[aid] = {
                                "status": vr["status"],
                                "trustPolicyDigest": vr["trust_policy_digest"],
                                "verifiedAt": vr["verified_at"],
                            }
                    ev_ids = [r["id"] for r in rows]
                    ev_placeholders = ",".join("?" for _ in ev_ids)
                    ev_ver_rows = conn.execute(
                        "SELECT evidence_id, status, kind, verified_at, "
                        "       error_code, created_at FROM ("
                        "  SELECT r.evidence_id, r.status, r.kind, "
                        "         r.verified_at, r.error_code, r.created_at, "
                        "         ROW_NUMBER() OVER ("
                        "           PARTITION BY r.evidence_id "
                        "           ORDER BY o.created_at DESC, o.id DESC, "
                        "                    r.created_at DESC, r.id DESC"
                        "         ) AS rn "
                        "  FROM evidence_verification_records r "
                        "  LEFT JOIN operations o ON o.id = r.operation_id "
                        f"  WHERE r.evidence_id IN ({ev_placeholders})"
                        ") WHERE rn = 1",
                        ev_ids,
                    ).fetchall()
                    for vr in ev_ver_rows:
                        latest_ev_ver_map[vr["evidence_id"]] = {
                            "status": vr["status"],
                            "kind": vr["kind"],
                            "verifiedAt": vr["verified_at"],
                            "errorCode": vr["error_code"],
                            "recordedAt": vr["created_at"],
                        }

        except _HttpError:
            raise
        except Exception:
            raise _HttpError(503, "database_unavailable", "could not query evidence")

        items = []
        for row in rows:
            latest_ver = latest_ver_map.get(row["artifact_id"])

            items.append({
                "id": row["id"],
                "artifactId": row["artifact_id"],
                "subject": {
                    "kind": row["subject_kind"],
                    "uri": row["subject_uri"],
                    "digest": {"sha256": row["subject_digest_hex"]},
                },
                "predicateType": row["predicate_type"],
                "predicateName": _predicate_short_name(row["predicate_type"]),
                "producer": {
                    "id": row["producer_id"],
                    "name": row["producer_name"],
                    "version": row["producer_version"],
                },
                "statement": {
                    "sha256": row["statement_sha256"],
                    "sizeBytes": row["statement_size_bytes"],
                    "storageUri": row["statement_storage_uri"],
                },
                "discoveryMethod": row["discovery_method"],
                "status": row["status"],
                "observedAt": row["observed_at"],
                "lastSeenAt": row["last_seen_at"],
                "signatureProfile": row["signature_profile"],
                "signatureIdentity": row["signature_identity"],
                "summary": _build_evidence_summary(row["summary_json"]),
                "crlObservation": _build_crl_observation(row),
                "latestVerification": latest_ver,
                "verificationRecord": latest_ev_ver_map.get(row["id"]),
            })

        result = {"items": items, "limit": limit}
        self._json_response(200, result, body)

    # ---- application analysis evidence content ---------------------------

    def _evidence_application_analysis(
        self, evidence_id: str, body: bool,
    ) -> None:
        if not isinstance(evidence_id, str) or not evidence_id or \
                len(evidence_id) > 128 or "/" in evidence_id or \
                ".." in evidence_id or any(
                    ord(ch) < 0x20 or ord(ch) == 0x7F
                    for ch in evidence_id):
            raise _HttpError(400, "bad_request", "invalid evidence ID")
        try:
            with database.open_connection(self.db_path) as conn:
                row = conn.execute(
                    "SELECT id, artifact_id, predicate_type, producer_id, "
                    "       discovery_method, statement_sha256, "
                    "       statement_size_bytes, statement_storage_uri "
                    "FROM evidence_records WHERE id = ?",
                    (evidence_id,),
                ).fetchone()
        except Exception:
            raise _HttpError(
                503, "database_unavailable", "could not query evidence")
        if row is None:
            raise _HttpError(404, "not_found", "evidence record not found")
        if row["predicate_type"] != APPLICATION_ANALYSIS_PREDICATE or \
                row["producer_id"] != "crl-observation" or \
                row["discovery_method"] != "crl_observation":
            raise _HttpError(
                404, "not_found", "application analysis evidence not found")
        storage_uri = row["statement_storage_uri"]
        prefix = "objects://sha256/"
        if not isinstance(storage_uri, str) or \
                not storage_uri.startswith(prefix) or \
                storage_uri[len(prefix):].replace("/", "") != \
                row["statement_sha256"]:
            raise _HttpError(
                500, "invalid_storage_uri",
                "application analysis statement storage URI is invalid")
        try:
            store = _get_object_store(self)
            raw = store.get(row["statement_sha256"])
        except Exception:
            raise _HttpError(
                503, "object_store_unavailable",
                "could not read application analysis statement")
        if raw is None:
            raise _HttpError(
                500, "object_not_found",
                "application analysis statement object not found")
        if len(raw) != row["statement_size_bytes"]:
            raise _HttpError(
                500, "invalid_statement",
                "application analysis statement size does not match")
        try:
            statement = json.loads(raw.decode("utf-8"))
            projection = _application_analysis_projection(statement)
        except (ValueError, UnicodeDecodeError, RecursionError):
            raise _HttpError(
                500, "invalid_statement",
                "application analysis statement is invalid") from None
        try:
            manifest_sha256, statement_files = statement_file_binding(statement)
        except ValueError:
            raise _HttpError(
                500, "invalid_statement",
                "application analysis statement is invalid") from None
        try:
            with database.open_connection(self.db_path) as conn:
                index = read_file_index(
                    conn,
                    evidence_id=row["id"],
                    statement_sha256=row["statement_sha256"],
                    manifest_sha256=manifest_sha256,
                    statement_files=statement_files,
                )
        except Exception:
            raise _HttpError(
                503, "database_unavailable", "could not query evidence")
        if index is not None:
            paths = {entry["file"]: entry["path"] for entry in index}
            for file_entry in projection["files"]:
                path = paths.get(file_entry["file"])
                if path is not None:
                    file_entry["path"] = path
        result = {
            "evidenceId": row["id"],
            "artifactId": row["artifact_id"],
            "predicateType": row["predicate_type"],
            **projection,
        }
        self._json_response(200, result, body)

    # ---- evidence detail (Slice 4) ----------------------------------------

    def _evidence_detail(self, evidence_id: str, body: bool) -> None:
        """GET /api/v1/evidence/{id}"""
        if not evidence_id or len(evidence_id) > 128:
            raise _HttpError(400, "bad_request", "invalid evidence ID")
        try:
            with database.open_connection(self.db_path) as conn:
                row = conn.execute(
                    "SELECT er.* FROM evidence_records er "
                    "WHERE er.id = ?",
                    (evidence_id,),
                ).fetchone()
                if not row:
                    raise _HttpError(404, "not_found", "evidence record not found")

                ver_rows = conn.execute(
                    "SELECT status, trust_policy_digest, verified_at, error_code "
                    "FROM verification_records "
                    "WHERE artifact_id = ? AND verification_kind = 'fixed-policy' "
                    "ORDER BY verified_at DESC, id DESC LIMIT 20",
                    (row["artifact_id"],),
                ).fetchall()

                from .per_evidence_verification import (
                    current_evidence_slot,
                )
                from .object_store import ObjectStore
                pev_row = current_evidence_slot(
                    conn, row["artifact_id"], evidence_id,
                    basis=(
                        getattr(self.config, "expected_precise_policy_digest",
                                None),
                        getattr(self.config, "expected_signer_id", None),
                        getattr(self.config, "expected_public_key_sha256",
                                None),
                        getattr(self.config, "expected_trust_anchor_digest",
                                None),
                    ),
                    object_store=ObjectStore(self.objects_dir),
                )
                ev_ver_row = conn.execute(
                    "SELECT r.status, r.kind, r.verified_at, r.error_code, "
                    "       r.created_at "
                    "FROM evidence_verification_records r "
                    "LEFT JOIN operations o ON o.id = r.operation_id "
                    "WHERE r.evidence_id = ? "
                    "ORDER BY o.created_at DESC, o.id DESC, "
                    "         r.created_at DESC, r.id DESC LIMIT 1",
                    (evidence_id,),
                ).fetchone()

        except _HttpError:
            raise
        except Exception:
            raise _HttpError(503, "database_unavailable", "could not query evidence detail")

        detail = {
            "id": row["id"],
            "artifactId": row["artifact_id"],
            "subject": {
                "kind": row["subject_kind"],
                "uri": row["subject_uri"],
                "digest": {"sha256": row["subject_digest_hex"]},
            },
            "predicateType": row["predicate_type"],
            "predicateName": _predicate_short_name(row["predicate_type"]),
            "producer": {
                "id": row["producer_id"],
                "name": row["producer_name"],
                "version": row["producer_version"],
            },
            "statement": {
                "sha256": row["statement_sha256"],
                "sizeBytes": row["statement_size_bytes"],
                "storageUri": row["statement_storage_uri"],
            },
            "discoveryMethod": row["discovery_method"],
            "status": row["status"],
            "observedAt": row["observed_at"],
            "lastSeenAt": row["last_seen_at"],
            "signatureProfile": row["signature_profile"],
            "signatureIdentity": row["signature_identity"],
            "summary": _build_evidence_summary(row["summary_json"]),
            "crlObservation": _build_crl_observation(row),
            "referrer": {
                "digest": row["referrer_digest"],
                "mediaType": row["referrer_media_type"],
                "discoveryMethod": row["discovery_method"],
            },
            "verificationRecord": (
                None if ev_ver_row is None else {
                    "status": ev_ver_row["status"],
                    "kind": ev_ver_row["kind"],
                    "verifiedAt": ev_ver_row["verified_at"],
                    "errorCode": ev_ver_row["error_code"],
                    "recordedAt": ev_ver_row["created_at"],
                }
            ),
            "verificationHistory": [
                {"status": vr["status"], "trustPolicyDigest": vr["trust_policy_digest"],
                 "verifiedAt": vr["verified_at"], "errorCode": vr["error_code"]}
                for vr in ver_rows
            ],
            "perEvidenceVerification": (
                None if pev_row is None else {
                    "status": pev_row["status"],
                    "attemptScope": pev_row["attemptScope"],
                    "kind": pev_row["kind"],
                    "setDigest": pev_row["setDigest"],
                    "signatureObjectSha256": pev_row["signatureObjectSha256"],
                    "precisePolicyDigest": pev_row["precisePolicyDigest"],
                    "signerId": pev_row["signerId"],
                    "publicKeySha256": pev_row["publicKeySha256"],
                    "trustAnchorDigest": pev_row["trustAnchorDigest"],
                    "verifiedAt": pev_row["verifiedAt"],
                    "errorCode": pev_row["errorCode"],
                }
            ),
            "downloadAvailable": False,
        }
        self._json_response(200, detail, body)
