"""Reconcile discovered SLSA links inside the Worker's terminal transaction."""

from __future__ import annotations

import base64
import json
import sqlite3
from typing import Any, Sequence

from .dsse_parser import SLSA_PREDICATE, extract_source_artifact_candidates
from .evidence_importer import (
    _ensure_verified_build_run, _source_link_id, _upsert_data_quality_issue,
    _write_build_artifact_marker,
)
from .origin_paths import precise_provenance_time, recompute_current_origin
from .per_evidence_verification import (
    current_evidence_slot, sha256_hex, validate_external_bundle_binding,
)
from .shared import utcnow


def _matches_statement(link: sqlite3.Row, store: Any, origins: list[str]) -> bool:
    try:
        raw = store.get(link["envelope_sha256"])
        if not raw or sha256_hex(raw) != link["envelope_sha256"]:
            return False
        if validate_external_bundle_binding(
            raw, repository_uri=link["artifact_repository_uri"],
            artifact_digest_hex=link["digest_hex"], predicate_type=SLSA_PREDICATE,
            statement_sha256=link["statement_sha256"],
        ) is not None:
            return False
        body = base64.b64decode(json.loads(raw)["dsseEnvelope"]["payload"], validate=True)
        candidates, _ = extract_source_artifact_candidates(
            body, SLSA_PREDICATE, link["artifact_repository_uri"],
            link["digest_hex"], origins)
    except (OSError, ValueError, RecursionError):
        return False
    return any(
        c.source_repository_uri == link["source_repository_uri"]
        and c.commit_sha == link["commit_sha"]
        and c.external_run_id == link["external_run_id"]
        and c.attempt == link["attempt"]
        and (c.provider or link["repo_provider"]) == link["provider"]
        and _source_link_id(c.source_repository_uri, c.commit_sha,
                            c.artifact_repository_uri, c.digest_hex, c.link_source) == link["id"]
        for c in candidates
    )


def reconcile_provenance(
    conn: sqlite3.Connection, artifact_id: str, evidence_id: str,
    basis: Sequence[str] | None,
    store: Any, origins: list[str],
) -> None:
    links = conn.execute("""
        SELECT l.*, e.envelope_sha256, e.statement_sha256,
               r.id AS repo_id, r.provider AS repo_provider, s.id AS revision
        FROM source_artifact_links l
        JOIN artifacts a ON a.id=l.artifact_id AND a.repository_uri=l.artifact_repository_uri
            AND a.digest_hex=l.digest_hex AND a.digest_algorithm='sha256'
        JOIN evidence_records e ON e.id=l.evidence_record_id AND e.artifact_id=a.id
            AND e.subject_uri=a.repository_uri AND e.subject_digest_hex=a.digest_hex
            AND e.subject_digest_algorithm='sha256' AND e.predicate_type=?
        JOIN repositories r ON r.canonical_uri=l.source_repository_uri
        JOIN source_revisions s ON s.repository_id=r.id AND s.commit_sha=l.commit_sha
        WHERE l.artifact_id=? AND l.evidence_record_id=? AND l.link_source='slsa-provenance'
            AND l.verification_record_id IS NULL
            AND (l.source_revision_id IS NULL OR l.source_revision_id=s.id)
            AND (l.link_status='not_verified' OR
                 (l.link_status='verified' AND l.created_by_operation_id IS NOT NULL))
    """, (SLSA_PREDICATE, artifact_id, evidence_id)).fetchall()
    if not links:
        return
    slot = current_evidence_slot(conn, artifact_id, evidence_id, basis=basis, object_store=store)
    verified = (
        slot and slot["status"] == "verified" and slot["verifiedAt"]
        and slot["kind"] == "external-bundle"
        and precise_provenance_time(
            conn, slot["currentAttemptId"], artifact_id, evidence_id) == slot["verifiedAt"]
    )
    issues: list[dict[str, Any]] = []
    now = utcnow()
    changed = False
    for link in links:
        valid = verified and _matches_statement(link, store, origins)
        if not valid:
            if link["link_status"] == "verified":
                conn.execute("""
                    UPDATE source_artifact_links SET link_status='not_verified',
                        build_run_id=NULL, created_by_operation_id=NULL WHERE id=?
                """, (link["id"],))
                changed = True
            continue
        build = _ensure_verified_build_run(
            conn, repository_id=link["repo_id"], provider=link["provider"],
            external_run_id=link["external_run_id"], attempt=link["attempt"],
            revision_id=link["revision"], dq_entries=issues, dq_target_key=artifact_id)
        conn.execute("""
            UPDATE source_artifact_links SET link_status='verified', link_reason=NULL,
                source_revision_id=?, build_run_id=?, created_by_operation_id=? WHERE id=?
        """, (link["revision"], build, slot["currentAttemptId"], link["id"]))
        if build and not _write_build_artifact_marker(conn, link["id"]):
            raise ValueError("inconsistent precise build attribution")
        changed = True
    if changed:
        recompute_current_origin(conn, artifact_id, now=now,
                                 data_quality_issues=issues, target_key=artifact_id)
    for issue in issues:
        _upsert_data_quality_issue(conn, issue, now)
