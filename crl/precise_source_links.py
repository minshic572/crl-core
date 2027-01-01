"""Reconcile discovered SLSA links inside the Worker's terminal transaction."""

from __future__ import annotations

import base64
import json
import sqlite3
from typing import Any, Sequence
from urllib.parse import urlsplit

from .dsse_parser import SLSA_PREDICATE, SourceArtifactCandidate, extract_source_artifact_candidates
from .evidence_importer import (
    _ensure_verified_build_run, _source_link_id, _upsert_data_quality_issue,
    _write_build_artifact_marker,
)
from .origin_paths import precise_provenance_time, recompute_current_origin
from .per_evidence_verification import (
    current_evidence_slot, sha256_hex, validate_external_bundle_binding,
)
from .shared import stable_id, utcnow
from .source_trace import source_origins, source_trace


def _statement_links(link: sqlite3.Row, store: Any,
                     origins: list[str]) -> dict[str, SourceArtifactCandidate]:
    try:
        raw = store.get(link["envelope_sha256"])
        if not raw or sha256_hex(raw) != link["envelope_sha256"]:
            return {}
        if validate_external_bundle_binding(
            raw, repository_uri=link["artifact_repository_uri"],
            artifact_digest_hex=link["digest_hex"], predicate_type=SLSA_PREDICATE,
            statement_sha256=link["statement_sha256"],
        ) is not None:
            return {}
        body = base64.b64decode(json.loads(raw)["dsseEnvelope"]["payload"], validate=True)
        candidates, _ = extract_source_artifact_candidates(
            body, SLSA_PREDICATE, link["artifact_repository_uri"],
            link["digest_hex"], origins)
    except (OSError, ValueError, RecursionError):
        return {}
    return {
        _source_link_id(c.source_repository_uri, c.commit_sha, c.artifact_repository_uri,
                        c.digest_hex, c.link_source): c for c in candidates
    }


def _matches(link: sqlite3.Row, candidate: SourceArtifactCandidate | None) -> bool:
    return (candidate is not None
            and candidate.source_repository_uri == link["source_repository_uri"]
            and candidate.commit_sha == link["commit_sha"]
            and candidate.external_run_id == link["external_run_id"]
            and candidate.attempt == link["attempt"]
            and (not link["repo_id"] or link["provider"] in (None, link["repo_provider"])))


def _complete_revision(
    conn: sqlite3.Connection, link: sqlite3.Row, trace: dict[str, Any],
    adapters: Sequence[Any],
) -> tuple[str, str, str] | None:
    uri, sha = link["source_repository_uri"], link["commit_sha"]
    app = link["artifact_app"]
    if not app or (link["repo_id"] and link["repo_app"] != app):
        return None
    if trace["status"] not in ("single_candidate", "ambiguous"):
        return None
    commits = {c["commitSha"] for c in trace["candidates"]
               if c["repositoryUri"] == uri and c["evidenceId"] == link["evidence_record_id"]}
    if commits != {sha}:
        return None
    parsed = urlsplit(uri)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    matches = [a for a in adapters if origin in source_origins([a])]
    if len(matches) != 1 or parsed.path.count("/") != 2:
        return None
    provider = matches[0].kind
    if any(value not in (None, provider) for value in (link["provider"], link["repo_provider"])):
        return None
    repo_id = link["repo_id"]
    if not repo_id:
        primary = trace["primarySource"]
        if (not primary or primary["status"] != "verified"
                or (primary["repositoryUri"], primary["commitSha"]) != (uri, sha)
                or link["evidence_record_id"] not in primary["evidenceIds"]):
            return None
        repo_id = stable_id("repo", uri)
        conn.execute("INSERT INTO repositories(id,application_id,canonical_uri,provider) "
                     "VALUES (?,?,?,?)", (repo_id, app, uri, provider))
    revision = stable_id("rev", f"{repo_id}:{sha}")
    conn.execute("INSERT INTO source_revisions(id,repository_id,commit_sha) VALUES (?,?,?)",
                 (revision, repo_id, sha))
    return repo_id, revision, provider


def reconcile_provenance(
    conn: sqlite3.Connection, artifact_id: str, evidence_id: str,
    basis: Sequence[str] | None,
    store: Any, adapters: Sequence[Any], *, trusted_builder: str | None = None,
) -> None:
    origins = source_origins(adapters)
    links = conn.execute("""
        SELECT l.*, e.envelope_sha256, e.statement_sha256,
               a.application_id AS artifact_app, r.application_id AS repo_app,
               r.id AS repo_id, r.provider AS repo_provider, s.id AS revision
        FROM source_artifact_links l
        JOIN artifacts a ON a.id=l.artifact_id AND a.repository_uri=l.artifact_repository_uri
            AND a.digest_hex=l.digest_hex AND a.digest_algorithm='sha256'
        JOIN evidence_records e ON e.id=l.evidence_record_id AND e.artifact_id=a.id
            AND e.subject_uri=a.repository_uri AND e.subject_digest_hex=a.digest_hex
            AND e.subject_digest_algorithm='sha256' AND e.predicate_type=?
        LEFT JOIN repositories r ON r.canonical_uri=l.source_repository_uri
        LEFT JOIN source_revisions s ON s.repository_id=r.id AND s.commit_sha=l.commit_sha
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
    trace = None
    candidates = _statement_links(links[0], store, origins) if verified else {}
    for link in links:
        if not _matches(link, candidates.get(link["id"])):
            if link["link_status"] == "verified":
                conn.execute("""
                    UPDATE source_artifact_links SET link_status='not_verified',
                        build_run_id=NULL, created_by_operation_id=NULL WHERE id=?
                """, (link["id"],))
                changed = True
            continue
        repo_id, revision, provider = link["repo_id"], link["revision"], link["repo_provider"]
        if not revision:
            if trace is None:
                trace = source_trace(conn, artifact_id, store, basis, origins,
                                     trusted_builder=trusted_builder)
            if not trace:
                continue
            completed = _complete_revision(conn, link, trace, adapters)
            if not completed:
                continue
            repo_id, revision, provider = completed
        build = _ensure_verified_build_run(
            conn, repository_id=repo_id, provider=provider,
            external_run_id=link["external_run_id"], attempt=link["attempt"],
            revision_id=revision, dq_entries=issues, dq_target_key=artifact_id)
        conn.execute("""
            UPDATE source_artifact_links SET link_status='verified', link_reason=NULL,
                provider=?, source_revision_id=?, build_run_id=?, created_by_operation_id=? WHERE id=?
        """, (provider, revision, build, slot["currentAttemptId"], link["id"]))
        if build and not _write_build_artifact_marker(conn, link["id"]):
            raise ValueError("inconsistent precise build attribution")
        changed = True
    if changed:
        recompute_current_origin(conn, artifact_id, now=now,
                                 data_quality_issues=issues, target_key=artifact_id)
    for issue in issues:
        _upsert_data_quality_issue(conn, issue, now)
