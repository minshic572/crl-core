"""Read-only Git dependency candidates from current verified SLSA statements."""

import re
import sqlite3
from collections.abc import Sequence
from typing import Any
from urllib.parse import urlsplit

from .artifact_runtime import ArtifactRuntimeError, ERR_TARGET_NOT_FOUND, load_validated_artifact
from .dsse_parser import SLSA_PREDICATE, SourceArtifactCandidate, extract_slsa_candidates
from .evidence_importer import has_build_attribution
from .origin_paths import precise_provenance_time
from .per_evidence_verification import (
    compute_external_currentness, sha256_hex, validate_external_bundle_binding,
)
from .source_resolver import buildx_claim, resolve_primary_source
from .provenance import ArtifactContext, MAX_CANDIDATE_ROWS, Valid, validate_provenance_evidence_row


def source_origins(adapters: Sequence[Any]) -> list[str]:
    origins = [a.ui_origin for a in adapters if a.kind in ("github", "gitea") and a.ui_origin]
    origins.extend(a.api_origin for a in adapters if a.kind == "gitea" and a.api_origin)
    return origins


def _candidate(conn: sqlite3.Connection, artifact: ArtifactContext,
               slot: dict[str, Any], source: SourceArtifactCandidate) -> dict[str, Any]:
    uri, commit = source.source_repository_uri, source.commit_sha
    revision = conn.execute(
        "SELECT s.id FROM source_revisions s JOIN repositories r ON r.id=s.repository_id "
        "WHERE r.canonical_uri=? AND s.commit_sha=?", (uri, commit),
    ).fetchone()
    link = conn.execute(
        """SELECT id, build_run_id FROM source_artifact_links
           WHERE artifact_id=? AND artifact_repository_uri=? AND digest_hex=?
             AND evidence_record_id=? AND link_source='slsa-provenance'
             AND source_repository_uri=? AND commit_sha=? AND link_status='verified'
             AND created_by_operation_id=? AND external_run_id IS ? AND attempt IS ?""",
        (artifact.artifact_id, artifact.repository_uri, artifact.digest_hex,
         slot["evidenceId"], uri, commit, slot["currentAttemptId"],
         source.external_run_id, source.attempt),
    ).fetchone()
    build = link["build_run_id"] if link and has_build_attribution(conn, link["id"]) else None
    return {
        "repositoryUri": uri, "commitSha": commit, "role": "resolvedDependency",
        "revisionId": revision["id"] if revision else None,
        "buildRunId": build, "evidenceId": slot["evidenceId"],
        "statementSha256": slot["statementSha256"],
        "verificationOperationId": slot["currentAttemptId"], "verifiedAt": slot["verifiedAt"],
    }


def _dependencies(row: sqlite3.Row, store: Any, artifact: ArtifactContext,
                  origins: list[str]) -> tuple[list[SourceArtifactCandidate], dict[str, Any] | None]:
    if (row["subject_uri"] != artifact.repository_uri
            or row["subject_digest_hex"] != artifact.digest_hex
            or row["subject_digest_algorithm"] != "sha256"):
        return [], None
    checked = validate_provenance_evidence_row(row, store, artifact)
    if not isinstance(checked, Valid):
        return [], None
    try:
        raw = store.get(row["envelope_sha256"])
    except (OSError, ValueError):
        return [], None
    if not raw or sha256_hex(raw) != row["envelope_sha256"] or validate_external_bundle_binding(
        raw, repository_uri=artifact.repository_uri, artifact_digest_hex=artifact.digest_hex,
        predicate_type=SLSA_PREDICATE, statement_sha256=row["statement_sha256"],
    ) is not None:
        return [], None
    candidates, issues = extract_slsa_candidates(
        checked.statement, artifact.repository_uri, artifact.digest_hex, origins)
    complete = all(i["issue_code"] in ("invocation_id_parse_failed", "missing_git_commit")
                   for i in issues)
    safe = [c for c in candidates if re.fullmatch(
        r"(?:/[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127}){2,16}", urlsplit(c.source_repository_uri).path
    )]
    return safe, checked.statement if complete and len(safe) == len(candidates) else None


def source_trace(conn: sqlite3.Connection, artifact_id: str, store: Any,
                 basis: Sequence[str] | None, origins: list[str], *,
                 trusted_builder: str | None = None) -> dict[str, Any] | None:
    try:
        row = load_validated_artifact(conn, artifact_id)
    except ArtifactRuntimeError as exc:
        if exc.code == ERR_TARGET_NOT_FOUND:
            return None
        raise
    artifact = ArtifactContext(artifact_id, row["repository_uri"], row["digest_hex"])
    result: dict[str, Any] = {
        "artifactId": artifact_id, "repositoryUri": artifact.repository_uri,
        "digest": "sha256:" + artifact.digest_hex, "status": "missing",
        "candidates": [], "verifications": [], "primarySource": None,
    }
    rows = conn.execute(
        "SELECT * FROM evidence_records WHERE artifact_id=? AND predicate_type=? "
        "ORDER BY id LIMIT ?", (artifact_id, SLSA_PREDICATE, MAX_CANDIDATE_ROWS + 1),
    ).fetchall()
    if not rows:
        return result
    if len(rows) > MAX_CANDIDATE_ROWS:
        return dict(result, status="limit_exceeded")
    current = compute_external_currentness(conn, artifact_id, basis=basis, object_store=store)
    if not current["basisAvailable"]:
        return dict(result, status="basis_unavailable")
    slots = {s["evidenceId"]: s for s in current["items"]}
    candidates = {}
    claims = {}
    incomplete = False
    verified = False
    for evidence in rows:
        eid = evidence["id"]
        slot = slots.get(eid)
        if not slot:
            incomplete = True
            continue
        attempt = slot["currentAttemptId"]
        result["verifications"].append({"evidenceId": eid, "status": slot["status"],
                                        "operationId": attempt})
        if slot["status"] != "verified":
            incomplete |= slot["status"] in ("unknown", "execution_error")
            continue
        if (slot["kind"] != "external-bundle" or not slot["verifiedAt"]
                or precise_provenance_time(conn, attempt, artifact_id, eid) != slot["verifiedAt"]):
            incomplete = True
            continue
        verified = True
        deps, statement = _dependencies(evidence, store, artifact, origins)
        if statement is None:
            incomplete = True
        else:
            claims[eid] = buildx_claim(statement, trusted_builder, {
                (dep.source_repository_uri, dep.commit_sha) for dep in deps
            })
        for dep in deps:
            key = (dep.source_repository_uri, dep.commit_sha, eid)
            if key in candidates:
                continue
            if len(candidates) >= MAX_CANDIDATE_ROWS:
                return dict(result, status="limit_exceeded")
            candidates[key] = _candidate(conn, artifact, slot, dep)
    result["candidates"] = [candidates[key] for key in sorted(candidates)]
    identities = {(repo, sha) for repo, sha, _ in candidates}
    if incomplete:
        result["status"] = "incomplete"
    elif len(identities) > 1:
        result["status"] = "ambiguous"
    elif identities:
        result["status"] = "single_candidate"
    else:
        result["status"] = "no_git_dependency" if verified else "unverified"
    if identities and not incomplete:
        result["primarySource"] = resolve_primary_source(claims)
    return result
