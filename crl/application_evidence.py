"""Worker-side recording of locally generated application analysis evidence."""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .analysis.bandit_binding import RULES_AND_CONFIG_SHA256, VERSION
from .analysis.evidence import analyze_prepared_image
from .analysis.fetch import FetchError
from .analysis.manifest import ManifestError
from .analysis.rootfs import RootfsError
from .analysis.workspace import WorkspaceError, prepare_image
from .application_file_index import (
    bind_file_index,
    decode_file_index,
    encode_file_index,
    insert_file_index,
    statement_file_binding,
)
from .artifact_runtime import ArtifactRuntimeError, revalidate_artifact_runtime
from .config_v2 import ValidatedConfigDocument
from .config_v2_assembly import SecretResolver
from .database import open_connection
from .evidence_importer import (
    build_crl_observation_entry,
    insert_crl_observation_evidence,
)
from .evidence_types import (
    APPLICATION_ANALYSIS_PREDICATE,
    APPLICATION_OBSERVATION_PREDICATES,
    observation_group_for_target,
)
from .object_store import ObjectStore
from .operations.crl_observation_manifest import (
    select_crl_observation_member_rows,
)
from .operations.queue import create_operation
from .per_evidence_verification import derive_batch_snapshot


def analyze_and_record_application(
    *,
    doc: ValidatedConfigDocument,
    resolver: SecretResolver,
    workspace: Path,
    executable: Path,
    db_path: str,
    objects_dir: str,
    basis: dict[str, str] | None,
    artifact_id: str,
    repository_uri: str,
    root_digest: str,
    platform: str | None,
    lease_valid: Callable[[sqlite3.Connection], bool] | None = None,
) -> dict[str, Any]:
    if not isinstance(root_digest, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", root_digest):
        return {"status": "failed", "errorCode": "analysis_subject_mismatch"}
    if basis is None:
        return {"status": "failed", "errorCode": "verifier_basis_unavailable"}
    root_hex = root_digest[7:]

    def preflight(conn: sqlite3.Connection) -> str | None:
        if lease_valid is not None and not lease_valid(conn):
            return "lease_lost"
        try:
            revalidate_artifact_runtime(
                conn, artifact_id=artifact_id,
                claimed_repository_uri=repository_uri,
                claimed_digest_algorithm="sha256",
                claimed_digest_hex=root_hex)
        except ArtifactRuntimeError as exc:
            return exc.code
        scope = conn.execute(
            "SELECT status FROM scope_repositories WHERE repository_uri = ?",
            (repository_uri,)).fetchone()
        if scope is None:
            return "target_not_allowed"
        if scope["status"] != "active":
            return "repository_inactive"
        return None

    with open_connection(db_path) as conn:
        code = preflight(conn)
        if code is not None:
            return {"status": "blocked", "errorCode": code}
        try:
            with prepare_image(conn, doc, resolver, workspace=workspace,
                               repository_uri=repository_uri, root_digest=root_digest,
                               platform=platform) as (image, view):
                outcome = analyze_prepared_image(image, view, executable=executable)
        except FetchError as exc:
            code = {
                "platform_mismatch": "analysis_platform_mismatch",
                "platform_unresolved": "analysis_platform_unknown",
                "platform_ambiguous": "analysis_platform_ambiguous",
            }.get(exc.code, "analysis_fetch_failed")
            return {"status": "failed", "errorCode": code}
        except (WorkspaceError, RootfsError, ManifestError):
            return {"status": "failed", "errorCode": "analysis_preparation_failed"}

    statement = outcome.statement
    record = outcome.record
    coverage = outcome.coverage.get("status")
    if outcome.execution == "failed" or outcome.error is not None:
        return {"status": "failed", "errorCode": "analysis_execution_failed"}
    if outcome.execution == "not_run" and coverage == "unknown":
        return {"status": "failed", "errorCode": "analysis_scope_unknown"}
    if outcome.execution == "not_run" and coverage == "not_applicable":
        return {"status": "failed", "errorCode": "analysis_not_applicable"}
    if coverage == "zero":
        return {"status": "failed", "errorCode": "analysis_no_files_checked"}
    if (outcome.execution != "completed" or record is None
            or statement is None or coverage not in ("complete", "partial")):
        return {"status": "failed", "errorCode": "analysis_outcome_incomplete"}
    if record.repository_uri != repository_uri or record.root_digest != root_digest:
        return {"status": "failed", "errorCode": "analysis_subject_mismatch"}
    if record.manifest_digest != image.manifest_digest or record.platform != image.platform:
        return {"status": "failed", "errorCode": "analysis_platform_mismatch"}
    sha = record.statement_sha256
    if (not isinstance(statement, bytes) or not 0 < len(statement) <= 16 * 1024**2
            or hashlib.sha256(statement).hexdigest() != sha):
        return {"status": "failed", "errorCode": "analysis_statement_invalid"}
    try:
        statement_doc = json.loads(statement.decode("utf-8"))
        manifest_sha256, statement_files = statement_file_binding(statement_doc)
        file_index_json = encode_file_index(bind_file_index(
            decode_file_index(record.file_index_json),
            manifest_sha256, statement_files))
    except (ValueError, RecursionError):
        return {"status": "failed", "errorCode": "analysis_file_index_invalid"}
    store = ObjectStore(objects_dir)
    try:
        store.put(statement, sha)
    except (ValueError, OSError):
        return {"status": "failed", "errorCode": "analysis_object_write_failed"}
    try:
        stored = store.get(sha)
    except (ValueError, OSError):
        stored = None
    if stored != statement:
        return {"status": "failed", "errorCode": "analysis_object_mismatch"}

    storage_uri = f"objects://sha256/{sha[:2]}/{sha[2:]}"
    with open_connection(db_path) as conn:
        conn.execute("BEGIN IMMEDIATE")
        try:
            code = preflight(conn)
            if code is not None:
                conn.rollback()
                return {"status": "blocked", "errorCode": code}
            artifact = conn.execute(
                "SELECT application_id FROM artifacts WHERE id = ?",
                (artifact_id,)).fetchone()
            if artifact is None:
                conn.rollback()
                return {"status": "blocked", "errorCode": "target_not_found"}
            entry = build_crl_observation_entry(
                artifact_id=artifact_id,
                application_id=artifact["application_id"],
                repository_uri=repository_uri,
                digest_hex=root_hex,
                predicate_type=APPLICATION_ANALYSIS_PREDICATE,
                statement_media_type="application/vnd.in-toto+json",
                envelope_storage_uri=storage_uri,
                statement_storage_uri=storage_uri,
                envelope_sha256=sha,
                statement_sha256=sha,
                envelope_size_bytes=len(statement),
                statement_size_bytes=len(statement),
                summary_json=record.summary_json,
                crl_tool_name="bandit",
                crl_tool_version=VERSION,
                crl_vuln_db_version=None,
                crl_scan_db_ref=None,
            )
            entry["crl_config_digest"] = RULES_AND_CONFIG_SHA256
            entry["crl_started_at"] = record.started_at
            entry["crl_finished_at"] = record.finished_at
            if observation_group_for_target(
                    entry["predicate_type"], entry["producer_id"],
                    entry["discovery_method"]) != "application":
                conn.rollback()
                return {"status": "failed",
                        "errorCode": "analysis_source_mismatch"}
            existing = conn.execute(
                "SELECT id FROM evidence_records WHERE artifact_id = ? "
                "AND predicate_type = ? AND producer_id = ? "
                "AND statement_sha256 = ?",
                (artifact_id, APPLICATION_ANALYSIS_PREDICATE,
                 "crl-observation", sha)).fetchone()
            insert_crl_observation_evidence(conn, entry)
            row = conn.execute(
                "SELECT * FROM evidence_records WHERE artifact_id = ? "
                "AND predicate_type = ? AND producer_id = ? "
                "AND statement_sha256 = ?",
                (artifact_id, APPLICATION_ANALYSIS_PREDICATE,
                 "crl-observation", sha)).fetchone()
            if row is None or row["subject_uri"] != repository_uri \
                    or row["subject_digest_hex"] != root_hex \
                    or row["discovery_method"] != "crl_observation" \
                    or row["statement_sha256"] != sha:
                conn.rollback()
                return {"status": "failed",
                        "errorCode": "analysis_evidence_conflict"}
            insert_file_index(
                conn,
                evidence_id=row["id"],
                statement_sha256=sha,
                manifest_sha256=manifest_sha256,
                files_json=file_index_json,
                created_at=row["observed_at"],
            )
            latest = select_crl_observation_member_rows(
                conn, artifact_id=artifact_id,
                repository_uri=repository_uri, digest_hex=root_hex,
                predicate_types=APPLICATION_OBSERVATION_PREDICATES)
            if len(latest) != 1 or latest[0]["id"] != row["id"] \
                    or latest[0]["statement_sha256"] != sha:
                conn.rollback()
                return {"status": "blocked",
                        "errorCode": "analysis_not_current"}
            snapshot = derive_batch_snapshot(
                conn, artifact_id, basis, observation_group="application")
            if snapshot is None:
                conn.rollback()
                return {"status": "failed",
                        "errorCode": "manifest_snapshot_required"}
            created = create_operation(
                conn,
                operation_type="attest-crl-observation",
                target={"kind": "ociArtifact", "artifactId": artifact_id,
                        "repositoryUri": repository_uri,
                        "digest": root_digest},
                requested_by="worker",
                idempotency_key=None,
                ops_config={},
                batch_snapshot=snapshot.to_json(),
                expected_basis=basis,
                observation_group="application",
            )
            if lease_valid is not None and not lease_valid(conn):
                conn.rollback()
                return {"status": "blocked", "errorCode": "lease_lost"}
            conn.commit()
        except ValueError as exc:
            conn.rollback()
            code = str(exc).partition(":")[0]
            if re.fullmatch(r"[a-z0-9_]{1,64}", code) is None:
                code = "analysis_record_failed"
            return {"status": "failed", "errorCode": code}
        except Exception:
            conn.rollback()
            return {"status": "failed", "errorCode": "analysis_record_failed"}
    operation = created["operation"]
    return {
        "status": "recorded",
        "evidenceId": row["id"],
        "statementSha256": sha,
        "operationId": operation["id"],
        "setDigest": snapshot.set_digest,
        "evidenceCreated": existing is None,
        "operationCreated": bool(created["created"]),
    }
