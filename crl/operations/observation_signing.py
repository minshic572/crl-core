"""Queue a single observation signature inside the evidence writer's transaction."""

from __future__ import annotations

import sqlite3
from typing import Any

from ..evidence_types import observation_predicates
from ..per_evidence_verification import BatchSnapshot, derive_batch_snapshot
from .crl_observation_manifest import select_crl_observation_member_rows
from .queue import create_operation

_GENERATION_GROUPS = {
    "generate-artifact-sbom": "sbom",
    "scan-artifact-vulnerabilities": "vuln",
}


def enqueue_signature(
    conn: sqlite3.Connection, entry: sqlite3.Row | dict[str, Any], group: str, basis: dict[str, str],
) -> tuple[BatchSnapshot, dict[str, Any]] | None:
    artifact_id = entry["artifact_id"]
    repository = entry["subject_uri"]
    digest = entry["subject_digest_hex"]
    current = select_crl_observation_member_rows(
        conn, artifact_id=artifact_id, repository_uri=repository, digest_hex=digest,
        predicate_types=observation_predicates(group))
    if len(current) != 1 or current[0]["id"] != entry["id"] \
            or current[0]["statement_sha256"] != entry["statement_sha256"] \
            or current[0]["predicate_type"] != entry["predicate_type"]:
        return None
    snapshot = derive_batch_snapshot(conn, artifact_id, basis, observation_group=group)
    if snapshot is None:
        raise ValueError("manifest_snapshot_required")
    key = None
    while True:
        created = create_operation(
            conn, operation_type="attest-crl-observation",
            target={"kind": "ociArtifact", "artifactId": artifact_id,
                    "repositoryUri": repository, "digest": "sha256:" + digest},
            requested_by="worker", idempotency_key=key, ops_config={},
            batch_snapshot=snapshot.to_json(), expected_basis=basis,
            observation_group=group)
        operation = created["operation"]
        if operation["status"] not in ("failed", "blocked", "cancelled"):
            return snapshot, created
        key = "retry-sign-" + operation["id"]


def enqueue_generated_signature(
    conn: sqlite3.Connection, claimed: dict[str, Any], entry: dict[str, Any],
    basis: dict[str, str] | None,
) -> None:
    group = _GENERATION_GROUPS.get(claimed["operation_type"])
    if not group or not basis:
        return
    if (claimed["target_id"], claimed["target_uri"], claimed["target_digest"]) != (
            entry["artifact_id"], entry["subject_uri"], "sha256:" + entry["subject_digest_hex"]):
        raise ValueError("observation_target_mismatch")
    if conn.execute(
        "SELECT 1 FROM artifact_evidence_batch_steps WHERE operation_id = ? LIMIT 1",
        (claimed["id"],),
    ).fetchone():
        return
    enqueue_signature(conn, entry, group, basis)
