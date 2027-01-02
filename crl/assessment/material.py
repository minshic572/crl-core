"""Page-local presence checks. The verification request still validates the bundle."""

from __future__ import annotations

import sqlite3
from typing import Any

from .. import per_evidence_verification as pev
from ..evidence_types import observation_predicates
from ..object_store import ObjectStore
from .facts import Facts, is_hex64

MaterialIndex = dict[str, tuple[str, str | None]]


def material_index(conn: sqlite3.Connection, loaded: Facts, group: str) -> MaterialIndex:
    artifact = loaded.artifact
    assert artifact is not None
    members = pev.crl_observation_members(conn, artifact["id"], observation_group=group)
    current = {(m.predicate_type, m.producer_id, m.statement_sha256) for m in members}
    signature = None
    if members:
        candidate = pev.select_latest_signed_manifest_candidate(
            conn, artifact["id"], subject_uri=artifact["repository_uri"],
            subject_digest_hex=artifact["digest_hex"],
            set_digest=pev.compute_set_digest_v1(members))
        if candidate is not None:
            signature = candidate["signature_object_sha256"]
    result: MaterialIndex = {}
    for row in loaded.evidence:
        if row["producer_id"] == "crl-observation" and row["predicate_type"] not in observation_predicates(group):
            continue
        key = (row["predicate_type"], row["producer_id"], row["statement_sha256"])
        if row["producer_id"] != "crl-observation":
            result[row["id"]] = ("evidence_object_missing", row["envelope_sha256"])
        elif row["discovery_method"] == "crl_observation" and key in current:
            result[row["id"]] = ("manifest_object_missing", signature)
        else:
            result[row["id"]] = ("manifest_member_not_current", None)
    return result


def add_material_issues(items: list[dict[str, Any]], index: MaterialIndex, store: ObjectStore) -> None:
    present: dict[str, bool] = {}
    for item in items:
        reason, digest = index[item["evidenceId"]]
        if not isinstance(digest, str) or not is_hex64(digest):
            item["materialIssue"] = reason
            continue
        if digest not in present:
            try:
                present[digest] = store.exists(digest)
            except (OSError, ValueError, RuntimeError):
                present[digest] = False
        if not present[digest]:
            item["materialIssue"] = reason
