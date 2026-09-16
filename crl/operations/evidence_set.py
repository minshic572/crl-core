"""
Evidence Set Selector — Slice 6.

Selects the complete, verified evidence set for a target artifact and
generates the canonical evidence set JSON used for signing and auditing.

Rules (per SLICE-6-DETAILED-DESIGN §6):

- Select the latest verified evidence row for each required predicate type.
- All selected evidence must have status='verified' when
  require_verified_before_signing is True.
- Evidence statements must be read from object store, SHA-256 verified, and
  parsed to confirm subject matches the target artifact.
- The evidence set digest is computed from a canonical JSON structure.
- Missing or ineligible evidence results in stable error codes.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from typing import Any

from ..object_store import ObjectStore
from ..config import (
    SIGNER_REQUIRED_PREDICATES,
    SIGNER_PREDICATE_TO_NAME,
    SIGNER_PREDICATE_TO_TYPE,
)

# ---------------------------------------------------------------------------
# Evidence set data structures
# ---------------------------------------------------------------------------


class EvidenceSetItem:
    """A single evidence item in the evidence set."""

    __slots__ = (
        "predicate_type",
        "evidence_id",
        "producer_id",
        "statement_sha256",
        "statement_storage_uri",
        "statement_bytes",
    )

    def __init__(
        self,
        predicate_type: str,
        evidence_id: str,
        producer_id: str,
        statement_sha256: str,
        statement_storage_uri: str,
        statement_bytes: bytes,
    ):
        self.predicate_type = predicate_type
        self.evidence_id = evidence_id
        self.producer_id = producer_id
        self.statement_sha256 = statement_sha256
        self.statement_storage_uri = statement_storage_uri
        self.statement_bytes = statement_bytes


class EvidenceSet:
    """A complete evidence set for signing."""

    __slots__ = (
        "artifact_id",
        "repository_uri",
        "digest",
        "digest_hex",
        "items",
        "evidence_set_sha256",
    )

    def __init__(
        self,
        artifact_id: str,
        repository_uri: str,
        digest: str,
        digest_hex: str,
        items: list[EvidenceSetItem],
    ):
        self.artifact_id = artifact_id
        self.repository_uri = repository_uri
        self.digest = digest
        self.digest_hex = digest_hex
        self.items = items
        self.evidence_set_sha256 = ""

    def compute_evidence_set_sha256(self) -> str:
        """Compute the canonical SHA-256 of the evidence set."""
        evidence_list = []
        for item in self.items:
            evidence_list.append({
                "predicateType": item.predicate_type,
                "evidenceId": item.evidence_id,
                "producerId": item.producer_id,
                "statementSha256": item.statement_sha256,
            })

        canonical = {
            "artifactId": self.artifact_id,
            "repositoryUri": self.repository_uri,
            "digest": self.digest,
            "evidence": sorted(
                evidence_list,
                key=lambda x: x["predicateType"],
            ),
        }
        raw = json.dumps(
            canonical, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        ).encode("utf-8")
        self.evidence_set_sha256 = hashlib.sha256(raw).hexdigest()
        return self.evidence_set_sha256


# ---------------------------------------------------------------------------
# Stable error codes
# ---------------------------------------------------------------------------

ERR_INCOMPLETE_EVIDENCE_SET = "incomplete_evidence_set"
ERR_EVIDENCE_NOT_VERIFIED = "evidence_not_verified"
ERR_EVIDENCE_OBJECT_MISSING = "evidence_object_missing"
ERR_EVIDENCE_DIGEST_MISMATCH = "evidence_digest_mismatch"
ERR_EVIDENCE_SUBJECT_MISMATCH = "evidence_subject_mismatch"
ERR_EVIDENCE_MANIFEST_DIGEST_MISMATCH = "evidence_manifest_digest_mismatch"
ERR_STATEMENT_NOT_INTOTO = "statement_not_intoto"


# ---------------------------------------------------------------------------
# Selector
# ---------------------------------------------------------------------------


def _validate_statement_subject(
    statement: dict[str, Any],
    repository_uri: str,
    digest_hex: str,
) -> tuple[bool, str | None]:
    """Validate that a statement's subject matches the target artifact.

    Returns (ok, error_code).
    """
    digest_with_prefix = f"sha256:{digest_hex}"

    # Strip oci:// prefix from repository_uri for comparison.
    repo_without_scheme = repository_uri
    if repository_uri.startswith("oci://"):
        repo_without_scheme = repository_uri[6:]

    subjects = statement.get("subject")
    if not isinstance(subjects, list) or len(subjects) == 0:
        return False, ERR_EVIDENCE_SUBJECT_MISMATCH

    for subj in subjects:
        if not isinstance(subj, dict):
            continue
        subj_name = subj.get("name", "")
        subj_digest = subj.get("digest", {})

        # Subject name must match the repository (without oci:// scheme).
        if subj_name != repo_without_scheme:
            continue

        # Subject digest must contain sha256:<hex> matching the target.
        subj_sha256 = subj_digest.get("sha256", "")
        if subj_sha256 == digest_hex:
            return True, None
        if subj_sha256 == digest_with_prefix:
            return True, None

    return False, ERR_EVIDENCE_SUBJECT_MISMATCH


def select_evidence_set(
    conn: sqlite3.Connection,
    object_store: ObjectStore,
    *,
    artifact_id: str,
    repository_uri: str,
    digest_hex: str,
    require_verified: bool = True,
) -> tuple[EvidenceSet | None, str | None, list[dict[str, Any]]]:
    """Select a complete evidence set for signing.

    Args:
        conn: Open SQLite connection (caller manages transaction).
        object_store: Object store for reading statement blobs.
        artifact_id: The artifact to sign.
        repository_uri: The artifact's OCI repository URI.
        digest_hex: The artifact's digest hex (64 lowercase hex).
        require_verified: If True, only select verified evidence.

    Returns:
        (EvidenceSet | None, error_code | None, missing_or_failed_predicates).

        On success: (EvidenceSet, None, []).
        On failure: (None, error_code, [...details...]).
    """
    digest_with_prefix = f"sha256:{digest_hex}"

    # Select the latest evidence row for each required predicate type.
    # Order: last_seen_at DESC, observed_at DESC, id DESC.
    selected_items: list[EvidenceSetItem] = []
    missing: list[dict[str, Any]] = []
    failed: list[dict[str, Any]] = []

    for predicate_type in sorted(SIGNER_REQUIRED_PREDICATES):
        row = conn.execute(
            """
            SELECT id, predicate_type, producer_id,
                   statement_sha256, statement_storage_uri, status
            FROM evidence_records
            WHERE artifact_id = ?
              AND subject_uri = ?
              AND subject_digest_hex = ?
              AND predicate_type = ?
            ORDER BY last_seen_at DESC, observed_at DESC, id DESC
            LIMIT 1
            """,
            (artifact_id, repository_uri, digest_hex, predicate_type),
        ).fetchone()

        if row is None:
            missing.append({
                "predicateType": predicate_type,
                "error": ERR_INCOMPLETE_EVIDENCE_SET,
                "message": f"no evidence found for predicate {predicate_type}",
            })
            continue

        # Check verified status.
        if require_verified and row["status"] != "verified":
            failed.append({
                "predicateType": predicate_type,
                "error": ERR_EVIDENCE_NOT_VERIFIED,
                "message": (
                    f"evidence for {predicate_type} has status "
                    f"'{row['status']}', must be 'verified'"
                ),
                "evidenceId": row["id"],
            })
            continue

        # Read and validate statement from object store.
        statement_sha256 = row["statement_sha256"]
        storage_uri = row["statement_storage_uri"]

        if not storage_uri or not storage_uri.startswith("objects://sha256/"):
            failed.append({
                "predicateType": predicate_type,
                "error": ERR_EVIDENCE_OBJECT_MISSING,
                "message": f"statement storage URI is invalid for {predicate_type}",
                "evidenceId": row["id"],
            })
            continue

        obj_digest = storage_uri[len("objects://sha256/"):].replace("/", "")
        try:
            statement_bytes = object_store.get(obj_digest)
        except ValueError:
            failed.append({
                "predicateType": predicate_type,
                "error": ERR_EVIDENCE_OBJECT_MISSING,
                "message": f"cannot read statement object for {predicate_type}",
                "evidenceId": row["id"],
            })
            continue

        if statement_bytes is None:
            failed.append({
                "predicateType": predicate_type,
                "error": ERR_EVIDENCE_OBJECT_MISSING,
                "message": f"statement object not found for {predicate_type}",
                "evidenceId": row["id"],
            })
            continue

        # Verify object SHA-256 matches storage_uri digest.
        actual_sha256 = hashlib.sha256(statement_bytes).hexdigest()
        if actual_sha256 != obj_digest:
            failed.append({
                "predicateType": predicate_type,
                "error": ERR_EVIDENCE_DIGEST_MISMATCH,
                "message": f"statement object digest mismatch for {predicate_type}",
                "evidenceId": row["id"],
            })
            continue

        # Cross-check: the object content SHA-256 must equal
        # evidence_records.statement_sha256 so the audit digest and
        # signing content cannot diverge.
        db_statement_sha256 = row["statement_sha256"]
        if actual_sha256 != db_statement_sha256:
            failed.append({
                "predicateType": predicate_type,
                "error": ERR_EVIDENCE_DIGEST_MISMATCH,
                "message": (
                    f"statement object digest {actual_sha256[:12]}... does not "
                    f"match DB statement_sha256 {db_statement_sha256[:12]}... "
                    f"for {predicate_type}"
                ),
                "evidenceId": row["id"],
            })
            continue

        # Parse statement JSON and validate subject/type.
        try:
            statement = json.loads(statement_bytes.decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            failed.append({
                "predicateType": predicate_type,
                "error": ERR_EVIDENCE_OBJECT_MISSING,
                "message": f"statement JSON is malformed for {predicate_type}",
                "evidenceId": row["id"],
            })
            continue

        if not isinstance(statement, dict):
            failed.append({
                "predicateType": predicate_type,
                "error": ERR_STATEMENT_NOT_INTOTO,
                "message": f"statement is not a JSON object for {predicate_type}",
                "evidenceId": row["id"],
            })
            continue

        # Validate _type is in-toto Statement v1 or v0.1 (Cosign uses v0.1).
        stmt_type = statement.get("_type", "")
        if stmt_type not in ("https://in-toto.io/Statement/v1",
                             "https://in-toto.io/Statement/v0.1"):
            failed.append({
                "predicateType": predicate_type,
                "error": ERR_STATEMENT_NOT_INTOTO,
                "message": (
                    f"statement _type is '{stmt_type}', expected "
                    f"in-toto Statement v1 or v0.1 for {predicate_type}"
                ),
                "evidenceId": row["id"],
            })
            continue

        # Validate statement predicateType matches the evidence record.
        stmt_predicate_type = statement.get("predicateType", "")
        if stmt_predicate_type != predicate_type:
            failed.append({
                "predicateType": predicate_type,
                "error": ERR_EVIDENCE_SUBJECT_MISMATCH,
                "message": (
                    f"statement predicateType '{stmt_predicate_type}' does not "
                    f"match evidence predicate_type '{predicate_type}'"
                ),
                "evidenceId": row["id"],
            })
            continue

        # Validate subject matches target artifact.
        ok, err = _validate_statement_subject(
            statement, repository_uri, digest_hex,
        )
        if not ok:
            failed.append({
                "predicateType": predicate_type,
                "error": err,
                "message": (
                    f"statement subject does not match target artifact "
                    f"for {predicate_type}"
                ),
                "evidenceId": row["id"],
            })
            continue

        selected_items.append(EvidenceSetItem(
            predicate_type=predicate_type,
            evidence_id=row["id"],
            producer_id=row["producer_id"],
            statement_sha256=statement_sha256,
            statement_storage_uri=storage_uri,
            statement_bytes=statement_bytes,
        ))

    if missing or failed:
        all_failures = missing + failed
        primary_error = (
            ERR_INCOMPLETE_EVIDENCE_SET if missing
            else failed[0]["error"]
        )
        return None, primary_error, all_failures

    if len(selected_items) != len(SIGNER_REQUIRED_PREDICATES):
        return None, ERR_INCOMPLETE_EVIDENCE_SET, missing

    evidence_set = EvidenceSet(
        artifact_id=artifact_id,
        repository_uri=repository_uri,
        digest=digest_with_prefix,
        digest_hex=digest_hex,
        items=selected_items,
    )
    evidence_set.compute_evidence_set_sha256()

    return evidence_set, None, []


# ---------------------------------------------------------------------------
# Signer request building
# ---------------------------------------------------------------------------

def build_signer_request(
    evidence_set: EvidenceSet,
) -> tuple[dict[str, Any], str, str]:
    """Build a Signer API request body from an evidence set.

    Returns (request_body, request_sha256, evidence_manifest_sha256).
    """
    # Build attestations list.
    attestations = []
    for item in evidence_set.items:
        name = SIGNER_PREDICATE_TO_NAME.get(
            item.predicate_type, item.predicate_type,
        )
        sig_type = SIGNER_PREDICATE_TO_TYPE.get(
            item.predicate_type, item.predicate_type,
        )

        # Parse the predicate from the statement.
        try:
            statement = json.loads(item.statement_bytes.decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            raise ValueError(
                f"cannot parse statement JSON for {item.predicate_type}"
            )
        predicate = statement.get("predicate", {})
        if not isinstance(predicate, dict):
            predicate = {}

        attestations.append({
            "name": name,
            "type": sig_type,
            "predicate": predicate,
        })

    # Build imageRef: strip oci:// prefix.
    repo_without_scheme = evidence_set.repository_uri
    if repo_without_scheme.startswith("oci://"):
        repo_without_scheme = repo_without_scheme[6:]
    image_ref = f"{repo_without_scheme}@{evidence_set.digest}"

    # Compute evidence manifest canonical SHA-256.
    # This is the SHA-256 of the evidence-manifest predicate as canonical JSON.
    manifest_digest = _compute_evidence_manifest_sha256(evidence_set)

    request_body = {
        "imageRef": image_ref,
        "evidenceManifestCanonicalSha256": manifest_digest,
        "attestations": attestations,
    }

    request_json = json.dumps(
        request_body, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    ).encode("utf-8")
    request_sha256 = hashlib.sha256(request_json).hexdigest()

    return request_body, request_sha256, manifest_digest


def _compute_evidence_manifest_sha256(evidence_set: EvidenceSet) -> str:
    """Compute the canonical SHA-256 of the evidence-manifest predicate.

    Only the evidence-manifest predicate is used (not the full statement).
    """
    for item in evidence_set.items:
        if item.predicate_type == "https://cyberresilience.local/attestations/evidence-manifest/v1":
            try:
                statement = json.loads(item.statement_bytes.decode("utf-8"))
            except (json.JSONDecodeError, UnicodeDecodeError):
                return ""
            predicate = statement.get("predicate", {})
            if not isinstance(predicate, dict):
                return ""
            # Canonical JSON of the predicate only.
            pred_bytes = json.dumps(
                predicate, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
            ).encode("utf-8")
            return hashlib.sha256(pred_bytes).hexdigest()

    return ""
