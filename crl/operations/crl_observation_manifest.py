"""
CRL Observation Evidence Manifest — Phase E.

Selects the Phase D generated CRL observation evidence for an immutable
digest and builds a CRL Observation Evidence Manifest that the independent
Signer is asked to attest.  The manifest covers ONLY CRL observation
evidence (``producer_id='crl-observation'``,
``discovery_method='crl_observation'``) — it never fabricates Provenance,
never substitutes for an upstream signature, and never implies Policy Allow
or Candidate/Trusted promotion (design §2.4 / §6.1).

Phase D evidence is intentionally unsigned (``signature_profile='unsigned'``)
and unverified (``status='discovered_unverified'``): the whole point of Phase E
is to let CRL attest the observations it generated.  The preflight therefore
does NOT require a verified status — it requires the raw observation objects to
exist and match their recorded SHA-256.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from typing import Any

from ..object_store import ObjectStore

# ---------------------------------------------------------------------------
# CRL Observation Evidence Manifest predicate
# ---------------------------------------------------------------------------

# Design §11 Q4: Phase E defines a narrower manifest predicate rather than
# reusing the general evidence-manifest/v1, so API/UI can surface
# ``crl-observation-attestation`` distinctly and never confuse it with the
# platform Evidence Manifest used by trusted-build.
CRL_OBSERVATION_MANIFEST_PREDICATE = (
    "https://cyberresilience.local/attestations/crl-observation-manifest/v1"
)

# The predicates Phase D generates as CRL observations.  Signing is fixed to
# exactly this set; no other predicate type may be attested here.
CRL_OBSERVATION_PREDICATES = frozenset({
    "https://cyclonedx.org/bom",
    "https://cosign.sigstore.dev/attestation/vuln/v1",
})

CRL_OBSERVATION_PRODUCER = "crl-observation"

# ---------------------------------------------------------------------------
# Stable error codes
# ---------------------------------------------------------------------------

ERR_INCOMPLETE_CRL_OBSERVATION_EVIDENCE = "incomplete_crl_observation_evidence"
ERR_CRL_OBSERVATION_OBJECT_MISSING = "crl_observation_object_missing"
ERR_CRL_OBSERVATION_DIGEST_MISMATCH = "crl_observation_digest_mismatch"
ERR_CRL_OBSERVATION_MANIFEST_DIGEST_MISMATCH = "crl_observation_manifest_digest_mismatch"


# ---------------------------------------------------------------------------
# Evidence item
# ---------------------------------------------------------------------------

class CrlObservationEvidence:
    """One Phase D CRL observation evidence record selected for the manifest."""

    __slots__ = (
        "predicate_type",
        "evidence_id",
        "statement_sha256",
        "statement_storage_uri",
        "crl_tool_name",
        "crl_tool_version",
        "crl_vuln_db_version",
        "crl_config_digest",
        "crl_started_at",
        "crl_finished_at",
        "observed_at",
        "last_seen_at",
    )

    def __init__(
        self,
        predicate_type: str,
        evidence_id: str,
        statement_sha256: str,
        statement_storage_uri: str,
        crl_tool_name: str | None,
        crl_tool_version: str | None,
        crl_vuln_db_version: str | None,
        crl_config_digest: str | None,
        crl_started_at: str | None,
        crl_finished_at: str | None,
        observed_at: str | None,
        last_seen_at: str | None,
    ):
        self.predicate_type = predicate_type
        self.evidence_id = evidence_id
        self.statement_sha256 = statement_sha256
        self.statement_storage_uri = statement_storage_uri
        self.crl_tool_name = crl_tool_name
        self.crl_tool_version = crl_tool_version
        self.crl_vuln_db_version = crl_vuln_db_version
        self.crl_config_digest = crl_config_digest
        self.crl_started_at = crl_started_at
        self.crl_finished_at = crl_finished_at
        self.observed_at = observed_at
        self.last_seen_at = last_seen_at


# ---------------------------------------------------------------------------
# Selector
# ---------------------------------------------------------------------------

def select_crl_observation_member_rows(
    conn: sqlite3.Connection,
    *,
    artifact_id: str,
    repository_uri: str,
    digest_hex: str,
    predicate_types: frozenset[str] | set[str] | None = None,
) -> list[sqlite3.Row]:
    """The single member-selection function shared by signer and queue.

    The filter is the exact subject + CRL observation producer identity and the
    ordering is ``last_seen_at DESC, observed_at DESC, id DESC`` per predicate.
    """
    predicates = sorted(predicate_types or CRL_OBSERVATION_PREDICATES)
    placeholders = ",".join("?" for _ in predicates)
    return conn.execute(
        f"""
        SELECT * FROM (
          SELECT id, producer_id, predicate_type, statement_sha256,
                 statement_storage_uri, crl_tool_name, crl_tool_version,
                 crl_vuln_db_version, crl_config_digest, crl_started_at,
                 crl_finished_at, observed_at, last_seen_at,
                 ROW_NUMBER() OVER (
                   PARTITION BY predicate_type
                   ORDER BY last_seen_at DESC, observed_at DESC, id DESC
                 ) AS rn
          FROM evidence_records
          WHERE artifact_id = ?
            AND subject_uri = ?
            AND subject_digest_hex = ?
            AND producer_id = ?
            AND discovery_method = 'crl_observation'
            AND predicate_type IN ({placeholders})
        ) WHERE rn = 1
        ORDER BY predicate_type ASC
        """,
        (artifact_id, repository_uri, digest_hex, CRL_OBSERVATION_PRODUCER,
         *predicates),
    ).fetchall()


def select_crl_observation_evidence_by_predicate(
    conn: sqlite3.Connection,
    object_store: ObjectStore,
    *,
    artifact_id: str,
    repository_uri: str,
    digest_hex: str,
    predicate_type: str,
) -> tuple[CrlObservationEvidence | None, str | None, dict[str, Any] | None]:
    """Select the latest CRL observation evidence row for ONE Phase D predicate.

    Uses the exact same deterministic ordering as
    :func:`select_crl_observation_evidence` (``last_seen_at DESC,
    observed_at DESC, id DESC``).  The raw observation statement is read from
    the local object store and its content SHA-256 is cross-checked against
    ``statement_sha256``, so a missing or corrupt object is never reported as
    complete evidence.

    This single-predicate selector is the shared production logic used by both
    the attestation manifest preflight and the G5 eligibility/gap calculator —
    the two callers must never drift on what counts as complete CRL
    observation evidence.

    Returns ``(item, None, None)`` on success, or ``(None, error_code,
    failure)`` where ``failure`` is a bounded, non-sensitive dict carrying
    ``predicateType`` / ``error`` and an optional ``evidenceId``.
    """
    if predicate_type not in CRL_OBSERVATION_PREDICATES:
        return None, ERR_INCOMPLETE_CRL_OBSERVATION_EVIDENCE, {
            "predicateType": predicate_type,
            "error": ERR_INCOMPLETE_CRL_OBSERVATION_EVIDENCE,
            "message": "unsupported CRL observation predicate",
        }

    rows = select_crl_observation_member_rows(
        conn,
        artifact_id=artifact_id,
        repository_uri=repository_uri,
        digest_hex=digest_hex,
        predicate_types=frozenset({predicate_type}),
    )
    row = rows[0] if rows else None

    if row is None:
        return None, ERR_INCOMPLETE_CRL_OBSERVATION_EVIDENCE, {
            "predicateType": predicate_type,
            "error": ERR_INCOMPLETE_CRL_OBSERVATION_EVIDENCE,
            "message": (
                f"no CRL observation evidence found for predicate "
                f"{predicate_type}"
            ),
        }

    statement_sha256 = row["statement_sha256"]
    storage_uri = row["statement_storage_uri"]
    obj_digest = ""
    if storage_uri and storage_uri.startswith("objects://sha256/"):
        obj_digest = storage_uri[len("objects://sha256/"):].replace("/", "")

    if not obj_digest:
        return None, ERR_CRL_OBSERVATION_OBJECT_MISSING, {
            "predicateType": predicate_type,
            "error": ERR_CRL_OBSERVATION_OBJECT_MISSING,
            "message": f"statement storage URI is invalid for {predicate_type}",
            "evidenceId": row["id"],
        }

    try:
        statement_bytes = object_store.get(obj_digest)
    except ValueError:
        statement_bytes = None
    if statement_bytes is None:
        return None, ERR_CRL_OBSERVATION_OBJECT_MISSING, {
            "predicateType": predicate_type,
            "error": ERR_CRL_OBSERVATION_OBJECT_MISSING,
            "message": (
                f"statement object not found for {predicate_type}"
            ),
            "evidenceId": row["id"],
        }

    actual_sha256 = hashlib.sha256(statement_bytes).hexdigest()
    if actual_sha256 != obj_digest or actual_sha256 != statement_sha256:
        return None, ERR_CRL_OBSERVATION_DIGEST_MISMATCH, {
            "predicateType": predicate_type,
            "error": ERR_CRL_OBSERVATION_DIGEST_MISMATCH,
            "message": (
                f"statement object digest mismatch for {predicate_type}"
            ),
            "evidenceId": row["id"],
        }

    item = CrlObservationEvidence(
        predicate_type=predicate_type,
        evidence_id=row["id"],
        statement_sha256=statement_sha256,
        statement_storage_uri=storage_uri,
        crl_tool_name=row["crl_tool_name"],
        crl_tool_version=row["crl_tool_version"],
        crl_vuln_db_version=row["crl_vuln_db_version"],
        crl_config_digest=row["crl_config_digest"],
        crl_started_at=row["crl_started_at"],
        crl_finished_at=row["crl_finished_at"],
        observed_at=row["observed_at"],
        last_seen_at=row["last_seen_at"],
    )
    return item, None, None


def select_crl_observation_evidence(
    conn: sqlite3.Connection,
    object_store: ObjectStore,
    *,
    artifact_id: str,
    repository_uri: str,
    digest_hex: str,
) -> tuple[list[CrlObservationEvidence] | None, str | None, list[dict[str, Any]]]:
    """Select the latest CRL observation evidence row per Phase D predicate.

    Order is ``last_seen_at DESC, observed_at DESC, id DESC`` (same
    deterministic ordering as the Slice 6 evidence set selector).  The raw
    observation statement is read from the object store and its content
    SHA-256 is cross-checked against ``statement_sha256`` so the manifest can
    never reference a corrupt or missing object.

    Returns ``(items, None, [])`` on success, or ``(None, error_code,
    failures)`` when at least one required predicate is missing or invalid.
    """
    selected: list[CrlObservationEvidence] = []
    failures: list[dict[str, Any]] = []

    for predicate_type in sorted(CRL_OBSERVATION_PREDICATES):
        item, _err_code, failure = select_crl_observation_evidence_by_predicate(
            conn,
            object_store,
            artifact_id=artifact_id,
            repository_uri=repository_uri,
            digest_hex=digest_hex,
            predicate_type=predicate_type,
        )
        if item is None:
            failures.append(failure)
            continue
        selected.append(item)

    if failures:
        primary = (
            ERR_INCOMPLETE_CRL_OBSERVATION_EVIDENCE
            if any(f["error"] == ERR_INCOMPLETE_CRL_OBSERVATION_EVIDENCE
                   for f in failures)
            else failures[0]["error"]
        )
        return None, primary, failures

    if len(selected) != len(CRL_OBSERVATION_PREDICATES):
        return None, ERR_INCOMPLETE_CRL_OBSERVATION_EVIDENCE, failures

    return selected, None, []


# ---------------------------------------------------------------------------
# Evidence set digest
# ---------------------------------------------------------------------------

def compute_crl_observation_evidence_set_sha256(
    artifact_id: str,
    repository_uri: str,
    digest_hex: str,
    items: list[CrlObservationEvidence],
) -> str:
    """Canonical SHA-256 of the CRL observation evidence set.

    Stable across re-runs for the same selected evidence; used as the
    idempotency key within the evidence set (mirrors Slice 6).
    """
    evidence_list = [
        {
            "predicateType": item.predicate_type,
            "evidenceId": item.evidence_id,
            "producerId": CRL_OBSERVATION_PRODUCER,
            "statementSha256": item.statement_sha256,
        }
        for item in items
    ]
    canonical = {
        "artifactId": artifact_id,
        "repositoryUri": repository_uri,
        "digest": f"sha256:{digest_hex}",
        "evidence": sorted(
            evidence_list,
            key=lambda x: x["predicateType"],
        ),
    }
    raw = json.dumps(
        canonical, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


# ---------------------------------------------------------------------------
# Manifest builder
# ---------------------------------------------------------------------------

def _derive_manifest_observed_at(items: list[CrlObservationEvidence]) -> str:
    """Derive a stable ``observedAt`` from the selected CRL observation evidence.

    Phase E fix (P1): the manifest must be fully deterministic for the same
    evidence set so that ``evidence_manifest_sha256`` / ``request_sha256`` are
    stable across repeated runs and the existing-signature reuse can never
    claim a manifest digest that was never signed.  ``observedAt`` is therefore
    the maximum of the evidence's own audit timestamps
    (``crl_finished_at`` / ``crl_started_at`` / ``observed_at`` /
    ``last_seen_at``) — never the current wall-clock.  All fields are RFC 3339
    UTC strings produced by the platform, so a plain string max is a valid,
    deterministic ordering.
    """
    candidates: list[str] = []
    for item in items:
        for ts in (item.crl_finished_at, item.crl_started_at,
                   item.observed_at, item.last_seen_at):
            if isinstance(ts, str) and ts:
                candidates.append(ts)
    if not candidates:
        return ""
    return max(candidates)


def build_crl_observation_manifest(
    *,
    artifact_id: str,
    repository_uri: str,
    digest_hex: str,
    items: list[CrlObservationEvidence],
    config_digest: str | None,
) -> dict[str, Any]:
    """Build the CRL Observation Evidence Manifest predicate.

    The predicate documents, for each Phase D observation, the statement
    SHA-256, the scanner tool identity/version, the vulnerability DB version,
    the non-secret config digest and the scan time window.  It is the exact
    content that the Signer is asked to attest.

    The predicate is a pure function of the selected evidence, the subject and
    the non-secret config digest — no current clock, no non-determinism — so
    the same evidence set always produces the same manifest and signer request.
    """
    repo_without_scheme = repository_uri
    if repository_uri.startswith("oci://"):
        repo_without_scheme = repository_uri[6:]

    evidence_list: list[dict[str, Any]] = []
    for item in items:
        entry: dict[str, Any] = {
            "predicateType": item.predicate_type,
            "statementSha256": f"sha256:{item.statement_sha256}",
            "producerId": CRL_OBSERVATION_PRODUCER,
        }
        tool: dict[str, Any] = {}
        if item.crl_tool_name:
            tool["name"] = item.crl_tool_name
        if item.crl_tool_version:
            tool["version"] = item.crl_tool_version
        if item.crl_vuln_db_version:
            tool["vulnDbVersion"] = item.crl_vuln_db_version
        if tool:
            entry["tool"] = tool
        if item.crl_config_digest:
            entry["configDigest"] = f"sha256:{item.crl_config_digest}"
        if item.crl_started_at:
            entry["scanStartedAt"] = item.crl_started_at
        if item.crl_finished_at:
            entry["scanFinishedAt"] = item.crl_finished_at
        evidence_list.append(entry)

    manifest: dict[str, Any] = {
        "schemaVersion": "cybersupplychain/crl-observation-manifest/v1",
        "subject": [
            {
                "name": repo_without_scheme,
                "digest": {"sha256": digest_hex},
            }
        ],
        "observedAt": _derive_manifest_observed_at(items),
        "configDigest": f"sha256:{config_digest}" if config_digest else None,
        "evidence": sorted(
            evidence_list,
            key=lambda x: x["predicateType"],
        ),
    }
    return manifest


def _canonical_sha256(value: dict[str, Any]) -> str:
    raw = json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


# ---------------------------------------------------------------------------
# Signer request builder
# ---------------------------------------------------------------------------

def build_crl_observation_signer_request(
    *,
    repository_uri: str,
    digest_hex: str,
    manifest: dict[str, Any],
) -> tuple[dict[str, Any], str, str]:
    """Build the Signer API request for the CRL Observation Evidence Manifest.

    Returns ``(request_body, request_sha256, evidence_manifest_sha256)``.
    The ``evidenceManifestCanonicalSha256`` is the canonical SHA-256 of the
    manifest predicate (matching Slice 6's signer contract).
    """
    repo_without_scheme = repository_uri
    if repository_uri.startswith("oci://"):
        repo_without_scheme = repository_uri[6:]
    image_ref = f"{repo_without_scheme}@sha256:{digest_hex}"

    evidence_manifest_sha256 = _canonical_sha256(manifest)

    request_body: dict[str, Any] = {
        "imageRef": image_ref,
        "evidenceManifestCanonicalSha256": evidence_manifest_sha256,
        "attestations": [
            {
                "name": "crl-observation-manifest",
                "type": CRL_OBSERVATION_MANIFEST_PREDICATE,
                "predicate": manifest,
            }
        ],
    }
    request_sha256 = _canonical_sha256(request_body)
    return request_body, request_sha256, evidence_manifest_sha256
