"""
Phase G5 — server-side Artifact Operation eligibility / Evidence gap calculator.

This module is the single production implementation of the "is this Artifact
allowed to enqueue each of the five evidence-completion Operations, and which
evidence gaps exist" question.  It has **no write side effects**: it takes an
open read-only SQLite connection, the server ``Config`` and a server-derived
Artifact stable ID, and returns a bounded, sanitized eligibility snapshot.

The API handler and the frontend must consume this calculator — the browser
never re-derives eligibility logic and the API never computes it inline.

Inputs are strictly server-owned:

- the Artifact is resolved by its stable ``art-<64hex>`` ID only;
- the Repository URI / digest / Application come from the Artifact row;
- the managed scope is resolved through ``crl.project_scope`` reusing the
  Operation creation / Worker pre-flight semantics;
- trusted-upstream selectors come from the server-fixed ``Config``.

``eligible=true`` is a read-only snapshot, not an authorization promise.  The
Operation creation thread, the Worker pre-flight and the terminal-state
re-check keep re-validating every scope / subject / feature gate independently.
"""

from __future__ import annotations

import re
import sqlite3
from typing import Any

from .artifact_runtime import (
    ERR_INVALID_ARTIFACT_PROJECTION,
    ERR_TARGET_NOT_FOUND as RUNTIME_ERR_TARGET_NOT_FOUND,
    load_validated_artifact,
)
from .object_store import ObjectStore
from .operations.crl_observation_manifest import (
    ERR_CRL_OBSERVATION_DIGEST_MISMATCH,
    ERR_CRL_OBSERVATION_OBJECT_MISSING,
    ERR_INCOMPLETE_CRL_OBSERVATION_EVIDENCE,
    compute_crl_observation_evidence_set_sha256,
    select_crl_observation_evidence_by_predicate,
)
from .project_scope import managed_scope_for_repository

# ---------------------------------------------------------------------------
# Stable identities
# ---------------------------------------------------------------------------

_ARTIFACT_ID_RE = re.compile(r"^art-[0-9a-f]{64}$")

CYCLONEDX_PREDICATE = "https://cyclonedx.org/bom"
VULNERABILITY_PREDICATE = "https://cosign.sigstore.dev/attestation/vuln/v1"

# Fixed G5 Operation set and output order (contract §1 / §4).  The list is
# hard-coded so the API can never be widened by database text or config.
G5_OPERATION_TYPES = (
    "generate-artifact-sbom",
    "scan-artifact-vulnerabilities",
    "attest-crl-observation",
    "verify-artifact",
    "verify-upstream",
)

# ---------------------------------------------------------------------------
# Stable gap statuses / reason codes
# ---------------------------------------------------------------------------

GAP_MISSING = "missing"
GAP_AVAILABLE = "available"
GAP_VERIFIED = "verified"
GAP_REJECTED = "rejected"
GAP_EXECUTION_ERROR = "execution_error"
GAP_NOT_APPLICABLE = "not_applicable"
GAP_INVALID = "invalid"
# An attestation exists but its evidence set / subject no longer matches the
# current observations — re-attestation is recommended, never ``up_to_date``.
GAP_STALE = "stale"

RC_OPERATIONS_DISABLED = "operations_disabled"
RC_OPERATION_TYPE_DISABLED = "operation_type_disabled"
RC_TARGET_NOT_ALLOWED = "target_not_allowed"
RC_MANAGED_PROJECT_APPLICATION_CONFLICT = "managed_project_application_conflict"
RC_INCOMPLETE_CRL_OBSERVATION_EVIDENCE = "incomplete_crl_observation_evidence"
RC_UPSTREAM_NOT_CONFIGURED = "upstream_not_configured"
RC_UPSTREAM_TARGET_NOT_ALLOWED = "upstream_target_not_allowed"
RC_UPSTREAM_NOT_APPLICABLE = "upstream_not_applicable"
RC_OPERATION_ALREADY_ACTIVE = "operation_already_active"
RC_EVIDENCE_MISSING = "evidence_missing"
RC_UP_TO_DATE = "up_to_date"
RC_TOOL_OPERATIONS_DISABLED = "tool_operations_disabled"
RC_SIGNING_DISABLED = "signing_disabled"

# Stable reason a known non-upstream Origin class forbids verify-upstream.
_UPSTREAM_PROTECTED_ORIGIN_REASON = "protected_origin_class"


class ArtifactNotFoundError(ValueError):
    """The Artifact does not exist (404)."""


class InvalidArtifactIdError(ValueError):
    """The Artifact ID is not a canonical stable ID (400)."""


class InvalidArtifactProjectionError(ValueError):
    """The Artifact row is not a valid canonical identity (503)."""


def is_artifact_stable_id(artifact_id: str) -> bool:
    """True when *artifact_id* matches the canonical Artifact stable ID."""
    return isinstance(artifact_id, str) and bool(
        _ARTIFACT_ID_RE.match(artifact_id)
    )


# ---------------------------------------------------------------------------
# Artifact + scope
# ---------------------------------------------------------------------------

def _load_artifact(conn: sqlite3.Connection, artifact_id: str) -> Any:
    """Load the Artifact row by its exact stable ID (never fuzzy).

    The stored identity is validated: canonical Repository URI, digest
    algorithm ``sha256`` and a full 64-lowercase-hex digest.  A missing row is
    ``ArtifactNotFoundError`` (404); a malformed stored identity is
    ``InvalidArtifactProjectionError`` (503) — the API never fabricates a
    ``sha256:<hex>`` target from a broken row.
    """
    try:
        return load_validated_artifact(conn, artifact_id)
    except Exception as exc:
        code = getattr(exc, "code", None)
        if code == RUNTIME_ERR_TARGET_NOT_FOUND:
            raise ArtifactNotFoundError("artifact not found") from None
        if code == ERR_INVALID_ARTIFACT_PROJECTION:
            raise InvalidArtifactProjectionError(
                "artifact identity is not canonical") from None
        raise


def _scope_for_artifact(
    conn: sqlite3.Connection,
    config: Any,
    artifact: Any,
) -> dict[str, Any]:
    """Compute the effective scope for an Artifact.

    Phase G6 convergence: an internal Harbor Artifact must hit the current
    effective managed Project.  A Repository whose Project has a managed row is
    evaluated exclusively against the managed scope — it can never fall back to
    the legacy exact allowlist when disabled / not-visible / Origin mismatched /
    Application conflict.  A Repository without a managed row is ``none`` /
    ``target_not_allowed`` (the legacy exact allowlist no longer authorizes
    any production evidence-completion operation).
    """
    repository_uri = artifact["repository_uri"]

    scope = managed_scope_for_repository(conn, repository_uri)

    if not scope["in_inventory"]:
        return {
            "source": "none",
            "effective": False,
            "reasonCode": RC_TARGET_NOT_ALLOWED,
            "projectId": None,
            "projectName": None,
            "projectPrefix": None,
            "repositoryId": None,
        }

    return {
        "source": "scope_repositories",
        "effective": True,
        "reasonCode": None,
        "projectId": None,
        "projectName": scope.get("project_name"),
        "projectPrefix": None,
        "repositoryId": None,
    }


# ---------------------------------------------------------------------------
# Evidence gaps
# ---------------------------------------------------------------------------

def _select_observations(
    conn: sqlite3.Connection,
    store: ObjectStore,
    artifact: Any,
) -> dict[str, dict[str, Any]]:
    """Select and validate the current SBOM + Vulnerability CRL Observation
    objects exactly once per request.

    Reuses the same per-predicate production selector the attestation
    preflight uses (``select_crl_observation_evidence_by_predicate``), so the
    gap calculator and the Worker can never drift on what counts as complete
    observation evidence.  Each object is read from the local store and its
    content SHA-256 is cross-checked at most once.
    """
    selected: dict[str, dict[str, Any]] = {}
    for predicate_type in (CYCLONEDX_PREDICATE, VULNERABILITY_PREDICATE):
        item, error_code, _failure = (
            select_crl_observation_evidence_by_predicate(
                conn,
                store,
                artifact_id=artifact["id"],
                repository_uri=artifact["repository_uri"],
                digest_hex=artifact["digest_hex"],
                predicate_type=predicate_type,
            )
        )
        selected[predicate_type] = {
            "item": item,
            "error_code": error_code,
        }
    return selected


def _observations_complete(
    selected: dict[str, dict[str, Any]],
) -> tuple[bool, list[dict[str, Any]]]:
    """True only when BOTH Phase D observation objects are complete.

    Merely seeing two database rows is not enough — the subject
    Repository/digest and the content SHA-256 must match.
    """
    failures: list[dict[str, Any]] = []
    for predicate_type in (CYCLONEDX_PREDICATE, VULNERABILITY_PREDICATE):
        entry = selected[predicate_type]
        if entry["item"] is None:
            failures.append({
                "predicateType": predicate_type,
                "status": (
                    GAP_INVALID
                    if entry["error_code"] in (
                        ERR_CRL_OBSERVATION_OBJECT_MISSING,
                        ERR_CRL_OBSERVATION_DIGEST_MISMATCH,
                    )
                    else GAP_MISSING
                ),
            })
    return not failures, failures


def _crl_observation_gap(
    selected: dict[str, dict[str, Any]],
    predicate_type: str,
) -> dict[str, Any]:
    """Gap status for one Phase D CRL Observation predicate from the already
    selected observation set.

    Only evidence matching the Artifact's exact subject Repository / digest
    AND ``producer_id='crl-observation'`` /
    ``discovery_method='crl_observation'`` counts.  A present-but-corrupt row
    is ``invalid`` rather than ``available``.
    """
    entry = selected[predicate_type]
    if entry["item"] is not None:
        return {"status": GAP_AVAILABLE}
    if entry["error_code"] in (
        ERR_CRL_OBSERVATION_OBJECT_MISSING,
        ERR_CRL_OBSERVATION_DIGEST_MISMATCH,
    ):
        return {"status": GAP_INVALID}
    return {"status": GAP_MISSING}


def _attestation_gap(
    conn: sqlite3.Connection,
    artifact: Any,
    selected: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    """Gap status for the CRL Observation Attestation.

    ``available`` is reported ONLY when the latest ``attest-crl-observation``
    signature row binds to the CURRENT evidence set AND its associated
    Operation's own target EXACTLY equals the current Artifact identity: the
    Artifact ID, the exact Repository URI, the complete ``sha256`` digest, the
    Operation type/target (``target_kind == ociArtifact``, ``target_id ==
    artifact.id``, ``target_uri == artifact.repository_uri``, ``target_digest
    == 'sha256:' + digest_hex``), a successful terminal Operation, a confirmed
    signature status and the exact ``evidence_set_sha256`` computed from the
    current SBOM + Vulnerability observations must all match.

    A tampered / damaged Operation target is a broken projection and fails
    closed as ``invalid`` (never ``available``, never confused with a
    legitimate historical set).  A signature whose subject / evidence set is a
    legitimate historical value that no longer matches the current set is
    ``stale`` (the ``attest-crl-observation`` operation becomes eligible and
    recommended — never ``up_to_date``).  ``sign-evidence`` (trusted-build) and
    Harbor Accessories never count.
    """
    observations_complete, observation_failures = _observations_complete(
        selected)
    if not observations_complete:
        return {
            "status": GAP_INVALID,
            "observationsComplete": False,
            "observationFailures": observation_failures,
        }

    observation_items = [
        selected[predicate_type]["item"]
        for predicate_type in (CYCLONEDX_PREDICATE, VULNERABILITY_PREDICATE)
    ]
    current_set_sha256 = compute_crl_observation_evidence_set_sha256(
        artifact["id"], artifact["repository_uri"], artifact["digest_hex"],
        observation_items,
    )

    row = conn.execute(
        """
        SELECT osr.status AS signature_status, osr.signed_at,
               osr.repository_uri, osr.digest_hex,
               osr.evidence_set_sha256, osr.evidence_manifest_sha256,
               osr.verifier_record_id, osr.error_code,
               o.id AS operation_id, o.status AS operation_status,
               o.operation_type AS operation_type,
               o.target_kind AS target_kind,
               o.target_id AS target_id,
               o.target_uri AS target_uri,
               o.target_digest AS target_digest
        FROM operation_signature_records osr
        JOIN operations o ON o.id = osr.operation_id
        WHERE osr.artifact_id = ?
          AND o.operation_type = 'attest-crl-observation'
        ORDER BY osr.updated_at DESC, osr.id DESC
        LIMIT 1
        """,
        (artifact["id"],),
    ).fetchone()

    base: dict[str, Any] = {
        "observationsComplete": True,
        "currentEvidenceSetSha256": current_set_sha256,
        "latestOperationId": row["operation_id"] if row else None,
        "latestStatus": row["signature_status"] if row else None,
        "signedAt": row["signed_at"] if row else None,
        "evidenceManifestSha256": row["evidence_manifest_sha256"] if row else None,
        "storedEvidenceSetSha256": row["evidence_set_sha256"] if row else None,
    }
    if row is None:
        return {**base, "status": GAP_MISSING}

    # Operation target binding (G5-R1-R2): the attestation is only as healthy
    # as the Operation it was produced by.  The associated Operation's own
    # target must EXACTLY equal the current Artifact identity — target_kind,
    # target_id, target_uri and target_digest — before this can ever be
    # ``available``.  A tampered/damaged Operation target is a broken
    # projection and fails closed as ``invalid`` (never a healthy ``available``
    # and never confused with a legitimate historical set).
    operation_target_ok = (
        row["target_kind"] == "ociArtifact"
        and row["target_id"] == artifact["id"]
        and row["target_uri"] == artifact["repository_uri"]
        and row["target_digest"] == f"sha256:{artifact['digest_hex']}"
    )
    if not operation_target_ok:
        return {**base, "status": GAP_INVALID}

    # Subject + evidence-set freshness: a signature for a different Repository
    # / digest / observation set is a legitimate historical value and is
    # ``stale``, never ``available``.
    if (row["repository_uri"] != artifact["repository_uri"]
            or row["digest_hex"] != artifact["digest_hex"]
            or row["evidence_set_sha256"] != current_set_sha256):
        return {**base, "status": GAP_STALE}

    signature_status = row["signature_status"]
    operation_status = row["operation_status"]
    if operation_status == "succeeded" and signature_status in (
            "verified_after_sign", "already_signed"):
        return {**base, "status": GAP_AVAILABLE}
    if operation_status != "succeeded":
        if signature_status in ("rejected", "verification_failed_after_sign"):
            return {**base, "status": GAP_REJECTED}
        if signature_status == "execution_error":
            return {**base, "status": GAP_EXECUTION_ERROR}
        # signing_requested / signed — the attestation is not yet confirmed.
        return {**base, "status": GAP_MISSING}
    # The Operation claims success but the signature is not confirmed — a
    # broken stored projection; fail closed, never a healthy available.
    return {**base, "status": GAP_INVALID}


def _verification_gap(conn: sqlite3.Connection, artifact_id: str) -> dict[str, Any]:
    """Gap status from the latest verification record.

    The latest row must be determined on a single line
    (``verified_at DESC, id DESC``) — never by stitching separate
    ``MAX(status)`` / ``MAX(time)`` values.
    """
    row = conn.execute(
        """
        SELECT status FROM verification_records
        WHERE artifact_id = ? AND verification_kind = 'fixed-policy'
        ORDER BY verified_at DESC, id DESC
        LIMIT 1
        """,
        (artifact_id,),
    ).fetchone()
    if row is None:
        return {"status": GAP_MISSING}
    status = row["status"]
    if status == "verified":
        return {"status": GAP_VERIFIED}
    if status == "rejected":
        return {"status": GAP_REJECTED}
    if status == "execution_error":
        return {"status": GAP_EXECUTION_ERROR}
    return {"status": GAP_MISSING}


def _upstream_origin_gap(
    conn: sqlite3.Connection,
    config: Any,
    artifact: Any,
) -> dict[str, Any]:
    """Gap status for the upstream Origin verification.

    Uses only the structured ``artifact_origins`` row (origin class + origin
    verification status) and the server-fixed trusted-upstream selector set —
    Tags, names or Repository prefixes are never used to infer an upstream
    source.

    Semantics (G5-R5):
    - no selector / no configured upstream → ``not_applicable`` with the
      stable ``upstream_not_configured`` reason (the dimension is genuinely
      not fillable, never a pending ``missing`` gap and never a crash on a
      facade that carries no trusted-upstream surface);
    - no origin row or ``unknown-local`` → ``missing`` (pending verification);
    - ``upstream-mirrored`` → mapped from its verification status;
    - a known protected non-upstream class (``platform-built``,
      ``external-imported``, ``manual-imported``) → ``not_applicable`` with a
      stable reason so verify-upstream is neither recommended nor eligible.
    """
    selectors = _trusted_upstream_options(config, artifact["repository_uri"])
    origin_row = conn.execute(
        "SELECT origin_class, origin_verification_status "
        "FROM artifact_origins WHERE artifact_id = ?",
        (artifact["id"],),
    ).fetchone()

    if not selectors:
        return {
            "status": GAP_NOT_APPLICABLE,
            "originClass": None,
            "reason": RC_UPSTREAM_NOT_CONFIGURED,
        }

    base: dict[str, Any] = {"originClass": None}
    if origin_row is None:
        return {**base, "status": GAP_MISSING}

    origin_class = origin_row["origin_class"]
    base["originClass"] = origin_class

    if origin_class == "upstream-mirrored":
        status = origin_row["origin_verification_status"]
        if status == "verified":
            return {**base, "status": GAP_VERIFIED}
        if status == "rejected":
            return {**base, "status": GAP_REJECTED}
        if status == "execution_error":
            return {**base, "status": GAP_EXECUTION_ERROR}
        return {**base, "status": GAP_MISSING}

    if origin_class == "unknown-local":
        # No explicit Origin yet — verification is pending per Phase B.
        return {**base, "status": GAP_MISSING}

    # A protected, definitively non-upstream Origin class — verify-upstream
    # must not run and must not be recommended.
    return {
        **base,
        "status": GAP_NOT_APPLICABLE,
        "reason": _UPSTREAM_PROTECTED_ORIGIN_REASON,
    }


def _vendor_origin_gap(
    conn: sqlite3.Connection,
    config: Any,
    artifact: Any,
) -> dict[str, Any]:
    """Gap status for the trusted-vendor Origin verification.

    Uses only the structured ``artifact_origins`` row (origin class + origin
    verification status) and the ``vendor_signature_verifications`` audit
    rows — never tags, names or Repository prefixes.

    Semantics (External-Origin Phase 5/6, read-only display):
    - no configured ``trusted_vendors`` → ``not_applicable`` (feature off);
    - ``vendor-signed`` origin → mapped from its verification status
      (verified / rejected / execution_error);
    - any currently-active vendor verification attempt that is NOT verified
      (e.g. rejected or execution_error on the VSV rows) is surfaced so the
      operator sees the fail-closed decision, even when the current origin
      class is not vendor-signed;
    - otherwise ``missing`` (no vendor trust projection yet).
    """
    if not config.trusted_vendors:
        return {"status": GAP_NOT_APPLICABLE, "originClass": None}

    origin_row = conn.execute(
        "SELECT origin_class, origin_verification_status "
        "FROM artifact_origins WHERE artifact_id = ?",
        (artifact["id"],),
    ).fetchone()
    base: dict[str, Any] = {"originClass": None}

    if origin_row is not None and origin_row["origin_class"] == "vendor-signed":
        base["originClass"] = "vendor-signed"
        status = origin_row["origin_verification_status"]
        if status == "verified":
            return {**base, "status": GAP_VERIFIED}
        if status == "rejected":
            return {**base, "status": GAP_REJECTED}
        if status == "execution_error":
            return {**base, "status": GAP_EXECUTION_ERROR}
        return {**base, "status": GAP_MISSING}

    # No vendor-signed current origin: surface any active vendor verification
    # attempt that failed closed, so an execution_error / rejected scan is not
    # hidden behind a plain "missing".
    active_vsv = conn.execute(
        "SELECT status FROM vendor_signature_verifications "
        "WHERE artifact_id = ? AND active = 1 "
        "ORDER BY last_attempted_at DESC, id DESC LIMIT 1",
        (artifact["id"],),
    ).fetchone()
    if active_vsv is not None:
        vsv_status = active_vsv["status"]
        if vsv_status == "execution_error":
            return {**base, "status": GAP_EXECUTION_ERROR}
        if vsv_status == "rejected":
            return {**base, "status": GAP_REJECTED}

    return {**base, "status": GAP_MISSING}



def _trusted_upstream_options(
    config: Any,
    repository_uri: str,
) -> list[dict[str, Any]]:
    """Return the bounded, stably-sorted upstream selector options that
    explicitly allow *repository_uri* (design §7.1).

    Only stable, non-sensitive fields are exposed: the stable ``id``, the
    derived ``repositoryMode`` (``fixed`` / ``user-declared``) and, for fixed
    entries only, the non-secret configured ``fixedRepositoryPath``.  Registry
    authorities, schemes, URLs, token realms, auth config and credentials are
    never returned.  The options are shaped from
    ``Config.trusted_upstream_options_for_repository`` which gates
    user-declared entries behind the Phase 2 feature flag.
    """
    entries = config.trusted_upstream_options_for_repository(repository_uri)
    options: list[dict[str, Any]] = []
    for entry in entries:
        option: dict[str, Any] = {
            "id": entry["id"],
            "repositoryMode": entry.get("mode") or "fixed",
        }
        if entry.get("mode") == "fixed":
            option["fixedRepositoryPath"] = entry["repository"]
        options.append(option)
    options.sort(key=lambda o: o["id"])
    return options


# ---------------------------------------------------------------------------
# Active Operation
# ---------------------------------------------------------------------------

def _active_operation(
    conn: sqlite3.Connection,
    artifact_id: str,
    operation_type: str,
) -> dict[str, Any] | None:
    """Latest queued/running Operation for the same Artifact + type.

    The ordering is resolved on one row (``created_at DESC, id DESC``) so two
    Operations created in the same millisecond never yield a non-deterministic
    pick.  Operations for a different Artifact or type are never mixed in.
    """
    row = conn.execute(
        """
        SELECT id, operation_type, status, created_at, updated_at
        FROM operations
        WHERE operation_type = ?
          AND target_id = ?
          AND status IN ('queued', 'running')
        ORDER BY created_at DESC, id DESC
        LIMIT 1
        """,
        (operation_type, artifact_id),
    ).fetchone()
    if row is None:
        return None
    return {
        "id": row["id"],
        "operationType": row["operation_type"],
        "status": row["status"],
        "createdAt": row["created_at"],
        "updatedAt": row["updated_at"],
        "links": {"self": f"/api/v1/operations/{row['id']}"},
    }


# ---------------------------------------------------------------------------
# Operation eligibility
# ---------------------------------------------------------------------------

def _eligibility(
    *,
    gate_fail: str | None,
    recommended: bool,
    active: dict[str, Any] | None,
) -> tuple[bool, bool, str]:
    """Resolve (eligible, recommended, reasonCode) from the computed parts.

    ``gate_fail`` is a stable reason code when any hard precondition is not
    met (operations disabled, type disabled, tool/signing gate, scope revoked,
    incomplete observations, upstream not configured, ...).  An already active
    Operation always wins so the UI cannot double-enqueue.
    """
    if active is not None:
        return False, False, RC_OPERATION_ALREADY_ACTIVE
    if gate_fail is not None:
        return False, False, gate_fail
    if recommended:
        return True, True, RC_EVIDENCE_MISSING
    return True, False, RC_UP_TO_DATE


def _scope_gate_fail(scope: dict[str, Any]) -> str | None:
    """Stable reason code when the scope is not effective, else None."""
    if scope["effective"]:
        return None
    return scope["reasonCode"] or RC_TARGET_NOT_ALLOWED


def _generate_artifact_sbom(
    conn: sqlite3.Connection,
    config: Any,
    scope: dict[str, Any],
    gaps: dict[str, Any],
    artifact_id: str,
) -> dict[str, Any]:
    active = _active_operation(conn, artifact_id, "generate-artifact-sbom")
    gate_fail = None
    if not config.ops_enabled:
        gate_fail = RC_OPERATIONS_DISABLED
    elif "generate-artifact-sbom" not in config.ops_allowed_operation_types:
        gate_fail = RC_OPERATION_TYPE_DISABLED
    elif not config.ops_allow_tool_operations:
        gate_fail = RC_TOOL_OPERATIONS_DISABLED
    else:
        gate_fail = _scope_gate_fail(scope)
    gap_status = gaps["crlSbomObservation"]["status"]
    recommended = gap_status in (GAP_MISSING, GAP_INVALID)
    eligible, is_recommended, reason = _eligibility(
        gate_fail=gate_fail, recommended=recommended, active=active)
    return {
        "operationType": "generate-artifact-sbom",
        "eligible": eligible,
        "recommended": is_recommended,
        "reasonCode": reason,
        "activeOperation": active,
    }


def _scan_artifact_vulnerabilities(
    conn: sqlite3.Connection,
    config: Any,
    scope: dict[str, Any],
    gaps: dict[str, Any],
    artifact_id: str,
) -> dict[str, Any]:
    active = _active_operation(
        conn, artifact_id, "scan-artifact-vulnerabilities")
    gate_fail = None
    if not config.ops_enabled:
        gate_fail = RC_OPERATIONS_DISABLED
    elif "scan-artifact-vulnerabilities" not in config.ops_allowed_operation_types:
        gate_fail = RC_OPERATION_TYPE_DISABLED
    elif not config.ops_allow_tool_operations:
        gate_fail = RC_TOOL_OPERATIONS_DISABLED
    else:
        gate_fail = _scope_gate_fail(scope)
    gap_status = gaps["crlVulnerabilityObservation"]["status"]
    recommended = gap_status in (GAP_MISSING, GAP_INVALID)
    eligible, is_recommended, reason = _eligibility(
        gate_fail=gate_fail, recommended=recommended, active=active)
    return {
        "operationType": "scan-artifact-vulnerabilities",
        "eligible": eligible,
        "recommended": is_recommended,
        "reasonCode": reason,
        "activeOperation": active,
    }


def _attest_crl_observation(
    conn: sqlite3.Connection,
    config: Any,
    scope: dict[str, Any],
    gaps: dict[str, Any],
    artifact_id: str,
) -> dict[str, Any]:
    active = _active_operation(conn, artifact_id, "attest-crl-observation")
    gate_fail = None
    if not config.ops_enabled:
        gate_fail = RC_OPERATIONS_DISABLED
    elif "attest-crl-observation" not in config.ops_allowed_operation_types:
        gate_fail = RC_OPERATION_TYPE_DISABLED
    elif not config.ops_signing_enabled:
        gate_fail = RC_SIGNING_DISABLED
    else:
        gate_fail = _scope_gate_fail(scope)
    if gate_fail is None and not gaps["crlObservationAttestation"].get(
            "observationsComplete", False):
        gate_fail = RC_INCOMPLETE_CRL_OBSERVATION_EVIDENCE
    gap_status = gaps["crlObservationAttestation"]["status"]
    recommended = gap_status in (GAP_MISSING, GAP_INVALID, GAP_REJECTED,
                                 GAP_EXECUTION_ERROR, GAP_STALE)
    eligible, is_recommended, reason = _eligibility(
        gate_fail=gate_fail, recommended=recommended, active=active)
    return {
        "operationType": "attest-crl-observation",
        "eligible": eligible,
        "recommended": is_recommended,
        "reasonCode": reason,
        "activeOperation": active,
    }


def _verify_artifact(
    conn: sqlite3.Connection,
    config: Any,
    scope: dict[str, Any],
    gaps: dict[str, Any],
    artifact_id: str,
) -> dict[str, Any]:
    active = _active_operation(conn, artifact_id, "verify-artifact")
    gate_fail = None
    if not config.ops_enabled:
        gate_fail = RC_OPERATIONS_DISABLED
    elif "verify-artifact" not in config.ops_allowed_operation_types:
        gate_fail = RC_OPERATION_TYPE_DISABLED
    else:
        gate_fail = _scope_gate_fail(scope)
    gap_status = gaps["artifactVerification"]["status"]
    recommended = gap_status in (GAP_MISSING, GAP_REJECTED, GAP_EXECUTION_ERROR)
    eligible, is_recommended, reason = _eligibility(
        gate_fail=gate_fail, recommended=recommended, active=active)
    return {
        "operationType": "verify-artifact",
        "eligible": eligible,
        "recommended": is_recommended,
        "reasonCode": reason,
        "activeOperation": active,
    }


def _verify_upstream(
    conn: sqlite3.Connection,
    config: Any,
    scope: dict[str, Any],
    gaps: dict[str, Any],
    artifact_id: str,
    repository_uri: str,
) -> dict[str, Any]:
    active = _active_operation(conn, artifact_id, "verify-upstream")
    options = _trusted_upstream_options(config, repository_uri)
    gate_fail = None
    if not config.ops_enabled:
        gate_fail = RC_OPERATIONS_DISABLED
    elif "verify-upstream" not in config.ops_allowed_operation_types:
        gate_fail = RC_OPERATION_TYPE_DISABLED
    else:
        gate_fail = _scope_gate_fail(scope)
    if gate_fail is None:
        if not config.trusted_upstreams:
            gate_fail = RC_UPSTREAM_NOT_CONFIGURED
        elif not options:
            gate_fail = RC_UPSTREAM_TARGET_NOT_ALLOWED
        elif gaps["upstreamOriginVerification"].get("reason") == (
                _UPSTREAM_PROTECTED_ORIGIN_REASON):
            # A known protected non-upstream Origin class forbids running
            # verify-upstream (G5-R5).
            gate_fail = RC_UPSTREAM_NOT_APPLICABLE
    gap_status = gaps["upstreamOriginVerification"]["status"]
    recommended = gap_status in (GAP_MISSING, GAP_REJECTED, GAP_EXECUTION_ERROR)
    eligible, is_recommended, reason = _eligibility(
        gate_fail=gate_fail, recommended=recommended, active=active)
    result: dict[str, Any] = {
        "operationType": "verify-upstream",
        "eligible": eligible,
        "recommended": is_recommended,
        "reasonCode": reason,
        "activeOperation": active,
    }
    if options:
        result["upstreamOptions"] = options

    # Deterministic, zero-authorization default-path suggestion derived only
    # from the Artifact's own local OCI registry origin (design §6/U1).  The
    # resolver returns None when no local OCI adapter authority matches (or the
    # match is ambiguous), in which case the inference is unavailable and the
    # inferrer is never called with a None origin.  It is an unauthorised UI
    # hint — never a verification, never an Origin write, and the server still
    # re-validates whatever the client eventually submits.
    from .shared import infer_upstream_repository_default
    origin = config.local_registry_origin_for_repository(repository_uri)
    if origin is None:
        inference = {
            "method": "strip-harbor-project",
            "status": "unavailable",
            "reasonCode": "repository_inference_unavailable",
            "defaultRepositoryPath": None,
        }
    else:
        inference = infer_upstream_repository_default(repository_uri, origin)
    repository_inference: dict[str, Any] = {
        "method": inference["method"],
        "status": inference["status"],
    }
    if inference.get("reasonCode"):
        repository_inference["reasonCode"] = inference["reasonCode"]
    result["defaultRepositoryPath"] = inference.get("defaultRepositoryPath")
    result["repositoryInference"] = repository_inference
    return result


# ---------------------------------------------------------------------------
# Public calculator
# ---------------------------------------------------------------------------

def compute_artifact_eligibility(
    conn: sqlite3.Connection,
    config: Any,
    objects_dir: str,
    artifact_id: str,
) -> dict[str, Any]:
    """Compute the bounded G5 eligibility snapshot for one Artifact.

    Raises ``InvalidArtifactIdError`` for a non-canonical ID,
    ``ArtifactNotFoundError`` when the Artifact does not exist.  Any other
    exception bubbles to the caller, which maps database / storage failures to
    503 — the snapshot is never faked as ``missing`` or ``eligible``.

    The calculator is read-only: no rows are written, no Operation is created,
    and no Harbor / Signer / Verifier / tool / network call is made.
    """
    if not is_artifact_stable_id(artifact_id):
        raise InvalidArtifactIdError("artifact ID is not a canonical stable ID")

    artifact = _load_artifact(conn, artifact_id)
    scope = _scope_for_artifact(conn, config, artifact)

    store = ObjectStore(objects_dir)
    # Select and validate the current SBOM + Vulnerability observation objects
    # exactly once per request (G5-R1).
    observation_selected = _select_observations(conn, store, artifact)
    gaps: dict[str, Any] = {
        "crlSbomObservation": _crl_observation_gap(
            observation_selected, CYCLONEDX_PREDICATE),
        "crlVulnerabilityObservation": _crl_observation_gap(
            observation_selected, VULNERABILITY_PREDICATE),
        "crlObservationAttestation": _attestation_gap(
            conn, artifact, observation_selected),
        "artifactVerification": _verification_gap(conn, artifact["id"]),
        "upstreamOriginVerification": _upstream_origin_gap(
            conn, config, artifact),
        "vendorOriginVerification": _vendor_origin_gap(
            conn, config, artifact),
    }

    operations = [
        _generate_artifact_sbom(conn, config, scope, gaps, artifact["id"]),
        _scan_artifact_vulnerabilities(conn, config, scope, gaps, artifact["id"]),
        _attest_crl_observation(conn, config, scope, gaps, artifact["id"]),
        _verify_artifact(conn, config, scope, gaps, artifact["id"]),
        _verify_upstream(
            conn, config, scope, gaps, artifact["id"],
            artifact["repository_uri"],
        ),
    ]

    return {
        "artifact": {
            "id": artifact["id"],
            "repositoryUri": artifact["repository_uri"],
            "digest": f"sha256:{artifact['digest_hex']}",
        },
        "scope": scope,
        "gaps": gaps,
        "operations": operations,
    }
