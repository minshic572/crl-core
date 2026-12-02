"""
Artifact Evidence Batch Completion — unique batch Planner (Phase A).

This module is the single production implementation of "given a mode and a
1–200 list of stable Artifact IDs, what would a batch do" for BOTH the
read-only Preview API and the batch create path.  It is strictly zero-write and
zero-network: it takes an open read-only SQLite connection, the server
``Config`` and the content-addressed ``objects_dir``, and returns a bounded
plan object plus a canonical ``planDigest``.

It reuses, never re-implements:

- ``crl.operation_eligibility.compute_artifact_eligibility`` for the gap
  computation (SBOM / vulnerability / attestation / verification);
- ``crl.project_scope`` managed-scope resolution;
- ``crl.registry_presence`` registry presence classification;
- ``crl.artifact_runtime`` canonical Artifact identity validation.

Security contract (docs/ARTIFACT-EVIDENCE-BATCH-COMPLETION-DESIGN.md §2, §3,
§4, §7.1):

- only stable ``art-<64hex>`` IDs are accepted (1–200, no duplicates);
- only two modes exist: ``fill-gaps`` and ``refresh-crl-evidence``;
- only managed + present Artifacts are processed; ``absent`` is skipped,
  ``unknown`` blocks;
- no Provenance / Vendor Signature generation, no automatic verify-upstream,
  no Origin / Policy / Promotion mutation;
- ``planDigest`` covers mode + stably-sorted fixed identity + presence/scope +
  Step action/status/reason/dependencies — never timestamps, display names,
  tags, tokens or random values;
- any systematic DB / object-store error raises :class:`PlannerError` mapped
  to 503 by the API — a broken projection is never faked as missing/eligible.
"""

from __future__ import annotations

import hashlib
import re
import sqlite3
from typing import Any

from .artifact_runtime import (
    ERR_INVALID_ARTIFACT_PROJECTION,
    ERR_TARGET_NOT_FOUND,
    load_validated_artifact,
)
from .operation_eligibility import (
    GAP_AVAILABLE,
    GAP_EXECUTION_ERROR,
    GAP_INVALID,
    GAP_MISSING,
    GAP_REJECTED,
    GAP_STALE,
    GAP_VERIFIED,
    ArtifactNotFoundError,
    compute_artifact_eligibility,
)
from .registry_presence import repository_last_sync_start, registry_presence

# ---------------------------------------------------------------------------
# Stable batch modes / schema
# ---------------------------------------------------------------------------

BATCH_MODE_FILL_GAPS = "fill-gaps"
BATCH_MODE_REFRESH = "refresh-crl-evidence"
BATCH_MODES = frozenset({BATCH_MODE_FILL_GAPS, BATCH_MODE_REFRESH})

PLAN_SCHEMA_VERSION = "crl.artifact-evidence-batch-plan/v1"

MAX_SELECTED = 200
_MIN_SELECTED = 1

# The four fixed child Operation types (order matters — this is also the
# planner's stable step output order).
BATCH_CHILD_OPERATION_TYPES = (
    "generate-artifact-sbom",
    "scan-artifact-vulnerabilities",
    "attest-crl-observation",
    "verify-artifact",
)

# Stable reason codes (design §12).
RC_BATCHES_DISABLED = "artifact_evidence_batches_disabled"
RC_BATCH_SELECTION_EMPTY = "batch_selection_empty"
RC_BATCH_SELECTION_TOO_LARGE = "batch_selection_too_large"
RC_BATCH_DUPLICATE_ARTIFACT_ID = "batch_duplicate_artifact_id"
RC_BATCH_PLAN_CHANGED = "batch_plan_changed"
RC_BATCH_ALREADY_ACTIVE = "batch_already_active"
RC_BATCH_NOT_FOUND = "batch_not_found"
RC_BATCH_NOT_CANCELLABLE = "batch_not_cancellable"
RC_BATCH_MATERIALIZATION_DRIFT = "batch_materialization_drift"
RC_ARTIFACT_NOT_PRESENT = "artifact_not_present"
RC_REGISTRY_PRESENCE_UNKNOWN = "registry_presence_unknown"
RC_ARTIFACT_IDENTITY_CHANGED = "artifact_identity_changed"
RC_MANAGED_PROJECT_APPLICATION_CONFLICT = "managed_project_application_conflict"
RC_TARGET_NOT_ALLOWED = "target_not_allowed"
RC_REPOSITORY_INACTIVE = "repository_inactive"
RC_OPERATION_ALREADY_ACTIVE = "operation_already_active"
RC_ALREADY_SATISFIED = "already_satisfied"
RC_DEPENDENCY_FAILED = "dependency_failed"
RC_SCAN_PLATFORM_AMBIGUOUS = "scan_platform_ambiguous"
RC_TOOL_OPERATIONS_DISABLED = "tool_operations_disabled"
RC_SIGNING_DISABLED = "signing_disabled"
RC_PROVENANCE_NOT_GENERATED_BY_CRL = "provenance_not_generated_by_crl"
RC_VENDOR_SIGNATURE_NOT_GENERATED_BY_CRL = "vendor_signature_not_generated_by_crl"
RC_OPERATION_TYPE_DISABLED = "operation_type_disabled"
RC_COORDINATOR_ERROR = "batch_coordinator_error"

# Step planned statuses used by the planner.
STEP_PLANNED = "planned"
STEP_ALREADY_SATISFIED = "already_satisfied"
STEP_BLOCKED = "blocked"
STEP_SKIPPED = "skipped"
STEP_NOT_FILLABLE = "not_fillable"

ITEM_PLANNED = "planned"
ITEM_SKIPPED = "skipped"
ITEM_BLOCKED = "blocked"
ITEM_NOT_FILLABLE = "not_fillable"

_ARTIFACT_ID_RE = re.compile(r"^art-[0-9a-f]{64}$")
_SHA256_PREFIX_RE = re.compile(r"^sha256:[0-9a-f]{64}$")

# SLSA Provenance predicate used to detect whether a build provenance exists.
SLSA_PREDICATE = "https://slsa.dev/provenance/v1"


class PlannerError(Exception):
    """A systematic failure (DB / object store) — mapped to 503, never faked
    as missing/eligible."""


class InvalidBatchRequestError(ValueError):
    """The request is not a valid batch request (400 / 409 family)."""


def is_artifact_stable_id(artifact_id: str) -> bool:
    return isinstance(artifact_id, str) and bool(_ARTIFACT_ID_RE.match(artifact_id))


def _require_mode(mode: Any) -> str:
    if not isinstance(mode, str) or mode not in BATCH_MODES:
        raise InvalidBatchRequestError(f"{RC_BATCH_SELECTION_EMPTY}: invalid mode")
    return mode


def validate_batch_request(
    mode: Any, artifact_ids: Any,
) -> list[str]:
    """Strictly validate a (mode, artifactIds) batch request.

    Returns the sorted, deduplicated-identical ID list (input order is not
    preserved; the plan is stably sorted by artifact ID).  Raises
    ``InvalidBatchRequestError`` with a stable code.
    """
    _require_mode(mode)
    if not isinstance(artifact_ids, list):
        raise InvalidBatchRequestError(
            f"{RC_BATCH_SELECTION_EMPTY}: artifactIds must be an array"
        )
    if len(artifact_ids) < _MIN_SELECTED:
        raise InvalidBatchRequestError(
            f"{RC_BATCH_SELECTION_EMPTY}: no artifacts selected"
        )
    if len(artifact_ids) > MAX_SELECTED:
        raise InvalidBatchRequestError(
            f"{RC_BATCH_SELECTION_TOO_LARGE}: more than {MAX_SELECTED} artifacts"
        )
    seen: set[str] = set()
    normalized: list[str] = []
    for value in artifact_ids:
        if not isinstance(value, str) or not is_artifact_stable_id(value):
            raise InvalidBatchRequestError(
                f"{RC_BATCH_DUPLICATE_ARTIFACT_ID}: artifactIds must be "
                "canonical stable ids"
            )
        if value in seen:
            raise InvalidBatchRequestError(
                f"{RC_BATCH_DUPLICATE_ARTIFACT_ID}: duplicate artifact id"
            )
        seen.add(value)
        normalized.append(value)
    return sorted(normalized)


# ---------------------------------------------------------------------------
# Per-artifact plan
# ---------------------------------------------------------------------------

def _load_artifact(conn: sqlite3.Connection, artifact_id: str) -> Any:
    try:
        return load_validated_artifact(conn, artifact_id)
    except Exception as exc:
        code = getattr(exc, "code", None)
        if code == ERR_TARGET_NOT_FOUND:
            raise PlannerError("artifact not found") from None
        if code == ERR_INVALID_ARTIFACT_PROJECTION:
            raise PlannerError("artifact identity is not canonical") from None
        raise


def _artifact_presence(
    conn: sqlite3.Connection, artifact: Any,
) -> str:
    try:
        repo_uri = artifact["repository_uri"]
    except (KeyError, TypeError, IndexError):
        raise PlannerError("artifact projection is invalid") from None
    baseline = repository_last_sync_start(conn, [repo_uri])
    try:
        last_seen = artifact["last_seen_at"]
    except (KeyError, TypeError, IndexError):
        last_seen = None
    return registry_presence(last_seen, baseline.get(repo_uri))


def _artifact_provenance_present(
    conn: sqlite3.Connection, artifact: Any,
) -> bool:
    row = conn.execute(
        "SELECT 1 FROM evidence_records "
        "WHERE artifact_id = ? AND predicate_type = ? LIMIT 1",
        (artifact["id"], SLSA_PREDICATE),
    ).fetchone()
    return row is not None


def _artifact_vendor_signature_present(
    conn: sqlite3.Connection, artifact: Any,
) -> bool:
    row = conn.execute(
        "SELECT 1 FROM artifact_origins "
        "WHERE artifact_id = ? AND origin_class = 'vendor-signed' "
        "  AND origin_verification_status = 'verified' LIMIT 1",
        (artifact["id"],),
    ).fetchone()
    if row is not None:
        return True
    row = conn.execute(
        "SELECT 1 FROM vendor_signature_verifications "
        "WHERE artifact_id = ? AND status = 'verified' AND active = 1 LIMIT 1",
        (artifact["id"],),
    ).fetchone()
    return row is not None


def _gate_reason(
    config: Any, operation_type: str,
) -> str | None:
    """Stable reason code when a child Operation type is gated off, else None."""
    if not config.ops_enabled:
        return RC_BATCHES_DISABLED
    if operation_type not in config.ops_allowed_operation_types:
        return RC_OPERATION_TYPE_DISABLED
    if operation_type in (
        "generate-artifact-sbom", "scan-artifact-vulnerabilities",
    ):
        if not config.ops_allow_tool_operations:
            return RC_TOOL_OPERATIONS_DISABLED
    elif operation_type == "attest-crl-observation":
        if not config.ops_signing_enabled:
            return RC_SIGNING_DISABLED
    return None


def _scope_status(
    conn: sqlite3.Connection, config: Any, artifact: Any,
) -> dict[str, Any]:
    from .project_scope import managed_scope_for_repository

    repository_uri = artifact["repository_uri"]
    scope = managed_scope_for_repository(conn, repository_uri)
    if not scope["in_inventory"]:
        return {
            "source": "none",
            "effective": False,
            "reasonCode": "target_not_allowed",
            "projectId": None,
            "projectName": None,
            "projectPrefix": None,
        }
    status = conn.execute(
        "SELECT status FROM scope_repositories WHERE repository_uri = ?",
        (repository_uri,),
    ).fetchone()
    if status is not None and status["status"] == "inactive":
        return {
            "source": "scope_repositories",
            "effective": False,
            "reasonCode": RC_REPOSITORY_INACTIVE,
            "projectId": None,
            "projectName": scope.get("project_name"),
            "projectPrefix": None,
        }
    return {
        "source": "scope_repositories",
        "effective": True,
        "reasonCode": None,
        "projectId": None,
        "projectName": scope.get("project_name"),
        "projectPrefix": None,
    }


def _fill_gaps_steps(
    conn: sqlite3.Connection,
    config: Any,
    artifact: Any,
    eligibility: dict[str, Any],
) -> list[dict[str, Any]]:
    """Build the per-item Step plan for ``fill-gaps``.

    Only CRL-fillable gaps become planned Steps; each planned Step's
    operation type is then gate-checked (a fill-gaps batch may be partially
    executed per Step).  When this batch regenerates an SBOM or vulnerability
    observation, a new Attestation is ALWAYS planned (the old Attestation is
    stale by definition), even when one is currently available.
    """
    gaps = eligibility["gaps"]
    steps: list[dict[str, Any]] = []
    depends_on: dict[str, list[str]] = {
        "generate-artifact-sbom": [],
        "scan-artifact-vulnerabilities": [],
        "attest-crl-observation": [],
        "verify-artifact": [],
    }

    sbom_planned = False
    vuln_planned = False
    attest_planned = False
    verify_planned = False

    # 1. SBOM observation.
    if gaps["crlSbomObservation"]["status"] in (GAP_MISSING, GAP_INVALID):
        steps.append(_fill_step(
            config, "generate-artifact-sbom", None))
        sbom_planned = True

    # 2. Vulnerability observation.
    if gaps["crlVulnerabilityObservation"]["status"] in (GAP_MISSING, GAP_INVALID):
        steps.append(_fill_step(
            config, "scan-artifact-vulnerabilities", None))
        vuln_planned = True

    # 3. Attestation.  A regeneration of SBOM/vuln in this batch invalidates
    #    any current Attestation, so a new one is always planned then.
    attest_gap = gaps["crlObservationAttestation"]["status"]
    attest_needed = (
        attest_gap in (GAP_MISSING, GAP_INVALID, GAP_REJECTED,
                       GAP_EXECUTION_ERROR, GAP_STALE)
    )
    if sbom_planned or vuln_planned or attest_needed:
        reason = (
            None if attest_needed
            else "new observations invalidate the existing attestation"
        )
        steps.append(_fill_step(config, "attest-crl-observation", reason))
        attest_planned = True

    # 4. Verification.
    ver_gap = gaps["artifactVerification"]["status"]
    if ver_gap in (GAP_MISSING, GAP_REJECTED, GAP_EXECUTION_ERROR):
        steps.append(_fill_step(config, "verify-artifact", None))
        verify_planned = True

    # Dependencies (attest waits for sbom+vuln; verify waits for attest when
    # an attest is planned in this batch).
    if attest_planned:
        depends_on["attest-crl-observation"] = [
            "generate-artifact-sbom", "scan-artifact-vulnerabilities",
        ]
    if verify_planned and attest_planned:
        depends_on["verify-artifact"] = ["attest-crl-observation"]

    planned_types = {s["action"] for s in steps}
    for step in steps:
        step["dependsOn"] = depends_on.get(step["action"], [])
    return steps


def _fill_step(
    config: Any, operation_type: str, reason: str | None,
) -> dict[str, Any]:
    gate = _gate_reason(config, operation_type)
    return {
        "action": operation_type,
        "status": STEP_BLOCKED if gate else STEP_PLANNED,
        "reason": reason or gate,
        "dependsOn": [],
    }


def _refresh_steps(config: Any) -> list[dict[str, Any]]:
    """Fixed four-Step plan for ``refresh-crl-evidence``.

    The batch-level gate (tool operations + signing fully open) is enforced by
    the caller BEFORE this runs; here every step is simply planned.
    """
    steps = []
    for action in BATCH_CHILD_OPERATION_TYPES:
        gate = _gate_reason(config, action)
        steps.append({
            "action": action,
            "status": STEP_BLOCKED if gate else STEP_PLANNED,
            "reason": gate,
            "dependsOn": [],
        })
    # Dependency wiring mirrors the design §5 graph.
    for step in steps:
        if step["action"] == "attest-crl-observation":
            step["dependsOn"] = [
                "generate-artifact-sbom", "scan-artifact-vulnerabilities",
            ]
        elif step["action"] == "verify-artifact":
            step["dependsOn"] = ["attest-crl-observation"]
    return steps


def _item_not_fillable_reasons(
    conn: sqlite3.Connection, artifact: Any,
) -> list[str]:
    reasons: list[str] = []
    if not _artifact_provenance_present(conn, artifact):
        reasons.append(RC_PROVENANCE_NOT_GENERATED_BY_CRL)
    if not _artifact_vendor_signature_present(conn, artifact):
        reasons.append(RC_VENDOR_SIGNATURE_NOT_GENERATED_BY_CRL)
    return reasons


# ---------------------------------------------------------------------------
# Public planner
# ---------------------------------------------------------------------------

def _row_get(row: Any, key: str, default: Any = None) -> Any:
    """Safe accessor for a sqlite3.Row / dict (Rows have no ``.get``)."""
    try:
        return row[key]
    except (KeyError, IndexError, TypeError):
        return default


def compute_batch_plan(
    conn: sqlite3.Connection,
    config: Any,
    objects_dir: str,
    mode: str,
    artifact_ids: list[str],
) -> dict[str, Any]:
    """Compute the bounded batch plan for one mode + ID list.

    Zero writes, zero network, zero tool/Signer/Verifier calls.  Raises
    ``InvalidBatchRequestError`` for a malformed request and ``PlannerError``
    for a systematic DB / object-store failure (503).
    """
    _require_mode(mode)
    if not isinstance(artifact_ids, list):
        raise InvalidBatchRequestError(
            f"{RC_BATCH_SELECTION_EMPTY}: artifactIds must be an array"
        )
    ids = validate_batch_request(mode, artifact_ids)

    if mode == BATCH_MODE_REFRESH and not config.ops_refresh_crl_evidence_gate_open():
        # The whole batch is blocked: a "force refresh" can never run half its
        # fixed steps (design §11).  Items still carry the full persistent
        # identity so any defensive materialization path can store them without
        # a NOT NULL failure (AEB-RRA-03); the API/Coordinator reject such a
        # plan anyway.
        blocked_reason = (
            RC_TOOL_OPERATIONS_DISABLED
            if not config.ops_allow_tool_operations
            else RC_SIGNING_DISABLED
        )
        items: list[dict[str, Any]] = []
        for artifact_id in ids:
            artifact = _load_artifact(conn, artifact_id)
            items.append({
                "artifactId": artifact_id,
                "repositoryUri": artifact["repository_uri"],
                "digest": f"sha256:{artifact['digest_hex']}",
                "platformOs": _row_get(artifact, "platform_os"),
                "platformArch": _row_get(artifact, "platform_arch"),
                "presence": _artifact_presence(conn, artifact),
                "scope": _scope_status(conn, config, artifact),
                "itemStatus": ITEM_BLOCKED,
                "reasonCode": blocked_reason,
                "steps": [],
                "notFillableReasons": [],
            })
        return _build_plan_response(
            mode, ids, items, batch_blocked_reason=blocked_reason,
        )

    items = []
    for artifact_id in ids:
        artifact = _load_artifact(conn, artifact_id)
        scope = _scope_status(conn, config, artifact)
        presence = _artifact_presence(conn, artifact)
        not_fillable = _item_not_fillable_reasons(conn, artifact)

        base = {
            "artifactId": artifact_id,
            "repositoryUri": artifact["repository_uri"],
            "digest": f"sha256:{artifact['digest_hex']}",
            "platformOs": _row_get(artifact, "platform_os"),
            "platformArch": _row_get(artifact, "platform_arch"),
            "presence": presence,
            "scope": {
                "source": scope["source"],
                "effective": scope["effective"],
                "reasonCode": scope["reasonCode"],
                "projectId": scope["projectId"],
                "projectName": scope["projectName"],
                "projectPrefix": scope["projectPrefix"],
            },
            "notFillableReasons": not_fillable,
        }

        if not scope["effective"]:
            base["itemStatus"] = ITEM_BLOCKED
            base["reasonCode"] = (
                scope["reasonCode"]
                or RC_TARGET_NOT_ALLOWED
            )
            base["steps"] = []
            items.append(base)
            continue

        if presence == "absent":
            base["itemStatus"] = ITEM_SKIPPED
            base["reasonCode"] = RC_ARTIFACT_NOT_PRESENT
            base["steps"] = []
            items.append(base)
            continue

        if presence == "unknown":
            base["itemStatus"] = ITEM_BLOCKED
            base["reasonCode"] = RC_REGISTRY_PRESENCE_UNKNOWN
            base["steps"] = []
            items.append(base)
            continue

        # present + effective scope.
        eligibility = compute_artifact_eligibility(
            conn, config, objects_dir, artifact_id,
        )
        if mode == BATCH_MODE_FILL_GAPS:
            steps = _fill_gaps_steps(conn, config, artifact, eligibility)
        else:
            steps = _refresh_steps(config)

        planned = [s for s in steps if s["status"] == STEP_PLANNED]
        blocked_steps = [s for s in steps if s["status"] == STEP_BLOCKED]
        if planned:
            base["itemStatus"] = ITEM_PLANNED
            base["reasonCode"] = None
        elif blocked_steps:
            # A real tool/signing/operation-type gate blocks execution.  It is
            # a true failure to complete the fillable steps, and must never be
            # masked by the informational not-fillable dimensions (AEB-SR-05).
            base["itemStatus"] = ITEM_BLOCKED
            base["reasonCode"] = (
                blocked_steps[0].get("reason")
                or RC_OPERATION_TYPE_DISABLED
            )
        else:
            # No CRL-fillable gap remains: every CRL-generatable evidence item
            # is already satisfied.  Provenance / Vendor Signature absence is
            # only reported through ``notFillableReasons``/``notFillableCount``
            # and never turns an already-satisfied Item into a failure.
            base["itemStatus"] = ITEM_SKIPPED
            base["reasonCode"] = RC_ALREADY_SATISFIED
        base["steps"] = steps
        items.append(base)

    return _build_plan_response(mode, ids, items)


def _build_plan_response(
    mode: str,
    ids: list[str],
    items: list[dict[str, Any]],
    batch_blocked_reason: str | None = None,
) -> dict[str, Any]:
    """Assemble the bounded plan response + canonical planDigest."""
    selected = len(ids)
    eligible = sum(1 for i in items if i["itemStatus"] == ITEM_PLANNED)
    skipped = sum(1 for i in items if i["itemStatus"] == ITEM_SKIPPED)
    blocked = sum(1 for i in items if i["itemStatus"] == ITEM_BLOCKED)
    not_fillable = sum(1 for i in items if i["notFillableReasons"])

    operation_counts: dict[str, int] = {}
    for ot in BATCH_CHILD_OPERATION_TYPES:
        operation_counts[_operation_count_key(ot)] = sum(
            1 for i in items
            for s in i["steps"]
            if s["action"] == ot and s["status"] == STEP_PLANNED
        )

    digest_payload = {
        "schemaVersion": PLAN_SCHEMA_VERSION,
        "mode": mode,
        "items": [
            {
                "artifactId": i["artifactId"],
                "repositoryUri": i.get("repositoryUri"),
                "digest": i.get("digest"),
                "platformOs": i.get("platformOs"),
                "platformArch": i.get("platformArch"),
                "presence": i.get("presence", "unknown"),
                "scope": {
                    "source": (i.get("scope") or {}).get("source"),
                    "effective": (i.get("scope") or {}).get("effective"),
                    "reasonCode": (i.get("scope") or {}).get("reasonCode"),
                    "projectId": (i.get("scope") or {}).get("projectId"),
                },
                "itemStatus": i["itemStatus"],
                "reasonCode": i.get("reasonCode"),
                "steps": [
                    {
                        "action": s["action"],
                        "status": s["status"],
                        "reason": s.get("reason"),
                        "dependsOn": list(s.get("dependsOn", [])),
                    }
                    for s in i["steps"]
                ],
            }
            for i in items
        ],
    }
    raw = hashlib.sha256(
        _canonical_json(digest_payload).encode("utf-8")).hexdigest()

    response: dict[str, Any] = {
        "schemaVersion": PLAN_SCHEMA_VERSION,
        "mode": mode,
        "planDigest": f"sha256:{raw}",
        "selectedCount": selected,
        "eligibleCount": eligible,
        "skippedCount": skipped,
        "blockedCount": blocked,
        "notFillableCount": not_fillable,
        "operationCounts": operation_counts,
        "items": items,
    }
    if batch_blocked_reason is not None:
        response["batchBlockedReason"] = batch_blocked_reason
    return response


def _operation_count_key(operation_type: str) -> str:
    return {
        "generate-artifact-sbom": "generateArtifactSbom",
        "scan-artifact-vulnerabilities": "scanArtifactVulnerabilities",
        "attest-crl-observation": "attestCrlObservation",
        "verify-artifact": "verifyArtifact",
    }[operation_type]


def _canonical_json(obj: Any) -> str:
    import json
    return json.dumps(obj, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"))
