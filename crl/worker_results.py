"""Pure Worker-side result, error-payload, and failure-copy helpers.

Extracted from :mod:`crl.worker`; behavior is unchanged.
"""

from __future__ import annotations

import json
import re
from typing import Any

# ---------------------------------------------------------------------------
# Stable runtime-blocked messages (G5-R2 remediation)
# ---------------------------------------------------------------------------
# The Worker re-validates the Artifact identity + current managed/legacy scope
# and the current Operation type allowlist / feature gates before dispatch and
# again inside the terminal transaction.  Every failure is surfaced with a
# stable, sanitized message — never raw exception text, URL userinfo,
# Authorization, Token or response fragments.

def _runtime_blocked_message(code: str) -> str:
    _messages = {
        "operation_type_disabled": (
            "operation type is no longer allowed by config"
        ),
        "selection_operations_disabled": (
            "repository selection operations are disabled in config"
        ),
        "registry_credentials_unavailable": (
            "the registry credentials required to scan the target are not "
            "expressible from the fixed server document and environment"
        ),
        "tool_operations_disabled": (
            "local tool operations are disabled in config"
        ),
        "signing_disabled": (
            "evidence signing/attestation is disabled in config"
        ),
        "invalid_target": (
            "the operation target is not a canonical sha256 artifact"
        ),
        "target_not_found": (
            "the artifact no longer exists or its identity changed"
        ),
        "invalid_artifact_projection": (
            "the artifact identity is not canonical"
        ),
        "object_lease_lost": (
            "the persisted result object lease was reclaimed; the object may "
            "no longer exist"
        ),
        "target_not_allowed": (
            "the artifact repository is not in the authoritative scope"
        ),
        "managed_project_application_conflict": (
            "the artifact application conflicts with the authoritative "
            "application mapping"
        ),
        # Phase 3 — verify-upstream preflight/config-drift blocks.
        "upstream_invalid_request_payload": (
            "the upstream verification request payload is invalid"
        ),
        "upstream_not_configured": (
            "the trusted upstream is no longer configured"
        ),
        "upstream_target_not_allowed": (
            "the repository is not allowed for the trusted upstream"
        ),
        "upstream_fixed_repository_mismatch": (
            "the fixed upstream repository path no longer matches the "
            "stored declaration"
        ),
        "repository_path_required": (
            "the upstream repository path is missing"
        ),
        "repository_path_invalid_type": (
            "the upstream repository path is invalid"
        ),
        "repository_path_too_long": (
            "the upstream repository path is invalid"
        ),
        "repository_path_too_many_segments": (
            "the upstream repository path is invalid"
        ),
        "repository_path_invalid_segment": (
            "the upstream repository path is invalid"
        ),
        "repository_path_not_lowercase": (
            "the upstream repository path is invalid"
        ),
        "repository_path_control_character": (
            "the upstream repository path is invalid"
        ),
        "repository_path_uri_forbidden": (
            "the upstream repository path is invalid"
        ),
        "repository_path_registry_prefix_forbidden": (
            "the upstream repository path is invalid"
        ),
        "repository_path_tag_forbidden": (
            "the upstream repository path is invalid"
        ),
        "repository_path_digest_forbidden": (
            "the upstream repository path is invalid"
        ),
        "upstream_snapshot_drift": (
            "the upstream declaration or configuration changed during "
            "verification"
        ),
    }
    return _messages.get(
        code, "the operation target or its authorization is no longer valid")


def _runtime_blocked_result(code: str) -> dict[str, Any]:
    """Build a blocked Operation result for a runtime revalidation failure."""
    return {
        "status": "blocked",
        "error_code": code,
        "error_message": _runtime_blocked_message(code),
        "status_reason": "operation target or authorization no longer valid",
    }


def _stable_validation_failure(exc: Exception) -> dict[str, str]:
    """Extract a stable error code from a validation ValueError without
    forwarding the raw exception text as an outward message.

    ``ValueError`` messages raised by the config request validators always
    start with a stable error code (``code: ...``); only the code is kept and
    the message is replaced with a fixed, sanitized phrase so no raw external
    value ever leaks into an Operation error_message.
    """
    text = str(exc)
    code = text.split(":", 1)[0].strip()
    return {
        "error_code": code or "invalid_target",
        "error_message": "invalid configuration request payload",
    }


# ---------------------------------------------------------------------------
# Phase G4 R7: strict, bounded inventory summary sanitizer
# ---------------------------------------------------------------------------
#
# The Operation result must be a sanitized, bounded JSON document.  The
# exception path uses fixed stable text (never an arbitrary exception
# string); the formal ``_sync_harbor_inventory()`` return is re-validated
# field-by-field so external Harbor text (e.g. Project names inside warnings)
# can never enter the result, event or error message.  The JSON is built from
# the structured, bounded fields and the encoded byte length is verified;
# if it ever exceeded the cap, warnings are dropped and the whole document is
# re-serialized — never sliced mid-JSON.

_INVENTORY_STATUSES = frozenset({"succeeded", "succeeded_with_warnings", "failed"})
_INVENTORY_FIXED_COLLECTOR = "harbor_inventory"
_INVENTORY_FIXED_TARGET = "harbor:inventory"
_INVENTORY_MAX_WARNINGS = 20
_INVENTORY_WARNING_MARKER = "an inventory data-quality warning was recorded during this sync"
_INVENTORY_ERROR_CODE_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_INVENTORY_ERROR_CODE_FALLBACK = "harbor_inventory_sync_failed"


def _sanitize_inventory_summary(summary: Any) -> dict[str, Any]:
    """Normalize ``_sync_harbor_inventory()``'s return into a strict, bounded
    dict safe for ``result_json``.  Any unexpected type/value fails closed to
    a stable default instead of propagating external text."""
    if not isinstance(summary, dict):
        summary = {}
    collector = (
        _INVENTORY_FIXED_COLLECTOR
        if summary.get("collector") == _INVENTORY_FIXED_COLLECTOR
        else _INVENTORY_FIXED_COLLECTOR
    )
    target_key = (
        _INVENTORY_FIXED_TARGET
        if summary.get("targetKey") == _INVENTORY_FIXED_TARGET
        else _INVENTORY_FIXED_TARGET
    )
    status = summary.get("status")
    if status not in _INVENTORY_STATUSES:
        status = "failed"

    def _count(value: Any) -> int | None:
        if isinstance(value, bool) or not isinstance(value, int):
            return None
        if value < 0:
            return None
        return value

    records_imported = _count(summary.get("recordsImported"))
    records_quarantined = _count(summary.get("recordsQuarantined"))

    warnings_raw = summary.get("warnings")
    warning_total = 0
    warnings: list[str] = []
    if isinstance(warnings_raw, list):
        warning_total = len(warnings_raw)
        # External Harbor text (Project names) never enters the result: only
        # a bounded number of fixed, stable markers plus a total count are
        # reported.
        warnings = [
            _INVENTORY_WARNING_MARKER
            for _ in range(min(warning_total, _INVENTORY_MAX_WARNINGS))
        ]

    error_code = summary.get("errorCode")
    if not isinstance(error_code, str) or not _INVENTORY_ERROR_CODE_RE.match(error_code):
        error_code = _INVENTORY_ERROR_CODE_FALLBACK

    return {
        "collector": collector,
        "targetKey": target_key,
        "status": status,
        "recordsImported": records_imported,
        "recordsQuarantined": records_quarantined,
        "warningCount": warning_total,
        "warnings": warnings,
        "errorCode": error_code,
    }


def _encode_inventory_result(summary: dict[str, Any], max_bytes: int) -> str:
    """Serialize the sanitized inventory summary as one whole JSON document
    whose encoded byte length never exceeds *max_bytes*.  If the warnings
    would overflow, they are dropped and the document is re-serialized whole —
    the JSON is never truncated mid-string."""
    import json as _json

    def _serialize(payload: dict[str, Any]) -> str:
        return _json.dumps(payload, ensure_ascii=False, separators=(",", ":"))

    encoded = _serialize(summary)
    if len(encoded.encode("utf-8")) <= max_bytes:
        return encoded
    compact = dict(summary)
    compact["warnings"] = []
    compact["warningCount"] = 0
    encoded = _serialize(compact)
    if len(encoded.encode("utf-8")) > max_bytes:
        # The remaining fixed fields are tiny; this is a hard safety net.
        encoded = _serialize({
            "collector": _INVENTORY_FIXED_COLLECTOR,
            "targetKey": _INVENTORY_FIXED_TARGET,
            "status": "failed",
            "errorCode": _INVENTORY_ERROR_CODE_FALLBACK,
        })
    return encoded

# ---------------------------------------------------------------------------
# v0.1 Slice 1: repository-selection sync result encoding
# ---------------------------------------------------------------------------
# The per-target engine results are reduced to a strict, bounded document
# built ONLY from fixed/validated fields (repository/application were already
# normalized to a safe charset by the Operation contract).  Raw engine text
# never enters the result; error codes are re-validated against a stable
# pattern and fall back to a fixed code.

_SELECTION_RESULT_SCHEMA = "crl-repository-selection-sync-result-v1"
_SELECTION_ERROR_CODE_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_SELECTION_FALLBACK_CODE = "selection_sync_failed"
_SELECTION_MAX_TARGETS_IN_RESULT = 256


def _sanitize_selection_error_code(value: Any) -> str | None:
    if isinstance(value, str) and _SELECTION_ERROR_CODE_RE.match(value):
        return value
    return None


def _newly_included_scope_entries(
    conn: Any,
    managed_entries: list[tuple[str, str] | tuple[str, str, str | None]],
) -> list[tuple[str, str]]:
    """Return the canonical (repository_uri, application) entries not in scope.

    Entries may carry an optional nickname as the third element; it does not
    participate in the pre-INSERT difference or the Tier 0 trigger set.
    Runs on the terminal transaction's own connection BEFORE the scope rows
    are inserted, so it observes exactly the pre-Operation authoritative state.
    *managed_entries* is already deduplicated by canonical Repository URI, so
    the trigger set contains each newly included Repository exactly once even
    if a duplicate URI were ever delivered (defense in depth, B2/I6).
    """
    canonical_uris = [entry[0] for entry in managed_entries]
    if not canonical_uris:
        return []
    placeholders = ",".join("?" for _ in canonical_uris)
    rows = conn.execute(
        "SELECT repository_uri FROM scope_repositories "
        f"WHERE repository_uri IN ({placeholders})",
        canonical_uris,
    ).fetchall()
    existing = {row["repository_uri"] for row in rows}
    result: list[tuple[str, str]] = []
    seen: set[str] = set()
    for entry in managed_entries:
        uri, application = entry[0], entry[1]
        if uri in existing or uri in seen:
            continue
        seen.add(uri)
        result.append((uri, application))
    return result


def _encode_selection_result(
    payload: dict[str, Any], max_bytes: int,
) -> str:
    """Serialize the bounded selection result; drop per-target rows first."""
    import json as _json

    def _serialize(value: dict[str, Any]) -> str:
        return _json.dumps(value, ensure_ascii=False, separators=(",", ":"))

    encoded = _serialize(payload)
    if len(encoded.encode("utf-8")) <= max_bytes:
        return encoded
    compact = dict(payload)
    compact["targets"] = []
    encoded = _serialize(compact)
    if len(encoded.encode("utf-8")) > max_bytes:
        encoded = _serialize({
            "schema": _SELECTION_RESULT_SCHEMA,
            "adapterId": payload.get("adapterId"),
            "status": "failed",
            "errorCode": _SELECTION_FALLBACK_CODE,
        })
    return encoded


def _encode_selection_event_details(
    payload: dict[str, Any], max_bytes: int,
) -> str:
    """Serialize the bounded terminal-event details (F02).

    The terminal event must carry the per-target ``repository/application/
    status/errorCode`` outcomes so a partial failure can be reconstructed from
    the Operation event ledger.  The document is fixed-shape and bounded: when
    the full per-target list would exceed the event byte budget, the target
    rows are dropped and ``targetsTruncated`` records how many were omitted;
    raw engine text never enters the document.
    """
    import json as _json

    def _serialize(value: dict[str, Any]) -> str:
        return _json.dumps(value, ensure_ascii=False, separators=(",", ":"))

    encoded = _serialize(payload)
    if len(encoded.encode("utf-8")) <= max_bytes:
        return encoded
    compact = dict(payload)
    compact["targets"] = []
    compact["targetsTruncated"] = len(payload.get("targets", []))
    encoded = _serialize(compact)
    if len(encoded.encode("utf-8")) > max_bytes:
        encoded = _serialize({
            "schema": _SELECTION_RESULT_SCHEMA,
            "adapterId": payload.get("adapterId"),
            "status": payload.get("status"),
            "targets": [],
            "targetsTruncated": len(payload.get("targets", [])),
        })
    return encoded


def build_selection_sync_result(
    adapter_id: str,
    summaries: list[dict[str, Any]],
    max_result_bytes: int,
    max_event_bytes: int,
) -> dict[str, Any]:
    """Build the bounded terminal result for a repository-selection sync."""
    failed = sum(1 for s in summaries if s["status"] == "failed")
    warned = sum(
        1 for s in summaries if s["status"] == "succeeded_with_warnings")
    succeeded = len(summaries) - failed - warned
    if failed and failed == len(summaries):
        op_status = "failed"
        logical_status = "failed"
        op_error_code = (
            _sanitize_selection_error_code(
                next((s["errorCode"] for s in summaries
                      if s["status"] == "failed"), None))
            or _SELECTION_FALLBACK_CODE)
        op_error_message = "repository selection sync failed"
    elif failed or warned:
        # The Operation status vocabulary has no "succeeded_with_warnings";
        # the honest logical status is carried in result_json / the event,
        # exactly like the Harbor inventory handler.
        op_status = "succeeded"
        logical_status = "succeeded_with_warnings"
        op_error_code = None
        op_error_message = None
    else:
        op_status = "succeeded"
        logical_status = "succeeded"
        op_error_code = None
        op_error_message = None

    result_payload = {
        "schema": _SELECTION_RESULT_SCHEMA,
        "adapterId": adapter_id,
        "status": logical_status,
        "errorCode": op_error_code,
        "succeeded": succeeded,
        "warned": warned,
        "failed": failed,
        "targets": summaries[:_SELECTION_MAX_TARGETS_IN_RESULT],
    }
    result_json = _encode_selection_result(result_payload, max_result_bytes)
    # F02: the terminal event ledger MUST carry the per-target outcomes so
    # a partial failure is reconstructable from operation_events alone.
    event_payload = {
        "schema": _SELECTION_RESULT_SCHEMA,
        "adapterId": adapter_id,
        "status": logical_status,
        "succeeded": succeeded,
        "warned": warned,
        "failed": failed,
        "targetTotal": len(summaries),
        "targets": summaries,
    }
    event_details_json = _encode_selection_event_details(
        event_payload, max_event_bytes)
    return {
        "status": op_status,
        "error_code": op_error_code,
        "error_message": op_error_message,
        "result_json": result_json,
        "event_message": (
            f"repository selection sync returned {logical_status} "
            f"({succeeded} ok / {warned} warned / {failed} failed)"
        ),
        "event_details_json": event_details_json,
    }


def build_manifest_result(
    status: str, binding: dict[str, Any], *,
    called: bool, in_set: bool, code: str | None = None,
    receipt_status: str | None = None, object_size: int | None = None,
) -> dict[str, Any]:
    if not isinstance(binding, dict):
        binding = {
            "objectSha256": "0" * 64,
            "objectSizeBytes": 0,
            "mediaType": "",
            "predicateType": "",
            "repositoryUri": "",
            "subjectDigestHex": "",
            "manifestSha256": "0" * 64,
            "setDigest": "0" * 64,
            "setDigestVersion": "v1",
        }
    payload = {
        "manifestStatus": status,
        "manifestSha256": binding["manifestSha256"],
        "setDigest": binding["setDigest"],
        "setDigestVersion": binding["setDigestVersion"],
        "signatureObjectSha256": binding["objectSha256"],
        "targetInSet": in_set,
    }
    if code is not None:
        payload["reason"] = code
    return {
        "manifest_result": {
            "called": called,
            "binding": binding,
            "targetInSet": in_set,
            "receiptStatus": receipt_status,
            "objectSizeBytes": object_size,
        },
        "result_json": json.dumps(
            payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")),
    }


def build_manifest_precall_failure(
    code: str, binding: dict[str, Any] | None = None,
    *, in_set: bool = False,
) -> dict[str, Any]:
    if binding is None:
        binding = {
            "objectSha256": "0" * 64,
            "objectSizeBytes": 0,
            "mediaType": "",
            "predicateType": "",
            "repositoryUri": "",
            "subjectDigestHex": "",
            "manifestSha256": "0" * 64,
            "setDigest": "0" * 64,
            "setDigestVersion": "v1",
        }
    result = {
        "status": "failed",
        "error_code": code,
        "error_message": _runtime_blocked_message(code),
    }
    result.update(build_manifest_result(
        "execution_error", binding, called=False, in_set=in_set, code=code))
    return result


def build_verification_record_payload(
    claimed: dict[str, Any], evidence: Any, kind: str, status: str,
    *,
    attempt_scope: str,
    signature_object_sha256: str | None = None,
    manifest_sha256: str | None = None,
    set_digest: str | None = None,
    set_digest_version: str | None = None,
    member_identity_value: str | None = None,
    trust: dict[str, Any] | None = None,
    error_code: str | None = None,
    error_message: str | None = None,
    details: dict[str, Any] | None = None,
    clock: Any = None,
) -> dict[str, Any]:
    if status in ("verified", "rejected"):
        if clock is None:
            from .shared import utcnow as clock
        verified_at = clock()
    else:
        verified_at = None
    trust = trust or {}
    return {
        "evidence_id": evidence["id"],
        "artifact_id": claimed["target_id"],
        "operation_id": claimed["id"],
        "attempt_scope": attempt_scope,
        "kind": kind,
        "status": status,
        "subject": (
            f"{evidence['subject_uri']}@sha256:"
            f"{evidence['subject_digest_hex']}"),
        "predicate_type": evidence["predicate_type"],
        "producer_id": evidence["producer_id"],
        "statement_sha256": evidence["statement_sha256"],
        "signature_object_sha256": signature_object_sha256,
        "manifest_sha256": manifest_sha256,
        "set_digest": set_digest,
        "set_digest_version": set_digest_version,
        "member_identity": member_identity_value,
        "precise_policy_digest": trust.get("precisePolicyDigest"),
        "signer_id": trust.get("signerId"),
        "public_key_sha256": trust.get("publicKeySha256"),
        "trust_anchor_digest": trust.get("trustAnchorDigest"),
        "error_code": error_code,
        "error_message": error_message,
        "details": details or {},
        "verified_at": verified_at,
    }


def parse_strict_upstream_payload(
    payload: Any, target_identity: dict[str, Any],
    allowed_keys: frozenset[str], target_keys: frozenset[str],
) -> tuple[dict[str, Any] | None, str | None]:
    """Pure strict parse of a decoded verify-upstream request payload.

    ``target_identity`` carries the authoritative Operation target fields
    (``target_id`` / ``target_uri`` / ``target_digest``) — the pre-network
    claim at handler time, or the freshly re-read current Operation row at
    terminal re-check time.  Shared verbatim by the handler pre-flight and
    the terminal re-check so neither can drift into a lenient parse.
    Returns ``(fields, None)`` or ``(None, stable_code)``.
    """
    if not isinstance(payload, dict):
        return None, "upstream_invalid_request_payload"
    for key in payload:
        if key not in allowed_keys:
            return None, "upstream_invalid_request_payload"
    if payload.get("operationType") not in (None, "verify-upstream"):
        return None, "upstream_invalid_request_payload"

    upstream_id = payload.get("upstreamId")
    if not isinstance(upstream_id, str) or not upstream_id:
        return None, "upstream_invalid_request_payload"
    repository_path = payload.get("repositoryPath")
    if repository_path is not None and not isinstance(repository_path, str):
        return None, "upstream_invalid_request_payload"

    target = payload.get("target")
    if target is not None:
        if not isinstance(target, dict):
            return None, "upstream_invalid_request_payload"
        for key in target:
            if key not in target_keys:
                return None, "upstream_invalid_request_payload"
        if target.get("kind") not in (None, "ociArtifact"):
            return None, "upstream_invalid_request_payload"
        injected_digest = target.get("digest")
        if (injected_digest is not None
                and injected_digest != target_identity.get("target_digest")):
            return None, "upstream_invalid_request_payload"
        injected_uri = target.get("repositoryUri")
        if (injected_uri is not None
                and injected_uri != target_identity.get("target_uri")):
            return None, "upstream_invalid_request_payload"
        injected_art = target.get("artifactId")
        if (injected_art is not None
                and injected_art != target_identity.get("target_id")):
            return None, "upstream_invalid_request_payload"

    return {"upstreamId": upstream_id,
            "repositoryPath": repository_path}, None


def build_upstream_snapshot(
    *,
    operation_id: str,
    operation_type: str,
    target_kind: str,
    artifact_id: str,
    target_uri: str,
    target_digest: str,
    entry: dict[str, Any],
    final_path: str,
    declaration_method: str,
    inference_method: str | None,
) -> dict[str, Any]:
    """Build the immutable execution snapshot for a verify-upstream run.

    Captures every authoritative identity/config value used for the actual
    network call: operation type + target kind/identity, upstream id,
    registry, scheme, token realm, config fingerprint, final repository
    path and the server-derived declaration method.  The terminal re-check
    re-reads the CURRENT Operation row and rebuilds the same snapshot,
    requiring byte-for-byte equality before any declaration/origin write —
    a legal A→B drift (including the Operation's own target columns,
    operation type or target kind) can never record A's network outcome
    next to B's identity.
    """
    return {
        "operation_id": operation_id,
        "operation_type": operation_type,
        "target_kind": target_kind,
        "artifact_id": artifact_id,
        "target_uri": target_uri,
        "target_digest": target_digest,
        "upstream_id": entry["id"],
        "registry": entry["registry"],
        "scheme": "http" if entry.get("allow_http") else "https",
        "token_realm_origin": entry.get("token_realm_origin"),
        "upstream_config_sha256": entry.get("upstream_config_sha256") or "",
        "repository": final_path,
        "declaration_method": declaration_method,
        "inference_method": inference_method,
    }


def build_attestation_failure_result(
    code: str,
    *,
    status: str = "failed",
    set_digest: str | None = None,
    failure_stage: str = "preflight",
    manifest_status: str = "execution_error",
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "preciseAttestation": True,
        "manifestStatus": manifest_status,
        "failureStage": failure_stage,
        "reason": code,
    }
    if set_digest:
        payload["setDigest"] = set_digest
        payload["setDigestVersion"] = "v1"
    return {
        "status": status,
        "error_code": code,
        "error_message": _runtime_blocked_message(code),
        "result_json": json.dumps(
            payload, ensure_ascii=False, sort_keys=True),
        "event_message": (
            f"CRL observation manifest attestation failed: {code}"),
        "event_details_json": json.dumps(
            {"errorCode": code, "failureStage": failure_stage},
            ensure_ascii=False),
    }


def build_precise_attestation_terminal_result(
    precise: dict[str, Any] | None,
) -> dict[str, Any]:
    if precise is None:
        payload = {
            "preciseAttestation": True,
            "manifestStatus": "execution_error",
            "failureStage": "preflight",
            "reason": "verifier_basis_unavailable",
        }
        return {
            "status": "failed",
            "error_code": "verifier_basis_unavailable",
            "error_message": _runtime_blocked_message(
                "verifier_basis_unavailable"),
            "result_json": json.dumps(
                payload, ensure_ascii=False, sort_keys=True),
            "event_message": (
                "CRL observation manifest attestation failed: "
                "verifier_basis_unavailable"),
            "event_details_json": json.dumps(
                {"errorCode": "verifier_basis_unavailable"},
                ensure_ascii=False),
        }
    manifest_status = precise.get("manifestStatus")
    if manifest_status == "verified":
        payload: dict[str, Any] = {
            "preciseAttestation": True,
            "manifestStatus": "verified",
            "manifestSha256": precise["manifestSha256"],
            "setDigest": precise["setDigest"],
            "setDigestVersion": "v1",
            "signatureObjectSha256": precise["signatureObjectSha256"],
            "signerId": precise["signerId"],
            "publicKeySha256": precise["publicKeySha256"],
            "precisePolicyDigest": precise["precisePolicyDigest"],
            "trustAnchorDigest": precise["trustAnchorDigest"],
            "signatureObjectSizeBytes":
                precise["signatureObjectSizeBytes"],
            "signedManifestUri": precise["signedManifestUri"],
        }
        return {
            "status": "succeeded",
            "error_code": None,
            "error_message": None,
            "result_json": json.dumps(
                payload, ensure_ascii=False, sort_keys=True),
            "signed_manifest_object": precise["signed_manifest_object"],
            "precise_attestation": precise["precise_attestation"],
            "event_message": (
                "CRL observation manifest signed and precisely verified"),
            "event_details_json": json.dumps({
                "manifestStatus": "verified",
                "setDigest": precise["setDigest"],
                "setDigestVersion": "v1",
                "signatureObjectSha256":
                    precise["signatureObjectSha256"],
            }, ensure_ascii=False),
        }
    reason = precise.get("reason") or "precise_attestation_failed"
    status_value = (
        "rejected" if manifest_status == "rejected" else "execution_error")
    payload = {
        "preciseAttestation": True,
        "manifestStatus": status_value,
        "failureStage": precise.get("failureStage") or "execution",
        "reason": reason,
    }
    for key in (
            "setDigest", "manifestSha256", "signerId",
            "publicKeySha256", "precisePolicyDigest",
            "trustAnchorDigest"):
        value = precise.get(key)
        if isinstance(value, str) and value:
            payload[key] = value
    if isinstance(payload.get("setDigest"), str):
        payload["setDigestVersion"] = "v1"
    return {
        "status": "failed",
        "error_code": reason,
        "error_message": _runtime_blocked_message(reason),
        "result_json": json.dumps(
            payload, ensure_ascii=False, sort_keys=True),
        "event_message": (
            f"CRL observation manifest attestation failed: {reason}"),
        "event_details_json": json.dumps({
            "errorCode": reason,
            "manifestStatus": status_value,
            "failureStage": payload["failureStage"],
        }, ensure_ascii=False),
    }


def verifier_rejected_message(
    artifact_id: str | None,
    verifier_result: dict[str, Any],
) -> str:
    """Build a compact, safe verifier rejection message."""
    trust_policy_digest = (
        verifier_result.get("trust_policy_digest")
        or "unknown trust policy"
    )
    target = artifact_id or "unknown artifact"
    message = f"rejected by trust policy {trust_policy_digest} for {target}"

    details = verifier_result.get("details", {})
    missing: list[str] = []
    if isinstance(details, dict):
        attestations = details.get("attestations")
        if isinstance(attestations, list):
            for attestation in attestations:
                if not isinstance(attestation, dict):
                    continue
                count = attestation.get("count")
                predicate_type = attestation.get("predicateType")
                if count == 0 and isinstance(predicate_type, str):
                    missing.append(predicate_type)
        explicit_missing = details.get("missingPredicates")
        if isinstance(explicit_missing, list):
            for predicate_type in explicit_missing:
                if isinstance(predicate_type, str):
                    missing.append(predicate_type)

    if missing:
        deduped = sorted(set(missing))
        message = f"{message} (missing: {', '.join(deduped)})"
    return message[:1024]
