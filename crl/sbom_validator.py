"""
Shared CycloneDX SBOM Evidence validation (CRL-SYFT-02/04/05).

One pure, read-only implementation of "is this evidence row a valid CycloneDX
SBOM projection" that is shared by:

- Phase 2 ``GET /api/v1/artifacts/{id}/sbom/components`` bounded fallback
  (newest-first, skip ``execution_error``, first valid candidate wins);
- the Worker ``generate-artifact-sbom`` terminal isolation (mark confirmed
  corrupt rows ``execution_error`` + write a fixed DQ issue).

Semantics are deterministic and fail closed:

- no CycloneDX row            → ``empty`` (Phase 2 returns 200 items=[]);
- newest corrupt, older valid → the older valid row is selected (200);
- rows exist but all corrupt  → ``all_invalid`` (Phase 2 returns 500
  ``sbom_evidence_invalid``);
- a candidate whose object store is transiently unavailable is never judged
  corrupt; if no valid candidate exists and at least one row was unavailable
  the scan is ``unavailable`` (Phase 2 returns 503).

A corrupt Evidence is NEVER interpreted as a legitimate ``components=[]``.
Object reads are bounded and every digest/size claim is verified against the
actual content (AEB-CRL-SYFT-04).
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import sqlite3
from typing import Any

# Regex for ``objects://sha256/<2>/<62>`` storage URIs.
_STORAGE_URI_RE = re.compile(r"^objects://sha256/([0-9a-f]{2})/([0-9a-f]{62})$")

CYCLONEDX_PREDICATE = "https://cyclonedx.org/bom"


class SbomEvidenceError(Exception):
    """A stable, sanitized SBOM evidence validation failure."""


def _parse_json_object(data: bytes) -> tuple[dict | None, str | None]:
    if not data:
        return None, "tool_output_empty"
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None, "invalid_tool_output"
    try:
        root = json.loads(text)
    except json.JSONDecodeError:
        return None, "invalid_tool_output"
    if not isinstance(root, dict):
        return None, "invalid_tool_output"
    return root, None


def _unwrap_dsse(root: dict) -> tuple[dict | None, str | None]:
    """Unwrap a DSSE envelope (payloadType + payload) into its JSON payload."""
    payload_b64 = root.get("payload")
    if not isinstance(payload_b64, str) or not payload_b64:
        return None, "invalid_tool_output"
    try:
        payload_bytes = base64.b64decode(payload_b64, validate=True)
    except (ValueError, TypeError):
        return None, "invalid_tool_output"
    return _parse_json_object(payload_bytes)


def validate_sbom_statement(
    data: bytes, *, discovery_method: str,
) -> tuple[dict | None, str | None]:
    """Return ``(cyclonedx_root, None)`` when *data* is a valid CycloneDX SBOM
    matching *discovery_method*; else ``(None, stable_error_code)``.

    ``crl_observation`` stores the raw CycloneDX document directly; the OCI
    discovery methods store an in-toto statement (possibly DSSE-wrapped) whose
    predicate carries the CycloneDX document.  In both cases the document must
    have ``bomFormat == "CycloneDX"`` and ``components`` as a list of objects.
    """
    root, err = _parse_json_object(data)
    if err is not None:
        return None, err
    if discovery_method == "crl_observation":
        return _validate_cyclonedx_root(root)
    # DSSE envelope?
    if isinstance(root, dict) and "payloadType" in root and "payload" in root:
        root, err = _unwrap_dsse(root)
        if err is not None or root is None:
            return None, err or "invalid_tool_output"
    # in-toto Statement: predicateType at the statement root, the predicate
    # itself carries the CycloneDX document.
    if root.get("predicateType") != CYCLONEDX_PREDICATE:
        return None, "invalid_cyclonedx_document"
    predicate = root.get("predicate")
    if not isinstance(predicate, dict):
        return None, "invalid_cyclonedx_document"
    return _validate_cyclonedx_root(predicate)


def _validate_cyclonedx_root(root: dict) -> tuple[dict | None, str | None]:
    if root.get("bomFormat") != "CycloneDX":
        return None, "invalid_cyclonedx_document"
    components = root.get("components")
    if not isinstance(components, list):
        return None, "invalid_cyclonedx_document"
    for component in components:
        if not isinstance(component, dict):
            return None, "invalid_cyclonedx_document"
    return root, None


def storage_uri_digest(storage_uri: str) -> str | None:
    """Extract the 64-hex digest from an objects:// storage URI, or None."""
    if not isinstance(storage_uri, str):
        return None
    m = _STORAGE_URI_RE.match(storage_uri)
    if m is None:
        return None
    return m.group(1) + m.group(2)


def validate_evidence_row(
    store: Any, row: dict[str, Any],
) -> tuple[dict | None, str | None]:
    """Validate one evidence_records row's CycloneDX statement.

    Returns ``(cyclonedx_root, None)`` on success, ``(None, 'invalid')`` on a
    deterministic content/consistency failure, or ``(None, 'unavailable')``
    when the object store itself is transiently unavailable (CRL-SYFT-SR-02).

    The distinction is strict: a deterministic failure (storage URI/digest
    mismatch, the referenced object absent, content digest mismatch, an
    invalid ``statement_size_bytes`` type/value, a size mismatch or a
    malformed document) is ``invalid`` and may be isolated / reported as
    ``sbom_evidence_invalid``.  Only an ``OSError`` from the object store
    (read/permission/mount failure) is ``unavailable`` — never a corruption
    verdict, never isolated and maps to 503.  Any OTHER unexpected exception
    is not disguised as an availability error: it propagates to the caller's
    fixed, sanitized unexpected-error boundary (CRL-SYFT-RR-01).
    """
    storage_uri = row.get("statement_storage_uri")
    uri_digest = storage_uri_digest(storage_uri)
    db_digest = row.get("statement_sha256")
    if uri_digest is None or not isinstance(db_digest, str) or len(db_digest) != 64:
        return None, "invalid"
    if uri_digest != db_digest:
        return None, "invalid"
    try:
        data = store.get(uri_digest)
    except ValueError:
        # ObjectStore.get() raises ValueError only for a deterministic
        # content corruption (stored bytes do not match the digest).
        return None, "invalid"
    except OSError:
        # Transient store / I/O availability only (PermissionError, EIO on a
        # dead mount, etc.) — never a corruption verdict (CRL-SYFT-SR-02).
        return None, "unavailable"
    if data is None:
        return None, "invalid"
    actual = hashlib.sha256(data).hexdigest()
    if actual != uri_digest:
        return None, "invalid"
    # The size must be a non-negative INTEGER read from SQLite and EXACTLY
    # match the actual bytes.  A string, NULL, float, bool or negative value
    # is a projection-consistency failure, never silently skipped
    # (CRL-SYFT-RR-02).  An unexpected exception here (RuntimeError etc.) is
    # NOT an object-store availability error — it propagates to the caller's
    # fixed, sanitized unexpected-error boundary (CRL-SYFT-RR-01).
    size = row.get("statement_size_bytes")
    if type(size) is not int or size < 0 or len(data) != size:
        return None, "invalid"
    discovery_method = row.get("discovery_method")
    if not isinstance(discovery_method, str):
        discovery_method = "oci_referrers"
    root, err = validate_sbom_statement(data, discovery_method=discovery_method)
    if err is not None or root is None:
        return None, "invalid"
    return root, None


def select_valid_sbom_evidence(
    conn: sqlite3.Connection, store: Any, artifact_id: str, limit: int,
) -> tuple[dict[str, Any] | None, str]:
    """Scan the artifact's CycloneDX evidence rows newest-first and return the
    first deterministic-valid row, or a status.

    Returns ``(row, 'valid')``, ``(None, 'empty')`` (no rows),
    ``(None, 'all_invalid')`` (rows exist but none valid), or
    ``(None, 'unavailable')`` when no valid candidate exists and at least one
    candidate's object store was transiently unavailable.
    """
    rows = conn.execute(
        "SELECT id, artifact_id, producer_id, producer_name, producer_version, "
        "observed_at, status, discovery_method, statement_storage_uri, "
        "statement_sha256, statement_size_bytes "
        "FROM evidence_records "
        "WHERE artifact_id = ? AND predicate_type = ? "
        "ORDER BY last_seen_at DESC, id DESC LIMIT ?",
        (artifact_id, CYCLONEDX_PREDICATE, limit),
    ).fetchall()
    if not rows:
        return None, "empty"
    saw_unavailable = False
    for row in rows:
        if row["status"] == "execution_error":
            continue
        row_dict = dict(row)
        root, err = validate_evidence_row(store, row_dict)
        if err is None and root is not None:
            row_dict["_validated_root"] = root
            return row_dict, "valid"
        if err == "unavailable":
            saw_unavailable = True
    if saw_unavailable:
        return None, "unavailable"
    return None, "all_invalid"
