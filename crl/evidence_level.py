"""
Server-side unique Evidence Level + verified Origin-path projection.

External-Origin Phase 6 (docs/design/trusted-vendor-offline-signature-
verification.md §9.2 and §15 阶段 6).  The Evidence Level is a *display*
classification derived on every read from the rebuildable SQLite projection —
it is never stored and it is NOT a Policy Decision.  ``promotionAllowed`` stays
``False`` regardless of level.

Level matrix (design §9.2):

====  =====================================================================
L0    no active verified origin path — source unverified / unknown
L1    CRL Observation or standard Evidence exists, but no verified origin
      path — there is observation evidence, source still unverified
L2    at least one active ``vendor-signed/verified`` or
      ``upstream-mirrored/verified`` path — an external trusted source was
      verified by cryptographic identity or content addressing
L3    an active ``platform-built/verified`` path AND the latest standard
      fixed Trust Policy verification is ``verified``
====  =====================================================================

Rules:

- vendor and upstream are parallel L2 paths; multiple paths never stack to L3;
- rejected / execution_error / inactive / expired keys never contribute;
- a vendor signature alone reaches L2 but never marks any DSSE predicate as
  standard Trust Policy verified and never satisfies ``requiredAttestations``;
- the level is a rebuildable display classification, not a Policy Allow.
"""

from __future__ import annotations

import json
from typing import Any

# Deterministic main-class priority (design §8.5): platform-built >
# vendor-signed > upstream-mirrored > definitive rejected > unknown-local.
ORIGIN_CLASS_PRIORITY = ("platform-built", "vendor-signed", "upstream-mirrored")

# All origin classes that the background recompute may safely upgrade or
# downgrade.  external-imported / manual-imported are operator decisions and
# are never silently reclassified.
RECOMPUTEABLE_ORIGIN_CLASSES = frozenset({
    "platform-built", "vendor-signed", "upstream-mirrored", "unknown-local",
})

# Path types that are stored in ``artifact_origin_paths`` (design §8.4).
ALLOWED_PATH_TYPES = frozenset({
    "platform-built", "vendor-signed", "upstream-mirrored",
})

# Max verified paths returned in an artifact summary (design §8.5).
_MAX_VERIFIED_PATHS = 32


def _has_active_verified_path(
    conn: Any,
    artifact_id: str,
    path_type: str,
) -> bool:
    row = conn.execute(
        "SELECT 1 FROM artifact_origin_paths "
        "WHERE artifact_id = ? AND path_type = ? "
        "  AND status = 'verified' AND active = 1 LIMIT 1",
        (artifact_id, path_type),
    ).fetchone()
    return row is not None


def latest_fixed_policy_status(
    conn: Any,
    artifact_id: str,
) -> str | None:
    """Return the status of the LATEST standard fixed-policy verification.

    Ordering is resolved on the same row (``verified_at DESC, id DESC``) —
    never by stitching ``MAX(verified_at)`` with ``MAX(id)``.  Vendor rows are
    excluded by ``verification_kind='fixed-policy'`` so a vendor-verified
    result can never masquerade as a standard Trust Policy verification
    (design §8.3).
    """
    row = conn.execute(
        "SELECT status FROM verification_records "
        "WHERE artifact_id = ? AND verification_kind = 'fixed-policy' "
        "ORDER BY verified_at DESC, id DESC LIMIT 1",
        (artifact_id,),
    ).fetchone()
    return row["status"] if row is not None else None


def _has_any_evidence(conn: Any, artifact_id: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM evidence_records WHERE artifact_id = ? LIMIT 1",
        (artifact_id,),
    ).fetchone()
    return row is not None


def compute_evidence_level(conn: Any, artifact_id: str) -> str:
    """Return the Evidence Level for one artifact (design §9.2).

    This is the single server-side calculator shared by the Artifact API,
    detail and UI.  It reads only the rebuildable SQLite projection.
    """
    if (_has_active_verified_path(conn, artifact_id, "platform-built")
            and latest_fixed_policy_status(conn, artifact_id) == "verified"):
        return "L3"
    if (_has_active_verified_path(conn, artifact_id, "vendor-signed")
            or _has_active_verified_path(conn, artifact_id, "upstream-mirrored")):
        return "L2"
    if _has_any_evidence(conn, artifact_id):
        return "L1"
    return "L0"


# ---------------------------------------------------------------------------
# Verified origin-path projection (display-only, bounded, safe fields)
# ---------------------------------------------------------------------------

def _enrich_verified_path(
    conn: Any,
    path_type: str,
    source_record_id: str,
) -> dict[str, Any] | None:
    """Attach type-specific, non-secret display fields to a verified path.

    Returns ``None`` when the source record is missing (never guesses).
    The vendor record is the cryptographically-verified identity source; the
    upstream declaration is the user-declared + digest-verified source; the
    source link is the trusted platform build relationship.
    """
    if path_type == "vendor-signed":
        row = conn.execute(
            "SELECT vendor_id, vendor_key_id, public_key_sha256, "
            "       signature_kind, referrer_digest, verification_record_id "
            "FROM vendor_signature_verifications WHERE id = ?",
            (source_record_id,),
        ).fetchone()
        if row is None:
            return None
        return {
            "type": "vendor-signed",
            "vendorId": row["vendor_id"],
            "vendorKeyId": row["vendor_key_id"],
            "publicKeySha256": row["public_key_sha256"],
            "signatureKind": row["signature_kind"],
            "referrerDigest": row["referrer_digest"],
            "verificationRecordId": row["verification_record_id"],
        }
    if path_type == "upstream-mirrored":
        row = conn.execute(
            "SELECT upstream_id, source_registry, source_repository, "
            "       source_digest "
            "FROM upstream_origin_declarations WHERE id = ?",
            (source_record_id,),
        ).fetchone()
        if row is None:
            return None
        return {
            "type": "upstream-mirrored",
            "upstreamId": row["upstream_id"],
            "sourceRegistry": row["source_registry"],
            "sourceRepository": row["source_repository"],
            "sourceDigest": row["source_digest"],
        }
    if path_type == "platform-built":
        row = conn.execute(
            "SELECT source_repository_uri, commit_sha, link_source, "
            "       link_status, evidence_record_id, verification_record_id "
            "FROM source_artifact_links WHERE id = ?",
            (source_record_id,),
        ).fetchone()
        if row is None:
            return None
        return {
            "type": "platform-built",
            "sourceRepositoryUri": row["source_repository_uri"],
            "commitSha": row["commit_sha"],
            "linkSource": row["link_source"],
            "linkStatus": row["link_status"],
            "evidenceRecordId": row["evidence_record_id"],
            "verificationRecordId": row["verification_record_id"],
        }
    return None


def load_active_verified_paths(
    conn: Any,
    artifact_id: str,
    *,
    limit: int = _MAX_VERIFIED_PATHS,
) -> list[dict[str, Any]]:
    """Return all active ``verified`` origin paths for one artifact.

    The result is bounded (``limit`` ≤ 32), deterministically ordered
    (``last_seen_at DESC, id DESC``) and contains only non-secret display
    fields.  It is used by the Artifact API/UI and the Evidence Profile.
    """
    if limit < 1 or limit > _MAX_VERIFIED_PATHS:
        limit = _MAX_VERIFIED_PATHS
    rows = conn.execute(
        "SELECT id, path_type, source_record_id, last_verified_at, "
        "       last_seen_at "
        "FROM artifact_origin_paths "
        "WHERE artifact_id = ? AND status = 'verified' AND active = 1 "
        "ORDER BY last_seen_at DESC, id DESC LIMIT ?",
        (artifact_id, limit),
    ).fetchall()
    paths: list[dict[str, Any]] = []
    for row in rows:
        detail = _enrich_verified_path(
            conn, row["path_type"], row["source_record_id"])
        if detail is None:
            continue
        detail["verifiedAt"] = row["last_verified_at"]
        paths.append(detail)
    return paths


def compute_primary_vendor(
    conn: Any,
    artifact_id: str,
    *,
    display_names: dict[str, str] | None = None,
) -> dict[str, Any] | None:
    """Return the stable display vendor for an artifact, or None.

    The primary vendor is the lexicographically-first vendor ID among all
    currently-active verified vendor paths (design §3.3).  It is purely a
    stable display choice and does NOT mean that vendor is more trusted than
    any other verified vendor.
    """
    rows = conn.execute(
        "SELECT v.vendor_id, v.public_key_sha256 "
        "FROM artifact_origin_paths p "
        "JOIN vendor_signature_verifications v ON v.id = p.source_record_id "
        "WHERE p.artifact_id = ? AND p.path_type = 'vendor-signed' "
        "  AND p.status = 'verified' AND p.active = 1 "
        "ORDER BY v.vendor_id, v.public_key_sha256, v.id LIMIT 1",
        (artifact_id,),
    ).fetchall()
    if not rows:
        return None
    names = display_names or {}
    return {
        "id": rows[0]["vendor_id"],
        "displayName": names.get(rows[0]["vendor_id"], ""),
        "publicKeySha256": rows[0]["public_key_sha256"],
    }


def _vendor_signer_state(conn: Any, artifact_id: str) -> str | None:
    """Derive the display-only vendor signer state for an artifact.

    Aggregation contract (structural-review P2-1 — fail-closed state
    separation):

    - ``verified``        — at least one currently-active verified vendor
                            signature;
    - ``execution_error`` — no verified signature AND any currently-active
                            verification attempt did not form a decision
                            (incomplete scan / key error / snapshot change).
                            An execution error must never be hidden behind a
                            plain unknown-signer state;
    - ``unknown_signer``  — no verified signature and NO execution error: every
                            currently-active attempt formed a rejection, so the
                            signature is present but no configured vendor key
                            verified it (aggregate — never a fabricated vendor
                            ID, design §7);
    - ``None``            — no active vendor verification attempt at all.

    ``verified`` outranks everything; ``execution_error`` outranks
    ``unknown_signer`` so a mix of rejections and no-decisions is surfaced as
    an execution error rather than a definitive negative.
    """
    rows = conn.execute(
        "SELECT status FROM vendor_signature_verifications "
        "WHERE artifact_id = ? AND active = 1",
        (artifact_id,),
    ).fetchall()
    statuses = {r["status"] for r in rows}
    if not statuses:
        return None
    if "verified" in statuses:
        return "verified"
    if "execution_error" in statuses:
        return "execution_error"
    if "rejected" in statuses:
        return "unknown_signer"
    return None


def count_active_verified_paths(conn: Any, artifact_id: str) -> int:
    """Return the COMPLETE active verified path count for one artifact.

    Independent ``COUNT(*)`` (structural-review P2-2) — never the length of a
    bounded list, so the API can report the true total even when more than
    ``_MAX_VERIFIED_PATHS`` verified paths exist.
    """
    row = conn.execute(
        "SELECT COUNT(*) AS n FROM artifact_origin_paths "
        "WHERE artifact_id = ? AND status = 'verified' AND active = 1",
        (artifact_id,),
    ).fetchone()
    return int(row["n"]) if row is not None else 0


def compute_evidence_snapshot(
    conn: Any,
    artifact_id: str,
    *,
    display_names: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Return the full Phase 6 display snapshot for one artifact.

    The snapshot is a server-side derivation (design §9.2): the level, the
    bounded active verified paths and ``promotionAllowed=False``.  The Artifact
    API and detail reuse this so the level can never diverge between views.

    ``verifiedPathCount`` is the complete count; ``verifiedPathsTruncated``
    tells the client when the bounded ``verifiedOriginPaths`` list is a
    truncated sample (structural-review P2-2).
    """
    verified_paths = load_active_verified_paths(conn, artifact_id)
    verified_count = count_active_verified_paths(conn, artifact_id)
    return {
        "evidenceLevel": compute_evidence_level(conn, artifact_id),
        "verifiedOriginPaths": verified_paths,
        "verifiedPathCount": verified_count,
        "verifiedPathsTruncated": verified_count > len(verified_paths),
        "primaryVendor": compute_primary_vendor(
            conn, artifact_id, display_names=display_names),
        "vendorSignerState": _vendor_signer_state(conn, artifact_id),
        "promotionAllowed": False,
    }


def load_origin_path_history(
    conn: Any,
    artifact_id: str,
    *,
    limit: int,
    offset: int,
) -> tuple[list[dict[str, Any]], int]:
    """Return a bounded page of origin paths and the total history count.

    ``limit`` 1–100, ``offset`` 0–10000, ordered on the same row
    (``last_seen_at DESC, id DESC``).  Only safe, non-secret display fields are
    returned — never PEM, raw Cosign stdout/stderr, Registry credentials or
    complete malicious payloads.
    """
    if not 1 <= limit <= 100:
        limit = 50
    if offset < 0 or offset > 10000:
        offset = 0
    total = conn.execute(
        "SELECT COUNT(*) AS n FROM artifact_origin_paths WHERE artifact_id = ?",
        (artifact_id,),
    ).fetchone()["n"]
    rows = conn.execute(
        "SELECT id, path_type, status, source_record_id, reference_json, "
        "       active, first_verified_at, last_verified_at, last_seen_at "
        "FROM artifact_origin_paths "
        "WHERE artifact_id = ? "
        "ORDER BY last_seen_at DESC, id DESC LIMIT ? OFFSET ?",
        (artifact_id, limit, offset),
    ).fetchall()
    items: list[dict[str, Any]] = []
    for row in rows:
        detail = _enrich_verified_path(
            conn, row["path_type"], row["source_record_id"])
        ref_summary = ""
        try:
            ref = json.loads(row["reference_json"] or "{}")
            if isinstance(ref, dict) and ref:
                ref_summary = json.dumps(
                    ref, sort_keys=True, ensure_ascii=False)[:512]
        except (ValueError, TypeError):
            ref_summary = ""
        items.append({
            "id": row["id"],
            "pathType": row["path_type"],
            "status": row["status"],
            "active": bool(row["active"]),
            "detail": detail,
            "referenceSummary": ref_summary,
            "firstVerifiedAt": row["first_verified_at"],
            "lastVerifiedAt": row["last_verified_at"],
            "lastSeenAt": row["last_seen_at"],
        })
    return items, total
