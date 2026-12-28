"""
Origin multi-path maintenance and deterministic main-class recompute.

External-Origin Phase 6 (docs/design/trusted-vendor-offline-signature-
verification.md §8.4/§8.5 and §15 阶段 6).

The current ``artifact_origins`` row is a REBUILDABLE projection derived from
the active verified paths in ``artifact_origin_paths`` (platform-built /
vendor-signed / upstream-mirrored).  The deterministic priority is::

    platform-built verified
      > vendor-signed verified
      > upstream-mirrored verified
      > existing definitive rejected path (keep its actual class/status)
      > unknown-local

Rules honoured here (structural-review P1-1/P1-2):

- all active verified paths coexist — a main-class change never deletes them;
- path timestamps come from the AUTHORITATIVE source event, never from the
  recompute wall-clock: upstream paths use the declaration's
  ``declared_at``/``verified_at``; platform-built paths use the source link's
  ``observed_at``/``last_seen_at``; vendor paths use the VSV / verification
  record times.  A pure mirror recompute never advances ``last_verified_at`` —
  only a genuinely new, completed verification may;
- ``_write_current_origin`` is idempotent: when class/status/reference/reason
  and the Operation association are unchanged it writes nothing and returns
  ``False``, so ``observed_at`` is never advanced by an unrelated recompute;
- the current upstream main path keeps the Operation FK of its declaration
  (``created_by_operation_id``), so a verify-upstream write is not erased by a
  later recompute; vendor/platform switch to a no-Operation path or the
  platform link's own ``created_by_operation_id``;
- ``external-imported`` / ``manual-imported`` are operator decisions and are
  never silently reclassified; when an active verified path conflicts with a
  protected class, a stable, bounded, idempotent DQ is emitted so the operator
  sees the suppressed stronger automatic evidence;
- a regular class (platform-built / vendor-signed / upstream-mirrored /
  unknown-local) can be upgraded or downgraded deterministically;
- legacy origins that predate the path table are preserved (no guessing);
- rejected / execution_error / inactive / expired keys never contribute to a
  verified main class; a definitive rejected upstream path keeps the current
  origin class/status instead of falling to unknown-local.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Any

from .shared import stable_id, utcnow
from .evidence_level import RECOMPUTEABLE_ORIGIN_CLASSES

# Max verified paths folded into the aggregate vendor reference (design §8.5).
_MAX_VENDOR_REFERENCE_PATHS = 32


# ---------------------------------------------------------------------------
# RFC3339 helpers (structural-review R3 P1-2A)
# ---------------------------------------------------------------------------

def parse_utc_rfc3339(value: Any) -> datetime | None:
    """Strictly parse a UTC RFC3339 timestamp.

    Accepts ``...Z`` and ``...+00:00`` (with or without fractional seconds),
    returns an aware UTC :class:`datetime`.  Returns ``None`` for anything
    unparseable, naive (no offset) or with a non-zero UTC offset — the project
    only writes UTC, so a non-UTC value is a contract violation and must fail
    closed (never silently compared by string order).
    """
    if not isinstance(value, str) or not value:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None or dt.utcoffset() != timedelta(0):
        return None
    return dt


def _require_utc_rfc3339(value: str, label: str) -> str:
    """Fail closed: return *value* when it is a valid UTC RFC3339 timestamp,
    otherwise raise ``ValueError`` (the caller's transaction rolls back)."""
    if parse_utc_rfc3339(value) is None:
        raise ValueError(f"invalid or non-UTC RFC3339 verification time for {label}")
    return value


def _later_iso(a: str | None, b: str | None) -> str | None:
    """Return the later of two RFC3339 timestamps by REAL time.

    ``None`` propagates when both are missing.  Uses strict UTC parsing (not
    lexicographic order, which is wrong for mixed ``Z`` / ``+00:00`` /
    fractional-second formats); an unparseable or non-UTC value raises so the
    caller's transaction fails closed (R3 P1-2A).
    """
    if a is None:
        return b
    if b is None:
        return a
    da = parse_utc_rfc3339(a)
    db = parse_utc_rfc3339(b)
    if da is None or db is None:
        raise ValueError("invalid or non-UTC RFC3339 verification time")
    return a if da >= db else b


def _upsert_path(
    conn: Any,
    path_id: str,
    artifact_id: str,
    path_type: str,
    status: str,
    source_record_id: str,
    reference_json: str,
    *,
    active: int = 1,
    first_verified_at: str | None = None,
    last_verified_at: str | None = None,
    last_seen_at: str | None = None,
) -> None:
    """Idempotently mirror one authoritative source fact into an origin path.

    *first_verified_at* / *last_verified_at* are the REAL verification times
    from the source event (declaration ``verified_at``, link verification
    record, VSV/verification record) — never the recompute wall-clock.  On an
    existing row, ``first_verified_at`` is preserved and ``last_verified_at``
    is only advanced when a genuinely newer authoritative fact is supplied
    (compared by real RFC3339 time); a pure mirror recompute therefore never
    moves the path's verification time.  A ``verified`` status with a missing
    or invalid verification time fails closed (``ValueError``) — the internal
    ``utcnow()`` guess is removed (R3 P1-2A).  ``last_seen_at`` defaults to the
    source observation time (constant per upstream declaration, link
    last_seen_at for platform).
    """
    if status == "verified":
        # Fail closed: verified paths require a real, valid UTC verification
        # time.  Never fabricate one from the recompute wall-clock.
        first_verified_at = _require_utc_rfc3339(
            first_verified_at or last_verified_at, "path first_verified_at")
        last_verified_at = _require_utc_rfc3339(
            last_verified_at or first_verified_at, "path last_verified_at")
    else:
        first_verified_at = None
        last_verified_at = None
    if last_seen_at is None:
        last_seen_at = utcnow()

    existing = conn.execute(
        "SELECT id, first_verified_at, last_verified_at "
        "FROM artifact_origin_paths WHERE id = ?",
        (path_id,),
    ).fetchone()
    if existing:
        eff_first = existing["first_verified_at"] or first_verified_at
        eff_last = _later_iso(existing["last_verified_at"], last_verified_at)
        conn.execute(
            "UPDATE artifact_origin_paths SET "
            "status = ?, reference_json = ?, active = ?, "
            "first_verified_at = ?, last_verified_at = ?, last_seen_at = ? "
            "WHERE id = ?",
            (status, reference_json, active, eff_first, eff_last,
             last_seen_at, path_id),
        )
    else:
        conn.execute(
            "INSERT INTO artifact_origin_paths "
            "(id, artifact_id, path_type, status, source_record_id, "
            "reference_json, active, first_verified_at, last_verified_at, "
            "last_seen_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (path_id, artifact_id, path_type, status, source_record_id,
             reference_json, active, first_verified_at, last_verified_at,
             last_seen_at),
        )


# ---------------------------------------------------------------------------
# Platform-built paths — backed by verified source_artifact_links
# ---------------------------------------------------------------------------

def precise_provenance_time(
    conn: Any, operation_id: str, artifact_id: str, evidence_id: str,
) -> str | None:
    from .dsse_parser import SLSA_PREDICATE

    proof = conn.execute(
        """SELECT v.status, v.verified_at FROM evidence_verification_records v
           JOIN operations o ON o.id=v.operation_id
           JOIN evidence_records e ON e.id=v.evidence_id AND e.artifact_id=v.artifact_id
           WHERE o.id=? AND o.operation_type='verify-evidence'
             AND o.status='succeeded' AND o.target_kind='evidence' AND o.target_id=v.artifact_id
             AND v.artifact_id=? AND v.evidence_id=? AND e.predicate_type=?
             AND v.kind='external-bundle' AND v.attempt_scope='single'
           ORDER BY v.created_at DESC, v.id DESC LIMIT 1""",
        (operation_id, artifact_id, evidence_id, SLSA_PREDICATE),
    ).fetchone()
    return proof["verified_at"] if proof and proof["status"] == "verified" else None


def sync_platform_built_paths(
    conn: Any,
    artifact_id: str,
    *,
    now: str | None = None,
    data_quality_issues: list[dict[str, Any]] | None = None,
    target_key: str = "",
    collector: str = "origin-recompute",
) -> None:
    """Mirror every *verified* trusted source link into a platform-built path.

    Each verified ``source_artifact_links`` row whose ``link_source`` is in the
    trusted set produces one active verified platform-built path; any existing
    platform-built path whose link is no longer verified is deactivated.  This
    is what makes the deterministic recompute able to *demote* a platform-built
    origin when the underlying Commit↔Digest relationship is revoked.

    Path times use the REAL verification event (R2 P1-1a), and a verification
    record only authorizes the link when its identity binding is consistent
    (R3 P1-1):
    - a link with a ``verification_record_id`` creates/keeps an active verified
      path ONLY when the record is ``fixed-policy`` + ``status='verified'`` +
      same ``artifact_id`` + consistent evidence binding;
    - ``trusted-build-result`` links are created verified by the managed
      Link-D Operation and carry no verification record; their authoritative
      write event is the link's ``observed_at`` (the explicit Link-D
      exception);
    - precise SLSA links bind their verification Operation and Evidence;
    - any other *verified* evidence link WITHOUT a verification record, or with
      a record that fails the binding checks, fails closed: no verified path is
      created and a stable, bounded, idempotent DQ is recorded — distinguishable
      ``_missing`` (no record) vs ``_invalid`` (record present but not
      authorizing).  An existing active path whose binding becomes invalid is
      deactivated in the same recompute so the origin/L3 downgrades.
    ``last_seen_at`` mirrors the source link's real re-observation.
    """
    from .imports import (
        PLATFORM_BUILT_LINK_SOURCES,
        _source_link_origin_reference,
    )

    def _evidence_binding_ok(link_evidence_id: Any, vr_evidence_id: Any) -> bool:
        """A verification authorizes a link when it covers the same evidence.

        Mirrors the importer's ``_verification_matches``: an artifact-level
        verification (``vr.evidence_id IS NULL``) covers every evidence of the
        artifact; a specific verification must match the link's evidence.  A
        non-evidence link (no evidence_record_id) can only be authorized by an
        artifact-level verification.
        """
        if link_evidence_id is None:
            return vr_evidence_id is None
        return vr_evidence_id is None or vr_evidence_id == link_evidence_id

    if now is None:
        now = utcnow()
    placeholders = ",".join("?" for _ in PLATFORM_BUILT_LINK_SOURCES)
    links = conn.execute(
        f"SELECT l.id, l.artifact_id, l.source_repository_uri, "
        f"l.source_revision_id, l.commit_sha, "
        f"l.digest_hex AS art_digest_hex, l.artifact_repository_uri, "
        f"l.build_run_id, l.provider, l.external_run_id, l.attempt, "
        f"l.link_source, l.link_status, l.link_reason, l.evidence_record_id, "
        f"l.verification_record_id, l.created_by_operation_id, l.observed_at, l.last_seen_at, "
        f"vr.status AS vr_status, "
        f"vr.verification_kind AS vr_kind, "
        f"vr.artifact_id AS vr_artifact_id, "
        f"vr.evidence_id AS vr_evidence_id, "
        f"vr.verified_at AS vr_verified_at "
        f"FROM source_artifact_links l "
        f"LEFT JOIN verification_records vr ON vr.id = l.verification_record_id "
        f"WHERE l.artifact_id = ? AND l.link_status = 'verified' "
        f"  AND l.link_source IN ({placeholders})",
        (artifact_id, *sorted(PLATFORM_BUILT_LINK_SOURCES)),
    ).fetchall()
    verified_link_ids: set[str] = set()
    for link in links:
        link_source = link["link_source"]
        verification_time: str | None = None
        dq_code: str | None = None
        if link["verification_record_id"] is None:
            if link_source == "trusted-build-result":
                # Managed Link-D write created the link verified; its observed_at
                # is the authoritative write event (explicit Link-D exception).
                verification_time = link["observed_at"]
            elif link_source == "slsa-provenance" and link["created_by_operation_id"]:
                verification_time = precise_provenance_time(
                    conn, link["created_by_operation_id"], artifact_id, link["evidence_record_id"])
                if not verification_time:
                    dq_code = "platform_link_verification_record_invalid"
            else:
                dq_code = "platform_link_verification_record_missing"
        else:
            binding_ok = (
                link["vr_kind"] == "fixed-policy"
                and link["vr_status"] == "verified"
                and link["vr_artifact_id"] == link["artifact_id"]
                and _evidence_binding_ok(
                    link["evidence_record_id"], link["vr_evidence_id"])
            )
            if binding_ok and link["vr_verified_at"] is not None:
                verification_time = link["vr_verified_at"]
            else:
                dq_code = "platform_link_verification_record_invalid"
        if verification_time is None:
            # Fail closed (R2 P1-1a / R3 P1-1): do not guess a verification time
            # or create a verified path; record a distinguishable DQ.
            verified_link_ids.discard(link["id"])
            if data_quality_issues is not None:
                data_quality_issues.append({
                    "collector": collector,
                    "target_key": target_key or "",
                    "resource_kind": "artifact_origin",
                    "external_ref": artifact_id,
                    "issue_code": dq_code or (
                        "platform_link_verification_record_missing"),
                    "message": (
                        f"artifact {artifact_id[:16]}... verified "
                        f"'{link_source}' source link {link['id'][:16]}... "
                        + ("has an invalid verification-record binding; "
                           "platform-built path not created"
                           if dq_code == "platform_link_verification_record_invalid"
                           else "has no verification record; "
                                "platform-built path not created")
                    ),
                })
            continue
        verified_link_ids.add(link["id"])
        path_id = stable_id("aop", f"{artifact_id}|platform-built|{link['id']}")
        ref = json.dumps(
            _source_link_origin_reference(link),
            sort_keys=True, ensure_ascii=False)
        _upsert_path(
            conn, path_id, artifact_id, "platform-built", "verified",
            link["id"], ref,
            first_verified_at=verification_time,
            last_verified_at=verification_time,
            last_seen_at=link["last_seen_at"],
        )
    rows = conn.execute(
        "SELECT id, source_record_id FROM artifact_origin_paths "
        "WHERE artifact_id = ? AND path_type = 'platform-built' AND active = 1",
        (artifact_id,),
    ).fetchall()
    for row in rows:
        if row["source_record_id"] not in verified_link_ids:
            conn.execute(
                "UPDATE artifact_origin_paths SET active = 0, last_seen_at = ? "
                "WHERE id = ?",
                (now, row["id"]),
            )


# ---------------------------------------------------------------------------
# Upstream-mirrored paths — backed by append-only upstream declarations
# ---------------------------------------------------------------------------

def _upstream_path_reference(decl: Any) -> dict[str, Any]:
    """Build the digest-presence reference for one upstream declaration path."""
    ref: dict[str, Any] = {
        "source_registry": decl["source_registry"],
        "source_repository": decl["source_repository"],
        "source_digest": decl["source_digest"],
        "origin_verification_method": "registry-digest-presence",
        "trusted_source_policy": decl["upstream_id"],
        "source_declaration": {
            "method": decl["declaration_method"],
            "actor_type": decl["actor_type"],
            "actor_id": decl["actor_id"],
            "authentication_method": decl["authentication_method"],
            "operation_id": decl["operation_id"],
            "declaration_audit_id": decl["id"],
        },
        "upstream_config_sha256": decl["upstream_config_sha256"],
    }
    if decl["verified_at"]:
        ref["origin_verified_at"] = decl["verified_at"]
    return ref


def sync_upstream_paths(
    conn: Any,
    artifact_id: str,
    *,
    now: str | None = None,
) -> None:
    """Mirror every append-only upstream declaration into an upstream path.

    A verified or rejected declaration is definitive and therefore ``active``;
    an ``execution_error`` declaration proves nothing and is kept inactive so
    it can never contribute to a main class or an Evidence Level.

    Path times are the declaration's authoritative facts: ``verified_at`` for
    first/last verified and ``declared_at`` for last seen — both are immutable
    per declaration, so a pure mirror recompute never advances the path times
    (structural-review P1-1).
    """
    if now is None:
        now = utcnow()
    decls = conn.execute(
        "SELECT id, operation_id, upstream_id, upstream_config_sha256, "
        "       source_registry, source_repository, source_digest, "
        "       declaration_method, inference_method, actor_type, actor_id, "
        "       authentication_method, verification_status, "
        "       verification_reason, manifest_sha256, declared_at, verified_at "
        "FROM upstream_origin_declarations WHERE artifact_id = ? "
        "ORDER BY declared_at, id",
        (artifact_id,),
    ).fetchall()
    for decl in decls:
        path_id = stable_id("aop", f"{artifact_id}|upstream-mirrored|{decl['id']}")
        status = decl["verification_status"]
        active = 1 if status in ("verified", "rejected") else 0
        ref = json.dumps(
            _upstream_path_reference(decl), sort_keys=True, ensure_ascii=False)
        _upsert_path(
            conn, path_id, artifact_id, "upstream-mirrored", status,
            decl["id"], ref, active=active,
            first_verified_at=decl["verified_at"],
            last_verified_at=decl["verified_at"],
            last_seen_at=decl["declared_at"],
        )


# ---------------------------------------------------------------------------
# Vendor reference aggregation (shared with the discovery flow)
# ---------------------------------------------------------------------------

def _existing_vendor_display_names(
    conn: Any,
    artifact_id: str,
) -> dict[str, str]:
    """Return the currently-recorded vendor display names for an artifact.

    Used as a fallback so an unrelated recompute (which has no config access)
    never clears the recorded ``primary_vendor.display_name``.
    """
    row = conn.execute(
        "SELECT origin_reference_json FROM artifact_origins WHERE artifact_id = ?",
        (artifact_id,),
    ).fetchone()
    if row is None or not row["origin_reference_json"]:
        return {}
    try:
        ref = json.loads(row["origin_reference_json"])
    except (ValueError, TypeError):
        return {}
    if not isinstance(ref, dict):
        return {}
    pv = ref.get("primary_vendor")
    if isinstance(pv, dict) and isinstance(pv.get("id"), str):
        name = pv.get("display_name")
        if isinstance(name, str) and name:
            return {pv["id"]: name}
    return {}


def build_vendor_origin_reference(
    conn: Any,
    artifact_id: str,
    *,
    display_names: dict[str, str] | None = None,
    now: str | None = None,
) -> dict[str, Any] | None:
    """Build the aggregate ``vendor-signed`` origin reference (design §8.5).

    The primary vendor is the lexicographically-first currently-active verified
    vendor ID (stable display only); ``verified_paths`` is bounded (≤ 32) and
    stably ordered.  ``verified_at`` is the MAXIMUM real verification-record
    time computed by an independent scalar query over the FULL active verified
    vendor set (structural-review R2 supplement) — the 32 limit only bounds the
    ``verified_paths`` detail list, never the aggregate time.  No real
    ``verified_at`` means fail closed: ``None`` is returned (no verified
    reference is built and the recompute cannot promote to vendor-signed), so
    recompute wall-clock is never written as a verification time.
    ``display_names`` wins when supplied; otherwise the currently-recorded
    reference names are preserved so a recompute without config access cannot
    clear them.  Returns ``None`` when no active verified vendor path exists.
    """
    if now is None:
        now = utcnow()
    path_rows = conn.execute(
        "SELECT v.vendor_id, v.vendor_key_id, v.public_key_sha256, "
        "       v.signature_kind, v.referrer_digest, v.verification_record_id "
        "FROM artifact_origin_paths p "
        "JOIN vendor_signature_verifications v ON v.id = p.source_record_id "
        "WHERE p.artifact_id = ? AND p.path_type = 'vendor-signed' "
        "  AND p.status = 'verified' AND p.active = 1 "
        "ORDER BY v.vendor_id, v.referrer_digest, v.id "
        f"LIMIT {_MAX_VENDOR_REFERENCE_PATHS}",
        (artifact_id,),
    ).fetchall()
    if not path_rows:
        return None
    # Full-set aggregate MAX of real verification-record times by RFC3339
    # INSTANT (julianday, not TEXT lexicographic order — mixed Z/+00:00/
    # fractional formats have different string order), bounded in SQL so no
    # unbounded Python materialization is needed (R3 P1-2A).
    verified_at_row = conn.execute(
        "SELECT verified_at AS m FROM artifact_origin_paths p "
        "JOIN vendor_signature_verifications v ON v.id = p.source_record_id "
        "JOIN verification_records vr ON vr.id = v.verification_record_id "
        "WHERE p.artifact_id = ? AND p.path_type = 'vendor-signed' "
        "  AND p.status = 'verified' AND p.active = 1 "
        "  AND vr.verified_at IS NOT NULL "
        "  AND julianday(vr.verified_at) IS NOT NULL "
        "ORDER BY julianday(vr.verified_at) DESC, vr.id DESC LIMIT 1",
        (artifact_id,),
    ).fetchone()
    verified_at = verified_at_row["m"] if verified_at_row is not None else None
    if not verified_at:
        # Fail closed: never fabricate a verification time from wall-clock.
        return None
    names: dict[str, str] = _existing_vendor_display_names(conn, artifact_id)
    if display_names:
        names.update(display_names)
    primary_vendor_id = sorted({r["vendor_id"] for r in path_rows})[0]
    primary_key_sha = next(
        (r["public_key_sha256"] for r in path_rows
         if r["vendor_id"] == primary_vendor_id), "")
    return {
        "verification_method": "vendor-public-key-cosign",
        "primary_vendor": {
            "id": primary_vendor_id,
            "display_name": names.get(primary_vendor_id, ""),
            "public_key_sha256": primary_key_sha,
        },
        "verified_paths": [
            {
                "vendor_id": r["vendor_id"],
                "key_id": r["vendor_key_id"],
                "public_key_sha256": r["public_key_sha256"],
                "signature_kind": r["signature_kind"],
                "referrer_digest": r["referrer_digest"],
                "verification_record_id": r["verification_record_id"],
            }
            for r in path_rows
        ],
        "verified_at": verified_at,
    }


# ---------------------------------------------------------------------------
# Deterministic main-class recompute
# ---------------------------------------------------------------------------

def _strongest_active_verified_path(
    conn: Any,
    artifact_id: str,
) -> Any | None:
    """Return the single strongest active verified path (design §8.5)."""
    prio = "CASE path_type "
    for idx, cls in enumerate(("platform-built", "vendor-signed",
                               "upstream-mirrored")):
        prio += f"WHEN '{cls}' THEN {idx} "
    prio += "ELSE 99 END"
    row = conn.execute(
        f"SELECT id, path_type, source_record_id, reference_json "
        f"FROM artifact_origin_paths "
        f"WHERE artifact_id = ? AND status = 'verified' AND active = 1 "
        f"ORDER BY {prio}, last_seen_at DESC, id DESC LIMIT 1",
        (artifact_id,),
    ).fetchone()
    return row


def _source_operation_id(
    conn: Any,
    path_type: str,
    source_record_id: str,
) -> str | None:
    """Resolve the current-origin Operation FK from the winning path's source.

    - upstream-mirrored → the append-only declaration's ``operation_id``
      (so a verify-upstream write survives a later recompute, P1-1);
    - platform-built → the source link's ``created_by_operation_id`` (Link-D);
    - vendor-signed / unknown → NULL (background discovery, no Operation).
    """
    if path_type == "upstream-mirrored":
        row = conn.execute(
            "SELECT operation_id FROM upstream_origin_declarations WHERE id = ?",
            (source_record_id,),
        ).fetchone()
        return row["operation_id"] if row is not None else None
    if path_type == "platform-built":
        row = conn.execute(
            "SELECT created_by_operation_id FROM source_artifact_links "
            "WHERE id = ?",
            (source_record_id,),
        ).fetchone()
        return row["created_by_operation_id"] if row is not None else None
    return None


def _write_current_origin(
    conn: Any,
    artifact_id: str,
    current: Any,
    origin_class: str,
    status: str,
    reference_json: str,
    reason: str | None,
    *,
    observed_at: str,
    operation_id: str | None,
) -> bool:
    """Insert or update the single current ``artifact_origins`` projection.

    Idempotent (structural-review P1-1): when class/status/reference/reason and
    the Operation association are unchanged, nothing is written and ``False``
    is returned, so ``observed_at`` is never advanced by an unrelated recompute.
    ``created_by_operation_id`` is set explicitly from the winning path's source
    (never blindly NULLed).
    """
    if current is not None:
        if (current["origin_class"] == origin_class
                and current["origin_verification_status"] == status
                and current["origin_reference_json"] == reference_json
                and current["origin_verification_reason"] == reason
                and current["created_by_operation_id"] == operation_id):
            return False
        conn.execute(
            "UPDATE artifact_origins SET "
            "origin_class = ?, origin_reference_json = ?, "
            "origin_verification_status = ?, origin_verification_reason = ?, "
            "observed_at = ?, created_by_operation_id = ? "
            "WHERE artifact_id = ?",
            (origin_class, reference_json, status, reason, observed_at,
             operation_id, artifact_id),
        )
        return True
    origin_id = stable_id("ao", f"origin:{artifact_id}:{origin_class}")
    conn.execute(
        "INSERT INTO artifact_origins "
        "(id, artifact_id, origin_class, origin_reference_json, "
        " origin_verification_status, origin_verification_reason, observed_at, "
        " created_by_operation_id) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (origin_id, artifact_id, origin_class, reference_json, status,
         reason, observed_at, operation_id),
    )
    return True


def _emit_protected_class_dq(
    data_quality_issues: list[dict[str, Any]] | None,
    artifact_id: str,
    origin_class: str,
    path_type: str,
    target_key: str,
    collector: str = "origin-recompute",
) -> None:
    """Append a stable, bounded, idempotent DQ for a protected-class conflict.

    An operator-class origin (external-imported / manual-imported) coexists
    with an active verified path without being overwritten; the DQ makes the
    suppressed stronger automatic evidence visible (structural-review P1-2).
    Deduplication is handled by ``_upsert_data_quality_issue`` (same
    collector/target/resource/ref/code → occurrence_count++).
    """
    if data_quality_issues is None:
        return
    data_quality_issues.append({
        "collector": collector,
        "target_key": target_key or "",
        "resource_kind": "artifact_origin",
        "external_ref": artifact_id,
        "issue_code": "origin_recompute_preserved_operator_class",
        "message": (
            f"artifact {artifact_id[:16]}... has operator origin_class="
            f"'{origin_class}'; verified {path_type} path was not applied"
        ),
    })


def recompute_current_origin(
    conn: Any,
    artifact_id: str,
    *,
    now: str | None = None,
    data_quality_issues: list[dict[str, Any]] | None = None,
    target_key: str = "",
    display_names: dict[str, str] | None = None,
    collector: str = "origin-recompute",
) -> bool:
    """Deterministically recompute the current origin from the path table.

    Runs inside the caller's write transaction (after the vendor/upstream/
    platform writers).  Returns True only when the current origin projection
    actually changed (idempotent — P1-1).  DQ emission for operator-protected
    classes is performed here so Evidence discovery (which no longer calls the
    Link-C assign) still surfaces suppressed stronger automatic evidence.
    """
    if now is None:
        now = utcnow()

    sync_platform_built_paths(
        conn, artifact_id, now=now,
        data_quality_issues=data_quality_issues,
        target_key=target_key,
        collector=collector)
    sync_upstream_paths(conn, artifact_id, now=now)

    current = conn.execute(
        "SELECT id, origin_class, origin_verification_status, "
        "       origin_reference_json, origin_verification_reason, "
        "       created_by_operation_id "
        "FROM artifact_origins WHERE artifact_id = ?",
        (artifact_id,),
    ).fetchone()

    if (current is not None
            and current["origin_class"] in ("external-imported", "manual-imported")):
        strongest = _strongest_active_verified_path(conn, artifact_id)
        if strongest is not None:
            _emit_protected_class_dq(
                data_quality_issues, artifact_id, current["origin_class"],
                strongest["path_type"], target_key, collector)
        return False

    strongest = _strongest_active_verified_path(conn, artifact_id)
    if strongest is not None:
        path_type = strongest["path_type"]
        if path_type == "vendor-signed":
            ref = build_vendor_origin_reference(
                conn, artifact_id, display_names=display_names, now=now)
            if ref is None:
                return False
            reference_json = json.dumps(ref, sort_keys=True, ensure_ascii=False)
            reason = "verified vendor public-key signature"
        elif path_type == "platform-built":
            reference_json = strongest["reference_json"]
            reason = "verified platform source link"
        else:
            reference_json = strongest["reference_json"]
            reason = "verified upstream registry digest presence"
        # R2 P1-1b: ``observed_at`` records WHEN the current projection switched
        # (this recompute/terminal-transaction event), never the winning path's
        # historical verification time — source times stay in the path and the
        # origin reference.  The idempotent comparison below only writes on an
        # actual semantic change, so an unchanged recompute never advances it.
        operation_id = _source_operation_id(
            conn, path_type, strongest["source_record_id"])
        return _write_current_origin(
            conn, artifact_id, current, path_type, "verified",
            reference_json, reason, observed_at=now,
            operation_id=operation_id)

    # No active verified path: a definitive rejected upstream declaration keeps
    # the actual rejected class/status instead of falling to unknown-local.
    rejected = conn.execute(
        "SELECT p.reference_json, p.last_seen_at, d.verification_reason, "
        "       d.operation_id "
        "FROM artifact_origin_paths p "
        "LEFT JOIN upstream_origin_declarations d ON d.id = p.source_record_id "
        "WHERE p.artifact_id = ? AND p.path_type = 'upstream-mirrored' "
        "  AND p.status = 'rejected' AND p.active = 1 "
        "ORDER BY p.last_seen_at DESC, p.id DESC LIMIT 1",
        (artifact_id,),
    ).fetchone()
    if rejected is not None:
        reason = rejected["verification_reason"] or (
            "declared upstream repository does not contain this artifact digest")
        return _write_current_origin(
            conn, artifact_id, current, "upstream-mirrored", "rejected",
            rejected["reference_json"], reason,
            observed_at=now,
            operation_id=rejected["operation_id"])

    # A current definitive rejected projection is preserved as-is.
    if (current is not None
            and current["origin_verification_status"] == "rejected"):
        return False

    # An execution_error projection is an explicit "no decision was made"
    # state — never erase it or rewrite it to unknown-local (design §7/§8.3:
    # execution errors are not trust decisions and must stay visible).
    if (current is not None
            and current["origin_verification_status"] == "execution_error"):
        return False

    # Legacy origins that predate the path table are preserved — never guess
    # (design §8.4 "legacy completeness").  R4 P1: this preservation does NOT
    # apply to a ``platform-built/verified`` Origin with no validated platform
    # path.  platform-built must always be produced by an R3-validated active
    # path; a verified platform Origin that lost its path (or was never backed
    # by a valid one) is not a trustworthy legacy record and is downgraded.
    has_any_path = conn.execute(
        "SELECT 1 FROM artifact_origin_paths WHERE artifact_id = ? LIMIT 1",
        (artifact_id,),
    ).fetchone()
    if current is not None and not has_any_path:
        if (current["origin_class"] == "platform-built"
                and current["origin_verification_status"] == "verified"):
            return _write_current_origin(
                conn, artifact_id, current, "unknown-local", "not_applicable",
                json.dumps({"reason": "no-verified-origin-path"},
                           sort_keys=True),
                None, observed_at=now, operation_id=None)
        return False

    # Downgrade a regular class to unknown-local, or insert unknown-local for
    # artifacts with a populated (but entirely non-verified) path projection.
    # Artifacts with NO origin AND NO paths keep a NULL origin — the Harbor
    # sync assigns unknown-local, but a discovery with nothing to project must
    # not invent one.
    if current is not None:
        if current["origin_class"] in RECOMPUTEABLE_ORIGIN_CLASSES:
            return _write_current_origin(
                conn, artifact_id, current, "unknown-local", "not_applicable",
                json.dumps({"reason": "no-verified-origin-path"},
                           sort_keys=True),
                None, observed_at=now, operation_id=None)
        return False
    if not has_any_path:
        return False
    return _write_current_origin(
        conn, artifact_id, None, "unknown-local", "not_applicable",
        json.dumps({"reason": "no-verified-origin-path"}, sort_keys=True),
        None, observed_at=now, operation_id=None)
