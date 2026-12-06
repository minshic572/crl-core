"""
Evidence import module — Slice 4.

Handles:
- OCI discovery run lifecycle (begin/import/fail)
- Evidence record upsert (with object store integration)
- Verification record upsert
- OCI referrer record upsert
- Data quality issue and checkpoint management
- Idempotent recovery (object written but DB failed)
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from typing import Any, Callable

from . import database
from .dsse_parser import (
    LINK_A_REDACTED_EXTERNAL_REF,
    LINK_A_RESOURCE_KIND,
    ParsedEvidence,
    SIGNATURE_PROFILE_NOT_APPLICABLE,
    SIGNATURE_PROFILE_UNSIGNED,
    classify_signature_profile,
    is_link_a_dq,
    link_a_dq_external_ref_is_safe,
    link_a_dq_message,
    redact_link_a_dq_fields,
    sanitize_signature_identity,
)
from .shared import stable_id, utcnow


# ---------------------------------------------------------------------------
# Discovery run lifecycle
# ---------------------------------------------------------------------------

class DiscoveryScopeRevoked(Exception):
    """Terminal managed-scope revalidation failed inside the write transaction.

    ``code`` is a stable, non-sensitive error code.  Raised only after the
    ``BEGIN IMMEDIATE`` write transaction has begun and before any projection
    row is written, so the caller can mark the discovery run failed with a
    stable revoked state — never a success checkpoint and never a partial
    Evidence/Referrer/Verification/Link/Origin projection.
    """

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


def begin_discovery_run(
    db_path: str,
    run_id: str,
    target_key: str,
    artifact_id: str,
    repository_uri: str,
    digest_hex: str,
) -> None:
    """Insert a running oci_discovery_run."""
    with database.open_connection(db_path) as conn:
        with conn:
            conn.execute(
                "INSERT INTO oci_discovery_runs "
                "(id, target_key, artifact_id, repository_uri, digest_hex, "
                "status, started_at) "
                "VALUES (?, ?, ?, ?, ?, 'running', ?)",
                (run_id, target_key, artifact_id, repository_uri,
                 digest_hex, utcnow()),
            )


def fail_discovery_run(
    db_path: str,
    run_id: str,
    target_key: str,
    artifact_id: str,
    repository_uri: str,
    digest_hex: str,
    error_code: str,
    error_message: str,
) -> None:
    """Mark a discovery run as failed and update checkpoint error info."""
    with database.open_connection(db_path) as conn:
        with conn:
            conn.execute(
                "UPDATE oci_discovery_runs SET status = 'failed', "
                "finished_at = ?, error_code = ?, error_message = ? "
                "WHERE id = ?",
                (utcnow(), error_code, error_message[:1024], run_id),
            )
            conn.execute(
                "INSERT INTO oci_discovery_checkpoints "
                "(target_key, artifact_id, repository_uri, digest_hex, "
                "evidence_state, referrers_capability, legacy_fallback_state, "
                "last_attempt_at, last_error_code, last_error_message) "
                "VALUES (?, ?, ?, ?, 'unknown', 'unknown', 'not_attempted', "
                "?, ?, ?) "
                "ON CONFLICT(target_key) DO UPDATE SET "
                "last_attempt_at = excluded.last_attempt_at, "
                "last_error_code = excluded.last_error_code, "
                "last_error_message = excluded.last_error_message",
                (target_key, artifact_id, repository_uri, digest_hex,
                 utcnow(), error_code, error_message[:256]),
            )


# ---------------------------------------------------------------------------
# Evidence import transaction
# ---------------------------------------------------------------------------

def _release_evidence_object_leases(conn, evidence_entries) -> None:
    """Release-and-verify the discovery object write leases in the terminal
    transaction.  A missing lease means the cleaner may have reclaimed the
    object, so no evidence reference may commit (fail closed, design Z2)."""
    from .object_store import object_lease_release

    pairs: set[tuple[str, str]] = set()
    for ev in evidence_entries:
        if not isinstance(ev, dict):
            continue
        owner = ev.get("lease_owner")
        if not isinstance(owner, str) or not owner:
            continue
        for key in ("envelope_sha256", "statement_sha256"):
            digest = ev.get(key)
            if isinstance(digest, str) and digest:
                pairs.add((digest, owner))
    for digest, owner in sorted(pairs):
        if not object_lease_release(conn, digest, owner):
            raise DiscoveryScopeRevoked("object_lease_lost")


def complete_discovery_run(
    db_path: str,
    run_id: str,
    target_key: str,
    artifact_id: str,
    repository_uri: str,
    digest_hex: str,
    harbor_origin: str,
    # Discovery results.
    referrers_capability: str,
    legacy_fallback_state: str,
    referrers_pages_fetched: int,
    referrers_seen: int,
    manifests_fetched: int,
    blobs_fetched: int,
    # Evidence and referrer records.
    evidence_entries: list[dict[str, Any]],
    referrer_entries: list[dict[str, Any]],
    # Verification.
    verification_entry: dict[str, Any] | None,
    verifier_status: str | None,
    # Data quality.
    dq_entries: list[dict[str, Any]],
    # Counts.
    evidence_imported: int,
    records_quarantined: int,
    # Evidence state.
    evidence_state: str,
    # External-Origin Phase 5: vendor background scan result (design §6.2/§8).
    # When None the vendor feature is off (trusted_vendors empty) and nothing
    # vendor-related is written.
    vendor_scan: dict[str, Any] | None = None,
    # P1-D: transaction-capable terminal revalidation through the SAME injected
    # EvidenceTargetSource the engine used pre-network.  A callable receiving
    # the open write-transaction connection (inside ``BEGIN IMMEDIATE``) and
    # returning ``None`` when still authorized or a stable error code.  When
    # provided it REPLACES the Harbor-specific terminal revalidation (the
    # security boundary uses the injected TargetSource, never a Harbor
    # fallback).  When None (direct importer callers), the legacy Harbor
    # terminal revalidation is used for compatibility.
    terminal_revalidator: Callable[[sqlite3.Connection], str | None] | None = None,
) -> None:
    """Atomic transaction: terminal scope revalidation + evidence + referrers
    + verification + DQ + checkpoint + run.

    Phase G6-R1: the FINAL Artifact identity + effective managed-scope
    revalidation runs inside this same explicit ``BEGIN IMMEDIATE`` write
    transaction on the SAME connection, before any Evidence/Referrer/
    Verification/Link/Origin/checkpoint-success row is written.  A revoked or
    inconsistent scope raises :class:`DiscoveryScopeRevoked` (the whole batch
    is rolled back and no projection is written); the caller marks the run
    failed with a stable revoked state.

    P1-D: when ``terminal_revalidator`` is provided (the discovery-engine
    path) it is invoked with the open transaction connection and its stable
    error code (or ``None``) is used as the authorization outcome — the exact
    same injected EvidenceTargetSource contract the engine used before any
    network work.  The Harbor-specific revalidation is only a compatibility
    path for direct importer callers that have no injected TargetSource.

    On any other failure, the entire batch is rolled back.  Object store
    orphans (objects written pre-transaction) are intentionally preserved for
    future reconciliation.
    """
    with database.open_connection(db_path) as conn:
        # Phase G6-R1-R2: explicitly acquire the SQLite write lock with
        # BEGIN IMMEDIATE BEFORE the terminal revalidation.  `with conn:`
        # alone never starts a write transaction (the revalidation is all
        # SELECTs), which would leave a TOCTOU window between the recheck
        # and the first DML.
        conn.execute("BEGIN IMMEDIATE")
        try:
            # 0. One authoritative event time for the whole terminal work unit
            # (R3 P1-2B): captured once and reused for the origin recompute (and
            # DQ/run bookkeeping below), so no single unit mixes several
            # unrelated wall-clock reads.
            event_now = utcnow()

            # 0. Terminal revalidation on the same connection inside the write
            #    transaction.  This is the security boundary: the outer
            #    pre-check (a separate connection) only avoids wasted external
            #    calls and can never substitute for this check.  The discovery
            #    engine injects its SAME EvidenceTargetSource; direct importer
            #    callers keep the Harbor terminal revalidation.
            if terminal_revalidator is not None:
                _terminal_revalidator(conn, terminal_revalidator)
            else:
                _terminal_scope_revalidation(
                    conn,
                    artifact_id=artifact_id,
                    repository_uri=repository_uri,
                    digest_hex=digest_hex,
                )

            # 0b. Release the discovery object write leases on THIS terminal
            #     transaction before any evidence reference is written.  A
            #     missing lease means the object may be gone (fail closed).
            _release_evidence_object_leases(conn, evidence_entries)

            # 1. Upsert evidence records (+ Link-A source artifact links).
            pending_verified_links: list[str] = []
            touched_link_ids: list[str] = []
            for ev in evidence_entries:
                ev_id = _upsert_evidence_record(conn, ev)
                candidates = ev.get("source_candidates", [])
                if candidates:
                    verified_ids, touched_ids = _upsert_source_artifact_links(
                        conn,
                        artifact_id=ev.get("artifact_id", artifact_id),
                        repository_uri=ev.get("subject_uri", repository_uri),
                        digest_hex=ev.get("subject_digest_hex", digest_hex),
                        candidates=candidates,
                        evidence_id=ev_id,
                        verification_entry=verification_entry,
                        dq_entries=dq_entries,
                        dq_target_key=target_key,
                    )
                    pending_verified_links.extend(verified_ids)
                    touched_link_ids.extend(touched_ids)

            # 1b. Conservative retention (design §4.5): when a re-sync of this
            # artifact's evidence set no longer yields a source, only touch
            # last_seen_at on the surviving links — never delete them.
            if evidence_imported > 0:
                now = utcnow()
                if touched_link_ids:
                    placeholders = ",".join("?" for _ in touched_link_ids)
                    conn.execute(
                        "UPDATE source_artifact_links SET last_seen_at = ? "
                        f"WHERE artifact_id = ? AND id NOT IN ({placeholders})",
                        (now, artifact_id, *touched_link_ids),
                    )
                else:
                    conn.execute(
                        "UPDATE source_artifact_links SET last_seen_at = ? "
                        "WHERE artifact_id = ?",
                        (now, artifact_id),
                    )

            # 2. Upsert referrer records.
            for ref in referrer_entries:
                _upsert_referrer_record(conn, ref)

            # 3. Upsert verification record, then backfill verification_record_id
            # on links that were verified in this same batch.
            if verification_entry:
                _upsert_verification_record(conn, verification_entry)
                if pending_verified_links:
                    placeholders = ",".join("?" for _ in pending_verified_links)
                    conn.execute(
                        "UPDATE source_artifact_links SET verification_record_id = ? "
                        f"WHERE id IN ({placeholders}) AND link_status = 'verified'",
                        (verification_entry["id"], *pending_verified_links),
                    )

            # 4. External-Origin Phase 6: the deterministic main-class
            # recompute owns the current origin projection from the active
            # verified paths (design §8.5: platform-built > vendor-signed >
            # upstream-mirrored > definitive rejected > unknown-local).
            # ``sync_platform_built_paths`` mirrors every verified
            # source_artifact_links row into a platform-built path and
            # deactivates revoked ones, so a verified Commit↔Digest
            # relationship both promotes and can later demote the projection.
            # This replaces the Link-C ``assign_platform_built_origin_from_source_link``
            # call in the discovery flow: a regular class (upstream-mirrored /
            # vendor-signed) is now superseded by a verified platform path
            # instead of being silently preserved.

            # 4b. External-Origin Phase 5: vendor background verification is
            # written atomically here — inside the same BEGIN IMMEDIATE
            # transaction after the terminal scope revalidation (step 0), so a
            # revoked scope rolls the whole batch back (zero vendor trust
            # projections).  Verification rows, vendor_signature_verifications
            # rows, artifact_origin_paths, the active reconcile and the current
            # origin are all updated in this transaction.
            if vendor_scan is not None:
                _write_vendor_scan(
                    conn, artifact_id, vendor_scan,
                    data_quality_issues=dq_entries,
                    target_key=target_key,
                )

            # 4c. Final deterministic recompute (design §8.5).  After the
            # vendor scan (4b) has refreshed the path table, recompute the
            # single current origin projection from the active verified paths.
            # This is what allows a regular class to be *demoted* when its
            # backing path goes inactive (e.g. a removed/expired vendor key).
            # The captured terminal event time is reused so the origin switch
            # matches the same work-unit boundary (R3 P1-2B).
            from .origin_paths import recompute_current_origin
            recompute_current_origin(
                conn, artifact_id,
                data_quality_issues=dq_entries,
                target_key=target_key,
                now=event_now,
                display_names=(
                    vendor_scan.get("vendor_display_names", {})
                    if vendor_scan is not None else None
                ),
            )

            # 5. Upsert data quality issues.
            now = utcnow()
            dq_ids: set[str] = set()
            for dq in dq_entries:
                dq_id = _upsert_data_quality_issue(conn, dq, now)
                dq_ids.add(dq_id)

            # 6. Resolve old DQ issues for this target that weren't seen.
            _resolve_old_oci_dq_issues(conn, target_key, dq_ids, now)

            # 7. Upsert checkpoint.  A quarantined/partial Evidence
            # snapshot records the attempt WITHOUT advancing the success
            # timestamp (P2-C-03): only a clean run may claim success.
            _upsert_oci_checkpoint(
                conn, target_key, artifact_id, repository_uri, digest_hex,
                evidence_state, referrers_capability, legacy_fallback_state,
                run_id,
                record_success=(records_quarantined == 0),
            )

            # 8. Mark run succeeded/succeeded_with_warnings.
            has_warnings = records_quarantined > 0 or (
                verification_entry and verification_entry.get("status") == "execution_error"
            )
            if vendor_scan is not None:
                has_warnings = (
                    has_warnings
                    or vendor_scan.get("fatal") is not None
                    or any(
                        row.get("status") == "execution_error"
                        for row in vendor_scan.get("rows", [])
                    )
                )
            status = "succeeded_with_warnings" if has_warnings else "succeeded"
            conn.execute(
                "UPDATE oci_discovery_runs SET status = ?, finished_at = ?, "
                "referrers_pages_fetched = ?, referrers_seen = ?, "
                "manifests_fetched = ?, blobs_fetched = ?, "
                "evidence_imported = ?, records_quarantined = ?, "
                "verifier_status = ? "
                "WHERE id = ?",
                (status, now, referrers_pages_fetched, referrers_seen,
                 manifests_fetched, blobs_fetched, evidence_imported,
                 records_quarantined, verifier_status, run_id),
            )
            conn.commit()
        except BaseException:
            conn.rollback()
            raise



# ---------------------------------------------------------------------------
# Terminal managed-scope revalidation (Phase G6-R1 / P1-D)
# ---------------------------------------------------------------------------

def _terminal_revalidator(
    conn: sqlite3.Connection,
    revalidator: Callable[[sqlite3.Connection], str | None],
) -> None:
    """Invoke the injected transaction-capable revalidator on the open write
    transaction connection and convert its stable error code into the
    rollback signal the caller expects.

    ``revalidator`` is the SAME EvidenceTargetSource the engine used
    pre-network (:meth:`revalidate_in_transaction`); it runs on this
    connection inside ``BEGIN IMMEDIATE`` and returns ``None`` when the
    subject is still authorized or a stable code when revoked/drifted.  A
    non-``None`` code raises :class:`DiscoveryScopeRevoked` so the whole batch
    rolls back — no projection is ever written for a revoked scope.
    """
    code = revalidator(conn)
    if code is not None:
        raise DiscoveryScopeRevoked(code)


def _terminal_scope_revalidation(
    conn: sqlite3.Connection,
    *,
    artifact_id: str,
    repository_uri: str,
    digest_hex: str,
) -> None:
    """Re-validate the Artifact identity + authoritative scope membership on the
    same connection inside the write transaction.

    Uses the single production scope helper (:func:`crl.artifact_runtime
    .revalidate_artifact_runtime`).  Harbor origin / Application / visibility
    are NOT authorization inputs (W3): the only predicate is membership in
    ``scope_repositories``.  Raises :class:`DiscoveryScopeRevoked` with a stable
    code on any identity/scope inconsistency — never writes a partial
    projection.
    """
    from .artifact_runtime import ArtifactRuntimeError, revalidate_artifact_runtime
    try:
        revalidate_artifact_runtime(
            conn,
            artifact_id=artifact_id,
            claimed_repository_uri=repository_uri,
            claimed_digest_algorithm="sha256",
            claimed_digest_hex=digest_hex,
        )
    except ArtifactRuntimeError as exc:
        raise DiscoveryScopeRevoked(exc.code) from None


# ---------------------------------------------------------------------------
# Evidence record upsert
# ---------------------------------------------------------------------------

def _upsert_evidence_record(
    conn: sqlite3.Connection,
    entry: dict[str, Any],
) -> str | None:
    """Upsert an evidence record. Returns the evidence ID, or None on conflict."""
    ev_id = entry.get("id", stable_id("ev", entry.get("statement_sha256", utcnow())))

    existing = conn.execute(
        "SELECT id, observed_at FROM evidence_records "
        "WHERE artifact_id = ? AND predicate_type = ? "
        "AND producer_id = ? AND statement_sha256 = ?",
        (entry["artifact_id"], entry["predicate_type"],
         entry["producer_id"], entry["statement_sha256"]),
    ).fetchone()

    if existing:
        # Update last_seen_at, keep original observed_at.  Refresh the
        # signature profile too: migration 011 floors legacy rows with
        # 'not-applicable' because it cannot read the object store, so a
        # re-discovery of the same envelope must re-classify them.
        # Phase D: refresh the CRL Observation audit columns if the new
        # entry carries them (a re-run of the same generated evidence).
        conn.execute(
            "UPDATE evidence_records SET last_seen_at = ?, status = ?, "
            "signature_profile = ?, signature_identity = ?, "
            "crl_tool_name = COALESCE(?, crl_tool_name), "
            "crl_tool_version = COALESCE(?, crl_tool_version), "
            "crl_vuln_db_version = COALESCE(?, crl_vuln_db_version), "
            "crl_scan_db_ref = COALESCE(?, crl_scan_db_ref), "
            "crl_config_digest = COALESCE(?, crl_config_digest), "
            "crl_started_at = COALESCE(?, crl_started_at), "
            "crl_finished_at = COALESCE(?, crl_finished_at) "
            "WHERE id = ?",
            (utcnow(), entry.get("status", "discovered_unverified"),
             entry.get("signature_profile", SIGNATURE_PROFILE_NOT_APPLICABLE),
             entry.get("signature_identity"),
             entry.get("crl_tool_name"),
             entry.get("crl_tool_version"),
             entry.get("crl_vuln_db_version"),
             entry.get("crl_scan_db_ref"),
             entry.get("crl_config_digest"),
             entry.get("crl_started_at"),
             entry.get("crl_finished_at"),
             existing["id"]),
        )
        return existing["id"]
    else:
        conn.execute(
            "INSERT INTO evidence_records "
            "(id, artifact_id, application_id, subject_kind, subject_uri, "
            "subject_digest_algorithm, subject_digest_hex, predicate_type, "
            "producer_id, producer_name, producer_version, discovery_method, "
            "referrer_digest, referrer_media_type, "
            "envelope_sha256, envelope_size_bytes, envelope_storage_uri, "
            "statement_sha256, statement_size_bytes, statement_storage_uri, "
            "statement_media_type, observed_at, last_seen_at, status, "
            "summary_json, signature_profile, signature_identity, "
            "crl_tool_name, crl_tool_version, crl_vuln_db_version, "
            "crl_scan_db_ref, crl_config_digest, crl_started_at, crl_finished_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                ev_id,
                entry["artifact_id"],
                entry.get("application_id"),
                entry["subject_kind"],
                entry["subject_uri"],
                entry["subject_digest_algorithm"],
                entry["subject_digest_hex"],
                entry["predicate_type"],
                entry["producer_id"],
                entry.get("producer_name"),
                entry.get("producer_version"),
                entry["discovery_method"],
                entry.get("referrer_digest"),
                entry.get("referrer_media_type"),
                entry["envelope_sha256"],
                entry["envelope_size_bytes"],
                entry["envelope_storage_uri"],
                entry["statement_sha256"],
                entry["statement_size_bytes"],
                entry["statement_storage_uri"],
                entry["statement_media_type"],
                entry["observed_at"],
                entry["last_seen_at"],
                entry.get("status", "discovered_unverified"),
                entry["summary_json"],
                entry.get("signature_profile", SIGNATURE_PROFILE_NOT_APPLICABLE),
                entry.get("signature_identity"),
                entry.get("crl_tool_name"),
                entry.get("crl_tool_version"),
                entry.get("crl_vuln_db_version"),
                entry.get("crl_scan_db_ref"),
                entry.get("crl_config_digest"),
                entry.get("crl_started_at"),
                entry.get("crl_finished_at"),
            ),
        )
        return ev_id


# ---------------------------------------------------------------------------
# Source artifact link upsert (Link-A)
# ---------------------------------------------------------------------------

def _append_dq(
    dq_entries: list[dict[str, Any]],
    target_key: str,
    issue_code: str,
    external_ref: Any,
    message: str,
) -> None:
    """Append a source_artifact_link data-quality issue to *dq_entries*."""
    ref = external_ref if isinstance(external_ref, str) and external_ref else None
    dq_entries.append({
        "collector": "oci_evidence",
        "target_key": target_key,
        "resource_kind": "source_artifact_link",
        "external_ref": ref,
        "issue_code": issue_code,
        "message": message[:1024],
    })


def _verification_matches(
    verification_entry: dict[str, Any] | None,
    artifact_id: str,
    evidence_id: str | None,
) -> bool:
    """Return True when this batch's verification covers the current evidence.

    The verification record applies to a link only when the verifier returned
    ``verified`` for the *same artifact* and, when set, the *same evidence*.
    An artifact-level verification (evidence_id is None) covers every evidence
    record of the artifact in the same batch.
    """
    if not verification_entry:
        return False
    if verification_entry.get("status") != "verified":
        return False
    if verification_entry.get("artifact_id") != artifact_id:
        return False
    vev = verification_entry.get("evidence_id")
    if vev is not None and vev != evidence_id:
        return False
    return True


def _source_link_id(
    source_repository_uri: str,
    commit_sha: str,
    artifact_repository_uri: str,
    digest_hex: str,
    link_source: str,
) -> str:
    """Stable link ID per design §3.3 (link_status intentionally excluded)."""
    seed = (
        f"{source_repository_uri}|{commit_sha}|{artifact_repository_uri}|"
        f"{digest_hex}|{link_source}"
    )
    return stable_id("scl", seed)


TRUSTED_BUILD_LINK_SOURCES = frozenset({
    "slsa-provenance",
    "evidence-manifest",
    "trusted-build-result",
})

_BUILD_ATTRIBUTION_LINK_COLUMNS = (
    "id", "link_source", "evidence_record_id", "source_repository_uri",
    "commit_sha", "artifact_id", "artifact_repository_uri", "digest_hex",
    "build_run_id", "link_status", "provider", "external_run_id", "attempt",
    "source_revision_id",
)
_BUILD_ATTRIBUTION_BUILD_RUN_COLUMNS = (
    "id", "repository_id", "provider", "external_run_id", "attempt",
    "revision_id",
)
_BUILD_ATTRIBUTION_REVISION_COLUMNS = (
    "id", "repository_id", "commit_sha",
)
_BUILD_ATTRIBUTION_ARTIFACT_COLUMNS = (
    "id", "repository_uri", "digest_algorithm", "digest_hex",
)

BUILD_ATTRIBUTION_LOADER_FIELDS = {
    "link": frozenset(_BUILD_ATTRIBUTION_LINK_COLUMNS),
    "build_run": frozenset(_BUILD_ATTRIBUTION_BUILD_RUN_COLUMNS),
    "revision": frozenset(_BUILD_ATTRIBUTION_REVISION_COLUMNS),
    "artifact": frozenset(_BUILD_ATTRIBUTION_ARTIFACT_COLUMNS),
}

BUILD_ATTRIBUTION_COMPARED_FIELDS = frozenset({
    *(f"link.{column}" for column in _BUILD_ATTRIBUTION_LINK_COLUMNS
      if column != "link_status"),
    *(f"build_run.{column}" for column in _BUILD_ATTRIBUTION_BUILD_RUN_COLUMNS),
    *(f"revision.{column}" for column in _BUILD_ATTRIBUTION_REVISION_COLUMNS),
    *(f"artifact.{column}" for column in _BUILD_ATTRIBUTION_ARTIFACT_COLUMNS),
    "canonical_repository_uri",
    "stable_link_id",
})

BUILD_ATTRIBUTION_EXCLUDED_FIELDS = frozenset({
    "link.link_status",
    "build_run.status",
    "build_run.conclusion",
    "build_run.workflow_name",
    "build_run.started_at",
    "build_run.finished_at",
    "link.observed_at",
    "link.last_seen_at",
})


def build_attribution_relation(
    *,
    link_id: str,
    link_source: str,
    evidence_record_id: str | None,
    build_run_id: str,
    provider: str,
    external_run_id: str,
    attempt: int,
    revision_id: str,
    commit_sha: str,
    artifact_id: str,
    artifact_repository_uri: str,
    digest_hex: str,
) -> str:
    """Deterministic A3 attribution binding for one concrete Link.

    The binding covers the Link identity, BuildRun identity, Revision/Commit,
    Artifact reference and OCI Subject.  Mutable link/run display metadata
    (status, conclusion, workflow, times) is deliberately excluded.
    """
    payload = {
        "v": 1,
        "link_id": link_id,
        "link_source": link_source,
        "evidence_record_id": evidence_record_id or "",
        "build_run_id": build_run_id,
        "provider": provider,
        "external_run_id": external_run_id,
        "attempt": int(attempt),
        "revision_id": revision_id,
        "commit_sha": commit_sha,
        "artifact_id": artifact_id,
        "artifact_repository_uri": artifact_repository_uri,
        "digest_hex": digest_hex,
        "subject_repository_uri": artifact_repository_uri,
        "subject_digest_hex": digest_hex,
    }
    seed = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return "a3:" + hashlib.sha256(seed.encode("utf-8")).hexdigest()


def _find_build_run_id(
    conn: sqlite3.Connection,
    *,
    repository_id: str,
    provider: str,
    external_run_id: str,
    attempt: int,
) -> str | None:
    row = conn.execute(
        "SELECT id FROM build_runs WHERE repository_id = ? AND provider = ? "
        "AND external_run_id = ? AND attempt = ?",
        (repository_id, provider, external_run_id, attempt),
    ).fetchone()
    return row["id"] if row is not None else None


def load_build_attribution(
    conn: sqlite3.Connection,
    link_id: str,
) -> dict[str, Any] | None:
    """Load every row needed by the single attribution predicate."""
    link = conn.execute(
        "SELECT " + ", ".join(_BUILD_ATTRIBUTION_LINK_COLUMNS)
        + " FROM source_artifact_links WHERE id = ?",
        (link_id,),
    ).fetchone()
    if link is None or link["build_run_id"] is None:
        return None
    build_run = conn.execute(
        "SELECT " + ", ".join(_BUILD_ATTRIBUTION_BUILD_RUN_COLUMNS)
        + " FROM build_runs WHERE id = ?",
        (link["build_run_id"],),
    ).fetchone()
    if build_run is None or build_run["revision_id"] is None:
        return None
    revision = conn.execute(
        "SELECT " + ", ".join(_BUILD_ATTRIBUTION_REVISION_COLUMNS)
        + " FROM source_revisions WHERE id = ?",
        (build_run["revision_id"],),
    ).fetchone()
    artifact = conn.execute(
        "SELECT " + ", ".join(_BUILD_ATTRIBUTION_ARTIFACT_COLUMNS)
        + " FROM artifacts WHERE id = ?",
        (link["artifact_id"],),
    ).fetchone()
    repository = conn.execute(
        "SELECT canonical_uri FROM repositories WHERE id = ?",
        (build_run["repository_id"],),
    ).fetchone()
    if revision is None or artifact is None or repository is None:
        return None
    return {
        "link": link,
        "build_run": build_run,
        "revision": revision,
        "artifact": artifact,
        "canonical_repository_uri": repository["canonical_uri"],
    }


def build_attribution_matches(
    *,
    link: Any,
    build_run: Any,
    revision: Any,
    artifact: Any,
    canonical_repository_uri: str | None,
    expected: dict[str, Any] | None = None,
) -> bool:
    """Single complete-attribution predicate shared by every writer.

    The predicate compares the concrete Link identity, the canonical source
    Repository URI, Commit, Artifact reference, OCI subject, BuildRun identity
    and Revision.  Mutable display/run metadata is intentionally excluded.
    """
    if link is None or build_run is None or revision is None \
            or artifact is None or not canonical_repository_uri:
        return False
    if link["build_run_id"] != build_run["id"]:
        return False
    if link["provider"] != build_run["provider"]:
        return False
    if link["external_run_id"] != build_run["external_run_id"]:
        return False
    if link["attempt"] != build_run["attempt"]:
        return False
    if link["source_revision_id"] != build_run["revision_id"]:
        return False
    if build_run["revision_id"] != revision["id"]:
        return False
    if revision["repository_id"] != build_run["repository_id"]:
        return False
    if link["artifact_id"] != artifact["id"]:
        return False
    if link["artifact_repository_uri"] != artifact["repository_uri"]:
        return False
    if link["digest_hex"] != artifact["digest_hex"]:
        return False
    if artifact["digest_algorithm"] != "sha256":
        return False
    if link["source_repository_uri"] != canonical_repository_uri:
        return False
    if link["commit_sha"] != revision["commit_sha"]:
        return False
    if link["id"] != _source_link_id(
        link["source_repository_uri"], link["commit_sha"],
        link["artifact_repository_uri"], link["digest_hex"],
        link["link_source"],
    ):
        return False
    values = {
        "link_id": link["id"],
        "link_source": link["link_source"],
        "evidence_record_id": link["evidence_record_id"],
        "source_repository_uri": link["source_repository_uri"],
        "commit_sha": link["commit_sha"],
        "artifact_id": link["artifact_id"],
        "artifact_repository_uri": link["artifact_repository_uri"],
        "digest_hex": link["digest_hex"],
        "digest_algorithm": artifact["digest_algorithm"],
        "build_run_id": build_run["id"],
        "build_run_repository_id": build_run["repository_id"],
        "provider": build_run["provider"],
        "external_run_id": build_run["external_run_id"],
        "attempt": build_run["attempt"],
        "revision_id": revision["id"],
        "revision_repository_id": revision["repository_id"],
        "revision_commit_sha": revision["commit_sha"],
    }
    if expected:
        for key, value in expected.items():
            if values.get(key) != value:
                return False
    return True


def _append_build_dq(
    dq_entries: list[dict[str, Any]],
    target_key: str,
    issue_code: str,
    external_ref: Any,
    message: str,
    *,
    collector: str = "oci_evidence",
    resource_kind: str = "build_run",
) -> None:
    ref = external_ref if isinstance(external_ref, str) and external_ref else None
    dq_entries.append({
        "collector": collector,
        "target_key": target_key,
        "resource_kind": resource_kind,
        "external_ref": ref,
        "issue_code": issue_code,
        "message": message[:1024],
    })


def _ensure_verified_build_run(
    conn: sqlite3.Connection,
    *,
    repository_id: str,
    provider: str | None,
    external_run_id: Any,
    attempt: Any,
    revision_id: str | None,
    dq_entries: list[dict[str, Any]],
    dq_target_key: str,
    dq_collector: str = "oci_evidence",
    dq_resource_kind: str = "build_run",
) -> str | None:
    """Return the BuildRun ID for a complete verified run identity.

    Creates a ``status='unknown'`` BuildRun when none exists.  A run identity
    without a provider, external run ID, positive attempt or Revision yields no
    BuildRun (attempt is never defaulted).  When the BuildRun already carries a
    different non-empty Revision, the first Revision stays fixed, the conflict
    is recorded and no attribution is returned.
    """
    if not isinstance(provider, str) or not provider:
        return None
    if not isinstance(external_run_id, str) or not external_run_id:
        return None
    if isinstance(attempt, bool) or not isinstance(attempt, int) or attempt < 1:
        return None
    if not isinstance(revision_id, str) or not revision_id:
        return None

    existing = conn.execute(
        "SELECT id, revision_id FROM build_runs "
        "WHERE repository_id = ? AND provider = ? "
        "AND external_run_id = ? AND attempt = ?",
        (repository_id, provider, external_run_id, attempt),
    ).fetchone()
    if existing is not None:
        existing_revision = existing["revision_id"]
        if existing_revision is not None and existing_revision != revision_id:
            _append_build_dq(
                dq_entries, dq_target_key, "build_run_revision_conflict",
                external_run_id,
                "verified Commit does not match the BuildRun's fixed Revision",
                collector=dq_collector,
                resource_kind=dq_resource_kind,
            )
            return None
        if existing_revision is None:
            conn.execute(
                "UPDATE build_runs SET revision_id = ? WHERE id = ?",
                (revision_id, existing["id"]),
            )
        return existing["id"]

    build_id = stable_id(
        "build",
        f"{repository_id}:{provider}:{external_run_id}:{attempt}",
    )
    conn.execute(
        "INSERT INTO build_runs (id, repository_id, revision_id, provider, "
        "external_run_id, attempt, workflow_name, status, conclusion, "
        "started_at, finished_at) VALUES (?, ?, ?, ?, ?, ?, NULL, 'unknown', "
        "NULL, NULL, NULL)",
        (build_id, repository_id, revision_id, provider, external_run_id,
         attempt),
    )
    return build_id


def _write_build_artifact_marker(
    conn: sqlite3.Connection,
    link_id: str,
) -> bool:
    """Write the A3 marker for one verified, fully consistent Link."""
    loaded = load_build_attribution(conn, link_id)
    if loaded is None:
        return False
    link = loaded["link"]
    if link["link_status"] != "verified":
        return False
    if link["link_source"] not in TRUSTED_BUILD_LINK_SOURCES:
        return False
    if not build_attribution_matches(
        link=link,
        build_run=loaded["build_run"],
        revision=loaded["revision"],
        artifact=loaded["artifact"],
        canonical_repository_uri=loaded["canonical_repository_uri"],
    ):
        return False
    build_run = loaded["build_run"]
    revision = loaded["revision"]
    relation = build_attribution_relation(
        link_id=link["id"],
        link_source=link["link_source"],
        evidence_record_id=link["evidence_record_id"],
        build_run_id=build_run["id"],
        provider=build_run["provider"],
        external_run_id=build_run["external_run_id"],
        attempt=build_run["attempt"],
        revision_id=revision["id"],
        commit_sha=link["commit_sha"],
        artifact_id=link["artifact_id"],
        artifact_repository_uri=link["artifact_repository_uri"],
        digest_hex=link["digest_hex"],
    )
    conn.execute(
        "INSERT OR IGNORE INTO build_artifacts "
        "(build_run_id, artifact_id, relation) VALUES (?, ?, ?)",
        (build_run["id"], link["artifact_id"], relation),
    )
    return True


def _identity_complete(
    provider: Any,
    external_run_id: Any,
    attempt: Any,
    revision_id: Any,
) -> bool:
    return (
        isinstance(provider, str) and bool(provider)
        and isinstance(external_run_id, str) and bool(external_run_id)
        and isinstance(attempt, int) and not isinstance(attempt, bool)
        and attempt >= 1
        and isinstance(revision_id, str) and bool(revision_id)
    )


def _record_attribution_inconsistent(
    conn: sqlite3.Connection,
    link_id: str,
    dq_entries: list[dict[str, Any]],
    dq_target_key: str,
) -> None:
    loaded = load_build_attribution(conn, link_id)
    if loaded is not None and build_attribution_matches(
        link=loaded["link"],
        build_run=loaded["build_run"],
        revision=loaded["revision"],
        artifact=loaded["artifact"],
        canonical_repository_uri=loaded["canonical_repository_uri"],
    ):
        return
    link = conn.execute(
        "SELECT build_run_id FROM source_artifact_links WHERE id = ?",
        (link_id,),
    ).fetchone()
    if link is None or link["build_run_id"] is None:
        return
    _append_build_dq(
        dq_entries, dq_target_key,
        "build_run_attribution_inconsistent",
        link_id,
        "Link attribution does not match its referenced BuildRun/Revision/"
        "Artifact/Repository",
    )


def _upsert_link_row(
    conn: sqlite3.Connection,
    cand: dict[str, Any],
    artifact_id: str,
    repository_uri: str,
    digest_hex: str,
    *,
    source_revision_id: str | None,
    build_run_id: str | None,
    provider: str | None,
    link_status: str,
    link_reason: str | None,
    evidence_id: str | None,
    verification_record_id: str | None,
    now: str,
    created_by_operation_id: str | None = None,
    preserve_provenance: bool = False,
) -> str:
    """Idempotently upsert one source_artifact_links row. Returns the link ID."""
    link_id = _source_link_id(
        cand["source_repository_uri"], cand["commit_sha"],
        repository_uri, digest_hex, cand["link_source"],
    )
    existing = conn.execute(
        "SELECT link_status, link_reason, evidence_record_id, "
        "verification_record_id, source_revision_id, build_run_id, provider, "
        "external_run_id, attempt FROM source_artifact_links WHERE id = ?",
        (link_id,),
    ).fetchone()

    if existing:
        if preserve_provenance or (
            existing["link_status"] == "verified"
            and link_status == "not_verified"
        ):
            # A durable verified proof, its provenance pointers and its
            # attribution tuple stay unchanged; a conflicting or incomplete
            # re-verification only refreshes the observation time.
            conn.execute(
                "UPDATE source_artifact_links SET last_seen_at = ?, "
                "created_by_operation_id = ? WHERE id = ?",
                (now, created_by_operation_id, link_id),
            )
        else:
            allow_fill = existing["link_status"] != "verified" \
                if link_status != "verified" else True

            def _protected(column: str, incoming: Any) -> Any:
                current = existing[column]
                if current not in (None, ""):
                    return current
                return incoming if allow_fill else None

            conn.execute(
                "UPDATE source_artifact_links SET "
                "source_revision_id = ?, build_run_id = ?, provider = ?, "
                "external_run_id = ?, attempt = ?, link_status = ?, "
                "link_reason = ?, evidence_record_id = ?, "
                "verification_record_id = ?, last_seen_at = ?, "
                "created_by_operation_id = ? "
                "WHERE id = ?",
                (_protected("source_revision_id", source_revision_id),
                 _protected("build_run_id", build_run_id),
                 _protected("provider", provider),
                 _protected("external_run_id", cand.get("external_run_id")),
                 _protected("attempt", cand.get("attempt")),
                 link_status, link_reason, evidence_id,
                 verification_record_id, now, created_by_operation_id,
                 link_id),
            )
    else:
        conn.execute(
            "INSERT INTO source_artifact_links "
            "(id, source_repository_uri, commit_sha, source_revision_id, "
            "artifact_id, artifact_repository_uri, digest_hex, build_run_id, "
            "provider, external_run_id, attempt, link_source, link_status, "
            "link_reason, evidence_record_id, verification_record_id, "
            "observed_at, last_seen_at, created_by_operation_id) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (link_id, cand["source_repository_uri"], cand["commit_sha"],
             source_revision_id, artifact_id, repository_uri, digest_hex,
             build_run_id, provider, cand.get("external_run_id"),
             cand.get("attempt"), cand["link_source"], link_status,
             link_reason, evidence_id, verification_record_id,
             now, now, created_by_operation_id),
        )
    return link_id


def _upsert_source_artifact_links(
    conn: sqlite3.Connection,
    *,
    artifact_id: str,
    repository_uri: str,
    digest_hex: str,
    candidates: list[dict[str, Any]],
    evidence_id: str | None,
    verification_entry: dict[str, Any] | None,
    dq_entries: list[dict[str, Any]],
    dq_target_key: str,
) -> tuple[list[str], list[str]]:
    """Upsert source_artifact_links for the parsed candidates of one evidence.

    Runs inside the caller's transaction.  Identity columns always carry the
    current target artifact; conflicts only flow to ``link_reason`` and DQ.
    Never deletes existing rows.

    Returns ``(pending_verified, touched_ids)``:
    - *pending_verified* — link IDs whose link_status was set to ``verified``
      in this batch (for verification_record_id backfill);
    - *touched_ids* — every link ID upserted here (for §4.5 retention logic).
    """
    now = utcnow()
    verified_by_batch = _verification_matches(
        verification_entry, artifact_id, evidence_id,
    )
    pending_verified: list[str] = []
    touched_ids: list[str] = []

    # source_conflict detection: one digest referenced by multiple commits.
    commits_by_digest: dict[str, set[str]] = {}
    for cand in candidates:
        commits_by_digest.setdefault(str(cand.get("digest_hex", "")), set()).add(
            str(cand.get("commit_sha", ""))
        )

    for cand in candidates:
        try:
            # Rejected identity guard: never write a row whose identity
            # diverges from the current target artifact (design §4.2).
            if cand.get("digest_hex") != digest_hex or cand.get(
                "artifact_repository_uri"
            ) != repository_uri:
                link_id = _upsert_link_row(
                    conn, cand, artifact_id, repository_uri, digest_hex,
                    source_revision_id=None, build_run_id=None,
                    provider=cand.get("provider"),
                    link_status="rejected", link_reason="digest_mismatch",
                    evidence_id=evidence_id, verification_record_id=None,
                    now=now,
                )
                touched_ids.append(link_id)
                _append_dq(
                    dq_entries, dq_target_key, "digest_mismatch",
                    str(cand.get("digest_hex", ""))[:19],
                    "evidence subject/digest does not match the target artifact",
                )
                continue

            source_revision_id: str | None = None
            build_run_id: str | None = None
            link_reason: str | None = None
            preserve_provenance = False
            verified_candidate = False

            repo_row = conn.execute(
                "SELECT id, provider FROM repositories WHERE canonical_uri = ?",
                (cand["source_repository_uri"],),
            ).fetchone()
            provider = cand.get("provider") or (repo_row["provider"] if repo_row else None)

            if repo_row is None:
                link_reason = "unresolvable_source_commit"
                _append_dq(
                    dq_entries, dq_target_key, "unresolvable_source_commit",
                    cand["source_repository_uri"],
                    "source repository not found in repositories",
                )
            else:
                rev_row = conn.execute(
                    "SELECT id FROM source_revisions "
                    "WHERE repository_id = ? AND commit_sha = ?",
                    (repo_row["id"], cand["commit_sha"]),
                ).fetchone()
                if rev_row is None:
                    link_reason = "unresolvable_source_commit"
                    _append_dq(
                        dq_entries, dq_target_key, "unresolvable_source_commit",
                        cand["commit_sha"],
                        "commit not found in source_revisions",
                    )
                else:
                    source_revision_id = rev_row["id"]
                    run_id = cand.get("external_run_id")
                    attempt = cand.get("attempt")
                    verified_candidate = verified_by_batch
                    if verified_candidate:
                        incoming_complete = _identity_complete(
                            provider, run_id, attempt, source_revision_id)
                        link_id = _source_link_id(
                            cand["source_repository_uri"], cand["commit_sha"],
                            repository_uri, digest_hex, cand["link_source"],
                        )
                        existing_link = conn.execute(
                            "SELECT link_status, source_revision_id, "
                            "       build_run_id, provider, external_run_id, "
                            "       attempt FROM source_artifact_links "
                            "WHERE id = ?",
                            (link_id,),
                        ).fetchone()
                        incoming_build_run_id = (
                            _find_build_run_id(
                                conn,
                                repository_id=repo_row["id"],
                                provider=provider,
                                external_run_id=run_id,
                                attempt=attempt,
                            ) if incoming_complete else None
                        )
                        existing_has_attribution = (
                            existing_link is not None
                            and (
                                existing_link["build_run_id"] is not None
                                or existing_link["provider"] is not None
                                or existing_link["external_run_id"] is not None
                                or existing_link["attempt"] is not None
                            )
                        )
                        if not existing_has_attribution:
                            if incoming_complete:
                                build_run_id = _ensure_verified_build_run(
                                    conn,
                                    repository_id=repo_row["id"],
                                    provider=provider,
                                    external_run_id=run_id,
                                    attempt=attempt,
                                    revision_id=source_revision_id,
                                    dq_entries=dq_entries,
                                    dq_target_key=dq_target_key,
                                )
                        else:
                            conflict = (
                                not incoming_complete
                                or incoming_build_run_id is None
                            )
                            if not conflict:
                                loaded = load_build_attribution(conn, link_id)
                                expected = {
                                    "link_id": link_id,
                                    "link_source": cand["link_source"],
                                    "source_repository_uri":
                                        cand["source_repository_uri"],
                                    "commit_sha": cand["commit_sha"],
                                    "artifact_id": artifact_id,
                                    "artifact_repository_uri": repository_uri,
                                    "digest_hex": digest_hex,
                                    "digest_algorithm": "sha256",
                                    "build_run_id": incoming_build_run_id,
                                    "build_run_repository_id": repo_row["id"],
                                    "provider": provider,
                                    "external_run_id": run_id,
                                    "attempt": attempt,
                                    "revision_id": source_revision_id,
                                    "revision_repository_id": repo_row["id"],
                                    "revision_commit_sha": cand["commit_sha"],
                                }
                                if loaded is None or not build_attribution_matches(
                                    link=loaded["link"],
                                    build_run=loaded["build_run"],
                                    revision=loaded["revision"],
                                    artifact=loaded["artifact"],
                                    canonical_repository_uri=loaded[
                                        "canonical_repository_uri"],
                                    expected=expected,
                                ):
                                    conflict = True
                                    if loaded is not None and \
                                            loaded["revision"]["id"] \
                                            != source_revision_id:
                                        _append_build_dq(
                                            dq_entries, dq_target_key,
                                            "build_run_revision_conflict",
                                            str(run_id or "")[:64],
                                            "verified Commit does not match "
                                            "the BuildRun's fixed Revision",
                                        )
                            if conflict:
                                preserve_provenance = True
                                build_run_id = existing_link["build_run_id"]
                                _append_build_dq(
                                    dq_entries, dq_target_key,
                                    "build_run_attribution_conflict",
                                    str(run_id or "")[:64],
                                    "verified run identity is incomplete or "
                                    "conflicts with the durable Link "
                                    "attribution",
                                )
                            else:
                                build_run_id = _ensure_verified_build_run(
                                    conn,
                                    repository_id=repo_row["id"],
                                    provider=provider,
                                    external_run_id=run_id,
                                    attempt=attempt,
                                    revision_id=source_revision_id,
                                    dq_entries=dq_entries,
                                    dq_target_key=dq_target_key,
                                )
                    elif provider and run_id and attempt is not None:
                        br_row = conn.execute(
                            "SELECT id FROM build_runs WHERE repository_id = ? "
                            "AND provider = ? AND external_run_id = ? AND attempt = ?",
                            (repo_row["id"], provider, run_id, attempt),
                        ).fetchone()
                        if br_row is not None:
                            build_run_id = br_row["id"]

            link_status = "verified" if verified_candidate else "not_verified"
            link_id = _upsert_link_row(
                conn, cand, artifact_id, repository_uri, digest_hex,
                source_revision_id=source_revision_id,
                build_run_id=build_run_id,
                provider=provider,
                link_status=link_status,
                link_reason=link_reason,
                evidence_id=evidence_id,
                verification_record_id=None,
                now=now,
                preserve_provenance=preserve_provenance,
            )
            touched_ids.append(link_id)
            if link_status == "verified" and not preserve_provenance:
                pending_verified.append(link_id)
                if build_run_id is not None:
                    _write_build_artifact_marker(conn, link_id)
            _record_attribution_inconsistent(
                conn, link_id, dq_entries, dq_target_key)
        except Exception as exc:
            _append_dq(
                dq_entries, dq_target_key, "source_link_execution_error",
                str(cand.get("commit_sha", ""))[:19],
                f"source artifact link write failed: {exc}",
            )
            link_id = _upsert_link_row(
                conn, cand, artifact_id, repository_uri, digest_hex,
                source_revision_id=None, build_run_id=None,
                provider=cand.get("provider"),
                link_status="execution_error",
                link_reason="source_link_execution_error",
                evidence_id=evidence_id, verification_record_id=None,
                now=now,
            )
            touched_ids.append(link_id)

    for digest, commits in commits_by_digest.items():
        if len(commits) > 1:
            _append_dq(
                dq_entries, dq_target_key, "source_conflict", digest,
                f"digest referenced by multiple distinct commits: "
                f"{', '.join(sorted(commits))}",
            )

    return pending_verified, touched_ids


# ---------------------------------------------------------------------------
# Verification record upsert
# ---------------------------------------------------------------------------

def _upsert_verification_record(
    conn: sqlite3.Connection,
    entry: dict[str, Any],
) -> None:
    """Upsert a fixed-policy verification record."""
    trust_policy_digest = entry.get("trust_policy_digest", "")
    conn.execute(
        "INSERT OR IGNORE INTO verification_records "
        "(id, artifact_id, evidence_id, verifier_id, verifier_url_origin, "
        "trust_policy_digest, verification_kind, trust_anchor_digest, "
        "status, verified_at, error_code, error_message, "
        "details_json) "
        "VALUES (?, ?, ?, ?, ?, ?, 'fixed-policy', ?, ?, ?, ?, ?, ?)",
        (
            entry["id"],
            entry["artifact_id"],
            entry.get("evidence_id"),
            entry["verifier_id"],
            entry["verifier_url_origin"],
            trust_policy_digest,
            trust_policy_digest,
            entry["status"],
            entry["verified_at"],
            entry.get("error_code"),
            entry.get("error_message"),
            entry["details_json"],
        ),
    )


# ---------------------------------------------------------------------------
# Referrer record upsert
# ---------------------------------------------------------------------------

def _upsert_referrer_record(
    conn: sqlite3.Connection,
    entry: dict[str, Any],
) -> None:
    """Upsert an OCI referrer record."""
    existing = conn.execute(
        "SELECT id FROM oci_referrer_records "
        "WHERE artifact_id = ? AND discovery_method = ? AND referrer_digest = ?",
        (entry["artifact_id"], entry["discovery_method"], entry["referrer_digest"]),
    ).fetchone()

    now = utcnow()
    if existing:
        conn.execute(
            "UPDATE oci_referrer_records SET status = ?, evidence_id = ?, "
            "last_seen_at = ? WHERE id = ?",
            (entry["status"], entry.get("evidence_id"), now, existing["id"]),
        )
    else:
        conn.execute(
            "INSERT INTO oci_referrer_records "
            "(id, artifact_id, repository_uri, subject_digest_hex, "
            "discovery_method, referrer_digest, media_type, artifact_type, "
            "size_bytes, status, evidence_id, first_seen_at, last_seen_at, "
            "annotations_json) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                entry["id"],
                entry["artifact_id"],
                entry["repository_uri"],
                entry["subject_digest_hex"],
                entry["discovery_method"],
                entry["referrer_digest"],
                entry["media_type"],
                entry.get("artifact_type"),
                entry.get("size_bytes"),
                entry["status"],
                entry.get("evidence_id"),
                now,
                now,
                json.dumps(entry.get("annotations", {}), sort_keys=True),
            ),
        )


# ---------------------------------------------------------------------------
# Data quality helpers
# ---------------------------------------------------------------------------

def _upsert_data_quality_issue(
    conn: sqlite3.Connection,
    dq: dict[str, Any],
    now: str,
) -> str:
    """Upsert a data quality issue. Returns the issue ID."""
    from .sync_state import make_dq_id

    message, external_ref = redact_link_a_dq_fields(
        dq["collector"], dq["resource_kind"], dq["issue_code"],
        dq.get("message", ""), dq.get("external_ref"),
    )
    dq_id = make_dq_id(
        dq["collector"], dq["target_key"],
        dq["resource_kind"], external_ref,
        dq["issue_code"],
    )

    existing = None
    if external_ref is not None:
        existing = conn.execute(
            "SELECT id, occurrence_count FROM data_quality_issues "
            "WHERE collector = ? AND target_key = ? AND resource_kind = ? "
            "AND external_ref = ? AND issue_code = ?",
            (dq["collector"], dq["target_key"], dq["resource_kind"],
             external_ref, dq["issue_code"]),
        ).fetchone()
    if existing is None:
        existing = conn.execute(
            "SELECT id, occurrence_count FROM data_quality_issues WHERE id = ?",
            (dq_id,),
        ).fetchone()

    if existing:
        target_id = existing["id"]
        conn.execute(
            "UPDATE data_quality_issues SET last_seen_at = ?, "
            "occurrence_count = ?, active = 1, message = ?, "
            "resolved_at = NULL WHERE id = ?",
            (now, existing["occurrence_count"] + 1,
             message[:1024], target_id),
        )
        return target_id

    conn.execute(
        "INSERT INTO data_quality_issues "
        "(id, collector, target_key, resource_kind, external_ref, "
        "issue_code, message, first_seen_at, last_seen_at, "
        "occurrence_count, active) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (dq_id, dq["collector"], dq["target_key"],
         dq["resource_kind"], external_ref,
         dq["issue_code"], message[:1024],
         now, now, 1, 1),
    )
    return dq_id


def link_a_dq_redaction_status(conn: sqlite3.Connection) -> dict[str, Any]:
    """Report whether every persisted Link-A DQ row is already fixed."""
    rows = conn.execute(
        "SELECT id, collector, resource_kind, issue_code, message, external_ref "
        "FROM data_quality_issues WHERE resource_kind = ?",
        (LINK_A_RESOURCE_KIND,),
    ).fetchall()
    rows = [
        row for row in rows
        if is_link_a_dq(row["collector"], row["resource_kind"],
                        row["issue_code"])
    ]
    unsafe = 0
    for row in rows:
        if row["message"] != link_a_dq_message(row["issue_code"]):
            unsafe += 1
            continue
        if not link_a_dq_external_ref_is_safe(row["external_ref"], row["id"]):
            unsafe += 1
    return {
        "resource_kind": LINK_A_RESOURCE_KIND,
        "rows_scanned": len(rows),
        "unsafe_rows": unsafe,
        "complete": unsafe == 0,
    }


def backfill_link_a_dq(conn: sqlite3.Connection) -> dict[str, Any]:
    """One bounded idempotent replacement of persisted Link-A DQ text.

    Only ``message`` and ``external_ref`` are changed.  Rows are never deleted
    and every other column and table is left untouched.  The unique key
    includes ``external_ref``, so when several old rows share the same
    collector / target / issue code one row keeps the canonical fixed token and
    the others receive a stable opaque suffix derived from their own DQ id
    (never from the source value).

    Rows whose target reference is currently occupied by another row are first
    moved to temporary references that collide with no current or final value,
    then written to their final values.  This makes swaps, one-way occupancy,
    cycles and multiple groups conflict-free regardless of row order.
    """
    rows = conn.execute(
        "SELECT id, collector, target_key, external_ref, issue_code, message, "
        "resource_kind FROM data_quality_issues WHERE resource_kind = ? "
        "ORDER BY collector, target_key, issue_code, id",
        (LINK_A_RESOURCE_KIND,),
    ).fetchall()
    rows = [
        row for row in rows
        if is_link_a_dq(row["collector"], row["resource_kind"],
                        row["issue_code"])
    ]

    groups: dict[tuple[str, str, str], list[Any]] = {}
    for row in rows:
        key = (row["collector"], row["target_key"], row["issue_code"])
        groups.setdefault(key, []).append(row)

    final_by_id: dict[str, tuple[str, str]] = {}
    for group in groups.values():
        canonical_id = next(
            (row["id"] for row in group
             if row["external_ref"] == LINK_A_REDACTED_EXTERNAL_REF),
            group[0]["id"],
        )
        for row in group:
            if row["id"] == canonical_id:
                external_ref = LINK_A_REDACTED_EXTERNAL_REF
            else:
                external_ref = (
                    f"{LINK_A_REDACTED_EXTERNAL_REF}:{row['id']}")
            final_by_id[row["id"]] = (
                link_a_dq_message(row["issue_code"]), external_ref)

    updates: list[tuple[Any, str, str]] = []
    external_changes: list[Any] = []
    for row in rows:
        message, external_ref = final_by_id[row["id"]]
        if row["message"] == message and row["external_ref"] == external_ref:
            continue
        updates.append((row, message, external_ref))
        if row["external_ref"] != external_ref:
            external_changes.append(row)

    if not updates:
        status = link_a_dq_redaction_status(conn)
        return {
            "resource_kind": LINK_A_RESOURCE_KIND,
            "rows_scanned": len(rows),
            "rows_updated": 0,
            "rows_unchanged": len(rows),
            "unsafe_rows_remaining": status["unsafe_rows"],
            "complete": status["complete"],
        }

    occupied = {
        row["external_ref"]
        for row in conn.execute(
            "SELECT external_ref FROM data_quality_issues "
            "WHERE external_ref IS NOT NULL").fetchall()
    }
    reserved = occupied | {
        external_ref for _message, external_ref in final_by_id.values()
    }

    for row in external_changes:
        base = f"{LINK_A_REDACTED_EXTERNAL_REF}:tmp:{row['id']}"
        candidate = base
        suffix = 1
        while candidate in reserved:
            suffix += 1
            candidate = f"{base}:{suffix}"
        reserved.add(candidate)
        conn.execute(
            "UPDATE data_quality_issues SET external_ref = ? WHERE id = ?",
            (candidate, row["id"]),
        )

    updated = 0
    for row, message, external_ref in updates:
        conn.execute(
            "UPDATE data_quality_issues SET message = ?, external_ref = ? "
            "WHERE id = ?",
            (message, external_ref, row["id"]),
        )
        updated += 1

    status = link_a_dq_redaction_status(conn)
    return {
        "resource_kind": LINK_A_RESOURCE_KIND,
        "rows_scanned": len(rows),
        "rows_updated": updated,
        "rows_unchanged": len(rows) - updated,
        "unsafe_rows_remaining": status["unsafe_rows"],
        "complete": status["complete"],
    }


def backfill_link_a_dq_redaction(db_path: str) -> dict[str, Any]:
    """Run the bounded one-time Link-A DQ diagnostic backfill.

    Opens its own transaction, updates only ``message`` / ``external_ref`` on
    Link-A DQ rows (active, resolved and historical), and returns the observed
    completion counts.  It is idempotent and never deletes rows or touches
    Evidence, Link, Revision or schema.
    """
    with database.open_connection(db_path) as conn:
        conn.execute("BEGIN IMMEDIATE")
        try:
            result = backfill_link_a_dq(conn)
            conn.commit()
        except BaseException:
            conn.rollback()
            raise
    return result


def _resolve_old_oci_dq_issues(
    conn: sqlite3.Connection,
    target_key: str,
    current_dq_ids: set[str],
    now: str,
) -> None:
    """Mark old DQ issues as resolved, re-mark current as active."""
    conn.execute(
        "UPDATE data_quality_issues SET active = 0, resolved_at = ? "
        "WHERE target_key = ? AND active = 1",
        (now, target_key),
    )
    for dq_id in current_dq_ids:
        conn.execute(
            "UPDATE data_quality_issues SET active = 1, resolved_at = NULL "
            "WHERE id = ?",
            (dq_id,),
        )


def _upsert_oci_checkpoint(
    conn: sqlite3.Connection,
    target_key: str,
    artifact_id: str,
    repository_uri: str,
    digest_hex: str,
    evidence_state: str,
    referrers_capability: str,
    legacy_fallback_state: str,
    run_id: str,
    *,
    record_success: bool = True,
) -> None:
    """Upsert the OCI discovery checkpoint for one completed run.

    ``record_success=True`` keeps the exact reviewed semantics: the run is a
    clean success and ``last_success_at`` is written/advanced to now.

    ``record_success=False`` (quarantined/partial Evidence discovery — e.g. a
    selected layer whose descriptor was rejected before any blob request)
    records ONLY the attempt (``last_attempt_at``, ``last_run_id`` and the
    state fields); ``last_success_at`` is neither SET on a fresh row nor
    ADVANCED past an earlier genuine success (P2-C-03).
    """
    now = utcnow()
    if record_success:
        conn.execute(
            "INSERT OR REPLACE INTO oci_discovery_checkpoints "
            "(target_key, artifact_id, repository_uri, digest_hex, "
            "last_attempt_at, last_success_at, last_run_id, "
            "evidence_state, referrers_capability, legacy_fallback_state) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (target_key, artifact_id, repository_uri, digest_hex,
             now, now, run_id,
             evidence_state, referrers_capability, legacy_fallback_state),
        )
        return
    conn.execute(
        "INSERT INTO oci_discovery_checkpoints "
        "(target_key, artifact_id, repository_uri, digest_hex, "
        "last_attempt_at, last_success_at, last_run_id, "
        "evidence_state, referrers_capability, legacy_fallback_state) "
        "VALUES (?, ?, ?, ?, ?, NULL, ?, ?, ?, ?) "
        "ON CONFLICT(target_key) DO UPDATE SET "
        "artifact_id=excluded.artifact_id, "
        "repository_uri=excluded.repository_uri, "
        "digest_hex=excluded.digest_hex, "
        "last_attempt_at=excluded.last_attempt_at, "
        "last_run_id=excluded.last_run_id, "
        "evidence_state=excluded.evidence_state, "
        "referrers_capability=excluded.referrers_capability, "
        "legacy_fallback_state=excluded.legacy_fallback_state",
        (target_key, artifact_id, repository_uri, digest_hex,
         now, run_id,
         evidence_state, referrers_capability, legacy_fallback_state),
    )


# ---------------------------------------------------------------------------
# Helpers: build import entries from parsed evidence
# ---------------------------------------------------------------------------

def build_evidence_entry(
    artifact_id: str,
    application_id: str | None,
    parsed: ParsedEvidence,
    discovery_method: str,
    referrer_digest: str | None,
    referrer_media_type: str | None,
    repository_uri: str,
    digest_hex: str,
    envelope_storage_uri: str,
    statement_storage_uri: str,
    crl_signer_identities: frozenset[str] | set[str],
) -> dict[str, Any]:
    """Build an evidence_records entry dict from a ParsedEvidence.

    ``crl_signer_identities`` comes from the fixed
    ``evidence.crl_signer_identities`` config (Phase C) and is used to
    classify the record into a signature profile.
    """
    signature_identity = parsed.signature_identity
    # Defence-in-depth: the parser already sanitises the externally-sourced
    # identity, but re-run the boundary here so a hostile value can never reach
    # the database even if a future caller bypasses the parser.
    signature_identity = sanitize_signature_identity(signature_identity)
    signature_profile = classify_signature_profile(
        signature_identity, crl_signer_identities
    )

    return {
        "artifact_id": artifact_id,
        "application_id": application_id,
        "subject_kind": "ociArtifact",
        "subject_uri": repository_uri,
        "subject_digest_algorithm": "sha256",
        "subject_digest_hex": digest_hex,
        "predicate_type": parsed.predicate_type,
        "producer_id": parsed.producer_id,
        "producer_name": parsed.producer_name,
        "producer_version": parsed.producer_version,
        "discovery_method": discovery_method,
        "referrer_digest": referrer_digest,
        "referrer_media_type": referrer_media_type,
        "envelope_sha256": parsed.envelope_sha256,
        "envelope_size_bytes": len(parsed.envelope_bytes),
        "envelope_storage_uri": envelope_storage_uri,
        "statement_sha256": parsed.statement_sha256,
        "statement_size_bytes": len(parsed.statement_bytes),
        "statement_storage_uri": statement_storage_uri,
        "statement_media_type": "application/vnd.in-toto+json",
        "observed_at": utcnow(),
        "last_seen_at": utcnow(),
        "status": "discovered_unverified",
        "summary_json": parsed.summary_json,
        "signature_profile": signature_profile,
        "signature_identity": signature_identity,
    }


# ---------------------------------------------------------------------------
# Phase D — CRL Observation Evidence item
# ---------------------------------------------------------------------------

def build_crl_observation_entry(
    *,
    artifact_id: str,
    application_id: str | None,
    repository_uri: str,
    digest_hex: str,
    predicate_type: str,
    statement_media_type: str,
    envelope_storage_uri: str,
    statement_storage_uri: str,
    envelope_sha256: str,
    statement_sha256: str,
    envelope_size_bytes: int,
    statement_size_bytes: int,
    summary_json: str,
    crl_tool_name: str | None,
    crl_tool_version: str | None,
    crl_vuln_db_version: str | None,
    crl_scan_db_ref: str | None,
):
    """Build an evidence_records entry for a CRL-observed SBOM / vuln report.

    Producer is always ``crl-observation`` and discovery_method is always
    ``crl_observation``.  This is a generated Observation, never a Provenance
    substitute (design §6.1), so signature_profile stays ``unsigned`` and the
    status is ``discovered_unverified`` until a later policy stage (out of
    Phase D scope) classifies it.
    """
    now = utcnow()
    return {
        "id": stable_id(
            "ev",
            f"{statement_sha256}|{artifact_id}",
        ),
        "artifact_id": artifact_id,
        "application_id": application_id,
        "subject_kind": "ociArtifact",
        "subject_uri": repository_uri,
        "subject_digest_algorithm": "sha256",
        "subject_digest_hex": digest_hex,
        "predicate_type": predicate_type,
        "producer_id": "crl-observation",
        "producer_name": "crl-observation",
        "producer_version": str(crl_tool_version or ""),
        "discovery_method": "crl_observation",
        "referrer_digest": None,
        "referrer_media_type": None,
        "envelope_sha256": envelope_sha256,
        "envelope_size_bytes": envelope_size_bytes,
        "envelope_storage_uri": envelope_storage_uri,
        "statement_sha256": statement_sha256,
        "statement_size_bytes": statement_size_bytes,
        "statement_storage_uri": statement_storage_uri,
        "statement_media_type": statement_media_type,
        "observed_at": now,
        "last_seen_at": now,
        "status": "discovered_unverified",
        "summary_json": summary_json,
        "signature_profile": SIGNATURE_PROFILE_UNSIGNED,
        "signature_identity": None,
        "crl_tool_name": crl_tool_name,
        "crl_tool_version": crl_tool_version,
        "crl_vuln_db_version": crl_vuln_db_version,
        "crl_scan_db_ref": crl_scan_db_ref,
        "crl_config_digest": None,
        "crl_started_at": None,
        "crl_finished_at": None,
    }


def upsert_crl_observation_record(
    db_path: str,
    entry: dict[str, Any],
) -> str | None:
    """Atomically upsert a CRL Observation evidence record.

    Returns the evidence ID, or ``None`` if the exact statement was already
    present for the (artifact_id, predicate_type, producer_id) tuple (in which
    case the audit columns / last_seen_at are refreshed).
    """
    with database.open_connection(db_path) as conn:
        with conn:
            return _upsert_evidence_record(conn, entry)


# ---------------------------------------------------------------------------
# External-Origin Phase 5 — atomic vendor verification write
# ---------------------------------------------------------------------------

def _write_vendor_scan(
    conn: sqlite3.Connection,
    artifact_id: str,
    vendor_scan: dict[str, Any],
    *,
    data_quality_issues: list[dict[str, Any]],
    target_key: str,
) -> None:
    """Write a Phase 5 vendor scan atomically inside the caller's transaction.

    Runs after the terminal scope re-validation (step 0) and after the
    evidence/referrer rows exist, so a revoked scope rolls the whole batch
    back before any vendor trust projection.

    Merge semantics (structural-review P1-3):
    - A **completed** scan writes every row/record/path as upsert, reconciles
      active rows and promotes the current origin.  Only a completed scan's
      explicit rejected / key·config·referrer invalidation may revoke.
    - An **incomplete** scan (fatal execution_error / limit / snapshot change)
      never revokes: a previously-verified row keeps verified+active+first
      fact and the failed attempt is recorded in its ``details_json``;
      execution_error attempts for never-seen pairs are recorded as new rows;
      rejected rows are never committed (not definitive); no reconcile, no
      origin-path sync and no origin promotion.
    """
    completed = bool(vendor_scan.get("completed"))
    for rec in vendor_scan.get("records", []):
        _upsert_vendor_verification_record(conn, rec, incomplete=not completed)
    for row in vendor_scan.get("rows", []):
        _upsert_vendor_signature_verification(conn, row, incomplete=not completed)
    if not completed:
        return
    for path in vendor_scan.get("paths", []):
        _upsert_vendor_origin_path(conn, path)
    _reconcile_vendor_active(conn, artifact_id, vendor_scan)
    _sync_vendor_origin_paths(conn, artifact_id)
    _assign_vendor_signed_origin(
        conn, artifact_id, vendor_scan,
        data_quality_issues=data_quality_issues,
        target_key=target_key,
    )


def _upsert_vendor_verification_record(
    conn: sqlite3.Connection,
    rec: dict[str, Any],
    *,
    incomplete: bool = False,
) -> None:
    """Idempotently upsert one vendor-signature verification_records row.

    On an *incomplete* scan a previously-verified row is preserved (verified
    state kept, failed attempt recorded); only ``execution_error`` attempts
    are committed for never-seen rows.
    """
    existing = conn.execute(
        "SELECT id, status, verified_at, error_code, error_message, details_json "
        "FROM verification_records WHERE id = ?",
        (rec["id"],),
    ).fetchone()
    if existing:
        if (incomplete and existing["status"] == "verified"
                and rec["status"] != "verified"):
            # Structural-review R2: an incomplete scan must NOT rewrite
            # verified_at / status / error_code / error_message — that would
            # fabricate a later successful verification time in audit/API.
            # Only the failed attempt is recorded in details_json.
            details = _merge_failed_attempt(
                existing["details_json"], rec["status"],
                rec.get("error_code"), rec["verified_at"])
            conn.execute(
                "UPDATE verification_records SET details_json = ? WHERE id = ?",
                (details, rec["id"]),
            )
            return
        if incomplete and rec["status"] == "rejected":
            return
        conn.execute(
            "UPDATE verification_records SET "
            "status = ?, verified_at = ?, error_code = ?, error_message = ?, "
            "details_json = ? WHERE id = ?",
            (rec["status"], rec["verified_at"], rec.get("error_code"),
             rec.get("error_message"), rec["details_json"], rec["id"]),
        )
    else:
        if incomplete and rec["status"] != "execution_error":
            return
        conn.execute(
            "INSERT INTO verification_records "
            "(id, artifact_id, evidence_id, verifier_id, verifier_url_origin, "
            "trust_policy_digest, verification_kind, subject_referrer_digest, "
            "vendor_id, public_key_sha256, trust_anchor_digest, "
            "status, verified_at, error_code, error_message, details_json) "
            "VALUES (?, ?, ?, ?, ?, ?, 'vendor-signature', ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                rec["id"], rec["artifact_id"], rec.get("evidence_id"),
                rec["verifier_id"], rec["verifier_url_origin"],
                rec["trust_policy_digest"], rec["subject_referrer_digest"],
                rec["vendor_id"], rec["public_key_sha256"],
                rec["trust_anchor_digest"], rec["status"], rec["verified_at"],
                rec.get("error_code"), rec.get("error_message"),
                rec["details_json"],
            ),
        )


def _upsert_vendor_signature_verification(
    conn: sqlite3.Connection,
    row: dict[str, Any],
    *,
    incomplete: bool = False,
) -> None:
    """Idempotently upsert one vendor_signature_verifications audit row.

    On an *incomplete* scan a previously-verified row keeps its verified+active
    state and first-verified fact; the failed attempt is recorded in
    ``details_json``.  ``execution_error`` attempts for never-seen pairs are
    inserted; rejected rows are not committed on incomplete scans.
    """
    existing = conn.execute(
        "SELECT id, first_verified_at, status, active, details_json "
        "FROM vendor_signature_verifications WHERE id = ?",
        (row["id"],),
    ).fetchone()
    now = row["last_seen_at"]
    if existing:
        if (incomplete and existing["status"] == "verified"
                and row["status"] != "verified"):
            details = _merge_failed_attempt(
                existing["details_json"], row["status"],
                row.get("reason_code"), now)
            conn.execute(
                "UPDATE vendor_signature_verifications SET "
                "last_attempted_at = ?, last_seen_at = ?, details_json = ? "
                "WHERE id = ?",
                (now, now, details, row["id"]),
            )
            return
        if incomplete and row["status"] == "rejected":
            return
        first_verified = existing["first_verified_at"]
        if row["status"] == "verified" and first_verified is None:
            first_verified = now
        conn.execute(
            "UPDATE vendor_signature_verifications SET "
            "verification_record_id = ?, status = ?, reason_code = ?, "
            "active = ?, first_verified_at = ?, last_attempted_at = ?, "
            "last_seen_at = ?, details_json = ? WHERE id = ?",
            (row["verification_record_id"], row["status"], row.get("reason_code"),
             row.get("active", 1), first_verified, row["last_attempted_at"],
             row["last_seen_at"], row["details_json"], row["id"]),
        )
    else:
        if incomplete and row["status"] != "execution_error":
            return
        conn.execute(
            "INSERT INTO vendor_signature_verifications "
            "(id, verification_record_id, artifact_id, referrer_record_id, "
            "referrer_digest, signature_kind, envelope_or_payload_sha256, "
            "vendor_id, vendor_key_id, public_key_sha256, vendor_config_sha256, "
            "status, reason_code, active, first_verified_at, "
            "last_attempted_at, last_seen_at, details_json) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                row["id"], row["verification_record_id"], row["artifact_id"],
                row["referrer_record_id"], row["referrer_digest"],
                row["signature_kind"], row["envelope_or_payload_sha256"],
                row["vendor_id"], row["vendor_key_id"],
                row["public_key_sha256"], row["vendor_config_sha256"],
                row["status"], row.get("reason_code"), row.get("active", 1),
                row["first_verified_at"], row["last_attempted_at"],
                row["last_seen_at"], row["details_json"],
            ),
        )


def _merge_failed_attempt(
    existing_details: str,
    attempt_status: str,
    reason_code: str | None,
    attempted_at: str,
) -> str:
    """Record a failed verification attempt in a preserved row's details_json.

    The latest attempt is stored under a single ``last_failed_attempt`` key
    (bounded — it never accumulates across rounds), so an incomplete scan's
    failure stays auditable without touching the verified state.
    """
    try:
        details = json.loads(existing_details or "{}")
    except (ValueError, TypeError):
        details = {}
    if not isinstance(details, dict):
        details = {}
    details["last_failed_attempt"] = {
        "status": attempt_status,
        "reason_code": reason_code,
        "attempted_at": attempted_at,
    }
    return json.dumps(details, sort_keys=True, ensure_ascii=False)


def _upsert_vendor_origin_path(
    conn: sqlite3.Connection,
    path: dict[str, Any],
) -> None:
    """Idempotently upsert one vendor-signed artifact_origin_paths row."""
    existing = conn.execute(
        "SELECT id, first_verified_at FROM artifact_origin_paths WHERE id = ?",
        (path["id"],),
    ).fetchone()
    if existing:
        first_verified = existing["first_verified_at"] or path["first_verified_at"]
        conn.execute(
            "UPDATE artifact_origin_paths SET "
            "status = ?, reference_json = ?, active = ?, "
            "first_verified_at = ?, last_verified_at = ?, last_seen_at = ? "
            "WHERE id = ?",
            (path["status"], path["reference_json"], path.get("active", 1),
             first_verified, path["last_verified_at"], path["last_seen_at"],
             path["id"]),
        )
    else:
        conn.execute(
            "INSERT INTO artifact_origin_paths "
            "(id, artifact_id, path_type, status, source_record_id, "
            "reference_json, active, first_verified_at, last_verified_at, "
            "last_seen_at) "
            "VALUES (?, ?, 'vendor-signed', ?, ?, ?, ?, ?, ?, ?)",
            (
                path["id"], path["artifact_id"], path["status"],
                path["source_record_id"], path["reference_json"],
                path.get("active", 1), path["first_verified_at"],
                path["last_verified_at"], path["last_seen_at"],
            ),
        )


def _reconcile_vendor_active(
    conn: sqlite3.Connection,
    artifact_id: str,
    vendor_scan: dict[str, Any],
) -> None:
    """Deactivate vendor rows that are no longer currently effective.

    Runs only for a *completed* scan (a fatal/incomplete scan never
    deactivates).  A row is deactivated when ANY currentness signal fails:
    the referrer is no longer in the current snapshot, the vendor config epoch
    changed, or the key was removed/expired (design §4.5/§8.2).

    Structural-review P1-2: an *empty* set is a real "there are none", not "no
    check".  A completed scan with an empty referrer snapshot or an empty
    current-valid-key set must deactivate every historical row — the ``1 = 1``
    sentinel makes the OR-condition true for all rows in those cases.
    """
    scanned = {d for d in vendor_scan.get("scanned_referrer_digests", [])}
    valid_pairs = set(vendor_scan.get("current_valid_key_pairs", []))
    config_sha = vendor_scan.get("current_config_sha256", "")

    conditions: list[str] = []
    params: list[Any] = [artifact_id]
    if scanned:
        placeholders = ",".join("?" for _ in scanned)
        conditions.append(f"referrer_digest NOT IN ({placeholders})")
        params.extend(sorted(scanned))
    else:
        # No referrers are currently in the snapshot: every row is stale.
        conditions.append("1 = 1")
    if config_sha:
        conditions.append("vendor_config_sha256 != ?")
        params.append(config_sha)
    if valid_pairs:
        sorted_pairs = sorted(valid_pairs)
        value_rows = ",".join("(?, ?)" for _ in sorted_pairs)
        flat = [item for pair in sorted_pairs for item in pair]
        conditions.append(
            f"(vendor_id, public_key_sha256) NOT IN (VALUES {value_rows})")
        params.extend(flat)
    else:
        # No currently-valid keys: every row's key is stale.
        conditions.append("1 = 1")
    conn.execute(
        "UPDATE vendor_signature_verifications SET active = 0 "
        "WHERE artifact_id = ? AND active = 1 AND ("
        + " OR ".join(conditions) + ")",
        params,
    )


def _sync_vendor_origin_paths(
    conn: sqlite3.Connection,
    artifact_id: str,
) -> None:
    """Mirror each vendor-signed origin path's status/active to its vsv row."""
    paths = conn.execute(
        "SELECT id, source_record_id FROM artifact_origin_paths "
        "WHERE artifact_id = ? AND path_type = 'vendor-signed'",
        (artifact_id,),
    ).fetchall()
    for path in paths:
        vsv = conn.execute(
            "SELECT status, active, last_seen_at "
            "FROM vendor_signature_verifications WHERE id = ?",
            (path["source_record_id"],),
        ).fetchone()
        if vsv is None:
            continue
        active = 1 if (vsv["active"] == 1 and vsv["status"] == "verified") else 0
        conn.execute(
            "UPDATE artifact_origin_paths SET status = ?, active = ?, "
            "last_seen_at = ? WHERE id = ?",
            (vsv["status"], active, vsv["last_seen_at"], path["id"]),
        )


def _assign_vendor_signed_origin(
    conn: sqlite3.Connection,
    artifact_id: str,
    vendor_scan: dict[str, Any],
    *,
    data_quality_issues: list[dict[str, Any]],
    target_key: str,
) -> bool:
    """Promote the current origin to ``vendor-signed`` when an active verified
    vendor path exists (design §8.5 priority: platform-built > vendor-signed >
    upstream-mirrored > rejected > unknown-local).

    Protected classes (platform-built, external-imported, manual-imported) are
    never silently overwritten; a DQ issue is recorded instead.  Demotion /
    full multi-path recompute belongs to Phase 6.
    """
    verified = conn.execute(
        "SELECT 1 FROM artifact_origin_paths "
        "WHERE artifact_id = ? AND path_type = 'vendor-signed' "
        "AND status = 'verified' AND active = 1 LIMIT 1",
        (artifact_id,),
    ).fetchone()
    if verified is None:
        return False

    from .origin_paths import build_vendor_origin_reference
    ref = build_vendor_origin_reference(
        conn, artifact_id,
        display_names=vendor_scan.get("vendor_display_names", {}),
        now=vendor_scan.get("now"),
    )
    if ref is None:
        return False
    ref_json = json.dumps(ref, sort_keys=True, ensure_ascii=False)
    reason = "verified vendor public-key signature"

    existing = conn.execute(
        "SELECT id, origin_class, origin_verification_status "
        "FROM artifact_origins WHERE artifact_id = ?",
        (artifact_id,),
    ).fetchone()
    now = vendor_scan.get("now", utcnow())

    if existing:
        cls = existing["origin_class"]
        if cls in ("platform-built", "external-imported", "manual-imported"):
            if data_quality_issues is not None:
                data_quality_issues.append({
                    "collector": "trusted-vendor",
                    "target_key": target_key,
                    "resource_kind": "artifact_origin",
                    "external_ref": artifact_id,
                    "issue_code": "vendor_origin_skipped_existing_stronger_origin",
                    "message": (
                        f"artifact {artifact_id[:16]}... already has "
                        f"origin_class='{cls}'; vendor-signed verification "
                        "did not overwrite it"
                    ),
                })
            return False
        conn.execute(
            "UPDATE artifact_origins SET "
            "origin_class = 'vendor-signed', origin_reference_json = ?, "
            "origin_verification_status = 'verified', "
            "origin_verification_reason = ?, observed_at = ?, "
            "created_by_operation_id = NULL "
            "WHERE artifact_id = ?",
            (ref_json, reason, now, artifact_id),
        )
        return True

    origin_id = stable_id("ao", f"origin:{artifact_id}:vendor-signed")
    conn.execute(
        "INSERT INTO artifact_origins "
        "(id, artifact_id, origin_class, origin_reference_json, "
        " origin_verification_status, origin_verification_reason, observed_at, "
        " created_by_operation_id) "
        "VALUES (?, ?, 'vendor-signed', ?, 'verified', ?, ?, NULL)",
        (origin_id, artifact_id, ref_json, reason, now),
    )
    return True
