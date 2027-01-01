"""Track sync runs and persist artifact origins and related observations.

Provider records are normalized before import. Use the stored database ID
when a natural key already exists so related rows keep their foreign keys.
"""

from __future__ import annotations

import sqlite3
from typing import Any

from . import database
from .normalized_imports import (  # noqa: F401  (re-export, audit P2-1)
    _resolve_old_dq_issues,
    _upsert_checkpoint,
    _upsert_data_quality_issue,
    assign_unknown_local_origins_for_sync,
)
from .shared import stable_id, utcnow


# ---------------------------------------------------------------------------
# Import result
# ---------------------------------------------------------------------------

class ImportResult:
    """Structured outcome of a fixture import."""

    def __init__(self) -> None:
        self.applications_created: int = 0
        self.repositories_created: int = 0
        self.revisions_created: int = 0
        self.build_runs_created: int = 0
        self.artifacts_created: int = 0
        self.artifact_tags_created: int = 0
        self.applications_updated: int = 0
        self.repositories_updated: int = 0
        self.revisions_updated: int = 0
        self.build_runs_updated: int = 0
        self.artifacts_updated: int = 0
        self.artifact_tags_updated: int = 0
        self.errors: list[str] = []

    @property
    def has_errors(self) -> bool:
        return len(self.errors) > 0

    def summary(self) -> dict[str, Any]:
        return {
            "applicationsCreated": self.applications_created,
            "repositoriesCreated": self.repositories_created,
            "revisionsCreated": self.revisions_created,
            "buildRunsCreated": self.build_runs_created,
            "artifactsCreated": self.artifacts_created,
            "artifactTagsCreated": self.artifact_tags_created,
            "applicationsUpdated": self.applications_updated,
            "repositoriesUpdated": self.repositories_updated,
            "revisionsUpdated": self.revisions_updated,
            "buildRunsUpdated": self.build_runs_updated,
            "artifactsUpdated": self.artifacts_updated,
            "artifactTagsUpdated": self.artifact_tags_updated,
            "errors": self.errors,
        }


# ---------------------------------------------------------------------------
# Gitea fixture import
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# Harbor fixture import
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# Slice 3 — Sync batch importers
# ---------------------------------------------------------------------------

def begin_sync_run(
    db_path: str,
    collector: str,
    target_key: str,
    run_id: str,
) -> None:
    """Create a sync_runs record with status='running'.

    This is done in a short independent transaction so the running state
    is visible even if the main batch fails.
    """
    with database.open_connection(db_path) as conn:
        with conn:
            conn.execute(
                "INSERT INTO sync_runs (id, collector, target_key, status, "
                "started_at, pages_fetched, records_seen, "
                "records_imported, records_quarantined) "
                "VALUES (?, ?, ?, ?, ?, 0, 0, 0, 0)",
                (run_id, collector, target_key, "running", utcnow()),
            )


def fail_sync_run(
    db_path: str,
    collector: str,
    target_key: str,
    run_id: str,
    error_code: str,
    error_message: str,
) -> None:
    """Mark a sync run as failed and update checkpoint error info.

    This is a short independent transaction — the main batch's
    projections are NOT modified.
    """
    with database.open_connection(db_path) as conn:
        with conn:
            conn.execute(
                "UPDATE sync_runs SET status = ?, finished_at = ?, "
                "error_code = ?, error_message = ? WHERE id = ?",
                ("failed", utcnow(), error_code, error_message[:1024], run_id),
            )
            # Only update last_error and last_attempt — preserve
            # last_success_at and cursor_json from prior success.
            conn.execute(
                "INSERT INTO sync_checkpoints "
                "(collector, target_key, last_attempt_at, "
                "last_error_code, last_error_message) "
                "VALUES (?, ?, ?, ?, ?) "
                "ON CONFLICT(collector, target_key) DO UPDATE SET "
                "last_attempt_at = excluded.last_attempt_at, "
                "last_error_code = excluded.last_error_code, "
                "last_error_message = excluded.last_error_message",
                (collector, target_key, utcnow(),
                 error_code, error_message[:256]),
            )


def _upsert_artifact_id(
    conn: sqlite3.Connection,
    art: Any,
    last_seen_at: str | None = None,
) -> str:
    """Upsert an artifact, return persisted ID.

    ``last_seen_at`` is set ONLY by Harbor sync callers (the timestamp of the
    authoritative snapshot that contained this digest); other callers leave it
    NULL so the registry-presence projection stays unknown, never falsely
    present.
    """
    existing = conn.execute(
        "SELECT id FROM artifacts "
        "WHERE repository_uri = ? "
        "AND digest_algorithm = ? "
        "AND digest_hex = ? "
        "AND (platform_os = ? OR (platform_os IS NULL AND ? IS NULL)) "
        "AND (platform_arch = ? OR (platform_arch IS NULL AND ? IS NULL))",
        (
            art.repository_uri, art.digest_algorithm, art.digest_hex,
            art.platform_os, art.platform_os,
            art.platform_arch, art.platform_arch,
        ),
    ).fetchone()

    if existing:
        persisted_id = existing["id"]
        if last_seen_at is not None:
            conn.execute(
                "UPDATE artifacts SET application_id = COALESCE(?, application_id), "
                "media_type = COALESCE(?, media_type), artifact_kind = ?, "
                "size_bytes = COALESCE(?, size_bytes), last_seen_at = ? "
                "WHERE id = ?",
                (art.application_id, art.media_type, art.artifact_kind,
                 art.size_bytes, last_seen_at, persisted_id),
            )
        else:
            conn.execute(
                "UPDATE artifacts SET application_id = COALESCE(?, application_id), "
                "media_type = COALESCE(?, media_type), artifact_kind = ?, "
                "size_bytes = COALESCE(?, size_bytes) WHERE id = ?",
                (art.application_id, art.media_type, art.artifact_kind,
                 art.size_bytes, persisted_id),
            )
    else:
        persisted_id = art.id
        if last_seen_at is not None:
            conn.execute(
                "INSERT INTO artifacts (id, application_id, repository_uri, "
                "digest_algorithm, digest_hex, media_type, artifact_kind, "
                "platform_os, platform_arch, size_bytes, last_seen_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (persisted_id, art.application_id, art.repository_uri,
                 art.digest_algorithm, art.digest_hex, art.media_type,
                 art.artifact_kind, art.platform_os, art.platform_arch,
                 art.size_bytes, last_seen_at),
            )
        else:
            conn.execute(
                "INSERT INTO artifacts (id, application_id, repository_uri, "
                "digest_algorithm, digest_hex, media_type, artifact_kind, "
                "platform_os, platform_arch, size_bytes) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (persisted_id, art.application_id, art.repository_uri,
                 art.digest_algorithm, art.digest_hex, art.media_type,
                 art.artifact_kind, art.platform_os, art.platform_arch,
                 art.size_bytes),
            )
    return persisted_id


def _upsert_vulnerability_observation(
    conn: sqlite3.Connection,
    vuln: Any,
) -> None:
    """Upsert a vulnerability observation. Uses vuln.artifact_id as-is
    (caller must ensure it's the persisted ID)."""
    conn.execute(
        "INSERT OR REPLACE INTO artifact_vulnerability_observations "
        "(artifact_id, scan_status, severity, total, fixable, "
        "critical, high, medium, low, report_id, started_at, "
        "finished_at, observed_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (vuln.artifact_id, vuln.scan_status, vuln.severity,
         vuln.total, vuln.fixable, vuln.critical, vuln.high,
         vuln.medium, vuln.low, vuln.report_id,
         vuln.start_time, vuln.end_time, utcnow()),
    )


def _validate_sha256_digest(digest_str: str, field_path: str) -> None:
    """Raise ValueError if *digest_str* is not sha256:<64-lowercase-hex>."""
    if not digest_str.startswith("sha256:"):
        raise ValueError(
            f"{field_path} must start with sha256:, got {digest_str[:20]}..."
        )
    hex_part = digest_str[7:]
    if len(hex_part) != 64 or not all(c in "0123456789abcdef" for c in hex_part):
        raise ValueError(
            f"{field_path} must be sha256:<64-hex>, got {digest_str[:30]}..."
        )


# ---------------------------------------------------------------------------
# Phase A — Artifact Origin Projection
# ---------------------------------------------------------------------------

def _origin_id(artifact_id: str, origin_class: str) -> str:
    """Derive a deterministic origin ID from its artifact and class.

    The ID is deterministic so re-importing the same artifact with the same
    class always yields the same origin ID — idempotent by construction.
    """
    seed = f"origin:{artifact_id}:{origin_class}"
    return stable_id("ao", seed)


def _source_link_origin_reference(link_row: Any) -> dict[str, Any]:
    """Build the platform-built origin_reference JSON from a source_artifact_links row.

    Link-C contract (§6): commit / build information for platform-built origins
    is derived solely from ``source_artifact_links`` — never from tags, commit
    prefixes, workflow names, or provider private IDs.  The origin reference
    echoes the trusted source-link facts plus stable record back-references so
    the API/UI can answer "which verified source produced this artifact".
    """

    def _val(key: str) -> Any:
        try:
            return link_row[key]
        except (KeyError, IndexError):
            return None

    ref: dict[str, Any] = {
        "source_repository_uri": _val("source_repository_uri"),
        "commit_sha": _val("commit_sha"),
        "link_source": _val("link_source"),
        "link_status": _val("link_status"),
    }
    if _val("source_revision_id"):
        ref["source_revision_id"] = _val("source_revision_id")
    if _val("art_digest_hex"):
        ref["artifact_digest_hex"] = _val("art_digest_hex")
    if _val("build_run_id"):
        ref["build_run_id"] = _val("build_run_id")
    if _val("provider"):
        ref["build_provider"] = _val("provider")
    if _val("external_run_id"):
        ref["build_run_num"] = _val("external_run_id")
    if _val("attempt") is not None:
        ref["build_attempt"] = _val("attempt")
    if _val("evidence_record_id"):
        ref["evidence_record_id"] = _val("evidence_record_id")
    if _val("verification_record_id"):
        ref["verification_record_id"] = _val("verification_record_id")
    return ref


def _upsert_upstream_mirrored_origin(
    conn: sqlite3.Connection,
    artifact_id: str,
    ref_json: str,
    origin_verification_status: str,
    origin_verification_reason: str | None,
    operation_id: str | None,
    data_quality_issues: list[dict[str, Any]] | None,
    target_key: str,
    conflict_summary: str,
) -> bool:
    """Cross-class protected upsert of an upstream-mirrored origin.

    Phase B writes ``upstream-mirrored`` only when a configured, trusted
    upstream verifiably contains the artifact's exact digest.  The class rules
    live in exactly one place and are the mirror image of the platform-built
    rules — ``platform-built`` stays strictly stronger:

      - No existing origin row   → INSERT upstream-mirrored.
      - Existing origin is       → refresh in place, but never replace a
        upstream-mirrored          prior definitive outcome (verified /
                                   rejected) with an execution_error: a
                                   transient upstream outage cannot erase a
                                   real verification result.
      - Existing origin is       → promote to upstream-mirrored, but only on a
        unknown-local              definitive outcome (verified / rejected).
                                   An execution_error proves nothing, so the
                                   unknown-local classification is preserved.
      - Existing origin is       → leave untouched and (when
        platform-built             data_quality_issues is provided) emit a DQ
                                   issue: a verified build/source signal must
                                   never be downgraded by an upstream check.
      - Existing origin is any   → leave untouched and emit a DQ issue so an
        other class (external-     operator notices.
        imported / manual-imported)

    Returns True if a write happened, False otherwise.
    """
    origin_id_val = _origin_id(artifact_id, "upstream-mirrored")
    now = utcnow()

    # Only verified / rejected are definitive trust decisions; execution_error
    # never overwrites a definitive prior outcome and never reclassifies.
    new_is_definitive = origin_verification_status in _DEFINITIVE_ORIGIN_STATUSES

    existing = conn.execute(
        "SELECT id, origin_class, origin_verification_status "
        "FROM artifact_origins WHERE artifact_id = ?",
        (artifact_id,),
    ).fetchone()

    if existing:
        existing_class = existing["origin_class"]
        if existing_class == "upstream-mirrored":
            existing_status = existing["origin_verification_status"]
            if (not new_is_definitive
                    and existing_status in _DEFINITIVE_ORIGIN_STATUSES):
                # Do not downgrade a definitive outcome with uncertainty.
                if data_quality_issues is not None:
                    data_quality_issues.append({
                        "collector": "trusted-upstream",
                        "target_key": target_key or "",
                        "resource_kind": "artifact_origin",
                        "external_ref": artifact_id,
                        "issue_code": (
                            "upstream_execution_error_preserved_prior_result"
                        ),
                        "message": (
                            f"artifact {artifact_id[:16]}... upstream "
                            f"verification execution error did not overwrite "
                            f"prior {existing_status} result"
                        ),
                    })
                return False
            conn.execute(
                "UPDATE artifact_origins "
                "SET origin_reference_json = ?, "
                "    origin_verification_status = ?, "
                "    origin_verification_reason = ?, "
                "    observed_at = ?, "
                "    created_by_operation_id = ? "
                "WHERE id = ?",
                (ref_json, origin_verification_status,
                 origin_verification_reason, now,
                 operation_id, existing["id"]),
            )
            return True
        if existing_class == "unknown-local":
            if not new_is_definitive:
                # An execution_error proves nothing — keep unknown-local.
                return False
            # Promote unknown-local → upstream-mirrored.  The verified/digest
            # mismatch signal is strictly stronger than "no link found".
            conn.execute(
                "UPDATE artifact_origins "
                "SET origin_class = 'upstream-mirrored', "
                "    origin_reference_json = ?, "
                "    origin_verification_status = ?, "
                "    origin_verification_reason = ?, "
                "    observed_at = ?, "
                "    created_by_operation_id = ? "
                "WHERE id = ?",
                (ref_json, origin_verification_status,
                 origin_verification_reason, now,
                 operation_id, existing["id"]),
            )
            return True
        # platform-built (and any other stronger/operator class) is protected:
        # never downgrade or overwrite it with an upstream classification.
        if data_quality_issues is not None:
            data_quality_issues.append({
                "collector": "trusted-upstream",
                "target_key": target_key or "",
                "resource_kind": "artifact_origin",
                "external_ref": artifact_id,
                "issue_code": "upstream_origin_skipped_existing_stronger_origin",
                "message": (
                    f"artifact {artifact_id[:16]}... already has "
                    f"origin_class='{existing_class}'; {conflict_summary}"
                ),
            })
        return False

    conn.execute(
        "INSERT INTO artifact_origins "
        "(id, artifact_id, origin_class, origin_reference_json, "
        " origin_verification_status, origin_verification_reason, observed_at, "
        " created_by_operation_id) "
        "VALUES (?, ?, 'upstream-mirrored', ?, ?, ?, ?, ?)",
        (origin_id_val, artifact_id, ref_json, origin_verification_status,
         origin_verification_reason, now, operation_id),
    )
    return True


# Upstream-mirrored verification statuses that express a definitive decision.
_DEFINITIVE_ORIGIN_STATUSES = frozenset({"verified", "rejected"})


# Link-source bases for platform-built provenance (design §6).  A platform-built
# origin is only ever justified by a *verified* Commit↔Digest relationship
# derived from one of these trusted link sources.  Harbor-native summaries,
# Accessories, tags, commit prefixes, and workflow names never qualify.
PLATFORM_BUILT_LINK_SOURCES = frozenset({
    "slsa-provenance",
    "evidence-manifest",
    "trusted-build-result",
})
