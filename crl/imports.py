"""
Fixture import module — single-transaction, idempotent upsert.

Every import function:
- Opens its own independent SQLite connection via ``database.open_connection``.
- Runs all INSERT/UPDATE/DELETE operations inside a single transaction.
- On any failure, rolls back the entire transaction so no partial
  records remain.
- Uses stable identifiers (Repository URI, Commit SHA, OCI Digest)
  derived from content — never from Provider internal IDs.
- When a record already exists (matched by natural key), the importer
  uses the *persisted* database ID — not the newly computed one — so
  foreign-key relationships remain correct across identity migrations.
- Provider private IDs are confined to ``provider_external_ref`` and
  ``external_run_id``.
- Re-importing the same fixture twice produces identical record
  ID sets and row counts.

Slice 3: adds ``begin_sync_run()``, ``import_gitea_sync_batch()``,
``import_harbor_sync_batch()``, ``fail_sync_run()`` for real sync.
Fixture strict-rollback contracts are unchanged.

P1-E compatibility classification:

- ``begin_sync_run`` / ``fail_sync_run`` / ``import_harbor_inventory_batch`` /
  ``_upsert_data_quality_issue`` are **production** entry points consumed by
  :mod:`crl.sync` / :mod:`crl.worker`;
- ``import_gitea_sync_batch`` / ``import_harbor_sync_batch`` are
  **explicitly non-production** raw-JSON compatibility wrappers that parse at
  the Adapter boundary and delegate to :mod:`crl.normalized_imports`; retained
  only for historical compat tests (guarded);
- ``import_gitea_fixture`` / ``import_harbor_fixture`` are **test-only**
  fixture importers that consume raw Provider JSON directly; never used by
  production orchestration (guarded).
"""

from __future__ import annotations

import sqlite3
from typing import Any

from . import database
from .collectors import gitea as gitea_collector
from .collectors import harbor as harbor_collector
from .normalized_imports import (  # noqa: F401  (re-export, audit P2-1)
    _resolve_old_dq_issues,
    _upsert_checkpoint,
    _upsert_data_quality_issue,
    assign_unknown_local_origins_for_sync,
)
from .shared import stable_id, utcnow, json_str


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


SOURCE_STALE_AFTER_SECONDS = 6 * 3600
SOURCE_SYNC_COLLECTORS = ("source-gitea", "source-github")


def _parse_started_at(value: Any) -> Any:
    from datetime import datetime, timezone

    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(timezone.utc)


def _is_stale_started(
    started_at: Any, now: Any, stale_after_seconds: int,
) -> bool:
    from datetime import timedelta

    started = _parse_started_at(started_at)
    if started is None:
        return False
    return (now - started) > timedelta(seconds=stale_after_seconds)


def claim_source_sync_run(
    db_path: str,
    collector: str,
    target_key: str,
    run_id: str,
    *,
    now: str | None = None,
    stale_after_seconds: int = SOURCE_STALE_AFTER_SECONDS,
    expected_stale_run_id: str | None = None,
) -> dict[str, Any]:
    """Atomically claim the single running source-sync run for one URI.

    A stale takeover (still ``running`` for more than six hours) is the ONLY
    path that may terminate another owner's run.  It happens inside this
    conditional transaction: the new run is inserted and verified first, then
    the old still-running row is conditionally terminated; a failed condition
    rolls the whole claim back.  A non-stale or unattributable running row
    yields ``busy`` with no writes.

    When *expected_stale_run_id* is supplied (from the Worker's stale
    preflight), the transaction must still observe exactly that run, still
    ``running`` and still stale.  If the old owner already committed a
    terminal state (or the row is otherwise no longer the expected stale run),
    the claim aborts with no new run and no writes.
    """
    from datetime import datetime, timezone

    if not isinstance(run_id, str) or not run_id:
        raise ValueError("run_id must be a non-empty string")
    if not isinstance(stale_after_seconds, int) or stale_after_seconds < 0:
        raise ValueError("stale_after_seconds must be a non-negative int")
    parsed_now = _parse_started_at(now) if now is not None else None
    if parsed_now is None:
        parsed_now = datetime.now(timezone.utc)

    with database.open_connection(db_path) as conn:
        conn.execute("BEGIN IMMEDIATE")
        try:
            # v2 source collectors share one canonical-URI ownership scope;
            # any other (legacy) collector owns only its own namespace.
            if collector in SOURCE_SYNC_COLLECTORS:
                scope_collectors = SOURCE_SYNC_COLLECTORS
            else:
                scope_collectors = (collector,)
            placeholders = ",".join("?" for _ in scope_collectors)
            rows = conn.execute(
                "SELECT id, collector, status, started_at FROM sync_runs "
                "WHERE target_key = ? AND status = 'running' "
                f"AND collector IN ({placeholders}) "
                "ORDER BY started_at ASC, id ASC",
                (target_key, *scope_collectors),
            ).fetchall()
            stale_old_id: str | None = None
            if expected_stale_run_id is not None:
                if not isinstance(expected_stale_run_id, str) \
                        or not expected_stale_run_id:
                    raise ValueError(
                        "expected_stale_run_id must be a non-empty string")
                if len(rows) != 1 or rows[0]["id"] != expected_stale_run_id:
                    conn.rollback()
                    return {
                        "status": "aborted",
                        "previousRunId": expected_stale_run_id,
                    }
                if not _is_stale_started(
                    rows[0]["started_at"], parsed_now, stale_after_seconds,
                ):
                    conn.rollback()
                    return {
                        "status": "aborted",
                        "previousRunId": expected_stale_run_id,
                    }
                stale_old_id = expected_stale_run_id
            elif len(rows) == 1:
                if _is_stale_started(
                    rows[0]["started_at"], parsed_now, stale_after_seconds,
                ):
                    stale_old_id = rows[0]["id"]
                else:
                    conn.rollback()
                    return {"status": "busy", "previousRunId": rows[0]["id"]}
            elif len(rows) > 1:
                conn.rollback()
                return {"status": "busy", "previousRunId": None}

            conn.execute(
                "INSERT INTO sync_runs (id, collector, target_key, status, "
                "started_at, pages_fetched, records_seen, "
                "records_imported, records_quarantined) "
                "VALUES (?, ?, ?, 'running', ?, 0, 0, 0, 0)",
                (run_id, collector, target_key,
                 parsed_now.isoformat()),
            )
            if stale_old_id is not None:
                cursor = conn.execute(
                    "UPDATE sync_runs SET status = 'failed', finished_at = ?, "
                    "error_code = 'stale_takeover', "
                    "error_message = 'stale running sync run was taken over' "
                    "WHERE id = ? AND target_key = ? "
                    f"AND collector IN ({placeholders}) "
                    "AND status = 'running'",
                    (parsed_now.isoformat(), stale_old_id,
                     target_key, *scope_collectors),
                )
                if cursor.rowcount != 1:
                    raise RuntimeError(
                        "stale takeover lost its conditional update")
            conn.commit()
            return {
                "status": "takeover" if stale_old_id else "claimed",
                "previousRunId": stale_old_id,
            }
        except Exception:
            conn.rollback()
            raise


def fail_source_sync_run(
    db_path: str,
    collector: str,
    target_key: str,
    run_id: str,
    error_code: str,
    error_message: str,
) -> bool:
    """Conditionally fail a still-running source-sync run.

    A successful (or otherwise terminal) run is never overwritten by a late
    failure, and the checkpoint attempt/error fields are only touched when
    this call actually terminated the run.  Returns whether the run was
    terminated.
    """
    with database.open_connection(db_path) as conn:
        with conn:
            cursor = conn.execute(
                "UPDATE sync_runs SET status = 'failed', finished_at = ?, "
                "error_code = ?, error_message = ? "
                "WHERE id = ? AND collector = ? AND target_key = ? "
                "AND status = 'running'",
                (utcnow(), error_code, error_message[:1024],
                 run_id, collector, target_key),
            )
            if cursor.rowcount != 1:
                return False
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
            return True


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




def _resolve_dq_scope(
    conn: sqlite3.Connection,
    collector: str,
    target_key: str,
    resource_kind: str,
    current_dq_ids: set[str],
    now: str,
    external_ref_prefix: str | None = None,
) -> None:
    """Mark active DQ issues in one distinguishable scope as resolved.

    The scope is (collector, target_key, resource_kind) plus an optional
    ``external_ref`` prefix, so the project-global scope (resource_kind
    ``project``) and a single project's repository scope (resource_kind
    ``repository`` with a ``<project>:`` prefix) never resolve each other's
    issues (remediation G1-R8).  Only call this for a scope that was able to
    make a complete, authoritative judgement.
    """
    if external_ref_prefix:
        conn.execute(
            "UPDATE data_quality_issues SET active = 0, resolved_at = ? "
            "WHERE collector = ? AND target_key = ? AND resource_kind = ? "
            "AND active = 1 AND instr(external_ref, ?) = 1",
            (now, collector, target_key, resource_kind,
             external_ref_prefix),
        )
    else:
        conn.execute(
            "UPDATE data_quality_issues SET active = 0, resolved_at = ? "
            "WHERE collector = ? AND target_key = ? AND resource_kind = ? "
            "AND active = 1",
            (now, collector, target_key, resource_kind),
        )
    # Re-mark current issues as active within the same scope.
    for dq_id in current_dq_ids:
        conn.execute(
            "UPDATE data_quality_issues SET active = 1, resolved_at = NULL "
            "WHERE id = ?",
            (dq_id,),
        )



def _digest_short(art_json: dict[str, Any]) -> str:
    """Extract a short digest reference from an artifact JSON."""
    d = art_json.get("digest", "")
    if isinstance(d, str) and d.startswith("sha256:"):
        return d[:19] + "..."
    return str(d)[:64]


# ---------------------------------------------------------------------------
# Helpers (shared with fixture importers)
# ---------------------------------------------------------------------------

def _upsert_artifact(
    conn: sqlite3.Connection,
    result: ImportResult,
    art: Any,
) -> str:
    """Upsert an artifact.  Returns the persisted database artifact ID."""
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
        conn.execute(
            "UPDATE artifacts SET application_id = COALESCE(?, application_id), "
            "media_type = COALESCE(?, media_type), artifact_kind = ?, "
            "size_bytes = COALESCE(?, size_bytes) WHERE id = ?",
            (art.application_id, art.media_type, art.artifact_kind,
             art.size_bytes, persisted_id),
        )
        result.artifacts_updated += 1
    else:
        persisted_id = art.id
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
        result.artifacts_created += 1
    return persisted_id


def _upsert_tag_db_id(
    conn: sqlite3.Connection,
    result: ImportResult | None,
    persisted_artifact_id: str,
    repository_uri: str,
    tag_name: str,
    observed_at: str,
) -> None:
    """Upsert a tag using the already-persisted artifact ID."""
    # Verify repository_uri consistency.
    art_repo = conn.execute(
        "SELECT repository_uri FROM artifacts WHERE id = ?",
        (persisted_artifact_id,),
    ).fetchone()
    if not art_repo:
        raise ValueError(
            f"artifact {persisted_artifact_id[:16]}... not found for tag '{tag_name}'"
        )
    if art_repo["repository_uri"] != repository_uri:
        raise ValueError(
            f"tag '{tag_name}' repository_uri {repository_uri} does not match "
            f"artifact {persisted_artifact_id[:16]}... repository "
            f"{art_repo['repository_uri']}"
        )

    existing = conn.execute(
        "SELECT artifact_id FROM artifact_tags "
        "WHERE repository_uri = ? AND tag = ?",
        (repository_uri, tag_name),
    ).fetchone()

    if existing:
        if existing["artifact_id"] == persisted_artifact_id:
            conn.execute(
                "UPDATE artifact_tags SET observed_at = ? "
                "WHERE repository_uri = ? AND tag = ?",
                (observed_at, repository_uri, tag_name),
            )
        else:
            conn.execute(
                "UPDATE artifact_tags SET artifact_id = ?, observed_at = ? "
                "WHERE repository_uri = ? AND tag = ?",
                (persisted_artifact_id, observed_at, repository_uri, tag_name),
            )
        if result:
            result.artifact_tags_updated += 1
    else:
        conn.execute(
            "INSERT INTO artifact_tags (artifact_id, repository_uri, tag, observed_at) "
            "VALUES (?, ?, ?, ?)",
            (persisted_artifact_id, repository_uri, tag_name, observed_at),
        )
        if result:
            result.artifact_tags_created += 1


def _upsert_referenced_artifact(
    conn: sqlite3.Connection,
    result: ImportResult | None,
    harbor_base_url: str,
    repository_name: str,
    digest_str: str,
    platform: dict[str, Any],
    application_id: str | None,
) -> None:
    """Upsert a referenced child manifest."""
    from .shared import oci_repository_uri

    _validate_sha256_digest(digest_str, "reference.child_digest")
    digest_hex = digest_str[7:]

    repository_uri = oci_repository_uri(harbor_base_url, repository_name)
    platform_os = platform.get("os") or None
    platform_arch = platform.get("architecture") or None

    existing = conn.execute(
        "SELECT id FROM artifacts "
        "WHERE repository_uri = ? AND digest_algorithm = ? AND digest_hex = ? "
        "AND (platform_os = ? OR (platform_os IS NULL AND ? IS NULL)) "
        "AND (platform_arch = ? OR (platform_arch IS NULL AND ? IS NULL))",
        (
            repository_uri, "sha256", digest_hex,
            platform_os, platform_os,
            platform_arch, platform_arch,
        ),
    ).fetchone()

    if existing:
        return

    seed = f"{repository_uri}:sha256:{digest_hex}"
    if platform_os:
        seed += f":{platform_os}"
    if platform_arch:
        seed += f":{platform_arch}"
    art_id = stable_id("art", seed)

    conn.execute(
        "INSERT INTO artifacts (id, application_id, repository_uri, "
        "digest_algorithm, digest_hex, media_type, artifact_kind, "
        "platform_os, platform_arch) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (art_id, application_id, repository_uri, "sha256", digest_hex,
         None, "ociImage", platform_os, platform_arch),
    )
    if result:
        result.artifacts_created += 1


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


def _build_origin_reference(
    conn: sqlite3.Connection,
    build_run_id: str,
    artifact_id: str,
) -> dict[str, Any]:
    """Build the platform-built origin_reference JSON.

    Looks up build_run -> repository -> source_revision -> commit_sha
    and the application -> gitea repo URI to construct the full reference.
    Returns a structured dict — never raises; missing fields are omitted.
    """
    # Join through the chain: build_run -> repository -> source_revision.
    row = conn.execute(
        """
        SELECT
            b.provider,
            b.external_run_id,
            b.attempt,
            b.workflow_name,
            b.started_at,
            b.finished_at,
            r.canonical_uri     AS repo_uri,
            r.web_url          AS repo_web_url,
            r.provider_external_ref AS repo_provider_ref,
            sr.commit_sha,
            sr.ref             AS branch_ref,
            a.slug             AS app_slug
        FROM build_runs b
        JOIN repositories r ON r.id = b.repository_id
        LEFT JOIN source_revisions sr ON sr.id = b.revision_id
        LEFT JOIN applications a ON a.id = r.application_id
        WHERE b.id = ?
        """,
        (build_run_id,),
    ).fetchone()

    if not row:
        return {}

    ref: dict[str, Any] = {
        "build_provider": row["provider"],
        "build_run_id": str(row["external_run_id"]),
        "build_attempt": row["attempt"],
    }
    if row["commit_sha"]:
        ref["commit_sha"] = row["commit_sha"]
    if row["workflow_name"]:
        ref["workflow_name"] = row["workflow_name"]
    if row["branch_ref"]:
        ref["branch_ref"] = row["branch_ref"]
    if row["app_slug"]:
        ref["source_repository_slug"] = row["app_slug"]
    if row["repo_provider_ref"]:
        ref["source_repository_uri"] = row["repo_provider_ref"]
    elif row["repo_uri"]:
        ref["source_repository_uri"] = row["repo_uri"]
    # NOTE: source_url is derived from source_repository_uri; it is used for
    # display only and must NOT be used as a trust anchor.
    return ref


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


def _upsert_platform_built_origin(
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
    """Cross-class protected upsert of a platform-built origin for one artifact.

    The cross-class rules live in exactly one place:

      - No existing origin row   → INSERT platform-built.
      - Existing origin is       → refresh in place (a later, stronger
        platform-built             signal supercedes the earlier write).
      - Existing origin is       → promote to platform-built.  This is the
        unknown-local              only promotion allowed so far — a real
                                   build/source signal strictly outweighs
                                   "no link found".
      - Existing origin is any   → leave it untouched and (when
        other class                data_quality_issues is provided) emit a
                                   DQ issue so an operator notices.

    Returns True if a write happened, False otherwise.
    """
    origin_id_val = _origin_id(artifact_id, "platform-built")
    now = utcnow()

    existing = conn.execute(
        "SELECT id, origin_class, origin_reference_json "
        "FROM artifact_origins WHERE artifact_id = ?",
        (artifact_id,),
    ).fetchone()

    if existing:
        existing_class = existing["origin_class"]
        if existing_class == "platform-built":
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
            # Promote unknown-local → platform-built.  The platform-built
            # signal is strictly stronger than the absence of any link.
            conn.execute(
                "UPDATE artifact_origins "
                "SET origin_class = 'platform-built', "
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
        # Any other origin_class is a stronger upstream/operator signal.
        if data_quality_issues is not None:
            data_quality_issues.append({
                "collector": "gitea",
                "target_key": target_key or "",
                "resource_kind": "artifact_origin",
                "external_ref": artifact_id,
                "issue_code": "platform_build_skipped_existing_stronger_origin",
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
        "VALUES (?, ?, 'platform-built', ?, ?, ?, ?, ?)",
        (origin_id_val, artifact_id, ref_json, origin_verification_status,
         origin_verification_reason, now, operation_id),
    )
    return True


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


def _best_platform_built_source_link(
    conn: sqlite3.Connection,
    artifact_id: str,
) -> Any | None:
    """Return the single best verified platform-serving source_artifact_links row.

    Link-C contract (§6): platform-built is reconstructed only when an artifact
    has at least one ``link_status='verified'`` row whose ``link_source`` is in
    ``PLATFORM_BUILT_LINK_SOURCES``.  ``not_verified`` / ``rejected`` /
    ``execution_error`` rows are never trusted here — even when they are the
    only links present.  Among multiple verified rows the most recently seen
    one wins (deterministic tie-break by row id).
    """
    placeholders = ",".join("?" for _ in PLATFORM_BUILT_LINK_SOURCES)
    return conn.execute(
        f"SELECT id, artifact_id, source_repository_uri, source_revision_id, "
        f"commit_sha, digest_hex AS art_digest_hex, artifact_repository_uri, "
        f"build_run_id, provider, external_run_id, attempt, link_source, "
        f"link_status, link_reason, evidence_record_id, verification_record_id, "
        f"last_seen_at "
        f"FROM source_artifact_links "
        f"WHERE artifact_id = ? "
        f"  AND link_status = 'verified' "
        f"  AND link_source IN ({placeholders}) "
        f"ORDER BY last_seen_at DESC, id DESC LIMIT 1",
        (artifact_id, *sorted(PLATFORM_BUILT_LINK_SOURCES)),
    ).fetchone()


def assign_platform_built_origin_from_source_link(
    conn: sqlite3.Connection,
    artifact_id: str,
    operation_id: str | None = None,
    data_quality_issues: list[dict[str, Any]] | None = None,
    target_key: str = "",
) -> bool:
    """Reclassify a single artifact's origin from its verified source link.

    Link-D exception (R4 P1): used ONLY by the managed ``trusted-build-result``
    writer, which creates a link directly as verified with no verification
    record.  For any OTHER caller this wrapper checks only ``link_status`` and
    can bypass the R3 binding — it must not be used as a general production
    authority; validated platform Origins come from
    :func:`crl.origin_paths.recompute_current_origin`.

    Returns True when a platform-built origin was written.
    """
    link_row = _best_platform_built_source_link(conn, artifact_id)
    if link_row is None:
        return False
    return _upsert_platform_built_from_source_link(
        conn, artifact_id, link_row,
        operation_id=operation_id,
        data_quality_issues=data_quality_issues,
        target_key=target_key,
    )


def _upsert_platform_built_from_source_link(
    conn: sqlite3.Connection,
    artifact_id: str,
    link_row: Any,
    operation_id: str | None,
    data_quality_issues: list[dict[str, Any]] | None,
    target_key: str,
) -> bool:
    """Reclassify the artifact's origin using a verified source-link row."""
    origin_ref = _source_link_origin_reference(link_row)
    return _upsert_platform_built_origin(
        conn, artifact_id,
        json_str(origin_ref),
        "verified",
        origin_ref.get("link_source"),
        operation_id, data_quality_issues, target_key,
        conflict_summary="platform-built source link not applied",
    )













# ---------------------------------------------------------------------------
# Harbor inventory import (W5) — unconditionally neutralized discovery
# ---------------------------------------------------------------------------

def import_harbor_inventory_batch(
    db_path: str,
    harbor_origin: str,
    run_id: str,
    projects_json: list[dict[str, Any]],
    projects_authoritative: bool,
    repository_projects: dict[str, list[dict[str, Any]]],
    repository_authoritative: dict[str, bool],
    project_results: list[dict[str, Any]],
    collector: str = "harbor_inventory",
    target_key: str = "harbor:inventory",
    pages_fetched: int = 0,
    records_seen: int = 0,
    adapter_id: str = "builtin.harbor.v1",
) -> tuple[int, int, int, str]:
    """Import a Harbor inventory batch as NEUTRAL discovery only (W5).

    Harbor inventory is unconditionally neutralized into
    ``observed_repositories`` (adapter_id + canonical Repository URI), the
    read-only discovery projection.  It never authorizes, never confirms and
    is never a deletion gate: there is no ``not_visible`` transition and no
    historical inventory row is removed.  Invalid entries are quarantined with
    a data-quality issue.

    Returns ``(records_imported, records_quarantined, records_total, status)``
    where ``status`` is ``succeeded`` or ``succeeded_with_warnings``.
    """
    del projects_authoritative, repository_authoritative, project_results
    from . import scope_repositories as scope_repo
    from .shared import oci_repository_uri

    records_imported = 0
    records_quarantined = 0
    now = utcnow()
    dq_issues: list[dict[str, Any]] = []

    seen_names: set[str] = set()
    for i, project_json in enumerate(projects_json):
        if not isinstance(project_json, dict):
            dq_issues.append({
                "collector": collector,
                "target_key": target_key,
                "resource_kind": "project",
                "external_ref": str(i),
                "issue_code": "invalid_json_shape",
                "message": f"projects[{i}] is not a JSON object",
            })
            records_quarantined += 1
            continue
        name = project_json.get("name")
        if not isinstance(name, str) or not name or name in seen_names:
            dq_issues.append({
                "collector": collector,
                "target_key": target_key,
                "resource_kind": "project",
                "external_ref": str(name)[:64],
                "issue_code": "invalid_project",
                "message": "project name is missing or duplicated",
            })
            records_quarantined += 1
            continue
        seen_names.add(name)

    entries: list[tuple[str, str]] = []
    for proj_name, repo_list in repository_projects.items():
        for repo_json in repo_list:
            if not isinstance(repo_json, dict):
                records_quarantined += 1
                continue
            repo_name = repo_json.get("name")
            if not isinstance(repo_name, str) or not repo_name:
                records_quarantined += 1
                continue
            try:
                uri = oci_repository_uri(
                    harbor_origin, f"{proj_name}/{repo_name}")
            except (ValueError, TypeError):
                records_quarantined += 1
                continue
            entries.append((uri, proj_name))

    with database.open_connection(db_path) as conn:
        with conn:
            if entries:
                try:
                    records_imported += scope_repo.record_observed_repositories(
                        conn,
                        adapter_id=adapter_id,
                        entries=entries,
                        observed_at=now,
                    )
                except scope_repo.ScopePersistenceError as exc:
                    records_quarantined += len(entries)
                    dq_issues.append({
                        "collector": collector,
                        "target_key": target_key,
                        "resource_kind": "inventory",
                        "external_ref": None,
                        "issue_code": "invalid_inventory_entry",
                        "message": (
                            f"neutralized inventory import failed: {exc.code}"),
                    })
            for dq in dq_issues:
                _upsert_data_quality_issue(conn, dq, now)
            _upsert_checkpoint(conn, collector, target_key, run_id)
            has_warnings = records_quarantined > 0
            status = "succeeded" if not has_warnings \
                else "succeeded_with_warnings"
            conn.execute(
                "UPDATE sync_runs SET status = ?, finished_at = ?, "
                "pages_fetched = ?, records_seen = ?, "
                "records_imported = ?, records_quarantined = ? "
                "WHERE id = ?",
                (status, now, pages_fetched, records_seen,
                 records_imported, records_quarantined, run_id),
            )

    return (records_imported, records_quarantined,
            records_imported + records_quarantined, status)


def _dq_id(dq: dict[str, Any]) -> str:
    from .sync_state import make_dq_id
    return make_dq_id(
        dq["collector"], dq["target_key"],
        dq["resource_kind"], dq.get("external_ref"),
        dq["issue_code"],
    )

