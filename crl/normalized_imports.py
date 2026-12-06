"""Provider-neutral normalized batch importer — P1-B/P1-C (design §9.1).

``import_source_batch`` consumes a canonical
:class:`~crl.adapters.contracts.SourceImportBatch` plus the bound
:class:`~crl.adapters.capabilities.AdapterDescriptor`.  It never sees
Provider JSON and never imports Provider parsers/clients — parsing,
capability judgement and deep-link generation all happened at the Adapter
boundary.  Importing this module loads no Provider code and no
configuration implementation (guarded by
tests/test_core_provider_boundaries.py — audit P2-1).

P1-C adds the Provider-neutral registry entry points:

- ``import_registry_batch`` — one atomic work unit for a canonical
  :class:`~crl.adapters.contracts.RegistryImportBatch`: application,
  artifacts (``last_seen_at`` registry presence), tags plus tag-ending
  reconciliation (AUTHORITATIVE only), the validated repository link,
  data-quality issues, the success checkpoint and the sync-run terminal
  state;
- ``import_provider_observation_batch`` — one atomic work unit for a
  canonical :class:`~crl.adapters.contracts.ProviderObservationBatch`:
  vulnerability and accessory observations plus per-artifact accessory
  reconciliation.  Provider observations never touch ``evidence_records``,
  the checkpoint or the sync-run terminal state;
- ``import_registry_and_observation_batch`` — the combined single
  transaction used by production orchestration and the legacy compatibility
  wrapper so the pre-P1-C Harbor atomicity (artifacts + tags + observations
  in ONE transaction) is preserved.

The batch boundary enforces that OCI core identities (full sha256 digests,
canonical repository URIs) are validated before reaching the Importer; the
Importer still re-validates core identity and cross-object relations against
the database and never trusts Adapter-supplied internal ids.

Transaction semantics are the pre-P1-B Gitea importer's, kept byte-for-byte
where the projections are observable, plus the audited fail-closed
extensions:

- application, repository, revisions, build runs, external links,
  data-quality issues, checkpoint and the sync-run terminal state commit
  in ONE transaction; any exception rolls back the whole batch;
- the target sync run must EXIST, match the batch collector/target and
  still be ``running`` before anything is written, and must terminate
  exactly one row (audit P1-3) — projections never land without their
  audit subject;
- the batch must originate from the bound descriptor's adapter, and every
  external link must reference its batch subject (audit P1-2);
- persisted database IDs win over Adapter-supplied canonical IDs (natural
  key lookups first);
- the validated Artifact-origin recompute runs for artifacts linked to
  this repository's build runs inside the same work unit;
- CI capability missing is a data-quality record, never a fabricated
  authoritative empty run list — old runs are never cleared;
- the success checkpoint and DQ resolution only advance for an
  AUTHORITATIVE source snapshot.

The Importer re-validates core identity and cross-object relations against
the database — an Adapter-supplied batch is never trusted blindly.
"""

from __future__ import annotations

import json
import sqlite3
from typing import Any

from . import database
from .adapters.capabilities import AdapterDescriptor, Availability
from .adapters.contracts import (
    AdapterContractError,
    DataQualityCandidate,
    ProviderObservationBatch,
    RegistryImportBatch,
    SnapshotAuthority,
    SourceImportBatch,
)
from .origin_paths import recompute_current_origin
from .shared import (
    json_str,
    stable_id,
    utcnow,
    validate_external_link_href,
)
from .sync_state import make_dq_id

# Fixed DQ identity for a missing CI capability (legacy issue code so the
# projection stays identical; the human message comes from the Adapter).
_CI_CAPABILITY_DQ = {
    "resource_kind": "workflow_run",
    "issue_code": "collector_capability_missing",
}
_DEFAULT_CI_CAPABILITY_MESSAGE = (
    "CI run list capability missing for this target"
)

# External-link subject kinds (contract tokens — hyphen form, regression
# remediation P2-2).  The DQ projection normalizes resource kinds to the
# legacy snake_case; link subject kinds are NOT normalized: the contract
# token and the Importer check must be the same string.
_REPOSITORY_LINK_SUBJECT_KIND = "repository"
_CI_LINK_SUBJECT_KIND = "workflow-run"


# ---------------------------------------------------------------------------
# Provider-neutral SQL helpers (moved from crl/imports.py — audit P2-1)
# ---------------------------------------------------------------------------

def _upsert_data_quality_issue(
    conn: sqlite3.Connection,
    dq: dict[str, Any],
    now: str,
) -> None:
    """Upsert a data quality issue, incrementing count if active."""
    dq_id = make_dq_id(
        dq["collector"], dq["target_key"],
        dq["resource_kind"], dq.get("external_ref"),
        dq["issue_code"],
    )
    existing = conn.execute(
        "SELECT id, occurrence_count FROM data_quality_issues WHERE id = ?",
        (dq_id,),
    ).fetchone()
    if existing:
        conn.execute(
            "UPDATE data_quality_issues SET last_seen_at = ?, "
            "occurrence_count = ?, active = 1, message = ?, "
            "resolved_at = NULL WHERE id = ?",
            (now, existing["occurrence_count"] + 1,
             dq.get("message", "")[:1024], dq_id),
        )
    else:
        conn.execute(
            "INSERT INTO data_quality_issues "
            "(id, collector, target_key, resource_kind, external_ref, "
            "issue_code, message, first_seen_at, last_seen_at, "
            "occurrence_count, active) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (dq_id, dq["collector"], dq["target_key"],
             dq["resource_kind"], dq.get("external_ref"),
             dq["issue_code"], dq.get("message", "")[:1024],
             now, now, 1, 1),
        )


def _resolve_old_dq_issues(
    conn: sqlite3.Connection,
    target_key: str,
    current_dq_ids: set[str],
    now: str,
) -> None:
    """Mark active data quality issues that aren't in the current batch
    as resolved."""
    conn.execute(
        "UPDATE data_quality_issues SET active = 0, resolved_at = ? "
        "WHERE target_key = ? AND active = 1",
        (now, target_key),
    )
    # Re-mark current issues as active.
    for dq_id in current_dq_ids:
        conn.execute(
            "UPDATE data_quality_issues SET active = 1, resolved_at = NULL "
            "WHERE id = ?",
            (dq_id,),
        )


_SOURCE_DQ_RESOURCE_KINDS = ("repository", "commit")
_CI_DQ_RESOURCE_KINDS = ("workflow_run",)
_ORIGIN_DQ_RESOURCE_KINDS = ("artifact_origin",)


def _resolve_dq_domain(
    conn: sqlite3.Connection,
    collector: str,
    target_key: str,
    resource_kinds: tuple[str, ...],
    current_dq_ids: set[str],
    now: str,
) -> None:
    """Close the old issues of ONE collector/domain and reopen this batch's.

    Source and CI issues close independently; the collector/target filter also
    keeps legacy ``gitea``/``github``/``origin-recompute`` control rows out of
    the source-sync namespace even when their literal target key equals a
    canonical repository URI.
    """
    if not resource_kinds:
        return
    placeholders = ",".join("?" for _ in resource_kinds)
    conn.execute(
        "UPDATE data_quality_issues SET active = 0, resolved_at = ? "
        "WHERE collector = ? AND target_key = ? AND active = 1 "
        f"AND resource_kind IN ({placeholders})",
        (now, collector, target_key, *resource_kinds),
    )
    for dq_id in current_dq_ids:
        conn.execute(
            "UPDATE data_quality_issues SET active = 1, resolved_at = NULL "
            "WHERE id = ?",
            (dq_id,),
        )


def _resolve_origin_dq_domain(
    conn: sqlite3.Connection,
    collector: str,
    target_key: str,
    recomputed_artifact_ids: set[str],
    current_dq_ids: set[str],
    now: str,
) -> None:
    """Close Origin DQ only for Artifacts actually recomputed in this batch."""
    if recomputed_artifact_ids:
        placeholders = ",".join("?" for _ in recomputed_artifact_ids)
        conn.execute(
            "UPDATE data_quality_issues SET active = 0, resolved_at = ? "
            "WHERE collector = ? AND target_key = ? AND active = 1 "
            "AND resource_kind = 'artifact_origin' "
            f"AND external_ref IN ({placeholders})",
            (now, collector, target_key, *sorted(recomputed_artifact_ids)),
        )
    for dq_id in current_dq_ids:
        conn.execute(
            "UPDATE data_quality_issues SET active = 1, resolved_at = NULL "
            "WHERE id = ?",
            (dq_id,),
        )


def _upsert_checkpoint(
    conn: sqlite3.Connection,
    collector: str,
    target_key: str,
    run_id: str,
) -> None:
    """Write a success checkpoint."""
    now = utcnow()
    cursor_json = json.dumps({"version": 1, "mode": "full"}, sort_keys=True)
    conn.execute(
        "INSERT OR REPLACE INTO sync_checkpoints "
        "(collector, target_key, cursor_json, last_attempt_at, "
        "last_success_at, last_error_code, last_error_message, last_run_id) "
        "VALUES (?, ?, ?, ?, ?, NULL, NULL, ?)",
        (collector, target_key, cursor_json, now, now, run_id),
    )


# ---------------------------------------------------------------------------
# Canonical entry point
# ---------------------------------------------------------------------------

def import_source_batch(
    db_path: str,
    batch: SourceImportBatch,
    descriptor: AdapterDescriptor,
    *,
    run_id: str,
    collector: str,
    pages_fetched: int = 0,
    records_seen: int = 0,
    ci_capability_message: str | None = None,
    control_target_key: str | None = None,
    origin_collector: str = "origin-recompute",
    legacy_close_ci_dq_on_missing: bool = False,
) -> tuple[int, int, int]:
    """Import one canonical source batch atomically.

    On success: application + repository + revisions + build runs +
    external links + data quality + checkpoint + sync-run terminal state —
    all in one transaction.  Returns ``(records_imported,
    records_quarantined, total)``.  Raises on batch-level invariant or
    database failure — the whole transaction rolls back.

    ``control_target_key`` overrides ONLY the sync-run/checkpoint/DQ/Origin
    control identity (source sync uses the canonical Source Repository URI);
    adapter binding and external-link subjects keep the configured target key.
    """
    if not isinstance(batch, SourceImportBatch):
        raise AdapterContractError("batch must be a SourceImportBatch")
    if not isinstance(descriptor, AdapterDescriptor):
        raise AdapterContractError("descriptor must be an AdapterDescriptor")
    if not isinstance(run_id, str) or not run_id:
        raise AdapterContractError("run_id must be a non-empty string")
    if not isinstance(collector, str) or not collector:
        raise AdapterContractError("collector must be a non-empty string")
    if isinstance(pages_fetched, bool) or not isinstance(pages_fetched, int) \
            or pages_fetched < 0:
        raise AdapterContractError("pages_fetched must be a non-negative int")
    if isinstance(records_seen, bool) or not isinstance(records_seen, int) \
            or records_seen < 0:
        raise AdapterContractError("records_seen must be a non-negative int")
    _validate_batch_binding(batch, descriptor)

    source = batch.source
    target_key = control_target_key or source.target_key
    if not isinstance(target_key, str) or not target_key:
        raise AdapterContractError(
            "control_target_key must be a non-empty string")
    if not isinstance(origin_collector, str) or not origin_collector:
        raise AdapterContractError(
            "origin_collector must be a non-empty string")
    ci_capability_missing = (
        batch.ci is None and batch.ci_availability is Availability.MISSING
    )

    records_imported = 0
    # Every quality candidate is one isolated sub-record (legacy counting).
    records_quarantined = len(source.quality) + (
        len(batch.ci.quality) if batch.ci is not None else 0
    )
    data_quality_issues: list[dict[str, Any]] = []

    def _add_quality(quality: tuple[DataQualityCandidate, ...]) -> None:
        for candidate in quality:
            data_quality_issues.append({
                "collector": collector,
                "target_key": target_key,
                # The contract uses hyphen tokens; the DQ projection (and
                # its stable ids) use the legacy snake_case convention.
                "resource_kind": candidate.resource_kind.replace("-", "_"),
                "external_ref": candidate.external_ref,
                "issue_code": candidate.issue_code,
                "message": candidate.safe_message,
            })

    _add_quality(source.quality)
    source_issue_count = len(data_quality_issues)
    if batch.ci is not None:
        _add_quality(batch.ci.quality)
    ci_issue_end = len(data_quality_issues)
    if ci_capability_missing:
        data_quality_issues.append({
            "collector": collector,
            "target_key": target_key,
            "resource_kind": _CI_CAPABILITY_DQ["resource_kind"],
            "external_ref": None,
            "issue_code": _CI_CAPABILITY_DQ["issue_code"],
            "message": ci_capability_message
                       or _DEFAULT_CI_CAPABILITY_MESSAGE,
        })
        records_quarantined += 1

    def _dq_ids(issues: list[dict[str, Any]]) -> set[str]:
        return {
            make_dq_id(
                dq["collector"], dq["target_key"],
                dq["resource_kind"], dq.get("external_ref"),
                dq["issue_code"],
            )
            for dq in issues
        }

    with database.open_connection(db_path) as conn:
        with conn:
            _require_running_sync_run(conn, run_id, collector, target_key)
            origin_start = len(data_quality_issues)
            imported, recomputed_artifact_ids = _import_source_tx(
                conn, batch, target_key, origin_collector,
                data_quality_issues, collector=collector,
            )
            records_imported = imported

            _upsert_external_links(conn, batch, descriptor)

            now = utcnow()
            for dq in data_quality_issues:
                _upsert_data_quality_issue(conn, dq, now)

            if source.authority is SnapshotAuthority.AUTHORITATIVE:
                _resolve_dq_domain(
                    conn, collector, target_key,
                    _SOURCE_DQ_RESOURCE_KINDS,
                    _dq_ids(data_quality_issues[:source_issue_count]),
                    now,
                )
                ci_current_issues = data_quality_issues[
                    source_issue_count:ci_issue_end]
                if ci_capability_missing and legacy_close_ci_dq_on_missing:
                    # Legacy v1 keeps its baseline authoritative-Source DQ
                    # lifecycle: a capability-missing batch still closes older
                    # workflow-run DQ, while the current capability DQ is
                    # re-opened below.  v2 leaves the flag off (R4 §5).
                    ci_current_issues = [data_quality_issues[ci_issue_end]]
                if batch.ci is not None or (
                    ci_capability_missing and legacy_close_ci_dq_on_missing
                ):
                    _resolve_dq_domain(
                        conn, collector, target_key,
                        _CI_DQ_RESOURCE_KINDS,
                        _dq_ids(ci_current_issues),
                        now,
                    )
                _resolve_origin_dq_domain(
                    conn, origin_collector, target_key,
                    recomputed_artifact_ids,
                    _dq_ids(data_quality_issues[origin_start:]),
                    now,
                )
                _upsert_checkpoint(conn, collector, target_key, run_id)

            status = (
                "succeeded" if records_quarantined == 0
                else "succeeded_with_warnings"
            )
            cursor = conn.execute(
                "UPDATE sync_runs SET status = ?, finished_at = ?, "
                "pages_fetched = ?, records_seen = ?, "
                "records_imported = ?, records_quarantined = ? "
                "WHERE id = ? AND status = 'running'",
                (status, now, pages_fetched, records_seen,
                 records_imported, records_quarantined, run_id),
            )
            if cursor.rowcount != 1:
                raise AdapterContractError(
                    f"sync run '{run_id}' did not terminate exactly one "
                    "running row — rolling back the whole batch"
                )

    return (records_imported, records_quarantined,
            records_imported + records_quarantined)


def _validate_batch_binding(
    batch: SourceImportBatch,
    descriptor: AdapterDescriptor,
) -> None:
    """Fail closed when the batch does not belong to the bound descriptor
    or its link subjects do not reference the batch's own objects
    (audit P1-2)."""
    if batch.source.adapter_id != descriptor.adapter_id:
        raise AdapterContractError(
            f"batch adapter '{batch.source.adapter_id}' does not match "
            f"the bound descriptor adapter '{descriptor.adapter_id}'"
        )
    for link in batch.source.links:
        if link.subject_kind != _REPOSITORY_LINK_SUBJECT_KIND:
            raise AdapterContractError(
                "source collection links must have subject_kind "
                f"'{_REPOSITORY_LINK_SUBJECT_KIND}'"
            )
        if link.subject_id != batch.source.target_key:
            raise AdapterContractError(
                "source repository link subject_id must equal the batch "
                "target_key"
            )
    if batch.ci is not None:
        if batch.ci.adapter_id != descriptor.adapter_id:
            raise AdapterContractError(
                f"ci collection adapter '{batch.ci.adapter_id}' does not "
                f"match the bound descriptor adapter "
                f"'{descriptor.adapter_id}'"
            )
        run_ids = {run.external_run_id for run in batch.ci.build_runs}
        for link in batch.ci.links:
            if link.subject_kind != _CI_LINK_SUBJECT_KIND:
                raise AdapterContractError(
                    "ci collection links must have subject_kind "
                    f"'{_CI_LINK_SUBJECT_KIND}'"
                )
            if link.subject_id not in run_ids:
                raise AdapterContractError(
                    "ci link subject_id must reference a build run in the "
                    "same collection"
                )


def _require_running_sync_run(
    conn: sqlite3.Connection,
    run_id: str,
    collector: str,
    target_key: str,
) -> None:
    """Audit P1-3: projections may only land inside an existing, matching,
    still-running sync run.  Any mismatch fails the whole batch before a
    single write."""
    row = conn.execute(
        "SELECT collector, target_key, status FROM sync_runs WHERE id = ?",
        (run_id,),
    ).fetchone()
    if row is None:
        raise AdapterContractError(
            f"sync run '{run_id}' does not exist — projections require "
            "begin_sync_run first"
        )
    if row["collector"] != collector or row["target_key"] != target_key:
        raise AdapterContractError(
            f"sync run '{run_id}' belongs to collector/target "
            f"('{row['collector']}', '{row['target_key']}') but the batch "
            f"is ('{collector}', '{target_key}')"
        )
    if row["status"] != "running":
        raise AdapterContractError(
            f"sync run '{run_id}' is already terminal "
            f"('{row['status']}') — each batch needs its own run"
        )


def _import_source_tx(
    conn: sqlite3.Connection,
    batch: SourceImportBatch,
    origin_target_key: str,
    origin_collector: str,
    data_quality_issues: list[dict[str, Any]],
    *,
    collector: str | None = None,
) -> tuple[int, set[str]]:
    """Canonical application/repository/revision/run upserts inside the
    caller's transaction.  Returns ``(records_imported, recomputed_artifact_ids)``
    — the caller counts quarantined sub-records from the batch quality
    candidates and closes only the Origin DQ of the actually recomputed
    Artifacts."""
    source = batch.source
    records_imported = 0
    # A duplicate SHA conflict keeps the persisted Revision projection exactly:
    # the batch's first record may be inserted when no row exists, but it must
    # never update an already-persisted ref/committed_at (R4 §5, audit B1).
    conflict_commit_shas = {
        candidate.external_ref
        for candidate in source.quality
        if candidate.resource_kind == "commit"
        and candidate.issue_code == "duplicate_commit_conflict"
        and isinstance(candidate.external_ref, str)
    }

    # 1. Upsert the application — persisted ID wins.
    existing_app = conn.execute(
        "SELECT id FROM applications WHERE slug = ?",
        (source.application.slug,),
    ).fetchone()
    if existing_app:
        app_id = existing_app["id"]
    else:
        app_id = stable_id("app", source.application.slug)
        conn.execute(
            "INSERT INTO applications (id, slug, display_name, created_at) "
            "VALUES (?, ?, ?, ?)",
            (app_id, source.application.slug,
             source.application.display_name, utcnow()),
        )
    records_imported += 1

    # 2. Upsert the repository — persisted ID wins.
    repo = source.repository
    existing_repo = conn.execute(
        "SELECT id FROM repositories WHERE canonical_uri = ?",
        (repo.canonical_uri,),
    ).fetchone()
    if existing_repo:
        repo_id = existing_repo["id"]
        conn.execute(
            "UPDATE repositories SET application_id = ?, "
            "provider_external_ref = ?, web_url = ? WHERE canonical_uri = ?",
            (app_id, repo.provider_external_ref, repo.web_url,
             repo.canonical_uri),
        )
    else:
        repo_id = repo.id
        conn.execute(
            "INSERT INTO repositories (id, application_id, canonical_uri, "
            "provider, provider_external_ref, web_url) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (repo_id, app_id, repo.canonical_uri,
             repo.provider, repo.provider_external_ref, repo.web_url),
        )
    records_imported += 1

    # 3. Revisions — persisted ID wins; insert ids derive from the
    #    persisted repository id (legacy identity scheme).
    revision_map: dict[str, str] = {}
    for rev in source.revisions:
        if rev.repository_id != repo.id:
            raise AdapterContractError(
                "revision does not belong to the batch repository"
            )
        existing_rev = conn.execute(
            "SELECT id FROM source_revisions "
            "WHERE repository_id = ? AND commit_sha = ?",
            (repo_id, rev.commit_sha),
        ).fetchone()
        if existing_rev:
            rev_id = existing_rev["id"]
            if rev.commit_sha not in conflict_commit_shas:
                conn.execute(
                    "UPDATE source_revisions SET ref = COALESCE(?, ref), "
                    "committed_at = COALESCE(?, committed_at) WHERE id = ?",
                    (rev.ref, rev.committed_at, rev_id),
                )
        else:
            rev_id = stable_id("rev", f"{repo_id}:{rev.commit_sha}")
            conn.execute(
                "INSERT INTO source_revisions (id, repository_id, "
                "commit_sha, ref, committed_at) VALUES (?, ?, ?, ?, ?)",
                (rev_id, repo_id, rev.commit_sha,
                 rev.ref, rev.committed_at),
            )
        records_imported += 1
        revision_map[rev.commit_sha] = rev_id

    # 4. CI build runs (canonical objects; core-identity re-validation).
    if batch.ci is not None:
        for run in batch.ci.build_runs:
            if run.repository_id != repo.id:
                raise AdapterContractError(
                    "build run does not belong to the batch repository"
                )
            revision_id = revision_map.get(run.head_sha) \
                if run.head_sha is not None else None
            if revision_id is None:
                raise AdapterContractError(
                    "build run head_sha does not resolve inside the batch "
                    "source collection — the Adapter must isolate it as a "
                    "data-quality candidate"
                )
            existing_build = conn.execute(
                "SELECT id, revision_id FROM build_runs "
                "WHERE repository_id = ? AND provider = ? "
                "AND external_run_id = ? AND attempt = ?",
                (repo_id, run.provider, run.external_run_id, run.attempt),
            ).fetchone()
            if existing_build:
                if existing_build["revision_id"] is not None \
                        and existing_build["revision_id"] != revision_id:
                    data_quality_issues.append({
                        "collector": collector or origin_collector,
                        "target_key": origin_target_key,
                        "resource_kind": "workflow_run",
                        "external_ref": run.external_run_id,
                        "issue_code": "build_run_revision_conflict",
                        "message": (
                            "CI run head_sha does not match the BuildRun's "
                            "fixed Revision"),
                    })
                conn.execute(
                    "UPDATE build_runs SET "
                    "revision_id = COALESCE(revision_id, ?), "
                    "workflow_name = COALESCE(?, workflow_name), "
                    "status = ?, conclusion = ?, "
                    "started_at = COALESCE(?, started_at), "
                    "finished_at = COALESCE(?, finished_at) "
                    "WHERE id = ?",
                    (revision_id, run.workflow_name,
                     run.status, run.conclusion,
                     run.started_at, run.finished_at,
                     existing_build["id"]),
                )
            else:
                build_id = stable_id(
                    "build",
                    f"{repo_id}:{run.provider}:{run.external_run_id}:"
                    f"{run.attempt}",
                )
                conn.execute(
                    "INSERT INTO build_runs (id, repository_id, revision_id, "
                    "provider, external_run_id, attempt, workflow_name, "
                    "status, conclusion, started_at, finished_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (build_id, repo_id, revision_id,
                     run.provider, run.external_run_id, run.attempt,
                     run.workflow_name, run.status, run.conclusion,
                     run.started_at, run.finished_at),
                )
            records_imported += 1

    # R4 P1: the platform-built Origin is only ever projected from
    # R3-validated active paths.  Artifacts whose source links reference
    # build runs of this repository are re-evaluated in this same work
    # unit; one event time is captured for the whole batch.
    recomputed_artifact_ids: set[str] = set()
    synced_build_run_ids = [
        row[0] for row in conn.execute(
            "SELECT id FROM build_runs WHERE repository_id = ?", (repo_id,)
        ).fetchall()
    ]
    if synced_build_run_ids:
        art_ids_from_links: list[str] = [
            r[0] for r in conn.execute(
                "SELECT DISTINCT artifact_id FROM source_artifact_links "
                "WHERE build_run_id IN ("
                + ",".join("?" for _ in synced_build_run_ids)
                + ")",
                synced_build_run_ids,
            ).fetchall()
        ]
        if art_ids_from_links:
            sync_event_now = utcnow()
            for art_id in art_ids_from_links:
                recomputed_artifact_ids.add(art_id)
                recompute_current_origin(
                    conn, art_id,
                    data_quality_issues=data_quality_issues,
                    target_key=origin_target_key,
                    collector=origin_collector,
                    now=sync_event_now,
                )

    return records_imported, recomputed_artifact_ids


def _upsert_external_links(
    conn: sqlite3.Connection,
    batch: SourceImportBatch,
    descriptor: AdapterDescriptor,
) -> None:
    """Write Adapter-produced external links after re-checking each href
    against the bound Descriptor Origin (defense in depth — the Adapter
    already validated at construction).  A link that fails the re-check is
    a contract violation and fails the batch."""
    candidates = tuple(batch.source.links) + (
        tuple(batch.ci.links) if batch.ci is not None else ()
    )
    if not candidates:
        return
    allowed_origins = [descriptor.origin] if descriptor.origin else []
    namespace = batch.source.repository.provider
    for candidate in candidates:
        if not allowed_origins or \
                validate_external_link_href(candidate.href, allowed_origins) \
                is None:
            raise AdapterContractError(
                "external link href does not belong to the descriptor "
                "origin — the Adapter boundary must not emit cross-origin "
                "links"
            )
        link_id = stable_id(
            "link",
            f"{candidate.subject_kind}:{candidate.href}:"
            f"{namespace}:{candidate.rel}",
        )
        conn.execute(
            "INSERT OR REPLACE INTO external_links "
            "(id, subject_kind, subject_id, provider, rel, href) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (link_id, candidate.subject_kind, candidate.subject_id,
             namespace, candidate.rel, candidate.href),
        )


# ---------------------------------------------------------------------------
# Registry / Provider-observation import — P1-C (design §9.1/§8.2)
# ---------------------------------------------------------------------------
#
# The batch boundary validates core identities (full sha256 digests, canonical
# repository URIs) before anything reaches the Importer.  These entry points
# re-validate against the database, persist the canonical projections and
# keep the pre-P1-C Harbor observable semantics: authoritative-only tag
# ending, authoritative-only DQ resolution and checkpoint advance,
# ``last_seen_at`` registry presence, per-artifact accessory reconciliation,
# and single-transaction atomicity when both batches are imported together.

# External-link subject kind for registry targets.  The persistence
# namespace (``external_links.provider``) is derived from the bound
# Descriptor's adapter id prefix (audit P2-3) — the Provider-neutral
# importer never hardcodes a Provider name; a second OCI provider derives
# its own namespace the same way and keeps the legacy stable-id scheme.
_REGISTRY_LINK_SUBJECT_KIND = "repository"


def _provider_namespace(descriptor: AdapterDescriptor) -> str:
    """The Provider display/persistence namespace for a registry link.

    Derived from the server-configuration adapter id's first segment
    (``harbor.default`` → ``harbor``).  This keeps the pre-P1-C
    ``external_links.provider`` and stable link id byte-for-byte for the
    current single-Harbor deployment while staying Provider-neutral.
    """
    return descriptor.adapter_id.split(".", 1)[0]

# Fixed DQ identities for synthesized sync facts (legacy issue codes so the
# projection stays identical; messages are fixed sanitized strings).
_REGISTRY_ANOMALOUS_EMPTY_DQ = {
    "resource_kind": "artifact",
    "issue_code": "anomalous_empty_snapshot",
}
_ACCESSORY_FETCH_FAILED_DQ = {
    "resource_kind": "accessory",
    "issue_code": "accessory_fetch_failed",
}
_ANOMALOUS_EMPTY_DQ_MESSAGE = (
    "{count} repository(s) had empty artifact API response despite "
    "non-zero or missing artifact_count metadata"
)
_ACCESSORY_FETCH_FAILED_DQ_MESSAGE = (
    "{count} artifact(s) had accessory fetch failures"
)


def _append_quality_dq(
    data_quality_issues: list[dict[str, Any]],
    collector: str,
    target_key: str,
    quality: tuple[DataQualityCandidate, ...],
) -> None:
    """Convert Adapter-isolated quality candidates into DQ dicts (contract
    hyphen tokens normalized to the legacy snake_case projection)."""
    for candidate in quality:
        data_quality_issues.append({
            "collector": collector,
            "target_key": target_key,
            "resource_kind": candidate.resource_kind.replace("-", "_"),
            "external_ref": candidate.external_ref,
            "issue_code": candidate.issue_code,
            "message": candidate.safe_message,
        })


def _collect_dq_ids(
    dq_ids: set[str],
    data_quality_issues: list[dict[str, Any]],
) -> None:
    for dq in data_quality_issues:
        dq_ids.add(make_dq_id(
            dq["collector"], dq["target_key"],
            dq["resource_kind"], dq.get("external_ref"),
            dq["issue_code"],
        ))


def _upsert_dq_list(
    conn: sqlite3.Connection,
    data_quality_issues: list[dict[str, Any]],
    now: str,
) -> None:
    for dq in data_quality_issues:
        _upsert_data_quality_issue(conn, dq, now)


# ---------------------------------------------------------------------------
# Phase A origin helpers (moved from crl/imports.py — Provider-neutral)
# ---------------------------------------------------------------------------

def _origin_id_for(artifact_id: str, origin_class: str) -> str:
    """Deterministic origin id — identical scheme to ``crl.imports``."""
    return stable_id("ao", f"origin:{artifact_id}:{origin_class}")


def _upsert_origin_unknown_local(
    conn: sqlite3.Connection,
    artifact_id: str,
    operation_id: str | None = None,
) -> None:
    """Upsert an unknown-local origin for one artifact unless it already has
    an origin record or a build link (caller checks the build link)."""
    existing = conn.execute(
        "SELECT id FROM artifact_origins WHERE artifact_id = ?",
        (artifact_id,),
    ).fetchone()
    if existing:
        return
    origin_ref: dict[str, Any] = {"reason": "no-build-link-found"}
    origin_id = _origin_id_for(artifact_id, "unknown-local")
    now = utcnow()
    conn.execute(
        "INSERT INTO artifact_origins "
        "(id, artifact_id, origin_class, origin_reference_json, "
        " origin_verification_status, observed_at, created_by_operation_id) "
        "VALUES (?, ?, 'unknown-local', ?, 'not_applicable', ?, ?)",
        (origin_id, artifact_id, json_str(origin_ref), now, operation_id),
    )


def assign_unknown_local_origins_for_sync(
    conn: sqlite3.Connection,
    artifact_ids: list[str],
) -> int:
    """Assign unknown-local origin to all artifacts that have NO existing
    origin record and NO build_artifacts link.

    Artifacts already tagged with any origin_class are left untouched.
    Returns the number of origins written.
    """
    count = 0
    for artifact_id in artifact_ids:
        existing = conn.execute(
            "SELECT id FROM artifact_origins WHERE artifact_id = ?",
            (artifact_id,),
        ).fetchone()
        if existing:
            continue
        has_build = conn.execute(
            "SELECT 1 FROM build_artifacts WHERE artifact_id = ? LIMIT 1",
            (artifact_id,),
        ).fetchone()
        if has_build:
            continue
        _upsert_origin_unknown_local(conn, artifact_id)
        count += 1
    return count


# ---------------------------------------------------------------------------
# Registry tx helpers
# ---------------------------------------------------------------------------

def _canonical_artifact_id(art: Any) -> str:
    """Recompute the canonical artifact id from repository URI, digest and
    platform (audit P1-4).  The Importer never trusts an Adapter-supplied
    internal id: an artifact whose id differs from this canonical value fails
    the batch instead of being persisted under a caller-controlled identity.
    """
    seed = f"{art.repository_uri}:{art.digest_algorithm}:{art.digest_hex}"
    if art.platform_os:
        seed += f":{art.platform_os}"
    if art.platform_arch:
        seed += f":{art.platform_arch}"
    return stable_id("art", seed)


def _upsert_registry_artifact(
    conn: sqlite3.Connection,
    art: Any,
    app_id: str,
    last_seen_at: str | None,
) -> tuple[str, str]:
    """Upsert one artifact with the persisted application id.

    The artifact id is re-derived and validated against the batch's canonical
    identity (audit P1-4): a caller-supplied id that is not the canonical
    ``stable_id("art", <repository_uri>:sha256:<digest>[:platform])`` fails
    the batch.  ``last_seen_at`` is stamped only when the caller passes it
    (registry sync snapshots); other callers leave it NULL so the
    registry-presence projection stays unknown, never falsely present.
    Returns ``(persisted_id, digest_hex)``.
    """
    canonical_id = _canonical_artifact_id(art)
    if art.id != canonical_id:
        raise AdapterContractError(
            f"artifact id '{art.id}' is not the canonical id for this "
            f"digest/platform — refusing to persist a caller-controlled id"
        )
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
                (app_id, art.media_type, art.artifact_kind,
                 art.size_bytes, last_seen_at, persisted_id),
            )
        else:
            conn.execute(
                "UPDATE artifacts SET application_id = COALESCE(?, application_id), "
                "media_type = COALESCE(?, media_type), artifact_kind = ?, "
                "size_bytes = COALESCE(?, size_bytes) WHERE id = ?",
                (app_id, art.media_type, art.artifact_kind,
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
                (persisted_id, app_id, art.repository_uri,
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
                (persisted_id, app_id, art.repository_uri,
                 art.digest_algorithm, art.digest_hex, art.media_type,
                 art.artifact_kind, art.platform_os, art.platform_arch,
                 art.size_bytes),
            )
    return persisted_id, art.digest_hex


def _upsert_registry_tag(
    conn: sqlite3.Connection,
    persisted_artifact_id: str,
    repository_uri: str,
    tag_name: str,
    observed_at: str,
) -> None:
    """Upsert one tag binding using the persisted artifact id."""
    art_repo = conn.execute(
        "SELECT repository_uri FROM artifacts WHERE id = ?",
        (persisted_artifact_id,),
    ).fetchone()
    if not art_repo:
        raise ValueError(
            f"artifact {persisted_artifact_id[:16]}... not found for "
            f"tag '{tag_name}'"
        )
    if art_repo["repository_uri"] != repository_uri:
        raise ValueError(
            f"tag '{tag_name}' repository_uri {repository_uri} does not "
            f"match artifact {persisted_artifact_id[:16]}... repository "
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
    else:
        conn.execute(
            "INSERT INTO artifact_tags (artifact_id, repository_uri, tag, observed_at) "
            "VALUES (?, ?, ?, ?)",
            (persisted_artifact_id, repository_uri, tag_name, observed_at),
        )


def _import_registry_tx(
    conn: sqlite3.Connection,
    batch: RegistryImportBatch,
    data_quality_issues: list[dict[str, Any]],
    last_seen_at: str | None,
) -> tuple[int, dict[str, tuple[str, str]]]:
    """Upsert application + artifacts + tags (with authoritative tag ending)
    + Phase A unknown-local origins inside the caller's transaction.

    Returns ``(records_imported, artifact_info)`` where ``artifact_info``
    maps the canonical batch artifact id to ``(persisted_id, digest_hex)``
    for the observation importer.
    """
    records_imported = 0

    existing_app = conn.execute(
        "SELECT id FROM applications WHERE slug = ?",
        (batch.application.slug,),
    ).fetchone()
    if existing_app:
        app_id = existing_app["id"]
    else:
        app_id = stable_id("app", batch.application.slug)
        conn.execute(
            "INSERT INTO applications (id, slug, display_name, created_at) "
            "VALUES (?, ?, ?, ?)",
            (app_id, batch.application.slug,
             batch.application.display_name, utcnow()),
        )
    records_imported += 1

    primary_ids = (
        batch.primary_ids if batch.primary_ids is not None
        else {a.id for a in batch.artifacts}
    )
    artifact_info: dict[str, tuple[str, str]] = {}
    for artifact in batch.artifacts:
        if artifact.repository_uri != batch.repository_uri:
            raise AdapterContractError(
                "artifact does not belong to the batch repository_uri"
            )
        # Legacy registry-presence semantics: ``last_seen_at`` is stamped on
        # TOP-LEVEL artifacts only — child manifests are secondary projections
        # and keep NULL so the presence classifier never fabricates presence
        # for objects the legacy snapshot never tracked.
        stamp = last_seen_at if artifact.id in primary_ids else None
        persisted, digest_hex = _upsert_registry_artifact(
            conn, artifact, app_id, stamp,
        )
        artifact_info[artifact.id] = (persisted, digest_hex)
        # Legacy accounting: only TOP-LEVEL artifacts count as imported
        # records — child manifests are secondary projections (audit P1-2).
        if artifact.id in primary_ids:
            records_imported += 1

    snapshot_tags: set[str] = set()
    for tag in batch.tags:
        if tag.repository_uri != batch.repository_uri:
            raise AdapterContractError(
                "tag does not belong to the batch repository_uri"
            )
        info = artifact_info.get(tag.artifact_id)
        if info is None:
            raise AdapterContractError(
                "tag references an artifact outside the registry batch"
            )
        _upsert_registry_tag(
            conn, info[0], tag.repository_uri, tag.tag, tag.observed_at,
        )
        snapshot_tags.add(tag.tag)

    # Tag ending is only safe for an authoritative snapshot: an
    # indeterminate/partial snapshot can neither prove a tag is gone nor
    # that it moved.
    if batch.authority is SnapshotAuthority.AUTHORITATIVE:
        existing_tags = conn.execute(
            "SELECT tag FROM artifact_tags WHERE repository_uri = ?",
            (batch.repository_uri,),
        ).fetchall()
        for row in existing_tags:
            if row["tag"] not in snapshot_tags:
                conn.execute(
                    "DELETE FROM artifact_tags "
                    "WHERE repository_uri = ? AND tag = ?",
                    (batch.repository_uri, row["tag"]),
                )

    synced_ids = [info[0] for info in artifact_info.values()]
    if synced_ids:
        assign_unknown_local_origins_for_sync(conn, synced_ids)

    return records_imported, artifact_info


def _resolve_observation_artifact(
    conn: sqlite3.Connection,
    canonical_id: str,
    repository_uri: str,
) -> tuple[str, str]:
    """Resolve an observation's canonical artifact id to its persisted row.

    The resolved artifact must belong to the observation batch's repository
    (audit P1-4): an observation can never attach to an Artifact of a
    different repository/target.  Fails closed otherwise.
    """
    row = conn.execute(
        "SELECT id, digest_hex, repository_uri FROM artifacts WHERE id = ?",
        (canonical_id,),
    ).fetchone()
    if row is None:
        raise AdapterContractError(
            f"observation references artifact '{canonical_id}' which is not "
            "in the registry projection — import the registry batch first"
        )
    if row["repository_uri"] != repository_uri:
        raise AdapterContractError(
            f"observation references artifact '{canonical_id}' in "
            f"repository '{row['repository_uri']}' which does not match the "
            f"observation batch repository '{repository_uri}' — "
            "cross-repository observation references are rejected"
        )
    return row["id"], row["digest_hex"]


def _upsert_vulnerability_observation(
    conn: sqlite3.Connection,
    persisted_artifact_id: str,
    vuln: Any,
) -> None:
    """Upsert a vulnerability observation with the persisted artifact id."""
    conn.execute(
        "INSERT OR REPLACE INTO artifact_vulnerability_observations "
        "(artifact_id, scan_status, severity, total, fixable, "
        "critical, high, medium, low, report_id, started_at, "
        "finished_at, observed_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (persisted_artifact_id, vuln.scan_status, vuln.severity,
         vuln.total, vuln.fixable, vuln.critical, vuln.high,
         vuln.medium, vuln.low, vuln.report_id,
         vuln.start_time, vuln.end_time, utcnow()),
    )


def _upsert_accessory_observation(
    conn: sqlite3.Connection,
    persisted_artifact_id: str,
    acc: Any,
) -> None:
    """Upsert an accessory observation with the persisted parent id."""
    conn.execute(
        "INSERT OR REPLACE INTO artifact_accessory_observations "
        "(parent_artifact_id, accessory_digest, accessory_type, "
        "size_bytes, observed_at) "
        "VALUES (?, ?, ?, ?, ?)",
        (persisted_artifact_id, acc.accessory_digest, acc.accessory_type,
         acc.size, acc.observed_at),
    )


def _import_observations_tx(
    conn: sqlite3.Connection,
    batch: ProviderObservationBatch,
    artifact_info: dict[str, tuple[str, str]],
    accessory_trusted_digests: frozenset[str],
    data_quality_issues: list[dict[str, Any]],
    *,
    allow_db_resolution: bool,
) -> int:
    """Upsert vulnerability + accessory observations and reconcile accessory
    observations per trusted artifact inside the caller's transaction.

    Accessory reconciliation deletes stale observations ONLY for artifacts
    whose accessory snapshot was fully trusted (fetch + parse succeeded) —
    a partial failure must never delete old observations.  When
    ``artifact_info`` carries the current registry snapshot, every
    observation MUST reference one of its artifacts (audit P1-4); the
    standalone entry resolves against the persisted projection but only for
    the batch's own repository.  Returns records_imported.
    """
    if accessory_trusted_digests is None:
        accessory_trusted_digests = frozenset()
    records_imported = 0

    for vuln in batch.vulnerabilities:
        info = artifact_info.get(vuln.artifact_id)
        if info is None:
            if not allow_db_resolution:
                raise AdapterContractError(
                    "observation references an artifact outside the current "
                    "registry batch — the combined import requires every "
                    "observation to reference a batch artifact"
                )
            info = _resolve_observation_artifact(
                conn, vuln.artifact_id, batch.repository_uri,
            )
        _upsert_vulnerability_observation(conn, info[0], vuln)
        records_imported += 1

    observed_keys_by_artifact: dict[str, set[tuple[str, str]]] = {}
    for acc in batch.accessories:
        info = artifact_info.get(acc.parent_artifact_id)
        if info is None:
            if not allow_db_resolution:
                raise AdapterContractError(
                    "observation references an artifact outside the current "
                    "registry batch — the combined import requires every "
                    "observation to reference a batch artifact"
                )
            info = _resolve_observation_artifact(
                conn, acc.parent_artifact_id, batch.repository_uri,
            )
        persisted, _digest_hex = info
        observed_keys_by_artifact.setdefault(persisted, set()).add(
            (acc.accessory_digest, acc.accessory_type)
        )
        _upsert_accessory_observation(conn, persisted, acc)
        records_imported += 1

    for _canonical_id, (persisted, digest_hex) in artifact_info.items():
        if digest_hex not in accessory_trusted_digests:
            continue
        observed = observed_keys_by_artifact.get(persisted, set())
        existing = conn.execute(
            "SELECT accessory_digest, accessory_type "
            "FROM artifact_accessory_observations "
            "WHERE parent_artifact_id = ?",
            (persisted,),
        ).fetchall()
        for ex in existing:
            key = (ex["accessory_digest"], ex["accessory_type"])
            if key not in observed:
                conn.execute(
                    "DELETE FROM artifact_accessory_observations "
                    "WHERE parent_artifact_id = ? "
                    "AND accessory_digest = ? AND accessory_type = ?",
                    (persisted, ex["accessory_digest"], ex["accessory_type"]),
                )

    return records_imported


def _upsert_registry_links(
    conn: sqlite3.Connection,
    batch: RegistryImportBatch,
    descriptor: AdapterDescriptor,
) -> None:
    """Write the validated repository link after re-checking the href against
    the bound Descriptor Origin.  The row uses the legacy sync link identity
    (``artifact:{repository_uri}:{namespace}:provider-ui``) and the namespace
    derived from the Descriptor (audit P2-3) so the pre-P1-C external_links
    projection is preserved exactly for the current single-Harbor deployment
    while staying Provider-neutral."""
    candidates = batch.links
    if not candidates:
        return
    namespace = _provider_namespace(descriptor)
    allowed_origins = [descriptor.origin] if descriptor.origin else []
    for candidate in candidates:
        if candidate.subject_kind != _REGISTRY_LINK_SUBJECT_KIND:
            raise AdapterContractError(
                "registry links must have subject_kind "
                f"'{_REGISTRY_LINK_SUBJECT_KIND}'"
            )
        if candidate.subject_id != batch.target_key:
            raise AdapterContractError(
                "registry link subject_id must equal the batch target_key"
            )
        if not allowed_origins or \
                validate_external_link_href(candidate.href, allowed_origins) \
                is None:
            raise AdapterContractError(
                "external link href does not belong to the descriptor "
                "origin — the Adapter boundary must not emit cross-origin "
                "links"
            )
        link_id = stable_id(
            "link",
            f"artifact:{batch.repository_uri}:{namespace}:provider-ui",
        )
        conn.execute(
            "INSERT OR REPLACE INTO external_links "
            "(id, subject_kind, subject_id, provider, rel, href) "
            "VALUES (?, 'repository', ?, ?, 'repository-ui', ?)",
            (link_id, batch.target_key, namespace, candidate.href),
        )


# ---------------------------------------------------------------------------
# Canonical registry entry points
# ---------------------------------------------------------------------------

def _validate_registry_binding(
    batch: RegistryImportBatch,
    descriptor: AdapterDescriptor,
) -> None:
    """Fail closed when the registry batch does not belong to the bound
    descriptor (audit P1-2)."""
    if batch.adapter_id != descriptor.adapter_id:
        raise AdapterContractError(
            f"batch adapter '{batch.adapter_id}' does not match the bound "
            f"descriptor adapter '{descriptor.adapter_id}'"
        )


def _validate_observation_binding(
    batch: ProviderObservationBatch,
    descriptor: AdapterDescriptor,
    registry_batch: RegistryImportBatch | None = None,
) -> None:
    """Fail closed when the observation batch does not belong to the bound
    descriptor, or to the same target/repository as its registry batch
    (audit P1-4)."""
    if batch.adapter_id != descriptor.adapter_id:
        raise AdapterContractError(
            f"batch adapter '{batch.adapter_id}' does not match the bound "
            f"descriptor adapter '{descriptor.adapter_id}'"
        )
    if registry_batch is not None:
        if batch.target_key != registry_batch.target_key:
            raise AdapterContractError(
                "observation batch target_key must match the registry batch "
                "target_key"
            )
        if batch.repository_uri != registry_batch.repository_uri:
            raise AdapterContractError(
                "observation batch repository_uri must match the registry "
                "batch repository_uri"
            )


def _validate_authority_consistency(
    authority: SnapshotAuthority,
    anomalous_empty_count: int,
) -> None:
    """The snapshot authority and the synthesized anomaly count must agree
    (audit P2-2): an INDETERMINATE snapshot must be explained by an anomaly,
    and an anomaly always means INDETERMINATE — the Importer never trusts the
    caller to keep them in sync."""
    if anomalous_empty_count < 0:
        raise AdapterContractError(
            "anomalous_empty_count must be a non-negative int"
        )
    if anomalous_empty_count > 0 and authority is not SnapshotAuthority.INDETERMINATE:
        raise AdapterContractError(
            "anomalous_empty_count > 0 requires an INDETERMINATE snapshot "
            "authority"
        )
    if authority is SnapshotAuthority.INDETERMINATE and anomalous_empty_count == 0:
        raise AdapterContractError(
            "an INDETERMINATE snapshot authority requires "
            "anomalous_empty_count > 0"
        )


def _registry_sync_status(
    authority: SnapshotAuthority,
    records_quarantined: int,
    anomalous_empty_count: int,
    accessory_fetch_failures: int = 0,
) -> str:
    """SyncRun/CLI status derivation (audit P2-2): only an AUTHORITATIVE,
    fully-qualified snapshot is ``succeeded``; every partial/indeterminate or
    warned outcome is ``succeeded_with_warnings``."""
    if (
        authority is SnapshotAuthority.AUTHORITATIVE
        and records_quarantined == 0
        and anomalous_empty_count == 0
        and accessory_fetch_failures == 0
    ):
        return "succeeded"
    return "succeeded_with_warnings"


def _require_non_negative_int(
    value: Any, name: str,
) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise AdapterContractError(f"{name} must be a non-negative int")
    return value


def import_registry_batch(
    db_path: str,
    batch: RegistryImportBatch,
    descriptor: AdapterDescriptor,
    *,
    run_id: str,
    collector: str,
    pages_fetched: int = 0,
    records_seen: int = 0,
    last_seen_at: str | None = None,
    anomalous_empty_count: int = 0,
) -> tuple[int, int, int]:
    """Import one canonical registry batch atomically.

    On success: application + artifacts (+ ``last_seen_at`` presence) +
    tags (+ authoritative tag ending) + the validated repository link +
    data quality + checkpoint + sync-run terminal state — all in one
    transaction.  Returns ``(records_imported, records_quarantined,
    total)``.  Raises on batch-level invariant or database failure — the
    whole transaction rolls back.
    """
    if not isinstance(batch, RegistryImportBatch):
        raise AdapterContractError("batch must be a RegistryImportBatch")
    if not isinstance(descriptor, AdapterDescriptor):
        raise AdapterContractError("descriptor must be an AdapterDescriptor")
    _require_non_negative_int(pages_fetched, "pages_fetched")
    _require_non_negative_int(records_seen, "records_seen")
    _validate_authority_consistency(batch.authority, anomalous_empty_count)
    _validate_registry_binding(batch, descriptor)

    target_key = batch.target_key
    data_quality_issues: list[dict[str, Any]] = []
    _append_quality_dq(data_quality_issues, collector, target_key, batch.quality)
    records_quarantined = len(batch.quality)
    dq_ids: set[str] = set()

    with database.open_connection(db_path) as conn:
        with conn:
            _require_running_sync_run(conn, run_id, collector, target_key)
            imported, _artifact_info = _import_registry_tx(
                conn, batch, data_quality_issues, last_seen_at,
            )
            _upsert_registry_links(conn, batch, descriptor)

            now = utcnow()
            if anomalous_empty_count > 0:
                data_quality_issues.append({
                    "collector": collector,
                    "target_key": target_key,
                    "resource_kind": _REGISTRY_ANOMALOUS_EMPTY_DQ["resource_kind"],
                    "external_ref": None,
                    "issue_code": _REGISTRY_ANOMALOUS_EMPTY_DQ["issue_code"],
                    "message": _ANOMALOUS_EMPTY_DQ_MESSAGE.format(
                        count=anomalous_empty_count),
                })
            _upsert_dq_list(conn, data_quality_issues, now)
            _collect_dq_ids(dq_ids, data_quality_issues)

            if batch.authority is SnapshotAuthority.AUTHORITATIVE:
                _resolve_old_dq_issues(conn, target_key, dq_ids, now)
                _upsert_checkpoint(conn, collector, target_key, run_id)

            status = _registry_sync_status(
                batch.authority, records_quarantined, anomalous_empty_count,
            )
            cursor = conn.execute(
                "UPDATE sync_runs SET status = ?, finished_at = ?, "
                "pages_fetched = ?, records_seen = ?, "
                "records_imported = ?, records_quarantined = ? "
                "WHERE id = ? AND status = 'running'",
                (status, now, pages_fetched, records_seen,
                 imported, records_quarantined, run_id),
            )
            if cursor.rowcount != 1:
                raise AdapterContractError(
                    f"sync run '{run_id}' did not terminate exactly one "
                    "running row — rolling back the whole batch"
                )

    return (imported, records_quarantined,
            imported + records_quarantined)


def import_provider_observation_batch(
    db_path: str,
    batch: ProviderObservationBatch,
    descriptor: AdapterDescriptor,
    *,
    run_id: str,
    collector: str,
    accessory_fetch_failures: int = 0,
    accessory_trusted_digests: frozenset[str] | None = None,
) -> tuple[int, int, int]:
    """Import one canonical provider-observation batch atomically.

    Provider-native vulnerability/accessory observations — these NEVER write
    ``evidence_records``.  The batch is imported inside an existing running
    sync run but does NOT advance the checkpoint or terminate the run (the
    registry/combined entry owns checkpoint + terminal).

    Per-artifact accessory RECONCILIATION (deleting stale observations for
    artifacts whose accessory snapshot fully succeeded) requires the complete
    registry snapshot context, so it is performed ONLY by the combined
    :func:`import_registry_and_observation_batch` (the production path); a
    standalone observation import upserts observations but never deletes.

    Returns ``(records_imported, records_quarantined, total)``.
    """
    if not isinstance(batch, ProviderObservationBatch):
        raise AdapterContractError("batch must be a ProviderObservationBatch")
    if not isinstance(descriptor, AdapterDescriptor):
        raise AdapterContractError("descriptor must be an AdapterDescriptor")
    _require_non_negative_int(accessory_fetch_failures, "accessory_fetch_failures")
    _validate_observation_binding(batch, descriptor)

    target_key = batch.target_key
    data_quality_issues: list[dict[str, Any]] = []
    _append_quality_dq(data_quality_issues, collector, target_key, batch.quality)
    records_quarantined = len(batch.quality)
    dq_ids: set[str] = set()

    with database.open_connection(db_path) as conn:
        with conn:
            _require_running_sync_run(conn, run_id, collector, target_key)
            imported = _import_observations_tx(
                conn, batch, {}, accessory_trusted_digests,
                data_quality_issues,
                allow_db_resolution=True,
            )

            now = utcnow()
            if accessory_fetch_failures > 0:
                data_quality_issues.append({
                    "collector": collector,
                    "target_key": target_key,
                    "resource_kind": _ACCESSORY_FETCH_FAILED_DQ["resource_kind"],
                    "external_ref": None,
                    "issue_code": _ACCESSORY_FETCH_FAILED_DQ["issue_code"],
                    "message": _ACCESSORY_FETCH_FAILED_DQ_MESSAGE.format(
                        count=accessory_fetch_failures),
                })
            _upsert_dq_list(conn, data_quality_issues, now)
            _collect_dq_ids(dq_ids, data_quality_issues)

    return (imported, records_quarantined,
            imported + records_quarantined)


def import_registry_and_observation_batch(
    db_path: str,
    registry_batch: RegistryImportBatch,
    observation_batch: ProviderObservationBatch,
    descriptor: AdapterDescriptor,
    *,
    run_id: str,
    collector: str,
    pages_fetched: int = 0,
    records_seen: int = 0,
    last_seen_at: str | None = None,
    anomalous_empty_count: int = 0,
    accessory_fetch_failures: int = 0,
    accessory_trusted_digests: frozenset[str] | None = None,
) -> tuple[int, int, int]:
    """Import the registry batch and its provider-observation batch in ONE
    transaction (the pre-P1-C Harbor atomicity).

    Application, artifacts, tags, observations, the validated link, all
    data-quality issues, the checkpoint and the sync-run terminal state
    commit together; any exception rolls back everything.  Returns
    ``(records_imported, records_quarantined, total)``.
    """
    if not isinstance(registry_batch, RegistryImportBatch):
        raise AdapterContractError("registry_batch must be a RegistryImportBatch")
    if not isinstance(observation_batch, ProviderObservationBatch):
        raise AdapterContractError(
            "observation_batch must be a ProviderObservationBatch"
        )
    if not isinstance(descriptor, AdapterDescriptor):
        raise AdapterContractError("descriptor must be an AdapterDescriptor")
    _require_non_negative_int(pages_fetched, "pages_fetched")
    _require_non_negative_int(records_seen, "records_seen")
    _validate_authority_consistency(
        registry_batch.authority, anomalous_empty_count,
    )
    _require_non_negative_int(accessory_fetch_failures, "accessory_fetch_failures")
    _validate_registry_binding(registry_batch, descriptor)
    _validate_observation_binding(observation_batch, descriptor, registry_batch)

    target_key = registry_batch.target_key
    data_quality_issues: list[dict[str, Any]] = []
    _append_quality_dq(
        data_quality_issues, collector, target_key, registry_batch.quality,
    )
    _append_quality_dq(
        data_quality_issues, collector, target_key, observation_batch.quality,
    )
    records_quarantined = (
        len(registry_batch.quality) + len(observation_batch.quality)
    )
    dq_ids: set[str] = set()

    with database.open_connection(db_path) as conn:
        with conn:
            _require_running_sync_run(conn, run_id, collector, target_key)
            reg_imported, artifact_info = _import_registry_tx(
                conn, registry_batch, data_quality_issues, last_seen_at,
            )
            _import_observations_tx(
                conn, observation_batch, artifact_info,
                accessory_trusted_digests, data_quality_issues,
                allow_db_resolution=False,
            )
            _upsert_registry_links(conn, registry_batch, descriptor)

            now = utcnow()
            if anomalous_empty_count > 0:
                data_quality_issues.append({
                    "collector": collector,
                    "target_key": target_key,
                    "resource_kind": _REGISTRY_ANOMALOUS_EMPTY_DQ["resource_kind"],
                    "external_ref": None,
                    "issue_code": _REGISTRY_ANOMALOUS_EMPTY_DQ["issue_code"],
                    "message": _ANOMALOUS_EMPTY_DQ_MESSAGE.format(
                        count=anomalous_empty_count),
                })
            if accessory_fetch_failures > 0:
                data_quality_issues.append({
                    "collector": collector,
                    "target_key": target_key,
                    "resource_kind": _ACCESSORY_FETCH_FAILED_DQ["resource_kind"],
                    "external_ref": None,
                    "issue_code": _ACCESSORY_FETCH_FAILED_DQ["issue_code"],
                    "message": _ACCESSORY_FETCH_FAILED_DQ_MESSAGE.format(
                        count=accessory_fetch_failures),
                })
            _upsert_dq_list(conn, data_quality_issues, now)
            _collect_dq_ids(dq_ids, data_quality_issues)

            if registry_batch.authority is SnapshotAuthority.AUTHORITATIVE:
                _resolve_old_dq_issues(conn, target_key, dq_ids, now)
                _upsert_checkpoint(conn, collector, target_key, run_id)

            # Legacy accounting: registry records_imported already counts the
            # application + TOP-LEVEL artifacts (audit P1-2); vulnerability /
            # accessory observations are secondary and never inflate it.
            imported = reg_imported
            status = _registry_sync_status(
                registry_batch.authority, records_quarantined,
                anomalous_empty_count, accessory_fetch_failures,
            )
            cursor = conn.execute(
                "UPDATE sync_runs SET status = ?, finished_at = ?, "
                "pages_fetched = ?, records_seen = ?, "
                "records_imported = ?, records_quarantined = ? "
                "WHERE id = ? AND status = 'running'",
                (status, now, pages_fetched, records_seen,
                 imported, records_quarantined, run_id),
            )
            if cursor.rowcount != 1:
                raise AdapterContractError(
                    f"sync run '{run_id}' did not terminate exactly one "
                    "running row — rolling back the whole batch"
                )

    return (imported, records_quarantined,
            imported + records_quarantined)
