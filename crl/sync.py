"""
Sync CLI and orchestrator — Slice 3.

Legacy v1 compatibility path: kept with its existing CLI and output contract;
new scope/evidence work runs through Worker Operations.

Usage::

    cd control-plane
    python3 -m crl.sync --config config.json --collector gitea
    python3 -m crl.sync --config config.json --collector harbor
    python3 -m crl.sync --config config.json --collector all
    python3 -m crl.sync --config config.json --target gitea:admin/target-v3-cicd

Rules:
- ``--collector`` and ``--target`` are mutually exclusive.
- ``--target`` must exactly match a configured target key.
- Does NOT accept arbitrary URLs, repository overrides, credentials, or headers.
- Uses a non-blocking file lock (sync.lock) to prevent concurrent sync.
- stdout: one line of sanitized JSON result.
- stderr: stable error codes only.
- Exit 0 on success or succeeded_with_warnings; 1 on failure; 2 on config error.

No HTTP sync trigger API is provided in Slice 3.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

from .config import Config, ConfigError, load_config
from .database import connect, migrate, open_connection
from .http_transport import BoundedHTTPTransport
from .adapters.assembly import (
    build_compat_registry,
    build_gitea_descriptor,
    build_harbor_descriptor,
)
from .adapters.contracts import (
    AdapterResult,
    AdapterStatus,
    ApplicationRef,
    Availability,
)
from .adapters.gitea import (
    BuiltinGiteaAdapter,
    GiteaTargetSpec,
    WORKFLOW_CAPABILITY_SYNC_WARNING,
    compose_source_import_batch,
)
from .adapters.harbor import (
    BuiltinHarborObservationExtension,
    HarborTargetSpec,
)
from .collectors.harbor_client import HarborInventoryClient
from .imports import (
    begin_sync_run,
    fail_sync_run,
    import_harbor_inventory_batch,
    _upsert_data_quality_issue,
)
from .normalized_imports import (
    import_registry_and_observation_batch,
    import_source_batch,
)
from .project_scope import (
    list_dynamic_harbor_targets,
    resolve_dynamic_target_by_uri,
)
from .shared import oci_repository_uri, utcnow
from .sync_state import make_run_id

# Aggregate cap for dynamic sync targets built from the effective managed
# scope (docs/design/phase-g2-managed-project-scope-security.md §7).
_MAX_DYNAMIC_SYNC_TARGETS = 5000

# Prefix for Phase G2 dynamic target keys: harbor:managed:<repository_uri>.
_DYNAMIC_TARGET_PREFIX = "harbor:managed:"


def _acquire_lock(lock_path: str) -> int | None:
    """Try to acquire a non-blocking exclusive file lock.

    Returns the file descriptor on success, or None if already locked.
    """
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR)
    try:
        # Try to acquire an exclusive lock with LOCK_EX | LOCK_NB.
        import fcntl
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return fd
    except (OSError, BlockingIOError):
        os.close(fd)
        return None


def _release_lock(fd: int, lock_path: str) -> None:
    """Release the file lock and close the file descriptor."""
    try:
        import fcntl
        fcntl.flock(fd, fcntl.LOCK_UN)
    except Exception:
        pass
    try:
        os.close(fd)
    except OSError:
        pass


# ---------------------------------------------------------------------------
# Programmatic sync entry point (for background daemon threads)
# ---------------------------------------------------------------------------

def run_programmatic_sync(config: Config) -> list[dict[str, Any]]:
    """Run all configured sync targets. Safe to call from a background thread.

    Acquires the non-blocking sync lock; silently skips if another sync is in
    progress.  Does NOT run DB migrations — the caller (e.g. api.py main())
    is responsible for running migrations once at startup.

    Returns a list of result dicts (one per target).  Never raises.
    """
    lock_fd = _acquire_lock(config.sync_lock_path)
    if lock_fd is None:
        print(
            "[background-sync] Sync lock held, skipping this cycle",
            file=sys.stderr,
            flush=True,
        )
        return []

    try:
        transport = BoundedHTTPTransport(
            timeout_seconds=config.request_timeout_seconds,
            max_response_bytes=config.sync_max_response_bytes,
        )

        results: list[dict[str, Any]] = []

        gitea_registry = _build_gitea_sync_registry(config, transport)
        for tkey in config.sync_gitea_targets:
            results.append(_sync_gitea_target(
                config, transport, gitea_registry.implementation_for(tkey),
                tkey,
            ))

        # Phase G2: when inventory is enabled it runs first, then the current
        # effective dynamic targets are built and merged (deduplicated by
        # canonical Repository URI) with the legacy static Harbor targets.
        if config.harbor_inventory_enabled:
            results.append(_sync_harbor_inventory(config, transport))
        harbor_targets, conflict_warnings = _build_sync_harbor_targets(
            config, config.db_path)
        if conflict_warnings:
            results.append({
                "collector": "harbor",
                "targetKey": "managed-project-dedup",
                "status": "succeeded_with_warnings",
                "warnings": conflict_warnings,
            })
        harbor_registry = _build_harbor_sync_registry(
            config, transport, harbor_targets)
        for tkey, _tinfo in harbor_targets:
            results.append(_sync_harbor_target(
                config, transport,
                harbor_registry.implementation_for(tkey), tkey,
            ))

        return results
    finally:
        _release_lock(lock_fd, config.sync_lock_path)


# ---------------------------------------------------------------------------
# Gitea sync — P1-B: explicit Adapter registry orchestration
# ---------------------------------------------------------------------------

class _GiteaCollectionError(Exception):
    """An Adapter collection call returned a failure result (audit P1-1).

    Carries the stable problem code/safe message so the sync run failure
    record is precise, while the sanitized CLI result dict keeps its
    legacy shape.
    """

    def __init__(self, result: AdapterResult):
        problem = result.problem
        self.code = problem.code if problem is not None else "sync_failed"
        self.safe_message = (
            problem.safe_message if problem is not None
            else "gitea collection failed"
        )
        super().__init__(self.code)


def _require_success(result: AdapterResult) -> None:
    """Fail closed unless the Adapter call succeeded."""
    if result.status not in (
        AdapterStatus.SUCCEEDED,
        AdapterStatus.SUCCEEDED_WITH_WARNINGS,
    ):
        raise _GiteaCollectionError(result)


def _build_gitea_sync_registry(
    config: Config,
    transport: BoundedHTTPTransport,
):
    """Assemble the frozen production registry with the Gitea adapter
    implementation bound (design §7.1/§8.1).

    The implementation instance is constructed here and injected into the
    compat assembly so the registry module surface stays import-pure.
    """
    descriptor = build_gitea_descriptor(config)
    targets = {
        tkey: GiteaTargetSpec(
            application=ApplicationRef(
                slug=info["app_slug"],
                display_name=info["app_display_name"],
            ),
            owner=info["owner"],
            repository=info["repository"],
        )
        for tkey, info in config.sync_gitea_targets.items()
    }
    adapter = BuiltinGiteaAdapter(
        descriptor=descriptor,
        transport=transport,
        base_url=config.gitea_base_url,
        page_size=config.sync_page_size,
        max_pages=config.sync_max_pages,
        max_attempts=config.sync_max_attempts,
        retry_base_seconds=config.sync_retry_base_seconds,
        retry_max_seconds=config.sync_retry_max_seconds,
        targets=targets,
    )
    return build_compat_registry(config, gitea_implementation=adapter)


def _sync_gitea_target(
    config: Config,
    transport: BoundedHTTPTransport,
    adapter: BuiltinGiteaAdapter,
    target_key: str,
) -> dict[str, Any]:
    """Sync a single Gitea target through the bound Adapter.

    Orchestrates Source collection, then the Capability-gated CI
    collection, composes one ``SourceImportBatch`` and imports it in a
    single database transaction.  A CI capability-missing result imports
    ``ci=None`` — no build runs are created and old runs are never
    cleared.

    Returns a sanitized JSON summary.
    """
    collector = "gitea"

    try:
        transport.authorize_gitea(config.gitea_read_token)
    except Exception:
        return {
            "collector": collector,
            "targetKey": target_key,
            "status": "failed",
            "errorCode": "sync_init_failed",
            "errorMessage": "could not authorize gitea transport",
        }

    # Create the sync run record.
    run_id = make_run_id(collector, target_key)
    try:
        begin_sync_run(config.db_path, collector, target_key, run_id)
    except Exception:
        return {
            "collector": collector,
            "targetKey": target_key,
            "status": "failed",
            "errorCode": "sync_init_failed",
            "errorMessage": "could not create sync run record",
        }

    try:
        # 1. Collect the source snapshot (repository + commits).  Any
        #    failure fails the run — nothing is imported.
        source_result = adapter.collect_repository(target_key)
        _require_success(source_result)
        source = source_result.value

        # 2. Collect CI runs.  Strictly by status (audit P1-1): ONLY a
        #    genuine capability-missing result composes ci=None +
        #    MISSING; auth (401/403), network and parse failures fail the
        #    run without importing anything and without advancing the
        #    success checkpoint.
        ci_result = adapter.collect_runs(target_key)
        if ci_result.status is AdapterStatus.CAPABILITY_MISSING:
            capability_missing = True
            ci = None
            ci_availability = Availability.MISSING
            ci_capability_message = ci_result.problem.safe_message
        elif ci_result.status in (
            AdapterStatus.SUCCEEDED,
            AdapterStatus.SUCCEEDED_WITH_WARNINGS,
        ):
            capability_missing = False
            ci = ci_result.value
            ci_availability = Availability.AVAILABLE
            ci_capability_message = None
        else:
            raise _GiteaCollectionError(ci_result)

        # 3. Compose and import in one atomic transaction.
        batch = compose_source_import_batch(source, ci, ci_availability)
        pages_fetched = source.stats.pages_fetched + (
            ci.stats.pages_fetched if ci is not None else 0
        )
        records_seen = source.stats.records_seen + (
            ci.stats.records_seen if ci is not None else 0
        )

        imported, quarantined, _total = import_source_batch(
            db_path=config.db_path,
            batch=batch,
            descriptor=adapter.descriptor,
            run_id=run_id,
            collector=collector,
            pages_fetched=pages_fetched,
            records_seen=records_seen,
            ci_capability_message=ci_capability_message,
            legacy_close_ci_dq_on_missing=True,
        )

        warnings: list[str] = []
        if capability_missing:
            warnings.append(WORKFLOW_CAPABILITY_SYNC_WARNING)

        return {
            "collector": collector,
            "targetKey": target_key,
            "status": "succeeded" if (quarantined == 0 and not capability_missing)
                     else "succeeded_with_warnings",
            "recordsImported": imported,
            "recordsQuarantined": quarantined,
            "warnings": warnings,
        }

    except _GiteaCollectionError as exc:
        # Precise, sanitized failure record; the CLI result dict keeps the
        # legacy generic shape (exit semantics: failed → exit 1).
        try:
            fail_sync_run(config.db_path, collector, target_key, run_id,
                          exc.code, exc.safe_message)
        except Exception:
            pass
        return {
            "collector": collector,
            "targetKey": target_key,
            "status": "failed",
            "errorCode": "sync_failed",
            "errorMessage": "gitea sync failed",
        }

    except Exception:
        error_code = "sync_failed"
        error_message = "gitea sync failed"
        try:
            fail_sync_run(config.db_path, collector, target_key, run_id,
                          error_code, error_message)
        except Exception:
            pass
        return {
            "collector": collector,
            "targetKey": target_key,
            "status": "failed",
            "errorCode": error_code,
            "errorMessage": error_message,
        }


# ---------------------------------------------------------------------------
# Harbor sync — P1-C: explicit Adapter registry orchestration
# ---------------------------------------------------------------------------

class _HarborCollectionError(Exception):
    """A Harbor Adapter collection call returned a failure result (audit
    P1-1 pattern).  Carries the stable problem code/safe message so the sync
    run failure record is precise, while the sanitized CLI result dict keeps
    its legacy shape."""

    def __init__(self, result: AdapterResult):
        problem = result.problem
        self.code = problem.code if problem is not None else "sync_failed"
        self.safe_message = (
            problem.safe_message if problem is not None
            else "harbor collection failed"
        )
        super().__init__(self.code)


def _require_harbor_success(result: AdapterResult) -> None:
    """Fail closed unless the Harbor Adapter call succeeded."""
    if result.status not in (
        AdapterStatus.SUCCEEDED,
        AdapterStatus.SUCCEEDED_WITH_WARNINGS,
    ):
        raise _HarborCollectionError(result)


def _build_harbor_sync_registry(
    config: Config,
    transport: BoundedHTTPTransport,
    harbor_targets: list[tuple[str, dict[str, Any]]],
):
    """Assemble a frozen production registry with the Harbor observation
    extension implementation bound (design §7.1/§8.2).

    The target set is rebuilt each cycle because the effective dynamic
    managed scope can change between runs; the adapter instance is injected
    into the compat assembly so the registry module stays import-pure.
    """
    descriptor = build_harbor_descriptor(config)
    targets = {
        tkey: HarborTargetSpec(
            application=ApplicationRef(
                slug=tinfo["app_slug"],
                display_name=tinfo["app_display_name"],
            ),
            project=tinfo["project"],
            repository=tinfo["repository"],
            web_url=tinfo.get("web_url", ""),
        )
        for tkey, tinfo in harbor_targets
    }
    adapter = BuiltinHarborObservationExtension(
        descriptor=descriptor,
        transport=transport,
        base_url=config.harbor_base_url,
        page_size=config.sync_page_size,
        max_pages=config.sync_max_pages,
        max_attempts=config.sync_max_attempts,
        retry_base_seconds=config.sync_retry_base_seconds,
        retry_max_seconds=config.sync_retry_max_seconds,
        targets=targets,
    )
    return build_compat_registry(
        config, harbor_implementation=adapter, harbor_targets=harbor_targets,
    )


def _sync_harbor_target(
    config: Config,
    transport: BoundedHTTPTransport,
    adapter: BuiltinHarborObservationExtension,
    target_key: str,
) -> dict[str, Any]:
    """Sync a single Harbor target through the bound Adapter.

    Collects the canonical :class:`RegistryImportBatch` and
    :class:`ProviderObservationBatch` and imports them in ONE transaction.
    A non-authoritative snapshot (anomalous empty) never ends old tags,
    never resolves old DQ and never advances the success checkpoint;
    accessory partial failures are isolated without pretending the artifact
    snapshot was a full accessory success.
    """
    collector = "harbor"

    try:
        transport.authorize_harbor(config.harbor_username, config.harbor_password)
    except Exception:
        return {
            "collector": collector,
            "targetKey": target_key,
            "status": "failed",
            "errorCode": "sync_init_failed",
            "errorMessage": "could not authorize harbor transport",
        }

    # Create the sync run record.
    run_id = make_run_id(collector, target_key)
    try:
        begin_sync_run(config.db_path, collector, target_key, run_id)
    except Exception:
        return {
            "collector": collector,
            "targetKey": target_key,
            "status": "failed",
            "errorCode": "sync_init_failed",
            "errorMessage": "could not create sync run record",
        }

    try:
        # 1. Collect the canonical registry batch (artifacts + tags).  Any
        #    failure fails the run — nothing is imported.
        registry_result = adapter.collect_artifacts(target_key)
        _require_harbor_success(registry_result)
        registry_batch = registry_result.value

        # 2. Collect the canonical Provider-Observation batch (vulnerability
        #    + accessory summaries) from the same snapshot.
        obs_result = adapter.collect_observations(target_key)
        _require_harbor_success(obs_result)
        observation_batch = obs_result.value

        facts = adapter.sync_facts

        # 3. Import both canonical batches in ONE atomic transaction.
        imported, quarantined, _total = import_registry_and_observation_batch(
            db_path=config.db_path,
            registry_batch=registry_batch,
            observation_batch=observation_batch,
            descriptor=adapter.descriptor,
            run_id=run_id,
            collector=collector,
            pages_fetched=registry_batch.stats.pages_fetched,
            records_seen=registry_batch.stats.records_seen,
            last_seen_at=utcnow(),
            anomalous_empty_count=facts.anomalous_empty_count,
            accessory_fetch_failures=facts.accessory_fetch_failures,
            accessory_trusted_digests=facts.accessory_trusted_digests,
        )

        status = (
            "succeeded"
            if (quarantined == 0 and facts.anomalous_empty_count == 0
                and facts.accessory_fetch_failures == 0)
            else "succeeded_with_warnings"
        )
        return {
            "collector": collector,
            "targetKey": target_key,
            "status": status,
            "recordsImported": imported,
            "recordsQuarantined": quarantined,
            "warnings": list(facts.warnings),
        }

    except _HarborCollectionError as exc:
        # Precise, sanitized failure record; the CLI result dict keeps the
        # legacy generic shape.
        try:
            fail_sync_run(config.db_path, collector, target_key, run_id,
                          exc.code, exc.safe_message)
        except Exception:
            pass
        return {
            "collector": collector,
            "targetKey": target_key,
            "status": "failed",
            "errorCode": "sync_failed",
            "errorMessage": "harbor sync failed",
        }

    except Exception:
        error_code = "sync_failed"
        error_message = "harbor sync failed"
        try:
            fail_sync_run(config.db_path, collector, target_key, run_id,
                          error_code, error_message)
        except Exception:
            pass
        return {
            "collector": collector,
            "targetKey": target_key,
            "status": "failed",
            "errorCode": error_code,
            "errorMessage": error_message,
        }


# ---------------------------------------------------------------------------
# Harbor inventory sync — Phase G1 (read-only Project/Repository inventory)
# ---------------------------------------------------------------------------

def _sync_harbor_inventory(
    config: Config,
    transport: BoundedHTTPTransport,
) -> dict[str, Any]:
    """Run the read-only Harbor Project/Repository inventory sync.

    Returns a sanitized JSON summary.  Never raises; local per-project
    failures are recorded as DQ and per-project results without wiping
    previous visibility.
    """
    collector = "harbor_inventory"
    target_key = "harbor:inventory"

    try:
        transport.authorize_harbor(config.harbor_username, config.harbor_password)
    except Exception:
        return {
            "collector": collector,
            "targetKey": target_key,
            "status": "failed",
            "errorCode": "sync_init_failed",
            "errorMessage": "could not authorize harbor transport",
        }

    try:
        client = HarborInventoryClient(
            transport=transport,
            base_url=config.harbor_base_url,
            origin=config.harbor_origin,
            page_size=config.sync_page_size,
            max_pages=config.sync_max_pages,
            max_attempts=config.sync_max_attempts,
            retry_base_seconds=config.sync_retry_base_seconds,
            retry_max_seconds=config.sync_retry_max_seconds,
            max_projects=config.harbor_inventory_max_projects,
            max_repositories_per_project=(
                config.harbor_inventory_max_repositories_per_project
            ),
        )
    except Exception:
        return {
            "collector": collector,
            "targetKey": target_key,
            "status": "failed",
            "errorCode": "sync_init_failed",
            "errorMessage": "could not construct harbor inventory client",
        }

    run_id = make_run_id(collector, target_key)
    try:
        begin_sync_run(config.db_path, collector, target_key, run_id)
    except Exception:
        return {
            "collector": collector,
            "targetKey": target_key,
            "status": "failed",
            "errorCode": "sync_init_failed",
            "errorMessage": "could not create sync run record",
        }

    pages_fetched = 0
    records_seen = 0
    result_warnings: list[str] = []
    project_result_rows: list[dict[str, Any]] = []

    try:
        # 1. Full project list — the only authoritative global snapshot.
        project_items, projects_authoritative = client.collect_projects()
        pages_fetched += 1

        # Sanitized pull-count style totals are not needed here; validation
        # of duplicates/parse errors happens inside the importer.  We only
        # fetch repository lists for the projects that parse as dicts:
        valid_project_names: list[str] = []
        for item in project_items:
            if not isinstance(item, dict):
                continue
            name = item.get("name")
            if isinstance(name, str) and name:
                valid_project_names.append(name)

        records_seen += len(project_items)

        # 2. Fetch repository list per project, isolating failures.
        repository_projects: dict[str, list[dict[str, Any]]] = {}
        repository_authoritative: dict[str, bool] = {}
        for pname in valid_project_names:
            try:
                repo_items, repo_authoritative = client.collect_repositories(pname)
            except Exception as exc:
                code = getattr(exc, "code", "") or "sync_failed"
                project_result_rows.append({
                    "project_name": pname,
                    "status": "failed",
                    "repositories_seen": 0,
                    "records_quarantined": 0,
                    "authoritative": False,
                    "error_code": code,
                    "error_message": "",
                })
                result_warnings.append(
                    f"project '{pname}' repository list failed ({code})"
                )
                continue
            repository_projects[pname] = repo_items
            repository_authoritative[pname] = repo_authoritative
            records_seen += len(repo_items)
            pages_fetched += 1
            project_result_rows.append({
                "project_name": pname,
                "status": "succeeded",
                "repositories_seen": len(repo_items),
                "records_quarantined": 0,
                "authoritative": repo_authoritative,
            })

        # 3. Import everything as the orchestration contract requires.
        imported, quarantined, _total_struct, status = import_harbor_inventory_batch(
            db_path=config.db_path,
            harbor_origin=config.harbor_origin,
            run_id=run_id,
            projects_json=project_items,
            projects_authoritative=projects_authoritative,
            repository_projects=repository_projects,
            repository_authoritative=repository_authoritative,
            project_results=project_result_rows,
            pages_fetched=pages_fetched,
            records_seen=records_seen,
        )

        if not projects_authoritative:
            result_warnings.append(
                "project list snapshot is not authoritative — no "
                "not_visible transitions applied"
            )

        # The status is decided in the importer so that the CLI return value
        # and the persisted sync_runs.status never diverge (remediation
        # G1-R4).  Warnings here are decoration on top of that decision.
        return {
            "collector": collector,
            "targetKey": target_key,
            "status": status,
            "recordsImported": imported,
            "recordsQuarantined": quarantined,
            "warnings": result_warnings,
        }

    except Exception:
        error_code = "sync_failed"
        error_message = "harbor inventory sync failed"
        try:
            fail_sync_run(config.db_path, collector, target_key, run_id,
                          error_code, error_message)
        except Exception:
            pass
        return {
            "collector": collector,
            "targetKey": target_key,
            "status": "failed",
            "errorCode": error_code,
            "errorMessage": error_message,
        }


# ---------------------------------------------------------------------------
# Phase G2 — legacy + dynamic Harbor target merge and deduplication
# ---------------------------------------------------------------------------

def _build_sync_harbor_targets(
    config: Config,
    db_path: str,
) -> tuple[list[tuple[str, dict[str, Any]]], list[str]]:
    """Merge the legacy static Harbor targets with the current effective
    dynamic managed targets.

    Deduplication is based on the full canonical Repository URI:
    - legacy targets keep their existing order and Application attribution
      (a change must never move Artifacts between Applications);
    - a dynamic target whose canonical URI already belongs to a legacy target
      is skipped (legacy wins);
    - when the legacy and managed Application attributions differ a stable,
      sanitised conflict DQ is recorded and a sanitised warning returned, and
      any previously-recorded conflict that is no longer present is resolved.

    Only dynamic targets bound to the current fixed ``config.harbor_origin``
    are eligible.  If the effective dynamic scope exceeds the aggregate cap a
    stable ``dynamic_target_limit_exceeded`` DQ/warning is recorded and the
    dynamic targets are skipped (fail-closed) instead of silently starving the
    overflow repositories.

    Returns ``(targets, conflict_warnings)`` where each target is a
    ``(target_key, target_info)`` pair compatible with ``_sync_harbor_target``.
    """
    legacy: list[tuple[str, dict[str, Any]]] = []
    legacy_uris: dict[str, str] = {}
    for tkey, tinfo in config.sync_harbor_targets.items():
        uri = oci_repository_uri(
            config.harbor_base_url,
            f"{tinfo['project']}/{tinfo['repository']}",
        )
        legacy_uris[uri] = tinfo["app_slug"]
        legacy.append((tkey, tinfo))

    warnings: list[str] = []
    dynamic: list[dict[str, Any]] = []
    try:
        with open_connection(db_path) as conn:
            dynamic = list_dynamic_harbor_targets(
                conn, config.harbor_origin,
                max_targets=_MAX_DYNAMIC_SYNC_TARGETS,
            )
    except ValueError as exc:
        # Aggregate cap exceeded — never silently pick only the first N
        # repositories; record a stable, sanitised DQ + warning and sync only
        # the legacy targets this cycle.  The DQ is kept active (occurrence
        # incremented, resolved_at cleared) so the overflow stays visible.
        message = str(exc)
        _record_dynamic_target_limit_dq(db_path, message)
        warnings.append(message)
        return legacy, warnings

    # The dynamic scope was judged completely and successfully: any previously
    # active dynamic-target-limit DQ in the exact producer scope is now stale
    # and must be resolved.
    _resolve_dynamic_target_limit_dq(db_path)

    conflicts: list[tuple[str, str, str]] = []
    seen_uris = set(legacy_uris)
    for d in dynamic:
        uri = d["repository_uri"]
        if uri in seen_uris:
            if legacy_uris[uri] != d["app_slug"]:
                conflicts.append((uri, legacy_uris[uri], d["app_slug"]))
                warnings.append(
                    f"managed project application conflict for {uri}: "
                    f"legacy target wins; no artifact was moved"
                )
            continue
        seen_uris.add(uri)
        tinfo = {
            "project": d["project"],
            "repository": d["repository"],
            "app_slug": d["app_slug"],
            "app_display_name": d["app_display_name"],
            "web_url": d.get("web_url", ""),
            "repository_uri": uri,
            "source": "dynamic",
        }
        legacy.append((d["target_key"], tinfo))

    # Always reconcile the conflict DQ scope so a resolved conflict no longer
    # stays permanently active.
    _record_target_conflict_dqs(db_path, conflicts)

    return legacy, warnings


def _record_dynamic_target_limit_dq(db_path: str, message: str) -> None:
    """Record a stable, sanitised DQ when the dynamic scope cap is exceeded.

    The DQ id is deterministic for the exact producer scope
    (collector='harbor', target_key='harbor:managed',
    resource_kind='dynamic_target_limit', issue_code=
    'dynamic_target_limit_exceeded'), so a repeated overflow reuses the same
    row, re-activates it, clears ``resolved_at`` and increments the
    occurrence count — it never produces a duplicate row.
    """
    now = utcnow()
    with open_connection(db_path) as conn:
        with conn:
            _upsert_data_quality_issue(conn, {
                "collector": "harbor",
                "target_key": "harbor:managed",
                "resource_kind": "dynamic_target_limit",
                "external_ref": None,
                "issue_code": "dynamic_target_limit_exceeded",
                "message": message[:1024],
            }, now)


def _resolve_dynamic_target_limit_dq(db_path: str) -> None:
    """Resolve active dynamic-target-limit DQ issues in the exact producer
    scope once the dynamic scope was judged completely and successfully.

    Only rows with ``collector='harbor'``, ``target_key='harbor:managed'``,
    ``resource_kind='dynamic_target_limit'`` and
    ``issue_code='dynamic_target_limit_exceeded'`` are touched — other
    collectors / resource kinds / issue codes are never modified.
    """
    now = utcnow()
    with open_connection(db_path) as conn:
        with conn:
            conn.execute(
                "UPDATE data_quality_issues SET active = 0, resolved_at = ? "
                "WHERE collector = 'harbor' "
                "AND target_key = 'harbor:managed' "
                "AND resource_kind = 'dynamic_target_limit' "
                "AND issue_code = 'dynamic_target_limit_exceeded' "
                "AND active = 1",
                (now,),
            )


def _record_target_conflict_dqs(
    db_path: str,
    conflicts: list[tuple[str, str, str]],
) -> None:
    """Record sanitised Application-conflict DQ issues and resolve any old
    active conflict DQ that is no longer present in the current dedup result.

    The whole reconcile (resolve-old + upsert-current) happens in one short
    transaction so a resolved conflict is never left permanently active.
    """
    from .sync_state import make_dq_id
    now = utcnow()
    current_ids: set[str] = set()
    with open_connection(db_path) as conn:
        with conn:
            for uri, legacy_app, managed_app in conflicts:
                _upsert_data_quality_issue(conn, {
                    "collector": "harbor",
                    "target_key": uri,
                    "resource_kind": "managed_project_application_conflict",
                    "external_ref": uri,
                    "issue_code": "managed_project_application_conflict",
                    "message": (
                        f"legacy application '{legacy_app}' conflicts with "
                        f"managed application '{managed_app}' for {uri}; "
                        f"legacy target wins"
                    ),
                }, now)
                current_ids.add(make_dq_id(
                    "harbor", uri, "managed_project_application_conflict",
                    uri, "managed_project_application_conflict"))
            # Resolve only this producer scope: the current Harbor dedup made a
            # complete judgment over every Repository URI, so within
            # collector='harbor' + this resource_kind + issue_code it may
            # resolve the old target IDs that are no longer in this round.
            # Other collectors, resource kinds or issue codes are untouched.
            scope_where = (
                "collector = 'harbor' "
                "AND resource_kind = 'managed_project_application_conflict' "
                "AND issue_code = 'managed_project_application_conflict' "
                "AND active = 1"
            )
            if current_ids:
                placeholders = ",".join("?" for _ in current_ids)
                conn.execute(
                    "UPDATE data_quality_issues SET active = 0, resolved_at = ? "
                    "WHERE " + scope_where + " AND id NOT IN (" + placeholders + ")",
                    (now, *current_ids),
                )
            else:
                conn.execute(
                    "UPDATE data_quality_issues SET active = 0, resolved_at = ? "
                    "WHERE " + scope_where,
                    (now,),
                )


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        description="CRL Control Plane Sync — Slice 3",
    )
    parser.add_argument(
        "--config", default=None,
        help="Path to config JSON file (default: $CRL_CONFIG or config.json)",
    )
    parser.add_argument(
        "--collector", choices=["gitea", "harbor", "harbor-inventory", "all"],
        default=None,
        help="Collector to run (mutually exclusive with --target)",
    )
    parser.add_argument(
        "--target", default=None,
        help="Specific target key, e.g. gitea:admin/target-v3-cicd "
             "(mutually exclusive with --collector)",
    )
    args = parser.parse_args()

    # Mutually exclusive.
    if args.collector and args.target:
        print("error: --collector and --target are mutually exclusive",
              file=sys.stderr)
        sys.exit(2)

    if not args.collector and not args.target:
        print("error: one of --collector or --target is required",
              file=sys.stderr)
        sys.exit(2)

    # Load config.
    try:
        config = load_config(args.config)
    except ConfigError as exc:
        print(f"CONFIG ERROR: {exc}", file=sys.stderr)
        sys.exit(2)

    # Phase G6: the legacy Harbor repository list is deprecated.  Emit a single
    # generic warning (no URIs, credentials, env var values or raw JSON) so an
    # operator knows to converge to the managed Project scope.
    if config.legacy_harbor_repository_count > 0:
        print(
            "warning: sync.applications[].harbor_repositories is deprecated — "
            "migrate to the managed Harbor Project scope",
            file=sys.stderr,
        )

    # Run migrations.
    try:
        db_conn = connect(config.db_path)
    except Exception as exc:
        print(f"DB CONNECT error: could not open database", file=sys.stderr)
        sys.exit(2)
    try:
        applied = migrate(db_conn)
    except Exception as exc:
        db_conn.close()
        print(f"DB MIGRATION error", file=sys.stderr)
        sys.exit(2)
    finally:
        db_conn.close()

    # Validate credentials before attempting sync.
    if args.collector in ("gitea", "all") or (
        args.target and args.target in config.sync_gitea_targets
    ):
        if not config.gitea_read_token:
            print("error: GITEA_READ_TOKEN is required for gitea sync",
                  file=sys.stderr)
            sys.exit(2)
    if args.collector in ("harbor", "harbor-inventory", "all") or (
        args.target and (args.target in config.sync_harbor_targets
                         or args.target == "harbor:inventory"
                         or args.target.startswith(_DYNAMIC_TARGET_PREFIX))
    ):
        if not config.harbor_username or not config.harbor_password:
            print("error: HARBOR_USERNAME and HARBOR_PASSWORD are required "
                  "for harbor sync", file=sys.stderr)
            sys.exit(2)

    # Acquire sync lock.
    lock_fd = _acquire_lock(config.sync_lock_path)
    if lock_fd is None:
        print("sync_busy: another sync is in progress", file=sys.stderr)
        sys.exit(1)

    try:
        transport = BoundedHTTPTransport(
            timeout_seconds=config.request_timeout_seconds,
            max_response_bytes=config.sync_max_response_bytes,
        )

        results: list[dict[str, Any]] = []

        if args.target:
            # Single target mode.
            if args.target in config.sync_gitea_targets:
                gitea_registry = _build_gitea_sync_registry(config, transport)
                results.append(_sync_gitea_target(
                    config, transport,
                    gitea_registry.implementation_for(args.target),
                    args.target,
                ))
            elif args.target in config.sync_harbor_targets:
                tinfo = config.sync_harbor_targets[args.target]
                harbor_registry = _build_harbor_sync_registry(
                    config, transport, [(args.target, tinfo)])
                results.append(_sync_harbor_target(
                    config, transport,
                    harbor_registry.implementation_for(args.target),
                    args.target,
                ))
            elif args.target == "harbor:inventory":
                if not config.harbor_inventory_enabled:
                    print("error: sync.harbor_inventory.enabled is false; "
                          "harbor:inventory target is not configured",
                          file=sys.stderr)
                    sys.exit(2)
                results.append(_sync_harbor_inventory(config, transport))
            elif args.target.startswith(_DYNAMIC_TARGET_PREFIX):
                # Phase G2: a dynamic target key must resolve to a current
                # DB-derived dynamic target.  Unknown, not-visible or disabled
                # targets are rejected — an arbitrary Repository URI is never
                # accepted as a new sync target.
                uri = args.target[len(_DYNAMIC_TARGET_PREFIX):]
                with open_connection(config.db_path) as conn:
                    tinfo = resolve_dynamic_target_by_uri(
                        conn, config.harbor_origin, uri)
                if tinfo is None:
                    print("error: unknown or not-currently-managed dynamic "
                          f"target '{args.target}'", file=sys.stderr)
                    sys.exit(2)
                harbor_registry = _build_harbor_sync_registry(
                    config, transport, [(tinfo["target_key"], tinfo)])
                results.append(_sync_harbor_target(
                    config, transport,
                    harbor_registry.implementation_for(tinfo["target_key"]),
                    tinfo["target_key"],
                ))
            else:
                print(f"error: unknown target '{args.target}'",
                      file=sys.stderr)
                sys.exit(2)
        elif args.collector == "gitea":
            gitea_registry = _build_gitea_sync_registry(config, transport)
            for tkey in config.sync_gitea_targets:
                results.append(_sync_gitea_target(
                    config, transport,
                    gitea_registry.implementation_for(tkey), tkey,
                ))
        elif args.collector == "harbor":
            # Phase G2: refresh inventory (when enabled), then sync the
            # deduplicated legacy + dynamic Harbor targets.
            if config.harbor_inventory_enabled:
                results.append(_sync_harbor_inventory(config, transport))
            harbor_targets, conflict_warnings = _build_sync_harbor_targets(
                config, config.db_path)
            if conflict_warnings:
                results.append({
                    "collector": "harbor",
                    "targetKey": "managed-project-dedup",
                    "status": "succeeded_with_warnings",
                    "warnings": conflict_warnings,
                })
            harbor_registry = _build_harbor_sync_registry(
                config, transport, harbor_targets)
            for tkey, _tinfo in harbor_targets:
                results.append(_sync_harbor_target(
                    config, transport,
                    harbor_registry.implementation_for(tkey), tkey,
                ))
        elif args.collector == "harbor-inventory":
            if not config.harbor_inventory_enabled:
                print("error: sync.harbor_inventory.enabled is false; "
                      "harbor-inventory collector is not configured",
                      file=sys.stderr)
                sys.exit(2)
            results.append(_sync_harbor_inventory(config, transport))
        elif args.collector == "all":
            # Serial execution: Gitea first, then Harbor inventory (when
            # enabled), then the deduplicated legacy + dynamic Harbor targets.
            gitea_registry = _build_gitea_sync_registry(config, transport)
            for tkey in config.sync_gitea_targets:
                results.append(_sync_gitea_target(
                    config, transport,
                    gitea_registry.implementation_for(tkey), tkey,
                ))
            if config.harbor_inventory_enabled:
                results.append(_sync_harbor_inventory(config, transport))
            harbor_targets, conflict_warnings = _build_sync_harbor_targets(
                config, config.db_path)
            if conflict_warnings:
                results.append({
                    "collector": "harbor",
                    "targetKey": "managed-project-dedup",
                    "status": "succeeded_with_warnings",
                    "warnings": conflict_warnings,
                })
            harbor_registry = _build_harbor_sync_registry(
                config, transport, harbor_targets)
            for tkey, _tinfo in harbor_targets:
                results.append(_sync_harbor_target(
                    config, transport,
                    harbor_registry.implementation_for(tkey), tkey,
                ))

        # Print JSON summary to stdout.
        output = json.dumps({"results": results}, ensure_ascii=False, sort_keys=True)
        print(output)

        # Determine exit code.
        has_failure = any(
            r.get("status") == "failed" for r in results
        )
        sys.exit(1 if has_failure else 0)

    finally:
        _release_lock(lock_fd, config.sync_lock_path)


if __name__ == "__main__":
    main()
