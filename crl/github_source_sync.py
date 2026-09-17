"""Focused programmatic P2-D GitHub Source/CI orchestration.

Accepts **only** an already-validated v2 document plus a configured source
target key, assembles its GitHub binding, begins a Migration 022 sync run,
collects Source/CI, imports with ``normalized_imports.import_source_batch``
in its existing transaction and reports a bounded sanitized result.
Arbitrary owner/repository/URL/header/token input is forbidden — every fact
comes from the frozen v2 document and the factory.

Commit API 409 handling (task P2-D-01/P2-D-02):

- the focused orchestrator terminates the already-started sync run by
  calling the EXISTING ``imports.fail_sync_run`` with
  ``error_code=github_commits_conflict`` and the same fixed value-free safe
  message;
- it does NOT call ``import_source_batch`` and does not import the
  already-fetched Repository or any Revision/BuildRun/link/DQ fact;
- ``fail_sync_run`` semantics are reused exactly: an absent checkpoint may
  create a failure-attempt row whose ``cursor_json``/``last_success_at``/
  ``last_run_id`` are NULL; an existing successful checkpoint keeps those
  success-state fields and only advances attempt/error fields;
- no GitHub-specific SQL failure writer is added.

Assembly/contract violations fail loudly BEFORE any side effect (before
``begin_sync_run``, network or SQLite); runtime collection/import failures
fail the already-started run through ``fail_sync_run``.
"""

from __future__ import annotations

from typing import Any

from .adapters.capabilities import Availability
from .adapters.contracts import (
    AdapterResult,
    AdapterStatus,
    SourceImportBatch,
)
from .adapters.github import (
    BuiltinGitHubAdapter,
    compose_source_import_batch,
)
from .adapters.github_v2_factory import build_github_binding
from .config_v2 import ValidatedConfigDocument
from .imports import begin_sync_run, fail_sync_run
from .normalized_imports import import_source_batch
from .sync_state import make_run_id

COLLECTOR = "github"


class GitHubSyncError(ValueError):
    """A fail-loud assembly/contract violation before any side effect."""


def _resolve_github_target(
    doc: ValidatedConfigDocument, target_key: str,
) -> tuple[object, object]:
    """Resolve the configured source-repository target on a builtin.github.v1
    adapter.  Raises :class:`GitHubSyncError` before any side effect."""
    if not isinstance(doc, ValidatedConfigDocument):
        raise GitHubSyncError(
            "github source sync requires a ValidatedConfigDocument")
    if not isinstance(target_key, str) or not target_key:
        raise GitHubSyncError("target_key must be a non-empty string")
    target = doc.target_by_key.get(target_key)
    if target is None:
        raise GitHubSyncError("target key is not configured")
    if target.kind != "source_repository" or target.source_locator is None:
        raise GitHubSyncError(
            "GitHub source sync requires a source_repository target")
    adapter_v2 = doc.adapter_by_id.get(target.adapter)
    if adapter_v2 is None:
        raise GitHubSyncError("target adapter is not configured")
    if adapter_v2.kind != "github" \
            or adapter_v2.implementation != "builtin.github.v1":
        raise GitHubSyncError(
            "target is not owned by a builtin.github.v1 adapter")
    if target.adapter != adapter_v2.id:
        raise GitHubSyncError("target adapter binding mismatch")
    return target, adapter_v2


def _fail_run(
    db_path: str, target_key: str, run_id: str, code: str, message: str,
) -> None:
    """Mark the already-started sync run failed via the EXISTING
    ``imports.fail_sync_run`` (never a GitHub-specific SQL writer)."""
    fail_sync_run(db_path, COLLECTOR, target_key, run_id, code, message)


def run_github_source_ci_sync(
    doc: ValidatedConfigDocument,
    target_key: str,
    db_path: str,
    resolver: Any,
    *,
    transport: Any = None,
) -> dict[str, Any]:
    """Run one GitHub Source/CI sync for a configured v2 source target.

    Assembly (including credential resolution) happens first and fails
    loudly before any network/SQLite side effect.  Returns a bounded
    sanitized summary dict — never provider values, headers or secrets.

    ``transport`` is a test-only injection point for recording fake
    transports (never changes the frozen request Origin/path/headers).
    """
    target, adapter_v2 = _resolve_github_target(doc, target_key)
    binding = build_github_binding(
        doc, adapter_v2, target, resolver, transport=transport,
    )

    run_id = make_run_id(COLLECTOR, target_key)
    begin_sync_run(db_path, COLLECTOR, target_key, run_id)

    adapter: BuiltinGitHubAdapter = binding.adapter
    try:
        source_result = adapter.collect_repository(target_key)
        _require_success(source_result)
        source = source_result.value

        ci_result = adapter.collect_runs(target_key)
        if ci_result.status in (
            AdapterStatus.SUCCEEDED,
            AdapterStatus.SUCCEEDED_WITH_WARNINGS,
        ):
            ci = ci_result.value
            ci_availability = Availability.AVAILABLE
            ci_capability_message = None
        else:
            raise _GitHubCollectionError(ci_result)

        batch: SourceImportBatch = compose_source_import_batch(
            source, ci, ci_availability,
        )
        pages_fetched = source.stats.pages_fetched + (
            ci.stats.pages_fetched if ci is not None else 0
        )
        records_seen = source.stats.records_seen + (
            ci.stats.records_seen if ci is not None else 0
        )

        imported, quarantined, _total = import_source_batch(
            db_path=db_path,
            batch=batch,
            descriptor=binding.descriptor,
            run_id=run_id,
            collector=COLLECTOR,
            pages_fetched=pages_fetched,
            records_seen=records_seen,
            ci_capability_message=ci_capability_message,
        )

        return {
            "collector": COLLECTOR,
            "targetKey": target_key,
            "status": "succeeded" if quarantined == 0
                      else "succeeded_with_warnings",
            "recordsImported": imported,
            "recordsQuarantined": quarantined,
            "warnings": [],
        }

    except _GitHubCollectionError as exc:
        # Precise, sanitized failure: e.g. Commit API 409 fails the run with
        # error_code=github_commits_conflict and the fixed safe message.
        _fail_run(db_path, target_key, run_id, exc.code, exc.safe_message)
        return {
            "collector": COLLECTOR,
            "targetKey": target_key,
            "status": "failed",
            "errorCode": exc.code,
            "errorMessage": exc.safe_message,
        }

    except Exception:
        code = "sync_failed"
        message = "github sync failed"
        _fail_run(db_path, target_key, run_id, code, message)
        return {
            "collector": COLLECTOR,
            "targetKey": target_key,
            "status": "failed",
            "errorCode": code,
            "errorMessage": message,
        }


class _GitHubCollectionError(Exception):
    """An Adapter collection call returned a failure result.

    Carries the stable problem code/safe message so the sync run failure
    record is precise (e.g. ``github_commits_conflict``).
    """

    def __init__(self, result: AdapterResult[Any]):
        problem = result.problem
        self.code = problem.code if problem is not None else "sync_failed"
        self.safe_message = (
            problem.safe_message if problem is not None
            else "github collection failed"
        )
        super().__init__(self.code)


def _require_success(result: AdapterResult[Any]) -> None:
    """Fail closed unless the Adapter call succeeded."""
    if result.status not in (
        AdapterStatus.SUCCEEDED,
        AdapterStatus.SUCCEEDED_WITH_WARNINGS,
    ):
        raise _GitHubCollectionError(result)