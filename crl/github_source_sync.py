"""v2 Source/CI orchestration for configured source_repository targets.

The module keeps the original focused GitHub programmatic entry point and adds
the Gitea counterpart plus a small shared layer.  Only an already-validated v2
document and a configured target key are accepted; assembly, collection,
import and the sync-run lifecycle all derive from the frozen document and the
server-fixed adapter factory.  Arbitrary owner/repository/URL/header/token input
is forbidden.

Every source-sync control record uses the independent ``source-gitea`` /
``source-github`` collector namespace and the canonical Source Repository URI as
its target identity.  The configured target key is used only to bind the
adapter.  Origin recompute DQ is written under ``source-origin-recompute``.

A source run is claimed through the conditional claim transaction in
:func:`crl.imports.claim_source_sync_run`; failures are conditional
(:func:`crl.imports.fail_source_sync_run`) so a successful run is never
overwritten by a late failure or a stale takeover.  Assembly (including
credential resolution) fails loudly BEFORE any network/SQLite effect.
"""

from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from typing import Any

from .adapters.capabilities import Availability
from .adapters.contracts import (
    AdapterResult,
    AdapterStatus,
    SourceImportBatch,
)
from .adapters.gitea import BuiltinGiteaAdapter, compose_source_import_batch as compose_gitea_batch
from .adapters.gitea_v2_factory import build_gitea_binding
from .adapters.github import BuiltinGitHubAdapter
from .adapters.github import compose_source_import_batch as compose_github_batch
from .adapters.github_v2_factory import build_github_binding
from .config_v2 import (
    AdapterV2,
    TargetV2,
    ValidatedConfigDocument,
)
from .imports import claim_source_sync_run, fail_source_sync_run
from .normalized_imports import import_source_batch
from .sync_state import make_run_id

SOURCE_GITEA_COLLECTOR = "source-gitea"
SOURCE_GITHUB_COLLECTOR = "source-github"
SOURCE_ORIGIN_COLLECTOR = "source-origin-recompute"

# Baseline observable identity of the legacy GitHub programmatic entry point.
COLLECTOR = "github"

_EXPECTED_STALE_RUN_ID: ContextVar[str | None] = ContextVar(
    "crl_source_sync_expected_stale_run_id", default=None,
)


@contextmanager
def expected_stale_source_run(run_id: str | None):
    """Carry the Worker preflight's observed stale run id into the claim."""
    token = _EXPECTED_STALE_RUN_ID.set(run_id)
    try:
        yield
    finally:
        _EXPECTED_STALE_RUN_ID.reset(token)


class SourceSyncError(ValueError):
    """A fail-loud assembly/contract violation before any side effect."""


# Backward-compatible alias for the original focused GitHub entry point.
GitHubSyncError = SourceSyncError


def canonical_source_repository_uri(
    doc: ValidatedConfigDocument, target: TargetV2,
) -> str:
    """Return the canonical source-sync identity for one configured target.

    Gitea uses its API Origin (matching the business Repository canonical URI);
    GitHub uses the official UI Origin used by its business import.  The UI
    Origin never participates in Gitea identity.
    """
    if not isinstance(target, TargetV2):
        raise SourceSyncError("target must be a TargetV2")
    adapter = doc.adapter_by_id.get(target.adapter)
    if adapter is None:
        raise SourceSyncError("target adapter is not configured")
    locator = target.source_locator
    if target.kind != "source_repository" or locator is None:
        raise SourceSyncError("target must be a source_repository target")
    if adapter.kind == "gitea":
        origin = adapter.api_origin
    elif adapter.kind == "github":
        origin = adapter.ui_origin or adapter.api_origin
    else:
        raise SourceSyncError("target adapter is not a supported source provider")
    if not isinstance(origin, str) or not origin:
        raise SourceSyncError("target adapter origin is not configured")
    return f"{origin.rstrip('/')}/{locator.owner}/{locator.repository}"


def _resolve_target(
    doc: ValidatedConfigDocument,
    target_key: str,
    *,
    kind: str | None = None,
    implementation: str | None = None,
) -> tuple[TargetV2, AdapterV2]:
    if not isinstance(doc, ValidatedConfigDocument):
        raise SourceSyncError(
            "source sync requires a ValidatedConfigDocument")
    if not isinstance(target_key, str) or not target_key:
        raise SourceSyncError("target_key must be a non-empty string")
    target = doc.target_by_key.get(target_key)
    if target is None:
        raise SourceSyncError("target key is not configured")
    if target.kind != "source_repository" or target.source_locator is None:
        raise SourceSyncError(
            "source sync requires a source_repository target")
    adapter_v2 = doc.adapter_by_id.get(target.adapter)
    if adapter_v2 is None:
        raise SourceSyncError("target adapter is not configured")
    if kind is not None and adapter_v2.kind != kind:
        raise SourceSyncError(
            f"target is not owned by a {kind} adapter")
    if implementation is not None \
            and adapter_v2.implementation != implementation:
        raise SourceSyncError(
            f"target is not owned by a {implementation} adapter")
    if target.adapter != adapter_v2.id:
        raise SourceSyncError("target adapter binding mismatch")
    return target, adapter_v2


class _CollectionError(Exception):
    """An Adapter collection call returned a failure result."""

    def __init__(self, result: AdapterResult[Any]):
        problem = result.problem
        self.code = problem.code if problem is not None else "sync_failed"
        self.safe_message = (
            problem.safe_message if problem is not None
            else "source collection failed"
        )
        super().__init__(self.code)


class _SourceContractError(Exception):
    """A successful collection still violates a source-sync invariant."""

    def __init__(self, code: str, safe_message: str):
        self.code = code
        self.safe_message = safe_message
        super().__init__(code)


def _require_success(result: AdapterResult[Any]) -> None:
    if result.status not in (
        AdapterStatus.SUCCEEDED,
        AdapterStatus.SUCCEEDED_WITH_WARNINGS,
    ):
        raise _CollectionError(result)


def _summary(
    collector: str,
    target_key: str,
    repository_uri: str,
    status: str,
    *,
    records_imported: int = 0,
    records_quarantined: int = 0,
    error_code: str | None = None,
    error_message: str | None = None,
) -> dict[str, Any]:
    summary: dict[str, Any] = {
        "collector": collector,
        "targetKey": target_key,
        "repositoryUri": repository_uri,
        "status": status,
        "recordsImported": records_imported,
        "recordsQuarantined": records_quarantined,
        "warnings": [],
    }
    if error_code is not None:
        summary["errorCode"] = error_code
        summary["errorMessage"] = error_message or ""
    return summary


def _fail_safely(
    db_path: str,
    collector: str,
    repository_uri: str,
    run_id: str,
    code: str,
    message: str,
) -> None:
    try:
        fail_source_sync_run(
            db_path, collector, repository_uri, run_id, code, message)
    except Exception:
        # A transient write lock or crash may leave the run ``running``; it
        # never fabricates a successful terminal state or checkpoint.  The
        # six-hour stale rule converges it later.
        pass


def _execute_source_sync(
    *,
    db_path: str,
    target_key: str,
    repository_uri: str,
    collector: str,
    descriptor: Any,
    adapter: Any,
    compose: Any,
    expected_stale_run_id: str | None = None,
    control_target_key: str | None = None,
    origin_collector: str = SOURCE_ORIGIN_COLLECTOR,
) -> dict[str, Any]:
    control_key = control_target_key or repository_uri
    run_id = make_run_id(collector, control_key)
    expected = (
        expected_stale_run_id
        if expected_stale_run_id is not None
        else _EXPECTED_STALE_RUN_ID.get()
    )
    try:
        claim = claim_source_sync_run(
            db_path, collector, control_key, run_id,
            expected_stale_run_id=expected,
        )
    except Exception:
        return _summary(
            collector, target_key, repository_uri, "failed",
            error_code="source_sync_claim_failed",
            error_message="source sync run could not be claimed",
        )
    if claim["status"] in ("busy", "aborted"):
        return _summary(
            collector, target_key, repository_uri, "skipped_busy",
        )

    try:
        source_result = adapter.collect_repository(target_key)
        _require_success(source_result)
        source = source_result.value
        if not source.revisions:
            raise _SourceContractError(
                "source_revisions_empty",
                "source collection contained no revisions",
            )

        ci_result = adapter.collect_runs(target_key)
        if ci_result.status is AdapterStatus.CAPABILITY_MISSING:
            ci = None
            ci_availability = Availability.MISSING
            ci_capability_message = (
                ci_result.problem.safe_message
                if ci_result.problem is not None else None
            )
        elif ci_result.status in (
            AdapterStatus.SUCCEEDED,
            AdapterStatus.SUCCEEDED_WITH_WARNINGS,
        ):
            ci = ci_result.value
            ci_availability = Availability.AVAILABLE
            ci_capability_message = None
        else:
            raise _CollectionError(ci_result)

        batch: SourceImportBatch = compose(source, ci, ci_availability)
        pages_fetched = source.stats.pages_fetched + (
            ci.stats.pages_fetched if ci is not None else 0
        )
        records_seen = source.stats.records_seen + (
            ci.stats.records_seen if ci is not None else 0
        )

        imported, quarantined, _total = import_source_batch(
            db_path=db_path,
            batch=batch,
            descriptor=descriptor,
            run_id=run_id,
            collector=collector,
            pages_fetched=pages_fetched,
            records_seen=records_seen,
            ci_capability_message=ci_capability_message,
            control_target_key=control_key,
            origin_collector=origin_collector,
        )
        status = "succeeded" if quarantined == 0 else "succeeded_with_warnings"
        return _summary(
            collector, target_key, repository_uri, status,
            records_imported=imported, records_quarantined=quarantined,
        )

    except (_CollectionError, _SourceContractError) as exc:
        _fail_safely(
            db_path, collector, control_key, run_id,
            exc.code, exc.safe_message,
        )
        return _summary(
            collector, target_key, repository_uri, "failed",
            error_code=exc.code, error_message=exc.safe_message,
        )
    except Exception:
        _fail_safely(
            db_path, collector, control_key, run_id,
            "sync_failed", "source sync failed",
        )
        return _summary(
            collector, target_key, repository_uri, "failed",
            error_code="sync_failed", error_message="source sync failed",
        )


def _run_github_source_ci_sync(
    doc: ValidatedConfigDocument,
    target_key: str,
    db_path: str,
    resolver: Any,
    *,
    collector: str,
    control_target_key: str,
    origin_collector: str,
    transport: Any = None,
    expected_stale_run_id: str | None = None,
) -> dict[str, Any]:
    target, adapter_v2 = _resolve_target(
        doc, target_key,
        kind="github", implementation="builtin.github.v1",
    )
    binding = build_github_binding(
        doc, adapter_v2, target, resolver, transport=transport,
    )
    adapter: BuiltinGitHubAdapter = binding.adapter
    return _execute_source_sync(
        db_path=db_path,
        target_key=target_key,
        repository_uri=binding.repository_uri,
        collector=collector,
        descriptor=binding.descriptor,
        adapter=adapter,
        compose=compose_github_batch,
        expected_stale_run_id=expected_stale_run_id,
        control_target_key=control_target_key,
        origin_collector=origin_collector,
    )


def run_github_source_ci_sync(
    doc: ValidatedConfigDocument,
    target_key: str,
    db_path: str,
    resolver: Any,
    *,
    transport: Any = None,
    expected_stale_run_id: str | None = None,
) -> dict[str, Any]:
    """Run the legacy GitHub programmatic Source/CI entry point.

    This preserves the baseline observable identity: collector ``github`` and
    the configured target key in sync runs/checkpoints.  The v2 Worker path
    uses :func:`run_source_ci_sync` and the ``source-github`` + canonical URI
    namespace instead; neither entry rewrites the other's records.
    """
    return _run_github_source_ci_sync(
        doc, target_key, db_path, resolver,
        collector=COLLECTOR,
        control_target_key=target_key,
        origin_collector="origin-recompute",
        transport=transport,
        expected_stale_run_id=expected_stale_run_id,
    )


def _run_github_source_sync_v2(
    doc: ValidatedConfigDocument,
    target_key: str,
    db_path: str,
    resolver: Any,
    *,
    transport: Any = None,
    expected_stale_run_id: str | None = None,
) -> dict[str, Any]:
    return _run_github_source_ci_sync(
        doc, target_key, db_path, resolver,
        collector=SOURCE_GITHUB_COLLECTOR,
        control_target_key=canonical_source_repository_uri(
            doc, doc.target_by_key[target_key]),
        origin_collector=SOURCE_ORIGIN_COLLECTOR,
        transport=transport,
        expected_stale_run_id=expected_stale_run_id,
    )


def run_gitea_source_ci_sync(
    doc: ValidatedConfigDocument,
    target_key: str,
    db_path: str,
    resolver: Any,
    *,
    transport: Any = None,
    expected_stale_run_id: str | None = None,
) -> dict[str, Any]:
    """Run one Gitea Source/CI sync for a configured v2 source target.

    CI capability missing is a degraded-but-successful Source import (CI DQ
    active, zero new Build, checkpoint advanced).  Every CI auth/network/parse
    failure, retried-first-404, or post-first-page 404 fails the target
    without importing Source/Revision.
    """
    target, adapter_v2 = _resolve_target(
        doc, target_key,
        kind="gitea", implementation="builtin.gitea.v1",
    )
    binding = build_gitea_binding(
        doc, adapter_v2, target, resolver, transport=transport,
    )
    adapter: BuiltinGiteaAdapter = binding.adapter
    return _execute_source_sync(
        db_path=db_path,
        target_key=target_key,
        repository_uri=binding.repository_uri,
        collector=SOURCE_GITEA_COLLECTOR,
        descriptor=binding.descriptor,
        adapter=adapter,
        compose=compose_gitea_batch,
        expected_stale_run_id=expected_stale_run_id,
    )


def run_source_ci_sync(
    doc: ValidatedConfigDocument,
    target_key: str,
    db_path: str,
    resolver: Any,
    *,
    transport: Any = None,
    expected_stale_run_id: str | None = None,
) -> dict[str, Any]:
    """Dispatch one configured source target by its adapter implementation."""
    target, adapter_v2 = _resolve_target(doc, target_key)
    if adapter_v2.implementation == "builtin.gitea.v1":
        return run_gitea_source_ci_sync(
            doc, target_key, db_path, resolver, transport=transport,
            expected_stale_run_id=expected_stale_run_id,
        )
    if adapter_v2.implementation == "builtin.github.v1":
        return _run_github_source_sync_v2(
            doc, target_key, db_path, resolver, transport=transport,
            expected_stale_run_id=expected_stale_run_id,
        )
    raise SourceSyncError("target adapter is not a supported source provider")
