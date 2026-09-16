"""
Sync state data structures.

Defines SyncRun, SyncCheckpoint, DataQualityIssue, and related
structures for sync orchestration.  These are plain data holders —
SQL is executed by imports.py.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any
from .shared import stable_id, utcnow


# ---------------------------------------------------------------------------
# Sync run status
# ---------------------------------------------------------------------------

SYNC_RUNNING = "running"
SYNC_SUCCEEDED = "succeeded"
SYNC_SUCCEEDED_WITH_WARNINGS = "succeeded_with_warnings"
SYNC_FAILED = "failed"

_VALID_SYNC_STATUSES = frozenset({
    SYNC_RUNNING, SYNC_SUCCEEDED, SYNC_SUCCEEDED_WITH_WARNINGS, SYNC_FAILED,
})


@dataclass(slots=True)
class SyncRun:
    """Observable sync run record."""
    id: str
    collector: str
    target_key: str
    status: str
    started_at: str
    finished_at: str | None = None
    pages_fetched: int = 0
    records_seen: int = 0
    records_imported: int = 0
    records_quarantined: int = 0
    error_code: str | None = None
    error_message: str | None = None


@dataclass(slots=True)
class DataQualityIssue:
    """A sanitized data quality finding."""
    id: str
    collector: str
    target_key: str
    resource_kind: str
    issue_code: str
    message: str
    external_ref: str | None = None


# ---------------------------------------------------------------------------
# Sync batch context — carries state through a sync run lifecycle
# ---------------------------------------------------------------------------

@dataclass(slots=True)
class SyncBatchContext:
    """Mutable context for a single sync batch run."""
    db_path: str
    collector: str
    target_key: str
    run_id: str
    pages_fetched: int = 0
    records_seen: int = 0
    records_imported: int = 0
    records_quarantined: int = 0
    warnings: list[str] = field(default_factory=list)
    data_quality_issues: list[DataQualityIssue] = field(default_factory=list)


def make_run_id(collector: str, target_key: str) -> str:
    """Generate a unique sync run ID."""
    now = utcnow()
    return stable_id("syncrun", f"{collector}:{target_key}:{now}")


def make_dq_id(collector: str, target_key: str, resource_kind: str,
               external_ref: str | None, issue_code: str) -> str:
    """Generate a stable data quality issue ID."""
    seed = f"{collector}:{target_key}:{resource_kind}:{external_ref or ''}:{issue_code}"
    return stable_id("dq", seed)
