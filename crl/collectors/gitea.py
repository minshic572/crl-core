"""
Gitea data collector for the admin/target-v3-cicd repository scope.

This module only parses pre-fetched JSON fixtures — it never makes
network requests.  Parsers return frozen dataclass objects built from
stable platform identifiers (Repository URI, Commit SHA, Run ID +
Attempt + Repository ID) rather than Gitea internal IDs.

Provider-private IDs are stored in *provider_external_ref* and
*external_run_id* only — never used as foreign keys in other tables.
"""

from __future__ import annotations

from typing import Any

from ..models import BuildRun
from ..models import Repository
from ..models import SourceRevision
from ..shared import stable_id


# ---------------------------------------------------------------------------
# Repository parser
# ---------------------------------------------------------------------------

def parse_repository(
    repo_json: dict[str, Any],
    application_id: str,
    gitea_base_url: str,
) -> Repository:
    """Parse a Gitea repository API response into a Repository model."""
    full_name = _require_str(repo_json, "full_name")
    _require_str(repo_json, "name")  # validate presence only

    canonical_uri = f"{gitea_base_url.rstrip('/')}/{full_name}"
    provider_external_ref = str(repo_json.get("id", ""))
    repo_id = stable_id("repo", canonical_uri)
    web_url = repo_json.get("html_url")
    if web_url is not None and not isinstance(web_url, str):
        raise ValueError(
            f"repository[html_url] must be a string, got {type(web_url).__name__}"
        )

    return Repository(
        id=repo_id,
        application_id=application_id,
        canonical_uri=canonical_uri,
        provider="gitea",
        provider_external_ref=provider_external_ref,
        web_url=web_url,
    )


# ---------------------------------------------------------------------------
# Commit parser
# ---------------------------------------------------------------------------

def parse_commit(
    commit_json: dict[str, Any],
    repository_id: str,
) -> SourceRevision:
    """Parse a single Gitea commit API response into a SourceRevision model."""
    sha = _require_str(commit_json, "sha")
    if len(sha) != 40 or not all(c in "0123456789abcdef" for c in sha):
        raise ValueError(f"commit[sha] invalid: {sha[:12]}...")

    commit_info = commit_json.get("commit", {})
    committed_at = None
    if isinstance(commit_info, dict):
        author = commit_info.get("author") or commit_info.get("committer")
        if isinstance(author, dict):
            committed_at = author.get("date")
    if committed_at is not None and not isinstance(committed_at, str):
        raise ValueError("commit[committed_at] must be a string or null")

    ref = commit_json.get("ref")
    if ref is not None and not isinstance(ref, str):
        raise ValueError("commit[ref] must be a string or null")

    revision_id = stable_id("rev", f"{repository_id}:{sha}")

    return SourceRevision(
        id=revision_id,
        repository_id=repository_id,
        commit_sha=sha,
        ref=ref,
        committed_at=committed_at,
    )


# ---------------------------------------------------------------------------
# Workflow run parser
# ---------------------------------------------------------------------------

def parse_workflow_run(
    run_json: dict[str, Any],
    repository_id: str | None,
    revision_id: str | None = None,
) -> BuildRun:
    """Parse a Gitea Actions workflow run into a BuildRun model.

    Identity: (repository_id, provider, external_run_id, attempt).
    """
    run_id_raw = run_json.get("id")
    if run_id_raw is None:
        raise ValueError("workflow run missing required field: id")

    external_run_id = _require_non_empty_str(run_id_raw, "id")

    attempt_raw = run_json.get("attempt", 1)
    if isinstance(attempt_raw, bool) or not isinstance(attempt_raw, int):
        raise ValueError(
            f"run[{external_run_id}].attempt must be an integer, "
            f"got {type(attempt_raw).__name__}"
        )
    if attempt_raw < 1:
        raise ValueError(
            f"run[{external_run_id}].attempt must be >= 1, got {attempt_raw}"
        )
    attempt = attempt_raw

    status = _require_str(run_json, "status")
    # conclusion is optional — absent for "running" runs.
    conclusion = run_json.get("conclusion")
    if conclusion is not None and not isinstance(conclusion, str):
        raise ValueError(
            f"run[{external_run_id}].conclusion must be a string, "
            f"got {type(conclusion).__name__}"
        )

    workflow_name = run_json.get("workflow_name")
    started_at = run_json.get("run_started_at") or run_json.get("created_at")
    finished_at = run_json.get("updated_at")
    head_sha = run_json.get("head_sha")
    head_branch = run_json.get("head_branch")

    # Stable ID includes repository_id for cross-repo isolation.
    seed = f"{repository_id}:gitea:{external_run_id}:{attempt}"
    build_id = stable_id("build", seed)

    return BuildRun(
        id=build_id,
        repository_id=repository_id,
        revision_id=revision_id,
        provider="gitea",
        external_run_id=external_run_id,
        attempt=attempt,
        status=status,
        workflow_name=workflow_name,
        conclusion=conclusion,
        started_at=started_at,
        finished_at=finished_at,
        head_sha=head_sha,
        head_branch=head_branch,
    )


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _require_str(obj: dict[str, Any], key: str) -> str:
    val = obj.get(key)
    if val is None:
        raise ValueError(f"missing required field: {key}")
    if not isinstance(val, str):
        raise ValueError(
            f"field '{key}' must be a string, got {type(val).__name__}"
        )
    stripped = val.strip()
    if not stripped:
        raise ValueError(f"field '{key}' must not be empty")
    return stripped


def _require_non_empty_str(raw: Any, field_path: str) -> str:
    if not isinstance(raw, (str, int)):
        raise ValueError(
            f"'{field_path}' must be a string or int, got {type(raw).__name__}"
        )
    s = str(raw).strip()
    if not s:
        raise ValueError(f"'{field_path}' must not be empty")
    return s
