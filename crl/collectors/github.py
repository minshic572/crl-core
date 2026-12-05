"""GitHub pure JSON-to-canonical-model parser — P2-D (P2 design §7).

This module parses pre-fetched GitHub REST JSON into canonical CRL model
objects.  It performs **no** network, configuration, database, filesystem,
Evidence, trust or signed-URL work (guarded by
``tests/test_core_provider_boundaries.py``).

Identity rules (P2 design §7.4 / task P2-D contract):

- Repository URI is the fixed UI Origin plus the configured owner/repository;
  the numeric repository ID and node ID are **not** persisted in P2-D;
- every Revision uses a full lowercase 40-hex Commit SHA;
- every BuildRun identity is derived from the Repository binding plus the
  run ``id`` plus ``run_attempt`` under provider ``github``; the workflow
  name, ref, default branch, check-suite ID and commit-signature verification
  are non-trust observations and never canonical keys.
"""

from __future__ import annotations

from typing import Any

from ..models import BuildRun, Repository, SourceRevision
from ..shared import stable_id

_FULL_SHA_LENGTH = 40
_HEX_CHARS = frozenset("0123456789abcdef")


def parse_repository(
    repo_json: dict[str, Any],
    application_id: str,
    ui_origin: str,
    owner: str,
    repository: str,
) -> Repository:
    """Parse a GitHub repository API response into a :class:`Repository`.

    ``owner``/``repository`` are the configured canonical segments (the
    Adapter has already verified ``full_name`` against them).  The canonical
    URI is built from the fixed UI Origin only — never from a response URL.
    """
    _require_str(repo_json, "full_name")
    _require_str(repo_json, "name")

    canonical_uri = f"{ui_origin.rstrip('/')}/{owner}/{repository}"
    repo_id = stable_id("repo", canonical_uri)

    web_url = repo_json.get("html_url")
    if web_url is not None and not isinstance(web_url, str):
        raise ValueError(
            f"repository[html_url] must be a string, "
            f"got {type(web_url).__name__}"
        )

    return Repository(
        id=repo_id,
        application_id=application_id,
        canonical_uri=canonical_uri,
        provider="github",
        provider_external_ref=None,
        web_url=web_url,
    )


def parse_commit(
    commit_json: dict[str, Any],
    repository_id: str,
) -> SourceRevision:
    """Parse a single GitHub commit API response into a :class:`SourceRevision`.

    Only a full lowercase 40-hex Commit SHA is accepted; branch/ref and
    commit prefixes never identify a Revision.
    """
    sha = _require_str(commit_json, "sha")
    if len(sha) != _FULL_SHA_LENGTH or any(c not in _HEX_CHARS for c in sha):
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


def parse_workflow_run(
    run_json: dict[str, Any],
    repository_id: str | None,
    revision_id: str | None = None,
) -> BuildRun:
    """Parse a GitHub Actions workflow run into a :class:`BuildRun`.

    Identity: provider ``github`` + Repository binding + ``id`` +
    ``run_attempt``.  The workflow ``name`` is a display observation only.

    ``repository_id`` may be ``None`` while the run is still unbound inside
    the CI collection; the canonical BuildRun ID is recomputed after the
    Repository binding is known (see ``compose_source_import_batch``).
    """
    run_id_raw = run_json.get("id")
    if run_id_raw is None:
        raise ValueError("workflow run missing required field: id")

    external_run_id = _require_non_empty_str(run_id_raw, "id")

    attempt_raw = run_json.get("run_attempt", 1)
    if isinstance(attempt_raw, bool) or not isinstance(attempt_raw, int):
        raise ValueError(
            f"run[{external_run_id}].run_attempt must be an integer, "
            f"got {type(attempt_raw).__name__}"
        )
    if attempt_raw < 1:
        raise ValueError(
            f"run[{external_run_id}].run_attempt must be >= 1, "
            f"got {attempt_raw}"
        )
    attempt = attempt_raw

    status = _require_str(run_json, "status")
    conclusion = run_json.get("conclusion")
    if conclusion is not None and not isinstance(conclusion, str):
        raise ValueError(
            f"run[{external_run_id}].conclusion must be a string, "
            f"got {type(conclusion).__name__}"
        )

    workflow_name = run_json.get("name")
    started_at = run_json.get("run_started_at")
    finished_at = run_json.get("updated_at")
    head_sha = run_json.get("head_sha")
    head_branch = run_json.get("head_branch")

    seed = f"{repository_id}:github:{external_run_id}:{attempt}"
    build_id = stable_id("build", seed)

    return BuildRun(
        id=build_id,
        repository_id=repository_id,
        revision_id=revision_id,
        provider="github",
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