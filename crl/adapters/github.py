"""Builtin GitHub Source/CI Adapter — P2-D (P2 design §7).

Wraps the fixed :class:`~crl.collectors.github_client.GitHubClient` and the
pure :mod:`crl.collectors.github` parser.  This module is the Adapter
boundary for the GitHub path:

- raw GitHub JSON is parsed HERE into canonical objects; the normalized
  importer never sees Provider JSON;
- the repository response must match the bound owner/repository — a rename,
  transfer, case/identity drift or wrong ``full_name`` fails closed and never
  rewrites an existing Repository identity;
- Provider deep links belong to exact ``https://github.com`` and are dropped
  when they drift outside it;
- bad sub-records (commits, workflow runs) are isolated HERE as
  :class:`DataQualityCandidate` entries with fixed value-free messages;
- ``GET /repos/{owner}/{repo}/commits`` HTTP 409 maps to the stable
  non-retryable problem ``github_commits_conflict`` with safe message
  ``'GitHub commit history is unavailable or cannot be proven complete'``
  and effective :class:`~crl.adapters.contracts.SnapshotAuthority` of
  ``INDETERMINATE`` — never capability missing, Data Quality, authoritative
  empty, or a successful empty commit list (task P2-D-01/P2-D-02);
- an unproven Commit API HTTP 200 empty array is an ``INDETERMINATE``
  failure (``github_commits_unproven_empty``) and is never imported;
- Actions Runs HTTP 200 with integer ``total_count=0``,
  ``workflow_runs=[]``, no validated ``rel=next`` Link and no
  page/count contradiction is the ONLY authoritative-empty result in P2-D
  (the client enforces the envelope rules; the Adapter records the empty CI);
- 401/ordinary 403 are credential/permission failures, never capability
  missing; reviewed rate-limit 403, 429 and retryable 5xx use bounded
  retry/degraded semantics.

Runtime external failures leave as :class:`AdapterResult` values; assembly
and contract violations raise (they are programming errors).
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, replace
from typing import Any, Mapping
from urllib.parse import urlsplit

from ..collectors.github import (
    parse_commit,
    parse_repository,
    parse_workflow_run,
)
from ..collectors.github_client import (
    GITHUB_API_ORIGIN,
    GITHUB_MAX_ATTEMPTS_HARD,
    GitHubTransportError,
)
from ..shared import stable_id
from .capabilities import (
    AdapterDescriptor,
    AdapterKind,
    Availability,
    exact_origin,
)
from .contracts import (
    AdapterContractError,
    AdapterResult,
    ApplicationRef,
    CICollection,
    CollectionStats,
    DataQualityCandidate,
    SnapshotAuthority,
    SourceCollection,
    SourceImportBatch,
    deduplicate_source_revisions,
    validate_build_run,
)

GITHUB_IMPLEMENTATION = "builtin.github.v1"
GITHUB_PROVIDER = "github"
GITHUB_UI_ORIGIN = "https://github.com"

# Fixed, value-free, reviewed safe message for Commit API 409 (task P2-D
# contract) and the unproven-empty Commit API 200 case.
COMMITS_CONFLICT_MESSAGE = (
    "GitHub commit history is unavailable or cannot be proven complete"
)
COMMITS_UNPROVEN_EMPTY_MESSAGE = (
    "GitHub commit history is empty and cannot be proven complete"
)

# Fixed sanitized messages — no raw Provider values.
_COMMIT_PARSE_ERROR_MESSAGE = "commit parse error: invalid commit record"
_RUN_PARSE_ERROR_MESSAGE = (
    "workflow run parse error: invalid workflow run record"
)

# DQ external references are format-whitelisted (hex commit ids, numeric run
# ids) or irreversibly digested — a token, URL or other sensitive value from
# a malformed response can never reach DQ/SQLite/API output.
_HEX_REF_RE = re.compile(r"^[0-9a-f]{4,64}$")
_NUMERIC_ID_RE = re.compile(r"^[0-9]{1,32}$")

# Stable transport error code → (AdapterProblem code, safe message,
# retryable).  Fixed messages only — never raw exception text, response
# bodies or URLs.  ``http_409`` is handled specially for the commits
# endpoint (``github_commits_conflict``); elsewhere it is a generic
# permanent failure.
_GITHUB_FAILURE_MAP: dict[str, tuple[str, str, bool]] = {
    "http_401": ("github_auth_rejected",
                 "GitHub rejected the request credentials", False),
    "http_403": ("github_auth_rejected",
                 "GitHub rejected the request credentials", False),
    "rate_limit_403": ("github_rate_limited",
                       "GitHub rate limit reached — retry later", True),
    "http_429": ("github_rate_limited",
                 "GitHub rate limit reached — retry later", True),
    "http_5xx": ("github_transport_failed",
                 "GitHub request failed after bounded retries", True),
    "http_404": ("github_not_found",
                 "GitHub repository or object was not found", False),
    "http_409": ("provider_request_failed",
                 "GitHub request failed", False),
    "network_timeout": ("github_transport_failed",
                        "GitHub request failed after bounded retries", True),
    "network_unreachable": ("github_transport_failed",
                            "GitHub request failed after bounded retries",
                            True),
    "redirect_rejected": ("redirect_rejected",
                          "GitHub response attempted a redirect", False),
    "response_too_large": ("response_too_large",
                           "GitHub response exceeded the configured size "
                           "bound", False),
    "invalid_json": ("unexpected_response_shape",
                     "GitHub response did not match the expected JSON shape",
                     False),
    "unexpected_json_shape": ("unexpected_response_shape",
                              "GitHub response did not match the expected "
                              "JSON shape", False),
    "pagination_limit_exceeded": ("pagination_incomplete",
                                  "GitHub pagination reached the configured "
                                  "page limit", False),
    "total_count_mismatch": ("pagination_incomplete",
                             "GitHub Actions run count is inconsistent",
                             False),
    "invalid_pagination_link": ("pagination_incomplete",
                                "GitHub pagination link is invalid or "
                                "drifted", False),
    "overfull_page": ("pagination_incomplete",
                      "GitHub page exceeds the configured page size",
                      False),
    "object_limit_exceeded": ("pagination_incomplete",
                              "GitHub response exceeded the configured "
                              "object bound", False),
}

# Endpoint tokens used for precise 409 classification.
_ENDPOINT_COMMITS = "commits"


def _github_failure(
    exc: GitHubTransportError, endpoint: str,
) -> AdapterResult[Any]:
    """Map a GitHub transport failure to a stable AdapterResult.

    A Commit API 409 always maps to the fixed non-retryable problem
    ``github_commits_conflict`` (effective INDETERMINATE, no collection).
    """
    if endpoint == _ENDPOINT_COMMITS and exc.code == "http_409":
        return AdapterResult.permanent_failure(
            "github_commits_conflict", COMMITS_CONFLICT_MESSAGE,
        )
    code, message, retryable = _GITHUB_FAILURE_MAP.get(
        exc.code, ("provider_request_failed", "GitHub request failed", False),
    )
    if retryable:
        return AdapterResult.retryable_failure(code, message)
    return AdapterResult.permanent_failure(code, message)


def _irreversible_ref(raw: Any) -> str:
    """Deterministic, irreversible digest reference for a raw value."""
    encoded = str(raw).encode("utf-8", errors="replace")
    return f"sha256:{hashlib.sha256(encoded).hexdigest()[:16]}"


def _commit_ref(commit_json: dict[str, Any], index: int) -> str:
    sha = commit_json.get("sha")
    if isinstance(sha, str) and _HEX_REF_RE.match(sha):
        return sha[:64]
    if sha is not None:
        return _irreversible_ref(sha)
    return str(index)


def _run_ref(run_json: dict[str, Any], index: int) -> str:
    run_id = run_json.get("id")
    if isinstance(run_id, bool):
        return _irreversible_ref(run_id)
    if isinstance(run_id, int):
        return str(run_id)
    if isinstance(run_id, str) and _NUMERIC_ID_RE.match(run_id):
        return run_id
    if run_id is not None:
        return _irreversible_ref(run_id)
    return str(index)


def _head_sha_display(head_sha: Any) -> str:
    """Sanitized head_sha prefix for DQ messages (hex-only, or a fixed
    placeholder for malformed values)."""
    if isinstance(head_sha, str) and _HEX_REF_RE.match(head_sha[:12]):
        return f"{head_sha[:12]}..."
    return "<invalid-sha>"


def _satisfies_build_run_contract(run: Any) -> bool:
    """Run the unified canonical ``BuildRun`` validation — no second
    field-rule copy that can drift."""
    try:
        validate_build_run(run)
    except AdapterContractError:
        return False
    return True


# ---------------------------------------------------------------------------
# Pure collection builders (Adapter boundary parsing)
# ---------------------------------------------------------------------------


@dataclass(slots=True, frozen=True)
class GitHubTargetSpec:
    """One allowed GitHub sync target bound at adapter construction."""

    application: ApplicationRef
    owner: str
    repository: str


def _validated_web_url(
    web_url: Any, owner: str, repository: str, ui_origin: str,
) -> str | None:
    """Return *web_url* only when it is a deep link on the exact GitHub UI
    Origin with the EXACT configured ``/{owner}/{repository}`` path (no
    extra segment, query, fragment or encoded bypass).

    A cross-Origin, same-Origin-prefix, malformed or drifted deep link is
    dropped (``None``) — it never reaches the projection and never rewrites
    the canonical Repository identity (task P2-D contract).  P2-D emits no
    ``ExternalLinkCandidate`` into the batch because the canonical Source
    importer re-checks external links against the bound Descriptor Origin
    (the API Origin), and the GitHub UI deep link lives on the separate UI
    Origin; the Repository ``web_url`` field carries the validated link
    instead.
    """
    if web_url is None:
        return None
    if not isinstance(web_url, str) or not web_url:
        return None
    try:
        parsed = urlsplit(web_url)
        _port = parsed.port
    except ValueError:
        return None
    if parsed.scheme != "https" or parsed.username is not None \
            or parsed.password is not None:
        return None
    # The exact reviewed form is https://github.com/<owner>/<repository>
    # with no query and no fragment; a trailing slash, extra path segment,
    # same-Origin name prefix or encoded separator is NOT accepted.
    if parsed.query or parsed.fragment:
        return None
    host = parsed.hostname.lower() if parsed.hostname else ""
    if ":" in host:
        host = f"[{host}]"
    origin = f"{parsed.scheme}://{host}"
    if parsed.port is not None:
        origin += f":{parsed.port}"
    expected_origin = exact_origin(ui_origin)
    if origin != expected_origin:
        return None
    expected_path = f"/{owner}/{repository}"
    if parsed.path != expected_path:
        return None
    return web_url


def build_source_collection(
    *,
    target_key: str,
    adapter_id: str,
    application: ApplicationRef,
    owner: str,
    repository: str,
    repo_json: dict[str, Any],
    commits_json: list[dict[str, Any]],
    ui_origin: str,
    pages_fetched: int,
    records_seen: int,
) -> SourceCollection:
    """Parse pre-fetched GitHub repository/commits JSON into a
    :class:`SourceCollection` with ``AUTHORITATIVE`` authority.

    Callers MUST have already proven the repository binding (owner/
    repository/``full_name``) and that the commit list is non-empty and its
    pagination completed.  Bad commits are isolated as data-quality
    candidates carrying fixed messages; a structurally invalid repository
    object raises (batch-level invariant).  The ``html_url`` deep link is
    validated against the exact GitHub UI Origin and path template and
    carried on the Repository ``web_url`` (dropped when drifted); P2-D emits
    no ``ExternalLinkCandidate`` (see :func:`_validated_web_url`).
    """
    app_id = stable_id("app", application.slug)
    repo = parse_repository(repo_json, app_id, ui_origin, owner, repository)
    web_url = _validated_web_url(
        repo.web_url, owner, repository, ui_origin,
    )
    if web_url != repo.web_url:
        repo = replace(repo, web_url=web_url)

    quality: list[DataQualityCandidate] = []
    revisions = []
    for i, commit_json in enumerate(commits_json):
        if not isinstance(commit_json, dict):
            quality.append(DataQualityCandidate(
                resource_kind="commit",
                external_ref=str(i),
                issue_code="invalid_json_shape",
                safe_message=f"commits[{i}] is not a JSON object",
            ))
            continue
        try:
            revisions.append(parse_commit(commit_json, repo.id))
        except (ValueError, TypeError, KeyError):
            quality.append(DataQualityCandidate(
                resource_kind="commit",
                external_ref=_commit_ref(commit_json, i),
                issue_code="invalid_commit",
                safe_message=_COMMIT_PARSE_ERROR_MESSAGE,
            ))

    revisions, quality = deduplicate_source_revisions(revisions, quality)

    return SourceCollection(
        target_key=target_key,
        adapter_id=adapter_id,
        application=application,
        repository=repo,
        revisions=tuple(revisions),
        links=(),
        quality=tuple(quality),
        authority=SnapshotAuthority.AUTHORITATIVE,
        stats=CollectionStats(pages_fetched=pages_fetched,
                              records_seen=records_seen),
    )


def build_ci_collection(
    *,
    target_key: str,
    adapter_id: str,
    runs_json: list[dict[str, Any]],
    pages_fetched: int,
    records_seen: int,
    authoritative_empty: bool,
) -> CICollection:
    """Parse pre-fetched GitHub Actions workflow-run JSON into a
    :class:`CICollection` with ``AUTHORITATIVE`` authority.

    Only two shapes reach here: an authoritative empty CI result (the
    client's validated ``total_count=0`` envelope) or a fully-paginated,
    count-consistent run list.  Each record passes the FULL canonical
    ``BuildRun`` shape validation HERE — a malformed run (control
    characters, non-numeric id, non-full head_sha shape, over-long status)
    is isolated as a data-quality candidate.  Runs with absent/malformed
    ``head_sha`` are quarantined as ``missing_head_sha``; ``head_sha`` →
    revision resolution happens in :func:`compose_source_import_batch`.
    """
    quality: list[DataQualityCandidate] = []
    runs = []
    for i, run_json in enumerate(runs_json):
        if not isinstance(run_json, dict):
            quality.append(DataQualityCandidate(
                resource_kind="workflow-run",
                external_ref=str(i),
                issue_code="invalid_json_shape",
                safe_message=f"workflow_runs[{i}] is not a JSON object",
            ))
            continue
        try:
            run = parse_workflow_run(run_json, None, None)
        except (ValueError, TypeError, KeyError):
            quality.append(DataQualityCandidate(
                resource_kind="workflow-run",
                external_ref=_run_ref(run_json, i),
                issue_code="invalid_workflow_run",
                safe_message=_RUN_PARSE_ERROR_MESSAGE,
            ))
            continue
        if not _NUMERIC_ID_RE.match(run.external_run_id) \
                or not _satisfies_build_run_contract(run):
            quality.append(DataQualityCandidate(
                resource_kind="workflow-run",
                external_ref=_run_ref(run_json, i),
                issue_code="invalid_workflow_run",
                safe_message=_RUN_PARSE_ERROR_MESSAGE,
            ))
            continue
        if not run.head_sha:
            quality.append(DataQualityCandidate(
                resource_kind="workflow-run",
                external_ref=_run_ref(run_json, i),
                issue_code="missing_head_sha",
                safe_message="workflow run has no resolvable head_sha — "
                             "cannot associate to a revision",
            ))
            continue
        runs.append(run)

    return CICollection(
        target_key=target_key,
        adapter_id=adapter_id,
        build_runs=tuple(runs),
        links=(),
        quality=tuple(quality),
        authority=SnapshotAuthority.AUTHORITATIVE,
        stats=CollectionStats(pages_fetched=pages_fetched,
                              records_seen=records_seen),
    )


def compose_source_import_batch(
    source: SourceCollection,
    ci: CICollection | None,
    ci_availability: Availability,
) -> SourceImportBatch:
    """Compose one atomic source import batch from the two collections.

    Resolves each CI run's ``head_sha`` against the source snapshot: runs
    whose head commit is not part of the collected revisions are isolated as
    ``unresolvable_head_sha`` data-quality candidates — they are never
    linked to a stale database revision.  The canonical BuildRun ID is
    recomputed after the Repository binding is known, never retained from an
    unbound parser placeholder.  A ``None`` CI collection (capability
    missing/disabled/degraded) is recorded via ``ci_availability`` only.
    """
    if ci is None:
        return SourceImportBatch(
            source=source, ci=None, ci_availability=ci_availability,
        )

    revision_by_sha = {rev.commit_sha: rev for rev in source.revisions}
    resolved_runs = []
    quality = list(ci.quality)
    for run in ci.build_runs:
        revision = revision_by_sha.get(run.head_sha) if run.head_sha else None
        if revision is None:
            quality.append(DataQualityCandidate(
                resource_kind="workflow-run",
                external_ref=run.external_run_id,
                issue_code="unresolvable_head_sha",
                safe_message=f"head_sha {_head_sha_display(run.head_sha)} "
                             f"not found in repository revisions",
            ))
            continue
        run_id = stable_id(
            "build",
            f"{source.repository.id}:{GITHUB_PROVIDER}:"
            f"{run.external_run_id}:{run.attempt}",
        )
        resolved_runs.append(replace(
            run,
            id=run_id,
            repository_id=source.repository.id,
            revision_id=revision.id,
        ))

    resolved = replace(
        ci,
        build_runs=tuple(resolved_runs),
        quality=tuple(quality),
    )
    return SourceImportBatch(
        source=source, ci=resolved, ci_availability=Availability.AVAILABLE,
    )


# ---------------------------------------------------------------------------
# Builtin adapter implementation
# ---------------------------------------------------------------------------


class BuiltinGitHubAdapter:
    """Source + CI adapter over the fixed GitHub REST client.

    Constructed (at v2 assembly time) with the official API Origin, the
    exact GitHub UI Origin, request bounds and the allowed target set;
    runtime methods accept only a bound ``target_key`` — never URLs, headers
    or credentials.  ``transport`` may be injected for tests (it must expose
    ``request(url, headers)``); otherwise the production
    :class:`~crl.collectors.github_client.GitHubHTTPTransport` is used.
    """

    def __init__(
        self,
        *,
        descriptor: AdapterDescriptor,
        transport: Any,
        api_origin: str,
        ui_origin: str,
        timeout_seconds: int,
        max_response_bytes: int,
        page_size: int,
        max_pages: int,
        max_attempts: int,
        retry_base_seconds: int,
        retry_max_seconds: int,
        bearer_token: str | None,
        targets: Mapping[str, GitHubTargetSpec],
    ):
        if not isinstance(descriptor, AdapterDescriptor):
            raise AdapterContractError(
                "BuiltinGitHubAdapter requires an AdapterDescriptor"
            )
        if descriptor.implementation != GITHUB_IMPLEMENTATION:
            raise AdapterContractError(
                "BuiltinGitHubAdapter must be bound to "
                f"'{GITHUB_IMPLEMENTATION}', got '{descriptor.implementation}'"
            )
        required_kinds = {AdapterKind.SOURCE, AdapterKind.CI}
        if not required_kinds.issubset(descriptor.kinds):
            raise AdapterContractError(
                "BuiltinGitHubAdapter descriptor must declare both SOURCE "
                "and CI kinds"
            )
        if descriptor.origin is None or descriptor.origin != GITHUB_API_ORIGIN:
            raise AdapterContractError(
                "BuiltinGitHubAdapter descriptor origin must be the official "
                "https://api.github.com origin"
            )
        if api_origin != GITHUB_API_ORIGIN:
            raise AdapterContractError(
                "BuiltinGitHubAdapter requires the official "
                "https://api.github.com origin"
            )
        exact_origin(ui_origin)
        # The GitHub hard attempt cap is enforced HERE (assembly), so a
        # validated v2 value above it fails before begin_sync_run and never
        # as a lazy-client runtime failure after a SQLite side effect.
        if not isinstance(max_attempts, int) or not (
            1 <= max_attempts <= GITHUB_MAX_ATTEMPTS_HARD
        ):
            raise AdapterContractError(
                f"BuiltinGitHubAdapter max_attempts must be between 1 and "
                f"{GITHUB_MAX_ATTEMPTS_HARD}"
            )

        self.descriptor = descriptor
        self._transport = transport
        self._api_origin = api_origin
        self._ui_origin = ui_origin
        self._timeout_seconds = timeout_seconds
        self._max_response_bytes = max_response_bytes
        self._page_size = page_size
        self._max_pages = max_pages
        self._max_attempts = max_attempts
        self._retry_base_seconds = retry_base_seconds
        self._retry_max_seconds = retry_max_seconds
        self._bearer_token = bearer_token
        self._targets = dict(targets)

    def __repr__(self) -> str:
        return (
            f"BuiltinGitHubAdapter(descriptor={self.descriptor.adapter_id!r}, "
            f"targets={sorted(self._targets)})"
        )

    def _spec_for(self, target_key: str) -> GitHubTargetSpec:
        try:
            return self._targets[target_key]
        except KeyError:
            raise AdapterContractError(
                f"target_key '{target_key}' is not bound to this adapter"
            ) from None

    def _client_for(self, target_key: str):
        from ..collectors.github_client import GitHubClient

        spec = self._spec_for(target_key)
        return GitHubClient(
            owner=spec.owner,
            repository=spec.repository,
            api_origin=self._api_origin,
            bearer_token=self._bearer_token,
            timeout_seconds=self._timeout_seconds,
            max_response_bytes=self._max_response_bytes,
            page_size=self._page_size,
            max_pages=self._max_pages,
            max_attempts=self._max_attempts,
            retry_base_seconds=self._retry_base_seconds,
            retry_max_seconds=self._retry_max_seconds,
            transport=self._transport,
        )

    # -- SourceRepositoryAdapter --------------------------------------------

    def collect_repository(
        self, target_key: str,
    ) -> AdapterResult[SourceCollection]:
        spec = self._spec_for(target_key)
        client = self._client_for(target_key)
        try:
            repo_json = client.get_repository()
        except GitHubTransportError as exc:
            return _github_failure(exc, endpoint="repository")
        try:
            commits_result = client.get_commits()
        except GitHubTransportError as exc:
            return _github_failure(exc, endpoint=_ENDPOINT_COMMITS)

        # Audit P2-D: the response must still describe the bound
        # owner/repository — a rename, transfer or case/identity drift can
        # never remap an authorized target to a different repository.
        bound_full_name = f"{spec.owner}/{spec.repository}"
        responded_full_name = repo_json.get("full_name") \
            if isinstance(repo_json, dict) else None
        if responded_full_name != bound_full_name:
            return AdapterResult.permanent_failure(
                "target_binding_mismatch",
                "GitHub repository response does not match the bound target",
            )

        # P2-D: an unproven empty Commit list is INDETERMINATE — it is never
        # authoritative empty and never imported.  (Pagination completeness is
        # guaranteed by the client, which raises on max-page exhaustion and
        # invalid/truncated Link pagination rather than returning a partial
        # result.)
        if not commits_result.items:
            return AdapterResult.permanent_failure(
                "github_commits_unproven_empty", COMMITS_UNPROVEN_EMPTY_MESSAGE,
            )

        try:
            collection = build_source_collection(
                target_key=target_key,
                adapter_id=self.descriptor.adapter_id,
                application=spec.application,
                owner=spec.owner,
                repository=spec.repository,
                repo_json=repo_json,
                commits_json=list(commits_result.items),
                ui_origin=self._ui_origin,
                pages_fetched=1 + commits_result.pages_fetched,
                records_seen=commits_result.records_seen,
            )
        except AdapterContractError:
            # Contract violations are programming errors — never swallow.
            raise
        except (ValueError, TypeError, KeyError):
            # Structurally invalid repository object fails the batch closed.
            return AdapterResult.permanent_failure(
                "provider_response_invalid",
                "GitHub repository response could not be parsed",
            )
        return AdapterResult.success(collection)

    # -- CIAdapter -----------------------------------------------------------

    def collect_runs(self, target_key: str) -> AdapterResult[CICollection]:
        self._spec_for(target_key)
        client = self._client_for(target_key)
        try:
            runs_result = client.get_actions_runs()
        except GitHubTransportError as exc:
            return _github_failure(exc, endpoint="actions")
        return AdapterResult.success(build_ci_collection(
            target_key=target_key,
            adapter_id=self.descriptor.adapter_id,
            runs_json=list(runs_result.items),
            pages_fetched=runs_result.pages_fetched,
            records_seen=runs_result.records_seen,
            authoritative_empty=runs_result.authoritative_empty,
        ))