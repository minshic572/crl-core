"""Builtin Gitea Source/CI Adapter — P1-B (design §8.1).

Wraps the existing fixed-version :class:`~crl.collectors.gitea_client.GiteaClient`
and the pure :mod:`crl.collectors.gitea` parser — neither is rewritten or
moved.  This module is the Adapter boundary for the Gitea path:

- raw Gitea JSON is parsed HERE into canonical objects; the normalized
  importer never sees Provider JSON;
- the workflow-run capability judgement (reviewed 404 only) happens HERE;
- the repository response must match the bound owner/repository (audit
  P1-2) — an authorized target can never be remapped to another repo;
- Provider deep links are produced and Origin-validated HERE;
- bad sub-records (commits, workflow runs) are isolated HERE as
  :class:`DataQualityCandidate` entries with the legacy issue codes; DQ
  external references are format-whitelisted (hex commit ids, numeric run
  ids) or irreversibly digested, and parse-error messages are fixed
  strings — raw Provider field values never reach DQ/SQLite/API (audit
  P1-4);
- each workflow run is fully shape-validated per record, so one malformed
  run is isolated instead of failing the whole collection (audit P2-3).

Runtime external failures leave as :class:`AdapterResult` values; assembly
and contract violations raise (they are programming errors).  ``401``/``403``
are permanent auth failures, never a missing capability (initial audit
finding P1-4, remediated in the first P1-B pass).
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, replace
from typing import Any, Mapping

from ..collectors.gitea import (
    parse_commit,
    parse_repository,
    parse_workflow_run,
)
from ..collectors.gitea_client import GiteaClient
from ..http_transport import TransportError
from .capabilities import (
    AdapterDescriptor,
    AdapterKind,
    Availability,
    Capability,
    exact_origin,
)
from .contracts import (
    AdapterContractError,
    AdapterResult,
    ApplicationRef,
    CICollection,
    CollectionStats,
    DataQualityCandidate,
    ExternalLinkCandidate,
    SnapshotAuthority,
    SourceCollection,
    SourceImportBatch,
    deduplicate_source_revisions,
    validate_build_run,
)

# Steady id/message contract carried over from the legacy importer so the
# capability-missing DQ row stays identical (projection equivalence).
WORKFLOW_CAPABILITY_MISSING_MESSAGE = (
    "Gitea 1.24.7 workflow run list endpoint not available "
    "with current token/API scope"
)
WORKFLOW_CAPABILITY_SYNC_WARNING = (
    "Gitea workflow run list endpoint not available — "
    "no build_runs created"
)
GITEA_IMPLEMENTATION = "builtin.gitea.v1"

# Audit P1-4: DQ external references and Provider private ids are only
# persisted when they match the strict format the endpoint actually uses
# (lowercase-hex commit ids, numeric run/repo ids).  Anything else is
# replaced by an irreversible digest so a token, URL or other sensitive
# value from a malformed response can never reach DQ, SQLite or API
# output.  Parse-error messages are fixed strings — raw exception text
# (which embeds field values) is never persisted.
_HEX_REF_RE = re.compile(r"^[0-9a-f]{4,64}$")
_NUMERIC_ID_RE = re.compile(r"^[0-9]{1,32}$")

# Fixed sanitized messages (no raw Provider values — audit P1-4).
_COMMIT_PARSE_ERROR_MESSAGE = "commit parse error: invalid commit record"
_RUN_PARSE_ERROR_MESSAGE = (
    "workflow run parse error: invalid workflow run record"
)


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


# Transport error code → (AdapterProblem code, sanitized message, retryable).
# Fixed messages only — never raw exception text, response bodies or URLs.
_TRANSPORT_FAILURE_MAP: dict[str, tuple[str, str, bool]] = {
    "http_401": ("provider_auth_rejected",
                 "Gitea rejected the request credentials", False),
    "http_403": ("provider_auth_rejected",
                 "Gitea rejected the request credentials", False),
    "bad_config": ("bad_config",
                   "Gitea transport authorization is not configured", False),
    "http_404": ("provider_not_found",
                 "Gitea endpoint or repository was not found", False),
    "http_429": ("provider_transport_failed",
                 "Gitea request failed after bounded retries", True),
    "http_5xx": ("provider_transport_failed",
                 "Gitea request failed after bounded retries", True),
    "network_timeout": ("provider_transport_failed",
                        "Gitea request failed after bounded retries", True),
    "network_unreachable": ("provider_transport_failed",
                            "Gitea request failed after bounded retries", True),
    "response_too_large": ("response_too_large",
                           "Gitea response exceeded the configured size bound",
                           False),
    "unexpected_json_shape": ("unexpected_response_shape",
                              "Gitea response did not match the expected "
                              "JSON shape", False),
    "pagination_limit_exceeded": ("pagination_limit_exceeded",
                                  "Gitea pagination reached the configured "
                                  "page limit", False),
}


def _transport_failure(exc: TransportError) -> AdapterResult[Any]:
    """Map a bounded-transport failure to a stable AdapterResult."""
    code, message, retryable = _TRANSPORT_FAILURE_MAP.get(
        exc.code, ("provider_request_failed",
                   "Gitea request failed", False),
    )
    if retryable:
        return AdapterResult.retryable_failure(code, message)
    return AdapterResult.permanent_failure(code, message)


# ---------------------------------------------------------------------------
# Pure collection builders (Adapter boundary parsing)
# ---------------------------------------------------------------------------

@dataclass(slots=True, frozen=True)
class GiteaTargetSpec:
    """One allowed Gitea sync target bound at adapter construction."""

    application: ApplicationRef
    owner: str
    repository: str


def build_source_collection(
    target_key: str,
    adapter_id: str,
    application: ApplicationRef,
    repo_json: dict[str, Any],
    commits_json: list[dict[str, Any]],
    base_url: str,
    origin: str,
) -> SourceCollection:
    """Parse pre-fetched Gitea repository/commits JSON into a
    :class:`SourceCollection`.

    Bad commits are isolated as data-quality candidates carrying the legacy
    issue codes/messages; a structurally invalid repository object raises
    (batch-level invariant — matches the legacy importer).  ``html_url``
    deep links are produced here and dropped when they do not belong to the
    bound Origin (legacy silent-drop behaviour).
    """
    exact = exact_origin(origin)
    # The canonical application id is derived from the slug; the importer
    # re-resolves it against the persisted applications row.
    from ..shared import stable_id

    app_id = stable_id("app", application.slug)
    repo = parse_repository(repo_json, app_id, base_url)
    # Provider-private refs are display fields only — persist them when
    # they match the numeric id format the API actually uses, else drop
    # (audit P1-4).
    external_ref = repo.provider_external_ref
    if external_ref is not None and not _NUMERIC_ID_RE.match(external_ref):
        external_ref = None
    repo = replace(repo, provider_external_ref=external_ref)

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

    links: tuple[ExternalLinkCandidate, ...] = ()
    web_url = repo.web_url
    if web_url is not None:
        try:
            links = (ExternalLinkCandidate(
                subject_kind="repository",
                subject_id=target_key,
                rel="provider-ui",
                href=web_url,
                origin=exact,
            ),)
        except AdapterContractError:
            # Cross-origin or malformed html_url: drop, exactly like the
            # legacy importer's validated-link writer.
            links = ()

    return SourceCollection(
        target_key=target_key,
        adapter_id=adapter_id,
        application=application,
        repository=repo,
        revisions=tuple(revisions),
        links=links,
        quality=tuple(quality),
        authority=SnapshotAuthority.AUTHORITATIVE,
        # Legacy counting: one page per endpoint (repository + commits),
        # records seen includes quarantined commits.
        stats=CollectionStats(pages_fetched=2, records_seen=len(commits_json)),
    )


def build_ci_collection(
    target_key: str,
    adapter_id: str,
    workflow_runs_json: list[dict[str, Any]],
) -> CICollection:
    """Parse pre-fetched Gitea workflow-run JSON into a :class:`CICollection`.

    This is the parse-only stage.  Each record passes the FULL canonical
    ``BuildRun`` shape validation HERE (regression remediation P2-1: the
    unified :func:`crl.adapters.contracts.validate_build_run`, plus the
    audit-P1-4 numeric run-id whitelist) — a malformed run (control
    characters, non-numeric id, invalid head_sha shape, over-long status)
    is isolated as a data-quality candidate instead of failing the whole
    collection contract.  head_sha → revision resolution happens in
    :func:`compose_source_import_batch`, which has the source snapshot.
    Runs keep ``repository_id``/``revision_id`` unset until composition.
    DQ external references follow the audit-P1-4 whitelist or an
    irreversible digest.
    """
    quality: list[DataQualityCandidate] = []
    runs = []
    for i, run_json in enumerate(workflow_runs_json):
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
        # Legacy counting: the workflow-run endpoint fetch was never
        # counted as a page by the pre-P1-B orchestrator.
        stats=CollectionStats(pages_fetched=0,
                              records_seen=len(workflow_runs_json)),
    )


def _satisfies_build_run_contract(run: Any) -> bool:
    """Run the unified canonical ``BuildRun`` validation (regression
    remediation P2-1) — no second field-rule copy that can drift."""
    try:
        validate_build_run(run)
    except AdapterContractError:
        return False
    return True


def compose_source_import_batch(
    source: SourceCollection,
    ci: CICollection | None,
    ci_availability: Availability,
) -> SourceImportBatch:
    """Compose one atomic source import batch from the two collections.

    Resolves each CI run's ``head_sha`` against the source snapshot: runs
    whose head commit is not part of the collected revisions are isolated
    as ``unresolvable_head_sha`` data-quality candidates — they are never
    linked to a stale database revision and never fabricate an
    authoritative empty run list.  A ``None`` CI collection (capability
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
        resolved_runs.append(replace(
            run,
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

class BuiltinGiteaAdapter:
    """Source + CI adapter over the fixed-version Gitea client.

    Constructed (at process/CLI assembly time) with one Gitea Base URL,
    its exact Origin, request bounds and the allowed target set; runtime
    methods accept only a bound ``target_key`` — never URLs, headers or
    credentials.
    """

    def __init__(
        self,
        descriptor: AdapterDescriptor,
        transport: Any,
        base_url: str,
        page_size: int,
        max_pages: int,
        max_attempts: int,
        retry_base_seconds: int,
        retry_max_seconds: int,
        targets: Mapping[str, GiteaTargetSpec],
        legacy_ci_404_compat: bool = True,
    ):
        if not isinstance(descriptor, AdapterDescriptor):
            raise AdapterContractError(
                "BuiltinGiteaAdapter requires an AdapterDescriptor"
            )
        if descriptor.implementation != GITEA_IMPLEMENTATION:
            raise AdapterContractError(
                "BuiltinGiteaAdapter must be bound to "
                f"'{GITEA_IMPLEMENTATION}', got '{descriptor.implementation}'"
            )
        required_kinds = {AdapterKind.SOURCE, AdapterKind.CI}
        if not required_kinds.issubset(descriptor.kinds):
            raise AdapterContractError(
                "BuiltinGiteaAdapter descriptor must declare both SOURCE and "
                "CI kinds"
            )
        base_origin = exact_origin(base_url)
        if descriptor.origin is None or descriptor.origin != base_origin:
            raise AdapterContractError(
                "BuiltinGiteaAdapter descriptor origin must equal the "
                "configured Gitea base URL origin"
            )

        self.descriptor = descriptor
        self._transport = transport
        self._base_url = base_url
        self._page_size = page_size
        self._max_pages = max_pages
        self._max_attempts = max_attempts
        self._retry_base_seconds = retry_base_seconds
        self._retry_max_seconds = retry_max_seconds
        self._targets = dict(targets)
        self._legacy_ci_404_compat = legacy_ci_404_compat

    def _client_for(self, target_key: str) -> GiteaClient:
        try:
            spec = self._targets[target_key]
        except KeyError:
            raise AdapterContractError(
                f"target_key '{target_key}' is not bound to this adapter"
            ) from None
        return GiteaClient(
            transport=self._transport,
            base_url=self._base_url,
            owner=spec.owner,
            repository=spec.repository,
            page_size=self._page_size,
            max_pages=self._max_pages,
            max_attempts=self._max_attempts,
            retry_base_seconds=self._retry_base_seconds,
            retry_max_seconds=self._retry_max_seconds,
            legacy_capability_404=self._legacy_ci_404_compat,
        )

    def _spec_for(self, target_key: str) -> GiteaTargetSpec:
        try:
            return self._targets[target_key]
        except KeyError:
            raise AdapterContractError(
                f"target_key '{target_key}' is not bound to this adapter"
            ) from None

    # -- SourceRepositoryAdapter -------------------------------------------

    def collect_repository(self, target_key: str) -> AdapterResult[SourceCollection]:
        spec = self._spec_for(target_key)
        client = self._client_for(target_key)
        try:
            repo_json = client.get_repository()
            commits_json = client.get_commits()
        except TransportError as exc:
            return _transport_failure(exc)
        # Audit P1-2: the response must still describe the bound
        # owner/repository — an authorized target may never be remapped to
        # a different repository by a wrong or hostile response.
        bound_full_name = f"{spec.owner}/{spec.repository}"
        responded_full_name = repo_json.get("full_name") \
            if isinstance(repo_json, dict) else None
        if responded_full_name != bound_full_name:
            return AdapterResult.permanent_failure(
                "target_binding_mismatch",
                "Gitea repository response does not match the bound "
                "target",
            )
        try:
            collection = build_source_collection(
                target_key=target_key,
                adapter_id=self.descriptor.adapter_id,
                application=spec.application,
                repo_json=repo_json,
                commits_json=commits_json,
                base_url=self._base_url,
                origin=self.descriptor.origin,
            )
        except AdapterContractError:
            # Contract violations are programming errors — never swallow.
            raise
        except (ValueError, TypeError, KeyError):
            # Structurally invalid repository object — the legacy path
            # failed the whole batch; keep that outcome as a value.
            return AdapterResult.permanent_failure(
                "provider_response_invalid",
                "Gitea repository response could not be parsed",
            )
        return AdapterResult.success(collection)

    # -- CIAdapter -----------------------------------------------------------

    def collect_runs(self, target_key: str) -> AdapterResult[CICollection]:
        self._spec_for(target_key)
        client = self._client_for(target_key)
        try:
            runs_json = client.get_workflow_runs()
        except TransportError as exc:
            return _transport_failure(exc)
        if client.workflow_runs_capability_missing:
            return AdapterResult.capability_missing(
                Capability.CI_RUN_LIST,
                "endpoint_not_available",
                WORKFLOW_CAPABILITY_MISSING_MESSAGE,
            )
        return AdapterResult.success(build_ci_collection(
            target_key=target_key,
            adapter_id=self.descriptor.adapter_id,
            workflow_runs_json=runs_json,
        ))
