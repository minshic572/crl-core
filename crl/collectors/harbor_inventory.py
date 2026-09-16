"""Harbor read-only inventory reader — P2-I M2 (R2 §5.3).

Enumerates Harbor projects, per-project repositories, and per-repository
tags through the fixed ``/api/v2.0`` templates, reusing
:class:`crl.collectors.harbor_client.HarborInventoryClient` (projects and
repositories with completeness proofs) and
:class:`crl.collectors.harbor_client.HarborClient` (per-repository
artifacts with tags).  Project names/IDs enter the display extension
only — never candidate identity, validator, or assembly input.  Native
vulnerability/Accessory fields are never read: only ``name``, ``tags``,
and ``digest`` keys are extracted, and unknown keys are ignored.

Transport failures map to the frozen inventory codes with bounded counts
only; original messages never reach candidates, options, notices, logs,
or exceptions surfaced to callers.
"""

from __future__ import annotations

import time
from typing import Any, Callable

from ..http_transport import BoundedHTTPTransport, TransportError
from .harbor_client import HarborClient, HarborInventoryClient
from ..adapters.capabilities import AdapterContractError
from ..adapters.repository_inventory import (
    AUTHORITY_AUTHORITATIVE,
    AUTHORITY_PARTIAL,
    InventoryBudget,
    InventoryResult,
)
from ..scope_config_session import (
    COMPLETENESS_AUTHORITATIVE,
    COMPLETENESS_PARTIAL,
    RepositoryCandidate,
    utc_observed_at,
)

# Frozen inventory codes (task error_codes.mapping, R2 §5.3/§8 matrix).
INVENTORY_PARTIAL = "inventory_partial"
INVENTORY_UNAUTHORIZED = "inventory_unauthorized"
INVENTORY_RATE_LIMITED = "inventory_rate_limited"
INVENTORY_TIMEOUT = "inventory_timeout"
INVENTORY_NON_AUTHORITATIVE_EMPTY = "inventory_non_authoritative_empty"

# Frozen traversal caps (task numeric_bounds).
PROJECT_TRAVERSAL_MAX = 200
REPOSITORIES_TOTAL_MAX = 5000
TAGS_PER_REPOSITORY_MAX = 200
TAG_PAGES_PER_REPOSITORY_MAX = 5

_TRANSPORT_TO_INVENTORY = {
    "http_401": INVENTORY_UNAUTHORIZED,
    "http_403": INVENTORY_UNAUTHORIZED,
    "http_429": INVENTORY_RATE_LIMITED,
    "network_timeout": INVENTORY_TIMEOUT,
}


def map_transport_error(exc: TransportError) -> str:
    """Map a transport failure to a frozen inventory code (counts only)."""
    return _TRANSPORT_TO_INVENTORY.get(exc.code, INVENTORY_PARTIAL)


def _project_name(entry: Any) -> str | None:
    if not isinstance(entry, dict):
        return None
    name = entry.get("name")
    if not isinstance(name, str) or not name or len(name) > 256:
        return None
    if any(ord(ch) < 0x20 for ch in name):
        return None
    return name


def _repository_full_name(entry: Any, project: str) -> str | None:
    if not isinstance(entry, dict):
        return None
    name = entry.get("name")
    if not isinstance(name, str) or not name or len(name) > 512:
        return None
    if any(ord(ch) < 0x20 for ch in name):
        return None
    if not name.startswith(project + "/") or len(name) <= len(project) + 1:
        return None
    return name


def _artifact_tags(entry: Any) -> tuple[list[str], str | None]:
    """Extract bounded tag names from one artifact entry.

    Returns ``(tags, digest_or_None)``.  Only ``tags[].name`` strings are
    read; scan overviews, references, additions, and every other key are
    ignored (Observation≠Evidence isolation).
    """
    if not isinstance(entry, dict):
        return [], None
    digest = entry.get("digest")
    if not isinstance(digest, str):
        digest = None
    tags: list[str] = []
    raw_tags = entry.get("tags")
    if not isinstance(raw_tags, list):
        return tags, digest
    for tag_entry in raw_tags:
        if not isinstance(tag_entry, dict):
            continue
        name = tag_entry.get("name")
        if not isinstance(name, str):
            continue
        name = name.strip()
        if name:
            tags.append(name)
    return tags, digest


class HarborInventoryReader:
    """Read-only Harbor inventory walk for one adapter binding."""

    def __init__(
        self,
        *,
        transport: BoundedHTTPTransport,
        base_url: str,
        origin: str,
        page_size: int = 50,
        max_pages: int = 100,
        max_attempts: int = 3,
        retry_base_seconds: int = 1,
        retry_max_seconds: int = 30,
        time_fn: Callable[[], float] | None = None,
    ) -> None:
        self._transport = transport
        self._base_url = base_url.rstrip("/")
        self._origin = origin
        self._page_size = page_size
        self._max_pages = max_pages
        self._max_attempts = max_attempts
        self._retry_base = retry_base_seconds
        self._retry_max = retry_max_seconds
        self._clock = time_fn or time.monotonic

    def _inventory_client(self) -> HarborInventoryClient:
        return HarborInventoryClient(
            transport=self._transport,
            base_url=self._base_url,
            origin=self._origin,
            page_size=self._page_size,
            max_pages=self._max_pages,
            max_attempts=self._max_attempts,
            retry_base_seconds=self._retry_base,
            retry_max_seconds=self._retry_max,
        )

    def _consume(self, budget: InventoryBudget) -> None:
        try:
            budget.consume(self._clock())
        except AdapterContractError as exc:
            raise AdapterBudgetExceeded() from None

    def read(
        self, budget: InventoryBudget,
    ) -> tuple[InventoryResult, dict[tuple[str, str], tuple[tuple[str, ...], bool]],
                 dict[str, str], dict[str, int]]:
        """Walk projects → repositories → tags (bounded, fail-closed).

        Returns ``(result, tag_options, project_errors, stats)`` where
        ``tag_options`` maps ``(origin, repository)`` to
        ``(tags, options_complete)``, ``project_errors`` maps failed
        project names to frozen codes for inline display, and ``stats``
        carries bounded counts only (projects, repositories, skipped,
        requests).  Partial outcomes never claim authority.
        """
        observed = utc_observed_at()
        stats: dict[str, int] = {
            "projects": 0, "repositories": 0, "skipped": 0,
            "requests": 0,
        }
        project_errors: dict[str, str] = {}
        options: dict[tuple[str, str], tuple[tuple[str, ...], bool]] = {}
        candidates: list[RepositoryCandidate] = []
        first_error: str | None = None
        complete = True

        def note(code: str) -> None:
            nonlocal first_error, complete
            complete = False
            if first_error is None:
                first_error = code

        try:
            self._consume(budget)
            stats["requests"] += 1
            projects, projects_authoritative = (
                self._inventory_client().collect_projects())
        except TransportError as exc:
            return (
                InventoryResult(
                    candidates=(), authority=AUTHORITY_PARTIAL,
                    error=map_transport_error(exc)),
                {}, {}, stats)
        except AdapterBudgetExceeded:
            return (
                InventoryResult(
                    candidates=(), authority=AUTHORITY_PARTIAL,
                    error=INVENTORY_PARTIAL),
                {}, {}, stats)
        if not projects:
            if projects_authoritative:
                return (
                    InventoryResult(
                        candidates=(), authority=AUTHORITY_AUTHORITATIVE,
                        error=None),
                    {}, {}, stats)
            return (
                InventoryResult(
                    candidates=(), authority=AUTHORITY_PARTIAL,
                    error=INVENTORY_NON_AUTHORITATIVE_EMPTY),
                {}, {}, stats)
        if not projects_authoritative:
            note(INVENTORY_PARTIAL)

        names: list[str] = []
        for entry in projects:
            name = _project_name(entry)
            if name is None:
                stats["skipped"] += 1
                note(INVENTORY_PARTIAL)
                continue
            names.append(name)
        stats["projects"] = len(names)
        if len(names) > PROJECT_TRAVERSAL_MAX:
            names = names[:PROJECT_TRAVERSAL_MAX]
            note(INVENTORY_PARTIAL)

        for project in names:
            try:
                self._consume(budget)
                stats["requests"] += 1
                repos, repos_authoritative = (
                    self._inventory_client().collect_repositories(project))
            except TransportError as exc:
                project_errors[project] = map_transport_error(exc)
                note(project_errors[project])
                continue
            except AdapterBudgetExceeded:
                project_errors[project] = INVENTORY_PARTIAL
                note(INVENTORY_PARTIAL)
                continue
            if not repos_authoritative:
                project_errors.setdefault(project, INVENTORY_PARTIAL)
                note(INVENTORY_PARTIAL)
            for entry in repos:
                if stats["repositories"] >= REPOSITORIES_TOTAL_MAX:
                    note(INVENTORY_PARTIAL)
                    break
                full = _repository_full_name(entry, project)
                if full is None:
                    stats["skipped"] += 1
                    note(INVENTORY_PARTIAL)
                    continue
                stats["repositories"] += 1
                relative = full[len(project) + 1:]
                tags, tags_complete, tags_error = self._repository_tags(
                    project, relative, budget, stats, note)
                key = (self._origin, full)
                options[key] = (tags, tags_complete)
                candidates.append(RepositoryCandidate(
                    registry_origin=self._origin,
                    repository=full,
                    source="harbor-inventory",
                    observed_at=observed,
                    completeness=(COMPLETENESS_AUTHORITATIVE
                                  if repos_authoritative and tags_complete
                                  else COMPLETENESS_PARTIAL),
                    display=(("project", project),),
                    error=(None if repos_authoritative and tags_complete
                           else (tags_error or project_errors.get(project)
                                 or INVENTORY_PARTIAL)),
                ))
        authority = (AUTHORITY_AUTHORITATIVE
                     if complete else AUTHORITY_PARTIAL)
        return (
            InventoryResult(
                candidates=tuple(candidates), authority=authority,
                error=None if complete else first_error),
            options, project_errors, stats)

    def _repository_tags(
        self, project: str, relative: str, budget: InventoryBudget,
        stats: dict[str, int],
        note: Callable[[str], None],
    ) -> tuple[tuple[str, ...], bool, str | None]:
        """Bounded tag listing for one repository (tags only, no scans)."""
        client = HarborClient(
            transport=self._transport,
            base_url=self._base_url,
            project=project,
            repository=relative,
            page_size=self._page_size,
            max_pages=min(self._max_pages, TAG_PAGES_PER_REPOSITORY_MAX),
            max_attempts=self._max_attempts,
            retry_base_seconds=self._retry_base,
            retry_max_seconds=self._retry_max,
        )
        try:
            self._consume(budget)
            stats["requests"] += 1
            artifacts = client.get_artifacts()
        except TransportError as exc:
            error = map_transport_error(exc)
            note(error)
            return (), False, error
        except AdapterBudgetExceeded:
            note(INVENTORY_PARTIAL)
            return (), False, INVENTORY_PARTIAL
        tags: list[str] = []
        for entry in artifacts:
            names, _digest = _artifact_tags(entry)
            tags.extend(names)
        unique = sorted(set(tags))
        if len(unique) > TAGS_PER_REPOSITORY_MAX:
            note(INVENTORY_PARTIAL)
            return tuple(unique[:TAGS_PER_REPOSITORY_MAX]), False, INVENTORY_PARTIAL
        return tuple(unique), True, None


class AdapterBudgetExceeded(Exception):
    """Internal budget-exhaustion signal (mapped to partial, never raised)."""
