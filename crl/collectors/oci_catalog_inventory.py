"""Generic OCI catalog enumeration — v0.1-crl-core-oci-catalog-enumeration.

Read-only walk of the Distribution-compatible optional catalog endpoint
(``GET /v2/_catalog``) plus one bounded ``GET /v2/<name>/tags/list`` per
validated repository.  Every physical read goes through a single injected
bounded read seam (:class:`RegistryReadSeam`); the walk never builds a
``urllib`` request, opens a socket, or reads adapter credentials directly, and
it never delegates to :class:`~crl.collectors.oci_named_resolve.OciNamedResolver`
(whose manual resolve/manifest paths stay untouched).

Frozen semantics:

- generic catalog inventory is always ``partial`` (``_catalog`` is an
  optional endpoint; a missing entry never proves a repository absent);
- ``Link``-aware bounded paging prefers a validated same-origin ``rel=next``
  and, with no ``Link``, continues a legacy ``last`` cursor only while the
  page is exactly full (``len == n``); ``len < n`` ends the walk;
- illegal/cross-origin/non-progressing ``Link`` or a bounded limit stops the
  walk with a stable partial code and keeps already-validated rows.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass
from typing import Any, Callable, Protocol
from urllib.parse import quote, urljoin, urlsplit

from ..adapters.capabilities import AdapterContractError
from ..adapters.repository_inventory import (
    AUTHORITY_PARTIAL,
    InventoryBudget,
    InventoryResult,
)
from ..config_v2 import AdapterV2
from ..config_v2_assembly import OperatorScopedAuth
from ..http_transport import TransportError
from ..scope_config_session import (
    COMPLETENESS_PARTIAL,
    SOURCE_OCI_CATALOG,
    RepositoryCandidate,
    utc_observed_at,
)

CATALOG_ENDPOINT = "catalog"
TAGS_ENDPOINT = "tags"

# Frozen stable codes (canonical strings live beside their primary use).
INVENTORY_PARTIAL = "inventory_partial"
INVENTORY_UNAUTHORIZED = "inventory_unauthorized"
INVENTORY_NON_AUTHORITATIVE_EMPTY = "inventory_non_authoritative_empty"
CATALOG_ENDPOINT_UNAVAILABLE = "catalog_endpoint_unavailable"

# Frozen cumulative/traversal bounds (task numeric_bounds).
REPOSITORIES_TOTAL_MAX = 5000
TAGS_PER_REPOSITORY_MAX = 200
REPOSITORY_PATH_MAX = 512
REPOSITORY_SEGMENTS_MAX = 8
TAG_NAME_MAX = 64
CATALOG_PATH = "/v2/_catalog"

_SEGMENT_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,255}$")


@dataclass(slots=True, frozen=True)
class RegistryTarget:
    """One bounded registry read target (server-relative or validated next)."""

    endpoint: str
    repository: str
    page_size: int
    last: str = ""
    url: str | None = None


@dataclass(slots=True, frozen=True)
class RegistryReadOutcome:
    """One bounded seam read: response status/body/headers or a stable code."""

    ok: bool
    status: int | None = None
    data: Any = None
    headers: tuple[tuple[str, str], ...] = ()
    error: str | None = None

    def header(self, name: str) -> str:
        wanted = name.lower()
        for key, value in self.headers:
            if key.lower() == wanted:
                return value
        return ""


class RegistryReadBudgetExceeded(Exception):
    """Internal per-action budget exhaustion (mapped to partial, never raised)."""


class RegistryReadSeam(Protocol):
    """The walk's single bounded, read-only registry network exit."""

    @property
    def origin(self) -> str:
        ...

    def catalog_target(
        self, *, page_size: int, last: str = "",
    ) -> RegistryTarget:
        ...

    def tags_target(
        self, *, repository: str, page_size: int, last: str = "",
    ) -> RegistryTarget:
        ...

    def next_target(
        self, *, link_header: str, endpoint: str, repository: str,
    ) -> RegistryTarget | None:
        ...

    def read(
        self, target: RegistryTarget, budget: InventoryBudget,
    ) -> RegistryReadOutcome:
        ...


class StaticRegistryReadSeam:
    """Stage-1 static read seam (server-fixed origin + adapter credential).

    Authorization is injected here from the server-fixed adapter credential;
    credential values are never returned to the caller.  Reads are GET-only
    JSON through the injected bounded transport (no redirect, timeout and
    response-size caps from the server-fixed limits).  The seam also performs
    the ``Link`` next-target same-origin / same-endpoint / no-userinfo /
    no-fragment validation.
    """

    def __init__(
        self,
        *,
        origin: str,
        adapter: AdapterV2,
        auth: OperatorScopedAuth,
        transport: Any,
        time_fn: Callable[[], float] | None = None,
    ) -> None:
        if not isinstance(origin, str) or not origin:
            raise AdapterContractError(
                "registry read seam requires a server-fixed origin")
        self._origin = origin.rstrip("/")
        self._transport = transport
        self._clock = time_fn or time.monotonic
        self._apply_auth(adapter, auth)

    @property
    def origin(self) -> str:
        return self._origin

    def _apply_auth(
        self, adapter: AdapterV2, auth: OperatorScopedAuth,
    ) -> None:
        if auth.adapter_id != adapter.id:
            raise AdapterContractError(
                "operator scoped auth adapter mismatch")
        credential = adapter.registry_credential
        if credential is None or credential.type == "none":
            return
        if credential.type == "basic_env":
            if not auth.username or not auth.password:
                raise AdapterContractError(
                    "operator registry basic credential is missing")
            self._transport.authorize_harbor(auth.username, auth.password)
            return
        if credential.type == "bearer_env":
            if not auth.bearer_token:
                raise AdapterContractError(
                    "operator registry bearer credential is missing")
            self._transport.authorize_bearer(auth.bearer_token)
            return
        raise AdapterContractError("operator registry credential type invalid")

    def catalog_target(
        self, *, page_size: int, last: str = "",
    ) -> RegistryTarget:
        return RegistryTarget(
            endpoint=CATALOG_ENDPOINT, repository="", page_size=page_size,
            last=last)

    def tags_target(
        self, *, repository: str, page_size: int, last: str = "",
    ) -> RegistryTarget:
        _require_repository(repository)
        return RegistryTarget(
            endpoint=TAGS_ENDPOINT, repository=repository,
            page_size=page_size, last=last)

    def next_target(
        self, *, link_header: str, endpoint: str, repository: str,
    ) -> RegistryTarget | None:
        """Return a validated same-origin next target, or None.

        Total function over untrusted ``Link`` response headers: any
        malformed or illegal value (unparseable URL, invalid/out-of-range
        port, unclosed IPv6 literal, userinfo, fragment, cross-origin, or a
        different endpoint path) maps to ``None`` — equivalent to "illegal
        Link" — and is never raised to the caller.
        """
        try:
            raw = _parse_link_next(link_header)
            if raw is None:
                return None
            resolved = urljoin(self._origin + "/", raw)
            parsed = urlsplit(resolved)
            base = urlsplit(self._origin)
            if parsed.scheme.lower() != base.scheme.lower():
                return None
            if (parsed.hostname or "").lower() != (base.hostname or "").lower():
                return None
            if parsed.port != base.port:
                return None
            if parsed.username or parsed.password or parsed.fragment:
                return None
            if parsed.path != _endpoint_path(endpoint, repository):
                return None
            return RegistryTarget(
                endpoint=endpoint, repository=repository, page_size=0,
                url=resolved)
        except ValueError:
            return None

    def read(
        self, target: RegistryTarget, budget: InventoryBudget,
    ) -> RegistryReadOutcome:
        url = self._url(target)
        self._consume(budget)
        try:
            data, headers = self._transport.get_json_and_whitelisted_headers(
                url, max_attempts=1)
        except TransportError as exc:
            return RegistryReadOutcome(
                ok=False, status=exc.status, error=exc.code)
        return RegistryReadOutcome(
            ok=True, status=200, data=data,
            headers=tuple(sorted(headers.items())), error=None)

    def _consume(self, budget: InventoryBudget) -> None:
        try:
            budget.consume(self._clock())
        except AdapterContractError:
            raise RegistryReadBudgetExceeded() from None

    def _url(self, target: RegistryTarget) -> str:
        if target.url is not None:
            return target.url
        path = _endpoint_path(target.endpoint, target.repository)
        query = f"n={target.page_size}"
        if target.last:
            query += "&last=" + quote(target.last, safe="")
        return f"{self._origin}{path}?{query}"


class OciCatalogInventoryReader:
    """Read-only catalog walk for one ``builtin.oci-distribution.v1`` adapter."""

    def __init__(
        self,
        *,
        seam: RegistryReadSeam,
        page_size: int = 50,
        max_pages: int = 100,
        time_fn: Callable[[], float] | None = None,
    ) -> None:
        if isinstance(page_size, bool) or not isinstance(page_size, int) \
                or page_size < 1:
            raise AdapterContractError("catalog page_size must be an int >= 1")
        if isinstance(max_pages, bool) or not isinstance(max_pages, int) \
                or max_pages < 1:
            raise AdapterContractError("catalog max_pages must be an int >= 1")
        self._seam = seam
        self._page_size = page_size
        self._max_pages = max_pages
        self._clock = time_fn or time.monotonic

    def read(
        self, budget: InventoryBudget,
    ) -> tuple[InventoryResult, dict[tuple[str, str], tuple[tuple[str, ...], bool]],
               dict[str, str], dict[str, int]]:
        observed = utc_observed_at()
        stats: dict[str, int] = {
            "projects": 0, "repositories": 0, "skipped": 0, "requests": 0,
        }
        options: dict[tuple[str, str], tuple[tuple[str, ...], bool]] = {}
        candidates: list[RepositoryCandidate] = []
        names, catalog_error = self._walk_catalog(budget, stats)
        if not names:
            error = catalog_error or INVENTORY_NON_AUTHORITATIVE_EMPTY
            return (
                InventoryResult(candidates=(), authority=AUTHORITY_PARTIAL,
                                error=error),
                {}, {}, stats)
        stats["repositories"] = len(names)
        first_error = catalog_error
        for name in names:
            tags, tags_complete, tags_error = self._walk_tags(
                name, budget, stats)
            if tags_error is not None and first_error is None:
                first_error = tags_error
            options[(self._seam.origin, name)] = (tags, tags_complete)
            candidates.append(RepositoryCandidate(
                registry_origin=self._seam.origin,
                repository=name,
                source=SOURCE_OCI_CATALOG,
                observed_at=observed,
                completeness=COMPLETENESS_PARTIAL,
                display=(),
                error=tags_error,
            ))
        return (
            InventoryResult(
                candidates=tuple(candidates), authority=AUTHORITY_PARTIAL,
                error=first_error),
            options, {}, stats)

    def _walk_catalog(
        self, budget: InventoryBudget, stats: dict[str, int],
    ) -> tuple[list[str], str | None]:
        names: list[str] = []
        seen_names: set[str] = set()
        seen_urls: set[str] = set()
        cursor = ""
        target = self._seam.catalog_target(
            page_size=self._page_size, last="")
        first_error: str | None = None
        first_page = True
        pages = 0
        while True:
            if pages >= self._max_pages:
                return names, first_error or INVENTORY_PARTIAL
            try:
                outcome = self._seam.read(target, budget)
            except RegistryReadBudgetExceeded:
                return names, first_error or INVENTORY_PARTIAL
            stats["requests"] += 1
            if not outcome.ok:
                code = _map_endpoint_error(outcome, endpoint=CATALOG_ENDPOINT)
                if first_page:
                    return [], code
                return names, first_error or code
            entries = _catalog_entries(outcome)
            if entries is None:
                if first_page:
                    return [], INVENTORY_PARTIAL
                return names, first_error or INVENTORY_PARTIAL
            pages += 1
            if first_page:
                first_page = False
            last_valid = ""
            any_valid = False
            cap_reached = False
            for entry in entries:
                if not isinstance(entry, str):
                    stats["skipped"] += 1
                    first_error = first_error or INVENTORY_PARTIAL
                    continue
                valid = _valid_repository(entry)
                if valid is None:
                    stats["skipped"] += 1
                    first_error = first_error or INVENTORY_PARTIAL
                    continue
                last_valid = valid
                any_valid = True
                if valid in seen_names:
                    continue
                if len(names) >= REPOSITORIES_TOTAL_MAX:
                    cap_reached = True
                    break
                seen_names.add(valid)
                names.append(valid)
            if cap_reached:
                return names, first_error or INVENTORY_PARTIAL
            next_target = self._seam.next_target(
                link_header=outcome.header("Link"),
                endpoint=CATALOG_ENDPOINT, repository="")
            if outcome.header("Link") and next_target is None:
                return names, first_error or INVENTORY_PARTIAL
            if next_target is not None:
                if next_target.url in seen_urls:
                    return names, first_error or INVENTORY_PARTIAL
                seen_urls.add(next_target.url or "")
                target = next_target
                continue
            if not self._page_is_full(len(entries)):
                return names, first_error
            if not any_valid or not last_valid or last_valid == cursor:
                return names, first_error or INVENTORY_PARTIAL
            cursor = last_valid
            target = self._seam.catalog_target(
                page_size=self._page_size, last=cursor)

    def _page_is_full(self, length: int) -> bool:
        return length >= self._page_size

    def _walk_tags(
        self, repository: str, budget: InventoryBudget, stats: dict[str, int],
    ) -> tuple[tuple[str, ...], bool, str | None]:
        tags: set[str] = set()
        seen_urls: set[str] = set()
        cursor = ""
        complete = True
        target = self._seam.tags_target(
            repository=repository, page_size=self._page_size, last="")
        pages = 0
        while True:
            if pages >= self._max_pages:
                return tuple(sorted(tags)), False, INVENTORY_PARTIAL
            try:
                outcome = self._seam.read(target, budget)
            except RegistryReadBudgetExceeded:
                return tuple(sorted(tags)), False, INVENTORY_PARTIAL
            stats["requests"] += 1
            if not outcome.ok:
                return (
                    tuple(sorted(tags)), False,
                    _map_endpoint_error(outcome, endpoint=TAGS_ENDPOINT))
            entries = _tags_entries(outcome)
            if entries is None:
                return tuple(sorted(tags)), False, INVENTORY_PARTIAL
            pages += 1
            last_valid = ""
            any_valid = False
            for entry in entries:
                if not _valid_tag(entry):
                    complete = False
                    continue
                last_valid = entry
                any_valid = True
                tags.add(entry)
            if len(tags) > TAGS_PER_REPOSITORY_MAX:
                return (
                    tuple(sorted(tags)[:TAGS_PER_REPOSITORY_MAX]), False,
                    INVENTORY_PARTIAL)
            next_target = self._seam.next_target(
                link_header=outcome.header("Link"),
                endpoint=TAGS_ENDPOINT, repository=repository)
            if outcome.header("Link") and next_target is None:
                return tuple(sorted(tags)), False, INVENTORY_PARTIAL
            if next_target is not None:
                if next_target.url in seen_urls:
                    return tuple(sorted(tags)), False, INVENTORY_PARTIAL
                seen_urls.add(next_target.url or "")
                target = next_target
                continue
            if not self._page_is_full(len(entries)):
                if not complete:
                    return tuple(sorted(tags)), False, INVENTORY_PARTIAL
                return tuple(sorted(tags)), True, None
            if not any_valid or not last_valid or last_valid == cursor:
                return tuple(sorted(tags)), False, INVENTORY_PARTIAL
            cursor = last_valid
            target = self._seam.tags_target(
                repository=repository, page_size=self._page_size, last=cursor)


def _catalog_entries(outcome: RegistryReadOutcome) -> list[Any] | None:
    data = outcome.data
    if not isinstance(data, dict):
        return None
    entries = data.get("repositories")
    if not isinstance(entries, list):
        return None
    return entries


def _tags_entries(outcome: RegistryReadOutcome) -> list[Any] | None:
    data = outcome.data
    if not isinstance(data, dict):
        return None
    entries = data.get("tags")
    if not isinstance(entries, list):
        return None
    return entries


def _map_endpoint_error(
    outcome: RegistryReadOutcome, *, endpoint: str,
) -> str:
    status = outcome.status
    if status in (401, 403):
        return INVENTORY_UNAUTHORIZED
    if endpoint == CATALOG_ENDPOINT and status in (404, 405, 501):
        return CATALOG_ENDPOINT_UNAVAILABLE
    return INVENTORY_PARTIAL


def _valid_repository(name: Any) -> str | None:
    if not isinstance(name, str) or not name \
            or len(name) > REPOSITORY_PATH_MAX:
        return None
    segments = name.split("/")
    if not 1 <= len(segments) <= REPOSITORY_SEGMENTS_MAX:
        return None
    for segment in segments:
        if not _SEGMENT_RE.match(segment):
            return None
        if any(part in ("", ".", "..") for part in segment.split(".")):
            return None
    return name


def _valid_tag(tag: Any) -> bool:
    if not isinstance(tag, str) or not tag or len(tag) > TAG_NAME_MAX:
        return False
    return not any(ord(ch) < 0x20 for ch in tag)


def _require_repository(repository: str) -> None:
    if _valid_repository(repository) is None:
        raise AdapterContractError("repository must be a bounded path")


def _endpoint_path(endpoint: str, repository: str) -> str:
    if endpoint == CATALOG_ENDPOINT:
        return CATALOG_PATH
    if endpoint == TAGS_ENDPOINT:
        return f"/v2/{repository}/tags/list"
    raise AdapterContractError("registry read endpoint is unsupported")


def _parse_link_next(value: str) -> str | None:
    if not isinstance(value, str) or not value:
        return None
    for part in value.split(","):
        match = re.match(r"\s*<([^>]*)>\s*(.*)$", part)
        if match is None:
            continue
        for parameter in match.group(2).split(";"):
            key, _, raw = parameter.partition("=")
            if key.strip().lower() != "rel":
                continue
            if raw.strip().strip('"').lower() == "next":
                return match.group(1)
    return None
