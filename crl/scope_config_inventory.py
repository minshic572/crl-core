"""Neutral inventory orchestration — P2-I M2 (R2 §5, §6.2).

Runs the Harbor inventory walk for the chosen adapter, merges rows into
the session (refresh preserves administrator selections via candidate
merge), and records display-only project errors and notices.  Refetch is
the same walk again — options are replaced, selections survive the merge.

:class:`CountingTransport` wraps :class:`BoundedHTTPTransport` to enforce
the per-action request cap precisely; exhaustion fails the walk closed
(partial, never authoritative).  Credential values arrive as an action-local
scoped projection and stay in locals — never in pages, logs, exceptions, or
session state.

The walk budget is the fixed named code constant
:data:`WALK_SOFT_BUDGET_SECONDS` (soft target, no config key): at an existing
pre-action checkpoint the walk stops starting new logical GETs and returns a
non-authoritative partial.  It is not a completion-time bound.
"""

from __future__ import annotations

import time
from typing import Any, Callable

from .adapters.capabilities import AdapterContractError
from .adapters.repository_inventory import (
    AUTHORITY_AUTHORITATIVE,
    OCI_REPOSITORY_INVENTORY_IMPLEMENTATION,
    InventoryBudget,
    implementation_supports_repository_inventory,
)
from .collectors.harbor_inventory import (
    INVENTORY_PARTIAL,
    HarborInventoryReader,
    map_transport_error,
)
from .collectors.oci_catalog_inventory import (
    OciCatalogInventoryReader,
    StaticRegistryReadSeam,
)
from .config_v2 import AdapterV2
from .config_v2_assembly import OperatorScopedAuth
from .http_transport import BoundedHTTPTransport, TransportError
from .scope_config_session import SELECTION_ENTRIES_MAX, OperatorSession

# Frozen codes reused here (canonical definitions live beside use).
INVENTORY_CAPABILITY_MISSING = "inventory_capability_missing"

# Per-action network budget (task numeric_bounds).
HTTP_REQUESTS_PER_RUN_MAX = 1000

# Walk soft budget B (design §5.1; fixed named code constant, no config key).
# The inventory walk stops starting NEW logical GETs (including their
# pagination) once an existing pre-action checkpoint observes this soft
# target, and returns a non-authoritative partial.  B is a soft target, not
# a completion-time bound: an action already admitted before B keeps its own
# pagination and completion time stays unbounded (accepted residual).
WALK_SOFT_BUDGET_SECONDS = 300


class CountingTransport(BoundedHTTPTransport):
    """BoundedHTTPTransport with an exact per-action request cap."""

    def __init__(self, *args: Any, max_requests: int = HTTP_REQUESTS_PER_RUN_MAX,
                 **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        if isinstance(max_requests, bool) \
                or not isinstance(max_requests, int) \
                or max_requests < 1:
            raise AdapterContractError(
                "counting transport max_requests must be an int >= 1")
        self._max_requests = max_requests
        self._used_requests = 0

    @property
    def used_requests(self) -> int:
        return self._used_requests

    def authorize_bearer(self, token: str) -> None:
        """Set a static Bearer Authorization header (operator use)."""
        if not token:
            raise TransportError("bad_config", "bearer token is empty")
        self._auth_header = f"Bearer {token}"

    def _count(self) -> None:
        if self._used_requests >= self._max_requests:
            raise TransportError(
                "request_budget_exceeded",
                "operator per-action request budget exceeded")
        self._used_requests += 1

    def get_json(self, url: str, **kwargs: Any) -> Any:
        # No count here: the base implementation routes through
        # self.get_json_and_whitelisted_headers, which counts exactly once.
        return super().get_json(url, **kwargs)

    def get_json_and_whitelisted_headers(
        self, url: str, **kwargs: Any,
    ) -> tuple[Any, dict[str, str]]:
        self._count()
        return super().get_json_and_whitelisted_headers(url, **kwargs)


def build_operator_transport(
    *,
    adapter: AdapterV2,
    auth: OperatorScopedAuth,
    timeout_seconds: int,
    max_response_bytes: int,
    max_requests: int = HTTP_REQUESTS_PER_RUN_MAX,
    apply_auth: bool = True,
) -> CountingTransport:
    """Build the operator's read-only transport for one adapter binding.

    ``apply_auth=False`` defers credential injection to the registry read
    seam (the OCI catalog walk's single auth injector).
    """
    transport = CountingTransport(
        timeout_seconds=timeout_seconds,
        max_response_bytes=max_response_bytes,
        user_agent="CRL-ScopeConfig-Operator/1.0",
        max_requests=max_requests,
    )
    if auth.adapter_id != adapter.id:
        raise AdapterContractError("operator scoped auth adapter mismatch")
    if not apply_auth:
        return transport
    try:
        if auth.username is not None and auth.password is not None:
            transport.authorize_harbor(auth.username, auth.password)
        elif auth.bearer_token is not None:
            transport.authorize_bearer(auth.bearer_token)
    finally:
        pass
    return transport


def build_oci_read_seam(
    *,
    adapter: AdapterV2,
    auth: OperatorScopedAuth,
    transport: CountingTransport,
    time_fn: Callable[[], float] | None = None,
) -> StaticRegistryReadSeam:
    """The single server-side construction point of the registry read seam.

    Stage 2 (realm-aware) replaces only this factory's returned seam; the
    catalog/tags paging, partial semantics, implementation dispatch and
    session merge stay unchanged.
    """
    return StaticRegistryReadSeam(
        origin=adapter.registry_origin or "",
        adapter=adapter,
        auth=auth,
        transport=transport,
        time_fn=time_fn,
    )


def _oci_capacity_guard(implementation: str) -> bool:
    """Whether the OCI-only capacity semantics apply (H1 provider guard)."""
    return implementation == OCI_REPOSITORY_INVENTORY_IMPLEMENTATION


def _oci_accept_capacity(session: OperatorSession) -> int:
    """Remaining new-identity capacity for the OCI-branch preflight."""
    return SELECTION_ENTRIES_MAX - len(session.candidates)


def run_inventory(
    *,
    adapter: AdapterV2,
    auth: OperatorScopedAuth,
    session: OperatorSession,
    timeout_seconds: int,
    max_response_bytes: int,
    page_size: int,
    max_pages: int,
    max_requests: int = HTTP_REQUESTS_PER_RUN_MAX,
    time_fn: Callable[[], float] | None = None,
) -> list[str]:
    """Enumerate the selected adapter's inventory into the session.

    Dispatches by ``adapter.implementation``: ``builtin.harbor.v1`` keeps its
    existing behavior unchanged; ``builtin.oci-distribution.v1`` walks the
    optional catalog endpoint through the single read seam.  Raises
    :class:`AdapterContractError` for programming errors (unsupported
    implementation, bad credential shape).  Provider pessimism surfaces as
    notice lines plus session display state — never as exceptions and never
    with provider text.
    """
    clock = time_fn or time.monotonic
    if not implementation_supports_repository_inventory(
            adapter.implementation):
        raise AdapterContractError(INVENTORY_CAPABILITY_MISSING)
    origin = adapter.registry_origin or ""
    transport = build_operator_transport(
        adapter=adapter, auth=auth,
        timeout_seconds=timeout_seconds,
        max_response_bytes=max_response_bytes,
        max_requests=max_requests,
        apply_auth=(
            adapter.implementation != OCI_REPOSITORY_INVENTORY_IMPLEMENTATION),
    )
    deadline = clock() + WALK_SOFT_BUDGET_SECONDS
    budget = InventoryBudget(
        max_requests=max_requests, deadline_monotonic=deadline)
    if adapter.implementation == OCI_REPOSITORY_INVENTORY_IMPLEMENTATION:
        seam = build_oci_read_seam(
            adapter=adapter, auth=auth, transport=transport, time_fn=clock)
        reader: Any = OciCatalogInventoryReader(
            seam=seam, page_size=page_size, max_pages=max_pages,
            time_fn=clock)
    else:
        reader = HarborInventoryReader(
            transport=transport,
            base_url=origin,
            origin=origin,
            page_size=page_size,
            max_pages=max_pages,
            time_fn=clock,
        )
    try:
        result, options, project_errors, stats = reader.read(budget)
    except TransportError as exc:
        code = map_transport_error(exc)
        session.set_inventory_display(
            {}, [f"inventory failed: {code} "
                 f"(projects={0} repositories={0})"])
        return [f"inventory failed: {code}"]
    if _oci_capacity_guard(adapter.implementation):
        return _merge_oci_inventory(session, result, options, stats)
    return _merge_harbor_inventory(
        session, result, options, project_errors, stats)


def _merge_harbor_inventory(
    session: OperatorSession,
    result: Any,
    options: dict[tuple[str, str], tuple[tuple[str, ...], bool]],
    project_errors: dict[str, str],
    stats: dict[str, int],
) -> list[str]:
    """Existing Harbor merge (unchanged): candidates, grouped options, notices."""
    # Persist the exact observed candidate before rendering any checkbox.
    # Selection actions later modify only explicit selector fields.
    for candidate in result.candidates:
        session.upsert_candidate(candidate)
    # Enumerated rows populate tag OPTIONS as a sibling projection.
    # Boxes default unchecked; the administrator opts in explicitly.
    # Refresh replaces options; existing selections survive untouched
    # (candidates are keyed separately and never rewritten here).
    for candidate in result.candidates:
        project = ""
        for name, value in candidate.display:
            if name == "project":
                project = value
                break
        tags, complete = options.get(candidate.identity, ((), False))
        session.set_tag_options(
            candidate.identity, tags, complete, project=project)
    notices: list[str] = []
    if result.authority == AUTHORITY_AUTHORITATIVE:
        notices.append(
            f"inventory authoritative: "
            f"{stats['projects']} projects, "
            f"{stats['repositories']} repositories")
    else:
        notices.append(
            f"inventory partial ({result.error or INVENTORY_PARTIAL}): "
            f"{stats['projects']} projects, "
            f"{stats['repositories']} repositories, "
            f"{stats['skipped']} skipped")
    for project in sorted(project_errors):
        notices.append(f"project {project}: {project_errors[project]}")
    session.set_inventory_display(project_errors, notices)
    return notices


def _merge_oci_inventory(
    session: OperatorSession,
    result: Any,
    options: dict[tuple[str, str], tuple[tuple[str, ...], bool]],
    stats: dict[str, int],
) -> list[str]:
    """OCI-only merge: no-partial-write capacity preflight, flat partial notice."""
    existing = set(session.candidates)
    remaining = _oci_accept_capacity(session)
    accepted: list[Any] = []
    overflow = False
    for candidate in result.candidates:
        if candidate.identity in existing:
            accepted.append(candidate)
        elif remaining > 0:
            accepted.append(candidate)
            remaining -= 1
        else:
            overflow = True
    for candidate in accepted:
        session.upsert_candidate(candidate)
    for candidate in accepted:
        tags, complete = options.get(candidate.identity, ((), False))
        session.set_tag_options(candidate.identity, tags, complete)
    code = INVENTORY_PARTIAL if overflow else (
        result.error or INVENTORY_PARTIAL)
    notices = [
        f"inventory partial ({code}): "
        f"repositories={stats['repositories']}, "
        f"skipped={stats['skipped']}"
    ]
    session.set_inventory_display({}, notices)
    return notices
