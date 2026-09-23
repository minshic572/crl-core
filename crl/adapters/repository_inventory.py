"""Repository inventory provider contract — P2-I (R2 module redesign §5).

Optional provider capability ``repository_inventory`` for explicit-scope
configuration assistance.  This module is pure contract: it wires the
capability WITHOUT touching the frozen v2 implementation matrix
(:mod:`crl.adapters.v2_capability_matrix` stays read-only) and without
importing any transport, client, database, discovery, or API module.

Wiring rule (frozen): exactly two built-in implementations serve automatic
enumeration — ``builtin.harbor.v1`` (Harbor project/repository API) and
``builtin.oci-distribution.v1`` (Distribution-compatible optional
``/v2/_catalog`` catalog walk).  Every other implementation serves manual
paths only; an enumeration request against one fails closed with
``inventory_capability_missing`` and never probes a catalog endpoint.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol

from .capabilities import AdapterContractError

# Optional capability name for explicit-scope inventory assistance.  A plain
# string (not a Capability enum member): the frozen v2 matrix is untouched.
REPOSITORY_INVENTORY_CAPABILITY = "repository_inventory"

# The built-in implementations wired for automatic enumeration.
HARBOR_REPOSITORY_INVENTORY_IMPLEMENTATION = "builtin.harbor.v1"
OCI_REPOSITORY_INVENTORY_IMPLEMENTATION = "builtin.oci-distribution.v1"
REPOSITORY_INVENTORY_IMPLEMENTATIONS = frozenset({
    HARBOR_REPOSITORY_INVENTORY_IMPLEMENTATION,
    OCI_REPOSITORY_INVENTORY_IMPLEMENTATION,
})

# Completeness vocabulary for one enumeration result.
AUTHORITY_AUTHORITATIVE = "authoritative"
AUTHORITY_PARTIAL = "partial"


def implementation_supports_repository_inventory(implementation: Any) -> bool:
    """Whether *implementation* serves automatic repository enumeration.

    True only for the frozen set ``{builtin.harbor.v1,
    builtin.oci-distribution.v1}``.  Every other string — including other
    registered built-ins and unknown selectors — returns False so callers
    fail closed with ``inventory_capability_missing``.  Non-string input is a
    programming error and raises.
    """
    if not isinstance(implementation, str) or not implementation:
        raise AdapterContractError(
            "implementation selector must be a non-empty string")
    return implementation in REPOSITORY_INVENTORY_IMPLEMENTATIONS


@dataclass(slots=True, frozen=True)
class InventoryPaging:
    """One page cursor of an enumeration walk (1-based page numbers)."""

    page: int = 1
    page_size: int = 50
    has_more: bool = False

    def __post_init__(self) -> None:
        if isinstance(self.page, bool) or not isinstance(self.page, int) \
                or self.page < 1:
            raise AdapterContractError("inventory page must be an int >= 1")
        if isinstance(self.page_size, bool) \
                or not isinstance(self.page_size, int) \
                or not 1 <= self.page_size <= 100:
            raise AdapterContractError(
                "inventory page_size must be an int in 1..100")
        if not isinstance(self.has_more, bool):
            raise AdapterContractError("inventory has_more must be bool")


class InventoryBudget:
    """Mutable per-action network budget (request count plus deadline).

    ``consume()`` records one request and raises
    :class:`AdapterContractError` once the request cap is exceeded or the
    monotonic deadline has passed.  Readers map that failure to a
    fail-closed partial result — never to an authoritative claim.
    """

    def __init__(
        self, max_requests: int, deadline_monotonic: float,
    ) -> None:
        if isinstance(max_requests, bool) \
                or not isinstance(max_requests, int) \
                or max_requests < 1:
            raise AdapterContractError(
                "inventory budget max_requests must be an int >= 1")
        if not isinstance(deadline_monotonic, (int, float)):
            raise AdapterContractError(
                "inventory budget deadline must be numeric")
        self._max_requests = max_requests
        self._deadline = float(deadline_monotonic)
        self._used = 0

    @property
    def used_requests(self) -> int:
        return self._used

    def consume(self, now_monotonic: float) -> None:
        """Record one request or raise when the budget is exhausted."""
        if now_monotonic >= self._deadline:
            raise AdapterContractError("inventory budget deadline exceeded")
        if self._used >= self._max_requests:
            raise AdapterContractError("inventory request budget exceeded")
        self._used += 1


@dataclass(slots=True, frozen=True)
class InventoryResult:
    """One enumeration result: candidates plus a completeness judgement.

    ``candidates`` are :class:`RepositoryCandidate` rows (imported only for
    static typing).  ``authority`` is ``authoritative`` only when every
    approved page was read completely; otherwise ``partial`` with a stable
    ``error`` code.  A non-authoritative empty page set never yields an
    authoritative zero-repository claim.
    """

    candidates: tuple[Any, ...] = ()
    authority: str = AUTHORITY_PARTIAL
    paging: InventoryPaging | None = None
    error: str | None = None

    def __post_init__(self) -> None:
        if self.authority not in (
                AUTHORITY_AUTHORITATIVE, AUTHORITY_PARTIAL):
            raise AdapterContractError(
                "inventory authority must be authoritative or partial")
        if self.error is not None and not isinstance(self.error, str):
            raise AdapterContractError("inventory error must be a string")


class RepositoryInventoryProvider(Protocol):
    """Optional provider interface for repository enumeration (R2 §5.1)."""

    def list_candidates(
        self, paging: InventoryPaging, budget: InventoryBudget,
    ) -> InventoryResult:
        """Return one page of candidates plus the completeness judgement."""
        ...
