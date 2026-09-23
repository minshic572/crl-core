"""Repository-inventory capability wiring tests — P2-I M2 (S0/S1).

Frozen wiring rule: ``builtin.harbor.v1`` and
``builtin.oci-distribution.v1`` serve automatic enumeration; every other
implementation fails closed with ``inventory_capability_missing``.
Paging/budget/result validation plus budget-exhaustion semantics.  No
network, no files.
"""

from __future__ import annotations

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from crl.adapters.capabilities import AdapterContractError
from crl.adapters.repository_inventory import (
    AUTHORITY_AUTHORITATIVE,
    AUTHORITY_PARTIAL,
    HARBOR_REPOSITORY_INVENTORY_IMPLEMENTATION,
    OCI_REPOSITORY_INVENTORY_IMPLEMENTATION,
    REPOSITORY_INVENTORY_CAPABILITY,
    InventoryBudget,
    InventoryPaging,
    InventoryResult,
    implementation_supports_repository_inventory,
)


class WiringTests(unittest.TestCase):

    def test_capability_name_frozen(self):
        self.assertEqual(
            REPOSITORY_INVENTORY_CAPABILITY, "repository_inventory")

    def test_wired_implementations_frozen(self):
        self.assertTrue(implementation_supports_repository_inventory(
            "builtin.harbor.v1"))
        self.assertTrue(implementation_supports_repository_inventory(
            "builtin.oci-distribution.v1"))
        self.assertEqual(
            HARBOR_REPOSITORY_INVENTORY_IMPLEMENTATION, "builtin.harbor.v1")
        self.assertEqual(
            OCI_REPOSITORY_INVENTORY_IMPLEMENTATION,
            "builtin.oci-distribution.v1")

    def test_unknown_implementations_fail_closed(self):
        for implementation in (
                "builtin.github.v1",
                "builtin.gitea.v1",
                "builtin.unknown.v9"):
            self.assertFalse(
                implementation_supports_repository_inventory(implementation),
                implementation)

    def test_non_string_implementation_raises(self):
        for bad in (None, 42, b"builtin.harbor.v1", ""):
            with self.assertRaises(AdapterContractError):
                implementation_supports_repository_inventory(bad)


class PagingBudgetResultTests(unittest.TestCase):

    def test_paging_defaults_and_bounds(self):
        paging = InventoryPaging()
        self.assertEqual((paging.page, paging.page_size),
                         (1, 50))
        for bad in ({"page": 0}, {"page_size": 0}, {"page_size": 101},
                    {"has_more": "yes"}):
            with self.assertRaises(AdapterContractError):
                InventoryPaging(**bad)

    def test_budget_consume_and_exhaustion(self):
        budget = InventoryBudget(max_requests=2, deadline_monotonic=100.0)
        budget.consume(50.0)
        budget.consume(51.0)
        self.assertEqual(budget.used_requests, 2)
        with self.assertRaises(AdapterContractError):
            budget.consume(52.0)

    def test_budget_deadline_exceeded(self):
        budget = InventoryBudget(max_requests=100, deadline_monotonic=10.0)
        with self.assertRaises(AdapterContractError):
            budget.consume(10.0)
        with self.assertRaises(AdapterContractError):
            budget.consume(11.0)

    def test_budget_rejects_bad_construction(self):
        with self.assertRaises(AdapterContractError):
            InventoryBudget(max_requests=0, deadline_monotonic=10.0)
        with self.assertRaises(AdapterContractError):
            InventoryBudget(max_requests=1, deadline_monotonic="soon")

    def test_result_authority_vocabulary(self):
        ok = InventoryResult(
            candidates=(), authority=AUTHORITY_AUTHORITATIVE, error=None)
        self.assertEqual(ok.authority, "authoritative")
        partial = InventoryResult(
            candidates=(), authority=AUTHORITY_PARTIAL,
            error="inventory_partial")
        self.assertEqual(partial.error, "inventory_partial")
        with self.assertRaises(AdapterContractError):
            InventoryResult(candidates=(), authority="authoritative-ish")


if __name__ == "__main__":
    unittest.main()
