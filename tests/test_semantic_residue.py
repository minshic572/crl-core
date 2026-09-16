"""F-02 semantic-residue scan (retained closure).

Extends the import-closure gate from "no retired C *modules*" to "no retired
DSR / Phase G *semantics*" in the retained production closure.  Fails if any
closure module or the baseline migration contains a DSR table name,
revision/activation/empty-state/snapshot/deletion-gate token, or a Phase G
management Operation type.
"""

from __future__ import annotations

import os
import unittest

from tests.test_import_closure import compute_closure

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Retired DSR / Phase G schema and semantics.
_FORBIDDEN_TOKENS = (
    # DSR tables.
    "repository_scope_",
    "managed_harbor_projects",
    "project_policy_profiles",
    "repository_policy_overrides",
    "policy_configuration_events",
    # DSR / Phase G Operation types.
    "bootstrap-repository-scope-from-json",
    "apply-repository-scope-revision",
    "import-repository-scope-revision",
    "rollback-repository-scope-revision",
    "set-harbor-project-management",
    "set-project-policy-profile",
    "set-repository-policy-override",
    "delete-repository-policy-override",
    "sync-harbor-inventory",
    # DSR revision/activation/empty/deletion-gate semantics.
    "active_empty",
    "active_unobserved",
    "snapshot_seq",
    "deletion_gate",
    "scope_revision",
    "scope-revision",
    "scope-act-",
    "scope-rev-",
)

# SQL usage of the excluded Harbor inventory staging tables (the bare names
# ``harbor_projects`` / ``harbor_repositories`` are legitimate B9 legacy v1
# configuration keys, so only actual SQL access is forbidden).
_FORBIDDEN_SQL_FRAGMENTS = (
    "FROM harbor_projects",
    "FROM harbor_repositories",
    "JOIN harbor_projects",
    "JOIN harbor_repositories",
    "INTO harbor_projects",
    "INTO harbor_repositories",
    "UPDATE harbor_projects",
    "UPDATE harbor_repositories",
    "harbor_project_inventory_results",
    "project_policy_profiles",
    "repository_policy_overrides",
    "managed_harbor_projects",
)


def _module_path(name: str) -> str:
    return os.path.join(_REPO_ROOT, *name.split(".")) + ".py"


class SemanticResidueTests(unittest.TestCase):
    def test_no_forbidden_semantics_in_closure(self):
        closure = compute_closure()
        violations: list[str] = []
        for name in sorted(closure):
            path = _module_path(name)
            if not os.path.isfile(path):
                continue
            with open(path, encoding="utf-8") as handle:
                source = handle.read()
            for token in _FORBIDDEN_TOKENS:
                if token in source:
                    violations.append(f"{name}: {token}")
            for fragment in _FORBIDDEN_SQL_FRAGMENTS:
                if fragment in source:
                    violations.append(f"{name}: {fragment}")
        self.assertEqual(violations, [], "retired semantics remain in closure")

    def test_no_forbidden_schema_in_baseline(self):
        with open(
            os.path.join(_REPO_ROOT, "migrations",
                         "001_crl_core_baseline.sql"),
            encoding="utf-8",
        ) as handle:
            sql = handle.read()
        for token in _FORBIDDEN_TOKENS:
            self.assertNotIn(token, sql)

    def test_operations_check_has_no_retired_types(self):
        import sqlite3
        from crl import database
        conn = sqlite3.connect(":memory:")
        try:
            database.migrate(conn)
            sql = conn.execute(
                "SELECT sql FROM sqlite_master WHERE name = 'operations'"
            ).fetchone()[0]
        finally:
            conn.close()
        for token in (
            "set-harbor-project-management",
            "set-project-policy-profile",
            "set-repository-policy-override",
            "delete-repository-policy-override",
            "sync-harbor-inventory",
            "repositoryScope",
            "harborProject",
            "harborRegistry",
        ):
            self.assertNotIn(token, sql)


if __name__ == "__main__":
    unittest.main()
