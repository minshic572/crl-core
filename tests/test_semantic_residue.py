"""F-02 semantic-residue scan (retained closure + served product surface).

Extends the import-closure gate from "no retired C *modules*" to "no retired
DSR / Phase G semantics" across the whole served product surface:

* the Python production import closure (all 76 modules, packages resolved to
  ``__init__.py``);
* the served static product resources under ``crl/static/`` (HTML/JS/CSS);
* the baseline migration.

The scan is fail-closed: a missing source file, a source set that does not
match the closure, or a normalized-text match aborts the test.
"""

from __future__ import annotations

import os
import re
import unittest

from tests.test_import_closure import compute_closure

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_STATIC_ROOT = os.path.join(_REPO_ROOT, "crl", "static")
_BASELINE_MIGRATION = os.path.join(
    _REPO_ROOT, "migrations", "001_crl_core_baseline.sql")
# Shipped configuration examples (product artifacts, not served by the app).
_SHIPPED_JSON = (
    os.path.join(_REPO_ROOT, "config.example.json"),
    os.path.join(_REPO_ROOT, "config.v2.developer-alpha.example.json"),
)

# Retired DSR / Phase G schema and operation vocabulary.  Operation types are
# matched as bare tokens (they contain hyphens); target kinds are matched only
# as quoted strings so ordinary identifiers (e.g. ``harborProjectSearch``) do
# not produce false positives.
_FORBIDDEN_TOKENS = (
    # DSR / Phase G tables.
    "repository_scope_",
    "managed_harbor_projects",
    "project_policy_profiles",
    "repository_policy_overrides",
    "policy_configuration_events",
    "harbor_project_inventory_results",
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

# Quoted target-kind vocabulary (normalized to lowercase).
_FORBIDDEN_QUOTED = re.compile(
    r"""["'`](harborproject|harborregistry)["'`]""")

# SQL access to the excluded Harbor inventory staging tables.  The bare names
# are legitimate B9 legacy v1 configuration keys, so only SQL access is
# forbidden.  Matched against whitespace-normalized lowercase text.
_FORBIDDEN_SQL_FRAGMENTS = (
    "from harbor_projects",
    "from harbor_repositories",
    "join harbor_projects",
    "join harbor_repositories",
    "into harbor_projects",
    "into harbor_repositories",
    "update harbor_projects",
    "update harbor_repositories",
)


def _normalize(text: str) -> str:
    return re.sub(r"\s+", " ", text).lower()


def _module_file(name: str) -> str:
    base = os.path.join(_REPO_ROOT, *name.split("."))
    if os.path.isdir(base):
        return os.path.join(base, "__init__.py")
    return base + ".py"


def _static_files() -> list[str]:
    files: list[str] = []
    for dirpath, _dirs, names in os.walk(_STATIC_ROOT):
        for name in sorted(names):
            files.append(os.path.join(dirpath, name))
    return sorted(files)


def _read(path: str) -> str:
    if not os.path.isfile(path):
        raise AssertionError(f"semantic scan source missing: {path}")
    with open(path, encoding="utf-8") as handle:
        return handle.read()


def scan_sources() -> tuple[int, list[str]]:
    """Return ``(scanned_count, violations)``; fail-closed on missing files."""
    closure = compute_closure()
    sources: list[tuple[str, str]] = []
    for name in sorted(closure):
        sources.append((name, _read(_module_file(name))))
    static = _static_files()
    if not static:
        raise AssertionError("no served static resources found")
    for path in static:
        sources.append((os.path.relpath(path, _REPO_ROOT), _read(path)))
    # The baseline migration and the shipped configuration examples are part
    # of the product surface.
    sources.append((os.path.relpath(_BASELINE_MIGRATION, _REPO_ROOT),
                    _read(_BASELINE_MIGRATION)))
    for path in _SHIPPED_JSON:
        sources.append((os.path.relpath(path, _REPO_ROOT), _read(path)))

    violations: list[str] = []
    for label, raw in sources:
        text = _normalize(raw)
        for token in _FORBIDDEN_TOKENS:
            if token in text:
                violations.append(f"{label}: {token}")
        if _FORBIDDEN_QUOTED.search(text):
            violations.append(f"{label}: quoted harborProject/harborRegistry")
        for fragment in _FORBIDDEN_SQL_FRAGMENTS:
            if fragment in text:
                violations.append(f"{label}: {fragment}")
    return len(sources), violations


class SemanticResidueTests(unittest.TestCase):
    def test_scan_covers_all_sources_and_finds_no_residue(self):
        closure_count = len(compute_closure())
        static_count = len(_static_files())
        scanned, violations = scan_sources()
        # Coverage assertion: closure + served static + baseline + shipped JSON.
        self.assertEqual(
            scanned, closure_count + static_count + 1 + len(_SHIPPED_JSON))
        self.assertEqual(violations, [], "retired semantics remain in product")

    def test_scan_coverage_includes_static_and_python(self):
        labels = []
        for name in compute_closure():
            labels.append(_module_file(name))
        from tests.test_semantic_residue import _module_file as _mf
        self.assertTrue(all(os.path.isfile(_mf(n))
                            for n in compute_closure()))
        self.assertTrue(any(p.endswith(".js") for p in _static_files()))
        self.assertTrue(any(p.endswith(".html") for p in _static_files()))

    def test_scan_fails_closed_on_missing_module(self):
        import crl.evidence
        original = globals()["_module_file"]

        def _broken(name: str) -> str:
            if name == "crl.evidence":
                return os.path.join(_REPO_ROOT, "crl", "no_such_module.py")
            return original(name)

        globals()["_module_file"] = _broken
        try:
            with self.assertRaises(AssertionError):
                scan_sources()
        finally:
            globals()["_module_file"] = original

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
