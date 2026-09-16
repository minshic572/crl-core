"""F-02 semantic-residue scan over an explicitly frozen product surface.

Coverage gate (MODEL-COLLABORATION §4.13): the expected source set is frozen
as an explicit constant.  A missing required item, an extra served resource,
a closure that differs from the frozen set, or a retired-semantics match all
fail.  The scan never derives its expectation from the currently-present files.

Constant controls (always run): removing a required static resource, adding an
extra served resource, dropping a closure module, or pointing a module at a
missing file must each make the scan fail.
"""

from __future__ import annotations

import os
import re
import unittest

from tests.test_import_closure import compute_closure

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_STATIC_ROOT = os.path.join(_REPO_ROOT, "crl", "static")

# --- Frozen expected product surface (do not derive from the filesystem) ----

EXPECTED_CLOSURE: frozenset[str] = frozenset("""
crl crl.adapters.assembly crl.adapters.capabilities crl.adapters.contracts
crl.adapters.gitea crl.adapters.harbor crl.adapters.oci_distribution
crl.adapters.oci_factory crl.adapters.oci_realm_contract
crl.adapters.oci_v2_factory crl.adapters.registry
crl.adapters.repository_inventory crl.adapters.v2_capability_matrix crl.api
crl.artifact_evidence_batch_coordinator crl.artifact_evidence_batch_planner
crl.artifact_runtime crl.collectors crl.collectors.gitea
crl.collectors.gitea_client crl.collectors.harbor
crl.collectors.harbor_client crl.collectors.harbor_inventory
crl.collectors.oci_named_resolve crl.config crl.config_v2
crl.config_v2_assembly crl.configured_oci_targets crl.database crl.dsse_parser
crl.evidence crl.evidence_discovery crl.evidence_importer crl.evidence_level
crl.evidence_target_source crl.http_transport crl.imports
crl.legacy_022_single_source crl.models crl.normalized_imports
crl.object_store crl.oci_client crl.oci_manifest_resolution crl.oci_transport
crl.operation_eligibility crl.operations.crl_observation_manifest
crl.operations.dispatch_client crl.operations.evidence_set
crl.operations.queue crl.operations.scan_resolver crl.operations.signer_client
crl.operations.tool_handlers crl.operations.trusted_build_result
crl.operations.upstream_verifier crl.origin_paths crl.policy
crl.policy_validation crl.project_scope crl.provenance crl.registry_presence
crl.sbom_validator crl.scope_config_inventory crl.scope_config_operator
crl.scope_config_pages crl.scope_config_render crl.scope_config_session
crl.scope_repositories crl.shared crl.spki crl.sync crl.sync_state
crl.validation crl.vendor_background crl.vendor_verifier crl.verifier_client
crl.worker
""".split())

EXPECTED_STATIC_RELPATHS: tuple[str, ...] = (
    "crl/static/app.js",
    "crl/static/index.html",
    "crl/static/styles.css",
)
EXPECTED_INLINE_STATIC: frozenset[str] = frozenset(
    os.path.basename(p) for p in EXPECTED_STATIC_RELPATHS)

EXPECTED_BASELINE = "migrations/001_crl_core_baseline.sql"
EXPECTED_SHIPPED_JSON: tuple[str, ...] = (
    "config.example.json",
    "config.v2.developer-alpha.example.json",
)
EXPECTED_TOTAL_SOURCES = (
    len(EXPECTED_CLOSURE)
    + len(EXPECTED_STATIC_RELPATHS)
    + 1
    + len(EXPECTED_SHIPPED_JSON)
)

# --- Retired semantics (operation names, tables, states, user-visible copy) --

_FORBIDDEN_TOKENS: tuple[str, ...] = (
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
    # Retired Phase G management/policy/inventory error codes and copy.
    "policy_config_conflict",
    "policy_override_orphaned",
    "policy_configuration_invalid",
    "harbor_inventory_disabled",
    "harbor_inventory_busy",
    "managed_project_required",
    "policy_profile_unconfigured",
    "policy_override_not_found",
    "managed_project_scope_revoked",
    "project_prefix_mismatch",
    "application_not_found",
    "harbor_project_not_found",
    "harbor_project_not_visible",
    "harbor_repository_not_found",
    "harbor_repository_not_visible",
)

_FORBIDDEN_QUOTED = re.compile(
    r"""["'`](harborproject|harborregistry)["'`]""")

_FORBIDDEN_SQL_FRAGMENTS: tuple[str, ...] = (
    "from harbor_projects",
    "from harbor_repositories",
    "join harbor_projects",
    "join harbor_repositories",
    "into harbor_projects",
    "into harbor_repositories",
    "update harbor_projects",
    "update harbor_repositories",
)


class ScanFailure(AssertionError):
    """The frozen coverage contract was violated."""


def _normalize(text: str) -> str:
    return re.sub(r"\s+", " ", text).lower()


def _module_file(name: str) -> str:
    base = os.path.join(_REPO_ROOT, *name.split("."))
    if os.path.isdir(base):
        return os.path.join(base, "__init__.py")
    return base + ".py"


def _static_relpaths(static_root: str | None = None) -> list[str]:
    root = static_root or _STATIC_ROOT
    relpaths: list[str] = []
    for dirpath, _dirs, names in os.walk(root):
        for name in sorted(names):
            rel = os.path.relpath(os.path.join(dirpath, name), root)
            relpaths.append(os.path.join("crl", "static", rel).replace(
                os.sep, "/"))
    return sorted(relpaths)


def _shipped_json_files(root: str | None = None) -> list[str]:
    base = root or _REPO_ROOT
    return sorted(
        os.path.basename(p)
        for p in __import__("glob").glob(os.path.join(base, "*.example.json")))


def _served_manifest() -> set[str]:
    """The static filenames the API actually serves (from api.py)."""
    with open(os.path.join(_REPO_ROOT, "crl", "api.py"),
              encoding="utf-8") as handle:
        text = handle.read()
    return set(re.findall(r'_static\("([^"]+)"', text))


def _read(path: str) -> str:
    if not os.path.isfile(path):
        raise ScanFailure(f"semantic scan source missing: {path}")
    with open(path, encoding="utf-8") as handle:
        return handle.read()


def scan_sources(static_root: str | None = None) -> tuple[int, list[str]]:
    """Return ``(scanned_count, violations)``; fail-closed on any mismatch."""
    # 1. Frozen closure check (no self-referential "current actual" set).
    closure = compute_closure()
    if closure != EXPECTED_CLOSURE:
        raise ScanFailure(
            "import closure differs from the frozen expected set: "
            f"missing={sorted(EXPECTED_CLOSURE - closure)} "
            f"extra={sorted(closure - EXPECTED_CLOSURE)}")

    # 2. Frozen served-static check.
    actual_static = _static_relpaths(static_root)
    if set(actual_static) != set(EXPECTED_STATIC_RELPATHS):
        raise ScanFailure(
            "served static set differs from the frozen expected set: "
            f"missing={sorted(set(EXPECTED_STATIC_RELPATHS) - set(actual_static))} "
            f"extra={sorted(set(actual_static) - set(EXPECTED_STATIC_RELPATHS))}")
    if _served_manifest() != EXPECTED_INLINE_STATIC:
        raise ScanFailure(
            "api.py served manifest differs from the frozen static set: "
            f"{sorted(_served_manifest())}")
    if _shipped_json_files() != sorted(EXPECTED_SHIPPED_JSON):
        raise ScanFailure(
            "shipped JSON set differs from the frozen expected set: "
            f"actual={_shipped_json_files()}")

    sources: list[tuple[str, str]] = []
    for name in sorted(EXPECTED_CLOSURE):
        sources.append((name, _read(_module_file(name))))
    for rel in EXPECTED_STATIC_RELPATHS:
        physical = os.path.join(_REPO_ROOT, rel)
        if static_root is not None:
            physical = os.path.join(static_root, os.path.basename(rel))
        sources.append((rel, _read(physical)))
    sources.append((EXPECTED_BASELINE, _read(
        os.path.join(_REPO_ROOT, EXPECTED_BASELINE))))
    for rel in EXPECTED_SHIPPED_JSON:
        sources.append((rel, _read(os.path.join(_REPO_ROOT, rel))))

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
    def test_scan_covers_frozen_set_and_finds_no_residue(self):
        scanned, violations = scan_sources()
        self.assertEqual(scanned, EXPECTED_TOTAL_SOURCES)
        self.assertEqual(violations, [], "retired semantics remain in product")

    def test_served_manifest_matches_frozen_static_set(self):
        self.assertEqual(_served_manifest(), EXPECTED_INLINE_STATIC)

    # -- §4.13 coverage controls: removing/adding a required item fails ------

    def test_control_missing_required_static_fails(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "index.html"), "w",
                      encoding="utf-8") as handle:
                handle.write("<html></html>")
            with self.assertRaises(ScanFailure):
                scan_sources(static_root=tmp)

    def test_control_extra_served_resource_fails(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            for name in EXPECTED_INLINE_STATIC:
                with open(os.path.join(tmp, name), "w", encoding="utf-8") as fh:
                    fh.write("")
            with open(os.path.join(tmp, "extra-served.js"), "w",
                      encoding="utf-8") as fh:
                fh.write("")
            with self.assertRaises(ScanFailure):
                scan_sources(static_root=tmp)

    def test_control_dropped_closure_module_fails(self):
        original = globals()["compute_closure"]
        globals()["compute_closure"] = lambda: EXPECTED_CLOSURE - {"crl.api"}
        try:
            with self.assertRaises(ScanFailure):
                scan_sources()
        finally:
            globals()["compute_closure"] = original

    def test_control_extra_shipped_json_fails(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            for name in EXPECTED_SHIPPED_JSON:
                with open(os.path.join(tmp, name), "w", encoding="utf-8") as fh:
                    fh.write("{}")
            with open(os.path.join(tmp, "config.extra.example.json"), "w",
                      encoding="utf-8") as fh:
                fh.write("{}")
            self.assertNotEqual(_shipped_json_files(tmp),
                                sorted(EXPECTED_SHIPPED_JSON))

    def test_control_missing_module_file_fails(self):
        original = globals()["_module_file"]

        def _broken(name: str) -> str:
            if name == "crl.evidence":
                return os.path.join(_REPO_ROOT, "crl", "no_such_module.py")
            return original(name)

        globals()["_module_file"] = _broken
        try:
            with self.assertRaises(ScanFailure):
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
