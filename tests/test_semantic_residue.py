"""F-02 semantic-residue scan over an explicitly frozen product surface.

Coverage gate (MODEL-COLLABORATION §4.13): the expected source set is frozen
as an explicit constant.  The gate is derived from the authoritative product
surface, not from whatever happens to be present:

- the API startup preload manifest (`crl.api._STATIC_PRELOAD`), both parsed
  from source and read back from the imported module;
- the API request-handler static route table (`_static("...")`);
- the physical static resources under ``crl/static``;
- the baseline Migration;
- the shipped JSON configs.

A missing required item, an extra served resource, a preload/route/resource
mismatch, a closure that differs from the frozen set, or a retired-semantics
match all fail.  The gate never derives its expectation from the current file
set.

Constant controls (always run and each must make ``scan_sources`` raise
``ScanFailure``): removing a required static resource, adding an extra served
resource, dropping a closure module, pointing a module at a missing file,
adding an extra shipped JSON, dropping an entry from the API preload
declaration (source and runtime), and dropping a static route.
"""

from __future__ import annotations

import glob
import os
import re
import unittest

from tests.test_import_closure import compute_closure

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_STATIC_ROOT = os.path.join(_REPO_ROOT, "crl", "static")
_API_PY = os.path.join(_REPO_ROOT, "crl", "api.py")

# --- Frozen expected product surface (do not derive from the filesystem) ----

EXPECTED_CLOSURE: frozenset[str] = frozenset("""
crl crl.adapters.capabilities crl.adapters.contracts
crl.adapters.gitea crl.adapters.gitea_v2_factory crl.adapters.github
crl.adapters.github_v2_factory crl.adapters.oci_distribution
crl.adapters.oci_realm_contract
crl.adapters.oci_v2_factory crl.adapters.registry
crl.adapters.repository_inventory crl.adapters.v2_capability_matrix crl.api
crl.assessment crl.assessment.actions crl.assessment.aggregate crl.assessment.b1
crl.assessment.batch crl.assessment.facts crl.assessment.http
crl.assessment.pagination crl.assessment.state
crl.api_artifacts crl.api_catalog crl.api_config crl.api_evidence
crl.api_operations crl.api_provenance crl.api_queries
crl.analysis crl.analysis.analyzability crl.analysis.bandit_binding
crl.analysis.bandit_executor crl.analysis.bandit_provider crl.analysis.bandit_rules
crl.analysis.classify crl.analysis.evidence crl.analysis.fetch crl.analysis.identify
crl.analysis.manifest crl.analysis.result crl.analysis.rootfs crl.analysis.runtime
crl.analysis.workspace
crl.api_management
crl.api_presentation
crl.api_read_handlers
crl.api_validation
crl.application_evidence
crl.application_file_index
crl.application_identity
crl.artifact_evidence_batch_coordinator crl.artifact_evidence_batch_planner
crl.artifact_runtime crl.collectors.gitea
crl.collectors.gitea_client crl.collectors.github
crl.collectors.github_client
crl.collectors.harbor_client crl.collectors.harbor_inventory
crl.collectors.oci_catalog_inventory crl.collectors.oci_named_resolve crl.config
crl.config_facade crl.config_v2
crl.config_v2_assembly crl.configured_oci_targets crl.database crl.dsse_parser
crl.evidence_discovery crl.evidence_importer crl.evidence_types crl.evidence_level
crl.github_source_sync crl.http_transport crl.imports
crl.legacy_022_single_source crl.models crl.normalized_imports
crl.object_store crl.oci_client crl.oci_manifest_resolution crl.oci_transport
crl.operation_eligibility crl.operations.crl_observation_manifest
crl.operations.dispatch_client
crl.operations.queue crl.operations.scan_resolver crl.operations.signer_client
crl.operations.tool_handlers crl.operations.trusted_build_result
crl.operations.upstream_verifier crl.origin_paths crl.per_evidence_verification crl.precise_source_links
crl.vendor_config crl.dispatch_config
crl.project_scope crl.provenance crl.registry_presence
crl.sbom_validator crl.scope_config_inventory crl.scope_config_operator
crl.scope_config_pages crl.scope_config_render crl.scope_config_session
crl.scope_repositories crl.shared crl.spki crl.sync_state
crl.upstream_config crl.validation crl.vendor_background crl.vendor_verifier
crl.verifier_client
crl.worker
crl.worker_management
crl.worker_results
crl.worker_runtime
crl.worker_terminal
""".split())

ADDITIONAL_COLLECTOR_SOURCES = frozenset({"crl.collectors", "crl.collectors.harbor"})

EXPECTED_STATIC_RELPATHS: tuple[str, ...] = (
    "crl/static/app-core.js",
    "crl/static/app-catalog.js",
    "crl/static/app-artifacts.js",
    "crl/static/app-completion.js",
    "crl/static/app-origins.js",
    "crl/static/app-batch.js",
    "crl/static/app-reports.js",
    "crl/static/app.js",
    "crl/static/index.html",
    "crl/static/styles.css",
)
EXPECTED_INLINE_STATIC: frozenset[str] = frozenset(
    os.path.basename(p) for p in EXPECTED_STATIC_RELPATHS)

EXPECTED_BASELINE = "migrations/001_crl_core_baseline_v2.sql"
# Shipped JSON product surface: the legacy container compatibility input plus
# the two example configs.  `config.container.json` is retained (design
# §6.1.1) as the legacy external-environment config and is sanitized to the
# crl-core operation vocabulary, so it is part of the frozen residue surface.
# `config.v2.operations.example.json` is the enabled-tier2 companion to the
# all-off developer-alpha example (audit r2 observation O-5).
EXPECTED_SHIPPED_JSON: tuple[str, ...] = (
    "config.container.json",
    "config.example.json",
    "config.v2.developer-alpha.example.json",
    "config.v2.operations.example.json",
)
_SHIPPED_JSON_PATTERNS: tuple[str, ...] = (
    "config.container.json",
    "*.example.json",
)
EXPECTED_TOTAL_SOURCES = (
    len(EXPECTED_CLOSURE | ADDITIONAL_COLLECTOR_SOURCES)
    + len(EXPECTED_STATIC_RELPATHS)
    + 1
    + len(EXPECTED_SHIPPED_JSON)
)

# --- Retired semantics (operation names, tables, states, user-visible copy) --
# "application_not_found" is an active management-operation error code and is
# therefore not part of the retired Phase G vocabulary below.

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

_PRELOAD_DECL_RE = re.compile(
    r"_STATIC_PRELOAD[^=\n]*=\s*\(([^)]*)\)", re.DOTALL)
_ROUTE_DECL_RE = re.compile(r'_static\("([^"]+)"')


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
    found: set[str] = set()
    for pattern in _SHIPPED_JSON_PATTERNS:
        for path in glob.glob(os.path.join(base, pattern)):
            found.add(os.path.basename(path))
    return sorted(found)


def _api_source() -> str:
    """Authoritative ``crl/api.py`` source text (patchable seam)."""
    return _read(_API_PY)


def _preload_manifest(source: str | None = None) -> frozenset[str]:
    """Parse the startup preload declaration from ``crl/api.py`` source."""
    text = source if source is not None else _api_source()
    match = _PRELOAD_DECL_RE.search(text)
    if match is None:
        raise ScanFailure(
            "api.py startup preload manifest declaration "
            f"(_STATIC_PRELOAD) is missing: {_API_PY}")
    return frozenset(re.findall(r'"([^"]+)"', match.group(1)))


def _route_manifest(source: str | None = None) -> frozenset[str]:
    """Parse the request-handler static route table from ``crl/api.py``."""
    text = source if source is not None else _api_source()
    return frozenset(_ROUTE_DECL_RE.findall(text))


def _runtime_preload_manifest() -> tuple[str, ...]:
    """Read the imported module's authoritative preload declaration."""
    from crl import api as api_module
    try:
        manifest = getattr(api_module, "_STATIC_PRELOAD")
    except AttributeError as exc:  # pragma: no cover - defensive fail-closed
        raise ScanFailure(
            "api.py module has no _STATIC_PRELOAD declaration") from exc
    return tuple(manifest)


def _runtime_loaded_static() -> frozenset[str]:
    """Run the real startup preloader and read back what it actually loaded."""
    from crl import api as api_module
    api_module._load_static_files()
    return frozenset(api_module._STATIC_FILES)


def _served_manifest(source: str | None = None) -> set[str]:
    """The static filenames the API actually serves.

    Derived from the authoritative preload declaration; the request-handler
    route table is checked separately so dropping either layer fails.
    """
    return set(_preload_manifest(source))


def _read(path: str) -> str:
    if not os.path.isfile(path):
        raise ScanFailure(f"semantic scan source missing: {path}")
    with open(path, encoding="utf-8") as handle:
        return handle.read()


def scan_sources(
    static_root: str | None = None,
    *,
    api_source: str | None = None,
    shipped_json_root: str | None = None,
) -> tuple[int, list[str]]:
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

    # 3. Authoritative API preload manifest + route table + runtime effect.
    source = api_source if api_source is not None else _api_source()
    if _preload_manifest(source) != EXPECTED_INLINE_STATIC:
        raise ScanFailure(
            "api.py startup preload manifest differs from the frozen static "
            f"set: {sorted(_preload_manifest(source))}")
    if _route_manifest(source) != EXPECTED_INLINE_STATIC:
        raise ScanFailure(
            "api.py static route manifest differs from the frozen static "
            f"set: {sorted(_route_manifest(source))}")
    if frozenset(_runtime_preload_manifest()) != EXPECTED_INLINE_STATIC:
        raise ScanFailure(
            "crl.api._STATIC_PRELOAD differs from the frozen static set: "
            f"{sorted(_runtime_preload_manifest())}")
    if _runtime_loaded_static() != EXPECTED_INLINE_STATIC:
        raise ScanFailure(
            "loaded _STATIC_FILES differs from the frozen static set: "
            f"{sorted(_runtime_loaded_static())}")

    # 4. Frozen shipped-JSON check.
    actual_shipped = _shipped_json_files(shipped_json_root)
    if actual_shipped != sorted(EXPECTED_SHIPPED_JSON):
        raise ScanFailure(
            "shipped JSON set differs from the frozen expected set: "
            f"missing={sorted(set(EXPECTED_SHIPPED_JSON) - set(actual_shipped))} "
            f"extra={sorted(set(actual_shipped) - set(EXPECTED_SHIPPED_JSON))}")

    sources: list[tuple[str, str]] = []
    for name in sorted(EXPECTED_CLOSURE | ADDITIONAL_COLLECTOR_SOURCES):
        sources.append((name, _read(_module_file(name))))
    for rel in EXPECTED_STATIC_RELPATHS:
        physical = os.path.join(_REPO_ROOT, rel)
        if static_root is not None:
            physical = os.path.join(static_root, os.path.basename(rel))
        sources.append((rel, _read(physical)))
    sources.append((EXPECTED_BASELINE, _read(
        os.path.join(_REPO_ROOT, EXPECTED_BASELINE))))
    for rel in EXPECTED_SHIPPED_JSON:
        base = shipped_json_root or _REPO_ROOT
        sources.append((rel, _read(os.path.join(base, rel))))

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
        source = _api_source()
        self.assertEqual(_preload_manifest(source), EXPECTED_INLINE_STATIC)
        self.assertEqual(_route_manifest(source), EXPECTED_INLINE_STATIC)
        self.assertEqual(
            frozenset(_runtime_preload_manifest()), EXPECTED_INLINE_STATIC)
        self.assertEqual(_runtime_loaded_static(), EXPECTED_INLINE_STATIC)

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

    def test_control_new_reachable_submodule_fails_residue(self):
        """R4-F2: an extra reachable module must fail the residue gate.

        The closure derivation (shared with ``test_import_closure``) must make
        a newly reachable `from . import name` submodule change the closure, so
        the frozen residue surface no longer matches and the scan fails closed.
        """
        original = globals()["compute_closure"]
        globals()["compute_closure"] = lambda: EXPECTED_CLOSURE | {
            "crl.audit_closure_escape"}
        try:
            with self.assertRaises(ScanFailure):
                scan_sources()
        finally:
            globals()["compute_closure"] = original

    def test_control_missing_module_file_fails(self):
        original = globals()["_module_file"]

        def _broken(name: str) -> str:
            if name == "crl.evidence_discovery":
                return os.path.join(_REPO_ROOT, "crl", "no_such_module.py")
            return original(name)

        globals()["_module_file"] = _broken
        try:
            with self.assertRaises(ScanFailure):
                scan_sources()
        finally:
            globals()["_module_file"] = original

    def test_control_extra_shipped_json_fails(self):
        """R3-F02: the extra shipped-JSON control must exercise the real gate.

        It patches the shipped-JSON enumerator used by ``scan_sources`` and
        asserts the *real* gate raises ``ScanFailure`` (not merely that a set
        comparison differs), so disabling the gate's fail-closed branch cannot
        leave this control green.
        """
        original = globals()["_shipped_json_files"]
        globals()["_shipped_json_files"] = lambda root=None: sorted(
            list(EXPECTED_SHIPPED_JSON) + ["config.extra.example.json"])
        try:
            with self.assertRaises(ScanFailure):
                scan_sources()
        finally:
            globals()["_shipped_json_files"] = original

    def test_control_missing_required_shipped_json_fails(self):
        original = globals()["_shipped_json_files"]
        globals()["_shipped_json_files"] = lambda root=None: sorted(
            EXPECTED_SHIPPED_JSON[:-1])
        try:
            with self.assertRaises(ScanFailure):
                scan_sources()
        finally:
            globals()["_shipped_json_files"] = original

    def test_control_preload_removed_item_source_fails(self):
        """R3-F01: dropping an item from the api.py preload tuple must fail.

        Reproduces the audited bypass (removing ``app.js`` from the startup
        preload manifest while leaving the physical file and the request
        routes intact) at the source-parse layer.
        """
        original = globals()["_api_source"]
        patched = _read(_API_PY).replace('    "app.js",\n', "", 1)
        self.assertNotEqual(patched, _read(_API_PY),
                            "preload patch did not apply")
        globals()["_api_source"] = lambda: patched
        try:
            with self.assertRaises(ScanFailure):
                scan_sources()
        finally:
            globals()["_api_source"] = original

    def test_control_preload_removed_item_runtime_fails(self):
        """R3-F01: the runtime preload tuple is authoritative and load-bearing."""
        from crl import api as api_module
        original = api_module._STATIC_PRELOAD
        api_module._STATIC_PRELOAD = ("index.html", "styles.css")
        try:
            with self.assertRaises(ScanFailure):
                scan_sources()
        finally:
            api_module._STATIC_PRELOAD = original

    def test_control_shrunk_expected_closure_fails(self):
        """Shrinking the frozen closure set alone must fail.

        ``compute_closure`` is computed independently of the frozen constant,
        so a reduced expectation can never self-pass.
        """
        original = globals()["EXPECTED_CLOSURE"]
        globals()["EXPECTED_CLOSURE"] = original - {"crl.api"}
        try:
            with self.assertRaises(ScanFailure):
                scan_sources()
        finally:
            globals()["EXPECTED_CLOSURE"] = original

    def test_control_shrunk_expected_static_fails(self):
        original = globals()["EXPECTED_INLINE_STATIC"]
        globals()["EXPECTED_INLINE_STATIC"] = original - {"app.js"}
        try:
            with self.assertRaises(ScanFailure):
                scan_sources()
        finally:
            globals()["EXPECTED_INLINE_STATIC"] = original

    def test_control_shrunk_expected_shipped_json_fails(self):
        original = globals()["EXPECTED_SHIPPED_JSON"]
        globals()["EXPECTED_SHIPPED_JSON"] = tuple(original[:-1])
        try:
            with self.assertRaises(ScanFailure):
                scan_sources()
        finally:
            globals()["EXPECTED_SHIPPED_JSON"] = original

    def test_control_static_route_removed_fails(self):
        original = globals()["_api_source"]
        patched = _read(_API_PY).replace('self._static("app.js", body)',
                                         'pass')
        self.assertNotEqual(patched, _read(_API_PY), "route patch did not apply")
        globals()["_api_source"] = lambda: patched
        try:
            with self.assertRaises(ScanFailure):
                scan_sources()
        finally:
            globals()["_api_source"] = original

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
