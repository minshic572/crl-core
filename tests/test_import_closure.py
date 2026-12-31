"""Production entry-point import closure (design §3.7.0 / §7).

The closure is computed by pure static AST parsing from the four retained
production entry points.  crl-core requires the closure to be exactly the
A ∪ B set: zero unclassified modules, zero retired (C) modules.
"""

from __future__ import annotations

import ast
import os
import tempfile
import unittest
from typing import Iterable

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_CRL_ROOT = os.path.join(_REPO_ROOT, "crl")

# crl-core carries four retained production entry points.  The legacy
# ``crl.legacy_config_report`` module is NOT part of crl-core (user ruling):
# it reports on migration from the archived A lineage, which crl-core
# explicitly refuses; B9's "retain" is satisfied by the archived repo.
_ROOTS = (
    "crl.api",
    "crl.worker",
    # Retained Source/CI collector-role production surfaces (Task B2).  The
    # container launcher that wires them is not part of the crl-core package,
    # so these are the package-level entry points of the GitHub/Gitea v2
    # collector path.  The declaration-reconciliation test below ties them (and
    # every §3.7.4 adapter module) to this closure so they can never be
    # silently dropped again.
    "crl.github_source_sync",
    "crl.adapters.gitea_v2_factory",
)

# The design baseline classification (appendix D).  A = reused as-is,
# B = transformed.  C modules must never appear in the crl-core closure.
_A = frozenset("""
crl crl.adapters.capabilities crl.adapters.contracts
crl.adapters.gitea crl.adapters.oci_distribution
crl.adapters.oci_realm_contract
crl.adapters.oci_v2_factory crl.adapters.registry
crl.adapters.repository_inventory crl.adapters.v2_capability_matrix
crl.collectors.gitea crl.collectors.gitea_client
crl.collectors.harbor_client
crl.collectors.harbor_inventory crl.collectors.oci_catalog_inventory
crl.collectors.oci_named_resolve
crl.config_v2_assembly crl.dsse_parser
crl.evidence_level crl.http_transport crl.models crl.normalized_imports
crl.object_store crl.oci_client crl.oci_manifest_resolution crl.oci_transport
crl.operations.crl_observation_manifest crl.operations.dispatch_client
crl.operations.scan_resolver
crl.operations.signer_client crl.operations.tool_handlers
crl.operations.upstream_verifier crl.origin_paths crl.per_evidence_verification crl.precise_source_links crl.vendor_config crl.dispatch_config
crl.provenance crl.sbom_validator
crl.scope_config_inventory crl.scope_config_operator crl.scope_config_pages
crl.scope_config_render crl.scope_config_session crl.shared crl.spki
crl.sync_state crl.validation crl.vendor_background crl.vendor_verifier
crl.verifier_client
""".split())

# Task B2 — Source/CI migration (design §3.7.4 / D-14).
_A = _A | frozenset("""
crl.adapters.github crl.adapters.github_v2_factory
crl.adapters.gitea_v2_factory crl.collectors.github
crl.collectors.github_client crl.github_source_sync
""".split())

# §3.7.4 explicit adapter-module declaration (authoritative "reused as-is" set).
# This is the inventory the mechanical closure must reconcile against; the
# Task A gap was that these modules were declared but never reached by the
# closure, so they were silently dropped.  `crl.adapters` is the package.
DECLARED_ADAPTER_MODULES: frozenset[str] = frozenset("""
crl.adapters.capabilities
crl.adapters.contracts crl.adapters.registry
crl.adapters.v2_capability_matrix crl.adapters.oci_realm_contract
crl.adapters.oci_distribution crl.adapters.gitea
crl.adapters.github crl.adapters.oci_v2_factory
crl.adapters.gitea_v2_factory crl.adapters.github_v2_factory
crl.adapters.repository_inventory
""".split())

# §3.7.4 "限用" module: a test/contract implementation that is explicitly NOT
# a production authorization source, so it must never enter the closure.
DECLARED_LIMITED_ADAPTER_MODULES: frozenset[str] = frozenset({
    "crl.adapters.evidence_target_source",
})

# The Source/CI collector modules whose absence caused the Task A gap.
DECLARED_SOURCE_CI_MODULES: frozenset[str] = frozenset({
    "crl.collectors.github",
    "crl.collectors.github_client",
    "crl.github_source_sync",
})


class DeclarationReconciliationFailure(AssertionError):
    """The declared retained-module set and the closure disagree."""


def reconcile_adapter_declaration(
    index: dict[str, str] | None = None,
    closure: set[str] | None = None,
) -> None:
    """Fail-closed when the §3.7.4 declaration and the closure disagree.

    - every declared adapter / Source-CI module must exist on disk and be in
      the mechanical closure;
    - no undeclared module may be reachable in the adapter domain;
    - the "限用" module must never be in the production closure.
    """
    modules = _module_index() if index is None else index
    reachable = compute_closure() if closure is None else closure

    declared = DECLARED_ADAPTER_MODULES | DECLARED_SOURCE_CI_MODULES
    missing = sorted(name for name in declared if name not in modules)
    if missing:
        raise DeclarationReconciliationFailure(
            f"declared retained modules are absent from crl-core: {missing}")
    unreachable = sorted(name for name in declared if name not in reachable)
    if unreachable:
        raise DeclarationReconciliationFailure(
            "declared retained modules are not reachable from the retained "
            f"entry points: {unreachable}")

    present_adapters = {
        name for name in modules if name.startswith("crl.adapters.")
    }
    allowed_adapter_files = (
        DECLARED_ADAPTER_MODULES | DECLARED_LIMITED_ADAPTER_MODULES)
    undeclared_files = sorted(present_adapters - allowed_adapter_files)
    if undeclared_files:
        raise DeclarationReconciliationFailure(
            f"undeclared adapter module files exist: {undeclared_files}")

    reachable_adapters = {
        name for name in reachable if name.startswith("crl.adapters.")
    }
    undeclared_reachable = sorted(
        reachable_adapters - DECLARED_ADAPTER_MODULES)
    if undeclared_reachable:
        raise DeclarationReconciliationFailure(
            f"undeclared adapter modules are reachable: {undeclared_reachable}")

    limited_in_closure = sorted(
        reachable & DECLARED_LIMITED_ADAPTER_MODULES)
    if limited_in_closure:
        raise DeclarationReconciliationFailure(
            "the limited (test-contract, non-authorizing) adapter module must "
            f"not be in the production closure: {limited_in_closure}")

_B = frozenset("""
crl.api crl.assessment crl.assessment.actions crl.assessment.aggregate crl.assessment.b1
crl.assessment.batch crl.assessment.facts crl.assessment.http
crl.assessment.pagination crl.assessment.state
crl.api_artifacts crl.api_catalog crl.api_config crl.api_evidence
crl.api_operations crl.api_provenance crl.api_queries
crl.api_management crl.api_presentation crl.api_read_handlers crl.api_validation crl.application_evidence crl.application_file_index crl.application_identity crl.artifact_evidence_batch_coordinator
crl.artifact_evidence_batch_planner crl.artifact_runtime crl.config
crl.config_facade crl.config_v2 crl.configured_oci_targets crl.database
crl.evidence_discovery
crl.evidence_importer crl.evidence_types crl.imports crl.legacy_022_single_source
crl.operation_eligibility crl.operations.queue
crl.operations.trusted_build_result crl.project_scope
crl.registry_presence crl.scope_repositories crl.upstream_config
crl.worker crl.worker_management crl.worker_results crl.worker_runtime crl.worker_terminal
crl.analysis crl.analysis.analyzability crl.analysis.bandit_binding
crl.analysis.bandit_executor crl.analysis.bandit_provider crl.analysis.bandit_rules crl.analysis.classify
crl.analysis.evidence crl.analysis.fetch crl.analysis.identify
crl.analysis.manifest crl.analysis.result
crl.analysis.rootfs crl.analysis.runtime crl.analysis.workspace
""".split())

_C = frozenset("""
crl.adapters.assembly crl.adapters.harbor crl.adapters.oci_factory crl.evidence_target_source
crl.scheduled_config crl.scheduled_sync crl.scheduled_evidence
crl.migration_020_guard crl.migration_022_rebuild crl.migration_024_rebuild
crl.migration_026_rebuild crl.policy_assignment crl.repository_scope
crl.repository_scope_activation crl.repository_scope_tier1
crl.repository_scope_tracking
""".split())


def _module_index(crl_root: str = _CRL_ROOT) -> dict[str, str]:
    repo_root = os.path.dirname(crl_root)
    mods: dict[str, str] = {}
    for dirpath, _dirnames, filenames in os.walk(crl_root):
        if "__pycache__" in dirpath:
            continue
        for filename in filenames:
            if not filename.endswith(".py"):
                continue
            path = os.path.join(dirpath, filename)
            name = os.path.relpath(path, repo_root)[:-3].replace(os.sep, ".")
            if name.endswith(".__init__"):
                name = name[: -len(".__init__")]
            mods[name] = path
    return mods


def _read(path: str) -> str:
    with open(path, encoding="utf-8") as handle:
        return handle.read()


# Dynamic imports (``importlib.import_module`` / ``__import__`` / string-based
# imports) are NOT statically resolvable and are a declared residual of this
# closure derivation (MODEL-COLLABORATION §4.15): they are not covered here and
# must be explicitly registered/reviewed if introduced.  Only static
# ``import`` / ``from ... import ...`` statements are derived.
def _deps(path: str, repo_root: str = _REPO_ROOT) -> set[str]:
    tree = ast.parse(_read(path))
    out: set[str] = set()
    rel = os.path.relpath(path, repo_root)
    pkg = ".".join(rel[:-3].split(os.sep)[:-1])
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            if node.level:
                base = pkg.split(".")
                base = base[: len(base) - (node.level - 1)] if node.level > 1 \
                    else base
                prefix = base + ([node.module] if node.module else [])
                out.add(".".join(prefix))
                # R4-F2: a relative ``from . import name`` / ``from ..pkg
                # import name`` may name a submodule.  Add every alias
                # candidate so a newly reachable submodule cannot escape the
                # closure; ``_resolve`` truncates to the longest real prefix.
                for alias in node.names:
                    out.add(".".join(prefix + [alias.name]))
            elif node.module and node.module.startswith("crl"):
                out.add(node.module)
                for alias in node.names:
                    out.add(node.module + "." + alias.name)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.startswith("crl"):
                    out.add(alias.name)
    return out


def _resolve(name: str, mods: dict[str, str]) -> str | None:
    if name in mods:
        return name
    parts = name.split(".")
    for i in range(len(parts), 0, -1):
        candidate = ".".join(parts[:i])
        if candidate in mods:
            return candidate
    return None


def _closure_from(
    mods: dict[str, str],
    roots: Iterable[str],
    repo_root: str = _REPO_ROOT,
) -> set[str]:
    seen: set[str] = set()
    stack = list(roots)
    while stack:
        name = stack.pop()
        if name in seen or name not in mods:
            continue
        seen.add(name)
        for dep in _deps(mods[name], repo_root):
            resolved = _resolve(dep, mods)
            if resolved:
                stack.append(resolved)
    return seen


def compute_closure() -> set[str]:
    return _closure_from(_module_index(), _ROOTS)


_API_MODULES = frozenset({
    "crl.assessment.http",
    "crl.scope_config_operator",
    "crl.scope_config_inventory",
    "crl.scope_config_pages",
    "crl.scope_config_render",
})
_WORKER_MODULES = frozenset({
    "crl.github_source_sync",
    "crl.operations.dispatch_client",
    "crl.operations.signer_client",
    "crl.operations.tool_handlers",
    "crl.operations.trusted_build_result",
    "crl.operations.upstream_verifier",
})


def _owner(module: str) -> str:
    root = module.split(".", 2)[:2]
    name = ".".join(root)
    if name == "crl.api" or name.startswith("crl.api_") or module in _API_MODULES:
        return "API"
    if name == "crl.worker" or name.startswith("crl.worker_") or module in _WORKER_MODULES:
        return "Worker"
    return "Core"


def _boundary_violations(
    mods: dict[str, str], repo_root: str = _REPO_ROOT,
) -> set[tuple[str, str]]:
    violations = set()
    for source, path in mods.items():
        for dependency in _deps(path, repo_root):
            if dependency.startswith("crl.") and dependency.endswith(".*"):
                violations.add((source, dependency))
                continue
            target = _resolve(dependency, mods)
            if target and _owner(target) not in ("Core", _owner(source)):
                violations.add((source, target))
    return violations


class ModuleBoundaryTests(unittest.TestCase):
    def test_production_dependencies(self) -> None:
        self.assertEqual(_boundary_violations(_module_index()), set())

    def test_boundary_controls(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, "crl")
            os.makedirs(os.path.join(root, "assessment"))
            os.makedirs(os.path.join(root, "operations"))
            for name, code in {
                "__init__.py": "",
                "api.py": "def start():\n    from .worker import run\n",
                "worker.py": "from crl import api_validation as helpers\n",
                "api_validation.py": "from . import config\n",
                "api_star.py": "from crl import *\n",
                "worker_star.py": "from . import *\n",
                "operations/__init__.py": '__all__ = ["tool_handlers"]\n',
                "operations/tool_handlers.py": "",
                "api_tools.py": "from .operations import *\n",
                "config.py": "import crl.worker_runtime as runtime\n",
                "worker_runtime.py": "import crl.config\n",
                "assessment/__init__.py": "",
                "assessment/http.py": "from .. import api_validation\n",
                "assessment/state.py": "from . import http\n",
            }.items():
                with open(os.path.join(root, name), "w", encoding="utf-8") as handle:
                    handle.write(code)
            self.assertEqual(_boundary_violations(_module_index(root), tmp), {
                ("crl.api", "crl.worker"),
                ("crl.api_star", "crl.*"),
                ("crl.worker_star", "crl.*"),
                ("crl.api_tools", "crl.operations.*"),
                ("crl.worker", "crl.api_validation"),
                ("crl.config", "crl.worker_runtime"),
                ("crl.assessment.state", "crl.assessment.http"),
            })


class ImportClosureTests(unittest.TestCase):
    def test_closure_has_no_unclassified_or_retired_modules(self) -> None:
        closure = compute_closure()
        allowed = _A | _B
        self.assertEqual(closure - allowed, set(),
                         "unclassified closure members")
        self.assertEqual(closure & _C, set(), "retired C modules in closure")
        self.assertEqual(closure, allowed,
                         "closure must be exactly A ∪ B")

    def test_entry_points_import(self) -> None:
        import importlib
        for root in _ROOTS:
            importlib.import_module(root)

    # -- R4-F2 controls: standard relative imports must be fully derived ----

    def test_relative_from_dot_import_records_alias_submodule(self) -> None:
        """`from . import name` must add the alias submodule candidate."""
        with tempfile.TemporaryDirectory() as tmp:
            crl_root = os.path.join(tmp, "crl")
            os.makedirs(crl_root)
            for name, source in (
                ("__init__.py", ""),
                ("api.py", "from . import new_module\n"),
                ("new_module.py", ""),
            ):
                with open(os.path.join(crl_root, name), "w",
                          encoding="utf-8") as handle:
                    handle.write(source)
            mods = _module_index(crl_root)
            self.assertIn("crl.new_module", _deps(mods["crl.api"], tmp))

    def test_relative_from_parent_package_import_records_alias_submodule(
        self,
    ) -> None:
        """`from ..pkg import name` must add the alias submodule candidate."""
        with tempfile.TemporaryDirectory() as tmp:
            crl_root = os.path.join(tmp, "crl")
            for sub in ("", "pkg", "sub"):
                os.makedirs(os.path.join(crl_root, sub), exist_ok=True)
            for rel, source in (
                ("__init__.py", ""),
                ("pkg/__init__.py", ""),
                ("pkg/name.py", ""),
                ("sub/__init__.py", ""),
                ("sub/mod.py", "from ..pkg import name\n"),
            ):
                with open(os.path.join(crl_root, rel), "w",
                          encoding="utf-8") as handle:
                    handle.write(source)
            mods = _module_index(crl_root)
            self.assertIn("crl.pkg.name", _deps(mods["crl.sub.mod"], tmp))

    def test_control_new_reachable_submodule_changes_closure(self) -> None:
        """A reachable `from . import` submodule enters the derived closure.

        This is the R4-F2 resident counterexample: adding a real submodule that
        a retained root imports with the standard relative form must change the
        derived closure, so the frozen closure/residue gates fail.
        """
        with tempfile.TemporaryDirectory() as tmp:
            crl_root = os.path.join(tmp, "crl")
            os.makedirs(crl_root)
            for name, source in (
                ("__init__.py", ""),
                ("api.py", ""),
                ("new_module.py", ""),
            ):
                with open(os.path.join(crl_root, name), "w",
                          encoding="utf-8") as handle:
                    handle.write(source)
            mods = _module_index(crl_root)
            before = _closure_from(mods, ("crl.api",), tmp)
            self.assertNotIn("crl.new_module", before)

            with open(os.path.join(crl_root, "api.py"), "w",
                      encoding="utf-8") as handle:
                handle.write("from . import new_module\n")
            after = _closure_from(mods, ("crl.api",), tmp)
            self.assertIn("crl.new_module", after)
            self.assertNotEqual(before, after)


class DeclarationReconciliationTests(unittest.TestCase):
    """§3.7.4 declared retained modules must match the mechanical closure.

    This is the Task B2 recurrence gate: the Task A gap was that the design
    declared GitHub adapter modules reused while the closure never reached
    them, so they were silently dropped.
    """

    def test_declaration_reconciles_with_closure(self) -> None:
        reconcile_adapter_declaration()

    def test_all_source_ci_modules_are_present_and_reachable(self) -> None:
        mods = _module_index()
        closure = compute_closure()
        for name in DECLARED_SOURCE_CI_MODULES:
            self.assertIn(name, mods)
            self.assertIn(name, closure)

    # -- §4.13 controls: removing/renaming a declared item fails -----------

    def test_control_declared_module_absent_fails(self) -> None:
        original = globals()["_module_index"]
        index = dict(original())
        index.pop("crl.adapters.github", None)
        globals()["_module_index"] = lambda: dict(index)
        try:
            with self.assertRaises(DeclarationReconciliationFailure):
                reconcile_adapter_declaration()
        finally:
            globals()["_module_index"] = original

    def test_control_declared_module_unreachable_fails(self) -> None:
        original = globals()["compute_closure"]
        globals()["compute_closure"] = lambda: (
            original() - {"crl.adapters.gitea_v2_factory"})
        try:
            with self.assertRaises(DeclarationReconciliationFailure):
                reconcile_adapter_declaration()
        finally:
            globals()["compute_closure"] = original

    def test_control_undeclared_adapter_reachable_fails(self) -> None:
        original = globals()["compute_closure"]
        globals()["compute_closure"] = lambda: (
            original() | {"crl.adapters.undeclared"})
        try:
            with self.assertRaises(DeclarationReconciliationFailure):
                reconcile_adapter_declaration()
        finally:
            globals()["compute_closure"] = original

    def test_control_undeclared_adapter_file_fails(self) -> None:
        original = globals()["_module_index"]
        index = dict(original())
        index["crl.adapters.undeclared"] = index["crl.adapters"]
        globals()["_module_index"] = lambda: dict(index)
        try:
            with self.assertRaises(DeclarationReconciliationFailure):
                reconcile_adapter_declaration()
        finally:
            globals()["_module_index"] = original

    def test_control_limited_module_in_closure_fails(self) -> None:
        original = globals()["compute_closure"]
        globals()["compute_closure"] = lambda: (
            original() | {"crl.adapters.evidence_target_source"})
        try:
            with self.assertRaises(DeclarationReconciliationFailure):
                reconcile_adapter_declaration()
        finally:
            globals()["compute_closure"] = original


if __name__ == "__main__":
    unittest.main()
