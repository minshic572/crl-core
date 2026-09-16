"""Production entry-point import closure (design §3.7.0 / §7).

The closure is computed by pure static AST parsing from the five retained
production entry points.  crl-core requires the closure to be exactly the
A ∪ B set: zero unclassified modules, zero retired (C) modules.
"""

from __future__ import annotations

import ast
import os
import unittest

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_CRL_ROOT = os.path.join(_REPO_ROOT, "crl")

# crl-core carries four retained production entry points.  The legacy
# ``crl.legacy_config_report`` module is NOT part of crl-core (user ruling):
# it reports on migration from the archived A lineage, which crl-core
# explicitly refuses; B9's "retain" is satisfied by the archived repo.  The
# B9 v1 config loader/CLI (``crl.config``) remains.
_ROOTS = (
    "crl.api",
    "crl.worker",
    "crl.sync",
    "crl.scope_config_operator",
)

# The design baseline classification (appendix D).  A = reused as-is,
# B = transformed.  C modules must never appear in the crl-core closure.
_A = frozenset("""
crl crl.adapters.assembly crl.adapters.capabilities crl.adapters.contracts
crl.adapters.gitea crl.adapters.harbor crl.adapters.oci_distribution
crl.adapters.oci_factory crl.adapters.oci_realm_contract
crl.adapters.oci_v2_factory crl.adapters.registry
crl.adapters.repository_inventory crl.adapters.v2_capability_matrix
crl.collectors crl.collectors.gitea crl.collectors.gitea_client
crl.collectors.harbor crl.collectors.harbor_client
crl.collectors.harbor_inventory crl.collectors.oci_named_resolve
crl.config_v2_assembly crl.dsse_parser crl.evidence
crl.evidence_level crl.http_transport crl.models crl.normalized_imports
crl.object_store crl.oci_client crl.oci_manifest_resolution crl.oci_transport
crl.operations.crl_observation_manifest crl.operations.dispatch_client
crl.operations.evidence_set crl.operations.scan_resolver
crl.operations.signer_client crl.operations.tool_handlers
crl.operations.upstream_verifier crl.origin_paths crl.policy
crl.policy_validation crl.provenance crl.sbom_validator
crl.scope_config_inventory crl.scope_config_operator crl.scope_config_pages
crl.scope_config_render crl.scope_config_session crl.shared crl.spki
crl.sync_state crl.validation crl.vendor_background crl.vendor_verifier
crl.verifier_client
""".split())

_B = frozenset("""
crl.api crl.artifact_evidence_batch_coordinator
crl.artifact_evidence_batch_planner crl.artifact_runtime crl.config
crl.config_v2 crl.configured_oci_targets crl.database crl.evidence_discovery
crl.evidence_importer crl.evidence_target_source crl.imports crl.legacy_022_single_source
crl.operation_eligibility crl.operations.queue
crl.operations.trusted_build_result crl.project_scope
crl.registry_presence crl.scope_repositories crl.sync crl.worker
""".split())

_C = frozenset("""
crl.migration_020_guard crl.migration_022_rebuild crl.migration_024_rebuild
crl.migration_026_rebuild crl.policy_assignment crl.repository_scope
crl.repository_scope_activation crl.repository_scope_tier1
crl.repository_scope_tracking
""".split())


def _module_index() -> dict[str, str]:
    mods: dict[str, str] = {}
    for dirpath, _dirnames, filenames in os.walk(_CRL_ROOT):
        if "__pycache__" in dirpath:
            continue
        for filename in filenames:
            if not filename.endswith(".py"):
                continue
            path = os.path.join(dirpath, filename)
            name = os.path.relpath(path, _REPO_ROOT)[:-3].replace(os.sep, ".")
            if name.endswith(".__init__"):
                name = name[: -len(".__init__")]
            mods[name] = path
    return mods


def _read(path: str) -> str:
    with open(path, encoding="utf-8") as handle:
        return handle.read()


def _deps(path: str) -> set[str]:
    tree = ast.parse(_read(path))
    out: set[str] = set()
    rel = os.path.relpath(path, _REPO_ROOT)
    pkg = ".".join(rel[:-3].split(os.sep)[:-1])
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            if node.level:
                base = pkg.split(".")
                base = base[: len(base) - (node.level - 1)] if node.level > 1 \
                    else base
                out.add(".".join(base + ([node.module] if node.module else [])))
            elif node.module and node.module.startswith("crl"):
                out.add(node.module)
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


def compute_closure() -> set[str]:
    mods = _module_index()
    seen: set[str] = set()
    stack = list(_ROOTS)
    while stack:
        name = stack.pop()
        if name in seen or name not in mods:
            continue
        seen.add(name)
        for dep in _deps(mods[name]):
            resolved = _resolve(dep, mods)
            if resolved:
                stack.append(resolved)
    return seen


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


if __name__ == "__main__":
    unittest.main()
