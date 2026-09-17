"""Track 3 remediation — v2 batch/eligibility coordinator crash + diagnostics.

M1-F3: the v2 Worker facade must provide every configuration attribute its
batch / eligibility / planner consumers reference.  v2 carries no
trusted-upstream surface (the capability is deferred), so the facade exposes
zero trusted-upstream options; the gap calculator must report the resulting
upstream-origin dimension with a stable, non-fillable reason instead of
crashing (``AttributeError``) or silently masking it.

A resident coverage-class reconciliation gate (§4.13) mechanically derives the
config consumer module map by AST-scanning every module under ``crl/`` (a new
module referencing a config attribute is auto-included), compares it to a frozen
expectation, asserts the real ``_V2WorkerConfig`` and ``_V2ReadOnlyConfig``
provide every referenced attribute, and carries resident "add/remove module,
shrink/expand the frozen set, hide any required attribute ⇒ gate fails"
controls.

M1-F4: an unexpected coordinator failure must leave a bounded, de-valued
diagnostic (exception type + truncated message) so a ``batch_coordinator_error``
is attributable.  Generic credential shapes (``key=value``/``key: value``,
``Bearer``/``Authorization`` headers, URL userinfo) are de-valued together with
every resolved facade/adapter/environment secret, redaction precedes truncation
(so a secret crossing the boundary is never persisted as a fragment), and the
whole construction is fail-safe (a throwing secret getter or pathological
``__str__`` degrades to the type-only form and never raises).  A control
disables the diagnostic and proves the attribution test would fail; another
disables the redaction and proves the same message would leak the canary.

A v2 ``fill-gaps`` batch end-to-end (plan + parent handler + coordinator tick)
runs on a real database with an Artifact whose upstream-origin gap is
``not_applicable`` / ``upstream_not_configured`` and creates its child
Operations without ever touching an external tool.
"""

from __future__ import annotations

import ast
import contextlib
import io
import os
import shutil
import tempfile
import unittest
import unittest.mock
from pathlib import Path
from typing import Any

import crl
from crl import database
from crl.api import _V2ReadOnlyConfig
from crl.artifact_evidence_batch_coordinator import (
    batch_failure_diagnostic,
    coordinator_tick,
    create_batch_and_parent,
    materialize_batch,
)
from crl.artifact_evidence_batch_planner import (
    ITEM_PLANNED,
    STEP_PLANNED,
    compute_batch_plan,
)
from crl.config_v2 import validate_and_build_config_v2
from crl.database import open_connection
from crl.operation_eligibility import compute_artifact_eligibility
from crl.shared import stable_id
from crl.worker import Worker, _V2WorkerConfig

_URI = "oci://127.0.0.1:5999/team/app"
_ADAPTER_ID = "oci.default"
_DIGEST_HEX = "a" * 64
_DIGEST = "sha256:" + _DIGEST_HEX
_APP = "app"
_VERIFIER_TOKEN = "verifier-token-value"
_SIGNER_TOKEN = "signer-token-value"
_TRIVY_TOKEN = "trivy-token-value"
# Canaries that are NOT configured anywhere (not in the facade, not in the
# environment); only generic credential-shape redaction can remove them.
_UNKNOWN_TOKEN = "UNKNOWN-TOKEN-CANARY-1234567890"
_UNKNOWN_PASSWORD = "UNKNOWN-PASSWORD-CANARY-0987654321"

_ENV_KEYS = (
    "CRL_REPOSITORY_SELECTION_OPERATIONS_ENABLED",
    "CRL_ADMIN_TOKEN",
    "CRL_VERIFIER_TOKEN",
    "CRL_SIGNER_TOKEN",
    "TRIVY_SERVER_TOKEN",
)

_CRL_ROOT = Path(crl.__file__).resolve().parent
# Mapping-like method names are never facade interface attributes; excluding
# them keeps a local ``config`` dict's ``config.get(...)`` out of the contract.
_DICT_LIKE_METHODS = frozenset({"get", "keys", "items", "values"})
# The production batch-family entry modules whose derived attribute union is
# the v2 Worker facade contract.  The scanned consumer set itself is derived
# package-wide (never from this tuple); this only pins which derived modules
# form the batch runtime contract checked against ``_V2WorkerConfig``.
_BATCH_CONSUMER_MODULES = (
    "artifact_evidence_batch_coordinator.py",
    "artifact_evidence_batch_planner.py",
    "operation_eligibility.py",
)
# The consumers served by the read-only API facade (API handlers plus the
# preview-path planner/eligibility); the coordinator is Worker-side only.
_READ_ONLY_CONSUMER_MODULES = (
    "api.py",
    "artifact_evidence_batch_planner.py",
    "operation_eligibility.py",
)

# Mechanically derived expectation (§4.13 coverage class).  Every module under
# ``crl/`` that references ``config.<attr>`` (or ``getattr(config, "<attr>")``)
# must appear here with exactly its referenced attribute set.  The derivation
# is a pure AST scan: a NEW config consumer module, a REMOVED/renamed module,
# or a changed reference in an existing module all make the derived map differ
# from this frozen map, so the gate fails until the author explicitly evolves
# the frozen expectation (an intentional action).
EXPECTED_CONFIG_CONSUMER_ATTRS_BY_MODULE: dict[str, tuple[str, ...]] = {
    "adapters/assembly.py": (
        "evidence_harbor_registry",
        "gitea_origin",
        "harbor_origin",
        "ops_gitea_dispatch_enabled",
        "sync_gitea_targets",
        "sync_harbor_targets",
    ),
    "adapters/oci_factory.py": (
        "evidence_allow_cosign_legacy_fallback",
        "evidence_harbor_registry",
        "evidence_max_blob_bytes",
        "evidence_max_evidence_per_artifact",
        "evidence_max_manifest_bytes",
        "evidence_max_referrers_pages",
        "evidence_max_referrers_per_page",
        "evidence_max_total_blob_bytes_per_artifact",
        "request_timeout_seconds",
        "resolve_oci_credentials",
        "sync_max_attempts",
        "sync_retry_base_seconds",
        "sync_retry_max_seconds",
    ),
    "api.py": (
        "admin_token",
        "configured_source_origins",
        "data_dir",
        "db_path",
        "listen_host",
        "listen_port",
        "objects_dir",
        "ops_allow_tool_operations",
        "ops_artifact_evidence_batches_allowed",
        "ops_enabled",
        "sync_interval_seconds",
        "trusted_vendors",
    ),
    "artifact_evidence_batch_coordinator.py": (
        "evidence_oci_repositories",
        "harbor_base_url",
        "harbor_origin",
        "harbor_password",
        "harbor_username",
        "ops_allow_tool_operations",
        "ops_allowed_operation_types",
        "ops_artifact_evidence_batches_max_active_child_operations",
        "ops_enabled",
        "ops_signing_enabled",
        "request_timeout_seconds",
        "sync_applications",
        "sync_max_response_bytes",
        "trusted_upstreams",
        "user_declared_upstreams_enabled",
    ),
    "artifact_evidence_batch_planner.py": (
        "ops_allow_tool_operations",
        "ops_allowed_operation_types",
        "ops_enabled",
        "ops_refresh_crl_evidence_gate_open",
        "ops_signing_enabled",
    ),
    "evidence.py": (
        "crl_verifier_token_env",
        "db_path",
        "evidence_enabled",
        "evidence_harbor_registry",
        "evidence_verifier_timeout_seconds",
        "legacy_evidence_repository_count",
        "max_object_bytes",
        "objects_dir",
        "verifier_url",
    ),
    "evidence_discovery.py": (
        "evidence_harbor_registry",
        "evidence_vendor_cosign_timeout_seconds",
        "evidence_vendor_registry_authority",
    ),
    "operation_eligibility.py": (
        "harbor_origin",
        "ops_allow_tool_operations",
        "ops_allowed_operation_types",
        "ops_enabled",
        "ops_signing_enabled",
        "trusted_upstream_options_for_repository",
        "trusted_upstreams",
        "trusted_vendors",
    ),
    "sync.py": (
        "db_path",
        "gitea_base_url",
        "gitea_read_token",
        "harbor_base_url",
        "harbor_inventory_enabled",
        "harbor_inventory_max_projects",
        "harbor_inventory_max_repositories_per_project",
        "harbor_origin",
        "harbor_password",
        "harbor_username",
        "legacy_harbor_repository_count",
        "request_timeout_seconds",
        "sync_gitea_targets",
        "sync_harbor_targets",
        "sync_lock_path",
        "sync_max_attempts",
        "sync_max_pages",
        "sync_max_response_bytes",
        "sync_page_size",
        "sync_retry_base_seconds",
        "sync_retry_max_seconds",
    ),
    "vendor_background.py": (
        "trusted_vendors",
        "trusted_vendors_config_sha256",
    ),
    "worker.py": (
        "data_dir",
        "db_path",
        "evidence_vendor_cosign_timeout_seconds",
        "evidence_vendor_registry_authority",
        "gitea_dispatch_token",
        "ops_allowed_operation_types",
        "ops_enabled",
        "ops_gitea_dispatch_enabled",
        "signer_token",
        "trusted_vendors",
        "verifier_token",
        "worker_lock_path",
    ),
}

# Frozen expectation (§4.13 coverage class).  The actual reference set must
# EQUAL this set; adding or removing a consumer reference without updating the
# frozen set fails.  Every member must be provided by ``_V2WorkerConfig``.
EXPECTED_CONSUMER_CONFIG_ATTRS = frozenset({
    "evidence_oci_repositories",
    "harbor_base_url",
    "harbor_origin",
    "harbor_password",
    "harbor_username",
    "ops_allow_tool_operations",
    "ops_allowed_operation_types",
    "ops_artifact_evidence_batches_max_active_child_operations",
    "ops_enabled",
    "ops_refresh_crl_evidence_gate_open",
    "ops_signing_enabled",
    "request_timeout_seconds",
    "sync_applications",
    "sync_max_response_bytes",
    "trusted_upstream_options_for_repository",
    "trusted_upstreams",
    "trusted_vendors",
    "user_declared_upstreams_enabled",
})

# The read-only API facade serves the API handlers and the batch preview
# (planner + eligibility) from the same consumers, so it must provide their
# union of referenced attributes.
EXPECTED_READ_ONLY_FACADE_ATTRS = frozenset({
    "admin_token",
    "configured_source_origins",
    "data_dir",
    "db_path",
    "harbor_origin",
    "listen_host",
    "listen_port",
    "objects_dir",
    "ops_allow_tool_operations",
    "ops_allowed_operation_types",
    "ops_artifact_evidence_batches_allowed",
    "ops_enabled",
    "ops_refresh_crl_evidence_gate_open",
    "ops_signing_enabled",
    "sync_interval_seconds",
    "trusted_upstream_options_for_repository",
    "trusted_upstreams",
    "trusted_vendors",
})


def _env(**values):
    patcher = unittest.mock.patch.dict(os.environ, values, clear=False)
    patcher.start()
    for key in _ENV_KEYS:
        if key not in values:
            os.environ.pop(key, None)
    return patcher


def _raw_doc(operations: dict | None = None, *, credential: dict | None = None):
    doc = {
        "config_version": 2,
        "runtime": {
            "data_dir": "data", "listen_host": "127.0.0.1", "listen_port": 8080,
        },
        "limits": {
            "request_timeout_seconds": 5, "max_response_bytes": 1_048_576,
            "max_pages": 4, "page_size": 10, "max_attempts": 2,
        },
        "adapters": [{
            "id": _ADAPTER_ID,
            "implementation": "builtin.oci-distribution.v1",
            "registry_origin": "http://127.0.0.1:5999",
            "allow_http": True,
            "registry_credential": credential or {"type": "none"},
            "token_realms": [],
        }],
        "applications": [{"slug": _APP}],
        "targets": [],
        "verification_policies": [],
    }
    if operations is not None:
        doc["operations"] = operations
    return doc


def _batch_ops_doc(**overrides) -> dict:
    ops = {
        "allowed_operation_types": [
            "generate-artifact-sbom",
            "scan-artifact-vulnerabilities",
            "attest-crl-observation",
            "verify-artifact",
            "complete-artifact-evidence-batch",
        ],
        "allow_tool_operations": True,
        "tool": {"trivy_server_url": "http://127.0.0.1:4954"},
        "verifier": {"verifier_url": "https://verifier.internal:4961/verifier"},
        "signing": {
            "enabled": True,
            "signer_url": "https://signer.internal:4960/signer",
            "signer_id": "signer-1",
        },
        "artifact_evidence_batches": {"enabled": True},
    }
    ops.update(overrides)
    return _raw_doc(ops)


def _referenced_config_attrs_in_tree(tree: ast.AST) -> set[str]:
    """Config-interface attributes one module source references.

    Private names (``_``-prefixed) and mapping-like method names are excluded:
    facade internals and a local ``config`` dict's methods are not part of the
    interface a consumer requires a facade to provide.
    """
    attrs: set[str] = set()

    def _add(name: str) -> None:
        if name and not name.startswith("_") and name not in _DICT_LIKE_METHODS:
            attrs.add(name)

    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Attribute)
            and isinstance(node.value, ast.Name)
            and node.value.id == "config"
        ):
            _add(node.attr)
        elif (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "getattr"
            and len(node.args) >= 2
            and isinstance(node.args[0], ast.Name)
            and node.args[0].id == "config"
            and isinstance(node.args[1], ast.Constant)
            and isinstance(node.args[1].value, str)
        ):
            _add(node.args[1].value)
    return attrs


def _derive_config_consumer_attrs(root: Path) -> dict[str, tuple[str, ...]]:
    """Mechanically derive the config consumer map under *root*.

    Pure, deterministic AST parsing of every ``.py`` module under *root*: no
    import side effects, no network, no writes.  Returns
    ``{module_relpath: sorted(referenced attrs)}`` for every module that
    references at least one config attribute, so a newly added consumer module
    is automatically included.
    """
    derived: dict[str, tuple[str, ...]] = {}
    for path in sorted(root.rglob("*.py")):
        if "__pycache__" in path.parts:
            continue
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"))
        except (OSError, SyntaxError, UnicodeDecodeError):
            continue
        attrs = _referenced_config_attrs_in_tree(tree)
        if attrs:
            derived[path.relative_to(root).as_posix()] = tuple(sorted(attrs))
    return derived


def _copy_crl_tree(destination: Path) -> Path:
    """Copy the real ``crl/`` source tree (no bytecode) for derivation controls."""
    root = destination / "crl"
    shutil.copytree(
        _CRL_ROOT, root,
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    return root


def _missing_config_attrs(config: Any, attrs: frozenset[str]) -> list[str]:
    return sorted(name for name in attrs if not hasattr(config, name))


class _AttributeHidden:
    """Proxy that hides exactly *hidden* attributes from ``hasattr``.

    Methods live on the class, so an instance ``delattr`` cannot remove them;
    this proxy makes an arbitrary required attribute appear absent, which is
    the exact failure mode the reconciliation gate must detect.
    """

    def __init__(self, target: Any, hidden: set[str]) -> None:
        object.__setattr__(self, "_target", target)
        object.__setattr__(self, "_hidden", hidden)

    def __getattribute__(self, name: str) -> Any:
        if name in ("_target", "_hidden"):
            return object.__getattribute__(self, name)
        if name in object.__getattribute__(self, "_hidden"):
            raise AttributeError(name)
        return getattr(object.__getattribute__(self, "_target"), name)


class _Harness:
    def __init__(self, test: unittest.TestCase, raw: dict):
        self._tmp = tempfile.TemporaryDirectory()
        test.addCleanup(self._tmp.cleanup)
        self.data_dir = os.path.join(self._tmp.name, "data")
        os.makedirs(self.data_dir, exist_ok=True)
        self.db_path = os.path.join(self.data_dir, "crl.db")
        self.objects_dir = os.path.join(self.data_dir, "objects")
        self.doc = validate_and_build_config_v2(raw)
        conn = database.connect(self.db_path)
        database.migrate(conn)
        conn.close()

    def worker_config(self) -> _V2WorkerConfig:
        return _V2WorkerConfig(
            self.doc, data_dir=self.data_dir, admin_token="",
            raw_config_sha256="a" * 64, raw_document={})

    def read_only_config(self) -> _V2ReadOnlyConfig:
        return _V2ReadOnlyConfig(
            self.doc, data_dir=self.data_dir, listen_host="127.0.0.1",
            listen_port=8080)

    def seed_scope_and_present_artifact(self) -> str:
        artifact_id = stable_id("art", f"{_URI}|{_DIGEST_HEX}")
        with open_connection(self.db_path) as conn:
            conn.execute(
                "INSERT INTO operations (id, operation_type, target_kind, "
                "target_uri, request_json, requested_by, idempotency_key, "
                "status, created_at, queued_at, updated_at) VALUES "
                "('op-seed', 'sync-repository-selection', 'ociRepository', "
                "'selection', '{}', 'test', 'seed-key', 'succeeded', "
                "'2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00', "
                "'2026-01-01T00:00:00+00:00')")
            conn.execute(
                "INSERT INTO scope_repositories (repository_uri, adapter_id, "
                "application, managed_at, source_operation_id) VALUES (?, ?, "
                "?, '2026-01-01T00:00:00+00:00', 'op-seed')",
                (_URI, _ADAPTER_ID, _APP))
            conn.execute(
                "INSERT INTO artifacts (id, repository_uri, digest_algorithm, "
                "digest_hex, artifact_kind, last_seen_at) VALUES (?, ?, "
                "'sha256', ?, 'ociImage', '2026-01-01T00:00:02+00:00')",
                (artifact_id, _URI, _DIGEST_HEX))
            conn.execute(
                "INSERT INTO repository_observations (id, repository_uri, "
                "adapter_id, observed_at, completeness, baseline_advancing, "
                "detail_code, source_operation_id) VALUES ('ro-1', ?, ?, "
                "'2026-01-01T00:00:01+00:00', 'complete', 1, NULL, 'op-seed')",
                (_URI, _ADAPTER_ID))
            conn.execute(
                "INSERT INTO tag_observations (id, repository_uri, tag, digest, "
                "observed_at, source_operation_id, source_run_id) VALUES "
                "('to-1', ?, 'latest', ?, '2026-01-01T00:00:01+00:00', "
                "'op-seed', 'ro-1')", (_URI, _DIGEST))
            conn.commit()
        return artifact_id

    def batch(self, batch_id: str) -> dict:
        with open_connection(self.db_path) as conn:
            row = conn.execute(
                "SELECT status, error_code FROM artifact_evidence_batches "
                "WHERE id = ?", (batch_id,)).fetchone()
        return dict(row)

    def operation(self, op_id: str) -> dict:
        with open_connection(self.db_path) as conn:
            row = conn.execute(
                "SELECT status, error_code, error_message, status_reason "
                "FROM operations WHERE id = ?", (op_id,)).fetchone()
        return dict(row)

    def operation_event_blobs(self, op_id: str) -> str:
        with open_connection(self.db_path) as conn:
            rows = conn.execute(
                "SELECT event_type, message, details_json FROM operation_events "
                "WHERE operation_id = ? ORDER BY sequence ASC",
                (op_id,)).fetchall()
        return " ".join(str(cell) for row in rows for cell in tuple(row))

    def batch_events(self, batch_id: str) -> list[dict]:
        with open_connection(self.db_path) as conn:
            rows = conn.execute(
                "SELECT event_type, status, message "
                "FROM artifact_evidence_batch_events WHERE batch_id = ? "
                "ORDER BY sequence ASC", (batch_id,)).fetchall()
        return [dict(r) for r in rows]

    def child_operations(self, batch_id: str) -> list[dict]:
        with open_connection(self.db_path) as conn:
            rows = conn.execute(
                "SELECT operation_type, status FROM operations "
                "WHERE requested_by = ? ORDER BY operation_type ASC",
                (f"batch:{batch_id}",)).fetchall()
        return [dict(r) for r in rows]

    def evidence_records(self) -> int:
        with open_connection(self.db_path) as conn:
            return conn.execute(
                "SELECT COUNT(*) AS n FROM evidence_records").fetchone()["n"]


# ---------------------------------------------------------------------------
# M1-F3 — resident config-attribute reconciliation gate
# ---------------------------------------------------------------------------

class ConsumerConfigAttributeGateTests(unittest.TestCase):
    def test_derived_consumer_module_map_matches_frozen_expected(self):
        """The consumer module set is mechanically derived, not hard-coded.

        A new module referencing config attributes, a removed/renamed module,
        or a changed reference in an existing module all change the derived map
        and must fail until the frozen expectation is explicitly updated.
        """
        self.assertEqual(
            _derive_config_consumer_attrs(_CRL_ROOT),
            EXPECTED_CONFIG_CONSUMER_ATTRS_BY_MODULE,
        )

    def test_v2_worker_facade_provides_every_referenced_attribute(self):
        patcher = _env()
        try:
            harness = _Harness(self, _batch_ops_doc())
            config = harness.worker_config()
        finally:
            patcher.stop()
        self.assertEqual(
            _missing_config_attrs(config, EXPECTED_CONSUMER_CONFIG_ATTRS), [])

    def test_v2_read_only_facade_provides_every_referenced_attribute(self):
        patcher = _env()
        try:
            harness = _Harness(self, _batch_ops_doc())
            config = harness.read_only_config()
        finally:
            patcher.stop()
        self.assertEqual(
            _missing_config_attrs(config, EXPECTED_READ_ONLY_FACADE_ATTRS), [])

    def test_control_new_config_consumer_module_fails_gate(self):
        """§4.13: a newly added config consumer module is auto-included.

        Deriving against a copy of the real package reproduces the frozen map;
        adding a synthetic module that references a config attribute makes the
        derived map differ, so the resident equality gate fails.
        """
        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_crl_tree(Path(tmp))
            self.assertEqual(
                _derive_config_consumer_attrs(root),
                EXPECTED_CONFIG_CONSUMER_ATTRS_BY_MODULE)
            (root / "audit_synthetic_consumer.py").write_text(
                "def use(config):\n    return config.audit_new_required\n",
                encoding="utf-8")
            derived = _derive_config_consumer_attrs(root)
            self.assertNotEqual(derived, EXPECTED_CONFIG_CONSUMER_ATTRS_BY_MODULE)
            self.assertEqual(
                derived["audit_synthetic_consumer.py"],
                ("audit_new_required",))

    def test_control_removed_consumer_module_fails_gate(self):
        """§4.13: removing a consumer module makes the derived map differ."""
        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_crl_tree(Path(tmp))
            (root / "operation_eligibility.py").unlink()
            derived = _derive_config_consumer_attrs(root)
            self.assertNotEqual(derived, EXPECTED_CONFIG_CONSUMER_ATTRS_BY_MODULE)
            self.assertNotIn("operation_eligibility.py", derived)

    def test_control_shrunk_frozen_module_set_fails_gate(self):
        """§4.13: shrinking the frozen module set fails the equality gate."""
        derived = _derive_config_consumer_attrs(_CRL_ROOT)
        shrunk = dict(EXPECTED_CONFIG_CONSUMER_ATTRS_BY_MODULE)
        del shrunk["operation_eligibility.py"]
        self.assertNotEqual(derived, shrunk)

    def test_control_expanded_frozen_module_set_fails_gate(self):
        """§4.13: expanding the frozen module set fails the equality gate."""
        derived = _derive_config_consumer_attrs(_CRL_ROOT)
        expanded = dict(EXPECTED_CONFIG_CONSUMER_ATTRS_BY_MODULE)
        expanded["audit_synthetic_consumer.py"] = ("audit_new_required",)
        self.assertNotEqual(derived, expanded)

    def test_control_changed_attribute_reference_fails_gate(self):
        """§4.13: a changed reference in an existing module fails the gate."""
        derived = _derive_config_consumer_attrs(_CRL_ROOT)
        changed = dict(EXPECTED_CONFIG_CONSUMER_ATTRS_BY_MODULE)
        changed["operation_eligibility.py"] = tuple(sorted(
            set(changed["operation_eligibility.py"]) | {"audit_new_required"}))
        self.assertNotEqual(derived, changed)

    def test_control_hiding_any_required_attribute_fails_gate(self):
        """§4.13: the reconciliation gate is load-bearing.

        Hiding any single required attribute makes it appear — this is exactly
        the ``AttributeError`` the gate must catch, so the positive
        "all provided" assertion fails for every member.
        """
        patcher = _env()
        try:
            harness = _Harness(self, _batch_ops_doc())
            config = harness.worker_config()
        finally:
            patcher.stop()
        for name in sorted(EXPECTED_CONSUMER_CONFIG_ATTRS):
            hidden = _AttributeHidden(config, {name})
            self.assertEqual(
                _missing_config_attrs(hidden, EXPECTED_CONSUMER_CONFIG_ATTRS),
                [name],
                msg=f"hiding {name!r} must be detected by the gate",
            )

    def test_frozen_attribute_set_matches_derived_batch_modules(self):
        """The v2 Worker facade contract is the derived batch-family union."""
        derived = _derive_config_consumer_attrs(_CRL_ROOT)
        batch_attrs: set[str] = set()
        for module in _BATCH_CONSUMER_MODULES:
            batch_attrs |= set(derived[module])
        self.assertEqual(batch_attrs, set(EXPECTED_CONSUMER_CONFIG_ATTRS))

    def test_control_shrinking_frozen_attribute_set_fails_gate(self):
        """§4.13: the frozen attribute set is not a dynamic count."""
        derived = _derive_config_consumer_attrs(_CRL_ROOT)
        batch_attrs: set[str] = set()
        for module in _BATCH_CONSUMER_MODULES:
            batch_attrs |= set(derived[module])
        reduced = set(EXPECTED_CONSUMER_CONFIG_ATTRS)
        reduced.discard("trusted_upstream_options_for_repository")
        self.assertNotEqual(batch_attrs, reduced)

    def test_frozen_read_only_attribute_set_matches_derived_consumers(self):
        """The read-only facade contract covers api.py + the batch family."""
        derived = _derive_config_consumer_attrs(_CRL_ROOT)
        read_only_attrs: set[str] = set()
        for module in _READ_ONLY_CONSUMER_MODULES:
            read_only_attrs |= set(derived[module])
        self.assertEqual(
            read_only_attrs, set(EXPECTED_READ_ONLY_FACADE_ATTRS))


# ---------------------------------------------------------------------------
# M1-F3 — upstream-origin gap is stable / non-fillable, never a crash
# ---------------------------------------------------------------------------

class UpstreamOriginGapTests(unittest.TestCase):
    def test_v2_no_upstream_surface_gap_is_stable_not_applicable(self):
        patcher = _env(
            CRL_VERIFIER_TOKEN=_VERIFIER_TOKEN,
            CRL_SIGNER_TOKEN=_SIGNER_TOKEN,
            TRIVY_SERVER_TOKEN=_TRIVY_TOKEN)
        try:
            harness = _Harness(self, _batch_ops_doc())
            artifact_id = harness.seed_scope_and_present_artifact()
            config = harness.worker_config()
        finally:
            patcher.stop()
        with open_connection(harness.db_path) as conn:
            snapshot = compute_artifact_eligibility(
                conn, config, harness.objects_dir, artifact_id)
        self.assertEqual(
            snapshot["gaps"]["upstreamOriginVerification"],
            {
                "status": "not_applicable",
                "originClass": None,
                "reason": "upstream_not_configured",
            },
        )
        verify_upstream = [
            op for op in snapshot["operations"]
            if op["operationType"] == "verify-upstream"
        ][0]
        self.assertFalse(verify_upstream["eligible"])

    def test_v2_facade_exposes_no_trusted_upstream_options(self):
        patcher = _env()
        try:
            harness = _Harness(self, _batch_ops_doc())
            config = harness.worker_config()
        finally:
            patcher.stop()
        self.assertEqual(
            config.trusted_upstream_options_for_repository(_URI), [])
        self.assertEqual(config.trusted_upstreams, [])
        self.assertEqual(config.trusted_vendors, [])


# ---------------------------------------------------------------------------
# M1-F3 / M1-F4 — v2 fill-gaps batch end-to-end
# ---------------------------------------------------------------------------

class V2FillGapsBatchEndToEndTests(unittest.TestCase):
    def _seed(self, raw: dict):
        patcher = _env(
            CRL_VERIFIER_TOKEN=_VERIFIER_TOKEN,
            CRL_SIGNER_TOKEN=_SIGNER_TOKEN,
            TRIVY_SERVER_TOKEN=_TRIVY_TOKEN)
        try:
            harness = _Harness(self, raw)
            artifact_id = harness.seed_scope_and_present_artifact()
            config = harness.worker_config()
        finally:
            patcher.stop()
        return harness, artifact_id, config

    def test_fill_gaps_plan_marks_upstream_gap_and_plans_steps(self):
        harness, artifact_id, config = self._seed(_batch_ops_doc())
        with open_connection(harness.db_path) as conn:
            plan = compute_batch_plan(
                conn, config, harness.objects_dir, "fill-gaps", [artifact_id])
        item = plan["items"][0]
        self.assertEqual(item["itemStatus"], ITEM_PLANNED)
        planned = {
            s["action"] for s in item["steps"] if s["status"] == STEP_PLANNED
        }
        self.assertIn("generate-artifact-sbom", planned)
        self.assertIn("scan-artifact-vulnerabilities", planned)
        # verify-upstream is never a batch step (design §15) — the upstream gap
        # is informational and explicitly non-fillable, not a silent omission.
        self.assertNotIn("verify-upstream", {s["action"] for s in item["steps"]})
        with open_connection(harness.db_path) as conn:
            snapshot = compute_artifact_eligibility(
                conn, config, harness.objects_dir, artifact_id)
        self.assertEqual(
            snapshot["gaps"]["upstreamOriginVerification"]["reason"],
            "upstream_not_configured")

    def test_v2_fill_gaps_batch_materializes_and_executes_parent(self):
        harness, artifact_id, config = self._seed(_batch_ops_doc())
        with open_connection(harness.db_path) as conn:
            plan = compute_batch_plan(
                conn, config, harness.objects_dir, "fill-gaps", [artifact_id])
            conn.execute("BEGIN IMMEDIATE")
            try:
                created = create_batch_and_parent(
                    conn, config=config, objects_dir=harness.objects_dir,
                    mode="fill-gaps", artifact_ids=[artifact_id],
                    plan_digest=plan["planDigest"],
                    idempotency_key="aeb-e2e-key", requested_by="test")
                conn.commit()
            except BaseException:
                conn.rollback()
                raise
        batch_id = created["batchId"]
        parent_id = created["operationId"]

        worker = Worker(config)
        exit_code = worker.run_once(operation_id=parent_id)

        self.assertEqual(exit_code, 0)
        parent = harness.operation(parent_id)
        self.assertEqual(parent["status"], "succeeded")
        batch = harness.batch(batch_id)
        self.assertNotEqual(batch["status"], "failed")
        self.assertIsNone(batch["error_code"])
        children = harness.child_operations(batch_id)
        self.assertTrue(children)
        self.assertTrue(
            {c["operation_type"] for c in children}
            <= {
                "generate-artifact-sbom",
                "scan-artifact-vulnerabilities",
                "attest-crl-observation",
                "verify-artifact",
            })
        # No external tool ran: no evidence projection was written.
        self.assertEqual(harness.evidence_records(), 0)

    def test_direct_materialize_does_not_crash_on_upstream_gap(self):
        harness, artifact_id, config = self._seed(_batch_ops_doc())
        with open_connection(harness.db_path) as conn:
            plan = compute_batch_plan(
                conn, config, harness.objects_dir, "fill-gaps", [artifact_id])
            conn.execute("BEGIN IMMEDIATE")
            try:
                created = create_batch_and_parent(
                    conn, config=config, objects_dir=harness.objects_dir,
                    mode="fill-gaps", artifact_ids=[artifact_id],
                    plan_digest=plan["planDigest"],
                    idempotency_key="aeb-direct-key", requested_by="test")
                conn.commit()
            except BaseException:
                conn.rollback()
                raise
        outcome = materialize_batch(
            harness.db_path, config, harness.objects_dir, created["batchId"])
        self.assertEqual(outcome["batchId"], created["batchId"])
        self.assertNotEqual(outcome["status"], "failed")


# ---------------------------------------------------------------------------
# M1-F4 — bounded, de-valued coordinator failure diagnostic
# ---------------------------------------------------------------------------

class BatchFailureDiagnosticTests(unittest.TestCase):
    def test_diagnostic_is_bounded_and_typed(self):
        exc = AttributeError("x" * 4096)
        diagnostic = batch_failure_diagnostic(exc)
        self.assertTrue(diagnostic.startswith("AttributeError: "))
        self.assertLessEqual(len(diagnostic), len("AttributeError: ") + 200)
        self.assertNotIn("\x00", diagnostic)

    def test_diagnostic_redacts_known_secret(self):
        secret = "super-secret-token-value"
        patcher = _env(CRL_VERIFIER_TOKEN=secret)
        try:
            harness = _Harness(self, _batch_ops_doc())
            config = harness.worker_config()
            diagnostic = batch_failure_diagnostic(
                RuntimeError(f"upstream call leaked {secret}"),
                config,
            )
        finally:
            patcher.stop()
        self.assertNotIn(secret, diagnostic)
        self.assertIn("***", diagnostic)
        self.assertTrue(diagnostic.startswith("RuntimeError: "))

    def test_diagnostic_redacts_short_secret_as_token(self):
        patcher = _env(CRL_SHORT_TOKEN="t")
        try:
            diagnostic = batch_failure_diagnostic(RuntimeError("token is t"))
        finally:
            patcher.stop()
        self.assertNotIn("is t", diagnostic)
        self.assertIn("token is ***", diagnostic)

    def test_diagnostic_redacts_adapter_selected_credential(self):
        password = "registry-password-value"
        raw = _batch_ops_doc()
        raw["adapters"][0]["registry_credential"] = {
            "type": "basic_env",
            "username_env": "CRL_IT_REG_USER",
            "password_env": "CRL_IT_REG_PASS",
        }
        patcher = _env(CRL_IT_REG_USER="robot", CRL_IT_REG_PASS=password)
        try:
            harness = _Harness(self, raw)
            config = harness.worker_config()
            diagnostic = batch_failure_diagnostic(
                RuntimeError(f"registry rejected {password}"), config)
        finally:
            patcher.stop()
        self.assertNotIn(password, diagnostic)
        self.assertIn("***", diagnostic)

    def test_handler_fallback_persists_typed_diagnostic(self):
        harness, artifact_id, config = self._seeded()
        batch_id, parent_id = self._queue_parent(harness, config, artifact_id)
        worker = Worker(config)
        with unittest.mock.patch(
                "crl.artifact_evidence_batch_coordinator.materialize_batch",
                side_effect=AttributeError(
                    "'ValidatedConfigDocument' object has no attribute "
                    "'trusted_upstream_options_for_repository'")):
            exit_code = worker.run_once(operation_id=parent_id)
        self.assertEqual(exit_code, 1)
        parent = harness.operation(parent_id)
        self.assertEqual(parent["status"], "failed")
        self.assertEqual(parent["error_code"], "batch_coordinator_error")
        self.assertIn("AttributeError", parent["error_message"])
        self.assertIn(
            "trusted_upstream_options_for_repository", parent["error_message"])
        self.assertEqual(parent["status_reason"], parent["error_message"].split(
            "failed: ", 1)[-1])

    def test_control_disabling_diagnostic_loses_attribution(self):
        """§4.13: without the diagnostic the attribution test must fail."""
        harness, artifact_id, config = self._seeded()
        _batch_id, parent_id = self._queue_parent(harness, config, artifact_id)
        worker = Worker(config)
        with unittest.mock.patch(
                "crl.artifact_evidence_batch_coordinator.materialize_batch",
                side_effect=AttributeError("boom")), \
                unittest.mock.patch(
                    "crl.artifact_evidence_batch_coordinator."
                    "batch_failure_diagnostic",
                    lambda exc, cfg=None: ""):
            worker.run_once(operation_id=parent_id)
        parent = harness.operation(parent_id)
        self.assertNotIn("AttributeError", parent["error_message"])

    def test_coordinator_tick_fail_batch_event_has_diagnostic(self):
        harness, artifact_id, config = self._seeded()
        batch_id, _parent_id = self._queue_parent(harness, config, artifact_id)
        with unittest.mock.patch(
                "crl.artifact_evidence_batch_coordinator.compute_batch_plan",
                side_effect=ValueError("planner exploded for " + ("z" * 500))):
            coordinator_tick(harness.db_path, config, harness.objects_dir)
        batch = harness.batch(batch_id)
        self.assertEqual(batch["status"], "failed")
        self.assertEqual(batch["error_code"], "batch_coordinator_error")
        messages = " ".join(e["message"] for e in harness.batch_events(batch_id))
        self.assertIn("ValueError", messages)
        self.assertLessEqual(len(messages), 4096)

    def test_worker_tick_fallback_emits_bounded_diagnostic(self):
        _harness, _artifact_id, config = self._seeded()
        worker = Worker(config)
        buffer = io.StringIO()
        with unittest.mock.patch(
                "crl.artifact_evidence_batch_coordinator.coordinator_tick",
                side_effect=AttributeError("tick exploded")), \
                contextlib.redirect_stderr(buffer):
            worker._reconcile_artifact_evidence_batches()
        captured = buffer.getvalue()
        self.assertIn("batch_coordinator_tick_error", captured)
        self.assertIn("AttributeError", captured)
        self.assertIn("batch_coordinator_error", captured)

    def test_diagnostic_redacts_unknown_credential_shapes(self):
        token_shape = "token=" + _UNKNOWN_TOKEN
        password_shape = "password:" + _UNKNOWN_PASSWORD
        diagnostic = batch_failure_diagnostic(
            RuntimeError(f"upstream failed {token_shape} {password_shape}"))
        self.assertNotIn(_UNKNOWN_TOKEN, diagnostic)
        self.assertNotIn(_UNKNOWN_PASSWORD, diagnostic)
        self.assertIn("token=***", diagnostic)
        self.assertIn("password:***", diagnostic)

    def test_diagnostic_redacts_authorization_bearer_and_userinfo(self):
        bearer = "Bearer " + _UNKNOWN_TOKEN
        userinfo = "https://robot:" + _UNKNOWN_PASSWORD + "@registry.internal/v2"
        diagnostic = batch_failure_diagnostic(
            RuntimeError(f"auth header {bearer} url {userinfo}"))
        self.assertNotIn(_UNKNOWN_TOKEN, diagnostic)
        self.assertNotIn(_UNKNOWN_PASSWORD, diagnostic)
        self.assertIn("Bearer ***", diagnostic)
        self.assertIn("https://***@", diagnostic)

    def test_diagnostic_fail_safe_on_throwing_secret_getter(self):
        class _ThrowingSecrets:
            @property
            def verifier_token(self):
                raise RuntimeError("getter boom")

            def __getattr__(self, name):
                raise RuntimeError(f"getattr boom: {name}")

        diagnostic = batch_failure_diagnostic(
            RuntimeError("failed token=" + _UNKNOWN_TOKEN), _ThrowingSecrets())
        self.assertTrue(diagnostic.startswith("RuntimeError: "))
        self.assertNotIn(_UNKNOWN_TOKEN, diagnostic)

    def test_diagnostic_redacts_secret_crossing_truncation_boundary(self):
        # A generic-shaped unknown secret whose value starts before the
        # 200-character truncation bound and extends past it.  Redaction runs
        # before truncation, so no whole or partial value can survive.
        secret = "BOUNDARY-SECRET-" + ("Z" * 120)
        message = "A" * 190 + " token=" + secret + " tail"
        diagnostic = batch_failure_diagnostic(RuntimeError(message))
        self.assertNotIn(secret, diagnostic)
        self.assertNotIn(secret[:12], diagnostic)
        self.assertIn("token=***", diagnostic)
        self.assertLessEqual(len(diagnostic), len(RuntimeError.__name__) + 2 + 200)

    def test_diagnostic_bounds_long_unicode_and_multiline(self):
        diagnostic = batch_failure_diagnostic(ValueError(("é😀\r\n" * 2000)))
        self.assertTrue(diagnostic.startswith("ValueError: "))
        self.assertNotIn("\r", diagnostic)
        self.assertNotIn("\n", diagnostic)
        self.assertLessEqual(len(diagnostic), len("ValueError: ") + 200)

    def test_diagnostic_never_raises_on_pathological_exception(self):
        class _BadStr(Exception):
            def __str__(self):
                raise RuntimeError("no str for you")

        diagnostic = batch_failure_diagnostic(_BadStr())
        self.assertEqual(diagnostic, "_BadStr")

    def test_unknown_shape_not_leaked_in_operation_or_events(self):
        harness, artifact_id, config = self._seeded()
        _batch_id, parent_id = self._queue_parent(harness, config, artifact_id)
        worker = Worker(config)
        message = (f"worker failed token={_UNKNOWN_TOKEN} "
                   f"password={_UNKNOWN_PASSWORD}")
        with unittest.mock.patch(
                "crl.artifact_evidence_batch_coordinator.materialize_batch",
                side_effect=RuntimeError(message)):
            worker.run_once(operation_id=parent_id)
        parent = harness.operation(parent_id)
        blob = " ".join([
            parent["error_message"] or "",
            parent["status_reason"] or "",
            harness.operation_event_blobs(parent_id),
        ])
        self.assertIn("RuntimeError", blob)
        self.assertNotIn(_UNKNOWN_TOKEN, blob)
        self.assertNotIn(_UNKNOWN_PASSWORD, blob)

    def test_unknown_shape_not_leaked_in_batch_event_or_stderr(self):
        harness, artifact_id, config = self._seeded()
        batch_id, _parent_id = self._queue_parent(
            harness, config, artifact_id)
        message = f"planner token={_UNKNOWN_TOKEN}"
        with unittest.mock.patch(
                "crl.artifact_evidence_batch_coordinator.compute_batch_plan",
                side_effect=ValueError(message)):
            coordinator_tick(harness.db_path, config, harness.objects_dir)
        events = " ".join(e["message"] for e in harness.batch_events(batch_id))
        self.assertIn("ValueError", events)
        self.assertNotIn(_UNKNOWN_TOKEN, events)

        worker = Worker(config)
        buffer = io.StringIO()
        with unittest.mock.patch(
                "crl.artifact_evidence_batch_coordinator.coordinator_tick",
                side_effect=ValueError(message)), \
                contextlib.redirect_stderr(buffer):
            worker._reconcile_artifact_evidence_batches()
        self.assertIn("ValueError", buffer.getvalue())
        self.assertNotIn(_UNKNOWN_TOKEN, buffer.getvalue())

    def test_control_disabling_redaction_leaks_secret(self):
        """§4.13: the diagnostic redaction is load-bearing.

        With shape and resolved-value redaction disabled the very same message
        leaks the canary, so the positive "not leaked" assertions would fail.
        """
        message = f"token={_UNKNOWN_TOKEN}"
        with unittest.mock.patch(
                "crl.artifact_evidence_batch_coordinator._redact_shapes",
                lambda text: text), \
                unittest.mock.patch(
                    "crl.artifact_evidence_batch_coordinator._redact_values",
                    lambda text, secrets: text):
            leaked = batch_failure_diagnostic(RuntimeError(message))
        self.assertIn(_UNKNOWN_TOKEN, leaked)

    def _seeded(self):
        patcher = _env(
            CRL_VERIFIER_TOKEN=_VERIFIER_TOKEN,
            CRL_SIGNER_TOKEN=_SIGNER_TOKEN,
            TRIVY_SERVER_TOKEN=_TRIVY_TOKEN)
        try:
            harness = _Harness(self, _batch_ops_doc())
            artifact_id = harness.seed_scope_and_present_artifact()
            config = harness.worker_config()
        finally:
            patcher.stop()
        return harness, artifact_id, config

    def _queue_parent(self, harness, config, artifact_id):
        with open_connection(harness.db_path) as conn:
            plan = compute_batch_plan(
                conn, config, harness.objects_dir, "fill-gaps", [artifact_id])
            conn.execute("BEGIN IMMEDIATE")
            try:
                created = create_batch_and_parent(
                    conn, config=config, objects_dir=harness.objects_dir,
                    mode="fill-gaps", artifact_ids=[artifact_id],
                    plan_digest=plan["planDigest"],
                    idempotency_key="aeb-diag-key", requested_by="test")
                conn.commit()
            except BaseException:
                conn.rollback()
                raise
        return created["batchId"], created["operationId"]


if __name__ == "__main__":
    unittest.main()
