"""v0.1 v2 trusted-upstream carrier — CE1..CE15 / I1..I5 regression suite.

Covers the v2 ``operations.trusted_upstreams`` declaration surface, the
``auth_realm_origin`` -> ``token_realm_origin`` rename (CR-F1), the required
``repositoryPath`` (CE15), the single upward condition gate (CE3), the U1
local-origin resolver, the Worker / read-only facade wiring and runtime gates,
the engine result classification (CE4/CE6) and the v1 parity anchors.

No external network: every fake registry binds 127.0.0.1 on an ephemeral port.
"""

from __future__ import annotations

import ast
import contextlib
import hashlib
import http.client
import json
import os
import sys
import tempfile
import threading
import unittest
import unittest.mock
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import crl
from crl import api_artifacts, api_operations
import crl.artifact_evidence_batch_coordinator as coordinator_module
import crl.config_facade as config_facade
import crl.worker as worker_module

from crl.api import _V2ReadOnlyConfig, create_server
from crl.config import Config, ConfigError
from crl.config_facade import (
    ConfigFacadeIncomplete,
    VERIFY_UPSTREAM_READ_ONLY_CONFIG_ATTRS,
    VERIFY_UPSTREAM_WORKER_CONFIG_ATTRS,
    require_config_facade,
)
from crl.config_v2 import (
    ConfigV2Error,
    _SECRET_KEY_MARKERS,
    _reject_secret_like_operations,
    validate_and_build_config_v2,
)
from crl.database import connect, migrate, open_connection
from crl.imports import _upsert_upstream_mirrored_origin
from crl.oci_transport import OciTransportError
from crl.operation_eligibility import compute_artifact_eligibility
from crl.operations.upstream_verifier import (
    ERROR_UPSTREAM_AUTH,
    ERROR_UPSTREAM_DIGEST_MISMATCH,
    ERROR_UPSTREAM_DIGEST_NOT_FOUND,
    verify_upstream_digest,
)
from crl.shared import stable_id
from crl.upstream_config import (
    origin_authority,
    resolve_fixed_harbor_origin,
    resolve_local_registry_origin,
)
from crl.worker import Worker, _V2WorkerConfig

_APP = "example.com/app"
_ADAPTER_ID = "oci.default"
_UPSTREAM_ID = "upstream-v1"
_ADMIN_TOKEN = "admin-token-value"
_MEDIA_MANIFEST = "application/vnd.oci.image.manifest.v1+json"
_DIGEST_HEX = "b" * 64
_DIGEST = "sha256:" + _DIGEST_HEX

_ENV_KEYS = (
    "CRL_REPOSITORY_SELECTION_OPERATIONS_ENABLED",
    "CRL_ADMIN_TOKEN",
    "CRL_VERIFIER_TOKEN",
    "CRL_SIGNER_TOKEN",
    "TRIVY_SERVER_TOKEN",
)


def _env(**values):
    patcher = unittest.mock.patch.dict(os.environ, values, clear=False)
    patcher.start()
    for key in _ENV_KEYS:
        if key not in values:
            os.environ.pop(key, None)
    return patcher


# ---------------------------------------------------------------------------
# F1 remediation — independent frozen contract expectations + mechanical
# consumer-read derivation.
#
# These frozen sets are stated independently of the production constants; the
# reconciliation gate asserts production == frozen AND production == the
# attrs mechanically read by the real verify-upstream consumers, so deleting,
# renaming or shrinking either production constant FAILS.
# ---------------------------------------------------------------------------

EXPECTED_VERIFY_UPSTREAM_WORKER_ATTRS = frozenset({
    "trusted_upstreams",
    "trusted_upstream_by_id",
    "trusted_upstream_base_url",
    "trusted_upstream_options_for_repository",
    "user_declared_upstreams_enabled",
    "local_registry_origin_for_repository",
    "evidence_max_manifest_bytes",
    "request_timeout_seconds",
    "ops_enabled",
    "ops_allowed_operation_types",
})

EXPECTED_VERIFY_UPSTREAM_READ_ONLY_ATTRS = frozenset({
    "trusted_upstreams",
    "trusted_upstream_options_for_repository",
    "user_declared_upstreams_enabled",
    "local_registry_origin_for_repository",
    "ops_enabled",
    "ops_allowed_operation_types",
})

# The verify-upstream consumer functions mechanically scanned.  The Worker
# contract is the union over the Worker handlers, the eligibility calculator
# and the create path; the read-only contract is the union over eligibility and
# the create path only.
_VERIFY_UPSTREAM_WORKER_CONSUMERS = {
    "api_operations.py": ("_create_operation",),
    "operation_eligibility.py": ("_verify_upstream", "_trusted_upstream_options"),
    "worker.py": ("_handle_verify_upstream", "_upstream_execution_snapshot"),
}
_VERIFY_UPSTREAM_READ_ONLY_CONSUMERS = {
    "api_operations.py": ("_create_operation",),
    "operation_eligibility.py": ("_verify_upstream", "_trusted_upstream_options"),
}

# Attributes read by ``_create_operation`` for EVERY operation type (shared
# ops_config, general creation gates and the v1 provider-legacy harbor_origin)
# and therefore outside the verify-upstream-specific contract.  Frozen: this
# residual may not grow silently; it is disjoint from both expected sets.
VERIFY_UPSTREAM_CREATE_PATH_NON_SPECIFIC_ATTRS = frozenset({
    "evidence_oci_repositories",
    "sync_applications",
    "ops_signing_enabled",
    "harbor_origin",
    "ops_operation_type_allowed",
    "ops_crl_observation_attestation_allowed",
})

_DICT_LIKE_METHODS = frozenset({"get", "keys", "items", "values"})


def _module_source(module: str) -> str:
    root = Path(crl.__file__).resolve().parent
    return (root / module).read_text(encoding="utf-8")


def _consumer_config_attrs_from_source(
    source: str, functions: tuple[str, ...],
) -> set[str]:
    """Derive the config attrs read by *functions* in *source* (pure AST)."""
    tree = ast.parse(source)
    found: set[str] = set()
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if node.name not in functions:
            continue
        receivers = {"config"}

        def is_receiver(candidate: ast.AST) -> bool:
            if isinstance(candidate, ast.Name):
                return candidate.id in receivers
            return (
                isinstance(candidate, ast.Attribute)
                and candidate.attr in ("config", "_config")
                and isinstance(candidate.value, ast.Name)
                and candidate.value.id == "self"
            )

        # O3: resolve re-aliases of a receiver, including ``c = self._config``
        # / ``c = config`` chains (fixed point).
        changed = True
        while changed:
            changed = False
            for sub in ast.walk(node):
                if not isinstance(sub, ast.Assign) or not is_receiver(sub.value):
                    continue
                for target in sub.targets:
                    if isinstance(target, ast.Name) and target.id not in receivers:
                        receivers.add(target.id)
                        changed = True

        for sub in ast.walk(node):
            if (isinstance(sub, ast.Attribute) and is_receiver(sub.value)
                    and not sub.attr.startswith("_")
                    and sub.attr not in _DICT_LIKE_METHODS):
                found.add(sub.attr)
            if (isinstance(sub, ast.Call) and isinstance(sub.func, ast.Name)
                    and sub.func.id == "getattr" and len(sub.args) >= 2
                    and is_receiver(sub.args[0])):
                descriptor = sub.args[1]
                if (isinstance(descriptor, ast.Constant)
                        and isinstance(descriptor.value, str)
                        and not descriptor.value.startswith("_")
                        and descriptor.value not in _DICT_LIKE_METHODS):
                    found.add(descriptor.value)
    return found


def _consumer_config_attrs(module: str, functions: tuple[str, ...]) -> set[str]:
    """Mechanically derive the config attrs read by *functions* in *module*.

    Pure AST: resolves a ``config`` parameter (and simple aliases) plus
    ``self.config`` / ``self._config`` on the handler/Worker receiver, and
    literal ``getattr(config, "<name>")`` descriptors.  Never imports or
    executes the consumer.
    """
    return _consumer_config_attrs_from_source(_module_source(module), functions)


def _derived_verify_upstream_attrs(
    consumers: dict[str, tuple[str, ...]],
) -> set[str]:
    derived: set[str] = set()
    for module, functions in consumers.items():
        derived |= _consumer_config_attrs(module, functions)
    return derived


def _reconcile_verify_upstream_facade_contract() -> None:
    """Three-way reconciliation of the verify-upstream facade contract.

    Raises ``AssertionError`` on any drift:
    - production constants == independent frozen expected sets;
    - the verify-upstream-specific subset mechanically read by the real
      consumers == the frozen Worker / read-only expected sets;
    - the create-path non-specific residual == the frozen declared set.
    """
    api_derived = _consumer_config_attrs("api_operations.py", ("_create_operation",))
    elig_derived = _consumer_config_attrs(
        "operation_eligibility.py", ("_verify_upstream", "_trusted_upstream_options"))
    worker_derived = _consumer_config_attrs(
        "worker.py", ("_handle_verify_upstream", "_upstream_execution_snapshot"))

    production_worker = frozenset(config_facade.VERIFY_UPSTREAM_WORKER_CONFIG_ATTRS)
    production_read_only = frozenset(
        config_facade.VERIFY_UPSTREAM_READ_ONLY_CONFIG_ATTRS)

    assert production_worker == EXPECTED_VERIFY_UPSTREAM_WORKER_ATTRS, (
        "VERIFY_UPSTREAM_WORKER_CONFIG_ATTRS differs from the frozen expected "
        f"set: missing={sorted(EXPECTED_VERIFY_UPSTREAM_WORKER_ATTRS - production_worker)} "
        f"extra={sorted(production_worker - EXPECTED_VERIFY_UPSTREAM_WORKER_ATTRS)}")
    assert production_read_only == EXPECTED_VERIFY_UPSTREAM_READ_ONLY_ATTRS, (
        "VERIFY_UPSTREAM_READ_ONLY_CONFIG_ATTRS differs from the frozen "
        f"expected set: missing={sorted(EXPECTED_VERIFY_UPSTREAM_READ_ONLY_ATTRS - production_read_only)} "
        f"extra={sorted(production_read_only - EXPECTED_VERIFY_UPSTREAM_READ_ONLY_ATTRS)}")

    derived_all = api_derived | elig_derived | worker_derived
    residual = derived_all - EXPECTED_VERIFY_UPSTREAM_WORKER_ATTRS
    assert residual == VERIFY_UPSTREAM_CREATE_PATH_NON_SPECIFIC_ATTRS, (
        "create-path non-specific residual differs from the frozen declared "
        f"set: missing={sorted(VERIFY_UPSTREAM_CREATE_PATH_NON_SPECIFIC_ATTRS - residual)} "
        f"extra={sorted(residual - VERIFY_UPSTREAM_CREATE_PATH_NON_SPECIFIC_ATTRS)}")
    assert not (VERIFY_UPSTREAM_CREATE_PATH_NON_SPECIFIC_ATTRS
                & EXPECTED_VERIFY_UPSTREAM_WORKER_ATTRS)

    derived_worker_specific = derived_all - residual
    derived_read_only_specific = (api_derived - residual) | elig_derived
    assert derived_worker_specific == EXPECTED_VERIFY_UPSTREAM_WORKER_ATTRS, (
        "mechanically derived Worker consumer set differs from the frozen "
        f"expected set: {sorted(derived_worker_specific ^ EXPECTED_VERIFY_UPSTREAM_WORKER_ATTRS)}")
    assert derived_read_only_specific == EXPECTED_VERIFY_UPSTREAM_READ_ONLY_ATTRS, (
        "mechanically derived read-only consumer set differs from the frozen "
        f"expected set: {sorted(derived_read_only_specific ^ EXPECTED_VERIFY_UPSTREAM_READ_ONLY_ATTRS)}")


# ---------------------------------------------------------------------------
# XR-F1 remediation — systematic enumeration of every
# ``except ConfigFacadeIncomplete`` handler that maps to the stable
# ``config_facade_incomplete`` code, across the production package.
#
# The enumeration is AST-derived (never a hard-coded location list); the frozen
# expected set + control registry make a new/removed mapping site fail the
# enumeration-completeness gate, and each registered site has a resident
# positive/negative control exercised through its real path.
# ---------------------------------------------------------------------------

_STABLE_MAPPING_MODULES = (
    *sorted(p.name for p in Path(crl.__file__).resolve().parent.glob("api*.py")),
    "worker.py",
    "artifact_evidence_batch_coordinator.py",
)

EXPECTED_STABLE_CODE_MAPPING_SITES = frozenset({
    ("api_artifacts.py", "_artifact_operation_eligibility", 0),
    ("api_operations.py", "_create_operation", 0),
    ("api_operations.py", "_create_operation", 1),
    ("api_operations.py", "_artifact_evidence_batches_preview", 0),
    ("api_operations.py", "_artifact_evidence_batches_preview", 1),
    ("api_operations.py", "_artifact_evidence_batches_create", 0),
    ("api_operations.py", "_artifact_evidence_batches_create", 1),
    ("worker.py", "__init__", 0),
    ("worker.py", "_execute", 0),
    ("worker.py", "_handle_complete_artifact_evidence_batch", 0),
    ("artifact_evidence_batch_coordinator.py", "coordinator_tick", 0),
})

_STABLE_MAPPING_SITE_LABELS = {
    ("api_artifacts.py", "_artifact_operation_eligibility", 0): "eligibility",
    ("api_operations.py", "_create_operation", 0): "create_early",
    ("api_operations.py", "_create_operation", 1): "create_depth",
    ("api_operations.py", "_artifact_evidence_batches_preview", 0): "batch_preview_early",
    ("api_operations.py", "_artifact_evidence_batches_preview", 1): "batch_preview_compute",
    ("api_operations.py", "_artifact_evidence_batches_create", 0): "batch_create_early",
    ("api_operations.py", "_artifact_evidence_batches_create", 1): "batch_create_compute",
    ("worker.py", "__init__", 0): "worker_startup",
    ("worker.py", "_execute", 0): "worker_execute",
    ("worker.py", "_handle_complete_artifact_evidence_batch", 0): "worker_batch_parent",
    ("artifact_evidence_batch_coordinator.py", "coordinator_tick", 0): "coordinator_tick",
}


def _enclosing_function(node: ast.AST, parent: dict[ast.AST, ast.AST]) -> str:
    current = node
    while current in parent:
        current = parent[current]
        if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return current.name
    return "<module>"


def _enumerate_stable_code_mapping_sites() -> frozenset[tuple[str, str, int]]:
    """AST-enumerate every ``except ConfigFacadeIncomplete`` handler.

    Returns ``(module, enclosing_function, ordinal)`` for each handler, where
    ``ordinal`` orders the handlers inside a function by source position.  The
    enumeration is location-driven, so adding/removing a mapping site changes
    the returned set and fails the completeness gate below.
    """
    sites: set[tuple[str, str, int]] = set()
    for module in _STABLE_MAPPING_MODULES:
        tree = ast.parse(_module_source(module))
        parent: dict[ast.AST, ast.AST] = {}
        for node in ast.walk(tree):
            for child in ast.iter_child_nodes(node):
                parent[child] = node
        by_function: dict[str, list[int]] = {}
        for node in ast.walk(tree):
            if not isinstance(node, ast.Try):
                continue
            if not any(
                    isinstance(handler.type, ast.Name)
                    and handler.type.id == "ConfigFacadeIncomplete"
                    for handler in node.handlers):
                continue
            by_function.setdefault(
                _enclosing_function(node, parent), []).append(node.lineno)
        for function, linenos in by_function.items():
            for ordinal, _lineno in enumerate(sorted(linenos)):
                sites.add((module, function, ordinal))
    return frozenset(sites)


def _counterfactual_disable_mapping(module, facade_class):
    """Return an ExitStack that faithfully disables one module's catch.

    The facade still raises the real ``ConfigFacadeIncomplete`` class captured
    before patching, while the module's ``ConfigFacadeIncomplete`` symbol (the
    one the ``except`` resolves to) is rewritten to ``RuntimeError`` — exactly
    the single-point mutation used by the cross-review.
    """
    real = module.ConfigFacadeIncomplete

    def _raise_real(_self, name):
        raise real(name)

    stack = contextlib.ExitStack()
    stack.enter_context(
        unittest.mock.patch.object(module, "ConfigFacadeIncomplete", RuntimeError))
    stack.enter_context(
        unittest.mock.patch.object(facade_class, "__getattr__", _raise_real))
    return stack, real


def _batch_raw_doc(port: int = 5999) -> dict:
    return _raw_doc(port=port, operations={
        "allowed_operation_types": [
            "generate-artifact-sbom",
            "scan-artifact-vulnerabilities",
            "attest-crl-observation",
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
    })


def _verify_api_setup(test):
    registry = _FakeRegistry()
    test.addCleanup(registry.close)
    port = registry.port
    digest_hex = registry.put("app", _manifest_body())
    repository_uri = f"oci://127.0.0.1:{port}/team/app"
    raw = _raw_doc(port=port, operations={
        "allowed_operation_types": ["verify-upstream"],
        "trusted_upstreams": [_upstream(registry=f"127.0.0.1:{port}")],
    })
    tmp = tempfile.TemporaryDirectory()
    test.addCleanup(tmp.cleanup)
    data_dir = os.path.join(tmp.name, "data")
    os.makedirs(data_dir, exist_ok=True)
    harness = _Harness(test, raw, data_dir)
    artifact_id = harness.seed(repository_uri, digest_hex)
    api = _ApiHarness(test, raw, data_dir)
    test.addCleanup(api.close)
    return registry, harness, api, artifact_id, repository_uri, digest_hex


def _batch_api_setup(test):
    raw = _batch_raw_doc()
    tmp = tempfile.TemporaryDirectory()
    test.addCleanup(tmp.cleanup)
    data_dir = os.path.join(tmp.name, "data")
    os.makedirs(data_dir, exist_ok=True)
    harness = _Harness(test, raw, data_dir)
    digest_hex = "b" * 64
    repository_uri = "oci://127.0.0.1:5999/team/app"
    artifact_id = harness.seed(repository_uri, digest_hex)
    # Establishment presence so the planner reaches the eligibility path (the
    # mapping sites under test live there) rather than short-circuiting.
    with open_connection(harness.db_path) as conn:
        conn.execute(
            "UPDATE artifacts SET last_seen_at = '2026-01-01T00:00:02+00:00' "
            "WHERE id = ?", (artifact_id,))
        conn.execute(
            "INSERT INTO repository_observations (id, repository_uri, "
            "adapter_id, observed_at, completeness, baseline_advancing, "
            "detail_code, source_operation_id) VALUES ('ro-1', ?, 'oci.default', "
            "'2026-01-01T00:00:01+00:00', 'complete', 1, NULL, 'op-seed')",
            (repository_uri,))
        conn.execute(
            "INSERT INTO tag_observations (id, repository_uri, tag, digest, "
            "observed_at, source_operation_id, source_run_id) VALUES "
            "('to-1', ?, 'latest', ?, '2026-01-01T00:00:01+00:00', "
            "'op-seed', 'ro-1')", (repository_uri, f"sha256:{digest_hex}"))
        conn.commit()
    api = _ApiHarness(test, raw, data_dir)
    test.addCleanup(api.close)
    return harness, api, artifact_id


def _adapter(registry_origin: str, *, adapter_id: str = _ADAPTER_ID,
             kind: str = "oci", implementation: str = "builtin.oci-distribution.v1"):
    return {
        "id": adapter_id,
        "implementation": implementation,
        "registry_origin": registry_origin,
        "allow_http": True,
        "registry_credential": {"type": "none"},
        "token_realms": [],
    }


def _raw_doc(*, port: int = 5999, upstream: dict | None = None,
             operations: dict | None = None,
             adapters: list | None = None) -> dict:
    doc = {
        "config_version": 2,
        "runtime": {
            "data_dir": "data", "listen_host": "127.0.0.1", "listen_port": 8080,
        },
        "limits": {
            "request_timeout_seconds": 5, "max_response_bytes": 1_048_576,
            "max_pages": 4, "page_size": 10, "max_attempts": 2,
        },
        "adapters": adapters if adapters is not None else [
            _adapter(f"http://127.0.0.1:{port}")],
        "applications": [{"slug": _APP}],
        "targets": [],
        "verification_policies": [],
    }
    if operations is not None:
        doc["operations"] = operations
    elif upstream is not None:
        doc["operations"] = {
            "allowed_operation_types": ["verify-upstream"],
            "trusted_upstreams": [upstream],
        }
    return doc


def _upstream(**overrides) -> dict:
    entry = {
        "id": _UPSTREAM_ID,
        "registry": "127.0.0.1:5999",
        "allow_http": True,
        "require_digest_match": True,
    }
    entry.update(overrides)
    return entry


def _hide_attr(obj, name):
    try:
        delattr(obj, name)
    except AttributeError:
        pass
    else:
        if not hasattr(obj, name):
            return obj

    def _missing(_self):
        raise AttributeError(name)

    obj.__class__ = type(
        f"_Hidden_{name}", (type(obj),), {name: property(_missing)})
    return obj


def _manifest_body() -> bytes:
    return json.dumps({
        "schemaVersion": 2,
        "mediaType": _MEDIA_MANIFEST,
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": f"sha256:{'0' * 64}", "size": 2,
        },
        "layers": [],
    }).encode()


class _FakeRegistry:
    """Minimal loopback OCI registry serving one manifest per repository."""

    def __init__(self) -> None:
        self._manifests: dict[str, tuple[bytes, str]] = {}
        self.requests: list[str] = []
        self.lock = threading.Lock()
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                outer._handle(self)

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._server.server_address[1]
        self.origin = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(
            target=lambda: self._server.serve_forever(poll_interval=0.02),
            daemon=True)
        self._thread.start()

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()

    def put(self, repository: str, body: bytes) -> str:
        digest_hex = hashlib.sha256(body).hexdigest()
        with self.lock:
            self._manifests[repository] = (body, f"sha256:{digest_hex}")
        return digest_hex

    def _handle(self, handler: BaseHTTPRequestHandler) -> None:
        path = handler.path
        with self.lock:
            self.requests.append(path)
        parts = path.split("/")
        if len(parts) >= 5 and parts[1] == "v2" and parts[-2] == "manifests":
            repository = "/".join(parts[2:-2])
            ref = parts[-1]
            with self.lock:
                entry = self._manifests.get(repository)
            if entry is not None and entry[1] == ref:
                body, _digest = entry
                handler.send_response(200)
                handler.send_header("Content-Type", _MEDIA_MANIFEST)
                handler.send_header("Docker-Content-Digest", entry[1])
                handler.send_header("Content-Length", str(len(body)))
                handler.end_headers()
                handler.wfile.write(body)
                return
        handler.send_response(404)
        handler.send_header("Content-Length", "0")
        handler.end_headers()


class _Harness:
    """A v2 doc + data dir + migrated DB (no HTTP server)."""

    def __init__(self, test: unittest.TestCase, raw: dict, data_dir: str | None = None):
        if data_dir is None:
            self._tmp = tempfile.TemporaryDirectory()
            test.addCleanup(self._tmp.cleanup)
            data_dir = os.path.join(self._tmp.name, "data")
        else:
            self._tmp = None
        self.data_dir = data_dir
        os.makedirs(self.data_dir, exist_ok=True)
        self.db_path = os.path.join(self.data_dir, "crl.db")
        self.objects_dir = os.path.join(self.data_dir, "objects")
        self.doc = validate_and_build_config_v2(raw)
        conn = connect(self.db_path)
        migrate(conn)
        conn.close()

    def worker_config(self) -> _V2WorkerConfig:
        return _V2WorkerConfig(
            self.doc, data_dir=self.data_dir, admin_token="",
            raw_config_sha256="a" * 64, raw_document={})

    def read_only_config(self) -> _V2ReadOnlyConfig:
        return _V2ReadOnlyConfig(
            self.doc, data_dir=self.data_dir, listen_host="127.0.0.1",
            listen_port=0)

    def seed(self, repository_uri: str, digest_hex: str) -> str:
        artifact_id = stable_id("art", f"{repository_uri}|{digest_hex}")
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
                (repository_uri, _ADAPTER_ID, _APP))
            conn.execute(
                "INSERT INTO artifacts (id, repository_uri, digest_algorithm, "
                "digest_hex, artifact_kind) VALUES (?, ?, 'sha256', ?, "
                "'ociImage')", (artifact_id, repository_uri, digest_hex))
            conn.commit()
        return artifact_id

    def operation_count(self) -> int:
        with open_connection(self.db_path) as conn:
            return conn.execute(
                "SELECT COUNT(*) AS n FROM operations").fetchone()["n"]


class _ApiHarness:
    """A live loopback API server bound to the v2 read-only facade."""

    def __init__(self, test: unittest.TestCase, raw: dict, data_dir: str):
        self.data_dir = data_dir
        self.doc = validate_and_build_config_v2(raw)
        patcher = _env(CRL_ADMIN_TOKEN=_ADMIN_TOKEN)
        try:
            self.config = _V2ReadOnlyConfig(
                self.doc, data_dir=data_dir, listen_host="127.0.0.1",
                listen_port=0)
        finally:
            patcher.stop()
        self.db_path = self.config.db_path
        from crl.api import _load_static_files
        _load_static_files()
        self.server = create_server(self.config, self.db_path)
        self._thread = threading.Thread(
            target=self.server.serve_forever, daemon=True)
        self._thread.start()
        self.host = "127.0.0.1"
        self.port = self.server.server_address[1]

    def close(self) -> None:
        try:
            self.server.shutdown()
            self.server.server_close()
        finally:
            self._thread.join(timeout=2)

    def post_operation(self, body: dict) -> tuple[int, dict]:
        return self.request("POST", "/api/v1/operations", body)

    def request(self, method: str, path: str,
                body: dict | None = None) -> tuple[int, dict]:
        conn = http.client.HTTPConnection(self.host, self.port, timeout=5)
        headers = {
            "Content-Type": "application/json",
            "X-CRL-Admin-Token": _ADMIN_TOKEN,
        }
        conn.request(
            method, path,
            body=json.dumps(body).encode() if body is not None else None,
            headers=headers)
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        parsed = {}
        if data:
            try:
                parsed = json.loads(data)
            except json.JSONDecodeError:
                parsed = {}
        return resp.status, parsed


def _post_body(artifact_id: str, repository_uri: str, digest: str, **extra) -> dict:
    body = {
        "operationType": "verify-upstream",
        "target": {
            "kind": "ociArtifact", "artifactId": artifact_id,
            "repositoryUri": repository_uri, "digest": digest,
        },
    }
    body.update(extra)
    return body


# ---------------------------------------------------------------------------
# I2 / CE3 / CE8..CE14 — v2 declaration surface (config parse)
# ---------------------------------------------------------------------------

class ConfigSurfaceTests(unittest.TestCase):
    def _parse_ops(self, operations: dict) -> dict:
        doc = validate_and_build_config_v2(_raw_doc(operations=operations))
        return doc.operations

    def test_minimal_registry_entry_is_accepted(self):
        ops = self._parse_ops({
            "allowed_operation_types": ["verify-upstream"],
            "trusted_upstreams": [_upstream()],
        })
        entry = ops.trusted_upstreams[0]
        self.assertEqual(entry["id"], _UPSTREAM_ID)
        self.assertEqual(entry["registry"], "127.0.0.1:5999")
        self.assertEqual(entry["mode"], "user-declared")
        self.assertTrue(entry["require_digest_match"])
        self.assertIsNone(entry["repository"])
        self.assertEqual(entry["allowed_target_repositories"], [])
        self.assertIsNone(entry["token_realm_origin"])
        self.assertEqual(len(entry["upstream_config_sha256"]), 64)

    def test_default_off_and_inert_entries(self):
        doc = validate_and_build_config_v2(_raw_doc())
        self.assertEqual(doc.operations.trusted_upstreams, ())
        self.assertFalse(doc.operations.declares_completion)
        # Entries without listing verify-upstream are inert and legal.
        ops = self._parse_ops({"trusted_upstreams": [_upstream()]})
        self.assertEqual(len(ops.trusted_upstreams), 1)
        self.assertNotIn("verify-upstream", ops.allowed_operation_types)

    def test_ce3_listing_without_registry_is_rejected(self):
        for entries in (None, []):
            with self.subTest(entries=entries):
                operations = {"allowed_operation_types": ["verify-upstream"]}
                if entries is not None:
                    operations["trusted_upstreams"] = entries
                with self.assertRaises(ConfigV2Error):
                    validate_and_build_config_v2(
                        _raw_doc(operations=operations))

    def test_ce3_control_removing_gate_accepts_the_document(self):
        """§4.13: the condition gate is load-bearing."""
        import crl.config_v2 as cv2
        raw = _raw_doc(operations={"allowed_operation_types": ["verify-upstream"]})
        with unittest.mock.patch.object(
                cv2, "_validate_operations_cross", lambda ops: None):
            doc = cv2.validate_and_build_config_v2(raw)
        self.assertIn("verify-upstream", doc.operations.allowed_operation_types)

    def test_ce8_require_digest_match_false_rejected(self):
        with self.assertRaises(ConfigV2Error):
            self._parse_ops({
                "allowed_operation_types": ["verify-upstream"],
                "trusted_upstreams": [_upstream(require_digest_match=False)],
            })

    def test_ce9_ce11_narrowing_and_fixed_fields_rejected(self):
        for field in ("allowed_target_repositories", "repository", "mode"):
            with self.subTest(field=field):
                entry = _upstream()
                if field == "allowed_target_repositories":
                    entry[field] = []
                elif field == "repository":
                    entry[field] = "library/python"
                else:
                    entry[field] = "fixed"
                with self.assertRaises(ConfigV2Error):
                    self._parse_ops({
                        "allowed_operation_types": ["verify-upstream"],
                        "trusted_upstreams": [entry],
                    })

    def test_unknown_entry_key_rejected(self):
        with self.assertRaises(ConfigV2Error):
            self._parse_ops({
                "allowed_operation_types": ["verify-upstream"],
                "trusted_upstreams": [_upstream(bogus=1)],
            })

    def test_ce12_legacy_mixing_is_rejected(self):
        raw = _raw_doc()
        raw["trusted_upstreams"] = [_upstream()]
        with self.assertRaises(ConfigV2Error):
            validate_and_build_config_v2(raw)
        raw = _raw_doc()
        raw["user_declared_upstreams_enabled"] = True
        with self.assertRaises(ConfigV2Error):
            validate_and_build_config_v2(raw)

    def test_ce14_v2_has_no_narrowing_and_no_target_not_allowed_surface(self):
        for field in ("allowed_target_repositories", "repository", "mode"):
            raw = _raw_doc(operations={
                "allowed_operation_types": ["verify-upstream"],
                "trusted_upstreams": [_upstream(**{field: [] if field ==
                    "allowed_target_repositories" else "x"})],
            })
            with self.subTest(field=field):
                with self.assertRaises(ConfigV2Error):
                    validate_and_build_config_v2(raw)

    def test_entry_count_bound(self):
        entries = [_upstream(id=f"u{i}") for i in range(101)]
        with self.assertRaises(ConfigV2Error):
            self._parse_ops({
                "allowed_operation_types": ["verify-upstream"],
                "trusted_upstreams": entries,
            })

    def test_repository_inference_only_strip_harbor_project(self):
        ops = self._parse_ops({
            "allowed_operation_types": ["verify-upstream"],
            "trusted_upstreams": [
                _upstream(repository_inference={"mode": "strip-harbor-project"})],
        })
        self.assertEqual(
            ops.trusted_upstreams[0]["repository_inference_mode"],
            "strip-harbor-project")
        with self.assertRaises(ConfigV2Error):
            self._parse_ops({
                "allowed_operation_types": ["verify-upstream"],
                "trusted_upstreams": [
                    _upstream(repository_inference={"mode": "regex"})],
            })


# ---------------------------------------------------------------------------
# CR-F1 — raw field rename + internal key parity (CE10)
# ---------------------------------------------------------------------------

class FieldRenameTests(unittest.TestCase):
    def test_six_raw_fields_parse(self):
        doc = validate_and_build_config_v2(_raw_doc(operations={
            "allowed_operation_types": ["verify-upstream"],
            "trusted_upstreams": [{
                "id": "u1", "registry": "127.0.0.1:5999",
                "allow_http": True, "require_digest_match": True,
                "auth_realm_origin": "http://127.0.0.1:5001",
                "repository_inference": {"mode": "strip-harbor-project"},
            }],
        }))
        entry = doc.operations.trusted_upstreams[0]
        self.assertEqual(entry["token_realm_origin"], "http://127.0.0.1:5001")
        self.assertNotIn("auth_realm_origin", entry)

    def test_raw_token_realm_origin_is_still_rejected(self):
        operations = {
            "allowed_operation_types": ["verify-upstream"],
            "trusted_upstreams": [_upstream(token_realm_origin="http://127.0.0.1:5001")],
        }
        with self.assertRaises(ConfigV2Error) as ctx:
            validate_and_build_config_v2(_raw_doc(operations=operations))
        self.assertIn("secret-like keys", str(ctx.exception))

    def test_secret_markers_and_scan_are_unchanged(self):
        self.assertEqual(_SECRET_KEY_MARKERS, (
            "password", "secret", "token", "credential", "authorization",
            "cookie", "apikey", "api_key",
        ))
        with self.assertRaises(ConfigV2Error):
            _reject_secret_like_operations(
                {"trusted_upstreams": [{"token_realm_origin": "x"}]},
                "operations")
        _reject_secret_like_operations(
            {"trusted_upstreams": [{"auth_realm_origin": "http://h:1"}]},
            "operations")

    def test_worker_read_point_uses_internal_key(self):
        harness = _Harness(self, _raw_doc(operations={
            "allowed_operation_types": ["verify-upstream"],
            "trusted_upstreams": [_upstream(
                auth_realm_origin="http://127.0.0.1:5001")],
        }))
        entry = harness.worker_config().trusted_upstreams[0]
        self.assertEqual(entry.get("token_realm_origin"),
                         "http://127.0.0.1:5001")
        self.assertEqual(entry["mode"], "user-declared")


# ---------------------------------------------------------------------------
# U1 — local origin resolver
# ---------------------------------------------------------------------------

class ResolverTests(unittest.TestCase):
    def _adapters(self):
        return [
            SimpleNamespace(kind="oci", registry_origin="http://h:5000"),
            SimpleNamespace(kind="harbor", registry_origin="http://h:5000"),
            SimpleNamespace(kind="oci", registry_origin=None),
        ]

    def test_exact_oci_match(self):
        self.assertEqual(
            resolve_local_registry_origin(
                self._adapters(), "oci://h:5000/team/app"),
            "http://h:5000")

    def test_harbor_is_excluded(self):
        adapters = [SimpleNamespace(kind="harbor", registry_origin="http://h:5000")]
        self.assertIsNone(
            resolve_local_registry_origin(adapters, "oci://h:5000/team/app"))

    def test_no_match_is_none(self):
        self.assertIsNone(
            resolve_local_registry_origin(
                self._adapters(), "oci://other:5000/team/app"))

    def test_ambiguous_distinct_origins_are_none(self):
        adapters = [
            SimpleNamespace(kind="oci", registry_origin="http://h:5000"),
            SimpleNamespace(kind="oci", registry_origin="https://h:5000"),
        ]
        self.assertIsNone(
            resolve_local_registry_origin(adapters, "oci://h:5000/team/app"))

    def test_duplicate_identical_origin_is_not_ambiguous(self):
        adapters = [
            SimpleNamespace(kind="oci", registry_origin="http://h:5000"),
            SimpleNamespace(kind="oci", registry_origin="http://h:5000"),
        ]
        self.assertEqual(
            resolve_local_registry_origin(adapters, "oci://h:5000/team/app"),
            "http://h:5000")

    def test_invalid_repository_uri_is_none(self):
        self.assertIsNone(
            resolve_local_registry_origin(self._adapters(), "https://h/team/app"))

    def test_non_canonical_origin_absent_is_none(self):
        adapters = [SimpleNamespace(kind="oci", registry_origin=None)]
        self.assertIsNone(
            resolve_local_registry_origin(adapters, "oci://h:5000/team/app"))

    def test_origin_authority_matches_v2_assembly_shape(self):
        self.assertEqual(origin_authority("http://127.0.0.1:5000"), "127.0.0.1:5000")
        self.assertEqual(origin_authority("https://harbor.crl:5080"), "harbor.crl:5080")

    def test_ce13_unmatched_origin_yields_unavailable_inference(self):
        """CE13: an unmatched local origin -> unavailable, never a guess."""
        raw = _raw_doc(operations={
            "allowed_operation_types": ["verify-upstream"],
            "trusted_upstreams": [_upstream()],
        })
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        data_dir = os.path.join(tmp.name, "data")
        os.makedirs(data_dir, exist_ok=True)
        harness = _Harness(self, raw, data_dir)
        # Artifact authority (127.0.0.1:6001) matches no configured adapter.
        artifact_id = harness.seed("oci://127.0.0.1:6001/team/app", _DIGEST_HEX)
        config = harness.read_only_config()
        with open_connection(harness.db_path) as conn:
            snapshot = compute_artifact_eligibility(
                conn, config, harness.objects_dir, artifact_id)
        verify = [o for o in snapshot["operations"]
                  if o["operationType"] == "verify-upstream"][0]
        self.assertIsNone(verify.get("defaultRepositoryPath"))
        self.assertEqual(
            verify["repositoryInference"]["status"], "unavailable")
        self.assertEqual(
            verify["repositoryInference"]["reasonCode"],
            "repository_inference_unavailable")


# ---------------------------------------------------------------------------
# Facade wiring (I3 / I5)
# ---------------------------------------------------------------------------

class FacadeTests(unittest.TestCase):
    def _harness(self):
        return _Harness(self, _raw_doc(operations={
            "allowed_operation_types": ["verify-upstream"],
            "trusted_upstreams": [_upstream(auth_realm_origin="http://127.0.0.1:5001")],
        }))

    def test_worker_facade_surface(self):
        config = self._harness().worker_config()
        self.assertEqual(len(config.trusted_upstreams), 1)
        self.assertTrue(config.user_declared_upstreams_enabled)
        entry = config.trusted_upstream_by_id(_UPSTREAM_ID)
        self.assertIsNotNone(entry)
        self.assertIsNone(config.trusted_upstream_by_id("unknown"))
        self.assertEqual(
            config.trusted_upstream_base_url(entry), "http://127.0.0.1:5999")
        self.assertEqual(
            config.trusted_upstream_options_for_repository("oci://x/y"), list(
                config.trusted_upstreams))
        self.assertEqual(
            config.local_registry_origin_for_repository(
                "oci://127.0.0.1:5999/team/app"),
            "http://127.0.0.1:5999")
        self.assertEqual(config.evidence_max_manifest_bytes, 1_048_576)
        require_config_facade(config, VERIFY_UPSTREAM_WORKER_CONFIG_ATTRS)

    def test_read_only_facade_surface(self):
        config = self._harness().read_only_config()
        self.assertEqual(len(config.trusted_upstreams), 1)
        self.assertTrue(config.user_declared_upstreams_enabled)
        self.assertEqual(
            config.local_registry_origin_for_repository(
                "oci://127.0.0.1:5999/team/app"),
            "http://127.0.0.1:5999")
        require_config_facade(config, VERIFY_UPSTREAM_READ_ONLY_CONFIG_ATTRS)

    def test_options_expose_all_entries_without_narrowing(self):
        config = self._harness().worker_config()
        options = config.trusted_upstream_options_for_repository(
            "oci://somewhere-else/other")
        self.assertEqual([o["id"] for o in options], [_UPSTREAM_ID])
        self.assertEqual(options[0]["mode"], "user-declared")


class FacadeGateTests(unittest.TestCase):
    def _raw(self):
        return _raw_doc(operations={
            "allowed_operation_types": ["verify-upstream"],
            "trusted_upstreams": [_upstream()],
        })

    def test_worker_startup_fails_closed_for_every_required_attr(self):
        for name in sorted(EXPECTED_VERIFY_UPSTREAM_WORKER_ATTRS):
            with self.subTest(attribute=name):
                harness = _Harness(self, self._raw())
                config = _hide_attr(harness.worker_config(), name)
                with self.assertRaises(ConfigError) as ctx:
                    Worker(config)
                self.assertIn("config_facade_incomplete", str(ctx.exception))
                self.assertIn(name, str(ctx.exception))

    def test_worker_startup_control_without_gate(self):
        harness = _Harness(self, self._raw())
        with unittest.mock.patch("crl.worker.require_config_facade",
                                 lambda *a, **k: None):
            Worker(harness.worker_config())

    def test_worker_use_point_gate_fails_closed(self):
        harness = _Harness(self, self._raw())
        worker = Worker(harness.worker_config())
        _hide_attr(worker._config, "local_registry_origin_for_repository")
        with self.assertRaises(ConfigFacadeIncomplete):
            worker._handle_verify_upstream({
                "target_uri": "oci://127.0.0.1:5999/team/app",
                "target_digest": _DIGEST,
            })

    def test_read_only_contract_fails_closed_for_every_required_attr(self):
        for name in sorted(EXPECTED_VERIFY_UPSTREAM_READ_ONLY_ATTRS):
            with self.subTest(attribute=name):
                harness = _Harness(self, self._raw())
                config = _hide_attr(harness.read_only_config(), name)
                with self.assertRaises(ConfigFacadeIncomplete):
                    require_config_facade(
                        config, VERIFY_UPSTREAM_READ_ONLY_CONFIG_ATTRS)


class VerifyUpstreamFacadeContractTests(unittest.TestCase):
    """F1 remediation: independent frozen sets + mechanical consumer reads."""

    def test_production_constants_equal_independent_frozen_expected(self):
        self.assertEqual(
            set(config_facade.VERIFY_UPSTREAM_WORKER_CONFIG_ATTRS),
            set(EXPECTED_VERIFY_UPSTREAM_WORKER_ATTRS))
        self.assertEqual(
            set(config_facade.VERIFY_UPSTREAM_READ_ONLY_CONFIG_ATTRS),
            set(EXPECTED_VERIFY_UPSTREAM_READ_ONLY_ATTRS))

    def test_derived_consumer_attrs_reconcile_three_ways(self):
        _reconcile_verify_upstream_facade_contract()

    def test_derivation_covers_every_expected_member(self):
        for consumers, expected in (
            (_VERIFY_UPSTREAM_WORKER_CONSUMERS,
             EXPECTED_VERIFY_UPSTREAM_WORKER_ATTRS),
            (_VERIFY_UPSTREAM_READ_ONLY_CONSUMERS,
             EXPECTED_VERIFY_UPSTREAM_READ_ONLY_ATTRS),
        ):
            with self.subTest(consumers=tuple(consumers)):
                derived = _derived_verify_upstream_attrs(consumers)
                specific = derived - VERIFY_UPSTREAM_CREATE_PATH_NON_SPECIFIC_ATTRS
                self.assertEqual(specific, set(expected),
                                 f"consumers {consumers} missing "
                                 f"{sorted(expected - specific)}")

    def test_control_removing_any_expected_member_fails_reconciliation(self):
        for attr_set in (
            (EXPECTED_VERIFY_UPSTREAM_WORKER_ATTRS,
             "VERIFY_UPSTREAM_WORKER_CONFIG_ATTRS"),
            (EXPECTED_VERIFY_UPSTREAM_READ_ONLY_ATTRS,
             "VERIFY_UPSTREAM_READ_ONLY_CONFIG_ATTRS"),
        ):
            expected, production_name = attr_set
            for name in sorted(expected):
                with self.subTest(constant=production_name, removed=name):
                    shrunk = frozenset(expected - {name})
                    with unittest.mock.patch.object(
                            config_facade, production_name, shrunk):
                        with self.assertRaises(AssertionError):
                            _reconcile_verify_upstream_facade_contract()

    def test_control_adding_unknown_member_fails_reconciliation(self):
        for attr_set in (
            (EXPECTED_VERIFY_UPSTREAM_WORKER_ATTRS,
             "VERIFY_UPSTREAM_WORKER_CONFIG_ATTRS"),
            (EXPECTED_VERIFY_UPSTREAM_READ_ONLY_ATTRS,
             "VERIFY_UPSTREAM_READ_ONLY_CONFIG_ATTRS"),
        ):
            expected, production_name = attr_set
            expanded = frozenset(expected | {"audit_not_a_consumer"})
            with self.subTest(constant=production_name):
                with unittest.mock.patch.object(
                        config_facade, production_name, expanded):
                    with self.assertRaises(AssertionError):
                        _reconcile_verify_upstream_facade_contract()

    def test_control_shrinking_declared_residual_fails_reconciliation(self):
        smaller = frozenset(
            VERIFY_UPSTREAM_CREATE_PATH_NON_SPECIFIC_ATTRS - {"harbor_origin"})
        with unittest.mock.patch.object(
                sys.modules[__name__],
                "VERIFY_UPSTREAM_CREATE_PATH_NON_SPECIFIC_ATTRS", smaller):
            with self.assertRaises(AssertionError):
                _reconcile_verify_upstream_facade_contract()

    def test_derivation_reads_real_code_not_a_hardcoded_list(self):
        source = (
            "def _create_operation(self, body):\n"
            "    return self.config.audit_new_attr\n")
        self.assertEqual(
            _consumer_config_attrs_from_source(source, ("_create_operation",)),
            {"audit_new_attr"})
        alias_source = (
            "def _verify_upstream(config, repository_uri):\n"
            "    c = config\n"
            "    return c.audit_alias_attr\n")
        self.assertEqual(
            _consumer_config_attrs_from_source(
                alias_source, ("_verify_upstream",)),
            {"audit_alias_attr"})

    def test_residual_members_are_real_read_only_facade_surfaces(self):
        harness = _Harness(self, _raw_doc(operations={
            "allowed_operation_types": ["verify-upstream"],
            "trusted_upstreams": [_upstream()],
        }))
        config = harness.read_only_config()
        for member in sorted(VERIFY_UPSTREAM_CREATE_PATH_NON_SPECIFIC_ATTRS):
            with self.subTest(member=member):
                self.assertTrue(
                    hasattr(config, member),
                    f"declared residual member {member!r} is not a facade surface")

    # -- real-path depth mapping / hidden-member regressions -----------------

    def _post_setup(self):
        return _verify_api_setup(self)

    def test_hidden_user_declared_gate_real_post_is_stable_500(self):
        registry, harness, api, artifact_id, uri, digest_hex = self._post_setup()
        _hide_attr(api.config, "user_declared_upstreams_enabled")
        before = harness.operation_count()
        status, parsed = api.post_operation(_post_body(
            artifact_id, uri, f"sha256:{digest_hex}",
            upstreamId=_UPSTREAM_ID, repositoryPath="app"))
        self.assertEqual(status, 500)
        self.assertEqual(parsed["error"]["code"], "config_facade_incomplete")
        self.assertEqual(harness.operation_count(), before)
        self.assertEqual(registry.requests, [])

    def test_f1_bypass_shrunk_set_direct_read_maps_to_stable_500(self):
        """F1-R2: attack the binding ``crl.api`` actually reads.

        The early gate is (illegally) bypassed by shrinking
        ``crl.api_operations.VERIFY_UPSTREAM_READ_ONLY_CONFIG_ATTRS`` and hiding the
        attribute; the later direct ``ops_config`` read must still converge to
        the stable ``config_facade_incomplete`` 500 via the depth mapping, and
        the test proves the early gate could not have produced it.
        """
        registry, harness, api, artifact_id, uri, digest_hex = self._post_setup()
        _hide_attr(api.config, "user_declared_upstreams_enabled")
        shrunk = frozenset(
            api_operations.VERIFY_UPSTREAM_READ_ONLY_CONFIG_ATTRS
            - {"user_declared_upstreams_enabled"})
        self.assertNotIn("user_declared_upstreams_enabled", shrunk)
        gate_calls: list[frozenset[str]] = []
        real_require = api_operations.require_config_facade

        def recording_require(*args, **kwargs):
            if len(args) >= 2:
                gate_calls.append(frozenset(args[1]))
            elif "required" in kwargs:
                gate_calls.append(frozenset(kwargs["required"]))
            return real_require(*args, **kwargs)

        with unittest.mock.patch.object(
                api_operations, "VERIFY_UPSTREAM_READ_ONLY_CONFIG_ATTRS", shrunk), \
                unittest.mock.patch.object(
                    api_operations, "require_config_facade", recording_require):
            status, parsed = api.post_operation(_post_body(
                artifact_id, uri, f"sha256:{digest_hex}",
                upstreamId=_UPSTREAM_ID, repositoryPath="app"))

        # Every gate invocation used a required set without the hidden attr, so
        # no gate could have caught it: the stable rejection came from the
        # later direct read through the depth mapping at crl/api_operations.py.
        self.assertTrue(gate_calls)
        self.assertTrue(
            all("user_declared_upstreams_enabled" not in required
                for required in gate_calls),
            msg=f"a gate still contained the hidden attr: {gate_calls}")
        self.assertEqual(status, 500)
        self.assertEqual(parsed["error"]["code"], "config_facade_incomplete")
        self.assertEqual(harness.operation_count(), 1)  # only the seed row
        self.assertEqual(registry.requests, [])

    def test_control_removing_depth_mapping_loses_stable_code(self):
        """F1-R2 falsifiable control: rewrite the depth-mapping catch class.

        Faithful counterfactual of audit-r2: the facade still raises the real
        ``ConfigFacadeIncomplete`` (captured before patching), while the
        ``except ConfigFacadeIncomplete`` in ``crl.api`` now resolves to an
        unrelated class — exactly "rewrite the mapping to ``except
        RuntimeError``".  The same bypass then degrades to ``500
        internal_error``, so the resident positive test above is falsifiable.
        """
        registry, harness, api, artifact_id, uri, digest_hex = self._post_setup()
        _hide_attr(api.config, "user_declared_upstreams_enabled")
        shrunk = frozenset(
            api_operations.VERIFY_UPSTREAM_READ_ONLY_CONFIG_ATTRS
            - {"user_declared_upstreams_enabled"})
        real_incomplete = api_operations.ConfigFacadeIncomplete

        def _raise_real_config_facade_incomplete(_self, name):
            raise real_incomplete(name)

        with unittest.mock.patch.object(
                api_operations, "VERIFY_UPSTREAM_READ_ONLY_CONFIG_ATTRS", shrunk), \
                unittest.mock.patch.object(
                    api_operations, "ConfigFacadeIncomplete", RuntimeError), \
                unittest.mock.patch.object(
                    _V2ReadOnlyConfig, "__getattr__",
                    _raise_real_config_facade_incomplete):
            status, parsed = api.post_operation(_post_body(
                artifact_id, uri, f"sha256:{digest_hex}",
                upstreamId=_UPSTREAM_ID, repositoryPath="app"))

        self.assertEqual(status, 500)
        self.assertNotEqual(parsed["error"]["code"], "config_facade_incomplete")
        self.assertEqual(harness.operation_count(), 1)
        self.assertEqual(registry.requests, [])

    def test_worker_only_attrs_hidden_run_once_terminal_stable(self):
        """F1-R2: attack the binding ``crl.worker`` actually reads.

        The verify-upstream use-point gate is bypassed by shrinking
        ``crl.worker.VERIFY_UPSTREAM_WORKER_CONFIG_ATTRS`` and hiding the
        attribute; the later handler read must still converge to the stable
        ``config_facade_incomplete`` terminal via ``_execute``'s catch.
        """
        for name in ("trusted_upstream_by_id", "trusted_upstream_base_url",
                     "evidence_max_manifest_bytes"):
            with self.subTest(attribute=name):
                registry, harness, api, artifact_id, uri, digest_hex = \
                    self._post_setup()
                status, parsed = api.post_operation(_post_body(
                    artifact_id, uri, f"sha256:{digest_hex}",
                    upstreamId=_UPSTREAM_ID, repositoryPath="app"))
                self.assertEqual(status, 201)
                operation_id = parsed["id"]

                patcher = _env()
                try:
                    config = harness.worker_config()
                    worker = Worker(config)
                finally:
                    patcher.stop()
                _hide_attr(worker._config, name)
                shrunk = frozenset(
                    worker_module.VERIFY_UPSTREAM_WORKER_CONFIG_ATTRS - {name})
                gate_calls: list[frozenset[str]] = []
                real_require = worker_module.require_config_facade

                def recording_require(*args, **kwargs):
                    if len(args) >= 2:
                        gate_calls.append(frozenset(args[1]))
                    elif "required" in kwargs:
                        gate_calls.append(frozenset(kwargs["required"]))
                    return real_require(*args, **kwargs)

                with unittest.mock.patch.object(
                        worker_module, "VERIFY_UPSTREAM_WORKER_CONFIG_ATTRS",
                        shrunk), unittest.mock.patch.object(
                            worker_module, "require_config_facade",
                            recording_require):
                    exit_code = worker.run_once(operation_id=operation_id)
                self.assertEqual(exit_code, 1)
                self.assertTrue(gate_calls)
                self.assertTrue(
                    all(name not in required for required in gate_calls),
                    msg=f"a gate still contained the hidden attr: {gate_calls}")
                with open_connection(harness.db_path) as conn:
                    row = conn.execute(
                        "SELECT status, error_code FROM operations WHERE id = ?",
                        (operation_id,)).fetchone()
                self.assertEqual(row["status"], "failed")
                self.assertEqual(row["error_code"], "config_facade_incomplete")
                self.assertEqual(registry.requests, [])

    def test_control_worker_depth_mapping_removed_loses_stable_code(self):
        """F1-R2 falsifiable control for the Worker terminal mapping."""
        registry, harness, api, artifact_id, uri, digest_hex = self._post_setup()
        status, parsed = api.post_operation(_post_body(
            artifact_id, uri, f"sha256:{digest_hex}",
            upstreamId=_UPSTREAM_ID, repositoryPath="app"))
        self.assertEqual(status, 201)
        operation_id = parsed["id"]
        patcher = _env()
        try:
            worker = Worker(harness.worker_config())
        finally:
            patcher.stop()
        name = "trusted_upstream_by_id"
        _hide_attr(worker._config, name)
        shrunk = frozenset(
            worker_module.VERIFY_UPSTREAM_WORKER_CONFIG_ATTRS - {name})
        real_incomplete = worker_module.ConfigFacadeIncomplete

        def _raise_real_config_facade_incomplete(_self, attr):
            raise real_incomplete(attr)

        with unittest.mock.patch.object(
                worker_module, "VERIFY_UPSTREAM_WORKER_CONFIG_ATTRS", shrunk), \
                unittest.mock.patch.object(
                    worker_module, "ConfigFacadeIncomplete", RuntimeError), \
                unittest.mock.patch.object(
                    worker_module._V2WorkerConfig, "__getattr__",
                    _raise_real_config_facade_incomplete):
            exit_code = worker.run_once(operation_id=operation_id)
        self.assertEqual(exit_code, 1)
        with open_connection(harness.db_path) as conn:
            row = conn.execute(
                "SELECT status, error_code FROM operations WHERE id = ?",
                (operation_id,)).fetchone()
        self.assertEqual(row["status"], "failed")
        self.assertNotEqual(row["error_code"], "config_facade_incomplete")
        self.assertEqual(row["error_code"], "worker_execution_error")
        self.assertEqual(registry.requests, [])

    def test_worker_only_attrs_hidden_startup_stable_config_error(self):
        for name in ("trusted_upstream_by_id", "trusted_upstream_base_url",
                     "evidence_max_manifest_bytes"):
            with self.subTest(attribute=name):
                harness = _Harness(self, _raw_doc(operations={
                    "allowed_operation_types": ["verify-upstream"],
                    "trusted_upstreams": [_upstream()],
                }))
                config = _hide_attr(harness.worker_config(), name)
                with self.assertRaises(ConfigError) as ctx:
                    Worker(config)
                self.assertIn("config_facade_incomplete", str(ctx.exception))
                self.assertIn(name, str(ctx.exception))


# ---------------------------------------------------------------------------
# XR-F1 — systematic stable-code mapping enumeration + per-site controls
# ---------------------------------------------------------------------------

class FacadeStableMappingEnumerationTests(unittest.TestCase):
    """Every stable-code mapping site is enumerated and independently controlled."""

    def test_enumeration_matches_frozen_expected_by_ast(self):
        self.assertEqual(
            _enumerate_stable_code_mapping_sites(),
            EXPECTED_STABLE_CODE_MAPPING_SITES,
            "AST enumeration of `except ConfigFacadeIncomplete` sites differs "
            "from the frozen expected set; register/remove a control when a "
            "mapping site is added or removed")

    def test_every_enumerated_site_is_registered(self):
        self.assertEqual(
            set(_STABLE_MAPPING_SITE_LABELS), set(EXPECTED_STABLE_CODE_MAPPING_SITES))

    def test_registered_controls_exist_for_every_site(self):
        for site in sorted(EXPECTED_STABLE_CODE_MAPPING_SITES):
            label = _STABLE_MAPPING_SITE_LABELS[site]
            with self.subTest(site=site):
                self.assertTrue(
                    callable(getattr(self, f"_positive_{label}", None)),
                    f"missing positive control for {site}")
                self.assertTrue(
                    callable(getattr(self, f"_negative_{label}", None)),
                    f"missing negative control for {site}")

    def test_all_positive_controls(self):
        for site in sorted(EXPECTED_STABLE_CODE_MAPPING_SITES):
            with self.subTest(site=site):
                getattr(
                    self, f"_positive_{_STABLE_MAPPING_SITE_LABELS[site]}")()

    def test_all_negative_controls(self):
        for site in sorted(EXPECTED_STABLE_CODE_MAPPING_SITES):
            with self.subTest(site=site):
                getattr(
                    self, f"_negative_{_STABLE_MAPPING_SITE_LABELS[site]}")()
        self.assertEqual(
            _enumerate_stable_code_mapping_sites(),
            EXPECTED_STABLE_CODE_MAPPING_SITES)

    def test_enumeration_gate_fails_on_removed_site(self):
        """A removed/added mapping site changes the AST set (self-check)."""
        shrunk = frozenset(EXPECTED_STABLE_CODE_MAPPING_SITES - {
            ("api_artifacts.py", "_artifact_operation_eligibility", 0)})
        self.assertNotEqual(_enumerate_stable_code_mapping_sites(), shrunk)

    # -- O1: read-only facade declaration reconciled to the runtime gates ----

    def test_read_only_contract_declaration_matches_runtime_gates(self):
        declared = set(_V2ReadOnlyConfig.CONFIG_FACADE_CONTRACT_ATTRS)
        runtime = set(config_facade.READ_ONLY_BATCH_CONFIG_ATTRS) | set(
            config_facade.VERIFY_UPSTREAM_READ_ONLY_CONFIG_ATTRS)
        self.assertEqual(declared, runtime)
        harness = _Harness(self, _raw_doc(operations={
            "allowed_operation_types": ["verify-upstream"],
            "trusted_upstreams": [_upstream()],
        }))
        config = harness.read_only_config()
        for member in sorted(declared):
            with self.subTest(member=member):
                self.assertTrue(hasattr(config, member),
                                f"declared {member!r} is not provided by the facade")

    # -- O2: terminal recheck reads are covered by the use-point contract ----

    def test_terminal_recheck_reads_subset_of_use_point_contract(self):
        terminal_reads = _consumer_config_attrs(
            "worker.py", ("_upstream_execution_snapshot",))
        self.assertTrue(terminal_reads)
        self.assertTrue(
            terminal_reads <= set(config_facade.VERIFY_UPSTREAM_WORKER_CONFIG_ATTRS),
            "terminal recheck reads are not guaranteed by the verify-upstream "
            f"use-point gate: {sorted(terminal_reads - set(config_facade.VERIFY_UPSTREAM_WORKER_CONFIG_ATTRS))}")
        # The use-point gate is on the same immutable facade that the terminal
        # recheck re-reads, so the unreachable mapping is a latent
        # defence-in-depth gap only (registered, not a live hole).
        self.assertIn("trusted_upstream_by_id", terminal_reads)

    # -- O3: AST derivation resolves self._config re-aliases -----------------

    def test_derivation_resolves_self_config_realias(self):
        source = (
            "def _upstream_execution_snapshot(self):\n"
            "    c = self._config\n"
            "    return c.audit_realias_attr\n")
        self.assertEqual(
            _consumer_config_attrs_from_source(
                source, ("_upstream_execution_snapshot",)),
            {"audit_realias_attr"})

    # -- O4: the early gate is redundant with, and complemented by, the catch -

    def test_early_gate_redundant_with_depth_mapping(self):
        """Disabling the create early gate still yields the stable code via the
        depth mapping (intentional defence in depth, not dead code)."""
        registry, harness, api, artifact_id, uri, digest_hex = _verify_api_setup(self)
        _hide_attr(api.config, "user_declared_upstreams_enabled")
        with unittest.mock.patch.object(
                api_operations, "require_config_facade",
                lambda *args, **kwargs: None):
            status, parsed = api.post_operation(_post_body(
                artifact_id, uri, f"sha256:{digest_hex}",
                upstreamId=_UPSTREAM_ID, repositoryPath="app"))
        self.assertEqual(status, 500)
        self.assertEqual(parsed["error"]["code"], "config_facade_incomplete")
        self.assertEqual(harness.operation_count(), 1)
        self.assertEqual(registry.requests, [])

    # -- per-site positive controls -----------------------------------------

    def _assert_stable(self, status, parsed):
        self.assertEqual(status, 500)
        self.assertEqual(
            parsed["error"]["code"],
            config_facade.CONFIG_FACADE_INCOMPLETE_CODE)

    def _assert_not_stable(self, status, parsed):
        self.assertNotEqual(
            parsed.get("error", {}).get("code"),
            config_facade.CONFIG_FACADE_INCOMPLETE_CODE)

    def _positive_eligibility(self):
        registry, harness, api, artifact_id, uri, digest_hex = _verify_api_setup(self)
        _hide_attr(api.config, "local_registry_origin_for_repository")
        shrunk = frozenset(
            api_artifacts.VERIFY_UPSTREAM_READ_ONLY_CONFIG_ATTRS
            - {"local_registry_origin_for_repository"})
        gate_calls: list[frozenset[str]] = []
        real_require = api_artifacts.require_config_facade

        def recording_require(*args, **kwargs):
            if len(args) >= 2:
                gate_calls.append(frozenset(args[1]))
            return real_require(*args, **kwargs)

        with unittest.mock.patch.object(
                api_artifacts, "VERIFY_UPSTREAM_READ_ONLY_CONFIG_ATTRS", shrunk), \
                unittest.mock.patch.object(
                    api_artifacts, "require_config_facade", recording_require):
            status, parsed = api.request(
                "GET",
                f"/api/v1/artifacts/{artifact_id}/operation-eligibility")
        self.assertTrue(gate_calls)
        self.assertTrue(all(
            "local_registry_origin_for_repository" not in required
            for required in gate_calls))
        self._assert_stable(status, parsed)
        self.assertEqual(harness.operation_count(), 1)
        self.assertEqual(registry.requests, [])

    def _negative_eligibility(self):
        registry, harness, api, artifact_id, uri, digest_hex = _verify_api_setup(self)
        _hide_attr(api.config, "local_registry_origin_for_repository")
        shrunk = frozenset(
            api_artifacts.VERIFY_UPSTREAM_READ_ONLY_CONFIG_ATTRS
            - {"local_registry_origin_for_repository"})
        stack, _real = _counterfactual_disable_mapping(
            api_artifacts, _V2ReadOnlyConfig)
        with stack, unittest.mock.patch.object(
                api_artifacts, "VERIFY_UPSTREAM_READ_ONLY_CONFIG_ATTRS", shrunk):
            status, parsed = api.request(
                "GET",
                f"/api/v1/artifacts/{artifact_id}/operation-eligibility")
        self._assert_not_stable(status, parsed)
        self.assertEqual(registry.requests, [])

    def _positive_create_early(self):
        registry, harness, api, artifact_id, uri, digest_hex = _verify_api_setup(self)
        _hide_attr(api.config, "user_declared_upstreams_enabled")
        status, parsed = api.post_operation(_post_body(
            artifact_id, uri, f"sha256:{digest_hex}",
            upstreamId=_UPSTREAM_ID, repositoryPath="app"))
        self._assert_stable(status, parsed)
        self.assertEqual(harness.operation_count(), 1)
        self.assertEqual(registry.requests, [])

    def _negative_create_early(self):
        registry, harness, api, artifact_id, uri, digest_hex = _verify_api_setup(self)
        _hide_attr(api.config, "user_declared_upstreams_enabled")
        stack, _real = _counterfactual_disable_mapping(
            api_operations, _V2ReadOnlyConfig)
        with stack:
            status, parsed = api.post_operation(_post_body(
                artifact_id, uri, f"sha256:{digest_hex}",
                upstreamId=_UPSTREAM_ID, repositoryPath="app"))
        self._assert_not_stable(status, parsed)
        self.assertEqual(registry.requests, [])

    def _positive_create_depth(self):
        registry, harness, api, artifact_id, uri, digest_hex = _verify_api_setup(self)
        _hide_attr(api.config, "user_declared_upstreams_enabled")
        shrunk = frozenset(
            api_operations.VERIFY_UPSTREAM_READ_ONLY_CONFIG_ATTRS
            - {"user_declared_upstreams_enabled"})
        with unittest.mock.patch.object(
                api_operations, "VERIFY_UPSTREAM_READ_ONLY_CONFIG_ATTRS", shrunk):
            status, parsed = api.post_operation(_post_body(
                artifact_id, uri, f"sha256:{digest_hex}",
                upstreamId=_UPSTREAM_ID, repositoryPath="app"))
        self._assert_stable(status, parsed)
        self.assertEqual(registry.requests, [])

    def _negative_create_depth(self):
        registry, harness, api, artifact_id, uri, digest_hex = _verify_api_setup(self)
        _hide_attr(api.config, "user_declared_upstreams_enabled")
        shrunk = frozenset(
            api_operations.VERIFY_UPSTREAM_READ_ONLY_CONFIG_ATTRS
            - {"user_declared_upstreams_enabled"})
        stack, _real = _counterfactual_disable_mapping(
            api_operations, _V2ReadOnlyConfig)
        with stack, unittest.mock.patch.object(
                api_operations, "VERIFY_UPSTREAM_READ_ONLY_CONFIG_ATTRS", shrunk):
            status, parsed = api.post_operation(_post_body(
                artifact_id, uri, f"sha256:{digest_hex}",
                upstreamId=_UPSTREAM_ID, repositoryPath="app"))
        self._assert_not_stable(status, parsed)
        self.assertEqual(registry.requests, [])

    def _positive_batch_preview_early(self):
        harness, api, artifact_id = _batch_api_setup(self)
        _hide_attr(api.config, "ops_enabled")
        shrunk = frozenset(
            api_operations.READ_ONLY_BATCH_CONFIG_ATTRS - {"ops_enabled"})
        with unittest.mock.patch.object(
                api_operations, "READ_ONLY_BATCH_CONFIG_ATTRS", shrunk):
            status, parsed = api.request(
                "POST", "/api/v1/artifact-evidence-batches/preview",
                {"mode": "fill-gaps", "artifactIds": [artifact_id]})
        self._assert_stable(status, parsed)

    def _negative_batch_preview_early(self):
        harness, api, artifact_id = _batch_api_setup(self)
        _hide_attr(api.config, "ops_enabled")
        shrunk = frozenset(
            api_operations.READ_ONLY_BATCH_CONFIG_ATTRS - {"ops_enabled"})
        stack, _real = _counterfactual_disable_mapping(
            api_operations, _V2ReadOnlyConfig)
        with stack, unittest.mock.patch.object(
                api_operations, "READ_ONLY_BATCH_CONFIG_ATTRS", shrunk):
            status, parsed = api.request(
                "POST", "/api/v1/artifact-evidence-batches/preview",
                {"mode": "fill-gaps", "artifactIds": [artifact_id]})
        self._assert_not_stable(status, parsed)

    def _positive_batch_preview_compute(self):
        harness, api, artifact_id = _batch_api_setup(self)
        _hide_attr(api.config, "trusted_upstreams")
        shrunk = frozenset(
            api_operations.READ_ONLY_BATCH_CONFIG_ATTRS - {"trusted_upstreams"})
        with unittest.mock.patch.object(
                api_operations, "READ_ONLY_BATCH_CONFIG_ATTRS", shrunk):
            status, parsed = api.request(
                "POST", "/api/v1/artifact-evidence-batches/preview",
                {"mode": "fill-gaps", "artifactIds": [artifact_id]})
        self._assert_stable(status, parsed)

    def _negative_batch_preview_compute(self):
        harness, api, artifact_id = _batch_api_setup(self)
        _hide_attr(api.config, "trusted_upstreams")
        shrunk = frozenset(
            api_operations.READ_ONLY_BATCH_CONFIG_ATTRS - {"trusted_upstreams"})
        stack, _real = _counterfactual_disable_mapping(
            api_operations, _V2ReadOnlyConfig)
        with stack, unittest.mock.patch.object(
                api_operations, "READ_ONLY_BATCH_CONFIG_ATTRS", shrunk):
            status, parsed = api.request(
                "POST", "/api/v1/artifact-evidence-batches/preview",
                {"mode": "fill-gaps", "artifactIds": [artifact_id]})
        self._assert_not_stable(status, parsed)

    def _positive_batch_create_early(self):
        harness, api, artifact_id = _batch_api_setup(self)
        _hide_attr(api.config, "ops_enabled")
        shrunk = frozenset(
            api_operations.READ_ONLY_BATCH_CONFIG_ATTRS - {"ops_enabled"})
        with unittest.mock.patch.object(
                api_operations, "READ_ONLY_BATCH_CONFIG_ATTRS", shrunk):
            status, parsed = api.request(
                "POST", "/api/v1/artifact-evidence-batches",
                {"mode": "fill-gaps", "artifactIds": [artifact_id],
                 "planDigest": "sha256:" + "a" * 64,
                 "idempotencyKey": "map-create-early"})
        self._assert_stable(status, parsed)
        self.assertEqual(harness.operation_count(), 1)

    def _negative_batch_create_early(self):
        harness, api, artifact_id = _batch_api_setup(self)
        _hide_attr(api.config, "ops_enabled")
        shrunk = frozenset(
            api_operations.READ_ONLY_BATCH_CONFIG_ATTRS - {"ops_enabled"})
        stack, _real = _counterfactual_disable_mapping(
            api_operations, _V2ReadOnlyConfig)
        with stack, unittest.mock.patch.object(
                api_operations, "READ_ONLY_BATCH_CONFIG_ATTRS", shrunk):
            status, parsed = api.request(
                "POST", "/api/v1/artifact-evidence-batches",
                {"mode": "fill-gaps", "artifactIds": [artifact_id],
                 "planDigest": "sha256:" + "a" * 64,
                 "idempotencyKey": "map-create-early-neg"})
        self._assert_not_stable(status, parsed)
        self.assertEqual(harness.operation_count(), 1)

    def _positive_batch_create_compute(self):
        harness, api, artifact_id = _batch_api_setup(self)
        _hide_attr(api.config, "trusted_upstreams")
        shrunk = frozenset(
            api_operations.READ_ONLY_BATCH_CONFIG_ATTRS - {"trusted_upstreams"})
        with unittest.mock.patch.object(
                api_operations, "READ_ONLY_BATCH_CONFIG_ATTRS", shrunk):
            status, parsed = api.request(
                "POST", "/api/v1/artifact-evidence-batches",
                {"mode": "fill-gaps", "artifactIds": [artifact_id],
                 "planDigest": "sha256:" + "a" * 64,
                 "idempotencyKey": "map-create-compute"})
        self._assert_stable(status, parsed)
        self.assertEqual(harness.operation_count(), 1)

    def _negative_batch_create_compute(self):
        harness, api, artifact_id = _batch_api_setup(self)
        _hide_attr(api.config, "trusted_upstreams")
        shrunk = frozenset(
            api_operations.READ_ONLY_BATCH_CONFIG_ATTRS - {"trusted_upstreams"})
        stack, _real = _counterfactual_disable_mapping(
            api_operations, _V2ReadOnlyConfig)
        with stack, unittest.mock.patch.object(
                api_operations, "READ_ONLY_BATCH_CONFIG_ATTRS", shrunk):
            status, parsed = api.request(
                "POST", "/api/v1/artifact-evidence-batches",
                {"mode": "fill-gaps", "artifactIds": [artifact_id],
                 "planDigest": "sha256:" + "a" * 64,
                 "idempotencyKey": "map-create-compute-neg"})
        self._assert_not_stable(status, parsed)
        self.assertEqual(harness.operation_count(), 1)

    def _positive_worker_startup(self):
        harness = _Harness(self, _raw_doc(operations={
            "allowed_operation_types": ["verify-upstream"],
            "trusted_upstreams": [_upstream()],
        }))
        config = _hide_attr(harness.worker_config(), "trusted_upstream_by_id")
        with self.assertRaises(ConfigError) as ctx:
            Worker(config)
        self.assertIn("config_facade_incomplete", str(ctx.exception))

    def _negative_worker_startup(self):
        harness = _Harness(self, _raw_doc(operations={
            "allowed_operation_types": ["verify-upstream"],
            "trusted_upstreams": [_upstream()],
        }))
        config = _hide_attr(harness.worker_config(), "trusted_upstream_by_id")
        stack, real = _counterfactual_disable_mapping(
            worker_module, worker_module._V2WorkerConfig)
        with stack:
            with self.assertRaises(real) as ctx:
                Worker(config)
        self.assertNotIsInstance(ctx.exception, ConfigError)

    def _positive_worker_execute(self):
        registry, harness, api, artifact_id, uri, digest_hex = _verify_api_setup(self)
        status, parsed = api.post_operation(_post_body(
            artifact_id, uri, f"sha256:{digest_hex}",
            upstreamId=_UPSTREAM_ID, repositoryPath="app"))
        self.assertEqual(status, 201)
        operation_id = parsed["id"]
        patcher = _env()
        try:
            worker = Worker(harness.worker_config())
        finally:
            patcher.stop()
        name = "trusted_upstream_by_id"
        _hide_attr(worker._config, name)
        shrunk = frozenset(
            worker_module.VERIFY_UPSTREAM_WORKER_CONFIG_ATTRS - {name})
        with unittest.mock.patch.object(
                worker_module, "VERIFY_UPSTREAM_WORKER_CONFIG_ATTRS", shrunk):
            exit_code = worker.run_once(operation_id=operation_id)
        self.assertEqual(exit_code, 1)
        with open_connection(harness.db_path) as conn:
            row = conn.execute(
                "SELECT error_code FROM operations WHERE id = ?",
                (operation_id,)).fetchone()
        self.assertEqual(
            row["error_code"], config_facade.CONFIG_FACADE_INCOMPLETE_CODE)
        self.assertEqual(registry.requests, [])

    def _negative_worker_execute(self):
        registry, harness, api, artifact_id, uri, digest_hex = _verify_api_setup(self)
        status, parsed = api.post_operation(_post_body(
            artifact_id, uri, f"sha256:{digest_hex}",
            upstreamId=_UPSTREAM_ID, repositoryPath="app"))
        self.assertEqual(status, 201)
        operation_id = parsed["id"]
        patcher = _env()
        try:
            worker = Worker(harness.worker_config())
        finally:
            patcher.stop()
        name = "trusted_upstream_by_id"
        _hide_attr(worker._config, name)
        shrunk = frozenset(
            worker_module.VERIFY_UPSTREAM_WORKER_CONFIG_ATTRS - {name})
        stack, _real = _counterfactual_disable_mapping(
            worker_module, worker_module._V2WorkerConfig)
        with stack, unittest.mock.patch.object(
                worker_module, "VERIFY_UPSTREAM_WORKER_CONFIG_ATTRS", shrunk):
            exit_code = worker.run_once(operation_id=operation_id)
        self.assertEqual(exit_code, 1)
        with open_connection(harness.db_path) as conn:
            row = conn.execute(
                "SELECT error_code FROM operations WHERE id = ?",
                (operation_id,)).fetchone()
        self.assertEqual(row["error_code"], "worker_execution_error")
        self.assertEqual(registry.requests, [])

    def _positive_worker_batch_parent(self):
        harness = _Harness(self, _batch_raw_doc())
        patcher = _env()
        try:
            worker = Worker(harness.worker_config())
        finally:
            patcher.stop()
        _hide_attr(worker._config, "ops_enabled")
        result = worker._handle_complete_artifact_evidence_batch({
            "id": "op-batch-parent",
            "target_uri": "crl://artifact-evidence-batches/aeb-" + "0" * 64,
        })
        self.assertEqual(result["status"], "failed")
        self.assertEqual(
            result["error_code"], config_facade.CONFIG_FACADE_INCOMPLETE_CODE)

    def _negative_worker_batch_parent(self):
        harness = _Harness(self, _batch_raw_doc())
        patcher = _env()
        try:
            worker = Worker(harness.worker_config())
        finally:
            patcher.stop()
        _hide_attr(worker._config, "ops_enabled")
        # The handler imports ``ConfigFacadeIncomplete``/``require_config_facade``
        # locally from config_facade, so the faithful counterfactual must patch
        # the config_facade symbols resolved by that local import.
        real = config_facade.ConfigFacadeIncomplete

        def _raise_real(_self, name):
            raise real(name)

        with unittest.mock.patch.object(
                config_facade, "require_config_facade",
                lambda *args, **kwargs: None), \
                unittest.mock.patch.object(
                    config_facade, "ConfigFacadeIncomplete", RuntimeError), \
                unittest.mock.patch.object(
                    worker_module._V2WorkerConfig, "__getattr__", _raise_real):
            result = worker._handle_complete_artifact_evidence_batch({
                "id": "op-batch-parent",
                "target_uri": "crl://artifact-evidence-batches/aeb-" + "0" * 64,
            })
        self.assertNotEqual(
            result.get("error_code"),
            config_facade.CONFIG_FACADE_INCOMPLETE_CODE)

    def _positive_coordinator_tick(self):
        harness = _Harness(self, _batch_raw_doc())
        patcher = _env()
        try:
            config = harness.worker_config()
        finally:
            patcher.stop()
        _hide_attr(config, "ops_enabled")
        result = coordinator_module.coordinator_tick(
            harness.db_path, config, harness.objects_dir)
        self.assertEqual(
            result.get("errorCode"), config_facade.CONFIG_FACADE_INCOMPLETE_CODE)

    def _negative_coordinator_tick(self):
        harness = _Harness(self, _batch_raw_doc())
        patcher = _env()
        try:
            config = harness.worker_config()
        finally:
            patcher.stop()
        _hide_attr(config, "ops_enabled")
        stack, real = _counterfactual_disable_mapping(
            coordinator_module, worker_module._V2WorkerConfig)
        with stack:
            with self.assertRaises(real):
                coordinator_module.coordinator_tick(
                    harness.db_path, config, harness.objects_dir)


# ---------------------------------------------------------------------------
# v1 parity (CE7)
# ---------------------------------------------------------------------------

class V1ParityTests(unittest.TestCase):
    def test_v1_resolver_is_authority_equivalent(self):
        origin = "http://harbor.example:5080"
        self.assertEqual(
            resolve_fixed_harbor_origin(
                "oci://harbor.example:5080/proj/repo", origin), origin)
        self.assertIsNone(
            resolve_fixed_harbor_origin(
                "oci://other.example:5080/proj/repo", origin))
        self.assertIsNone(
            resolve_fixed_harbor_origin(
                "oci://harbor.example:5081/proj/repo", origin))

    def test_v1_normalization_shape_preserved_by_parity_suite(self):
        # The byte-for-byte v1 normalization/option/inference parity anchors
        # live in tests.test_vendor_config::TrustedUpstreamTwoModeTests, which
        # this carrier's required command set runs alongside this module.
        self.assertTrue(hasattr(Config, "trusted_upstreams_for_repository"))

    def test_v1_carrier_loader_and_methods_exist(self):
        # The v1 facade must satisfy the shared read-only consumer contract so
        # the added create-path gate never changes v1 behavior.
        self.assertTrue(hasattr(Config, "local_registry_origin_for_repository"))


# ---------------------------------------------------------------------------
# CE1 / CE2 / CE5 / CE15 — creation path (API + queue)
# ---------------------------------------------------------------------------

class CreationTests(unittest.TestCase):
    def test_ce1_client_identity_fields_are_rejected(self):
        registry = _FakeRegistry()
        self.addCleanup(registry.close)
        port = registry.port
        body = _manifest_body()
        digest_hex = registry.put("app", body)
        repository_uri = f"oci://127.0.0.1:{port}/team/app"
        raw = _raw_doc(port=port, operations={
            "allowed_operation_types": ["verify-upstream"],
            "trusted_upstreams": [_upstream(registry=f"127.0.0.1:{port}")],
        })
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        data_dir = os.path.join(tmp.name, "data")
        os.makedirs(data_dir, exist_ok=True)
        harness = _Harness(self, raw, data_dir)
        artifact_id = harness.seed(repository_uri, digest_hex)
        api = _ApiHarness(self, raw, data_dir)
        self.addCleanup(api.close)
        base = _post_body(artifact_id, repository_uri, f"sha256:{digest_hex}",
                          upstreamId=_UPSTREAM_ID, repositoryPath="app")
        for field in ("registry", "registryUrl", "url", "scheme", "host",
                      "port", "headers", "auth", "username", "password",
                      "token", "tokenRealm"):
            with self.subTest(field=field):
                before = harness.operation_count()
                body = dict(base)
                body[field] = "https://evil.example"
                status, parsed = api.post_operation(body)
                self.assertEqual(status, 400)
                self.assertEqual(parsed["error"]["code"], "bad_request")
                self.assertEqual(harness.operation_count(), before)
                self.assertEqual(registry.requests, [])

    def test_ce2_digest_rewrite_rejected_and_artifact_digest_only(self):
        registry = _FakeRegistry()
        self.addCleanup(registry.close)
        port = registry.port
        digest_hex = registry.put("app", _manifest_body())
        repository_uri = f"oci://127.0.0.1:{port}/team/app"
        raw = _raw_doc(port=port, operations={
            "allowed_operation_types": ["verify-upstream"],
            "trusted_upstreams": [_upstream(registry=f"127.0.0.1:{port}")],
        })
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        data_dir = os.path.join(tmp.name, "data")
        os.makedirs(data_dir, exist_ok=True)
        harness = _Harness(self, raw, data_dir)
        artifact_id = harness.seed(repository_uri, digest_hex)
        api = _ApiHarness(self, raw, data_dir)
        self.addCleanup(api.close)
        # Top-level digest/tag/ref are not in the verify-upstream whitelist.
        for field in ("digest", "tag", "ref"):
            with self.subTest(field=field):
                body = _post_body(artifact_id, repository_uri,
                                  f"sha256:{digest_hex}",
                                  upstreamId=_UPSTREAM_ID, repositoryPath="app")
                body[field] = "sha256:" + "c" * 64
                status, parsed = api.post_operation(body)
                self.assertEqual(status, 400)
                self.assertEqual(parsed["error"]["code"], "bad_request")
        # A digest/tag/registry smuggled into repositoryPath is rejected by the
        # shared validator with a stable repository_path_* code.
        for path_value in ("sha256:" + "c" * 64, "app:latest",
                           f"127.0.0.1:{port}/app", "app@sha256:" + "c" * 64):
            with self.subTest(path=path_value):
                body = _post_body(artifact_id, repository_uri,
                                  f"sha256:{digest_hex}",
                                  upstreamId=_UPSTREAM_ID,
                                  repositoryPath=path_value)
                status, parsed = api.post_operation(body)
                self.assertEqual(status, 400)
                self.assertTrue(
                    parsed["error"]["code"].startswith("repository_path_"))

    def test_ce5_unknown_upstream_id_is_forbidden(self):
        registry = _FakeRegistry()
        self.addCleanup(registry.close)
        port = registry.port
        digest_hex = registry.put("app", _manifest_body())
        repository_uri = f"oci://127.0.0.1:{port}/team/app"
        raw = _raw_doc(port=port, operations={
            "allowed_operation_types": ["verify-upstream"],
            "trusted_upstreams": [_upstream(registry=f"127.0.0.1:{port}")],
        })
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        data_dir = os.path.join(tmp.name, "data")
        os.makedirs(data_dir, exist_ok=True)
        harness = _Harness(self, raw, data_dir)
        artifact_id = harness.seed(repository_uri, digest_hex)
        api = _ApiHarness(self, raw, data_dir)
        self.addCleanup(api.close)
        before = harness.operation_count()
        status, parsed = api.post_operation(_post_body(
            artifact_id, repository_uri, f"sha256:{digest_hex}",
            upstreamId="nope", repositoryPath="app"))
        self.assertEqual(status, 403)
        self.assertEqual(parsed["error"]["code"], "upstream_not_configured")
        self.assertEqual(harness.operation_count(), before)
        self.assertEqual(registry.requests, [])

    def test_ce15_missing_empty_and_blank_repository_path(self):
        registry = _FakeRegistry()
        self.addCleanup(registry.close)
        port = registry.port
        digest_hex = registry.put("app", _manifest_body())
        repository_uri = f"oci://127.0.0.1:{port}/team/app"
        raw = _raw_doc(port=port, operations={
            "allowed_operation_types": ["verify-upstream"],
            "trusted_upstreams": [_upstream(registry=f"127.0.0.1:{port}")],
        })
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        data_dir = os.path.join(tmp.name, "data")
        os.makedirs(data_dir, exist_ok=True)
        harness = _Harness(self, raw, data_dir)
        artifact_id = harness.seed(repository_uri, digest_hex)
        api = _ApiHarness(self, raw, data_dir)
        self.addCleanup(api.close)
        # Eligibility still offers the suggestion, but the server never adopts
        # it without an explicit client submission.
        with open_connection(harness.db_path) as conn:
            snapshot = compute_artifact_eligibility(
                conn, api.config, harness.objects_dir, artifact_id)
        verify = [o for o in snapshot["operations"]
                  if o["operationType"] == "verify-upstream"][0]
        self.assertEqual(verify.get("defaultRepositoryPath"), "app")
        before = harness.operation_count()
        cases = [
            {"upstreamId": _UPSTREAM_ID},
            {"upstreamId": _UPSTREAM_ID, "repositoryPath": ""},
            {"upstreamId": _UPSTREAM_ID, "repositoryPath": "   "},
        ]
        for extra in cases:
            with self.subTest(extra=extra):
                status, parsed = api.post_operation(_post_body(
                    artifact_id, repository_uri, f"sha256:{digest_hex}",
                    **extra))
                self.assertEqual(status, 400)
                self.assertEqual(
                    parsed["error"]["code"], "repository_path_required")
                self.assertEqual(harness.operation_count(), before)
                self.assertEqual(registry.requests, [])


# ---------------------------------------------------------------------------
# CE4 / CE6 — engine classification and protected origin
# ---------------------------------------------------------------------------

class _FakeTransport:
    def __init__(self, *, raw=None, error=None):
        self._raw = raw
        self._error = error

    def get_manifest(self, digest):
        if self._error is not None:
            raise self._error
        return self._raw, {}, _MEDIA_MANIFEST


class EngineTests(unittest.TestCase):
    def test_ce4_auth_failures_are_execution_error_not_absent(self):
        for code in ("http_401", "http_403"):
            with self.subTest(code=code):
                outcome = verify_upstream_digest(
                    _FakeTransport(error=OciTransportError(code, "auth")),
                    _DIGEST)
                self.assertEqual(outcome["status"], "execution_error")
                self.assertEqual(outcome["error_code"], ERROR_UPSTREAM_AUTH)

    def test_404_is_rejected_not_absent(self):
        outcome = verify_upstream_digest(
            _FakeTransport(error=OciTransportError("http_404", "missing")),
            _DIGEST)
        self.assertEqual(outcome["status"], "rejected")
        self.assertEqual(outcome["error_code"], ERROR_UPSTREAM_DIGEST_NOT_FOUND)

    def test_digest_mismatch_is_rejected(self):
        wrong = _DIGEST_HEX  # body whose sha256 differs from the requested one
        outcome = verify_upstream_digest(
            _FakeTransport(raw=wrong.encode()), _DIGEST)
        self.assertEqual(outcome["status"], "rejected")
        self.assertEqual(
            outcome["error_code"], ERROR_UPSTREAM_DIGEST_MISMATCH)

    def test_verified_on_exact_digest_and_manifest_media_type(self):
        body = _manifest_body()
        digest = "sha256:" + hashlib.sha256(body).hexdigest()
        outcome = verify_upstream_digest(_FakeTransport(raw=body), digest)
        self.assertEqual(outcome["status"], "verified")

    def _seed_artifact(self, harness) -> str:
        artifact_id = stable_id("art", "engine|" + _DIGEST_HEX)
        with open_connection(harness.db_path) as conn:
            conn.execute(
                "INSERT INTO artifacts (id, repository_uri, digest_algorithm, "
                "digest_hex, artifact_kind) VALUES (?, 'oci://h/app', 'sha256', "
                "?, 'ociImage')", (artifact_id, _DIGEST_HEX))
            conn.commit()
        return artifact_id

    def test_ce6_platform_built_origin_is_not_overwritten(self):
        harness = _Harness(self, _raw_doc(operations={
            "allowed_operation_types": ["verify-upstream"],
            "trusted_upstreams": [_upstream()],
        }))
        artifact_id = self._seed_artifact(harness)
        with open_connection(harness.db_path) as conn:
            conn.execute(
                "INSERT INTO artifact_origins (id, artifact_id, origin_class, "
                "origin_reference_json, origin_verification_status, "
                "observed_at, created_by_operation_id) VALUES "
                "('ao-1', ?, 'platform-built', '{}', 'verified', "
                "'2026-01-01T00:00:00+00:00', NULL)", (artifact_id,))
            dq: list = []
            wrote = _upsert_upstream_mirrored_origin(
                conn, artifact_id, "{}", "verified", None, None, dq,
                target_key="", conflict_summary="test")
            conn.commit()
            row = conn.execute(
                "SELECT origin_class FROM artifact_origins WHERE artifact_id = ?",
                (artifact_id,)).fetchone()
        self.assertFalse(wrote)
        self.assertEqual(row["origin_class"], "platform-built")
        self.assertTrue(dq)

    def test_execution_error_does_not_downgrade_definitive(self):
        harness = _Harness(self, _raw_doc(operations={
            "allowed_operation_types": ["verify-upstream"],
            "trusted_upstreams": [_upstream()],
        }))
        artifact_id = self._seed_artifact(harness)
        with open_connection(harness.db_path) as conn:
            conn.execute(
                "INSERT INTO artifact_origins (id, artifact_id, origin_class, "
                "origin_reference_json, origin_verification_status, "
                "observed_at, created_by_operation_id) VALUES "
                "('ao-1', ?, 'upstream-mirrored', '{}', 'verified', "
                "'2026-01-01T00:00:00+00:00', NULL)", (artifact_id,))
            wrote = _upsert_upstream_mirrored_origin(
                conn, artifact_id, "{}", "execution_error", None, None, [],
                target_key="", conflict_summary="test")
            conn.commit()
            row = conn.execute(
                "SELECT origin_verification_status FROM artifact_origins "
                "WHERE artifact_id = ?", (artifact_id,)).fetchone()
        self.assertFalse(wrote)
        self.assertEqual(row["origin_verification_status"], "verified")


# ---------------------------------------------------------------------------
# §4.1 — end-to-end v2 success path (eligibility -> POST -> Worker verified)
# ---------------------------------------------------------------------------

class EndToEndSuccessTests(unittest.TestCase):
    def test_full_path(self):
        registry = _FakeRegistry()
        self.addCleanup(registry.close)
        port = registry.port
        body = _manifest_body()
        digest_hex = registry.put("app", body)
        repository_uri = f"oci://127.0.0.1:{port}/team/app"
        raw = _raw_doc(port=port, operations={
            "allowed_operation_types": ["verify-upstream"],
            "trusted_upstreams": [_upstream(registry=f"127.0.0.1:{port}")],
        })
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        data_dir = os.path.join(tmp.name, "data")
        os.makedirs(data_dir, exist_ok=True)
        harness = _Harness(self, raw, data_dir)
        artifact_id = harness.seed(repository_uri, digest_hex)
        api = _ApiHarness(self, raw, data_dir)
        self.addCleanup(api.close)

        with open_connection(harness.db_path) as conn:
            snapshot = compute_artifact_eligibility(
                conn, api.config, harness.objects_dir, artifact_id)
        verify = [o for o in snapshot["operations"]
                  if o["operationType"] == "verify-upstream"][0]
        self.assertEqual(verify["upstreamOptions"][0]["id"], _UPSTREAM_ID)
        self.assertEqual(verify["defaultRepositoryPath"], "app")

        status, parsed = api.post_operation(_post_body(
            artifact_id, repository_uri, f"sha256:{digest_hex}",
            upstreamId=_UPSTREAM_ID, repositoryPath="app"))
        self.assertEqual(status, 201)
        operation_id = parsed["id"]

        patcher = _env()
        try:
            worker = Worker(harness.worker_config())
            exit_code = worker.run_once(operation_id=operation_id)
        finally:
            patcher.stop()
        self.assertEqual(exit_code, 0)

        with open_connection(harness.db_path) as conn:
            op = conn.execute(
                "SELECT status, result_json FROM operations WHERE id = ?",
                (operation_id,)).fetchone()
            origin = conn.execute(
                "SELECT origin_class, origin_verification_status "
                "FROM artifact_origins WHERE artifact_id = ?",
                (artifact_id,)).fetchone()
            decl = conn.execute(
                "SELECT declaration_method, source_registry, source_repository, "
                "verification_status FROM upstream_origin_declarations "
                "WHERE artifact_id = ?", (artifact_id,)).fetchone()
        self.assertEqual(op["status"], "succeeded")
        result = json.loads(op["result_json"])
        self.assertEqual(result["verificationStatus"], "verified")
        self.assertEqual(result["upstreamRepository"], "app")
        self.assertEqual(origin["origin_class"], "upstream-mirrored")
        self.assertEqual(origin["origin_verification_status"], "verified")
        self.assertEqual(decl["declaration_method"], "user-accepted-inference")
        self.assertEqual(decl["source_registry"], f"127.0.0.1:{port}")
        self.assertEqual(decl["source_repository"], "app")
        self.assertEqual(decl["verification_status"], "verified")

    def test_user_entered_path_is_not_marked_accepted_inference(self):
        registry = _FakeRegistry()
        self.addCleanup(registry.close)
        port = registry.port
        digest_hex = registry.put("team/app", _manifest_body())
        repository_uri = f"oci://127.0.0.1:{port}/team/app"
        raw = _raw_doc(port=port, operations={
            "allowed_operation_types": ["verify-upstream"],
            "trusted_upstreams": [_upstream(registry=f"127.0.0.1:{port}")],
        })
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        data_dir = os.path.join(tmp.name, "data")
        os.makedirs(data_dir, exist_ok=True)
        harness = _Harness(self, raw, data_dir)
        artifact_id = harness.seed(repository_uri, digest_hex)
        api = _ApiHarness(self, raw, data_dir)
        self.addCleanup(api.close)
        status, parsed = api.post_operation(_post_body(
            artifact_id, repository_uri, f"sha256:{digest_hex}",
            upstreamId=_UPSTREAM_ID, repositoryPath="team/app"))
        self.assertEqual(status, 201)
        patcher = _env()
        try:
            worker = Worker(harness.worker_config())
            worker.run_once(operation_id=parsed["id"])
        finally:
            patcher.stop()
        with open_connection(harness.db_path) as conn:
            decl = conn.execute(
                "SELECT declaration_method FROM upstream_origin_declarations "
                "WHERE artifact_id = ?", (artifact_id,)).fetchone()
        self.assertEqual(decl["declaration_method"], "user-entered")


if __name__ == "__main__":
    unittest.main()
