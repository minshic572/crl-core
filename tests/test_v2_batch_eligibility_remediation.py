"""Track 3 remediation — v2 batch/eligibility coordinator crash + diagnostics.

M1-F3: the v2 Worker facade must provide every configuration attribute its
batch / eligibility / planner consumers reference.  v2 carries no
trusted-upstream surface (the capability is deferred), so the facade exposes
zero trusted-upstream options; the gap calculator must report the resulting
upstream-origin dimension with a stable, non-fillable reason instead of
crashing (``AttributeError``) or silently masking it.

A resident coverage-class reconciliation gate (§4.13) mechanically derives the
config-consumer surface by AST-scanning every module under ``crl/`` and
compares FOUR frozen expectations:

1. the referenced attribute map (``config.<attr>`` / literal
   ``getattr(config, "<attr>")``, plus simple aliases, function/method/lambda
   parameter flow and ``self._config``);
2. the set of receiver functions per module (every function/method that has a
   config parameter or reads ``self._config``) — a new receiver fails until it
   is explicitly registered;
3. the map of *undecidable* accesses that cannot be statically resolved
   (``vars(config)``, non-literal ``getattr(config, name)``, ``config.__dict__``,
   subscript / starred / returned / container-escaped receivers, assignment to
   a non-name target);
4. the map of cross-module receiver passes (a receiver handed to a module-level
   callee imported from another module).

IMPORTANT — this static gate is **advisory / best-effort inventory only**.  It
cannot be a sound whole-program proof: indirect spellings such as
``operator.attrgetter("x")(config)``, ``functools.partial(getattr, config, ...)()``,
``object.__getattribute__(config, ...)``, ``config.get(...)`` and arbitrary
variable-name indirection can consume an attribute without changing the four
frozen sets (audit R3-F1).  These are **explicitly declared residuals**, not a
proof gap: the LOAD-BEARING guarantee moved to the executable facade contract in
``crl.config_facade`` —

- each v2 facade declares ``CONFIG_FACADE_CONTRACT_ATTRS`` and its
  ``__getattr__`` fails closed with the stable ``config_facade_incomplete``
  code for any attribute it does not provide (so direct *and* indirect
  consumers hit an attributable, non-crashing error);
- ``require_config_facade`` asserts the declared contract at Worker startup and
  before the batch execution path reads the facade, converging to a stable
  terminal result.

The static gate's four frozen sets remain a resident "add/remove/shrink/expand
⇒ fail" regression inventory and are labeled advisory wherever they are
asserted.  Resident static controls (add/remove a module, shrink/expand each
frozen set, alias, helper/keyword/tuple propagation, ``self._config``,
``vars``/non-literal ``getattr``/``__dict__``/subscript/return/container, a new
attr-less receiver, a new cross-module pass) must each make the relevant
advisory set fail.

Registered static-proof residual forms (covered at runtime by the facade
contract): ``operator.attrgetter`` (module or direct import),
``functools.partial(getattr, config, ...)``, ``config.get``, arbitrary
variable-name indirect calls, and ``object.__getattribute__(config, ...)`` — the
last bypasses Python's ``__getattr__`` by design and is registered here as an
inherent residual of the runtime approach (it cannot be intercepted by any
Python-level attribute hook on the instance).

M1-F4: an unexpected coordinator failure must leave a bounded, de-valued
diagnostic (exception type + truncated message) so a ``batch_coordinator_error``
is attributable.  Generic credential shapes (``key=value``/``key: value``/
``key = value`` with optional whitespace, ``Bearer``/``Authorization`` headers,
URL userinfo) are de-valued together with every resolved
facade/adapter/environment secret.  A standard multi-parameter ``Digest``
credential header (``username``/``realm``/``nonce``/``response``/
``cnonce``/``qop``/``nc``/``uri``) has its WHOLE parameter list removed,
including RFC 7235 bounded optional whitespace around the ``=`` on both sides,
and an explicit ``Authorization``/``Proxy-Authorization`` header is removed for
every scheme (including an unknown/future one).  Redaction precedes truncation
(so a secret crossing the boundary is never persisted as a fragment), and the
whole construction is fail-safe (a throwing secret getter or pathological
``__str__`` degrades to the type-only form and never raises).  The Digest
canary is checked at all four sinks: Operation ``error_message``/
``status_reason``, ``operation_events``, Batch events and stderr.  Resident
controls disable the diagnostic (attribution must be lost) and disable the
redaction (the same message must leak the canary).

A v2 ``fill-gaps`` batch end-to-end (plan + parent handler + coordinator tick)
runs on a real database with an Artifact whose upstream-origin gap is
``not_applicable`` / ``upstream_not_configured`` and creates its child
Operations without ever touching an external tool.
"""

from __future__ import annotations

import ast
import contextlib
import functools
import http.client
import io
import json
import operator
import os
import tempfile
import threading
import unittest
import unittest.mock
from pathlib import Path
from typing import Any, NamedTuple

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
from crl.config_facade import (
    BATCH_FAMILY_CONFIG_ATTRS,
    CONFIG_FACADE_INCOMPLETE_CODE,
    READ_ONLY_BATCH_CONFIG_ATTRS,
    ConfigFacadeIncomplete,
    config_facade_incomplete_diagnostic,
    missing_config_facade_attrs,
    require_config_facade,
)
from crl.config import ConfigError
from crl.config_v2 import validate_and_build_config_v2
from crl.database import open_connection
from crl.operation_eligibility import compute_artifact_eligibility
from crl.shared import stable_id
from crl.worker import Worker, _V2WorkerConfig

_URI = "oci://127.0.0.1:5999/team/app"
_ADAPTER_ID = "oci.default"
_DIGEST_HEX = "a" * 64
_DIGEST = "sha256:" + _DIGEST_HEX
_APP = "example.com/app"
_VERIFIER_TOKEN = "verifier-token-value"
_SIGNER_TOKEN = "signer-token-value"
_TRIVY_TOKEN = "trivy-token-value"
_ADMIN_TOKEN = "s3cr3t-admin-token-value"
# Canaries that are NOT configured anywhere (not in the facade, not in the
# environment); only generic credential-shape redaction can remove them.
_UNKNOWN_TOKEN = "UNKNOWN-TOKEN-CANARY-1234567890"
_UNKNOWN_PASSWORD = "UNKNOWN-PASSWORD-CANARY-0987654321"
# Standard multi-parameter Digest canaries (nonce/response are the exact fields
# the previous remediation failed to de-value).
_DIGEST_NONCE = "DIGEST-NONCE-CANARY-1234567890ABCDEF"
_DIGEST_RESPONSE = "DIGEST-RESPONSE-CANARY-0987654321FEDCBA"
_DIGEST_CANARIES = (_DIGEST_NONCE, _DIGEST_RESPONSE)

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
    "assessment/actions.py",
    "assessment/http.py",
    "artifact_evidence_batch_planner.py",
    "operation_eligibility.py",
)

# ---------------------------------------------------------------------------
# Frozen expectations (§4.13 coverage class).
#
# These were mechanically derived from the package at the frozen commit.  The
# derivation is a pure AST scan; a NEW consumer/receiver, a REMOVED/renamed
# module, a changed reference, a new undeclared undecidable access or a new
# cross-module pass all make one of the derived projections differ from its
# frozen expectation, so the gate fails until the author explicitly evolves the
# frozen expectation (an intentional action).
# ---------------------------------------------------------------------------

# Derived attributes each module references on a config receiver.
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
        "expected_precise_policy_digest",
        "expected_public_key_sha256",
        "expected_signer_id",
        "expected_trust_anchor_digest",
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
    "assessment/actions.py": (
        "ops_allow_tool_operations",
        "ops_allowed_operation_types",
        "ops_enabled",
        "ops_signing_enabled",
    ),
    "assessment/http.py": (
        "trusted_upstream_options_for_repository",
        "trusted_upstreams",
        "trusted_vendors",
    ),
    "per_evidence_verification.py": (
        "expected_precise_policy_digest",
        "expected_public_key_sha256",
        "expected_signer_id",
        "expected_trust_anchor_digest",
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
        "db_path",
        "evidence_allow_cosign_legacy_fallback",
        "evidence_crl_signer_identities",
        "evidence_harbor_registry",
        "evidence_lock_path",
        "evidence_max_blob_bytes",
        "evidence_max_evidence_per_artifact",
        "evidence_max_total_blob_bytes_per_artifact",
        "evidence_vendor_cosign_timeout_seconds",
        "evidence_vendor_registry_authority",
        "gitea_origin",
        "harbor_origin",
        "trusted_vendors",
        "verifier_url",
    ),
    "evidence_target_source.py": (
        "evidence_harbor_registry",
    ),
    "operation_eligibility.py": (
        "local_registry_origin_for_repository",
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
        "evidence_harbor_registry",
        "evidence_max_manifest_bytes",
        "evidence_vendor_cosign_timeout_seconds",
        "evidence_vendor_registry_authority",
        "evidence_verifier_timeout_seconds",
        "expected_precise_policy_digest",
        "expected_public_key_sha256",
        "expected_signer_id",
        "expected_trust_anchor_digest",
        "gitea_base_url",
        "gitea_dispatch_token",
        "harbor_base_url",
        "harbor_origin",
        "harbor_password",
        "harbor_username",
        "local_registry_origin_for_repository",
        "objects_dir",
        "ops_allow_tool_operations",
        "ops_allowed_operation_types",
        "ops_artifact_evidence_batches_allowed",
        "ops_enabled",
        "ops_gitea_dispatch_enabled",
        "ops_gitea_dispatch_repo_for",
        "ops_gitea_dispatch_timeout_seconds",
        "ops_heartbeat_interval_seconds",
        "ops_lease_seconds",
        "ops_max_event_message_bytes",
        "ops_max_events_per_operation",
        "ops_max_result_json_bytes",
        "ops_observation_config_digest",
        "ops_operation_secret_available",
        "ops_registry_access_for_repository",
        "ops_selection_enabled",
        "ops_signing_enabled",
        "ops_signing_max_request_bytes",
        "ops_signing_max_response_bytes",
        "ops_signing_require_verified_before_signing",
        "ops_signing_signer_id",
        "ops_signing_timeout_seconds",
        "ops_stale_running_after_seconds",
        "ops_tool_output_max_bytes",
        "ops_tool_timeout_seconds",
        "ops_worker_id",
        "raw_document",
        "request_timeout_seconds",
        "resolve_oci_credentials",
        "scope_document",
        "signer_token",
        "signer_url",
        "sync_max_response_bytes",
        "trivy_server_token",
        "trivy_server_url",
        "trusted_upstream_base_url",
        "trusted_upstream_by_id",
        "trusted_vendors",
        "verifier_token",
        "verifier_url",
        "worker_lock_path",
    ),
}

# Functions/methods that receive config (parameter or ``self._config``).
EXPECTED_CONFIG_RECEIVER_FUNCTIONS_BY_MODULE: dict[str, tuple[str, ...]] = {
    "adapters/assembly.py": (
        "build_compat_registry",
        "build_gitea_descriptor",
        "build_harbor_descriptor",
        "build_oci_descriptor",
    ),
    "adapters/oci_factory.py": (
        "build_oci_evidence_adapter",
    ),
    "api.py": (
        "_derive_attestation_snapshot",
        "_enforce_tool_operation_gate",
        "_expected_basis_for_attestation",
        "_ops_check_batches_enabled",
        "_ops_enabled",
        "_provider_origins",
        "_run_background_sync_loop",
        "_trusted_vendor_display_names",
        "_trusted_vendors_list",
        "create_server",
    ),
    "artifact_evidence_batch_coordinator.py": (
        "_adapter_credential_env_names",
        "_advance_and_create",
        "_build_ops_config",
        "_create_step_child",
        "_current_item_admission",
        "_diagnostic_secret_values",
        "_gate_reason",
        "_item_scan_platform_status",
        "_materialize_item",
        "_plan_for_batch",
        "_reconcile_batch_admission",
        "batch_failure_diagnostic",
        "coordinator_tick",
        "create_batch_and_parent",
        "materialize_batch",
    ),
    "artifact_evidence_batch_planner.py": (
        "_fill_gaps_steps",
        "_fill_step",
        "_gate_reason",
        "_refresh_steps",
        "_scope_status",
        "compute_batch_plan",
    ),
    "assessment/actions.py": (
        "_common_gate",
        "_gate",
        "_project",
        "project_actions",
    ),
    "assessment/http.py": ("_load_detail",),
    "per_evidence_verification.py": (
        "expected_basis_from_config",
    ),
    "config_facade.py": (
        "missing_config_facade_attrs",
        "require_config_facade",
    ),
    "evidence.py": (
        "_build_engine",
        "_discover_artifact",
        "_find_target_artifacts",
        "_make_oci_adapter_resolver",
        "_managed_target_source",
        "_revalidate_target_scope",
        "_subject_to_target_dict",
        "run_programmatic_evidence_discovery",
    ),
    "evidence_discovery.py": (
        "__init__",
        "_full_discovery",
        "_lease_object",
        "_make_snapshot_recheck",
        "_recheck",
        "_verify_only",
        "discover",
        "production_vendor_tool_factory",
    ),
    "evidence_target_source.py": (
        "__init__",
        "_build_subject",
    ),
    "operation_eligibility.py": (
        "_attest_crl_observation",
        "_generate_artifact_sbom",
        "_scan_artifact_vulnerabilities",
        "_scope_for_artifact",
        "_trusted_upstream_options",
        "_upstream_origin_gap",
        "_vendor_origin_gap",
        "_verify_artifact",
        "_verify_upstream",
        "compute_artifact_eligibility",
    ),
    "sync.py": (
        "_build_gitea_sync_registry",
        "_build_harbor_sync_registry",
        "_build_sync_harbor_targets",
        "_sync_gitea_target",
        "_sync_harbor_inventory",
        "_sync_harbor_target",
        "run_programmatic_sync",
    ),
    "vendor_background.py": (
        "current_valid_keys",
        "run_vendor_verification",
    ),
    "worker.py": (
        "__init__",
        "_acquire_result_object_lease",
        "_attest_precise_manifest",
        "_build_sign_evidence_terminal",
        "_build_syft_registry_env",
        "_build_trivy_registry_env",
        "_collect_corrupt_sbom_evidence",
        "_collect_source_sync_targets",
        "_execute",
        "_handle_attest_crl_observation",
        "_handle_complete_artifact_evidence_batch",
        "_handle_generate_artifact_sbom",
        "_handle_generate_image_sbom",
        "_handle_gitea_dispatch",
        "_handle_scan_artifact_vulnerabilities",
        "_handle_scan_image",
        "_handle_sign_evidence",
        "_handle_sync_repository_selection",
        "_handle_trusted_build_result",
        "_handle_verify_artifact",
        "_handle_verify_evidence",
        "_handle_verify_evidence_manifest",
        "_handle_verify_upstream",
        "_heartbeat_loop",
        "_managed_scope_preflight",
        "_managed_scope_recheck_in_tx",
        "_reconcile_artifact_evidence_batches",
        "_resolve_scan_platform",
        "_run_cycle",
        "_run_syft_sbom_and_store",
        "_run_trivy_scan_and_record",
        "_upstream_execution_snapshot",
        "_vendor_cosign_startup_preflight",
        "_verify_evidence_manifest_terminal_recheck",
        "_verify_evidence_terminal_recheck",
        "_write_result_object_with_lease",
        "recover_stale",
    ),
}

# Declared residuals: accesses the static analyzer cannot resolve to attribute
# names.  Each entry is ``"<enclosing function>:<form>"``.  Any change (a new
# form, a new location, a removed entry) fails the gate closed.
EXPECTED_UNDECIDABLE_CONFIG_ACCESSES_BY_MODULE: dict[str, tuple[str, ...]] = {
    "api.py": (
        "main:container(config)",
    ),
    "artifact_evidence_batch_coordinator.py": (
        "_diagnostic_secret_values:getattr(config,<non-literal>)",
    ),
}

# Declared cross-module receiver passes: ``"<caller>-><callee>"`` where a
# config receiver is handed to a callee imported from another module.  The
# callee's own parameter names may differ, so this is the compensation that
# makes a new cross-module config flow fail closed.
EXPECTED_CROSS_MODULE_CONFIG_PASSES_BY_MODULE: dict[str, tuple[str, ...]] = {
    "adapters/oci_factory.py": (
        "build_oci_evidence_adapter->build_oci_descriptor",
    ),
    "api.py": (
        "_run_background_sync_loop->run_programmatic_evidence_discovery",
        "_run_background_sync_loop->run_programmatic_sync",
    ),
    "artifact_evidence_batch_coordinator.py": (
        "_materialize_item->compute_artifact_eligibility",
        "_plan_for_batch->compute_batch_plan",
        "coordinator_tick->require_config_facade",
        "create_batch_and_parent->compute_batch_plan",
        "create_batch_and_parent->require_config_facade",
        "materialize_batch->compute_batch_plan",
        "materialize_batch->require_config_facade",
    ),
    "artifact_evidence_batch_planner.py": (
        "compute_batch_plan->compute_artifact_eligibility",
    ),
    "evidence.py": (
        "_build_engine->EvidenceDiscoveryEngine",
        "_managed_target_source->ManagedHarborEvidenceTargetSource",
        "_resolve->build_oci_evidence_adapter",
    ),
    "evidence_discovery.py": (
        "_full_discovery->run_vendor_verification",
    ),
    "operation_eligibility.py": (
        "compute_artifact_eligibility->expected_basis_from_config",
    ),
    "sync.py": (
        "_build_gitea_sync_registry->build_compat_registry",
        "_build_gitea_sync_registry->build_gitea_descriptor",
        "_build_harbor_sync_registry->build_compat_registry",
        "_build_harbor_sync_registry->build_harbor_descriptor",
    ),
    "worker.py": (
        "__init__->require_config_facade",
        "_handle_complete_artifact_evidence_batch->batch_failure_diagnostic",
        "_handle_complete_artifact_evidence_batch->materialize_batch",
        "_handle_complete_artifact_evidence_batch->require_config_facade",
        "_handle_verify_upstream->require_config_facade",
        "_reconcile_artifact_evidence_batches->batch_failure_diagnostic",
        "_reconcile_artifact_evidence_batches->coordinator_tick",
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
    "local_registry_origin_for_repository",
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
    "expected_precise_policy_digest",
    "expected_public_key_sha256",
    "expected_signer_id",
    "expected_trust_anchor_digest",
    "listen_host",
    "listen_port",
    "local_registry_origin_for_repository",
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


class _ConfigConsumption(NamedTuple):
    """What one module consumes from a config receiver (AST-derived)."""

    attrs: tuple[str, ...]
    receiver_functions: tuple[str, ...]
    undecidable: tuple[str, ...]
    cross_module_passes: tuple[str, ...]


def _callee_repr(func: ast.expr) -> str:
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        parts: list[str] = []
        cur: ast.expr = func
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            parts.append(cur.id)
        return ".".join(reversed(parts))
    return "<expr>"


def _params_of(node: ast.AST) -> list[str]:
    """Parameter names of a function/method/lambda definition (AST)."""
    args = node.args  # type: ignore[attr-defined]
    names = [a.arg for a in (
        list(args.posonlyargs) + list(args.args) + list(args.kwonlyargs))]
    if args.vararg:
        names.append(args.vararg.arg)
    if args.kwarg:
        names.append(args.kwarg.arg)
    return names


def _is_self_config(node: ast.AST) -> bool:
    return (
        isinstance(node, ast.Attribute)
        and node.attr == "_config"
        and isinstance(node.value, ast.Name)
        and node.value.id == "self"
    )


def _analyze_config_consumption(tree: ast.AST) -> _ConfigConsumption:
    """Derive one module's config-consumer surface (pure AST, no imports).

    Resolved forms:
    - ``config.<attr>`` and ``getattr(config, "<literal>")``;
    - simple aliases (``c = config``, tuple unpacking ``(c,) = (config,)``);
    - function/method/lambda parameters that receive a receiver from a call in
      the same module (positional or keyword);
    - ``self._config`` once the module assigns it from a receiver.

    Everything else that touches a receiver without a derivable attribute name
    is classified as an ``undecidable`` residual; a receiver handed to a
    module-level callee imported from another module is a cross-module pass.
    """
    # Local callables: names of functions/methods/classes and lambdas bound to
    # a simple name, so a call can propagate a receiver into their parameters.
    local_names: set[str] = set()
    imported: set[str] = set()
    defs: dict[str, list[list[str]]] = {}
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            local_names.add(node.name)
            if not isinstance(node, ast.ClassDef):
                defs.setdefault(node.name, []).append(_params_of(node))
        elif isinstance(node, ast.Lambda):
            local_names.add("<lambda>")
        elif isinstance(node, ast.Assign) and isinstance(node.value, ast.Lambda):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    defs.setdefault(target.id, []).append(_params_of(node.value))
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                imported.add(alias.asname or alias.name)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                imported.add((alias.asname or alias.name).split(".")[0])

    receivers: set[str] = {"config"}
    self_config = False

    def is_receiver(node: ast.AST) -> bool:
        if isinstance(node, ast.Name):
            return node.id in receivers
        return self_config and _is_self_config(node)

    def bind(target: ast.AST, value: ast.AST) -> bool:
        changed = False
        if isinstance(target, ast.Name):
            if is_receiver(value) and target.id not in receivers:
                receivers.add(target.id)
                changed = True
        elif isinstance(target, (ast.Tuple, ast.List)) and isinstance(
                value, (ast.Tuple, ast.List)):
            for element, element_value in zip(target.elts, value.elts):
                if is_receiver(element_value) and isinstance(element, ast.Name):
                    if element.id not in receivers:
                        receivers.add(element.id)
                        changed = True
        return changed

    changed = True
    while changed:
        self_config = self_config or any(
            isinstance(node, ast.Assign)
            and any(_is_self_config(t) for t in node.targets)
            and is_receiver(node.value)
            for node in ast.walk(tree)
        )
        changed = False
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if bind(target, node.value):
                        changed = True
            if (isinstance(node, ast.AnnAssign) and node.value is not None
                    and bind(node.target, node.value)):
                changed = True
            if isinstance(node, ast.Call):
                callees: list[list[str]] = []
                if isinstance(node.func, ast.Name):
                    callees = list(defs.get(node.func.id, []))
                elif isinstance(node.func, ast.Lambda):
                    callees = [_params_of(node.func)]
                for params in callees:
                    for index, arg in enumerate(node.args):
                        if (index < len(params) and is_receiver(arg)
                                and params[index] not in receivers):
                            receivers.add(params[index])
                            changed = True
                    for keyword in node.keywords:
                        if (keyword.arg and keyword.arg in params
                                and is_receiver(keyword.value)
                                and keyword.arg not in receivers):
                            receivers.add(keyword.arg)
                            changed = True

    parent: dict[ast.AST, ast.AST] = {}
    for node in ast.walk(tree):
        for child in ast.iter_child_nodes(node):
            parent[child] = node
    enclosing: dict[ast.AST, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for sub in ast.walk(node):
                enclosing[sub] = node.name

    attrs: set[str] = set()
    undecidable: list[str] = []

    def mark(node: ast.AST, form: str) -> None:
        undecidable.append(f"{enclosing.get(node, '<module>')}:{form}")

    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and is_receiver(node.value):
            if node.attr == "__dict__":
                mark(node, "config.__dict__")
            elif node.attr in (
                    "__getattribute__", "__getattr__", "__setattr__",
                    "__delattr__"):
                mark(node, f"config.{node.attr}(...)")
            elif not node.attr.startswith("_") and node.attr not in _DICT_LIKE_METHODS:
                attrs.add(node.attr)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.args:
            if node.func.id == "getattr" and len(node.args) >= 2 and is_receiver(node.args[0]):
                descriptor = node.args[1]
                if isinstance(descriptor, ast.Constant) and isinstance(descriptor.value, str):
                    value = descriptor.value
                    if not value.startswith("_") and value not in _DICT_LIKE_METHODS:
                        attrs.add(value)
                else:
                    mark(node, "getattr(config,<non-literal>)")
            if node.func.id == "vars" and is_receiver(node.args[0]):
                mark(node, "vars(config)")
            if node.func.id in ("setattr", "delattr") and is_receiver(node.args[0]):
                mark(node, f"{node.func.id}(config,...)")

    for node in ast.walk(tree):
        if not is_receiver(node):
            continue
        holder = parent.get(node)
        if holder is None:
            continue
        if isinstance(holder, ast.Subscript) and holder.value is node:
            mark(node, "config[<dynamic>]")
        elif isinstance(holder, ast.Starred) and holder.value is node:
            mark(node, "starred(config)")
        elif (isinstance(holder, ast.keyword) and holder.arg is None
                and holder.value is node):
            mark(node, "**config")
        elif isinstance(holder, ast.Return) and holder.value is node:
            mark(node, "return config")
        elif isinstance(holder, (ast.List, ast.Tuple, ast.Set, ast.Dict)):
            mark(node, "container(config)")
        elif (isinstance(holder, ast.Assign) and node in holder.targets
                and not isinstance(node, ast.Name) and not _is_self_config(node)):
            mark(node, "assign-to-nonname")

    receiver_functions: set[str] = set()
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if set(_params_of(node)) & receivers:
            receiver_functions.add(node.name)
        if self_config and any(
                isinstance(sub, ast.Attribute) and _is_self_config(sub.value)
                for sub in ast.walk(node)):
            receiver_functions.add(node.name)

    cross: set[str] = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Name):
            continue
        args = list(node.args) + [kw.value for kw in node.keywords]
        if not any(is_receiver(arg) for arg in args):
            continue
        name = node.func.id
        if name in local_names or name in _BUILTIN_CALL_NAMES:
            continue
        if name in imported:
            cross.add(f"{enclosing.get(node, '<module>')}->{_callee_repr(node.func)}")

    return _ConfigConsumption(
        attrs=tuple(sorted(attrs)),
        receiver_functions=tuple(sorted(receiver_functions)),
        undecidable=tuple(sorted(set(undecidable))),
        cross_module_passes=tuple(sorted(cross)),
    )


# Builtins that never consume a config attribute and are therefore not a
# cross-module pass when a receiver is passed to them.
_BUILTIN_CALL_NAMES = frozenset({
    "isinstance", "issubclass", "bool", "str", "len", "type", "repr", "id",
    "print", "format", "int", "set", "list", "dict", "tuple", "vars",
    "getattr", "setattr", "delattr", "hasattr",
})


def _scan_real_modules(root: Path) -> dict[str, _ConfigConsumption]:
    """Analyse every real ``.py`` module under *root* (pure AST)."""
    derived: dict[str, _ConfigConsumption] = {}
    for path in sorted(root.rglob("*.py")):
        if "__pycache__" in path.parts:
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"))
        consumption = _analyze_config_consumption(tree)
        if any(consumption):
            derived[path.relative_to(root).as_posix()] = consumption
    return derived


@functools.lru_cache(maxsize=4)
def _scan_real_modules_cached(root: str) -> dict[str, _ConfigConsumption]:
    return _scan_real_modules(Path(root))


def _derive_config_consumption(
    root: Path,
    *,
    extra_sources: dict[str, str] | None = None,
    exclude: tuple[str, ...] = (),
) -> dict[str, _ConfigConsumption]:
    """Derive the config-consumer surface for every module under *root*.

    Pure, deterministic AST parsing: no import side effects, no network, no
    writes.  A module is included when at least one projection is non-empty so
    a newly added consumer/receiver is auto-included.  A file that cannot be
    parsed fails the gate loudly rather than being silently skipped.

    ``extra_sources`` are synthetic modules (name -> source) analysed exactly
    like files on disk; ``exclude`` removes real modules.  The resident
    controls use these to mutate the scanned package without touching it.
    """
    derived = dict(_scan_real_modules_cached(str(root)))
    for relative in exclude:
        derived.pop(relative, None)
    for relative, source in (extra_sources or {}).items():
        consumption = _analyze_config_consumption(ast.parse(source))
        if any(consumption):
            derived[relative] = consumption
    return derived


def _project(
    derived: dict[str, _ConfigConsumption], field: str,
) -> dict[str, tuple[str, ...]]:
    """Project one field of the derived consumption, dropping empty modules."""
    return {
        module: getattr(consumption, field)
        for module, consumption in derived.items()
        if getattr(consumption, field)
    }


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


def _hide_facade_attr(facade: Any, name: str) -> Any:
    """Make *name* appear absent on *facade* for every contract attribute.

    Instance attributes are deleted; class-level attributes (methods and
    properties) are shadowed by a dynamically created subclass whose descriptor
    raises ``AttributeError`` so the facade ``__getattr__`` fail-closed path
    takes over.  Returns the (possibly re-typed) facade.
    """
    try:
        delattr(facade, name)
    except AttributeError:
        pass
    else:
        if not hasattr(facade, name):
            return facade

    def _missing(_self: Any) -> Any:
        raise AttributeError(name)

    hidden_type = type(
        f"_FacadeHidden_{name}", (type(facade),), {name: property(_missing)})
    facade.__class__ = hidden_type
    return facade


class _ReadOnlyApiHarness:
    """A live loopback API server whose read-only facade hides a dynamic set.

    The hidden set is mutable so a parameterized test can reuse one server and
    toggle each contract attribute in turn.
    """

    def __init__(
        self, test: unittest.TestCase, raw: dict, hidden: set[str] | None = None,
        **env: str,
    ):
        self._test = test
        self.tmp = tempfile.TemporaryDirectory()
        test.addCleanup(self.tmp.cleanup)
        self.data_dir = os.path.join(self.tmp.name, "data")
        os.makedirs(self.data_dir, exist_ok=True)
        self.doc = validate_and_build_config_v2(raw)
        patcher = _env(**env)
        try:
            real = _V2ReadOnlyConfig(
                self.doc, data_dir=self.data_dir,
                listen_host="127.0.0.1", listen_port=0)
        finally:
            patcher.stop()
        self.hidden = hidden if hidden is not None else set()
        self.config = _AttributeHidden(real, self.hidden)
        self.db_path = os.path.join(self.data_dir, "crl.db")
        conn = database.connect(self.db_path)
        database.migrate(conn)
        conn.close()
        from crl.api import _load_static_files, create_server
        _load_static_files()
        self.server = create_server(self.config, self.db_path)
        self._thread = threading.Thread(
            target=self.server.serve_forever, daemon=True)
        self._thread.start()
        self.host = self.config.listen_host
        self.port = self.server.server_address[1]

    def close(self) -> None:
        try:
            self.server.shutdown()
            self.server.server_close()
        finally:
            self._thread.join(timeout=2)

    def request(self, method: str, path: str, body: bytes | None = None,
                headers: dict | None = None):
        conn = http.client.HTTPConnection(self.host, self.port, timeout=5)
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        parsed = None
        if data:
            try:
                parsed = json.loads(data)
            except json.JSONDecodeError:
                parsed = None
        return resp.status, parsed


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
    def _derived(self) -> dict[str, _ConfigConsumption]:
        return _derive_config_consumption(_CRL_ROOT)

    def _with_synthetic_module(
        self, source: str,
    ) -> dict[str, _ConfigConsumption]:
        """Derive the package surface plus a synthetic consumer module."""
        return _derive_config_consumption(
            _CRL_ROOT,
            extra_sources={"audit_synthetic_consumer.py": source},
        )

    def test_derived_consumer_attrs_match_frozen_expected(self):
        """The attribute map is mechanically derived, not hard-coded."""
        self.assertEqual(
            _project(self._derived(), "attrs"),
            EXPECTED_CONFIG_CONSUMER_ATTRS_BY_MODULE,
        )

    def test_derived_receiver_functions_match_frozen_expected(self):
        """The set of functions that receive config is frozen."""
        self.assertEqual(
            _project(self._derived(), "receiver_functions"),
            EXPECTED_CONFIG_RECEIVER_FUNCTIONS_BY_MODULE,
        )

    def test_undeclared_undecidable_access_fails_gate(self):
        """Undecidable accesses are an explicit, frozen residual set."""
        self.assertEqual(
            _project(self._derived(), "undecidable"),
            EXPECTED_UNDECIDABLE_CONFIG_ACCESSES_BY_MODULE,
        )

    def test_undeclared_cross_module_pass_fails_gate(self):
        """Cross-module receiver passes are an explicit, frozen set."""
        self.assertEqual(
            _project(self._derived(), "cross_module_passes"),
            EXPECTED_CROSS_MODULE_CONFIG_PASSES_BY_MODULE,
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

    def test_frozen_attribute_set_matches_derived_batch_modules(self):
        """The v2 Worker facade contract is the derived batch-family union."""
        derived = self._derived()
        batch_attrs: set[str] = set()
        for module in _BATCH_CONSUMER_MODULES:
            batch_attrs |= set(derived[module].attrs)
        self.assertEqual(batch_attrs, set(EXPECTED_CONSUMER_CONFIG_ATTRS))

    def test_frozen_read_only_attribute_set_matches_derived_consumers(self):
        """The read-only facade contract covers api.py + the batch family."""
        derived = self._derived()
        read_only_attrs: set[str] = set()
        for module in _READ_ONLY_CONSUMER_MODULES:
            read_only_attrs |= set(derived[module].attrs)
        self.assertEqual(
            read_only_attrs, set(EXPECTED_READ_ONLY_FACADE_ATTRS))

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

    # -- coverage-class controls: mutation must make the gate fail ----------

    def test_control_new_config_consumer_module_fails_gate(self):
        """A newly added config consumer module is auto-included."""
        derived = self._with_synthetic_module(
            "def use(config):\n    return config.audit_new_required\n")
        self.assertNotEqual(
            _project(derived, "attrs"),
            EXPECTED_CONFIG_CONSUMER_ATTRS_BY_MODULE)
        self.assertEqual(
            derived["audit_synthetic_consumer.py"].attrs,
            ("audit_new_required",))

    def test_control_removed_consumer_module_fails_gate(self):
        """Removing a consumer module makes the derived map differ."""
        derived = _derive_config_consumption(
            _CRL_ROOT, exclude=("operation_eligibility.py",))
        self.assertNotEqual(
            _project(derived, "attrs"),
            EXPECTED_CONFIG_CONSUMER_ATTRS_BY_MODULE)

    def test_control_shrunk_frozen_module_set_fails_gate(self):
        """Shrinking the frozen module set fails the equality gate."""
        derived = _project(self._derived(), "attrs")
        shrunk = dict(EXPECTED_CONFIG_CONSUMER_ATTRS_BY_MODULE)
        del shrunk["operation_eligibility.py"]
        self.assertNotEqual(derived, shrunk)

    def test_control_expanded_frozen_module_set_fails_gate(self):
        """Expanding the frozen module set fails the equality gate."""
        derived = _project(self._derived(), "attrs")
        expanded = dict(EXPECTED_CONFIG_CONSUMER_ATTRS_BY_MODULE)
        expanded["audit_synthetic_consumer.py"] = ("audit_new_required",)
        self.assertNotEqual(derived, expanded)

    def test_control_changed_attribute_reference_fails_gate(self):
        """A changed reference in an existing module fails the gate."""
        derived = _project(self._derived(), "attrs")
        changed = dict(EXPECTED_CONFIG_CONSUMER_ATTRS_BY_MODULE)
        changed["operation_eligibility.py"] = tuple(sorted(
            set(changed["operation_eligibility.py"]) | {"audit_new_required"}))
        self.assertNotEqual(derived, changed)

    def test_control_shrinking_frozen_attribute_set_fails_gate(self):
        """The frozen attribute set is not a dynamic count."""
        derived = self._derived()
        batch_attrs: set[str] = set()
        for module in _BATCH_CONSUMER_MODULES:
            batch_attrs |= set(derived[module].attrs)
        reduced = set(EXPECTED_CONSUMER_CONFIG_ATTRS)
        reduced.discard("trusted_upstream_options_for_repository")
        self.assertNotEqual(batch_attrs, reduced)

    def test_control_alias_assignment_reference_fails_gate(self):
        """§4.13: ``c = config; c.x`` is no longer a silent escape."""
        derived = self._with_synthetic_module(
            "def use(config):\n"
            "    c = config\n"
            "    return c.alias_required\n")
        self.assertNotEqual(
            _project(derived, "attrs"),
            EXPECTED_CONFIG_CONSUMER_ATTRS_BY_MODULE)
        self.assertEqual(
            derived["audit_synthetic_consumer.py"].attrs,
            ("alias_required",))

    def test_control_tuple_alias_reference_fails_gate(self):
        """Tuple-unpacking an alias is resolved too."""
        derived = self._with_synthetic_module(
            "def use(config):\n"
            "    (c,) = (config,)\n"
            "    return c.tuple_required\n")
        self.assertNotEqual(
            _project(derived, "attrs"),
            EXPECTED_CONFIG_CONSUMER_ATTRS_BY_MODULE)
        self.assertEqual(
            derived["audit_synthetic_consumer.py"].attrs,
            ("tuple_required",))

    def test_control_helper_parameter_propagation_fails_gate(self):
        """A helper that receives config and reads an attribute is resolved."""
        derived = self._with_synthetic_module(
            "def helper(cfg):\n"
            "    return cfg.helper_required\n"
            "def caller():\n"
            "    return helper(config)\n")
        self.assertNotEqual(
            _project(derived, "attrs"),
            EXPECTED_CONFIG_CONSUMER_ATTRS_BY_MODULE)
        self.assertEqual(
            derived["audit_synthetic_consumer.py"].attrs,
            ("helper_required",))

    def test_control_keyword_helper_propagation_fails_gate(self):
        """Keyword-argument parameter propagation is resolved too."""
        derived = self._with_synthetic_module(
            "def helper(cfg):\n"
            "    return cfg.keyword_required\n"
            "def caller():\n"
            "    return helper(cfg=config)\n")
        self.assertNotEqual(
            _project(derived, "attrs"),
            EXPECTED_CONFIG_CONSUMER_ATTRS_BY_MODULE)
        self.assertEqual(
            derived["audit_synthetic_consumer.py"].attrs,
            ("keyword_required",))

    def test_control_lambda_parameter_propagation_fails_gate(self):
        """A lambda parameter bound to config is resolved."""
        derived = self._with_synthetic_module(
            "def use(config):\n"
            "    read = lambda cfg: cfg.lambda_required\n"
            "    return read(config)\n")
        self.assertNotEqual(
            _project(derived, "attrs"),
            EXPECTED_CONFIG_CONSUMER_ATTRS_BY_MODULE)
        self.assertEqual(
            derived["audit_synthetic_consumer.py"].attrs,
            ("lambda_required",))

    def test_control_self_config_reference_fails_gate(self):
        """``self._config = config`` plus ``self._config.x`` is resolved."""
        derived = self._with_synthetic_module(
            "class Consumer:\n"
            "    def __init__(self, config):\n"
            "        self._config = config\n"
            "    def read(self):\n"
            "        return self._config.self_required\n")
        self.assertNotEqual(
            _project(derived, "attrs"),
            EXPECTED_CONFIG_CONSUMER_ATTRS_BY_MODULE)
        consumption = derived["audit_synthetic_consumer.py"]
        self.assertIn("self_required", consumption.attrs)
        self.assertIn("read", consumption.receiver_functions)

    def test_control_vars_config_fails_gate(self):
        """§4.13: ``vars(config)`` is a fail-closed declared residual."""
        derived = self._with_synthetic_module(
            "def use(config):\n    return vars(config)\n")
        self.assertNotEqual(
            _project(derived, "undecidable"),
            EXPECTED_UNDECIDABLE_CONFIG_ACCESSES_BY_MODULE)
        self.assertEqual(
            derived["audit_synthetic_consumer.py"].undecidable,
            ("use:vars(config)",))

    def test_control_nonliteral_getattr_fails_gate(self):
        """A non-literal ``getattr(config, name)`` is fail-closed."""
        derived = self._with_synthetic_module(
            "def use(config, name):\n    return getattr(config, name)\n")
        self.assertNotEqual(
            _project(derived, "undecidable"),
            EXPECTED_UNDECIDABLE_CONFIG_ACCESSES_BY_MODULE)
        self.assertEqual(
            derived["audit_synthetic_consumer.py"].undecidable,
            ("use:getattr(config,<non-literal>)",))

    def test_control_dict_attribute_fails_gate(self):
        """``config.__dict__`` is fail-closed."""
        derived = self._with_synthetic_module(
            "def use(config):\n    return config.__dict__\n")
        self.assertEqual(
            derived["audit_synthetic_consumer.py"].undecidable,
            ("use:config.__dict__",))

    def test_control_dunder_access_fails_gate(self):
        """A dunder accessor on a receiver is fail-closed."""
        derived = self._with_synthetic_module(
            "def use(config):\n"
            "    return config.__getattribute__('dunder_required')\n")
        self.assertEqual(
            derived["audit_synthetic_consumer.py"].undecidable,
            ("use:config.__getattribute__(...)",))

    def test_control_double_star_receiver_fails_gate(self):
        """Splatting a receiver into a call is fail-closed."""
        derived = self._with_synthetic_module(
            "def use(config):\n    return dict(**config)\n")
        self.assertEqual(
            derived["audit_synthetic_consumer.py"].undecidable,
            ("use:**config",))

    def test_control_subscript_fails_gate(self):
        """A subscript on a receiver is fail-closed."""
        derived = self._with_synthetic_module(
            "def use(config):\n    return config[0]\n")
        self.assertEqual(
            derived["audit_synthetic_consumer.py"].undecidable,
            ("use:config[<dynamic>]",))

    def test_control_returned_receiver_fails_gate(self):
        """Returning a receiver (an escape) is fail-closed."""
        derived = self._with_synthetic_module(
            "def use(config):\n    return config\n")
        self.assertEqual(
            derived["audit_synthetic_consumer.py"].undecidable,
            ("use:return config",))

    def test_control_container_receiver_fails_gate(self):
        """Storing a receiver in a container is fail-closed."""
        derived = self._with_synthetic_module(
            "def use(config):\n    return [config]\n")
        self.assertEqual(
            derived["audit_synthetic_consumer.py"].undecidable,
            ("use:container(config)",))

    def test_control_new_receiver_function_fails_gate(self):
        """A new attr-less receiver function still fails the frozen set."""
        derived = self._with_synthetic_module(
            "def use(config):\n    return 1\n")
        self.assertNotEqual(
            _project(derived, "receiver_functions"),
            EXPECTED_CONFIG_RECEIVER_FUNCTIONS_BY_MODULE)
        self.assertEqual(
            derived["audit_synthetic_consumer.py"].receiver_functions,
            ("use",))

    def test_control_cross_module_pass_fails_gate(self):
        """A new cross-module receiver pass fails the frozen set."""
        derived = self._with_synthetic_module(
            "from .operation_eligibility import compute_artifact_eligibility\n"
            "def use(config):\n"
            "    return compute_artifact_eligibility(config)\n")
        self.assertNotEqual(
            _project(derived, "cross_module_passes"),
            EXPECTED_CROSS_MODULE_CONFIG_PASSES_BY_MODULE)
        self.assertEqual(
            derived["audit_synthetic_consumer.py"].cross_module_passes,
            ("use->compute_artifact_eligibility",))

    def test_control_shrinking_frozen_receiver_set_fails_gate(self):
        """Removing a receiver function from the frozen set fails."""
        derived = _project(self._derived(), "receiver_functions")
        shrunk = {
            module: tuple(name for name in names if name != "__init__")
            for module, names in EXPECTED_CONFIG_RECEIVER_FUNCTIONS_BY_MODULE.items()
        }
        self.assertNotEqual(derived, shrunk)

    def test_control_expanding_frozen_undecidable_set_fails_gate(self):
        """Expanding the frozen undecidable set fails the equality gate."""
        derived = _project(self._derived(), "undecidable")
        expanded = dict(EXPECTED_UNDECIDABLE_CONFIG_ACCESSES_BY_MODULE)
        expanded.setdefault("api.py", ())
        expanded["api.py"] = expanded["api.py"] + ("audit:vars(config)",)
        self.assertNotEqual(derived, expanded)

    def test_control_expanding_frozen_cross_module_set_fails_gate(self):
        """Expanding the frozen cross-module set fails the equality gate."""
        derived = _project(self._derived(), "cross_module_passes")
        expanded = dict(EXPECTED_CROSS_MODULE_CONFIG_PASSES_BY_MODULE)
        expanded.setdefault("api.py", ())
        expanded["api.py"] = expanded["api.py"] + ("audit->audit_callee",)
        self.assertNotEqual(derived, expanded)


# ---------------------------------------------------------------------------
# M1-F3 — upstream-origin gap is stable / non-fillable, never a crash
# ---------------------------------------------------------------------------

class M1ResidentCoverageIntegrityTests(unittest.TestCase):
    def test_m1_required_resident_gate_is_independently_present(self):
        """Keep the M1 named-set gate alive outside its own test module."""
        import importlib

        m1 = importlib.import_module("tests.test_m1_f1f2_remediation")
        expected = set(m1.REQUIRED_RESIDENT_TESTS)
        loader = unittest.TestLoader()
        suite = loader.loadTestsFromModule(m1)
        delivered: set[str] = set()

        def collect(node: unittest.TestSuite | unittest.TestCase) -> None:
            if isinstance(node, unittest.TestSuite):
                for child in node:
                    collect(child)
                return
            delivered.add(f"{type(node).__name__}.{node._testMethodName}")

        collect(suite)
        self.assertIn(
            "ResidentCoverageGateTests.test_required_resident_test_set_is_exactly_delivered",
            delivered,
        )
        self.assertEqual(delivered, expected)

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

    def test_diagnostic_redacts_standard_digest_parameter_list(self):
        """A standard multi-parameter Digest header is de-valued as a whole."""
        message = (
            'Digest username="robot", realm="registry", '
            f'nonce="{_DIGEST_NONCE}", uri="/v2/team/app/manifests/latest", '
            f'response="{_DIGEST_RESPONSE}", qop=auth, nc=00000001, '
            'cnonce="abcdef0123456789", opaque="deadbeef", algorithm=MD5'
        )
        diagnostic = batch_failure_diagnostic(RuntimeError(message))
        for canary in _DIGEST_CANARIES:
            self.assertNotIn(canary, diagnostic)
            self.assertNotIn(canary[:12], diagnostic)
        self.assertIn("Digest ***", diagnostic)
        self.assertLessEqual(
            len(diagnostic), len("RuntimeError: ") + 200)

    def test_diagnostic_redacts_digest_case_insensitive_and_quoted_commas(self):
        message = (
            'dIgEsT Username="robot,admin", nonce="' + _DIGEST_NONCE + '", '
            'RESPONSE="' + _DIGEST_RESPONSE + '", qop="auth, auth-int"'
        )
        diagnostic = batch_failure_diagnostic(RuntimeError(message))
        for canary in _DIGEST_CANARIES:
            self.assertNotIn(canary, diagnostic)
            self.assertNotIn(canary[:12], diagnostic)

    def test_diagnostic_redacts_auth_header_with_unknown_scheme(self):
        """An explicit Authorization header with any scheme is de-valued."""
        for header in ("Authorization", "Proxy-Authorization"):
            message = (
                f'{header}: NewFutureScheme nonce="{_DIGEST_NONCE}", '
                f'response="{_DIGEST_RESPONSE}", custom="value"'
            )
            diagnostic = batch_failure_diagnostic(RuntimeError(message))
            for canary in _DIGEST_CANARIES:
                self.assertNotIn(canary, diagnostic)
                self.assertNotIn(canary[:12], diagnostic)

    def test_diagnostic_redacts_bare_digest_parameter_list(self):
        """A Digest parameter list whose scheme word was dropped is de-valued."""
        message = (
            f'nonce="{_DIGEST_NONCE}", response="{_DIGEST_RESPONSE}", '
            'qop=auth, nc=00000001'
        )
        diagnostic = batch_failure_diagnostic(RuntimeError(message))
        for canary in _DIGEST_CANARIES:
            self.assertNotIn(canary, diagnostic)
            self.assertNotIn(canary[:12], diagnostic)

    def test_diagnostic_redacts_digest_crossing_truncation_boundary(self):
        """The whole Digest list is removed before the 200-char truncation."""
        message = (
            "A" * 160
            + ' Digest username="u", nonce="' + _DIGEST_NONCE
            + '", response="' + _DIGEST_RESPONSE + '", qop=auth'
        )
        self.assertGreater(len("A" * 160 + ' Digest username="u", nonce="'), 150)
        diagnostic = batch_failure_diagnostic(RuntimeError(message))
        for canary in _DIGEST_CANARIES:
            self.assertNotIn(canary, diagnostic)
            self.assertNotIn(canary[:12], diagnostic)
        self.assertIn("Digest ***", diagnostic)

    def test_diagnostic_redacts_digest_with_whitespace_around_equals(self):
        """RFC 7235 auth-param BWS around ``=`` is accepted (R3-F2)."""
        message = (
            'Digest username = "robot", realm = "registry", '
            f'nonce = "{_DIGEST_NONCE}", '
            'uri = "/v2/team/app/manifests/latest", '
            f'response = "{_DIGEST_RESPONSE}", qop = auth, nc = 00000001, '
            'cnonce = "abcdef0123456789", opaque = "deadbeef"'
        )
        diagnostic = batch_failure_diagnostic(RuntimeError(message))
        for canary in _DIGEST_CANARIES:
            self.assertNotIn(canary, diagnostic)
            self.assertNotIn(canary[:12], diagnostic)
        self.assertIn("Digest ***", diagnostic)

    def test_diagnostic_redacts_bare_digest_with_whitespace(self):
        """A bare Digest parameter list with BWS is de-valued (R3-F2)."""
        message = (
            f'nonce = "{_DIGEST_NONCE}", response = "{_DIGEST_RESPONSE}", '
            'qop = auth, nc = 00000001'
        )
        diagnostic = batch_failure_diagnostic(RuntimeError(message))
        for canary in _DIGEST_CANARIES:
            self.assertNotIn(canary, diagnostic)
            self.assertNotIn(canary[:12], diagnostic)

    def test_diagnostic_redacts_bws_digest_with_tabs_and_case(self):
        """Tabs are valid BWS; the rules stay case-insensitive."""
        message = (
            'dIgEsT\tusername\t=\t"robot",\t'
            'NONCE\t=\t"' + _DIGEST_NONCE + '",\t'
            'response\t=\t"' + _DIGEST_RESPONSE + '"\t,\tqop\t=\tauth'
        )
        diagnostic = batch_failure_diagnostic(RuntimeError(message))
        for canary in _DIGEST_CANARIES:
            self.assertNotIn(canary, diagnostic)
            self.assertNotIn(canary[:12], diagnostic)

    def test_diagnostic_redacts_bws_digest_crossing_boundary(self):
        """BWS Digest is de-valued before the 200-char truncation."""
        message = (
            "A" * 150
            + ' Digest username = "u", nonce = "' + _DIGEST_NONCE
            + '", response = "' + _DIGEST_RESPONSE + '", qop = auth'
        )
        diagnostic = batch_failure_diagnostic(RuntimeError(message))
        for canary in _DIGEST_CANARIES:
            self.assertNotIn(canary, diagnostic)
            self.assertNotIn(canary[:12], diagnostic)
        self.assertIn("Digest ***", diagnostic)

    def test_bws_digest_canary_not_leaked_in_operation_or_events(self):
        """Sink 1/2 with BWS Digest (R3-F2)."""
        harness, artifact_id, config = self._seeded()
        _batch_id, parent_id = self._queue_parent(harness, config, artifact_id)
        worker = Worker(config)
        message = (
            'Digest username = "robot", nonce = "' + _DIGEST_NONCE
            + '", response = "' + _DIGEST_RESPONSE + '", qop = auth'
        )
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
        for canary in _DIGEST_CANARIES:
            self.assertNotIn(canary, blob)
            self.assertNotIn(canary[:12], blob)

    def test_bws_digest_canary_not_leaked_in_batch_event_or_stderr(self):
        """Sink 3/4 with BWS Digest (R3-F2)."""
        harness, artifact_id, config = self._seeded()
        batch_id, _parent_id = self._queue_parent(
            harness, config, artifact_id)
        message = (
            'Digest username = "robot", nonce = "' + _DIGEST_NONCE
            + '", response = "' + _DIGEST_RESPONSE + '"'
        )
        with unittest.mock.patch(
                "crl.artifact_evidence_batch_coordinator.compute_batch_plan",
                side_effect=ValueError(message)):
            coordinator_tick(harness.db_path, config, harness.objects_dir)
        events = " ".join(e["message"] for e in harness.batch_events(batch_id))
        self.assertIn("ValueError", events)
        for canary in _DIGEST_CANARIES:
            self.assertNotIn(canary, events)
            self.assertNotIn(canary[:12], events)

        worker = Worker(config)
        buffer = io.StringIO()
        with unittest.mock.patch(
                "crl.artifact_evidence_batch_coordinator.coordinator_tick",
                side_effect=ValueError(message)), \
                contextlib.redirect_stderr(buffer):
            worker._reconcile_artifact_evidence_batches()
        captured = buffer.getvalue()
        self.assertIn("ValueError", captured)
        for canary in _DIGEST_CANARIES:
            self.assertNotIn(canary, captured)
            self.assertNotIn(canary[:12], captured)

    def test_control_disabling_redaction_leaks_bws_digest(self):
        """§4.13: without redaction the BWS Digest canaries are visible."""
        message = (
            'Digest username = "robot", nonce = "' + _DIGEST_NONCE
            + '", response = "' + _DIGEST_RESPONSE + '"'
        )
        with unittest.mock.patch(
                "crl.artifact_evidence_batch_coordinator._redact_shapes",
                lambda text: text), \
                unittest.mock.patch(
                    "crl.artifact_evidence_batch_coordinator._redact_values",
                    lambda text, secrets: text):
            leaked = batch_failure_diagnostic(RuntimeError(message))
        for canary in _DIGEST_CANARIES:
            self.assertIn(canary, leaked)

    def test_digest_canary_not_leaked_in_operation_or_events(self):
        """Sink 1/2: Operation error_message/status_reason/operation_events."""
        harness, artifact_id, config = self._seeded()
        _batch_id, parent_id = self._queue_parent(harness, config, artifact_id)
        worker = Worker(config)
        message = (
            'Digest username="robot", nonce="' + _DIGEST_NONCE + '", '
            'response="' + _DIGEST_RESPONSE + '", qop=auth, nc=00000001'
        )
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
        for canary in _DIGEST_CANARIES:
            self.assertNotIn(canary, blob)
            self.assertNotIn(canary[:12], blob)

    def test_digest_canary_not_leaked_in_batch_event_or_stderr(self):
        """Sink 3/4: Batch event message and the Worker tick stderr fallback."""
        harness, artifact_id, config = self._seeded()
        batch_id, _parent_id = self._queue_parent(
            harness, config, artifact_id)
        message = (
            'Digest username="robot", nonce="' + _DIGEST_NONCE + '", '
            'response="' + _DIGEST_RESPONSE + '"'
        )
        with unittest.mock.patch(
                "crl.artifact_evidence_batch_coordinator.compute_batch_plan",
                side_effect=ValueError(message)):
            coordinator_tick(harness.db_path, config, harness.objects_dir)
        events = " ".join(e["message"] for e in harness.batch_events(batch_id))
        self.assertIn("ValueError", events)
        for canary in _DIGEST_CANARIES:
            self.assertNotIn(canary, events)
            self.assertNotIn(canary[:12], events)

        worker = Worker(config)
        buffer = io.StringIO()
        with unittest.mock.patch(
                "crl.artifact_evidence_batch_coordinator.coordinator_tick",
                side_effect=ValueError(message)), \
                contextlib.redirect_stderr(buffer):
            worker._reconcile_artifact_evidence_batches()
        captured = buffer.getvalue()
        self.assertIn("ValueError", captured)
        for canary in _DIGEST_CANARIES:
            self.assertNotIn(canary, captured)
            self.assertNotIn(canary[:12], captured)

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

    def test_diagnostic_fail_safe_on_throwing_adapter_iterator(self):
        class _ThrowingAdapters:
            def __iter__(self):
                raise RuntimeError("adapter boom")

        class _ThrowingDoc:
            adapters = _ThrowingAdapters()

        class _ThrowingDocConfig:
            _doc = _ThrowingDoc()

            def __getattr__(self, name):
                raise RuntimeError(f"getattr boom: {name}")

        diagnostic = batch_failure_diagnostic(
            RuntimeError("failed token=" + _UNKNOWN_TOKEN), _ThrowingDocConfig())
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

    def test_control_disabling_redaction_leaks_digest_canary(self):
        """§4.13: without redaction the Digest nonce/response are visible."""
        message = (
            'Digest username="robot", nonce="' + _DIGEST_NONCE + '", '
            'response="' + _DIGEST_RESPONSE + '"'
        )
        with unittest.mock.patch(
                "crl.artifact_evidence_batch_coordinator._redact_shapes",
                lambda text: text), \
                unittest.mock.patch(
                    "crl.artifact_evidence_batch_coordinator._redact_values",
                    lambda text, secrets: text):
            leaked = batch_failure_diagnostic(RuntimeError(message))
        for canary in _DIGEST_CANARIES:
            self.assertIn(canary, leaked)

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


# ---------------------------------------------------------------------------
# R3-F1 structural fix — executable, load-bearing config-facade contract
# ---------------------------------------------------------------------------

class ConfigFacadeRuntimeGateTests(unittest.TestCase):
    """The runtime facade contract is the load-bearing R3-F1 guarantee.

    The static inventory gate above is advisory: indirect spellings such as
    ``operator.attrgetter``/``functools.partial``/``config.get`` do not change
    its frozen sets.  These tests exercise the executable contract that
    replaces it — a facade missing a consumer-required attribute fails closed
    with the stable ``config_facade_incomplete`` code (never an unhandled
    ``AttributeError`` crash), at Worker startup and before the batch path.
    """

    # A declared batch-family attribute accessed directly (not via a
    # getattr-default) by the coordinator/eligibility path.
    _HIDDEN = "ops_artifact_evidence_batches_max_active_child_operations"
    _DIRECT_HIDDEN = "harbor_origin"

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
                    idempotency_key="aeb-runtime-gate-key",
                    requested_by="test")
                conn.commit()
            except BaseException:
                conn.rollback()
                raise
        return created["batchId"], created["operationId"]

    def test_contract_constants_match_the_frozen_batch_union(self):
        """The runtime contract is the same frozen batch-family contract."""
        self.assertEqual(
            set(BATCH_FAMILY_CONFIG_ATTRS), set(EXPECTED_CONSUMER_CONFIG_ATTRS))
        self.assertTrue(
            READ_ONLY_BATCH_CONFIG_ATTRS <= BATCH_FAMILY_CONFIG_ATTRS)

    def test_complete_facades_satisfy_their_contracts(self):
        patcher = _env()
        try:
            harness = _Harness(self, _batch_ops_doc())
            worker_config = harness.worker_config()
            read_only = harness.read_only_config()
        finally:
            patcher.stop()
        self.assertEqual(
            missing_config_facade_attrs(worker_config, BATCH_FAMILY_CONFIG_ATTRS),
            ())
        self.assertEqual(
            missing_config_facade_attrs(read_only, READ_ONLY_BATCH_CONFIG_ATTRS),
            ())
        require_config_facade(worker_config)
        require_config_facade(read_only, READ_ONLY_BATCH_CONFIG_ATTRS)

    def test_require_config_facade_lists_missing_attributes(self):
        patcher = _env()
        try:
            harness = _Harness(self, _batch_ops_doc())
            config = harness.worker_config()
        finally:
            patcher.stop()
        delattr(config, self._HIDDEN)
        with self.assertRaises(ConfigFacadeIncomplete) as ctx:
            require_config_facade(config)
        self.assertEqual(ctx.exception.code, CONFIG_FACADE_INCOMPLETE_CODE)
        self.assertEqual(ctx.exception.missing, (self._HIDDEN,))
        diagnostic = config_facade_incomplete_diagnostic(ctx.exception)
        self.assertIn(CONFIG_FACADE_INCOMPLETE_CODE, diagnostic)
        self.assertIn(self._HIDDEN, diagnostic)

    def test_facade_getattr_fails_closed_with_stable_code(self):
        patcher = _env()
        try:
            harness = _Harness(self, _batch_ops_doc())
            config = harness.worker_config()
        finally:
            patcher.stop()
        with self.assertRaises(ConfigFacadeIncomplete) as ctx:
            config.audit_missing_attribute
        self.assertEqual(ctx.exception.code, CONFIG_FACADE_INCOMPLETE_CODE)
        self.assertEqual(ctx.exception.missing, ("audit_missing_attribute",))

    def test_read_only_facade_getattr_fails_closed(self):
        patcher = _env()
        try:
            harness = _Harness(self, _batch_ops_doc())
            read_only = harness.read_only_config()
        finally:
            patcher.stop()
        with self.assertRaises(ConfigFacadeIncomplete) as ctx:
            read_only.audit_read_only_missing
        self.assertEqual(ctx.exception.code, CONFIG_FACADE_INCOMPLETE_CODE)

    def test_facade_getattr_preserves_hasattr_and_default(self):
        """Fail-closed must not break ``hasattr`` / ``getattr(..., default)``."""
        patcher = _env()
        try:
            harness = _Harness(self, _batch_ops_doc())
            config = harness.worker_config()
        finally:
            patcher.stop()
        self.assertFalse(hasattr(config, "audit_missing_attribute"))
        self.assertEqual(
            getattr(config, "audit_missing_attribute", "fallback"), "fallback")

    def test_registered_indirect_forms_fail_closed_at_runtime(self):
        """The exact R3-F1 indirect spellings now fail closed, not crash."""
        patcher = _env()
        try:
            harness = _Harness(self, _batch_ops_doc())
            config = harness.worker_config()
        finally:
            patcher.stop()
        with self.assertRaises(ConfigFacadeIncomplete):
            operator.attrgetter("audit_attrgetter")(config)
        with self.assertRaises(ConfigFacadeIncomplete):
            functools.partial(getattr, config, "audit_partial")()
        with self.assertRaises(ConfigFacadeIncomplete):
            config.get("audit_dict_like")
        with self.assertRaises(ConfigFacadeIncomplete):
            getattr(config, "audit_variable")
        # ``__class__`` is provided by the object model, not the facade.
        self.assertIsNotNone(config.__class__)

    def test_object_getattribute_bypass_is_a_declared_residual(self):
        """``object.__getattribute__`` bypasses Python attribute hooks.

        Registered as an inherent residual of the runtime approach: it raises a
        plain ``AttributeError`` that ``__getattr__`` cannot convert, and it is
        therefore *not* claimed as covered (see the module docstring).
        """
        patcher = _env()
        try:
            harness = _Harness(self, _batch_ops_doc())
            config = harness.worker_config()
        finally:
            patcher.stop()
        with self.assertRaises(AttributeError) as ctx:
            object.__getattribute__(config, "audit_object_dunder")
        self.assertNotIsInstance(ctx.exception, ConfigFacadeIncomplete)

    def test_fail_safe_when_hasattr_raises(self):
        """A pathological facade degrades to a stable failure, not a crash."""
        class _ExplodingConfig:
            def __getattribute__(self, name):
                raise RuntimeError(f"boom: {name}")

        with self.assertRaises(ConfigFacadeIncomplete) as ctx:
            require_config_facade(_ExplodingConfig(), {"a", "b"})
        self.assertEqual(ctx.exception.code, CONFIG_FACADE_INCOMPLETE_CODE)
        self.assertEqual(ctx.exception.missing, ("a", "b"))

    def test_worker_startup_rejects_incomplete_facade(self):
        patcher = _env(
            CRL_VERIFIER_TOKEN=_VERIFIER_TOKEN,
            CRL_SIGNER_TOKEN=_SIGNER_TOKEN,
            TRIVY_SERVER_TOKEN=_TRIVY_TOKEN)
        try:
            harness = _Harness(self, _batch_ops_doc())
            config = harness.worker_config()
        finally:
            patcher.stop()
        delattr(config, self._HIDDEN)
        with self.assertRaises(ConfigError) as ctx:
            Worker(config)
        self.assertIn(CONFIG_FACADE_INCOMPLETE_CODE, str(ctx.exception))
        self.assertIn(self._HIDDEN, str(ctx.exception))

    def test_worker_batch_handler_fails_closed_on_missing_attribute(self):
        """No AttributeError crash: a stable terminal Operation result."""
        harness, artifact_id, config = self._seeded()
        _batch_id, parent_id = self._queue_parent(harness, config, artifact_id)
        worker = Worker(config)
        delattr(worker._config, self._HIDDEN)
        exit_code = worker.run_once(operation_id=parent_id)
        self.assertEqual(exit_code, 1)
        parent = harness.operation(parent_id)
        self.assertEqual(parent["status"], "failed")
        self.assertEqual(parent["error_code"], CONFIG_FACADE_INCOMPLETE_CODE)
        self.assertIn(self._HIDDEN, parent["error_message"])
        self.assertIn(self._HIDDEN, parent["status_reason"])
        self.assertIn(
            CONFIG_FACADE_INCOMPLETE_CODE,
            harness.operation_event_blobs(parent_id))

    def test_control_disabling_runtime_gate_loses_stable_code(self):
        """§4.13 protection control: the runtime gate is load-bearing.

        With the explicit gate disabled and a facade whose missing attribute is
        a plain ``AttributeError``, the same batch path yields a raw
        ``AttributeError`` instead of the stable ``config_facade_incomplete``
        code.
        """
        harness, artifact_id, config = self._seeded()
        batch_id, _parent_id = self._queue_parent(harness, config, artifact_id)
        hidden = _AttributeHidden(config, {self._DIRECT_HIDDEN})
        with self.assertRaises(ConfigFacadeIncomplete):
            materialize_batch(
                harness.db_path, hidden, harness.objects_dir, batch_id)
        with unittest.mock.patch(
                "crl.artifact_evidence_batch_coordinator.require_config_facade",
                lambda *args, **kwargs: None):
            with self.assertRaises(AttributeError) as ctx:
                materialize_batch(
                    harness.db_path, hidden, harness.objects_dir, batch_id)
        self.assertNotIsInstance(ctx.exception, ConfigFacadeIncomplete)

    def test_coordinator_materialize_fails_closed_on_missing_attribute(self):
        harness, artifact_id, config = self._seeded()
        batch_id, _parent_id = self._queue_parent(harness, config, artifact_id)
        hidden = _AttributeHidden(config, {self._HIDDEN})
        with self.assertRaises(ConfigFacadeIncomplete) as ctx:
            materialize_batch(
                harness.db_path, hidden, harness.objects_dir, batch_id)
        self.assertEqual(ctx.exception.code, CONFIG_FACADE_INCOMPLETE_CODE)
        self.assertEqual(ctx.exception.missing, (self._HIDDEN,))

    def test_eligibility_entry_fails_closed_on_incomplete_facade(self):
        """The eligibility entry rejects a missing attr without a crash."""
        harness, artifact_id, config = self._seeded()
        hidden_ref = "local_registry_origin_for_repository"
        hidden = _hide_facade_attr(config, hidden_ref)
        with open_connection(harness.db_path) as conn:
            with self.assertRaises(ConfigFacadeIncomplete) as ctx:
                compute_artifact_eligibility(
                    conn, hidden, harness.objects_dir, artifact_id)
        self.assertEqual(ctx.exception.code, CONFIG_FACADE_INCOMPLETE_CODE)
        self.assertIn(hidden_ref, ctx.exception.missing)

    def test_create_path_fails_closed_on_incomplete_read_only_facade(self):
        harness, artifact_id, _config = self._seeded()
        hidden = _AttributeHidden(
            harness.read_only_config(), {self._DIRECT_HIDDEN})
        with open_connection(harness.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                with self.assertRaises(ConfigFacadeIncomplete) as ctx:
                    create_batch_and_parent(
                        conn, config=hidden, objects_dir=harness.objects_dir,
                        mode="fill-gaps", artifact_ids=[artifact_id],
                        plan_digest="sha256:" + "a" * 64,
                        idempotency_key="aeb-readonly-gate",
                        requested_by="test")
            finally:
                conn.rollback()
        self.assertEqual(ctx.exception.code, CONFIG_FACADE_INCOMPLETE_CODE)

    def test_coordinator_tick_fails_batch_closed_on_missing_attribute(self):
        harness, artifact_id, config = self._seeded()
        batch_id, _parent_id = self._queue_parent(harness, config, artifact_id)
        hidden = _AttributeHidden(config, {self._HIDDEN})
        coordinator_tick(harness.db_path, hidden, harness.objects_dir)
        batch = harness.batch(batch_id)
        self.assertEqual(batch["status"], "failed")
        self.assertEqual(batch["error_code"], CONFIG_FACADE_INCOMPLETE_CODE)

    # -- R4-F1: every declared entry maps the FULL contract, attribute by ----
    # attribute, not one representative.

    def _fresh_worker_config(self) -> _V2WorkerConfig:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        data_dir = os.path.join(tmp.name, "data")
        os.makedirs(data_dir, exist_ok=True)
        return _V2WorkerConfig(
            validate_and_build_config_v2(_batch_ops_doc()),
            data_dir=data_dir, admin_token="",
            raw_config_sha256="a" * 64, raw_document={})

    def test_worker_startup_stable_config_error_for_every_contract_attr(self):
        for name in sorted(BATCH_FAMILY_CONFIG_ATTRS):
            with self.subTest(attribute=name):
                config = self._fresh_worker_config()
                _hide_facade_attr(config, name)
                with self.assertRaises(ConfigError) as ctx:
                    Worker(config)
                message = str(ctx.exception)
                self.assertIn(CONFIG_FACADE_INCOMPLETE_CODE, message)
                self.assertIn(name, message)

    def test_worker_batch_handler_stable_for_every_contract_attr(self):
        for name in sorted(BATCH_FAMILY_CONFIG_ATTRS):
            with self.subTest(attribute=name):
                harness, artifact_id, config = self._seeded()
                _batch_id, parent_id = self._queue_parent(
                    harness, config, artifact_id)
                worker = Worker(config)
                _hide_facade_attr(worker._config, name)
                exit_code = worker.run_once(operation_id=parent_id)
                self.assertEqual(exit_code, 1)
                parent = harness.operation(parent_id)
                self.assertEqual(parent["status"], "failed")
                self.assertEqual(
                    parent["error_code"], CONFIG_FACADE_INCOMPLETE_CODE)
                blob = " ".join([
                    parent["error_message"] or "",
                    parent["status_reason"] or "",
                    harness.operation_event_blobs(parent_id),
                ])
                self.assertIn(name, blob)

    def test_materialize_fails_closed_for_every_contract_attr(self):
        harness, artifact_id, config = self._seeded()
        batch_id, _parent_id = self._queue_parent(harness, config, artifact_id)
        for name in sorted(BATCH_FAMILY_CONFIG_ATTRS):
            with self.subTest(attribute=name):
                hidden = _AttributeHidden(config, {name})
                with self.assertRaises(ConfigFacadeIncomplete) as ctx:
                    materialize_batch(
                        harness.db_path, hidden, harness.objects_dir, batch_id)
                self.assertEqual(
                    ctx.exception.code, CONFIG_FACADE_INCOMPLETE_CODE)
                self.assertEqual(ctx.exception.missing, (name,))

    def test_coordinator_tick_fails_batch_for_every_contract_attr(self):
        for name in sorted(BATCH_FAMILY_CONFIG_ATTRS):
            with self.subTest(attribute=name):
                harness, artifact_id, config = self._seeded()
                batch_id, _parent_id = self._queue_parent(
                    harness, config, artifact_id)
                hidden = _AttributeHidden(config, {name})
                coordinator_tick(harness.db_path, hidden, harness.objects_dir)
                batch = harness.batch(batch_id)
                self.assertEqual(batch["status"], "failed")
                self.assertEqual(
                    batch["error_code"], CONFIG_FACADE_INCOMPLETE_CODE)

    def test_create_path_fails_closed_for_every_readonly_contract_attr(self):
        harness, artifact_id, _config = self._seeded()
        for name in sorted(READ_ONLY_BATCH_CONFIG_ATTRS):
            with self.subTest(attribute=name):
                hidden = _AttributeHidden(harness.read_only_config(), {name})
                with open_connection(harness.db_path) as conn:
                    conn.execute("BEGIN IMMEDIATE")
                    try:
                        with self.assertRaises(
                                ConfigFacadeIncomplete) as ctx:
                            create_batch_and_parent(
                                conn, config=hidden,
                                objects_dir=harness.objects_dir,
                                mode="fill-gaps", artifact_ids=[artifact_id],
                                plan_digest="sha256:" + "a" * 64,
                                idempotency_key="aeb-readonly-gate",
                                requested_by="test")
                    finally:
                        conn.rollback()
                self.assertEqual(
                    ctx.exception.code, CONFIG_FACADE_INCOMPLETE_CODE)
                self.assertEqual(ctx.exception.missing, (name,))

    def _readonly_api_harness(self) -> _ReadOnlyApiHarness:
        harness = _ReadOnlyApiHarness(
            self, _batch_ops_doc(), CRL_ADMIN_TOKEN=_ADMIN_TOKEN)
        self.addCleanup(harness.close)
        return harness

    def test_preview_api_fails_closed_for_every_readonly_contract_attr(self):
        harness = self._readonly_api_harness()
        body = json.dumps({"mode": "fill-gaps", "artifactIds": []}).encode()
        headers = {"Content-Type": "application/json",
                   "X-CRL-Admin-Token": _ADMIN_TOKEN}
        for name in sorted(READ_ONLY_BATCH_CONFIG_ATTRS):
            with self.subTest(attribute=name):
                harness.hidden.add(name)
                try:
                    status, parsed = harness.request(
                        "POST", "/api/v1/artifact-evidence-batches/preview",
                        body, headers)
                finally:
                    harness.hidden.discard(name)
                self.assertEqual(status, 500, name)
                self.assertEqual(
                    parsed["error"]["code"], CONFIG_FACADE_INCOMPLETE_CODE,
                    name)

    def test_create_api_fails_closed_for_every_readonly_contract_attr(self):
        harness = self._readonly_api_harness()
        body = json.dumps({
            "mode": "fill-gaps",
            "artifactIds": [],
            "planDigest": "sha256:" + "a" * 64,
            "idempotencyKey": "aeb-api-gate",
        }).encode()
        headers = {"Content-Type": "application/json",
                   "X-CRL-Admin-Token": _ADMIN_TOKEN}
        for name in sorted(READ_ONLY_BATCH_CONFIG_ATTRS):
            with self.subTest(attribute=name):
                harness.hidden.add(name)
                try:
                    status, parsed = harness.request(
                        "POST", "/api/v1/artifact-evidence-batches",
                        body, headers)
                finally:
                    harness.hidden.discard(name)
                self.assertEqual(status, 500, name)
                self.assertEqual(
                    parsed["error"]["code"], CONFIG_FACADE_INCOMPLETE_CODE,
                    name)


if __name__ == "__main__":
    unittest.main()
