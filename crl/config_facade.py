"""Executable config-facade contract — runtime load-bearing completeness gate.

The static AST coverage gate (see
``tests/test_v2_batch_eligibility_remediation.py``) enumerates the config
attributes a consumer references, but an incomplete static analysis can be
bypassed by indirect spellings (``operator.attrgetter``,
``functools.partial``, ``object.__getattribute__``, ``config.get``, arbitrary
variable-name indirection).  This module supplies the *runtime* guarantee that
replaces that incomplete proof:

- each v2 config facade declares the attribute set its consumers require
  (``CONFIG_FACADE_CONTRACT_ATTRS``) and fails closed via ``__getattr__`` for
  any attribute it does not provide, so no consumer — direct or indirect — can
  reach a raw ``AttributeError`` crash;
- :func:`require_config_facade` performs an explicit, fail-safe assertion of a
  frozen contract before a runtime path uses the facade, raising
  :class:`ConfigFacadeIncomplete` with a stable code and the offending names.

``ConfigFacadeIncomplete`` subclasses ``AttributeError`` so ``hasattr`` and
``getattr(facade, name, default)`` keep their ordinary semantics; callers that
must not crash catch it explicitly and converge to a stable fail-closed result.
"""

from __future__ import annotations

from typing import Any, Iterable

# Stable, bounded failure code: the Worker/coordinator path reached a config
# facade that does not provide an attribute its consumers require.
CONFIG_FACADE_INCOMPLETE_CODE = "config_facade_incomplete"

# The v2 Worker batch/eligibility runtime contract: every attribute the
# batch-family consumers (artifact_evidence_batch_coordinator,
# artifact_evidence_batch_planner, operation_eligibility) read from the config
# facade.  Frozen; the coverage test reconciles it with the mechanically
# derived consumer attribute union.
BATCH_FAMILY_CONFIG_ATTRS: frozenset[str] = frozenset({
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

# The subset required on the read-only (API/preview) batch path: planner +
# eligibility consumers.  The read-only facade intentionally exposes fewer
# attributes than the Worker facade.
READ_ONLY_BATCH_CONFIG_ATTRS: frozenset[str] = frozenset({
    "harbor_origin",
    "local_registry_origin_for_repository",
    "ops_allow_tool_operations",
    "ops_allowed_operation_types",
    "ops_enabled",
    "ops_refresh_crl_evidence_gate_open",
    "ops_signing_enabled",
    "trusted_upstream_options_for_repository",
    "trusted_upstreams",
    "trusted_vendors",
})

# The complete Verify-Upstream Worker consumer contract: every attribute the
# verify-upstream Worker path (``_handle_verify_upstream``,
# ``_upstream_execution_snapshot``) reads from the config facade, including the
# local OCI origin resolver and the manifest size bound.  Asserted at Worker
# startup and again at the verify-upstream dispatch use point.
VERIFY_UPSTREAM_WORKER_CONFIG_ATTRS: frozenset[str] = frozenset({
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

# The read-only (API/preview) Verify-Upstream consumer contract: the
# eligibility and create paths, minimized to exactly what those consumers read
# (no by_id/base_url/manifest-size Worker-only attributes).
VERIFY_UPSTREAM_READ_ONLY_CONFIG_ATTRS: frozenset[str] = frozenset({
    "trusted_upstreams",
    "trusted_upstream_options_for_repository",
    "user_declared_upstreams_enabled",
    "local_registry_origin_for_repository",
    "ops_enabled",
    "ops_allowed_operation_types",
})


class ConfigFacadeIncomplete(AttributeError):
    """A config facade is missing an attribute its consumers require.

    Carries the stable :data:`CONFIG_FACADE_INCOMPLETE_CODE` and the missing
    attribute name(s) so a Worker handler can persist an attributable,
    fail-closed terminal result instead of an unhandled ``AttributeError``.
    """

    code = CONFIG_FACADE_INCOMPLETE_CODE

    def __init__(self, missing: str | Iterable[str]):
        if isinstance(missing, str):
            names: tuple[str, ...] = (missing,)
        else:
            names = tuple(str(name) for name in missing)
        self.missing: tuple[str, ...] = names
        super().__init__(
            "config facade is missing required attribute(s): "
            + ", ".join(names))


def missing_config_facade_attrs(
    config: Any, required: Iterable[str],
) -> tuple[str, ...]:
    """Return the required attribute names *config* does not provide.

    Fail-safe: a facade that raises anything other than ``AttributeError`` from
    ``hasattr`` is treated as missing the attribute rather than propagating.
    """
    missing: list[str] = []
    for name in sorted(required):
        try:
            present = hasattr(config, name)
        except Exception:
            present = False
        if not present:
            missing.append(name)
    return tuple(missing)


def require_config_facade(
    config: Any, required: Iterable[str] = BATCH_FAMILY_CONFIG_ATTRS,
) -> None:
    """Assert *config* provides every attribute in *required*.

    Raises :class:`ConfigFacadeIncomplete` (stable code) listing the missing
    attributes; never raises anything else.
    """
    missing = missing_config_facade_attrs(config, required)
    if missing:
        raise ConfigFacadeIncomplete(missing)


def config_facade_incomplete_diagnostic(exc: BaseException) -> str:
    """A bounded, de-valued diagnostic for a facade-completeness failure.

    Only the stable code and the missing attribute names are emitted — never a
    secret, message body or traceback — and the result is always a plain
    string even for a pathological exception.
    """
    missing: tuple[str, ...] = ()
    try:
        candidate = getattr(exc, "missing", ())
        if isinstance(candidate, (tuple, list)):
            missing = tuple(
                str(name) for name in candidate
                if isinstance(name, str) and name
                and all(ch.isalnum() or ch == "_" for ch in name))
    except Exception:
        missing = ()
    detail = ", ".join(missing) if missing else "unknown"
    return f"{CONFIG_FACADE_INCOMPLETE_CODE}: missing {detail}"
