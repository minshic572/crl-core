"""
Artifact Evidence Batch Completion — Worker-side coordinator (Phase B).

Only the Worker main loop calls this module (never the HTTP request thread).
It is responsible for:

1. :func:`create_batch_and_parent` — atomic creation of the batch row + parent
   Operation inside the caller's ``BEGIN IMMEDIATE`` (the API create path);
2. :func:`materialize_batch` — the parent Operation handler turns a queued
   batch into Item/Step rows and its first wave of child Operations;
3. :func:`coordinator_tick` — called by the Worker after every ordinary
   Operation: reconcile child terminal states, cancel queued children on a
   cancel request, create the next windowed wave of children, aggregate
   Item/Batch status and counts, and set terminal states.

Security contract (docs/ARTIFACT-EVIDENCE-BATCH-COMPLETION-DESIGN.md §2, §9,
§10):

- child Operations are created ONLY through ``crl.operations.queue.create_operation``
  (existing scope / identity / allowlist / gate re-validation) and executed by
  the existing Worker handlers / pre-flight / terminal transaction;
- each child Operation + its Step binding commit atomically in one short
  ``BEGIN IMMEDIATE`` transaction — no network or tool runs inside it and a
  crash can never leave a ghost Operation;
- the window is bounded by ``max_active_child_operations`` (1–20);
- one artifact's failure never rolls back another artifact's successful
  Evidence;
- cancel only sets an audited cancel request, cancels queued children, never
  force-kills running ones, and always preserves already-succeeded Evidence;
- only stable error codes / fixed messages are persisted — never ``str(exc)``,
  raw stderr, provider body, URLs with userinfo or credentials.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
from typing import Any

from .artifact_evidence_batch_planner import (
    BATCH_CHILD_OPERATION_TYPES,
    BATCH_MODE_FILL_GAPS,
    BATCH_MODES,
    ITEM_BLOCKED,
    ITEM_PLANNED,
    ITEM_SKIPPED,
    RC_ALREADY_SATISFIED,
    RC_ARTIFACT_IDENTITY_CHANGED,
    RC_ARTIFACT_NOT_PRESENT,
    RC_BATCH_ALREADY_ACTIVE,
    RC_BATCHES_DISABLED,
    RC_BATCH_MATERIALIZATION_DRIFT,
    RC_BATCH_NOT_FOUND,
    RC_BATCH_PLAN_CHANGED,
    RC_COORDINATOR_ERROR,
    RC_DEPENDENCY_FAILED,
    RC_MANAGED_PROJECT_APPLICATION_CONFLICT,
    RC_OPERATION_ALREADY_ACTIVE,
    RC_OPERATION_TYPE_DISABLED,
    RC_REGISTRY_PRESENCE_UNKNOWN,
    RC_REPOSITORY_INACTIVE,
    RC_SCAN_PLATFORM_AMBIGUOUS,
    RC_SIGNING_DISABLED,
    RC_TOOL_OPERATIONS_DISABLED,
    STEP_ALREADY_SATISFIED,
    STEP_BLOCKED,
    STEP_PLANNED,
    compute_batch_plan,
    validate_batch_request,
)
from .config_facade import (
    BATCH_FAMILY_CONFIG_ATTRS,
    ConfigFacadeIncomplete,
    READ_ONLY_BATCH_CONFIG_ATTRS,
    config_facade_incomplete_diagnostic,
    require_config_facade,
)
from .database import open_connection
from .operations.queue import cancel_operation, create_operation
from .project_scope import managed_scope_for_repository
from .registry_presence import artifact_presence
from .shared import stable_id, utcnow

# Stable prefixes for batch IDs.
_BATCH_PREFIX = "aeb"
_ITEM_PREFIX = "aebi"
_STEP_PREFIX = "aebs"

# Non-terminal batch statuses (an active batch exists).
_ACTIVE_BATCH_STATUSES = frozenset(
    {"queued", "planning", "running", "cancelling"})
# Terminal batch statuses.
_TERMINAL_BATCH_STATUSES = frozenset(
    {"succeeded", "completed_with_failures", "blocked", "cancelled", "failed"})

# Non-terminal step statuses.
_STEP_ACTIVE_STATUSES = frozenset({
    "planned", "waiting_dependency", "waiting_existing_operation",
    "queued", "running",
})
# Step statuses bound to a child Operation whose own status we mirror.
# ``waiting_existing_operation`` (an adopted Operation created by another
# actor) must ALSO mirror queued→running→terminal, otherwise the adopted Step
# would stay waiting forever and the Batch could never terminate (AEB-SR-01).
_OP_BOUND_STEP_STATUSES = frozenset(
    {"queued", "running", "waiting_existing_operation"})

# Item / step terminal map: Operation status → Step status.
_OP_TO_STEP_STATUS = {
    "queued": "queued",
    "running": "running",
    "succeeded": "succeeded",
    "failed": "failed",
    "blocked": "blocked",
    "cancelled": "cancelled",
}

# Stable operation-type → count key.
_COUNT_KEYS = {
    "generate-artifact-sbom": "generateArtifactSbom",
    "scan-artifact-vulnerabilities": "scanArtifactVulnerabilities",
    "attest-crl-observation": "attestCrlObservation",
    "verify-artifact": "verifyArtifact",
}

_SHA256_FULL_RE = re.compile(r"^[0-9a-f]{64}$")
_PLAN_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")

# Bounded, de-valued diagnostics for unexpected coordinator failures
# (M1-F4).  The exception type plus a truncated, control-character-free message
# are kept; credential-shaped key/value and header forms are de-valued first,
# then resolved secret values are replaced, and only then is the result
# truncated.  The whole construction is fail-safe: any failure while collecting
# the resolved secrets, de-valuing or truncating degrades to the type-only
# minimal form and never raises on the caller's failure path.
_DIAGNOSTIC_MAX_CHARS = 200
# The raw message is bounded before the (bounded) de-valuing so a pathological
# exception string cannot amplify regex work; any secret that could survive the
# 200-char truncation is fully inside this window.
_RAW_MESSAGE_MAX_CHARS = 2048
_EXCEPTION_TYPE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
_SECRET_CONFIG_ATTRS = (
    "verifier_token",
    "signer_token",
    "trivy_server_token",
    "admin_token",
    "gitea_dispatch_token",
)
_SECRET_ENV_MARKERS = ("TOKEN", "SECRET", "PASSWORD", "CREDENTIAL")
# A plausibly-sized secret is redacted wherever it appears; a shorter value
# (at most a few characters) is redacted only as a standalone token, so a
# leaked one-character ambient value cannot destroy the diagnostic while a
# real short credential is still removed.
_SUBSTRING_REDACT_CHARS = 4
# Generic credential shapes (unknown keys/values, not just resolved secrets).
# A key containing one of these fragments followed by ``:``/``=`` has its value
# removed; ``Bearer``/``Basic``/``Digest`` header credentials are removed too.
_SENSITIVE_KEY_FRAGMENTS = (
    "token",
    "secret",
    "passwd",
    "password",
    "credential",
    "authorization",
    "api_key",
    "apikey",
    "private_key",
    "key",
)
_KV_REDACT_RE = re.compile(
    r"(?i)(?P<key>[A-Za-z0-9_.\-]*"
    r"(?:" + "|".join(
        re.escape(fragment) for fragment in _SENSITIVE_KEY_FRAGMENTS) + r")"
    r"[A-Za-z0-9_.\-]*)"
    r"(?P<sep>\s*[:=]\s*)"
    r"(?P<val>\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*'|[^\s)\]}\"']+)"
)
# One ``key = value`` pair inside an authentication parameter list.  RFC 7235
# ``auth-param`` allows *bounded optional whitespace* (BWS) on both sides of
# the ``=``; a quoted value may contain commas/escaped quotes, and an unquoted
# value runs to the next comma or whitespace.  Matched with the unrolled quote
# form so a long unmatched input cannot trigger catastrophic backtracking.
_AUTH_PARAM_RE = (
    r"[A-Za-z0-9_.\-]+\s*=\s*"
    r"(?:\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*'|[^,\s]+)"
)
# ``Digest`` (the standard multi-parameter scheme) carries the credential
# material in a comma-separated parameter list: ``username``/``realm``/
# ``nonce``/``response``/``cnonce``/``qop``/``nc``/``uri``/``opaque``.  The
# WHOLE parameter list is removed, not just the first token, so no parameter
# value survives.
_DIGEST_REDACT_RE = re.compile(
    r"(?i)\b(?P<scheme>digest)\s+(?P<params>"
    + _AUTH_PARAM_RE
    + r"(?:\s*,\s*" + _AUTH_PARAM_RE + r")*)"
)
# Keys that only appear in a Digest credential list.  A bare parameter list
# (a ``Digest`` header value whose scheme word was dropped, or a fragment of
# one) still has its whole list removed when any of these keys is present.
_DIGEST_CREDENTIAL_PARAM_KEYS = frozenset(
    {"nonce", "response", "cnonce", "qop", "nc"})
_DIGEST_PARAM_LIST_RE = re.compile(
    r"(?i)(?P<params>"
    + _AUTH_PARAM_RE
    + r"(?:\s*,\s*" + _AUTH_PARAM_RE + r")*)"
)
_DIGEST_PARAM_KEY_RE = re.compile(r"[A-Za-z0-9_.\-]+(?=\s*=)")
# ``Bearer``/``Basic`` carry a single opaque credential token.
_BEARER_BASIC_REDACT_RE = re.compile(
    r"(?i)\b(?P<scheme>bearer|basic)\s+(?P<val>[A-Za-z0-9._~+/=\-]+)")
# An explicit ``Authorization``/``Proxy-Authorization`` header names an
# arbitrary (including unknown/future) scheme; every credential byte after the
# scheme keyword on the header line is removed so a scheme this code does not
# know about still cannot leak its parameters.
_AUTH_HEADER_REDACT_RE = re.compile(
    r"(?i)(?P<name>(?:proxy-)?authorization)\s*(?P<sep>[:=]\s*)"
    r"(?P<scheme>[A-Za-z][A-Za-z0-9+._\-]*)\s+(?P<payload>[^\r\n]+)"
)
# URL userinfo (``scheme://user:password@host``) is a credential vector too.
_URL_USERINFO_REDACT_RE = re.compile(
    r"(?i)(?P<scheme>[a-z][a-z0-9+.\-]*://)(?P<userinfo>[^/\s@]+)@")


def _adapter_credential_env_names(config: Any) -> tuple[str, ...]:
    """Environment selector names the validated document's adapters bind."""
    names: set[str] = set()
    try:
        doc = getattr(config, "_doc", None)
        adapters = getattr(doc, "adapters", None) or []
    except Exception:
        return ()
    for adapter in adapters:
        try:
            credential = getattr(adapter, "registry_credential", None)
            if credential is None:
                continue
            for attr in ("token_env", "username_env", "password_env"):
                name = getattr(credential, attr, None)
                if isinstance(name, str) and name:
                    names.add(name)
        except Exception:
            continue
    return tuple(sorted(names))


def _diagnostic_secret_values(config: Any = None) -> tuple[str, ...]:
    """Known secret values to redact from a coordinator diagnostic.

    Collects the Worker facade's fixed secret selectors, every credential value
    the validated document's adapters select from the environment, and every
    environment value whose name looks secret-bearing (mirroring
    ``crl.operations.tool_handlers._sanitize_stderr``).  No secret is excluded
    because of its length; short values are handled by ``_redact``.  A throwing
    getter or malformed document degrades to the values that could still be
    resolved instead of failing the diagnostic.
    """
    values: set[str] = set()
    if config is not None:
        for name in _SECRET_CONFIG_ATTRS:
            try:
                value = getattr(config, name, None)
            except Exception:
                continue
            if isinstance(value, str) and value:
                values.add(value)
        try:
            adapter_env_names = _adapter_credential_env_names(config)
        except Exception:
            adapter_env_names = ()
        for env_name in adapter_env_names:
            try:
                value = os.environ.get(env_name, "")
            except Exception:
                continue
            if isinstance(value, str) and value:
                values.add(value)
    try:
        environ_items = list(os.environ.items())
    except Exception:
        environ_items = []
    for key, value in environ_items:
        try:
            if not any(
                    marker in key.upper() for marker in _SECRET_ENV_MARKERS):
                continue
        except Exception:
            continue
        if isinstance(value, str) and value:
            values.add(value)
    return tuple(sorted(values))


def _redact_values(message: str, secrets: tuple[str, ...]) -> str:
    for secret in secrets:
        if len(secret) >= _SUBSTRING_REDACT_CHARS:
            message = message.replace(secret, "***")
        else:
            message = re.sub(
                r"(?<![A-Za-z0-9])" + re.escape(secret) + r"(?![A-Za-z0-9])",
                "***", message)
    return message


def _redact_digest_param_list(match: "re.Match[str]") -> str:
    """Remove a whole parameter list when it carries Digest credential keys."""
    params = match.group("params")
    keys = {key.lower() for key in _DIGEST_PARAM_KEY_RE.findall(params)}
    if keys & _DIGEST_CREDENTIAL_PARAM_KEYS:
        return "***"
    return match.group(0)


def _redact_shapes(message: str) -> str:
    """De-value unknown credential-shaped key/value and header forms.

    Ordering matters: URL userinfo is de-valued first, then an explicit auth
    header (any scheme), then a standalone standard ``Digest`` parameter list
    as a whole, then a standalone ``Bearer``/``Basic`` token, and finally
    generic sensitive key/value pairs.  Every rule runs before truncation.
    """
    message = _URL_USERINFO_REDACT_RE.sub(
        lambda m: m.group("scheme") + "***@", message)
    message = _AUTH_HEADER_REDACT_RE.sub(
        lambda m: m.group("name") + m.group("sep") + m.group("scheme") + " ***",
        message)
    message = _DIGEST_REDACT_RE.sub(
        lambda m: m.group("scheme") + " ***", message)
    message = _DIGEST_PARAM_LIST_RE.sub(_redact_digest_param_list, message)
    message = _BEARER_BASIC_REDACT_RE.sub(
        lambda m: m.group("scheme") + " ***", message)
    message = _KV_REDACT_RE.sub(
        lambda m: m.group("key") + m.group("sep") + "***", message)
    return message


def _exception_type_name(exc: BaseException) -> str:
    try:
        name = type(exc).__name__
    except Exception:
        return "Exception"
    if not isinstance(name, str) or not _EXCEPTION_TYPE_RE.match(name):
        return "Exception"
    return name


def batch_failure_diagnostic(exc: BaseException, config: Any = None) -> str:
    """A bounded, de-valued diagnostic for an unexpected coordinator failure.

    Returns ``"<ExceptionType>: <bounded message>"``.  The type is normalised
    to a safe identifier; the message has control characters removed, generic
    credential-shaped key/value and ``Bearer``/``Basic``/``Digest`` header
    forms de-valued, then every known secret value replaced with ``***``, and is
    truncated to a fixed bound.  Redaction always precedes truncation, so a
    secret crossing the truncation boundary can never be persisted as a
    fragment.  ``str(exc)`` is never persisted or logged verbatim.  The whole
    construction is fail-safe: any failure degrades to the type-only minimal
    form and never raises on the caller's failure path.
    """
    type_name = _exception_type_name(exc)
    try:
        raw = str(exc)
    except Exception:
        return type_name
    try:
        if not isinstance(raw, str):
            return type_name
        raw = raw[:_RAW_MESSAGE_MAX_CHARS]
        message = "".join(ch for ch in raw if ord(ch) >= 0x20 and ch != "\x7f")
        message = _redact_shapes(message)
        message = _redact_values(message, _diagnostic_secret_values(config))
        message = message[:_DIAGNOSTIC_MAX_CHARS]
    except Exception:
        return type_name
    return f"{type_name}: {message}" if message else type_name


class BatchRequestConflict(Exception):
    """A stable, sanitized batch create/preview conflict (409 family)."""

    def __init__(self, code: str, message: str):
        self.code = code
        self.message = message
        super().__init__(message)


class BatchError(Exception):
    """A stable, sanitized batch coordination failure."""


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"))


def _child_idempotency_key(
    batch_id: str, artifact_id: str, operation_type: str,
) -> str:
    """Canonical, collision-safe child idempotency key (full SHA-256)."""
    seed = f"batch:{batch_id}:artifact:{artifact_id}:step:{operation_type}"
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# Create (API path)
# ---------------------------------------------------------------------------

def create_batch_and_parent(
    conn: sqlite3.Connection,
    *,
    config: Any,
    objects_dir: str,
    mode: str,
    artifact_ids: list[str],
    plan_digest: str,
    idempotency_key: str,
    requested_by: str = "api",
) -> dict[str, Any]:
    """Create the batch row + parent Operation atomically (caller manages
    ``BEGIN IMMEDIATE``).

    Recomputes the plan on the same write connection and requires it to equal
    the client-supplied ``planDigest`` (409 ``batch_plan_changed``, zero
    writes otherwise).  Idempotent replay of the same key + canonical request
    returns the existing batch (caller maps to 200); same key + different
    request raises ``BatchRequestConflict``.
    """
    # Runtime load-bearing facade gate (R3-F1 structural fix): the create path
    # recomputes the plan through the read-only planner/eligibility consumers,
    # so assert their contract before touching the facade.
    require_config_facade(config, READ_ONLY_BATCH_CONFIG_ATTRS)
    if not isinstance(idempotency_key, str) or not idempotency_key.strip():
        raise BatchRequestConflict(
            "invalid_idempotency_key", "a valid idempotency key is required")
    if len(idempotency_key) > 256 or any(
            ord(ch) < 0x20 for ch in idempotency_key):
        raise BatchRequestConflict(
            "invalid_idempotency_key", "the idempotency key is invalid")
    if not isinstance(plan_digest, str) or not _PLAN_DIGEST_RE.match(
            plan_digest):
        raise BatchRequestConflict(
            "invalid_target", "planDigest must be a sha256:<64hex> value")

    ids = validate_batch_request(mode, artifact_ids)

    canonical_request = {
        "mode": mode,
        "artifactIds": ids,
        "planDigest": plan_digest,
    }
    request_sha256 = hashlib.sha256(
        _canonical_json(canonical_request).encode("utf-8")).hexdigest()

    existing = conn.execute(
        "SELECT id, parent_operation_id, request_sha256, status, "
        "       mode, created_at "
        "FROM artifact_evidence_batches WHERE idempotency_key = ?",
        (idempotency_key,),
    ).fetchone()
    if existing is not None:
        # Idempotent replay: the same key + canonical request returns the
        # existing batch (200); a different request under the same key is a
        # conflict (409).  The stored request identity is authoritative for
        # replays — the current plan state must never turn a replay into a
        # plan drift.
        if existing["request_sha256"] != request_sha256:
            raise BatchRequestConflict(
                "idempotency_conflict",
                "same idempotency key with a different batch request",
            )
        return {
            "batchId": existing["id"],
            "operationId": existing["parent_operation_id"],
            "status": existing["status"],
            "created": False,
            "links": {"self": f"/api/v1/artifact-evidence-batches/{existing['id']}"},
        }

    # New request: recompute the plan on the same write connection and require
    # it to equal the client planDigest (zero writes otherwise).
    plan = compute_batch_plan(conn, config, objects_dir, mode, ids)
    if plan["planDigest"] != plan_digest:
        raise BatchRequestConflict(
            RC_BATCH_PLAN_CHANGED,
            "the batch plan changed since the preview; re-preview and retry",
        )
    if plan.get("batchBlockedReason"):
        # A batch-wide blocked plan (e.g. refresh with a closed tool/signing
        # gate) can never execute — reject it with a stable 409 instead of
        # creating a Batch that cannot be materialized (AEB-RRA-03).
        raise BatchRequestConflict(
            plan["batchBlockedReason"],
            "the batch is blocked by a closed operation gate; it cannot be created",
        )

    active = conn.execute(
        "SELECT id FROM artifact_evidence_batches "
        "WHERE status IN ('queued','planning','running','cancelling') "
        "LIMIT 1",
    ).fetchone()
    if active is not None:
        raise BatchRequestConflict(
            RC_BATCH_ALREADY_ACTIVE,
            "another artifact evidence batch is already active",
        )

    now = utcnow()
    # The batch id must include the idempotency key so two force-refresh
    # generations over the SAME selection (same canonical request / planDigest)
    # produce distinct batch/parent/child ids — otherwise the second audit
    # generation collides on operations.id (AEB-RRA-04).  A replay of the same
    # key is still served by the idempotency lookup above.
    batch_id = stable_id(
        _BATCH_PREFIX, f"batch|{mode}|{request_sha256}|{idempotency_key}")
    op_id = stable_id("op", f"aeb-parent|{batch_id}")

    request_payload = {
        "operationType": "complete-artifact-evidence-batch",
        "target": {
            "kind": "artifactSelection",
            "uri": f"crl://artifact-evidence-batches/{batch_id}",
            "digest": plan_digest,
        },
        "request": canonical_request,
    }
    conn.execute(
        "INSERT INTO operations ("
        "id, operation_type, target_kind, target_uri, target_digest, "
        "target_id, request_json, requested_by, idempotency_key, "
        "status, attempt_count, max_attempts, "
        "created_at, queued_at, updated_at) "
        "VALUES (?, 'complete-artifact-evidence-batch', 'artifactSelection', "
        "?, ?, NULL, ?, ?, ?, 'queued', 0, 1, ?, ?, ?)",
        (
            op_id,
            f"crl://artifact-evidence-batches/{batch_id}",
            plan_digest,
            _canonical_json(request_payload),
            requested_by,
            idempotency_key,
            now, now, now,
        ),
    )
    conn.execute(
        "INSERT INTO operation_events ("
        "operation_id, sequence, event_type, status, message, "
        "details_json, created_at) "
        "VALUES (?, 1, 'created', 'queued', 'batch operation created', '{}', ?)",
        (op_id, now),
    )

    conn.execute(
        "INSERT INTO artifact_evidence_batches ("
        "id, parent_operation_id, mode, status, plan_digest, "
        "request_sha256, idempotency_key, "
        "selected_count, total_count, succeeded_count, partial_count, "
        "running_count, queued_count, skipped_count, blocked_count, "
        "failed_count, cancelled_count, created_at, started_at, "
        "finished_at, cancel_requested_at, error_code, result_json) "
        "VALUES (?, ?, ?, 'queued', ?, ?, ?, ?, ?, 0, 0, 0, 0, 0, 0, 0, 0, "
        "?, NULL, NULL, NULL, NULL, NULL)",
        (
            batch_id, op_id, mode, plan_digest, request_sha256,
            idempotency_key, len(ids), len(ids), now,
        ),
    )
    conn.execute(
        "INSERT INTO artifact_evidence_batch_events ("
        "batch_id, sequence, event_type, status, message, created_at) "
        "VALUES (?, 1, 'created', 'queued', 'batch created', ?)",
        (batch_id, now),
    )

    return {
        "batchId": batch_id,
        "operationId": op_id,
        "status": "queued",
        "created": True,
        "links": {"self": f"/api/v1/artifact-evidence-batches/{batch_id}"},
    }


# ---------------------------------------------------------------------------
# Materialize (parent Operation handler)
# ---------------------------------------------------------------------------

def materialize_batch(
    db_path: str,
    config: Any,
    objects_dir: str,
    batch_id: str,
) -> dict[str, Any]:
    """Turn a queued batch into Item/Step rows and its first child wave.

    Called by the Worker's ``complete-artifact-evidence-batch`` handler after
    the parent Operation was claimed.  The plan is recomputed from the stored
    request (mode + artifact IDs) on the current database; a digest drift is
    recorded as ``batch_materialization_drift`` (the selection is never
    widened).

    Recovery contract (AEB-SR-02): materialization is crash-resilient.  Every
    Item/Step uses a deterministic ID derived from ``batch_id`` and its plan
    sequence, and inserts are ``INSERT OR IGNORE``; a Worker that crashed after
    materializing only part of the batch can retry the parent handler and the
    missing Item/Step rows are filled in place.  No already-created child
    Operation is ever deleted and no ghost Operation is produced (child
    creation uses deterministic idempotency keys).  A final completeness
    verification asserts the Item set, each Item's Step set and every sequence
    matches the plan, otherwise ``BatchError`` (503-visible) is raised.
    """
    # Runtime load-bearing facade gate (R3-F1 structural fix): assert the full
    # batch-family contract before the Worker-side execution path reads it.
    require_config_facade(config)
    with open_connection(db_path) as conn:
        batch = conn.execute(
            "SELECT * FROM artifact_evidence_batches WHERE id = ?",
            (batch_id,),
        ).fetchone()
        if batch is None:
            raise BatchError(RC_BATCH_NOT_FOUND)
        # AEB-RRA-01: a cancel request must be preserved and honoured.  A
        # cancelling Batch may still be materialized for a deterministic audit
        # trail (Item/Step rows) but must never be downgraded back to
        # ``running`` and must never create new children.
        cancel_requested = (
            batch["cancel_requested_at"] is not None
            or batch["status"] == "cancelling"
        )

        parent = conn.execute(
            "SELECT request_json FROM operations WHERE id = ?",
            (batch["parent_operation_id"],),
        ).fetchone()
        if parent is None:
            raise BatchError(RC_COORDINATOR_ERROR)
        try:
            request = json.loads(parent["request_json"])["request"]
        except (json.JSONDecodeError, KeyError, TypeError):
            raise BatchError(RC_COORDINATOR_ERROR)
        mode = request["mode"]
        artifact_ids = request["artifactIds"]

        plan = compute_batch_plan(
            conn, config, objects_dir, mode, artifact_ids)
        drift = plan["planDigest"] != batch["plan_digest"]
        if cancel_requested:
            # Keep the audited cancelling state; only record started_at.
            conn.execute(
                "UPDATE artifact_evidence_batches "
                "SET started_at = COALESCE(started_at, ?) WHERE id = ?",
                (utcnow(), batch_id),
            )
        elif drift:
            conn.execute(
                "UPDATE artifact_evidence_batches "
                "SET status = 'running', started_at = COALESCE(started_at, ?) "
                "WHERE id = ?",
                (utcnow(), batch_id),
            )
            _append_batch_event(conn, batch_id, "drift",
                                RC_BATCH_MATERIALIZATION_DRIFT,
                                "batch plan changed since creation; "
                                "re-computed from stored selection")
        else:
            conn.execute(
                "UPDATE artifact_evidence_batches "
                "SET status = 'running', started_at = COALESCE(started_at, ?) "
                "WHERE id = ?",
                (utcnow(), batch_id),
            )
        conn.commit()

    did_work = False
    for sequence, item in enumerate(plan["items"], start=1):
        if _materialize_item(
                db_path, config, objects_dir, batch_id, sequence, item, mode):
            did_work = True

    # Admission convergence (RR-02): before verifying/advancing, converge any
    # stale Item/Step against the CURRENT authoritative facts so an absent /
    # revoked / identity-changed / gate-closed Item can never retain an
    # executable Step.
    _reconcile_batch_admission(db_path, config, objects_dir, batch_id, plan)

    # Every Item/Step the plan declares must now exist (deterministic IDs make
    # the retry fill-in complete).  Raise if a crash left a hole the upserts
    # could not close — never report a partial materialization as complete.
    _verify_materialized(db_path, batch_id, plan)

    # Create the first windowed wave of child Operations (respects
    # max_active_child_operations), then aggregate + set the batch state.
    # A cancelled Batch gets its pending Steps cancelled and creates NO child
    # Operation (AEB-RRA-01).
    _advance_and_create(db_path, config, objects_dir, batch_id,
                        cancel_requested=cancel_requested)
    result = _aggregate_and_finish(db_path, batch_id)
    result["materialized"] = did_work
    return result


def _verify_materialized(
    db_path: str, batch_id: str, plan: dict[str, Any],
) -> None:
    """Assert the persisted Item/sequence set and every planned Step exist.

    The retry fill-in is complete when every plan Item (with its exact
    sequence) and every plan Step is persisted.  Persisted steps may be a
    superset of the plan (e.g. a fill-gaps Step planned on an earlier attempt
    whose gap another task later satisfied — those are reconciled to
    ``already_satisfied``, never missing).  A missing plan Item or Step is a
    real drift hole and fails closed as ``BatchError``.
    """
    with open_connection(db_path) as conn:
        rows = conn.execute(
            "SELECT artifact_id, sequence FROM artifact_evidence_batch_items "
            "WHERE batch_id = ?",
            (batch_id,),
        ).fetchall()
        actual: dict[str, int] = {r["artifact_id"]: r["sequence"] for r in rows}
        for sequence, item in enumerate(plan["items"], start=1):
            artifact_id = item["artifactId"]
            if actual.get(artifact_id) != sequence:
                raise BatchError(RC_BATCH_MATERIALIZATION_DRIFT)
            step_rows = conn.execute(
                "SELECT s.operation_type "
                "FROM artifact_evidence_batch_steps s "
                "JOIN artifact_evidence_batch_items i ON i.id = s.batch_item_id "
                "WHERE i.batch_id = ? AND i.artifact_id = ?",
                (batch_id, artifact_id),
            ).fetchall()
            actual_steps = {r["operation_type"] for r in step_rows}
            expected_steps = {s["action"] for s in item["steps"]}
            missing = expected_steps - actual_steps
            if missing:
                raise BatchError(RC_BATCH_MATERIALIZATION_DRIFT)


def _materialize_item(
    db_path: str,
    config: Any,
    objects_dir: str,
    batch_id: str,
    sequence: int,
    item: dict[str, Any],
    mode: str,
) -> bool:
    """Insert one Item row and its Step rows (deterministic IDs + OR IGNORE).

    Returns True when this run inserted the Item or any Step (i.e. the retry
    performed materialization work).  Child Operations are created afterwards
    by :func:`_advance_and_create` inside the window (each Step's child
    Operation + Step binding is still one atomic transaction).
    """
    artifact_id = item["artifactId"]
    now = utcnow()
    item_id = stable_id(_ITEM_PREFIX, f"{batch_id}|{sequence}")
    did_work = False

    # Freeze the identity for audit (never an authorization - execution
    # re-validates against the live database).
    with open_connection(db_path) as conn:
        cur = conn.execute(
            "INSERT OR IGNORE INTO artifact_evidence_batch_items ("
            "id, batch_id, sequence, artifact_id, project_id, "
            "repository_uri, digest, platform_os, platform_arch, "
            "registry_presence, status, reason_code, created_at, "
            "started_at, finished_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL)",
            (
                item_id, batch_id, sequence, artifact_id,
                (item.get("scope") or {}).get("projectId"),
                item.get("repositoryUri"),
                item.get("digest"),
                item.get("platformOs"),
                item.get("platformArch"),
                item.get("presence", "unknown"),
                item.get("itemStatus", ITEM_BLOCKED),
                item.get("reasonCode"),
                now,
            ),
        )
        if cur.rowcount == 1:
            did_work = True
        else:
            # AEB-RRA-03: ``INSERT OR IGNORE`` returns 0 for BOTH "already
            # exists" (normal retry) and "suppressed by a NOT NULL/CHECK
            # constraint".  Distinguish: if the row is missing the insert was
            # suppressed by a constraint — that is a real bug, not a crash
            # hole, and must fail clearly instead of being misread as a hole.
            exists = conn.execute(
                "SELECT 1 FROM artifact_evidence_batch_items WHERE id = ?",
                (item_id,),
            ).fetchone()
            if exists is None:
                raise BatchError(RC_BATCH_MATERIALIZATION_DRIFT)
        conn.commit()

    if item.get("itemStatus") != ITEM_PLANNED:
        _set_item_finished(db_path, item_id, now)
        return did_work

    # Recheck the fill-gaps evidence state once per item so "another task
    # already completed it" yields already_satisfied Steps instead of new
    # child Operations.
    eligibility = None
    if mode == BATCH_MODE_FILL_GAPS:
        from .operation_eligibility import compute_artifact_eligibility
        with open_connection(db_path) as econn:
            eligibility = compute_artifact_eligibility(
                econn, config, objects_dir, artifact_id)

    planned_types = {
        s["action"] for s in item["steps"] if s.get("status") == STEP_PLANNED
    }
    scan_status, _reason = _item_scan_platform_status(
        db_path, config, batch_id, artifact_id, planned_types)
    if scan_status in ("ambiguous", "error"):
        reason = (RC_SCAN_PLATFORM_AMBIGUOUS if scan_status == "ambiguous"
                  else RC_COORDINATOR_ERROR)
        return _insert_blocked_item_steps(
            db_path, item_id, reason, item) or did_work

    # A Step whose gap is already satisfied (fill-gaps) becomes
    # ``already_satisfied`` and never enqueues a child Operation.
    satisfied_actions: set[str] = set()
    for step in item["steps"]:
        if step.get("status") != STEP_PLANNED:
            continue
        if mode == BATCH_MODE_FILL_GAPS and _gap_now_satisfied(
                step["action"], eligibility):
            satisfied_actions.add(step["action"])

    planned_actions = {
        s["action"] for s in item["steps"] if s.get("status") == STEP_PLANNED
    }
    blocked_actions = {
        s["action"] for s in item["steps"] if s.get("status") == STEP_BLOCKED
    }
    for step_seq, step in enumerate(item["steps"], start=1):
        if step.get("status") != STEP_PLANNED:
            if _insert_step_with_status(
                    db_path, item_id, step_seq, step["action"],
                    STEP_BLOCKED, step.get("reason")):
                did_work = True
            continue
        if step["action"] in satisfied_actions:
            if _insert_step_with_status(
                    db_path, item_id, step_seq, step["action"],
                    STEP_ALREADY_SATISFIED, RC_ALREADY_SATISFIED):
                did_work = True
            continue
        # Dependency state: a Step whose prerequisites are still pending in
        # this batch waits (attest waits for sbom+vuln, verify waits for
        # attest when one is planned).  A prerequisite that is already BLOCKED
        # (e.g. a closed tool/signing gate during a recovery) makes the
        # dependent Step block with dependency_failed instead of becoming
        # 'planned' — otherwise it would be enqueued with unsatisfiable deps
        # (RR-02).
        deps = step.get("dependsOn", [])
        blocked_deps = [d for d in deps if d in blocked_actions]
        pending = [
            d for d in deps
            if d in planned_actions and d not in satisfied_actions
        ]
        if blocked_deps:
            if _insert_step_with_status(
                    db_path, item_id, step_seq, step["action"],
                    STEP_BLOCKED, RC_DEPENDENCY_FAILED):
                did_work = True
        elif pending:
            if _insert_step_with_status(
                    db_path, item_id, step_seq, step["action"],
                    "waiting_dependency", None):
                did_work = True
        else:
            if _insert_step_with_status(
                    db_path, item_id, step_seq, step["action"],
                    STEP_PLANNED, None):
                did_work = True

    # Reconcile a fill-gaps retry: any Step still pending (planned /
    # waiting_dependency) whose gap is NOW satisfied (another task filled it)
    # becomes ``already_satisfied`` so the retry never creates a redundant
    # child.  Runs only during materialization (eligibility is read from the
    # object store); per-tick admission/gate convergence lives in
    # ``_reconcile_batch_admission``.
    if mode == BATCH_MODE_FILL_GAPS and eligibility is not None:
        with open_connection(db_path) as conn:
            pending = conn.execute(
                "SELECT operation_type FROM artifact_evidence_batch_steps "
                "WHERE batch_item_id = ? AND status IN "
                "('planned','waiting_dependency')",
                (item_id,),
            ).fetchall()
        to_reconcile = [
            r["operation_type"] for r in pending
            if _gap_now_satisfied(r["operation_type"], eligibility)
        ]
        if to_reconcile:
            with open_connection(db_path) as conn:
                placeholders = ",".join("?" * len(to_reconcile))
                conn.execute(
                    "UPDATE artifact_evidence_batch_steps "
                    "SET status = 'already_satisfied', reason_code = ?, "
                    "started_at = COALESCE(started_at, ?), finished_at = ? "
                    "WHERE batch_item_id = ? AND status IN "
                    "('planned','waiting_dependency') "
                    "AND operation_type IN (%s)" % placeholders,
                    (RC_ALREADY_SATISFIED, utcnow(), utcnow(), item_id,
                     *sorted(to_reconcile)),
                )
                conn.commit()
    return did_work


def _insert_blocked_item_steps(
    db_path: str, item_id: str, reason_code: str, item: dict[str, Any],
) -> bool:
    """Block an Item and insert every planned Step as ``blocked``.

    Idempotent (``INSERT OR IGNORE``); returns True when any Step was
    inserted by this call.
    """
    now = utcnow()
    did_work = False
    with open_connection(db_path) as conn:
        conn.execute(
            "UPDATE artifact_evidence_batch_items "
            "SET status = 'blocked', reason_code = ?, finished_at = ? "
            "WHERE id = ? AND status IN ('planned','queued','running')",
            (reason_code, now, item_id),
        )
        for step_seq, step in enumerate(item["steps"], start=1):
            cur = conn.execute(
                "INSERT OR IGNORE INTO artifact_evidence_batch_steps ("
                "id, batch_item_id, sequence, operation_type, status, "
                "reason_code, operation_id, operation_source, created_at, "
                "started_at, finished_at) "
                "VALUES (?, ?, ?, ?, 'blocked', ?, NULL, 'created', ?, ?, ?)",
                (
                    stable_id(_STEP_PREFIX, f"{item_id}|{step_seq}"),
                    item_id, step_seq, step["action"], reason_code,
                    now, now, now,
                ),
            )
            did_work = did_work or cur.rowcount == 1
        conn.commit()
    return did_work


def _insert_step_with_status(
    db_path: str, item_id: str, sequence: int, operation_type: str,
    status: str, reason_code: str | None,
) -> bool:
    """Insert a Step row with ``INSERT OR IGNORE`` (deterministic ID).

    Returns True when this call actually inserted the row (False on a retry
    where the Step already exists).
    """
    with open_connection(db_path) as conn:
        cur = conn.execute(
            "INSERT OR IGNORE INTO artifact_evidence_batch_steps ("
            "id, batch_item_id, sequence, operation_type, status, "
            "reason_code, operation_id, operation_source, created_at, "
            "started_at, finished_at) "
            "VALUES (?, ?, ?, ?, ?, ?, NULL, 'created', ?, NULL, NULL)",
            (
                stable_id(_STEP_PREFIX, f"{item_id}|{sequence}"),
                item_id, sequence, operation_type, status, reason_code,
                utcnow(),
            ),
        )
        conn.commit()
    return cur.rowcount == 1


def _build_ops_config(config: Any) -> dict[str, Any]:
    return {
        "oci_repositories": getattr(config, "evidence_oci_repositories", []),
        "sync_applications": getattr(config, "sync_applications", []),
        "signing_enabled": getattr(config, "ops_signing_enabled", False),
        "trusted_upstreams": getattr(config, "trusted_upstreams", []),
        "harbor_origin": config.harbor_origin,
        "user_declared_upstreams_enabled": getattr(
            config, "user_declared_upstreams_enabled", False),
    }


def _map_create_error(message: str) -> str:
    text = (message or "").split(":", 1)[0].strip()
    stable = {
        "invalid_target": "invalid_target",
        "manifest_snapshot_required": "manifest_snapshot_required",
        "manifest_snapshot_set_digest_mismatch":
            "manifest_snapshot_set_digest_mismatch",
        "manifest_snapshot_basis_mismatch":
            "manifest_snapshot_basis_mismatch",
        "target_not_found": "target_not_found",
        "target_not_allowed": "target_not_allowed",
        "invalid_artifact_projection": "invalid_artifact_projection",
        "managed_project_application_conflict":
            "managed_project_application_conflict",
        RC_REPOSITORY_INACTIVE: RC_REPOSITORY_INACTIVE,
        "operation_type_disabled": "operation_type_disabled",
        "tool_operations_disabled": "tool_operations_disabled",
        "signing_disabled": "signing_disabled",
        "operation_already_running": "operation_already_running",
        "idempotency_conflict": "idempotency_conflict",
        "invalid_idempotency_key": "invalid_idempotency_key",
        "operation_already_finished": "operation_already_finished",
        "operation_not_found": "operation_not_found",
        "request_too_large": "request_too_large",
        "unsupported_media_type": "unsupported_media_type",
        "admin_token_required": "admin_token_required",
        "admin_token_invalid": "admin_token_invalid",
    }
    if text in stable:
        return stable[text]
    return RC_COORDINATOR_ERROR


def _gap_now_satisfied(operation_type: str, eligibility: Any) -> bool:
    """fill-gaps recheck: is the Step's gap already satisfied on the current
    evidence state?"""
    gaps = eligibility["gaps"]
    if operation_type == "generate-artifact-sbom":
        return gaps["crlSbomObservation"]["status"] not in (
            "missing", "invalid")
    if operation_type == "scan-artifact-vulnerabilities":
        return gaps["crlVulnerabilityObservation"]["status"] not in (
            "missing", "invalid")
    if operation_type == "attest-crl-observation":
        return (
            gaps["crlObservationAttestation"].get("observationsComplete", False)
            and gaps["crlObservationAttestation"]["status"] == "available"
        )
    if operation_type == "verify-artifact":
        return gaps["artifactVerification"]["status"] == "verified"
    return False


def _gate_reason(config: Any, operation_type: str) -> str | None:
    """Stable reason code when a child Operation type is currently gated off
    (mirrors the planner's gate, used for recovery convergence)."""
    if not config.ops_enabled:
        return RC_BATCHES_DISABLED
    if operation_type not in config.ops_allowed_operation_types:
        return RC_OPERATION_TYPE_DISABLED
    if operation_type in (
            "generate-artifact-sbom", "scan-artifact-vulnerabilities"):
        if not config.ops_allow_tool_operations:
            return RC_TOOL_OPERATIONS_DISABLED
    elif operation_type == "attest-crl-observation":
        if not config.ops_signing_enabled:
            return RC_SIGNING_DISABLED
    return None


def _current_item_admission(
    db_path: str, config: Any, artifact_id: str,
) -> dict[str, Any]:
    """Current authoritative admission facts for one Artifact.

    Re-validates registry presence + managed scope + project boundary against
    the live database (never the frozen plan or a stale eligibility snapshot).
    Returns ``status`` in ('planned'|'skipped'|'blocked'), a stable ``reason``
    and the current ``presence``.  A missing / non-canonical Artifact fails
    closed as blocked (RR-02).
    """
    with open_connection(db_path) as conn:
        artifact = conn.execute(
            "SELECT id, repository_uri, digest_algorithm, digest_hex, "
            "application_id, last_seen_at FROM artifacts WHERE id = ?",
            (artifact_id,),
        ).fetchone()
        if artifact is None:
            return {
                "status": "blocked",
                "reason": "target_not_found",
                "presence": "unknown",
            }
        if artifact["digest_algorithm"] != "sha256" or not (
                isinstance(artifact["digest_hex"], str)
                and len(artifact["digest_hex"]) == 64
                and _SHA256_FULL_RE.match(artifact["digest_hex"])):
            return {
                "status": "blocked",
                "reason": "invalid_artifact_projection",
                "presence": "unknown",
            }
        presence = artifact_presence(conn, artifact)
        scope = managed_scope_for_repository(
            conn, artifact["repository_uri"])
        if not scope["in_inventory"]:
            return {
                "status": "blocked",
                "reason": "target_not_allowed",
                "presence": presence,
            }
    if presence == "present":
        return {"status": "planned", "reason": None, "presence": presence}
    if presence == "absent":
        return {
            "status": "skipped",
            "reason": RC_ARTIFACT_NOT_PRESENT,
            "presence": presence,
        }
    return {
        "status": "blocked",
        "reason": RC_REGISTRY_PRESENCE_UNKNOWN,
        "presence": presence,
    }


def _deps_for_operation_type(operation_type: str) -> tuple[str, ...]:
    """Dependency graph for the four child Operation types (design §5)."""
    if operation_type == "attest-crl-observation":
        return ("generate-artifact-sbom", "scan-artifact-vulnerabilities")
    if operation_type == "verify-artifact":
        return ("attest-crl-observation",)
    return ()


def _set_step_terminal(
    db_path: str, step_id: str, status: str, reason_code: str | None,
) -> None:
    """Converge one pending (not-yet-bound) Step to a terminal state.  Never
    touches a bound or already-terminal Step (RR-02)."""
    now = utcnow()
    with open_connection(db_path) as conn:
        conn.execute(
            "UPDATE artifact_evidence_batch_steps "
            "SET status = ?, reason_code = ?, "
            "started_at = COALESCE(started_at, ?), finished_at = ? "
            "WHERE id = ? AND status IN ('planned','waiting_dependency')",
            (status, reason_code, now, now, step_id),
        )
        conn.commit()


def _reconcile_batch_admission(
    db_path: str, config: Any, objects_dir: str, batch_id: str,
    plan: dict[str, Any],
) -> None:
    """Converge persisted Item/Step state against current authoritative facts.

    Runs after every materialize and on every coordinator tick (recovery).
    For each Item this re-validates, against the LIVE database, the current
    registry presence, managed scope, identity and operation gates, then
    converges the persisted rows so that (RR-02):

    - an Item that is now absent / unknown / scope-revoked / identity-changed
      cannot keep a stale executable ``planned`` Step: its pending Steps are
      skipped or blocked with the authoritative reason;
    - a pending Step whose operation gate is now closed becomes ``blocked``
      with the gate reason;
    - Steps already bound to an Operation (queued/running) are never touched —
      ``_reconcile_steps`` tracks their outcome and no child is ever created
      for a non-fillable Item.

    History is never deleted and terminal Steps are never overwritten.  The
    function ends with an invariant assertion: a non-fillable Item must have no
    pending Steps left (otherwise a stale Step could create a child for an
    absent/revoked Artifact).
    """
    with open_connection(db_path) as conn:
        batch = conn.execute(
            "SELECT mode FROM artifact_evidence_batches WHERE id = ?",
            (batch_id,),
        ).fetchone()
        if batch is None:
            return
        items = conn.execute(
            "SELECT * FROM artifact_evidence_batch_items "
            "WHERE batch_id = ? ORDER BY sequence ASC, id ASC",
            (batch_id,),
        ).fetchall()
        steps = conn.execute(
            "SELECT s.*, i.sequence AS item_sequence "
            "FROM artifact_evidence_batch_steps s "
            "JOIN artifact_evidence_batch_items i ON i.id = s.batch_item_id "
            "WHERE i.batch_id = ? ORDER BY i.sequence ASC, s.sequence ASC",
            (batch_id,),
        ).fetchall()

    # Work on mutable dicts so the in-memory Step statuses reflect every
    # convergence below (dependency checks must see the just-updated state).
    items = [dict(r) for r in items]
    steps = [dict(r) for r in steps]

    plan_items = {item["artifactId"]: item for item in plan["items"]}
    now = utcnow()

    for item_row in items:
        artifact_id = item_row["artifact_id"]
        plan_item = plan_items.get(artifact_id)
        item_id = item_row["id"]
        admission = _current_item_admission(db_path, config, artifact_id)

        identity_drift = None
        if plan_item is None:
            identity_drift = RC_BATCH_MATERIALIZATION_DRIFT
        elif (item_row["repository_uri"] != plan_item.get("repositoryUri")
              or item_row["digest"] != plan_item.get("digest")):
            identity_drift = RC_ARTIFACT_IDENTITY_CHANGED

        # Bound on every path: it is read unconditionally after the status
        # decision below.  Only the ``already_satisfied`` planner reason flips
        # it True; the identity-drift and real-skipped/blocked paths keep it
        # False.
        already_satisfied = False
        if identity_drift is not None:
            # A missing plan Item / identity drift is a stable fail-closed
            # ``blocked`` convergence (never an unbound-local crash).
            target_status, target_reason = "blocked", identity_drift
        else:
            # AEB-RRA-02: combine the Planner's eligibility decision with the
            # LIVE admission facts.  Live admission may only further restrict
            # execution — it can never relax a Planner ``skipped`` (evidence
            # already satisfied) or ``blocked`` (gate / scope) Item back to
            # ``planned``.  Planner terminal decisions win; otherwise the live
            # presence/scope admission decides.
            plan_status = plan_item.get("itemStatus") if plan_item else None
            plan_reason = plan_item.get("reasonCode") if plan_item else None
            if (plan_status == ITEM_SKIPPED
                    and plan_reason == RC_ALREADY_SATISFIED):
                # The recomputed plan found no remaining CRL-fillable gap.  This
                # is NOT an authoritative absence (RC_ARTIFACT_NOT_PRESENT is
                # reserved for a real absent target): converge the Item's still
                # pending Steps to ``already_satisfied`` and derive the Item
                # status from the converged Steps below, so an Item whose own
                # children succeeded is reported succeeded, never downgraded to
                # ``skipped``.
                already_satisfied = True
                target_status = None
                target_reason = RC_ALREADY_SATISFIED
            else:
                if plan_status is not None and plan_status != ITEM_PLANNED:
                    target_status = plan_status
                    target_reason = plan_reason
                else:
                    target_status = admission["status"]
                    target_reason = admission["reason"]

        # Converge pending (not-yet-bound) Steps of this Item FIRST so the Item
        # status written below can be derived from the converged Step set.
        item_steps = [s for s in steps if s["batch_item_id"] == item_id]
        for step in item_steps:
            if step["status"] not in ("planned", "waiting_dependency"):
                continue
            if step["operation_id"] is not None:
                continue
            if already_satisfied:
                _set_step_terminal(
                    db_path, step["id"], STEP_ALREADY_SATISFIED,
                    RC_ALREADY_SATISFIED)
                step["status"] = STEP_ALREADY_SATISFIED
            elif target_status == "skipped":
                _set_step_terminal(
                    db_path, step["id"], "skipped", RC_ARTIFACT_NOT_PRESENT)
                step["status"] = "skipped"
            elif target_status == "blocked":
                _set_step_terminal(
                    db_path, step["id"], "blocked",
                    target_reason or RC_COORDINATOR_ERROR)
                step["status"] = "blocked"
            else:
                gate = _gate_reason(config, step["operation_type"])
                if gate is not None:
                    _set_step_terminal(db_path, step["id"], "blocked", gate)
                    step["status"] = "blocked"
                    continue
                # Dependency-aware: a pending Step whose prerequisite Step in
                # this Item is blocked/failed/cancelled can never run.  The
                # in-memory statuses reflect the just-applied convergence.
                dep_statuses = {
                    s["operation_type"]: s["status"] for s in item_steps
                }
                deps = _deps_for_operation_type(step["operation_type"])
                if any(d in dep_statuses and dep_statuses[d] in (
                        "blocked", "failed", "cancelled") for d in deps):
                    _set_step_terminal(
                        db_path, step["id"], "blocked", RC_DEPENDENCY_FAILED)
                    step["status"] = "blocked"

        if already_satisfied:
            # Derive from the converged Step set: all executed Steps in
            # {succeeded, already_satisfied} → succeeded; a still-running bound
            # child keeps the Item running.
            target_status = _item_status(item_row["status"], item_steps)

        # Persist current presence + admission status (never downgrades a
        # terminal Item; a non-terminal Item never keeps a finished_at —
        # AEB-RRA-02 forbids the ``planned + finished_at`` contradiction).
        with open_connection(db_path) as conn:
            conn.execute(
                "UPDATE artifact_evidence_batch_items "
                "SET registry_presence = ?, status = ?, reason_code = ?, "
                "finished_at = CASE WHEN ? IN "
                "('succeeded','partial','skipped','blocked','failed',"
                "'cancelled') THEN COALESCE(finished_at, ?) ELSE NULL END "
                "WHERE id = ? AND status NOT IN "
                "('succeeded','partial','failed','cancelled')",
                (admission["presence"], target_status, target_reason,
                 target_status, now, item_id),
            )
            conn.commit()

    # Invariant (RR-02): after convergence, no non-fillable Item may keep a
    # pending Step that could be enqueued.
    with open_connection(db_path) as conn:
        bad = conn.execute(
            "SELECT COUNT(*) FROM artifact_evidence_batch_steps s "
            "JOIN artifact_evidence_batch_items i ON i.id = s.batch_item_id "
            "WHERE i.batch_id = ? "
            "  AND i.status IN ('blocked','skipped','failed','cancelled') "
            "  AND s.status IN ('planned','waiting_dependency')",
            (batch_id,),
        ).fetchone()[0]
    if bad:
        raise BatchError(RC_BATCH_MATERIALIZATION_DRIFT)


def _plan_for_batch(
    db_path: str, config: Any, objects_dir: str, batch_id: str,
) -> tuple[dict[str, Any] | None, str | None]:
    """Recompute the current plan from the stored batch request.

    Returns ``(None, diagnostic)`` on a systematic failure (missing
    batch/parent, malformed request, DB error) so the caller can terminate the
    Batch cleanly instead of leaving it active forever (RR-01).  The bounded,
    de-valued diagnostic is carried to ``_fail_batch`` so a
    ``batch_coordinator_error`` is attributable rather than silent; a missing
    batch/parent or malformed stored request yields ``(None, None)`` because no
    unexpected exception occurred.
    """
    try:
        with open_connection(db_path) as conn:
            batch = conn.execute(
                "SELECT parent_operation_id FROM artifact_evidence_batches "
                "WHERE id = ?",
                (batch_id,),
            ).fetchone()
            if batch is None:
                return None, None
            parent = conn.execute(
                "SELECT request_json FROM operations WHERE id = ?",
                (batch["parent_operation_id"],),
            ).fetchone()
            if parent is None:
                return None, None
            request = json.loads(parent["request_json"])["request"]
            mode = request["mode"]
            artifact_ids = request["artifactIds"]
            return compute_batch_plan(
                conn, config, objects_dir, mode, artifact_ids), None
    except (json.JSONDecodeError, KeyError, TypeError):
        return None, None
    except Exception as exc:
        return None, batch_failure_diagnostic(exc, config)


def _fail_batch(
    db_path: str, batch_id: str, code: str, diagnostic: str | None = None,
) -> None:
    """Terminate an active Batch as ``failed`` with a stable code (RR-01).

    When a bounded diagnostic is supplied it is appended to the persisted Batch
    event message so the failure is attributable; the code remains the stable
    ``error_code``.
    """
    now = utcnow()
    message = "batch failed: " + code
    if diagnostic:
        message = f"{message} ({diagnostic})"
    with open_connection(db_path) as conn:
        conn.execute(
            "UPDATE artifact_evidence_batches "
            "SET status = 'failed', error_code = ?, finished_at = ? "
            "WHERE id = ? AND status NOT IN ("
            "'succeeded','completed_with_failures','blocked','cancelled','failed')",
            (code, now, batch_id),
        )
        _append_batch_event(conn, batch_id, "failed", "failed", message)
        conn.commit()


def _item_scan_platform_status(
    db_path: str, config: Any, batch_id: str, artifact_id: str,
    planned_types: set[str],
) -> tuple[str, str | None]:
    """Return ('unique'|'single'|'unresolved'|'ambiguous'|'error', reason).

    Only items that plan BOTH Syft and Trivy need a resolved single platform;
    a multi-child index with no unique selection is ambiguous and blocks the
    item (design §5).
    """
    needs_both = (
        "generate-artifact-sbom" in planned_types
        and "scan-artifact-vulnerabilities" in planned_types
    )
    if not needs_both:
        return "unique", None
    with open_connection(db_path) as conn:
        artifact = conn.execute(
            "SELECT repository_uri, digest_hex FROM artifacts WHERE id = ?",
            (artifact_id,),
        ).fetchone()
    if artifact is None:
        return "error", "target_not_found"
    try:
        from .operations.scan_resolver import resolve_scan_platform_status
        platform, status = resolve_scan_platform_status(
            artifact["repository_uri"],
            artifact["digest_hex"],
            harbor_base_url=config.harbor_base_url,
            harbor_username=config.harbor_username,
            harbor_password=config.harbor_password,
            timeout_seconds=config.request_timeout_seconds,
            max_response_bytes=config.sync_max_response_bytes,
        )
    except Exception:
        return "error", RC_COORDINATOR_ERROR
    return status, None


def _mark_step_blocked(
    db_path: str, item_id: str, sequence: int, operation_type: str, code: str,
) -> None:
    """Block an existing Step after a child-creation failure (AEB-SR-03).

    The Step row was already materialized (status ``planned``).  A second
    INSERT would violate ``UNIQUE(batch_item_id, operation_type)`` and the
    deterministic ID, so this is an idempotent UPSERT: UPDATE the existing row
    to ``blocked`` (keeping Item/Step status, reason and finished_at
    consistent) and only INSERT as a defensive fallback if the row is missing.
    """
    now = utcnow()
    with open_connection(db_path) as conn:
        cur = conn.execute(
            "UPDATE artifact_evidence_batch_steps "
            "SET status = 'blocked', reason_code = ?, "
            "started_at = COALESCE(started_at, ?), finished_at = ? "
            "WHERE batch_item_id = ? AND operation_type = ?",
            (code, now, now, item_id, operation_type),
        )
        if cur.rowcount == 0:
            conn.execute(
                "INSERT OR IGNORE INTO artifact_evidence_batch_steps ("
                "id, batch_item_id, sequence, operation_type, status, "
                "reason_code, operation_id, operation_source, created_at, "
                "started_at, finished_at) "
                "VALUES (?, ?, ?, ?, 'blocked', ?, NULL, 'created', ?, ?, ?)",
                (
                    stable_id(_STEP_PREFIX, f"{item_id}|{sequence}"),
                    item_id, sequence, operation_type, code, now, now, now,
                ),
            )
        conn.commit()


def _block_item_and_steps(
    db_path: str, item_id: str, reason_code: str,
) -> None:
    now = utcnow()
    with open_connection(db_path) as conn:
        conn.execute(
            "UPDATE artifact_evidence_batch_items "
            "SET status = 'blocked', reason_code = ?, finished_at = ? "
            "WHERE id = ?",
            (reason_code, now, item_id),
        )
        conn.execute(
            "UPDATE artifact_evidence_batch_steps "
            "SET status = 'blocked', reason_code = ?, started_at = ?, "
            "finished_at = ? "
            "WHERE batch_item_id = ? AND status IN "
            "('planned','waiting_dependency')",
            (reason_code, now, now, item_id),
        )
        conn.commit()


def _set_item_finished(db_path: str, item_id: str, when: str | None) -> None:
    now = when or utcnow()
    with open_connection(db_path) as conn:
        conn.execute(
            "UPDATE artifact_evidence_batch_items SET finished_at = ? "
            "WHERE id = ? AND finished_at IS NULL",
            (now, item_id),
        )
        conn.commit()


# ---------------------------------------------------------------------------
# Coordinator tick
# ---------------------------------------------------------------------------

def coordinator_tick(
    db_path: str, config: Any, objects_dir: str,
) -> dict[str, Any]:
    """Reconcile + advance the active batch.  Called by the Worker after every
    ordinary Operation AND when the Worker is idle (no queued Operation), so a
    crash-mid-materialize Batch is recovered even without another Operation.

    Recovery entry (RR-01): the plan is recomputed from the stored request and
    the persisted Item/Step set is verified; an incomplete materialization is
    completed through the same deterministic-ID upsert path
    (:func:`materialize_batch`) — a Worker crash / stale lease on the parent
    Operation therefore has exactly ONE path that either finishes the
    materialization or terminates the Batch as ``failed``, never leaving it
    active forever.  Then admission convergence (RR-02) runs before any new
    child is enqueued.

    A missing config-facade attribute is a stable, attributable failure: the
    active Batch is terminated ``failed`` with ``config_facade_incomplete``
    instead of propagating an ``AttributeError``.
    """
    try:
        require_config_facade(config)
    except ConfigFacadeIncomplete as exc:
        diagnostic = config_facade_incomplete_diagnostic(exc)
        with open_connection(db_path) as conn:
            active = conn.execute(
                "SELECT id FROM artifact_evidence_batches "
                "WHERE status IN ('queued','planning','running','cancelling') "
                "ORDER BY created_at ASC, id ASC LIMIT 1",
            ).fetchone()
        if active is None:
            return {"reconciled": 0, "errorCode": exc.code}
        _fail_batch(db_path, active["id"], exc.code, diagnostic)
        return {"batchId": active["id"], "status": "failed",
                "errorCode": exc.code}
    with open_connection(db_path) as conn:
        batch = conn.execute(
            "SELECT * FROM artifact_evidence_batches "
            "WHERE status IN ('queued','planning','running','cancelling') "
            "ORDER BY created_at ASC, id ASC LIMIT 1",
        ).fetchone()
        if batch is None:
            return {"reconciled": 0}
        batch_id = batch["id"]
        cancel_requested = (
            batch["cancel_requested_at"] is not None
            or batch["status"] == "cancelling"
        )

    plan, diagnostic = _plan_for_batch(db_path, config, objects_dir, batch_id)
    if plan is None:
        # Cannot recompute the authoritative plan → terminate the Batch
        # cleanly instead of leaving it permanently active.
        _fail_batch(db_path, batch_id, RC_COORDINATOR_ERROR, diagnostic)
        return {"batchId": batch_id, "status": "failed"}

    try:
        _verify_materialized(db_path, batch_id, plan)
    except BatchError:
        # Incomplete materialization (crash mid-write).  materialize_batch is
        # idempotent (deterministic IDs + INSERT OR IGNORE) and completes the
        # missing Item/Step rows + first child wave + aggregate.
        materialize_batch(db_path, config, objects_dir, batch_id)
        plan, diagnostic = _plan_for_batch(
            db_path, config, objects_dir, batch_id)
        if plan is None:
            _fail_batch(db_path, batch_id, RC_COORDINATOR_ERROR, diagnostic)
            return {"batchId": batch_id, "status": "failed"}

    # Admission convergence BEFORE any new child is enqueued (RR-02): re-read
    # current scope/identity/presence/gates and block/skip stale pending Steps.
    _reconcile_batch_admission(db_path, config, objects_dir, batch_id, plan)

    _reconcile_steps(db_path, batch_id)
    if cancel_requested:
        _cancel_queued_children(db_path, batch_id)
    _advance_and_create(db_path, config, objects_dir, batch_id,
                        cancel_requested)
    return _aggregate_and_finish(db_path, batch_id)


def _reconcile_steps(db_path: str, batch_id: str) -> None:
    """Mirror child Operation terminal states onto Steps and advance
    dependency state."""
    with open_connection(db_path) as conn:
        rows = conn.execute(
            "SELECT s.id AS step_id, s.status AS step_status, "
            "       s.operation_type, s.batch_item_id, s.operation_id, "
            "       o.status AS op_status, o.error_code AS op_error "
            "FROM artifact_evidence_batch_steps s "
            "JOIN artifact_evidence_batch_items i ON i.id = s.batch_item_id "
            "LEFT JOIN operations o ON o.id = s.operation_id "
            "WHERE i.batch_id = ?",
            (batch_id,),
        ).fetchall()
        steps = [dict(r) for r in rows]
        by_id = {s["step_id"]: s for s in steps}

        for step in steps:
            step_id = step["step_id"]
            op_status = step["op_status"]
            step_status = step["step_status"]
            if step["operation_id"] is not None and op_status is not None:
                mapped = _OP_TO_STEP_STATUS.get(op_status)
                if mapped and step_status in _OP_BOUND_STEP_STATUSES:
                    conn.execute(
                        "UPDATE artifact_evidence_batch_steps "
                        "SET status = ?, reason_code = ?, started_at = "
                        "COALESCE(started_at, ?), finished_at = CASE "
                        "WHEN ? IN ('succeeded','failed','blocked','cancelled') "
                        "THEN ? ELSE finished_at END "
                        "WHERE id = ?",
                        (mapped, step["op_error"], utcnow(), mapped, utcnow(),
                         step_id),
                    )
            elif step["operation_id"] is not None and op_status is None:
                # The bound operation vanished — never valid.
                conn.execute(
                    "UPDATE artifact_evidence_batch_steps "
                    "SET status = 'failed', reason_code = "
                    "'batch_coordinator_error', finished_at = ? "
                    "WHERE id = ?",
                    (utcnow(), step_id),
                )

        # Dependency propagation: attest waits for sbom+vuln, verify waits for
        # attest.  A dependency that terminated failed/blocked/cancelled
        # blocks the dependent step.
        for step in steps:
            if step["operation_type"] != "attest-crl-observation":
                continue
            item_id = step["batch_item_id"]
            deps = _item_step_statuses(conn, item_id, {
                "generate-artifact-sbom", "scan-artifact-vulnerabilities"})
            if deps and all(
                    d in ("succeeded", "already_satisfied") for d in deps):
                if step["step_status"] == "waiting_dependency":
                    conn.execute(
                        "UPDATE artifact_evidence_batch_steps "
                        "SET status = 'planned' WHERE id = ?",
                        (step["step_id"],),
                    )
            elif deps and any(
                    d in ("blocked", "failed", "cancelled") for d in deps):
                if step["step_status"] in ("planned", "waiting_dependency"):
                    conn.execute(
                        "UPDATE artifact_evidence_batch_steps "
                        "SET status = 'blocked', reason_code = "
                        "'dependency_failed', finished_at = ? "
                        "WHERE id = ?",
                        (utcnow(), step["step_id"]),
                    )
        # verify depends on attest when an attest is planned in the same item.
        for step in steps:
            if step["operation_type"] != "verify-artifact":
                continue
            item_id = step["batch_item_id"]
            attest = _item_step_statuses(conn, item_id, {"attest-crl-observation"})
            if not attest:
                continue
            a = attest[0]
            if a in ("succeeded", "already_satisfied"):
                if step["step_status"] == "waiting_dependency":
                    conn.execute(
                        "UPDATE artifact_evidence_batch_steps "
                        "SET status = 'planned' WHERE id = ?",
                        (step["step_id"],),
                    )
            elif a in ("blocked", "failed", "cancelled"):
                if step["step_status"] in ("planned", "waiting_dependency"):
                    conn.execute(
                        "UPDATE artifact_evidence_batch_steps "
                        "SET status = 'blocked', reason_code = "
                        "'dependency_failed', finished_at = ? "
                        "WHERE id = ?",
                        (utcnow(), step["step_id"]),
                    )
        conn.commit()


def _item_step_statuses(
    conn: sqlite3.Connection, item_id: str, types: set[str],
) -> list[str]:
    rows = conn.execute(
        "SELECT status FROM artifact_evidence_batch_steps "
        "WHERE batch_item_id = ? AND operation_type IN (%s)"
        % ",".join("?" * len(types)),
        (item_id, *sorted(types)),
    ).fetchall()
    return [r["status"] for r in rows]


def _cancel_queued_children(db_path: str, batch_id: str) -> None:
    """Cancel queued child Operations (never running).  Idempotent.

    Ownership semantics (AEB-SR-01): only Operations the batch itself created
    (``operation_source='created'``) may be cancelled.  An *adopted*
    Operation (created by another admin) is NEVER touched by the batch cancel
    — the batch Step is marked ``cancelled`` (the batch no longer tracks it)
    while the Operation keeps running independently.  Mirrors
    ``queue.cancel_operation`` semantics inline inside ONE short transaction so
    the child cancellations and the Step updates commit atomically without
    nested transaction management.
    """
    now = utcnow()
    with open_connection(db_path) as conn:
        rows = conn.execute(
            "SELECT s.id AS step_id, s.operation_id, s.operation_source, "
            "       o.status AS op_status "
            "FROM artifact_evidence_batch_steps s "
            "JOIN artifact_evidence_batch_items i ON i.id = s.batch_item_id "
            "LEFT JOIN operations o ON o.id = s.operation_id "
            "WHERE i.batch_id = ? AND s.operation_id IS NOT NULL "
            "  AND s.status IN ('queued','waiting_existing_operation')",
            (batch_id,),
        ).fetchall()
        created_ops: list[str] = []
        adopted_steps: list[str] = []
        for row in rows:
            if row["operation_source"] == "adopted":
                # Never cancel another actor's Operation — only detach the
                # Step from the batch.
                adopted_steps.append(row["step_id"])
            elif row["op_status"] == "queued":
                created_ops.append(row["operation_id"])
        conn.execute("BEGIN IMMEDIATE")
        if created_ops:
            placeholders = ",".join("?" * len(created_ops))
            conn.execute(
                "UPDATE operations SET status = 'cancelled', "
                "status_reason = 'cancelled_by_admin', finished_at = ?, "
                "updated_at = ? WHERE id IN (%s) AND status = 'queued'"
                % placeholders,
                (now, now, *created_ops),
            )
            conn.execute(
                "UPDATE artifact_evidence_batch_steps "
                "SET status = 'cancelled', reason_code = NULL, finished_at = ? "
                "WHERE batch_item_id IN ("
                "  SELECT id FROM artifact_evidence_batch_items "
                "  WHERE batch_id = ?) "
                "AND operation_id IN (%s) AND status IN "
                "('queued','waiting_existing_operation')" % placeholders,
                (now, batch_id, *created_ops),
            )
        if adopted_steps:
            placeholders = ",".join("?" * len(adopted_steps))
            conn.execute(
                "UPDATE artifact_evidence_batch_steps "
                "SET status = 'cancelled', reason_code = NULL, finished_at = ? "
                "WHERE id IN (%s)" % placeholders,
                (now, *adopted_steps),
            )
        conn.commit()


def _advance_and_create(
    db_path: str, config: Any, objects_dir: str, batch_id: str,
    cancel_requested: bool,
) -> None:
    """Create the next windowed wave of child Operations."""
    if cancel_requested:
        # No new children after a cancel request; planned steps become
        # cancelled so the batch can reach its terminal state.
        with open_connection(db_path) as conn:
            conn.execute(
                "UPDATE artifact_evidence_batch_steps "
                "SET status = 'cancelled', finished_at = ? "
                "WHERE batch_item_id IN ("
                "  SELECT id FROM artifact_evidence_batch_items "
                "  WHERE batch_id = ?) "
                "AND status IN ('planned','waiting_dependency')",
                (utcnow(), batch_id),
            )
            conn.commit()
        return

    # Creatable steps: status 'planned' (or 'waiting_dependency' with deps
    # satisfied — the reconcile already promoted those to 'planned').
    with open_connection(db_path) as conn:
        rows = conn.execute(
            "SELECT s.id AS step_id, s.operation_type, s.sequence, "
            "       i.id AS item_id, i.artifact_id, i.repository_uri, "
            "       i.digest, i.status AS item_status "
            "FROM artifact_evidence_batch_steps s "
            "JOIN artifact_evidence_batch_items i ON i.id = s.batch_item_id "
            "WHERE i.batch_id = ? AND s.status = 'planned' "
            "ORDER BY i.sequence ASC, s.sequence ASC",
            (batch_id,),
        ).fetchall()
        planned = [dict(r) for r in rows]

        active = conn.execute(
            "SELECT COUNT(*) FROM artifact_evidence_batch_steps s "
            "JOIN artifact_evidence_batch_items i ON i.id = s.batch_item_id "
            "WHERE i.batch_id = ? AND s.status IN ('queued','running')",
            (batch_id,),
        ).fetchone()[0]
    max_window = max(1, int(getattr(
        config, "ops_artifact_evidence_batches_max_active_child_operations",
        10) or 10))

    for step in planned:
        if active >= max_window:
            break
        if step["item_status"] in (
                ITEM_BLOCKED, ITEM_SKIPPED, "failed", "cancelled"):
            # Admission convergence already removed these from 'planned';
            # this is a defensive net so a stale Step can never create a child
            # for a non-fillable Item (RR-02).
            continue
        created = _create_step_child(db_path, config, objects_dir, batch_id,
                                     step)
        if created:
            active += 1


def _create_step_child(
    db_path: str, config: Any, objects_dir: str, batch_id: str,
    step: dict[str, Any],
) -> bool:
    """Create/adopt the child for one planned Step.  Returns True when a new
    queued child was created (window accounting)."""
    artifact_id = step["artifact_id"]
    operation_type = step["operation_type"]
    item_id = step["item_id"]
    sequence = step["sequence"]

    # Final admission gate before enqueue (RR-02): re-validate the CURRENT
    # presence / scope / identity against the live DB.  An absent, unknown,
    # scope-revoked or identity-changed Artifact must never get a child — the
    # Step (and its Item) are blocked with the authoritative reason instead.
    admission = _current_item_admission(db_path, config, artifact_id)
    if admission["status"] != "planned":
        _mark_step_blocked(
            db_path, item_id, sequence, operation_type,
            admission["reason"] or RC_COORDINATOR_ERROR)
        with open_connection(db_path) as conn:
            conn.execute(
                "UPDATE artifact_evidence_batch_items "
                "SET status = ?, reason_code = ?, finished_at = ? "
                "WHERE id = ? AND status NOT IN "
                "('succeeded','partial','failed','cancelled')",
                (admission["status"], admission["reason"], utcnow(), item_id),
            )
            conn.commit()
        return False

    if operation_type in (
            "generate-artifact-sbom", "scan-artifact-vulnerabilities"):
        with open_connection(db_path) as conn:
            rows = conn.execute(
                "SELECT operation_type FROM artifact_evidence_batch_steps "
                "WHERE batch_item_id = ? AND status IN "
                "('planned','queued','running','waiting_dependency')",
                (item_id,),
            ).fetchall()
        planned_types = {r["operation_type"] for r in rows}
        status, _reason = _item_scan_platform_status(
            db_path, config, batch_id, artifact_id, planned_types)
        if status == "ambiguous":
            _block_item_and_steps(db_path, item_id, RC_SCAN_PLATFORM_AMBIGUOUS)
            return False
        if status == "error":
            _block_item_and_steps(db_path, item_id, RC_COORDINATOR_ERROR)
            return False

    with open_connection(db_path) as conn:
        active = conn.execute(
            "SELECT id, status FROM operations "
            "WHERE operation_type = ? AND target_id = ? "
            "AND status IN ('queued','running') "
            "ORDER BY created_at DESC, id DESC LIMIT 1",
            (operation_type, artifact_id),
        ).fetchone()
    if active is not None:
        with open_connection(db_path) as conn:
            conn.execute(
                "UPDATE artifact_evidence_batch_steps "
                "SET operation_id = ?, operation_source = 'adopted', "
                "status = 'waiting_existing_operation' WHERE id = ?",
                (active["id"], step["step_id"]),
            )
            conn.commit()
        return False

    ops_config = _build_ops_config(config)
    try:
        with open_connection(db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                # AEB-RRA-01: a cancel request may arrive between the outer
                # cancel check and this transaction — re-verify at the child
                # creation boundary so no Operation is ever created for a
                # cancelling Batch.
                cancelled = conn.execute(
                    "SELECT 1 FROM artifact_evidence_batches "
                    "WHERE id = ? AND (cancel_requested_at IS NOT NULL "
                    "OR status = 'cancelling')",
                    (batch_id,),
                ).fetchone()
                if cancelled is not None:
                    conn.rollback()
                    _set_step_terminal(db_path, step["id"], "cancelled", None)
                    return False
                result = create_operation(
                    conn,
                    operation_type=operation_type,
                    target={
                        "kind": "ociArtifact",
                        "artifactId": artifact_id,
                        "repositoryUri": step["repository_uri"],
                        "digest": step["digest"],
                    },
                    requested_by=f"batch:{batch_id}",
                    idempotency_key=_child_idempotency_key(
                        batch_id, artifact_id, operation_type),
                    ops_config=ops_config,
                )
            except Exception:
                # Child creation re-validated scope/identity/gate and failed
                # (ValueError) OR hit a systematic DB failure.  Roll back so no
                # ghost Operation or orphan Step binding survives; the Step is
                # then blocked in a fresh short transaction (AEB-SR-03).
                conn.rollback()
                raise
            conn.execute(
                "UPDATE artifact_evidence_batch_steps "
                "SET operation_id = ?, operation_source = 'created', "
                "status = 'queued', started_at = ? WHERE id = ?",
                (result["operation"]["id"], utcnow(), step["step_id"]),
            )
            conn.commit()
        return True
    except Exception as exc:
        code = _map_create_error(str(exc))
        if code == RC_REPOSITORY_INACTIVE:
            _block_item_and_steps(db_path, item_id, code)
        else:
            _mark_step_blocked(db_path, item_id, sequence, operation_type, code)
        return False


# ---------------------------------------------------------------------------
# Aggregation / terminal states
# ---------------------------------------------------------------------------

def _aggregate_and_finish(db_path: str, batch_id: str) -> dict[str, Any]:
    """Aggregate Item/Batch status + counts from the live Step/Item rows and
    set the Batch terminal state.  Counts are always recomputed — never a
    cached value (design §10)."""
    with open_connection(db_path) as conn:
        batch = conn.execute(
            "SELECT * FROM artifact_evidence_batches WHERE id = ?",
            (batch_id,),
        ).fetchone()
        if batch is None:
            return {"batchId": batch_id, "status": "unknown"}

        items = conn.execute(
            "SELECT * FROM artifact_evidence_batch_items "
            "WHERE batch_id = ? ORDER BY sequence ASC, id ASC",
            (batch_id,),
        ).fetchall()
        steps = conn.execute(
            "SELECT s.*, i.sequence AS item_sequence "
            "FROM artifact_evidence_batch_steps s "
            "JOIN artifact_evidence_batch_items i ON i.id = s.batch_item_id "
            "WHERE i.batch_id = ? ORDER BY i.sequence ASC, s.sequence ASC",
            (batch_id,),
        ).fetchall()

        item_statuses: list[str] = []
        for item in items:
            item_steps = [s for s in steps
                          if s["batch_item_id"] == item["id"]]
            new_status = _item_status(item["status"], item_steps)
            item_statuses.append(new_status)
            if new_status != item["status"]:
                conn.execute(
                    "UPDATE artifact_evidence_batch_items "
                    "SET status = ? WHERE id = ?",
                    (new_status, item["id"]),
                )

        counts = _batch_counts(steps, item_statuses)
        cancel_requested = batch["cancel_requested_at"] is not None
        terminal_status = _batch_status(
            item_statuses, cancel_requested=cancel_requested,
            started=all(r["started_at"] is not None for r in items) or not items,
        )

        conn.execute(
            "UPDATE artifact_evidence_batches SET "
            "total_count = ?, succeeded_count = ?, partial_count = ?, "
            "running_count = ?, queued_count = ?, skipped_count = ?, "
            "blocked_count = ?, failed_count = ?, cancelled_count = ?, "
            "status = ?, finished_at = COALESCE(finished_at, "
            "CASE WHEN ? IN ('succeeded','completed_with_failures','blocked',"
            "'cancelled','failed') THEN ? END), "
            "result_json = ? "
            "WHERE id = ?",
            (
                counts["total"], counts["succeeded"], counts["partial"],
                counts["running"], counts["queued"], counts["skipped"],
                counts["blocked"], counts["failed"], counts["cancelled"],
                terminal_status,
                terminal_status,
                utcnow(),
                _sanitized_batch_result(batch_id, terminal_status, counts),
                batch_id,
            ),
        )
        if terminal_status in _TERMINAL_BATCH_STATUSES:
            _append_batch_event(conn, batch_id, "finished", terminal_status,
                                f"batch {terminal_status}")
        conn.commit()
    return {"batchId": batch_id, "status": terminal_status}


def _item_status(
    frozen_status: str, steps: list[Any],
) -> str:
    """Derive an Item status from its Step terminal/active states."""
    if not steps:
        return frozen_status if frozen_status in (
            "planned", "queued", "running", "succeeded", "partial",
            "skipped", "blocked", "failed", "cancelled",
        ) else "blocked"
    statuses = [s["status"] for s in steps]
    if any(s in ("queued", "running") for s in statuses):
        return "running" if "running" in statuses else "queued"
    # All terminal.
    ok = {"succeeded", "already_satisfied"}
    if all(s in ok for s in statuses):
        return "succeeded"
    if any(s == "failed" for s in statuses):
        return "failed"
    if any(s == "cancelled" for s in statuses):
        return "cancelled"
    if any(s == "blocked" for s in statuses):
        return "partial" if any(s in ok for s in statuses) else "blocked"
    return "skipped"


def _batch_counts(steps: list[Any], item_statuses: list[str]) -> dict[str, int]:
    counts = {
        "total": len(item_statuses),
        "succeeded": 0, "partial": 0, "running": 0, "queued": 0,
        "skipped": 0, "blocked": 0, "failed": 0, "cancelled": 0,
    }
    for status in item_statuses:
        if status in counts:
            counts[status] += 1
    # A partially-succeeded item with a blocked/failed step counts as partial
    # at the item level; keep the aggregated counts consistent with steps.
    partial_items = sum(
        1 for s in item_statuses if s == "partial")
    counts["partial"] = partial_items
    return counts


def _batch_status(
    item_statuses: list[str], *, cancel_requested: bool,
    started: bool,
) -> str:
    if not item_statuses:
        return "blocked"
    if any(s in ("queued", "running") for s in item_statuses):
        return "cancelling" if cancel_requested else "running"
    ok = {"succeeded", "skipped"}
    if all(s in ok for s in item_statuses):
        return "cancelled" if cancel_requested else "succeeded"
    if all(s in ("blocked", "skipped") for s in item_statuses):
        return "cancelled" if cancel_requested else "blocked"
    if all(s in ("cancelled", "skipped") for s in item_statuses):
        return "cancelled"
    if all(s in ("failed", "skipped") for s in item_statuses):
        return "failed"
    # Mixed success + failure / blocked / cancelled / partial.
    return "completed_with_failures"


def _sanitized_batch_result(
    batch_id: str, status: str, counts: dict[str, int],
) -> str:
    payload = {
        "batchId": batch_id,
        "status": status,
        "counts": {
            "total": counts["total"],
            "succeeded": counts["succeeded"],
            "partial": counts["partial"],
            "running": counts["running"],
            "queued": counts["queued"],
            "skipped": counts["skipped"],
            "blocked": counts["blocked"],
            "failed": counts["failed"],
            "cancelled": counts["cancelled"],
        },
    }
    return _canonical_json(payload)


def _append_batch_event(
    conn: sqlite3.Connection, batch_id: str, event_type: str, status: str,
    message: str,
) -> None:
    max_seq = conn.execute(
        "SELECT COALESCE(MAX(sequence), 0) AS mx "
        "FROM artifact_evidence_batch_events WHERE batch_id = ?",
        (batch_id,),
    ).fetchone()["mx"]
    conn.execute(
        "INSERT INTO artifact_evidence_batch_events ("
        "batch_id, sequence, event_type, status, message, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (batch_id, max_seq + 1, event_type, status, message[:2048], utcnow()),
    )


# ---------------------------------------------------------------------------
# Cancel request (API path)
# ---------------------------------------------------------------------------

def request_batch_cancel(db_path: str, batch_id: str) -> dict[str, Any]:
    """Set the audited cancel request.  Idempotent; terminal batches raise
    ``BatchRequestConflict`` with ``batch_not_cancellable``."""
    with open_connection(db_path) as conn:
        row = conn.execute(
            "SELECT status, cancel_requested_at FROM "
            "artifact_evidence_batches WHERE id = ?",
            (batch_id,),
        ).fetchone()
        if row is None:
            raise BatchRequestConflict(
                "batch_not_found", "batch not found")
        if row["status"] in _TERMINAL_BATCH_STATUSES:
            raise BatchRequestConflict(
                "batch_not_cancellable",
                "the batch is already in a terminal state",
            )
        now = utcnow()
        conn.execute(
            "UPDATE artifact_evidence_batches "
            "SET status = 'cancelling', cancel_requested_at = "
            "COALESCE(cancel_requested_at, ?) WHERE id = ?",
            (now, batch_id),
        )
        _append_batch_event(conn, batch_id, "cancel_requested", "cancelling",
                            "cancel requested")
        conn.commit()
    return {"batchId": batch_id, "status": "cancelling"}
