from __future__ import annotations

import hashlib
import json
import time
from typing import Any

from . import database
from .api_management import _create_management_operation_api
from .api_validation import (
    _HttpError,
    _parse_json_strict,
    _reject_inactive_target,
    _try_parse_json,
    _validate_aeb_id,
)
from .artifact_runtime import ERR_INVALID_ARTIFACT_PROJECTION
from .config_facade import (
    READ_ONLY_BATCH_CONFIG_ATTRS,
    VERIFY_UPSTREAM_READ_ONLY_CONFIG_ATTRS,
    ConfigFacadeIncomplete,
    require_config_facade,
)
from .operations.queue import (
    ERR_ADMIN_TOKEN_REQUIRED,
    ERR_IDEMPOTENCY_CONFLICT,
    ERR_INVALID_IDEMPOTENCY_KEY,
    ERR_INVALID_TARGET,
    ERR_OPERATION_ALREADY_RUNNING,
    ERR_OPERATION_NOT_FOUND,
    ERR_OPERATION_TYPE_DISABLED,
    ERR_OPERATIONS_DISABLED,
    ERR_REPOSITORY_INACTIVE,
    ERR_REQUEST_TOO_LARGE,
    ERR_SIGNING_DISABLED,
    ERR_TARGET_NOT_ALLOWED,
    ERR_TARGET_NOT_FOUND,
    ERR_UNSUPPORTED_MEDIA_TYPE,
    ERR_UPSTREAM_DECLARED_MODE_DISABLED,
    ERR_UPSTREAM_FIXED_REPOSITORY_MISMATCH,
    ERR_UPSTREAM_NOT_CONFIGURED,
    ERR_UPSTREAM_TARGET_NOT_ALLOWED,
    MANAGEMENT_OPERATION_TYPES,
    cancel_operation,
    create_operation,
)
from .shared import parse_canonical_oci_repository_uri as _parse_oci_uri
from .validation import ERR_OPERATION_TYPE_RETIRED, RETIRED_OPERATION_TYPES, retired_operation_message

# Phase G5 — the five fixed evidence-completion Operation types.  Their POST
# payload is a strict, auditable wrapper: for the four non-upstream types only
# operationType / target / idempotencyKey are accepted; verify-upstream adds
# the server-fixed ``upstreamId`` selector.  No ``request``, URL, header or
# credential field is ever accepted.
_G5_EVIDENCE_COMPLETION_TYPES = frozenset({
    "generate-artifact-sbom",
    "scan-artifact-vulnerabilities",
    "analyze-artifact-application",
    "attest-crl-observation",
    "verify-upstream",
    "verify-evidence",
})

# Allowed ociArtifact target fields for the G5 payload contract.
_G5_TARGET_KEYS = frozenset({
    "kind", "artifactId", "repositoryUri", "digest", "evidenceId",
})

# Tool-operation types whose creation requires ``ops_allow_tool_operations``
# (the existing fail-fast creation gate, retained unchanged).
_TOOL_OPERATION_TYPES = frozenset({
    "scan-image", "generate-image-sbom",
    "generate-artifact-sbom", "scan-artifact-vulnerabilities",
    "analyze-artifact-application",
})

ENQUEUE_TOTAL_DEADLINE_SECONDS = 30.0
def _enqueue_clock() -> float:
    return time.monotonic()


def _enqueue_deadline(accepted_at: float) -> float:
    return accepted_at + ENQUEUE_TOTAL_DEADLINE_SECONDS


def _require_enqueue_time(deadline_at: float | None) -> None:
    if deadline_at is not None and _enqueue_clock() >= deadline_at:
        raise _EnqueueDeadlineExpired()


def _commit_enqueue_transaction(
    conn: Any, deadline_at: float | None, created: bool,
) -> None:
    """Single enqueue commit boundary (R11 P1-DEADLINE).

    The accept-anchored absolute deadline is checked immediately before the
    SQLite commit call, after every pre-commit step, so a delay injected at
    this boundary still rolls back with zero Operation/created rows.  Once the
    commit call starts it is never rolled back; a later expiry drops only the
    response.
    """
    if deadline_at is not None and created:
        _require_enqueue_time(deadline_at)
    conn.commit()


class _EnqueueDeadlineExpired(Exception):
    """Raised when the accept-anchored enqueue deadline has expired.

    The connection is closed without a readable response (R11 P1-DEADLINE):
    pre-commit expiry must leave zero Operation rows, and post-commit expiry
    drops only the late response while the persisted Operation continues.
    """


# ---------------------------------------------------------------------------
# Slice 5: Operation API endpoints
# ---------------------------------------------------------------------------

def _ops_enabled(config) -> bool:
    """Check if operations are enabled."""
    return bool(getattr(config, "ops_enabled", False))


def _ops_check_admin_token(handler) -> None:
    """Validate the X-CRL-Admin-Token header."""
    token = handler.headers.get("X-CRL-Admin-Token")
    config = handler.config
    admin_token = getattr(config, "admin_token", "")
    if not admin_token:
        raise _HttpError(503, ERR_ADMIN_TOKEN_REQUIRED,
                        "admin token is not configured on the server")
    if not token:
        raise _HttpError(401, ERR_ADMIN_TOKEN_REQUIRED,
                        "X-CRL-Admin-Token header is required")
    import hmac
    if not hmac.compare_digest(token, admin_token):
        raise _HttpError(403, ERR_ADMIN_TOKEN_REQUIRED,
                        "invalid admin token")


_require_admin_token = _ops_check_admin_token


def _enforce_tool_operation_gate(config, operation_type: str) -> None:
    """Fail-fast creation gate for tool-operation types (retained, CE3/F-M1).

    Tool types require ``ops_allow_tool_operations``.  A document that lists a
    tool type stays valid; this API-layer gate rejects creation with a stable
    503.  Extracted into a named seam so the protection is falsifiable.
    """
    if operation_type in _TOOL_OPERATION_TYPES:
        if not getattr(config, "ops_allow_tool_operations", False):
            raise _HttpError(503, ERR_OPERATION_TYPE_DISABLED,
                            "Local tool operations are disabled in config")


def _create_operation(self, body: bool) -> None:  # type: ignore[no-untyped-def]
    # self is _Handler instance.
    # Validate admin token.
    _ops_check_admin_token(self)

    # Validate Content-Type.
    content_type = self.headers.get("Content-Type", "")
    if "application/json" not in content_type:
        raise _HttpError(415, ERR_UNSUPPORTED_MEDIA_TYPE,
                        "Content-Type must be application/json")

    # Read body.  Content-Length missing/invalid/negative/oversized, a short
    # read or trailing bytes fail before Operation creation.
    from .per_evidence_verification import MAX_REQUEST_BYTES
    max_body = MAX_REQUEST_BYTES
    cl_str = self.headers.get("Content-Length", "0")
    try:
        cl = int(cl_str)
    except (ValueError, TypeError):
        raise _HttpError(400, "bad_request", "Content-Length must be an integer")
    if cl < 0:
        raise _HttpError(400, "bad_request",
                         "Content-Length must not be negative")
    if cl <= 0:
        raise _HttpError(400, "bad_request", "request body is required")
    if cl > max_body:
        raise _HttpError(413, ERR_REQUEST_TOO_LARGE,
                         "request body exceeds the applicable limit")

    try:
        raw = self.rfile.read(cl)
    except Exception:
        raise _HttpError(400, "bad_request", "could not read request body")
    if len(raw) != cl:
        raise _HttpError(400, "bad_request", "request body was not fully read")

    body_obj = _parse_json_strict(raw)
    if not isinstance(body_obj, dict):
        raise _HttpError(400, "bad_request", "request body must be an object")

    # Validate request shape.
    operation_type = body_obj.get("operationType")
    if not isinstance(operation_type, str) or not operation_type.strip():
        raise _HttpError(400, "bad_request", "operationType is required")
    if operation_type != "verify-evidence" and cl > 65536:
        raise _HttpError(413, ERR_REQUEST_TOO_LARGE,
                         "request body exceeds the applicable limit")

    if operation_type in RETIRED_OPERATION_TYPES:
        raise _HttpError(
            410, ERR_OPERATION_TYPE_RETIRED,
            retired_operation_message(operation_type))

    if "resultObjectSha256" in body_obj:
        raise _HttpError(400, "bad_request", "unsupported operation field")

    deadline_at = None
    if operation_type == "verify-evidence":
        accepted_at = getattr(self, "_request_accepted_at", None)
        if accepted_at is None:
            accepted_at = _enqueue_clock()
        deadline_at = _enqueue_deadline(accepted_at)
        _require_enqueue_time(deadline_at)

    if operation_type in MANAGEMENT_OPERATION_TYPES:
        _create_management_operation_api(self, body_obj, body)
        return

    if not _ops_enabled(self.config):
        raise _HttpError(503, ERR_OPERATIONS_DISABLED,
                        "Operations are disabled in local config")

    # Verify-upstream creation gate: assert the read-only Verify-Upstream
    # consumer contract before the first verify-upstream facade read so an
    # incomplete facade fails closed with the stable attribution instead of a
    # silently degraded empty surface.
    if operation_type == "verify-upstream":
        try:
            require_config_facade(
                self.config, VERIFY_UPSTREAM_READ_ONLY_CONFIG_ATTRS)
        except ConfigFacadeIncomplete:
            raise _HttpError(500, "config_facade_incomplete",
                             "the server config facade is incomplete")

    target = body_obj.get("target")
    if not isinstance(target, dict):
        raise _HttpError(400, "bad_request", "target must be an object")

    if operation_type in ("verify-evidence", "attest-crl-observation"):
        header_key = self.headers.get("Idempotency-Key")
        if isinstance(header_key, str):
            header_key = header_key.strip() or None
        if not header_key:
            raise _HttpError(
                400, "idempotency_key_required",
                "an explicit Idempotency-Key is required")

    group = "base"
    if operation_type == "attest-crl-observation":
        group = body_obj.get("observationGroup")
        if group not in ("sbom", "vuln"):
            raise _HttpError(400, "bad_request", "observationGroup must be sbom or vuln")
    target_kind = target.get("kind")
    if not isinstance(target_kind, str) or not target_kind.strip():
        raise _HttpError(400, "bad_request", "target.kind is required")

    # Phase G5 — the five evidence-completion Operation payloads are a strict
    # wrapper (contract §5): only operationType / target / idempotencyKey, plus
    # the fixed ``upstreamId`` selector and the Phase 2 ``repositoryPath`` for
    # verify-upstream.  A mistyped or secret-like field is rejected with a
    # fixed, sanitized message — the raw key/value is never echoed back
    # (G5-R4).  Any registry/url/scheme/host/port/header/auth/credential/
    # tag/digest/ref/cosignArgs field is therefore rejected by the whitelist
    # below (design §7.2).
    elif operation_type in _G5_EVIDENCE_COMPLETION_TYPES:
        allowed_top = frozenset({
            "operationType", "target", "idempotencyKey",
        })
        if operation_type == "verify-upstream":
            allowed_top = allowed_top | frozenset(
                {"upstreamId", "repositoryPath"})
        if operation_type == "attest-crl-observation":
            allowed_top = allowed_top | {"observationGroup"}
        if operation_type == "verify-evidence":
            allowed_top = allowed_top | frozenset({"request"})
        for key in body_obj:
            if key not in allowed_top:
                raise _HttpError(
                    400, "bad_request",
                    f"unknown top-level field for {operation_type}")
        if operation_type == "analyze-artifact-application" and "evidenceId" in target:
            raise _HttpError(400, "bad_request", "unexpected evidence selector")
        for key in target:
            if key not in _G5_TARGET_KEYS:
                raise _HttpError(
                    400, "bad_request",
                    f"unknown target field for {operation_type}")

    # Phase B: optional trusted-upstream policy id (config selector, never an
    # arbitrary URL).  Required for verify-upstream; validated by create_operation.
    upstream_id = body_obj.get("upstreamId")
    if upstream_id is not None:
        if not isinstance(upstream_id, str) or not upstream_id.strip():
            raise _HttpError(400, "bad_request",
                             "upstreamId must be a non-empty string")
        upstream_id = upstream_id.strip()

    # Phase 2: optional client-declared upstream repository path
    # (verify-upstream only).  It is a strict, bounded string; the shared
    # validator in create_operation is authoritative.  It is never echoed back
    # in error responses.
    repository_path = body_obj.get("repositoryPath")
    if repository_path is not None:
        if not isinstance(repository_path, str):
            raise _HttpError(400, "bad_request",
                             "repositoryPath must be a string")
        if len(repository_path.encode("utf-8", errors="replace")) > 512:
            raise _HttpError(400, "repository_path_too_long",
                             "repositoryPath exceeds 512 UTF-8 bytes")

    verification_request = None
    if operation_type == "verify-evidence":
        from .per_evidence_verification import (
            PerEvidenceRequestError,
            validate_request,
        )
        raw_request = body_obj.get("request")
        if not isinstance(raw_request, dict):
            raise _HttpError(
                400, "verify_evidence_request_required",
                "request must be an object")
        try:
            validate_request(raw_request)
        except PerEvidenceRequestError as exc:
            raise _HttpError(400, exc.code, "verification request is invalid")
        verification_request = raw_request

    # Depth mapping (F1 remediation): every subsequent facade read in the
    # creation path converges to the stable 500 config_facade_incomplete
    # instead of a generic internal_error, so a contract that lost a member is
    # still attributable and fail-closed even when the early explicit gate was
    # bypassed by a shrunken required set.
    try:
        # Check operation type is allowed.
        _valid_types = {
            "scan-image", "generate-image-sbom",
            "verify-upstream",
            # Phase D — CRL Observation Evidence generation.
            "generate-artifact-sbom", "scan-artifact-vulnerabilities",
            "analyze-artifact-application",
            # Phase E — CRL Observation Attestation.
            "attest-crl-observation",
            # Per-evidence verification (external bundle / internal manifest).
            "verify-evidence",
        }
        if operation_type not in _valid_types:
            raise _HttpError(400, "bad_request",
                            f"unknown operation type: {operation_type}")

        if not self.config.ops_operation_type_allowed(operation_type):
            raise _HttpError(503, ERR_OPERATION_TYPE_DISABLED,
                            f"operation type '{operation_type}' is not enabled in config")

        # Extra check: tool-operation types require allow_tool_operations.  This
        # fail-fast creation gate is retained unchanged (CE3 / F-M1); only its
        # body was extracted into a named seam so the implementation audit can
        # prove it is load-bearing.
        _enforce_tool_operation_gate(self.config, operation_type)

        # Phase E: attest-crl-observation requires signing enabled too (it calls
        # the independent Signer), but not allow_tool_operations (no local tools).
        if operation_type in ("attest-crl-observation", "analyze-artifact-application"):
            if not self.config.ops_crl_observation_attestation_allowed():
                raise _HttpError(503, ERR_SIGNING_DISABLED,
                                "CRL observation attestation is disabled in local config")

        # Tier 1/2: a repository set inactive accepts no new evidence,
        # completion or sync Operation.  Running Operations are unaffected.
        if target_kind in ("ociArtifact", "ociRepository", "evidence"):
            _reject_inactive_target(self.db_path, target)

        # Idempotency key: the precise write actions accept only the explicit
        # header; other Operation types keep the legacy header-or-body replay.
        idempotency_key = self.headers.get("Idempotency-Key")
        if not idempotency_key and operation_type not in (
                "verify-evidence", "attest-crl-observation"):
            idempotency_key = body_obj.get("idempotencyKey")
        if isinstance(idempotency_key, str):
            idempotency_key = idempotency_key.strip()
            if not idempotency_key:
                idempotency_key = None

        # Build operations config dict for queue.py.
        ops_config = {
            "oci_repositories": getattr(self.config, "evidence_oci_repositories", []),
            "signing_enabled": getattr(self.config, "ops_signing_enabled", False),
            "trusted_upstreams": self.config.trusted_upstreams,
            "harbor_origin": self.config.harbor_origin,
            # Phase 2: registry user-declared feature gate (default off).
            "user_declared_upstreams_enabled":
                self.config.user_declared_upstreams_enabled,
        }
    except ConfigFacadeIncomplete:
        raise _HttpError(500, "config_facade_incomplete",
                         "the server config facade is incomplete")


    # Create operation in database.
    with database.open_connection(self.db_path) as conn:
        conn.execute("BEGIN IMMEDIATE")
        try:
            from .per_evidence_verification import expected_basis_from_config
            snapshot = None
            if operation_type == "attest-crl-observation":
                from .api_queries import _derive_attestation_snapshot
                snapshot = _derive_attestation_snapshot(self.config, conn, target, group)
                if snapshot is None:
                    raise ValueError("manifest_snapshot_required")
            result = create_operation(
                conn,
                observation_group=group,
                batch_snapshot=snapshot.to_json() if snapshot else None,
                operation_type=operation_type,
                target=target,
                requested_by="api",
                idempotency_key=idempotency_key,
                ops_config=ops_config,
                upstream_id=upstream_id,
                repository_path=(
                    repository_path
                    if operation_type == "verify-upstream"
                    else None
                ),
                verification_request=verification_request,
                expected_basis=(
                    expected_basis_from_config(self.config)
                    if operation_type in ("verify-evidence", "attest-crl-observation")
                    else None
                ),
            )
            _commit_enqueue_transaction(
                conn, deadline_at, bool(result.get("created")))
        except ValueError as exc:
            conn.rollback()
            msg = str(exc)
            # Map error messages to HTTP error codes.
            code = "bad_request"
            status = 400
            if msg.startswith(ERR_IDEMPOTENCY_CONFLICT):
                status = 409
                code = ERR_IDEMPOTENCY_CONFLICT
            elif msg.startswith(ERR_OPERATION_ALREADY_RUNNING):
                # Phase 2: a same-Artifact verify-upstream is already
                # queued/running — the G5 active-operation gate fired inside
                # the creation transaction (design §7.2/§11).
                status = 409
                code = ERR_OPERATION_ALREADY_RUNNING
            elif msg.startswith(ERR_REPOSITORY_INACTIVE):
                status = 409
                code = ERR_REPOSITORY_INACTIVE
            elif msg.startswith(ERR_TARGET_NOT_FOUND):
                status = 404
                code = ERR_TARGET_NOT_FOUND
            elif msg.startswith(ERR_TARGET_NOT_ALLOWED):
                status = 403
                code = ERR_TARGET_NOT_ALLOWED
            elif msg.startswith(ERR_UPSTREAM_NOT_CONFIGURED):
                # Design §7.2/§12: an unknown upstream selector is a forbidden
                # config reference at POST time (403), never a resource 404.
                status = 403
                code = ERR_UPSTREAM_NOT_CONFIGURED
            elif msg.startswith(ERR_UPSTREAM_DECLARED_MODE_DISABLED):
                status = 403
                code = ERR_UPSTREAM_DECLARED_MODE_DISABLED
            elif msg.startswith(ERR_UPSTREAM_TARGET_NOT_ALLOWED):
                status = 403
                code = ERR_UPSTREAM_TARGET_NOT_ALLOWED
            elif msg.startswith(ERR_UPSTREAM_FIXED_REPOSITORY_MISMATCH):
                status = 400
                code = ERR_UPSTREAM_FIXED_REPOSITORY_MISMATCH
            elif msg.startswith("repository_path_"):
                # Stable shared-validator codes (design §12): the HTTP message
                # is sanitized and never echoes the raw invalid path.
                status = 400
                code = msg.split(":", 1)[0]
            elif msg.startswith("manifest_snapshot_"):
                status = 400
                code = msg.split(":", 1)[0]
            elif msg.startswith(ERR_INVALID_TARGET):
                status = 400
                code = ERR_INVALID_TARGET
            elif msg.startswith(ERR_INVALID_ARTIFACT_PROJECTION):
                status = 503
                code = ERR_INVALID_ARTIFACT_PROJECTION
            elif msg.startswith(ERR_INVALID_IDEMPOTENCY_KEY):
                status = 400
                code = ERR_INVALID_IDEMPOTENCY_KEY
            raise _HttpError(status, code, msg)
        except Exception:
            conn.rollback()
            raise

    if deadline_at is not None and _enqueue_clock() >= deadline_at:
        # The Operation is already persisted (commit boundary crossed); R11
        # P1-DEADLINE drops only the late response.  No rollback, no cancel,
        # no duplicate (idempotency key) — the Worker continues from the same
        # persisted Operation.
        self._abort_connection()
        return
    status_code = 201 if result["created"] else 200
    self._json_response(
        status_code, result["operation"], body, deadline_at=deadline_at)


# --------------- POST /api/v1/artifacts/{id}/sync-evidence --------

_SYNC_EVIDENCE_BODY_FIELDS = frozenset({"idempotencyKey"})


def _artifact_sync_evidence(self, artifact_id: str) -> None:  # type: ignore[no-untyped-def]
    """POST /api/v1/artifacts/{artifactId}/sync-evidence — enqueue discovery.

    v0.1 scope-discovery-sync: re-runs the Artifact's repository discovery by
    enqueueing ONE ``sync-repository-selection`` follow Operation.  The request
    thread only parses/validates and writes the queue — zero network, zero
    scope write.  The Repository MUST already be in ``scope_repositories`` and
    its ``adapterId``/``application`` come ONLY from that authoritative row.
    The effective idempotency key is the client key when supplied, else derived
    deterministically from the canonical follow request content (never the
    content-free selection-family auto key).
    """
    if not artifact_id or len(artifact_id) > 128:
        raise _HttpError(400, "bad_request", "invalid artifact ID")
    if "/" in artifact_id or ".." in artifact_id:
        raise _HttpError(400, "bad_request", "invalid artifact ID")

    _ops_check_admin_token(self)
    if not _ops_enabled(self.config):
        raise _HttpError(503, ERR_OPERATIONS_DISABLED,
                         "Operations are disabled in local config")
    from .operations.queue import SELECTION_OPERATION_TYPE
    if not self.config.ops_operation_type_allowed(SELECTION_OPERATION_TYPE):
        raise _HttpError(
            503, ERR_OPERATION_TYPE_DISABLED,
            f"operation type '{SELECTION_OPERATION_TYPE}' is not enabled "
            f"in config")

    payload = _read_json_body(self)
    if not isinstance(payload, dict):
        raise _HttpError(400, "bad_request", "request body must be an object")
    for key in payload:
        if key not in _SYNC_EVIDENCE_BODY_FIELDS:
            raise _HttpError(400, "bad_request",
                             "unknown field for sync-evidence")

    client_key = self.headers.get("Idempotency-Key")
    if not client_key:
        client_key = payload.get("idempotencyKey")
    if isinstance(client_key, str):
        client_key = client_key.strip() or None

    doc = getattr(self.config, "scope_document", None)
    if doc is None:
        raise _HttpError(503, ERR_OPERATION_TYPE_DISABLED,
                         "repository selection operations are not enabled")

    from .project_scope import scope_row_for_repository
    from .operations.queue import (
        SELECTION_REQUEST_SCHEMA,
        SELECTION_TARGET_KIND,
        SELECTION_TARGET_URI,
        require_collectable_selection_adapter,
    )

    try:
        with database.open_connection(self.db_path) as conn:
            row = conn.execute(
                "SELECT repository_uri FROM artifacts WHERE id = ?",
                (artifact_id,),
            ).fetchone()
            if row is None:
                raise _HttpError(404, "not_found", "artifact not found")
            try:
                repository_uri = _parse_oci_uri(row["repository_uri"])
            except ValueError:
                raise _HttpError(503, "database_unavailable",
                                 "the artifact projection is invalid")
            scope_row = scope_row_for_repository(conn, repository_uri)
            if scope_row is None:
                raise _HttpError(403, "repository_not_in_scope",
                                 "the artifact repository is not in scope")
            if scope_row["status"] == "inactive":
                raise _HttpError(409, ERR_REPOSITORY_INACTIVE,
                                 "the repository is inactive")
            adapter_id = scope_row["adapter_id"]
            application = scope_row["application"]
    except _HttpError:
        raise
    except Exception:
        raise _HttpError(503, "database_unavailable",
                         "could not resolve the artifact repository")

    try:
        require_collectable_selection_adapter(doc, adapter_id)
    except ValueError:
        raise _HttpError(503, "selection_adapter_unavailable",
                         "the repository adapter is not collect-capable")

    from urllib.parse import urlsplit as _urlsplit
    repository_path = _urlsplit(repository_uri).path.lstrip("/")
    selection_request = {
        "schema": SELECTION_REQUEST_SCHEMA,
        "adapterId": adapter_id,
        "targets": [{
            "repository": repository_path,
            "tags": [],
            "digests": [],
            "application": application,
            "followRepositoryTags": True,
        }],
    }
    if client_key is None:
        content_hash = hashlib.sha256(
            json.dumps(selection_request, sort_keys=True).encode("utf-8")
        ).hexdigest()
        effective_key = hashlib.sha256(
            f"sync-evidence|{content_hash}".encode("utf-8")
        ).hexdigest()
    else:
        effective_key = client_key

    with database.open_connection(self.db_path) as conn:
        conn.execute("BEGIN IMMEDIATE")
        try:
            result = create_operation(
                conn,
                operation_type=SELECTION_OPERATION_TYPE,
                target={"kind": SELECTION_TARGET_KIND,
                        "uri": SELECTION_TARGET_URI},
                requested_by="api",
                idempotency_key=effective_key,
                ops_config={},
                selection_request=selection_request,
                selection_document=doc,
            )
            conn.commit()
        except ValueError as exc:
            conn.rollback()
            msg = str(exc)
            code = "bad_request"
            status = 400
            if msg.startswith(ERR_IDEMPOTENCY_CONFLICT):
                status = 409
                code = ERR_IDEMPOTENCY_CONFLICT
            elif msg.startswith(ERR_REPOSITORY_INACTIVE):
                status = 409
                code = ERR_REPOSITORY_INACTIVE
            elif msg.startswith(ERR_INVALID_TARGET):
                status = 400
                code = ERR_INVALID_TARGET
            elif msg.startswith(ERR_INVALID_IDEMPOTENCY_KEY):
                status = 400
                code = ERR_INVALID_IDEMPOTENCY_KEY
            raise _HttpError(status, code, msg)
        except Exception:
            conn.rollback()
            raise

    status_code = 201 if result["created"] else 200
    self._json_response(status_code, result["operation"], True)


# --------------- POST /api/v1/operations/{id}/cancel -------------

def _cancel_operation(self, operation_id: str, body: bool) -> None:  # type: ignore[no-untyped-def]
    _ops_check_admin_token(self)
    if not _ops_enabled(self.config):
        raise _HttpError(503, ERR_OPERATIONS_DISABLED,
                        "Operations are disabled in local config")
    if not operation_id or len(operation_id) > 128:
        raise _HttpError(400, "bad_request", "invalid operation ID")

    with database.open_connection(self.db_path) as conn:
        result = cancel_operation(conn, operation_id)

    if result["success"]:
        self._json_response(200, {"status": "cancelled"}, body)
    else:
        status = 409
        if result["code"] == ERR_OPERATION_NOT_FOUND:
            status = 404
        raise _HttpError(status, result["code"], result["message"])

# --------------- GET /api/v1/operations ---------------------------

# ---------------- Artifact Evidence Batch Completion --------------------
#
# The batch APIs reuse the unique planner (crl.artifact_evidence_batch_planner)
# and the Worker-side coordinator (crl.artifact_evidence_batch_coordinator).
# The HTTP request thread only ever: computes a zero-write preview, creates a
# batch request + parent Operation, reads batch state, or sets a cancel
# request.  It never runs tools / Signer / Verifier / network.

def _ops_check_batches_enabled(config) -> None:
    """Check the Artifact Evidence Batch feature gate (503 when disabled)."""
    if not getattr(config, "ops_artifact_evidence_batches_allowed",
                   lambda: False)():
        raise _HttpError(
            503, "artifact_evidence_batches_disabled",
            "artifact evidence batches are disabled in local config")


def _read_json_body(handler) -> Any:
    """Read and parse a strict JSON POST body with bounded size."""
    content_type = handler.headers.get("Content-Type", "")
    if "application/json" not in content_type:
        raise _HttpError(415, ERR_UNSUPPORTED_MEDIA_TYPE,
                        "Content-Type must be application/json")
    cl_str = handler.headers.get("Content-Length", "0")
    try:
        cl = int(cl_str)
    except (ValueError, TypeError):
        raise _HttpError(400, "bad_request", "Content-Length must be an integer")
    if cl <= 0:
        raise _HttpError(400, "bad_request", "request body is required")
    try:
        raw = handler.rfile.read(cl)
    except Exception:
        raise _HttpError(400, "bad_request", "could not read request body")
    return _try_parse_json(raw)


def _artifact_evidence_batches_preview(self, body: bool) -> None:  # type: ignore[no-untyped-def]
    """POST /api/v1/artifact-evidence-batches/preview — zero-write preview.

    Computes the plan through the unique planner (zero writes, zero network,
    zero tool/Signer/Verifier calls) and returns it with the canonical
    ``planDigest``.  Requires the Admin Token (design §7.1) and the batch
    feature flag.
    """
    _ops_check_admin_token(self)
    # R4-F1: assert the full read-only contract before the first facade read
    # (the feature gate) so an incomplete facade fails closed with the stable
    # attribution instead of a generic 500 or a silently successful plan.
    try:
        require_config_facade(self.config, READ_ONLY_BATCH_CONFIG_ATTRS)
        _ops_check_batches_enabled(self.config)
    except ConfigFacadeIncomplete:
        raise _HttpError(500, "config_facade_incomplete",
                         "the server config facade is incomplete")

    payload = _read_json_body(self)
    if not isinstance(payload, dict):
        raise _HttpError(400, "bad_request", "request body must be an object")
    for key in payload:
        if key not in ("mode", "artifactIds"):
            raise _HttpError(400, "bad_request",
                             "unknown field for batch preview")
    mode = payload.get("mode")
    artifact_ids = payload.get("artifactIds")

    from .artifact_evidence_batch_planner import (
        InvalidBatchRequestError,
        PlannerError,
        compute_batch_plan,
    )
    try:
        with database.open_connection(self.db_path) as conn:
            plan = compute_batch_plan(
                conn, self.config, self.objects_dir, mode, artifact_ids,
            )
    except InvalidBatchRequestError as exc:
        raise _HttpError(400, exc.code or "bad_request", exc.message)
    except PlannerError:
        raise _HttpError(503, "database_unavailable",
                         "could not compute the batch plan")
    except ConfigFacadeIncomplete:
        raise _HttpError(500, "config_facade_incomplete",
                         "the server config facade is incomplete")
    except Exception:
        raise _HttpError(503, "database_unavailable",
                         "could not compute the batch plan")

    self._json_response(200, plan, body)


def _artifact_evidence_batches_create(self, body: bool) -> None:  # type: ignore[no-untyped-def]
    """POST /api/v1/artifact-evidence-batches — create a batch request.

    Recomputes the plan on the same ``BEGIN IMMEDIATE`` write connection and
    requires the client ``planDigest`` to match (409 ``batch_plan_changed``
    with zero writes otherwise).  Atomically creates the batch row + parent
    Operation.  Idempotent replay of the same key + canonical request returns
    the existing batch (200); same key + different request is a 409.
    """
    _ops_check_admin_token(self)
    # R4-F1: assert the full read-only contract before the first facade read
    # (the feature gate) so an incomplete facade fails closed with the stable
    # attribution instead of a generic 500.
    try:
        require_config_facade(self.config, READ_ONLY_BATCH_CONFIG_ATTRS)
        _ops_check_batches_enabled(self.config)
    except ConfigFacadeIncomplete:
        raise _HttpError(500, "config_facade_incomplete",
                         "the server config facade is incomplete")

    payload = _read_json_body(self)
    if not isinstance(payload, dict):
        raise _HttpError(400, "bad_request", "request body must be an object")
    for key in payload:
        if key not in ("mode", "artifactIds", "planDigest", "idempotencyKey"):
            raise _HttpError(400, "bad_request",
                             "unknown field for batch create")
    mode = payload.get("mode")
    artifact_ids = payload.get("artifactIds")
    plan_digest = payload.get("planDigest")

    idempotency_key = self.headers.get("Idempotency-Key")
    if not idempotency_key:
        idempotency_key = payload.get("idempotencyKey")
    if isinstance(idempotency_key, str):
        idempotency_key = idempotency_key.strip()

    from .artifact_evidence_batch_coordinator import (
        BatchRequestConflict,
        create_batch_and_parent,
    )
    from .artifact_evidence_batch_planner import InvalidBatchRequestError

    try:
        with database.open_connection(self.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                result = create_batch_and_parent(
                    conn,
                    config=self.config,
                    objects_dir=self.objects_dir,
                    mode=mode,
                    artifact_ids=artifact_ids,
                    plan_digest=plan_digest,
                    idempotency_key=idempotency_key or "",
                    requested_by="api",
                )
                conn.commit()
            except Exception:
                conn.rollback()
                raise
    except BatchRequestConflict as exc:
        status = 409
        if exc.code in ("invalid_idempotency_key",):
            status = 400
        raise _HttpError(status, exc.code or "bad_request", exc.message)
    except InvalidBatchRequestError as exc:
        raise _HttpError(400, exc.code or "bad_request", exc.message)
    except ConfigFacadeIncomplete:
        raise _HttpError(500, "config_facade_incomplete",
                         "the server config facade is incomplete")
    except Exception:
        raise _HttpError(503, "database_unavailable",
                         "could not create the batch")

    status_code = 202 if result["created"] else 200
    self._json_response(status_code, result, body)


def _artifact_evidence_batch_cancel(self, batch_id: str, body: bool) -> None:  # type: ignore[no-untyped-def]
    """POST /api/v1/artifact-evidence-batches/{batchId}/cancel.

    Sets an audited cancel request: stops new children, safely cancels queued
    children, never force-kills running ones, and preserves already-succeeded
    Evidence.  Idempotent; a terminal batch returns 409.
    """
    _ops_check_admin_token(self)
    _validate_aeb_id(batch_id)

    from .artifact_evidence_batch_coordinator import (
        BatchRequestConflict,
        request_batch_cancel,
    )
    try:
        result = request_batch_cancel(self.db_path, batch_id)
    except BatchRequestConflict as exc:
        status = 409 if exc.code in (
            "batch_not_cancellable",) else (
            404 if exc.code == "batch_not_found" else 409)
        raise _HttpError(status, exc.code or "bad_request", exc.message)
    except Exception:
        raise _HttpError(503, "database_unavailable",
                         "could not cancel the batch")
    self._json_response(200, result, body)
