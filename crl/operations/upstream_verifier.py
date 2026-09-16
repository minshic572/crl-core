"""
Trusted-upstream Origin verification (Phase B + External-Origin Phase 3).

Phase B (docs/design/third-party-image-evidence.md §8) and the registry-level
increment (docs/design/verify-upstream-registry-repository-input.md,
docs/design/trusted-vendor-offline-signature-verification.md §15 阶段 3): the
Worker's ``verify-upstream`` operation proves that a managed Harbor artifact
digest is present at a configured upstream by fetching the upstream manifest
by that exact digest and recomputing SHA-256 over the *raw manifest bytes*.
Because OCI digests are content-addressed, a successful
``GET /v2/<repo>/manifests/<sha256:hex>`` whose body hashes to the requested
digest is equivalent to *upstream digest == Harbor digest* (digest-presence
semantics — no mirror copy event is observed and no mirror provenance is
fabricated).

Non-negotiables enforced here:

- The upstream identity is a server-fixed config id and the repository path is
  the canonical path stored at creation.  The Worker never accepts an arbitrary
  URL, header, repository, credential or digest from the client.
- ``verified``, ``rejected`` and ``execution_error`` are distinct states with
  stable codes.  ``rejected`` means the upstream was reached and definitively
  does NOT contain the artifact digest (HTTP 404 or a body whose SHA-256
  differs).  ``execution_error`` covers network / protocol / auth / size
  failures where no trust decision was made.  A 401/403 can never be claimed as
  "not present", so it is always an execution error.
- Authorization never crosses origins: the upstream fetch carries no
  Authorization header unless the configured token realm is explicitly allowed,
  and redirects are refused by the transport.
- ``platform-built`` origins are protected: a verified build/source signal is
  never downgraded or overwritten by an upstream classification.
- The append-only ``upstream_origin_declarations`` row and the current
  ``artifact_origins`` projection are written inside the caller's terminal
  transaction — never a partial write.
"""

from __future__ import annotations

import hashlib
import re as _re
from typing import Any

from ..oci_transport import (
    OciTransportError,
    _VALID_MANIFEST_MEDIA_TYPES,
    normalize_media_type,
)
from ..shared import json_str, stable_id, utcnow

# ---------------------------------------------------------------------------
# Stable outcome statuses and codes
# ---------------------------------------------------------------------------

VERIFIED = "verified"
REJECTED = "rejected"
EXECUTION_ERROR = "execution_error"

# origin_verification_status values written to artifact_origins.
ORIGIN_STATUS_VERIFIED = "verified"
ORIGIN_STATUS_REJECTED = "rejected"
ORIGIN_STATUS_EXECUTION_ERROR = "execution_error"

# origin_verification_reason / operation error codes (design §8.3/§12).
REASON_UPSTREAM_DIGEST_NOT_FOUND = "digest_not_found"
REASON_UPSTREAM_DIGEST_MISMATCH = "digest_mismatch"
ERROR_UPSTREAM_DIGEST_NOT_FOUND = "upstream_digest_not_found"
ERROR_UPSTREAM_DIGEST_MISMATCH = "upstream_digest_mismatch"
ERROR_UPSTREAM_AUTH = "upstream_auth_error"
ERROR_UPSTREAM_VERIFICATION = "upstream_verification_error"

# Fixed mirror method recorded in legacy Phase B origin references.  Phase 3
# records are written with the digest-presence method below — a verification
# time is never disguised as a mirror/copy event.
MIRROR_METHOD = "registry-copy"
DIGEST_PRESENCE_METHOD = "registry-digest-presence"

# Shared Admin Token actor identity (design §9.3).  The current write API only
# has one shared token; the audit records exactly that and never fabricates a
# natural person.  The request body can never override these.
DECLARATION_REQUESTED_BY = "api"
DECLARATION_ACTOR_TYPE = "shared-admin-token"
DECLARATION_ACTOR_ID = "crl-admin-token"
DECLARATION_AUTHENTICATION_METHOD = "crl-admin-token"

# Statuses that express a definitive trust decision.
_DEFINITIVE_STATUSES = frozenset({VERIFIED, REJECTED})

# A well-formed SHA-256 hex digest (64 lowercase hex).  Held at module level so
# the origin writers can defend against malformed output.
_DIGEST_HEX_RE = _re.compile(r"^[0-9a-f]{64}$")

# Fixed, value-free safety messages per stable transport code.  The upstream
# response / challenge / URL / realm may carry attacker-controlled text; a
# message length cap is NOT sanitization, so the raw ``OciTransportError``
# message is never persisted or echoed.  Only these fixed strings reach the
# Operation / Event / audit / API.
_SAFE_TRANSPORT_MESSAGES: dict[str, str] = {
    "network_timeout": "the upstream registry request timed out",
    "network_unreachable": "the upstream registry could not be reached",
    "response_too_large": "the upstream registry response exceeded the size limit",
    "manifest_too_large": "the upstream registry response exceeded the size limit",
    "redirect_rejected": "the upstream registry returned an invalid redirect",
    "unexpected_media_type": "the upstream registry returned an invalid manifest "
                             "content type",
    "invalid_json": "the upstream registry returned an invalid manifest",
    "http_429": "the upstream registry is rate limiting the request",
    "http_5xx": "the upstream registry returned a server error",
    "challenge_parse_error": "the upstream registry returned an invalid "
                             "authentication challenge",
    "token_request_failed": "the upstream registry token request failed",
    "upstream_empty_manifest": "the upstream registry returned an empty manifest",
    "upstream_transport_error": "the upstream registry request failed",
}

# Any transport failure outside the fixed allowlist still uses a fixed,
# sanitized message — never a raw external value.
_GENERIC_SAFE_MESSAGE = "the upstream registry request failed"


def _safe_transport_message(code: str) -> str:
    return _SAFE_TRANSPORT_MESSAGES.get(
        code, _GENERIC_SAFE_MESSAGE)


# ---------------------------------------------------------------------------
# Digest verification
# ---------------------------------------------------------------------------

def _requested_digest_hex(digest_full: str) -> str:
    """Return the 64-hex part of a ``sha256:<hex>`` or bare hex digest."""
    if digest_full.startswith("sha256:"):
        return digest_full[7:]
    return digest_full


def verify_upstream_digest(
    transport: Any,
    digest_full: str,
) -> dict[str, Any]:
    """Confirm the upstream registry serves exactly *digest_full*.

    *transport* is an object exposing ``get_manifest(digest)`` that raises
    ``crl.oci_transport.OciTransportError`` on failure (the bounded
    ``OciTransport``).  Returns:

    - ``{"status": "verified", "digest_hex", "manifest_sha256", ...}`` when the
      manifest resolved AND the SHA-256 of the raw response bytes exactly
      equals the requested digest (the transport already verified it; this
      function re-verifies independently over the raw bytes);
    - ``{"status": "rejected", ...}`` when the upstream definitively lacks the
      digest: HTTP 404 (``upstream_digest_not_found``) or a body /
      ``Docker-Content-Digest`` whose digest differs
      (``upstream_digest_mismatch``);
    - ``{"status": "execution_error", ...}`` for every other failure — network,
      protocol, auth (401/403 → ``upstream_auth_error``), size, redirect —
      where no trust decision was made.
    """
    try:
        raw, _data, _ct = transport.get_manifest(digest_full)
    except OciTransportError as exc:
        code = exc.code
        if code == "http_404":
            # 404 is a definitive "does not exist at this declared path"
            # answer — the declaration is rejected, never an execution error.
            return {
                "status": REJECTED,
                "reason": REASON_UPSTREAM_DIGEST_NOT_FOUND,
                "error_code": ERROR_UPSTREAM_DIGEST_NOT_FOUND,
                "error_message": (
                    "the declared upstream repository does not contain "
                    "the artifact digest"
                ),
                "digest_hex": None,
                "manifest_sha256": None,
            }
        if code == "digest_mismatch":
            # The transport recomputed the body digest (and checked the
            # Docker-Content-Digest header) and it differs from the requested
            # digest — a definitive rejection.
            return {
                "status": REJECTED,
                "reason": REASON_UPSTREAM_DIGEST_MISMATCH,
                "error_code": ERROR_UPSTREAM_DIGEST_MISMATCH,
                "error_message": (
                    "the upstream content did not match the artifact digest"
                ),
                "digest_hex": None,
                "manifest_sha256": None,
            }
        if code in ("http_401", "http_403"):
            # Authentication/authorization failure proves nothing about the
            # digest's existence — always an execution error.
            return {
                "status": EXECUTION_ERROR,
                "reason": code,
                "error_code": ERROR_UPSTREAM_AUTH,
                "error_message": (
                    "the upstream registry refused the request (auth error)"
                ),
                "digest_hex": None,
                "manifest_sha256": None,
            }
        reason = code or "upstream_transport_error"
        return {
            "status": EXECUTION_ERROR,
            "reason": reason,
            "error_code": ERROR_UPSTREAM_VERIFICATION,
            "error_message": _safe_transport_message(reason),
            "digest_hex": None,
            "manifest_sha256": None,
        }
    except Exception:
        return {
            "status": EXECUTION_ERROR,
            "reason": "upstream_transport_error",
            "error_code": ERROR_UPSTREAM_VERIFICATION,
            "error_message": _safe_transport_message("upstream_transport_error"),
            "digest_hex": None,
            "manifest_sha256": None,
        }
    else:
        if not raw:
            return {
                "status": EXECUTION_ERROR,
                "reason": "upstream_empty_manifest",
                "error_code": ERROR_UPSTREAM_VERIFICATION,
                "error_message": _safe_transport_message(
                    "upstream_empty_manifest"),
                "digest_hex": None,
                "manifest_sha256": None,
            }
        requested_hex = _requested_digest_hex(digest_full)
        # Independent content-addressing re-check over the raw bytes.  The
        # bounded transport already verified the digest; we recompute it here
        # so the Worker layer never trusts a header alone.
        manifest_hex = hashlib.sha256(raw).hexdigest()
        if manifest_hex != requested_hex:
            return {
                "status": REJECTED,
                "reason": REASON_UPSTREAM_DIGEST_MISMATCH,
                "error_code": ERROR_UPSTREAM_DIGEST_MISMATCH,
                "error_message": (
                    "the upstream content did not match the artifact digest"
                ),
                "digest_hex": None,
                "manifest_sha256": manifest_hex,
            }
        # A digest match alone is not enough: the response must be a real
        # OCI/Docker image manifest, not an arbitrary digest-matching blob
        # served under ``text/plain`` / HTML / ``application/json`` (design
        # §8.2/§8.3).  The bounded transport already enforces this for the
        # verify-upstream call; this independent check guards any transport or
        # fake that returns an unvalidated Content-Type.
        media_base = normalize_media_type(_ct)
        if media_base not in _VALID_MANIFEST_MEDIA_TYPES:
            return {
                "status": EXECUTION_ERROR,
                "reason": "unexpected_media_type",
                "error_code": ERROR_UPSTREAM_VERIFICATION,
                "error_message": _safe_transport_message(
                    "unexpected_media_type"),
                "digest_hex": None,
                "manifest_sha256": manifest_hex,
            }
        return {
            "status": VERIFIED,
            "reason": None,
            "error_code": None,
            "error_message": None,
            "digest_hex": requested_hex,
            "manifest_sha256": manifest_hex,
        }


# ---------------------------------------------------------------------------
# Origin references
# ---------------------------------------------------------------------------

def build_upstream_origin_reference(
    entry: dict[str, Any],
    digest_hex: str,
    now: str | None = None,
) -> dict[str, Any]:
    """Build the legacy Phase B ``upstream-mirrored`` origin reference.

    Kept for historical rows and for callers that reproduce the Phase B
    projection.  Phase 3 writes use
    :func:`build_digest_presence_origin_reference` — a verification time is
    never recorded as a mirror/copy event.
    """
    if now is None:
        now = utcnow()
    if not _DIGEST_HEX_RE.fullmatch(digest_hex):
        raise ValueError("build_upstream_origin_reference requires a valid "
                         "64-hex SHA-256 digest")
    return {
        "source_registry": entry["registry"],
        "source_repository": entry["repository"],
        "source_digest": f"sha256:{digest_hex}",
        "mirrored_at": now,
        "mirror_method": MIRROR_METHOD,
        "trusted_source_policy": entry["id"],
    }


def build_digest_presence_origin_reference(
    *,
    source_registry: str,
    source_repository: str,
    source_digest_hex: str,
    trusted_source_policy: str,
    upstream_config_sha256: str,
    source_declaration: dict[str, Any],
    origin_verified_at: str | None,
) -> dict[str, Any]:
    """Build the Phase 3 digest-presence ``origin_reference_json`` (design §9.4).

    Records the final declared registry/repository, the immutable artifact
    digest, the trusted-source policy id, the current non-secret upstream
    config fingerprint, and the append-only declaration/actor audit identity.
    ``origin_verification_method`` is ``registry-digest-presence`` — this
    operation observed a digest-presence check, never a mirror copy, so no
    ``mirrored_at`` / ``mirror_method`` is fabricated.

    ``origin_verified_at`` is only set for a verified outcome; rejected /
    execution_error references carry no fake verification time.
    """
    if not _DIGEST_HEX_RE.fullmatch(source_digest_hex):
        raise ValueError("build_digest_presence_origin_reference requires a "
                         "valid 64-hex SHA-256 digest")
    if not _DIGEST_HEX_RE.fullmatch(upstream_config_sha256):
        raise ValueError("build_digest_presence_origin_reference requires a "
                         "valid 64-hex upstream config fingerprint")
    ref: dict[str, Any] = {
        "source_registry": source_registry,
        "source_repository": source_repository,
        "source_digest": f"sha256:{source_digest_hex}",
        "origin_verification_method": DIGEST_PRESENCE_METHOD,
        "trusted_source_policy": trusted_source_policy,
        "source_declaration": source_declaration,
        "upstream_config_sha256": upstream_config_sha256,
    }
    if origin_verified_at is not None:
        ref["origin_verified_at"] = origin_verified_at
    return ref


# ---------------------------------------------------------------------------
# Origin + append-only declaration writer (runs inside the terminal
# transaction)
# ---------------------------------------------------------------------------

# A well-formed full sha256 digest reference.
_DIGEST_FULL_RE = _re.compile(r"^sha256:[0-9a-f]{64}$")

# Valid server-derived declaration methods (design §9.2).
_VALID_DECLARATION_METHODS = frozenset({
    "user-entered", "user-accepted-inference", "config-fixed",
})
_VALID_INFERENCE_METHODS = frozenset({"strip-harbor-project"})


def _validate_upstream_snapshot(snapshot: Any) -> dict[str, Any]:
    """Fail-closed validation of the authoritative execution snapshot.

    The snapshot is the terminal-re-validated identity/config record that was
    byte-for-byte compared against the execution snapshot used for the actual
    network call.  Any malformed or incomplete field raises ``ValueError`` so
    the terminal transaction rolls back — the writer never trusts a stale
    handler dict.
    """
    if not isinstance(snapshot, dict):
        raise ValueError("record_upstream_origin requires an execution snapshot")
    for key in ("operation_id", "artifact_id", "target_digest", "upstream_id",
                "registry", "repository", "upstream_config_sha256",
                "declaration_method"):
        if not isinstance(snapshot.get(key), str) or not snapshot[key]:
            raise ValueError(
                f"record_upstream_origin requires snapshot.{key}")
    if not _DIGEST_FULL_RE.fullmatch(snapshot["target_digest"]):
        raise ValueError("record_upstream_origin requires a full sha256 target "
                         "digest in the snapshot")
    if not _DIGEST_HEX_RE.fullmatch(snapshot["upstream_config_sha256"]):
        raise ValueError("record_upstream_origin requires a valid 64-hex "
                         "upstream config fingerprint in the snapshot")
    if snapshot["declaration_method"] not in _VALID_DECLARATION_METHODS:
        raise ValueError("record_upstream_origin requires a valid declaration "
                         "method in the snapshot")
    inference_method = snapshot.get("inference_method")
    if inference_method is not None and (
            not isinstance(inference_method, str)
            or inference_method not in _VALID_INFERENCE_METHODS):
        raise ValueError("record_upstream_origin requires a valid inference "
                         "method in the snapshot")
    if len(snapshot["upstream_id"]) > 64:
        raise ValueError("record_upstream_origin upstream_id too long")
    if len(snapshot["repository"]) > 512:
        raise ValueError("record_upstream_origin repository too long")
    return snapshot


def record_upstream_origin(
    conn: Any,
    *,
    operation_id: str,
    snapshot: dict[str, Any],
    outcome: dict[str, Any],
    dq_entries: list[dict[str, object]],
    target_key: str = "",
    now: str | None = None,
) -> dict[str, object]:
    """Write the append-only declaration + the upstream-mirrored origin.

    Runs inside the caller's ``BEGIN IMMEDIATE`` terminal transaction.  The
    declaration row is inserted first (its stable id becomes the origin
    reference's ``declaration_audit_id``), then the cross-class protected
    origin projection is updated:

    - verified / rejected are definitive and are always recorded (rejected
      records the digest-not-found / mismatch fact per design §8.3);
    - execution_error never downgrades a prior definitive outcome;
    - platform-built (and other non-upstream classes) are never overwritten.

    *snapshot* is the authoritative execution snapshot re-validated by the
    Worker's terminal recheck and proven byte-for-byte identical to the
    snapshot used for the actual network call — the writer never consumes an
    un-compared handler dict.  ``snapshot["target_digest"]`` is the immutable
    Harbor digest this operation set out to verify; it is recorded for *every*
    outcome — including rejected and execution_error, where
    ``outcome["digest_hex"]`` is None — so the origin reference's
    ``source_digest`` is always a complete ``sha256:<64hex>`` and never a
    malformed ``sha256:``.

    Returns ``{"written", "origin_status", "reason", "origin_class",
    "source_digest", "declaration_id", "manifest_sha256"}``.  Raises on any DB
    or validation error so the whole terminal transaction rolls back.
    """
    from ..imports import _upsert_upstream_mirrored_origin

    if now is None:
        now = utcnow()

    snapshot = _validate_upstream_snapshot(snapshot)
    if snapshot["operation_id"] != operation_id:
        raise ValueError("record_upstream_origin snapshot operation_id mismatch")
    artifact_id = snapshot["artifact_id"]
    declaration_method = snapshot["declaration_method"]
    inference_method = snapshot.get("inference_method")
    config_sha256 = snapshot["upstream_config_sha256"]

    status = outcome["status"]
    if status == VERIFIED:
        origin_status = ORIGIN_STATUS_VERIFIED
    elif status == REJECTED:
        origin_status = ORIGIN_STATUS_REJECTED
    else:
        origin_status = ORIGIN_STATUS_EXECUTION_ERROR

    reason = outcome.get("reason")
    source_hex = outcome.get("digest_hex") or snapshot["target_digest"][7:]
    if not _DIGEST_HEX_RE.fullmatch(source_hex):
        raise ValueError("record_upstream_origin requires a valid 64-hex "
                         "SHA-256 source digest")
    manifest_sha256 = outcome.get("manifest_sha256") or None
    if manifest_sha256 is not None and not _DIGEST_HEX_RE.fullmatch(
            manifest_sha256):
        raise ValueError("record_upstream_origin requires a valid 64-hex "
                         "manifest digest")

    # ---- 1. append-only declaration (design §9.1/§9.2/§9.3) --------------
    decl_id = stable_id("uod", f"{operation_id}")
    verified_at = now if status == VERIFIED else None
    conn.execute(
        """INSERT INTO upstream_origin_declarations
           (id, operation_id, artifact_id, upstream_id, upstream_config_sha256,
            source_registry, source_repository, source_digest,
            declaration_method, inference_method, requested_by, actor_type,
            actor_id, authentication_method, verification_status,
            verification_reason, manifest_sha256, declared_at, verified_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            decl_id, operation_id, artifact_id, snapshot["upstream_id"],
            config_sha256, snapshot["registry"], snapshot["repository"],
            f"sha256:{source_hex}", declaration_method, inference_method,
            DECLARATION_REQUESTED_BY, DECLARATION_ACTOR_TYPE,
            DECLARATION_ACTOR_ID, DECLARATION_AUTHENTICATION_METHOD,
            origin_status, reason, manifest_sha256, now, verified_at,
        ),
    )

    # ---- 2. current origin projection (design §8.3/§9.4) -----------------
    source_declaration = {
        "method": declaration_method,
        "actor_type": DECLARATION_ACTOR_TYPE,
        "actor_id": DECLARATION_ACTOR_ID,
        "authentication_method": DECLARATION_AUTHENTICATION_METHOD,
        "operation_id": operation_id,
        "declaration_audit_id": decl_id,
    }
    ref = build_digest_presence_origin_reference(
        source_registry=snapshot["registry"],
        source_repository=snapshot["repository"],
        source_digest_hex=source_hex,
        trusted_source_policy=snapshot["upstream_id"],
        upstream_config_sha256=config_sha256,
        source_declaration=source_declaration,
        origin_verified_at=verified_at,
    )
    wrote = _upsert_upstream_mirrored_origin(
        conn,
        artifact_id,
        json_str(ref),
        origin_status,
        reason,
        operation_id,
        dq_entries,
        target_key,
        conflict_summary=f"upstream verification status={origin_status}",
    )

    # ---- 3. External-Origin Phase 6: maintain the upstream path and recompute
    # the single current origin projection from the active verified paths
    # (design §8.4/§8.5).  The new append-only declaration is mirrored into
    # ``artifact_origin_paths`` and the deterministic priority
    # (platform-built verified > vendor-signed verified > upstream-mirrored
    # verified > definitive rejected > unknown-local) is applied, so a later
    # upstream verdict can both promote and (for regular classes) demote the
    # current projection without ever losing the historical paths.  The
    # writer's own ``now`` is passed through so the origin switch uses the SAME
    # terminal-event time as the declaration (R3 P1-2B) — never a fresh wall
    # clock read inside recompute.
    from ..origin_paths import recompute_current_origin
    recompute_current_origin(
        conn, artifact_id,
        data_quality_issues=dq_entries,
        target_key=target_key,
        now=now,
    )

    return {
        "written": wrote,
        "origin_status": origin_status,
        "reason": reason,
        "origin_class": "upstream-mirrored",
        "trusted_source_policy": snapshot["upstream_id"],
        "source_digest": f"sha256:{source_hex}",
        "declaration_id": decl_id,
        "manifest_sha256": manifest_sha256,
    }


def origin_status_for_outcome(outcome: dict[str, Any]) -> str:
    """Return the artifact_origins verification status for an outcome."""
    if outcome["status"] == VERIFIED:
        return ORIGIN_STATUS_VERIFIED
    if outcome["status"] == REJECTED:
        return ORIGIN_STATUS_REJECTED
    return ORIGIN_STATUS_EXECUTION_ERROR
