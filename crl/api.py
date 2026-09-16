"""
HTTP API server — Slice 6 / Phase A (Artifact Origin Projection).

Implements::

    GET  /api/v1/healthz
    GET  /api/v1/summary
    GET  /api/v1/applications
    GET  /api/v1/revisions
    GET  /api/v1/builds
    GET  /api/v1/artifacts                  — includes origin (Phase A)
    GET  /api/v1/sync-status
    GET  /api/v1/data-quality-issues
    GET  /api/v1/evidence
    GET  /api/v1/evidence/{id}
    GET  /api/v1/provenance                — SLSA Provenance by repositoryUri+digest
    GET  /api/v1/provenance/{id}           — single structured Provenance detail
    GET  /api/v1/provenance/{id}/statement — raw in-toto Statement bytes
    GET  /api/v1/artifacts/{artifactId}/provenance — Provenance by Artifact ID
    GET  /api/v1/trust/artifacts            — includes origin (Phase A)
    GET  /api/v1/source-artifact-links      — Link-B Commit ↔ Digest query
    GET  /api/v1/operations
    GET  /api/v1/operations/{id}
    GET  /api/v1/operations/{id}/events
    GET  /api/v1/worker-status
    POST /api/v1/operations
    POST /api/v1/operations/{id}/cancel
    GET  /api/v1/artifacts/{artifactId}/vulnerabilities  — includes origin (Phase A)
    GET  /api/v1/artifacts/{artifactId}/sbom/components  — includes origin (Phase A)
    GET  /            — static UI

All other methods return 405 JSON.
All other paths return 404 JSON.

Security:
- Content-Length is validated before reading any body.
- Non-numeric or negative Content-Length -> 400.
- Content-Length > max_body_bytes -> 413.
- Unsupported methods (POST/PUT/PATCH/DELETE) -> 405 with Allow header.
- All responses carry consistent security headers.
- No Traceback, absolute paths, or secrets in error responses.
- HTML output is escaped.
- External links validated against configured origins.
- POST /api/v1/operations only creates a database record; no external actions.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import threading
import time
import traceback
import uuid
from http.server import HTTPServer, BaseHTTPRequestHandler
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs
from urllib.parse import unquote
from urllib.parse import urlsplit

from .config import Config, ConfigError, load_config
from .config_v2 import ConfigV2Error, ValidatedConfigDocument, load_config_auto
from . import database
from .database import connect, migrate  # used in main()
from .models import Summary
from .validation import validate_commit_sha
from .validation import validate_sha256_digest_hex
from .object_store import ObjectStore
from . import policy as policy_mod
from .policy import policy_bundle_digest
from .policy_validation import (
    PolicyValidationError,
    validate_and_normalize_bundle,
)
from .shared import utcnow as _utcnow
from .shared import parse_canonical_oci_repository_uri as _parse_oci_uri
from .operations.queue import (
    create_operation, cancel_operation,
    ERR_ADMIN_TOKEN_INVALID, ERR_ADMIN_TOKEN_REQUIRED,
    ERR_OPERATIONS_DISABLED, ERR_OPERATION_TYPE_DISABLED,
    ERR_INVALID_IDEMPOTENCY_KEY, ERR_INVALID_TARGET,
    ERR_TARGET_NOT_ALLOWED, ERR_TARGET_NOT_FOUND,
    ERR_IDEMPOTENCY_CONFLICT, ERR_OPERATION_ALREADY_RUNNING,
    ERR_OPERATION_ALREADY_FINISHED, ERR_OPERATION_NOT_FOUND,
    ERR_SIGNING_DISABLED, ERR_SIGNER_NOT_CONFIGURED,
    ERR_UPSTREAM_NOT_CONFIGURED, ERR_UPSTREAM_TARGET_NOT_ALLOWED,
    ERR_UPSTREAM_DECLARED_MODE_DISABLED,
    ERR_UPSTREAM_FIXED_REPOSITORY_MISMATCH,
    ERR_REQUEST_TOO_LARGE, ERR_UNSUPPORTED_MEDIA_TYPE,
    ERR_HARBOR_PROJECT_NOT_FOUND, ERR_HARBOR_PROJECT_NOT_VISIBLE,
    ERR_HARBOR_REPOSITORY_NOT_FOUND,
    ERR_APPLICATION_NOT_FOUND, ERR_MANAGED_PROJECT_SCOPE_REVOKED,
    ERR_MANAGED_PROJECT_APPLICATION_CONFLICT, ERR_PROJECT_PREFIX_MISMATCH,
    ERR_HARBOR_INVENTORY_DISABLED,
    SELECTION_OPERATION_TYPES,
)
from .artifact_runtime import ERR_INVALID_ARTIFACT_PROJECTION
from .provenance import (
    ArtifactContext,
    Invalid as ProvenanceInvalid,
    SLSA_PREDICATE,
    Unavailable as ProvenanceUnavailable,
    Valid as ProvenanceValid,
    select_valid_provenance_candidates,
    summarize_provenance,
    validate_provenance_evidence_row,
)
# No DSR / Phase G management imports: those layers are retired in crl-core.
SCOPE_OPERATION_TYPES: frozenset[str] = frozenset()
ERR_POLICY_CONFIGURATION_INVALID = "policy_configuration_invalid"
ERR_POLICY_PROFILE_UNCONFIGURED = "policy_profile_unconfigured"
ERR_POLICY_OVERRIDE_NOT_FOUND = "policy_override_not_found"


# ---------------------------------------------------------------------------
# Static file serving
# ---------------------------------------------------------------------------

_STATIC_DIR = Path(__file__).resolve().parent / "static"
_STATIC_FILES: dict[str, tuple[str, bytes]] = {}


def _load_static_files() -> None:
    """Preload static assets at startup so we don't hit disk on every request."""
    for name in ("index.html", "styles.css", "app.js"):
        path = _STATIC_DIR / name
        if path.is_file():
            _STATIC_FILES[name] = (_mime_for(name), path.read_bytes())


def _mime_for(name: str) -> str:
    if name.endswith(".html"):
        return "text/html; charset=utf-8"
    if name.endswith(".css"):
        return "text/css; charset=utf-8"
    if name.endswith(".js"):
        return "application/javascript; charset=utf-8"
    return "application/octet-stream"


# ---------------------------------------------------------------------------
# JSON helpers
# ---------------------------------------------------------------------------

def _json_bytes(obj: Any) -> bytes:
    # allow_nan=False fails closed on any non-finite float that should never
    # appear (RFC 8259 §6 forbids NaN/Infinity in JSON output).
    return json.dumps(obj, ensure_ascii=False, indent=2,
                      allow_nan=False).encode("utf-8")


def _error_body(code: str, message: str) -> bytes:
    return _json_bytes({
        "error": {
            "code": code,
            "message": message,
            "requestId": uuid.uuid4().hex[:12],
        }
    })


def _trusted_vendors_list(config: Any) -> list[dict[str, Any]]:
    """Return the normalized trusted-vendors config (or [] for fake configs).

    Test doubles / minimal configs may omit ``trusted_vendors``; treat that as
    an empty list (feature off) so read-only API/UI code stays robust.
    """
    return getattr(config, "trusted_vendors", None) or []


def _trusted_vendor_display_names(config: Any) -> dict[str, str]:
    """Map vendor ID → display name for the UI (never returns PEM)."""
    names: dict[str, str] = {}
    for _v in _trusted_vendors_list(config):
        if isinstance(_v, dict):
            _vid = _v.get("id")
            if isinstance(_vid, str):
                names[_vid] = str(_v.get("display_name", ""))
    return names


# ---------------------------------------------------------------------------
# Allowed HTTP methods per route
# ---------------------------------------------------------------------------

_ALLOWED_METHODS: dict[str, frozenset[str]] = {
    "/api/v1/healthz": frozenset({"GET", "HEAD"}),
    "/api/v1/summary": frozenset({"GET", "HEAD"}),
    "/api/v1/applications": frozenset({"GET", "HEAD"}),
    "/api/v1/revisions": frozenset({"GET", "HEAD"}),
    "/api/v1/builds": frozenset({"GET", "HEAD"}),
    "/api/v1/artifacts": frozenset({"GET", "HEAD"}),
    "/api/v1/sync-status": frozenset({"GET", "HEAD"}),
    "/api/v1/data-quality-issues": frozenset({"GET", "HEAD"}),
    "/api/v1/evidence": frozenset({"GET", "HEAD"}),
    "/api/v1/provenance": frozenset({"GET", "HEAD"}),
    "/api/v1/trust/artifacts": frozenset({"GET", "HEAD"}),
    "/api/v1/source-artifact-links": frozenset({"GET", "HEAD"}),
    "/api/v1/operations": frozenset({"GET", "POST", "HEAD"}),
    "/api/v1/worker-status": frozenset({"GET", "HEAD"}),
    "/api/v1/policy/bundle": frozenset({"GET", "HEAD"}),
    "/api/v1/policy/decisions": frozenset({"GET", "HEAD"}),
    "/api/v1/harbor/projects": frozenset({"GET", "HEAD"}),
    # v0.1 Slice 2 — read-only Repository Scope projections.
    "/api/v1/scope/repositories": frozenset({"GET", "HEAD"}),
    "/api/v1/scope/observed-repositories": frozenset({"GET", "HEAD"}),
    # Artifact Evidence Batch Completion.
    "/api/v1/artifact-evidence-batches": frozenset({"GET", "POST", "HEAD"}),
    "/api/v1/artifact-evidence-batches/preview": frozenset({"POST"}),
    # External-Origin Phase 6 — read-only configured trusted vendors.
    "/api/v1/trusted-vendors": frozenset({"GET", "HEAD"}),
    "/": frozenset({"GET", "HEAD"}),
    "/styles.css": frozenset({"GET", "HEAD"}),
    "/app.js": frozenset({"GET", "HEAD"}),
}

# Prefix-based route patterns that bypass the exact-path lookup.
# These are checked before the _FALLBACK_ALLOWED whitelist and allow
# POST on sub-routes of /api/v1/operations/ (e.g. /api/v1/operations/{id}/cancel).
_EVIDENCE_SUB_ROUTES_PREFIX = "/api/v1/evidence/"
_EVIDENCE_SUB_ROUTES_PREFIX_LEN = len(_EVIDENCE_SUB_ROUTES_PREFIX)
_OPERATIONS_SUB_ROUTES_PREFIX = "/api/v1/operations/"
_OPERATIONS_SUB_ROUTES_PREFIX_LEN = len(_OPERATIONS_SUB_ROUTES_PREFIX)
_ARTIFACTS_SUB_ROUTES_PREFIX = "/api/v1/artifacts/"
_ARTIFACTS_SUB_ROUTES_PREFIX_LEN = len(_ARTIFACTS_SUB_ROUTES_PREFIX)
_OPERATION_CANCEL_SUFFIX = "/cancel"
_OPERATION_EVENTS_SUFFIX = "/events"
_VULNERABILITIES_SUFFIX = "/vulnerabilities"
_SBOM_COMPONENTS_SUFFIX = "/sbom/components"
# Phase G5 — read-only Artifact Operation eligibility snapshot.
_OPERATION_ELIGIBILITY_SUFFIX = "/operation-eligibility"
# External-Origin Phase 3 — read-only append-only upstream declaration history.
_UPSTREAM_ORIGIN_DECLARATIONS_SUFFIX = "/upstream-origin-declarations"
# External-Origin Phase 6 — read-only Origin path history.
_ORIGIN_PATHS_SUFFIX = "/origin-paths"

# SLSA Provenance read-only API (docs/SLSA-PROVENANCE-READ-API-DESIGN.md).
_PROVENANCE_PREFIX = "/api/v1/provenance/"
_PROVENANCE_PREFIX_LEN = len(_PROVENANCE_PREFIX)
_PROVENANCE_STATEMENT_SUFFIX = "/statement"
# Artifact sub-route: /api/v1/artifacts/{artifactId}/provenance
_ARTIFACT_PROVENANCE_SUFFIX = "/provenance"
# SLSA Provenance collection pagination defaults/bounds.
_PROVENANCE_DEFAULT_LIMIT = 20
_PROVENANCE_MAX_LIMIT = 50
_PROVENANCE_MAX_OFFSET = 10_000
_PROVENANCE_STATUS_VALUES = frozenset({
    "discovered_unverified", "verified", "rejected", "execution_error",
})
# Maximum repositoryUri query parameter length (design §4.3: 1—2048).
_PROVENANCE_REPO_URI_MAX = 2048

# Phase G1 Harbor inventory read-only routes.
_HARBOR_PROJECTS_PREFIX = "/api/v1/harbor/projects/"
_HARBOR_PROJECTS_PREFIX_LEN = len(_HARBOR_PROJECTS_PREFIX)
_HARBOR_REPOSITORIES_PREFIX = "/api/v1/harbor/repositories/"
_HARBOR_REPOSITORIES_PREFIX_LEN = len(_HARBOR_REPOSITORIES_PREFIX)
_HARBOR_SELF_PREFIX = "/api/v1/harbor/"
_HARBOR_SELF_PREFIX_LEN = len(_HARBOR_SELF_PREFIX)

# Phase G3 policy sub-route suffixes.
_POLICY_SUFFIX = "/policy"
_REPOSITORIES_SUFFIX = "/repositories"

# Phase G4: Project Override dependency read API suffix.
_OVERRIDE_DEPENDENCIES_SUFFIX = "/policy/override-dependencies"

# Artifact Evidence Batch Completion routes.
_ARTIFACT_EVIDENCE_BATCHES_PATH = "/api/v1/artifact-evidence-batches"
_ARTIFACT_EVIDENCE_BATCHES_PREFIX = "/api/v1/artifact-evidence-batches/"
_ARTIFACT_EVIDENCE_BATCHES_PREFIX_LEN = len(_ARTIFACT_EVIDENCE_BATCHES_PREFIX)
_ARTIFACT_EVIDENCE_BATCHES_PREVIEW = (
    "/api/v1/artifact-evidence-batches/preview")
_ARTIFACT_EVIDENCE_BATCH_ITEMS_SUFFIX = "/items"
_ARTIFACT_EVIDENCE_BATCH_CANCEL_SUFFIX = "/cancel"

# Phase G3 configuration operation types.
_CONFIG_OPERATION_TYPES = frozenset({
    "set-project-policy-profile",
    "set-repository-policy-override",
    "delete-repository-policy-override",
})

# Phase G5 — the five fixed evidence-completion Operation types.  Their POST
# payload is a strict, auditable wrapper: for the four non-upstream types only
# operationType / target / idempotencyKey are accepted; verify-upstream adds
# the server-fixed ``upstreamId`` selector.  No ``request``, URL, header or
# credential field is ever accepted.
_G5_EVIDENCE_COMPLETION_TYPES = frozenset({
    "generate-artifact-sbom",
    "scan-artifact-vulnerabilities",
    "attest-crl-observation",
    "verify-artifact",
    "verify-upstream",
})

# Allowed ociArtifact target fields for the G5 payload contract.
_G5_TARGET_KEYS = frozenset({"kind", "artifactId", "repositoryUri", "digest"})

# Bounds for Phase G1 harbor inventory list/detail endpoints.
_HARBOR_DEFAULT_LIMIT = 200
_HARBOR_MAX_LIMIT = 500
_HARBOR_MAX_OFFSET = 10_000

# Fallback for unknown routes — still only GET/HEAD for uniform 405.
_FALLBACK_ALLOWED = frozenset({"GET", "HEAD"})

# Maximum length for a single query parameter value.
_MAX_QUERY_VALUE_LEN = 256

# The substring filters use a parameterised LIKE with an explicit ESCAPE so
# ``%`` / ``_`` / ``\`` in user input match literally and can never widen the
# match (no injection, no unintended wildcard expansion).
_LIKE_ESCAPE_CHAR = "\\"


def _escape_like_pattern(value: str) -> str:
    """Escape ``%``, ``_`` and the escape character itself for LIKE ... ESCAPE."""
    return (
        value.replace(_LIKE_ESCAPE_CHAR, _LIKE_ESCAPE_CHAR * 2)
        .replace("%", _LIKE_ESCAPE_CHAR + "%")
        .replace("_", _LIKE_ESCAPE_CHAR + "_")
    )

# Valid link_status values for source_artifact_links (Link-B).
_LINK_STATUS_VALUES = frozenset(
    {"verified", "not_verified", "rejected", "execution_error"}
)

# A full Git commit SHA: 40 or 64 lowercase hex (matching migration 008).
_COMMIT_SHA_40_64_RE = re.compile(r"^[0-9a-f]{40}$|^[0-9a-f]{64}$")


# ---------------------------------------------------------------------------
# Request handler
# ---------------------------------------------------------------------------

class _Handler(BaseHTTPRequestHandler):
    """Request handler with security headers, body limits, and safe errors."""

    config: Config = None       # type: ignore[assignment]
    db_path: str = ""            # type: ignore[assignment]
    objects_dir: str = ""        # type: ignore[assignment]

    @property
    def _allowed_origins(self) -> list[str]:
        origins: list[str] = []
        try:
            origins.append(self.config.gitea_origin)
        except Exception:
            pass
        try:
            origins.append(self.config.harbor_origin)
        except Exception:
            pass
        return origins

    # Suppress default request logging to stderr.
    def log_message(self, format, *args):  # type: ignore[override]
        pass

    # ---- HTTP method dispatch -------------------------------------------

    def do_GET(self) -> None:
        try:
            self._check_content_length()
            self._route("GET")
        except _HttpError as exc:
            self._http_error_response(exc)
        except Exception:
            self._internal_error()

    def do_HEAD(self) -> None:
        try:
            self._check_content_length()
            self._route("HEAD")
        except _HttpError as exc:
            self._http_error_response(exc, body=False)
        except Exception:
            self._internal_error()

    def do_POST(self) -> None:
        try:
            self._check_content_length()
            self._route("POST")
        except _HttpError as exc:
            self._http_error_response(exc)
        except Exception:
            self._internal_error()

    def do_PUT(self) -> None:
        self._method_not_allowed("PUT")

    def do_PATCH(self) -> None:
        self._method_not_allowed("PATCH")

    def do_DELETE(self) -> None:
        self._method_not_allowed("DELETE")

    # ---- content-length enforcement -------------------------------------

    def _check_content_length(self) -> None:
        """Validate Content-Length header before reading any body."""
        cl_raw = self.headers.get("Content-Length")
        if cl_raw is None:
            return  # No body — fine for GET/HEAD.

        # Must be a non-negative integer.
        try:
            cl = int(cl_raw)
        except (ValueError, TypeError):
            raise _HttpError(400, "bad_request",
                             "Content-Length must be an integer")

        if cl < 0:
            raise _HttpError(400, "bad_request",
                             "Content-Length must not be negative")

        if cl > self.config.max_body_bytes:
            raise _HttpError(413, "payload_too_large",
                             f"request body exceeds limit of "
                             f"{self.config.max_body_bytes} bytes")

    # ---- routing --------------------------------------------------------

    def _route(self, method: str) -> None:
        body = method in ("GET", "POST")
        path = self.path.split("?")[0].rstrip("/") or "/"

        # Sub-routes of /api/v1/operations/ allow POST for cancel.
        # Check this before the exact-path lookup so
        # /api/v1/operations/{id}/cancel bypasses _FALLBACK_ALLOWED.
        if path.startswith(_OPERATIONS_SUB_ROUTES_PREFIX):
            pass  # Allow any method through the initial check.
        elif path.startswith(_ARTIFACT_EVIDENCE_BATCHES_PREFIX):
            pass  # batch detail / items / cancel sub-routes (method checked below)
        else:
            allowed = _ALLOWED_METHODS.get(path, _FALLBACK_ALLOWED)
            if method not in allowed:
                raise _HttpError(405, "method_not_allowed",
                                 f"{method} is not allowed for {path}",
                                 headers={"Allow": ", ".join(sorted(allowed))})

        if path == "/api/v1/healthz":
            self._healthz(body)
        elif path == "/api/v1/summary":
            self._summary(body)
        elif path == "/api/v1/applications":
            self._applications(body)
        elif path == "/api/v1/revisions":
            self._revisions(body)
        elif path == "/api/v1/builds":
            self._builds(body)
        elif path == "/api/v1/artifacts":
            self._artifacts(body)
        elif path == "/api/v1/sync-status":
            self._sync_status(body)
        elif path == "/api/v1/data-quality-issues":
            self._data_quality_issues(body)
        elif path == "/api/v1/evidence":
            self._evidence_list(body)
        elif path == "/api/v1/provenance":
            self._provenance_list(body)
        elif path == "/api/v1/trust/artifacts":
            self._trust_artifacts(body)
        elif path == "/api/v1/source-artifact-links":
            self._source_artifact_links(body)
        elif path == "/api/v1/operations":
            if method == "POST":
                _create_operation(self, body)
            else:
                _operations_list(self, body)
        elif path == "/api/v1/worker-status":
            _worker_status(self, body)
        elif path == "/api/v1/trusted-vendors":
            self._trusted_vendors(body)
        elif path == "/api/v1/scope/repositories":
            self._scope_managed_repositories(body)
        elif path == "/api/v1/scope/observed-repositories":
            self._scope_observed_repositories(body)
        elif path == "/":
            self._static("index.html", body)
        elif path == "/styles.css":
            self._static("styles.css", body)
        elif path == "/app.js":
            self._static("app.js", body)
        else:
            # Evidence detail: /api/v1/evidence/{id}
            if (path.startswith(_EVIDENCE_SUB_ROUTES_PREFIX)
                    and len(path) > _EVIDENCE_SUB_ROUTES_PREFIX_LEN):
                self._evidence_detail(path[_EVIDENCE_SUB_ROUTES_PREFIX_LEN:], body)
            # Artifact vulnerabilities: /api/v1/artifacts/{artifactId}/vulnerabilities
            elif (path.startswith(_ARTIFACTS_SUB_ROUTES_PREFIX)
                  and path.endswith(_VULNERABILITIES_SUFFIX)
                  and len(path) > (_ARTIFACTS_SUB_ROUTES_PREFIX_LEN
                                   + len(_VULNERABILITIES_SUFFIX))):
                art_id = path[_ARTIFACTS_SUB_ROUTES_PREFIX_LEN:
                              -len(_VULNERABILITIES_SUFFIX)]
                self._artifact_vulnerabilities(art_id, body)
            # Artifact SBOM components: /api/v1/artifacts/{artifactId}/sbom/components
            elif (path.startswith(_ARTIFACTS_SUB_ROUTES_PREFIX)
                  and path.endswith(_SBOM_COMPONENTS_SUFFIX)
                  and len(path) > (_ARTIFACTS_SUB_ROUTES_PREFIX_LEN
                                   + len(_SBOM_COMPONENTS_SUFFIX))):
                art_id = path[_ARTIFACTS_SUB_ROUTES_PREFIX_LEN:
                              -len(_SBOM_COMPONENTS_SUFFIX)]
                self._artifact_sbom_components(art_id, body)
            # Phase G5 Artifact eligibility:
            # /api/v1/artifacts/{artifactId}/operation-eligibility
            elif (path.startswith(_ARTIFACTS_SUB_ROUTES_PREFIX)
                  and path.endswith(_OPERATION_ELIGIBILITY_SUFFIX)
                  and len(path) > (_ARTIFACTS_SUB_ROUTES_PREFIX_LEN
                                   + len(_OPERATION_ELIGIBILITY_SUFFIX))):
                art_id = path[_ARTIFACTS_SUB_ROUTES_PREFIX_LEN:
                              -len(_OPERATION_ELIGIBILITY_SUFFIX)]
                self._artifact_operation_eligibility(art_id, body)
            # External-Origin Phase 3 append-only declaration history:
            # /api/v1/artifacts/{artifactId}/upstream-origin-declarations
            elif (path.startswith(_ARTIFACTS_SUB_ROUTES_PREFIX)
                  and path.endswith(_UPSTREAM_ORIGIN_DECLARATIONS_SUFFIX)
                  and len(path) > (_ARTIFACTS_SUB_ROUTES_PREFIX_LEN
                                   + len(_UPSTREAM_ORIGIN_DECLARATIONS_SUFFIX))):
                art_id = path[_ARTIFACTS_SUB_ROUTES_PREFIX_LEN:
                              -len(_UPSTREAM_ORIGIN_DECLARATIONS_SUFFIX)]
                self._artifact_upstream_origin_declarations(art_id, body)
            # External-Origin Phase 6 Origin path history:
            # /api/v1/artifacts/{artifactId}/origin-paths
            elif (path.startswith(_ARTIFACTS_SUB_ROUTES_PREFIX)
                  and path.endswith(_ORIGIN_PATHS_SUFFIX)
                  and len(path) > (_ARTIFACTS_SUB_ROUTES_PREFIX_LEN
                                   + len(_ORIGIN_PATHS_SUFFIX))):
                art_id = path[_ARTIFACTS_SUB_ROUTES_PREFIX_LEN:
                              -len(_ORIGIN_PATHS_SUFFIX)]
                self._artifact_origin_paths(art_id, body)
            # SLSA Provenance by Artifact ID:
            # /api/v1/artifacts/{artifactId}/provenance
            elif (path.startswith(_ARTIFACTS_SUB_ROUTES_PREFIX)
                  and path.endswith(_ARTIFACT_PROVENANCE_SUFFIX)
                  and len(path) > (_ARTIFACTS_SUB_ROUTES_PREFIX_LEN
                                   + len(_ARTIFACT_PROVENANCE_SUFFIX))):
                art_id = path[_ARTIFACTS_SUB_ROUTES_PREFIX_LEN:
                              -len(_ARTIFACT_PROVENANCE_SUFFIX)]
                self._artifact_provenance(art_id, body)
            # SLSA Provenance detail / raw statement:
            # /api/v1/provenance/{evidenceId}
            # /api/v1/provenance/{evidenceId}/statement
            elif (path.startswith(_PROVENANCE_PREFIX)
                  and len(path) > _PROVENANCE_PREFIX_LEN):
                rest = path[_PROVENANCE_PREFIX_LEN:]
                if rest.endswith(_PROVENANCE_STATEMENT_SUFFIX):
                    evidence_id = rest[:-len(_PROVENANCE_STATEMENT_SUFFIX)]
                    self._provenance_statement(evidence_id, body)
                elif rest and "/" not in rest:
                    self._provenance_detail(rest, body)
                else:
                    raise _HttpError(404, "not_found",
                                     "the requested path was not found")
            # External-Origin Phase 6 Artifact detail:
            # /api/v1/artifacts/{artifactId}
            elif (path.startswith(_ARTIFACTS_SUB_ROUTES_PREFIX)
                  and "/" not in path[_ARTIFACTS_SUB_ROUTES_PREFIX_LEN:]
                  and len(path) > _ARTIFACTS_SUB_ROUTES_PREFIX_LEN):
                art_id = path[_ARTIFACTS_SUB_ROUTES_PREFIX_LEN:]
                self._artifact_detail(art_id, body)
            # Operation detail/cancel/events: /api/v1/operations/{id}/...
            elif (path.startswith(_OPERATIONS_SUB_ROUTES_PREFIX)
                  and len(path) > _OPERATIONS_SUB_ROUTES_PREFIX_LEN):
                op_path = path[_OPERATIONS_SUB_ROUTES_PREFIX_LEN:]
                if op_path.endswith(_OPERATION_CANCEL_SUFFIX):
                    if method == "POST":
                        _cancel_operation(
                            self, op_path[:-len(_OPERATION_CANCEL_SUFFIX)], body,
                        )
                    else:
                        raise _HttpError(405, "method_not_allowed",
                                       f"{method} is not allowed")
                elif op_path.endswith(_OPERATION_EVENTS_SUFFIX):
                    _operation_events(
                        self, op_path[:-len(_OPERATION_EVENTS_SUFFIX)], body,
                    )
                else:
                    _operation_detail(self, op_path, body)
            # Artifact Evidence Batch Completion.
            elif path == _ARTIFACT_EVIDENCE_BATCHES_PATH:
                if method == "POST":
                    _artifact_evidence_batches_create(self, body)
                else:
                    _artifact_evidence_batches_list(self, body)
            elif path == _ARTIFACT_EVIDENCE_BATCHES_PREVIEW:
                if method == "POST":
                    _artifact_evidence_batches_preview(self, body)
                else:
                    raise _HttpError(405, "method_not_allowed",
                                     f"{method} is not allowed for {path}")
            elif path.startswith(_ARTIFACT_EVIDENCE_BATCHES_PREFIX):
                rest = path[_ARTIFACT_EVIDENCE_BATCHES_PREFIX_LEN:]
                if rest.endswith(_ARTIFACT_EVIDENCE_BATCH_CANCEL_SUFFIX):
                    batch_id = rest[:-len(_ARTIFACT_EVIDENCE_BATCH_CANCEL_SUFFIX)]
                    if method != "POST":
                        raise _HttpError(405, "method_not_allowed",
                                         f"{method} is not allowed for {path}")
                    _artifact_evidence_batch_cancel(self, batch_id, body)
                elif rest.endswith(_ARTIFACT_EVIDENCE_BATCH_ITEMS_SUFFIX):
                    batch_id = rest[:-len(_ARTIFACT_EVIDENCE_BATCH_ITEMS_SUFFIX)]
                    if method not in ("GET", "HEAD"):
                        raise _HttpError(405, "method_not_allowed",
                                         f"{method} is not allowed for {path}")
                    _artifact_evidence_batch_items(self, batch_id, body)
                elif rest and "/" not in rest:
                    if method not in ("GET", "HEAD"):
                        raise _HttpError(405, "method_not_allowed",
                                         f"{method} is not allowed for {path}")
                    _artifact_evidence_batch_detail(self, rest, body)
                else:
                    raise _HttpError(404, "not_found",
                                     "the requested path was not found")
            else:
                raise _HttpError(404, "not_found",
                                 "the requested path was not found")

    # ---- endpoints ------------------------------------------------------

    def _healthz(self, body: bool) -> None:
        try:
            with database.open_connection(self.db_path) as conn:
                row = conn.execute(
                    "SELECT COUNT(*) as n FROM sqlite_master "
                    "WHERE type = 'table' AND name = 'schema_migrations'"
                ).fetchone()
                if not row or row["n"] == 0:
                    raise _HttpError(503, "database_unavailable",
                                     "schema_migrations table is missing")

                applied = conn.execute(
                    "SELECT COUNT(*) as n FROM schema_migrations"
                ).fetchone()["n"]
                if applied == 0:
                    raise _HttpError(503, "database_unavailable",
                                     "no migrations have been applied")

                conn.execute("SELECT 1")
        except _HttpError:
            raise
        except Exception:
            result = {
                "status": "degraded",
                "version": "poc-v0.1-slice6-phaseA",
                "database": "error",
            }
            self._json_response(503, result, body)
            return

        result = {
            "status": "ok",
            "version": "poc-v0.1-slice6",
            "database": "ok",
        }
        self._json_response(200, result, body)

    def _summary(self, body: bool) -> None:
        try:
            with database.open_connection(self.db_path) as conn:
                # Use a single read transaction for a consistent snapshot.
                conn.execute("BEGIN")
                try:
                    s = Summary()
                    s.applications = conn.execute(
                        "SELECT COUNT(*) as n FROM applications"
                    ).fetchone()["n"]
                    s.repositories = conn.execute(
                        "SELECT COUNT(*) as n FROM repositories"
                    ).fetchone()["n"]
                    s.revisions = conn.execute(
                        "SELECT COUNT(*) as n FROM source_revisions"
                    ).fetchone()["n"]
                    s.build_runs = conn.execute(
                        "SELECT COUNT(*) as n FROM build_runs"
                    ).fetchone()["n"]
                    s.artifacts = conn.execute(
                        "SELECT COUNT(*) as n FROM artifacts"
                    ).fetchone()["n"]
                    s.evidence_records = conn.execute(
                        "SELECT COUNT(*) as n FROM evidence_records"
                    ).fetchone()["n"]
                    s.operations_queued = conn.execute(
                        "SELECT COUNT(*) as n FROM operations WHERE status = ?",
                        ("queued",)
                    ).fetchone()["n"]
                    s.operations_running = conn.execute(
                        "SELECT COUNT(*) as n FROM operations WHERE status = ?",
                        ("running",)
                    ).fetchone()["n"]
                    s.operations_succeeded = conn.execute(
                        "SELECT COUNT(*) as n FROM operations WHERE status = ?",
                        ("succeeded",)
                    ).fetchone()["n"]
                    s.operations_failed = conn.execute(
                        "SELECT COUNT(*) as n FROM operations WHERE status = ?",
                        ("failed",)
                    ).fetchone()["n"]
                    conn.commit()
                except Exception:
                    conn.rollback()
                    raise
        except _HttpError:
            raise
        except Exception:
            raise _HttpError(503, "database_unavailable",
                             "could not query summary from database")

        result = {
            "applications": s.applications,
            "repositories": s.repositories,
            "revisions": s.revisions,
            "buildRuns": s.build_runs,
            "artifacts": s.artifacts,
            "evidenceRecords": s.evidence_records,
            "operations": {
                "queued": s.operations_queued,
                "running": s.operations_running,
                "succeeded": s.operations_succeeded,
                "failed": s.operations_failed,
            },
        }
        self._json_response(200, result, body)

    # ---- applications -----------------------------------------------------

    def _applications(self, body: bool) -> None:
        try:
            with database.open_connection(self.db_path) as conn:
                rows = conn.execute(
                    "SELECT a.id, a.slug, a.display_name, a.created_at, "
                    "       r.canonical_uri AS repo_uri, r.provider, r.web_url "
                    "FROM applications a "
                    "LEFT JOIN repositories r ON r.application_id = a.id "
                    "ORDER BY a.slug"
                ).fetchall()
        except Exception:
            raise _HttpError(503, "database_unavailable",
                             "could not query applications")

        apps: dict[str, dict[str, Any]] = {}
        for row in rows:
            aid = row["id"]
            if aid not in apps:
                apps[aid] = {
                    "id": aid,
                    "slug": row["slug"],
                    "displayName": row["display_name"],
                    "createdAt": row["created_at"],
                    "repositories": [],
                }
            if row["repo_uri"]:
                apps[aid]["repositories"].append({
                    "canonicalUri": row["repo_uri"],
                    "provider": row["provider"],
                    "webUrl": _safe_external_url_with_origin(
                        row["web_url"],
                        _provider_origins(row["provider"], self.config)),
                })

        result = {"applications": list(apps.values())}
        self._json_response(200, result, body)

    # ---- revisions --------------------------------------------------------

    def _revisions(self, body: bool) -> None:
        try:
            with database.open_connection(self.db_path) as conn:
                repo = self._query_param("repository")
                commit = self._query_param("commit")

                if commit is not None:
                    try:
                        validate_commit_sha(commit)
                    except ValueError as exc:
                        raise _HttpError(400, "bad_request", str(exc))

                query = (
                    "SELECT sr.id, sr.commit_sha, sr.ref, sr.committed_at, "
                    "       r.canonical_uri AS repo_uri, r.provider, r.web_url, "
                    "       a.slug AS app_slug, a.display_name AS app_name "
                    "FROM source_revisions sr "
                    "JOIN repositories r ON r.id = sr.repository_id "
                    "LEFT JOIN applications a ON a.id = r.application_id "
                )
                params: list[str] = []
                conditions: list[str] = []

                if repo:
                    conditions.append("r.canonical_uri LIKE ?")
                    params.append(f"%{repo}%")
                if commit:
                    conditions.append("sr.commit_sha = ?")
                    params.append(commit)

                if conditions:
                    query += " WHERE " + " AND ".join(conditions)

                query += " ORDER BY sr.committed_at DESC LIMIT 200"

                rows = conn.execute(query, params).fetchall()

        except _HttpError:
            raise
        except Exception:
            raise _HttpError(503, "database_unavailable",
                             "could not query revisions")

        revisions = []
        for row in rows:
            revisions.append({
                "id": row["id"],
                "commitSha": row["commit_sha"],
                "ref": row["ref"],
                "committedAt": row["committed_at"],
                "repository": {
                    "canonicalUri": row["repo_uri"],
                    "provider": row["provider"],
                    "webUrl": _safe_external_url_with_origin(
                        row["web_url"], _provider_origins(row["provider"], self.config)),
                },
                "application": {
                    "slug": row["app_slug"],
                    "displayName": row["app_name"],
                },
            })

        result = {"revisions": revisions, "limit": 200}
        self._json_response(200, result, body)

    # ---- artifacts --------------------------------------------------------

    def _artifacts(self, body: bool) -> None:
        try:
            with database.open_connection(self.db_path) as conn:
                repo = self._query_param("repository")
                digest = self._query_param("digest")

                if digest is not None:
                    digest = _normalize_digest_query(digest)

                query = (
                    "SELECT ar.id, ar.repository_uri, ar.digest_algorithm, "
                    "       ar.digest_hex, ar.media_type, ar.artifact_kind, "
                    "       ar.platform_os, ar.platform_arch, ar.size_bytes, "
                    "       ar.last_seen_at, "
                    "       GROUP_CONCAT(at.tag, ', ') AS tags, "
                    "       a.slug AS app_slug, a.display_name AS app_name "
                    "FROM artifacts ar "
                    "LEFT JOIN artifact_tags at ON at.artifact_id = ar.id "
                    "LEFT JOIN applications a ON a.id = ar.application_id "
                )
                params: list[str] = []
                conditions: list[str] = []

                if repo:
                    conditions.append("ar.repository_uri LIKE ?")
                    params.append(f"%{repo}%")
                if digest:
                    conditions.append("ar.digest_hex = ?")
                    params.append(digest)

                if conditions:
                    query += " WHERE " + " AND ".join(conditions)

                query += (" GROUP BY ar.id, ar.repository_uri, ar.digest_algorithm, "
                          "ar.digest_hex, ar.media_type, ar.artifact_kind, "
                          "ar.platform_os, ar.platform_arch, ar.size_bytes, "
                          "ar.last_seen_at "
                          "ORDER BY ar.id LIMIT 200")

                rows = conn.execute(query, params).fetchall()

                # Fetch vulnerability summaries from signed evidence attestations.
                # Harbor native vulnerability observations are NOT used — all
                # vulnerability data must come from signed evidence attestations.
                art_ids = [r["id"] for r in rows]
                vuln_map: dict[str, Any] = {}
                acc_map: dict[str, list[dict[str, Any]]] = {}
                origin_map: dict[str, dict[str, Any]] = {}
                crl_obs_att_map: dict[str, dict[str, Any]] = {}
                if art_ids:
                    placeholders = ",".join("?" for _ in art_ids)
                    # Fetch artifact origins (Phase A).
                    origin_rows = conn.execute(
                        f"SELECT artifact_id, origin_class, origin_reference_json, "
                        f"origin_verification_status, origin_verification_reason, "
                        f"observed_at "
                        f"FROM artifact_origins "
                        f"WHERE artifact_id IN ({placeholders})",
                        art_ids,
                    ).fetchall()
                    for or_ in origin_rows:
                        origin_map[or_["artifact_id"]] = _build_origin_response(or_)

                    # External-Origin Phase 6: server-side Evidence Level +
                    # verified Origin-path projection (design §9.2/§10.1).  The
                    # level is computed by the single shared calculator — never
                    # re-derived in the browser.
                    from .evidence_level import compute_evidence_snapshot
                    display_names = _trusted_vendor_display_names(self.config)
                    evidence_snapshot_map: dict[str, dict[str, Any]] = {}
                    for _art_id in art_ids:
                        evidence_snapshot_map[_art_id] = compute_evidence_snapshot(
                            conn, _art_id, display_names=display_names)

                    # External-Origin Phase 3: latest append-only upstream
                    # declaration + total history count per artifact (design
                    # §9.5).  The full declaration history is never pulled into
                    # Python: the count is aggregated in SQL and only the latest
                    # row per artifact is selected via a window function (bounded
                    # to one row per artifact, ≤ the 200-row artifact page).
                    # Ordering is resolved on the same row (declared_at DESC,
                    # id DESC).
                    decl_counts = conn.execute(
                        f"SELECT artifact_id, COUNT(*) AS n "
                        f"FROM upstream_origin_declarations "
                        f"WHERE artifact_id IN ({placeholders}) "
                        f"GROUP BY artifact_id",
                        art_ids,
                    ).fetchall()
                    decl_count_map: dict[str, int] = {
                        drow["artifact_id"]: drow["n"] for drow in decl_counts
                    }
                    latest_decl_rows = conn.execute(
                        f"SELECT artifact_id, id, upstream_id, "
                        f"source_registry, source_repository, source_digest, "
                        f"declaration_method, inference_method, actor_type, "
                        f"actor_id, authentication_method, "
                        f"verification_status, verification_reason, "
                        f"manifest_sha256, declared_at, verified_at "
                        f"FROM ("
                        f"  SELECT artifact_id, id, upstream_id, "
                        f"  source_registry, source_repository, source_digest, "
                        f"  declaration_method, inference_method, actor_type, "
                        f"  actor_id, authentication_method, "
                        f"  verification_status, verification_reason, "
                        f"  manifest_sha256, declared_at, verified_at, "
                        f"  ROW_NUMBER() OVER (PARTITION BY artifact_id "
                        f"    ORDER BY declared_at DESC, id DESC) AS rn "
                        f"  FROM upstream_origin_declarations "
                        f"  WHERE artifact_id IN ({placeholders})"
                        f") WHERE rn = 1",
                        art_ids,
                    ).fetchall()
                    latest_decl_map: dict[str, dict[str, Any]] = {
                        drow["artifact_id"]: _build_upstream_declaration(drow)
                        for drow in latest_decl_rows
                    }

                    # Phase E: latest CRL Observation Attestation signature per
                    # artifact.  Only attest-crl-observation operations count;
                    # sign-evidence (trusted-build) is reported separately and
                    # never mixed in.  This is a read-only audit projection, NOT
                    # a Policy Allow / Trusted promotion.
                    crl_att_rows = conn.execute(
                        f"""SELECT osr.artifact_id, osr.status, osr.signed_at,
                                   osr.evidence_set_sha256,
                                   osr.evidence_manifest_sha256,
                                   osr.verifier_record_id, osr.error_code,
                                   o.id AS operation_id
                            FROM operation_signature_records osr
                            JOIN operations o ON o.id = osr.operation_id
                            WHERE osr.artifact_id IN ({placeholders})
                              AND o.operation_type = 'attest-crl-observation'
                            ORDER BY osr.updated_at DESC, osr.id DESC""",
                        art_ids,
                    ).fetchall()
                    for cr in crl_att_rows:
                        aid = cr["artifact_id"]
                        if aid not in crl_obs_att_map:
                            crl_obs_att_map[aid] = _build_crl_observation_attestation(cr)

                    # Fetch the latest verified vuln attestation per artifact.
                    vuln_ev_rows = conn.execute(
                        f"SELECT er.artifact_id, er.statement_storage_uri, "
                        f"er.producer_id, er.producer_name, er.producer_version, "
                        f"er.observed_at, er.discovery_method, "
                        f"er.signature_profile, er.signature_identity "
                        f"FROM evidence_records er "
                        f"WHERE er.artifact_id IN ({placeholders}) "
                        f"AND er.predicate_type = 'https://cosign.sigstore.dev/attestation/vuln/v1' "
                        f"AND er.status = 'verified' "
                        f"AND er.last_seen_at = ("
                        f"  SELECT MAX(last_seen_at) FROM evidence_records "
                        f"  WHERE artifact_id = er.artifact_id "
                        f"  AND predicate_type = 'https://cosign.sigstore.dev/attestation/vuln/v1' "
                        f"  AND status = 'verified'"
                        f")",
                        art_ids,
                    ).fetchall()

                    store = _get_object_store(self)
                    for ev_row in vuln_ev_rows:
                        aid = ev_row["artifact_id"]
                        try:
                            stmt = _read_evidence_statement(
                                store, ev_row["statement_storage_uri"])
                        except Exception:
                            continue
                        cves = _extract_vulnerabilities(
                            stmt,
                            ev_row["producer_id"],
                            ev_row["producer_name"],
                            ev_row["producer_version"],
                            ev_row["observed_at"],
                            ev_row["discovery_method"],
                        )
                        total = len(cves)
                        critical = sum(1 for c in cves if c.get("severity") == "Critical")
                        high = sum(1 for c in cves if c.get("severity") == "High")
                        medium = sum(1 for c in cves if c.get("severity") == "Medium")
                        low = sum(1 for c in cves if c.get("severity") == "Low")
                        fixable = sum(1 for c in cves if c.get("fixable"))
                        top_severity = "None"
                        if cves:
                            for s in ("Critical", "High", "Medium", "Low"):
                                if any(c.get("severity") == s for c in cves):
                                    top_severity = s
                                    break
                        vuln_map[aid] = {
                            "scanStatus": "Success" if total > 0 else "NoEvidence",
                            "severity": top_severity,
                            "total": total,
                            "fixable": fixable,
                            "critical": critical,
                            "high": high,
                            "medium": medium,
                            "low": low,
                            "reportId": None,
                            "observedAt": ev_row["observed_at"],
                            "sourceProvider": "evidence",
                            "isEvidence": True,
                            "signatureProfile": ev_row["signature_profile"],
                            "signatureIdentity": ev_row["signature_identity"],
                        }
                    # Accessories remain from Harbor native observations for now.
                    acc_rows = conn.execute(
                        f"SELECT parent_artifact_id, accessory_digest, accessory_type, "
                        f"size_bytes, observed_at "
                        f"FROM artifact_accessory_observations "
                        f"WHERE parent_artifact_id IN ({placeholders})",
                        art_ids,
                    ).fetchall()
                    for ar in acc_rows:
                        aid = ar["parent_artifact_id"]
                        if aid not in acc_map:
                            acc_map[aid] = []
                        acc_map[aid].append({
                            "digest": ar["accessory_digest"],
                            "type": ar["accessory_type"],
                            "sizeBytes": ar["size_bytes"],
                            "observedAt": ar["observed_at"],
                            "sourceProvider": "harbor",
                            "isEvidence": False,
                            "verified": False,
                        })

                    # Registry presence: the most recent successful Harbor sync
                    # per repository, for the artifacts on this page.
                    repo_sync_map: dict[str, str | None] = {}
                    repo_uris = sorted({r["repository_uri"] for r in rows})
                    if repo_uris:
                        latest_rows = conn.execute(
                            "SELECT target_key, MAX(started_at) AS last_start "
                            "FROM sync_runs "
                            "WHERE collector = 'harbor' "
                            "  AND status IN "
                            "('succeeded', 'succeeded_with_warnings') "
                            "GROUP BY target_key",
                        ).fetchall()
                        for srow in latest_rows:
                            tk = srow["target_key"] or ""
                            for repo_uri in repo_uris:
                                # Exact repository match: the managed sync
                                # target_key is ``harbor:managed:<repo_uri>``.
                                # A bare substring test would wrongly match
                                # ``.../cilium/cilium`` against the later
                                # ``.../cilium/cilium-envoy`` sync and mark a
                                # present digest absent.
                                if tk.endswith(repo_uri):
                                    repo_sync_map[repo_uri] = srow["last_start"]

        except _HttpError:
            raise
        except Exception:
            raise _HttpError(503, "database_unavailable",
                             "could not query artifacts")

        artifacts = []
        for row in rows:
            art = {
                "id": row["id"],
                "artifactId": row["id"],
                "repositoryUri": row["repository_uri"],
                "digest": f"{row['digest_algorithm']}:{row['digest_hex']}",
                "mediaType": row["media_type"],
                "artifactKind": row["artifact_kind"],
                "platformOs": row["platform_os"],
                "platformArch": row["platform_arch"],
                "sizeBytes": row["size_bytes"],
                "tags": _split_tags(row["tags"]),
                "sourceProvider": "harbor",
                "application": {
                    "slug": row["app_slug"],
                    "displayName": row["app_name"],
                },
            }
            last_seen = row["last_seen_at"]
            last_sync = repo_sync_map.get(row["repository_uri"])
            art["registryPresence"] = _registry_presence(last_seen, last_sync)
            aid = row["id"]
            if aid in vuln_map:
                art["vulnerability"] = vuln_map[aid]
            if aid in acc_map:
                art["accessories"] = acc_map[aid]
            if aid in origin_map:
                art["origin"] = origin_map[aid]
            # External-Origin Phase 6: merge the server-computed Evidence Level,
            # verified Origin paths and primary vendor into the artifact view
            # (design §10.1).  ``promotionAllowed`` is always False.  The list
            # exposes the same vendorSignerState contract as the detail so the
            # unknown-signer / execution-error copy is reachable from the list
            # (structural-review P2-3).
            snapshot = evidence_snapshot_map.get(aid)
            if snapshot is not None:
                art["evidenceLevel"] = snapshot["evidenceLevel"]
                art["promotionAllowed"] = snapshot["promotionAllowed"]
                art["vendorSignerState"] = snapshot["vendorSignerState"]
                if "origin" in art and art["origin"] is not None:
                    art["origin"]["verifiedPaths"] = snapshot["verifiedOriginPaths"]
                    art["origin"]["verifiedPathCount"] = snapshot["verifiedPathCount"]
                    art["origin"]["verifiedPathsTruncated"] = snapshot["verifiedPathsTruncated"]
                    art["origin"]["primaryVendor"] = snapshot["primaryVendor"]
            if aid in latest_decl_map:
                art["upstreamDeclaration"] = latest_decl_map[aid]
                art["upstreamDeclarationHistoryCount"] = decl_count_map.get(
                    aid, 0)
            if aid in crl_obs_att_map:
                art["crlObservationAttestation"] = crl_obs_att_map[aid]
            artifacts.append(art)

        result = {"artifacts": artifacts, "limit": 200}
        self._json_response(200, result, body)

    # ---- builds ------------------------------------------------------------

    def _builds(self, body: bool) -> None:
        try:
            with database.open_connection(self.db_path) as conn:
                revision = self._query_param("revision")

                query = (
                    "SELECT b.id, b.repository_id, b.revision_id, "
                    "       b.provider, b.external_run_id, b.attempt, "
                    "       b.workflow_name, b.status, b.conclusion, "
                    "       b.started_at, b.finished_at, "
                    "       r.canonical_uri AS repo_uri, r.web_url, "
                    "       a.slug AS app_slug, a.display_name AS app_name "
                    "FROM build_runs b "
                    "JOIN repositories r ON r.id = b.repository_id "
                    "LEFT JOIN applications a ON a.id = r.application_id "
                )
                params: list[str] = []
                conditions: list[str] = []

                if revision:
                    conditions.append("b.revision_id = ?")
                    params.append(revision)

                if conditions:
                    query += " WHERE " + " AND ".join(conditions)

                query += " ORDER BY b.started_at DESC LIMIT 200"

                rows = conn.execute(query, params).fetchall()

        except _HttpError:
            raise
        except Exception:
            raise _HttpError(503, "database_unavailable",
                             "could not query builds")

        builds = []
        for row in rows:
            b = {
                "id": row["id"],
                "repositoryId": row["repository_id"],
                "revisionId": row["revision_id"],
                "provider": row["provider"],
                "externalRunId": row["external_run_id"],
                "attempt": row["attempt"],
                "workflowName": row["workflow_name"],
                "status": row["status"],
                "conclusion": row["conclusion"],
                "startedAt": row["started_at"],
                "finishedAt": row["finished_at"],
                "repository": {
                    "canonicalUri": row["repo_uri"],
                    "webUrl": _safe_external_url_with_origin(
                        row["web_url"], _provider_origins(row["provider"], self.config)),
                },
                "application": {
                    "slug": row["app_slug"],
                    "displayName": row["app_name"],
                },
            }
            builds.append(b)

        result = {"builds": builds, "limit": 200}
        self._json_response(200, result, body)

    # ---- sync-status -------------------------------------------------------

    def _sync_status(self, body: bool) -> None:
        try:
            with database.open_connection(self.db_path) as conn:
                # Get checkpoints.
                cp_rows = conn.execute(
                    "SELECT collector, target_key, cursor_json, "
                    "last_attempt_at, last_success_at, "
                    "last_error_code, last_error_message, last_run_id "
                    "FROM sync_checkpoints ORDER BY collector, target_key"
                ).fetchall()

                # Build a map of existing checkpoint keys.
                cp_map: dict[str, Any] = {}
                for row in cp_rows:
                    key = f"{row['collector']}:{row['target_key']}"
                    cp_map[key] = row

                # Get active issue counts.
                dq_counts = conn.execute(
                    "SELECT collector, target_key, COUNT(*) as n "
                    "FROM data_quality_issues WHERE active = 1 "
                    "GROUP BY collector, target_key"
                ).fetchall()
                dq_map: dict[str, int] = {}
                for dq in dq_counts:
                    key = f"{dq['collector']}:{dq['target_key']}"
                    dq_map[key] = dq["n"]

                # Get last run counts.
                run_counts = conn.execute(
                    "SELECT collector, target_key, "
                    "       COUNT(*) as total_runs, "
                    "       SUM(CASE WHEN status = 'running' THEN 1 ELSE 0 END) as running "
                    "FROM sync_runs "
                    "GROUP BY collector, target_key"
                ).fetchall()
                run_map: dict[str, dict[str, int]] = {}
                for rc in run_counts:
                    key = f"{rc['collector']}:{rc['target_key']}"
                    run_map[key] = {
                        "totalRuns": rc["total_runs"],
                        "running": rc["running"],
                    }
                # Also get the most recent run status per target.
                # Use ROW_NUMBER() window function for deterministic ordering:
                # started_at DESC, then id DESC as tiebreaker.
                recent_runs = conn.execute(
                    "SELECT collector, target_key, status, "
                    "       started_at, finished_at "
                    "FROM ("
                    "  SELECT collector, target_key, status, "
                    "         started_at, finished_at, "
                    "         ROW_NUMBER() OVER ("
                    "           PARTITION BY collector, target_key "
                    "           ORDER BY started_at DESC, id DESC"
                    "         ) AS rn "
                    "  FROM sync_runs"
                    ") WHERE rn = 1"
                ).fetchall()
                recent_map: dict[str, Any] = {}
                for rr in recent_runs:
                    key = f"{rr['collector']}:{rr['target_key']}"
                    recent_map[key] = {
                        "status": rr["status"],
                        "started_at": rr["started_at"],
                        "finished_at": rr["finished_at"],
                    }

        except _HttpError:
            raise
        except Exception:
            raise _HttpError(503, "database_unavailable",
                             "could not query sync status")

        # Start with all configured targets (so never_run shows).
        targets: list[dict[str, Any]] = []
        seen_keys: set[str] = set()

        # Collect configured targets from the config.
        all_config_targets: list[dict[str, Any]] = []
        if hasattr(self.config, "sync_gitea_targets"):
            for key in self.config.sync_gitea_targets:
                all_config_targets.append({
                    "collector": "gitea",
                    "targetKey": key,
                })
        if hasattr(self.config, "sync_harbor_targets"):
            for key in self.config.sync_harbor_targets:
                all_config_targets.append({
                    "collector": "harbor",
                    "targetKey": key,
                })

        for ct in all_config_targets:
            key = f"{ct['collector']}:{ct['targetKey']}"
            seen_keys.add(key)

            row = cp_map.get(key)
            run_info = run_map.get(key, {})

            if row is None:
                # No checkpoint at all.  If there are sync runs, derive
                # status from the most recent run.
                recent = recent_map.get(key)
                if recent:
                    s = recent["status"]
                    last_attempt = recent.get("finished_at") or recent.get("started_at")
                    t = {
                        "collector": ct["collector"],
                        "targetKey": ct["targetKey"],
                        "status": s,
                        "lastAttemptAt": last_attempt,
                        "lastSuccessAt": None,
                        "lastError": None,
                        "activeIssues": dq_map.get(key, 0),
                        "totalRuns": run_info.get("totalRuns", 0),
                        "runningRuns": run_info.get("running", 0),
                    }
                else:
                    t = _never_run_target(ct, dq_map, run_info, key)
            else:
                status = "error"
                if row["last_success_at"]:
                    status = "ok"

                t = {
                    "collector": row["collector"],
                    "targetKey": row["target_key"],
                    "status": status,
                    "lastAttemptAt": row["last_attempt_at"],
                    "lastSuccessAt": row["last_success_at"],
                    "lastError": None,
                    "activeIssues": dq_map.get(key, 0),
                }
                if row["last_error_code"]:
                    t["lastError"] = {
                        "code": row["last_error_code"],
                        "message": row["last_error_message"],
                    }
                if row["cursor_json"]:
                    try:
                        cp = json.loads(row["cursor_json"])
                        t["checkpointVersion"] = cp.get("version")
                        t["checkpointMode"] = cp.get("mode")
                    except json.JSONDecodeError:
                        pass
                t["totalRuns"] = run_info.get("totalRuns", 0)
                t["runningRuns"] = run_info.get("running", 0)
            targets.append(t)

        # Also include any checkpointed targets not in config.
        for key, row in cp_map.items():
            if key not in seen_keys:
                status = "never_run"
                if row["last_success_at"]:
                    status = "ok"
                if row["last_error_code"]:
                    status = "error"
                t = {
                    "collector": row["collector"],
                    "targetKey": row["target_key"],
                    "status": status,
                    "lastAttemptAt": row["last_attempt_at"],
                    "lastSuccessAt": row["last_success_at"],
                    "lastError": None,
                    "activeIssues": dq_map.get(key, 0),
                }
                if row["last_error_code"]:
                    t["lastError"] = {
                        "code": row["last_error_code"],
                        "message": row["last_error_message"],
                    }
                run_info = run_map.get(key, {})
                t["totalRuns"] = run_info.get("totalRuns", 0)
                t["runningRuns"] = run_info.get("running", 0)
                targets.append(t)

        result = {"targets": targets}
        self._json_response(200, result, body)

    # ---- data-quality-issues -----------------------------------------------

    def _data_quality_issues(self, body: bool) -> None:
        try:
            with database.open_connection(self.db_path) as conn:
                active_only = self._query_param("active")
                collector = self._query_param("collector")
                target = self._query_param("target")

                query = (
                    "SELECT id, collector, target_key, resource_kind, "
                    "       external_ref, issue_code, message, "
                    "       first_seen_at, last_seen_at, occurrence_count, "
                    "       active, resolved_at "
                    "FROM data_quality_issues "
                )
                params: list[str] = []
                conditions: list[str] = []

                if active_only is None or active_only == "true":
                    conditions.append("active = 1")
                elif active_only == "false":
                    pass  # Show all.
                else:
                    raise _HttpError(400, "bad_request",
                                     "active must be 'true' or 'false'")

                if collector:
                    conditions.append("collector = ?")
                    params.append(collector)
                if target:
                    conditions.append("target_key = ?")
                    params.append(target)

                if conditions:
                    query += " WHERE " + " AND ".join(conditions)

                query += " ORDER BY last_seen_at DESC LIMIT 200"

                rows = conn.execute(query, params).fetchall()

        except _HttpError:
            raise
        except Exception:
            raise _HttpError(503, "database_unavailable",
                             "could not query data quality issues")

        issues = []
        for row in rows:
            issues.append({
                "id": row["id"],
                "collector": row["collector"],
                "targetKey": row["target_key"],
                "resourceKind": row["resource_kind"],
                "externalRef": row["external_ref"],
                "issueCode": row["issue_code"],
                "message": row["message"],
                "firstSeenAt": row["first_seen_at"],
                "lastSeenAt": row["last_seen_at"],
                "occurrenceCount": row["occurrence_count"],
                "active": bool(row["active"]),
                "resolvedAt": row["resolved_at"],
            })

        result = {"issues": issues, "limit": 200}
        self._json_response(200, result, body)

    # ---- evidence list (Slice 4) ------------------------------------------

    def _evidence_list(self, body: bool) -> None:
        """GET /api/v1/evidence"""
        try:
            with database.open_connection(self.db_path) as conn:
                artifact_id = self._query_param("artifactId")
                subject_digest = self._query_param("subject")
                predicate_type = self._query_param("predicateType")
                status = self._query_param("status")
                limit_str = self._query_param("limit")

                limit = 100
                if limit_str is not None:
                    try:
                        limit = int(limit_str)
                    except ValueError:
                        raise _HttpError(400, "bad_request", "limit must be an integer")
                    if limit < 1 or limit > 200:
                        raise _HttpError(400, "bad_request", "limit must be 1-200")

                if predicate_type is not None and not predicate_type.startswith("https://"):
                    raise _HttpError(400, "bad_request",
                                    "predicateType must be a full URI")

                query = (
                    "SELECT er.id, er.artifact_id, er.subject_kind, er.subject_uri, "
                    "er.subject_digest_algorithm, er.subject_digest_hex, "
                    "er.predicate_type, er.producer_id, er.producer_name, "
                    "er.producer_version, er.discovery_method, "
                    "er.statement_sha256, er.statement_size_bytes, er.statement_storage_uri, "
                    "er.observed_at, er.last_seen_at, er.status, "
                    "er.signature_profile, er.signature_identity, "
                    "er.crl_tool_name, er.crl_tool_version, er.crl_vuln_db_version, "
                    "er.crl_scan_db_ref, er.crl_config_digest, "
                    "er.crl_started_at, er.crl_finished_at "
                    "FROM evidence_records er "
                )
                params: list[str] = []
                conditions: list[str] = []

                if artifact_id is not None:
                    conditions.append("er.artifact_id = ?")
                    params.append(artifact_id)
                if subject_digest is not None:
                    conditions.append("er.subject_digest_hex = ?")
                    params.append(subject_digest)
                if predicate_type is not None:
                    conditions.append("er.predicate_type = ?")
                    params.append(predicate_type)
                if status is not None:
                    if status not in ("discovered_unverified", "verified",
                                      "rejected", "execution_error"):
                        raise _HttpError(400, "bad_request",
                                        f"invalid status filter: {status}")
                    conditions.append("er.status = ?")
                    params.append(status)

                if conditions:
                    query += " WHERE " + " AND ".join(conditions)

                query += " ORDER BY er.last_seen_at DESC, er.id DESC LIMIT ?"
                params.append(str(limit))

                rows = conn.execute(query, params).fetchall()

                # Fetch latest verifications for all returned artifacts
                # inside the connection block before it closes.
                latest_ver_map: dict[str, dict[str, str]] = {}
                if rows:
                    art_ids = [r["artifact_id"] for r in rows]
                    placeholders = ",".join("?" for _ in art_ids)
                    ver_rows = conn.execute(
                        "SELECT artifact_id, status, trust_policy_digest, "
                        "verified_at FROM ("
                        "  SELECT artifact_id, status, trust_policy_digest, "
                        "         verified_at, "
                        "         ROW_NUMBER() OVER ("
                        "           PARTITION BY artifact_id "
                        "           ORDER BY verified_at DESC, id DESC"
                        "         ) AS rn "
                        "  FROM verification_records "
                        f"  WHERE artifact_id IN ({placeholders}) "
                        "    AND verification_kind = 'fixed-policy'"
                        ") WHERE rn = 1",
                        art_ids,
                    ).fetchall()
                    for vr in ver_rows:
                        aid = vr["artifact_id"]
                        if aid not in latest_ver_map:
                            latest_ver_map[aid] = {
                                "status": vr["status"],
                                "trustPolicyDigest": vr["trust_policy_digest"],
                                "verifiedAt": vr["verified_at"],
                            }

        except _HttpError:
            raise
        except Exception:
            raise _HttpError(503, "database_unavailable", "could not query evidence")

        items = []
        for row in rows:
            latest_ver = latest_ver_map.get(row["artifact_id"])

            items.append({
                "id": row["id"],
                "artifactId": row["artifact_id"],
                "subject": {
                    "kind": row["subject_kind"],
                    "uri": row["subject_uri"],
                    "digest": {"sha256": row["subject_digest_hex"]},
                },
                "predicateType": row["predicate_type"],
                "predicateName": _predicate_short_name(row["predicate_type"]),
                "producer": {
                    "id": row["producer_id"],
                    "name": row["producer_name"],
                    "version": row["producer_version"],
                },
                "statement": {
                    "sha256": row["statement_sha256"],
                    "sizeBytes": row["statement_size_bytes"],
                    "storageUri": row["statement_storage_uri"],
                },
                "discoveryMethod": row["discovery_method"],
                "status": row["status"],
                "observedAt": row["observed_at"],
                "lastSeenAt": row["last_seen_at"],
                "signatureProfile": row["signature_profile"],
                "signatureIdentity": row["signature_identity"],
                "crlObservation": _build_crl_observation(row),
                "latestVerification": latest_ver,
            })

        result = {"items": items, "limit": limit}
        self._json_response(200, result, body)

    # ---- evidence detail (Slice 4) ----------------------------------------

    def _evidence_detail(self, evidence_id: str, body: bool) -> None:
        """GET /api/v1/evidence/{id}"""
        if not evidence_id or len(evidence_id) > 128:
            raise _HttpError(400, "bad_request", "invalid evidence ID")
        try:
            with database.open_connection(self.db_path) as conn:
                row = conn.execute(
                    "SELECT er.* FROM evidence_records er "
                    "WHERE er.id = ?",
                    (evidence_id,),
                ).fetchone()
                if not row:
                    raise _HttpError(404, "not_found", "evidence record not found")

                ver_rows = conn.execute(
                    "SELECT status, trust_policy_digest, verified_at, error_code "
                    "FROM verification_records "
                    "WHERE artifact_id = ? AND verification_kind = 'fixed-policy' "
                    "ORDER BY verified_at DESC, id DESC LIMIT 20",
                    (row["artifact_id"],),
                ).fetchall()

        except _HttpError:
            raise
        except Exception:
            raise _HttpError(503, "database_unavailable", "could not query evidence detail")

        detail = {
            "id": row["id"],
            "artifactId": row["artifact_id"],
            "subject": {
                "kind": row["subject_kind"],
                "uri": row["subject_uri"],
                "digest": {"sha256": row["subject_digest_hex"]},
            },
            "predicateType": row["predicate_type"],
            "predicateName": _predicate_short_name(row["predicate_type"]),
            "producer": {
                "id": row["producer_id"],
                "name": row["producer_name"],
                "version": row["producer_version"],
            },
            "statement": {
                "sha256": row["statement_sha256"],
                "sizeBytes": row["statement_size_bytes"],
                "storageUri": row["statement_storage_uri"],
            },
            "discoveryMethod": row["discovery_method"],
            "status": row["status"],
            "observedAt": row["observed_at"],
            "lastSeenAt": row["last_seen_at"],
            "signatureProfile": row["signature_profile"],
            "signatureIdentity": row["signature_identity"],
            "crlObservation": _build_crl_observation(row),
            "referrer": {
                "digest": row["referrer_digest"],
                "mediaType": row["referrer_media_type"],
                "discoveryMethod": row["discovery_method"],
            },
            "verificationHistory": [
                {"status": vr["status"], "trustPolicyDigest": vr["trust_policy_digest"],
                 "verifiedAt": vr["verified_at"], "errorCode": vr["error_code"]}
                for vr in ver_rows
            ],
            "downloadAvailable": False,
        }
        self._json_response(200, detail, body)

    # ---- SLSA Provenance read-only API (SLSA-PROVENANCE-READ-API-DESIGN.md) ----

    def _provenance_list(self, body: bool) -> None:
        """GET/HEAD /api/v1/provenance?repositoryUri=...&digest=...

        External-systems entry point: locate the Artifact by its immutable
        ``repositoryUri + digest`` identity, then list its readable SLSA
        Provenance.  Strictly read-only: zero DB writes, zero network, zero
        Operation.  Missing Provenance is a 200 empty collection — never a
        generation/completion trigger.
        """
        self._reject_unknown_query_params(
            frozenset({"repositoryUri", "digest", "status", "limit", "offset"}))
        repository_uri = self._provenance_query_param(
            "repositoryUri", required=True, max_len=_PROVENANCE_REPO_URI_MAX)
        digest = self._provenance_query_param(
            "digest", required=True, max_len=_MAX_QUERY_VALUE_LEN)
        status = self._provenance_query_param("status", required=False, max_len=64)
        if status is not None and status not in _PROVENANCE_STATUS_VALUES:
            raise _HttpError(400, "bad_request",
                             f"invalid status filter: {status}")
        limit = self._provenance_limit()
        offset = self._provenance_offset()

        digest_hex = _normalize_digest_query(digest)
        canonical_uri = _normalize_provenance_repository_uri(repository_uri)
        try:
            with database.open_connection(self.db_path) as conn:
                rows = conn.execute(
                    "SELECT id, repository_uri, digest_algorithm, digest_hex "
                    "FROM artifacts "
                    "WHERE repository_uri = ? AND digest_algorithm = 'sha256' "
                    "AND digest_hex = ?",
                    (canonical_uri, digest_hex),
                ).fetchall()
                if not rows:
                    raise _HttpError(404, "artifact_not_found",
                                     "artifact not found")
                if len(rows) > 1:
                    raise _HttpError(409, "artifact_identity_ambiguous",
                                     "artifact identity is ambiguous")
                self._provenance_collection(
                    conn, dict(rows[0]), status, limit, offset, body)
        except _HttpError:
            raise
        except Exception:
            raise _HttpError(503, "database_unavailable",
                             "could not query SLSA provenance")

    def _artifact_provenance(self, artifact_id: str, body: bool) -> None:
        """GET/HEAD /api/v1/artifacts/{artifactId}/provenance

        Control-plane / diagnostic entry point that shares the exact same
        query, validation and item schema as the digest entry point.
        """
        if not artifact_id or len(artifact_id) > 128:
            raise _HttpError(400, "bad_request", "invalid artifact ID")
        if "/" in artifact_id or ".." in artifact_id:
            raise _HttpError(400, "bad_request", "invalid artifact ID")
        self._reject_unknown_query_params(frozenset({"status", "limit", "offset"}))
        status = self._provenance_query_param("status", required=False, max_len=64)
        if status is not None and status not in _PROVENANCE_STATUS_VALUES:
            raise _HttpError(400, "bad_request",
                             f"invalid status filter: {status}")
        limit = self._provenance_limit()
        offset = self._provenance_offset()
        try:
            with database.open_connection(self.db_path) as conn:
                artifact = conn.execute(
                    "SELECT id, repository_uri, digest_algorithm, digest_hex "
                    "FROM artifacts WHERE id = ?",
                    (artifact_id,),
                ).fetchone()
                if artifact is None:
                    raise _HttpError(404, "artifact_not_found",
                                     "artifact not found")
                self._provenance_collection(
                    conn, dict(artifact), status, limit, offset, body)
        except _HttpError:
            raise
        except Exception:
            raise _HttpError(503, "database_unavailable",
                             "could not query SLSA provenance")

    def _provenance_limit(self) -> int:
        raw = self._provenance_query_param("limit", required=False, max_len=16)
        if raw is None:
            return _PROVENANCE_DEFAULT_LIMIT
        if not raw.isascii() or not raw.isdigit():
            raise _HttpError(400, "bad_request",
                             "limit must be a non-negative integer")
        value = int(raw, 10)
        if value < 1 or value > _PROVENANCE_MAX_LIMIT:
            raise _HttpError(400, "bad_request",
                             f"limit must be 1-{_PROVENANCE_MAX_LIMIT}")
        return value

    def _provenance_offset(self) -> int:
        raw = self._provenance_query_param("offset", required=False, max_len=16)
        if raw is None:
            return 0
        if not raw.isascii() or not raw.isdigit():
            raise _HttpError(400, "bad_request",
                             "offset must be a non-negative integer")
        value = int(raw, 10)
        if value > _PROVENANCE_MAX_OFFSET:
            raise _HttpError(400, "bad_request",
                             f"offset exceeds maximum of {_PROVENANCE_MAX_OFFSET}")
        return value

    def _provenance_collection(
        self, conn, artifact: dict[str, Any], status: str | None,
        limit: int, offset: int, body: bool,
    ) -> None:
        """Shared collection logic for both collection endpoints.

        Runs inside the caller's single read-only connection.  Object-store
        reads happen only after the DB results are materialized.  All SQL is
        parameterized; the dynamic ``IN`` is built from already-counted
        internal evidence IDs only.
        """
        artifact_ctx = ArtifactContext(
            artifact_id=artifact["id"],
            repository_uri=artifact["repository_uri"],
            digest_hex=artifact["digest_hex"],
        )
        base_sql = (
            "SELECT er.id, er.artifact_id, er.subject_uri, er.subject_digest_hex, "
            "er.predicate_type, er.producer_id, er.producer_name, "
            "er.producer_version, er.discovery_method, "
            "er.statement_sha256, er.statement_size_bytes, "
            "er.statement_storage_uri, er.statement_media_type, "
            "er.observed_at, er.last_seen_at, er.status, "
            "er.signature_profile, er.signature_identity "
            "FROM evidence_records er "
            "WHERE er.artifact_id = ? AND er.predicate_type = ?"
        )
        params: list[Any] = [artifact["id"], SLSA_PREDICATE]
        if status is not None:
            base_sql += " AND er.status = ?"
            params.append(status)
        base_sql += " ORDER BY er.last_seen_at DESC, er.id DESC LIMIT 201"
        rows = conn.execute(base_sql, params).fetchall()

        if not rows:
            result = self._provenance_collection_wrapper(
                artifact, [], limit, offset,
                quality_partial=False, invalid_count=0, unavailable_count=0)
            self._json_response(200, result, body)
            return

        store = _get_object_store(self)
        selection = select_valid_provenance_candidates(
            [dict(r) for r in rows], store, artifact_ctx)

        if selection.limit_exceeded:
            raise _HttpError(503, "provenance_candidate_limit_exceeded",
                             "too many SLSA provenance candidates for this artifact")
        if not selection.valid:
            if selection.unavailable_count > 0:
                raise _HttpError(503, "object_store_unavailable",
                                 "could not read SLSA provenance evidence")
            raise _HttpError(500, "provenance_evidence_invalid",
                             "no readable SLSA provenance evidence is available")

        valid_ids = [v.row["id"] for v in selection.valid]
        placeholders = ",".join("?" for _ in valid_ids)

        # Batch Source Link counts scoped to the current artifact identity —
        # an evidence_record_id alone is never trusted to cross artifacts.
        link_counts: dict[str, dict[str, int]] = {}
        for lr in conn.execute(
            "SELECT evidence_record_id, link_status, COUNT(*) AS n "
            "FROM source_artifact_links "
            f"WHERE evidence_record_id IN ({placeholders}) "
            "AND artifact_id = ? AND artifact_repository_uri = ? "
            "AND digest_hex = ? "
            "GROUP BY evidence_record_id, link_status",
            valid_ids + [artifact["id"], artifact["repository_uri"],
                         artifact["digest_hex"]],
        ).fetchall():
            link_counts.setdefault(lr["evidence_record_id"], {})[
                lr["link_status"]] = lr["n"]

        # Batch latest fixed-policy verification bound to each Evidence —
        # evidence_id and artifact_id must agree.
        evidence_ver: dict[str, dict[str, Any]] = {}
        for vr in conn.execute(
            "SELECT evidence_id, status, trust_policy_digest, verified_at, "
            "ROW_NUMBER() OVER (PARTITION BY evidence_id "
            "ORDER BY verified_at DESC, id DESC) AS rn "
            "FROM verification_records "
            f"WHERE evidence_id IN ({placeholders}) "
            "AND artifact_id = ? AND verification_kind = 'fixed-policy'",
            valid_ids + [artifact["id"]],
        ).fetchall():
            if vr["rn"] == 1 and vr["evidence_id"] not in evidence_ver:
                evidence_ver[vr["evidence_id"]] = {
                    "status": vr["status"],
                    "trust_policy_digest": vr["trust_policy_digest"],
                    "verified_at": vr["verified_at"],
                }

        # Single artifact-level latest fixed-policy verification (fallback).
        # Only rows with no Evidence binding are artifact-level; a row bound
        # to another Evidence must never become scope=artifact for this one.
        artifact_ver_row = conn.execute(
            "SELECT status, trust_policy_digest, verified_at "
            "FROM verification_records "
            "WHERE artifact_id = ? AND evidence_id IS NULL "
            "AND verification_kind = 'fixed-policy' "
            "ORDER BY verified_at DESC, id DESC LIMIT 1",
            (artifact["id"],),
        ).fetchone()
        artifact_ver = None
        if artifact_ver_row is not None:
            artifact_ver = {
                "status": artifact_ver_row["status"],
                "trust_policy_digest": artifact_ver_row["trust_policy_digest"],
                "verified_at": artifact_ver_row["verified_at"],
            }

        items: list[dict[str, Any]] = []
        for valid in selection.valid:
            evidence_id = valid.row["id"]
            bound = evidence_ver.get(evidence_id)
            if bound is not None:
                chosen, scope = bound, "evidence"
            elif artifact_ver is not None:
                chosen, scope = artifact_ver, "artifact"
            else:
                chosen, scope = None, None
            items.append(_build_provenance_item(
                valid.row, valid.projection, chosen, scope,
                link_counts.get(evidence_id, {})))

        # Apply offset/limit over the fully validated valid items only;
        # ``total`` stays the full valid count regardless of the slice.
        total = len(items)
        sliced = items[offset:offset + limit]

        partial = selection.invalid_count > 0 or selection.unavailable_count > 0
        result = self._provenance_collection_wrapper(
            artifact, sliced, limit, offset,
            quality_partial=partial,
            invalid_count=selection.invalid_count,
            unavailable_count=selection.unavailable_count,
            total=total,
        )
        self._json_response(200, result, body)

    def _provenance_collection_wrapper(
        self, artifact: dict[str, Any], items: list[dict[str, Any]],
        limit: int, offset: int, *,
        quality_partial: bool, invalid_count: int, unavailable_count: int,
        total: int | None = None,
    ) -> dict[str, Any]:
        warnings: list[str] = []
        if invalid_count > 0:
            warnings.append("provenance_candidate_invalid")
        if unavailable_count > 0:
            warnings.append("provenance_candidate_unavailable")
        return {
            "apiVersion": "crl.dev/slsa-provenance/v1",
            "artifact": {
                "id": artifact["id"],
                "repositoryUri": artifact["repository_uri"],
                "digest": f"sha256:{artifact['digest_hex']}",
            },
            "items": items,
            "total": len(items) if total is None else total,
            "limit": limit,
            "offset": offset,
            "quality": {
                "partial": quality_partial,
                "invalidCandidateCount": invalid_count,
                "unavailableCandidateCount": unavailable_count,
                "warnings": warnings,
            },
        }

    def _provenance_detail(self, evidence_id: str, body: bool) -> None:
        """GET/HEAD /api/v1/provenance/{evidenceId} — structured detail."""
        _validate_evidence_id(evidence_id)
        # No query parameters are accepted on the detail route.
        self._reject_unknown_query_params(frozenset())
        try:
            with database.open_connection(self.db_path) as conn:
                row = conn.execute(
                    "SELECT er.id, er.artifact_id, er.subject_uri, "
                    "er.subject_digest_hex, er.predicate_type, "
                    "er.producer_id, er.producer_name, er.producer_version, "
                    "er.discovery_method, er.statement_sha256, "
                    "er.statement_size_bytes, er.statement_storage_uri, "
                    "er.statement_media_type, er.observed_at, "
                    "er.last_seen_at, er.status, er.signature_profile, "
                    "er.signature_identity "
                    "FROM evidence_records er WHERE er.id = ?",
                    (evidence_id,),
                ).fetchone()
                if not row or row["predicate_type"] != SLSA_PREDICATE:
                    raise _HttpError(404, "provenance_not_found",
                                     "SLSA provenance evidence not found")
                artifact = conn.execute(
                    "SELECT id, repository_uri, digest_algorithm, digest_hex "
                    "FROM artifacts WHERE id = ?",
                    (row["artifact_id"],),
                ).fetchone()
                if artifact is None:
                    raise _HttpError(404, "artifact_not_found",
                                     "artifact not found")

                store = _get_object_store(self)
                validation = validate_provenance_evidence_row(
                    dict(row), store,
                    ArtifactContext(
                        artifact_id=artifact["id"],
                        repository_uri=artifact["repository_uri"],
                        digest_hex=artifact["digest_hex"],
                    ),
                )
                if isinstance(validation, ProvenanceUnavailable):
                    raise _HttpError(503, "object_store_unavailable",
                                     "could not read SLSA provenance evidence")
                if isinstance(validation, ProvenanceInvalid):
                    raise _HttpError(500, "provenance_evidence_invalid",
                                     "no readable SLSA provenance evidence "
                                     "is available")
                valid = validation

                links = conn.execute(
                    "SELECT id, source_repository_uri, commit_sha, "
                    "build_run_id, provider, external_run_id, attempt, "
                    "link_source, link_status, link_reason, "
                    "verification_record_id, observed_at, last_seen_at "
                    "FROM source_artifact_links "
                    "WHERE evidence_record_id = ? "
                    "AND artifact_id = ? AND artifact_repository_uri = ? "
                    "AND digest_hex = ? "
                    "ORDER BY last_seen_at DESC, id DESC",
                    (evidence_id, artifact["id"], artifact["repository_uri"],
                     artifact["digest_hex"]),
                ).fetchall()
                link_counts: dict[str, int] = {}
                for link in links:
                    link_counts[link["link_status"]] = (
                        link_counts.get(link["link_status"], 0) + 1)

                ev_ver = conn.execute(
                    "SELECT status, trust_policy_digest, verified_at "
                    "FROM verification_records "
                    "WHERE evidence_id = ? AND artifact_id = ? "
                    "AND verification_kind = 'fixed-policy' "
                    "ORDER BY verified_at DESC, id DESC LIMIT 1",
                    (evidence_id, artifact["id"]),
                ).fetchone()
                art_ver = conn.execute(
                    "SELECT status, trust_policy_digest, verified_at "
                    "FROM verification_records "
                    "WHERE artifact_id = ? AND evidence_id IS NULL "
                    "AND verification_kind = 'fixed-policy' "
                    "ORDER BY verified_at DESC, id DESC LIMIT 1",
                    (artifact["id"],),
                ).fetchone()
                if ev_ver is not None:
                    chosen, scope = dict(ev_ver), "evidence"
                elif art_ver is not None:
                    chosen, scope = dict(art_ver), "artifact"
                else:
                    chosen, scope = None, None

                item = _build_provenance_item(
                    dict(row), valid.projection, chosen, scope, link_counts)
                result = {
                    "apiVersion": "crl.dev/slsa-provenance/v1",
                    "artifact": {
                        "id": artifact["id"],
                        "repositoryUri": artifact["repository_uri"],
                        "digest": f"sha256:{artifact['digest_hex']}",
                    },
                    "evidence": item,
                    "subjects": valid.projection.subjects,
                    "declaredProvenance": valid.projection.declared_provenance,
                    "correlations": {
                        "sourceLinks": [_build_provenance_source_link(l)
                                        for l in links],
                    },
                }
                self._json_response(200, result, body)
        except _HttpError:
            raise
        except Exception:
            raise _HttpError(503, "database_unavailable",
                             "could not query SLSA provenance detail")

    def _provenance_statement(self, evidence_id: str, body: bool) -> None:
        """GET/HEAD /api/v1/provenance/{evidenceId}/statement — raw bytes.

        Returns the original in-toto Statement bytes byte-for-byte identical
        to the object store (no re-serialization), after the full §9
        validation.  HEAD performs the same identity/integrity checks and
        returns the same headers with an empty body.  No Range, no content
        negotiation, no client-supplied storage URI or digest.
        """
        _validate_evidence_id(evidence_id)
        # No query parameters are accepted on the raw statement route.
        self._reject_unknown_query_params(frozenset())
        try:
            with database.open_connection(self.db_path) as conn:
                row = conn.execute(
                    "SELECT id, artifact_id, predicate_type, "
                    "discovery_method, status, statement_sha256, "
                    "statement_size_bytes, statement_storage_uri "
                    "FROM evidence_records WHERE id = ?",
                    (evidence_id,),
                ).fetchone()
                if not row or row["predicate_type"] != SLSA_PREDICATE:
                    raise _HttpError(404, "provenance_not_found",
                                     "SLSA provenance evidence not found")
                artifact = conn.execute(
                    "SELECT id, repository_uri, digest_hex "
                    "FROM artifacts WHERE id = ?",
                    (row["artifact_id"],),
                ).fetchone()
                if artifact is None:
                    raise _HttpError(404, "artifact_not_found",
                                     "artifact not found")

                store = _get_object_store(self)
                validation = validate_provenance_evidence_row(
                    dict(row), store,
                    ArtifactContext(
                        artifact_id=artifact["id"],
                        repository_uri=artifact["repository_uri"],
                        digest_hex=artifact["digest_hex"],
                    ),
                )
                if isinstance(validation, ProvenanceUnavailable):
                    raise _HttpError(503, "object_store_unavailable",
                                     "could not read SLSA provenance evidence")
                if isinstance(validation, ProvenanceInvalid):
                    raise _HttpError(500, "provenance_evidence_invalid",
                                     "no readable SLSA provenance evidence "
                                     "is available")

                # Re-read the validated object; do the full bounded read and
                # verification before any response header is sent so a failed
                # download can never produce a half-200 body.
                digest_hex = row["statement_sha256"]
                try:
                    data = store.get(digest_hex)
                except ValueError:
                    raise _HttpError(500, "provenance_evidence_invalid",
                                     "no readable SLSA provenance evidence "
                                     "is available")
                except OSError:
                    raise _HttpError(503, "object_store_unavailable",
                                     "could not read SLSA provenance evidence")
                if data is None or (
                        hashlib.sha256(data).hexdigest() != digest_hex):
                    raise _HttpError(500, "provenance_evidence_invalid",
                                     "no readable SLSA provenance evidence "
                                     "is available")
                self._send_statement_bytes(evidence_id, data, body)
        except _HttpError:
            raise
        except Exception:
            raise _HttpError(503, "database_unavailable",
                             "could not read SLSA provenance statement")

    # ---- provenance query-param helpers --------------------------------

    def _provenance_query_param(self, name: str, *, required: bool,
                                max_len: int) -> str | None:
        """Strict single-value query param reader for the Provenance API.

        Rejects missing (when required), duplicate, empty and oversized
        values as 400 — never 'first value wins' semantics.  ``keep_blank_values``
        is enabled so ``?param=`` is detected as an empty (bad) value.
        """
        if "?" not in self.path:
            if required:
                raise _HttpError(400, "bad_request",
                                 f"missing query parameter: {name}")
            return None
        qs = self.path.split("?", 1)[1]
        parsed = parse_qs(qs, keep_blank_values=True)
        values = parsed.get(name, [])
        if not values:
            if required:
                raise _HttpError(400, "bad_request",
                                 f"missing query parameter: {name}")
            return None
        if len(values) > 1:
            raise _HttpError(400, "bad_request",
                             f"duplicate query parameter: {name}")
        val = values[0]
        if not val:
            raise _HttpError(400, "bad_request",
                             f"empty query parameter: {name}")
        if len(val) > max_len:
            raise _HttpError(400, "bad_request",
                             f"query parameter too long: {name}")
        return val

    def _reject_unknown_query_params(self, allowed: frozenset[str]) -> None:
        if "?" not in self.path:
            return
        qs = self.path.split("?", 1)[1]
        parsed = parse_qs(qs, keep_blank_values=True)
        for key in parsed:
            if key not in allowed:
                raise _HttpError(400, "bad_request",
                                 f"unknown query parameter: {key}")

    def _send_statement_bytes(self, evidence_id: str, data: bytes,
                              body: bool) -> None:
        """Send the raw in-toto Statement bytes with the §8 fixed headers.

        All headers are derived only from the validated evidence ID and the
        actual object bytes — never from client input.  ``Cache-Control:
        no-store`` and ``X-Content-Type-Options: nosniff`` are added by the
        shared security headers.
        """
        sha256 = hashlib.sha256(data).hexdigest()
        self.send_response(200)
        self.send_header("Content-Type", "application/vnd.in-toto+json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("ETag", f'"sha256-{sha256}"')
        self.send_header("X-Content-SHA256", f"sha256:{sha256}")
        self.send_header(
            "Content-Disposition",
            f'attachment; filename="{evidence_id}.intoto.json"',
        )
        self._security_headers()
        self.end_headers()
        if body:
            self.wfile.write(data)

    # ---- trust artifacts (Slice 4) ----------------------------------------

    def _trust_artifacts(self, body: bool) -> None:
        """GET /api/v1/trust/artifacts"""
        try:
            with database.open_connection(self.db_path) as conn:
                repo = self._query_param("repository")
                digest = self._query_param("digest")
                status = self._query_param("status")
                limit_str = self._query_param("limit")

                limit = 100
                if limit_str is not None:
                    try:
                        limit = int(limit_str)
                    except ValueError:
                        raise _HttpError(400, "bad_request", "limit must be an integer")
                    if limit < 1 or limit > 200:
                        raise _HttpError(400, "bad_request", "limit must be 1-200")

                if status is not None and status not in (
                    "verified", "rejected", "execution_error",
                    "unverified", "no_evidence", "capability_missing",
                ):
                    raise _HttpError(400, "bad_request",
                                    f"invalid status filter: {status}")

                if digest is not None:
                    digest = _normalize_digest_query(digest)

                query = (
                    "SELECT ar.id, ar.repository_uri, ar.digest_hex, "
                    "oc.evidence_state, oc.referrers_capability, "
                    "oc.legacy_fallback_state "
                    "FROM artifacts ar "
                    "LEFT JOIN oci_discovery_checkpoints oc "
                    "ON oc.artifact_id = ar.id "
                    "WHERE ar.digest_algorithm = 'sha256' "
                )
                params: list[str] = []

                if repo is not None:
                    query += " AND ar.repository_uri LIKE ?"
                    params.append(f"%{repo}%")
                if digest is not None:
                    query += " AND ar.digest_hex = ?"
                    params.append(digest)
                if status is not None:
                    if status in ("verified", "rejected", "execution_error"):
                        # Filter by the LATEST fixed-policy verification.
                        # The latest row is determined on a single line
                        # (verified_at DESC, id DESC) via a window function —
                        # never by MAX(verified_at) stitching, which can pick
                        # both sides of a same-timestamp pair.
                        query += (
                            " AND ar.id IN ("
                            "  SELECT artifact_id FROM ("
                            "    SELECT artifact_id, status,"
                            "           ROW_NUMBER() OVER ("
                            "             PARTITION BY artifact_id"
                            "             ORDER BY verified_at DESC, id DESC"
                            "           ) AS rn"
                            "    FROM verification_records"
                            "    WHERE verification_kind = 'fixed-policy'"
                            "  ) WHERE rn = 1 AND status = ?"
                            ")"
                        )
                        params.append(status)
                    elif status == "unverified":
                        query += (
                            " AND ar.id NOT IN ("
                            "  SELECT artifact_id FROM verification_records"
                            "  WHERE verification_kind = 'fixed-policy'"
                            ")"
                        )
                    elif status == "no_evidence":
                        query += (
                            " AND (oc.evidence_state = 'no_evidence'"
                            " OR oc.evidence_state IS NULL)"
                        )
                    elif status == "capability_missing":
                        query += (
                            " AND oc.evidence_state = 'capability_missing'"
                        )

                query += " ORDER BY ar.id LIMIT ?"
                params.append(str(limit))

                rows = conn.execute(query, params).fetchall()

                artifact_ids = [r["id"] for r in rows]

                pred_counts: dict[str, dict[str, int]] = {}
                if artifact_ids:
                    placeholders = ",".join("?" for _ in artifact_ids)
                    pc_rows = conn.execute(
                        f"SELECT artifact_id, predicate_type, COUNT(*) as cnt "
                        f"FROM evidence_records "
                        f"WHERE artifact_id IN ({placeholders}) "
                        f"GROUP BY artifact_id, predicate_type",
                        artifact_ids,
                    ).fetchall()
                    for pc in pc_rows:
                        aid = pc["artifact_id"]
                        if aid not in pred_counts:
                            pred_counts[aid] = {}
                        pred_counts[aid][pc["predicate_type"]] = pc["cnt"]

                ver_map: dict[str, dict[str, Any]] = {}
                if artifact_ids:
                    placeholders = ",".join("?" for _ in artifact_ids)
                    ver_rows = conn.execute(
                        "SELECT artifact_id, status, trust_policy_digest, "
                        "verified_at FROM ("
                        "  SELECT artifact_id, status, trust_policy_digest, "
                        "         verified_at, "
                        "         ROW_NUMBER() OVER ("
                        "           PARTITION BY artifact_id "
                        "           ORDER BY verified_at DESC, id DESC"
                        "         ) AS rn "
                        "  FROM verification_records "
                        f"  WHERE artifact_id IN ({placeholders}) "
                        "    AND verification_kind = 'fixed-policy'"
                        ") WHERE rn = 1",
                        artifact_ids,
                    ).fetchall()
                    for vr in ver_rows:
                        aid = vr["artifact_id"]
                        if aid not in ver_map:
                            ver_map[aid] = {
                                "status": vr["status"],
                                "trustPolicyDigest": vr["trust_policy_digest"],
                                "verifiedAt": vr["verified_at"],
                            }

                # Fetch artifact origins (Phase A).
                origin_map: dict[str, dict[str, Any]] = {}
                if artifact_ids:
                    placeholders = ",".join("?" for _ in artifact_ids)
                    origin_rows = conn.execute(
                        f"SELECT artifact_id, origin_class, origin_reference_json, "
                        f"origin_verification_status, origin_verification_reason, "
                        f"observed_at "
                        f"FROM artifact_origins "
                        f"WHERE artifact_id IN ({placeholders})",
                        artifact_ids,
                    ).fetchall()
                    for or_ in origin_rows:
                        origin_map[or_["artifact_id"]] = _build_origin_response(or_)

        except _HttpError:
            raise
        except Exception:
            raise _HttpError(503, "database_unavailable",
                            "could not query trust artifacts")

        items = []
        for row in rows:
            aid = row["id"]
            ev_state = row["evidence_state"] or "unknown"
            ref_cap = row["referrers_capability"] or "unknown"
            leg_fb = row["legacy_fallback_state"] or "not_attempted"
            latest_ver = ver_map.get(aid)

            items.append({
                "artifactId": aid,
                "repositoryUri": row["repository_uri"],
                "digest": f"sha256:{row['digest_hex']}",
                "evidenceState": ev_state,
                "referrersCapability": ref_cap,
                "legacyFallbackState": leg_fb,
                "latestVerification": latest_ver,
                "predicateCounts": pred_counts.get(aid, {}),
                "activeIssueCount": 0,
                "origin": origin_map.get(aid),
            })

        result = {"items": items, "limit": limit}
        self._json_response(200, result, body)

    # ---- source-artifact-links (Link-B) ------------------------------------

    def _source_artifact_links(self, body: bool) -> None:
        """GET /api/v1/source-artifact-links — Link-B read-only query.

        Bidirectional Commit SHA ↔ OCI Digest association query over
        ``source_artifact_links``.  Both directions are supported:

        - ``?commit=<full-sha>`` → the OCI digests produced from that commit;
        - ``?digest=<full-hex>`` → the source commits that produced that digest.

        Relationships are never inferred from tags, commit prefixes,
        workflow names, or provider private IDs — only rows that Link-A
        derived from standard structured Evidence are returned.

        Optional filters: ``sourceRepositoryUri``, ``artifactRepositoryUri``,
        ``linkStatus`` (one of verified / not_verified / rejected /
        execution_error; when absent all four statuses are returned).
        """
        commit = self._query_param("commit")
        digest = self._query_param("digest")
        source_repo = self._query_param("sourceRepositoryUri")
        artifact_repo = self._query_param("artifactRepositoryUri")
        link_status = self._query_param("linkStatus")

        if commit is not None:
            commit = _validate_full_commit_sha(commit)
        if digest is not None:
            digest = _normalize_digest_query(digest)
        if source_repo is not None:
            source_repo = _normalize_source_repo_uri(source_repo)
        if artifact_repo is not None:
            artifact_repo = _normalize_artifact_repo_uri(artifact_repo)
        if link_status is not None and link_status not in _LINK_STATUS_VALUES:
            raise _HttpError(
                400, "bad_request",
                f"linkStatus must be one of: "
                f"{', '.join(sorted(_LINK_STATUS_VALUES))}")

        try:
            with database.open_connection(self.db_path) as conn:
                query = (
                    "SELECT id, source_repository_uri, commit_sha, "
                    "source_revision_id, artifact_id, artifact_repository_uri, "
                    "digest_hex, build_run_id, provider, external_run_id, "
                    "attempt, link_source, link_status, link_reason, "
                    "evidence_record_id, verification_record_id, observed_at, "
                    "last_seen_at, created_by_operation_id "
                    "FROM source_artifact_links WHERE 1=1"
                )
                params: list[str] = []
                if commit is not None:
                    query += " AND commit_sha = ?"
                    params.append(commit)
                if digest is not None:
                    query += " AND digest_hex = ?"
                    params.append(digest)
                if source_repo is not None:
                    query += " AND source_repository_uri = ?"
                    params.append(source_repo)
                if artifact_repo is not None:
                    query += " AND artifact_repository_uri = ?"
                    params.append(artifact_repo)
                if link_status is not None:
                    query += " AND link_status = ?"
                    params.append(link_status)
                query += " ORDER BY last_seen_at DESC, id DESC LIMIT 200"
                rows = conn.execute(query, params).fetchall()
        except _HttpError:
            raise
        except Exception:
            raise _HttpError(503, "database_unavailable",
                             "could not query source artifact links")

        links = [_source_artifact_link_dict(row) for row in rows]
        result = {
            "links": links,
            "limit": 200,
            "filter": {
                "commit": commit,
                "digest": digest,
                "sourceRepositoryUri": source_repo,
                "artifactRepositoryUri": artifact_repo,
                "linkStatus": link_status,
                "defaultStatuses": sorted(_LINK_STATUS_VALUES),
            },
        }
        self._json_response(200, result, body)

    # ---- artifact vulnerabilities (Phase 2) -------------------------------

    def _artifact_vulnerabilities(self, artifact_id: str, body: bool) -> None:
        """GET /api/v1/artifacts/{artifactId}/vulnerabilities

        Returns CVE-level vulnerability data from the in-toto
        Vulnerability Attestation stored in the object store.
        """
        if not artifact_id or len(artifact_id) > 128:
            raise _HttpError(400, "bad_request", "invalid artifact ID")
        if "/" in artifact_id or ".." in artifact_id:
            raise _HttpError(400, "bad_request", "invalid artifact ID")

        limit = 100
        offset = 0
        limit_str = self._query_param("limit")
        offset_str = self._query_param("offset")

        if limit_str is not None:
            try:
                limit = int(limit_str)
            except ValueError:
                raise _HttpError(400, "bad_request",
                                 "limit must be an integer")
            if limit < 1 or limit > 500:
                raise _HttpError(400, "bad_request",
                                 "limit must be 1-500")
        if offset_str is not None:
            try:
                offset = int(offset_str)
            except ValueError:
                raise _HttpError(400, "bad_request",
                                 "offset must be an integer")
            if offset < 0:
                raise _HttpError(400, "bad_request",
                                 "offset must be non-negative")

        try:
            with database.open_connection(self.db_path) as conn:
                # First verify the artifact exists and fetch its origin.
                art = conn.execute(
                    "SELECT id FROM artifacts WHERE id = ?",
                    (artifact_id,),
                ).fetchone()
                if not art:
                    raise _HttpError(404, "not_found",
                                     "artifact not found")

                # Fetch artifact origin (Phase A).
                origin_row = conn.execute(
                    "SELECT origin_class, origin_reference_json, "
                    "origin_verification_status, origin_verification_reason, "
                    "observed_at "
                    "FROM artifact_origins WHERE artifact_id = ?",
                    (artifact_id,),
                ).fetchone()

                # Find the vulnerability attestation evidence.
                ev = conn.execute(
                    "SELECT id, artifact_id, producer_id, producer_name, "
                    "producer_version, observed_at, status, discovery_method, "
                    "statement_storage_uri, statement_sha256 "
                    "FROM evidence_records "
                    "WHERE artifact_id = ? "
                    "AND predicate_type = ? "
                    "ORDER BY last_seen_at DESC, id DESC LIMIT 1",
                    (artifact_id,
                     "https://cosign.sigstore.dev/attestation/vuln/v1"),
                ).fetchone()

                if not ev:
                    # No vulnerability attestation — return empty list with origin (Phase A).
                    result: dict[str, Any] = {
                        "items": [], "limit": limit, "offset": offset, "total": 0,
                    }
                    if origin_row:
                        result["origin"] = _build_origin_response(origin_row)
                    self._json_response(200, result, body)
                    return

        except _HttpError:
            raise
        except Exception:
            raise _HttpError(503, "database_unavailable",
                             "could not query vulnerabilities")

        # Read the statement from the object store.
        try:
            store = _get_object_store(self)
            stmt = _read_evidence_statement(store, ev["statement_storage_uri"])
        except _HttpError:
            raise
        except Exception:
            raise _HttpError(503, "object_store_unavailable",
                             "could not read vulnerability statement")

        # Extract vulnerabilities from the predicate.
        all_vulns = _extract_vulnerabilities(stmt,
                                             ev["producer_id"],
                                             ev["producer_name"],
                                             ev["producer_version"],
                                             ev["observed_at"],
                                             ev["discovery_method"])

        total = len(all_vulns)
        # Apply offset/limit slicing.
        sliced = all_vulns[offset:offset + limit]

        result: dict[str, Any] = {
            "items": sliced,
            "limit": limit,
            "offset": offset,
            "total": total,
        }
        # Add origin if available (Phase A).
        if origin_row:
            result["origin"] = _build_origin_response(origin_row)
        self._json_response(200, result, body)

    # ---- artifact SBOM components (Phase 2) -------------------------------

    def _artifact_sbom_components(self, artifact_id: str, body: bool) -> None:
        """GET /api/v1/artifacts/{artifactId}/sbom/components

        Returns component-level SBOM data from the CycloneDX SBOM
        stored in the object store.

        Phase 2 semantics (CRL-SYFT-04): the newest-first CycloneDX evidence
        rows are scanned with a shared deterministic validator and the FIRST
        valid candidate is returned — a newer corrupt row never hides an older
        valid one, and a corrupt row is never interpreted as an empty SBOM.
        GET is strictly read-only: it never writes Data Quality Issues (the
        Worker's terminal isolation does that, CRL-SYFT-05).
        """
        if not artifact_id or len(artifact_id) > 128:
            raise _HttpError(400, "bad_request", "invalid artifact ID")
        if "/" in artifact_id or ".." in artifact_id:
            raise _HttpError(400, "bad_request", "invalid artifact ID")

        limit = 100
        offset = 0
        limit_str = self._query_param("limit")
        offset_str = self._query_param("offset")

        if limit_str is not None:
            try:
                limit = int(limit_str)
            except ValueError:
                raise _HttpError(400, "bad_request",
                                 "limit must be an integer")
            if limit < 1 or limit > 500:
                raise _HttpError(400, "bad_request",
                                 "limit must be 1-500")
        if offset_str is not None:
            try:
                offset = int(offset_str)
            except ValueError:
                raise _HttpError(400, "bad_request",
                                 "offset must be an integer")
            if offset < 0:
                raise _HttpError(400, "bad_request",
                                 "offset must be non-negative")

        from .sbom_validator import select_valid_sbom_evidence

        try:
            with database.open_connection(self.db_path) as conn:
                # First verify the artifact exists and fetch its origin.
                art = conn.execute(
                    "SELECT id FROM artifacts WHERE id = ?",
                    (artifact_id,),
                ).fetchone()
                if not art:
                    raise _HttpError(404, "not_found",
                                     "artifact not found")

                # Fetch artifact origin (Phase A).
                origin_row = conn.execute(
                    "SELECT origin_class, origin_reference_json, "
                    "origin_verification_status, origin_verification_reason, "
                    "observed_at "
                    "FROM artifact_origins WHERE artifact_id = ?",
                    (artifact_id,),
                ).fetchone()

                # Deterministic newest-first valid-evidence fallback
                # (CRL-SYFT-04).  The scan is bounded by the per-artifact
                # Evidence cap (50).
                store = _get_object_store(self)
                ev, status = select_valid_sbom_evidence(
                    conn, store, artifact_id, limit=50)

                if status == "empty":
                    # No CycloneDX Evidence row — 200 empty list.
                    result: dict[str, Any] = {
                        "items": [], "limit": limit, "offset": offset,
                        "total": 0,
                    }
                    if origin_row:
                        result["origin"] = _build_origin_response(origin_row)
                    self._json_response(200, result, body)
                    return
                if status == "unavailable":
                    raise _HttpError(503, "object_store_unavailable",
                                     "could not read SBOM statement")
                if status == "all_invalid":
                    # Evidence rows exist but every deterministic check failed
                    # — never a legitimate empty SBOM.
                    raise _HttpError(
                        500, "sbom_evidence_invalid",
                        "no valid CycloneDX SBOM evidence is available for "
                        "this artifact",
                    )
                root = ev["_validated_root"]
        except _HttpError:
            raise
        except Exception:
            raise _HttpError(503, "database_unavailable",
                             "could not query SBOM components")

        # Extract components from the validated CycloneDX document.
        components = root.get("components", [])
        all_components = _build_sbom_components(
            components,
            ev.get("producer_id"),
            ev.get("producer_name"),
            ev.get("producer_version"),
            ev.get("observed_at"),
        )

        total = len(all_components)
        # Apply offset/limit slicing.
        sliced = all_components[offset:offset + limit]

        result: dict[str, Any] = {
            "items": sliced,
            "limit": limit,
            "offset": offset,
            "total": total,
        }
        # Add origin if available (Phase A).
        if origin_row:
            result["origin"] = _build_origin_response(origin_row)
        self._json_response(200, result, body)

    def _artifact_operation_eligibility(self, artifact_id: str, body: bool) -> None:
        """GET/HEAD /api/v1/artifacts/{artifactId}/operation-eligibility

        Phase G5 — read-only server-authoritative snapshot of the Artifact's
        Evidence gaps and the five fixed evidence-completion Operation
        eligibility entries.  The eligibility calculator lives in
        ``crl.operation_eligibility``; the API never re-derives it and the
        frontend never copies it.

        Guarantees (contract §4):
        - no Admin Token required, no write to any table, no Operation
          created, no DQ/checkpoint update, no Harbor/Signer/Verifier/tool/
          network call;
        - the Artifact Repository/Digest come only from the Artifact row —
          query parameters can never override them;
        - illegal ID → 400, unknown Artifact → 404, broken DB/object
          projection → 503 (never faked as missing/eligible).
        """
        if not artifact_id or len(artifact_id) > 128:
            raise _HttpError(400, "bad_request", "invalid artifact ID")
        if "/" in artifact_id or ".." in artifact_id:
            raise _HttpError(400, "bad_request", "invalid artifact ID")

        from .operation_eligibility import (
            ArtifactNotFoundError,
            InvalidArtifactIdError,
            compute_artifact_eligibility,
        )

        try:
            with database.open_connection(self.db_path) as conn:
                payload = compute_artifact_eligibility(
                    conn, self.config, self.objects_dir, artifact_id,
                )
        except InvalidArtifactIdError:
            raise _HttpError(400, "bad_request", "invalid artifact ID")
        except ArtifactNotFoundError:
            raise _HttpError(404, "not_found", "artifact not found")
        except Exception:
            raise _HttpError(503, "database_unavailable",
                             "could not compute artifact eligibility")

        self._json_response(200, payload, body)

    def _artifact_upstream_origin_declarations(
        self, artifact_id: str, body: bool,
    ) -> None:
        """GET/HEAD /api/v1/artifacts/{artifactId}/upstream-origin-declarations

        External-Origin Phase 3 — read-only, bounded, append-only audit
        history of every verify-upstream declaration for one Artifact (design
        §9.5).  ``limit`` 1–100 (default 50), ``offset`` 0–10000, ordered by
        ``declared_at DESC, id DESC`` on the same row.  No Admin Token, no
        writes, no external calls.  Never returns a token realm, credential,
        auth header, raw error body or illegal input — only the validated
        declaration fields.
        """
        if not artifact_id or len(artifact_id) > 128:
            raise _HttpError(400, "bad_request", "invalid artifact ID")
        if "/" in artifact_id or ".." in artifact_id:
            raise _HttpError(400, "bad_request", "invalid artifact ID")

        limit = 50
        offset = 0
        limit_str = self._query_param("limit")
        offset_str = self._query_param("offset")
        if limit_str is not None:
            try:
                limit = int(limit_str)
            except ValueError:
                raise _HttpError(400, "bad_request", "limit must be an integer")
            if limit < 1 or limit > 100:
                raise _HttpError(400, "bad_request", "limit must be 1-100")
        if offset_str is not None:
            try:
                offset = int(offset_str)
            except ValueError:
                raise _HttpError(400, "bad_request", "offset must be an integer")
            if offset < 0 or offset > 10000:
                raise _HttpError(400, "bad_request", "offset must be 0-10000")

        try:
            with database.open_connection(self.db_path) as conn:
                art = conn.execute(
                    "SELECT id FROM artifacts WHERE id = ?",
                    (artifact_id,),
                ).fetchone()
                if not art:
                    raise _HttpError(404, "not_found", "artifact not found")
                total = conn.execute(
                    "SELECT COUNT(*) FROM upstream_origin_declarations "
                    "WHERE artifact_id = ?",
                    (artifact_id,),
                ).fetchone()[0]
                rows = conn.execute(
                    "SELECT id, upstream_id, source_registry, "
                    "source_repository, source_digest, declaration_method, "
                    "inference_method, actor_type, actor_id, "
                    "authentication_method, verification_status, "
                    "verification_reason, manifest_sha256, declared_at, "
                    "verified_at "
                    "FROM upstream_origin_declarations WHERE artifact_id = ? "
                    "ORDER BY declared_at DESC, id DESC LIMIT ? OFFSET ?",
                    (artifact_id, limit, offset),
                ).fetchall()
        except _HttpError:
            raise
        except Exception:
            raise _HttpError(503, "database_unavailable",
                             "could not query upstream origin declarations")

        items = [_build_upstream_declaration(r) for r in rows]
        self._json_response(200, {
            "items": items,
            "limit": limit,
            "offset": offset,
            "total": total,
        }, body)

    def _artifact_origin_paths(self, artifact_id: str, body: bool) -> None:
        """GET/HEAD /api/v1/artifacts/{artifactId}/origin-paths

        External-Origin Phase 6 — read-only, bounded Origin path history
        (design §10.1).  ``limit`` 1–100 (default 50), ``offset`` 0–10000,
        ordered by ``last_seen_at DESC, id DESC`` on the same row.  Every path
        status is returned (verified / rejected / execution_error / inactive)
        so the UI can show coexistence and demotions.  Never returns a PEM,
        raw Cosign stdout/stderr, Registry credential or complete malicious
        payload — only bounded, non-secret display fields.
        """
        if not artifact_id or len(artifact_id) > 128:
            raise _HttpError(400, "bad_request", "invalid artifact ID")
        if "/" in artifact_id or ".." in artifact_id:
            raise _HttpError(400, "bad_request", "invalid artifact ID")

        limit = 50
        offset = 0
        limit_str = self._query_param("limit")
        offset_str = self._query_param("offset")
        if limit_str is not None:
            try:
                limit = int(limit_str)
            except ValueError:
                raise _HttpError(400, "bad_request", "limit must be an integer")
            if limit < 1 or limit > 100:
                raise _HttpError(400, "bad_request", "limit must be 1-100")
        if offset_str is not None:
            try:
                offset = int(offset_str)
            except ValueError:
                raise _HttpError(400, "bad_request", "offset must be an integer")
            if offset < 0 or offset > 10000:
                raise _HttpError(400, "bad_request", "offset must be 0-10000")

        try:
            from .evidence_level import load_origin_path_history
            with database.open_connection(self.db_path) as conn:
                art = conn.execute(
                    "SELECT id FROM artifacts WHERE id = ?",
                    (artifact_id,),
                ).fetchone()
                if not art:
                    raise _HttpError(404, "not_found", "artifact not found")
                items, total = load_origin_path_history(
                    conn, artifact_id, limit=limit, offset=offset)
        except _HttpError:
            raise
        except Exception:
            raise _HttpError(503, "database_unavailable",
                             "could not query artifact origin paths")

        self._json_response(200, {
            "items": items,
            "limit": limit,
            "offset": offset,
            "total": total,
        }, body)

    def _trusted_vendors(self, body: bool) -> None:
        """GET/HEAD /api/v1/trusted-vendors

        External-Origin Phase 6 — read-only configured trusted-vendor summary
        (design §10.1).  Returns vendor ID, display name, key ID, public-key
        digest, algorithm OID, validity window and whether the key is currently
        active.  Never returns a PEM, credential or any write endpoint
        (POST/PUT/PATCH/DELETE are 405).  Empty ``trusted_vendors`` yields an
        empty list.
        """
        from .vendor_background import key_is_valid
        from datetime import datetime, timezone

        vendors: list[dict[str, Any]] = []
        now = datetime.now(timezone.utc)
        for vendor in _trusted_vendors_list(self.config):
            keys_out: list[dict[str, Any]] = []
            for key in vendor.get("keys", []):
                keys_out.append({
                    "keyId": key.get("key_id", "default"),
                    "publicKeySha256": key.get("public_key_sha256"),
                    "algorithm": key.get("algorithm"),
                    "notBefore": key.get("not_before"),
                    "notAfter": key.get("not_after"),
                    "active": key_is_valid(key, now),
                })
            keys_out.sort(key=lambda k: (k["keyId"], k["publicKeySha256"]))
            vendors.append({
                "id": vendor["id"],
                "displayName": vendor.get("display_name", ""),
                "keys": keys_out,
            })
        vendors.sort(key=lambda v: v["id"])
        self._json_response(200, {"vendors": vendors}, body)

    def _artifact_detail(self, artifact_id: str, body: bool) -> None:
        """GET/HEAD /api/v1/artifacts/{artifactId}

        External-Origin Phase 6 — read-only Artifact detail (design §10.1).
        Returns the full artifact facts plus the server-computed Evidence
        Level, the verified Origin paths and the primary vendor.  Never
        returns PEM, credentials, raw tool output or a Policy Allow.
        """
        if not artifact_id or len(artifact_id) > 128:
            raise _HttpError(400, "bad_request", "invalid artifact ID")
        if "/" in artifact_id or ".." in artifact_id:
            raise _HttpError(400, "bad_request", "invalid artifact ID")

        try:
            from .evidence_level import compute_evidence_snapshot
            with database.open_connection(self.db_path) as conn:
                art = conn.execute(
                    "SELECT ar.id, ar.repository_uri, ar.digest_algorithm, "
                    "       ar.digest_hex, ar.media_type, ar.artifact_kind, "
                    "       ar.platform_os, ar.platform_arch, ar.size_bytes, "
                    "       ar.last_seen_at, "
                    "       a.slug AS app_slug, a.display_name AS app_name "
                    "FROM artifacts ar "
                    "LEFT JOIN applications a ON a.id = ar.application_id "
                    "WHERE ar.id = ?",
                    (artifact_id,),
                ).fetchone()
                if not art:
                    raise _HttpError(404, "not_found", "artifact not found")

                display_names = _trusted_vendor_display_names(self.config)
                snapshot = compute_evidence_snapshot(
                    conn, artifact_id, display_names=display_names)

                origin_row = conn.execute(
                    "SELECT artifact_id, origin_class, origin_reference_json, "
                    "origin_verification_status, origin_verification_reason, "
                    "observed_at "
                    "FROM artifact_origins WHERE artifact_id = ?",
                    (artifact_id,),
                ).fetchone()
                origin = (_build_origin_response(origin_row)
                          if origin_row is not None else None)
                if origin is not None:
                    origin["verifiedPaths"] = snapshot["verifiedOriginPaths"]
                    origin["verifiedPathCount"] = snapshot["verifiedPathCount"]
                    origin["verifiedPathsTruncated"] = snapshot["verifiedPathsTruncated"]
                    origin["primaryVendor"] = snapshot["primaryVendor"]

                latest_decl = None
                decl_count = 0
                drow = conn.execute(
                    "SELECT artifact_id, id, upstream_id, "
                    "source_registry, source_repository, source_digest, "
                    "declaration_method, inference_method, actor_type, "
                    "actor_id, authentication_method, "
                    "verification_status, verification_reason, "
                    "manifest_sha256, declared_at, verified_at "
                    "FROM ("
                    "  SELECT artifact_id, id, upstream_id, "
                    "  source_registry, source_repository, source_digest, "
                    "  declaration_method, inference_method, actor_type, "
                    "  actor_id, authentication_method, "
                    "  verification_status, verification_reason, "
                    "  manifest_sha256, declared_at, verified_at, "
                    "  ROW_NUMBER() OVER (PARTITION BY artifact_id "
                    "    ORDER BY declared_at DESC, id DESC) AS rn "
                    "  FROM upstream_origin_declarations "
                    "  WHERE artifact_id = ?"
                    ") WHERE rn = 1",
                    (artifact_id,),
                ).fetchone()
                if drow is not None:
                    latest_decl = _build_upstream_declaration(drow)
                    decl_count = conn.execute(
                        "SELECT COUNT(*) AS n FROM upstream_origin_declarations "
                        "WHERE artifact_id = ?",
                        (artifact_id,),
                    ).fetchone()["n"]

                tag_rows = conn.execute(
                    "SELECT tag FROM artifact_tags WHERE artifact_id = ? "
                    "ORDER BY tag",
                    (artifact_id,),
                ).fetchall()
                tags = [r["tag"] for r in tag_rows]

                vuln = None
                ev_row = conn.execute(
                    "SELECT er.artifact_id, er.statement_storage_uri, "
                    "er.producer_id, er.producer_name, er.producer_version, "
                    "er.observed_at, er.discovery_method, "
                    "er.signature_profile, er.signature_identity "
                    "FROM evidence_records er "
                    "WHERE er.artifact_id = ? "
                    "AND er.predicate_type = 'https://cosign.sigstore.dev/attestation/vuln/v1' "
                    "AND er.status = 'verified' "
                    "AND er.last_seen_at = ("
                    "  SELECT MAX(last_seen_at) FROM evidence_records "
                    "  WHERE artifact_id = er.artifact_id "
                    "  AND predicate_type = 'https://cosign.sigstore.dev/attestation/vuln/v1' "
                    "  AND status = 'verified'"
                    ") LIMIT 1",
                    (artifact_id,),
                ).fetchone()
                if ev_row is not None:
                    store = _get_object_store(self)
                    try:
                        stmt = _read_evidence_statement(
                            store, ev_row["statement_storage_uri"])
                    except Exception:
                        stmt = None
                    if stmt:
                        cves = _extract_vulnerabilities(
                            stmt,
                            ev_row["producer_id"],
                            ev_row["producer_name"],
                            ev_row["producer_version"],
                            ev_row["observed_at"],
                            ev_row["discovery_method"],
                        )
                        total = len(cves)
                        critical = sum(1 for c in cves if c.get("severity") == "Critical")
                        high = sum(1 for c in cves if c.get("severity") == "High")
                        medium = sum(1 for c in cves if c.get("severity") == "Medium")
                        low = sum(1 for c in cves if c.get("severity") == "Low")
                        fixable = sum(1 for c in cves if c.get("fixable"))
                        top_severity = "None"
                        if cves:
                            for s in ("Critical", "High", "Medium", "Low"):
                                if any(c.get("severity") == s for c in cves):
                                    top_severity = s
                                    break
                        vuln = {
                            "scanStatus": "Success" if total > 0 else "NoEvidence",
                            "severity": top_severity,
                            "total": total,
                            "fixable": fixable,
                            "critical": critical,
                            "high": high,
                            "medium": medium,
                            "low": low,
                            "reportId": None,
                            "observedAt": ev_row["observed_at"],
                            "sourceProvider": "evidence",
                            "isEvidence": True,
                            "signatureProfile": ev_row["signature_profile"],
                            "signatureIdentity": ev_row["signature_identity"],
                        }

                acc_rows = conn.execute(
                    "SELECT accessory_digest, accessory_type, size_bytes, "
                    "observed_at FROM artifact_accessory_observations "
                    "WHERE parent_artifact_id = ?",
                    (artifact_id,),
                ).fetchall()
                accessories = [{
                    "digest": r["accessory_digest"],
                    "type": r["accessory_type"],
                    "sizeBytes": r["size_bytes"],
                    "observedAt": r["observed_at"],
                    "sourceProvider": "harbor",
                    "isEvidence": False,
                    "verified": False,
                } for r in acc_rows]

                crl_att = None
                cr = conn.execute(
                    "SELECT osr.artifact_id, osr.status, osr.signed_at, "
                    "osr.evidence_set_sha256, osr.evidence_manifest_sha256, "
                    "osr.verifier_record_id, osr.error_code, "
                    "o.id AS operation_id "
                    "FROM operation_signature_records osr "
                    "JOIN operations o ON o.id = osr.operation_id "
                    "WHERE osr.artifact_id = ? "
                    "  AND o.operation_type = 'attest-crl-observation' "
                    "ORDER BY osr.updated_at DESC, osr.id DESC LIMIT 1",
                    (artifact_id,),
                ).fetchone()
                if cr is not None:
                    crl_att = _build_crl_observation_attestation(cr)

                # Registry presence: compare this digest's last-seen snapshot
                # against the repository's most recent successful sync.
                # ``started_at`` is used (not finished_at) because
                # last_seen_at is stamped during the snapshot pull, which is
                # always at/after the run's start and before its finish.
                # Exact repository match (never a bare substring, which would
                # match ``.../cilium/cilium`` against the later
                # ``.../cilium/cilium-envoy`` sync).
                repo_sync_row = conn.execute(
                    "SELECT MAX(started_at) AS last_start "
                    "FROM sync_runs "
                    "WHERE collector = 'harbor' "
                    "  AND target_key LIKE ? "
                    "  AND status IN ('succeeded', 'succeeded_with_warnings')",
                    (f"%{art['repository_uri']}",),
                ).fetchone()
                registry_presence = _registry_presence(
                    art["last_seen_at"],
                    repo_sync_row["last_start"] if repo_sync_row else None,
                )
        except _HttpError:
            raise
        except Exception:
            raise _HttpError(503, "database_unavailable",
                             "could not query artifact detail")

        result = {
            "artifact": {
                "id": art["id"],
                "artifactId": art["id"],
                "repositoryUri": art["repository_uri"],
                "digest": f"{art['digest_algorithm']}:{art['digest_hex']}",
                "mediaType": art["media_type"],
                "artifactKind": art["artifact_kind"],
                "platformOs": art["platform_os"],
                "platformArch": art["platform_arch"],
                "sizeBytes": art["size_bytes"],
                "tags": tags,
                "sourceProvider": "harbor",
                "registryPresence": registry_presence,
                "application": {
                    "slug": art["app_slug"],
                    "displayName": art["app_name"],
                },
            },
            "origin": origin,
            "evidenceLevel": snapshot["evidenceLevel"],
            "promotionAllowed": snapshot["promotionAllowed"],
            "vendorSignerState": snapshot["vendorSignerState"],
            "verifiedOriginPaths": snapshot["verifiedOriginPaths"],
            "verifiedPathCount": snapshot["verifiedPathCount"],
            "verifiedPathsTruncated": snapshot["verifiedPathsTruncated"],
            "upstreamDeclaration": latest_decl,
            "upstreamDeclarationHistoryCount": decl_count,
            "vulnerability": vuln,
            "accessories": accessories,
            "crlObservationAttestation": crl_att,
        }
        self._json_response(200, result, body)

    def _scope_managed_repositories(self, body: bool) -> None:
        """GET /api/v1/scope/repositories — authoritative managed list.

        Read-only projection over the authoritative ``scope_repositories``
        table (v0.1 Slice 2).  Deterministic ordering by Repository URI.
        """
        from .scope_repositories import list_managed_repositories

        try:
            projection = list_managed_repositories(self.db_path)
        except Exception:
            raise _HttpError(503, "database_unavailable",
                             "could not query managed repositories")
        self._json_response(200, projection, body)

    def _scope_observed_repositories(self, body: bool) -> None:
        """GET /api/v1/scope/observed-repositories — observed + managed flag.

        Read-only projection over the rebuildable Harbor inventory
        (``harbor_repositories``) joined to the authoritative
        ``scope_repositories`` so the UI can distinguish only-observed from
        included repositories.  No observation fact table is created.
        """
        from .scope_repositories import list_observed_repositories

        try:
            projection = list_observed_repositories(self.db_path)
        except Exception:
            raise _HttpError(503, "database_unavailable",
                             "could not query observed repositories")
        self._json_response(200, projection, body)

    def _int_param(self, name: str, default: int, maximum: int) -> int:
        raw = self._query_param(name)
        if raw is None:
            return default
        if not raw.isascii() or not raw.isdigit():
            raise _HttpError(400, "bad_request",
                             f"query parameter must be a non-negative integer: {name}")
        value = int(raw, 10)
        if value > maximum:
            raise _HttpError(400, "bad_request",
                             f"query parameter exceeds maximum: {name}")
        return value

    # ---- query param helper -----------------------------------------------

    def _query_param(self, name: str) -> str | None:
        """Extract a single validated query parameter.

        Uses ``urllib.parse.parse_qs``, rejects duplicate params, and
        enforces a maximum value length.
        """
        if "?" not in self.path:
            return None
        qs = self.path.split("?", 1)[1]
        parsed = parse_qs(qs, keep_blank_values=False)
        values = parsed.get(name, [])
        if not values:
            return None
        if len(values) > 1:
            raise _HttpError(400, "bad_request",
                             f"duplicate query parameter: {name}")
        val = values[0]
        if len(val) > _MAX_QUERY_VALUE_LEN:
            raise _HttpError(400, "bad_request",
                             f"query parameter too long: {name}")
        return val

    # ---- static ---------------------------------------------------------

    def _static(self, name: str, body: bool) -> None:
        entry = _STATIC_FILES.get(name)
        if entry is None:
            raise _HttpError(404, "not_found",
                             "the requested path was not found")
        content_type, data = entry
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self._security_headers()
        self.end_headers()
        if body:
            self.wfile.write(data)

    # ---- method not allowed ---------------------------------------------

    def _method_not_allowed(self, method: str) -> None:
        try:
            path = self.path.split("?")[0].rstrip("/") or "/"
            allowed = _ALLOWED_METHODS.get(path, _FALLBACK_ALLOWED)
            self._http_error_response(
                _HttpError(405, "method_not_allowed",
                           f"{method} is not allowed for {path}",
                           headers={"Allow": ", ".join(sorted(allowed))})
            )
        except _HttpError as exc:
            self._http_error_response(exc)
        except Exception:
            self._internal_error()

    # ---- error helpers --------------------------------------------------

    def _not_found(self, body: bool) -> None:
        payload = _error_body("not_found", "the requested path was not found")
        self._json_response(404, None, body, raw=payload)

    def _internal_error(self) -> None:
        traceback.print_exc()
        payload = _error_body("internal_error", "an unexpected error occurred")
        self._json_response(500, None, True, raw=payload)

    def _http_error_response(self, exc, *, body: bool = True) -> None:
        """Render an _HttpError as a JSON response with security headers."""
        payload = _error_body(exc.code, exc.message)
        self.send_response(exc.status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        for hdr, val in (exc.headers or {}).items():
            self.send_header(hdr, val)
        self._security_headers()
        self.end_headers()
        if body:
            self.wfile.write(payload)

    # ---- response helpers -----------------------------------------------

    def _security_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; style-src 'self'; script-src 'self'",
        )

    def _json_response(self, status: int, obj: Any, body: bool,
                       *, raw: bytes | None = None) -> None:
        if raw is None:
            raw = _json_bytes(obj)
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self._security_headers()
        self.end_headers()
        if body:
            self.wfile.write(raw)


# ---------------------------------------------------------------------------
# Internal HTTP error — raised by handlers and caught in do_* methods.
# ---------------------------------------------------------------------------

class _HttpError(Exception):
    def __init__(self, status: int, code: str, message: str,
                 headers: dict[str, str] | None = None):
        self.status = status
        self.code = code
        self.message = message
        self.headers = headers or {}


def _safe_external_url_with_origin(raw: str | None,
                                   allowed_origins: list[str]) -> str | None:
    """Return *raw* only if it passes URL validity AND has an origin in
    *allowed_origins* (exact scheme://host:port match).

    This is stricter than ``_safe_external_url()`` and must be used for
    any external link that comes from provider data (web_url, html_url, etc.).
    """
    if not raw or not isinstance(raw, str):
        return None
    # Reject control characters.
    if any(ord(ch) < 0x20 for ch in raw):
        return None
    try:
        parsed = urlsplit(raw)
        port = parsed.port
    except ValueError:
        return None
    if parsed.scheme not in ("http", "https"):
        return None
    if parsed.username is not None or parsed.password is not None:
        return None
    if not parsed.hostname:
        return None
    if port is not None and (port < 1 or port > 65535):
        return None

    # Build origin and check against allowlist.
    origin = f"{parsed.scheme}://{parsed.hostname}"
    if port is not None:
        origin += f":{port}"
    for allowed in allowed_origins:
        if origin == allowed:
            return raw
    return None


def _provider_origins(provider: str, config: Config | None = None) -> list[str]:
    """Return the allowed origin(s) for a provider namespace.

    Uses the opaque server-configured source-to-origin mapping
    (``Config.configured_source_origins``) — Core never branches on
    ``provider == 'gitea'`` / ``provider == 'harbor'`` equality to decide
    external-link trust.  A namespace with no configured origin (or no config)
    yields an empty allowlist, so the cross-provider URL is rejected.
    """
    if config is None:
        return []
    origin = config.configured_source_origins().get(provider)
    return [origin] if origin else []


def _validate_full_commit_sha(value: str) -> str:
    """Validate a full commit SHA: 40 or 64 lowercase hex.

    Rejects prefixes, tags, refs, uppercase hex, and control characters.
    This matches migration 008's CHECK constraint
    ``length(commit_sha) IN (40,64)`` so that 64-byte Commit SHAs written
    by Link-A can be queried.  (``validate_commit_sha`` only accepts 40.)
    """
    if not isinstance(value, str) or not _COMMIT_SHA_40_64_RE.match(value):
        raise _HttpError(
            400, "bad_request",
            "commit SHA must be 40 or 64 lowercase hex characters")
    return value


# A sha256 digest query value: bare 64 lowercase hex, or prefixed.
_DIGEST_BARE_RE = re.compile(r"^[0-9a-f]{64}$")
_DIGEST_PREFIXED_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


def _normalize_digest_query(value: str) -> str:
    """Normalise a digest query parameter to bare 64 lowercase hex.

    Phase 0 contract: accepts both ``<64 lowercase hex>`` and
    ``sha256:<64 lowercase hex>`` and normalises internally to bare hex so
    the SQLite index (``digest_hex``) can be filtered exactly.  Any other
    value is a 400 ``bad_request``.
    """
    if not isinstance(value, str):
        raise _HttpError(400, "bad_request", "digest must be sha256 hex")
    if _DIGEST_BARE_RE.match(value):
        return value
    if _DIGEST_PREFIXED_RE.match(value):
        return value[len("sha256:"):]
    raise _HttpError(400, "bad_request", "digest must be sha256 hex")


# Evidence ID used by the SLSA Provenance read-only API.  Platform IDs are
# ``ev-<64hex>``; the regex below also guarantees the value is safe to embed
# verbatim in a ``Content-Disposition`` filename (no quotes / CRLF / path).
_EVIDENCE_ID_RE = re.compile(r"^[A-Za-z0-9._-]+$")


def _validate_evidence_id(evidence_id: str) -> None:
    if not evidence_id or len(evidence_id) > 128:
        raise _HttpError(400, "bad_request", "invalid evidence ID")
    if "/" in evidence_id or ".." in evidence_id:
        raise _HttpError(400, "bad_request", "invalid evidence ID")
    if _EVIDENCE_ID_RE.match(evidence_id) is None:
        raise _HttpError(400, "bad_request", "invalid evidence ID")


def _normalize_provenance_repository_uri(value: str) -> str:
    """Validate a Provenance ``repositoryUri`` query parameter.

    Applies only the existing, unambiguous OCI Repository URI normalization
    (``parse_canonical_oci_repository_uri``); no case-folding of the path, no
    path-segment removal, no Tag resolution, no network redirects.  Tags and
    digests are additionally rejected because canonical OCI repository path
    segments never contain ``:``.
    """
    if not isinstance(value, str) or not value:
        raise _HttpError(400, "bad_request",
                         "repositoryUri must not be empty")
    if len(value) > _PROVENANCE_REPO_URI_MAX:
        raise _HttpError(400, "bad_request", "repositoryUri is too long")
    if any(ord(ch) < 0x20 for ch in value):
        raise _HttpError(400, "bad_request",
                         "repositoryUri contains control characters")
    try:
        canonical = _parse_oci_uri(value)
    except ValueError as exc:
        raise _HttpError(400, "bad_request", f"invalid repositoryUri: {exc}")
    # Reject a Tag/Digest smuggled into the canonical path: OCI repository
    # path segments never contain a colon.
    path = canonical[len("oci://"):]
    sep = path.find("/")
    rel = path[sep + 1:] if sep != -1 else ""
    if ":" in rel:
        raise _HttpError(400, "bad_request",
                         "repositoryUri must not contain a tag or digest")
    return canonical


def _build_provenance_item(
    ev_row: dict[str, Any],
    projection: Any,
    chosen_ver: dict[str, Any] | None,
    scope: str | None,
    link_counts: dict[str, int],
) -> dict[str, Any]:
    """Build one collection/detail Provenance item (shared schema)."""
    summary = summarize_provenance(projection)
    verification = {
        "scope": scope,
        "status": chosen_ver["status"] if chosen_ver else None,
        "trustPolicyDigest": (
            chosen_ver["trust_policy_digest"] if chosen_ver else None),
        "verifiedAt": chosen_ver["verified_at"] if chosen_ver else None,
    }
    evidence_id = ev_row["id"]
    return {
        "evidenceId": evidence_id,
        "predicateType": ev_row["predicate_type"],
        "predicateMajorVersion": 1,
        "producer": {
            "id": ev_row["producer_id"],
            "name": ev_row["producer_name"],
            "version": ev_row["producer_version"],
        },
        "summary": summary,
        "evidenceStatus": ev_row["status"],
        "signature": {
            "profile": ev_row["signature_profile"],
            "identity": ev_row["signature_identity"],
        },
        "verification": verification,
        "sourceLinkSummary": {
            "verified": link_counts.get("verified", 0),
            "notVerified": link_counts.get("not_verified", 0),
            "rejected": link_counts.get("rejected", 0),
            "executionError": link_counts.get("execution_error", 0),
        },
        "statement": {
            "sha256": f"sha256:{ev_row['statement_sha256']}",
            "sizeBytes": ev_row["statement_size_bytes"],
            "mediaType": ev_row["statement_media_type"],
        },
        "discoveryMethod": ev_row["discovery_method"],
        "observedAt": ev_row["observed_at"],
        "lastSeenAt": ev_row["last_seen_at"],
        "links": {
            "self": f"/api/v1/provenance/{evidence_id}",
            "statement": f"/api/v1/provenance/{evidence_id}/statement",
        },
    }


def _build_provenance_source_link(link: Any) -> dict[str, Any]:
    """Build a detail ``correlations.sourceLinks`` entry from a DB row."""
    return {
        "id": link["id"],
        "sourceRepositoryUri": link["source_repository_uri"],
        "commitSha": link["commit_sha"],
        "buildRunId": link["build_run_id"],
        "provider": link["provider"],
        "externalRunId": link["external_run_id"],
        "attempt": link["attempt"],
        "source": link["link_source"],
        "status": link["link_status"],
        "reason": link["link_reason"],
        "verificationRecordId": link["verification_record_id"],
        "observedAt": link["observed_at"],
        "lastSeenAt": link["last_seen_at"],
    }





def _normalize_source_repo_uri(value: str) -> str:
    """Validate a Git source repository URI (http/https, no userinfo).

    Rejects control characters, empty values, non-http(s) schemes,
    userinfo, query strings, and fragments.
    """
    stripped = value.strip()
    if not stripped:
        raise _HttpError(400, "bad_request",
                         "sourceRepositoryUri must not be empty")
    if len(stripped) > _MAX_QUERY_VALUE_LEN:
        raise _HttpError(400, "bad_request",
                         "sourceRepositoryUri is too long")
    if any(ord(ch) < 0x20 for ch in stripped):
        raise _HttpError(400, "bad_request",
                         "sourceRepositoryUri contains control characters")
    try:
        parsed = urlsplit(stripped)
    except ValueError:
        raise _HttpError(400, "bad_request",
                         "sourceRepositoryUri is not a valid URI")
    if parsed.scheme not in ("http", "https"):
        raise _HttpError(400, "bad_request",
                         "sourceRepositoryUri scheme must be http or https")
    if parsed.username is not None or parsed.password is not None:
        raise _HttpError(400, "bad_request",
                         "sourceRepositoryUri must not contain userinfo")
    if not parsed.hostname:
        raise _HttpError(400, "bad_request",
                         "sourceRepositoryUri must include a hostname")
    if parsed.query:
        raise _HttpError(400, "bad_request",
                         "sourceRepositoryUri must not contain a query string")
    if parsed.fragment:
        raise _HttpError(400, "bad_request",
                         "sourceRepositoryUri must not contain a fragment")
    return stripped


def _normalize_artifact_repo_uri(value: str) -> str:
    """Validate an OCI artifact repository URI (oci://authority/name...).

    Rejects control characters, non-oci schemes, userinfo, query strings,
    and fragments.
    """
    stripped = value.strip()
    if not stripped:
        raise _HttpError(400, "bad_request",
                         "artifactRepositoryUri must not be empty")
    if len(stripped) > _MAX_QUERY_VALUE_LEN:
        raise _HttpError(400, "bad_request",
                         "artifactRepositoryUri is too long")
    if any(ord(ch) < 0x20 for ch in stripped):
        raise _HttpError(400, "bad_request",
                         "artifactRepositoryUri contains control characters")
    try:
        parsed = urlsplit(stripped)
    except ValueError:
        raise _HttpError(400, "bad_request",
                         "artifactRepositoryUri is not a valid URI")
    if parsed.scheme != "oci":
        raise _HttpError(400, "bad_request",
                         "artifactRepositoryUri scheme must be oci")
    if parsed.username is not None or parsed.password is not None:
        raise _HttpError(400, "bad_request",
                         "artifactRepositoryUri must not contain userinfo")
    if not parsed.hostname:
        raise _HttpError(400, "bad_request",
                         "artifactRepositoryUri must include a hostname")
    if parsed.query:
        raise _HttpError(400, "bad_request",
                         "artifactRepositoryUri must not contain a query string")
    if parsed.fragment:
        raise _HttpError(400, "bad_request",
                         "artifactRepositoryUri must not contain a fragment")
    return stripped


def _source_artifact_link_dict(row: Any) -> dict[str, Any]:
    """Build a display-ready source_artifact_links object from a DB row."""
    return {
        "id": row["id"],
        "sourceRepositoryUri": row["source_repository_uri"],
        "commitSha": row["commit_sha"],
        "sourceRevisionId": row["source_revision_id"],
        "artifactId": row["artifact_id"],
        "artifactRepositoryUri": row["artifact_repository_uri"],
        "digestHex": row["digest_hex"],
        "buildRunId": row["build_run_id"],
        "provider": row["provider"],
        "externalRunId": row["external_run_id"],
        "attempt": row["attempt"],
        "linkSource": row["link_source"],
        "linkStatus": row["link_status"],
        "linkReason": row["link_reason"],
        "evidenceRecordId": row["evidence_record_id"],
        "verificationRecordId": row["verification_record_id"],
        "observedAt": row["observed_at"],
        "lastSeenAt": row["last_seen_at"],
    }


def _never_run_target(ct, dq_map, run_info, key):
    return {
        "collector": ct["collector"],
        "targetKey": ct["targetKey"],
        "status": "never_run",
        "lastAttemptAt": None,
        "lastSuccessAt": None,
        "lastError": None,
        "activeIssues": dq_map.get(key, 0),
        "totalRuns": run_info.get("totalRuns", 0),
        "runningRuns": run_info.get("running", 0),
    }


def _split_tags(tags_str: str | None) -> list[str]:
    """Split GROUP_CONCAT result into a list, filtering empties."""
    if not tags_str:
        return []
    return [t.strip() for t in tags_str.split(",") if t.strip()]


def _registry_presence(
    last_seen_at: str | None,
    last_sync_started_at: str | None,
) -> str:
    """Classify whether an artifact digest is still present in Harbor.

    Delegates to the shared classifier (crl.registry_presence) so the API and
    the Artifact Evidence Batch planner share one implementation.  See
    ``crl/registry_presence.py`` for the exact classification rules.
    """
    from .registry_presence import registry_presence

    return registry_presence(last_seen_at, last_sync_started_at)


def _build_crl_observation_attestation(row: Any) -> dict[str, Any]:
    """Build a safe, display-ready CRL Observation Attestation summary.

    This is a read-only audit projection from ``operation_signature_records``
    for an ``attest-crl-observation`` operation.  It reports the signature and
    post-sign verification status only — it must never be labelled as a Policy
    Allow, Trusted promotion, or Candidate/Trusted/Quarantine transition.
    """
    error_obj = None
    if row["status"] in ("rejected", "execution_error",
                         "verification_failed_after_sign"):
        error_obj = {
            "code": row["error_code"] or "signature_status",
            "message": _crl_observation_attestation_status_copy(row["status"]),
        }
    return {
        "latestStatus": row["status"],
        "latestOperationId": row["operation_id"],
        "evidenceSetSha256": row["evidence_set_sha256"],
        "evidenceManifestSha256": row["evidence_manifest_sha256"],
        "signedAt": row["signed_at"],
        "verifierRecordId": row["verifier_record_id"],
        "error": error_obj,
    }


def _crl_observation_attestation_status_copy(status: str) -> str:
    """Fixed, safe copy for a CRL observation attestation status.

    None of these strings imply Policy Allow, Trusted, or Candidate promotion.
    """
    _copy = {
        "signing_requested": "Signing requested",
        "signed": "Signed by the independent signer",
        "already_signed": "Already signed; verifier re-confirmed",
        "rejected": "Rejected by the independent signer",
        "execution_error": "Signer could not execute; no trust decision",
        "verified_after_sign": "Signed and verified by the fixed trust policy",
        "verification_failed_after_sign": (
            "Signed, but rejected or errored by the fixed trust policy"
        ),
    }
    return _copy.get(status, status or "Unknown")


def _build_origin_response(origin_row: Any) -> dict[str, Any]:
    """Build a safe, display-ready origin object from a DB row.

    The origin_reference_json is parsed and a safe summary is extracted —
    never exposing the raw JSON directly to the UI.

    Link-C: when the origin reference was derived from a trusted
    ``source_artifact_links`` row, a structured ``sourceLink`` summary
    (sourceRepositoryUri / commitSha / linkSource / linkStatus /
    evidenceRecordId / verificationRecordId) is attached so callers can
    distinguish a verified platform-built provenance from other classes.
    """
    import json as _json

    ref_raw = origin_row["origin_reference_json"]
    try:
        ref = _json.loads(ref_raw) if isinstance(ref_raw, str) else ref_raw
    except Exception:
        ref = {}
    if not isinstance(ref, dict):
        ref = {}

    # Build a safe, human-readable summary of the reference.
    summary_parts: list[str] = []
    if ref.get("source_repository_uri"):
        summary_parts.append(ref["source_repository_uri"])
    if ref.get("commit_sha"):
        summary_parts.append(ref["commit_sha"][:12] + "…")
    if ref.get("build_run_id"):
        summary_parts.append(f"run #{ref['build_run_id']}")
    if ref.get("workflow_name"):
        summary_parts.append(ref["workflow_name"])
    if ref.get("reason"):
        summary_parts.append(ref["reason"])
    summary_text = " · ".join(summary_parts) if summary_parts else ref_raw[:128]

    # Link-C: structured verified source-link summary, when present.  Only
    # fields that came out of the trusted source_artifact_links row are
    # echoed; nothing is inferred from tags / prefixes / workflow names.
    source_link = None
    if ref.get("source_repository_uri") and ref.get("commit_sha"):
        source_link = {
            "sourceRepositoryUri": ref["source_repository_uri"],
            "commitSha": ref["commit_sha"],
            "linkSource": ref.get("link_source"),
            "linkStatus": ref.get("link_status"),
            "sourceRevisionId": ref.get("source_revision_id"),
            "buildRunId": ref.get("build_run_id"),
            "evidenceRecordId": ref.get("evidence_record_id"),
            "verificationRecordId": ref.get("verification_record_id"),
        }

    return {
        "originClass": origin_row["origin_class"],
        "originVerificationStatus": origin_row["origin_verification_status"],
        "originVerificationReason": origin_row["origin_verification_reason"],
        "originVerification": {
            "status": origin_row["origin_verification_status"],
            "reason": origin_row["origin_verification_reason"],
        },
        "originReference": ref,
        "referenceSummary": summary_text,
        "observedAt": origin_row["observed_at"],
        "sourceLink": source_link,
    }


def _build_upstream_declaration(row: sqlite3.Row) -> dict[str, Any]:
    """Build the safe, display-ready upstream declaration audit object.

    External-Origin Phase 3 (design §9.5): exposes only validated, non-secret
    fields — the final declared registry/repository/digest, the server-derived
    declaration method, the shared-token actor identity and the verification
    outcome.  Never returns a token realm, credential, auth header or raw
    error body.
    """
    return {
        "id": row["id"],
        "upstreamId": row["upstream_id"],
        "sourceRegistry": row["source_registry"],
        "sourceRepository": row["source_repository"],
        "sourceDigest": row["source_digest"],
        "declarationMethod": row["declaration_method"],
        "inferenceMethod": row["inference_method"],
        "actor": {
            "type": row["actor_type"],
            "id": row["actor_id"],
            "authenticationMethod": row["authentication_method"],
        },
        "verificationStatus": row["verification_status"],
        "verificationReason": row["verification_reason"],
        "manifestSha256": row["manifest_sha256"],
        "declaredAt": row["declared_at"],
        "verifiedAt": row["verified_at"],
    }


def _predicate_short_name(predicate_type: str) -> str:
    """Return a human-readable short name for a predicate type URI."""
    _labels = {
        "https://cyclonedx.org/bom": "CycloneDX SBOM",
        "https://slsa.dev/provenance/v1": "SLSA Provenance v1",
        "https://cosign.sigstore.dev/attestation/vuln/v1": "Vulnerability",
        "https://cyberresilience.local/attestations/evidence-manifest/v1": "Evidence Manifest",
    }
    return _labels.get(predicate_type, predicate_type)


def _build_crl_observation(row: sqlite3.Row) -> dict[str, Any] | None:
    """Build the CRL Observation audit object for an evidence record.

    Returns ``None`` for rows that are not CRL Observations (the ``crl_*``
    audit columns are all NULL).  For Phase D evidence, returns a structured
    object carrying the scanner tool identity, vulnerability DB reference,
    non-secret config digest and scan time range.
    """
    crl_fields = (
        row["crl_tool_name"], row["crl_tool_version"], row["crl_vuln_db_version"],
        row["crl_scan_db_ref"], row["crl_config_digest"],
        row["crl_started_at"], row["crl_finished_at"],
    )
    if all(v is None for v in crl_fields):
        return None
    return {
        "toolName": row["crl_tool_name"],
        "toolVersion": row["crl_tool_version"],
        "vulnDbVersion": row["crl_vuln_db_version"],
        "scanDbRef": row["crl_scan_db_ref"],
        "configDigest": row["crl_config_digest"],
        "startedAt": row["crl_started_at"],
        "finishedAt": row["crl_finished_at"],
    }


# ---------------------------------------------------------------------------
# Phase 2 helpers — object store access and evidence statement extraction
# ---------------------------------------------------------------------------

# Maximum in-toto statement size for Phase 2 endpoint reading.
_MAX_VULN_STATEMENT_BYTES = 16_777_216       # 16 MiB
_MAX_SBOM_STATEMENT_BYTES = 16_777_216       # 16 MiB

# Storage URI prefix for the object store.
_STORAGE_URI_PREFIX = "objects://sha256/"


def _get_object_store(handler) -> ObjectStore:
    """Return an ObjectStore instance for the handler's data directory."""
    return ObjectStore(handler.objects_dir)


def _read_evidence_statement(
    store: ObjectStore,
    storage_uri: str,
) -> dict:
    """Read and parse an in-toto statement from the object store.

    Args:
        store: The ObjectStore instance.
        storage_uri: Storage URI in the format ``objects://sha256/<hex>``.

    Returns:
        The parsed in-toto statement as a dict.

    Raises:
        _HttpError: If the URI format is invalid, the object is not found,
                    or the content is not valid JSON.
    """
    if not storage_uri.startswith(_STORAGE_URI_PREFIX):
        raise _HttpError(500, "invalid_storage_uri",
                         "statement storage URI has unexpected format")

    # Extract the hex digest from the URI.
    relative = storage_uri[len(_STORAGE_URI_PREFIX):]
    # relative is <first-two>/<remaining-hex>
    parts = relative.split("/")
    if len(parts) != 2:
        raise _HttpError(500, "invalid_storage_uri",
                         "statement storage URI has unexpected format")

    digest_hex = parts[0] + parts[1]

    # Validate digest hex format.
    if len(digest_hex) != 64 or not all(c in "0123456789abcdef" for c in digest_hex):
        raise _HttpError(500, "invalid_storage_uri",
                         "statement storage URI contains invalid digest")

    data = store.get(digest_hex)
    if data is None:
        raise _HttpError(500, "object_not_found",
                         "evidence statement object not found in object store")

    try:
        # The object may be a DSSE envelope or a raw in-toto statement.
        root = json.loads(data.decode("utf-8"))
        if not isinstance(root, dict):
            raise ValueError("statement must be a JSON object")
    except (json.JSONDecodeError, UnicodeDecodeError, ValueError) as exc:
        raise _HttpError(500, "invalid_statement",
                         f"evidence statement is not valid JSON: {exc}")

    # Unwrap DSSE envelope if present.
    if "payloadType" in root and "payload" in root:
        import base64
        payload_b64 = root.get("payload")
        if not payload_b64 or not isinstance(payload_b64, str):
            raise _HttpError(500, "invalid_statement",
                             "DSSE envelope missing payload")
        try:
            payload_bytes = base64.b64decode(payload_b64)
            root = json.loads(payload_bytes.decode("utf-8"))
            if not isinstance(root, dict):
                raise ValueError("decoded payload must be a JSON object")
        except (json.JSONDecodeError, UnicodeDecodeError, ValueError) as exc:
            raise _HttpError(500, "invalid_statement",
                             f"invalid DSSE payload: {exc}")

    return root


# ---- Severity ordering ---------------------------------------------------

_SEVERITY_ORDER: dict[str, int] = {
    "Critical": 0,
    "High": 1,
    "Medium": 2,
    "Low": 3,
    "Unknown": 4,
}


def _severity_sort_key(vuln: dict) -> int:
    return _SEVERITY_ORDER.get(vuln.get("severity", "Unknown"), 4)


# ---- Vulnerability extraction --------------------------------------------


def _extract_vulnerabilities(
    statement: dict,
    producer_id: str,
    producer_name: str | None,
    producer_version: str | None,
    observed_at: str,
    discovery_method: str | None = None,
) -> list[dict]:
    """Extract CVE entries from a Vulnerability Attestation.

    Handles the ``https://cosign.sigstore.dev/attestation/vuln/v1``
    predicate format.  The ``predicate.scanner.result`` field (if present)
    contains a dict with CVE IDs as keys.  Falls back to parsing raw Trivy
    JSON (``Results[].Vulnerabilities[]``) when the CVE dict is absent.

    For ``discovery_method='crl_observation'`` (Phase D) the stored statement
    IS the raw Trivy JSON report itself (not an in-toto wrapper), so the
    top-level ``Results[].Vulnerabilities[]`` is parsed directly.

    Returns an empty list when no vulnerability data is present.
    """
    # Phase D: the raw Trivy report is the whole stored statement.
    if discovery_method == "crl_observation":
        if not isinstance(statement, dict):
            return []
        return _build_vuln_entries(
            _extract_from_trivy_json(statement),
            producer_id, producer_name, producer_version, observed_at,
        )

    predicate = statement.get("predicate", {})
    if not isinstance(predicate, dict):
        return []

    scanner = predicate.get("scanner", {})
    if not isinstance(scanner, dict):
        scanner = {}

    result = scanner.get("result")
    if not isinstance(result, dict):
        return []

    vulns_raw: list[dict] = []

    # Detect whether scanner.result is the expected CVE dict
    # ({CVE-ID: {severity, package, ...}}) or a raw Trivy JSON blob
    # ({Results: [{Vulnerabilities: [...]}]}).
    if "Results" in result and isinstance(result.get("Results"), list):
        # Raw Trivy JSON format — extract from Results[].Vulnerabilities[].
        vulns_raw = _extract_from_trivy_json(result)
    else:
        # CVE dict format — keys are CVE IDs, values are vulnerability objects.
        for cve_id, cve_data in result.items():
            if not isinstance(cve_data, dict):
                continue
            # Treat the whole entry as a CVE dict item.
            vulns_raw.append({"cveId": cve_id, "data": cve_data})

    return _build_vuln_entries(
        vulns_raw, producer_id, producer_name, producer_version, observed_at,
    )


def _build_vuln_entries(
    vulns_raw: list[dict],
    producer_id: str,
    producer_name: str | None,
    producer_version: str | None,
    observed_at: str,
) -> list[dict]:
    """Build the API vulnerability entries from raw CVE dict items."""
    vulns: list[dict] = []
    for raw in vulns_raw:
        cve_data = raw.get("data", {})
        if not isinstance(cve_data, dict):
            continue

        severity = cve_data.get("severity", "UNKNOWN")
        # Normalize severity to PascalCase.
        severity = severity.strip().title() if isinstance(severity, str) else "Unknown"
        if severity not in _SEVERITY_ORDER:
            severity = "Unknown"

        pkg = cve_data.get("package", {})
        pkg_name = ""
        installed = ""
        fixed = None
        fixable = False
        if isinstance(pkg, dict):
            pkg_name = str(pkg.get("name", ""))
            installed = str(pkg.get("installedVersion", ""))
            fv = pkg.get("fixedVersion")
            if fv and isinstance(fv, str):
                fixed = fv
                fixable = True

        ecosystem = str(pkg.get("ecosystem", "")) if isinstance(pkg, dict) and pkg.get("ecosystem") else None
        target = str(pkg.get("target", "")) if isinstance(pkg, dict) and pkg.get("target") else None

        vulns.append({
            "id": str(raw.get("cveId", "")),
            "severity": severity,
            "packageName": pkg_name or None,
            "installedVersion": installed or None,
            "fixedVersion": fixed,
            "fixable": fixable,
            "target": target or None,
            "ecosystem": ecosystem or None,
            "sourceType": "trivy-attestation",
            "producerId": producer_id or None,
            "producer": {
                "id": producer_id or None,
                "name": producer_name,
                "version": producer_version,
            },
            "observedAt": observed_at,
        })

    # Sort by severity (Critical first).
    vulns.sort(key=_severity_sort_key)
    return vulns


def _extract_from_trivy_json(trivy_json: dict) -> list[dict]:
    """Extract vulnerabilities from raw Trivy JSON output.

    Trivy's ``Results[].Vulnerabilities[]`` is a flat list of CVE entry
    objects.  This converts each into the internal CVE dict format.
    """
    entries: list[dict] = []
    for result_entry in trivy_json.get("Results", []) or []:
        if not isinstance(result_entry, dict):
            continue
        result_type = result_entry.get("Type", "")
        target = result_entry.get("Target")
        for vuln in result_entry.get("Vulnerabilities", []) or []:
            if not isinstance(vuln, dict):
                continue
            cve_id = vuln.get("VulnerabilityID")
            if not cve_id:
                continue

            # Extract ecosystem from PURL or fall back to the result Type.
            ecosystem = None
            pkg_id = vuln.get("PkgIdentifier", {})
            if isinstance(pkg_id, dict):
                purl = pkg_id.get("PURL", "")
                if purl and isinstance(purl, str) and ":" in purl:
                    purl_type = purl.split(":", 1)[1]
                    ecosystem = purl_type.split("/", 1)[0] if "/" in purl_type else purl_type
            if not ecosystem and result_type:
                ecosystem = result_type

            entries.append({
                "cveId": str(cve_id),
                "data": {
                    "severity": vuln.get("Severity", "UNKNOWN"),
                    "package": {
                        "name": vuln.get("PkgName", ""),
                        "installedVersion": vuln.get("InstalledVersion", ""),
                        "fixedVersion": (
                            vuln.get("FixedVersion") if (vuln.get("FixedVersion") and isinstance(vuln.get("FixedVersion"), str) and vuln["FixedVersion"].strip())
                            else None
                        ),
                        "ecosystem": ecosystem,
                        "target": target if isinstance(target, str) else None,
                    },
                },
            })
    return entries


# ---- SBOM component extraction --------------------------------------------


def _extract_sbom_components(
    statement: dict,
    producer_id: str,
    producer_name: str | None,
    producer_version: str | None,
    observed_at: str,
    discovery_method: str | None = None,
) -> list[dict]:
    """Extract component entries from a CycloneDX SBOM.

    Reads from ``predicate.components[]`` and flattens each CycloneDX
    component into the Phase 2 API format.  License expressions are
    split on AND/OR and flattened into a string array.

    For ``discovery_method='crl_observation'`` (Phase D) the stored statement
    IS the raw CycloneDX document (not an in-toto wrapper), so the top-level
    ``components[]`` is read directly.
    """
    if discovery_method == "crl_observation":
        if not isinstance(statement, dict):
            return []
        return _build_sbom_components(
            statement.get("components", []),
            producer_id, producer_name, producer_version, observed_at,
        )

    predicate = statement.get("predicate", {})
    if not isinstance(predicate, dict):
        return []

    components = predicate.get("components", [])
    if not isinstance(components, list):
        return []

    return _build_sbom_components(
        components, producer_id, producer_name, producer_version, observed_at,
    )


def _build_sbom_components(
    components: list,
    producer_id: str,
    producer_name: str | None,
    producer_version: str | None,
    observed_at: str,
) -> list[dict]:
    """Flatten CycloneDX components into the Phase 2 API format."""
    items: list[dict] = []
    for c in components:
        if not isinstance(c, dict):
            continue

        name = c.get("name")
        if not name or not isinstance(name, str):
            continue

        version = c.get("version")
        if version is not None and not isinstance(version, str):
            version = str(version)

        comp_type = c.get("type")
        if comp_type is not None and not isinstance(comp_type, str):
            comp_type = str(comp_type)

        purl = c.get("purl")
        if purl is not None and not isinstance(purl, str):
            purl = None

        bom_ref = c.get("bom-ref")
        if bom_ref is not None and not isinstance(bom_ref, str):
            bom_ref = None

        licenses = _flatten_licenses(c.get("licenses"))

        supplier = c.get("supplier")
        if isinstance(supplier, dict):
            supplier = supplier.get("name")
        if supplier is not None and not isinstance(supplier, str):
            supplier = None

        items.append({
            "name": name,
            "version": version,
            "type": comp_type,
            "purl": purl,
            "bomRef": bom_ref,
            "licenses": licenses,
            "supplier": supplier,
            "producerId": producer_id or None,
            "producer": {
                "id": producer_id or None,
                "name": producer_name,
                "version": producer_version,
            },
            "observedAt": observed_at,
        })

    return items


def _flatten_licenses(licenses) -> list[str]:
    """Flatten CycloneDX licenses into a simple string array.

    Handles:
    - ``[{ "license": { "id": "MIT" } }]``
    - ``[{ "license": { "name": "..." } }]``
    - ``[{ "expression": "MPL-2.0 AND MIT" }]`` — split on AND/OR.
    - ``[]`` or ``None``

    Returns a list of license identifier strings (may be empty).
    """
    if not licenses or not isinstance(licenses, list):
        return []

    ids: list[str] = []
    for entry in licenses:
        if not isinstance(entry, dict):
            continue
        lic = entry.get("license")
        if isinstance(lic, dict):
            lid = lic.get("id")
            if isinstance(lid, str) and lid.strip():
                ids.append(lid.strip())
                continue
            lname = lic.get("name")
            if isinstance(lname, str) and lname.strip():
                ids.append(lname.strip())
                continue
        expr = entry.get("expression")
        if isinstance(expr, str) and expr.strip():
            # Split composite expressions.
            parts = _split_license_expression(expr.strip())
            ids.extend(parts)

    # Deduplicate while preserving order.
    seen: set[str] = set()
    deduped: list[str] = []
    for lid in ids:
        if lid not in seen:
            seen.add(lid)
            deduped.append(lid)
    return deduped


_LICENSE_SPLIT_RE: "re.Pattern" = None  # type: ignore[valid-type] # compiled lazily


def _split_license_expression(expr: str) -> list[str]:
    """Split a composite license expression on AND/OR tokens.

    ``MPL-2.0 AND MIT`` becomes ``["MPL-2.0", "MIT"]``.
    """
    import re
    global _LICENSE_SPLIT_RE
    if _LICENSE_SPLIT_RE is None:
        _LICENSE_SPLIT_RE = re.compile(r'\s+(?:AND|OR)\s+', re.IGNORECASE)
    parts = _LICENSE_SPLIT_RE.split(expr)
    # Also handle parentheses: "(MIT OR Apache-2.0)"
    cleaned: list[str] = []
    for p in parts:
        p = p.strip().lstrip("(").rstrip(")")
        if p:
            cleaned.append(p)
    return cleaned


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
        raise _HttpError(403, ERR_ADMIN_TOKEN_INVALID,
                        "invalid admin token")


def _try_parse_json(body_bytes: bytes):    # type: ignore[return]
    """Try to parse request body as JSON, raise _HttpError on failure."""
    if len(body_bytes) > 65536:
        raise _HttpError(413, ERR_REQUEST_TOO_LARGE,
                        "request body exceeds 64 KiB limit")
    try:
        return json.loads(body_bytes.decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise _HttpError(400, "bad_request", "request body is not valid JSON")


def _parse_json_strict(body_bytes: bytes):    # type: ignore[return]
    """Parse JSON while rejecting duplicate keys (closed Scope envelopes)."""
    def _pairs(items):
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate key")
            result[key] = value
        return result

    try:
        return json.loads(body_bytes.decode("utf-8"), object_pairs_hook=_pairs)
    except (json.JSONDecodeError, UnicodeDecodeError, ValueError):
        raise _HttpError(400, "bad_request", "request body is not valid JSON")


def _scope_ops_enabled(config) -> bool:
    return bool(getattr(config, "ops_scope_enabled", False))


def _scope_body_cap(config) -> int:
    limits = getattr(config, "scope_limits", None)
    import_bytes = int(limits.json_import_max_bytes) if limits else 1048576
    return max(1048576, import_bytes)


def _create_scope_operation(handler, raw: bytes, body_obj, body: bool) -> None:
    """Create one DSR-2 Repository Scope Operation from the strict envelope."""
    allowed_top = frozenset({
        "operationType", "target", "request", "idempotencyKey",
    })
    for key in body_obj:
        if key not in allowed_top:
            raise _HttpError(
                400, "bad_request",
                f"unknown field for {body_obj.get('operationType')}")
    operation_type = body_obj["operationType"]
    target = body_obj.get("target")
    if not isinstance(target, dict) or set(target) != {"kind", "uri"}:
        raise _HttpError(400, "invalid_target", "invalid scope target shape")
    if target.get("kind") != "repositoryScope" or \
            target.get("uri") != "active":
        raise _HttpError(
            400, "invalid_target",
            "scope target must be repositoryScope/active")
    request = body_obj.get("request")
    if not isinstance(request, dict):
        raise _HttpError(
            400, "bad_request",
            f"request is required for {operation_type}")
    if not _scope_ops_enabled(handler.config) or \
            not handler.config.ops_operation_type_allowed(operation_type):
        raise _HttpError(503, ERR_OPERATION_TYPE_DISABLED,
                         f"operation type '{operation_type}' is not enabled")

    idempotency_key = handler.headers.get("Idempotency-Key")
    if not idempotency_key:
        idempotency_key = body_obj.get("idempotencyKey")
    if isinstance(idempotency_key, str):
        idempotency_key = idempotency_key.strip()
        if not idempotency_key:
            idempotency_key = None

    with database.open_connection(handler.db_path) as conn:
        conn.execute("BEGIN IMMEDIATE")
        try:
            result = create_operation(
                conn,
                operation_type=operation_type,
                target=target,
                requested_by="api",
                idempotency_key=idempotency_key,
                ops_config={},
                scope_request=request,
                scope_limits=getattr(handler.config, "scope_limits", None),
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
            elif msg.startswith(ERR_INVALID_TARGET):
                status = 400
                code = ERR_INVALID_TARGET
            elif msg.startswith(ERR_INVALID_IDEMPOTENCY_KEY):
                status = 400
                code = ERR_INVALID_IDEMPOTENCY_KEY
            elif msg.startswith(ERR_OPERATION_TYPE_DISABLED):
                status = 503
                code = ERR_OPERATION_TYPE_DISABLED
            raise _HttpError(status, code, msg)
        except Exception:
            conn.rollback()
            raise

    status_code = 202 if result["created"] else 200
    handler._json_response(status_code, result["operation"], body)


# --------------- POST /api/v1/operations ------------------------

def _create_operation(self, body: bool) -> None:  # type: ignore[no-untyped-def]
    # self is _Handler instance.
    # Validate admin token.
    _ops_check_admin_token(self)

    # Check ops enabled.
    if not _ops_enabled(self.config):
        raise _HttpError(503, ERR_OPERATIONS_DISABLED,
                        "Operations are disabled in local config")

    # Validate Content-Type.
    content_type = self.headers.get("Content-Type", "")
    if "application/json" not in content_type:
        raise _HttpError(415, ERR_UNSUPPORTED_MEDIA_TYPE,
                        "Content-Type must be application/json")

    # Read body.  The v2 Scope API outer reader first enforces
    # max(1,048,576, repository_scope_limits.json_import_max_bytes) without
    # reading excess bytes; every other Operation retains the 65,536-byte
    # limit.  Content-Length missing/invalid/negative/oversized, a short read
    # or trailing bytes fail before Operation creation.
    max_body = _scope_body_cap(self.config) \
        if _scope_ops_enabled(self.config) else 65536
    cl_str = self.headers.get("Content-Length", "0")
    try:
        cl = int(cl_str)
    except (ValueError, TypeError):
        raise _HttpError(400, "bad_request", "Content-Length must be an integer")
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

    # Validate request shape.
    operation_type = body_obj.get("operationType")
    if not isinstance(operation_type, str) or not operation_type.strip():
        raise _HttpError(400, "bad_request", "operationType is required")

    # DSR-2 Repository Scope Operations use the strict closed scope creation
    # path (exact envelope, exact target, canonical private request).
    if operation_type in SCOPE_OPERATION_TYPES:
        return _create_scope_operation(self, raw, body_obj, body)

    target = body_obj.get("target")
    if not isinstance(target, dict):
        raise _HttpError(400, "bad_request", "target must be an object")

    target_kind = target.get("kind")
    if not isinstance(target_kind, str) or not target_kind.strip():
        raise _HttpError(400, "bad_request", "target.kind is required")

    # Phase G2/G3/G4: configuration/inventory operations accept a strict,
    # nested, auditable payload.  Unknown top-level, target or request fields
    # are rejected so a mistyped/secret-like field can never be silently
    # stored.  The sync-harbor-inventory request MUST be the empty object
    # ``{}``.
    if operation_type == "set-harbor-project-management":
        allowed_top = frozenset({
            "operationType", "target", "request", "idempotencyKey",
        })
        for key in body_obj:
            if key not in allowed_top:
                raise _HttpError(
                    400, "bad_request",
                    f"unknown field for set-harbor-project-management: {key}")
        for key in target:
            if key not in ("kind", "uri"):
                raise _HttpError(
                    400, "bad_request",
                    f"unknown target field for harborProject: {key}")
        request = body_obj.get("request")
        if not isinstance(request, dict):
            raise _HttpError(
                400, "bad_request",
                "request is required for set-harbor-project-management")
        for key in request:
            if key not in ("projectId", "enabled", "applicationId",
                           "expectedVersion"):
                raise _HttpError(
                    400, "bad_request",
                    f"unknown request field: {key}")
    elif operation_type in _CONFIG_OPERATION_TYPES:
        allowed_top = frozenset({
            "operationType", "target", "request", "idempotencyKey",
        })
        for key in body_obj:
            if key not in allowed_top:
                raise _HttpError(
                    400, "bad_request",
                    f"unknown field for {operation_type}: {key}")
        allowed_target_keys = ("kind", "uri")
        for key in target:
            if key not in allowed_target_keys:
                raise _HttpError(
                    400, "bad_request",
                    f"unknown target field for {operation_type}: {key}")
        request = body_obj.get("request")
        if not isinstance(request, dict):
            raise _HttpError(
                400, "bad_request",
                f"request is required for {operation_type}")
        if operation_type == "set-project-policy-profile":
            allowed_request = frozenset({
                "projectId", "bundleId", "mode", "rules", "expectedVersion",
            })
        elif operation_type == "set-repository-policy-override":
            allowed_request = frozenset({
                "repositoryId", "inherit", "ruleOverrides", "additionalRules",
                "reason", "expectedVersion",
            })
        else:
            allowed_request = frozenset({"repositoryId", "expectedVersion"})
        for key in request:
            if key not in allowed_request:
                raise _HttpError(
                    400, "bad_request",
                    f"unknown request field for {operation_type}: {key}")
    elif operation_type == "sync-harbor-inventory":
        allowed_top = frozenset({
            "operationType", "target", "request", "idempotencyKey",
        })
        for key in body_obj:
            if key not in allowed_top:
                raise _HttpError(
                    400, "bad_request",
                    f"unknown field for sync-harbor-inventory: {key}")
        for key in target:
            if key not in ("kind", "uri"):
                raise _HttpError(
                    400, "bad_request",
                    f"unknown target field for harborRegistry: {key}")
        request = body_obj.get("request")
        if not isinstance(request, dict):
            raise _HttpError(
                400, "bad_request",
                "request is required for sync-harbor-inventory")
        if request:
            raise _HttpError(
                400, "bad_request",
                "request must be an empty object for sync-harbor-inventory")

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
        for key in body_obj:
            if key not in allowed_top:
                raise _HttpError(
                    400, "bad_request",
                    f"unknown top-level field for {operation_type}")
        for key in target:
            if key not in _G5_TARGET_KEYS:
                raise _HttpError(
                    400, "bad_request",
                    f"unknown target field for {operation_type}")

    # Optional trusted-build result object digest (64 lowercase hex).  The
    # Worker reads exactly this object and only then may write a verified
    # source_artifact_links row.  Format is validated by create_operation.
    result_object_sha256 = body_obj.get("resultObjectSha256")
    if result_object_sha256 is not None:
        if not isinstance(result_object_sha256, str) or not result_object_sha256.strip():
            raise _HttpError(400, "bad_request",
                             "resultObjectSha256 must be a non-empty string")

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

    # Phase G2/G3/G4: optional request object for configuration/inventory
    # operations.  Strictly validated by create_operation.
    management_request = body_obj.get("request")
    if management_request is not None and not isinstance(management_request, dict):
        raise _HttpError(400, "bad_request",
                         "request must be an object")
    policy_request = body_obj.get("request")
    if policy_request is not None and not isinstance(policy_request, dict):
        raise _HttpError(400, "bad_request",
                         "request must be an object")
    inventory_request = body_obj.get("request")
    if inventory_request is not None and not isinstance(inventory_request, dict):
        raise _HttpError(400, "bad_request",
                         "request must be an object")

    # Check operation type is allowed.
    _valid_types = {
        "verify-artifact", "scan-source", "trusted-build",
        "scan-image", "generate-image-sbom", "sign-evidence",
        "verify-upstream",
        # Phase D — CRL Observation Evidence generation.
        "generate-artifact-sbom", "scan-artifact-vulnerabilities",
        # Phase E — CRL Observation Attestation.
        "attest-crl-observation",
        # Phase G2 — managed Harbor project configuration.
        "set-harbor-project-management",
        # Phase G3 — Project Profile / Repository Override configuration.
        "set-project-policy-profile",
        "set-repository-policy-override",
        "delete-repository-policy-override",
        # Phase G4 — refresh the read-only Harbor Project/Repository inventory.
        "sync-harbor-inventory",
    }
    if operation_type not in _valid_types:
        raise _HttpError(400, "bad_request",
                        f"unknown operation type: {operation_type}")

    if not self.config.ops_operation_type_allowed(operation_type):
        raise _HttpError(503, ERR_OPERATION_TYPE_DISABLED,
                        f"operation type '{operation_type}' is not enabled in config")

    # Phase G4: sync-harbor-inventory additionally requires the inventory
    # feature flag — an existing deployment is never implicitly granted
    # inventory-refresh permission.
    if operation_type == "sync-harbor-inventory":
        if not self.config.ops_harbor_inventory_refresh_allowed():
            raise _HttpError(
                503, ERR_HARBOR_INVENTORY_DISABLED,
                "Harbor inventory is disabled in local config")

    # Extra check: tool-operation types require allow_tool_operations.
    if operation_type in (
        "scan-image", "generate-image-sbom",
        "generate-artifact-sbom", "scan-artifact-vulnerabilities",
    ):
        if not getattr(self.config, "ops_allow_tool_operations", False):
            raise _HttpError(503, ERR_OPERATION_TYPE_DISABLED,
                            "Local tool operations are disabled in config")

    # Slice 6: sign-evidence requires signing enabled.
    if operation_type == "sign-evidence":
        if not self.config.ops_signing_allowed():
            raise _HttpError(503, ERR_SIGNING_DISABLED,
                            "Evidence signing is disabled in local config")

    # Phase E: attest-crl-observation requires signing enabled too (it calls
    # the independent Signer), but not allow_tool_operations (no local tools).
    if operation_type == "attest-crl-observation":
        if not self.config.ops_crl_observation_attestation_allowed():
            raise _HttpError(503, ERR_SIGNING_DISABLED,
                            "CRL observation attestation is disabled in local config")

    # Idempotency key from header or body.
    idempotency_key = self.headers.get("Idempotency-Key")
    if not idempotency_key:
        idempotency_key = body_obj.get("idempotencyKey")
    if isinstance(idempotency_key, str):
        idempotency_key = idempotency_key.strip()
        if not idempotency_key:
            idempotency_key = None

    # Build operations config dict for queue.py.
    ops_config = {
        "oci_repositories": getattr(self.config, "evidence_oci_repositories", []),
        "sync_applications": getattr(self.config, "sync_applications", []),
        "signing_enabled": getattr(self.config, "ops_signing_enabled", False),
        "trusted_upstreams": getattr(self.config, "trusted_upstreams", []),
        "harbor_origin": self.config.harbor_origin,
        # Phase 2: registry user-declared feature gate (default off).
        "user_declared_upstreams_enabled": getattr(
            self.config, "user_declared_upstreams_enabled", False),
    }

    # Create operation in database.
    with database.open_connection(self.db_path) as conn:
        conn.execute("BEGIN IMMEDIATE")
        try:
            result = create_operation(
                conn,
                operation_type=operation_type,
                target=target,
                requested_by="api",
                idempotency_key=idempotency_key,
                ops_config=ops_config,
                result_object_sha256=result_object_sha256,
                upstream_id=upstream_id,
                repository_path=(
                    repository_path
                    if operation_type == "verify-upstream"
                    else None
                ),
                management_request=management_request,
                policy_request=(
                    policy_request
                    if operation_type in _CONFIG_OPERATION_TYPES
                    else None
                ),
                inventory_request=(
                    inventory_request
                    if operation_type == "sync-harbor-inventory"
                    else None
                ),
            )
            conn.commit()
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
            elif msg.startswith(ERR_HARBOR_PROJECT_NOT_FOUND):
                status = 404
                code = ERR_HARBOR_PROJECT_NOT_FOUND
            elif msg.startswith(ERR_HARBOR_PROJECT_NOT_VISIBLE):
                status = 400
                code = ERR_HARBOR_PROJECT_NOT_VISIBLE
            elif msg.startswith(ERR_HARBOR_REPOSITORY_NOT_FOUND):
                status = 404
                code = ERR_HARBOR_REPOSITORY_NOT_FOUND
            elif msg.startswith(ERR_APPLICATION_NOT_FOUND):
                status = 404
                code = ERR_APPLICATION_NOT_FOUND
            elif msg.startswith(ERR_MANAGED_PROJECT_SCOPE_REVOKED):
                status = 403
                code = ERR_MANAGED_PROJECT_SCOPE_REVOKED
            elif msg.startswith(ERR_MANAGED_PROJECT_APPLICATION_CONFLICT):
                status = 409
                code = ERR_MANAGED_PROJECT_APPLICATION_CONFLICT
            elif msg.startswith(ERR_PROJECT_PREFIX_MISMATCH):
                status = 400
                code = ERR_PROJECT_PREFIX_MISMATCH
            elif msg.startswith(ERR_POLICY_PROFILE_UNCONFIGURED):
                status = 404
                code = ERR_POLICY_PROFILE_UNCONFIGURED
            elif msg.startswith(ERR_POLICY_CONFIGURATION_INVALID):
                status = 503
                code = ERR_POLICY_CONFIGURATION_INVALID
            elif msg.startswith(ERR_POLICY_OVERRIDE_NOT_FOUND):
                status = 404
                code = ERR_POLICY_OVERRIDE_NOT_FOUND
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

    # A created configuration/inventory operation returns 202 Accepted
    # (docs/design/harbor-project-policy-management.md §13.2); idempotent
    # replays return the existing operation with 200.
    if (operation_type in ("set-harbor-project-management", "sync-harbor-inventory")
            or operation_type in _CONFIG_OPERATION_TYPES) and result["created"]:
        status_code = 202
    else:
        status_code = 201 if result["created"] else 200
    self._json_response(status_code, result["operation"], body)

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

# --------------- DSR-2 Scope-safe operation projectors -------------
#
# The four Repository Scope Operation types must dispatch list/detail/events/
# result/error/log projections to closed projectors.  Malformed persisted JSON
# yields the fixed ``scope_projection_invalid`` marker or null; it never falls
# back to raw JSON, repr, exception, SQL or the generic projection.

_SCOPE_COMMON_FIELDS = (
    "id", "operationType", "target", "status", "statusReason",
    "attemptCount", "createdAt", "startedAt", "finishedAt", "updatedAt",
)
_SCOPE_RESULT_FIELDS = (
    "action", "previousRevisionId", "activeRevisionId",
    "revisionContentSha256", "entryCount", "activationId", "activationSeq",
    "revisionReused", "derivedState", "resultCode",
)

_SCOPE_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_SCOPE_REVISION_RE = re.compile(r"^scope-rev-[0-9a-f]{64}$")
_SCOPE_ACTIVATION_RE = re.compile(r"^scope-act-[0-9a-f]{32}$")

# Every stable code that may legally appear in a Scope error/event projection.
_SCOPE_SAFE_CODES = frozenset({
    "scope_revision_activated", "scope_revision_unchanged",
    "bad_request", "request_too_large", "invalid_target",
    "target_not_allowed", "idempotency_conflict", "operation_type_disabled",
    "scope_changeset_too_large", "scope_changeset_invalid",
    "scope_import_invalid", "scope_revision_invalid",
    "scope_revision_conflict", "scope_remove_target_missing",
    "scope_repository_duplicate", "scope_static_binding_mismatch",
    "scope_authority_mixed", "scope_bootstrap_not_allowed",
    "scope_bootstrap_busy", "scope_target_not_active",
    "scope_revision_not_found", "scope_revision_unsealed",
    "scope_active_capacity_exceeded", "scope_revision_bytes_exceeded",
    "scope_revision_rows_exceeded", "scope_history_capacity_exceeded",
    "scope_apply_budget_exceeded", "scope_capacity_policy_mismatch",
    "scope_state_corrupt",
    "worker_execution_error", "worker_lease_expired",
    "database_unavailable", "scope_projection_invalid",
})
_SCOPE_ACTIONS = frozenset({"bootstrap", "apply", "json_import", "rollback"})
_SCOPE_DERIVED_STATES = frozenset({"active_empty", "active_unobserved"})
_SCOPE_RESULT_CODES = frozenset({
    "scope_revision_activated", "scope_revision_unchanged"})
_SCOPE_EVENT_TYPES = frozenset({
    "created", "claimed", "status_changed", "blocked", "failed"})
_SCOPE_EVENT_STATUSES = frozenset({
    "queued", "running", "succeeded", "failed", "blocked"})
_SCOPE_EVENT_MESSAGES = {
    ("created", "queued"): "operation created",
    ("claimed", "running"): "operation claimed by worker",
    ("status_changed", "succeeded"): "succeeded",
    ("status_changed", "failed"): "failed",
    ("failed", "failed"): "worker_lease_expired",
}
_SCOPE_PROJECTION_INVALID = "scope_projection_invalid"


def _scope_is_hex64(value: Any) -> bool:
    return isinstance(value, str) and bool(_SCOPE_HEX64_RE.match(value))


def _scope_is_revision_id(value: Any) -> bool:
    return isinstance(value, str) and bool(_SCOPE_REVISION_RE.match(value))


def _scope_is_activation_id(value: Any) -> bool:
    return isinstance(value, str) and bool(_SCOPE_ACTIVATION_RE.match(value))


def _scope_is_int(value: Any, lo: int, hi: int) -> bool:
    return (not isinstance(value, bool)) and isinstance(value, int) \
        and lo <= value <= hi


def _scope_request_view(outer: Any) -> dict[str, Any] | None:
    """Type-specific safe request projection for a Scope Operation.

    The complete persisted outer object and inner request are validated as a
    closed shape: exact keys, types, revision IDs, digests, sequence/count
    ranges and enum values.  Any malformed persisted value returns ``None`` so
    a tampered or drifted row can never project arbitrary text.
    """
    if not isinstance(outer, dict) \
            or set(outer) != {"operationType", "target", "request"}:
        return None
    if outer.get("target") != {"kind": "repositoryScope", "uri": "active"}:
        return None
    op_type = outer.get("operationType")
    req = outer.get("request")
    if not isinstance(req, dict):
        return None
    if op_type == "bootstrap-repository-scope-from-json":
        if set(req) != {"schema", "expected_legacy_config_sha256"}:
            return None
        if req.get("schema") != "crl-repository-scope-bootstrap-v1":
            return None
        value = req.get("expected_legacy_config_sha256")
        if not _scope_is_hex64(value):
            return None
        return {"expectedLegacyConfigSha256": value}
    if op_type == "apply-repository-scope-revision":
        if set(req) != {
                "schema", "expected_active_revision_id",
                "expected_activation_seq", "expected_result_content_sha256",
                "upserts", "removes", "changeset_sha256"}:
            return None
        if req.get("schema") != "crl-repository-scope-changeset-v2":
            return None
        if not _scope_is_revision_id(req.get("expected_active_revision_id")):
            return None
        if not _scope_is_int(req.get("expected_activation_seq"), 1, 1000000):
            return None
        if not _scope_is_hex64(req.get("expected_result_content_sha256")):
            return None
        if not _scope_is_hex64(req.get("changeset_sha256")):
            return None
        upserts = req.get("upserts")
        removes = req.get("removes")
        if not isinstance(upserts, list) or not isinstance(removes, list):
            return None
        total = len(upserts) + len(removes)
        if total < 1 or total > 256:
            return None
        return {
            "expectedActiveRevisionId": req["expected_active_revision_id"],
            "expectedActivationSeq": req["expected_activation_seq"],
            "expectedResultContentSha256":
                req["expected_result_content_sha256"],
            "changesetSha256": req["changeset_sha256"],
            "upsertCount": len(upserts),
            "removeCount": len(removes),
            "mutationCount": total,
        }
    if op_type == "import-repository-scope-revision":
        if set(req) != {
                "schema", "expected_active_revision_id",
                "expected_activation_seq", "source_document_sha256",
                "document"}:
            return None
        if req.get("schema") != "crl-repository-scope-import-request-v1":
            return None
        if not _scope_is_revision_id(req.get("expected_active_revision_id")):
            return None
        if not _scope_is_int(req.get("expected_activation_seq"), 1, 1000000):
            return None
        if not _scope_is_hex64(req.get("source_document_sha256")):
            return None
        document = req.get("document")
        if not isinstance(document, dict) or set(document) != {
                "schema", "revisionId", "revisionContentSha256", "entries"}:
            return None
        if document.get("schema") != "crl-repository-scope-export-v1":
            return None
        if not _scope_is_revision_id(document.get("revisionId")):
            return None
        if not _scope_is_hex64(document.get("revisionContentSha256")):
            return None
        entries = document.get("entries")
        if not isinstance(entries, list):
            return None
        try:
            body = json.dumps(
                document, ensure_ascii=True, allow_nan=False, sort_keys=True,
                separators=(",", ":")).encode("utf-8") + b"\n"
        except (TypeError, ValueError):
            return None
        return {
            "expectedActiveRevisionId": req["expected_active_revision_id"],
            "expectedActivationSeq": req["expected_activation_seq"],
            "sourceDocumentSha256": req["source_document_sha256"],
            "revisionId": document["revisionId"],
            "revisionContentSha256": document["revisionContentSha256"],
            "entryCount": len(entries),
            "canonicalByteCount": len(body),
        }
    if op_type == "rollback-repository-scope-revision":
        if set(req) != {
                "schema", "expected_active_revision_id",
                "expected_activation_seq", "target_revision_id"}:
            return None
        if req.get("schema") != "crl-repository-scope-rollback-v1":
            return None
        if not _scope_is_revision_id(req.get("expected_active_revision_id")):
            return None
        if not _scope_is_int(req.get("expected_activation_seq"), 1, 1000000):
            return None
        if not _scope_is_revision_id(req.get("target_revision_id")):
            return None
        return {
            "expectedActiveRevisionId": req["expected_active_revision_id"],
            "expectedActivationSeq": req["expected_activation_seq"],
            "targetRevisionId": req["target_revision_id"],
        }
    return None


def _scope_result_view(result: Any) -> dict[str, Any] | None:
    """Closed result projection; any malformed value returns the marker."""
    if result is None:
        return None
    invalid = {"resultCode": _SCOPE_PROJECTION_INVALID}
    if not isinstance(result, dict) \
            or set(result) != set(_SCOPE_RESULT_FIELDS):
        return invalid
    previous = result.get("previousRevisionId")
    if previous is not None and not _scope_is_revision_id(previous):
        return invalid
    if not _scope_is_revision_id(result.get("activeRevisionId")):
        return invalid
    if not _scope_is_hex64(result.get("revisionContentSha256")):
        return invalid
    if not _scope_is_int(result.get("entryCount"), 0, 100000):
        return invalid
    if not _scope_is_activation_id(result.get("activationId")):
        return invalid
    if not _scope_is_int(result.get("activationSeq"), 1, 1000000):
        return invalid
    if not isinstance(result.get("revisionReused"), bool):
        return invalid
    if result.get("derivedState") not in _SCOPE_DERIVED_STATES:
        return invalid
    if result.get("resultCode") not in _SCOPE_RESULT_CODES:
        return invalid
    if result.get("action") not in _SCOPE_ACTIONS:
        return invalid
    return {field: result[field] for field in _SCOPE_RESULT_FIELDS}


def _scope_error_view(row) -> dict[str, Any] | None:
    code = row["error_code"]
    if not code:
        return None
    if not isinstance(code, str) or code not in _SCOPE_SAFE_CODES:
        code = _SCOPE_PROJECTION_INVALID
    return {"code": code, "message": code}


def _scope_status_reason_view(row) -> str | None:
    """Closed ``statusReason`` projection: stable code or null only."""
    reason = row["status_reason"]
    if reason is None:
        return None
    if isinstance(reason, str) and reason in _SCOPE_SAFE_CODES:
        return reason
    return _SCOPE_PROJECTION_INVALID


def _scope_list_item(row) -> dict[str, Any]:
    item: dict[str, Any] = {
        "id": row["id"],
        "operationType": row["operation_type"],
        "target": {"kind": "repositoryScope", "uri": "active"},
        "status": row["status"],
        "statusReason": _scope_status_reason_view(row),
        "attemptCount": row["attempt_count"],
        "createdAt": row["created_at"],
        "startedAt": row["started_at"],
        "finishedAt": row["finished_at"],
        "updatedAt": row["updated_at"],
        "error": None,
        "result": None,
    }
    item["error"] = _scope_error_view(row)
    if row["result_json"]:
        try:
            parsed = json.loads(row["result_json"])
        except (json.JSONDecodeError, TypeError):
            parsed = None
        item["result"] = _scope_result_view(parsed) if parsed is not None \
            else {"resultCode": _SCOPE_PROJECTION_INVALID}
    return item


def _scope_detail_view(row, events) -> dict[str, Any]:
    detail: dict[str, Any] = {
        "id": row["id"],
        "operationType": row["operation_type"],
        "target": {"kind": "repositoryScope", "uri": "active"},
        "status": row["status"],
        "statusReason": _scope_status_reason_view(row),
        "attemptCount": row["attempt_count"],
        "createdAt": row["created_at"],
        "startedAt": row["started_at"],
        "finishedAt": row["finished_at"],
        "updatedAt": row["updated_at"],
        "request": None,
        "events": [],
        "error": _scope_error_view(row),
        "result": None,
    }
    if row["request_json"]:
        try:
            parsed = json.loads(row["request_json"])
        except (json.JSONDecodeError, TypeError):
            parsed = None
        detail["request"] = _scope_request_view(parsed)
    if row["result_json"]:
        try:
            parsed_result = json.loads(row["result_json"])
        except (json.JSONDecodeError, TypeError):
            parsed_result = None
        detail["result"] = _scope_result_view(parsed_result) \
            if parsed_result is not None \
            else {"resultCode": _SCOPE_PROJECTION_INVALID}
    detail["events"] = [_scope_event_object(ev) for ev in events]
    return detail


def _scope_event_message(
    event_type: str, status: str, stored: Any,
) -> str:
    if event_type == "blocked":
        return stored if isinstance(stored, str) and \
            stored in _SCOPE_SAFE_CODES else _SCOPE_PROJECTION_INVALID
    return _SCOPE_EVENT_MESSAGES.get(
        (event_type, status), _SCOPE_PROJECTION_INVALID)


def _scope_event_object(ev) -> dict[str, Any]:
    event_type = ev["event_type"]
    status = ev["status"]
    if event_type not in _SCOPE_EVENT_TYPES \
            or status not in _SCOPE_EVENT_STATUSES:
        event_type = _SCOPE_PROJECTION_INVALID
        status = _SCOPE_PROJECTION_INVALID
        message = _SCOPE_PROJECTION_INVALID
    else:
        message = _scope_event_message(event_type, status, ev["message"])
    obj: dict[str, Any] = {
        "sequence": ev["sequence"],
        "eventType": event_type,
        "status": status,
        "message": message,
        "createdAt": ev["created_at"],
    }
    try:
        details = json.loads(ev["details_json"]) if ev["details_json"] else {}
    except (json.JSONDecodeError, TypeError):
        details = {}
    if isinstance(details, dict):
        revision_id = details.get("revisionId")
        if _scope_is_revision_id(revision_id):
            obj["revisionId"] = revision_id
        content_sha = details.get("contentSha256")
        if _scope_is_hex64(content_sha):
            obj["contentSha256"] = content_sha
        activation_id = details.get("activationId")
        if _scope_is_activation_id(activation_id):
            obj["activationId"] = activation_id
        activation_seq = details.get("activationSeq")
        if _scope_is_int(activation_seq, 1, 1000000):
            obj["activationSeq"] = activation_seq
        entry_count = details.get("entryCount")
        if _scope_is_int(entry_count, 0, 100000):
            obj["entryCount"] = entry_count
    return obj


# --------------- GET /api/v1/operations ---------------------------

def _operations_list(self, body: bool) -> None:  # type: ignore[no-untyped-def]
    try:
        op_type_filter = self._query_param("operationType")
        status_filter = self._query_param("status")
        target_filter = self._query_param("target")
        limit_str = self._query_param("limit")

        limit = 100
        if limit_str is not None:
            try:
                limit = int(limit_str)
            except ValueError:
                raise _HttpError(400, "bad_request", "limit must be an integer")
            if limit < 1 or limit > 200:
                raise _HttpError(400, "bad_request", "limit must be 1-200")

        query = "SELECT * FROM operations WHERE 1=1"
        params: list[str] = []

        if op_type_filter is not None:
            query += " AND operation_type = ?"
            params.append(op_type_filter)
        if status_filter is not None:
            query += " AND status = ?"
            params.append(status_filter)
        if target_filter is not None:
            query += " AND (target_uri LIKE ? OR target_digest LIKE ?)"
            p = f"%{target_filter}%"
            params.extend([p, p])

        query += " ORDER BY created_at DESC, id DESC LIMIT ?"
        params.append(str(limit))

        with database.open_connection(self.db_path) as conn:
            rows = conn.execute(query, params).fetchall()
    except _HttpError:
        raise
    except Exception:
        raise _HttpError(503, "database_unavailable",
                        "could not query operations")

    items = []
    for row in rows:
        if row["operation_type"] in SCOPE_OPERATION_TYPES:
            items.append(_scope_list_item(row))
            continue
        items.append({
            "id": row["id"],
            "operationType": row["operation_type"],
            "target": {
                "kind": row["target_kind"],
                "uri": row["target_uri"],
                "digest": row["target_digest"],
            },
            "status": row["status"],
            "statusReason": row["status_reason"],
            "attemptCount": row["attempt_count"],
            "createdAt": row["created_at"],
            "startedAt": row["started_at"],
            "finishedAt": row["finished_at"],
            "updatedAt": row["updated_at"],
            "error": None,
            "result": None,
        })
        if row["error_code"]:
            items[-1]["error"] = {
                "code": row["error_code"],
                "message": row["error_message"],
            }
        if row["result_json"]:
            try:
                items[-1]["result"] = json.loads(row["result_json"])
            except json.JSONDecodeError:
                pass

    result = {"items": items, "limit": limit}
    self._json_response(200, result, body)

# --------------- GET /api/v1/operations/{id} ----------------------

def _operation_detail(self, operation_id: str, body: bool) -> None:  # type: ignore[no-untyped-def]
    if not operation_id or len(operation_id) > 128:
        raise _HttpError(400, "bad_request", "invalid operation ID")
    try:
        with database.open_connection(self.db_path) as conn:
            row = conn.execute(
                "SELECT * FROM operations WHERE id = ?",
                (operation_id,),
            ).fetchone()
            if not row:
                raise _HttpError(404, ERR_OPERATION_NOT_FOUND,
                                "operation not found")

            # Load recent events.
            events = conn.execute(
                "SELECT sequence, event_type, status, message, "
                "details_json, created_at "
                "FROM operation_events WHERE operation_id = ? "
                "ORDER BY sequence ASC LIMIT 50",
                (operation_id,),
            ).fetchall()

            # Load dispatch records.
            dispatches = conn.execute(
                "SELECT * FROM operation_dispatch_records "
                "WHERE operation_id = ?",
                (operation_id,),
            ).fetchall()

            # Load result objects.
            result_objects = conn.execute(
                "SELECT * FROM operation_result_objects "
                "WHERE operation_id = ?",
                (operation_id,),
            ).fetchall()

    except _HttpError:
        raise
    except Exception:
        raise _HttpError(503, "database_unavailable",
                        "could not query operation detail")

    if row["operation_type"] in SCOPE_OPERATION_TYPES:
        self._json_response(200, _scope_detail_view(row, events), body)
        return

    detail: dict[str, Any] = {
        "id": row["id"],
        "operationType": row["operation_type"],
        "target": {
            "kind": row["target_kind"],
            "uri": row["target_uri"],
            "digest": row["target_digest"],
        },
        "status": row["status"],
        "statusReason": row["status_reason"],
        "attemptCount": row["attempt_count"],
        "workerId": row["worker_id"],
        "createdAt": row["created_at"],
        "startedAt": row["started_at"],
        "finishedAt": row["finished_at"],
        "updatedAt": row["updated_at"],
        "request": None,
        "events": [],
        "error": None,
        "result": None,
        "dispatch": [],
        "resultObjects": [],
        "externalLinks": [],
        "signature": None,
    }

    if row["request_json"]:
        try:
            detail["request"] = json.loads(row["request_json"])
        except json.JSONDecodeError:
            pass
    if row["error_code"]:
        detail["error"] = {
            "code": row["error_code"],
            "message": row["error_message"],
        }
    if row["result_json"]:
        try:
            detail["result"] = json.loads(row["result_json"])
        except json.JSONDecodeError:
            pass

    for ev in events:
        ev_obj = {
            "sequence": ev["sequence"],
            "eventType": ev["event_type"],
            "status": ev["status"],
            "message": ev["message"],
            "createdAt": ev["created_at"],
        }
        try:
            ev_obj["details"] = json.loads(ev["details_json"])
        except json.JSONDecodeError:
            ev_obj["details"] = {}
        detail["events"].append(ev_obj)

    for d in dispatches:
        detail["dispatch"].append({
            "id": d["id"],
            "provider": d["provider"],
            "workflowId": d["workflow_id"],
            "ref": d["ref"],
            "status": d["status"],
            "externalRunId": d["external_run_id"],
            "externalUrl": d["external_url"],
            "errorCode": d["error_code"],
        })

    for ro in result_objects:
        detail["resultObjects"].append({
            "id": ro["id"],
            "resultKind": ro["result_kind"],
            "mediaType": ro["media_type"],
            "sha256": ro["sha256"],
            "sizeBytes": ro["size_bytes"],
            "storageUri": ro["storage_uri"],
            "createdAt": ro["created_at"],
        })

    # Slice 6: include signature record for any operation that has one.
    # Must be outside the for-ro loop so it runs even with no result objects.
    if operation_id:
        with database.open_connection(self.db_path) as sig_conn:
            sig_row = sig_conn.execute(
                """SELECT id, status, signer_id, signer_url_origin,
                   evidence_set_sha256, evidence_manifest_sha256,
                   signed_at, verifier_record_id, error_code, error_message
                   FROM operation_signature_records
                   WHERE operation_id = ?""",
                (operation_id,),
            ).fetchone()
            if sig_row:
                sig_data: dict[str, Any] = {
                    "status": sig_row["status"],
                    "signerId": sig_row["signer_id"],
                    "signerUrlOrigin": sig_row["signer_url_origin"],
                    "evidenceSetSha256": sig_row["evidence_set_sha256"],
                    "evidenceManifestSha256": sig_row["evidence_manifest_sha256"],
                    "signedAt": sig_row["signed_at"],
                    "verifierRecordId": sig_row["verifier_record_id"],
                    "error": None,
                }
                if sig_row["error_code"]:
                    sig_data["error"] = {
                        "code": sig_row["error_code"],
                        "message": sig_row["error_message"],
                    }
                detail["signature"] = sig_data

    # External-Origin Phase 3: append-only upstream declaration audit for a
    # verify-upstream operation (design §9.5).
    if operation_id:
        with database.open_connection(self.db_path) as uod_conn:
            uod_row = uod_conn.execute(
                "SELECT id, upstream_id, source_registry, "
                "source_repository, source_digest, declaration_method, "
                "inference_method, actor_type, actor_id, "
                "authentication_method, verification_status, "
                "verification_reason, manifest_sha256, declared_at, "
                "verified_at "
                "FROM upstream_origin_declarations WHERE operation_id = ?",
                (operation_id,),
            ).fetchone()
            if uod_row:
                detail["upstreamDeclaration"] = _build_upstream_declaration(
                    uod_row)

    self._json_response(200, detail, body)

# --------------- GET /api/v1/operations/{id}/events --------------

def _operation_events(self, operation_id: str, body: bool) -> None:  # type: ignore[no-untyped-def]
    if not operation_id or len(operation_id) > 128:
        raise _HttpError(400, "bad_request", "invalid operation ID")
    limit_str = self._query_param("limit")
    limit = 100
    if limit_str is not None:
        try:
            limit = int(limit_str)
        except ValueError:
            raise _HttpError(400, "bad_request", "limit must be an integer")
        if limit < 1 or limit > 200:
            raise _HttpError(400, "bad_request", "limit must be 1-200")

    try:
        with database.open_connection(self.db_path) as conn:
            # Verify operation exists.
            op = conn.execute(
                "SELECT id, operation_type FROM operations WHERE id = ?",
                (operation_id,),
            ).fetchone()
            if not op:
                raise _HttpError(404, ERR_OPERATION_NOT_FOUND,
                                "operation not found")
            scope_events = op["operation_type"] in SCOPE_OPERATION_TYPES

            events = conn.execute(
                "SELECT sequence, event_type, status, message, "
                "details_json, created_at "
                "FROM operation_events WHERE operation_id = ? "
                "ORDER BY sequence ASC LIMIT ?",
                (operation_id, limit),
            ).fetchall()
    except _HttpError:
        raise
    except Exception:
        raise _HttpError(503, "database_unavailable",
                        "could not query operation events")

    items = []
    for ev in events:
        if scope_events:
            items.append(_scope_event_object(ev))
            continue
        ev_obj = {
            "sequence": ev["sequence"],
            "eventType": ev["event_type"],
            "status": ev["status"],
            "message": ev["message"],
            "createdAt": ev["created_at"],
        }
        try:
            ev_obj["details"] = json.loads(ev["details_json"])
        except json.JSONDecodeError:
            ev_obj["details"] = {}
        items.append(ev_obj)

    self._json_response(200, {
        "operationId": operation_id,
        "events": items,
        "limit": limit,
    }, body)

# --------------- GET /api/v1/worker-status ------------------------

def _worker_status(self, body: bool) -> None:  # type: ignore[no-untyped-def]
    try:
        with database.open_connection(self.db_path) as conn:
            # Latest worker run.
            latest = conn.execute(
                "SELECT * FROM worker_runs ORDER BY started_at DESC LIMIT 1"
            ).fetchone()

            # Active leases.
            running_count = conn.execute(
                "SELECT COUNT(*) as n FROM operations WHERE status = 'running'"
            ).fetchone()["n"]

            queued_count = conn.execute(
                "SELECT COUNT(*) as n FROM operations WHERE status = 'queued'"
            ).fetchone()["n"]

    except Exception:
        raise _HttpError(503, "database_unavailable",
                        "could not query worker status")

    result: dict[str, Any] = {
        "operationsQueued": queued_count,
        "operationsRunning": running_count,
    }

    if latest:
        result["latestWorkerRun"] = {
            "id": latest["id"],
            "workerId": latest["worker_id"],
            "startedAt": latest["started_at"],
            "stoppedAt": latest["stopped_at"],
            "status": latest["status"],
            "claimedCount": latest["claimed_count"],
            "succeededCount": latest["succeeded_count"],
            "failedCount": latest["failed_count"],
            "blockedCount": latest["blocked_count"],
        }
    else:
        result["latestWorkerRun"] = None

    self._json_response(200, result, body)


# ---------------- Artifact Evidence Batch Completion --------------------
#
# The batch APIs reuse the unique planner (crl.artifact_evidence_batch_planner)
# and the Worker-side coordinator (crl.artifact_evidence_batch_coordinator).
# The HTTP request thread only ever: computes a zero-write preview, creates a
# batch request + parent Operation, reads batch state, or sets a cancel
# request.  It never runs tools / Signer / Verifier / network.

_AEB_ID_RE = re.compile(r"^aeb-[0-9a-f]{64}$")
_AEB_STATUS_VALUES = frozenset({
    "queued", "planning", "running", "succeeded",
    "completed_with_failures", "blocked", "cancelling", "cancelled", "failed",
})


def _validate_aeb_id(value: str) -> str:
    if not isinstance(value, str) or not _AEB_ID_RE.match(value):
        raise _HttpError(400, "bad_request", "invalid batch id")
    return value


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
    _ops_check_batches_enabled(self.config)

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
    _ops_check_batches_enabled(self.config)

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
    except Exception:
        raise _HttpError(503, "database_unavailable",
                         "could not create the batch")

    status_code = 202 if result["created"] else 200
    self._json_response(status_code, result, body)


def _artifact_evidence_batches_list(self, body: bool) -> None:  # type: ignore[no-untyped-def]
    """GET/HEAD /api/v1/artifact-evidence-batches — bounded list."""
    limit = 50
    offset = 0
    status_filter = None
    status_str = self._query_param("status")
    if status_str is not None:
        if status_str not in _AEB_STATUS_VALUES:
            raise _HttpError(400, "bad_request",
                             "status must be a valid batch status")
        status_filter = status_str
    limit_str = self._query_param("limit")
    offset_str = self._query_param("offset")
    if limit_str is not None:
        try:
            limit = int(limit_str)
        except ValueError:
            raise _HttpError(400, "bad_request", "limit must be an integer")
        if limit < 1 or limit > 100:
            raise _HttpError(400, "bad_request", "limit must be 1-100")
    if offset_str is not None:
        try:
            offset = int(offset_str)
        except ValueError:
            raise _HttpError(400, "bad_request", "offset must be an integer")
        if offset < 0 or offset > 10000:
            raise _HttpError(400, "bad_request", "offset must be 0-10000")

    query = ("SELECT id, parent_operation_id, mode, status, plan_digest, "
             "selected_count, total_count, succeeded_count, partial_count, "
             "running_count, queued_count, skipped_count, blocked_count, "
             "failed_count, cancelled_count, created_at, started_at, "
             "finished_at, cancel_requested_at, error_code "
             "FROM artifact_evidence_batches")
    params: list[Any] = []
    if status_filter is not None:
        query += " WHERE status = ?"
        params.append(status_filter)
    query += " ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?"
    params.extend([limit, offset])

    try:
        with database.open_connection(self.db_path) as conn:
            total = conn.execute(
                "SELECT COUNT(*) FROM artifact_evidence_batches"
                + (" WHERE status = ?" if status_filter else ""),
                params[:1] if status_filter else [],
            ).fetchone()[0]
            rows = conn.execute(query, params).fetchall()
    except _HttpError:
        raise
    except Exception:
        raise _HttpError(503, "database_unavailable",
                         "could not query artifact evidence batches")

    items = [_aeb_summary(r) for r in rows]
    self._json_response(200, {
        "items": items,
        "limit": limit,
        "offset": offset,
        "total": total,
    }, body)


def _aeb_summary(row: Any) -> dict[str, Any]:
    return {
        "id": row["id"],
        "mode": row["mode"],
        "status": row["status"],
        "planDigest": row["plan_digest"],
        "selectedCount": row["selected_count"],
        "counts": {
            "total": row["total_count"],
            "succeeded": row["succeeded_count"],
            "partial": row["partial_count"],
            "running": row["running_count"],
            "queued": row["queued_count"],
            "skipped": row["skipped_count"],
            "blocked": row["blocked_count"],
            "failed": row["failed_count"],
            "cancelled": row["cancelled_count"],
        },
        "createdAt": row["created_at"],
        "startedAt": row["started_at"],
        "finishedAt": row["finished_at"],
        "cancelRequestedAt": row["cancel_requested_at"],
        "errorCode": row["error_code"],
        "links": {
            "self": f"/api/v1/artifact-evidence-batches/{row['id']}",
            "items": f"/api/v1/artifact-evidence-batches/{row['id']}/items",
            "cancel": f"/api/v1/artifact-evidence-batches/{row['id']}/cancel",
        },
    }


def _artifact_evidence_batch_detail(self, batch_id: str, body: bool) -> None:  # type: ignore[no-untyped-def]
    """GET/HEAD /api/v1/artifact-evidence-batches/{batchId}."""
    _validate_aeb_id(batch_id)
    try:
        with database.open_connection(self.db_path) as conn:
            row = conn.execute(
                "SELECT * FROM artifact_evidence_batches WHERE id = ?",
                (batch_id,),
            ).fetchone()
            if row is None:
                raise _HttpError(404, "not_found", "batch not found")
            result = _aeb_summary(row)
            result["parentOperationId"] = row["parent_operation_id"]
            result["requestSha256"] = row["request_sha256"]
    except _HttpError:
        raise
    except Exception:
        raise _HttpError(503, "database_unavailable",
                         "could not query the batch")
    self._json_response(200, result, body)


def _artifact_evidence_batch_items(self, batch_id: str, body: bool) -> None:  # type: ignore[no-untyped-def]
    """GET/HEAD /api/v1/artifact-evidence-batches/{batchId}/items."""
    _validate_aeb_id(batch_id)
    limit = 100
    offset = 0
    limit_str = self._query_param("limit")
    offset_str = self._query_param("offset")
    if limit_str is not None:
        try:
            limit = int(limit_str)
        except ValueError:
            raise _HttpError(400, "bad_request", "limit must be an integer")
        if limit < 1 or limit > 200:
            raise _HttpError(400, "bad_request", "limit must be 1-200")
    if offset_str is not None:
        try:
            offset = int(offset_str)
        except ValueError:
            raise _HttpError(400, "bad_request", "offset must be an integer")
        if offset < 0 or offset > 10000:
            raise _HttpError(400, "bad_request", "offset must be 0-10000")

    try:
        with database.open_connection(self.db_path) as conn:
            exists = conn.execute(
                "SELECT id FROM artifact_evidence_batches WHERE id = ?",
                (batch_id,),
            ).fetchone()
            if exists is None:
                raise _HttpError(404, "not_found", "batch not found")
            total = conn.execute(
                "SELECT COUNT(*) FROM artifact_evidence_batch_items "
                "WHERE batch_id = ?",
                (batch_id,),
            ).fetchone()[0]
            item_rows = conn.execute(
                "SELECT * FROM artifact_evidence_batch_items "
                "WHERE batch_id = ? ORDER BY sequence ASC, id ASC "
                "LIMIT ? OFFSET ?",
                (batch_id, limit, offset),
            ).fetchall()
            step_rows = conn.execute(
                "SELECT s.*, i.sequence AS item_sequence "
                "FROM artifact_evidence_batch_steps s "
                "JOIN artifact_evidence_batch_items i ON i.id = s.batch_item_id "
                "WHERE i.batch_id = ? ORDER BY i.sequence ASC, s.sequence ASC",
                (batch_id,),
            ).fetchall()
    except _HttpError:
        raise
    except Exception:
        raise _HttpError(503, "database_unavailable",
                         "could not query batch items")

    steps_by_item: dict[str, list[dict[str, Any]]] = {}
    for step in step_rows:
        steps_by_item.setdefault(step["batch_item_id"], []).append(
            _aeb_step(step))

    items = []
    for item in item_rows:
        items.append(_aeb_item(item, steps_by_item.get(item["id"], [])))
    self._json_response(200, {
        "items": items,
        "limit": limit,
        "offset": offset,
        "total": total,
    }, body)


def _aeb_item(item: Any, steps: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "id": item["id"],
        "sequence": item["sequence"],
        "artifactId": item["artifact_id"],
        "projectId": item["project_id"],
        "repositoryUri": item["repository_uri"],
        "digest": item["digest"],
        "platformOs": item["platform_os"],
        "platformArch": item["platform_arch"],
        "registryPresence": item["registry_presence"],
        "status": item["status"],
        "reasonCode": item["reason_code"],
        "createdAt": item["created_at"],
        "startedAt": item["started_at"],
        "finishedAt": item["finished_at"],
        "steps": steps,
    }


def _aeb_step(step: Any) -> dict[str, Any]:
    links: dict[str, str] = {}
    if step["operation_id"]:
        links["operation"] = f"/api/v1/operations/{step['operation_id']}"
    return {
        "id": step["id"],
        "sequence": step["sequence"],
        "operationType": step["operation_type"],
        "status": step["status"],
        "reasonCode": step["reason_code"],
        "operationId": step["operation_id"],
        "operationSource": step["operation_source"],
        "createdAt": step["created_at"],
        "startedAt": step["started_at"],
        "finishedAt": step["finished_at"],
        "links": links,
    }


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


# ---------------- GET /api/v1/policy/bundle ------------------------

_RULE_API_FIELDS = (
    ("id", "id"),
    ("description", "description"),
    ("kind", "kind"),
    ("predicate_type", "predicateType"),
    ("status", "status"),
    ("producer_id", "producerId"),
    ("signature_profile", "signatureProfile"),
    ("discovery_method", "discoveryMethod"),
    ("origin_class", "originClass"),
    ("origin_verification_status", "originVerificationStatus"),
    ("on_missing", "onMissing"),
)


# ---------------- GET /api/v1/policy/decisions ---------------------

def _fail_closed_decision(
    facts: dict[str, Any],
    evaluated_at: str,
    violation: dict[str, str],
) -> dict[str, Any]:
    """Build a fail-closed ``unknown`` decision carrying a stable violation.

    Used for ``source=unconfigured`` artifacts (unconfigured Project / broken
    stored configuration).  The decision shape and the Phase F Verification
    Gate are computed by the production Policy Engine
    (:func:`policy_mod.fail_closed_decision`), so a rejected latest
    verification stays ``deny`` and an ``execution_error`` stays ``unknown``
    — the configuration violation is appended without replacing the gate.
    """
    return policy_mod.fail_closed_decision(facts, evaluated_at, violation)


# ---------------------------------------------------------------------------
# Server factory
# ---------------------------------------------------------------------------

def create_server(config: Config, db_path: str) -> HTTPServer:
    """Create an HTTPServer bound to ``config.listen_host:config.listen_port``.

    Each HTTP request opens its own independent SQLite connection via
    ``database.open_connection()``.  The connection is closed when the
    request completes.
    """

    class BoundHandler(_Handler):
        pass

    BoundHandler.config = config
    BoundHandler.db_path = db_path
    BoundHandler.objects_dir = config.objects_dir

    return HTTPServer((config.listen_host, config.listen_port), BoundHandler)


# ---------------------------------------------------------------------------
# Background sync daemon
# ---------------------------------------------------------------------------

def _run_background_sync_loop(config: Config, db_path: str) -> None:
    """Daemon thread: run initial sync + evidence, then loop periodically.

    Runs until the process exits (daemon=True thread).  All failures are
    logged; none crash the API server.
    """
    # Lazy imports inside thread to avoid startup import ordering issues.
    from crl.sync import run_programmatic_sync
    from crl.evidence import run_programmatic_evidence_discovery

    # Give the container time for Docker networks to be attached
    # before the background thread fires its initial sync cycle.
    # The deploy script connects additional networks after `docker run`,
    # and Gitea/Harbor may not be routable until those networks are up.
    time.sleep(30)

    # --- Startup: initial sync ---
    print("[background-sync] Running initial sync cycle...", flush=True)
    try:
        sync_results = run_programmatic_sync(config)
        ok = sum(
            1 for r in sync_results
            if r.get("status") in ("succeeded", "succeeded_with_warnings")
        )
        fail = sum(1 for r in sync_results if r.get("status") == "failed")
        print(
            f"[background-sync] Initial sync: {ok} ok, {fail} failed",
            flush=True,
        )
        if fail > 0:
            for r in sync_results:
                if r.get("status") == "failed":
                    print(
                        f"[background-sync]   FAILED"
                        f" {r.get('collector')}:{r.get('targetKey')}"
                        f" -> {r.get('errorCode')}",
                        file=sys.stderr,
                        flush=True,
                    )
    except Exception:
        traceback.print_exc(file=sys.stderr)

    # --- Startup: initial evidence discovery ---
    print("[background-sync] Running initial evidence discovery...", flush=True)
    try:
        ev_results = run_programmatic_evidence_discovery(config)
        ok = sum(
            1 for r in ev_results
            if r.get("status") in ("succeeded", "succeeded_with_warnings")
        )
        fail = sum(1 for r in ev_results if r.get("status") == "failed")
        print(
            f"[background-sync] Initial evidence: {ok} ok, {fail} failed",
            flush=True,
        )
    except Exception:
        traceback.print_exc(file=sys.stderr)

    # --- Periodic loop ---
    while True:
        time.sleep(config.sync_interval_seconds)

        print("[background-sync] Running periodic sync cycle...", flush=True)
        try:
            sync_results = run_programmatic_sync(config)
            ok = sum(
                1 for r in sync_results
                if r.get("status") in ("succeeded", "succeeded_with_warnings")
            )
            fail = sum(1 for r in sync_results if r.get("status") == "failed")
            print(
                f"[background-sync] Periodic sync: {ok} ok, {fail} failed",
                flush=True,
            )
        except Exception:
            traceback.print_exc(file=sys.stderr)

        print(
            "[background-sync] Running periodic evidence discovery...",
            flush=True,
        )
        try:
            ev_results = run_programmatic_evidence_discovery(config)
            ok = sum(
                1 for r in ev_results
                if r.get("status") in ("succeeded", "succeeded_with_warnings")
            )
            fail = sum(1 for r in ev_results if r.get("status") == "failed")
            print(
                f"[background-sync] Periodic evidence: {ok} ok, {fail} failed",
                flush=True,
            )
        except Exception:
            traceback.print_exc(file=sys.stderr)


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# Configuration v2 read-only Web runtime (P2-F Developer Alpha)
# ---------------------------------------------------------------------------
#
# The P2-F quickstart runs the batch one-shots from ONE configuration v2 JSON
# and then queries the SQLite/object projection with a loopback host Web.
# Configuration v2 has no legacy v1 provider/operations sections; the Web
# role resolves ZERO provider/Verifier/Signer/Worker secrets (P2 §5.5), so
# the host Web serves only the read-only API over the batch-produced data and
# never starts the background sync/evidence loops.  The facade below exposes
# the minimal, safe attribute surface the read-only handlers require and
# supplies fail-closed defaults for every write/ops path.

_LOOPBACK_BINDS = frozenset({"127.0.0.1", "::1"})


class _V2ReadOnlyConfig:
    """Immutable read-only runtime facade over a validated configuration v2.

    Provides exactly the attributes the API handlers read for read-only
    queries plus safe fail-closed defaults for every admin/write/ops path.
    No provider, realm, Verifier, Signer, Worker or tool secret is ever
    exposed here.
    """

    def __init__(
        self,
        doc: ValidatedConfigDocument,
        *,
        data_dir: str,
        listen_host: str,
        listen_port: int,
    ):
        self._doc = doc
        self.listen_host = listen_host
        self.listen_port = listen_port
        self.data_dir = data_dir
        self.db_path = os.path.join(data_dir, "crl.db")
        self.objects_dir = os.path.join(data_dir, "objects")
        self.max_body_bytes = 1 << 20
        self.sync_interval_seconds = 60
        self.trusted_vendors: list = []
        self.trusted_upstreams: list = []
        self.sync_gitea_targets: dict = {}
        self.sync_harbor_targets: dict = {}
        self.ops_enabled = False
        self.ops_allowed_operation_types: list = []
        self.ops_allow_tool_operations = False
        self.ops_signing_enabled = False
        self.user_declared_upstreams_enabled = False
        self.evidence_oci_repositories: list = []
        self.sync_applications: list = []
        self.admin_token = None
        # The configuration-v2 facade may enable the repository-selection
        # inclusion Operation plus admin-authenticated Operation create/query
        # when the exact startup gate and admin token exist.
        scope_gate = (
            os.environ.get("CRL_REPOSITORY_SCOPE_OPERATIONS_ENABLED") == "1"
            and bool(os.environ.get("CRL_ADMIN_TOKEN", ""))
        )
        self.ops_scope_enabled = scope_gate
        # The repository-selection handler needs the validated v2 document.
        self.scope_document = doc
        self.raw_document: dict = {}
        if scope_gate:
            self.ops_enabled = True
            self.ops_allowed_operation_types = sorted(SELECTION_OPERATION_TYPES)
            self.admin_token = os.environ.get("CRL_ADMIN_TOKEN", "")

    def configured_source_origins(self) -> dict[str, str]:
        # Provider-neutral: keys come from each adapter's own validated kind
        # value, never from a provider-name literal branch.  Adapters without
        # a ui_origin (harbor/oci kinds) contribute nothing, so namespaces
        # with no configured origin stay absent and lookups yield None/empty.
        mapping: dict[str, str] = {}
        for adapter in self._doc.adapters:
            if adapter.ui_origin:
                mapping[adapter.kind] = adapter.ui_origin
        return mapping

    @property
    def harbor_origin(self) -> None:
        return None

    @property
    def gitea_origin(self) -> str | None:
        return self.configured_source_origins().get("gitea")

    def ops_harbor_inventory_refresh_allowed(self) -> bool:
        return False

    def ops_operation_type_allowed(self, operation_type: str) -> bool:
        return operation_type in SELECTION_OPERATION_TYPES \
            and self.ops_scope_enabled

    def ops_signing_allowed(self) -> bool:
        return False

    def ops_crl_observation_attestation_allowed(self) -> bool:
        return False

    def ops_artifact_evidence_batches_allowed(self) -> bool:
        return False

    def trusted_upstream_options_for_repository(
        self, repository_uri: str,
    ) -> list:
        return []


def _main_v2(doc: ValidatedConfigDocument) -> None:
    """Serve the read-only API from a configuration v2 document.

    The Web role resolves no Provider/Verifier/Signer/Worker secret: there is
    no background sync/evidence loop and every write/ops path stays disabled.
    The bind is enforced loopback-only (``127.0.0.1`` / ``::1``); any other
    value — including the legacy ``0.0.0.0`` default — is refused here and by
    the Developer Alpha launcher.
    """
    data_dir = os.environ.get("CRL_DATA_DIR", None) or doc.runtime.data_dir
    listen_host = os.environ.get("CRL_BIND_HOST", None) or doc.runtime.listen_host
    listen_port = int(os.environ.get("CRL_BIND_PORT", str(doc.runtime.listen_port)))
    if listen_host not in _LOOPBACK_BINDS:
        print(
            f"CONFIG ERROR: Developer Alpha host Web requires a loopback "
            f"CRL_BIND_HOST (127.0.0.1); got '{listen_host}'",
            file=sys.stderr,
        )
        sys.exit(2)

    config = _V2ReadOnlyConfig(
        doc, data_dir=data_dir, listen_host=listen_host, listen_port=listen_port,
    )

    _load_static_files()
    db_conn = connect(config.db_path)
    try:
        applied = migrate(db_conn)
        if applied:
            print(f"Migrations applied: {applied}")
    except Exception:
        db_conn.close()
        raise
    finally:
        db_conn.close()

    server = create_server(config, config.db_path)
    print(f"Control Plane {config.listen_host}:{config.listen_port}")
    print(f"Data directory: {config.data_dir}")
    print("[main] read-only Web (configuration v2; no background sync)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down.")
        server.server_close()


def main() -> None:
    import argparse

    parser = argparse.ArgumentParser(
        description="Cyber Supply Chain Security — Control Plane"
    )
    parser.add_argument(
        "--config", default=None,
        help="Path to config JSON file (default: $CRL_CONFIG or config.json)",
    )
    args = parser.parse_args()

    try:
        from .worker import _load_startup_config
        loaded, _raw_sha = _load_startup_config(args.config)
    except (ConfigError, ConfigV2Error) as exc:
        print(f"CONFIG ERROR: {exc}", file=sys.stderr)
        sys.exit(1)

    if isinstance(loaded, ValidatedConfigDocument):
        _main_v2(loaded)
        return

    config = loaded

    _load_static_files()

    # Run migrations at startup with a dedicated connection.
    db_conn = connect(config.db_path)
    try:
        applied = migrate(db_conn)
        if applied:
            print(f"Migrations applied: {applied}")
    except Exception:
        db_conn.close()
        raise
    finally:
        db_conn.close()

    server = create_server(config, config.db_path)
    print(f"Control Plane {config.listen_host}:{config.listen_port}")
    print(f"Data directory: {config.data_dir}")

    # Start background sync daemon thread.
    sync_thread = threading.Thread(
        target=_run_background_sync_loop,
        args=(config, config.db_path),
        daemon=True,
    )
    sync_thread.start()
    print(
        f"[main] Background sync thread started"
        f" (interval={config.sync_interval_seconds}s)",
        flush=True,
    )

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down.")
        server.server_close()


if __name__ == "__main__":
    main()
