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
- Content-Length > max_body_bytes -> 413 (except POST /api/v1/operations,
  which uses per_evidence_verification.MAX_REQUEST_BYTES before parsing).
- Unsupported methods (POST/PUT/PATCH/DELETE) -> 405 with Allow header.
- All responses carry consistent security headers.
- No Traceback, absolute paths, or secrets in error responses.
- HTML output is escaped.
- External links validated against configured origins.
- POST /api/v1/operations only creates a database record; no external actions.
"""

from __future__ import annotations

import json
import os
import select
import socket
import sys
import threading
import time
import traceback
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote

from . import database
from .api_artifacts import ArtifactEndpoints
from .api_catalog import CatalogEndpoints
from .api_config import _V2ReadOnlyConfig
from .api_evidence import EvidenceEndpoints
from .api_operations import (
    _artifact_evidence_batch_cancel,
    _artifact_evidence_batches_create,
    _artifact_evidence_batches_preview,
    _artifact_sync_evidence,
    _cancel_operation,
    _create_operation,
    _enqueue_clock,
    _EnqueueDeadlineExpired,
    _require_admin_token,
)
from .api_provenance import ProvenanceEndpoints
from .api_queries import _expected_basis_for_attestation
from .api_read_handlers import (
    _artifact_evidence_batch_detail,
    _artifact_evidence_batch_items,
    _artifact_evidence_batches_list,
    _operation_detail,
    _operation_events,
    _operations_list,
    _worker_status,
)
from .api_validation import (
    _MAX_QUERY_VALUE_LEN,
    _HttpError,
    _validate_material_evidence_id,
)
from .config import Config, ConfigError, load_startup_config
from .config_v2 import ConfigV2Error, ValidatedConfigDocument
from .database import connect, migrate
from .models import Summary
from .object_store import BoundedObjectReadError, ObjectReadTimeout, ObjectStore
from .operations.queue import ERR_REQUEST_TOO_LARGE
from .scope_config_operator import (
    SCOPE_REQUEST_READ_DEADLINE_SECONDS,
    ReadDeadlineHandlerMixin,
    ScopeConsoleMixin,
)

# ---------------------------------------------------------------------------
# Static file serving
# ---------------------------------------------------------------------------

_STATIC_DIR = Path(__file__).resolve().parent / "static"
_STATIC_FILES: dict[str, tuple[str, bytes]] = {}

# Authoritative startup preload manifest.  The frozen coverage gate in
# tests/test_semantic_residue.py compares this declaration, the request-handler
# route table, and the actually loaded runtime set against the frozen expected
# static set; dropping an entry here (or from the routes) must fail the gate.
_STATIC_PRELOAD: tuple[str, ...] = (
    "index.html", "styles.css", "app-core.js",
    "app-catalog.js",
    "app-artifacts.js",
    "app-completion.js",
    "app-origins.js",
    "app-batch.js",
    "app-reports.js",
    "app.js",
)


def _load_static_files() -> None:
    """Preload static assets at startup so we don't hit disk on every request."""
    _STATIC_FILES.clear()
    for name in _STATIC_PRELOAD:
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


# ---------------------------------------------------------------------------
# Allowed HTTP methods per route
# ---------------------------------------------------------------------------

_ALLOWED_METHODS: dict[str, frozenset[str]] = {
    "/api/v1/healthz": frozenset({"GET", "HEAD"}),
    "/api/v1/summary": frozenset({"GET", "HEAD"}),
    "/api/v1/applications": frozenset({"GET", "HEAD"}),
    "/api/v1/repositories": frozenset({"GET", "HEAD"}),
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
    "/app-core.js": frozenset({"GET", "HEAD"}),
    "/app-catalog.js": frozenset({"GET", "HEAD"}),
    "/app-artifacts.js": frozenset({"GET", "HEAD"}),
    "/app-completion.js": frozenset({"GET", "HEAD"}),
    "/app-origins.js": frozenset({"GET", "HEAD"}),
    "/app-batch.js": frozenset({"GET", "HEAD"}),
    "/app-reports.js": frozenset({"GET", "HEAD"}),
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
# v0.1 scope-discovery-sync — Artifact-level external-evidence sync (write).
_SYNC_EVIDENCE_SUFFIX = "/sync-evidence"
_MATERIAL_REQUEST_SUFFIX = "/verification-request"


def _material_route_segment(path: str) -> str | None:
    if not path.startswith(_EVIDENCE_SUB_ROUTES_PREFIX) \
            or not path.endswith(_MATERIAL_REQUEST_SUFFIX):
        return None
    segment = path[_EVIDENCE_SUB_ROUTES_PREFIX_LEN:
                   -len(_MATERIAL_REQUEST_SUFFIX)]
    if not segment or "/" in segment:
        return None
    return segment

# SLSA Provenance read-only API (docs/SLSA-PROVENANCE-READ-API-DESIGN.md).
_PROVENANCE_PREFIX = "/api/v1/provenance/"
_PROVENANCE_PREFIX_LEN = len(_PROVENANCE_PREFIX)
_PROVENANCE_STATEMENT_SUFFIX = "/statement"
# Artifact sub-route: /api/v1/artifacts/{artifactId}/provenance
_ARTIFACT_PROVENANCE_SUFFIX = "/provenance"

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

# Bounds for Phase G1 harbor inventory list/detail endpoints.
_HARBOR_DEFAULT_LIMIT = 200
_HARBOR_MAX_LIMIT = 500
_HARBOR_MAX_OFFSET = 10_000

# Fallback for unknown routes — still only GET/HEAD for uniform 405.
_FALLBACK_ALLOWED = frozenset({"GET", "HEAD"})

MATERIAL_TOTAL_DEADLINE_SECONDS = 10.0
MATERIAL_WRITE_STALL_SECONDS = 2.0
MATERIAL_RESPONSE_MAX_BYTES = 24 * 1024 * 1024
MATERIAL_WRITE_CHUNK_BYTES = 64 * 1024


class _MaterialTimeout(Exception):
    pass


# ---------------------------------------------------------------------------
# Request handler
# ---------------------------------------------------------------------------

class _Handler(
    ReadDeadlineHandlerMixin,
    CatalogEndpoints,
    EvidenceEndpoints,
    ProvenanceEndpoints,
    ArtifactEndpoints,
    BaseHTTPRequestHandler,
):
    """Request handler with security headers, body limits, and safe errors."""

    config: Config = None       # type: ignore[assignment]
    db_path: str = ""            # type: ignore[assignment]
    objects_dir: str = ""        # type: ignore[assignment]

    # Mounted scope-console runtime (set by ``create_server`` when the API is
    # started from a configuration v2 document).  ``None`` keeps ``/scope``
    # unmounted for the legacy v1 config path and for read-only test servers.
    scope_runtime: Any = None

    # Inbound request-read total deadline D, frozen for the whole 8090 process
    # (API and /scope alike): request line + headers + body must arrive in D.
    read_deadline_seconds = SCOPE_REQUEST_READ_DEADLINE_SECONDS

    def setup(self) -> None:
        # t0 is the socket accept instant recorded by the server's
        # ``get_request`` hook, not handler/setup entry.  ``setup`` still runs
        # before any request byte is read, but with a synchronous keep-alive
        # or a delayed request line the two instants differ; only the accept
        # instant is the R11 P1-DEADLINE t0.
        accepted = None
        accepted_map = getattr(self.server, "_accepted_at_by_fd", None)
        if accepted_map is not None:
            try:
                accepted = accepted_map.get(self.request.fileno())
            except OSError:
                accepted = None
        if accepted is None:
            accepted = _enqueue_clock()
        self._request_accepted_at = accepted
        super().setup()

    def _abort_connection(self) -> None:
        self.close_connection = True
        try:
            self.connection.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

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
            if self._dispatch_scope("GET"):
                return
            self._check_content_length()
            self._route("GET")
        except _HttpError as exc:
            self._http_error_response(exc)
        except Exception:
            self._internal_error()

    def do_HEAD(self) -> None:
        try:
            if self._dispatch_scope("HEAD"):
                return
            self._check_content_length()
            self._route("HEAD")
        except _HttpError as exc:
            self._http_error_response(exc, body=False)
        except Exception:
            self._internal_error()

    def do_POST(self) -> None:
        try:
            if self._dispatch_scope("POST"):
                return
            path = self.path.split("?", 1)[0].rstrip("/") or "/"
            if path != "/api/v1/operations":
                self._check_content_length()
            self._route("POST")
        except _EnqueueDeadlineExpired:
            # R11 P1-DEADLINE: expiry closes the connection with no readable
            # response; it is never reported as a 408.
            self._abort_connection()
        except TimeoutError:
            self._abort_connection()
        except _HttpError as exc:
            self._http_error_response(exc)
        except Exception:
            self._internal_error()

    def do_PUT(self) -> None:
        if self._dispatch_scope("PUT"):
            return
        self._method_not_allowed("PUT")

    def do_PATCH(self) -> None:
        if self._dispatch_scope("PATCH"):
            return
        self._method_not_allowed("PATCH")

    def do_DELETE(self) -> None:
        if self._dispatch_scope("DELETE"):
            return
        self._method_not_allowed("DELETE")

    def do_OPTIONS(self) -> None:
        # The scope console answers OPTIONS with its own 405.  For every other
        # path the retained surface is unchanged (OPTIONS was never served).
        if self._dispatch_scope("OPTIONS"):
            return
        self.send_error(501, "Unsupported method ('OPTIONS')")

    # ---- mounted scope console ------------------------------------------

    def _dispatch_scope(self, method: str) -> bool:
        """Route ``/scope`` and ``/scope/...`` to the mounted console.

        Returns ``True`` when the request was served by the console.  Runs
        before the API content-length and route/method gates so the console's
        own frozen method matrix (405/404) and security headers apply.
        """
        runtime = self.scope_runtime
        if runtime is None:
            return False
        path = self.path.split("?", 1)[0]
        if path != "/scope" and not path.startswith("/scope/"):
            return False
        self.runtime = runtime
        self.scope_dispatch(method)
        return True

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

        path = self.path.split("?", 1)[0].rstrip("/") or "/"
        if (getattr(self, "command", "") == "POST"
                and path == "/api/v1/operations"):
            from .per_evidence_verification import MAX_REQUEST_BYTES
            if cl > MAX_REQUEST_BYTES:
                raise _HttpError(413, ERR_REQUEST_TOO_LARGE,
                                 "request body exceeds the applicable limit")
            return

        if cl > self.config.max_body_bytes:
            raise _HttpError(413, "payload_too_large",
                             f"request body exceeds limit of "
                             f"{self.config.max_body_bytes} bytes")

    # ---- routing --------------------------------------------------------

    def _route(self, method: str) -> None:
        body = method in ("GET", "POST")
        raw_path = self.path.split("?")[0]
        path = raw_path.rstrip("/") or "/"

        if path == "/api/v1/artifact-assessment-summaries" or (
            path.startswith(_ARTIFACTS_SUB_ROUTES_PREFIX) and path.endswith("/assessment")
        ):
            from .assessment.http import dispatch
            if dispatch(self, method, path, _expected_basis_for_attestation(self.config)):
                return

        # Sub-routes of /api/v1/operations/ allow POST for cancel.
        # Check this before the exact-path lookup so
        # /api/v1/operations/{id}/cancel bypasses _FALLBACK_ALLOWED.
        if path.startswith(_OPERATIONS_SUB_ROUTES_PREFIX):
            pass  # Allow any method through the initial check.
        elif path.startswith(_ARTIFACT_EVIDENCE_BATCHES_PREFIX):
            pass  # batch detail / items / cancel sub-routes (method checked below)
        elif path.startswith(_ARTIFACTS_SUB_ROUTES_PREFIX) \
                and path.endswith(_SYNC_EVIDENCE_SUFFIX):
            # POST-only write sub-route; the dispatch branch re-checks it.
            if method != "POST":
                raise _HttpError(405, "method_not_allowed",
                                 f"{method} is not allowed for {path}",
                                 headers={"Allow": "POST"})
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
        elif path == "/api/v1/repositories":
            self._repositories(body)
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
        elif path == "/app-core.js":
            self._static("app-core.js", body)
        elif path == "/app-catalog.js":
            self._static("app-catalog.js", body)
        elif path == "/app-artifacts.js":
            self._static("app-artifacts.js", body)
        elif path == "/app-completion.js":
            self._static("app-completion.js", body)
        elif path == "/app-origins.js":
            self._static("app-origins.js", body)
        elif path == "/app-batch.js":
            self._static("app-batch.js", body)
        elif path == "/app-reports.js":
            self._static("app-reports.js", body)
        elif path == "/app.js":
            self._static("app.js", body)
        else:
            # Evidence detail: /api/v1/evidence/{id}
            # Material request: /api/v1/evidence/{evidenceId}/verification-request
            if (path.startswith(_EVIDENCE_SUB_ROUTES_PREFIX)
                    and len(path) > _EVIDENCE_SUB_ROUTES_PREFIX_LEN):
                material_segment = _material_route_segment(raw_path)
                if material_segment is not None:
                    self._evidence_verification_request(
                        material_segment, body)
                else:
                    self._evidence_detail(
                        path[_EVIDENCE_SUB_ROUTES_PREFIX_LEN:], body)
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
            # v0.1 scope-discovery-sync Artifact evidence sync:
            # /api/v1/artifacts/{artifactId}/sync-evidence
            elif (path.startswith(_ARTIFACTS_SUB_ROUTES_PREFIX)
                  and path.endswith(_SYNC_EVIDENCE_SUFFIX)
                  and len(path) > (_ARTIFACTS_SUB_ROUTES_PREFIX_LEN
                                   + len(_SYNC_EVIDENCE_SUFFIX))):
                art_id = path[_ARTIFACTS_SUB_ROUTES_PREFIX_LEN:
                              -len(_SYNC_EVIDENCE_SUFFIX)]
                if method == "POST":
                    _artifact_sync_evidence(self, art_id)
                else:
                    raise _HttpError(405, "method_not_allowed",
                                     f"{method} is not allowed for {path}",
                                     headers={"Allow": "POST"})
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

    # ---- per-evidence verification material (Phase 4A) ------------------

    def _evidence_verification_request(
        self, raw_segment: str, body: bool,
    ) -> None:
        _require_admin_token(self)
        evidence_id = unquote(raw_segment)
        _validate_material_evidence_id(evidence_id)
        accepted_at = getattr(self, "_request_accepted_at", None)
        if accepted_at is None:
            accepted_at = _enqueue_clock()
        deadline_at = accepted_at + MATERIAL_TOTAL_DEADLINE_SECONDS
        try:
            self._check_material_deadline(deadline_at)
            payload = self._prepare_material(evidence_id, deadline_at)
            self._check_material_deadline(deadline_at)
            raw = _json_bytes(payload)
            self._check_material_deadline(deadline_at)
            if len(raw) > MATERIAL_RESPONSE_MAX_BYTES:
                raw = json.dumps(
                    {
                        "available": False,
                        "reasonCode": "material_response_too_large",
                    },
                    ensure_ascii=False, indent=2, allow_nan=False,
                ).encode("utf-8")
                self._check_material_deadline(deadline_at)
            self._check_material_deadline(deadline_at)
            self._send_material_response(200, raw, body, deadline_at)
        except _MaterialTimeout:
            self._send_material_timeout(body)
        except _HttpError as exc:
            self._send_material_error_if_time(exc, body, deadline_at)
        except Exception:
            self._send_material_failure_if_time(body, deadline_at)

    def _check_material_deadline(self, deadline_at: float | None) -> None:
        if deadline_at is not None and _enqueue_clock() >= deadline_at:
            raise _MaterialTimeout()

    def _set_material_write_timeout(self, deadline_at: float | None) -> None:
        if deadline_at is None:
            timeout = MATERIAL_WRITE_STALL_SECONDS
        else:
            remaining = deadline_at - _enqueue_clock()
            if remaining <= 0:
                raise _MaterialTimeout()
            timeout = min(remaining, MATERIAL_WRITE_STALL_SECONDS)
        if timeout <= 0:
            raise _MaterialTimeout()
        self.connection.settimeout(timeout)

    def _write_material_bytes(
        self, data: bytes, deadline_at: float | None,
    ) -> None:
        sock = self.connection
        try:
            previous_timeout = sock.gettimeout()
        except OSError:
            previous_timeout = None
        view = memoryview(data)
        offset = 0
        stall_deadline: float | None = None
        try:
            sock.setblocking(False)
            while offset < len(view):
                now = _enqueue_clock()
                if deadline_at is not None and now >= deadline_at:
                    raise _MaterialTimeout()
                if stall_deadline is None:
                    stall_deadline = now + MATERIAL_WRITE_STALL_SECONDS
                waits = [stall_deadline - now]
                if deadline_at is not None:
                    waits.append(deadline_at - now)
                wait_for = min(waits)
                if wait_for <= 0:
                    raise _MaterialTimeout()
                _, writable, _ = select.select([], [sock], [], wait_for)
                if not writable:
                    now = _enqueue_clock()
                    if deadline_at is not None and now >= deadline_at:
                        raise _MaterialTimeout()
                    if now >= stall_deadline:
                        raise _MaterialTimeout()
                    continue
                try:
                    sent = sock.send(
                        view[offset:offset + MATERIAL_WRITE_CHUNK_BYTES])
                except (BlockingIOError, InterruptedError):
                    sent = 0
                if sent == 0:
                    raise ConnectionResetError("material response closed")
                offset += sent
                stall_deadline = _enqueue_clock() + MATERIAL_WRITE_STALL_SECONDS
        finally:
            try:
                sock.settimeout(previous_timeout)
            except OSError:
                pass

    def _send_material_response(
        self, status: int, raw: bytes, body: bool,
        deadline_at: float | None,
    ) -> None:
        if deadline_at is not None:
            self._check_material_deadline(deadline_at)
        try:
            self._set_material_write_timeout(deadline_at)
        except _MaterialTimeout:
            raise
        except OSError:
            self._abort_connection()
            return
        try:
            self.send_response(status)
            self.send_header(
                "Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self._security_headers()
            self._set_material_write_timeout(deadline_at)
        except _MaterialTimeout:
            self._headers_buffer = []
            raise
        except OSError:
            self._headers_buffer = []
            self._abort_connection()
            return
        try:
            self.end_headers()
        except (OSError, TimeoutError):
            self._abort_connection()
            return
        if body and raw:
            try:
                self._write_material_bytes(raw, deadline_at)
            except (_MaterialTimeout, OSError, TimeoutError):
                self._abort_connection()

    def _send_material_timeout(self, body: bool) -> None:
        payload = _error_body(
            "material_timeout",
            "verification material preparation timed out")
        try:
            self._send_material_response(503, payload, body, None)
        except Exception:
            self._abort_connection()

    def _send_material_error_if_time(
        self, exc: _HttpError, body: bool, deadline_at: float,
    ) -> None:
        if _enqueue_clock() >= deadline_at:
            self._send_material_timeout(body)
            return
        payload = _error_body(exc.code, exc.message)
        try:
            self._send_material_response(exc.status, payload, body, deadline_at)
        except _MaterialTimeout:
            self._send_material_timeout(body)
        except Exception:
            self._abort_connection()

    def _send_material_failure_if_time(
        self, body: bool, deadline_at: float,
    ) -> None:
        if _enqueue_clock() >= deadline_at:
            self._send_material_timeout(body)
            return
        payload = _error_body(
            "storage_unavailable",
            "verification material storage is unavailable")
        try:
            self._send_material_response(503, payload, body, deadline_at)
        except _MaterialTimeout:
            self._send_material_timeout(body)
        except Exception:
            self._abort_connection()

    def _prepare_material(
        self, evidence_id: str, deadline_at: float,
    ) -> dict[str, Any]:
        from . import per_evidence_verification as pev
        from .operations.crl_observation_manifest import (
            CRL_OBSERVATION_PREDICATES,
        )

        objects_dir = getattr(self, "objects_dir", "") \
            or getattr(self.config, "objects_dir", "")
        store = ObjectStore(objects_dir)

        def _db(fn):
            self._check_material_deadline(deadline_at)
            try:
                value = fn()
            except (_HttpError, _MaterialTimeout):
                raise
            except Exception:
                if _enqueue_clock() >= deadline_at:
                    raise _MaterialTimeout()
                raise _HttpError(
                    503, "database_unavailable",
                    "could not query verification material")
            self._check_material_deadline(deadline_at)
            return value

        def _read_object(
            digest, declared, max_bytes,
            missing_code, too_large_code, mismatch_code, unreadable_code,
        ):
            if not isinstance(declared, int) or isinstance(declared, bool) \
                    or declared < 0:
                return None, mismatch_code
            try:
                raw = store.read_bounded(
                    digest, max_bytes=max_bytes, declared_size=declared,
                    deadline_at=deadline_at, clock=_enqueue_clock)
            except ObjectReadTimeout:
                raise _MaterialTimeout()
            except BoundedObjectReadError as exc:
                if exc.code == "missing":
                    return None, missing_code
                if exc.code == "too_large":
                    return None, too_large_code
                if exc.code == "unreadable":
                    return None, unreadable_code
                return None, mismatch_code
            except ValueError:
                return None, unreadable_code
            except OSError:
                raise _HttpError(
                    503, "storage_unavailable",
                    "verification material storage is unavailable")
            self._check_material_deadline(deadline_at)
            if raw is None:
                return None, missing_code
            if not isinstance(digest, str) or len(raw) != declared \
                    or pev.sha256_hex(raw) != digest:
                return None, mismatch_code
            return raw, None

        def _unavailable(reason: str) -> dict[str, Any]:
            return {"available": False, "reasonCode": reason}

        basis_available = pev.complete_basis(
            pev.expected_basis_from_config(self.config)) is not None

        def _row_dict(row):
            if isinstance(row, dict):
                return row
            keys = getattr(row, "keys", None)
            if callable(keys):
                return {key: row[key] for key in keys()}
            return {}

        try:
            conn_manager = database.open_connection(self.db_path)
            conn = conn_manager.__enter__()
        except Exception:
            raise _HttpError(
                503, "database_unavailable",
                "could not query verification material")
        try:
            self._check_material_deadline(deadline_at)
            try:
                conn.execute("PRAGMA query_only = ON")
                query_only = conn.execute("PRAGMA query_only").fetchone()
                if query_only is None or query_only[0] != 1:
                    raise _HttpError(
                        503, "database_unavailable",
                        "could not open read-only material database")
                remaining = deadline_at - _enqueue_clock()
                if remaining <= 0:
                    raise _MaterialTimeout()
                busy_ms = max(0, min(int(remaining * 1000), 10_000))
                conn.execute(f"PRAGMA busy_timeout = {busy_ms}")
                self._check_material_deadline(deadline_at)
                set_progress = getattr(
                    conn, "set_progress_handler", None)
                if callable(set_progress):
                    set_progress(
                        lambda: _enqueue_clock() >= deadline_at, 1000)
            except (_HttpError, _MaterialTimeout):
                raise
            except Exception:
                raise _HttpError(
                    503, "database_unavailable",
                    "could not query verification material")
            try:
                conn.execute("BEGIN")
            except Exception:
                if _enqueue_clock() >= deadline_at:
                    raise _MaterialTimeout()
                raise _HttpError(
                    503, "database_unavailable",
                    "could not query verification material")
            try:
                return _prepare_material_snapshot(
                    conn, store, evidence_id, deadline_at, pev,
                    CRL_OBSERVATION_PREDICATES, _db, _read_object,
                    _unavailable, _row_dict, basis_available)
            finally:
                set_progress = getattr(
                    conn, "set_progress_handler", None)
                if callable(set_progress):
                    try:
                        set_progress(None, 0)
                    except Exception:
                        pass
                try:
                    conn.rollback()
                except Exception:
                    pass
        finally:
            try:
                conn_manager.__exit__(None, None, None)
            except Exception:
                pass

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
                       *, raw: bytes | None = None,
                       headers: dict[str, str] | None = None,
                       deadline_at: float | None = None) -> None:
        if raw is None:
            raw = _json_bytes(obj)
        self._apply_write_deadline(deadline_at)
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self._security_headers()
        self._apply_write_deadline(deadline_at)
        self.end_headers()
        if body:
            self._apply_write_deadline(deadline_at)
            self.wfile.write(raw)

    def _apply_write_deadline(self, deadline_at: float | None) -> None:
        if deadline_at is None:
            return
        remaining = deadline_at - _enqueue_clock()
        if remaining <= 0:
            raise _EnqueueDeadlineExpired()
        try:
            self.connection.settimeout(remaining)
        except OSError:
            raise _EnqueueDeadlineExpired()


def _new_material_request_id() -> str:
    return "req-" + uuid.uuid4().hex


def _prepare_material_snapshot(
    conn, store, evidence_id: str, deadline_at: float, pev,
    CRL_OBSERVATION_PREDICATES, _db, _read_object, _unavailable, _row_dict,
    basis_available: bool,
) -> dict[str, Any]:
    def _check():
        if _enqueue_clock() >= deadline_at:
            raise _MaterialTimeout()

    _check()
    evidence_row = _db(lambda: conn.execute(
        "SELECT * FROM evidence_records WHERE id = ?",
        (evidence_id,)).fetchone())
    if evidence_row is None:
        raise _HttpError(404, "not_found", "evidence record not found")
    evidence = dict(evidence_row)
    artifact_id = evidence.get("artifact_id")
    if not isinstance(artifact_id, str) or not artifact_id:
        raise _HttpError(
            503, "database_unavailable",
            "artifact association is unavailable")
    artifact_row = _db(lambda: conn.execute(
        "SELECT id, repository_uri, digest_algorithm, digest_hex "
        "FROM artifacts WHERE id = ?", (artifact_id,)).fetchone())
    if artifact_row is None:
        raise _HttpError(
            503, "database_unavailable",
            "artifact association is unavailable")
    artifact = dict(artifact_row)
    if not isinstance(artifact.get("id"), str) \
            or not isinstance(artifact.get("repository_uri"), str) \
            or not artifact["repository_uri"] \
            or artifact.get("digest_algorithm") != "sha256" \
            or not pev.is_hex64(artifact.get("digest_hex")):
        raise _HttpError(
            503, "database_unavailable",
            "artifact association is unavailable")
    scope_row = _db(lambda: conn.execute(
        "SELECT status FROM scope_repositories WHERE repository_uri = ?",
        (artifact["repository_uri"],)).fetchone())
    if scope_row is None:
        raise _HttpError(
            403, "target_not_allowed",
            "repository is not in the authoritative scope")
    members = _db(lambda: pev.crl_observation_members(
        conn, artifact["id"]))
    predicate = evidence.get("predicate_type")
    producer = evidence.get("producer_id")
    discovery = evidence.get("discovery_method")
    statement_sha = evidence.get("statement_sha256")
    crl_shape = (
        producer == "crl-observation"
        and discovery == "crl_observation"
        and isinstance(predicate, str)
        and predicate in CRL_OBSERVATION_PREDICATES)
    if predicate == pev.MANIFEST_PREDICATE:
        return _unavailable("unsupported_route")
    if crl_shape:
        member_keys = {
            (m.predicate_type, m.producer_id, m.statement_sha256)
            for m in members
        }
        if not isinstance(statement_sha, str) \
                or (predicate, producer, statement_sha) not in member_keys:
            return _unavailable("manifest_member_not_current")
        route = "manifest"
    elif producer == "crl-observation" \
            or predicate not in pev.SUPPORTED_PREDICATES:
        return _unavailable("unsupported_evidence")
    else:
        route = "external"
    if not basis_available:
        return _unavailable("basis_unavailable")
    if evidence.get("subject_uri") != artifact["repository_uri"] \
            or evidence.get("subject_digest_hex") != artifact["digest_hex"]:
        return _unavailable("subject_mismatch")
    _check()
    if _db(lambda: pev.has_active_verify_evidence_operation(
            conn, artifact["id"], evidence_id)):
        return _unavailable("operation_active")
    if route == "external":
        if not isinstance(statement_sha, str) \
                or not pev.is_hex64(statement_sha) \
                or not isinstance(predicate, str) \
                or not isinstance(evidence.get("envelope_sha256"), str):
            return _unavailable("evidence_statement_mismatch")
        envelope_sha = evidence.get("envelope_sha256")
        raw, reason = _read_object(
            envelope_sha, evidence.get("envelope_size_bytes"),
            pev.MAX_OBJECT_BYTES, "evidence_object_missing",
            "evidence_object_too_large", "evidence_object_mismatch",
            "evidence_object_unreadable")
        if reason is not None:
            return _unavailable(reason)
        _check()
        try:
            reason = pev.validate_external_bundle_binding(
                raw,
                repository_uri=artifact["repository_uri"],
                artifact_digest_hex=artifact["digest_hex"],
                predicate_type=predicate,
                statement_sha256=statement_sha)
        except RecursionError:
            return _unavailable("evidence_bundle_invalid")
        _check()
        if reason is not None:
            return _unavailable(reason)
        metadata = {
            "object": {
                "mediaType": pev.BUNDLE_MEDIA_TYPE,
                "sha256": envelope_sha,
                "sizeBytes": len(raw),
            },
            "statement": {
                "sha256": statement_sha,
                "predicateType": predicate,
            },
            "subject": {
                "repositoryUri": artifact["repository_uri"],
                "digest": "sha256:" + artifact["digest_hex"],
            },
        }
        _check()
        request = pev.build_external_request(
            metadata, raw, request_id=_new_material_request_id())
        _check()
        target = {
            "kind": "evidence",
            "artifactId": artifact["id"],
            "evidenceId": evidence_id,
            "repositoryUri": artifact["repository_uri"],
            "digest": "sha256:" + statement_sha,
        }
        return {
            "available": True,
            "kind": pev.EXTERNAL_BUNDLE_KIND,
            "target": target,
            "request": request,
        }
    _check()
    current_set_digest = (
        pev.compute_set_digest_v1(members) if members else None)
    _check()
    if current_set_digest is None:
        return _unavailable("manifest_member_not_current")
    candidate = _db(lambda: pev.select_latest_signed_manifest_candidate(
        conn, artifact["id"],
        subject_uri=artifact["repository_uri"],
        subject_digest_hex=artifact["digest_hex"],
        set_digest=current_set_digest))
    if candidate is None:
        return _unavailable("manifest_object_missing")
    row = _row_dict(candidate)
    row_object_sha = row.get("signature_object_sha256")
    raw, reason = _read_object(
        row_object_sha, row.get("size_bytes"), pev.MAX_SIGNED_MANIFEST_BYTES,
        "manifest_object_missing", "manifest_object_too_large",
        "manifest_object_mismatch", "manifest_object_mismatch")
    if reason is not None:
        return _unavailable(reason)
    _check()
    try:
        derived = pev.derive_manifest_bundle(raw)
    except (pev.PerEvidenceRequestError, RecursionError):
        return _unavailable("manifest_content_mismatch")
    _check()
    if derived["predicateType"] != pev.MANIFEST_PREDICATE \
            or derived["manifestSha256"] != row.get("manifest_sha256"):
        return _unavailable("manifest_content_mismatch")
    if derived["setDigest"] != current_set_digest \
            or row.get("set_digest") != current_set_digest:
        return _unavailable("manifest_set_digest_not_current")
    expected_name = (
        artifact["repository_uri"][len("oci://"):]
        if artifact["repository_uri"].startswith("oci://")
        else artifact["repository_uri"])
    if derived["subjectName"] != expected_name \
            or derived["subjectDigestHex"] != artifact["digest_hex"]:
        return _unavailable("manifest_subject_mismatch")
    _check()
    oracle = _db(lambda: pev.select_signed_manifest_object(
        conn, artifact["id"],
        subject_uri=artifact["repository_uri"],
        subject_digest_hex=artifact["digest_hex"],
        manifest_sha256=derived["manifestSha256"],
        set_digest=current_set_digest,
        set_digest_version=pev.SET_DIGEST_VERSION_V1))
    if oracle is None:
        return _unavailable("manifest_object_mismatch")
    oracle_row = _row_dict(oracle)
    for field in (
            "id", "signature_object_sha256", "size_bytes",
            "manifest_sha256", "set_digest", "set_digest_version",
            "artifact_id", "subject_uri", "subject_digest_hex",
            "subject_digest_algorithm"):
        if oracle_row.get(field) != row.get(field):
            return _unavailable("manifest_object_mismatch")
    if not isinstance(statement_sha, str) or not pev.is_hex64(statement_sha):
        return _unavailable("manifest_member_not_current")
    _check()
    request = {
        "protocolVersion": "1",
        "requestId": _new_material_request_id(),
        "kind": pev.MANIFEST_KIND,
        "object": {
            "mediaType": pev.BUNDLE_MEDIA_TYPE,
            "sha256": row_object_sha,
            "sizeBytes": row.get("size_bytes"),
        },
        "statement": {"predicateType": pev.MANIFEST_PREDICATE},
        "subject": {
            "repositoryUri": artifact["repository_uri"],
            "digest": "sha256:" + artifact["digest_hex"],
        },
        "manifest": {
            "sha256": derived["manifestSha256"],
            "setDigest": current_set_digest,
            "setDigestVersion": pev.SET_DIGEST_VERSION_V1,
        },
    }
    target = {
        "kind": "evidence",
        "artifactId": artifact["id"],
        "evidenceId": evidence_id,
        "repositoryUri": artifact["repository_uri"],
        "digest": "sha256:" + statement_sha,
    }
    _check()
    return {
        "available": True,
        "kind": pev.MANIFEST_KIND,
        "target": target,
        "request": request,
    }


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

# ---------------------------------------------------------------------------
# Server factory
# ---------------------------------------------------------------------------

class _EnqueueHTTPServer(HTTPServer):
    """HTTPServer that records the socket accept instant as the t0 anchor."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        self._accepted_at_by_fd: dict[int, float] = {}
        super().__init__(*args, **kwargs)

    def get_request(self) -> tuple[Any, Any]:
        request, address = super().get_request()
        self._accepted_at_by_fd[request.fileno()] = _enqueue_clock()
        return request, address

    def close_request(self, request: Any) -> None:
        try:
            self._accepted_at_by_fd.pop(request.fileno(), None)
        except OSError:
            pass
        super().close_request(request)


def create_server(
    config: Config, db_path: str, scope_runtime: Any = None,
) -> HTTPServer:
    """Create an HTTPServer bound to ``config.listen_host:config.listen_port``.

    Each HTTP request opens its own independent SQLite connection via
    ``database.open_connection()``.  The connection is closed when the
    request completes.  When *scope_runtime* is supplied (configuration v2),
    the same single listener additionally serves the ``/scope`` console.
    """

    class BoundHandler(_Handler, ScopeConsoleMixin):
        pass

    BoundHandler.config = config
    BoundHandler.db_path = db_path
    BoundHandler.objects_dir = config.objects_dir
    BoundHandler.scope_runtime = scope_runtime

    return _EnqueueHTTPServer(
        (config.listen_host, config.listen_port), BoundHandler)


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


def _main_v2(
    doc: ValidatedConfigDocument,
    raw_document: dict[str, Any] | None = None,
    raw_sha256: str = "",
) -> None:
    """Serve the read-only API and the ``/scope`` console from a v2 document.

    The Web role resolves no Worker/Verifier/Signer secret.  The one bounded
    exception is the ``/scope`` console's server-fixed, read-only Provider
    inventory/resolve calls for the explicitly selected adapter; every scope
    write still happens only in the Worker transaction.  The console consumes
    the SAME single-read raw document and validated document the API loaded —
    it never re-reads or re-validates.

    The bind is enforced loopback-only (``127.0.0.1`` / ``::1``); any other
    value — including the legacy ``0.0.0.0`` default — is refused here and by
    the Developer Alpha launcher.
    """
    for warning in getattr(doc, "config_warnings", ()):
        print(f"CONFIG WARNING: {warning}", file=sys.stderr)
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

    # The raw SHA is the loader's bootstrap witness; the console seam consumes
    # the raw document, never a second read or re-validation.
    del raw_sha256
    from .scope_config_operator import _EnvSecretResolver, build_runtime
    scope_runtime = build_runtime(
        doc=doc,
        base_raw=raw_document if isinstance(raw_document, dict) else {},
        resolver=_EnvSecretResolver(),
        listen_host=listen_host,
        port=listen_port,
        data_dir=data_dir,
    )

    _load_static_files()
    db_conn = connect(config.db_path)
    try:
        applied = migrate(db_conn)
        if applied:
            print(f"Migrations applied: {applied}")
        from .config_v2_assembly import require_target_applications
        require_target_applications(db_conn, doc)
    except ConfigV2Error as exc:
        db_conn.close()
        print(f"CONFIG ERROR: {exc}", file=sys.stderr)
        sys.exit(2)
    except Exception:
        db_conn.close()
        raise
    finally:
        db_conn.close()
    server = create_server(
        config, config.db_path, scope_runtime=scope_runtime)
    print(f"Control Plane {config.listen_host}:{config.listen_port}")
    print(f"Data directory: {config.data_dir}")
    print("[main] read-only Web + /scope console (configuration v2)")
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
        loaded, _raw_sha, raw_document = load_startup_config(args.config)
    except (ConfigError, ConfigV2Error) as exc:
        print(f"CONFIG ERROR: {exc}", file=sys.stderr)
        sys.exit(1)

    if isinstance(loaded, ValidatedConfigDocument):
        _main_v2(loaded, raw_document, _raw_sha)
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
