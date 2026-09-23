"""Scope console — merged into the 8090 API process at ``/scope``.

Formerly the standalone loopback ``http.server`` operator tool; the
standalone listener is retired and this module is now mounted by
``python -m crl.api`` as the server-rendered selection console.  It keeps its
own request gates and its own frozen response headers and does not reuse the
read-only API's JSON route table.

Frozen route/method surface (relative to the ``/scope`` mount prefix):

- POST-only (session mutation or bounded read-only Provider inventory/resolve
  over the server-fixed, explicitly selected adapter):
  ``/scope/inventory`` (enumerate/refetch), ``/scope/select``,
  ``/scope/resolve``, ``/scope/confirm``, ``/scope/clear`` — exact Host/Origin
  check plus CSRF token.
- GET-only (idempotent rendering of in-memory state, zero network, zero
  mutation): ``/scope``, ``/scope/candidates``, ``/scope/preview``,
  ``/scope/diff``, ``/scope/export``, ``/scope/status``.  Any query string on a
  GET is refused (405).
- Anything else: unknown path → 404; wrong method on a known route → 405.

Every response carries the frozen headers from :mod:`crl.scope_config_pages`.
Zero server-side session persistence: candidates live in one
:class:`OperatorSession`; the only bytes leaving the process are rendered pages
and the explicit JSON download.  Scope writes still happen ONLY in the Worker
transaction; the request thread only enqueues the Operation.
"""

from __future__ import annotations

import hashlib
import hmac
import io
import json
import os
import re
import sys
import time
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler
from typing import Any, NoReturn
from urllib.parse import urlsplit

from .adapters.capabilities import AdapterContractError
from .adapters.repository_inventory import (
    OCI_REPOSITORY_INVENTORY_IMPLEMENTATION,
    InventoryBudget,
    implementation_supports_repository_inventory,
)
from .collectors.oci_named_resolve import (
    INVENTORY_PARTIAL,
    OciNamedResolver,
)
from .config_v2 import ConfigV2Error, ValidatedConfigDocument
from .config_v2_assembly import (
    OperatorScopedAuth,
    RoleAssembly,
    SecretResolver,
    assemble_operator_adapter,
    assemble_operator_metadata,
)
from .scope_config_inventory import (
    WALK_SOFT_BUDGET_SECONDS,
    run_inventory,
)
from .shared import utcnow
from .scope_config_pages import (
    MOUNT_PREFIX,
    SECURITY_HEADERS,
    candidates_page,
    confirm_form,
    error_page,
    inventory_flat_fragment,
    inventory_groups_fragment,
    inventory_page,
    manual_page,
    page,
    preview_page,
    resolve_page,
    start_page,
    status_page,
)
from .scope_config_render import (
    INPUT_REJECTED,
    SELF_CHECK_FAILED,
    RenderInputError,
    OutputLimitError,
    SelfCheckError,
    make_target_key,
    normalize_digest,
    normalize_repository,
    normalize_tag,
    render_candidate_targets,
    render_full_document,
    resolve_collection_adapter,
    selection_report,
    self_check,
    unified_diff,
)
from .scope_config_session import (
    SELECTION_ENTRIES_MAX,
    OperatorSession,
    RepositoryCandidate,
    merge_candidates,
    new_csrf_token,
    utc_observed_at,
)
from .database import open_connection
from .operations.queue import (
    SELECTION_DIGESTS_PER_TARGET_MAX,
    SELECTION_OPERATION_TYPE,
    SELECTION_REQUEST_SCHEMA,
    SELECTION_TAGS_PER_TARGET_MAX,
    SELECTION_TARGET_KIND,
    SELECTION_TARGET_URI,
    create_operation,
)

# ---------------------------------------------------------------------------
# Frozen error codes (task error_codes.mapping; provider text never bubbles)
# ---------------------------------------------------------------------------

OPERATOR_ORIGIN_REJECTED = "operator_origin_rejected"
OPERATOR_CSRF_REJECTED = "operator_csrf_rejected"
OPERATOR_METHOD_NOT_ALLOWED = "operator_method_not_allowed"
OPERATOR_FORBIDDEN_FIELD = "operator_forbidden_field"
OPERATOR_BODY_TOO_LARGE = "operator_body_too_large"
OPERATOR_INPUT_REJECTED = INPUT_REJECTED
OPERATOR_SESSION_EXPIRED = "operator_session_expired"
OPERATOR_VERSION_CONFLICT = "operator_version_conflict"
OPERATOR_UNKNOWN_ADAPTER = "operator_unknown_adapter"
OPERATOR_UNKNOWN_APPLICATION = "operator_unknown_application"
SELF_CHECK_FAILED_CODE = SELF_CHECK_FAILED
INVENTORY_CAPABILITY_MISSING = "inventory_capability_missing"
OUTPUT_LIMIT_EXCEEDED = "output_limit_exceeded"
# v0.1 Slice 1: enqueue path failures (never expose DB/engine internals).
OPERATOR_QUEUE_UNAVAILABLE = "operator_queue_unavailable"
OPERATOR_NO_COLLECT_ADAPTER = "operator_no_collect_adapter"
OPERATOR_ENQUEUE_FAILED = "operator_enqueue_failed"

_OCI_NOT_FOUND_CODES = frozenset({
    "oci_repository_not_found",
    "oci_manifest_or_tag_not_found",
})

# ---------------------------------------------------------------------------
# Frozen numeric bounds (task numeric_bounds)
# ---------------------------------------------------------------------------

POST_BODY_BYTES_MAX = 524288
SELECTION_FILE_BYTES_MAX = 262144
OUTPUT_BYTES_MAX = 1048576
MULTIPART_FIELDS_MAX = 4
MULTIPART_FIELD_NAME_LENGTH_MAX = 64
MULTIPART_SINGLE_FIELD_HEADERS_BYTES_MAX = 2048
MULTIPART_ALLOWED_FIELDS = frozenset({"csrf_token", "repositories_file"})
URLENCODED_PAIRS_MAX = 20000

# Inbound request-read total deadline D (design §4 / I-6): from the point the
# handler becomes observable, the request line + headers + body must be read
# in full within D seconds or the connection is closed with zero side effects
# and the single request thread returns to accept.  D does NOT bound the
# processing segment.  Frozen in tests (10-30s window; coder-chosen).
SCOPE_REQUEST_READ_DEADLINE_SECONDS = 10

# The console is served by the API process under one fixed mount prefix; the
# canonical constant lives beside the page links (crl.scope_config_pages).
# API-legal loopback bind domain (the mounted constructor accepts the same
# host surface as the API, including 8080).
LOOPBACK_BINDS = frozenset({"127.0.0.1", "::1"})

# Browser-submitted infrastructure fields are never legitimate input.
FORBIDDEN_BODY_FIELDS = frozenset({
    "origin", "credential", "header", "realm", "network_policy", "proxy",
    "token", "secret", "password", "authorization",
})

# POST routes and their exact urlencoded field shapes ("*" = repeatable).
POST_FIELD_SHAPES = {
    "/inventory": {"csrf_token": 1, "refetch": "?",
                   "idempotency_token": "?"},
    "/select": {
        "csrf_token": 1, "adapter_id": "?", "application": "?",
        "repo": "*", "withdraw": "?", "single": "?", "bulk": "?",
    },
    "/resolve": {"csrf_token": 1, "idempotency_token": "?",
                 "resolve_now": "?"},
    "/confirm": {
        "csrf_token": 1, "idempotency_token": "?",
        "version": "?", "confirm_ack": "?",
    },
    "/clear": {"csrf_token": 1},
}
# Per-repository selection inputs on /resolve use "tags:<repo>" /
# "digests:<repo>" field names plus "list_tags:<repo>" refresh flags
# (validated structurally below).
RESOLVE_FIELD_PREFIXES = ("tags:", "digests:", "list_tags:")

GET_ROUTES = frozenset({
    "/", "/candidates", "/preview", "/diff", "/export", "/status",
})
POST_ROUTES = frozenset(POST_FIELD_SHAPES)


class OperatorError(Exception):
    """A fail-closed operator refusal (stable code, value-free reason)."""

    def __init__(
        self, code: str, reason: str, http_status: int = 400,
    ) -> None:
        super().__init__(code, reason)
        self.code = code
        self.reason = reason
        self.http_status = http_status


# ---------------------------------------------------------------------------
# Body parsing (urlencoded strict; minimal bounded multipart)
# ---------------------------------------------------------------------------

def parse_urlencoded(
    body: bytes, shape: dict[str, str],
) -> dict[str, list[str]]:
    """Parse an urlencoded body against an exact field shape.

    Unknown fields → ``operator_forbidden_field`` when infrastructure-ish,
    else ``operator_input_rejected``; cardinality violations likewise.
    ``tags:``/``digests:`` prefixed fields pass through for /resolve.
    """
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        raise OperatorError(
            OPERATOR_INPUT_REJECTED, "form body is not valid UTF-8")
    pairs: list[tuple[str, str]] = []
    for chunk in text.split("&"):
        if not chunk:
            continue
        name, sep, value = chunk.partition("=")
        if not sep:
            raise OperatorError(
                OPERATOR_INPUT_REJECTED, "form pair without '='")
        pairs.append((_unquote(name), _unquote(value)))
    if len(pairs) > URLENCODED_PAIRS_MAX:
        raise OperatorError(
            OPERATOR_INPUT_REJECTED, "form has too many fields")
    fields: dict[str, list[str]] = {}
    for name, value in pairs:
        if name in FORBIDDEN_BODY_FIELDS:
            raise OperatorError(
                OPERATOR_FORBIDDEN_FIELD,
                "browser-submitted infrastructure field rejected")
        known = name in shape
        prefixed = name.startswith(RESOLVE_FIELD_PREFIXES) and ":" in name
        if not known and not prefixed:
            raise OperatorError(
                OPERATOR_INPUT_REJECTED,
                f"unexpected form field '{name[:32]}'")
        if len(name) > MULTIPART_FIELD_NAME_LENGTH_MAX:
            raise OperatorError(
                OPERATOR_INPUT_REJECTED, "form field name too long")
        fields.setdefault(name, []).append(value)
    for name, cardinality in shape.items():
        count = len(fields.get(name, []))
        if cardinality == 1 and count != 1:
            raise OperatorError(
                OPERATOR_INPUT_REJECTED,
                f"form field '{name}' must appear exactly once")
        if cardinality == "?" and count > 1:
            raise OperatorError(
                OPERATOR_INPUT_REJECTED,
                f"form field '{name}' must appear at most once")
    return fields


def _unquote(value: str) -> str:
    from urllib.parse import unquote_plus
    return unquote_plus(value, encoding="utf-8", errors="strict")


def parse_multipart(
    body: bytes, content_type: str,
) -> dict[str, list[tuple[str | None, bytes]]]:
    """Parse a bounded multipart body (file import on /select only).

    Returns ``{field_name: [(filename_or_None, payload)]}``.  Structural
    violations (unknown field, >4 fields, >64-char names, >2048-byte
    per-part headers) map to ``operator_input_rejected`` with zero caller
    state change; bodies over the total budget never reach this parser.
    """
    boundary = _multipart_boundary(content_type)
    delimiter = b"--" + boundary
    if not body.endswith(delimiter + b"--") \
            and not body.endswith(delimiter + b"--\r\n"):
        raise OperatorError(
            OPERATOR_INPUT_REJECTED, "multipart body missing close boundary")
    raw_parts = body.split(delimiter)
    prologue = raw_parts[0]
    if prologue not in (b"", b"\r\n"):
        raise OperatorError(
            OPERATOR_INPUT_REJECTED, "multipart prologue must be empty")
    fields: dict[str, list[tuple[str | None, bytes]]] = {}
    count = 0
    for raw in raw_parts[1:]:
        if raw in (b"--", b"--\r\n", b"", b"\r\n"):
            continue
        count += 1
        if count > MULTIPART_FIELDS_MAX:
            raise OperatorError(
                OPERATOR_INPUT_REJECTED, "multipart has too many fields")
        if not raw.startswith(b"\r\n"):
            raise OperatorError(
                OPERATOR_INPUT_REJECTED, "multipart part framing invalid")
        head, sep, payload = raw[2:].partition(b"\r\n\r\n")
        if not sep:
            raise OperatorError(
                OPERATOR_INPUT_REJECTED, "multipart part headers invalid")
        if len(head) > MULTIPART_SINGLE_FIELD_HEADERS_BYTES_MAX:
            raise OperatorError(
                OPERATOR_INPUT_REJECTED,
                "multipart part headers exceed 2048 bytes")
        if payload.endswith(b"\r\n"):
            payload = payload[:-2]
        disposition: str | None = None
        for line in head.split(b"\r\n"):
            try:
                text = line.decode("latin-1")
            except UnicodeDecodeError:
                raise OperatorError(
                    OPERATOR_INPUT_REJECTED,
                    "multipart part headers must be latin-1")
            lower = text.lower()
            if lower.startswith("content-disposition:"):
                disposition = text
            elif lower.startswith("content-type:"):
                continue
            else:
                raise OperatorError(
                    OPERATOR_INPUT_REJECTED,
                    "multipart part carries an unexpected header")
        if disposition is None:
            raise OperatorError(
                OPERATOR_INPUT_REJECTED,
                "multipart part misses content-disposition")
        name = _disposition_param(disposition, "name")
        if name is None or not name \
                or len(name) > MULTIPART_FIELD_NAME_LENGTH_MAX:
            raise OperatorError(
                OPERATOR_INPUT_REJECTED, "multipart field name invalid")
        if name in FORBIDDEN_BODY_FIELDS:
            raise OperatorError(
                OPERATOR_FORBIDDEN_FIELD,
                "browser-submitted infrastructure field rejected")
        if name not in MULTIPART_ALLOWED_FIELDS:
            raise OperatorError(
                OPERATOR_INPUT_REJECTED,
                f"unexpected multipart field '{name[:32]}'")
        filename = _disposition_param(disposition, "filename")
        fields.setdefault(name, []).append((filename, payload))
    if not fields:
        raise OperatorError(
            OPERATOR_INPUT_REJECTED, "multipart body carries no fields")
    return fields


def _multipart_boundary(content_type: str) -> bytes:
    parts = content_type.split(";")
    boundary: str | None = None
    for part in parts[1:]:
        name, sep, value = part.partition("=")
        if sep and name.strip().lower() == "boundary":
            boundary = value.strip().strip('"')
    if not boundary or len(boundary) > 128:
        raise OperatorError(
            OPERATOR_INPUT_REJECTED, "multipart boundary missing/invalid")
    try:
        return boundary.encode("ascii")
    except UnicodeEncodeError:
        raise OperatorError(
            OPERATOR_INPUT_REJECTED, "multipart boundary must be ascii")


def _disposition_param(disposition: str, param: str) -> str | None:
    for chunk in disposition.split(";")[1:]:
        name, sep, value = chunk.partition("=")
        if sep and name.strip().lower() == param:
            return value.strip().strip('"')
    return None


# ---------------------------------------------------------------------------
# Manual line parsing (pure; whole-batch overflow refusal)
# ---------------------------------------------------------------------------

def parse_manual_lines(
    text: str, source: str,
) -> tuple[list[str], list[str], list[str]]:
    """Parse bulk/file text into repository paths (R2 §6.3).

    Returns ``(accepted, errors, notices)`` where errors carry 1-based
    physical line numbers and notices cover dedup skips.  Blank lines are
    skipped silently.  Callers refuse the whole batch when ``errors`` is
    non-empty or the entry cap is exceeded — never a partial import.
    """
    accepted: list[str] = []
    errors: list[str] = []
    notices: list[str] = []
    seen: set[str] = set()
    for lineno, raw_line in enumerate(text.split("\n"), start=1):
        stripped = raw_line.strip()
        if not stripped:
            continue
        try:
            path = normalize_repository(stripped)
        except RenderInputError as exc:
            errors.append(f"line {lineno}: {exc.reason}")
            continue
        if path in seen:
            notices.append(f"line {lineno}: duplicate path ignored")
            continue
        seen.add(path)
        accepted.append(path)
    return accepted, errors, notices


# ---------------------------------------------------------------------------
# Server configuration and request handling
# ---------------------------------------------------------------------------

@dataclass(slots=True)
class OperatorRuntime:
    """Startup-frozen console runtime (no per-request configuration).

    Built by the API startup from the single-read raw v2 document and its
    already-validated document; the console never re-reads or re-validates.
    """

    doc: ValidatedConfigDocument
    base_raw: dict[str, Any]
    assembly: RoleAssembly
    resolver: SecretResolver
    listen_host: str
    port: int
    session: OperatorSession
    data_dir: str

    @property
    def host_header(self) -> str:
        return _host_header(self.listen_host, self.port)

    @property
    def origin(self) -> str:
        return f"http://{self.host_header}"

    def registry_adapters(self) -> list[tuple[str, str, str]]:
        """Declared Registry adapters: (id, implementation, origin)."""
        rows = []
        for adapter in self.doc.adapters:
            if adapter.kind not in ("oci", "harbor"):
                continue
            rows.append((
                adapter.id,
                adapter.implementation,
                adapter.registry_origin or "",
            ))
        return sorted(rows)

    def applications(self) -> list[str]:
        return sorted(app.slug for app in self.doc.applications)


def _host_header(host: str, port: int) -> str:
    """Format a Host header value, bracketing IPv6 literals."""
    literal = f"[{host}]" if ":" in host else host
    return f"{literal}:{port}"


def _fail_startup(reason: str) -> "NoReturn":
    raise SystemExit(f"scope_config_operator: {reason}")


def build_runtime(
    *,
    doc: ValidatedConfigDocument,
    base_raw: dict[str, Any],
    resolver: SecretResolver,
    listen_host: str,
    port: int,
    data_dir: str,
) -> OperatorRuntime:
    """Assemble the mounted console runtime (mounted-runtime seam).

    Consumes the API-parsed listen host/port/data dir, the already-validated
    document and the same single-read raw document.  It does NOT read a file
    or re-validate the document; host/port follow the API's legal domain.
    """
    if listen_host not in LOOPBACK_BINDS:
        _fail_startup(
            "listen_host must be 127.0.0.1 or ::1 (loopback-only tool)")
    if isinstance(port, bool) or not isinstance(port, int) \
            or not 0 <= port <= 65535:
        _fail_startup("port must be an int in 0..65535 (0 = ephemeral)")
    if not isinstance(base_raw, dict):
        _fail_startup("base_raw must be the startup raw document object")
    try:
        assembly = assemble_operator_metadata(doc)
    except ConfigV2Error as exc:
        _fail_startup(f"operator assembly failed: {exc.args[0]}")
    return OperatorRuntime(
        doc=doc,
        base_raw=base_raw,
        assembly=assembly,
        resolver=resolver,
        listen_host=listen_host,
        port=port,
        session=OperatorSession(csrf_token=new_csrf_token()),
        data_dir=data_dir or doc.runtime.data_dir,
    )


class _ReadDeadlineRawIO(io.RawIOBase):
    """Raw socket reader that re-arms the request-read deadline per recv.

    Re-computing the remaining time before every socket read is what makes
    the total read deadline hold against a slow drip-feed: a fixed per-read
    idle timeout would be reset by each dribble.
    """

    def __init__(self, raw: Any, sock: Any, handler: Any) -> None:
        self._raw = raw
        self._sock = sock
        self._handler = handler

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: Any) -> int:
        remaining = (
            self._handler._request_read_deadline_at - time.monotonic())
        if remaining <= 0:
            raise TimeoutError("request read deadline exceeded")
        self._sock.settimeout(remaining)
        try:
            return self._raw.readinto(buffer)
        except TimeoutError:
            raise TimeoutError("request read deadline exceeded") from None
        finally:
            # The deadline bounds the read segment only; processing and
            # response writes must not inherit a (possibly tiny) timeout.
            self._sock.settimeout(None)

    def close(self) -> None:
        try:
            self._raw.close()
        finally:
            super().close()


class ReadDeadlineHandlerMixin:
    """Enforce the inbound request-read total deadline D (design §4 / I-6).

    From the point this handler becomes observable, request line + headers +
    body must be read within ``read_deadline_seconds``; otherwise the read
    raises and the connection is closed with zero side effects.  D does not
    bound the processing segment.
    """

    read_deadline_seconds = SCOPE_REQUEST_READ_DEADLINE_SECONDS

    def setup(self) -> None:
        super().setup()
        self._request_read_deadline_at = (
            time.monotonic() + self.read_deadline_seconds)
        buffered = self.rfile
        detach = getattr(buffered, "detach", None)
        if detach is None:
            return
        try:
            raw = detach()
        except (AttributeError, ValueError):
            return
        # Keep the detached wrapper alive: its own close is a no-op once
        # detached, so no second socket owner is created.
        self._detached_rfile = buffered
        self.rfile = io.BufferedReader(
            _ReadDeadlineRawIO(raw, self.connection, self), buffer_size=8192)

    def handle(self) -> None:
        try:
            super().handle()
        except TimeoutError:
            self.close_connection = True


class ScopeConsoleMixin:
    """Mounted scope-console request handling (single-threaded).

    The API handler routes every ``/scope`` (or ``/scope/...``) request here
    before its own route/method gate; this mixin decides the result with its
    own frozen route table and response headers.  It never writes scope
    authority: the request thread only enqueues Operation rows.
    """

    runtime: OperatorRuntime
    server_version = "ScopeConfigOperator/1.0"

    # -- response helpers -------------------------------------------------

    def log_message(self, *args: object) -> None:
        # No access logs: query strings and request lines must never reach
        # disk.  Sanitized operational logging (stdout only) is emitted by
        # explicit prints in mutating handlers, restricted to the SI-6 set.
        return

    def _send(
        self, status: int, body: bytes,
        content_type: str = "text/html; charset=utf-8",
        attachment: str | None = None,
    ) -> None:
        self.send_response(status)
        for name, value in SECURITY_HEADERS:
            self.send_header(name, value)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        if attachment is not None:
            self.send_header(
                "Content-Disposition",
                f"attachment; filename=\"{attachment}\"")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _page(self, status: int, html_text: str) -> None:
        self._send(status, html_text.encode("utf-8"))

    def _refused(self, code: str, reason: str, status: int = 400) -> None:
        self._page(status, error_page(code, reason))

    # -- request entry ------------------------------------------------------

    def scope_dispatch(self, method: str) -> None:
        """Serve one mounted request under the console's own route table."""
        if method == "GET":
            self._scope_run_get()
        elif method == "POST":
            self._scope_run_post()
        else:
            self._refused(
                OPERATOR_METHOD_NOT_ALLOWED,
                "only GET and POST are served", 405)

    def _scope_run_get(self) -> None:
        try:
            self._handle_get()
        except OperatorError as exc:
            self._refused(exc.code, exc.reason, exc.http_status)
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception:
            # Fail-closed catch-all: no traceback or value may reach the
            # browser.  The frozen code set has no internal-error code, so
            # the generic usage-error code carries a 500 with a
            # value-free reason (documented contract interpretation).
            try:
                self._refused(
                    OPERATOR_INPUT_REJECTED, "internal processing failure",
                    500)
            except (BrokenPipeError, ConnectionResetError):
                pass

    def _scope_run_post(self) -> None:
        try:
            self._handle_post()
        except _DuplicateSubmission:
            self._redirect("/candidates")
        except OperatorError as exc:
            self._refused(exc.code, exc.reason, exc.http_status)
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception:
            # Same fail-closed catch-all as the GET path (see above).
            try:
                self._refused(
                    OPERATOR_INPUT_REJECTED, "internal processing failure",
                    500)
            except (BrokenPipeError, ConnectionResetError):
                pass

    # -- gates ----------------------------------------------------------------

    def _split_path(self) -> tuple[str, str]:
        parsed = urlsplit(self.path)
        path = parsed.path
        if path == MOUNT_PREFIX:
            path = "/"
        elif path.startswith(MOUNT_PREFIX + "/"):
            path = path[len(MOUNT_PREFIX):]
        path = path.rstrip("/") or "/"
        return path, parsed.query

    def _require_host(self) -> None:
        runtime = self.runtime
        host = self.headers.get("Host", "")
        if host != runtime.host_header:
            raise OperatorError(
                OPERATOR_ORIGIN_REJECTED,
                "Host must exactly match the loopback origin", 403)

    def _require_post_origin(self) -> None:
        runtime = self.runtime
        origin = self.headers.get("Origin", "")
        if origin != runtime.origin:
            raise OperatorError(
                OPERATOR_ORIGIN_REJECTED,
                "Origin must exactly match the loopback origin", 403)

    def _require_csrf(self, fields: dict[str, list[str]]) -> None:
        submitted = fields.get("csrf_token", [])
        if len(submitted) != 1 or not hmac.compare_digest(
                submitted[0], self.runtime.session.csrf_token):
            raise OperatorError(
                OPERATOR_CSRF_REJECTED, "missing or invalid CSRF token", 403)

    def _live_session(self) -> OperatorSession:
        session = self.runtime.session
        if not session.alive():
            session.clear()
            raise OperatorError(
                OPERATOR_SESSION_EXPIRED,
                "session expired; the store was cleared")
        return session

    # -- GET (idempotent rendering only) ----------------------------------------

    def _handle_get(self) -> None:
        path, query = self._split_path()
        self._require_host()
        if path in POST_ROUTES:
            raise OperatorError(
                OPERATOR_METHOD_NOT_ALLOWED,
                "action routes never accept GET", 405)
        if path not in GET_ROUTES:
            self._refused(OPERATOR_INPUT_REJECTED, "unknown route", 404)
            return
        if query:
            raise OperatorError(
                OPERATOR_METHOD_NOT_ALLOWED,
                "GET never carries action parameters", 405)
        session = self.runtime.session
        if path == "/":
            self._get_start(session)
        elif path == "/candidates":
            self._get_candidates(session)
        elif path == "/preview":
            self._get_preview(session)
        elif path == "/diff":
            self._get_diff(session)
        elif path == "/export":
            self._get_export(session)
        elif path == "/status":
            self._get_status(session)

    def _get_start(self, session: OperatorSession) -> None:
        self._page(200, start_page(
            self.runtime.registry_adapters(),
            self.runtime.applications(),
            session.csrf_token,
            notice=session.last_notice,
            show_continue=session.adapter_id is not None
            and session.application is not None,
        ))

    def _collection_adapter_id(self, session: OperatorSession) -> str:
        """Export binding: same-registry collect adapter, never the enumerator."""
        resolved = resolve_collection_adapter(
            self.runtime.doc, session.adapter_id or "")
        return resolved if resolved is not None else (session.adapter_id or "")

    def _report_lines(self, session: OperatorSession) -> list[str]:
        _targets, excluded, collisions = render_candidate_targets(
            list(session.candidates.values()),
            adapter_id=self._collection_adapter_id(session),
            application=session.application or "",
            taken_keys=set(self.runtime.doc.target_by_key),
        )
        withdrawn = [
            f"withdrawn {origin}/{repo}: removed from selection "
            f"(display only, no delete instruction)"
            for (origin, repo), _at in sorted(session.withdrawn_log)
        ]
        return selection_report(
            selected=list(session.candidates.values()),
            excluded_lines=excluded,
            withdrawn_lines=withdrawn,
            collision_lines=collisions,
            redrift_lines=sorted(session.resolution_lines.values()),
            resolved_at=session.last_resolution_at,
        ) + [
            f"resolution_error {origin}/{repository}: {code}"
            for (origin, repository), code
            in sorted(session.resolve_errors.items())
        ]

    def _get_candidates(self, session: OperatorSession) -> None:
        rows: list[tuple[str, tuple[str, ...], str | None]] = []
        origin = ""
        if session.adapter_id is not None:
            origin = _origin_of_adapter(
                self.runtime, session.adapter_id) or ""
        for (repo_origin, repo) in sorted(session.candidates):
            if not session.candidates[(repo_origin, repo)].selected:
                continue
            tags, _complete = session.tag_options.get(
                (repo_origin, repo), ((), True))
            rows.append(
                (repo, tags,
                 session.resolve_errors.get((repo_origin, repo))))
        # R1a A-1: a fresh session (context chosen, zero inventory or
        # selection history) previously rendered the dead-end candidates
        # page with no Refetch path.  Wire it to the existing first-run
        # inventory entry so a new session always has a UI path to start
        # inventory — but only when the selected adapter is wired for
        # automatic enumeration (frozen repository-inventory capability
        # predicate, now {builtin.harbor.v1, builtin.oci-distribution.v1}).
        # An adapter outside that set fails closed: no inventory form is
        # advertised and no catalog endpoint is touched.  Any history
        # (options, errors, candidates, withdraw log, resolve state,
        # inventory notices) keeps the report page so no recorded line is
        # ever hidden.
        if not session.tag_options and not session.project_errors \
                and not session.candidates and not session.withdrawn_log \
                and not session.resolve_errors \
                and not session.resolution_lines \
                and not session.inventory_notices:
            if session.adapter_id is not None \
                    and session.application is not None:
                adapter = self.runtime.doc.adapter_by_id.get(
                    session.adapter_id)
                if adapter is not None and \
                        implementation_supports_repository_inventory(
                            adapter.implementation):
                    self._page(200, inventory_page(
                        session.adapter_id, session.application, [],
                        session.csrf_token,
                        notice=session.last_notice,
                        idempotency_token=_new_idempotency_token(),
                        flat=adapter.implementation
                        == OCI_REPOSITORY_INVENTORY_IMPLEMENTATION,
                    ))
                    return
        fragment = _inventory_groups_fragment(
            session, _new_idempotency_token(),
            flat=_is_oci_catalog_adapter(self.runtime, session))
        if not rows:
            self._page(200, candidates_page(
                session.adapter_id, session.application,
                self._report_lines(session),
                notice=session.last_notice,
                groups_fragment=fragment,
            ))
            return
        self._page(200, resolve_page(
            session.adapter_id or "", session.application or "", origin,
            rows, session.csrf_token, _new_idempotency_token(),
            notice=session.last_notice,
            groups_fragment=fragment,
        ))

    def _get_preview(self, session: OperatorSession) -> None:
        targets, _excluded, _collisions = render_candidate_targets(
            list(session.candidates.values()),
            adapter_id=self._collection_adapter_id(session),
            application=session.application or "",
            taken_keys=set(self.runtime.doc.target_by_key),
        )
        old_text = render_full_document(self.runtime.base_raw, [])
        new_text = render_full_document(self.runtime.base_raw, targets)
        fragment = ""
        if targets:
            repos = len(targets)
            tags = sum(len(t["locator"]["tags"]) for t in targets)
            digests = sum(len(t["locator"]["digests"]) for t in targets)
            fragment = confirm_form(
                (repos, tags, digests), session.csrf_token,
                session.version, _new_idempotency_token(),
            )
        self._page(200, preview_page(
            self._report_lines(session),
            unified_diff(old_text, new_text),
            fragment, notice=session.last_notice,
            export_ready=(session.confirmed
                          and session.confirmed_version == session.version)))

    def _get_diff(self, session: OperatorSession) -> None:
        targets, _excluded, _collisions = render_candidate_targets(
            list(session.candidates.values()),
            adapter_id=self._collection_adapter_id(session),
            application=session.application or "",
            taken_keys=set(self.runtime.doc.target_by_key),
        )
        old_text = render_full_document(self.runtime.base_raw, [])
        new_text = render_full_document(self.runtime.base_raw, targets)
        self._page(200, preview_page(
            self._report_lines(session), unified_diff(old_text, new_text)))

    def _get_export(self, session: OperatorSession) -> None:
        if not session.confirmed \
                or session.confirmed_version != session.version:
            self._refused(
                OPERATOR_INPUT_REJECTED,
                "export requires a confirmed, current selection")
            return
        targets, _excluded, _collisions = render_candidate_targets(
            list(session.candidates.values()),
            adapter_id=self._collection_adapter_id(session),
            application=session.application or "",
            taken_keys=set(self.runtime.doc.target_by_key),
        )
        try:
            text = self_check(self.runtime.base_raw, targets)
        except OutputLimitError:
            self._refused(OUTPUT_LIMIT_EXCEEDED, "projected output exceeds limit")
            return
        except SelfCheckError as exc:
            self._refused(SELF_CHECK_FAILED_CODE, exc.reason)
            return
        print(  # noqa: T201 - stdout-only sanitized operational log
            f"operator export adapter={session.adapter_id} "
            f"targets={len(targets)} version={session.version}")
        self._send(200, text.encode("utf-8"),
                   content_type="application/json",
                   attachment="scope-candidates.json")

    def _get_status(self, session: OperatorSession) -> None:
        """Render the last enqueued sync Operation (read-only, zero network)."""
        detail = _project_selection_operation(
            self.runtime.data_dir, session.last_operation_id)
        self._page(200, status_page(detail, notice=session.last_notice))

    # -- POST (mutations; Host/Origin/CSRF gates) ---------------------------------

    def _read_body(self) -> tuple[bytes, str]:
        length_raw = self.headers.get("Content-Length")
        try:
            length = int(length_raw or "")
        except (TypeError, ValueError):
            raise OperatorError(
                OPERATOR_INPUT_REJECTED, "POST requires Content-Length")
        if length < 0:
            raise OperatorError(
                OPERATOR_INPUT_REJECTED, "negative Content-Length")
        if length > POST_BODY_BYTES_MAX:
            # Bounded drain (budget plus one chunk) so well-behaved
            # clients observe the 413; absurd claims still cannot force
            # unbounded memory.  Nothing is parsed or stored.
            try:
                drained = 0
                while drained < min(length, POST_BODY_BYTES_MAX + 65536):
                    chunk = self.rfile.read(
                        min(65536, length - drained))
                    if not chunk:
                        break
                    drained += len(chunk)
            except (OSError, ValueError):
                pass
            raise OperatorError(
                OPERATOR_BODY_TOO_LARGE,
                "POST body exceeds 524288 bytes", 413)
        content_type = self.headers.get("Content-Type", "")
        try:
            body = self.rfile.read(length)
        except (OSError, ValueError):
            raise OperatorError(
                OPERATOR_INPUT_REJECTED, "failed reading POST body")
        if len(body) != length:
            raise OperatorError(
                OPERATOR_INPUT_REJECTED, "short POST body read")
        return body, content_type

    def _handle_post(self) -> None:
        path, _query = self._split_path()
        self._require_host()
        if path in GET_ROUTES:
            raise OperatorError(
                OPERATOR_METHOD_NOT_ALLOWED,
                "render routes never accept POST", 405)
        if path not in POST_ROUTES:
            self._refused(OPERATOR_INPUT_REJECTED, "unknown route", 404)
            return
        self._require_post_origin()
        body, content_type = self._read_body()
        shape = POST_FIELD_SHAPES[path]
        if content_type.startswith("multipart/form-data"):
            if path != "/select":
                raise OperatorError(
                    OPERATOR_INPUT_REJECTED,
                    "multipart is accepted on /select only")
            fields = self._multipart_fields(body, content_type)
        elif content_type == "application/x-www-form-urlencoded" \
                or content_type.startswith(
                    "application/x-www-form-urlencoded;"):
            fields = parse_urlencoded(body, shape)
        elif not content_type and len(body) == 0:
            fields = parse_urlencoded(b"", shape)
        else:
            raise OperatorError(
                OPERATOR_INPUT_REJECTED, "unsupported POST content type")
        self._require_csrf(fields)
        session = self._live_session()
        if path == "/inventory":
            self._post_inventory(session, fields)
        elif path == "/select":
            self._post_select(session, fields, body, content_type)
        elif path == "/resolve":
            self._post_resolve(session, fields)
        elif path == "/confirm":
            self._post_confirm(session, fields)
        elif path == "/clear":
            self._post_clear(session)

    def _multipart_fields(
        self, body: bytes, content_type: str,
    ) -> dict[str, list[str]]:
        parts = parse_multipart(body, content_type)
        fields: dict[str, list[str]] = {}
        for name, entries in parts.items():
            for filename, payload in entries:
                del filename
                if name == "repositories_file":
                    if len(payload) > SELECTION_FILE_BYTES_MAX:
                        raise OperatorError(
                            OPERATOR_INPUT_REJECTED,
                            "import file exceeds 262144 bytes")
                    try:
                        text = payload.decode("utf-8")
                    except UnicodeDecodeError:
                        raise OperatorError(
                            OPERATOR_INPUT_REJECTED,
                            "import file is not valid UTF-8")
                    fields.setdefault("__file__", []).append(text)
                else:
                    try:
                        fields.setdefault(name, []).append(
                            payload.decode("utf-8"))
                    except UnicodeDecodeError:
                        raise OperatorError(
                            OPERATOR_INPUT_REJECTED,
                            "form field is not valid UTF-8")
        tokens = fields.get("csrf_token", [])
        if len(tokens) != 1:
            raise OperatorError(
                OPERATOR_INPUT_REJECTED,
                "form field 'csrf_token' must appear exactly once")
        return fields

    # -- POST handlers ----------------------------------------------------------

    def _context_or_reject(
        self, session: OperatorSession,
    ) -> tuple[str, str]:
        if session.adapter_id is None or session.application is None:
            raise OperatorError(
                OPERATOR_INPUT_REJECTED,
                "choose an adapter and application first")
        return session.adapter_id, session.application

    def _known_adapter(self, adapter_id: str) -> tuple[str, str, str]:
        for row in self.runtime.registry_adapters():
            if row[0] == adapter_id:
                return row
        raise OperatorError(
            OPERATOR_UNKNOWN_ADAPTER, "adapter is not a declared Registry")

    def _known_application(self, application: str) -> str:
        if application not in self.runtime.applications():
            raise OperatorError(
                OPERATOR_UNKNOWN_APPLICATION,
                "application is not declared")
        return application

    def _post_inventory(
        self, session: OperatorSession, fields: dict[str, list[str]],
    ) -> None:
        adapter_id, _application = self._context_or_reject(session)
        # R1a A-1: claim the idempotency token BEFORE the inventory walk
        # starts.  A queued duplicate under the same token raises
        # _DuplicateSubmission (handled by do_POST as a redirect to the
        # current state) with zero additional network calls.  Ownership
        # spans the complete post-claim attempt: the claimed token is
        # released on EVERY unsuccessful exit — unknown adapter,
        # capability-missing refusal, scoped-auth OperatorError,
        # AdapterContractError, ConfigV2Error, or any unexpected
        # Exception — and retained only after a successful walk, so a
        # same-value retry either re-attempts (failure) or short-circuits
        # as a duplicate (success).  No threads, queues, or persisted
        # state are involved.
        self._consume_idempotency(session, fields)
        tokens = fields.get("idempotency_token", [])
        claimed = tokens[0] if tokens else None
        completed = False
        try:
            adapter = self.runtime.doc.adapter_by_id.get(adapter_id)
            if adapter is None:
                raise OperatorError(
                    OPERATOR_UNKNOWN_ADAPTER,
                    "adapter is not a declared Registry")
            if not implementation_supports_repository_inventory(
                    adapter.implementation):
                # An adapter not wired for automatic enumeration (neither
                # Harbor nor generic OCI): fail closed without touching any
                # catalog endpoint and without changing the session.  No walk
                # started, so the attempt is unsuccessful and the claimed
                # token (if any) is released by the finally below.
                self._page(200, error_page(
                    INVENTORY_CAPABILITY_MISSING,
                    "no enumeration provider is wired for this adapter"))
                return
            limits = self.runtime.doc.limits
            try:
                notices = run_inventory(
                    adapter=adapter,
                    auth=self._scoped_auth(adapter_id),
                    session=session,
                    timeout_seconds=limits.request_timeout_seconds,
                    max_response_bytes=limits.max_response_bytes,
                    page_size=limits.page_size,
                    max_pages=limits.max_pages,
                )
            except AdapterContractError as exc:
                code = exc.args[0] if exc.args else OPERATOR_INPUT_REJECTED
                if code == INVENTORY_CAPABILITY_MISSING:
                    self._page(
                        200, error_page(code, "adapter cannot enumerate"))
                    return
                raise OperatorError(OPERATOR_INPUT_REJECTED, code)
            except ConfigV2Error as exc:
                raise OperatorError(
                    OPERATOR_INPUT_REJECTED,
                    exc.args[0] if exc.args else OPERATOR_INPUT_REJECTED)
            session.last_notice = "; ".join(notices[:2]) + "."
            print(  # noqa: T201 - stdout-only sanitized operational log
                f"operator inventory adapter={adapter_id} "
                f"candidates={len(session.candidates)} "
                f"authority_note={notices[0][:80] if notices else ''}")
            completed = True
            self._redirect("/candidates")
        finally:
            if claimed is not None and not completed:
                session.release_idempotency_token(claimed)

    def _post_select(
        self, session: OperatorSession, fields: dict[str, list[str]],
        body: bytes, content_type: str,
    ) -> None:
        del body, content_type
        one = _single(fields, "adapter_id")
        app = _single(fields, "application")
        if one is not None or app is not None:
            if one is None or app is None:
                raise OperatorError(
                    OPERATOR_INPUT_REJECTED,
                    "adapter and application are required together")
            adapter_id = self._known_adapter(one)[0]
            application = self._known_application(app)
            changed = session.set_context(adapter_id, application)
            session.last_notice = (
                "Adapter and application chosen."
                if changed else "Context unchanged.")
            print(  # noqa: T201 - stdout-only sanitized operational log
                f"operator context adapter={adapter_id} "
                f"application={application}")
            self._redirect("/")
            return
        adapter_id, _application = self._context_or_reject(session)
        self._known_adapter(adapter_id)
        # Manual single/bulk/file inputs (pure; whole-batch refusal).
        single = _single(fields, "single")
        bulk = _single(fields, "bulk")
        file_texts = fields.get("__file__", [])
        has_manual = (single is not None and single.strip()) \
            or (bulk is not None and bulk.strip()) \
            or any(t.strip() for t in file_texts)
        has_checkbox = bool(fields.get("repo", [])) \
            or "withdraw" in fields
        if has_manual and has_checkbox:
            raise OperatorError(
                OPERATOR_INPUT_REJECTED,
                "one action per submission: manual import or checkbox "
                "selection, never both")
        if has_manual:
            self._import_manual(session, single, bulk, file_texts)
            self._redirect("/candidates")
            return
        # Repository checkbox selection against known candidates/options.
        repos = fields.get("repo", [])
        if not repos and "withdraw" not in fields:
            raise OperatorError(
                OPERATOR_INPUT_REJECTED,
                "nothing selected: check a repository, import paths, "
                "or withdraw one explicitly")
        origin = _origin_of_adapter(self.runtime, adapter_id)
        if origin is None:
            raise OperatorError(
                OPERATOR_UNKNOWN_ADAPTER,
                "adapter is not a declared Registry")
        known_keys = set(session.candidates) | set(session.tag_options)
        added = 0
        for repo in repos:
            try:
                path = normalize_repository(repo)
            except RenderInputError as exc:
                raise OperatorError(
                    OPERATOR_INPUT_REJECTED, exc.reason)
            if (origin, path) not in known_keys:
                raise OperatorError(
                    OPERATOR_INPUT_REJECTED,
                    "repository is not a known enumerated/imported row")
            if (origin, path) not in session.candidates:
                project = session.option_projects.get((origin, path), "")
                session.upsert_candidate(RepositoryCandidate(
                    registry_origin=origin,
                    repository=path,
                    source="manual-single",
                    observed_at=utc_observed_at(),
                    completeness="partial",
                    display=(("project", project),) if project else (),
                    error=None,
                    selected=True,
                ))
                added += 1
            else:
                candidate = session.candidates[(origin, path)]
                if not candidate.selected:
                    session.candidates[(origin, path)] = RepositoryCandidate(
                        registry_origin=candidate.registry_origin,
                        repository=candidate.repository,
                        source=candidate.source,
                        observed_at=candidate.observed_at,
                        completeness=candidate.completeness,
                        display=candidate.display,
                        error=candidate.error,
                        selected_tags=candidate.selected_tags,
                        selected_digests=candidate.selected_digests,
                        selected=True,
                        resolved_at=candidate.resolved_at,
                    )
                    session._mutated()
        withdraw = _single(fields, "withdraw")
        withdrawn = False
        if withdraw:
            try:
                path = normalize_repository(withdraw)
            except RenderInputError as exc:
                raise OperatorError(OPERATOR_INPUT_REJECTED, exc.reason)
            withdrawn = session.withdraw_candidate((origin, path))
        session.last_notice = (
            f"Selection updated: {added} added, "
            f"{'1 withdrawn' if withdrawn else 'none withdrawn'}.")
        print(  # noqa: T201 - stdout-only sanitized operational log
            f"operator select adapter={session.adapter_id} "
            f"repos={len(repos)} added={added} "
            f"withdrawn={withdrawn}")
        self._redirect("/candidates")

    def _import_manual(
        self, session: OperatorSession,
        single: str | None, bulk: str | None, file_texts: list[str],
    ) -> None:
        origin = _origin_of_adapter(self.runtime, session.adapter_id or "")
        if origin is None:
            raise OperatorError(
                OPERATOR_UNKNOWN_ADAPTER, "adapter is not a declared Registry")
        # Whole-batch semantics: any line error or entry-cap overflow
        # refuses the entire manual action with zero session change.
        staged: list[tuple[str, str]] = []  # (path, source)
        errors: list[str] = []
        notices: list[str] = []
        if single is not None and single.strip():
            try:
                staged.append(
                    (normalize_repository(single.strip()), "manual-single"))
            except RenderInputError as exc:
                errors.append(f"single: {exc.reason}")
        if bulk is not None and bulk.strip():
            batch, batch_errors, batch_notices = parse_manual_lines(
                bulk, "manual-batch")
            errors.extend(batch_errors)
            notices.extend(batch_notices)
            staged.extend((p, "manual-batch") for p in batch)
        for text in file_texts:
            if not text.strip():
                continue
            batch, batch_errors, batch_notices = parse_manual_lines(
                text, "manual-file")
            errors.extend(batch_errors)
            notices.extend(batch_notices)
            staged.extend((p, "manual-file") for p in batch)
        if errors:
            raise OperatorError(
                OPERATOR_INPUT_REJECTED,
                "manual import refused: " + "; ".join(errors[:5]))
        fresh = [p for p, _s in staged
                 if (origin, p) not in session.candidates]
        if len(session.candidates) + len(set(fresh)) > SELECTION_ENTRIES_MAX:
            raise OperatorError(
                OPERATOR_INPUT_REJECTED,
                "manual import refused: over 5000 entries")
        seen: set[str] = set()
        for path, source in staged:
            if path in seen:
                continue
            seen.add(path)
            session.upsert_candidate(RepositoryCandidate(
                registry_origin=origin,
                repository=path,
                source=source,
                observed_at=utc_observed_at(),
                completeness="partial",
                error=None,
                selected=True,
            ))
        session.last_notice = (
            f"Manual import: {len(seen)} accepted"
            + (f"; {'; '.join(notices[:3])}" if notices else "")
            + ".")
        print(  # noqa: T201 - stdout-only sanitized operational log
            f"operator manual-import adapter={session.adapter_id} "
            f"accepted={len(seen)} errors={len(errors)}")

    def _post_resolve(
        self, session: OperatorSession, fields: dict[str, list[str]],
    ) -> None:
        # Pure selection recording plus explicit network actions: named
        # tag-list refresh (list_tags:<repo>) and tag→digest resolution
        # (resolve_now) over explicitly named repositories only.
        adapter_id, _application = self._context_or_reject(session)
        self._known_adapter(adapter_id)
        self._consume_idempotency(session, fields)
        updated = 0
        resolve_now = False
        list_targets: list[str] = []
        tagged_repos: list[str] = []
        for name, values in fields.items():
            if name in ("csrf_token", "idempotency_token"):
                continue
            if name.startswith("tags:"):
                repo = name[len("tags:"):]
                try:
                    path = normalize_repository(repo)
                except RenderInputError as exc:
                    raise OperatorError(
                        OPERATOR_INPUT_REJECTED, exc.reason)
                tags: list[str] = []
                for value in values:
                    for chunk in value.split(","):
                        chunk = chunk.strip()
                        if not chunk:
                            continue
                        try:
                            tags.append(normalize_tag(chunk))
                        except RenderInputError as exc:
                            raise OperatorError(
                                OPERATOR_INPUT_REJECTED, exc.reason)
                self._record_selection(session, path, tags, [])
                if path not in tagged_repos:
                    tagged_repos.append(path)
                updated += 1
            elif name.startswith("digests:"):
                repo = name[len("digests:"):]
                try:
                    path = normalize_repository(repo)
                except RenderInputError as exc:
                    raise OperatorError(
                        OPERATOR_INPUT_REJECTED, exc.reason)
                digests: list[str] = []
                for value in values:
                    for chunk in value.split(","):
                        chunk = chunk.strip()
                        if not chunk:
                            continue
                        try:
                            digests.append(normalize_digest(chunk))
                        except RenderInputError as exc:
                            raise OperatorError(
                                OPERATOR_INPUT_REJECTED, exc.reason)
                self._record_selection(session, path, [], digests)
                updated += 1
            elif name.startswith("list_tags:"):
                repo = name[len("list_tags:"):]
                try:
                    path = normalize_repository(repo)
                except RenderInputError as exc:
                    raise OperatorError(
                        OPERATOR_INPUT_REJECTED, exc.reason)
                if [v for v in values if v.strip() not in ("", "1")]:
                    raise OperatorError(
                        OPERATOR_INPUT_REJECTED,
                        "list_tags flag must be '1' or empty")
                if any(v.strip() == "1" for v in values):
                    list_targets.append(path)
                updated += 1
            elif name == "resolve_now":
                if [v for v in values if v.strip() not in ("", "1")]:
                    raise OperatorError(
                        OPERATOR_INPUT_REJECTED,
                        "resolve_now must be '1' or empty")
                resolve_now = any(v.strip() == "1" for v in values)
            else:
                raise OperatorError(
                    OPERATOR_INPUT_REJECTED,
                    f"unexpected form field '{name[:32]}'")
        if list_targets:
            self._refresh_tag_options(session, list_targets)
            updated += len(list_targets)
        if resolve_now:
            if not tagged_repos:
                # Resolve the CURRENT selection: every candidate that has
                # at least one selected tag participates (explicit button,
                # never an implicit network action on other rows).
                origin = _origin_of_adapter(
                    self.runtime, session.adapter_id or "")
                tagged_repos = sorted(
                    repo for (repo_origin, repo), candidate
                    in session.candidates.items()
                    if repo_origin == origin and candidate.selected_tags)
            if not tagged_repos:
                raise OperatorError(
                    OPERATOR_INPUT_REJECTED,
                    "resolve_now requires at least one selected tag")
            resolved, row_errors = self._resolve_selected_tags(
                session, tagged_repos)
            updated += resolved
            session.last_notice = (
                f"Resolved {resolved} repositories"
                + (f"; row errors: {'; '.join(row_errors[:3])}"
                   if row_errors else "."))
            print(  # noqa: T201 - stdout-only sanitized operational log
                f"operator resolve-now adapter={session.adapter_id} "
                f"repos={resolved} errors={len(row_errors)}")
            self._redirect("/candidates")
            return
        if not updated:
            raise OperatorError(
                OPERATOR_INPUT_REJECTED,
                "resolve requires tags:<repo>, digests:<repo>, "
                "list_tags:<repo>, or resolve_now inputs")
        session.last_notice = (
            f"Recorded explicit selectors for {updated} repositories.")
        print(  # noqa: T201 - stdout-only sanitized operational log
            f"operator resolve adapter={session.adapter_id} "
            f"repos={updated}")
        self._redirect("/candidates")

    def _scoped_auth(self, adapter_id: str) -> OperatorScopedAuth:
        try:
            return assemble_operator_adapter(
                self.runtime.doc, adapter_id, self.runtime.resolver)
        except ConfigV2Error as exc:
            code = exc.args[0] if exc.args else OPERATOR_INPUT_REJECTED
            if code == "operator_unknown_adapter":
                raise OperatorError(OPERATOR_UNKNOWN_ADAPTER, "adapter is not a declared Registry")
            raise OperatorError(OPERATOR_INPUT_REJECTED, code)

    def _named_resolver(
        self, session: OperatorSession,
    ) -> tuple[Any, Any]:
        """Build the per-request named resolver plus run budget."""
        from .adapters.repository_inventory import InventoryBudget
        adapter = self.runtime.doc.adapter_by_id.get(
            session.adapter_id or "")
        if adapter is None:
            raise OperatorError(
                OPERATOR_UNKNOWN_ADAPTER,
                "adapter is not a declared Registry")
        limits = self.runtime.doc.limits
        budget = InventoryBudget(
            max_requests=1000,
            deadline_monotonic=(
                time.monotonic() + WALK_SOFT_BUDGET_SECONDS),
        )
        named = OciNamedResolver(
            adapter=adapter,
            auth=self._scoped_auth(session.adapter_id or ""),
            timeout_seconds=limits.request_timeout_seconds,
            max_response_bytes=limits.max_response_bytes,
            max_attempts=limits.max_attempts,
        )
        return named, budget

    def _refresh_tag_options(
        self, session: OperatorSession, repos: list[str],
    ) -> None:
        named, budget = self._named_resolver(session)
        origin = _origin_of_adapter(self.runtime, session.adapter_id or "")
        if origin is None:
            raise OperatorError(
                OPERATOR_UNKNOWN_ADAPTER,
                "adapter is not a declared Registry")
        for path in repos:
            key = (origin, path)
            tags, complete, error = named.list_tags(path, budget)
            project = session.option_projects.get(key, "")
            session.set_tag_options(key, tags, complete, project=project)
            session.apply_resolution(
                key, error=error, lines={}, resolved_at=None)
            if error in _OCI_NOT_FOUND_CODES:
                candidate = session.candidates.get(key)
                if candidate is not None and candidate.selected:
                    session.candidates[key] = RepositoryCandidate(
                        registry_origin=candidate.registry_origin,
                        repository=candidate.repository,
                        source=candidate.source,
                        observed_at=candidate.observed_at,
                        completeness=candidate.completeness,
                        display=candidate.display,
                        error=candidate.error,
                        selected_tags=candidate.selected_tags,
                        selected_digests=candidate.selected_digests,
                        selected=False,
                        resolved_at=candidate.resolved_at,
                    )
                    session._mutated()
        session.last_notice = (
            f"Tag options refreshed for {len(repos)} repositories.")
        print(  # noqa: T201 - stdout-only sanitized operational log
            f"operator tag-options adapter={session.adapter_id} "
            f"repos={len(repos)}")

    def _resolve_selected_tags(
        self, session: OperatorSession, repos: list[str],
    ) -> tuple[int, list[str]]:
        """Resolve selected tags to verified digests (explicit action).

        Returns ``(resolved_repo_count, row_error_notes)``.  Each tag in the
        candidate's current selection resolves to a P2-C cross-checked
        digest before it enters the selection.
        """
        if not repos:
            raise OperatorError(
                OPERATOR_INPUT_REJECTED,
                "resolve_now requires at least one named tags:<repo>")
        named, budget = self._named_resolver(session)
        origin = _origin_of_adapter(self.runtime, session.adapter_id or "")
        if origin is None:
            raise OperatorError(
                OPERATOR_UNKNOWN_ADAPTER,
                "adapter is not a declared Registry")
        resolved = 0
        row_errors: list[str] = []
        resolved_at = utcnow()
        for path in repos:
            key = (origin, path)
            candidate = session.candidates.get(key)
            if candidate is None:
                row_errors.append(f"{path}: not in selection")
                session.apply_resolution(
                    key, error=OPERATOR_INPUT_REJECTED,
                    lines={}, resolved_at=None)
                continue
            lines: dict[tuple[str, str, str], str] = {}
            new_digests: list[str] = []
            row_error: str | None = None
            for tag in candidate.selected_tags:
                digest, error = named.resolve_tag(path, tag, budget)
                if digest is None:
                    if row_error is None:
                        row_error = error or INVENTORY_PARTIAL
                    continue
                new_digests.append(digest)
                previous = session.remember_resolution(
                    (origin, path, tag), digest)
                if previous is not None and previous != digest:
                    lines[(origin, path, tag)] = (
                        f"tag_redrifted {tag}: {previous} -> {digest}")
                elif previous is None:
                    lines[(origin, path, tag)] = (
                        f"{tag}: newly_resolved {digest}")
            if new_digests:
                merged = RepositoryCandidate(
                    registry_origin=candidate.registry_origin,
                    repository=candidate.repository,
                    source=candidate.source,
                    observed_at=candidate.observed_at,
                    completeness=candidate.completeness,
                    display=candidate.display,
                    error=candidate.error,
                    selected_tags=candidate.selected_tags,
                    selected_digests=tuple(sorted(set(
                        candidate.selected_digests) | set(new_digests))),
                    selected=candidate.selected,
                    resolved_at=resolved_at,
                )
                session.candidates[key] = merged
                session._mutated()
                resolved += 1
            if row_error is not None:
                row_errors.append(f"{path}: {row_error}")
                if row_error in _OCI_NOT_FOUND_CODES:
                    session.candidates[key] = RepositoryCandidate(
                        registry_origin=candidate.registry_origin,
                        repository=candidate.repository,
                        source=candidate.source,
                        observed_at=candidate.observed_at,
                        completeness=candidate.completeness,
                        display=candidate.display,
                        error=candidate.error,
                        selected_tags=candidate.selected_tags,
                        selected_digests=candidate.selected_digests,
                        selected=False,
                        resolved_at=candidate.resolved_at,
                    )
                    session._mutated()
            session.apply_resolution(
                key, error=row_error, lines=lines,
                resolved_at=resolved_at if new_digests else None)
        return resolved, row_errors

    def _record_selection(
        self, session: OperatorSession, path: str,
        tags: list[str], digests: list[str],
    ) -> None:
        origin = _origin_of_adapter(self.runtime, session.adapter_id or "")
        if origin is None:
            raise OperatorError(
                OPERATOR_UNKNOWN_ADAPTER, "adapter is not a declared Registry")
        key = (origin, path)
        existing = session.candidates.get(key)
        if existing is None:
            session.upsert_candidate(RepositoryCandidate(
                registry_origin=origin,
                repository=path,
                source="manual-single",
                observed_at=utc_observed_at(),
                completeness="partial",
                error=None,
                selected_tags=tuple(sorted(set(tags))),
                selected_digests=tuple(sorted(set(digests))),
                selected=True,
            ))
            return
        merged = RepositoryCandidate(
            registry_origin=existing.registry_origin,
            repository=existing.repository,
            source=existing.source,
            observed_at=existing.observed_at,
            completeness=existing.completeness,
            display=existing.display,
            error=existing.error,
            selected_tags=tuple(sorted(
                set(existing.selected_tags) | set(tags))),
            selected_digests=tuple(sorted(
                set(existing.selected_digests) | set(digests))),
            selected=True,
            resolved_at=existing.resolved_at,
        )
        session.candidates[key] = merged
        session._mutated()

    def _consume_idempotency(
        self, session: OperatorSession, fields: dict[str, list[str]],
    ) -> None:
        tokens = fields.get("idempotency_token", [])
        if len(tokens) > 1:
            raise OperatorError(
                OPERATOR_INPUT_REJECTED,
                "idempotency token must appear at most once")
        if tokens and not session.use_idempotency_token(tokens[0]):
            raise _DuplicateSubmission()

    def _post_confirm(
        self, session: OperatorSession, fields: dict[str, list[str]],
    ) -> None:
        self._context_or_reject(session)
        self._consume_idempotency(session, fields)
        version_raw = _single(fields, "version")
        try:
            version = int(version_raw or "")
        except (TypeError, ValueError):
            raise OperatorError(
                OPERATOR_INPUT_REJECTED, "confirm version must be an int")
        if version != session.version:
            raise OperatorError(
                OPERATOR_VERSION_CONFLICT,
                "selection changed since the confirm page was rendered; "
                "re-confirm required", 409)
        if _single(fields, "confirm_ack") != "on":
            raise OperatorError(
                OPERATOR_INPUT_REJECTED,
                "confirmation requires the ack checkbox")
        blocked = [
            (key, code) for key, code in session.resolve_errors.items()
            if code in _OCI_NOT_FOUND_CODES
            and (session.candidates.get(key) is not None)
            and session.candidates[key].selected
        ]
        if blocked:
            raise OperatorError(
                OPERATOR_INPUT_REJECTED,
                "known-not-found selection cannot be confirmed: "
                + "; ".join(code for _key, code in sorted(blocked)))
        targets, excluded, _collisions = render_candidate_targets(
            list(session.candidates.values()),
            adapter_id=self._collection_adapter_id(session),
            application=session.application or "",
            taken_keys=set(self.runtime.doc.target_by_key),
        )
        if not targets:
            raise OperatorError(
                OPERATOR_INPUT_REJECTED,
                "nothing to confirm: "
                + ("; ".join(excluded[:3]) if excluded
                   else "no selectors chosen"))
        # v0.1 Slice 1: enqueue one sync-repository-selection Operation.  The
        # request thread only writes the queue (operations/operation_events);
        # it never runs discovery, opens the registry or writes a business
        # table.  The Worker consumes the same crl.db.
        collect_adapter = resolve_collection_adapter(
            self.runtime.doc, session.adapter_id or "")
        if collect_adapter is None:
            raise OperatorError(
                OPERATOR_NO_COLLECT_ADAPTER,
                "no evidence-collection adapter is configured for this "
                "registry")
        token = _single(fields, "idempotency_token") or ""
        operation_id = self._enqueue_selection_operation(
            session, targets, collect_adapter, token)
        session.confirm()
        session.last_operation_id = operation_id
        session.last_notice = (
            f"Enqueued sync Operation {operation_id} for "
            f"{len(targets)} repositories; the Worker will execute it.")
        print(  # noqa: T201 - stdout-only sanitized operational log
            f"operator confirm adapter={session.adapter_id} "
            f"targets={len(targets)} version={session.version} "
            f"operation={operation_id}")
        self._redirect("/status")

    def _enqueue_selection_operation(
        self,
        session: OperatorSession,
        targets: list[dict[str, Any]],
        collect_adapter: str,
        token: str,
    ) -> str:
        """Create one idempotent sync-repository-selection Operation.

        The request is built ONLY from the server-resolved collect adapter and
        the rendered selection (repository/tags/digests/application); no
        origin, URL, header or credential field is ever accepted.  The
        idempotency key derives from the submitted token plus the selection
        content hash, so a repeat submission yields exactly one Operation.
        """
        selection_targets: list[dict[str, Any]] = []
        for target in targets:
            locator = target.get("locator") or {}
            tags = list(locator.get("tags") or [])
            digests = list(locator.get("digests") or [])
            if len(tags) > SELECTION_TAGS_PER_TARGET_MAX \
                    or len(digests) > SELECTION_DIGESTS_PER_TARGET_MAX:
                raise OperatorError(
                    OPERATOR_INPUT_REJECTED,
                    "selection exceeds the per-target selector limit")
            selection_targets.append({
                "repository": locator.get("repository"),
                "tags": tags,
                "digests": digests,
                "application": target.get("application"),
            })
        selection_request = {
            "schema": SELECTION_REQUEST_SCHEMA,
            "adapterId": collect_adapter,
            "targets": selection_targets,
        }
        content_hash = hashlib.sha256(
            json.dumps(selection_request, sort_keys=True).encode("utf-8")
        ).hexdigest()
        idempotency_key = hashlib.sha256(
            f"8081-selection|{token}|{content_hash}".encode("utf-8")
        ).hexdigest()
        db_path = os.path.join(self.runtime.data_dir, "crl.db")
        if not os.path.exists(db_path):
            raise OperatorError(
                OPERATOR_QUEUE_UNAVAILABLE,
                "the shared operation queue database does not exist")
        try:
            with open_connection(db_path) as conn:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    result = create_operation(
                        conn,
                        operation_type=SELECTION_OPERATION_TYPE,
                        target={"kind": SELECTION_TARGET_KIND,
                                "uri": SELECTION_TARGET_URI},
                        requested_by="scope-config-operator",
                        idempotency_key=idempotency_key,
                        ops_config={},
                        selection_request=selection_request,
                        selection_document=self.runtime.doc,
                    )
                    conn.commit()
                except BaseException:
                    conn.rollback()
                    raise
        except OSError:
            raise OperatorError(
                OPERATOR_QUEUE_UNAVAILABLE,
                "the shared operation queue database is unavailable")
        except OperatorError:
            raise
        except Exception:
            # ValueError (invalid/conflicting request) and any sqlite error are
            # reported as a value-free failure; provider/DB internals never
            # reach the browser.
            raise OperatorError(
                OPERATOR_ENQUEUE_FAILED,
                "the sync Operation could not be enqueued")
        operation = result.get("operation") or {}
        operation_id = operation.get("id")
        if not isinstance(operation_id, str) or not operation_id:
            raise OperatorError(
                OPERATOR_ENQUEUE_FAILED,
                "the sync Operation could not be enqueued")
        return operation_id

    def _post_clear(self, session: OperatorSession) -> None:
        session.clear()
        print("operator session cleared")  # noqa: T201 - sanitized log
        self._redirect("/")

    def _redirect(self, location: str) -> None:
        body = b""
        self.send_response(303)
        for name, value in SECURITY_HEADERS:
            self.send_header(name, value)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", "0")
        self.send_header("Location", f"{MOUNT_PREFIX}{location}")
        self.end_headers()


class OperatorHandler(ReadDeadlineHandlerMixin, ScopeConsoleMixin,
                      BaseHTTPRequestHandler):
    """Console handler serving the frozen surface under ``/scope``.

    The production mount is the API's ``_Handler`` (see ``crl.api``), which
    routes ``/scope`` to this mixin; this concrete class keeps the console
    directly instantiable for tests and remains the importable module
    implementation.  It defines no bind path — the standalone 8081 listener
    is retired.
    """

    runtime: OperatorRuntime

    def do_GET(self) -> None:
        self.scope_dispatch("GET")

    def do_POST(self) -> None:
        self.scope_dispatch("POST")

    def do_PUT(self) -> None:
        self.scope_dispatch("PUT")

    def do_DELETE(self) -> None:
        self.scope_dispatch("DELETE")

    def do_PATCH(self) -> None:
        self.scope_dispatch("PATCH")

    def do_HEAD(self) -> None:
        self.scope_dispatch("HEAD")

    def do_OPTIONS(self) -> None:
        self.scope_dispatch("OPTIONS")


class _DuplicateSubmission(Exception):
    """Internal: resubmitted idempotency token → render current state."""


def _inventory_groups_fragment(
    session: OperatorSession,
    idempotency_token: str | None = None,
    *,
    flat: bool = False,
) -> str:
    """Build the inventory fragment from session display state.

    Generic OCI sessions render a flat namespace (no ``Project:`` grouping,
    no per-project inline errors); Harbor sessions keep their grouped view.
    """
    if flat:
        rows: list[tuple[str, tuple[str, ...], bool]] = []
        for (origin, repo) in sorted(
                set(session.tag_options) | set(session.candidates)):
            _ = origin
            tags, _complete = session.tag_options.get(
                (origin, repo), ((), True))
            candidate = session.candidates.get((origin, repo))
            selected = bool(candidate and candidate.selected)
            rows.append((repo, tags, selected))
        return inventory_flat_fragment(
            rows, session.csrf_token, idempotency_token=idempotency_token)
    if not session.tag_options and not session.project_errors:
        return ""
    by_project: dict[str, list[tuple[str, tuple[str, ...], bool]]] = {}
    for (origin, repo) in sorted(
            set(session.tag_options) | set(session.candidates)):
        project = session.option_projects.get((origin, repo), "")
        if not project:
            candidate = session.candidates.get((origin, repo))
            if candidate is not None:
                for name, value in candidate.display:
                    if name == "project":
                        project = value
                        break
        if not project:
            project = "manual input"
        tags, _complete = session.tag_options.get(
            (origin, repo), ((), True))
        selected = bool(
            session.candidates.get((origin, repo), None)
            and session.candidates[(origin, repo)].selected)
        by_project.setdefault(project, []).append((repo, tags, selected))
    groups = [
        (project, rows, session.project_errors.get(project))
        for project, rows in sorted(by_project.items())
    ]
    return inventory_groups_fragment(groups, session.csrf_token,
                                     idempotency_token=idempotency_token)


def _is_oci_catalog_adapter(
    runtime: OperatorRuntime, session: OperatorSession,
) -> bool:
    if session.adapter_id is None:
        return False
    adapter = runtime.doc.adapter_by_id.get(session.adapter_id)
    return adapter is not None and (
        adapter.implementation == OCI_REPOSITORY_INVENTORY_IMPLEMENTATION)


def _single(fields: dict[str, list[str]], name: str) -> str | None:
    values = fields.get(name, [])
    if not values:
        return None
    return values[0]


def _new_idempotency_token() -> str:
    return new_csrf_token()


def _origin_of_adapter(
    runtime: OperatorRuntime, adapter_id: str,
) -> str | None:
    for row in runtime.registry_adapters():
        if row[0] == adapter_id:
            return row[2]
    return None


_SELECTION_ERROR_CODE_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_SELECTION_OP_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
_STATUS_EVENTS_MAX = 20


def _project_selection_operation(
    data_dir: str, operation_id: str | None,
) -> dict[str, Any] | None:
    """Read-only projection of one enqueued selection Operation.

    The scope-admin projector hardcodes the Repository Scope target/error/event
    vocabulary, so it cannot represent this non-scope Operation honestly; this
    equivalent projector reads the same ``operations``/``operation_events``
    rows and exposes only bounded, fixed-shape fields.  Returns ``None`` when
    there is no Operation, the id is malformed or the queue database is
    missing (the page then renders a neutral "nothing enqueued" view).
    """
    if not isinstance(operation_id, str) \
            or not _SELECTION_OP_ID_RE.match(operation_id):
        return None
    db_path = os.path.join(data_dir, "crl.db")
    if not os.path.exists(db_path):
        return None
    try:
        with open_connection(db_path) as conn:
            conn.execute("PRAGMA query_only = ON")
            row = conn.execute(
                "SELECT id, operation_type, target_kind, target_uri, status, "
                "error_code, created_at, updated_at, request_json "
                "FROM operations WHERE id = ?",
                (operation_id,)).fetchone()
            if row is None \
                    or row["operation_type"] != SELECTION_OPERATION_TYPE \
                    or row["target_kind"] != SELECTION_TARGET_KIND \
                    or row["target_uri"] != SELECTION_TARGET_URI:
                return None
            events = conn.execute(
                "SELECT sequence, event_type, status, created_at "
                "FROM operation_events WHERE operation_id = ? "
                "ORDER BY sequence DESC LIMIT ?",
                (operation_id, _STATUS_EVENTS_MAX)).fetchall()
    except Exception:
        # A malformed/unmigrated queue db is reported as "nothing to show";
        # the status page never surfaces DB internals.
        return None
    status = row["status"]
    if not isinstance(status, str) \
            or status not in ("queued", "running", "succeeded", "failed",
                              "cancelled", "blocked"):
        status = "unknown"
    error_code = row["error_code"]
    if not isinstance(error_code, str) \
            or not _SELECTION_ERROR_CODE_RE.match(error_code):
        error_code = None
    adapter_id = None
    target_count = 0
    try:
        payload = json.loads(row["request_json"])
        request = payload.get("request") or {}
        adapter_id = request.get("adapterId")
        targets = request.get("targets")
        if isinstance(targets, list):
            target_count = len(targets)
    except (json.JSONDecodeError, TypeError, AttributeError):
        pass
    return {
        "id": row["id"],
        "status": status,
        "errorCode": error_code,
        "adapterId": adapter_id if isinstance(adapter_id, str) else None,
        "targetCount": target_count,
        "createdAt": row["created_at"],
        "updatedAt": row["updated_at"],
        "events": [
            {
                "sequence": ev["sequence"],
                "eventType": ev["event_type"],
                "status": ev["status"],
                "createdAt": ev["created_at"],
            }
            for ev in reversed(events)
        ],
    }


# ---------------------------------------------------------------------------
# Entrypoint
# ---------------------------------------------------------------------------

class _EnvSecretResolver:
    """SecretResolver reading process environment lazily (no selector cap)."""

    def resolve(self, selector: str) -> str | None:
        value = os.environ.get(selector)
        return value if isinstance(value, str) and value else None


# Stable, value-free retirement notice for the retired standalone listener.
SCOPE_CONSOLE_MERGED_MESSAGE = (
    "scope_config_operator: the standalone 8081 listener is retired; "
    "the scope console is served by crl.api at /scope"
)


def main(argv: list[str] | None = None) -> int:
    """Retired standalone entrypoint: never binds a listening socket.

    ``python -m crl.scope_config_operator`` is kept only as an importable,
    non-listening compatibility stub.  It opens no socket, resolves no
    selector, and exits non-zero with a stable, Secret-free notice pointing at
    the merged 8090 ``/scope`` console.
    """
    del argv
    print(SCOPE_CONSOLE_MERGED_MESSAGE, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
