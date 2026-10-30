"""Scope console — merged into the 8090 API process at ``/scope``.

Formerly the standalone loopback ``http.server`` operator tool; the
standalone listener is retired and this module is now mounted by
``python -m crl.api`` as the server-rendered selection console.  It keeps its
own request gates and its own frozen response headers and does not reuse the
read-only API's JSON route table.

Frozen route/method surface (relative to the ``/scope`` mount prefix):

- POST-only (session mutation or bounded read-only Provider inventory over
  the server-fixed, explicitly selected adapter):
  ``/scope/inventory`` (enumerate/refetch), ``/scope/select``,
  ``/scope/confirm``, ``/scope/clear`` — exact Host/Origin check plus CSRF
  token.  Confirmation is repository-level: each selected repository is
  followed for all of its current tags (no tag/digest selection step).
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
    InventoryBudget,
    implementation_supports_repository_inventory,
)
from .application_identity import (
    DEFAULT_APPLICATION,
    ApplicationIdentityError,
    application_key_for_origin_path,
    canonical_registry_authority,
    normalize_application_key,
    normalize_display_name,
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
from .shared import parse_canonical_oci_repository_uri, utcnow
from .scope_config_pages import (
    MOUNT_PREFIX,
    SECURITY_HEADERS,
    candidates_page,
    confirm_form,
    error_page,
    inventory_page,
    inventory_prefix_fragment,
    manual_page,
    page,
    preview_page,
    start_page,
    status_page,
)
from .scope_config_render import (
    INPUT_REJECTED,
    SELF_CHECK_FAILED,
    RenderInputError,
    OutputLimitError,
    SelfCheckError,
    directory_prefix,
    make_target_key,
    normalize_repository,
    prefix_ancestors,
    render_follow_candidate_targets,
    render_full_document,
    resolve_collection_adapter,
    selection_report,
    selection_summary,
    self_check,
    unified_diff,
)
from .scope_config_session import (
    SELECTION_ENTRIES_MAX,
    OperatorSession,
    RepositoryCandidate,
    new_csrf_token,
    utc_observed_at,
)
from .database import open_connection
from .operations.queue import (
    SELECTION_OPERATION_TYPE,
    SELECTION_REQUEST_SCHEMA,
    SELECTION_TARGET_KIND,
    SELECTION_TARGET_URI,
    SELECTION_TARGETS_MAX,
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

# v0.1 scope-grouped-selection: a blank group application input resolves to
# the built-in literal ``default`` key (I2/I6).
SELECTION_DEFAULT_APPLICATION = DEFAULT_APPLICATION
APPLICATION_KEY_LIST_MAX = 64
REJECTED_VALUE_MAX = 128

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
        "display_name": "?", "group": "?", "select_group": "?",
        "repo": "*", "withdraw": "?", "single": "?", "bulk": "?",
    },
    "/confirm": {
        "csrf_token": 1, "idempotency_token": "?",
        "version": "?", "confirm_ack": "?",
    },
    "/clear": {"csrf_token": 1},
}

GET_ROUTES = frozenset({
    "/", "/candidates", "/preview", "/diff", "/export", "/status",
})
POST_ROUTES = frozenset(POST_FIELD_SHAPES)


_SECRET_ENV_MARKERS = (
    "SECRET", "TOKEN", "PASSWORD", "CREDENTIAL", "API_KEY")
_SHORT_SECRET_LENGTH = 8


def _configured_secret_values(runtime: Any = None) -> tuple[str, ...]:
    """Every non-empty configured secret value, longest first.

    Covers the fixed environment secret selectors and the selectors resolved by
    the runtime's secret resolver.  Length is never used as a safety filter:
    even a one-character configured secret participates in hit detection and
    redaction.  Values never leave this helper except for in-process
    replacement.
    """
    values: set[str] = set()
    for name, secret in os.environ.items():
        if secret and any(
                marker in name.upper() for marker in _SECRET_ENV_MARKERS):
            values.add(secret)
    assembly = getattr(runtime, "assembly", None)
    material = getattr(assembly, "secrets", None)
    resolver = getattr(runtime, "resolver", None)
    selectors = getattr(material, "selectors", ()) if material is not None else ()
    if resolver is not None:
        for selector in selectors:
            try:
                secret = resolver.resolve(selector)
            except Exception:
                continue
            if isinstance(secret, str) and secret:
                values.add(secret)
    return tuple(sorted(values, key=len, reverse=True))


def _short_secret_present(value: str, runtime: Any = None) -> bool:
    return any(
        len(secret) < _SHORT_SECRET_LENGTH and secret in value
        for secret in _configured_secret_values(runtime))


def _contains_configured_secret(value: str, runtime: Any = None) -> bool:
    return any(
        secret in value for secret in _configured_secret_values(runtime))


def _redact_secret_values(value: str | None, runtime: Any = None) -> str | None:
    """Redact configured secrets from a FULL, untruncated input.

    Any hit from a short configured secret degrades the whole value to a fixed
    marker: showing only a fragment around a 1-7 character secret would itself
    be a disclosure, and per-character replacement would turn the page into
    noise.  Longer secrets are replaced in full.
    """
    if not value:
        return value
    if _short_secret_present(value, runtime):
        return "[redacted]"
    text = value
    lowered = text.lower()
    if not any(ch.isspace() for ch in text) and any(
            marker in lowered for marker in (
                "secret", "token", "password", "credential", "api_key",
                "apikey")):
        return "[redacted]"
    for secret in _configured_secret_values(runtime):
        text = text.replace(secret, "[redacted]")
    return text


def _safe_rejected_value(
    value: str | None, runtime: Any = None,
) -> str | None:
    """Redact the full raw value first, then apply the bounded truncation."""
    redacted = _redact_secret_values(value, runtime)
    if redacted is None:
        return None
    return redacted[:REJECTED_VALUE_MAX]


class OperatorError(Exception):
    """A fail-closed operator refusal (stable code, value-free reason)."""

    def __init__(
        self, code: str, reason: str, http_status: int = 400,
        *, rejected_value: str | None = None,
        allowed_keys: list[str] | None = None,
        return_path: str | None = None,
    ) -> None:
        super().__init__(code, reason)
        self.code = code
        self.reason = reason
        self.http_status = http_status
        self.rejected_value = rejected_value
        self.allowed_keys = allowed_keys
        self.return_path = return_path


# ---------------------------------------------------------------------------
# Body parsing (urlencoded strict; minimal bounded multipart)
# ---------------------------------------------------------------------------

def parse_urlencoded(
    body: bytes, shape: dict[str, str],
) -> dict[str, list[str]]:
    """Parse an urlencoded body against an exact field shape.

    Unknown fields → ``operator_forbidden_field`` when infrastructure-ish,
    else ``operator_input_rejected``; cardinality violations likewise.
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
        if not known:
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
        return sorted(
            {app.slug for app in self.doc.applications}
            | {DEFAULT_APPLICATION})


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
        self._page(
            status,
            error_page(
                code, _redact_secret_values(reason, self.runtime) or reason))

    def _refused_error(self, exc: OperatorError) -> None:
        allowed = None
        if exc.allowed_keys:
            allowed = [
                _redact_secret_values(key, self.runtime) or key
                for key in sorted(exc.allowed_keys)[:APPLICATION_KEY_LIST_MAX]
            ]
        self._page(
            exc.http_status,
            error_page(
                exc.code,
                _redact_secret_values(exc.reason, self.runtime) or exc.reason,
                rejected_value=_redact_secret_values(
                    exc.rejected_value, self.runtime),
                allowed_keys=allowed,
                allowed_total=(len(exc.allowed_keys)
                               if exc.allowed_keys else None),
                return_path=exc.return_path,
            ),
        )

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
            self._refused_error(exc)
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
            self._refused_error(exc)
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
        confirmed = (session.confirmed
                     and session.confirmed_version == session.version)
        self._page(200, start_page(
            self.runtime.registry_adapters(),
            self.runtime.applications(),
            session.csrf_token,
            notice=None if confirmed else session.last_notice,
            show_continue=session.adapter_id is not None,
            current_adapter=session.adapter_id,
            confirmed=confirmed,
        ))

    def _collection_adapter_id(self, session: OperatorSession) -> str:
        """Export binding: same-registry collect adapter, never the enumerator."""
        resolved = resolve_collection_adapter(
            self.runtime.doc, session.adapter_id or "")
        return resolved if resolved is not None else (session.adapter_id or "")

    def _targets(self, session: OperatorSession):
        """The current selection's explicit follow targets (row application)."""
        return render_follow_candidate_targets(
            list(session.candidates.values()),
            adapter_id=self._collection_adapter_id(session),
            application=SELECTION_DEFAULT_APPLICATION,
            taken_keys=set(self.runtime.doc.target_by_key),
            row_applications=session.row_applications,
        )

    def _report_lines(self, session: OperatorSession) -> list[str]:
        _targets, excluded = self._targets(session)
        withdrawn = [
            f"withdrawn {origin}/{repo}: removed from selection "
            f"(display only, no delete instruction)"
            for (origin, repo), _at in sorted(session.withdrawn_log)
        ]
        return selection_report(
            selected=list(session.candidates.values()),
            excluded_lines=excluded,
            withdrawn_lines=withdrawn,
            collision_lines=[],
            redrift_lines=[],
            resolved_at=None,
        )

    def _selection_summary(self, session: OperatorSession) -> dict[str, Any]:
        targets, excluded = self._targets(session)
        origin = _origin_of_adapter(
            self.runtime, session.adapter_id or "") or ""
        scope_paths, _available = _read_scope_paths(self.runtime, origin)
        return selection_summary(
            origin=origin,
            scope_paths=scope_paths,
            candidates=list(session.candidates.values()),
            targets=targets,
            excluded_lines=excluded,
        )

    def _get_candidates(self, session: OperatorSession) -> None:
        # R1a A-1: a fresh session (context chosen, zero inventory or
        # selection history) previously rendered the dead-end candidates
        # page with no Refetch path.  Wire it to the existing first-run
        # inventory entry so a new session always has a UI path to start
        # inventory — but only when the selected adapter is wired for
        # automatic enumeration (frozen repository-inventory capability
        # predicate, now {builtin.harbor.v1, builtin.oci-distribution.v1}).
        # An adapter outside that set fails closed: no inventory form is
        # advertised and no catalog endpoint is touched.  Any history
        # (options, errors, candidates, withdraw log, inventory notices)
        # keeps the report page so no recorded line is ever hidden.
        if not session.tag_options and not session.project_errors \
                and not session.candidates and not session.withdrawn_log \
                and not session.resolve_errors \
                and not session.resolution_lines \
                and not session.inventory_notices:
            if session.adapter_id is not None:
                adapter = self.runtime.doc.adapter_by_id.get(
                    session.adapter_id)
                if adapter is not None and \
                        implementation_supports_repository_inventory(
                            adapter.implementation):
                    _paths, projection_ok = _read_scope_paths(
                        self.runtime,
                        _origin_of_adapter(
                            self.runtime, session.adapter_id) or "")
                    self._page(200, inventory_page(
                        session.adapter_id, [], session.csrf_token,
                        self.runtime.applications(),
                        notice=session.last_notice,
                        idempotency_token=_new_idempotency_token(),
                        scope_projection_ok=projection_ok,
                        summary=self._selection_summary(session),
                    ))
                    return
        fragment = "" if session.adapter_id is None \
            else _inventory_prefix_fragment(
                self, session, _new_idempotency_token())
        self._page(200, candidates_page(
            session.adapter_id,
            self._report_lines(session),
            notice=None if (session.confirmed
                            and session.confirmed_version == session.version)
            else session.last_notice,
            groups_fragment=fragment,
            summary=self._selection_summary(session),
            csrf_token=session.csrf_token,
            confirmed=(session.confirmed
                       and session.confirmed_version == session.version),
        ))

    def _get_preview(self, session: OperatorSession) -> None:
        targets, _excluded = self._targets(session)
        old_text = render_full_document(self.runtime.base_raw, [])
        new_text = render_full_document(self.runtime.base_raw, targets)
        batches = (len(targets) + SELECTION_TARGETS_MAX - 1) \
            // SELECTION_TARGETS_MAX
        summary = self._selection_summary(session)
        fragment = confirm_form(
            len(targets), session.csrf_token,
            session.version, _new_idempotency_token(),
            batches=batches,
            targets=targets,
            error_lines=summary["error_lines"],
        )
        self._page(200, preview_page(
            [],
            unified_diff(old_text, new_text),
            fragment, notice=session.last_notice,
            export_ready=(session.confirmed
                          and session.confirmed_version == session.version),
            diff_link_only=True,
        ))

    def _get_diff(self, session: OperatorSession) -> None:
        targets, _excluded = self._targets(session)
        old_text = render_full_document(self.runtime.base_raw, [])
        new_text = render_full_document(self.runtime.base_raw, targets)
        self._page(200, preview_page(
            [], unified_diff(old_text, new_text)))

    def _get_export(self, session: OperatorSession) -> None:
        if not session.confirmed \
                or session.confirmed_version != session.version:
            self._refused(
                OPERATOR_INPUT_REJECTED,
                "export requires a confirmed, current selection")
            return
        targets, _excluded = self._targets(session)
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
        confirmed = (session.confirmed
                     and session.confirmed_version == session.version)
        self._page(200, status_page(
            detail, notice=None if confirmed else session.last_notice,
            csrf_token=session.csrf_token))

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
    ) -> str:
        if session.adapter_id is None:
            raise OperatorError(
                OPERATOR_INPUT_REJECTED,
                "choose an adapter first")
        return session.adapter_id

    def _known_adapter(self, adapter_id: str) -> tuple[str, str, str]:
        for row in self.runtime.registry_adapters():
            if row[0] == adapter_id:
                return row
        raise OperatorError(
            OPERATOR_UNKNOWN_ADAPTER, "adapter is not a declared Registry")

    def _closed_application_keys(
        self, session: OperatorSession,
    ) -> set[str]:
        origin = _origin_of_adapter(
            self.runtime, session.adapter_id or "") or ""
        keys = set(self.runtime.applications()) | {DEFAULT_APPLICATION}
        scope_paths, _available = _read_scope_paths(self.runtime, origin)
        repositories = {
            repo for (row_origin, repo) in
            (set(session.tag_options) | set(session.candidates))
            if row_origin == origin
        } | set(scope_paths)
        for repository in repositories:
            for ancestor in prefix_ancestors(directory_prefix(repository)):
                key = application_key_for_origin_path(origin, ancestor)
                if key is not None:
                    keys.add(key)
        return keys

    def _require_closed_application(
        self, session: OperatorSession, application: str,
    ) -> str:
        closed = self._closed_application_keys(session)
        return_path = (f"{MOUNT_PREFIX}/candidates"
                       if session.adapter_id else f"{MOUNT_PREFIX}/")
        if _contains_configured_secret(application, self.runtime):
            raise OperatorError(
                OPERATOR_INPUT_REJECTED,
                "application key is invalid",
                rejected_value=_safe_rejected_value(
                    application, self.runtime),
                allowed_keys=sorted(closed),
                return_path=return_path,
            )
        try:
            normalize_application_key(application)
        except ApplicationIdentityError:
            raise OperatorError(
                OPERATOR_UNKNOWN_APPLICATION,
                "application is not in the available set",
                rejected_value=_safe_rejected_value(
                    application, self.runtime),
                allowed_keys=sorted(closed),
                return_path=return_path,
            ) from None
        if application not in closed:
            raise OperatorError(
                OPERATOR_UNKNOWN_APPLICATION,
                "application is not in the available set",
                rejected_value=_safe_rejected_value(
                    application, self.runtime),
                allowed_keys=sorted(closed),
                return_path=return_path,
            )
        return application

    def _require_display_name(
        self, session: OperatorSession, value: str,
    ) -> str | None:
        try:
            display_name = normalize_display_name(value)
        except ApplicationIdentityError:
            raise OperatorError(
                OPERATOR_INPUT_REJECTED,
                "display name is invalid",
                rejected_value=_safe_rejected_value(
                    value, self.runtime),
                allowed_keys=sorted(self._closed_application_keys(session)),
                return_path=f"{MOUNT_PREFIX}/candidates",
            ) from None
        if display_name is not None \
                and _contains_configured_secret(display_name, self.runtime):
            raise OperatorError(
                OPERATOR_INPUT_REJECTED,
                "display name is invalid",
                rejected_value=_safe_rejected_value(
                    value, self.runtime),
                allowed_keys=sorted(self._closed_application_keys(session)),
                return_path=f"{MOUNT_PREFIX}/candidates",
            )
        return display_name

    def _post_inventory(
        self, session: OperatorSession, fields: dict[str, list[str]],
    ) -> None:
        adapter_id = self._context_or_reject(session)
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
        if one is not None:
            adapter_id = self._known_adapter(one)[0]
            changed = session.set_context(adapter_id)
            session.last_notice = (
                "Adapter chosen." if changed else "Context unchanged.")
            print(  # noqa: T201 - stdout-only sanitized operational log
                f"operator context adapter={adapter_id}")
            self._redirect("/")
            return
        adapter_id = self._context_or_reject(session)
        self._known_adapter(adapter_id)
        origin = _origin_of_adapter(self.runtime, adapter_id)
        if origin is None:
            raise OperatorError(
                OPERATOR_UNKNOWN_ADAPTER,
                "adapter is not a declared Registry")
        group = _single(fields, "group")
        if group is not None:
            self._group_select(session, origin, group, fields)
            self._redirect("/candidates")
            return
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
        application = SELECTION_DEFAULT_APPLICATION
        self._require_closed_application(session, application)
        added = self._apply_selection(session, origin, application, repos)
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

    def _group_select(
        self, session: OperatorSession, origin: str, group: str,
        fields: dict[str, list[str]],
    ) -> None:
        """One prefix group submission: application input + explicit rows.

        The prefix is display/selection grouping only: every selected row is
        recorded and confirmed as an explicit per-repository value.  An empty
        application input means the literal ``default``; a value outside the
        server-computed closed set is refused before any session change.
        """
        scope_paths, projection_ok = _read_scope_paths(self.runtime, origin)
        if not projection_ok:
            raise OperatorError(
                OPERATOR_INPUT_REJECTED,
                "authoritative scope projection is unavailable; "
                "selection refused closed")
        if group not in _known_prefixes(session, scope_paths):
            raise OperatorError(
                OPERATOR_INPUT_REJECTED,
                "repository prefix group is not a known row")
        raw = (_single(fields, "application") or "").strip()
        application = raw or SELECTION_DEFAULT_APPLICATION
        self._require_closed_application(session, application)
        raw_display_name = _single(fields, "display_name") or ""
        display_name = self._require_display_name(session, raw_display_name)
        session.set_group_application(group, raw)
        session.set_group_display_name(group, display_name or "")
        direct_paths = _group_direct_not_included(
            session, origin, scope_paths, group)
        if "select_group" in fields:
            checked = _group_subtree_not_included(
                session, origin, scope_paths, group)
        else:
            checked = set()
            for repo in fields.get("repo", []):
                try:
                    path = normalize_repository(repo)
                except RenderInputError as exc:
                    raise OperatorError(
                        OPERATOR_INPUT_REJECTED, exc.reason)
                if directory_prefix(path) != group:
                    raise OperatorError(
                        OPERATOR_INPUT_REJECTED,
                        "repository is not a direct row of the submitted "
                        "prefix group")
                if path not in direct_paths:
                    raise OperatorError(
                        OPERATOR_INPUT_REJECTED,
                        "only non-included direct rows of this group can be "
                        "selected")
                checked.add(path)
        cleared = 0
        bindings_cleared = False
        for path in sorted(direct_paths - checked):
            key = (origin, path)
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
                cleared += 1
            if key in session.row_applications \
                    or key in session.row_display_names:
                session.row_applications.pop(key, None)
                session.row_display_names.pop(key, None)
                bindings_cleared = True
        if bindings_cleared:
            session._mutated()
        added = self._apply_selection(
            session, origin, application, sorted(checked),
            display_name=display_name)
        session.last_notice = (
            f"Group {group or '(root)'}: application "
            f"{application}, {added} selected, {cleared} cleared.")
        print(  # noqa: T201 - stdout-only sanitized operational log
            f"operator group-select adapter={session.adapter_id} "
            f"group={group} application={application} selected={len(checked)} "
            f"added={added} cleared={cleared}")

    def _apply_selection(
        self, session: OperatorSession, origin: str, application: str,
        repos: list[str], *, included_paths: set[str] | None = None,
        display_name: str | None = None,
    ) -> int:
        """Mark *repos* selected and bind each to an explicit application.

        When *included_paths* is given, canonical URIs already in the
        authoritative scope are accepted as an explicit re-confirmation of that
        exact URI under a (possibly new) application — never a deletion and
        never a prefix expansion.
        """
        known_keys = set(session.candidates) | set(session.tag_options)
        if included_paths is not None:
            known_keys |= {(origin, path) for path in included_paths}
        added = 0
        for repo in repos:
            try:
                path = normalize_repository(repo)
            except RenderInputError as exc:
                raise OperatorError(OPERATOR_INPUT_REJECTED, exc.reason)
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
            session.bind_row_application(
                (origin, path), application, display_name)
        return added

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

    def _scoped_auth(self, adapter_id: str) -> OperatorScopedAuth:
        try:
            return assemble_operator_adapter(
                self.runtime.doc, adapter_id, self.runtime.resolver)
        except ConfigV2Error as exc:
            code = exc.args[0] if exc.args else OPERATOR_INPUT_REJECTED
            if code == "operator_unknown_adapter":
                raise OperatorError(OPERATOR_UNKNOWN_ADAPTER, "adapter is not a declared Registry")
            raise OperatorError(OPERATOR_INPUT_REJECTED, code)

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
        targets, excluded = self._targets(session)
        if not targets:
            raise OperatorError(
                OPERATOR_INPUT_REJECTED,
                "nothing to confirm: "
                + ("; ".join(excluded[:3]) if excluded
                   else "no repositories selected"))
        # I2/CE-APP-DEFAULT defence in depth: every row's application is in
        # the server-computed closed set (blank group input already resolved to
        # the literal ``default``); an out-of-set key is refused with zero
        # writes.
        for target in targets:
            self._require_closed_application(
                session, target.get("application") or "")
        # v0.1 Slice 1: enqueue sync-repository-selection Operations.  The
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
        # U3 (frozen): a selection over the 256-per-write bound is split into
        # explicit, independent batches — never truncated and never a partial
        # single write.  The whole batch set is enqueued in ONE transaction so
        # an enqueue failure rolls back every batch (no partial range write).
        batches = [
            targets[start:start + SELECTION_TARGETS_MAX]
            for start in range(0, len(targets), SELECTION_TARGETS_MAX)
        ]
        operation_ids = self._enqueue_selection_operations(
            session, targets, collect_adapter, token)
        session.confirm()
        session.last_operation_id = operation_ids[0]
        session.last_notice = (
            f"Enqueued {len(operation_ids)} sync Operation(s) for "
            f"{len(targets)} repositories in {len(batches)} batch(es); "
            f"the Worker will execute them.")
        print(  # noqa: T201 - stdout-only sanitized operational log
            f"operator confirm adapter={session.adapter_id} "
            f"targets={len(targets)} batches={len(batches)} "
            f"version={session.version} operation={operation_ids[0]}")
        self._redirect("/status")

    def _selection_request(
        self, session: OperatorSession,
        collect_adapter: str, targets: list[dict[str, Any]],
    ) -> dict[str, Any]:
        origin = _origin_of_adapter(
            self.runtime, session.adapter_id or "") or ""
        selection_targets: list[dict[str, Any]] = []
        for target in targets:
            locator = target.get("locator") or {}
            if not locator.get("follow_repository_tags"):
                raise OperatorError(
                    OPERATOR_INPUT_REJECTED,
                    "selection target is not a follow-repository target")
            entry = {
                "repository": locator.get("repository"),
                "tags": [],
                "digests": [],
                "application": target.get("application"),
                "followRepositoryTags": True,
            }
            nickname = session.row_display_names.get(
                (origin, locator.get("repository") or ""))
            if nickname:
                entry["displayName"] = nickname
            selection_targets.append(entry)
        return {
            "schema": SELECTION_REQUEST_SCHEMA,
            "adapterId": collect_adapter,
            "targets": selection_targets,
        }

    def _enqueue_selection_operations(
        self,
        session: OperatorSession,
        targets: list[dict[str, Any]],
        collect_adapter: str,
        token: str,
    ) -> list[str]:
        """Create the idempotent sync-repository-selection follow Operations.

        The request is built ONLY from the server-resolved collect adapter and
        the rendered selection (repository/application, followed for all of its
        current tags); no origin, URL, header or credential field is ever
        accepted.  A selection over the 256-target bound is split into explicit
        batches, each an independent Operation whose idempotency key derives
        from the submitted token, the batch index and the batch content hash.
        The batch set commits atomically: any failure rolls every batch back.
        """
        batches = [
            targets[start:start + SELECTION_TARGETS_MAX]
            for start in range(0, len(targets), SELECTION_TARGETS_MAX)
        ]
        db_path = os.path.join(self.runtime.data_dir, "crl.db")
        if not os.path.exists(db_path):
            raise OperatorError(
                OPERATOR_QUEUE_UNAVAILABLE,
                "the shared operation queue database does not exist")
        operation_ids: list[str] = []
        try:
            with open_connection(db_path) as conn:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    for index, batch in enumerate(batches, start=1):
                        selection_request = self._selection_request(
                            session, collect_adapter, batch)
                        content_hash = hashlib.sha256(
                            json.dumps(selection_request, sort_keys=True)
                            .encode("utf-8")).hexdigest()
                        idempotency_key = hashlib.sha256(
                            f"8081-selection|{token}|{index}|"
                            f"{content_hash}".encode("utf-8")).hexdigest()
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
                        operation = result.get("operation") or {}
                        operation_id = operation.get("id")
                        if not isinstance(operation_id, str) or not operation_id:
                            raise OperatorError(
                                OPERATOR_ENQUEUE_FAILED,
                                "the sync Operation could not be enqueued")
                        operation_ids.append(operation_id)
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
        return operation_ids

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


def _inventory_prefix_fragment(
    handler: ScopeConsoleMixin,
    session: OperatorSession,
    idempotency_token: str | None = None,
) -> str:
    """Build the prefix-folded inventory fragment from session display state.

    Counts and folding are display only: the tree is derived from the session's
    observed rows (candidates/options) unioned with the authoritative
    ``scope_repositories`` rows for this registry, read read-only.  A row's
    ``included`` flag is exactly "its canonical Repository URI is in
    scope_repositories"; the fold never authorizes.
    """
    nodes, projection_ok = _prefix_tree_nodes(handler.runtime, session)
    return inventory_prefix_fragment(
        nodes, session.csrf_token,
        sorted(handler._closed_application_keys(session)),
        idempotency_token=idempotency_token,
        scope_projection_ok=projection_ok,
        summary=handler._selection_summary(session))


def _prefix_tree_nodes(
    runtime: OperatorRuntime, session: OperatorSession,
) -> tuple[list[dict], bool]:
    origin = _origin_of_adapter(runtime, session.adapter_id or "") or ""
    scope_paths, projection_ok = _read_scope_paths(runtime, origin)
    observed: dict[str, tuple[tuple[str, ...], bool]] = {}
    for (row_origin, repo) in sorted(
            set(session.tag_options) | set(session.candidates)):
        if row_origin != origin:
            continue
        tags, _complete = session.tag_options.get(
            (row_origin, repo), ((), True))
        candidate = session.candidates.get((row_origin, repo))
        observed[repo] = (tags, bool(candidate and candidate.selected))
    nodes: dict[str, dict] = {}

    def _node(prefix: str) -> dict:
        entry = nodes.get(prefix)
        if entry is None:
            entry = {
                "prefix": prefix,
                "depth": 0 if not prefix else prefix.count("/") + 1,
                "application": (
                    session.group_applications[prefix]
                    if prefix in session.group_applications
                    else (application_key_for_origin_path(origin, prefix) or "")
                ),
                "display_name": session.group_display_names.get(prefix, ""),
                "placeholder": (
                    application_key_for_origin_path(origin, prefix)
                    or "default"
                ),
                "repos": [],
            }
            nodes[prefix] = entry
        return entry

    for repo in sorted(set(observed) | set(scope_paths)):
        prefix = directory_prefix(repo)
        for ancestor in prefix_ancestors(prefix):
            _node(ancestor)
        tags, selected = observed.get(repo, ((), False))
        _node(prefix)["repos"].append({
            "repository": repo,
            "tags": tags,
            "selected": selected,
            "included": repo in scope_paths,
            "observed": repo in observed,
        })
    _node("")
    all_repos = [
        repo for entry in nodes.values() for repo in entry["repos"]
    ]
    for prefix, entry in nodes.items():
        entry["included"] = sum(
            1 for repo in all_repos
            if repo["included"] and _path_under_prefix(
                prefix, repo["repository"]))
        entry["not_included"] = sum(
            1 for repo in all_repos
            if repo["observed"] and not repo["included"]
            and _path_under_prefix(prefix, repo["repository"]))
        entry["selected"] = sum(
            1 for repo in all_repos
            if repo["selected"] and not repo["included"]
            and _path_under_prefix(prefix, repo["repository"]))
    return [nodes[prefix] for prefix in sorted(nodes)], projection_ok


def _canonical_registry_authority(origin: str) -> str | None:
    """Canonical ``host[:port]`` authority of a registry origin (or None).

    Delegates to the shared exact-origin canonicalisation used by the
    application-key validator; no second authority grammar lives here.
    """
    return canonical_registry_authority(origin)


def _read_scope_paths(
    runtime: OperatorRuntime, origin: str,
) -> tuple[set[str], bool]:
    """Read-only canonical scope paths for one origin.

    Returns ``(paths, available)``.  ``available`` is False when the authority
    cannot be derived or the authoritative read fails — callers must fail
    closed on writes and state the degradation on read-only pages.  Rows are
    parsed one at a time with the strict canonical parser and matched on the
    exact authority; no invalid or synthetic probe repository is used.
    """
    authority = _canonical_registry_authority(origin)
    if authority is None:
        return set(), False
    db_path = os.path.join(runtime.data_dir, "crl.db")
    if not os.path.exists(db_path):
        return set(), True
    try:
        with open_connection(db_path) as conn:
            conn.execute("PRAGMA query_only = ON")
            rows = conn.execute(
                "SELECT repository_uri FROM scope_repositories").fetchall()
    except Exception:
        return set(), False
    paths: set[str] = set()
    for row in rows:
        try:
            canonical = parse_canonical_oci_repository_uri(
                row["repository_uri"])
        except (ValueError, TypeError):
            continue
        rest = canonical[len("oci://"):]
        row_authority, slash, path = rest.partition("/")
        if slash and path and row_authority == authority:
            paths.add(path)
    return paths, True


def _scope_paths_for_origin(runtime: OperatorRuntime, origin: str) -> set[str]:
    """Fail-closed subset view of :func:`_read_scope_paths` (read-only)."""
    paths, _available = _read_scope_paths(runtime, origin)
    return paths


def _path_under_prefix(prefix: str, path: str) -> bool:
    return not prefix or path == prefix or path.startswith(prefix + "/")


def _known_prefixes(
    session: OperatorSession, scope_paths: set[str],
) -> set[str]:
    """Prefix groups that may be submitted: observed rows plus scope rows."""
    prefixes: set[str] = set()
    for repo in _observed_repositories(session):
        prefixes.update(prefix_ancestors(directory_prefix(repo)))
    for repo in scope_paths:
        prefixes.update(prefix_ancestors(directory_prefix(repo)))
    return prefixes


def _observed_repositories(session: OperatorSession) -> set[str]:
    return {
        repo for (_origin, repo) in
        (set(session.tag_options) | set(session.candidates))
    }


def _group_subtree_not_included(
    session: OperatorSession, origin: str, scope_paths: set[str], group: str,
) -> set[str]:
    return {
        repo for (row_origin, repo) in
        (set(session.tag_options) | set(session.candidates))
        if row_origin == origin
        and _path_under_prefix(group, repo)
        and repo not in scope_paths
    }


def _group_direct_not_included(
    session: OperatorSession, origin: str, scope_paths: set[str], group: str,
) -> set[str]:
    return {
        repo for (row_origin, repo) in
        (set(session.tag_options) | set(session.candidates))
        if row_origin == origin
        and directory_prefix(repo) == group
        and repo not in scope_paths
    }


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
