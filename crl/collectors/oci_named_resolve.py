"""Generic-OCI explicit-name resolution — P2-I M3 (R2 §5.5, §6.3, §6.4).

Named tag-list (``GET /v2/<name>/tags/list``) and tag/digest resolution
for explicitly named repositories.  Manifest verification reuses the
exact P2-C cross-checks: :meth:`OciTransport.get_manifest_full` for
fetching plus :func:`oci_manifest_resolution.resolve_manifest_response`
for media/size/digest/Docker-Content-Digest validation.  No catalog
enumeration endpoint is ever constructed, guessed, or fallen back to —
inventory on a generic OCI adapter always answers
``inventory_capability_missing``.

Credential values arrive as an action-local scoped projection and stay in
locals; failures map to the frozen inventory codes with bounded counts only.
"""

from __future__ import annotations

import base64
import json
import re
import socket
import ssl
import time
import urllib.error
import urllib.request
from typing import Any, Callable

from ..adapters.capabilities import AdapterContractError
from ..adapters.repository_inventory import InventoryBudget
from ..config_v2 import AdapterV2
from ..config_v2_assembly import OperatorScopedAuth
from ..oci_manifest_resolution import (
    MEDIA_TYPE_DOCKER_LIST,
    MEDIA_TYPE_DOCKER_MANIFEST,
    MEDIA_TYPE_OCI_INDEX,
    MEDIA_TYPE_OCI_MANIFEST,
    resolve_manifest_response,
)
from ..oci_transport import OciTransportError

# Frozen codes (canonical strings live beside their primary use).
INVENTORY_PARTIAL = "inventory_partial"
INVENTORY_UNAUTHORIZED = "inventory_unauthorized"
INVENTORY_RATE_LIMITED = "inventory_rate_limited"
INVENTORY_TIMEOUT = "inventory_timeout"
INVENTORY_CAPABILITY_MISSING = "inventory_capability_missing"
OCI_REPOSITORY_NOT_FOUND = "oci_repository_not_found"
OCI_MANIFEST_OR_TAG_NOT_FOUND = "oci_manifest_or_tag_not_found"
OCI_TAGS_LIST_UNSUPPORTED = "oci_tags_list_unsupported"
OCI_MANIFEST_RESOLUTION_UNSUPPORTED = "oci_manifest_resolution_unsupported"

# Bounds for the named tag-list walk.
TAG_LIST_PAGE_SIZE = 100
TAG_LIST_PAGES_MAX = 10
TAGS_PER_REPOSITORY_MAX = 200

_MANIFEST_ACCEPT = ", ".join((
    MEDIA_TYPE_OCI_MANIFEST,
    MEDIA_TYPE_OCI_INDEX,
    MEDIA_TYPE_DOCKER_MANIFEST,
    MEDIA_TYPE_DOCKER_LIST,
))

_TRANSPORT_TO_INVENTORY = {
    "http_401": INVENTORY_UNAUTHORIZED,
    "http_403": INVENTORY_UNAUTHORIZED,
    "http_429": INVENTORY_RATE_LIMITED,
    "network_timeout": INVENTORY_PARTIAL,
}


def map_oci_error(code: str) -> str:
    """Map a transport/resolution code to a frozen inventory code."""
    return _TRANSPORT_TO_INVENTORY.get(code, INVENTORY_PARTIAL)


class OciBudgetExceeded(Exception):
    """Internal budget-exhaustion signal (mapped to partial, never raised)."""


class OciNamedResolver:
    """Explicit-name tag-list and digest resolution for one adapter."""

    def __init__(
        self,
        *,
        adapter: AdapterV2,
        auth: OperatorScopedAuth,
        timeout_seconds: int = 30,
        max_response_bytes: int = 1_048_576,
        max_attempts: int = 3,
        time_fn: Callable[[], float] | None = None,
    ) -> None:
        if adapter.kind not in ("oci", "harbor"):
            raise AdapterContractError(
                "named OCI resolution requires an oci/harbor adapter")
        if not adapter.registry_origin:
            raise AdapterContractError(
                "named OCI resolution requires a registry origin")
        self._adapter = adapter
        if auth.adapter_id != adapter.id:
            raise AdapterContractError("operator scoped auth adapter mismatch")
        self._auth = auth
        self._timeout = timeout_seconds
        self._max_bytes = max_response_bytes
        self._max_attempts = max_attempts
        self._clock = time_fn or time.monotonic

    # -- credentials (locals only) -------------------------------------------

    def _static_auth_header(self) -> str:
        cred = self._adapter.registry_credential
        if cred is None or cred.type == "none":
            return ""
        if cred.type == "basic_env":
            username = self._auth.username
            password = self._auth.password
            if not username or not password:
                raise AdapterContractError(
                    "operator registry basic credential is missing")
            raw = f"{username}:{password}".encode("utf-8")
            return "Basic " + base64.b64encode(raw).decode("ascii")
        if cred.type == "bearer_env":
            token = self._auth.bearer_token
            if not token:
                raise AdapterContractError(
                    "operator registry bearer credential is missing")
            return "Bearer " + token
        raise AdapterContractError(
            "operator registry credential type invalid")

    def _consume(self, budget: InventoryBudget | None) -> None:
        if budget is None:
            return
        try:
            budget.consume(self._clock())
        except AdapterContractError as exc:
            raise OciBudgetExceeded() from None

    # -- named tag list ---------------------------------------------------------

    def list_tags(
        self, repository: str, budget: InventoryBudget | None = None,
    ) -> tuple[tuple[str, ...], bool, str | None]:
        """List tags of one explicitly named repository (bounded).

        Returns ``(tags, complete, error)``.  Endpoint status and bounded
        OCI error bodies map to mutually exclusive stable outcomes.

        Pagination completeness is carried by the trusted protocol: a page is
        complete only when it declares NO ``Link`` ``rel="next"``.  A declared
        ``rel=next`` must yield exactly one well-formed target — a bare
        relation without a target, an unclosed/empty target, a
        repeated/conflicting next, an unbalanced-quote header, a cross-origin
        or cross-repository target, or exhausting :data:`TAG_LIST_PAGES_MAX`
        while a next is still pending all fail closed (``complete=false``,
        ``INVENTORY_PARTIAL``) and never import a partial tag set.
        """
        _require_repository(repository)
        origin = (self._adapter.registry_origin or "").rstrip("/")
        if not origin:
            return (), False, INVENTORY_PARTIAL
        tags: list[str] = []
        complete = True
        error: str | None = None
        url = _tag_list_url(origin, repository)
        seen_urls: set[str] = {url}
        for _page in range(TAG_LIST_PAGES_MAX):
            try:
                self._consume(budget)
                page, next_url = self._fetch_tag_page(url, repository)
            except OciBudgetExceeded:
                return tuple(sorted(set(tags))), False, INVENTORY_PARTIAL
            except OciTransportError as exc:
                code = exc.code
                if exc.status in (404, 405):
                    mapped = _map_oci_http_error(
                        exc, repository=repository, manifest=False)
                    return (), False, mapped
                return (
                    tuple(sorted(set(tags))), False, map_oci_error(code))
            for entry in page:
                if not isinstance(entry, str) or not entry:
                    complete = False
                    continue
                if len(entry) > 64 or any(
                        ord(ch) < 0x20 for ch in entry):
                    complete = False
                    continue
                tags.append(entry)
            if next_url is None:
                break
            if next_url in seen_urls:
                complete = False
                error = INVENTORY_PARTIAL
                break
            seen_urls.add(next_url)
            url = next_url
        else:
            # The page bound was exhausted while a next link was still
            # pending: the enumeration is incomplete, never a clean success.
            complete = False
        unique = sorted(set(tags))
        if len(unique) > TAGS_PER_REPOSITORY_MAX:
            return (
                tuple(unique[:TAGS_PER_REPOSITORY_MAX]), False,
                error or INVENTORY_PARTIAL)
        if not complete and error is None:
            error = INVENTORY_PARTIAL
        return tuple(unique), complete, error

    def _fetch_tag_page(
        self, url: str, repository: str,
    ) -> tuple[list[str], str | None]:
        """Fetch one tags/list page; raise OciTransportError on failure.

        Returns ``(names, next_url_or_None)`` where *next_url* is the
        validated same-origin ``Link`` ``rel="next"`` target, or ``None`` when
        the page is the last one.  The complete response read and JSON parse
        are inside the exception mapping, so a body-phase timeout / connection
        reset / invalid body is normalized to :class:`OciTransportError`
        instead of escaping the frozen transport error taxonomy.
        """
        request = urllib.request.Request(url, method="GET")
        request.add_header("Accept", "application/json")
        request.add_header("User-Agent", "CRL-ScopeConfig-Operator/1.0")
        auth = self._static_auth_header()
        if auth:
            request.add_header("Authorization", auth)
        opener = _no_redirect_opener()
        try:
            response = opener.open(request, timeout=self._timeout)
        except urllib.error.HTTPError as exc:
            body_code = _read_oci_error_code(exc, self._max_bytes)
            try:
                exc.close()
            except Exception:
                pass
            raise OciTransportError(
                body_code or _http_status_code(exc.code), f"HTTP {exc.code}",
                status=exc.code)
        except urllib.error.URLError as exc:
            reason = str(exc.reason) if exc.reason else "unknown"
            if "timed out" in reason.lower() \
                    or "timeout" in reason.lower():
                raise OciTransportError(
                    "network_timeout", "request timed out")
            if "redirect" in reason.lower():
                raise OciTransportError(
                    "redirect_rejected", "redirect was rejected")
            raise OciTransportError(
                "network_unreachable", f"network error: {reason[:64]}")
        except (OSError, socket.timeout) as exc:
            if isinstance(exc, socket.timeout):
                raise OciTransportError(
                    "network_timeout", "request timed out")
            raise OciTransportError(
                "network_unreachable", f"network error: {str(exc)[:64]}")
        with response:
            try:
                chunks: list[bytes] = []
                total = 0
                while True:
                    chunk = response.read(
                        min(65536, self._max_bytes - total + 1))
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > self._max_bytes:
                        raise OciTransportError(
                            "response_too_large",
                            "tags/list exceeded size bound")
                    chunks.append(chunk)
                try:
                    data = json.loads(b"".join(chunks).decode("utf-8"))
                except (ValueError, UnicodeDecodeError):
                    raise OciTransportError(
                        "invalid_json", "tags/list is not valid JSON")
            except OciTransportError:
                raise
            except socket.timeout:
                raise OciTransportError(
                    "network_timeout", "response read timed out")
            except urllib.error.URLError as exc:
                reason = str(exc.reason) if exc.reason else "unknown"
                if "timeout" in reason.lower():
                    raise OciTransportError(
                        "network_timeout", "response read timed out")
                raise OciTransportError(
                    "network_unreachable", f"network error: {reason[:64]}")
            except OSError as exc:
                raise OciTransportError(
                    "network_unreachable",
                    f"response read failed: {str(exc)[:64]}")
            except Exception:
                raise OciTransportError(
                    "network_unreachable", "response read failed")
            link_values = response.headers.get_all("Link") or []
        if not isinstance(data, dict) or not isinstance(
                data.get("tags"), list):
            raise OciTransportError(
                "unexpected_json_shape", "tags/list shape is unsupported")
        names = data["tags"]
        next_url = _next_page_url(
            link_values, url, self._adapter.registry_origin or "", repository)
        return names, next_url

    # -- digest resolution (P2-C cross-checks) -------------------------------------

    def resolve_tag(
        self, repository: str, tag: str,
        budget: InventoryBudget | None = None,
    ) -> tuple[str | None, str | None]:
        """Resolve one tag to its verified full digest (or a frozen code)."""
        _require_repository(repository)
        if not isinstance(tag, str) or not tag:
            return None, INVENTORY_PARTIAL
        try:
            self._consume(budget)
            raw, content_type, headers = self._get_manifest_named(
                repository, tag)
            resolved = resolve_manifest_response(
                raw,
                content_type=content_type,
                docker_content_digest=headers.get(
                    "Docker-Content-Digest"),
                requested_digest=None,
                max_bytes=self._max_bytes,
            )
            return resolved.digest, None
        except OciBudgetExceeded:
            return None, INVENTORY_PARTIAL
        except OciTransportError as exc:
            return None, _map_oci_http_error(
                exc, repository=repository, manifest=True)
        except AdapterContractError:
            return None, INVENTORY_PARTIAL
        except Exception:
            return None, INVENTORY_PARTIAL

    def resolve_digest(
        self, repository: str, digest: str,
        budget: InventoryBudget | None = None,
    ) -> tuple[str | None, str | None]:
        """Verify one explicit digest against the served manifest."""
        _require_repository(repository)
        if not isinstance(digest, str) or not digest.startswith("sha256:"):
            return None, INVENTORY_PARTIAL
        try:
            self._consume(budget)
            raw, content_type, headers = self._get_manifest_named(
                repository, digest)
            resolved = resolve_manifest_response(
                raw,
                content_type=content_type,
                docker_content_digest=headers.get(
                    "Docker-Content-Digest"),
                requested_digest=digest,
                max_bytes=self._max_bytes,
            )
            return resolved.digest, None
        except OciBudgetExceeded:
            return None, INVENTORY_PARTIAL
        except OciTransportError as exc:
            return None, _map_oci_http_error(
                exc, repository=repository, manifest=True)
        except AdapterContractError:
            return None, INVENTORY_PARTIAL
        except Exception:
            return None, INVENTORY_PARTIAL

    def _get_manifest_named(
        self, repository: str, reference: str,
    ) -> tuple[bytes, str, dict[str, str]]:
        """Fetch a named manifest while retaining its bounded OCI error body."""
        origin = (self._adapter.registry_origin or "").rstrip("/")
        url = f"{origin}/v2/{repository}/manifests/{reference}"
        request = urllib.request.Request(url, method="GET")
        request.add_header("Accept", _MANIFEST_ACCEPT)
        request.add_header("User-Agent", "CRL-ScopeConfig-Operator/1.0")
        auth = self._static_auth_header()
        if auth:
            request.add_header("Authorization", auth)
        try:
            response = _no_redirect_opener().open(
                request, timeout=self._timeout)
        except urllib.error.HTTPError as exc:
            code = _read_oci_error_code(exc, self._max_bytes)
            status = exc.code
            try:
                exc.close()
            except Exception:
                pass
            raise OciTransportError(
                code or _http_status_code(status), f"HTTP {status}",
                status=status)
        except urllib.error.URLError as exc:
            reason = str(exc.reason) if exc.reason else "unknown"
            if "timeout" in reason.lower():
                raise OciTransportError("network_timeout", "request timed out")
            raise OciTransportError("network_unreachable", "network request failed")
        with response:
            raw = response.read(self._max_bytes + 1)
            if len(raw) > self._max_bytes:
                raise OciTransportError(
                    "response_too_large", "manifest exceeded size bound")
            content_type = response.headers.get("Content-Type", "")
            headers = {
                "Docker-Content-Digest": response.headers.get(
                    "Docker-Content-Digest", "")
            }
        return raw, content_type, headers


def _require_repository(repository: str) -> None:
    if not isinstance(repository, str) or not repository \
            or len(repository) > 512:
        raise AdapterContractError("repository must be a bounded string")


def _tag_list_url(origin: str, repository: str) -> str:
    """Build the first ``tags/list`` page URL for one repository."""
    return f"{origin}/v2/{repository}/tags/list?n={TAG_LIST_PAGE_SIZE}"


_REL_NEXT_RE = re.compile(r'rel\s*=\s*"?\s*next\s*"?', re.IGNORECASE)


def _iter_link_parts(raw: str) -> list[str]:
    """Split one ``Link`` header value on commas outside ``<...>``."""
    parts: list[str] = []
    depth = 0
    current: list[str] = []
    for ch in raw:
        if ch == "<":
            depth += 1
        elif ch == ">" and depth > 0:
            depth -= 1
        if ch == "," and depth == 0:
            parts.append("".join(current))
            current = []
        else:
            current.append(ch)
    parts.append("".join(current))
    return parts


def _iter_param_segments(text: str) -> list[str]:
    """Split link-params on semicolons outside quoted strings."""
    segments: list[str] = []
    quoted = False
    current: list[str] = []
    for ch in text:
        if ch == '"':
            quoted = not quoted
        elif ch == ";" and not quoted:
            segments.append("".join(current))
            current = []
            continue
        current.append(ch)
    segments.append("".join(current))
    return segments


def _link_relation_tokens(part: str) -> tuple[bool, set[str]]:
    """Return ``(is_declaration, relation tokens)`` for one ``Link`` part.

    A *declaration* is a part that names a ``rel`` parameter, whether it is a
    well-formed link-value (``<`` URI-Reference ``>`` followed by ``;``
    parameters) or a bare relation without an angle-bracket target.  Relation
    tokens come from the ``rel`` parameter VALUE only (the value of ``title``
    or any other parameter is never a relation).  The ``rel`` separator accepts
    ``=`` and the common provider ``:`` form.
    """
    stripped = part.strip()
    if not stripped:
        return False, set()
    end = stripped.find(">")
    if stripped.startswith("<") and end >= 0:
        params = stripped[end + 1:]
    elif stripped.startswith("<"):
        params = stripped[1:]
    else:
        params = stripped
    tokens: set[str] = set()
    for segment in _iter_param_segments(params):
        segment = segment.strip()
        if not segment:
            continue
        colon = segment.find(":")
        equals = segment.find("=")
        if equals >= 0 and (colon < 0 or equals < colon):
            separator = equals
        elif colon >= 0:
            separator = colon
        else:
            continue
        name = segment[:separator].strip().lower()
        if name != "rel":
            continue
        value = segment[separator + 1:].strip()
        if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
            value = value[1:-1].strip()
        tokens.update(value.lower().split())
    return True, tokens


def _declared_next_target(part: str) -> tuple[bool, str | None]:
    """Return ``(declares_next, target)`` for one ``Link`` part.

    *declares_next* is true when the part names a ``rel`` parameter whose
    VALUE contains the ``next`` relation token; *target* is the angle-bracket
    target when one can be extracted, else ``None``.  A declaring part with
    ``None`` is a malformed declaration the caller must fail closed on —
    never a silent "no next".
    """
    is_declaration, tokens = _link_relation_tokens(part)
    if not is_declaration or "next" not in tokens:
        return False, None
    start = part.find("<")
    if start < 0:
        return True, None
    end = part.find(">", start + 1)
    if end < 0:
        return True, None
    target = part[start + 1:end].strip()
    return True, (target or None)


def _unique_next_target(link_values: list[str]) -> str | None:
    """Return the single declared ``rel=next`` target, or ``None``.

    A ``Link`` header that declares ``rel=next`` — via the ``rel`` parameter
    value, whether spelled ``rel=next`` or ``rel:next`` — must yield EXACTLY
    ONE well-formed target.  A bare relation without a target, an unclosed or
    empty target, a repeated/conflicting next relation, or an unbalanced-quote
    header fails closed (:class:`OciTransportError` ``malformed_link``).
    Only the complete absence of a ``rel=next`` declaration means "last page".
    """
    declared = False
    targets: list[str] = []
    for raw in link_values:
        if not isinstance(raw, str):
            continue
        if raw.count('"') % 2 != 0:
            raise OciTransportError(
                "malformed_link", "Link header has unbalanced quotes")
        for part in _iter_link_parts(raw):
            declares, target = _declared_next_target(part)
            if not declares:
                continue
            declared = True
            if target is None:
                raise OciTransportError(
                    "malformed_link", "rel=next has no valid target")
            targets.append(target)
    if not declared:
        return None
    if len(targets) != 1:
        raise OciTransportError(
            "malformed_link", "multiple rel=next targets")
    return targets[0]


def _effective_port(parsed: Any) -> int | None:
    """Return the explicit port or the scheme default (80/443)."""
    if parsed.port is not None:
        return parsed.port
    if parsed.scheme == "http":
        return 80
    if parsed.scheme == "https":
        return 443
    return None


def _next_page_url(
    link_values: list[str], request_url: str, origin: str, repository: str,
) -> str | None:
    """Validate a page's ``Link`` ``rel="next"`` target, or ``None``.

    A valid target must resolve to the SAME origin as the adapter and to the
    EXACT ``/v2/<repository>/tags/list`` endpoint of the initially requested
    repository.  A malformed, cross-origin or cross-repository target fails
    closed (:class:`OciTransportError`) instead of being followed.
    """
    target = _unique_next_target(link_values)
    if target is None:
        return None
    return _resolve_same_origin(target, request_url, origin, repository)


def _resolve_same_origin(
    target: str, request_url: str, origin: str, repository: str,
) -> str:
    from urllib.parse import urljoin, urlsplit

    try:
        resolved = urljoin(request_url, target)
        parsed = urlsplit(resolved)
        base = urlsplit(origin)
        parsed_host = parsed.hostname
        base_host = base.hostname
        parsed_port = _effective_port(parsed)
        base_port = _effective_port(base)
    except (ValueError, TypeError):
        raise OciTransportError(
            "malformed_link", "pagination Link is malformed") from None
    if parsed.scheme not in ("http", "https") or not parsed_host:
        raise OciTransportError(
            "malformed_link", "pagination Link is malformed")
    if parsed.fragment:
        raise OciTransportError(
            "malformed_link", "pagination Link has a fragment")
    if (parsed.scheme, parsed_host, parsed_port) != (
            base.scheme, base_host, base_port):
        raise OciTransportError(
            "malformed_link", "pagination Link is cross-origin")
    if parsed.path != f"/v2/{repository}/tags/list":
        raise OciTransportError(
            "malformed_link",
            "pagination Link is not the requested repository tags/list "
            "endpoint")
    return resolved


def _http_status_code(status: int) -> str:
    if status == 401:
        return "http_401"
    if status == 403:
        return "http_403"
    if status == 404:
        return "http_404"
    if status == 405:
        return "http_405"
    if status == 429:
        return "http_429"
    if 500 <= status < 600:
        return "http_5xx"
    return f"http_{status}"


def _read_oci_error_code(exc: urllib.error.HTTPError, max_bytes: int) -> str | None:
    """Read only the bounded standard OCI error envelope from an HTTP error."""
    try:
        raw = exc.read(min(max_bytes, 65536) + 1)
        if len(raw) > min(max_bytes, 65536):
            return None
        data = json.loads(raw.decode("utf-8"))
    except (OSError, ValueError, UnicodeDecodeError):
        return None
    if not isinstance(data, dict) or not isinstance(data.get("errors"), list) \
            or len(data["errors"]) != 1:
        return None
    row = data["errors"][0]
    code = row.get("code") if isinstance(row, dict) else None
    return code if isinstance(code, str) else None


def _map_oci_http_error(
    exc: OciTransportError, *, repository: str, manifest: bool,
) -> str:
    """Apply status-first, endpoint-aware OCI error precedence."""
    del repository
    if exc.status == 405:
        return (OCI_MANIFEST_RESOLUTION_UNSUPPORTED if manifest
                else OCI_TAGS_LIST_UNSUPPORTED)
    if exc.status == 404:
        if exc.code == "NAME_UNKNOWN" and not manifest:
            return OCI_REPOSITORY_NOT_FOUND
        if exc.code == "NAME_UNKNOWN" and manifest:
            return OCI_REPOSITORY_NOT_FOUND
        if exc.code == "MANIFEST_UNKNOWN" and manifest:
            return OCI_MANIFEST_OR_TAG_NOT_FOUND
        return INVENTORY_PARTIAL
    return map_oci_error(exc.code)


def _no_redirect_opener() -> urllib.request.OpenerDirector:
    """GET-only opener refusing redirects (mirrors transport posture)."""

    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(
            self, req, fp, code, msg, headers, newurl,
        ):
            try:
                fp.close()
            except Exception:
                pass
            raise urllib.error.URLError("redirect was rejected")

    return urllib.request.build_opener(
        _NoRedirect(),
        urllib.request.HTTPHandler(),
        urllib.request.HTTPSHandler(
            context=ssl.create_default_context()),
    )
