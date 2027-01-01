"""
Bounded HTTP transport — safe, read-only JSON GET only.

- No redirect following (rejects all 3xx).
- Timeout on every blocking I/O operation.
- Response size cap per response.
- Content-Length sanity checking.
- Stable error codes — no raw response bodies in errors.
- Retry with exponential backoff, Retry-After support.

This module uses Python stdlib only (urllib.request).
"""

from __future__ import annotations

import http.client
import json
import re
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable

# ---------------------------------------------------------------------------
# Error codes
# ---------------------------------------------------------------------------

# Network-level errors.
NETWORK_TIMEOUT = "network_timeout"
NETWORK_UNREACHABLE = "network_unreachable"
REDIRECT_REJECTED = "redirect_rejected"

# HTTP status errors.
HTTP_401 = "http_401"
HTTP_403 = "http_403"
HTTP_404 = "http_404"
HTTP_429 = "http_429"
HTTP_5XX = "http_5xx"

# Response validation errors.
RESPONSE_TOO_LARGE = "response_too_large"
INVALID_JSON = "invalid_json"
UNEXPECTED_JSON_SHAPE = "unexpected_json_shape"
PAGINATION_LIMIT_EXCEEDED = "pagination_limit_exceeded"

# Retryable status codes.
_RETRYABLE_STATUSES = frozenset({408, 425, 429, 500, 502, 503, 504})

# Retry-After header pattern (seconds or HTTP-date).
_RETRY_AFTER_DIGITS = re.compile(r"^\s*(\d+)\s*$")

# Response headers that may be surfaced to callers.  Everything else
# (cookies, Authorization, Set-Cookie, ...) is never propagated.
_WHITELISTED_RESPONSE_HEADERS = ("X-Total-Count", "Link")


# ---------------------------------------------------------------------------
# Transport error
# ---------------------------------------------------------------------------

class TransportError(Exception):
    """A transport-level error with a stable error code.

    The message is safe for logging and API responses — it does not
    contain response bodies, headers, or credentials.
    """

    def __init__(self, code: str, message: str, status: int | None = None):
        self.code = code
        self.message = message
        self.status = status
        # Number of HTTP attempts consumed before this error was surfaced.
        # ``None`` for errors raised outside a retry loop.
        self.attempts: int | None = None
        super().__init__(message)


# ---------------------------------------------------------------------------
# HTTP transport
# ---------------------------------------------------------------------------

class BoundedHTTPTransport:
    """Read-only JSON GET transport with size/timeout/redirect guards."""

    def __init__(
        self,
        timeout_seconds: int = 30,
        max_response_bytes: int = 4_194_304,
        user_agent: str = "CRL-ControlPlane-Slice3/0.1",
        sleep_fn: Callable[[float], None] | None = None,
    ):
        self.timeout_seconds = timeout_seconds
        self.max_response_bytes = max_response_bytes
        self.user_agent = user_agent
        self._sleep = sleep_fn or time.sleep
        self._auth_header = ""

    def authorize_gitea(self, token: str) -> None:
        """Set Gitea Authorization header."""
        if not token:
            raise TransportError("bad_config", "GITEA_READ_TOKEN is empty")
        self._auth_header = f"token {token}"

    def authorize_harbor(self, username: str, password: str) -> None:
        """Set Harbor Basic Authorization header."""
        import base64
        if not username or not password:
            raise TransportError("bad_config",
                                 "HARBOR_USERNAME and HARBOR_PASSWORD must both be set")
        raw = f"{username}:{password}"
        encoded = base64.b64encode(raw.encode("utf-8")).decode("ascii")
        self._auth_header = f"Basic {encoded}"

    def get_json(
        self,
        url: str,
        max_attempts: int = 3,
        retry_base_seconds: int = 1,
        retry_max_seconds: int = 30,
    ) -> Any:
        """Perform a bounded GET request, return parsed JSON.

        Args:
            url: The full URL to fetch.
            max_attempts: Maximum attempts (1-5), including the first.
            retry_base_seconds: Base for exponential backoff.
            retry_max_seconds: Maximum backoff interval.

        Returns:
            Parsed JSON (dict, list, etc.)

        Raises:
            TransportError: On any transport, HTTP, or JSON failure.
        """
        data, _headers = self.get_json_and_whitelisted_headers(
            url,
            max_attempts=max_attempts,
            retry_base_seconds=retry_base_seconds,
            retry_max_seconds=retry_max_seconds,
        )
        return data

    def get_json_and_whitelisted_headers(
        self,
        url: str,
        max_attempts: int = 3,
        retry_base_seconds: int = 1,
        retry_max_seconds: int = 30,
    ) -> tuple[Any, dict[str, str]]:
        """Perform a bounded GET request, return ``(json, headers)``.

Like ``get_json`` but also returns metadata from the final response.
        Only a fixed whitelist of response headers is surfaced — currently
        ``X-Total-Count`` and ``Link`` for authoritative pagination
        completeness checks; header names are matched case-insensitively.
        Cookies, Authorization, Set-Cookie and other headers are never
        propagated.  ``get_json`` remains fully compatible (it delegates
        here and discards the metadata).
        """
        last_error: TransportError | None = None

        for attempt in range(1, max_attempts + 1):
            try:
                return self._single_get_with_headers(url)
            except TransportError as exc:
                last_error = exc
                if not self._should_retry(exc.code, exc.status):
                    exc.attempts = attempt
                    raise
                if attempt >= max_attempts:
                    exc.attempts = attempt
                    raise

                # Calculate backoff.
                delay = min(
                    retry_base_seconds * (2 ** (attempt - 1)),
                    retry_max_seconds,
                )
                # Use Retry-After if present and within limits.
                retry_after = getattr(exc, "retry_after_seconds", None)
                if retry_after is not None and 0 < retry_after <= retry_max_seconds:
                    delay = max(delay, retry_after)
                if delay > 0:
                    self._sleep(delay)

        assert last_error is not None
        last_error.attempts = max_attempts
        raise last_error

    def _single_get(self, url: str) -> Any:
        """Perform a single GET, returning ``(data, whitelisted_headers)``.

        This is the primitive read path — subclasses override this method to
        inject transport behaviour in tests.  The retry loops in
        ``get_json``/``get_json_and_whitelisted_headers`` both route here.
        """
        return self._perform_single_get(url)

    def _single_get_with_headers(
        self, url: str,
    ) -> tuple[Any, dict[str, str]]:
        """Return ``(data, whitelisted_headers)`` for one GET request.

        Backward-compatible alias kept for callers that exclusively need the
        whitelisted-header variant.
        """
        return self._single_get(url)

    def get_bytes(self, url: str) -> bytes:
        return self._perform_single_get(url, binary=True)[0]

    def _perform_single_get(self, url: str, *, binary: bool = False) -> tuple[Any, dict[str, str]]:
        """Perform a single GET request with all safety guards."""
        req = urllib.request.Request(url, method="GET")
        req.add_header("Accept", "application/octet-stream" if binary else "application/json")
        req.add_header("User-Agent", self.user_agent)
        if self._auth_header:
            req.add_header("Authorization", self._auth_header)

        opener = _build_no_redirect_opener()

        try:
            resp = opener.open(req, timeout=self.timeout_seconds)
        except urllib.error.HTTPError as exc:
            retry_after = _parse_retry_after(exc.headers)
            code = _http_error_code(exc.code)
            err = TransportError(code, f"HTTP {exc.code}", status=exc.code)
            if retry_after is not None:
                err.retry_after_seconds = retry_after
            # Always close the error response.
            try:
                exc.close()
            except Exception:
                pass
            raise err
        except urllib.error.URLError as exc:
            reason = str(exc.reason) if exc.reason else "unknown"
            if "timed out" in reason.lower() or "timeout" in reason.lower():
                raise TransportError(NETWORK_TIMEOUT, "request timed out")
            if "redirect" in reason.lower():
                raise TransportError(REDIRECT_REJECTED, "redirect was rejected")
            raise TransportError(NETWORK_UNREACHABLE, f"network error: {reason[:200]}")
        except (OSError, socket.timeout) as exc:
            if isinstance(exc, socket.timeout):
                raise TransportError(NETWORK_TIMEOUT, "request timed out via socket.timeout")
            raise TransportError(NETWORK_UNREACHABLE, f"network error: {str(exc)[:200]}")
        except http.client.HTTPException as exc:
            raise TransportError(NETWORK_UNREACHABLE, f"HTTP protocol error: {str(exc)[:200]}")

        try:
            with resp:
                # Check Content-Length before reading.
                cl_raw = resp.headers.get("Content-Length")
                if cl_raw is not None:
                    try:
                        cl = int(cl_raw)
                    except (ValueError, TypeError):
                        resp.close()
                        raise TransportError(
                            RESPONSE_TOO_LARGE,
                            f"non-integer Content-Length: {cl_raw[:32]}...",
                        )
                    if cl < 0:
                        resp.close()
                        raise TransportError(
                            RESPONSE_TOO_LARGE,
                            f"negative Content-Length: {cl}",
                        )
                    if cl > self.max_response_bytes:
                        resp.close()
                        raise TransportError(
                            RESPONSE_TOO_LARGE,
                            f"Content-Length {cl} exceeds limit "
                            f"{self.max_response_bytes}",
                        )

                # Read in chunks, enforce size limit.
                chunks: list[bytes] = []
                total = 0
                while True:
                    chunk = resp.read(min(65536, self.max_response_bytes - total + 1))
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > self.max_response_bytes:
                        resp.close()
                        raise TransportError(
                            RESPONSE_TOO_LARGE,
                            f"response body exceeded limit of "
                            f"{self.max_response_bytes} bytes",
                        )
                    chunks.append(chunk)

                body = b"".join(chunks)
                if binary:
                    return body, {}

                try:
                    data = json.loads(body.decode("utf-8"))
                except (json.JSONDecodeError, UnicodeDecodeError):
                    raise TransportError(
                        INVALID_JSON,
                        f"response is not valid UTF-8 JSON",
                    )

                whitelisted: dict[str, str] = {}
                for header_name in _WHITELISTED_RESPONSE_HEADERS:
                    raw_value = resp.headers.get(header_name)
                    if raw_value is not None:
                        whitelisted[header_name] = str(raw_value)

                return data, whitelisted
        except TransportError:
            raise
        except Exception as exc:
            raise TransportError(NETWORK_UNREACHABLE, f"response read error: {str(exc)[:200]}")

    def _should_retry(self, code: str, status: int | None) -> bool:
        """Determine if a transport error code is retryable."""
        if code in (NETWORK_TIMEOUT, NETWORK_UNREACHABLE):
            return True
        if status is not None and status in _RETRYABLE_STATUSES:
            return True
        return False


def _parse_retry_after(headers) -> int | None:
    """Parse Retry-After header, returning seconds or None."""
    raw = headers.get("Retry-After", "")
    if not raw:
        return None
    m = _RETRY_AFTER_DIGITS.match(str(raw))
    if m:
        try:
            return int(m.group(1))
        except ValueError:
            return None
    # Try HTTP-date parsing (RFC 7231 IMF-fixdate).
    try:
        from email.utils import parsedate_to_datetime
        import datetime as _dt
        dt = parsedate_to_datetime(str(raw).strip())
        delta = (dt - _dt.datetime.now(_dt.timezone.utc)).total_seconds()
        if delta > 0:
            return int(delta)
    except Exception:
        pass
    return None


def _http_error_code(status: int) -> str:
    """Map HTTP status to a stable error code."""
    if status == 401:
        return HTTP_401
    if status == 403:
        return HTTP_403
    if status == 404:
        return HTTP_404
    if status == 429:
        return HTTP_429
    if 500 <= status < 600:
        return HTTP_5XX
    return f"http_{status}"


def _build_no_redirect_opener() -> urllib.request.OpenerDirector:
    """Build an opener that refuses HTTP redirects."""

    class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            # Close the response object before raising so the underlying
            # socket is not leaked.
            try:
                fp.close()
            except Exception:
                pass
            raise urllib.error.URLError("redirect was rejected")

    return urllib.request.build_opener(
        NoRedirectHandler(),
        urllib.request.HTTPHandler(),
        urllib.request.HTTPSHandler(context=ssl.create_default_context()),
    )
