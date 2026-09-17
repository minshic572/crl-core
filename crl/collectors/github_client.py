"""Fixed GitHub REST client with a bounded transport — P2-D (P2 design §7.2).

Read-only client for exactly these official endpoints on
``https://api.github.com``:

- ``GET /repos/{owner}/{repo}``
- ``GET /repos/{owner}/{repo}/commits``
- ``GET /repos/{owner}/{repo}/actions/runs``

Every production request carries the frozen
``Accept: application/vnd.github+json``, ``X-GitHub-Api-Version:
2026-03-10`` and a bounded CRL ``User-Agent``; configuration, targets, CLI,
tests and callers can never add or override request headers.  A bearer
credential is sent only to the exact API Origin, stays memory-only and never
appears in ``repr``, exceptions, logs, SQLite, DQ, fixtures or handoff
evidence.

Security boundaries (task P2-D contract):

- no redirect following, no Cookie state, no environment-proxy inheritance;
- bounded timeouts, response size, page count, page size and attempts;
- 401/ordinary 403 are non-retryable credential/permission failures; a
  reviewed rate-limit 403 (``X-RateLimit-Remaining: 0`` or ``Retry-After``),
  429 and retryable 5xx use bounded retry/degraded semantics;
- ``GET .../commits`` HTTP 409 is **never** retried (even when
  ``max_attempts > 1``); the error response is still closed and exactly one
  request is issued for that attempt;
- Link pagination follows only the exact API Origin, the same endpoint path
  and the exact ``page``/``per_page`` query keys with canonical bounded
  integer values; arbitrary, cross-Origin, repeated-key or drifted links fail
  closed;
- every response and error response is closed (ResourceWarning clean).

The client never interprets Evidence, trust or authority — it returns raw
validated JSON plus a bounded pagination accounting; authority judgements
stay in the Adapter.
"""

from __future__ import annotations

import http.client
import json
import re
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable
from urllib.parse import quote, urlsplit

# Official GitHub REST API contract (P2 §5.3/§7.2 — frozen, not configurable).
GITHUB_API_ORIGIN = "https://api.github.com"
GITHUB_API_VERSION = "2026-03-10"
_ACCEPT_HEADER = "application/vnd.github+json"
# The single frozen CRL User-Agent.  It is NOT caller-configurable: callers
# cannot add or override the required request headers (task P2-D contract).
GITHUB_USER_AGENT = "CRL-GitHubSourceCI/1.0"

# Hard per-page cap (GitHub maximum); server limits may be lower.
_GITHUB_MAX_PER_PAGE = 100
# Hard attempt cap for the GitHub Source/CI path.  The v2 config validator
# allows max_attempts up to 10 for the generic document; the GitHub binding
# applies THIS reviewed hard cap at assembly, so a validated value above it
# fails before begin_sync_run (never after a SQLite side effect).
GITHUB_MAX_ATTEMPTS_HARD = 5

# Stable transport error codes (kept aligned with crl.http_transport).
NETWORK_TIMEOUT = "network_timeout"
NETWORK_UNREACHABLE = "network_unreachable"
REDIRECT_REJECTED = "redirect_rejected"
RESPONSE_TOO_LARGE = "response_too_large"
INVALID_JSON = "invalid_json"
UNEXPECTED_JSON_SHAPE = "unexpected_json_shape"
PAGINATION_LIMIT_EXCEEDED = "pagination_limit_exceeded"
TOTAL_COUNT_MISMATCH = "total_count_mismatch"
INVALID_PAGINATION_LINK = "invalid_pagination_link"
OVERFULL_PAGE = "overfull_page"
OBJECT_LIMIT_EXCEEDED = "object_limit_exceeded"

# Response headers that may be surfaced internally to drive pagination and
# retry scheduling.  Cookies, Authorization, Set-Cookie and every other header
# are never propagated, logged or persisted.
_WHITELISTED_RESPONSE_HEADERS = ("Link", "Retry-After",
                                 "X-RateLimit-Remaining", "X-RateLimit-Reset")

# Retryable HTTP statuses (mirrors crl.http_transport).
_RETRYABLE_STATUSES = frozenset({408, 425, 429, 500, 502, 503, 504})

_RETRY_AFTER_DIGITS = re.compile(r"^\s*(\d+)\s*$")
_LINK_RE = re.compile(r"<([^>]*)>\s*;\s*rel=\"([^\"]+)\"")


class GitHubTransportError(Exception):
    """A GitHub transport failure with a stable code and no raw values.

    The message is safe for logging and never contains response bodies,
    headers, URLs or credentials.
    """

    def __init__(
        self,
        code: str,
        message: str,
        *,
        status: int | None = None,
        retry_after_seconds: int | None = None,
    ):
        self.code = code
        self.message = message
        self.status = status
        self.retry_after_seconds = retry_after_seconds
        super().__init__(message)


@dataclass(frozen=True, slots=True)
class GitHubPagedResult:
    """Bounded pagination accounting for one list endpoint.

    ``authoritative_empty`` is ``True`` only for the Actions Runs HTTP 200
    envelope with integer ``total_count=0``, an empty ``workflow_runs`` list,
    no validated ``rel=next`` Link and no page/count contradiction.  Commit
    lists never set it — the Adapter applies the P2-D unproven-empty rule.
    """

    items: tuple[Any, ...]
    pages_fetched: int
    records_seen: int
    total_count: int | None = None
    authoritative_empty: bool = False


def _parse_retry_after(headers) -> int | None:
    """Parse Retry-After (seconds or IMF-fixdate) into bounded seconds."""
    raw = headers.get("Retry-After", "")
    if not raw:
        return None
    match = _RETRY_AFTER_DIGITS.match(str(raw))
    if match:
        try:
            return int(match.group(1))
        except ValueError:
            return None
    try:
        from datetime import datetime, timezone
        from email.utils import parsedate_to_datetime
        delta = (parsedate_to_datetime(str(raw).strip())
                 - datetime.now(timezone.utc)).total_seconds()
        if delta > 0:
            return int(delta)
    except Exception:
        pass
    return None


def _classify_http_error(
    status: int,
    headers,
    retry_after: int | None,
) -> str:
    """Map an HTTP status to a stable, non-retryable/retryable transport code.

    A 403 is a rate-limit 403 (retryable) only when the response carries the
    reviewed ``X-RateLimit-Remaining: 0`` signal or a ``Retry-After``;
    otherwise it is an ordinary permission 403 (non-retryable).
    """
    if status == 401:
        return "http_401"
    if status == 403:
        rate_remaining = headers.get("X-RateLimit-Remaining")
        if retry_after is not None or rate_remaining == "0":
            return "rate_limit_403"
        return "http_403"
    if status == 404:
        return "http_404"
    if status == 409:
        return "http_409"
    if status == 429:
        return "http_429"
    if 500 <= status < 600:
        return "http_5xx"
    if 300 <= status < 400:
        return "redirect_rejected"
    return f"http_{status}"


class GitHubHTTPTransport:
    """Production single-request bounded transport for the GitHub API.

    Performs exactly one request (no retries — those live in the client),
    never follows redirects, disables environment proxies and cookies, bounds
    the response body, closes every response/error response and returns only
    whitelisted headers plus the raw body bytes.
    """

    def __init__(
        self,
        *,
        api_origin: str,
        timeout_seconds: int,
        max_response_bytes: int,
        opener: Any = None,
    ):
        self._api_origin = api_origin
        self._timeout_seconds = timeout_seconds
        self._max_response_bytes = max_response_bytes
        self._opener = opener or _build_github_opener()

    def request(
        self, url: str, headers: dict[str, str],
    ) -> tuple[int, dict[str, str], bytes]:
        """Issue one bounded GET; returns ``(status, whitelisted, body)``.

        Raises :class:`GitHubTransportError` for HTTP errors (after closing
        the error response) and network/redirect failures.
        """
        req = urllib.request.Request(url, method="GET", headers=headers)
        try:
            resp = self._opener.open(req, timeout=self._timeout_seconds)
        except urllib.error.HTTPError as exc:
            retry_after = _parse_retry_after(exc.headers)
            code = _classify_http_error(exc.code, exc.headers, retry_after)
            try:
                exc.close()
            except Exception:
                pass
            raise GitHubTransportError(
                code, f"HTTP {exc.code}", status=exc.code,
                retry_after_seconds=retry_after,
            ) from None
        except urllib.error.URLError as exc:
            reason = str(exc.reason) if exc.reason else "unknown"
            if "timed out" in reason.lower() or "timeout" in reason.lower():
                raise GitHubTransportError(
                    NETWORK_TIMEOUT, "request timed out") from None
            if "redirect" in reason.lower():
                raise GitHubTransportError(
                    REDIRECT_REJECTED, "redirect was rejected") from None
            raise GitHubTransportError(
                NETWORK_UNREACHABLE,
                f"network error: {reason[:200]}") from None
        except (OSError, socket.timeout) as exc:
            if isinstance(exc, socket.timeout):
                raise GitHubTransportError(
                    NETWORK_TIMEOUT, "request timed out via socket.timeout"
                ) from None
            raise GitHubTransportError(
                NETWORK_UNREACHABLE,
                f"network error: {str(exc)[:200]}") from None
        except http.client.HTTPException as exc:
            raise GitHubTransportError(
                NETWORK_UNREACHABLE,
                f"HTTP protocol error: {str(exc)[:200]}") from None

        try:
            with resp:
                cl_raw = resp.headers.get("Content-Length")
                if cl_raw is not None:
                    try:
                        content_length = int(cl_raw)
                    except (ValueError, TypeError):
                        raise GitHubTransportError(
                            RESPONSE_TOO_LARGE,
                            "non-integer Content-Length") from None
                    if content_length < 0:
                        raise GitHubTransportError(
                            RESPONSE_TOO_LARGE,
                            "negative Content-Length") from None
                    if content_length > self._max_response_bytes:
                        raise GitHubTransportError(
                            RESPONSE_TOO_LARGE,
                            "Content-Length exceeds the configured size bound",
                        ) from None

                chunks: list[bytes] = []
                total = 0
                while True:
                    remaining = self._max_response_bytes - total
                    if remaining <= 0:
                        break
                    chunk = resp.read(min(65536, remaining))
                    if not chunk:
                        break
                    total += len(chunk)
                    chunks.append(chunk)
                if total >= self._max_response_bytes:
                    probe = resp.read(1)
                    if probe:
                        raise GitHubTransportError(
                            RESPONSE_TOO_LARGE,
                            "response body exceeded the configured size bound",
                        )
                body = b"".join(chunks)

                whitelisted: dict[str, str] = {}
                for header_name in _WHITELISTED_RESPONSE_HEADERS:
                    raw_value = resp.headers.get(header_name)
                    if raw_value is not None:
                        whitelisted[header_name] = str(raw_value)
                return 200, whitelisted, body
        except GitHubTransportError:
            raise
        except Exception as exc:
            raise GitHubTransportError(
                NETWORK_UNREACHABLE,
                f"response read error: {str(exc)[:200]}") from None


def time_sleep(seconds: float) -> None:
    """Module-level sleep hook (injectable for tests)."""
    import time
    time.sleep(seconds)


def _build_github_opener() -> urllib.request.OpenerDirector:
    """Build the no-redirect, no-proxy, no-cookie opener for the API origin."""

    class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            try:
                fp.close()
            except Exception:
                pass
            raise urllib.error.URLError("redirect was rejected")

    return urllib.request.build_opener(
        _NoRedirectHandler(),
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPHandler(),
        urllib.request.HTTPSHandler(context=ssl.create_default_context()),
    )


class GitHubClient:
    """Read-only GitHub API client for a single repository target.

    ``api_origin`` must be exactly ``https://api.github.com`` (validated
    by the v2 factory/configuration); it is immutable here.  ``transport``
    may be injected for tests — it must expose ``request(url, headers) ->
    (status, whitelisted_headers, body)`` and raise
    :class:`GitHubTransportError` on failures.
    """

    def __init__(
        self,
        *,
        owner: str,
        repository: str,
        api_origin: str = GITHUB_API_ORIGIN,
        bearer_token: str | None = None,
        timeout_seconds: int = 30,
        max_response_bytes: int = 4 * 1024 * 1024,
        page_size: int = 100,
        max_pages: int = 20,
        max_attempts: int = 3,
        retry_base_seconds: int = 1,
        retry_max_seconds: int = 30,
        sleep_fn: Callable[[float], None] | None = None,
        transport: Any = None,
    ):
        if not isinstance(owner, str) or not owner:
            raise ValueError("owner must be a non-empty string")
        if not isinstance(repository, str) or not repository:
            raise ValueError("repository must be a non-empty string")
        if api_origin != GITHUB_API_ORIGIN:
            raise ValueError(
                "GitHub client requires the official https://api.github.com "
                "origin"
            )
        if isinstance(bearer_token, str) and not bearer_token:
            raise ValueError("bearer token must not be empty")
        if not isinstance(timeout_seconds, int) or timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be a positive int")
        if not isinstance(max_response_bytes, int) or max_response_bytes <= 0:
            raise ValueError("max_response_bytes must be a positive int")
        if not isinstance(max_attempts, int) or not (
            1 <= max_attempts <= GITHUB_MAX_ATTEMPTS_HARD
        ):
            raise ValueError(
                f"max_attempts must be between 1 and "
                f"{GITHUB_MAX_ATTEMPTS_HARD}"
            )

        self._owner = owner
        self._repository = repository
        self._api_origin = api_origin
        self._bearer_token = bearer_token
        self._timeout_seconds = timeout_seconds
        self._max_response_bytes = max_response_bytes
        self._per_page = min(int(page_size), _GITHUB_MAX_PER_PAGE)
        if self._per_page <= 0:
            raise ValueError("page_size must be positive")
        self._max_pages = int(max_pages)
        if self._max_pages <= 0:
            raise ValueError("max_pages must be positive")
        # Deterministic aggregate object bound: the maximum objects any
        # completed pagination may legally collect (P2-D object bound).
        self._aggregate_object_cap = self._max_pages * self._per_page
        self._max_attempts = max_attempts
        self._retry_base_seconds = int(retry_base_seconds)
        self._retry_max_seconds = int(retry_max_seconds)
        self._sleep = sleep_fn or time_sleep
        self._transport = transport or GitHubHTTPTransport(
            api_origin=api_origin,
            timeout_seconds=timeout_seconds,
            max_response_bytes=max_response_bytes,
        )
        # Bounded, value-free request accounting (never contains credentials).
        self.requests_issued = 0

    def __repr__(self) -> str:
        return (
            f"GitHubClient(owner={self._owner!r}, "
            f"repository={self._repository!r}, "
            f"api_origin={self._api_origin!r})"
        )

    # -- Endpoint helpers ---------------------------------------------------

    def _endpoint_path(self, suffix: str) -> str:
        owner = quote(self._owner, safe="")
        repository = quote(self._repository, safe="")
        return f"/repos/{owner}/{repository}{suffix}"

    def _url(self, path: str) -> str:
        return f"{self._api_origin}{path}"

    def _page_url(self, path: str, page: int) -> str:
        return (
            f"{self._api_origin}{path}"
            f"?page={page}&per_page={self._per_page}"
        )

    def _headers(self) -> dict[str, str]:
        # The exact frozen request headers — callers and configuration can
        # never add or override them (task P2-D contract).
        headers = {
            "Accept": _ACCEPT_HEADER,
            "X-GitHub-Api-Version": GITHUB_API_VERSION,
            "User-Agent": GITHUB_USER_AGENT,
        }
        if self._bearer_token is not None:
            headers["Authorization"] = f"Bearer {self._bearer_token}"
        return headers

    # -- Request / retry ----------------------------------------------------

    def _get_with_retry(self, url: str) -> tuple[int, dict[str, str], bytes]:
        """One GET with bounded retries; returns ``(status, headers, body)``.

        409, 401, 403 and 404 are never retried; a reviewed rate-limit 403,
        429 and retryable 5xx use bounded backoff (Retry-After respected
        within the configured retry ceiling).
        """
        last_error: GitHubTransportError | None = None
        for attempt in range(1, self._max_attempts + 1):
            self.requests_issued += 1
            try:
                return self._transport.request(url, self._headers())
            except GitHubTransportError as exc:
                last_error = exc
                if not self._should_retry(exc):
                    raise
                if attempt >= self._max_attempts:
                    raise
                delay = min(
                    self._retry_base_seconds * (2 ** (attempt - 1)),
                    self._retry_max_seconds,
                )
                retry_after = exc.retry_after_seconds
                if retry_after is not None and 0 < retry_after <= self._retry_max_seconds:
                    delay = max(delay, retry_after)
                if delay > 0:
                    self._sleep(delay)
        assert last_error is not None  # pragma: no cover
        raise last_error  # pragma: no cover

    def _should_retry(self, exc: GitHubTransportError) -> bool:
        if exc.code in (NETWORK_TIMEOUT, NETWORK_UNREACHABLE):
            return True
        if exc.code in ("rate_limit_403", "http_429", "http_5xx"):
            return True
        return False

    def _parse_json(self, body: bytes) -> Any:
        try:
            return json.loads(body.decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            raise GitHubTransportError(
                INVALID_JSON, "response is not valid UTF-8 JSON") from None

    # -- Endpoints ----------------------------------------------------------

    def get_repository(self) -> dict[str, Any]:
        """Fetch repository metadata (``GET /repos/{owner}/{repo}``)."""
        path = self._endpoint_path("")
        _status, _headers, body = self._get_with_retry(self._url(path))
        data = self._parse_json(body)
        if not isinstance(data, dict):
            raise GitHubTransportError(
                UNEXPECTED_JSON_SHAPE,
                "repository response must be a JSON object",
            )
        return data

    def get_commits(self) -> GitHubPagedResult:
        """Collect the repository commit list with validated pagination."""
        return self._paginate(self._endpoint_path("/commits"), envelope=False)

    def get_actions_runs(self) -> GitHubPagedResult:
        """Collect Actions workflow runs with validated envelope pagination."""
        return self._paginate(
            self._endpoint_path("/actions/runs"), envelope=True,
        )

    def _paginate(self, path: str, *, envelope: bool) -> GitHubPagedResult:
        items: list[Any] = []
        page = 1
        pages_fetched = 0
        total_count: int | None = None
        while True:
            _status, headers, body = self._get_with_retry(
                self._page_url(path, page),
            )
            data = self._parse_json(body)
            if envelope:
                if not isinstance(data, dict):
                    raise GitHubTransportError(
                        UNEXPECTED_JSON_SHAPE,
                        "actions runs response must be a JSON object",
                    )
                raw_count = data.get("total_count")
                if (
                    isinstance(raw_count, bool)
                    or not isinstance(raw_count, int)
                    or raw_count < 0
                ):
                    raise GitHubTransportError(
                        UNEXPECTED_JSON_SHAPE,
                        "actions runs total_count is invalid",
                    )
                # Freeze the FIRST total_count; every later page must report
                # the same value or the snapshot is inconsistent (P2-D-04).
                if total_count is None:
                    total_count = raw_count
                elif raw_count != total_count:
                    raise GitHubTransportError(
                        TOTAL_COUNT_MISMATCH,
                        "actions runs total_count drifted across pages",
                    )
                raw_runs = data.get("workflow_runs")
                if not isinstance(raw_runs, list):
                    raise GitHubTransportError(
                        UNEXPECTED_JSON_SHAPE,
                        "actions runs workflow_runs must be a list",
                    )
                page_items = raw_runs
            else:
                if not isinstance(data, list):
                    raise GitHubTransportError(
                        UNEXPECTED_JSON_SHAPE,
                        "commits response must be a JSON array",
                    )
                page_items = data

            # A page longer than the requested/effective per_page is a
            # malformed or over-limit Provider response and fails closed.
            if len(page_items) > self._per_page:
                raise GitHubTransportError(
                    OVERFULL_PAGE,
                    "page exceeds the requested page size",
                )
            # Deterministic aggregate object bound before extending the
            # result (P2-D-04): never collect beyond max_pages * per_page.
            if len(items) + len(page_items) > self._aggregate_object_cap:
                raise GitHubTransportError(
                    OBJECT_LIMIT_EXCEEDED,
                    "response exceeded the aggregate object bound",
                )
            items.extend(page_items)
            pages_fetched += 1

            next_page = self._validated_next_link(
                headers.get("Link"), path, page,
            )
            if envelope and total_count == 0 and next_page is not None:
                raise GitHubTransportError(
                    TOTAL_COUNT_MISMATCH,
                    "actions runs total_count=0 with a next page is "
                    "inconsistent",
                )
            if next_page is None:
                break
            if pages_fetched >= self._max_pages:
                raise GitHubTransportError(
                    PAGINATION_LIMIT_EXCEEDED,
                    f"reached max_pages={self._max_pages}",
                )
            page = next_page

        if envelope:
            if total_count != len(items):
                raise GitHubTransportError(
                    TOTAL_COUNT_MISMATCH,
                    "actions runs count is inconsistent with total_count",
                )

        return GitHubPagedResult(
            items=tuple(items),
            pages_fetched=pages_fetched,
            records_seen=len(items),
            total_count=total_count,
            authoritative_empty=bool(envelope and total_count == 0),
        )

    # -- Link pagination validation -----------------------------------------

    def _validated_next_link(
        self, link_header: str | None, expected_path: str, current_page: int,
    ) -> int | None:
        """Return the exact next page number, or ``None`` at the last page.

        Fails closed (permanent ``invalid_pagination_link``) whenever a
        ``rel=next`` Link is present but points to a second Origin, a
        different endpoint path, non-canonical/extra/repeated query keys, a
        non-next page, or a ``per_page`` that drifts from the configured
        page size.
        """
        if not link_header:
            return None
        next_url = _extract_next_rel(link_header)
        if next_url is None:
            return None
        try:
            parsed = urlsplit(next_url)
            _port = parsed.port
        except ValueError:
            raise GitHubTransportError(
                INVALID_PAGINATION_LINK,
                "pagination Link is not a valid URL",
            ) from None
        if parsed.scheme != "https" or parsed.username is not None \
                or parsed.password is not None or parsed.fragment:
            raise GitHubTransportError(
                INVALID_PAGINATION_LINK,
                "pagination Link scheme/userinfo/fragment is invalid",
            )
        host = parsed.hostname.lower() if parsed.hostname else ""
        if ":" in host:
            host = f"[{host}]"
        link_origin = f"{parsed.scheme}://{host}"
        if parsed.port is not None:
            link_origin += f":{parsed.port}"
        if link_origin != self._api_origin:
            raise GitHubTransportError(
                INVALID_PAGINATION_LINK,
                "pagination Link points to a different Origin",
            )
        if parsed.path != expected_path:
            raise GitHubTransportError(
                INVALID_PAGINATION_LINK,
                "pagination Link points to a different endpoint path",
            )
        try:
            pairs = urllib.parse.parse_qsl(
                parsed.query, keep_blank_values=False,
            )
        except ValueError:
            raise GitHubTransportError(
                INVALID_PAGINATION_LINK,
                "pagination Link query is invalid",
            ) from None
        seen: set[str] = set()
        page_value: str | None = None
        per_page_value: str | None = None
        for key, value in pairs:
            if key not in ("page", "per_page"):
                raise GitHubTransportError(
                    INVALID_PAGINATION_LINK,
                    "pagination Link carries an unexpected query key",
                )
            if key in seen:
                raise GitHubTransportError(
                    INVALID_PAGINATION_LINK,
                    "pagination Link repeats a query key",
                )
            seen.add(key)
            if key == "page":
                page_value = value
            else:
                per_page_value = value
        if "page" not in seen or "per_page" not in seen:
            raise GitHubTransportError(
                INVALID_PAGINATION_LINK,
                "pagination Link is missing a required query key",
            )
        if page_value is None or per_page_value is None \
                or not _is_canonical_int(page_value) \
                or not _is_canonical_int(per_page_value):
            raise GitHubTransportError(
                INVALID_PAGINATION_LINK,
                "pagination Link query values are not canonical integers",
            )
        next_page = int(page_value)
        if int(per_page_value) != self._per_page:
            raise GitHubTransportError(
                INVALID_PAGINATION_LINK,
                "pagination Link per_page drifts from the configured page size",
            )
        if next_page != current_page + 1:
            raise GitHubTransportError(
                INVALID_PAGINATION_LINK,
                "pagination Link is not the next page",
            )
        return next_page


def _extract_next_rel(link_header: str) -> str | None:
    """Return the single ``rel=next`` URL, or ``None`` when absent.

    Multiple ``next`` relations are a contradiction and fail closed.
    """
    matches = _LINK_RE.findall(link_header)
    nexts = [url for url, rel in matches if rel == "next"]
    if len(nexts) > 1:
        raise GitHubTransportError(
            INVALID_PAGINATION_LINK,
            "Link header contains multiple next relations",
        )
    if not nexts:
        return None
    return nexts[0]


def _is_canonical_int(value: str) -> bool:
    """A canonical bounded integer string (no leading zeros / sign)."""
    try:
        parsed = int(value)
    except ValueError:
        return False
    return str(parsed) == value and parsed >= 1