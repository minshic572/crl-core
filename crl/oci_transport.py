"""
Bounded OCI Distribution transport — Slice 4.

GET-only OCI Distribution API client with:

- Origin verification against configured registry_origin.
- Bearer token challenge/response (scope=repository:<name>:pull).
- Size, timeout, and redirect guards.
- Digest recalculation for manifests and blobs.
- Strict error codes — no response bodies in errors.
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import json
import re
import socket
import ssl
import time
import urllib.error
import urllib.request
from typing import Any, BinaryIO, Callable, Iterator

from .adapters.oci_realm_contract import TokenRealmEntry

# ---------------------------------------------------------------------------
# OCI-specific error codes
# ---------------------------------------------------------------------------

DIGEST_MISMATCH = "digest_mismatch"
MANIFEST_TOO_LARGE = "manifest_too_large"
BLOB_TOO_LARGE = "blob_too_large"
TOTAL_BLOB_LIMIT_EXCEEDED = "total_blob_limit_exceeded"
UNEXPECTED_MEDIA_TYPE = "unexpected_media_type"
MALFORMED_DESCRIPTOR = "malformed_descriptor"
CHALLENGE_PARSE_ERROR = "challenge_parse_error"
TOKEN_REQUEST_FAILED = "token_request_failed"
REDIRECT_REJECTED = "redirect_rejected"
PAGINATION_INCONSISTENT = "pagination_inconsistent"
PAGINATION_LIMIT_EXCEEDED = "pagination_limit_exceeded"

# P2-C: an exact token-realm table is configured but the challenge did not
# match one unique canonical entry (endpoint + service) or the exact pull
# scope.  Fail closed with ZERO realm requests — never anonymous downgrade.
TOKEN_REALM_NOT_CONFIGURED = "token_realm_not_configured"

# Network errors (reuse from http_transport concepts).
NETWORK_TIMEOUT = "network_timeout"
NETWORK_UNREACHABLE = "network_unreachable"

# Retryable status codes.
_RETRYABLE_STATUSES = frozenset({408, 425, 429, 500, 502, 503, 504})

# OCI Accept header for manifests (P2-H: Docker Schema 2 explicitly appended;
# Schema 1 media types are never solicited — response-side unsupported only).
_OCI_ACCEPT = (
    "application/vnd.oci.image.index.v1+json, "
    "application/vnd.oci.image.manifest.v1+json, "
    "application/vnd.oci.artifact.manifest.v1+json, "
    "application/vnd.docker.distribution.manifest.v2+json, "
    "application/vnd.docker.distribution.manifest.list.v2+json, "
    "application/vnd.dev.cosign.simplesigning.v1+json, "
    "application/vnd.dsse.envelope.v1+json, "
    "application/vnd.in-toto+json, "
    "application/json"
)

# Valid referrer descriptor media types.
_VALID_REFERRER_MEDIA_TYPES = frozenset({
    "application/vnd.oci.artifact.manifest.v1+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.dev.cosign.simplesigning.v1+json",
    "application/vnd.dsse.envelope.v1+json",
    "application/vnd.in-toto+json",
    "application/vnd.oci.image.index.v1+json",
})

# Fixed OCI/Docker image-manifest media types accepted for a verify-upstream
# digest-presence manifest response (design §8.2/§8.3).  Parameters are
# stripped before comparison (e.g. ``; charset=utf-8``); arbitrary
# ``application/json`` / ``text/plain`` / HTML bodies are never treated as an
# image manifest even when their bytes hash to the requested digest.
_VALID_MANIFEST_MEDIA_TYPES = frozenset({
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.oci.artifact.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.docker.distribution.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v1+prettyjws",
})


def normalize_media_type(content_type: str) -> str:
    """Return the lowercased ``type/subtype`` of a Content-Type value.

    Parameters (``; charset=utf-8``) and surrounding whitespace are stripped;
    media types are case-insensitive per RFC 9110.  An empty or malformed
    value returns ``""`` so callers can treat a missing/invalid Content-Type
    as a protocol error.
    """
    base = (content_type or "").split(";", 1)[0].strip().lower()
    return base


# Link header rel=next pattern.
_LINK_NEXT_RE = re.compile(r'<([^>]+)>;\s*rel="next"', re.IGNORECASE)

# Bearer challenge params.
_REALM_RE = re.compile(r'realm="([^"]*)"')
_SERVICE_RE = re.compile(r'service="([^"]*)"')

# Retry-After seconds pattern.
_RETRY_AFTER_DIGITS = re.compile(r"^\s*(\d+)\s*$")

# Bearer challenge scheme/parameter extraction.  Parameters are scanned with
# positional findall so a repeated/multiple scope (scope smuggling) is
# detectable — a plain single search would silently accept it.
_BEARER_CHALLENGE_RE = re.compile(
    r"^\s*Bearer\s+(.*)$", re.IGNORECASE | re.DOTALL,
)
_CHALLENGE_PARAM_RE = re.compile(r'\b([a-zA-Z]+)\s*=\s*"([^"]*)"')


def canonical_realm_endpoint(value: str) -> str:
    """Canonicalize one http(s) endpoint URL for exact realm matching.

    Scheme/host lowercased, default ports (:443 https / :80 http) omitted,
    non-default ports kept, path verbatim.  Rejects userinfo, query,
    fragment, percent-encoding, dot segments, duplicate slashes and control
    characters with a value-free :class:`OciTransportError`.
    """
    if not isinstance(value, str) or not value or len(value) > 2048:
        raise OciTransportError(
            TOKEN_REALM_NOT_CONFIGURED, "realm endpoint is not a bounded URL",
        )
    if any(ord(ch) < 0x20 for ch in value) or "%" in value:
        raise OciTransportError(
            TOKEN_REALM_NOT_CONFIGURED,
            "realm endpoint contains control characters or percent-encoding",
        )
    try:
        parsed = urllib.parse.urlsplit(value)
        port = parsed.port
    except ValueError:
        raise OciTransportError(
            TOKEN_REALM_NOT_CONFIGURED, "realm endpoint has an invalid URL",
        ) from None
    if parsed.scheme not in ("http", "https"):
        raise OciTransportError(
            TOKEN_REALM_NOT_CONFIGURED, "realm endpoint must be http(s)",
        )
    if parsed.username is not None or parsed.password is not None:
        raise OciTransportError(
            TOKEN_REALM_NOT_CONFIGURED, "realm endpoint must not contain userinfo",
        )
    if not parsed.hostname:
        raise OciTransportError(
            TOKEN_REALM_NOT_CONFIGURED, "realm endpoint requires a host",
        )
    if parsed.query or parsed.fragment:
        raise OciTransportError(
            TOKEN_REALM_NOT_CONFIGURED,
            "realm endpoint must not contain query or fragment",
        )
    path = parsed.path or ""
    if "//" in path or "/./" in path or "/../" in path \
            or (len(path) > 1 and path.endswith("/")):
        raise OciTransportError(
            TOKEN_REALM_NOT_CONFIGURED,
            "realm endpoint path is not canonical",
        )
    host = parsed.hostname.lower()
    if ":" in host:
        host = f"[{host}]"
    canonical = f"{parsed.scheme.lower()}://{host}"
    default_port = 443 if parsed.scheme == "https" else 80
    if port is not None and port != default_port:
        canonical += f":{port}"
    return canonical + path


# ---------------------------------------------------------------------------
# Transport error
# ---------------------------------------------------------------------------

class OciTransportError(Exception):
    """OCI transport-level error with stable code."""

    def __init__(self, code: str, message: str, status: int | None = None):
        self.code = code
        self.message = message
        self.status = status
        super().__init__(message)


# ---------------------------------------------------------------------------
# OCI transport
# ---------------------------------------------------------------------------

class OciTransport:
    """GET-only OCI Distribution transport with Bearer token support."""

    def __init__(
        self,
        registry_base_url: str,
        registry_origin: str,
        repository: str,
        timeout_seconds: int = 30,
        max_manifest_bytes: int = 1_048_576,
        max_blob_bytes: int = 16_777_216,
        username: str | None = None,
        password: str | None = None,
        bearer_token: str | None = None,
        user_agent: str = "CRL-ControlPlane-Slice4/0.1",
        sleep_fn: Callable[[float], None] | None = None,
        allowed_token_realm_origins: tuple[str, ...] | None = None,
        allowed_manifest_media_types: frozenset[str] | None = None,
        token_realm_entries: tuple[TokenRealmEntry, ...] | None = None,
    ):
        self._base = registry_base_url.rstrip("/")
        self._origin = registry_origin.rstrip("/")
        self._repository = repository
        self._timeout = timeout_seconds
        self._max_manifest_bytes = max_manifest_bytes
        self._max_blob_bytes = max_blob_bytes
        self._username = username
        self._password = password
        self._static_bearer = bearer_token
        self._user_agent = user_agent
        self._sleep = sleep_fn or time.sleep
        # Explicitly configured cross-origin token realms (server-fixed).
        # Empty tuple means "no cross-origin realm allowed" — the default.
        self._allowed_token_realm_origins = tuple(
            origin.rstrip("/")
            for origin in (allowed_token_realm_origins or ())
            if isinstance(origin, str) and origin.strip()
        )
        # Optional strict manifest response Content-Type allowlist.  When set,
        # ``get_manifest`` rejects any response whose normalized media type is
        # not in the allowlist (design §8.2/§8.3).  Evidence/legacy callers
        # leave this unset and keep the historical lenient behaviour.
        self._allowed_manifest_media_types = (
            frozenset(allowed_manifest_media_types)
            if allowed_manifest_media_types is not None
            else None
        )
        # P2-C exact token-realm table.  ``None`` keeps the legacy v1
        # challenge behaviour byte-for-byte; a (possibly empty) tuple enables
        # strict mode: every Bearer challenge must match exactly one frozen
        # canonical entry (endpoint + service) plus the exact pull scope
        # before ANY realm request is issued.
        if token_realm_entries is None:
            self._token_realm_entries: tuple[TokenRealmEntry, ...] | None = None
        else:
            entries = tuple(token_realm_entries)
            for entry in entries:
                if not isinstance(entry, TokenRealmEntry):
                    raise OciTransportError(
                        "bad_config", "token realm table entry has an invalid type",
                    )
                # Canonicalize eagerly so a non-canonical configured endpoint
                # fails at construction, before any network work.
                canonical_realm_endpoint(entry.realm_url)
            self._token_realm_entries = entries

        # Cached per-run bear token (memory only, never persisted).
        self._bearer_token: str | None = None
        self._bearer_realm: str | None = None
        self._bearer_service: str | None = None

    # ------------------------------------------------------------------
    # Origin verification
    # ------------------------------------------------------------------

    def _verify_origin(self, url: str) -> None:
        """Ensure url origin matches configured registry_origin."""
        try:
            parsed = urllib.parse.urlsplit(url)
        except ValueError:
            raise OciTransportError(
                NETWORK_UNREACHABLE, "invalid URL for OCI request"
            )
        origin = f"{parsed.scheme}://{parsed.hostname}"
        if parsed.port is not None:
            origin += f":{parsed.port}"
        if origin != self._origin:
            raise OciTransportError(
                REDIRECT_REJECTED,
                f"OCI URL origin {origin} does not match configured "
                f"registry origin {self._origin}",
            )

    # ------------------------------------------------------------------
    # V2 endpoint
    # ------------------------------------------------------------------

    def check_v2(self) -> bool:
        """GET /v2/ — verify registry capability."""
        url = f"{self._base}/v2/"
        self._verify_origin(url)
        try:
            self._single_get_raw(url, max_bytes=4096)
            return True
        except OciTransportError:
            return False

    # ------------------------------------------------------------------
    # Referrers
    # ------------------------------------------------------------------

    def get_referrers(
        self,
        digest_hex: str,
        page_size: int = 100,
        max_pages: int = 20,
        max_attempts: int = 3,
        retry_base_seconds: int = 1,
        retry_max_seconds: int = 30,
    ) -> tuple[list[dict[str, Any]], str | None]:
        """GET /v2/<name>/referrers/<digest> — paginated.

        Returns (manifests, capability_error_code | None).
        capability_error_code is set when the endpoint returns 404/405/406.
        """
        all_manifests: list[dict[str, Any]] = []
        next_url: str | None = None
        seen_cursors: set[str] = set()

        for page_num in range(1, max_pages + 1):
            if next_url:
                url = next_url
                # Verify next URL is same origin and repository.
                self._verify_origin(url)
                expected_path = f"/v2/{self._repository}/referrers/sha256:{digest_hex}"
                parsed = urllib.parse.urlsplit(url)
                if parsed.path != expected_path:
                    raise OciTransportError(
                        PAGINATION_INCONSISTENT,
                        "next URL does not target the same repository",
                    )
            else:
                url = (
                    f"{self._base}/v2/{self._repository}/referrers/"
                    f"sha256:{digest_hex}?n={page_size}"
                )
                self._verify_origin(url)

            try:
                data = self._single_get_json(
                    url, max_bytes=self._max_manifest_bytes,
                    max_attempts=max_attempts,
                    retry_base_seconds=retry_base_seconds,
                    retry_max_seconds=retry_max_seconds,
                )
            except OciTransportError as exc:
                if exc.status in (404, 405, 406):
                    return [], exc.code
                raise

            if not isinstance(data, dict):
                raise OciTransportError(
                    "unexpected_json_shape",
                    "referrers response must be a JSON object (OCI Index)",
                )

            manifests = data.get("manifests", [])
            if not isinstance(manifests, list):
                raise OciTransportError(
                    "unexpected_json_shape",
                    "referrers.manifests must be an array",
                )

            for m in manifests:
                if not isinstance(m, dict):
                    continue
                all_manifests.append(m)

            # Check for next page via Link header.
            next_url = None
            link_header = getattr(data, "_link_header", None)
            if not link_header:
                continue  # No Link header from JSON response, try to look at the response.

            # If fewer than page_size, we're done.
            if len(manifests) == 0 or len(manifests) < page_size:
                break

            if next_url:
                # Detect pagination loop.
                cursor_key = next_url
                if cursor_key in seen_cursors:
                    raise OciTransportError(
                        PAGINATION_INCONSISTENT,
                        "duplicate referrers next URL detected",
                    )
                seen_cursors.add(cursor_key)
        else:
            raise OciTransportError(
                PAGINATION_LIMIT_EXCEEDED,
                f"reached max_pages={max_pages} for referrers",
            )

        return all_manifests, None

    # ------------------------------------------------------------------
    # Get referrers with link header parsing
    # ------------------------------------------------------------------

    def get_referrers_full(
        self,
        digest_hex: str,
        page_size: int = 100,
        max_pages: int = 20,
        max_attempts: int = 3,
        retry_base_seconds: int = 1,
        retry_max_seconds: int = 30,
    ) -> tuple[list[dict[str, Any]], int, str | None]:
        """Paginated referrers fetch with Link header support.

        Returns (manifests, pages_fetched, capability_error | None).
        """
        all_manifests: list[dict[str, Any]] = []
        pages_fetched = 0
        seen_cursors: set[str] = set()
        next_cursor: str | None = None

        for page_num in range(1, max_pages + 1):
            if next_cursor:
                url = (
                    f"{self._base}/v2/{self._repository}/referrers/"
                    f"sha256:{digest_hex}?n={page_size}&last={next_cursor}"
                )
            else:
                url = (
                    f"{self._base}/v2/{self._repository}/referrers/"
                    f"sha256:{digest_hex}?n={page_size}"
                )
            self._verify_origin(url)

            try:
                data, headers = self._single_get_with_headers(
                    url, max_bytes=self._max_manifest_bytes,
                    max_attempts=max_attempts,
                    retry_base_seconds=retry_base_seconds,
                    retry_max_seconds=retry_max_seconds,
                )
            except OciTransportError as exc:
                if exc.status in (404, 405, 406):
                    return [], 0, exc.code
                raise

            pages_fetched += 1

            if not isinstance(data, dict):
                raise OciTransportError(
                    "unexpected_json_shape",
                    "referrers response must be a JSON object (OCI Index)",
                )

            manifests = data.get("manifests", [])
            if not isinstance(manifests, list):
                raise OciTransportError(
                    "unexpected_json_shape",
                    "referrers.manifests must be an array",
                )

            for m in manifests:
                if isinstance(m, dict):
                    all_manifests.append(m)

            # Parse Link header for next cursor.
            link_raw = headers.get("Link", "")
            next_cursor = None
            if link_raw:
                m = _LINK_NEXT_RE.search(link_raw)
                if m:
                    next_url = m.group(1)
                    self._verify_origin(next_url)

                    # Verify the next URL targets the same repository and
                    # referrers endpoint — reject cross-repository redirects.
                    # Path must match exactly (no substring or prefix
                    # tolerance), with only the ?last= query allowed.
                    expected_path = f"/v2/{self._repository}/referrers/sha256:{digest_hex}"
                    parsed = urllib.parse.urlsplit(next_url)
                    if parsed.path != expected_path:
                        raise OciTransportError(
                            PAGINATION_INCONSISTENT,
                            "Link next URL targets a different repository "
                            "or endpoint",
                        )

                    # Extract last= parameter.
                    qs = urllib.parse.parse_qs(parsed.query)
                    last_vals = qs.get("last", [])
                    if last_vals:
                        next_cursor = last_vals[0]

            if len(manifests) == 0:
                break
            if len(manifests) < page_size:
                break

            if next_cursor:
                if next_cursor in seen_cursors:
                    raise OciTransportError(
                        PAGINATION_INCONSISTENT,
                        "duplicate referrers cursor detected",
                    )
                seen_cursors.add(next_cursor)
        else:
            raise OciTransportError(
                PAGINATION_LIMIT_EXCEEDED,
                f"reached max_pages={max_pages} for referrers",
            )

        return all_manifests, pages_fetched, None

    # ------------------------------------------------------------------
    # Manifest
    # ------------------------------------------------------------------

    def get_manifest(
        self,
        digest_or_tag: str,
        *,
        allowed_media_types: frozenset[str] | None = None,
    ) -> tuple[bytes, dict[str, Any], str]:
        """GET /v2/<name>/manifests/<digest-or-tag>.

        Returns (raw_bytes, parsed_json, media_type).
        Verifies the response body digest matches the requested digest.
        ``allowed_media_types`` overrides the instance-wide allowlist for
        THIS call only (per-call media policies — P2-C-04).
        """
        raw, data, content_type, _headers = self.get_manifest_full(
            digest_or_tag, allowed_media_types=allowed_media_types)
        return raw, data, content_type

    def get_manifest_full(
        self,
        digest_or_tag: str,
        *,
        allowed_media_types: frozenset[str] | None = None,
    ) -> tuple[bytes, dict[str, Any], str, dict[str, str]]:
        """GET /v2/<name>/manifests/<digest-or-tag> with response headers.

        Returns ``(raw_bytes, parsed_json, content_type, headers)`` so P2-C
        tag resolution can cross-check the declared ``Docker-Content-Digest``.
        The verification semantics are exactly :meth:`get_manifest`'s.
        """
        url = f"{self._base}/v2/{self._repository}/manifests/{digest_or_tag}"
        self._verify_origin(url)

        raw, headers = self._single_get_raw_with_headers(
            url, max_bytes=self._max_manifest_bytes,
        )

        content_type = headers.get("Content-Type", "application/json")
        docker_digest = headers.get("Docker-Content-Digest", "")

        # Content-addressing is the primary check: the raw body digest (and
        # Docker-Content-Digest when present) must equal the requested digest.
        # A hash mismatch is a definitive rejection and is never masked by a
        # header.  The strict manifest Content-Type check runs only after the
        # digest check so a hash mismatch keeps priority over a protocol
        # error.
        if digest_or_tag.startswith("sha256:"):
            computed = "sha256:" + hashlib.sha256(raw).hexdigest()
            if computed != digest_or_tag:
                raise OciTransportError(
                    DIGEST_MISMATCH,
                    f"manifest digest mismatch: declared {digest_or_tag[:19]}..., "
                    f"computed {computed[:19]}...",
                )
            if docker_digest and docker_digest != digest_or_tag:
                raise OciTransportError(
                    DIGEST_MISMATCH,
                    f"Docker-Content-Digest {docker_digest[:19]}... "
                    f"!= requested {digest_or_tag[:19]}...",
                )

        effective_media_allowlist = (
            self._allowed_manifest_media_types
            if allowed_media_types is None
            else allowed_media_types
        )
        if effective_media_allowlist is not None:
            base = normalize_media_type(content_type)
            if not base or base not in effective_media_allowlist:
                raise OciTransportError(
                    UNEXPECTED_MEDIA_TYPE,
                    "unexpected manifest content type",
                )

        # Parse JSON.
        try:
            data = json.loads(raw.decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            raise OciTransportError(
                "invalid_json", "manifest response is not valid UTF-8 JSON"
            )

        return raw, data, content_type, headers

    def get_manifest_bytes(self, digest: str) -> bytes:
        """Get raw manifest bytes only — used for Cosign legacy fallback."""
        raw, _data, _ct = self.get_manifest(digest)
        return raw

    # ------------------------------------------------------------------
    # Blob
    # ------------------------------------------------------------------

    def get_blob(self, digest: str) -> bytes:
        """GET /v2/<name>/blobs/<digest>.

        Returns raw bytes. Verifies SHA-256 matches the requested digest.
        """
        url = f"{self._base}/v2/{self._repository}/blobs/{digest}"
        self._verify_origin(url)

        raw, _headers = self._single_get_raw_with_headers(
            url, max_bytes=self._max_blob_bytes,
        )

        if digest.startswith("sha256:"):
            computed = "sha256:" + hashlib.sha256(raw).hexdigest()
            if computed != digest:
                raise OciTransportError(
                    DIGEST_MISMATCH,
                    f"blob digest mismatch: declared {digest[:19]}..., "
                    f"computed {computed[:19]}...",
                )

        return raw

    def stream_blob(self, digest: str, size: int, output: BinaryIO) -> None:
        """Stream into private scratch space. Only a successful return validates the file."""
        if (not isinstance(digest, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest)
                or type(size) is not int or size < 0):
            raise OciTransportError(MALFORMED_DESCRIPTOR, "invalid blob descriptor")
        url = f"{self._base}/v2/{self._repository}/blobs/{digest}"
        self._verify_origin(url)
        self._single_get_raw_with_headers(url, size, stream=(output, digest))

    # ------------------------------------------------------------------
    # Bearer token management
    # ------------------------------------------------------------------

    def _ensure_bearer_token(self) -> str | None:
        """Return a bearer token if authentication is configured.

        For static bearer tokens, return directly.
        For basic auth, return None (basic auth is used for token endpoint).
        """
        if self._static_bearer:
            return self._static_bearer
        if self._bearer_token:
            return self._bearer_token
        return None

    def _handle_401_challenge(self, response_headers) -> str | None:
        """Process WWW-Authenticate: Bearer challenge. Returns token or None."""
        if self._token_realm_entries is not None:
            return self._handle_401_challenge_strict(response_headers)
        www_auth = _header_lookup(response_headers, "WWW-Authenticate")
        if not www_auth or "Bearer" not in www_auth:
            return None

        realm_match = _REALM_RE.search(www_auth)
        service_match = _SERVICE_RE.search(www_auth)

        if not realm_match:
            raise OciTransportError(
                CHALLENGE_PARSE_ERROR,
                "Bearer challenge missing realm",
            )

        realm = realm_match.group(1)
        service = service_match.group(1) if service_match else ""

        # Verify realm origin.
        try:
            realm_parsed = urllib.parse.urlsplit(realm)
        except ValueError:
            raise OciTransportError(
                CHALLENGE_PARSE_ERROR,
                "invalid token realm URL",
            )
        if realm_parsed.scheme not in ("http", "https"):
            raise OciTransportError(
                CHALLENGE_PARSE_ERROR,
                "token realm must be http or https",
            )
        if realm_parsed.username or realm_parsed.password:
            raise OciTransportError(
                CHALLENGE_PARSE_ERROR,
                "token realm must not contain userinfo",
            )
        if realm_parsed.query or realm_parsed.fragment:
            raise OciTransportError(
                CHALLENGE_PARSE_ERROR,
                "token realm must not contain query or fragment",
            )

        realm_origin = f"{realm_parsed.scheme}://{realm_parsed.hostname}"
        if realm_parsed.port is not None:
            realm_origin += f":{realm_parsed.port}"
        if realm_origin != self._origin:
            if realm_origin not in self._allowed_token_realm_origins:
                raise OciTransportError(
                    CHALLENGE_PARSE_ERROR,
                    f"token realm origin {realm_origin} differs from "
                    f"registry origin {self._origin}",
                )

        # Build token request.  scope and service are already validated
        # (realm is origin-checked, service comes from the challenge).
        # We compute the minimum pull scope for this repository.
        scope = f"repository:{self._repository}:pull"

        # Use urllib.parse.urlencode to safely construct the query string.
        params: dict[str, str] = {}
        if service:
            params["service"] = service
        params["scope"] = scope
        token_url = f"{realm}?{urllib.parse.urlencode(params)}"

        try:
            token_req = urllib.request.Request(token_url, method="GET")
            token_req.add_header("User-Agent", self._user_agent)
            if self._username and self._password:
                raw_auth = f"{self._username}:{self._password}"
                encoded = base64.b64encode(raw_auth.encode("utf-8")).decode("ascii")
                token_req.add_header("Authorization", f"Basic {encoded}")

            opener = _build_no_redirect_opener()
            resp = opener.open(token_req, timeout=self._timeout)
            with resp:
                raw = resp.read(65536)
                if len(raw) > 65536:
                    raise OciTransportError(
                        TOKEN_REQUEST_FAILED,
                        "token response too large",
                    )
                data = json.loads(raw.decode("utf-8"))
                if not isinstance(data, dict):
                    raise OciTransportError(
                        TOKEN_REQUEST_FAILED,
                        "token response must be a JSON object",
                    )

                token = data.get("token") or data.get("access_token")
                if not token or not isinstance(token, str):
                    raise OciTransportError(
                        TOKEN_REQUEST_FAILED,
                        "token response missing token/access_token",
                    )

                self._bearer_token = token
                return token

        except urllib.error.HTTPError as exc:
            try:
                exc.close()
            except Exception:
                pass
            raise OciTransportError(
                TOKEN_REQUEST_FAILED,
                f"token endpoint returned HTTP {exc.code}",
                status=exc.code,
            )
        except (json.JSONDecodeError, UnicodeDecodeError):
            raise OciTransportError(
                TOKEN_REQUEST_FAILED,
                "token response is not valid JSON",
            )

    # ------------------------------------------------------------------
    # P2-C exact token-realm challenge handling
    # ------------------------------------------------------------------

    def _handle_401_challenge_strict(self, response_headers) -> str | None:
        """Exact token-realm handling over the startup-frozen table.

        The complete canonical realm endpoint plus the exact service must
        match ONE unique configured entry, and the challenge scope must be
        exactly ``repository:<configured-repository>:pull``, before any realm
        request is sent.  Only the matched entry's own credential is usable
        (``none`` explicitly authorizes anonymous exchange).  Every mismatch
        fails closed with ``token_realm_not_configured`` and ZERO network
        requests.  The realm request uses the same no-redirect, no-Cookie
        opener as the content requests: it follows the standard environment
        proxy variables (``HTTP_PROXY``/``HTTPS_PROXY``/``NO_PROXY``).  Its
        bounded response yields a memory-only short-lived token that is only
        ever sent to this Registry's exact Origin (the cached bearer is
        consumed by :meth:`_do_single_get`).
        """
        assert self._token_realm_entries is not None
        www_auth = _header_lookup(response_headers, "WWW-Authenticate")
        scheme_match = _BEARER_CHALLENGE_RE.match(www_auth or "")
        if not scheme_match:
            raise OciTransportError(
                CHALLENGE_PARSE_ERROR,
                "response carried no Bearer authentication challenge",
            )
        params = _CHALLENGE_PARAM_RE.findall(scheme_match.group(1))
        names = [name.lower() for name, _value in params]
        if len(names) != len(set(names)):
            raise OciTransportError(
                CHALLENGE_PARSE_ERROR,
                "Bearer challenge repeats a parameter",
            )
        param_map = {name.lower(): value for name, value in params}
        if len(param_map) != len(params):
            raise OciTransportError(
                CHALLENGE_PARSE_ERROR,
                "Bearer challenge parameter could not be parsed uniquely",
            )
        realm_value = param_map.get("realm")
        if not realm_value:
            raise OciTransportError(
                CHALLENGE_PARSE_ERROR,
                "Bearer challenge missing realm",
            )
        if "scope" not in param_map:
            raise OciTransportError(
                TOKEN_REALM_NOT_CONFIGURED,
                "Bearer challenge carries no scope",
            )
        expected_scope = f"repository:{self._repository}:pull"
        if param_map["scope"] != expected_scope:
            raise OciTransportError(
                TOKEN_REALM_NOT_CONFIGURED,
                "Bearer challenge scope is not the exact configured pull scope",
            )

        # Exact canonical endpoint + service matching against the frozen
        # table — zero requests on any mismatch.
        try:
            canonical_challenge = canonical_realm_endpoint(realm_value)
        except OciTransportError:
            raise
        service_value = param_map.get("service", "")
        matches = [
            entry for entry in self._token_realm_entries
            if canonical_realm_endpoint(entry.realm_url) == canonical_challenge
            and entry.service == service_value
        ]
        if len(matches) != 1:
            raise OciTransportError(
                TOKEN_REALM_NOT_CONFIGURED,
                "Bearer challenge did not match exactly one configured "
                "token realm entry",
            )
        entry = matches[0]

        # Build the token URL from the CONFIGURED query-free endpoint and add
        # only the URL-encoded exact service and pull scope; challenge query
        # parameters and unknown values are never forwarded.
        query = urllib.parse.urlencode({
            "service": entry.service,
            "scope": expected_scope,
        })
        token_url = f"{entry.realm_url}?{query}"

        token_req = urllib.request.Request(token_url, method="GET")
        token_req.add_header("User-Agent", self._user_agent)
        token_req.add_header("Accept", "application/json")
        if entry.username is not None and entry.password is not None:
            raw_auth = f"{entry.username}:{entry.password}"
            encoded = base64.b64encode(raw_auth.encode("utf-8")).decode("ascii")
            token_req.add_header("Authorization", f"Basic {encoded}")
        # credential.type=none: deliberately no Authorization header — an
        # explicitly configured anonymous exchange.  Registry credentials are
        # never reused for a realm exchange.

        opener = _build_no_redirect_opener()
        try:
            resp = opener.open(token_req, timeout=self._timeout)
        except urllib.error.HTTPError as exc:
            try:
                exc.close()
            except Exception:
                pass
            raise OciTransportError(
                TOKEN_REQUEST_FAILED,
                f"token endpoint returned HTTP {exc.code}",
                status=exc.code,
            ) from None
        except urllib.error.URLError:
            raise OciTransportError(
                NETWORK_UNREACHABLE, "token endpoint request failed",
            ) from None

        try:
            with resp:
                raw = resp.read(65536)
                if len(raw) > 65536:
                    raise OciTransportError(
                        TOKEN_REQUEST_FAILED,
                        "token response too large",
                    )
                data = json.loads(raw.decode("utf-8"))
                if not isinstance(data, dict):
                    raise OciTransportError(
                        TOKEN_REQUEST_FAILED,
                        "token response must be a JSON object",
                    )
                token = data.get("token") or data.get("access_token")
                if not token or not isinstance(token, str):
                    raise OciTransportError(
                        TOKEN_REQUEST_FAILED,
                        "token response missing token/access_token",
                    )
                # Memory-only, bounded, never logged/persisted; consumed by
                # the immediately following retry against THIS registry.
                self._bearer_token = token
                return token
        except (json.JSONDecodeError, UnicodeDecodeError):
            raise OciTransportError(
                TOKEN_REQUEST_FAILED,
                "token response is not valid JSON",
            ) from None

    # ------------------------------------------------------------------
    # Low-level HTTP GET
    # ------------------------------------------------------------------

    def _single_get_raw(
        self, url: str, max_bytes: int,
        max_attempts: int = 3,
        retry_base_seconds: int = 1,
        retry_max_seconds: int = 30,
    ) -> bytes:
        raw, _headers = self._single_get_raw_with_headers(
            url, max_bytes, max_attempts,
            retry_base_seconds, retry_max_seconds,
        )
        return raw

    def _single_get_raw_with_headers(
        self, url: str, max_bytes: int,
        max_attempts: int = 3,
        retry_base_seconds: int = 1,
        retry_max_seconds: int = 30,
        *, stream: tuple[BinaryIO, str] | None = None,
    ) -> tuple[bytes, dict[str, str]]:
        """GET with Bearer token, retry, and 401→Bearer challenge."""
        def request() -> tuple[bytes, dict[str, str]]:
            if stream is None:
                return self._do_single_get(url, max_bytes)
            return self._do_single_get(url, max_bytes, stream=stream)

        last_error: OciTransportError | None = None

        for attempt in range(1, max_attempts + 1):
            try:
                return request()
            except OciTransportError as exc:
                last_error = exc
                if exc.code == "http_401":
                    # Try to get a bearer token and retry once with it.
                    try:
                        token = self._handle_401_challenge(
                            getattr(exc, "_response_headers", {})
                        )
                    except OciTransportError:
                        if self._token_realm_entries is not None:
                            # Strict exact-realm mode: the challenge failure
                            # IS the definitive stable outcome (e.g.
                            # token_realm_not_configured) — never masked by
                            # the original 401.
                            raise
                        # Token acquisition failed (realm/origin mismatch,
                        # token endpoint error): there is no credential to
                        # retry with, so the 401 is the definitive auth
                        # outcome — do not surface the token error instead.
                        raise exc
                    if token:
                        # We have a token, retry immediately.
                        try:
                            return request()
                        except OciTransportError as inner_exc:
                            last_error = inner_exc
                            if not self._should_retry(inner_exc.code, inner_exc.status):
                                # A definitive outcome (e.g. 404 not-found /
                                # 403 forbidden after a valid token) must be
                                # propagated as-is — never masked by the
                                # original 401 challenge.
                                raise
                    # Preserve buffered callers’ original 401 outcome after a transient retry.
                    if not token or stream is None:
                        raise
                if not self._should_retry(last_error.code, last_error.status):
                    raise last_error
                if attempt >= max_attempts:
                    raise last_error

                delay = min(
                    retry_base_seconds * (2 ** (attempt - 1)),
                    retry_max_seconds,
                )
                retry_after = getattr(last_error, "_retry_after", None)
                if retry_after is not None and 0 < retry_after <= retry_max_seconds:
                    delay = max(delay, retry_after)
                if delay > 0:
                    self._sleep(delay)

        assert last_error is not None
        raise last_error

    def _do_single_get(
        self, url: str, max_bytes: int, *, stream: tuple[BinaryIO, str] | None = None,
    ) -> tuple[bytes, dict[str, str]]:
        """Execute one GET request. Handles 401 challenge for Bearer token."""
        req = urllib.request.Request(url, method="GET")
        req.add_header("Accept", _OCI_ACCEPT)
        req.add_header("User-Agent", self._user_agent)

        # Add authorization.
        bearer = self._ensure_bearer_token()
        if bearer:
            req.add_header("Authorization", f"Bearer {bearer}")
        elif self._username and self._password:
            raw_auth = f"{self._username}:{self._password}"
            encoded = base64.b64encode(raw_auth.encode("utf-8")).decode("ascii")
            req.add_header("Authorization", f"Basic {encoded}")

        opener = _build_no_redirect_opener()

        try:
            resp = opener.open(req, timeout=self._timeout)
        except urllib.error.HTTPError as exc:
            retry_after = _parse_retry_after(exc.headers)
            code = _http_error_code(exc.code)
            err = OciTransportError(code, f"HTTP {exc.code}", status=exc.code)
            err._response_headers = dict(exc.headers)
            if retry_after is not None:
                err._retry_after = retry_after
            try:
                exc.close()
            except Exception:
                pass
            raise err
        except urllib.error.URLError as exc:
            reason = str(exc.reason) if exc.reason else "unknown"
            if "timed out" in reason.lower() or "timeout" in reason.lower():
                raise OciTransportError(NETWORK_TIMEOUT, "request timed out")
            if "redirect" in reason.lower():
                raise OciTransportError(REDIRECT_REJECTED, "redirect was rejected")
            raise OciTransportError(NETWORK_UNREACHABLE, f"network error: {reason[:200]}")
        except (OSError, socket.timeout) as exc:
            if isinstance(exc, socket.timeout):
                raise OciTransportError(NETWORK_TIMEOUT, "request timed out via socket.timeout")
            raise OciTransportError(NETWORK_UNREACHABLE, f"network error: {str(exc)[:200]}")
        except http.client.HTTPException as exc:
            raise OciTransportError(NETWORK_UNREACHABLE, f"HTTP protocol error: {str(exc)[:200]}")

        try:
            with resp:
                headers_out = dict(resp.headers)

                # Content-Length sanity check.
                cl_raw = resp.headers.get("Content-Length")
                if cl_raw is not None:
                    try:
                        cl = int(cl_raw)
                    except (ValueError, TypeError):
                        raise OciTransportError(
                            "response_too_large",
                            f"non-integer Content-Length: {cl_raw[:32]}...",
                        )
                    if cl < 0:
                        raise OciTransportError(
                            "response_too_large",
                            f"negative Content-Length: {cl}",
                        )
                    if cl > max_bytes:
                        raise OciTransportError(
                            "response_too_large",
                            f"Content-Length {cl} exceeds limit {max_bytes}",
                        )

                chunks = _bounded_chunks(resp, max_bytes)
                if stream is None:
                    return b"".join(chunks), headers_out
                _write_verified_blob(chunks, max_bytes, *stream)
                return b"", headers_out
        except OciTransportError:
            raise
        except Exception as exc:
            raise OciTransportError(NETWORK_UNREACHABLE, f"response read error: {str(exc)[:200]}")

    def _single_get_json(
        self, url: str, max_bytes: int,
        max_attempts: int = 3,
        retry_base_seconds: int = 1,
        retry_max_seconds: int = 30,
    ) -> Any:
        """GET and parse JSON response."""
        raw, headers = self._single_get_raw_with_headers(
            url, max_bytes, max_attempts,
            retry_base_seconds, retry_max_seconds,
        )
        try:
            return json.loads(raw.decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            raise OciTransportError(
                "invalid_json", "response is not valid UTF-8 JSON"
            )

    def _single_get_with_headers(
        self, url: str, max_bytes: int,
        max_attempts: int = 3,
        retry_base_seconds: int = 1,
        retry_max_seconds: int = 30,
    ) -> tuple[Any, dict[str, str]]:
        """GET and return (parsed_json, response_headers)."""
        raw, headers = self._single_get_raw_with_headers(
            url, max_bytes, max_attempts,
            retry_base_seconds, retry_max_seconds,
        )
        try:
            return json.loads(raw.decode("utf-8")), headers
        except (json.JSONDecodeError, UnicodeDecodeError):
            raise OciTransportError(
                "invalid_json", "response is not valid UTF-8 JSON"
            )

    def _should_retry(self, code: str, status: int | None) -> bool:
        if code in (NETWORK_TIMEOUT, NETWORK_UNREACHABLE):
            return True
        if status is not None and status in _RETRYABLE_STATUSES:
            return True
        return False

    @property
    def origin(self) -> str:
        return self._origin

    @property
    def repository(self) -> str:
        return self._repository

    @property
    def max_blob_bytes(self) -> int:
        return self._max_blob_bytes


def _bounded_chunks(response: http.client.HTTPResponse, limit: int) -> Iterator[bytes]:
    remaining = limit
    while chunk := response.read(min(65536, remaining + 1)):
        remaining -= len(chunk)
        if remaining < 0:
            raise OciTransportError(
                "response_too_large", f"response body exceeded limit of {limit} bytes",
            )
        yield chunk


def _write_verified_blob(
    chunks: Iterator[bytes], size: int, output: BinaryIO, digest: str,
) -> None:
    try:
        output.seek(0)
        output.truncate()
    except OSError:
        raise OciTransportError("write_failed", "cannot reset blob output") from None
    checksum = hashlib.sha256()
    total = 0
    for chunk in chunks:
        try:
            written = output.write(chunk)
        except OSError:
            raise OciTransportError("write_failed", "blob write failed") from None
        if written != len(chunk):
            raise OciTransportError("write_failed", "short blob write")
        total += written
        checksum.update(chunk)
    if total != size:
        raise OciTransportError("size_mismatch", "blob size mismatch")
    if "sha256:" + checksum.hexdigest() != digest:
        raise OciTransportError(DIGEST_MISMATCH, "blob digest mismatch")


# ---------------------------------------------------------------------------
# No-redirect opener
# ---------------------------------------------------------------------------

def _build_no_redirect_opener() -> urllib.request.OpenerDirector:
    """Build an opener that refuses HTTP redirects."""

    class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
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


def _header_lookup(headers, name: str) -> str:
    """Case-insensitive header lookup.

    HTTP field names are case-insensitive (RFC 9110 §5.1); registries such as
    Docker Hub emit ``www-authenticate`` in lowercase while ``dict``-built
    headers from ``urllib`` preserve the wire casing.  A case-insensitive
    lookup is required for the Bearer challenge to be recognised.
    """
    wanted = name.lower()
    for key, value in headers.items():
        if str(key).lower() == wanted:
            return str(value)
    return ""


def _parse_retry_after(headers) -> int | None:
    raw = _header_lookup(headers, "Retry-After")
    if not raw:
        return None
    m = _RETRY_AFTER_DIGITS.match(str(raw))
    if m:
        try:
            return int(m.group(1))
        except ValueError:
            return None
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
    if status == 401:
        return "http_401"
    if status == 403:
        return "http_403"
    if status == 404:
        return "http_404"
    if status == 429:
        return "http_429"
    if 500 <= status < 600:
        return "http_5xx"
    return f"http_{status}"
