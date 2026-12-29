"""Bounded client for manifest signing, signed object retrieval and health checks.

The service origin and token come from server configuration. Redirects are
rejected and signing requests are never retried by the HTTP client.
"""

from __future__ import annotations

import hashlib
import json
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import urlsplit

# ---------------------------------------------------------------------------
# Stable error codes
# ---------------------------------------------------------------------------

SIGNER_REDIRECT_REJECTED = "signer_redirect_rejected"
SIGNER_TIMEOUT = "signer_timeout"
SIGNER_NETWORK_ERROR = "signer_network_error"
SIGNER_MALFORMED_RESPONSE = "signer_malformed_response"
SIGNER_RESPONSE_TOO_LARGE = "signer_response_too_large"

# Built-in redirect handler that rejects all redirects.
class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Reject all HTTP redirects — never follow."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise SignerError(
            SIGNER_REDIRECT_REJECTED,
            f"Signer redirect rejected (HTTP {code} to {newurl})"
        )

    def http_error_301(self, req, fp, code, msg, headers):
        raise SignerError(
            SIGNER_REDIRECT_REJECTED,
            f"Signer redirect rejected (HTTP 301 to {headers.get('Location', 'unknown')})"
        )

    def http_error_302(self, req, fp, code, msg, headers):
        raise SignerError(
            SIGNER_REDIRECT_REJECTED,
            f"Signer redirect rejected (HTTP 302 to {headers.get('Location', 'unknown')})"
        )

    def http_error_303(self, req, fp, code, msg, headers):
        raise SignerError(
            SIGNER_REDIRECT_REJECTED,
            f"Signer redirect rejected (HTTP 303 to {headers.get('Location', 'unknown')})"
        )

    def http_error_307(self, req, fp, code, msg, headers):
        raise SignerError(
            SIGNER_REDIRECT_REJECTED,
            f"Signer redirect rejected (HTTP 307 to {headers.get('Location', 'unknown')})"
        )

    def http_error_308(self, req, fp, code, msg, headers):
        raise SignerError(
            SIGNER_REDIRECT_REJECTED,
            f"Signer redirect rejected (HTTP 308 to {headers.get('Location', 'unknown')})"
        )


# ---------------------------------------------------------------------------
# Signer error
# ---------------------------------------------------------------------------

class SignerError(Exception):
    """Signer call error with stable code."""

    def __init__(self, code: str, message: str):
        self.code = code
        self.message = message
        self.response_body: Any = None
        super().__init__(message)


# ---------------------------------------------------------------------------
# Signer client
# ---------------------------------------------------------------------------


class SignerClient:
    """HTTP client for the independent Signer."""

    def __init__(
        self,
        signer_url: str,
        signer_token: str,
        timeout_seconds: int = 180,
        max_request_bytes: int = 20_971_520,
        max_response_bytes: int = 65536,
    ):
        """Initialize the Signer client.

        Args:
            signer_url: Base URL of the Signer service (e.g. http://localhost:4960).
            signer_token: CRL_SIGNER_TOKEN for Bearer auth.
            timeout_seconds: HTTP timeout per request (10-300).
            max_request_bytes: Maximum request body size.
            max_response_bytes: Maximum response body size.
        """
        self._base = signer_url.rstrip("/")
        self._token = signer_token
        self._timeout = timeout_seconds
        self._max_request_bytes = max_request_bytes
        self._max_response_bytes = max_response_bytes

        # Validate the signer URL at init time.
        try:
            parsed = urlsplit(self._base)
            if parsed.scheme not in ("http", "https"):
                raise ValueError("signer_url scheme must be http or https")
            if parsed.username is not None or parsed.password is not None:
                raise ValueError("signer_url must not contain userinfo")
            if parsed.query:
                raise ValueError("signer_url must not contain a query string")
            if parsed.fragment:
                raise ValueError("signer_url must not contain a fragment")
        except ValueError:
            raise

    # ------------------------------------------------------------------
    # Health check
    # ------------------------------------------------------------------

    def healthz(self) -> tuple[bool, str | None]:
        """GET /healthz — check Signer availability.

        Returns (ok, error_message | None).
        """
        try:
            data = self._get_json("/healthz", auth=False)
            if isinstance(data, dict) and data.get("status") == "ok":
                return True, None
            return False, "Signer health check returned unexpected response"
        except SignerError as exc:
            return False, exc.message

    # ------------------------------------------------------------------
    # HTTP helpers
    # ------------------------------------------------------------------

    def _get_json(self, path: str, auth: bool = False) -> Any:
        """GET a JSON endpoint. Only allowed paths: /healthz."""
        if path not in ("/healthz",):
            raise SignerError(
                "signer_client_bad_path",
                f"GET {path} is not an allowed Signer endpoint"
            )

        url = f"{self._base}{path}"
        req = urllib.request.Request(url, method="GET")
        req.add_header("Accept", "application/json")
        req.add_header("User-Agent", "CRL-ControlPlane-Slice6-Signer/0.1")
        if auth:
            req.add_header("Authorization", f"Bearer {self._token}")

        opener = urllib.request.build_opener(_NoRedirectHandler())
        try:
            resp = opener.open(req, timeout=self._timeout)
            with resp:
                raw = resp.read(self._max_response_bytes + 1)
                if len(raw) > self._max_response_bytes:
                    raise SignerError(
                        SIGNER_RESPONSE_TOO_LARGE,
                        "Signer response exceeds size limit",
                    )
                return json.loads(raw.decode("utf-8"))
        except urllib.error.HTTPError as exc:
            try:
                exc.close()
            except Exception:
                pass
            raise SignerError(
                _http_error_code(exc.code),
                f"Signer HTTP {exc.code}",
            )
        except urllib.error.URLError as exc:
            reason = str(exc.reason) if exc.reason else "unknown"
            if "timed out" in reason.lower() or "timeout" in reason.lower():
                raise SignerError(SIGNER_TIMEOUT, "Signer request timed out")
            raise SignerError(
                SIGNER_NETWORK_ERROR,
                f"Signer network error: {reason[:200]}",
            )
        except (json.JSONDecodeError, UnicodeDecodeError):
            raise SignerError(
                SIGNER_MALFORMED_RESPONSE,
                "Signer response is not valid JSON",
            )
        except OSError as exc:
            if "timed out" in str(exc).lower():
                raise SignerError(SIGNER_TIMEOUT, "Signer request timed out")
            raise SignerError(
                SIGNER_NETWORK_ERROR,
                f"Signer network error: {str(exc)[:200]}",
            )

    def sign_manifest(
        self, request_body: dict[str, Any],
    ) -> dict[str, Any]:
        """POST /v1/sign-manifest — precise manifest signing with replay."""
        result: dict[str, Any] = {
            "status": "execution_error",
            "error_code": None,
            "error_message": None,
            "response": {},
        }
        body_bytes = json.dumps(
            request_body, ensure_ascii=False,
            sort_keys=True, separators=(",", ":"),
        ).encode("utf-8")
        if len(body_bytes) > self._max_request_bytes:
            result["error_code"] = "request_too_large"
            result["error_message"] = "Signer request exceeds size limit"
            return result
        try:
            data = self._post_json("/v1/sign-manifest", body_bytes, auth=True)
        except SignerError as exc:
            status = "execution_error"
            if exc.code in ("signing_request_incomplete",
                            "signing_request_conflict",
                            "precise_mode_unsupported"):
                status = "execution_error"
            elif exc.code == "http_409":
                payload = getattr(exc, "response_body", {}) or {}
                code = payload.get("error")
                result["error_code"] = code or exc.code
                result["error_message"] = str(
                    payload.get("message", ""))[:1024]
                return result
            result["status"] = status
            result["error_code"] = exc.code
            result["error_message"] = exc.message[:1024]
            return result
        if not isinstance(data, dict):
            result["error_code"] = SIGNER_MALFORMED_RESPONSE
            return result
        status = data.get("status")
        object_sha = data.get("signatureObjectSha256")
        if status == "completed":
            result["status"] = "completed"
        elif status in ("attach_failed", "failed"):
            result["status"] = status
            result["error_code"] = data.get("errorCode") or status
        elif status in ("object_persisted", "prepared", "attach_in_progress",
                        "attached"):
            result["status"] = status
        else:
            result["error_code"] = SIGNER_MALFORMED_RESPONSE
            return result
        if status != "failed" and not (
                isinstance(object_sha, str) and len(object_sha) == 64):
            result["error_code"] = SIGNER_MALFORMED_RESPONSE
            return result
        result["response"] = {
            "signingRequestId": data.get("signingRequestId"),
            "signatureObjectSha256": object_sha,
            "manifestSha256": data.get("manifestSha256"),
            "setDigest": data.get("setDigest"),
            "setDigestVersion": data.get("setDigestVersion"),
            "signedManifestUri": data.get("signedManifestUri"),
            "signedManifestSizeBytes": data.get("signedManifestSizeBytes"),
            "signerId": data.get("signerId"),
            "publicKeySha256": data.get("publicKeySha256"),
            "legacyAttachStatus": data.get("legacyAttachStatus"),
        }
        return result

    def fetch_signed_manifest(self, uri: str) -> bytes | None:
        """Fetch a fixed Signer-origin signed manifest by digest reference."""
        if not isinstance(uri, str) or not uri.startswith(
                "/v1/signed-manifests/"):
            return None
        digest = uri[len("/v1/signed-manifests/"):]
        if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
            return None
        url = f"{self._base}{uri}"
        req = urllib.request.Request(url, method="GET")
        req.add_header("Accept", "application/octet-stream")
        req.add_header("Authorization", f"Bearer {self._token}")
        opener = urllib.request.build_opener(_NoRedirectHandler())
        try:
            resp = opener.open(req, timeout=self._timeout)
            with resp:
                raw = resp.read(8 * 1024 * 1024 + 1)
        except (urllib.error.URLError, OSError):
            return None
        if len(raw) > 8 * 1024 * 1024:
            return None
        if hashlib.sha256(raw).hexdigest() != digest:
            return None
        return raw

    def _post_json(self, path: str, body: bytes, auth: bool = False) -> Any:
        if path != "/v1/sign-manifest":
            raise SignerError(
                "signer_client_bad_path",
                "invalid Signer POST endpoint"
            )

        url = f"{self._base}{path}"
        req = urllib.request.Request(url, method="POST", data=body)
        req.add_header("Content-Type", "application/json")
        req.add_header("Accept", "application/json")
        req.add_header("Content-Length", str(len(body)))
        req.add_header("User-Agent", "CRL-ControlPlane-Slice6-Signer/0.1")
        if auth:
            req.add_header("Authorization", f"Bearer {self._token}")

        opener = urllib.request.build_opener(_NoRedirectHandler())
        try:
            resp = opener.open(req, timeout=self._timeout)
            with resp:
                raw = resp.read(self._max_response_bytes + 1)
                if len(raw) > self._max_response_bytes:
                    raise SignerError(
                        SIGNER_RESPONSE_TOO_LARGE,
                        "Signer response exceeds size limit",
                    )
                return json.loads(raw.decode("utf-8"))
        except urllib.error.HTTPError as exc:
            body_raw: Any = {}
            try:
                body_raw = exc.read(self._max_response_bytes)
                parsed = json.loads(body_raw.decode("utf-8"))
                body_raw = parsed
            except Exception:
                pass
            code = _http_error_code(exc.code)
            err = SignerError(code, f"Signer HTTP {exc.code}")
            err.response_body = body_raw
            try:
                exc.close()
            except Exception:
                pass
            raise err
        except urllib.error.URLError as exc:
            reason = str(exc.reason) if exc.reason else "unknown"
            if "timed out" in reason.lower() or "timeout" in reason.lower():
                raise SignerError(SIGNER_TIMEOUT, "Signer request timed out")
            raise SignerError(
                SIGNER_NETWORK_ERROR,
                f"Signer network error: {reason[:200]}",
            )
        except (json.JSONDecodeError, UnicodeDecodeError):
            raise SignerError(
                SIGNER_MALFORMED_RESPONSE,
                "Signer response is not valid JSON",
            )
        except OSError as exc:
            if "timed out" in str(exc).lower():
                raise SignerError(SIGNER_TIMEOUT, "Signer request timed out")
            raise SignerError(
                SIGNER_NETWORK_ERROR,
                f"Signer network error: {str(exc)[:200]}",
            )


# ---------------------------------------------------------------------------
# HTTP error code mapping
# ---------------------------------------------------------------------------

def _http_error_code(status: int) -> str:
    if status == 400:
        return "http_400"
    if status == 401:
        return "http_401"
    if status == 403:
        return "http_403"
    if status == 422:
        return "http_422"
    if 500 <= status < 600:
        return "http_5xx"
    return f"http_{status}"
