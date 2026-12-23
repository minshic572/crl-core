"""
Independent Verifier client — Slice 4.

Calls the in-repo independent Verifier service (trust-services/verifier_service.py)
with a fixed Trust Policy.  Distinguishes:
- verified: HTTP 200, status='verified'
- rejected: HTTP 422, Trust Policy not satisfied
- execution_error: network error, timeout, 400, 401, 5xx, non-200 2xx,
  malformed response

No private key, no signer token, no Cosign CLI invocation.

The legacy ``/v1/verify`` surface is retained for compatibility; precise
per-evidence verification uses ``/v1/verify-evidence`` and must not add new
semantics to the legacy path.
"""

from __future__ import annotations

import http.client
import json
import re
import time
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import urlsplit

# ---------------------------------------------------------------------------
# Error codes
# ---------------------------------------------------------------------------

VERIFIER_VERIFIED = "verified"
VERIFIER_REJECTED = "rejected"
VERIFIER_EXECUTION_ERROR = "execution_error"

VERIFIER_BAD_REQUEST = "verifier_bad_request"
VERIFIER_UNAUTHORIZED = "verifier_unauthorized"
VERIFIER_TIMEOUT = "verifier_timeout"
VERIFIER_NETWORK_ERROR = "verifier_network_error"
VERIFIER_MALFORMED_RESPONSE = "verifier_malformed_response"
VERIFIER_RESPONSE_TOO_LARGE = "verifier_response_too_large"
VERIFIER_REDIRECT_REJECTED = "verifier_redirect_rejected"
VERIFIER_ORIGIN_MISMATCH = "verifier_origin_mismatch"
VERIFIER_IDENTITY_MISMATCH = "verifier_identity_mismatch"
VERIFIER_UNEXPECTED_STATUS = "verifier_unexpected_status"


# ---------------------------------------------------------------------------
# Redirect policy
# ---------------------------------------------------------------------------

class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse every 3xx so the authenticated request never leaves the
    configured Verifier Origin (including same-Origin redirects)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


# ---------------------------------------------------------------------------
# Verifier client
# ---------------------------------------------------------------------------

class VerifierClient:
    """HTTP client for the independent Trust Policy Verifier."""

    def __init__(
        self,
        verifier_url: str,
        verifier_token: str,
        timeout_seconds: int = 30,
        max_response_bytes: int = 65536,
    ):
        """Initialize the Verifier client.

        Args:
            verifier_url: Base URL of the Verifier service (e.g. http://localhost:4961).
            verifier_token: CRL_VERIFIER_TOKEN for Bearer auth.
            timeout_seconds: HTTP timeout per request.
            max_response_bytes: Maximum response body size.
        """
        self._base = verifier_url.rstrip("/")
        self._token = verifier_token
        self._timeout = timeout_seconds
        self._max_response_bytes = max_response_bytes
        parsed = urlsplit(verifier_url)
        if (
            parsed.scheme not in ("http", "https")
            or not parsed.netloc
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
        ):
            raise ValueError(
                "verifier_url must be an http(s) origin without userinfo, "
                "query or fragment"
            )
        self._origin = f"{parsed.scheme}://{parsed.netloc}"
        self._opener = urllib.request.build_opener(_NoRedirectHandler())

    # ------------------------------------------------------------------
    # Health check
    # ------------------------------------------------------------------

    def healthz(self) -> tuple[bool, str | None]:
        """GET /healthz — check Verifier availability and trust policy.

        Returns (ok, trust_policy_digest | None).
        """
        try:
            data = self._get_json("/healthz", auth=False)
            if isinstance(data, dict) and data.get("status") == "ok":
                tp_digest = data.get("trustPolicyDigest")
                return True, tp_digest if isinstance(tp_digest, str) else None
            return False, None
        except VerifierError:
            return False, None

    # ------------------------------------------------------------------
    # Verify
    # ------------------------------------------------------------------

    def verify(self, image_ref: str) -> dict[str, Any]:
        """POST /v1/verify — verify an artifact against the fixed Trust Policy.

        Args:
            image_ref: OCI reference like 'harbor.crl:5080/repo/path@sha256:<hex>'

        Returns:
            {
                'status': 'verified' | 'rejected' | 'execution_error',
                'error_code': str | None,
                'error_message': str | None,
                'trust_policy_digest': str | None,
                'details': { ... }  # sanitized Verifier response
            }
        """
        result: dict[str, Any] = {
            "status": VERIFIER_EXECUTION_ERROR,
            "error_code": None,
            "error_message": None,
            "trust_policy_digest": None,
            "details": {},
        }

        # Validate imageRef shape.
        if not _validate_image_ref(image_ref):
            result["error_code"] = VERIFIER_BAD_REQUEST
            result["error_message"] = "imageRef does not match required pattern"
            return result

        request_body = json.dumps({"imageRef": image_ref}).encode("utf-8")

        try:
            http_status, data = self._post_json("/v1/verify", request_body, auth=True)
        except VerifierError as exc:
            result["error_code"] = exc.code
            result["error_message"] = exc.message[:1024]
            if exc.code == "http_422":
                result["status"] = VERIFIER_REJECTED
                # Try to extract trust_policy_digest from error response.
                if isinstance(exc.response_body, dict):
                    result["trust_policy_digest"] = exc.response_body.get(
                        "trustPolicyDigest"
                    )
                    result["details"] = _sanitize_details(exc.response_body)
            elif exc.code == "http_400":
                result["status"] = VERIFIER_EXECUTION_ERROR
                result["error_code"] = VERIFIER_BAD_REQUEST
            elif exc.code == "http_401":
                result["status"] = VERIFIER_EXECUTION_ERROR
                result["error_code"] = VERIFIER_UNAUTHORIZED
            else:
                result["status"] = VERIFIER_EXECUTION_ERROR
            return result

        if http_status != 200:
            result["status"] = VERIFIER_EXECUTION_ERROR
            result["error_code"] = VERIFIER_UNEXPECTED_STATUS
            result["error_message"] = (
                f"Verifier returned HTTP {http_status}, expected 200"
            )
            return result

        if not isinstance(data, dict):
            result["status"] = VERIFIER_EXECUTION_ERROR
            result["error_code"] = VERIFIER_MALFORMED_RESPONSE
            result["error_message"] = "Verifier response is not a JSON object"
            return result

        verifier_status = data.get("status")
        tp_digest = data.get("trustPolicyDigest")
        result["trust_policy_digest"] = tp_digest if isinstance(tp_digest, str) else None

        if verifier_status == "verified":
            response_ref = data.get("imageRef")
            if not isinstance(response_ref, str) or response_ref != image_ref:
                result["status"] = VERIFIER_EXECUTION_ERROR
                result["error_code"] = VERIFIER_IDENTITY_MISMATCH
                result["error_message"] = (
                    "Verifier verified imageRef does not match request"
                )
                return result
            result["status"] = VERIFIER_VERIFIED
            result["details"] = _sanitize_details(data)
        else:
            result["status"] = VERIFIER_REJECTED
            result["details"] = _sanitize_details(data)

        return result

    # ------------------------------------------------------------------
    # HTTP helpers
    # ------------------------------------------------------------------

    def _request_origin(self, url: str) -> str | None:
        parsed = urlsplit(url)
        if not parsed.scheme or not parsed.netloc:
            return None
        return f"{parsed.scheme}://{parsed.netloc}"

    def _check_request_origin(self, url: str) -> None:
        if self._request_origin(url) != self._origin:
            raise VerifierError(
                VERIFIER_ORIGIN_MISMATCH,
                "Verifier request URL origin does not match configured origin",
            )

    def _check_response_origin(self, resp) -> None:
        if self._request_origin(resp.geturl()) != self._origin:
            raise VerifierError(
                VERIFIER_ORIGIN_MISMATCH,
                "Verifier response origin does not match configured origin",
            )

    def _read_body(self, resp) -> bytes:
        raw = resp.read(self._max_response_bytes + 1)
        if len(raw) > self._max_response_bytes:
            raise VerifierError(
                VERIFIER_RESPONSE_TOO_LARGE,
                "Verifier response exceeds size limit",
            )
        return raw

    def _read_json_response(self, resp) -> Any:
        with resp:
            self._check_response_origin(resp)
            return json.loads(self._read_body(resp).decode("utf-8"))

    def _read_post_json_response(self, resp) -> tuple[int, Any]:
        with resp:
            self._check_response_origin(resp)
            status = resp.status
            if status != 200:
                return status, None
            return status, json.loads(self._read_body(resp).decode("utf-8"))

    def _get_json(self, path: str, auth: bool = False) -> Any:
        url = f"{self._base}{path}"
        self._check_request_origin(url)
        req = urllib.request.Request(url, method="GET")
        req.add_header("Accept", "application/json")
        req.add_header("User-Agent", "CRL-ControlPlane-Slice4-Verifier/0.1")
        if auth:
            req.add_header("Authorization", f"Bearer {self._token}")

        try:
            resp = self._opener.open(req, timeout=self._timeout)
            return self._read_json_response(resp)
        except urllib.error.HTTPError as exc:
            try:
                body = exc.read(self._max_response_bytes)
                parsed = json.loads(body.decode("utf-8"))
            except Exception:
                parsed = {}
            code = _http_error_code(exc.code)
            err = VerifierError(code, f"Verifier HTTP {exc.code}")
            err.response_body = parsed
            try:
                exc.close()
            except Exception:
                pass
            raise err
        except urllib.error.URLError as exc:
            reason = str(exc.reason) if exc.reason else "unknown"
            if "timed out" in reason.lower() or "timeout" in reason.lower():
                raise VerifierError(VERIFIER_TIMEOUT, "Verifier request timed out")
            raise VerifierError(VERIFIER_NETWORK_ERROR, f"Verifier network error: {reason[:200]}")
        except (json.JSONDecodeError, UnicodeDecodeError):
            raise VerifierError(
                VERIFIER_MALFORMED_RESPONSE,
                "Verifier response is not valid JSON",
            )
        except (http.client.IncompleteRead, http.client.HTTPException):
            raise VerifierError(
                VERIFIER_MALFORMED_RESPONSE,
                "Verifier response was incomplete",
            ) from None
        except OSError as exc:
            if "timed out" in str(exc).lower():
                raise VerifierError(VERIFIER_TIMEOUT, "Verifier request timed out")
            raise VerifierError(VERIFIER_NETWORK_ERROR, f"Verifier network error: {str(exc)[:200]}")

    def _post_json(self, path: str, body: bytes, auth: bool = False) -> tuple[int, Any]:
        url = f"{self._base}{path}"
        self._check_request_origin(url)
        req = urllib.request.Request(url, method="POST", data=body)
        req.add_header("Content-Type", "application/json")
        req.add_header("Accept", "application/json")
        req.add_header("Content-Length", str(len(body)))
        req.add_header("User-Agent", "CRL-ControlPlane-Slice4-Verifier/0.1")
        if auth:
            req.add_header("Authorization", f"Bearer {self._token}")

        try:
            resp = self._opener.open(req, timeout=self._timeout)
            return self._read_post_json_response(resp)
        except urllib.error.HTTPError as exc:
            try:
                body_raw = exc.read(self._max_response_bytes)
                parsed = json.loads(body_raw.decode("utf-8"))
            except Exception:
                parsed = {}
            code = _http_error_code(exc.code)
            err = VerifierError(code, f"Verifier HTTP {exc.code}")
            err.response_body = parsed
            try:
                exc.close()
            except Exception:
                pass
            raise err
        except urllib.error.URLError as exc:
            reason = str(exc.reason) if exc.reason else "unknown"
            if "timed out" in reason.lower() or "timeout" in reason.lower():
                raise VerifierError(VERIFIER_TIMEOUT, "Verifier request timed out")
            raise VerifierError(VERIFIER_NETWORK_ERROR, f"Verifier network error: {reason[:200]}")
        except (json.JSONDecodeError, UnicodeDecodeError):
            raise VerifierError(
                VERIFIER_MALFORMED_RESPONSE,
                "Verifier response is not valid JSON",
            )
        except (http.client.IncompleteRead, http.client.HTTPException):
            raise VerifierError(
                VERIFIER_MALFORMED_RESPONSE,
                "Verifier response was incomplete",
            ) from None
        except OSError as exc:
            if "timed out" in str(exc).lower():
                raise VerifierError(VERIFIER_TIMEOUT, "Verifier request timed out")
            raise VerifierError(VERIFIER_NETWORK_ERROR, f"Verifier network error: {str(exc)[:200]}")

    def verify_evidence(
        self,
        request: dict[str, Any],
        *,
        expected_basis: dict[str, str],
        expected_statement_sha256: str | None = None,
    ) -> dict[str, Any]:
        """POST /v1/verify-evidence and enforce the full acceptance rule."""
        result: dict[str, Any] = {
            "status": VERIFIER_EXECUTION_ERROR,
            "error_code": None,
            "error_message": None,
            "receipt": {},
            "trust": {},
        }
        try:
            status, data = self._post_json(
                "/v1/verify-evidence",
                json.dumps(
                    request, sort_keys=True, separators=(",", ":"),
                    ensure_ascii=False,
                ).encode("utf-8"),
                auth=True,
            )
        except VerifierError as exc:
            result["error_code"] = exc.code
            result["error_message"] = "precise verification request failed"
            return result

        if status != 200:
            result["error_code"] = _http_error_code(status)
            result["error_message"] = f"Verifier HTTP {status}"
            return result
        if not isinstance(data, dict):
            result["error_code"] = VERIFIER_MALFORMED_RESPONSE
            return result

        receipt_status = data.get("status")
        if receipt_status not in (VERIFIER_VERIFIED, VERIFIER_REJECTED):
            result["error_code"] = VERIFIER_MALFORMED_RESPONSE
            return result

        obj = request.get("object", {})
        statement = request.get("statement", {})
        subject = request.get("subject", {})
        receipt_obj = data.get("object", {})
        trust = data.get("trust", {})
        error = data.get("error")

        mismatch = False
        if data.get("requestId") != request.get("requestId"):
            mismatch = True
        if data.get("binding") != "bound_full":
            mismatch = True
        if not isinstance(receipt_obj, dict):
            mismatch = True
        else:
            for key in ("sha256", "sizeBytes", "mediaType"):
                if receipt_obj.get(key) != obj.get(key):
                    mismatch = True
            expected_statement = statement.get("sha256")
            if expected_statement is None:
                expected_statement = expected_statement_sha256
            if expected_statement is None:
                if not is_sha256_hex(receipt_obj.get("statementSha256")):
                    mismatch = True
            elif receipt_obj.get("statementSha256") != expected_statement:
                mismatch = True
            if receipt_obj.get("predicateType") != statement.get("predicateType"):
                mismatch = True
            if receipt_obj.get("subject") != subject:
                mismatch = True
            requested_manifest = request.get("manifest")
            if requested_manifest is not None:
                receipt_manifest = receipt_obj.get("manifest")
                if not isinstance(receipt_manifest, dict):
                    mismatch = True
                else:
                    for key in ("sha256", "setDigest", "setDigestVersion"):
                        if receipt_manifest.get(key) != requested_manifest.get(key):
                            mismatch = True
        if mismatch:
            result["error_code"] = VERIFIER_IDENTITY_MISMATCH
            return result

        if not isinstance(trust, dict):
            result["error_code"] = VERIFIER_MALFORMED_RESPONSE
            return result
        for key in (
            "precisePolicyDigest", "signerId", "publicKeySha256",
            "trustAnchorDigest",
        ):
            if trust.get(key) != expected_basis.get(key):
                result["error_code"] = VERIFIER_IDENTITY_MISMATCH
                return result

        if receipt_status == VERIFIER_VERIFIED:
            if error is not None:
                result["error_code"] = VERIFIER_MALFORMED_RESPONSE
                return result
        else:
            code = error.get("code") if isinstance(error, dict) else None
            if code not in ("signature_not_trusted", "no_signature"):
                result["error_code"] = VERIFIER_MALFORMED_RESPONSE
                return result

        result["status"] = receipt_status
        result["receipt"] = {
            "requestId": data.get("requestId"),
            "status": receipt_status,
            "binding": data.get("binding"),
            "object": {
                "sha256": receipt_obj.get("sha256"),
                "sizeBytes": receipt_obj.get("sizeBytes"),
                "mediaType": receipt_obj.get("mediaType"),
                "statementSha256": receipt_obj.get("statementSha256"),
                "predicateType": receipt_obj.get("predicateType"),
                "subject": receipt_obj.get("subject"),
                "manifest": receipt_obj.get("manifest"),
            },
            "error": error,
        }
        result["trust"] = {
            "precisePolicyDigest": trust.get("precisePolicyDigest"),
            "signerId": trust.get("signerId"),
            "publicKeySha256": trust.get("publicKeySha256"),
            "trustAnchorDigest": trust.get("trustAnchorDigest"),
        }
        return result


# ---------------------------------------------------------------------------
# Verifier error
# ---------------------------------------------------------------------------

class VerifierError(Exception):
    """Verifier call error with stable code."""

    def __init__(self, code: str, message: str):
        self.code = code
        self.message = message
        self.response_body: Any = None
        super().__init__(message)


# ---------------------------------------------------------------------------
# Precise per-evidence bundle verification
# ---------------------------------------------------------------------------

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


def is_sha256_hex(value: Any) -> bool:
    return isinstance(value, str) and bool(_SHA256_HEX_RE.fullmatch(value))


def _verify_evidence_declared() -> None:
    """Marker kept for import-closure tests."""


# ---------------------------------------------------------------------------
# Image ref validation
# ---------------------------------------------------------------------------

_IMAGE_REF_RE = re.compile(r"^[a-zA-Z0-9._:-]+/[a-zA-Z0-9._/-]+@sha256:[0-9a-f]{64}$")


def _validate_image_ref(image_ref: str) -> bool:
    """Validate imageRef matches Verifier's expected pattern."""
    if not isinstance(image_ref, str):
        return False
    return bool(_IMAGE_REF_RE.fullmatch(image_ref))


# ---------------------------------------------------------------------------
# Sanitize details (no stderr, no commands, no token, no traceback)
# ---------------------------------------------------------------------------

def _sanitize_details(data: dict[str, Any]) -> dict[str, Any]:
    """Extract only safe fields for details_json storage."""
    safe: dict[str, Any] = {}

    if "status" in data:
        safe["status"] = data["status"]
    if "imageRef" in data:
        safe["imageRef"] = data["imageRef"]
    if "signatureCount" in data:
        safe["signatureCount"] = data["signatureCount"]
    if "trustPolicyDigest" in data:
        safe["trustPolicyDigest"] = data["trustPolicyDigest"]
    if "attestations" in data:
        atts = data["attestations"]
        if isinstance(atts, list):
            safe_attestations = []
            for a in atts:
                if isinstance(a, dict):
                    safe_attestations.append({
                        "name": a.get("name"),
                        "predicateType": a.get("predicateType"),
                        "count": a.get("count"),
                    })
            safe["attestations"] = safe_attestations

    return safe


def _http_error_code(status: int) -> str:
    if 300 <= status < 400:
        return VERIFIER_REDIRECT_REJECTED
    if status == 400:
        return "http_400"
    if status == 401:
        return "http_401"
    if status == 422:
        return "http_422"
    if 500 <= status < 600:
        return "http_5xx"
    return f"http_{status}"
