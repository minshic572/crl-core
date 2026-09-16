"""
Gitea Dispatch Client — bounded Workflow Dispatch for Slice 5 Worker.

POST /api/v1/repos/{owner}/{repo}/actions/workflows/{workflow_id}/dispatches

No user-supplied URL, owner, repo, workflow, ref, or headers.
Authorization token only from GITEA_DISPATCH_TOKEN environment.
"""

from __future__ import annotations

import json
import ssl
import urllib.error
import urllib.request
from typing import Any


# ---------------------------------------------------------------------------
# Error codes
# ---------------------------------------------------------------------------

DISPATCH_DISPATCHED = "dispatched"
DISPATCH_CAPABILITY_MISSING = "capability_missing"
DISPATCH_REJECTED = "rejected"
DISPATCH_EXECUTION_ERROR = "execution_error"

# ---------------------------------------------------------------------------
# HTTP error mapping
# ---------------------------------------------------------------------------


def _map_http_status(status: int, body: bytes) -> tuple[str, str | None]:
    """Map HTTP status to dispatch status and optional error code."""
    # 200/201/202/204 = success.
    if status in (200, 201, 202, 204):
        return DISPATCH_DISPATCHED, None

    # 404/405 may indicate capability missing.
    if status in (404, 405):
        return DISPATCH_CAPABILITY_MISSING, "gitea_endpoint_capability_missing"

    # 401/403 = rejected.
    if status in (401, 403):
        return DISPATCH_REJECTED, "gitea_dispatch_auth_rejected"

    # 400/422 = rejected.
    if status in (400, 422):
        return DISPATCH_REJECTED, "gitea_dispatch_bad_request"

    # Timeout/5xx/others = execution_error.
    return DISPATCH_EXECUTION_ERROR, f"gitea_dispatch_http_{status}"


# ---------------------------------------------------------------------------
# Gitea Dispatch Client
# ---------------------------------------------------------------------------


class GiteaDispatchError(Exception):
    """Controlled dispatch failure with stable code."""

    def __init__(self, code: str, message: str, status: str | None = None):
        self.code = code
        self.message = message
        self.status = status
        super().__init__(message)


class GiteaDispatchClient:
    """Bounded HTTP client for Gitea Workflow Dispatch."""

    def __init__(
        self,
        gitea_base_url: str,
        dispatch_token: str,
        timeout_seconds: int = 30,
    ):
        self._base = gitea_base_url.rstrip("/")
        self._token = dispatch_token
        self._timeout = timeout_seconds

    def dispatch(
        self,
        owner: str,
        repo: str,
        workflow_file: str,
        ref: str,
        inputs: dict[str, str],
    ) -> dict[str, Any]:
        """Dispatch a Gitea Actions workflow.

        Args:
            owner: Repository owner.
            repo: Repository name.
            workflow_file: The workflow file name (e.g., 'security-toolchain-test.yml').
            ref: Branch or tag ref (e.g., 'main').
            inputs: Workflow dispatch inputs dict.

        Returns:
            {
                'status': 'dispatched' | 'capability_missing' | 'rejected' | 'execution_error',
                'error_code': str | None,
                'external_run_id': str | None,
                'external_url': str | None,
                'response_summary': dict,
            }
        """
        result: dict[str, Any] = {
            "status": DISPATCH_EXECUTION_ERROR,
            "error_code": None,
            "external_run_id": None,
            "external_url": None,
            "response_summary": {},
        }

        # Workflow file URL-encoded (Gitea expects the file name, not the ID).
        # Prepend ".gitea/workflows/" — Gitea resolves by file path.
        # Actually, Gitea API uses the numeric workflow ID or the
        # file path. We pass the file path per Gitea docs.
        from urllib.parse import quote
        workflow_encoded = quote(workflow_file, safe="")
        url = (
            f"{self._base}/api/v1/repos/{quote(owner, safe='')}"
            f"/{quote(repo, safe='')}/actions/workflows/"
            f"{workflow_encoded}/dispatches"
        )

        body = json.dumps({
            "ref": ref,
            "inputs": inputs,
        }).encode("utf-8")

        if len(body) > 16384:
            raise GiteaDispatchError(
                "dispatch_body_too_large",
                "dispatch request body exceeds 16 KiB limit",
            )

        req = urllib.request.Request(url, method="POST", data=body)
        req.add_header("Content-Type", "application/json")
        req.add_header("Accept", "application/json")
        req.add_header("Authorization", f"token {self._token}")
        req.add_header("User-Agent", "CRL-ControlPlane-Slice5-Dispatch/0.1")
        req.add_header("Content-Length", str(len(body)))

        # No redirect handler — urllib default follows redirects, but with
        # Gitea dispatch this should not happen. We explicitly reject
        # redirects via a custom handler.

        class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                try:
                    fp.close()
                except Exception:
                    pass
                raise GiteaDispatchError(
                    "redirect_rejected",
                    f"Gitea dispatch redirected to {newurl} — rejected",
                )

        opener = urllib.request.build_opener(
            NoRedirectHandler(),
            urllib.request.HTTPHandler(),
            urllib.request.HTTPSHandler(context=ssl.create_default_context()),
        )

        try:
            resp = opener.open(req, timeout=self._timeout)
            with resp:
                raw = resp.read(65536 + 1)
                if len(raw) > 65536:
                    raise GiteaDispatchError(
                        "response_too_large",
                        "dispatch response exceeds 64 KiB limit",
                    )
                try:
                    parsed = json.loads(raw.decode("utf-8"))
                except (json.JSONDecodeError, UnicodeDecodeError):
                    parsed = {}
                result["status"] = DISPATCH_DISPATCHED
                result["response_summary"] = _sanitize_dispatch_response(parsed)
                result["external_run_id"] = _safe_str(parsed.get("id"))
                result["external_url"] = _safe_str(parsed.get("html_url"))
                return result

        except urllib.error.HTTPError as exc:
            try:
                raw = exc.read(65536)
                try:
                    parsed = json.loads(raw.decode("utf-8"))
                except Exception:
                    parsed = {}
            except Exception:
                parsed = {}
            try:
                exc.close()
            except Exception:
                pass
            status, err_code = _map_http_status(exc.code, raw)
            result["status"] = status
            result["error_code"] = err_code
            result["response_summary"] = _sanitize_dispatch_response(parsed)
            return result

        except urllib.error.URLError as exc:
            reason = str(exc.reason) if exc.reason else "unknown"
            result["status"] = DISPATCH_EXECUTION_ERROR
            if "timed out" in reason.lower():
                result["error_code"] = "gitea_dispatch_timeout"
            elif "redirect" in reason.lower():
                result["error_code"] = "redirect_rejected"
            else:
                result["error_code"] = "gitea_dispatch_network_error"
            return result

        except OSError as exc:
            result["status"] = DISPATCH_EXECUTION_ERROR
            result["error_code"] = "gitea_dispatch_os_error"
            return result


def _sanitize_dispatch_response(parsed: Any) -> dict[str, Any]:
    """Extract only safe fields from a dispatch response."""
    if not isinstance(parsed, dict):
        return {}
    safe: dict[str, Any] = {}
    for key in ("id", "html_url", "run_number", "event", "status", "conclusion"):
        if key in parsed:
            val = parsed[key]
            if isinstance(val, (str, int, float, type(None))):
                safe[key] = val
    return safe


def _safe_str(val: Any) -> str | None:
    """Return val as string if it passes basic safety checks."""
    if val is None:
        return None
    if isinstance(val, (int, float)):
        return str(val)
    if isinstance(val, str):
        if len(val) > 2048:
            return None
        for ch in val:
            if ord(ch) < 0x20 and ch not in (" ", "\t"):
                return None
        return val
    return None
