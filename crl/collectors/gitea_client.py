"""
Gitea 1.24.7 HTTP client — paginated, bounded, capability-gated.

Uses the shared BoundedHTTPTransport.  Never accesses the network
directly — all requests go through the transport layer.

The Workflow Run endpoint is capability-gated: only a reviewed ``404``
from ``GET /api/v1/repos/{owner}/{repo}/actions/runs`` marks the
capability missing.  ``403``/``401`` are permission/credential
failures and propagate as :class:`TransportError` — they are never a
missing capability (P1 design §5.2, remediation of audit P1-4).

Path segments are percent-encoded individually.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import quote

from ..http_transport import (
    BoundedHTTPTransport,
    TransportError,
    PAGINATION_LIMIT_EXCEEDED,
    UNEXPECTED_JSON_SHAPE,
)


# ---------------------------------------------------------------------------
# Client
# ---------------------------------------------------------------------------

class GiteaClient:
    """Read-only Gitea API client for a single repository target."""

    def __init__(
        self,
        transport: BoundedHTTPTransport,
        base_url: str,
        owner: str,
        repository: str,
        page_size: int = 50,
        max_pages: int = 100,
        max_attempts: int = 3,
        retry_base_seconds: int = 1,
        retry_max_seconds: int = 30,
        legacy_capability_404: bool = False,
    ):
        self._transport = transport
        self._base = base_url.rstrip("/")
        self.owner = owner
        self.repository = repository
        self.page_size = page_size
        self.max_pages = max_pages
        self.max_attempts = max_attempts
        self.retry_base_seconds = retry_base_seconds
        self.retry_max_seconds = retry_max_seconds
        self._legacy_capability_404 = legacy_capability_404

        # Capability flags.
        self._workflow_runs_available: bool | None = None

    @property
    def target_key(self) -> str:
        return f"gitea:{self.owner}/{self.repository}"

    @property
    def full_name(self) -> str:
        return f"{self.owner}/{self.repository}"

    def _url(self, path: str) -> str:
        """Build a full URL from an API path."""
        return f"{self._base}{path}"

    def _get(self, path: str) -> Any:
        """Fetch a single JSON response."""
        return self._transport.get_json(
            self._url(path),
            max_attempts=self.max_attempts,
            retry_base_seconds=self.retry_base_seconds,
            retry_max_seconds=self.retry_max_seconds,
        )

    def _paginate(self, path_fmt: str, page_param: str = "page",
                  limit_param: str = "limit",
                  capability_probe: bool = False) -> list[dict[str, Any]]:
        """Paginate through a list endpoint.

        Returns the concatenated list of items from all pages.
        Raises TransportError on pagination limit exceeded or shape errors.

        ``capability_probe`` is the reviewed workflow-run capability gate: only
        the FIRST HTTP attempt of the FIRST logical page may prove the endpoint
        absent.  A 404 after a retry, after an accepted page, or on a later page
        is a real failure and propagates.
        """
        all_items: list[dict[str, Any]] = []
        for page_num in range(1, self.max_pages + 1):
            encoded_owner = quote(self.owner, safe="")
            encoded_repo = quote(self.repository, safe="")
            path = path_fmt.format(owner=encoded_owner, repo=encoded_repo)
            sep = "&" if "?" in path else "?"
            full_path = f"{path}{sep}{page_param}={page_num}&{limit_param}={self.page_size}"

            try:
                data = self._get(full_path)
            except TransportError as exc:
                if capability_probe and exc.code == "http_404":
                    # Legacy v1 keeps the baseline tolerant behavior: any
                    # workflow-run 404 (after a retry or on a later page) is a
                    # missing capability.  v2 source sync is stricter below.
                    if self._legacy_capability_404:
                        self._workflow_runs_available = False
                        return []
                    if (
                        page_num == 1
                        and not all_items
                        and getattr(exc, "attempts", None) == 1
                    ):
                        self._workflow_runs_available = False
                        return []
                raise

            if not isinstance(data, list):
                raise TransportError(
                    UNEXPECTED_JSON_SHAPE,
                    f"expected JSON array for page {page_num}, "
                    f"got {type(data).__name__}",
                )

            all_items.extend(data)

            # End conditions: empty page or short page.
            if len(data) == 0:
                break
            if len(data) < self.page_size:
                break
        else:
            # Reached max_pages — could be more data.
            raise TransportError(
                PAGINATION_LIMIT_EXCEEDED,
                f"reached max_pages={self.max_pages} for "
                f"{self.full_name}",
            )

        return all_items

    # ------------------------------------------------------------------
    # Repository
    # ------------------------------------------------------------------

    def get_repository(self) -> dict[str, Any]:
        """Fetch repository metadata.

        GET /api/v1/repos/{owner}/{repo}
        """
        encoded_owner = quote(self.owner, safe="")
        encoded_repo = quote(self.repository, safe="")
        data = self._get(f"/api/v1/repos/{encoded_owner}/{encoded_repo}")
        if not isinstance(data, dict):
            raise TransportError(
                UNEXPECTED_JSON_SHAPE,
                "repository response must be a JSON object",
            )
        return data

    # ------------------------------------------------------------------
    # Commits
    # ------------------------------------------------------------------

    def get_archive(self, commit: str) -> bytes:
        if not re.fullmatch(r"[0-9a-f]{40}(?:[0-9a-f]{24})?", commit):
            raise ValueError("invalid commit")
        owner = quote(self.owner, safe="")
        repo = quote(self.repository, safe="")
        return self._transport.get_bytes(self._url(f"/api/v1/repos/{owner}/{repo}/archive/{commit}.zip"))

    def get_commits(self) -> list[dict[str, Any]]:
        """Fetch recent commits.

        GET /api/v1/repos/{owner}/{repo}/commits
        """
        fmt = "/api/v1/repos/{owner}/{repo}/commits"
        return self._paginate(fmt, page_param="page", limit_param="limit")

    # ------------------------------------------------------------------
    # Workflow runs (capability-gated)
    # ------------------------------------------------------------------

    def get_workflow_runs(self) -> list[dict[str, Any]]:
        """Fetch workflow runs — capability-gated.

        GET /api/v1/repos/{owner}/{repo}/actions/runs
        """
        if self._workflow_runs_available is False:
            return []

        encoded_owner = quote(self.owner, safe="")
        encoded_repo = quote(self.repository, safe="")
        fmt = f"/api/v1/repos/{encoded_owner}/{encoded_repo}/actions/runs"
        # Only the first HTTP attempt of the first logical page may latch the
        # capability as missing.  401/403 and every later/retried 404 propagate
        # as real failures (audit P1-4 remediation, source-sync S4).
        return self._paginate(
            fmt, page_param="page", limit_param="limit",
            capability_probe=True,
        )

    @property
    def workflow_runs_capability_missing(self) -> bool:
        return self._workflow_runs_available is False
