"""
Harbor 2.15 HTTP client — paginated, bounded, read-only.

Uses the shared BoundedHTTPTransport.  API prefix: /api/v2.0.

No Harbor internal database access, no registry filesystem access.
Accessories are fetched per-artifact by digest.
"""

from __future__ import annotations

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

class HarborClient:
    """Read-only Harbor API client for a single project/repository target."""

    def __init__(
        self,
        transport: BoundedHTTPTransport,
        base_url: str,
        project: str,
        repository: str,
        web_url: str = "",
        page_size: int = 50,
        max_pages: int = 100,
        max_attempts: int = 3,
        retry_base_seconds: int = 1,
        retry_max_seconds: int = 30,
    ):
        self._transport = transport
        self._base = base_url.rstrip("/")
        self.project = project
        self.repository = repository
        self.web_url = web_url
        self.page_size = page_size
        self.max_pages = max_pages
        self.max_attempts = max_attempts
        self.retry_base_seconds = retry_base_seconds
        self.retry_max_seconds = retry_max_seconds

    @property
    def target_key(self) -> str:
        return f"harbor:{self.project}/{self.repository}"

    @property
    def repository_name(self) -> str:
        return f"{self.project}/{self.repository}"

    def _encode_repository(self, repository: str) -> str:
        """Double-encode a repository name for use in a Harbor API path.

        Harbor's ``{repository_name}`` path segment must be URL double-encoded
        when it contains a '/' (the router decodes the path once, turning a
        single ``%2F`` back into a literal '/' and so failing route matching).
        ``library/wolfi-python`` must therefore be sent as
        ``library%252Fwolfi-python``.  Names without '/' are unchanged.
        """
        return quote(quote(repository, safe=""), safe="")

    def _url(self, path: str) -> str:
        return f"{self._base}{path}"

    def _get(self, path: str) -> Any:
        return self._transport.get_json(
            self._url(path),
            max_attempts=self.max_attempts,
            retry_base_seconds=self.retry_base_seconds,
            retry_max_seconds=self.retry_max_seconds,
        )

    def _paginate(self, path_fmt: str, **kwargs: str) -> list[dict[str, Any]]:
        """Paginate through a list endpoint.

        page_size and page are sent as query params.
        """
        all_items: list[dict[str, Any]] = []
        for page_num in range(1, self.max_pages + 1):
            path = path_fmt.format(**kwargs)
            sep = "&" if "?" in path else "?"
            full_path = f"{path}{sep}page={page_num}&page_size={self.page_size}"

            data = self._get(full_path)

            if not isinstance(data, list):
                raise TransportError(
                    UNEXPECTED_JSON_SHAPE,
                    f"expected JSON array for page {page_num}, "
                    f"got {type(data).__name__}",
                )

            all_items.extend(data)

            if len(data) == 0:
                break
            if len(data) < self.page_size:
                break
        else:
            raise TransportError(
                PAGINATION_LIMIT_EXCEEDED,
                f"reached max_pages={self.max_pages} for "
                f"{self.project}/{self.repository}",
            )

        return all_items

    # ------------------------------------------------------------------
    # Project
    # ------------------------------------------------------------------

    def get_project(self) -> dict[str, Any]:
        """Fetch project metadata.

        GET /api/v2.0/projects/{project}
        """
        encoded = quote(self.project, safe="")
        data = self._get(f"/api/v2.0/projects/{encoded}")
        if not isinstance(data, dict):
            raise TransportError(
                UNEXPECTED_JSON_SHAPE,
                "project response must be a JSON object",
            )
        return data

    # ------------------------------------------------------------------
    # Repositories (used for existence validation)
    # ------------------------------------------------------------------

    def get_repositories(self) -> list[dict[str, Any]]:
        """List repositories in the project.

        GET /api/v2.0/projects/{project}/repositories
        """
        encoded = quote(self.project, safe="")
        fmt = f"/api/v2.0/projects/{encoded}/repositories"
        return self._paginate(fmt)

    # ------------------------------------------------------------------
    # Artifacts
    # ------------------------------------------------------------------

    def get_artifacts(self) -> list[dict[str, Any]]:
        """List artifacts in the repository.

        GET /api/v2.0/projects/{project}/repositories/{repository}/artifacts
        with_scan_overview=true&with_tag=true&with_accessory=false
        """
        encoded_project = quote(self.project, safe="")
        encoded_repo = self._encode_repository(self.repository)
        fmt = (f"/api/v2.0/projects/{encoded_project}/repositories/"
               f"{encoded_repo}/artifacts"
               f"?with_scan_overview=true&with_tag=true&with_accessory=false")
        return self._paginate(fmt)

    # ------------------------------------------------------------------
    # Accessories (per artifact by digest)
    # ------------------------------------------------------------------

    def get_artifact_references(self, digest_hex: str) -> list[dict[str, Any]]:
        """Return the child references (OCI index platforms) for an artifact.

        GET /api/v2.0/projects/{project}/repositories/{repository}/artifacts/{digest}
            ?with_references=true

        For an OCI image index this returns one entry per child manifest, each
        carrying ``child_digest`` and ``platform.{os,architecture}``.  For a
        single image manifest (or an artifact without children) the list is
        empty.  A missing ``references`` field on the response is treated the
        same as an empty list.

        Raises ``TransportError`` for a non-JSON or non-object response.
        The endpoint is part of Harbor's read-only REST API (no registry
        filesystem or internal database access).
        """
        encoded_project = quote(self.project, safe="")
        encoded_repo = self._encode_repository(self.repository)
        encoded_digest = quote(f"sha256:{digest_hex}", safe="")
        path = (f"/api/v2.0/projects/{encoded_project}/repositories/"
                f"{encoded_repo}/artifacts/{encoded_digest}?with_references=true")
        data = self._get(path)
        if not isinstance(data, dict):
            raise TransportError(
                UNEXPECTED_JSON_SHAPE,
                "artifact detail response must be a JSON object",
            )
        refs = data.get("references")
        if refs is None:
            return []
        if not isinstance(refs, list):
            raise TransportError(
                UNEXPECTED_JSON_SHAPE,
                "artifact 'references' must be a list",
            )
        return refs

    def get_accessories(self, digest_hex: str) -> list[dict[str, Any]]:
        """List accessories for a specific artifact digest.

        GET /api/v2.0/projects/{project}/repositories/{repository}/artifacts/{digest}/accessories
        """
        encoded_project = quote(self.project, safe="")
        encoded_repo = self._encode_repository(self.repository)
        encoded_digest = quote(f"sha256:{digest_hex}", safe="")
        fmt = (f"/api/v2.0/projects/{encoded_project}/repositories/"
               f"{encoded_repo}/artifacts/{encoded_digest}/accessories")
        try:
            return self._paginate(fmt)
        except TransportError as exc:
            # 404 for accessories is non-fatal.
            if exc.code == "http_404":
                return []
            raise


# ---------------------------------------------------------------------------
# Inventory client — Phase G1 (read-only Project/Repository inventory)
# ---------------------------------------------------------------------------

class HarborInventoryClient:
    """Read-only Harbor API client for the global Project/Repository inventory.

    Collects the full Project list and, per project, its Repository list.
    Uses the same bounded transport as ``HarborClient`` — no new network
    capabilities, no unbound endpoints, no headers beyond the whitelist.

    Pagination completeness relies on the response ``X-Total-Count`` header
    (exposed by ``get_json_and_whitelisted_headers``) in addition to the
    short-page heuristic, so that an authoritative empty snapshot can be
    distinguished from a truncated/failed one.
    """

    def __init__(
        self,
        transport: BoundedHTTPTransport,
        base_url: str,
        origin: str,
        page_size: int = 50,
        max_pages: int = 100,
        max_attempts: int = 3,
        retry_base_seconds: int = 1,
        retry_max_seconds: int = 30,
        max_projects: int = 1000,
        max_repositories_per_project: int = 1000,
    ):
        self._transport = transport
        self._base = base_url.rstrip("/")
        self._origin = origin
        self.page_size = page_size
        self.max_pages = max_pages
        self.max_attempts = max_attempts
        self.retry_base_seconds = retry_base_seconds
        self.retry_max_seconds = retry_max_seconds
        self.max_projects = max_projects
        self.max_repositories_per_project = max_repositories_per_project

    @property
    def target_key(self) -> str:
        return "harbor:inventory"

    def _get_with_headers(self, path: str) -> tuple[Any, dict[str, str]]:
        return self._transport.get_json_and_whitelisted_headers(
            f"{self._base}{path}",
            max_attempts=self.max_attempts,
            retry_base_seconds=self.retry_base_seconds,
            retry_max_seconds=self.retry_max_seconds,
        )

    @staticmethod
    def _collect_paginated(
        fetch_page: Any,
        *,
        page_size: int,
        max_pages: int,
        max_items: int,
        subject: str,
    ) -> tuple[list[dict[str, Any]], bool]:
        """Collect a paginated Harbor list with shared completeness proof.

        ``fetch_page(page_num)`` returns ``(data, headers)``; hard failures
        (non-list page or a total beyond ``max_items``) raise
        ``TransportError`` from the caller's shape handling.

        Completeness rules (design §8.2 / remediation G1-R2):
        - every page must carry a valid, non-negative ``X-Total-Count``;
        - any page missing/invalid/changing that header, or whose accumulated
          count cannot be proven exact, permanently downgrades the scope to
          ``authoritative=False`` — later pages cannot restore it;
        - only a ``200 []`` response with a valid ``X-Total-Count: 0`` makes
          an empty snapshot authoritative;
        - reaching ``max_pages`` is a non-authoritative truncated snapshot.
        """
        items: list[dict[str, Any]] = []
        seen_total: int | None = None
        degraded = False

        for page_num in range(1, max_pages + 1):
            data, headers = fetch_page(page_num)

            if not isinstance(data, list):
                raise TransportError(
                    UNEXPECTED_JSON_SHAPE,
                    f"expected JSON array for {subject} page {page_num}, "
                    f"got {type(data).__name__}",
                )

            total_raw = headers.get("X-Total-Count")
            total: int | None = None
            if total_raw is not None:
                try:
                    total = int(total_raw)
                except (TypeError, ValueError):
                    total = None
                if total is not None and total < 0:
                    total = None
            if total is None:
                # Missing or invalid header on any page — permanent downgrade.
                degraded = True
            else:
                if total > max_items:
                    raise TransportError(
                        PAGINATION_LIMIT_EXCEEDED,
                        f"{subject} X-Total-Count {total} exceeds "
                        f"max_items={max_items}",
                    )
                if seen_total is None:
                    seen_total = total
                elif total != seen_total:
                    degraded = True

            items.extend(data)

            if len(items) > max_items:
                raise TransportError(
                    PAGINATION_LIMIT_EXCEEDED,
                    f"{subject} exceeded max_items={max_items}",
                )

            if len(data) == 0:
                break
            if seen_total is not None and len(items) >= seen_total:
                break
            if len(data) < page_size:
                break
        else:
            # Hit max_pages with more data possible — truncated snapshot.
            degraded = True

        if seen_total is not None and len(items) != seen_total:
            degraded = True
        if seen_total is None:
            degraded = True

        return items, not degraded

    def collect_projects(self) -> tuple[list[dict[str, Any]], bool]:
        """Fetch the Project list, returning ``(items, authoritative)``.

        Hard failures (non-list page, or a total count exceeding
        ``max_projects``) raise ``TransportError``.  Completeness anomalies —
        missing/inconsistent ``X-Total-Count``, reaching ``max_pages``, or an
        accumulated count that cannot be proven exact — downgrade the
        snapshot to ``authoritative=False`` while still returning the partial
        items for an incremental (warned) upsert.
        """
        page_size = self.page_size
        max_pages = self.max_pages
        max_items = self.max_projects

        def fetch(page_num: int) -> tuple[Any, dict[str, str]]:
            path = (f"/api/v2.0/projects"
                    f"?page={page_num}&page_size={page_size}")
            data, headers = self._get_with_headers(path)
            if not isinstance(data, list):
                raise TransportError(
                    UNEXPECTED_JSON_SHAPE,
                    f"expected JSON array for projects page {page_num}, "
                    f"got {type(data).__name__}",
                )
            if any(not isinstance(item, dict) for item in data):
                raise TransportError(
                    UNEXPECTED_JSON_SHAPE,
                    f"projects page {page_num} must be an array of objects",
                )
            return data, headers

        return self._collect_paginated(
            fetch,
            page_size=page_size,
            max_pages=max_pages,
            max_items=max_items,
            subject="projects",
        )

    def collect_repositories(
        self, project_name: str,
    ) -> tuple[list[dict[str, Any]], bool]:
        """Fetch the Repository list for one project.

        Returns ``(items, authoritative)`` with the same completeness
        semantics as ``collect_projects``.  Hard failures raise
        ``TransportError``; completeness anomalies downgrade to
        non-authoritative partial output.
        """
        encoded = quote(project_name, safe="")
        page_size = self.page_size
        max_pages = self.max_pages
        max_items = self.max_repositories_per_project
        subject = f"project '{project_name}' repositories"

        def fetch(page_num: int) -> tuple[Any, dict[str, str]]:
            path = (f"/api/v2.0/projects/{encoded}/repositories"
                    f"?page={page_num}&page_size={page_size}")
            data, headers = self._get_with_headers(path)
            if not isinstance(data, list):
                raise TransportError(
                    UNEXPECTED_JSON_SHAPE,
                    f"expected JSON array for {subject} page {page_num}, "
                    f"got {type(data).__name__}",
                )
            if any(not isinstance(item, dict) for item in data):
                raise TransportError(
                    UNEXPECTED_JSON_SHAPE,
                    f"{subject} page {page_num} must be an array of objects",
                )
            return data, headers

        return self._collect_paginated(
            fetch,
            page_size=page_size,
            max_pages=max_pages,
            max_items=max_items,
            subject=subject,
        )
