"""
Scan platform resolution for multi-platform OCI images.

Trivy/Syft select a *single* child manifest when scanning an OCI image index;
by default they pick the platform matching the tool's own runtime architecture.
On a daemon-less worker this means an image whose index has no child matching
the runtime fails irrecoverably (e.g. ``no child with platform linux/amd64``).

This module resolves the child platform from Harbor's read-only REST API
(``artifact ... ?with_references=true``) and returns the platform that should
be forced via ``--image-src remote --platform <os>/<arch>``.

Selection policy:
  1. Prefer the child matching the worker runtime ``(os, arch)``.
  2. Otherwise, when exactly one valid child exists, use it.
  3. Otherwise return ``None`` (ambiguous or no platform info); callers then
     scan with the tool's default platform, which reproduces the historic
     behaviour and only ever fails loudly for a genuinely mismatched image.

Resolution is fail-safe: any transport/config error returns ``None`` so the old
scan path is preserved; successful resolution only ever narrows the target.
"""
from __future__ import annotations

import platform as _platform_mod
import re

from ..http_transport import BoundedHTTPTransport

_PLATFORM_RE = re.compile(
    r"^(linux|darwin|windows)"
    r"/(amd64|arm64|arm/v7|386|ppc64le|s390x|riscv64)$"
)


def runtime_platform() -> tuple[str, str]:
    """Return (os, arch) of the Worker process.

    Normalises the platform.machine() value into the names Trivy/Syft and OCI
    use (``amd64``/``arm64``).  Defaults to ``linux`` when the OS cannot be
    determined.
    """
    sysname = _platform_mod.system().lower()
    os_name = sysname if sysname in {"linux", "darwin", "windows"} else "linux"
    machine = _platform_mod.machine().lower()
    arch_map = {
        "amd64": "amd64", "x86_64": "amd64",
        "arm64": "arm64", "aarch64": "arm64",
        "386": "386", "i386": "386", "i686": "386",
        "armv7l": "arm/v7", "armv7": "arm/v7",
    }
    arch = arch_map.get(machine, machine)
    return os_name, arch


def child_platforms(references: list[dict]) -> list[tuple[str, str]]:
    """Extract valid (os, architecture) pairs from Harbor child references.

    Entries with unknown or missing os/architecture, or with a platform that is
    not on the supported allowlist, are ignored.  Only strict ``<os>/<arch>``
    values are retained.
    """
    out: list[tuple[str, str]] = []
    for ref in references:
        if not isinstance(ref, dict):
            continue
        plat = ref.get("platform") or {}
        if not isinstance(plat, dict):
            continue
        os_val = plat.get("os")
        arch_val = plat.get("architecture")
        if not isinstance(os_val, str) or not isinstance(arch_val, str):
            continue
        value = f"{os_val}/{arch_val}"
        if _PLATFORM_RE.fullmatch(value):
            out.append((os_val, arch_val))
    return out


def select_platform(
    references: list[dict],
    runtime_os: str,
    runtime_arch: str,
) -> str | None:
    """Pick the child platform to scan (see module docstring for policy)."""
    candidates = child_platforms(references)
    if not candidates:
        return None
    for os_val, arch_val in candidates:
        if os_val == runtime_os and arch_val == runtime_arch:
            return f"{os_val}/{arch_val}"
    if len(candidates) == 1:
        os_val, arch_val = candidates[0]
        return f"{os_val}/{arch_val}"
    return None


def _split_repository_path(repository_uri: str) -> tuple[str, str]:
    """Split a repository URI into (project, repository).

    Accepts forms like ``oci://harbor.crl:5080/cyber-resilience/dashboard``.
    Only the first path segment is treated as the project; the remainder (single
    segment) is the repository. Nested (multi-segment) repositories are not
    supported by the Harbor REST path encoding here.
    """
    raw = repository_uri
    if "://" in raw:
        raw = raw.split("://", 1)[1]
    if "/" in raw:
        _authority, _, path = raw.partition("/")
    else:
        path = raw
    path = path.strip("/")
    if "/" in path:
        project, _, repository = path.partition("/")
    else:
        project, repository = path, path
    return project, repository


def resolve_scan_platform(
    repository_uri: str,
    digest_hex: str,
    *,
    harbor_base_url: str,
    harbor_username: str,
    harbor_password: str,
    timeout_seconds: float = 20.0,
    max_response_bytes: int = 4 * 1024 * 1024,
) -> str | None:
    """Resolve the ``<os>/<arch>`` platform to scan for an image index.

    Returns ``None`` when no supported platform can be determined (single image
    manifest, no children, missing credentials, ambiguous, or transport error).
    The caller then uses the tool's default scan platform.
    """
    if not harbor_username or not harbor_password:
        return None

    project, repository = _split_repository_path(repository_uri)
    if not project or not repository:
        return None

    from ..collectors.harbor_client import HarborClient

    try:
        transport = BoundedHTTPTransport(
            timeout_seconds=timeout_seconds,
            max_response_bytes=max_response_bytes,
        )
        transport.authorize_harbor(harbor_username, harbor_password)
        client = HarborClient(
            transport=transport,
            base_url=harbor_base_url,
            project=project,
            repository=repository,
        )
        references = client.get_artifact_references(digest_hex)
    except Exception:
        # Fail-safe: preserve the previous (default-platform) scan behaviour.
        return None

    os_name, arch_val = runtime_platform()
    return select_platform(references, os_name, arch_val)


def resolve_scan_platform_status(
    repository_uri: str,
    digest_hex: str,
    *,
    harbor_base_url: str,
    harbor_username: str,
    harbor_password: str,
    timeout_seconds: float = 20.0,
    max_response_bytes: int = 4 * 1024 * 1024,
) -> tuple[str | None, str]:
    """Resolve the scan platform and classify the resolution outcome.

    Returns ``(platform, status)`` where status is one of:

    - ``unique``    — exactly one child platform (runtime match or sole child);
    - ``single``    — single-manifest image (no child platforms);
    - ``unresolved``— transport/auth/config failure (fail-safe, scan with the
                      tool default);
    - ``ambiguous`` — multiple child platforms and no runtime match — the
                      caller MUST NOT pick one arbitrarily (batch coordinator
                      blocks such items).

    ``platform`` is only non-None for ``unique``.
    """
    if not harbor_username or not harbor_password:
        return None, "unresolved"

    project, repository = _split_repository_path(repository_uri)
    if not project or not repository:
        return None, "unresolved"

    from ..collectors.harbor_client import HarborClient

    try:
        transport = BoundedHTTPTransport(
            timeout_seconds=timeout_seconds,
            max_response_bytes=max_response_bytes,
        )
        transport.authorize_harbor(harbor_username, harbor_password)
        client = HarborClient(
            transport=transport,
            base_url=harbor_base_url,
            project=project,
            repository=repository,
        )
        references = client.get_artifact_references(digest_hex)
    except Exception:
        return None, "unresolved"

    candidates = child_platforms(references)
    if not references:
        return None, "single"
    if not candidates:
        return None, "unresolved"

    os_name, arch_val = runtime_platform()
    for os_v, arch_v in candidates:
        if os_v == os_name and arch_v == arch_val:
            return f"{os_v}/{arch_v}", "unique"
    if len(candidates) == 1:
        os_v, arch_v = candidates[0]
        return f"{os_v}/{arch_v}", "unique"
    return None, "ambiguous"