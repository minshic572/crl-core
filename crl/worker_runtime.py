"""Worker runtime helpers: origin authority, env secrets, and file locks.

Extracted from :mod:`crl.worker`; behavior is unchanged.
"""

from __future__ import annotations

import fcntl
import os
from urllib.parse import urlsplit


def _origin_authority(origin: str) -> str:
    """Return the canonical ``host[:port]`` authority of a server-fixed origin."""
    parsed = urlsplit(origin)
    host = (parsed.hostname or "").lower()
    if ":" in host:
        host = f"[{host}]"
    if parsed.port is not None:
        host += f":{parsed.port}"
    return host


def _oci_repository_authority(repository_uri: str) -> str | None:
    """Return the lowercased authority of a canonical ``oci://`` Repository URI.

    The authority is exactly the server-fixed registry origin authority the
    v2 generic OCI factory binds into the Repository URI; it never comes from
    a request or an arbitrary URL.
    """
    if not isinstance(repository_uri, str):
        return None
    if not repository_uri.startswith("oci://"):
        return None
    rest = repository_uri[len("oci://"):]
    authority = rest.split("/", 1)[0]
    if not authority:
        return None
    return authority.lower()

class _EnvSecretResolver:
    """Resolve a server-configured secret selector from the process env.

    Selector names only ever reach this resolver; values stay in locals and
    are never logged, persisted or returned to a client.
    """

    def resolve(self, selector: str) -> str | None:
        if not selector:
            return None
        return os.environ.get(selector)


def _acquire_file_lock(lock_path: str) -> int | None:
    """Try to take an exclusive POSIX lock. Returns the fd, or None if held.

    The lock file persists across runs; ownership is the kernel's flock on the
    open file description, so a killed process releases it automatically and
    a stale file never blocks a new Worker (no unlink-based release, which
    would race a replacement inode).
    """
    try:
        fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o644)
    except OSError:
        return None
    try:
        os.fchmod(fd, 0o644)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        try:
            os.close(fd)
        except OSError:
            pass
        return None
    return fd


def _release_file_lock(lock_path: str, fd: int) -> None:
    """Release the POSIX lock. The lock file is intentionally never unlinked."""
    try:
        fcntl.flock(fd, fcntl.LOCK_UN)
    except OSError:
        pass
    try:
        os.close(fd)
    except OSError:
        pass
