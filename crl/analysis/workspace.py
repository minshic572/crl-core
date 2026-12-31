"""Single-owner, bounded image preparation for the POSIX Worker main thread."""

import fcntl
import os
import re
import shutil
import signal
import sqlite3
import stat
import threading
import time
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from pathlib import Path

from ..config_v2 import ValidatedConfigDocument
from ..config_v2_assembly import SecretResolver
from .fetch import MAX_DOWNLOAD_BYTES, MAX_LAYERS, Image, fetch_image
from .rootfs import MAX_ENTRIES, MAX_EXPANDED_BYTES, Rootfs, merged_rootfs

_RESERVE = 64 * 1024**2
_TOTAL = MAX_DOWNLOAD_BYTES + MAX_EXPANDED_BYTES


class WorkspaceError(Exception):
    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class Limits:
    download: int = MAX_DOWNLOAD_BYTES
    expanded: int = MAX_EXPANDED_BYTES
    total: int = _TOTAL
    entries: int = MAX_ENTRIES
    seconds: int = 300

    def __post_init__(self) -> None:
        for value, ceiling in ((self.download, MAX_DOWNLOAD_BYTES), (self.expanded, MAX_EXPANDED_BYTES),
                               (self.total, _TOTAL), (self.entries, MAX_ENTRIES), (self.seconds, 3600)):
            if type(value) is not int or not 0 < value <= ceiling:
                raise WorkspaceError("invalid_limits")


def _recover(directory: Path) -> None:
    for path in directory.iterdir():
        if not re.fullmatch(r"crl-(?:image|rootfs)-[a-z0-9_]{8}", path.name):
            continue
        info = path.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise WorkspaceError("unsafe_workspace")
        files = []
        tools = []
        for child in path.iterdir():
            if path.name.startswith("crl-rootfs-") and re.fullmatch("crl-tool-[a-z0-9_]{8}", child.name):
                tool = child.lstat()
                if (not stat.S_ISDIR(tool.st_mode) or tool.st_uid != os.geteuid()
                        or tool.st_mode & 0o077):
                    raise WorkspaceError("unsafe_workspace")
                tools.append(child)
                continue
            if (not re.fullmatch("0|[1-9][0-9]{0,2}", child.name)
                    or int(child.name) >= MAX_LAYERS or not stat.S_ISREG(child.lstat().st_mode)):
                raise WorkspaceError("unsafe_workspace")
            files.append(child)
        for child in tools:
            shutil.rmtree(child)
        for child in files:
            child.unlink()
        path.rmdir()


@contextmanager
def _slot(parent: Path) -> Iterator[Path]:
    directory = parent / ".crl-analysis"
    try:
        directory.mkdir(mode=0o700, exist_ok=True)
        info = directory.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077):
            raise WorkspaceError("unsafe_workspace")
        fd = os.open(directory / "lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    except OSError:
        raise WorkspaceError("workspace_error") from None
    try:
        lock = os.fstat(fd)
        if not stat.S_ISREG(lock.st_mode) or lock.st_nlink != 1 or lock.st_uid != os.geteuid():
            raise WorkspaceError("unsafe_workspace")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise WorkspaceError("busy") from None
        _recover(directory)
        try:
            yield directory
        finally:
            _recover(directory)
    except OSError:
        raise WorkspaceError("workspace_error") from None
    finally:
        os.close(fd)


class _Expired(BaseException):
    """Bypass transport retry and archive exception handlers."""


@contextmanager
def _deadline(seconds: float) -> Iterator[None]:
    if (threading.current_thread() is not threading.main_thread()
            or signal.getitimer(signal.ITIMER_REAL) != (0, 0)
            or signal.getsignal(signal.SIGALRM) != signal.SIG_DFL):
        raise WorkspaceError("timer_unavailable")

    def expire(*_args: object) -> None:
        raise _Expired

    end = time.monotonic() + seconds
    try:
        with ExitStack() as restore:
            previous = signal.signal(signal.SIGALRM, expire)
            restore.callback(signal.signal, signal.SIGALRM, previous)
            restore.callback(signal.setitimer, signal.ITIMER_REAL, 0)
            signal.setitimer(signal.ITIMER_REAL, seconds)
            yield
            if time.monotonic() >= end:
                raise _Expired
    except _Expired:
        raise WorkspaceError("timeout") from None


def _available(directory: Path, remaining: int) -> int:
    available = min(remaining, shutil.disk_usage(directory).free - _RESERVE)
    if available <= 0:
        raise WorkspaceError("space_limit")
    return available


@contextmanager
def prepare_image(conn: sqlite3.Connection, doc: ValidatedConfigDocument, resolver: SecretResolver,
                  *, workspace: Path, repository_uri: str, root_digest: str, platform: str | None,
                  limits: Limits = Limits()) -> Iterator[tuple[Image, Rootfs]]:
    """Keep cleanup outside the task timer and inside the exclusive slot."""
    with _slot(workspace) as directory, ExitStack() as stack, _deadline(limits.seconds):
        budget = _available(directory, limits.total)
        image = stack.enter_context(fetch_image(
            conn, doc, resolver, repository_uri=repository_uri, root_digest=root_digest,
            platform=platform, max_layer_bytes=limits.download, workspace=directory,
            max_download_bytes=min(budget, limits.download),
        ))
        remaining = budget - sum(layer.path.stat().st_size for layer in image.layers)
        expanded = min(limits.expanded, _available(directory, remaining))
        view = stack.enter_context(merged_rootfs(
            image, workspace=directory, max_bytes=expanded, max_entries=limits.entries,
        ))
        yield image, view
