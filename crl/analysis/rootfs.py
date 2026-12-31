"""Read-only OCI overlay. Archive paths are keys, never host filenames."""

import gzip
import hashlib
import io
import re
import tarfile
import zlib
from collections.abc import Iterator, Mapping
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory
from types import MappingProxyType

from .fetch import GZIP_LAYERS, TAR_LAYER, Image, Layer

MAX_EXPANDED_BYTES = 4 * 1024**3
MAX_ENTRIES = 200_000
MAX_PREFIX_BYTES = 65536
_BLOCK = 65536
_HEADER_LIMIT = 256 * 1024
_KINDS = {
    tarfile.REGTYPE: "file", tarfile.AREGTYPE: "file", tarfile.DIRTYPE: "directory",
    tarfile.SYMTYPE: "symlink", tarfile.LNKTYPE: "hardlink",
}


class RootfsError(Exception):
    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class Entry:
    kind: str
    size: int
    layer_digest: str
    _layer: int
    _offset: int


@dataclass(frozen=True, slots=True)
class Rootfs:
    entries: Mapping[str, Entry]
    _directory: Path
    staging_bytes: int = 0

    def read_bytes(self, name: str, limit: int) -> bytes:
        item = self.entries.get(name)
        if item is None or item.kind != "file":
            raise RootfsError("not_regular")
        if type(limit) is not int or limit < item.size:
            raise RootfsError("file_limit")
        try:
            with (self._directory / str(item._layer)).open("rb") as stream:
                stream.seek(item._offset)
                data = stream.read(item.size)
        except OSError:
            raise RootfsError("unavailable") from None
        if len(data) != item.size:
            raise RootfsError("unavailable")
        return data

    def sha256(self, name: str) -> str:
        item = self.entries.get(name)
        if item is None or item.kind != "file":
            raise RootfsError("not_regular")
        digest = hashlib.sha256()
        remaining = item.size
        try:
            with (self._directory / str(item._layer)).open("rb") as stream:
                stream.seek(item._offset)
                while remaining:
                    chunk = stream.read(min(_BLOCK, remaining))
                    if not chunk:
                        raise RootfsError("unavailable")
                    digest.update(chunk)
                    remaining -= len(chunk)
        except OSError:
            raise RootfsError("unavailable") from None
        return "sha256:" + digest.hexdigest()

    def read_prefix(self, name: str, limit: int) -> bytes:
        item = self.entries.get(name)
        if item is None or item.kind != "file":
            raise RootfsError("not_regular")
        if type(limit) is not int or not 0 < limit <= MAX_PREFIX_BYTES:
            raise RootfsError("invalid_limit")
        size = min(item.size, limit)
        try:
            with (self._directory / str(item._layer)).open("rb") as stream:
                stream.seek(item._offset)
                data = stream.read(size)
        except OSError:
            raise RootfsError("unavailable") from None
        if len(data) != size:
            raise RootfsError("unavailable")
        return data


def _expand(layer: Layer, path: Path, remaining: int) -> int:
    if layer.media_type not in (TAR_LAYER, *GZIP_LAYERS):
        raise RootfsError("unsupported_layer")
    with layer.path.open("rb") as source, path.open("xb") as out:
        if "sha256:" + hashlib.file_digest(source, "sha256").hexdigest() != layer.digest:
            raise RootfsError("digest_mismatch")
        source.seek(0)
        reader = (gzip.GzipFile(fileobj=source, mode="rb")
                  if layer.media_type in GZIP_LAYERS else nullcontext(source))
        with reader as stream:
            while chunk := stream.read(min(_BLOCK, remaining + 1)):
                remaining -= len(chunk)
                if remaining < 0:
                    raise RootfsError("expanded_limit")
                out.write(chunk)
        return out.tell()


class _Headers(io.BufferedReader):
    """Limit metadata reads, including extended headers consumed inside tarfile."""

    budget = _HEADER_LIMIT

    def read(self, size: int = -1) -> bytes:
        if size < 0 or size > self.budget:
            raise RootfsError("invalid_archive")
        self.budget -= size
        return super().read(size)


def _name(member: tarfile.TarInfo) -> str:
    name = member.name
    name = re.sub(r"^(?:[.]/)+", "", name)
    if name in ("", ".") and member.isdir() and member.name.startswith("."):
        return ""
    parts = name.split("/")
    if (len(name.encode("utf-8", "surrogatepass")) > 4096 or len(parts) > 64 or re.match(r"[A-Za-z]:", name)
            or re.search(r"[\\\x00-\x1f\x7f-\x9f\ud800-\udfff]", name)
            or any(p in ("", ".", "..") for p in parts)
            or any(p.startswith(".wh.") for p in parts[:-1])):
        raise RootfsError("invalid_path")
    return name


def _parents(name: str) -> Iterator[str]:
    while "/" in name:
        name = name.rpartition("/")[0]
        yield name


def _apply(entries: dict[str, Entry], changes: dict[str, Entry]) -> dict[str, Entry]:
    hidden = set()
    opaque = set()
    additions = {}
    for name, entry in changes.items():
        parent, _, leaf = name.rpartition("/")
        if not leaf.startswith(".wh."):
            if name:
                additions[name] = entry
            if entry.kind != "directory":
                hidden.add(name)
            continue
        target = leaf[4:]
        if entry.kind != "file" or entry.size or target in ("", ".", ".."):
            raise RootfsError("invalid_whiteout")
        if leaf == ".wh..wh..opq":
            opaque.add(parent)
        elif target.startswith(".wh."):
            raise RootfsError("invalid_whiteout")
        else:
            hidden.add(f"{parent}/{target}" if parent else target)

    # Evaluate masks against lower layers before installing any same-layer entries.
    masked = hidden | opaque
    merged = {} if "" in opaque else {
        name: item for name, item in entries.items()
        if name not in hidden and not any(p in masked for p in _parents(name))
    }
    merged.update(additions)
    for name in changes:
        for parent in _parents(name):
            if parent in merged and merged[parent].kind != "directory":
                raise RootfsError("invalid_parent")
    return merged


def _index(path: Path, size: int, number: int, digest: str, remaining: int) -> dict[str, Entry]:
    changes = {}
    with _Headers(io.FileIO(path, "r")) as source:
        with tarfile.open(fileobj=source, mode="r:") as archive:
            for member in archive:
                archive.members.clear()
                source.budget = _HEADER_LIMIT
                if len(changes) >= remaining:
                    raise RootfsError("entry_limit")
                name = _name(member)
                if name in changes:
                    raise RootfsError("duplicate_path")
                kind = _KINDS.get(member.type)
                if (member.ischr() and name.startswith("dev/")
                        and member.devmajor > 0 and member.devminor >= 0):
                    kind = "character_device"
                if not kind or member.issparse() or (kind != "file" and member.size):
                    raise RootfsError("unsupported_entry")
                if not 0 <= member.offset_data <= size or not 0 <= member.size <= size - member.offset_data:
                    raise RootfsError("invalid_archive")
                changes[name] = Entry(kind, member.size, digest, number, member.offset_data)
            end = archive.offset
        if size % 512 or size - end < 1024:
            raise RootfsError("invalid_archive")
        source.seek(end)
        while source.tell() < size:
            source.budget = _BLOCK
            padding = source.read(_BLOCK)
            if not padding or any(padding):
                raise RootfsError("invalid_archive")
    return changes


@contextmanager
def merged_rootfs(image: Image, *, workspace: Path | None = None, max_bytes: int = MAX_EXPANDED_BYTES,
                  max_entries: int = MAX_ENTRIES) -> Iterator[Rootfs]:
    """Consume verified layers inside fetch_image; all offsets expire on exit."""
    if any(type(v) is not int or v <= 0 for v in (max_bytes, max_entries)):
        raise RootfsError("invalid_limit")
    entries = {}
    with TemporaryDirectory(dir=workspace, prefix="crl-rootfs-") as tmp:
        directory = Path(tmp)
        try:
            for number, layer in enumerate(image.layers):
                path = directory / str(number)
                size = _expand(layer, path, max_bytes)
                max_bytes -= size
                changes = _index(path, size, number, layer.digest, max_entries)
                max_entries -= len(changes)
                entries = _apply(entries, changes)
        except (tarfile.TarError, gzip.BadGzipFile, EOFError, zlib.error, ValueError,
                OverflowError, RecursionError):
            raise RootfsError("invalid_archive") from None
        except OSError:
            raise RootfsError("workspace_error") from None
        yield Rootfs(MappingProxyType(entries), directory, max_bytes)
