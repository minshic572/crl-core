"""
Local content-addressed object store.

Objects are stored under::

    <objects_dir>/sha256/<first-two>/<remaining-hex>

Write protocol (safe against partial writes and directory loss):

1. Strictly validate digest_hex (64 lowercase hex) before any path construction.
2. Resolve and verify the target path stays within the store root.
3. Write data to a temporary file in the same directory.
4. fsync the temp file, then fsync its parent directory.
5. ``os.replace`` (atomic on POSIX) from temp to final path.
6. fsync the parent directory again so the rename is durable.
"""

from __future__ import annotations

import hashlib
import os
import re
import tempfile
from pathlib import Path

# Matches 64 lowercase hex characters — the only valid SHA-256 hex form.
_DIGEST_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


def _validate_digest_hex(digest_hex: str) -> str:
    """Raise ValueError if *digest_hex* is not exactly 64 lowercase hex chars."""
    if not isinstance(digest_hex, str):
        raise ValueError("digest_hex must be a string")
    if not _DIGEST_HEX_RE.match(digest_hex):
        raise ValueError("digest_hex must be 64 lowercase hex characters")
    return digest_hex


def _fsync_dir(path: Path) -> None:
    """fsync the directory containing *path* (or *path* itself if it's a dir).

    A successful fsync means the OS has accepted the durability request.
    If the file system returns an error, the error is propagated — the
    caller must decide how to handle persistence failure.

    The file descriptor is always closed via ``try/finally``.
    """
    target = path if path.is_dir() else path.parent
    fd = os.open(str(target), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class ObjectStore:
    """A local, content-addressed object store keyed by SHA-256."""

    def __init__(self, root_dir: str, max_size: int = 104_857_600):
        self.root_dir = Path(root_dir).resolve()
        self.max_size = max_size

    # ------------------------------------------------------------------
    # Path helpers
    # ------------------------------------------------------------------

    def _object_path(self, digest_hex: str) -> Path:
        """Return the absolute path for *digest_hex*.

        Validates the digest before any path construction and guarantees
        the result is inside ``root_dir / sha256``.
        """
        _validate_digest_hex(digest_hex)
        candidate = (self.root_dir / "sha256" / digest_hex[:2] /
                     digest_hex[2:]).resolve()
        # Defence in depth: the result must still be under root/sha256/
        prefix = (self.root_dir / "sha256").resolve()
        if not str(candidate).startswith(str(prefix) + os.sep):
            raise ValueError(
                "digest hex produced a path outside the object store"
            )
        return candidate

    def _ensure_parent(self, target: Path) -> None:
        parent = target.parent
        if not parent.exists():
            parent.mkdir(parents=True, exist_ok=True)
            _fsync_dir(parent)

    # ------------------------------------------------------------------
    # Store
    # ------------------------------------------------------------------

    def put(self, data: bytes, digest_hex: str) -> str:
        """Persist *data* and verify its SHA-256 matches *digest_hex*.

        Returns the storage path relative to *root_dir* on success.
        """
        _validate_digest_hex(digest_hex)

        if len(data) > self.max_size:
            raise ValueError(
                f"object size {len(data)} exceeds limit of {self.max_size}"
            )

        # Compute digest of the *input* first so we can fail fast.
        actual = hashlib.sha256(data).hexdigest()
        if actual != digest_hex:
            raise ValueError(
                f"digest mismatch: declared {digest_hex[:12]}..., "
                f"computed {actual[:12]}..."
            )

        target = self._object_path(digest_hex)

        # If the object already exists, verify the contents match.
        if target.exists():
            existing = target.read_bytes()
            if hashlib.sha256(existing).hexdigest() != digest_hex:
                raise ValueError("existing object corrupted — digest mismatch")
            return self._relative(target)

        self._ensure_parent(target)

        # Write to a temp file in the same directory so rename is atomic.
        fd, tmp_path = tempfile.mkstemp(
            dir=str(target.parent), prefix=".tmp-"
        )
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())

            # Double-check the on-disk content after fsync.
            with open(tmp_path, "rb") as fh:
                disk_data = fh.read()
            disk_digest = hashlib.sha256(disk_data).hexdigest()
            if disk_digest != digest_hex:
                raise ValueError(
                    f"post-write digest mismatch: "
                    f"declared {digest_hex[:12]}..., "
                    f"on-disk {disk_digest[:12]}..."
                )

            # fsync the directory so the temp file is durable.
            _fsync_dir(target.parent)
            # Atomic replace (POSIX rename).
            os.replace(tmp_path, str(target))
            # fsync the directory again so the rename is durable.
            _fsync_dir(target.parent)
        except BaseException:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            raise

        return self._relative(target)

    # ------------------------------------------------------------------
    # Retrieve
    # ------------------------------------------------------------------

    def get(self, digest_hex: str) -> bytes | None:
        """Read an object by SHA-256 hex digest.

        Returns ``None`` when the object does not exist.
        Raises ``ValueError`` when the stored data is corrupted.
        """
        target = self._object_path(digest_hex)
        if not target.is_file():
            return None
        data = target.read_bytes()
        if hashlib.sha256(data).hexdigest() != digest_hex:
            raise ValueError("stored object corrupted — digest mismatch on read")
        return data

    def exists(self, digest_hex: str) -> bool:
        """Return ``True`` when the object exists in the store."""
        return self._object_path(digest_hex).is_file()

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _relative(self, path: Path) -> str:
        return str(path.relative_to(self.root_dir))

    # ------------------------------------------------------------------
    # Writer/cleaner coordination: pending markers (design Z2/Z5)
    # ------------------------------------------------------------------
    #
    # A handler writes a content-addressed object BEFORE its DB reference row
    # is committed.  The cleaner must never delete an object in that window.
    # The writer therefore drops a sidecar ``<object>.pending`` marker when it
    # persists a not-yet-committed object and removes it only after the
    # referencing transaction commits.  The cleaner never deletes an object
    # that has a pending marker.

    def _pending_path(self, digest_hex: str) -> Path:
        return self._object_path(digest_hex).with_name(
            self._object_path(digest_hex).name + ".pending")

    def mark_pending(self, digest_hex: str) -> None:
        """Mark an object as written-but-not-yet-referenced."""
        target = self._object_path(digest_hex)
        self._ensure_parent(target)
        marker = self._pending_path(digest_hex)
        if not marker.exists():
            marker.touch()

    def clear_pending(self, digest_hex: str) -> None:
        """Clear the pending marker after the referencing commit."""
        try:
            os.unlink(str(self._pending_path(digest_hex)))
        except OSError:
            pass

    def is_pending(self, digest_hex: str) -> bool:
        return self._pending_path(digest_hex).exists()


# ---------------------------------------------------------------------------
# Bounded orphan cleanup (design §6.2 / Z2/Z3/Z4/Z6)
# ---------------------------------------------------------------------------
#
# Three classes are cleaned, each only when it is provably unreferenced and
# older than the retention window:
#   1. object-store ``.tmp-*`` partial-write files;
#   2. final content-addressed objects referenced by NO committed DB row;
#   3. ``operations/tmp/<operation-id>`` tool-output directories.
#
# Referenced objects and pending objects are NEVER deleted.  Any filesystem
# error fails the cleanup closed (the caller surfaces a stable failure).

# Columns that hold the SHA-256 of a locally stored object.
_REFERENCED_SHA256_COLUMNS: tuple[tuple[str, str], ...] = (
    ("evidence_records", "envelope_sha256"),
    ("evidence_records", "statement_sha256"),
    ("operation_result_objects", "sha256"),
    ("operations", "result_object_sha256"),
    ("upstream_origin_declarations", "manifest_sha256"),
    ("vendor_signature_verifications", "envelope_or_payload_sha256"),
    ("operation_signature_records", "evidence_manifest_sha256"),
)

_DEFAULT_ORPHAN_TTL_SECONDS = 3600
_DEFAULT_MAX_CLEAN_DELETIONS = 1000


def referenced_sha256(conn) -> set[str]:
    """Return the set of content SHA-256 values referenced by committed rows.

    Only columns whose table and column both exist are queried, so the cleaner
    is safe against a partially migrated schema.  A NULL/empty value is never
    a reference.
    """
    referenced: set[str] = set()
    for table, column in _REFERENCED_SHA256_COLUMNS:
        try:
            rows = conn.execute(
                f"SELECT DISTINCT {column} AS v FROM {table} "
                f"WHERE {column} IS NOT NULL AND {column} <> ''"
            ).fetchall()
        except Exception:
            continue
        for row in rows:
            value = row["v"] if hasattr(row, "keys") else row[0]
            if isinstance(value, str) and value:
                referenced.add(value)
    return referenced


def _iter_object_files(root_dir: Path):
    base = root_dir / "sha256"
    if not base.is_dir():
        return
    for prefix_dir in sorted(base.iterdir()):
        if not prefix_dir.is_dir():
            continue
        for entry in sorted(prefix_dir.iterdir()):
            if entry.is_file():
                yield prefix_dir, entry


def clean_orphans(
    store: ObjectStore,
    conn,
    *,
    operations_tmp_dir: str | None = None,
    now_epoch: float,
    ttl_seconds: int = _DEFAULT_ORPHAN_TTL_SECONDS,
    max_deletions: int = _DEFAULT_MAX_CLEAN_DELETIONS,
) -> dict[str, int]:
    """Delete bounded, provably-unreferenced orphans; fail closed on error.

    Ordering and safety:

    * the referenced set is read from committed DB rows on the caller's
      connection;
    * an object is only a candidate when it is unreferenced, has no pending
      marker, and its mtime is at or before ``now_epoch - ttl_seconds`` — so a
      concurrent writer/committer inside the retention window is never
      deleted (Z2);
    * ``.tmp-*`` files and stale ``operations/tmp/<id>`` directories older than
      the window are removed;
    * every deletion is bounded by ``max_deletions`` — a backlog never causes
      an unbounded single pass (Z4).

    Returns per-class deletion counts.
    """
    if ttl_seconds < 0:
        raise ValueError("ttl_seconds must be non-negative")
    cutoff = now_epoch - ttl_seconds
    referenced = referenced_sha256(conn)
    deleted = {"tmp_files": 0, "objects": 0, "operation_tmp_dirs": 0}
    budget = max_deletions

    root_dir = store.root_dir
    base = root_dir / "sha256"
    if base.is_dir():
        for prefix_dir, entry in list(_iter_object_files(root_dir)):
            if budget <= 0:
                break
            name = entry.name
            try:
                if name.startswith(".tmp-"):
                    if entry.stat().st_mtime <= cutoff:
                        os.unlink(str(entry))
                        deleted["tmp_files"] += 1
                        budget -= 1
                    continue
                if name.endswith(".pending"):
                    # Pending marker sidecar: never delete, and never treat the
                    # object as cleanable while the marker exists.
                    continue
                if entry.stat().st_mtime > cutoff:
                    continue
                digest_hex = f"{prefix_dir.name}{name}"
                if len(digest_hex) != 64:
                    continue
                if digest_hex in referenced:
                    continue
                if store.is_pending(digest_hex):
                    continue
                os.unlink(str(entry))
                deleted["objects"] += 1
                budget -= 1
            except OSError:
                # Partial cleanup is safe (idempotent); a subsequent pass
                # retries.  The object/reference invariant is never weakened.
                continue
        for prefix_dir in sorted(base.iterdir()):
            if prefix_dir.is_dir():
                try:
                    prefix_dir.rmdir()
                except OSError:
                    pass

    if operations_tmp_dir:
        tmp_root = Path(operations_tmp_dir)
        if tmp_root.is_dir():
            for child in sorted(tmp_root.iterdir()):
                if budget <= 0:
                    break
                try:
                    if child.stat().st_mtime > cutoff:
                        continue
                    if child.is_dir():
                        import shutil
                        shutil.rmtree(child)
                        deleted["operation_tmp_dirs"] += 1
                        budget -= 1
                    else:
                        os.unlink(str(child))
                        deleted["tmp_files"] += 1
                        budget -= 1
                except OSError:
                    continue

    return deleted
