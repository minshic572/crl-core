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
import sqlite3
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# Matches 64 lowercase hex characters — the only valid SHA-256 hex form.
_DIGEST_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


class BoundedObjectReadError(ValueError):
    """A bounded read stopped with a stable failure code."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


class ObjectReadTimeout(TimeoutError):
    """A bounded object read crossed its deadline."""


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

    def read_bounded(
        self,
        digest_hex: str,
        *,
        max_bytes: int,
        declared_size: int | None = None,
        deadline_at: float | None = None,
        clock: Any = None,
        chunk_size: int = 65_536,
    ) -> bytes:
        """Bounded, deadline-aware object read with pre-read stat checks."""
        if not isinstance(max_bytes, int) or isinstance(max_bytes, bool) \
                or max_bytes < 0:
            raise ValueError("max_bytes must be a non-negative integer")
        if declared_size is not None and (
                not isinstance(declared_size, int)
                or isinstance(declared_size, bool) or declared_size < 0):
            raise ValueError("declared_size must be a non-negative integer")
        if not isinstance(chunk_size, int) or isinstance(chunk_size, bool) \
                or chunk_size <= 0:
            raise ValueError("chunk_size must be a positive integer")
        now = clock if callable(clock) else time.monotonic

        def _check_deadline() -> None:
            if deadline_at is not None and now() >= deadline_at:
                raise ObjectReadTimeout()

        _validate_digest_hex(digest_hex)
        target = self._object_path(digest_hex)
        _check_deadline()
        if declared_size is not None and declared_size > max_bytes:
            raise BoundedObjectReadError("too_large")
        try:
            if not target.is_file():
                raise BoundedObjectReadError("missing")
            stat_result = target.stat()
        except FileNotFoundError:
            raise BoundedObjectReadError("missing") from None
        _check_deadline()
        if not target.is_file():
            raise BoundedObjectReadError("missing")
        if stat_result.st_size > max_bytes:
            raise BoundedObjectReadError("too_large")
        if declared_size is not None \
                and stat_result.st_size != declared_size:
            raise BoundedObjectReadError("mismatch")
        try:
            fd = os.open(str(target), os.O_RDONLY)
        except FileNotFoundError:
            raise BoundedObjectReadError("missing") from None
        hasher = hashlib.sha256()
        chunks: list[bytes] = []
        total = 0
        try:
            while True:
                _check_deadline()
                chunk = os.read(fd, chunk_size)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise BoundedObjectReadError("too_large")
                if declared_size is not None and total > declared_size:
                    raise BoundedObjectReadError("mismatch")
                hasher.update(chunk)
                chunks.append(chunk)
            _check_deadline()
        finally:
            try:
                os.close(fd)
            except OSError:
                pass
        if total > max_bytes:
            raise BoundedObjectReadError("too_large")
        if declared_size is not None and total != declared_size:
            raise BoundedObjectReadError("mismatch")
        if hasher.hexdigest() != digest_hex:
            raise BoundedObjectReadError("mismatch")
        return b"".join(chunks)

    def exists(self, digest_hex: str) -> bool:
        """Return ``True`` when the object exists in the store."""
        return self._object_path(digest_hex).is_file()

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _relative(self, path: Path) -> str:
        return str(path.relative_to(self.root_dir))

    # ------------------------------------------------------------------
    # Writer/cleaner coordination: DB write leases (design Z2/Z3)
    # ------------------------------------------------------------------
    #
    # A handler that persists a content-addressed object BEFORE committing its
    # referencing row MUST register a lease row (committed) before writing the
    # file and release it in the SAME transaction that commits the reference.
    # The cleaner then skips leased objects, so at any interleaving an in-flight
    # object is protected by either its live lease or its committed reference.
    # The lease helpers live at module level because they need the DB
    # connection; see ``object_lease_acquire`` / ``object_lease_release``.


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
# Provable safety (Z2):
#   * the cleaner holds the SQLite write lock (``BEGIN IMMEDIATE``) for the
#     whole reference-read + deletion pass, so no writer can commit a new
#     reference between the read and the unlink;
#   * it re-verifies every candidate against the committed references with a
#     fresh, strict query immediately before unlinking (a stale up-front
#     snapshot can never cause a referenced object to be deleted);
#   * it never deletes a leased object (an in-flight writer holds a lease until
#     its reference commit, which releases the lease atomically);
#   * any reference-read/lock/deletion failure aborts the pass fail-closed
#     (nothing further is deleted and the caller observes ``CleanupError``).

# Columns that hold the SHA-256 of a locally stored object.
_REFERENCED_SHA256_COLUMNS: tuple[tuple[str, str], ...] = (
    ("evidence_records", "envelope_sha256"),
    ("evidence_records", "statement_sha256"),
    ("operation_result_objects", "sha256"),
    ("operations", "result_object_sha256"),
    ("upstream_origin_declarations", "manifest_sha256"),
    ("vendor_signature_verifications", "envelope_or_payload_sha256"),
    ("operation_signature_records", "evidence_manifest_sha256"),
    ("signed_manifest_objects", "signature_object_sha256"),
)

_DEFAULT_ORPHAN_TTL_SECONDS = 3600
_DEFAULT_MAX_CLEAN_DELETIONS = 1000
_DEFAULT_LEASE_TTL_SECONDS = 6 * 3600


class CleanupError(Exception):
    """A bounded cleanup could not prove safety and stopped fail-closed."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


def referenced_sha256(conn) -> set[str]:
    """Return the set of content SHA-256 values referenced by committed rows.

    Strict and fail-closed: if any reference query fails (missing table,
    column or a database error), the set cannot be proven complete and
    ``CleanupError`` is raised.  A NULL/empty value is never a reference.
    """
    referenced: set[str] = set()
    for table, column in _REFERENCED_SHA256_COLUMNS:
        try:
            rows = conn.execute(
                f"SELECT DISTINCT {column} AS v FROM {table} "
                f"WHERE {column} IS NOT NULL AND {column} <> ''"
            ).fetchall()
        except Exception:
            raise CleanupError("cleanup_reference_read_failed") from None
        for row in rows:
            value = row["v"] if hasattr(row, "keys") else row[0]
            if isinstance(value, str) and value:
                referenced.add(value)
    return referenced


def _digest_is_referenced(conn, digest_hex: str) -> bool:
    """Fresh, strict single-digest reference check (fail-closed)."""
    for table, column in _REFERENCED_SHA256_COLUMNS:
        try:
            row = conn.execute(
                f"SELECT 1 FROM {table} WHERE {column} = ? LIMIT 1",
                (digest_hex,),
            ).fetchone()
        except Exception:
            raise CleanupError("cleanup_reference_read_failed") from None
        if row is not None:
            return True
    return False


def object_lease_acquire(
    conn, digest_hex: str, owner: str, *,
    now_epoch: float, ttl_seconds: int = _DEFAULT_LEASE_TTL_SECONDS,
) -> None:
    """Register a committed lease for an object about to be written.

    The caller MUST commit the enclosing transaction before writing the object
    file, so the lease is durable while the object is in flight.
    """
    _validate_digest_hex(digest_hex)
    if not isinstance(owner, str) or not (1 <= len(owner) <= 160):
        raise ValueError("owner must be a bounded string")
    if ttl_seconds < 0:
        raise ValueError("ttl_seconds must be non-negative")
    created = datetime.fromtimestamp(
        now_epoch, timezone.utc).isoformat()
    conn.execute(
        "INSERT INTO object_leases (sha256, owner, created_at, expires_at) "
        "VALUES (?, ?, ?, ?) ON CONFLICT(sha256) DO UPDATE SET "
        "owner = excluded.owner, created_at = excluded.created_at, "
        "expires_at = excluded.expires_at",
        (digest_hex, owner, created, float(now_epoch) + float(ttl_seconds)),
    )


def object_lease_release(conn, digest_hex: str, owner: str) -> bool:
    """Release a lease. Returns False when no matching lease existed.

    A False result in the reference-commit transaction means the lease was
    reclaimed (the object may already be gone) — the caller MUST fail closed
    and roll back rather than commit a possibly-dangling reference.
    """
    result = conn.execute(
        "DELETE FROM object_leases WHERE sha256 = ? AND owner = ?",
        (digest_hex, owner),
    )
    return result.rowcount == 1


def object_leases(conn) -> set[str]:
    """Return the set of currently leased object digests (fail-closed)."""
    try:
        rows = conn.execute("SELECT sha256 FROM object_leases").fetchall()
    except Exception:
        raise CleanupError("cleanup_lease_read_failed") from None
    return {(row["sha256"] if hasattr(row, "keys") else row[0]) for row in rows}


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

    Holds the SQLite write lock across the reference read and every deletion,
    re-checks each candidate immediately before unlinking, never deletes a
    leased or referenced object, and aborts (``CleanupError``) on any
    lock/reference/deletion failure.  ``max_deletions`` bounds one pass.

    Returns per-class deletion counts.
    """
    if ttl_seconds < 0:
        raise ValueError("ttl_seconds must be non-negative")
    if max_deletions < 0:
        raise ValueError("max_deletions must be non-negative")
    cutoff = now_epoch - ttl_seconds
    owns_tx = not conn.in_transaction
    if owns_tx:
        try:
            conn.execute("BEGIN IMMEDIATE")
        except sqlite3.Error:
            raise CleanupError("cleanup_lock_unavailable") from None
    try:
        referenced = referenced_sha256(conn)
        # Reclaim only leases that already expired: the matching writer can no
        # longer release them, so its reference commit fails closed and can
        # never produce a dangling reference.
        conn.execute(
            "DELETE FROM object_leases WHERE expires_at <= ?",
            (float(now_epoch),),
        )
        leased = object_leases(conn)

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
                    if entry.stat().st_mtime > cutoff:
                        continue
                except FileNotFoundError:
                    continue
                except OSError:
                    raise CleanupError("cleanup_delete_failed") from None
                digest_hex = f"{prefix_dir.name}{name}"
                if len(digest_hex) != 64:
                    continue
                if digest_hex in referenced or digest_hex in leased:
                    continue
                # Fresh, per-candidate check inside the write lock.
                if _digest_is_referenced(conn, digest_hex):
                    continue
                try:
                    os.unlink(str(entry))
                except FileNotFoundError:
                    continue
                except OSError:
                    raise CleanupError("cleanup_delete_failed") from None
                deleted["objects"] += 1
                budget -= 1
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
                    except FileNotFoundError:
                        continue
                    except OSError:
                        raise CleanupError("cleanup_delete_failed") from None

        if owns_tx:
            conn.commit()
        return deleted
    except BaseException:
        if owns_tx and conn.in_transaction:
            conn.rollback()
        raise
