"""
SQLite database connection management and migration.

Uses WAL mode, foreign keys, and busy timeout for safe concurrent access.
All SQL queries are parameterized — no string concatenation of user input.

Migration safety (W2, crl-core minimal baseline):
- crl-core is initialised from an EMPTY database.  There is deliberately no
  upgrade path from the archived CRL lineage (design §3.6, D-12): a database
  that already carries migrations outside this baseline is refused at startup.
- Already-applied migrations have their checksum verified against the current
  file content.  A checksum mismatch refuses startup.
- Each new migration and its schema_migrations record are committed in a
  single transaction.
- There is no rebuild/backfill hook mechanism: the old
  ``register_backfill_hook`` + lazy ``crl.imports`` wiring is intentionally
  not carried over (design §3.6).
- Timestamps use UTC RFC 3339 format.
"""

from __future__ import annotations

import hashlib
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Generator

# In-memory marker used in tests — no real database file written.
_MEMORY = ":memory:"


def _read_migration(path: str) -> str:
    """Read a migration file from the migrations directory."""
    migrations_dir = Path(__file__).resolve().parent.parent / "migrations"
    filepath = migrations_dir / path
    with open(filepath, "r", encoding="utf-8") as fh:
        return fh.read()


def _migration_checksum(sql: str) -> str:
    """SHA-256 hex digest of a migration's SQL text."""
    return hashlib.sha256(sql.encode("utf-8")).hexdigest()


def _utcnow() -> str:
    """Return current UTC time as an RFC 3339 string."""
    return datetime.now(timezone.utc).isoformat()


def _ensure_data_dir(db_path: str) -> None:
    """Create the parent directory for the database if it doesn't exist."""
    if db_path == _MEMORY:
        return
    parent = Path(db_path).parent
    if not parent.exists():
        parent.mkdir(parents=True, exist_ok=True)


# ---------------------------------------------------------------------------
# Connection management
# ---------------------------------------------------------------------------

def connect(db_path: str) -> sqlite3.Connection:
    """Open a SQLite connection with safe defaults.

    Enables WAL journal mode, foreign key enforcement, and a 5-second
    busy timeout so concurrent readers don't immediately fail with
    SQLITE_BUSY.
    """
    _ensure_data_dir(db_path)

    conn = sqlite3.connect(db_path, check_same_thread=False)
    try:
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA busy_timeout = 5000")
    except BaseException:
        conn.close()
        raise
    return conn


@contextmanager
def open_connection(db_path: str) -> Generator[sqlite3.Connection, None, None]:
    """Context manager that opens a connection and closes it on exit.

    Usage::

        with open_connection(cfg.db_path) as conn:
            with conn:   # transaction boundary
                do_work(conn)
    """
    conn = connect(db_path)
    try:
        yield conn
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Migration engine
# ---------------------------------------------------------------------------

def _ensure_migrations_table(conn: sqlite3.Connection) -> None:
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS schema_migrations (
            version     INTEGER PRIMARY KEY,
            name        TEXT    NOT NULL,
            checksum    TEXT    NOT NULL,
            applied_at  TEXT    NOT NULL
        )
        """
    )


# The single ordered crl-core baseline.  Any database whose schema_migrations
# contains a name outside this list belongs to a different CRL lineage and is
# refused (fail-closed) rather than silently migrated.
def _migrations() -> list[tuple[int, str, str]]:
    return [
        (1, "001_crl_core_baseline_v2",
         _read_migration("001_crl_core_baseline_v2.sql")),
        (2, "002_application_identity",
         _read_migration("002_application_identity.sql")),
        (3, "003_scope_repository_status",
         _read_migration("003_scope_repository_status.sql")),
        (4, "004_operations_management",
         _read_migration("004_operations_management.sql")),
        (5, "005_per_evidence_verification",
         _read_migration("005_per_evidence_verification.sql")),
        (6, "006_application_analysis_file_index",
         _read_migration("006_application_analysis_file_index.sql")),
        (7, "007_application_analysis_operation",
         _read_migration("007_application_analysis_operation.sql")),
    ]


def migrate(conn: sqlite3.Connection) -> list[str]:
    """Run pending migrations in order from an empty database.

    For already-applied migrations, the stored checksum is compared against
    the current file content; a mismatch refuses startup.  A database that
    already carries migrations outside this baseline is refused — crl-core has
    no upgrade path from the archived lineage.

    Each new migration runs inside a single transaction together with its
    ``schema_migrations`` record so a crash cannot leave the database in a
    half-applied state.

    Returns the list of migration names that were applied this call.
    """
    _ensure_migrations_table(conn)

    migrations = _migrations()
    known_names = {name for _v, name, _sql in migrations}
    known_versions = {version for version, _n, _sql in migrations}

    foreign = conn.execute(
        "SELECT name, version FROM schema_migrations "
        "WHERE name NOT IN (%s)" % ",".join("?" * len(known_names)),
        tuple(sorted(known_names)),
    ).fetchall()
    if foreign:
        raise MigrationError(
            "database was created by a different CRL lineage "
            f"({foreign[0]['name']}); crl-core requires an empty database "
            "and provides no upgrade path from the archived lineage"
        )
    for row in conn.execute("SELECT version, name FROM schema_migrations").fetchall():
        if row["name"] not in known_names or row["version"] not in known_versions:
            raise MigrationError(
                "database migration lineage does not match the crl-core "
                "baseline"
            )

    applied: list[str] = []

    for version, name, sql in migrations:
        current_checksum = _migration_checksum(sql)

        existing = conn.execute(
            "SELECT version, name, checksum FROM schema_migrations "
            "WHERE name = ?",
            (name,),
        ).fetchone()

        if existing is not None:
            stored_version = existing["version"]
            stored_checksum = existing["checksum"]
            if stored_version != version:
                raise MigrationError(
                    f"migration {name}: stored version {stored_version} "
                    f"!= current version {version}"
                )
            if stored_checksum != current_checksum:
                raise MigrationError(
                    f"migration {name}: checksum mismatch — the SQL file "
                    f"has changed since it was applied.  Stored "
                    f"{stored_checksum[:12]}..., current "
                    f"{current_checksum[:12]}..."
                )
            continue

        # sqlite3.executescript() issues an implicit COMMIT before executing
        # the script, so BEGIN IMMEDIATE must be inside the script text.  The
        # COMMIT is omitted so the parameterised schema_migrations INSERT runs
        # in the same transaction — the entire migration (DDL + record) is
        # atomic.
        original_foreign_keys = conn.execute("PRAGMA foreign_keys").fetchone()[0]
        conn.execute("PRAGMA foreign_keys = OFF")
        script = "BEGIN IMMEDIATE;\n" + sql
        try:
            conn.executescript(script)
            conn.execute(
                "INSERT INTO schema_migrations "
                "(version, name, checksum, applied_at) "
                "VALUES (?, ?, ?, ?)",
                (version, name, current_checksum, _utcnow()),
            )
            violations = conn.execute("PRAGMA foreign_key_check").fetchall()
            if violations:
                raise MigrationError(
                    f"migration {name}: {len(violations)} foreign key "
                    f"violation(s) after apply — refusing to commit"
                )
            conn.commit()
            applied.append(name)
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.execute(f"PRAGMA foreign_keys = {int(original_foreign_keys)}")

    return applied


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------

class MigrationError(Exception):
    """A migration cannot be safely applied or verified."""
