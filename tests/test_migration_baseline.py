"""W2 minimal baseline migration tests.

Covers the W2 observable exit gates: empty-database initialization, the
presence of the single authority and observation tables, the absence of the
retired DSR / Phase G schema, idempotence, checksum enforcement and the
fail-closed refusal of a foreign CRL lineage.
"""

from __future__ import annotations

import sqlite3
import unittest

from crl import database
from crl.database import MigrationError


def _memory_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    return conn


class BaselineMigrationTests(unittest.TestCase):
    def test_empty_database_migrates(self) -> None:
        conn = _memory_conn()
        try:
            applied = database.migrate(conn)
            self.assertEqual(
                applied,
                ["001_crl_core_baseline", "002_application_identity"])
            tables = {
                row["name"]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'table'"
                ).fetchall()
            }
            for required in (
                "scope_repositories",
                "observed_repositories",
                "repository_observations",
                "tag_observations",
                "artifact_tags",
                "artifacts",
                "operations",
            ):
                self.assertIn(required, tables)
        finally:
            conn.close()

    def test_no_dsr_or_phase_g_schema(self) -> None:
        conn = _memory_conn()
        try:
            database.migrate(conn)
            names = [
                row["name"]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'table'"
                ).fetchall()
            ]
            for forbidden in (
                "managed_harbor_projects",
                "project_policy_profiles",
                "repository_policy_overrides",
                "policy_configuration_events",
                "harbor_projects",
                "harbor_repositories",
                "harbor_project_inventory_results",
            ):
                self.assertNotIn(forbidden, names)
            for name in names:
                self.assertFalse(
                    name.startswith("repository_scope_"),
                    f"DSR table present: {name}",
                )
        finally:
            conn.close()

    def test_migrate_is_idempotent(self) -> None:
        conn = _memory_conn()
        try:
            database.migrate(conn)
            self.assertEqual(database.migrate(conn), [])
        finally:
            conn.close()

    def test_foreign_lineage_is_refused(self) -> None:
        conn = _memory_conn()
        try:
            database.migrate(conn)
            conn.execute(
                "INSERT INTO schema_migrations (version, name, checksum, "
                "applied_at) VALUES (999, '002_slice2_projection_integrity', "
                "'x', '2026-01-01T00:00:00+00:00')"
            )
            conn.commit()
            with self.assertRaises(MigrationError):
                database.migrate(conn)
        finally:
            conn.close()

    def test_checksum_mismatch_is_refused(self) -> None:
        conn = _memory_conn()
        try:
            database.migrate(conn)
            conn.execute(
                "UPDATE schema_migrations SET checksum = 'tampered' "
                "WHERE name = '001_crl_core_baseline'"
            )
            conn.commit()
            with self.assertRaises(MigrationError):
                database.migrate(conn)
        finally:
            conn.close()

    def test_operations_vocabulary_is_core_only(self) -> None:
        conn = _memory_conn()
        try:
            database.migrate(conn)
            sql = conn.execute(
                "SELECT sql FROM sqlite_master WHERE name = 'operations'"
            ).fetchone()["sql"]
            for forbidden in (
                "set-harbor-project-management",
                "set-project-policy-profile",
                "sync-harbor-inventory",
                "repositoryScope",
                "harborProject",
            ):
                self.assertNotIn(forbidden, sql)
            self.assertIn("sync-repository-selection", sql)
        finally:
            conn.close()

    def test_observation_tables_are_append_only(self) -> None:
        conn = _memory_conn()
        try:
            database.migrate(conn)
            # No deleted/authority/sequence columns on the observation facts.
            for table in ("repository_observations", "tag_observations"):
                cols = {
                    row["name"]
                    for row in conn.execute(
                        f"PRAGMA table_info({table})"
                    ).fetchall()
                }
                for forbidden in (
                    "deleted", "authority", "snapshot_seq", "deletion_gate",
                ):
                    self.assertNotIn(forbidden, cols)
        finally:
            conn.close()


if __name__ == "__main__":
    unittest.main()
