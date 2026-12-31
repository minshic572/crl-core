"""W2 minimal baseline migration tests.

Covers the W2 observable exit gates: empty-database initialization, the
presence of the single authority and observation tables, the absence of the
retired DSR / Phase G schema, idempotence, checksum enforcement and the
fail-closed refusal of a foreign CRL lineage.
"""

from __future__ import annotations

import sqlite3
import unittest
import unittest.mock

from crl import database
from crl.database import MigrationError


def _memory_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    return conn


class BaselineMigrationTests(unittest.TestCase):
    def test_analysis_operation_migration_preserves_existing_queue(self):
        conn = _memory_conn()
        self.addCleanup(conn.close)
        baseline = database._migrations()
        with unittest.mock.patch.object(database, "_migrations", return_value=baseline[:6]):
            database.migrate(conn)
        conn.execute("""INSERT INTO operations
            (id,operation_type,target_kind,target_uri,request_json,requested_by,
             idempotency_key,status,created_at,queued_at,updated_at)
            VALUES ('op-old','sync-repository-selection','ociRepository','selection',
                    '{}','fixture','old','queued','2026-01-01','2026-01-01','2026-01-01')""")
        conn.commit()
        before = tuple(conn.execute("SELECT * FROM operations").fetchone())
        self.assertEqual(database.migrate(conn), ["007_application_analysis_operation"])
        self.assertEqual(tuple(conn.execute("SELECT * FROM operations").fetchone()), before)
        self.assertEqual(conn.execute("PRAGMA foreign_key_check").fetchall(), [])

    def test_empty_database_migrates(self) -> None:
        conn = _memory_conn()
        try:
            applied = database.migrate(conn)
            self.assertEqual(
                applied,
                ["001_crl_core_baseline_v2", "002_application_identity",
                 "003_scope_repository_status",
                 "004_operations_management",
                 "005_per_evidence_verification",
                 "006_application_analysis_file_index",
                 "007_application_analysis_operation"])
            tables = {
                row["name"]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'table'"
                ).fetchall()
            }
            self.assertNotIn("operation_signature_records", tables)
            self.assertEqual(database.migrate(conn), [])
            for required in (
                "scope_repositories",
                "observed_repositories",
                "repository_observations",
                "tag_observations",
                "artifact_tags",
                "artifacts",
                "operations",
                "signed_manifest_objects",
                "evidence_verification_records",
                "application_analysis_file_index",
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

    def test_pre_d5_database_is_refused_without_changes(self) -> None:
        conn = _memory_conn()
        self.addCleanup(conn.close)
        database.migrate(conn)
        conn.execute("UPDATE schema_migrations SET name = '001_crl_core_baseline' "
                     "WHERE version = 1")
        conn.commit()
        before = list(conn.iterdump())
        with self.assertRaisesRegex(MigrationError, "different CRL lineage"):
            database.migrate(conn)
        self.assertEqual(list(conn.iterdump()), before)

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
                "WHERE name = '001_crl_core_baseline_v2'"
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
            self.assertIn("verify-evidence", sql)
            self.assertIn("'evidence'", sql)
        finally:
            conn.close()

    def test_003_failure_rolls_back_to_002(self) -> None:
        conn = _memory_conn()
        real = database._read_migration

        def fake(name: str) -> str:
            if name.startswith("003"):
                return "ALTER TABLE no_such_table ADD COLUMN x TEXT;"
            return real(name)

        try:
            with unittest.mock.patch.object(
                    database, "_read_migration", side_effect=fake):
                with self.assertRaises(Exception):
                    database.migrate(conn)
            self.assertEqual(
                [row["name"] for row in conn.execute(
                    "SELECT name FROM schema_migrations ORDER BY version")],
                ["001_crl_core_baseline_v2", "002_application_identity"])
            columns = {
                row["name"] for row in conn.execute(
                    "PRAGMA table_info(scope_repositories)")}
            self.assertNotIn("status", columns)
        finally:
            conn.close()

    def test_004_failure_rolls_back_to_003_without_half_rebuild(self) -> None:
        conn = _memory_conn()
        real_migrations = database._migrations
        try:
            with unittest.mock.patch.object(
                    database, "_migrations",
                    side_effect=lambda: real_migrations()[:3]):
                database.migrate(conn)
            conn.execute(
                "INSERT INTO operations (id, operation_type, target_kind, "
                "target_uri, request_json, requested_by, idempotency_key, "
                "status, created_at, queued_at, updated_at) VALUES "
                "('op-keep', 'verify-artifact', 'ociArtifact', 'oci://h/r', "
                "'{}', 'test', 'key-keep', 'succeeded', "
                "'2026-01-01T00:00:00+00:00', "
                "'2026-01-01T00:00:00+00:00', "
                "'2026-01-01T00:00:00+00:00')")
            conn.execute(
                "INSERT INTO scope_repositories (repository_uri, adapter_id, "
                "application, managed_at, source_operation_id) VALUES "
                "('oci://h/r', 'a', 'default', "
                "'2026-01-01T00:00:00+00:00', 'op-keep')")
            conn.commit()
            before_indexes = {
                row["name"] for row in conn.execute(
                    "PRAGMA index_list(operations)")}
            real = database._read_migration

            def fake(name: str) -> str:
                if name.startswith("004"):
                    return "CREATE TABLE operations_004 ("
                return real(name)

            with unittest.mock.patch.object(
                    database, "_read_migration", side_effect=fake):
                with self.assertRaises(Exception):
                    database.migrate(conn)
            self.assertEqual(
                [row["name"] for row in conn.execute(
                    "SELECT name FROM schema_migrations ORDER BY version")],
                ["001_crl_core_baseline_v2", "002_application_identity",
                 "003_scope_repository_status"])
            self.assertEqual(conn.execute(
                "SELECT id FROM operations").fetchone()["id"], "op-keep")
            self.assertEqual(before_indexes, {
                row["name"] for row in conn.execute(
                    "PRAGMA index_list(operations)")})
            self.assertIn("status", {
                row["name"] for row in conn.execute(
                    "PRAGMA table_info(scope_repositories)")})
            self.assertEqual(conn.execute(
                "PRAGMA foreign_key_check").fetchall(), [])
        finally:
            conn.close()

    def test_004_accepts_management_vocabulary_and_preserves_rows(self) -> None:
        conn = _memory_conn()
        try:
            database.migrate(conn)
            conn.execute(
                "INSERT INTO operations (id, operation_type, target_kind, "
                "target_uri, request_json, requested_by, idempotency_key, "
                "status, created_at, queued_at, updated_at) VALUES "
                "('op-old', 'verify-artifact', 'ociArtifact', 'oci://h/r', "
                "'{}', 'test', 'key-old', 'succeeded', "
                "'2026-01-01T00:00:00+00:00', "
                "'2026-01-01T00:00:00+00:00', "
                "'2026-01-01T00:00:00+00:00')")
            for op_type in (
                    "create-application", "delete-application",
                    "assign-repository-application", "set-repository-status"):
                conn.execute(
                    "INSERT INTO operations (id, operation_type, target_kind, "
                    "target_uri, request_json, requested_by, idempotency_key, "
                    "status, created_at, queued_at, updated_at) VALUES "
                    "(?, ?, 'application', 'app', '{}', 'test', ?, 'queued', "
                    "'2026-01-01T00:00:00+00:00', "
                    "'2026-01-01T00:00:00+00:00', "
                    "'2026-01-01T00:00:00+00:00')",
                    (f"op-{op_type}", op_type, f"key-{op_type}"))
            conn.execute(
                "INSERT INTO scope_repositories (repository_uri, adapter_id, "
                "application, managed_at, source_operation_id) VALUES "
                "('oci://h/r', 'a', 'default', "
                "'2026-01-01T00:00:00+00:00', 'op-old')")
            conn.commit()
            self.assertEqual(conn.execute(
                "SELECT COUNT(*) AS n FROM operations").fetchone()["n"], 5)
            self.assertEqual(conn.execute(
                "SELECT COUNT(*) AS n FROM scope_repositories").fetchone()[
                    "n"], 1)
            sql = conn.execute(
                "SELECT sql FROM sqlite_master WHERE name = 'operations'"
            ).fetchone()["sql"]
            self.assertIn("'assign-repository-application'", sql)
            self.assertIn("'application'", sql)
            self.assertEqual(conn.execute(
                "PRAGMA foreign_key_check").fetchall(), [])
        finally:
            conn.close()

    def test_005_preserves_operations_columns_indexes_and_foreign_keys(
        self,
    ) -> None:
        conn = _memory_conn()
        real_migrations = database._migrations
        try:
            with unittest.mock.patch.object(
                    database, "_migrations",
                    side_effect=lambda: real_migrations()[:4]):
                database.migrate(conn)
            conn.execute(
                "INSERT INTO operations (id, operation_type, target_kind, "
                "target_uri, request_json, requested_by, idempotency_key, "
                "status, created_at, queued_at, updated_at) VALUES "
                "('op-old', 'verify-artifact', 'ociArtifact', 'oci://h/r', "
                "'{}', 'test', 'key-old', 'succeeded', "
                "'2026-01-01T00:00:00+00:00', "
                "'2026-01-01T00:00:00+00:00', "
                "'2026-01-01T00:00:00+00:00')")
            conn.commit()
            before_columns = [
                tuple(row) for row in conn.execute(
                    "PRAGMA table_info(operations)")]
            before_indexes = {
                row["name"]: [
                    tuple(x) for x in conn.execute(
                        f"PRAGMA index_xinfo('{row['name']}')")
                ]
                for row in conn.execute("PRAGMA index_list(operations)")
            }
            before_fks = [
                tuple(row) for row in conn.execute(
                    "PRAGMA foreign_key_list(operations)")]

            database.migrate(conn)

            after_columns = [
                tuple(row) for row in conn.execute(
                    "PRAGMA table_info(operations)")]
            after_indexes = {
                row["name"]: [
                    tuple(x) for x in conn.execute(
                        f"PRAGMA index_xinfo('{row['name']}')")
                ]
                for row in conn.execute("PRAGMA index_list(operations)")
            }
            after_fks = [
                tuple(row) for row in conn.execute(
                    "PRAGMA foreign_key_list(operations)")]
            self.assertEqual(after_columns, before_columns)
            self.assertEqual(after_indexes, before_indexes)
            self.assertEqual(after_fks, before_fks)
            self.assertEqual(
                conn.execute("SELECT id FROM operations").fetchone()["id"],
                "op-old")
            sql = conn.execute(
                "SELECT sql FROM sqlite_master WHERE name = 'operations'"
            ).fetchone()["sql"]
            self.assertIn("'verify-evidence'", sql)
            self.assertIn("'evidence'", sql)
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute(
                    "INSERT INTO operations (id, operation_type, target_kind, "
                    "target_uri, request_json, requested_by, idempotency_key, "
                    "status, created_at, queued_at, updated_at) VALUES "
                    "('op-bad', 'not-a-type', 'ociArtifact', 'oci://h/r', "
                    "'{}', 'test', 'key-bad', 'queued', 'x', 'x', 'x')")
        finally:
            conn.close()

    def test_005_failure_rolls_back_to_004(self) -> None:
        conn = _memory_conn()
        real_migrations = database._migrations
        try:
            with unittest.mock.patch.object(
                    database, "_migrations",
                    side_effect=lambda: real_migrations()[:4]):
                database.migrate(conn)
            conn.execute(
                "INSERT INTO operations (id, operation_type, target_kind, "
                "target_uri, request_json, requested_by, idempotency_key, "
                "status, created_at, queued_at, updated_at) VALUES "
                "('op-keep', 'verify-artifact', 'ociArtifact', 'oci://h/r', "
                "'{}', 'test', 'key-keep', 'succeeded', "
                "'2026-01-01T00:00:00+00:00', "
                "'2026-01-01T00:00:00+00:00', "
                "'2026-01-01T00:00:00+00:00')")
            conn.commit()
            real = database._read_migration

            def fake(name: str) -> str:
                if name.startswith("005"):
                    return "CREATE TABLE no_such_table ("
                return real(name)

            with unittest.mock.patch.object(
                    database, "_read_migration", side_effect=fake):
                with self.assertRaises(Exception):
                    database.migrate(conn)
            self.assertEqual(
                [row["name"] for row in conn.execute(
                    "SELECT name FROM schema_migrations ORDER BY version")],
                ["001_crl_core_baseline_v2", "002_application_identity",
                 "003_scope_repository_status",
                 "004_operations_management"])
            self.assertEqual(conn.execute(
                "SELECT id FROM operations").fetchone()["id"], "op-keep")
            tables = {row["name"] for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'")}
            self.assertNotIn("signed_manifest_objects", tables)
            self.assertNotIn("evidence_verification_records", tables)
            self.assertEqual(conn.execute(
                "PRAGMA foreign_key_check").fetchall(), [])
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
