"""Backend CEs for Application/Repository management and inactive gating."""

from __future__ import annotations

import http.client
import json
import os
import sqlite3
import tempfile
import threading
import time
import unittest
import unittest.mock
from pathlib import Path

from crl.api import _V2ReadOnlyConfig, _load_static_files, create_server
from crl.artifact_evidence_batch_planner import compute_batch_plan
from crl.config_v2 import validate_and_build_config_v2
from crl.database import connect, migrate, open_connection
from crl.operations.queue import (
    create_management_operation,
    create_operation,
    claim_next,
    finish_operation,
)
from crl.shared import stable_id
from crl.worker import Worker, _V2WorkerConfig

ADMIN_TOKEN = "module-admin-token"
OCI_ORIGIN = "http://127.0.0.1:5200"
REPOSITORY = "oci://127.0.0.1:5200/team/app"
REPOSITORY_B = "oci://127.0.0.1:5200/team/other"
NOW = "2026-01-01T00:00:00+00:00"


def _raw_doc(
    data_dir: str,
    *,
    operations: dict | None = None,
    targets: list[dict] | None = None,
    applications: list[dict] | None = None,
) -> dict:
    doc = {
        "config_version": 2,
        "runtime": {
            "data_dir": data_dir, "listen_host": "127.0.0.1",
            "listen_port": 8080,
        },
        "limits": {
            "request_timeout_seconds": 5, "max_response_bytes": 1 << 20,
            "max_pages": 4, "page_size": 10, "max_attempts": 2,
        },
        "adapters": [{
            "id": "oci.default",
            "implementation": "builtin.oci-distribution.v1",
            "registry_origin": OCI_ORIGIN,
            "allow_http": True,
            "registry_credential": {"type": "none"},
            "token_realms": [],
        }],
        "applications": applications or [],
        "targets": targets or [],
        "verification_policies": [],
    }
    if operations is not None:
        doc["operations"] = operations
    return doc


def _migrate(db_path: str) -> None:
    conn = connect(db_path)
    try:
        migrate(conn)
    finally:
        conn.close()


def _seed_operation(conn: sqlite3.Connection, op_id: str = "op-seed") -> None:
    conn.execute(
        "INSERT OR IGNORE INTO operations (id, operation_type, target_kind, "
        "target_uri, request_json, requested_by, idempotency_key, status, "
        "created_at, queued_at, updated_at) VALUES (?, "
        "'sync-repository-selection', 'ociRepository', 'selection', '{}', "
        "'test', ?, 'succeeded', ?, ?, ?)",
        (op_id, f"key-{op_id}", NOW, NOW, NOW))


def _seed_application(
    conn: sqlite3.Connection, slug: str, created_at: str = NOW,
) -> str:
    app_id = stable_id("app", slug)
    conn.execute(
        "INSERT OR IGNORE INTO applications (id, slug, display_name, "
        "created_at) VALUES (?, ?, ?, ?)",
        (app_id, slug, slug, created_at))
    return app_id


def _seed_scope(
    conn: sqlite3.Connection, uri: str, application: str,
    *, status: str = "active", adapter: str = "oci.default",
) -> None:
    _seed_operation(conn)
    conn.execute(
        "INSERT INTO scope_repositories (repository_uri, adapter_id, "
        "application, managed_at, source_operation_id, status) VALUES "
        "(?, ?, ?, ?, 'op-seed', ?)",
        (uri, adapter, application, NOW, status))


def _seed_artifact(
    conn: sqlite3.Connection, uri: str, application: str,
    *, digest_hex: str = "0" * 64,
) -> str:
    artifact_id = stable_id("art", f"{uri}:sha256:{digest_hex}")
    app_row = conn.execute(
        "SELECT id FROM applications WHERE slug = ?", (application,),
    ).fetchone()
    conn.execute(
        "INSERT INTO artifacts (id, application_id, repository_uri, "
        "digest_algorithm, digest_hex, artifact_kind, last_seen_at) VALUES "
        "(?, ?, ?, 'sha256', ?, 'image', ?)",
        (artifact_id, app_row["id"] if app_row else None, uri, digest_hex,
         NOW))
    return artifact_id


def _table_rows(conn: sqlite3.Connection, table: str) -> list[tuple]:
    return [tuple(row) for row in conn.execute(
        f"SELECT * FROM {table} ORDER BY rowid")]


def _business_snapshot(
    conn: sqlite3.Connection, *, include_applications: bool = True,
) -> dict[str, list[tuple]]:
    snapshot = {
        "scope_repositories": _table_rows(conn, "scope_repositories"),
        "artifacts": _table_rows(conn, "artifacts"),
        "evidence_records": _table_rows(conn, "evidence_records"),
        "repositories": _table_rows(conn, "repositories"),
    }
    if include_applications:
        snapshot["applications"] = [
            tuple(row) for row in conn.execute(
                "SELECT * FROM applications WHERE slug <> 'default' "
                "ORDER BY rowid")
        ]
    return snapshot


def _seed_evidence(
    conn: sqlite3.Connection, artifact_id: str, uri: str, application: str,
) -> str:
    app_row = conn.execute(
        "SELECT id FROM applications WHERE slug = ?", (application,),
    ).fetchone()
    conn.execute(
        "INSERT INTO evidence_records (id, artifact_id, application_id, "
        "subject_kind, subject_uri, subject_digest_algorithm, "
        "subject_digest_hex, predicate_type, producer_id, discovery_method, "
        "envelope_sha256, envelope_size_bytes, envelope_storage_uri, "
        "statement_sha256, statement_size_bytes, statement_storage_uri, "
        "statement_media_type, observed_at, last_seen_at, status, "
        "summary_json) VALUES ('ev-1', ?, ?, 'ociArtifact', ?, 'sha256', ?, "
        "'https://example.test/p', 'producer', 'crl_observation', ?, 1, "
        "'objects://sha256/e', ?, 1, 'objects://sha256/s', "
        "'application/json', ?, ?, 'discovered_unverified', '{}')",
        (artifact_id, app_row["id"] if app_row else None, uri, "0" * 64,
         "1" * 64, "2" * 64, NOW, NOW))
    return "ev-1"


class _Harness(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.data_dir = tmp.name
        self.db_path = os.path.join(self.data_dir, "crl.db")
        _migrate(self.db_path)
        self.raw = _raw_doc(self.data_dir)
        self.doc = validate_and_build_config_v2(self.raw)

    def _worker(self, raw: dict | None = None) -> Worker:
        raw = raw or self.raw
        doc = validate_and_build_config_v2(raw)
        return Worker(_V2WorkerConfig(
            doc, data_dir=self.data_dir, admin_token="t",
            raw_config_sha256="a" * 64, raw_document=raw))

    def _enqueue(self, operation_type: str, target: dict, key: str, **kw):
        with open_connection(self.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                result = create_management_operation(
                    conn, operation_type=operation_type, target=target,
                    requested_by="api", idempotency_key=key, **kw)
                conn.commit()
            except BaseException:
                conn.rollback()
                raise
        return result

    def _run(self, op_id: str, raw: dict | None = None) -> int:
        return self._worker(raw).run_once(operation_id=op_id)

    def _row(self, sql: str, params=()):
        with open_connection(self.db_path) as conn:
            return conn.execute(sql, params).fetchone()


class ApplicationOperationTests(_Harness):
    def test_create_unique_reserved_invalid(self) -> None:
        created = self._enqueue(
            "create-application", {"kind": "application", "slug": "payments"},
            "k1")
        self.assertTrue(created["created"])
        self.assertEqual(self._run(created["operation"]["id"]), 0)
        row = self._row(
            "SELECT slug, display_name FROM applications WHERE slug = ?",
            ("payments",))
        self.assertEqual(dict(row), {"slug": "payments",
                                     "display_name": "payments"})
        # Same key replays before mutable validation.
        replay = self._enqueue(
            "create-application", {"kind": "application", "slug": "payments"},
            "k1")
        self.assertFalse(replay["created"])
        self.assertEqual(replay["operation"]["id"],
                         created["operation"]["id"])
        with self.assertRaisesRegex(ValueError, "application_exists"):
            self._enqueue(
                "create-application",
                {"kind": "application", "slug": "payments"}, "k2")
        for slug, code in (
                ("default", "application_reserved"),
                ("Default", "application_reserved"),
                ("bad/slug", "invalid_application_slug"),
                ("", "invalid_application_slug")):
            with self.subTest(slug=slug):
                with self.assertRaisesRegex(ValueError, code):
                    self._enqueue(
                        "create-application",
                        {"kind": "application", "slug": slug}, f"bad-{slug}")

    def test_valid_simple_slugs_still_create(self) -> None:
        for index, slug in enumerate(("payments", "a.b-c_1")):
            with self.subTest(slug=slug):
                op = self._enqueue(
                    "create-application",
                    {"kind": "application", "slug": slug},
                    f"valid-{index}")
                self.assertTrue(op["created"])
                self.assertEqual(self._run(op["operation"]["id"]), 0)
        with open_connection(self.db_path) as conn:
            self.assertEqual({
                row[0] for row in conn.execute(
                    "SELECT slug FROM applications ORDER BY slug")
            }, {"a.b-c_1", "payments"})

    def test_legacy_classification_is_strict(self) -> None:
        from crl.application_identity import (
            ApplicationIdentityError,
            is_legacy_application_key,
            is_simple_application_slug,
            is_valid_application_key,
            normalize_application_reference,
        )
        self.assertTrue(is_simple_application_slug("payments"))
        self.assertTrue(is_legacy_application_key("payments"))
        for invalid in (
                "payments\n", "payments\r", "payments\t",
                " payments", "payments ", "pay\x00ments"):
            with self.subTest(value=repr(invalid)):
                self.assertFalse(is_simple_application_slug(invalid))
                self.assertFalse(is_legacy_application_key(invalid))
        self.assertTrue(is_valid_application_key("127.0.0.1:5200/team"))
        self.assertFalse(is_simple_application_slug("127.0.0.1:5200/team"))
        self.assertEqual(
            normalize_application_reference("127.0.0.1:5200/team"),
            "127.0.0.1:5200/team")
        with self.assertRaises(ApplicationIdentityError):
            normalize_application_reference("127.0.0.1:5200/team\n")

    def test_one_simple_slug_validator_is_shared(self) -> None:
        import crl.api
        import crl.application_identity
        import crl.operations.queue
        import crl.worker
        import inspect
        modules = (
            crl.api, crl.operations.queue, crl.worker,
            crl.application_identity,
        )
        for module in modules:
            with self.subTest(module=module.__name__):
                self.assertFalse(
                    hasattr(module, "_SIMPLE_APPLICATION_RE"))
                self.assertNotIn(
                    r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$",
                    inspect.getsource(module))
        self.assertIn("is_simple_application_slug",
                      inspect.getsource(crl.api))
        self.assertIn("normalize_simple_application_slug",
                      inspect.getsource(crl.operations.queue))
        self.assertIn("is_simple_application_slug",
                      inspect.getsource(crl.worker))
        self.assertIn("is_legacy_application_key",
                      inspect.getsource(crl.application_identity))

    def test_delete_moves_four_references_and_audits(self) -> None:
        with open_connection(self.db_path) as conn:
            app_id = _seed_application(conn, "payments")
            default_id = _seed_application(conn, "default")
            repo_id = stable_id("repo", "src")
            conn.execute(
                "INSERT INTO repositories (id, application_id, canonical_uri, "
                "provider) VALUES (?, ?, 'https://gitea.test/a/b.git', 'gitea')",
                (repo_id, app_id))
            _seed_scope(conn, REPOSITORY, "payments")
            artifact_id = _seed_artifact(conn, REPOSITORY, "payments")
            _seed_evidence(conn, artifact_id, REPOSITORY, "payments")
            conn.commit()
            created_at = conn.execute(
                "SELECT created_at FROM applications WHERE id = ?",
                (app_id,)).fetchone()["created_at"]
        op = self._enqueue(
            "delete-application", {"kind": "application", "slug": "payments"},
            "d1")
        self.assertEqual(self._run(op["operation"]["id"]), 0)
        replay = self._enqueue(
            "delete-application", {"kind": "application", "slug": "payments"},
            "d1")
        self.assertFalse(replay["created"])
        self.assertEqual(replay["operation"]["id"],
                         op["operation"]["id"])
        with open_connection(self.db_path) as conn:
            self.assertEqual(conn.execute(
                "SELECT application FROM scope_repositories").fetchone()[0],
                "default")
            self.assertEqual(conn.execute(
                "SELECT application_id FROM artifacts").fetchone()[0],
                default_id)
            self.assertEqual(conn.execute(
                "SELECT application_id FROM evidence_records").fetchone()[0],
                default_id)
            self.assertEqual(conn.execute(
                "SELECT application_id FROM repositories").fetchone()[0],
                default_id)
            self.assertIsNone(conn.execute(
                "SELECT 1 FROM applications WHERE id = ?", (app_id,)
            ).fetchone())
            details = json.loads(conn.execute(
                "SELECT details_json FROM operation_events "
                "WHERE operation_id = ? AND event_type = 'status_changed' "
                "AND details_json <> '{}' "
                "ORDER BY sequence DESC LIMIT 1",
                (op["operation"]["id"],)).fetchone()[0])
            self.assertEqual(details["applicationSlug"], "payments")
            self.assertEqual(details["createdAt"], created_at)
            self.assertEqual(details["migrated"]["scopeRepositories"], 1)

    def test_invalid_simple_slugs_are_rejected_with_zero_writes(self) -> None:
        invalid = [
            "payments\n", "payments\n\n", "payments\r", "payments\t",
            " payments", "payments ", "pay\x00ments", "pay\x7fments",
        ]
        for index, slug in enumerate(invalid):
            with self.subTest(slug=repr(slug)):
                with self.assertRaisesRegex(
                        ValueError, "invalid_application_slug"):
                    self._enqueue(
                        "create-application",
                        {"kind": "application", "slug": slug},
                        f"invalid-{index}")
        with open_connection(self.db_path) as conn:
            self.assertEqual(conn.execute(
                "SELECT COUNT(*) FROM operations").fetchone()[0], 0)
            self.assertEqual(conn.execute(
                "SELECT COUNT(*) FROM operation_events").fetchone()[0], 0)
            self.assertEqual(conn.execute(
                "SELECT COUNT(*) FROM applications").fetchone()[0], 0)

    def test_worker_rejects_seeded_invalid_simple_slug(self) -> None:
        payload = json.dumps({
            "operationType": "create-application",
            "target": {"kind": "application", "slug": "payments\n"},
        })
        with open_connection(self.db_path) as conn:
            conn.execute(
                "INSERT INTO operations (id, operation_type, target_kind, "
                "target_uri, request_json, requested_by, idempotency_key, "
                "status, created_at, queued_at, updated_at) VALUES "
                "('op-invalid-slug', 'create-application', 'application', "
                "'payments\\n', ?, 'api', 'key-invalid-slug', 'queued', ?, ?, ?)",
                (payload, NOW, NOW, NOW))
            conn.commit()
        self.assertEqual(self._run("op-invalid-slug"), 1)
        row = self._row(
            "SELECT status, error_code FROM operations WHERE id = ?",
            ("op-invalid-slug",))
        self.assertEqual(row["status"], "failed")
        self.assertEqual(row["error_code"], "invalid_application_slug")
        with open_connection(self.db_path) as conn:
            self.assertEqual(conn.execute(
                "SELECT COUNT(*) FROM applications").fetchone()[0], 0)

    def test_create_persistence_failure_is_stable(self) -> None:
        with open_connection(self.db_path) as conn:
            conn.execute(
                "CREATE TRIGGER audit_fail_application_insert "
                "BEFORE INSERT ON applications BEGIN "
                "SELECT RAISE(ABORT, 'audit_injected_write_failure'); END")
            conn.commit()
        op = self._enqueue(
            "create-application", {"kind": "application", "slug": "payments"},
            "k1")
        self.assertEqual(self._run(op["operation"]["id"]), 1)
        row = self._row(
            "SELECT status, error_code FROM operations WHERE id = ?",
            (op["operation"]["id"],))
        self.assertEqual(row["status"], "failed")
        self.assertEqual(row["error_code"], "management_persistence_failed")
        self.assertIsNone(self._row(
            "SELECT 1 FROM applications WHERE slug = 'payments'"))

    def test_delete_persistence_failure_rolls_back_user_data(self) -> None:
        with open_connection(self.db_path) as conn:
            app_id = _seed_application(conn, "payments")
            _seed_scope(conn, REPOSITORY, "payments")
            artifact_id = _seed_artifact(conn, REPOSITORY, "payments")
            _seed_evidence(conn, artifact_id, REPOSITORY, "payments")
            conn.execute(
                "INSERT INTO repositories (id, application_id, canonical_uri, "
                "provider) VALUES (?, ?, 'https://gitea.test/a/b.git', 'gitea')",
                (stable_id("repo", "a/b"), app_id))
            conn.execute(
                "CREATE TRIGGER audit_fail_evidence "
                "BEFORE UPDATE OF application_id ON evidence_records BEGIN "
                "SELECT RAISE(ABORT, 'audit_injected_write_failure'); END")
            conn.commit()
            before = _business_snapshot(conn)
        op = self._enqueue(
            "delete-application", {"kind": "application", "slug": "payments"},
            "d1")
        self.assertEqual(self._run(op["operation"]["id"]), 1)
        row = self._row(
            "SELECT status, error_code FROM operations WHERE id = ?",
            (op["operation"]["id"],))
        self.assertEqual(row["status"], "failed")
        self.assertEqual(row["error_code"], "management_persistence_failed")
        with open_connection(self.db_path) as conn:
            after = _business_snapshot(conn)
            self.assertEqual(after, before)
            self.assertEqual(conn.execute(
                "SELECT COUNT(*) FROM applications WHERE slug = 'default'"
            ).fetchone()[0], 1)

    def test_delete_missing_application_is_not_found(self) -> None:
        with open_connection(self.db_path) as conn:
            _seed_application(conn, "payments")
            conn.commit()
        op = self._enqueue(
            "delete-application", {"kind": "application", "slug": "payments"},
            "d1")
        with open_connection(self.db_path) as conn:
            conn.execute("DELETE FROM applications WHERE slug = 'payments'")
            conn.commit()
        self.assertEqual(self._run(op["operation"]["id"]), 1)
        row = self._row(
            "SELECT status, error_code FROM operations WHERE id = ?",
            (op["operation"]["id"],))
        self.assertEqual(row["status"], "failed")
        self.assertEqual(row["error_code"], "application_not_found")
        self.assertIsNone(self._row(
            "SELECT 1 FROM applications WHERE slug = 'default'"))

    def test_delete_same_name_rebuild_is_application_not_found(self) -> None:
        with open_connection(self.db_path) as conn:
            _seed_application(conn, "payments")
            _seed_scope(conn, REPOSITORY, "payments")
            artifact_id = _seed_artifact(conn, REPOSITORY, "payments")
            _seed_evidence(conn, artifact_id, REPOSITORY, "payments")
            conn.commit()
        op = self._enqueue(
            "delete-application", {"kind": "application", "slug": "payments"},
            "d1")
        with open_connection(self.db_path) as conn:
            conn.execute(
                "UPDATE applications SET created_at = ? "
                "WHERE slug = 'payments'",
                ("2027-01-01T00:00:00+00:00",))
            conn.commit()
        self.assertEqual(self._run(op["operation"]["id"]), 1)
        row = self._row(
            "SELECT status, error_code FROM operations WHERE id = ?",
            (op["operation"]["id"],))
        self.assertEqual(row["status"], "failed")
        self.assertEqual(row["error_code"], "application_not_found")
        self.assertEqual(self._row(
            "SELECT application FROM scope_repositories")[0], "payments")
        self.assertIsNotNone(self._row(
            "SELECT 1 FROM applications WHERE slug = 'payments'"))

    def test_legacy_o2_is_readable_assignable_deletable_not_creatable(
        self,
    ) -> None:
        with open_connection(self.db_path) as conn:
            _seed_application(conn, OCI_ORIGIN.split("//")[1] + "/team")
            _seed_scope(conn, REPOSITORY, "default")
            conn.commit()
        with self.assertRaisesRegex(ValueError, "invalid_application_slug"):
            self._enqueue(
                "create-application",
                {"kind": "application", "slug": "127.0.0.1:5200/team"}, "k")
        op = self._enqueue(
            "assign-repository-application",
            {"kind": "ociRepository", "uri": REPOSITORY}, "a",
            application="127.0.0.1:5200/team")
        self.assertEqual(self._run(op["operation"]["id"]), 0)
        self.assertEqual(self._row(
            "SELECT application FROM scope_repositories")[0],
            "127.0.0.1:5200/team")
        delete = self._enqueue(
            "delete-application",
            {"kind": "application", "slug": "127.0.0.1:5200/team"}, "d")
        self.assertEqual(self._run(delete["operation"]["id"]), 0)
        self.assertEqual(self._row(
            "SELECT application FROM scope_repositories")[0], "default")


class RepositoryOperationTests(_Harness):
    def _assigned_fixture(self) -> str:
        with open_connection(self.db_path) as conn:
            _seed_application(conn, "app-a")
            _seed_application(conn, "app-b")
            _seed_scope(conn, REPOSITORY, "app-a")
            artifact_id = _seed_artifact(conn, REPOSITORY, "app-a")
            _seed_evidence(conn, artifact_id, REPOSITORY, "app-a")
            conn.commit()
        return artifact_id

    def test_assign_updates_three_projections_atomically(self) -> None:
        artifact_id = self._assigned_fixture()
        op = self._enqueue(
            "assign-repository-application",
            {"kind": "ociRepository", "uri": REPOSITORY}, "a1",
            application="app-b")
        self.assertEqual(self._run(op["operation"]["id"]), 0)
        app_b = stable_id("app", "app-b")
        with open_connection(self.db_path) as conn:
            self.assertEqual(conn.execute(
                "SELECT application FROM scope_repositories").fetchone()[0],
                "app-b")
            self.assertEqual(conn.execute(
                "SELECT application_id FROM artifacts WHERE id = ?",
                (artifact_id,)).fetchone()[0], app_b)
            self.assertEqual(conn.execute(
                "SELECT application_id FROM evidence_records").fetchone()[0],
                app_b)

    def test_assign_persistence_failure_rolls_back_projections(self) -> None:
        self._assigned_fixture()
        with open_connection(self.db_path) as conn:
            conn.execute(
                "CREATE TRIGGER audit_fail_evidence "
                "BEFORE UPDATE OF application_id ON evidence_records BEGIN "
                "SELECT RAISE(ABORT, 'audit_injected_write_failure'); END")
            conn.commit()
            before = _business_snapshot(conn)
        op = self._enqueue(
            "assign-repository-application",
            {"kind": "ociRepository", "uri": REPOSITORY}, "a1",
            application="app-b")
        self.assertEqual(self._run(op["operation"]["id"]), 1)
        row = self._row(
            "SELECT status, error_code FROM operations WHERE id = ?",
            (op["operation"]["id"],))
        self.assertEqual(row["status"], "failed")
        self.assertEqual(row["error_code"], "management_persistence_failed")
        with open_connection(self.db_path) as conn:
            self.assertEqual(_business_snapshot(conn), before)

    def test_status_persistence_failure_keeps_previous_status(self) -> None:
        self._assigned_fixture()
        with open_connection(self.db_path) as conn:
            conn.execute(
                "CREATE TRIGGER audit_fail_status "
                "BEFORE UPDATE OF status ON scope_repositories BEGIN "
                "SELECT RAISE(ABORT, 'audit_injected_write_failure'); END")
            conn.commit()
            before = _business_snapshot(conn)
        op = self._enqueue(
            "set-repository-status",
            {"kind": "ociRepository", "uri": REPOSITORY}, "s1",
            status="inactive")
        self.assertEqual(self._run(op["operation"]["id"]), 1)
        row = self._row(
            "SELECT status, error_code FROM operations WHERE id = ?",
            (op["operation"]["id"],))
        self.assertEqual(row["status"], "failed")
        self.assertEqual(row["error_code"], "management_persistence_failed")
        with open_connection(self.db_path) as conn:
            self.assertEqual(_business_snapshot(conn), before)

    def test_same_value_noop_and_pending_enqueues(self) -> None:
        self._assigned_fixture()
        noop = self._enqueue(
            "assign-repository-application",
            {"kind": "ociRepository", "uri": REPOSITORY}, "n1",
            application="app-a")
        self.assertTrue(noop["noop"])
        self.assertIsNone(noop["operation"])
        # A queued management Operation on the same target forbids no-op.
        pending = self._enqueue(
            "set-repository-status",
            {"kind": "ociRepository", "uri": REPOSITORY}, "s1",
            status="inactive")
        again = self._enqueue(
            "assign-repository-application",
            {"kind": "ociRepository", "uri": REPOSITORY}, "n2",
            application="app-a")
        self.assertFalse(again["noop"])
        self.assertTrue(again["created"])
        self._run(pending["operation"]["id"])
        self.assertEqual(self._row(
            "SELECT status FROM scope_repositories")[0], "inactive")

    def test_pending_delete_suppresses_same_value_noop(self) -> None:
        self._assigned_fixture()
        self._enqueue(
            "delete-application", {"kind": "application", "slug": "app-a"},
            "d1")
        assign = self._enqueue(
            "assign-repository-application",
            {"kind": "ociRepository", "uri": REPOSITORY}, "a1",
            application="app-a")
        self.assertFalse(assign["noop"])
        self.assertTrue(assign["created"])

    def test_delete_first_claim_makes_dependent_assign_fail(self) -> None:
        self._assigned_fixture()
        delete = self._enqueue(
            "delete-application", {"kind": "application", "slug": "app-a"},
            "d1")
        assign = self._enqueue(
            "assign-repository-application",
            {"kind": "ociRepository", "uri": REPOSITORY}, "a1",
            application="app-a")
        self.assertEqual(self._run(delete["operation"]["id"]), 0)
        self.assertEqual(self._run(assign["operation"]["id"]), 1)
        row = self._row(
            "SELECT status, error_code FROM operations WHERE id = ?",
            (assign["operation"]["id"],))
        self.assertEqual(row["status"], "failed")
        self.assertEqual(row["error_code"], "application_not_found")
        self.assertEqual(self._row(
            "SELECT application FROM scope_repositories")[0], "default")

    def test_assign_first_then_delete_migrates_to_default(self) -> None:
        self._assigned_fixture()
        assign = self._enqueue(
            "assign-repository-application",
            {"kind": "ociRepository", "uri": REPOSITORY}, "a1",
            application="app-b")
        delete = self._enqueue(
            "delete-application", {"kind": "application", "slug": "app-a"},
            "d1")
        self.assertEqual(self._run(assign["operation"]["id"]), 0)
        self.assertEqual(self._row(
            "SELECT application FROM scope_repositories")[0], "app-b")
        self.assertEqual(self._run(delete["operation"]["id"]), 0)
        self.assertEqual(self._row(
            "SELECT application FROM scope_repositories")[0], "app-b")

    def test_status_survives_delete_and_uses_saved_application(self) -> None:
        self._assigned_fixture()
        delete = self._enqueue(
            "delete-application", {"kind": "application", "slug": "app-a"},
            "d1")
        status = self._enqueue(
            "set-repository-status",
            {"kind": "ociRepository", "uri": REPOSITORY}, "s1",
            status="inactive")
        self.assertEqual(self._run(delete["operation"]["id"]), 0)
        self.assertEqual(self._run(status["operation"]["id"]), 1)
        row = self._row(
            "SELECT status, error_code FROM operations WHERE id = ?",
            (status["operation"]["id"],))
        self.assertEqual(row["error_code"], "application_not_found")
        self.assertEqual(self._row(
            "SELECT application, status FROM scope_repositories")[0],
            "default")
        self.assertEqual(self._row(
            "SELECT status FROM scope_repositories")[0], "active")

    def test_management_conflict_fail_closed_and_status_exception(self) -> None:
        self._assigned_fixture()
        with open_connection(self.db_path) as conn:
            conn.execute(
                "INSERT INTO operations (id, operation_type, target_kind, "
                "target_uri, request_json, requested_by, idempotency_key, "
                "status, created_at, queued_at, updated_at) VALUES "
                "('op-sync', 'verify-artifact', 'ociArtifact', ?, '{}', "
                "'api', 'k-sync', 'queued', ?, ?, ?)",
                (REPOSITORY, NOW, NOW, NOW))
            conn.commit()
        with self.assertRaisesRegex(ValueError, "operation_in_progress"):
            self._enqueue(
                "assign-repository-application",
                {"kind": "ociRepository", "uri": REPOSITORY}, "a1",
                application="app-b")
        status = self._enqueue(
            "set-repository-status",
            {"kind": "ociRepository", "uri": REPOSITORY}, "s1",
            status="inactive")
        self.assertTrue(status["created"])
        # Worker-side recheck leaves the business row untouched.
        self.assertEqual(self._run(status["operation"]["id"]), 0)
        self.assertEqual(self._row(
            "SELECT status FROM scope_repositories")[0], "inactive")

    def test_management_single_lane_claim_order(self) -> None:
        self._assigned_fixture()
        first = self._enqueue(
            "set-repository-status",
            {"kind": "ociRepository", "uri": REPOSITORY}, "s1",
            status="inactive")
        second = self._enqueue(
            "set-repository-status",
            {"kind": "ociRepository", "uri": REPOSITORY}, "s2",
            status="active")
        with open_connection(self.db_path) as conn:
            claimed = claim_next(
                conn, "w1", 60,
                operation_id=second["operation"]["id"])
            self.assertIsNone(claimed)
            claimed = claim_next(conn, "w1", 60)
            self.assertIsNotNone(claimed)
            self.assertEqual(claimed["id"], first["operation"]["id"])
            self.assertIsNone(claim_next(
                conn, "w1", 60, operation_id=second["operation"]["id"]))
            finish_operation(conn, claimed["id"], claimed["lease_token"],
                             "succeeded")
            conn.commit()
            claimed_second = claim_next(conn, "w1", 60)
            self.assertEqual(claimed_second["id"],
                             second["operation"]["id"])

    def test_idempotency_conflict_and_internal_fields(self) -> None:
        self._assigned_fixture()
        first = self._enqueue(
            "assign-repository-application",
            {"kind": "ociRepository", "uri": REPOSITORY}, "k1",
            application="app-b")
        replay = self._enqueue(
            "assign-repository-application",
            {"kind": "ociRepository", "uri": REPOSITORY}, "k1",
            application="app-b")
        self.assertEqual(replay["operation"]["id"],
                         first["operation"]["id"])
        with self.assertRaisesRegex(ValueError, "idempotency_conflict"):
            self._enqueue(
                "assign-repository-application",
                {"kind": "ociRepository", "uri": REPOSITORY}, "k1",
                application="app-a")

    def test_status_cycle_fresh_keys_and_noop(self) -> None:
        self._assigned_fixture()
        first = self._enqueue(
            "set-repository-status",
            {"kind": "ociRepository", "uri": REPOSITORY}, "s1",
            status="inactive")
        self._run(first["operation"]["id"])
        second = self._enqueue(
            "set-repository-status",
            {"kind": "ociRepository", "uri": REPOSITORY}, "s2",
            status="active")
        self._run(second["operation"]["id"])
        self.assertEqual(self._row(
            "SELECT status FROM scope_repositories")[0], "active")
        noop = self._enqueue(
            "set-repository-status",
            {"kind": "ociRepository", "uri": REPOSITORY}, "s3",
            status="active")
        self.assertTrue(noop["noop"])


class ApiManagementTests(_Harness):
    def setUp(self) -> None:
        super().setUp()
        self.raw["operations"] = {
            "allowed_operation_types": ["verify-artifact"],
            "verifier": {"verifier_url": "http://127.0.0.1:9999"},
        }
        self.doc = validate_and_build_config_v2(self.raw)
        self._env = unittest.mock.patch.dict(
            os.environ, {"CRL_ADMIN_TOKEN": ADMIN_TOKEN})
        self._env.start()
        self.addCleanup(self._env.stop)
        self.config = _V2ReadOnlyConfig(
            self.doc, data_dir=self.data_dir, listen_host="127.0.0.1",
            listen_port=0)
        _load_static_files()
        self.server = create_server(self.config, self.db_path)
        self.thread = threading.Thread(
            target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.thread.join, 2)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.host, self.port = (
            self.config.listen_host, self.server.server_address[1])

    def _post(self, body: dict, key: str | None = ADMIN_TOKEN or None,
              *, headers: dict | None = None):
        hdrs = {
            "Content-Type": "application/json",
            "X-CRL-Admin-Token": ADMIN_TOKEN,
        }
        if key is not None:
            hdrs["Idempotency-Key"] = key
        hdrs.update(headers or {})
        conn = http.client.HTTPConnection(self.host, self.port, timeout=5)
        conn.request("POST", "/api/v1/operations", json.dumps(body), hdrs)
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        return resp.status, json.loads(data) if data else None

    def _get(self, path: str):
        conn = http.client.HTTPConnection(self.host, self.port, timeout=5)
        conn.request("GET", path)
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        return resp.status, json.loads(data) if data else None

    def test_empty_operations_management_is_available(self) -> None:
        status, body = self._post(
            {"operationType": "create-application",
             "target": {"kind": "application", "slug": "payments"}}, "k1")
        self.assertEqual(status, 201)
        self.assertEqual(body["targetKind"], "application")
        self.assertEqual(body["targetUri"], "payments")

    def test_invalid_slugs_return_400_with_zero_writes(self) -> None:
        invalid = [
            "payments\n", "payments\r", "payments\t", " payments",
            "payments ", "pay\x00ments", "pay\x7fments",
        ]
        for index, slug in enumerate(invalid):
            with self.subTest(slug=repr(slug)):
                status, body = self._post(
                    {"operationType": "create-application",
                     "target": {"kind": "application", "slug": slug}},
                    f"bad-slug-{index}")
                self.assertEqual(status, 400)
                self.assertEqual(
                    body["error"]["code"], "invalid_application_slug")
        with open_connection(self.db_path) as conn:
            self.assertEqual(conn.execute(
                "SELECT COUNT(*) FROM operations").fetchone()[0], 0)
            self.assertEqual(conn.execute(
                "SELECT COUNT(*) FROM operation_events").fetchone()[0], 0)
            self.assertEqual(conn.execute(
                "SELECT COUNT(*) FROM applications").fetchone()[0], 0)

    def test_valid_slugs_create_via_api(self) -> None:
        created = []
        for index, slug in enumerate(("payments", "a.b-c_1")):
            with self.subTest(slug=slug):
                status, body = self._post(
                    {"operationType": "create-application",
                     "target": {"kind": "application", "slug": slug}},
                    f"ok-slug-{index}")
                self.assertEqual(status, 201)
                created.append(body["id"])
        for op_id in created:
            self.assertEqual(self._run(op_id), 0)
        with open_connection(self.db_path) as conn:
            self.assertEqual({
                row[0] for row in conn.execute("SELECT slug FROM applications")
            }, {"a.b-c_1", "payments"})

    def test_applications_legacy_flag_rejects_trailing_newline(self) -> None:
        with open_connection(self.db_path) as conn:
            conn.execute(
                "INSERT INTO applications (id, slug, display_name, created_at) "
                "VALUES ('app-o2', '127.0.0.1:5200/team', "
                "'127.0.0.1:5200/team', ?)", (NOW,))
            conn.execute(
                "INSERT INTO applications (id, slug, display_name, created_at) "
                "VALUES ('app-bad', ?, ?, ?)",
                ("payments\n", "payments\n", NOW))
            conn.commit()
        status, body = self._get("/api/v1/applications")
        self.assertEqual(status, 200)
        apps = {a["slug"]: a for a in body["applications"]}
        self.assertTrue(apps["127.0.0.1:5200/team"]["legacy"])
        self.assertFalse(apps["payments\n"]["legacy"])

    def test_missing_and_conflicting_keys_and_internal_fields(self) -> None:
        status, body = self._post(
            {"operationType": "create-application",
             "target": {"kind": "application", "slug": "payments"}}, None)
        self.assertEqual(status, 400)
        self.assertEqual(body["error"]["code"], "invalid_idempotency_key")
        status, body = self._post(
            {"operationType": "create-application",
             "target": {"kind": "application", "slug": "payments"},
             "applicationCreatedAt": NOW}, "k2")
        self.assertEqual(status, 400)
        status, body = self._post(
            {"operationType": "create-application",
             "target": {"kind": "application", "slug": "payments"},
             "idempotencyKey": "k3"}, "different")
        self.assertEqual(status, 400)
        self.assertEqual(body["error"]["code"], "invalid_idempotency_key")

    def test_v1_management_write_is_503_zero_writes(self) -> None:
        class V1Config:
            data_dir = self.data_dir
            listen_host = "127.0.0.1"
            listen_port = 0
            gitea_base_url = "http://gitea.example:3000"
            harbor_base_url = "http://harbor.example:5080"
            signer_url = "http://signer.example:8090"
            verifier_url = "http://verifier.example:8091"
            trivy_server_url = "http://trivy.example:4954"
            sync_interval_seconds = 300
            request_timeout_seconds = 30
            max_body_bytes = 1_048_576
            max_object_bytes = 104_857_600
            operation_timeout_seconds = 3600
            admin_token = ADMIN_TOKEN
            ops_enabled = True
            ops_allowed_operation_types: list = []
            gitea_origin = "http://gitea.example:3000"
            harbor_origin = "http://harbor.example:5080"

            @property
            def db_path(self):
                return self.path

            @property
            def objects_dir(self):
                return os.path.join(self.data_dir, "objects")

        cfg = V1Config()
        cfg.path = self.db_path
        server = create_server(cfg, self.db_path)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 2)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        conn = http.client.HTTPConnection(
            "127.0.0.1", server.server_address[1], timeout=5)
        conn.request(
            "POST", "/api/v1/operations",
            json.dumps({"operationType": "create-application",
                        "target": {"kind": "application",
                                   "slug": "payments"}}),
            {"Content-Type": "application/json",
             "X-CRL-Admin-Token": ADMIN_TOKEN,
             "Idempotency-Key": "v1"})
        resp = conn.getresponse()
        body = json.loads(resp.read())
        conn.close()
        self.assertEqual(resp.status, 503)
        self.assertEqual(body["error"]["code"], "operations_disabled")
        with open_connection(self.db_path) as db:
            self.assertEqual(db.execute(
                "SELECT COUNT(*) FROM operations").fetchone()[0], 0)

    def test_repositories_read_filters_and_bounds(self) -> None:
        with open_connection(self.db_path) as conn:
            _seed_application(conn, "default")
            _seed_application(conn, "payments")
            _seed_scope(conn, REPOSITORY, "payments")
            _seed_scope(conn, REPOSITORY_B, "payments", status="inactive")
            conn.commit()
        status, body = self._get("/api/v1/repositories?application=payments")
        self.assertEqual(status, 200)
        self.assertEqual(body["limit"], 200)
        self.assertEqual(len(body["items"]), 2)
        self.assertEqual({i["uri"] for i in body["items"]},
                         {REPOSITORY, REPOSITORY_B})
        status, body = self._get(
            "/api/v1/repositories?status=inactive")
        self.assertEqual([i["uri"] for i in body["items"]], [REPOSITORY_B])
        status, body = self._get("/api/v1/repositories?path=team/app")
        self.assertEqual([i["uri"] for i in body["items"]], [REPOSITORY])
        for query in ("limit=0", "limit=201", "limit=x", "offset=10001",
                      "unknown=1"):
            with self.subTest(query=query):
                status, body = self._get(f"/api/v1/repositories?{query}")
                self.assertEqual(status, 400)
        status, body = self._get("/api/v1/repositories?limit=1&offset=1")
        self.assertEqual(status, 200)
        self.assertEqual(len(body["items"]), 1)

    def test_applications_read_face_fields(self) -> None:
        with open_connection(self.db_path) as conn:
            _seed_application(conn, "payments")
            _seed_application(conn, "127.0.0.1:5200/team")
            _seed_scope(conn, REPOSITORY, "payments")
            _seed_scope(conn, REPOSITORY_B, "127.0.0.1:5200/team")
            conn.commit()
        status, body = self._get("/api/v1/applications")
        self.assertEqual(status, 200)
        apps = {a["slug"]: a for a in body["applications"]}
        self.assertTrue(apps["default"]["system"])
        self.assertEqual(apps["default"]["scopeRepositoryCount"], 0)
        self.assertEqual(apps["payments"]["displayName"], "payments")
        self.assertFalse(apps["payments"]["legacy"])
        self.assertEqual(apps["payments"]["scopeRepositoryCount"], 1)
        self.assertTrue(apps["127.0.0.1:5200/team"]["legacy"])

    def test_inactive_rejects_new_tier_1_and_old_reads_still_return(self) -> None:
        with open_connection(self.db_path) as conn:
            _seed_application(conn, "default")
            _seed_scope(conn, REPOSITORY, "default", status="inactive")
            artifact_id = _seed_artifact(conn, REPOSITORY, "default")
            _seed_evidence(conn, artifact_id, REPOSITORY, "default")
            conn.commit()
        status, body = self._post({
            "operationType": "verify-artifact",
            "target": {"kind": "ociArtifact", "artifactId": artifact_id,
                       "repositoryUri": REPOSITORY,
                       "digest": "sha256:" + "0" * 64}}, "v1")
        self.assertEqual(status, 409)
        self.assertEqual(body["error"]["code"], "repository_inactive")
        status, body = self._get("/api/v1/artifacts")
        self.assertEqual(status, 200)
        self.assertEqual(len(body["artifacts"]), 1)
        status, body = self._get("/api/v1/evidence")
        self.assertEqual(status, 200)
        self.assertEqual(len(body["items"]), 1)

    def test_shared_creation_gate_maps_repository_inactive_to_409(self) -> None:
        with open_connection(self.db_path) as conn:
            _seed_application(conn, "default")
            _seed_scope(conn, REPOSITORY, "default", status="inactive")
            artifact_id = _seed_artifact(conn, REPOSITORY, "default")
            conn.commit()
        before = self._operation_counts()
        with unittest.mock.patch(
                "crl.api._reject_inactive_target", lambda *_a, **_k: None):
            status, body = self._post({
                "operationType": "verify-artifact",
                "target": {"kind": "ociArtifact", "artifactId": artifact_id,
                           "repositoryUri": REPOSITORY,
                           "digest": "sha256:" + "0" * 64}},
                "shared-gate-api")
        self.assertEqual(status, 409)
        self.assertEqual(body["error"]["code"], "repository_inactive")
        self.assertEqual(self._operation_counts(), before)

    def _operation_counts(self) -> dict:
        with open_connection(self.db_path) as conn:
            return {
                table: conn.execute(
                    f"SELECT COUNT(*) AS n FROM {table}").fetchone()[0]
                for table in ("operations", "operation_events")
            }


class ConfigCompatibilityTests(_Harness):
    def test_applications_are_accepted_ignored_warned_and_never_seeded(
        self,
    ) -> None:
        raw = _raw_doc(
            self.data_dir,
            operations={},
            applications=[{"slug": "payments", "display_name": "Payments"}])
        doc = validate_and_build_config_v2(raw)
        self.assertIn("applications_deprecated_ignored", doc.config_warnings)
        with open_connection(self.db_path) as conn:
            self.assertEqual(conn.execute(
                "SELECT COUNT(*) FROM applications").fetchone()[0], 0)

    def test_missing_target_application_fails_closed(self) -> None:
        raw = _raw_doc(self.data_dir, targets=[{
            "key": "t1", "kind": "oci_repository",
            "application": "missing-app", "adapter": "oci.default",
            "locator": {"repository": "team/app"},
        }])
        doc = validate_and_build_config_v2(raw)
        config = _V2WorkerConfig(
            doc, data_dir=self.data_dir, admin_token="t",
            raw_config_sha256="a" * 64, raw_document=raw)
        with self.assertRaises(Exception):
            Worker(config)
        with open_connection(self.db_path) as conn:
            _seed_application(conn, "missing-app")
            conn.commit()
        Worker(_V2WorkerConfig(
            doc, data_dir=self.data_dir, admin_token="t",
            raw_config_sha256="a" * 64, raw_document=raw))

    def test_management_types_are_not_config_listable(self) -> None:
        from crl.config_v2 import ConfigV2Error
        raw = _raw_doc(
            self.data_dir,
            operations={"allowed_operation_types": ["create-application"]})
        with self.assertRaises(ConfigV2Error):
            validate_and_build_config_v2(raw)


class InactiveAndWorkerTests(_Harness):
    def test_inactive_repository_is_skipped_by_tier0(self) -> None:
        with open_connection(self.db_path) as conn:
            _seed_application(conn, "default")
            _seed_scope(conn, REPOSITORY, "default", status="inactive")
            _seed_scope(conn, REPOSITORY_B, "default")
            conn.commit()
        worker = self._worker()
        loaded = worker._load_scope_repositories_for_refresh()
        self.assertEqual([entry[0] for entry in loaded], [REPOSITORY_B])

    def test_batch_planner_blocks_inactive_repository(self) -> None:
        with open_connection(self.db_path) as conn:
            _seed_application(conn, "default")
            _seed_scope(conn, REPOSITORY, "default", status="inactive")
            artifact_id = _seed_artifact(conn, REPOSITORY, "default")
            conn.commit()
            config = self.config = _V2ReadOnlyConfig(
                self.doc, data_dir=self.data_dir, listen_host="127.0.0.1",
                listen_port=0)
            plan = compute_batch_plan(
                conn, config, os.path.join(self.data_dir, "objects"),
                "fill-gaps", [artifact_id])
        item = plan["items"][0]
        self.assertEqual(item["itemStatus"], "blocked")
        self.assertEqual(item["reasonCode"], "repository_inactive")

    def test_empty_operations_worker_claim_executes_management(self) -> None:
        raw = _raw_doc(self.data_dir, operations={})
        with open_connection(self.db_path) as conn:
            conn.execute(
                "INSERT INTO operations (id, operation_type, target_kind, "
                "target_uri, request_json, requested_by, idempotency_key, "
                "status, created_at, queued_at, updated_at) VALUES "
                "('op-tier2', 'verify-artifact', 'ociArtifact', ?, '{}', "
                "'api', 'key-tier2', 'queued', ?, ?, ?)",
                (REPOSITORY, NOW, NOW, NOW))
            conn.commit()
        op = self._enqueue(
            "create-application", {"kind": "application", "slug": "payments"},
            "k1")
        self.assertEqual(self._run(op["operation"]["id"], raw), 0)
        self.assertEqual(self._row(
            "SELECT slug FROM applications WHERE slug = 'payments'")[0],
            "payments")
        self.assertEqual(self._row(
            "SELECT status FROM operations WHERE id = 'op-tier2'")[0],
            "queued")

    def test_worker_main_starts_with_empty_operations(self) -> None:
        config_path = Path(self.data_dir) / "config.json"
        raw = _raw_doc(self.data_dir, operations={})
        config_path.write_text(json.dumps(raw), encoding="utf-8")
        op = self._enqueue(
            "create-application", {"kind": "application", "slug": "payments"},
            "k1")
        env = {k: v for k, v in os.environ.items()
               if k not in ("CRL_REPOSITORY_SELECTION_OPERATIONS_ENABLED",
                            "CRL_ADMIN_TOKEN")}
        with unittest.mock.patch.dict(os.environ, env, clear=True), \
                unittest.mock.patch("sys.argv", [
                    "crl.worker", "--config", str(config_path),
                    "--run-once"]):
            from crl.worker import main
            with self.assertRaises(SystemExit) as ctx:
                main()
        self.assertEqual(ctx.exception.code, 0)
        self.assertEqual(self._row(
            "SELECT status FROM operations WHERE id = ?",
            (op["operation"]["id"],))[0], "succeeded")


if __name__ == "__main__":
    unittest.main()
