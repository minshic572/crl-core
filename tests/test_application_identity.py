"""Application identity CEs: O2 keys, atomic/idempotent creation, migration."""

from __future__ import annotations

import json
import os
import sqlite3
import tempfile
import unittest
import unittest.mock
from pathlib import Path
from types import SimpleNamespace

from crl import database
from crl.application_identity import (
    application_key_for_origin_path,
    normalize_application_key,
    normalize_display_name,
)
from crl.config_v2 import ConfigV2Error, validate_and_build_config_v2
from crl.normalized_imports import _import_source_tx
from crl.operations.queue import normalize_selection_request
from crl.scope_config_operator import (
    OperatorError,
    ScopeConsoleMixin,
    _prefix_tree_nodes,
    _redact_secret_values,
)
from crl.scope_config_pages import error_page
from crl.scope_config_session import OperatorSession, RepositoryCandidate
from crl.scope_repositories import (
    record_managed_repositories,
    repository_is_in_scope,
    scope_repository_uri,
)
from crl.shared import stable_id

HARBOR_ORIGIN = "http://127.0.0.1:5199"
OCI_ORIGIN = "http://127.0.0.1:5200"
IPV6_ORIGIN = "https://[2001:db8::1]:5080"
APP_A = "127.0.0.1:5199/a"
APP_B = "127.0.0.1:5199/b"
IPV6_APP = "[2001:db8::1]:5080/a/cilium"


def _raw_doc(*, applications=None, adapters=None, targets=None) -> dict:
    return {
        "config_version": 2,
        "runtime": {
            "data_dir": "data", "listen_host": "127.0.0.1",
            "listen_port": 8080,
        },
        "limits": {
            "request_timeout_seconds": 5, "max_response_bytes": 1 << 20,
            "max_pages": 4, "page_size": 10, "max_attempts": 2,
        },
        "adapters": adapters or [
            {
                "id": "harbor.obs", "implementation": "builtin.harbor.v1",
                "registry_origin": HARBOR_ORIGIN, "allow_http": True,
                "registry_credential": {"type": "none"}, "token_realms": [],
            },
            {
                "id": "oci.registry",
                "implementation": "builtin.oci-distribution.v1",
                "registry_origin": HARBOR_ORIGIN, "allow_http": True,
                "registry_credential": {"type": "none"}, "token_realms": [],
            },
            {
                "id": "oci.shop",
                "implementation": "builtin.oci-distribution.v1",
                "registry_origin": OCI_ORIGIN, "allow_http": True,
                "registry_credential": {"type": "none"}, "token_realms": [],
            },
        ],
        "applications": applications if applications is not None else [
            {"slug": APP_A}],
        "targets": targets or [],
        "verification_policies": [],
    }


def _migrate(db_path: str) -> None:
    conn = database.connect(db_path)
    try:
        database.migrate(conn)
    finally:
        conn.close()


def _seed_operation(conn: sqlite3.Connection, op_id: str) -> str:
    conn.execute(
        "INSERT INTO operations (id, operation_type, target_kind, target_uri, "
        "request_json, requested_by, idempotency_key, status, created_at, "
        "queued_at, updated_at) VALUES (?, 'sync-repository-selection', "
        "'ociRepository', 'selection', '{}', 'test', ?, 'succeeded', "
        "'2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00', "
        "'2026-01-01T00:00:00+00:00')",
        (op_id, f"key-{op_id}"),
    )
    return op_id


def _applications(conn: sqlite3.Connection) -> dict[str, dict]:
    rows = conn.execute(
        "SELECT id, slug, display_name FROM applications ORDER BY slug"
    ).fetchall()
    return {row["slug"]: dict(row) for row in rows}


class ApplicationIdentityTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.data_dir = tmp.name
        self.db_path = os.path.join(self.data_dir, "crl.db")
        _migrate(self.db_path)

    def _record(self, entries, *, op_id="op-1", configured=None) -> None:
        conn = database.connect(self.db_path)
        try:
            conn.execute("BEGIN IMMEDIATE")
            try:
                _seed_operation(conn, op_id)
                record_managed_repositories(
                    conn, adapter_id="harbor.obs", entries=entries,
                    source_operation_id=op_id,
                    managed_at="2026-01-01T00:00:00+00:00",
                    configured_display_names=configured,
                )
                conn.commit()
            except Exception:
                conn.rollback()
                raise
        finally:
            conn.close()

    def test_ce_app_o2_distinct(self):
        doc = validate_and_build_config_v2(_raw_doc(applications=[
            {"slug": APP_A}, {"slug": APP_B}]))
        self.assertEqual([a.slug for a in doc.applications], [APP_A, APP_B])
        self._record([
            (scope_repository_uri(HARBOR_ORIGIN, "a/cilium"), APP_A),
            (scope_repository_uri(HARBOR_ORIGIN, "b/cilium"), APP_B),
        ])
        conn = database.connect(self.db_path)
        try:
            self.assertEqual(set(_applications(conn)), {APP_A, APP_B})
            scope = {
                row["application"] for row in conn.execute(
                    "SELECT application FROM scope_repositories")
            }
            self.assertEqual(scope, {APP_A, APP_B})
            self.assertTrue(repository_is_in_scope(
                conn, scope_repository_uri(HARBOR_ORIGIN, "a/cilium")))
            self.assertTrue(repository_is_in_scope(
                conn, scope_repository_uri(HARBOR_ORIGIN, "b/cilium")))
        finally:
            conn.close()

    def test_ce_app_create_atomic(self):
        conn = database.connect(self.db_path)
        try:
            conn.execute("BEGIN IMMEDIATE")
            _seed_operation(conn, "op-rollback")
            record_managed_repositories(
                conn, adapter_id="harbor.obs",
                entries=[(scope_repository_uri(HARBOR_ORIGIN, "a/app"),
                          APP_A)],
                source_operation_id="op-rollback",
                managed_at="2026-01-01T00:00:00+00:00")
            conn.rollback()
        finally:
            conn.close()
        conn = database.connect(self.db_path)
        try:
            self.assertEqual(_applications(conn), {})
            self.assertEqual(conn.execute(
                "SELECT COUNT(*) AS n FROM scope_repositories"
            ).fetchone()["n"], 0)
        finally:
            conn.close()
        self._record([(scope_repository_uri(HARBOR_ORIGIN, "a/app"), APP_A)],
                     op_id="op-commit")
        conn = database.connect(self.db_path)
        try:
            self.assertEqual(set(_applications(conn)), {APP_A})
            self.assertEqual(conn.execute(
                "SELECT COUNT(*) AS n FROM scope_repositories"
            ).fetchone()["n"], 1)
        finally:
            conn.close()

    def test_ce_app_idempotent(self):
        uri = scope_repository_uri(HARBOR_ORIGIN, "a/app")
        self._record([(uri, APP_A, "First")], op_id="op-first")
        conn = database.connect(self.db_path)
        try:
            first = _applications(conn)[APP_A]
        finally:
            conn.close()
        self._record([(uri, APP_A, "Second")], op_id="op-second")
        conn = database.connect(self.db_path)
        try:
            apps = _applications(conn)
            self.assertEqual(len(apps), 1)
            self.assertEqual(apps[APP_A]["id"], stable_id("app", APP_A))
            self.assertEqual(apps[APP_A]["display_name"], "First")
            self.assertEqual(conn.execute(
                "SELECT COUNT(*) AS n FROM scope_repositories"
            ).fetchone()["n"], 1)
        finally:
            conn.close()
        self.assertEqual(first["id"], stable_id("app", APP_A))

    def test_ce_app_nickname_display_only(self):
        uri_a = scope_repository_uri(HARBOR_ORIGIN, "a/app")
        uri_b = scope_repository_uri(HARBOR_ORIGIN, "b/app")
        self._record([
            (uri_a, APP_A, "cilium"),
            (uri_b, APP_B, "cilium"),
        ])
        conn = database.connect(self.db_path)
        try:
            apps = _applications(conn)
            self.assertEqual(apps[APP_A]["display_name"], "cilium")
            self.assertEqual(apps[APP_B]["display_name"], "cilium")
            self.assertNotEqual(apps[APP_A]["id"], apps[APP_B]["id"])
            self.assertTrue(repository_is_in_scope(conn, uri_a))
            self.assertTrue(repository_is_in_scope(conn, uri_b))
        finally:
            conn.close()

    def test_ce_app_import_keeps_nickname(self):
        conn = database.connect(self.db_path)
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                "INSERT INTO applications (id, slug, display_name, created_at) "
                "VALUES (?, ?, ?, ?)",
                (stable_id("app", APP_A), APP_A, "Keep me",
                 "2026-01-01T00:00:00+00:00"))
            source = SimpleNamespace(
                application=SimpleNamespace(slug=APP_A,
                                            display_name="overwrite"),
                repository=SimpleNamespace(
                    id="repo-1", canonical_uri="https://example.invalid/r.git",
                    provider="gitea", provider_external_ref=None,
                    web_url=None),
                revisions=(), target_key="gitea:r",
            )
            batch = SimpleNamespace(source=source, ci=None)
            _import_source_tx(conn, batch, [])
            conn.commit()
        finally:
            conn.close()
        conn = database.connect(self.db_path)
        try:
            self.assertEqual(
                _applications(conn)[APP_A]["display_name"], "Keep me")
        finally:
            conn.close()

    def test_ce_app_closed_set(self):
        from crl.application_identity import DEFAULT_APPLICATION
        from crl.scope_config_operator import OperatorRuntime
        doc = validate_and_build_config_v2(_raw_doc(applications=[
            {"slug": APP_A}]))
        session = OperatorSession(csrf_token="c" * 64)
        session.adapter_id = "harbor.obs"
        runtime = OperatorRuntime(
            doc=doc, base_raw=_raw_doc(applications=[{"slug": APP_A}]),
            assembly=None, resolver=None, listen_host="127.0.0.1",
            port=8080, session=session, data_dir=self.data_dir)
        session.upsert_candidate(RepositoryCandidate(
            registry_origin=HARBOR_ORIGIN, repository="acme/app",
            source="manual-single", observed_at="t",
            completeness="partial"))
        handler = _ClosedSetHandler(runtime)
        closed = handler._closed_application_keys(session)
        node_key = "127.0.0.1:5199/acme"
        self.assertIn(DEFAULT_APPLICATION, closed)
        self.assertIn(APP_A, closed)
        self.assertIn(node_key, closed)
        self.assertEqual(
            handler._require_closed_application(session, node_key), node_key)
        with self.assertRaises(OperatorError) as raised:
            handler._require_closed_application(session, "evil")
        self.assertEqual(raised.exception.code, "operator_unknown_application")
        self.assertEqual(raised.exception.rejected_value, "evil")
        self.assertIn(APP_A, raised.exception.allowed_keys)
        conn = database.connect(self.db_path)
        try:
            self.assertEqual(_applications(conn), {})
            self.assertEqual(conn.execute(
                "SELECT COUNT(*) AS n FROM scope_repositories"
            ).fetchone()["n"], 0)
        finally:
            conn.close()

    def test_ce_app_default_builtin(self):
        doc = validate_and_build_config_v2(_raw_doc(applications=[]))
        self.assertEqual(
            doc.applications, ())
        uri = scope_repository_uri(HARBOR_ORIGIN, "root/repo")
        self._record([(uri, "default")], op_id="op-default")
        conn = database.connect(self.db_path)
        try:
            self.assertEqual(
                _applications(conn)["default"]["display_name"], "default")
        finally:
            conn.close()

        self._record([(uri, "default")], op_id="op-default-2",
                     configured={"default": "Built In"})
        conn = database.connect(self.db_path)
        try:
            apps = _applications(conn)
            self.assertEqual(len(apps), 1)
            self.assertEqual(apps["default"]["display_name"], "default")
        finally:
            conn.close()

    def test_ce_app_prefill_valid(self):
        from crl.scope_config_operator import OperatorRuntime
        doc = validate_and_build_config_v2(_raw_doc(adapters=[{
            "id": "oci.ipv6",
            "implementation": "builtin.oci-distribution.v1",
            "registry_origin": IPV6_ORIGIN,
            "allow_http": False,
            "registry_credential": {"type": "none"},
            "token_realms": [],
        }], applications=[]))
        session = OperatorSession(csrf_token="c" * 64)
        session.adapter_id = "oci.ipv6"
        runtime = OperatorRuntime(
            doc=doc, base_raw=_raw_doc(adapters=[{
                "id": "oci.ipv6",
                "implementation": "builtin.oci-distribution.v1",
                "registry_origin": IPV6_ORIGIN,
                "allow_http": False,
                "registry_credential": {"type": "none"},
                "token_realms": [],
            }], applications=[]),
            assembly=None, resolver=None, listen_host="127.0.0.1",
            port=8080, session=session, data_dir=self.data_dir)
        session.upsert_candidate(RepositoryCandidate(
            registry_origin=IPV6_ORIGIN, repository="a/cilium/app",
            source="manual-single", observed_at="t",
            completeness="partial"))
        nodes, ok = _prefix_tree_nodes(runtime, session)
        self.assertTrue(ok)
        by_prefix = {node["prefix"]: node for node in nodes}
        self.assertEqual(by_prefix[""]["application"], "")
        self.assertEqual(by_prefix["a/cilium"]["application"], IPV6_APP)
        self.assertEqual(normalize_application_key(IPV6_APP), IPV6_APP)

        long_session = OperatorSession(csrf_token="d" * 64)
        long_session.adapter_id = "oci.ipv6"
        long_session.upsert_candidate(RepositoryCandidate(
            registry_origin=IPV6_ORIGIN,
            repository="a/" + "x" * 600 + "/child",
            source="manual-single", observed_at="t",
            completeness="partial"))
        nodes, _ok = _prefix_tree_nodes(runtime, long_session)
        by_prefix = {node["prefix"]: node for node in nodes}
        self.assertEqual(by_prefix["a/" + "x" * 600]["application"], "")

    def test_ce_app_error_actionable(self):
        html_text = error_page(
            "operator_unknown_application",
            "application is not in the available set",
            rejected_value="<script>bad</script>",
            allowed_keys=["127.0.0.1:5199/a", "default"],
            allowed_total=3,
            return_path="/candidates",
        )
        self.assertIn("&lt;script&gt;bad&lt;/script&gt;", html_text)
        self.assertNotIn("<script>", html_text)
        self.assertIn("127.0.0.1:5199/a", html_text)
        self.assertIn("1 more key(s) not shown", html_text)
        self.assertIn('href="/candidates"', html_text)
        self.assertIn("Back to selection", html_text)
        self.assertLess(len(html_text), 4096)

    def test_ce_app_migration(self):
        sql_001 = Path(database.__file__).resolve().parent.parent / "migrations"
        sql_001 = (sql_001 / "001_crl_core_baseline.sql").read_text("utf-8")
        conn = sqlite3.connect(":memory:")
        conn.row_factory = sqlite3.Row
        try:
            conn.executescript(sql_001)
            database._ensure_migrations_table(conn)
            conn.execute(
                "INSERT INTO schema_migrations (version, name, checksum, "
                "applied_at) VALUES (1, '001_crl_core_baseline', ?, ?)",
                (database._migration_checksum(sql_001),
                 "2026-01-01T00:00:00+00:00"))
            _seed_operation(conn, "op-legacy")
            conn.execute(
                "INSERT INTO scope_repositories (repository_uri, adapter_id, "
                "application, managed_at, source_operation_id) VALUES "
                "('oci://harbor.crl:5080/legacy/repo', 'harbor.obs', "
                "'legacy_app', '2026-01-01T00:00:00+00:00', 'op-legacy')")
            conn.commit()
            before = dict(conn.execute(
                "SELECT * FROM scope_repositories").fetchone())
            applied = database.migrate(conn)
            self.assertEqual(applied, ["002_application_identity"])
            after = dict(conn.execute(
                "SELECT * FROM scope_repositories").fetchone())
            self.assertEqual(after, before)
            indexes = {row["name"] for row in conn.execute(
                "PRAGMA index_list(scope_repositories)")}
            self.assertIn("idx_scope_repositories_adapter", indexes)
            self.assertEqual(conn.execute(
                "PRAGMA foreign_key_check").fetchall(), [])
            checksum = conn.execute(
                "SELECT checksum FROM schema_migrations WHERE name = ?",
                ("002_application_identity",)).fetchone()["checksum"]
            self.assertEqual(
                checksum,
                database._migration_checksum(database._read_migration(
                    "002_application_identity.sql")))
            conn.execute(
                "INSERT INTO scope_repositories (repository_uri, adapter_id, "
                "application, managed_at, source_operation_id) VALUES "
                "('oci://h/after-upgrade', 'h', 'default', "
                "'2026-01-01T00:00:00+00:00', 'op-legacy')")
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute(
                    "INSERT INTO scope_repositories (repository_uri, "
                    "adapter_id, application, managed_at, source_operation_id) "
                    "VALUES ('oci://h/nul-after-upgrade', 'h', ?, "
                    "'2026-01-01T00:00:00+00:00', 'op-legacy')",
                    ("h/a" + "\x00" + "x" * 600,))
        finally:
            conn.close()

    def test_ce_app_migration_failure_rolls_back(self):
        conn = database.connect(self.db_path)
        try:
            _seed_operation(conn, "op-rollback-migration")
            conn.execute(
                "INSERT INTO scope_repositories (repository_uri, adapter_id, "
                "application, managed_at, source_operation_id) VALUES "
                "('oci://harbor.crl:5080/a/repo', 'harbor.obs', "
                "'legacy_app', '2026-01-01T00:00:00+00:00', "
                "'op-rollback-migration')")
            conn.commit()
            real = database._read_migration

            def broken(name):
                if name == "002_application_identity.sql":
                    return (
                        "ALTER TABLE scope_repositories "
                        "RENAME TO scope_repositories_broken;\n"
                        "SELECT * FROM missing_application_identity_table;\n")
                return real(name)

            with unittest.mock.patch.object(
                    database, "_read_migration", side_effect=broken):
                with self.assertRaises(database.MigrationError):
                    database.migrate(conn)
            self.assertEqual(conn.execute(
                "SELECT application FROM scope_repositories"
            ).fetchone()["application"], "legacy_app")
            self.assertIsNotNone(conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' "
                "AND name = 'scope_repositories'").fetchone())
        finally:
            conn.close()

    def test_ce_app_len(self):
        too_long = "harbor.crl:5080/" + "a" * 600
        with self.assertRaises(ValueError):
            normalize_application_key(too_long)
        with self.assertRaises(ConfigV2Error):
            validate_and_build_config_v2(_raw_doc(applications=[
                {"slug": too_long}]))
        request = {
            "schema": "crl-repository-selection-sync-v1",
            "adapterId": "oci.registry",
            "targets": [{
                "repository": "a/app", "tags": [], "digests": [],
                "application": too_long, "followRepositoryTags": True,
            }],
        }
        with self.assertRaises(ValueError):
            normalize_selection_request(request)
        self.assertIsNone(application_key_for_origin_path(
            HARBOR_ORIGIN, "a/" + "b" * 500))

    def _insert_scope_application(
        self, application: str, *, repository: str,
    ) -> None:
        conn = database.connect(self.db_path)
        try:
            conn.execute(
                "INSERT INTO scope_repositories (repository_uri, adapter_id, "
                "application, managed_at, source_operation_id) VALUES "
                "(?, 'h', ?, '2026-01-01T00:00:00+00:00', 'op-check')",
                (f"oci://h/{repository}", application),
            )
            conn.commit()
        finally:
            conn.close()

    def test_ce_app_db_check_rejects_nul_and_byte_overflow(self):
        conn = database.connect(self.db_path)
        try:
            _seed_operation(conn, "op-check")
            conn.commit()
        finally:
            conn.close()
        rejected = {
            "nul_short": "h/a" + "\x00" + "b",
            "nul_start": "\x00" + "x" * 603,
            "nul_middle": "h/a" + "\x00" + "x" * 600,
            "nul_end": "h/a" + "x" * 600 + "\x00",
            "ascii_513": "h/" + "a" * 511,
            "multibyte_514": "h/" + "é" * 256,
        }
        for name, application in rejected.items():
            with self.subTest(name=name):
                with self.assertRaises(sqlite3.IntegrityError):
                    self._insert_scope_application(
                        application, repository=name)
        accepted = {
            "default": "default",
            "o2_512": "h/" + "a" * 510,
            "legacy_128": "A" + "a" * 127,
        }
        for name, application in accepted.items():
            with self.subTest(name=name):
                self._insert_scope_application(
                    application, repository=name)
        conn = database.connect(self.db_path)
        try:
            self.assertEqual(conn.execute(
                "SELECT COUNT(*) AS n FROM scope_repositories"
            ).fetchone()["n"], 3)
        finally:
            conn.close()

    def test_ce_app_code_rejects_nul_zero_write(self):
        session = OperatorSession(csrf_token="n" * 64)
        handler = _CapturingHandler(SimpleNamespace(
            applications=lambda: ["default"],
            registry_adapters=lambda: [],
            data_dir=self.data_dir,
            assembly=None,
            resolver=None,
        ))
        before = {}
        conn = database.connect(self.db_path)
        try:
            before = {
                table: conn.execute(
                    f"SELECT COUNT(*) AS n FROM {table}").fetchone()["n"]
                for table in ("applications", "scope_repositories")
            }
        finally:
            conn.close()
        for value in (
            "\x00" + "a" * 10,
            "h/" + "\x00" + "a",
            "h/a" + "\x00",
        ):
            with self.subTest(application=value):
                with self.assertRaises(OperatorError):
                    handler._require_closed_application(session, value)
        with self.assertRaises(OperatorError):
            handler._require_display_name(
                session, "nick" + "\x00" + "name")
        self.assertEqual(
            normalize_application_key("h/" + "a" * 510),
            "h/" + "a" * 510)
        with self.assertRaises(ValueError):
            normalize_application_key("h/" + "a" * 511)
        conn = database.connect(self.db_path)
        try:
            after = {
                table: conn.execute(
                    f"SELECT COUNT(*) AS n FROM {table}").fetchone()["n"]
                for table in ("applications", "scope_repositories")
            }
        finally:
            conn.close()
        self.assertEqual(after, before)

    def test_ce_app_ipv6(self):
        self.assertEqual(
            application_key_for_origin_path(IPV6_ORIGIN, "a/cilium"),
            IPV6_APP)
        doc = validate_and_build_config_v2(_raw_doc(
            applications=[{"slug": IPV6_APP}],
            adapters=[{
                "id": "oci.ipv6",
                "implementation": "builtin.oci-distribution.v1",
                "registry_origin": IPV6_ORIGIN,
                "allow_http": False,
                "registry_credential": {"type": "none"},
                "token_realms": [],
            }]))
        self.assertEqual(doc.applications[0].slug, IPV6_APP)
        uri = scope_repository_uri(IPV6_ORIGIN, "a/cilium")
        self._record([(uri, IPV6_APP)], op_id="op-ipv6")
        conn = database.connect(self.db_path)
        try:
            self.assertEqual(set(_applications(conn)), {IPV6_APP})
            self.assertEqual(conn.execute(
                "SELECT application FROM scope_repositories"
            ).fetchone()["application"], IPV6_APP)
        finally:
            conn.close()

    def test_ce_app_authority_delegated(self):
        invalid = [
            "[:::]:5080/a/cilium",
            "[::1::]:5080/a/cilium",
            "[2001:DB8::1]:5080/a/cilium",
            "[fe80::1%25eth0]:5080/a/cilium",
            "user@host:5080/a/cilium",
            "host:0/a/cilium",
            "host:65536/a/cilium",
            "host:05080/a/cilium",
            "[2001:db8::1/a/cilium",
        ]
        for key in invalid:
            with self.subTest(key=key):
                with self.assertRaises(ValueError):
                    normalize_application_key(key)
        for origin in (
            "https://[:::]:5080", "https://[::1::]:5080",
            "https://[fe80::1%25eth0]:5080",
            "https://user@host:5080", "https://host:0",
            "https://host:65536",
        ):
            with self.subTest(origin=origin):
                self.assertIsNone(
                    application_key_for_origin_path(origin, "a/cilium"))
        self.assertEqual(
            application_key_for_origin_path(
                "https://[2001:DB8::1]:5080", "a/cilium"),
            IPV6_APP)
        self.assertEqual(
            application_key_for_origin_path(
                "https://host:05080", "a/cilium"),
            "host:5080/a/cilium")

    def test_ce_app_secret_exits(self):
        for value in ("a\x00b/c", "a b/c", "a\nb/c"):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    normalize_application_key(value)
        with self.assertRaises(ValueError):
            normalize_display_name("nick\x00name")
        html_text = error_page(
            "operator_input_rejected", "invalid application",
            rejected_value="\x00<secret>", allowed_keys=[APP_A],
            return_path="/candidates")
        self.assertNotIn("<secret>", html_text)
        self.assertIn("&lt;secret&gt;", html_text)
        with unittest.mock.patch.dict(
                os.environ, {"CRL_FAKE_TOKEN": "supersecret-value"}):
            self.assertEqual(
                _redact_secret_values("x supersecret-value y"),
                "x [redacted] y")
        conn = database.connect(self.db_path)
        try:
            self.assertEqual(_applications(conn), {})
        finally:
            conn.close()


class SecretBoundaryRedactionTests(unittest.TestCase):
    """AI-R1-F1: redact the FULL rejection context before truncating."""

    def setUp(self) -> None:
        self.secret = "S3cret-" + "q" * 13
        self.runtime = SimpleNamespace(
            applications=lambda: ["default"],
            registry_adapters=lambda: [],
            data_dir=os.path.join(tempfile.gettempdir(), "crl-no-db"),
            assembly=None,
            resolver=None,
        )
        self.session = OperatorSession(csrf_token="s" * 64)
        self.handler = _CapturingHandler(self.runtime)
        self.env = unittest.mock.patch.dict(
            os.environ, {"CRL_AUDIT_PASSWORD": self.secret})
        self.env.start()
        self.addCleanup(self.env.stop)

    def _reject(self, value: str) -> tuple[int, str]:
        with self.assertRaises(OperatorError) as raised:
            self.handler._require_closed_application(self.session, value)
        self.handler._refused_error(raised.exception)
        status, html_text = self.handler.pages[-1]
        return status, html_text

    def _assert_actionable_without_secret(
        self, html_text: str, secret_prefix: str = "",
        return_href: str = "/scope/",
    ) -> None:
        self.assertFalse(self.secret in html_text, "full secret present")
        if secret_prefix:
            self.assertFalse(
                secret_prefix in html_text,
                "recognizable secret prefix present")
        self.assertIn("default", html_text)
        self.assertIn(f'href="{return_href}"', html_text)

    def test_secret_before_boundary(self):
        status, html_text = self._reject(self.secret + "/tail")
        self.assertEqual(status, 400)
        self._assert_actionable_without_secret(html_text)

    def test_secret_crossing_128_boundary(self):
        value = "h/" + "a" * 118 + self.secret
        self.assertEqual(value.index(self.secret), 120)
        status, html_text = self._reject(value)
        self.assertEqual(status, 400)
        self._assert_actionable_without_secret(
            html_text, self.secret[:8])

    def test_secret_after_128_boundary(self):
        value = "h/" + "a" * 200 + self.secret
        status, html_text = self._reject(value)
        self.assertEqual(status, 400)
        self._assert_actionable_without_secret(html_text)

    def test_nickname_secret_crossing_boundary(self):
        value = "n" * 118 + self.secret
        with self.assertRaises(OperatorError) as raised:
            self.handler._require_display_name(self.session, value)
        self.handler._refused_error(raised.exception)
        status, html_text = self.handler.pages[-1]
        self.assertEqual(status, 400)
        self._assert_actionable_without_secret(
            html_text, self.secret[:8], return_href="/scope/candidates")

    def test_overlong_application_secret(self):
        value = "h/" + "a" * 500 + self.secret
        status, html_text = self._reject(value)
        self.assertEqual(status, 400)
        self._assert_actionable_without_secret(html_text)

    def test_resolver_secret_crossing_boundary(self):
        resolver_secret = "Z9xQ7pL2mN4v"
        runtime = SimpleNamespace(
            applications=lambda: ["default"],
            registry_adapters=lambda: [],
            data_dir=self.runtime.data_dir,
            assembly=SimpleNamespace(
                secrets=SimpleNamespace(selectors=("TEST_SELECTOR",))),
            resolver=SimpleNamespace(
                resolve=lambda selector: resolver_secret
                if selector == "TEST_SELECTOR" else None),
        )
        handler = _CapturingHandler(runtime)
        value = "h/" + "a" * 118 + resolver_secret
        with self.assertRaises(OperatorError) as raised:
            handler._require_closed_application(self.session, value)
        handler._refused_error(raised.exception)
        status, html_text = handler.pages[-1]
        self.assertEqual(status, 400)
        self.assertFalse(
            resolver_secret in html_text, "full resolver secret present")
        self.assertFalse(
            resolver_secret[:8] in html_text,
            "recognizable resolver secret prefix present")
        self.assertIn("default", html_text)
        self.assertIn('href="/scope/"', html_text)

    def test_refused_error_redacts_full_context_before_page(self):
        error = OperatorError(
            "operator_input_rejected",
            "application key is invalid",
            rejected_value="h/" + "a" * 118 + self.secret,
            allowed_keys=["default"],
            return_path="/scope/",
        )
        self.handler._refused_error(error)
        status, html_text = self.handler.pages[-1]
        self.assertEqual(status, 400)
        self._assert_actionable_without_secret(
            html_text, self.secret[:8])


class _CapturingHandler(ScopeConsoleMixin):
    def __init__(self, runtime) -> None:
        self.runtime = runtime
        self.pages: list[tuple[int, str]] = []

    def _page(self, status: int, html_text: str) -> None:
        self.pages.append((status, html_text))


class ShortSecretRedactionTests(unittest.TestCase):
    """AI-XR1-F1: every non-empty configured secret participates in redaction."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.data_dir = tmp.name
        self.db_path = os.path.join(self.data_dir, "crl.db")
        _migrate(self.db_path)
        self.session = OperatorSession(csrf_token="x" * 64)

    def _runtime(self, resolver_secret: str | None = None):
        assembly = None
        resolver = None
        if resolver_secret is not None:
            assembly = SimpleNamespace(
                secrets=SimpleNamespace(selectors=("XR_SELECTOR",)))
            resolver = SimpleNamespace(
                resolve=lambda selector: resolver_secret
                if selector == "XR_SELECTOR" else None)
        return SimpleNamespace(
            applications=lambda: ["default"],
            registry_adapters=lambda: [],
            data_dir=self.data_dir,
            assembly=assembly,
            resolver=resolver,
        )

    def _render_key_rejection(self, secret: str, runtime) -> str:
        handler = _CapturingHandler(runtime)
        with self.assertRaises(OperatorError) as raised:
            handler._require_closed_application(
                self.session, "h/" + secret)
        handler._refused_error(raised.exception)
        return handler.pages[-1][1]

    def _render_nickname_rejection(self, secret: str, runtime) -> str:
        handler = _CapturingHandler(runtime)
        with self.assertRaises(OperatorError) as raised:
            handler._require_display_name(
                self.session, secret + "\x01")
        handler._refused_error(raised.exception)
        return handler.pages[-1][1]

    def test_short_env_secret_key_and_nickname(self):
        secret = "Q7mZ2pK"
        with unittest.mock.patch.dict(
                os.environ, {"CRL_XR_PASSWORD": secret}, clear=True):
            runtime = self._runtime()
            key_html = self._render_key_rejection(secret, runtime)
            nickname_html = self._render_nickname_rejection(secret, runtime)
        for html_text in (key_html, nickname_html):
            self.assertFalse(
                secret in html_text, "short env secret present")
            self.assertFalse(
                secret[:4] in html_text, "short env secret prefix present")
            self.assertIn("default", html_text)
            self.assertIn('href="/scope/', html_text)

    def test_short_resolver_secret_key_and_nickname(self):
        secret = "R4tV8nB"
        runtime = self._runtime(resolver_secret=secret)
        with unittest.mock.patch.dict(os.environ, {}, clear=True):
            key_html = self._render_key_rejection(secret, runtime)
            nickname_html = self._render_nickname_rejection(secret, runtime)
        for html_text in (key_html, nickname_html):
            self.assertFalse(
                secret in html_text, "short resolver secret present")
            self.assertFalse(
                secret[:4] in html_text,
                "short resolver secret prefix present")
            self.assertIn("default", html_text)
            self.assertIn('href="/scope/', html_text)

    def test_eight_character_control_still_redacted(self):
        secret = "Q7mZ2pK9"
        with unittest.mock.patch.dict(
                os.environ, {"CRL_XR_PASSWORD": secret}, clear=True):
            runtime = self._runtime()
            key_html = self._render_key_rejection(secret, runtime)
            nickname_html = self._render_nickname_rejection(secret, runtime)
        for html_text in (key_html, nickname_html):
            self.assertFalse(secret in html_text, "control secret present")
            self.assertIn("default", html_text)

    def test_short_secret_nickname_rejected_with_zero_writes(self):
        secret = "Z2kP9vA"
        runtime = self._runtime(resolver_secret=secret)
        handler = _CapturingHandler(runtime)
        before = self.session.snapshot()
        with unittest.mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(OperatorError):
                handler._require_display_name(self.session, secret)
        after = self.session.snapshot()
        self.assertEqual(after, before)
        self.assertFalse(secret in json.dumps(after, default=str))
        conn = database.connect(self.db_path)
        try:
            counts = {
                table: conn.execute(
                    f"SELECT COUNT(*) AS n FROM {table}").fetchone()["n"]
                for table in (
                    "applications", "scope_repositories", "operations")
            }
        finally:
            conn.close()
        self.assertEqual(
            counts,
            {"applications": 0, "scope_repositories": 0, "operations": 0})


class _ClosedSetHandler(ScopeConsoleMixin):
    def __init__(self, runtime) -> None:
        self.runtime = runtime


class RequestThreadNoWriteIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        import http.client
        import threading
        import urllib.parse
        from http.server import ThreadingHTTPServer

        from crl.config_v2_assembly import DictSecretResolver
        from crl.scope_config_operator import OperatorHandler, build_runtime

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.data_dir = tmp.name
        db_path = os.path.join(self.data_dir, "crl.db")
        _migrate(db_path)
        raw = _raw_doc(applications=[{"slug": "127.0.0.1:5199/acme"}])
        raw["runtime"]["data_dir"] = self.data_dir
        doc = validate_and_build_config_v2(raw)
        runtime = build_runtime(
            doc=doc, base_raw=raw, resolver=DictSecretResolver({}),
            listen_host="127.0.0.1", port=0, data_dir=self.data_dir)

        class _Handler(OperatorHandler):
            pass

        _Handler.runtime = runtime
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        runtime.port = self.server.server_address[1]
        thread = threading.Thread(
            target=self.server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.runtime = runtime
        self.origin = f"http://127.0.0.1:{runtime.port}"
        self._http = http.client
        self._quote = urllib.parse.quote_plus

    def _post(self, path, fields, *, origin=True):
        pairs = [("csrf_token", self.runtime.session.csrf_token), *fields]
        body = "&".join(
            f"{self._quote(name)}={self._quote(value)}"
            for name, value in pairs).encode()
        headers = {
            "Content-Type": "application/x-www-form-urlencoded",
            "Content-Length": str(len(body)),
        }
        if origin:
            headers["Origin"] = self.origin
        conn = self._http.HTTPConnection(
            "127.0.0.1", self.runtime.port, timeout=10)
        try:
            conn.request("POST", path, body=body, headers=headers)
            response = conn.getresponse()
            return response.status, response.read()
        finally:
            conn.close()

    def test_ce_app_reqthread_nowrite(self):
        status, _body = self._post(
            "/select", [("adapter_id", "harbor.obs")])
        self.assertEqual(status, 303)
        status, _body = self._post("/select", [("single", "acme/app")])
        self.assertEqual(status, 303)
        status, _body = self._post("/select", [
            ("group", "acme"),
            ("application", "127.0.0.1:5199/acme"),
            ("select_group", "1"),
        ])
        self.assertEqual(status, 303)
        version = self.runtime.session.version
        status, _body = self._post(
            "/confirm", [("version", str(version)), ("confirm_ack", "on")])
        self.assertEqual(status, 303)
        conn = database.connect(os.path.join(self.data_dir, "crl.db"))
        try:
            self.assertEqual(conn.execute(
                "SELECT COUNT(*) AS n FROM applications"
            ).fetchone()["n"], 0)
            self.assertEqual(conn.execute(
                "SELECT COUNT(*) AS n FROM scope_repositories"
            ).fetchone()["n"], 0)
            self.assertGreaterEqual(conn.execute(
                "SELECT COUNT(*) AS n FROM operations"
            ).fetchone()["n"], 1)
            self.assertGreaterEqual(conn.execute(
                "SELECT COUNT(*) AS n FROM operation_events"
            ).fetchone()["n"], 1)
        finally:
            conn.close()



if __name__ == "__main__":
    unittest.main()
