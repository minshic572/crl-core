"""v0.1 scope-discovery-sync — Artifact evidence sync write route tests.

S0 coverage for ``POST /api/v1/artifacts/{artifactId}/sync-evidence`` over a
temporary database and a loopback API server:

- CE-SYNC-NOTOKEN / CE-SYNC-GATE-CLOSED: the Admin Token write gate and the
  fixed execution gate both fail closed with zero Operation rows;
- CE-SYNC-OUT-OF-SCOPE: an artifact whose repository is not in
  ``scope_repositories`` is refused with a stable code and zero writes;
- CE-SCOPE-REQTHREAD: the request thread never opens the network, never writes
  a scope/artifact row, and enqueues exactly one follow Operation;
- CE-SECRET-EXITS: credential/url/token/header body fields are rejected and no
  Secret value reaches the response or the stored request;
- CE-SYNC-IDEMPOTENT: the effective key is the client key when supplied, else
  derived deterministically from the canonical follow content, so different
  repositories never collide, a same-key repeat folds to one Operation, and a
  client key reused for different content is an ``idempotency_conflict``.

No external network: the server binds 127.0.0.1 on an ephemeral port and the
route itself performs no network call.
"""

from __future__ import annotations

import http.client
import json
import os
import sys
import tempfile
import threading
import unittest
import unittest.mock
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from crl.api import _V2ReadOnlyConfig, _load_static_files, create_server
from crl.config_v2 import validate_and_build_config_v2
from crl.database import connect, migrate, open_connection
from crl.scope_repositories import scope_repository_uri

ADAPTER = "oci.default"
APPLICATION = "example.com/example"
ORIGIN = "http://127.0.0.1:5999"
REPOSITORY = "team/app"
OTHER_REPOSITORY = "team/other"
REPO_URI = scope_repository_uri(ORIGIN, REPOSITORY)
OTHER_REPO_URI = scope_repository_uri(ORIGIN, OTHER_REPOSITORY)
ARTIFACT_ID = "art-" + "a" * 64
OTHER_ARTIFACT_ID = "art-" + "c" * 64
DIGEST_HEX = "b" * 64
ADMIN_TOKEN = "admin-token"


class ArtifactSyncEvidenceTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.data_dir = Path(self._tmp.name) / "data"
        self.data_dir.mkdir(parents=True)
        self._env = unittest.mock.patch.dict(os.environ, {
            "CRL_ADMIN_TOKEN": ADMIN_TOKEN,
            "CRL_REPOSITORY_SELECTION_OPERATIONS_ENABLED": "1",
        })
        self._env.start()
        self.addCleanup(self._env.stop)
        self._server = None
        self.db_path = None

    # -- harness ------------------------------------------------------------

    def _raw_doc(self) -> dict:
        return {
            "config_version": 2,
            "runtime": {"data_dir": str(self.data_dir),
                        "listen_host": "127.0.0.1", "listen_port": 8080},
            "limits": {"request_timeout_seconds": 5,
                       "max_response_bytes": 1 << 20,
                       "max_pages": 4, "page_size": 10, "max_attempts": 2},
            "adapters": [{
                "id": ADAPTER,
                "implementation": "builtin.oci-distribution.v1",
                "registry_origin": ORIGIN,
                "allow_http": True,
                "registry_credential": {"type": "none"},
                "token_realms": [],
            }],
            "applications": [{"slug": APPLICATION}],
            "targets": [],
            "verification_policies": [],
        }

    def _seed_artifact(self, conn, artifact_id: str, repo_uri: str) -> None:
        conn.execute(
            "INSERT INTO artifacts (id, application_id, repository_uri, "
            "digest_algorithm, digest_hex, media_type, artifact_kind) "
            "VALUES (?, NULL, ?, 'sha256', ?, NULL, 'ociImage')",
            (artifact_id, repo_uri, DIGEST_HEX))

    def _start(self, *, scope_repos=(REPOSITORY,)) -> None:
        raw = self._raw_doc()
        doc = validate_and_build_config_v2(raw)
        config = _V2ReadOnlyConfig(
            doc, data_dir=str(self.data_dir),
            listen_host="127.0.0.1", listen_port=0)
        db_path = config.db_path
        conn = connect(db_path)
        migrate(conn)
        conn.close()
        with open_connection(db_path) as conn:
            self._seed_artifact(conn, ARTIFACT_ID, REPO_URI)
            self._seed_artifact(conn, OTHER_ARTIFACT_ID, OTHER_REPO_URI)
            if scope_repos:
                conn.execute(
                    "INSERT INTO operations (id, operation_type, "
                    "target_kind, target_uri, request_json, requested_by, "
                    "idempotency_key, status, created_at, queued_at, "
                    "updated_at) VALUES ('seed-op', "
                    "'sync-repository-selection', 'ociRepository', "
                    "'selection', '{}', 'seed', 'seed-key', 'succeeded', "
                    "'t', 't', 't')")
            for repository in scope_repos:
                conn.execute(
                    "INSERT INTO scope_repositories (repository_uri, "
                    "adapter_id, application, managed_at, "
                    "source_operation_id) VALUES (?, ?, ?, 't', 'seed-op')",
                    (scope_repository_uri(ORIGIN, repository),
                     ADAPTER, APPLICATION))
            conn.commit()
        _load_static_files()
        server = create_server(config, db_path)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(lambda: (server.shutdown(), server.server_close(),
                                 thread.join(timeout=2)))
        self._server = server
        self.db_path = db_path

    def _post(self, path: str, body: bytes = b"{}", headers: dict | None = None,
              method: str = "POST") -> tuple[int, dict | None]:
        hdrs = {"Content-Type": "application/json",
                "Content-Length": str(len(body))}
        if headers:
            hdrs.update(headers)
        conn = http.client.HTTPConnection(
            "127.0.0.1", self._server.server_address[1], timeout=5)
        self.addCleanup(conn.close)
        conn.request(method, path, body=body, headers=hdrs)
        response = conn.getresponse()
        data = response.read()
        parsed = json.loads(data) if data else None
        return response.status, parsed

    def _path(self, artifact_id: str = ARTIFACT_ID) -> str:
        return f"/api/v1/artifacts/{artifact_id}/sync-evidence"

    def _counts(self) -> dict:
        with open_connection(self.db_path) as conn:
            return {
                "operations": conn.execute(
                    "SELECT COUNT(*) AS n FROM operations "
                    "WHERE id <> 'seed-op'").fetchone()["n"],
                "scope_repositories": conn.execute(
                    "SELECT COUNT(*) AS n FROM scope_repositories"
                ).fetchone()["n"],
                "artifacts": conn.execute(
                    "SELECT COUNT(*) AS n FROM artifacts").fetchone()["n"],
            }

    def _rows(self) -> list[dict]:
        with open_connection(self.db_path) as conn:
            return [dict(row) for row in conn.execute(
                "SELECT operation_type, target_kind, target_uri, request_json, "
                "requested_by, status FROM operations "
                "WHERE id <> 'seed-op' ORDER BY created_at")]

    # -- CE-SYNC-NOTOKEN ----------------------------------------------------

    def test_ce_sync_notoken_is_rejected_with_zero_operations(self):
        self._start()
        before = self._counts()
        status, parsed = self._post(self._path())
        self.assertEqual(status, 401)
        self.assertEqual(parsed["error"]["code"], "admin_token_required")
        self.assertEqual(self._counts(), before)

    # -- CE-SYNC-GATE-CLOSED ------------------------------------------------

    def test_ce_sync_gate_closed_is_503_with_zero_operations(self):
        with unittest.mock.patch.dict(
                os.environ,
                {"CRL_REPOSITORY_SELECTION_OPERATIONS_ENABLED": "0"}):
            self._start()
        before = self._counts()
        status, parsed = self._post(
            self._path(), headers={"X-CRL-Admin-Token": ADMIN_TOKEN})
        self.assertEqual(status, 503)
        self.assertIn(parsed["error"]["code"],
                      ("operations_disabled", "operation_type_disabled"))
        self.assertEqual(self._counts(), before)

    # -- CE-SYNC-OUT-OF-SCOPE -----------------------------------------------

    def test_ce_sync_out_of_scope_is_refused_with_zero_writes(self):
        self._start(scope_repos=())
        before = self._counts()
        status, parsed = self._post(
            self._path(), headers={"X-CRL-Admin-Token": ADMIN_TOKEN})
        self.assertEqual(status, 403)
        self.assertEqual(parsed["error"]["code"], "repository_not_in_scope")
        self.assertEqual(self._counts(), before)

    # -- CE-SCOPE-REQTHREAD -------------------------------------------------

    def test_ce_scope_reqthread_enqueues_without_network_or_scope_write(self):
        self._start()
        before = self._counts()
        spy = unittest.mock.Mock(side_effect=AssertionError("network call"))
        with unittest.mock.patch("urllib.request.urlopen", spy):
            status, parsed = self._post(
                self._path(), headers={"X-CRL-Admin-Token": ADMIN_TOKEN})
        self.assertEqual(status, 201)
        self.assertEqual(spy.call_count, 0)
        after = self._counts()
        self.assertEqual(after["operations"], before["operations"] + 1)
        self.assertEqual(after["scope_repositories"], before["scope_repositories"])
        self.assertEqual(after["artifacts"], before["artifacts"])
        self.assertEqual(parsed["operationType"], "sync-repository-selection")

    # -- CE-SECRET-EXITS ----------------------------------------------------

    def test_ce_secret_fields_are_rejected_and_never_echoed(self):
        self._start()
        before = self._counts()
        for field, value in (
            ("credential", "super-secret"),
            ("header", "Authorization: Bearer super-secret"),
            ("token", "super-secret"),
            ("url", "http://evil.example"),
            ("repository", "team/app"),
        ):
            body = json.dumps({field: value}).encode()
            status, parsed = self._post(
                self._path(), body=body,
                headers={"X-CRL-Admin-Token": ADMIN_TOKEN})
            self.assertEqual(status, 400, field)
            self.assertEqual(parsed["error"]["code"], "bad_request", field)
            self.assertNotIn("super-secret", json.dumps(parsed))
        self.assertEqual(self._counts(), before)

    # -- CE-SYNC-IDEMPOTENT -------------------------------------------------

    def test_ce_sync_idempotent_different_repos_get_different_keys(self):
        self._start(scope_repos=(REPOSITORY, OTHER_REPOSITORY))
        first, _ = self._post(
            self._path(ARTIFACT_ID), headers={"X-CRL-Admin-Token": ADMIN_TOKEN})
        second, _ = self._post(
            self._path(OTHER_ARTIFACT_ID),
            headers={"X-CRL-Admin-Token": ADMIN_TOKEN})
        self.assertEqual((first, second), (201, 201))
        rows = self._rows()
        self.assertEqual(len(rows), 2)
        keys = {json.loads(r["request_json"])["request"]["targets"][0]
                ["repository"] for r in rows}
        self.assertEqual(keys, {REPOSITORY, OTHER_REPOSITORY})

    def test_ce_sync_idempotent_same_repo_same_key_folds_to_one(self):
        self._start()
        headers = {"X-CRL-Admin-Token": ADMIN_TOKEN, "Idempotency-Key": "k-1"}
        first, _ = self._post(self._path(), headers=headers)
        second, _ = self._post(self._path(), headers=headers)
        self.assertEqual(first, 201)
        self.assertEqual(second, 200)
        self.assertEqual(len(self._rows()), 1)

    def test_ce_sync_derived_key_same_repo_folds_to_one(self):
        self._start()
        headers = {"X-CRL-Admin-Token": ADMIN_TOKEN}
        first, _ = self._post(self._path(), headers=headers)
        second, _ = self._post(self._path(), headers=headers)
        self.assertEqual(first, 201)
        self.assertEqual(second, 200)
        self.assertEqual(len(self._rows()), 1)

    def test_ce_sync_client_key_reused_for_different_content_conflicts(self):
        self._start(scope_repos=(REPOSITORY, OTHER_REPOSITORY))
        headers = {"X-CRL-Admin-Token": ADMIN_TOKEN, "Idempotency-Key": "k-2"}
        first, _ = self._post(self._path(ARTIFACT_ID), headers=headers)
        self.assertEqual(first, 201)
        status, parsed = self._post(
            self._path(OTHER_ARTIFACT_ID), headers=headers)
        self.assertEqual(status, 409)
        self.assertEqual(parsed["error"]["code"], "idempotency_conflict")
        self.assertEqual(len(self._rows()), 1)

    # -- enqueued request shape + errors ------------------------------------

    def test_sync_evidence_enqueues_follow_from_scope_row(self):
        self._start()
        status, _ = self._post(
            self._path(), headers={"X-CRL-Admin-Token": ADMIN_TOKEN})
        self.assertEqual(status, 201)
        row = self._rows()[0]
        self.assertEqual(row["operation_type"], "sync-repository-selection")
        self.assertEqual(row["target_kind"], "ociRepository")
        self.assertEqual(row["target_uri"], "selection")
        self.assertEqual(row["requested_by"], "api")
        request = json.loads(row["request_json"])["request"]
        self.assertEqual(request["schema"],
                         "crl-repository-selection-sync-v1")
        self.assertEqual(request["adapterId"], ADAPTER)
        target = request["targets"][0]
        self.assertEqual(target["repository"], REPOSITORY)
        self.assertEqual(target["application"], APPLICATION)
        self.assertEqual(target["tags"], [])
        self.assertEqual(target["digests"], [])
        self.assertTrue(target["followRepositoryTags"])

    def test_unknown_artifact_is_404_with_zero_operations(self):
        self._start()
        before = self._counts()
        status, parsed = self._post(
            self._path("art-" + "0" * 64),
            headers={"X-CRL-Admin-Token": ADMIN_TOKEN})
        self.assertEqual(status, 404)
        self.assertEqual(parsed["error"]["code"], "not_found")
        self.assertEqual(self._counts(), before)

    def test_get_is_method_not_allowed(self):
        self._start()
        status, _ = self._post(
            self._path(), headers={"X-CRL-Admin-Token": ADMIN_TOKEN},
            method="GET")
        self.assertEqual(status, 405)
        self.assertEqual(self._counts()["operations"], 0)


class SyncEvidenceClosedLoopTests(unittest.TestCase):
    """S3: API enqueue → Worker execution → canonical import, no Tier 0 rerun."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.data_dir = Path(self._tmp.name) / "data"
        self.data_dir.mkdir(parents=True)
        self._env = unittest.mock.patch.dict(os.environ, {
            "CRL_ADMIN_TOKEN": ADMIN_TOKEN,
            "CRL_REPOSITORY_SELECTION_OPERATIONS_ENABLED": "1",
        })
        self._env.start()
        self.addCleanup(self._env.stop)
        from tests.test_selection_sync_worker import (
            MEDIA_MANIFEST,
            FakeOciRegistry,
            _manifest_body,
        )
        self._media_manifest = MEDIA_MANIFEST
        self._manifest_body = _manifest_body
        self.registry = FakeOciRegistry()
        self.addCleanup(self.registry.close)

    def _raw_doc(self) -> dict:
        return {
            "config_version": 2,
            "runtime": {"data_dir": str(self.data_dir),
                        "listen_host": "127.0.0.1", "listen_port": 8080},
            "limits": {"request_timeout_seconds": 5,
                       "max_response_bytes": 1 << 20,
                       "max_pages": 4, "page_size": 10, "max_attempts": 2},
            "adapters": [{
                "id": ADAPTER,
                "implementation": "builtin.oci-distribution.v1",
                "registry_origin": self.registry.origin,
                "allow_http": True,
                "registry_credential": {"type": "none"},
                "token_realms": [],
            }],
            "applications": [{"slug": APPLICATION}],
            "targets": [],
            "verification_policies": [],
        }

    def _count(self, table: str) -> int:
        with open_connection(self.db_path) as conn:
            return conn.execute(
                f"SELECT COUNT(*) AS n FROM {table}").fetchone()["n"]

    def test_api_enqueue_then_worker_imports_without_tier0_rerun(self):
        from crl.api import _V2ReadOnlyConfig, _load_static_files, create_server
        from crl.worker import Worker, _V2WorkerConfig

        body = self._manifest_body("closed-loop")
        self.registry.put_tag(
            REPOSITORY, "stable", body, self._media_manifest)
        raw = self._raw_doc()
        doc = validate_and_build_config_v2(raw)
        config = _V2ReadOnlyConfig(
            doc, data_dir=str(self.data_dir),
            listen_host="127.0.0.1", listen_port=0)
        self.db_path = config.db_path
        conn = connect(self.db_path)
        migrate(conn)
        conn.close()
        repo_uri = scope_repository_uri(self.registry.origin, REPOSITORY)
        with open_connection(self.db_path) as conn:
            conn.execute(
                "INSERT INTO artifacts (id, application_id, repository_uri, "
                "digest_algorithm, digest_hex, media_type, artifact_kind) "
                "VALUES (?, NULL, ?, 'sha256', ?, NULL, 'ociImage')",
                (ARTIFACT_ID, repo_uri, DIGEST_HEX))
            conn.execute(
                "INSERT INTO operations (id, operation_type, target_kind, "
                "target_uri, request_json, requested_by, idempotency_key, "
                "status, created_at, queued_at, updated_at) VALUES "
                "('seed-op', 'sync-repository-selection', 'ociRepository', "
                "'selection', '{}', 'seed', 'seed-key', 'succeeded', "
                "'t', 't', 't')")
            conn.execute(
                "INSERT INTO scope_repositories (repository_uri, adapter_id, "
                "application, managed_at, source_operation_id) VALUES "
                "(?, ?, ?, 't', 'seed-op')",
                (repo_uri, ADAPTER, APPLICATION))
            conn.commit()
        _load_static_files()
        server = create_server(config, self.db_path)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(lambda: (server.shutdown(), server.server_close(),
                                 thread.join(timeout=2)))

        http_conn = http.client.HTTPConnection(
            "127.0.0.1", server.server_address[1], timeout=5)
        self.addCleanup(http_conn.close)
        request_body = b"{}"
        http_conn.request(
            "POST", f"/api/v1/artifacts/{ARTIFACT_ID}/sync-evidence",
            body=request_body,
            headers={"Content-Type": "application/json",
                     "Content-Length": str(len(request_body)),
                     "X-CRL-Admin-Token": ADMIN_TOKEN})
        response = http_conn.getresponse()
        payload = json.loads(response.read())
        self.assertEqual(response.status, 201)
        operation_id = payload["id"]

        worker_config = _V2WorkerConfig(
            doc, data_dir=str(self.data_dir), admin_token=ADMIN_TOKEN,
            raw_config_sha256="a" * 64, raw_document=raw)
        self.assertEqual(
            Worker(worker_config).run_once(operation_id=operation_id), 0)

        self.assertGreaterEqual(self._count("artifacts"), 1)
        self.assertEqual(self._count("artifact_tags"), 1)
        # The repository was already managed, so the pre-INSERT difference is
        # empty and the sync does NOT re-run Tier 0.
        self.assertEqual(self._count("scope_repositories"), 1)
        self.assertEqual(self._count("repository_observations"), 0)


if __name__ == "__main__":
    unittest.main()
