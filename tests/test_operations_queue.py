"""Operation queue contracts for Application/Repository management."""

from __future__ import annotations

import os
import tempfile
import unittest

from crl.database import connect, migrate, open_connection
from crl.config_v2 import validate_and_build_config_v2
from crl.operations.queue import (
    claim_next,
    create_management_operation,
    create_operation,
    finish_operation,
)
from crl.shared import stable_id

NOW = "2026-01-01T00:00:00+00:00"
REPOSITORY = "oci://127.0.0.1:5200/team/app"


class ManagementQueueTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db_path = os.path.join(tmp.name, "crl.db")
        conn = connect(self.db_path)
        migrate(conn)
        conn.close()

    def _seed(self) -> None:
        with open_connection(self.db_path) as conn:
            conn.execute(
                "INSERT INTO operations (id, operation_type, target_kind, "
                "target_uri, request_json, requested_by, idempotency_key, "
                "status, created_at, queued_at, updated_at) VALUES "
                "('op-seed', 'sync-repository-selection', 'ociRepository', "
                "'selection', '{}', 'test', 'seed-key', 'succeeded', ?, ?, ?)",
                (NOW, NOW, NOW))
            for slug in ("app-a", "app-b"):
                conn.execute(
                    "INSERT INTO applications (id, slug, display_name, "
                    "created_at) VALUES (?, ?, ?, ?)",
                    (stable_id("app", slug), slug, slug, NOW))
            conn.execute(
                "INSERT INTO scope_repositories (repository_uri, adapter_id, "
                "application, managed_at, source_operation_id, status) VALUES "
                "(?, 'oci.default', 'app-a', ?, 'op-seed', 'active')",
                (REPOSITORY, NOW))
            conn.commit()

    def _create(self, operation_type: str, target: dict, key: str, **kw):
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

    def test_registered_target_shapes_and_ids(self) -> None:
        created = self._create(
            "create-application", {"kind": "application", "slug": "payments"},
            "k1")
        with open_connection(self.db_path) as conn:
            row = conn.execute(
                "SELECT target_kind, target_uri, target_id, target_digest, "
                "request_json FROM operations WHERE id = ?",
                (created["operation"]["id"],)).fetchone()
        self.assertEqual(row["target_kind"], "application")
        self.assertEqual(row["target_uri"], "payments")
        self.assertIsNone(row["target_id"])
        self.assertIsNone(row["target_digest"])

    def test_invalid_simple_slugs_are_rejected_before_queue_write(self) -> None:
        for index, slug in enumerate((
                "payments\n", "payments\r", "payments\t",
                " payments", "payments ", "pay\x00ments")):
            with self.subTest(slug=repr(slug)):
                with self.assertRaisesRegex(
                        ValueError, "invalid_application_slug"):
                    self._create(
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

    def test_valid_simple_slugs_are_accepted(self) -> None:
        for index, slug in enumerate(("payments", "a.b-c_1")):
            with self.subTest(slug=slug):
                created = self._create(
                    "create-application",
                    {"kind": "application", "slug": slug},
                    f"valid-{index}")
                self.assertTrue(created["created"])
                self.assertEqual(created["operation"]["targetUri"], slug)

    def test_replay_precedes_mutable_existence(self) -> None:
        self._seed()
        created = self._create(
            "delete-application", {"kind": "application", "slug": "app-a"},
            "d1")
        with open_connection(self.db_path) as conn:
            conn.execute("DELETE FROM applications WHERE slug = 'app-a'")
            conn.commit()
        replay = self._create(
            "delete-application", {"kind": "application", "slug": "app-a"},
            "d1")
        self.assertFalse(replay["created"])
        self.assertEqual(replay["operation"]["id"],
                         created["operation"]["id"])

    def test_idempotency_conflict_on_public_payload(self) -> None:
        self._seed()
        self._create(
            "assign-repository-application",
            {"kind": "ociRepository", "uri": REPOSITORY}, "k1",
            application="app-b")
        with self.assertRaisesRegex(ValueError, "idempotency_conflict"):
            self._create(
                "assign-repository-application",
                {"kind": "ociRepository", "uri": REPOSITORY}, "k1",
                application="app-a")

    def test_same_value_noop_and_pending_management(self) -> None:
        self._seed()
        noop = self._create(
            "assign-repository-application",
            {"kind": "ociRepository", "uri": REPOSITORY}, "k1",
            application="app-a")
        self.assertTrue(noop["noop"])
        pending = self._create(
            "set-repository-status",
            {"kind": "ociRepository", "uri": REPOSITORY}, "s1",
            status="inactive")
        again = self._create(
            "assign-repository-application",
            {"kind": "ociRepository", "uri": REPOSITORY}, "k2",
            application="app-a")
        self.assertFalse(again["noop"])
        self.assertIn("operation", again)
        self.assertNotEqual(again["operation"]["id"],
                            pending["operation"]["id"])

    def test_management_single_lane_order(self) -> None:
        self._seed()
        first = self._create(
            "set-repository-status",
            {"kind": "ociRepository", "uri": REPOSITORY}, "s1",
            status="inactive")
        second = self._create(
            "set-repository-status",
            {"kind": "ociRepository", "uri": REPOSITORY}, "s2",
            status="active")
        with open_connection(self.db_path) as conn:
            self.assertIsNone(claim_next(
                conn, "w", 60, operation_id=second["operation"]["id"]))
            claimed = claim_next(conn, "w", 60)
            self.assertEqual(claimed["id"], first["operation"]["id"])
            self.assertIsNone(claim_next(
                conn, "w", 60, operation_id=second["operation"]["id"]))
            finish_operation(
                conn, claimed["id"], claimed["lease_token"], "succeeded")
            conn.commit()
            self.assertEqual(
                claim_next(conn, "w", 60)["id"],
                second["operation"]["id"])


class SharedInactiveCreationGateTests(unittest.TestCase):
    """CE-SHARED-GATE-*: the queue creation boundary enforces inactive."""

    NOW = NOW
    SOURCE_URI = "http://gitea.example/acme/app"
    COMMIT_SHA = "a" * 40
    SELECTION_REQUEST = {
        "schema": "crl-repository-selection-sync-v1",
        "adapterId": "oci.default",
        "targets": [{
            "repository": "team/app",
            "tags": [],
            "digests": [],
            "application": "default",
            "followRepositoryTags": True,
        }],
    }

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db_path = os.path.join(tmp.name, "crl.db")
        conn = connect(self.db_path)
        migrate(conn)
        conn.close()

    def _seed(self, status: str = "inactive",
              application: str = "default") -> None:
        with open_connection(self.db_path) as conn:
            conn.execute(
                "INSERT INTO operations (id, operation_type, target_kind, "
                "target_uri, request_json, requested_by, idempotency_key, "
                "status, created_at, queued_at, updated_at) VALUES "
                "('op-seed', 'sync-repository-selection', 'ociRepository', "
                "'selection', '{}', 'test', 'seed-key', 'succeeded', ?, ?, ?)",
                (NOW, NOW, NOW))
            for slug in ("default", "app-a", "app-b"):
                conn.execute(
                    "INSERT INTO applications (id, slug, display_name, "
                    "created_at) VALUES (?, ?, ?, ?)",
                    (stable_id("app", slug), slug, slug, NOW))
            conn.execute(
                "INSERT INTO scope_repositories (repository_uri, adapter_id, "
                "application, managed_at, source_operation_id, status) VALUES "
                "(?, 'oci.default', ?, ?, 'op-seed', ?)",
                (REPOSITORY, application, NOW, status))
            conn.execute(
                "INSERT INTO artifacts (id, repository_uri, digest_algorithm, "
                "digest_hex, artifact_kind, last_seen_at) VALUES "
                "(?, ?, 'sha256', ?, 'image', ?)",
                (stable_id("art", f"{REPOSITORY}:sha256:{'0' * 64}"),
                 REPOSITORY, "0" * 64, NOW))
            conn.commit()

    def _artifact_target(self) -> dict:
        return {
            "kind": "ociArtifact",
            "artifactId": stable_id(
                "art", f"{REPOSITORY}:sha256:{'0' * 64}"),
            "repositoryUri": REPOSITORY,
            "digest": "sha256:" + "0" * 64,
        }

    def _create(self, operation_type: str, target: dict, key: str, **kw):
        with open_connection(self.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                result = create_operation(
                    conn, operation_type=operation_type, target=target,
                    requested_by="test", idempotency_key=key,
                    ops_config=kw.pop("ops_config", {}), **kw)
                conn.commit()
            except BaseException:
                conn.rollback()
                raise
        return result

    def _counts(self) -> dict:
        with open_connection(self.db_path) as conn:
            return {
                table: conn.execute(
                    f"SELECT COUNT(*) AS n FROM {table}").fetchone()["n"]
                for table in ("operations", "operation_events")
            }

    def _selection_document(self):
        return validate_and_build_config_v2({
            "config_version": 2,
            "runtime": {
                "data_dir": "data", "listen_host": "127.0.0.1",
                "listen_port": 8080,
            },
            "limits": {
                "request_timeout_seconds": 5,
                "max_response_bytes": 1 << 20,
                "max_pages": 4, "page_size": 10, "max_attempts": 2,
            },
            "adapters": [{
                "id": "oci.default",
                "implementation": "builtin.oci-distribution.v1",
                "registry_origin": "http://127.0.0.1:5200",
                "allow_http": True,
                "registry_credential": {"type": "none"},
                "token_realms": [],
            }],
            "applications": [{"slug": "default"}],
            "targets": [],
            "verification_policies": [],
        })

    def test_tier_two_oci_targets_are_rejected_when_inactive(self):
        self._seed(status="inactive")
        before = self._counts()
        operation_types = (
            "generate-artifact-sbom",
            "scan-artifact-vulnerabilities",
            "attest-crl-observation",
            "scan-image",
            "generate-image-sbom",
        )
        for index, operation_type in enumerate(operation_types):
            with self.subTest(operation_type=operation_type):
                with self.assertRaisesRegex(
                        ValueError, "^repository_inactive:"):
                    kwargs = {}
                    if operation_type == "attest-crl-observation":
                        kwargs["batch_snapshot"] = {
                            "setDigest": "0" * 64,
                            "setDigestVersion": "v1",
                            "precisePolicyDigest": "p",
                            "signerId": "s",
                            "publicKeySha256": "k",
                            "trustAnchorDigest": "a",
                        }
                    self._create(
                        operation_type, self._artifact_target(),
                        f"inactive-{index}", **kwargs)
        self.assertEqual(self._counts(), before)

    def test_active_target_still_creates(self):
        self._seed(status="active")
        created = self._create(
            "generate-artifact-sbom", self._artifact_target(), "active-1")
        self.assertTrue(created["created"])
        self.assertEqual(created["operation"]["status"], "queued")

    def test_repository_selection_is_rejected_when_inactive(self):
        self._seed(status="inactive")
        before = self._counts()
        with self.assertRaisesRegex(ValueError, "^repository_inactive:"):
            self._create(
                "sync-repository-selection",
                {"kind": "ociRepository", "uri": "selection"},
                "inactive-selection",
                selection_request=self.SELECTION_REQUEST,
                selection_document=self._selection_document())
        self.assertEqual(self._counts(), before)

    def test_selection_active_control(self):
        self._seed(status="active")
        created = self._create(
            "sync-repository-selection",
            {"kind": "ociRepository", "uri": "selection"},
            "active-selection",
            selection_request=self.SELECTION_REQUEST,
            selection_document=self._selection_document())
        self.assertTrue(created["created"])

    def test_queued_operation_is_not_rolled_back_but_new_key_is_rejected(self):
        self._seed(status="active")
        queued = self._create(
            "generate-artifact-sbom", self._artifact_target(), "queued-1")
        with open_connection(self.db_path) as conn:
            conn.execute(
                "UPDATE scope_repositories SET status = 'inactive' "
                "WHERE repository_uri = ?", (REPOSITORY,))
            conn.commit()
        replay = self._create(
            "generate-artifact-sbom", self._artifact_target(), "queued-1")
        self.assertFalse(replay["created"])
        self.assertEqual(replay["operation"]["id"],
                         queued["operation"]["id"])
        self.assertEqual(replay["operation"]["status"], "queued")
        with self.assertRaisesRegex(ValueError, "^repository_inactive:"):
            self._create(
                "generate-artifact-sbom", self._artifact_target(),
                "queued-2")
        with open_connection(self.db_path) as conn:
            self.assertEqual(conn.execute(
                "SELECT COUNT(*) FROM operations "
                "WHERE operation_type = 'generate-artifact-sbom'"
            ).fetchone()[0], 1)

    def test_management_operations_are_exempt(self):
        self._seed(status="inactive", application="app-a")
        status_op = self._create_management(
            "set-repository-status",
            {"kind": "ociRepository", "uri": REPOSITORY}, "mgmt-status",
            status="active")
        self.assertTrue(status_op["created"])
        assign_op = self._create_management(
            "assign-repository-application",
            {"kind": "ociRepository", "uri": REPOSITORY}, "mgmt-assign",
            application="app-b")
        self.assertTrue(assign_op["created"])
        delete_op = self._create_management(
            "delete-application",
            {"kind": "application", "slug": "app-a"}, "mgmt-delete")
        self.assertTrue(delete_op["created"])

    def _create_management(self, operation_type: str, target: dict, key: str,
                           **kw):
        with open_connection(self.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                result = create_management_operation(
                    conn, operation_type=operation_type, target=target,
                    requested_by="test", idempotency_key=key, **kw)
                conn.commit()
            except BaseException:
                conn.rollback()
                raise
        return result

    def test_source_operation_is_exempt(self):
        self._seed(status="inactive")
        app_id = stable_id("app", "default")
        with open_connection(self.db_path) as conn:
            conn.execute(
                "INSERT INTO repositories (id, application_id, canonical_uri, "
                "provider) VALUES ('repo-src', ?, ?, 'gitea')",
                (app_id, self.SOURCE_URI))
            conn.execute(
                "INSERT INTO source_revisions (id, repository_id, commit_sha) "
                "VALUES ('rev-1', 'repo-src', ?)", (self.COMMIT_SHA,))
            conn.commit()
        with self.assertRaisesRegex(ValueError, "repository not in sync gitea targets"):
            self._create("scan-source", {
                "kind": "sourceRevision", "revisionId": "rev-1",
                "repositoryUri": self.SOURCE_URI, "commitSha": self.COMMIT_SHA,
            }, "wrong-origin", ops_config={"sync_applications": [{
                "gitea_repositories": [{"repository_uri": "https://other.example/acme/app"}],
            }]})
        created = self._create(
            "scan-source",
            {
                "kind": "sourceRevision",
                "revisionId": "rev-1",
                "repositoryUri": self.SOURCE_URI,
                "commitSha": self.COMMIT_SHA,
            },
            "source-1",
            ops_config={"sync_applications": [{
                "gitea_repositories": [{"repository_uri": self.SOURCE_URI}],
            }]})
        self.assertTrue(created["created"])


if __name__ == "__main__":
    unittest.main()
