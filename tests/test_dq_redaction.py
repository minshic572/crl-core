"""O-4 Link-A data-quality redaction and B-R4-2 applicability tests.

Named counterexamples covered here:

- CE-DQ1 / CE-DQ1b: a newly written Link-A DQ for a rejected source URI
  (including synthesized userinfo) and a mixed missing-commit + rejected-source
  failure persists fixed, category-only ``message`` / ``external_ref`` text and
  never the source URI, commit, Provider private id or userinfo.
- CE-DQ2a: an existing DQ row that only retains a truncated userinfo fragment
  is redacted on every normal read surface, and the stored row is fixed after a
  bounded backfill.
- CE-DQ2b: the bounded backfill is idempotent, keeps all target rows, touches
  only DQ diagnostic text, and leaves Evidence / Link / Revision / schema
  untouched.
- CE-2c: valid non-Link-A Evidence (CycloneDX SBOM, vulnerability proof) imports
  normally and produces no Link-A candidate or DQ.
- CE-2d: a valid SLSA / Evidence Manifest candidate with a full commit but no
  Source Revision still calls the Artifact Verifier; the Verifier can succeed
  while the new Link remains ``not_verified`` + ``unresolvable_source_commit``.

No external network: every server binds 127.0.0.1 on an ephemeral port.
"""

from __future__ import annotations

import base64
import json
import os
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
import unittest.mock
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from crl.api import _load_static_files, create_server
from crl.config_v2 import validate_and_build_config_v2
from crl.database import connect, migrate, open_connection
from crl.dsse_parser import (
    LINK_A_REDACTED_EXTERNAL_REF,
    LINK_A_RESOURCE_KIND,
    link_a_dq_message,
)
from crl.evidence_importer import (
    backfill_link_a_dq_redaction,
    link_a_dq_redaction_status,
)
from crl.operations.queue import (
    SELECTION_OPERATION_TYPE,
    SELECTION_TARGET_KIND,
    SELECTION_TARGET_URI,
    create_operation,
)
from crl.scope_repositories import scope_repository_uri
from crl.worker import Worker, _V2WorkerConfig
from tests.test_selection_sync_worker import (
    APPLICATION,
    MEDIA_INDEX,
    MEDIA_MANIFEST,
    REPOSITORY,
    SOURCE_COMMIT,
    SOURCE_URI,
    FakeOciRegistry,
    FakeVerifier,
    _manifest_body,
)
from tests.test_slice3_api import TestConfig

SYNTHETIC_PASSWORD = "synthetic-userinfo-password"
SYNTHETIC_USER = "synthetic-user"
USERINFO_SOURCE_URI = (
    f"http://{SYNTHETIC_USER}:{SYNTHETIC_PASSWORD}@gitea.example:3000"
    "/admin/target-v3-cicd"
)
TRUNCATED_FRAGMENT = "http://synthetic-user:sy"
MISSING_COMMIT = "b" * 40
DIGEST_HEX = "d" * 64
DSNE_MEDIA = "application/vnd.dsse.envelope.v1+json"
SLSA_PREDICATE = "https://slsa.dev/provenance/v1"
MANIFEST_PREDICATE = (
    "https://cyberresilience.local/attestations/evidence-manifest/v1"
)
CYCLONEDX_PREDICATE = "https://cyclonedx.org/bom"
VULN_PREDICATE = "https://cosign.sigstore.dev/attestation/vuln/v1"
HIST_ARTIFACT_REPO_URI = scope_repository_uri(
    "http://127.0.0.1:5999", "acme/app")


def _b64(payload: dict) -> str:
    return base64.b64encode(json.dumps(payload).encode()).decode()


def _envelope(
    predicate_type: str, predicate: dict, digest_hex: str, subject_name: str,
) -> bytes:
    return json.dumps({
        "payloadType": "application/vnd.in-toto+json",
        "payload": _b64({
            "_type": "https://in-toto.io/Statement/v1",
            "subject": [{
                "name": subject_name,
                "digest": {"sha256": digest_hex},
            }],
            "predicateType": predicate_type,
            "predicate": predicate,
        }),
        "signatures": [{"sig": "AA==", "keyid": "test"}],
    }).encode()


def _slsa_predicate(dependencies: list[dict]) -> dict:
    return {
        "buildDefinition": {
            "buildType": "https://cyberresilience.local/buildtypes/"
                         "docker-buildx/v1",
            "externalParameters": {},
            "internalParameters": {},
            "resolvedDependencies": dependencies,
        },
        "runDetails": {
            "builder": {"id": "crl/test"},
            "metadata": {"invocationId": "run-1/1"},
        },
    }


def _manifest_predicate(uri: str, commit: str) -> dict:
    return {"repository": {"uri": uri, "commit": commit, "provider": "gitea"}}


class _DiscoveryHarness(unittest.TestCase):
    """Worker-level harness mirroring the v2 selection discovery path."""

    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmpdir.cleanup)
        self.data_dir = Path(self._tmpdir.name) / "data"
        self.data_dir.mkdir(parents=True)
        self.db_path = str(self.data_dir / "crl.db")
        conn = connect(self.db_path)
        migrate(conn)
        conn.close()
        self.registry = FakeOciRegistry()
        self.addCleanup(self.registry.close)
        self.verifier = FakeVerifier()
        self.addCleanup(self.verifier.close)
        self._env = unittest.mock.patch.dict(
            os.environ,
            {
                "CRL_REPOSITORY_SELECTION_OPERATIONS_ENABLED": "1",
                "CRL_VERIFIER_TOKEN": "test-verifier-token",
            },
        )
        self._env.start()
        self.addCleanup(self._env.stop)

    def _raw_doc(self) -> dict:
        return {
            "config_version": 2,
            "runtime": {"data_dir": str(self.data_dir),
                        "listen_host": "127.0.0.1", "listen_port": 8080},
            "limits": {"request_timeout_seconds": 5,
                       "max_response_bytes": 1 << 20,
                       "max_pages": 4, "page_size": 10, "max_attempts": 2},
            "adapters": [{
                "id": "oci.default",
                "implementation": "builtin.oci-distribution.v1",
                "registry_origin": self.registry.origin,
                "allow_http": True,
                "registry_credential": {"type": "none"},
                "token_realms": [],
            }, {
                "id": "gitea.default",
                "implementation": "builtin.gitea.v1",
                "api_origin": "http://gitea.example:3000",
                "ui_origin": "http://gitea.example:3000",
                "credential": {"type": "none"},
            }],
            "applications": [{"slug": APPLICATION}],
            "targets": [],
            "verification_policies": [],
            "operations": {
                "verifier": {
                    "verifier_url": self.verifier.origin,
                    "timeout_seconds": 5,
                },
            },
        }

    def _config(self, raw: dict) -> _V2WorkerConfig:
        doc = validate_and_build_config_v2(raw)
        return _V2WorkerConfig(
            doc, data_dir=str(self.data_dir), admin_token="t",
            raw_config_sha256="a" * 64, raw_document=raw)

    def _enqueue(self, digest: str, key: str) -> str:
        request = {
            "schema": "crl-repository-selection-sync-v1",
            "adapterId": "oci.default",
            "targets": [{
                "repository": REPOSITORY,
                "tags": [],
                "digests": [digest],
                "application": APPLICATION,
            }],
        }
        with open_connection(self.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                result = create_operation(
                    conn,
                    operation_type=SELECTION_OPERATION_TYPE,
                    target={"kind": SELECTION_TARGET_KIND,
                            "uri": SELECTION_TARGET_URI},
                    requested_by="scope-config-operator",
                    idempotency_key=key,
                    ops_config={},
                    selection_request=request,
                    selection_document=validate_and_build_config_v2(
                        self._raw_doc()),
                )
                conn.commit()
            except BaseException:
                conn.rollback()
                raise
        return result["operation"]["id"]

    def _run(self, operation_id: str) -> int:
        worker = Worker(self._config(self._raw_doc()))
        return worker.run_once(operation_id=operation_id)

    def _seed_source(self, commit: str = SOURCE_COMMIT) -> None:
        with open_connection(self.db_path) as conn:
            conn.execute(
                "INSERT OR IGNORE INTO applications "
                "(id, slug, display_name, created_at) VALUES "
                "('app-source', 'source-app', 'Source App', 't')")
            conn.execute(
                "INSERT INTO repositories "
                "(id, application_id, canonical_uri, provider, web_url) "
                "VALUES ('repo-source', 'app-source', ?, 'gitea', ?)",
                (SOURCE_URI, SOURCE_URI))
            conn.execute(
                "INSERT INTO source_revisions "
                "(id, repository_id, commit_sha, ref, committed_at) "
                "VALUES (?, 'repo-source', ?, 'main', 't')",
                (f"rev-{commit[:12]}", commit))
            conn.commit()

    def _seed_scope(self) -> None:
        with open_connection(self.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                "INSERT INTO operations (id, operation_type, target_kind, "
                "target_uri, target_digest, target_id, request_json, "
                "requested_by, idempotency_key, status, attempt_count, "
                "max_attempts, created_at, queued_at, updated_at) VALUES "
                "('op-dq-scope-seed', 'sync-repository-selection', "
                "'ociRepository', 'selection', NULL, NULL, '{}', 'seed', "
                "'dq-scope-seed-key', 'succeeded', 0, 1, 't', 't', 't')")
            conn.execute(
                "INSERT INTO scope_repositories (repository_uri, adapter_id, "
                "application, managed_at, source_operation_id, status) "
                "VALUES (?, 'oci.default', ?, 't', 'op-dq-scope-seed', "
                "'active')",
                (scope_repository_uri(self.registry.origin, REPOSITORY),
                 APPLICATION))
            conn.commit()

    def _subject_name(self) -> str:
        return f"{self.registry.origin.split('://', 1)[1]}/{REPOSITORY}"

    def _add_referrer(
        self, digest: str, predicate_type: str, predicate: dict,
    ) -> None:
        envelope = _envelope(
            predicate_type, predicate, digest.split(":", 1)[1],
            self._subject_name())
        referrer_digest = self.registry.put_manifest(
            REPOSITORY, envelope, DSNE_MEDIA)
        key = digest.split(":", 1)[1]
        with self.registry.lock:
            existing = self.registry.referrers.get(key)
            manifests: list[dict] = []
            if existing is not None:
                manifests = list(json.loads(existing).get("manifests", []))
            manifests.append({
                "mediaType": DSNE_MEDIA,
                "digest": referrer_digest,
                "size": len(envelope),
                "annotations": {
                    "dev.sigstore.bundle.predicateType": predicate_type,
                },
            })
            self.registry.referrers[key] = json.dumps({
                "schemaVersion": 2,
                "mediaType": MEDIA_INDEX,
                "manifests": manifests,
            }).encode()

    def _dq_rows(self) -> list[dict]:
        with open_connection(self.db_path) as conn:
            rows = conn.execute(
                "SELECT id, collector, target_key, resource_kind, external_ref, "
                "issue_code, message, occurrence_count, active, resolved_at "
                "FROM data_quality_issues ORDER BY id").fetchall()
        return [dict(row) for row in rows]

    def _stored_dq(self, dq_id: str) -> dict:
        with open_connection(self.db_path) as conn:
            row = conn.execute(
                "SELECT * FROM data_quality_issues WHERE id = ?",
                (dq_id,)).fetchone()
        return dict(row)

    def _seed_old_dq(
        self, dq_id: str, issue_code: str, message: str,
        external_ref: str, target_key: str, *, active: int = 1,
        resolved_at: str | None = None,
    ) -> None:
        with open_connection(self.db_path) as conn:
            conn.execute(
                "INSERT INTO data_quality_issues "
                "(id, collector, target_key, resource_kind, external_ref, "
                "issue_code, message, first_seen_at, last_seen_at, "
                "occurrence_count, active, resolved_at) "
                "VALUES (?, 'oci_evidence', ?, ?, ?, ?, ?, 't0', 't1', 1, ?, ?)",
                (dq_id, target_key, LINK_A_RESOURCE_KIND, external_ref,
                 issue_code, message, active, resolved_at))
            conn.commit()

    def _target_key(self, digest: str) -> str:
        return (
            f"oci:{self.registry.origin}/{REPOSITORY}"
            f"@sha256:{digest.split(':', 1)[1]}"
        )

    def _link_a_dq_rows(self) -> list[dict]:
        return [
            row for row in self._dq_rows()
            if row["resource_kind"] == LINK_A_RESOURCE_KIND
        ]

    def _links(self) -> list[dict]:
        with open_connection(self.db_path) as conn:
            rows = conn.execute(
                "SELECT * FROM source_artifact_links ORDER BY id").fetchall()
        return [dict(row) for row in rows]

    def _assert_fixed_link_a_dq(self, row: dict) -> None:
        self.assertEqual(row["message"], link_a_dq_message(row["issue_code"]))
        self.assertEqual(
            row["external_ref"], LINK_A_REDACTED_EXTERNAL_REF)
        blob = f"{row['message']} {row['external_ref']}"
        for forbidden in (
            SYNTHETIC_PASSWORD, SYNTHETIC_USER, "gitea.example",
            "target-v3-cicd", SOURCE_COMMIT, MISSING_COMMIT,
        ):
            self.assertNotIn(forbidden, blob)


class NewLinkADqWriteTests(_DiscoveryHarness):
    def _prepare_artifact(self, annotation: str) -> str:
        body = _manifest_body(annotation)
        digest = self.registry.put_manifest(REPOSITORY, body, MEDIA_MANIFEST)
        self._seed_scope()
        return digest

    def test_ce_dq1_rejected_source_uri_with_userinfo_is_fixed(self):
        digest = self._prepare_artifact("dq-userinfo")
        self._add_referrer(
            digest, SLSA_PREDICATE,
            _slsa_predicate([{
                "uri": USERINFO_SOURCE_URI,
                "digest": {"gitCommit": SOURCE_COMMIT},
            }]),
        )
        self._seed_source()

        self.assertEqual(self._run(self._enqueue(digest, "dq-userinfo")), 0)

        self.assertEqual(self._links(), [])
        rows = [
            row for row in self._link_a_dq_rows()
            if row["issue_code"] == "invalid_source_uri"
        ]
        self.assertEqual(len(rows), 1)
        self._assert_fixed_link_a_dq(rows[0])

        with open_connection(self.db_path) as conn:
            event_blob = json.dumps([
                dict(row) for row in conn.execute(
                    "SELECT result_json FROM operations").fetchall()
            ])
        self.assertNotIn(SYNTHETIC_PASSWORD, event_blob)
        self.assertNotIn(USERINFO_SOURCE_URI, event_blob)

    def test_ce_dq1b_mixed_missing_commit_and_rejected_source_are_fixed(self):
        digest = self._prepare_artifact("dq-mixed")
        self._add_referrer(
            digest, SLSA_PREDICATE,
            _slsa_predicate([
                {"uri": USERINFO_SOURCE_URI, "digest": {}},
                {"uri": "http://evil.example:3000/admin/other",
                 "digest": {"gitCommit": MISSING_COMMIT}},
            ]),
        )
        self._seed_source()

        self.assertEqual(self._run(self._enqueue(digest, "dq-mixed")), 0)

        self.assertEqual(self._links(), [])
        rows = self._link_a_dq_rows()
        codes = {row["issue_code"] for row in rows}
        self.assertIn("missing_git_commit", codes)
        self.assertIn("invalid_source_uri", codes)
        for row in rows:
            self._assert_fixed_link_a_dq(row)
            self.assertNotIn(TRUNCATED_FRAGMENT, row["external_ref"] or "")
            self.assertNotIn("evil.example", row["message"])

    def test_ce_2c_valid_non_link_a_evidence_imports_without_link_a_dq(self):
        digest = self._prepare_artifact("dq-cyclonedx")
        self._add_referrer(
            digest, CYCLONEDX_PREDICATE,
            {"bomFormat": "CycloneDX", "specVersion": "1.5",
             "components": []},
        )
        self._add_referrer(
            digest, VULN_PREDICATE,
            {"scanner": {"uri": "https://example.test/scanner"},
             "metadata": {"scanType": "vulnerability"}},
        )

        self.assertEqual(self._run(self._enqueue(digest, "dq-cyclonedx")), 0)

        with open_connection(self.db_path) as conn:
            evidence_count = conn.execute(
                "SELECT COUNT(*) AS n FROM evidence_records").fetchone()["n"]
        self.assertEqual(evidence_count, 2)
        self.assertEqual(self._links(), [])
        self.assertEqual(self._link_a_dq_rows(), [])

    def test_ce_2d_missing_revision_still_calls_verifier_but_link_not_verified(self):
        digest = self._prepare_artifact("dq-missing-revision")
        self._add_referrer(
            digest, SLSA_PREDICATE,
            _slsa_predicate([{
                "uri": SOURCE_URI,
                "digest": {"gitCommit": MISSING_COMMIT},
            }]),
        )
        self._add_referrer(
            digest, MANIFEST_PREDICATE,
            _manifest_predicate(SOURCE_URI, MISSING_COMMIT),
        )
        self._seed_source()

        self.assertEqual(
            self._run(self._enqueue(digest, "dq-missing-revision")), 0)

        with open_connection(self.db_path) as conn:
            verification = conn.execute(
                "SELECT status FROM verification_records").fetchall()
        self.assertTrue(verification)
        self.assertTrue(all(row["status"] == "verified" for row in verification))

        links = self._links()
        self.assertEqual(len(links), 2)
        for link in links:
            self.assertEqual(link["link_status"], "not_verified")
            self.assertEqual(link["link_reason"], "unresolvable_source_commit")
        self.assertNotIn(
            "verified", {link["link_status"] for link in links})
        unreachable = [
            row for row in self._link_a_dq_rows()
            if row["issue_code"] == "unresolvable_source_commit"
        ]
        self.assertTrue(unreachable)
        for row in unreachable:
            self._assert_fixed_link_a_dq(row)

    def _group_rows(self, target_key: str, issue_code: str) -> list[dict]:
        return [
            row for row in self._dq_rows()
            if row["target_key"] == target_key
            and row["issue_code"] == issue_code
            and row["collector"] == "oci_evidence"
            and row["resource_kind"] == LINK_A_RESOURCE_KIND
        ]

    def _add_invalid_source_referrer(self, digest: str) -> None:
        self._add_referrer(
            digest, SLSA_PREDICATE,
            _slsa_predicate([{
                "uri": USERINFO_SOURCE_URI,
                "digest": {"gitCommit": SOURCE_COMMIT},
            }]),
        )
        self._seed_source()

    def test_ce_dq2c_backfilled_single_old_row_accepts_recurrence(self):
        digest = self._prepare_artifact("dq-recur-single")
        target_key = self._target_key(digest)
        old_ref = "http://legacy-user:legacy-pass@old.example/admin/app"
        self._seed_old_dq(
            "dq-old-single", "invalid_source_uri", f"legacy {old_ref}",
            old_ref, target_key, active=0, resolved_at="t2")

        backfill = backfill_link_a_dq_redaction(self.db_path)
        self.assertTrue(backfill["complete"])
        stored = self._stored_dq("dq-old-single")
        self.assertEqual(stored["external_ref"], LINK_A_REDACTED_EXTERNAL_REF)
        self.assertEqual(stored["active"], 0)
        self.assertEqual(stored["resolved_at"], "t2")

        self._add_invalid_source_referrer(digest)
        self.assertEqual(
            self._run(self._enqueue(digest, "dq-recur-single-1")), 0)

        stored = self._stored_dq("dq-old-single")
        self.assertEqual(stored["external_ref"], LINK_A_REDACTED_EXTERNAL_REF)
        self.assertEqual(stored["message"], link_a_dq_message("invalid_source_uri"))
        self.assertEqual(stored["occurrence_count"], 2)
        self.assertEqual(stored["active"], 1)
        self.assertIsNone(stored["resolved_at"])
        self.assertEqual(
            [row["id"] for row in self._group_rows(
                target_key, "invalid_source_uri")],
            ["dq-old-single"])

        self.assertEqual(
            self._run(self._enqueue(digest, "dq-recur-single-2")), 0)
        stored = self._stored_dq("dq-old-single")
        self.assertEqual(stored["occurrence_count"], 3)
        self.assertEqual(
            [row["id"] for row in self._group_rows(
                target_key, "invalid_source_uri")],
            ["dq-old-single"])

    def test_ce_dq2d_multiple_old_rows_and_consecutive_recurrence_are_bounded(
        self,
    ):
        digest = self._prepare_artifact("dq-recur-multi")
        target_key = self._target_key(digest)
        self._seed_old_dq(
            "dq-old-a", "invalid_source_uri",
            "legacy full userinfo", USERINFO_SOURCE_URI, target_key)
        self._seed_old_dq(
            "dq-old-b", "invalid_source_uri",
            f"legacy truncated {TRUNCATED_FRAGMENT}", TRUNCATED_FRAGMENT,
            target_key, active=0, resolved_at="t3")

        backfill = backfill_link_a_dq_redaction(self.db_path)
        self.assertTrue(backfill["complete"])
        self.assertEqual(backfill["rows_updated"], 2)
        stored_a = self._stored_dq("dq-old-a")
        stored_b = self._stored_dq("dq-old-b")
        self.assertEqual(stored_a["external_ref"], LINK_A_REDACTED_EXTERNAL_REF)
        self.assertEqual(
            stored_b["external_ref"],
            f"{LINK_A_REDACTED_EXTERNAL_REF}:dq-old-b")
        self.assertEqual(stored_a["active"], 1)
        self.assertEqual(stored_b["active"], 0)
        self.assertEqual(stored_b["resolved_at"], "t3")

        self._add_invalid_source_referrer(digest)
        self.assertEqual(
            self._run(self._enqueue(digest, "dq-recur-multi-1")), 0)
        self.assertEqual(
            self._run(self._enqueue(digest, "dq-recur-multi-2")), 0)

        stored_a = self._stored_dq("dq-old-a")
        stored_b = self._stored_dq("dq-old-b")
        self.assertEqual(stored_a["occurrence_count"], 3)
        self.assertEqual(stored_a["active"], 1)
        self.assertEqual(stored_b["occurrence_count"], 1)
        self.assertEqual(stored_b["active"], 0)
        self.assertEqual(stored_b["resolved_at"], "t3")
        self.assertEqual(
            [row["id"] for row in self._group_rows(
                target_key, "invalid_source_uri")],
            ["dq-old-a", "dq-old-b"])


class ExistingLinkADqReadTests(unittest.TestCase):
    """Exercise the normal read surface and the bounded backfill on old rows."""

    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmpdir.cleanup)
        self.config = TestConfig(self._tmpdir.name)
        self.db_path = self.config.db_path
        conn = connect(self.db_path)
        migrate(conn)
        conn.close()
        _load_static_files()
        self.server = create_server(self.config, self.db_path)
        self._thread = threading.Thread(
            target=self.server.serve_forever, daemon=True)
        self._thread.start()
        time.sleep(0.05)
        self.port = self.server.server_address[1]
        self.addCleanup(self._stop_server)

    def _stop_server(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self._thread.join(timeout=2)

    def _get(self, path: str) -> tuple[int, dict]:
        import http.client as http_client
        conn = http_client.HTTPConnection(
            "127.0.0.1", self.port, timeout=5)
        conn.request("GET", path)
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        return resp.status, json.loads(data) if data else {}

    def _insert_dq(
        self, dq_id: str, issue_code: str, message: str,
        external_ref: str | None, *, active: int = 1,
        resolved_at: str | None = None, resource_kind: str = LINK_A_RESOURCE_KIND,
        collector: str = "oci_evidence", target_key: str = "target-dq",
    ) -> None:
        with open_connection(self.db_path) as conn:
            conn.execute(
                "INSERT INTO data_quality_issues "
                "(id, collector, target_key, resource_kind, external_ref, "
                "issue_code, message, first_seen_at, last_seen_at, "
                "occurrence_count, active, resolved_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, 't0', 't1', 1, ?, ?)",
                (dq_id, collector, target_key, resource_kind, external_ref,
                 issue_code, message, active, resolved_at))
            conn.commit()

    def _seed_original_history(self) -> None:
        with open_connection(self.db_path) as conn:
            conn.execute(
                "INSERT INTO applications "
                "(id, slug, display_name, created_at) VALUES "
                "('app-hist', 'hist', 'Hist', 't')")
            conn.execute(
                "INSERT INTO repositories "
                "(id, application_id, canonical_uri, provider, web_url) "
                "VALUES ('repo-hist', 'app-hist', ?, 'gitea', ?)",
                (SOURCE_URI, SOURCE_URI))
            conn.execute(
                "INSERT INTO source_revisions "
                "(id, repository_id, commit_sha, ref, committed_at) "
                "VALUES ('rev-hist', 'repo-hist', ?, 'main', 't')",
                (SOURCE_COMMIT,))
            conn.execute(
                "INSERT INTO artifacts "
                "(id, application_id, repository_uri, digest_algorithm, "
                "digest_hex, media_type, artifact_kind) "
                "VALUES ('art-hist', 'app-hist', ?, 'sha256', ?, NULL, "
                "'ociImage')",
                (HIST_ARTIFACT_REPO_URI, DIGEST_HEX))
            conn.execute(
                "INSERT INTO source_artifact_links "
                "(id, source_repository_uri, commit_sha, source_revision_id, "
                "artifact_id, artifact_repository_uri, digest_hex, "
                "link_source, link_status, observed_at, last_seen_at) "
                "VALUES ('scl-hist', ?, ?, 'rev-hist', 'art-hist', ?, ?, "
                "'slsa-provenance', 'not_verified', 't0', 't1')",
                (SOURCE_URI, SOURCE_COMMIT,
                 HIST_ARTIFACT_REPO_URI, DIGEST_HEX))
            conn.commit()

    def _stored(self, dq_id: str) -> dict:
        with open_connection(self.db_path) as conn:
            row = conn.execute(
                "SELECT id, collector, target_key, resource_kind, external_ref, "
                "issue_code, message, first_seen_at, last_seen_at, "
                "occurrence_count, active, resolved_at "
                "FROM data_quality_issues WHERE id = ?", (dq_id,)).fetchone()
        return dict(row)

    def _all_dq_state(self) -> dict[str, dict]:
        with open_connection(self.db_path) as conn:
            rows = conn.execute(
                "SELECT * FROM data_quality_issues ORDER BY id").fetchall()
        return {row["id"]: dict(row) for row in rows}

    def _non_diagnostic_state(self) -> dict[str, dict]:
        return {
            dq_id: {
                key: value for key, value in row.items()
                if key not in ("message", "external_ref")
            }
            for dq_id, row in self._all_dq_state().items()
        }

    def _write_new_link_a_dq(
        self, target_key: str, issue_code: str, message: str,
        external_ref: str,
    ) -> str:
        from crl.evidence_importer import _upsert_data_quality_issue

        with open_connection(self.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                dq_id = _upsert_data_quality_issue(conn, {
                    "collector": "oci_evidence",
                    "target_key": target_key,
                    "resource_kind": LINK_A_RESOURCE_KIND,
                    "external_ref": external_ref,
                    "issue_code": issue_code,
                    "message": message,
                }, "t9")
                conn.commit()
            except BaseException:
                conn.rollback()
                raise
        return dq_id

    def _assert_exact_link_a_rows(self, dq_ids: list[str]) -> None:
        canonical = LINK_A_REDACTED_EXTERNAL_REF
        for dq_id in dq_ids:
            row = self._stored(dq_id)
            self.assertEqual(row["message"], link_a_dq_message(row["issue_code"]))
            self.assertIn(
                row["external_ref"],
                (canonical, f"{canonical}:{dq_id}"))
        conn = connect(self.db_path)
        try:
            status = link_a_dq_redaction_status(conn)
            self.assertTrue(status["complete"])
            self.assertEqual(status["unsafe_rows"], 0)
        finally:
            conn.close()

    def _assert_backfill_idempotent(self, expected_ids: list[str]) -> dict:
        before = self._snapshot()
        before_non_diag = self._non_diagnostic_state()
        result = backfill_link_a_dq_redaction(self.db_path)
        self.assertTrue(result["complete"])
        self.assertEqual(result["unsafe_rows_remaining"], 0)
        after = self._snapshot()
        self.assertEqual(after["schema"], before["schema"])
        self.assertEqual(after["dq_count"], before["dq_count"])
        self.assertEqual(after["links"], before["links"])
        self.assertEqual(after["revisions"], before["revisions"])
        self.assertEqual(
            sorted(self._all_dq_state()), sorted(expected_ids))
        self.assertEqual(
            self._non_diagnostic_state(), before_non_diag)
        self._assert_exact_link_a_rows(expected_ids)
        after_dq = self._all_dq_state()

        second = backfill_link_a_dq_redaction(self.db_path)
        self.assertTrue(second["complete"])
        self.assertEqual(second["rows_updated"], 0)
        self.assertEqual(self._all_dq_state(), after_dq)
        return result

    def _snapshot(self) -> dict:
        with open_connection(self.db_path) as conn:
            return {
                "schema": [dict(row) for row in conn.execute(
                    "SELECT type, name, sql FROM sqlite_master "
                    "ORDER BY type, name").fetchall()],
                "evidence": [],
                "links": [dict(row) for row in conn.execute(
                    "SELECT * FROM source_artifact_links ORDER BY id")],
                "revisions": [dict(row) for row in conn.execute(
                    "SELECT * FROM source_revisions ORDER BY id")],
                "dq_count": conn.execute(
                    "SELECT COUNT(*) AS n FROM data_quality_issues"
                ).fetchone()["n"],
            }

    def test_ce_dq2a_truncated_userinfo_fragment_is_redacted_on_read(self):
        self._seed_original_history()
        self._insert_dq(
            "dq-truncated", "invalid_source_uri",
            f"Evidence Manifest repository.uri rejected: {TRUNCATED_FRAGMENT}",
            TRUNCATED_FRAGMENT,
        )
        self._insert_dq(
            "dq-unrelated", "invalid_commit", "ordinary commit diagnostic",
            "abc123", resource_kind="commit")

        status, body = self._get(
            "/api/v1/data-quality-issues?active=false")
        self.assertEqual(status, 200)
        target = next(
            issue for issue in body["issues"] if issue["id"] == "dq-truncated")
        self.assertEqual(
            target["message"], link_a_dq_message("invalid_source_uri"))
        self.assertEqual(
            target["externalRef"], LINK_A_REDACTED_EXTERNAL_REF)
        self.assertNotIn("synthetic-user", json.dumps(target))
        self.assertNotIn("sy", target["externalRef"])
        unrelated = next(
            issue for issue in body["issues"] if issue["id"] == "dq-unrelated")
        self.assertEqual(unrelated["message"], "ordinary commit diagnostic")
        self.assertEqual(unrelated["externalRef"], "abc123")

        result = backfill_link_a_dq_redaction(self.db_path)
        self.assertTrue(result["complete"])
        stored = self._stored("dq-truncated")
        self.assertEqual(stored["message"], link_a_dq_message("invalid_source_uri"))
        self.assertEqual(
            stored["external_ref"], LINK_A_REDACTED_EXTERNAL_REF)
        self.assertNotIn("synthetic-user", json.dumps(stored))

    def test_ce_dq2b_backfill_is_idempotent_and_preserves_history(self):
        self._seed_original_history()
        self._insert_dq(
            "dq-active", "invalid_source_uri",
            f"rejected {USERINFO_SOURCE_URI}", USERINFO_SOURCE_URI)
        self._insert_dq(
            "dq-resolved", "missing_git_commit",
            f"missing commit for {TRUNCATED_FRAGMENT}", TRUNCATED_FRAGMENT,
            active=0, resolved_at="t2")
        self._insert_dq(
            "dq-history", "source_conflict",
            f"digest referenced by {SOURCE_COMMIT} and {MISSING_COMMIT}",
            DIGEST_HEX, active=0, resolved_at="t3")
        self._insert_dq(
            "dq-unrelated-2", "invalid_commit", "ordinary commit diagnostic",
            "abc123", resource_kind="commit")

        before = self._snapshot()
        before_dq = {
            dq_id: self._stored(dq_id)
            for dq_id in ("dq-active", "dq-resolved", "dq-history")
        }

        first = backfill_link_a_dq_redaction(self.db_path)
        self.assertTrue(first["complete"])
        self.assertEqual(first["unsafe_rows_remaining"], 0)
        after_first = self._snapshot()
        after_first_dq = {
            dq_id: self._stored(dq_id)
            for dq_id in ("dq-active", "dq-resolved", "dq-history")
        }

        self.assertEqual(after_first["schema"], before["schema"])
        self.assertEqual(after_first["dq_count"], before["dq_count"])
        self.assertEqual(after_first["links"], before["links"])
        self.assertEqual(after_first["revisions"], before["revisions"])
        self.assertEqual(set(after_first_dq), set(before_dq))
        for dq_id, row in after_first_dq.items():
            self.assertEqual(row["message"], link_a_dq_message(row["issue_code"]))
            self.assertEqual(
                row["external_ref"], LINK_A_REDACTED_EXTERNAL_REF)
            self.assertEqual(row["first_seen_at"], before_dq[dq_id]["first_seen_at"])
            self.assertEqual(row["last_seen_at"], before_dq[dq_id]["last_seen_at"])
            self.assertEqual(
                row["occurrence_count"], before_dq[dq_id]["occurrence_count"])
            self.assertEqual(row["active"], before_dq[dq_id]["active"])
            self.assertEqual(
                row["resolved_at"], before_dq[dq_id]["resolved_at"])

        second = backfill_link_a_dq_redaction(self.db_path)
        self.assertTrue(second["complete"])
        self.assertEqual(second["rows_updated"], 0)
        after_second = self._snapshot()
        self.assertEqual(after_second, after_first)
        self.assertEqual(
            {dq_id: self._stored(dq_id) for dq_id in after_first_dq},
            after_first_dq)

        conn = connect(self.db_path)
        try:
            status = link_a_dq_redaction_status(conn)
            self.assertTrue(status["complete"])
            self.assertEqual(status["unsafe_rows"], 0)
        finally:
            conn.close()

    def test_backfill_handles_multiple_rows_with_same_category(self):
        self._insert_dq(
            "dq-dup-a", "invalid_source_uri", "fragment a", "http://a:pa")
        self._insert_dq(
            "dq-dup-b", "invalid_source_uri", "fragment b", "http://b:pb")
        before = self._snapshot()
        result = backfill_link_a_dq_redaction(self.db_path)
        self.assertTrue(result["complete"])
        after = self._snapshot()
        self.assertEqual(after["dq_count"], before["dq_count"])
        rows = [self._stored("dq-dup-a"), self._stored("dq-dup-b")]
        self.assertEqual(len({row["external_ref"] for row in rows}), 2)
        canonical = LINK_A_REDACTED_EXTERNAL_REF
        suffixed = f"{canonical}:dq-dup-b"
        self.assertEqual(
            {row["external_ref"] for row in rows}, {canonical, suffixed})
        for row in rows:
            self.assertEqual(row["message"], link_a_dq_message("invalid_source_uri"))
        self.assertEqual(
            backfill_link_a_dq_redaction(self.db_path)["rows_updated"], 0)
        conn = connect(self.db_path)
        try:
            status = link_a_dq_redaction_status(conn)
            self.assertTrue(status["complete"])
            self.assertEqual(status["unsafe_rows"], 0)
        finally:
            conn.close()

    def test_ce_dq2e_completion_rejects_unapproved_external_ref_text(self):
        issue_code = "invalid_source_uri"
        message = link_a_dq_message(issue_code)
        canonical = LINK_A_REDACTED_EXTERNAL_REF
        self._insert_dq(
            "dq-unapproved", issue_code, message,
            f"{canonical}:not-this-row-id")

        conn = connect(self.db_path)
        try:
            status = link_a_dq_redaction_status(conn)
            self.assertFalse(status["complete"])
            self.assertEqual(status["unsafe_rows"], 1)
            for unapproved in (
                f"{canonical}:",
                f"{canonical}:arbitrary-unapproved-text",
                f"{canonical}:dq-unapproved-extra",
                f"{canonical}:{canonical}",
            ):
                conn.execute(
                    "UPDATE data_quality_issues SET external_ref = ? "
                    "WHERE id = 'dq-unapproved'", (unapproved,))
                conn.commit()
                status = link_a_dq_redaction_status(conn)
                self.assertFalse(status["complete"], unapproved)
                self.assertEqual(status["unsafe_rows"], 1)
        finally:
            conn.close()

        result = backfill_link_a_dq_redaction(self.db_path)
        self.assertTrue(result["complete"])
        stored = self._stored("dq-unapproved")
        self.assertEqual(stored["message"], message)
        self.assertEqual(stored["external_ref"], canonical)
        conn = connect(self.db_path)
        try:
            self.assertTrue(link_a_dq_redaction_status(conn)["complete"])
        finally:
            conn.close()

    def _insert_swap_group(
        self, prefix: str, target_key: str,
        issue_code: str = "invalid_source_uri",
    ) -> list[str]:
        canonical = LINK_A_REDACTED_EXTERNAL_REF
        canon_id = f"{prefix}-canon"
        a_id = f"{prefix}-a"
        b_id = f"{prefix}-b"
        self._insert_dq(
            canon_id, issue_code, "old canonical", canonical,
            target_key=target_key)
        self._insert_dq(
            a_id, issue_code, "old a", f"{canonical}:{b_id}",
            target_key=target_key)
        self._insert_dq(
            b_id, issue_code, "old b", f"{canonical}:{a_id}",
            target_key=target_key)
        return [canon_id, a_id, b_id]

    def test_ce_dq2g_swapped_target_references(self):
        self._seed_original_history()
        target_key = "target-swap"
        ids = self._insert_swap_group("dq-swap", target_key)
        result = self._assert_backfill_idempotent(ids)
        self.assertEqual(result["rows_updated"], 3)

        new_id = self._write_new_link_a_dq(
            target_key, "invalid_source_uri",
            f"legacy {USERINFO_SOURCE_URI}", USERINFO_SOURCE_URI)
        self.assertEqual(new_id, "dq-swap-canon")
        self.assertEqual(
            self._stored("dq-swap-canon")["occurrence_count"], 2)

    def test_ce_dq2g_single_row_occupies_another_target(self):
        canonical = LINK_A_REDACTED_EXTERNAL_REF
        target_key = "target-occupy"
        issue_code = "invalid_source_uri"
        self._insert_dq(
            "dq-occupy-canon", issue_code, "old canonical", canonical,
            target_key=target_key)
        self._insert_dq(
            "dq-occupy-a-target", issue_code, "old target",
            f"{canonical}:old-a", target_key=target_key)
        self._insert_dq(
            "dq-occupy-b-holder", issue_code, "old holder",
            f"{canonical}:dq-occupy-a-target", target_key=target_key)
        ids = [
            "dq-occupy-canon", "dq-occupy-a-target", "dq-occupy-b-holder",
        ]
        result = self._assert_backfill_idempotent(ids)
        self.assertEqual(result["rows_updated"], 3)

    def test_ce_dq2h_three_row_cycle(self):
        canonical = LINK_A_REDACTED_EXTERNAL_REF
        target_key = "target-cycle"
        issue_code = "invalid_source_uri"
        self._insert_dq(
            "dq-cycle-canon", issue_code, "old canonical", canonical,
            target_key=target_key)
        self._insert_dq(
            "dq-cycle-a", issue_code, "old a",
            f"{canonical}:dq-cycle-b", target_key=target_key)
        self._insert_dq(
            "dq-cycle-b", issue_code, "old b",
            f"{canonical}:dq-cycle-d", target_key=target_key)
        self._insert_dq(
            "dq-cycle-d", issue_code, "old d",
            f"{canonical}:dq-cycle-a", target_key=target_key)
        ids = [
            "dq-cycle-canon", "dq-cycle-a", "dq-cycle-b", "dq-cycle-d",
        ]
        result = self._assert_backfill_idempotent(ids)
        self.assertEqual(result["rows_updated"], 4)

    def test_ce_dq2i_multiple_groups_with_occupancy(self):
        self._seed_original_history()
        ids = (
            self._insert_swap_group("dq-multi-g1", "target-multi-g1")
            + self._insert_swap_group("dq-multi-g2", "target-multi-g2")
        )
        result = self._assert_backfill_idempotent(ids)
        self.assertEqual(result["rows_updated"], 6)

    def test_ce_dq2f_trusted_build_same_name_diagnostic_is_not_link_a(self):
        trusted_message = "target commit not found in source_revisions"
        self._insert_dq(
            "dq-trusted-build", "unresolvable_source_commit", trusted_message,
            "op-trusted-build-1", collector="trusted-build",
            target_key="trusted-build-target")
        self._insert_dq(
            "dq-link-a-control", "invalid_source_uri",
            link_a_dq_message("invalid_source_uri"),
            LINK_A_REDACTED_EXTERNAL_REF)

        status, body = self._get(
            "/api/v1/data-quality-issues?active=false")
        self.assertEqual(status, 200)
        trusted = next(
            issue for issue in body["issues"]
            if issue["id"] == "dq-trusted-build")
        self.assertEqual(trusted["message"], trusted_message)
        self.assertEqual(trusted["externalRef"], "op-trusted-build-1")
        linker = next(
            issue for issue in body["issues"]
            if issue["id"] == "dq-link-a-control")
        self.assertEqual(
            linker["message"], link_a_dq_message("invalid_source_uri"))

        conn = connect(self.db_path)
        try:
            status = link_a_dq_redaction_status(conn)
            self.assertTrue(status["complete"])
            self.assertEqual(status["rows_scanned"], 1)
        finally:
            conn.close()

        result = backfill_link_a_dq_redaction(self.db_path)
        self.assertTrue(result["complete"])
        self.assertEqual(result["rows_updated"], 0)
        stored = self._stored("dq-trusted-build")
        self.assertEqual(stored["message"], trusted_message)
        self.assertEqual(stored["external_ref"], "op-trusted-build-1")


if __name__ == "__main__":
    unittest.main()
