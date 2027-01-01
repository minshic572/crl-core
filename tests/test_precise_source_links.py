import base64
import hashlib
import json
import sqlite3
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from crl.database import migrate
from crl.evidence_level import compute_evidence_level
from crl.dsse_parser import SLSA_PREDICATE, SIGSTORE_BUNDLE_MEDIA_TYPE
from crl.evidence_importer import _upsert_source_artifact_links
from crl.per_evidence_verification import append_verification_record
from tests.test_source_resolver import BUILDER, SAMPLE
from tests.test_build_data_integrity import (
    _candidate, _seed_base, OCI_REPO, DIGEST_1, SOURCE_URI, COMMIT_A,
)


class PreciseSourceLinks(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.row_factory = sqlite3.Row
        self.q = self.db.execute
        self.q("PRAGMA foreign_keys=ON")
        migrate(self.db)
        _seed_base(self.db)
        self.discover()
        self.basis = ("a"*64, "signer", "b"*64, "c"*64)
        self.bind_statement([{"uri": SOURCE_URI, "digest": {"gitCommit": COMMIT_A}}])

    def bind_statement(self, dependencies, *, buildx=False, run=True, primary=SOURCE_URI):
        doc = {
            "_type": "https://in-toto.io/Statement/v1",
            "predicateType": SLSA_PREDICATE,
            "subject": [{"name": OCI_REPO[6:], "digest": {"sha256": DIGEST_1}}],
            "predicate": {
                "buildDefinition": {"buildType": "https://example.org/build",
                                    "resolvedDependencies": dependencies},
                "runDetails": {"builder": {"id": "https://example.org/ci"},
                               "metadata": {"invocationId": "run-1/1"}},
            },
        }
        if buildx:
            doc["predicate"] = json.loads(SAMPLE.read_bytes())["predicate"]
            build = doc["predicate"]["buildDefinition"]
            build["externalParameters"]["source"]["repository"] = primary
            build["resolvedDependencies"] = dependencies
        if not run:
            doc["predicate"]["runDetails"].pop("metadata")
        statement = json.dumps(doc).encode()
        self.raw = json.dumps({
            "mediaType": SIGSTORE_BUNDLE_MEDIA_TYPE,
            "dsseEnvelope": {"payloadType": "application/vnd.in-toto+json",
                             "payload": base64.b64encode(statement).decode(),
                             "signatures": [{"sig": "YQ=="}]},
        }).encode()
        sha = hashlib.sha256(self.raw).hexdigest()
        self.q("UPDATE evidence_records SET predicate_type=?, envelope_sha256=?, "
               "envelope_storage_uri=?, envelope_size_bytes=?, statement_sha256=?, "
               "status='discovered_unverified' WHERE id='ev-1'",
               (SLSA_PREDICATE, sha, "objects://sha256/"+sha, len(self.raw),
                hashlib.sha256(statement).hexdigest()))
        digest = hashlib.sha256(statement).hexdigest()
        self.q("UPDATE evidence_records SET statement_size_bytes=?, statement_storage_uri=? "
               "WHERE id='ev-1'", (len(statement), "objects://sha256/"+digest[:2]+"/"+digest[2:]))
        self.store = {sha: self.raw, digest: statement}

    def discover(self, *candidates):
        _upsert_source_artifact_links(
            self.db, artifact_id="art-1", repository_uri=OCI_REPO,
            digest_hex=DIGEST_1, candidates=list(candidates) or [_candidate()], evidence_id="ev-1",
            verification_entry=None, dq_entries=[], dq_target_key="oci:test")

    def attempt(self, op, status="verified"):
        request = {"target": {"evidenceId": "ev-1"},
                   "expectedBasis": dict(zip(("precisePolicyDigest", "signerId",
                                             "publicKeySha256", "trustAnchorDigest"), self.basis))}
        self.q("INSERT INTO operations (id,operation_type,target_kind,target_id,target_uri,"
               "target_digest,request_json,requested_by,idempotency_key,status,attempt_count,"
               "max_attempts,created_at,queued_at,updated_at) VALUES "
               "(?,'verify-evidence','evidence','art-1',?,?,?,'test',?,?,1,1,?,'t','t')",
               (op, OCI_REPO, DIGEST_1, json.dumps(request), op,
                "succeeded" if status == "verified" else "failed", op))
        append_verification_record(
            self.db, evidence_id="ev-1", artifact_id="art-1", operation_id=op,
            attempt_scope="single", kind="external-bundle", status=status,
            precise_policy_digest=self.basis[0], signer_id=self.basis[1],
            public_key_sha256=self.basis[2], trust_anchor_digest=self.basis[3],
            verified_at="2026-12-28T01:00:00+00:00")

    def refresh(self, builder=BUILDER, adapters=None):
        from crl.precise_source_links import reconcile_provenance

        if adapters is None:
            adapters = [SimpleNamespace(kind="gitea", ui_origin="http://gitea.example:3000",
                                        api_origin="http://gitea.example:3000")]
        reconcile_provenance(self.db, "art-1", "ev-1", self.basis, self.store,
                             adapters, trusted_builder=builder)
        return self.q("SELECT * FROM source_artifact_links").fetchone()

    def unsynced(self, *, buildx=True, uri=SOURCE_URI, run=True, extra=()):
        self.q("DELETE FROM source_artifact_links")
        self.q("DELETE FROM source_revisions")
        self.q("DELETE FROM repositories")
        deps = [{"uri": uri, "digest": {"gitCommit": COMMIT_A}}, *extra]
        self.bind_statement(deps, buildx=buildx, run=run, primary=uri)
        self.discover(*[_candidate(source_repository_uri=d["uri"], commit_sha=d["digest"]["gitCommit"],
                                   provider=None, external_run_id=("run-42" if buildx else "run-1") if run else None,
                                   attempt=1 if run else None) for d in deps])
        self.attempt("op1")

    def test_verified_primary_without_source_sync(self):
        self.unsynced(extra=[{"uri": SOURCE_URI+"-tools", "digest": {"gitCommit": "b"*40}}])
        self.refresh()
        self.assertEqual(self.q("SELECT link_status FROM source_artifact_links WHERE source_repository_uri=?",
                                (SOURCE_URI,)).fetchone()[0], "verified")
        self.attempt("op2")
        self.refresh()
        for table in ("repositories", "source_revisions", "build_runs", "build_artifacts"):
            self.assertEqual(self.q("SELECT COUNT(*) FROM "+table).fetchone()[0], 1)
        self.assertEqual(tuple(self.q("SELECT canonical_uri,application_id,provider FROM repositories").fetchone()),
                         (SOURCE_URI, "app-1", "gitea"))
        self.assertEqual(tuple(self.q("SELECT commit_sha,ref,committed_at FROM source_revisions").fetchone()),
                         (COMMIT_A, None, None))
        self.assertEqual(self.level(), "L3")
        self.attempt("op3", "rejected")
        self.refresh()
        self.assertEqual(self.level(), "L1")
        self.assertEqual(self.q("SELECT COUNT(*) FROM source_revisions").fetchone()[0], 1)

    def test_generic_evidence_only_fills_known_repository(self):
        self.unsynced(buildx=False)
        self.assertEqual(self.refresh()["link_status"], "not_verified")
        self.assertFalse(self.q("SELECT * FROM repositories").fetchall())
        self.q("INSERT INTO repositories(id,application_id,canonical_uri,provider) "
               "VALUES ('repo','app-1',?,'gitea')", (SOURCE_URI,))
        self.assertTrue(self.refresh()["build_run_id"])
        self.assertEqual(self.trace()["primarySource"]["status"], "candidate")

    def test_no_new_source_on_missing_or_conflicting_application(self):
        self.unsynced()
        self.q("UPDATE artifacts SET application_id=NULL")
        self.refresh()
        self.assertFalse(self.q("SELECT * FROM repositories").fetchall())
        self.q("UPDATE artifacts SET application_id='app-1'")
        self.q("INSERT INTO applications VALUES ('other','other','Other','t')")
        self.q("INSERT INTO repositories(id,application_id,canonical_uri,provider) "
               "VALUES ('repo','other',?,'gitea')", (SOURCE_URI,))
        self.refresh()
        self.assertFalse(self.q("SELECT * FROM source_revisions").fetchall())

    def test_invalid_source_proof_never_creates_repository(self):
        self.unsynced()
        self.refresh(builder=None)
        self.q("UPDATE source_artifact_links SET external_run_id='different'")
        self.refresh()
        self.q("UPDATE source_artifact_links SET external_run_id='run-42'")
        self.store.clear()
        self.refresh()
        self.assertFalse(self.q("SELECT * FROM repositories").fetchall())

    def test_no_invocation_no_build(self):
        self.unsynced(run=False)
        row = self.refresh()
        self.assertTrue(row["source_revision_id"])
        self.assertIsNone(row["build_run_id"])

    def test_sync_enriches_the_same_revision(self):
        from crl.adapters.capabilities import Availability
        from crl.adapters.contracts import ApplicationRef
        from crl.adapters.gitea import build_source_collection, compose_source_import_batch
        from crl.normalized_imports import _import_source_tx

        self.unsynced()
        before = self.refresh()
        origin = "http://gitea.example:3000"
        source = build_source_collection(
            "source:test", "gitea", ApplicationRef("source-app", "Source App"),
            {"name": "target-v3-cicd", "full_name": "admin/target-v3-cicd", "id": 1},
            [{"sha": COMMIT_A, "ref": "refs/heads/main"}], origin, origin)
        batch = compose_source_import_batch(source, None, Availability.MISSING)
        _import_source_tx(self.db, batch, "source:test", "source-gitea", [])
        after = self.refresh()
        self.assertEqual(after["build_run_id"], before["build_run_id"])
        self.assertEqual([tuple(r) for r in self.q("SELECT id, ref FROM source_revisions")],
                         [(before["source_revision_id"], "refs/heads/main")])

    def test_conflicting_commits_create_no_repository(self):
        self.unsynced(extra=[{"uri": SOURCE_URI, "digest": {"gitCommit": "b"*40}}])
        self.refresh()
        self.assertFalse(self.q("SELECT * FROM repositories").fetchall())

    def test_github_requires_unique_matching_origin(self):
        self.unsynced(uri="https://github.com/example/app")
        adapter = SimpleNamespace(kind="github", ui_origin="https://github.com",
                                  api_origin="https://api.github.com")
        self.refresh(adapters=[adapter, adapter])
        self.assertFalse(self.q("SELECT * FROM repositories").fetchall())
        self.assertEqual(self.refresh(adapters=[adapter])["provider"], "github")

    def test_new_projection_rolls_back_with_verification(self):
        self.unsynced()
        self.q("SAVEPOINT projection")
        with patch("crl.precise_source_links._write_build_artifact_marker", return_value=False):
            with self.assertRaises(ValueError):
                self.refresh()
        self.q("ROLLBACK TO projection")
        for table in ("repositories", "source_revisions", "build_runs", "build_artifacts"):
            self.assertFalse(self.q("SELECT * FROM "+table).fetchall())
        self.assertEqual(self.refresh()["link_status"], "verified")

    def test_verified_replay_rediscovery_and_rejection(self):
        self.attempt("op1")
        self.assertEqual(self.refresh()["link_status"], "verified")
        self.discover()
        self.assertEqual(self.q("SELECT created_by_operation_id FROM source_artifact_links").fetchone()[0], "op1")
        self.attempt("op2")
        self.assertEqual(self.refresh()["created_by_operation_id"], "op2")
        self.assertEqual(self.q("SELECT count(*) FROM build_artifacts").fetchone()[0], 1)
        self.assertEqual(self.q("SELECT status FROM build_runs").fetchone()[0], "unknown")
        self.assertEqual(self.q("SELECT count(*) FROM artifact_origin_paths WHERE active=1").fetchone()[0], 1)
        self.attempt("op3", "rejected")
        self.assertIsNone(self.refresh()["build_run_id"])
        self.assertEqual(self.q("SELECT count(*) FROM artifact_origin_paths WHERE active=1").fetchone()[0], 0)

    def test_missing_object_or_changed_basis(self):
        self.attempt("op1")
        basis = self.basis
        self.basis = None
        self.assertEqual(self.refresh()["link_status"], "not_verified")
        self.basis = basis
        self.store.clear()
        self.assertEqual(self.refresh()["link_status"], "not_verified")

    def test_mismatched_run(self):
        self.attempt("op1")
        self.q("UPDATE source_artifact_links SET external_run_id='other'")
        self.assertEqual(self.refresh()["link_status"], "not_verified")
        self.assertFalse(list(self.q("SELECT * FROM build_runs")))

    def test_conflicting_revision_never_overwrites_build(self):
        self.q("INSERT INTO build_runs (id,repository_id,revision_id,provider,external_run_id,"
               "attempt,status) VALUES ('old','repo-1','rev-B','gitea','run-1',1,'unknown')")
        self.attempt("op1")
        self.assertIsNone(self.refresh()["build_run_id"])
        self.assertEqual(self.q("SELECT revision_id FROM build_runs").fetchone()[0], "rev-B")
        self.assertFalse(list(self.q("SELECT * FROM build_artifacts")))
        self.assertTrue(list(self.q("SELECT id FROM data_quality_issues "
                                   "WHERE issue_code='build_run_revision_conflict'")))

    def test_missing_object_withdraws_current_attribution(self):
        self.attempt("op1")
        self.assertIsNotNone(self.refresh()["build_run_id"])
        self.store.clear()
        self.assertIsNone(self.refresh()["build_run_id"])
        self.assertEqual(self.q("SELECT count(*) FROM build_runs").fetchone()[0], 1)

    def level(self):
        basis = dict(zip(("precisePolicyDigest", "signerId", "publicKeySha256",
                          "trustAnchorDigest"), self.basis))
        with patch("crl.evidence_level.evidence_level_l3_satisfied", return_value=True):
            return compute_evidence_level(self.db, "art-1", basis=basis, store=self.store)

    def test_l3_rechecks_provenance_without_mutating_history(self):
        self.attempt("op1")
        self.refresh()
        before = self.db.total_changes
        self.assertEqual(self.level(), "L3")
        sha = hashlib.sha256(self.raw).hexdigest()
        self.store.clear()
        self.assertEqual(self.level(), "L1")
        self.store[sha] = b"corrupt"
        self.assertEqual(self.level(), "L1")
        self.store[sha] = self.raw
        self.assertEqual(self.level(), "L3")
        self.assertEqual(self.db.total_changes, before)
        self.attempt("op2", "rejected")
        self.assertEqual(self.level(), "L1")

    def test_l3_path_must_match_current_basis_and_operation(self):
        self.attempt("op1")
        self.refresh()
        original = self.basis
        self.basis = ("d"*64, *original[1:])
        self.assertEqual(self.level(), "L1")
        self.basis = original
        self.attempt("op2")
        self.assertEqual(self.level(), "L1")
        self.refresh()
        self.assertEqual(self.level(), "L3")
        self.q("UPDATE source_artifact_links SET digest_hex=?", ("f"*64,))
        self.assertEqual(self.level(), "L1")

    def test_other_independent_paths_survive_missing_provenance(self):
        self.attempt("op1")
        self.refresh()
        self.store.clear()
        self.q("INSERT INTO artifact_origin_paths "
               "(id, artifact_id, path_type, status, source_record_id, reference_json, "
               "active, first_verified_at, last_verified_at, last_seen_at) VALUES "
               "('up','art-1','upstream-mirrored','verified','u','{}',1,'t','t','t')")
        self.assertEqual(self.level(), "L2")
        self.q("INSERT INTO operations (id,operation_type,target_kind,target_uri,request_json,"
               "requested_by,idempotency_key,status,created_at,queued_at,updated_at) VALUES "
               "('build','trusted-build','sourceRevision',?,'{}','test','key','succeeded','t','t','t')",
               (SOURCE_URI,))
        self.q("INSERT INTO source_artifact_links "
               "(id, source_repository_uri, commit_sha, artifact_id, artifact_repository_uri, "
               "digest_hex, link_source, link_status, created_by_operation_id, observed_at, "
               "last_seen_at) VALUES ('independent',?,?,'art-1',?,?,"
               "'trusted-build-result','verified','build','t','t')",
               (SOURCE_URI, COMMIT_A, OCI_REPO, DIGEST_1))
        self.q("INSERT INTO artifact_origin_paths "
               "(id, artifact_id, path_type, status, source_record_id, reference_json, "
               "active, first_verified_at, last_verified_at, last_seen_at) VALUES "
               "('other','art-1','platform-built','verified','independent','{}',1,'t','t','t')")
        self.assertEqual(self.level(), "L3")
        self.q("UPDATE operations SET status='failed' WHERE id='build'")
        self.assertEqual(self.level(), "L2")

    def trace(self, origins=("http://gitea.example:3000",), *, builder=None):
        from crl.source_trace import source_trace
        before = self.db.total_changes
        result = source_trace(self.db, "art-1", self.store, self.basis, list(origins),
                              trusted_builder=builder)
        self.assertEqual(before, self.db.total_changes)
        return result

    def test_trace_rechecks_current_proof_and_build(self):
        self.assertEqual(self.trace()["status"], "unverified")
        self.attempt("op1")
        link = self.refresh()
        trace = self.trace()
        self.assertEqual(trace["status"], "single_candidate")
        item, = trace["candidates"]
        self.assertEqual((item["repositoryUri"], item["commitSha"]), (SOURCE_URI, COMMIT_A))
        self.assertEqual(item["revisionId"], "rev-A")
        self.assertEqual(item["buildRunId"], link["build_run_id"])
        self.assertIsNotNone(item["buildRunId"])
        self.assertEqual(item["verificationOperationId"], "op1")
        self.q("UPDATE build_artifacts SET relation='changed'")
        self.assertIsNone(self.trace()["candidates"][0]["buildRunId"])
        self.attempt("op2", "rejected")
        self.assertEqual(self.trace()["candidates"], [])

    def test_trace_without_local_repository_and_late_revision(self):
        self.attempt("op1")
        self.q("UPDATE repositories SET canonical_uri='https://other.example/repo'")
        item, = self.trace()["candidates"]
        self.assertIsNone(item["revisionId"])
        self.assertIsNone(item["buildRunId"])
        self.q("UPDATE repositories SET canonical_uri=?", (SOURCE_URI,))
        self.assertEqual(self.trace()["candidates"][0]["revisionId"], "rev-A")
        self.assertFalse(self.trace([])["candidates"])

    def test_trace_multiple_dependencies_and_repeated_identity(self):
        dep = {"uri": SOURCE_URI, "digest": {"gitCommit": COMMIT_A}}
        self.bind_statement([dep, dep, dict(dep, digest={"gitCommit": "b"*40})])
        self.attempt("op1")
        trace = self.trace()
        self.assertEqual(trace["status"], "ambiguous")
        self.assertEqual(len(trace["candidates"]), 2)

    def test_trace_no_fallback_on_unreadable_statement_or_basis_change(self):
        self.attempt("op1")
        self.refresh()
        sha = self.q("SELECT statement_sha256 FROM evidence_records WHERE id='ev-1'").fetchone()[0]
        self.store[sha] = b"corrupt"
        self.assertEqual(self.trace()["status"], "incomplete")
        self.assertFalse(self.trace()["candidates"])
        self.basis = None
        self.assertEqual(self.trace()["status"], "basis_unavailable")

    def test_trace_disallows_partial_commit_and_untrusted_dependency(self):
        self.bind_statement([
            {"uri": SOURCE_URI, "digest": {"gitCommit": COMMIT_A}},
            {"uri": SOURCE_URI, "digest": {"gitCommit": "b"*12}},
            {"uri": "https://unconfigured.example/team/app", "digest": {"gitCommit": "c"*40}},
        ])
        self.attempt("op1")
        trace = self.trace()
        self.assertEqual(trace["status"], "incomplete")
        self.assertEqual([c["commitSha"] for c in trace["candidates"]], [COMMIT_A])
        self.assertNotIn("unconfigured", json.dumps(trace))

    def test_trace_wrong_repository_same_digest(self):
        self.attempt("op1")
        self.q("UPDATE artifacts SET repository_uri='oci://other.example/team/app'")
        self.assertFalse(self.trace()["candidates"])

    def test_trace_missing_and_non_git_dependencies(self):
        self.bind_statement([{"uri": "https://example.org/library",
                              "digest": {"sha256": "a"*64}}])
        self.attempt("op1")
        self.assertEqual(self.trace()["status"], "no_git_dependency")
        self.q("UPDATE evidence_records SET predicate_type='other'")
        self.assertEqual(self.trace()["status"], "missing")

    def test_trace_does_not_use_previous_verification(self):
        self.attempt("op1")
        self.refresh()
        self.attempt("op2", "execution_error")
        trace = self.trace()
        self.assertEqual(trace["status"], "incomplete")
        self.assertEqual(trace["verifications"][0]["operationId"], "op2")
        self.assertFalse(trace["candidates"])

    def test_worker_source_archive(self):
        from dataclasses import replace
        from io import BytesIO
        from zipfile import ZipFile
        from crl.config_v2 import _parse_adapter, VerifierSettingsV2
        from crl.worker_source import read_source_archive, SourceReadError
        from tests.test_authorization_scope import _seed_scope

        raw_adapter = dict(id="repo", implementation="builtin.gitea.v1",
            api_origin="http://gitea.example:3000", ui_origin="http://gitea.example:3000",
            credential={"type": "none"})
        adapter = _parse_adapter(raw_adapter)
        from crl.config_v2 import ConfigV2Error
        with self.assertRaises(ConfigV2Error):
            _parse_adapter(dict(raw_adapter, allow_source_archive="true"))
        verifier = VerifierSettingsV2(None, 5, *self.basis, BUILDER)
        doc = SimpleNamespace(operations=SimpleNamespace(verifier=verifier), adapters=[adapter],
                              limits=SimpleNamespace(request_timeout_seconds=3, max_response_bytes=4096))
        self.bind_statement([{"uri": SOURCE_URI, "digest": {"gitCommit": COMMIT_A}}], buildx=True)
        self.attempt("op1")

        def read():
            self.db.commit()
            return read_source_archive(self.db, "art-1", self.store, doc, None)

        with patch("crl.http_transport.BoundedHTTPTransport.get_bytes") as get:
            with self.assertRaisesRegex(SourceReadError, "out_of_scope"):
                read()
            _seed_scope(self.db, OCI_REPO, "op1")
            with self.assertRaisesRegex(SourceReadError, "source_access_denied"):
                read()
            enabled = _parse_adapter(dict(raw_adapter, allow_source_archive=True))
            doc.adapters = [enabled, enabled]
            with self.assertRaisesRegex(SourceReadError, "source_access_denied"):
                read()
            doc.adapters = [enabled]
            get.assert_not_called()
            buf = BytesIO()
            with ZipFile(buf, "w") as archive:
                archive.writestr("repo/file", "hello")
                archive.comment = COMMIT_A.encode()
            get.return_value = buf.getvalue()
            result = read()
            self.assertEqual((result.repository_uri, result.commit_sha, result.data),
                             (SOURCE_URI, COMMIT_A, buf.getvalue()))
            get.assert_called_once_with("http://gitea.example:3000/api/v1/repos/admin/"
                                        "target-v3-cicd/archive/"+COMMIT_A+".zip")
            doc.operations.verifier = replace(verifier, trusted_buildx_v2_builder_id=None)
            with self.assertRaisesRegex(SourceReadError, "source_unverified"):
                read()
            self.assertEqual(get.call_count, 1)
            doc.operations.verifier = verifier
            for invalid in (b"", b"html", buf.getvalue()[:-40]+b"0"*40):
                get.return_value = invalid
                with self.assertRaisesRegex(SourceReadError, "archive_mismatch"):
                    read()
            self.attempt("op2", "rejected")
            get.reset_mock()
            with self.assertRaisesRegex(SourceReadError, "source_unverified"):
                read()
            get.assert_not_called()

    def test_primary_role_requires_current_basis_and_complete_inputs(self):
        dep = {"uri": SOURCE_URI, "digest": {"gitCommit": COMMIT_A}}
        self.bind_statement([dep], buildx=True)
        self.attempt("op1")
        self.assertEqual(self.trace()["primarySource"]["status"], "candidate")
        self.assertEqual(self.trace(builder=BUILDER)["primarySource"]["status"], "verified")
        original = self.basis
        for index in range(4):
            self.basis = tuple("other" if i == index else v for i, v in enumerate(original))
            self.assertIsNone(self.trace(builder=BUILDER)["primarySource"])
        self.basis = original
        self.attempt("op2", "rejected")
        self.assertIsNone(self.trace(builder=BUILDER)["primarySource"])
        self.attempt("op3")
        self.store.clear()
        self.assertIsNone(self.trace(builder=BUILDER)["primarySource"])

    def test_trace_http(self):
        import http.client
        import tempfile
        import threading
        from crl.api import create_server
        from crl.object_store import ObjectStore
        from tests.test_api import TestConfig

        self.bind_statement([
            {"uri": "http://gitea.example:3000/team/tools", "digest": {"gitCommit": "b"*40}},
            {"uri": SOURCE_URI, "digest": {"gitCommit": COMMIT_A}},
        ], buildx=True)
        self.attempt("op1")
        self.refresh()
        self.db.commit()
        with tempfile.TemporaryDirectory() as tmp:
            config = TestConfig(tmp)
            config.trusted_buildx_v2_builder_id = BUILDER
            config._doc = SimpleNamespace(adapters=[
                SimpleNamespace(kind="gitea", api_origin="http://gitea.example:3000",
                                ui_origin="https://ui.example")])
            (config.expected_precise_policy_digest, config.expected_signer_id,
             config.expected_public_key_sha256, config.expected_trust_anchor_digest) = self.basis
            store = ObjectStore(config.objects_dir)
            for digest, data in self.store.items():
                store.put(data, digest)
            db = sqlite3.connect(config.db_path)
            self.db.backup(db)
            db.close()
            with create_server(config, config.db_path) as server:
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                try:
                    path = "/api/v1/artifacts/art-1/source-trace"
                    for method, url, expected in (
                            ("GET", path, 200), ("HEAD", path, 200),
                            ("GET", path+"?commit=bad", 400), ("POST", path, 405),
                            ("GET", path.replace("art-1", "missing"), 404)):
                        client = http.client.HTTPConnection(*server.server_address, timeout=5)
                        try:
                            client.request(method, url)
                            response = client.getresponse()
                            data = response.read()
                            self.assertEqual(response.status, expected, data)
                            if method == "HEAD":
                                self.assertEqual(data, b"")
                            elif expected == 200:
                                payload = json.loads(data)
                                self.assertEqual(payload, self.trace(builder=BUILDER))
                                self.assertEqual(payload["status"], "ambiguous")
                                self.assertEqual(payload["primarySource"], {
                                    "status": "verified", "repositoryUri": SOURCE_URI,
                                    "commitSha": COMMIT_A, "evidenceIds": ["ev-1"]})
                        finally:
                            client.close()
                finally:
                    server.shutdown()
                    thread.join()
