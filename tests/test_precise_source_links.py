import base64
import hashlib
import json
import sqlite3
import unittest
from unittest.mock import patch

from crl.database import migrate
from crl.evidence_level import compute_evidence_level
from crl.dsse_parser import SLSA_PREDICATE, SIGSTORE_BUNDLE_MEDIA_TYPE
from crl.evidence_importer import _upsert_source_artifact_links
from crl.per_evidence_verification import append_verification_record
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
        statement = json.dumps({
            "predicateType": SLSA_PREDICATE,
            "subject": [{"name": OCI_REPO[6:], "digest": {"sha256": DIGEST_1}}],
            "predicate": {
                "buildDefinition": {"resolvedDependencies": [
                    {"uri": SOURCE_URI, "digest": {"gitCommit": COMMIT_A}}]},
                "runDetails": {"metadata": {"invocationId": "run-1/1"}},
            },
        }).encode()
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
        self.store = {sha: self.raw}

    def discover(self):
        _upsert_source_artifact_links(
            self.db, artifact_id="art-1", repository_uri=OCI_REPO,
            digest_hex=DIGEST_1, candidates=[_candidate()], evidence_id="ev-1",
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

    def refresh(self):
        from crl.precise_source_links import reconcile_provenance
        reconcile_provenance(self.db, "art-1", "ev-1", self.basis, self.store,
                             ["http://gitea.example:3000"])
        return self.q("SELECT * FROM source_artifact_links").fetchone()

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
        sha = next(iter(self.store))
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
