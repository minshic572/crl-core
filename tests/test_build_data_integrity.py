"""Build data integrity: per-Link attribution markers and Builds projection."""

from __future__ import annotations

import base64
import copy
import json
import os
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from crl.api import _Handler, _HttpError
from crl.config_v2 import validate_and_build_config_v2
from crl.database import connect, migrate, open_connection
from crl.evidence_importer import (
    BUILD_ATTRIBUTION_COMPARED_FIELDS,
    BUILD_ATTRIBUTION_EXCLUDED_FIELDS,
    BUILD_ATTRIBUTION_LOADER_FIELDS,
    LegacyVerificationRetired,
    _ensure_verified_build_run,
    _record_attribution_inconsistent,
    _source_link_id,
    _upsert_link_row,
    _upsert_source_artifact_links,
    _write_build_artifact_marker,
    build_attribution_matches,
    build_attribution_relation,
)
from crl.normalized_imports import (
    _import_source_tx,
    assign_unknown_local_origins_for_sync,
)
from crl.operations.queue import (
    SELECTION_OPERATION_TYPE,
    SELECTION_TARGET_KIND,
    SELECTION_TARGET_URI,
    create_operation,
)
from crl.scope_repositories import scope_repository_uri
from crl.worker import Worker, _V2WorkerConfig

APPLICATION = "example.com/example"
SOURCE_URI = "http://gitea.example:3000/admin/target-v3-cicd"
OCI_REPO = "oci://harbor.example:5080/example/target"
COMMIT_A = "a" * 40
COMMIT_B = "b" * 40
DIGEST_1 = "1" * 64
DIGEST_2 = "2" * 64
DIGEST_3 = "3" * 64
DIGEST_4 = "4" * 64
DIGEST_5 = "5" * 64


def _evidence(conn, evidence_id: str, artifact_id: str, digest_hex: str) -> None:
    conn.execute(
        "INSERT INTO evidence_records "
        "(id, artifact_id, subject_kind, subject_uri, subject_digest_algorithm, "
        " subject_digest_hex, predicate_type, producer_id, discovery_method, "
        " envelope_sha256, envelope_size_bytes, envelope_storage_uri, "
        " statement_sha256, statement_size_bytes, statement_storage_uri, "
        " statement_media_type, observed_at, last_seen_at, status, summary_json) "
        "VALUES (?, ?, 'ociArtifact', ?, 'sha256', ?, 'slsa', 'crl', "
        " 'oci_referrers', ?, 1, 'objects://e', ?, 1, 'objects://s', "
        " 'application/vnd.in-toto+json', 't', 't', 'verified', '{}')",
        (evidence_id, artifact_id, OCI_REPO, digest_hex,
         f"env-{evidence_id}", f"stmt-{evidence_id}"),
    )


def _seed_base(conn) -> None:
    conn.execute(
        "INSERT INTO applications (id, slug, display_name, created_at) "
        "VALUES ('app-1', 'source-app', 'Source App', 't')")
    conn.execute(
        "INSERT INTO repositories (id, application_id, canonical_uri, provider, web_url) "
        "VALUES ('repo-1', 'app-1', ?, 'gitea', ?)", (SOURCE_URI, SOURCE_URI))
    conn.execute(
        "INSERT INTO source_revisions (id, repository_id, commit_sha) "
        "VALUES ('rev-A', 'repo-1', ?)", (COMMIT_A,))
    conn.execute(
        "INSERT INTO source_revisions (id, repository_id, commit_sha) "
        "VALUES ('rev-B', 'repo-1', ?)", (COMMIT_B,))
    conn.execute(
        "INSERT INTO artifacts (id, application_id, repository_uri, "
        "digest_algorithm, digest_hex, artifact_kind) "
        "VALUES ('art-1', 'app-1', ?, 'sha256', ?, 'ociImage')",
        (OCI_REPO, DIGEST_1))
    _evidence(conn, "ev-1", "art-1", DIGEST_1)
    _evidence(conn, "ev-2", "art-1", DIGEST_1)


def _candidate(**overrides):
    cand = {
        "source_repository_uri": SOURCE_URI,
        "commit_sha": COMMIT_A,
        "artifact_repository_uri": OCI_REPO,
        "digest_hex": DIGEST_1,
        "provider": "gitea",
        "external_run_id": "run-1",
        "attempt": 1,
        "link_source": "slsa-provenance",
    }
    cand.update(overrides)
    return cand


def _verified(artifact_id: str = "art-1") -> dict:
    return {"status": "verified", "artifact_id": artifact_id, "evidence_id": None}


class BuildAttributionWriteTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.db_path = str(Path(self._tmp.name) / "crl.db")
        conn = connect(self.db_path)
        migrate(conn)
        _seed_base(conn)
        conn.commit()
        conn.close()

    def _upsert(self, candidate, *, verification_entry=None, evidence_id):
        dq: list[dict] = []
        with open_connection(self.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            pending, _ = _upsert_source_artifact_links(
                conn,
                artifact_id="art-1",
                repository_uri=OCI_REPO,
                digest_hex=DIGEST_1,
                candidates=[candidate],
                evidence_id=evidence_id,
                verification_entry=verification_entry,
                dq_entries=dq,
                dq_target_key="oci:test",
            )
            conn.commit()
            link = conn.execute(
                "SELECT * FROM source_artifact_links").fetchone()
            builds = conn.execute("SELECT * FROM build_runs").fetchall()
            markers = conn.execute(
                "SELECT * FROM build_artifacts").fetchall()
        return pending, dq, link, builds, markers

    def _seed_verified_history(self, candidate, evidence_id, dq=None):
        if dq is None:
            dq = []
        with open_connection(self.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            repo_row = conn.execute(
                "SELECT id, provider FROM repositories WHERE canonical_uri = ?",
                (candidate["source_repository_uri"],),
            ).fetchone()
            rev_row = conn.execute(
                "SELECT id FROM source_revisions "
                "WHERE repository_id = ? AND commit_sha = ?",
                (repo_row["id"], candidate["commit_sha"]),
            ).fetchone()
            source_revision_id = rev_row["id"] if rev_row else None
            provider = candidate.get("provider") or repo_row["provider"]
            build_run_id = None
            if source_revision_id and candidate.get("attempt") is not None:
                build_run_id = _ensure_verified_build_run(
                    conn,
                    repository_id=repo_row["id"],
                    provider=provider,
                    external_run_id=candidate.get("external_run_id"),
                    attempt=candidate.get("attempt"),
                    revision_id=source_revision_id,
                    dq_entries=dq,
                    dq_target_key="oci:test",
                )
            link_id = _upsert_link_row(
                conn, candidate, "art-1", OCI_REPO, DIGEST_1,
                source_revision_id=source_revision_id,
                build_run_id=build_run_id,
                provider=provider,
                link_status="verified",
                link_reason=None,
                evidence_id=evidence_id,
                verification_record_id=None,
                now="2026-01-01T00:00:00Z",
            )
            if build_run_id is not None:
                _write_build_artifact_marker(conn, link_id)
            _record_attribution_inconsistent(conn, link_id, dq, "oci:test")
            conn.commit()
        return link_id, build_run_id, dq

    def test_verified_link_creates_unknown_build_run_and_marker(self):
        pending, dq, link, builds, markers = self._upsert(
            _candidate(), evidence_id="ev-1")
        self.assertEqual(pending, [])
        self.assertEqual(link["link_status"], "not_verified")
        self.assertEqual(builds, [])
        self.assertEqual(markers, [])
        self.assertEqual(dq, [])

        link_id, build_run_id, hist_dq = self._seed_verified_history(
            _candidate(), "ev-1")
        self.assertEqual(hist_dq, [])
        with open_connection(self.db_path) as conn:
            link = conn.execute(
                "SELECT * FROM source_artifact_links WHERE id = ?",
                (link_id,)).fetchone()
            builds = conn.execute("SELECT * FROM build_runs").fetchall()
            markers = conn.execute("SELECT * FROM build_artifacts").fetchall()
        self.assertEqual(pending, [])
        self.assertEqual(len(builds), 1)
        build = builds[0]
        self.assertEqual(build["provider"], "gitea")
        self.assertEqual(build["external_run_id"], "run-1")
        self.assertEqual(build["attempt"], 1)
        self.assertEqual(build["revision_id"], "rev-A")
        self.assertEqual(build["status"], "unknown")
        self.assertIsNone(build["conclusion"])
        self.assertIsNone(build["started_at"])
        self.assertIsNone(build["finished_at"])
        self.assertEqual(link["build_run_id"], build["id"])
        self.assertEqual(link["link_status"], "verified")
        self.assertEqual(len(markers), 1)
        self.assertEqual(markers[0]["build_run_id"], build["id"])
        self.assertEqual(markers[0]["artifact_id"], "art-1")
        self.assertTrue(markers[0]["relation"].startswith("a3:"))

    def test_legacy_verification_entry_is_rejected_with_zero_write(self):
        with self.assertRaises(LegacyVerificationRetired) as ctx:
            self._upsert(_candidate(), verification_entry=_verified(),
                         evidence_id="ev-1")
        self.assertEqual(ctx.exception.code, "legacy_verification_retired")
        with open_connection(self.db_path) as conn:
            for table in ("source_artifact_links", "build_runs",
                          "build_artifacts", "verification_records"):
                self.assertEqual(conn.execute(
                    f"SELECT COUNT(*) FROM {table}").fetchone()[0], 0)
    def test_missing_attempt_creates_no_build(self):
        pending, dq, link, builds, markers = self._upsert(
            _candidate(attempt=None), evidence_id="ev-1")
        self.assertEqual(pending, [])
        self.assertEqual(link["link_status"], "not_verified")
        self.assertEqual(builds, [])
        self.assertIsNone(link["build_run_id"])
        self.assertEqual(markers, [])
        self.assertEqual(dq, [])
        link_id, build_run_id, hist_dq = self._seed_verified_history(
            _candidate(attempt=None), "ev-1")
        self.assertIsNone(build_run_id)
        self.assertEqual(hist_dq, [])
        with open_connection(self.db_path) as conn:
            self.assertEqual(conn.execute(
                "SELECT COUNT(*) FROM build_runs").fetchone()[0], 0)
            self.assertEqual(conn.execute(
                "SELECT COUNT(*) FROM build_artifacts").fetchone()[0], 0)
    def test_existing_build_run_is_reused(self):
        with open_connection(self.db_path) as conn:
            conn.execute(
                "INSERT INTO build_runs (id, repository_id, revision_id, provider, "
                "external_run_id, attempt, status) "
                "VALUES ('br-existing', 'repo-1', 'rev-A', 'gitea', 'run-1', 1, "
                "'completed')")
            conn.commit()
        link_id, build_run_id, hist_dq = self._seed_verified_history(
            _candidate(), "ev-1")
        self.assertEqual(hist_dq, [])
        self.assertEqual(build_run_id, "br-existing")
        _, _, link, builds, _ = self._upsert(
            _candidate(), evidence_id="ev-1")
        self.assertEqual([b["id"] for b in builds], ["br-existing"])
        self.assertEqual(link["build_run_id"], "br-existing")
        self.assertEqual(link["link_status"], "verified")
        self.assertEqual(builds[0]["status"], "completed")
    def test_ci_first_revision_blocks_attribution_and_records_conflict(self):
        with open_connection(self.db_path) as conn:
            conn.execute(
                "INSERT INTO build_runs (id, repository_id, revision_id, provider, "
                "external_run_id, attempt, status) "
                "VALUES ('br-ci', 'repo-1', 'rev-B', 'gitea', 'run-1', 1, "
                "'completed')")
            conn.commit()
        dq: list[dict] = []
        link_id, build_run_id, dq = self._seed_verified_history(
            _candidate(commit_sha=COMMIT_A), "ev-1", dq=dq)
        with open_connection(self.db_path) as conn:
            link = conn.execute(
                "SELECT * FROM source_artifact_links WHERE id = ?",
                (link_id,)).fetchone()
            builds = conn.execute("SELECT * FROM build_runs").fetchall()
            markers = conn.execute("SELECT * FROM build_artifacts").fetchall()
        self.assertEqual(builds[0]["revision_id"], "rev-B")
        self.assertEqual(link["link_status"], "verified")
        self.assertIsNone(link["build_run_id"])
        self.assertEqual(markers, [])
        self.assertIn(
            "build_run_revision_conflict", {d["issue_code"] for d in dq})
    def test_unverified_rescan_preserves_attribution_fields(self):
        self._seed_verified_history(_candidate(), "ev-1")
        with open_connection(self.db_path) as conn:
            first_link = conn.execute(
                "SELECT * FROM source_artifact_links").fetchone()
            builds_before = conn.execute(
                "SELECT * FROM build_runs").fetchall()
            markers_before = conn.execute(
                "SELECT * FROM build_artifacts").fetchall()
        _, dq, link, builds_after, markers_after = self._upsert(
            _candidate(external_run_id="run-2", attempt=2),
            evidence_id="ev-1")
        self.assertEqual(link["link_status"], "verified")
        self.assertEqual(link["build_run_id"], first_link["build_run_id"])
        self.assertEqual(link["provider"], "gitea")
        self.assertEqual(link["external_run_id"], "run-1")
        self.assertEqual(link["attempt"], 1)
        self.assertEqual(len(builds_after), len(builds_before))
        self.assertEqual(len(markers_after), len(markers_before))
        self.assertEqual(dq, [])
    def test_new_evidence_binding_does_not_reuse_old_marker(self):
        _first_id, _build_id, _dq = self._seed_verified_history(
            _candidate(), "ev-1")
        with open_connection(self.db_path) as conn:
            first_markers = conn.execute(
                "SELECT * FROM build_artifacts").fetchall()
        _second_id, _build_id, _dq = self._seed_verified_history(
            _candidate(), "ev-2")
        with open_connection(self.db_path) as conn:
            link = conn.execute(
                "SELECT * FROM source_artifact_links").fetchone()
            builds = conn.execute("SELECT * FROM build_runs").fetchall()
            markers = conn.execute("SELECT * FROM build_artifacts").fetchall()
        self.assertEqual(len(builds), 1)
        self.assertEqual(len(first_markers), 1)
        self.assertEqual(len(markers), 2)
        self.assertEqual(link["evidence_record_id"], "ev-2")
        relations = {m["relation"] for m in markers}
        expected = build_attribution_relation(
            link_id=link["id"],
            link_source=link["link_source"],
            evidence_record_id=link["evidence_record_id"],
            build_run_id=link["build_run_id"],
            provider=link["provider"],
            external_run_id=link["external_run_id"],
            attempt=link["attempt"],
            revision_id=link["source_revision_id"],
            commit_sha=link["commit_sha"],
            artifact_id=link["artifact_id"],
            artifact_repository_uri=link["artifact_repository_uri"],
            digest_hex=link["digest_hex"],
        )
        self.assertIn(expected, relations)
    def _build_state(self, build_id):
        harness = _BuildsHarness(self.db_path)
        status, payload = harness.get()
        self.assertEqual(status, 200)
        for build in payload["builds"]:
            if build["id"] == build_id:
                return build, payload
        self.fail(f"build {build_id} not in payload")

    def test_reverify_different_run_preserves_provenance_and_marker(self):
        self._seed_verified_history(_candidate(), "ev-1")
        with open_connection(self.db_path) as conn:
            first_link = conn.execute(
                "SELECT * FROM source_artifact_links").fetchone()
            builds = conn.execute("SELECT * FROM build_runs").fetchall()
            first_markers = conn.execute(
                "SELECT * FROM build_artifacts").fetchall()
        build_id = builds[0]["id"]
        _, dq, link, builds_after, markers_after = self._upsert(
            _candidate(external_run_id="run-2", attempt=2),
            evidence_id="ev-2")
        self.assertEqual(link["evidence_record_id"], "ev-1")
        self.assertEqual(link["external_run_id"], "run-1")
        self.assertEqual(link["attempt"], 1)
        self.assertEqual(link["build_run_id"], first_link["build_run_id"])
        self.assertEqual(len(builds_after), 1)
        self.assertEqual(len(first_markers), 1)
        self.assertEqual(len(markers_after), 1)
        self.assertEqual(dq, [])
        build, _ = self._build_state(build_id)
        self.assertEqual(build["artifactState"], "verified")
        self.assertEqual(build["artifactCount"], 1)
    def test_reverify_without_attempt_preserves_provenance_and_marker(self):
        self._seed_verified_history(_candidate(), "ev-1")
        with open_connection(self.db_path) as conn:
            first_link = conn.execute(
                "SELECT * FROM source_artifact_links").fetchone()
            builds = conn.execute("SELECT * FROM build_runs").fetchall()
            first_markers = conn.execute(
                "SELECT * FROM build_artifacts").fetchall()
        build_id = builds[0]["id"]
        _, dq, link, builds_after, markers_after = self._upsert(
            _candidate(attempt=None), evidence_id="ev-2")
        self.assertEqual(link["evidence_record_id"], "ev-1")
        self.assertEqual(link["attempt"], 1)
        self.assertEqual(link["build_run_id"], first_link["build_run_id"])
        self.assertEqual(len(builds_after), 1)
        self.assertEqual(len(first_markers), 1)
        self.assertEqual(len(markers_after), 1)
        self.assertEqual(dq, [])
        build, _ = self._build_state(build_id)
        self.assertEqual(build["artifactState"], "verified")
    def test_partial_fill_is_not_completed_from_mixed_inputs(self):
        self._seed_verified_history(_candidate(), "ev-1")
        with open_connection(self.db_path) as conn:
            first_link = conn.execute(
                "SELECT * FROM source_artifact_links").fetchone()
            builds = conn.execute("SELECT * FROM build_runs").fetchall()
            first_markers = conn.execute(
                "SELECT * FROM build_artifacts").fetchall()
        build_id = builds[0]["id"]
        with open_connection(self.db_path) as conn:
            conn.execute(
                "UPDATE source_artifact_links SET external_run_id = NULL "
                "WHERE id = ?", (first_link["id"],))
            conn.commit()
        _, dq, link, builds_after, markers_after = self._upsert(
            _candidate(external_run_id="run-1", attempt=None),
            evidence_id="ev-2")
        self.assertEqual(link["evidence_record_id"], "ev-1")
        self.assertIsNone(link["external_run_id"])
        self.assertEqual(link["attempt"], 1)
        self.assertEqual(link["build_run_id"], first_link["build_run_id"])
        self.assertEqual(len(builds_after), 1)
        self.assertEqual(len(first_markers), 1)
        self.assertEqual(len(markers_after), 1)
        self.assertIn(
            "build_run_attribution_inconsistent",
            {entry["issue_code"] for entry in dq})
        build, _ = self._build_state(build_id)
        self.assertEqual(build["artifactState"], "not_observed")
        self.assertEqual(build["artifactCount"], 0)
    def test_legacy_fk_tuple_mismatch_records_inconsistent_dq(self):
        self._seed_verified_history(_candidate(), "ev-1")
        with open_connection(self.db_path) as conn:
            first_link = conn.execute(
                "SELECT * FROM source_artifact_links").fetchone()
            builds = conn.execute("SELECT * FROM build_runs").fetchall()
            first_markers = conn.execute(
                "SELECT * FROM build_artifacts").fetchall()
        build_id = builds[0]["id"]
        with open_connection(self.db_path) as conn:
            conn.execute(
                "UPDATE source_artifact_links SET attempt = 5 WHERE id = ?",
                (first_link["id"],))
            conn.commit()
        _, dq, link, builds_after, markers_after = self._upsert(
            _candidate(external_run_id="run-1", attempt=1),
            evidence_id="ev-2")
        self.assertEqual(link["evidence_record_id"], "ev-1")
        self.assertEqual(link["attempt"], 5)
        self.assertEqual(link["build_run_id"], first_link["build_run_id"])
        self.assertEqual(len(builds_after), 1)
        self.assertEqual(len(first_markers), 1)
        self.assertEqual(len(markers_after), 1)
        codes = {entry["issue_code"] for entry in dq}
        self.assertIn("build_run_attribution_inconsistent", codes)
        build, payload = self._build_state(build_id)
        self.assertEqual(build["artifactState"], "not_observed")
        self.assertEqual(build["artifactCount"], 0)
        with open_connection(self.db_path) as conn:
            for entry in dq:
                if entry["issue_code"] != "build_run_attribution_inconsistent":
                    continue
                conn.execute(
                    "INSERT INTO data_quality_issues "
                    "(id, collector, target_key, resource_kind, issue_code, "
                    " message, first_seen_at, last_seen_at, occurrence_count, "
                    " active) VALUES ('dq-inconsistent', ?, ?, ?, ?, ?, 't', "
                    "'t', 1, 1)",
                    (entry["collector"], entry["target_key"],
                     entry["resource_kind"], entry["issue_code"],
                     entry["message"]))
            conn.commit()
        _, payload = self._build_state(build_id)
        self.assertGreaterEqual(
            payload["missingBuilds"]["buildRunAttributionInconsistent"], 1)
    def _seed_trusted_scope(self, repository_uri=OCI_REPO):
        with open_connection(self.db_path) as conn:
            conn.execute(
                "INSERT INTO operations (id, operation_type, target_kind, "
                "target_uri, target_digest, request_json, requested_by, "
                "idempotency_key, status, attempt_count, max_attempts, "
                "created_at, queued_at, updated_at) VALUES "
                "('op-scope-source', 'sync-repository-selection', "
                "'ociRepository', 'selection', NULL, '{}', 'seed', "
                "'op-scope-source-key', 'succeeded', 0, 1, 't', 't', 't')")
            conn.execute(
                "INSERT INTO scope_repositories (repository_uri, adapter_id, "
                "application, managed_at, source_operation_id, status) "
                "VALUES (?, 'oci.default', 'example.com/example', 't', "
                "'op-scope-source', 'active')",
                (repository_uri,))
            conn.commit()

    def _seed_trusted_operation(self, operation_id, key, run_id,
                                request_sha256):
        with open_connection(self.db_path) as conn:
            conn.execute(
                "INSERT INTO operations (id, operation_type, target_kind, "
                "target_uri, target_digest, request_json, requested_by, "
                "idempotency_key, status, attempt_count, max_attempts, "
                "created_at, queued_at, updated_at) VALUES "
                "(?, 'trusted-build', 'sourceRevision', ?, ?, '{}', 'test', "
                "?, 'running', 1, 1, 't', 't', 't')",
                (operation_id, SOURCE_URI, COMMIT_A, key))
            conn.execute(
                "INSERT INTO operation_dispatch_records "
                "(id, operation_id, provider, repository_id, workflow_id, "
                " ref, commit_sha, request_sha256, status, external_run_id, "
                " dispatched_at, response_summary_json) VALUES "
                "(?, ?, 'gitea', 'repo-1', 'wf', 'main', ?, ?, 'dispatched', "
                "?, 't', '{}')",
                (f"dr-{operation_id}", operation_id, COMMIT_A,
                 request_sha256, run_id))
            conn.commit()

    def _trusted_candidate(self, run_id, attempt, request_sha256,
                           digest_hex=DIGEST_2):
        return {
            "source_repository_uri": SOURCE_URI,
            "commit_sha": COMMIT_A,
            "artifact_repository_uri": OCI_REPO,
            "digest_hex": digest_hex,
            "provider": "gitea",
            "external_run_id": run_id,
            "attempt": attempt,
            "request_sha256": request_sha256,
        }

    def _run_trusted(self, operation_id, candidate):
        from crl.operations.trusted_build_result import (
            write_trusted_build_source_link,
        )

        dq: list[dict] = []
        with open_connection(self.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            outcome = write_trusted_build_source_link(
                conn,
                operation_id=operation_id,
                target_uri=SOURCE_URI,
                target_digest=COMMIT_A,
                candidate=candidate,
                dq_entries=dq,
                harbor_origin="http://harbor.example:5080",
            )
            conn.commit()
        return outcome, dq

    def _trusted_state(self):
        with open_connection(self.db_path) as conn:
            return {
                "builds": conn.execute(
                    "SELECT * FROM build_runs").fetchall(),
                "links": conn.execute(
                    "SELECT * FROM source_artifact_links").fetchall(),
                "markers": conn.execute(
                    "SELECT * FROM build_artifacts").fetchall(),
            }

    def test_trusted_result_second_run_conflicts_without_writes(self):
        self._seed_trusted_scope()
        self._seed_trusted_operation("op-tr1", "op-tr1-key", "run-1", "1" * 64)
        first, first_dq = self._run_trusted(
            "op-tr1", self._trusted_candidate("run-1", 1, "1" * 64))
        self.assertTrue(first["written"])
        self.assertEqual(first_dq, [])

        self._seed_trusted_operation("op-tr2", "op-tr2-key", "run-2", "2" * 64)
        second, second_dq = self._run_trusted(
            "op-tr2", self._trusted_candidate("run-2", 2, "2" * 64))
        self.assertFalse(second["written"])
        self.assertEqual(second["reason"], "build_run_attribution_conflict")
        self.assertIn(
            "build_run_attribution_conflict",
            {entry["issue_code"] for entry in second_dq})

        state = self._trusted_state()
        self.assertEqual(len(state["builds"]), 1)
        self.assertEqual(len(state["markers"]), 1)
        link = state["links"][0]
        self.assertEqual(link["build_run_id"], state["builds"][0]["id"])
        self.assertEqual(link["external_run_id"], "run-1")
        self.assertEqual(link["attempt"], 1)
        status, payload = _BuildsHarness(self.db_path).get()
        self.assertEqual(status, 200)
        by_run = {
            build["externalRunId"]: build for build in payload["builds"]
        }
        self.assertEqual(by_run["run-1"]["artifactState"], "verified")
        self.assertEqual(by_run["run-1"]["artifactCount"], 1)
        self.assertNotIn("run-2", by_run)

    def test_trusted_result_same_run_is_idempotent(self):
        self._seed_trusted_scope()
        self._seed_trusted_operation("op-tr1", "op-tr1-key", "run-1", "1" * 64)
        candidate = self._trusted_candidate("run-1", 1, "1" * 64)
        first, _ = self._run_trusted("op-tr1", candidate)
        self.assertTrue(first["written"])
        self._seed_trusted_operation("op-tr2", "op-tr2-key", "run-1", "1" * 64)
        second, second_dq = self._run_trusted("op-tr2", candidate)
        self.assertTrue(second["written"])
        self.assertEqual(second_dq, [])
        state = self._trusted_state()
        self.assertEqual(len(state["builds"]), 1)
        self.assertEqual(len(state["links"]), 1)
        self.assertEqual(len(state["markers"]), 1)

    def test_trusted_result_missing_attempt_writes_nothing(self):
        self._seed_trusted_scope()
        self._seed_trusted_operation("op-tr1", "op-tr1-key", "run-1", "1" * 64)
        outcome, _ = self._run_trusted(
            "op-tr1", self._trusted_candidate("run-1", None, "1" * 64))
        self.assertFalse(outcome["written"])
        self.assertEqual(outcome["reason"], "incomplete_run_identity")
        state = self._trusted_state()
        self.assertEqual(state["builds"], [])
        self.assertEqual(state["links"], [])
        self.assertEqual(state["markers"], [])

    def test_trusted_result_existing_link_without_attribution_is_filled(self):
        from crl.evidence_importer import _source_link_id

        self._seed_trusted_scope()
        link_id = _source_link_id(
            SOURCE_URI, COMMIT_A, OCI_REPO, DIGEST_1,
            "trusted-build-result")
        with open_connection(self.db_path) as conn:
            conn.execute(
                "INSERT INTO source_artifact_links "
                "(id, source_repository_uri, commit_sha, source_revision_id, "
                "artifact_id, artifact_repository_uri, digest_hex, "
                "link_source, link_status, observed_at, last_seen_at) "
                "VALUES (?, ?, ?, 'rev-A', 'art-1', ?, ?, "
                "'trusted-build-result', 'verified', "
                "'2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')",
                (link_id, SOURCE_URI, COMMIT_A, OCI_REPO, DIGEST_1))
            conn.commit()
        self._seed_trusted_operation("op-tr1", "op-tr1-key", "run-1", "1" * 64)
        outcome, dq = self._run_trusted(
            "op-tr1",
            self._trusted_candidate("run-1", 1, "1" * 64,
                                    digest_hex=DIGEST_1))
        self.assertTrue(outcome["written"])
        self.assertEqual(dq, [])
        state = self._trusted_state()
        self.assertEqual(len(state["builds"]), 1)
        self.assertEqual(len(state["markers"]), 1)
        link = state["links"][0]
        self.assertEqual(link["build_run_id"], state["builds"][0]["id"])
        self.assertEqual(link["external_run_id"], "run-1")
        self.assertEqual(link["attempt"], 1)

    def test_trusted_result_two_runs_keep_first_attribution(self):
        self._seed_trusted_scope()
        self._seed_trusted_operation("op-tr1", "op-tr1-key", "run-1", "1" * 64)
        self._seed_trusted_operation("op-tr2", "op-tr2-key", "run-1", "2" * 64)
        first, _ = self._run_trusted(
            "op-tr1", self._trusted_candidate("run-1", 1, "1" * 64))
        second, second_dq = self._run_trusted(
            "op-tr2", self._trusted_candidate("run-1", 2, "2" * 64))
        self.assertTrue(first["written"])
        self.assertFalse(second["written"])
        self.assertIn(
            "build_run_attribution_conflict",
            {entry["issue_code"] for entry in second_dq})
        state = self._trusted_state()
        self.assertEqual(len(state["builds"]), 1)
        self.assertEqual(len(state["markers"]), 1)
        self.assertEqual(state["links"][0]["attempt"], 1)

    def test_digest_algorithm_mismatch_rejects_marker_and_builds(self):
        with open_connection(self.db_path) as conn:
            conn.execute(
                "UPDATE artifacts SET digest_algorithm = 'sha512' "
                "WHERE id = 'art-1'")
            conn.commit()
        dq: list[dict] = []
        link_id, build_run_id, dq = self._seed_verified_history(
            _candidate(), "ev-1", dq=dq)
        with open_connection(self.db_path) as conn:
            link = conn.execute(
                "SELECT * FROM source_artifact_links WHERE id = ?",
                (link_id,)).fetchone()
            builds = conn.execute("SELECT * FROM build_runs").fetchall()
            markers = conn.execute("SELECT * FROM build_artifacts").fetchall()
        self.assertEqual(markers, [])
        self.assertEqual(len(builds), 1)
        self.assertIsNotNone(link["build_run_id"])
        self.assertIn(
            "build_run_attribution_inconsistent",
            {entry["issue_code"] for entry in dq})
        status, payload = _BuildsHarness(self.db_path).get()
        self.assertEqual(status, 200)
        build = payload["builds"][0]
        self.assertEqual(build["artifactState"], "not_observed")
        self.assertEqual(build["artifactCount"], 0)
    def test_revision_repository_mismatch_rejects_write_and_builds(self):
        self._seed_verified_history(_candidate(), "ev-1")
        with open_connection(self.db_path) as conn:
            first_link = conn.execute(
                "SELECT * FROM source_artifact_links").fetchone()
            builds = conn.execute("SELECT * FROM build_runs").fetchall()
            first_markers = conn.execute(
                "SELECT * FROM build_artifacts").fetchall()
        build_id = builds[0]["id"]
        other_uri = "http://gitea.example:3000/admin/other-repo"
        with open_connection(self.db_path) as conn:
            conn.execute(
                "INSERT INTO repositories (id, application_id, canonical_uri, "
                "provider, web_url) VALUES "
                "('repo-2', 'app-1', ?, 'gitea', ?)", (other_uri, other_uri))
            conn.execute(
                "UPDATE source_revisions SET repository_id = 'repo-2' "
                "WHERE id = 'rev-A'")
            conn.commit()
        _, dq, link, builds_after, markers_after = self._upsert(
            _candidate(), evidence_id="ev-2")
        self.assertEqual(link["evidence_record_id"], "ev-1")
        self.assertEqual(link["build_run_id"], first_link["build_run_id"])
        self.assertEqual(len(builds_after), 1)
        self.assertEqual(len(first_markers), 1)
        self.assertEqual(len(markers_after), 1)
        codes = {entry["issue_code"] for entry in dq}
        self.assertIn("build_run_attribution_inconsistent", codes)
        status, payload = _BuildsHarness(self.db_path).get()
        self.assertEqual(status, 200)
        build = next(b for b in payload["builds"] if b["id"] == build_id)
        self.assertEqual(build["artifactState"], "not_observed")
        self.assertEqual(build["artifactCount"], 0)
    def test_trusted_result_legacy_fk_from_other_repository_conflicts(self):
        other_uri = "http://gitea.example:3000/admin/other-repo"
        with open_connection(self.db_path) as conn:
            conn.execute(
                "INSERT INTO repositories (id, application_id, canonical_uri, "
                "provider, web_url) VALUES "
                "('repo-2', 'app-1', ?, 'gitea', ?)", (other_uri, other_uri))
            conn.execute(
                "INSERT INTO source_revisions (id, repository_id, commit_sha) "
                "VALUES ('rev-other', 'repo-2', ?)", (COMMIT_A,))
            conn.execute(
                "INSERT INTO build_runs (id, repository_id, revision_id, "
                "provider, external_run_id, attempt, status) VALUES "
                "('build-other', 'repo-2', 'rev-other', 'gitea', 'run-1', 1, "
                "'unknown')")
            link_id = _source_link_id(
                SOURCE_URI, COMMIT_A, OCI_REPO, DIGEST_1,
                "trusted-build-result")
            conn.execute(
                "INSERT INTO source_artifact_links "
                "(id, source_repository_uri, commit_sha, source_revision_id, "
                "artifact_id, artifact_repository_uri, digest_hex, "
                "build_run_id, provider, external_run_id, attempt, "
                "link_source, link_status, evidence_record_id, observed_at, "
                "last_seen_at) VALUES (?, ?, ?, 'rev-A', 'art-1', ?, ?, "
                "'build-other', 'gitea', 'run-1', 1, 'trusted-build-result', "
                "'verified', 'ev-1', '2026-01-01T00:00:00Z', "
                "'2026-01-01T00:00:00Z')",
                (link_id, SOURCE_URI, COMMIT_A, OCI_REPO, DIGEST_1))
            conn.commit()
        self._seed_trusted_scope()
        self._seed_trusted_operation("op-tr1", "op-tr1-key", "run-1", "1" * 64)
        outcome, dq = self._run_trusted(
            "op-tr1",
            self._trusted_candidate("run-1", 1, "1" * 64,
                                    digest_hex=DIGEST_1))
        self.assertFalse(outcome["written"])
        self.assertEqual(outcome["reason"], "build_run_attribution_conflict")
        self.assertIn(
            "build_run_attribution_conflict",
            {entry["issue_code"] for entry in dq})
        state = self._trusted_state()
        self.assertEqual(len(state["builds"]), 1)
        self.assertEqual(state["builds"][0]["id"], "build-other")
        self.assertEqual(len(state["links"]), 1)
        self.assertEqual(state["links"][0]["build_run_id"], "build-other")
        self.assertEqual(state["markers"], [])
        status, payload = _BuildsHarness(self.db_path).get()
        self.assertEqual(status, 200)
        self.assertEqual(
            {build["id"]: build["artifactState"] for build in payload["builds"]},
            {"build-other": "not_observed"})

    def test_trusted_result_scope_rejection_leaves_no_build_or_marker(self):
        from crl.operations.trusted_build_result import (
            write_trusted_build_source_link,
        )

        candidate = {
            "source_repository_uri": SOURCE_URI,
            "commit_sha": COMMIT_A,
            "artifact_repository_uri": "oci://harbor.example:5080/other/out",
            "digest_hex": DIGEST_2,
            "provider": "gitea",
            "external_run_id": "run-1",
            "attempt": 1,
            "request_sha256": "r" * 64,
        }
        with open_connection(self.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                "INSERT INTO operations (id, operation_type, target_kind, "
                "target_uri, target_digest, request_json, requested_by, "
                "idempotency_key, status, attempt_count, max_attempts, "
                "created_at, queued_at, updated_at) VALUES "
                "('op-tb', 'trusted-build', 'sourceRevision', ?, ?, '{}', "
                "'test', 'op-tb-key', 'running', 1, 1, 't', 't', 't')",
                (SOURCE_URI, COMMIT_A))
            conn.execute(
                "INSERT INTO operation_dispatch_records "
                "(id, operation_id, provider, repository_id, workflow_id, "
                " ref, commit_sha, request_sha256, status, external_run_id, "
                " dispatched_at, response_summary_json) VALUES "
                "('dr-1', 'op-tb', 'gitea', 'repo-1', 'wf', 'main', ?, ?, "
                "'dispatched', 'run-1', 't', '{}')",
                (COMMIT_A, "r" * 64))
            dq: list[dict] = []
            outcome = write_trusted_build_source_link(
                conn,
                operation_id="op-tb",
                target_uri=SOURCE_URI,
                target_digest=COMMIT_A,
                candidate=candidate,
                dq_entries=dq,
                harbor_origin="http://harbor.example:5080",
            )
            conn.commit()
            self.assertFalse(outcome["written"])
            self.assertEqual(outcome["reason"], "artifact_repository_not_allowed")
            self.assertEqual(
                conn.execute(
                    "SELECT COUNT(*) AS n FROM build_runs").fetchone()["n"], 0)
            self.assertEqual(
                conn.execute(
                    "SELECT COUNT(*) AS n FROM build_artifacts").fetchone()["n"], 0)
            self.assertEqual(
                conn.execute(
                    "SELECT COUNT(*) AS n FROM source_artifact_links"
                ).fetchone()["n"], 0)

    def test_evidence_first_revision_fixed_when_ci_arrives_later(self):
        self._seed_verified_history(_candidate(), "ev-1")
        with open_connection(self.db_path) as conn:
            build_id = conn.execute(
                "SELECT id FROM build_runs").fetchone()["id"]
        ci_run = SimpleNamespace(
            repository_id="repo-1", provider="gitea",
            external_run_id="run-1", attempt=1, head_sha=COMMIT_B,
            workflow_name="ci.yml", status="completed", conclusion="success",
            started_at="2026-01-01T00:00:00Z",
            finished_at="2026-01-01T00:05:00Z",
        )
        source = SimpleNamespace(
            application=SimpleNamespace(slug="source-app",
                                        display_name="Source App"),
            repository=SimpleNamespace(
                id="repo-1", canonical_uri=SOURCE_URI, provider="gitea",
                provider_external_ref=None, web_url=SOURCE_URI),
            revisions=(
                SimpleNamespace(repository_id="repo-1", commit_sha=COMMIT_B,
                                ref="main", committed_at="t"),
            ),
            quality=(),
            target_key="gitea:test",
        )
        batch = SimpleNamespace(
            source=source,
            ci=SimpleNamespace(build_runs=(ci_run,), links=(), quality=()),
        )
        dq: list[dict] = []
        with open_connection(self.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            _import_source_tx(conn, batch, SOURCE_URI, "origin-recompute", dq,
                              collector="gitea")
            conn.commit()
            build = conn.execute(
                "SELECT * FROM build_runs WHERE id = ?", (build_id,)).fetchone()
        self.assertEqual(build["revision_id"], "rev-A")
        self.assertEqual(build["status"], "completed")
        self.assertEqual(build["conclusion"], "success")
class OriginMarkerTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.db_path = str(Path(self._tmp.name) / "crl.db")
        conn = connect(self.db_path)
        migrate(conn)
        _seed_base(conn)
        conn.commit()
        conn.close()

    def test_any_marker_row_skips_unknown_local_origin(self):
        with open_connection(self.db_path) as conn:
            _insert_build(conn, "br-1", "run-1")
            conn.execute(
                "INSERT INTO build_artifacts (build_run_id, artifact_id, relation) "
                "VALUES ('br-1', 'art-1', 'legacy-unbound')")
            _insert_artifact(conn, "art-2", DIGEST_2)
            conn.commit()
            written = assign_unknown_local_origins_for_sync(
                conn, ["art-1", "art-2"])
            conn.commit()
            rows = {
                row["artifact_id"]: row["origin_class"]
                for row in conn.execute(
                    "SELECT artifact_id, origin_class FROM artifact_origins")
            }
        self.assertEqual(written, 1)
        self.assertNotIn("art-1", rows)
        self.assertEqual(rows["art-2"], "unknown-local")


class AttributionPredicateMatrixTests(unittest.TestCase):
    def _fixture(self):
        link_id = _source_link_id(
            SOURCE_URI, COMMIT_A, OCI_REPO, DIGEST_1,
            "trusted-build-result")
        link = {
            "id": link_id,
            "link_source": "trusted-build-result",
            "evidence_record_id": "ev-1",
            "source_repository_uri": SOURCE_URI,
            "commit_sha": COMMIT_A,
            "artifact_id": "art-1",
            "artifact_repository_uri": OCI_REPO,
            "digest_hex": DIGEST_1,
            "build_run_id": "br-1",
            "link_status": "verified",
            "provider": "gitea",
            "external_run_id": "run-1",
            "attempt": 1,
            "source_revision_id": "rev-A",
        }
        build_run = {
            "id": "br-1",
            "repository_id": "repo-1",
            "provider": "gitea",
            "external_run_id": "run-1",
            "attempt": 1,
            "revision_id": "rev-A",
        }
        revision = {
            "id": "rev-A",
            "repository_id": "repo-1",
            "commit_sha": COMMIT_A,
        }
        artifact = {
            "id": "art-1",
            "repository_uri": OCI_REPO,
            "digest_algorithm": "sha256",
            "digest_hex": DIGEST_1,
        }
        expected = {
            "link_id": link["id"],
            "link_source": link["link_source"],
            "evidence_record_id": link["evidence_record_id"],
            "source_repository_uri": link["source_repository_uri"],
            "commit_sha": link["commit_sha"],
            "artifact_id": link["artifact_id"],
            "artifact_repository_uri": link["artifact_repository_uri"],
            "digest_hex": link["digest_hex"],
            "digest_algorithm": artifact["digest_algorithm"],
            "build_run_id": build_run["id"],
            "build_run_repository_id": build_run["repository_id"],
            "provider": build_run["provider"],
            "external_run_id": build_run["external_run_id"],
            "attempt": build_run["attempt"],
            "revision_id": revision["id"],
            "revision_repository_id": revision["repository_id"],
            "revision_commit_sha": revision["commit_sha"],
        }
        return link, build_run, revision, artifact, expected

    def _matches(self, link, build_run, revision, artifact, expected):
        return build_attribution_matches(
            link=link,
            build_run=build_run,
            revision=revision,
            artifact=artifact,
            canonical_repository_uri=SOURCE_URI,
            expected=expected,
        )

    def test_same_values_pass(self):
        link, build_run, revision, artifact, expected = self._fixture()
        self.assertTrue(
            self._matches(link, build_run, revision, artifact, expected))

    def test_each_field_mutation_is_rejected(self):
        other_oci = "oci://harbor.example:5080/example/other"
        other_source = "http://gitea.example:3000/admin/other"
        mutations = {
            "link.id": ("link", "id", "scl-other"),
            "link.link_source": ("link", "link_source", "slsa-provenance"),
            "link.evidence_record_id": ("link", "evidence_record_id", "ev-2"),
            "link.source_repository_uri": (
                "link", "source_repository_uri", other_source),
            "link.commit_sha": ("link", "commit_sha", COMMIT_B),
            "link.artifact_id": ("link", "artifact_id", "art-other"),
            "link.artifact_repository_uri": (
                "link", "artifact_repository_uri", other_oci),
            "link.digest_hex": ("link", "digest_hex", DIGEST_2),
            "link.build_run_id": ("link", "build_run_id", "br-other"),
            "link.provider": ("link", "provider", "github"),
            "link.external_run_id": ("link", "external_run_id", "run-2"),
            "link.attempt": ("link", "attempt", 2),
            "link.source_revision_id": (
                "link", "source_revision_id", "rev-other"),
            "build_run.id": ("build_run", "id", "br-other"),
            "build_run.repository_id": (
                "build_run", "repository_id", "repo-other"),
            "build_run.provider": ("build_run", "provider", "github"),
            "build_run.external_run_id": (
                "build_run", "external_run_id", "run-2"),
            "build_run.attempt": ("build_run", "attempt", 2),
            "build_run.revision_id": (
                "build_run", "revision_id", "rev-other"),
            "revision.id": ("revision", "id", "rev-other"),
            "revision.repository_id": (
                "revision", "repository_id", "repo-other"),
            "revision.commit_sha": ("revision", "commit_sha", COMMIT_B),
            "artifact.id": ("artifact", "id", "art-other"),
            "artifact.repository_uri": (
                "artifact", "repository_uri", other_oci),
            "artifact.digest_algorithm": (
                "artifact", "digest_algorithm", "sha512"),
            "artifact.digest_hex": ("artifact", "digest_hex", DIGEST_2),
            "canonical_repository_uri": None,
            "stable_link_id": ("link", "id", "scl-other"),
        }
        self.assertEqual(
            set(mutations), set(BUILD_ATTRIBUTION_COMPARED_FIELDS))
        for field in sorted(BUILD_ATTRIBUTION_COMPARED_FIELDS):
            with self.subTest(field=field):
                link, build_run, revision, artifact, expected = self._fixture()
                rows = copy.deepcopy({
                    "link": link,
                    "build_run": build_run,
                    "revision": revision,
                    "artifact": artifact,
                })
                canonical = SOURCE_URI
                mutation = mutations[field]
                expected_for_call = expected
                if field == "canonical_repository_uri":
                    canonical = other_source
                elif field == "stable_link_id":
                    rows["link"]["id"] = "scl-other"
                    expected_for_call = None
                else:
                    target, key, value = mutation
                    rows[target][key] = value
                self.assertFalse(
                    build_attribution_matches(
                        link=rows["link"],
                        build_run=rows["build_run"],
                        revision=rows["revision"],
                        artifact=rows["artifact"],
                        canonical_repository_uri=canonical,
                        expected=expected_for_call,
                    ),
                    f"mutation {field} must be rejected",
                )

    def test_stable_link_id_without_expected_rejects_wrong_id(self):
        link, build_run, revision, artifact, _ = self._fixture()
        link["id"] = "scl-other"
        self.assertFalse(build_attribution_matches(
            link=link,
            build_run=build_run,
            revision=revision,
            artifact=artifact,
            canonical_repository_uri=SOURCE_URI,
            expected=None,
        ))

    def test_stable_link_id_without_expected_accepts_correct_id(self):
        link, build_run, revision, artifact, _ = self._fixture()
        self.assertTrue(build_attribution_matches(
            link=link,
            build_run=build_run,
            revision=revision,
            artifact=artifact,
            canonical_repository_uri=SOURCE_URI,
            expected=None,
        ))

    def test_internal_consistency_mutation_is_rejected_without_expected(self):
        other_oci = "oci://harbor.example:5080/example/other"
        other_source = "http://gitea.example:3000/admin/other"
        cases = {
            "link.build_run_id": ("link", "build_run_id", "br-other"),
            "link.provider": ("link", "provider", "github"),
            "link.external_run_id": ("link", "external_run_id", "run-2"),
            "link.attempt": ("link", "attempt", 2),
            "link.source_revision_id": (
                "link", "source_revision_id", "rev-other"),
            "build_run.id": ("build_run", "id", "br-other"),
            "build_run.provider": ("build_run", "provider", "github"),
            "build_run.external_run_id": (
                "build_run", "external_run_id", "run-2"),
            "build_run.attempt": ("build_run", "attempt", 2),
            "build_run.revision_id": (
                "build_run", "revision_id", "rev-other"),
            "revision.id": ("revision", "id", "rev-other"),
            "revision.repository_id": (
                "revision", "repository_id", "repo-other"),
            "link.artifact_id": ("link", "artifact_id", "art-other"),
            "link.artifact_repository_uri": (
                "link", "artifact_repository_uri", other_oci),
            "link.digest_hex": ("link", "digest_hex", DIGEST_2),
            "artifact.id": ("artifact", "id", "art-other"),
            "artifact.repository_uri": (
                "artifact", "repository_uri", other_oci),
            "artifact.digest_hex": ("artifact", "digest_hex", DIGEST_2),
            "artifact.digest_algorithm": (
                "artifact", "digest_algorithm", "sha512"),
            "link.source_repository_uri": (
                "link", "source_repository_uri", other_source),
            "link.commit_sha": ("link", "commit_sha", COMMIT_B),
            "revision.commit_sha": ("revision", "commit_sha", COMMIT_B),
            "link.id": ("link", "id", "scl-other"),
            "link.link_source": (
                "link", "link_source", "slsa-provenance"),
            "canonical_repository_uri": None,
        }
        link, build_run, revision, artifact, _ = self._fixture()
        self.assertTrue(build_attribution_matches(
            link=link,
            build_run=build_run,
            revision=revision,
            artifact=artifact,
            canonical_repository_uri=SOURCE_URI,
            expected=None,
        ))
        for field in sorted(cases):
            with self.subTest(field=field):
                link, build_run, revision, artifact, _ = self._fixture()
                rows = copy.deepcopy({
                    "link": link,
                    "build_run": build_run,
                    "revision": revision,
                    "artifact": artifact,
                })
                canonical = SOURCE_URI
                if field == "canonical_repository_uri":
                    canonical = other_source
                else:
                    target, key, value = cases[field]
                    rows[target][key] = value
                self.assertFalse(
                    build_attribution_matches(
                        link=rows["link"],
                        build_run=rows["build_run"],
                        revision=rows["revision"],
                        artifact=rows["artifact"],
                        canonical_repository_uri=canonical,
                        expected=None,
                    ),
                    f"internal mutation {field} must be rejected",
                )

    def test_field_coverage_declaration_covers_loader(self):
        declared = BUILD_ATTRIBUTION_COMPARED_FIELDS \
            | BUILD_ATTRIBUTION_EXCLUDED_FIELDS
        for table, columns in BUILD_ATTRIBUTION_LOADER_FIELDS.items():
            for column in columns:
                self.assertIn(
                    f"{table}.{column}", declared,
                    f"unclassified loader column {table}.{column}",
                )
        self.assertFalse(
            BUILD_ATTRIBUTION_COMPARED_FIELDS
            & BUILD_ATTRIBUTION_EXCLUDED_FIELDS)

    def test_excluded_fields_are_mutable_metadata_only(self):
        self.assertEqual(
            BUILD_ATTRIBUTION_EXCLUDED_FIELDS,
            {
                "link.link_status",
                "build_run.status",
                "build_run.conclusion",
                "build_run.workflow_name",
                "build_run.started_at",
                "build_run.finished_at",
                "link.observed_at",
                "link.last_seen_at",
            },
        )
        self.assertIn(
            "artifact.digest_algorithm",
            BUILD_ATTRIBUTION_COMPARED_FIELDS)
        self.assertIn(
            "revision.repository_id",
            BUILD_ATTRIBUTION_COMPARED_FIELDS)

    def test_canonical_repository_uri_mismatch_is_rejected(self):
        link, build_run, revision, artifact, expected = self._fixture()
        self.assertFalse(build_attribution_matches(
            link=link,
            build_run=build_run,
            revision=revision,
            artifact=artifact,
            canonical_repository_uri="http://gitea.example:3000/admin/other",
            expected=expected,
        ))


class _BuildsHarness(_Handler):
    def __init__(self, db_path):
        self.db_path = db_path
        self.config = SimpleNamespace(configured_source_origins=lambda: {})
        self.params: dict[str, str] = {}
        self.status = None
        self.payload = None

    def _query_param(self, name):
        return self.params.get(name)

    def _json_response(self, status, obj, body, *, raw=None):
        self.status = status
        self.payload = obj

    def get(self):
        self._builds(False)
        return self.status, self.payload


def _insert_build(conn, build_id, run_id, revision_id="rev-A", provider="gitea"):
    conn.execute(
        "INSERT INTO build_runs (id, repository_id, revision_id, provider, "
        "external_run_id, attempt, status) VALUES (?, 'repo-1', ?, ?, ?, 1, "
        "'unknown')",
        (build_id, revision_id, provider, run_id))


def _insert_artifact(conn, artifact_id, digest_hex, platform_os=None,
                     platform_arch=None, media_type=None):
    conn.execute(
        "INSERT INTO artifacts (id, application_id, repository_uri, "
        "digest_algorithm, digest_hex, media_type, artifact_kind, platform_os, "
        "platform_arch) VALUES (?, 'app-1', ?, 'sha256', ?, ?, 'ociImage', ?, ?)",
        (artifact_id, OCI_REPO, digest_hex, media_type, platform_os, platform_arch))


def _insert_link(conn, link_id, *, build_id, run_id, commit_sha, artifact_id,
                 digest_hex, link_source="slsa-provenance",
                 link_status="verified", evidence_id="ev-1",
                 build_run_id="__build__"):
    canonical_id = _source_link_id(
        SOURCE_URI, commit_sha, OCI_REPO, digest_hex, link_source)
    conn.execute(
        "INSERT INTO source_artifact_links "
        "(id, source_repository_uri, commit_sha, source_revision_id, artifact_id, "
        "artifact_repository_uri, digest_hex, build_run_id, provider, "
        "external_run_id, attempt, link_source, link_status, evidence_record_id, "
        "observed_at, last_seen_at) "
        "VALUES (?, ?, ?, 'rev-A', ?, ?, ?, ?, 'gitea', ?, 1, ?, ?, ?, 't', 't')",
        (canonical_id, SOURCE_URI, commit_sha, artifact_id, OCI_REPO, digest_hex,
         build_id if build_run_id == "__build__" else build_run_id,
         run_id, link_source, link_status, evidence_id))
    return canonical_id


def _write_marker(conn, build_id, artifact_id, link_id, *, link_source,
                  evidence_id, run_id, commit_sha, digest_hex,
                  revision_id="rev-A"):
    relation = build_attribution_relation(
        link_id=link_id,
        link_source=link_source,
        evidence_record_id=evidence_id,
        build_run_id=build_id,
        provider="gitea",
        external_run_id=run_id,
        attempt=1,
        revision_id=revision_id,
        commit_sha=commit_sha,
        artifact_id=artifact_id,
        artifact_repository_uri=OCI_REPO,
        digest_hex=digest_hex,
    )
    conn.execute(
        "INSERT INTO build_artifacts (build_run_id, artifact_id, relation) "
        "VALUES (?, ?, ?)", (build_id, artifact_id, relation))


class BuildsProjectionTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.db_path = str(Path(self._tmp.name) / "crl.db")
        conn = connect(self.db_path)
        migrate(conn)
        _seed_base(conn)
        conn.commit()
        conn.close()

    def _builds(self):
        harness = _BuildsHarness(self.db_path)
        return harness.get()

    def _by_id(self, payload, build_id):
        for build in payload["builds"]:
            if build["id"] == build_id:
                return build
        self.fail(f"build {build_id} not in payload")

    def test_subject_dedup_platform_and_link_sources(self):
        with open_connection(self.db_path) as conn:
            _insert_build(conn, "br-1", "run-1")
            _insert_artifact(conn, "art-linux", DIGEST_1,
                             platform_os="linux", platform_arch="amd64")
            slsa_id = _insert_link(
                conn, "link-slsa", build_id="br-1", run_id="run-1",
                commit_sha=COMMIT_A, artifact_id="art-1",
                digest_hex=DIGEST_1)
            manifest_id = _insert_link(
                conn, "link-manifest", build_id="br-1", run_id="run-1",
                commit_sha=COMMIT_A, artifact_id="art-1",
                digest_hex=DIGEST_1, link_source="evidence-manifest")
            _write_marker(conn, "br-1", "art-1", slsa_id,
                          link_source="slsa-provenance", evidence_id="ev-1",
                          run_id="run-1", commit_sha=COMMIT_A, digest_hex=DIGEST_1)
            _write_marker(conn, "br-1", "art-1", manifest_id,
                          link_source="evidence-manifest", evidence_id="ev-1",
                          run_id="run-1", commit_sha=COMMIT_A, digest_hex=DIGEST_1)
            conn.commit()

        status, payload = self._builds()
        self.assertEqual(status, 200)
        build = self._by_id(payload, "br-1")
        self.assertEqual(build["artifactState"], "verified")
        self.assertEqual(build["artifactCount"], 1)
        self.assertEqual(build["unverifiedRelationCount"], 0)
        self.assertEqual(build["commitSha"], COMMIT_A)
        self.assertEqual(len(build["artifacts"]), 1)
        subject = build["artifacts"][0]
        self.assertEqual(subject["repositoryUri"], OCI_REPO)
        self.assertEqual(subject["digest"], DIGEST_1)
        self.assertEqual(sorted(subject["linkSources"]),
                         ["evidence-manifest", "slsa-provenance"])
        self.assertEqual(subject["platforms"], ["linux/amd64"])
        self.assertIn("missingBuilds", payload)

    def test_index_and_platform_manifest_are_distinct_subjects(self):
        with open_connection(self.db_path) as conn:
            _insert_build(conn, "br-1", "run-1")
            _insert_artifact(conn, "art-index", DIGEST_2)
            link_1 = _insert_link(conn, "link-1", build_id="br-1",
                                  run_id="run-1", commit_sha=COMMIT_A,
                                  artifact_id="art-1", digest_hex=DIGEST_1)
            link_2 = _insert_link(conn, "link-2", build_id="br-1",
                                  run_id="run-1", commit_sha=COMMIT_A,
                                  artifact_id="art-index", digest_hex=DIGEST_2)
            _write_marker(conn, "br-1", "art-1", link_1,
                          link_source="slsa-provenance", evidence_id="ev-1",
                          run_id="run-1", commit_sha=COMMIT_A, digest_hex=DIGEST_1)
            _write_marker(conn, "br-1", "art-index", link_2,
                          link_source="slsa-provenance", evidence_id="ev-1",
                          run_id="run-1", commit_sha=COMMIT_A, digest_hex=DIGEST_2)
            conn.commit()

        _, payload = self._builds()
        build = self._by_id(payload, "br-1")
        self.assertEqual(build["artifactCount"], 2)
        self.assertEqual({a["digest"] for a in build["artifacts"]},
                         {DIGEST_1, DIGEST_2})

    def test_four_states_are_mutually_exclusive(self):
        with open_connection(self.db_path) as conn:
            builds = {
                "br-none": ("run-none", DIGEST_1),
                "br-unv": ("run-unv", DIGEST_3),
                "br-partial": ("run-partial", DIGEST_4),
                "br-verified": ("run-verified", DIGEST_5),
            }
            for build_id, (run_id, digest) in builds.items():
                _insert_build(conn, build_id, run_id)
                _insert_artifact(conn, f"art-{run_id}", digest)
            unv_id = _insert_link(
                conn, "link-unv", build_id="br-unv", run_id="run-unv",
                commit_sha=COMMIT_A, artifact_id="art-run-unv",
                digest_hex=DIGEST_3, link_status="rejected")
            _write_marker(conn, "br-unv", "art-run-unv", unv_id,
                          link_source="slsa-provenance", evidence_id="ev-1",
                          run_id="run-unv", commit_sha=COMMIT_A,
                          digest_hex=DIGEST_3)
            partial_v = _insert_link(
                conn, "link-partial-v", build_id="br-partial",
                run_id="run-partial", commit_sha=COMMIT_A,
                artifact_id="art-run-partial", digest_hex=DIGEST_4)
            partial_u = _insert_link(
                conn, "link-partial-u", build_id="br-partial",
                run_id="run-partial", commit_sha=COMMIT_A,
                artifact_id="art-run-partial", digest_hex=DIGEST_4,
                link_source="evidence-manifest",
                link_status="rejected")
            _write_marker(conn, "br-partial", "art-run-partial", partial_v,
                          link_source="slsa-provenance", evidence_id="ev-1",
                          run_id="run-partial", commit_sha=COMMIT_A,
                          digest_hex=DIGEST_4)
            _write_marker(conn, "br-partial", "art-run-partial", partial_u,
                          link_source="evidence-manifest", evidence_id="ev-1",
                          run_id="run-partial", commit_sha=COMMIT_A,
                          digest_hex=DIGEST_4)
            verified_id = _insert_link(
                conn, "link-verified", build_id="br-verified",
                run_id="run-verified", commit_sha=COMMIT_A,
                artifact_id="art-run-verified", digest_hex=DIGEST_5)
            _write_marker(conn, "br-verified", "art-run-verified", verified_id,
                          link_source="slsa-provenance", evidence_id="ev-1",
                          run_id="run-verified", commit_sha=COMMIT_A,
                          digest_hex=DIGEST_5)
            conn.commit()

        _, payload = self._builds()
        self.assertEqual(self._by_id(payload, "br-none")["artifactState"],
                         "not_observed")
        self.assertEqual(self._by_id(payload, "br-unv")["artifactState"],
                         "unverified_only")
        self.assertEqual(self._by_id(payload, "br-partial")["artifactState"],
                         "partial_evidence")
        self.assertEqual(self._by_id(payload, "br-verified")["artifactState"],
                         "verified")
        self.assertEqual(self._by_id(payload, "br-unv")["unverifiedRelationCount"], 1)
        self.assertEqual(self._by_id(payload, "br-partial")["unverifiedRelationCount"], 1)

    def test_bare_tuple_without_marker_does_not_change_state(self):
        with open_connection(self.db_path) as conn:
            _insert_build(conn, "br-bare", "run-bare")
            _insert_artifact(conn, "art-bare", DIGEST_1)
            _insert_link(conn, "link-bare-null", build_id="br-bare",
                         run_id="run-bare", commit_sha=COMMIT_A,
                         artifact_id="art-bare", digest_hex=DIGEST_1,
                         link_status="not_verified", build_run_id=None)
            _insert_link(conn, "link-bare-fk", build_id="br-bare",
                         run_id="run-bare", commit_sha=COMMIT_A,
                         artifact_id="art-bare", digest_hex=DIGEST_1,
                         link_source="evidence-manifest",
                         link_status="not_verified")
            conn.commit()

        _, payload = self._builds()
        build = self._by_id(payload, "br-bare")
        self.assertEqual(build["artifactState"], "not_observed")
        self.assertEqual(build["artifactCount"], 0)
        self.assertEqual(build["unverifiedRelationCount"], 0)
        self.assertEqual(build["artifacts"], [])

    def test_marker_is_not_borrowed_across_links(self):
        with open_connection(self.db_path) as conn:
            _insert_build(conn, "br-1", "run-1")
            slsa_id = _insert_link(
                conn, "link-slsa", build_id="br-1", run_id="run-1",
                commit_sha=COMMIT_A, artifact_id="art-1",
                digest_hex=DIGEST_1)
            _insert_link(conn, "link-manifest", build_id="br-1", run_id="run-1",
                         commit_sha=COMMIT_A, artifact_id="art-1",
                         digest_hex=DIGEST_1, link_source="evidence-manifest")
            _write_marker(conn, "br-1", "art-1", slsa_id,
                          link_source="slsa-provenance", evidence_id="ev-1",
                          run_id="run-1", commit_sha=COMMIT_A, digest_hex=DIGEST_1)
            conn.commit()

        _, payload = self._builds()
        build = self._by_id(payload, "br-1")
        self.assertEqual([a["linkSources"] for a in build["artifacts"]],
                         [["slsa-provenance"]])

        with open_connection(self.db_path) as conn:
            conn.execute(
                "UPDATE source_artifact_links SET link_status = 'rejected' "
                "WHERE id = ?", (slsa_id,))
            conn.commit()

        _, payload = self._builds()
        build = self._by_id(payload, "br-1")
        self.assertEqual(build["artifacts"], [])
        self.assertEqual(build["artifactState"], "unverified_only")

    def test_missing_builds_aggregates_active_issues(self):
        with open_connection(self.db_path) as conn:
            for code in ("unresolvable_head_sha", "build_run_revision_conflict",
                         "build_run_attribution_inconsistent"):
                conn.execute(
                    "INSERT INTO data_quality_issues "
                    "(id, collector, target_key, resource_kind, issue_code, "
                    " message, first_seen_at, last_seen_at, occurrence_count, active) "
                    "VALUES (?, 'gitea', 'gitea:test', 'workflow_run', ?, 'm', "
                    "'t', 't', 1, 1)", (f"dq-{code}", code))
            conn.commit()

        _, payload = self._builds()
        self.assertGreaterEqual(payload["missingBuilds"]["unresolvableHeadSha"], 1)
        self.assertGreaterEqual(payload["missingBuilds"]["buildRunRevisionConflict"], 1)
        self.assertGreaterEqual(
            payload["missingBuilds"]["buildRunAttributionInconsistent"], 1)

    def test_read_failure_returns_503(self):
        harness = _BuildsHarness(str(Path(self._tmp.name) / "missing.db"))
        with self.assertRaises(_HttpError) as ctx:
            harness.get()
        self.assertEqual(ctx.exception.status, 503)

    def test_read_does_not_write(self):
        with open_connection(self.db_path) as conn:
            _insert_build(conn, "br-1", "run-1")
            link_id = _insert_link(
                conn, "link-1", build_id="br-1", run_id="run-1",
                commit_sha=COMMIT_A, artifact_id="art-1",
                digest_hex=DIGEST_1)
            _write_marker(conn, "br-1", "art-1", link_id,
                          link_source="slsa-provenance", evidence_id="ev-1",
                          run_id="run-1", commit_sha=COMMIT_A, digest_hex=DIGEST_1)
            conn.commit()

        def counts():
            with open_connection(self.db_path) as conn:
                return tuple(
                    conn.execute(f"SELECT COUNT(*) AS n FROM {table}").fetchone()["n"]
                    for table in ("build_runs", "build_artifacts",
                                  "source_artifact_links", "artifacts"))

        before = counts()
        self._builds()
        self.assertEqual(counts(), before)


MEDIA_MANIFEST = "application/vnd.oci.image.manifest.v1+json"
MEDIA_INDEX = "application/vnd.oci.image.index.v1+json"
REPOSITORY = "acme/app"


class SupportedReconfirmTests(unittest.TestCase):
    def setUp(self):
        from tests.test_selection_sync_worker import FakeOciRegistry, FakeVerifier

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

    def _raw_doc(self):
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

    def _config(self, raw):
        doc = validate_and_build_config_v2(raw)
        return _V2WorkerConfig(
            doc, data_dir=str(self.data_dir), admin_token="t",
            raw_config_sha256="a" * 64, raw_document=raw)

    def _enqueue(self, digest, key, application=APPLICATION):
        request = {
            "schema": "crl-repository-selection-sync-v1",
            "adapterId": "oci.default",
            "targets": [{
                "repository": REPOSITORY,
                "tags": [],
                "digests": [digest],
                "application": application,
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

    def _run(self, operation_id):
        worker = Worker(self._config(self._raw_doc()))
        return worker.run_once(operation_id=operation_id)

    def _seed_source(self):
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
                (f"rev-{COMMIT_A[:12]}", COMMIT_A))
            conn.commit()

    def _seed_scope(self):
        with open_connection(self.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                "INSERT INTO operations (id, operation_type, target_kind, "
                "target_uri, target_digest, target_id, request_json, "
                "requested_by, idempotency_key, status, attempt_count, "
                "max_attempts, created_at, queued_at, updated_at) VALUES "
                "('op-scl-scope-seed', 'sync-repository-selection', "
                "'ociRepository', 'selection', NULL, NULL, '{}', 'seed', "
                "'scl-scope-seed-key', 'succeeded', 0, 1, 't', 't', 't')")
            conn.execute(
                "INSERT INTO scope_repositories (repository_uri, adapter_id, "
                "application, managed_at, source_operation_id, status) "
                "VALUES (?, 'oci.default', ?, 't', 'op-scl-scope-seed', "
                "'active')",
                (scope_repository_uri(self.registry.origin, REPOSITORY),
                 APPLICATION))
            conn.commit()

    def _slsa_envelope(self, digest_hex):
        authority = self.registry.origin.split("://", 1)[1]
        statement = {
            "_type": "https://in-toto.io/Statement/v1",
            "subject": [{
                "name": f"{authority}/{REPOSITORY}",
                "digest": {"sha256": digest_hex},
            }],
            "predicateType": "https://slsa.dev/provenance/v1",
            "predicate": {
                "buildDefinition": {
                    "buildType": "https://cyberresilience.local/buildtypes/"
                                 "docker-buildx/v1",
                    "externalParameters": {},
                    "internalParameters": {},
                    "resolvedDependencies": [{
                        "uri": SOURCE_URI,
                        "digest": {"gitCommit": COMMIT_A},
                    }],
                },
                "runDetails": {
                    "builder": {"id": "crl/test"},
                    "metadata": {"invocationId": "run-1/1"},
                },
            },
        }
        payload = base64.b64encode(
            json.dumps(statement).encode()).decode()
        return json.dumps({
            "payloadType": "application/vnd.in-toto+json",
            "payload": payload,
            "signatures": [{"sig": "AA==", "keyid": "test"}],
        }).encode()

    def _add_slsa_referrer(self, digest_hex):
        envelope = self._slsa_envelope(digest_hex)
        dsse_digest = self.registry.put_manifest(
            REPOSITORY, envelope,
            "application/vnd.dsse.envelope.v1+json")
        index = {
            "schemaVersion": 2,
            "mediaType": MEDIA_INDEX,
            "manifests": [{
                "mediaType": "application/vnd.dsse.envelope.v1+json",
                "digest": dsse_digest,
                "size": len(envelope),
                "annotations": {
                    "dev.sigstore.bundle.predicateType":
                        "https://slsa.dev/provenance/v1",
                },
            }],
        }
        self.registry.referrers[digest_hex] = json.dumps(index).encode()

    def _builds(self):
        return _BuildsHarness(self.db_path).get()

    def test_supported_reconfirm_creates_build_marker_and_subject(self):
        from tests.test_selection_sync_worker import _manifest_body

        body = _manifest_body("build-integrity-supported")
        digest = self.registry.put_manifest(
            REPOSITORY, body, MEDIA_MANIFEST)
        self._add_slsa_referrer(digest[7:])
        self._seed_source()
        self._seed_scope()

        operation_id = self._enqueue(digest, "build-integrity-1")
        self.assertEqual(self._run(operation_id), 0)

        with open_connection(self.db_path) as conn:
            links = conn.execute("SELECT * FROM source_artifact_links").fetchall()
            builds = conn.execute("SELECT * FROM build_runs").fetchall()
            markers = conn.execute("SELECT * FROM build_artifacts").fetchall()
            verifications = conn.execute(
                "SELECT COUNT(*) AS n FROM verification_records"
            ).fetchone()["n"]
        self.assertEqual(len(links), 1)
        self.assertEqual(builds, [])
        self.assertEqual(markers, [])
        self.assertEqual(verifications, 0)
        link = links[0]
        self.assertEqual(link["link_status"], "not_verified")
        self.assertIsNone(link["build_run_id"])
        self.assertEqual(link["source_revision_id"], f"rev-{COMMIT_A[:12]}")
        self.assertEqual(self.verifier.calls, 0)

        status, payload = self._builds()
        self.assertEqual(status, 200)
        self.assertEqual(payload["builds"], [])

        self.assertEqual(
            self._run(self._enqueue(digest, "build-integrity-2")), 0)
        with open_connection(self.db_path) as conn:
            self.assertEqual(
                conn.execute("SELECT COUNT(*) AS n FROM build_runs").fetchone()["n"], 0)
            self.assertEqual(
                conn.execute("SELECT COUNT(*) AS n FROM source_artifact_links").fetchone()["n"], 1)
            self.assertEqual(
                conn.execute("SELECT COUNT(*) AS n FROM build_artifacts").fetchone()["n"], 0)

    def test_historical_verified_build_and_origin_read_face_preserved(self):
        from tests.test_selection_sync_worker import _manifest_body
        from crl.evidence_importer import (
            _ensure_verified_build_run, _upsert_link_row,
            _write_build_artifact_marker,
        )
        from crl.origin_paths import recompute_current_origin

        body = _manifest_body("build-integrity-history")
        digest = self.registry.put_manifest(
            REPOSITORY, body, MEDIA_MANIFEST)
        self._add_slsa_referrer(digest[7:])
        self._seed_source()
        self._seed_scope()
        self.assertEqual(
            self._run(self._enqueue(digest, "build-integrity-history-1")), 0)
        with open_connection(self.db_path) as conn:
            artifact = conn.execute(
                "SELECT * FROM artifacts").fetchone()
            link = conn.execute(
                "SELECT * FROM source_artifact_links").fetchone()
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                "INSERT INTO verification_records "
                "(id, artifact_id, verifier_id, verifier_url_origin, "
                " trust_policy_digest, verification_kind, trust_anchor_digest, "
                " status, verified_at, details_json) VALUES "
                "('vr-history', ?, 'crl-verifier', 'http://verifier', "
                " 'sha256:history', 'fixed-policy', 'sha256:history', "
                " 'verified', '2026-01-01T00:00:00Z', '{}')",
                (artifact["id"],))
            build_id = _ensure_verified_build_run(
                conn, repository_id="repo-source", provider="gitea",
                external_run_id="run-1", attempt=1,
                revision_id=f"rev-{COMMIT_A[:12]}",
                dq_entries=[], dq_target_key="oci:test")
            _upsert_link_row(
                conn,
                {
                    "source_repository_uri": link["source_repository_uri"],
                    "commit_sha": link["commit_sha"],
                    "artifact_repository_uri": link["artifact_repository_uri"],
                    "digest_hex": link["digest_hex"],
                    "provider": "gitea", "external_run_id": "run-1",
                    "attempt": 1, "link_source": "slsa-provenance",
                },
                link["artifact_id"], link["artifact_repository_uri"],
                link["digest_hex"],
                source_revision_id=f"rev-{COMMIT_A[:12]}",
                build_run_id=build_id, provider="gitea",
                link_status="verified", link_reason=None,
                evidence_id=link["evidence_record_id"],
                verification_record_id="vr-history",
                now="2026-01-01T00:00:00Z",
            )
            _write_build_artifact_marker(conn, link["id"])
            recompute_current_origin(conn, artifact["id"])
            conn.commit()
            before_link = tuple(conn.execute(
                "SELECT id, source_repository_uri, commit_sha, "
                "source_revision_id, artifact_id, artifact_repository_uri, "
                "digest_hex, build_run_id, provider, external_run_id, attempt, "
                "link_source, link_status, link_reason, evidence_record_id, "
                "verification_record_id, observed_at "
                "FROM source_artifact_links WHERE id = ?",
                (link["id"],)).fetchone())
            before_build = tuple(conn.execute(
                "SELECT * FROM build_runs WHERE id = ?",
                (build_id,)).fetchone())
            before_origin = tuple(conn.execute(
                "SELECT * FROM artifact_origins WHERE artifact_id = ?",
                (artifact["id"],)).fetchone())
            before_path = tuple(conn.execute(
                "SELECT id, artifact_id, path_type, status, source_record_id, "
                "reference_json, active, first_verified_at, last_verified_at "
                "FROM artifact_origin_paths "
                "WHERE artifact_id = ? AND path_type = 'platform-built'",
                (artifact["id"],)).fetchone())
        status, payload = self._builds()
        self.assertEqual(status, 200)
        self.assertEqual(payload["builds"][0]["artifactState"], "verified")
        self.assertEqual(
            self._run(self._enqueue(digest, "build-integrity-history-2")), 0)
        with open_connection(self.db_path) as conn:
            self.assertEqual(tuple(conn.execute(
                "SELECT id, source_repository_uri, commit_sha, "
                "source_revision_id, artifact_id, artifact_repository_uri, "
                "digest_hex, build_run_id, provider, external_run_id, attempt, "
                "link_source, link_status, link_reason, evidence_record_id, "
                "verification_record_id, observed_at "
                "FROM source_artifact_links WHERE id = ?",
                (link["id"],)).fetchone()), before_link)
            self.assertEqual(tuple(conn.execute(
                "SELECT * FROM build_runs WHERE id = ?",
                (build_id,)).fetchone()), before_build)
            self.assertEqual(tuple(conn.execute(
                "SELECT * FROM artifact_origins WHERE artifact_id = ?",
                (artifact["id"],)).fetchone()), before_origin)
            self.assertEqual(tuple(conn.execute(
                "SELECT id, artifact_id, path_type, status, source_record_id, "
                "reference_json, active, first_verified_at, last_verified_at "
                "FROM artifact_origin_paths "
                "WHERE artifact_id = ? AND path_type = 'platform-built'",
                (artifact["id"],)).fetchone()), before_path)
        self.assertEqual(self.verifier.calls, 0)
    def test_verifier_rejection_writes_no_build_or_marker(self):
        from tests.test_selection_sync_worker import _manifest_body

        self.verifier.status = 422
        body = _manifest_body("build-integrity-rejected")
        digest = self.registry.put_manifest(
            REPOSITORY, body, MEDIA_MANIFEST)
        self._add_slsa_referrer(digest[7:])
        self._seed_source()
        self._seed_scope()

        operation_id = self._enqueue(digest, "build-integrity-rejected")
        self.assertEqual(self._run(operation_id), 0)
        with open_connection(self.db_path) as conn:
            links = conn.execute("SELECT * FROM source_artifact_links").fetchall()
            self.assertEqual(
                conn.execute("SELECT COUNT(*) AS n FROM build_runs").fetchone()["n"], 0)
            self.assertEqual(
                conn.execute("SELECT COUNT(*) AS n FROM build_artifacts").fetchone()["n"], 0)
            self.assertEqual(
                conn.execute("SELECT COUNT(*) AS n FROM verification_records").fetchone()["n"], 0)
        self.assertEqual(len(links), 1)
        self.assertEqual(links[0]["link_status"], "not_verified")
        self.assertIsNone(links[0]["build_run_id"])
        self.assertEqual(self.verifier.calls, 0)
    def test_simple_application_selection_writes_attribution(self):
        from tests.test_selection_sync_worker import _manifest_body

        body = _manifest_body("build-integrity-simple")
        digest = self.registry.put_manifest(
            REPOSITORY, body, MEDIA_MANIFEST)
        self._add_slsa_referrer(digest[7:])
        self._seed_source()
        self._seed_scope()

        operation_id = self._enqueue(digest, "build-integrity-simple", "target")
        self.assertEqual(self._run(operation_id), 0)

        with open_connection(self.db_path) as conn:
            builds = conn.execute(
                "SELECT id FROM build_runs").fetchall()
            links = conn.execute(
                "SELECT link_status, build_run_id FROM source_artifact_links"
            ).fetchall()
            markers = conn.execute(
                "SELECT build_run_id FROM build_artifacts").fetchall()
            scope = conn.execute(
                "SELECT application FROM scope_repositories").fetchone()
            application = conn.execute(
                "SELECT slug FROM applications WHERE slug = 'target'"
            ).fetchone()
        self.assertEqual(len(builds), 0)
        self.assertEqual(len(links), 1)
        self.assertEqual(len(markers), 0)
        self.assertEqual(links[0]["link_status"], "not_verified")
        self.assertIsNone(links[0]["build_run_id"])
        self.assertEqual(scope["application"], "target")
        self.assertEqual(application["slug"], "target")
        self.assertEqual(self.verifier.calls, 0)
