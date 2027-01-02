from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import tempfile
import unittest
from collections.abc import Callable
from typing import Any
from unittest import mock

from crl import assessment, database
from crl.assessment import aggregate, b1, facts, state
from crl.assessment.batch import QueryError, summaries
from crl.object_store import ObjectStore

A = "art-" + "a" * 64
B = "art-" + "b" * 64
C = "art-" + "c" * 64
M = "art-" + "0" * 64
X = "art-" + "1" * 64
Y = "art-" + "2" * 64
Z = "art-" + "3" * 64
W = "art-" + "4" * 64
DIGEST_HEX = (
    "00112233445566770011223344556677"
    "00112233445566770011223344556677"
)
EVALUATED_AT = "2026-12-20T12:00:00.000Z"
CDX = "https://cyclonedx.org/bom"
VULN = "https://cosign.sigstore.dev/attestation/vuln/v1"

ERROR_SPECS: dict[str, tuple[int, str]] = {
    "invalid_assessment_request": (400, "Invalid assessment request."),
    "invalid_cursor": (400, "Invalid assessment request."),
    "tampered": (400, "Invalid assessment request."),
    "collection_mismatch": (400, "Invalid assessment request."),
    "cross_artifact": (400, "Invalid assessment request."),
    "expired": (410, "Invalid assessment request."),
    "context_mismatch": (409, "Invalid assessment request."),
    "out_of_range": (400, "Invalid assessment request."),
    "invalid_artifact_id": (400, "Invalid artifact identifier."),
    "artifact_not_found": (404, "Artifact not found."),
    "assessment_unavailable": (503, "Assessment is unavailable."),
    "invalid_assessment_projection": (
        500,
        "Assessment projection is invalid.",
    ),
    "request_failed": (500, "Request could not be completed."),
}

EXPECTED_LEAF_PATHS = {
    "artifactId",
    "repositoryUri",
    "digest",
    "evaluatedAt",
    "scope.status",
    "evidence.verifiedCount",
    "evidence.candidateCount",
    "evidence.counts.verified",
    "evidence.counts.rejected",
    "evidence.counts.execution_error",
    "evidence.counts.unknown",
    "evidence.counts.not_covered",
    "evidence.counts.unverified",
    "evidence.latestObservedAt",
    "evidence.latestVerifiedObservedAt",
    *(f"manifests.{group}.status" for group in ("sbom", "vuln", "application")),
    *(f"manifests.{group}.currentness" for group in ("sbom", "vuln", "application")),
    *(f"manifests.{group}.reason" for group in ("sbom", "vuln", "application")),
    *(f"manifests.{group}.source" for group in ("sbom", "vuln", "application")),
    *(f"manifests.{group}.attemptId" for group in ("sbom", "vuln", "application")),
    *(f"manifests.{group}.verifiedAt" for group in ("sbom", "vuln", "application")),
    "members.memberCount",
    "members.verifiedCount",
    "legacy.fixedPolicyPresent",
    "legacy.batchPresent",
    "legacy.legacyHistoryOnly",
    "legacy.summaryRef",
}

TABLE_NAMES = (
    "artifacts",
    "scope_repositories",
    "evidence_records",
    "operations",
    "evidence_verification_records",
    "signed_manifest_objects",
    "artifact_origin_paths",
    "upstream_origin_declarations",
    "vendor_signature_verifications",
    "artifact_origins",
)


class CountingStore:
    def __init__(self, inner: Any) -> None:
        self.inner = inner
        self.calls = 0

    def read_bounded(self, digest_hex: str, max_bytes: int) -> Any:
        self.calls += 1
        return self.inner.read_bounded(digest_hex, max_bytes=max_bytes)


def leaf_paths(value: Any, prefix: str = "") -> set[str]:
    if isinstance(value, dict) and value:
        paths: set[str] = set()
        for key, item in value.items():
            child = f"{prefix}.{key}" if prefix else key
            paths.update(leaf_paths(item, child))
        return paths
    return {prefix}


def get_path(value: Any, path: str) -> Any:
    current = value
    for part in path.split("."):
        current = current[part]
    return current


class AssessmentBatchTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db_path = os.path.join(self.tmp.name, "crl.db")
        self.objects_dir = os.path.join(self.tmp.name, "objects")
        self.store = ObjectStore(self.objects_dir)
        self.conn = database.connect(self.db_path)
        self.addCleanup(self.conn.close)
        database.migrate(self.conn)
        self.conn.execute(
            "INSERT INTO applications (id, slug, display_name, created_at) "
            "VALUES ('app','app','app','2026-12-20T09:00:00+00:00')"
        )
        self.conn.commit()

    def add_artifact(self, artifact_id: str, repository: str) -> None:
        self.conn.execute(
            "INSERT INTO artifacts (id, application_id, repository_uri, "
            "digest_algorithm, digest_hex, artifact_kind) "
            "VALUES (?, 'app', ?, 'sha256', ?, 'image')",
            (artifact_id, repository, DIGEST_HEX),
        )
        self.conn.commit()

    def add_scope(
        self,
        artifact_id: str,
        repository: str,
        status: str,
        ordinal: int,
    ) -> None:
        operation_id = f"op-scope-{ordinal:04d}"
        self.conn.execute(
            "INSERT INTO operations (id, operation_type, target_kind, "
            "target_uri, target_id, request_json, requested_by, "
            "idempotency_key, status, created_at, queued_at, updated_at) "
            "VALUES (?, 'sync-repository-selection', 'ociRepository', ?, ?, "
            "'{}', 'test', ?, 'succeeded', "
            "'2026-12-20T09:00:00+00:00', '2026-12-20T09:00:00+00:00', "
            "'2026-12-20T09:00:00+00:00')",
            (
                operation_id,
                repository,
                artifact_id,
                f"scope-key-{ordinal:04d}",
            ),
        )
        self.conn.execute(
            "INSERT INTO scope_repositories (repository_uri, adapter_id, "
            "application, managed_at, source_operation_id, status) "
            "VALUES (?, 'oci.default', 'app', "
            "'2026-12-20T09:00:00+00:00', ?, ?)",
            (repository, operation_id, status),
        )
        self.conn.commit()

    def add_evidence(
        self,
        evidence_id: str,
        artifact_id: str,
        repository: str,
        predicate: str,
        observed_at: str,
        *,
        object_seed: str | None = None,
    ) -> None:
        seed = evidence_id if object_seed is None else object_seed
        statement_sha = hashlib.sha256(
            (seed + "-statement").encode("utf-8")
        ).hexdigest()
        envelope_sha = hashlib.sha256(
            (seed + "-envelope").encode("utf-8")
        ).hexdigest()
        statement_uri = "objects://sha256/" + statement_sha
        envelope_uri = "objects://sha256/" + envelope_sha
        self.conn.execute(
            "INSERT INTO evidence_records (id, artifact_id, application_id, "
            "subject_kind, subject_uri, subject_digest_algorithm, "
            "subject_digest_hex, predicate_type, producer_id, "
            "discovery_method, envelope_sha256, envelope_size_bytes, "
            "envelope_storage_uri, statement_sha256, "
            "statement_size_bytes, statement_storage_uri, "
            "statement_media_type, observed_at, last_seen_at, status, "
            "summary_json) VALUES (?, ?, 'app', 'ociArtifact', ?, 'sha256', "
            "?, ?, 'crl-observation', 'crl_observation', ?, 2, ?, ?, 2, ?, "
            "'application/json', ?, ?, 'discovered_unverified', '{}')",
            (
                evidence_id,
                artifact_id,
                repository,
                DIGEST_HEX,
                predicate,
                envelope_sha,
                envelope_uri,
                statement_sha,
                statement_uri,
                observed_at,
                observed_at,
            ),
        )
        self.conn.commit()

    def expect_error(
        self,
        code: str,
        call: Callable[[], Any],
    ) -> QueryError:
        status, message = ERROR_SPECS[code]
        with self.assertRaises(QueryError) as caught:
            call()
        error = caught.exception
        self.assertEqual(error.code, code)
        self.assertEqual(error.status, status)
        self.assertEqual(error.message, message)
        self.assertEqual(str(error), message)
        return error

    def test_query_error_contract(self) -> None:
        for code, (status, message) in ERROR_SPECS.items():
            error = QueryError(code)
            self.assertEqual(error.code, code)
            self.assertEqual(error.status, status)
            self.assertEqual(error.message, message)
            self.assertEqual(str(error), message)

    def test_request_validation_and_order(self) -> None:
        repo_a = "oci://registry.example.test/team/artifact-a"
        repo_b = "oci://registry.example.test/team/artifact-b"
        self.add_artifact(A, repo_a)
        self.add_scope(A, repo_a, "active", 1)
        self.add_artifact(B, repo_b)
        self.add_scope(B, repo_b, "active", 2)
        result = summaries(
            self.db_path,
            self.store,
            [("artifactId", B), ("artifactId", A), ("artifactId", B)],
            EVALUATED_AT,
            request_id="req-order",
        )
        items = result["items"]
        self.assertEqual([item["artifactId"] for item in items], [A, B])
        self.assertTrue(all(item["status"] == "available" for item in items))
        self.assertEqual(
            items[0]["summary"]["evaluatedAt"],
            items[1]["summary"]["evaluatedAt"],
        )
        self.assertEqual(items[0]["summary"]["evaluatedAt"], EVALUATED_AT)
        self.expect_error(
            "invalid_assessment_request",
            lambda: summaries(
                self.db_path,
                self.store,
                [],
                EVALUATED_AT,
                request_id="req",
            ),
        )
        self.expect_error(
            "invalid_assessment_request",
            lambda: summaries(
                self.db_path,
                self.store,
                [("artifactId", A)] * 21,
                EVALUATED_AT,
                request_id="req",
            ),
        )
        self.expect_error(
            "invalid_assessment_request",
            lambda: summaries(
                self.db_path,
                self.store,
                [("artifactId", A), ("evidenceLimit", "1")],
                EVALUATED_AT,
                request_id="req",
            ),
        )
        self.expect_error(
            "invalid_assessment_request",
            lambda: summaries(
                self.db_path,
                self.store,
                [("artifactId",)],
                EVALUATED_AT,
                request_id="req",
            ),
        )
        self.expect_error(
            "invalid_assessment_request",
            lambda: summaries(
                self.db_path,
                self.store,
                [("artifactId", "bad")] + [("artifactId", A)] * 20,
                EVALUATED_AT,
                request_id="req",
            ),
        )
        for invalid_id in ("", "art-abc", "art-" + "a" * 63):
            self.expect_error(
                "invalid_artifact_id",
                lambda invalid_id=invalid_id: summaries(
                    self.db_path,
                    self.store,
                    [("artifactId", invalid_id)],
                    EVALUATED_AT,
                    request_id="req",
                ),
            )

    def test_summary_leaf_paths_match_detail(self) -> None:
        repository = "oci://registry.example.test/team/artifact-a"
        self.add_artifact(A, repository)
        self.add_scope(A, repository, "active", 1)
        self.add_evidence(
            "evd-sbom-0001",
            A,
            repository,
            CDX,
            "2026-12-20T10:00:00+00:00",
        )
        result = summaries(
            self.db_path,
            self.store,
            [("artifactId", A)],
            EVALUATED_AT,
            request_id="req-leaf",
        )
        item = result["items"][0]
        self.assertEqual(item["status"], "available")
        summary = item["summary"]
        self.assertEqual(leaf_paths(summary), EXPECTED_LEAF_PATHS)
        detail = assessment.assess(
            self.db_path,
            self.store,
            A,
            EVALUATED_AT,
        )
        self.assertEqual(detail["evidence"]["candidateCount"], 1)
        self.assertEqual(summary["evidence"]["candidateCount"], 1)
        for path in EXPECTED_LEAF_PATHS:
            self.assertEqual(
                get_path(summary, path),
                get_path(detail, path),
                path,
            )
        encoded = json.dumps(summary, sort_keys=True)
        for forbidden in (
            "actions",
            "observations",
            "gaps",
            "origins",
            "truncated",
            "items",
        ):
            self.assertNotIn(f'"{forbidden}"', encoded)

    def test_scope_repository_isolation(self) -> None:
        repo_x = "oci://registry.example.test/team/artifact-x"
        repo_y = "oci://registry.example.test/team/artifact-y"
        repo_z = "oci://registry.example.test/team/artifact-z"
        repo_w = "oci://registry.example.test/team/artifact-w"
        self.add_artifact(X, repo_x)
        self.add_scope(X, repo_x, "active", 1)
        self.add_artifact(Y, repo_y)
        self.add_scope(Y, repo_y, "inactive", 2)
        self.add_artifact(Z, repo_z)
        self.add_artifact(W, repo_w)
        self.add_scope(W, repo_w, "active", 3)
        self.add_evidence(
            "evd-sbom-1001",
            X,
            repo_x,
            CDX,
            "2026-12-20T10:00:00+00:00",
        )
        self.add_evidence(
            "evd-vuln-1001",
            X,
            repo_x,
            VULN,
            "2026-12-20T10:01:00+00:00",
        )
        self.add_evidence(
            "evd-sbom-1002",
            Y,
            repo_y,
            CDX,
            "2026-12-20T10:02:00+00:00",
        )
        self.add_evidence(
            "evd-sbom-1003",
            Z,
            repo_z,
            CDX,
            "2026-12-20T10:03:00+00:00",
        )
        self.add_evidence(
            "evd-sbom-1004",
            W,
            repo_w,
            CDX,
            "2026-12-20T10:04:00+00:00",
        )
        result = summaries(
            self.db_path,
            self.store,
            [
                ("artifactId", Z),
                ("artifactId", M),
                ("artifactId", X),
                ("artifactId", Y),
            ],
            EVALUATED_AT,
            request_id="req-scope",
        )
        items = {item["artifactId"]: item for item in result["items"]}
        self.assertEqual(
            [item["artifactId"] for item in result["items"]],
            [M, X, Y, Z],
        )
        self.assertEqual(items[M]["status"], "unavailable")
        self.assertEqual(
            items[M]["error"],
            {
                "code": "artifact_not_found",
                "message": "Artifact not found.",
                "requestId": "req-scope",
            },
        )
        self.assertEqual(set(items[M].keys()), {"artifactId", "status", "error"})
        expected = {
            X: ("active", 2),
            Y: ("inactive", 1),
            Z: ("not_in_scope", 1),
        }
        for artifact_id, (scope_status, count) in expected.items():
            item = items[artifact_id]
            self.assertEqual(item["status"], "available")
            summary = item["summary"]
            self.assertEqual(summary["scope"]["status"], scope_status)
            self.assertEqual(summary["evidence"]["candidateCount"], count)
        self.assertEqual(items[Z]["summary"]["evidence"]["candidateCount"], 1)
        w_item = summaries(
            self.db_path,
            self.store,
            [("artifactId", W)],
            EVALUATED_AT,
            request_id="req-w",
        )["items"][0]
        self.assertEqual(w_item["status"], "available")
        self.assertEqual(w_item["summary"]["repositoryUri"], repo_w)
        self.assertEqual(w_item["summary"]["scope"]["status"], "active")
        self.assertEqual(
            w_item["summary"]["evidence"]["candidateCount"], 1
        )
        for artifact_id, scope_status, count in (
            (X, "active", 2),
            (Y, "inactive", 1),
            (Z, "not_in_scope", 1),
            (W, "active", 1),
        ):
            detail = assessment.assess(
                self.db_path,
                self.store,
                artifact_id,
                EVALUATED_AT,
            )
            self.assertEqual(detail["scope"]["status"], scope_status)
            self.assertEqual(
                detail["evidence"]["candidateCount"], count
            )

    def test_projection_error_and_global_failures(self) -> None:
        repo_a = "oci://registry.example.test/team/artifact-a"
        self.add_artifact(A, repo_a)
        self.add_scope(A, repo_a, "active", 1)
        self.add_artifact(C, "not-a-valid-repository")
        result = summaries(
            self.db_path,
            self.store,
            [("artifactId", C), ("artifactId", A)],
            EVALUATED_AT,
            request_id="req-projection",
        )
        items = {item["artifactId"]: item for item in result["items"]}
        self.assertEqual(items[A]["status"], "available")
        self.assertEqual(items[C]["status"], "unavailable")
        self.assertEqual(
            items[C]["error"],
            {
                "code": "invalid_assessment_projection",
                "message": "Assessment projection is invalid.",
                "requestId": "req-projection",
            },
        )
        missing_db = os.path.join(self.tmp.name, "missing.db")
        self.expect_error(
            "assessment_unavailable",
            lambda: summaries(
                missing_db,
                self.store,
                [("artifactId", A)],
                EVALUATED_AT,
                request_id="req-missing-db",
            ),
        )
        with mock.patch.object(
            state,
            "evaluate_artifact",
            side_effect=RuntimeError("CANARY_SECRET"),
        ):
            error = self.expect_error(
                "request_failed",
                lambda: summaries(
                    self.db_path,
                    self.store,
                    [("artifactId", A)],
                    EVALUATED_AT,
                    request_id="req-unexpected",
                ),
            )
        self.assertNotIn("CANARY_SECRET", error.message)

    def assert_snapshot_queries(self, statements: list[str]) -> None:
        selects = [
            statement
            for statement in statements
            if statement.lstrip().upper().startswith("SELECT")
        ]
        self.assertEqual(len(selects), 10)
        self.assertLessEqual(len(statements), 16)
        for table in TABLE_NAMES:
            self.assertEqual(
                sum(
                    statement.count(f"FROM {table}")
                    for statement in selects
                ),
                1,
                table,
            )

    def measure(
        self,
        pairs: list[tuple[str, str]],
    ) -> tuple[dict[str, Any], list[str], int, int]:
        statements: list[str] = []
        counting_store = CountingStore(self.store)
        evaluate = state.evaluate_artifact
        traversals: list[int] = []
        predicate_reads = 0

        class EvidenceItem(dict):
            def get(self, key: str, default: Any = None) -> Any:
                nonlocal predicate_reads
                if key == "predicate":
                    predicate_reads += 1
                return super().get(key, default)

        class EvidenceRows(list):
            def __iter__(self):
                traversals.append(len(self))
                return super().__iter__()

        def track_evidence(source: facts.Facts) -> dict[str, Any]:
            result = evaluate(source)
            result["evidence"] = EvidenceRows(map(EvidenceItem, result["evidence"]))
            return result

        real_connect = sqlite3.connect

        def connect(*args: Any, **kwargs: Any) -> sqlite3.Connection:
            conn = real_connect(*args, **kwargs)
            conn.set_trace_callback(statements.append)
            return conn

        with (
            mock.patch("sqlite3.connect", side_effect=connect),
            mock.patch.object(
                aggregate,
                "_evidence_gap",
                wraps=aggregate._evidence_gap,
            ) as gaps,
            mock.patch.object(
                aggregate,
                "_origins",
                wraps=aggregate._origins,
            ) as origins,
            mock.patch.object(
                state,
                "evaluate_artifact",
                wraps=track_evidence,
            ) as evaluated,
            mock.patch.object(
                aggregate,
                "aggregate",
                side_effect=AssertionError("detail aggregate"),
            ),
            mock.patch.object(
                b1,
                "serialize",
                side_effect=AssertionError("detail serialize"),
            ),
            mock.patch.object(
                facts,
                "load_facts",
                side_effect=AssertionError("detail load"),
            ),
            mock.patch(
                "crl.assessment.assess",
                side_effect=AssertionError("detail assess"),
            ),
        ):
            result = summaries(
                self.db_path,
                counting_store,
                pairs,
                EVALUATED_AT,
                request_id="req-measure",
            )
        self.assertEqual(gaps.call_count, 0, "detail evidence gap")
        self.assertEqual(origins.call_count, 0, "detail origins")
        self.assertEqual(len(traversals), evaluated.call_count, "evidence traversal")
        self.assertEqual(predicate_reads, sum(traversals), "extra predicate projection")
        return result, statements, evaluated.call_count, counting_store.calls

    def test_inline_detail_hits_helper_guard_not_entry_mock(self) -> None:
        original_aggregate = aggregate.aggregate
        evaluate = state.evaluate_artifact

        def evaluate_with_detail(source: facts.Facts) -> dict[str, Any]:
            evaluated = evaluate(source)
            original_aggregate(source, evaluated)
            return evaluated

        repository = "oci://registry.example.test/team/i5"
        self.add_artifact(A, repository)
        self.add_scope(A, repository, "active", 1)
        with mock.patch.object(state, "evaluate_artifact", evaluate_with_detail):
            with self.assertRaisesRegex(AssertionError, "detail evidence gap"):
                self.measure([("artifactId", A)])

    def test_extra_evidence_traversal_fails_even_without_detail_helpers(self) -> None:
        from crl.assessment import batch

        summary = batch._evidence_summary

        def extra_pass(evaluated: dict[str, Any]) -> dict[str, Any]:
            list(evaluated["evidence"])
            return summary(evaluated)

        repository = "oci://registry.example.test/team/recompute"
        self.add_artifact(A, repository)
        self.add_scope(A, repository, "active", 1)
        self.add_evidence("evd-sbom-0001", A, repository, CDX, "2026-12-20T10:00:00+00:00")
        with mock.patch.object(batch, "_evidence_summary", extra_pass):
            with self.assertRaisesRegex(AssertionError, "evidence traversal"):
                self.measure([("artifactId", A)])

    def test_snapshot_queries_evaluation_and_no_detail_recompute(self) -> None:
        artifact_ids = [
            "art-" + f"{index:064x}" for index in range(1, 21)
        ]
        for index, artifact_id in enumerate(artifact_ids, start=1):
            repository = (
                f"oci://registry.example.test/team/item-{index}"
            )
            self.add_artifact(artifact_id, repository)
            self.add_scope(artifact_id, repository, "active", index)
            self.add_evidence(
                f"evd-sbom-{index:04d}",
                artifact_id,
                repository,
                CDX,
                "2026-12-20T10:00:00+00:00",
                object_seed="shared-object",
            )
        single, single_sql, single_evals, single_reads = self.measure(
            [
                ("artifactId", artifact_ids[0]),
                ("artifactId", artifact_ids[0]),
            ]
        )
        self.assertEqual(len(single["items"]), 1)
        self.assertEqual(
            single["items"][0]["summary"]["evidence"]["candidateCount"], 1
        )
        self.assertEqual(single_evals, 1)
        self.assertLessEqual(single_reads, 2)
        self.assert_snapshot_queries(single_sql)
        full, full_sql, full_evals, full_reads = self.measure(
            [("artifactId", artifact_id) for artifact_id in artifact_ids]
        )
        self.assertEqual(len(full["items"]), 20)
        self.assertTrue(
            all(item["status"] == "available" for item in full["items"])
        )
        self.assertTrue(
            all(
                item["summary"]["evidence"]["candidateCount"] == 1
                for item in full["items"]
            )
        )
        self.assertEqual(full_evals, 20)
        self.assertLessEqual(full_reads, 2)
        self.assert_snapshot_queries(full_sql)
        encoded = json.dumps(
            full, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
        self.assertLessEqual(len(encoded), 128 * 1024)


    def _count_fetched_rows(
        self, pairs: list[tuple[str, str]]
    ) -> tuple[dict[str, Any], int]:
        fetched = 0
        real_connect_readonly = facts._connect_readonly

        def counting_factory(
            cursor: sqlite3.Cursor, row: tuple[Any, ...]
        ) -> sqlite3.Row:
            nonlocal fetched
            fetched += 1
            return sqlite3.Row(cursor, row)

        def connect_readonly(db_path: str) -> sqlite3.Connection:
            conn = real_connect_readonly(db_path)
            conn.row_factory = counting_factory
            return conn

        with mock.patch.object(
            facts,
            "_connect_readonly",
            side_effect=connect_readonly,
        ):
            result = summaries(
                self.db_path,
                self.store,
                pairs,
                EVALUATED_AT,
                request_id="req-rows",
            )
        return result, fetched

    def test_request_id_bounds_and_no_echo_regression_controls(self) -> None:
        repository = "oci://registry.example.test/team/artifact-a"
        self.add_artifact(A, repository)
        self.add_scope(A, repository, "active", 1)
        for valid_id in ("abc", "req-1", "a" * 64):
            result = summaries(
                self.db_path,
                self.store,
                [("artifactId", A)],
                EVALUATED_AT,
                request_id=valid_id,
            )
            self.assertEqual(result["items"][0]["status"], "available")
        invalid_ids = (
            "ab",
            "a" * 65,
            "a" * 140000,
            "req\n",
            "req\r",
            "req\x00id",
            "req\tid",
            "Req-id",
            "req_id",
            " req-id",
        )
        for invalid_id in invalid_ids:
            error = self.expect_error(
                "invalid_assessment_request",
                lambda invalid_id=invalid_id: summaries(
                    self.db_path,
                    self.store,
                    [("artifactId", A)],
                    EVALUATED_AT,
                    request_id=invalid_id,
                ),
            )
            self.assertNotIn(invalid_id, str(error))
        long_valid = "b" * 64
        bounded = summaries(
            self.db_path,
            self.store,
            [("artifactId", A), ("artifactId", M)],
            EVALUATED_AT,
            request_id=long_valid,
        )
        items = {item["artifactId"]: item for item in bounded["items"]}
        self.assertEqual(items[A]["status"], "available")
        self.assertEqual(items[M]["status"], "unavailable")
        self.assertEqual(items[M]["error"]["requestId"], long_valid)
        encoded = json.dumps(
            bounded, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
        self.assertLessEqual(len(encoded), 128 * 1024)

    def test_row_budget_bounded_overflow_and_preserved_batch_regression_controls(
        self,
    ) -> None:
        repo_a = "oci://registry.example.test/team/artifact-a"
        repo_b = "oci://registry.example.test/team/artifact-b"
        self.add_artifact(A, repo_a)
        self.add_scope(A, repo_a, "active", 1)
        self.add_artifact(B, repo_b)
        self.add_scope(B, repo_b, "active", 2)
        for index in range(20):
            self.add_evidence(
                f"evd-over-{index:04d}",
                A,
                repo_a,
                CDX,
                f"2026-12-20T10:00:{index:02d}+00:00",
            )
        self.add_evidence(
            "evd-keep-0001",
            B,
            repo_b,
            CDX,
            "2026-12-20T10:00:00+00:00",
        )
        with mock.patch.object(facts, "MAX_FETCHED_ROWS", 10):
            single, fetched = self._count_fetched_rows([("artifactId", A)])
            self.assertEqual(single["items"][0]["status"], "unavailable")
            self.assertEqual(
                single["items"][0]["error"]["code"],
                "invalid_assessment_projection",
            )
            self.assertLessEqual(fetched, 10)
            self.assertLess(fetched, 20)
            mixed = summaries(
                self.db_path,
                self.store,
                [("artifactId", A), ("artifactId", B)],
                EVALUATED_AT,
                request_id="req-mixed",
            )
            by_id = {item["artifactId"]: item for item in mixed["items"]}
            self.assertEqual(by_id[A]["status"], "unavailable")
            self.assertEqual(
                by_id[A]["error"]["code"],
                "invalid_assessment_projection",
            )
            self.assertEqual(by_id[B]["status"], "available")
            self.assertEqual(
                by_id[B]["summary"]["evidence"]["candidateCount"], 1
            )
            positive = summaries(
                self.db_path,
                self.store,
                [("artifactId", B)],
                EVALUATED_AT,
                request_id="req-positive",
            )
            self.assertEqual(positive["items"][0]["status"], "available")


if __name__ == "__main__":
    unittest.main()
