from __future__ import annotations

import http.client
import json
import threading
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch
from urllib.parse import urlencode

from crl.api import _load_static_files, create_server
from crl.assessment import actions, facts
from crl.evidence_types import APPLICATION_ANALYSIS_PREDICATE, SLSA_PREDICATE
from crl.operations.upstream_verifier import record_upstream_origin
from crl.shared import stable_id
from tests.test_w3_batch import project_summary
from tests.contracts import test_artifact_assessment_b2_contract as b2
from tests import test_assessment_core as t
from tests.test_api import TestConfig as _Config

SUMMARY_ROOTS = (
    "artifactId", "repositoryUri", "digest", "evaluatedAt", "scope",
    "evidence", "manifests", "members", "legacy",
)
NEXT_CURSOR = "x-assessment-evidence-next-cursor"
FIXED_REQUEST_MESSAGE = "Invalid assessment request."


class AssessmentHTTPTests(unittest.TestCase):
    def setUp(self) -> None:
        self.case = t.AssessmentCoreTests()
        self.case.setUp()
        self.addCleanup(self.case.doCleanups)

        self.case._full_current()
        for i in range(260):
            t._seed_evidence(
                self.case.conn,
                self.case.store,
                stable_id("ev", str(i)),
                predicate=t.VULN,
                producer="vendor-ext",
                discovery="oci_referrers",
                observed_at="2026-12-20T13:00:00+00:00",
            )
        self.case.conn.commit()

        config = _Config(self.case.tmp.name)
        config.expected_precise_policy_digest = t.BASIS["precisePolicyDigest"]
        config.expected_signer_id = t.BASIS["signerId"]
        config.expected_public_key_sha256 = t.BASIS["publicKeySha256"]
        config.expected_trust_anchor_digest = t.BASIS["trustAnchorDigest"]

        _load_static_files()
        self.server = create_server(config, config.db_path)
        self.thread = None
        self.addCleanup(self._stop_server)

        self.host = config.listen_host
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(
            target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def _stop_server(self) -> None:
        if self.thread is not None:
            self.server.shutdown()
            self.thread.join(timeout=2)
        self.server.server_close()

    def _request(self, method: str, path: str, headers=None):
        conn = http.client.HTTPConnection(self.host, self.port, timeout=10)
        try:
            conn.request(method, path, headers=headers or {})
            resp = conn.getresponse()
            body = resp.read()
            headers = {k.lower(): v for k, v in resp.getheaders()}
            return resp.status, headers, body
        finally:
            conn.close()

    def _expect_error(self, path: str, status: int, code: str, message: str):
        got_status, headers, body = self._request("GET", path)
        self.assertEqual(got_status, status, (path, body[:200]))
        self.assertEqual(
            headers.get("content-type"), "application/json; charset=utf-8")
        self.assertEqual(headers.get("content-length"), str(len(body)))
        payload = json.loads(body)
        self.assertIn("error", payload)
        error = payload["error"]
        self.assertEqual(error["code"], code)
        self.assertEqual(error["message"], message)
        self.assertIsInstance(error.get("requestId"), str)
        self.assertTrue(error["requestId"])
        self.assertNotIn("items", payload)
        self.assertNotIn("summary", payload)
        text = body.decode("utf-8", "replace")
        self.assertNotIn(self.case.tmp.name, text)
        self.assertNotIn("Traceback", text)
        return headers, body

    @staticmethod
    def _tamper(token: str) -> str:
        for i in range(len(token) // 2, len(token)):
            if token[i].isalnum():
                replacement = "A" if token[i] != "A" else "B"
                return token[:i] + replacement + token[i + 1:]
        raise AssertionError("cursor has no mutable character")

    def test_material_presence_is_group_and_evidence_specific(self) -> None:
        path = f"/api/v1/artifacts/{t.ARTIFACT_ID}/assessment"
        headers = {"X-Assessment-Version": "b3-artifact-assessment-v1"}

        def rows():
            status, _, body = self._request("GET", path, headers)
            self.assertEqual(status, 200)
            return json.loads(body)["evidence"]["items"]

        first = rows()
        self.assertNotIn("materialIssue", first[0])
        external = next(item for item in first if item["evidenceId"].startswith("ev-"))
        envelope = self.case.conn.execute(
            "SELECT envelope_sha256 FROM evidence_records WHERE id = ?",
            (external["evidenceId"],)).fetchone()[0]
        self.case._object_path(envelope).unlink()
        issues = {item["evidenceId"]: item.get("materialIssue") for item in rows()}
        self.assertEqual(issues[external["evidenceId"]], "evidence_object_missing")
        self.assertIsNone(issues["evd-sbom-0001"])
        signature = self.case.conn.execute(
            "SELECT signature_object_sha256 FROM signed_manifest_objects "
            "WHERE created_by_operation = 'att-sbom-0001'").fetchone()[0]
        self.case._object_path(signature).unlink()
        self.assertEqual(rows()[0]["materialIssue"], "manifest_object_missing")
        self.assertNotIn("materialIssue", self._request("GET", path)[2].decode())

    def test_application_signature_does_not_cover_changed_base_set(self) -> None:
        conn, store = self.case.conn, self.case.store
        at = "2026-12-21T10:00:00+00:00"
        sha, _ = t._seed_evidence(
            conn, store, "evd-app-0002", predicate=APPLICATION_ANALYSIS_PREDICATE,
            observed_at=at)
        raw, manifest, digest = t._bundle([t._member(sha, APPLICATION_ANALYSIS_PREDICATE)])
        t._insert_signed_object(
            conn, store, raw, manifest_sha=manifest, set_digest=digest,
            created_by_operation="att-sbom-0001", created_at=at)
        t._seed_evidence(conn, store, "evd-sbom-0002", predicate=t.CDX, observed_at=at)
        conn.commit()
        prefix = f"/api/v1/artifacts/{t.ARTIFACT_ID}/"
        status, _, body = self._request("GET", prefix + "application-analysis-gap")
        self.assertEqual(status, 200)
        member = json.loads(body)["member"]
        self.assertEqual(member["status"], "unverified")
        self.assertNotIn("materialIssue", member)
        status, _, body = self._request("GET", prefix + "assessment", {
            "X-Assessment-Version": "b3-artifact-assessment-v1"})
        self.assertEqual(status, 200)
        issues = {item["evidenceId"]: item.get("materialIssue")
                  for item in json.loads(body)["evidence"]["items"]}
        self.assertEqual(issues["evd-sbom-0002"], "manifest_object_missing")
        self.assertEqual(issues["evd-sbom-0001"], "manifest_member_not_current")

    def test_provenance_detail_version(self) -> None:
        path = f"/api/v1/artifacts/{t.ARTIFACT_ID}/assessment"
        version = "b3-artifact-assessment-v1"
        _, _, old = self._request("GET", path)
        status, headers, body = self._request("GET", path, {"X-Assessment-Version": version})
        self.assertEqual(status, 200)
        self.assertEqual(headers["x-assessment-version"], version)
        self.assertIn("X-Assessment-Version", headers["vary"])
        detail = json.loads(body)
        self.assertEqual(detail["gaps"]["evidence"].pop("provenance")["status"], "missing")
        original = json.loads(old)
        detail.pop("evaluatedAt")
        original.pop("evaluatedAt")
        self.assertEqual(detail, original)
        cursor_path = path + "?" + urlencode({"evidenceCursor": headers[NEXT_CURSOR]})
        self.assertEqual(json.loads(self._request("GET", cursor_path)[2])["error"]["code"],
                         "context_mismatch")
        eid = stable_id("ev", "provenance")
        t._seed_evidence(self.case.conn, self.case.store, eid, predicate=SLSA_PREDICATE,
                         producer="ci", discovery="oci_referrers",
                         observed_at="2026-12-20T13:00:00+00:00")
        self.case.conn.commit()
        page = path + "?evidenceLimit=100"
        ids = []
        while page:
            status, headers, body = self._request("GET", page, {"X-Assessment-Version": version})
            self.assertEqual(status, 200)
            detail = json.loads(body)
            self.assertEqual(detail["gaps"]["evidence"]["provenance"]["status"], "unverified")
            self.assertEqual(detail["evidence"]["candidateCount"], 263)
            self.assertEqual(detail['actions'], original['actions'])
            ids.extend(row["evidenceId"] for row in detail["evidence"]["items"])
            cursor = headers.get(NEXT_CURSOR)
            page = cursor and path + "?" + urlencode({"evidenceCursor": cursor})
        self.assertEqual((len(ids), ids.count(eid), ids[-1]), (263, 1, eid))
        self.assertEqual(self._request("GET", path, {"X-Assessment-Version": "bad"})[0], 400)

    def test_detail_uses_one_read_transaction(self) -> None:
        path = f"/api/v1/artifacts/{t.ARTIFACT_ID}/assessment"
        project = actions.project_actions
        with patch.object(facts, "load_facts", wraps=facts.load_facts) as load:
            def check(conn, detail, config):
                self.assertIs(conn, load.call_args.kwargs["connection"])
                self.assertTrue(conn.in_transaction)
                self.assertEqual(conn.execute("PRAGMA query_only").fetchone()[0], 1)
                return project(conn, detail, config)

            with patch.object(actions, "project_actions", side_effect=check) as action:
                self.assertEqual(self._request("GET", path)[0], 200)
                action.assert_called_once()
                load.assert_called_once()

    def test_batch_head_and_method(self) -> None:
        path = "/api/v1/artifact-assessment-summaries"
        for query, expected in (("", 400), ("?artifactId=" + t.ARTIFACT_ID, 200)):
            status, headers, body = self._request("HEAD", path + query)
            self.assertEqual((status, body), (expected, b""))
            self.assertEqual(headers["cache-control"], "no-store")
        self.assertEqual(self._request("POST", path)[0], 405)

    def test_upstream_config_in_http(self) -> None:
        config = self.server.RequestHandlerClass.config
        config.ops_enabled = True
        config.ops_allowed_operation_types = ["verify-upstream"]
        path = f"/api/v1/artifacts/{t.ARTIFACT_ID}/assessment"

        def detail():
            status, _, body = self._request("GET", path)
            self.assertEqual(status, 200)
            return json.loads(body)

        def upstream(payload):
            return next(a for a in payload["actions"]["items"]
                        if a["actionType"] == "verify-upstream")

        with patch.object(config, "trusted_upstream_options_for_repository",
                          create=True, return_value=[]) as options:
            self.assertEqual(upstream(detail())["cause"], "upstream_not_configured")
            options.assert_not_called()
            config.trusted_upstreams = [{"id": "fixture"}]
            self.assertEqual(upstream(detail())["cause"], "upstream_target_not_allowed")
            options.assert_called_once_with(t.REPOSITORY)
            options.return_value = config.trusted_upstreams
            matched = detail()
            self.assertTrue(upstream(matched)["qualified"])
            self.assertEqual(matched["gaps"]["vendor"]["status"], "not_applicable")
            config.trusted_vendors = [{"id": "fixture"}]
            self.assertEqual(detail()["gaps"]["vendor"]["status"], "missing")
            options.side_effect = RuntimeError("private text")
            self._expect_error(path, 503, "assessment_unavailable", "Assessment is unavailable.")

    def test_upstream_native_declaration_id_origin_assessment_ok(self) -> None:
        op_id = stable_id("op", "sourcekey-remediation|" + t.ARTIFACT_ID)
        now = "2026-12-20T12:00:00+00:00"
        self.case.conn.execute(
            "INSERT INTO operations (id, operation_type, target_kind, "
            "target_uri, target_digest, target_id, request_json, requested_by, "
            "idempotency_key, status, attempt_count, created_at, queued_at, "
            "started_at, finished_at, updated_at, result_json) "
            "VALUES (?, 'verify-upstream', 'ociArtifact', ?, ?, ?, ?, 'api', ?, "
            "'succeeded', 1, ?, ?, ?, ?, ?, ?)",
            (
                op_id, t.REPOSITORY, t.DIGEST, t.ARTIFACT_ID,
                json.dumps({
                    "operationType": "verify-upstream",
                    "target": {
                        "kind": "ociArtifact",
                        "artifactId": t.ARTIFACT_ID,
                        "repositoryUri": t.REPOSITORY,
                        "digest": t.DIGEST,
                    },
                }, sort_keys=True),
                "sourcekey-key-" + op_id, now, now, now, now, now, "{}",
            ),
        )
        snapshot = {
            "operation_id": op_id,
            "artifact_id": t.ARTIFACT_ID,
            "target_digest": t.DIGEST,
            "upstream_id": "fixture-upstream",
            "registry": "upstream.example.test",
            "repository": "team/upstream",
            "upstream_config_sha256": "b" * 64,
            "declaration_method": "config-fixed",
        }
        outcome = {
            "status": "verified",
            "digest_hex": t.DIGEST_HEX,
            "manifest_sha256": "c" * 64,
        }
        written = record_upstream_origin(
            self.case.conn, operation_id=op_id, snapshot=snapshot,
            outcome=outcome, dq_entries=[], target_key="", now=now)
        declaration_id = written["declaration_id"]
        self.assertRegex(declaration_id, r"^uod-[0-9a-f]{64}$")
        self.assertEqual(len(declaration_id), 68)
        path_row = self.case.conn.execute(
            "SELECT source_record_id FROM artifact_origin_paths "
            "WHERE artifact_id = ? AND path_type = 'upstream-mirrored'",
            (t.ARTIFACT_ID,),
        ).fetchone()
        self.assertEqual(path_row["source_record_id"], declaration_id)
        self.case.conn.commit()
        before = t._db_snapshot(self.case.db_path)
        status, _, body = self._request(
            "GET", f"/api/v1/artifacts/{t.ARTIFACT_ID}/assessment")
        self.assertEqual(status, 200, body[:200])
        detail = json.loads(body)
        expected_key = "upstream-mirrored:" + declaration_id
        self.assertEqual(len(expected_key), 86)
        origin = next(
            item for item in detail["origins"]["items"]
            if item["key"] == expected_key
        )
        self.assertEqual(origin["status"], "verified")
        self.assertEqual(origin["sourceCategories"], ["upstream"])
        validator = b2.B2ContractTests()
        validator.setUpClass()
        self.assertEqual(validator.vdetail(detail), [])
        self.assertEqual(t._db_snapshot(self.case.db_path), before)

    def test_native_evidence_storage(self) -> None:
        config = self.server.RequestHandlerClass.config
        config.ops_enabled = config.ops_signing_enabled = True
        config.ops_allowed_operation_types = ["attest-crl-observation"]
        path = f"/api/v1/artifacts/{t.ARTIFACT_ID}/assessment"
        for split, expected in ((2, True), (3, False)):
            with self.subTest(split=split):
                self.case.conn.execute(
                    "UPDATE evidence_records SET "
                    "envelope_storage_uri = 'objects://sha256/' || "
                    "substr(envelope_sha256, 1, ?) || '/' || substr(envelope_sha256, ?), "
                    "statement_storage_uri = 'objects://sha256/' || "
                    "substr(statement_sha256, 1, ?) || '/' || substr(statement_sha256, ?)",
                    (split, split + 1, split, split + 1),
                )
                self.case.conn.commit()
                status, _, body = self._request("GET", path)
                self.assertEqual(status, 200)
                detail = json.loads(body)
                self.assertIs(detail["observations"]["complete"], expected)
                attest = next(a for a in detail["actions"]["items"]
                              if a["actionType"] == "attest-crl-observation")
                self.assertIs(attest["qualified"], expected)

    def test_application_analysis_gap_read_only_projection(self) -> None:
        path = f"/api/v1/artifacts/{t.ARTIFACT_ID}/application-analysis-gap"
        before = t._db_snapshot(self.case.db_path)
        status, headers, body = self._request("GET", path)
        self.assertEqual(status, 200, body[:200])
        self.assertEqual(headers.get("cache-control"), "no-store")
        payload = json.loads(body)
        self.assertEqual(payload["artifactId"], t.ARTIFACT_ID)
        self.assertEqual(payload["repositoryUri"], t.REPOSITORY)
        self.assertEqual(payload["digest"], t.DIGEST)
        self.assertRegex(payload["evaluatedAt"], r"^\d{4}-\d{2}-\d{2}T")
        self.assertIsNone(payload["member"])
        self.assertEqual(payload["gap"], {
            "status": "missing",
            "counts": {
                "verified": 0, "rejected": 0, "execution_error": 0,
                "unknown": 0, "not_covered": 0, "unverified": 0,
            },
            "nonVerifiedRefs": [],
            "nonVerifiedTruncated": False,
        })
        status, head_headers, head_body = self._request("HEAD", path)
        self.assertEqual((status, head_body), (200, b""))
        self.assertEqual(
            head_headers.get("content-type"), headers.get("content-type"))
        self.assertEqual(
            head_headers.get("content-length"),
            headers.get("content-length"))
        self.assertEqual(t._db_snapshot(self.case.db_path), before)

        t._seed_evidence(
            self.case.conn, self.case.store, "evd-app-0001",
            predicate=APPLICATION_ANALYSIS_PREDICATE,
            observed_at="2026-12-20T11:30:00+00:00")
        self.case.conn.commit()
        after = t._db_snapshot(self.case.db_path)
        status, _, body = self._request("GET", path)
        self.assertEqual(status, 200)
        payload = json.loads(body)
        self.assertEqual(payload["gap"]["status"], "unverified")
        self.assertEqual(payload["gap"]["counts"]["unverified"], 1)
        self.assertEqual(payload["gap"]["nonVerifiedRefs"], ["evd-app-0001"])
        self.assertEqual(payload["member"]["materialIssue"], "manifest_object_missing")
        self.assertEqual(t._db_snapshot(self.case.db_path), after)

        self._expect_error(
            "/api/v1/artifacts/not-valid/application-analysis-gap",
            400, "invalid_artifact_id", "Invalid artifact identifier.")
        self._expect_error(
            "/api/v1/artifacts/art-" + "0" * 64 + "/application-analysis-gap",
            404, "artifact_not_found", "Artifact not found.")
        self.assertEqual(
            self._request(
                "POST",
                f"/api/v1/artifacts/{t.ARTIFACT_ID}/application-analysis-gap",
            )[0],
            405,
        )

    def test_http_contract(self) -> None:
        before = t._db_snapshot(self.case.db_path)
        detail = f"/api/v1/artifacts/{t.ARTIFACT_ID}/assessment"

        first_path = detail + "?" + urlencode({"evidenceLimit": "100"})
        status, headers, body = self._request("GET", first_path)
        self.assertEqual(status, 200)
        first = json.loads(body)
        self.assertEqual(len(first["actions"]["items"]), 4)

        pages = [first]
        page_headers = [headers]
        cursor = headers.get(NEXT_CURSOR)
        while cursor:
            self.assertLess(len(pages), 3)
            path = detail + "?" + urlencode({"evidenceCursor": cursor})
            status, headers, body = self._request("GET", path)
            self.assertEqual(status, 200)
            pages.append(json.loads(body))
            page_headers.append(headers)
            cursor = headers.get(NEXT_CURSOR)

        self.assertEqual(len(pages), 3)
        self.assertIn(NEXT_CURSOR, page_headers[0])
        self.assertIn(NEXT_CURSOR, page_headers[1])
        self.assertNotIn(NEXT_CURSOR, page_headers[2])
        self.assertEqual(
            [len(page["evidence"]["items"]) for page in pages],
            [100, 100, 62],
        )

        ids = [
            item["evidenceId"]
            for page in pages
            for item in page["evidence"]["items"]
        ]
        self.assertEqual(len(ids), 262)
        self.assertEqual(len(set(ids)), 262)
        self.assertEqual(ids[0], "evd-sbom-0001")
        self.assertEqual(ids[1:], sorted(ids[1:]))

        validator = b2.B2ContractTests()
        validator.setUpClass()
        for page in pages:
            self.assertEqual(validator.vdetail(page), [])
            evidence = page["evidence"]
            self.assertFalse(evidence["truncated"])
            self.assertEqual(evidence["candidateCount"], 262)
            self.assertEqual(page["evaluatedAt"], first["evaluatedAt"])
            for key in (
                "verifiedCount", "candidateCount", "counts",
                "latestObservedAt", "latestVerifiedObservedAt",
            ):
                self.assertEqual(evidence[key], first["evidence"][key])
            self.assertEqual(page["members"], first["members"])

        batch_path = "/api/v1/artifact-assessment-summaries?" + urlencode([
            ("artifactId", t.ARTIFACT_ID),
            ("artifactId", t.ARTIFACT_ID),
        ])
        status, _, body = self._request("GET", batch_path)
        self.assertEqual(status, 200)
        self.assertEqual(validator.vbatch(json.loads(body)), [])
        items = json.loads(body)["items"]
        self.assertEqual(len(items), 1)
        item = items[0]
        self.assertEqual(item["artifactId"], t.ARTIFACT_ID)
        self.assertEqual(item["status"], "available")
        summary = item["summary"]
        self.assertEqual(set(summary), set(SUMMARY_ROOTS))
        for key in ("actions", "gaps", "origins", "observations"):
            self.assertNotIn(key, summary)
        self.assertNotIn("items", summary["evidence"])
        self.assertNotIn("items", summary["members"])

        expected = project_summary(first)
        for key, value in expected.items():
            if key != "evaluatedAt":
                self.assertEqual(summary[key], value, key)
        self.assertRegex(summary["evaluatedAt"], r"^\d{4}-\d{2}-\d{2}T")

        status, head_headers, head_body = self._request("HEAD", first_path)
        self.assertEqual(status, 200)
        self.assertEqual(head_body, b"")
        self.assertEqual(
            head_headers.get("content-type"), headers.get("content-type"))
        self.assertEqual(
            head_headers.get("content-length"), page_headers[0].get("content-length"))
        self.assertIn(NEXT_CURSOR, head_headers)

        bad_limit_path = detail + "?" + urlencode({"evidenceLimit": "101"})
        error_headers, _ = self._expect_error(
            bad_limit_path, 400, "out_of_range", FIXED_REQUEST_MESSAGE)
        status, head_headers, head_body = self._request("HEAD", bad_limit_path)
        self.assertEqual(status, 400)
        self.assertEqual(head_body, b"")
        self.assertEqual(
            head_headers.get("content-type"), error_headers.get("content-type"))
        self.assertEqual(
            head_headers.get("content-length"),
            error_headers.get("content-length"),
        )
        self.assertNotIn(NEXT_CURSOR, head_headers)

        error_cases = [
            (
                detail + "?" + urlencode([
                    ("evidenceLimit", "1"), ("evidenceLimit", "1")]),
                "invalid_assessment_request",
                FIXED_REQUEST_MESSAGE,
            ),
            (
                detail + "?" + urlencode({
                    "evidenceLimit": "1", "unknown": "1"}),
                "invalid_assessment_request",
                FIXED_REQUEST_MESSAGE,
            ),
            (
                "/api/v1/artifacts/not-valid/assessment",
                "invalid_artifact_id",
                "Invalid artifact identifier.",
            ),
            (
                detail + "?" + urlencode({
                    "evidenceCursor": "not-a-valid-cursor"}),
                "invalid_cursor",
                FIXED_REQUEST_MESSAGE,
            ),
            (
                "/api/v1/artifact-assessment-summaries?" + urlencode(
                    [("artifactId", t.ARTIFACT_ID)] * 21),
                "invalid_assessment_request",
                FIXED_REQUEST_MESSAGE,
            ),
        ]
        for path, code, message in error_cases:
            self._expect_error(path, 400, code, message)

        valid_cursor = page_headers[0][NEXT_CURSOR]
        tampered = self._tamper(valid_cursor)
        _, body = self._expect_error(
            detail + "?" + urlencode({"evidenceCursor": tampered}),
            400, "tampered", FIXED_REQUEST_MESSAGE)
        self.assertNotIn(tampered, body.decode("utf-8", "replace"))

        with patch("crl.assessment.http._utc_now", return_value=(
            datetime.now(timezone.utc) + timedelta(seconds=601)
        )):
            self._expect_error(
                detail + "?" + urlencode({"evidenceCursor": valid_cursor}),
                410, "expired", FIXED_REQUEST_MESSAGE)

        status, headers, body = self._request("GET", detail)
        self.assertEqual(status, 200)
        default_page = json.loads(body)
        self.assertEqual(len(default_page["evidence"]["items"]), 50)
        self.assertEqual(default_page["evidence"]["candidateCount"], 262)
        self.assertIn(NEXT_CURSOR, headers)

        for path in ("/api/v1/healthz", "/api/v1/summary"):
            status, _, body = self._request("GET", path)
            self.assertEqual(status, 200, path)
            self.assertIsInstance(json.loads(body), dict)

        self.assertEqual(t._db_snapshot(self.case.db_path), before)


if __name__ == "__main__":
    unittest.main()
