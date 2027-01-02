from __future__ import annotations

import copy
import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import crl.assessment.actions as action_module
from crl import assessment, database
from crl.assessment.actions import project_actions
from crl.assessment.facts import AssessmentError
from crl.object_store import ObjectStore

ARTIFACT_ID = "art-" + "a" * 64
OTHER_ID = "art-" + "b" * 64
REPOSITORY = "oci://registry.example.test/team/artifact-assessments"
DIGEST_HEX = "0011223344556677001122334455667700112233445566770011223344556677"
EVALUATED_AT = "2026-12-20T12:00:00.000Z"
BASIS = {
    "precisePolicyDigest": "p",
    "signerId": "s",
    "publicKeySha256": "k",
    "trustAnchorDigest": "a",
}
CANARY = "CANARY_SECRET_AUTHORIZATION_TOKEN"
ACTIONS = (
    "generate-artifact-sbom",
    "scan-artifact-vulnerabilities",
    "attest-crl-observation",
    "verify-upstream",
)


def _cfg(
    *,
    ops: bool = True,
    allowed: tuple[str, ...] = ACTIONS,
    tool: bool = True,
    signing: bool = True,
    canary: str = "",
) -> SimpleNamespace:
    return SimpleNamespace(
        ops_enabled=ops,
        ops_allowed_operation_types=allowed,
        ops_allow_tool_operations=tool,
        ops_signing_enabled=signing,
        trusted_upstreams=(),
        canary=canary,
    )


def _detail(
    *,
    scope: str = "active",
    sbom: str = "available",
    vuln: str = "available",
    complete: bool = True,
    att: str = "verified",
    up: str = "verified",
    reason: str | None = None,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    detail: dict[str, Any] = {
        "artifactId": ARTIFACT_ID,
        "scope": {"status": scope},
        "observations": {
            "items": [
                {"predicate": "sbom", "status": sbom, "reason": None},
                {"predicate": "vuln", "status": vuln, "reason": None},
            ],
            "complete": complete,
        },
        "gaps": {
            "evidence": {
                "sbom": {"status": "verified"},
                "vuln": {"status": "verified"},
            },
            "manifests": {k: {"status": att, "reason": None} for k in ("sbom", "vuln", "application")},
            "upstream": {"status": up, "reason": reason},
        },
        "actions": {},
    }
    if extra:
        detail.update(extra)
    return detail


class _Spy:
    def __init__(self, conn: sqlite3.Connection) -> None:
        self.conn = conn
        self.calls: list[tuple[str, tuple[Any, ...]]] = []

    def execute(self, sql: str, params: tuple[Any, ...]) -> sqlite3.Cursor:
        self.calls.append((sql, params))
        return self.conn.execute(sql, params)


class _BadConn:
    def execute(self, sql: str, params: tuple[Any, ...]) -> Any:
        raise RuntimeError(CANARY)


class AssessmentActionsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db_path = os.path.join(self.tmp.name, "crl.db")
        self.conn = database.connect(self.db_path)
        self.addCleanup(self.conn.close)
        database.migrate(self.conn)

    def _ensure_artifact(self, artifact_id: str) -> None:
        if self.conn.execute(
            "SELECT 1 FROM artifacts WHERE id = ?", (artifact_id,)
        ).fetchone() is not None:
            return
        digest_hex = DIGEST_HEX if artifact_id == ARTIFACT_ID else "b" * 64
        self.conn.execute(
            "INSERT OR IGNORE INTO applications (id, slug, display_name, "
            "created_at) VALUES ('test-app', 'test-app', 'test-app', ?)",
            ("2026-12-20T09:00:00+00:00",),
        )
        self.conn.execute(
            "INSERT INTO artifacts (id, application_id, repository_uri, "
            "digest_algorithm, digest_hex, artifact_kind) "
            "VALUES (?, 'test-app', ?, 'sha256', ?, 'image')",
            (artifact_id, REPOSITORY, digest_hex),
        )

    def _insert_op(
        self,
        op_id: str,
        action: str,
        status: str,
        *,
        target: str = ARTIFACT_ID,
        created: str = "2026-01-01T00:00:00+00:00",
    ) -> None:
        self._ensure_artifact(target)
        self.conn.execute(
            "INSERT INTO operations (id, operation_type, target_kind, "
            "target_uri, target_id, request_json, requested_by, "
            "idempotency_key, status, created_at, queued_at, updated_at) "
            "VALUES (?, ?, 'ociArtifact', ?, ?, '{}', 'test', ?, ?, ?, ?, ?)",
            (op_id, action, REPOSITORY, target, op_id, status,
             created, created, created),
        )
        self.conn.commit()

    def _assert_projection(
        self,
        result: dict[str, Any],
        causes: tuple[str, ...],
        fills: tuple[bool, ...],
    ) -> None:
        items = result["items"]
        self.assertEqual([item["actionType"] for item in items], list(ACTIONS))
        for item, cause, fill in zip(items, causes, fills):
            self.assertEqual(
                list(item),
                ["actionType", "fillable", "qualified", "suggested",
                 "cause", "inFlight"],
            )
            qualified = cause in ("up_to_date", "evidence_missing")
            self.assertEqual(item["cause"], cause)
            self.assertEqual(item["fillable"], fill)
            self.assertEqual(item["qualified"], qualified)
            self.assertEqual(item["suggested"], qualified and fill)
            if cause == "operation_already_active":
                self.assertIsNotNone(item["inFlight"])
                self.assertEqual(list(item["inFlight"]), ["id", "status"])
            else:
                self.assertIsNone(item["inFlight"])

    def test_w3_adapted_scenarios(self) -> None:
        missing = {
            "sbom": "missing", "vuln": "missing", "complete": False,
            "att": "missing", "up": "missing",
        }
        active_id = "op-" + "1" * 64
        cases: list[tuple[Any, ...]] = [
            ("complete", _detail(), _cfg(),
             ("up_to_date",) * 4, (False,) * 4, ()),
            ("missing", _detail(**missing), _cfg(),
             ("evidence_missing", "evidence_missing",
              "incomplete_crl_observation_evidence", "evidence_missing"),
             (True, True, False, True), ()),
            ("ops_off", _detail(scope="inactive", **missing), _cfg(ops=False),
             ("operations_disabled",) * 4, (True, True, False, True), ()),
            ("att_sign", _detail(scope="inactive", **missing),
             _cfg(signing=False),
             ("target_not_allowed", "target_not_allowed",
              "signing_disabled", "target_not_allowed"),
             (True, True, False, True), ()),
            ("att_scope", _detail(scope="inactive", **missing), _cfg(),
             ("target_not_allowed",) * 4, (True, True, False, True), ()),
            ("up_target",
             _detail(up="not_applicable", reason="no_allowed_selector"),
             _cfg(), ("up_to_date", "up_to_date", "up_to_date",
                      "upstream_target_not_allowed"),
             (False,) * 4, ()),
            ("up_protect",
             _detail(up="not_applicable", reason="protected_source"),
             _cfg(), ("up_to_date", "up_to_date", "up_to_date",
                      "upstream_not_applicable"),
             (False,) * 4, ()),
            ("up_protect_legacy_reason",
             _detail(up="not_applicable", reason="protected_origin_class"),
             _cfg(), ("up_to_date", "up_to_date", "up_to_date",
                      "upstream_not_applicable"),
             (False,) * 4, ()),
            ("stale", _detail(att="stale"), _cfg(),
             ("up_to_date", "up_to_date", "evidence_missing", "up_to_date"),
             (False, False, True, False), ()),
            ("active_oos", _detail(scope="inactive", **missing), _cfg(),
             ("operation_already_active", "target_not_allowed",
              "target_not_allowed", "target_not_allowed"),
             (True, True, False, True), (
                 (active_id, "generate-artifact-sbom", "queued",
                  ARTIFACT_ID, "2026-01-01T00:00:01+00:00"),
                 ("op-other-8", "generate-artifact-sbom", "running",
                  OTHER_ID, "2026-01-01T00:00:03+00:00"),
                 ("op-verify-9", "verify-artifact", "running",
                  ARTIFACT_ID, "2026-01-01T00:00:04+00:00"),
             )),
            ("legacy", _detail(**missing),
             _cfg(allowed=ACTIONS + ("verify-artifact",)),
             ("evidence_missing", "evidence_missing",
              "incomplete_crl_observation_evidence", "evidence_missing"),
             (True, True, False, True), (
                 ("op-legacy-verify-1", "verify-artifact", "running",
                  ARTIFACT_ID, "2026-01-01T00:00:05+00:00"),
                 ("op-other-g-2", "generate-artifact-sbom", "running",
                  OTHER_ID, "2026-01-01T00:00:06+00:00"),
             )),
            ("active_priority", _detail(scope="inactive", **missing),
             _cfg(ops=False),
             ("operation_already_active", "operations_disabled",
              "operations_disabled", "operations_disabled"),
             (True, True, False, True), (
                 ("op-sbom-5", "generate-artifact-sbom", "running",
                  ARTIFACT_ID, "2026-01-01T00:00:02+00:00"),
             )),
        ]
        for name, detail, config, causes, fills, ops in cases:
            with self.subTest(name=name):
                self.conn.execute("DELETE FROM operations")
                self.conn.commit()
                for op in ops:
                    self._insert_op(
                        op[0], op[1], op[2], target=op[3], created=op[4],
                    )
                result = project_actions(self.conn, detail, config)
                self._assert_projection(result, causes, fills)
                if name == "active_oos":
                    self.assertEqual(
                        result["items"][0]["inFlight"],
                        {"id": active_id, "status": "queued"},
                    )
                if name == "legacy":
                    self.assertTrue(all(
                        item["inFlight"] is None for item in result["items"]
                    ))

    def test_single_parameterized_query_latest_and_zero_writes(self) -> None:
        created = "2026-01-01T00:00:01+00:00"
        self._insert_op(
            "op-g-aaa", "generate-artifact-sbom", "queued", created=created,
        )
        self._insert_op(
            "op-g-zzz", "generate-artifact-sbom", "running", created=created,
        )
        self._insert_op(
            "op-other-new", "generate-artifact-sbom", "running",
            target=OTHER_ID, created="2026-01-01T00:00:09+00:00",
        )
        long_id = "op-" + "f" * 64
        self._insert_op(
            long_id, "scan-artifact-vulnerabilities", "queued",
            created="2026-01-01T00:00:02+00:00",
        )
        detail = _detail()
        before_detail = copy.deepcopy(detail)
        before_changes = self.conn.total_changes
        spy = _Spy(self.conn)
        result = project_actions(spy, detail, _cfg())
        self.assertEqual(len(spy.calls), 1)
        sql, params = spy.calls[0]
        self.assertEqual(params, (ARTIFACT_ID, *ACTIONS))
        self.assertEqual(sql.count("?"), 5)
        self.assertIn("LIMIT 4", sql)
        self.assertEqual(self.conn.total_changes, before_changes)
        self.assertEqual(detail, before_detail)
        self._assert_projection(
            result,
            ("operation_already_active", "operation_already_active",
             "up_to_date", "up_to_date"),
            (False, False, False, False),
        )
        self.assertEqual(
            result["items"][0]["inFlight"],
            {"id": "op-g-zzz", "status": "running"},
        )
        self.assertEqual(
            result["items"][1]["inFlight"],
            {"id": long_id, "status": "queued"},
        )
        self.assertEqual(len(result["items"][1]["inFlight"]["id"]), 67)

    def test_real_assessment_i1_and_legacy_isolation(self) -> None:
        self.conn.execute(
            "INSERT INTO applications (id, slug, display_name, created_at) "
            "VALUES ('app','app','app','2026-12-20T09:00:00+00:00')",
        )
        self.conn.execute(
            "INSERT INTO artifacts (id, application_id, repository_uri, "
            "digest_algorithm, digest_hex, artifact_kind) "
            "VALUES (?, 'app', ?, 'sha256', ?, 'image')",
            (ARTIFACT_ID, REPOSITORY, DIGEST_HEX),
        )
        self.conn.execute(
            "INSERT INTO operations (id, operation_type, target_kind, "
            "target_uri, target_id, request_json, requested_by, "
            "idempotency_key, status, created_at, queued_at, updated_at) "
            "VALUES ('op-scope','sync-repository-selection','ociRepository',"
            "?, ?, '{}','test','scope-key','succeeded',"
            "'2026-12-20T09:00:00+00:00','2026-12-20T09:00:00+00:00',"
            "'2026-12-20T09:00:00+00:00')",
            (REPOSITORY, ARTIFACT_ID),
        )
        self.conn.execute(
            "INSERT INTO scope_repositories (repository_uri, adapter_id, "
            "application, managed_at, source_operation_id, status) "
            "VALUES (?, 'oci.default', 'app', "
            "'2026-12-20T09:00:00+00:00', 'op-scope', 'active')",
            (REPOSITORY,),
        )
        long_id = "op-" + "e" * 64
        self._insert_op(long_id, "generate-artifact-sbom", "running")
        self._insert_op("op-legacy-real-1", "verify-artifact", "running")
        self.conn.commit()
        store = ObjectStore(os.path.join(self.tmp.name, "objects"))
        detail = assessment.assess(
            self.db_path, store, ARTIFACT_ID, EVALUATED_AT, basis=BASIS,
        )
        self.assertEqual(detail["scope"]["status"], "active")
        before = copy.deepcopy(detail)
        result = project_actions(
            self.conn, detail, _cfg(allowed=ACTIONS + ("verify-artifact",)),
        )
        self.assertEqual(detail, before)
        self._assert_projection(
            result,
            ("operation_already_active", "evidence_missing",
             "incomplete_crl_observation_evidence", "upstream_not_configured"),
            (True, True, False, False),
        )
        self.assertEqual(
            result["items"][0]["inFlight"],
            {"id": long_id, "status": "running"},
        )

    def test_real_assessment_origin_classes_joint_regression(self) -> None:
        self._ensure_artifact(ARTIFACT_ID)
        self.conn.execute(
            "INSERT INTO operations (id, operation_type, target_kind, "
            "target_uri, target_id, request_json, requested_by, "
            "idempotency_key, status, created_at, queued_at, updated_at) "
            "VALUES ('op-scope','sync-repository-selection','ociRepository',"
            "?, ?, '{}','test','scope-key','succeeded',"
            "'2026-12-20T09:00:00+00:00','2026-12-20T09:00:00+00:00',"
            "'2026-12-20T09:00:00+00:00')",
            (REPOSITORY, ARTIFACT_ID),
        )
        self.conn.execute(
            "INSERT INTO scope_repositories (repository_uri, adapter_id, "
            "application, managed_at, source_operation_id, status) "
            "VALUES (?, 'oci.default', 'test-app', "
            "'2026-12-20T09:00:00+00:00', 'op-scope', 'active')",
            (REPOSITORY,),
        )
        self.conn.commit()
        store = ObjectStore(os.path.join(self.tmp.name, "objects"))
        config = _cfg()
        config.trusted_upstreams = (REPOSITORY,)

        def observe(origin_class: str, verification: str = "not_applicable"):
            self.conn.execute(
                "DELETE FROM artifact_origins WHERE artifact_id = ?",
                (ARTIFACT_ID,),
            )
            self.conn.execute(
                "INSERT INTO artifact_origins (id, artifact_id, origin_class, "
                "origin_reference_json, origin_verification_status, observed_at) "
                "VALUES (?, ?, ?, '{}', ?, ?)",
                ("origin-" + origin_class, ARTIFACT_ID, origin_class,
                 verification, "2026-12-20T09:00:00+00:00"),
            )
            self.conn.commit()
            detail = assessment.assess(
                self.db_path, store, ARTIFACT_ID, EVALUATED_AT,
                basis=BASIS,
                upstream_configured=bool(config.trusted_upstreams),
                selector_matches=REPOSITORY in config.trusted_upstreams,
            )
            result = project_actions(self.conn, detail, config)
            return detail["gaps"]["upstream"], result["items"][3]

        for origin_class in (
            "platform-built", "vendor-signed",
            "external-imported", "manual-imported",
        ):
            with self.subTest(origin_class=origin_class):
                gap, item = observe(origin_class)
                self.assertEqual(
                    (gap["status"], gap["reason"]),
                    ("not_applicable", "protected_source"),
                )
                self.assertEqual(
                    (item["fillable"], item["qualified"],
                     item["suggested"], item["cause"]),
                    (False, False, False, "upstream_not_applicable"),
                )
                self.assertIsNone(item["inFlight"])

        gap, item = observe("unknown-local")
        self.assertEqual(
            (gap["status"], gap["reason"]), ("missing", "unknown_local"),
        )
        self.assertEqual(
            (item["fillable"], item["qualified"],
             item["suggested"], item["cause"]),
            (True, True, True, "evidence_missing"),
        )
        for verification, expected, cause in (
            ("verified", "verified", "up_to_date"),
            ("rejected", "rejected", "evidence_missing"),
            ("execution_error", "execution_error", "evidence_missing"),
            ("not_verified", "missing", "evidence_missing"),
        ):
            with self.subTest(verification=verification):
                gap, item = observe("upstream-mirrored", verification)
                self.assertEqual(gap["status"], expected)
                self.assertEqual(item["cause"], cause)

        config.trusted_upstreams = ()
        gap, item = observe("external-imported")
        self.assertEqual(
            (gap["status"], gap["reason"]),
            ("not_applicable", "not_configured"),
        )
        self.assertEqual(item["cause"], "upstream_not_configured")
        config.trusted_upstreams = ("oci://other.invalid/team/repo",)
        gap, item = observe("external-imported")
        self.assertEqual(
            (gap["status"], gap["reason"]),
            ("not_applicable", "no_allowed_selector"),
        )
        self.assertEqual(item["cause"], "upstream_target_not_allowed")

    def test_errors_secrecy_and_no_legacy_import(self) -> None:
        detail = _detail(extra={"secret": CANARY})
        before = copy.deepcopy(detail)
        before_changes = self.conn.total_changes
        result = project_actions(self.conn, detail, _cfg(canary=CANARY))
        self.assertEqual(detail, before)
        self.assertEqual(self.conn.total_changes, before_changes)
        self.assertNotIn(CANARY, json.dumps(result, sort_keys=True))
        self._assert_projection(result, ("up_to_date",) * 4, (False,) * 4)
        with self.assertRaises(AssessmentError) as caught:
            project_actions(_BadConn(), _detail(), _cfg())
        self.assertEqual(caught.exception.code, "assessment_unavailable")
        self.assertNotIn(CANARY, str(caught.exception))
        bad = _detail()
        bad.pop("gaps")
        with self.assertRaises(AssessmentError) as caught_invalid:
            project_actions(self.conn, bad, _cfg())
        self.assertEqual(
            caught_invalid.exception.code, "invalid_assessment_projection",
        )
        source = Path(action_module.__file__).read_text(encoding="utf-8")
        self.assertNotIn("operation_eligibility", source)


if __name__ == "__main__":
    unittest.main()
