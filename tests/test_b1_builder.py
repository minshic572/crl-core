import ast
import copy
import io
import json
import os
import socket
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest import mock
from tests import b1_builder as bb, b1_contract as bc, b1_vectors as bv


def _shape(value):
    if isinstance(value, dict):
        return {key: _shape(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_shape(value[0])] if value else []
    return None


class BuilderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = bb.load_rows()
        cls.full = next(row for row in cls.rows if bb._is_full(row["input"]))
        cls.rec = bb.derive_full(cls.full["input"], cls.full["id"])

    def test_full_detail_shape_schema_and_expected(self):
        self.assertFalse(bc.validate_instance(bb.schema(), self.rec))
        self.assertEqual(self.rec["repositoryUri"], self.full["input"]["repositoryUri"])
        for key, expected in self.full["expected"].items():
            self.assertEqual(bb.fact(key, self.rec, self.full["input"]), expected, key)
        example = json.loads((bb.ASSET_DIR / "example.json").read_text("utf-8"))
        self.assertEqual(_shape(self.rec), _shape(example))
        self.assertNotEqual(self.rec["artifactId"], example["artifactId"])

    def test_all_checks_and_zero_outbound(self):
        with mock.patch.object(
            socket, "socket", side_effect=AssertionError("outbound")
        ), mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("outbound")
        ), mock.patch.object(
            socket, "getaddrinfo", side_effect=AssertionError("outbound")
        ):
            self.assertEqual(bb.check_all(self.rows), [])
        self.assertEqual(bb.canonical_sha256(self.rows), bv.VECTORS_SHA256)

    def test_legacy_golden_readonly_hash_and_negative_control(self):
        source = bb.ROOT / "tests" / "fixtures" / "per_evidence_read_model_golden.json"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fixture = root / "tests" / "fixtures" / source.name
            fixture.parent.mkdir(parents=True)
            fixture.write_bytes(source.read_bytes())
            with mock.patch.object(bb, "ROOT", root):
                self.assertEqual(bb.check_all(self.rows), [])
                raw = bytearray(fixture.read_bytes())
                raw.append(32)
                fixture.write_bytes(bytes(raw))
                self.assertEqual(bb.check_all(self.rows), ["legacy_golden:sha256"])
                fixture.unlink()
                self.assertEqual(bb.check_all(self.rows), ["legacy_golden:unreadable"])

    def test_expected_and_schema_detection(self):
        bad = copy.deepcopy(self.rows)
        row = next(item for item in bad if item["id"] == self.full["id"])
        key = sorted(row["expected"])[0]
        old = row["expected"][key]
        row["expected"][key] = "__mutated__" if old != "__mutated__" else "__other__"
        with mock.patch.object(
            bv, "check_vectors", lambda rows: None
        ), mock.patch.object(bv, "VECTORS_SHA256", bb.canonical_sha256(bad)):
            failures, _ = bb.build(bad)
        self.assertIn(f"expected_mismatch:{self.full['id']}:{key}", failures)
        bad_rec = dict(self.rec)
        bad_rec["artifactId"] = "not-an-artifact"
        with mock.patch.object(bb, "derive_full", return_value=bad_rec):
            failures, _ = bb.build(self.rows)
        self.assertTrue(
            any(item.startswith("schema:" + self.full["id"] + ":") for item in failures)
        )
        with mock.patch.object(
            bb, "derive_full", return_value=bad_rec
        ), mock.patch.object(bc, "validate_instance", return_value=[]):
            failures, _ = bb.build(self.rows)
        self.assertFalse(any(item.startswith("schema:") for item in failures))

    def test_golden_ordering_source_and_tamper(self):
        first = copy.deepcopy(self.full)
        second = copy.deepcopy(self.full)
        second["id"] = first["id"] + "-SECOND"
        second["source"] = "synthetic"
        rows = [second, first]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "golden.json"
            path.write_bytes(bb.golden_bytes(rows))
            self.assertEqual(bb.verify_golden(path, rows), [])
            doc = json.loads(path.read_text("utf-8"))
            doc["scenarios"] = list(reversed(doc["scenarios"]))
            doc["sha256"] = bb.canonical_sha256(doc["scenarios"])
            path.write_bytes(bb.canonical_json(doc) + b"\n")
            self.assertEqual(bb.verify_golden(path, rows), ["golden:scenarios"])
            path.write_bytes(bb.golden_bytes(rows))
            raw = bytearray(path.read_bytes())
            raw.append(32)
            path.write_bytes(bytes(raw))
            self.assertEqual(bb.verify_golden(path, rows), ["golden:bytes"])
            path.write_bytes(bb.golden_bytes(rows))
            alt = copy.deepcopy(rows)
            alt[1]["source"] = "replaced"
            self.assertEqual(bb.verify_golden(path, alt), ["golden:source_sha256"])

    def test_hashseed_subprocess_byte_identity(self):
        with tempfile.TemporaryDirectory() as tmp:
            outs = [Path(tmp) / "a", Path(tmp) / "b"]
            cache = Path(tmp) / "pycache"
            for seed, out in (("1", outs[0]), ("98765", outs[1])):
                env = {
                    **os.environ,
                    "PYTHONHASHSEED": seed,
                    "PYTHONDONTWRITEBYTECODE": "1",
                    "PYTHONPYCACHEPREFIX": str(cache),
                }
                proc = subprocess.run(
                    [
                        sys.executable,
                        "-B",
                        "-m",
                        "tests.b1_builder",
                        "--emit",
                        str(out),
                    ],
                    cwd=bb.ROOT,
                    env=env,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertFalse(cache.exists())
            left = sorted(
                str(path.relative_to(outs[0]))
                for path in outs[0].rglob("*")
                if path.is_file()
            )
            right = sorted(
                str(path.relative_to(outs[1]))
                for path in outs[1].rglob("*")
                if path.is_file()
            )
            self.assertTrue(left)
            self.assertEqual(left, right)
            self.assertFalse(
                any(
                    path.name == "__pycache__" or path.suffix == ".pyc"
                    for out in outs
                    for path in out.rglob("*")
                )
            )
            for rel in left:
                self.assertEqual(
                    (outs[0] / rel).read_bytes(), (outs[1] / rel).read_bytes(), rel
                )

    def test_get_head_cli_and_no_dynamic_product_truth(self):
        for method in ("GET", "HEAD"):
            self.assertTrue(bb.http_method_allowed(method))
        for method in ("POST", "PUT", "PATCH", "DELETE", "OPTIONS", "get", ""):
            self.assertFalse(bb.http_method_allowed(method))
        for status in (200, 404):
            get_status, get_body = bb.http_read_response("GET", status, b"detail")
            head_status, head_body = bb.http_read_response("HEAD", status, b"detail")
            self.assertEqual(get_status, head_status)
            self.assertEqual(get_body, b"detail")
            self.assertIsNone(head_body)
        with self.assertRaises(ValueError):
            bb.http_read_response("POST", 200, b"detail")
        tree = ast.parse(Path(bb.__file__).read_text("utf-8"))
        modules = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                modules.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                modules.add((node.module or "").split(".")[0])
        self.assertLessEqual(
            modules, {"__future__", "hashlib", "json", "re", "sys", "pathlib", "tests"}
        )
        err = io.StringIO()
        with mock.patch.object(
            bb, "check_all", return_value=["vectors:sha256"]
        ), redirect_stderr(err):
            self.assertEqual(bb.main([]), 1)
        self.assertEqual(err.getvalue().splitlines(), ["vectors:sha256"])
        err = io.StringIO()
        with redirect_stderr(err):
            self.assertEqual(bb.main(["--bogus"]), 2)
        self.assertEqual(err.getvalue().splitlines(), ["builder:usage"])

    def test_cli_full_mutations_attribution_no_echo_zero_write(self):
        original = bb.derive_full

        def repo_bad(value):
            mutation = copy.deepcopy(value)
            mutation["repositoryUri"] = "oci://registry.example.test/team-b/demo"
            return mutation

        def member_bad(value):
            mutation = copy.deepcopy(value)
            mutation["members"]["items"][0]["status"] = "unknown"
            return mutation

        def member_count_bad(value):
            mutation = copy.deepcopy(value)
            mutation["members"]["verifiedCount"] = 1
            return mutation

        def member_partial_bad(value):
            mutation = copy.deepcopy(value)
            mutation["members"]["memberCount"] = 5
            mutation["members"]["returnMode"] = "bounded_single_response"
            return mutation

        def evidence_bad(value):
            mutation = copy.deepcopy(value)
            mutation["evidence"]["items"][0]["status"] = "unknown"
            return mutation

        def evidence_count_bad(value):
            mutation = copy.deepcopy(value)
            mutation["evidence"]["verifiedCount"] = 1
            return mutation

        def artifact_bad(value):
            mutation = copy.deepcopy(value)
            mutation["artifactId"] = "bad"
            return mutation

        def canary_bad(value):
            mutation = copy.deepcopy(value)
            mutation["members"]["items"][0]["attemptId"] = "att-canary-test"
            return mutation

        rid = self.full["id"]
        cases = [
            (
                repo_bad,
                [f"integrity:{rid}:identity.repositoryUri"],
                ("team-b",),
                ("security:", f"integrity:{rid}:members.", f"integrity:{rid}:evidence."),
            ),
            (
                member_bad,
                [f"integrity:{rid}:members.verified"],
                ("unknown",),
                ("security:", f"integrity:{rid}:identity.", f"integrity:{rid}:evidence."),
            ),
            (
                member_count_bad,
                [f"integrity:{rid}:members.verifiedCount"],
                (),
                ("security:", f"integrity:{rid}:identity.", f"integrity:{rid}:evidence."),
            ),
            (
                member_partial_bad,
                [f"integrity:{rid}:members.count"],
                (),
                ("security:", f"integrity:{rid}:identity.", f"integrity:{rid}:evidence."),
            ),
            (
                evidence_bad,
                [f"integrity:{rid}:evidence.verified", f"integrity:{rid}:evidence.counts"],
                ("unknown",),
                ("security:", f"integrity:{rid}:identity.", f"integrity:{rid}:members."),
            ),
            (
                evidence_count_bad,
                [f"integrity:{rid}:evidence.verifiedCount"],
                (),
                ("security:", f"integrity:{rid}:identity.", f"integrity:{rid}:members."),
            ),
            (
                artifact_bad,
                [
                    f"integrity:{rid}:identity.artifactId",
                    f"schema:{rid}:INSTANCE_PATTERN",
                ],
                (),
                ("security:",),
            ),
            (
                canary_bad,
                [f"security:{rid}:SECURITY_CANARY"],
                ("att-canary-test",),
                (f"integrity:{rid}:identity.", f"integrity:{rid}:members.", f"integrity:{rid}:evidence."),
            ),
        ]
        for mutate, expected, secrets, forbidden in cases:
            with self.subTest(expected=expected[0]), tempfile.TemporaryDirectory() as tmp:
                out = Path(tmp) / "emit"
                err = io.StringIO()

                def derived(inp, row_id, m=mutate):
                    value = original(inp, row_id)
                    return m(value) if row_id == rid else value

                with mock.patch.object(
                    bb, "derive_full", side_effect=derived
                ), redirect_stderr(err):
                    self.assertEqual(bb.main(["--emit", str(out)]), 1)
                lines = err.getvalue().splitlines()
                for code in expected:
                    self.assertIn(code, lines)
                for prefix in forbidden:
                    self.assertFalse(
                        any(line.startswith(prefix) for line in lines), lines
                    )
                for secret in secrets:
                    self.assertNotIn(secret, err.getvalue())
                self.assertFalse(out.exists())

    def test_public_security_categories_enter_main_validation(self):
        original = bb.derive_full
        rid = self.full["id"]
        cases = (
            (
                ["members", "items", 0, "attemptId"],
                "att-canary-test",
                f"security:{rid}:SECURITY_CANARY",
                "att-canary-test",
            ),
            (
                ["repositoryUri"],
                "oci://user:pass@registry.example.test/team-a/demo",
                f"security:{rid}:SECURITY_USERINFO",
                "user:pass",
            ),
            (
                ["members", "items", 0, "attemptId"],
                "/var/lib/private/assessment",
                f"security:{rid}:SECURITY_INTERNAL_PATH",
                "/var/lib/private",
            ),
            (
                ["members", "items", 0, "attemptId"],
                "Bearer abcdefghijk",
                f"security:{rid}:SECURITY_AUTHORIZATION",
                "abcdefghijk",
            ),
        )
        for path, value, expected, secret in cases:
            with self.subTest(expected=expected), tempfile.TemporaryDirectory() as tmp:
                out = Path(tmp) / "emit"
                err = io.StringIO()

                def derived(inp, row_id, p=path, v=value):
                    rec = copy.deepcopy(original(inp, row_id))
                    if row_id == rid:
                        target = rec
                        for part in p[:-1]:
                            target = target[part]
                        target[p[-1]] = v
                    return rec

                with mock.patch.object(
                    bb, "derive_full", side_effect=derived
                ), redirect_stderr(err):
                    self.assertEqual(bb.main(["--emit", str(out)]), 1)
                self.assertIn(expected, err.getvalue().splitlines())
                self.assertNotIn(secret, err.getvalue())
                self.assertFalse(out.exists())

    def test_emit_single_validated_batch_no_regeneration(self):
        original = bb.derive_full
        seen = {}

        def derived(inp, rid):
            seen[rid] = seen.get(rid, 0) + 1
            value = original(inp, rid)
            if seen[rid] > 1:
                value["artifactId"] = "not-an-artifact"
            return value

        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "emit"
            with mock.patch.object(bb, "derive_full", side_effect=derived):
                self.assertEqual(bb.main(["--emit", str(out)]), 0)
            self.assertTrue(seen)
            self.assertTrue(all(count == 1 for count in seen.values()))
            safe = "".join(
                ch if ch.isalnum() or ch in "._-" else "_" for ch in self.full["id"]
            )
            detail = json.loads((out / "details" / (safe + ".json")).read_text("utf-8"))
            self.assertEqual(detail, self.rec)

    def test_emit_supplied_details_validated_without_regeneration_no_partial_write(self):
        rid = self.full["id"]

        def mutated(path, value):
            rec = copy.deepcopy(self.rec)
            target = rec
            for part in path[:-1]:
                target = target[part]
            target[path[-1]] = value
            return rec

        mutations = (
            (
                "canary",
                mutated(["members", "items", 0, "attemptId"], "att-canary-test"),
                [f"security:{rid}:SECURITY_CANARY"],
            ),
            (
                "repo",
                mutated(
                    ["repositoryUri"], "oci://registry.example.test/team-b/demo"
                ),
                [f"integrity:{rid}:identity.repositoryUri"],
            ),
            (
                "member_partial",
                mutated(["members", "memberCount"], 5),
                [f"integrity:{rid}:members.count"],
            ),
            (
                "member_partial_return_mode",
                mutated(
                    ["members", "memberCount"], 5
                ),
                [f"integrity:{rid}:members.count"],
            ),
            (
                "evidence_status",
                mutated(["evidence", "items", 0, "status"], "unknown"),
                [
                    f"integrity:{rid}:evidence.verified",
                    f"integrity:{rid}:evidence.counts",
                ],
            ),
        )
        for name, rec, expected in mutations:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp:
                if name == "member_partial_return_mode":
                    rec["members"]["returnMode"] = "bounded_single_response"
                out = Path(tmp) / "emit"
                with mock.patch.object(
                    bb, "derive_full", side_effect=AssertionError("must_not_regenerate")
                ):
                    failures = bb.emit(out, self.rows, {rid: rec})
                self.assertTrue(failures)
                for code in expected:
                    self.assertIn(code, failures)
                self.assertFalse(out.exists())

        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "emit"
            with mock.patch.object(
                bb, "derive_full", side_effect=AssertionError("must_not_regenerate")
            ):
                failures = bb.emit(out, self.rows, {})
            self.assertIn(f"details:{rid}:missing", failures)
            self.assertFalse(out.exists())
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "emit"
            with mock.patch.object(
                bb, "derive_full", side_effect=AssertionError("must_not_regenerate")
            ):
                failures = bb.emit(out, self.rows, {rid: self.rec, "V-B1-EXTRA": self.rec})
            self.assertIn("details:V-B1-EXTRA:unexpected", failures)
            self.assertFalse(out.exists())

    def test_evidence_and_member_full_sets_attributed_independently(self):
        rid = self.full["id"]
        original = bb.derive_full

        def derived_for(path, value):
            def mutate(inp, row_id):
                rec = original(inp, row_id)
                if row_id == rid:
                    target = rec
                    for part in path[:-1]:
                        target = target[part]
                    target[path[-1]] = value
                return rec

            return mutate

        cases = (
            (
                ["evidence", "items", 0, "status"],
                "unknown",
                [
                    f"integrity:{rid}:evidence.verified",
                    f"integrity:{rid}:evidence.counts",
                ],
                (
                    f"integrity:{rid}:members.verified",
                    f"integrity:{rid}:members.verifiedCount",
                    "security:",
                ),
            ),
            (
                ["members", "items", 0, "status"],
                "unknown",
                [
                    f"integrity:{rid}:members.verified",
                    f"integrity:{rid}:members.verifiedCount",
                ],
                (
                    f"integrity:{rid}:evidence.verified",
                    f"integrity:{rid}:evidence.counts",
                    "security:",
                ),
            ),
            (
                ["members", "verifiedCount"],
                1,
                [f"integrity:{rid}:members.verifiedCount"],
                (
                    f"integrity:{rid}:evidence.verified",
                    f"integrity:{rid}:evidence.counts",
                    "security:",
                ),
            ),
            (
                ["evidence", "verifiedCount"],
                1,
                [f"integrity:{rid}:evidence.verifiedCount"],
                (
                    f"integrity:{rid}:members.verified",
                    f"integrity:{rid}:members.verifiedCount",
                    "security:",
                ),
            ),
        )
        for path, value, expected, forbidden in cases:
            with self.subTest(path=path, value=value), mock.patch.object(
                bb, "derive_full", side_effect=derived_for(path, value)
            ):
                failures, _ = bb.build(self.rows)
            for code in expected:
                self.assertIn(code, failures)
            for prefix in forbidden:
                self.assertFalse(
                    any(item.startswith(prefix) for item in failures), failures
                )

    def test_pagination_boundary_declaration_readme_and_negative_control(self):
        contract = json.loads((bb.ASSET_DIR / "contract.json").read_text("utf-8"))
        decl = contract.get("paginationBoundary")
        self.assertEqual(decl.get("version"), 1)
        self.assertEqual(decl.get("issuedBy"), "server")
        self.assertIs(decl.get("clientConstructsTokens"), False)
        self.assertEqual(decl.get("bindings"), ["artifactId", "collection", "context"])
        self.assertEqual(
            decl.get("stableErrors"),
            [
                "invalid_cursor",
                "tampered",
                "cross_artifact",
                "context_mismatch",
                "collection_mismatch",
                "expired",
                "out_of_range",
            ],
        )
        self.assertEqual(
            decl.get("ordering"), {"deterministic": True, "tieBreaker": "id"}
        )
        self.assertEqual(
            decl.get("members"),
            {
                "boundedSingleResponse": True,
                "allMembersReturned": True,
                "partialMembersRejected": True,
                "truncatedMembersRejected": True,
            },
        )
        self.assertEqual(decl.get("independentFrom"), ["evidencePagination"])
        self.assertIs(decl.get("freezesW3Parameters"), False)
        self.assertNotIn("limit", decl)
        self.assertNotIn("offset", decl)
        self.assertNotIn("cursor", decl)
        readme = (bb.ASSET_DIR / "README.md").read_text("utf-8")
        for token in (
            "服务端签发",
            "客户端不构造",
            "artifactId",
            "collection",
            "context",
            "篡改",
            "失效",
            "过期",
            "上下文不匹配",
            "集合不匹配",
            "跨 Artifact",
            "越界",
            "确定性排序",
            "稳定 ID",
            "逻辑计数",
            "可见计数",
            "截断标志",
            "evidence",
            "members",
            "全量保留",
            "一次有界",
            "partial members",
            "截断成员",
            "分页解耦",
            "不冻结 W3",
        ):
            self.assertIn(token, readme)
        bad = copy.deepcopy(contract)
        bad["paginationBoundary"]["members"]["partialMembersRejected"] = False
        failures = bc.check_contract_contents(
            bb.schema(),
            json.loads((bb.ASSET_DIR / "example.json").read_text("utf-8")),
            json.loads((bb.ASSET_DIR / "error.json").read_text("utf-8")),
            bad,
        )
        self.assertIn("CONTRACT_PAGINATION_MEMBERS_INVALID", {item["code"] for item in failures})

    def test_j9_evidence_pagination_is_independent_of_full_members(self):
        row = next(
            item
            for item in self.rows
            if item["id"] == "V-B1-J9-PAGE-TRUNCATION-COUNTS-INDEPENDENT"
        )
        inp, expected = row["input"], row["expected"]
        self.assertEqual(inp.get("paginationCollection"), "evidence")
        self.assertEqual(
            (inp.get("evidenceCount"), inp.get("visibleEvidence")),
            (5, 2),
        )
        self.assertIs(inp.get("evidenceTruncated"), True)
        self.assertEqual(
            (
                inp.get("memberCount"),
                inp.get("verifiedMemberCount"),
                inp.get("visibleMembers"),
            ),
            (2, 2, 2),
        )
        self.assertIs(inp.get("membersTruncated"), False)
        self.assertEqual(expected.get("pagination.collection"), "evidence")
        self.assertEqual(expected.get("pagination.logicalCount"), 5)
        self.assertEqual(expected.get("pagination.visibleCount"), 2)
        self.assertIs(expected.get("pagination.truncated"), True)
        self.assertGreater(
            expected["pagination.logicalCount"], expected["pagination.visibleCount"]
        )
        self.assertEqual(expected.get("members.memberCount"), 2)
        self.assertEqual(expected.get("members.visibleCount"), 2)
        self.assertEqual(expected.get("members.verifiedCount"), 2)
        self.assertIs(expected.get("members.truncated"), False)
        self.assertEqual(
            expected["members.visibleCount"], expected["members.memberCount"]
        )
        self.assertEqual(expected.get("members.returnMode"), "bounded_single_response")
        for value in (inp, expected):
            self.assertFalse(
                any(
                    key.lower() in ("limit", "offset", "cursor", "cursortoken")
                    for key in value
                )
            )


if __name__ == "__main__":
    unittest.main()
