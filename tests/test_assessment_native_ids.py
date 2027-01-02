from __future__ import annotations

import copy
import json
import unittest
from pathlib import Path
from typing import Any

from crl.assessment import facts
from crl.shared import stable_id

from tests import b1_contract
from tests import test_assessment_core as core
from tests import test_assessment_sources as sources
from tests.contracts import test_artifact_assessment_b2_contract as b2

_HEX64 = "0123456789abcdef" * 4


def _schema() -> dict:
    root = Path(__file__).resolve().parents[1]
    path = root / "docs/contracts/artifact-assessment/detail.schema.json"
    return json.loads(path.read_text(encoding="utf-8"))


def _error_document() -> dict:
    root = Path(__file__).resolve().parents[1]
    path = root / "docs/contracts/artifact-assessment/error.json"
    return json.loads(path.read_text(encoding="utf-8"))


def _bad_ids(prefix: str, other: str) -> list[str]:
    return [
        prefix + _HEX64[:62],
        prefix + _HEX64[:63],
        prefix + _HEX64 + "0",
        other + _HEX64,
        prefix.upper() + _HEX64,
        prefix + _HEX64.upper(),
        prefix + "g" * 64,
        prefix + _HEX64[:60] + "\n",
        prefix + _HEX64 + "\n",
        "a" * 65,
        "a" * 66,
        "a" * 67,
    ]


class AssessmentNativeIdTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.schema = _schema()
        if not hasattr(b2.B2ContractTests, "reg"):
            b2.B2ContractTests.setUpClass()
        cls.b2_cls = b2.B2ContractTests

    def setUp(self) -> None:
        self.helper = sources.AssessmentSourceTests(methodName="runTest")
        self.helper.setUp()
        self.addCleanup(self.helper.doCleanups)
        self.conn = self.helper.conn
        self.store = self.helper.store

    def _b2_errors(self, instance: object) -> list[str]:
        contract = type(self).b2_cls
        return b2.schema_errors(
            instance, contract.detail_schema, contract.reg,
            root=contract.detail_schema, fname=b2.DETAIL)

    def _assert_hits_field(
        self, errors: list[str] | list[dict[str, str]], field: str
    ) -> None:
        self.assertTrue(errors)
        paths = [
            error["path"] if isinstance(error, dict) else error
            for error in errors
        ]
        needle = f".{field}"
        self.assertTrue(
            any(
                f"{needle}:" in path
                or f"{needle}[" in path
                or path.endswith(needle)
                for path in paths
            ),
            f"expected an error on {field}, got {errors!r}",
        )

    def _assert_schemas(self, instance: object, valid: bool, field: str | None = None) -> None:
        b1_errors = b1_contract.validate_instance(self.schema, instance)
        b2_instance = copy.deepcopy(instance)
        if not isinstance(b2_instance, dict):
            self.fail("B2 detail instance must be an object")
        b2_instance["actions"] = copy.deepcopy(self.b2_cls.ex["detail"]["actions"])
        b2_errors = self._b2_errors(b2_instance)
        if valid:
            self.assertEqual(b1_errors, [])
            self.assertEqual(b2_errors, [])
        else:
            if field is None:
                self.fail("negative schema assertion requires the target field")
            self._assert_hits_field(b1_errors, field)
            self._assert_hits_field(b2_errors, field)

    def _set(self, base: dict, path: tuple[Any, ...], value: Any, wrap: bool = False) -> dict:
        obj = copy.deepcopy(base)
        node: Any = obj
        for key in path[:-1]:
            node = node[key]
        node[path[-1]] = [value] if wrap else value
        return obj

    def _short_instance(self) -> dict:
        self.helper._full_current()
        return self.helper._assess()

    def _failed_native_result(self) -> tuple[dict, str, str]:
        ev_id = stable_id("ev", "native-evidence")
        op_id = stable_id("op", "native-operation")
        sha, _ = core._seed_evidence(
            self.conn, self.store, ev_id, predicate=core.CDX,
            observed_at="2026-12-20T10:00:00+00:00")
        _raw, _manifest, set_digest = core._bundle([core._member(sha, core.CDX)])
        self.helper._attest(
            op_id, status="failed",
            result=self.helper._precise_result(
                "rejected", set_digest=set_digest, basis=core.BASIS))
        return self.helper._assess(basis=core.BASIS), ev_id, op_id

    def test_native_ev_op_ids_replay_and_validate(self) -> None:
        result, ev_id, op_id = self._failed_native_result()
        self.assertRegex(ev_id, r"^ev-[0-9a-f]{64}$")
        self.assertRegex(op_id, r"^op-[0-9a-f]{64}$")
        items = {item["evidenceId"]: item for item in result["evidence"]["items"]}
        self.assertIsNone(items[ev_id]["attemptId"])
        self.assertEqual(result["manifests"]["sbom"]["status"], "rejected")
        self.assertEqual(result["manifests"]["sbom"]["attemptId"], op_id)
        self.assertIn(ev_id, result["gaps"]["evidence"]["sbom"]["nonVerifiedRefs"])
        self._assert_schemas(result, True)

    def test_legacy_short_ids_remain_valid(self) -> None:
        result = self._short_instance()
        self.assertIn("evd-sbom-0001", [item["evidenceId"] for item in result["evidence"]["items"]])
        self.assertEqual(result["manifests"]["vuln"]["attemptId"], "att-vuln-0001")
        self._assert_schemas(result, True)

    def test_native_evidence_id_fields(self) -> None:
        base = self._short_instance()
        targets = (
            (("evidence", "items", 0, "evidenceId"), False),
            (("members", "items", 0, "evidenceId"), False),
            (("gaps", "evidence", "sbom", "nonVerifiedRefs"), True),
        )
        for path, wrap in targets:
            for value in ("ev-" + _HEX64, "abc", "evd-old", "a" * 64):
                self._assert_schemas(self._set(base, path, value, wrap), True)
            for value in _bad_ids("ev-", "op-"):
                self._assert_schemas(self._set(base, path, value, wrap), False, field=path[-1])

    def test_native_attempt_id_fields(self) -> None:
        base = self._short_instance()
        targets = (
            ("evidence", "items", 0, "attemptId"),
            ("members", "items", 0, "attemptId"),
            ("manifests", "vuln", "attemptId"),
        )
        for path in targets:
            for value in ("op-" + _HEX64, "abc", "att-old", "a" * 64, None):
                self._assert_schemas(self._set(base, path, value), True)
            for value in _bad_ids("op-", "ev-"):
                self._assert_schemas(self._set(base, path, value), False, field=path[-1])

    def test_production_facts_id_predicates_matrix(self) -> None:
        cases = (
            ("abc", True, True),
            ("evd-old", True, True),
            ("att-old", True, True),
            ("a" * 64, True, True),
            ("ev-" + _HEX64, True, False),
            ("op-" + _HEX64, False, True),
            ("ev-" + _HEX64[:63], False, False),
            ("op-" + _HEX64[:63], False, False),
            ("ev-" + _HEX64.upper(), False, False),
            ("op-" + _HEX64.upper(), False, False),
            ("ev-" + "g" * 64, False, False),
            ("op-" + "g" * 64, False, False),
            ("ev-" + _HEX64 + "0", False, False),
            ("op-" + _HEX64 + "0", False, False),
            ("ev-" + _HEX64 + "\n", False, False),
            ("op-" + _HEX64 + "\n", False, False),
            ("ev-" + _HEX64[:60] + "\n", False, False),
            ("a" * 63 + "\n", False, False),
            ("a" * 65, False, False),
            ("ab", False, False),
            ("", False, False),
            (None, False, False),
            (123, False, False),
        )
        for value, evidence_ok, attempt_ok in cases:
            with self.subTest(value=value):
                self.assertIs(facts.is_evidence_id(value), evidence_ok)
                self.assertIs(facts.is_attempt_id(value), attempt_ok)

    def test_source_key_accepts_native_68_and_128_boundary(self) -> None:
        max_prefix = "a" + "b" * 31
        self.assertEqual(len(max_prefix), 32)
        native = "upstream-mirrored:uod-" + "a" * 64
        self.assertEqual(len(native.split(":", 1)[1]), 68)
        self.assertEqual(len(native), 86)
        accepted = (
            "unknown-local",
            native,
            "upstream:" + "u" * 68,
            "upstream:" + "u" * 128,
            max_prefix + ":" + "x" * 128,
        )
        rejected = (
            "upstream:" + "u" * 129,
            "upstream:" + "u" * 128 + "\n",
            "upstream-mirrored:uod-" + "a" * 125,
            max_prefix + ":" + "x" * 129,
            max_prefix + ":" + "x" * 128 + "\n",
            "upstream:",
            "",
            None,
            123,
        )
        for value in accepted:
            with self.subTest(value=value):
                self.assertTrue(facts.is_source_key(value))
        for value in rejected:
            with self.subTest(value=value):
                self.assertFalse(facts.is_source_key(value))

    def test_source_key_schema_accepts_68_and_128_rejects_129(self) -> None:
        base = self._short_instance()
        max_prefix = "a" + "b" * 31
        native = "upstream-mirrored:uod-" + "a" * 64

        def with_key(key: str) -> dict:
            return self._set(base, ("origins",), {
                "status": "missing", "groupCount": 1, "truncated": False,
                "items": [{
                    "key": key, "status": "missing",
                    "sourceCategories": ["upstream"], "ref": None,
                }],
            })

        for key in (
            "unknown-local", native, "upstream:" + "u" * 68,
            "upstream:" + "u" * 128, max_prefix + ":" + "x" * 128,
        ):
            with self.subTest(key=key):
                self._assert_schemas(with_key(key), True)
        for key in (
            "upstream:" + "u" * 129,
            "upstream:" + "u" * 128 + "\n",
            max_prefix + ":" + "x" * 129,
            max_prefix + ":" + "x" * 128 + "\n",
            "upstream-mirrored:uod-" + "a" * 125,
        ):
            with self.subTest(key=key):
                self._assert_schemas(with_key(key), False, field="key")
        source_key = _schema()["$defs"]["sourceKey"]
        self.assertEqual(source_key["maxLength"], 161)
        self.assertIn("{0,127}", source_key["pattern"])
        self.assertTrue(source_key["pattern"].endswith(r"(?![\s\S])"))

    def test_non_target_ids_keep_legacy_bounds(self) -> None:
        base = self._short_instance()
        origin = {
            "key": "unknown-local", "status": "missing",
            "sourceCategories": ["unknown_local"], "ref": "abc",
        }
        base = self._set(base, ("origins",), {
            "status": "missing", "groupCount": 1,
            "truncated": False, "items": [origin],
        })
        for path in (("legacy", "summaryRef"), ("origins", "items", 0, "ref")):
            for value in ("abc", "a" * 64):
                self._assert_schemas(self._set(base, path, value), True)
            for value in ("ev-" + _HEX64, "op-" + _HEX64, "a" * 65, "a" * 66, "a" * 67):
                self._assert_schemas(self._set(base, path, value), False, field=path[-1])
        error_schema = copy.deepcopy(b1_contract._error_envelope_schema(self.schema))
        self.assertIsInstance(error_schema, dict)
        error_schema["$defs"] = copy.deepcopy(self.schema["$defs"])
        error = _error_document()
        self.assertEqual(b1_contract.validate_instance(error_schema, error), [])
        for value in ("ev-" + _HEX64, "op-" + _HEX64, "a" * 65, "a" * 66, "a" * 67):
            changed = copy.deepcopy(error)
            changed["error"]["requestId"] = value
            self._assert_hits_field(
                b1_contract.validate_instance(error_schema, changed), "requestId")


if __name__ == "__main__":
    unittest.main()
