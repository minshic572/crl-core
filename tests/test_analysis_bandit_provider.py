"""Independent unit tests for bandit_provider (standard library only)."""

from __future__ import annotations

import copy
import json
import unittest
from unittest.mock import Mock, patch

from crl.analysis import bandit_provider as provider

analyze = provider.analyze

SECRET = "SECRET_VALUE_MUST_NOT_LEAK"


def report(metrics=("F1", "F2"), errors=(), results=()):
    return {
        "metrics": {
            "_totals": {"loc": 99},
            **{file_id: {"loc": 1} for file_id in metrics},
        },
        "errors": list(errors),
        "results": list(results),
    }


def issue(**overrides):
    data = {
        "filename": "F1",
        "test_id": "B110",
        "line_number": 12,
        "line_range": [12, 13],
        "issue_severity": "LOW",
        "issue_confidence": "HIGH",
        "code": SECRET,
        "issue_text": SECRET,
        "more_info": SECRET,
    }
    data.update(overrides)
    return data


def expected_hit(**overrides):
    hit = {
        "file": "F1",
        "ruleId": "B110",
        "severity": "LOW",
        "confidence": "HIGH",
        "startLine": 12,
        "endLine": 13,
    }
    hit.update(overrides)
    return hit


def reply(metrics=("F1", "F2"), errors=(), results=(), skipped=(), code=0):
    return code, report(metrics=metrics, errors=errors, results=results), tuple(skipped)


def expected(execution, *, files=None, findings=None, error=None):
    return {
        "execution": execution,
        "error": error,
        "files": files,
        "findings": findings,
    }


FAILED_INVALID_REPORT = expected("failed", error="invalid_report")


class BaseCase(unittest.TestCase):
    def run_analyze(self, ids, answer):
        runner = Mock(return_value=answer)
        before = copy.deepcopy(answer)
        actual = analyze(ids, run_bandit=runner)
        runner.assert_called_once_with(ids)
        self.assertEqual(answer, before, "runner reply was modified")
        self.assertEqual(
            set(actual),
            {"execution", "error", "files", "findings"},
            "unexpected output keys",
        )
        return actual

    def assert_invalid_input(self, ids):
        runner = Mock()
        actual = analyze(ids, run_bandit=runner)
        runner.assert_not_called()
        self.assertEqual(actual, expected("failed", error="invalid_input"))

    def assert_invalid_report(self, answer, ids=("F1", "F2")):
        actual = self.run_analyze(ids, answer)
        self.assertEqual(actual, FAILED_INVALID_REPORT)

    def assert_no_secret(self, value):
        dumped = json.dumps(value, sort_keys=True, ensure_ascii=False)
        self.assertNotIn(SECRET, dumped)
        self.assertNotIn("OMIT_", dumped)


class InputValidationTests(BaseCase):
    def test_empty_input_is_not_run_without_calling_runner(self):
        runner = Mock()
        actual = analyze((), run_bandit=runner)
        runner.assert_not_called()
        self.assertEqual(actual, expected("not_run", files={}, findings=None))
        self.assertEqual(set(actual), {"execution", "error", "files", "findings"})

    def test_non_tuple_inputs_are_invalid(self):
        for bad in (["F1"], "F1", None, {"F1"}, {"F1": 1}, iter(["F1"]), 1):
            with self.subTest(bad=bad):
                self.assert_invalid_input(bad)

    def test_malformed_file_ids_are_invalid(self):
        malformed = (
            "", "F", "F0", "F00", "F01", "f1", "G1", "F1 ", " F1", "F1\n",
            "F1\t", "../F1", "F-1", "F+1", "F１", "F1.0", "F1234567890",
            "F9999999999", 1, None, b"F1", True,
        )
        for bad in malformed:
            with self.subTest(bad=bad):
                self.assert_invalid_input((bad,))

    def test_duplicate_file_ids_are_invalid(self):
        for ids in (("F1", "F1"), ("F1", "F2", "F1"), ("F123456789", "F123456789")):
            with self.subTest(ids=ids):
                self.assert_invalid_input(ids)

    def test_valid_id_boundaries_are_accepted(self):
        ids = ("F1", "F9", "F10", "F123456789", "F999999999")
        actual = self.run_analyze(ids, reply(metrics=ids))
        self.assertEqual(
            actual,
            expected(
                "completed",
                files={file_id: "checked" for file_id in ids},
                findings=[],
            ),
        )

    def test_invalid_input_in_otherwise_valid_tuple_rejects_whole_call(self):
        self.assert_invalid_input(("F1", "F0", "F2"))
        self.assert_invalid_input(("F1", "F2", "F3", "F3"))

    def test_builtin_subclasses_are_rejected_as_invalid_input(self):
        class UnhashableId(str):
            __hash__ = None

        class StringSubclass(str):
            pass

        class TruthlessTuple(tuple):
            def __bool__(self):
                return False

        class TupleSubclass(tuple):
            pass

        cases = (
            ("unhashable-str", (UnhashableId("F1"),)),
            ("str-subclass", (StringSubclass("F1"),)),
            ("truthless-tuple", TruthlessTuple(("F1",))),
            ("tuple-subclass", TupleSubclass(("F1",))),
            ("empty-truthless-tuple", TruthlessTuple(())),
        )
        for name, ids in cases:
            with self.subTest(name=name):
                self.assert_invalid_input(ids)


class SuccessfulAnalysisTests(BaseCase):
    def test_clean_report(self):
        actual = self.run_analyze(("F1", "F2"), reply())
        self.assertEqual(
            actual,
            expected(
                "completed",
                files={"F1": "checked", "F2": "checked"},
                findings=[],
            ),
        )

    def test_partial_coverage_keeps_all_findings_and_file_order(self):
        ids = ("F3", "F1", "F2")
        answer = reply(
            metrics=("F1", "F2", "F3"),
            errors=({"filename": "F2", "reason": SECRET},),
            results=(issue(filename="F1"),),
            code=1,
        )
        actual = self.run_analyze(ids, answer)
        self.assertEqual(
            actual,
            expected(
                "completed",
                files={"F3": "checked", "F1": "checked", "F2": "error"},
                findings=[expected_hit()],
            ),
        )
        self.assertEqual(tuple(actual["files"]), ids)
        self.assert_no_secret(actual)

    def test_file_in_metrics_and_errors_is_error(self):
        answer = reply(
            metrics=("F1", "F2"),
            errors=({"filename": "F2"}, {"filename": "F2"}),
            results=(issue(),),
            code=1,
        )
        actual = self.run_analyze(("F1", "F2"), answer)
        self.assertEqual(
            actual,
            expected(
                "completed",
                files={"F1": "checked", "F2": "error"},
                findings=[expected_hit()],
            ),
        )

    def test_skipped_file_with_checked_file(self):
        answer = reply(metrics=("F1",), skipped=("F2",))
        actual = self.run_analyze(("F1", "F2"), answer)
        self.assertEqual(
            actual,
            expected(
                "completed",
                files={"F1": "checked", "F2": "skipped"},
                findings=[],
            ),
        )

    def test_mixed_checked_error_skipped(self):
        ids = ("F1", "F2", "F3")
        answer = reply(
            metrics=("F1",),
            errors=({"filename": "F2"},),
            skipped=("F3",),
        )
        actual = self.run_analyze(ids, answer)
        self.assertEqual(
            actual,
            expected(
                "completed",
                files={"F1": "checked", "F2": "error", "F3": "skipped"},
                findings=[],
            ),
        )

    def test_partial_coverage_without_findings_is_empty_array(self):
        answer = reply(metrics=("F1",), errors=({"filename": "F2"},))
        actual = self.run_analyze(("F1", "F2"), answer)
        self.assertEqual(
            actual,
            expected(
                "completed",
                files={"F1": "checked", "F2": "error"},
                findings=[],
            ),
        )

    def test_all_errors_has_null_findings(self):
        answer = reply(
            metrics=(),
            errors=({"filename": "F1"}, {"filename": "F2"}, {"filename": "F2"}),
        )
        actual = self.run_analyze(("F1", "F2"), answer)
        self.assertEqual(
            actual,
            expected(
                "completed",
                files={"F1": "error", "F2": "error"},
                findings=None,
            ),
        )

    def test_all_skipped_has_null_findings(self):
        answer = reply(metrics=(), skipped=("F1", "F2"))
        actual = self.run_analyze(("F1", "F2"), answer)
        self.assertEqual(
            actual,
            expected(
                "completed",
                files={"F1": "skipped", "F2": "skipped"},
                findings=None,
            ),
        )

    def test_metrics_do_not_override_errors(self):
        answer = reply(metrics=("F1", "F2"), errors=({"filename": "F1"}, {"filename": "F2"}))
        actual = self.run_analyze(("F1", "F2"), answer)
        self.assertEqual(
            actual,
            expected(
                "completed",
                files={"F1": "error", "F2": "error"},
                findings=None,
            ),
        )

    def test_totals_key_is_ignored(self):
        answer = reply(metrics=("F1",), skipped=("F2",))
        answer[1]["metrics"]["_totals"] = "ignored non-object"
        actual = self.run_analyze(("F1", "F2"), answer)
        self.assertEqual(
            actual,
            expected(
                "completed",
                files={"F1": "checked", "F2": "skipped"},
                findings=[],
            ),
        )

    def test_extra_top_level_and_item_fields_are_ignored(self):
        answer = reply(results=(issue(),), code=1)
        answer[1]["generated_at"] = SECRET
        answer[1]["errors"] = [{"filename": "F2", "reason": SECRET, "extra": SECRET}]
        actual = self.run_analyze(("F1", "F2"), answer)
        self.assertEqual(
            actual,
            expected(
                "completed",
                files={"F1": "checked", "F2": "error"},
                findings=[expected_hit()],
            ),
        )
        self.assert_no_secret(actual)


class FindingMappingTests(BaseCase):
    def test_all_severities_confidences_and_order_preserved(self):
        results = (
            issue(filename="F2", test_id="B000", issue_severity="UNDEFINED",
                  issue_confidence="LOW", line_number=1, line_range=[1]),
            issue(filename="F1", test_id="B999", issue_severity="MEDIUM",
                  issue_confidence="MEDIUM", line_number=5, line_range=[5, 9, 7]),
            issue(filename="F1", test_id="B101", issue_severity="HIGH",
                  issue_confidence="UNDEFINED", line_number=3, line_range=[]),
            issue(filename="F2", test_id="B110", issue_severity="LOW",
                  issue_confidence="HIGH", line_number=12),
        )
        del results[3]["line_range"]
        answer = reply(results=results, code=1)
        actual = self.run_analyze(("F1", "F2"), answer)
        self.assertEqual(
            actual,
            expected(
                "completed",
                files={"F1": "checked", "F2": "checked"},
                findings=[
                    expected_hit(file="F2", ruleId="B000", severity="UNDEFINED",
                                 confidence="LOW", startLine=1, endLine=1),
                    expected_hit(file="F1", ruleId="B999", severity="MEDIUM",
                                 confidence="MEDIUM", startLine=5, endLine=9),
                    expected_hit(file="F1", ruleId="B101", severity="HIGH",
                                 confidence="UNDEFINED", startLine=3, endLine=3),
                    expected_hit(file="F2", startLine=12, endLine=12),
                ],
            ),
        )
        self.assert_no_secret(actual)

    def test_duplicate_findings_are_not_deduplicated(self):
        answer = reply(results=(issue(), issue()), code=1)
        actual = self.run_analyze(("F1", "F2"), answer)
        self.assertEqual(actual["findings"], [expected_hit(), expected_hit()])

    def test_line_range_maximum_and_bounds(self):
        cases = (
            ([12], 12),
            ([12, 13], 13),
            ([20, 15, 18], 20),
            ([11, 12], 12),
            ([11, 5], 12),  # max < startLine -> invalid, handled below
        )
        for line_range, end_line in cases[:4]:
            with self.subTest(line_range=line_range):
                answer = reply(results=(issue(line_range=line_range),), code=1)
                actual = self.run_analyze(("F1", "F2"), answer)
                self.assertEqual(actual["findings"][0]["endLine"], end_line)

        answer = reply(results=(issue(line_range=cases[4][0]),), code=1)
        self.assert_invalid_report(answer)

    def test_line_range_equals_start_allowed(self):
        answer = reply(results=(issue(line_range=[12]),), code=1)
        actual = self.run_analyze(("F1", "F2"), answer)
        self.assertEqual(actual["findings"][0]["endLine"], 12)

    def test_missing_and_empty_line_range_use_start_line(self):
        missing = issue(line_number=7)
        del missing["line_range"]
        empty = issue(line_number=9, line_range=[])
        answer = reply(results=(missing, empty), code=1)
        actual = self.run_analyze(("F1", "F2"), answer)
        self.assertEqual(
            actual["findings"],
            [
                expected_hit(startLine=7, endLine=7),
                expected_hit(startLine=9, endLine=9),
            ],
        )

    def test_explicit_null_or_non_list_line_range_is_invalid(self):
        for bad in (None, 12, "12", (12, 13), {"end": 13}):
            with self.subTest(line_range=bad):
                self.assert_invalid_report(
                    reply(results=(issue(line_range=bad),), code=1)
                )

    def test_whitelist_output_has_no_extra_fields(self):
        answer = reply(results=(issue(),), code=1)
        actual = self.run_analyze(("F1", "F2"), answer)
        self.assertEqual(
            set(actual["findings"][0]),
            {"file", "ruleId", "severity", "confidence", "startLine", "endLine"},
        )
        self.assert_no_secret(actual)

    def test_invalid_rule_ids(self):
        for bad in ("B99", "B1100", "b110", "B11A", " B110", "B110\n", "B１１０",
                    "", None, 110, True, "B-110"):
            with self.subTest(bad=bad):
                self.assert_invalid_report(
                    reply(results=(issue(test_id=bad),), code=1)
                )

    def test_missing_rule_id(self):
        item = issue()
        del item["test_id"]
        self.assert_invalid_report(reply(results=(item,), code=1))

    def test_invalid_severity_and_confidence(self):
        for field in ("issue_severity", "issue_confidence"):
            for bad in ("INFO", "low", "HIGH ", "", None, 1, True, ["LOW"]):
                with self.subTest(field=field, bad=bad):
                    self.assert_invalid_report(
                        reply(results=(issue(**{field: bad}),), code=1)
                    )
            item = issue()
            del item[field]
            with self.subTest(field=field, missing=True):
                self.assert_invalid_report(reply(results=(item,), code=1))

    def test_invalid_line_numbers(self):
        for bad in (0, -1, True, False, 1.0, "12", None, [12]):
            with self.subTest(bad=bad):
                self.assert_invalid_report(
                    reply(results=(issue(line_number=bad),), code=1)
                )
        item = issue()
        del item["line_number"]
        self.assert_invalid_report(reply(results=(item,), code=1))

    def test_invalid_line_ranges(self):
        bad_ranges = (
            None, "12", 12, (12, 13), {"start": 12}, [0], [-1], [12, 0],
            [12, -1], [12, True], [12, False], [12, 12.0], [12, "13"],
            [12, None], [11], [11, 10],
        )
        for bad in bad_ranges:
            with self.subTest(line_range=bad):
                self.assert_invalid_report(
                    reply(results=(issue(line_range=bad),), code=1)
                )

    def test_invalid_result_containers_and_items(self):
        for results in (None, {}, "results", (issue(),), [None], ["x"], [[]]):
            with self.subTest(results=results):
                answer = reply()
                answer[1]["results"] = results
                self.assert_invalid_report(answer)

    def test_finding_requires_known_file(self):
        for filename in ("F3", "../F1", None, 1, "", ["F1"]):
            with self.subTest(filename=filename):
                self.assert_invalid_report(
                    reply(results=(issue(filename=filename),), code=1)
                )
        item = issue()
        del item["filename"]
        self.assert_invalid_report(reply(results=(item,), code=1))

    def test_finding_cannot_reference_error_or_skipped_file(self):
        self.assert_invalid_report(
            reply(errors=({"filename": "F1"},), results=(issue(filename="F1"),), code=1)
        )
        self.assert_invalid_report(
            reply(metrics=("F1",), skipped=("F2",), results=(issue(filename="F2"),), code=1)
        )

    def test_one_invalid_finding_invalidates_whole_report(self):
        good = issue()
        bad = issue(test_id="BAD")
        self.assert_invalid_report(reply(results=(good, bad), code=1))


class ReportValidationTests(BaseCase):
    def test_invalid_reply_structure(self):
        valid_report = report()
        for bad in (
            None,
            [],
            [0, valid_report, ()],
            (0, valid_report),
            (0, valid_report, (), "extra"),
            (0, None, ()),
            (0, [], ()),
            (0, {}, ()),
        ):
            with self.subTest(bad=bad):
                self.assert_invalid_report(bad)

    def test_missing_report_sections(self):
        for key in ("metrics", "errors", "results"):
            report_copy = report()
            del report_copy[key]
            with self.subTest(key=key):
                self.assert_invalid_report((0, report_copy, ()))

    def test_wrong_report_section_types(self):
        for key, bad in (("metrics", []), ("errors", {}), ("results", {})):
            report_copy = report()
            report_copy[key] = bad
            with self.subTest(key=key):
                self.assert_invalid_report((0, report_copy, ()))

    def test_metrics_entries_must_be_known_objects(self):
        for key, value in (("F1", "not-object"), ("F1", []), ("F1", None)):
            report_copy = report()
            report_copy["metrics"][key] = value
            with self.subTest(key=key, value=value):
                self.assert_invalid_report((0, report_copy, ()))

        report_copy = report()
        report_copy["metrics"]["F3"] = {}
        self.assert_invalid_report((0, report_copy, ()))

        report_copy = report()
        report_copy["metrics"][1] = {}
        self.assert_invalid_report((0, report_copy, ()))

    def test_missing_file_coverage_is_invalid(self):
        for metrics, errors, skipped in (
            (("F1",), (), ()),
            ((), (), ("F1",)),
            ((), ({"filename": "F1"},), ()),
        ):
            with self.subTest(metrics=metrics, errors=errors, skipped=skipped):
                self.assert_invalid_report(reply(metrics=metrics, errors=errors, skipped=skipped))

    def test_errors_items_are_validated(self):
        for errors in (
            ("F1",),
            (None,),
            ([],),
            ({},),
            ({"filename": None},),
            ({"filename": 1},),
            ({"filename": "F3"},),
            ({"filename": "F0"},),
        ):
            with self.subTest(errors=errors):
                answer = reply()
                answer[1]["errors"] = list(errors)
                self.assert_invalid_report(answer)

    def test_duplicate_errors_for_same_file_are_allowed(self):
        answer = reply(metrics=("F1",), errors=({"filename": "F2"}, {"filename": "F2"}))
        actual = self.run_analyze(("F1", "F2"), answer)
        self.assertEqual(actual["files"], {"F1": "checked", "F2": "error"})

    def test_skipped_ids_validation(self):
        for skipped in (["F2"], "F2", None, {"F2"}, (1,), ("F3",), ("F2", "F2"), ("F0",)):
            with self.subTest(skipped=skipped):
                answer = (0, report(metrics=("F1",)), skipped)
                self.assert_invalid_report(answer)

    def test_skipped_ids_must_be_tuple_even_when_empty(self):
        actual = self.run_analyze(("F1", "F2"), (0, report(), ()))
        self.assertEqual(
            actual,
            expected(
                "completed",
                files={"F1": "checked", "F2": "checked"},
                findings=[],
            ),
        )
        for skipped in ([], ["F1"], set()):
            with self.subTest(skipped=skipped):
                answer = (0, report(), skipped)
                self.assert_invalid_report(answer)

    def test_skipped_conflicts_are_invalid(self):
        self.assert_invalid_report(reply(metrics=("F1", "F2"), skipped=("F2",)))
        self.assert_invalid_report(
            reply(metrics=("F1",), errors=({"filename": "F2"},), skipped=("F2",))
        )

    def test_exit_code_consistency(self):
        self.assert_invalid_report(reply(results=(issue(),), code=0))
        self.assert_invalid_report(reply(results=(), code=1))
        self.assert_invalid_report(reply(metrics=(), errors=({"filename": "F1"}, {"filename": "F2"}), code=1))

        actual = self.run_analyze(("F1", "F2"), reply(results=(issue(),), code=1))
        self.assertEqual(actual["execution"], "completed")
        self.assertEqual(actual["findings"], [expected_hit()])

    def test_abnormal_exit_codes_are_tool_errors(self):
        for code in (2, 3, -1, 255, 10**100):
            with self.subTest(code=code):
                actual = self.run_analyze(("F1", "F2"), reply(code=code))
                self.assertEqual(actual, expected("failed", error="tool_error"))

    def test_non_integer_or_boolean_exit_codes_are_invalid_reports(self):
        for code in (True, False, 1.0, "0", "1", None, [0]):
            with self.subTest(code=code):
                self.assert_invalid_report((code, report(), ()))

    def test_exit_code_is_checked_before_report_details(self):
        actual = self.run_analyze(("F1", "F2"), (2, {}, ()))
        self.assertEqual(actual, expected("failed", error="tool_error"))

    def test_report_is_not_mutated_and_result_is_deterministic(self):
        ids = ("F2", "F1")
        answer = reply(
            metrics=("F1", "F2"),
            errors=({"filename": "F2"},),
            results=(issue(),),
            code=1,
        )
        snapshot = copy.deepcopy(answer)
        first = analyze(ids, run_bandit=Mock(return_value=answer))
        second = analyze(ids, run_bandit=Mock(return_value=answer))
        self.assertEqual(answer, snapshot)
        self.assertEqual(first, second)
        self.assertEqual(ids, ("F2", "F1"))


class ExceptionTests(BaseCase):
    def run_exception(self, exc, ids=("F1", "F2")):
        runner = Mock(side_effect=exc)
        actual = analyze(ids, run_bandit=runner)
        runner.assert_called_once_with(ids)
        self.assertEqual(set(actual), {"execution", "error", "files", "findings"})
        self.assert_no_secret(actual)
        self.assertNotIn("OMIT", json.dumps(actual))
        return actual

    def test_timeout_error(self):
        actual = self.run_exception(TimeoutError(f"{SECRET} OMIT_TIMEOUT"))
        self.assertEqual(actual, expected("failed", error="timeout"))

    def test_timeout_subclass(self):
        class CustomTimeout(TimeoutError):
            pass

        actual = self.run_exception(CustomTimeout(SECRET))
        self.assertEqual(actual, expected("failed", error="timeout"))

    def test_os_errors_are_tool_errors(self):
        for exc in (
            OSError(f"{SECRET} OMIT_PATH"),
            FileNotFoundError(SECRET),
            PermissionError(SECRET),
        ):
            with self.subTest(exc=type(exc).__name__):
                actual = self.run_exception(exc)
                self.assertEqual(actual, expected("failed", error="tool_error"))

    def test_value_error_is_invalid_report(self):
        actual = self.run_exception(ValueError(f"{SECRET} OMIT_REPORT"))
        self.assertEqual(actual, FAILED_INVALID_REPORT)

    def test_value_error_subclass_is_invalid_report(self):
        class BadJson(ValueError):
            pass

        actual = self.run_exception(BadJson(SECRET))
        self.assertEqual(actual, FAILED_INVALID_REPORT)

    def test_unexpected_exception_is_tool_error_without_leaking_message(self):
        class CustomError(Exception):
            pass

        for exc in (RuntimeError(f"{SECRET} OMIT_BOOM"), Exception(SECRET), CustomError(SECRET)):
            with self.subTest(exc=type(exc).__name__):
                actual = self.run_exception(exc)
                self.assertEqual(actual, expected("failed", error="tool_error"))

    def test_base_exceptions_from_runner_are_not_caught(self):
        for exc_type in (KeyboardInterrupt, SystemExit, GeneratorExit):
            with self.subTest(exc_type=exc_type.__name__):
                runner = Mock(side_effect=exc_type(SECRET))
                with self.assertRaises(exc_type):
                    analyze(("F1", "F2"), run_bandit=runner)
                runner.assert_called_once_with(("F1", "F2"))

    def test_provider_programming_errors_are_not_swallowed(self):
        runner = Mock(return_value=reply())
        with patch.object(provider, "_parse_report", side_effect=RuntimeError(SECRET)):
            with self.assertRaises(RuntimeError) as raised:
                analyze(("F1", "F2"), run_bandit=runner)
        self.assertIn(SECRET, str(raised.exception))
        runner.assert_called_once_with(("F1", "F2"))

    def test_invalid_input_wins_over_runner_exception(self):
        runner = Mock(side_effect=TimeoutError(SECRET))
        actual = analyze(("F0",), run_bandit=runner)
        runner.assert_not_called()
        self.assertEqual(actual, expected("failed", error="invalid_input"))


if __name__ == "__main__":
    unittest.main()
