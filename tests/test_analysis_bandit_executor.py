"""Independent unit tests for bandit_executor and executor/provider integration."""

from __future__ import annotations

import copy
import json
import unittest
from functools import partial

from crl.analysis import bandit_executor as executor, bandit_provider as provider

SECRET = "SECRET_EXECUTOR_VALUE_MUST_NOT_LEAK"
IDS = ("F8", "F3")
NAMES = {"input/svc/a.py": "F8", "input/lib/b.py": "F3"}
BANNER = b"bandit 1.9.4\n  python version = 3.13\n"


run_bandit = executor.run_bandit
analyze = provider.analyze


def finding(filename: str = "input/svc/a.py", **overrides):
    data = {
        "filename": filename,
        "test_id": "B110",
        "issue_severity": "LOW",
        "issue_confidence": "HIGH",
        "line_number": 12,
        "line_range": [12, 13],
        "code": SECRET,
        "issue_text": SECRET,
        "more_info": SECRET,
    }
    data.update(overrides)
    return data


def raw_report(metrics=None, errors=None, results=None):
    if metrics is None:
        metrics = {
            "input/svc/a.py": {"loc": 2, "nosec": SECRET},
            "input/lib/b.py": {"loc": SECRET},
            "_totals": {"loc": 4},
        }
    if errors is None:
        errors = [{"filename": "input/lib/b.py", "reason": SECRET}]
    if results is None:
        results = [finding()]
    return {"errors": errors, "metrics": metrics, "results": results,
            "generated_at": SECRET, "extra": SECRET}


class Harness(unittest.TestCase):
    def setUp(self):
        self.calls = []

    def make_execute(self, payload=b"{}", *, code=0, banner=BANNER,
                     version=None, scan=None):
        calls = self.calls

        def execute(args, selected):
            calls.append((args, selected))
            if len(calls) == 1:
                if isinstance(version, BaseException):
                    raise version
                return (0, banner) if version is None else version
            if isinstance(scan, BaseException):
                raise scan
            return (code, payload) if scan is None else scan

        return execute

    def resolve(self, name):
        if name not in NAMES:
            raise ValueError(f"unknown_output_path:{name}")
        return NAMES[name]

    def call(self, payload=b"{}", *, ids=IDS, code=0, banner=BANNER,
             version=None, scan=None, resolver=None):
        return run_bandit(
            ids,
            execute=self.make_execute(payload, code=code, banner=banner,
                                      version=version, scan=scan),
            resolve_file=resolver or self.resolve,
        )

    def assert_no_secret(self, value):
        dumped = json.dumps(value, sort_keys=True, ensure_ascii=False)
        self.assertNotIn(SECRET, dumped)

    def assert_fixed_error(self, error_type, callback):
        with self.assertRaises(error_type) as caught:
            callback()
        self.assertNotIn(SECRET, str(caught.exception))
        return caught.exception


class ExportAndCallTests(Harness):
    def test_constants_and_aliases(self):
        self.assertEqual(executor.TOOL_VERSION, "1.9.4")
        self.assertEqual(executor.VERSION_ARGS, ("--version",))
        self.assertEqual(executor.SCAN_ARGS, ("-f", "json", "--"))
        self.assertEqual(executor.RULES_PROFILE, "bandit-default-v1")
        self.assertTrue(callable(run_bandit))

    def test_version_then_scan_use_exact_args_and_order(self):
        payload = json.dumps(raw_report()).encode()
        code, report, skipped = self.call(payload, code=1)
        self.assertEqual(self.calls, [
            (("--version",), ()),
            (("-f", "json", "--"), IDS),
        ])
        self.assertEqual(code, 1)
        self.assertEqual(skipped, ())
        self.assertEqual(set(report), {"metrics", "errors", "results"})
        self.assertEqual(report["metrics"], {"F8": {}, "F3": {}})
        self.assertEqual(report["errors"], [{"filename": "F3"}])
        self.assertEqual(report["results"], [{
            "filename": "F8", "test_id": "B110", "issue_severity": "LOW",
            "issue_confidence": "HIGH", "line_number": 12, "line_range": [12, 13],
        }])
        self.assert_no_secret(report)

    def test_input_not_modified_and_resolver_receives_raw_names(self):
        names = []

        def resolve(name):
            names.append(name)
            return NAMES[name.removeprefix("./")]

        payload = json.dumps(raw_report(
            metrics={"input/svc/a.py": {}, "input/lib/b.py": {}},
            errors=[], results=[], )).encode()
        call_ids = tuple(IDS)
        before = copy.deepcopy(payload)
        code, report, skipped = self.call(payload, ids=call_ids, resolver=resolve)
        self.assertEqual(code, 0)
        self.assertEqual(call_ids, IDS)
        self.assertEqual(payload, before)
        self.assertEqual(names, ["input/svc/a.py", "input/lib/b.py"])
        self.assertEqual(skipped, ())

    def test_resolver_receives_paths_without_normalization(self):
        mapping = {"input/svc/a.py": "F8", "./input/lib/b.py": "F3",
                   "./input/svc/a.py": "F8"}
        seen = []

        def resolve(name):
            seen.append(name)
            return mapping[name]

        payload = json.dumps(raw_report(
            metrics={"input/svc/a.py": {}, "./input/lib/b.py": {}},
            errors=[], results=[finding("./input/svc/a.py")],
        )).encode()
        code, report, skipped = self.call(payload, code=1, resolver=resolve)
        self.assertEqual(code, 1)
        self.assertEqual(seen, ["input/svc/a.py", "./input/lib/b.py", "./input/svc/a.py"])
        self.assertEqual(report["metrics"], {"F8": {}, "F3": {}})
        self.assertEqual(report["results"][0]["filename"], "F8")
        self.assertEqual(skipped, ())

    def test_empty_input_does_not_start_process(self):
        result = self.call(ids=())
        self.assertEqual(self.calls, [])
        self.assertEqual(result, (0, {}, ()))

    def test_multiple_errors_and_same_location_findings_preserved(self):
        payload = json.dumps(raw_report(
            metrics={"input/svc/a.py": {}},
            errors=[{"filename": "input/lib/b.py"},
                    {"filename": "input/lib/b.py", "reason": SECRET}],
            results=[finding(), finding(), finding(line_range=[])],
        )).encode()
        code, report, skipped = self.call(payload, code=1)
        self.assertEqual(code, 1)
        self.assertEqual(report["errors"], [{"filename": "F3"}, {"filename": "F3"}])
        self.assertEqual(len(report["results"]), 3)
        self.assertEqual(report["results"][2]["line_range"], [])
        self.assertEqual(skipped, ())
        self.assert_no_secret(report)


class VersionTests(Harness):
    def test_version_line_forms(self):
        for banner in (b"bandit 1.9.4", b"bandit 1.9.4\n", BANNER):
            with self.subTest(banner=banner):
                self.calls.clear()
                code, report, skipped = self.call(b"{}", code=2, banner=banner)
                self.assertEqual((code, report, skipped), (2, {}, ()))
                self.assertEqual(len(self.calls), 2)

    def test_version_failures_raise_fixed_oserror_without_scan(self):
        for kwargs in (
            {"version": (1, BANNER)},
            {"version": (0, b"bandit 1.9.40\n")},
            {"version": (0, b"bandit 1.9.4 \n")},
            {"version": (0, b"\nbandit 1.9.4\n")},
            {"version": (0, b"")},
            {"version": (0, b"bandit 1.9.4\n" + b"\xff" * 10)},
            {"version": (0, b"\xff\xfe")},
            {"version": (True, BANNER)},
            {"version": ("0", BANNER)},
            {"version": (0, "bandit 1.9.4\n")},
            {"version": (0, bytearray(BANNER))},
            {"version": (0, BANNER, "extra")},
            {"version": ("not-a-tuple")},
        ):
            with self.subTest(kwargs=kwargs):
                self.calls.clear()
                self.assert_fixed_error(OSError, lambda: self.call(**kwargs))
                self.assertEqual(len(self.calls), 1)

    def test_version_callback_exceptions_keep_types_and_are_sanitized(self):
        for error_type in (TimeoutError, OSError, ValueError):
            with self.subTest(error_type=error_type):
                self.calls.clear()
                raised = self.assert_fixed_error(
                    error_type,
                    lambda: self.call(version=error_type(SECRET)),
                )
                self.assertIs(type(raised), error_type)
                self.assertEqual(len(self.calls), 1)


class ScanAndExceptionTests(Harness):
    def test_non_normal_exit_returns_without_parsing(self):
        for code in (-1, 2, 3):
            with self.subTest(code=code):
                self.calls.clear()
                self.assertEqual(self.call(b"not json " + SECRET.encode(), code=code),
                                 (code, {}, ()))
                self.assertEqual(len(self.calls), 2)

    def test_scan_callback_exceptions_keep_types_and_are_sanitized(self):
        for error_type in (TimeoutError, OSError, ValueError):
            with self.subTest(error_type=error_type):
                self.calls.clear()
                raised = self.assert_fixed_error(
                    error_type,
                    lambda: self.call(scan=error_type(SECRET)),
                )
                self.assertIs(type(raised), error_type)
                self.assertEqual(len(self.calls), 2)

    def test_malformed_scan_result_is_fixed_value_error(self):
        for scan in ((0,), (0, b"{}", 1), "bad", (True, b"{}"), (1.0, b"{}"),
                     ("0", b"{}"), (0, "{}"), (0, bytearray(b"{}"))):
            with self.subTest(scan=scan):
                self.calls.clear()
                self.assert_fixed_error(ValueError, lambda: self.call(scan=scan))
                self.assertEqual(len(self.calls), 2)


class JsonValidationTests(Harness):
    def test_invalid_json_and_types_raise_fixed_value_error(self):
        report = raw_report()
        cases = [
            b"", b"not JSON " + SECRET.encode(), b"\xff\xfe", b"[]", b"null",
            b'"text"', b"123", b"{}", b'{"metrics":{}}',
            b'{"metrics":[],"errors":[],"results":[]}',
            b'{"metrics":{},"errors":{},"results":[]}',
            b'{"metrics":{},"errors":[],"results":{}}',
            b'{"metrics":{"input/svc/a.py":[]},"errors":[],"results":[]}',
            b'{"metrics":{},"errors":[null],"results":[]}',
            b'{"metrics":{},"errors":[{}],"results":[]}',
            b'{"metrics":{},"errors":[{"filename":1}],"results":[]}',
            b'{"metrics":{},"errors":[],"results":[1]}',
            b'{"metrics":{},"errors":[],"results":[{}]}',
            b'{"metrics":{},"errors":[],"results":[{"filename":1}]}',
            json.dumps(report).encode() + b" trailing",
        ]
        for payload in cases:
            with self.subTest(payload=payload[:40]):
                self.calls.clear()
                self.assert_fixed_error(ValueError, lambda: self.call(payload, code=0))
                self.assertEqual(len(self.calls), 2)

    def test_duplicate_keys_rejected_at_all_levels(self):
        payloads = [
            b'{"metrics":{},"metrics":{},"errors":[],"results":[]}',
            b'{"metrics":{"input/svc/a.py":{},"input/svc/a.py":{}},"errors":[],"results":[]}',
            b'{"metrics":{},"errors":[],"results":[{"filename":"input/svc/a.py","filename":"input/lib/b.py"}]}',
        ]
        for payload in payloads:
            with self.subTest(payload=payload):
                self.calls.clear()
                self.assert_fixed_error(ValueError, lambda: self.call(payload, code=0))

    def test_non_finite_numbers_and_recursion_rejected(self):
        payloads = [
            b'{"metrics":{"input/svc/a.py":{"x":NaN}},"errors":[],"results":[]}',
            b'{"metrics":{"input/svc/a.py":{"x":Infinity}},"errors":[],"results":[]}',
            b'{"metrics":{"input/svc/a.py":{"x":-Infinity}},"errors":[],"results":[]}',
            b'{"metrics":{"input/svc/a.py":{"x":1e400}},"errors":[],"results":[]}',
            b"[" * 5000 + b"]" * 5000,
            b'{"metrics":{},"errors":[],"results":' + b"[" * 5000 + b"]" * 5000 + b"}",
        ]
        for payload in payloads:
            with self.subTest(payload=payload[:40]):
                self.calls.clear()
                self.assert_fixed_error(ValueError, lambda: self.call(payload, code=0))

    def test_totals_value_is_ignored_without_type_validation(self):
        payload = json.dumps({
            "metrics": {"input/svc/a.py": {}, "_totals": SECRET},
            "errors": [], "results": [],
        }).encode()
        code, report, skipped = self.call(payload, code=0)
        self.assertEqual(code, 0)
        self.assertEqual(report["metrics"], {"F8": {}})
        self.assertEqual(skipped, ())


class MappingTests(Harness):
    def test_unknown_path_and_unknown_or_bad_id_are_rejected(self):
        def unknown_path(name):
            raise ValueError(f"unknown_output_path:{SECRET}")

        report_payload = json.dumps(raw_report(
            metrics={"input/svc/a.py": {}, "input/lib/b.py": {}},
            errors=[], results=[])).encode()
        self.assert_fixed_error(
            ValueError,
            lambda: self.call(report_payload, code=0, resolver=unknown_path),
        )
        for bad_id in ("F9", 1, None):
            with self.subTest(bad_id=bad_id):
                self.calls.clear()
                self.assert_fixed_error(
                    ValueError,
                    lambda: self.call(report_payload, code=0,
                                      resolver=lambda name, value=bad_id: value),
                )

    def test_untrusted_values_never_cross_adapter_boundary(self):
        for key, value in (("test_id", SECRET), ("issue_severity", "input/x.py"),
                           ("issue_confidence", {"untrusted": SECRET}),
                           ("line_number", True), ("line_number", SECRET),
                           ("line_range", [SECRET]), ("line_range", [1, False]),
                           ("line_range", None)):
            with self.subTest(key=key, value_type=type(value)):
                self.calls.clear()
                payload = json.dumps(raw_report(results=[finding(**{key: value})])).encode()
                exc = self.assert_fixed_error(ValueError, lambda: self.call(payload, code=1))
                self.assertEqual(str(exc), "invalid_report")

    def test_metric_mapping_conflict_rejected_but_error_overlap_allowed(self):
        conflict = json.dumps(raw_report(
            metrics={"input/svc/a.py": {}, "./input/svc/a.py": {}},
            errors=[], results=[])).encode()
        seen = []

        def alias(name):
            seen.append(name)
            return NAMES[name.removeprefix("./")]

        self.assert_fixed_error(ValueError, lambda: self.call(conflict, code=0, resolver=alias))
        self.assertEqual(seen, ["input/svc/a.py", "./input/svc/a.py"])
        self.calls.clear()
        overlap = json.dumps(raw_report(
            metrics={"input/svc/a.py": {}},
            errors=[{"filename": "input/svc/a.py"}], results=[])).encode()
        code, report, skipped = self.call(overlap, code=0)
        self.assertEqual(code, 0)
        self.assertEqual(report["metrics"], {"F8": {}})
        self.assertEqual(report["errors"], [{"filename": "F8"}])
        self.assertEqual(skipped, ())


class ProviderIntegrationTests(Harness):
    def wired(self, payload, *, code=0, banner=BANNER, version=None, scan=None,
              resolver=None):
        def resolve_alias(name):
            return self.resolve(name.removeprefix("./"))

        return partial(run_bandit, execute=self.make_execute(
            payload, code=code, banner=banner, version=version, scan=scan),
            resolve_file=resolver or resolve_alias)

    def test_provider_normal_result_with_results_and_redaction(self):
        payload = json.dumps(raw_report(
            metrics={"input/svc/a.py": {"loc": 1}, "input/lib/b.py": {"loc": 2}},
            errors=[], results=[finding(), finding(line_number=20, line_range=[20])],
        )).encode()
        result = analyze(IDS, run_bandit=self.wired(payload, code=1))
        self.assertEqual(result["execution"], "completed")
        self.assertEqual(result["files"], {"F8": "checked", "F3": "checked"})
        self.assertEqual(len(result["findings"]), 2)
        self.assertEqual(result["findings"][1]["endLine"], 20)
        self.assert_no_secret(result)
        self.assertEqual(len(self.calls), 2)

    def test_provider_partial_coverage(self):
        payload = json.dumps(raw_report(
            metrics={"input/svc/a.py": {"loc": 1}},
            errors=[{"filename": "input/lib/b.py", "reason": SECRET}],
            results=[finding()],
        )).encode()
        result = analyze(IDS, run_bandit=self.wired(payload, code=1))
        self.assertEqual(result["execution"], "completed")
        self.assertEqual(result["files"], {"F8": "checked", "F3": "error"})
        self.assertEqual(len(result["findings"]), 1)
        self.assert_no_secret(result)

    def test_provider_maps_executor_failures(self):
        good = json.dumps(raw_report(
            metrics={"input/svc/a.py": {}, "input/lib/b.py": {}},
            errors=[], results=[])).encode()
        duplicate = b'{"metrics":{},"metrics":{},"errors":[],"results":[]}'
        conflict = json.dumps(raw_report(
            metrics={"input/svc/a.py": {}, "./input/svc/a.py": {}},
            errors=[], results=[])).encode()
        cases = [
            ({"payload": b"not json"}, "invalid_report"),
            ({"payload": duplicate, "code": 0}, "invalid_report"),
            ({"payload": conflict, "code": 0}, "invalid_report"),
            ({"payload": good, "scan": ValueError(SECRET)}, "invalid_report"),
            ({"payload": good, "scan": TimeoutError(SECRET)}, "timeout"),
            ({"payload": good, "version": OSError(SECRET)}, "tool_error"),
            ({"payload": good, "version": (0, b"bandit 1.9.40\n")}, "tool_error"),
            ({"payload": good, "code": 2}, "tool_error"),
            ({"payload": good, "code": 1}, "invalid_report"),
        ]
        for kwargs, error in cases:
            with self.subTest(kwargs=kwargs):
                self.calls.clear()
                target = good if "payload" not in kwargs else kwargs.pop("payload")
                result = analyze(IDS, run_bandit=self.wired(target, **kwargs))
                self.assertEqual(result, {
                    "execution": "failed", "error": error, "files": None, "findings": None,
                })
                self.assert_no_secret(result)

    def test_provider_empty_input_never_calls_executor(self):
        def execute(args, selected):
            raise AssertionError("executor called")

        result = analyze((), run_bandit=partial(
            run_bandit, execute=execute, resolve_file=self.resolve))
        self.assertEqual(result, {
            "execution": "not_run", "error": None, "files": {}, "findings": None,
        })


if __name__ == "__main__":
    unittest.main()
