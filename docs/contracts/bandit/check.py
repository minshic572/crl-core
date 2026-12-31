"""Standalone examples and conformance checks for the local Bandit adapter."""
import argparse
import copy
import importlib.util
import json
import sys
from pathlib import Path
from unittest.mock import Mock

FILES = ("F1", "F2")
ISSUE = {
    "filename": "F1", "test_id": "B110", "line_number": 12, "line_range": [12, 13],
    "issue_severity": "LOW", "issue_confidence": "HIGH",
    "code": "OMIT_SYNTHETIC_TEXT", "issue_text": "OMIT_SYNTHETIC_MESSAGE",
}
HIT = {
    "file": "F1", "ruleId": "B110", "severity": "LOW", "confidence": "HIGH",
    "startLine": 12, "endLine": 13,
}


def run(metrics=FILES, errors=(), results=(), skipped=(), code=0):
    return code, {
        "metrics": {"_totals": {}, **{k: {"loc": 1} for k in metrics}},
        "errors": [{"filename": k, "reason": "OMIT_SYNTHETIC_REASON"} for k in errors],
        "results": list(results),
    }, skipped


def result(execution, files=None, findings=None, error=None):
    return dict(execution=execution, files=files, findings=findings, error=error)


def cases():
    invalid = result("failed", error="invalid_report")
    both = {"F1": "checked", "F2": "checked"}
    yield "empty", (), None, result("not_run", {})
    for name, ids in (("duplicate", ("F1", "F1")), ("path", ("../F1",)), ("zero", ("F0",))):
        yield name, ids, None, result("failed", error="invalid_input")
    yield "clean", FILES, run(), result("completed", both, [])
    yield "partial", FILES, run(errors=("F2",), results=(ISSUE,), code=1), result(
        "completed", {"F1": "checked", "F2": "error"}, [HIT])
    yield "skip", FILES, run(("F1",), skipped=("F2",)), result(
        "completed", {"F1": "checked", "F2": "skipped"}, [])
    yield "none-checked", FILES, run(errors=("F1", "F2", "F2")), result(
        "completed", {"F1": "error", "F2": "error"})
    yield "all-skipped", FILES, run((), skipped=FILES), result(
        "completed", {"F1": "skipped", "F2": "skipped"})
    second = dict(ISSUE, filename="F2", line_range=[], issue_severity="HIGH")
    yield "all-levels", FILES, run(results=(second, ISSUE), code=1), result(
        "completed", both, [dict(HIT, file="F2", severity="HIGH", endLine=12), HIT])
    yield "timeout", FILES, TimeoutError("OMIT_TIMEOUT"), result("failed", error="timeout")
    yield "tool", FILES, OSError("OMIT_PATH"), result("failed", error="tool_error")
    yield "exit", FILES, run(code=2), result("failed", error="tool_error")
    for name, reply in (
        ("unreadable", ValueError("OMIT_REPORT")),
        ("broken", (0, {}, ())),
        ("missing", run(("F1",))),
        ("extra", run((*FILES, "F3"))),
        ("conflict", run(skipped=("F2",))),
        ("bad-exit", run(code=1)),
        ("issue-on-error", run(errors=("F1",), results=(ISSUE,), code=1)),
        ("unknown-file", run(results=(dict(ISSUE, filename="F3"),), code=1)),
        ("bad-rule", run(results=(dict(ISSUE, test_id="OMIT"),), code=1)),
        ("bad-line", run(results=(dict(ISSUE, line_number=True),), code=1)),
    ):
        yield name, FILES, reply, invalid


def check(analyze, ids, reply, expected):
    runner = Mock()
    if isinstance(reply, Exception):
        runner.side_effect = reply
    else:
        runner.return_value = copy.deepcopy(reply)
    actual = analyze(ids, run_bandit=runner)
    if reply is None:
        runner.assert_not_called()
    else:
        runner.assert_called_once_with(ids)
    if not isinstance(reply, Exception) and runner.return_value != reply:
        raise AssertionError("modified input")
    if json.dumps(actual, sort_keys=True, allow_nan=False) != json.dumps(expected, sort_keys=True):
        raise AssertionError("output mismatch")
    if expected["files"] and tuple(actual["files"]) != ids:
        raise AssertionError("file order")


def self_test(ids, reply, expected):
    def fixture(file_ids, *, run_bandit):
        if reply is not None:
            try:
                run_bandit(file_ids)
            except (OSError, ValueError):
                pass
        return copy.deepcopy(expected)

    check(fixture, ids, reply, expected)
    try:
        check(fixture, ids, reply, dict(expected, unexpected=True))
    except AssertionError:
        return
    raise AssertionError("unexpected field accepted")


def main():
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--self-test", action="store_true")
    mode.add_argument("provider", type=Path, nargs="?")
    args = parser.parse_args()
    if args.provider:
        spec = importlib.util.spec_from_file_location("bandit_provider", args.provider.resolve())
        if not spec or not spec.loader:
            parser.error("expected a Python module")
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
    failures = []
    tests = list(cases())
    for name, ids, reply, expected in tests:
        try:
            if args.self_test:
                self_test(ids, reply, expected)
            else:
                check(module.analyze, ids, reply, expected)
        except Exception:
            failures.append(name)
    print("harness" if args.self_test else "provider", len(tests), "cases",
          "failed: " + ", ".join(failures) if failures else "OK")
    return int(bool(failures))


if __name__ == "__main__":
    sys.exit(main())
