"""Offline interface smoke test. Run only on reviewed contributor code."""

import json
import runpy
import sys


def check(path: str) -> None:
    mod = runpy.run_path(path)
    version = ("--version",)
    scan = ("-f", "json", "--")
    assert mod["TOOL_VERSION"] == "1.9.4" and mod["RULES_PROFILE"] == "bandit-default-v1"
    assert mod["VERSION_ARGS"] == version and mod["SCAN_ARGS"] == scan
    ids = ("F7", "F2")
    names = {"input/a/x.py": "F7", "input/b/x.py": "F2"}
    first, second = names
    calls = []

    def resolve(name):
        key = name.removeprefix("./")
        if key not in names:
            raise ValueError("unknown_output_path")
        return names[key]

    def request(payload, code=1, banner=b"bandit 1.9.4\n  python version = 3.13\n"):
        calls.clear()

        def execute(args, selected):
            calls.append((args, selected))
            assert calls == [(version, ()), (scan, ids)][:len(calls)]
            return (0, banner) if len(calls) == 1 else (code, payload)

        return mod["run_bandit"](ids, execute=execute, resolve_file=resolve)

    finding = dict(test_id="B110", issue_severity="LOW", issue_confidence="HIGH", line_number=1)
    report = dict(metrics={first: {"loc": 1}, second: {}, "_totals": {}},
                  errors=[dict(filename=second, reason="OMIT")],
                  results=[dict(finding, filename="./" + first, code="OMIT")])
    assert request(json.dumps(report).encode()) == (1, {
        "metrics": {"F7": {}, "F2": {}}, "errors": [{"filename": "F2"}],
        "results": [dict(finding, filename="F7")]}, ())
    assert len(calls) == 2
    assert request(b"not JSON", 2) == (2, {}, ())
    try:
        request(b"", banner=b"bandit 1.9.40")
    except OSError:
        assert len(calls) == 1
    else:
        raise AssertionError("version accepted")
    report["metrics"]["./" + first] = {}
    for payload in (json.dumps(report).encode(), b'{"metrics":{},"metrics":{},"errors":[],"results":[]}'):
        try:
            request(payload, 0)
        except ValueError:
            continue
        raise AssertionError("ambiguous report accepted")
    print("execution contract smoke OK")


if __name__ == "__main__":
    if not __debug__ or len(sys.argv) != 2:
        raise SystemExit("run without -O and supply the adapter path")
    check(sys.argv[1])
