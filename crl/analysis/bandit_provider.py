"""Local Bandit analysis provider implementing contract.md."""

from __future__ import annotations

import re
from collections.abc import Callable

RunBandit = Callable[[tuple[str, ...]], tuple[int, dict, tuple[str, ...]]]

_FILE_ID = re.compile(r"F[1-9][0-9]{0,8}", re.ASCII)
_RULE_ID = re.compile(r"B[0-9]{3}", re.ASCII)
_LEVELS = frozenset({"LOW", "MEDIUM", "HIGH", "UNDEFINED"})
_MISSING = object()


def _failed(error: str) -> dict:
    return {"execution": "failed", "error": error, "files": None, "findings": None}


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_positive_int(value: object) -> bool:
    return _is_int(value) and value > 0


def _valid_file_ids(file_ids: object) -> bool:
    if type(file_ids) is not tuple:
        return False
    seen: set[str] = set()
    for file_id in file_ids:
        if type(file_id) is not str or _FILE_ID.fullmatch(file_id) is None:
            return False
        if file_id in seen:
            return False
        seen.add(file_id)
    return True


def _end_line(item: dict, start_line: int) -> int | None:
    line_range = item.get("line_range", _MISSING)
    if line_range is _MISSING or (isinstance(line_range, list) and not line_range):
        return start_line
    if not isinstance(line_range, list):
        return None
    end_line = 0
    for line in line_range:
        if not _is_positive_int(line):
            return None
        if line > end_line:
            end_line = line
    if end_line < start_line:
        return None
    return end_line


def _parse_finding(item: object, statuses: dict[str, str]) -> dict | None:
    if not isinstance(item, dict):
        return None
    file_id = item.get("filename")
    rule_id = item.get("test_id")
    severity = item.get("issue_severity")
    confidence = item.get("issue_confidence")
    start_line = item.get("line_number")

    if not isinstance(file_id, str) or statuses.get(file_id) != "checked":
        return None
    if not isinstance(rule_id, str) or _RULE_ID.fullmatch(rule_id) is None:
        return None
    if not isinstance(severity, str) or severity not in _LEVELS:
        return None
    if not isinstance(confidence, str) or confidence not in _LEVELS:
        return None
    if not _is_positive_int(start_line):
        return None

    end_line = _end_line(item, start_line)
    if end_line is None:
        return None

    return {
        "file": file_id,
        "ruleId": rule_id,
        "severity": severity,
        "confidence": confidence,
        "startLine": start_line,
        "endLine": end_line,
    }


def _parse_report(
    report: object,
    skipped_ids: object,
    file_ids: tuple[str, ...],
    exit_code: int,
) -> dict | None:
    if not isinstance(report, dict):
        return None
    metrics = report.get("metrics")
    errors = report.get("errors")
    results = report.get("results")
    if not isinstance(metrics, dict) or not isinstance(errors, list) or not isinstance(results, list):
        return None
    if not isinstance(skipped_ids, tuple):
        return None

    file_set = set(file_ids)

    metric_files: set[str] = set()
    for key, value in metrics.items():
        if key == "_totals":
            continue
        if not isinstance(key, str) or key not in file_set or not isinstance(value, dict):
            return None
        metric_files.add(key)

    error_files: set[str] = set()
    for item in errors:
        if not isinstance(item, dict):
            return None
        filename = item.get("filename")
        if not isinstance(filename, str) or filename not in file_set:
            return None
        error_files.add(filename)

    skipped: set[str] = set()
    for file_id in skipped_ids:
        if not isinstance(file_id, str) or file_id not in file_set or file_id in skipped:
            return None
        skipped.add(file_id)

    if skipped & (metric_files | error_files):
        return None
    if (metric_files | error_files | skipped) != file_set:
        return None

    statuses: dict[str, str] = {}
    for file_id in file_ids:
        if file_id in error_files:
            statuses[file_id] = "error"
        elif file_id in metric_files:
            statuses[file_id] = "checked"
        else:
            statuses[file_id] = "skipped"

    findings: list[dict] = []
    for item in results:
        finding = _parse_finding(item, statuses)
        if finding is None:
            return None
        findings.append(finding)

    if (exit_code == 1) != bool(results):
        return None

    has_checked = any(status == "checked" for status in statuses.values())
    return {
        "execution": "completed",
        "error": None,
        "files": statuses,
        "findings": findings if has_checked else None,
    }


def analyze(file_ids: tuple[str, ...], *, run_bandit: RunBandit) -> dict:
    """Validate input, run Bandit once, and normalize its mapped report."""
    if not _valid_file_ids(file_ids):
        return _failed("invalid_input")
    if len(file_ids) == 0:
        return {"execution": "not_run", "error": None, "files": {}, "findings": None}

    try:
        reply = run_bandit(file_ids)
    except TimeoutError:
        return _failed("timeout")
    except ValueError:
        return _failed("invalid_report")
    except OSError:
        return _failed("tool_error")
    except Exception:
        return _failed("tool_error")

    if not isinstance(reply, tuple) or len(reply) != 3:
        return _failed("invalid_report")
    exit_code, report, skipped_ids = reply

    if not _is_int(exit_code):
        return _failed("invalid_report")
    if exit_code not in (0, 1):
        return _failed("tool_error")

    result = _parse_report(report, skipped_ids, file_ids, exit_code)
    if result is None:
        return _failed("invalid_report")
    return result
