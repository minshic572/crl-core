"""Bandit execution adapter implementing a4.2/execution.md."""

from __future__ import annotations

import json
import math
import re
from collections.abc import Callable

Execute = Callable[[tuple[str, ...], tuple[str, ...]], tuple[int, bytes]]
ResolveFile = Callable[[str], str]

TOOL_VERSION = "1.9.4"
VERSION_ARGS = ("--version",)
SCAN_ARGS = ("-f", "json", "--")
RULES_PROFILE = "bandit-default-v1"

_VERSION_LINE = f"bandit {TOOL_VERSION}"
_RESULT_FIELDS = (
    "test_id", "issue_severity", "issue_confidence", "line_number", "line_range",
)
_INVALID = "invalid_report"
_LEVELS = ("LOW", "MEDIUM", "HIGH", "UNDEFINED")


def _validate_fields(item: dict) -> None:
    rule = item.get("test_id")
    start = item.get("line_number")
    lines = item.get("line_range", [])
    if (not isinstance(rule, str) or not re.fullmatch(r"B[0-9]{3}", rule)
            or item.get("issue_severity") not in _LEVELS
            or item.get("issue_confidence") not in _LEVELS
            or type(start) is not int or start <= 0
            or not isinstance(lines, list)
            or any(type(n) is not int or n <= 0 for n in lines)
            or (lines and max(lines) < start)):
        raise ValueError(_INVALID)


class _InvalidJson(Exception):
    pass


def _call(callback: Callable, *args: object) -> object:
    try:
        return callback(*args)
    except TimeoutError:
        raise TimeoutError("timeout") from None
    except ValueError:
        raise ValueError(_INVALID) from None
    except OSError:
        raise OSError("tool_error") from None


def _pairs(pairs: list[tuple[str, object]]) -> dict:
    result: dict = {}
    for key, value in pairs:
        if key in result:
            raise _InvalidJson
        result[key] = value
    return result


def _constant(value: str) -> None:
    raise _InvalidJson


def _finite_float(value: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        raise _InvalidJson
    return number


def _version(execute: Execute) -> None:
    result = _call(execute, VERSION_ARGS, ())
    if type(result) is not tuple or len(result) != 2:
        raise OSError("version_check_failed")
    code, output = result
    if type(code) is not int or code != 0 or type(output) is not bytes:
        raise OSError("version_check_failed")
    try:
        text = output.decode("utf-8")
    except UnicodeDecodeError:
        raise OSError("version_check_failed") from None
    lines = text.splitlines()
    if not lines or lines[0] != _VERSION_LINE:
        raise OSError("version_check_failed")


def _scan(execute: Execute, file_ids: tuple[str, ...]) -> tuple[int, bytes]:
    result = _call(execute, SCAN_ARGS, file_ids)
    if type(result) is not tuple or len(result) != 2:
        raise ValueError(_INVALID)
    code, output = result
    if type(code) is not int or type(output) is not bytes:
        raise ValueError(_INVALID)
    return code, output


def _parse_json(output: bytes) -> dict:
    try:
        text = output.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError(_INVALID) from None
    try:
        data = json.loads(
            text,
            object_pairs_hook=_pairs,
            parse_constant=_constant,
            parse_float=_finite_float,
        )
    except (_InvalidJson, ValueError, RecursionError, OverflowError):
        raise ValueError(_INVALID) from None
    if not isinstance(data, dict):
        raise ValueError(_INVALID)
    return data


def _resolve(resolve_file: ResolveFile, name: object,
             valid_ids: frozenset[str]) -> str:
    if type(name) is not str or not name:
        raise ValueError(_INVALID)
    mapped = _call(resolve_file, name)
    if type(mapped) is not str or mapped not in valid_ids:
        raise ValueError(_INVALID)
    return mapped


def _map_report(report: dict, resolve_file: ResolveFile,
                valid_ids: frozenset[str]) -> dict:
    metrics = report.get("metrics")
    errors = report.get("errors")
    results = report.get("results")
    if (not isinstance(metrics, dict) or not isinstance(errors, list)
            or not isinstance(results, list)):
        raise ValueError(_INVALID)

    mapped_metrics: dict = {}
    for key, value in metrics.items():
        if key == "_totals":
            continue
        if not isinstance(value, dict):
            raise ValueError(_INVALID)
        mapped = _resolve(resolve_file, key, valid_ids)
        if mapped in mapped_metrics:
            raise ValueError(_INVALID)
        mapped_metrics[mapped] = {}

    mapped_errors = []
    for item in errors:
        if not isinstance(item, dict):
            raise ValueError(_INVALID)
        mapped = _resolve(resolve_file, item.get("filename"), valid_ids)
        mapped_errors.append({"filename": mapped})

    mapped_results = []
    for item in results:
        if not isinstance(item, dict):
            raise ValueError(_INVALID)
        mapped = _resolve(resolve_file, item.get("filename"), valid_ids)
        _validate_fields(item)
        entry = {"filename": mapped}
        for field in _RESULT_FIELDS:
            if field in item:
                entry[field] = item[field]
        mapped_results.append(entry)

    return {"metrics": mapped_metrics, "errors": mapped_errors, "results": mapped_results}


def run_bandit(file_ids: tuple[str, ...], *, execute: Execute,
               resolve_file: ResolveFile) -> tuple[int, dict, tuple[str, ...]]:
    """Probe Bandit version, run one scan, and strictly map its JSON report."""
    if len(file_ids) == 0:
        return 0, {}, ()
    _version(execute)
    code, output = _scan(execute, file_ids)
    if code not in (0, 1):
        return code, {}, ()
    report = _map_report(_parse_json(output), resolve_file, frozenset(file_ids))
    return code, report, ()
