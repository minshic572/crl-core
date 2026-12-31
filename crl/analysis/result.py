"""Reconcile a local Provider response with the frozen Python selection."""

import re
from collections import Counter

from .manifest import AnalysisManifest, consistent

_LEVELS = ("LOW", "MEDIUM", "HIGH", "UNDEFINED")


def _valid(item: dict, statuses: dict) -> bool:
    return (type(item) is dict
            and item.keys() == {"file", "ruleId", "confidence", "severity", "startLine", "endLine"}
            and type(item["file"]) is str and statuses.get(item["file"]) == "checked"
            and type(item["ruleId"]) is str and re.fullmatch(r"B[0-9]{3}", item["ruleId"]) is not None
            and item["confidence"] in _LEVELS and item["severity"] in _LEVELS
            and type(item["startLine"]) is type(item["endLine"]) is int
            and 0 < item["startLine"] <= item["endLine"])


def _failure(code: str) -> dict:
    return dict(execution="failed", error=code, coverage={"status": "unknown"}, findings=None)


def normalize(manifest: AnalysisManifest, report: dict | None, *, parsed: dict[str, bool]) -> dict:
    if not consistent(manifest):
        return _failure("invalid_manifest")
    selected = manifest.selected_ids
    statuses = {}
    findings = None
    if selected:
        if type(report) is not dict or report.keys() != {"execution", "error", "files", "findings"}:
            return _failure("invalid_report")
        if report["execution"] == "failed":
            code = report["error"]
            if code in ("timeout", "tool_error", "invalid_input") and report["files"] is report["findings"] is None:
                return _failure(code)
            return _failure("invalid_report")
        statuses, findings = report["files"], report["findings"]
        if (report["execution"] != "completed" or report["error"] is not None
                or type(statuses) is not dict or statuses.keys() != set(selected)
                or any(s not in ("checked", "error", "skipped") for s in statuses.values())
                or parsed.keys() != statuses.keys() or any(type(v) is not bool for v in parsed.values())
                or ("checked" in statuses.values() and type(findings) is not list)
                or ("checked" not in statuses.values() and findings is not None)):
            return _failure("invalid_report")
    elif report is not None or parsed:
        return _failure("invalid_report")

    excluded = Counter()
    limits = [{"reason": reason} for reason in manifest.scope_limitations]
    files = {}
    for row in manifest.files:
        key = row.file_id
        if not row.required:
            excluded[row.reason.removeprefix("excluded_")] += 1
            continue
        if not row.selected:
            if row.sha256 is None:
                state, reason = "error", "read_failed"
            elif row.reason == "excluded_source_size_limit":
                state, reason = "skipped", "source_size_limit"
            else:
                return _failure("invalid_manifest")
        elif not parsed[key]:
            state, reason = "error", "parse_error"
        else:
            state = statuses[key]
            reason = "tool_" + state
        files[key] = state
        if state != "checked":
            limits.append({"file": key, "reason": reason})

    if any(not _valid(item, files) for item in findings or ()):
        return _failure("invalid_report")
    counts = Counter(files.values())
    checked = counts["checked"]
    known = manifest.identity_status == "identified" and not manifest.scope_limitations
    if not files:
        status = "not_applicable" if known else "unknown"
    elif not checked:
        status = "zero"
    else:
        status = "complete" if known and checked == len(files) else "partial"
    coverage = dict(status=status, manifestSha256=manifest.manifest_sha256.removeprefix("sha256:"),
                    required=len(files), selected=len(selected), checked=checked, errors=counts["error"],
                    skipped=counts["skipped"], excluded=dict(excluded), limitations=limits)
    return dict(execution="completed" if selected else "not_run", error=None, coverage=coverage, files=files,
                findings=[item.copy() for item in findings] if checked else None)
