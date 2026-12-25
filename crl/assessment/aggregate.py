from __future__ import annotations

import json
from typing import Any

from .facts import AssessmentError, Facts, is_b1_id, is_timestamp

SIX = ("verified", "rejected", "execution_error", "unknown", "not_covered", "unverified")
ALLOWED_CATEGORIES = ("external", "member", "upstream", "unknown_local")


def _invalid() -> AssessmentError:
    return AssessmentError("invalid_assessment_projection")


def _zero_counts() -> dict[str, int]:
    return {key: 0 for key in SIX}


def _counts(items: list[dict[str, Any]]) -> dict[str, int]:
    result = _zero_counts()
    for item in items:
        status = item.get("status")
        if status not in result:
            raise _invalid()
        result[status] += 1
    return result


def _evidence_gap(items: list[dict[str, Any]]) -> dict[str, Any]:
    counts = _counts(items)
    total = len(items)
    if total == 0:
        status = "missing"
    elif counts["verified"] > 0:
        conflict = (
            counts["rejected"] + counts["execution_error"]
            + counts["unknown"] + counts["not_covered"]
        )
        status = "mixed" if conflict > 0 else "verified"
    else:
        status = "unknown"
        for candidate in (
            "rejected", "execution_error", "not_covered", "unverified", "unknown",
        ):
            if counts[candidate] > 0:
                status = candidate
                break
    refs = [
        item.get("evidenceId") for item in items
        if item.get("status") != "verified"
    ]
    return {"status": status, "counts": counts, "nonVerifiedRefs": refs}


def _manifest_gap(manifest: dict[str, Any]) -> dict[str, Any]:
    status = manifest["status"]
    currentness = manifest["currentness"]
    reason = manifest["reason"]
    if status == "verified":
        return {"status": "verified", "reason": None}
    if status == "rejected":
        return {"status": "rejected", "reason": None}
    if status == "execution_error":
        return {"status": "execution_error", "reason": reason}
    if status == "not_covered":
        if currentness == "stale":
            return {"status": "stale", "reason": reason}
        return {"status": "not_covered", "reason": reason}
    if status == "missing":
        return {"status": "missing", "reason": reason}
    if status == "not_applicable":
        return {"status": "missing", "reason": reason or "manifest_missing"}
    if status == "unknown":
        if reason in ("object_unreadable", "object_mismatch", "projection_invalid"):
            return {"status": "invalid", "reason": reason}
        if reason == "object_missing":
            return {"status": "missing", "reason": reason}
        return {"status": "unknown", "reason": reason}
    raise _invalid()


def _origin_class(facts: Facts) -> dict[str, Any] | None:
    if not facts.origins:
        return None
    return max(
        facts.origins,
        key=lambda row: (str(row.get("observed_at") or ""), str(row.get("id") or "")),
    )


def _upstream_gap(facts: Facts) -> dict[str, Any]:
    if not facts.upstream_configured:
        return {"status": "not_applicable", "reason": "not_configured"}
    if not facts.selector_matches:
        return {"status": "not_applicable", "reason": "no_allowed_selector"}
    origin = _origin_class(facts)
    if origin is None:
        return {"status": "missing", "reason": "no_source"}
    origin_class = origin.get("origin_class")
    if origin_class in (
        "platform-built", "vendor-signed",
        "external-imported", "manual-imported",
    ):
        return {"status": "not_applicable", "reason": "protected_source"}
    if origin_class == "upstream-mirrored":
        verification = origin.get("origin_verification_status")
        if verification in ("verified", "rejected", "execution_error"):
            return {"status": verification, "reason": None}
        return {"status": "missing", "reason": "no_source"}
    if origin_class == "unknown-local":
        return {"status": "missing", "reason": "unknown_local"}
    return {"status": "missing", "reason": "no_source"}


def _vendor_gap(facts: Facts) -> dict[str, Any]:
    if not facts.vendor_configured:
        return {"status": "not_applicable"}
    origin = _origin_class(facts)
    if origin is not None and origin.get("origin_class") == "vendor-signed":
        verification = origin.get("origin_verification_status")
        if verification in ("verified", "rejected", "execution_error"):
            return {"status": verification}
        return {"status": "missing"}
    active = [row for row in facts.audits if row.get("active") == 1]
    if not active:
        return {"status": "missing"}
    latest = max(
        active,
        key=lambda row: (str(row.get("last_seen_at") or ""), str(row.get("id") or "")),
    )
    status = latest.get("status")
    if status in ("rejected", "execution_error"):
        return {"status": status}
    return {"status": "missing"}


def _legacy_info(facts: Facts) -> dict[str, Any]:
    fixed = False
    batch = False
    summary_ref: str | None = None
    seen_legacy = False
    for record in facts.records:
        if record.get("attempt_scope") == "batch":
            batch = True
            seen_legacy = True
    for op in facts.operations:
        for column in ("request_json", "result_json"):
            raw = op.get(column)
            if not isinstance(raw, str) or not raw:
                continue
            try:
                value = json.loads(raw)
            except (ValueError, TypeError, RecursionError):
                continue
            if isinstance(value, dict):
                target = value.get("target")
                if "manifestSnapshot" in value or (
                    isinstance(target, dict) and "manifestSnapshot" in target
                ):
                    seen_legacy = True
                if value.get("fixedPolicy") or value.get("fixed_policy"):
                    fixed = True
                    seen_legacy = True
                if value.get("batch") or value.get("batchPresent"):
                    batch = True
                    seen_legacy = True
                for key in ("summaryRef", "summary_ref", "legacySummaryRef"):
                    candidate = value.get(key)
                    if isinstance(candidate, str) and is_b1_id(candidate):
                        summary_ref = candidate
    for origin in facts.origins:
        raw = origin.get("origin_reference_json")
        if not isinstance(raw, str) or not raw:
            continue
        try:
            value = json.loads(raw)
        except (ValueError, TypeError, RecursionError):
            continue
        if not isinstance(value, dict):
            continue
        if any(value.get(k) for k in (
            "fixedPolicy", "fixed_policy", "fixedPolicyPresent",
            "legacyFixedPolicy", "platformBuiltPolicy",
        )):
            fixed = True
            seen_legacy = True
        if any(value.get(k) for k in ("batch", "batchPresent", "legacyBatch")):
            batch = True
            seen_legacy = True
        if any(value.get(k) for k in (
            "legacyHistoryOnly", "legacy_history_only", "legacy",
        )):
            seen_legacy = True
        for key in ("summaryRef", "summary_ref", "legacySummaryRef"):
            candidate = value.get(key)
            if isinstance(candidate, str) and is_b1_id(candidate):
                summary_ref = candidate
    return {
        "fixedPolicyPresent": bool(fixed),
        "batchPresent": bool(batch),
        "legacyHistoryOnly": "legacy_history_only" if seen_legacy else None,
        "summaryRef": summary_ref,
    }


def _origin_candidate(
    key: str, status: Any, time: Any, candidate_id: Any, category: str,
) -> dict[str, Any]:
    if not isinstance(key, str) or not isinstance(category, str):
        raise _invalid()
    if category not in ALLOWED_CATEGORIES:
        raise _invalid()
    if not isinstance(time, str) or not is_timestamp(time):
        raise _invalid()
    return {
        "key": key, "status": status, "time": time,
        "candidateId": candidate_id if isinstance(candidate_id, str) else "",
        "category": category,
    }


def _evidence_origin_key(
    producer: Any, category: str,
) -> tuple[str, str]:
    if not isinstance(producer, str) or not producer:
        return "unknown-local", "unknown_local"
    if producer == "unknown-local":
        return "unknown-local", "unknown_local"
    prefix = producer.split(":", 1)[0] if ":" in producer else ""
    if prefix in ALLOWED_CATEGORIES:
        return producer, prefix
    return f"{category}:{producer}", category


def _origin_status(candidates: list[dict[str, Any]]) -> str:
    recognized: list[str] = []
    nonempty_unrecognized = False
    for candidate in candidates:
        raw = candidate.get("status")
        if raw in ("verified", "rejected", "execution_error", "unknown"):
            recognized.append(raw)
        elif raw in ("unverified", "not_covered", "not_verified"):
            recognized.append("unverified")
        elif isinstance(raw, str) and raw.strip():
            nonempty_unrecognized = True
    if recognized:
        if all(item == "verified" for item in recognized):
            return "verified"
        if "verified" in recognized:
            return "mixed"
        for value in ("rejected", "execution_error", "unverified", "unknown"):
            if value in recognized:
                return value
        return "unknown"
    if nonempty_unrecognized:
        return "not_applicable"
    return "missing"


def _origins(facts: Facts, state: dict[str, Any]) -> dict[str, Any]:
    groups: dict[str, list[dict[str, Any]]] = {}
    artifact = facts.artifact
    assert artifact is not None
    for item in state["evidence"]:
        source = item.get("source")
        if source == "external":
            category = "external"
        elif source == "member":
            category = "member"
        elif item.get("isMember"):
            category = "member"
        else:
            category = "external"
        key, category = _evidence_origin_key(item.get("producerId"), category)
        candidate = _origin_candidate(
            key, item.get("status"), item.get("observedAt"),
            item.get("evidenceId"), category,
        )
        groups.setdefault(key, []).append(candidate)
    for row in facts.paths:
        path_type = row.get("path_type")
        source_id = row.get("source_record_id")
        if not isinstance(path_type, str) or not isinstance(source_id, str):
            raise _invalid()
        key = f"{path_type}:{source_id}"
        if path_type == "upstream-mirrored":
            category = "upstream"
        elif path_type == "vendor-signed":
            category = "external"
        else:
            category = "unknown_local"
        time_value = row.get("last_verified_at")
        if time_value is None:
            time_value = row.get("last_seen_at")
        candidate = _origin_candidate(
            key, row.get("status"), time_value, row.get("id"), category,
        )
        groups.setdefault(key, []).append(candidate)
    for declaration in facts.declarations:
        upstream_id = declaration.get("upstream_id")
        if not isinstance(upstream_id, str) or not upstream_id:
            raise _invalid()
        key = f"upstream:{upstream_id}"
        time_value = declaration.get("verified_at")
        if time_value is None:
            time_value = declaration.get("declared_at")
        candidate = _origin_candidate(
            key, declaration.get("verification_status"), time_value,
            declaration.get("id"), "upstream",
        )
        groups.setdefault(key, []).append(candidate)
    item_rows: list[dict[str, Any]] = []
    group_statuses: list[str] = []
    for key in sorted(groups.keys()):
        candidates = groups[key]
        status = _origin_status(candidates)
        group_statuses.append(status)
        categories = sorted({c["category"] for c in candidates})
        selected = max(
            candidates,
            key=lambda c: (
                c["time"], c["candidateId"], c["category"],
                str(c.get("status") or ""),
            ),
        )
        ref = selected["candidateId"] if is_b1_id(selected["candidateId"]) else None
        item_rows.append({
            "key": key,
            "status": status,
            "sourceCategories": categories,
            "ref": ref,
        })
    if not group_statuses:
        aggregate_status = "missing"
    elif "mixed" in group_statuses:
        aggregate_status = "mixed"
    elif "verified" in group_statuses:
        aggregate_status = "verified"
    else:
        aggregate_status = "missing"
        for candidate in (
            "rejected", "execution_error", "unverified", "unknown",
            "not_applicable", "missing",
        ):
            if candidate in group_statuses:
                aggregate_status = candidate
                break
    return {
        "status": aggregate_status,
        "groupCount": len(item_rows),
        "items": item_rows,
    }


def aggregate(facts: Facts, state: dict[str, Any]) -> dict[str, Any]:
    artifact = facts.artifact
    assert artifact is not None
    evidence_full = state["evidence"]
    evidence_counts = _counts(evidence_full)
    verified_count = evidence_counts["verified"]
    candidate_count = len(evidence_full)
    evidence_items: list[dict[str, Any]] = []
    for item in evidence_full:
        evidence_items.append({
            "evidenceId": item.get("evidenceId"),
            "predicate": item.get("predicate"),
            "status": item.get("status"),
            "source": item.get("source"),
            "observedAt": item.get("observedAt"),
            "verifiedAt": item.get("verifiedAt"),
            "attemptId": item.get("attemptId"),
        })
    sbom_items = [item for item in evidence_full if item.get("predicate") == "sbom"]
    vuln_items = [item for item in evidence_full if item.get("predicate") == "vuln"]
    evidence_gaps = {
        "sbom": _evidence_gap(sbom_items),
        "vuln": _evidence_gap(vuln_items),
    }
    manifest = state["manifest"]
    member_items = state["members"]
    member_count = len(member_items)
    member_verified = sum(1 for item in member_items if item.get("status") == "verified")
    origins = _origins(facts, state)
    return {
        "artifactId": artifact.get("id"),
        "repositoryUri": artifact.get("repository_uri"),
        "digestHex": artifact.get("digest_hex"),
        "scopeStatus": facts.scope_status,
        "evidence": {
            "items": evidence_items,
            "verifiedCount": verified_count,
            "candidateCount": candidate_count,
            "counts": evidence_counts,
            "latestObservedAt": state.get("latestObservedAt"),
            "latestVerifiedObservedAt": state.get("latestVerifiedObservedAt"),
        },
        "manifest": manifest,
        "members": {
            "items": member_items,
            "memberCount": member_count,
            "verifiedCount": member_verified,
        },
        "observations": state["observations"],
        "gaps": {
            "evidence": evidence_gaps,
            "upstream": _upstream_gap(facts),
            "vendor": _vendor_gap(facts),
            "manifest": _manifest_gap(manifest),
        },
        "origins": origins,
        "legacy": _legacy_info(facts),
    }
