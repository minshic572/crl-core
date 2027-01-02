from __future__ import annotations

import re
from typing import Any

from .state import PRED_ORDER, PRED_SHORT
from .facts import (
    AssessmentError, is_artifact_id, is_attempt_id, is_b1_id,
    is_evidence_id, is_hex64, is_source_key, is_timestamp,
)

SIX = ("verified", "rejected", "execution_error", "unknown", "not_covered", "unverified")
EVIDENCE_STATUS = frozenset(SIX)
EVIDENCE_SOURCE = frozenset((None, "external", "member"))
MEMBER_STATUS = frozenset(("verified", "unknown", "not_covered"))
OBS_STATUS = frozenset(("available", "missing", "invalid"))
OBS_REASON = frozenset((None, "observation_missing", "object_missing",
                        "object_unreadable", "content_mismatch"))
MANIFEST_STATUS = frozenset((
    "verified", "rejected", "execution_error", "unknown",
    "not_covered", "missing", "not_applicable",
))
MANIFEST_CURRENTNESS = frozenset(("current", "stale", "unknown", "not_applicable"))
MANIFEST_SOURCE = frozenset(("single", "precise", "object_only", "none"))
MANIFEST_REASON = frozenset((
    None, "object_missing", "object_unreadable", "object_mismatch",
    "projection_invalid", "binding_or_projection_unavailable",
    "basis_unavailable", "ownership_indeterminate", "manifest_missing",
))
GAP_EVIDENCE = frozenset((
    "verified", "rejected", "execution_error", "not_covered",
    "unverified", "unknown", "mixed", "missing",
))
UPSTREAM_STATUS = frozenset(("verified", "rejected", "execution_error", "missing", "not_applicable"))
UPSTREAM_REASON = frozenset((
    None, "not_configured", "no_allowed_selector", "protected_source",
    "no_source", "unknown_local",
))
VENDOR_STATUS = frozenset(("verified", "rejected", "execution_error", "missing", "not_applicable"))
MANIFEST_GAP_STATUS = frozenset((
    "verified", "rejected", "execution_error", "not_covered",
    "stale", "missing", "invalid", "unknown",
))
ORIGIN_STATUS = frozenset((
    "verified", "mixed", "rejected", "execution_error",
    "unverified", "unknown", "not_applicable", "missing",
))
ORIGIN_GROUP_STATUS = ORIGIN_STATUS
SCOPE_STATUS = frozenset(("active", "inactive", "not_in_scope"))
SOURCE_CATEGORY = frozenset(("external", "member", "upstream", "unknown_local"))

_REPO_RE = re.compile(
    r"^oci://[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    r"(?:[.][a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*"
    r"(?::[1-9][0-9]{0,4})?/[a-z0-9]+(?:[._-][a-z0-9]+)*"
    r"(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)*$"
)
_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_FORBIDDEN = frozenset((
    "projectionBasis memberIdentity dualSource dualSourceDetails sourceDetails "
    "rawProviderResponse internalStoragePath storagePath tableName columnName "
    "diagnostics reasonCode reasonCodes originAggregate originCounts originPriority "
    "originTieBreak originTruncation policyDecision policyResult trustDecision trusted "
    "allowed eligibility recommendation recommendedAction actionReasons actionReasonCodes "
    "gates gateResults fillableBy up_to_date upToDate activeOperations limit offset "
    "cursor cursorToken batch batchResults performanceMetrics performanceCounts workUnits "
    "elapsedMs providerId tag branch commit commitPrefix digestHex legacyVerified "
    "legacyCurrent partialAssessment queuedOperation writes"
).split())


def _invalid(code: str = "invalid_assessment_projection") -> AssessmentError:
    return AssessmentError(code)


def _require(condition: bool) -> None:
    if not condition:
        raise _invalid()


def _id(value: Any) -> str:
    _require(is_b1_id(value))
    return value


def _nullable_id(value: Any) -> str | None:
    if value is None:
        return None
    return _id(value)


def _evidence_id(value: Any) -> str:
    _require(is_evidence_id(value))
    return value


def _attempt_id(value: Any) -> str | None:
    if value is None:
        return None
    _require(is_attempt_id(value))
    return value


def _timestamp(value: Any) -> str:
    _require(is_timestamp(value))
    return value


def _nullable_timestamp(value: Any) -> str | None:
    if value is None:
        return None
    return _timestamp(value)


def _bool(value: Any) -> bool:
    _require(type(value) is bool)
    return value


def _int_bound(value: Any, maximum: int, minimum: int = 0) -> int:
    _require(type(value) is int and minimum <= value <= maximum)
    return value


def _enum(value: Any, allowed: frozenset[Any]) -> Any:
    _require(value in allowed)
    return value


def _counts(value: Any) -> dict[str, int]:
    _require(isinstance(value, dict) and set(value.keys()) == set(SIX))
    result: dict[str, int] = {}
    total = 0
    for key in SIX:
        count = _int_bound(value[key], 4096)
        result[key] = count
        total += count
    _require(total <= 4096)
    return result


def _evidence_item(item: Any, predicates: frozenset[str] = frozenset(PRED_SHORT.values())) -> dict[str, Any]:
    _require(isinstance(item, dict))
    return {
        "evidenceId": _evidence_id(item.get("evidenceId")),
        "predicate": _enum(item.get("predicate"), predicates),
        "status": _enum(item.get("status"), EVIDENCE_STATUS),
        "source": _enum(item.get("source"), EVIDENCE_SOURCE),
        "observedAt": _nullable_timestamp(item.get("observedAt")),
        "verifiedAt": _nullable_timestamp(item.get("verifiedAt")),
        "attemptId": _attempt_id(item.get("attemptId")),
    }


def _evidence_section(section: Any, predicates: frozenset[str]) -> dict[str, Any]:
    _require(isinstance(section, dict))
    counts = _counts(section.get("counts"))
    verified_count = _int_bound(section.get("verifiedCount"), 4096)
    candidate_count = _int_bound(section.get("candidateCount"), 4096)
    _require(verified_count == counts["verified"])
    full = section.get("items")
    _require(isinstance(full, list) and len(full) == candidate_count)
    _require(sum(counts.values()) == candidate_count)
    items = [_evidence_item(item, predicates) for item in full[:256]]
    return {
        "items": items,
        "verifiedCount": verified_count,
        "candidateCount": candidate_count,
        "counts": counts,
        "latestObservedAt": _nullable_timestamp(section.get("latestObservedAt")),
        "latestVerifiedObservedAt": _nullable_timestamp(section.get("latestVerifiedObservedAt")),
        "truncated": len(full) > 256,
    }


def manifest_sections(sections: Any) -> dict[str, Any]:
    _require(isinstance(sections, dict) and set(sections) == {"sbom", "vuln", "application"})
    return {name: _manifest_section(value) for name, value in sections.items()}


def _manifest_section(section: Any) -> dict[str, Any]:
    _require(isinstance(section, dict))
    flight = section.get("inFlight")
    extra = {}
    if flight is not None:
        _require(isinstance(flight, dict) and is_attempt_id(flight.get("id")))
        extra["inFlight"] = {"id": flight["id"], "status": _enum(
            flight.get("status"), frozenset({"queued", "running"}))}
    return {
        **extra,
        "status": _enum(section.get("status"), MANIFEST_STATUS),
        "currentness": _enum(section.get("currentness"), MANIFEST_CURRENTNESS),
        "reason": _enum(section.get("reason"), MANIFEST_REASON),
        "source": _enum(section.get("source"), MANIFEST_SOURCE),
        "attemptId": _attempt_id(section.get("attemptId")),
        "verifiedAt": _nullable_timestamp(section.get("verifiedAt")),
    }


def _member_item(item: Any) -> dict[str, Any]:
    _require(isinstance(item, dict))
    return {
        "evidenceId": _evidence_id(item.get("evidenceId")),
        "predicate": _enum(item.get("predicate"), frozenset(("sbom", "vuln"))),
        "status": _enum(item.get("status"), MEMBER_STATUS),
        "observedAt": _nullable_timestamp(item.get("observedAt")),
        "attemptId": _attempt_id(item.get("attemptId")),
    }


def _members_section(section: Any) -> dict[str, Any]:
    _require(isinstance(section, dict))
    full = section.get("items")
    _require(isinstance(full, list) and len(full) <= 64)
    count = _int_bound(section.get("memberCount"), 64)
    verified_count = _int_bound(section.get("verifiedCount"), 64)
    _require(count == len(full))
    items = [_member_item(item) for item in full]
    _require(verified_count == sum(1 for item in items if item["status"] == "verified"))
    return {
        "items": items,
        "memberCount": count,
        "verifiedCount": verified_count,
    }


def _observations_section(section: Any) -> dict[str, Any]:
    _require(isinstance(section, dict))
    raw_items = section.get("items")
    _require(isinstance(raw_items, list) and len(raw_items) == 2)
    items: list[dict[str, Any]] = []
    for index, item in enumerate(raw_items):
        _require(isinstance(item, dict))
        predicate = _enum(item.get("predicate"), frozenset(("sbom", "vuln")))
        expected = "sbom" if index == 0 else "vuln"
        _require(predicate == expected)
        items.append({
            "predicate": predicate,
            "status": _enum(item.get("status"), OBS_STATUS),
            "reason": _enum(item.get("reason"), OBS_REASON),
        })
    complete = _enum(section.get("complete"), frozenset((True, False)))
    _require(complete == all(item["status"] == "available" for item in items))
    return {"items": items, "complete": complete}


def _evidence_gap(section: Any) -> dict[str, Any]:
    _require(isinstance(section, dict))
    counts = _counts(section.get("counts"))
    refs_full = section.get("nonVerifiedRefs")
    _require(isinstance(refs_full, list) and len(refs_full) <= 4096)
    its_refs = [_evidence_id(value) for value in refs_full[:64]]
    return {
        "status": _enum(section.get("status"), GAP_EVIDENCE),
        "counts": counts,
        "nonVerifiedRefs": its_refs,
        "nonVerifiedTruncated": len(refs_full) > 64,
    }


def _gaps_section(section: Any) -> dict[str, Any]:
    _require(isinstance(section, dict))
    evidence = section.get("evidence")
    _require(isinstance(evidence, dict))
    upstream = section.get("upstream")
    vendor = section.get("vendor")
    manifests = section.get("manifests")
    _require(isinstance(upstream, dict) and isinstance(vendor, dict) and isinstance(manifests, dict))
    return {
        "evidence": {
            name: _evidence_gap(evidence.get(name)) for name in PRED_ORDER
            if name != "provenance" or name in evidence
        },
        "upstream": {
            "status": _enum(upstream.get("status"), UPSTREAM_STATUS),
            "reason": _enum(upstream.get("reason"), UPSTREAM_REASON),
        },
        "vendor": {
            "status": _enum(vendor.get("status"), VENDOR_STATUS),
        },
        "manifests": {name: {
            "status": _enum(manifest.get("status"), MANIFEST_GAP_STATUS),
            "reason": _enum(manifest.get("reason"), MANIFEST_REASON),
        } for name, manifest in manifests.items()},
    }


def _origin_item(item: Any) -> dict[str, Any]:
    _require(isinstance(item, dict))
    key = item.get("key")
    _require(is_source_key(key))
    categories_full = item.get("sourceCategories")
    _require(isinstance(categories_full, list) and 1 <= len(categories_full) <= 4)
    categories: list[str] = []
    for value in categories_full:
        _require(value in SOURCE_CATEGORY)
        categories.append(value)
    _require(len(set(categories)) == len(categories))
    return {
        "key": key,
        "status": _enum(item.get("status"), ORIGIN_GROUP_STATUS),
        "sourceCategories": categories,
        "ref": _nullable_id(item.get("ref")),
    }


def _origins_section(section: Any) -> dict[str, Any]:
    _require(isinstance(section, dict))
    count = _int_bound(section.get("groupCount"), 4096)
    full = section.get("items")
    _require(isinstance(full, list) and len(full) == count)
    items = [_origin_item(item) for item in full[:64]]
    return {
        "status": _enum(section.get("status"), ORIGIN_STATUS),
        "groupCount": count,
        "truncated": len(full) > 64,
        "items": items,
    }


def _legacy_section(section: Any) -> dict[str, Any]:
    _require(isinstance(section, dict))
    marker = section.get("legacyHistoryOnly")
    _require(marker is None or marker == "legacy_history_only")
    return {
        "fixedPolicyPresent": _bool(section.get("fixedPolicyPresent")),
        "batchPresent": _bool(section.get("batchPresent")),
        "legacyHistoryOnly": marker,
        "summaryRef": _nullable_id(section.get("summaryRef")),
    }


def _scan_forbidden(value: Any) -> None:
    if isinstance(value, dict):
        for key, item in value.items():
            if key in _FORBIDDEN:
                raise _invalid("forbidden_public_field")
            _scan_forbidden(item)
    elif isinstance(value, list):
        for item in value:
            _scan_forbidden(item)


def serialize(aggregate: Any, evaluated_at: str) -> dict[str, Any]:
    _require(isinstance(aggregate, dict))
    artifact_id = aggregate.get("artifactId")
    _require(is_artifact_id(artifact_id))
    repository_uri = aggregate.get("repositoryUri")
    _require(
        isinstance(repository_uri, str)
        and len(repository_uri) <= 255
        and bool(_REPO_RE.match(repository_uri))
    )
    digest_hex = aggregate.get("digestHex")
    _require(is_hex64(digest_hex))
    digest = "sha256:" + digest_hex
    _require(bool(_DIGEST_RE.match(digest)))
    _require(is_timestamp(evaluated_at))
    gaps = _gaps_section(aggregate.get("gaps"))
    scope_status = _enum(aggregate.get("scopeStatus"), SCOPE_STATUS)
    result = {
        "artifactId": artifact_id,
        "repositoryUri": repository_uri,
        "digest": digest,
        "evaluatedAt": evaluated_at,
        "scope": {"status": scope_status},
        "evidence": _evidence_section(aggregate.get("evidence"), frozenset(gaps["evidence"])),
        "manifests": manifest_sections(aggregate.get("manifests")),
        "members": _members_section(aggregate.get("members")),
        "observations": _observations_section(aggregate.get("observations")),
        "gaps": gaps,
        "origins": _origins_section(aggregate.get("origins")),
        "legacy": _legacy_section(aggregate.get("legacy")),
        "actions": {},
    }
    _scan_forbidden(result)
    return result
