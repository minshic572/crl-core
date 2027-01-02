"""Deterministic B1 detail builder and integration checks."""

from __future__ import annotations
import hashlib
import json
import re
import sys
from pathlib import Path
from tests import b1_contract as bc, b1_vectors as bv

ROOT = Path(__file__).resolve().parents[1]
ASSET_DIR = ROOT / "docs" / "contracts" / "artifact-assessment"
VECTORS_PATH, GOLDEN_PATH = ASSET_DIR / "vectors.json", ASSET_DIR / "golden.json"
HTTP_METHODS = ("GET", "HEAD")
_STATUSES = (
    "verified",
    "rejected",
    "execution_error",
    "unknown",
    "not_covered",
    "unverified",
)
_FULL = (
    "artifactId",
    "repositoryUri",
    "digest",
    "evaluatedAt",
    "scope",
    "evidence",
    "manifest",
    "members",
    "observations",
    "origins",
    "legacy",
    "actions",
)
_OK = {"ok", "verified", "match", "matched", "valid", "pass", "passed", "true"}
_ALIASES = {
    "ok": "verified",
    "pass": "verified",
    "passed": "verified",
    "mismatch": "unverified",
    "failed": "unverified",
    "missing": "unverified",
    "error": "execution_error",
    "stale": "unverified",
}
_MISSING = object()


def canonical_json(value):
    return json.dumps(
        value, sort_keys=True, ensure_ascii=False, separators=(",", ":")
    ).encode("utf-8")


def canonical_sha256(value):
    return hashlib.sha256(canonical_json(value)).hexdigest()


def _read_json(path):
    return json.loads(Path(path).read_text("utf-8"))


def load_rows(path=None):
    return _read_json(path or VECTORS_PATH)


def schema():
    return _read_json(ASSET_DIR / "detail.schema.json")


def http_method_allowed(method):
    return method in HTTP_METHODS


def http_read_response(method, status, body):
    if not http_method_allowed(method):
        raise ValueError("http_method_not_allowed")
    return status, None if method == "HEAD" else body


def _status(value, default="unknown"):
    text = value.lower() if isinstance(value, str) else ""
    return text if text in _STATUSES else _ALIASES.get(text, default)


def _ok(value):
    return str(value).lower() in _OK


def _zero():
    return {status: 0 for status in _STATUSES}


def _max(a, b):
    return b if not a else a if not b else max(a, b)


def _agg(counts):
    total = sum(counts.values())
    if not total:
        return "not_covered"
    if counts.get("verified", 0) == total:
        return "verified"
    return next(
        (
            status
            for status in ("rejected", "execution_error", "unknown", "not_covered")
            if counts.get(status)
        ),
        "unverified",
    )


def _is_full(inp):
    return isinstance(inp, dict) and all(key in inp for key in _FULL)


def _normalize_times(value):
    if isinstance(value, dict):
        return {key: _normalize_times(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_normalize_times(item) for item in value]
    return (
        value[:-1] + ".000Z"
        if isinstance(value, str)
        and re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", value)
        else value
    )


def derive_full(inp, row_id=""):
    inp = _normalize_times(inp)
    evaluated = inp.get("evaluatedAt")
    scope_raw = inp.get("scope", "active")
    scope_status = (
        scope_raw.get("status")
        if isinstance(scope_raw, dict)
        else str(scope_raw).split("_", 1)[0]
    )
    if scope_status not in ("active", "inactive"):
        scope_status = "unknown"
    raw_ev = inp.get("evidence") or []
    raw_ev = raw_ev.get("items", []) if isinstance(raw_ev, dict) else raw_ev
    ev, counts, first, by_pred, latest, latest_verified = (
        [],
        _zero(),
        {},
        {},
        None,
        None,
    )
    for index, item in enumerate(raw_ev):
        pred = str(item.get("predicate", item.get("class", "sbom"))).lower()
        pred = pred if pred in ("sbom", "vuln") else "sbom"
        status = _status(item.get("status"))
        if status == "verified" and not (
            _ok(item.get("recordBinding", "ok")) and _ok(item.get("object", "ok"))
        ):
            status = "unverified"
        observed = item.get("observedAt") or evaluated
        evidence_id = f"evd-{pred}-{index + 1:04d}"
        source = item.get("source", "member")
        source = source if source in ("member", "upstream", "vendor") else "member"
        record = {
            "evidenceId": evidence_id,
            "predicate": pred,
            "status": status,
            "source": source,
            "observedAt": observed,
            "verifiedAt": item.get("verifiedAt")
            or (evaluated if status == "verified" else None),
            "attemptId": item.get("attemptId") or f"att-{pred}-{index + 1:04d}",
        }
        ev.append(record)
        counts[status] += 1
        latest = _max(latest, observed)
        latest_verified = (
            _max(latest_verified, observed) if status == "verified" else latest_verified
        )
        first.setdefault(pred, evidence_id)
        by_pred.setdefault(pred, record)
    evidence = {
        "items": ev,
        "verifiedCount": counts["verified"],
        "candidateCount": len(ev),
        "counts": counts,
        "latestObservedAt": latest,
        "latestVerifiedObservedAt": latest_verified,
        "truncated": False,
    }
    mi = inp.get("manifest") or {}
    status = (
        mi.get("status")
        if mi.get("status") in _STATUSES
        else _status(mi.get("record", mi.get("status")))
    )
    if status == "verified" and not (
        _ok(mi.get("binding", "ok")) and _ok(mi.get("object", "ok"))
    ):
        status = "unverified"
    request = str(mi.get("request", ""))
    currentness = mi.get("currentness") or mi.get("currentity")
    if not currentness:
        currentness = (
            "current"
            if request.startswith("succeeded")
            and "complete" in request
            and "incomplete" not in request
            else "stale"
            if ("incomplete" in request or "stale" in request)
            else "unknown"
        )
    kind = mi.get("kind", mi.get("source", "single"))
    kind = kind if kind in ("single", "batch") else "single"
    suffix = (
        int(hashlib.sha256(str(row_id).encode("utf-8")).hexdigest()[:8], 16) % 10000
    )
    manifest = {
        "status": status,
        "currentness": currentness,
        "reason": mi.get("reason"),
        "source": kind,
        "verifiedAt": mi.get("verifiedAt")
        or (evaluated if status == "verified" else None),
    }
    manifests = {
        group: dict(manifest, attemptId=f"att-member-{group}-{suffix:04d}")
        for group in ("sbom", "vuln")
    }
    manifests["application"] = {
        "status": "missing", "currentness": "not_applicable", "reason": "manifest_missing",
        "source": "none", "attemptId": None, "verifiedAt": None,
    }
    raw_members = inp.get("members") or []
    raw_members = (
        raw_members.get("items", []) if isinstance(raw_members, dict) else raw_members
    )
    members_items, member_verified = [], 0
    for index, member in enumerate(raw_members):
        ident = str(member.get("id", member.get("evidenceId", ""))).lower()
        pred = member.get("predicate") or (
            "sbom"
            if "sbom" in ident
            else "vuln"
            if "vuln" in ident
            else (ev[index]["predicate"] if index < len(ev) else "sbom")
        )
        pred = pred if pred in ("sbom", "vuln") else "sbom"
        status = _status(member.get("status"))
        linked = by_pred.get(pred)
        members_items.append(
            {
                "evidenceId": member.get("evidenceId")
                or first.get(pred)
                or f"evd-{pred}-{index + 1:04d}",
                "predicate": pred,
                "status": status,
                "observedAt": member.get("observedAt")
                or (linked or {}).get("observedAt")
                or evaluated,
                "attemptId": member.get("attemptId")
                or f"att-member-{pred}-{index + 1:04d}",
            }
        )
        member_verified += status == "verified"
    members = {
        "items": members_items,
        "memberCount": len(members_items),
        "verifiedCount": member_verified,
    }
    raw_obs = inp.get("observations") or {}
    obs_items, obs_statuses = [], []
    for pred in ("sbom", "vuln"):
        value = (
            raw_obs.get("crl_" + pred, raw_obs.get(pred))
            if isinstance(raw_obs, dict)
            else None
        )
        reason = raw_obs.get(pred + "_reason") if isinstance(raw_obs, dict) else None
        if isinstance(value, dict):
            reason, value = value.get("reason", reason), value.get("status")
        elif isinstance(value, bool):
            value = "available" if value else "unavailable"
        state = value if isinstance(value, str) and value else "unknown"
        obs_items.append({"predicate": pred, "status": state, "reason": reason})
        obs_statuses.append(state)
    explicit = raw_obs.get("complete") if isinstance(raw_obs, dict) else None
    complete = (
        explicit
        if isinstance(explicit, bool)
        else all(x == "available" for x in obs_statuses)
    )
    observations = {"items": obs_items, "complete": complete}
    per_pred = {}
    for pred in ("sbom", "vuln"):
        c = _zero()
        refs = []
        for record in (item for item in ev if item["predicate"] == pred):
            c[record["status"]] += 1
            if record["status"] != "verified":
                refs.append(record["evidenceId"])
        per_pred[pred] = {
            "status": _agg(c),
            "counts": c,
            "nonVerifiedRefs": refs[:20],
            "nonVerifiedTruncated": len(refs) > 20,
        }
    gap_source = inp.get("gaps") if isinstance(inp.get("gaps"), dict) else {}
    up = (
        gap_source.get("upstream")
        or inp.get("upstream")
        or {"status": "not_applicable", "reason": "not_configured"}
    )
    up_status = up.get("status", "not_applicable")
    vendor_in = (
        gap_source.get("vendor") or inp.get("vendor") or {"status": "not_applicable"}
    )
    gaps = {
        "evidence": per_pred,
        "upstream": {
            "status": up_status,
            "reason": up.get(
                "reason", "not_configured" if up_status == "not_applicable" else None
            ),
        },
        "vendor": {"status": vendor_in.get("status", "not_applicable")},
        "manifests": {
            group: {"status": section["status"], "reason": section["reason"]}
            for group, section in manifests.items()
        },
    }
    raw_origins = inp.get("origins") or []
    if isinstance(raw_origins, dict):
        origin_list, truncated = (
            raw_origins.get("items", []),
            bool(raw_origins.get("truncated", False)),
        )
    else:
        origin_list, truncated = raw_origins, False
    origin_items, origin_counts = [], _zero()
    for orig in origin_list:
        key = str(orig.get("key", ""))
        prefix = key.split(":", 1)[0].lower()
        status = _status(orig.get("status"))
        cats = orig.get("sourceCategories") or (
            [prefix] if prefix in ("upstream", "vendor") else ["member"]
        )
        low = key.lower()
        pred = "sbom" if "sbom" in low else "vuln" if "vuln" in low else None
        ref = (
            orig.get("ref")
            or (first.get(pred) if pred else None)
            or (ev[0]["evidenceId"] if ev else None)
        )
        origin_items.append(
            {"key": key, "status": status, "sourceCategories": cats, "ref": ref}
        )
        origin_counts[status] += 1
    origins = {
        "status": _agg(origin_counts) if origin_items else "not_applicable",
        "groupCount": len(origin_items),
        "truncated": truncated,
        "items": origin_items,
    }
    raw_legacy = inp.get("legacy")
    if isinstance(raw_legacy, dict):
        fixed, batch = (
            bool(raw_legacy.get("fixedPolicyPresent", False)),
            bool(raw_legacy.get("batchPresent", False)),
        )
        history, summary_ref = (
            raw_legacy.get("legacyHistoryOnly"),
            raw_legacy.get("summaryRef"),
        )
    else:
        entries = raw_legacy or []
        blob = " ".join(str(entry).lower() for entry in entries)
        fixed, batch, history, summary_ref = (
            ("fixed" in blob or "policy" in blob),
            "batch" in blob,
            None,
            None,
        )
        for entry in entries:
            if isinstance(entry, dict):
                summary_ref = summary_ref or entry.get("summaryRef")
                history = entry.get("legacyHistoryOnly", history)
    raw_actions = inp.get("actions")
    return {
        "artifactId": inp["artifactId"],
        "repositoryUri": inp["repositoryUri"],
        "digest": inp["digest"],
        "evaluatedAt": evaluated,
        "scope": {"status": scope_status},
        "evidence": evidence,
        "manifests": manifests,
        "members": members,
        "observations": observations,
        "gaps": gaps,
        "origins": origins,
        "legacy": {
            "fixedPolicyPresent": fixed,
            "batchPresent": batch,
            "legacyHistoryOnly": history,
            "summaryRef": summary_ref,
        },
        "actions": dict(raw_actions) if isinstance(raw_actions, dict) else {},
    }


def _error_code(err):
    if isinstance(err, dict):
        for key in ("code", "keyword", "path", "message"):
            if err.get(key) not in (None, "", []):
                return re.sub(r"\s+", "_", str(err[key]))
    return re.sub(r"\s+", "_", str(err))[:120] or "invalid"


_ALT = {
    "currentity": "currentness",
    "verified_count": "verifiedCount",
    "member_count": "memberCount",
}


def _walk(root, path):
    cur = root
    for part in path.split("."):
        if isinstance(cur, dict):
            if part in cur:
                cur = cur[part]
                continue
            if part in _ALT and _ALT[part] in cur:
                cur = cur[_ALT[part]]
                continue
            if part == "empty":
                return len(cur) == 0
            if part == "present":
                return True
            if part == "count" and isinstance(cur.get("items"), list):
                return len(cur["items"])
            if part == "count" and isinstance(cur.get("memberCount"), int):
                return cur["memberCount"]
            return _MISSING
        if isinstance(cur, list):
            if part in ("length", "count", "total"):
                return len(cur)
            if part.isdigit() and int(part) < len(cur):
                cur = cur[int(part)]
                continue
            if part == "empty":
                return not cur
            return _MISSING
        return _MISSING
    return cur


def fact(name, rec, inp=None):
    if not isinstance(rec, dict):
        return _MISSING
    if name.startswith("identity."):
        field = name.split(".", 1)[1]
        return rec.get(field, _MISSING)
    if name == "policyDecisionPresent":
        actions = rec.get("actions")
        return (
            any(
                str(key).lower() in ("policydecision", "policy_decision", "policy")
                and value is not None
                for key, value in actions.items()
            )
            if isinstance(actions, dict)
            else False
        )
    if name.startswith(("manifest.", "gaps.manifest.")):
        section = rec["gaps"] if name.startswith("gaps.") else rec
        groups = section.get("manifests", {})
        key = name.rsplit(".", 1)[1]
        key = {"currentity": "currentness", "slot": "status"}.get(key, key)
        values = [_walk(groups, f"{group}.{key}") for group in ("sbom", "vuln")]
        return values[0] if values[0] == values[1] else _MISSING
    if name == "evidence.count.total":
        evidence = rec.get("evidence")
        return (
            len(evidence["items"])
            if isinstance(evidence, dict) and isinstance(evidence.get("items"), list)
            else _MISSING
        )
    if name.startswith("evidence.count."):
        status = name.rsplit(".", 1)[1]
        evidence = rec.get("evidence")
        counts = evidence.get("counts") if isinstance(evidence, dict) else None
        return counts.get(status, _MISSING) if isinstance(counts, dict) else _MISSING
    if name == "members.count":
        members = rec.get("members")
        return (
            members.get("memberCount", _MISSING)
            if isinstance(members, dict)
            else _MISSING
        )
    if name == "gaps.evidence.status":
        evidence = rec.get("evidence")
        counts = evidence.get("counts") if isinstance(evidence, dict) else None
        return _agg(counts) if isinstance(counts, dict) else _MISSING
    return _walk(rec, name)


def scenarios(rows):
    seen, result = set(), []
    for row in sorted(rows, key=lambda item: str(item.get("id", ""))):
        rid = row.get("id")
        if not isinstance(rid, str) or not rid or rid in seen:
            raise ValueError("scenario_id_invalid")
        seen.add(rid)
        result.append(
            {
                "id": rid,
                "source": row.get("source"),
                "input": row.get("input"),
                "expected": row.get("expected"),
            }
        )
    return result


def golden_doc(rows):
    listing = scenarios(rows)
    return {
        "version": 1,
        "sourceSha256": canonical_sha256(rows),
        "scenarios": listing,
        "sha256": canonical_sha256(listing),
    }


def golden_bytes(rows):
    return canonical_json(golden_doc(rows)) + b"\n"


def verify_golden(source, rows):
    try:
        raw = (
            bytes(source)
            if isinstance(source, (bytes, bytearray))
            else Path(source).read_bytes()
        )
    except OSError:
        return ["golden:unreadable"]
    if raw == golden_bytes(rows):
        return []
    try:
        doc, expected = json.loads(raw.decode("utf-8")), golden_doc(rows)
    except Exception:
        return ["golden:invalid_json"]
    if not isinstance(doc, dict):
        return ["golden:invalid_json"]
    for key, code in (
        ("sourceSha256", "source_sha256"),
        ("version", "version"),
        ("scenarios", "scenarios"),
        ("sha256", "manifest_sha256"),
    ):
        if doc.get(key) != expected[key]:
            return ["golden:" + code]
    return ["golden:bytes"]


def _as_list(value):
    if value is None:
        return []
    if isinstance(value, (str, bytes, dict)):
        return [value]
    try:
        return list(value)
    except TypeError:
        return [value]


def _raw_evidence_items(inp):
    raw = inp.get("evidence") or []
    return raw.get("items", []) if isinstance(raw, dict) else raw


def _raw_member_items(inp):
    raw = inp.get("members") or []
    return raw.get("items", []) if isinstance(raw, dict) else raw


def _expected_evidence(inp):
    rows = []
    for index, item in enumerate(_raw_evidence_items(inp)):
        if not isinstance(item, dict):
            rows.append((f"evd-sbom-{index + 1:04d}", "sbom", "unknown"))
            continue
        pred = str(item.get("predicate", item.get("class", "sbom"))).lower()
        pred = pred if pred in ("sbom", "vuln") else "sbom"
        status = _status(item.get("status"))
        if status == "verified" and not (
            _ok(item.get("recordBinding", "ok")) and _ok(item.get("object", "ok"))
        ):
            status = "unverified"
        rows.append((f"evd-{pred}-{index + 1:04d}", pred, status))
    return rows


def _expected_members(inp, expected_evidence):
    first = {}
    for eid, pred, _st in expected_evidence:
        first.setdefault(pred, eid)
    rows = []
    for index, member in enumerate(_raw_member_items(inp)):
        if not isinstance(member, dict):
            rows.append((f"evd-sbom-{index + 1:04d}", "sbom", "unknown"))
            continue
        ident = str(member.get("id", member.get("evidenceId", ""))).lower()
        pred = member.get("predicate") or (
            "sbom"
            if "sbom" in ident
            else "vuln"
            if "vuln" in ident
            else (expected_evidence[index][1] if index < len(expected_evidence) else "sbom")
        )
        pred = pred if pred in ("sbom", "vuln") else "sbom"
        status = _status(member.get("status"))
        eid = (
            member.get("evidenceId")
            or first.get(pred)
            or f"evd-{pred}-{index + 1:04d}"
        )
        rows.append((eid, pred, status))
    return rows


def _evidence_failures(evidence, expected_evidence, expected, rid):
    prefix = f"integrity:{rid}:"
    out = []
    if not isinstance(evidence, dict) or not isinstance(evidence.get("items"), list):
        return [prefix + "evidence"]
    items = evidence["items"]
    expected_verified = {
        eid for eid, _pred, status in expected_evidence if status == "verified"
    }
    if len(items) != len(expected_evidence):
        out.append(prefix + "evidence.counts")
    ids, actual_verified, computed = [], set(), _zero()
    statuses_valid = True
    for index, item in enumerate(items):
        if not isinstance(item, dict):
            out.append(prefix + "evidence.ids")
            statuses_valid = False
            continue
        eid, status = item.get("evidenceId"), item.get("status")
        if not isinstance(eid, str) or not eid:
            out.append(prefix + "evidence.ids")
        else:
            ids.append(eid)
            if status == "verified":
                actual_verified.add(eid)
        if status not in _STATUSES:
            out.append(prefix + "evidence.status")
            statuses_valid = False
        else:
            computed[status] += 1
        if index < len(expected_evidence):
            exp_eid, exp_pred, exp_status = expected_evidence[index]
            if eid != exp_eid or item.get("predicate") != exp_pred:
                out.append(prefix + "evidence.ids")
            if status != exp_status:
                out.append(prefix + "evidence.status")
    if len(set(ids)) != len(ids):
        out.append(prefix + "evidence.ids")
    if actual_verified != expected_verified:
        out.append(prefix + "evidence.verified")
    counts = evidence.get("counts")
    counts_valid = (
        isinstance(counts, dict)
        and set(counts) == set(_STATUSES)
        and all(counts.get(status) == computed[status] for status in _STATUSES)
    )
    if not counts_valid or not statuses_valid:
        out.append(prefix + "evidence.counts")
    else:
        exp_total = expected.get("evidence.count.total")
        if isinstance(exp_total, int) and len(items) != exp_total:
            out.append(prefix + "evidence.counts")
        for key, value in expected.items():
            if key.startswith("evidence.count.") and key != "evidence.count.total":
                status = key.rsplit(".", 1)[1]
                if status in _STATUSES and counts.get(status) != value:
                    out.append(prefix + "evidence.counts")
    verified_count = evidence.get("verifiedCount")
    if not isinstance(verified_count, int) or verified_count != len(actual_verified):
        out.append(prefix + "evidence.verifiedCount")
    else:
        exp_verified = expected.get("evidence.count.verified")
        if isinstance(exp_verified, int) and verified_count != exp_verified:
            out.append(prefix + "evidence.verifiedCount")
    if evidence.get("candidateCount") != len(items):
        out.append(prefix + "evidence.counts")
    if evidence.get("truncated") is not False:
        out.append(prefix + "evidence.truncated")
    return out


def _members_failures(members, expected_members, expected, rid):
    prefix = f"integrity:{rid}:"
    out = []
    if not isinstance(members, dict) or not isinstance(members.get("items"), list):
        return [prefix + "members"]
    items = members["items"]
    if len(items) != len(expected_members):
        out.append(prefix + "members.count")
    member_count = members.get("memberCount")
    if not isinstance(member_count, int) or member_count != len(items):
        out.append(prefix + "members.count")
    exp_member_count = expected.get("members.count")
    if isinstance(exp_member_count, int) and member_count != exp_member_count:
        out.append(prefix + "members.count")
    if any(key not in ("items", "memberCount", "verifiedCount") for key in members):
        out.append(prefix + "members.partial")
    if members.get("truncated") is True or (
        "visibleCount" in members and members.get("visibleCount") != len(items)
    ):
        out.append(prefix + "members.partial")
    expected_verified = {
        eid for eid, _pred, status in expected_members if status == "verified"
    }
    ids, actual_verified, computed_verified = [], set(), 0
    for index, item in enumerate(items):
        if not isinstance(item, dict):
            out.append(prefix + "members.ids")
            continue
        eid, status = item.get("evidenceId"), item.get("status")
        if not isinstance(eid, str) or not eid:
            out.append(prefix + "members.ids")
        else:
            ids.append(eid)
        if status == "verified":
            computed_verified += 1
            if isinstance(eid, str) and eid:
                actual_verified.add(eid)
        if status not in ("verified", "unknown", "not_covered"):
            out.append(prefix + "members.status")
        if index < len(expected_members):
            exp_eid, exp_pred, exp_status = expected_members[index]
            if eid != exp_eid or item.get("predicate") != exp_pred:
                out.append(prefix + "members.ids")
            if status != exp_status:
                out.append(prefix + "members.verified")
    if len(set(ids)) != len(ids):
        out.append(prefix + "members.ids")
    if actual_verified != expected_verified:
        out.append(prefix + "members.verified")
    verified_count = members.get("verifiedCount")
    if (
        not isinstance(verified_count, int)
        or verified_count != computed_verified
        or verified_count != len(expected_verified)
    ):
        out.append(prefix + "members.verifiedCount")
    exp_verified_field = expected.get("members.verifiedCount")
    if isinstance(exp_verified_field, int) and verified_count != exp_verified_field:
        out.append(prefix + "members.verifiedCount")
    return out


def _full_failures(rec, inp, rid, expected=None):
    out = []
    if not isinstance(rec, dict):
        return [f"integrity:{rid}:not_object"]
    src = inp if isinstance(inp, dict) else {}
    expected = expected if isinstance(expected, dict) else {}
    ident = src.get("identity") if isinstance(src.get("identity"), dict) else {}
    for field in ("artifactId", "repositoryUri", "digest", "evaluatedAt"):
        value = rec.get(field)
        if not isinstance(value, str) or not value:
            out.append(f"integrity:{rid}:identity.{field}")
            continue
        candidates = []
        for container in (src, ident):
            if isinstance(container, dict) and container.get(field) is not None:
                candidate = container[field]
                candidates.append(
                    _normalize_times(candidate) if field == "evaluatedAt" else candidate
                )
        for key in (f"identity.{field}", field):
            if expected.get(key) is not None:
                candidates.append(expected[key])
        if not candidates or any(value != candidate for candidate in candidates):
            out.append(f"integrity:{rid}:identity.{field}")
    for seed_key in ("seed", "randomSeed"):
        expected_seed = src.get(seed_key, ident.get(seed_key, _MISSING))
        actual_seed = rec.get(seed_key, _MISSING)
        if (
            expected_seed is not _MISSING
            and actual_seed is not _MISSING
            and actual_seed != expected_seed
        ):
            out.append(f"integrity:{rid}:seed")
    expected_evidence = _expected_evidence(src)
    expected_members = _expected_members(src, expected_evidence)
    out.extend(_evidence_failures(rec.get("evidence"), expected_evidence, expected, rid))
    out.extend(_members_failures(rec.get("members"), expected_members, expected, rid))
    for group in ("sbom", "vuln"):
        manifest = _walk(rec, f"manifests.{group}")
        if not isinstance(manifest, dict) or not manifest:
            out.append(f"integrity:{rid}:manifest")
        else:
            for key in ("slot", "status", "currentness"):
                value = manifest.get(key)
                if isinstance(value, str) and value.lower() in (
                    "unknown",
                    "stale",
                    "invalid",
                    "missing",
                    "tampered",
                ):
                    out.append(f"integrity:{rid}:manifest")
                    break
            if manifest.get("current") is False:
                out.append(f"integrity:{rid}:manifest")
    for key in ("observations", "gaps"):
        section = rec.get(key)
        if isinstance(section, dict):
            status = section.get("status")
            if isinstance(status, str) and status.lower() in (
                "unknown",
                "invalid",
                "error",
                "missing",
                "tampered",
            ):
                out.append(f"integrity:{rid}:{key}")
    actions = rec.get("actions")
    if isinstance(actions, dict):
        for key, value in actions.items():
            if (
                str(key).lower()
                in ("post", "put", "patch", "delete", "write", "mutate", "outbound")
                and value is True
            ):
                out.append(f"integrity:{rid}:policy")
    return sorted(set(out))


def _base_checks(rows):
    failures = []
    try:
        bv.check_vectors(rows)
    except ValueError as exc:
        failures.append("vectors:" + (str(exc) or "invalid"))
    if canonical_sha256(rows) != getattr(bv, "VECTORS_SHA256", None):
        failures.append("vectors:sha256")
    try:
        scenarios(rows)
    except ValueError as exc:
        failures.append("scenarios:" + (str(exc) or "invalid"))
    try:
        sch = schema()
    except Exception as exc:
        failures.append("schema:" + type(exc).__name__)
        sch = None
    try:
        contract_doc = _read_json(ASSET_DIR / "contract.json")
    except Exception as exc:
        failures.append("example:contract:" + type(exc).__name__)
        contract_doc = None
    fixture = contract_doc.get("fixture") if isinstance(contract_doc, dict) else None
    iter_rows = rows if isinstance(rows, list) else []
    full_rows = []
    for row in sorted(iter_rows, key=lambda item: str(item.get("id", ""))):
        if not isinstance(row, dict):
            continue
        inp = row.get("input") or {}
        if _is_full(inp):
            full_rows.append(
                (str(row.get("id", "")), inp, row.get("expected") or {})
            )
    full_ids = [rid for rid, _inp, _expected in full_rows]
    return sorted(set(failures)), sch, contract_doc, full_rows, full_ids, fixture


def _validate_detail_record(
    rec, inp, rid, expected, sch, contract_doc, full_ids, fixture
):
    out = []
    if sch is not None:
        try:
            errs = bc.validate_instance(sch, rec)
        except Exception as exc:
            out.append(f"schema:{rid}:{type(exc).__name__}")
            errs = None
        if errs:
            out.append(f"schema:{rid}:{_error_code(_as_list(errs)[0])}")
        if contract_doc is not None:
            try:
                errs = bc.check_example_document(sch, rec, contract_doc)
            except Exception as exc:
                out.append(f"example:{rid}:{type(exc).__name__}")
            else:
                for item in _as_list(errs):
                    out.append(f"example:{rid}:{_error_code(item)}")
    try:
        errs = bc.check_public_security(rec)
    except Exception as exc:
        out.append(f"security:{rid}:{type(exc).__name__}")
    else:
        for item in _as_list(errs):
            out.append(f"security:{rid}:{_error_code(item)}")
    out.extend(_full_failures(rec, inp, rid, expected))
    fixture_row = rid == fixture or (
        isinstance(inp, dict) and inp.get("fixture") == fixture
    )
    if len(full_ids) == 1 or fixture_row:
        if (
            canonical_sha256(rec)
            != "e1370ebad7d6648f0bdea091253890634f3f2b4329749ef506a65ee22716d94e"
        ):
            out.append(f"integrity:{rid}:full_sha256")
    for key in sorted(expected):
        actual = fact(key, rec, inp)
        if actual is _MISSING:
            out.append(f"expected_missing:{rid}:{key}")
        elif actual != expected[key]:
            out.append(f"expected_mismatch:{rid}:{key}")
    return out


def build(rows):
    failures, sch, contract_doc, full_rows, full_ids, fixture = _base_checks(rows)
    details = {}
    for rid, inp, expected in full_rows:
        try:
            rec = derive_full(inp, rid)
        except Exception as exc:
            failures.append(f"derive:{rid}:{type(exc).__name__}")
            continue
        details[rid] = rec
        failures.extend(
            _validate_detail_record(
                rec, inp, rid, expected, sch, contract_doc, full_ids, fixture
            )
        )
    return sorted(set(failures)), details


def _asset_baseline_failures(rows, golden_path=None):
    failures = []
    try:
        assets = bc.check_contract_assets()
    except Exception as exc:
        assets = [type(exc).__name__]
    if assets:
        items = assets.get("failures", assets) if isinstance(assets, dict) else assets
        if isinstance(items, (str, bytes)) or not isinstance(items, (list, tuple, set)):
            items = [items]
        failures += ["contract:" + _error_code(item) for item in items]
    try:
        legacy_sha = hashlib.sha256(
            (
                ROOT / "tests" / "fixtures" / "per_evidence_read_model_golden.json"
            ).read_bytes()
        ).hexdigest()
    except OSError:
        failures.append("legacy_golden:unreadable")
    else:
        if legacy_sha != bc.GOLDEN_SHA256:
            failures.append("legacy_golden:sha256")
    if golden_path is not None:
        failures += verify_golden(golden_path, rows)
    return failures


def _check_all_details(rows, golden_path=None):
    failures = _asset_baseline_failures(rows, golden_path)
    build_failures, details = build(rows)
    failures += build_failures
    return sorted(set(failures)), details


def _check_existing_details(rows, details, golden_path=None):
    failures = _asset_baseline_failures(rows, golden_path)
    base_failures, sch, contract_doc, full_rows, full_ids, fixture = _base_checks(
        rows
    )
    failures += base_failures
    if not isinstance(details, dict):
        failures.append("details:invalid")
        return sorted(set(failures))
    expected_ids = {rid for rid, _inp, _expected in full_rows}
    actual_ids = set(details)
    for rid in sorted(expected_ids - actual_ids, key=str):
        failures.append(f"details:{rid}:missing")
    for rid in sorted(actual_ids - expected_ids, key=str):
        failures.append(f"details:{rid}:unexpected")
    for rid, inp, expected in full_rows:
        if rid not in details:
            continue
        failures.extend(
            _validate_detail_record(
                details[rid], inp, rid, expected, sch, contract_doc, full_ids, fixture
            )
        )
    return sorted(set(failures))


def check_all(rows, golden_path=None):
    return _check_all_details(rows, golden_path)[0]


def emit(out_dir, rows, details=None):
    if details is None:
        failures, details = _check_all_details(rows)
    else:
        failures = _check_existing_details(rows, details)
    if failures:
        return sorted(set(failures))
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / "golden.json").write_bytes(golden_bytes(rows))
    detail_dir = out / "details"
    detail_dir.mkdir(exist_ok=True)
    for rid, rec in sorted(details.items()):
        (detail_dir / (re.sub(r"[^A-Za-z0-9._-]", "_", rid) + ".json")).write_bytes(
            canonical_json(rec) + b"\n"
        )
    return []


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    emit_dir = golden_path = None
    index = 0
    while index < len(args):
        arg = args[index]
        if arg in ("--emit", "--golden") and index + 1 < len(args):
            if arg == "--emit":
                emit_dir = args[index + 1]
            else:
                golden_path = args[index + 1]
            index += 2
        else:
            print("builder:usage", file=sys.stderr)
            return 2
    try:
        rows = load_rows()
    except Exception as exc:
        print("vectors:load:" + type(exc).__name__, file=sys.stderr)
        return 1
    if emit_dir is None:
        failures = check_all(rows, golden_path)
    else:
        failures, details = _check_all_details(rows, golden_path)
        if not failures:
            failures = emit(emit_dir, rows, details)
    if failures:
        print("\n".join(failures), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
