import base64, copy, hashlib, hmac, json, re, unittest
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
DIR = ROOT / "docs/contracts/artifact-assessment"

def load(name: str) -> dict: return json.loads((DIR / name).read_text())

SCHEMA = load("detail.schema.json"); BASE = load("contract.json"); EXAMPLE = load("example.json"); BATCH = load("batch.json")
CANARY = BATCH["samples"]["canary"]["token"]; CUR = BATCH["samples"]["cursor"]
KEY = bytes.fromhex(CUR["keyHex"]); KEY_ID = bytes.fromhex(CUR["keyIdHex"])
ART_RE = re.compile(SCHEMA["$defs"]["artifactId"]["pattern"]); ID_RE = re.compile(r"^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$")
INVALID = "Invalid assessment request."
BAD = ("invalid_assessment_request", "invalid_cursor", "tampered", "collection_mismatch", "cross_artifact", "expired", "context_mismatch", "out_of_range")
MESSAGES = {k: INVALID for k in BAD} | {"invalid_artifact_id": "Invalid artifact identifier.", "artifact_not_found": "Artifact not found.", "assessment_unavailable": "Assessment is unavailable.", "invalid_assessment_projection": "Assessment projection is invalid.", "request_failed": "Request could not be completed."}
STATUS = {k: 400 for k in BAD} | {"expired": 410, "context_mismatch": 409, "invalid_artifact_id": 400, "artifact_not_found": 404, "assessment_unavailable": 503, "invalid_assessment_projection": 500, "request_failed": 500}
SUMMARY_PATHS = (
    "artifactId", "repositoryUri", "digest", "evaluatedAt", "scope.status",
    "evidence.verifiedCount", "evidence.candidateCount", "evidence.counts.verified", "evidence.counts.rejected", "evidence.counts.execution_error",
    "evidence.counts.unknown", "evidence.counts.not_covered", "evidence.counts.unverified", "evidence.latestObservedAt", "evidence.latestVerifiedObservedAt",
    *(f"manifests.{group}.{field}" for group in ("sbom", "vuln", "application")
      for field in ("status", "currentness", "reason", "source", "attemptId", "verifiedAt")),
    "members.memberCount", "members.verifiedCount",
    "legacy.fixedPolicyPresent", "legacy.batchPresent", "legacy.legacyHistoryOnly", "legacy.summaryRef",
)

def deref(node: dict, root: dict = SCHEMA) -> dict:
    while "$ref" in node:
        cur = root
        for part in node["$ref"][2:].split("/"): cur = cur[part]
        node = cur
    return node

def type_ok(v: Any, t: Any) -> bool:
    if isinstance(t, list): return any(type_ok(v, x) for x in t)
    if t == "integer": return isinstance(v, int) and not isinstance(v, bool)
    return {"object": isinstance(v, dict), "array": isinstance(v, list), "string": isinstance(v, str), "boolean": isinstance(v, bool), "null": v is None}.get(t, False)

def validate(v: Any, s: dict, root: dict = SCHEMA, path: str = "$") -> list[str]:
    n = deref(s, root); e: list[str] = []
    if "type" in n and not type_ok(v, n["type"]): return [f"{path}:type"]
    if "enum" in n and v not in n["enum"]: e.append(f"{path}:enum")
    if isinstance(v, str):
        if "pattern" in n and re.search(n["pattern"], v) is None: e.append(f"{path}:pattern")
        if "minLength" in n and len(v) < n["minLength"]: e.append(f"{path}:minLength")
        if "maxLength" in n and len(v) > n["maxLength"]: e.append(f"{path}:maxLength")
    if isinstance(v, int) and not isinstance(v, bool):
        if "minimum" in n and v < n["minimum"]: e.append(f"{path}:min")
        if "maximum" in n and v > n["maximum"]: e.append(f"{path}:max")
    if isinstance(v, list):
        if "minItems" in n and len(v) < n["minItems"]: e.append(f"{path}:minItems")
        if "maxItems" in n and len(v) > n["maxItems"]: e.append(f"{path}:maxItems")
        if "items" in n:
            for i, x in enumerate(v): e.extend(validate(x, n["items"], root, f"{path}[{i}]"))
    if isinstance(v, dict):
        for k in n.get("required", []):
            if k not in v: e.append(f"{path}:missing:{k}")
        props = n.get("properties", {})
        for k, x in v.items():
            if k in props: e.extend(validate(x, props[k], root, f"{path}.{k}"))
            elif n.get("additionalProperties") is False: e.append(f"{path}:extra:{k}")
    return e

def paths_of(o: Any, prefix: str = "") -> set[str]:
    if not isinstance(o, dict) or not o: return {prefix} if prefix else set()
    out: set[str] = set()
    for k, v in o.items(): out |= paths_of(v, f"{prefix}.{k}" if prefix else k)
    return out

def all_keys(o: Any) -> set[str]: return {p for path in paths_of(o) for p in path.split(".")}

def project_summary(d: dict) -> dict:
    e = d["evidence"]; c = e["counts"]
    return {"artifactId": d["artifactId"], "repositoryUri": d["repositoryUri"], "digest": d["digest"], "evaluatedAt": d["evaluatedAt"], "scope": {"status": d["scope"]["status"]}, "evidence": {"verifiedCount": e["verifiedCount"], "candidateCount": e["candidateCount"], "counts": dict(c), "latestObservedAt": e["latestObservedAt"], "latestVerifiedObservedAt": e["latestVerifiedObservedAt"]}, "manifests": dict(d["manifests"]), "members": {"memberCount": d["members"]["memberCount"], "verifiedCount": d["members"]["verifiedCount"]}, "legacy": dict(d["legacy"])}

def check_summary(s: Any) -> list[str]:
    if not isinstance(s, dict): return ["summary-type"]
    e: list[str] = []
    if paths_of(s) != set(SUMMARY_PATHS): e.append("leaf-set")
    forbidden = set(BASE["forbidden"]) | set(BATCH["batchSummary"]["forbiddenKeys"]) | set(BATCH["samples"]["canary"]["forbiddenSummaryKeys"])
    if all_keys(s) & forbidden: e.append("forbidden-key")
    if CANARY in json.dumps(s): e.append("canary")
    return e

def schema_has(path: str) -> bool:
    node: dict = SCHEMA
    for part in path.split("."):
        node = deref(node); props = node.get("properties", {})
        if part not in props: return False
        node = props[part]
    return True

def error_result(code: str) -> dict: return {"status": STATUS[code], "code": code, "message": MESSAGES[code]}
def error_envelope(code: str) -> dict: return {"error": {"code": code, "message": MESSAGES[code], "requestId": "req-0001"}}
def item_error(code: str) -> dict: return {"code": code, "message": MESSAGES[code], "requestId": "req-0001"}

def check_envelope(resp: dict, code: str) -> list[str]:
    e = validate(resp, {"$ref": "#/$defs/error"}) + ([] if set(resp) == {"error"} else ["envelope-keys"])
    err = resp.get("error", {})
    if err.get("code") != code or err.get("message") != MESSAGES[code]: e.append("error-value")
    txt = json.dumps(resp)
    e.extend("leak" for x in (CANARY, KEY.hex(), "Traceback", "docs/", "evc1.") if x in txt)
    return e

def check_batch(resp: dict, expected: list[str]) -> list[str]:
    if set(resp) != {"items"} or not isinstance(resp.get("items"), list): return ["response-keys"]
    e: list[str] = []; items = resp["items"]; evals: set[str] = set()
    if [i.get("artifactId") for i in items] != expected: e.append("order")
    for i in items:
        st = i.get("status")
        if st == "available":
            if set(i) != {"artifactId", "status", "summary"}: e.append("available-keys")
            s = i.get("summary", {}); e.extend(check_summary(s))
            if not isinstance(s, dict) or s.get("artifactId") != i.get("artifactId"): e.append("summary-id")
            if isinstance(s, dict): evals.add(s.get("evaluatedAt"))
        elif st == "unavailable":
            if set(i) != {"artifactId", "status", "error"}: e.append("unavailable-keys")
            err = i.get("error", {})
            if set(err) != {"code", "message", "requestId"}: e.append("item-error-keys")
            code = err.get("code")
            if code not in ("artifact_not_found", "invalid_assessment_projection") or err.get("message") != MESSAGES.get(code, ""): e.append("item-error-value")
            rid = str(err.get("requestId", ""))
            if ID_RE.fullmatch(rid) is None or not (3 <= len(rid) <= 64): e.append("request-id")
        else: e.append("status")
    if len(evals) > 1: e.append("evaluated-at")
    if CANARY in json.dumps(resp): e.append("canary")
    return e

def b64(raw: bytes) -> str: return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

def pack_cursor(art: str, collection: int, limit: int, offset: int, issued: int, evaluated: int, fp: bytes, key_id: bytes) -> bytes:
    p = bytes([1]) + key_id + art.encode("ascii") + bytes([collection, limit]) + offset.to_bytes(2, "big") + issued.to_bytes(8, "big") + evaluated.to_bytes(8, "big") + fp
    assert len(p) == 129
    return p

def make_cursor(*, art: str, collection: int = 1, limit: int = 100, offset: int = 100, issued: int = CUR["issuedAt"], evaluated: int = CUR["evaluatedAt"], fp: bytes = bytes.fromhex(CUR["snapshotFingerprintHex"]), key: bytes = KEY, key_id: bytes = KEY_ID) -> str:
    p = pack_cursor(art, collection, limit, offset, issued, evaluated, fp, key_id)
    return "evc1." + b64(p + hmac.new(key, b"evc1\x00" + p, hashlib.sha256).digest())

def parse_cursor(token: str) -> dict | None:
    if not isinstance(token, str) or re.fullmatch(r"evc1\.[A-Za-z0-9_-]{215}", token) is None or len(token) != 220: return None
    body = token[5:]
    try: raw = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
    except Exception: return None
    if len(raw) != 161 or b64(raw) != body: return None
    p, mac = raw[:129], raw[129:]
    try: art = p[9:77].decode("ascii")
    except UnicodeDecodeError: return None
    return {"version": p[0], "key_id": p[1:9], "artifact_id": art, "collection": p[77], "limit": p[78], "offset": int.from_bytes(p[79:81], "big"), "issued": int.from_bytes(p[81:89], "big"), "evaluated": int.from_bytes(p[89:97], "big"), "fp": p[97:129], "payload": p, "mac": mac}

def classify(token: str, *, path_id: str, keys: dict[bytes, bytes], now_ms: int, limit: int | None, total: int, snapshot: bytes) -> dict:
    if limit is not None and not (1 <= limit <= 100): return error_result("out_of_range")
    c = parse_cursor(token)
    if c is None: return error_result("invalid_cursor")
    key = keys.get(c["key_id"])
    if key is None: return error_result("invalid_cursor")
    if not hmac.compare_digest(hmac.new(key, b"evc1\x00" + c["payload"], hashlib.sha256).digest(), c["mac"]): return error_result("tampered")
    if c["collection"] != 1: return error_result("collection_mismatch")
    if c["artifact_id"] != path_id: return error_result("cross_artifact")
    if now_ms >= c["issued"] + 600000: return error_result("expired")
    if limit is not None and limit != c["limit"]: return error_result("context_mismatch")
    if snapshot != c["fp"]: return error_result("context_mismatch")
    if not (1 <= c["offset"] < total): return error_result("out_of_range")
    return {"status": 200, "code": None, "message": None, "nextOffset": c["offset"], "pageLimit": c["limit"], "evaluatedAtMs": c["evaluated"], "issuedAtMs": c["issued"], "fingerprint": c["fp"].hex()}

def parse_limit(raw: str | None) -> dict:
    if raw is None: return {"status": 200, "limit": 50}
    if re.fullmatch(r"0|[1-9][0-9]*", raw) is None: return error_result("invalid_assessment_request")
    n = int(raw)
    return {"status": 200, "limit": n} if 1 <= n <= 100 else error_result("out_of_range")

def parse_detail(pairs: list[tuple[str, str]]) -> dict:
    keys = [k for k, _ in pairs]
    if any(k not in ("evidenceLimit", "evidenceCursor") for k in keys) or keys.count("evidenceLimit") > 1 or keys.count("evidenceCursor") > 1: return error_result("invalid_assessment_request")
    lim = parse_limit(next((v for k, v in pairs if k == "evidenceLimit"), None))
    if lim["status"] != 200: return lim
    return {"status": 200, "limit": lim["limit"], "cursor": next((v for k, v in pairs if k == "evidenceCursor"), None)}

def parse_batch(pairs: list[tuple[str, str]]) -> dict:
    if any(k != "artifactId" for k, _ in pairs) or not (1 <= len(pairs) <= 20): return error_result("invalid_assessment_request")
    vals = [v for _, v in pairs]
    if any(ART_RE.fullmatch(v) is None for v in vals): return error_result("invalid_artifact_id")
    return {"status": 200, "ids": sorted(set(vals)), "raw": len(pairs)}

def counts_of(items: list[dict]) -> dict[str, int]:
    c = {k: 0 for k in ("verified", "rejected", "execution_error", "unknown", "not_covered", "unverified")}
    for i in items: c[i["status"]] += 1
    return c

def make_evidence(n: int, t: str = "2026-12-20T10:00:00.000Z", prefix: str = "evd") -> list[dict]:
    out = []
    for i in range(n):
        p = "sbom" if i % 2 == 0 else "vuln"
        out.append({"evidenceId": f"{prefix}-{p}-{i:04d}", "predicate": p, "status": "verified", "source": "external", "observedAt": t, "verifiedAt": "2026-12-20T11:00:00.000Z", "attemptId": f"att-{p}-{i:04d}"})
    return out

def make_members(n: int) -> list[dict]:
    return [{"evidenceId": f"mem-{i:04d}", "predicate": "sbom" if i % 2 == 0 else "vuln", "status": "verified", "observedAt": "2026-12-20T10:00:00.000Z", "attemptId": f"att-mem-{i:04d}"} for i in range(n)]

MEMBER_PREMISE_KEYS = (
    'count', 'memberEvidenceIdPattern', 'singleAttemptIdPattern', 'candidateSource',
    'candidateCurrent', 'candidateStatus', 'recordStatus', 'bindingStatus',
    'bindingTarget', 'objectReadable',
)
MEMBER_PREMISE_FROZEN = {
    'count': 64,
    'memberEvidenceIdPattern': 'mem-{i:04d}',
    'singleAttemptIdPattern': 'att-mem-{i:04d}',
    'candidateSource': 'single',
    'candidateCurrent': True,
    'candidateStatus': 'success',
    'recordStatus': 'passed',
    'bindingStatus': 'passed',
    'bindingTarget': 'detail-artifact',
    'objectReadable': True,
}

def member_backing(premise: dict, artifact_id: str) -> list[dict]:
    out: list[dict] = []
    for i in range(premise['count']):
        eid = premise['memberEvidenceIdPattern'].format(i=i)
        aid = premise['singleAttemptIdPattern'].format(i=i)
        out.append({
            'evidenceId': eid,
            'predicate': 'sbom' if i % 2 == 0 else 'vuln',
            'attemptId': aid,
            'observedAt': '2026-12-20T10:00:00.000Z',
            'candidate': {'source': premise['candidateSource'], 'current': premise['candidateCurrent'], 'status': premise['candidateStatus'], 'attemptId': aid},
            'record': {'status': premise['recordStatus'], 'evidenceId': eid, 'attemptId': aid},
            'binding': {'status': premise['bindingStatus'], 'artifactId': artifact_id if premise['bindingTarget'] == 'detail-artifact' else premise['bindingTarget'], 'evidenceId': eid, 'attemptId': aid},
            'object': {'readable': premise['objectReadable'], 'evidenceId': eid},
        })
    return out

def members_from_backing(backing: list[dict], artifact_id: str) -> dict:
    items = []
    for b in backing:
        verified = (
            b.get('candidate', {}).get('source') == 'single'
            and b.get('candidate', {}).get('current') is True
            and b.get('candidate', {}).get('status') == 'success'
            and b.get('candidate', {}).get('attemptId') == b.get('attemptId')
            and b.get('record', {}).get('status') == 'passed'
            and b.get('record', {}).get('evidenceId') == b.get('evidenceId')
            and b.get('record', {}).get('attemptId') == b.get('attemptId')
            and b.get('binding', {}).get('status') == 'passed'
            and b.get('binding', {}).get('artifactId') == artifact_id
            and b.get('binding', {}).get('evidenceId') == b.get('evidenceId')
            and b.get('binding', {}).get('attemptId') == b.get('attemptId')
            and b.get('object', {}).get('readable') is True
            and b.get('object', {}).get('evidenceId') == b.get('evidenceId')
        )
        items.append({'evidenceId': b.get('evidenceId'), 'predicate': b.get('predicate'), 'status': 'verified' if verified else 'rejected', 'observedAt': b.get('observedAt'), 'attemptId': b.get('attemptId')})
    return members_obj(items)

def check_member_premise(premise: Any, backing: list[dict], members: dict, artifact_id: str) -> list[str]:
    if not isinstance(premise, dict): return ['premise-type']
    e: list[str] = []
    for k in MEMBER_PREMISE_KEYS:
        if k not in premise: e.append(f'premise-missing:{k}')
    if e: return e
    if set(premise) != set(MEMBER_PREMISE_KEYS): e.append('premise-extra')
    if premise != MEMBER_PREMISE_FROZEN: e.append('premise-frozen')
    if not isinstance(backing, list) or premise['count'] != len(backing): e.append('backing-count')
    if not isinstance(members, dict) or premise['count'] != len(members.get('items', [])): e.append('members-count')
    if not isinstance(backing, list) or not isinstance(members, dict): return e
    if premise['candidateSource'] != 'single' or premise['candidateCurrent'] is not True or premise['candidateStatus'] != 'success': e.append('candidate-premise')
    if premise['recordStatus'] != 'passed' or premise['bindingStatus'] != 'passed' or premise['objectReadable'] is not True: e.append('binding-premise')
    if premise['bindingTarget'] != 'detail-artifact': e.append('binding-target')
    seen_e: set[str] = set(); seen_a: set[str] = set()
    for i, b in enumerate(backing):
        exp_e = premise['memberEvidenceIdPattern'].format(i=i)
        exp_a = premise['singleAttemptIdPattern'].format(i=i)
        if b.get('evidenceId') != exp_e: e.append(f'member-id:{i}')
        if b.get('attemptId') != exp_a: e.append(f'attempt-id:{i}')
        if b.get('evidenceId') in seen_e: e.append(f'dup-evidence:{i}')
        if b.get('attemptId') in seen_a: e.append(f'dup-attempt:{i}')
        seen_e.add(b.get('evidenceId')); seen_a.add(b.get('attemptId'))
        c = b.get('candidate', {}); r = b.get('record', {}); bd = b.get('binding', {}); o = b.get('object', {})
        if (c.get('source'), c.get('current'), c.get('status'), c.get('attemptId')) != ('single', True, 'success', exp_a): e.append(f'candidate:{i}')
        if (r.get('status'), r.get('evidenceId'), r.get('attemptId')) != ('passed', exp_e, exp_a): e.append(f'record:{i}')
        if (bd.get('status'), bd.get('artifactId'), bd.get('evidenceId'), bd.get('attemptId')) != ('passed', artifact_id, exp_e, exp_a): e.append(f'binding:{i}')
        if (o.get('readable'), o.get('evidenceId')) != (True, exp_e): e.append(f'object:{i}')
    items = members.get('items', [])
    if [m.get('evidenceId') for m in items] != [b.get('evidenceId') for b in backing]: e.append('member-links')
    if any((m.get('status'), m.get('attemptId')) != ('verified', b.get('attemptId')) for m, b in zip(items, backing)): e.append('member-verified')
    if (members.get('memberCount'), members.get('verifiedCount')) != (premise['count'], premise['count']): e.append('member-counts')
    return e

def members_obj(items: list[dict]) -> dict: return {"items": items, "memberCount": len(items), "verifiedCount": sum(i["status"] == "verified" for i in items)}

def detail_for(art: str, items: list[dict], *, repo: str = EXAMPLE["repositoryUri"], digest: str = EXAMPLE["digest"], scope: str = "active", evaluated: str = EXAMPLE["evaluatedAt"], members: dict | None = None) -> dict:
    d = copy.deepcopy(EXAMPLE); d.update({"artifactId": art, "repositoryUri": repo, "digest": digest, "scope": {"status": scope}, "evaluatedAt": evaluated})
    c = counts_of(items); times = [i["observedAt"] for i in items if i["observedAt"]]; vtimes = [i["observedAt"] for i in items if i["status"] == "verified" and i["observedAt"]]
    d["evidence"].update({"items": items, "verifiedCount": c["verified"], "candidateCount": len(items), "counts": c, "latestObservedAt": max(times) if times else None, "latestVerifiedObservedAt": max(vtimes) if vtimes else None, "truncated": False})
    if members is not None: d["members"] = members
    return d

def ordered(items: list[dict]) -> list[dict]: return sorted(items, key=lambda x: (0 if x["predicate"] == "sbom" else 1, x["evidenceId"]))

def pages(full: dict, limit: int) -> list[tuple[dict, bool]]:
    its = ordered(full["evidence"]["items"]); out = []
    for off in range(0, len(its), limit):
        p = copy.deepcopy(full); p["evidence"]["items"] = its[off:off + limit]
        out.append((p, off + limit < len(its)))
    return out

def check_pages(ps: list[dict], full_items: list[dict], limit: int) -> list[str]:
    e: list[str] = []; exp = ordered(full_items); got: list[str] = []; base = ""
    for p in ps:
        e.extend(validate(p, SCHEMA))
        if not (1 <= limit <= 100) or len(p["evidence"]["items"]) > limit: e.append("page-cap")
        if p["evidence"]["truncated"] is not False or p["evidence"]["candidateCount"] != len(exp): e.append("logical")
        got.extend(i["evidenceId"] for i in p["evidence"]["items"])
        if [i["evidenceId"] for i in p["evidence"]["items"]] != [i["evidenceId"] for i in ordered(p["evidence"]["items"])]: e.append("order")
        stable = json.dumps({"e": p["evaluatedAt"], "m": p["manifests"], "mem": p["members"], "o": p["origins"], "l": p["legacy"], "a": p["actions"], "c": p["evidence"]["counts"], "v": p["evidence"]["verifiedCount"], "n": p["evidence"]["candidateCount"], "lo": p["evidence"]["latestObservedAt"], "lv": p["evidence"]["latestVerifiedObservedAt"]}, sort_keys=True)
        if not base: base = stable
        elif stable != base: e.append("stable")
    if got != [i["evidenceId"] for i in exp]: e.append("union")
    return e

def check_projection(d: dict) -> list[str]:
    e: list[str] = []
    if d["evidence"]["candidateCount"] > 4096 or len(d["evidence"]["items"]) > 4096: e.append("evidence-cap")
    if len(d["members"]["items"]) > 64 or d["members"]["memberCount"] > 64: e.append("members-cap")
    return e

def fingerprint(d: dict, facts: list[dict]) -> str:
    s = copy.deepcopy(d); s.pop("evaluatedAt", None)
    s["evidence"].pop("items", None); s["evidence"].pop("truncated", None); s["evidenceFacts"] = ordered(facts)
    return hashlib.sha256(json.dumps(s, sort_keys=True, separators=(",", ":")).encode()).hexdigest()

class W3DContractTests(unittest.TestCase):
    def test_d_acc_01_summary_subset(self) -> None:
        self.assertEqual(BATCH["baseContractVersion"], BASE["contractVersion"])
        self.assertTrue(all((ROOT / p).is_file() for p in BATCH["sources"].values()))
        self.assertEqual(validate(EXAMPLE, SCHEMA), [])
        s = BATCH["samples"]["fullSummary"]
        self.assertEqual(s, project_summary(EXAMPLE)); self.assertEqual(check_summary(s), [])
        self.assertEqual(tuple(BATCH["batchSummary"]["leafPaths"]), SUMMARY_PATHS)
        self.assertEqual(BATCH["batchSummary"]["rootKeys"], BASE["summary"])
        self.assertTrue(all(schema_has(p) for p in SUMMARY_PATHS))
        self.assertTrue(set(SUMMARY_PATHS) <= paths_of(EXAMPLE))
        for extra, val in (("actions", {}), ("observations", []), ("gaps", {}), ("origins", {}), ("evidence.items", []), ("members.items", []), ("evidence.truncated", False)):
            m = copy.deepcopy(s); cur = m; parts = extra.split(".")
            for p in parts[:-1]: cur = cur[p]
            cur[parts[-1]] = val
            self.assertNotEqual(check_summary(m), [], extra)
        m = copy.deepcopy(EXAMPLE); m["x-extra"] = 1
        self.assertNotEqual(validate(m, SCHEMA), [])

    def test_d_acc_02_batch_order_dedupe(self) -> None:
        al = BATCH["samples"]["aliases"]; A, B = al["A"], al["B"]; bo = BATCH["samples"]["batchOrder"]
        self.assertEqual(len(A), 68); self.assertIsNotNone(ART_RE.fullmatch(A)); self.assertLess(A, B)
        parsed = parse_batch([("artifactId", al[x]) for x in bo["requestAliases"]])
        self.assertEqual((parsed["status"], parsed["raw"], parsed["ids"]), (200, 3, [A, B]))
        self.assertEqual(bo["expectedOrderAliases"], ["A", "B"])
        items = []
        for aid in parsed["ids"]:
            sm = copy.deepcopy(BATCH["samples"]["fullSummary"]); sm["artifactId"] = aid
            items.append({"artifactId": aid, "status": "available", "summary": sm})
        resp = {"items": items}
        self.assertEqual(check_batch(resp, parsed["ids"]), [])
        self.assertEqual({i["summary"]["evaluatedAt"] for i in items}, {bo["sharedEvaluatedAt"]})
        self.assertNotEqual(check_batch({"items": list(reversed(items))}, parsed["ids"]), [])
        self.assertNotEqual(check_batch({"items": [items[0], items[0]]}, parsed["ids"]), [])

    def test_d_acc_03_scope_repo_isolation(self) -> None:
        al = BATCH["samples"]["aliases"]; sc = BATCH["samples"]["scope"]; facts = sc["facts"]; details = {}
        for a, f in facts.items():
            d = detail_for(al[a], make_evidence(f["verifiedCount"], f["latestObservedAt"], f"ev{a.lower()}"), repo=f["repositoryUri"], digest=f["digest"], scope=f["scope"], evaluated=EXAMPLE["evaluatedAt"])
            self.assertEqual(validate(d, SCHEMA), []); details[a] = d
        self.assertEqual(facts["Z"]["digest"], facts["W"]["digest"]); self.assertNotEqual(facts["Z"]["repositoryUri"], facts["W"]["repositoryUri"])
        sums = {a: project_summary(d) for a, d in details.items()}
        for a, f in facts.items():
            s = sums[a]; ev = s["evidence"]
            self.assertEqual((s["scope"]["status"], s["repositoryUri"], ev["verifiedCount"], ev["candidateCount"], ev["latestObservedAt"], ev["latestVerifiedObservedAt"]), (f["scope"], f["repositoryUri"], f["verifiedCount"], f["candidateCount"], f["latestObservedAt"], f["latestVerifiedObservedAt"]))
        self.assertNotEqual(sums["Z"]["evidence"], sums["W"]["evidence"]); self.assertEqual(sums["Z"]["repositoryUri"], facts["Z"]["repositoryUri"])
        self.assertEqual(check_envelope(error_envelope("artifact_not_found"), "artifact_not_found"), [])
        parsed = parse_batch([("artifactId", al[a]) for a in sc["batchRequestAliases"]])
        self.assertEqual(parsed["ids"], [al[a] for a in sc["expectedBatchOrderAliases"]])
        items = []
        for aid in parsed["ids"]:
            a = next(k for k, v in al.items() if v == aid)
            if a in sc["missingAliases"]: items.append({"artifactId": aid, "status": "unavailable", "error": item_error("artifact_not_found")})
            else: items.append({"artifactId": aid, "status": "available", "summary": copy.deepcopy(sums[a])})
        resp = {"items": items}
        self.assertEqual(check_batch(resp, parsed["ids"]), [])
        self.assertEqual({i["artifactId"]: i["status"] for i in items}, {al[a]: st for a, st in sc["expectedBatchStatus"].items()})
        for a, st in sc["singleReadStatus"].items(): self.assertEqual(200 if a in details else 404, st)
        self.assertNotEqual(check_batch({"items": [i for i in items if i["artifactId"] != al["Z"]]}, parsed["ids"]), [])
        hidden = copy.deepcopy(sums["Z"]); hidden["scope"]["status"] = "active"
        self.assertNotEqual(hidden, project_summary(details["Z"]))
        merged = copy.deepcopy(sums["Z"]); merged["repositoryUri"] = facts["W"]["repositoryUri"]; merged["evidence"] = copy.deepcopy(sums["W"]["evidence"])
        self.assertNotEqual(merged, project_summary(details["Z"]))

    def test_d_acc_04_evidence_250_pages(self) -> None:
        s = BATCH["samples"]["evidence250"]; items = make_evidence(s["total"]); full = detail_for(EXAMPLE["artifactId"], items, evaluated=s["evaluatedAt"])
        self.assertEqual(validate(full, SCHEMA), []); ps = pages(full, s["limit"])
        self.assertEqual([len(p["evidence"]["items"]) for p, _ in ps], s["pageSizes"])
        self.assertEqual([has_next for _, has_next in ps], [True, True, False]); self.assertEqual(len(ps), s["pageCount"])
        self.assertEqual(check_pages([p for p, _ in ps], items, s["limit"]), [])
        self.assertNotIn("cursor", json.dumps([p for p, _ in ps]).lower())
        gap = copy.deepcopy([p for p, _ in ps]); gap[1]["evidence"]["items"] = gap[1]["evidence"]["items"][1:]
        self.assertNotEqual(check_pages(gap, items, s["limit"]), [])
        self.assertNotEqual(check_pages(copy.deepcopy([p for p, _ in ps][:2]), items, s["limit"]), [])
        bad = copy.deepcopy([p for p, _ in ps]); bad[0]["evidence"]["candidateCount"] = 100
        self.assertNotEqual(check_pages(bad, items, s["limit"]), [])

    def test_d_acc_05_members_64_complete(self) -> None:
        s = BATCH['samples']['members64']; p = s['premise']; aid = EXAMPLE['artifactId']; self.assertEqual(p, MEMBER_PREMISE_FROZEN)
        self.assertEqual((p['count'], s['members'], s['memberCount'], s['verifiedCount']), (64, 64, 64, 64))
        backing = member_backing(p, aid); mem = members_from_backing(backing, aid); self.assertEqual(check_member_premise(p, backing, mem, aid), []); ev = make_evidence(s['evidenceTotal'])
        d = detail_for(EXAMPLE["artifactId"], ev, evaluated=EXAMPLE["evaluatedAt"], members=mem)
        self.assertEqual(validate(d, SCHEMA), []); ps = pages(d, s["evidenceLimit"])
        self.assertEqual([len(p["evidence"]["items"]) for p, _ in ps], s["evidencePageSizes"]); self.assertEqual(len(ps), len(s["evidencePageSizes"]))
        self.assertEqual(check_pages([p for p, _ in ps], ev, s["evidenceLimit"]), [])
        for p, _ in ps:
            self.assertEqual(len(p["members"]["items"]), s["members"])
            self.assertEqual((p["members"]["memberCount"], p["members"]["verifiedCount"]), (s["memberCount"], s["verifiedCount"]))
        over = detail_for(EXAMPLE["artifactId"], ev, members=members_obj(make_members(s["members"] + 1)))
        self.assertNotEqual(validate(over, SCHEMA), []); self.assertIn("members-cap", check_projection(over))

    def test_d_acc_06_cursor_shape_binding(self) -> None:
        self.assertEqual(BATCH["errors"]["messages"], MESSAGES); self.assertEqual(BATCH["errors"]["status"], STATUS)
        for k in ("invalid_artifact_id", "artifact_not_found", "invalid_assessment_request", "assessment_unavailable", "invalid_assessment_projection", "request_failed"):
            self.assertEqual(MESSAGES[k], BASE["errorMessages"][k])
        self.assertEqual(sum(x["bytes"] for x in BATCH["cursor"]["payloadLayout"]), 129)
        al = BATCH["samples"]["aliases"]; A, B = al["A"], al["B"]; fp = bytes.fromhex(CUR["snapshotFingerprintHex"])
        base = make_cursor(art=A, fp=fp); raw = base64.urlsafe_b64decode(base[5:] + "=" * (-len(base[5:]) % 4))
        self.assertEqual((len(base), len(base[5:]), len(raw)), (220, 215, 161))
        self.assertIsNotNone(re.fullmatch(r"evc1\.[A-Za-z0-9_-]{215}", base))
        self.assertEqual(raw[129:], hmac.new(KEY, b"evc1\x00" + raw[:129], hashlib.sha256).digest())
        pc = parse_cursor(base); self.assertIsNotNone(pc); self.assertEqual((pc["version"], pc["collection"], len(pc["payload"])), (1, 1, 129))
        def run(name: str) -> dict:
            tok, path, keyset, lim, snap, now = base, A, {KEY_ID: KEY}, None, fp, CUR["now"]
            if name == "empty": tok = ""
            elif name == "wrong-prefix": tok = "evc2." + base[5:]
            elif name == "too-long": tok = base + "A"
            elif name == "too-short": tok = base[:-1]
            elif name == "bad-char": tok = base[:-1] + "."
            elif name == "tampered":
                r = bytearray(raw); r[20] ^= 1; tok = "evc1." + b64(bytes(r))
            elif name == "unknown-key": tok = make_cursor(art=A, fp=fp, key=KEY, key_id=b"unknown1")
            elif name == "cross-artifact": tok = make_cursor(art=B, fp=fp)
            elif name == "collection": tok = make_cursor(art=A, collection=2, fp=fp)
            elif name == "limit-change": lim = CUR["pageLimit"] - 50
            elif name == "snapshot-change": snap = bytes(32)
            elif name == "expired": now = CUR["issuedAt"] + BATCH["limits"]["cursorTtlMs"]
            elif name == "offset-zero": tok = make_cursor(art=A, offset=0, fp=fp)
            elif name == "offset-total": tok = make_cursor(art=A, offset=CUR["total"], fp=fp)
            elif name != "valid": raise AssertionError(name)
            return classify(tok, path_id=path, keys=keyset, now_ms=now, limit=lim, total=CUR["total"], snapshot=snap)
        cases = {c["name"]: c for c in CUR["cases"]}
        self.assertTrue({"valid", "empty", "wrong-prefix", "too-long", "too-short", "bad-char", "tampered", "unknown-key", "cross-artifact", "collection", "limit-change", "snapshot-change", "expired", "offset-zero", "offset-total"} <= set(cases))
        for name, case in cases.items():
            r = run(name)
            self.assertEqual((r["status"], r.get("code"), r.get("message")), (case["status"], case["code"], case["message"]), name)
            if case["code"]:
                self.assertEqual(set(r), {"status", "code", "message"}, name)
                for leak in (base, KEY.hex(), CANARY): self.assertNotIn(leak, json.dumps(r))
        self.assertEqual(run("too-long")["code"], "invalid_cursor"); self.assertNotEqual(run("too-long")["code"], "tampered")
        self.assertEqual(run("tampered")["code"], "tampered")

    def test_d_acc_07_snapshot_expiry_process(self) -> None:
        al = BATCH["samples"]["aliases"]; A = al["A"]; full = detail_for(A, make_evidence(3, prefix="evs")); facts = full["evidence"]["items"]
        fp = bytes.fromhex(fingerprint(full, facts)); issued, ev = CUR["issuedAt"], CUR["evaluatedAt"]; total = len(facts)
        tok = make_cursor(art=A, limit=1, offset=1, issued=issued, evaluated=ev, fp=fp); keys = {KEY_ID: KEY}
        ok = classify(tok, path_id=A, keys=keys, now_ms=issued + 599999, limit=1, total=total, snapshot=fp)
        self.assertEqual((ok["status"], ok["evaluatedAtMs"], ok["issuedAtMs"]), (200, ev, issued))
        d2 = copy.deepcopy(full); d2["evaluatedAt"] = "2026-12-20T12:00:01.000Z"; d2["evidence"]["truncated"] = True; page = copy.deepcopy(d2); page["evidence"]["items"] = ordered(facts)[:1]
        self.assertEqual(fingerprint(d2, facts), fp.hex()); self.assertEqual(fingerprint(page, facts), fp.hex())
        ok2 = classify(tok, path_id=A, keys=keys, now_ms=issued + 1000, limit=1, total=total, snapshot=bytes.fromhex(fingerprint(page, facts)))
        self.assertEqual((ok2["status"], ok2["evaluatedAtMs"]), (200, ev))
        changed = copy.deepcopy(facts); changed[0]["status"] = "rejected"; changed[0]["observedAt"] = "2026-12-21T10:00:00.000Z"
        self.assertNotEqual(fingerprint(full, changed), fp.hex())
        bad = classify(tok, path_id=A, keys=keys, now_ms=issued + 1000, limit=1, total=total, snapshot=bytes.fromhex(fingerprint(full, changed)))
        self.assertEqual((bad["status"], bad["code"]), (409, "context_mismatch"))
        edge = classify(tok, path_id=A, keys=keys, now_ms=issued + 600000, limit=1, total=total, snapshot=fp)
        after = classify(tok, path_id=A, keys=keys, now_ms=issued + 600001, limit=1, total=total, snapshot=fp)
        self.assertEqual((edge["status"], edge["code"]), (410, "expired")); self.assertEqual(after["code"], "expired")
        lost = classify(tok, path_id=A, keys={}, now_ms=issued + 1000, limit=1, total=total, snapshot=fp)
        wrong = classify(tok, path_id=A, keys={KEY_ID: bytes(32)}, now_ms=issued + 1000, limit=1, total=total, snapshot=fp)
        self.assertEqual((lost["status"], lost["code"]), (400, "invalid_cursor")); self.assertEqual((wrong["status"], wrong["code"]), (400, "tampered"))
        for f in (bad, edge, after, lost, wrong):
            self.assertEqual(set(f), {"status", "code", "message"}); self.assertNotIn(tok, json.dumps(f))

    def test_d_acc_08_bounds_projection(self) -> None:
        b = BATCH["samples"]["bounds"]; al = BATCH["samples"]["aliases"]; A = al["A"]; fp = bytes.fromhex(CUR["snapshotFingerprintHex"])
        for raw in ("101", "0"): self.assertEqual((parse_limit(raw)["status"], parse_limit(raw)["code"]), (400, "out_of_range"))
        for raw in ("01", "", "+1", "abc"): self.assertEqual((parse_limit(raw)["status"], parse_limit(raw)["code"]), (400, "invalid_assessment_request"))
        self.assertEqual(parse_detail([("evidenceLimit", "101"), ("evidenceCursor", "bad")])["code"], "out_of_range")
        self.assertEqual(parse_detail([("evidenceLimit", "01")])["code"], "invalid_assessment_request")
        self.assertEqual(parse_detail([("evidenceCursor", "x"), ("evidenceCursor", "y")])["code"], "invalid_assessment_request")
        for off in (b["offsetZero"], b["offsetAtTotal"]):
            t = make_cursor(art=A, offset=off, fp=fp); r = classify(t, path_id=A, keys={KEY_ID: KEY}, now_ms=CUR["now"], limit=None, total=b["offsetAtTotal"], snapshot=fp)
            self.assertEqual((r["status"], r["code"]), (400, "out_of_range"))
        r = classify("bad", path_id=A, keys={KEY_ID: KEY}, now_ms=CUR["now"], limit=b["limitAbove"], total=250, snapshot=fp)
        self.assertEqual((r["status"], r["code"]), (400, "out_of_range"))
        over_ev = detail_for(A, make_evidence(b["evidenceOver"]), evaluated=EXAMPLE["evaluatedAt"])
        self.assertNotEqual(validate(over_ev, SCHEMA), []); self.assertIn("evidence-cap", check_projection(over_ev))
        self.assertEqual((STATUS["invalid_assessment_projection"], MESSAGES["invalid_assessment_projection"]), (500, "Assessment projection is invalid."))
        self.assertEqual(check_envelope(error_envelope("invalid_assessment_projection"), "invalid_assessment_projection"), [])
        over_mem = detail_for(A, make_evidence(3), evaluated=EXAMPLE["evaluatedAt"], members=members_obj(make_members(b["membersOver"])))
        self.assertNotEqual(validate(over_mem, SCHEMA), []); self.assertIn("members-cap", check_projection(over_mem))
        resp = {"items": [{"artifactId": A, "status": "unavailable", "error": item_error("invalid_assessment_projection")}]}
        self.assertEqual(check_batch(resp, [A]), []); self.assertEqual(resp["items"][0]["error"]["code"], "invalid_assessment_projection")
        self.assertNotIn("summary", resp["items"][0])

    def test_d_acc_09_batch_fail_closed(self) -> None:
        al = BATCH["samples"]["aliases"]; A = al["A"]; bf = BATCH["samples"]["batchFailures"]
        self.assertEqual(parse_batch([("artifactId", A)] * 20), {"status": 200, "ids": [A], "raw": 20})
        bad = parse_batch([("artifactId", A)] * b["rawAbove"] if False else [("artifactId", A)] * 21)
        self.assertEqual((bad["status"], bad["code"], bad["message"]), (400, "invalid_assessment_request", INVALID))
        self.assertEqual(parse_batch([("artifactId", "art-B")])["code"], "invalid_artifact_id")
        self.assertEqual(parse_batch([("artifactId", "")])["code"], "invalid_artifact_id")
        self.assertEqual(parse_batch([("other", A)])["code"], "invalid_assessment_request")
        self.assertEqual(parse_batch([])["code"], "invalid_assessment_request")
        self.assertEqual(parse_batch([("artifactId", "bad")] * 21)["code"], "invalid_assessment_request")
        ns = bf["noSnapshot"]; resp = error_envelope("assessment_unavailable")
        self.assertEqual((ns["status"], ns["code"], ns["message"], ns["items"]), (503, "assessment_unavailable", "Assessment is unavailable.", False))
        self.assertEqual(check_envelope(resp, "assessment_unavailable"), []); self.assertNotIn("items", resp)
        mut = copy.deepcopy(resp); mut["items"] = []
        self.assertNotEqual(check_envelope(mut, "assessment_unavailable"), [])
        self.assertEqual((STATUS["assessment_unavailable"], MESSAGES["assessment_unavailable"]), (503, ns["message"]))
        self.assertEqual((bf["invalidId"]["status"], bf["invalidId"]["code"], bf["invalidId"]["message"]), (400, "invalid_artifact_id", "Invalid artifact identifier."))
        self.assertEqual((bf["tooManyRaw"]["status"], bf["tooManyRaw"]["code"], bf["tooManyRaw"]["message"]), (400, "invalid_assessment_request", INVALID))

    def test_d_acc_10_forbidden_canary(self) -> None:
        s = BATCH["samples"]["fullSummary"]; al = BATCH["samples"]["aliases"]; A = al["A"]
        self.assertNotIn(CANARY, json.dumps(s)); self.assertEqual(check_summary(s), [])
        for k in ("actions", "eligibility", "recommendation", "up_to_date", "upToDate"): self.assertNotIn(k, all_keys(s))
        for path, val in (("actions", {}), ("eligibility", {}), ("recommendation", {}), ("up_to_date", True), ("evidence.items", [])):
            m = copy.deepcopy(s); cur = m; parts = path.split(".")
            for p in parts[:-1]: cur = cur[p]
            cur[parts[-1]] = val
            self.assertNotEqual(check_summary(m), [], path)
        m = copy.deepcopy(s); m["manifests"]["sbom"]["reason"] = CANARY
        self.assertNotEqual(check_summary(m), [])
        env = error_envelope("invalid_assessment_request")
        self.assertEqual(check_envelope(env, "invalid_assessment_request"), [])
        for kind in ("stack", "cursor", "canary"):
            m = copy.deepcopy(env)
            if kind == "stack": m["stack"] = CANARY
            elif kind == "cursor": m["error"]["cursorToken"] = "evc1." + "A" * 215
            else: m["error"]["message"] = CANARY
            self.assertNotEqual(check_envelope(m, "invalid_assessment_request"), [], kind)
        resp = {"items": [{"artifactId": A, "status": "unavailable", "error": item_error("artifact_not_found")}]}
        self.assertEqual(check_batch(resp, [A]), [])
        m = copy.deepcopy(resp); m["items"][0]["error"]["items"] = []
        self.assertNotEqual(check_batch(m, [A]), [])
        m = copy.deepcopy(resp); m["items"][0]["error"]["message"] = CANARY
        self.assertNotEqual(check_batch(m, [A]), [])
        self.assertNotIn(CANARY, json.dumps(resp)); self.assertNotIn(KEY.hex(), json.dumps(resp))

    def test_g2_frozen_contract_declarations(self) -> None:
        self.assertEqual(BATCH['limits'], {
            'batchRawMin': 1, 'batchRawMax': 20,
            'evidenceLimitDefault': 50, 'evidenceLimitMin': 1, 'evidenceLimitMax': 100,
            'evidenceTotalMax': 4096, 'membersMax': 64, 'cursorTtlMs': 600000,
            'cursorTotalLength': 220, 'cursorBase64Length': 215, 'cursorDecodedBytes': 161,
            'cursorPayloadBytes': 129, 'cursorMacBytes': 32, 'cursorKeyBytes': 32, 'cursorKeyIdBytes': 8,
            'cursorPageLimitBytes': 1, 'cursorOffsetBytes': 2, 'cursorTimeBytes': 8, 'cursorFingerprintBytes': 32,
            'cursorVersion': 1, 'cursorCollectionEvidence': 1, 'artifactIdSuffixLength': 64, 'artifactIdLength': 68,
        })
        self.assertEqual(BATCH['batchSummary']['queryKeys'], ['artifactId'])
        self.assertEqual(BATCH['detailPagination']['queryKeys'], ['evidenceLimit', 'evidenceCursor'])
        self.assertEqual(BATCH['batchSummary']['rawOccurrences'], {'min': 1, 'max': 20})
        self.assertEqual((BATCH['batchSummary']['rawOccurrences']['min'], BATCH['batchSummary']['rawOccurrences']['max']), (BATCH['limits']['batchRawMin'], BATCH['limits']['batchRawMax']))
        self.assertEqual(BATCH['batchSummary']['method'], ['GET', 'HEAD'])
        self.assertEqual(BATCH['batchSummary']['path'], '/api/v1/artifact-assessment-summaries')
        self.assertEqual((BATCH['batchSummary']['dedupe'], BATCH['batchSummary']['sort'], BATCH['batchSummary']['singleSnapshot'], BATCH['batchSummary']['sharedEvaluatedAt'], BATCH['batchSummary']['headNoBody']), (True, 'artifactId:asc', True, True, True))
        self.assertEqual((BATCH['batchSummary']['responseKeys'], BATCH['batchSummary']['availableItemKeys'], BATCH['batchSummary']['unavailableItemKeys'], BATCH['batchSummary']['itemErrorKeys']), (['items'], ['artifactId', 'status', 'summary'], ['artifactId', 'status', 'error'], ['code', 'message', 'requestId']))
        self.assertEqual(BATCH['batchSummary']['itemErrorCodes'], ['artifact_not_found', 'invalid_assessment_projection'])
        self.assertEqual(BATCH['batchSummary']['failure'], {'status': 503, 'code': 'assessment_unavailable', 'message': 'Assessment is unavailable.', 'items': False})
        self.assertEqual(BATCH['detailPagination']['method'], ['GET', 'HEAD'])
        self.assertEqual(BATCH['detailPagination']['path'], '/api/v1/artifacts/{artifactId}/assessment')
        self.assertEqual(BATCH['detailPagination']['evidenceLimit'], {'default': 50, 'min': 1, 'max': 100, 'syntax': 'canonical-decimal'})
        self.assertEqual((BATCH['detailPagination']['evidenceLimit']['default'], BATCH['detailPagination']['evidenceLimit']['min'], BATCH['detailPagination']['evidenceLimit']['max']), (BATCH['limits']['evidenceLimitDefault'], BATCH['limits']['evidenceLimitMin'], BATCH['limits']['evidenceLimitMax']))
        self.assertEqual(BATCH['detailPagination']['evidenceCursor'], {'min': 0, 'max': 1, 'singleOpaqueToken': True})
        self.assertEqual(BATCH['detailPagination']['order'], ['predicate:sbom', 'predicate:vuln', 'evidenceId:asc'])
        self.assertEqual((BATCH['detailPagination']['pageOffsetStart'], BATCH['detailPagination']['nextHeader'], BATCH['detailPagination']['cursorInBody'], BATCH['detailPagination']['membersComplete'], BATCH['detailPagination']['evidenceTruncated']), (0, 'X-Assessment-Evidence-Next-Cursor', False, True, False))
        self.assertEqual(BATCH['detailPagination']['stableAcrossPages'], ['evaluatedAt', 'evidence.verifiedCount', 'evidence.candidateCount', 'evidence.counts', 'evidence.latestObservedAt', 'evidence.latestVerifiedObservedAt', 'manifests', 'members', 'origins', 'legacy', 'actions'])
        self.assertEqual(BATCH['detailPagination']['caps'], {'evidenceTotal': 4096, 'members': 64})
        self.assertEqual((BATCH['detailPagination']['caps']['evidenceTotal'], BATCH['detailPagination']['caps']['members']), (BATCH['limits']['evidenceTotalMax'], BATCH['limits']['membersMax']))
        self.assertEqual(BATCH['detailPagination']['contextChange'], {'status': 409, 'code': 'context_mismatch'})
        self.assertEqual(BATCH['detailPagination']['position'], {'min': 1, 'maxExclusive': 'total', 'code': 'out_of_range'})
        self.assertEqual(BATCH['cursor']['shape'], {'prefix': 'evc1.', 'pattern': '^evc1\\.[A-Za-z0-9_-]{215}$', 'totalLength': 220, 'base64Length': 215, 'decodedBytes': 161, 'payloadBytes': 129, 'macBytes': 32})
        self.assertEqual((BATCH['cursor']['shape']['totalLength'], BATCH['cursor']['shape']['base64Length'], BATCH['cursor']['shape']['decodedBytes'], BATCH['cursor']['shape']['payloadBytes'], BATCH['cursor']['shape']['macBytes']), (BATCH['limits']['cursorTotalLength'], BATCH['limits']['cursorBase64Length'], BATCH['limits']['cursorDecodedBytes'], BATCH['limits']['cursorPayloadBytes'], BATCH['limits']['cursorMacBytes']))
        layout = [
            {'name': 'version', 'bytes': 1, 'value': 1},
            {'name': 'keyId', 'bytes': 8},
            {'name': 'artifactId', 'bytes': 68, 'encoding': 'ascii'},
            {'name': 'collection', 'bytes': 1, 'value': 1},
            {'name': 'pageLimit', 'bytes': 1},
            {'name': 'nextOffset', 'bytes': 2, 'endian': 'big'},
            {'name': 'issuedAt', 'bytes': 8, 'unit': 'unix_ms'},
            {'name': 'evaluatedAt', 'bytes': 8, 'unit': 'unix_ms'},
            {'name': 'snapshotFingerprint', 'bytes': 32},
        ]
        self.assertEqual(BATCH['cursor']['payloadLayout'], layout)
        self.assertEqual(sum(x['bytes'] for x in layout), 129)
        self.assertEqual((layout[0]['value'], layout[1]['bytes'], layout[2]['bytes'], layout[3]['value'], layout[4]['bytes'], layout[5]['bytes'], layout[6]['bytes'], layout[7]['bytes'], layout[8]['bytes']), (BATCH['limits']['cursorVersion'], BATCH['limits']['cursorKeyIdBytes'], BATCH['limits']['artifactIdLength'], BATCH['limits']['cursorCollectionEvidence'], BATCH['limits']['cursorPageLimitBytes'], BATCH['limits']['cursorOffsetBytes'], BATCH['limits']['cursorTimeBytes'], BATCH['limits']['cursorTimeBytes'], BATCH['limits']['cursorFingerprintBytes']))
        self.assertEqual(BATCH['limits']['artifactIdLength'], BATCH['limits']['artifactIdSuffixLength'] + 4)
        self.assertEqual(BATCH['cursor']['hmac'], {'algorithm': 'HMAC-SHA-256', 'domain': 'evc1', 'separatorHex': '00', 'signed': 'payload'})
        self.assertEqual(BATCH['cursor']['key'], {'bytes': 32, 'keyIdBytes': 8, 'storage': 'process-memory', 'shared': False, 'restartInvalidates': True, 'purpose': 'pagination-auth-only'})
        self.assertEqual((BATCH['cursor']['key']['bytes'], BATCH['cursor']['key']['keyIdBytes']), (BATCH['limits']['cursorKeyBytes'], BATCH['limits']['cursorKeyIdBytes']))
        self.assertEqual(BATCH['cursor']['expiry'], {'ttlMs': 600000, 'rule': 'now >= issuedAt + 600000', 'renews': False})
        self.assertEqual(BATCH['cursor']['expiry']['ttlMs'], BATCH['limits']['cursorTtlMs'])
        self.assertEqual(BATCH['cursor']['snapshotFingerprint'], {'algorithm': 'SHA-256', 'includes': ['artifact identity', 'repositoryUri', 'digest', 'scope', 'complete evidence facts and order metadata', 'evidence counts', 'evidence latest times', 'manifests', 'members', 'observations', 'gaps', 'origins', 'legacy', 'actions'], 'excludes': ['evaluatedAt', 'evidence.items', 'evidence.truncated', 'pagination']})
        self.assertEqual(BATCH['cursor']['validationOrder'], ['request_syntax', 'cursor_shape', 'keyId_and_integrity', 'collection', 'artifact', 'expiry', 'limit_and_snapshot_context', 'position'])
        self.assertEqual(BATCH['samples']['bounds'], {'limitAbove': 101, 'limitBelow': 0, 'offsetZero': 0, 'offsetAtTotal': 250, 'evidenceOver': 4097, 'membersOver': 65, 'rawAbove': 21})
        for aid in BATCH['samples']['aliases'].values():
            self.assertEqual(len(aid), 68); self.assertIsNotNone(ART_RE.fullmatch(aid)); self.assertIsNotNone(ID_RE.fullmatch(aid))
        self.assertLess(BATCH['samples']['aliases']['A'], BATCH['samples']['aliases']['B'])

    def test_g2_member_premise_complete(self) -> None:
        s = BATCH['samples']['members64']; p = s['premise']; aid = EXAMPLE['artifactId']
        self.assertEqual(p, MEMBER_PREMISE_FROZEN)
        self.assertEqual((p['count'], s['members'], s['memberCount'], s['verifiedCount']), (64, 64, 64, 64))
        backing = member_backing(p, aid); mem = members_from_backing(backing, aid)
        self.assertEqual(check_member_premise(p, backing, mem, aid), [])
        self.assertEqual(len({b['evidenceId'] for b in backing}), 64)
        self.assertEqual(len({b['attemptId'] for b in backing}), 64)
        self.assertTrue(all(b['candidate']['source'] == 'single' and b['candidate']['current'] is True and b['candidate']['status'] == 'success' and b['record']['status'] == 'passed' and b['binding']['status'] == 'passed' and b['binding']['artifactId'] == aid and b['object']['readable'] is True for b in backing))
        ev = make_evidence(s['evidenceTotal']); d = detail_for(aid, ev, evaluated=EXAMPLE['evaluatedAt'], members=mem); ps = pages(d, s['evidenceLimit'])
        self.assertEqual([len(page['evidence']['items']) for page, _ in ps], s['evidencePageSizes'])
        self.assertEqual([has_next for _, has_next in ps], [True, True, False])
        self.assertEqual(check_pages([page for page, _ in ps], ev, s['evidenceLimit']), [])
        for page, _ in ps: self.assertEqual(check_member_premise(p, backing, page['members'], aid), [])
        for k in MEMBER_PREMISE_KEYS:
            mutp = copy.deepcopy(p); mutp.pop(k)
            self.assertNotEqual(check_member_premise(mutp, backing, mem, aid), [], k)
        for k, v in (('candidateCurrent', False), ('candidateSource', 'batch'), ('candidateStatus', 'failed'), ('recordStatus', 'failed'), ('bindingStatus', 'failed'), ('bindingTarget', 'other-artifact'), ('objectReadable', False), ('count', 63)):
            mutp = copy.deepcopy(p); mutp[k] = v
            self.assertNotEqual(check_member_premise(mutp, backing, mem, aid), [], k)
        for sec, key, val in (('candidate', 'current', False), ('candidate', 'status', 'failed'), ('candidate', 'source', 'batch'), ('record', 'status', 'failed'), ('binding', 'status', 'failed'), ('binding', 'artifactId', 'art-' + 'f' * 64), ('object', 'readable', False)):
            mb = copy.deepcopy(backing); mb[7][sec][key] = val
            self.assertNotEqual(check_member_premise(p, mb, members_from_backing(mb, aid), aid), [], f'{sec}.{key}')
        dup_e = copy.deepcopy(backing); dup_e[63]['evidenceId'] = dup_e[0]['evidenceId']
        self.assertNotEqual(check_member_premise(p, dup_e, members_from_backing(dup_e, aid), aid), [])
        dup_a = copy.deepcopy(backing); dup_a[63]['attemptId'] = dup_a[0]['attemptId']
        self.assertNotEqual(check_member_premise(p, dup_a, members_from_backing(dup_a, aid), aid), [])
        orphan = copy.deepcopy(mem); orphan['items'][0]['evidenceId'] = 'mem-9999'
        self.assertNotEqual(check_member_premise(p, backing, orphan, aid), [])

if __name__ == "__main__":
    unittest.main()
