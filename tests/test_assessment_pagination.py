from __future__ import annotations

import base64
import copy
import hashlib
import hmac
import json
import os
import re
import sqlite3
import tempfile
import unittest
from typing import Any, Callable, Iterator

from crl.assessment import pagination
from crl.assessment.facts import AssessmentError
from crl.assessment.pagination import NEXT_HEADER, Pager, QueryError

A = "art-" + "a" * 64
B = "art-" + "b" * 64
REPO = "oci://registry.example.test/team/artifact-assessments"
DIGEST_HEX = "0011223344556677" * 4
OBS = "2026-12-20T10:00:00.000Z"
VER = "2026-12-20T11:00:00.000Z"
EVAL = "2026-12-20T12:00:00.000Z"
EVAL2 = "2026-12-20T12:00:01.000Z"
NOW = 1_790_000_000_000
CANARY = "W3D-CANARY-7c1f-NOT-FOR-OUTPUT"
SIX = ("verified", "rejected", "execution_error", "unknown", "not_covered", "unverified")
MESSAGES = {
    "invalid_assessment_request": "Invalid assessment request.",
    "invalid_cursor": "Invalid assessment request.",
    "tampered": "Invalid assessment request.",
    "collection_mismatch": "Invalid assessment request.",
    "cross_artifact": "Invalid assessment request.",
    "expired": "Invalid assessment request.",
    "context_mismatch": "Invalid assessment request.",
    "out_of_range": "Invalid assessment request.",
    "invalid_artifact_id": "Invalid artifact identifier.",
    "artifact_not_found": "Artifact not found.",
    "assessment_unavailable": "Assessment is unavailable.",
    "invalid_assessment_projection": "Assessment projection is invalid.",
    "request_failed": "Request could not be completed.",
}
STATUS = {
    "invalid_assessment_request": 400,
    "invalid_cursor": 400,
    "tampered": 400,
    "collection_mismatch": 400,
    "cross_artifact": 400,
    "expired": 410,
    "context_mismatch": 409,
    "out_of_range": 400,
    "invalid_artifact_id": 400,
    "artifact_not_found": 404,
    "assessment_unavailable": 503,
    "invalid_assessment_projection": 500,
    "request_failed": 500,
}
ACTIONS = {
    "items": [
        {"actionType": "generate-artifact-sbom", "cause": "up_to_date", "fillable": False, "inFlight": None, "qualified": True, "suggested": False},
        {"actionType": "scan-artifact-vulnerabilities", "cause": "up_to_date", "fillable": False, "inFlight": None, "qualified": True, "suggested": False},
        {"actionType": "attest-crl-observation", "cause": "up_to_date", "fillable": False, "inFlight": None, "qualified": True, "suggested": False},
        {"actionType": "verify-upstream", "cause": "upstream_not_configured", "fillable": False, "inFlight": None, "qualified": False, "suggested": False},
    ]
}
_B64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
_MISSING = object()


def make_evidence(n: int, prefix: str = "evd", t: str = OBS) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for i in range(n):
        predicate = "sbom" if i % 2 == 0 else "vuln"
        out.append({
            "evidenceId": f"{prefix}-{predicate}-{i:04d}",
            "predicate": predicate,
            "status": "verified",
            "source": "external",
            "observedAt": t,
            "verifiedAt": VER,
            "attemptId": f"att-{predicate}-{i:04d}",
        })
    return out


def make_members(n: int) -> list[dict[str, Any]]:
    return [
        {
            "evidenceId": f"mem-{i:04d}",
            "predicate": "sbom" if i % 2 == 0 else "vuln",
            "status": "verified",
            "observedAt": OBS,
            "attemptId": f"att-mem-{i:04d}",
        }
        for i in range(n)
    ]


def _counts(items: list[dict[str, Any]]) -> dict[str, int]:
    result = {key: 0 for key in SIX}
    for item in items:
        result[item["status"]] += 1
    return result


def _max_ts(items: list[dict[str, Any]], key: str) -> str | None:
    values = [item[key] for item in items if item.get(key) is not None]
    return max(values) if values else None


def _gap(items: list[dict[str, Any]]) -> dict[str, Any]:
    statuses = {item["status"] for item in items}
    if not items:
        status = "missing"
    elif len(statuses) == 1:
        status = next(iter(statuses))
    else:
        status = "mixed"
    return {
        "status": status,
        "counts": _counts(items),
        "nonVerifiedRefs": [item["evidenceId"] for item in items if item["status"] != "verified"],
        "nonVerifiedTruncated": False,
    }


def _origin(predicate: str, item: dict[str, Any]) -> dict[str, Any]:
    return {
        "key": f"external:crl-20261220-{predicate}",
        "status": "verified" if item["status"] == "verified" else "mixed",
        "sourceCategories": ["external"],
        "ref": item["evidenceId"],
    }


def make_raw(
    facts: list[dict[str, Any]],
    *,
    artifact_id: str = A,
    members: list[dict[str, Any]] | None = None,
    scope: str = "active",
    evaluated_at: str = EVAL,
    actions: Any = _MISSING,
    repository_uri: str = REPO,
    digest_hex: str = DIGEST_HEX,
) -> dict[str, Any]:
    items = [dict(item) for item in facts]
    member_items = [dict(item) for item in (make_members(2) if members is None else members)]
    counts = _counts(items)
    verified = [item for item in items if item["status"] == "verified"]
    verified_count = counts["verified"]
    sbom = [item for item in items if item["predicate"] == "sbom"]
    vuln = [item for item in items if item["predicate"] == "vuln"]
    origins: list[dict[str, Any]] = []
    if sbom:
        origins.append(_origin("sbom", sbom[0]))
    if vuln:
        origins.append(_origin("vuln", vuln[0]))
    raw: dict[str, Any] = {
        "artifactId": artifact_id,
        "repositoryUri": repository_uri,
        "digestHex": digest_hex,
        "scopeStatus": scope,
        "evidence": {
            "items": items,
            "verifiedCount": verified_count,
            "candidateCount": len(items),
            "counts": counts,
            "latestObservedAt": _max_ts(items, "observedAt"),
            "latestVerifiedObservedAt": _max_ts(verified, "observedAt"),
        },
        "manifests": {group: {
            "status": "verified",
            "currentness": "current",
            "reason": None,
            "source": "single",
            "attemptId": f"att-{group}-0001",
            "verifiedAt": VER,
        } for group in ("sbom", "vuln", "application")},
        "members": {
            "items": member_items,
            "memberCount": len(member_items),
            "verifiedCount": sum(1 for item in member_items if item["status"] == "verified"),
        },
        "observations": {
            "items": [
                {"predicate": "sbom", "status": "available", "reason": None},
                {"predicate": "vuln", "status": "available", "reason": None},
            ],
            "complete": True,
        },
        "gaps": {
            "evidence": {"sbom": _gap(sbom), "vuln": _gap(vuln)},
            "upstream": {"status": "not_applicable", "reason": "not_configured"},
            "vendor": {"status": "not_applicable"},
            "manifests": {group: {"status": "verified", "reason": None}
                          for group in ("sbom", "vuln", "application")},
        },
        "origins": {
            "status": "verified" if origins else "missing",
            "groupCount": len(origins),
            "items": origins,
        },
        "legacy": {
            "fixedPolicyPresent": False,
            "batchPresent": False,
            "legacyHistoryOnly": None,
            "summaryRef": None,
        },
        "evaluatedAt": evaluated_at,
    }
    if actions is not _MISSING:
        raw["actions"] = copy.deepcopy(actions)
    return raw


class Loader:
    def __init__(self, value: Any) -> None:
        self.value = value
        self.calls = 0

    def __call__(self) -> Any:
        self.calls += 1
        if isinstance(self.value, BaseException):
            raise self.value
        if callable(self.value):
            return self.value()
        return self.value


class CountingList(list):
    def __init__(self, values: list[dict[str, Any]]) -> None:
        super().__init__(values)
        self.yielded = 0

    def __iter__(self) -> Iterator[dict[str, Any]]:
        for value in super().__iter__():
            self.yielded += 1
            yield value


def compact_size(value: Any) -> int:
    return len(json.dumps(value, separators=(",", ":")).encode("utf-8"))


def ordered_ids(items: list[dict[str, Any]]) -> list[str]:
    rank = {"sbom": 0, "vuln": 1}
    ordered = sorted(items, key=lambda item: (rank[item["predicate"]], item["evidenceId"]))
    return [item["evidenceId"] for item in ordered]


def stable_page(page: dict[str, Any]) -> str:
    value = copy.deepcopy(page)
    value["evidence"].pop("items")
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def decode_token(token: str) -> dict[str, Any]:
    body = token[5:]
    raw = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
    payload = raw[:129]
    return {
        "version": payload[0],
        "key_id": payload[1:9],
        "artifact": payload[9:77].decode("ascii"),
        "collection": payload[77],
        "limit": payload[78],
        "offset": int.from_bytes(payload[79:81], "big"),
        "issued": int.from_bytes(payload[81:89], "big"),
        "evaluated": int.from_bytes(payload[89:97], "big"),
        "fp": payload[97:129],
    }


def forge_token(
    token: str,
    *,
    key: bytes | None = None,
    key_id: bytes | None = None,
    version: int | None = None,
    artifact_id: str | None = None,
    collection: int | None = None,
    limit: int | None = None,
    offset: int | None = None,
    issued: int | None = None,
    evaluated: int | None = None,
    fingerprint: bytes | None = None,
) -> str:
    info = decode_token(token)
    signing_key = pagination._process_material()[0] if key is None else key
    signing_key_id = info["key_id"] if key_id is None else key_id
    use_version = info["version"] if version is None else version
    artifact = info["artifact"] if artifact_id is None else artifact_id
    use_collection = info["collection"] if collection is None else collection
    use_limit = info["limit"] if limit is None else limit
    use_offset = info["offset"] if offset is None else offset
    use_issued = info["issued"] if issued is None else issued
    use_evaluated = info["evaluated"] if evaluated is None else evaluated
    use_fp = info["fp"] if fingerprint is None else fingerprint
    payload = (
        bytes((use_version,))
        + signing_key_id
        + artifact.encode("ascii")
        + bytes((use_collection, use_limit))
        + use_offset.to_bytes(2, "big")
        + use_issued.to_bytes(8, "big")
        + use_evaluated.to_bytes(8, "big")
        + use_fp
    )
    mac = hmac.new(signing_key, b"evc1\x00" + payload, hashlib.sha256).digest()
    return "evc1." + base64.urlsafe_b64encode(payload + mac).rstrip(b"=").decode("ascii")


def tamper_token(token: str) -> str:
    index = 5 + 180
    replacement = "B" if token[index] != "B" else "C"
    return token[:index] + replacement + token[index + 1:]


def noncanonical_token(token: str) -> str:
    last = token[-1]
    index = _B64_ALPHABET.index(last)
    replacement = _B64_ALPHABET[(index & ~3) | 1]
    return token[:-1] + replacement


class PaginationTests(unittest.TestCase):
    def assert_qerror(self, code: str, fn: Callable[[], object]) -> QueryError:
        with self.assertRaises(QueryError) as caught:
            fn()
        error = caught.exception
        self.assertEqual(error.code, code)
        self.assertEqual(error.status, STATUS[code])
        self.assertEqual(error.message, MESSAGES[code])
        key, _ = pagination._process_material()
        text = f"{error!s} {error!r} {error.args!r} {error.message!r}"
        self.assertNotIn("evc1.", text)
        self.assertNotIn(CANARY, text)
        self.assertNotIn(key.hex(), text)
        return error

    def walk(
        self,
        pager: Pager,
        raw: dict[str, Any],
        first_pairs: list[tuple[str, str]],
        now_ms: int = NOW,
    ) -> tuple[list[dict[str, Any]], list[dict[str, str]], int]:
        loader = Loader(raw)
        pages: list[dict[str, Any]] = []
        headers: list[dict[str, str]] = []
        pairs = list(first_pairs)
        current_now = now_ms
        while True:
            page, header = pager.page(A, pairs, loader, now_ms=current_now)
            pages.append(page)
            headers.append(header)
            token = header.get(NEXT_HEADER)
            if token is None:
                break
            pairs = [("evidenceCursor", token)]
            current_now += 1
        return pages, headers, loader.calls

    def assert_cursor_header(self, header: dict[str, str]) -> str:
        token = header[NEXT_HEADER]
        self.assertEqual(len(token), 220)
        self.assertIsNotNone(re.fullmatch(r"evc1\.[A-Za-z0-9_-]{215}", token))
        return token

    def test_pages_250_all_reachable_and_stable(self) -> None:
        raw = make_raw(make_evidence(250), actions=ACTIONS)
        pager = Pager()
        pages, headers, calls = self.walk(pager, raw, [("evidenceLimit", "100")])
        self.assertEqual(calls, 3)
        self.assertEqual([len(page["evidence"]["items"]) for page in pages], [100, 100, 50])
        self.assertIn(NEXT_HEADER, headers[0])
        self.assertIn(NEXT_HEADER, headers[1])
        self.assertEqual(headers[2], {})
        self.assertEqual(set(headers[0]), {NEXT_HEADER})
        self.assert_cursor_header(headers[0])
        self.assert_cursor_header(headers[1])
        expected = ordered_ids(raw["evidence"]["items"])
        got = [item["evidenceId"] for page in pages for item in page["evidence"]["items"]]
        self.assertEqual(got, expected)
        self.assertEqual(len(got), len(set(got)))
        views = {stable_page(page) for page in pages}
        self.assertEqual(len(views), 1)
        for page in pages:
            self.assertIs(page["evidence"]["truncated"], False)
            self.assertEqual(page["evidence"]["candidateCount"], 250)
            self.assertEqual(page["evidence"]["verifiedCount"], 250)
            self.assertEqual(page["evaluatedAt"], EVAL)
            self.assertEqual(page["actions"], ACTIONS)
            ids = [item["evidenceId"] for item in page["evidence"]["items"]]
            self.assertEqual(ids, ordered_ids(page["evidence"]["items"]))
            self.assertNotIn("evc1.", json.dumps(page, separators=(",", ":")))
            self.assertLessEqual(compact_size(page), 512 * 1024)

    def test_max_4096_pages_and_projection_caps(self) -> None:
        raw = make_raw(make_evidence(4096))
        pager = Pager()
        pages, headers, calls = self.walk(pager, raw, [("evidenceLimit", "100")])
        self.assertEqual(calls, 41)
        sizes = [len(page["evidence"]["items"]) for page in pages]
        self.assertEqual(sizes, [100] * 40 + [96])
        self.assertTrue(all(NEXT_HEADER in header for header in headers[:-1]))
        self.assertEqual(headers[-1], {})
        got = [item["evidenceId"] for page in pages for item in page["evidence"]["items"]]
        self.assertEqual(got, ordered_ids(raw["evidence"]["items"]))
        self.assertEqual(len(got), 4096)
        self.assertEqual(len({stable_page(page) for page in pages}), 1)
        for page in pages:
            self.assertEqual(page["evidence"]["candidateCount"], 4096)
            self.assertIs(page["evidence"]["truncated"], False)
            self.assertLessEqual(compact_size(page), 512 * 1024)
        over = make_raw(make_evidence(4097))
        loader = Loader(over)
        self.assert_qerror(
            "invalid_assessment_projection",
            lambda: pager.page(A, [("evidenceLimit", "1")], loader, now_ms=NOW),
        )
        self.assertEqual(loader.calls, 1)
        over_members = make_raw(make_evidence(2), members=make_members(65))
        member_loader = Loader(over_members)
        self.assert_qerror(
            "invalid_assessment_projection",
            lambda: pager.page(A, [("evidenceLimit", "1")], member_loader, now_ms=NOW),
        )
        self.assertEqual(member_loader.calls, 1)

    def test_members_64_complete_while_evidence_paged(self) -> None:
        raw = make_raw(make_evidence(3), members=make_members(64), actions=ACTIONS)
        pages, headers, calls = self.walk(Pager(), raw, [("evidenceLimit", "1")])
        self.assertEqual(calls, 3)
        self.assertEqual([len(page["evidence"]["items"]) for page in pages], [1, 1, 1])
        self.assertIn(NEXT_HEADER, headers[0])
        self.assertIn(NEXT_HEADER, headers[1])
        self.assertEqual(headers[2], {})
        self.assertEqual(len({stable_page(page) for page in pages}), 1)
        for page in pages:
            self.assertIs(page["evidence"]["truncated"], False)
            self.assertEqual(page["evidence"]["candidateCount"], 3)
            self.assertEqual(len(page["members"]["items"]), 64)
            self.assertEqual(page["members"]["memberCount"], 64)
            self.assertEqual(page["members"]["verifiedCount"], 64)
            self.assertLessEqual(compact_size(page), 512 * 1024)

    def test_request_param_errors_and_order(self) -> None:
        raw = make_raw(make_evidence(2))
        pager = Pager()
        invalid_pairs = [
            [("unknown", "1")],
            [("evidenceLimit", "1"), ("evidenceLimit", "1")],
            [("evidenceCursor", "a"), ("evidenceCursor", "b")],
            [("unknown", "1"), ("evidenceLimit", "101")],
        ]
        for pairs in invalid_pairs:
            loader = Loader(raw)
            self.assert_qerror(
                "invalid_assessment_request",
                lambda pairs=pairs, loader=loader: pager.page(A, pairs, loader, now_ms=NOW),
            )
            self.assertEqual(loader.calls, 0)
        for value in ("", "01", "+1", "-1", "1.0", " 1", "1 "):
            loader = Loader(raw)
            self.assert_qerror(
                "invalid_assessment_request",
                lambda value=value, loader=loader: pager.page(
                    A, [("evidenceLimit", value)], loader, now_ms=NOW
                ),
            )
            self.assertEqual(loader.calls, 0)
        for value in ("0", "101", "9999", "1" + "0" * 100):
            loader = Loader(raw)
            self.assert_qerror(
                "out_of_range",
                lambda value=value, loader=loader: pager.page(
                    A, [("evidenceLimit", value)], loader, now_ms=NOW
                ),
            )
            self.assertEqual(loader.calls, 0)
        loader = Loader(raw)
        self.assert_qerror(
            "invalid_artifact_id",
            lambda: pager.page("art-xyz", [], loader, now_ms=NOW),
        )
        self.assertEqual(loader.calls, 0)
        missing = Loader(AssessmentError("artifact_not_found"))
        self.assert_qerror(
            "artifact_not_found",
            lambda: pager.page(A, [("evidenceLimit", "1")], missing, now_ms=NOW),
        )
        self.assertEqual(missing.calls, 1)
        missing_again = Loader(AssessmentError("artifact_not_found"))
        self.assert_qerror(
            "out_of_range",
            lambda: pager.page(A, [("evidenceLimit", "101")], missing_again, now_ms=NOW),
        )
        self.assertEqual(missing_again.calls, 0)

    def test_cursor_shape_integrity_binding_and_expiry(self) -> None:
        raw = make_raw(make_evidence(250), actions=ACTIONS)
        pager = Pager()
        loader = Loader(raw)
        _, headers = pager.page(A, [("evidenceLimit", "100")], loader, now_ms=NOW)
        token = self.assert_cursor_header(headers)
        body = token[5:]
        bad_char = token[:25] + "!" + token[26:]
        shape_cases = [
            "",
            "evc2." + body,
            token + "A",
            token[:-1],
            bad_char,
            noncanonical_token(token),
        ]
        for bad in shape_cases:
            case_loader = Loader(raw)
            self.assert_qerror(
                "invalid_cursor",
                lambda bad=bad, case_loader=case_loader: pager.page(
                    A, [("evidenceCursor", bad)], case_loader, now_ms=NOW
                ),
            )
            self.assertEqual(case_loader.calls, 0)
        tampered = tamper_token(token)
        case_loader = Loader(raw)
        self.assert_qerror(
            "tampered",
            lambda: pager.page(A, [("evidenceCursor", tampered)], case_loader, now_ms=NOW),
        )
        self.assertEqual(case_loader.calls, 0)
        current_key_id = pagination._process_material()[1]
        unknown_id = os.urandom(8)
        while unknown_id == current_key_id:
            unknown_id = os.urandom(8)
        unknown = forge_token(token, key=os.urandom(32), key_id=unknown_id)
        case_loader = Loader(raw)
        self.assert_qerror(
            "invalid_cursor",
            lambda: pager.page(A, [("evidenceCursor", unknown)], case_loader, now_ms=NOW),
        )
        self.assertEqual(case_loader.calls, 0)
        wrong_collection = forge_token(token, collection=2)
        case_loader = Loader(raw)
        self.assert_qerror(
            "collection_mismatch",
            lambda: pager.page(
                A, [("evidenceCursor", wrong_collection)], case_loader, now_ms=NOW
            ),
        )
        self.assertEqual(case_loader.calls, 0)
        case_loader = Loader(raw)
        self.assert_qerror(
            "cross_artifact",
            lambda: pager.page(B, [("evidenceCursor", token)], case_loader, now_ms=NOW),
        )
        self.assertEqual(case_loader.calls, 0)
        case_loader = Loader(raw)
        self.assert_qerror(
            "expired",
            lambda: pager.page(
                A, [("evidenceCursor", token)], case_loader, now_ms=NOW + 600000
            ),
        )
        self.assertEqual(case_loader.calls, 0)

    def test_context_snapshot_actions_evaluated_at_and_no_renewal(self) -> None:
        raw = make_raw(make_evidence(250), actions=ACTIONS)
        pager = Pager()
        loader = Loader(raw)
        _, first_headers = pager.page(A, [("evidenceLimit", "100")], loader, now_ms=NOW)
        token = self.assert_cursor_header(first_headers)
        case_loader = Loader(raw)
        self.assert_qerror(
            "context_mismatch",
            lambda: pager.page(
                A, [("evidenceCursor", token), ("evidenceLimit", "50")], case_loader, now_ms=NOW
            ),
        )
        self.assertEqual(case_loader.calls, 0)
        bad_loader = Loader(raw)
        self.assert_qerror(
            "out_of_range",
            lambda: pager.page(
                A, [("evidenceCursor", token), ("evidenceLimit", "101")], bad_loader, now_ms=NOW
            ),
        )
        self.assertEqual(bad_loader.calls, 0)
        shared_loader = Loader(raw)
        page2, headers2 = Pager().page(
            A, [("evidenceCursor", token)], shared_loader, now_ms=NOW + 1
        )
        self.assertEqual(shared_loader.calls, 1)
        self.assertEqual(len(page2["evidence"]["items"]), 100)
        self.assertEqual(page2["evaluatedAt"], EVAL)
        self.assertEqual(page2["actions"], ACTIONS)
        self.assertIs(page2["evidence"]["truncated"], False)
        self.assertNotIn("evc1.", json.dumps(page2, separators=(",", ":")))
        second_token = self.assert_cursor_header(headers2)
        last_loader = Loader(raw)
        page3, headers3 = pager.page(
            A, [("evidenceCursor", second_token)], last_loader, now_ms=NOW + 2
        )
        self.assertEqual(last_loader.calls, 1)
        self.assertEqual(len(page3["evidence"]["items"]), 50)
        self.assertEqual(headers3, {})
        facts = [dict(item) for item in raw["evidence"]["items"]]
        facts[-1]["observedAt"] = "2026-12-20T10:01:00.000Z"
        raw_time = make_raw(facts, actions=ACTIONS)
        time_loader = Loader(raw_time)
        self.assert_qerror(
            "context_mismatch",
            lambda: pager.page(A, [("evidenceCursor", token)], time_loader, now_ms=NOW + 10),
        )
        self.assertEqual(time_loader.calls, 1)
        rejected = [dict(item) for item in raw["evidence"]["items"]]
        rejected[-1]["status"] = "rejected"
        rejected[-1]["verifiedAt"] = None
        raw_rejected = make_raw(rejected, actions=ACTIONS)
        reject_loader = Loader(raw_rejected)
        self.assert_qerror(
            "context_mismatch",
            lambda: pager.page(A, [("evidenceCursor", token)], reject_loader, now_ms=NOW + 10),
        )
        self.assertEqual(reject_loader.calls, 1)
        raw_actions = copy.deepcopy(raw)
        raw_actions["actions"]["items"][0]["suggested"] = True
        action_loader = Loader(raw_actions)
        self.assert_qerror(
            "context_mismatch",
            lambda: pager.page(A, [("evidenceCursor", token)], action_loader, now_ms=NOW + 10),
        )
        self.assertEqual(action_loader.calls, 1)
        raw_same = copy.deepcopy(raw)
        same_loader = Loader(raw_same)
        same_page, _ = pager.page(A, [("evidenceCursor", token)], same_loader, now_ms=NOW + 10)
        self.assertEqual(same_loader.calls, 1)
        self.assertEqual(same_page["actions"], ACTIONS)
        raw_no_actions = copy.deepcopy(raw)
        raw_no_actions.pop("actions")
        no_loader = Loader(raw_no_actions)
        _, no_headers = pager.page(A, [("evidenceLimit", "100")], no_loader, now_ms=NOW)
        no_token = self.assert_cursor_header(no_headers)
        raw_empty_actions = copy.deepcopy(raw_no_actions)
        raw_empty_actions["actions"] = {}
        empty_loader = Loader(raw_empty_actions)
        empty_page, empty_headers = pager.page(
            A, [("evidenceCursor", no_token)], empty_loader, now_ms=NOW + 1
        )
        self.assertEqual(empty_loader.calls, 1)
        self.assertEqual(empty_page["actions"], {})
        self.assert_cursor_header(empty_headers)
        raw_eval = copy.deepcopy(raw)
        raw_eval["evaluatedAt"] = EVAL2
        eval_loader = Loader(raw_eval)
        eval_page, eval_headers = pager.page(
            A, [("evidenceCursor", token)], eval_loader, now_ms=NOW + 599999
        )
        self.assertEqual(eval_loader.calls, 1)
        self.assertEqual(eval_page["evaluatedAt"], EVAL)
        base_info = decode_token(token)
        next_info = decode_token(eval_headers[NEXT_HEADER])
        self.assertEqual(next_info["issued"], base_info["issued"])
        self.assertEqual(next_info["evaluated"], base_info["evaluated"])
        self.assertEqual(next_info["offset"], 200)
        expiry_loader = Loader(raw_eval)
        self.assert_qerror(
            "expired",
            lambda: pager.page(
                A, [("evidenceCursor", eval_headers[NEXT_HEADER])], expiry_loader, now_ms=NOW + 600000
            ),
        )
        self.assertEqual(expiry_loader.calls, 0)

    def test_signed_offset_bounds_and_expiry_priority(self) -> None:
        raw = make_raw(make_evidence(250), actions=ACTIONS)
        pager = Pager()
        loader = Loader(raw)
        _, headers = pager.page(A, [("evidenceLimit", "100")], loader, now_ms=NOW)
        token = self.assert_cursor_header(headers)
        for offset in (0, 250, 251):
            forged = forge_token(token, offset=offset)
            case_loader = Loader(raw)
            self.assert_qerror(
                "out_of_range",
                lambda forged=forged, case_loader=case_loader: pager.page(
                    A, [("evidenceCursor", forged)], case_loader, now_ms=NOW
                ),
            )
            self.assertEqual(case_loader.calls, 1)
        forged_zero = forge_token(token, offset=0)
        expiry_loader = Loader(raw)
        self.assert_qerror(
            "expired",
            lambda: pager.page(
                A, [("evidenceCursor", forged_zero)], expiry_loader, now_ms=NOW + 600000
            ),
        )
        self.assertEqual(expiry_loader.calls, 0)
        forged_last = forge_token(token, offset=249)
        last_loader = Loader(raw)
        last_page, last_headers = pager.page(
            A, [("evidenceCursor", forged_last)], last_loader, now_ms=NOW
        )
        self.assertEqual(last_loader.calls, 1)
        self.assertEqual(len(last_page["evidence"]["items"]), 1)
        self.assertEqual(last_headers, {})

    def test_projection_validation_actions_and_errors(self) -> None:
        pager = Pager()
        raw300 = make_raw(make_evidence(300))
        raw300["evidence"]["items"][299]["status"] = "bogus"
        loader300 = Loader(raw300)
        self.assert_qerror(
            "invalid_assessment_projection",
            lambda: pager.page(A, [("evidenceLimit", "1")], loader300, now_ms=NOW),
        )
        self.assertEqual(loader300.calls, 1)
        raw_actions = make_raw(make_evidence(2), actions=ACTIONS)
        raw_actions["actions"]["items"][0]["recommendation"] = CANARY
        action_loader = Loader(raw_actions)
        self.assert_qerror(
            "invalid_assessment_projection",
            lambda: pager.page(A, [], action_loader, now_ms=NOW),
        )
        self.assertEqual(action_loader.calls, 1)
        raw_cause = make_raw(make_evidence(2), actions=ACTIONS)
        raw_cause["actions"]["items"][0]["cause"] = CANARY
        cause_loader = Loader(raw_cause)
        self.assert_qerror(
            "invalid_assessment_projection",
            lambda: pager.page(A, [], cause_loader, now_ms=NOW),
        )
        self.assertEqual(cause_loader.calls, 1)
        raw_type = make_raw(make_evidence(2), actions=ACTIONS)
        raw_type["actions"]["items"][0]["actionType"] = "unknown-action"
        type_loader = Loader(raw_type)
        self.assert_qerror(
            "invalid_assessment_projection",
            lambda: pager.page(A, [], type_loader, now_ms=NOW),
        )
        self.assertEqual(type_loader.calls, 1)
        raw_extra = make_raw(make_evidence(2), actions=ACTIONS)
        raw_extra["canary"] = CANARY
        raw_extra["eligibility"] = CANARY
        extra_page, extra_headers = pager.page(
            A, [], Loader(raw_extra), now_ms=NOW
        )
        self.assertNotIn(CANARY, json.dumps(extra_page, separators=(",", ":")))
        self.assertNotIn(CANARY, json.dumps(extra_headers, separators=(",", ":")))
        self.assertNotIn("eligibility", extra_page)
        raw_b = make_raw(make_evidence(2), artifact_id=B)
        wrong_loader = Loader(raw_b)
        self.assert_qerror(
            "invalid_assessment_projection",
            lambda: pager.page(A, [], wrong_loader, now_ms=NOW),
        )
        self.assertEqual(wrong_loader.calls, 1)
        cases = [
            (AssessmentError("artifact_not_found"), "artifact_not_found"),
            (AssessmentError("forbidden_public_field"), "invalid_assessment_projection"),
            (RuntimeError(CANARY), "request_failed"),
        ]
        for failure, code in cases:
            case_loader = Loader(failure)
            self.assert_qerror(
                code,
                lambda case_loader=case_loader: pager.page(A, [], case_loader, now_ms=NOW),
            )
            self.assertEqual(case_loader.calls, 1)
        bad_shape_loader = Loader([1, 2])
        self.assert_qerror(
            "invalid_assessment_projection",
            lambda: pager.page(A, [], bad_shape_loader, now_ms=NOW),
        )
        self.assertEqual(bad_shape_loader.calls, 1)

    def test_zero_side_effects_sqlite_and_work_count(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            db_path = os.path.join(directory, "state.sqlite")
            connection = sqlite3.connect(db_path)
            connection.execute("create table sentinel(v text)")
            connection.execute("insert into sentinel values (?)", (CANARY,))
            connection.commit()
            connection.close()
            before_files = sorted(os.listdir(directory))
            with open(db_path, "rb") as handle:
                before_bytes = handle.read()

            def local_load() -> dict[str, Any]:
                local = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
                try:
                    local.execute("select v from sentinel").fetchone()
                finally:
                    local.close()
                return make_raw(make_evidence(2), actions=ACTIONS)

            loader = Loader(local_load)
            page, _ = Pager().page(
                A, [("evidenceLimit", "1")], loader, now_ms=NOW
            )
            self.assertEqual(loader.calls, 1)
            self.assertNotIn(CANARY, json.dumps(page, separators=(",", ":")))
            self.assertEqual(sorted(os.listdir(directory)), before_files)
            with open(db_path, "rb") as handle:
                after_bytes = handle.read()
            self.assertEqual(after_bytes, before_bytes)
        raw_count = make_raw(make_evidence(300))
        counted = CountingList(raw_count["evidence"]["items"])
        raw_count["evidence"]["items"] = counted
        counter_loader = Loader(raw_count)
        counted_page, _ = Pager().page(
            A, [("evidenceLimit", "1")], counter_loader, now_ms=NOW
        )
        self.assertEqual(counter_loader.calls, 1)
        self.assertEqual(counted.yielded, 300)
        self.assertEqual(len(counted_page["evidence"]["items"]), 1)
        self.assertEqual(counted_page["evidence"]["candidateCount"], 300)

    def test_b2_active_inflight_object_roundtrip_and_fingerprint(self) -> None:
        active_id = "op-" + "g" * 64
        actions = copy.deepcopy(ACTIONS)
        actions["items"][0]["cause"] = "operation_already_active"
        actions["items"][0]["inFlight"] = {"id": active_id, "status": "running"}
        raw = make_raw(make_evidence(250), actions=actions)
        pager = Pager()
        pages, headers, calls = self.walk(pager, raw, [("evidenceLimit", "100")])
        self.assertEqual(calls, 3)
        self.assertEqual([len(page["evidence"]["items"]) for page in pages], [100, 100, 50])
        self.assertEqual(headers[-1], {})
        self.assertEqual(len({stable_page(page) for page in pages}), 1)
        for page in pages:
            self.assertEqual(page["actions"], actions)
            self.assertIs(page["evidence"]["truncated"], False)
        loader = Loader(raw)
        _, first_headers = pager.page(A, [("evidenceLimit", "100")], loader, now_ms=NOW)
        token = self.assert_cursor_header(first_headers)
        for key, value in (("status", "queued"), ("id", "op-" + "f" * 64)):
            changed = copy.deepcopy(raw)
            changed["actions"]["items"][0]["inFlight"][key] = value
            changed_loader = Loader(changed)
            self.assert_qerror(
                "context_mismatch",
                lambda changed_loader=changed_loader: pager.page(
                    A, [("evidenceCursor", token)], changed_loader, now_ms=NOW + 1
                ),
            )
            self.assertEqual(changed_loader.calls, 1)

    def test_b2_actions_reject_invalid_cause_order_and_inflight_controls(self) -> None:
        pager = Pager()
        base = make_raw(make_evidence(2), actions=ACTIONS)
        active_id = "op-" + "f" * 64

        def assert_rejected(
            label: str, mutate: Callable[[dict[str, Any]], None]
        ) -> None:
            raw = copy.deepcopy(base)
            mutate(raw)
            loader = Loader(raw)
            self.assert_qerror(
                "invalid_assessment_projection",
                lambda: pager.page(A, [], loader, now_ms=NOW),
            )
            self.assertEqual(loader.calls, 1, label)

        def set_action(index: int, key: str, value: Any) -> Callable[[dict[str, Any]], None]:
            def mutate(raw: dict[str, Any]) -> None:
                raw["actions"]["items"][index][key] = value
            return mutate

        def drop_inflight_key(index: int, key: str) -> Callable[[dict[str, Any]], None]:
            def mutate(raw: dict[str, Any]) -> None:
                raw["actions"]["items"][index]["inFlight"] = {
                    "id": active_id,
                    "status": "running",
                }
                del raw["actions"]["items"][index]["inFlight"][key]
            return mutate

        def add_inflight_key(raw: dict[str, Any]) -> None:
            raw["actions"]["items"][0]["inFlight"] = {
                "id": active_id,
                "status": "running",
            }
            raw["actions"]["items"][0]["inFlight"]["extra"] = True

        def set_actions(value: Any) -> Callable[[dict[str, Any]], None]:
            def mutate(raw: dict[str, Any]) -> None:
                raw["actions"] = value
            return mutate

        def duplicate_first_type(raw: dict[str, Any]) -> None:
            raw["actions"]["items"][1]["actionType"] = raw["actions"]["items"][0]["actionType"]

        def swap_first_two(raw: dict[str, Any]) -> None:
            items = raw["actions"]["items"]
            items[0], items[1] = items[1], items[0]

        def shorten_actions(raw: dict[str, Any]) -> None:
            raw["actions"]["items"] = raw["actions"]["items"][:3]

        def append_action(raw: dict[str, Any]) -> None:
            raw["actions"]["items"].append(copy.deepcopy(raw["actions"]["items"][0]))

        cases: list[tuple[str, Callable[[dict[str, Any]], None]]] = [
            ("inflight-bool-true", set_action(0, "inFlight", True)),
            ("inflight-bool-false", set_action(0, "inFlight", False)),
            ("inflight-string", set_action(0, "inFlight", active_id)),
            ("inflight-missing-status", drop_inflight_key(0, "status")),
            ("inflight-extra-key", add_inflight_key),
            ("inflight-bad-status", set_action(0, "inFlight", {"id": active_id, "status": "done"})),
            ("inflight-id-too-long", set_action(0, "inFlight", {"id": "op-" + "g" * 65, "status": "running"})),
            ("inflight-id-illegal-char", set_action(0, "inFlight", {"id": "op-" + "g" * 63 + "_", "status": "running"})),
            ("cause-not-enum", set_action(0, "cause", "custom_cause")),
            ("cause-none", set_action(0, "cause", None)),
            ("fillable-not-bool", set_action(0, "fillable", "true")),
            ("qualified-not-bool", set_action(0, "qualified", 1)),
            ("duplicate-action-type", duplicate_first_type),
            ("reordered-actions", swap_first_two),
            ("missing-action", shorten_actions),
            ("extra-action", append_action),
            ("empty-items", set_actions({"items": []})),
        ]
        for label, mutate in cases:
            with self.subTest(label=label):
                assert_rejected(label, mutate)

    @unittest.skipUnless(hasattr(os, "fork"), "fork unavailable")
    def test_fork_changes_process_key(self) -> None:
        raw = make_raw(make_evidence(3), actions=ACTIONS)
        pager = Pager()
        loader = Loader(raw)
        _, headers = pager.page(A, [("evidenceLimit", "1")], loader, now_ms=NOW)
        token = self.assert_cursor_header(headers)
        read_fd, write_fd = os.pipe()
        try:
            pid = os.fork()
        except OSError as exc:
            os.close(read_fd)
            os.close(write_fd)
            self.skipTest(f"fork unavailable: {exc}")
        if pid == 0:
            os.close(read_fd)
            code = "unexpected"
            try:
                child_loader = Loader(raw)
                try:
                    Pager().page(
                        A, [("evidenceCursor", token)], child_loader, now_ms=NOW + 1
                    )
                    code = "accepted"
                except QueryError as exc:
                    code = exc.code
            finally:
                os.write(write_fd, code.encode("ascii"))
                os.close(write_fd)
                os._exit(0)
        os.close(write_fd)
        data = os.read(read_fd, 64)
        os.close(read_fd)
        _, status = os.waitpid(pid, 0)
        self.assertEqual(status, 0)
        self.assertEqual(data, b"invalid_cursor")
        parent_loader = Loader(raw)
        parent_page, _ = pager.page(
            A, [("evidenceCursor", token)], parent_loader, now_ms=NOW + 1
        )
        self.assertEqual(parent_loader.calls, 1)
        self.assertEqual(len(parent_page["evidence"]["items"]), 1)


if __name__ == "__main__":
    unittest.main()
