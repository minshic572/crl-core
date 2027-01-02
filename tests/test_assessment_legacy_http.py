from __future__ import annotations

import base64
import hashlib
import http.client
import json
import re
import threading
import unittest
from contextlib import closing
from pathlib import Path
from urllib.parse import urlencode
from unittest.mock import patch

from crl.api import create_server
from tests import test_assessment_core as fixture
from tests.test_api import TestConfig as _Config


def _seed(case):
    original = fixture._evidence_bytes

    def material(*args, **kwargs):
        statement, envelope = original(*args, **kwargs)
        obj = json.loads(statement)
        if obj["predicateType"] == fixture.CDX:
            obj = {"bomFormat": "CycloneDX", "components": []}
            statement = json.dumps(obj, sort_keys=True).encode()
            bundle = json.loads(envelope)
            bundle["dsseEnvelope"]["payload"] = base64.b64encode(statement).decode()
            envelope = json.dumps(bundle, sort_keys=True).encode()
        return statement, envelope

    with patch.object(fixture, "_evidence_bytes", material):
        seeded = case._full_current()
    for kind in ("statement", "envelope"):
        digest = kind + "_sha256"
        case.conn.execute(
            f"UPDATE evidence_records SET {kind}_storage_uri = "
            f"'objects://sha256/' || substr({digest},1,2) || '/' || substr({digest},3)")
    case.conn.commit()
    return seeded


def _requests():
    artifacts = "/api/v1/artifacts"
    artifact = artifacts + "/" + fixture.ARTIFACT_ID
    eligibility = artifact + "/operation-eligibility"
    material = "/api/v1/evidence/evd-sbom-0001/verification-request"
    for path in (
        artifacts, artifacts + "?" + urlencode({"digest": fixture.DIGEST}),
        artifacts + "?repository=missing", artifacts + "?digest=bad",
        eligibility, eligibility + "?repository=other&digest=bad",
        artifacts + "/art-" + "f" * 64 + "/operation-eligibility",
        artifacts + "/../operation-eligibility", artifact + "/origin-paths",
        artifact + "/provenance", artifact + "/vulnerabilities",
        artifact + "/sbom/components", material,
        "/api/v1/evidence/evd-unknown/verification-request",
    ):
        for method in ("GET", "HEAD"):
            yield method, path, False
            if path.endswith("/verification-request"):
                yield method, path, True


def _capture(case):
    cfg = _Config(case.tmp.name)
    cfg.expected_precise_policy_digest = fixture.BASIS["precisePolicyDigest"]
    cfg.expected_signer_id = fixture.BASIS["signerId"]
    cfg.expected_public_key_sha256 = fixture.BASIS["publicKeySha256"]
    cfg.expected_trust_anchor_digest = fixture.BASIS["trustAnchorDigest"]
    cfg.ops_enabled = False
    cfg.ops_allowed_operation_types = ()
    cfg.trusted_vendors = ()
    cfg.trusted_upstreams = ()
    cfg.user_declared_upstreams_enabled = False
    cfg.local_registry_origin_for_repository = lambda uri: None
    cfg.trusted_upstream_options_for_repository = lambda uri: ()
    before = fixture._db_snapshot(case.db_path)
    rows = []
    with create_server(cfg, case.db_path) as server:
        thread = threading.Thread(target=server.serve_forever, args=(0.05,))
        thread.start()
        try:
            for method, path, authorized in _requests():
                with closing(http.client.HTTPConnection(*server.server_address, timeout=10)) as client:
                    client.request(method, path, headers=(
                        {"X-CRL-Admin-Token": cfg.admin_token} if authorized else {}))
                    response = client.getresponse()
                    headers = sorted((k.lower(), v) for k, v in response.getheaders()
                                     if k.lower() not in ("server", "date"))
                    body = response.read().decode("utf-8")
                    case.assertLess(response.status, 500, path)
                    if method == "HEAD":
                        case.assertEqual(body, "")
                    case.assertNotIn(case.tmp.name, body)
                    rows.append([method, path, response.status, [list(x) for x in headers], body, authorized])
        finally:
            server.shutdown()
            thread.join()
    case.assertEqual(before, fixture._db_snapshot(case.db_path))
    return rows


def _normalize(rows):
    result = []
    for method, path, status, headers, body, authorized in rows:
        if body and (status >= 400 or path.endswith("/verification-request")):
            key = "error" if status >= 400 else "request"
            request_id = json.loads(body)[key]["requestId"]
            pattern = "[a-f0-9]{12}" if key == "error" else "req-[a-f0-9]{32}"
            if not re.fullmatch(pattern, request_id):
                raise ValueError("invalid requestId")
            body, count = re.subn(r'("requestId"\s*:\s*")' + request_id + '"',
                                  r'\g<1>REQUEST_ID"', body)
            if count != 1:
                raise ValueError("ambiguous requestId")
        result.append([method, path, status, headers, body, authorized])
    return result


class LegacyHttpBaselineTests(unittest.TestCase):
    def test_legacy_http(self):
        root = Path(__file__).parent / "fixtures"
        raw = (root / "assessment_legacy_http.json").read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), "3d29e983f24645efa5de3d8d82ad73f4b58fae76ef62e0268652b9e9f6a371fd")
        golden = (root / "per_evidence_read_model_golden.json").read_bytes()
        self.assertEqual(hashlib.sha256(golden).hexdigest(), "32a080eed21b6970eba67ad522c9932b0f7453b4a3502b563bcd331b13ee2034")
        case = fixture.AssessmentCoreTests()
        self.addCleanup(case.doCleanups)
        case.setUp()
        seeded = _seed(case)
        captured = _capture(case)
        actual = _normalize(captured)
        expected = _normalize(json.loads(raw))
        self.assertEqual(len(actual), len(expected))
        lengths = {r[1]: len(r[4].encode()) for r in captured if r[0] == "GET" and r[2] == 200}
        for row, baseline in zip(actual, expected):
            method, path, status, headers, body, authorized = row
            with self.subTest(method=method, path=path):
                if status != 200 or path.endswith(("/origin-paths", "/provenance",
                                                   "/vulnerabilities", "/sbom/components")):
                    self.assertEqual(row, baseline)
                    continue
                self.assertEqual(row[:3], baseline[:3])
                self.assertEqual(authorized, baseline[5])
                self.assertEqual([h for h in headers if h[0] != "content-length"],
                                     [h for h in baseline[3] if h[0] != "content-length"])
                if method == "GET":
                    current, old = json.loads(body), json.loads(baseline[4])
                    if "artifacts" in current:
                        for item in current["artifacts"]:
                            self.assertEqual(item.pop("crlObservationAttestations"),
                                             dict.fromkeys(("sbom", "vuln", "application")))
                    elif "perEvidenceGap" in current:
                        self._check_grouped(current, old, seeded)
                    elif "request" in current:
                        old["request"] = fixture._request_body(
                            seeded["raw"], seeded["manifest_sha"], seeded["set_digest"], "REQUEST_ID")
                    self.assertEqual(current, old)
                if path in lengths:
                    self.assertEqual(int(dict(headers)["content-length"]), lengths[path])

    def _check_grouped(self, current, old, seeded):
        gaps = current["gaps"]
        signatures = gaps.pop("crlObservationAttestations")
        self.assertEqual(set(signatures), {"sbom", "vuln"})
        old["gaps"].pop("crlObservationAttestation")
        counts = old["gaps"]["artifactVerification"]["statusCounts"]
        counts["verified"] = 4
        gap, previous = current["perEvidenceGap"], old["perEvidenceGap"]
        manifests = gap.pop("manifests")
        previous.pop("manifest")
        self.assertEqual(manifests["application"]["memberCount"], 0)
        previous["evidence"]["manifestVerifiedCount"] = 2
        previous["members"]["items"].sort(key=lambda row: row["evidenceId"])
        for item in previous["members"]["items"]:
            group = "sbom" if item["predicateType"] == fixture.CDX else "vuln"
            digest = seeded["set_digest" if group == "sbom" else "vuln_set"]
            self.assertEqual(signatures[group]["setDigest"], digest)
            self.assertEqual(manifests[group]["setDigest"], digest)
            self.assertEqual(manifests[group]["memberVerifiedCount"], 1)
            item["setDigest"] = digest
            item["signatureObjectSha256"] = seeded["obj_" + group]
