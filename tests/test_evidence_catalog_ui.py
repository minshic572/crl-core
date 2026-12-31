import json
import unittest

from crl.api_evidence import _build_evidence_summary
from tests.assessment_ui import run_ui


class EvidenceSummaryProjectionTests(unittest.TestCase):
    def test_projects_allowlisted_metadata(self) -> None:
        raw = json.dumps({
            "critical": 13, "high": 218, "medium": 300, "low": 66,
            "unknown": 2, "platform": None,
            "componentTypes": {"library": 381, "file": 362},
            "scannerName": "trivy", "scannerVersion": "0.72.0",
            "builderId": "crl/gitea-actions/build-runner",
            "buildType": "https://cyberresilience.local/buildtypes/docker-buildx/v1",
            "schemaVersion": "cybersupplychain/evidence-manifest/v1",
            "artifactCount": 3,
            "secret": "do-not-expose",
            "componentName": "y" * 513,
        })
        self.assertEqual(_build_evidence_summary(raw), {
            "builderId": "crl/gitea-actions/build-runner",
            "buildType": "https://cyberresilience.local/buildtypes/docker-buildx/v1",
            "schemaVersion": "cybersupplychain/evidence-manifest/v1",
            "scannerName": "trivy",
            "scannerVersion": "0.72.0",
            "critical": 13, "high": 218, "medium": 300, "low": 66,
            "unknown": 2, "artifactCount": 3,
            "componentTypes": {"library": 381, "file": 362},
        })

    def test_rejects_malformed_and_bounds_values(self) -> None:
        self.assertEqual(_build_evidence_summary("not-json"), {})
        self.assertEqual(_build_evidence_summary("[]"), {})
        self.assertEqual(_build_evidence_summary("[1,2]"), {})
        self.assertEqual(_build_evidence_summary("x" * 4097), {})
        self.assertEqual(_build_evidence_summary(json.dumps({
            "critical": -1, "high": True, "low": 10 ** 12,
            "scannerName": "bad\nvalue",
            "componentTypes": {"a": 1, "b": -1, "c": True},
        })), {"componentTypes": {"a": 1}})
        self.assertEqual(_build_evidence_summary(json.dumps({
            "platform": "linux/arm64/v8",
            "findingCount": 2,
            "findingsByRule": [
                {"ruleId": "B110", "count": 2},
                {"ruleId": "B999", "count": 1},
                {"ruleId": "bad", "count": 1},
            ],
            "findingsBySeverity": {"LOW": 2, "HIGH": 0, "secret": 4},
            "coverage": {
                "status": "partial", "required": 3, "selected": 2,
                "checked": 1, "errors": 1, "skipped": 1,
                "excluded": {"python_bytecode": 1},
                "limitations": [{"file": "F2", "reason": "parse_error"}],
            },
            "secret": "do-not-expose",
        })), {
            "platform": "linux/arm64/v8",
            "findingCount": 2,
            "findingsByRule": [{
                "ruleId": "B110", "count": 2,
                "description": "Exception is caught and silently ignored with pass.",
            }],
            "findingsBySeverity": {"LOW": 2},
            "coverage": {
                "status": "partial", "required": 3, "selected": 2,
                "checked": 1, "errors": 1, "skipped": 1,
            },
        })
        too_many = {str(i): i for i in range(33)}
        self.assertEqual(
            _build_evidence_summary(json.dumps({"componentTypes": too_many})),
            {})


class EvidenceCatalogUiTests(unittest.TestCase):
    def test_evidence_content_expansion(self) -> None:
        run_ui(r"""
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");

const detailCells = Object.create(null);
function makeCell() {
  const hiddenClasses = new Set(["hidden"]);
  const attrs = Object.create(null);
  return {
    innerHTML: "",
    classList: {
      contains(name) { return hiddenClasses.has(name); },
      add(name) { hiddenClasses.add(name); },
      remove(name) { hiddenClasses.delete(name); },
    },
    getAttribute(name) { return attrs[name] || null; },
    setAttribute(name, value) { attrs[name] = String(value); },
    hiddenClasses,
  };
}
detailCells["evidence-detail-ev-vuln"] = makeCell();
detailCells["evidence-detail-ev-ext-sbom"] = makeCell();
detailCells["evidence-detail-ev-c-sbom"] = makeCell();
detailCells["evidence-detail-ev-app"] = makeCell();
const document = {
  getElementById(id) { return detailCells[id] || null; },
};
const window = {};
const ctx = vm.createContext({window, console, document, encodeURIComponent});
vm.runInContext(fs.readFileSync("crl/static/app-core.js", "utf8"), ctx);
vm.runInContext(fs.readFileSync("crl/static/app-reports.js", "utf8"), ctx);
const listeners = {};
const list = {
  innerHTML: "",
  addEventListener(type, fn) { (listeners[type] ||= []).push(fn); },
};
const responses = {
  "/api/v1/artifacts/art-a/vulnerabilities?limit=25&offset=0": {
    evidenceId: "ev-vuln",
    items: [{
      id: "CVE-2026-0001", severity: "Critical", packageName: "openssl",
      installedVersion: "3.3.4-r0", fixedVersion: "3.3.5-r0",
      fixable: true, ecosystem: "apk",
    }],
    total: 2, limit: 25, offset: 0,
  },
  "/api/v1/artifacts/art-a/vulnerabilities?limit=25&offset=1": {
    evidenceId: "ev-vuln",
    items: [{
      id: "CVE-2026-0002", severity: "High", packageName: "curl",
      installedVersion: "8.13.0-r0", fixedVersion: null,
      fixable: false, ecosystem: "apk",
    }],
    total: 2, limit: 25, offset: 1,
  },
  "/api/v1/artifacts/art-a/sbom/components?limit=25&offset=0": {
    evidenceId: "ev-ext-sbom",
    items: [{
      name: "aiohttp", version: "3.14.5", type: "library",
      purl: "pkg:pypi/aiohttp@3.14.5", licenses: ["Apache-2.0", "MIT"],
      supplier: "Vendor X",
    }],
    total: 1, limit: 25, offset: 0,
  },
  "/api/v1/artifacts/art-c/sbom/components?limit=25&offset=0": {
    evidenceId: "ev-c-old-sbom",
    items: [{name: "WRONG_COMPONENT", version: "0", type: "library"}],
    total: 1, limit: 25, offset: 0,
  },
  "/api/v1/evidence/ev-app/application-analysis": {
    evidenceId: "ev-app",
    artifactId: "art-b",
    predicateType:
      "https://cyberresilience.local/attestations/application-analysis/v1",
    platform: "linux/arm64/v8",
    manifestDigest: "sha256:" + "9".repeat(64),
    selectionPolicy: "python-application-v1",
    startedAt: "2026-12-28T07:00:00.000000Z",
    finishedAt: "2026-12-28T07:00:01.000000Z",
    tool: {name: "bandit", version: "1.9.4"},
    coverage: {
      status: "partial",
      manifestSha256: "8".repeat(64),
      required: 2, selected: 2, checked: 1, errors: 1, skipped: 0,
      excluded: {python_bytecode: 1},
      limitations: [{file: "F2", reason: "parse_error"}],
    },
    files: [
      {file: "F1", status: "checked", sha256: "a".repeat(64),
       path: "app/main.py"},
      {file: "F2", status: "error", sha256: "b".repeat(64),
       path: "app/<b>broken</b>.py"},
    ],
    findings: [{
      ruleId: "B101", severity: "LOW", confidence: "HIGH",
      file: "F1", startLine: 3, endLine: 3,
      description: "Use of assert; assert statements are removed in optimized builds.",
    }],
  },
};
const requestedUrls = [];
function resolved(value) {
  return {
    then(onFulfilled) {
      try {
        return resolved(onFulfilled ? onFulfilled(value) : value);
      } catch (err) {
        return rejected(err);
      }
    },
    catch() { return this; },
  };
}
function rejected(err) {
  return {
    then() { return this; },
    catch(onRejected) {
      if (onRejected) return resolved(onRejected(err));
      return this;
    },
  };
}
function fetchJSON(url) {
  requestedUrls.push(url);
  if (Object.prototype.hasOwnProperty.call(responses, url)) {
    return resolved(responses[url]);
  }
  return rejected(new Error("unexpected url " + url));
}
const page = window.createReportsPage({}, {evidenceList: list, fetchJSON});
const digestA = "a".repeat(64);
const digestB = "b".repeat(64);
const digestC = "c".repeat(64);
function item(artifactId, uri, digest, overrides) {
  return Object.assign({
    id: "ev-default",
    artifactId,
    subject: {kind: "ociArtifact", uri, digest: {sha256: digest}},
    predicateType: "https://cyclonedx.org/bom",
    predicateName: "CycloneDX SBOM",
    producer: {id: "crl-observation", name: "crl-observation", version: ""},
    statement: {sha256: "0".repeat(64), sizeBytes: 1024, storageUri: "objects://x"},
    discoveryMethod: "crl_observation",
    status: "discovered_unverified",
    observedAt: "2026-12-28T07:25:56+00:00",
    lastSeenAt: "2026-12-28T07:25:56+00:00",
    signatureProfile: "unsigned",
    signatureIdentity: null,
    summary: {},
    crlObservation: null,
    latestVerification: null,
  }, overrides || {});
}
const items = [
  item("art-a", "oci://harbor.example/team/app", digestA, {
    id: "ev-vuln",
    predicateType: "https://cosign.sigstore.dev/attestation/vuln/v1",
    predicateName: "Vulnerability",
    producer: {id: "crl-observation", name: "crl-observation", version: "0.72.0"},
    statement: {sha256: "1".repeat(64), sizeBytes: 3182901, storageUri: "objects://1"},
    summary: {critical: 13, high: 218, medium: 300, low: 66, unknown: 2},
    crlObservation: {toolName: "trivy", toolVersion: "0.72.0"},
    lastSeenAt: "2026-12-28T07:30:00+00:00",
    verificationRecord: {
      status: "verified", kind: "crl-observation-manifest",
      verifiedAt: "2026-12-28T07:26:25+00:00", errorCode: null,
      recordedAt: "2026-12-28T07:26:25+00:00",
    },
  }),
  item("art-a", "oci://harbor.example/team/app", digestA, {
    id: "ev-ext-sbom",
    discoveryMethod: "oci_referrers",
    producer: {id: "unknown", name: "<b>Vendor</b>", version: null},
    signatureProfile: "upstream-signed",
    signatureIdentity: "c2lnbmF0dXJl",
    status: "verified",
    summary: {componentCount: 3525, componentTypes: {library: 100, file: 3425}},
  }),
  item("art-a", "oci://harbor.example/team/app", digestA, {
    id: "ev-old-vuln",
    predicateType: "https://cosign.sigstore.dev/attestation/vuln/v1",
    predicateName: "Vulnerability",
    observedAt: "2026-12-27T07:00:00+00:00",
    lastSeenAt: "2026-12-27T07:00:00+00:00",
  }),
  item("art-b", "oci://harbor.example/team/build", digestB, {
    id: "ev-slsa",
    predicateType: "https://slsa.dev/provenance/v1",
    predicateName: "SLSA Provenance v1",
    discoveryMethod: "oci_referrers",
    producer: {id: "unknown", name: null, version: null},
    signatureProfile: "upstream-signed",
    signatureIdentity: "c2lnbmF0dXJl",
    summary: {
      builderId: "crl/gitea-actions/build-runner",
      buildType: "https://cyberresilience.local/buildtypes/docker-buildx/v1",
      platform: "linux/amd64",
    },
    verificationRecord: {
      status: "verified", kind: "external-bundle",
      verifiedAt: "2026-12-28T07:23:13+00:00", errorCode: null,
      recordedAt: "2026-12-28T07:23:13+00:00",
    },
  }),
  item("art-b", "oci://harbor.example/team/build", digestB, {
    id: "ev-manifest",
    predicateType: "https://cyberresilience.local/attestations/evidence-manifest/v1",
    predicateName: "Evidence Manifest",
    discoveryMethod: "oci_referrers",
    producer: {id: "unknown", name: null, version: null},
    summary: {
      artifactCount: 3,
      schemaVersion: "cybersupplychain/evidence-manifest/v1",
    },
  }),
  item("art-b", "oci://harbor.example/team/build", digestB, {
    id: "ev-app",
    predicateType:
      "https://cyberresilience.local/attestations/application-analysis/v1",
    predicateName: "Application Code Analysis",
    producer: {id: "crl-observation", name: "crl-observation", version: "1.9.4"},
    crlObservation: {toolName: "bandit", toolVersion: "1.9.4"},
    summary: {
      platform: "linux/arm64/v8",
      findingCount: 1,
      findingsByRule: [{
        ruleId: "B101", count: 1,
        description: "Use of assert; assert statements are removed in optimized builds.",
      }],
      findingsBySeverity: {LOW: 1},
      coverage: {
        status: "partial", required: 2, selected: 2,
        checked: 1, errors: 1, skipped: 0,
      },
    },
  }),
];
page.renderEvidence(items);
const html = list.innerHTML;
assert.ok(html.includes("2 artifacts · 6 evidence items"));
assert.ok(html.includes("matrix-table evidence-table"));
assert.ok(html.includes('data-evidence-signature-note="1"'));
assert.ok(html.includes("CRL raw observations are unsigned"));
assert.ok(html.includes('data-evidence-artifact-id="art-a"'));
assert.ok(html.includes('data-evidence-artifact-id="art-b"'));
const groupA = html.split('data-evidence-artifact-id="art-a"')[1]
  .split("data-evidence-artifact-id=")[0];
const groupB = html.split('data-evidence-artifact-id="art-b"')[1];
assert.ok(groupA.includes("oci://harbor.example/team/app"));
assert.ok(groupA.includes("sha256:" + digestA));
assert.ok(groupA.includes("3 items"));
assert.ok(groupA.includes(">CRL</span>"));
assert.ok(groupA.includes(">External</span>"));
assert.ok(!html.includes("CRL evidence"));
assert.ok(!html.includes("External evidence"));
assert.ok(!html.includes("CRL observation"));
assert.ok(!html.includes("OCI referrers"));
assert.ok(groupA.includes("13 critical"));
assert.ok(groupA.includes("218 high"));
assert.ok(groupA.includes("Statement 3.0 MiB"));
assert.ok(groupA.includes("3525 components"));
assert.ok(groupA.includes("file 3425 · library 100"));
assert.ok(groupA.includes("Tool: trivy 0.72.0"));
assert.ok(!groupA.includes("version 0.72.0"));
assert.ok(groupA.includes("Unknown producer"));
assert.ok(groupA.includes("Upstream signed"));
assert.ok(groupA.includes("c2lnbmF0dXJl"));
assert.ok(groupA.includes("&lt;b&gt;Vendor&lt;/b&gt;"));
assert.ok(!groupA.includes("<b>Vendor</b>"));
assert.ok(groupA.includes(">Discovered</span>"));
assert.ok(!groupA.includes("Discovered · unverified"));
assert.ok(groupA.includes(">Verified</span>"));
assert.ok(groupA.includes(">Not verified</span>"));
assert.ok(!groupA.includes("CRL manifest"));
assert.ok(!groupA.includes("2026-12-28T07:26:25+00:00"));
assert.ok(groupA.includes("Last seen 2026-12-28T07:30:00+00:00"));
assert.ok(!groupB.includes("oci://harbor.example/team/app"));
assert.ok(groupB.includes("SLSA Provenance v1"));
assert.ok(groupB.includes("Evidence Manifest"));
assert.ok(groupB.includes(">Not verified</span>"));
assert.ok(!groupB.includes("External bundle"));
assert.ok(!groupB.includes("2026-12-28T07:23:13+00:00"));
assert.ok(groupB.includes("Builder crl/gitea-actions/build-runner"));
assert.ok(groupB.includes("Build type docker-buildx"));
assert.ok(groupB.includes("Platform linux/amd64"));
assert.ok(groupB.includes("3 artifacts"));
assert.ok(groupB.includes("cybersupplychain/evidence-manifest/v1"));
assert.ok(groupB.includes("Application Code Analysis"));
assert.ok(groupB.includes("Partial coverage"));
assert.ok(groupB.includes("1/2 checked"));
assert.ok(groupB.includes("1 finding"));
assert.ok(groupB.includes("1 LOW"));
assert.ok(groupB.includes("B101 ×1 — Use of assert"));
assert.ok(groupB.includes("Platform linux/arm64/v8"));
assert.ok(groupB.includes("Tool: bandit 1.9.4"));
assert.ok(html.includes('data-evidence-toggle="ev-vuln"'));
assert.ok(html.includes('data-evidence-toggle="ev-ext-sbom"'));
assert.ok(html.includes('data-evidence-toggle="ev-app"'));
assert.ok(!html.includes('data-evidence-toggle="ev-old-vuln"'));
assert.ok(!html.includes('data-evidence-toggle="ev-slsa"'));
assert.ok(!html.includes('data-evidence-toggle="ev-manifest"'));

function toggleAttrs(id, kind, artifactId) {
  return {
    "data-evidence-toggle": id,
    "data-evidence-content-kind": kind,
    "data-evidence-content-artifact": artifactId,
  };
}
function button(attrs) {
  return {
    innerHTML: "",
    getAttribute(name) { return attrs[name] || null; },
    setAttribute(name, value) { attrs[name] = String(value); },
  };
}
function click(target) {
  assert.equal(listeners.click.length, 1);
  listeners.click[0]({target, preventDefault() {}});
}

const vulnButton = button(toggleAttrs("ev-vuln", "vuln", "art-a"));
click(vulnButton);
assert.equal(requestedUrls[0], "/api/v1/artifacts/art-a/vulnerabilities?limit=25&offset=0");
const vulnCell = detailCells["evidence-detail-ev-vuln"];
assert.equal(vulnCell.hiddenClasses.has("hidden"), false);
assert.ok(vulnCell.innerHTML.includes("Showing 1 of 2 vulnerabilities"));
assert.ok(vulnCell.innerHTML.includes("CVE-2026-0001"));
assert.ok(vulnCell.innerHTML.includes("Critical"));
assert.ok(vulnCell.innerHTML.includes("openssl"));
assert.ok(vulnCell.innerHTML.includes("3.3.4-r0"));
assert.ok(vulnCell.innerHTML.includes("3.3.5-r0"));
assert.ok(vulnCell.innerHTML.includes(">Yes</td>"));
assert.ok(vulnCell.innerHTML.includes("apk"));
assert.ok(vulnCell.innerHTML.includes("data-evidence-content-more=\"ev-vuln\""));
click(button({"data-evidence-content-more": "ev-vuln"}));
assert.equal(requestedUrls[1], "/api/v1/artifacts/art-a/vulnerabilities?limit=25&offset=1");
assert.ok(vulnCell.innerHTML.includes("Showing 2 of 2 vulnerabilities"));
assert.ok(vulnCell.innerHTML.includes("CVE-2026-0002"));
assert.ok(vulnCell.innerHTML.includes(">No</td>"));
assert.ok(!vulnCell.innerHTML.includes("data-evidence-content-more"));
click(vulnButton);
assert.equal(vulnCell.hiddenClasses.has("hidden"), true);

const sbomButton = button(toggleAttrs("ev-ext-sbom", "sbom", "art-a"));
click(sbomButton);
assert.equal(requestedUrls[2], "/api/v1/artifacts/art-a/sbom/components?limit=25&offset=0");
const sbomCell = detailCells["evidence-detail-ev-ext-sbom"];
assert.ok(sbomCell.innerHTML.includes("Showing 1 of 1 components"));
assert.ok(sbomCell.innerHTML.includes("aiohttp"));
assert.ok(sbomCell.innerHTML.includes("3.14.5"));
assert.ok(sbomCell.innerHTML.includes("Apache-2.0, MIT"));
assert.ok(sbomCell.innerHTML.includes("pkg:pypi/aiohttp@3.14.5"));
assert.ok(sbomCell.innerHTML.includes("Vendor X"));

const appButton = button(toggleAttrs("ev-app", "application", "art-b"));
click(appButton);
assert.equal(requestedUrls[3], "/api/v1/evidence/ev-app/application-analysis");
const appCell = detailCells["evidence-detail-ev-app"];
assert.ok(appCell.innerHTML.includes("Coverage: partial"));
assert.ok(appCell.innerHTML.includes("1/2 checked"));
assert.ok(appCell.innerHTML.includes("1 finding (1 LOW)"));
assert.ok(appCell.innerHTML.includes("B101"));
assert.ok(appCell.innerHTML.includes(
  "Use of assert; assert statements are removed in optimized builds."));
assert.ok(appCell.innerHTML.includes("LOW"));
assert.ok(appCell.innerHTML.includes("HIGH"));
assert.ok(appCell.innerHTML.includes("F1 — app/main.py"));
assert.ok(appCell.innerHTML.includes(
  "F2 — app/&lt;b&gt;broken&lt;/b&gt;.py"));
assert.ok(!appCell.innerHTML.includes("app/<b>broken</b>.py"));
assert.ok(appCell.innerHTML.includes("F2:parse_error"));
assert.ok(appCell.innerHTML.includes("Files (2)"));
assert.ok(appCell.innerHTML.includes("derived index bound to this evidence"));
assert.ok(appCell.innerHTML.includes("not from the signed statement"));
assert.ok(!appCell.innerHTML.includes("app/private.py"));
click(appButton);
assert.equal(appCell.hiddenClasses.has("hidden"), true);

page.renderEvidence([item("art-c", "oci://harbor.example/team/c", digestC, {
  id: "ev-c-sbom",
  lastSeenAt: "2026-12-28T07:00:00+00:00",
})]);
const mismatchButton = button(toggleAttrs("ev-c-sbom", "sbom", "art-c"));
click(mismatchButton);
const mismatchCell = detailCells["evidence-detail-ev-c-sbom"];
assert.ok(mismatchCell.innerHTML.includes("latest valid evidence"));
assert.ok(!mismatchCell.innerHTML.includes("WRONG_COMPONENT"));

page.renderEvidence([]);
assert.ok(list.innerHTML.includes("No Evidence"));
""")

if __name__ == "__main__":
    unittest.main()
