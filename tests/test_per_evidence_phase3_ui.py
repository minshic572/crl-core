import unittest

from tests.assessment_ui import HARNESS, run_ui


class AssessmentProjectionTests(unittest.TestCase):
    def test_projection_and_trust(self):
        run_ui(HARNESS + PROJECTION)


PROJECTION = r"""
async function exerciseProjection() {
  await flush();
  const html = () => [...elements.values()].map(e => e.innerHTML + "\n" + e.textContent).join("\n");
  const shows = (s, n) => new RegExp("(?:^|[^0-9])" + n + "(?:[^0-9]|$)").test(s);
  const idFor = ch => "art-" + ch.repeat(64);
  function provBody(d) {
    return {apiVersion:"crl.dev/slsa-provenance/v1",
      artifact:{id:d.artifactId,repositoryUri:d.repositoryUri,digest:d.digest},
      items:[],total:0,limit:50,offset:0,
      quality:{partial:false,invalidCandidateCount:0,unavailableCandidateCount:0,warnings:[]}};
  }
  async function respondProv(d) {
    assert.equal(pending.length,1);
    const prov=pending.shift();
    assert.equal(prov.url,"/api/v1/artifacts/"+d.artifactId+"/provenance?limit=50&offset=0");
    await respond(prov,provBody(d));
  }
  await respond(start(), detail);
  await respondProv(detail);
  const ops = panel("operations").innerHTML;
  for (const a of detail.actions.items) {
    assert.ok(ops.includes('data-evidence-row="'+a.actionType+'"'), a.actionType);
    assert.ok(ops.includes(ui.G5_OPERATION_LABELS[a.actionType]), a.actionType);
    assert.ok(ops.includes(a.qualified ? "Eligible" : "Not eligible"), a.actionType);
    assert.ok(ops.includes(a.cause), a.actionType);
  }
  assert.ok(ops.includes('data-evidence-row="sync-evidence"'));
  assert.ok(!ops.includes("verify-artifact"));
  assert.ok(ops.includes('data-evidence-op="generate-artifact-sbom"'));
  assert.ok(ops.includes("disabled"));
  assert.equal(pending.length, 0, "default B2 must be read-only with no token");
  const counts = { execution_error: 101, not_covered: 103, rejected: 107, unknown: 109, unverified: 113, verified: 127 };
  const cid = idFor("c"), xss = '<img src=x onerror="window.__xss=1">', ok = structuredClone(detail);
  ok.artifactId = cid;
  ok.repositoryUri = "oci://registry.example.test/" + xss;
  ok.gaps.evidence.sbom.counts = counts;
  Object.assign(ok.manifest, { status: xss, currentness: xss, source: xss, reason: xss });
  ok.actions.items[0].cause = xss;
  ok.evidence.items[0].predicate = xss;
  ok.members.items[0].predicate = xss;
  ok.gaps.vendor.status = xss;
  await respond(start(cid), ok);
  await respondProv(ok);
  const body = html();
  const renderedHtml = [...elements.values()].map(e => e.innerHTML).join("\n");
  for (const n of Object.values(counts)) assert.ok(shows(body, n), "authoritative count " + n);
  assert.ok(body.includes("window.__xss=1") && !renderedHtml.includes("<img src=x"), "xss must be escaped");
  assert.equal(pending.length, 0);
  const badId = idFor("d"), marker = "INVALID_COUNT_MUST_NOT_RENDER", bad = structuredClone(detail);
  bad.artifactId = badId;
  Object.assign(bad.evidence.counts, { verified: -1, unverified: 1.5 });
  bad.evidence.verifiedCount = -1;
  bad.repositoryUri = "oci://invalid/" + marker;
  bad.actions.items[0].cause = marker;
  bad.manifest.reason = marker;
  await respond(start(badId), bad);
  assert.ok(!html().includes(marker), "invalid counts must fail closed");
  assert.equal(pending.length, 0);
  assert.ok(panel("status").innerHTML.includes("assessment-reload-btn"));
  const record = {digest:detail.digest, repositoryUri:detail.repositoryUri,
    evidenceState:"verified", referrersCapability:"supported",legacyFallbackState:"not_attempted"};
  ui.renderTrust([{...record, latestVerification:{status:"verified",
    trustPolicyDigest:"old-policy",verifiedAt:"old-time"}}, {...record,latestVerification:null}]);
  const history=el("trust-list").innerHTML;
  for (const text of ["Legacy verification (fixed-policy)", "Legacy trust policy", "old-policy",
                      "Legacy verified at", "old-time", "No legacy artifact-level verification",
                      'data-trust-legacy-verification="1"']) assert.ok(history.includes(text),text);
  assert.ok(!history.includes("Not verified yet"));
  ui.renderTrust([]);
  assert.ok(el("trust-list").innerHTML.includes("No Trust Records"));
  assert.equal(pending.length,0);
}
exerciseProjection().catch(e=>{console.error(e);process.exitCode=1;});
"""
