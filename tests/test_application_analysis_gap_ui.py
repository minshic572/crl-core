import unittest

from tests.assessment_ui import HARNESS, run_ui


BODY = r"""
(async function(){
  await flush();
  window.__CRL_TEST_APP_GAP_PENDING__ = true;
  function provBody(id) {
    return {apiVersion:"crl.dev/slsa-provenance/v1",
      artifact:{id, repositoryUri:detail.repositoryUri, digest:detail.digest},
      items:[], total:0, limit:50, offset:0,
      quality:{partial:false, invalidCandidateCount:0,
        unavailableCandidateCount:0, warnings:[]}};
  }
  async function openWithGap(id, gapBody, status=200) {
    const assessment = start(id);
    await respond(assessment, detail);
    const prov = pending.shift();
    assert.equal(prov.url,
      "/api/v1/artifacts/"+id+"/provenance?limit=50&offset=0");
    await respond(prov, provBody(id));
    const gapReq = pending.shift();
    assert.equal(gapReq.url,
      "/api/v1/artifacts/"+id+"/application-analysis-gap");
    assert.equal(gapReq.init?.method || "GET", "GET");
    await respond(gapReq, gapBody, status);
  }
  function assertGap(statusLabel, key="artifactApplicationAnalysis") {
    const html = panel("gaps").innerHTML;
    assert.ok(html.includes("Artifact application code analysis"));
    assert.ok(html.includes('data-g5-gap-key="'+key+'"'));
    assert.ok(html.includes(statusLabel), statusLabel);
  }
  for (const [status, label] of [
    ["missing", "Missing"], ["unverified", "Unverified"],
    ["verified", "Verified"], ["rejected", "Rejected"],
    ["execution_error", "Execution error"], ["unknown", "Unknown"],
  ]) {
    const body = {
      artifactId: detail.artifactId,
      repositoryUri: detail.repositoryUri, digest: detail.digest,
      evaluatedAt: detail.evaluatedAt,
      gap: {status, counts: {
        verified: status === "verified" ? 1 : 0,
        rejected: status === "rejected" ? 1 : 0,
        execution_error: status === "execution_error" ? 1 : 0,
        unknown: status === "unknown" ? 1 : 0,
        not_covered: 0,
        unverified: status === "unverified" ? 1 : 0},
        nonVerifiedRefs: status === "verified" ? [] : ["evd-app-0001"],
        nonVerifiedTruncated: false}
    };
    await openWithGap(detail.artifactId, body);
    assertGap(label);
    assert.ok(!panel("gaps").innerHTML.includes(
      'data-g5-gap-unrecognized="1"'));
  }
  const mixed = {
    artifactId: detail.artifactId,
    repositoryUri: detail.repositoryUri, digest: detail.digest,
    evaluatedAt: detail.evaluatedAt,
    gap: {status: "mixed", counts: {
      verified: 1, rejected: 1, execution_error: 0,
      unknown: 0, not_covered: 0, unverified: 0},
      nonVerifiedRefs: ["evd-app-0002"], nonVerifiedTruncated: false}
  };
  await openWithGap(detail.artifactId, mixed);
  assertGap("Mixed");
  assert.ok(panel("gaps").innerHTML.includes('data-g5-gap-warning="1"'));

  await openWithGap(
    detail.artifactId,
    {error: {code: "database_unavailable", message: "DO_NOT_ECHO"}}, 503);
  const gapsError = panel("gaps").innerHTML;
  assert.ok(gapsError.includes("Artifact application code analysis"));
  assert.ok(gapsError.includes('data-g5-gap-key="artifactApplicationAnalysis"'));
  assert.ok(gapsError.includes("Unknown"));
  assert.ok(gapsError.includes("application_gap_unavailable"));
  assert.ok(!gapsError.includes("DO_NOT_ECHO"));
  assert.ok(gapsError.includes('data-g5-gap-key="crlSbomObservation"'));

  await openWithGap(
    detail.artifactId,
    {artifactId: "art-"+"f".repeat(64),
     repositoryUri: detail.repositoryUri, digest: detail.digest,
     evaluatedAt: detail.evaluatedAt,
     gap: {status: "verified", counts: {
       verified: 1, rejected: 0, execution_error: 0,
       unknown: 0, not_covered: 0, unverified: 0},
       nonVerifiedRefs: [], nonVerifiedTruncated: false}});
  assert.ok(panel("gaps").innerHTML.includes("application_gap_unavailable"));
  var gapHtml = panel("gaps").innerHTML;
  var gapStart = gapHtml.indexOf(
    'data-g5-gap-key="artifactApplicationAnalysis"');
  var gapSegment = gapHtml.slice(gapStart, gapStart + 320);
  assert.ok(gapSegment.includes("Unknown"));
  assert.ok(!gapSegment.includes("Verified"));

  const kind = "analyze-artifact-application";
  assert.ok(!panel("operations").innerHTML.includes('data-evidence-op="'+kind+'"'));
  const body = applicationGapBody(detail.artifactId);
  body.member = {predicate:"application",source:null,status:"unknown",evidenceId:"ev-analysis"};
  body.action = {actionType:kind, platform:null, qualified:true, suggested:true, inFlight:null, cause:null};
  await openWithGap(detail.artifactId,body);
  const button = 'data-evidence-op="'+kind+'"';
  assert.ok(panel("operations").innerHTML.includes(button+" disabled"));
  ui.setAdminTokenSession("fixture-token",false);
  await openWithGap(detail.artifactId,body);
  assert.ok(panel("operations").innerHTML.includes(button+">Run<"));
  body.member.materialIssue = "manifest_object_missing";
  await openWithGap(detail.artifactId,body);
  const blocked = panel("per-evidence").innerHTML.split('data-pev-row="evidence"').pop();
  assert.ok(blocked.includes('aria-disabled="true"'));
  assert.ok(blocked.includes("Analyze application code (Bandit)"));
  assert.ok(!blocked.includes("Attest CRL observations"));
  const signingId = "op-"+"e".repeat(64);
  detail.manifests.application.inFlight = {id:signingId,status:"running"};
  await openWithGap(detail.artifactId,body);
  const signing = pending.shift();
  assert.equal(signing.url,"/api/v1/operations/"+signingId);
  assert.ok(panel("gaps").innerHTML.includes(signingId));
  assert.ok(panel("per-evidence").innerHTML.includes("Signing in progress"));
  await respond(signing,{id:signingId,operationType:"attest-crl-observation",status:"failed"});
  delete detail.manifests.application.inFlight;
  detail.gaps.manifests.application.status = "execution_error";
  const after = pending.shift();
  assert.equal(after.url,"/api/v1/artifacts/"+detail.artifactId+"/assessment");
  await respond(after, detail);
  await respond(pending.shift(),provBody(detail.artifactId));
  await respond(pending.shift(),body);
  const failed = panel("per-evidence").innerHTML.split('data-pev-row="evidence"').pop();
  assert.ok(failed.includes("Signing failed. Run Analyze application code (Bandit)"));
  assert.ok(!failed.includes("Attest CRL observations"));
  assert.equal(pending.length,0);
  detail.gaps.manifests.application.status = "verified";
  delete body.member.materialIssue;
  await openWithGap(detail.artifactId,body);
  const pev = panel("per-evidence");
  assert.ok(pev.innerHTML.includes("ev-analysis"));
  const index = pev.innerHTML.split('data-pev-row="evidence"').length-2;
  const row = pev.innerHTML.split('data-pev-row="evidence"').pop();
  assert.ok(row.includes("Artifact application code analysis"));
  assert.ok(row.includes('data-pev-evidence-source="crl"'));
  assert.ok(row.includes('data-pev-status="unknown"'));
  assert.ok(row.includes('data-pev-action-label="verify"'));
  assert.ok(row.includes('data-pev-action-target="ev-analysis"'));
  const btn = {parentNode:pev,getAttribute:n=>n==="data-pev-action"?"evidence:"+index:null};
  pev.listeners.click[0]({target:btn});
  await flush();
  const mat = pending.shift();
  assert.equal(mat.url,"/api/v1/evidence/ev-analysis/verification-request");
  const material = JSON.parse(fs.readFileSync(
    "tests/fixtures/per_evidence_phase4_ui_materials.json")).manifest.material;
  Object.assign(material.target,{artifactId:detail.artifactId,evidenceId:"ev-analysis",
    repositoryUri:detail.repositoryUri});
  Object.assign(material.request.subject,{repositoryUri:detail.repositoryUri,digest:detail.digest});
  mat.resolve(new Response(JSON.stringify(material)));
  await flush();
  const verify = pending.shift();
  assert.equal(verify.url,"/api/v1/operations");
  assert.deepEqual(JSON.parse(verify.init.body),{operationType:"verify-evidence",
    target:material.target,request:material.request});
  verify.resolve(new Response(JSON.stringify({error:{code:"invalid_request"}}),{status:400}));
  await flush();
  body.action.inFlight = {id:"op-running",status:"running"};
  await openWithGap(detail.artifactId,body);
  assert.ok(!panel("operations").innerHTML.includes(button));
  assert.ok(panel("operations").innerHTML.includes("op-running"));
  body.action.inFlight = null;
  body.action.suggested = false;
  await openWithGap(detail.artifactId,body);
  const node = panel("operations");
  assert.ok(node.innerHTML.includes(button+">Run again"));
  const event = {target:{parentNode:node,getAttribute:k=>k==="data-evidence-op"?kind:null}};
  node.listeners.click[0](event);
  node.listeners.click[0](event);
  await flush();
  assert.equal(pending.length,1);
  const post = pending.shift();
  assert.equal(post.url,"/api/v1/operations");
  assert.equal(post.init.method,"POST");
  const payload = JSON.parse(post.init.body);
  assert.deepEqual(payload,{operationType:kind,target:{kind:"ociArtifact",artifactId:detail.artifactId,
    repositoryUri:detail.repositoryUri,digest:detail.digest}});
  assert.ok(post.init.headers["Idempotency-Key"]);
})().catch(e=>{console.error(e);process.exitCode=1;});
"""


class ApplicationAnalysisGapUITests(unittest.TestCase):
    def test_application_analysis_guidance(self):
        run_ui(HARNESS + r"""
const copy = window.CRLAppCore.operationErrorCopy;
assert.match(copy("analysis_scope_unknown"), /could not identify/i);
assert.match(copy("analysis_not_applicable"), /no supported Python/i);
assert.match(copy("analysis_no_files_checked"), /none could be checked/i);
assert.match(copy("analysis_execution_failed"), /failed/i);
""")

    def test_artifact_application_summary(self):
        run_ui(HARNESS + r"""
const list=el("artifacts-list");
const page=window.createArtifactsPage({
  batch:{aebSelectionHas:()=>false},
  origins:{renderOrigin:()=>"",vendorSignerStateLine:()=>""}
},{artifactsList:list});
const artifact={id:detail.artifactId,repositoryUri:detail.repositoryUri,digest:detail.digest};
page.renderArtifacts([artifact]);
assert.ok(!list.innerHTML.includes("Application Code Analysis"));
artifact.applicationAnalysis={platform:"linux/arm64",findingCount:0,
  coverage:{status:"partial",checked:1,required:2}};
page.renderArtifacts([artifact]);
assert.ok(list.innerHTML.includes("Application Code Analysis"));
assert.ok(list.innerHTML.includes("1 / 2"));
assert.ok(list.innerHTML.includes("partial"));
assert.ok(list.innerHTML.includes("0 findings in checked files"));
assert.ok(list.innerHTML.includes("linux/arm64"));
""")

    def test_application_analysis_gap_states_and_operation(self) -> None:
        run_ui(HARNESS + BODY)


if __name__ == "__main__":
    unittest.main()
