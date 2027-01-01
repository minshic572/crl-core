import json
import unittest
from pathlib import Path

from tests.assessment_ui import HARNESS, run_ui


class VerificationMaterialTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixture = Path(__file__).parent / "fixtures/per_evidence_phase4_ui_materials.json"
        cls._fixture = json.loads(fixture.read_text())

    def test_confirmed_actions(self):
        run_ui(HARNESS + ACTIONS)

    def test_fixture_real_shape_and_get_verification_request_valid(self) -> None:
        import base64
        from crl import per_evidence_verification as pev
        for key in ("manifest", "external"):
            material = self._fixture[key]["material"]
            self.assertTrue(material["available"])
            self.assertEqual(
                set(material.keys()),
                {"available", "kind", "target", "request"})
            verified, rebuilt = pev.validate_request(material["request"])
            self.assertIn(verified.kind, ("external-bundle",
                                          "crl-observation-manifest"))
            if key == "external":
                self.assertEqual(
                    material["request"]["object"]["bytes"],
                    base64.b64encode(rebuilt).decode("ascii"))
            self.assertNotIn("objects://", json.dumps(material))
        self.assertRegex(
            self._fixture["manifest"]["postOperation"]["id"],
            r"^op-[0-9a-f]{64}$")
        self.assertRegex(
            self._fixture["external"]["postOperation"]["id"],
            r"^op-[0-9a-f]{64}$")


ACTIONS = r"""
async function exerciseActions() {
  await flush();
  const flushMany = async () => { for (let i=0;i<20;i++) await flush(); };
  let confirms = 0;
  window.confirm = () => { confirms += 1; return false; };
  ui.setAdminTokenSession("fixture", false);
  const fixtures = JSON.parse(fs.readFileSync("tests/fixtures/per_evidence_phase4_ui_materials.json"));
  const data = structuredClone(detail);
  const artifact = {id:data.artifactId, repositoryUri:data.repositoryUri, digest:data.digest};
  function provBody(d) {
    return {apiVersion:"crl.dev/slsa-provenance/v1",
      artifact:{id:d.artifactId,repositoryUri:d.repositoryUri,digest:d.digest},
      items:[], total:0, limit:50, offset:0,
      quality:{partial:false,invalidCandidateCount:0,unavailableCandidateCount:0,warnings:[]}};
  }
  function take(label) {
    assert.ok(pending.length > 0, "missing request " + label);
    return pending.shift();
  }
  async function reply(req, value, status=200) {
    req.resolve(new Response(JSON.stringify(value), {status}));
    await flushMany();
  }
  function delegated(containerId, type, t) {
    const node = el(containerId);
    const fns = node.listeners[type] || [];
    assert.ok(fns.length > 0, "missing " + type + " on " + containerId);
    for (const fn of fns) fn({target:t, preventDefault(){}});
  }
  function pevTarget(box, index) {
    return {
      getAttribute(n){return n === "data-pev-action" ? box + ":" + index : null;},
      parentNode: el("artifact-evidence-per-evidence")
    };
  }
  async function open(d, compat) {
    const req = start();
    await reply(req, d);
    const prov = take("provenance");
    assert.equal(prov.url, "/api/v1/artifacts/"+d.artifactId+"/provenance?limit=50&offset=0");
    await reply(prov, provBody(d));
    if (compat) {
      const compatReq = take("compat");
      assert.equal(compatReq.url, "/api/v1/artifacts/"+d.artifactId+"/operation-eligibility");
      await reply(compatReq, compat);
    }
  }
  function adaptMaterial(base, evidenceId, predicateType) {
    const m = structuredClone(base);
    Object.assign(m.target, {
      artifactId: artifact.id, evidenceId, repositoryUri: artifact.repositoryUri
    });
    Object.assign(m.request.subject, {
      repositoryUri: artifact.repositoryUri, digest: artifact.digest
    });
    if (m.kind === "external-bundle" && predicateType) {
      m.request.statement.predicateType = predicateType;
      m.request.statement.sha256 = m.target.digest.slice(7);
    }
    return m;
  }
  function confirmedOp(id, type, targetUri, targetDigest) {
    return {id, operationType:type, status:"queued", targetKind:"evidence",
      targetUri, targetDigest, createdAt:"2026-12-22T07:22:47.630048+00:00",
      updatedAt:"2026-12-22T07:22:47.630048+00:00",
      links:{self:"/api/v1/operations/"+id}};
  }
  function opDetail(id, type, status, targetUri, targetDigest, error) {
    return {id, operationType:type, status,
      target:{kind:"evidence", uri:targetUri, digest:targetDigest},
      error:error === undefined ? null : error,
      createdAt:"2026-12-22T07:22:47.630048+00:00",
      finishedAt:status === "succeeded" ? "2026-12-22T07:22:50.000000+00:00" : null};
  }
  await open(data, null);
  const pev = panel("per-evidence").innerHTML;
  assert.ok(pev.includes("Manifest slot"));
  assert.ok(pev.includes("Members verified"));
  assert.ok(!pev.includes('data-pev-row="member"'));
  assert.ok(pev.includes("Evidence"));
  assert.ok(pev.includes("Re-verify"));
  assert.equal(pending.length, 0);
  assert.equal(confirms, 0);
  // available manifest material, single POST, terminal B2 + provenance reload
  const item0 = data.evidence.items[0];
  delegated("artifact-evidence-per-evidence", "click", pevTarget("evidence", 0));
  delegated("artifact-evidence-per-evidence", "click", pevTarget("evidence", 0));
  await flushMany();
  const matReq = take("manifest material");
  assert.equal(matReq.url, "/api/v1/evidence/"+item0.evidenceId+"/verification-request");
  assert.equal(pending.length, 0);
  const mat = adaptMaterial(fixtures.manifest.material, item0.evidenceId, null);
  await reply(matReq, mat);
  const post = take("verify post");
  assert.equal(post.init.method, "POST");
  assert.equal(post.url, "/api/v1/operations");
  assert.equal(post.init.headers["X-CRL-Admin-Token"], "fixture");
  assert.ok(post.init.headers["Idempotency-Key"]);
  const body = JSON.parse(post.init.body);
  assert.deepEqual(Object.keys(body).sort(), ["operationType","request","target"]);
  assert.equal(body.operationType, "verify-evidence");
  assert.equal(body.target.evidenceId, item0.evidenceId);
  assert.equal(body.request.kind, "crl-observation-manifest");
  assert.equal(body.request.statement.predicateType,
    "https://cyberresilience.local/attestations/crl-observation-manifest/v1");
  const opId = "op-"+"c".repeat(64);
  await reply(post, confirmedOp(opId, "verify-evidence", artifact.repositoryUri, mat.target.digest), 201);
  const opGet = take("manifest operation get");
  assert.equal(opGet.url, "/api/v1/operations/"+opId);
  assert.ok(panel("status").innerHTML.includes(opId));
  assert.ok(panel("status").innerHTML.includes("Queued"));
  assert.ok(!panel("per-evidence").innerHTML.includes("data-pev-confirmations"));
  await reply(opGet, opDetail(opId, "verify-evidence", "succeeded", artifact.repositoryUri, mat.target.digest));
  const reload = take("assessment reload");
  assert.equal(reload.url, "/api/v1/artifacts/"+artifact.id+"/assessment");
  await reply(reload, data);
  await reply(take("provenance reload"), provBody(data));
  assert.equal(pending.length, 0);
  // unavailable material shows old notice and never posts
  delegated("artifact-evidence-per-evidence", "click", pevTarget("evidence", 0));
  await flushMany();
  await reply(take("unavailable material"), {available:false, reasonCode:"manifest_object_missing"});
  const notice = panel("per-evidence").innerHTML;
  assert.ok(notice.includes("pev-notice"));
  assert.ok(notice.includes("Attest CRL observations"));
  delegated("artifact-evidence-per-evidence", "click", pevTarget("evidence", 0));
  await flushMany();
  assert.ok(notice.includes("Material unavailable: The signed manifest object is missing. (manifest_object_missing)"));
  assert.equal(pending.length, 0);
  assert.ok(!panel("per-evidence").innerHTML.includes("Retry original request"));
  // external material validates predicate/statement and keeps old confirmation position
  const item1 = data.evidence.items[1];
  delegated("artifact-evidence-per-evidence", "click", pevTarget("evidence", 1));
  await flushMany();
  const extReq = take("external material");
  assert.equal(extReq.url, "/api/v1/evidence/"+item1.evidenceId+"/verification-request");
  const extMat = adaptMaterial(fixtures.external.material, item1.evidenceId,
    "https://cosign.sigstore.dev/attestation/vuln/v1");
  await reply(extReq, extMat);
  const extPost = take("external post");
  const extBody = JSON.parse(extPost.init.body);
  assert.equal(extBody.request.kind, "external-bundle");
  assert.equal(extBody.request.statement.predicateType,
    "https://cosign.sigstore.dev/attestation/vuln/v1");
  assert.equal(extBody.request.statement.sha256, extMat.target.digest.slice(7));
  const opId2 = "op-"+"d".repeat(64);
  await reply(extPost, confirmedOp(opId2, "verify-evidence", artifact.repositoryUri, extMat.target.digest), 201);
  const extGet = take("external operation get");
  assert.equal(extGet.url, "/api/v1/operations/"+opId2);
  await reply(extGet, opDetail(opId2, "verify-evidence", "succeeded", artifact.repositoryUri, extMat.target.digest));
  await reply(take("assessment reload 2"), data);
  await reply(take("provenance reload 2"), provBody(data));
  // uncertain POST -> Retry reuses same key/body, Discard clears
  delegated("artifact-evidence-per-evidence", "click", pevTarget("evidence", 0));
  await flushMany();
  const matReq2 = take("uncertain material");
  const mat2 = structuredClone(mat);
  mat2.request.requestId = "req-"+"b".repeat(32);
  await reply(matReq2, mat2);
  const post2 = take("uncertain post");
  const key2 = post2.init.headers["Idempotency-Key"];
  post2.reject(new Error("network down"));
  await flushMany();
  let pendingHtml = panel("per-evidence").innerHTML;
  assert.ok(pendingHtml.includes('data-pev-pending="uncertain"'));
  assert.ok(pendingHtml.includes("Retry original request"));
  assert.ok(pendingHtml.includes("Discard"));
  const retry = {getAttribute(n){return n==="data-pev-action-retry"?"1":null;},
    parentNode:el("artifact-evidence-per-evidence")};
  delegated("artifact-evidence-per-evidence", "click", retry);
  await flushMany();
  const retryPost = take("retry post");
  assert.equal(retryPost.init.headers["Idempotency-Key"], key2);
  assert.equal(retryPost.init.body, post2.init.body);
  retryPost.reject(new Error("still down"));
  await flushMany();
  const discard = {getAttribute(n){return n==="data-pev-action-discard"?"1":null;},
    parentNode:el("artifact-evidence-per-evidence")};
  delegated("artifact-evidence-per-evidence", "click", discard);
  await flushMany();
  assert.ok(!panel("per-evidence").innerHTML.includes("Retry original request"));
  // action without confirmation, upstream form prefill/fixed/read-only, poll identity
  const data2 = structuredClone(detail);
  Object.assign(data2.actions.items[0], {qualified:true, suggested:true, cause:"evidence_missing", inFlight:null});
  Object.assign(data2.actions.items[3], {qualified:true, suggested:false, cause:"up_to_date", inFlight:null});
  const compat = {
    artifact: artifact,
    operations: [{
      operationType:"verify-upstream", eligible:false, recommended:false,
      reasonCode:"upstream_not_configured", activeOperation:{id:"op-old-should-not-show", status:"running"},
      upstreamOptions: [
        {id:"fixed", repositoryMode:"fixed", fixedRepositoryPath:"repo/image"},
        {id:"other", repositoryMode:"user-declared"}
      ],
      defaultRepositoryPath:"app"
    }]
  };
  await open(data2, compat);
  const ops = panel("operations").innerHTML;
  assert.ok(!ops.includes("op-old-should-not-show"));
  assert.ok(ops.includes("Generate CRL SBOM observation"));
  assert.ok(ops.includes('value="app"'));
  assert.ok(ops.includes('data-evidence-upstream="verify-upstream"'));
  assert.ok(ops.includes('data-evidence-path="verify-upstream"'));
  assert.ok(ops.includes("Verify upstream origin"));
  assert.ok(!ops.includes("verify-artifact"));
  assert.equal(confirms, 0);
  const genBtn = {getAttribute(n){return n==="data-evidence-op"?"generate-artifact-sbom":null;},
    parentNode:el("artifact-evidence-operations")};
  delegated("artifact-evidence-operations", "click", genBtn);
  await flushMany();
  const genPost = take("generate post");
  const genBody = JSON.parse(genPost.init.body);
  assert.equal(genBody.operationType, "generate-artifact-sbom");
  assert.equal(genBody.target.artifactId, artifact.id);
  const genOp = "op-"+"e".repeat(64);
  await reply(genPost, {id:genOp, operationType:"generate-artifact-sbom",
    targetKind:"ociArtifact", targetUri:artifact.repositoryUri,
    targetDigest:artifact.digest, status:"queued",
    links:{self:"/api/v1/operations/"+genOp}}, 201);
  const genGet = take("generate operation get");
  assert.equal(genGet.url, "/api/v1/operations/"+genOp);
  const doneData = structuredClone(data2);
  Object.assign(doneData.actions.items[0], {qualified:false, suggested:false, cause:"operation_already_active", inFlight:{id:genOp,status:"succeeded"}});
  Object.assign(doneData.actions.items[3], {qualified:false, suggested:false, cause:"up_to_date", inFlight:null});
  await reply(genGet, {id:genOp, operationType:"generate-artifact-sbom", status:"succeeded",
    error:null, target:{kind:"ociArtifact", uri:artifact.repositoryUri, digest:artifact.digest}});
  const genReload = take("generate reload");
  assert.ok(panel("status").innerHTML.includes("Succeeded"));
  assert.ok(panel("status").innerHTML.includes(genOp));
  await reply(genReload, doneData);
  await reply(take("generate provenance"), provBody(doneData));
  assert.equal(pending.length, 0);
  await open(data2, compat);
  function upstreamRow(selectValue, pathValue) {
    const select = {value:selectValue, getAttribute(n){return n==="data-evidence-upstream"?"verify-upstream":null;}, parentNode:null};
    const input = {value:pathValue, disabled:false, getAttribute(n){return n==="data-evidence-path"?"verify-upstream":null;}, parentNode:null};
    const row = {getAttribute(n){return n==="data-evidence-row"?"verify-upstream":null;},
      parentNode:el("artifact-evidence-operations")};
    row.querySelector = sel => sel === "[data-evidence-upstream]" ? select : sel === "[data-evidence-path]" ? input : null;
    select.parentNode = row; input.parentNode = row;
    return {row, select, input};
  }
  const fixedRow = upstreamRow("fixed", "app");
  delegated("artifact-evidence-operations", "change", fixedRow.select);
  const fixedHtml = panel("operations").innerHTML;
  assert.ok(fixedHtml.includes('value="repo/image"'));
  assert.match(fixedHtml, /data-evidence-path="verify-upstream"[^>]*readonly/);
  const badRow = upstreamRow("other", "localhost/invalid");
  delegated("artifact-evidence-operations", "change", badRow.select);
  delegated("artifact-evidence-operations", "input", badRow.input);
  const verifyBtn = {getAttribute(n){return n==="data-evidence-op"?"verify-upstream":null;}, parentNode:badRow.row};
  delegated("artifact-evidence-operations", "click", verifyBtn);
  await flushMany();
  assert.equal(pending.length, 0);
  assert.ok(panel("operations").innerHTML.includes("data-evidence-field-error"));
  badRow.input.value = "app";
  delegated("artifact-evidence-operations", "input", badRow.input);
  delegated("artifact-evidence-operations", "click", verifyBtn);
  await flushMany();
  assert.equal(confirms, 0);
  const upPost = take("upstream post");
  const upBody = JSON.parse(upPost.init.body);
  assert.equal(upBody.operationType, "verify-upstream");
  assert.equal(upBody.upstreamId, "other");
  assert.equal(upBody.repositoryPath, "app");
  const upOp = "op-"+"f".repeat(64);
  await reply(upPost, {id:upOp, operationType:"verify-upstream",
    targetKind:"ociArtifact", targetUri:artifact.repositoryUri,
    targetDigest:artifact.digest, status:"succeeded",
    links:{self:"/api/v1/operations/"+upOp}}, 200);
  assert.ok(panel("status").innerHTML.includes("Succeeded"));
  await reply(take("upstream reload"), doneData);
  await reply(take("upstream provenance"), provBody(doneData));
  assert.equal(pending.length, 0);
}
exerciseActions().catch(e=>{console.error(e);process.exitCode=1;});
"""
