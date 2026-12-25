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
  const timers=[];
  ctx.setInterval=ctx.setTimeout=(_fn,ms)=>timers.push(ms);
  ui.setAdminTokenSession("fixture",false);
  const data=structuredClone(detail);
  const artifact={id:data.artifactId,repositoryUri:data.repositoryUri,digest:data.digest};
  const action=data.actions.items[3];
  assert.equal(action.actionType,"verify-upstream");
  Object.assign(action,{qualified:true,suggested:false,fillable:false,cause:"up_to_date"});
  const prompts=[];
  let confirmed=true;
  window.confirm=text=>{prompts.push(text);return confirmed;};
  function click(id) {
    const listener=el(id).listeners.click?.at(-1);
    assert.ok(listener,id);
    listener({preventDefault(){}});
    return listener;
  }
  function request(end,method="GET"){
    assert.equal(pending.length,1,end);
    const req=pending.shift();
    assert.ok(req.url.endsWith(end),req.url);
    assert.equal(req.init?.method||"GET",method);
    return req;
  }
  async function reply(req,value,status=200) {
    req.resolve(new Response(JSON.stringify(value),{status}));
    await flush();
    await flush();
  }
  function warnsOnLeave() {
    let warned=false;
    winEvents.get("beforeunload")({preventDefault(){warned=true;}});
    return warned;
  }
  assert.equal(warnsOnLeave(),false);
  async function finish(type) {
    assert.equal(warnsOnLeave(),true);
    const req=request("/api/v1/operations","POST");
    const body=JSON.parse(req.init.body);
    assert.equal(body.operationType,type);
    assert.ok(req.init.headers["Idempotency-Key"]);
    assert.equal(req.init.headers["X-CRL-Admin-Token"],"fixture");
    await reply(req,{operationType:type,id:"op-"+"c".repeat(64),status:"queued",
      targetKind:body.target.kind,targetUri:artifact.repositoryUri,targetDigest:body.target.digest},202);
    assert.equal(warnsOnLeave(),false);
    await respond(request("/assessment"),data);
    assert.equal(pending.length,0);
    return body;
  }
  await respond(start(),data);
  assert.equal(pending.length,0);
  click("assessment-action-0");
  await flush();
  const held = request("/api/v1/operations", "POST");
  const heldBody = JSON.parse(held.init.body);
  assert.ok(held.init.headers["Idempotency-Key"]);
  assert.equal(warnsOnLeave(), true);
  ui.backToArtifactsList();
  await respond(start(), data);
  const promptCount = prompts.length;
  click("assessment-action-0");
  click("assessment-action-0");
  await flush();
  assert.equal(pending.length, 0);
  assert.equal(prompts.length, promptCount);
  assert.equal(warnsOnLeave(), true);
  await reply(held, {
    operationType: heldBody.operationType,
    id: "op-" + "d".repeat(64),
    status: "queued",
    targetKind: heldBody.target.kind,
    targetUri: artifact.repositoryUri,
    targetDigest: heldBody.target.digest
  }, 202);
  assert.equal(pending.length, 0);
  assert.equal(warnsOnLeave(), false);
  confirmed=false;
  click("assessment-action-0");
  await flush();
  assert.ok(prompts.at(-1).includes(artifact.digest));
  assert.equal(pending.length,0);
  confirmed=true;
  click("assessment-action-0");
  click("assessment-action-0");
  await flush();
  const body=await finish("generate-artifact-sbom");
  assert.equal(body.target.artifactId,artifact.id);
  const choices=[{id:"fixed",repositoryMode:"fixed",fixedRepositoryPath:"repo/image"},
    {id:"other",repositoryMode:"user-declared"}];
  const catalog={artifact,operations:[{operationType:action.actionType,eligible:false,upstreamOptions:choices}]};
  const beforeChoice=prompts.length;
  for (const mismatch of [{id:"wrong"}, {repositoryUri:"oci://other/test"}, {digest:"wrong"}]) {
    click("assessment-action-3");
    await reply(request("/operation-eligibility"),{...catalog,artifact:{...artifact,...mismatch}});
    assert.ok(!panel("status").innerHTML.includes("assessment-upstream-select"));
    assert.equal(prompts.length,beforeChoice);
    assert.equal(pending.length,0);
  }
  click("assessment-action-3");
  await reply(request("/operation-eligibility"),catalog);
  for (const id of ["fixed","other"]) assert.ok(panel("status").innerHTML.includes('value="'+id+'"'));
  click("assessment-upstream-continue");
  await flush();
  assert.equal(prompts.length,beforeChoice);
  assert.equal(pending.length,0);
  click("assessment-upstream-cancel");
  await flush();
  async function choose(id){
    click("assessment-action-3");
    await reply(request("/operation-eligibility"),catalog);
    const select=el("assessment-upstream-select");
    assert.ok(select.innerHTML.includes("fixed")||panel("status").innerHTML.includes("fixed"));
    select.value=id;
    select.listeners.change.at(-1)();
  }
  await choose("fixed");
  assert.equal(el("assessment-upstream-path").readOnly,true);
  click("assessment-upstream-continue");
  await flush();
  assert.ok(prompts.at(-1).includes("repo/image"));
  const fixed=await finish("verify-upstream");
  assert.equal(fixed.repositoryPath,"repo/image");
  assert.equal(fixed.upstreamId,"fixed");
  await choose("other");
  el("assessment-upstream-path").value="localhost/invalid";
  click("assessment-upstream-continue");
  await flush();
  assert.equal(pending.length,0);
  await respond(start(),data);
  await choose("other");
  el("assessment-upstream-path").value="test/image";
  click("assessment-upstream-continue");
  await flush();
  const manual=await finish("verify-upstream");
  assert.equal(manual.repositoryPath,"test/image");
  click("assessment-action-3");
  const late=request("/operation-eligibility");
  await respond(start(),data);
  await reply(late,catalog);
  assert.equal(pending.length,0);
  assert.ok(!panel("status").innerHTML.includes("assessment-upstream-select"));
  const raw=JSON.parse(fs.readFileSync("tests/fixtures/assessment_legacy_http.json"));
  const material=JSON.parse(raw.find(r=>r[0]==="GET"&&r[1].endsWith("/verification-request")&&r[2]===200)[4]);
  const item=data.evidence.items[0];
  Object.assign(material.target,{artifactId:artifact.id,evidenceId:item.evidenceId,repositoryUri:artifact.repositoryUri});
  Object.assign(material.request.subject,{repositoryUri:artifact.repositoryUri,digest:artifact.digest});
  async function verify(){
    click("assessment-verify-0");
    await reply(request("/"+item.evidenceId+"/verification-request"),material);
    assert.ok(prompts.at(-1).includes(material.target.digest.slice(7)));
    return request("/verification-request");
  }
  for (const length of ["25165825","bad"]) {
    const n=prompts.length;
    click("assessment-verify-0");
    click("assessment-verify-0");
    click("assessment-action-0");
    const read=request("/verification-request");
    read.resolve(new Response(JSON.stringify(material),{headers:{"Content-Length":length}}));
    await flush();
    assert.equal(prompts.length,n);
    assert.equal(pending.length,0);
    assert.ok(!panel("status").textContent.includes("fixture"));
  }
  const heldCheck=await verify();
  await reply(heldCheck,material);
  const heldPost=request("/operations","POST");
  assert.equal(JSON.parse(heldPost.init.body).operationType,"verify-evidence");
  ui.backToArtifactsList();
  await respond(start(),data);
  const beforeReopen=prompts.length;
  click("assessment-verify-0");
  await flush();
  assert.equal(pending.length,0,"reopened evidence must stay locked while POST is pending");
  assert.equal(prompts.length,beforeReopen);
  assert.equal(warnsOnLeave(),true);
  const currentIdentity=panel("identity").innerHTML;
  await reply(heldPost,{},503);
  assert.equal(warnsOnLeave(),false);
  assert.equal(panel("identity").innerHTML,currentIdentity);
  assert.equal(pending.length,0);
  const stale=await verify();
  const changed=structuredClone(material);
  changed.request.manifest.sha256="b".repeat(64);
  await reply(stale,changed);
  assert.equal(pending.length,0);
  const fresh=await verify();
  material.request.requestId="req-"+"b".repeat(32);
  await reply(fresh,material);
  const evidence=await finish("verify-evidence");
  assert.equal(evidence.target.evidenceId,item.evidenceId);
  const closed=await verify();
  ui.backToArtifactsList();
  await reply(closed,material);
  assert.equal(pending.length,0);
  await respond(start(),data);
  const disabled=structuredClone(data);
  disabled.actions.items[0].qualified=false;
  const oldClick=el("assessment-action-0").listeners.click.at(-1);
  await respond(start(),disabled);
  oldClick();
  assert.equal(pending.length,0);
  assert.ok(!panel("operations").innerHTML.includes("assessment-action-0"));
  await respond(start(),data);
  for (const options of [[],[choices[0],choices[0]],[{...choices[0],fixedRepositoryPath:"../bad"}]]) {
    click("assessment-action-3");
    await reply(request("/operation-eligibility"),{
      artifact, operations:[{operationType:action.actionType,upstreamOptions:options}]
    });
    assert.equal(pending.length,0);
  }
  const normalConfirm=window.confirm;
  await choose("other");
  el("assessment-upstream-path").value="library/example";
  window.confirm=()=>{el("assessment-upstream-path").value="another/path";return true;};
  click("assessment-upstream-continue");
  await flush();
  assert.equal(pending.length,0);
  window.confirm=normalConfirm;
  for (const bad of [{available:false},{...material,target:{...material.target,evidenceId:"ev-other"}}]){
    click("assessment-verify-0");
    const before=prompts.length;
    await reply(request("/verification-request"),bad);
    assert.equal(prompts.length,before);
    assert.equal(pending.length,0);
  }
  const original=structuredClone(material);
  original.kind=original.request.kind="external-bundle";
  delete original.request.manifest;
  Object.assign(original.request.object,{encoding:"base64",bytes:"YQ==",sizeBytes:1});
  original.request.statement={predicateType:"https://cyclonedx.org/bom",sha256:original.target.digest.slice(7)};
  click("assessment-verify-0");
  await reply(request("/verification-request"),original);
  await reply(request("/verification-request"),original);
  await finish("verify-evidence");
  click("assessment-action-1");
  request("/operations","POST").reject(new Error("DO_NOT_ECHO"));
  await flush();
  const refresh=request("/assessment");
  assert.ok(panel("status").textContent.includes("not confirmed"));
  assert.ok(!panel("status").textContent.includes("DO_NOT_ECHO"));
  await respond(refresh,data);
  assert.equal(pending.length,0);
  const originLate=await verify();
  ui.openArtifactOriginPaths(artifact.id);
  const origin=pending.shift();
  const paths=pending.shift();
  assert.ok(paths.url.includes("/origin-paths?"));
  assert.ok(origin.url.includes(artifact.id));
  await reply(originLate,material);
  assert.equal(pending.length,0);
  await respond(start(),data);
  await respond(origin,{});
  await respond(paths,{items:[]});
  const checking=await verify();
  ui.clearAdminTokenSession();
  await reply(checking,material);
  await respond(request("/assessment"),data);
  assert.equal(pending.length,0);
  assert.deepEqual(timers,[]);
}
exerciseActions().catch(e=>{console.error(e);process.exitCode=1;});
"""
