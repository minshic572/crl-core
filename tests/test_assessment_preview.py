import unittest
from pathlib import Path

from tests.assessment_ui import HARNESS, run_ui


class AssessmentPanelTests(unittest.TestCase):
    def test_assessment_is_default(self):
        static = Path(__file__).resolve().parents[1] / "crl/static"
        app = "\n".join(p.read_text() for p in sorted(static.glob("app*.js")))
        self.assertNotIn("artifact-assessment-preview", (static / "index.html").read_text())
        self.assertNotIn("assessmentPreview", app)
        self.assertNotIn("currentAttemptStatus", app)
        self.assertIn("/operation-eligibility", app)

    def test_read_only_contract(self):
        self.run_ui("read")

    def test_batch_list(self):
        self.run_ui("list")

    def test_legacy_history(self):
        self.run_ui("history")

    def test_history_navigation(self):
        self.run_ui("navigation")

    def run_ui(self, mode: str):
        run_ui(_RUNNER, mode)


_RUNNER = HARNESS + r"""
async function main(){
  await flush();
  function assertFacts(d) {
    const html=panel("per-evidence").innerHTML;
    assert.ok(html.includes("Manifest slot"));
    assert.ok(html.includes("Members"));
    assert.ok(html.includes("Evidence"));
    assert.equal(html.split('data-pev-row="member"').length-1, d.members.items.length);
    assert.ok(html.includes(d.evidence.items[0].evidenceId));
    const identity=panel("identity").innerHTML;
    assert.ok(identity.includes("Platform ID"));
    assert.ok(identity.includes(d.repositoryUri));
    assert.ok(identity.includes(d.digest));
    assert.ok(panel("gaps").innerHTML.includes('data-g5-gap-key="crlSbomObservation"'));
    assert.ok(panel("gaps").innerHTML.includes('data-g5-gap-key="vendorOriginVerification"'));
    const ops=panel("operations").innerHTML;
    for (const type of ["generate-artifact-sbom","scan-artifact-vulnerabilities","attest-crl-observation","verify-upstream","sync-evidence"]) {
      assert.ok(ops.includes('data-evidence-row="'+type+'"'), type);
    }
    assert.ok(!ops.includes("verify-artifact"));
  }
  function provBody(d){
    return {apiVersion:"crl.dev/slsa-provenance/v1",
      artifact:{id:d.artifactId,repositoryUri:d.repositoryUri,digest:d.digest},
      items:[],total:0,limit:50,offset:0,
      quality:{partial:false,invalidCandidateCount:0,unavailableCandidateCount:0,warnings:[]}};
  }
  async function respondProv(d){
    assert.ok(pending.length===1, "expected provenance request, got "+pending.map(x=>x.url).join(","));
    const req=pending.shift();
    assert.equal(req.url,"/api/v1/artifacts/"+d.artifactId+"/provenance?limit=50&offset=0");
    assert.equal(req.init?.method||"GET","GET");
    await respond(req,provBody(d));
  }
  const first=start();
  const other="art-"+"b".repeat(64);
  const second=start(other);
  const otherData={...detail,artifactId:other,scope:{status:"inactive"}};
  await respond(second,otherData);
  await respondProv(otherData);
  await respond(first,detail);
  assert.equal(pending.length,0);
  assert.ok(panel("identity").innerHTML.includes(other));
  assert.ok(panel("scope").innerHTML.includes("inactive"));
  assertFacts(otherData);
  assert.ok(!panel("per-evidence").innerHTML.includes("SLSA provenance"));
  const closed=start();
  ui.backToArtifactsList();
  const previous=panel("identity").innerHTML;
  await respond(closed,detail);
  assert.equal(panel("identity").innerHTML,previous);
  assert.equal(pending.length,0);
  const page = index=>{
    const value=structuredClone(detail);
    value.evidence.items=[value.evidence.items[index]];
    return value;
  };
  function click(id) {
    const action=el(id).listeners.click.at(-1);
    action();
    return action;
  }
  const p0=page(0);
  await respond(start(),p0,"cursor-value");
  await respondProv(p0);
  assertFacts(p0);
  click("assessment-load-more-btn");
  assert.equal(pending.length,1);
  const next=pending.shift();
  assert.equal(next.url,"/api/v1/artifacts/"+detail.artifactId+"/assessment?evidenceCursor=cursor-value");
  await respond(next,page(1));
  assert.equal(pending.length,0);
  const pev=panel("per-evidence").innerHTML;
  for (const item of detail.evidence.items) assert.ok(pev.includes(item.evidenceId));
  assert.ok(!pev.includes("assessment-load-more-btn"));
  const wrong=structuredClone(detail);
  wrong.actions.items[0].actionType="verify-artifact";
  await respond(start(),wrong);
  assert.equal(panel("operations").innerHTML,"");
  assert.ok(panel("status").innerHTML.includes("assessment-reload-btn"));
  assert.equal(pending.length,0);
}
async function exerciseBatchList() {
  await flush();
  const fixture = JSON.parse(fs.readFileSync("docs/contracts/artifact-assessment/b2-final-examples.json"));
  const b2 = fixture.batch.items[0].summary;
  const meta = new Map();
  for(let i=21; i>0; i--) {
    const id = "art-" + i.toString(16).padStart(64,"0");
    meta.set(id, {id, digest:b2.digest, repositoryUri:"oci://harbor.example/team/app-"+i,
      registryPresence:i===5?"absent":"present",artifactKind:"image"});
  }
  const list = el("artifacts-list");
  const navigate = ()=>el(".nav-artifacts").listeners.click[0]({preventDefault(){}});
  function toggle(id, checked) {
    const node=el(id);
    node.checked=checked;
    node.listeners.change.forEach(fn=>fn({target:node}));
  }
  function take(path) {
    assert.equal(pending.length,1);
    const req=pending.shift();
    assert.equal(req.init?.method||"GET","GET");
    assert.equal(new URL(req.url,"http://localhost").pathname,path);
    return req;
  }
  function batch(size) {
    const req=take("/api/v1/artifact-assessment-summaries");
    const params=new URL(req.url,"http://localhost").searchParams;
    const ids=params.getAll("artifactId");
    assert.equal(ids.length,size);
    assert.equal(new Set(ids).size,size);
    assert.ok([...params.keys()].every(k=>k==="artifactId"));
    const items=ids.map(id=>{
      const art=meta.get(id);
      const summary=structuredClone(b2);
      Object.assign(summary,{artifactId:id,digest:art.digest,repositoryUri:art.repositoryUri});
      summary.evidence.latestVerifiedObservedAt=null;
      summary.evidence.verifiedCount=0;
      summary.manifest.status=id.endsWith("1")?"rejected":"verified";
      return {artifactId:id,status:"available",summary};
    }).reverse();
    return {req,items,ids};
  }
  function card(id) {
    const html=list.innerHTML.split('data-artifact-card-id="'+id+'"')[1];
    assert.ok(html,id);
    return html.split("data-artifact-card-id=")[0];
  }
  navigate();
  const rows=[...meta.values()];
  await respond(take("/api/v1/artifacts"),{artifacts:rows});
  const first=batch(20);
  const bad=first.items[0].artifactId;
  first.items[0]={artifactId:bad,status:"unavailable",error:{code:"artifact_not_found",message:"DO_NOT_ECHO"}};
  await respond(first.req,{items:first.items});
  const last=batch(1);
  assert.deepEqual([...first.ids,...last.ids].sort(),[...meta.keys()].sort());
  await respond(last.req,{items:last.items});
  assert.ok(card(bad).includes("Assessment unavailable"));
  assert.ok(!list.innerHTML.includes("DO_NOT_ECHO"));
  for(const item of [...first.items.slice(1),...last.items]){
    const block=card(item.artifactId);
    assert.ok(block.includes(b2.evaluatedAt));
    assert.ok(block.includes(item.summary.manifest.status));
  }
  toggle("artifact-hide-absent",true);
  assert.ok(!list.innerHTML.includes(rows[16].id));
  toggle("artifact-hide-absent",false);
  ui.aebSetSelection([rows[0].id]);
  assert.equal(pending.length,0);
  navigate();
  await respond(take("/api/v1/artifacts"),{artifacts:rows});
  const stale=batch(20);
  navigate();
  const newer=take("/api/v1/artifacts");
  await respond(stale.req,{items:stale.items});
  assert.ok(!list.innerHTML.includes(b2.evaluatedAt));
  await respond(newer,{artifacts:[...rows,rows[0]]});
  const failed=batch(20);
  await respond(failed.req,{error:{message:"DO_NOT_ECHO"}},null,503);
  const recovery=batch(1);
  await respond(recovery.req,{items:recovery.items});
  assert.ok(card(failed.ids[0]).includes("Assessment unavailable"));
  assert.ok(card(recovery.ids[0]).includes(b2.evaluatedAt));
  assert.ok(!list.innerHTML.includes("DO_NOT_ECHO"));
  assert.equal(pending.length,0);
  const searchBox = el("artifact-search");
  const savedSetTimeout = ctx.setTimeout;
  const savedClearTimeout = ctx.clearTimeout;
  const timerQueue = [];
  let timerSeq = 0;
  ctx.setTimeout = function (fn, delay) {
    const id = ++timerSeq;
    timerQueue.push({ id, fn, delay });
    return id;
  };
  ctx.clearTimeout = function (id) {
    const index = timerQueue.findIndex(timer => timer.id === id);
    if (index !== -1) timerQueue.splice(index, 1);
  };
  function typeSearch(value) {
    searchBox.value = value;
    searchBox.listeners.input.forEach(fn => fn({ target: searchBox }));
  }
  function runDebounce() {
    assert.equal(timerQueue.length, 1);
    const timer = timerQueue.shift();
    assert.equal(timer.delay, 300);
    timer.fn();
  }
  try {
    typeSearch("repo-alpha");
    runDebounce();
    const oldRepoReq = take("/api/v1/artifacts");
    assert.equal(oldRepoReq.url, "/api/v1/artifacts?repository=repo-alpha");
    typeSearch("repo-beta");
    assert.ok(list.innerHTML.includes("Loading"));
    await respond(oldRepoReq, { artifacts: rows });
    assert.equal(pending.length, 0);
    assert.ok(!list.innerHTML.includes(rows[0].id));
    assert.ok(list.innerHTML.includes("Loading"));
    runDebounce();
    const newRepoReq = take("/api/v1/artifacts");
    assert.equal(newRepoReq.url, "/api/v1/artifacts?repository=repo-beta");
    await respond(newRepoReq, { artifacts: [rows[0]] });
    const betaSummary = batch(1);
    assert.equal(betaSummary.ids[0], rows[0].id);
    await respond(betaSummary.req, { items: betaSummary.items });
    assert.ok(card(rows[0].id).includes(b2.evaluatedAt));
    assert.equal(pending.length, 0);

    typeSearch("repo-gamma");
    runDebounce();
    const gammaListReq = take("/api/v1/artifacts");
    assert.equal(gammaListReq.url, "/api/v1/artifacts?repository=repo-gamma");
    await respond(gammaListReq, { artifacts: rows });
    const gammaFirst = batch(20);
    typeSearch("repo-delta");
    assert.ok(list.innerHTML.includes("Loading"));
    await respond(gammaFirst.req, { items: gammaFirst.items });
    assert.equal(pending.length, 0);
    assert.ok(!list.innerHTML.includes(rows[0].id));
    assert.ok(list.innerHTML.includes("Loading"));
    runDebounce();
    const deltaListReq = take("/api/v1/artifacts");
    assert.equal(deltaListReq.url, "/api/v1/artifacts?repository=repo-delta");
    await respond(deltaListReq, { artifacts: [rows[0]] });
    const deltaSummary = batch(1);
    assert.equal(deltaSummary.ids[0], rows[0].id);
    await respond(deltaSummary.req, { items: deltaSummary.items });
    assert.equal(pending.length, 0);
    assert.ok(card(rows[0].id).includes(b2.evaluatedAt));
  } finally {
    ctx.setTimeout = savedSetTimeout;
    ctx.clearTimeout = savedClearTimeout;
  }
}
async function exerciseHistory() {
  await flush();
  const click = id => el(id).listeners.click.at(-1)();
  const digestA = "sha256:" + "1".repeat(64);
  const hexA = "1".repeat(64);
  const repo = "repo.example/team/app";
  const btnId = "artifact-history-button";
  const resId = "artifact-history-result";
  const idA = "art-" + "c".repeat(64);
  const make = (id, {repositoryUri=repo, digest=digestA, ...legacy}) =>
    ({...detail, artifactId:id, repositoryUri, digest, legacy:{...detail.legacy,...legacy}});
  function provBody(d){
    return {apiVersion:"crl.dev/slsa-provenance/v1",
      artifact:{id:d.artifactId,repositoryUri:d.repositoryUri,digest:d.digest},
      items:[],total:0,limit:50,offset:0,
      quality:{partial:false,invalidCandidateCount:0,unavailableCandidateCount:0,warnings:[]}};
  }
  async function open(id, extra) {
    const req = start(id);
    const d = make(id, extra);
    await respond(req, d);
    const prov = pending.shift();
    assert.ok(prov, "provenance request");
    assert.equal(prov.url, "/api/v1/artifacts/"+id+"/provenance?limit=50&offset=0");
    await respond(prov, provBody(d));
  }
  const historyReq = (hex, label) => {
    const req = pending.shift();
    assert.ok(req, label + " history request");
    assert.equal(req.url, "/api/v1/trust/artifacts?digest=" + hex + "&limit=200");
    assert.equal(req.init?.method || "GET", "GET");
    return req;
  };

  const refA = "hist-ref-ok";
  await open(idA, { legacyHistoryOnly: "legacy_history_only", summaryRef: refA });
  let html = panel("identity").innerHTML;
  assert.match(html, /Legacy history only/);
  assert.ok(html.includes(btnId));
  assert.ok(!html.includes(refA));
  assert.equal(pending.length, 0);
  assert.ok(el(btnId).listeners.click?.length);

  click(btnId);
  const hA = historyReq(hexA, "A");
  click(btnId);
  assert.equal(pending.length, 0);

  await respond(hA, {items: [
    {artifactId: idA, repositoryUri: repo + "-other", digest: digestA,
      latestVerification: {status: "WRONG_REPO", verifiedAt: "x", trustPolicyDigest: "x"}},
    {artifactId: idA, repositoryUri: repo, digest: "sha256:" + "2".repeat(64),
      latestVerification: {status: "WRONG_DIGEST", verifiedAt: "x", trustPolicyDigest: "x"}},
    {artifactId: idA, repositoryUri: repo, digest: digestA,
      latestVerification: {status: "ver<ified>", verifiedAt: "at&now", trustPolicyDigest: "sha256:<bad>&"}}
  ]});
  let result = el(resId).innerHTML;
  assert.match(result, /Legacy fixed-policy history/);
  assert.ok(result.includes("ver&lt;ified&gt;"));
  assert.ok(result.includes("at&amp;now"));
  assert.ok(result.includes("sha256:&lt;bad&gt;&amp;"));
  assert.ok(!result.includes("WRONG_REPO") && !result.includes("WRONG_DIGEST"));
  assert.ok(!result.includes(refA));

  const idB = "art-" + "d".repeat(64);
  await open(idB, { batchPresent: true, summaryRef: "" });
  html = panel("identity").innerHTML;
  assert.match(html, /Legacy history only/);
  assert.ok(!html.includes(btnId) && !html.includes("<button"));
  assert.equal(pending.length, 0);

  for (const bad of ["Bad_Ref", "ab", "a".repeat(65), "ab--cd"]) {
    await open(idB, { fixedPolicyPresent: true, summaryRef: bad });
    html = panel("identity").innerHTML;
    assert.match(html, /Legacy history only/);
    assert.ok(!html.includes(btnId) && !html.includes("<button"));
    assert.ok(!html.includes(bad));
    assert.equal(pending.length, 0);
  }

  await open(idB, {});
  html = panel("identity").innerHTML;
  assert.ok(!html.includes("Legacy history only"));

  const idC = "art-" + "e".repeat(64);
  await open(idC, { summaryRef: "hist-ref-match" });
  assert.match(panel("identity").innerHTML, /Legacy history only/);
  click(btnId);
  const hC = historyReq(hexA, "C");
  await respond(hC, {items: [
    {artifactId: idC, repositoryUri: repo + "-nope", digest: digestA,
      latestVerification: {status: "BAD_REPO", verifiedAt: "x", trustPolicyDigest: "x"}},
    {artifactId: idC, repositoryUri: repo, digest: "sha256:" + "3".repeat(64),
      latestVerification: {status: "BAD_DIGEST", verifiedAt: "x", trustPolicyDigest: "x"}}
  ]});
  result = el(resId).innerHTML;
  assert.match(result, /No matching legacy fixed-policy history/);
  assert.ok(!result.includes("BAD_REPO") && !result.includes("BAD_DIGEST"));

  const idDup = "art-" + "9".repeat(64);
  await open(idDup, { summaryRef: "hist-ref-dup" });
  click(btnId);
  const hDup = historyReq(hexA, "dup");
  const dupItem = {artifactId: idDup, repositoryUri: repo, digest: digestA,
    latestVerification: {status: "DUP_BAD", verifiedAt: "x", trustPolicyDigest: "x"}};
  await respond(hDup, {items: [dupItem, structuredClone(dupItem)]});
  result = el(resId).innerHTML;
  assert.match(result, /No matching legacy fixed-policy history/);
  assert.ok(!result.includes("DUP_BAD"));

  await open(idDup, { summaryRef: "hist-ref-fail" });
  click(btnId);
  const hFail = historyReq(hexA, "fail");
  await respond(hFail, {error: "SECRET_FAILURE"}, null, 500);
  result = el(resId).innerHTML;
  assert.match(result, /could not be loaded/);
  assert.ok(!result.includes("SECRET_FAILURE"));

  const idP = "art-" + "7".repeat(64);
  const digestP = "sha256:" + "4".repeat(64);
  const repoP = "repo.example/p";
  const idQ = "art-" + "8".repeat(64);
  const digestQ = "sha256:" + "5".repeat(64);
  const repoQ = "repo.example/q";

  await open(idP, { repositoryUri: repoP, digest: digestP, summaryRef: "hist-ref-p" });
  click(btnId);
  const hP = historyReq("4".repeat(64), "P");

  const qOpen = start(idQ);
  const qData = make(idQ, {repositoryUri: repoQ, digest: digestQ, summaryRef: "hist-ref-q"});
  await respond(qOpen, qData);
  const qProv = pending.shift();
  assert.equal(qProv.url, "/api/v1/artifacts/"+idQ+"/provenance?limit=50&offset=0");
  await respond(qProv, provBody(qData));
  click(btnId);
  const hQ = historyReq("5".repeat(64), "Q");
  await respond(hQ, {items: [{
    artifactId: idQ, repositoryUri: repoQ, digest: digestQ,
    latestVerification: {status: "Q_SAFE", verifiedAt: "q-at", trustPolicyDigest: "q-policy"}
  }]});
  assert.ok(el(resId).innerHTML.includes("Q_SAFE"));

  await respond(hP, {items: [{
    artifactId: idP, repositoryUri: repoP, digest: digestP,
    latestVerification: {status: "P_LATE", verifiedAt: "p-at", trustPolicyDigest: "p-policy"}
  }]});
  result = el(resId).innerHTML;
  assert.ok(result.includes("Q_SAFE"));
  assert.ok(!result.includes("P_LATE"));
  assert.ok(!panel("identity").innerHTML.includes("P_LATE"));
  assert.equal(pending.length, 0);
}
async function exerciseNavigation(){
  await flush();
  let pushes=0, backs=0;
  const history=window.history={
    state:null,
    pushState(state,_,url){this.state=state;this.url=url;pushes++;},
    replaceState(state,_,url){this.state=state;this.url=url;},
    back(){backs++;}
  };
  function provBody(d){
    return {apiVersion:"crl.dev/slsa-provenance/v1",
      artifact:{id:d.artifactId,repositoryUri:d.repositoryUri,digest:d.digest},
      items:[],total:0,limit:50,offset:0,
      quality:{partial:false,invalidCandidateCount:0,unavailableCandidateCount:0,warnings:[]}};
  }
  async function respondProv(d){
    assert.equal(pending.length,1);
    const prov=pending.shift();
    assert.equal(prov.url,"/api/v1/artifacts/"+d.artifactId+"/provenance?limit=50&offset=0");
    await respond(prov,provBody(d));
  }
  const first=start();
  const other="art-"+"a".repeat(64);
  const second=start(other);
  const active=history.state;
  assert.equal(pushes,1);
  assert.equal(history.url,"#/artifact/"+other);
  ui.backToArtifactsList();
  assert.equal(backs,1);
  const otherData={...detail,artifactId:other};
  await respond(second,otherData);
  await respond(first,detail);
  assert.ok(!panel("identity").innerHTML.includes(other));
  history.state=null;
  winEvents.get("popstate")({state:null});
  assert.equal(panel("panel").className,"hidden");
  history.state=active;
  winEvents.get("popstate")({state:active});
  assert.equal(pending.length,1);
  const req=pending.shift();
  assert.equal(req.url,"/api/v1/artifacts/"+other+"/assessment");
  await respond(req,otherData);
  await respondProv(otherData);
  assert.ok(panel("identity").innerHTML.includes(other));
  assert.equal(pushes,1);
  history.back=()=>{throw Error("History unavailable");};
  ui.backToArtifactsList();
  assert.equal(panel("panel").className,"hidden");
  assert.equal(pending.length,0);
}
(process.argv[1]==="navigation"?exerciseNavigation():process.argv[1]==="history"?exerciseHistory():process.argv[1]==="list"?exerciseBatchList():main()).catch(e=>{console.error(e);process.exitCode=1;});
"""
