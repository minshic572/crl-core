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

    def test_legacy_trust_history_removed(self):
        self.run_ui("history_removed")

    def test_history_navigation(self):
        self.run_ui("navigation")

    def test_artifact_origin_display(self):
        self.run_ui("origins")

    def run_ui(self, mode: str):
        run_ui(_RUNNER, mode)


_RUNNER = HARNESS + r"""
async function main(){
  await flush();
  function assertFacts(d) {
    const html=panel("per-evidence").innerHTML;
    assert.ok(html.includes("Manifest slot"));
    assert.ok(html.includes("Members verified"));
    assert.ok(html.includes("Evidence"));
    assert.ok(!html.includes('data-pev-row="member"'));
    assert.ok(!html.includes('data-pev-group="members-summary"'));
    assert.ok(html.includes('data-pev-evidence-source="crl"'));
    assert.ok(html.includes("CRL evidence"));
    assert.ok(html.includes(d.evidence.items[0].evidenceId));
    const identity=panel("identity").innerHTML;
    assert.ok(!identity.includes("Platform ID"));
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
  assert.ok(panel("identity").innerHTML.includes("inactive"));
  assert.ok(panel("identity").innerHTML.includes("<dt>Status</dt>"));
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
      summary.manifests.sbom.status=id.endsWith("1")?"rejected":"verified";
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
    assert.ok(block.includes(item.summary.manifests.sbom.status));
    assert.ok(block.includes("<dt>Status</dt>"));
    assert.ok(block.includes("active"));
  }
  assert.ok(card(bad).includes("<dt>Status</dt>"));
  assert.ok(card(bad).includes("Unknown"));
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
async function exerciseLegacyHistoryRemoved() {
  await flush();
  const id = "art-" + "c".repeat(64);
  const repositoryUri = "repo.example/team/app";
  const digest = "sha256:" + "1".repeat(64);
  const data = {
    ...detail,
    artifactId: id,
    repositoryUri,
    digest,
    legacy: {
      ...detail.legacy,
      legacyHistoryOnly: "legacy_history_only",
      fixedPolicyPresent: true,
      batchPresent: true,
      summaryRef: "hist-ref-ok",
    },
  };
  await respond(start(id), data);
  assert.equal(pending.length, 1, "provenance request");
  const prov = pending.shift();
  assert.equal(prov.url, "/api/v1/artifacts/" + id + "/provenance?limit=50&offset=0");
  await respond(prov, {
    apiVersion: "crl.dev/slsa-provenance/v1",
    artifact: {id, repositoryUri, digest},
    items: [], total: 0, limit: 50, offset: 0,
    quality: {partial: false, invalidCandidateCount: 0, unavailableCandidateCount: 0, warnings: []},
  });
  assert.equal(pending.length, 0);
  const identity = panel("identity").innerHTML;
  assert.ok(!identity.includes("artifact-history"));
  assert.ok(!identity.includes("Legacy fixed-policy history"));
  assert.ok(!identity.includes("Legacy history only"));
  assert.ok(!identity.includes("trust/artifacts"));
  assert.ok(![...elements.values()].some(e => e.innerHTML.includes("trust/artifacts")));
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
  const otherRepo="oci://registry.example.test/team/other-artifact";
  const otherData={...detail,artifactId:other,repositoryUri:otherRepo};
  await respond(second,otherData);
  await respond(first,detail);
  assert.ok(!panel("identity").innerHTML.includes(otherRepo));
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
  assert.ok(panel("identity").innerHTML.includes(otherRepo));
  assert.equal(pushes,1);
  history.back=()=>{throw Error("History unavailable");};
  ui.backToArtifactsList();
  assert.equal(panel("panel").className,"hidden");
  assert.equal(pending.length,0);
}
async function exerciseOriginDisplay(){
  await flush();
  const digest = "sha256:" + "a".repeat(64);
  const upstream = {
    id: "art-" + "1".repeat(64), digest, repositoryUri: "oci://harbor.example/team/upstream",
    artifactKind: "image", sourceProvider: "harbor", registryPresence: "present",
    origin: {
      originClass: "upstream-mirrored",
      originVerification: {
        status: "verified", reason: "verified upstream registry digest presence",
      },
      originReference: {
        origin_verification_method: "registry-digest-presence",
        source_registry: "registry-1.docker.io",
        source_repository: "library/docker",
        trusted_source_policy: "dockerhub",
      },
      referenceSummary: "{\"origin_verification_method\": \"registry-digest-presence\"}",
    },
  };
  const platform = {
    id: "art-" + "2".repeat(64), digest, repositoryUri: "oci://harbor.example/team/platform",
    artifactKind: "image", sourceProvider: "harbor", registryPresence: "present",
    origin: {
      originClass: "platform-built",
      originVerification: {status: "verified", reason: "verified platform source link"},
      originReference: {
        source_repository_uri: "http://gitea.example/admin/target",
        commit_sha: "fe4cfb0caf71f8e78e60e1cef185e616f22787f6",
        build_run_id: "build-e0baff8168165f0d70c4c204ab4a5487ea58163e57b4046ff98b59cf672b3a20",
        build_run_num: "164",
        evidence_record_id: "ev-7939c6ca3ed042114da57a91f9c0336f046cab345a9951ec501a7e8de8c4def9",
      },
      sourceLink: {
        sourceRepositoryUri: "http://gitea.example/admin/target",
        commitSha: "fe4cfb0caf71f8e78e60e1cef185e616f22787f6",
        buildRunId: "build-e0baff8168165f0d70c4c204ab4a5487ea58163e57b4046ff98b59cf672b3a20",
        linkSource: "slsa-provenance", linkStatus: "verified",
        evidenceRecordId: "ev-7939c6ca3ed042114da57a91f9c0336f046cab345a9951ec501a7e8de8c4def9",
      },
      referenceSummary: "http://gitea.example/admin/target · fe4cfb0caf71… · run #build-e0baff",
    },
  };
  ui.renderArtifacts([upstream, platform]);
  const html = el("artifacts-list").innerHTML;
  assert.ok(!html.includes("Platform ID"));
  assert.ok(!html.includes("Read-only assessment summary"));
  assert.ok(!html.includes(digest.substring(0, 19) + "..."));
  function card(id) {
    const rest = html.split('data-artifact-card-id="' + id + '"')[1];
    assert.ok(rest, id);
    return rest.split("data-artifact-card-id=")[0];
  }
  const up = card(upstream.id);
  const sourceRow = up.split("<dt>Source</dt><dd>")[1].split("</dd>")[0];
  assert.ok(sourceRow.includes("badge-harbor"));
  assert.ok(sourceRow.includes("In registry"));
  assert.ok(!up.includes("<h3>"));
  assert.ok(!up.includes("verified upstream registry digest presence"));
  assert.ok(!up.includes("origin_verification_method"));
  assert.ok(!up.includes("source_registry"));
  assert.ok(up.includes("Upstream repository"));
  assert.ok(up.includes("dockerhub"));
  assert.ok(up.includes("https://registry-1.docker.io/library/docker"));
  const plat = card(platform.id);
  assert.ok(!plat.includes("verified platform source link"));
  assert.ok(!plat.includes("run #build-e0baff"));
  assert.ok(plat.includes("Source repository"));
  assert.ok(plat.includes("http://gitea.example/admin/target"));
  assert.ok(plat.includes("Commit"));
  assert.ok(plat.includes("fe4cfb0caf71f8e78e60e1cef185e616f22787f6"));
  assert.ok(plat.includes("Build run"));
  assert.ok(plat.includes("#164"));
  assert.ok(plat.includes("SLSA Provenance"));
  assert.ok(plat.includes("Evidence ID"));
  assert.ok(plat.includes("ev-7939c6ca3ed042114da57a91f9c0336f046cab345a9951ec501a7e8de8c4def9"));
  const noUpstream = ui.renderOrigin({
    originClass: "upstream-mirrored",
    originVerification: {status: "verified", reason: "verified upstream registry digest presence"},
    originReference: {}, referenceSummary: "RAW_REF_JSON",
  });
  assert.ok(!noUpstream.includes("Upstream repository"));
  assert.ok(!noUpstream.includes("RAW_REF_JSON"));
  assert.ok(!noUpstream.includes("verified upstream registry digest presence"));
  const rejected = ui.renderOrigin({
    originClass: "platform-built",
    originVerification: {status: "rejected", reason: "digest mismatch"},
  });
  assert.ok(rejected.includes("digest mismatch"));
  const refOnly = ui.renderOrigin({
    originClass: "platform-built",
    originVerification: {status: "verified", reason: "verified platform source link"},
    originReference: {
      source_repository_uri: "http://gitea.example/admin/target",
      commit_sha: "b".repeat(40), build_run_id: "build-only-ref",
      evidence_record_id: "ev-ref-only",
    },
    referenceSummary: "RAW_PLATFORM_SUMMARY",
  });
  assert.ok(refOnly.includes("ev-ref-only"));
  assert.ok(!refOnly.includes("RAW_PLATFORM_SUMMARY"));
  assert.ok(!refOnly.includes("verified platform source link"));
}
(process.argv[1]==="navigation"?exerciseNavigation():process.argv[1]==="history_removed"?exerciseLegacyHistoryRemoved():process.argv[1]==="origins"?exerciseOriginDisplay():process.argv[1]==="list"?exerciseBatchList():main()).catch(e=>{console.error(e);process.exitCode=1;});
"""
