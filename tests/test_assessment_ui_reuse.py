import hashlib
import json
import unittest
from pathlib import Path

from tests.assessment_ui import run_ui


ROOT = Path(__file__).resolve().parents[1]


NODE_HARNESS = r"""
const assert = require("node:assert/strict");
const vm = require("node:vm");
const fs = require("node:fs");
const detail = JSON.parse(fs.readFileSync("docs/contracts/artifact-assessment/b2-final-examples.json")).detail;
const materials = JSON.parse(fs.readFileSync("tests/fixtures/per_evidence_phase4_ui_materials.json"));
const elements = new Map();
function el(id) {
  if (!elements.has(id)) elements.set(id, {
    id, innerHTML:"", textContent:"", value:"", disabled:false, checked:false,
    style:{}, attrs:Object.create(null), listeners:Object.create(null),
    classList:{add(){},remove(){},toggle(){},contains(){return false;}},
    getAttribute(n){return Object.prototype.hasOwnProperty.call(this.attrs,n)?this.attrs[n]:null;},
    setAttribute(n,v){this.attrs[n]=String(v);},
    querySelector(){return null;}, querySelectorAll(){return [];},
    addEventListener(type,f){(this.listeners[type]||=[]).push(f);},
    remove(){}, appendChild(){}, focus(){}
  });
  return elements.get(id);
}
const document = {
  getElementById: el,
  querySelector(sel){return el("sel:"+sel);},
  querySelectorAll(){return [];},
  createElement(tag){return el("tag:"+tag);},
  addEventListener(){},
  body: el("body")
};
const winEvents = new Map();
const historyCalls = [];
const storageWrites = [];
const consoleCalls = [];
const storage = {
  getItem(){return null;}, removeItem(k){storageWrites.push(["remove",String(k)]);},
  setItem(k,v){storageWrites.push(["set",String(k),String(v)]);}
};
const window = {
  addEventListener(type,fn){winEvents.set(type,fn);},
  __CRL_TEST_MODE__:true,
  crypto:require("node:crypto").webcrypto,
  history:{
    state:null, url:"",
    pushState(state,_,url){this.state=state;this.url=url;historyCalls.push(["push",url]);},
    replaceState(state,_,url){this.state=state;this.url=url;historyCalls.push(["replace",url]);},
    back(){historyCalls.push(["back"]);}
  }
};
const navigator = {clipboard:{writeText(){return Promise.resolve();}}};
const pending = [];
const requests = [];
const applicationGapPattern = /^\/api\/v1\/artifacts\/([^/]+)\/application-analysis-gap$/;
function applicationGapBody(artifactId) {
  return {
    artifactId, repositoryUri: detail.repositoryUri, digest: detail.digest,
    evaluatedAt: detail.evaluatedAt,
    gap: {status: "missing", counts: {
      verified: 0, rejected: 0, execution_error: 0,
      unknown: 0, not_covered: 0, unverified: 0},
      nonVerifiedRefs: [], nonVerifiedTruncated: false}
  };
}
function fetch(url, init) {
  const method = (init && init.method) || "GET";
  requests.push({method, url:String(url), headers:(init&&init.headers)||{}, body:init&&init.body});
  if (url === "/api/v1/healthz" || url === "/api/v1/summary") {
    return Promise.resolve(new Response(JSON.stringify({}), {status:200}));
  }
  const gapMatch = applicationGapPattern.exec(String(url));
  if (gapMatch && !window.__CRL_TEST_APP_GAP_PENDING__) {
    return Promise.resolve(new Response(
      JSON.stringify(applicationGapBody(gapMatch[1])), {status:200}));
  }
  return new Promise((resolve,reject)=>pending.push({
    method, url:String(url), init, resolve, reject,
    headers:(init&&init.headers)||{}, body:init&&init.body
  }));
}
const ctx = vm.createContext({
  window, document, fetch, console:{
    log(){consoleCalls.push(["log",...arguments]);},
    info(){consoleCalls.push(["info",...arguments]);},
    warn(){consoleCalls.push(["warn",...arguments]);},
    error(){consoleCalls.push(["error",...arguments]);},
    debug(){consoleCalls.push(["debug",...arguments]);}
  },
  navigator, sessionStorage:storage, localStorage:storage,
  TextEncoder, TextDecoder, Uint8Array, ArrayBuffer,
  validateProfileClient(){}, setInterval(){return 0;}, clearInterval(){}, setTimeout, clearTimeout
});
for (const [,file] of fs.readFileSync("crl/static/index.html","utf8").matchAll(/<script src="\/([^"]+)"><\/script>/g)) {
  vm.runInContext(fs.readFileSync("crl/static/"+file,"utf8"),ctx,{filename:file});
}
const ui = window.__crlInternals;
const panel = name=>el("artifact-evidence-"+name);
const flush = async (n=20)=>{ for(let i=0;i<n;i++) await new Promise(r=>setImmediate(r)); };
function take(label="request") {
  assert.ok(pending.length>0, "missing pending "+label+" ("+pending.map(p=>p.method+" "+p.url).join(", ")+")");
  return pending.shift();
}
async function respond(req, body, status=200, headers={}) {
  const text = body === undefined ? "" : JSON.stringify(body);
  req.resolve(new Response(text, {status, headers}));
  await flush();
  await flush();
}
function directClick(id) {
  const node = el(id);
  const fns = node.listeners.click || [];
  assert.ok(fns.length, "missing click listener "+id);
  fns.at(-1)({preventDefault(){}});
}
function triggerDelegated(containerId, type, target) {
  const node = el(containerId);
  const fns = node.listeners[type] || [];
  assert.ok(fns.length, "missing delegated "+type+" on "+containerId);
  for (const fn of fns) fn({target, preventDefault(){}});
}
function target(attrs, parent) {
  return {
    value: attrs && attrs.__value,
    getAttribute(n){return Object.prototype.hasOwnProperty.call(attrs||{},n)?attrs[n]:null;},
    parentNode: parent || null,
    querySelector(){return null;}
  };
}
function rowTarget(rowAttrs, children) {
  const row = target(rowAttrs, el("artifact-evidence-operations"));
  row.querySelector = sel => (children && children[sel]) || null;
  return row;
}
function openPanel(id=detail.artifactId) {
  ui.openArtifactEvidenceCompletion(id);
  return take("assessment");
}
function assertNoPost() {
  const posts = requests.filter(r=>r.method!=="GET");
  assert.equal(posts.length, 0, "unexpected posts: "+JSON.stringify(posts));
}
function provPage(d, items=[], extra={}) {
  return Object.assign({
    apiVersion:"crl.dev/slsa-provenance/v1",
    artifact:{id:d.artifactId, repositoryUri:d.repositoryUri, digest:d.digest},
    items, total:items.length, limit:50, offset:0,
    quality:{partial:false, invalidCandidateCount:0, unavailableCandidateCount:0, warnings:[]}
  }, extra);
}
function addProvenance(d, id, status="unverified") {
  const verified = status === "verified";
  const observedAt = slsaItem(d,id).observedAt;
  const item = {evidenceId:id,predicate:"provenance",status,observedAt,
    source:verified?"external":null,verifiedAt:verified?observedAt:null,attemptId:verified?"attempt":null};
  d.evidence.items.push(item);
  d.evidence.candidateCount++;
  d.evidence.counts[status]++;
  if (verified) d.evidence.verifiedCount++;
  const counts = {verified:0,rejected:0,execution_error:0,unknown:0,not_covered:0,unverified:0};
  counts[status]++;
  d.gaps.evidence.provenance = {status,counts,nonVerifiedRefs:verified?[]:[id],nonVerifiedTruncated:false};
}
function slsaItem(d, id="ev-slsa-1", status="discovered_unverified") {
  return {
    evidenceId:id, predicateType:"https://slsa.dev/provenance/v1",
    predicateMajorVersion:1, producer:{id:"vendor-slsa",name:"Vendor",version:"1"},
    summary:{}, evidenceStatus:status,
    signature:{profile:"unsigned",identity:null},
    verification:{scope:null,status:null,trustPolicyDigest:null,verifiedAt:null},
    sourceLinkSummary:{verified:0,notVerified:0,rejected:0,executionError:0},
    statement:{sha256:"sha256:"+"e".repeat(64),sizeBytes:10,mediaType:"application/vnd.in-toto+json"},
    discoveryMethod:"oci_referrers",
    observedAt:"2026-12-20T09:00:00.000Z",
    lastSeenAt:"2026-12-20T09:30:00.000Z",
    links:{self:"/api/v1/provenance/"+id, statement:"/api/v1/provenance/"+id+"/statement"}
  };
}
function adaptMaterial(base, artifact, evidenceId, predicateType) {
  const m = structuredClone(base);
  Object.assign(m.target, {
    artifactId: artifact.artifactId, evidenceId,
    repositoryUri: artifact.repositoryUri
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
function opResponse(opts) {
  return {
    id: opts.id, operationType: opts.type,
    targetKind: opts.targetKind || "ociArtifact",
    targetUri: opts.targetUri || detail.repositoryUri,
    targetDigest: opts.targetDigest || detail.digest,
    status: opts.status || "queued",
    createdAt: "2026-12-20T12:01:00.000Z",
    updatedAt: "2026-12-20T12:01:00.000Z",
    links: {self: "/api/v1/operations/" + (opts.selfId || opts.id)}
  };
}
function opDetail(opts) {
  return {
    id: opts.id, operationType: opts.type, status: opts.status,
    target: {kind: opts.targetKind || "ociArtifact", uri: opts.targetUri || detail.repositoryUri, digest: opts.targetDigest || detail.digest},
    error: opts.error === undefined ? null : opts.error,
    createdAt: "2026-12-20T12:01:00.000Z",
    finishedAt: opts.finishedAt || null
  };
}
function assertNoSecretInDom(secret) {
  for (const node of elements.values()) {
    assert.ok(!String(node.innerHTML||"").includes(secret), "innerHTML leaked "+secret);
    assert.ok(!String(node.textContent||"").includes(secret), "textContent leaked "+secret);
    for (const key of Object.keys(node.attrs||{})) {
      assert.ok(!String(node.attrs[key]).includes(secret), "attr leaked "+secret);
    }
  }
}
"""


BODY_CAUSES = r"""
(async function(){
  await flush();
  const causes = [
    "operation_already_active","operations_disabled","operation_type_disabled",
    "tool_operations_disabled","signing_disabled","target_not_allowed",
    "incomplete_crl_observation_evidence","upstream_not_configured",
    "upstream_target_not_allowed","upstream_not_applicable","evidence_missing","up_to_date"
  ];
  for (let startAt = 0; startAt < causes.length; startAt += 4) {
    const data = structuredClone(detail);
    data.actions.items.forEach((item, index) => {
      const cause = causes[startAt + index];
      Object.assign(item, {qualified:false, suggested:false, fillable:true, cause, inFlight:null});
    });
    const b2 = openPanel();
    await respond(b2, data);
    await respond(take("provenance"), provPage(data, []));
    const ops = panel("operations").innerHTML;
    for (const cause of causes.slice(startAt, startAt + 4)) {
      assert.ok(ops.includes("<code>" + cause + "</code>"), cause);
      const copy = ui.g5ReasonCopy(cause);
      assert.ok(copy && ops.includes(copy), cause);
      assert.ok(!ops.includes("data-evidence-op="), "not eligible has no submit: " + cause);
    }
    assert.equal(pending.length, 0);
  }
})().catch(e=>{console.error(e);process.exitCode=1;});
"""


BODY_BATCH_PREVIEW = r"""
(async function(){
  await flush();
  ui.setAdminTokenSession("fixture-token", false);
  ui.aebSetSelection([detail.artifactId]);
  await flush();
  assert.equal(requests.filter(r=>r.method==="POST").length, 0, "browse/selection zero POST");
  ui.openAebPreview("fill-gaps");
  await flush();
  const post = take("batch preview post");
  assert.equal(post.method, "POST");
  assert.equal(post.url, "/api/v1/artifact-evidence-batches/preview");
  const body = JSON.parse(post.body);
  assert.deepEqual(body, {mode:"fill-gaps", artifactIds:[detail.artifactId]});
  const plan = {
    mode:"fill-gaps", planDigest:"sha256:"+"a".repeat(64), selectedCount:1,
    eligibleCount:1, skippedCount:0, blockedCount:0, notFillableCount:0,
    operationCounts:{generateArtifactSbom:1,scanArtifactVulnerabilities:0,attestCrlObservation:0,verifyArtifact:0},
    items:[{artifactId:detail.artifactId, repositoryUri:detail.repositoryUri, presence:"present",
      itemStatus:"planned", steps:[{action:"generate-artifact-sbom",status:"planned"}]}]
  };
  await respond(post, plan);
  assert.equal(pending.length, 0);
  const posts = requests.filter(r=>r.method==="POST");
  assert.equal(posts.length, 1, "only explicit preview POST");
  assert.equal(posts[0].url, "/api/v1/artifact-evidence-batches/preview");
  assert.ok(!requests.some(r=>r.method==="POST" && r.url === "/api/v1/artifact-evidence-batches"));
  assert.ok(!requests.some(r=>r.method==="POST" && r.url === "/api/v1/operations"));
  assert.equal(el("aeb-panel").className, "");
  assert.ok(el("aeb-preview-summary").innerHTML.includes("eligible"));
})().catch(e=>{console.error(e);process.exitCode=1;});
"""


BODY_RENDER = r"""
(async function(){
  await flush();
  const b2 = openPanel();
  assert.equal(b2.method, "GET");
  assert.equal(b2.url, "/api/v1/artifacts/"+detail.artifactId+"/assessment");
  assert.equal(b2.headers["X-Assessment-Version"],"b3-artifact-assessment-v1");
  addProvenance(detail,"ev-slsa-render");
  await respond(b2, detail);
  const prov = take("provenance");
  assert.equal(prov.method, "GET");
  assert.equal(prov.url, "/api/v1/artifacts/"+detail.artifactId+"/provenance?limit=50&offset=0");
  const slsa = slsaItem(detail, "ev-slsa-render", "discovered_unverified");
  await respond(prov, provPage(detail, [slsa]));
  assert.equal(pending.length, 0);
  assert.ok(panel("title").textContent.includes(detail.repositoryUri));
  const identity = panel("identity").innerHTML;
  assert.ok(!identity.includes("Platform ID"));
  assert.ok(!identity.includes(detail.artifactId));
  assert.ok(identity.includes(detail.repositoryUri));
  assert.ok(identity.includes(detail.digest));
  assert.ok(identity.includes("<dt>Status</dt>"));
  assert.ok(identity.includes("active"));
  assert.equal(panel("scope").innerHTML, "");
  const gaps = panel("gaps").innerHTML;
  assert.ok(gaps.includes("SLSA Provenance"));
  for (const [key,label] of [
    ["crlSbomObservation","CRL SBOM observation"],
    ["crlVulnerabilityObservation","CRL vulnerability observation"],
    ["artifactApplicationAnalysis","Artifact application code analysis"],
    ["crlObservationAttestation","CRL observation manifest signature"],
    ["upstreamOriginVerification","Upstream origin verification"],
    ["vendorOriginVerification","Vendor origin verification"]]) {
    assert.ok(gaps.includes('data-g5-gap-key="'+key+'"'), key);
    assert.ok(gaps.includes(label), label);
  }
  const pev = panel("per-evidence").innerHTML;
  assert.ok(pev.includes("Manifest slot"));
  assert.ok(pev.includes("Members verified"));
  assert.ok(pev.includes("Evidence"));
  assert.ok(pev.includes("pev-block"));
  assert.ok(!pev.includes('data-pev-row="member"'));
  assert.ok(!pev.includes('data-pev-group="members-summary"'));
  assert.ok(pev.includes('data-pev-row="evidence"'));
  assert.equal(pev.split('data-pev-row="evidence"').length-1, 3);
  assert.equal(pev.split('data-pev-evidence-source="crl"').length-1, 2);
  assert.equal(pev.split('data-pev-evidence-source="external"').length-1, 1);
  assert.ok(pev.includes("CRL evidence"));
  assert.ok(pev.includes("External evidence"));
  for (const item of detail.evidence.items) {
    assert.ok(pev.split(item.evidenceId).length-1 >= 2, "evidence row "+item.evidenceId);
  }
  const rows = pev.split('data-pev-row="evidence"').slice(1);
  for (const [index, row] of rows.entries()) {
    const item = detail.evidence.items[index];
    const type = {sbom:"SBOM",vuln:"Vulnerability report",provenance:"SLSA Provenance"}[item.predicate];
    assert.ok(row.includes("Evidence "+(index+1)+" · "+type));
    const labels = Array.from(row.matchAll(/<dt>([^<]+)<\/dt>/g), m=>m[1]);
    assert.deepEqual(labels.slice(0,6),["Evidence source","Evidence type","Verification status",
      "Observed at","Verified at","Evidence ID"]);
    assert.ok(row.includes('data-pev-action-target="'+item.evidenceId+'"'));
    assert.ok(row.includes('data-pev-status="'+item.status+'"'));
    const action = item.status === "verified" ? "reverify" : "verify";
    assert.ok(row.includes('data-pev-action-label="'+action+'"'));
  }
  assert.ok(pev.includes("ev-slsa-render"));
  assert.ok(pev.includes("https://slsa.dev/provenance/v1"));
  assert.ok(pev.includes("vendor-slsa"));
  assert.ok(!pev.includes("discovered_unverified"));
  assert.ok(pev.includes(slsa.observedAt));
  assert.ok(pev.includes(">Verify<"));
  assert.ok(!pev.includes("Advanced details"));
  assert.ok(!pev.includes("external candidate(s) are hidden"));
  assert.ok(!pev.includes("statementSha256"));
  assert.ok(!pev.includes("signatureObjectSha256"));
  const ops = panel("operations").innerHTML;
  const order = ["generate-artifact-sbom","scan-artifact-vulnerabilities","attest-crl-observation","verify-upstream"];
  let last = -1;
  for (const type of order) {
    const pos = ops.indexOf('data-evidence-row="'+type+'"');
    assert.ok(pos > last, type);
    last = pos;
    const label = ui.G5_OPERATION_LABELS[type];
    assert.ok(ops.includes(label), label);
  }
  assert.ok(ops.includes('data-evidence-row="sync-evidence"'));
  assert.ok(ops.includes("Sync external evidence (registry import)"));
  assert.ok(ops.includes("Sync evidence"));
  assert.ok(ops.includes("Repository in scope"));
  assert.ok(!ops.includes("verify-artifact"));
  assert.equal(requests.filter(r=>r.method==="POST").length, 0);
})().catch(e=>{console.error(e);process.exitCode=1;});
"""


BODY_ACTIONS_UPSTREAM = r"""
(async function(){
  await flush();
  let confirms = 0;
  window.confirm = () => { confirms += 1; return false; };
  ui.setAdminTokenSession("fixture-token", false);
  const data = structuredClone(detail);
  const actions = data.actions.items;
  Object.assign(actions[0], {qualified:true, suggested:true, fillable:true, cause:"evidence_missing", inFlight:null});
  Object.assign(actions[1], {qualified:false, suggested:false, fillable:true, cause:"target_not_allowed", inFlight:null});
  Object.assign(actions[2], {qualified:true, suggested:false, fillable:false, cause:"up_to_date", inFlight:null});
  Object.assign(actions[3], {qualified:true, suggested:false, fillable:false, cause:"up_to_date", inFlight:null});
  const b2 = openPanel();
  await respond(b2, data);
  const prov = take("provenance");
  await respond(prov, provPage(data, []));
  const compat = take("compat");
  assert.equal(compat.url, "/api/v1/artifacts/"+detail.artifactId+"/operation-eligibility");
  const compatBody = {
    artifact:{id:detail.artifactId, repositoryUri:detail.repositoryUri, digest:detail.digest},
    scope:{source:"legacy", effective:false},
    operations:[{
      operationType:"verify-upstream", eligible:false, recommended:false,
      reasonCode:"upstream_not_configured", activeOperation:{id:"op-evil-should-not-render", status:"running"},
      upstreamOptions:[
        {id:"fixed", repositoryMode:"fixed", fixedRepositoryPath:"repo/image"},
        {id:"other", repositoryMode:"user-declared"}
      ],
      defaultRepositoryPath:"app"
    }]
  };
  await respond(compat, compatBody);
  assert.equal(pending.length, 0);
  const ops = panel("operations").innerHTML;
  assert.ok(!ops.includes("op-evil-should-not-render"));
  assert.ok(!ops.includes("upstream_not_configured"));
  assert.ok(ops.includes("Not eligible"));
  assert.ok(ops.includes("Recommended"));
  assert.ok(ops.includes("target_not_allowed"));
  assert.ok(ops.includes("Generate CRL SBOM observation"));
  assert.ok(ops.includes("data-evidence-op=\"generate-artifact-sbom\""));
  assert.ok(ops.includes(">Run<"));
  assert.ok(ops.includes("Run again / Re-verify"));
  assert.ok(ops.includes("data-evidence-upstream=\"verify-upstream\""));
  assert.ok(ops.includes("data-evidence-path=\"verify-upstream\""));
  assert.ok(ops.includes('value="app"'));
  assert.ok(!ops.includes("verify-artifact"));
  const button = target({"data-evidence-op":"generate-artifact-sbom"}, el("artifact-evidence-operations"));
  triggerDelegated("artifact-evidence-operations", "click", button);
  await flush();
  assert.equal(confirms, 0);
  const post = take("action post");
  assert.equal(post.method, "POST");
  assert.equal(post.url, "/api/v1/operations");
  const posted = JSON.parse(post.body);
  assert.equal(posted.operationType, "generate-artifact-sbom");
  assert.equal(posted.target.kind, "ociArtifact");
  assert.equal(posted.target.artifactId, detail.artifactId);
  assert.equal(posted.target.repositoryUri, detail.repositoryUri);
  assert.equal(posted.target.digest, detail.digest);
  assert.ok(post.headers["Idempotency-Key"]);
  assert.ok(!JSON.stringify(posted).includes("fixture-token"));
  const opId = "op-"+"1".repeat(64);
  await respond(post, opResponse({id:opId, type:"generate-artifact-sbom", status:"queued"}), 201);
  const getOp = take("operation get");
  assert.equal(getOp.method, "GET");
  assert.equal(getOp.url, "/api/v1/operations/"+opId);
  const updated = structuredClone(data);
  Object.assign(updated.actions.items[0], {qualified:false, suggested:false, cause:"operation_already_active", inFlight:{id:opId,status:"succeeded"}});
  Object.assign(updated.actions.items[3], {qualified:false, suggested:false, cause:"up_to_date", inFlight:null});
  await respond(getOp, opDetail({id:opId, type:"generate-artifact-sbom", status:"succeeded", finishedAt:"2026-12-20T12:02:00.000Z"}));
  const reloadB2 = take("assessment reload");
  assert.equal(reloadB2.url, "/api/v1/artifacts/"+detail.artifactId+"/assessment");
  assert.ok(panel("status").innerHTML.includes("Succeeded"));
  assert.ok(panel("status").innerHTML.includes(opId));
  await respond(reloadB2, updated);
  const prov2 = take("provenance reload");
  assert.equal(prov2.url, "/api/v1/artifacts/"+detail.artifactId+"/provenance?limit=50&offset=0");
  await respond(prov2, provPage(updated, []));
  assert.equal(pending.length, 0);
  assert.ok(panel("operations").innerHTML.includes(opId));
  assert.ok(!panel("operations").innerHTML.includes("/operation-eligibility"));
  const select = {value:"fixed", getAttribute(n){return n==="data-evidence-upstream"?"verify-upstream":null;}, parentNode:null};
  const path = {value:"app", disabled:false, getAttribute(n){return n==="data-evidence-path"?"verify-upstream":null;}, parentNode:null};
  const row = rowTarget({"data-evidence-row":"verify-upstream"}, {"[data-evidence-upstream]":select, "[data-evidence-path]":path});
  select.parentNode = row; path.parentNode = row;
  // Re-open with verify-upstream qualified to test old form prefill/fixed/path behavior.
  const b2b = openPanel();
  await respond(b2b, data);
  const provb = take("provenance b");
  await respond(provb, provPage(data, []));
  const compatb = take("compat b");
  await respond(compatb, compatBody);
  const opsb = panel("operations").innerHTML;
  assert.ok(opsb.includes('value="app"'));
  assert.ok(opsb.includes("data-evidence-upstream=\"verify-upstream\""));
  // select fixed -> rerender shows fixed path read-only
  const selFixed = {value:"fixed", getAttribute(n){return n==="data-evidence-upstream"?"verify-upstream":null;}, parentNode:null};
  const pathFixed = {value:"app", disabled:false, getAttribute(n){return n==="data-evidence-path"?"verify-upstream":null;}, parentNode:null};
  const rowFixed = rowTarget({"data-evidence-row":"verify-upstream"}, {"[data-evidence-upstream]":selFixed, "[data-evidence-path]":pathFixed});
  selFixed.parentNode = rowFixed; pathFixed.parentNode = rowFixed;
  triggerDelegated("artifact-evidence-operations", "change", selFixed);
  const opsFixed = panel("operations").innerHTML;
  assert.ok(opsFixed.includes('value="repo/image"'));
  assert.match(opsFixed, /data-evidence-path="verify-upstream"[^>]*readonly/);
  // select user-declared with malicious path -> zero POST, local field error
  const selOther = {value:"other", getAttribute(n){return n==="data-evidence-upstream"?"verify-upstream":null;}, parentNode:null};
  const pathBad = {value:"localhost/invalid", disabled:false, getAttribute(n){return n==="data-evidence-path"?"verify-upstream":null;}, parentNode:null};
  const rowOther = rowTarget({"data-evidence-row":"verify-upstream"}, {"[data-evidence-upstream]":selOther, "[data-evidence-path]":pathBad});
  selOther.parentNode = rowOther; pathBad.parentNode = rowOther;
  triggerDelegated("artifact-evidence-operations", "change", selOther);
  triggerDelegated("artifact-evidence-operations", "input", pathBad);
  const verifyBtn = target({"data-evidence-op":"verify-upstream"}, rowOther);
  triggerDelegated("artifact-evidence-operations", "click", verifyBtn);
  await flush();
  assert.equal(pending.length, 0);
  const opsBad = panel("operations").innerHTML;
  assert.ok(opsBad.includes("data-evidence-field-error"));
  const errorText = opsBad.split('data-evidence-field-error="verify-upstream">')[1].split("</p>")[0];
  assert.ok(errorText.length > 0);
  assert.ok(!errorText.includes("localhost/invalid"));
  assert.ok(!errorText.includes("<"));
  // fix path and submit once, verify old prefill value and no confirm
  pathBad.value = "app";
  triggerDelegated("artifact-evidence-operations", "input", pathBad);
  triggerDelegated("artifact-evidence-operations", "click", verifyBtn);
  await flush();
  assert.equal(confirms, 0);
  const post2 = take("upstream post");
  const body2 = JSON.parse(post2.body);
  assert.equal(body2.operationType, "verify-upstream");
  assert.equal(body2.upstreamId, "other");
  assert.equal(body2.repositoryPath, "app");
  const op2 = "op-"+"2".repeat(64);
  await respond(post2, opResponse({id:op2, type:"verify-upstream", status:"queued"}), 201);
  const getOp2 = take("operation get 2");
  assert.equal(getOp2.url, "/api/v1/operations/"+op2);
  const finalB2 = structuredClone(data);
  finalB2.actions.items[3].qualified = false;
  finalB2.actions.items[3].cause = "up_to_date";
  await respond(getOp2, opDetail({id:op2, type:"verify-upstream", status:"failed", error:{code:"repository_path_invalid_segment", message:"RAW_SECRET_PATH /tmp/x"}}));
  const reload2 = take("assessment reload 2");
  assert.ok(!panel("status").innerHTML.includes("RAW_SECRET_PATH"));
  assert.ok(!panel("status").innerHTML.includes("repository_path_invalid_segment"));
  await respond(reload2, finalB2);
  await respond(take("provenance reload 2"), provPage(finalB2, []));
  assert.equal(pending.length, 0);
  // malformed compatibility artifact identity -> no selector and zero POST
  const b2c = openPanel();
  await respond(b2c, data);
  await respond(take("provenance c"), provPage(data, []));
  const compatC = take("compat c");
  const wrongCompat = structuredClone(compatBody);
  wrongCompat.artifact.id = "art-"+"b".repeat(64);
  await respond(compatC, wrongCompat);
  assert.ok(!panel("operations").innerHTML.includes("data-evidence-upstream"));
  const badSel = {value:"", getAttribute(n){return n==="data-evidence-upstream"?"verify-upstream":null;}, parentNode:null};
  const badPath = {value:"", disabled:false, getAttribute(n){return n==="data-evidence-path"?"verify-upstream":null;}, parentNode:null};
  const badRow = rowTarget({"data-evidence-row":"verify-upstream"}, {"[data-evidence-upstream]":badSel, "[data-evidence-path]":badPath});
  badSel.parentNode = badRow; badPath.parentNode = badRow;
  triggerDelegated("artifact-evidence-operations", "click", target({"data-evidence-op":"verify-upstream"}, badRow));
  await flush();
  assert.equal(pending.length, 0);
})().catch(e=>{console.error(e);process.exitCode=1;});
"""


BODY_ACTIONS_MAPPING = r"""
(async function(){
  await flush();
  ui.setAdminTokenSession("fixture-token", false);
  const data = structuredClone(detail);
  const actions = data.actions.items;
  Object.assign(actions[0], {qualified:false, suggested:false, fillable:true, cause:"operations_disabled", inFlight:null});
  Object.assign(actions[1], {qualified:true, suggested:true, fillable:true, cause:"evidence_missing", inFlight:{id:"op-active-scan", status:"running"}});
  Object.assign(actions[2], {qualified:false, suggested:false, fillable:false, cause:"incomplete_crl_observation_evidence", inFlight:null});
  Object.assign(actions[3], {qualified:false, suggested:false, fillable:true, cause:"upstream_not_applicable", inFlight:null});
  const b2 = openPanel();
  await respond(b2, data);
  await respond(take("provenance"), provPage(data, []));
  assert.equal(pending.length, 0);
  const ops = panel("operations").innerHTML;
  assert.ok(!ops.includes("data-evidence-op=\"generate-artifact-sbom\""));
  assert.ok(!ops.includes("data-evidence-op=\"scan-artifact-vulnerabilities\""));
  assert.ok(ops.includes("op-active-scan"));
  assert.ok(ops.includes("Running"));
  assert.ok(ops.includes("incomplete_crl_observation_evidence"));
  assert.ok(ops.includes("upstream_not_applicable"));
  assert.ok(ops.includes("Not eligible"));
  assert.ok(!ops.includes("verify-artifact"));
  assert.ok(!ops.includes('data-evidence-row="verify-artifact"'));
})().catch(e=>{console.error(e);process.exitCode=1;});
"""


BODY_SLSA_MATERIAL = r"""
(async function(){
  await flush();
  ui.setAdminTokenSession("fixture-token", false);
  const data = structuredClone(detail);
  data.evidence.items[0].status = "verified";
  data.evidence.counts = {verified:1,rejected:0,execution_error:0,unknown:0,not_covered:0,unverified:1};
  data.evidence.verifiedCount = 1;
  data.evidence.candidateCount = 2;
  data.members.items[0].status = "verified";
  addProvenance(data,"ev-slsa-1");
  const slsa = slsaItem(data, "ev-slsa-1", "discovered_unverified");
  async function open() {
    const b2 = openPanel();
    await respond(b2, data);
    await respond(take("provenance"), provPage(data, [slsa]));
  }
  await open();
  assert.ok(panel("per-evidence").innerHTML.includes("Re-verify"));
  assert.ok(panel("per-evidence").innerHTML.includes("ev-slsa-1"));
  const evidenceRows = panel("per-evidence").innerHTML.split('data-pev-row="evidence"').length-1;
  const slsaIndex = evidenceRows - 1;
  const slsaButton = target({__value:undefined, "data-pev-action":"evidence:"+slsaIndex}, el("artifact-evidence-per-evidence"));
  // target uses getAttribute only
  const actTarget = {getAttribute(n){return n==="data-pev-action"?("evidence:"+slsaIndex):null;}, parentNode:el("artifact-evidence-per-evidence")};
  triggerDelegated("artifact-evidence-per-evidence", "click", actTarget);
  await flush();
  const matReq = take("material");
  assert.equal(matReq.method, "GET");
  assert.equal(matReq.url, "/api/v1/evidence/ev-slsa-1/verification-request");
  const material = adaptMaterial(materials.external.material, data, "ev-slsa-1", "https://slsa.dev/provenance/v1");
  const opId = "op-"+"3".repeat(64);
  await respond(matReq, material);
  const post = take("verify post");
  assert.equal(post.method, "POST");
  assert.equal(post.url, "/api/v1/operations");
  const body = JSON.parse(post.body);
  assert.equal(body.operationType, "verify-evidence");
  assert.equal(body.target.evidenceId, "ev-slsa-1");
  assert.equal(body.request.statement.predicateType, "https://slsa.dev/provenance/v1");
  await respond(post, opResponse({id:opId, type:"verify-evidence", status:"queued", targetKind:"evidence", targetUri:data.repositoryUri, targetDigest:material.target.digest}), 201);
  const opGet = take("slsa operation get");
  assert.equal(opGet.url, "/api/v1/operations/"+opId);
  assert.ok(panel("status").innerHTML.includes(opId));
  assert.ok(panel("status").innerHTML.includes("Queued"));
  assert.ok(!panel("per-evidence").innerHTML.includes("data-pev-confirmations"));
  await respond(opGet, opDetail({id:opId, type:"verify-evidence", status:"succeeded", targetUri:data.repositoryUri, targetDigest:material.target.digest}));
  const reload = take("assessment reload");
  assert.equal(reload.url, "/api/v1/artifacts/"+detail.artifactId+"/assessment");
  const verified = structuredClone(data);
  verified.evidence.items.pop();
  verified.evidence.candidateCount--; verified.evidence.counts.unverified--;
  addProvenance(verified,"ev-slsa-1","verified");
  await respond(reload, verified);
  await respond(take("provenance reload"), provPage(data, [slsa]));
  assert.equal(pending.length, 0);
  assert.ok(!panel("per-evidence").innerHTML.includes("discovered_unverified"));
  assert.ok(panel("per-evidence").innerHTML.split("ev-slsa-1").pop().includes("Re-verify"));
  assert.ok(panel("per-evidence").innerHTML.includes("Re-verify"));
  assert.ok(!requests.some(r=>r.url === "/api/v1/artifacts/"+detail.artifactId));
  assert.ok(!requests.some(r=>r.url.includes("/operation-eligibility")));
  // rejected pre-enqueue on SLSA row: closed-set notice, zero reload
  const actTarget2 = {getAttribute(n){return n==="data-pev-action"?("evidence:"+slsaIndex):null;}, parentNode:el("artifact-evidence-per-evidence")};
  const material2 = structuredClone(material);
  material2.request.requestId = "req-"+"f".repeat(32);
  triggerDelegated("artifact-evidence-per-evidence", "click", actTarget2);
  await flush();
  await respond(take("material2"), material2);
  const post2 = take("verify post 2");
  await respond(post2, {error:{code:"target_not_allowed", message:"RAW_SECRET_MESSAGE /internal/path"}}, 403);
  assert.equal(pending.length, 0);
  const pev = panel("per-evidence").innerHTML;
  assert.ok(pev.includes("pev-notice"));
  assert.ok(pev.includes("not in the authoritative scope"));
  assert.ok(!pev.includes("RAW_SECRET_MESSAGE"));
  assert.ok(!pev.includes("/internal/path"));
  assert.ok(!pev.includes("discovered_unverified"));
})().catch(e=>{console.error(e);process.exitCode=1;});
"""


BODY_MATERIAL = r"""
(async function(){
  await flush();
  ui.setAdminTokenSession("fixture-token", false);
  const data = structuredClone(detail);
  const b2 = openPanel();
  await respond(b2, data);
  await respond(take("provenance"), provPage(data, []));
  const evidenceId = data.evidence.items[0].evidenceId;
  const evidenceTarget = {getAttribute(n){return n==="data-pev-action"?"evidence:0":null;}, parentNode:el("artifact-evidence-per-evidence")};
  triggerDelegated("artifact-evidence-per-evidence", "click", evidenceTarget);
  await flush();
  const req = take("material unavailable");
  await respond(req, {available:false, reasonCode:"manifest_object_missing"});
  let pev = panel("per-evidence").innerHTML;
  assert.ok(pev.includes("pev-notice"));
  assert.ok(pev.includes("Material unavailable: The signed manifest object is missing. (manifest_object_missing)"));
  assert.equal(requests.filter(r=>r.method==="POST").length, 0);
  triggerDelegated("artifact-evidence-per-evidence", "click", evidenceTarget);
  await flush();
  assert.equal(pending.length, 0, "missing signature blocks a second attempt");
  await respond(openPanel(), data);
  await respond(take("provenance"), provPage(data, []));
  triggerDelegated("artifact-evidence-per-evidence", "click", evidenceTarget);
  await flush();
  await respond(take("material unknown"), {available:false, reasonCode:"UNKNOWN_CANARY_MARKER"});
  pev = panel("per-evidence").innerHTML;
  assert.ok(pev.includes("Material unavailable: the reason is not available."));
  assert.ok(!pev.includes("UNKNOWN_CANARY_MARKER"));
  assert.equal(requests.filter(r=>r.method==="POST").length, 0);
  triggerDelegated("artifact-evidence-per-evidence", "click", evidenceTarget);
  await flush();
  await respond(take("material missing reason"), {available:false});
  pev = panel("per-evidence").innerHTML;
  assert.ok(pev.includes("Material unavailable: the reason is not available."));
  assert.equal(requests.filter(r=>r.method==="POST").length, 0);
  // available manifest material: double click -> one GET, one POST
  triggerDelegated("artifact-evidence-per-evidence", "click", evidenceTarget);
  triggerDelegated("artifact-evidence-per-evidence", "click", evidenceTarget);
  await flush();
  const matReq = take("manifest material");
  assert.equal(matReq.url, "/api/v1/evidence/"+evidenceId+"/verification-request");
  assert.equal(pending.length, 0);
  const mat = adaptMaterial(materials.manifest.material, data, evidenceId, null);
  await respond(matReq, mat);
  const post = take("manifest post");
  assert.equal(post.method, "POST");
  const body = JSON.parse(post.body);
  assert.equal(body.operationType, "verify-evidence");
  assert.equal(body.target.evidenceId, evidenceId);
  assert.equal(body.request.kind, "crl-observation-manifest");
  assert.equal(body.request.statement.predicateType, "https://cyberresilience.local/attestations/crl-observation-manifest/v1");
  assert.equal(requests.filter(r=>r.method==="POST").length, 1);
  const opId = "op-"+"4".repeat(64);
  await respond(post, opResponse({id:opId, type:"verify-evidence", status:"queued", targetKind:"evidence", targetUri:data.repositoryUri, targetDigest:mat.target.digest}), 201);
  const opGet = take("manifest operation get");
  assert.equal(opGet.method, "GET");
  assert.equal(opGet.url, "/api/v1/operations/"+opId);
  assert.ok(panel("per-evidence").innerHTML.includes("request in progress"));
  triggerDelegated("artifact-evidence-per-evidence", "click", evidenceTarget);
  await flush();
  assert.equal(pending.length, 0, "no duplicate material GET while polling");
  assert.equal(requests.filter(r=>r.method==="POST").length, 1, "no duplicate POST while polling");
  await respond(opGet, opDetail({id:opId, type:"verify-evidence", status:"succeeded", targetKind:"evidence", targetUri:data.repositoryUri, targetDigest:mat.target.digest, finishedAt:"2026-12-20T12:02:00.000Z"}));
  await respond(take("reload"), data);
  await respond(take("provenance reload"), provPage(data, []));
  assert.equal(pending.length, 0);
  // uncertain POST -> Retry/Discard; retry reuses same idempotency key
  triggerDelegated("artifact-evidence-per-evidence", "click", evidenceTarget);
  await flush();
  const matReq2 = take("manifest material 2");
  const mat2 = structuredClone(mat);
  mat2.request.requestId = "req-"+"a".repeat(32);
  await respond(matReq2, mat2);
  const post2 = take("manifest post 2");
  const key2 = post2.headers["Idempotency-Key"];
  post2.reject(new Error("network down"));
  await flush();
  pev = panel("per-evidence").innerHTML;
  assert.ok(pev.includes("Retry original request"));
  assert.ok(pev.includes("Discard"));
  assert.ok(pev.includes('data-pev-pending="uncertain"'));
  const retry = {getAttribute(n){return n==="data-pev-action-retry"?"1":null;}, parentNode:el("artifact-evidence-per-evidence")};
  triggerDelegated("artifact-evidence-per-evidence", "click", retry);
  await flush();
  const retryPost = take("retry post");
  assert.equal(retryPost.headers["Idempotency-Key"], key2);
  assert.equal(retryPost.body, post2.body);
  retryPost.reject(new Error("network still down"));
  await flush();
  assert.ok(panel("per-evidence").innerHTML.includes("Retry original request"));
  const discard = {getAttribute(n){return n==="data-pev-action-discard"?"1":null;}, parentNode:el("artifact-evidence-per-evidence")};
  triggerDelegated("artifact-evidence-per-evidence", "click", discard);
  await flush();
  assert.ok(!panel("per-evidence").innerHTML.includes("Retry original request"));
})().catch(e=>{console.error(e);process.exitCode=1;});
"""


BODY_SYNC = r"""
(async function(){
  await flush();
  ui.setAdminTokenSession("fixture-token", false);
  const data = structuredClone(detail);
  data.scope.status = "active";
  const b2 = openPanel();
  await respond(b2, data);
  await respond(take("provenance"), provPage(data, []));
  const opsBefore = panel("operations").innerHTML;
  assert.ok(opsBefore.includes('data-sync-evidence="1"'));
  const syncBtn = {getAttribute(n){return n==="data-sync-evidence"?"1":null;}, parentNode:el("artifact-evidence-operations")};
  triggerDelegated("artifact-evidence-operations", "click", syncBtn);
  await flush();
  const post = take("sync post");
  assert.equal(post.method, "POST");
  assert.equal(post.url, "/api/v1/artifacts/"+detail.artifactId+"/sync-evidence");
  assert.equal(post.body, "{}");
  assert.match(post.headers["Content-Type"], /application\/json/);
  assert.ok(post.headers["Idempotency-Key"]);
  const opId = "op-"+"5".repeat(64);
  await respond(post, opResponse({id:opId, type:"sync-repository-selection", status:"queued", targetKind:"ociRepository", targetUri:"selection", targetDigest:null}), 201);
  const getOp = take("sync op get");
  assert.equal(getOp.method, "GET");
  assert.equal(getOp.url, "/api/v1/operations/"+opId);
  await respond(getOp, opDetail({id:opId, type:"sync-repository-selection", status:"failed", error:{code:"SYNTHETIC_UNKNOWN_CODE", message:"RAW_SECRET_PATH /etc/passwd"}}));
  const reload = take("sync reload");
  assert.equal(reload.url, "/api/v1/artifacts/"+detail.artifactId+"/assessment");
  const status = panel("status").innerHTML;
  assert.ok(status.includes("Failed"));
  assert.ok(status.includes("The request could not be completed."));
  assert.ok(!status.includes("SYNTHETIC_UNKNOWN_CODE"));
  assert.ok(!status.includes("RAW_SECRET_PATH"));
  assert.ok(!status.includes("/etc/passwd"));
  await respond(reload, data);
  await respond(take("sync provenance"), provPage(data, []));
  assert.equal(pending.length, 0);
  assert.ok(panel("status").innerHTML.includes("Failed"));
  assert.ok(!requests.some(r=>r.url === "/api/v1/artifacts/"+detail.artifactId));
  assert.ok(!requests.some(r=>r.url.includes("/operation-eligibility")));
  // 200 already terminal
  triggerDelegated("artifact-evidence-operations", "click", syncBtn);
  await flush();
  const post2 = take("sync post 2");
  const opId2 = "op-"+"6".repeat(64);
  await respond(post2, opResponse({id:opId2, type:"sync-repository-selection", status:"succeeded", targetKind:"ociRepository", targetUri:"selection", targetDigest:null}), 200);
  assert.ok(panel("status").innerHTML.includes("Succeeded"));
  const reload2 = take("sync reload 2");
  await respond(reload2, data);
  await respond(take("sync provenance 2"), provPage(data, []));
  assert.equal(pending.length, 0);
  assert.equal(requests.filter(r=>r.method==="GET" && r.url === "/api/v1/operations/"+opId2).length, 0);
})().catch(e=>{console.error(e);process.exitCode=1;});
"""


BODY_SYNC_MISMATCH = r"""
(async function(){
  await flush();
  ui.setAdminTokenSession("fixture-token", false);
  const data = structuredClone(detail);
  async function open() {
    const b2 = openPanel();
    await respond(b2, data);
    await respond(take("provenance"), provPage(data, []));
  }
  await open();
  const syncBtn = {getAttribute(n){return n==="data-sync-evidence"?"1":null;}, parentNode:el("artifact-evidence-operations")};
  // POST self link format valid but different operation ID -> stop, no GET, no refresh
  triggerDelegated("artifact-evidence-operations", "click", syncBtn);
  await flush();
  const post = take("bad self post");
  const opId = "op-"+"7".repeat(64);
  const otherId = "op-"+"8".repeat(64);
  await respond(post, opResponse({id:opId, type:"sync-repository-selection", status:"queued", selfId:otherId, targetKind:"ociRepository", targetUri:"selection", targetDigest:null}), 201);
  assert.equal(pending.length, 0);
  assert.ok(panel("status").innerHTML.includes("Operation status unknown"));
  assert.ok(!requests.some(r=>r.url === "/api/v1/operations/"+otherId));
  // GET returns mismatched id -> stop and unknown, no B2 refresh
  await open();
  triggerDelegated("artifact-evidence-operations", "click", syncBtn);
  await flush();
  const post2 = take("get mismatch post");
  await respond(post2, opResponse({id:opId, type:"sync-repository-selection", status:"queued", targetKind:"ociRepository", targetUri:"selection", targetDigest:null}), 201);
  const getOp = take("get mismatch get");
  assert.equal(getOp.url, "/api/v1/operations/"+opId);
  await respond(getOp, opDetail({id:otherId, type:"sync-repository-selection", status:"failed"}));
  assert.equal(pending.length, 0);
  assert.ok(panel("status").innerHTML.includes("Operation status unknown"));
  assert.ok(!pending.some(r=>r.url.includes("/assessment")));
})().catch(e=>{console.error(e);process.exitCode=1;});
"""


BODY_CURSOR = r"""
(async function(){
  await flush();
  const cursor = "evc1.SYNTHETIC_CURSOR_SECRET_0123456789";
  const page1 = structuredClone(detail);
  page1.evidence.items = [detail.evidence.items[0]];
  page1.evidence.candidateCount = 2;
  page1.evidence.verifiedCount = 2;
  page1.evidence.counts = {verified:2,rejected:0,execution_error:0,unknown:0,not_covered:0,unverified:0};
  const page2 = structuredClone(detail);
  page2.evidence.items = [detail.evidence.items[1]];
  const b2 = openPanel();
  await respond(b2, page1, 200, {"X-Assessment-Evidence-Next-Cursor":cursor});
  await respond(take("prov"), provPage(page1, []));
  assert.ok(panel("per-evidence").innerHTML.includes("Load more evidence"));
  const beforePosts = requests.filter(r=>r.method!=="GET").length;
  directClick("assessment-load-more-btn");
  await flush();
  const next = take("next page");
  assert.equal(next.method, "GET");
  assert.equal(next.url, "/api/v1/artifacts/"+detail.artifactId+"/assessment?evidenceCursor="+encodeURIComponent(cursor));
  await respond(next, page2);
  const pev = panel("per-evidence").innerHTML;
  for (const item of detail.evidence.items) assert.ok(pev.includes(item.evidenceId));
  assert.ok(!pev.includes("Load more evidence"));
  assert.equal(requests.filter(r=>r.method!=="GET").length, beforePosts);
  for (const node of elements.values()) {
    const dump = String(node.innerHTML||"")+String(node.textContent||"")+JSON.stringify(node.attrs||{});
    assert.ok(!dump.includes(cursor), "cursor leaked to DOM");
  }
  assert.ok(!JSON.stringify(historyCalls).includes(cursor), "cursor leaked to history");
  assert.ok(!JSON.stringify(storageWrites).includes(cursor), "cursor leaked to storage");
  assert.ok(!JSON.stringify(consoleCalls).includes(cursor), "cursor leaked to console");
  assert.ok(!requests.some(r=>r.method!=="GET"));
  // 409 clears cursor and half-page state; explicit Reload restarts without cursor
  await flush();
  const b2b = openPanel();
  await respond(b2b, page1, 200, {"X-Assessment-Evidence-Next-Cursor":cursor});
  await respond(take("prov b"), provPage(page1, []));
  directClick("assessment-load-more-btn");
  await flush();
  const next2 = take("next page 409");
  await respond(next2, {error:{code:"context_mismatch",message:"Invalid assessment request."}}, 409);
  assert.equal(panel("per-evidence").innerHTML, "");
  assert.equal(panel("operations").innerHTML, "");
  const status = panel("status").innerHTML;
  assert.ok(status.includes("assessment-reload-btn"));
  assert.ok(!JSON.stringify(elements.values ? [...elements.values()] : []).includes(cursor));
  directClick("assessment-reload-btn");
  await flush();
  const reload = take("reload");
  assert.equal(reload.url, "/api/v1/artifacts/"+detail.artifactId+"/assessment");
  await respond(reload, detail);
  await respond(take("prov reload"), provPage(detail, []));
  assert.equal(pending.length, 0);
  assert.ok(panel("per-evidence").innerHTML.includes(detail.evidence.items[0].evidenceId));
})().catch(e=>{console.error(e);process.exitCode=1;});
"""


BODY_FAILURE = r"""
(async function(){
  await flush();
  // malformed B2 fails closed and offers explicit Reload
  const bad = structuredClone(detail);
  bad.actions.items[0].actionType = "verify-artifact";
  const b2 = openPanel();
  await respond(b2, bad);
  assert.equal(pending.length, 0);
  assert.ok(panel("status").innerHTML.includes("assessment-reload-btn"));
  assert.equal(panel("per-evidence").innerHTML, "");
  assert.equal(panel("operations").innerHTML, "");
  assert.equal(requests.filter(r=>r.method!=="GET").length, 0);
  // provenance failure is local to Evidence block
  const b2b = openPanel();
  await respond(b2b, detail);
  await respond(take("prov fail"), {error:{code:"object_store_unavailable",message:"SECRET_RAW"}}, 500);
  assert.equal(pending.length, 0);
  let pev = panel("per-evidence").innerHTML;
  assert.ok(pev.includes(detail.evidence.items[0].evidenceId));
  assert.ok(pev.includes("data-provenance-notice"));
  assert.ok(!pev.includes("SECRET_RAW"));
  assert.ok(panel("operations").innerHTML.includes('data-evidence-row="verify-upstream"'));
  assert.equal(requests.filter(r=>r.method!=="GET").length, 0);
  // partial provenance shows stable notice and valid rows
  const b2c = openPanel();
  addProvenance(detail,"ev-slsa-partial");
  await respond(b2c, detail);
  const partial = provPage(detail, [slsaItem(detail, "ev-slsa-partial")], {quality:{partial:true,invalidCandidateCount:1,unavailableCandidateCount:0,warnings:["provenance_candidate_invalid"]}});
  await respond(take("prov partial"), partial);
  pev = panel("per-evidence").innerHTML;
  assert.ok(pev.includes("ev-slsa-partial"));
  assert.ok(pev.includes("data-provenance-notice=\"partial\""));
  // identity mismatch provenance rejected locally, no forged SLSA row
  const b2d = openPanel();
  await respond(b2d, detail);
  const wrong = provPage(detail, [slsaItem(detail, "ev-slsa-wrong")]);
  wrong.artifact.id = "art-"+"9".repeat(64);
  await respond(take("prov wrong"), wrong);
  pev = panel("per-evidence").innerHTML;
  assert.ok(!pev.includes("ev-slsa-wrong"));
  assert.ok(pev.includes("data-provenance-notice"));
  assert.ok(pev.includes(detail.evidence.items[0].evidenceId));
  assert.equal(requests.filter(r=>r.method!=="GET").length, 0);
})().catch(e=>{console.error(e);process.exitCode=1;});
"""



BODY_VERIFY_QUEUED_SUCCESS = r"""
(async function(){
  await flush();
  ui.setAdminTokenSession("fixture-token", false);
  const data = structuredClone(detail);
  data.members.items.forEach(item => { item.status = "unknown"; });
  data.evidence.items.forEach(item => { item.status = "unknown"; });
  data.evidence.verifiedCount = 0;
  data.evidence.counts = {verified:0,rejected:0,execution_error:0,unknown:2,not_covered:0,unverified:0};
  const member = data.evidence.items[0];
  const b2 = openPanel();
  await respond(b2, data);
  await respond(take("provenance"), provPage(data, []));
  assert.ok(panel("per-evidence").innerHTML.includes("unknown"));
  assert.ok(!panel("per-evidence").innerHTML.includes("Re-verify"));
  const clickTarget = {getAttribute(n){return n==="data-pev-action"?"evidence:0":null;}, parentNode:el("artifact-evidence-per-evidence")};
  triggerDelegated("artifact-evidence-per-evidence", "click", clickTarget);
  await flush();
  const matReq = take("member material");
  assert.equal(matReq.url, "/api/v1/evidence/"+member.evidenceId+"/verification-request");
  const mat = adaptMaterial(materials.manifest.material, data, member.evidenceId, null);
  await respond(matReq, mat);
  const post = take("verify post");
  assert.equal(post.method, "POST");
  const opId = "op-"+"9".repeat(64);
  const assessmentCountBefore = requests.filter(r=>r.url === "/api/v1/artifacts/"+detail.artifactId+"/assessment").length;
  await respond(post, opResponse({id:opId, type:"verify-evidence", status:"queued", targetKind:"evidence", targetUri:data.repositoryUri, targetDigest:mat.target.digest}), 201);
  const firstGet = take("operation poll get");
  assert.equal(firstGet.method, "GET");
  assert.equal(firstGet.url, "/api/v1/operations/"+opId);
  assert.equal(requests.filter(r=>r.method==="POST").length, 1, "one verify-evidence POST only");
  assert.equal(requests.filter(r=>r.url === "/api/v1/artifacts/"+detail.artifactId+"/assessment").length, assessmentCountBefore, "no B2 reload while queued");
  assert.ok(panel("status").innerHTML.includes(opId));
  assert.ok(panel("status").innerHTML.includes("Queued"));
  assert.ok(!panel("per-evidence").innerHTML.includes("data-pev-confirmations"));
  triggerDelegated("artifact-evidence-per-evidence", "click", clickTarget);
  await flush();
  assert.equal(pending.length, 0, "no duplicate material GET while polling");
  assert.equal(requests.filter(r=>r.url.includes("/verification-request")).length, 1);
  assert.equal(requests.filter(r=>r.method==="POST").length, 1);
  const second = structuredClone(data);
  second.members.items[0].status = "verified";
  second.evidence.items[0].status = "verified";
  second.evidence.verifiedCount = 1;
  second.evidence.counts = {verified:1,rejected:0,execution_error:0,unknown:1,not_covered:0,unverified:0};
  await respond(firstGet, opDetail({id:opId, type:"verify-evidence", status:"succeeded", targetKind:"evidence", targetUri:data.repositoryUri, targetDigest:mat.target.digest, finishedAt:"2026-12-20T12:02:00.000Z"}));
  const reload = take("second assessment");
  assert.equal(reload.url, "/api/v1/artifacts/"+detail.artifactId+"/assessment");
  assert.ok(panel("status").innerHTML.includes("Succeeded"));
  assert.ok(panel("status").innerHTML.includes(opId));
  await respond(reload, second);
  await respond(take("provenance reload"), provPage(second, []));
  assert.equal(pending.length, 0);
  const pev = panel("per-evidence").innerHTML;
  assert.match(pev, /data-pev-field="evidence\.items\[0\]\.status">.*?verified/s);
  assert.ok(pev.includes("Re-verify"));
  assert.ok(!pev.includes("Confirmed verification operations"));
  assert.equal(requests.filter(r=>r.method==="POST").length, 1, "no duplicate POST after terminal refresh");
  assert.equal(requests.filter(r=>r.url === "/api/v1/artifacts/"+detail.artifactId+"/assessment").length, 2, "initial + terminal refresh only");
})().catch(e=>{console.error(e);process.exitCode=1;});
"""


BODY_VERIFY_POLL_STATUS = r"""
(async function(){
  await flush();
  ui.setAdminTokenSession("fixture-token", false);
  function materialInput(data, index) {
    const item = data.evidence.items[index];
    const mat = adaptMaterial(materials.manifest.material, data, item.evidenceId, null);
    return {item, mat, target:{getAttribute(n){return n==="data-pev-action"?("evidence:"+index):null;}, parentNode:el("artifact-evidence-per-evidence")}};
  }
  async function startVerify(data) {
    const b2 = openPanel();
    await respond(b2, data);
    await respond(take("provenance"), provPage(data, []));
    const input = materialInput(data, 0);
    triggerDelegated("artifact-evidence-per-evidence", "click", input.target);
    await flush();
    await respond(take("material"), input.mat);
    const post = take("post");
    const opId = "op-"+"a".repeat(64);
    await respond(post, {operation: opResponse({id:opId, type:"verify-evidence", status:"queued", targetKind:"evidence", targetUri:data.repositoryUri, targetDigest:input.mat.target.digest})}, 201);
    return {data, input, post, opId};
  }
  // queued -> failed terminal: stable redacted failure, terminal B2+Provenance refresh to rejected
  const first = await startVerify(structuredClone(detail));
  const getFailed = take("failed poll get");
  assert.equal(getFailed.url, "/api/v1/operations/"+first.opId);
  await respond(getFailed, opDetail({id:first.opId, type:"verify-evidence", status:"failed", targetKind:"evidence", targetUri:first.data.repositoryUri, targetDigest:first.input.mat.target.digest, error:{code:"SYNTHETIC_UNKNOWN", message:"RAW_SECRET_OPERATION_PATH /etc/passwd"}}));
  const statusFailed = panel("status").innerHTML;
  assert.ok(statusFailed.includes("Failed"));
  assert.ok(statusFailed.includes("The request could not be completed."));
  assert.ok(!statusFailed.includes("SYNTHETIC_UNKNOWN"));
  assert.ok(!statusFailed.includes("RAW_SECRET_OPERATION_PATH"));
  assert.ok(!statusFailed.includes("/etc/passwd"));
  const pevFailed = panel("per-evidence").innerHTML;
  assert.ok(pevFailed.includes("pev-notice"));
  assert.ok(pevFailed.includes("The verification operation did not succeed."));
  assert.ok(!pevFailed.includes("RAW_SECRET_OPERATION_PATH"));
  const reloadFailed = take("failed reload");
  const rejected = structuredClone(first.data);
  rejected.evidence.items[0].status = "rejected";
  rejected.evidence.counts = {verified:1,rejected:1,execution_error:0,unknown:0,not_covered:0,unverified:0};
  await respond(reloadFailed, rejected);
  await respond(take("failed provenance"), provPage(rejected, []));
  assert.equal(pending.length, 0);
  assert.match(panel("per-evidence").innerHTML, /data-pev-field="evidence\.items\[0\]\.status">.*?rejected/s);
  assert.ok(panel("per-evidence").innerHTML.split('data-pev-row="evidence"')[1]
    .includes('data-pev-action-label="retry"'));
  assert.equal(requests.filter(r=>r.method==="POST").length, 1);
  // invalid POST self link: no poll GET and no refresh; stable unknown only
  const secondData = structuredClone(detail);
  const b2c = openPanel();
  await respond(b2c, secondData);
  await respond(take("provenance c"), provPage(secondData, []));
  const inputC = materialInput(secondData, 0);
  triggerDelegated("artifact-evidence-per-evidence", "click", inputC.target);
  await flush();
  await respond(take("material c"), inputC.mat);
  const postC = take("post c");
  const opC = "op-"+"b".repeat(64);
  await respond(postC, opResponse({id:opC, type:"verify-evidence", status:"queued", selfId:"op-"+"c".repeat(64), targetKind:"evidence", targetUri:secondData.repositoryUri, targetDigest:inputC.mat.target.digest}), 201);
  assert.equal(pending.length, 0, "invalid POST self link must not issue GET");
  assert.ok(panel("status").innerHTML.includes("Operation status unknown"));
  assert.ok(panel("per-evidence").innerHTML.includes("Operation status unknown"));
  assert.ok(!panel("per-evidence").innerHTML.includes("op-"+"c".repeat(64)));
})().catch(e=>{console.error(e);process.exitCode=1;});
"""


BODY_VERIFY_POLL_IDENTITY = r"""
(async function(){
  await flush();
  ui.setAdminTokenSession("fixture-token", false);
  async function start(data) {
    const b2 = openPanel();
    await respond(b2, data);
    await respond(take("provenance"), provPage(data, []));
    const item = data.evidence.items[0];
    const mat = adaptMaterial(materials.manifest.material, data, item.evidenceId, null);
    const clickTarget = {getAttribute(n){return n==="data-pev-action"?"evidence:0":null;}, parentNode:el("artifact-evidence-per-evidence")};
    triggerDelegated("artifact-evidence-per-evidence", "click", clickTarget);
    await flush();
    await respond(take("material"), mat);
    const post = take("post");
    const opId = "op-"+"d".repeat(64);
    await respond(post, opResponse({id:opId, type:"verify-evidence", status:"queued", targetKind:"evidence", targetUri:data.repositoryUri, targetDigest:mat.target.digest}), 201);
    return {data, opId, mat};
  }
  const firstData = structuredClone(detail);
  const first = await start(firstData);
  const getA = take("wrong id poll");
  assert.equal(getA.url, "/api/v1/operations/"+first.opId);
  const assessmentBefore = requests.filter(r=>r.url === "/api/v1/artifacts/"+detail.artifactId+"/assessment").length;
  const otherId = "op-"+"e".repeat(64);
  await respond(getA, opDetail({id:otherId, type:"verify-evidence", status:"failed", error:{code:"SYNTHETIC_CODE", message:"RAW_SECRET_WRONG_ID"}}));
  assert.equal(pending.length, 0);
  assert.ok(panel("status").innerHTML.includes("Operation status unknown"));
  assert.ok(panel("per-evidence").innerHTML.includes("Operation status unknown"));
  assert.ok(!panel("per-evidence").innerHTML.includes(otherId));
  assert.ok(!panel("status").innerHTML.includes("RAW_SECRET_WRONG_ID"));
  assert.ok(!panel("status").innerHTML.includes("SYNTHETIC_CODE"));
  assert.equal(requests.filter(r=>r.url === "/api/v1/artifacts/"+detail.artifactId+"/assessment").length, assessmentBefore, "no refresh on wrong id");
  // wrong operationType
  const secondData = structuredClone(detail);
  const second = await start(secondData);
  const assessmentBeforeType = requests.filter(r=>r.url === "/api/v1/artifacts/"+detail.artifactId+"/assessment").length;
  const getB = take("wrong type poll");
  await respond(getB, opDetail({id:second.opId, type:"generate-artifact-sbom", status:"succeeded", error:{message:"RAW_SECRET_WRONG_TYPE"}}));
  assert.equal(pending.length, 0);
  assert.ok(panel("status").innerHTML.includes("Operation status unknown"));
  assert.ok(!panel("status").innerHTML.includes("RAW_SECRET_WRONG_TYPE"));
  assert.equal(requests.filter(r=>r.url === "/api/v1/artifacts/"+detail.artifactId+"/assessment").length, assessmentBeforeType, "no refresh on wrong type");
})().catch(e=>{console.error(e);process.exitCode=1;});
"""


BODY_VERIFY_POLL_FAILURES = r"""
(async function(){
  await flush();
  const timerQueue = [];
  let timerSeq = 0;
  ctx.setTimeout = function (fn, delay) {
    const id = ++timerSeq;
    timerQueue.push({id, fn, delay});
    return id;
  };
  ctx.clearTimeout = function (id) {
    const i = timerQueue.findIndex(t => t.id === id);
    if (i !== -1) timerQueue.splice(i, 1);
  };
  ui.setAdminTokenSession("fixture-token", false);
  async function start(data) {
    const b2 = openPanel();
    await respond(b2, data);
    await respond(take("provenance"), provPage(data, []));
    const item = data.evidence.items[0];
    const mat = adaptMaterial(materials.manifest.material, data, item.evidenceId, null);
    const clickTarget = {getAttribute(n){return n==="data-pev-action"?"evidence:0":null;}, parentNode:el("artifact-evidence-per-evidence")};
    triggerDelegated("artifact-evidence-per-evidence", "click", clickTarget);
    await flush();
    await respond(take("material"), mat);
    const post = take("post");
    const opId = "op-"+"f".repeat(64);
    await respond(post, opResponse({id:opId, type:"verify-evidence", status:"queued", targetKind:"evidence", targetUri:data.repositoryUri, targetDigest:mat.target.digest}), 201);
    return {data, opId, mat};
  }
  // network failure: immediate stable redacted prompt, bounded retry timer, no refresh
  const firstData = structuredClone(detail);
  const first = await start(firstData);
  const getNet = take("network poll");
  const countAfterFirstStart = requests.filter(r=>r.url === "/api/v1/artifacts/"+detail.artifactId+"/assessment").length;
  getNet.reject(new Error("RAW_SECRET_NETWORK /internal/path"));
  await flush();
  assert.equal(pending.length, 0);
  assert.equal(timerQueue.length, 1);
  assert.equal(timerQueue[0].delay, 2000);
  assert.ok(panel("status").innerHTML.includes("Operation status unknown"));
  assert.ok(panel("per-evidence").innerHTML.includes("Operation status unknown"));
  assert.ok(!panel("status").innerHTML.includes("RAW_SECRET_NETWORK"));
  assert.ok(!panel("status").innerHTML.includes("/internal/path"));
  assert.equal(requests.filter(r=>r.url === "/api/v1/artifacts/"+detail.artifactId+"/assessment").length, countAfterFirstStart);
  // unauthorized 401: stop polling, stable auth prompt, no retry timer
  const secondData = structuredClone(detail);
  const second = await start(secondData);
  const countAfterSecondStart = requests.filter(r=>r.url === "/api/v1/artifacts/"+detail.artifactId+"/assessment").length;
  const getAuth = take("auth poll");
  await respond(getAuth, {error:{code:"admin_token_required", message:"RAW_SECRET_AUTH /private/path"}}, 401);
  assert.equal(pending.length, 0);
  assert.equal(timerQueue.length, 0, "no retry after unauthorized");
  assert.ok(panel("status").innerHTML.includes("An admin token is required"));
  assert.ok(panel("per-evidence").innerHTML.includes("An admin token is required"));
  assert.ok(!panel("status").innerHTML.includes("RAW_SECRET_AUTH"));
  assert.ok(!panel("status").innerHTML.includes("/private/path"));
  assert.equal(requests.filter(r=>r.url === "/api/v1/artifacts/"+detail.artifactId+"/assessment").length, countAfterSecondStart);
  // timeout: bounded 60 polls then stable unknown, no refresh, no extra POST
  const thirdData = structuredClone(detail);
  const third = await start(thirdData);
  const countAfterThirdStart = requests.filter(r=>r.url === "/api/v1/artifacts/"+detail.artifactId+"/assessment").length;
  let cur = take("timeout poll 1");
  for (let i = 0; i < 60; i++) {
    await respond(cur, opDetail({id:third.opId, type:"verify-evidence", status:"running"}));
    assert.equal(timerQueue.length, 1);
    assert.equal(timerQueue[0].delay, 2000);
    const timer = timerQueue.shift();
    timer.fn();
    await flush();
    if (i < 59) {
      cur = take("timeout poll "+(i+2));
    } else {
      assert.equal(pending.length, 0, "timeout stops without another GET");
    }
  }
  assert.equal(timerQueue.length, 0);
  assert.ok(panel("status").innerHTML.includes("Operation status unknown"));
  assert.ok(panel("per-evidence").innerHTML.includes("Operation status unknown"));
  assert.equal(requests.filter(r=>r.url === "/api/v1/artifacts/"+detail.artifactId+"/assessment").length, countAfterThirdStart);
  assert.equal(requests.filter(r=>r.method==="POST").length, 3, "one POST per attempt only");
})().catch(e=>{console.error(e);process.exitCode=1;});
"""


BODY_VERIFY_POLL_LATE = r"""
(async function(){
  await flush();
  ui.setAdminTokenSession("fixture-token", false);
  async function start(data, id) {
    const b2 = openPanel(id);
    await respond(b2, data);
    await respond(take("provenance"), provPage(data, []));
    const item = data.evidence.items[0];
    const mat = adaptMaterial(materials.manifest.material, data, item.evidenceId, null);
    const clickTarget = {getAttribute(n){return n==="data-pev-action"?"evidence:0":null;}, parentNode:el("artifact-evidence-per-evidence")};
    triggerDelegated("artifact-evidence-per-evidence", "click", clickTarget);
    await flush();
    await respond(take("material"), mat);
    const post = take("post");
    const opId = "op-"+"1".repeat(64);
    await respond(post, opResponse({id:opId, type:"verify-evidence", status:"queued", targetKind:"evidence", targetUri:data.repositoryUri, targetDigest:mat.target.digest}), 201);
    return {data, opId, mat, get:take("late poll")};
  }
  const dataA = structuredClone(detail);
  dataA.members.items[0].status = "unknown";
  const a = await start(dataA, dataA.artifactId);
  const otherId = "art-"+"2".repeat(64);
  const dataB = structuredClone(detail);
  const otherRepo = "oci://registry.example.test/team/other-artifact";
  dataB.artifactId = otherId;
  dataB.repositoryUri = otherRepo;
  const b2b = openPanel(otherId);
  await respond(b2b, dataB);
  await respond(take("provenance b"), provPage(dataB, []));
  const assessmentCount = requests.filter(r=>r.url === "/api/v1/artifacts/"+dataA.artifactId+"/assessment" || r.url === "/api/v1/artifacts/"+otherId+"/assessment").length;
  await respond(a.get, opDetail({id:a.opId, type:"verify-evidence", status:"succeeded"}));
  assert.equal(pending.length, 0, "late response must not trigger refresh");
  assert.ok(panel("identity").innerHTML.includes(otherRepo));
  assert.ok(!panel("identity").innerHTML.includes(dataA.repositoryUri));
  assert.ok(!panel("status").innerHTML.includes(a.opId));
  assert.equal(requests.filter(r=>r.url === "/api/v1/artifacts/"+dataA.artifactId+"/assessment" || r.url === "/api/v1/artifacts/"+otherId+"/assessment").length, assessmentCount);
  // token change invalidates in-flight poll binding; late terminal response ignored
  ui.setAdminTokenSession("fixture-token", false);
  const cData = structuredClone(detail);
  const c = await start(cData, cData.artifactId);
  ui.setAdminTokenSession("fixture-token-2", false);
  const countBeforeLate = requests.filter(r=>r.url === "/api/v1/artifacts/"+dataA.artifactId+"/assessment").length;
  await respond(c.get, opDetail({id:c.opId, type:"verify-evidence", status:"succeeded"}));
  assert.equal(pending.length, 0, "token change late response must not refresh");
  assert.ok(!panel("status").innerHTML.includes("Succeeded"));
  assert.equal(requests.filter(r=>r.url === "/api/v1/artifacts/"+dataA.artifactId+"/assessment").length, countBeforeLate);
})().catch(e=>{console.error(e);process.exitCode=1;});
"""


BODY_VERIFY_413_REJECTION = r"""
(async function(){
  await flush();
  ui.setAdminTokenSession("fixture-token", false);
  for (const code of ["payload_too_large", "request_too_large"]) {
    const data = structuredClone(detail);
    const b2 = openPanel();
    await respond(b2, data);
    await respond(take("provenance"), provPage(data, []));
    const item = data.evidence.items[0];
    const mat = adaptMaterial(materials.manifest.material, data, item.evidenceId, null);
    const clickTarget = {getAttribute(n){return n==="data-pev-action"?"evidence:0":null;}, parentNode:el("artifact-evidence-per-evidence")};
    triggerDelegated("artifact-evidence-per-evidence", "click", clickTarget);
    await flush();
    await respond(take("material"), mat);
    const post = take("post");
    const assessmentBefore = requests.filter(r=>r.url === "/api/v1/artifacts/"+detail.artifactId+"/assessment").length;
    await respond(post, {error:{code, message:"RAW_SECRET_413 /internal/path"}}, 413);
    assert.equal(pending.length, 0);
    const pev = panel("per-evidence").innerHTML;
    assert.ok(pev.includes("pev-notice"), code);
    assert.ok(pev.includes("The request body is too large. (" + code + ")"), code);
    assert.ok(!pev.includes("RAW_SECRET_413"), code);
    assert.ok(!pev.includes("/internal/path"), code);
    assert.ok(!pev.includes("Previous verification request is unconfirmed"), code);
    assert.ok(!pev.includes('data-pev-pending="uncertain"'), code);
    assert.ok(!pev.includes("Retry original request"), code);
    assert.equal(requests.filter(r=>r.url === "/api/v1/artifacts/"+detail.artifactId+"/assessment").length, assessmentBefore, code);
  }
})().catch(e=>{console.error(e);process.exitCode=1;});
"""

class UiReuseBaselineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.baseline = json.loads(
            (ROOT / "tests/fixtures/assessment_ui_reuse_baseline.json").read_text())

    def test_old_panel_dom_css_and_copy_baseline(self) -> None:
        self.assertEqual(
            self.baseline["source_commit"],
            "1c72896ed19b1918c925ebb386ba5af32e9df515")
        index_html = (ROOT / "crl/static/index.html").read_text()
        self.assertIn(self.baseline["panel_comment"], index_html)
        self.assertIn(self.baseline["panel_div"], index_html)
        styles = (ROOT / "crl/static/styles.css").read_text()
        self.assertEqual(
            hashlib.sha256(styles.encode("utf-8")).hexdigest(),
            self.baseline["styles_sha256"])
        for marker in self.baseline["panel_css_markers"]:
            self.assertIn(marker, styles)
        run_ui(NODE_HARNESS + r"""
(async function(){
  await flush();
  const base = JSON.parse(fs.readFileSync("tests/fixtures/assessment_ui_reuse_baseline.json"));
  const core = window.CRLAppCore;
  for (const [key, value] of Object.entries(base.labels.G5_OPERATION_LABELS)) {
    assert.equal(core.G5_OPERATION_LABELS[key], value, key);
  }
  for (const [key, value] of Object.entries(base.labels.G5_GAP_LABELS)) {
    assert.equal(core.G5_GAP_LABELS[key], value, key);
  }
  for (const status of base.labels.G5_GAP_STATUSES) {
    assert.equal(core.g5GapStatusLabel(status), base.labels.gapStatusLabels[status]);
    assert.equal(core.g5GapStatusBadgeClass(status), base.labels.gapStatusClasses[status]);
  }
  for (const [code, copy] of Object.entries(base.labels.reasonCopy)) {
    assert.equal(core.g5ReasonCopy(code), code === "incomplete_crl_observation_evidence"
      ? "Generate a CRL SBOM or vulnerability report first. Each can be signed independently."
      : copy, code);
  }
  for (const [code, copy] of Object.entries(base.labels.attestationReasonCopy)) {
    assert.equal(core.g5AttestationReasonCopy(code), copy, code);
  }
  assert.equal(typeof window.__crlInternals.validateEligibilitySnapshot, "undefined");
})().catch(e=>{console.error(e);process.exitCode=1;});
""")

    def test_missing_material_blocks_only_affected_rows(self) -> None:
        run_ui(NODE_HARNESS + r"""
(async function(){
  await flush();
  ui.setAdminTokenSession("fixture-token",false);
  const data = structuredClone(detail);
  addProvenance(data,"ev-slsa-missing","verified");
  data.observations.complete = false;
  data.observations.items[1].status = "missing";
  data.evidence.items[1].source = "external";
  data.evidence.items[0].materialIssue = "manifest_object_missing";
  data.evidence.items[2].materialIssue = "evidence_object_missing";
  await respond(openPanel(),data);
  await respond(take("provenance"),provPage(data,[]));
  const panelEl = panel("per-evidence");
  const rows = panelEl.innerHTML.split('data-pev-row="evidence"').slice(1);
  assert.ok(rows[0].includes("Signature missing. Run Attest CRL observations"));
  assert.ok(!rows[0].includes("Scan artifact vulnerabilities"));
  assert.ok(rows[1].includes('aria-disabled="false"'));
  assert.ok(rows[2].includes("Sync evidence"));
  for (const i of [0,2]) {
    assert.ok(rows[i].includes('aria-disabled="true"'));
    const button = {getAttribute:n=>n==="data-pev-action"?"evidence:"+i:null,parentNode:panelEl};
    triggerDelegated("artifact-evidence-per-evidence","click",button);
    await flush();
    assert.equal(pending.length,0);
  }
  data.actions.items[2].cause = "signing_disabled";
  data.actions.items[2].qualified = false;
  await respond(openPanel(), data);
  await respond(take("provenance"), provPage(data, []));
  assert.ok(panelEl.innerHTML.includes("Ask an administrator to enable signing"));
  data.evidence.items[0].materialIssue = "manifest_member_not_current";
  await respond(openPanel(), data);
  await respond(take("provenance"), provPage(data, []));
  assert.ok(panelEl.innerHTML.includes("Select the latest observation"));
})().catch(e=>{console.error(e);process.exitCode=1;});
""")

    def test_old_panel_render_b2_and_provenance_slsa(self) -> None:
        run_ui(NODE_HARNESS + BODY_RENDER)

    def test_actions_no_confirm_upstream_prefill_and_poll_identity(self) -> None:
        run_ui(NODE_HARNESS + BODY_ACTIONS_UPSTREAM)

    def test_group_signing_interleaves_and_retries_only_failed_group(self) -> None:
        run_ui(NODE_HARNESS + r"""
(async function(){
  await flush();
  ui.setAdminTokenSession("fixture-token", false);
  const type = "attest-crl-observation";
  const active = structuredClone(detail);
  const a = "op-"+"a".repeat(64), b = "op-"+"b".repeat(64);
  active.manifests.sbom.inFlight = {id:a,status:"running"};
  active.manifests.vuln.inFlight = {id:b,status:"queued"};
  Object.assign(active.actions.items[2], {qualified:false,cause:"operation_already_active",
    inFlight:active.manifests.sbom.inFlight});
  for (const row of active.evidence.items) {
    row.status = "unverified";
    row.materialIssue = "manifest_object_missing";
  }
  const rows = ()=>panel("per-evidence").innerHTML.split('data-pev-row="evidence"').slice(1);
  async function openBoth() {
    await respond(openPanel(),active);
    await respond(take(),provPage(active));
    const polls = [take("SBOM"),take("vulnerability")];
    assert.deepEqual(polls.map(r=>r.url), [a,b].map(id=>"/api/v1/operations/"+id));
    assert.equal(pending.length,0);
    return polls;
  }
  const late = await openBoth();
  ui.backToArtifactsList();
  for (const poll of late) await respond(poll,opDetail({id:poll.url.split("/").pop(),type,status:"failed"}));
  assert.equal(pending.length,0);
  const [unknown,live] = await openBoth();
  await respond(unknown,opDetail({id:b,type,status:"succeeded"}));
  assert.ok(rows()[0].includes("Signing status unknown"));
  assert.ok(rows()[1].includes("Signing in progress"));
  assert.equal(pending.length,0);
  ui.backToArtifactsList();
  await respond(live,opDetail({id:b,type,status:"failed"}));
  assert.equal(pending.length,0);
  const [first,second] = await openBoth();
  assert.ok(rows().every(r=>r.includes("Signing in progress") && r.includes('aria-disabled="true"')));
  const partial = structuredClone(active);
  delete partial.manifests.vuln.inFlight;
  partial.gaps.manifests.vuln.status = "execution_error";
  await respond(second,opDetail({id:b,type,status:"failed"}));
  await respond(first,opDetail({id:a,type,status:"succeeded"}));
  await respond(take("one reload"), partial);
  await respond(take(),provPage(partial));
  assert.ok(rows()[1].includes("Signing failed"));
  const remaining = take("remaining signature");
  assert.ok(remaining.url.endsWith(a));
  await respond(remaining,opDetail({id:a,type,status:"succeeded"}));
  const ready = structuredClone(partial);
  delete ready.manifests.sbom.inFlight;
  delete ready.evidence.items[0].materialIssue;
  Object.assign(ready.actions.items[2],{qualified:true,suggested:true,inFlight:null,cause:"evidence_missing"});
  await respond(take("ready"),ready);
  await respond(take(),provPage(ready));
  assert.ok(rows()[0].includes('aria-disabled="false"') && rows()[0].includes("Verify"));
  assert.ok(!rows()[0].includes("Re-verify"));
  assert.ok(rows()[1].includes('aria-disabled="true"'));
  assertNoPost();
  ui.submitEvidenceCompletionOperation(type);
  await flush();
  const retry = take("retry");
  assert.equal(retry.method,"POST");
  assert.equal(JSON.parse(retry.body).observationGroup,"vuln");
  assert.equal(pending.length,0);
})().catch(e=>{console.error(e);process.exitCode=1;});
""")

    def test_background_attestation_refreshes_current_panel_only(self) -> None:
        run_ui(NODE_HARNESS + r"""
(async function(){
  await flush();
  ui.setAdminTokenSession("fixture-token", false);
  const timers = new Map();
  let seq = 0;
  ctx.setTimeout = (fn, delay) => { timers.set(++seq, fn); return seq; };
  ctx.clearTimeout = id => timers.delete(id);
  const id = "op-" + "a".repeat(64), type = "attest-crl-observation";
  const button = 'data-evidence-op="' + type + '"';
  const active = structuredClone(detail), ready = structuredClone(detail);
  Object.assign(active.actions.items[2], {qualified:false, suggested:false,
    cause:"operation_already_active", inFlight:{id,status:"running"}});
  Object.assign(ready.actions.items[2], {qualified:true, suggested:true,
    cause:"evidence_missing", inFlight:null});
  async function openActive() {
    await respond(openPanel(), active);
    await respond(take("provenance"), provPage(active));
    assert.ok(panel("operations").innerHTML.includes(id));
    assert.ok(!panel("operations").innerHTML.includes(button));
    const poll = take("automatic signing status");
    assert.equal(poll.url, "/api/v1/operations/"+id);
    return poll;
  }
  function tick() {
    assert.equal(timers.size, 1);
    const [key,fn] = timers.entries().next().value;
    timers.delete(key);
    fn();
  }
  for (const status of ["succeeded","failed"]) {
    const poll = await openActive();
    const historySize = historyCalls.length;
    await respond(poll, opDetail({id,type,status:"running"}));
    tick();
    await respond(take(), opDetail({id,type,status}));
    const reload = take("post-signing assessment");
    assert.equal(reload.url, "/api/v1/artifacts/"+detail.artifactId+"/assessment");
    await respond(reload, ready);
    await respond(take("updated provenance"), provPage(ready));
    assert.ok(panel("operations").innerHTML.includes(button));
    assert.ok(!panel("operations").innerHTML.includes(id));
    if (status === "failed") assert.ok(panel("status").innerHTML.includes("Failed"));
    assert.equal(historyCalls.length, historySize);
    assert.equal(timers.size, 0);
    assert.equal(pending.length, 0);
  }
  const late = await openActive();
  ui.backToArtifactsList();
  await respond(late, opDetail({id,type,status:"succeeded"}));
  assert.equal(pending.length, 0);
  await respond(await openActive(), opDetail({id,type,status:"queued"}));
  ui.backToArtifactsList();
  assert.equal(timers.size, 0);
  await respond(await openActive(), opDetail({id,type:"verify-evidence",status:"succeeded"}));
  assert.equal(pending.length, 0);
  assert.ok(panel("operations").innerHTML.includes("unknown"));
  let req = await openActive();
  for (let i=0; i<60; i++) {
    await respond(req, opDetail({id,type,status:"running"}));
    tick();
    if (i<59) req = take("next poll");
  }
  assert.equal(pending.length, 0);
  assert.equal(timers.size, 0);
  assert.ok(panel("operations").innerHTML.includes("unknown"));
  assertNoPost();

  await respond(openPanel(), ready);
  await respond(take("provenance"), provPage(ready));
  const analyze = "analyze-artifact-application";
  ui.submitEvidenceCompletionOperation(analyze);
  await flush();
  const post = take("analysis");
  assert.equal(post.method, "POST");
  await respond(post, opResponse({id:"op-"+"b".repeat(64),type:analyze,status:"succeeded"}));
  await respond(take("after analysis"), active);
  await respond(take("provenance"), provPage(active));
  await respond(take("automatic signing"), opDetail({id,type,status:"succeeded"}));
  await respond(take("after signing"), ready);
  await respond(take("provenance"), provPage(ready));
  assert.ok(panel("operations").innerHTML.includes(button));
  assert.equal(requests.filter(r=>r.method==="POST").length, 1);
  assert.equal(pending.length, 0);
})().catch(e=>{console.error(e);process.exitCode=1;});
""")

    def test_actions_mapping_active_and_not_eligible(self) -> None:
        run_ui(NODE_HARNESS + BODY_ACTIONS_MAPPING)

    def test_slsa_status_operation_separation_and_redaction(self) -> None:
        run_ui(NODE_HARNESS + BODY_SLSA_MATERIAL)

    def test_material_unavailable_zero_post_available_and_retry_discard(self) -> None:
        run_ui(NODE_HARNESS + BODY_MATERIAL)

    def test_sync_evidence_binding_terminal_reload_and_redaction(self) -> None:
        run_ui(NODE_HARNESS + BODY_SYNC)

    def test_sync_self_and_get_identity_mismatch_stop_without_refresh(self) -> None:
        run_ui(NODE_HARNESS + BODY_SYNC_MISMATCH)

    def test_cursor_pagination_leak_boundary_and_explicit_reload(self) -> None:
        run_ui(NODE_HARNESS + BODY_CURSOR)

    def test_four_actions_all_twelve_causes_copy(self) -> None:
        run_ui(NODE_HARNESS + BODY_CAUSES)

    def test_explicit_batch_preview_post_separate_from_browse_zero_post(self) -> None:
        run_ui(NODE_HARNESS + BODY_BATCH_PREVIEW)

    def test_malformed_b2_and_provenance_local_failures(self) -> None:
        run_ui(NODE_HARNESS + BODY_FAILURE)

    def test_verify_queued_poll_terminal_success_refreshes_second_assessment(self) -> None:
        run_ui(NODE_HARNESS + BODY_VERIFY_QUEUED_SUCCESS)

    def test_verify_queued_terminal_failure_and_invalid_post_self(self) -> None:
        run_ui(NODE_HARNESS + BODY_VERIFY_POLL_STATUS)

    def test_verify_poll_get_id_and_type_mismatch_stop_without_refresh(self) -> None:
        run_ui(NODE_HARNESS + BODY_VERIFY_POLL_IDENTITY)

    def test_verify_poll_network_unauthorized_and_timeout_redaction(self) -> None:
        run_ui(NODE_HARNESS + BODY_VERIFY_POLL_FAILURES)

    def test_verify_poll_late_response_discarded_after_navigation_or_token_change(self) -> None:
        run_ui(NODE_HARNESS + BODY_VERIFY_POLL_LATE)

    def test_verify_413_body_too_large_is_stable_rejection_not_uncertain(self) -> None:
        run_ui(NODE_HARNESS + BODY_VERIFY_413_REJECTION)


if __name__ == "__main__":
    unittest.main()
