import os
import subprocess
from pathlib import Path


def run_ui(script: str, mode: str = "") -> None:
    subprocess.run(
        [os.environ.get("CRL_NODE", "node"), "-e", script, mode],
        cwd=Path(__file__).resolve().parents[1], timeout=20, check=True,
    )


HARNESS = r"""
const assert = require("node:assert/strict");
const vm = require("node:vm");
const fs = require("node:fs");
const detail = JSON.parse(fs.readFileSync("docs/contracts/artifact-assessment/b2-final-examples.json")).detail;
const elements = new Map();
function el(id) {
  if (!elements.has(id)) elements.set(id, {
    id, innerHTML:"", textContent:"", style:{}, value:"", listeners:{},
    classList:{add(){},remove(){},toggle(){},contains(){return false;}},
    getAttribute(){return null;}, setAttribute(){}, querySelector(){return null;},
    querySelectorAll(){return [];}, addEventListener(type, f){(this.listeners[type] ||= []).push(f);}
  });
  return elements.get(id);
}
const document = {getElementById:el,querySelector:el,querySelectorAll(){return [];},addEventListener(){}};
const winEvents = new Map();
const window = {addEventListener(type,fn){winEvents.set(type,fn);},__CRL_TEST_MODE__:true,crypto:require("node:crypto").webcrypto};
const pending = [];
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
  if (url === "/api/v1/healthz" || url === "/api/v1/summary") {
    return Promise.resolve({ok:true, json:async()=>({})});
  }
  const gapMatch = applicationGapPattern.exec(String(url));
  if (gapMatch && !window.__CRL_TEST_APP_GAP_PENDING__) {
    const body = applicationGapBody(gapMatch[1]);
    return Promise.resolve({ok:true, status:200,
      headers:{get:()=>null}, json:async()=>structuredClone(body)});
  }
  return new Promise((resolve,reject)=>pending.push({url,init,resolve,reject}));
}
const ctx = vm.createContext({window,document,fetch,console,validateProfileClient(){},setInterval(){},clearInterval(){},setTimeout,clearTimeout});
for (const [,file] of fs.readFileSync("crl/static/index.html","utf8").matchAll(/<script src="\/([^"]+)"><\/script>/g)) {
  vm.runInContext(fs.readFileSync("crl/static/"+file,"utf8"),ctx,{filename:file});
}
const panel = name=>el("artifact-evidence-"+name);
const ui = window.__crlInternals;
const flush = ()=>new Promise(resolve=>setImmediate(resolve));
const start = (id=detail.artifactId)=>{
  ui.openArtifactEvidenceCompletion(id);
  const req=pending.shift();
  assert.equal(req.url,"/api/v1/artifacts/"+id+"/assessment");
  assert.equal(req.init?.method||"GET","GET");
  return req;
};
async function respond(req,body,cursor=null,status=200){
  req.resolve({ok:status===200,status,headers:{get:key=>key.toLowerCase()==="x-assessment-evidence-next-cursor"?cursor:null},json:async()=>structuredClone(body)});
  await flush();
}
"""
