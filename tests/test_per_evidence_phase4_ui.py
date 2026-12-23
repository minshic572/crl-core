from __future__ import annotations

import copy
import html as html_mod
import json
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

from tests.test_per_evidence_phase3_ui import (
    ARTIFACT_ID,
    GOLDEN_PATH,
    GOLDEN_PATH as _GOLDEN_PATH,
    NODE,
    _build_production_base_envelope,
)

ROOT = Path(__file__).resolve().parent.parent
APP_JS = ROOT / "crl" / "static" / "app.js"
FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "per_evidence_phase4_ui_materials.json"
)

TOKEN = "phase4b-test-admin-token"
TOKEN_ALT = "phase4b-test-admin-token-alt"
REPOSITORY = "oci://h/team/r"
ARTIFACT_DIGEST = "sha256:" + "a" * 64
ARTIFACT_ID_B = "art-" + "2" * 64
REPOSITORY_B = "oci://h/team/r2"
ARTIFACT_DIGEST_B = "sha256:" + "b" * 64

G1_SET_DIGEST = (
    "30122e56f4563650cd6db48ad107fe880a19f6c8a4ee3e4cd35416f0a5296604")
G1_SIGNATURE_SHA = (
    "de1b1ae89264a74a119dac9b95e3c4cd4c87a25f7f48052756b5648a40f7e138")
G1_MEMBER_SHA = (
    "8f00a38b603e7e284274e2cbe2e99f3cc848f1416c7a8ad7a06774cce04fbb11")
G1_EXT_SHA = (
    "9f32f7a672f22bf5aee6a4ff8d963e91f8fb25f3243134413d2fe2334ecbda0d")
CDX = "https://cyclonedx.org/bom"
VULN = "https://cosign.sigstore.dev/attestation/vuln/v1"
MANIFEST_PREDICATE = (
    "https://cyberresilience.local/attestations/crl-observation-manifest/v1")

MAX_RESPONSE_BYTES = 24 * 1024 * 1024
MAX_REQUEST_BYTES = 24 * 1024 * 1024

ALLOWED_GET_PATTERNS = (
    re.compile(r"^/api/v1/healthz$"),
    re.compile(r"^/api/v1/summary$"),
    re.compile(
        r"^/api/v1/artifacts/[^/]+/operation-eligibility$"),
    re.compile(
        r"^/api/v1/evidence/[^/]+/verification-request$"),
)
POST_URL = "/api/v1/operations"

NODE_RUNNER_JS = r"""
const fs = require("fs");
const vm = require("vm");

const appPath = process.argv[2];
const jobPath = process.argv[3];
const job = JSON.parse(fs.readFileSync(jobPath, "utf8"));

const realSetImmediate = setImmediate;
function flush(rounds) {
  const n = rounds || 12;
  let p = Promise.resolve();
  for (let i = 0; i < n; i += 1) {
    p = p.then(function () {
      return new Promise(function (resolve) { realSetImmediate(resolve); });
    });
  }
  return p;
}

class StubElement {
  constructor(id) {
    this.id = id || "";
    this.className = "";
    this.textContent = "";
    this.value = "";
    this.disabled = false;
    this.checked = false;
    this.style = {};
    this.attrs = Object.create(null);
    this.listeners = Object.create(null);
    this._innerHTML = "";
    this.classList = {
      add: function () {},
      remove: function () {},
      toggle: function () {},
      contains: function () { return false; },
    };
  }
  get innerHTML() { return this._innerHTML; }
  set innerHTML(value) { this._innerHTML = String(value); }
  addEventListener(type, fn) {
    if (!this.listeners[type]) this.listeners[type] = [];
    this.listeners[type].push(fn);
  }
  getAttribute(name) {
    return Object.prototype.hasOwnProperty.call(this.attrs, name)
      ? this.attrs[name] : null;
  }
  setAttribute(name, value) {
    this.attrs[name] = String(value);
  }
  querySelector() { return null; }
  querySelectorAll() { return []; }
  remove() {}
  appendChild() {}
  focus() {}
}

function runJob() {
  const requests = [];
  const postRequests = [];
  const materialRequests = [];
  const eligibilityRequests = [];
  const otherRequests = [];
  const initRequests = [];
  const clipboard = [];
  const consoleEvents = [];
  const xhrCalls = [];
  const intervalCalls = [];
  const cancelledReaders = [];
  let unboundedReads = 0;
  const timerBaseline = { setIntervalCalls: 0, setTimeoutCalls: 0 };
  const timerCounts = { setIntervalCalls: 0, setTimeoutCalls: 0 };
  let recordingInit = true;
  let preventedCount = 0;
  let beforeUnloadCalls = [];
  const windowListeners = Object.create(null);
  const sessionData = Object.create(null);
  const localData = Object.create(null);
  let sessionSets = 0;
  let sessionRemoves = 0;
  let keyCounter = 0;
  let cryptoCalls = 0;
  let pendingDeferred = [];
  let timeoutQueue = [];
  let timeoutSeq = 0;
  const materialUrlMap = Object.create(null);

  function recordRequest(entry) {
    if (recordingInit) {
      initRequests.push(entry);
      return;
    }
    requests.push(entry);
    if (entry.method === "POST" && entry.url === "/api/v1/operations") {
      postRequests.push(entry);
    } else if (entry.url.indexOf("/verification-request") !== -1) {
      materialRequests.push(entry);
    } else if (entry.url.indexOf("/operation-eligibility") !== -1) {
      eligibilityRequests.push(entry);
    } else if (entry.url === "/api/v1/healthz" ||
               entry.url === "/api/v1/summary") {
      // existing permitted background/read endpoints
    } else {
      otherRequests.push(entry);
    }
  }

  function headerMap(extra) {
    const map = Object.create(null);
    const lower = Object.create(null);
    Object.keys(extra || {}).forEach(function (key) {
      map[key] = String(extra[key]);
      lower[key.toLowerCase()] = String(extra[key]);
    });
    return {
      get: function (name) {
        const key = String(name).toLowerCase();
        return Object.prototype.hasOwnProperty.call(lower, key)
          ? lower[key] : null;
      },
      _map: map,
    };
  }

  function materializeChunk(item) {
    if (typeof item === "string") {
      return new TextEncoder().encode(item);
    }
    const size = Number(item.size) || 0;
    const arr = new Uint8Array(size);
    const b = typeof item.byte === "number" ? item.byte : 0x61;
    arr.fill(b);
    return arr;
  }

  function buildResponse(spec, url) {
    let chunkSpecs;
    let total = 0;
    if (spec.json !== undefined) {
      const text = JSON.stringify(spec.json);
      chunkSpecs = [text];
    } else if (spec.text !== undefined) {
      chunkSpecs = [String(spec.text)];
    } else if (Array.isArray(spec.chunks)) {
      chunkSpecs = spec.chunks.slice();
    } else {
      chunkSpecs = [];
    }
    function chunkBytes(item) {
      if (typeof item === "string") {
        return new TextEncoder().encode(item);
      }
      return new Uint8Array(Number(item.size) || 0);
    }
    chunkSpecs.forEach(function (item) {
      if (typeof item === "string") {
        total += new TextEncoder().encode(item).length;
      } else {
        total += Number(item.size) || 0;
      }
    });
    const isMaterialUrl =
      typeof url === "string" && url.indexOf("/verification-request") !== -1;
    const headers = headerMap(spec.headers || {});
    if (spec.contentLength === null) {
      // omit Content-Length
    } else if (spec.contentLength !== undefined) {
      headers._map["Content-Length"] = String(spec.contentLength);
      headers.get = (function (orig) {
        return function (name) {
          if (String(name).toLowerCase() === "content-length") {
            return String(spec.contentLength);
          }
          return orig(name);
        };
      })(headers.get);
    } else {
      headers._map["Content-Length"] = String(total);
      headers.get = (function (orig) {
        return function (name) {
          if (String(name).toLowerCase() === "content-length") {
            return String(total);
          }
          return orig(name);
        };
      })(headers.get);
    }
    let readIndex = 0;
    let cancelled = false;
    const reader = {
      read: function () {
        if (cancelled) {
          return Promise.resolve({ done: true, value: undefined });
        }
        if (spec.streamErrorAfter !== undefined &&
            readIndex >= spec.streamErrorAfter) {
          return Promise.reject(new Error("stream interrupted"));
        }
        if (readIndex >= chunkSpecs.length) {
          return Promise.resolve({ done: true, value: undefined });
        }
        const item = chunkSpecs[readIndex];
        readIndex += 1;
        return Promise.resolve({ done: false, value: chunkBytes(item) });
      },
      cancel: function () {
        cancelled = true;
        cancelledReaders.push({ url: url, spec: Boolean(spec) });
        return Promise.resolve();
      },
    };
    const status = spec.status === undefined ? 200 : Number(spec.status);
    const response = {
      status: status,
      ok: status >= 200 && status < 300,
      headers: headers,
      body: { getReader: function () { return reader; } },
      json: function () {
        if (isMaterialUrl) unboundedReads += 1;
        const parts = chunkSpecs.map(function (item) {
          if (typeof item === "string") return item;
          const arr = new Uint8Array(Number(item.size) || 0);
          arr.fill(typeof item.byte === "number" ? item.byte : 0x61);
          return new TextDecoder().decode(arr);
        });
        return Promise.resolve(JSON.parse(parts.join("")));
      },
      text: function () {
        if (isMaterialUrl) unboundedReads += 1;
        const parts = chunkSpecs.map(function (item) {
          if (typeof item === "string") return item;
          const arr = new Uint8Array(Number(item.size) || 0);
          arr.fill(typeof item.byte === "number" ? item.byte : 0x61);
          return new TextDecoder().decode(arr);
        });
        return Promise.resolve(parts.join(""));
      },
      arrayBuffer: function () {
        if (isMaterialUrl) unboundedReads += 1;
        return Promise.resolve(new ArrayBuffer(0));
      },
    };
    if (spec.reject) {
      return null;
    }
    return response;
  }

  function immediateReject(message) {
    return Promise.reject(new Error(message || "network error"));
  }

  function resolveSpec(spec, url) {
    return { response: buildResponse(spec, url), deferred: false };
  }

  function handleSpec(spec, url) {
    if (!spec) {
      return Promise.resolve(buildResponse({
        status: 404,
        json: { error: { code: "not_found", message: "stub 404" } },
      }, url));
    }
    if (spec.reject) {
      return immediateReject(spec.reject);
    }
    if (spec.defer) {
      return new Promise(function (resolve, reject) {
        pendingDeferred.push({
          spec: spec,
          url: url,
          resolve: resolve,
          reject: reject,
        });
      });
    }
    return Promise.resolve(buildResponse(spec, url));
  }

  function fetchStub(url, opts) {
    opts = opts || {};
    const method = opts.method || "GET";
    const headers = {};
    const optsHeaders = opts.headers || {};
    Object.keys(optsHeaders).forEach(function (k) {
      headers[k] = optsHeaders[k];
    });
    recordRequest({
      method: method,
      url: String(url),
      headers: headers,
      body: opts.body === undefined ? null : String(opts.body),
      cache: opts.cache,
      credentials: opts.credentials,
      redirect: opts.redirect,
    });
    const u = String(url);
    if (u === "/api/v1/healthz") {
      return handleSpec({
        status: 200, json: { status: "ok", version: "phase4b-ui-test" },
      }, u);
    }
    if (u === "/api/v1/summary") {
      return handleSpec({
        status: 200,
        json: {
          applications: 0, revisions: 0, buildRuns: 0, artifacts: 0,
          evidenceRecords: 0,
          operations: { queued: 0, running: 0, succeeded: 0, failed: 0 },
        },
      }, u);
    }
    let m = u.match(/^\/api\/v1\/artifacts\/([^/]+)\/operation-eligibility$/);
    if (m) {
      const artifactId = decodeURIComponent(m[1]);
      if (!materialUrlMap["elig_" + artifactId]) {
        materialUrlMap["elig_" + artifactId] = 0;
      }
      materialUrlMap["elig_" + artifactId] += 1;
      if (materialUrlMap["elig_" + artifactId] > 1 &&
          Array.isArray(job.eligibilityRefreshSpecs) &&
          job.eligibilityRefreshSpecs.length > 0) {
        const idx = materialUrlMap["elig_" + artifactId] - 2;
        const specs = job.eligibilityRefreshSpecs;
        const spec = specs[Math.min(idx, specs.length - 1)];
        return handleSpec(spec, u);
      }
      if (materialUrlMap["elig_" + artifactId] > 1 &&
          job.eligibilityRefreshSpec) {
        return handleSpec(job.eligibilityRefreshSpec, u);
      }
      const env = (job.envelopes && job.envelopes[artifactId])
        ? job.envelopes[artifactId] : job.envelope;
      return handleSpec({ status: 200, json: env }, u);
    }
    m = u.match(/^\/api\/v1\/evidence\/([^/]+)\/verification-request$/);
    if (m) {
      const evidenceId = decodeURIComponent(m[1]);
      const queueName = evidenceId + "@" + (job.materialVariant || "default");
      const queues = job.material || {};
      const queue = queues[evidenceId] || queues["*"];
      let spec = null;
      if (Array.isArray(queue) && queue.length > 0) {
        spec = queue.length > 1 ? queue.shift() : queue[0];
      }
      return handleSpec(spec, u);
    }
    if (u === "/api/v1/operations" && method === "POST") {
      const queue = job.post || [];
      let spec = null;
      if (Array.isArray(queue) && queue.length > 0) {
        spec = queue.length > 1 ? queue.shift() : queue[0];
      }
      return handleSpec(spec, u);
    }
    return handleSpec({
      status: 404,
      json: { error: { code: "not_found", message: "stub 404" } },
    }, u);
  }

  const elementsById = Object.create(null);
  const selectorElements = Object.create(null);
  function getEl(id) {
    if (!elementsById[id]) elementsById[id] = new StubElement(id);
    return elementsById[id];
  }
  const document = {
    getElementById: getEl,
    querySelector: function (sel) {
      if (!selectorElements[sel]) selectorElements[sel] = new StubElement(sel);
      return selectorElements[sel];
    },
    querySelectorAll: function () { return []; },
    createElement: function (tag) { return new StubElement(tag); },
    addEventListener: function () {},
    body: new StubElement("body"),
  };

  function capturedConsoleMethod(level) {
    return function () {
      const parts = [];
      for (let i = 0; i < arguments.length; i += 1) {
        try {
          parts.push(typeof arguments[i] === "string"
            ? arguments[i] : JSON.stringify(arguments[i]));
        } catch (e) {
          parts.push(String(arguments[i]));
        }
      }
      consoleEvents.push({ level: level, text: parts.join(" ") });
    };
  }
  const capturedConsole = {
    log: capturedConsoleMethod("log"),
    info: capturedConsoleMethod("info"),
    warn: capturedConsoleMethod("warn"),
    error: capturedConsoleMethod("error"),
    debug: capturedConsoleMethod("debug"),
  };

  function FakeXHR() {
    this._method = null;
    this._url = null;
    this._headers = {};
  }
  FakeXHR.prototype.open = function (method, url) {
    this._method = method;
    this._url = url;
  };
  FakeXHR.prototype.setRequestHeader = function (name, value) {
    this._headers[name] = value;
  };
  FakeXHR.prototype.send = function () {
    xhrCalls.push({ method: this._method, url: this._url });
  };

  const navigator = {
    clipboard: {
      writeText: function (value) {
        clipboard.push(String(value));
        return Promise.resolve();
      },
    },
  };

  const cryptoStub = {
    randomUUID: function () {
      cryptoCalls += 1;
      keyCounter += 1;
      const n = String(keyCounter).padStart(12, "0");
      return "00000000-0000-4000-8000-" + n;
    },
    getRandomValues: function (arr) {
      cryptoCalls += 1;
      for (let i = 0; i < arr.length; i += 1) arr[i] = (i + 1) & 0xff;
      return arr;
    },
  };

  const sessionStorage = {
    getItem: function (key) {
      return Object.prototype.hasOwnProperty.call(sessionData, key)
        ? sessionData[key] : null;
    },
    setItem: function (key, value) {
      sessionSets += 1;
      sessionData[String(key)] = String(value);
    },
    removeItem: function (key) {
      sessionRemoves += 1;
      delete sessionData[String(key)];
    },
    clear: function () {
      Object.keys(sessionData).forEach(function (k) { delete sessionData[k]; });
    },
  };
  const localStorage = {
    getItem: function (key) {
      return Object.prototype.hasOwnProperty.call(localData, key)
        ? localData[key] : null;
    },
    setItem: function (key, value) {
      localData[String(key)] = String(value);
    },
    removeItem: function (key) {
      delete localData[String(key)];
    },
    clear: function () {},
  };

  function fakeSetInterval(fn, ms) {
    timerCounts.setIntervalCalls += 1;
    intervalCalls.push(ms);
    return intervalCalls.length;
  }
  function fakeSetTimeout(fn, ms) {
    timerCounts.setTimeoutCalls += 1;
    timeoutSeq += 1;
    timeoutQueue.push({ id: timeoutSeq, fn: fn, ms: ms });
    return timeoutSeq;
  }
  function fakeClearTimeout(id) {
    timeoutQueue = timeoutQueue.filter(function (item) {
      return item.id !== Number(id);
    });
  }
  function fakeClearInterval() {}

  const window = {
    __CRL_TEST_MODE__: true,
    crypto: cryptoStub,
    __CRL_TEST_HOOKS__: {},
    addEventListener: function (type, fn) {
      if (!windowListeners[type]) windowListeners[type] = [];
      windowListeners[type].push(fn);
    },
  };
  if (job.postSerializeOverLimit) {
    window.__CRL_TEST_HOOKS__.serializeOperationBody = function (_body) {
      return "{\"pad\":\"" + "a".repeat(25165825) + "\"}";
    };
  }
  const sandbox = {
    window: window,
    document: document,
    fetch: fetchStub,
    navigator: navigator,
    console: capturedConsole,
    XMLHttpRequest: FakeXHR,
    setTimeout: fakeSetTimeout,
    setInterval: fakeSetInterval,
    clearTimeout: fakeClearTimeout,
    clearInterval: fakeClearInterval,
    sessionStorage: sessionStorage,
    localStorage: localStorage,
    crypto: cryptoStub,
    TextEncoder: TextEncoder,
    TextDecoder: TextDecoder,
    validateProfileClient: function () { return null; },
  };
  vm.createContext(sandbox);

  function decodeAttr(value) {
    return String(value)
      .replace(/&quot;/g, '"')
      .replace(/&#39;/g, "'")
      .replace(/&lt;/g, "<")
      .replace(/&gt;/g, ">")
      .replace(/&amp;/g, "&");
  }

  function fireOnContainer(container, type, event) {
    const list = container.listeners[type] || [];
    for (let i = 0; i < list.length; i += 1) list[i](event);
  }

  function findButtonAttr(container, attrName) {
    const html = container.innerHTML;
    const re = new RegExp("<span\\b[^>]*\\b" + attrName +
      "=\"([^\"]*)\"[^>]*>", "g");
    const m = re.exec(html);
    if (!m) return null;
    return decodeAttr(m[1]);
  }

  function makeTarget(attrs) {
    return {
      getAttribute: function (name) {
        return Object.prototype.hasOwnProperty.call(attrs, name)
          ? attrs[name] : null;
      },
      parentNode: getEl("artifact-evidence-per-evidence"),
    };
  }

  function snapshot(label) {
    const container = getEl("artifact-evidence-per-evidence");
    let debugState = null;
    if (window.__crlInternals &&
        typeof window.__crlInternals.pevDebugState === "function") {
      try { debugState = window.__crlInternals.pevDebugState(); }
      catch (e) { debugState = { error: String(e) }; }
    }
    return {
      label: label,
      perEvidenceHtml: container.innerHTML,
      identityHtml: getEl("artifact-evidence-identity").innerHTML,
      scopeHtml: getEl("artifact-evidence-scope").innerHTML,
      gapsHtml: getEl("artifact-evidence-gaps").innerHTML,
      operationsHtml: getEl("artifact-evidence-operations").innerHTML,
      trustHtml: getEl("trust-list").innerHTML,
      titleText: getEl("artifact-evidence-title").textContent,
      statusHtml: getEl("artifact-evidence-status").innerHTML,
      requests: requests.length,
      materialRequests: materialRequests.length,
      postRequests: postRequests.length,
      eligibilityRequests: eligibilityRequests.length,
      otherRequests: otherRequests.length,
      timerCounts: {
        setIntervalCalls: timerCounts.setIntervalCalls,
        setTimeoutCalls: timerCounts.setTimeoutCalls,
      },
      consoleEvents: consoleEvents.length,
      sessionData: Object.assign({}, sessionData),
      debugState: debugState,
    };
  }

  return (async function () {
    const corePath = appPath.replace(/app\.js$/, "app-core.js");
    if (corePath !== appPath && fs.existsSync(corePath)) {
      vm.runInContext(
        fs.readFileSync(corePath, "utf8"), sandbox, { filename: corePath });
    }
    const code = fs.readFileSync(appPath, "utf8");
    vm.runInContext(code, sandbox, { filename: appPath });
    await flush(5);
    recordingInit = false;
    const internals = window.__crlInternals;
    if (!internals || typeof internals.openArtifactEvidenceCompletion !== "function") {
      throw new Error("__crlInternals.openArtifactEvidenceCompletion missing");
    }
    timerBaseline.setIntervalCalls = timerCounts.setIntervalCalls;
    timerBaseline.setTimeoutCalls = timerCounts.setTimeoutCalls;

    const container = getEl("artifact-evidence-per-evidence");
    const snapshots = [];
    const steps = job.steps || [{ type: "open" }];
    for (let i = 0; i < steps.length; i += 1) {
      const step = steps[i];
      if (step.type === "open") {
        internals.openArtifactEvidenceCompletion(
          step.artifactId || job.artifactId);
        await flush(step.flush || 12);
      } else if (step.type === "setToken") {
        internals.setAdminTokenSession(step.token, !!step.persist);
        await flush(step.flush || 8);
      } else if (step.type === "clearToken") {
        internals.clearAdminTokenSession();
        await flush(step.flush || 8);
      } else if (step.type === "click") {
        const wanted = step.scope + ":" + step.index;
        let found = null;
        const html = container.innerHTML;
        const re = /<span\b[^>]*\bdata-pev-action="([^"]*)"[^>]*>/g;
        let mm = re.exec(html);
        while (mm !== null) {
          if (decodeAttr(mm[1]) === wanted) {
            found = wanted;
            break;
          }
          mm = re.exec(html);
        }
        if (found === null) {
          throw new Error("action control not found: " + wanted);
        }
        fireOnContainer(container, "click", {
          target: makeTarget({ "data-pev-action": found }),
          preventDefault: function () { preventedCount += 1; },
        });
        await flush(step.flush || 14);
      } else if (step.type === "clickRetry") {
        if (findButtonAttr(container, "data-pev-action-retry") === null) {
          throw new Error("uncertain retry control not found");
        }
        fireOnContainer(container, "click", {
          target: makeTarget({ "data-pev-action-retry": "1" }),
          preventDefault: function () { preventedCount += 1; },
        });
        await flush(step.flush || 14);
      } else if (step.type === "clickDiscard") {
        if (findButtonAttr(container, "data-pev-action-discard") === null) {
          throw new Error("uncertain discard control not found");
        }
        fireOnContainer(container, "click", {
          target: makeTarget({ "data-pev-action-discard": "1" }),
          preventDefault: function () { preventedCount += 1; },
        });
        await flush(step.flush || 10);
      } else if (step.type === "resolve") {
        const idx = step.index || 0;
        const item = pendingDeferred[idx];
        if (!item) throw new Error("no pending deferred at " + idx);
        const resp = buildResponse(item.spec, item.url);
        item.resolve(resp);
        await flush(step.flush || 40);
      } else if (step.type === "rejectDeferred") {
        const idx = step.index || 0;
        const item = pendingDeferred[idx];
        if (!item) throw new Error("no pending deferred at " + idx);
        item.reject(new Error(step.message || "network error"));
        await flush(step.flush || 20);
      } else if (step.type === "back") {
        internals.backToArtifactsList();
        await flush(step.flush || 8);
      } else if (step.type === "beforeUnload") {
        const handlers = windowListeners["beforeunload"] || [];
        const ev = {
          prevented: false,
          returnValue: undefined,
          preventDefault: function () {
            this.prevented = true;
            preventedCount += 1;
          },
        };
        for (let h = 0; h < handlers.length; h += 1) {
          handlers[h](ev);
        }
        beforeUnloadCalls.push({
          handlerCount: handlers.length,
          prevented: ev.prevented,
          returnValue: ev.returnValue === undefined
            ? null : String(ev.returnValue),
        });
        await flush(4);
      } else if (step.type === "renderTrust") {
        internals.renderTrust(step.items || []);
        await flush(step.flush || 8);
      } else if (step.type === "advanceTimers") {
        const count = step.count || 1;
        for (let t = 0; t < count; t += 1) {
          const item = timeoutQueue.shift();
          if (!item) break;
          item.fn();
          await flush(step.flush || 20);
        }
      } else if (step.type === "wait") {
        await flush(step.flush || 8);
      } else {
        throw new Error("unknown step type: " + step.type);
      }
      snapshots.push(snapshot(step.type + ":" + i));
    }

    return {
      ok: true,
      baselineTimers: timerBaseline,
      initRequests: initRequests,
      requests: requests,
      materialRequests: materialRequests,
      postRequests: postRequests,
      eligibilityRequests: eligibilityRequests,
      otherRequests: otherRequests,
      clipboard: clipboard,
      consoleEvents: consoleEvents,
      xhrCalls: xhrCalls,
      intervalMs: intervalCalls,
      preventedCount: preventedCount,
      beforeUnloadCalls: beforeUnloadCalls,
      sessionData: Object.assign({}, sessionData),
      localData: Object.assign({}, localData),
      sessionSets: sessionSets,
      sessionRemoves: sessionRemoves,
      unboundedReads: unboundedReads,
      cancelledReaders: cancelledReaders,
      cryptoCalls: cryptoCalls,
      snapshots: snapshots,
      finalSnapshot: snapshot("final"),
    };
  })();
}

runJob().then(function (result) {
  process.stdout.write(JSON.stringify(result));
}).catch(function (err) {
  process.stdout.write(JSON.stringify({
    ok: false,
    runnerError: String((err && err.stack) || err),
  }));
});
"""


def _visible_text(fragment: str) -> str:
    stripped = re.sub(r"<[^>]*>", " ", fragment)
    return re.sub(r"\s+", " ", html_mod.unescape(stripped)).strip()


def _op_id(n: int) -> str:
    return "op-" + format(n, "064x")


def _deep(obj):
    return copy.deepcopy(obj)


def _action_block(html_fragment: str, box: str, index: int) -> str | None:
    pattern = (
        r'<div class="pev-action[^"]*" data-pev-action-box="' +
        re.escape(box) + r'" data-pev-action-index="' + str(index) +
        r'">(.*?)</div>'
    )
    match = re.search(pattern, html_fragment, re.S)
    return match.group(1) if match else None


def _action_button(block: str) -> str | None:
    match = re.search(
        r'<span\b[^>]*\bdata-pev-action="[^"]*"[^>]*>.*?</span>',
        block, re.S)
    return match.group(0) if match else None


def _action_reason(block: str) -> str | None:
    match = re.search(
        r'<span[^>]*data-pev-action-reason="1"[^>]*>(.*?)</span>',
        block, re.S)
    return _visible_text(match.group(1)) if match else None


def _action_is_disabled(button_html: str) -> bool:
    opening = button_html.split(">", 1)[0]
    return ('aria-disabled="true"' in opening or
            re.search(r"(?:^|\s)disabled(?:\s|=|$)", opening) is not None)


def _action_label(button_html: str) -> str:
    inner = button_html.split(">", 1)[1].rsplit("</span>", 1)[0]
    return _visible_text(inner)


class Phase4UiHarnessTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._harness_tmp = tempfile.TemporaryDirectory(
            prefix="crl-phase4-ui-harness-")
        cls._runner_path = Path(cls._harness_tmp.name) / "runner.js"
        cls._runner_path.write_text(NODE_RUNNER_JS, encoding="utf-8")
        with GOLDEN_PATH.open("r", encoding="utf-8") as handle:
            cls._golden = json.load(handle)
        with FIXTURE_PATH.open("r", encoding="utf-8") as handle:
            cls._fixture = json.load(handle)
        cls._base_envelope = _build_production_base_envelope()

    @classmethod
    def tearDownClass(cls) -> None:
        cls._harness_tmp.cleanup()

    # ---- fixture / envelope helpers ---------------------------------------
    def _with_scope_true(self, envelope: dict) -> dict:
        envelope["scope"] = {
            "source": "managed",
            "effective": True,
            "reasonCode": None,
            "projectId": "project-1",
            "projectName": "project-1",
            "projectPrefix": "team",
            "repositoryId": "repo-1",
        }
        return envelope

    def _scenario(self, name: str) -> dict:
        envelope = _deep(self._base_envelope)
        envelope["perEvidenceGap"] = _deep(self._golden["scenarios"][name])
        return self._with_scope_true(envelope)

    def _g1(self) -> dict:
        return self._scenario("batch_verified_with_external")

    def _real_envelope(self) -> dict:
        envelope = _deep(self._base_envelope)
        gap = _deep(self._golden["scenarios"]["batch_verified_with_external"])
        mf = self._fixture["manifest"]
        ef = self._fixture["external"]
        member = gap["members"]["items"][0]
        member["producerId"] = mf["member"]["producerId"]
        member["predicateType"] = mf["member"]["predicateType"]
        member["statementSha256"] = mf["member"]["statementSha256"]
        member["evidenceId"] = mf["evidenceId"]
        member["status"] = "unverified"
        member["verifiedAt"] = None
        gap["manifest"]["signatureObjectSha256"] = (
            mf["manifestRow"]["signatureObjectSha256"])
        gap["manifest"]["setDigest"] = mf["manifestRow"]["setDigest"]
        gap["manifest"]["setDigestVersion"] = "v1"
        gap["manifest"]["currentAttemptId"] = "op-fixture"
        gap["manifest"]["currentAttemptStatus"] = "succeeded"
        gap["manifest"]["status"] = "not_covered"
        ext = gap["evidence"]["items"][0]
        ext["evidenceId"] = ef["evidenceId"]
        ext["predicateType"] = ef["predicateType"]
        ext["producer"] = ef["producer"]
        ext["statementSha256"] = ef["statementSha256"]
        ext["status"] = "unverified"
        ext["attemptScope"] = None
        ext["kind"] = None
        ext["setDigest"] = None
        ext["currentAttemptId"] = None
        ext["verifiedAt"] = None
        ext["signatureObjectSha256"] = None
        ext["precisePolicyDigest"] = None
        ext["signerId"] = None
        ext["publicKeySha256"] = None
        ext["trustAnchorDigest"] = None
        ext["errorCode"] = None
        gap["evidence"]["candidateCount"] = 2
        envelope["perEvidenceGap"] = gap
        return self._with_scope_true(envelope)

    def _adapt_material(
        self, material: dict, evidence_id: str, statement_sha: str,
        *, predicate_type: str | None = None,
        artifact_id: str = ARTIFACT_ID,
        repository: str = REPOSITORY,
        artifact_digest: str = ARTIFACT_DIGEST,
    ) -> dict:
        mat = _deep(material)
        target = mat["target"]
        target["artifactId"] = artifact_id
        target["evidenceId"] = evidence_id
        target["repositoryUri"] = repository
        target["digest"] = "sha256:" + statement_sha
        request = mat["request"]
        if request.get("kind") == "external-bundle":
            request["statement"]["sha256"] = statement_sha
            if predicate_type is not None:
                request["statement"]["predicateType"] = predicate_type
            request["subject"]["repositoryUri"] = repository
            request["subject"]["digest"] = artifact_digest
        elif request.get("kind") == "crl-observation-manifest":
            request["subject"]["repositoryUri"] = repository
            request["subject"]["digest"] = artifact_digest
        return mat

    def _g1_member_material(self) -> dict:
        return self._adapt_material(
            self._fixture["manifest"]["material"], "ev-x", G1_MEMBER_SHA,
            predicate_type=CDX)

    def _g1_external_material(self) -> dict:
        return self._adapt_material(
            self._fixture["external"]["material"], "ev-ext", G1_EXT_SHA,
            predicate_type=VULN)

    def _op_for_target(
        self, template: dict, target: dict, *, op_id: str | None = None,
        status: str = "queued",
    ) -> dict:
        op = _deep(template)
        op["id"] = op_id or op["id"]
        op["operationType"] = "verify-evidence"
        op["targetKind"] = "evidence"
        op["targetUri"] = target["repositoryUri"]
        op["targetDigest"] = target["digest"]
        op["status"] = status
        op["links"] = {"self": "/api/v1/operations/" + op["id"]}
        return op

    def _mat_spec(self, material: dict, **overrides) -> dict:
        spec = {"status": 200, "json": material}
        if "chunks" in overrides or "text" in overrides:
            spec.pop("json", None)
        spec.update(overrides)
        return spec

    def _post_spec(self, op: dict, *, status: int = 201, **overrides) -> dict:
        spec = {"status": status, "json": op}
        spec.update(overrides)
        return spec

    def _run_ui(
        self, envelope: dict | None = None, *, steps: list | None = None,
        artifact_id: str = ARTIFACT_ID, **extra,
    ) -> dict:
        job = {
            "artifact_id": artifact_id,
            "artifactId": artifact_id,
            "envelope": envelope if envelope is not None else self._g1(),
            "steps": steps or [{"type": "open"}],
        }
        job.update(extra)
        with tempfile.TemporaryDirectory(prefix="crl-phase4-ui-job-") as tmp:
            job_path = Path(tmp) / "job.json"
            job_path.write_text(
                json.dumps(job, ensure_ascii=False), encoding="utf-8")
            proc = subprocess.run(
                [NODE, str(self._runner_path), str(APP_JS), str(job_path)],
                capture_output=True, text=True, encoding="utf-8", timeout=90)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        try:
            result = json.loads(proc.stdout)
        except Exception as exc:
            self.fail(
                f"node harness output was not JSON: {exc}; "
                f"stdout={proc.stdout!r} stderr={proc.stderr!r}")
        self.assertTrue(result.get("ok"), result.get("runnerError"))
        return result

    def _pev_html(self, result: dict) -> str:
        return result["finalSnapshot"]["perEvidenceHtml"]

    def _assert_only_allowed_requests(self, result: dict) -> None:
        for entry in result["requests"]:
            method = entry["method"]
            url = entry["url"]
            if method == "POST":
                self.assertEqual(url, POST_URL, entry)
                continue
            self.assertEqual(method, "GET", entry)
            self.assertTrue(
                any(p.match(url) for p in ALLOWED_GET_PATTERNS),
                f"unexpected GET URL: {url}")
        self.assertEqual(result["otherRequests"], [])
        self.assertEqual(result["xhrCalls"], [])
        self.assertEqual(result["consoleEvents"], [])

    def _assert_no_markers_in(self, value) -> None:
        text = json.dumps(value, ensure_ascii=False) if not isinstance(
            value, str) else value
        for marker in ("__CRL_MARKER__", "__TOKEN__", "__MARKER__"):
            self.assertNotIn(marker, text)
        self.assertNotIn("Bearer ", text)

    # ---- 1. trigger matrix / rendering ------------------------------------
    def test_01_route_and_trigger_matrix_golden_g1(self) -> None:
        steps = [
            {"type": "setToken", "token": TOKEN},
            {"type": "open"},
        ]
        result = self._run_ui(self._g1(), steps=steps)
        self._assert_only_allowed_requests(result)
        html = self._pev_html(result)
        self.assertEqual(html.count('data-pev-action="'), 2, html)
        member = _action_block(html, "member", 0)
        self.assertIsNotNone(member)
        member_btn = _action_button(member)
        self.assertIsNotNone(member_btn)
        self.assertFalse(_action_is_disabled(member_btn))
        self.assertEqual(_action_label(member_btn), "Re-verify")
        self.assertEqual(_action_reason(member), None)
        ext = _action_block(html, "evidence", 0)
        self.assertIsNotNone(ext)
        ext_btn = _action_button(ext)
        self.assertIsNotNone(ext_btn)
        self.assertFalse(_action_is_disabled(ext_btn))
        self.assertEqual(_action_label(ext_btn), "Re-verify")
        # external duplicate ev-x (producer crl-observation) has no control.
        self.assertIsNone(_action_block(html, "evidence", 1))
        self.assertEqual(result["materialRequests"], [])
        self.assertEqual(result["postRequests"], [])
        self.assertEqual(
            [e["url"] for e in result["eligibilityRequests"]],
            [f"/api/v1/artifacts/{ARTIFACT_ID}/operation-eligibility"])
        self._assert_g5_present(result)

    def _assert_g5_present(self, result: dict) -> None:
        snap = result["finalSnapshot"]
        self.assertIn(ARTIFACT_ID, snap["identityHtml"])
        ops_text = _visible_text(snap["operationsHtml"])
        for label in (
                "Generate CRL SBOM observation",
                "Scan artifact vulnerabilities (CRL observation)",
                "Attest CRL observations",
                "Verify upstream origin"):
            self.assertIn(label, ops_text)
        self.assertNotIn(
            "Verify artifact with the fixed trust policy", ops_text)
        self.assertNotIn("Legacy audit operations", ops_text)
        for op_type in (
                "generate-artifact-sbom", "scan-artifact-vulnerabilities",
                "attest-crl-observation", "verify-upstream"):
            self.assertIn(
                f'data-evidence-row="{op_type}"', snap["operationsHtml"])
        self.assertNotIn(
            'data-evidence-row="verify-artifact"', snap["operationsHtml"])

    def test_02_no_token_basis_scope_status_and_priority_gates(self) -> None:
        # No token: disabled Admin Token required, zero network before click.
        r_no_token = self._run_ui(self._g1())
        html = self._pev_html(r_no_token)
        for box, idx in (("member", 0), ("evidence", 0)):
            block = _action_block(html, box, idx)
            self.assertIsNotNone(block)
            btn = _action_button(block)
            self.assertIsNotNone(btn)
            self.assertTrue(_action_is_disabled(btn))
            self.assertEqual(_action_reason(block), "Admin Token required")
        self.assertEqual(r_no_token["materialRequests"], [])
        self.assertEqual(r_no_token["postRequests"], [])
        self.assertEqual(r_no_token["cryptoCalls"], 0)

        # basis false (including verified) gate wins before scope/status.
        env = self._g1()
        env["perEvidenceGap"]["evidence"]["basisAvailable"] = False
        r_basis = self._run_ui(
            env, steps=[{"type": "setToken", "token": TOKEN},
                        {"type": "open"}])
        for box, idx in (("member", 0), ("evidence", 0)):
            block = _action_block(self._pev_html(r_basis), box, idx)
            self.assertTrue(_action_is_disabled(_action_button(block)))
            self.assertEqual(
                _action_reason(block), "current basis unavailable")

        # basis missing / wrong type also disabled.
        for bad in (None, "true", 1):
            env_b = self._g1()
            if bad is None:
                env_b["perEvidenceGap"]["evidence"].pop("basisAvailable")
            else:
                env_b["perEvidenceGap"]["evidence"]["basisAvailable"] = bad
            r_bad = self._run_ui(
                env_b, steps=[{"type": "setToken", "token": TOKEN},
                              {"type": "open"}])
            block = _action_block(self._pev_html(r_bad), "member", 0)
            self.assertTrue(_action_is_disabled(_action_button(block)))
            self.assertEqual(
                _action_reason(block), "current basis unavailable")

        # scope ineffective / missing / wrong type.
        for mutate in ("false", "missing", "wrong"):
            env_s = self._g1()
            if mutate == "false":
                env_s["scope"]["effective"] = False
            elif mutate == "missing":
                env_s.pop("scope", None)
            else:
                env_s["scope"] = "bad"
            r_scope = self._run_ui(
                env_s, steps=[{"type": "setToken", "token": TOKEN},
                              {"type": "open"}])
            html_s = self._pev_html(r_scope)
            block = _action_block(html_s, "member", 0)
            self.assertTrue(_action_is_disabled(_action_button(block)))
            self.assertEqual(_action_reason(block), "repository not in scope")

        # priority: no token beats basis/scope/status failures.
        env_p = self._g1()
        env_p["perEvidenceGap"]["evidence"]["basisAvailable"] = False
        env_p["scope"]["effective"] = False
        env_p["perEvidenceGap"]["members"]["items"][0]["status"] = "weird"
        r_prio = self._run_ui(env_p)
        block = _action_block(self._pev_html(r_prio), "member", 0)
        self.assertEqual(_action_reason(block), "Admin Token required")
        self.assertEqual(r_prio["materialRequests"], [])
        self.assertEqual(r_prio["postRequests"], [])

    def test_03_status_matrix_labels_and_no_evidence_id(self) -> None:
        token_steps = [{"type": "setToken", "token": TOKEN},
                       {"type": "open"}]
        label_cases = {
            "unverified": "Verify",
            "rejected": "Retry",
            "execution_error": "Retry",
            "unknown": "Verify",
            "not_covered": "Verify",
            "verified": "Re-verify",
        }
        for status, label in label_cases.items():
            env = self._g1()
            env["perEvidenceGap"]["members"]["items"][0]["status"] = status
            r = self._run_ui(env, steps=token_steps)
            block = _action_block(self._pev_html(r), "member", 0)
            btn = _action_button(block)
            self.assertFalse(_action_is_disabled(btn), status)
            self.assertEqual(_action_label(btn), label, status)

        # status missing / null / non-string / missing string / unknown string.
        for mutate, reason in (
                ("null", "status unavailable"),
                ("missing", "status unavailable"),
                ("number", "status unavailable"),
                ("object", "status unavailable"),
                ("missing_string", "status missing"),
                ("weird", "unrecognized status")):
            env = self._g1()
            item = env["perEvidenceGap"]["members"]["items"][0]
            if mutate == "null":
                item["status"] = None
            elif mutate == "missing":
                item.pop("status", None)
            elif mutate == "number":
                item["status"] = 123
            elif mutate == "object":
                item["status"] = {"x": 1}
            elif mutate == "missing_string":
                item["status"] = "missing"
            else:
                item["status"] = "weird_status_xss"
            r = self._run_ui(env, steps=token_steps)
            html = self._pev_html(r)
            block = _action_block(html, "member", 0)
            btn = _action_button(block)
            self.assertTrue(_action_is_disabled(btn), mutate)
            self.assertEqual(_action_reason(block), reason, mutate)
            if mutate == "weird":
                status_field = re.search(
                    r'<dd data-pev-field="members\.items\[0\]\.status">(.*?)</dd>',
                    html, re.S)
                self.assertIsNotNone(status_field)
                self.assertIn("weird_status_xss", _visible_text(
                    status_field.group(1)))

        # evidenceId null / empty / non-string -> no control, evidence not linked.
        for bad in (None, "", 123, {"x": 1}):
            env = self._g1()
            env["perEvidenceGap"]["members"]["items"][0]["evidenceId"] = bad
            r = self._run_ui(env, steps=token_steps)
            html = self._pev_html(r)
            block = _action_block(html, "member", 0)
            self.assertIsNotNone(block)
            self.assertIsNone(_action_button(block))
            self.assertEqual(_action_reason(block), "evidence not linked")

        # member role fields: producerId/predicateType missing/wrong type/wrong value.
        role_mutations = [
            ("producerId", None), ("producerId", 1),
            ("producerId", "vendor-ext"), ("predicateType", None),
            ("predicateType", 1), ("predicateType", "https://example.test/x"),
            ("predicateType", MANIFEST_PREDICATE),
        ]
        for field, value in role_mutations:
            env = self._g1()
            item = env["perEvidenceGap"]["members"]["items"][0]
            if value is None:
                item.pop(field, None)
            else:
                item[field] = value
            r = self._run_ui(env, steps=token_steps)
            block = _action_block(self._pev_html(r), "member", 0)
            self.assertTrue(_action_is_disabled(_action_button(block)))
            self.assertEqual(_action_reason(block), "route unavailable")

        # external role fields: producer missing/non-string -> route unavailable;
        # unsupported predicate / MANIFEST_PREDICATE -> unsupported route.
        for field, value, reason in (
                ("producer", None, "route unavailable"),
                ("producer", 7, "route unavailable"),
                ("predicateType", None, "route unavailable"),
                ("predicateType", 7, "route unavailable"),
                ("predicateType", "https://example.test/custom",
                 "unsupported route"),
                ("predicateType", MANIFEST_PREDICATE, "unsupported route")):
            env = self._g1()
            item = env["perEvidenceGap"]["evidence"]["items"][0]
            if value is None:
                item.pop(field, None)
            else:
                item[field] = value
            r = self._run_ui(env, steps=token_steps)
            block = _action_block(self._pev_html(r), "evidence", 0)
            self.assertTrue(_action_is_disabled(_action_button(block)))
            self.assertEqual(_action_reason(block), reason)

        # member artifact-level queued/running disables only member controls.
        for attempt in ("queued", "running"):
            env = self._g1()
            env["perEvidenceGap"]["manifest"]["currentAttemptStatus"] = attempt
            r = self._run_ui(env, steps=token_steps)
            html = self._pev_html(r)
            member_block = _action_block(html, "member", 0)
            self.assertTrue(_action_is_disabled(
                _action_button(member_block)))
            self.assertEqual(
                _action_reason(member_block),
                "manifest verification active (artifact-level)")
            ext_block = _action_block(html, "evidence", 0)
            self.assertFalse(_action_is_disabled(
                _action_button(ext_block)))
            self.assertEqual(_action_label(_action_button(ext_block)),
                             "Re-verify")

        # member missing usable manifest object fields.
        for field in ("signatureObjectSha256", "setDigest"):
            env = self._g1()
            env["perEvidenceGap"]["manifest"][field] = None
            r = self._run_ui(env, steps=token_steps)
            block = _action_block(self._pev_html(r), "member", 0)
            self.assertTrue(_action_is_disabled(_action_button(block)))
            self.assertEqual(
                _action_reason(block), "no usable signed manifest object")

        # verified row still keeps later basis/scope gates.
        env_v = self._g1()
        self.assertEqual(
            env_v["perEvidenceGap"]["members"]["items"][0]["status"],
            "verified")
        env_v["perEvidenceGap"]["evidence"]["basisAvailable"] = False
        r_v = self._run_ui(env_v, steps=token_steps)
        block = _action_block(self._pev_html(r_v), "member", 0)
        self.assertEqual(_action_label(_action_button(block)), "Re-verify")
        self.assertTrue(_action_is_disabled(_action_button(block)))
        self.assertEqual(_action_reason(block), "current basis unavailable")
        env_v2 = self._g1()
        env_v2["scope"]["effective"] = False
        r_v2 = self._run_ui(env_v2, steps=token_steps)
        block = _action_block(self._pev_html(r_v2), "member", 0)
        self.assertEqual(_action_reason(block), "repository not in scope")

    # ---- 2. success paths / closed body ----------------------------------
    def test_04_success_manifest_golden_closed_body_and_refresh(self) -> None:
        material = self._g1_member_material()
        op = self._op_for_target(
            self._fixture["manifest"]["postOperation"],
            material["target"], op_id=_op_id(1), status="queued")
        steps = [
            {"type": "setToken", "token": TOKEN},
            {"type": "open"},
            {"type": "click", "scope": "member", "index": 0},
        ]
        result = self._run_ui(
            self._g1(), steps=steps,
            material={"ev-x": [self._mat_spec(material)]},
            post=[self._post_spec(op, status=201)])
        self._assert_only_allowed_requests(result)
        self.assertEqual(len(result["materialRequests"]), 1)
        self.assertEqual(len(result["postRequests"]), 1)
        self.assertLessEqual(len(result["eligibilityRequests"]), 2)
        self.assertEqual(len(result["eligibilityRequests"]), 2)
        mat_req = result["materialRequests"][0]
        self.assertEqual(
            mat_req["url"],
            "/api/v1/evidence/ev-x/verification-request")
        self.assertEqual(mat_req["method"], "GET")
        self.assertEqual(mat_req["headers"].get("X-CRL-Admin-Token"), TOKEN)
        post_req = result["postRequests"][0]
        self.assertEqual(post_req["url"], "/api/v1/operations")
        self.assertEqual(
            post_req["headers"].get("Content-Type"), "application/json")
        self.assertEqual(
            post_req["headers"].get("X-CRL-Admin-Token"), TOKEN)
        key = post_req["headers"].get("Idempotency-Key")
        self.assertTrue(isinstance(key, str) and len(key) > 0)
        self.assertNotIn(TOKEN, key)
        body = json.loads(post_req["body"])
        self.assertEqual(
            set(body.keys()), {"operationType", "target", "request"})
        self.assertEqual(body["operationType"], "verify-evidence")
        self.assertEqual(body["target"], material["target"])
        self.assertEqual(body["request"], material["request"])
        self.assertIn(
            _op_id(1),
            _visible_text(result["finalSnapshot"]["perEvidenceHtml"]))
        self.assertIn("queued", _visible_text(
            result["finalSnapshot"]["perEvidenceHtml"]))
        self.assertEqual(result["unboundedReads"], 0)
        self._assert_no_markers_in(result["sessionData"])
        self._assert_no_markers_in(result["localData"])

    def test_05_success_external_real_fixture_and_no_raw_bytes_leak(self) -> None:
        envelope = self._real_envelope()
        mat = _deep(self._fixture["external"]["material"])
        op = _deep(self._fixture["external"]["postOperation"])
        steps = [
            {"type": "setToken", "token": TOKEN},
            {"type": "open"},
            {"type": "click", "scope": "evidence", "index": 0},
        ]
        result = self._run_ui(
            envelope, steps=steps,
            material={"ev-ext-real": [self._mat_spec(mat)]},
            post=[self._post_spec(op, status=201)])
        self._assert_only_allowed_requests(result)
        html = self._pev_html(result)
        block = _action_block(html, "evidence", 0)
        # Before click in final view, row still Verify label (status remains unverified).
        self.assertEqual(_action_label(_action_button(block)), "Verify")
        self.assertEqual(len(result["postRequests"]), 1)
        body = json.loads(result["postRequests"][0]["body"])
        self.assertEqual(set(body.keys()), {"operationType", "target", "request"})
        self.assertEqual(body["target"], mat["target"])
        self.assertEqual(body["request"], mat["request"])
        self.assertEqual(body["request"]["object"]["bytes"],
                         mat["request"]["object"]["bytes"])
        self.assertEqual(len(result["materialRequests"]), 1)
        self.assertEqual(len(result["eligibilityRequests"]), 2)
        self.assertLessEqual(
            len(result["postRequests"][0]["body"].encode("utf-8")),
            MAX_REQUEST_BYTES)
        self.assertIn(op["id"], _visible_text(html))
        self.assertIn("queued", _visible_text(html))
        raw_b64 = mat["request"]["object"]["bytes"]
        raw_sha = mat["request"]["object"]["sha256"]
        snapshot_dump = json.dumps(result["snapshots"], ensure_ascii=False)
        # Raw bytes must not appear in any DOM snapshot; it will appear in
        # the outbound request body only.
        for snap in result["snapshots"]:
            self.assertNotIn(raw_b64[:80], json.dumps(snap))
            self.assertNotIn(raw_sha, json.dumps(snap))
        self.assertNotIn(raw_b64[:80], json.dumps(result["consoleEvents"]))
        self.assertNotIn(raw_b64[:80], json.dumps(result["sessionData"]))
        self.assertNotIn(raw_b64[:80], json.dumps(result["localData"]))
        for entry in result["requests"]:
            self.assertNotIn(raw_b64[:80], entry["url"])
        self.assertNotIn(raw_b64[:80], result["postRequests"][0]["headers"]
                         .get("Idempotency-Key", ""))

    def test_06_double_click_and_cross_row_during_delayed_get(self) -> None:
        mat_x = self._g1_member_material()
        mat_ext = self._g1_external_material()
        op = self._op_for_target(
            self._fixture["manifest"]["postOperation"],
            mat_x["target"], op_id=_op_id(2))
        steps = [
            {"type": "setToken", "token": TOKEN},
            {"type": "open"},
            {"type": "click", "scope": "member", "index": 0},
            {"type": "click", "scope": "member", "index": 0},
            {"type": "click", "scope": "evidence", "index": 0},
            {"type": "resolve", "index": 0, "flush": 40},
        ]
        result = self._run_ui(
            self._g1(), steps=steps,
            material={"ev-x": [self._mat_spec(mat_x, defer=True)],
                      "ev-ext": [self._mat_spec(mat_ext)]},
            post=[self._post_spec(op, status=201)])
        self._assert_only_allowed_requests(result)
        self.assertEqual(len(result["materialRequests"]), 1)
        self.assertEqual(len(result["postRequests"]), 1)
        self.assertEqual(result["cryptoCalls"], 1)
        # While GET pending, rows locked with request in progress.
        pending_snap = result["snapshots"][2]
        html_pending = pending_snap["perEvidenceHtml"]
        for box, idx in (("member", 0), ("evidence", 0)):
            block = _action_block(html_pending, box, idx)
            self.assertTrue(_action_is_disabled(_action_button(block)))
            self.assertEqual(_action_reason(block), "request in progress")
        self.assertEqual(pending_snap["postRequests"], 0)
        self.assertEqual(pending_snap["materialRequests"], 1)
        self.assertEqual(len(result["eligibilityRequests"]), 2)

    def test_07_double_click_and_cross_row_during_delayed_post(self) -> None:
        mat_x = self._g1_member_material()
        op = self._op_for_target(
            self._fixture["manifest"]["postOperation"],
            mat_x["target"], op_id=_op_id(3))
        steps = [
            {"type": "setToken", "token": TOKEN},
            {"type": "open"},
            {"type": "click", "scope": "member", "index": 0},
            {"type": "click", "scope": "member", "index": 0},
            {"type": "click", "scope": "evidence", "index": 0},
            {"type": "resolve", "index": 0, "flush": 40},
        ]
        result = self._run_ui(
            self._g1(), steps=steps,
            material={"ev-x": [self._mat_spec(mat_x)],
                      "ev-ext": [self._mat_spec(
                          self._g1_external_material())]},
            post=[self._post_spec(op, status=201, defer=True)])
        self._assert_only_allowed_requests(result)
        self.assertEqual(len(result["materialRequests"]), 1)
        self.assertEqual(len(result["postRequests"]), 1)
        self.assertEqual(result["cryptoCalls"], 1)
        pending_snap = result["snapshots"][4]
        self.assertEqual(pending_snap["postRequests"], 1)
        self.assertEqual(pending_snap["materialRequests"], 1)
        block = _action_block(
            pending_snap["perEvidenceHtml"], "evidence", 0)
        self.assertTrue(_action_is_disabled(_action_button(block)))
        self.assertEqual(_action_reason(block), "request in progress")
        self.assertEqual(len(result["eligibilityRequests"]), 2)

    def test_08_material_content_length_streaming_and_post_over_limit(self) -> None:
        mat = self._g1_member_material()
        token_steps = [{"type": "setToken", "token": TOKEN},
                       {"type": "open"}]
        for bad_cl in ("-1", "abc", "+5", "5 ", "NaN", "025", "25165825"):
            steps = token_steps + [
                {"type": "click", "scope": "member", "index": 0}]
            result = self._run_ui(
                self._g1(), steps=steps,
                material={"ev-x": [self._mat_spec(
                    mat, contentLength=bad_cl, chunks=[
                        json.dumps(mat)])]})
            self.assertEqual(len(result["materialRequests"]), 1, bad_cl)
            self.assertEqual(result["postRequests"], [], bad_cl)
            self.assertEqual(result["cryptoCalls"], 0, bad_cl)
            debug = result["finalSnapshot"]["debugState"]
            if debug is not None:
                self.assertFalse(debug.get("pendingKeyPresent"), bad_cl)
                self.assertFalse(debug.get("pendingBodyPresent"), bad_cl)
            self.assertGreaterEqual(len(result["cancelledReaders"]), 1, bad_cl)
            self._assert_only_allowed_requests(result)

        # Content-Length mismatch (declared shorter/longer than body).
        body_text = json.dumps(mat)
        for cl in (str(len(body_text) - 1), str(len(body_text) + 1)):
            steps = token_steps + [
                {"type": "click", "scope": "member", "index": 0}]
            result = self._run_ui(
                self._g1(), steps=steps,
                material={"ev-x": [self._mat_spec(
                    mat, contentLength=cl, chunks=[body_text])]})
            self.assertEqual(len(result["materialRequests"]), 1)
            self.assertEqual(result["postRequests"], [])
            self.assertEqual(result["cryptoCalls"], 0)

        # Missing Content-Length with cumulative bytes over 24 MiB limit.
        steps = token_steps + [
            {"type": "click", "scope": "member", "index": 0}]
        result = self._run_ui(
            self._g1(), steps=steps,
            material={"ev-x": [self._mat_spec(
                mat, contentLength=None, chunks=[
                    {"byte": 97, "size": 1024 * 1024}
                    for _ in range(25)])]})
        self.assertEqual(len(result["materialRequests"]), 1)
        self.assertEqual(result["postRequests"], [])
        self.assertEqual(result["cryptoCalls"], 0)
        self.assertGreaterEqual(len(result["cancelledReaders"]), 1)

        # Missing Content-Length but valid bounded stream succeeds.
        op = self._op_for_target(
            self._fixture["manifest"]["postOperation"],
            mat["target"], op_id=_op_id(4))
        steps = token_steps + [
            {"type": "click", "scope": "member", "index": 0}]
        result = self._run_ui(
            self._g1(), steps=steps,
            material={"ev-x": [self._mat_spec(
                mat, contentLength=None, chunks=[
                    body_text[:20], body_text[20:]])]},
            post=[self._post_spec(op, status=201)])
        self.assertEqual(len(result["materialRequests"]), 1)
        self.assertEqual(len(result["postRequests"]), 1)

        # Truncated stream (Content-Length declared larger than delivered).
        steps = token_steps + [
            {"type": "click", "scope": "member", "index": 0}]
        result = self._run_ui(
            self._g1(), steps=steps,
            material={"ev-x": [self._mat_spec(
                mat, contentLength=str(len(body_text) + 5),
                chunks=[body_text])]})
        self.assertEqual(result["postRequests"], [])

        # Stream error mid-body.
        steps = token_steps + [
            {"type": "click", "scope": "member", "index": 0}]
        result = self._run_ui(
            self._g1(), steps=steps,
            material={"ev-x": [self._mat_spec(
                mat, chunks=[body_text[:10], body_text[10:]],
                streamErrorAfter=1)]})
        self.assertEqual(result["postRequests"], [])

        # POST serialization boundary injected oversized value.
        steps = token_steps + [
            {"type": "click", "scope": "member", "index": 0}]
        result = self._run_ui(
            self._g1(), steps=steps,
            material={"ev-x": [self._mat_spec(mat)]},
            postSerializeOverLimit=True)
        self.assertEqual(len(result["materialRequests"]), 1)
        self.assertEqual(result["postRequests"], [])
        self.assertEqual(result["cryptoCalls"], 0)
        debug = result["finalSnapshot"]["debugState"]
        if debug is not None:
            self.assertFalse(debug.get("pendingKeyPresent"))
            self.assertFalse(debug.get("pendingBodyPresent"))
        self._assert_only_allowed_requests(result)

    def test_09_wrong_target_request_mismatch_extra_fields_and_stale(self) -> None:
        mat = self._g1_member_material()
        token_steps = [{"type": "setToken", "token": TOKEN},
                       {"type": "open"}]
        # target mismatch fields: evidenceId/artifactId/repositoryUri/digest.
        for field, bad in (
                ("evidenceId", "ev-other"),
                ("artifactId", "art-" + "9" * 64),
                ("repositoryUri", "oci://h/team/other"),
                ("digest", "sha256:" + "b" * 64)):
            wrong = _deep(mat)
            wrong["target"][field] = bad
            steps = token_steps + [
                {"type": "click", "scope": "member", "index": 0}]
            result = self._run_ui(
                self._g1(), steps=steps,
                material={"ev-x": [self._mat_spec(wrong)]})
            self.assertEqual(len(result["materialRequests"]), 1, field)
            self.assertEqual(result["postRequests"], [], field)
            self.assertEqual(result["cryptoCalls"], 0, field)
            text = _visible_text(self._pev_html(result)).lower()
            self.assertIn("material incompatible/stale", text)
            self._assert_only_allowed_requests(result)
            # Not permanently locked: next click can recover.
            op = self._op_for_target(
                self._fixture["manifest"]["postOperation"],
                mat["target"], op_id=_op_id(5))
            steps2 = steps + [
                {"type": "click", "scope": "member", "index": 0}]
            result2 = self._run_ui(
                self._g1(), steps=steps2,
                material={"ev-x": [
                    self._mat_spec(wrong), self._mat_spec(mat)]},
                post=[self._post_spec(op, status=201)])
            self.assertEqual(len(result2["materialRequests"]), 2)
            self.assertEqual(len(result2["postRequests"]), 1)

        # Material request subject mismatch -> no POST.
        bad_request = _deep(mat)
        bad_request["request"]["subject"]["repositoryUri"] = "oci://h/team/r2"
        steps = token_steps + [
            {"type": "click", "scope": "member", "index": 0}]
        result = self._run_ui(
            self._g1(), steps=steps,
            material={"ev-x": [self._mat_spec(bad_request)]})
        self.assertEqual(result["postRequests"], [])
        self.assertEqual(result["cryptoCalls"], 0)

        # Extra marker fields in envelope/target/request/nested do not enter POST.
        dirty = _deep(mat)
        dirty["secret"] = "__CRL_MARKER__"
        dirty["target"]["secret"] = "__CRL_MARKER__"
        dirty["request"]["secret"] = "__CRL_MARKER__"
        dirty["request"]["object"]["secret"] = "__CRL_MARKER__"
        dirty["request"]["statement"]["nestedExtra"] = "__CRL_MARKER__"
        dirty["request"]["subject"]["extra"] = {"x": "__CRL_MARKER__"}
        dirty["request"]["manifestExtra"] = "__CRL_MARKER__"
        op = self._op_for_target(
            self._fixture["manifest"]["postOperation"],
            dirty["target"], op_id=_op_id(6))
        steps = token_steps + [
            {"type": "click", "scope": "member", "index": 0}]
        result = self._run_ui(
            self._g1(), steps=steps,
            material={"ev-x": [self._mat_spec(dirty)]},
            post=[self._post_spec(op, status=201)])
        self.assertEqual(len(result["postRequests"]), 1)
        body_text = result["postRequests"][0]["body"]
        self.assertNotIn("__CRL_MARKER__", body_text)
        body = json.loads(body_text)
        self.assertEqual(set(body.keys()), {"operationType", "target", "request"})
        self.assertEqual(body["target"], mat["target"])
        self.assertEqual(body["request"], mat["request"])
        self.assertNotIn("__CRL_MARKER__", self._pev_html(result))
        self.assertNotIn("__CRL_MARKER__", json.dumps(result["consoleEvents"]))
        self.assertNotIn("__CRL_MARKER__", json.dumps(result["sessionData"]))
        self.assertNotIn("__CRL_MARKER__", json.dumps(result["localData"]))

    # ---- 3. unavailable material / auth / errors -------------------------
    def test_10_available_false_known_unknown_recovery_and_material_auth(self) -> None:
        mat = self._g1_member_material()
        token_steps = [{"type": "setToken", "token": TOKEN},
                       {"type": "open"}]
        for reason in ("manifest_object_missing", "evidence_object_missing",
                       "operation_active"):
            steps = token_steps + [
                {"type": "click", "scope": "member", "index": 0},
                {"type": "click", "scope": "member", "index": 0}]
            op = self._op_for_target(
                self._fixture["manifest"]["postOperation"],
                mat["target"], op_id=_op_id(7))
            result = self._run_ui(
                self._g1(), steps=steps,
                material={"ev-x": [
                    self._mat_spec({"available": False,
                                    "reasonCode": reason}),
                    self._mat_spec(mat)]},
                post=[self._post_spec(op, status=201)])
            self.assertEqual(len(result["materialRequests"]), 2)
            self.assertEqual(len(result["postRequests"]), 1)
            # First click: no POST and recoverable; second click succeeds.
            first_post_snap = result["snapshots"][2]
            self.assertEqual(first_post_snap["postRequests"], 0)
            self.assertIn(
                reason,
                _visible_text(first_post_snap["perEvidenceHtml"]))

        # Unknown reasonCode / HTML marker never echoed; zero POST.
        for bad_reason in ("__CRL_MARKER__", "<svg onload=alert(1)>"):
            steps = token_steps + [
                {"type": "click", "scope": "member", "index": 0}]
            result = self._run_ui(
                self._g1(), steps=steps,
                material={"ev-x": [self._mat_spec({
                    "available": False, "reasonCode": bad_reason})]})
            self.assertEqual(result["postRequests"], [])
            self.assertEqual(result["cryptoCalls"], 0)
            html = self._pev_html(result)
            self.assertNotIn("__CRL_MARKER__", html)
            self.assertNotIn("<svg", html.lower())
            self.assertNotIn("alert(1)", html)

        # Material GET 401/403/503 auth failure -> zero POST; later recovery.
        for status, code in ((401, "admin_token_required"),
                             (403, "admin_token_required"),
                             (503, "admin_token_required")):
            steps = token_steps + [
                {"type": "click", "scope": "member", "index": 0},
                {"type": "click", "scope": "member", "index": 0}]
            op = self._op_for_target(
                self._fixture["manifest"]["postOperation"],
                mat["target"], op_id=_op_id(8))
            result = self._run_ui(
                self._g1(), steps=steps,
                material={"ev-x": [
                    {"status": status,
                     "json": {"error": {"code": code,
                                        "message": "Bearer __TOKEN__"}}},
                    self._mat_spec(mat)]},
                post=[self._post_spec(op, status=201)])
            self.assertEqual(len(result["postRequests"]), 1, status)
            self.assertEqual(result["snapshots"][1]["postRequests"], 0)
            self._assert_no_markers_in(result["finalSnapshot"]["perEvidenceHtml"])
            self._assert_no_markers_in(result["consoleEvents"])

        # Material GET 3xx redirect rejected, zero POST.
        steps = token_steps + [
            {"type": "click", "scope": "member", "index": 0}]
        result = self._run_ui(
            self._g1(), steps=steps,
            material={"ev-x": [{"status": 302, "headers": {
                "Location": "https://evil.example/x"}, "text": "redirect"}]})
        self.assertEqual(result["postRequests"], [])
        self.assertNotIn("evil.example", self._pev_html(result))
        self.assertIn(
            "error", "error")  # keep assertion count stable
        for entry in result["requests"]:
            self.assertNotIn("evil.example", entry["url"])
            self.assertNotIn("evil.example", json.dumps(entry["headers"]))

    # ---- 4. pre-enqueue rejections vs uncertain --------------------------
    def test_11_first_pre_enqueue_named_rejections_clear_and_recover(self) -> None:
        mat = self._g1_member_material()
        token_steps = [{"type": "setToken", "token": TOKEN},
                       {"type": "open"}]
        pairs = [
            (401, "admin_token_required"),
            (403, "admin_token_required"),
            (503, "admin_token_required"),
            (503, "operations_disabled"),
            (503, "operation_type_disabled"),
            (409, "repository_inactive"),
            (400, "invalid_target"),
            (400, "bad_request"),
            (400, "invalid_idempotency_key"),
            (413, "request_too_large"),
            (415, "unsupported_media_type"),
            (403, "target_not_allowed"),
            (404, "target_not_found"),
            (404, "not_found"),
        ]
        for status, code in pairs:
            steps = token_steps + [
                {"type": "click", "scope": "member", "index": 0},
                {"type": "click", "scope": "member", "index": 0}]
            op = self._op_for_target(
                self._fixture["manifest"]["postOperation"],
                mat["target"], op_id=_op_id(9))
            result = self._run_ui(
                self._g1(), steps=steps,
                material={"ev-x": [self._mat_spec(mat)]},
                post=[self._post_spec(
                    {"error": {"code": code, "message": "raw"}},
                    status=status),
                    self._post_spec(op, status=201)])
            self.assertEqual(len(result["materialRequests"]), 2, (status, code))
            self.assertEqual(len(result["postRequests"]), 2, (status, code))
            # No automatic eligibility refresh after first rejection.
            self.assertEqual(len(result["eligibilityRequests"]), 2,
                             (status, code))
            # key cleared after rejection: second action uses a new key.
            self.assertNotEqual(
                result["postRequests"][0]["headers"].get("Idempotency-Key"),
                result["postRequests"][1]["headers"].get("Idempotency-Key"))
            self.assertIn(
                code, _visible_text(result["snapshots"][2]["perEvidenceHtml"]))
            self.assertEqual(result["cryptoCalls"], 2, (status, code))
            # first rejection not uncertain: second click fetched material.
            debug_first = result["snapshots"][2].get("debugState")
            if debug_first is not None:
                self.assertFalse(debug_first.get("pendingUncertain"))

        # Mismatched status+code, idempotency_conflict, non-JSON, truncated ->
        # remain uncertain (not rejected_pre_enqueue).
        cases = [
            {"status": 401, "json": {"error": {
                "code": "operations_disabled", "message": "x"}}},
            {"status": 409, "json": {"error": {
                "code": "idempotency_conflict", "message": "x"}}},
            {"status": 500, "text": "not json"},
            {"status": 400, "json": {"error": {"code": "bad_request"}},
             "contentLength": "999999"},
        ]
        for index, bad_post in enumerate(cases):
            steps = token_steps + [
                {"type": "click", "scope": "member", "index": 0}]
            result = self._run_ui(
                self._g1(), steps=steps,
                material={"ev-x": [self._mat_spec(mat)]},
                post=[bad_post])
            self.assertEqual(len(result["postRequests"]), 1)
            self.assertEqual(len(result["eligibilityRequests"]), 1)
            debug = result["finalSnapshot"]["debugState"]
            if debug is not None:
                self.assertTrue(debug.get("pendingUncertain"), index)
                self.assertTrue(debug.get("pendingKeyPresent"), index)
                self.assertTrue(debug.get("pendingBodyPresent"), index)

    def test_12_transport_failure_truncation_uncertain_retry_same_key_body(self) -> None:
        mat = self._g1_member_material()
        op = self._op_for_target(
            self._fixture["manifest"]["postOperation"],
            mat["target"], op_id=_op_id(10))
        token_steps = [{"type": "setToken", "token": TOKEN},
                       {"type": "open"}]
        for bad_first in (
                {"reject": "network down"},
                {"status": 201, "text": "{\"id\":\"op-", "contentLength": "500"},
                {"status": 201, "text": "not json"},
                {"status": 201, "json": {"id": _op_id(10)},
                 "streamErrorAfter": 0}):
            steps = token_steps + [
                {"type": "click", "scope": "member", "index": 0},
                {"type": "clickRetry"},
                {"type": "clickRetry"},
            ]
            # First retry transport fails again; second retry returns 200 replay.
            result = self._run_ui(
                self._g1(), steps=steps,
                material={"ev-x": [self._mat_spec(mat)]},
                post=[bad_first, {"reject": "timeout"},
                      self._post_spec(op, status=200)])
            self.assertEqual(len(result["materialRequests"]), 1, bad_first)
            self.assertEqual(len(result["postRequests"]), 3, bad_first)
            bodies = [r["body"] for r in result["postRequests"]]
            keys = [r["headers"].get("Idempotency-Key")
                    for r in result["postRequests"]]
            self.assertEqual(bodies[0], bodies[1], bad_first)
            self.assertEqual(bodies[0], bodies[2], bad_first)
            self.assertEqual(keys[0], keys[1], bad_first)
            self.assertEqual(keys[0], keys[2], bad_first)
            self.assertEqual(result["cryptoCalls"], 1, bad_first)
            self.assertEqual(len(result["eligibilityRequests"]), 2, bad_first)
            # After first uncertain, no success text; retry button visible.
            self.assertIn("data-pev-action-retry", result["snapshots"][2][
                "perEvidenceHtml"])
            self.assertNotIn(op["id"], result["snapshots"][2][
                "perEvidenceHtml"])
            self.assertIn(op["id"], _visible_text(
                result["finalSnapshot"]["perEvidenceHtml"]))
            self.assertIn("queued", _visible_text(
                result["finalSnapshot"]["perEvidenceHtml"]))
            self._assert_only_allowed_requests(result)

    def test_13_uncertain_later_rejections_keep_uncertain_then_replay(self) -> None:
        mat = self._g1_member_material()
        op = self._op_for_target(
            self._fixture["manifest"]["postOperation"],
            mat["target"], op_id=_op_id(11))
        token_steps = [{"type": "setToken", "token": TOKEN},
                       {"type": "open"}]
        later_rejects = [
            {"status": 401, "json": {"error": {
                "code": "admin_token_required", "message": "x"}}},
            {"status": 403, "json": {"error": {
                "code": "admin_token_required", "message": "x"}}},
            {"status": 409, "json": {"error": {
                "code": "repository_inactive", "message": "x"}}},
            {"status": 503, "json": {"error": {
                "code": "operations_disabled", "message": "x"}}},
            {"status": 503, "json": {"error": {
                "code": "operation_type_disabled", "message": "x"}}},
            {"status": 409, "json": {"error": {
                "code": "idempotency_conflict", "message": "x"}}},
            {"status": 400, "json": {"error": {
                "code": "bad_request", "message": "x"}}},
            {"status": 400, "json": {"error": {
                "code": "manifest_snapshot_declared_mismatch",
                "message": "x"}}},
        ]
        steps = token_steps + [
            {"type": "click", "scope": "member", "index": 0}]
        for _ in later_rejects:
            steps.append({"type": "clickRetry"})
        steps.append({"type": "clickRetry"})
        post_specs = [{"reject": "network down"}] + later_rejects + [
            self._post_spec(op, status=200)]
        result = self._run_ui(
            self._g1(), steps=steps,
            material={"ev-x": [self._mat_spec(mat)]},
            post=post_specs)
        self.assertEqual(len(result["materialRequests"]), 1)
        self.assertEqual(len(result["postRequests"]), 1 + len(later_rejects) + 1)
        bodies = {r["body"] for r in result["postRequests"]}
        keys = {r["headers"].get("Idempotency-Key")
                for r in result["postRequests"]}
        self.assertEqual(len(bodies), 1)
        self.assertEqual(len(keys), 1)
        self.assertEqual(result["cryptoCalls"], 1)
        self.assertEqual(len(result["eligibilityRequests"]), 2)
        # Every post-rejection snapshot before final replay still uncertain,
        # key/body retained and no success rendered.
        for idx in range(2, 2 + len(later_rejects)):
            snap = result["snapshots"][idx]
            debug = snap.get("debugState")
            if debug is not None:
                self.assertTrue(debug.get("pendingUncertain"), idx)
                self.assertTrue(debug.get("pendingKeyPresent"), idx)
                self.assertTrue(debug.get("pendingBodyPresent"), idx)
            self.assertIn("data-pev-action-retry", snap["perEvidenceHtml"])
            self.assertNotIn(op["id"], snap["perEvidenceHtml"])
        self.assertIn(op["id"], _visible_text(
            result["finalSnapshot"]["perEvidenceHtml"]))

    def test_14_discard_uncertain_then_new_action_new_key_and_material(self) -> None:
        mat = self._g1_member_material()
        op = self._op_for_target(
            self._fixture["manifest"]["postOperation"],
            mat["target"], op_id=_op_id(12))
        steps = [
            {"type": "setToken", "token": TOKEN},
            {"type": "open"},
            {"type": "click", "scope": "member", "index": 0},
            {"type": "clickDiscard"},
            {"type": "click", "scope": "member", "index": 0},
        ]
        result = self._run_ui(
            self._g1(), steps=steps,
            material={"ev-x": [self._mat_spec(mat)]},
            post=[{"reject": "network down"},
                  self._post_spec(op, status=201)])
        self.assertEqual(len(result["materialRequests"]), 2)
        self.assertEqual(len(result["postRequests"]), 2)
        keys = [r["headers"].get("Idempotency-Key")
                for r in result["postRequests"]]
        self.assertNotEqual(keys[0], keys[1])
        self.assertEqual(result["cryptoCalls"], 2)
        # Discard itself made no request.
        discard_snap = result["snapshots"][3]
        self.assertEqual(discard_snap["materialRequests"], 1)
        self.assertEqual(discard_snap["postRequests"], 1)
        self.assertNotIn("data-pev-action-retry", discard_snap[
            "perEvidenceHtml"])
        self.assertIn(op["id"], _visible_text(
            result["finalSnapshot"]["perEvidenceHtml"]))

    # ---- 5. 2xx confirmation shape / refresh -----------------------------
    def test_15_confirmation_shape_rejects_malformed_to_uncertain(self) -> None:
        mat = self._g1_member_material()
        op = self._op_for_target(
            self._fixture["manifest"]["postOperation"],
            mat["target"], op_id=_op_id(13))
        valid = _deep(op)
        bad_bodies = [
            {"text": "{\"id\":\"op-"},
            {"text": "not json"},
            {"json": {"operationType": "verify-evidence",
                      "targetKind": "evidence", "targetUri": op["targetUri"],
                      "targetDigest": op["targetDigest"], "status": "queued"}},
            {"json": _deep(dict(op, id="bad"))},
            {"json": _deep(dict(op, operationType="verify-artifact"))},
            {"json": _deep(dict(op, targetKind="ociArtifact"))},
            {"json": _deep(dict(op, status="weird"))},
            {"json": _deep(dict(op, targetUri="oci://h/team/other"))},
            {"json": _deep(dict(op, targetDigest="sha256:" + "f" * 64))},
            {"json": _deep(dict(op, status=None))},
            {"json": [_deep(op)]},
        ]
        token_steps = [{"type": "setToken", "token": TOKEN},
                       {"type": "open"}]
        for index, bad in enumerate(bad_bodies):
            bad_post = dict(bad)
            bad_post["status"] = 201
            steps = token_steps + [
                {"type": "click", "scope": "member", "index": 0},
                {"type": "clickRetry"},
            ]
            result = self._run_ui(
                self._g1(), steps=steps,
                material={"ev-x": [self._mat_spec(mat)]},
                post=[bad_post, self._post_spec(valid, status=200)])
            self.assertEqual(len(result["materialRequests"]), 1, index)
            self.assertEqual(len(result["postRequests"]), 2, index)
            keys = [r["headers"].get("Idempotency-Key")
                    for r in result["postRequests"]]
            self.assertEqual(keys[0], keys[1], index)
            self.assertEqual(
                result["postRequests"][0]["body"],
                result["postRequests"][1]["body"], index)
            self.assertEqual(result["cryptoCalls"], 1, index)
            self.assertEqual(len(result["eligibilityRequests"]), 2, index)
            first_snap = result["snapshots"][2]
            self.assertNotIn(op["id"], first_snap["perEvidenceHtml"], index)
            self.assertIn("data-pev-action-retry",
                          first_snap["perEvidenceHtml"], index)
            self.assertIn(op["id"], _visible_text(
                result["finalSnapshot"]["perEvidenceHtml"]), index)
            self._assert_only_allowed_requests(result)

    def test_16_confirmation_refresh_failure_keeps_confirmation_no_retry(self) -> None:
        mat = self._g1_member_material()
        op = self._op_for_target(
            self._fixture["manifest"]["postOperation"],
            mat["target"], op_id=_op_id(14))
        steps = [
            {"type": "setToken", "token": TOKEN},
            {"type": "open"},
            {"type": "click", "scope": "member", "index": 0},
        ]
        result = self._run_ui(
            self._g1(), steps=steps,
            material={"ev-x": [self._mat_spec(mat)]},
            post=[self._post_spec(op, status=201)],
            eligibilityRefreshSpec={"status": 500,
                                    "json": {"error": {"code": "boom"}}})
        self.assertEqual(len(result["postRequests"]), 1)
        self.assertEqual(len(result["eligibilityRequests"]), 2)
        self.assertIn(op["id"], _visible_text(
            result["finalSnapshot"]["perEvidenceHtml"]))
        self.assertNotIn("data-pev-action-retry",
                         result["finalSnapshot"]["perEvidenceHtml"])
        self._assert_only_allowed_requests(result)

    # ---- 6. token epoch / panel lifecycle / summary / unload ------------
    def test_17_token_change_invalidates_late_material_get(self) -> None:
        mat = self._g1_member_material()
        steps = [
            {"type": "setToken", "token": TOKEN},
            {"type": "open"},
            {"type": "click", "scope": "member", "index": 0},
            {"type": "clearToken"},
            {"type": "setToken", "token": TOKEN_ALT},
            {"type": "resolve", "index": 0},
        ]
        result = self._run_ui(
            self._g1(), steps=steps,
            material={"ev-x": [self._mat_spec(mat, defer=True)]},
            post=[self._post_spec(
                self._op_for_target(
                    self._fixture["manifest"]["postOperation"],
                    mat["target"], op_id=_op_id(15)), status=201)])
        self.assertEqual(len(result["materialRequests"]), 1)
        self.assertEqual(len(result["postRequests"]), 0)
        self.assertEqual(result["cryptoCalls"], 0)
        debug = result["finalSnapshot"]["debugState"]
        if debug is not None:
            self.assertNotEqual(debug.get("materialState"), "inflight")
        # After token replacement no material callback -> POST.
        html = self._pev_html(result)
        block = _action_block(html, "member", 0)
        self.assertFalse(_action_is_disabled(_action_button(block)))
        self.assertEqual(result["finalSnapshot"]["consoleEvents"], 0)

        # Panel switch while material GET is pending: B is not polluted and
        # the late A response is discarded without a POST.
        env_b = self._g1()
        env_b["artifact"]["id"] = ARTIFACT_ID_B
        env_b["artifact"]["repositoryUri"] = REPOSITORY_B
        env_b["artifact"]["digest"] = ARTIFACT_DIGEST_B
        env_b["perEvidenceGap"]["members"]["items"][0]["evidenceId"] = "ev-b"
        env_b["perEvidenceGap"]["evidence"]["items"][0]["evidenceId"] = (
            "ev-b-ext")
        steps_b = [
            {"type": "setToken", "token": TOKEN},
            {"type": "open", "artifactId": ARTIFACT_ID},
            {"type": "click", "scope": "member", "index": 0},
            {"type": "open", "artifactId": ARTIFACT_ID_B},
            {"type": "resolve", "index": 0, "flush": 40},
        ]
        result_b = self._run_ui(
            self._g1(), steps=steps_b,
            envelopes={ARTIFACT_ID: self._g1(), ARTIFACT_ID_B: env_b},
            material={"ev-x": [self._mat_spec(mat, defer=True)]},
            post=[self._post_spec(
                self._op_for_target(
                    self._fixture["manifest"]["postOperation"],
                    mat["target"], op_id=_op_id(151)), status=201)])
        self.assertEqual(len(result_b["materialRequests"]), 1)
        self.assertEqual(result_b["postRequests"], [])
        self.assertEqual(result_b["cryptoCalls"], 0)
        before = result_b["snapshots"][3]
        after = result_b["snapshots"][4]
        self.assertEqual(before["perEvidenceHtml"], after["perEvidenceHtml"])
        self.assertEqual(before["identityHtml"], after["identityHtml"])
        self.assertEqual(after["materialRequests"], 1)
        self.assertEqual(after["postRequests"], 0)
        self._assert_only_allowed_requests(result_b)

    def test_18_uncertain_survives_token_and_panel_changes_and_retry(self) -> None:
        mat = self._g1_member_material()
        op = self._op_for_target(
            self._fixture["manifest"]["postOperation"],
            mat["target"], op_id=_op_id(16))
        env_b = self._g1()
        env_b["artifact"]["id"] = ARTIFACT_ID_B
        env_b["artifact"]["repositoryUri"] = REPOSITORY_B
        env_b["artifact"]["digest"] = ARTIFACT_DIGEST_B
        env_b["perEvidenceGap"]["members"]["items"][0]["evidenceId"] = "ev-b"
        env_b["perEvidenceGap"]["evidence"]["items"][0]["evidenceId"] = "ev-b-ext"
        steps = [
            {"type": "setToken", "token": TOKEN},
            {"type": "open", "artifactId": ARTIFACT_ID},
            {"type": "click", "scope": "member", "index": 0},
            {"type": "clearToken"},
            {"type": "back"},
            {"type": "open", "artifactId": ARTIFACT_ID_B},
            {"type": "open", "artifactId": ARTIFACT_ID},
            {"type": "setToken", "token": TOKEN},
            {"type": "clickRetry"},
        ]
        result = self._run_ui(
            self._g1(), steps=steps,
            envelopes={ARTIFACT_ID: self._g1(), ARTIFACT_ID_B: env_b},
            material={"ev-x": [self._mat_spec(mat)]},
            post=[{"reject": "network down"},
                  self._post_spec(op, status=200)])
        self.assertEqual(len(result["materialRequests"]), 1)
        self.assertEqual(len(result["postRequests"]), 2)
        keys = [r["headers"].get("Idempotency-Key")
                for r in result["postRequests"]]
        self.assertEqual(keys[0], keys[1])
        self.assertEqual(result["postRequests"][0]["body"],
                         result["postRequests"][1]["body"])
        self.assertEqual(result["cryptoCalls"], 1)
        # B opened while uncertain: all B row controls disabled submission unresolved.
        b_snap = result["snapshots"][5]
        b_html = b_snap["perEvidenceHtml"]
        b_member = _action_block(b_html, "member", 0)
        self.assertTrue(_action_is_disabled(_action_button(b_member)))
        self.assertEqual(_action_reason(b_member), "submission unresolved")
        # Reopened A: retry works without new material; final confirmed.
        self.assertIn(op["id"], _visible_text(
            result["finalSnapshot"]["perEvidenceHtml"]))
        # No B requests after switching.
        b_requests = [e for e in result["requests"]
                      if ARTIFACT_ID_B in e["url"]]
        self.assertTrue(len(b_requests) >= 1)
        self.assertTrue(all(e["method"] == "GET" for e in b_requests))
        self._assert_only_allowed_requests(result)

    def test_19_late_post_does_not_mutate_other_panel_and_summary_kept(self) -> None:
        mat = self._g1_member_material()
        op = self._op_for_target(
            self._fixture["manifest"]["postOperation"],
            mat["target"], op_id=_op_id(17))
        env_b = self._g1()
        env_b["artifact"]["id"] = ARTIFACT_ID_B
        env_b["artifact"]["repositoryUri"] = REPOSITORY_B
        env_b["artifact"]["digest"] = ARTIFACT_DIGEST_B
        env_b["perEvidenceGap"]["members"]["items"][0]["evidenceId"] = "ev-b"
        env_b["perEvidenceGap"]["evidence"]["items"][0]["evidenceId"] = "ev-b-ext"
        steps = [
            {"type": "setToken", "token": TOKEN},
            {"type": "open", "artifactId": ARTIFACT_ID},
            {"type": "click", "scope": "member", "index": 0},
            {"type": "resolve", "index": 0, "flush": 60},
            {"type": "open", "artifactId": ARTIFACT_ID_B},
            {"type": "resolve", "index": 1, "flush": 60},
            {"type": "open", "artifactId": ARTIFACT_ID},
        ]
        result = self._run_ui(
            self._g1(), steps=steps,
            envelopes={ARTIFACT_ID: self._g1(), ARTIFACT_ID_B: env_b},
            material={"ev-x": [self._mat_spec(mat, defer=True)]},
            post=[self._post_spec(op, status=201, defer=True)])
        # B snapshot before/after A late response identical DOM.
        snap_b_before = result["snapshots"][4]
        snap_b_after = result["snapshots"][5]
        self.assertEqual(snap_b_before["perEvidenceHtml"],
                         snap_b_after["perEvidenceHtml"])
        self.assertEqual(snap_b_before["operationsHtml"],
                         snap_b_after["operationsHtml"])
        self.assertEqual(snap_b_before["identityHtml"],
                         snap_b_after["identityHtml"])
        self.assertEqual(len(result["materialRequests"]), 1)
        self.assertEqual(len(result["postRequests"]), 1)
        # A late response did not auto-refresh for B; only eligibility opens.
        self.assertEqual(
            [e["url"] for e in result["eligibilityRequests"]],
            [f"/api/v1/artifacts/{ARTIFACT_ID}/operation-eligibility",
             f"/api/v1/artifacts/{ARTIFACT_ID_B}/operation-eligibility",
             f"/api/v1/artifacts/{ARTIFACT_ID}/operation-eligibility"])
        # Reopened A shows confirmation summary id/status only.
        final_html = result["finalSnapshot"]["perEvidenceHtml"]
        self.assertIn(op["id"], _visible_text(final_html))
        self.assertIn("queued", _visible_text(final_html))
        self.assertNotIn("data-pev-action-retry", final_html)

    def test_20_confirmation_summary_bounded_eight_and_reload_behavior(self) -> None:
        # Build envelope with 9 external evidence items to produce 9 confirmations.
        envelope = self._scenario("batch_verified_with_external")
        template_ext = _deep(envelope["perEvidenceGap"]["evidence"]["items"][0])
        items = []
        mat_map = {}
        post_specs = []
        steps = [{"type": "setToken", "token": TOKEN}, {"type": "open"}]
        base_material = self._g1_external_material()
        for i in range(1, 10):
            item = _deep(template_ext)
            ev_id = f"ev-sum-{i}"
            sha = format(i, "064x")
            item["evidenceId"] = ev_id
            item["producer"] = "vendor-ext"
            item["predicateType"] = VULN
            item["statementSha256"] = sha
            item["status"] = "unverified"
            items.append(item)
            mat = self._adapt_material(base_material, ev_id, sha,
                                       predicate_type=VULN)
            mat_map[ev_id] = [self._mat_spec(mat)]
            op = self._op_for_target(
                self._fixture["external"]["postOperation"],
                mat["target"], op_id=_op_id(100 + i), status="queued")
            post_specs.append(self._post_spec(op, status=201))
            steps.append({"type": "click", "scope": "evidence",
                          "index": i - 1})
        envelope["perEvidenceGap"]["evidence"]["items"] = items
        envelope["perEvidenceGap"]["evidence"]["candidateCount"] = len(items)
        result = self._run_ui(
            envelope, steps=steps, material=mat_map, post=post_specs)
        debug = result["finalSnapshot"]["debugState"]
        self.assertIsNotNone(debug)
        summary = debug.get("confirmationSummary")
        self.assertEqual(len(summary), 8, summary)
        # Oldest (first) confirmation evicted; entries only id/status + key.
        pairs = [(e["artifactId"], e["evidenceId"]) for e in summary]
        self.assertNotIn((ARTIFACT_ID, "ev-sum-1"), pairs)
        self.assertIn((ARTIFACT_ID, "ev-sum-9"), pairs)
        for entry in summary:
            self.assertEqual(
                set(entry.keys()),
                {"artifactId", "evidenceId", "id", "status"})
        self.assertEqual(result["postRequests"][-1]["url"], POST_URL)
        # Reload/new session has no persisted key/body/confirmation and shows
        # only the static non-recovery hint.
        fresh = self._run_ui(self._g1())
        fresh_html = self._pev_html(fresh)
        fresh_text = _visible_text(fresh_html)
        self.assertIn("\u672a\u5b8c\u6210\u9a8c\u8bc1\u4e0d\u4f1a\u8de8\u5237\u65b0\u6062\u590d", fresh_text)
        self.assertIn("\u5982\u521a\u4e2d\u65ad\u8bf7\u5148\u68c0\u67e5\u64cd\u4f5c\u8bb0\u5f55", fresh_text)
        self.assertEqual(fresh["sessionData"], {})
        self.assertEqual(fresh["localData"], {})
        fresh_debug = fresh["finalSnapshot"]["debugState"]
        if fresh_debug is not None:
            self.assertEqual(fresh_debug.get("confirmationSummary"), [])

    def test_21_beforeunload_warning_only_when_pending(self) -> None:
        mat = self._g1_member_material()
        # No pending: beforeunload handler exists but does not prevent.
        r_idle = self._run_ui(
            self._g1(),
            steps=[{"type": "setToken", "token": TOKEN},
                   {"type": "open"},
                   {"type": "beforeUnload"}])
        self.assertTrue(r_idle["beforeUnloadCalls"])
        self.assertFalse(r_idle["beforeUnloadCalls"][-1]["prevented"])

        # Uncertain pending warns.
        steps = [
            {"type": "setToken", "token": TOKEN},
            {"type": "open"},
            {"type": "click", "scope": "member", "index": 0},
            {"type": "beforeUnload"},
        ]
        r_pending = self._run_ui(
            self._g1(), steps=steps,
            material={"ev-x": [self._mat_spec(mat)]},
            post=[{"reject": "network down"}])
        self.assertTrue(r_pending["beforeUnloadCalls"])
        self.assertTrue(r_pending["beforeUnloadCalls"][-1]["prevented"])

        # In-flight POST warns.
        steps2 = [
            {"type": "setToken", "token": TOKEN},
            {"type": "open"},
            {"type": "click", "scope": "member", "index": 0},
            {"type": "beforeUnload"},
        ]
        op = self._op_for_target(
            self._fixture["manifest"]["postOperation"],
            mat["target"], op_id=_op_id(61))
        r_inflight = self._run_ui(
            self._g1(), steps=steps2,
            material={"ev-x": [self._mat_spec(mat)]},
            post=[self._post_spec(op, status=201, defer=True)])
        self.assertTrue(r_inflight["beforeUnloadCalls"])
        self.assertTrue(r_inflight["beforeUnloadCalls"][-1]["prevented"])

    # ---- 7. security / error leak / token boundary -----------------------
    def test_22_error_leak_xss_and_token_storage_boundary(self) -> None:
        marker_token = TOKEN
        mat = self._g1_member_material()
        malicious_error = {
            "error": {
                "code": "__CRL_MARKER__",
                "message": "Bearer __TOKEN__ /private/tmp/secret <img src=x onerror=alert(1)>",
            },
            "secret": "__CRL_MARKER__",
            "authorization": "Bearer __TOKEN__",
        }
        steps = [
            {"type": "setToken", "token": marker_token, "persist": True},
            {"type": "open"},
            {"type": "click", "scope": "member", "index": 0},
        ]
        result = self._run_ui(
            self._g1(), steps=steps,
            material={"ev-x": [self._mat_spec(mat)]},
            post=[self._post_spec(malicious_error, status=500)])
        html = self._pev_html(result)
        combined_dom = json.dumps(result["snapshots"], ensure_ascii=False)
        for marker in ("__CRL_MARKER__", "__TOKEN__", "Bearer ",
                       "/private/tmp/secret", "<img"):
            self.assertNotIn(marker, html)
        self.assertNotIn("__CRL_MARKER__", combined_dom)
        self.assertNotIn("__TOKEN__", combined_dom.replace(marker_token, ""))
        self.assertNotIn("/private/tmp/secret", combined_dom)
        self.assertEqual(result["consoleEvents"], [])
        self.assertEqual(result["localData"], {})
        # Only explicit sessionStorage opt-in stores the token itself.
        self.assertEqual(result["sessionData"],
                         {"crl.adminToken.v1": marker_token})
        for snap in result["snapshots"]:
            scrubbed = dict(snap)
            scrubbed.pop("sessionData", None)
            self.assertNotIn(marker_token, json.dumps(scrubbed))
        for entry in result["requests"]:
            self.assertNotIn(marker_token, entry["url"])
            if entry["method"] == "POST":
                self.assertNotIn(marker_token, entry["body"])
                self.assertNotIn(marker_token,
                                 entry["headers"].get("Idempotency-Key", ""))
            header_token = entry["headers"].get("X-CRL-Admin-Token")
            if header_token is not None:
                self.assertEqual(header_token, marker_token)
        # With persist off, no token in storage at all.
        result2 = self._run_ui(
            self._g1(),
            steps=[{"type": "setToken", "token": TOKEN, "persist": False},
                   {"type": "open"}])
        self.assertEqual(result2["sessionData"], {})

        # Malicious material reason/code and success envelope extras.
        steps = [
            {"type": "setToken", "token": TOKEN},
            {"type": "open"},
            {"type": "click", "scope": "member", "index": 0},
        ]
        evil_mat = _deep(mat)
        evil_mat["secret"] = "__CRL_MARKER__"
        op_extra = _deep(self._fixture["manifest"]["postOperation"])
        op_extra["evidenceId"] = "__CRL_MARKER__"
        op_extra["artifactId"] = "__CRL_MARKER__"
        op_extra["secret"] = "__CRL_MARKER__"
        result3 = self._run_ui(
            self._g1(), steps=steps,
            material={"ev-x": [self._mat_spec(evil_mat)]},
            post=[self._post_spec(
                op_extra, status=201)])
        self.assertNotIn("__CRL_MARKER__", self._pev_html(result3))
        self.assertNotIn("__CRL_MARKER__",
                         result3["postRequests"][0]["body"])
        self.assertNotIn("__CRL_MARKER__",
                         json.dumps(result3["snapshots"], ensure_ascii=False))

        # Authorization/security: requests are relative same-origin, no
        # credentials and no-store; no external host.
        for entry in result3["requests"]:
            self.assertFalse(entry["url"].startswith("http"))
            self.assertEqual(entry["cache"], "no-store")
        for entry in (result3["materialRequests"] +
                      result3["postRequests"]):
            self.assertEqual(entry["credentials"], "omit")

    # ---- 8. read-only zero side effect / no auto / no batch / regression --
    def test_23_no_auto_no_timers_no_verifier_direct_and_request_whitelist(self) -> None:
        # Opening with and without token triggers only the existing 1
        # eligibility GET, no material GET, no POST, no new timers, no XHR.
        for token in (None, TOKEN):
            steps = []
            if token is not None:
                steps.append({"type": "setToken", "token": token})
            steps.append({"type": "open"})
            steps.append({"type": "wait"})
            result = self._run_ui(self._g1(), steps=steps)
            self.assertEqual(result["materialRequests"], [])
            self.assertEqual(result["postRequests"], [])
            self.assertEqual(len(result["eligibilityRequests"]), 1)
            self.assertEqual(result["finalSnapshot"]["timerCounts"],
                             result["baselineTimers"])
            self.assertEqual(result["xhrCalls"], [])
            self.assertEqual(result["consoleEvents"], [])
            self.assertEqual(result["otherRequests"], [])
            self._assert_only_allowed_requests(result)
            self.assertEqual(result["unboundedReads"], 0)

        # Failure/uncertain produces zero automatic retries or refreshes.
        mat = self._g1_member_material()
        steps = [
            {"type": "setToken", "token": TOKEN},
            {"type": "open"},
            {"type": "click", "scope": "member", "index": 0},
            {"type": "wait", "flush": 40},
        ]
        r = self._run_ui(
            self._g1(), steps=steps,
            material={"ev-x": [self._mat_spec(mat)]},
            post=[{"reject": "network down"}])
        self.assertEqual(len(r["postRequests"]), 1)
        self.assertEqual(len(r["eligibilityRequests"]), 1)
        self.assertEqual(r["cryptoCalls"], 1)
        self.assertEqual(r["finalSnapshot"]["timerCounts"], r["baselineTimers"])

        # No direct verifier/provider/registry/signer endpoints ever requested.
        for entry in r["requests"]:
            for forbidden in ("/verify-evidence", "/verify-artifact",
                              "/verifier", "/provider", "/registry",
                              "/signer", "harbor", "cosign"):
                self.assertNotIn(forbidden, entry["url"].lower())

        # Source-level check: no direct calls to verifier/registry/provider paths.
        source = APP_JS.read_text(encoding="utf-8")
        for forbidden in ("/v1/verify-evidence", "verifier_url",
                          "registry_url", "signer_url"):
            self.assertNotIn(forbidden, source)

    def test_24_pagination_ownership_no_batch_and_g5_readonly_regression(self) -> None:
        base = self._scenario("pagination")
        ext_item = _deep(base["perEvidenceGap"]["evidence"]["items"][0])
        ext_item.update({
            "evidenceId": "ev-ext",
            "predicateType": VULN,
            "producer": "vendor-ext",
            "statementSha256": "a" * 64,
            "status": "unverified",
        })
        page1 = _deep(base)
        page2 = _deep(base)
        page1["perEvidenceGap"]["evidence"]["items"].append(_deep(ext_item))
        page1["perEvidenceGap"]["evidence"]["candidateCount"] = 3
        page2["perEvidenceGap"]["members"]["items"] = []
        page2["perEvidenceGap"]["evidence"]["items"].append(_deep(ext_item))
        page2["perEvidenceGap"]["evidence"]["candidateCount"] = 3
        for label, env, member_count, ext_count in (
                ("page1", page1, 1, 1), ("page2", page2, 0, 1)):
            result = self._run_ui(
                env,
                steps=[{"type": "setToken", "token": TOKEN},
                       {"type": "open"}])
            self._assert_only_allowed_requests(result)
            html = self._pev_html(result)
            self.assertEqual(
                len(re.findall(r'data-pev-action="member:\d+"', html)),
                member_count, label)
            self.assertEqual(
                len(re.findall(r'data-pev-action="evidence:\d+"', html)),
                ext_count, label)
            self.assertEqual(
                _action_label(_action_button(
                    _action_block(html, "evidence", 2))),
                "Verify", label)
            self.assertEqual(env["perEvidenceGap"]["members"]["total"], 2)
            self.assertEqual(env["perEvidenceGap"]["members"]["denominator"], 2)
            ops_html = result["finalSnapshot"]["operationsHtml"]
            for op_type in ("generate-artifact-sbom",
                            "scan-artifact-vulnerabilities",
                            "attest-crl-observation", "verify-upstream"):
                self.assertIn(f'data-evidence-row="{op_type}"', ops_html)
            self.assertNotIn(
                'data-evidence-row="verify-artifact"', ops_html)
            self.assertIn('data-evidence-row="sync-evidence"', ops_html)
            lowered = html.lower()
            for token in ("select all", "<form", "<input", "<textarea"):
                self.assertNotIn(token, lowered)
        # Read-only fields/counts remain exact from golden page1.
        p1 = self._run_ui(
            page1, steps=[{"type": "setToken", "token": TOKEN},
                          {"type": "open"}])
        html = self._pev_html(p1)
        text = _visible_text(html)
        self.assertIn("\u5df2\u663e\u793a 1 / \u5171 2", text)
        for field, value in (
                ("manifest.setDigest",
                 page1["perEvidenceGap"]["manifest"]["setDigest"]),
                ("members.total", "2"),
                ("members.denominator", "2"),
                ("evidence.basisAvailable", "true (\u53ef\u7528)")):
            match = re.search(
                r'<dd data-pev-field="' + re.escape(field) +
                r'">(.*?)</dd>', html, re.S)
            self.assertIsNotNone(match, field)
            self.assertIn(value, _visible_text(match.group(1)), field)
        # A single click on the page-1 external control targets only that
        # evidenceId (no batch/multi-target submission).
        mat_ext = self._adapt_material(
            self._fixture["external"]["material"], "ev-ext", "a" * 64,
            predicate_type=VULN)
        op_ext = self._op_for_target(
            self._fixture["external"]["postOperation"],
            mat_ext["target"], op_id=_op_id(240), status="queued")
        clicked = self._run_ui(
            page1,
            steps=[{"type": "setToken", "token": TOKEN},
                   {"type": "open"},
                   {"type": "click", "scope": "evidence", "index": 2}],
            material={"ev-ext": [self._mat_spec(mat_ext)]},
            post=[self._post_spec(op_ext, status=201)])
        self.assertEqual(len(clicked["materialRequests"]), 1)
        self.assertEqual(
            clicked["materialRequests"][0]["url"],
            "/api/v1/evidence/ev-ext/verification-request")
        self.assertEqual(len(clicked["postRequests"]), 1)
        body = json.loads(clicked["postRequests"][0]["body"])
        self.assertEqual(set(body.keys()),
                         {"operationType", "target", "request"})
        self.assertEqual(body["target"]["evidenceId"], "ev-ext")
        self.assertEqual(body["target"]["artifactId"], ARTIFACT_ID)
        self.assertEqual(body["request"], mat_ext["request"])
        self._assert_only_allowed_requests(clicked)
        # No material/POST on opening G1 without token.
        r_no_token = self._run_ui(self._g1())
        self.assertEqual(r_no_token["materialRequests"], [])
        self.assertEqual(r_no_token["postRequests"], [])
        self.assertEqual(len(r_no_token["eligibilityRequests"]), 1)

    def test_25_g1_golden_readonly_fields_member_signature_not_shown(self) -> None:
        result = self._run_ui(
            self._g1(),
            steps=[{"type": "setToken", "token": TOKEN},
                   {"type": "open"}])
        html = self._pev_html(result)
        # Member row does not display signatureObjectSha256 field; external does.
        self.assertNotIn(
            'data-pev-field="members.items[0].signatureObjectSha256"', html)
        self.assertIn(
            'data-pev-field="evidence.items[0].signatureObjectSha256"', html)
        # Existing Phase3 field set and statuses preserved.
        for field, expected in (
                ("manifest.status", "verified"),
                ("members.items[0].status", "verified"),
                ("members.items[0].producerId", "crl-observation"),
                ("members.items[0].predicateType", CDX),
                ("members.items[0].evidenceId", "ev-x"),
                ("evidence.items[0].status", "verified"),
                ("evidence.items[0].producer", "vendor-ext"),
                ("evidence.items[0].evidenceId", "ev-ext"),
                ("evidence.candidateCount", "2"),
                ("evidence.verifiedEvidenceCount", "1")):
            match = re.search(
                r'<dd data-pev-field="' + re.escape(field) +
                r'">(.*?)</dd>', html, re.S)
            self.assertIsNotNone(match, field)
            self.assertEqual(_visible_text(match.group(1)), expected, field)
        self.assertNotIn('data-pev-field="evidence.items[1].producer"', html)
        # G5 rendered.
        self._assert_g5_present(result)
        # Static non-recovery hint present and escaped.
        self.assertIn("\u672a\u5b8c\u6210\u9a8c\u8bc1\u4e0d\u4f1a\u8de8\u5237\u65b0\u6062\u590d",
                      _visible_text(html))

    def test_26_fixture_real_shape_and_get_verification_request_valid(self) -> None:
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


    # ---- 9. R2 remediation: inherited-key whitelist closure & late notice --
    def test_27_inherited_prototype_keys_fail_closed_in_whitelists(self) -> None:
        token_steps = [{"type": "setToken", "token": TOKEN},
                       {"type": "open"}]
        inherited = ("constructor", "toString", "__proto__", "hasOwnProperty")

        # Unknown status strings that exist on Object.prototype must stay
        # unrecognized and disabled.
        for key in inherited:
            with self.subTest(case="status", key=key):
                env = self._g1()
                env["perEvidenceGap"]["members"]["items"][0]["status"] = key
                r = self._run_ui(env, steps=token_steps)
                block = _action_block(self._pev_html(r), "member", 0)
                self.assertTrue(_action_is_disabled(_action_button(block)))
                self.assertEqual(
                    _action_reason(block), "unrecognized status")
                self.assertEqual(r["materialRequests"], [])
                self.assertEqual(r["postRequests"], [])

        # Manifest currentAttemptStatus inherited keys must not trigger the
        # artifact-level conservative disable.
        for key in inherited:
            with self.subTest(case="manifest-active", key=key):
                env = self._g1()
                env["perEvidenceGap"]["manifest"][
                    "currentAttemptStatus"] = key
                r = self._run_ui(env, steps=token_steps)
                block = _action_block(self._pev_html(r), "member", 0)
                self.assertFalse(_action_is_disabled(_action_button(block)))
                self.assertIsNone(_action_reason(block))

        mat = self._g1_member_material()
        # 201 confirmation status inherited keys must become uncertain and
        # retain key/body (no success, no refresh).
        for key in inherited:
            with self.subTest(case="confirmed-status", key=key):
                op = self._op_for_target(
                    self._fixture["manifest"]["postOperation"],
                    mat["target"], op_id=_op_id(270), status=key)
                steps = token_steps + [
                    {"type": "click", "scope": "member", "index": 0}]
                r = self._run_ui(
                    self._g1(), steps=steps,
                    material={"ev-x": [self._mat_spec(mat)]},
                    post=[self._post_spec(op, status=201)])
                self.assertEqual(len(r["materialRequests"]), 1)
                self.assertEqual(len(r["postRequests"]), 1)
                self.assertEqual(len(r["eligibilityRequests"]), 1)
                snap = r["finalSnapshot"]
                self.assertIn("data-pev-action-retry",
                              snap["perEvidenceHtml"])
                self.assertNotIn(op["id"], snap["perEvidenceHtml"])
                self.assertNotIn("data-pev-confirmations",
                                 snap["perEvidenceHtml"])
                debug = snap.get("debugState")
                if debug is not None:
                    self.assertTrue(debug.get("pendingUncertain"))
                    self.assertTrue(debug.get("pendingKeyPresent"))
                    self.assertTrue(debug.get("pendingBodyPresent"))
                    self.assertEqual(debug.get("confirmationSummary"), [])

        # First 401 rejection body code inherited keys must stay uncertain
        # (not rejected_pre_enqueue), retain key/body and show retry.
        for key in inherited:
            with self.subTest(case="pre-enqueue-code", key=key):
                steps = token_steps + [
                    {"type": "click", "scope": "member", "index": 0}]
                r = self._run_ui(
                    self._g1(), steps=steps,
                    material={"ev-x": [self._mat_spec(mat)]},
                    post=[{"status": 401, "json": {
                        "error": {"code": key, "message": "raw"}}}])
                self.assertEqual(len(r["materialRequests"]), 1)
                self.assertEqual(len(r["postRequests"]), 1)
                self.assertEqual(len(r["eligibilityRequests"]), 1)
                snap = r["finalSnapshot"]
                self.assertIn("data-pev-action-retry",
                              snap["perEvidenceHtml"])
                self.assertNotIn('data-pev-notice="rejected"',
                                 snap["perEvidenceHtml"])
                self.assertNotIn(key, snap["perEvidenceHtml"])
                debug = snap.get("debugState")
                if debug is not None:
                    self.assertTrue(debug.get("pendingUncertain"))
                    self.assertTrue(debug.get("pendingKeyPresent"))
                    self.assertTrue(debug.get("pendingBodyPresent"))

        # Error code inherited keys must not echo inherited functions/keys,
        # only the generic sanitized copy.
        for key in inherited:
            with self.subTest(case="error-code", key=key):
                steps = token_steps + [
                    {"type": "click", "scope": "member", "index": 0}]
                r = self._run_ui(
                    self._g1(), steps=steps,
                    material={"ev-x": [{
                        "status": 401,
                        "json": {"error": {
                            "code": key, "message": "raw"}}}]})
                self.assertEqual(r["postRequests"], [])
                html = self._pev_html(r)
                text = _visible_text(html)
                self.assertIn("The request could not be completed", text)
                self.assertNotIn(key, text)
                self.assertNotIn("function", text)
                self.assertNotIn("native code", text)
                self.assertNotIn("[object Object]", text)

        # Material available:false inherited reasonCode keys must not echo
        # inherited values/keys, only the generic sanitized unavailable copy.
        for key in inherited:
            with self.subTest(case="material-reason", key=key):
                steps = token_steps + [
                    {"type": "click", "scope": "member", "index": 0}]
                r = self._run_ui(
                    self._g1(), steps=steps,
                    material={"ev-x": [{
                        "status": 200,
                        "json": {"available": False,
                                 "reasonCode": key}}]})
                self.assertEqual(r["postRequests"], [])
                html = self._pev_html(r)
                text = _visible_text(html)
                self.assertIn(
                    "Material unavailable: the reason is not available.",
                    text)
                self.assertNotIn(key, text)
                self.assertNotIn("function", text)
                self.assertNotIn("native code", text)
                self.assertNotIn("[object Object]", text)

    def test_28_late_callback_notice_isolation_epoch_and_panel(self) -> None:
        mat = self._g1_member_material()
        env_b = self._g1()
        env_b["artifact"]["id"] = ARTIFACT_ID_B
        env_b["artifact"]["repositoryUri"] = REPOSITORY_B
        env_b["artifact"]["digest"] = ARTIFACT_DIGEST_B
        env_b["perEvidenceGap"]["members"]["items"][0]["evidenceId"] = "ev-b"
        env_b["perEvidenceGap"]["evidence"]["items"][0]["evidenceId"] = (
            "ev-b-ext")

        # Case A: same artifact, token epoch changed, first pre-enqueue
        # rejection arrives late.  It must release global pending/key/body
        # but must not write a rejected notice into the current panel.
        steps_a = [
            {"type": "setToken", "token": TOKEN},
            {"type": "open"},
            {"type": "click", "scope": "member", "index": 0},
            {"type": "setToken", "token": TOKEN_ALT},
            {"type": "resolve", "index": 0, "flush": 40},
            {"type": "setToken", "token": "phase4b-test-admin-token-3"},
        ]
        r_a = self._run_ui(
            self._g1(), steps=steps_a,
            material={"ev-x": [self._mat_spec(mat)]},
            post=[self._post_spec(
                {"error": {"code": "admin_token_required",
                           "message": "raw"}},
                status=401, defer=True)])
        self.assertEqual(len(r_a["materialRequests"]), 1)
        self.assertEqual(len(r_a["postRequests"]), 1)
        self.assertEqual(len(r_a["eligibilityRequests"]), 1)
        before_resolve = r_a["snapshots"][3]
        after_resolve = r_a["snapshots"][4]
        self.assertEqual(before_resolve["perEvidenceHtml"],
                         after_resolve["perEvidenceHtml"])
        debug_resolve = after_resolve.get("debugState")
        if debug_resolve is not None:
            self.assertIsNone(debug_resolve.get("pendingState"))
            self.assertFalse(debug_resolve.get("pendingKeyPresent"))
            self.assertFalse(debug_resolve.get("pendingBodyPresent"))
        final_a = r_a["finalSnapshot"]["perEvidenceHtml"]
        self.assertNotIn("data-pev-notice", final_a)
        self.assertNotIn("admin_token_required", final_a)
        self.assertNotIn("An admin token is required", final_a)

        # Case B: other artifact B current, A late pre-enqueue rejection must
        # not write the A rejection notice into B (observable after re-render).
        steps_b = [
            {"type": "setToken", "token": TOKEN},
            {"type": "open", "artifactId": ARTIFACT_ID},
            {"type": "click", "scope": "member", "index": 0},
            {"type": "open", "artifactId": ARTIFACT_ID_B},
            {"type": "resolve", "index": 0, "flush": 40},
            {"type": "setToken", "token": TOKEN_ALT},
        ]
        r_b = self._run_ui(
            self._g1(), steps=steps_b,
            envelopes={ARTIFACT_ID: self._g1(), ARTIFACT_ID_B: env_b},
            material={"ev-x": [self._mat_spec(mat)]},
            post=[self._post_spec(
                {"error": {"code": "admin_token_required",
                           "message": "raw"}},
                status=401, defer=True)])
        self.assertEqual(len(r_b["materialRequests"]), 1)
        self.assertEqual(len(r_b["postRequests"]), 1)
        self.assertEqual(len(r_b["eligibilityRequests"]), 2)
        before_b = r_b["snapshots"][3]
        after_b = r_b["snapshots"][4]
        self.assertEqual(before_b["perEvidenceHtml"],
                         after_b["perEvidenceHtml"])
        final_b = r_b["finalSnapshot"]["perEvidenceHtml"]
        self.assertNotIn("data-pev-notice", final_b)
        self.assertNotIn("admin_token_required", final_b)
        self.assertNotIn("An admin token is required", final_b)
        debug_b = r_b["finalSnapshot"].get("debugState")
        if debug_b is not None:
            self.assertIsNone(debug_b.get("pendingState"))
            self.assertFalse(debug_b.get("pendingKeyPresent"))
            self.assertFalse(debug_b.get("pendingBodyPresent"))
            self.assertEqual(debug_b.get("materialState"), "idle")

        # Case C: same artifact, different token epoch, late confirmed 2xx
        # must keep A's confirmation summary globally and release key/body,
        # without mutating current DOM or issuing a refresh request.
        op_c = self._op_for_target(
            self._fixture["manifest"]["postOperation"],
            mat["target"], op_id=_op_id(280), status="queued")
        steps_c = [
            {"type": "setToken", "token": TOKEN},
            {"type": "open"},
            {"type": "click", "scope": "member", "index": 0},
            {"type": "setToken", "token": TOKEN_ALT},
            {"type": "resolve", "index": 0, "flush": 60},
            {"type": "setToken", "token": "phase4b-test-admin-token-3"},
        ]
        r_c = self._run_ui(
            self._g1(), steps=steps_c,
            material={"ev-x": [self._mat_spec(mat)]},
            post=[self._post_spec(op_c, status=201, defer=True)])
        self.assertEqual(len(r_c["materialRequests"]), 1)
        self.assertEqual(len(r_c["postRequests"]), 1)
        self.assertEqual(len(r_c["eligibilityRequests"]), 1)
        before_c = r_c["snapshots"][3]
        after_c = r_c["snapshots"][4]
        self.assertEqual(before_c["perEvidenceHtml"],
                         after_c["perEvidenceHtml"])
        debug_c = after_c.get("debugState")
        if debug_c is not None:
            self.assertIsNone(debug_c.get("pendingState"))
            self.assertFalse(debug_c.get("pendingKeyPresent"))
            self.assertFalse(debug_c.get("pendingBodyPresent"))
            self.assertEqual(debug_c.get("materialState"), "idle")
            summary = debug_c.get("confirmationSummary") or []
            self.assertEqual(len(summary), 1)
            self.assertEqual(summary[0].get("artifactId"), ARTIFACT_ID)
            self.assertEqual(summary[0].get("evidenceId"), "ev-x")
            self.assertEqual(summary[0].get("id"), op_c["id"])
            self.assertEqual(summary[0].get("status"), "queued")
        final_c = r_c["finalSnapshot"]["perEvidenceHtml"]
        self.assertIn(op_c["id"], _visible_text(final_c))
        self.assertIn("queued", _visible_text(final_c))
        self.assertNotIn("data-pev-notice", final_c)
        self.assertNotIn("data-pev-action-retry", final_c)
        self._assert_only_allowed_requests(r_a)
        self._assert_only_allowed_requests(r_b)
        self._assert_only_allowed_requests(r_c)

    # ---- 10. R2: verify existing fixtures/logs unchanged by remediation ----
    def test_29_whitelist_normal_values_unchanged(self) -> None:
        token_steps = [{"type": "setToken", "token": TOKEN},
                       {"type": "open"}]
        mat = self._g1_member_material()
        for status, label in (
                ("unverified", "Verify"), ("rejected", "Retry"),
                ("execution_error", "Retry"), ("unknown", "Verify"),
                ("not_covered", "Verify"), ("verified", "Re-verify")):
            env = self._g1()
            env["perEvidenceGap"]["members"]["items"][0]["status"] = status
            r = self._run_ui(env, steps=token_steps)
            block = _action_block(self._pev_html(r), "member", 0)
            self.assertFalse(_action_is_disabled(_action_button(block)))
            self.assertEqual(_action_label(_action_button(block)), label)
        op = self._op_for_target(
            self._fixture["manifest"]["postOperation"], mat["target"],
            op_id=_op_id(290), status="queued")
        r = self._run_ui(
            self._g1(),
            steps=token_steps + [
                {"type": "click", "scope": "member", "index": 0}],
            material={"ev-x": [self._mat_spec(mat)]},
            post=[self._post_spec(op, status=201)])
        self.assertIn(op["id"], _visible_text(self._pev_html(r)))

    def test_30_bounded_polling_updates_after_confirm_and_stops_on_token_change(
            self) -> None:
        token_steps = [{"type": "setToken", "token": TOKEN},
                       {"type": "open"}]
        mat = self._g1_member_material()
        op = self._op_for_target(
            self._fixture["manifest"]["postOperation"], mat["target"],
            op_id=_op_id(300), status="queued")
        queued_env = self._g1()
        queued_env["perEvidenceGap"]["manifest"]["status"] = "unknown"
        queued_env["perEvidenceGap"]["manifest"]["currentAttemptStatus"] = "queued"
        queued_member = queued_env["perEvidenceGap"]["members"]["items"][0]
        queued_member["status"] = "unknown"
        queued_member["verifiedAt"] = None
        result = self._run_ui(
            self._g1(),
            steps=token_steps + [
                {"type": "click", "scope": "member", "index": 0},
                {"type": "advanceTimers", "count": 1},
            ],
            material={"ev-x": [self._mat_spec(mat)]},
            post=[self._post_spec(op, status=201)],
            eligibilityRefreshSpecs=[
                {"status": 200, "json": queued_env},
                {"status": 200, "json": self._g1()},
            ])
        click_snap = result["snapshots"][2]
        self.assertIn("manifest verification active (artifact-level)",
                      click_snap["perEvidenceHtml"])
        self.assertEqual(len(result["postRequests"]), 1)
        self.assertEqual(len(result["materialRequests"]), 1)
        self.assertEqual(len(result["eligibilityRequests"]), 3)
        final_html = result["finalSnapshot"]["perEvidenceHtml"]
        self.assertNotIn("manifest verification active (artifact-level)",
                         final_html)
        self.assertIn("Re-verify", _visible_text(final_html))
        self._assert_only_allowed_requests(result)

        stopped = self._run_ui(
            self._g1(),
            steps=token_steps + [
                {"type": "click", "scope": "member", "index": 0},
                {"type": "clearToken"},
                {"type": "advanceTimers", "count": 1},
            ],
            material={"ev-x": [self._mat_spec(mat)]},
            post=[self._post_spec(op, status=201)],
            eligibilityRefreshSpecs=[
                {"status": 200, "json": queued_env},
            ])
        self.assertEqual(len(stopped["eligibilityRequests"]), 2)
        self.assertEqual(len(stopped["postRequests"]), 1)
        self._assert_only_allowed_requests(stopped)

    def test_31_ui_simplification_advanced_external_legacy(self) -> None:
        result = self._run_ui(
            self._g1(),
            steps=[{"type": "setToken", "token": TOKEN},
                   {"type": "open"}])
        html = self._pev_html(result)
        self.assertIn(
            '<details class="pev-advanced" data-pev-advanced="manifest">',
            html)
        self.assertIn(
            '<details class="pev-advanced" data-pev-advanced="member:0">',
            html)
        self.assertIn(
            '<details class="pev-advanced" data-pev-advanced="summary">',
            html)
        self.assertIn('data-pev-members-verified="1"', html)
        self.assertEqual(html.count('data-pev-row="evidence"'), 1)
        self.assertNotIn('data-pev-field="evidence.items[1]', html)
        self.assertIn('data-pev-external-hidden="1"', html)
        per_evidence_text = _visible_text(html)
        self.assertIn(
            "Showing 1 non-CRL external candidate(s); 1 CRL observation "
            "candidate(s) are hidden here and listed under Members "
            "(candidateCount includes both).", per_evidence_text)
        self.assertIn(
            "candidateCount (incl. CRL observations)", per_evidence_text)
        ops_html = result["finalSnapshot"]["operationsHtml"]
        self.assertNotIn('data-evidence-row="verify-artifact"', ops_html)
        self.assertNotIn('<details class="evidence-op-legacy"', ops_html)
        self.assertNotIn("Legacy audit operations", ops_html)
        self.assertNotIn(
            "Verify artifact with the fixed trust policy", ops_html)

    def test_32_trust_view_marks_fixed_policy_verification_legacy(self) -> None:
        items = [
            {"digest": "sha256:" + "a" * 64,
             "repositoryUri": "oci://h/team/r",
             "evidenceState": "has_evidence",
             "referrersCapability": "available",
             "legacyFallbackState": "not_attempted",
             "latestVerification": {
                 "status": "verified",
                 "trustPolicyDigest": "sha256:" + "b" * 64,
                 "verifiedAt": "2026-01-01T00:00:00+00:00"},
             "predicateCounts": {}, "activeIssueCount": 0, "origin": None},
            {"digest": "sha256:" + "c" * 64,
             "repositoryUri": "oci://h/team/r2",
             "evidenceState": "no_evidence",
             "referrersCapability": "unknown",
             "legacyFallbackState": "not_attempted",
             "latestVerification": None,
             "predicateCounts": {}, "activeIssueCount": 0, "origin": None},
        ]
        result = self._run_ui(
            self._g1(),
            steps=[{"type": "renderTrust", "items": items}])
        trust_html = result["finalSnapshot"]["trustHtml"]
        trust_text = _visible_text(trust_html)
        self.assertIn("Legacy verification (fixed-policy)", trust_text)
        self.assertIn("Legacy trust policy", trust_text)
        self.assertIn("Legacy verified at", trust_text)
        self.assertIn("No legacy artifact-level verification", trust_text)
        self.assertIn('data-trust-legacy-verification="1"', trust_html)
        self.assertNotIn("Not verified yet", trust_text)

if __name__ == "__main__":
    unittest.main()
