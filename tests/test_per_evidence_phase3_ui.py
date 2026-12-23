from __future__ import annotations

import copy
import html as html_mod
import http.client
import json
import os
import re
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
APP_JS = ROOT / "crl" / "static" / "app.js"
GOLDEN_PATH = ROOT / "tests" / "fixtures" / "per_evidence_read_model_golden.json"
ARTIFACT_ID = "art-" + "1" * 64
NODE = os.environ.get("CRL_NODE", "node")

G1_SET_DIGEST = (
    "30122e56f4563650cd6db48ad107fe880a19f6c8a4ee3e4cd35416f0a5296604")
G1_SIGNATURE_SHA = (
    "de1b1ae89264a74a119dac9b95e3c4cd4c87a25f7f48052756b5648a40f7e138")
G1_MEMBER_SHA = (
    "8f00a38b603e7e284274e2cbe2e99f3cc848f1416c7a8ad7a06774cce04fbb11")
G1_EXT_SHA = (
    "9f32f7a672f22bf5aee6a4ff8d963e91f8fb25f3243134413d2fe2334ecbda0d")
G1_VERIFIED_SET_DIGEST = (
    "c8a10c1b741765ec89f6aeefc0c1079ac69fb7a92bc6fe87ae96a74ea7b948f4")
G2_EMPTY_SET_DIGEST = (
    "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945")

G5_GAP_LABELS = (
    "CRL SBOM observation",
    "CRL vulnerability observation",
    "CRL observation manifest signature",
    "Upstream origin verification",
    "Vendor origin verification",
)
G5_OPERATION_LABELS = (
    "Generate CRL SBOM observation",
    "Scan artifact vulnerabilities (CRL observation)",
    "Attest CRL observations",
    "Verify artifact with the fixed trust policy",
    "Verify upstream origin",
)
G5_OPERATION_TYPES = (
    "generate-artifact-sbom",
    "scan-artifact-vulnerabilities",
    "attest-crl-observation",
    "verify-artifact",
    "verify-upstream",
)

WRITE_PATH_STEPS = [
    {"type": "open"},
    {"type": "expand"},
    {"type": "copyClick", "kind": "manifest.setDigest"},
    {"type": "copyKey", "kind": "evidence.verifiedEvidenceSetDigest",
     "key": "Enter"},
    {"type": "viewAgain"},
]

NODE_RUNNER_JS = r"""
const fs = require("fs");
const vm = require("vm");

const appPath = process.argv[2];
const jobPath = process.argv[3];
const job = JSON.parse(fs.readFileSync(jobPath, "utf8"));

function flush() {
  return new Promise((resolve) => setImmediate(resolve));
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
  const initRequests = [];
  const clipboard = [];
  const consoleEvents = [];
  const xhrCalls = [];
  const intervalCalls = [];
  const timerBaseline = { setIntervalCalls: 0, setTimeoutCalls: 0 };
  const timerCounts = { setIntervalCalls: 0, setTimeoutCalls: 0 };
  let recordingInit = true;
  let preventedCount = 0;

  function recordRequest(method, url) {
    const entry = { method: String(method || "GET"), url: String(url) };
    if (recordingInit) initRequests.push(entry);
    else requests.push(entry);
  }

  function fetchStub(url, opts) {
    const method = (opts && opts.method) ? opts.method : "GET";
    recordRequest(method, url);
    const u = String(url);
    let body = null;
    if (u === "/api/v1/healthz") {
      body = { status: "ok", version: "phase3-ui-test" };
    } else if (u === "/api/v1/summary") {
      body = {
        applications: 0, revisions: 0, buildRuns: 0, artifacts: 0,
        evidenceRecords: 0,
        operations: { queued: 0, running: 0, succeeded: 0, failed: 0 },
      };
    } else if (u === "/api/v1/artifacts/" + job.artifactId +
               "/operation-eligibility") {
      body = job.envelope;
    } else {
      return Promise.resolve({
        ok: false,
        status: 404,
        json: function () {
          return Promise.resolve({ error: { code: "not_found",
            message: "stub 404" } });
        },
      });
    }
    return Promise.resolve({
      ok: true,
      status: 200,
      json: function () { return Promise.resolve(body); },
    });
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

  function fakeSetInterval(fn, ms) {
    timerCounts.setIntervalCalls += 1;
    intervalCalls.push(ms);
    return intervalCalls.length;
  }
  function fakeSetTimeout(fn, ms) {
    timerCounts.setTimeoutCalls += 1;
    return timerCounts.setTimeoutCalls;
  }
  function fakeClearTimeout() {}
  function fakeClearInterval() {}

  const window = { __CRL_TEST_MODE__: true };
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

  function findCopyControl(kind) {
    const container = getEl("artifact-evidence-per-evidence");
    const html = container.innerHTML;
    const re = /<span\b[^>]*data-pev-copy-ref="([^"]*)"[^>]*data-pev-copy="([^"]*)"[^>]*>/g;
    let match = re.exec(html);
    while (match !== null) {
      if (decodeAttr(match[1]) === kind) {
        return { kind: decodeAttr(match[1]), value: decodeAttr(match[2]) };
      }
      match = re.exec(html);
    }
    return null;
  }

  function fireOnContainer(container, type, event) {
    const list = container.listeners[type] || [];
    for (let i = 0; i < list.length; i += 1) list[i](event);
  }

  function snapshot(label) {
    const container = getEl("artifact-evidence-per-evidence");
    return {
      label: label,
      perEvidenceHtml: container.innerHTML,
      identityHtml: getEl("artifact-evidence-identity").innerHTML,
      scopeHtml: getEl("artifact-evidence-scope").innerHTML,
      gapsHtml: getEl("artifact-evidence-gaps").innerHTML,
      operationsHtml: getEl("artifact-evidence-operations").innerHTML,
      titleText: getEl("artifact-evidence-title").textContent,
      statusHtml: getEl("artifact-evidence-status").innerHTML,
      requests: requests.slice(),
      clipboard: clipboard.slice(),
      timerCounts: {
        setIntervalCalls: timerCounts.setIntervalCalls,
        setTimeoutCalls: timerCounts.setTimeoutCalls,
      },
    };
  }

  return (async function () {
    const code = fs.readFileSync(appPath, "utf8");
    vm.runInContext(code, sandbox, { filename: appPath });
    await flush();
    await flush();
    await flush();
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
        internals.openArtifactEvidenceCompletion(job.artifactId);
        await flush();
        await flush();
      } else if (step.type === "expand") {
        const target = {
          getAttribute: function () { return null; },
          parentNode: container,
        };
        fireOnContainer(container, "click", {
          target: target,
          preventDefault: function () { preventedCount += 1; },
        });
        await flush();
      } else if (step.type === "copyClick") {
        const control = findCopyControl(step.kind);
        if (!control) throw new Error("copy control not found: " + step.kind);
        const attrs = {
          "data-pev-copy-ref": control.kind,
          "data-pev-copy": control.value,
        };
        const target = {
          getAttribute: function (name) {
            return Object.prototype.hasOwnProperty.call(attrs, name)
              ? attrs[name] : null;
          },
          parentNode: container,
        };
        fireOnContainer(container, "click", {
          target: target,
          preventDefault: function () { preventedCount += 1; },
        });
        await flush();
      } else if (step.type === "copyKey") {
        const control = findCopyControl(step.kind);
        if (!control) throw new Error("copy control not found: " + step.kind);
        const attrs = {
          "data-pev-copy-ref": control.kind,
          "data-pev-copy": control.value,
        };
        const target = {
          getAttribute: function (name) {
            return Object.prototype.hasOwnProperty.call(attrs, name)
              ? attrs[name] : null;
          },
          parentNode: container,
        };
        fireOnContainer(container, "keydown", {
          key: step.key || "Enter",
          target: target,
          preventDefault: function () { preventedCount += 1; },
        });
        await flush();
      } else if (step.type === "viewAgain") {
        await flush();
      } else {
        throw new Error("unknown step type: " + step.type);
      }
      snapshots.push(snapshot(step.type + ":" + i));
    }

    const finalSnapshot = snapshot("final");
    return {
      ok: true,
      baselineTimers: timerBaseline,
      initRequests: initRequests,
      requests: requests,
      allRequests: initRequests.concat(requests),
      clipboard: clipboard,
      consoleEvents: consoleEvents,
      xhrCalls: xhrCalls,
      intervalMs: intervalCalls,
      preventedCount: preventedCount,
      snapshots: snapshots,
      finalSnapshot: finalSnapshot,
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


def _build_production_base_envelope() -> dict:
    from tests.test_api import TestConfig
    from crl import database
    from crl.api import _load_static_files, create_server

    tmp = tempfile.TemporaryDirectory(prefix="crl-phase3-ui-envelope-")
    server = None
    thread = None
    try:
        config = TestConfig(tmp.name)
        config.ops_enabled = True
        config.ops_allowed_operation_types = list(G5_OPERATION_TYPES)
        config.ops_allow_tool_operations = False
        config.ops_signing_enabled = False
        config.evidence_oci_repositories = []
        config.sync_applications = []
        config.trusted_upstreams = {}
        config.trusted_upstream_options_for_repository = lambda _uri: []
        config.local_registry_origin_for_repository = lambda _uri: None
        config.user_declared_upstreams_enabled = False
        config.trusted_vendors = []
        config.expected_precise_policy_digest = "p"
        config.expected_signer_id = "s"
        config.expected_public_key_sha256 = "k"
        config.expected_trust_anchor_digest = "a"

        conn = database.connect(config.db_path)
        try:
            database.migrate(conn)
            conn.execute(
                "INSERT INTO applications (id, slug, display_name, created_at) "
                "VALUES ('app','app','app','2026-01-01T00:00:00+00:00')")
            conn.execute(
                "INSERT INTO artifacts (id, application_id, repository_uri, "
                "digest_algorithm, digest_hex, artifact_kind) "
                "VALUES (?, 'app', ?, 'sha256', ?, 'image')",
                (ARTIFACT_ID, "oci://h/team/r", "a" * 64))
            conn.commit()
        finally:
            conn.close()

        _load_static_files()
        server = create_server(config, config.db_path)
        thread = threading.Thread(
            target=server.serve_forever, daemon=True)
        thread.start()
        http_conn = http.client.HTTPConnection(
            config.listen_host, server.server_address[1], timeout=5)
        try:
            http_conn.request(
                "GET",
                f"/api/v1/artifacts/{ARTIFACT_ID}/operation-eligibility")
            response = http_conn.getresponse()
            raw = response.read()
            if response.status != 200:
                raise AssertionError(
                    f"eligibility envelope HTTP {response.status}: {raw!r}")
            return json.loads(raw)
        finally:
            http_conn.close()
    finally:
        if server is not None:
            server.shutdown()
            server.server_close()
        if thread is not None:
            thread.join(timeout=5)
        tmp.cleanup()


def _visible_text(fragment: str) -> str:
    stripped = re.sub(r"<[^>]*>", " ", fragment)
    return re.sub(r"\s+", " ", html_mod.unescape(stripped)).strip()


class PerEvidencePhase3UiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._harness_tmp = tempfile.TemporaryDirectory(
            prefix="crl-phase3-ui-harness-")
        cls._runner_path = Path(cls._harness_tmp.name) / "runner.js"
        cls._runner_path.write_text(NODE_RUNNER_JS, encoding="utf-8")
        with GOLDEN_PATH.open("r", encoding="utf-8") as handle:
            cls._golden = json.load(handle)
        cls._base_envelope = _build_production_base_envelope()

    @classmethod
    def tearDownClass(cls) -> None:
        cls._harness_tmp.cleanup()

    def _scenario_envelope(self, name: str) -> dict:
        envelope = copy.deepcopy(self._base_envelope)
        envelope["perEvidenceGap"] = copy.deepcopy(
            self._golden["scenarios"][name])
        return envelope

    def _g1(self) -> dict:
        return self._scenario_envelope("batch_verified_with_external")

    def _g2(self) -> dict:
        return self._scenario_envelope("batch_verified")

    def _run_ui(self, envelope: dict, steps: list | None = None) -> dict:
        job = {
            "envelope": envelope,
            "artifactId": envelope.get("artifact", {}).get(
                "id", ARTIFACT_ID),
            "steps": steps or [{"type": "open"}],
        }
        with tempfile.TemporaryDirectory(prefix="crl-phase3-ui-job-") as tmp:
            job_path = Path(tmp) / "job.json"
            job_path.write_text(
                json.dumps(job, ensure_ascii=False), encoding="utf-8")
            proc = subprocess.run(
                [NODE, str(self._runner_path), str(APP_JS), str(job_path)],
                capture_output=True, text=True, encoding="utf-8", timeout=60)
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

    def _field_html(self, fragment: str, field: str) -> str:
        pattern = (
            r'<dd data-pev-field="' + re.escape(field) + r'">(.*?)</dd>')
        match = re.search(pattern, fragment, re.S)
        self.assertIsNotNone(match, f"field missing: {field}")
        return match.group(1)

    def _field_text(self, fragment: str, field: str) -> str:
        return _visible_text(self._field_html(fragment, field))

    def _assert_field_text(
            self, fragment: str, field: str, expected: str) -> None:
        self.assertEqual(self._field_text(fragment, field), expected, field)

    def _assert_digest_field(
            self, fragment: str, field: str, digest: str) -> None:
        inner = self._field_html(fragment, field)
        self.assertIn(digest, inner, field)
        self.assertIn(digest, _visible_text(inner), field)
        self.assertIn(f'data-pev-digest="{digest}"', inner, field)

    def _row_html(self, fragment: str, row_type: str, index: int) -> str:
        pattern = (
            r'<details class="pev-row" open data-pev-row="' +
            re.escape(row_type) + r'" data-pev-row-index="' +
            str(index) + r'">(.*?)</details>')
        match = re.search(pattern, fragment, re.S)
        self.assertIsNotNone(match, f"{row_type} row {index} missing")
        return match.group(0)

    def _assert_single_get(
            self, result: dict, artifact_id: str = ARTIFACT_ID) -> None:
        expected = {
            "method": "GET",
            "url": (
                f"/api/v1/artifacts/{artifact_id}/operation-eligibility"),
        }
        self.assertEqual(result["requests"], [expected])
        for entry in result["allRequests"]:
            self.assertEqual(entry["method"], "GET", entry)
        self.assertEqual(result["xhrCalls"], [])

    def _assert_g5_rendered(
            self, result: dict, artifact_id: str = ARTIFACT_ID) -> None:
        snap = result["finalSnapshot"]
        self.assertIn(artifact_id, snap["identityHtml"])
        self.assertIn("Scope", _visible_text(snap["scopeHtml"]))
        gaps_text = _visible_text(snap["gapsHtml"])
        for label in G5_GAP_LABELS:
            self.assertIn(label, gaps_text)
        ops_text = _visible_text(snap["operationsHtml"])
        for label in G5_OPERATION_LABELS:
            self.assertIn(label, ops_text)
        for op_type in G5_OPERATION_TYPES:
            self.assertIn(
                f'data-evidence-row="{op_type}"', snap["operationsHtml"])

    def _assert_pev_no_operational_controls(self, fragment: str) -> None:
        lowered = fragment.lower()
        for token in ("<button", "</button", "<form", "</form",
                      "<input", "<select", "<textarea"):
            self.assertNotIn(token, lowered)

    def _assert_unavailable_block(self, html_fragment: str) -> None:
        self.assertIn('data-pev-state="unavailable"', html_fragment)
        self.assertNotIn("data-pev-field=", html_fragment)
        text = _visible_text(html_fragment).lower()
        self.assertIn("unavailable", text)
        for token in ("missing", "verified", "absent"):
            self.assertNotIn(token, text)

    def _assert_no_markers(self, result: dict) -> None:
        combined = json.dumps(result, ensure_ascii=False)
        for marker in ("__CRL_MARKER__", "__MARKER__"):
            self.assertNotIn(marker, combined)

    def _assert_write_path_result(self, result: dict) -> None:
        self._assert_single_get(result)
        for snap in result["snapshots"]:
            self.assertEqual(snap["requests"], [{
                "method": "GET",
                "url": (
                    f"/api/v1/artifacts/{ARTIFACT_ID}/operation-eligibility"),
            }])
            self.assertEqual(snap["timerCounts"], result["baselineTimers"])
            for entry in snap["requests"]:
                self.assertEqual(entry["method"], "GET")
        self.assertEqual(
            result["clipboard"],
            [G1_SET_DIGEST, G1_VERIFIED_SET_DIGEST])
        self.assertGreaterEqual(result["preventedCount"], 1)
        self.assertEqual(
            result["finalSnapshot"]["timerCounts"],
            result["baselineTimers"])

    def _assert_g1_render(self, html_fragment: str) -> None:
        self._assert_field_text(html_fragment, "manifest.status", "verified")
        self._assert_field_text(
            html_fragment, "manifest.currentAttemptId", "op-batch-verified")
        self._assert_field_text(
            html_fragment, "manifest.currentAttemptStatus", "succeeded")
        self._assert_digest_field(
            html_fragment, "manifest.signatureObjectSha256",
            G1_SIGNATURE_SHA)
        self._assert_digest_field(
            html_fragment, "manifest.setDigest", G1_SET_DIGEST)
        self._assert_field_text(
            html_fragment, "manifest.setDigestVersion", "v1")
        self._assert_field_text(html_fragment, "manifest.memberCount", "1")
        self._assert_field_text(
            html_fragment, "manifest.memberVerifiedCount", "1")
        self._assert_field_text(html_fragment, "manifest.denominator", "1")

        self.assertEqual(
            html_fragment.count('data-pev-row="member"'), 1)
        self.assertEqual(
            html_fragment.count('data-pev-row="evidence"'), 2)
        self._assert_field_text(
            html_fragment, "members.items[0].status", "verified")
        self._assert_field_text(
            html_fragment, "members.items[0].predicateType",
            "https://cyclonedx.org/bom")
        self._assert_field_text(
            html_fragment, "members.items[0].producerId", "crl-observation")
        self._assert_digest_field(
            html_fragment, "members.items[0].statementSha256",
            G1_MEMBER_SHA)
        self._assert_field_text(
            html_fragment, "members.items[0].observedAt",
            "2026-01-01T00:00:00+00:00")
        self._assert_field_text(
            html_fragment, "members.items[0].verifiedAt",
            "2026-01-01T00:00:02+00:00")
        self._assert_field_text(
            html_fragment, "members.items[0].evidenceId", "ev-x")
        self._assert_field_text(
            html_fragment, "members.items[0].errorCode", "未提供")
        member_row = self._row_html(html_fragment, "member", 0)
        for token in ("attemptScope", "kind", "currentAttemptId",
                      "op-batch-verified"):
            self.assertNotIn(token, member_row)

        self._assert_field_text(
            html_fragment, "evidence.items[0].status", "verified")
        self._assert_field_text(
            html_fragment, "evidence.items[0].predicateType",
            "https://cosign.sigstore.dev/attestation/vuln/v1")
        self._assert_field_text(
            html_fragment, "evidence.items[0].producer", "vendor-ext")
        self._assert_digest_field(
            html_fragment, "evidence.items[0].statementSha256",
            G1_EXT_SHA)
        self._assert_field_text(
            html_fragment, "evidence.items[0].attemptScope", "single")
        self._assert_field_text(
            html_fragment, "evidence.items[0].kind", "external-bundle")
        self._assert_field_text(
            html_fragment, "evidence.items[0].currentAttemptId",
            "op-ext-ev-ext")
        self._assert_field_text(
            html_fragment, "evidence.items[0].verifiedAt",
            "2026-01-01T00:00:03+00:00")
        self._assert_field_text(
            html_fragment, "evidence.items[0].observedAt",
            "2026-01-02T00:00:00+00:00")
        self._assert_field_text(
            html_fragment, "evidence.items[0].evidenceId", "ev-ext")
        self._assert_field_text(
            html_fragment, "evidence.items[0].setDigest", "未提供")
        self._assert_field_text(
            html_fragment, "evidence.items[0].errorCode", "未提供")

        self._assert_field_text(
            html_fragment, "evidence.items[1].status", "unverified")
        self._assert_field_text(
            html_fragment, "evidence.items[1].producer", "crl-observation")
        self._assert_field_text(
            html_fragment, "evidence.items[1].attemptScope", "未提供")
        self._assert_field_text(
            html_fragment, "evidence.items[1].kind", "未提供")
        self._assert_field_text(
            html_fragment, "evidence.items[1].currentAttemptId", "未提供")
        self._assert_field_text(
            html_fragment, "evidence.items[1].verifiedAt", "未提供")
        self._assert_field_text(
            html_fragment, "evidence.items[1].observedAt",
            "2026-01-01T00:00:00+00:00")

        self._assert_field_text(
            html_fragment, "evidence.basisAvailable", "true (可用)")
        self._assert_field_text(
            html_fragment, "evidence.candidateCount", "2")
        self._assert_field_text(
            html_fragment, "evidence.verifiedEvidenceCount", "1")
        self._assert_digest_field(
            html_fragment, "evidence.verifiedEvidenceSetDigest",
            G1_VERIFIED_SET_DIGEST)
        self._assert_field_text(
            html_fragment, "evidence.verifiedEvidenceSetDigestVersion", "v1")
        self._assert_field_text(
            html_fragment, "evidence.manifestVerifiedCount", "1")
        self._assert_field_text(
            html_fragment, "evidence.manifestMemberVerifiedCount", "不适用")
        self.assertNotEqual(
            self._field_text(
                html_fragment, "evidence.manifestMemberVerifiedCount"), "0")
        self._assert_field_text(
            html_fragment, "evidence.manifestMemberCount", "1")
        self._assert_field_text(
            html_fragment, "latestVerifiedObservedAt",
            "2026-01-02T00:00:00+00:00")
        self.assertNotEqual(
            self._field_text(html_fragment, "latestVerifiedObservedAt"),
            "2026-01-01T00:00:00+00:00")
        self._assert_field_text(
            html_fragment, "latestObservedAt",
            "2026-01-02T00:00:00+00:00")

    # ---- acceptance_matrix 19 cases ---------------------------------------

    def test_acceptance_01_ui_g1_render(self) -> None:
        result = self._run_ui(self._g1())
        self._assert_single_get(result)
        self._assert_g1_render(self._pev_html(result))
        self._assert_g5_rendered(result)

    def test_acceptance_02_ui_g1_digest_access(self) -> None:
        steps = [
            {"type": "open"},
            {"type": "copyClick", "kind": "manifest.setDigest"},
            {"type": "copyKey",
             "kind": "evidence.verifiedEvidenceSetDigest", "key": "Enter"},
            {"type": "viewAgain"},
        ]
        result = self._run_ui(self._g1(), steps)
        self._assert_single_get(result)
        html_fragment = self._pev_html(result)
        self._assert_digest_field(
            html_fragment, "manifest.setDigest", G1_SET_DIGEST)
        self._assert_digest_field(
            html_fragment, "evidence.verifiedEvidenceSetDigest",
            G1_VERIFIED_SET_DIGEST)
        self.assertNotEqual(G1_SET_DIGEST, G1_VERIFIED_SET_DIGEST)
        self.assertIn(
            'role="button" tabindex="0" '
            'data-pev-copy-ref="manifest.setDigest"', html_fragment)
        self.assertIn(
            'role="button" tabindex="0" '
            'data-pev-copy-ref="evidence.verifiedEvidenceSetDigest"',
            html_fragment)
        self.assertEqual(
            result["clipboard"], [G1_SET_DIGEST, G1_VERIFIED_SET_DIGEST])
        self.assertEqual(len(result["requests"]), 1)
        self.assertGreaterEqual(result["preventedCount"], 1)
        self._assert_g5_rendered(result)

    def test_acceptance_03_ui_g2_render(self) -> None:
        result = self._run_ui(self._g2())
        self._assert_single_get(result)
        html_fragment = self._pev_html(result)
        self._assert_field_text(html_fragment, "manifest.status", "verified")
        self._assert_field_text(
            html_fragment, "members.items[0].status", "verified")
        self._assert_field_text(
            html_fragment, "manifest.memberVerifiedCount", "1")
        self._assert_field_text(
            html_fragment, "evidence.manifestVerifiedCount", "1")
        self._assert_field_text(
            html_fragment, "evidence.manifestMemberVerifiedCount", "不适用")
        self._assert_field_text(
            html_fragment, "evidence.verifiedEvidenceCount", "0")
        self._assert_digest_field(
            html_fragment, "evidence.verifiedEvidenceSetDigest",
            G2_EMPTY_SET_DIGEST)
        self._assert_field_text(
            html_fragment, "evidence.verifiedEvidenceSetDigestVersion", "v1")
        self._assert_field_text(
            html_fragment, "latestVerifiedObservedAt", "未提供")
        self._assert_field_text(
            html_fragment, "latestObservedAt",
            "2026-01-01T00:00:00+00:00")
        self.assertEqual(
            html_fragment.count('data-pev-row="evidence"'), 1)
        self._assert_field_text(
            html_fragment, "evidence.items[0].status", "unverified")
        self._assert_field_text(
            html_fragment, "evidence.items[0].evidenceId", "ev-x")
        self._assert_g5_rendered(result)

    def test_acceptance_04_ui_gp_pagination(self) -> None:
        result = self._run_ui(self._scenario_envelope("pagination"))
        self._assert_single_get(result)
        html_fragment = self._pev_html(result)
        self.assertEqual(
            html_fragment.count('data-pev-row="member"'), 1)
        text = _visible_text(html_fragment)
        self.assertIn("已显示 1 / 共 2", text)
        self.assertIn("1", text)
        self.assertIn("2", text)
        self._assert_field_text(html_fragment, "members.total", "2")
        self._assert_field_text(html_fragment, "members.denominator", "2")
        self._assert_field_text(html_fragment, "manifest.denominator", "1")
        self._assert_field_text(
            html_fragment, "manifest.memberVerifiedCount", "1")
        url = result["requests"][0]["url"]
        self.assertNotIn("?", url)
        self.assertNotIn("limit=", url)
        self.assertNotIn("offset=", url)
        self._assert_g5_rendered(result)

    def test_acceptance_05_ui_bp_unknown(self) -> None:
        result = self._run_ui(self._scenario_envelope("batch_pending"))
        self._assert_single_get(result)
        html_fragment = self._pev_html(result)
        self._assert_field_text(html_fragment, "manifest.status", "unknown")
        self._assert_field_text(
            html_fragment, "members.items[0].status", "unknown")
        self.assertNotIn("Missing", _visible_text(html_fragment))
        self.assertNotIn(
            "Missing", self._field_text(html_fragment, "manifest.status"))
        self.assertNotIn(
            "Verified", self._field_text(html_fragment, "manifest.status"))
        self._assert_g5_rendered(result)

    def test_acceptance_06_ui_e_missing(self) -> None:
        result = self._run_ui(self._scenario_envelope("empty"))
        self._assert_single_get(result)
        html_fragment = self._pev_html(result)
        self._assert_field_text(html_fragment, "manifest.status", "Missing")
        text = _visible_text(html_fragment)
        self.assertIn("0 个成员", text)
        self.assertIn("0 个候选", text)
        self._assert_g5_rendered(result)

    def test_acceptance_07_ui_bu_basis(self) -> None:
        result = self._run_ui(
            self._scenario_envelope("batch_basis_unavailable"))
        self._assert_single_get(result)
        html_fragment = self._pev_html(result)
        text = _visible_text(html_fragment)
        self.assertIn("当前 basis 不可用", text)
        self.assertIn("basisAvailable=false", html_fragment)
        self._assert_field_text(
            html_fragment, "manifest.status", "not_covered")
        self._assert_field_text(
            html_fragment, "evidence.items[0].status", "unknown")
        self.assertNotEqual(
            self._field_text(html_fragment, "manifest.status"), "Missing")
        self.assertNotEqual(
            self._field_text(html_fragment, "evidence.items[0].status"),
            "Missing")
        self.assertNotEqual(
            self._field_text(html_fragment, "evidence.items[0].status"),
            "Verified")
        self._assert_g5_rendered(result)

    def test_acceptance_08_ui_e_basis_false(self) -> None:
        envelope = self._scenario_envelope("empty")
        envelope["perEvidenceGap"]["evidence"]["basisAvailable"] = False
        result = self._run_ui(envelope)
        self._assert_single_get(result)
        html_fragment = self._pev_html(result)
        self._assert_field_text(html_fragment, "manifest.status", "Missing")
        text = _visible_text(html_fragment)
        self.assertIn("当前 basis 不可用", text)
        self._assert_field_text(
            html_fragment, "evidence.basisAvailable",
            "false 当前 basis 不可用")
        self._assert_g5_rendered(result)

    def test_acceptance_09_ui_x1_artifact_verdict(self) -> None:
        envelope = copy.deepcopy(self._base_envelope)
        envelope["gaps"]["artifactVerification"]["status"] = "verified"
        gap = copy.deepcopy(self._golden["scenarios"]["batch_verified"])
        gap["manifest"]["status"] = "unknown"
        gap["members"]["items"][0]["status"] = "unknown"
        gap["members"]["items"][0]["verifiedAt"] = None
        gap["evidence"]["items"][0]["status"] = "unverified"
        envelope["perEvidenceGap"] = gap
        result = self._run_ui(envelope)
        self._assert_single_get(result)
        html_fragment = self._pev_html(result)
        self._assert_field_text(html_fragment, "manifest.status", "unknown")
        self._assert_field_text(
            html_fragment, "members.items[0].status", "unknown")
        self._assert_field_text(
            html_fragment, "evidence.items[0].status", "unverified")
        self._assert_field_text(
            html_fragment, "members.items[0].verifiedAt", "未提供")
        self.assertNotIn("artifactVerification", html_fragment)
        self.assertNotIn("badge-success", html_fragment)
        self.assertNotIn(">Verified<", html_fragment)
        self.assertNotIn(
            "artifact verified", _visible_text(html_fragment).lower())
        gaps_html = result["finalSnapshot"]["gapsHtml"]
        gaps_text = _visible_text(gaps_html)
        self.assertEqual(
            envelope["gaps"]["artifactVerification"]["status"], "verified")
        self.assertNotIn("Artifact verification", gaps_text)
        self.assertNotIn(
            'data-g5-gap-key="artifactVerification"', gaps_html)
        self._assert_g5_rendered(result)

    def test_acceptance_10_ui_x2_slot_as_member(self) -> None:
        envelope = self._g2()
        gap = envelope["perEvidenceGap"]
        gap["members"]["items"][0]["status"] = "unknown"
        gap["members"]["items"][0]["verifiedAt"] = None
        gap["manifest"]["status"] = "verified"
        result = self._run_ui(envelope)
        self._assert_single_get(result)
        html_fragment = self._pev_html(result)
        self._assert_field_text(html_fragment, "manifest.status", "verified")
        self._assert_field_text(
            html_fragment, "members.items[0].status", "unknown")
        self._assert_field_text(
            html_fragment, "members.items[0].verifiedAt", "未提供")
        member_row = self._row_html(html_fragment, "member", 0)
        self.assertNotIn("badge-success", member_row)
        self._assert_g5_rendered(result)

    def test_acceptance_11_ui_x3_xss(self) -> None:
        envelope = self._g1()
        payload = "<img src=x onerror=alert(1)>"
        envelope["perEvidenceGap"]["members"]["items"][0]["errorCode"] = (
            payload)
        result = self._run_ui(envelope)
        self._assert_single_get(result)
        html_fragment = self._pev_html(result)
        self._assert_field_text(
            html_fragment, "members.items[0].errorCode", payload)
        field_html = self._field_html(
            html_fragment, "members.items[0].errorCode")
        self.assertIn("&lt;img", field_html)
        self.assertIn("&gt;", field_html)
        self.assertNotIn("<img", html_fragment.lower())
        self._assert_field_text(
            html_fragment, "members.items[0].status", "verified")
        self._assert_field_text(
            html_fragment, "members.items[0].producerId", "crl-observation")
        self._assert_g5_rendered(result)

    def test_acceptance_12_ui_x4_a_missing_projection(self) -> None:
        envelope = copy.deepcopy(self._base_envelope)
        envelope.pop("perEvidenceGap", None)
        result = self._run_ui(envelope)
        self._assert_single_get(result)
        self._assert_unavailable_block(self._pev_html(result))
        self._assert_g5_rendered(result)

    def test_acceptance_13_ui_x4_b_wrong_type(self) -> None:
        envelope = self._g2()
        envelope["perEvidenceGap"]["members"]["items"] = {}
        result = self._run_ui(envelope)
        self._assert_single_get(result)
        self._assert_unavailable_block(self._pev_html(result))
        self._assert_g5_rendered(result)

    def test_acceptance_14_ui_x4_c1_nulls(self) -> None:
        envelope = self._g1()
        item = envelope["perEvidenceGap"]["members"]["items"][0]
        item["evidenceId"] = None
        item["verifiedAt"] = None
        item["errorCode"] = None
        result = self._run_ui(envelope)
        self._assert_single_get(result)
        html_fragment = self._pev_html(result)
        self.assertNotIn('data-pev-state="unavailable"', html_fragment)
        self.assertEqual(
            html_fragment.count('data-pev-row="member"'), 1)
        self._assert_field_text(
            html_fragment, "members.items[0].evidenceId", "未关联")
        self._assert_field_text(
            html_fragment, "members.items[0].verifiedAt", "未提供")
        self._assert_field_text(
            html_fragment, "members.items[0].errorCode", "未提供")
        self._assert_field_text(
            html_fragment, "members.items[0].status", "verified")
        self._assert_field_text(
            html_fragment, "members.items[0].producerId", "crl-observation")
        self._assert_digest_field(
            html_fragment, "members.items[0].statementSha256",
            G1_MEMBER_SHA)
        self._assert_g5_rendered(result)

    def test_acceptance_15_ui_x4_c2_empty_lists(self) -> None:
        envelope = self._g1()
        gap = envelope["perEvidenceGap"]
        gap["members"]["items"] = []
        gap["members"]["total"] = 0
        gap["members"]["denominator"] = 0
        gap["evidence"]["items"] = []
        gap["evidence"]["candidateCount"] = 0
        result = self._run_ui(envelope)
        self._assert_single_get(result)
        html_fragment = self._pev_html(result)
        self.assertNotIn('data-pev-state="unavailable"', html_fragment)
        self.assertEqual(
            html_fragment.count('data-pev-row="member"'), 0)
        self.assertEqual(
            html_fragment.count('data-pev-row="evidence"'), 0)
        text = _visible_text(html_fragment)
        self.assertIn("0 个成员", text)
        self.assertIn("0 个候选", text)
        self._assert_field_text(html_fragment, "members.total", "0")
        self._assert_field_text(html_fragment, "members.denominator", "0")
        self._assert_field_text(
            html_fragment, "evidence.candidateCount", "0")
        self._assert_field_text(html_fragment, "manifest.status", "verified")
        self._assert_g5_rendered(result)

    def test_acceptance_16_ui_x4_c3_unknown_string(self) -> None:
        envelope = self._g1()
        envelope["perEvidenceGap"]["evidence"]["items"][0]["status"] = (
            "weird_status")
        result = self._run_ui(envelope)
        self._assert_single_get(result)
        html_fragment = self._pev_html(result)
        status_text = self._field_text(
            html_fragment, "evidence.items[0].status")
        self.assertIn("weird_status", status_text)
        self.assertIn("unrecognized", status_text)
        self.assertIn("unknown", status_text)
        self.assertNotIn("Missing", status_text)
        self.assertNotIn("Verified", status_text)
        row_html = self._row_html(html_fragment, "evidence", 0)
        self.assertNotIn("badge-success", row_html)
        self._assert_field_text(
            html_fragment, "manifest.status", "verified")
        self.assertNotIn('data-pev-state="unavailable"', html_fragment)
        self._assert_g5_rendered(result)

    def test_acceptance_17_ui_cleared_attempt_id(self) -> None:
        envelope = self._g2()
        item = envelope["perEvidenceGap"]["evidence"]["items"][0]
        item["currentAttemptId"] = "op-ext-ev-ext"
        item["attemptScope"] = None
        item["kind"] = None
        item["verifiedAt"] = None
        item["errorCode"] = None
        item["setDigest"] = None
        result = self._run_ui(envelope)
        self._assert_single_get(result)
        html_fragment = self._pev_html(result)
        self.assertNotIn('data-pev-state="unavailable"', html_fragment)
        self.assertEqual(
            html_fragment.count('data-pev-row="evidence"'), 1)
        self._assert_field_text(
            html_fragment, "evidence.items[0].currentAttemptId",
            "op-ext-ev-ext")
        for field in ("attemptScope", "kind", "verifiedAt", "errorCode",
                      "setDigest"):
            self._assert_field_text(
                html_fragment, f"evidence.items[0].{field}", "未提供")
        self._assert_field_text(
            html_fragment, "evidence.items[0].evidenceId", "ev-x")
        self._assert_g5_rendered(result)

    def test_acceptance_18_ui_write_path(self) -> None:
        result = self._run_ui(self._g1(), WRITE_PATH_STEPS)
        self._assert_write_path_result(result)
        html_fragment = self._pev_html(result)
        self._assert_field_text(html_fragment, "manifest.status", "verified")
        self.assertIn(
            '<details class="pev-row" open data-pev-row="member"',
            html_fragment)
        self.assertIn("<summary>Member 1</summary>", html_fragment)
        self._assert_digest_field(
            html_fragment, "manifest.setDigest", G1_SET_DIGEST)
        self._assert_digest_field(
            html_fragment, "evidence.verifiedEvidenceSetDigest",
            G1_VERIFIED_SET_DIGEST)
        self._assert_g5_rendered(result)

    def test_acceptance_19_ui_zero_side_effect(self) -> None:
        envelope = self._g1()
        envelope["secret"] = "__CRL_MARKER__"
        envelope["authorization"] = "Bearer __MARKER__"
        gap = envelope["perEvidenceGap"]
        gap["secret"] = "__CRL_MARKER__"
        gap["authorization"] = "Bearer __MARKER__"
        gap["manifest"]["secret"] = "__CRL_MARKER__"
        gap["manifest"]["authorization"] = "Bearer __MARKER__"
        gap["members"]["secret"] = "__CRL_MARKER__"
        gap["members"]["authorization"] = "Bearer __MARKER__"
        gap["members"]["items"][0]["secret"] = "__CRL_MARKER__"
        gap["members"]["items"][0]["authorization"] = "Bearer __MARKER__"
        gap["evidence"]["secret"] = "__CRL_MARKER__"
        gap["evidence"]["authorization"] = "Bearer __MARKER__"
        gap["evidence"]["items"][0]["secret"] = "__CRL_MARKER__"
        gap["evidence"]["items"][0]["authorization"] = "Bearer __MARKER__"
        baseline = self._run_ui(self._g1(), WRITE_PATH_STEPS)
        result = self._run_ui(envelope, WRITE_PATH_STEPS)
        self._assert_write_path_result(result)
        self._assert_no_markers(result)
        self.assertEqual(result["xhrCalls"], [])
        self.assertEqual(result["consoleEvents"], [])
        for snap in result["snapshots"]:
            self._assert_no_markers(snap)
        final = result["finalSnapshot"]
        self._assert_pev_no_operational_controls(final["perEvidenceHtml"])
        self._assert_g5_rendered(result)
        base = baseline["finalSnapshot"]
        self.assertEqual(final["identityHtml"], base["identityHtml"])
        self.assertEqual(final["scopeHtml"], base["scopeHtml"])
        self.assertEqual(final["gapsHtml"], base["gapsHtml"])
        self.assertEqual(final["operationsHtml"], base["operationsHtml"])

    # ---- 9 named counterexamples ------------------------------------------

    def test_counterexample_p3ui_write_path(self) -> None:
        result = self._run_ui(self._g1(), WRITE_PATH_STEPS)
        self._assert_write_path_result(result)
        self.assertEqual(
            result["clipboard"].count(G1_SET_DIGEST), 1)
        self.assertEqual(
            result["clipboard"].count(G1_VERIFIED_SET_DIGEST), 1)

    def test_counterexample_p3ui_unknown_as_missing(self) -> None:
        bp = self._run_ui(self._scenario_envelope("batch_pending"))
        bp_html = self._pev_html(bp)
        self._assert_field_text(bp_html, "manifest.status", "unknown")
        self._assert_field_text(
            bp_html, "members.items[0].status", "unknown")
        self.assertNotIn("Missing", _visible_text(bp_html))
        empty = self._run_ui(self._scenario_envelope("empty"))
        self._assert_field_text(
            self._pev_html(empty), "manifest.status", "Missing")
        bu = self._run_ui(
            self._scenario_envelope("batch_basis_unavailable"))
        bu_html = self._pev_html(bu)
        self.assertIn("当前 basis 不可用", _visible_text(bu_html))
        self._assert_field_text(
            bu_html, "manifest.status", "not_covered")
        self._assert_field_text(
            bu_html, "evidence.items[0].status", "unknown")
        basis_false = self._scenario_envelope("empty")
        basis_false["perEvidenceGap"]["evidence"]["basisAvailable"] = False
        bf = self._run_ui(basis_false)
        bf_html = self._pev_html(bf)
        self._assert_field_text(bf_html, "manifest.status", "Missing")
        self.assertIn("当前 basis 不可用", _visible_text(bf_html))
        for status in ("execution_error", "rejected"):
            status_env = self._scenario_envelope("batch_pending")
            status_env["perEvidenceGap"]["manifest"]["status"] = status
            status_env["perEvidenceGap"]["members"]["items"][0]["status"] = (
                status)
            status_result = self._run_ui(status_env)
            status_html = self._pev_html(status_result)
            self._assert_field_text(
                status_html, "manifest.status", status)
            self._assert_field_text(
                status_html, "members.items[0].status", status)
            self.assertNotIn("Missing", _visible_text(status_html))

    def test_counterexample_p3ui_frontend_recompute(self) -> None:
        result = self._run_ui(self._g2())
        html_fragment = self._pev_html(result)
        self._assert_field_text(
            html_fragment, "members.items[0].status", "verified")
        self._assert_field_text(
            html_fragment, "evidence.verifiedEvidenceCount", "0")
        self._assert_field_text(
            html_fragment, "evidence.manifestMemberVerifiedCount", "不适用")
        self._assert_field_text(
            html_fragment, "latestVerifiedObservedAt", "未提供")

    def test_counterexample_p3ui_count_mixup(self) -> None:
        g1_html = self._pev_html(self._run_ui(self._g1()))
        self._assert_field_text(g1_html, "manifest.memberVerifiedCount", "1")
        self._assert_field_text(
            g1_html, "evidence.manifestVerifiedCount", "1")
        self._assert_field_text(
            g1_html, "evidence.manifestMemberVerifiedCount", "不适用")
        self._assert_field_text(g1_html, "evidence.manifestMemberCount", "1")
        self._assert_field_text(g1_html, "evidence.candidateCount", "2")
        self._assert_field_text(
            g1_html, "evidence.verifiedEvidenceCount", "1")
        g2_html = self._pev_html(self._run_ui(self._g2()))
        self._assert_field_text(g2_html, "manifest.memberVerifiedCount", "1")
        self._assert_field_text(
            g2_html, "evidence.manifestVerifiedCount", "1")
        self._assert_field_text(
            g2_html, "evidence.manifestMemberVerifiedCount", "不适用")
        self._assert_field_text(g2_html, "evidence.verifiedEvidenceCount", "0")

    def test_counterexample_p3ui_pagination(self) -> None:
        result = self._run_ui(self._scenario_envelope("pagination"))
        self._assert_single_get(result)
        html_fragment = self._pev_html(result)
        self.assertEqual(
            html_fragment.count('data-pev-row="member"'), 1)
        self.assertIn("已显示 1 / 共 2", _visible_text(html_fragment))
        self._assert_field_text(html_fragment, "members.total", "2")
        self._assert_field_text(html_fragment, "members.denominator", "2")
        self._assert_field_text(html_fragment, "manifest.denominator", "1")
        self._assert_field_text(
            html_fragment, "manifest.memberVerifiedCount", "1")
        url = result["requests"][0]["url"]
        self.assertEqual(
            url,
            f"/api/v1/artifacts/{ARTIFACT_ID}/operation-eligibility")
        self.assertNotIn("?", url)

    def test_counterexample_p3ui_artifact_verdict(self) -> None:
        envelope = copy.deepcopy(self._base_envelope)
        envelope["gaps"]["artifactVerification"]["status"] = "verified"
        gap = copy.deepcopy(self._golden["scenarios"]["batch_verified"])
        gap["manifest"]["status"] = "unknown"
        gap["members"]["items"][0]["status"] = "unknown"
        gap["members"]["items"][0]["verifiedAt"] = None
        gap["evidence"]["items"][0]["status"] = "unverified"
        envelope["perEvidenceGap"] = gap
        result = self._run_ui(envelope)
        html_fragment = self._pev_html(result)
        self.assertNotIn("badge-success", html_fragment)
        self.assertNotIn("artifactVerification", html_fragment)
        self.assertNotIn(">Verified<", html_fragment)
        self.assertNotIn(
            "artifact verified", _visible_text(html_fragment).lower())
        self._assert_field_text(html_fragment, "manifest.status", "unknown")
        self._assert_field_text(
            html_fragment, "members.items[0].status", "unknown")
        self._assert_field_text(
            html_fragment, "evidence.items[0].status", "unverified")
        gaps_html = result["finalSnapshot"]["gapsHtml"]
        gaps_text = _visible_text(gaps_html)
        self.assertEqual(
            envelope["gaps"]["artifactVerification"]["status"], "verified")
        self.assertNotIn("Artifact verification", gaps_text)
        self.assertNotIn(
            'data-g5-gap-key="artifactVerification"', gaps_html)

    def test_counterexample_p3ui_slot_as_member(self) -> None:
        envelope = self._g2()
        gap = envelope["perEvidenceGap"]
        gap["members"]["items"][0]["status"] = "unknown"
        gap["members"]["items"][0]["verifiedAt"] = None
        gap["manifest"]["status"] = "verified"
        result = self._run_ui(envelope)
        html_fragment = self._pev_html(result)
        self._assert_field_text(html_fragment, "manifest.status", "verified")
        self._assert_field_text(
            html_fragment, "members.items[0].status", "unknown")
        member_row = self._row_html(html_fragment, "member", 0)
        self.assertNotIn("badge-success", member_row)
        self.assertNotIn(">verified<", member_row)

    def test_counterexample_p3ui_xss(self) -> None:
        envelope = self._g1()
        payload = "<img src=x onerror=alert(1)>"
        envelope["perEvidenceGap"]["members"]["items"][0]["errorCode"] = (
            payload)
        result = self._run_ui(envelope)
        self._assert_single_get(result)
        html_fragment = self._pev_html(result)
        self._assert_field_text(
            html_fragment, "members.items[0].errorCode", payload)
        self.assertIn(
            "&lt;img", self._field_html(
                html_fragment, "members.items[0].errorCode"))
        self.assertNotIn("<img", html_fragment.lower())
        self.assertNotIn("<script", html_fragment.lower())
        self.assertEqual(result["consoleEvents"], [])
        self._assert_field_text(
            html_fragment, "manifest.status", "verified")
        self._assert_g5_rendered(result)

    def test_counterexample_p3ui_missing_shape(self) -> None:
        missing = copy.deepcopy(self._base_envelope)
        missing.pop("perEvidenceGap", None)
        missing_result = self._run_ui(missing)
        self._assert_unavailable_block(self._pev_html(missing_result))
        self._assert_g5_rendered(missing_result)
        wrong_type = self._g2()
        wrong_type["perEvidenceGap"]["members"]["items"] = {}
        wrong_result = self._run_ui(wrong_type)
        self._assert_unavailable_block(self._pev_html(wrong_result))
        self._assert_g5_rendered(wrong_result)
        c1_env = self._g1()
        c1_item = c1_env["perEvidenceGap"]["members"]["items"][0]
        c1_item["evidenceId"] = None
        c1_item["verifiedAt"] = None
        c1_item["errorCode"] = None
        c1 = self._run_ui(c1_env)
        c1_html = self._pev_html(c1)
        self.assertNotIn('data-pev-state="unavailable"', c1_html)
        self._assert_field_text(
            c1_html, "members.items[0].evidenceId", "未关联")
        self._assert_field_text(
            c1_html, "members.items[0].verifiedAt", "未提供")
        self._assert_field_text(
            c1_html, "members.items[0].errorCode", "未提供")
        c2_env = self._g1()
        c2_gap = c2_env["perEvidenceGap"]
        c2_gap["members"]["items"] = []
        c2_gap["members"]["total"] = 0
        c2_gap["members"]["denominator"] = 0
        c2_gap["evidence"]["items"] = []
        c2_gap["evidence"]["candidateCount"] = 0
        c2 = self._run_ui(c2_env)
        c2_text = _visible_text(self._pev_html(c2))
        self.assertIn("0 个成员", c2_text)
        self.assertIn("0 个候选", c2_text)
        c3_env = self._g1()
        c3_env["perEvidenceGap"]["evidence"]["items"][0]["status"] = (
            "weird_status")
        c3 = self._run_ui(c3_env)
        c3_status = self._field_text(
            self._pev_html(c3), "evidence.items[0].status")
        self.assertIn("weird_status", c3_status)
        self.assertIn("unrecognized", c3_status)
        self.assertNotIn("Missing", c3_status)

    # ---- product_vertical_path --------------------------------------------

    def test_product_vertical_path_success(self) -> None:
        result = self._run_ui(self._g1(), WRITE_PATH_STEPS)
        self._assert_write_path_result(result)
        html_fragment = self._pev_html(result)
        self._assert_g1_render(html_fragment)
        self._assert_g5_rendered(result)
        self._assert_pev_no_operational_controls(html_fragment)
        self.assertEqual(result["finalSnapshot"]["titleText"],
                         "Evidence completion — oci://h/team/r")

    def test_product_vertical_path_critical_failure(self) -> None:
        missing = copy.deepcopy(self._base_envelope)
        missing.pop("perEvidenceGap", None)
        missing_result = self._run_ui(missing)
        self._assert_unavailable_block(self._pev_html(missing_result))
        self._assert_g5_rendered(missing_result)
        wrong = self._g2()
        wrong["perEvidenceGap"]["members"]["items"] = {}
        wrong_result = self._run_ui(wrong)
        self._assert_unavailable_block(self._pev_html(wrong_result))
        self._assert_g5_rendered(wrong_result)
        unknown_result = self._run_ui(
            self._scenario_envelope("batch_basis_unavailable"))
        unknown_html = self._pev_html(unknown_result)
        self.assertIn("当前 basis 不可用", _visible_text(unknown_html))
        self._assert_field_text(
            unknown_html, "manifest.status", "not_covered")
        self._assert_field_text(
            unknown_html, "evidence.items[0].status", "unknown")
        self.assertNotIn("Missing", _visible_text(unknown_html))
        missing_result2 = self._run_ui(self._scenario_envelope("empty"))
        self._assert_field_text(
            self._pev_html(missing_result2), "manifest.status", "Missing")
        x2 = self._g2()
        x2_gap = x2["perEvidenceGap"]
        x2_gap["members"]["items"][0]["status"] = "unknown"
        x2_gap["members"]["items"][0]["verifiedAt"] = None
        x2_gap["manifest"]["status"] = "verified"
        x2_result = self._run_ui(x2)
        x2_html = self._pev_html(x2_result)
        self._assert_field_text(x2_html, "manifest.status", "verified")
        self._assert_field_text(
            x2_html, "members.items[0].status", "unknown")
        xss = self._g1()
        xss["perEvidenceGap"]["members"]["items"][0]["errorCode"] = (
            "<img src=x onerror=alert(1)>")
        xss_result = self._run_ui(xss)
        xss_html = self._pev_html(xss_result)
        self.assertIn("&lt;img", xss_html)
        self.assertNotIn("<img", xss_html.lower())

    def test_product_vertical_path_zero_side_effect(self) -> None:
        envelope = self._g1()
        envelope["secret"] = "__CRL_MARKER__"
        envelope["authorization"] = "Bearer __MARKER__"
        gap = envelope["perEvidenceGap"]
        gap["secret"] = "__CRL_MARKER__"
        gap["authorization"] = "Bearer __MARKER__"
        result = self._run_ui(envelope, WRITE_PATH_STEPS)
        self._assert_write_path_result(result)
        self._assert_no_markers(result)
        self.assertEqual(result["xhrCalls"], [])
        self.assertEqual(result["consoleEvents"], [])
        final = result["finalSnapshot"]
        self._assert_pev_no_operational_controls(final["perEvidenceHtml"])
        self.assertEqual(
            result["clipboard"],
            [G1_SET_DIGEST, G1_VERIFIED_SET_DIGEST])
        self._assert_g5_rendered(result)


if __name__ == "__main__":
    unittest.main()
