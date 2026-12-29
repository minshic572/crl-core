from __future__ import annotations

import unittest

from tests.assessment_ui import run_ui


class RepositoryTableUiTests(unittest.TestCase):
    def test_status_badge_and_action_render_inline(self) -> None:
        run_ui(r"""
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");

const window = {};
const ctx = vm.createContext({window, console});
vm.runInContext(fs.readFileSync("crl/static/app-catalog.js", "utf8"), ctx);
window.CRLAppCore = {
  badge: (text, cls) => '<span class="provider-badge badge-' + cls + '">' + text + "</span>",
  escHtml: value => String(value),
  applicationLabel: slug => slug,
  extLink: () => "",
  isSimpleApplicationSlug: () => true,
  managementErrorText: () => "",
};
function stub(extra) {
  return Object.assign({
    innerHTML: "", textContent: "", value: "", disabled: false,
    addEventListener() {},
  }, extra || {});
}
const list = stub();
const page = window.createCatalogPage({
  adminFetchJSON() {}, adminTokenHas() { return false; },
  applicationCreateForm: null, applicationCreateSlug: null,
  applicationWriteStatus: null, applicationsList: stub(), buildsList: stub(),
  fetchJSON() {}, generateIdempotencyKey() { return "k"; },
  getCurrentView() { return "repositories"; }, repositoriesList: list,
  repositoryFilterApplication: null, repositoryFilterApply: null,
  repositoryFilterPath: null, repositoryFilterReset: null,
  repositoryFilterStatus: null, repositoryFilterUri: null,
  repositoryLimit: null, repositoryNext: null, repositoryPageInfo: null,
  repositoryPrev: null, repositoryWriteStatus: null, revisionsList: stub(),
  startOperationPolling() {}, viewRepositories: "view-repositories",
});
page.renderRepositories({
  items: [
    {uri: "oci://h/t/a", path: "t/a", application: "default", status: "active"},
    {uri: "oci://h/t/b", path: "t/b", application: "default", status: "inactive"},
  ],
  limit: 200,
  offset: 0,
});
const html = list.innerHTML;
const cell = '<div class="repo-actions" style="display:inline-flex;align-items:center;flex-wrap:nowrap;margin-top:0;white-space:nowrap">';
assert.ok(html.includes(cell));
assert.ok(html.includes(cell + '<span class="provider-badge badge-success">active</span><button'));
assert.ok(html.includes('<span class="provider-badge badge-warning">inactive</span><button'));
assert.ok(html.includes('style="white-space:nowrap;flex:none"'));
assert.ok(html.includes(">Deactivate</button>"));
assert.ok(html.includes(">Activate</button>"));
""")

if __name__ == "__main__":
    unittest.main()
